#!/usr/bin/env python3
"""EDL Feed Console, local edition.

  python3 server.py [--port 8766] [--feeds-port 8767] [--data DIR] [--user NAME]

Serves the console on this machine and keeps the feeds, the ledger and the audit log
as plain files in a data directory. A second, read-only listener serves the feed
files (the EDLs) to the network, so a firewall can fetch them without being able to
reach the console. Needs Python 3.9 or later and nothing else.
"""
import argparse
import logging
import os
import ssl
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

from edl import api, auth, core, live, metrics, saml, sources  # noqa: E402

log = logging.getLogger("edl")


class Handler(BaseHTTPRequestHandler):
    server_version = "EDLConsole"

    def _serve(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        path = self.path.split("?", 1)[0]
        limit = {"/saml/acs": saml.MAX_RESPONSE + 4096, "/api/policy": api.MAX_POLICY_BODY}.get(path, core.MAX_BODY)
        if length < 0 or length > limit:
            status, headers, body = api.respond(413, {"ok": False, "code": "rejected", "message": "Request body is too large."})
            self.close_connection = True
        else:
            status, headers, body = api.handle(self.command, self.path, dict(self.headers),
                                               self.rfile.read(length) if length else b"", self.client_address[0])
        self.send_response(status)
        for k, v in headers.items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = _serve

    def log_message(self, fmt, *args):
        log.debug("%s %s", self.address_string(), fmt % args)


class FeedHandler(BaseHTTPRequestHandler):
    """Read-only listener for the firewall: GET /<feed file name> and nothing else.
    It cannot change anything and serves no file other than the feeds in policy.json."""
    server_version = "EDLFeeds"

    def _serve(self):
        began = time.time()
        path = self.path.split("?", 1)[0]
        name = path[len("/feeds/"):] if path.startswith("/feeds/") else path[1:]
        served = None
        try:
            files = api.feed_files(core.Policy.load())
            if name == "":
                status, text = 200, "".join(f"/{n}\n" for n in sorted(files))
            elif name in files:
                # A feed that has not been used yet has no file; the firewall gets an empty list.
                status, text = 200, core.get_store().read(*files[name])[0] or ""
                served = name
            else:
                status, text = 404, "Not found.\n"
        except Exception:
            log.exception("Could not serve feed %s", name)
            status, text = 500, "Could not read the feed.\n"
        body = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        live.record("feeds", self.client_address[0], self.command, path, status, (time.time() - began) * 1000, feed=served)

    do_GET = do_HEAD = _serve

    def log_message(self, fmt, *args):
        log.debug("feeds %s %s", self.address_string(), fmt % args)


def create_feed_files(policy):
    """Create every feed file that is missing, empty: Temporary, Permanent and each
    Isolation list. Existing files are never touched."""
    store = core.get_store()
    for feed in policy.data["feeds"]:
        for target in [t["id"] for t in feed.get("targets", [])] or [None]:
            folder, name = core.feed_location(feed["id"], target)
            if store.read(folder, name)[0] is None:
                try:
                    store.write(folder, name, "", None)
                except core.Conflict:  # something else created it in the meantime
                    continue
                log.info("Created empty feed file %s/%s.", folder, name)


def prune_forever(stop, seconds):
    while True:
        try:
            api.run_prune()
        except Exception:
            log.exception("Removing expired entries failed; will try again.")
        try:   # every 15 minutes this stores each feed's entry count for the overview's trend
            metrics.sample(core.get_store(), core.Policy.load())
        except Exception:
            log.exception("Storing feed metrics failed; will try again.")
        if stop.wait(seconds):
            return


def refresh_forever(stop, seconds):
    """Fetch imported feeds when their interval has passed and rebuild the ASN feeds
    once a day. The console wakes this early when someone adds or refreshes a source."""
    while not stop.is_set():
        try:
            sources.run_due()
        except Exception:
            log.exception("Refreshing imported and ASN feeds failed; will try again.")
        sources.wake.wait(seconds)
        sources.wake.clear()


def main():
    ap = argparse.ArgumentParser(description="EDL Feed Console, local edition.")
    ap.add_argument("--host", default="127.0.0.1", help="address to listen on (default: 127.0.0.1, this machine only)")
    ap.add_argument("--port", type=int, default=8766, help="port to listen on (default: 8766)")
    ap.add_argument("--data", default=os.environ.get("EDL_DATA_DIR") or str(ROOT / "data"),
                    help="directory for feeds, ledger and audit log (default: ./data)")
    ap.add_argument("--user", default=os.environ.get("EDL_USER"),
                    help="name requests are recorded under (default: the account running the server)")
    ap.add_argument("--cert", metavar="FILE", help="TLS certificate (PEM) to serve the console over HTTPS")
    ap.add_argument("--key", metavar="FILE", help="private key for --cert, if not in the same file")
    ap.add_argument("--reset-auth", action="store_true",
                    help="forget the administrator and the single sign-on settings, then exit; "
                         "the next start offers first-run setup again")
    ap.add_argument("--feeds-port", type=int, default=8767,
                    help="port the feed files (EDLs) are served on, read-only (default: 8767; 0 turns it off)")
    ap.add_argument("--feeds-host", default="0.0.0.0",
                    help="address the feed listener uses (default: 0.0.0.0, every network interface)")
    ap.add_argument("--feeds-cert", metavar="FILE", help="TLS certificate (PEM) to serve the feeds over HTTPS")
    ap.add_argument("--feeds-key", metavar="FILE", help="private key for --feeds-cert, if not in the same file")
    ap.add_argument("--allow-host", action="append", default=[], metavar="NAME",
                    help="extra host name the console may be opened as, e.g. edl.example.internal (repeatable)")
    ap.add_argument("--prune-seconds", type=int, default=60,
                    help="how often expired entries are removed (default: 60)")
    ap.add_argument("--allow-remote-setup", action="store_true",
                    help="accept first-run sign-in setup from any address that can reach the console, not only "
                         "this machine. For containers, where no browser looks local; publish the console port "
                         "to the host machine alone when using it")
    ap.add_argument("--allow-local-sources", action="store_true",
                    help="let the feed aggregator fetch from this machine and link-local addresses (refused by default)")
    ap.add_argument("--asn-registry", action="append", default=[], metavar="URL",
                    help="registry statistics file to build ASN feeds from, instead of the five regional "
                         "registries' own (repeatable; URL|MIRROR tries the mirror when the first fails)")
    ap.add_argument("--verbose", action="store_true", help="log every HTTP request")
    args = ap.parse_args()

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(message)s", datefmt="%Y-%m-%d %H:%M:%S")
    data = Path(args.data).expanduser().resolve()
    os.environ["EDL_DATA_DIR"] = str(data)
    if args.user:
        os.environ["EDL_USER"] = args.user
    if args.reset_auth:
        print("Sign-in settings removed. The next start offers first-run setup again." if auth.reset()
              else "There were no sign-in settings to remove.")
        return

    names = {"localhost", "127.0.0.1", "[::1]"} | {h.lower() for h in args.allow_host}
    if args.host not in ("0.0.0.0", "::", ""):
        names.add(f"[{args.host}]" if ":" in args.host else args.host.lower())
    os.environ["EDL_ALLOWED_HOSTS"] = ",".join(sorted({f"{n}:{args.port}" for n in names}
                                                      | ({n for n in names} if args.port == 80 else set())))

    if args.allow_remote_setup:
        os.environ["EDL_REMOTE_SETUP"] = "1"
    else:
        os.environ.pop("EDL_REMOTE_SETUP", None)
    if args.allow_local_sources:
        os.environ["EDL_SOURCES_ALLOW_LOCAL"] = "1"
    if args.asn_registry:
        os.environ["EDL_ASN_REGISTRIES"] = ",".join(args.asn_registry)
    if args.feeds_port:
        os.environ["EDL_FEEDS_PORT"] = str(args.feeds_port)
        os.environ["EDL_FEEDS_SCHEME"] = "https" if args.feeds_cert else "http"
    else:
        os.environ.pop("EDL_FEEDS_PORT", None)

    os.environ["EDL_PRUNE_SECONDS"] = str(max(5, args.prune_seconds))
    os.environ["EDL_CONSOLE_ADDR"] = f"{'https' if args.cert else 'http'}://{args.host}:{args.port}"
    if args.feeds_port:
        os.environ["EDL_FEEDS_ADDR"] = f"{'https' if args.feeds_cert else 'http'}://{args.feeds_host}:{args.feeds_port}"
    else:
        os.environ.pop("EDL_FEEDS_ADDR", None)

    policy = core.Policy.load()
    create_feed_files(policy)
    httpd = ThreadingHTTPServer((args.host, args.port), Handler)
    if args.cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(args.cert, args.key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
        os.environ["EDL_TLS"] = "1"
    else:
        os.environ.pop("EDL_TLS", None)
    feeds = None
    if args.feeds_port:
        feeds = ThreadingHTTPServer((args.feeds_host, args.feeds_port), FeedHandler)
        if args.feeds_cert:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(args.feeds_cert, args.feeds_key)
            feeds.socket = ctx.wrap_socket(feeds.socket, server_side=True)
        threading.Thread(target=feeds.serve_forever, daemon=True).start()
    stop = threading.Event()
    threading.Thread(target=prune_forever, args=(stop, max(5, args.prune_seconds)), daemon=True).start()
    threading.Thread(target=refresh_forever, args=(stop, 20), daemon=True).start()

    mode = auth.load().get("mode")
    print(f"EDL Feed Console: {'https' if args.cert else 'http'}://localhost:{args.port}")
    print("Sign-in:          " + {None: "not set up yet; open the console on this machine to choose",
                                  "none": "off (no sign-in)", "local": "on"}.get(mode, str(mode)))
    if feeds:
        scheme = "https" if args.feeds_cert else "http"
        where = "this machine only" if args.feeds_host in ("127.0.0.1", "localhost", "::1") else "read-only, reachable from the network"
        print(f"EDL feeds:        {scheme}://<this machine's address>:{args.feeds_port}/<file>  ({where})")
        for name in sorted(api.feed_files(policy)):
            print(f"                    /{name}")
    print(f"Data directory:   {data}")
    if mode != "local":
        print(f"Recording as:     {api.operator().user}")
    if args.host not in ("127.0.0.1", "localhost", "::1"):
        if mode != "local":
            print("WARNING: listening beyond this machine without sign-in: anyone who can reach "
                  f"{args.host}:{args.port} can change the feeds.")
        elif not args.cert:
            print("WARNING: listening beyond this machine without HTTPS: passwords and sessions cross the "
                  "network unencrypted. Pass --cert and --key.")
    print("Press Ctrl+C to stop.", flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        httpd.server_close()
        if feeds:
            feeds.shutdown()
            feeds.server_close()


if __name__ == "__main__":
    main()
