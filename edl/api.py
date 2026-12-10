"""HTTP surface of the EDL Feed Console, independent of the web server.

handle() takes a method, a path, request headers and a body and returns
(status, headers, body bytes). server.py adapts it to Python's built-in HTTP server.

There is no sign-in. The console is meant to be reached only from the machine it runs
on, and every request is recorded under one operator name (EDL_USER, by default the
account running the server). handle() refuses requests addressed to any other host
name, and changes that do not come from the console page itself, so another web site
open in the same browser cannot drive it.
"""
import datetime as dt
import getpass
import json
import logging
import os
import secrets

from . import core

log = logging.getLogger("edl")

WEB_ROOT = core.APP_ROOT / "web"
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/theme.js": ("theme.js", "text/javascript; charset=utf-8"),
    "/validate.js": ("validate.js", "text/javascript; charset=utf-8"),
}
SECURITY_HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                               "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}
AUDIT_PREFIX = "audit/"
LOG_LIMIT = 50


class Principal:
    def __init__(self, user):
        self.user = self.display = user


class HttpError(Exception):
    def __init__(self, status, code, message):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


# --------------------------------------------------------------------------- caller

def operator():
    """The name requests are recorded under."""
    try:
        return Principal(os.environ.get("EDL_USER") or getpass.getuser())
    except (KeyError, OSError):
        return Principal("local")


def permissions(policy):
    return {k: True for k in ["view", "purge"] + [f["id"] for f in policy.data["feeds"]]}


# --------------------------------------------------------------------------- audit

def new_request_id(now):
    # Sorts by time, to the millisecond; the suffix keeps simultaneous requests apart.
    return now.strftime("%Y%m%d-%H%M%S") + f"{now.microsecond // 1000:03d}-" + secrets.token_hex(2)


def audit(store, rid, now, principal, action, feed, outcome, message="", summary=None, request=None):
    """One immutable record per request, applied or refused, next to the ledger."""
    record = {"id": rid, "at": now.replace(microsecond=0).isoformat(), "user": principal.user,
              "action": action, "feed": feed, "outcome": outcome, "message": message,
              "summary": summary, "request": request}
    folder, _ = core.ledger_location()
    name = f"{AUDIT_PREFIX}{now:%Y/%m}/{rid}.json"
    try:
        store.write(folder, name, json.dumps(record, indent=1) + "\n", None, "application/json")
    except Exception:  # the feed change already happened or was refused; do not turn that into an error
        log.exception("Could not write audit record %s", rid)
    log.info("edl request %s by %s: %s %s -> %s", rid, principal.user, action, feed or "-", outcome)


def recent_audit(store):
    folder, _ = core.ledger_location()
    now = dt.datetime.now(dt.timezone.utc)
    last_month = (now.replace(day=1) - dt.timedelta(days=1))
    names = []
    for month in (last_month, now):
        names += store.list(folder, f"{AUDIT_PREFIX}{month:%Y/%m}/")
    out = []
    for name in sorted(names, reverse=True)[:LOG_LIMIT]:
        text, _ = store.read(folder, name)
        try:
            rec = json.loads(text)
        except (TypeError, ValueError):
            continue
        out.append(rec)
    return out


# --------------------------------------------------------------------------- actions

def submit(store, policy, principal, body):
    """Check, authorize and apply one request. Every outcome is audited."""
    now = dt.datetime.now(dt.timezone.utc)
    rid = new_request_id(now)
    action = body.get("action", "add") if isinstance(body, dict) else "?"
    feed_id = body.get("feed") if isinstance(body, dict) and isinstance(body.get("feed"), str) else None
    shown = body if isinstance(body, dict) else None
    try:
        req = core.parse_request(body, policy)
    except core.Rejected as r:
        audit(store, rid, now, principal, action, feed_id, r.label, r.message, request=shown)
        raise HttpError(422, r.label, r.message)
    try:
        if req["action"] == "purge":
            summary = {"action": "purge", "removed": core.prune(store, policy)}
        elif req["action"] == "edit":
            summary = core.apply_edit(store, policy, rid, principal.user, req)
        else:
            summary = core.apply_add(store, policy, rid, principal.user, req)
    except Exception as e:
        log.exception("Request %s failed", rid)
        audit(store, rid, now, principal, action, feed_id, "failed", storage_hint(e), request=shown)
        raise HttpError(502, "failed", "The feed may not have been updated: " + storage_hint(e))
    audit(store, rid, now, principal, req["action"], feed_id, "applied", summary=summary, request=shown)
    return {"ok": True, "id": rid, "summary": summary}


def storage_hint(e):
    return f"{type(e).__name__}: {str(e)[:200]}"


def health(store):
    """Can the server read the feed and ledger files?"""
    out = {}
    for label, (folder, name) in (("feed", core.feed_location("temp")), ("ledger", core.ledger_location())):
        try:
            text, _ = store.read(folder, name)
            out[label] = {"ok": True, "folder": folder, "file": name, "exists": text is not None}
        except Exception as e:
            out[label] = {"ok": False, "folder": folder, "file": name, "error": storage_hint(e)}
    return {"ok": all(v["ok"] for v in out.values()), **out}


# --------------------------------------------------------------------------- routing

def respond(status, payload, content_type="application/json"):
    body = payload if isinstance(payload, bytes) else (json.dumps(payload) + "\n").encode()
    return status, {**SECURITY_HEADERS, "Content-Type": content_type}, body


def known_host(headers):
    """Only answer requests addressed to a name this server was started for. A page on
    another site can make the browser resolve its own name to this machine (DNS
    rebinding); such requests carry that site's name in Host and are refused here."""
    hosts = {h for h in os.environ.get("EDL_ALLOWED_HOSTS", "").lower().split(",") if h}
    return not hosts or headers.get("host", "").lower() in hosts


def same_origin(headers):
    """Changes must come from the console page itself, not from another site open in
    the same browser."""
    if headers.get("x-edl-console") != "1":
        return False
    if not headers.get("content-type", "").lower().startswith("application/json"):
        return False
    origin = headers.get("origin")
    if origin:
        return origin.split("://", 1)[-1].lower() == headers.get("host", "").lower()
    return True


def feed_files(policy):
    """{file name: (folder, file name)} of every feed file, for read-only download."""
    out = {}
    for feed in policy.data["feeds"]:
        targets = [t["id"] for t in feed.get("targets", [])] or [None]
        for t in targets:
            folder, name = core.feed_location(feed["id"], t)
            out[name] = (folder, name)
    return out


def handle(method, path, headers, body=b""):
    headers = {k.lower(): v for k, v in headers.items()}
    path = "/" + path.lstrip("/")
    try:
        if not known_host(headers):
            raise HttpError(403, "denied", "This console does not answer to that host name.")
        principal = operator()
        policy = core.Policy.load()
        if method == "GET" and path in STATIC:
            name, ctype = STATIC[path]
            return respond(200, (WEB_ROOT / name).read_bytes(), ctype)
        if method == "GET" and path == "/policy.json":
            return respond(200, core.POLICY_PATH.read_bytes())
        if method == "GET" and path.startswith("/feeds/"):
            location = feed_files(policy).get(path[len("/feeds/"):])
            if not location:
                raise HttpError(404, "not_found", "Not found.")
            text, _ = core.get_store().read(*location)
            return respond(200, (text or "").encode("utf-8"), "text/plain; charset=utf-8")
        if method == "GET" and path == "/api/me":
            return respond(200, {"user": principal.user, "name": principal.display, "can": permissions(policy)})
        if not path.startswith("/api/"):
            raise HttpError(404, "not_found", "Not found.")
        if method == "GET" and path in ("/api/state", "/api/log", "/api/health"):
            store = core.get_store()
            if path == "/api/health":
                return respond(200, health(store))
            try:
                return respond(200, core.build_state(store, policy) if path == "/api/state"
                               else {"records": recent_audit(store)})
            except Exception as e:
                log.exception("Read failed")
                raise HttpError(502, "failed", "Could not read the data directory: " + storage_hint(e))
        if method == "POST" and path == "/api/requests":
            if not same_origin(headers):
                raise HttpError(403, "denied", "Requests must be sent by the console page.")
            if len(body) > core.MAX_BODY:
                raise HttpError(413, "rejected", "Request body is too large.")
            try:
                data = json.loads(body.decode("utf-8"))
            except ValueError:
                raise HttpError(400, "rejected", "The request is not valid JSON.")
            return respond(200, submit(core.get_store(), policy, principal, data))
        raise HttpError(404, "not_found", "Not found.")
    except HttpError as e:
        return respond(e.status, {"ok": False, "code": e.code, "message": e.message})
    except Exception:
        log.exception("Unhandled error")
        return respond(500, {"ok": False, "code": "failed", "message": "Unexpected error. See the server's output."})


def run_prune():
    """Remove expired entries. Called by the timer in server.py."""
    removed = core.prune(core.get_store(), core.Policy.load())
    for feed_id, values in removed.items():
        log.info("Pruned %d expired entr%s from %s.", len(values), "y" if len(values) == 1 else "ies", feed_id)
    return removed
