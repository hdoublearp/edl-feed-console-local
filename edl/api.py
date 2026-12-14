"""HTTP surface of the EDL Feed Console, independent of the web server.

handle() takes a method, a path, request headers, a body and the client's address and
returns (status, headers, body bytes). server.py adapts it to Python's built-in HTTP
server.

Sign-in is optional and chosen on first open (edl/auth.py):
  - not chosen yet: only the sign-in page and its setup calls answer, and only to a
    browser on this machine;
  - "none": no sign-in; every request is recorded under one operator name (EDL_USER,
    by default the account running the server);
  - "local": a session is required, from the local administrator (password and
    one-time code) or, if switched on, SAML single sign-on (edl/saml.py).

handle() also refuses requests addressed to an unknown host name, and changes that do
not come from the console's own pages, so another web site open in the same browser
cannot drive it.
"""
import datetime as dt
import getpass
import ipaddress
import json
import logging
import os
import platform
import secrets
import sys
import time
import urllib.parse

from . import auth, core, live, metrics, policy_edit, saml, sources

log = logging.getLogger("edl")

WEB_ROOT = core.APP_ROOT / "web"
STATIC = {
    "/": ("index.html", "text/html; charset=utf-8"),
    "/index.html": ("index.html", "text/html; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
    "/validate.js": ("validate.js", "text/javascript; charset=utf-8"),
}
# Served without a session: the sign-in page and what it loads. None of it holds data.
PUBLIC_STATIC = {
    "/login": ("login.html", "text/html; charset=utf-8"),
    "/auth.js": ("auth.js", "text/javascript; charset=utf-8"),
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/theme.js": ("theme.js", "text/javascript; charset=utf-8"),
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
MAX_POLICY_BODY = 400_000
LOG_LIMIT = 50


class Principal:
    def __init__(self, user, display=None, role="admin", method="none"):
        self.user, self.display, self.role, self.method = user, display or user, role, method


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


SOURCE_ACTIONS = {
    "import-add": lambda store, policy, data, user: sources.add_import(store, set(policy_feed_files(policy)), data, user),
    "import-remove": lambda store, policy, data, user: sources.remove_import(store, data),
    "import-refresh": lambda store, policy, data, user: sources.refresh_import_now(store, data),
    "asn-add": lambda store, policy, data, user: sources.add_asn(store, data, user),
    "asn-remove": lambda store, policy, data, user: sources.remove_asn(store, data),
    "asn-refresh": lambda store, policy, data, user: sources.refresh_asns_now(store, data),
    "asn-time": lambda store, policy, data, user: sources.set_asn_time(store, data),
}


def policy_feed_files(policy):
    out = {}
    for feed in policy.data["feeds"]:
        for t in [t["id"] for t in feed.get("targets", [])] or [None]:
            folder, name = core.feed_location(feed["id"], t)
            out[name] = (folder, name)
    return out


def change_sources(store, policy, principal, data):
    """Add, remove or refresh an imported feed or an ASN feed. Every change is audited;
    the fetching itself happens on the timer, not here."""
    now = dt.datetime.now(dt.timezone.utc)
    rid = new_request_id(now)
    action = data.get("action") if isinstance(data.get("action"), str) else "?"
    fn = SOURCE_ACTIONS.get(action)
    if not fn:
        raise HttpError(422, "rejected", "Unknown action.")
    shown = {k: v for k, v in data.items() if k in ("action", "name", "url", "interval", "asn", "label", "screen", "time")}
    try:
        summary = fn(store, policy, data, principal.user)
    except sources.SourceError as e:
        audit(store, rid, now, principal, action, None, "rejected", str(e), request=shown)
        raise HttpError(422, "rejected", str(e))
    except Exception as e:
        log.exception("Request %s failed", rid)
        audit(store, rid, now, principal, action, None, "failed", storage_hint(e), request=shown)
        raise HttpError(502, "failed", "The change may not have been saved: " + storage_hint(e))
    if not action.endswith("-refresh"):
        audit(store, rid, now, principal, action, None, "applied", summary=summary, request=shown)
    sources.wake.set()
    return {"ok": True, "id": rid, "summary": summary, **sources_view(store)}


def sources_view(store):
    port = os.environ.get("EDL_FEEDS_PORT")
    return {**sources.listing(store),
            "feeds": {"port": int(port), "scheme": os.environ.get("EDL_FEEDS_SCHEME", "http")} if port else None}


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

def respond(status, payload, content_type="application/json", extra=None):
    body = payload if isinstance(payload, bytes) else (json.dumps(payload) + "\n").encode()
    return status, {**SECURITY_HEADERS, "Content-Type": content_type, **(extra or {})}, body


def redirect(location, status=302, extra=None):
    return respond(status, b"", "text/plain; charset=utf-8", {"Location": location, **(extra or {})})


def is_local(client):
    """Is the browser on this machine? First-run setup is only offered there.
    In a container every browser arrives through the container network and none looks
    local, so --allow-remote-setup (EDL_REMOTE_SETUP=1) treats every client as local;
    the port must then be published to the host machine alone."""
    if os.environ.get("EDL_REMOTE_SETUP") == "1":
        return True
    try:
        ip = ipaddress.ip_address(str(client).split("%", 1)[0])
    except ValueError:
        return False
    return ip.is_loopback or bool(getattr(ip, "ipv4_mapped", None) and ip.ipv4_mapped.is_loopback)


def secure_cookies():
    return os.environ.get("EDL_TLS") == "1"


def known_host(headers, cfg=None):
    """Only answer requests addressed to a name this server was started for, or the
    address saved in the SAML settings. A page on another site can make the browser
    resolve its own name to this machine (DNS rebinding); such requests carry that
    site's name in Host and are refused here."""
    hosts = {h for h in os.environ.get("EDL_ALLOWED_HOSTS", "").lower().split(",") if h}
    if not hosts:
        return True
    base = ((cfg or {}).get("saml") or {}).get("sp_base_url")
    if base:
        hosts.add(urllib.parse.urlsplit(base).netloc.lower())
    return headers.get("host", "").lower() in hosts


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
    out = sources.files(core.get_store())   # imported and ASN feeds; the console's own feeds win a name clash
    out.update(policy_feed_files(policy))
    return out


def json_body(body, limit=core.MAX_BODY):
    if len(body) > limit:
        raise HttpError(413, "rejected", "Request body is too large.")
    try:
        data = json.loads(body.decode("utf-8"))
    except ValueError:
        raise HttpError(400, "rejected", "The request is not valid JSON.")
    if not isinstance(data, dict):
        raise HttpError(422, "rejected", "The request must be a JSON object.")
    return data


def auth_status(cfg, session, client):
    mode = cfg.get("mode")
    s = cfg.get("saml") or {}
    return {"mode": mode or "setup", "signed_in": bool(session) or mode == "none",
            "user": session["user"] if session else None, "role": session["role"] if session else None,
            "local_client": is_local(client),
            "saml": {"available": saml.available(), "configured": bool(s), "enabled": bool(s.get("enabled")) and saml.available()}}


def auth_routes(method, path, headers, body, client, cfg, token, session):
    """Sign-in, first-run setup and SAML. Everything here answers without a session
    except the SAML settings, which need the local administrator."""
    mode = cfg.get("mode")
    s = cfg.get("saml") or {}
    if method == "GET" and path == "/api/auth/status":
        return respond(200, auth_status(cfg, session, client))

    if method == "GET" and path == "/saml/metadata":
        if not s:
            raise HttpError(404, "not_found", "SAML is not set up.")
        return respond(200, saml.sp_metadata(s).encode(), "application/samlmetadata+xml")
    if method == "GET" and path == "/saml/login":
        if mode != "local" or not s.get("enabled") or not saml.available():
            return redirect("/login")
        try:
            return redirect(saml.login_url(s))
        except saml.SamlError as e:
            return redirect("/login?" + urllib.parse.urlencode({"error": str(e)}))
    if method == "POST" and path == "/saml/acs":
        # Posted by the identity provider's page, so no console header; the signature is the proof.
        if mode != "local" or not s.get("enabled") or not saml.available():
            raise HttpError(404, "not_found", "SAML sign-in is switched off.")
        form = urllib.parse.parse_qs(body.decode("utf-8", "replace"), max_num_fields=20)
        try:
            who = saml.process_response((form.get("SAMLResponse") or [""])[0], s)
        except saml.SamlError as e:
            log.warning("SAML sign-in refused: %s", e)
            return redirect("/login?" + urllib.parse.urlencode({"error": str(e)}), 303)
        new = auth.create_session(who["user"], who["name"], "operator", "saml", who["seconds"])
        log.info("Signed in: %s (SAML)", who["user"])
        return redirect("/", 303, {"Set-Cookie": auth.session_cookie(new, secure_cookies())})

    if method == "GET" and path == "/api/auth/saml":
        if not session or session["role"] != "admin":
            raise HttpError(403, "denied", "Only the local administrator can see the single sign-on settings.")
        return respond(200, {"available": saml.available(), **saml.describe(s),
                             "suggested_base_url": ("https" if secure_cookies() else "http") + "://" + headers.get("host", "")})

    if method != "POST":
        raise HttpError(404, "not_found", "Not found.")
    if not same_origin(headers):
        raise HttpError(403, "denied", "Requests must be sent by the console page.")
    data = json_body(body)
    try:
        if path in ("/api/auth/setup/skip", "/api/auth/setup/begin", "/api/auth/setup/finish"):
            if mode == "local":
                raise HttpError(409, "already_set_up", "Sign-in has already been set up.")
            if not is_local(client):
                raise HttpError(403, "denied", "Sign-in can only be set up from a browser on the machine the console runs on.")
            if path.endswith("/skip"):
                auth.setup_skip()
                log.info("Sign-in skipped: the console runs without sign-in.")
                return respond(200, {"ok": True})
            if path.endswith("/begin"):
                return respond(200, {"ok": True, **auth.setup_begin(data.get("username"), data.get("password"))})
            user = auth.setup_finish(data.get("token"), data.get("code"))
            log.info("Local administrator %s created; sign-in is now required.", user)
            return respond(200, {"ok": True, "user": user})
        if path == "/api/auth/login":
            if mode != "local":
                raise HttpError(409, "not_set_up", "Sign-in is not switched on.")
            try:
                new = auth.login(data.get("username"), data.get("password"), data.get("code"))
            except auth.AuthError as e:
                log.warning("Failed sign-in from %s (%s).", client, e.code)
                raise
            log.info("Signed in: local administrator, from %s.", client)
            return respond(200, {"ok": True}, extra={"Set-Cookie": auth.session_cookie(new, secure_cookies())})
        if path == "/api/auth/logout":
            if token:
                auth.end_session(token)
            return respond(200, {"ok": True}, extra={"Set-Cookie": auth.session_cookie(None)})
        if path == "/api/auth/saml":
            if not session or session["role"] != "admin":
                raise HttpError(403, "denied", "Only the local administrator can change the single sign-on settings.")
            try:
                if data.get("keep_certs") and not data.get("idp_certs"):
                    data["idp_certs"] = list(s.get("idp_certs") or [])
                new = saml.clean_settings(data)
            except saml.SamlError as e:
                raise HttpError(422, "rejected", str(e))
            cfg = auth.load()
            cfg["saml"] = new
            auth.save(cfg)
            if not new["enabled"]:
                auth.end_sessions("saml")
            log.info("SAML settings saved by %s (single sign-on %s).", session["user"], "on" if new["enabled"] else "off")
            return respond(200, {"ok": True, "available": True, **saml.describe(new)})
    except auth.AuthError as e:
        raise HttpError(e.status, e.code, e.message)
    raise HttpError(404, "not_found", "Not found.")


# --------------------------------------------------------------------------- overview

_cache = {}


def cached(key, seconds, fn):
    """Several open overview pages should not each make the server recount everything."""
    hit = _cache.get(key)
    now = time.time()
    if hit and now - hit[0] < seconds:
        return hit[1]
    value = fn()
    _cache[key] = (now, value)
    return value


def data_size():
    total = files = 0
    for p in core.data_dir().rglob("*"):
        try:
            if p.is_file():
                total, files = total + p.stat().st_size, files + 1
        except OSError:
            continue
    return {"bytes": total, "files": files}


def peak_memory():
    try:
        import resource
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return peak if sys.platform == "darwin" else peak * 1024      # macOS reports bytes, Linux kilobytes
    except Exception:
        return None


def sessions_view(mode, snap):
    """Who is using the console right now. Held in memory only."""
    if mode == "local":
        people = auth.sessions()
        return {"count": len(people), "what": "signed in", "list": people}
    return {"count": snap["console_clients"], "what": "active in the last 5 minutes",
            "list": [{"user": u["user"], "method": "none", "last_seen": u["last_seen"]} for u in snap["users"]]}


def live_view(mode, since):
    snap = live.snapshot(since)
    return {**snap, "sessions": sessions_view(mode, snap)}


def server_view(mode, policy):
    return {"edition": "local", "started": live.started, "uptime": int(time.time() - live.started),
            "python": platform.python_version(), "platform": platform.system(),
            "policy_version": policy.data.get("version"), "policy_updated_at": policy.data.get("updated_at"),
            "policy_updated_by": policy.data.get("updated_by"),
            "auth": {None: "not set up", "none": "off", "local": "on"}.get(mode, str(mode)),
            "saml": bool((auth.load().get("saml") or {}).get("enabled")) and saml.available(),
            "console": os.environ.get("EDL_CONSOLE_ADDR", ""), "feeds": os.environ.get("EDL_FEEDS_ADDR", ""),
            "data_dir": str(core.data_dir()), "data": cached("data_size", 60, data_size), "peak_memory": peak_memory(),
            "prune_seconds": int(os.environ.get("EDL_PRUNE_SECONDS") or 60),
            # The feed listener is part of this server, so fetches by firewalls are counted and shown.
            "fetch_stats": bool(os.environ.get("EDL_FEEDS_ADDR")), "feed_link": "/feeds/",
            "live_note": "Requests to the console and to the feed listener, newest first, with the address they came "
                         "from. The last 250 are kept in memory and are gone when the server restarts."}


def overview(store, policy, mode):
    stats = cached("overview", 3, lambda: metrics.overview(store, policy))
    return {**stats, "server": server_view(mode, policy), "live": live_view(mode, 0)}


# --------------------------------------------------------------------------- policy editor

def can_edit_policy(principal):
    """The local administrator, or the single operator when sign-in is off. People who
    come in through single sign-on can use the feeds but not change the rules."""
    return principal.role == "admin"


def policy_view(store, policy, principal, params):
    wanted = (params.get("version") or [None])[0]
    if wanted is not None:
        old = policy_edit.version(store, int(wanted)) if wanted.isdigit() else None
        if old is None:
            raise HttpError(404, "not_found", "That version is not kept.")
        return {"policy": old}
    return {"policy": policy.data, "can_edit": can_edit_policy(principal), "history": policy_edit.history(store)}


def save_policy(store, policy, principal, data):
    now = dt.datetime.now(dt.timezone.utc)
    rid = new_request_id(now)
    if not can_edit_policy(principal):
        audit(store, rid, now, principal, "policy-save", None, "denied", "Only the local administrator can change the policy.")
        raise HttpError(403, "denied", "Only the local administrator can change the policy.")
    try:
        new = policy_edit.save(store, data.get("policy"), data.get("base_version"), principal.user)
    except policy_edit.PolicyError as e:
        audit(store, rid, now, principal, "policy-save", None, "rejected", str(e))
        raise HttpError(422, "rejected", str(e))
    except Exception as e:
        log.exception("Request %s failed", rid)
        audit(store, rid, now, principal, "policy-save", None, "failed", storage_hint(e))
        raise HttpError(502, "failed", "The policy may not have been saved: " + storage_hint(e))
    summary = policy_edit.summary(policy.data, new)
    audit(store, rid, now, principal, "policy-save", None, "applied", summary=summary)
    _cache.pop("overview", None)
    return {"ok": True, "id": rid, "policy": new, "can_edit": True, "history": policy_edit.history(store)}


def handle(method, path, headers, body=b"", client="127.0.0.1"):
    """Answer one request, and note it for the overview's live view."""
    began = time.time()
    path, _, query = path.partition("?")
    seen = {}
    status, out_headers, out = _handle(method, path, headers, body, client, urllib.parse.parse_qs(query), seen)
    live.record("console", client, method, "/" + path.lstrip("/"), status, (time.time() - began) * 1000, seen.get("user", ""))
    return status, out_headers, out


def _handle(method, path, headers, body, client, params, seen):
    headers = {k.lower(): v for k, v in headers.items()}
    path = "/" + path.lstrip("/")
    try:
        cfg = auth.load()
        if not known_host(headers, cfg):
            raise HttpError(403, "denied", "This console does not answer to that host name.")
        mode = cfg.get("mode")
        token, session = auth.session_from(headers.get("cookie")) if mode == "local" else (None, None)
        if method == "GET" and path in PUBLIC_STATIC:
            name, ctype = PUBLIC_STATIC[path]
            return respond(200, (WEB_ROOT / name).read_bytes(), ctype)
        if path.startswith("/api/auth/") or path.startswith("/saml/"):
            return auth_routes(method, path, headers, body, client, cfg, token, session)

        # Everything below needs the first-run choice to have been made, and a session if sign-in is on.
        if mode is None or (mode == "local" and not session):
            if method == "GET" and path in ("/", "/index.html"):
                return redirect("/login")
            if mode is None:
                raise HttpError(401, "setup_required", "The console has not been set up yet. Open it in a browser on this machine.")
            raise HttpError(401, "unauthenticated", "Sign in to use the console.")
        principal = Principal(session["user"], session["name"], session["role"], session["method"]) if session else operator()
        seen["user"] = principal.user
        policy = core.Policy.load()
        if method == "GET" and path in STATIC:
            name, ctype = STATIC[path]
            return respond(200, (WEB_ROOT / name).read_bytes(), ctype)
        if method == "GET" and path == "/policy.json":
            return respond(200, policy.data)
        if method == "GET" and path.startswith("/feeds/"):
            location = feed_files(policy).get(path[len("/feeds/"):])
            if not location:
                raise HttpError(404, "not_found", "Not found.")
            text, _ = core.get_store().read(*location)
            return respond(200, (text or "").encode("utf-8"), "text/plain; charset=utf-8")
        if method == "GET" and path == "/api/me":
            return respond(200, {"user": principal.user, "name": principal.display, "role": principal.role,
                                 "can": {**permissions(policy), "policy": can_edit_policy(principal)},
                                 "auth": {"mode": mode, "method": principal.method, "local_client": is_local(client)}})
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
        if method == "GET" and path == "/api/live":
            since = (params.get("since") or ["0"])[0]
            return respond(200, live_view(mode, int(since) if since.isdigit() else 0))
        if method == "GET" and path == "/api/overview":
            try:
                return respond(200, overview(core.get_store(), policy, mode))
            except Exception as e:
                log.exception("Overview failed")
                raise HttpError(502, "failed", "Could not read the data directory: " + storage_hint(e))
        if method == "GET" and path == "/api/policy":
            return respond(200, policy_view(core.get_store(), policy, principal, params))
        if method == "POST" and path == "/api/policy":
            if not same_origin(headers):
                raise HttpError(403, "denied", "Requests must be sent by the console page.")
            return respond(200, save_policy(core.get_store(), policy, principal, json_body(body, MAX_POLICY_BODY)))
        if method == "GET" and path == "/api/sources":
            return respond(200, sources_view(core.get_store()))
        if method == "POST" and path == "/api/sources":
            if not same_origin(headers):
                raise HttpError(403, "denied", "Requests must be sent by the console page.")
            return respond(200, change_sources(core.get_store(), policy, principal, json_body(body)))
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
