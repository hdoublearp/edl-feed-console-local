"""python3 tests/test_edl.py  -- validator vectors plus an end-to-end run of the API against a temporary directory."""
import datetime as dt
import json
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from edl import api, core as edl  # noqa: E402

policy = edl.Policy.load()
failures = 0


def check(name, cond):
    global failures
    if not cond:
        failures += 1
        print("FAIL", name)


vectors = json.loads((ROOT / "tests" / "vectors.json").read_text())
for raw, want, *feed in vectors:
    res = policy.validate(raw, *feed)
    check(f"vector {raw!r}: want {want}, got {res[1]}", res[1] == want)
print(f"py vectors: {len(vectors)} checked")


HOST = "localhost:8766"


def call(method, path, login="alice", body=None, headers=None):
    os.environ["EDL_USER"] = login
    h = {"Host": HOST}
    if method == "POST":
        h.update({"Content-Type": "application/json", "X-EDL-Console": "1", "Origin": "http://" + HOST})
    h.update(headers or {})
    raw = body if isinstance(body, bytes) else json.dumps(body).encode() if body is not None else b""
    status, _, out = api.handle(method, path, h, raw)
    return status, out


def run(cmd, tmp, login, request, body=None):
    """check: would this request be accepted (nothing written)?  apply: send it through the API."""
    payload = body if body is not None else request
    if cmd == "check":
        try:
            edl.parse_request(payload, policy)
            return "proceed=true"
        except edl.Rejected:
            return "proceed=false"
    return call("POST", "/api/requests", login, payload)[0]


with tempfile.TemporaryDirectory() as d:
    tmp = Path(d)
    os.environ.update(EDL_DATA_DIR=str(tmp / "data"), EDL_ALLOWED_HOSTS=HOST, EDL_FILE_TEMP="temp.txt", EDL_FILE_PERM="perm.txt")
    from edl import auth
    auth.setup_skip()   # these tests run the console without sign-in; tests/test_auth.py covers sign-in
    store = tmp / "data" / "feeds"
    ledger_dir = tmp / "data" / "ledger"
    store.mkdir(parents=True)
    (store / "temp.txt").write_text("198.51.100.7\n45.9.148.3/32  # old\n")
    (store / "perm.txt").write_text("")
    base = {"v": 1, "feed": "temp", "ttl_hours": 24, "category": "c2", "source": "siem", "ticket": "", "reason": "test"}
    temp = lambda: (store / "temp.txt").read_text()

    one = {**base, "entries": ["45.155.205.233"]}
    check("valid request proceeds", run("check", tmp, "alice", one) == "proceed=true")
    check("protected entry refuses whole request", run("check", tmp, "alice", {**base, "entries": ["45.155.205.233", "198.51.100.1"]}) == "proceed=false")
    check("bad ttl refused", run("check", tmp, "alice", {**base, "ttl_hours": 99999, "entries": ["45.155.205.233"]}) == "proceed=false")
    check("non-json refused", run("apply", tmp, "alice", None, body=b"{oops") == 400)
    check("non-object refused", run("apply", tmp, "alice", None, body=["hello"]) == 422)
    check("oversized body refused", run("apply", tmp, "alice", None, body=b" " * 70000) == 413)

    status, out = call("GET", "/api/me")
    me = json.loads(out)
    check("me reports the operator and what the console offers", status == 200 and me["user"] == "alice"
          and me["can"] == {"view": True, "purge": True, "temp": True, "perm": True, "isolation": True, "policy": True}
          and me["auth"]["mode"] == "none")
    check("page is served", call("GET", "/")[0] == 200 and b"EDL" in call("GET", "/")[1])
    check("policy is served", json.loads(call("GET", "/policy.json")[1])["feeds"][0]["id"] == "temp")
    check("unknown path is 404", call("GET", "/server.py")[0] == 404 and call("GET", "/../server.py")[0] == 404)
    check("feed file is served read-only", call("GET", "/feeds/temp.txt") == (200, temp().encode()))
    check("only feed files are served", call("GET", "/feeds/edl-ledger.json")[0] == 404
          and call("GET", "/feeds/../ledger/edl-ledger.json")[0] == 404 and call("GET", "/feeds/")[0] == 404)
    # Another site open in the same browser must not be able to drive the console.
    check("request for another host name is refused", call("GET", "/api/me", headers={"Host": "evil.example:8766"})[0] == 403
          and call("POST", "/api/requests", body=one, headers={"Host": "evil.example:8766", "Origin": "http://evil.example:8766"})[0] == 403)
    check("post without the console header is refused", call("POST", "/api/requests", body=one, headers={"X-EDL-Console": ""})[0] == 403)
    check("post from another origin is refused", call("POST", "/api/requests", body=one, headers={"Origin": "https://evil.example"})[0] == 403)
    check("post as a form is refused", call("POST", "/api/requests", body=one, headers={"Content-Type": "text/plain"})[0] == 403)
    check("nothing written by check", temp() == "198.51.100.7\n45.9.148.3/32  # old\n")

    check("protected apply answers 422", run("apply", tmp, "alice", {**base, "entries": ["10.0.0.1"]}) == 422)

    status, out = call("POST", "/api/requests", body={**base, "entries": ["45.155.205.233", "45.9.148.3", "45.155.206.0/24", "45.155.205.233"]})
    applied = json.loads(out)
    check("apply answers with a summary", status == 200 and applied["ok"] and applied["summary"]["added"] == 2
          and applied["summary"]["already"] == 1)
    check("apply appends, keeps existing lines, skips duplicates",
          temp() == "198.51.100.7\n45.9.148.3/32  # old\n45.155.205.233\n45.155.206.0/24\n")
    ledger_path = ledger_dir / "edl-ledger.json"
    ledger = json.loads(ledger_path.read_text())
    check("ledger records 3 entries", len(ledger["entries"]) == 3 and ledger["entries"][0]["added_by"] == "alice"
          and ledger["entries"][0]["request"] == applied["id"])

    run("apply", tmp, "carol", {**base, "feed": "perm", "ttl_hours": None, "entries": ["185.220.101.4"]})
    check("perm apply", (store / "perm.txt").read_text() == "185.220.101.4\n")

    api.run_prune()
    check("prune keeps unexpired", "45.155.205.233" in temp())

    # Expire the first request, then renew one of its IPs: only the un-renewed ones should go.
    past = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=1)).isoformat()
    ledger = json.loads(ledger_path.read_text())
    for e in ledger["entries"]:
        if e["feed"] == "temp":
            e["expires_at"] = past
    ledger_path.write_text(json.dumps(ledger))
    run("apply", tmp, "alice", {**base, "ttl_hours": 1, "entries": ["45.155.206.0/24"]})
    api.run_prune()
    check("prune removes expired, keeps renewed and untracked", temp() == "198.51.100.7\n45.155.206.0/24\n")
    check("perm untouched by prune", (store / "perm.txt").read_text() == "185.220.101.4\n")
    api.run_prune()
    check("prune is idempotent", temp() == "198.51.100.7\n45.155.206.0/24\n")

    # Isolation: organization addresses allowed there and nowhere else. It has no file of its own:
    # every entry goes to the inbound list, the outbound list or both, created on first use.
    def blob(name):
        f = store / name
        return f.read_text() if f.exists() else ""
    iso = {**base, "feed": "isolation", "ttl_hours": 1, "directions": ["inbound"]}
    PURGE = {"v": 1, "action": "purge"}
    check("organization IP refused on temp", run("check", tmp, "alice", {**base, "entries": ["198.51.100.20"]}) == "proceed=false")
    check("organization IP accepted on isolation", run("check", tmp, "alice", {**iso, "entries": ["198.51.100.20"]}) == "proceed=true")
    check("private IP refused on isolation", run("check", tmp, "alice", {**iso, "entries": ["10.1.2.3"]}) == "proceed=false")
    check("isolation can be permanent", run("check", tmp, "alice", {**iso, "ttl_hours": None, "entries": ["45.155.1.7"]}) == "proceed=true")
    check("isolation without a duration is refused", run("check", tmp, "alice", {k: v for k, v in {**iso, "entries": ["45.155.1.7"]}.items() if k != "ttl_hours"}) == "proceed=false")
    check("temporary cannot be permanent", run("check", tmp, "alice", {**base, "ttl_hours": None, "entries": ["45.155.1.7"]}) == "proceed=false")
    check("isolation needs a direction",
          run("check", tmp, "alice", {**iso, "directions": [], "entries": ["198.51.100.20"]}) == "proceed=false"
          and run("check", tmp, "alice", {k: v for k, v in iso.items() if k != "directions"} | {"entries": ["198.51.100.20"]}) == "proceed=false")
    check("unknown direction refused",
          run("check", tmp, "alice", {**iso, "directions": ["sideways"], "entries": ["203.0.113.7"]}) == "proceed=false")
    check("directions refused on a feed without them",
          run("check", tmp, "alice", {**base, "directions": ["inbound"], "entries": ["45.9.9.9"]}) == "proceed=false")
    check("isolation files absent before first use", not blob("isolationinbound.txt") and not blob("isolationoutbound.txt"))
    run("apply", tmp, "alice", {**iso, "entries": ["198.51.100.20", "203.0.113.99"]})
    check("inbound file created", blob("isolationinbound.txt") == "198.51.100.20\n203.0.113.99\n")
    check("outbound untouched by an inbound request", blob("isolationoutbound.txt") == "")
    check("no single isolation file is written", not (store / "isolation.txt").exists())

    # Purge: only entries past their expiry go; active, permanent and hand-added entries stay.
    check("purge request is well-formed", run("check", tmp, "alice", None, body=PURGE) == "proceed=true")
    run("apply", tmp, "alice", None, body=PURGE)
    check("purge leaves unexpired entries", blob("isolationinbound.txt") == "198.51.100.20\n203.0.113.99\n")
    ledger = json.loads(ledger_path.read_text())
    for e in ledger["entries"]:
        if e["ip"] == "203.0.113.99":
            e["expires_at"] = past
    ledger_path.write_text(json.dumps(ledger))
    before_temp, before_perm = temp(), (store / "perm.txt").read_text()
    run("apply", tmp, "alice", None, body=PURGE)
    check("purge removes only the stale isolation entry", blob("isolationinbound.txt") == "198.51.100.20\n")
    check("purge leaves other feeds alone", temp() == before_temp and (store / "perm.txt").read_text() == before_perm)

    # Viewer edits: remove, add (validated), change reasons; then the snapshot the viewer reads.
    def edit(feed, **ops):
        return {"v": 1, "action": "edit", "feed": feed, **ops}
    (store / "perm.txt").write_text("185.220.101.4\n10.9.9.9\n203.0.113.50\n")
    check("edit with protected add refused", run("check", tmp, "carol", None, body=edit("perm", add=[{"ip": "8.8.8.8", "reason": "x"}])) == "proceed=false")
    check("edit add needs a reason", run("check", tmp, "carol", None, body=edit("perm", add=[{"ip": "45.1.2.3", "reason": " "}])) == "proceed=false")
    check("empty edit refused", run("check", tmp, "carol", None, body=edit("perm")) == "proceed=false")
    check("malformed remove refused", run("check", tmp, "carol", None, body=edit("perm", remove=["1.2.3.4; rm"])) == "proceed=false")
    run("apply", tmp, "carol", None, body=edit(
        "perm", remove=["10.9.9.9", "203.0.113.50/32"], add=[{"ip": "45.1.2.3", "reason": "new row"}],
        reasons=[{"ip": "185.220.101.4", "reason": "tor exit, confirmed"}]))
    check("edit removes protected hand-added lines and adds the new row",
          (store / "perm.txt").read_text() == "185.220.101.4\n45.1.2.3\n")
    state = edl.build_state(edl.get_store(), policy)
    rows = {r["ip"]: r for r in state["feeds"]["perm"]}
    check("snapshot lists file contents with reasons",
          list(rows) == ["185.220.101.4", "45.1.2.3"] and rows["185.220.101.4"]["reason"] == "tor exit, confirmed"
          and rows["45.1.2.3"]["reason"] == "new row" and rows["45.1.2.3"]["added_by"] == "carol")
    check("snapshot marks hand-added lines untracked",
          [r["tracked"] for r in state["feeds"]["temp"]] == [False, True] and state["feeds"]["temp"][0]["reason"] == "")
    run("apply", tmp, "alice", None, body=edit("temp", reasons=[{"ip": "198.51.100.7", "reason": "legacy entry"}]))
    state = edl.build_state(edl.get_store(), policy)
    check("reason on a hand-added line adopts it without expiry",
          state["feeds"]["temp"][0] | {} == {**state["feeds"]["temp"][0], "reason": "legacy entry", "tracked": True, "expires_at": None})
    api.run_prune()
    check("adopted line is never pruned", "198.51.100.7" in temp())
    check("viewer cannot add rows to isolation",
          run("check", tmp, "alice", None, body=edit("isolation", add=[{"ip": "203.0.113.1", "reason": "x"}])) == "proceed=false")

    # Isolation directions end to end.
    run("apply", tmp, "alice", {**iso, "directions": ["outbound", "inbound"], "entries": ["203.0.113.7"]})
    run("apply", tmp, "alice", {**iso, "directions": ["inbound"], "entries": ["203.0.113.8"]})
    run("apply", tmp, "alice", {**iso, "directions": ["outbound"], "entries": ["203.0.113.9"]})
    check("inbound file holds the inbound ones", blob("isolationinbound.txt") == "198.51.100.20\n203.0.113.7\n203.0.113.8\n")
    check("outbound file holds the outbound ones", blob("isolationoutbound.txt") == "203.0.113.7\n203.0.113.9\n")
    ledger = json.loads(ledger_path.read_text())
    by_ip = {e["ip"]: e for e in ledger["entries"]}
    check("ledger records directions", by_ip["203.0.113.7"]["directions"] == ["inbound", "outbound"]
          and by_ip["203.0.113.9"]["directions"] == ["outbound"])
    check("ledger has no directions outside isolation",
          all("directions" not in e for e in ledger["entries"] if e["feed"] != "isolation"))
    state = edl.build_state(edl.get_store(), policy)
    rows = {r["ip"]: r for r in state["feeds"]["isolation"]}
    check("snapshot lists each isolation entry once, with directions",
          len(rows) == len(state["feeds"]["isolation"]) == 4
          and rows["203.0.113.7"]["directions"] == ["inbound", "outbound"] and rows["203.0.113.7"]["reason"] == "test"
          and rows["203.0.113.8"]["directions"] == ["inbound"] and rows["203.0.113.9"]["directions"] == ["outbound"])
    check("snapshot has no directions on other feeds", all("directions" not in r for r in state["feeds"]["temp"]))
    # A line put into a target file by hand: a reason adopts it where it is; removal takes it out.
    (store / "isolationoutbound.txt").write_text(blob("isolationoutbound.txt") + "203.0.113.50\n")
    run("apply", tmp, "alice", None, body=edit("isolation", reasons=[{"ip": "203.0.113.50", "reason": "legacy"}]))
    check("adopting a hand-added line keeps it in its list", "203.0.113.50" in blob("isolationoutbound.txt")
          and "203.0.113.50" not in blob("isolationinbound.txt"))
    run("apply", tmp, "alice", None, body=edit("isolation", remove=["203.0.113.8", "203.0.113.50"]))
    check("viewer removal clears both lists",
          blob("isolationinbound.txt") == "198.51.100.20\n203.0.113.7\n" and blob("isolationoutbound.txt") == "203.0.113.7\n203.0.113.9\n")
    ledger = json.loads(ledger_path.read_text())
    for e in ledger["entries"]:
        if e["ip"] == "203.0.113.7":
            e["expires_at"] = past
    ledger_path.write_text(json.dumps(ledger))
    api.run_prune()
    check("expiry clears both lists",
          blob("isolationinbound.txt") == "198.51.100.20\n" and blob("isolationoutbound.txt") == "203.0.113.9\n")

    # Audit trail: one record per request, applied or refused, newest first.
    status, out = call("GET", "/api/log")
    records = json.loads(out)["records"]
    outcomes = {r["outcome"] for r in records}
    check("log lists applied and rejected requests", status == 200 and {"applied", "rejected"} <= outcomes)
    check("log is newest first",
          [r["id"] for r in records] == sorted((r["id"] for r in records), reverse=True))
    check("log records who and what", any(r["user"] == "carol" and r["action"] == "edit" and r["feed"] == "perm" for r in records))
    check("state is served", json.loads(call("GET", "/api/state")[1])["feeds"].keys() == {"temp", "perm", "isolation"})
    check("audit records are files under the ledger folder", len(list((ledger_dir / "audit").rglob("*.json"))) == len(records))
    check("health reports storage", json.loads(call("GET", "/api/health")[1])["ok"] is True)

    # The read-only feed listener the firewall reads: feed files and nothing else.
    import threading
    import urllib.error
    import urllib.request
    from http.server import ThreadingHTTPServer
    import server
    feeds = ThreadingHTTPServer(("127.0.0.1", 0), server.FeedHandler)
    threading.Thread(target=feeds.serve_forever, daemon=True).start()

    def fetch(path, method="GET", data=None):
        req = urllib.request.Request(f"http://127.0.0.1:{feeds.server_address[1]}{path}", method=method, data=data)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            return e.code, e.read().decode()
    check("feed listener serves a feed file", fetch("/temp.txt") == (200, temp()) and fetch("/feeds/temp.txt") == (200, temp()))
    check("feed listener serves both isolation lists", fetch("/isolationoutbound.txt") == (200, blob("isolationoutbound.txt")))
    check("feed listener lists the feeds", fetch("/") == (200, "/isolationinbound.txt\n/isolationoutbound.txt\n/perm.txt\n/temp.txt\n"))
    check("feed listener answers HEAD without a body", fetch("/temp.txt", "HEAD") == (200, ""))
    check("feed listener serves nothing else", all(fetch(p)[0] == 404 for p in (
        "/edl-ledger.json", "/../ledger/edl-ledger.json", "/feeds/../ledger/edl-ledger.json", "/api/state", "/policy.json", "/index.html")))
    check("feed listener is read-only", fetch("/api/requests", "POST", b"{}")[0] == 501 and fetch("/temp.txt", "PUT", b"x")[0] == 501)
    (store / "isolationinbound.txt").unlink()
    check("an unused feed is served as an empty list", fetch("/isolationinbound.txt") == (200, ""))
    feeds.shutdown()
    feeds.server_close()

    os.environ["EDL_FILE_TEMP"] = "missing.txt"
    status, out = call("POST", "/api/requests", body={**base, "entries": ["45.155.205.233"]})
    check("missing feed file fails without creating it", status == 502 and not (store / "missing.txt").exists())
    check("failure is audited", json.loads(call("GET", "/api/log")[1])["records"][0]["outcome"] == "failed")

print("FAILED" if failures else "py: all passed")
sys.exit(1 if failures else 0)
