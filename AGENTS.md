# AGENTS.md

Read this before changing anything. It records what this project is, how it was designed, the rules that hold it together, and what has and has not been verified, so you can pick up where the previous work stopped.

## What this is

EDL Feed Console: a web console that lets security staff add IP indicators (addresses and CIDR ranges) to Palo Alto external dynamic list (EDL) feeds. An EDL feed is a plain text file, one entry per line, that a firewall fetches from a URL on a schedule. The console's job is to make adding to those files safe: every entry is validated against a never-block policy, every change is recorded, and temporary entries expire by themselves.

There are three editions of the same console, in three repositories owned by the same person. They share the page, the validator, the policy format, the feed and ledger formats and the test vectors. They differ in where they run, who the user is, and where the files live.

| Edition | Repository | Runs as | Users are identified by | Feeds stored in |
|---|---|---|---|---|
| Pages | `hdoublearp/edl-feed-console-pages` | Static page on GitHub Pages + GitHub Actions workflows | GitHub account (issue author's repository permission) | Azure Blob Storage |
| Azure | `hdoublearp/edl-feed-console-azure` | Azure Function App (Python) | Microsoft Entra ID sign-in, app roles | Azure Blob Storage |
| Local | `hdoublearp/edl-feed-console-local` | One Python program, standard library only | Optional: local administrator with TOTP, optional SAML | Local files |

**This repository is the local edition.**

## Rules that apply to all three editions

These are the invariants. Do not break them without the owner asking for it.

1. **Two validators, one truth.** The Python validator is authoritative and runs on the server side. `validate.js` mirrors it in the browser for instant feedback only. Both are tested against the same `tests/vectors.json`. Any change to validation goes into both, plus new vectors, in the same change.
2. **A request is all or nothing.** If any entry is malformed or protected, the whole request is refused and nothing is written.
3. **The never-block list lives in the policy** (`policy.json`, or the version saved from the policy editor) and is read by both the page and the server. It holds special ranges, RFC 1918, RFC 6598, public DNS resolvers, and the organization's own ranges. Ranges wider than /24 (IPv4) or /64 (IPv6) are refused (`min_prefix`).
4. **Feeds.** `temp` (expires), `perm` (never expires, needs a confirmation tick in the page), `isolation` (expires; has two `targets`, inbound and outbound, each its own file; the request must tick at least one). A feed with `ttl` and `permanent_option` (Isolation, as shipped) also accepts `ttl_hours: null`: the entry is recorded with no expiry, exactly as in `perm`, and the page asks for the same confirmation tick. A request that leaves `ttl_hours` out is still refused, and `temp` never accepts `null`. Isolation `exempt`s the organization's own ranges so internal hosts can be listed there and nowhere else. Exemption is by exact match of a protected entry's CIDR, not by containment.
5. **The ledger** (`edl-ledger.json`) records every entry: who, when, reason, expiry, originating request and, for Isolation, directions. Expiry is driven by the ledger, never by parsing the feed file.
6. **Hand-added lines are respected.** A line someone put in a feed file by hand has no ledger record: it shows as `manual` in the viewer, is never removed by expiry, and can be removed in the viewer even if it is a protected address. Giving it a reason in the viewer adopts it with no expiry.
7. **Missing feed files.** The local edition creates every feed file that is missing, empty, when the server starts: Temporary, Permanent and both Isolation lists (`create_feed_files` in `server.py`). A request never creates Temporary or Permanent (`must_exist`). The Azure and Pages editions create any missing feed blob empty when it is needed; a mistyped blob name there creates a new blob instead of failing. No edition ever replaces a feed file that exists.
8. **Writes are read-modify-write guarded by a version check** (blob ETag or file hash) and retried, so concurrent requests never lose entries.
9. **Request bodies are untrusted input.** They are parsed as JSON and validated field by field; they are never interpolated into a shell or a path.
10. **The page has a strict Content-Security-Policy**: no inline scripts or styles, same-origin connections only. New UI must work inside it (no inline `style=`, no inline handlers, build DOM with `textContent`, never `innerHTML` with data).
11. **Removing an entry is always allowed; adding one is always validated.** Viewer removals skip the never-block check; viewer additions do not. Rows cannot be added to Isolation from the viewer because they would have no direction.

## The page

`index.html`, `app.js`, `app.css`, `theme.js`, `validate.js`. No framework, no build step, no dependencies.

- Two views switched from the header: **Overview** (the main page: tiles, feeds table, live activity, server, sessions) and **Blocking** (everything below). Cards animate in when the view changes.
- Policy pill in the header: shows the active version; for someone who may edit, hovering turns it into the way in to the policy editor.
- Request form: feed, duration, category, source, ticket, reason, a textarea of indicators. Pasted text is tokenized and de-fanged (`[.]`, `(.)`, `[dot]`, `[:]`).
- Live results list under the textarea: accepted, rejected with the reason, duplicates.
- Never-block policy panel: every protected entry as a chip, grouped. Chips exempt for the selected feed are green (`chip--exempt`). **A chip glows red (`chip--hit`) while an entered indicator is refused because of it**: `validate()` returns `match` (the policy entry's `cidr`) on a `protected` failure and `runValidation()` toggles the class.
- IOC viewer dialog: one tab per feed, editable table, filter, CSV download, Save sends one `edit` request.
- Purge stale: runs expiry now. Light/dark theme follows the system, with a toggle remembered in `localStorage`.

When you change the page, change it in all three repositories unless the change is edition-specific. `validate.js` and `tests/vectors.json` logic must stay identical across editions (the vectors differ only in which placeholder organization ranges they use).

## Placeholders, and what must never be committed

These repositories are public and were prepared for sharing. They contain no real organization names, tenant or subscription IDs, storage account names, host names, people, or address ranges, and they must stay that way.

- Placeholder naming scheme for Azure resources: `edl-console-rg` (resource group), `edl-console-nsp` (network security perimeter), `edl-console-nsp-profile`, `edl-console-identity`, `<SUBSCRIPTION_ID>`, `YOUR-ORG/edl-console`.
- Organization ranges in `policy.json` are placeholders: the documentation ranges `198.51.100.0/24` and `203.0.113.0/24`. The tests use these addresses.
- Never commit a data folder, a ledger, an audit record, a feed with real indicators, a token, a certificate or a key. If the owner gives you real values to test with, keep them out of the repository.
- Commits are authored as `hdoublearp` with that account's GitHub noreply address. Do not put a personal or work email in history.
- License: MIT, copyright `hdoublearp`.

## How to work here

- Run the tests before and after every change (commands below). Add a test for anything you add.
- Prefer verifying in a real browser over reasoning about the page. Say plainly what you could not verify.
- Keep the README accurate in the same change. The READMEs are written for someone setting the console up cold: plain sentences, exact commands, no internal shorthand.
- Do not add dependencies or a build step to the page.
- Commit and push only when the owner asks.

## This edition: local Python program

### Layout

| Path | Contents |
|---|---|
| `server.py` | The program. Console listener, read-only feed listener, expiry timer, feed refresh timer, command-line options. |
| `edl/core.py` | Validation, feed files (`FileStore`), ledger, expiry. |
| `edl/api.py` | `handle(method, path, headers, body, client)`: host and origin checks, sign-in gating, routes, audit. |
| `edl/live.py` | In-memory record of recent requests, addresses and users for the Overview. |
| `edl/metrics.py` | Feed statistics; the stored 15-minute samples and fetch totals. |
| `edl/policy_edit.py` | Checks a policy sent by the editor, saves it as the next version, keeps history. |
| `edl/sources.py` | Feed aggregator and BGP ASN feeds: settings file, fetching, registry parsing, screening, `run_due()`. |
| `edl/auth.py` | Sign-in settings file, password hashing, TOTP, QR code generator, sessions, first-run setup. Standard library only. |
| `edl/saml.py` | SAML 2.0 service provider. Needs the optional `signxml` package. |
| `policy.json` | Never-block policy and feeds. |
| `web/` | The page (`index.html`, `app.js`), the sign-in page (`login.html`, `auth.js`), shared `app.css`, `theme.js`, `validate.js`. |
| `requirements-saml.txt` | The one optional dependency. |
| `Dockerfile`, `docker-compose.yml`, `.env.example`, `.dockerignore` | The container. See "Container" below. |
| `tests/` | `test_edl.py`, `test_auth.py`, `test_sources.py`, `test_console.py`, `test_validate.js`, `vectors.json`. |

### Hard constraints

- **Standard library only**, Python 3.9 or later. The single exception is `signxml` for SAML, which stays optional: without it everything else must work and the SAML dialog must say what to install. Do not add another dependency without the owner asking.
- The reference machine's Python is 3.9 linked against LibreSSL, where `hashlib.scrypt` does not exist. That is why passwords use PBKDF2. Do not use `scrypt`, `match` statements, or anything newer than 3.9.

### Two listeners

| Listener | Default | Purpose |
|---|---|---|
| Console | `127.0.0.1:8766` | The page and its API. Everything that can change something. Optional HTTPS with `--cert`/`--key`. |
| EDL feeds | `0.0.0.0:8767` | Read-only. `GET /<feed file>` and `GET /` (list). Serves only files named by `policy.json`, imported feeds and ASN feeds; an unused feed is served as an empty list. Optional HTTPS with `--feeds-cert`/`--feeds-key`; `--feeds-port 0` turns it off. |

The feed listener exists so a firewall can fetch the EDLs without being able to reach the console. Never add a write path, the ledger, or the API to it.

### Container

- The image runs `server.py --host 0.0.0.0 --allow-remote-setup` as uid 10001 with `EDL_DATA_DIR=/data`; Compose adds `--port`, `--feeds-port=8767` and `--user`, mounts the `edl-data` volume at `/data`, makes the root file system read-only and drops all capabilities.
- **The console port inside the container equals the published port** (`EDL_PORT` in both places). The Host allow-list compares the port in the address the browser used, so mapping to a different inner port would get every request refused. The feed listener has no such check and always listens on 8767 inside.
- **`--allow-remote-setup`** (sets `EDL_REMOTE_SETUP=1`, read by `api.is_local`) makes every client count as local for first-run setup. It exists only because a browser reaches a container through Docker's network and never from loopback. It is safe only while the console port is published to the host's loopback, which the Compose file does. Do not turn it on anywhere else, and do not make it the default.
- A policy saved before `permanent_option` existed has no such key. `core.inherit_feed_options` fills it in from the shipped `policy.json` when the policy loads, so existing data folders and volumes gain the option without editing.
- The image needs no packages unless built with `INSTALL_SAML=true`. Keep it that way: no build tools, no extra layers.

### Storage

Everything is under the data folder (`./data`, or `--data`, or `EDL_DATA_DIR`): `feeds/*.txt`, `ledger/edl-ledger.json`, `ledger/audit/<year>/<month>/<id>.json`, `auth/auth.json`, and for the aggregator and ASN feeds `imported/*.txt`, `asn/as<number>.txt`, `sources/sources.json`, `cache/`, and `policy/policy.json`, `policy/history/`, `metrics/feeds.json`. `FileStore` writes atomically (temp file named with the process ID, then `os.replace`) under a lock, and a write fails with `Conflict` if the file changed since it was read. Feed file names: `temporary.txt`, `permanent.txt`, otherwise `<feed><target>.txt`; `EDL_FILE_<FEED>[_<TARGET>]` overrides. Every feed file, including each Isolation list, is created empty at start if missing. Expiry runs at start and every 60 seconds (`--prune-seconds`).

### Overview: live requests, sessions, stored feed metrics

The main view. Three modules, each with one job:

- **`edl/live.py`** is memory only and deliberately tiny: a `deque(maxlen=250)` of request tuples, request counts in 5-second buckets (5 minutes kept), and dictionaries of recently seen addresses and users capped at 512 and trimmed by age. `record()` is called once per request: by `api.handle()` for the console and by `FeedHandler` in `server.py` for the feed listener. `/api/live` and `/api/overview` are in `QUIET` and never recorded, so the page's own polling does not fill the list. Paths are cut to 120 characters and stripped of control characters before they are kept. The owner asked for this not to be saved and not to cost more than a nominal amount: do not persist it, do not make the queues unbounded.
- **`edl/metrics.py`** is the stored part. `feed_stats()` builds one record per feed file from `core.build_state()` (entries, `pending` = expiry still to come, `expiring_24h`, `expired` = due but not yet pruned, `untracked` = hand-added) plus the imported and ASN feeds from `sources.listing()`. `sample()` runs on the expiry timer and, every 15 minutes, appends `[epoch, {file: count}]` to `metrics/feeds.json` (672 samples, one week) and folds in the per-feed fetch counts that `live` has not stored yet. `trends()` thins the samples to about 56 points per feed.
- **`api.py`** assembles `/api/overview` (`metrics.overview()` cached for 3 seconds, `server_view()`, `live_view()`) and `/api/live?since=<seq>`. `handle()` is now a thin wrapper: it splits the query string off the path, calls `_handle()`, and records the request. `server.py` passes the path with its query.
- **Sessions:** with sign-in on, `auth.sessions()` (never the tokens). With sign-in off, the count is addresses that used the console in the last 5 minutes.
- **Page:** `startOverview()` polls `/api/overview` every 10 seconds and `/api/live?since=` every 2, only while the view is shown and `document.hidden` is false. New rows are inserted at the top (100 kept in the DOM). The sparkline and rate bars are SVG built with attributes only, to stay inside the Content-Security-Policy.
- `server_view()` returns `fetch_stats` (is there a feed listener whose fetches we can count) and `feed_link`; the page hides the fetch columns when `fetch_stats` is false. The cloud editions use this, since their feeds are served by something the console cannot see.

### Views and animation

`<main>` holds two `.view.layout` containers, `viewOverview` and `viewBlocking`; `showView()` hides one and shows the other, sets `aria-current` on the header's `.btn--nav` buttons, and keeps `#overview` / `#blocking` in the address. The entrance animation is pure CSS: `.view .card { animation: card-in … both }` with a staggered delay per card. Un-hiding a view restarts it, so there is no animation code in `app.js`. `prefers-reduced-motion` switches it off through the existing global rule. Dialogs (viewer, aggregator, ASN, log, policy editor) are not views.

### Policy editor and versions (`edl/policy_edit.py`)

- The active policy is `policy/policy.json` in the data folder if it exists, otherwise the shipped `policy.json`. `core.Policy.load()` decides, on every request, so a save takes effect at once on both listeners. An unreadable saved policy falls back to the shipped one and logs it.
- `check(new, current)` rebuilds the policy field by field from what the editor sent, starting from a copy of the current one: anything the editor does not offer cannot be changed. **Which feeds exist, whether they expire, and their targets are taken from the current policy**, never from the request, because feed files and the ledger are keyed by feed id. An `exempt` entry must be exactly a never-block entry. The cleaned policy must construct a `core.Policy`.
- `save()` refuses if `base_version` is not the current version (someone else saved), writes version N+1 with `updated_at` / `updated_by`, and keeps both the replaced version and the new one under `policy/history/v<6 digits>.json`. The first save therefore archives the shipped policy as version 1.
- Who may save: `api.can_edit_policy()`, which is `role == "admin"`: the local administrator, or the single operator when sign-in is off. SAML users are `operator` and get 403. `/api/me` reports it as `can.policy`.
- Routes: `GET /api/policy` (policy, `can_edit`, history), `GET /api/policy?version=N`, `POST /api/policy` `{base_version, policy}` (body limit `MAX_POLICY_BODY`, audited as `policy-save` whether applied, rejected or denied). `GET /policy.json` serves the active policy.
- Page: the header pill is a `<button>`; for someone who may edit it gets `status--edit`, and CSS swaps its text for "Edit policy vN" on hover or focus. **The editor shows no JSON or markup**: one table per part of the policy (`PTABS`), a small form for the limits, and a Versions tab. `applyPolicy()` is the single place that puts a policy on the page (validator, pill, dropdowns, never-block chips); `enhanceSelect()` can be called again and replaces its earlier dropdown. Accent color `--pol` (pink).
- `validate.js` and the vectors are untouched by this: the policy's shape is the same, only where it is loaded from changed.

### Feed aggregator and BGP ASN feeds (`edl/sources.py`)

Two kinds of feed the server keeps up to date by itself. Local edition only; the Pages and Azure editions do not have them.

- **Imported feeds** (button **Feed aggregator**, violet): `{name, url, interval minutes}`; fetched when `interval` has passed since `last_run`; written to `imported/<name>.txt`.
- **ASN feeds** (button **BGP ASN**, lime): written to `asn/as<number>.txt`; rebuilt daily at `asn_time` (HH:MM, the server's local clock, default `00:00`), also when the server starts after missing that time, and for a newly added AS number.
- Settings and last results are one file, `sources/sources.json`, changed only through `sources.change()` (read-modify-write with retry). Registry files are cached in `cache/`.
- `api.feed_files()` merges these into the feed list, so the feed listener and the console's `/feeds/<file>` serve them. The console's own feed names win a clash; `add_import` refuses clashing names and anything shaped like `as<digits>`.

How it runs:

- **No fetching on a request thread.** `POST /api/sources` (actions `import-add`, `import-remove`, `import-refresh`, `asn-add`, `asn-remove`, `asn-refresh`, `asn-time`) only edits `sources.json`, audits the change, and sets `sources.wake`. The `refresh_forever` thread in `server.py` calls `sources.run_due()` every 20 seconds or when woken. `_run_lock` keeps passes from overlapping. The page polls `GET /api/sources` every 4 seconds while a dialog is open; `busy` in the listing drives the "Updating" pill.
- **ASN data source:** the five regional registries' `delegated-extended` files. `read_registry()` makes two passes: AS records give `(registry, opaque ID)` pairs, then every `allocated`/`assigned` IPv4/IPv6 record with one of those pairs is collected. Details that matter: an AS record can cover a range (`start|count`); an IPv4 record is a start address and a count that is not always one CIDR (`summarize_address_range`); opaque IDs are only unique within one registry. The owner asked for registry data ("ARIN/IANA feed file"), not routing data; the page and README say plainly what that leaves out. Do not swap in a BGP source unprompted.
- **Mirrors:** each entry in `REGISTRIES` is the registry's own address followed by copies other registries mirror, tried in order. This exists because `ftp.ripe.net` refused connections from the development machine. A failed download falls back to the cached copy; with no copy, that registry's ASN feeds keep their contents and record the error. An AS number no registry lists gets an empty feed and a reason.
- **Screening (`screen()`):** these feeds are checked against the never-block list and the IPv6 switch only. `min_prefix` deliberately does not apply (registry blocks and published lists are wider than /24). Each source has a `screen` flag, on by default, that the user can turn off. Do not route these entries through `Policy.validate()`.
- **A failed or unusable import keeps the last good file.** Lines present but none parseable is treated as failure (probably an error page); a list with only comments is a valid empty update.
- **Fetch restrictions (`check_destination`)**: http/https only, no credentials in the address, and no loopback, link-local, unspecified or multicast destination, checked again on every redirect. Private networks are allowed on purpose. `--allow-local-sources` (`EDL_SOURCES_ALLOW_LOCAL=1`) lifts it. The check resolves the name before `urllib` does, so a DNS answer that changes between the two is not caught; accepted for a local tool.
- **Colors:** `--agg` (violet) and `--asn` (lime) in `app.css`, with light-theme values. `.dialog--agg` and `.dialog--asn` redefine `--primary` and friends, so every control inside takes the feature's color. Keep new features on their own accent the same way.
- Tests replace `sources.http_get`; nothing in `tests/test_sources.py` touches the network.

### Sign-in

`auth.json` has no `mode` until the first-run choice is made. Then `mode` is `none` or `local`.

- **Before the choice:** only `/login`, its assets and the setup calls answer. Setup calls are accepted only from a loopback client address.
- **`none`:** no sign-in. Requests are recorded under `--user` / `EDL_USER` / the OS account. An administrator can be added later from the machine itself (`/login?setup`).
- **`local`:** a session is required. Sources of a session:
  - Local administrator: user name, password, and a TOTP code, checked together; the answer never says which was wrong. Passwords: PBKDF2-HMAC-SHA256, 600,000 rounds, 16-byte random salt, constant-time compare, and a dummy hash is checked for unknown names. TOTP: RFC 6238, SHA-1, 6 digits, 30 seconds, one step either side, and a step can be used once (`totp_last_step`). Five failures lock sign-in for 60 seconds.
  - SAML: role `operator`. Operators can view and change feeds; only the local administrator (role `admin`) can read or change the SAML settings.
- **Enrolment:** `setup_begin` validates the name and password and returns a secret, the `otpauth://` address and a QR matrix; nothing is written until `setup_finish` proves a code. The QR generator in `auth.py` is hand-written (byte mode, level L, versions 1 to 6, at most 134 bytes); the user name is limited to 32 safe characters so the address always fits.
- **Sessions:** in memory, 8 hours, cookie `edl_session` with `HttpOnly`, `SameSite=Lax` (Lax, not Strict, because the SAML answer arrives as a cross-site POST followed by a redirect), `Secure` when the console is served over HTTPS.
- **Recovery:** `python3 server.py --reset-auth` deletes `auth.json`.
- The TOTP secret is stored in the clear in `auth.json` (mode 0600) because the server must compute codes from it.

### SAML, and why it is written the way it is

Checking an XML signature safely cannot be hand-rolled, so `saml.py` uses `signxml` and is strict about what it trusts:

- The signature must verify against a certificate saved in the settings. A certificate inside the message is ignored. Only RSA and ECDSA with SHA-256 or stronger are accepted.
- It looks for a signature on the Response, then on the Assertion directly inside it, and **reads every value from the element `signxml` returns as signed**, never from the document as received. This is what defeats signature-wrapping; `tests/test_auth.py` has two wrapping forgeries that must keep failing.
- The assertion must: come from the configured issuer; name this console as audience; have a bearer confirmation addressed to this console's ACS URL; be inside its validity window (120 seconds of clock skew); answer an AuthnRequest this server issued in the last 10 minutes (`InResponseTo`); and not have been seen before.
- SP-initiated only, HTTP-Redirect out and HTTP-POST back. Not supported, on purpose: IdP-initiated sign-in, encrypted assertions, single logout, signed AuthnRequests.
- `/saml/acs` is the one POST that does not require the console header, because the identity provider's page posts it. Its request-size limit is higher than the API's.
- The console address saved in the SAML settings is added to the accepted `Host` names.

### Request checks in `api.handle()`

- `Host` must be one the server was started for (`localhost`, `127.0.0.1`, `[::1]`, `--host`, `--allow-host`, or the SAML console address). This blocks DNS rebinding.
- State-changing calls need `X-EDL-Console: 1`, a JSON content type, and an `Origin` equal to `Host`.
- `is_local(client)` decides whether first-run setup is offered. Behind a same-machine reverse proxy every client looks local; the README warns about it.

### Tests

```bash
python3 tests/test_edl.py
```

```bash
python3 tests/test_auth.py
```

```bash
python3 tests/test_sources.py
```

```bash
python3 tests/test_console.py
```

```bash
node tests/test_validate.js
```

`test_edl.py` skips sign-in (`auth.setup_skip()`) and prints one expected traceback. `test_auth.py` covers setup, hashing, TOTP against the RFC vectors, lockout, sessions and, when `signxml` is importable, SAML against a test identity provider it builds with a throwaway key. To run the SAML part, use an environment with `pip install -r requirements-saml.txt`. Its log lines about refused sign-ins are expected. `test_sources.py` covers the aggregator and ASN feeds with a fake fetcher and two small registry files; its log lines about failed fetches are expected. `test_console.py` covers the overview figures, the live record's limits, the stored metrics and the policy editor's checks, versions and permissions; it prints one expected traceback.

### What has and has not been verified

- Verified: all three test suites, with and without `signxml`; QR codes of every supported size decoded by an independent reader; in a browser: first-open choice, administrator creation and enrolment, sign-in, wrong-password refusal, saving SAML settings, sign-out, the single sign-on button, adding indicators, the viewer, expiry, and the feed listener over HTTP and HTTPS.
- Verified for the overview and policy editor: `test_console.py`; in a browser, the Overview with real entries and feed fetches (tiles, feeds table, live rows from both listeners, server and session cards), switching to Blocking with the cards animating, opening the editor from the header pill, a refused save (host bits) with its message, a save to version 2 with the pill, the form's validation and the never-block chips following at once, loading version 1 back and saving it as version 3, both themes. Not verified: the pill's hover state with a real pointer (the CSS rule was checked, the click path was exercised), the trend column with more than a few minutes of samples, and the editor as a SAML operator in a browser (the 403 is unit-tested).
- Verified for the aggregator and ASN feeds: `test_sources.py`; in a browser, importing a list from a local test server, following three AS numbers built from the real registry files (ARIN directly, RIPE NCC through a mirror), setting the daily time, rebuild, removal, the request log entries, both themes, and the files on the feed listener. Not verified: the daily rebuild firing at its set time on a long-running server (the due-time logic is unit-tested), and the aggregator against a large public list.
- Verified for permanent Isolation: `test_edl.py`; in a browser, Permanent offered for Isolation only, the confirmation tick, the review and result dialogs, the ledger row with no expiry.
- Container: **not built or run**; Docker was not available where this was written. Checked instead: the Compose file parses, and the image's exact command line was run directly with Python, where first-run setup was offered to a non-loopback client and the health check's request succeeded. Not verified: the image build, the non-root user writing to a fresh volume, the read-only file system, the health check inside the container, SAML in the image.
- Not verified: SAML against a real identity provider (Entra ID, Okta, Google); the full single sign-on round trip in a browser; the console's own HTTPS option (`--cert`/`--key`); behaviour when the identity provider's certificate has expired; a real firewall fetching the feeds.
- Known limitation: TLS handshakes happen on the accepting thread of Python's `ThreadingHTTPServer`, so one stalled client can delay others. Acceptable for a local tool; put a real web server in front for anything more.

## Ideas that were considered and left out

Do not add these unprompted; ask first.

- Persisting the live request list or session history (the owner asked for memory only).
- Adding or removing feeds from the policy editor (feed files and the ledger are keyed by feed id).
- Per-user accounts or role management inside the local edition (it has one administrator plus SAML operators by design).
- Restricting SAML sign-in by group or attribute inside the console (assignment at the identity provider does this).
- A password on the local feed listener (firewalls can use one, but it was not asked for).
- Creating Azure storage, perimeters or Log Analytics workspaces from the templates and guides (they assume existing ones).
