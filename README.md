# EDL Feed Console (local)

A web console for adding IP indicators to Palo Alto external dynamic list (EDL) feeds, run as a single Python program on your own machine. The feeds, the ledger and the audit log are plain files in a local folder, and the same program serves the feed files to the firewall. There is no cloud service and nothing to install beyond Python. Sign-in is optional: on first open you choose between no sign-in and a local administrator with a password and one-time codes, and SAML single sign-on can be added from the console afterwards.

It is the same console as the [GitHub Pages](https://github.com/hdoublearp/edl-feed-console-pages) and [Azure](https://github.com/hdoublearp/edl-feed-console-azure) editions, with the same validation rules and feed format. The console itself is reachable only from the machine it runs on; the feed files are served read-only on a second port for the firewall.

## Quick start

You need Python 3.9 or later. There are no packages to install.

```bash
python3 server.py
```

Then open http://localhost:8766. The first time, the console asks how people should get in; see [Sign-in](#sign-in). The EDLs are served at `http://<this machine's address>:8767/`, for example `http://192.0.2.10:8767/temporary.txt`. Stop the server with Ctrl+C. Everything it stores is in the `data` folder next to `server.py`.

The feed port listens on every network interface, so your operating system's firewall may ask whether to allow incoming connections the first time.

## Sign-in

### First open

The first time the console is opened it asks you to choose. This choice can only be made from a browser on the machine the console runs on.

- **Create administrator.** Pick a user name and a password of 12 characters or more, then scan the QR code with an authenticator app (Microsoft Authenticator, Google Authenticator, 1Password and others) and enter the 6-digit code it shows. The key is also shown as text for apps that cannot scan. Nothing is saved until the code has been checked. You are then taken to the sign-in page.
- **Skip for now.** The console runs without sign-in, as described under [Security notes](#security-notes). To add an administrator later, use **Add sign-in** next to your name in the header, again from the machine the console runs on.

### Every later open

The sign-in page asks for the administrator's user name, password and a current 6-digit code. If single sign-on has been set up, it also offers **Sign in with single sign-on**; if not, a tick box takes the administrator straight to the single sign-on settings after signing in.

- A code can be used once. After five failed attempts sign-in is locked for 60 seconds.
- A session lasts 8 hours, or until **Sign out**, or until the server stops.
- Requests are recorded in the ledger and audit log under the name of whoever is signed in.

### SAML single sign-on

SAML needs one extra package on the machine the console runs on, because checking a signed SAML answer safely is not something the standard library can do:

```bash
python3 -m pip install -r requirements-saml.txt
```

Then sign in as the administrator and open **Single sign-on** in the header:

1. Check **Address people open the console at**, for example `https://edl.example.org:8766`. The dialog shows the **Entity ID** and **Reply URL (ACS)** that follow from it.
2. At your identity provider (Microsoft Entra ID, Okta, Google Workspace and others), register the console as a SAML application using that Entity ID and Reply URL, and assign the people who should have access.
3. Back in the dialog, paste the identity provider's metadata XML, or fill in its entity ID, sign-on URL and signing certificate by hand.
4. Tick **Offer single sign-on on the sign-in page** and save.

Things to know:

- Everyone the identity provider signs in can view and change the feeds. Who that is, is decided at the identity provider by who is assigned to the application. Only the local administrator can change the sign-in settings.
- People are recorded under the NameID the identity provider sends, or under an attribute you name in the dialog (for example an email attribute).
- The local administrator keeps working when the identity provider is unavailable.
- Sign-in has to start from the console's sign-in page. Starting from the identity provider's app launcher, encrypted assertions and single logout are not supported.
- For people on other machines to sign in, the console has to listen beyond this machine and should use HTTPS:

```bash
python3 server.py --host 0.0.0.0 --cert console-cert.pem --key console-key.pem
```

### Losing access

If the password or the authenticator app is lost, stop the server and run:

```bash
python3 server.py --reset-auth
```

This removes the administrator and the single sign-on settings, and nothing else. The next start offers the first-open choice again.

### What is stored

Sign-in settings are in `data/auth/auth.json`, readable only by the account that runs the server. The password is stored only as a salted hash (PBKDF2-HMAC-SHA256, 600,000 rounds, a random 16-byte salt). The authenticator key has to be stored as it is, because the server needs it to check codes, so protect that file like a password. Sessions are kept in memory only.

## Feeds

| Feed | File (in `data/feeds/`) | Expiry | Notes |
|---|---|---|---|
| Temporary IOC | `temporary.txt` | Chosen duration, 1 hour to 90 days | Created empty on first start. |
| Permanent IOC | `permanent.txt` | Never | Created empty on first start. Needs a confirmation tick. |
| Isolation | `isolationinbound.txt`, `isolationoutbound.txt` | Chosen duration | Each request must tick Inbound, Outbound or both. The organization's own ranges are allowed here and in no other feed. Each file is created by the first request that uses it. |

Each feed file is a plain list, one address or CIDR range per line, in the format a Palo Alto EDL of type IP List reads.

The never-block list (RFC 1918, RFC 6598, the organization's own ranges, public DNS resolvers, 0.0.0.0 and other special ranges) is in `policy.json`. A request containing any protected or malformed entry is refused as a whole and nothing is written. So is any range wider than /24 for IPv4 or /64 for IPv6.

`policy.json` ships with two example organization ranges, `198.51.100.0/24` and `203.0.113.0/24`. Replace them with your own under `protected`, and in the Isolation feed's `exempt` list.

## Feed aggregator and BGP ASN feeds

Besides the feeds people add to, the console can keep two more kinds of feed up to date by itself. Both are opened from the header, next to **IOC viewer**, and both are served by the feed listener like every other EDL.

### Feed aggregator

Imports a list published somewhere else, such as a threat-intelligence block list, and serves the console's copy of it. The firewall only ever talks to this machine, and keeps getting the last good copy if the source is down.

1. Select **Feed aggregator**.
2. Enter a name (lower-case letters, digits and hyphens). It becomes the file name: `my-feed` is served as `my-feed.txt`.
3. Enter the address of the list (`http://` or `https://`) and choose how often to fetch it, from every 5 minutes to every 7 days.
4. Select **Import**. The first fetch starts straight away.

From each line the console keeps the first thing that is an IP address, a CIDR range or an `a-b` range, and ignores the rest of the line and `#`, `;` and `//` comments. Duplicates are dropped. The table shows how many entries each feed has, how many lines were left out and why (hover over the number), when it was last fetched, and the error if the last fetch failed. **↻** fetches now, **⧉** copies the address the firewall should fetch, **✕** stops importing and deletes the file.

If a fetch fails, or the answer contains nothing that looks like an address (a sign-in page, for example), the previous list stays in place and the fetch is tried again at the next interval.

### BGP ASN

Builds a feed of the address blocks registered to the organization that holds an AS number, and rebuilds it every day.

1. Select **BGP ASN**.
2. Enter the AS number (`AS64500` or `64500`), optionally a note, and select **Follow**.
3. The feed is served as `as64500.txt`. It is empty until the first build finishes, which takes a minute or two the first time because the registry files have to be downloaded.

The daily rebuild runs at midnight by the clock of the machine the console runs on. Change the time next to **Rebuild daily at** and select **Set time**. **Rebuild all now** downloads the registry files again and rebuilds every ASN feed. If the server was not running at the set time, it rebuilds when it next starts.

The data comes from the `delegated-extended` statistics files the five regional internet registries (ARIN, RIPE NCC, APNIC, LACNIC and AFRINIC) publish every day. Each record in them carries an ID for the organization that holds it; an ASN feed is every IPv4 and IPv6 block with the same ID as the AS number. About 45 MB is downloaded per rebuild and kept in `data/cache/`. If a registry's own server cannot be reached, the copy another registry mirrors is used; if none can, the feeds for that registry's AS numbers keep their previous contents and show the error.

> [!NOTE]
> This is registration data, not the routing table. A feed does not include blocks the organization holds under a different registry account, or blocks it announces that are registered to someone else, and it does include blocks the organization holds but does not announce from that AS number.

### The never-block policy

Both dialogs have a tick box, on by default: **Leave out anything that touches the never-block policy**. With it on, any entry that overlaps a protected range in `policy.json` is left out of the feed and counted under **Left out**. IPv6 entries are left out if `allow_ipv6` is off.

The limit on how wide a range may be (`min_prefix`) does not apply to these feeds, because published lists and registry blocks are routinely wider than /24. Untick the box only for a feed you will not use to block, such as a feed of your own organization's AS number.

### Where the fetcher will not go

The aggregator refuses addresses on the machine it runs on (`localhost`, `127.0.0.1`) and link-local addresses (`169.254.0.0/16`, where cloud metadata services are), including after a redirect, so it cannot be used to read services only this machine can reach. Addresses on private networks are allowed. Start the server with `--allow-local-sources` to lift the restriction. Addresses with a user name or password in them are not accepted.

Every import, removal and change of time is recorded in the request log. Automatic fetches are written to the server's output, not the log.

## Using the console

- **Add indicators:** choose the feed and block duration, enter the indicators and a reason, select **Review & submit**, then **Submit**. Accepted entries are appended to the end of the feed file.
- **IOC viewer:** a table for each feed with indicator, reason, expiry, who added it, when, and the originating request. It can be filtered and downloaded as CSV. It is editable: change a reason, remove a row or add a row, then select **Save**. Added rows go through the same validation as the request form. Isolation entries are added from the request form, where the direction is chosen.
- **Feed aggregator** and **BGP ASN:** feeds the console keeps up to date by itself. See [Feed aggregator and BGP ASN feeds](#feed-aggregator-and-bgp-asn-feeds).
- **Purge stale:** removes entries that have already expired, immediately.
- **Request log:** the latest 50 requests, including refused ones.
- **Theme:** the console follows the system light or dark setting; the button at the right of the header switches it.

## Where everything is stored

All of it is under the data folder (`./data` unless you pass `--data`):

| Path | Contents |
|---|---|
| `feeds/*.txt` | The feed files. |
| `imported/*.txt` | Feeds the aggregator imports. |
| `asn/as<number>.txt` | BGP ASN feeds. |
| `sources/sources.json` | The imported feeds and AS numbers, with the result of their last update. |
| `cache/` | The registry files ASN feeds are built from. Safe to delete. |
| `ledger/edl-ledger.json` | Every entry with who added it, when, the reason, its expiry and, for Isolation, its directions. |
| `ledger/audit/<year>/<month>/<request id>.json` | One record per request, including refused and failed ones. |
| `auth/auth.json` | Sign-in settings, if you set sign-in up. See [What is stored](#what-is-stored). |

Files are replaced atomically, so a reader never sees a half-written feed. To back the console up, copy the data folder. To start over, stop the server and delete it.

You can edit a feed file by hand. Lines added that way appear in the viewer marked `manual`, are still checked for duplicates, and are never removed by expiry, because they have no ledger record. Giving such a line a reason in the viewer starts tracking it, with no expiry.

## Expiry

Entries in Temporary IOC and Isolation are removed once their block duration has passed. The server checks every 60 seconds while it is running, and once at start, so entries that expired while it was stopped are removed as soon as it starts again. Permanent entries and lines added by hand are never removed by it.

## Options

```bash
python3 server.py --port 9000 --feeds-port 9001 --data ~/edl-data --user alice
```

| Option | Default | Use |
|---|---|---|
| `--port` | `8766` | Port to listen on. |
| `--data` | `./data` | Folder for the feeds, ledger and audit log. Also read from `EDL_DATA_DIR`. |
| `--user` | The account running the server | The name requests are recorded under when sign-in is off. Also read from `EDL_USER`. |
| `--prune-seconds` | `60` | How often expired entries are removed. |
| `--feeds-port` | `8767` | Port the EDLs are served on. `0` turns the feed listener off. |
| `--feeds-host` | `0.0.0.0` | Address the feed listener uses. The default is every network interface. |
| `--feeds-cert`, `--feeds-key` | none | Certificate and private key (PEM) to serve the EDLs over HTTPS. |
| `--host` | `127.0.0.1` | Address the console listens on. See the security notes before changing it. |
| `--cert`, `--key` | none | Certificate and private key (PEM) to serve the console over HTTPS. |
| `--allow-local-sources` | off | Let the feed aggregator fetch from this machine and link-local addresses. |
| `--asn-registry` | The five registries | Address of a registry statistics file to build ASN feeds from, instead of the built-in ones. Repeatable. `URL\|MIRROR` tries the mirror when the first address fails. |
| `--reset-auth` | | Remove the administrator and single sign-on settings, then exit. |
| `--allow-host` | none | An extra host name the console may be opened as (repeatable). |
| `--verbose` | off | Log every HTTP request. |

A feed's file name can be changed with an environment variable named `EDL_FILE_<FEED>` or `EDL_FILE_<FEED>_<TARGET>`, for example `EDL_FILE_TEMP=blocklist.txt` or `EDL_FILE_ISOLATION_INBOUND=iso-in.txt`.

## Serving the EDLs

The server has two listeners:

| Listener | Default | Reachable from | Can do |
|---|---|---|---|
| Console | `127.0.0.1:8766` | This machine only | Everything: view, add, edit, purge. |
| EDL feeds | `0.0.0.0:8767` | The network | Read the feed files. Nothing else. |

The feed listener answers `GET /<file name>` with the feed as plain text, one entry per line, and `GET /` with the list of feed files. It serves only the feeds named in `policy.json`, the imported feeds and the ASN feeds: not the ledger, the audit log, the console or its API, and it accepts no changes. A feed that has not been used yet is served as an empty list.

On the firewall, create an External Dynamic List of type **IP List** for each feed, with the source set to its URL:

| Feed | Source |
|---|---|
| Temporary IOC | `http://<this machine's address>:8767/temporary.txt` |
| Permanent IOC | `http://<this machine's address>:8767/permanent.txt` |
| Isolation, inbound | `http://<this machine's address>:8767/isolationinbound.txt` |
| Isolation, outbound | `http://<this machine's address>:8767/isolationoutbound.txt` |

The firewall fetches each list on the schedule set on the EDL object, so a change in the console reaches the firewall at its next fetch. The server has to be running for the firewall to fetch; while it is stopped, the firewall keeps the last list it read.

To serve the feeds over HTTPS, pass a certificate and key in PEM format, and use `https://` in the source URLs. The firewall needs a certificate profile that trusts it:

```bash
python3 server.py --feeds-cert feeds-cert.pem --feeds-key feeds-key.pem
```

To limit the feed listener to one interface, pass that interface's address with `--feeds-host`. `--feeds-host 127.0.0.1` keeps the feeds on this machine, and `--feeds-port 0` turns the listener off. The feeds are also available on the console port at `/feeds/<file name>`, for checking from this machine.

## Security notes

- **The feeds are readable by anyone who can reach the feed port.** There is no password on them. They hold only addresses, with no names or reasons. Limit who can reach the port with `--feeds-host` or your network's own controls if the lists themselves are sensitive.
- **Without sign-in.** If you skipped sign-in, anyone who can reach the console's port can change the feeds, and every request is recorded under the one `--user` name. By default the console listens on `127.0.0.1` only, which other machines cannot reach. Do not pass `--host` without sign-in.
- **With sign-in over the network.** Use `--cert` and `--key`. Without HTTPS, passwords and sessions cross the network unencrypted; the server warns about this at start.
- **First-open setup** is only accepted from a browser on the machine itself. If you put a proxy in front of the console on the same machine, every visitor looks local to it: complete the setup before exposing the proxy.
- **Other web sites.** The server answers only requests addressed to `localhost`, `127.0.0.1`, the `--host` address, an `--allow-host` name or the address saved in the single sign-on settings, and accepts changes only from the console page itself. A page on another site open in the same browser cannot read the feeds or submit to them.
- **Who can change the rules.** Anyone who can edit `policy.json` or the files in the data folder can bypass the console entirely. Protect them with ordinary file permissions.
- **The ledger and audit log** hold names and reasons. The feed listener never serves them.

## Changing the rules

Edit `policy.json`: protected ranges, widest allowed prefix (`min_prefix`), duration options, dropdown values, `max_entries`, and the feeds themselves. The page and the server both read this file; the change takes effect on the next page load, with no restart.

Each feed has an `id`, a `label`, whether it expires (`ttl`), and optionally `exempt` (protected ranges that do not apply to it) and `targets` (separate lists a request chooses between, as Isolation has). A new feed without targets gets a file named `<id>.txt`, created empty the next time the server starts.

## Repository layout

| Path | Contents |
|---|---|
| `server.py` | The program: console server, feed listener, expiry timer and feed refresh timer. |
| `edl/core.py` | Validation, feed files, ledger, expiry. |
| `edl/api.py` | Routes, request checks, audit log. |
| `edl/sources.py` | Feed aggregator and BGP ASN feeds: fetching, screening, the daily rebuild. |
| `edl/auth.py` | Administrator, password hashing, one-time codes, QR code, sessions. |
| `edl/saml.py` | SAML single sign-on (needs `signxml`). |
| `requirements-saml.txt` | The optional package for SAML. |
| `policy.json` | Feeds and the never-block list. |
| `web/` | The page. |
| `tests/` | Validator vectors, an end-to-end test of the API against a temporary folder, sign-in tests including SAML against a test identity provider, and tests of the aggregator and ASN feeds that fetch nothing from the network. |

## Tests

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
node tests/test_validate.js
```

The first prints one expected error traceback, from the check that a missing feed file is not created, and ends with `py: all passed`. The second logs the refused sign-ins it provokes and ends with `auth: all passed`; its SAML checks run only when `signxml` is installed. The third logs the failed fetches it provokes and ends with `sources: all passed`.

## License

[MIT](LICENSE)
