# EDL Feed Console (local)

A web console for adding IP indicators to Palo Alto external dynamic list (EDL) feeds, run as a single Python program on your own machine. The feeds, the ledger and the audit log are plain files in a local folder, and the same program serves the feed files to the firewall. There is no cloud service, no account and nothing to install beyond Python.

It is the same console as the [GitHub Pages](https://github.com/hdoublearp/edl-feed-console-pages) and [Azure](https://github.com/hdoublearp/edl-feed-console-azure) editions, with the same validation rules and feed format. The console itself is reachable only from the machine it runs on; the feed files are served read-only on a second port for the firewall.

## Quick start

You need Python 3.9 or later. There are no packages to install.

```bash
python3 server.py
```

Then open http://localhost:8766. The EDLs are served at `http://<this machine's address>:8767/`, for example `http://192.0.2.10:8767/temporary.txt`. Stop the server with Ctrl+C. Everything it stores is in the `data` folder next to `server.py`.

The feed port listens on every network interface, so your operating system's firewall may ask whether to allow incoming connections the first time.

## Feeds

| Feed | File (in `data/feeds/`) | Expiry | Notes |
|---|---|---|---|
| Temporary IOC | `temporary.txt` | Chosen duration, 1 hour to 90 days | Created empty on first start. |
| Permanent IOC | `permanent.txt` | Never | Created empty on first start. Needs a confirmation tick. |
| Isolation | `isolationinbound.txt`, `isolationoutbound.txt` | Chosen duration | Each request must tick Inbound, Outbound or both. The organization's own ranges are allowed here and in no other feed. Each file is created by the first request that uses it. |

Each feed file is a plain list, one address or CIDR range per line, in the format a Palo Alto EDL of type IP List reads.

The never-block list (RFC 1918, RFC 6598, the organization's own ranges, public DNS resolvers, 0.0.0.0 and other special ranges) is in `policy.json`. A request containing any protected or malformed entry is refused as a whole and nothing is written. So is any range wider than /24 for IPv4 or /64 for IPv6.

`policy.json` ships with two example organization ranges, `198.51.100.0/24` and `203.0.113.0/24`. Replace them with your own under `protected`, and in the Isolation feed's `exempt` list.

## Using the console

- **Add indicators:** choose the feed and block duration, enter the indicators and a reason, select **Review & submit**, then **Submit**. Accepted entries are appended to the end of the feed file.
- **IOC viewer:** a table for each feed with indicator, reason, expiry, who added it, when, and the originating request. It can be filtered and downloaded as CSV. It is editable: change a reason, remove a row or add a row, then select **Save**. Added rows go through the same validation as the request form. Isolation entries are added from the request form, where the direction is chosen.
- **Purge stale:** removes entries that have already expired, immediately.
- **Request log:** the latest 50 requests, including refused ones.
- **Theme:** the console follows the system light or dark setting; the button at the right of the header switches it.

## Where everything is stored

All of it is under the data folder (`./data` unless you pass `--data`):

| Path | Contents |
|---|---|
| `feeds/*.txt` | The feed files. |
| `ledger/edl-ledger.json` | Every entry with who added it, when, the reason, its expiry and, for Isolation, its directions. |
| `ledger/audit/<year>/<month>/<request id>.json` | One record per request, including refused and failed ones. |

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
| `--user` | The account running the server | The name requests are recorded under in the ledger and audit log. Also read from `EDL_USER`. |
| `--prune-seconds` | `60` | How often expired entries are removed. |
| `--feeds-port` | `8767` | Port the EDLs are served on. `0` turns the feed listener off. |
| `--feeds-host` | `0.0.0.0` | Address the feed listener uses. The default is every network interface. |
| `--feeds-cert`, `--feeds-key` | none | Certificate and private key (PEM) to serve the EDLs over HTTPS. |
| `--host` | `127.0.0.1` | Address the console listens on. See the security notes before changing it. |
| `--allow-host` | none | An extra host name the console may be opened as (repeatable). |
| `--verbose` | off | Log every HTTP request. |

A feed's file name can be changed with an environment variable named `EDL_FILE_<FEED>` or `EDL_FILE_<FEED>_<TARGET>`, for example `EDL_FILE_TEMP=blocklist.txt` or `EDL_FILE_ISOLATION_INBOUND=iso-in.txt`.

## Serving the EDLs

The server has two listeners:

| Listener | Default | Reachable from | Can do |
|---|---|---|---|
| Console | `127.0.0.1:8766` | This machine only | Everything: view, add, edit, purge. |
| EDL feeds | `0.0.0.0:8767` | The network | Read the feed files. Nothing else. |

The feed listener answers `GET /<file name>` with the feed as plain text, one entry per line, and `GET /` with the list of feed files. It serves only the feeds named in `policy.json`: not the ledger, the audit log, the console or its API, and it accepts no changes. A feed that has not been used yet is served as an empty list.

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
- **No sign-in on the console.** The console is built to be used from the machine it runs on. Anyone who can reach its port can change the feeds, and every request is recorded under the one `--user` name. By default it listens on `127.0.0.1` only, which other machines cannot reach. If you need named users, sign-in and per-person records, use the Azure or GitHub Pages edition.
- **Other web sites.** The server answers only requests addressed to `localhost`, `127.0.0.1`, the `--host` address or an `--allow-host` name, and accepts changes only from the console page itself. A page on another site open in the same browser cannot read the feeds or submit to them.
- **Who can change the rules.** Anyone who can edit `policy.json` or the files in the data folder can bypass the console entirely. Protect them with ordinary file permissions.
- **The ledger and audit log** hold names and reasons. The feed listener never serves them.

## Changing the rules

Edit `policy.json`: protected ranges, widest allowed prefix (`min_prefix`), duration options, dropdown values, `max_entries`, and the feeds themselves. The page and the server both read this file; the change takes effect on the next page load, with no restart.

Each feed has an `id`, a `label`, whether it expires (`ttl`), and optionally `exempt` (protected ranges that do not apply to it) and `targets` (separate lists a request chooses between, as Isolation has). A new feed without targets gets a file named `<id>.txt`, created empty the next time the server starts.

## Repository layout

| Path | Contents |
|---|---|
| `server.py` | The program: console server, feed listener and expiry timer. |
| `edl/core.py` | Validation, feed files, ledger, expiry. |
| `edl/api.py` | Routes, request checks, audit log. |
| `policy.json` | Feeds and the never-block list. |
| `web/` | The page. |
| `tests/` | Validator vectors and an end-to-end test of the API against a temporary folder. |

## Tests

```bash
python3 tests/test_edl.py
```

```bash
node tests/test_validate.js
```

The first prints one expected error traceback, from the check that a missing feed file is not created, and ends with `py: all passed`.

## License

[MIT](LICENSE)
