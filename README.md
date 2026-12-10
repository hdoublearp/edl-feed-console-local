# EDL Feed Console (local)

A web console for adding IP indicators to Palo Alto external dynamic list (EDL) feeds, run as a single Python program on your own machine. The feeds, the ledger and the audit log are plain files in a local folder. There is no cloud service, no account and nothing to install beyond Python.

It is the same console as the [GitHub Pages](https://github.com/hdoublearp/edl-feed-console-pages) and [Azure](https://github.com/hdoublearp/edl-feed-console-azure) editions, with the same validation rules and feed format. Use it to try the console out, to maintain feed files by hand with a safety net, or as the editor for feed files that another web server publishes to the firewall.

## Quick start

You need Python 3.9 or later. There are no packages to install.

```bash
python3 server.py
```

Then open http://localhost:8766. Stop the server with Ctrl+C. Everything it stores is in the `data` folder next to `server.py`.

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
python3 server.py --port 9000 --data ~/edl-data --user alice
```

| Option | Default | Use |
|---|---|---|
| `--port` | `8766` | Port to listen on. |
| `--data` | `./data` | Folder for the feeds, ledger and audit log. Also read from `EDL_DATA_DIR`. |
| `--user` | The account running the server | The name requests are recorded under in the ledger and audit log. Also read from `EDL_USER`. |
| `--prune-seconds` | `60` | How often expired entries are removed. |
| `--host` | `127.0.0.1` | Address to listen on. See the security notes before changing it. |
| `--allow-host` | none | An extra host name the console may be opened as (repeatable). |
| `--verbose` | off | Log every HTTP request. |

A feed's file name can be changed with an environment variable named `EDL_FILE_<FEED>` or `EDL_FILE_<FEED>_<TARGET>`, for example `EDL_FILE_TEMP=blocklist.txt` or `EDL_FILE_ISOLATION_INBOUND=iso-in.txt`.

## Getting the feeds to a firewall

A firewall reads an EDL from a URL, so the feed files need to be reachable over HTTP or HTTPS from the firewall. Two ways:

- **Publish the folder with a web server you already run** (recommended). Point it at `data/feeds/` read-only, or copy the files to it on a schedule. The console stays on `127.0.0.1`.
- **Read them from the console.** Each feed file is also served read-only at `/feeds/<file name>`, for example `http://localhost:8766/feeds/temporary.txt`. For a firewall to reach that, the server has to listen beyond this machine (`--host`), which also exposes the console itself. Only do that on a network where everyone who can reach the port is allowed to change the feeds.

## Security notes

- **No sign-in.** The console is built to be used from the machine it runs on. Anyone who can reach its port can change the feeds, and every request is recorded under the one `--user` name. By default it listens on `127.0.0.1` only, which other machines cannot reach. If you need named users, sign-in and per-person records, use the Azure or GitHub Pages edition.
- **Other web sites.** The server answers only requests addressed to `localhost`, `127.0.0.1`, the `--host` address or an `--allow-host` name, and accepts changes only from the console page itself. A page on another site open in the same browser cannot read the feeds or submit to them.
- **Who can change the rules.** Anyone who can edit `policy.json` or the files in the data folder can bypass the console entirely. Protect them with ordinary file permissions.
- **The ledger and audit log** hold names and reasons. Keep the `ledger` folder out of anything you publish; only `feeds` is meant for the firewall.

## Changing the rules

Edit `policy.json`: protected ranges, widest allowed prefix (`min_prefix`), duration options, dropdown values, `max_entries`, and the feeds themselves. The page and the server both read this file; the change takes effect on the next page load, with no restart.

Each feed has an `id`, a `label`, whether it expires (`ttl`), and optionally `exempt` (protected ranges that do not apply to it) and `targets` (separate lists a request chooses between, as Isolation has). A new feed without targets gets a file named `<id>.txt`, created empty the next time the server starts.

## Repository layout

| Path | Contents |
|---|---|
| `server.py` | The program: web server and expiry timer. |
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
