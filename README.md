# homelab-log-auditor

[![CI](https://github.com/carolina-queiros/homelab-log-auditor/actions/workflows/ci.yml/badge.svg)](https://github.com/carolina-queiros/homelab-log-auditor/actions/workflows/ci.yml)

A small Python daemon that watches SSH and web server logs, detects brute-force and common web attacks, and can block the offending IP in the firewall (nftables or iptables) for a limited time. Alerts and bans go into SQLite, and there's a local web dashboard and a Prometheus `/metrics` endpoint.

It does roughly what fail2ban does. I wrote it to understand how that kind of tool works inside: following log files across rotation, sliding time windows, talking to nftables, and not locking myself out by accident.

No external dependencies, only the Python standard library (3.11+).

## How it works

~~~
log files ──> LogTailer ──> LogDetector ──> FirewallResponder (nftables / iptables)
             (follows logs,  (regex rules,          │
              survives       sliding windows)       ▼
              logrotate)          │           IncidentStore (SQLite)
                                  └──────────────────►  │
                                                        ▼
                                     dashboard + REST API + /metrics (127.0.0.1:8080)
~~~

- **engine/tailer.py**: follows several log files like `tail -F`, and reopens them when logrotate replaces or truncates them
- **engine/detector.py**: the detection rules (below)
- **engine/responder.py**: blocks and unblocks IPs. On nftables it creates a table `inet homelab_ips` with two sets (`banned_v4`, `banned_v6`) and one drop rule per set, so a ban is just adding the IP to the set and an unban is removing it
- **engine/storage.py**: SQLite with alerts, active bans and ban history
- **engine/dashboard.py**: web dashboard, REST API, CSV/JSON export and `/metrics`
- **auditor.py**: command line entrypoint

## Detection rules

| Rule | What it looks for | Default trigger |
| :--- | :--- | :--- |
| `SSH-BRUTE-001` | `Failed password` / `Failed publickey` lines from sshd | 5 failures from the same IP in 60s |
| `WEB-SQLI-002` | SQL injection patterns in the request path (`UNION SELECT`, `OR 1=1`, `DROP TABLE`, ...) | 1 request |
| `WEB-LFI-003` | path traversal and sensitive files (`../`, `/etc/passwd`, `.env`, ...) | 1 request |
| `WEB-SCAN-004` | 401/403/404 on scanner paths (`/wp-admin`, `/phpmyadmin`, `/.git/config`, ...) | 5 hits from the same IP in 60s |

You can add your own rules in `config.json` as regexes with a named `(?P<ip>...)` group (there's an example for remote sudo failures). Sending `SIGHUP` reloads them without restarting.

## Bans

- The first ban lasts `ban_ttl_seconds` (3600 in `config.json`, or `--ban-ttl`). Every new ban for the same IP is 4x longer: 1h, 4h, 16h, 64h, capped at 7 days.
- Expired bans are removed from the firewall automatically.
- `127.0.0.0/8` and `::1` are never blocked. Everything else you want protected (your LAN, your admin IP) has to go in the whitelist, in `config.json` or with `--whitelist`. **Put the network you SSH in from there before using `--enforce`.**
- Without `--enforce` it runs in dry-run mode: it detects and logs, but doesn't touch the firewall.

## Testing it on a real VM

The 27 unit tests run in CI on every push. On top of that I tested it on a Debian 12.15 arm64 VM in UTM (the same one I use for [proxmox-homelab-iac](https://github.com/carolina-queiros/proxmox-homelab-iac)). The attacks are fake `sshd` lines written with `logger`, using IPs from the documentation ranges (`203.0.113.0/24`, `198.51.100.0/24`), with the UTM network (`192.168.64.0/24`) in the whitelist so I couldn't lock out my own Mac.

Debian 12 doesn't write `/var/log/auth.log` anymore (it only logs to journald), so I installed `rsyslog` first. More on that below.

Dry-run, 5 failed logins from one IP:

![dry-run detection](docs/screenshots/01-dry-run-detection.png)

With `--enforce --ban-ttl 60` the IP ends up in the nftables set:

![IP in the nftables set](docs/screenshots/02-enforce-ip-in-nft-set.png)

And gets removed exactly 60 seconds later:

![block and unblock after 60s](docs/screenshots/03-enforce-block-and-unblock.png)

Same IP attacking again gets a ban 4x longer (60s, then 240s):

![escalation](docs/screenshots/04-escalation-second-ban.png)

The dashboard, opened on my Mac through an SSH tunnel (`ssh -N -L 8080:127.0.0.1:8080 ...`), since it only listens on localhost and ufw blocks the port anyway:

![web dashboard](docs/screenshots/05-web-dashboard.png)

`/metrics`, and the export endpoint refusing a request without the API key:

![metrics and api auth](docs/screenshots/06-metrics-and-api-auth.png)

## Things that went wrong

When I came back to this project, CI was green and the README described a lot of features. Running it for real told a different story.

**It didn't start at all.** `--api-key` was defined twice in `auditor.py` and argparse refuses that, so `python3 auditor.py` crashed straight away. CI never noticed because every test imported the engine modules directly and none of them ran the actual program. There's now `tests/test_cli.py`, which runs `auditor.py --help` as a separate process. I checked that it fails on the old code.

**Bans on nftables never expired.** Blocking added a `drop` rule per IP, but unblocking only had code for iptables, so on nftables (the default on Debian 12) every ban was permanent, even though the log said "unblocked". I changed it to the set-based approach described above and added tests that check the exact `nft` commands with a mock. The VM test above is the real proof.

**Duplicated code.** Several blocks in `dashboard.py` were pasted twice: the auth check, the whole `/metrics` handler, an import. It worked, but it was obviously a copy-paste accident, so I removed the copies (44 lines).

**No `/var/log/auth.log` on Debian 12.** Same problem I had with fail2ban in the other project. For now I install `rsyslog`. Reading from journald directly is on the list below.

**The old README promised things that weren't there**, like an automatic RFC1918 whitelist, SQLite WAL mode, a Content-Security-Policy header, command line options that don't exist and different ban times. I rewrote it to describe only what the code does, and removed some leftover Loki/Grafana files from an older version of the project that had nothing to do with the auditor.

## Running it

~~~bash
git clone https://github.com/carolina-queiros/homelab-log-auditor.git
cd homelab-log-auditor

# Debian 12 only: get /var/log/auth.log back
sudo apt-get install -y rsyslog

# dry-run, just watch and log
sudo python3 auditor.py --logs /var/log/auth.log --whitelist 192.168.1.0/24

# block for real, with the dashboard on 127.0.0.1:8080
sudo python3 auditor.py --logs /var/log/auth.log --whitelist 192.168.1.0/24 \
    --enforce --web --api-key "$(openssl rand -hex 16)"
~~~

It needs root to read `/var/log/auth.log` and to change the firewall.

**Set `--api-key` (or `AUDITOR_API_KEY`) whenever you use `--web`.** Without it, `/api/export` and `/api/unban` are open to anyone who can reach the port.

Other useful options: `--config`, `--db`, `--threshold`, `--window`, `--ban-ttl`, `--from-start` (read the logs from the beginning), `--report`, `--export-csv`, `--export-json`, `--webhook` (Discord/Slack). `python3 auditor.py --help` lists them all.

API:

~~~bash
curl -s http://127.0.0.1:8080/metrics
curl -H "X-API-Key: $KEY" "http://127.0.0.1:8080/api/export?format=csv" -o incidents.csv
curl -X POST http://127.0.0.1:8080/api/unban -H "X-API-Key: $KEY" \
    -H "Content-Type: application/json" -d '{"ip": "203.0.113.55"}'
~~~

Tests:

~~~bash
make test
~~~

## Not tested yet

- the systemd unit in `deploy/` and the `Dockerfile`
- the web rules against a real nginx (only the unit tests cover them)
- the webhook notifications
- real IPv6 bans (the set and the rule are there, but I only tested IPv4 on the VM)

## Next steps

- [ ] read sshd logs from journald, so rsyslog isn't needed on Debian 12
- [ ] after a reboot the nftables set is empty but SQLite still has the active bans, so re-apply them on startup
- [ ] run it as a systemd service on the VM and test the `deploy/` unit
- [ ] test the web rules with a real nginx in front of a test app
