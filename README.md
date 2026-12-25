# SubPool

[English](README.md) | [中文](README.zh-CN.md)

**Turn a proxy subscription into a local IP proxy pool**

Convert airport / proxy subscriptions (v2rayN base64 lists, Clash YAML) into a local HTTP / SOCKS5 proxy pool with load balancing, health checks, timed hot reload, Hysteria2 and VLESS REALITY.

> Use this tool only in lawful, compliant scenarios. Follow local laws and the terms of your providers. Do **not** post real subscription URLs in issues or PRs.

## Features

- Parse common subscription formats: VMess / VLESS (incl. REALITY with xtls-rprx-vision) / SS / SSR / Trojan / Hysteria2 / Clash YAML
- Fetches subscriptions as a Clash Meta client, so panels hand out their vless, hysteria2 and REALITY nodes
- Upstream HTTPS proxies support Clash `type: https` and `type: http` with `tls: true`. SubPool verifies the certificate against `sni`, `servername`, or the server address before sending CONNECT or credentials. HTTPS proxies ignore `skip-cert-verify: true` and never fall back to plaintext HTTP.
- Local listeners: `http://` / `socks5://` / `mixed://`
- Scheduling strategies: `rr` / `random` / `wrr` / `ha` / `lha` / `dh`
- Subscription refresh, node health checks, fail-over on dial errors
- Leveled logging (daily rotation), access log, simple stats HTTP

## Requirements

- Go 1.24+

## Install

```bash
git clone https://github.com/datehoer/subpool.git
cd subpool
go build -o subpool .
./subpool -version
./subpool -h
```

Or:

```bash
go install github.com/datehoer/subpool@latest
```

Prebuilt binaries (Linux / macOS / Windows) are available on the [Releases](https://github.com/datehoer/subpool/releases) page.

## Quick start

```bash
./subpool -l mixed://:6666 -u "https://example.com/subscribe?token=xxx"

# Log file + stats + access log
./subpool -l mixed://:6666 -u "URL" \
  -log ./logs/subpool.log -level info \
  -stats 127.0.0.1:9090 -access-log

# Config file
cp subpool.conf.example subpool.conf
# Edit subpool.conf (never commit real subscription URLs)
./subpool -config ./subpool.conf
```

Smoke test:

```bash
curl -sx "http://127.0.0.1:6666" https://api.ipify.org
curl -s http://127.0.0.1:9090/stats | head
curl -s http://127.0.0.1:9090/healthz
```

## Flags

| Flag | Description | Default |
|------|-------------|---------|
| `-l` | Listen URL: `http://` / `socks5://` / `mixed://` | required |
| `-u` / `-f` | Subscription URL / file | at least one |
| `-s` | `rr` `random` `wrr` `ha` `lha` `dh` | `rr` |
| `-dr` | Dial fail-over retries | `3` |
| `-ri` | Subscription refresh interval (seconds), `0` = off | `3600` |
| `-ua` | User-Agent for subscription requests; panels choose the format and nodes by it | `ClashMetaForAndroid/2.11.5.Meta` |
| `-c` `-ci` `-ct` | Health-check URL / interval / timeout | msft / 600 / 10 |
| **`-level`** | `debug` `info` `warn` `error` | `info` |
| **`-log`** | Log file or directory (**daily rotation**) | empty = stderr only |
| **`-log-nostd`** | When a log file is set, skip stderr | `false` |
| **`-access-log`** | Per-dial access log | `false` |
| **`-stats`** | Stats HTTP, e.g. `127.0.0.1:9090` | empty = off |
| **`-wi`** | Watchdog probe interval (seconds), `0` = off | `60` |
| **`-wf`** | Exit after this many probes in a row fail through the listener but work through the pool, `0` = never | `0` |
| **`-version`** | Print version and exit | |
| `-v` | Legacy flag, same as `-level debug` | |
| `-config` | conflag config file | |

### Scheduling

| Strategy | Behavior |
|----------|----------|
| `rr` | Round-robin |
| `random` | Random |
| `wrr` | Latency-weighted round-robin |
| `ha` | Prefer a fixed live node |
| `lha` | Lowest latency |
| `dh` | Destination-host sticky |

On dial failure under any strategy, SubPool retries with another node up to `-dr` times.

### Pin a node

Unpinned requests follow `-s` (use `random` unless you want another strategy). To stick to one exit:

1. `curl -sx http://127.0.0.1:6666 http://whoami.subpool/` or `curl -s http://127.0.0.1:9090/pick` and read `key`
2. Send that key on later requests: HTTP header `X-Subpool-Pin: <key>`, or proxy username `user+<key>` (SOCKS5 too)
3. Plain HTTP and CONNECT replies include `X-Subpool-Node` / `X-Subpool-Addr`
4. Requests without a pin still use the default strategy

Every `/stats` node has a `key`. A pin always uses that node, even if health checks currently mark it down. Python `requests` often omits extra CONNECT headers, so `user+key` is the reliable pin for HTTPS.

### Refresh and recovery

SubPool validates each subscription before replacing its nodes. If a source fails to load or none of its nodes can be initialized, the pool keeps that source's last accepted nodes and quota in memory. Other sources can still update. A partially valid source contributes its valid nodes. The cache lasts until the process exits.

Unpinned `/pick` and `whoami.subpool` requests return HTTP 503 when no healthy nodes remain. An explicit pin can still select a disabled node. Unpinned proxy traffic keeps its last-resort fallback to all nodes.

After a failed check the next attempt starts with a 30-second delay. Delays double up to the shorter of `-ci` and 10 minutes. A successful check restores the normal interval. A failed Hysteria2 check retires the current QUIC session while active streams finish. The next dial establishes a fresh session.

A node's optional `check_error` in `/stats` records the latest failure category (`dns`, `unreachable`, `timeout`, `http_status`, `authentication`, `certificate` or `connection`). The field clears after a successful check. Check the host's IPv6 routing if IPv6-only nodes report `unreachable`.

Shadowsocks 2022 accepts `ss2022://` links in plain and base64 subscriptions, alongside Clash and `ss://` entries. The client sends the destination immediately so the server can speak first.

### Log levels

- `debug`: node list, every health check, dial failure details
- `info`: startup, refresh, status changes, pool load
- `warn` / `error`: warnings and errors

Access log format (`-access-log`):

```text
INFO [access] tcp api.ipify.org:443 via node.example:443 ok 120ms tries=1
```

### Stats HTTP

- `GET /stats` or `/` — JSON: `pool` (node count, dial success/fail, uptime, …), `subscribe` (time, node count and error of the latest load, and per subscription its traffic and expiry when the panel sends a `subscription-userinfo` header), `watchdog` (the last day of probes) and `nodes` (key, address, protocol, health, latency; node URLs are left out because they hold credentials)
- `GET /pick` — JSON: one healthy node (`key`, `addr`, `kind`) for pinning
- `GET /healthz` — `ok` when at least one live node exists

### Watchdog

Every `-wi` seconds SubPool runs the node health check (`-c`, with its `#expect` and the `-ct` timeout) through its own first listener, the path clients take. Probe results appear in `/stats`. A failed probe is run again through the pool directly. With `-wf N`, N probes in a row that fail through the listener but work through the pool mean the listener is stuck, so SubPool exits and lets systemd restart it. When the pool fails too (an outage upstream or at the target, or no available node), a restart can't help, so it never triggers an exit. `-c disable` turns the watchdog off too. Under systemd with `WatchdogSec`, SubPool also pings systemd, which restarts it when the pings stop.

## Layout

```text
subpool/
├── main.go config.go usage.go stats.go
├── pool/              # hot-reload pool + scheduling
├── proxy/hy2/         # Hysteria2 dialer
├── proxy/reality/     # VLESS REALITY dialer (xtls-rprx-vision)
├── subscribe/         # subscription parsers
├── pkg/xlog/          # leveled log + daily rotation
├── subpool.conf.example
├── systemd/subpool.service
├── README.md
└── README.zh-CN.md
```

## systemd

```bash
sudo mkdir -p /opt/subpool
sudo cp subpool /opt/subpool/
sudo cp subpool.conf.example /opt/subpool/subpool.conf
# Edit /opt/subpool/subpool.conf
sudo cp systemd/subpool.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now subpool
```

The unit uses `Type=notify` with `WatchdogSec=120` and `Restart=always`; add `wf=5` to the config to also restart on failed probes.

## Development

```bash
go test ./...
go build -o subpool .
```

## Dependencies & license

This project is released under **[GPL-3.0](LICENSE)**.

Main dependencies:

- [glider](https://github.com/nadoo/glider) v0.16.4 (GPL-3.0)
- [hysteria](https://github.com/apernet/hysteria) core/extras v2
- [uTLS](https://github.com/refraction-networking/utls) v1.8 (BSD-3-Clause)

Please also comply with the licenses of upstream projects.

## Security

- Keep real subscription URLs, node passwords, and credentials in local config only (e.g. `subpool.conf`), which is gitignored by default
- Config backups, `.env` files, `subscriptions/`, logs and local `.learnings/` notes are also ignored; keep reusable examples in `subpool.conf.example`
- Logs redact URL credentials, paths, query strings and fragments; log files use owner-only permissions. Stats still show subscription origins and node addresses
- If you expose the stats endpoint, add access control yourself
- Report vulnerabilities via GitHub Security Advisories or private contact; do not paste secrets in public issues
