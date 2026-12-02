# `xrpl-decider-xrpld`

Standalone **mini-Jev System-1** AI peering sidecar for stock `xrpld` / `rippled` validators and hubs.

- **Zero fork**: Talks to your local `xrpld` admin JSON-RPC (`peers`, `connect`, `peer_reservations_add`).
- **Tiny footprint**: ~740 KB Rust binary (`xrpl-decider` is zero-dep; sidecar adds only `serde_json` + raw `TcpStream` HTTP/1.1).
- **Online-SGD MLP (`8 → 16 → 4`)**: Scores peers every 60s on RTT, sanity, ledger freshness, `recv_count` delta, `/24` subnet crowding, tenure, and direction.
- **Good-peer promotion**: Persists top 8 high-confidence outbound peers (`confidence >= 0.85`), auto-redials them if dropped, and optionally reserves slots (`--reserve`).
- **Safe by default**: Weak-peer eviction is advisory-only unless `--evict-ss` is passed (uses Linux `ss -K`, respects `--fixed`, requires `peers > 8`, `300s` tenure, and `300s` cooldown).

## Build

```bash
git clone https://github.com/LJ-XRPL/challenger
cd challenger
cargo build --release -p xrpl-decider-xrpld
```

Binary is written to `target/release/xrpl-decider-xrpld`.

## Quick Start

```bash
# 1. Read-only single tick to see what it would promote/evict:
./target/release/xrpl-decider-xrpld --rpc 127.0.0.1:5005 --once --dry-run

# 2. Live: promote + reserve slots + auto-redial (advisory eviction only):
./target/release/xrpl-decider-xrpld \
  --rpc 127.0.0.1:5005 \
  --reserve \
  --state /var/lib/rippled/decider_peers.txt

# 3. Live with active weak-peer eviction via `ss -K` (Linux, needs CAP_NET_ADMIN):
./target/release/xrpl-decider-xrpld \
  --rpc 127.0.0.1:5005 \
  --reserve \
  --evict-ss \
  --fixed 1.2.3.4,5.6.7.8 \
  --state /var/lib/rippled/decider_peers.txt
```

## Flags

| Flag | Default | Description |
|---|---|---|
| `--rpc <host:port>` | `127.0.0.1:5005` | Local `xrpld` admin JSON-RPC endpoint |
| `--interval <secs>` | `60` | Scoring interval in seconds |
| `--state <path>` | `decider_peers.txt` | Persisted top-8 promoted peers (`addr [public_key]`) |
| `--fixed <ip,ip,...>` | *(none)* | Protected peer IPs never to evict |
| `--reserve` | `false` | Call `peer_reservations_add` for promoted peers with a `public_key` |
| `--evict-ss` | `false` | Actively drop low-utility peer sockets via `ss -K` (Linux `CAP_NET_ADMIN`) |
| `--dry-run` | `false` | Log decisions without mutating `xrpld` or sockets |
| `--once` | `false` | Run one evaluation tick and exit |

## Optional `systemd` Unit

```ini
[Unit]
Description=Mini-Jev AI Peering Sidecar for xrpld
After=network.target rippled.service

[Service]
ExecStart=/usr/local/bin/xrpl-decider-xrpld --rpc 127.0.0.1:5005 --reserve --state /var/lib/rippled/decider_peers.txt
Restart=always
RestartSec=10
# Uncomment for --evict-ss without running as root:
# AmbientCapabilities=CAP_NET_ADMIN

[Install]
WantedBy=multi-user.target
```
