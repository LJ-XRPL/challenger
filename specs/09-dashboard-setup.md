# 09 — Validator Telemetry Dashboard & One-Click Setup (`xrpl-validator`)

## 1. Overview

`CARD-13` adds zero-dependency runtime observability and one-command local/cluster provisioning to `xrpl-validator` while preserving 100% backward compatibility with existing `POST /` JSON-RPC clients and `xrpld.cfg` CLI flags.

Deliverables:
- **Zero-Dependency HTTP Routing** (`crates/xrpl-validator/src/rpc.rs`): serves the operator dashboard (`GET /`, `GET /dashboard`), structured live telemetry (`GET /api/telemetry`), Prometheus text metrics (`GET /metrics`), and legacy XRPL JSON-RPC (`POST /`).
- **Ground-Level Telemetry Snapshot & Prometheus Exporter** (`crates/xrpl-validator/src/telemetry.rs`, `node.rs`, `ledger_store.rs`, `sync.rs`, plus 6 pure read-only getters on `xrpl_consensus::ConsensusEngine`).
- **XRP Brand Toolkit 2026 Web Dashboard** (`crates/xrpl-validator/src/dashboard.rs`): self-contained dark-mode `#141414` operator console with zero external CDNs/fonts/scripts and an interactive JSON-RPC inspector.
- **One-Click CLI & Launch Tooling** (`crates/xrpl-validator/src/init.rs`, `config.rs`, `main.rs`, `scripts/one-click-validator.sh`, `scripts/start-validator.sh`).

---

## 2. HTTP Endpoints & Security Headers (`rpc.rs`)

All HTTP endpoints share `[port_rpc_admin_local]` (`TcpListener`). Every response sets:
- `Cache-Control: no-store`
- `X-Content-Type-Options: nosniff`
- `Connection: close`

| Method | Path | Status | `Content-Type` | Notes |
|---|---|---|---|---|
| `GET` | `/` or `/dashboard` | `200 OK` | `text/html; charset=utf-8` | Sets `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self';`. |
| `GET` | `/api/telemetry` | `200 OK` | `application/json; charset=utf-8` | Strips query string; returns [`TelemetrySnapshot`]. |
| `GET` | `/metrics` | `200 OK` | `text/plain; version=0.0.4; charset=utf-8` | Prometheus text exposition format. |
| `GET` | `<other>` | `404 Not Found` | `application/json; charset=utf-8` | Returns `{"error":"not_found","path":"..."}`. |
| `POST` | `*` | `200 OK` | `application/json` | Canonical `{"result": ...}` JSON-RPC (`server_info`, `consensus_info`, `ledger`, `account_info`, `submit`, `feature`). |
| Other | `*` | `405 Method Not Allowed` | `application/json; charset=utf-8` | Canonical `badSyntax` RPC error envelope. |

**Key Material Redaction Guarantee**: `GET /api/telemetry` and `GET /metrics` are strictly read-only and NEVER expose `[validation_seed]`, `node_private_key`, or `[validator_token]` secrets. Only public `n9...` keys and 20-byte `node_id`s are emitted.

---

## 3. `GET /api/telemetry` JSON Schema

Top-level object (`schema_version: 1`):

```json
{
  "schema_version": 1,
  "node": {
    "build_version": "xrpl-rs-0.1.0",
    "server_state": "validating",
    "pubkey_node": "n9...",
    "pubkey_validator": "n9...",
    "node_id": "<40-char hex>",
    "standalone": false,
    "proposing": true,
    "network_id": null,
    "uptime_s": 12,
    "ripple_time_s": 849157340,
    "rpc_addr": "0.0.0.0:5005",
    "peer_addr": "127.0.0.1:51235",
    "transport_mode": "tls",
    "complete_ledgers": "1-4",
    "quorum": 4
  },
  "consensus": {
    "phase": "Open | Establish | Processing | Accepted",
    "mode": "Proposing | Observing | WrongLedger | SwitchedLedger",
    "consensus_state": "No | MovedOn | Expired | Yes | null",
    "proposing": true,
    "synched": true,
    "ledger_seq": 5,
    "prev_ledger_hash": "<64-hex>",
    "propose_seq": 0,
    "round_duration_ms": 420,
    "round_elapsed_ms": 250,
    "prev_round_ms": 2000,
    "converge_percent": 40,
    "close_resolution_s": 10,
    "have_time_consensus": true,
    "clock_offset_s": 0,
    "close_time_avalanche_state": "Init | Mid | Late | Stuck",
    "avalanche_thresholds": {
      "stages": [
        { "stage": "Init", "time_pct": 0, "required_pct": 50 },
        { "stage": "Mid", "time_pct": 50, "required_pct": 65 },
        { "stage": "Late", "time_pct": 85, "required_pct": 75 },
        { "stage": "Stuck", "time_pct": 200, "required_pct": 85 }
      ],
      "init_pct": 50,
      "mid_pct": 65,
      "late_pct": 75,
      "stuck_pct": 85,
      "min_consensus_pct": 80,
      "av_ct_consensus_pct": 75,
      "av_min_rounds": 2,
      "av_stalled_rounds": 4
    },
    "peer_proposals_count": 4,
    "prev_proposers": 4,
    "proposals": [],
    "disputed_txs_count": 0,
    "disputes": [],
    "unl_size": 5,
    "unl_quorum": 4,
    "lcl_validations_count": 5,
    "validations_received_count": 5,
    "laggards_count": 0,
    "offline_count": 0,
    "trusted_validators": [],
    "validations_received": [],
    "acquiring_ledgers": []
  },
  "ledger": {
    "lcl": {
      "ledger_seq": 4,
      "ledger_hash": "<LWR\\0 64-hex>",
      "parent_hash": "<64-hex>",
      "account_hash": "<MLN\\0 64-hex>",
      "tx_hash": "<SND\\0 64-hex>",
      "total_drops": 99999999999999990,
      "close_time": 849157340,
      "close_time_resolution": 10,
      "close_flags": 0,
      "close_agreed": true,
      "accepted": true,
      "validated": true,
      "state_leaf_count": 3,
      "tx_leaf_count": 1
    },
    "validated": { "...": "same LedgerSummary shape" },
    "initial_drops": 100000000000000000,
    "total_drops": 99999999999999990,
    "total_burned_drops": 10,
    "last_burned_drops": 10,
    "drops_conserved": true,
    "open": {
      "seq": 5,
      "candidate_tx_count": 0,
      "engine_open_tx_count": 0,
      "deferred_tx_count": 0,
      "held_tx_count": 0,
      "seen_tx_count": 1,
      "fees": { "base_drops": 10, "reserve_base_drops": 10000000, "reserve_increment_drops": 2000000 }
    },
    "history": []
  },
  "overlay": {
    "transport_mode": "tls",
    "peer_count": 4,
    "tls_peer_count": 4,
    "peers": [
      {
        "id": "peer-1",
        "addr": "127.0.0.1:51236",
        "direction": "outbound",
        "tls": true,
        "session_cookie_binding": "tls13_exporter_verified",
        "state": "Active",
        "protocol_version": "XRPL/2.3",
        "public_key": "n9...",
        "node_id": "<40-hex>",
        "closed_ledger": "<64-hex>",
        "previous_ledger": "<64-hex>",
        "ledger_seq": 4,
        "node_status": "NsValidating",
        "tracking": "Converged",
        "latency_ms": 1
      }
    ],
    "message_counters": {
      "rx": { "mtGET_LEDGER": 0, "mtLEDGER_DATA": 0, "mtPING": 0, "mtPROPOSE_LEDGER": 4, "mtSTATUS_CHANGE": 4, "mtTRANSACTION": 1, "mtVALIDATION": 4 },
      "tx": { "mtGET_LEDGER": 0, "mtLEDGER_DATA": 0, "mtPING": 0, "mtPROPOSE_LEDGER": 4, "mtSTATUS_CHANGE": 4, "mtTRANSACTION": 1, "mtVALIDATION": 4 },
      "rx_total": 13,
      "tx_total": 13
    },
    "sync": { "pending_ledgers_count": 0, "pending_tx_sets_count": 0 }
  },
  "amendments": {
    "flag_ledger": {
      "current_lcl_seq": 4,
      "next_flag_seq": 256,
      "ledgers_until_flag": 252,
      "is_voting_ledger": false,
      "is_flag_ledger": false,
      "progress_in_period": 4
    },
    "summary": {
      "total": 114,
      "mainnet_96_total": 96,
      "mainnet_96_enabled": 96,
      "enabled": 96,
      "supported": 114,
      "vetoed": 0,
      "obsolete": 0,
      "majority": 0
    },
    "items": []
  },
  "nodestore": {
    "backend": "FileNodeStore",
    "path": "/path/to/db/nudb",
    "object_count": 12,
    "cache_hits": 4,
    "cache_misses": 2,
    "cache_hit_ratio": 0.6667,
    "cache_len": 6,
    "cache_capacity": 4096,
    "log_bytes": 4096,
    "idx_bytes": 1024,
    "in_memory_snapshots": 4,
    "cached_tx_sets": 2
  }
}
```

### Consensus Read-Only Getters (`crates/xrpl-consensus/src/engine.rs`)
`ConsensusEngine` exposes 6 pure `#[must_use] pub fn` read-only accessors without introducing any dependency on `xrpl-tx-engine`:
- `parms(&self) -> &ConsensusParms`
- `close_time_avalanche_state(&self) -> AvalancheState`
- `peer_proposals(&self) -> &BTreeMap<[u8; 20], PeerProposal>`
- `disputes(&self) -> Vec<&DisputedTx>`
- `open_tx_count(&self) -> usize`
- `round_elapsed_ms(&self) -> u64`

### Overlay Counter Semantics
- `rx` counts every decoded `PeerMessage` arriving at `NodeRuntime::handle_peer_message` (including `mtPING`, `mtSTATUS_CHANGE`, `mtPROPOSE_LEDGER`, `mtVALIDATION`, `mtTRANSACTION`, `mtGET_LEDGER`, `mtLEDGER_DATA`).
- `tx` counts every validator-originated outbound message sent via `NodeRuntime` and `SyncEngine` (`mtSTATUS_CHANGE`, `mtPROPOSE_LEDGER`, `mtVALIDATION`, `mtTRANSACTION`, `mtGET_LEDGER`, `mtLEDGER_DATA`). Automated transport-layer `PtPing`/`PtPong` keepalives emitted internally by `xrpl-overlay/src/peer.rs` are excluded from `tx`.

---

## 4. Prometheus Exporter (`GET /metrics`)

Exposes `text/plain; version=0.0.4; charset=utf-8` with `\` / `"` / `\n` label escaping:

| Metric | Type | Description |
|---|---|---|
| `xrpl_ledger_seq` | `gauge` | Last closed ledger sequence number |
| `xrpl_validated_ledger_seq` | `gauge` | Latest UNL-validated ledger sequence number |
| `xrpl_total_drops` | `gauge` | Total XRP drops remaining in LCL |
| `xrpl_burned_drops_total` | `counter` | Cumulative XRP drops burned since genesis |
| `xrpl_peer_count` | `gauge` | Connected active overlay peers |
| `xrpl_tls_peer_count` | `gauge` | Connected peers secured by TLS 1.3 |
| `xrpl_consensus_proposers` | `gauge` | Active peer proposers in current round |
| `xrpl_consensus_disputes` | `gauge` | Disputed transactions in current round |
| `xrpl_consensus_round_elapsed_ms` | `gauge` | Elapsed milliseconds in current round |
| `xrpl_consensus_unl_size` | `gauge` | Trusted UNL validator count |
| `xrpl_consensus_unl_quorum` | `gauge` | Required UNL validation quorum |
| `xrpl_consensus_validations_received` | `gauge` | Tracked validations from peers & self |
| `xrpl_consensus_laggards` | `gauge` | Online UNL validators lagging behind working seq |
| `xrpl_amendments_enabled` | `gauge` | Total enabled amendments |
| `xrpl_amendments_mainnet96_enabled` | `gauge` | Enabled mainnet-96 amendments |
| `xrpl_flag_ledger_countdown` | `gauge` | Ledgers remaining until next `seq % 256 == 0` flag ledger |
| `xrpl_nodestore_objects` | `gauge` | Unique objects indexed in NodeStore |
| `xrpl_nodestore_cache_hits` | `counter` | NodeStore LRU cache hits |
| `xrpl_nodestore_cache_misses` | `counter` | NodeStore LRU cache misses |
| `xrpl_nodestore_log_bytes` | `gauge` | `nodes.log` size in bytes |
| `xrpl_nodestore_idx_bytes` | `gauge` | `nodes.idx` size in bytes |
| `xrpl_open_ledger_txs` | `gauge` | Candidate transactions in open ledger |
| `xrpl_held_txs` | `gauge` | Transactions held for retry |
| `xrpl_uptime_seconds` | `counter` | Process uptime in seconds |
| `xrpl_overlay_messages_total{direction,type}` | `counter` | Overlay protocol counts per direction (`rx`/`tx`) and wire type |

---

## 5. Embedded XRP Brand Toolkit 2026 Design System (`dashboard.rs`)

- **Zero External Requests**: Single static HTML document with inline `<style>`, inline `<script>`, and inline generic XRP symbol `<svg viewBox="0 0 211 180">` (`fill="currentColor"`). Zero CDN `<link>`, `<script>`, or `@font-face` URLs.
- **Color Tokens (`#141414` Dark Default, `[data-theme="light"]` toggle)**:
  - Base/Ink: `--white:#141414`, `--black:#F0F3F7`, `--ink:#E6EAF0`, `--ink-2:#CAD4DF`, `--gray-100:#1D1F22`, `--gray-200:#282B2F`, `--gray-300:#3A3E44`, `--gray-400:#8A919A`, `--gray-500:#A1A8B0`
  - Accents: `--green-100:#102A1A`, `--green-200:#70EE97`, `--green-300:#21E46B`, `--green-400:#21E46B`, `--green-500:#70EE97`, `--lilac-400:#A98BFF`, `--red-400:#FF7A52`, `--yellow-400:#E1DB26`, `--blue-500:#7AA8FF`
  - Hairlines & Grid: `--hair:rgba(240,243,247,.12)`, `--hair-2:rgba(240,243,247,.22)`, `.paper` 24px green grid surface.
- **Typography**: `--sans:"Booton","Inter",system-ui,-apple-system,"Segoe UI",Roboto,sans-serif`, `--display:"Booton","Inter Tight","Inter",system-ui,-apple-system,sans-serif`, 4-step scale (`48px` title / `24px` heading / `16px` body / `14px` small), weights `400` and `600` only, `font-variant-numeric:tabular-nums`, and `--mono` (`direction:ltr;unicode-bidi:isolate`) strictly for copyable hashes, `n9...` keys, `r...` addresses, and JSON payloads.
- **Layout & Components**: `.shell` (`248px` sticky `.side` with `2px --green-400` `aria-current="page"` indicator + `60px` sticky `.top` bar with `.livepill` and `1s|2s|5s|Pause` `.seg`), `.strip` 4-up KPI grid, `.card` hairline panels, `.btn`/`.chip` pills, `.st` / `.st--on` / `.st--warn` / `.st--open` / `.st--bad` / `.st--run` dot+text indicators.
- **XSS-Safe DOM Updates**: All dynamic values from `/api/telemetry` and `POST /` are rendered strictly via `textContent` and `document.createElement` (never `innerHTML`).

---

## 6. `xrpl-validator init` & One-Click Launch Scripts

### `xrpl-validator init` CLI
```
xrpl-validator init [OPTIONS]
  -d, --dir <path>      Output directory (default: ./xrpl-validator-data)
  --rpc-port <port>     Base HTTP/RPC/Dashboard port (default: 5005)
  --peer-port <port>    Base P2P overlay port (default: 51235)
  --rpc-ip <ip>         RPC/Dashboard bind IP (default: 0.0.0.0)
  --peer-ip <ip>        Peer bind IP (default: 127.0.0.1)
  --peer-tls[=MODE]     Transport mode plain|tls|auto (default: tls)
  --cluster [N]         Initialize N-node TLS UNL mesh (default 5 if bare)
  -a, --standalone      Configure single-node standalone mode
  -f, --force           Overwrite existing xrpld.cfg files
```
(Also accepts `--init [DIR]` / `--init=<DIR>` alias and `--config` alias for `--conf`.)

Generated layout:
- Single node (`--cluster 1`): `<dir>/xrpld.cfg` + `<dir>/db/nudb/`
- Multi-node (`--cluster N`): `<dir>/node0/` .. `<dir>/node{N-1}/`, with sequential ports (`rpc_port + i`, `peer_port + i`), unique Secp256k1 `[validation_seed]` per node, all `N` `n9...` public keys in `[validators]`, full-mesh `[ips_fixed]`, `[peer_tls] tls`, and all 96 `[amendments]` from `AMENDMENTS_96`.

### `scripts/one-click-validator.sh` & `scripts/start-validator.sh`
`start-validator.sh` delegates directly to `one-click-validator.sh`.

Examples:
```bash
# Single TLS validator (dashboard on http://<host>:5005/dashboard; `<host>` is `XRPL_DASHBOARD_HOST`, else the Tailscale DNS name, else 127.0.0.1)
./scripts/one-click-validator.sh

# 5-validator local TLS 1.3 consensus cluster (dashboards on ports 5005..5009)
./scripts/one-click-validator.sh --cluster 5 --force
```
