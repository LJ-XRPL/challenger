# xrpl-validator

Layer-4 node: a library plus the `xrpl-validator` binary. It parses a rippled-style `xrpld.cfg`, opens a `LedgerManager` that writes state objects to `xrpl-bonneville` and the transaction tree to the local file log, runs the overlay, drives `xrpl-consensus` through a `LedgerExecutor` implemented in this crate, applies transactions with `xrpl-tx-engine`, and serves a small JSON-RPC admin API, a telemetry snapshot, a Prometheus text endpoint, and a self-contained HTML dashboard.

Workspace dependencies include the lower crates: `xrpl-crypto`, `xrpl-codec`, `xrpl-shamap`, `xrpl-nodestore`, `xrpl-overlay`, `xrpl-consensus`, `xrpl-tx-engine`, and `xrpl-bonneville`. Consensus still does not depend on the transaction engine. This crate is the trait boundary: `LedgerManager` implements `ConsensusAdaptor` (`close_ledger` / `close_ledger_with_outcome`, `get_ledger`, `get_tx_set`).

Status: verified locally only (the tests in `tests/validator_cluster.rs`: standalone apply, five-node clusters, fork recovery, flag-ledger voting, TLS, and the init/dashboard/metrics path). Not proven against XRPL mainnet or testnet.

## Module map

| File | Responsibility |
| --- | --- |
| `src/main.rs` | CLI: `init` or run. Prints the dashboard URL, waits for SIGINT/SIGTERM, shuts down. |
| `src/config.rs` | `CliArgs`, `InitArgs`, `CliCommand`, `ValidatorConfig`, `xrpld.cfg` INI parser. |
| `src/init.rs` | `run_init`: keys, `xrpld.cfg`, `db/nudb`, cluster mesh. `dashboard_host`. |
| `src/node.rs` | `ValidatorNode::start`, `ValidatorHandle`, RPC command loop, consensus/overlay wiring. |
| `src/ledger_store.rs` | Genesis ledger, `LedgerManager`, `LedgerExecutor` / `ConsensusAdaptor`. |
| `src/sync.rs` | `SyncEngine`: `TMGetLedger` replies, tx-set and ledger acquire, ancestor backfill, wrong-ledger catchup. |
| `src/rpc.rs` | HTTP/1.1 server: JSON-RPC POST, dashboard, `/api/telemetry`, `/metrics`. |
| `src/dashboard.rs` | `DASHBOARD_HTML`, served on `GET /` and `GET /dashboard`. |
| `src/telemetry.rs` | `TelemetrySnapshot` and Prometheus 0.0.4 text. |
| `src/error.rs` | `ValidatorError`, `RpcError`. |

## Public API

Library callers build a `ValidatorConfig` and start a node. The binary does the same after `CliCommand::parse_from`.

```rust,ignore
use std::path::PathBuf;

use xrpl_validator::{CliArgs, ValidatorConfig, ValidatorNode};

let cli = CliArgs {
    conf: Some(PathBuf::from("xrpld.cfg")),
    start: true,
    ..CliArgs::default()
};
let cfg = ValidatorConfig::from_cli_and_file(&cli)?;
let running = ValidatorNode::start(cfg).await?;
let info = running
    .handle()
    .call_rpc("server_info", serde_json::json!({}))
    .await?;
running.shutdown().await?;
```

`ValidatorHandle::call_rpc` accepts the eight methods listed in [docs/API.md](../../docs/API.md). `telemetry` returns a `TelemetrySnapshot`. `connect_peer` dials an overlay address. `rpc_addr` is the bound HTTP socket, if `[port_rpc_admin_local]` was configured.

Generate a config without starting a node:

```rust,ignore
use xrpl_validator::{run_init, InitArgs, TransportMode};

let summary = run_init(&InitArgs {
    cluster: 5,
    peer_tls: TransportMode::Tls,
    ..InitArgs::default()
})?;
// summary.nodes[i].dashboard_url is http://<host>:<rpc_port>/dashboard
```

## Config parsing

`ValidatorConfig::from_ini_str` reads a rippled-style INI file. Sections it honors:

| Section | Effect |
| --- | --- |
| `[server]` | Names of `[port_*]` sections to bind. |
| `[port_*]` | `port`, `ip`, `admin`, `protocol` (`http` / `peer` / `ws`), optional `tls`. |
| `[peer_tls]` | `plain`, `tls`, or `auto`. Default if absent: `Tls`. |
| `[node_db]` | `type`, `path`, `online_delete`, `advisory_delete`, `fast_load`. |
| `[database_path]` | Database directory. |
| `[debug_logfile]` | Tracing file (binary falls back to stderr). |
| `[ssl_verify]` | Stored on the config. Not used as a peer-certificate check; overlay TLS is `verify_none`. |
| `[validation_seed]` or `[validator_token]` | Validator key. Mutually exclusive. |
| `[validators]` | Trusted UNL public keys. |
| `[ips]`, `[ips_fixed]` | Outbound peers. Fixed peers are dialed by the node loop. |
| `[amendments]`, `[veto_amendments]` | Enabled-id list and vetoes, parsed by `parse_amendments_cfg`. |
| `[ledger_history]` | Retention (`full` or a count). |
| `[network_id]` | Integer, or `main` / `testnet` / `devnet` (0 / 1 / 2). |
| `[voting]` | `reference_fee`, `account_reserve`, `owner_reserve`. |
| `[rpc_startup]` | JSON commands stored on the config. |

`[port_ws_admin_local]` is parsed into `ValidatorConfig::ws_addr`. No WebSocket server is started.

CLI flags for a running node: `--conf` / `--config`, `--standalone` / `-a`, `--start` (fresh genesis), `--load`, `--net`, `--quorum N`, `--peer-tls[=plain|tls|auto]`, `--quiet`, `--verbose`, `--silent`, `--fg`, `--help`, `--version`. `--quorum` becomes `ConsensusConfig::quorum_override` and replaces the 80%/60% UNL calculation.

Consensus parameters in the node are `ConsensusParms::default()` with two overrides: `ledger_idle_interval_ms` is `ValidatorConfig::idle_interval_ms` (3000), and `enforce_resolution_idle_floor` is false. Avalanche cutoffs stay at the crate default (50/65/75/85), not `rippled_modern()`. If a validation seed is set, or the node is standalone, the node proposes. An empty UNL in standalone mode (or with `--quorum 1`) is filled with the local validator key. `require_trusted_proposals` is true whenever the UNL is non-empty.

## Node runtime

`ValidatorNode::start` opens `LedgerManager` (`open_or_init`: genesis if `--start` or the store is empty, otherwise load). Genesis account id is `genesis_account_id()` (`rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh`, seed passphrase `masterpassphrase`). It binds the overlay with `cfg.peer_transport`, builds a `ConsensusEngine` on the last-closed header, opens an `OpenView`, and spawns the RPC server if `rpc_addr` is set.

The run loop:

- consumes `OverlayEvent` (peer up/down, proposals, validations, transactions, ledger data)
- calls `ConsensusEngine::timer_entry` and applies `ConsensusAction`s
- on `CloseLedger`, `LedgerManager` applies the ordered set with `TransactionEngine`, writes the header, and returns `CloseLedgerResult` (applied / failed / retried ids, and amendment votes on a flag ledger)
- broadcasts proposals and validations through `OverlayHandle`
- `SyncEngine` serves `TMGetLedger`, acquires missing tx sets and ledgers, backfills ancestors, and completes a `WrongLedger` switch when the preferred header arrives
- `submit` during `ConsensusPhase::Open` applies into the open view and calls `submit_open_tx`; outside `Open` it probes a clone and only keeps the result if it applied

Shutdown syncs the node store (`LedgerManager::sync_on_shutdown`).

## JSON-RPC

POST any path with a body `{"method":"...","params":[{...}]}`. The HTTP status of a handled RPC call is 200; errors are in the JSON envelope (`commandMissing`, `unknownCmd`, and the rippled-style codes on `RpcError`). Only GET and POST are accepted.

Implemented methods (`ValidatorHandle::call_rpc`):

| Method | Behavior |
| --- | --- |
| `server_info` | Build version `xrpl-rs-<crate version>`, peer count, validated ledger hash/seq/fees, server state, quorum, uptime. `io_latency_ms` is always 0. |
| `consensus_info` | Phase, mode, proposing, synched, proposer counts, from `ConsensusEngine::consensus_info`. |
| `ledger` | `ledger_index` `validated`, `closed`, `current`, a sequence number, or `ledger_hash`. Default shortcut is `current`. `transactions`, `expand`, `accounts`, `full`, `binary` select the payload. |
| `account_info` | Requires `account` (base58). Default ledger is `validated`. Optional `signer_lists`. |
| `submit` | Requires hex `tx_blob`. Applies immediately. `fail_hard` sets `ApplyFlags::FAIL_HARD`. Returns `engine_result`, `applied`, `broadcast`, `kept`. Retryable `ter*` results may be held (cap 1024). |
| `feature` | No `feature`: the amendment table. With `feature` (name or id): one entry. Optional boolean `vetoed` updates the in-memory veto. |

Unknown methods return `unknownCmd`. `ledger_data` and `account_tx` are also implemented (`src/history_rpc.rs`). There is no `tx`, `path_find`, `subscribe`, or `sign`.

## Dashboard, telemetry, metrics

The HTTP listener (the RPC port) also serves:

| Method and path | Body |
| --- | --- |
| `GET /` and `GET /dashboard` | `DASHBOARD_HTML` (inline CSS/JS, no external assets). Content-Security-Policy is `default-src 'none'` with inline style and script. |
| `GET /api/telemetry` | JSON `TelemetrySnapshot` (node, consensus, ledger, peers, overlay counters). |
| `GET /metrics` | Prometheus 0.0.4 text from `render_prometheus_metrics`. |

The generated HTTP listener and its admin allowlist default to loopback, and `init` rejects unspecified RPC bind addresses. HTTP `submit`, `feature` (including reads), and `consensus_info` require a TCP client address matching the selected HTTP port's `admin` IP or CIDR list. An empty list grants no admin privileges. Forwarded headers are not used for authorization: do not expose this listener through a proxy on an allowed address. Read-only public ledger RPCs and dashboard routes do not require an admin match.

## `init` subcommand

`xrpl-validator init` (or the library `run_init`) writes keys and config. It does not start the node.

```text
xrpl-validator init --dir ./xrpl-validator-data --cluster 5
xrpl-validator --conf ./xrpl-validator-data/node0/xrpld.cfg --start
```

| Flag | Default |
| --- | --- |
| `-d, --dir` | `./xrpl-validator-data` |
| `--rpc-port` | 5005 (node `i` uses `rpc_port + i`) |
| `--peer-port` | 51235 (node `i` uses `peer_port + i`) |
| `--rpc-ip` | `0.0.0.0` |
| `--peer-ip` | `127.0.0.1` |
| `--peer-tls[=MODE]` | `tls` |
| `--cluster [N]` | 1; bare `--cluster` means 5 |
| `-a, --standalone` | off |
| `-f, --force` | off (refuse to overwrite an existing `xrpld.cfg`) |

A single node writes `xrpld.cfg` and `db/nudb` directly under `--dir`. The directory name is historical. `[node_db] type` is `bonneville`. A cluster writes `node0` .. `node{N-1}`, puts every generated validator key in every `[validators]` list, and fills `[ips_fixed]` with the other nodes. RPC and peer port ranges must not overlap. The generated file sets `[peer_tls]` and `tls =` on `[port_peer]`, `admin = 127.0.0.1`, and the amendment list from `AMENDMENTS_96`.

## Tests

`tests/validator_cluster.rs`:

- standalone transaction suite and 96-amendment table parity with the fixture list
- five-validator consensus, disputed avalanche, catchup, and restart
- wrong-ledger fork recovery onto the majority
- flag-ledger voting, including a vetoing node, empty votes clearing a majority, and a 255/256 arrival skew
- `mark_validated` ignoring an unacquired tip, and restart without `validated.dat` not promoting an unvalidated tip
- offer/transfer-rate overflow returning `tefEXCEPTION` and still closing
- five-validator TLS 1.3 consensus and submission
- `init` cluster, telemetry JSON, dashboard HTML, and `/metrics`

## Known limits

- JSON-RPC is the eight methods in [docs/API.md](../../docs/API.md). WebSocket is parsed and not served.
- `server_info` reports `io_latency_ms: 0`.
- The production overlay’s outbound peer handshake was verified live against `rippled` on testnet and devnet. This does not establish public-network consensus or inbound peering from `rippled`. See [the live results](../../docs/STATUS.md).
- A non-standalone idle interval is 15 seconds, with the resolution floor on, matching `rippled`. Standalone closes a quiet ledger after 2 seconds.
- Not proven against XRPL mainnet or testnet.
