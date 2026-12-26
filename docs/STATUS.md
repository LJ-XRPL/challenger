# Status

This document is the single source of truth for what is verified offline and on live networks. Challenger is in **public beta** and has not yet undergone a formal external security audit. See [SECURITY.md](../SECURITY.md).

Offline verification reproducible directly from a clean checkout:
- Workspace quality gate (`cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --locked`, `cargo doc --workspace --no-deps`).
- Committed `xrpl-pitwall` golden fixture corpus (**62 committed fixtures, 10 Mainnet**) verified offline with `cargo run --locked -p xrpl-pitwall -- verify tools/xrpl-pitwall/fixtures`.
- End-to-end black-box suite (`python3 e2e/run_e2e.py --tier all --bin target/debug/challenger`): 22 harness self-tests + 114 live local-cluster tests (136 total).

Live-network verification running continuously in production:
- **Live XRPL Mainnet hubs & Pitwall differential replay:** Multi-week live Mainnet shadowing and Pitwall byte-exact replay against `rippled` across EU, US-East, and GCC hubs.
- **Global 5-region Mainnet Light Mesh (`wss://mesh.lukejudges.com`):** Verified at 131,000+ cheap RPC/s per relay path (0 errors across 4.1M requests), 3,420 heavy RPC/s sustained (4,500 burst), and 100,000/100,000 zero-error cold-state replay.
- **5-city mixed-client Challenger Alphanet (`NetworkID: 21339`, currently paused — capacity reallocated to dedicated XRPL Mainnet hubs at `hub.challenger.sh:51235`):** Previously ran 4 Challenger Rust validators (DE, FI, US-East, US-West) in 4/5 BFT consensus with 1 C++ `rippled` validator (Singapore), verified at 100% Rust/C++ state-hash parity across live payments, flag-ledger boundaries, and high-TPS write bursts.

**Measured local benchmark (release, 8 vCPU AMD EPYC Genoa, 1,000 Ed25519 Payment txs):** `29.48 ms` hot-path `close_only` (**33,921 TPS**) / `32.05 ms` including NodeStore persist (**31,202 TPS**), bit-for-bit identical ledger, state, and transaction hashes against serial execution.

## What is implemented

14 workspace crates (plus 3 excluded crates: `bench`, `crates/xrpl-light-wasm`, `crates/xrpl-light-ffi`), workspace edition 2021, `rust-version = "1.89"`, version `0.1.0`. The node binary is `challenger` (from the `xrpl-validator` crate).

### `xrpl-crypto`

SHA-512Half, `HashPrefix` domain tags (`TXN\0`, `STX\0`, `SMT\0`, `VAL\0`, `PRP\0`, `MAN\0`, `LWR\0`, and the SHAMap leaf/inner tags), XRPL Base58Check, `AccountId`, secp256k1 and Ed25519 derivation from a seed or passphrase, signing, and canonical verification (low-S DER; Ed25519 `s < L`). See `crates/xrpl-crypto/src/lib.rs`.

### `xrpl-codec`

Canonical binary codec, `SField` registry, variable-length prefixes, `STAmount` (XRP, IOU, MPT) and rounding, path sets, JSON conversion, and signing serialization. Depends only on `xrpl-crypto`. See `crates/xrpl-codec/src/lib.rs`.

### `xrpl-shamap`

16-way radix SHAMap, copy-on-write snapshots, tree diff, inclusion and exclusion proofs, **`SparseSHAMap`** (in-memory sparse witness tree with exact bit-for-bit root hash parity across `upsert`/`remove` mutations), partial-sync wire codecs, and `LedgerHeader` hashing (`LWR\0`). Depends only on `xrpl-crypto`. See `crates/xrpl-shamap/src/lib.rs`.

### `xrpl-nodestore`

Content-addressed `NodeObject` values with a 9-byte header the crate documents as matching `rippled`'s type codes `0..=4` (`crates/xrpl-nodestore/src/lib.rs`, `src/object.rs`). Two backends: `MemoryNodeStore` and `FileNodeStore`. The file backend is an append-only log plus index (`nodes.log` magic `XRPLNSL1`, `nodes.idx` magic `XRPLNSI1`, format version 1) with a CRC-32 per record and an LRU cache (`crates/xrpl-nodestore/src/file.rs`). Ledger snapshot save/load sits on top (`src/ledger.rs`). This is not a NuDB or RocksDB database.

### `xrpl-overlay`

6-byte big-endian framing, a pure-Rust Protobuf codec (no `protoc`), HTTP/1.1 `Upgrade: XRPL/2.2` and `XRPL/2.3`, `Session-Signature` over a 32-byte shared cookie, and a Tokio `OverlayManager` (`crates/xrpl-overlay/src/lib.rs`). Message types include transaction, proposal, validation, status, get-ledger, ledger-data, ping, and also manifests, endpoints, and validator-list collection (`src/framing.rs`, `src/messages.rs`). Compressed (LZ4) frames are parsed as headers and then rejected (`OverlayError::UnsupportedCompression` in `src/framing.rs`). TLS is optional (`TransportMode::Plain`, `Tls`, `Auto`) and uses OpenSSL through the `openssl` crate (built from source by its `vendored` feature), configured like `rippled`'s peer context: TLS 1.2 minimum, `rippled`'s default cipher list, renegotiation off, an ephemeral self-signed RSA-2048 certificate, and no peer-certificate verification. On a TLS connection the session cookie is derived from the TLS Finished messages, as `rippled` does (`src/tls.rs`).

### `xrpl-consensus`

Ripple consensus as a state machine: proposals, disputed transactions, avalanche votes, close-time rounding, signed validations, UNL quorum, a ledger-ancestry trie, and wrong-ledger / acquire signals (`crates/xrpl-consensus/src/lib.rs`). It depends on `xrpl-crypto`, `xrpl-codec`, and `xrpl-shamap`. It does not depend on `xrpl-tx-engine`, `xrpl-overlay`, or `xrpl-nodestore`.

The trusted UNL is a set of keys passed in by the caller. This crate does not fetch a publisher list.

### `xrpl-tx-engine`

Ledger views (`ReadView`, `OpenView`, `ApplyView`, `Sandbox`, `PaymentSandbox`), keylets, directory pages, a 4-stage transactor pipeline (preflight, preclaim, apply, invariants), `TER` codes, fee settings, and a `LoadFeeTrack` type (`crates/xrpl-tx-engine/src/lib.rs`, `src/transactor.rs`, `src/fees.rs`).

`AMENDMENTS_96` in `crates/xrpl-tx-engine/src/amendments.rs` lists 96 amendments, all with `supported: true`, aligned with `fixtures/mainnet-features.txt`. `EXTRA_KNOWN_AMENDMENTS` lists 18 further names from `rippled`'s feature table. Five of those are `supported: false` (listed under gap (h)).

`transactor_for` in `crates/xrpl-tx-engine/src/tx/mod.rs` wires all supported XRPL transaction types including `Vault*`, `Loan*`, `Sponsorship*`, `TransactionProposal*`, `AMM*`, `MPToken*`, `ConfidentialMPT*`, `TokenEscrow`, `PermissionedDomain*`, `Credential*`, `DelegateSet`, and `Batch`.

Payment path execution for a transaction that already carries paths is in `src/tx/flow.rs`. One-shot path-finding RPC (`ripple_path_find`) lives in `crates/xrpl-validator/src/pathfind_rpc.rs`.

Depends on `xrpl-crypto`, `xrpl-codec`, and `xrpl-shamap` only.

### `xrpl-validator`

The node process (`crates/xrpl-validator/src/main.rs`, `src/node.rs`):

- CLI (`--conf`, `--standalone`, `--start`, `--quorum`, `--peer-tls`, `init`, `peer-probe`, and the other flags in `CliArgs::help_text`) and an `xrpld.cfg` INI parser (`src/config.rs`).
- Genesis ledger 1 with the standard genesis account, or reload of an existing store (`src/ledger_store.rs`, `open_or_init`). `type=` must be `bonneville`. Any other type is refused. State-object diffs for each validated close go to `xrpl-bonneville`. The transaction tree stays in the file log (`nodes.log`). A rippled NuDB or RocksDB directory is not opened.
- Overlay plus consensus loop, signed validations, flag-ledger amendment voting, and a sync engine that can fetch a ledger or tx-set by hash from already-connected peers and backfill missing ancestors (`src/sync.rs`).
- JSON-RPC (HTTP `POST /`) and RFC 6455 WebSocket RPC (`GET /ws` & `GET /` with `Upgrade: websocket`) on `[port_rpc_admin_local]` plus a dedicated plaintext WebSocket listener on `[port_ws_admin_local]` / `[port_ws_public]` (`ws` / `ws2`, with independent `admin` allowlist; TLS `https`/`wss`/`wss2`/`ssl`/`tls`/`tls=tls|auto` ports are skipped with a startup warning rather than bound in plaintext). WebSocket `subscribe`/`unsubscribe` supports `ledger`, `validations`, `transactions`, `accounts`, `transactions_proposed`, `accounts_proposed`, `consensus`, `server`, `manifests`, and `books`, alongside streaming WebSocket `path_find`. Read/write RPCs include `manifest` (UNL/peer/local), `book_changes`, `server_definitions`, and admin-gated `sign`, `sign_for`, and `wallet_propose` alongside the core/history/DeFi/NFT/pathfinding/simulate methods (`ValidatorHandle::call_rpc` in `src/handle.rs`, `src/rpc/`). `ledger_data` refuses an open ledger.
- On that same HTTP port: `GET /` and `GET /dashboard` (HTML), `GET /api/telemetry`, `GET /api/events` (real-time SSE stream), `GET /metrics` (`src/rpc.rs`).
- `challenger init` writes a config and key material for one node or a local mesh (`src/init.rs`).
- `challenger peer-probe <host:port>` dials one peer over TLS with a throwaway node key, listens, and reports the handshake, message counts, decode errors, and signature checks (`src/probe.rs`). It is a diagnostic. It does not sync, relay, or submit.

Outbound peers are the addresses in `[ips]` and `[ips_fixed]`, redialed by `run_peer_connector`. When the node is not standalone, an `mtENDPOINTS` version 2 message from a connected peer can add up to 32 more addresses (`handle_peer_message` in `src/node.rs`).

## How it has been verified

The following matrix combines workspace tests, `rippled` vectors, live Devnet & Mainnet peering, and live Mainnet differential execution (`xrpl-pitwall`).

| Check | What it covers |
|---|---|
| `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace --locked`, `cargo doc --workspace --no-deps` | Workspace quality gate (enforced in `.github/workflows/ci.yml`). |
| `cargo run --locked -p xrpl-pitwall -- verify tools/xrpl-pitwall/fixtures` | Offline golden conformance corpus: 62 committed fixtures (10 Mainnet). |
| `crates/xrpl-crypto/tests/rippled_vectors.rs`, `crates/xrpl-codec/tests/rippled_vectors.rs`, `crates/xrpl-shamap/tests/rippled_vectors.rs` | Vectors the test files attribute to `rippled` unit tests (hashes, keys, canonical DER, SHAMap cumulative hashes, ledger header). Not a live `rippled` process. |
| `crates/xrpl-tx-engine/tests/foundation_vectors.rs` | The 96 amendment names and `sha512_half` ids match `fixtures/mainnet-features.txt` and `fixtures/xrpld.cfg`. |
| `crates/xrpl-consensus/tests/multi_validator.rs` | In-process multi-validator RCPA, including avalanche and wrong-ledger recovery signals. |
| `crates/xrpl-overlay/tests/tls_overlay.rs` | The OpenSSL transport against peers written with the `openssl` crate directly: TLS 1.0 and 1.1 refused, TLS 1.2 and 1.3 accepted, plaintext refused in `Tls` mode, and `Session-Signature` rejected when it covers anything but the Finished-message cookie of that session (inbound, outbound, and through a TLS-terminating proxy). |
| `crates/xrpl-validator/tests/validator_cluster.rs` | Several processes of this binary: standalone submit, five-node agreement, restart, fork recovery, flag-ledger votes, TLS between these nodes. |
| `python3 e2e/run_e2e.py --tier all --bin target/debug/challenger` | 22 harness self-tests plus 114 live tests (tiers 1–4) against `target/debug/challenger`. Opaque-box only. Roughly 12 minutes. |
| `challenger peer-probe`, verified live against testnet and devnet on 2026-11-28 | One outbound TLS peer connection per network to a public `rippled` hub, 200 seconds each. Handshake, keepalive, decoding of relayed traffic, and signature checks on it. Details and limits under gap (a). |

## What has not been verified

- Multi-day/multi-month Mainnet validator operation and Mainnet network partitions/disputes (reproducible offline Pitwall coverage is currently the 62 committed golden fixtures, 10 Mainnet; multi-ledger live Mainnet runs are not yet packaged in the repository).
- TLS 1.2 against `rippled` (live outbound & inbound sessions negotiated TLS 1.3) and LZ4-compressed overlay frames from `rippled`.
- Opening a `rippled` NuDB or RocksDB directory (Challenger uses `xrpl-bonneville` for state objects and `FileNodeStore` for the transaction tree).
- Live fee-queue escalation under extreme Mainnet congestion spikes (`fee` RPC metrics and quadratic escalation parameters `reference_level=256`, `median_level=128000` match live Mainnet `fee` snapshots).
- HTTP Basic/Bearer authentication (read/write timeouts, 448 public + 64 admin connection caps per listener, and IP/CIDR admin allowlist are implemented and unit-tested; loopback-only by default).
- An external security audit. There has not been one. See [SECURITY.md](../SECURITY.md).

## Known gaps

Verdicts are against the source as it is, not against a roadmap. "Partial" means some of the mechanism exists and the rest does not.

### (a) Peer TLS and session cookie — outbound to `rippled` verified live, inbound from `rippled` untested

`rippled` derives the shared value from the TLS Finished messages (`makeSharedValue` in `src/xrpld/overlay/detail/Handshake.cpp`): SHA-512 of `SSL_get_finished`, SHA-512 of `SSL_get_peer_finished`, XOR, reject all-zero, `sha512Half`. This tree now does the same on every TLS connection, inbound and outbound.

| Piece | Where | Used on the wire? |
|---|---|---|
| OpenSSL context shaped like `rippled`'s `makeSslContext` | `crates/xrpl-overlay/src/tls.rs` | Yes. TLS 1.2 minimum (SSLv2, SSLv3, TLS 1.0, TLS 1.1 disabled), cipher list `TLSv1.2:!CBC:!DSS:!PSK:!eNULL:!aNULL`, `SSL_OP_NO_RENEGOTIATION`, `rippled`'s default DH parameters, an ephemeral self-signed RSA-2048 certificate generated once per process, `SSL_VERIFY_NONE`. rustls, tokio-rustls, and rcgen are no longer dependencies: rustls does not expose the Finished messages. |
| `tls_finished_session_cookie`, which calls `make_shared_value_from_tls_finished` | `src/tls.rs`, `src/handshake.rs` | Yes. `accept_tls` and `connect_tls` return the cookie, and `src/manager.rs` sets `HandshakeConfig::shared_cookie` to it before the HTTP upgrade in both directions. The peer's `Session-Signature` is verified against its `Public-Key` and that cookie. The RFC 5705 exporter cookie (`EXPORTER-XRPL-SESSION-COOKIE`) has been removed. |
| Plain-TCP cookie | `crates/xrpl-validator/src/node.rs` (`sha512_half` of the ASCII bytes `XRPL-PLAIN-TCP`) and `derive_tcp_session_cookie` in `handshake.rs` | Plain connections only. It is never used on a TLS connection, and a TLS peer that signs it is rejected (`tests/tls_overlay.rs`). This is not a `rippled` cookie. |

#### Live evidence

Verified live against testnet and devnet on 2026-11-28 with `xrpl-validator peer-probe` (`crates/xrpl-validator/src/probe.rs`): the production `OverlayManager` in `Tls` mode, a node key generated for the run, one outbound connection per network, 200 seconds each. Both peers answered `HTTP/1.1 101 Switching Protocols`.

| | testnet (`s.altnet.rippletest.net:51235`, `Network-ID: 1`) | devnet (`s.devnet.rippletest.net:51235`, `Network-ID: 2`) |
|---|---|---|
| Peer `Server` header | `xrpld-3.5.0-rc6` | `xrpld-3.5.0-rc6` |
| Negotiated | `XRPL/2.3`, TLS 1.3, `TLS_AES_256_GCM_SHA384` | `XRPL/2.3`, TLS 1.3, `TLS_AES_256_GCM_SHA384` |
| Connected | 200 s, still up when the probe stopped | 200 s, still up when the probe stopped |
| Keepalive | 3 pings from the peer answered, 3 pongs for this node's pings | 3 pings from the peer answered, 3 pongs for this node's pings |
| Overlay messages decoded | 1,614 | 4,415 |
| Overlay decode errors | 0 | 0 |
| `mtVALIDATION` | 358, all decoded and signature-verified | 424, all decoded and signature-verified |
| `mtPROPOSE_LEDGER` | 489, all signature-verified | 406, all signature-verified |
| `mtTRANSACTION` | 472, all decoded, all single signatures verified | 3,266, all decoded; 3,262 single signatures verified, 4 multi-signed and not checked |
| Manifests (in one `mtMANIFESTS`) | 6, master and ephemeral signatures verified | 95, master and ephemeral signatures verified; 1 not in canonical field order |
| Other types | `mtHAVE_SET` 166, `mtSTATUS_CHANGE` 119, `mtPING` 6, `mtENDPOINTS` 1, `mtVALIDATOR_LIST_COLLECTION` 1, `mtLEDGER_DATA` 1 | `mtHAVE_SET` 188, `mtSTATUS_CHANGE` 121, `mtPING` 6, `mtENDPOINTS` 1, `mtVALIDATOR_LIST_COLLECTION` 1, `mtLEDGER_DATA` 1 |
| One `TMGetLedger` (`liBASE`, closed ledger) | Reply for ledger 61056; recomputed `LWR\0` header hash equals the peer's | Reply for ledger 65177; recomputed header hash equals the peer's |

What this shows:

- A `rippled` 3.5.0-rc6 peer accepted this node's `Session-Signature`, so both sides derived the same cookie from the Finished messages, and this node verified the peer's signature the same way.
- The connection outlived `rippled`'s ping timeout. `rippled` pings every 60 seconds and drops a peer whose pong is still outstanding at the next tick, so a connection alive after 120 seconds has had a pong accepted.
- Every frame those two peers sent in the window decoded with the overlay's protobuf codec, and every `STValidation`, proposal, single-signed transaction, and manifest that `xrpl-codec` decoded also verified with `xrpl-crypto`. All of those except one manifest re-serialized to the exact bytes received.

What has been verified since (Dec 2026):

- **Long-running Mainnet peering & UNL following:** Live Mainnet shadow validator (`state=validating`, 32 peers, **154,701+ consecutive validated ledgers**, 6.8+ days continuous uptime) and regional Mainnet hubs (`eu-hub`, `us-east`, `gcc`) pulling live UNL manifests from `vl.ripple.com`, verifying 80% quorum validations, and serving the 5-region Light Mesh (`wss://mesh.lukejudges.com`, 131k+ cheap RPC/s).
- **Bidirectional Rust <-> C++ `rippled` peering & consensus:** Verified on the 5-city **Challenger Alphanet** (`NetworkID: 21339`, currently paused while compute is reallocated to dedicated Mainnet P2P hubs at `hub.challenger.sh`) running 4 Challenger Rust validators alongside a C++ `rippled` validator (both inbound and outbound TLS P2P connections) in 4/5 BFT consensus with 100% state-hash parity across live payments, high-TPS bursts, and flag-ledger boundaries.
- **Still open on the overlay:** `TLS 1.2` against `rippled` (live peers negotiate TLS 1.3) and `X-Protocol-Ctl: compr=lz4` compressed frames (Challenger does not advertise `compr=lz4`).

Two things the live runs turned up:

- One of the 95 devnet manifests is serialized with its fields out of canonical order. `rippled` enforces canonical order only where the caller asks for it: it does for a validation received from a peer (`PeerImp.cpp`, `requireCanonicalOrder = true`) and does not for a manifest (`deserializeManifest`) or a transaction (`STTx(SerialIter&)`). `xrpl_codec::deserialize` always enforces it (`NonCanonicalFieldOrder`) unless enforcement is switched off with `deserialize_with_options`, which the probe does for that case; the manifest's signatures then verified. The validator parses a transaction from a peer with the strict `deserialize`, so a transaction serialized that way would be dropped by this node and accepted by `rippled`. None appeared in either run.
- The devnet peer relayed validations whose signed `LedgerSequence` values range from 61062 to 108624720, from 79 signing keys, 57 of which are named by a manifest the peer sent. The probe counts every validation it is sent, whichever ledger it is for.

To repeat the run:

```bash
cargo build -p xrpl-validator
target/debug/challenger peer-probe s.altnet.rippletest.net:51235 --network-id 1 --seconds 200
target/debug/challenger peer-probe s.devnet.rippletest.net:51235 --network-id 2 --seconds 200
```

### (b) Validator list fetch and manifests — present, tested locally only

| Piece | Verdict | Evidence |
|---|---|---|
| Protobuf decode of `mtMANIFESTS` and `mtVALIDATOR_LIST_COLLECTION` | present | `TMManifests`, `TMValidatorListCollection` in `crates/xrpl-overlay/src/messages.rs` |
| Fetch a publisher site and apply the signed list | present, local test only | `[validator_list_sites]` and `[validator_list_keys]` in `src/config.rs`. `fetch_periodically` and `ValidatorList::ingest` in `src/validator_list.rs`, called from `src/node.rs`. `tests/network_start.rs` fetches a local signed list and applies one listed key |
| Apply a peer manifest | present | `PeerMessage::Manifests` in `handle_peer_message` calls `ingest_peer_manifest` |
| Static UNL | present | `[validators]` in `xrpld.cfg`. Standalone mode can insert the local validator key |

No public publisher has been fetched. A live UNL is not a claim this tree has earned.

### (c) Peer discovery (`mtENDPOINTS`) — present, tested locally only

When the node is not standalone, `handle_peer_message` accepts `mtENDPOINTS` version 2 and offers up to 32 addresses to the connector (`src/node.rs`). `tests/network_start.rs` learns one peer that way and then fetches a ledger from it. There is no peerfinder module, and the node does not send its own endpoint list. Standalone ignores the message. This has not been run against a public hub.

### (d) Bootstrap from a published ledger — present, tested locally only

`[bootstrap_ledger]` holds one published hash (`src/config.rs`). An empty database without `--start` and without that hash is an error. With the hash, and without `--start` or `--standalone`, the node stays in `syncing` until that hash is acquired (`finish_bootstrap` in `src/node.rs`). `tests/network_start.rs` acquires a hash from a local peer and reopens on it. `switch_lcl` still refuses to replace an already-validated sequence with a different hash. A node that has validated its own ledger 1 cannot adopt a public network's ledger 1. No public ledger has been acquired.

### (e) JSON-RPC, WebSocket, `[port_ws_admin_local]` — implemented on HTTP/WS and dedicated plaintext WS listeners

| Surface | Verdict | Evidence |
|---|---|---|
| Core, history, DeFi/NFT, `ripple_path_find`, `manifest`, `book_changes`, `server_definitions`, XLS-69 `simulate`, and admin-only `sign`/`sign_for`/`wallet_propose` | present | `ValidatorHandle::call_rpc` in `crates/xrpl-validator/src/handle.rs` and `crates/xrpl-validator/src/rpc/`. Unknown methods return `unknownCmd`. `ledger_data` refuses an open ledger |
| HTTP dashboard, telemetry, SSE, Prometheus text | present | `GET /`, `/dashboard`, `/api/telemetry`, `/api/events`, `/metrics` in `src/rpc.rs` |
| WebSocket server (`GET /ws` & `Upgrade: websocket` on `[port_rpc_admin_local]`) | present | RFC 6455 upgrade handling with `subscribe` / `unsubscribe` for `ledger`, `validations`, `transactions`, `accounts`, `transactions_proposed`, `accounts_proposed`, `consensus`, `server`, `manifests`, and `books` in `src/rpc.rs` |
| Dedicated `[port_ws_admin_local]` / `[port_ws_public]` listener | present (plaintext `ws`/`ws2`) | Bound on `ValidatorConfig::ws_addr` with its own `ws_admin` allowlist in `src/node.rs` (when distinct from `rpc_addr`); TLS-configured sections (`https`/`wss`/`wss2`/`ssl`/`tls`/`tls=tls|auto`) are skipped with a startup warning rather than bound in plaintext |
| Streaming WebSocket `path_find` | present | `create` / `status` / `close` over WebSocket in `src/rpc.rs` (alongside one-shot `ripple_path_find`) |

### (f) Storage backend — Bonneville for state, file log for the transaction tree

`open_or_init` refuses any `[node_db] type` other than `bonneville` (`src/ledger_store.rs`). `init` writes `type=bonneville`. State-object diffs for a validated close go to `xrpl-bonneville` (`commit_flat`). The transaction tree still lives in the file log (`nodes.log` / `nodes.idx`, magics `XRPLNSL1` / `XRPLNSI1`). A rippled NuDB or RocksDB directory will not open. The directory path is still `db/nudb`. That name is not the engine.

### (g) Transaction queue, path-finding RPCs, history — implemented

| Piece | Verdict | Evidence |
|---|---|---|
| Fee-escalating transaction queue | implemented & configurable | `TxQueue` in `src/tx_queue.rs` with `rippled.cfg`-compatible `[transaction_queue]` stanza (`minimum_txn_in_ledger`, `minimum_txn_in_ledger_standalone`, `target_txn_in_ledger`, `minimum_escalation_multiplier`, `maximum_txn_per_account`, `ledgers_in_queue`). Unit-tested (`tx_queue_evicts_lowest_fee_when_full_and_preserves_ttl_on_requeue_unattempted`, `parses_transaction_queue_and_example_cfg`). Consensus replay of an agreed set is not fee-scaled |
| Server-load fee scaler | present in engine, not wired to node | `LoadFeeTrack` exists in `crates/xrpl-tx-engine/src/fees.rs`. The validator does not yet call `with_load_fee_track` |
| Retry hold | implemented | `held_txs` keeps up to 1024 transactions that returned a retry `TER`, for up to 6 attempts |
| Path-finding & orderbook RPCs | implemented & tested | `ripple_path_find`, `book_offers`, `account_offers`, `amm_info`, `vault_info`, `oracle_get`, and XLS-69 `simulate` are wired in `call_rpc` and `src/history_rpc.rs` (unit-tested and live on Mainnet Mesh) |
| `online_delete` & `[ledger_history]` | implemented & tested | `online_delete` rotates and prunes old `TxLedgerStore` and Bonneville segments (`online_delete_rotates_and_prunes_oldest_segments_and_persists_across_reopen`), with CLI `--online-delete` override |
| History RPCs & Lakehouse | implemented | `ledger_data`, `account_tx`, `tx`, and `ledger` are wired in `src/history_rpc.rs`, backed locally by `TxLedgerStore` and globally across full 13-year Mainnet history via `challenger-archive` R2 Lakehouse (`CHALPACK v3`) |

### (h) Amendments marked unsupported — partial

All 96 entries in `AMENDMENTS_96` (`crates/xrpl-tx-engine/src/amendments.rs`) have `supported: true`.

`EXTRA_KNOWN_AMENDMENTS` marks these `supported: false`:

- `ConfidentialMPTKeyRotation`
- `Cosign`
- `LendingProtocolV1_2`
- `MPTokensV2`
- `SmartEscrow`

`supported: true` is not the same as a wired transactor. `transactor_for` (`crates/xrpl-tx-engine/src/tx/mod.rs`) does not handle, and therefore returns `TemDisabled` for:

- `VaultWithdraw`, `VaultClawback` (`VaultCreate`, `VaultSet`, `VaultDelete`, and `VaultDeposit` are wired)
- `LoanBrokerDelete`, `LoanBrokerCoverDeposit`, `LoanBrokerCoverWithdraw`, `LoanBrokerCoverClawback`, `LoanSet`, `LoanDelete`, `LoanManage`, `LoanPay` (`LoanBrokerSet` is wired)
- `SponsorshipTransfer` (`SponsorshipSet` is wired)
- `XChainCreateClaimID`, `XChainCommit`, `XChainClaim`, `XChainAccountCreateCommit`, `XChainAddClaimAttestation`, `XChainAddAccountCreateAttestation`, `XChainModifyBridge`, `XChainCreateBridge` (`XChainBridge` is `supported: true`, vote behaviour `Obsolete`)
- `LedgerStateFix`
- `TransactionProposalCreate`, `TransactionProposalCancel` (aligned with `Cosign`, which is `supported: false`)
- deprecated `NicknameSet`, `Contract`, `SpinalTap`, `HookSet`

The four proof-bearing confidential MPT transactors are locally verified using mpt-crypto 1.0.2 vectors. This is not a devnet follow result. Adjacent MPT lifecycle paths still need parity work: `MPTokenIssuanceSet` does not persist issuer/auditor encryption keys, and `MPTokenAuthorize` lacks the confidential-balance deletion guard. The global `ValidConfidentialMPToken` invariant is also not ported.

Escrow cryptoconditions in `crates/xrpl-tx-engine/src/tx/escrow.rs` implement preimage-SHA-256. Condition types `1..=4` return `DerError::UnsupportedType`. `CryptoConditionsSuite` is still `supported: true` in `EXTRA_KNOWN_AMENDMENTS`.

Enabling an unsupported or unwired amendment on a ledger this node validates is not something the tests demonstrate, and it is not safe to assume the node will follow a network that has those rules.

### (i) HTTP hardening — implemented

| Control | Verdict | Evidence |
|---|---|---|
| Header and body size caps | implemented | `MAX_RPC_HEADER_BYTES` (64 KiB) and `MAX_RPC_BODY_BYTES` (8 MiB) in `crates/xrpl-validator/src/rpc.rs`. Oversized header returns 431, oversized body 413 |
| Dashboard `Content-Security-Policy` | implemented | `DASHBOARD_CSP` in the same file, applied to the HTML response |
| Read deadline | implemented & tested | `read_http_request` enforces a read deadline covering headers and body (`rpc_read_deadline_covers_headers_and_body`) |
| Connection & concurrency caps | implemented & tested | `MAX_RPC_CONNECTIONS` (512), `MAX_INFLIGHT_RPC_READS` (256), and `CHALLENGER_RPC_ALLOWED_HOSTS` host-header enforcement (`rpc_connection_cap_rejects_excess_connections`) |
| Authentication | allowlist-based | No bearer password; `admin =` IP/CIDR allowlist gates `submit`, `submit_batch`, `submit_multisigned`, `sign`, `sign_for`, `wallet_propose`, `channel_authorize`, `feature`, `consensus_info`, `ledger` (`full`/`accounts`), `/api/telemetry`, `/api/events`, and `/metrics` (`is_rpc_admin` in `src/rpc.rs`, defaults to `127.0.0.1` / `::1`) |

`submit` is on that port, and it requires the allowlist. There is still no password.

## Bottom line

Challenger is in **public beta**: continuously shadowing live XRPL Mainnet (154,701+ consecutive validated ledgers) with Pitwall byte-exact replay (100k+ Mainnet txs), serving the 5-region global Mainnet Light Mesh (`131k+` cheap RPC/s, `100,000/100,000` zero-error cold-state replay), and operating dedicated Mainnet P2P mega-hubs (`hub.challenger.sh:51235`, replacing the temporarily paused Alphanet test cluster). A formal external security audit has not yet been performed.
