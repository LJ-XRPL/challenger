# Status

Locally verified against this repository's own tests and against local clusters of this binary. Not proven against XRPL mainnet or testnet. Not for use with real funds, mainnet keys, or as a production validator.

There are no throughput, latency, or capacity figures in this document. None have been measured against a public network.

## What is implemented

Eight crates, workspace edition 2021, version `0.1.0`. The composition binary is `xrpl-validator`.

### `xrpl-crypto`

SHA-512Half, `HashPrefix` domain tags (`TXN\0`, `STX\0`, `SMT\0`, `VAL\0`, `PRP\0`, `MAN\0`, `LWR\0`, and the SHAMap leaf/inner tags), XRPL Base58Check, `AccountId`, secp256k1 and Ed25519 derivation from a seed or passphrase, signing, and canonical verification (low-S DER; Ed25519 `s < L`). See `crates/xrpl-crypto/src/lib.rs`.

### `xrpl-codec`

Canonical binary codec, `SField` registry, variable-length prefixes, `STAmount` (XRP, IOU, MPT) and rounding, path sets, JSON conversion, and signing serialization. Depends only on `xrpl-crypto`. See `crates/xrpl-codec/src/lib.rs`.

### `xrpl-shamap`

16-way radix SHAMap, copy-on-write snapshots, tree diff, inclusion and exclusion proofs, partial-sync wire codecs, and `LedgerHeader` hashing (`LWR\0`). Depends only on `xrpl-crypto`. See `crates/xrpl-shamap/src/lib.rs`.

### `xrpl-nodestore`

Content-addressed `NodeObject` values with a 9-byte header the crate documents as matching `rippled`'s type codes `0..=4` (`crates/xrpl-nodestore/src/lib.rs`, `src/object.rs`). Two backends: `MemoryNodeStore` and `FileNodeStore`. The file backend is an append-only log plus index (`nodes.log` magic `XRPLNSL1`, `nodes.idx` magic `XRPLNSI1`, format version 1) with a CRC-32 per record and an LRU cache (`crates/xrpl-nodestore/src/file.rs`). Ledger snapshot save/load sits on top (`src/ledger.rs`). This is not a NuDB or RocksDB database.

### `xrpl-overlay`

6-byte big-endian framing, a pure-Rust Protobuf codec (no `protoc`), HTTP/1.1 `Upgrade: XRPL/2.2` and `XRPL/2.3`, `Session-Signature` over a 32-byte shared cookie, and a Tokio `OverlayManager` (`crates/xrpl-overlay/src/lib.rs`). Message types include transaction, proposal, validation, status, get-ledger, ledger-data, ping, and also manifests, endpoints, and validator-list collection (`src/framing.rs`, `src/messages.rs`). Compressed (LZ4) frames are parsed as headers and then rejected (`OverlayError::UnsupportedCompression` in `src/framing.rs`). TLS 1.3 is optional (`TransportMode::Plain`, `Tls`, `Auto`) via rustls, with an ephemeral self-signed certificate and a verifier that accepts any peer certificate (`src/tls.rs`).

### `xrpl-consensus`

Ripple consensus as a state machine: proposals, disputed transactions, avalanche votes, close-time rounding, signed validations, UNL quorum, a ledger-ancestry trie, and wrong-ledger / acquire signals (`crates/xrpl-consensus/src/lib.rs`). It depends on `xrpl-crypto`, `xrpl-codec`, and `xrpl-shamap`. It does not depend on `xrpl-tx-engine`, `xrpl-overlay`, or `xrpl-nodestore`.

The trusted UNL is a set of keys passed in by the caller. This crate does not fetch a publisher list.

### `xrpl-tx-engine`

Ledger views (`ReadView`, `OpenView`, `ApplyView`, `Sandbox`, `PaymentSandbox`), keylets, directory pages, a 4-stage transactor pipeline (preflight, preclaim, apply, invariants), `TER` codes, fee settings, and a `LoadFeeTrack` type (`crates/xrpl-tx-engine/src/lib.rs`, `src/transactor.rs`, `src/fees.rs`).

`AMENDMENTS_96` in `crates/xrpl-tx-engine/src/amendments.rs` lists 96 amendments, all with `supported: true`, aligned with `fixtures/mainnet-features.txt`. `EXTRA_KNOWN_AMENDMENTS` lists 18 further names from `rippled`'s feature table. Five of those are `supported: false` (listed under gap (h)).

`transactor_for` in `crates/xrpl-tx-engine/src/tx/mod.rs` wires 51 transaction types, including payment, trust line, offer, escrow, account and signer-list operations, tickets, checks, payment channels, deposit preauth, account delete, NFToken, clawback, AMM, DID, oracle, MPToken issuance (V1 operations), credentials, permissioned domains, delegate, batch, and the pseudo-transactions `EnableAmendment`, `SetFee`, and `UNLModify`. Any other `TransactionType` returns `None` and preflight yields `TemDisabled`.

Payment path execution for a transaction that already carries paths is in `src/tx/flow.rs`. That is not a path-finding RPC.

Depends on `xrpl-crypto`, `xrpl-codec`, and `xrpl-shamap` only.

### `xrpl-validator`

The node process (`crates/xrpl-validator/src/main.rs`, `src/node.rs`):

- CLI (`--conf`, `--standalone`, `--start`, `--quorum`, `--peer-tls`, `init`, and the other flags in `CliArgs::help_text`) and an `xrpld.cfg` INI parser (`src/config.rs`).
- Genesis ledger 1 with the standard genesis account, or reload of an existing `FileNodeStore` (`src/ledger_store.rs`, `open_or_init`).
- Overlay plus consensus loop, signed validations, flag-ledger amendment voting, and a sync engine that can fetch a ledger or tx-set by hash from already-connected peers and backfill missing ancestors (`src/sync.rs`).
- JSON-RPC on `[port_rpc_admin_local]` only: `server_info`, `consensus_info`, `ledger`, `account_info`, `submit`, `feature` (`ValidatorHandle::call_rpc` in `src/node.rs`).
- On that same HTTP port: `GET /` and `GET /dashboard` (HTML), `GET /api/telemetry`, `GET /metrics` (`src/rpc.rs`).
- `xrpl-validator init` writes a config and key material for one node or a local mesh (`src/init.rs`).

Outbound peers are the addresses in `[ips]` and `[ips_fixed]`, redialed by `run_peer_connector`. There is no other peer source.

## How it has been verified

All of the following are local. None of them is a public-network run.

| Check | What it covers |
|---|---|
| `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `cargo doc --workspace --no-deps` | Workspace quality gate. Over 320 Rust tests. |
| `crates/xrpl-crypto/tests/rippled_vectors.rs`, `crates/xrpl-codec/tests/rippled_vectors.rs`, `crates/xrpl-shamap/tests/rippled_vectors.rs` | Vectors the test files attribute to `rippled` unit tests (hashes, keys, canonical DER, SHAMap cumulative hashes, ledger header). Not a live `rippled` process. |
| `crates/xrpl-tx-engine/tests/foundation_vectors.rs` | The 96 amendment names and `sha512_half` ids match `fixtures/mainnet-features.txt` and `fixtures/xrpld.cfg`. |
| `crates/xrpl-consensus/tests/multi_validator.rs` | In-process multi-validator RCPA, including avalanche and wrong-ledger recovery signals. |
| `crates/xrpl-validator/tests/validator_cluster.rs` | Several processes of this binary: standalone submit, five-node agreement, restart, fork recovery, flag-ledger votes, TLS 1.3 between these nodes. |
| `python3 e2e/run_e2e.py --tier all` | 22 harness self-tests plus 114 live tests (tiers 1–4) against `target/debug/xrpl-validator`. Opaque-box only. Roughly 12 minutes. |

## What has not been verified

- Connecting to XRPL mainnet or testnet, or to any `rippled` node.
- Agreement of a ledger hash, transaction hash, or validation with a `rippled` node on a shared network.
- TLS `Session-Signature` interoperability with `rippled` (gap (a); the algorithms differ, and no interop run exists in this tree).
- Fetching a UNL from a publisher, applying manifests, or discovering peers (gaps (b) and (c)).
- Starting from a published network ledger instead of this program's own genesis (gap (d)).
- The `rippled` JSON-RPC and WebSocket surface beyond the six methods above (gap (e)).
- Reading or writing a NuDB or RocksDB node store (gap (f)).
- Fee-escalating transaction queue, path-finding RPCs, and history deletion (gap (g)).
- Behaviour of the five amendments marked `supported: false`, and of transaction types that are not wired (gap (h)).
- HTTP authentication and timeouts (gap (i)).
- An external security audit. There has not been one. See [SECURITY.md](../SECURITY.md).

## Known gaps

Verdicts are against the source as it is, not against a roadmap. "Partial" means some of the mechanism exists and the rest does not.

### (a) TLS session cookie — partial

`rippled` derives the shared value from the TLS Finished messages. This tree implements that function and does not use it on the connection.

| Piece | Where | Used on the wire? |
|---|---|---|
| `make_shared_value_from_tls_finished` | `crates/xrpl-overlay/src/handshake.rs` | No. Comment cites `rippled` `Handshake.cpp` (`SSL_get_finished` / `SSL_get_peer_finished`, SHA-512 each, XOR, `sha512_half`). Callers are the unit test in that file and `crates/xrpl-overlay/tests/wire_vectors.rs`. |
| `export_tls_session_cookie` | `crates/xrpl-overlay/src/tls.rs` | Yes, for TLS. rustls `export_keying_material` with label `EXPORTER-XRPL-SESSION-COOKIE`, 32 bytes. `accept_tls` / `connect_tls` return that cookie. |
| Plain-TCP cookie | `crates/xrpl-validator/src/node.rs` (`sha512_half` of the ASCII bytes `XRPL-PLAIN-TCP`) and `derive_tcp_session_cookie` in `handshake.rs` | The validator sets the static hash before `OverlayManager::start`. `crates/xrpl-overlay/src/manager.rs` replaces `shared_cookie` with the exporter value only after a TLS handshake. |

A peer that uses the Finished-message derivation will not compute the same 32 bytes, so `Session-Signature` verification cannot succeed in either direction. That interop failure has not been executed against a `rippled` process; it follows from the two algorithms. Whether a given `rippled` build still accepts plaintext peers is not determined from this source. This node's plaintext cookie is not the Finished-message value either.

### (b) Validator list fetch and manifests — partial

| Piece | Verdict | Evidence |
|---|---|---|
| Protobuf decode of `mtMANIFESTS` and `mtVALIDATOR_LIST_COLLECTION` | present | `TMManifests`, `TMValidatorListCollection` in `crates/xrpl-overlay/src/messages.rs`; type ids in `src/framing.rs` |
| Apply those messages, or fetch a publisher site | absent | `handle_peer_message` in `crates/xrpl-validator/src/node.rs` ends in `_ => {}`. No send of either message anywhere under `crates/xrpl-validator/`. No HTTP client. Config sections parsed in `src/config.rs` do not include a validator-list site or URL |
| Static UNL | present | `[validators]` in `xrpld.cfg` (`src/config.rs`). Standalone mode can insert the local validator key (`src/node.rs`). `UNLModify` exists as a pseudo-transaction in `crates/xrpl-tx-engine/src/tx/pseudo.rs` |

A node does not learn validators from the network. The UNL is whatever was written into the config.

### (c) Peer discovery (`mtENDPOINTS` / peerfinder) — absent

`TMEndpoints` is decoded in `crates/xrpl-overlay/src/messages.rs` and dropped by the same `_ => {}` arm in `crates/xrpl-validator/src/node.rs`. Nothing in the validator crate sends endpoints. There is no peerfinder module.

Peers come only from `[ips]` and `[ips_fixed]`, dialed in a loop by `run_peer_connector` (`crates/xrpl-validator/src/node.rs`). Inbound connections that complete the handshake are accepted. Addresses are not learned from traffic.

### (d) Bootstrap from a network ledger — absent

`LedgerManager::open_or_init` (`crates/xrpl-validator/src/ledger_store.rs`) either creates genesis ledger 1 (`--start`, genesis account, full native balance, amendments from config) or opens an existing `nodes.log`. An empty database without `--start` is an error. There is no config key for a published ledger hash, a network genesis, or a download URL. The parsed section set in `src/config.rs` has no such section.

After start, `SyncEngine::start_acquire_ledger` (`crates/xrpl-validator/src/sync.rs`) can fetch a ledger **by hash** when consensus emits `AcquireLedger`, and can backfill ancestors. That is catch-up along a hash the local engine has already decided to acquire, between peers of this program. `switch_lcl` refuses to replace an already-validated sequence with a different hash (`ledger_store.rs`). A node that has validated its own ledger 1 cannot adopt a public network's ledger 1.

### (e) JSON-RPC, WebSocket, `[port_ws_admin_local]` — partial

| Surface | Verdict | Evidence |
|---|---|---|
| JSON-RPC methods `server_info`, `consensus_info`, `ledger`, `account_info`, `submit`, `feature` | present | `ValidatorHandle::call_rpc` in `crates/xrpl-validator/src/node.rs`. Unknown methods return `unknownCmd` |
| HTTP dashboard, telemetry, Prometheus text | present | `GET /`, `/dashboard`, `/api/telemetry`, `/metrics` in `crates/xrpl-validator/src/rpc.rs`. Same listener as RPC (`spawn_rpc_server` only) |
| WebSocket server | absent | No upgrade handling, no `ws_addr` use outside `src/config.rs` |
| `[port_ws_admin_local]` | absent (parsed only) | Stored on `ValidatorConfig::ws_addr` (`src/config.rs`). `ValidatorNode::start` binds `cfg.rpc_addr` and never `ws_addr`. The unit test at the bottom of `config.rs` checks parsing, not a listen socket |
| The rest of the `rippled` RPC surface (`account_tx`, `tx`, `ledger_data`, `book_offers`, `ripple_path_find`, `subscribe`, and so on) | absent | Not in the `call_rpc` match |

`fixtures/xrpld.cfg` contains a `[port_ws_admin_local]` section. That shows the parser accepts the section. It does not show that the port is served.

### (f) Storage backend — absent as a NuDB/RocksDB store

The on-disk backend is the custom log in `crates/xrpl-nodestore/src/file.rs` (`XRPLNSL1` / `XRPLNSI1`). `LedgerManager::open_or_init` always calls `FileNodeStore::open` (`crates/xrpl-validator/src/ledger_store.rs`). `NodeDbConfig::db_type` defaults to the string `NuDB` and is parsed from `[node_db] type` (`src/config.rs`), and `src/init.rs` writes `type=NuDB`, but `db_type` is never read by the store. A `rippled` NuDB or RocksDB directory will not open as this database.

The 9-byte object header is a separate claim (type codes in `src/object.rs`). Sharing that header does not make the log format compatible.

### (g) Transaction queue, path-finding RPCs, history — partial

| Piece | Verdict | Evidence |
|---|---|---|
| Fee-escalating transaction queue (`TxQ`, `terQUEUED`, `telCAN_NOT_QUEUE*`) | absent on the node | Those `TER` names exist in `crates/xrpl-tx-engine/src/ter.rs`. No queue type uses them. `LoadFeeTrack` in `src/fees.rs` can scale a fee, and `TransactionEngine::with_load_fee_track` can attach one (`src/tx/mod.rs`). `crates/xrpl-validator` never constructs a `LoadFeeTrack`. `handle_inbound_transaction` and submit apply with `ApplyFlags::NONE` (`src/node.rs`). `FeeEscalation` is one of the 96 and is marked `supported: true` (`src/amendments.rs`) but nothing in the validator consults that flag for fees |
| Retry hold | present, and it is not a TxQ | `held_txs` in `src/node.rs` keeps up to 1024 transactions that returned a retry `TER`, for up to 6 attempts |
| Path-finding RPCs | absent | No `ripple_path_find` or `book_offers` in `call_rpc`. `src/tx/flow.rs` only executes paths already on a transaction |
| `online_delete`, `advisory_delete`, `[ledger_history]` | absent (parsed only) | Fields on `NodeDbConfig` and `LedgerHistorySetting` in `src/config.rs`. `init.rs` writes `online_delete=512`. No other crate reads `online_delete` or `ledger_history`. Closed ledgers stay in the log until something outside this program deletes the directory |
| History RPCs (`account_tx`, `tx`, `ledger_data`) | absent | Not in `call_rpc`. `recent_ledger_history` in `ledger_store.rs` is an in-memory telemetry list, not retention |

### (h) Amendments marked unsupported — partial

All 96 entries in `AMENDMENTS_96` (`crates/xrpl-tx-engine/src/amendments.rs`) have `supported: true`.

`EXTRA_KNOWN_AMENDMENTS` marks these `supported: false`:

- `ConfidentialMPTKeyRotation`
- `Cosign`
- `LendingProtocolV1_2`
- `MPTokensV2`
- `SmartEscrow`

`supported: true` is not the same as a wired transactor. `transactor_for` (`crates/xrpl-tx-engine/src/tx/mod.rs`) does not handle, and therefore returns `TemDisabled` for:

- `VaultCreate`, `VaultSet`, `VaultDelete`, `VaultDeposit`, `VaultWithdraw`, `VaultClawback` (`SingleAssetVault` is `supported: true`)
- `LoanBrokerSet`, `LoanBrokerDelete`, `LoanBrokerCoverDeposit`, `LoanBrokerCoverWithdraw`, `LoanBrokerCoverClawback`, `LoanSet`, `LoanDelete`, `LoanManage`, `LoanPay` (`LendingProtocol` and `LendingProtocolV1_1` are `supported: true`)
- `ConfidentialMPTConvert`, `ConfidentialMPTMergeInbox`, `ConfidentialMPTConvertBack`, `ConfidentialMPTSend`, `ConfidentialMPTClawback`, `ConfidentialMPTMirrorUpdate`, `ConfidentialMPTHolderKeyUpdate` (`ConfidentialTransfer` is `supported: true`)
- `SponsorshipSet`, `SponsorshipTransfer` (`Sponsor` is `supported: true`)
- `XChainCreateClaimID`, `XChainCommit`, `XChainClaim`, `XChainAccountCreateCommit`, `XChainAddClaimAttestation`, `XChainAddAccountCreateAttestation`, `XChainModifyBridge`, `XChainCreateBridge` (`XChainBridge` is `supported: true`, vote behaviour `Obsolete`)
- `LedgerStateFix`
- `TransactionProposalCreate`, `TransactionProposalCancel` (aligned with `Cosign`, which is `supported: false`)
- deprecated `NicknameSet`, `Contract`, `SpinalTap`, `HookSet`

Escrow cryptoconditions in `crates/xrpl-tx-engine/src/tx/escrow.rs` implement preimage-SHA-256. Condition types `1..=4` return `DerError::UnsupportedType`. `CryptoConditionsSuite` is still `supported: true` in `EXTRA_KNOWN_AMENDMENTS`.

Enabling an unsupported or unwired amendment on a ledger this node validates is not something the tests demonstrate, and it is not safe to assume the node will follow a network that has those rules.

### (i) HTTP hardening — partial

| Control | Verdict | Evidence |
|---|---|---|
| Header and body size caps | present | `MAX_RPC_HEADER_BYTES` (64 KiB) and `MAX_RPC_BODY_BYTES` (8 MiB) in `crates/xrpl-validator/src/rpc.rs`. Oversized header returns 431, oversized body 413 |
| Dashboard `Content-Security-Policy` | present | `DASHBOARD_CSP` in the same file, applied to the HTML response |
| Read or write timeout | absent | `read_http_request` loops on `TcpStream::read` with no deadline |
| Connection cap or slow-loris handling | absent | `spawn_rpc_server` accepts and spawns with no limit |
| Authentication | absent | No `Authorization` check, no shared secret, no admin password |
| `admin =` allow-list | absent (parsed only) | `PortConfig::admin` in `src/config.rs`. `rpc.rs` never reads it. `init.rs` writes `admin = 0.0.0.0`. The RPC listener will answer any client that can open the TCP port |

`submit` is on that same unauthenticated port.

## Bottom line

The crates implement a large slice of the ledger, consensus, and peer protocol, and the local tests exercise that slice against itself. The gaps above are why this tree cannot be treated as a follower of a public XRPL network, and why it must not be given real funds or mainnet keys.
