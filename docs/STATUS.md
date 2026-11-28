# Status

Locally verified against this repository's own tests and against local clusters of this binary. One thing has also been run against a public network: the outbound peer connection (TLS, handshake, and decoding of what the peer relays) was verified live against XRPL testnet and devnet on 2026-11-28; see gap (a). Nothing has been run against mainnet, and this node has not followed or agreed with any public ledger. Not for use with real funds, mainnet keys, or as a production validator.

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

6-byte big-endian framing, a pure-Rust Protobuf codec (no `protoc`), HTTP/1.1 `Upgrade: XRPL/2.2` and `XRPL/2.3`, `Session-Signature` over a 32-byte shared cookie, and a Tokio `OverlayManager` (`crates/xrpl-overlay/src/lib.rs`). Message types include transaction, proposal, validation, status, get-ledger, ledger-data, ping, and also manifests, endpoints, and validator-list collection (`src/framing.rs`, `src/messages.rs`). Compressed (LZ4) frames are parsed as headers and then rejected (`OverlayError::UnsupportedCompression` in `src/framing.rs`). TLS is optional (`TransportMode::Plain`, `Tls`, `Auto`) and uses OpenSSL through the `openssl` crate (built from source by its `vendored` feature), configured like `rippled`'s peer context: TLS 1.2 minimum, `rippled`'s default cipher list, renegotiation off, an ephemeral self-signed RSA-2048 certificate, and no peer-certificate verification. On a TLS connection the session cookie is derived from the TLS Finished messages, as `rippled` does (`src/tls.rs`).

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

- CLI (`--conf`, `--standalone`, `--start`, `--quorum`, `--peer-tls`, `init`, `peer-probe`, and the other flags in `CliArgs::help_text`) and an `xrpld.cfg` INI parser (`src/config.rs`).
- Genesis ledger 1 with the standard genesis account, or reload of an existing `FileNodeStore` (`src/ledger_store.rs`, `open_or_init`).
- Overlay plus consensus loop, signed validations, flag-ledger amendment voting, and a sync engine that can fetch a ledger or tx-set by hash from already-connected peers and backfill missing ancestors (`src/sync.rs`).
- JSON-RPC on `[port_rpc_admin_local]` only: `server_info`, `consensus_info`, `ledger`, `account_info`, `submit`, `feature` (`ValidatorHandle::call_rpc` in `src/node.rs`).
- On that same HTTP port: `GET /` and `GET /dashboard` (HTML), `GET /api/telemetry`, `GET /metrics` (`src/rpc.rs`).
- `xrpl-validator init` writes a config and key material for one node or a local mesh (`src/init.rs`).
- `xrpl-validator peer-probe <host:port>` dials one peer over TLS with a throwaway node key, listens, and reports the handshake, message counts, decode errors, and signature checks (`src/probe.rs`). It is a diagnostic. It does not sync, relay, or submit.

Outbound peers are the addresses in `[ips]` and `[ips_fixed]`, redialed by `run_peer_connector`. There is no other peer source.

## How it has been verified

All of the following are local except the last row, which is the only public-network run.

| Check | What it covers |
|---|---|
| `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`, `cargo doc --workspace --no-deps` | Workspace quality gate. Over 320 Rust tests. |
| `crates/xrpl-crypto/tests/rippled_vectors.rs`, `crates/xrpl-codec/tests/rippled_vectors.rs`, `crates/xrpl-shamap/tests/rippled_vectors.rs` | Vectors the test files attribute to `rippled` unit tests (hashes, keys, canonical DER, SHAMap cumulative hashes, ledger header). Not a live `rippled` process. |
| `crates/xrpl-tx-engine/tests/foundation_vectors.rs` | The 96 amendment names and `sha512_half` ids match `fixtures/mainnet-features.txt` and `fixtures/xrpld.cfg`. |
| `crates/xrpl-consensus/tests/multi_validator.rs` | In-process multi-validator RCPA, including avalanche and wrong-ledger recovery signals. |
| `crates/xrpl-overlay/tests/tls_overlay.rs` | The OpenSSL transport against peers written with the `openssl` crate directly: TLS 1.0 and 1.1 refused, TLS 1.2 and 1.3 accepted, plaintext refused in `Tls` mode, and `Session-Signature` rejected when it covers anything but the Finished-message cookie of that session (inbound, outbound, and through a TLS-terminating proxy). |
| `crates/xrpl-validator/tests/validator_cluster.rs` | Several processes of this binary: standalone submit, five-node agreement, restart, fork recovery, flag-ledger votes, TLS between these nodes. |
| `python3 e2e/run_e2e.py --tier all` | 22 harness self-tests plus 114 live tests (tiers 1–4) against `target/debug/xrpl-validator`. Opaque-box only. Roughly 12 minutes. |
| `xrpl-validator peer-probe`, verified live against testnet and devnet on 2026-11-28 | One outbound TLS peer connection per network to a public `rippled` hub, 200 seconds each. Handshake, keepalive, decoding of relayed traffic, and signature checks on it. Details and limits under gap (a). |

## What has not been verified

- Anything on XRPL mainnet.
- A `rippled` node dialing this node. Only the outbound direction has been run against `rippled` (gap (a)).
- Staying connected to a `rippled` peer for longer than the 200-second probe window, TLS 1.2 against `rippled` (both live sessions negotiated TLS 1.3), and compressed frames from `rippled`.
- Agreement of a ledger, transaction result, or validation produced by this node with a `rippled` node on a shared network. The probe checks signatures on what the network relays and re-hashes one ledger header. It does not build or validate a network ledger.
- A live fetch of a publisher's validator list, live use of `mtENDPOINTS`, and acquiring a real network ledger. The code for a configured publisher, bounded endpoint dialing, and an operator-pinned bootstrap hash is in this tree. The passing test was local (gaps (b), (c), and (d)).
- WebSocket, path-finding, and the rest of the `rippled` RPC surface. `ledger_data` and `account_tx` are implemented and were tested locally (gap (e)).
- The validator opening a NuDB directory, a RocksDB directory, or `xrpl-bonneville` (gap (f)).
- The fee queue. It is drafted in this tree and was not part of a passing test run. Path-finding RPCs and history deletion are still absent (gap (g)).
- Behaviour of the five amendments marked `supported: false`, and of transaction types that are not wired (gap (h)).
- A password on the HTTP port, read timeouts, and a connection cap. Admin methods are gated by the source-address allowlist, tested locally. An empty list denies access (gap (i)).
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

What it does not show:

- **Inbound from `rippled`.** No `rippled` node has dialed this node. The accepting side is verified locally only, against xrpl-rs peers and against clients written with the `openssl` crate directly.
- **TLS 1.2 against `rippled`.** Both live sessions negotiated TLS 1.3. TLS 1.2 is exercised locally only.
- **Mainnet**, and connections longer than 200 seconds.
- **Compressed frames.** This node does not offer `X-Protocol-Ctl: compr=lz4`, so the peers sent none. `try_decode_frame` still rejects a compressed frame.
- **Following the network.** The probe listens. It does not apply manifests, fetch a UNL, use the endpoints it is told about, or acquire a ledger beyond that one header. A validator pointed at a `rippled` peer through `[ips_fixed]` with `[peer_tls] tls` can now complete the handshake, and that is all it can do there: gaps (b), (c), and (d) are unchanged.

Two things the live runs turned up:

- One of the 95 devnet manifests is serialized with its fields out of canonical order. `rippled` enforces canonical order only where the caller asks for it: it does for a validation received from a peer (`PeerImp.cpp`, `requireCanonicalOrder = true`) and does not for a manifest (`deserializeManifest`) or a transaction (`STTx(SerialIter&)`). `xrpl_codec::deserialize` always enforces it (`NonCanonicalFieldOrder`) unless enforcement is switched off with `deserialize_with_options`, which the probe does for that case; the manifest's signatures then verified. The validator parses a transaction from a peer with the strict `deserialize`, so a transaction serialized that way would be dropped by this node and accepted by `rippled`. None appeared in either run.
- The devnet peer relayed validations whose signed `LedgerSequence` values range from 61062 to 108624720, from 79 signing keys, 57 of which are named by a manifest the peer sent. The probe counts every validation it is sent, whichever ledger it is for.

To repeat the run:

```bash
cargo build -p xrpl-validator
target/debug/xrpl-validator peer-probe s.altnet.rippletest.net:51235 --network-id 1 --seconds 200
target/debug/xrpl-validator peer-probe s.devnet.rippletest.net:51235 --network-id 2 --seconds 200
```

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
