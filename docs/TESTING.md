# Testing

This repository is an 8-crate Cargo workspace plus a Python end-to-end suite that is **not** a workspace member. `cargo test --workspace` never builds or runs `e2e/`.

The Rust workspace currently has over 320 tests. The end-to-end suite has 136 tests: 22 harness self-tests that need no binary, and 114 live tests in tiers 1–4. A full live run takes roughly 12 minutes.

This suite covers unit, integration, and multi-node cluster tests; live Devnet and Mainnet verification results are tracked in [STATUS.md](STATUS.md).

## Quality gate

From the repository root, in this order:

```bash
cargo fmt --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo doc --workspace --no-deps
```

Build the validator before any live end-to-end run:

```bash
cargo build -p xrpl-validator
python3 e2e/run_e2e.py --tier all -v
```

`cargo test --workspace` is necessary but not sufficient. The live suite is a separate process.

## Rust tests

Library crates use `#![warn(missing_docs)]` and `#![deny(unsafe_op_in_unsafe_fn)]`. Tests live in `crates/<crate>/tests/*.rs` (integration) and in `mod tests` inside source files (unit). Integration files are the ones that claim parity with `rippled` or exercise more than one module.

### Integration test files

| File | What it verifies | Where the vectors come from |
|---|---|---|
| `crates/xrpl-crypto/tests/rippled_vectors.rs` | `HashPrefix` tags, SHA-512Half (including amendment-name ids), Base58Check, passphrase seeds, genesis / `masterpassphrase` secp256k1 and Ed25519 keys, canonical low-S DER, Ed25519 `s < L` rejection, redacted `Debug` | In-file vectors. Names and comments cite `rippled` keypair and canonical-DER cases (`test_rippled_secp256k1_keypair_vectors`, `test_rippled_ed25519_keypair_vectors`, `test_secp256k1_high_s_rejection_and_rippled_canonical_der_vectors`). |
| `crates/xrpl-codec/tests/rippled_vectors.rs` | Bit-exact binary and JSON parity: single-sign and multi-sign transactions, `STValidation`, `STAmount` rates and bounds, `STIssue`, malformed payloads, nesting depth, MPT wire bounds | File header: differential suite against `rippled` C++ unit-test vectors. Includes the `masterpassphrase` `AccountSet` signing vector. |
| `crates/xrpl-shamap/tests/rippled_vectors.rs` | 16-way insert/delete cumulative hashes, leaf and inner hashes, `LedgerHeader` (`LWR\0`), collapse, depth-64 proofs, copy-on-write, forged proofs, sync wire formats, compressed vs full inner nodes | File header: `rippled` differential parity. `int_to_vuc` is documented as matching `rippled` `SHAMap_test.cpp`. Key hex strings are in the file. |
| `crates/xrpl-nodestore/tests/nodestore_integration.rs` | Memory and file stores agree; reopen, LRU, torn-tail and corrupt-index recovery, CRC bit-flip detection, compaction, five-ledger incremental snapshots, same-sequence fork switch | Constructed in the test. Not a captured NuDB or RocksDB database. |
| `crates/xrpl-overlay/tests/wire_vectors.rs` | 6-byte framing, every `MessageType` id, hand-computed Protobuf payloads, proposal / validation / transaction signature round-trips, SHAMap sync over `TMLedgerData`, handshake accept and reject cases, `make_shared_value_from_tls_finished` | Hand-computed in the file (`hand_computed_protobuf_wire_vectors`). Not a captured `rippled` packet log. |
| `crates/xrpl-overlay/tests/overlay_tcp.rs` | Localhost plain-TCP `OverlayManager`: 2- and 3-node handshake, self and duplicate rejection, broadcast, ping/pong, SHAMap sync, `max_peers`, shutdown under churn | Live sockets. No external vector file. |
| `crates/xrpl-overlay/tests/tls_overlay.rs` | TLS 1.2/1.3 handshakes, broadcast, and sync; rejection of plaintext, TLS 1.0/1.1, and a static cookie on TLS; `TransportMode::Auto`; `max_peers` 503; stalled-handshake shutdown | Local OpenSSL sessions. Checks the Finished-message binding and the peer’s session signature. |
| `crates/xrpl-consensus/tests/multi_validator.rs` | Five-validator happy path, disputed-transaction avalanche, close-time disagreement, minority wrong-ledger recovery, Byzantine validations, slow peer, async acquire that must not bow out | In-process engines and a deterministic `LedgerExecutor`. No `rippled` process. |
| `crates/xrpl-tx-engine/tests/foundation_vectors.rs` | `TER` table, the 96-amendment matrix against the fixture files, keylets, sandbox and `PaymentSandbox`, directories, 11 invariants, transactor auth / sequence / ticket / multisign, amendment voting | Amendment names and ids are checked against `fixtures/mainnet-features.txt` and `fixtures/xrpld.cfg` (`include_str!`). Other cases are constructed. |
| `crates/xrpl-tx-engine/tests/group_a_transactors.rs` | `AccountSet`, `SetRegularKey`, `SignerListSet`, `TicketCreate`, `EscrowCreate` / `Finish` / `Cancel`, including preimage-SHA-256 conditions and `TransactionEngine` dispatch | Constructed ledgers. Escrow DER cases live next to the parser in `src/tx/escrow.rs`. |
| `crates/xrpl-tx-engine/tests/group_b_transactors.rs` | `TrustSet`, `OfferCreate` / `OfferCancel` (including crossing, tick size, transfer rate), `Payment` and `flow` | Constructed ledgers. |
| `crates/xrpl-tx-engine/tests/m7_cross_cutting.rs` | MPT payment and `CheckCash` through `flow`, AMM as passive liquidity, `SetFee` refreshing the open-view fee cache | Constructed ledgers. |
| `crates/xrpl-tx-engine/tests/specialized_group_a.rs` | Checks, payment channels, `DepositPreauth`, `AccountDelete` | Constructed ledgers. |
| `crates/xrpl-tx-engine/tests/specialized_group_b.rs` | NFToken mint / burn / offer / accept / modify, page split and merge, IOU and MPT `Clawback` | Constructed ledgers. |
| `crates/xrpl-tx-engine/tests/specialized_group_c.rs` | AMM create / deposit / withdraw / vote / bid / delete / clawback and AMM math invariants | Constructed ledgers. |
| `crates/xrpl-tx-engine/tests/specialized_group_d.rs` | DID, Oracle, MPToken issuance, Credentials, permissioned domains, `DelegateSet`, `Batch` modes, `SetFee`, `UNLModify` on flag ledgers | Constructed ledgers. |
| `crates/xrpl-validator/tests/validator_cluster.rs` | Standalone submit path, 96-amendment `feature` RPC, five-validator consensus, disputed avalanche, catch-up, restart persistence, wrong-ledger recovery, flag-ledger voting, TLS 1.3 cluster, dashboard and `/metrics` | Amendment list from `fixtures/mainnet-features.txt`. Clusters are this binary only. |

### Notable unit-test modules

These are not a full inventory. They are the modules whose tests define a contract that integration files do not repeat.

| Module | What the unit tests cover |
|---|---|
| `crates/xrpl-codec/src/amount.rs`, `ser.rs`, `sign.rs`, `field.rs`, `vl.rs`, `path.rs` | `STAmount` edges, canonical serialization, signing prefixes, field codes, VL lengths, paths |
| `crates/xrpl-shamap/src/node.rs`, `node_id.rs`, `ledger_header.rs` | Node hash helpers, branch selection, header codec |
| `crates/xrpl-nodestore/src/object.rs`, `crc32.rs`, `cache.rs`, `memory.rs` | 9-byte `NodeObject` header, CRC-32, LRU, memory backend |
| `crates/xrpl-overlay/src/framing.rs`, `wire.rs`, `handshake.rs` | Header bounds, compressed-frame rejection, Protobuf round-trips, TCP cookie symmetry, `make_shared_value_from_tls_finished` (SHA-512 of each Finished message, XOR, `sha512_half`) |
| `crates/xrpl-consensus/src/engine.rs`, `validation.rs`, `dispute.rs`, `trie.rs`, `timing.rs`, `proposal.rs`, `parms.rs` | Phase machine, quorum, disputed-tx votes, ancestry trie, close-time rounding, proposal canonical bytes |
| `crates/xrpl-tx-engine/src/ter.rs`, `fees.rs`, `amendments.rs`, `invariants.rs`, `transactor.rs`, `keylet.rs`, `helpers.rs`, `tx/flow.rs`, `tx/amm_math.rs`, `tx/escrow.rs` | `TER` names and codes, `LoadFeeTrack` scaling, amendment id = `sha512_half(name)`, invariant failures, pipeline gates, keylets, payment flow, AMM `Number`, preimage cryptoconditions |
| `crates/xrpl-validator/src/config.rs`, `ledger_store.rs`, `sync.rs`, `node.rs`, `rpc.rs`, `init.rs`, `telemetry.rs` | `xrpld.cfg` parsing (including `[port_ws_admin_local]` into `ws_addr`), genesis and `switch_lcl` rules, ledger acquire, RPC error codes, init config rendering, Prometheus text |

`make_shared_value_from_tls_finished` is tested as a pure function. The live TLS path does not call it. See [STATUS.md](STATUS.md).

## Fixtures

`fixtures/mainnet-features.txt` is 96 amendment names, one per line. `fixtures/xrpld.cfg` is a `rippled`-shaped config whose `[amendments]` section is `sha512_half(name)` plus the name. Rust tests load them with `include_str!` from the crate manifest (`crates/xrpl-tx-engine/tests/foundation_vectors.rs`, `crates/xrpl-validator/tests/validator_cluster.rs`, `crates/xrpl-validator/src/config.rs`, `crates/xrpl-validator/src/ledger_store.rs`).

The end-to-end harness reads the same two files: `e2e/run_e2e.py` (`LOCAL_CFG_DIR`, `MAINNET_FEATURES_PATH`, `XRPLD_CFG_PATH`) and `e2e/harness/cluster.py` (`LOCAL_XRPLD_CFG`, `LOCAL_MAINNET_FEATURES`) resolve them relative to the repository root. Live tests call `load_mainnet_amendments()`, which fails if either file is missing.

## End-to-end suite

### Philosophy

`e2e/` is an opaque-box suite. It talks to the compiled `xrpl-validator` binary only through:

- CLI flags (`--conf`, `--standalone`, `--start`, `--quorum`, and the flags `ValidatorProcess` actually passes)
- a generated `xrpld.cfg` and the 96-amendment list
- on-disk `[node_db]` / `[database_path]` files
- HTTP JSON-RPC
- TCP `Upgrade: XRPL/2.2` framing and Protobuf messages

It does not link Rust crates and it is not a Cargo workspace member. It needs `python3` and the `cryptography` package (Ed25519, and secp256k1 cross-checks). There are no other pip dependencies. Codec, RFC 6979 secp256k1, Base58, and Protobuf in the harness are pure Python.

### Tiers

| Tier | Needs the binary | Role |
|---|---|---|
| `selftest` | No | 22 tests of the harness itself: crypto vectors, codec, 96-amendment hash check, overlay framing, mock RPC, cluster config, runner area-filter helpers |
| `1` | Yes | 42 happy-path tests, one module per feature area |
| `2` | Yes | 42 negative and boundary tests, same areas |
| `3` | Yes | 24 pairwise tests. Together they touch all 28 unordered `FA-i × FA-j` pairs |
| `4` | Yes | 6 multi-validator scenarios |
| `all` | Yes, except the self-test file still runs | Every `e2e/tests/test_*.py` file |

Self-test methods are the `def test_*` methods on the `unittest.TestCase` classes in `e2e/tests/test_harness_selftest.py`. Nested functions inside `test_per_method_e2e_test_decorator_and_case_areas_filtering` are not collected.

### Feature areas

| Area | What the live tests actually do |
|---|---|
| FA-1 | Boot, `server_info`, 96-amendment `feature` RPC, genesis ledger 1, validation seed vs pubkey, restart persistence. Tier 2: missing or malformed config, seed/token mutual exclusion, bad amendment lines, corrupt database, bad `feature` params. |
| FA-2 | secp256k1 low-S and Ed25519 payments, `TXN\0` hash vs `ledger` query, node public key and validation signature, regular-key authorization. Tier 2: high-S, wrong key, bad Base58, bad Ed25519, multisign quorum failures. |
| FA-3 | Extended field headers, memos, VL length boundary, XRP and IOU `STAmount`, account keylet vs `account_info`. Tier 2: truncated blobs, non-canonical amounts, unknown RPC method, missing account, bad ledger index. |
| FA-4 | `LWR\0` vs RPC, identical hashes across nodes, fee drops conservation, radix split and collapse. Tier 2: `tec` rollback still burns the fee, reserve floor, bad amounts, stale sequence, account-root and no-XRP-trustline invariants. |
| FA-5 | Payment, `AccountSet`, `SetRegularKey`, signer list, multisign, tickets. Tier 2: unfunded payment, redundant self-payment, key rotation, signer-list bounds, ticket bounds, conflicting `AccountSet` flags. |
| FA-6 | Trust line, IOU payment, DEX cross, offer cancel, escrow finish and cancel. Tier 2: illegal trust lines, freeze, offer flags, foreign offer cancel, escrow time and fulfillment errors. |
| FA-7 | `XRPL/2.2` upgrade, ping/pong, injected `TMTransaction`, capture of propose / validation / status, `TMGetLedger` → `TMLedgerData`. Tier 2: bad upgrade headers, bad session signature, self-connect, corrupt frames must not crash, missing ledger returns `reNO_LEDGER`. |
| FA-8 | `consensus_info`, close-time monotonicity, 80% UNL quorum, disputed-tx avalanche, lagging-node catch-up. Tier 2: sub-quorum stall, bad validation and proposal signatures ignored, close time clamped to parent+1, rogue minority proposal, `consensus_info` while idle. |

Tier 3 method names are the pair they cover, for example `test_fa1_fa4_restart_preserves_lwr_hashes_and_drops_conservation` and `test_fa6_fa7_fa8_overlay_offer_escrow_and_consensus_expiration_close_time`. One method can list several areas; the 24 methods cover 28 pairs because some tests carry more than two area tags.

Tier 4 (`e2e/tests/test_tier4_scenarios.py`):

1. `test_scenario_1_five_validator_unl_progression` — FA-1, FA-2, FA-4, FA-5, FA-8
2. `test_scenario_2_decentralized_economy_lifecycle` — FA-3, FA-4, FA-5, FA-6
3. `test_scenario_3_delegation_multisig_tickets_escrow` — FA-2, FA-3, FA-5, FA-6
4. `test_scenario_4_partition_lagging_catchup_and_fork_recovery` — FA-4, FA-7, FA-8
5. `test_scenario_5_crash_restart_persistence_and_96_amendments` — FA-1, FA-3, FA-4, FA-5
6. `test_scenario_6_disputed_tx_avalanche_and_contentious_close` — FA-2, FA-5, FA-7, FA-8

### CLI, environment, and exit codes

```bash
python3 e2e/run_e2e.py --tier selftest -v
python3 e2e/run_e2e.py --tier 1 --list
python3 e2e/run_e2e.py --tier 3 --area FA-5 --list
python3 e2e/run_e2e.py --tier 4 --area FA-6,FA-8 --dry-run
python3 e2e/run_e2e.py --tier 2 --bin target/debug/xrpl-validator -v
python3 e2e/run_e2e.py --tier all -v
```

| Option | Default | Effect |
|---|---|---|
| `--tier {selftest,1,2,3,4,all}` | `all` | File globs in `TIER_PATTERNS` inside `e2e/run_e2e.py` |
| `--area FA-1` … `FA-8` | all areas | Repeatable or comma-separated. Matched by `_case_areas`: `FEATURE_AREAS` / `AREAS` / `FEATURE_AREA` on the method and class, plus an `fa[1-8]` module-name match |
| `--bin PATH` | `target/debug/xrpl-validator` under the repo root | Must exist and be executable for a live tier. Not checked for `--list`, `--dry-run`, or `--tier selftest` |
| `--list` | off | Print test ids and a count, then exit. Does not spawn nodes |
| `--dry-run` | off | Import the harness, discover tests, and render a sample `xrpld.cfg`. Does not spawn nodes |
| `--keep-tmp` | off | Keep node directories after a pass |
| `-v` / `--verbose` | off | `unittest` verbosity 2 |

Environment variables, from `e2e/run_e2e.py` and `e2e/harness/cluster.py`:

| Variable | Who reads it | Meaning |
|---|---|---|
| `XRPL_VALIDATOR_BIN` | `ClusterManager` | Binary path. `run_e2e.py` **overwrites** this from `--bin` before tests run, so exporting it does not override `--bin` |
| `XRPL_E2E_KEEP_TMP` | `ClusterManager` | `"1"` keeps working directories |
| `XRPL_E2E_DRY_RUN` | `ClusterManager` | `"1"` skips process spawn. The runner sets this from `--dry-run` |
| `XRPL_E2E_VERBOSE` | nobody | The runner sets it from `-v`. Verbosity is the flag, not this variable |

Exit status: `0` only when discovery succeeded and every matched test passed (and at least one test ran). `1` when the list is empty or a test fails. `2` on an invalid area, an import or discovery error, a bad amendment fixture when that file exists, or a missing binary on a live run.

On failure, or when `--keep-tmp` is set, `ClusterManager` leaves each node's directory (config, `stdout.log`, `stderr.log`, `debug.log`, `db/`). Passing tests delete those directories and release ports.

## How to add a test

Rust, in the crate that owns the behaviour:

1. Prefer a unit test next to the function when the contract is local (a hash, a `TER`, a parse error).
2. Prefer `crates/<crate>/tests/*.rs` when the test needs several modules or a vector file.
3. If the claim is "`rippled` does X", put the vector in the test and name the `rippled` source in a comment. Do not change a hash, wire byte, or `TER` code without a failing test that states the expected value.
4. Amendment-list changes must update both `fixtures/mainnet-features.txt` and `fixtures/xrpld.cfg`.

End-to-end:

1. Add a `def test_*` method on the existing tier class, or a new `e2e/tests/test_tierN_*.py` file that matches the glob in `TIER_PATTERNS`.
2. Decorate with `@e2e_test(tier=..., area="FA-n")` or `areas=(...)`. Tier 3 and 4 must put areas on the **method**. A class-level area tag is how tiers 1 and 2 bind a whole module; tiers 3 and 4 do not set one.
3. Talk to the node only through `e2e/harness/` (`RpcClient`, `ClusterManager`, `overlay`). Do not import Rust or shell out to `cargo`.
4. Run `python3 e2e/run_e2e.py --tier N --area FA-n --list` and confirm the new id appears before a live run.

## What is not tested

- Any `rippled` process. Clusters are this binary talking to itself.
- XRPL mainnet, testnet, or a published ledger hash as the starting chain.
- TLS `Session-Signature` agreement with `rippled` (the live cookie is not the Finished-message value; see [STATUS.md](STATUS.md)).
- `mtMANIFESTS`, `mtVALIDATORLIST` / publisher-site fetch, and `mtENDPOINTS` / peerfinder. The messages can be decoded; the node drops them.
- WebSocket, `[port_ws_admin_local]` actually listening, and almost all `rippled` JSON-RPC methods.
- Opening a NuDB or RocksDB `node_db`. The file store is a different format.
- Transaction-queue fee escalation on the running node, path-finding RPCs, and `online_delete`.
- HTTP authentication, admin allow-lists, and read timeouts.
- LZ4 compressed overlay frames (decoded headers are rejected).
- Transaction types that `transactor_for` does not wire (`TemDisabled`), including the amendments marked `supported: false`.

Details and file references are in [STATUS.md](STATUS.md).
