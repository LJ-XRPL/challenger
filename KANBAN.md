# `xrpl-rs` Disk-Backed Swarm Kanban Board

> **Anti-Compaction Architecture**: This file and `specs/*.md` are the authoritative state for the `xrpl-rs` rewrite (Option A: Consensus + Ledger-Sync Validator First, expanding to core transaction execution). Every subagent worker reads its assigned spec in `specs/`, implements its crate, passes `cargo test`, and updates its card status here.

## Columns

### Backlog

> Cards CARD-15 to CARD-22 come from an external review of `0f2b235` (2026-12-01). Builds and tests ran in an isolated container (`--network none`, no host mounts, no keys) on Rust 1.95, plus a host run on 1.94. Nothing in these cards was run against a public network. Challenger is still not ready for a public network.

- [ ] **CARD-15** ([#1](https://github.com/LJ-XRPL/challenger/issues/1)): `xrpl-validator` — clean checkout does not compile: `src/dashboard.rs` embeds `../assets/hero.jpg` and `../assets/icon-192.png`, and `crates/xrpl-validator/assets/` is not committed
  - Evidence: `cargo build --workspace` at `0f2b235` fails with `couldn't read crates/xrpl-validator/src/../assets/hero.jpg: No such file or directory` (`dashboard.rs:5`, `:8`). The files exist only as `light/hero.jpg` and `light/icon-192.png`. Expected: a fresh clone builds. rippled: n/a.
  - Fix: commit the two assets under `crates/xrpl-validator/assets/`, or `include_bytes!("../../../light/…")`. Verify with `git clone` into an empty directory, then `cargo build --workspace --locked`.
- [ ] **CARD-16** ([#2](https://github.com/LJ-XRPL/challenger/issues/2)): workspace — undeclared minimum toolchain: code needs Rust ≥ 1.88 (`slice::as_chunks`, `xrpl-crypto/src/elgamal.rs:286`) and ≥ 1.95 (`AtomicUsize::try_update`, `xrpl-light-relay/src/main.rs:963`), but there is no `rust-version` and no `rust-toolchain.toml`
  - Evidence: on 1.85 `xrpl-crypto` fails with `E0658 slice_as_chunks`. On 1.91 and 1.94 `xrpl-light-relay` fails with `E0658 atomic_try_update`. On 1.95 the workspace builds. `CONTRIBUTING.md` says "use a current stable rustc" and the repo `Dockerfile` pins `rust:1.86`.
  - Fix: set `rust-version = "1.95"` in `[workspace.package]` and add `rust-toolchain.toml`. Alternatively, replace `try_update` with a `compare_exchange` loop to lower the floor.
- [ ] **CARD-17** ([#3](https://github.com/LJ-XRPL/challenger/issues/3)): workspace — the quality gate in `CONTRIBUTING.md` fails at HEAD
  - Evidence (`0f2b235`; clippy and fmt on Rust 1.91 and 1.94, tests on 1.95):
    - `cargo clippy --all-targets -- -D warnings` exits 1 with `nonminimal_bool` at `xrpl-bonneville/src/recover.rs:284`, `:290`, `xrpl-tx-engine/src/invariants.rs:1878`, `tx/flow/strand.rs:620` and `tx/lending_set.rs:306`. Clippy was not run on `xrpl-validator` or `xrpl-light-relay`, which need 1.95 (CARD-16).
    - `cargo fmt --check` exits 1 with 13 hunks: `xrpl-light-client/src/main.rs` (1), `xrpl-validator/src/handle.rs` (1), `xrpl-validator/src/history_rpc.rs` (11).
    - `cargo test --workspace` gives 651 passed, 1 failed, 10 ignored. The failure is tracked privately.
    - Expected: all four gate commands pass, as `docs/STATUS.md` states.
  - Fix: apply the clippy suggestions and `cargo fmt`. Add a `ci.yml` workflow that runs the four gate commands on every push and PR. `.github/workflows/` has only `release-light.yml`, and `pitwall-corpus.yml` sits in `tools/xrpl-pitwall/ci/`, where GitHub never runs it.
- [ ] **CARD-18** ([#4](https://github.com/LJ-XRPL/challenger/issues/4)): `e2e` — the live end-to-end suite cannot start a node: `harness/cluster.py:175` defaults `node_db_type = "NuDB"`, and the validator refuses any type other than `bonneville` (since `355daeb`, 2026-11-28)
  - Evidence: `python3 e2e/run_e2e.py --tier all` reports 22 harness self-tests OK and every live test `ERROR`. Each one shows `ValidatorStartError … node_db type NuDB is not opened; use type=bonneville`. `docs/STATUS.md` and `docs/TESTING.md` still list "114 live tests (tiers 1–4)" as part of the verification matrix.
  - With `node_db_type` patched to `bonneville` locally, the suite gives 136 run, 112 passed, 24 errors (744 s, isolated container, Python 3.12). Both remaining causes are harness drift, not node defects:
    - 23 tests (FA-7, FA-8, tier 3, tier 4) fail with `ConnectionResetError`. `harness/overlay.py` dials the peer port in plaintext `XRPL/2.2`, while the validator now defaults to `TransportMode::Tls` (`crates/xrpl-validator/src/config.rs:203`, `:651`). The node is right to refuse plaintext peers.
    - `test_tier4_scenarios.py:703` and `:725` read `vtx["meta"]`, but expanded `ledger` transactions use rippled's `metaData` key (`history_rpc.rs:1756`). `test_tier3_pairwise.py:71` already accepts both.
  - Fix:
    - Default `node_db_type` to `bonneville`.
    - Have the cluster config set `[peer_tls] plain` (or teach `OverlayPeerClient` TLS plus the Finished-message cookie).
    - Accept `meta` or `metaData` in tier 4.
    - Add the e2e tiers to CI.
    - Verify with `python3 e2e/run_e2e.py --tier all --bin target/debug/challenger`: 136/136.
- [ ] **CARD-19** ([#5](https://github.com/LJ-XRPL/challenger/issues/5)): `deploy` — the repo `Dockerfile` cannot build, and its default command joins a public network
  - Evidence: the base image `rust:1.86-bookworm` is below the floor in CARD-16. `.dockerignore` excludes `bench/`, but the Dockerfile runs `COPY bench ./bench`. The assets from CARD-15 are missing. `CMD` and `docker-compose.yml` both pass `--net` and publish `51295` on all interfaces, while `SECURITY.md` says "Do not point it at a public network."
  - Fix: base the image on `rust:1.95-bookworm`, drop the `bench` copy, and make the default command `--standalone` with loopback-only ports. Joining a network should be an explicit opt-in.
- [ ] **CARD-20** ([#6](https://github.com/LJ-XRPL/challenger/issues/6)): docs — Mainnet parity claim is not reproducible from the repository
  - Evidence: `README.md` and `docs/STATUS.md` (added in `5f06e93`) claim "50 consecutive live Mainnet ledgers (`#108,656,336`–`#108,656,385`), 2,185/2,185 (100.00%) byte-for-byte". The committed corpus has 60 fixtures in total, 9 of them Mainnet, and none in that range; `git log --all` shows no fixture in that range ever committed. `crates/xrpl-bonneville/tests/mainnet_replay.rs` passes only by skipping unless `XRPL_BENCH_DATA` is set. `xrpl-pitwall verify tools/xrpl-pitwall/fixtures` gives 60/60 PASS, which is what the repository actually supports.
  - Fix: commit the 2,185 reproducers, or a packaged corpus with SHA256SUMS via `scripts/package-corpus.sh`, plus the exact `replay` command and output log. Until then, say "60 committed fixtures (9 Mainnet) pass offline" and mark the 50-ledger run as unreproduced.
- [ ] **CARD-21** ([#6](https://github.com/LJ-XRPL/challenger/issues/6)): docs — `README.md` contradicts `SECURITY.md` and `docs/STATUS.md` on Mainnet
  - Evidence:
    - `README.md` says "running live on XRPL Devnet and Mainnet … running live on Mainnet P2P".
    - `docs/STATUS.md` gap (a) says the live peer tests were testnet and devnet only, with Mainnet "not shown".
    - `SECURITY.md` says "It is not proven against XRPL mainnet or testnet" and "Local tests and local clusters of this binary are the only verification".
  - Fix: one source of truth. Point the README at the STATUS.md gap table, keep `SECURITY.md`'s warning, and do not say "running live on Mainnet" for the validator.
- [ ] **CARD-22**: docs — stale names and counts after the binary rename (`a75762d`) and the nodestore change (`92ea256`)
  - Evidence:
    - `CONTRIBUTING.md` and `docs/STATUS.md` still say the binary is `target/debug/xrpl-validator`; `Cargo.toml` `[[bin]] name = "challenger"`.
    - STATUS.md says "Eight crates" (the workspace has 13 members plus 2 excluded) and "Over 320 Rust tests" (the run counted 662: 651 passed, 1 failed, 10 ignored).
    - README says "72 transaction types"; `transactor_for` has 78 arms.
  - Fix: update the counts and names, or generate them from the code.

### Ready

### In Progress

### Verify

### Done
- [x] **CARD-01**: Workspace Scaffolding, Kanban Board & Crate Specifications (`the repository root`)
- [x] **CARD-02**: `xrpl-crypto` — SHA-512Half, HashPrefix, AccountID (RIPEMD160(SHA256)), Base58Check (`rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz`), Ed25519 & secp256k1 signing/verification, NodePublic/NodePrivate (`specs/01-crypto.md`)
- [x] **CARD-03**: `xrpl-codec` — Canonical XRPL Binary Codec: Type/Field header encoding, `UInt8/16/32/64/128/160/256`, `STAmount` (XRP drops & IOU exponent/mantissa canonical math), `Blob`, `AccountID`, `STObject`, `STArray`, signing-hash (`STX`/`TXN`/`VAL`/`PRP`) serialization (`specs/02-codec.md`)
- [x] **CARD-04**: `xrpl-shamap` — 16-way SHAMap Radix/Merkle Tree (`SHAMapInnerNode` `MIN\0` + `INR\0` v2 16-branch bitmask, `SHAMapLeafNode` for `AccountState` `MLN\0`, `TransactionNoMeta` `TXN\0`, `TransactionWithMeta` `SND\0`), canonical root hash computation (`LWR\0` ledger header hash), CoW snapshots, delta/diff, inclusion/exclusion proofs & partial sync (`specs/03-shamap.md`)
- [x] **CARD-05**: `xrpl-nodestore` — Content-addressable 256-bit key-value NodeObject store (`NodeObjectType`: `hotLEDGER`, `hotACCOUNT_NODE`, `hotTRANSACTION_NODE`, `hotTRANSACTION`), 9-byte NuDB/RocksDB prefix format, in-memory + disk-backed WAL/blob store, ledger header + state tree persistence (`specs/04-nodestore.md`)
- [x] **CARD-06**: `xrpl-overlay` — XRPL P2P Overlay & Wire Protocol: 6-byte big-endian header (4-byte payload size + 2-byte `MessageType`), HTTP Upgrade handshake (`Upgrade: XRPL/2.2`, `Public-Key`, `Session-Signature`), and wire messages (`mtHELLO`, `mtPING`, `mtSTATUS_CHANGE`, `mtPROPOSE_LEDGER`, `mtVALIDATION`, `mtTRANSACTION`, `mtGET_LEDGER`, `mtLEDGER_DATA`) + peer manager (`specs/05-overlay.md`)
- [x] **CARD-07**: `xrpl-consensus` — RCPA (Ripple Consensus Protocol Algorithm) State Machine: `Open` → `Establish` → `Processing` → `Accepted`, avalanche thresholds (`50% -> 65% -> 75% -> 80%`), UNL quorum calculation (`>= 80%`), disputed transaction voting, close-time rounding, and canonical `STValidation` signing (`specs/06-consensus.md`)
- [x] **CARD-08**: `xrpl-tx-engine` — Deterministic Ledger State View & Core Transactors: `LedgerHeader`, Keylet derivation (`account`, `line`, `offer`, `directory`, `escrow`, `paychan`, `check`, `amendments`, `fees`), `TER` result codes, invariant checker (XRP not created, account roots match), and core transactors (`Payment` XRP+IOU, `AccountSet`, `TrustSet`, `OfferCreate`, `OfferCancel`, `EscrowCreate/Finish/Cancel`, `TicketCreate`, `SetRegularKey`, `SignerListSet`) (`specs/07-tx-engine.md`)
- [x] **CARD-09**: Full Historical Amendment Matrix Parity (`96` mainnet amendments in `fixtures/mainnet-features.txt`) — `xrpl-tx-engine` 96/96 matrix + `AmendmentTable` wired to `[amendments]`/`[veto_amendments]`, Genesis `Keylet::amendments()`, `AmendmentSet` voting (`do_validation`/`do_voting` on flag ledgers), and `feature` JSON-RPC (`specs/08-validator.md`)
- [x] **CARD-10**: `xrpl-validator` — Validator Client Binary & Multi-Node Consensus Harness: Combines `xrpl-overlay`, `xrpl-consensus`, `xrpl-shamap`, `xrpl-nodestore`, and `xrpl-tx-engine` into a live validator node (`xrpl-validator`), CLI + config loader (`xrpld.cfg` compatible), JSON-RPC status server (`server_info`, `ledger`, `account_info`, `consensus_info`, `submit`, `feature`), `SyncEngine` catchup & `WrongLedger` recovery, persistent `NodeStore` recovery, and multi-validator integration tests proving chain progression and bit-exact ledger hash consensus (`specs/08-validator.md`)
- [x] **CARD-11**: Specialized transactors (`xrpl-codec` + `xrpl-tx-engine`) — Checks (3), Payment Channels (3), `DepositPreauth`, `AccountDelete`, NFToken (6), `Clawback`, AMM (7), DID (2), PriceOracle (2), MPTokensV1 (4), Credentials / PermissionedDomains / `DelegateSet` (6), `Batch` (`BCH\0` signing, 4 modes), and pseudo-transactions (`SetFee`, `UNLModify`, flag-ledger `update_negative_unl`), with their keylets, ledger entries and invariants
- [x] **CARD-12**: TLS 1.3 peer transport (`xrpl-overlay` + `xrpl-validator`) — ephemeral self-signed certificate, `plain` / `tls` / `auto` transport modes, session cookie bound into the `Upgrade: XRPL/2.2` `Session-Signature`, `--peer-tls` / `[peer_tls]` configuration, multi-validator TLS consensus tests
- [x] **CARD-13**: One-command setup and telemetry dashboard (`xrpl-validator` + `scripts/`) — `GET /` and `GET /dashboard`, `GET /api/telemetry`, `GET /metrics` (Prometheus), `xrpl-validator init`, `scripts/one-click-validator.sh` and `scripts/start-validator.sh` (`specs/09-dashboard-setup.md`)
- [x] **CARD-14**: Whole-project integration — flag-ledger Negative UNL update and `SetFee` fee sync wired into `LedgerManager::close_ledger_with_outcome`, specialized transactors exercised through validator RPC `submit` + consensus, test fixtures vendored into `fixtures/`, portable paths, MIT licence, documentation (`README.md`, `docs/`, per-crate READMEs)
