# `xrpl-rs` Opaque-Box End-to-End Test Suite (`e2e/`)

## 1. Overview & Opaque-Box Philosophy
This directory contains the standalone, opaque-box end-to-end (E2E) test harness and test suites for `xrpl-validator`.

- **Strictly opaque-box**: Interacts with the compiled `xrpl-validator` binary exclusively over external interfaces: CLI flags (`--conf`, `--standalone`, `--start`, `--quorum`), `xrpld.cfg` & `mainnet-features.txt` (96 amendments), on-disk `[node_db]` / `[database_path]` persistence, HTTP JSON-RPC, and TCP `Upgrade: XRPL/2.2` P2P overlay framing + Protobuf wire messages.
- **Workspace isolation**: Kept outside `Cargo.toml` workspace members so `cargo test --workspace` never builds or executes `e2e/`.
- **Zero `pip install` dependencies**: Runs on system `/usr/bin/python3` (`3.12.3`) stdlib plus host-installed `cryptography` (`41.0.7`) for Ed25519 (and secp256k1 cross-checks). Includes a pure-Python RFC 6979 low-S secp256k1 implementation, canonical XRPL binary codec, lossless `Decimal`-based `STAmount`, and pure-Python Protobuf wire codec.

## 2. Directory Structure
```text
e2e/
├── README.md
├── run_e2e.py                              # Executable test runner CLI
├── harness/
│   ├── __init__.py
│   ├── crypto.py                           # HashPrefix (11 tags), Base58Check, RFC 6979 secp256k1, Ed25519, LWR\0, 12 Keylets
│   ├── codec.py                            # Canonical SField registry, VL prefix, lossless STAmount, STX\0 / SMT\0 / VAL\0 / PRP\0
│   ├── overlay.py                          # 6B BE framing, pure-Python Protobuf codec, XRPL/2.2 handshake, client & mock peer
│   ├── rpc.py                              # Stdlib JSON-RPC client, envelope validation, wait_until & cluster convergence
│   └── cluster.py                          # Race-safe ephemeral ports, xrpld.cfg + 96-amendment loader, ValidatorProcess, ClusterManager
└── tests/
    ├── __init__.py
    ├── _base.py                            # Shared live base helpers (assert_ledger_lwr_hash, wait_for_close_time, etc.)
    ├── test_harness_selftest.py            # 22 zero-binary self-tests against canonical rippled vectors & runner/cluster checks
    ├── test_tier1_fa1_boot_cfg.py          # Tier 1 FA-1 (5 tests)
    ├── test_tier1_fa2_crypto_auth.py       # Tier 1 FA-2 (5 tests)
    ├── test_tier1_fa3_codec_queries.py     # Tier 1 FA-3 (5 tests)
    ├── test_tier1_fa4_ledger_invariants.py # Tier 1 FA-4 (5 tests)
    ├── test_tier1_fa5_core_tx.py           # Tier 1 FA-5 (6 tests)
    ├── test_tier1_fa6_dex_escrow.py        # Tier 1 FA-6 (6 tests)
    ├── test_tier1_fa7_overlay.py           # Tier 1 FA-7 (5 tests)
    ├── test_tier1_fa8_consensus.py         # Tier 1 FA-8 (5 tests)
    ├── test_tier2_fa1_boot_cfg.py          # Tier 2 FA-1 negative/boundary (5 tests)
    ├── test_tier2_fa2_crypto_auth.py       # Tier 2 FA-2 negative/boundary (5 tests)
    ├── test_tier2_fa3_codec_queries.py     # Tier 2 FA-3 negative/boundary (5 tests)
    ├── test_tier2_fa4_ledger_invariants.py # Tier 2 FA-4 negative/boundary (5 tests)
    ├── test_tier2_fa5_core_tx.py           # Tier 2 FA-5 negative/boundary (6 tests)
    ├── test_tier2_fa6_dex_escrow.py        # Tier 2 FA-6 negative/boundary (6 tests)
    ├── test_tier2_fa7_overlay.py           # Tier 2 FA-7 negative/boundary (5 tests)
    ├── test_tier2_fa8_consensus.py         # Tier 2 FA-8 negative/boundary (5 tests)
    ├── test_tier3_pairwise.py              # Tier 3 pairwise FA-i x FA-j combinations (24 tests, 28/28 pairs)
    └── test_tier4_scenarios.py             # Tier 4 real-world multi-validator application scenarios (6 scenarios)
```

## 3. Quickstart Commands

```bash
# 1. Zero-binary harness self-test (22 tests: crypto, codec, overlay, mock RPC, cluster/area checks)
python3 e2e/run_e2e.py --tier selftest -v

# 2. List tests across tiers or filter by Feature Area
python3 e2e/run_e2e.py --tier 1 --list
python3 e2e/run_e2e.py --tier 2 --list
python3 e2e/run_e2e.py --tier 3 --list
python3 e2e/run_e2e.py --tier 4 --list
python3 e2e/run_e2e.py --tier 3 --area FA-5 --list
python3 e2e/run_e2e.py --tier 4 --area FA-6 --list

# 3. Dry-run (validates discovery, imports, and 96-amendment fixtures without binary)
python3 e2e/run_e2e.py --tier 1 --dry-run
python3 e2e/run_e2e.py --tier 2 --dry-run
python3 e2e/run_e2e.py --tier 3 --dry-run
python3 e2e/run_e2e.py --tier 4 --dry-run
python3 e2e/run_e2e.py --tier all --dry-run

# 4. Run live Tiers 1-4 against compiled xrpl-validator
python3 e2e/run_e2e.py --tier 1 --bin target/debug/xrpl-validator -v
python3 e2e/run_e2e.py --tier 2 --bin target/debug/xrpl-validator -v
python3 e2e/run_e2e.py --tier 3 --bin target/debug/xrpl-validator -v
python3 e2e/run_e2e.py --tier 4 --bin target/debug/xrpl-validator -v
python3 e2e/run_e2e.py --tier 3 --area FA-8 -v

# 5. Run all discovered suites (114 live Tier 1-4 tests + 22 selftests = 136 total)
python3 e2e/run_e2e.py --tier all -v
```

## 4. CLI Options, `--area` Filtering, & Environment Variables

| Option | Env Variable | Default | Description |
|---|---|---|---|
| `--tier {selftest,1,2,3,4,all}` | — | `all` | Select test tier (`selftest` needs no binary). |
| `--area FA-1..FA-8` | — | all areas | Filter to one or more Feature Areas (repeatable or comma-separated). |
| `--bin <path>` | `XRPL_VALIDATOR_BIN` | `target/debug/xrpl-validator` | Path to `xrpl-validator` executable. |
| `--list` | — | `False` | Print matched test IDs and counts; exit `0` without checking `--bin`. |
| `--dry-run` | `XRPL_E2E_DRY_RUN` | `False` | Check imports, discovery, and 96-amendment config fixtures without spawning nodes. |
| `--keep-tmp` | `XRPL_E2E_KEEP_TMP` | `False` (`0`) | Preserve temporary node directories and logs after passing tests. |
| `-v`, `--verbose` | `XRPL_E2E_VERBOSE` | `False` (`0`) | Enable `unittest` verbosity=2 output. |

**`--area` filtering semantics (`run_e2e._case_areas`)**:
- For each discovered test case, `_case_areas` unions `FEATURE_AREAS`, `AREAS`, and `FEATURE_AREA` on both the test method and its enclosing class, plus any `fa([1-8])` module name match.
- **Tier 1 & Tier 2** modules are 1:1 per `FA-i` (class decorated with `@e2e_test(tier=1|2, area="FA-i")`).
- **Tier 3 & Tier 4** classes (`TestTier3Pairwise`, `TestTier4Scenarios`) set `@e2e_test(tier=3|4)` with **no** class-level area tag, and each test method declares `@e2e_test(tier=3|4, areas=(...))` so `--tier 3 --area FA-X` and `--tier 4 --area FA-X` filter accurately per method.

**Exit code contract**: Exits `0` only when every matched test passes and at least 1 test ran (or discovery/dry-run succeeded). Exits non-zero on any import/`_FailedTest` error, 0 matched tests, missing/non-executable `--bin` in live runs, test failure, crash, or timeout.

## 5. Feature Area Map (`FA-1`..`FA-8`)

Total coverage: **114 Tier 1–4 live tests** (`42 + 42 + 24 + 6`) + **22 zero-binary selftests** = **136 tests**.

| Area | Scope | Spec / Config Reference | Tier 1 (`42`) | Tier 2 (`42`) |
|---|---|---|---|---|
| `FA-1` | Node Boot, `xrpld.cfg`, Persistence & 96 Amendments | `specs/04,08`, `fixtures/{xrpld.cfg,mainnet-features.txt}` | `test_tier1_fa1_boot_cfg.py` (5) | `test_tier2_fa1_boot_cfg.py` (5) |
| `FA-2` | Identity, Base58Check, Keys & Signatures | `specs/01-crypto.md`, `specs/02-codec.md` §5 | `test_tier1_fa2_crypto_auth.py` (5) | `test_tier2_fa2_crypto_auth.py` (5) |
| `FA-3` | Canonical Binary Codec, `STAmount` & RPC State Queries | `specs/02-codec.md`, `specs/07-tx-engine.md`, `specs/08-validator.md` | `test_tier1_fa3_codec_queries.py` (5) | `test_tier2_fa3_codec_queries.py` (5) |
| `FA-4` | Ledger Merkle State (`SHAMap`, `LWR\0`) & Invariants | `specs/03-shamap.md`, `specs/07-tx-engine.md` | `test_tier1_fa4_ledger_invariants.py` (5) | `test_tier2_fa4_ledger_invariants.py` (5) |
| `FA-5` | Core Account, Payment, RegularKey, MultiSign & Ticket Transactors | `specs/07-tx-engine.md`, `specs/08-validator.md` | `test_tier1_fa5_core_tx.py` (6) | `test_tier2_fa5_core_tx.py` (6) |
| `FA-6` | Trustlines, DEX Orderbook (`OfferCreate`/`Cancel`) & Escrow | `specs/07-tx-engine.md`, `specs/02-codec.md` | `test_tier1_fa6_dex_escrow.py` (6) | `test_tier2_fa6_dex_escrow.py` (6) |
| `FA-7` | P2P Overlay Transport (`XRPL/2.2`, 6B Framing, Protobuf) | `specs/05-overlay.md` | `test_tier1_fa7_overlay.py` (5) | `test_tier2_fa7_overlay.py` (5) |
| `FA-8` | RCPA Consensus, DisputedTx Avalanche, UNL Quorum & Fork/Catchup | `specs/06-consensus.md`, `specs/08-validator.md` | `test_tier1_fa8_consensus.py` (5) | `test_tier2_fa8_consensus.py` (5) |

- **Tier 3 (`test_tier3_pairwise.py`, 24 tests)**: Covers all `28/28` unordered `FA-i x FA-j` pairs across `FA-1`..`FA-8` (`FA-1`: 6, `FA-2`: 6, `FA-3`: 7, `FA-4`: 7, `FA-5`: 7, `FA-6`: 6, `FA-7`: 5, `FA-8`: 6).
- **Tier 4 (`test_tier4_scenarios.py`, 6 real-world scenarios)**:
  1. `test_scenario_1_five_validator_unl_progression` (`FA-1, FA-2, FA-4, FA-5, FA-8`)
  2. `test_scenario_2_decentralized_economy_lifecycle` (`FA-3, FA-4, FA-5, FA-6`)
  3. `test_scenario_3_delegation_multisig_tickets_escrow` (`FA-2, FA-3, FA-5, FA-6`)
  4. `test_scenario_4_partition_lagging_catchup_and_fork_recovery` (`FA-4, FA-7, FA-8`)
  5. `test_scenario_5_crash_restart_persistence_and_96_amendments` (`FA-1, FA-3, FA-4, FA-5`)
  6. `test_scenario_6_disputed_tx_avalanche_and_contentious_close` (`FA-2, FA-5, FA-7, FA-8`)

## 6. Troubleshooting & Preserved Artifacts
- Whenever a live test fails (or `--keep-tmp` is passed), `ClusterManager` preserves each node's working directory (e.g., `/tmp/xrpl_e2e_*/node0/`) containing `xrpld.cfg`, `stdout.log`, `stderr.log`, `debug.log`, and `db/`.
- Successful tests automatically stop child processes, release allocated localhost ports, and remove temporary working directories.

## 7. Wire-Contract Alignment Checkpoints (M4/M5 -> M6)
Before live Tier 1–4 execution in Milestone M6, confirm alignment with the compiled `xrpl-validator` binary on:
1. Plain-TCP `Upgrade: XRPL/2.2` `Session-Signature` cookie derivation and base64-vs-hex header encoding (`HandshakeConfig`).
2. Exact CLI flags (`--conf`, `--standalone`, `--start`, `--quorum`) in `ValidatorProcess.build_argv()`.
3. Exact JSON-RPC `result` wrapper keys and `consensus_info` sub-object fields.
