# Challenger Dual-Mode Performance Factory

Deterministic dual-mode benchmark suite, hardware/software counter collector, Pitwall-style Challenger self-consistency state-digest parity gate, cross-mode leakage detector, and Brendan Gregg **Speedrunner Ranked Optimization Table** generator for `xrpl-rs` (Challenger).

## Covered Operating Modes & Imported vs Mirrored Invariants

Every run evaluates **both** operating modes of Challenger's unified binary and executes an in-process **sandwich isolation check** (`mainnet -> alphanet -> mainnet`) verifying zero mode leakage in either direction (including main-thread and Rayon worker-thread `xrpl_codec` `NumberMantissaScale` state):

1. **Mode A (`mainnet_rippled_modern`)** — Traditional XRPL Mainnet (`ConsensusParms::rippled_modern()` directly from `xrpl-consensus`; overlay defaults read directly from `xrpl_overlay::OverlayConfig::new(...)` AND asserted against explicit production literals `txrr2_enabled=true`, `tx_batch_linger=5ms`, `max_tx_admit_per_sec=2_048`, `write_queue_max_bytes=16 MiB`):
   - `codec_roundtrip`: Canonical binary serialize / deserialize / signing-serialize + `STAmount` IOU math (`xrpl-codec`)
   - `shamap_cow_merkle`: 16-way SHAMap state insertions, 24 Copy-on-Write (`snapshot`) forks, Merkle root hashing & inclusion proof extraction (`xrpl-shamap`)
   - `tx_engine_payment_dex_amm`: Closing-ledger (`OpenView::new_closing`) canonical `TxSet` + signed `Payment`, CLOB DEX `OfferCreate` crossing, and XLS-30 AMM swaps with full VL-encoded `raw_tx + TxMeta` leaves hashed into `tx_hash` (`xrpl-tx-engine`)
   - `consensus_rcpa_rippled_modern`: 5-UNL (4/5 quorum) RCPA `ConsensusEngine` rounds + `DisputedTx` avalanche voting (`70%` late, `95%` stuck), hashing dispute outcomes, emitted validation hashes, and peer `ValStatus` transitions (`xrpl-consensus`)
2. **Mode B (`alphanet_350ms`)** — Sub-Second High-TPS Alphanet (`[consensus]` 350ms stress profile: `min_consensus_ms=175`, `ledger_granularity_ms=20` exercising `node.rs` `is_subsecond()` vs the more conservative `180ms/50ms` example in `docs/ALPHANET.md`; `txrr2=false`, `tx_batch_linger_ms=2`, `tx_set_node_cache_cap=32_768`, monotonic idle timer, adaptive quorum-RTT tx cutover):
   - `preverify_2ms_microbatch_cutover`: Parallel Ed25519 signature preverify, real `xrpl_overlay::TMTransactions` protobuf micro-batch encode/decode verifying byte-exact `raw_transaction` & `deferred` round-trips and hashing decoded payload bytes, and adaptive pre-close tx cutover (`95ms`)
   - `high_tps_exec_shamap_commit`: Deferred-flush closing-ledger `OpenView` execution, `TransactionWithMeta` SHAMap, and Bonneville `FlatState` commits asserting `committed_root == view.state_map().root_hash()` on every round and folding every `committed_root` into the Alphanet parity digest (`xrpl-bonneville`, RAII temp-dir cleanup)
   - `subsecond_350ms_consensus_rounds`: 30× 350ms (`170ms` open + `180ms` establish) rounds with same-second `SignedValidation` acceptance (`SeqEnforcer`) and zero `close_time` drift (`xrpl-consensus`)

> **Directly Imported vs Mirrored Scope Note:**
> - **Directly imported from `crates/xrpl-*`:** `xrpl-crypto`, `xrpl-codec`, `xrpl-shamap`, `xrpl-tx-engine`, `xrpl-consensus`, `xrpl-bonneville`, and `xrpl-overlay` (`OverlayConfig`, `TMTransaction`, `TMTransactions`, `ProtoMessage`).
> - **Pinned by explicit literal assertions (crate-private in `xrpl-validator`):** `compute_adaptive_tx_cutover_ms` (`1,000ms` RTT cap, `45ms` runway floor per `crates/xrpl-validator/src/node.rs:1166-1169`), `MAINNET_TX_SET_NODE_CACHE_CAP = 8_192` (`ledger_store.rs:1066`), and Alphanet sub-second overlay overrides (`2ms` linger, `16_384` tx/s admit, `32_768` node cache, `32 MiB` write queue per `node.rs:78-84,484`), covered by unit test `overlay_defaults_and_validator_tuning_literals_hold`.
> - **Parity scope:** Pinned `state_digest` checks verify Challenger's deterministic cross-commit self-consistency and zero unintended mode drift (not external `rippled` binary replay).

## Quick Start

### 1. Format, Test & Check the Rust Benchmark Suite

```bash
rustfmt --edition 2021 --check bench/suite/build.rs bench/suite/src/bin/perf_factory_bench.rs
RUSTFLAGS="-D warnings" cargo check --locked --manifest-path bench/suite/Cargo.toml
RUSTFLAGS="-D warnings" cargo test --locked --manifest-path bench/suite/Cargo.toml --bin perf-factory-bench
RUSTFLAGS="-D warnings" cargo build --release --locked --manifest-path bench/suite/Cargo.toml --bin perf-factory-bench
```

### 2. Run the Performance Factory (Median-of-5 + Dry-Run Telegram Preview)

```bash
python3 scripts/perf_factory/run_perf_factory.py \
    --runs 5 \
    --output-dir /tmp/perf-factory-verify \
    --telegram-dry-run
```

`run_perf_factory.py` supports `--sync-origin-main` and `--cargo-target-dir`, strictly verifies `PERF_FACTORY_BUILD_GIT_SHA` & `PERF_FACTORY_BUILD_GIT_DIRTY` (via `--version-json` and on every measured JSON envelope), forces a fresh `--locked` rebuild on dirty trees, excludes dirty/fault-injected/advisory/unpinned runs from clean `history.jsonl` baselines, and fails closed (`CRITICAL_BENCH_FAILURE`, exit `3`) on git error, provenance mismatch, SIGTERM, deadline timeout, or benchmark crash.

### 3. Run the Python Unit & End-to-End Test Suite

```bash
python3 -m unittest -v scripts/perf_factory/test_perf_factory.py
```

## Regression, Allocation, Advisory & Parity Gates

Compared against strict clean cohort-keyed rolling history (`history.jsonl` tail-streamed `<= 2,000` lines, keyed on `(mode_id, scale, rayon_threads, expected_state_digest)` requiring `ok is True`, `git_dirty is False`, and a valid 64-lowercase-hex `state_digest`):

| Gate | Trigger Condition | Exit Code |
| :--- | :--- | :---: |
| `CRITICAL_BENCH_FAILURE` | Git sync/probe error, build failure, provenance mismatch, SIGTERM, wall-clock deadline timeout, or benchmark crash (overwrites stale `PASS` reports while preserving partial results) | `3` |
| `CRITICAL_PARITY_DIVERGENCE` | Deterministic `state_digest` diverges from pinned constant, rolling history, across runs, or between standalone and sandwich runs (**both** Mainnet and Alphanet) | `3` |
| `CRITICAL_MODE_LEAKAGE` | Cross-mode sandwich isolation missing, unchecked, or detecting Mainnet/Alphanet/codec main-or-worker thread leakage | `3` |
| `REGRESSION_DETECTED` | Deterministic `alloc_bytes_per_tx` or `alloc_count_per_tx` `> 2.0%`, OR PMC `instructions/op > 3.0%`, OR confirmed PMC wall-clock `> min(25%, max(5%, 3×MAD))`, OR confirmed VM wall-clock `>= 50%` (or `> min(25%, max(15%, 3×MAD))` with `--strict-wall-clock`) | `2` |
| `UNPINNED_EXPLORATORY` | Unpinned scale (`scale != 1`, `parity_ok=None`) without `--allow-unpinned` matching a clean 64-hex historical digest (use `--seed-unpinned-baseline` once on a clean tree to initialize) | `4` |
| `PASS` | Zero failures, zero parity divergence, zero mode leakage, all deterministic & confirmed gates clean (VM-only moderate persistent latency jitter emits `VM_LATENCY_ADVISORY` and skips history append) | `0` |

## Hardware PMCs & Streaming Stack Profiling (`--profile-stacks`)

- Captures `perf stat` counters (`instructions`, `cycles`, `branches`, `branch-misses`, `task-clock`, `page-faults`) per mode when permitted (emitting `PERF_INSTRUCTIONS_MISSING` if hardware PMCs report active but measured instructions are empty).
- If `perf` is unavailable or `perf_event_paranoid > 1`, emits `PERF_PMC_FALLBACK` and falls back to exact child `wait4()` `rusage` alongside deterministic global-allocator `alloc_bytes_per_tx` and `alloc_count_per_tx` telemetry.
- Passing `--profile-stacks` streams `perf script` directly to a temporary file capped at `64 MiB` (emitting `STACK_PROFILE_TRUNCATED` with `captured=False` if exceeded), collapses folded stacks (`stacks_<mode>.folded`), and runs automated `MISSING_KERNEL_FRAMES` and `MISSING_FRAME_POINTERS` checks.

## Output Artifacts & Telegram Safety

- `latest_report.json` & `latest_report.md` (with **Brendan Gregg Speedrunner Ranked Optimization Table**) + `history.jsonl`.
- Reports are atomically persisted **before** Telegram delivery. Telegram failure alerts are built strictly from controlled fields (`stage`, `error_category`, `return_code`, and local `latest_report.json` path — zero raw exception strings or subprocess stdout/stderr), hard-capped at `<= 3,800` UTF-8 chars, and passed through expanded secret redaction.

## Systemd Automation

See [`systemd/README.md`](systemd/README.md) for the 4-hour user timer units (`challenger-perf-factory.service` and `challenger-perf-factory.timer`).
