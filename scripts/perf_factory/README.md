# Challenger Dual-Mode Performance Factory

Deterministic dual-mode benchmark suite, hardware/software counter collector, Pitwall-style Challenger self-consistency state-digest parity gate, cross-mode leakage detector, and Brendan Gregg **Speedrunner Ranked Optimization Table** generator for `xrpl-rs` (Challenger).

## Covered Operating Modes

Every run evaluates **both** operating modes of Challenger's unified binary and executes an in-process **sandwich isolation check** (`mainnet -> alphanet -> mainnet`) verifying zero mode leakage in either direction (including main-thread and Rayon worker-thread `xrpl_codec` `NumberMantissaScale` state):

1. **Mode A (`mainnet_rippled_modern`)** — Traditional XRPL Mainnet (`ConsensusParms::rippled_modern()` defaults, `!is_subsecond`, `txrr2=1`, `tx_batch_linger_ms=5`, `tx_set_node_cache_cap=8_192`, `tx_cutover_before_close_ms=0`):
   - `codec_roundtrip`: Canonical binary serialize / deserialize / signing-serialize + `STAmount` IOU math
   - `shamap_cow_merkle`: 16-way SHAMap state insertions, 24 Copy-on-Write (`snapshot`) forks, Merkle root hashing & inclusion proof extraction
   - `tx_engine_payment_dex_amm`: Multi-ledger canonical `TxSet` + signed `Payment`, CLOB DEX `OfferCreate` crossing, and XLS-30 AMM swaps (full `TransactionWithMeta` VL-encoded tx + `TxMeta` leaves hashed into `tx_hash`)
   - `consensus_rcpa_rippled_modern`: 5-UNL (4/5 quorum) RCPA `ConsensusEngine` rounds + `DisputedTx` avalanche voting (`70%` late, `95%` stuck), hashing dispute outcomes, emitted validation hashes, and peer `ValStatus` transitions
2. **Mode B (`alphanet_350ms`)** — Sub-Second High-TPS Alphanet (`[consensus]` 350ms profile, `is_subsecond=true`, `txrr2=false`, `tx_batch_linger_ms=2`, `tx_set_node_cache_cap=32_768`, monotonic idle timer, adaptive quorum-RTT tx cutover):
   - `preverify_2ms_microbatch_cutover`: Deterministic throughput benchmark of parallel Ed25519 signature preverify, 2ms outbound micro-batch wire framing, and adaptive pre-close tx cutover (`95ms`, mirroring `crates/xrpl-validator/src/node.rs` `1,000ms` RTT sample cap and `45ms` open runway floor)
   - `high_tps_exec_shamap_commit`: Deferred-flush `OpenView` execution, `TransactionWithMeta` SHAMap, and Bonneville `FlatState` commits (RAII temp-dir cleanup)
   - `subsecond_350ms_consensus_rounds`: 30× 350ms (`170ms` open + `180ms` establish) rounds with same-second `SignedValidation` acceptance (`SeqEnforcer`) and zero `close_time` drift

> **Scope Note:** Pinned `state_digest` checks verify Challenger's deterministic cross-commit self-consistency and zero unintended mode drift across codec, SHAMap, tx-engine, Bonneville, and consensus layers (rather than replaying an external `rippled` binary).

## Quick Start

### 1. Format, Test & Build the Rust Benchmark Binary

```bash
cd bench/suite
cargo fmt -- --check
RUSTFLAGS="-D warnings" cargo test --bin perf-factory-bench
RUSTFLAGS="-D warnings" cargo build --release --bin perf-factory-bench
```

### 2. Run the Performance Factory (Median-of-5 + Dry-Run Telegram Preview)

```bash
python3 scripts/perf_factory/run_perf_factory.py \
    --runs 5 \
    --output-dir /tmp/perf-factory-verify \
    --telegram-dry-run
```

`run_perf_factory.py` automatically verifies the compiled binary's embedded `PERF_FACTORY_BUILD_GIT_SHA` & `PERF_FACTORY_BUILD_GIT_DIRTY` (`--version-json`) against `git rev-parse HEAD` / `git status --porcelain`, rebuilds if stale, and fails closed (`CRITICAL_BENCH_FAILURE`, exit `3`) on provenance mismatch or benchmark crash.

### 3. Run the Python Unit & End-to-End Fault-Injection Test Suite

```bash
python3 -m unittest -v scripts/perf_factory/test_perf_factory.py
```

## Regression, Allocation & Parity Gates

Compared against the rolling clean baseline cohort in `<output-dir>/history.jsonl` keyed by `(mode_id, scale, rayon_threads, expected_state_digest)` (default last 20 `ok=true` entries):

| Gate | Trigger Condition | Exit Code |
| :--- | :--- | :---: |
| `CRITICAL_BENCH_FAILURE` | Build failure, stale binary provenance mismatch, timeout, or benchmark crash (overwrites stale `PASS` reports on disk) | `3` |
| `CRITICAL_PARITY_DIVERGENCE` | Deterministic `state_digest` diverges from pinned constant, rolling history, across runs, or between standalone and sandwich runs (checked for **both** Mainnet and Alphanet) | `3` |
| `CRITICAL_MODE_LEAKAGE` | Cross-mode sandwich isolation missing, unchecked, or detecting Mainnet/Alphanet/codec main-or-worker thread leakage | `3` |
| `REGRESSION` | Deterministic `alloc_bytes_per_tx` increase `> 2.0%` (0-jitter on all hosts), OR hardware PMC `instructions/op` increase `> 2.0%`, OR noise-aware `ns/op` / `p99_us` increase (`> 5.0%` with PMCs; `> 15.0%` / `3×MAD` in VM fallback) in **either** mode | `2` |
| `PASS` | Zero failures, zero parity divergence, zero mode leakage, all metrics within gate | `0` |

## Hardware PMCs & Stack Profiling (`--profile-stacks`)

- Captures `perf stat` counters (`instructions`, `cycles`, `branches`, `branch-misses`, `task-clock`, `page-faults`) per mode when permitted.
- If `perf` for the running kernel is unavailable or `/proc/sys/kernel/perf_event_paranoid > 1`, emits an explicit `PERF_PMC_FALLBACK` warning and falls back to exact child `wait4()` `rusage` (`task_clock_ms`, `page_faults`, `context_switches`, `max_rss_kb`) alongside median wall-clock and deterministic global-allocator `alloc_bytes_per_tx` telemetry.
- Passing `--profile-stacks` records 999 Hz folded stacks (`stacks_<mode>.folded`) and runs automated `MISSING_KERNEL_FRAMES` and `MISSING_FRAME_POINTERS` checks.

## Output Artifacts & Telegram Safety

- `latest_report.json`: Compact AI-native JSON envelope (`ok`, `status`, `binary_provenance`, `modes`, `isolation`, `regressions`, `parity_divergences`, `warnings`, `speedrunner_table`).
- `latest_report.md`: Human & agent Markdown report with the **Brendan Gregg Speedrunner Ranked Optimization Table**.
- `history.jsonl`: Append-only rolling run ledger.
- Reports and history are atomically persisted **before** any Telegram notification is attempted; `~/.hermes/.env` is only read when `--telegram`, `--telegram-dry-run`, or a failing `--alert-on-regression-only` run requests it, and bot tokens are validated and scrubbed from all error paths.

## Systemd Automation

See [`systemd/README.md`](systemd/README.md) for the hardened, low-interference 4-hour user timer units (`challenger-perf-factory.service` and `challenger-perf-factory.timer`).
