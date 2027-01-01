# Challenger Dual-Mode Performance Factory

Deterministic dual-mode benchmark suite, hardware/software counter collector, Pitwall-style state-digest parity gate, cross-mode leakage detector, and Brendan Gregg **Speedrunner Ranked Optimization Table** generator for `xrpl-rs` (Challenger).

## Covered Operating Modes

Every run evaluates **both** operating modes of Challenger's unified binary and executes an in-process **sandwich isolation check** (`mainnet -> alphanet -> mainnet`) verifying zero mode leakage in either direction:

1. **Mode A (`mainnet_rippled_modern`)** — Traditional XRPL Mainnet (`ConsensusParms::rippled_modern()` defaults, `!is_subsecond`, `txrr2=1`, `tx_cutover_before_close_ms=0`):
   - `codec_roundtrip`: Canonical binary serialize / deserialize / signing-serialize + `STAmount` IOU math
   - `shamap_cow_merkle`: 16-way SHAMap state insertions, 24 Copy-on-Write (`snapshot`) forks, Merkle root hashing & inclusion proof extraction
   - `tx_engine_payment_dex_amm`: Multi-ledger canonical `TxSet` + signed `Payment`, CLOB DEX `OfferCreate` crossing, and XLS-30 AMM swaps
   - `consensus_rcpa_rippled_modern`: 5-UNL (4/5 quorum) RCPA `ConsensusEngine` rounds + `DisputedTx` avalanche voting (`70%` late, `95%` stuck)
2. **Mode B (`alphanet_350ms`)** — Sub-Second High-TPS Alphanet (`[consensus]` 350ms profile, `is_subsecond=true`, `txrr2=0`, 2ms micro-batching, monotonic idle timer, adaptive quorum-RTT tx cutover):
   - `preverify_2ms_microbatch_cutover`: Parallel Ed25519 signature preverify, 2ms outbound micro-batch framing, and adaptive pre-close tx cutover (`95ms`)
   - `high_tps_exec_shamap_commit`: Deferred-flush `OpenView` execution, `TransactionWithMeta` SHAMap, and Bonneville `FlatState` commits
   - `subsecond_350ms_consensus_rounds`: 30× 350ms (`170ms` open + `180ms` establish) rounds with same-second `SignedValidation` acceptance (`SeqEnforcer`) and zero `close_time` drift

## Quick Start

### 1. Build & Test the Rust Benchmark Binary

```bash
cd bench/suite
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

### 3. Run the Python Unit & End-to-End Fault-Injection Test Suite

```bash
python3 -m unittest scripts/perf_factory/test_perf_factory.py
```

## Regression & Parity Gates

Compared against the rolling clean baseline window in `<output-dir>/history.jsonl` (default last 20 `ok=true` entries per mode):

| Gate | Trigger Condition | Exit Code |
| :--- | :--- | :---: |
| `CRITICAL_PARITY_DIVERGENCE` | Deterministic `state_digest` diverges from pinned constant, rolling history, across runs, or between standalone and sandwich runs | `3` |
| `CRITICAL_MODE_LEAKAGE` | Cross-mode sandwich check detects Mainnet digest, `ConsensusParms`, or codec `NumberMantissaScale` leakage | `3` |
| `REGRESSION` | `instructions/op` increase `> 2.0%` OR `ns/op` increase `> 5.0%` OR `p99_us` increase `> 5.0%` in **either** mode | `2` |
| `PASS` | Zero parity divergence, zero mode leakage, all metrics within threshold | `0` |

## Hardware PMCs & Stack Profiling (`--profile-stacks`)

- Captures `perf stat` counters (`instructions`, `cycles`, `branches`, `branch-misses`, `task-clock`, `page-faults`) per mode when permitted.
- If `perf` for the running kernel is unavailable or `/proc/sys/kernel/perf_event_paranoid > 1`, emits an explicit `PERF_PMC_FALLBACK` warning and falls back to exact child `wait4()` `rusage` (`task_clock_ms`, `page_faults`, `context_switches`, `max_rss_kb`) alongside median wall-clock and deterministic global-allocator `alloc_bytes` telemetry.
- Passing `--profile-stacks` records 999 Hz folded stacks (`stacks_<mode>.folded`) and runs automated `MISSING_KERNEL_FRAMES` and `MISSING_FRAME_POINTERS` checks.

## Output Artifacts

- `latest_report.json`: Compact AI-native JSON envelope (`ok`, `status`, `modes`, `isolation`, `regressions`, `parity_divergences`, `warnings`, `speedrunner_table`).
- `latest_report.md`: Human & agent Markdown report with the **Brendan Gregg Speedrunner Ranked Optimization Table**.
- `history.jsonl`: Append-only rolling run ledger.

## Systemd Automation

See [`systemd/README.md`](systemd/README.md) for the low-interference 4-hour user timer units (`challenger-perf-factory.service` and `challenger-perf-factory.timer`).
