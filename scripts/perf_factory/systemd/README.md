# Challenger Dual-Mode Performance Factory — Systemd User Timer (`00/4:00:00`)

Continuous 4-hour automated benchmark, hardware/software counter profiler, Pitwall-style state-digest parity gate, and statistical regression detector covering **both** operating modes of Challenger's unified binary:

1. **Mode A (`mainnet_rippled_modern`)**: `ConsensusParms::rippled_modern()` defaults (`!is_subsecond`, `txrr2=1`, canonical binary codec round-trips, 16-way SHAMap COW + Merkle proofs, `Payment` + CLOB DEX `OfferCreate` crossing + XLS-30 AMM swaps, and 5-UNL RCPA rounds).
2. **Mode B (`alphanet_350ms`)**: Sub-second `[consensus]` high-TPS mode (`is_subsecond=true`, `txrr2=0` + 2ms micro-batching, parallel Ed25519 signature preverify, adaptive quorum-RTT tx cutover, deferred-flush `OpenView` + Bonneville commit, and 350ms same-second consensus rounds), plus cross-mode sandwich isolation checks proving **zero mode leakage**.

## Low-Interference Design

- Runs every 4 hours (`OnCalendar=00/4:00:00`) with `RandomizedDelaySec=180` jitter so it never collides with top-of-hour tasks.
- Scheduled under `Nice=10`, `CPUSchedulingPolicy=other`, and `IOSchedulingClass=best-effort` (`IOSchedulingPriority=6`) with `PrivateTmp=true` and `NoNewPrivileges=true`.
- Default 5-run dual-mode execution completes in ~2 seconds of CPU time once compiled.

## Dry-Run Verification (Before Enabling Timer)

```bash
python3 scripts/perf_factory/run_perf_factory.py \
    --runs 5 \
    --output-dir /tmp/perf-factory-verify \
    --telegram-dry-run
```

## Installing as a User Systemd Timer (Post-Audit)

```bash
mkdir -p ~/.config/systemd/user ~/.local/share/challenger-perf-factory
cp scripts/perf_factory/systemd/challenger-perf-factory.service ~/.config/systemd/user/
cp scripts/perf_factory/systemd/challenger-perf-factory.timer ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now challenger-perf-factory.timer
systemctl --user list-timers challenger-perf-factory.timer
```

## Enabling Full Hardware PMCs (`instructions`, `cycles`, Top-Down TMA) & Stack Profiling

If `/proc/sys/kernel/perf_event_paranoid` is `> 1` (e.g., Ubuntu default `4`) or `linux-tools-$(uname -r)` is not installed, `run_perf_factory.py` records an explicit mechanism warning (`PERF_PMC_FALLBACK`) and automatically falls back to kernel `wait4()` `rusage` (`task_clock_ms`, `page_faults`, `context_switches`, `max_rss_kb`) + median-of-5 wall-clock & deterministic heap `alloc_bytes` telemetry.

To unlock hardware PMCs (`>2.0%` `instructions_per_tx` gate + `<0.1%`-overhead `999 Hz` folded stacks) on dedicated bare-metal/VM hosts:

```bash
sudo apt-get install -y "linux-tools-$(uname -r)" linux-tools-generic
sudo sysctl -w kernel.perf_event_paranoid=1
```

## Telegram Alert Credentials

When `--telegram` or `--alert-on-regression-only` is active, `TELEGRAM_BOT_TOKEN` (and optional `TELEGRAM_CHAT_ID`) is loaded at runtime from `~/.hermes/.env`. Tokens are never hardcoded, written to reports, or emitted in error messages.

## Output Artifacts (`~/.local/share/challenger-perf-factory/`)

- `latest_report.json`: Compact AI-native JSON envelope (`ok`, `as_of`, `git_sha`, `modes.mainnet_rippled_modern`, `modes.alphanet_350ms`, `isolation`, `regressions`, `warnings`, `speedrunner_table`).
- `latest_report.md`: Human & agent Markdown digest featuring the **Brendan Gregg Speedrunner Ranked Optimization Table**.
- `history.jsonl`: Append-only rolling baseline of clean runs (used for median-of-window baseline comparison).
