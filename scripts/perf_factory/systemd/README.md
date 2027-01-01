# Challenger Dual-Mode Performance Factory — Systemd User Timer (`00/4:00:00`)

Continuous 4-hour automated benchmark, hardware/software counter profiler, Pitwall-style state-digest parity gate, and regression detector covering **both** operating modes of Challenger's unified binary from a dedicated clean checkout (`~/challenger-perf-factory`).

## Low-Interference & Hardened Design

- Runs every 4 hours (`OnCalendar=00/4:00:00`) with `RandomizedDelaySec=180` jitter.
- Passes `--sync-origin-main` (**destructive — dedicated automated clones ONLY**: runs `git fetch --prune origin main`, `git checkout -f -B main origin/main`, `git reset --hard origin/main`, and `git clean -fd`, then re-execs the updated runner if `HEAD` moved or the tree was dirty) on `WorkingDirectory=%h/challenger-perf-factory`, failing closed with `CRITICAL_BENCH_FAILURE` + Telegram alert if sync fails. Never pass `--sync-origin-main` against a developer working tree with uncommitted work!
- Passes explicit `--cargo-target-dir %h/.local/state/challenger-perf-factory/target` and `--output-dir %h/.local/state/challenger-perf-factory/reports` so `CARGO_TARGET_DIR` overrides can never diverge from the executed binary.
- Applies user-session resource and privilege controls (`Nice=10`, `CPUSchedulingPolicy=other`, `IOSchedulingClass=best-effort`, `IOSchedulingPriority=6`, `MemoryMax=4G`, `TasksMax=128`, `NoNewPrivileges=true`, `RestrictSUIDSGID=true`, `LockPersonality=true`). Filesystem mount-namespace directives (`ProtectSystem=strict`, `PrivateTmp=true`, `ReadWritePaths=...`) are configured as best-effort isolation under unprivileged user managers (exact enforcement depends on kernel/AppArmor user-namespace policy such as `apparmor_restrict_unprivileged_userns`).
- Scopes write paths to `/tmp`, `%h/challenger-perf-factory`, `%h/.local/state/challenger-perf-factory`, `-%h/.cargo/registry`, and `-%h/.cargo/git` (never `%h/.cargo/bin`).
- Enforces `--max-wall-seconds 480` (with 20s persistence/alert reserve) and `--build-timeout 300` well inside systemd's `TimeoutStartSec=900`, with `SIGTERM` crash-safe report persistence.

## Installing as a User Systemd Timer (Post-Audit)

```bash
# 1. Create dedicated clean checkout & writable state directory
git clone https://github.com/LJ-XRPL/challenger.git ~/challenger-perf-factory
mkdir -p ~/.config/systemd/user ~/.local/state/challenger-perf-factory/target ~/.local/state/challenger-perf-factory/reports

# 2. Install and enable user timer
cp ~/challenger-perf-factory/scripts/perf_factory/systemd/challenger-perf-factory.service ~/.config/systemd/user/
cp ~/challenger-perf-factory/scripts/perf_factory/systemd/challenger-perf-factory.timer ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now challenger-perf-factory.timer
systemctl --user list-timers challenger-perf-factory.timer
```

## Enabling Full Hardware PMCs (`instructions`, `cycles`) & Stack Profiling

```bash
sudo apt-get install -y "linux-tools-$(uname -r)" linux-tools-generic
sudo sysctl -w kernel.perf_event_paranoid=1
```

## Output Artifacts (`~/.local/state/challenger-perf-factory/reports/`)

- `latest_report.json`: Compact AI-native JSON envelope (`ok`, `status`, `binary_provenance`, `modes`, `isolation`, `regressions`, `parity_divergences`, `warnings`, `speedrunner_table`).
- `latest_report.md`: Human & agent Markdown digest featuring the **Brendan Gregg Speedrunner Ranked Optimization Table**.
- `history.jsonl`: Append-only rolling baseline of clean (`ok=true`, `git_dirty=false`, valid 64-hex `state_digest`) runs.
