# Challenger Dual-Mode Performance Factory — Systemd User Timer (`00/4:00:00`)

Continuous 4-hour automated benchmark, hardware/software counter profiler, Pitwall-style state-digest parity gate, and regression detector covering **both** operating modes of Challenger's unified binary from a dedicated clean checkout (`~/challenger-perf-factory`).

## Low-Interference & Hardened Design

- Runs every 4 hours (`OnCalendar=00/4:00:00`) with `RandomizedDelaySec=180` jitter.
- Scoped to a dedicated clean checkout (`WorkingDirectory=%h/challenger-perf-factory`) rather than a live development tree so dirty worktree edits never block clean baseline recording.
- Scheduled under `Nice=10`, `CPUSchedulingPolicy=other`, `IOSchedulingClass=best-effort` (`IOSchedulingPriority=6`), `MemoryMax=4G`, `TasksMax=128`, `NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectSystem=strict`, `ProtectControlGroups=true`, `ProtectKernelTunables=true`, `RestrictSUIDSGID=true`, and `LockPersonality=true` (all verified compatible with Ubuntu 24.04 user units).
- Write access is restricted strictly to `/tmp`, `~/.local/share/challenger-perf-factory`, `~/challenger-perf-factory/bench/suite/target`, `~/.cargo/registry`, and `~/.cargo/git` (never `~/.cargo/bin`).
- Enforces `--max-wall-seconds 480` and `--build-timeout 300` well inside systemd's `TimeoutStartSec=900`, with `SIGTERM` crash-safe report persistence.

## Installing as a User Systemd Timer (Post-Audit)

```bash
# 1. Create dedicated clean checkout & writable directories (required before ProtectSystem=strict mounts)
git clone https://github.com/LJ-XRPL/challenger.git ~/challenger-perf-factory
mkdir -p ~/.config/systemd/user ~/.local/share/challenger-perf-factory ~/challenger-perf-factory/bench/suite/target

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

## Output Artifacts (`~/.local/share/challenger-perf-factory/`)

- `latest_report.json`: Compact AI-native JSON envelope (`ok`, `status`, `binary_provenance`, `modes`, `isolation`, `regressions`, `parity_divergences`, `warnings`, `speedrunner_table`).
- `latest_report.md`: Human & agent Markdown digest featuring the **Brendan Gregg Speedrunner Ranked Optimization Table**.
- `history.jsonl`: Append-only rolling baseline of clean (`ok=true`, `git_dirty=false`) runs.
