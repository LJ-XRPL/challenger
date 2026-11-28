#!/usr/bin/env bash
# Waits until both hand-off markers exist (the dataset's READY and the flat
# engine's A-READY), then runs the full benchmark and keeps REPORT.md and the
# summary file up to date while it runs. Safe to leave running unattended.
#
#   scripts/auto_full_run.sh [<dataset-dir>] [<summary-path>]
set -uo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DATA="${1:-${XRPL_BENCH_DATA:-}}"
SUMMARY="${2:-${XRPL_BENCH_SUMMARY:-$HERE/B-SUMMARY.md}}"
A_READY="${A_READY:-$HERE/A-READY}"
if [ -z "$DATA" ]; then
  echo "pass the dataset directory, or set XRPL_BENCH_DATA" >&2
  exit 2
fi
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
RUN="${RUN:-$HERE/runs/$STAMP}"
LOG="$HERE/runs/auto-$STAMP.log"
mkdir -p "$HERE/runs"

say() { echo "[$(date -u +%H:%M:%S)] $*" | tee -a "$LOG"; }

say "waiting for $DATA/READY and $A_READY"
while [ ! -e "$DATA/READY" ] || [ ! -e "$A_READY" ]; do sleep 20; done
say "both READY files exist: $(cat "$DATA/READY" 2>/dev/null | head -1)"

# Do not start on top of the flat engine's own mainnet test if it is running.
for i in $(seq 1 15); do
  pgrep -f mainnet_replay > /dev/null 2>&1 || break
  say "another process (mainnet_replay) is running; waiting ($i/15)"
  sleep 20
done

cd "$HERE" || exit 1
if CARGO_BUILD_JOBS=4 cargo build --release >> "$LOG" 2>&1; then
  say "rebuilt storebench against the current crates/"
else
  say "rebuild FAILED; using the existing binary (see $LOG)"
fi
mkdir -p "$RUN"
( cd "$HERE/../.." && sha256sum crates/xrpl-bonneville/Cargo.toml crates/xrpl-bonneville/src/*.rs ) > "$RUN/xrpl-bonneville.sha256" 2>/dev/null
sha256sum "$HERE/target/release/storebench" >> "$RUN/xrpl-bonneville.sha256"

# Keep the report current while the run is in progress.
( while [ ! -e "$RUN/DONE" ]; do
    sleep 150
    python3 "$HERE/scripts/finalize.py" "$RUN" --summary "$SUMMARY" > /dev/null 2>> "$LOG"
  done ) &

say "starting full run in $RUN"
MAX_SECS="${MAX_SECS:-0}" "$HERE/scripts/run_bench.sh" "$DATA" "$RUN" >> "$LOG" 2>&1
say "run_bench.sh exited with $?"
python3 "$HERE/scripts/finalize.py" "$RUN" --summary "$SUMMARY" >> "$LOG" 2>&1
say "final report written"
