#!/usr/bin/env bash
# Run available benchmark baselines serially and preserve each exit status.
set -uo pipefail
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname "$0")/../.."
out="$PWD/bench/node/runs/$(date -u +%Y%m%dT%H%M%SZ)"
mkdir -p "$out"
printf '%s\n' "$out"
{
  git rev-parse HEAD
  uname -a
  sha256sum target/release/challenger target/release/xrpl-pitwall "${XRPLD_BIN:?Set XRPLD_BIN}"
} > "$out/environment.txt"
export PYTHONPATH="$PWD/e2e${PYTHONPATH:+:$PYTHONPATH}"
overall_rc=0
run() {
  local name=$1
  shift
  local start=$SECONDS rc=0
  printf 'Starting %s\n' "$name"
  timeout 300 "$@" > "$out/$name.log" 2>&1 || rc=$?
  if (( rc != 0 )); then
    overall_rc=1
  fi
  printf '%s\t%s\t%s\n' "$name" "$rc" "$((SECONDS - start))" | tee -a "$out/status.tsv"
}
e2e() {
  run "$1" python3 -c '
import sys
from harness.cluster import ValidatorNodeConfig
from run_e2e import main
render = ValidatorNodeConfig.render_cfg
def render_bonneville(config):
    config.node_db_type = "bonneville"
    return render(config)
ValidatorNodeConfig.render_cfg = render_bonneville
raise SystemExit(main(sys.argv[1:]))
' --bin target/release/challenger "${@:2}"
}
run 01-peer-bootstrap cargo test --release -p xrpl-validator --test network_start -- --nocapture
run 02-transaction-replay target/release/xrpl-pitwall replay --rpc "${REPLAY_RPC:-https://xrplcluster.com}" --start 108656336 --count 10 --check-post-state --out "$out/replay-divergences"
run 03-rpc-payment-smoke python3 bench/node/rpc_smoke.py --challenger target/release/challenger --xrpld "$XRPLD_BIN" --out "$out/work-payments"
if test -f "$out/work-payments/results.jsonl"; then
  cp "$out/work-payments/results.jsonl" "$out/03-rpc-payment-smoke.jsonl"
fi
run 03-mixed-rpc python3 bench/node/standalone.py mixed --out "$out/work-mixed" --challenger target/release/challenger --xrpld "$XRPLD_BIN"
e2e 04-consensus --tier 1 --area FA-8 -v
e2e 05-restart --tier 1 --area FA-1 -v
run 05-restart-node python3 bench/node/standalone.py restart --out "$out/work-restart" --challenger target/release/challenger --xrpld "$XRPLD_BIN"
run 05-storage-crash cargo test --release -p xrpl-bonneville --test crash -- --nocapture
run 06-retention-compaction cargo test --release -p xrpl-bonneville --test retention --test soak -- --nocapture
exit "$overall_rc"
