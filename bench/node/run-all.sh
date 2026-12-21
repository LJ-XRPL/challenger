#!/usr/bin/env bash
# Unified Challenger benchmark runner — runs all benchmark groups serially into
# benchmarks/runs/<UTC-timestamp>/ to avoid CPU contention between stages.
#
# Usage:
#   bash benchmarks/run-all.sh
#   XRPLD_BIN=/path/to/xrpld XAHAUD_BIN=/path/to/xahaud bash benchmarks/run-all.sh
set -uo pipefail
export PYTHONDONTWRITEBYTECODE=1
cd "$(dirname "$0")/../.."

RUN_DIR="$PWD/bench/node/runs/$(date -u +%Y%m%dT%H%M%SZ)-all"
mkdir -p "$RUN_DIR/head_to_head"
echo "RUN_DIR=$RUN_DIR"

{
  echo "git_head=$(git rev-parse HEAD)"
  uname -a
  lscpu | grep -E "Model name|CPU\(s\):|Thread|Core" || true
  free -h
} > "$RUN_DIR/environment.txt"

echo "=== Group 1: Deep Block-STM Scaling (500..5000 Cold vs Warm) + 20x500 Soak ==="
cargo test --release -p xrpl-validator --lib bench_deep_suite -- --ignored --nocapture \
  2>&1 | tee "$RUN_DIR/01-deep-suite.log"

echo "=== Group 2: Complex 344-tx DEX + Crossing Offers + SendMax + NFT ==="
cargo test --release -p xrpl-validator --lib bench_block_stm_complex_300_tx -- --ignored --nocapture \
  2>&1 | tee "$RUN_DIR/02-complex-dex.log"

echo "=== Group 3: Scaling & Contention Matrix (0%..100% Hot Destination) ==="
cargo test --release -p xrpl-validator --lib bench_block_stm_scaling_matrix -- --ignored --nocapture \
  2>&1 | tee "$RUN_DIR/03-scaling-matrix.log"

XRPLD_BIN="${XRPLD_BIN:-/tmp/bench-bins/xrpld-root/usr/bin/xrpld}"
XAHAUD_BIN="${XAHAUD_BIN:-/tmp/bench-bins/xahaud}"
if [ -x "$XRPLD_BIN" ] && [ -x "$XAHAUD_BIN" ]; then
  echo "=== Group 4: Head-to-Head Standalone (Challenger vs xrpld vs xahaud) ==="
  cargo build --release --bin challenger
  python3 bench/node/head_to_head.py \
    --challenger target/release/challenger \
    --xrpld "$XRPLD_BIN" \
    --xahaud "$XAHAUD_BIN" \
    --out "$RUN_DIR/head_to_head" 2>&1 | tee "$RUN_DIR/04-head-to-head.log"
else
  echo "=== Group 4: Skipped (set XRPLD_BIN and XAHAUD_BIN to run head-to-head) ==="
fi

echo "DONE: $RUN_DIR"
