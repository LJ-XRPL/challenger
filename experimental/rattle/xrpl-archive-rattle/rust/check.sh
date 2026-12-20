#!/usr/bin/env bash
# rustc portability check for the dual-compile modules (src/bloom.rs, src/pack.rs).
# Compiles rust/lib.rs (generated from src/lib.rt by rust/gen.py) as a `no_std` library for each
# target with warnings denied, then builds and runs the tests natively.
set -euo pipefail
cd "$(dirname "$0")/.."
python3 rust/gen.py --check
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
targets=(
  x86_64-unknown-linux-gnu
  aarch64-unknown-linux-gnu
  aarch64-apple-darwin
  aarch64-apple-ios
  aarch64-linux-android
  riscv64gc-unknown-linux-gnu
  armv7-unknown-linux-gnueabihf
  wasm32-unknown-unknown
  wasm32-wasip1
)
for target in "${targets[@]}"; do
  rustc --edition 2024 --crate-type lib --crate-name xrpl_archive_rattle -D warnings \
    --target "$target" -C opt-level=2 -C panic=abort --out-dir "$out/$target" rust/lib.rs
  echo "ok  lib   $target"
done
if grep -REn '\b(std|alloc)::|extern crate|Vec<|String|Box<' src/bloom.rs src/pack.rs; then
  echo "src/*.rs names std or alloc" >&2
  exit 1
fi
echo "ok  no_std: src/*.rs name neither std nor alloc"
rustc --edition 2024 --test --crate-name xrpl_archive_rattle -D warnings -o "$out/tests" rust/lib.rs
"$out/tests" --quiet
echo "ok  tests $(rustc -vV | sed -n 's/^host: //p')"
