#!/usr/bin/env bash
# Checks the Rust bridge: the generated files are fresh, every target compiles with warnings
# denied, and the tests pass on the `rustc` backend. With RATTLE_FFI_DIR set (on x86-64 Linux),
# also runs the tests and the benchmark against the Rattle-compiled library.
#
#   ./check.sh            (from this folder)
set -euo pipefail
cd "$(dirname "$0")"
python3 gen.py --check
export RUSTFLAGS="-D warnings"
installed="$(rustup target list --installed 2>/dev/null || true)"
targets=(
  x86_64-unknown-linux-gnu
  aarch64-unknown-linux-gnu
  aarch64-apple-darwin
  aarch64-apple-ios
  aarch64-linux-android
  x86_64-pc-windows-msvc
  wasm32-unknown-unknown
  wasm32-wasip1
)
for target in "${targets[@]}"; do
  if ! grep -qx "$target" <<<"$installed"; then
    echo "skip  $target (not installed)"
    continue
  fi
  cargo check --quiet --target "$target"
  # The feature does nothing off x86-64 Linux: the same `rustc` build, with no FFI.
  if [ "$target" != x86_64-unknown-linux-gnu ]; then
    cargo check --quiet --target "$target" --features rattle-native
  fi
  echo "ok    check $target"
done
cargo test --quiet
echo "ok    tests, rustc backend"
if [ -n "${RATTLE_FFI_DIR:-}" ]; then
  cargo test --quiet --features rattle-native
  cargo test --quiet --release --features rattle-native
  echo "ok    tests, rattle-native backend (debug and release)"
  cargo run --quiet --release --features rattle-native --example bench
fi
