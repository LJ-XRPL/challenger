#!/usr/bin/env bash
# Cargo's runner for x86-64 Linux (.cargo/config.toml): runs a test, example or binary of this crate.
#
# A program that links the native backend is only an image: its exports are stubs until Rattle's
# linker adds the compiled kernels to it. This joins such a program first, then runs the joined
# file. Any other program (built without `rattle-native`) is run as it is.
#
#   RATTLE_FFI_DIR   the folder that `tools/build-native.sh` wrote
#   RATTLE           the compiler (default: $RATTLE_FFI_DIR/rattle)
set -euo pipefail
image="$1"
shift
# The stubs live in a section of their own, which only an image has.
if ! grep -qa '\.rattle\.imports' "$image"; then
  exec "$image" "$@"
fi
dir="${RATTLE_FFI_DIR:?this program links the native backend: set RATTLE_FFI_DIR to the folder that tools/build-native.sh wrote}"
rattle="${RATTLE:-$dir/rattle}"
program="$dir/xrpl_ffi_native.program.rts"
# Always join fresh inside a private temporary directory so stale cached binaries cannot be
# executed and concurrent invocations cannot collide on shared `.joined` or `.tmp.$$` paths.
workdir="$(mktemp -d "${TMPDIR:-/tmp}/rattle-run.XXXXXX")"
trap 'rm -rf "$workdir"' EXIT
joined="$workdir/joined"
"$rattle" link --crate-name xrpl_ffi_native --threads 1 --unproved \
  --output "$joined" --image "$image" "$program"
"$joined" "$@"
