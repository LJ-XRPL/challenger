#!/usr/bin/env bash
# Joins a Challenger (or any x86-64 Linux) binary linked with `--features rattle-native`
# with the compiled Rattle O3 program (`xrpl_ffi_native.program.rts`).
#
# Usage:
#   RATTLE_FFI_DIR=/path/to/out experimental/rattle/xrpl-ffi-rattle/tools/join-challenger.sh \
#       target/release/challenger [OUTPUT_PATH]
#
# If OUTPUT_PATH is omitted, writes `<BINARY>.rattle` beside `<BINARY>` atomically.
set -euo pipefail

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo "usage: $0 <ELF_IMAGE> [OUTPUT_PATH]" >&2
  exit 2
fi

image="$1"
out="${2:-${image}.rattle}"
dir="${RATTLE_FFI_DIR:?set RATTLE_FFI_DIR to the private directory produced by tools/build-native.sh}"
rattle="${RATTLE:-$dir/rattle}"
program="$dir/xrpl_ffi_native.program.rts"

if [ ! -f "$image" ]; then
  echo "error: input binary not found: $image" >&2
  exit 1
fi
if [ ! -x "$rattle" ]; then
  echo "error: rattle binary not executable: $rattle" >&2
  exit 1
fi
if [ ! -f "$program" ]; then
  echo "error: Rattle program not found: $program" >&2
  exit 1
fi

if command -v readelf >/dev/null 2>&1; then
  if ! readelf -h -- "$image" 2>/dev/null | grep -q 'Advanced Micro Devices X86-64'; then
    echo "error: $image is not an x86-64 ELF binary" >&2
    exit 1
  fi
  if ! readelf -S -W -- "$image" 2>/dev/null | grep -q '\.rattle\.imports'; then
    echo "error: $image does not contain a .rattle.imports section (was it built with --features rattle-native on x86_64-linux?)" >&2
    exit 1
  fi
elif ! grep -qa -- '\.rattle\.imports' "$image"; then
  echo "error: $image does not contain .rattle.imports (was it built with --features rattle-native on x86_64-linux?)" >&2
  exit 1
fi

out_dir="$(dirname -- "$out")"
mkdir -p -- "$out_dir"
if [ -L "$out_dir" ]; then
  echo "error: output directory must not be a symlink: $out_dir" >&2
  exit 1
fi

stage="$(mktemp -d -- "$out_dir/.rattle-join.XXXXXX")"
trap 'rm -rf -- "$stage"' EXIT

joined="$stage/joined"
"$rattle" link --crate-name xrpl_ffi_native --threads 1 --unproved \
  --output "$joined" --image "$image" "$program"
chmod 0755 -- "$joined"
mv -fT -- "$joined" "$out"
rm -rf -- "$stage"
trap - EXIT
echo "joined Rattle O3 binary written to $out"
