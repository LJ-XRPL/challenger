#!/usr/bin/env bash
# Proves the crates, compiles them at O3, and collects what a foreign build needs into one folder:
#
#   librattle_xrpl_ffi.a          the ELF archive that an image links: a stub per export, and the
#                                 constructor that starts the library (x86-64 Linux)
#   xrpl_ffi_native.program.rts   the Rattle object: every crate's code, optimized as one program at O3
#   rattle                        the compiler, whose `link` step adds that object to a linked image
#   rattle_xrpl_ffi.h             the C declarations
#
# Run it on the Linux build host, from this crate's folder, with Rattle checked out where
# MODULE.bazel says ($HOME/rattle by default).
#
#   tools/build-native.sh OUT_DIR [BAZEL_STARTUP_OPTION..]
set -euo pipefail
cd "$(dirname "$0")/.."
out="${1:?usage: tools/build-native.sh OUT_DIR [BAZEL_STARTUP_OPTION..]}"
shift
# Always refresh sibling dependencies so stale copies cannot mask upstream changes.
tools/sync-deps.sh

# `bazel build` checks every proof: it fails unless both crates and the three below them get their theorems.
bazel "$@" build //:xrpl_ffi //native:xrpl_ffi_native //:exports //:c_smoke
bin="$(bazel "$@" info bazel-bin)"

# The joined C program calls every export once.
"$bin/c_smoke"

mkdir -p "$out"
rm -f "$out/librattle_xrpl_ffi.a"
ar rcs "$out/librattle_xrpl_ffi.a" "$bin/exports.imports.o"
install -m 0644 "$bin/native/xrpl_ffi_native.program.rts" "$out/xrpl_ffi_native.program.rts"
install -m 0755 "$bin/external/rattle+/rattle" "$out/rattle"
install -m 0644 include/rattle_xrpl_ffi.h "$out/rattle_xrpl_ffi.h"
echo "native artifacts are in $out; point RATTLE_FFI_DIR at it"
