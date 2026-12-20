#!/usr/bin/env bash
# Plants one bug at a time in a kernel or an export and checks that the prover refuses it.
# A mutant that still "passes its trial" means a contract is too weak. Restores every file.
#
#   tools/mutants.sh [BAZEL_STARTUP_OPTION..]
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd -P)"
startup=("$@")
own=//:xrpl_ffi.dev
native=//native:xrpl_ffi_native.dev

# Run all mutations in an isolated temporary copy so the live working tree is never modified.
WORK="$(mktemp -d "${TMPDIR:-/tmp}/xrpl-ffi-mutants.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT
CRATE="$WORK/crate"
mkdir -p "$CRATE"
for item in .bazelrc .bazelversion BUILD.bazel MODULE.bazel include image native proofs specs src deps; do
  if [ -e "$ROOT/$item" ]; then
    cp -a "$ROOT/$item" "$CRATE/$item"
  fi
done
if [ -d "$ROOT/../rattle" ]; then
  ln -s "$ROOT/../rattle" "$WORK/rattle"
fi
cd "$CRATE"

# Require a clean, passing baseline before testing any mutant.
baseline_log="$WORK/baseline.log"
for target in "$own" "$native"; do
  if ! (bazel "${startup[@]}" run "$target" > "$baseline_log" 2>&1 && grep -q "passes its trial" "$baseline_log"); then
    echo "ERROR: unmodified baseline failed for $target; aborting mutation suite" >&2
    tail -n 40 "$baseline_log" >&2
    exit 2
  fi
done

survived=0
broken=0
total=0
run() { # NAME FILE TARGET SED_EXPRESSION
  total=$((total + 1))
  local backup="$WORK/backup" log="$WORK/run.log"
  cp "$2" "$backup"
  sed -i "$4" "$2"
  if cmp -s "$2" "$backup"; then
    echo "mutant $1: ERROR (the edit did not apply)"
    broken=$((broken + 1))
  else
    set +e
    bazel "${startup[@]}" run "$3" > "$log" 2>&1
    local status=$?
    set -e
    if [ "$status" -eq 0 ] && grep -q "passes its trial" "$log"; then
      echo "mutant $1: SURVIVED"
      survived=$((survived + 1))
    elif [ "$status" -ne 0 ] && grep -Eq '^(error|.*did not pass|.*unproved|.*failed to prove)' "$log"; then
      echo "mutant $1: refused"
    else
      echo "mutant $1: NO VERDICT (exit $status; see $log)"
      broken=$((broken + 1))
    fi
  fi
  cp "$backup" "$2"
}
run encode_vl-boundary src/kernels.rs $own 's/if len <= 192 {/if len <= 193 {/'
run encode_vl-byte src/kernels.rs $own 's/out\[1\] = ((adjusted >> 8) \& 0xFF) as u8;/out[1] = ((adjusted >> 16) \& 0xFF) as u8;/'
run decode_vl-length src/kernels.rs $own 's/let len = 12_481 + (b0 - 241) \* 65_536/let len = 12_480 + (b0 - 241) * 65_536/'
run round-midpoint src/kernels.rs $own 's|close_time as u64 + res / 2;|close_time as u64 + res / 3;|'
run swap-ignores-fee src/kernels.rs $own 's/let numerator = (y as u128) \* paid;/let numerator = (y as u128) * (dx as u128);/'
run fold-operator src/kernels.rs $own 's/acc ^= Self::swap_out(x, y, dx, fee);/acc |= Self::swap_out(x, y, dx, fee);/'
run cross-passive src/kernels.rs $own 's/if is_passive { ask < bid } else { ask <= bid }/if is_passive { ask <= bid } else { ask <= bid }/'
run deposit-zero-guard src/kernels.rs $own 's/if shares == 0 || shares > (U64_MAX as u128) {/if shares > (U64_MAX as u128) {/'
run export-decode-status src/lib.rt $own 's/Err(VlError::VlLengthTooLarge) => 17,/Err(VlError::VlLengthTooLarge) => 16,/'
run export-swap-status src/lib.rt $own 's/        None => false,/        None => true,/'
run export-proof-accept native/src/lib.rt $native '0,/Err(error) => proof_error_code(error),/s/Err(error) => proof_error_code(error),/Err(_) => 0,/'
run export-sha-arguments native/src/lib.rt $native 's/\*out = Kernel::sha512_half(prefix, first, second);/*out = Kernel::sha512_half(prefix, second, first);/'
run export-base58-miss native/src/lib.rt $native 's/        None => false,/        None => true,/'
echo "$((total - survived - broken)) of $total planted bugs refused ($survived survived, $broken inconclusive)"
[ "$survived" -eq 0 ] && [ "$broken" -eq 0 ]
