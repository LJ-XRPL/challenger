#!/usr/bin/env bash
# Challenger Closed-Loop Verification Gate
#
# Runs the complete 4-stage verification ladder:
#   Stage 1: Formatting & lint (rustfmt + clippy)
#   Stage 2: Workspace unit & property tests
#   Stage 3: Pitwall offline differential execution oracle
#   Stage 4: Formal proofs (Lean 4, TLA+/TLC, Miri, Kani)
#
# Emits an optional machine-readable JSON receipt (--json <path>) with
# per-stage pass/fail/skipped status and elapsed seconds.

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Ensure standard user toolchains are discoverable in non-interactive shells
[[ -d "${HOME}/.cargo/bin" ]] && export PATH="${HOME}/.cargo/bin:${PATH}"
[[ -d "${HOME}/.elan/bin" ]] && export PATH="${HOME}/.elan/bin:${PATH}"

MODE="quick"
REQUIRE_FORMAL=false
JSON_OUT=""
SKIP_FMT=false
SKIP_CLIPPY=false
SKIP_WORKSPACE_TESTS=false
SKIP_PITWALL=false
SKIP_FORMAL=false
FAIL_FAST=false

usage() {
  cat <<'EOF'
Usage: scripts/verify-all.sh [OPTIONS]

Modes:
  --quick                  Fast PR / local verification mode (default)
  --full                   Full nightly / release verification mode (all TLA+ specs & Kani proofs)
  --require-formal         Fail closed if any formal prover (lean/tlc/miri/kani) is missing

Output:
  --json <path>            Write structured JSON verification receipt to <path>

Skip flags (for targeted local / CI runs):
  --skip-fmt               Skip Stage 1a (cargo fmt --all -- --check)
  --skip-clippy            Skip Stage 1b (cargo clippy --workspace --all-targets -- -D warnings)
  --skip-workspace-tests   Skip Stage 2  (cargo test --workspace --locked)
  --skip-pitwall           Skip Stage 3  (xrpl-pitwall offline golden fixture verification)
  --skip-formal            Skip Stage 4  (Lean 4, TLA+/TLC, Miri, Kani)
  --fail-fast              Stop immediately on the first failing stage

  -h, --help               Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --quick)
      MODE="quick"
      shift
      ;;
    --full)
      MODE="full"
      shift
      ;;
    --require-formal)
      REQUIRE_FORMAL=true
      shift
      ;;
    --json)
      if [[ $# -lt 2 ]]; then
        echo "Error: --json requires a file path argument" >&2
        exit 2
      fi
      JSON_OUT="$2"
      shift 2
      ;;
    --skip-fmt)
      SKIP_FMT=true
      shift
      ;;
    --skip-clippy)
      SKIP_CLIPPY=true
      shift
      ;;
    --skip-workspace-tests)
      SKIP_WORKSPACE_TESTS=true
      shift
      ;;
    --skip-pitwall)
      SKIP_PITWALL=true
      shift
      ;;
    --skip-formal)
      SKIP_FORMAL=true
      shift
      ;;
    --fail-fast)
      FAIL_FAST=true
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Error: unknown argument: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

# Timing helpers (millisecond precision where supported, falling back to seconds)
now_ms() {
  if date +%s%3N >/dev/null 2>&1 && [[ "$(date +%s%3N)" =~ ^[0-9]+$ ]]; then
    date +%s%3N
  else
    echo "$(( $(date +%s) * 1000 ))"
  fi
}

elapsed_sec_from_ms() {
  local start_ms="$1"
  local end_ms="$2"
  local diff_ms=$(( end_ms - start_ms ))
  (( diff_ms < 0 )) && diff_ms=0
  printf '%d.%03d' "$(( diff_ms / 1000 ))" "$(( diff_ms % 1000 ))"
}

# Stage tracking arrays
STAGE_NUMS=()
STAGE_NAMES=()
STAGE_DESCS=()
STAGE_STATUSES=()
STAGE_ELAPSED=()
STAGE_DETAILS=()

PASS_COUNT=0
FAIL_COUNT=0
SKIP_COUNT=0
ABORTED=false

banner() {
  local title="$1"
  printf '\n================================================================================\n'
  printf '  %s\n' "${title}"
  printf '================================================================================\n'
}

record_stage() {
  local num="$1"
  local name="$2"
  local desc="$3"
  local status="$4"
  local elapsed="$5"
  local detail="$6"

  STAGE_NUMS+=("${num}")
  STAGE_NAMES+=("${name}")
  STAGE_DESCS+=("${desc}")
  STAGE_STATUSES+=("${status}")
  STAGE_ELAPSED+=("${elapsed}")
  STAGE_DETAILS+=("${detail}")

  case "${status}" in
    pass)
      PASS_COUNT=$(( PASS_COUNT + 1 ))
      printf '[PASS] Stage %s (%s) — %ss\n' "${num}" "${name}" "${elapsed}"
      ;;
    fail)
      FAIL_COUNT=$(( FAIL_COUNT + 1 ))
      printf '[FAIL] Stage %s (%s) — %ss%s\n' "${num}" "${name}" "${elapsed}" "${detail:+ (${detail})}" >&2
      if [[ "${FAIL_FAST}" == "true" ]]; then
        ABORTED=true
      fi
      ;;
    skipped)
      SKIP_COUNT=$(( SKIP_COUNT + 1 ))
      printf '[SKIP] Stage %s (%s) — %s\n' "${num}" "${name}" "${detail:-skipped}"
      ;;
  esac
}

run_step() {
  local num="$1"
  local name="$2"
  local desc="$3"
  shift 3

  if [[ "${ABORTED}" == "true" ]]; then
    record_stage "${num}" "${name}" "${desc}" "skipped" "0.000" "aborted due to --fail-fast"
    return 0
  fi

  printf '\n--> [%s] %s\n' "${name}" "${desc}"
  local start_ms end_ms elapsed rc
  start_ms="$(now_ms)"
  "$@"
  rc=$?
  end_ms="$(now_ms)"
  elapsed="$(elapsed_sec_from_ms "${start_ms}" "${end_ms}")"

  if [[ "${rc}" -eq 0 ]]; then
    record_stage "${num}" "${name}" "${desc}" "pass" "${elapsed}" ""
  else
    record_stage "${num}" "${name}" "${desc}" "fail" "${elapsed}" "exit code ${rc}"
  fi
}

handle_missing_formal() {
  local name="$1"
  local desc="$2"
  local reason="$3"

  if [[ "${ABORTED}" == "true" ]]; then
    record_stage 4 "${name}" "${desc}" "skipped" "0.000" "aborted due to --fail-fast"
    return 0
  fi

  if [[ "${REQUIRE_FORMAL}" == "true" ]]; then
    record_stage 4 "${name}" "${desc}" "fail" "0.000" "required formal tool missing: ${reason}"
  else
    record_stage 4 "${name}" "${desc}" "skipped" "0.000" "${reason}"
  fi
}

cd "${REPO_ROOT}"

TOTAL_START_MS="$(now_ms)"
TIMESTAMP_UTC="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
GIT_COMMIT="$(git rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
GIT_BRANCH="$(git rev-parse --abbrev-ref HEAD 2>/dev/null || echo unknown)"

banner "Challenger Closed-Loop Verification Gate (mode=${MODE}, require_formal=${REQUIRE_FORMAL})"
printf 'Repository: %s\n' "${REPO_ROOT}"
printf 'Git ref:    %s (%s)\n' "${GIT_BRANCH}" "${GIT_COMMIT}"
printf 'Timestamp:  %s\n' "${TIMESTAMP_UTC}"

# ------------------------------------------------------------------------------
# Stage 1: Formatting & Lint
# ------------------------------------------------------------------------------
banner "Stage 1: Formatting & Lint"

if [[ "${SKIP_FMT}" == "true" ]]; then
  record_stage 1 "fmt" "Rust formatting check (cargo fmt)" "skipped" "0.000" "skipped by --skip-fmt"
else
  run_step 1 "fmt" "Rust formatting check (cargo fmt --all -- --check)" \
    cargo fmt --all -- --check
fi

if [[ "${SKIP_CLIPPY}" == "true" ]]; then
  record_stage 1 "clippy" "Clippy workspace lint" "skipped" "0.000" "skipped by --skip-clippy"
else
  run_step 1 "clippy" "Clippy workspace lint (cargo clippy --workspace --all-targets -- -D warnings)" \
    cargo clippy --workspace --all-targets -- -D warnings
fi

# ------------------------------------------------------------------------------
# Stage 2: Workspace Unit & Property Tests
# ------------------------------------------------------------------------------
banner "Stage 2: Workspace Unit & Property Tests"

if [[ "${SKIP_WORKSPACE_TESTS}" == "true" ]]; then
  record_stage 2 "workspace_tests" "Workspace unit & property tests" "skipped" "0.000" "skipped by --skip-workspace-tests"
else
  run_step 2 "workspace_tests" "Workspace unit & property tests (cargo test --workspace --locked)" \
    cargo test --workspace --locked
fi

# ------------------------------------------------------------------------------
# Stage 3: Pitwall Offline Differential Execution Oracle
# ------------------------------------------------------------------------------
banner "Stage 3: Pitwall Offline Differential Execution Oracle"

if [[ "${SKIP_PITWALL}" == "true" ]]; then
  record_stage 3 "pitwall_verify" "Pitwall offline golden fixture verification" "skipped" "0.000" "skipped by --skip-pitwall"
else
  run_step 3 "pitwall_verify" "Pitwall offline differential execution oracle (tools/xrpl-pitwall/fixtures)" \
    cargo run --locked -p xrpl-pitwall -- verify tools/xrpl-pitwall/fixtures
fi

# ------------------------------------------------------------------------------
# Stage 4: Formal Proofs (Lean 4, TLA+/TLC, Miri, Kani)
# ------------------------------------------------------------------------------
banner "Stage 4: Formal Proofs (Lean 4 / TLA+ / Miri / Kani)"

if [[ "${SKIP_FORMAL}" == "true" ]]; then
  record_stage 4 "formal_lean" "Lean 4 machine-checked proofs" "skipped" "0.000" "skipped by --skip-formal"
  record_stage 4 "formal_tla" "TLA+ / TLC model checking" "skipped" "0.000" "skipped by --skip-formal"
  record_stage 4 "formal_miri" "Miri UB & zeroize verification" "skipped" "0.000" "skipped by --skip-formal"
  record_stage 4 "formal_kani" "Kani symbolic proofs" "skipped" "0.000" "skipped by --skip-formal"
else
  # 4a. Lean 4
  if command -v lake >/dev/null 2>&1 && [[ -f "${REPO_ROOT}/crates/xrpl-formal/lean/lakefile.toml" ]]; then
    run_lean_proofs() {
      (
        cd "${REPO_ROOT}/crates/xrpl-formal/lean" &&
        lake build &&
        ! grep -rnE '\b(sorry|axiom)\b' ChallengerFormal.lean ChallengerFormal/
      )
    }
    run_step 4 "formal_lean" "Lean 4 machine-checked proofs (lake build + zero sorry/axiom)" run_lean_proofs
  else
    handle_missing_formal "formal_lean" "Lean 4 machine-checked proofs" "lake not found in PATH"
  fi

  # 4b. TLA+ / TLC
  TLA_JAR="${TLA_JAR:-${HOME}/.local/share/tla/tla2tools.jar}"
  if command -v java >/dev/null 2>&1 && [[ -f "${TLA_JAR}" ]]; then
    if [[ "${MODE}" == "full" ]]; then
      run_step 4 "formal_tla" "TLA+ / TLC model checking (all specs via make tla)" \
        make -C "${REPO_ROOT}/crates/xrpl-formal" TLA_JAR="${TLA_JAR}" tla
    else
      run_tla_quick() {
        (
          cd "${REPO_ROOT}/crates/xrpl-formal" &&
          java -XX:+UseParallelGC -cp "${TLA_JAR}" tlc2.TLC -workers auto -cleanup -deadlock \
            -config specs/NegativeUNL.cfg specs/NegativeUNL.tla &&
          java -XX:+UseParallelGC -cp "${TLA_JAR}" tlc2.TLC -workers auto -cleanup -deadlock \
            -config specs/PreferredBranch.cfg specs/PreferredBranch.tla
        )
      }
      run_step 4 "formal_tla" "TLA+ / TLC model checking (quick: NegativeUNL + PreferredBranch)" run_tla_quick
    fi
  else
    handle_missing_formal "formal_tla" "TLA+ / TLC model checking" "java or tla2tools.jar (${TLA_JAR}) not found"
  fi

  # 4c. Miri UB verification
  if cargo +nightly miri --version >/dev/null 2>&1; then
    run_step 4 "formal_miri" "Miri UB & zeroize verification (make miri)" \
      make -C "${REPO_ROOT}/crates/xrpl-formal" miri
  else
    handle_missing_formal "formal_miri" "Miri UB & zeroize verification" "cargo +nightly miri not installed"
  fi

  # 4d. Kani symbolic proofs
  if cargo kani --version >/dev/null 2>&1; then
    if [[ "${MODE}" == "full" ]]; then
      run_step 4 "formal_kani" "Kani symbolic proofs (full fast suite via make kani-fast)" \
        make -C "${REPO_ROOT}/crates/xrpl-formal" kani-fast
    else
      run_step 4 "formal_kani" "Kani symbolic proofs (quick smoke: proof_quorum_80_byzantine_intersection)" \
        cargo kani -Z stubbing \
          --manifest-path "${REPO_ROOT}/crates/xrpl-formal/Cargo.toml" \
          --harness kani_consensus::proof_quorum_80_byzantine_intersection \
          --output-format=terse
    fi
  else
    handle_missing_formal "formal_kani" "Kani symbolic proofs" "cargo kani not installed"
  fi
fi

# ------------------------------------------------------------------------------
# Summary & JSON Receipt
# ------------------------------------------------------------------------------
TOTAL_END_MS="$(now_ms)"
TOTAL_ELAPSED="$(elapsed_sec_from_ms "${TOTAL_START_MS}" "${TOTAL_END_MS}")"
if [[ "${FAIL_COUNT}" -eq 0 ]]; then
  OVERALL_STATUS="pass"
else
  OVERALL_STATUS="fail"
fi

banner "Verification Summary: ${OVERALL_STATUS^^} (${TOTAL_ELAPSED}s)"
printf 'Passed: %d | Failed: %d | Skipped: %d\n' "${PASS_COUNT}" "${FAIL_COUNT}" "${SKIP_COUNT}"
for i in "${!STAGE_NAMES[@]}"; do
  printf '  - [%-7s] Stage %s %-18s %8ss  %s\n' \
    "${STAGE_STATUSES[$i]}" \
    "${STAGE_NUMS[$i]}" \
    "${STAGE_NAMES[$i]}" \
    "${STAGE_ELAPSED[$i]}" \
    "${STAGE_DETAILS[$i]}"
done

write_json_receipt() {
  local out_path="$1"
  local out_dir
  out_dir="$(dirname "${out_path}")"
  mkdir -p "${out_dir}"

  if command -v python3 >/dev/null 2>&1; then
    local stage_lines=""
    for i in "${!STAGE_NAMES[@]}"; do
      stage_lines+="${STAGE_NUMS[$i]}"$'\t'"${STAGE_NAMES[$i]}"$'\t'"${STAGE_DESCS[$i]}"$'\t'"${STAGE_STATUSES[$i]}"$'\t'"${STAGE_ELAPSED[$i]}"$'\t'"${STAGE_DETAILS[$i]}"$'\n'
    done

    RECEIPT_MODE="${MODE}" \
    RECEIPT_REQUIRE_FORMAL="${REQUIRE_FORMAL}" \
    RECEIPT_GIT_COMMIT="${GIT_COMMIT}" \
    RECEIPT_GIT_BRANCH="${GIT_BRANCH}" \
    RECEIPT_TIMESTAMP_UTC="${TIMESTAMP_UTC}" \
    RECEIPT_OVERALL_STATUS="${OVERALL_STATUS}" \
    RECEIPT_TOTAL_ELAPSED="${TOTAL_ELAPSED}" \
    RECEIPT_PASS_COUNT="${PASS_COUNT}" \
    RECEIPT_FAIL_COUNT="${FAIL_COUNT}" \
    RECEIPT_SKIP_COUNT="${SKIP_COUNT}" \
    RECEIPT_STAGES="${stage_lines}" \
    python3 - "${out_path}" <<'PY'
import json
import os
import sys

out_path = sys.argv[1]
stages = []
for raw_line in os.environ.get("RECEIPT_STAGES", "").splitlines():
    if not raw_line:
        continue
    parts = raw_line.split("\t")
    while len(parts) < 6:
        parts.append("")
    num, name, desc, status, elapsed, detail = parts[:6]
    stages.append({
        "stage": int(num),
        "name": name,
        "description": desc,
        "status": status,
        "elapsed_seconds": float(elapsed),
        "detail": detail,
    })

receipt = {
    "schema_version": 1,
    "tool": "challenger-verify-all",
    "mode": os.environ["RECEIPT_MODE"],
    "require_formal": os.environ["RECEIPT_REQUIRE_FORMAL"].lower() == "true",
    "git_commit": os.environ["RECEIPT_GIT_COMMIT"],
    "git_branch": os.environ["RECEIPT_GIT_BRANCH"],
    "timestamp_utc": os.environ["RECEIPT_TIMESTAMP_UTC"],
    "overall_status": os.environ["RECEIPT_OVERALL_STATUS"],
    "total_elapsed_seconds": float(os.environ["RECEIPT_TOTAL_ELAPSED"]),
    "counts": {
        "pass": int(os.environ["RECEIPT_PASS_COUNT"]),
        "fail": int(os.environ["RECEIPT_FAIL_COUNT"]),
        "skipped": int(os.environ["RECEIPT_SKIP_COUNT"]),
    },
    "stages": stages,
}

with open(out_path, "w", encoding="utf-8") as f:
    json.dump(receipt, f, indent=2)
    f.write("\n")
PY
  else
    # Pure-bash fallback JSON emitter
    json_escape() {
      local s="$1"
      s="${s//\\/\\\\}"
      s="${s//\"/\\\"}"
      s="${s//$'\n'/\\n}"
      s="${s//$'\r'/\\r}"
      s="${s//$'\t'/\\t}"
      printf '%s' "${s}"
    }
    {
      printf '{\n'
      printf '  "schema_version": 1,\n'
      printf '  "tool": "challenger-verify-all",\n'
      printf '  "mode": "%s",\n' "$(json_escape "${MODE}")"
      printf '  "require_formal": %s,\n' "${REQUIRE_FORMAL}"
      printf '  "git_commit": "%s",\n' "$(json_escape "${GIT_COMMIT}")"
      printf '  "git_branch": "%s",\n' "$(json_escape "${GIT_BRANCH}")"
      printf '  "timestamp_utc": "%s",\n' "$(json_escape "${TIMESTAMP_UTC}")"
      printf '  "overall_status": "%s",\n' "$(json_escape "${OVERALL_STATUS}")"
      printf '  "total_elapsed_seconds": %s,\n' "${TOTAL_ELAPSED}"
      printf '  "counts": {\n'
      printf '    "pass": %d,\n' "${PASS_COUNT}"
      printf '    "fail": %d,\n' "${FAIL_COUNT}"
      printf '    "skipped": %d\n' "${SKIP_COUNT}"
      printf '  },\n'
      printf '  "stages": [\n'
      local last_idx=$(( ${#STAGE_NAMES[@]} - 1 ))
      for i in "${!STAGE_NAMES[@]}"; do
        local comma=","
        [[ "${i}" -eq "${last_idx}" ]] && comma=""
        printf '    {\n'
        printf '      "stage": %s,\n' "${STAGE_NUMS[$i]}"
        printf '      "name": "%s",\n' "$(json_escape "${STAGE_NAMES[$i]}")"
        printf '      "description": "%s",\n' "$(json_escape "${STAGE_DESCS[$i]}")"
        printf '      "status": "%s",\n' "$(json_escape "${STAGE_STATUSES[$i]}")"
        printf '      "elapsed_seconds": %s,\n' "${STAGE_ELAPSED[$i]}"
        printf '      "detail": "%s"\n' "$(json_escape "${STAGE_DETAILS[$i]}")"
        printf '    }%s\n' "${comma}"
      done
      printf '  ]\n'
      printf '}\n'
    } > "${out_path}"
  fi
}

if [[ -n "${JSON_OUT}" ]]; then
  if ! write_json_receipt "${JSON_OUT}"; then
    printf '\nERROR: failed to write verification receipt to: %s\n' "${JSON_OUT}" >&2
    exit 1
  fi
  printf '\nVerification receipt written to: %s\n' "${JSON_OUT}"
fi

if [[ "${FAIL_COUNT}" -gt 0 ]]; then
  exit 1
fi
exit 0
