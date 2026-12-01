#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

# Host shown in printed dashboard URLs: XRPL_DASHBOARD_HOST if explicitly set,
# otherwise 127.0.0.1 (matching challenger init's default bind address).
DASHBOARD_HOST="${XRPL_DASHBOARD_HOST:-127.0.0.1}"
export XRPL_DASHBOARD_HOST="${DASHBOARD_HOST}"

CARGO_BIN="$(command -v cargo || true)"
if [[ -z "${CARGO_BIN}" && -x "${HOME}/.cargo/bin/cargo" ]]; then
  CARGO_BIN="${HOME}/.cargo/bin/cargo"
fi

DATA_DIR="${REPO_ROOT}/target/validator-run"
CLUSTER_SIZE=1
RPC_PORT=5005
PEER_PORT=51235
PEER_TLS="tls"
STANDALONE=0
RELEASE_MODE=0
NO_BUILD=0
FORCE_INIT=0
NO_TUI=0

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Build, initialize, and launch an xrpl-rs validator (or local TLS 1.3 cluster)
with the live XRP Brand Toolkit 2026 telemetry dashboard.

Options:
  -d, --dir <PATH>        Data directory (default: ${REPO_ROOT}/target/validator-run)
  --cluster [N]           Launch N-validator local TLS mesh cluster (default 5 if bare)
  --rpc-port <PORT>       Base HTTP/RPC/Dashboard port (default: 5005)
  --peer-port <PORT>      Base P2P overlay port (default: 51235)
  --peer-tls <MODE>       Peer TLS mode: plain | tls | auto (default: tls)
  -a, --standalone        Run single node in standalone mode
  --release               Build release binary instead of debug
  --no-build              Skip cargo build (use existing binary)
  --no-tui                Disable interactive terminal TUI (print URLs and wait)
  -f, --force             Re-initialize xrpld.cfg and fresh genesis state
  -h, --help              Show this help and exit

Dashboard URL format:
  http://${DASHBOARD_HOST}:<rpc_port>/dashboard
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    -d|--dir)
      [[ $# -ge 2 ]] || { echo "Error: missing path after $1" >&2; exit 1; }
      DATA_DIR="$2"
      shift 2
      ;;
    --dir=*)
      DATA_DIR="${1#--dir=}"
      shift
      ;;
    --cluster)
      if [[ $# -ge 2 && "$2" =~ ^[0-9]+$ ]]; then
        CLUSTER_SIZE="$2"
        shift 2
      else
        CLUSTER_SIZE=5
        shift
      fi
      ;;
    --cluster=*)
      CLUSTER_SIZE="${1#--cluster=}"
      shift
      ;;
    --rpc-port)
      [[ $# -ge 2 ]] || { echo "Error: missing port after $1" >&2; exit 1; }
      RPC_PORT="$2"
      shift 2
      ;;
    --rpc-port=*)
      RPC_PORT="${1#--rpc-port=}"
      shift
      ;;
    --peer-port)
      [[ $# -ge 2 ]] || { echo "Error: missing port after $1" >&2; exit 1; }
      PEER_PORT="$2"
      shift 2
      ;;
    --peer-port=*)
      PEER_PORT="${1#--peer-port=}"
      shift
      ;;
    --peer-tls)
      [[ $# -ge 2 ]] || { echo "Error: missing mode after $1" >&2; exit 1; }
      PEER_TLS="$2"
      shift 2
      ;;
    --peer-tls=*)
      PEER_TLS="${1#--peer-tls=}"
      shift
      ;;
    -a|--standalone)
      STANDALONE=1
      shift
      ;;
    --release)
      RELEASE_MODE=1
      shift
      ;;
    --no-build)
      NO_BUILD=1
      shift
      ;;
    --no-tui)
      NO_TUI=1
      shift
      ;;
    -f|--force)
      FORCE_INIT=1
      shift
      ;;
    *)
      echo "Error: unknown option '$1'" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if ! [[ "${CLUSTER_SIZE}" =~ ^[0-9]+$ ]] || [[ "${CLUSTER_SIZE}" -lt 1 ]]; then
  echo "Error: --cluster must be an integer >= 1 (got '${CLUSTER_SIZE}')" >&2
  exit 1
fi

PROFILE_DIR="debug"
CARGO_FLAGS=()
if [[ "${RELEASE_MODE}" -eq 1 ]]; then
  PROFILE_DIR="release"
  CARGO_FLAGS+=(--release)
fi

TARGET_DIR="${CARGO_TARGET_DIR:-${REPO_ROOT}/target}"
BIN_PATH="${TARGET_DIR}/${PROFILE_DIR}/challenger"

if [[ "${NO_BUILD}" -eq 0 ]]; then
  if [[ -z "${CARGO_BIN}" ]]; then
    echo "Error: cargo binary not found" >&2
    exit 1
  fi
  echo "Building xrpl-validator (${PROFILE_DIR})..."
  "${CARGO_BIN}" build --manifest-path "${REPO_ROOT}/Cargo.toml" -p xrpl-validator ${CARGO_FLAGS[@]+"${CARGO_FLAGS[@]}"}
fi

if [[ ! -x "${BIN_PATH}" ]]; then
  echo "Error: xrpl-validator binary not found at ${BIN_PATH}" >&2
  exit 1
fi

NEED_INIT=0
if [[ "${FORCE_INIT}" -eq 1 ]]; then
  NEED_INIT=1
elif [[ "${CLUSTER_SIZE}" -eq 1 && ! -f "${DATA_DIR}/xrpld.cfg" ]]; then
  NEED_INIT=1
elif [[ "${CLUSTER_SIZE}" -gt 1 && ! -f "${DATA_DIR}/node0/xrpld.cfg" ]]; then
  NEED_INIT=1
fi

START_GENESIS=0
if [[ "${NEED_INIT}" -eq 1 ]]; then
  INIT_CMD=(
    "${BIN_PATH}" init
    --dir "${DATA_DIR}"
    --rpc-port "${RPC_PORT}"
    --peer-port "${PEER_PORT}"
    --peer-tls "${PEER_TLS}"
    --cluster "${CLUSTER_SIZE}"
  )
  if [[ "${STANDALONE}" -eq 1 && "${CLUSTER_SIZE}" -eq 1 ]]; then
    INIT_CMD+=(--standalone)
  fi
  if [[ "${FORCE_INIT}" -eq 1 ]]; then
    INIT_CMD+=(--force)
  fi
  "${INIT_CMD[@]}"
  START_GENESIS=1
fi

PIDS=()
CLEANED_UP=0
cleanup() {
  local code=$?
  if [[ "${CLEANED_UP}" -eq 1 ]]; then
    exit "${code}"
  fi
  CLEANED_UP=1
  if [[ ${#PIDS[@]} -gt 0 ]]; then
    echo ""
    echo "Shutting down validator process(es)..."
    for pid in "${PIDS[@]}"; do
      if kill -0 "${pid}" 2>/dev/null; then
        kill -TERM "${pid}" 2>/dev/null || true
      fi
    done
    for pid in "${PIDS[@]}"; do
      wait "${pid}" 2>/dev/null || true
    done
  fi
  exit "${code}"
}
trap cleanup INT TERM EXIT

check_http_ready() {
  local port="$1"
  if command -v curl >/dev/null 2>&1; then
    curl -fsS --max-time 1 "http://127.0.0.1:${port}/api/telemetry" >/dev/null 2>&1
    return $?
  elif command -v python3 >/dev/null 2>&1; then
    python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:${port}/api/telemetry', timeout=1).read(1)" >/dev/null 2>&1
    return $?
  else
    (exec 3<>"/dev/tcp/127.0.0.1/${port}") >/dev/null 2>&1
    local rc=$?
    exec 3>&- || true
    return "${rc}"
  fi
}

launch_node() {
  local cfg_path="$1"
  local node_dir="$2"
  local rpc_p="$3"
  local log_file="${node_dir}/stdout.log"

  local run_args=(--conf "${cfg_path}")
  if [[ "${START_GENESIS}" -eq 1 ]] || [[ ! -f "${node_dir}/db/nudb/nodes.log" && ! -f "${node_dir}/db/nudb/validated.dat" && ! -d "${node_dir}/db/nudb/flat_state" ]]; then
    run_args+=(--start)
  fi
  if [[ "${STANDALONE}" -eq 1 && "${CLUSTER_SIZE}" -eq 1 ]]; then
    run_args+=(--standalone)
  fi

  "${BIN_PATH}" "${run_args[@]}" >"${log_file}" 2>&1 &
  local pid=$!
  PIDS+=("${pid}")

  local ready=0
  for _ in $(seq 1 40); do
    if ! kill -0 "${pid}" 2>/dev/null; then
      echo "Error: validator exited early (see ${log_file})" >&2
      tail -n 30 "${log_file}" >&2 || true
      exit 1
    fi
    if check_http_ready "${rpc_p}"; then
      ready=1
      break
    fi
    sleep 0.25
  done

  if [[ "${ready}" -eq 0 ]]; then
    echo "Warning: telemetry endpoint on port ${rpc_p} still starting (pid=${pid})" >&2
  fi
}

TUI_ARGS=(tui)
echo ""
echo "Launching ${CLUSTER_SIZE} validator node(s) (peer_tls=${PEER_TLS})..."
if [[ "${CLUSTER_SIZE}" -eq 1 ]]; then
  launch_node "${DATA_DIR}/xrpld.cfg" "${DATA_DIR}" "${RPC_PORT}"
  TUI_LOG="${DATA_DIR}/debug.log"
  [[ -f "${TUI_LOG}" ]] || TUI_LOG="${DATA_DIR}/stdout.log"
  TUI_ARGS+=(--rpc "http://127.0.0.1:${RPC_PORT}" --log "${TUI_LOG}")
  echo "  node0 (pid=${PIDS[0]}):"
  echo "    Dashboard : http://${DASHBOARD_HOST}:${RPC_PORT}/dashboard"
  echo "    Telemetry : http://${DASHBOARD_HOST}:${RPC_PORT}/api/telemetry"
  echo "    Metrics   : http://${DASHBOARD_HOST}:${RPC_PORT}/metrics"
else
  for ((i = 0; i < CLUSTER_SIZE; i++)); do
    node_dir="${DATA_DIR}/node${i}"
    node_rpc=$((RPC_PORT + i))
    launch_node "${node_dir}/xrpld.cfg" "${node_dir}" "${node_rpc}"
    TUI_LOG="${node_dir}/debug.log"
    [[ -f "${TUI_LOG}" ]] || TUI_LOG="${node_dir}/stdout.log"
    TUI_ARGS+=(--rpc "http://127.0.0.1:${node_rpc}" --log "${TUI_LOG}")
    echo "  node${i} (pid=${PIDS[$i]}):"
    echo "    Dashboard : http://${DASHBOARD_HOST}:${node_rpc}/dashboard"
    echo "    Telemetry : http://${DASHBOARD_HOST}:${node_rpc}/api/telemetry"
    echo "    Metrics   : http://${DASHBOARD_HOST}:${node_rpc}/metrics"
  done
fi

if [[ -t 1 && "${NO_TUI}" -eq 0 ]]; then
  "${BIN_PATH}" "${TUI_ARGS[@]}" || true
  exit 0
fi

echo ""
echo "Press Ctrl-C to stop all running validator processes cleanly."
wait
