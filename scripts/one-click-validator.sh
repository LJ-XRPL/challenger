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

DATA_DIR=""
NETWORK="local"
CLUSTER_SIZE=1
RPC_PORT=5005
PEER_PORT=51235
PEER_TLS="tls"
ONLINE_DELETE=256
STANDALONE=0
RELEASE_MODE=""
NO_BUILD=0
FORCE_INIT=0
NO_TUI=0
RATTLE_NATIVE=0
RATTLE_RELEASE_TAG="${RATTLE_RELEASE_TAG:-experimental-rattle-v0.1.0}"
RATTLE_RELEASE_BASE="${RATTLE_RELEASE_BASE:-https://github.com/LJ-XRPL/challenger/releases/download/${RATTLE_RELEASE_TAG}}"
# Repo-pinned SHA-256 for the pre-joined x86-64 Linux experimental Rattle O3 binary.
RATTLE_LINUX_X86_64_SHA256="${RATTLE_LINUX_X86_64_SHA256:-d51a8aeb417b58f9e916e47702db11cc26c0ecdc83f74f1441604f11e72c30ab}"

usage() {
  cat <<EOF
Usage: $(basename "$0") [OPTIONS]

Build, initialize, and launch a Challenger XRPL node (local private validator,
local TLS 1.3 cluster, or live Mainnet/Testnet/Devnet node) with the live
terminal TUI and web telemetry dashboard.

Options:
  -n, --network <NET>     Network: local | mainnet | testnet | devnet (default: local)
  --mainnet               Shortcut for --network mainnet
  --testnet               Shortcut for --network testnet
  --devnet                Shortcut for --network devnet
  -d, --dir <PATH>        Data directory (default: ${REPO_ROOT}/target/validator-<network>)
  --cluster [N]           Launch N-validator local TLS mesh cluster (default 5 if bare; local only)
  --rpc-port <PORT>       Base HTTP/RPC/Dashboard port (default: 5005)
  --peer-port <PORT>      Base P2P overlay port (default: 51235)
  --peer-tls <MODE>       Peer TLS mode: plain | tls | auto (default: tls)
  --online-delete <N>     Ledger retention window for public networks (default: 256)
  --telemetry             Opt-in anonymous performance telemetry to Challenger Fleet
  --telemetry-name <NAME> Optional public label on https://challenger.lukejudges.com/fleet
  -a, --standalone        Run single local node in standalone mode
  --release               Build release binary (default for mainnet/testnet/devnet)
  --debug                 Build debug binary (default for local)
  --no-build              Skip cargo build (use existing binary)
  --rattle-native         Experimental: run with Rattle-verified kernels (downloads pre-joined
                          x86-64 Linux O3 binary if RATTLE_FFI_DIR is unset; portable rustc fallback elsewhere)
  --no-tui                Disable interactive terminal TUI (print URLs and wait)
  -f, --force             Re-initialize xrpld.cfg and fresh state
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
    -n|--network)
      [[ $# -ge 2 ]] || { echo "Error: missing network after $1" >&2; exit 1; }
      NETWORK="$2"
      shift 2
      ;;
    --network=*)
      NETWORK="${1#--network=}"
      shift
      ;;
    --mainnet)
      NETWORK="mainnet"
      shift
      ;;
    --testnet)
      NETWORK="testnet"
      shift
      ;;
    --devnet)
      NETWORK="devnet"
      shift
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
    --online-delete)
      [[ $# -ge 2 ]] || { echo "Error: missing ledger count after $1" >&2; exit 1; }
      ONLINE_DELETE="$2"
      shift 2
      ;;
    --online-delete=*)
      ONLINE_DELETE="${1#--online-delete=}"
      shift
      ;;
    --telemetry)
      TELEMETRY=1
      shift
      ;;
    --telemetry-name)
      [[ $# -ge 2 ]] || { echo "Error: --telemetry-name requires a value" >&2; exit 1; }
      TELEMETRY=1
      TELEMETRY_NAME="$2"
      shift 2
      ;;
    --telemetry-name=*)
      TELEMETRY=1
      TELEMETRY_NAME="${1#--telemetry-name=}"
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
    --debug)
      RELEASE_MODE=0
      shift
      ;;
    --no-build)
      NO_BUILD=1
      shift
      ;;
    --rattle-native|--rattle)
      RATTLE_NATIVE=1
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

case "${NETWORK}" in
  local|mainnet|testnet|devnet) ;;
  *)
    echo "Error: unknown network '${NETWORK}' (expected: local | mainnet | testnet | devnet)" >&2
    exit 1
    ;;
esac

if [[ -z "${DATA_DIR}" ]]; then
  if [[ "${NETWORK}" == "local" ]]; then
    DATA_DIR="${REPO_ROOT}/target/validator-run"
  else
    DATA_DIR="${REPO_ROOT}/target/validator-${NETWORK}"
  fi
fi

if [[ -z "${RELEASE_MODE}" ]]; then
  if [[ "${NETWORK}" == "local" ]]; then
    RELEASE_MODE=0
  else
    RELEASE_MODE=1
  fi
fi

if [[ "${NETWORK}" != "local" && "${CLUSTER_SIZE}" -gt 1 ]]; then
  echo "Error: --cluster is only supported with --network local" >&2
  exit 1
fi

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

if [[ "${RATTLE_NATIVE}" -eq 1 ]]; then
  echo "WARNING: --rattle-native enables experimental Rattle-verified kernels (research-only)." >&2
  HOST_OS="$(uname -s)"
  HOST_ARCH="$(uname -m)"
  if [[ "${HOST_OS}" == "Linux" && "${HOST_ARCH}" == "x86_64" ]]; then
    BIN_PATH="${TARGET_DIR}/${PROFILE_DIR}/challenger-rattle"
    if [[ "${NO_BUILD}" -eq 0 && -z "${RATTLE_FFI_DIR:-}" ]]; then
      if ! command -v curl >/dev/null 2>&1; then
        echo "Error: curl is required to download the pre-joined experimental rattle-native binary (or set RATTLE_FFI_DIR to build locally)." >&2
        exit 1
      fi
      if ! command -v sha256sum >/dev/null 2>&1; then
        echo "Error: sha256sum is required to verify the pre-joined experimental rattle-native binary." >&2
        exit 1
      fi
      if ! [[ "${RATTLE_LINUX_X86_64_SHA256}" =~ ^[0-9a-fA-F]{64}$ ]]; then
        echo "Error: RATTLE_LINUX_X86_64_SHA256 must be a 64-character hex SHA-256 digest." >&2
        exit 1
      fi
      out_dir="${TARGET_DIR}/${PROFILE_DIR}"
      if [[ -L "${TARGET_DIR}" || -L "${out_dir}" ]]; then
        echo "Error: target directory must not be a symlink (${out_dir})." >&2
        exit 1
      fi
      mkdir -p -- "${out_dir}"
      if [[ ! -O "${out_dir}" ]]; then
        echo "Error: target directory is not owned by the current user (${out_dir})." >&2
        exit 1
      fi
      if [[ "$(stat -c '%a' -- "${out_dir}" 2>/dev/null || echo 777)" =~ [2367]$ ]]; then
        echo "Error: target directory must not be world-writable (${out_dir})." >&2
        exit 1
      fi
      stage="$(mktemp -d -- "${out_dir}/.rattle-dl.XXXXXX")"
      trap 'rm -rf -- "${stage}"' EXIT
      asset="challenger-rattle-linux-x86_64"
      echo "Downloading pre-joined experimental Rattle O3 binary (${RATTLE_RELEASE_TAG})..."
      curl --proto '=https' --tlsv1.2 -fsSL "${RATTLE_RELEASE_BASE}/${asset}" -o "${stage}/${asset}"
      printf '%s  %s\n' "${RATTLE_LINUX_X86_64_SHA256}" "${stage}/${asset}" | sha256sum -c -
      chmod 0755 -- "${stage}/${asset}"
      mv -fT -- "${stage}/${asset}" "${BIN_PATH}"
      rm -rf -- "${stage}"
      trap - EXIT
      NO_BUILD=1
    elif [[ "${NO_BUILD}" -eq 0 ]]; then
      CARGO_FLAGS+=(--features rattle-native)
    fi
  else
    echo "Non-x86_64-Linux host (${HOST_OS}/${HOST_ARCH}): building --features rattle-native with portable rustc fallback..."
    CARGO_FLAGS+=(--features rattle-native)
  fi
fi

if [[ "${NO_BUILD}" -eq 0 ]]; then
  if [[ -z "${CARGO_BIN}" && -f "${HOME}/.cargo/env" ]]; then
    # shellcheck source=/dev/null
    source "${HOME}/.cargo/env"
    CARGO_BIN="$(command -v cargo || true)"
  fi
  if [[ -z "${CARGO_BIN}" ]]; then
    if ! command -v curl >/dev/null 2>&1; then
      echo "Error: cargo not found and curl is unavailable to auto-install Rust." >&2
      exit 1
    fi
    echo "Rust toolchain not found — installing stable Rust via rustup..."
    curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain stable
    if [[ -f "${HOME}/.cargo/env" ]]; then
      # shellcheck source=/dev/null
      source "${HOME}/.cargo/env"
    fi
    export PATH="${HOME}/.cargo/bin:${PATH}"
    CARGO_BIN="$(command -v cargo || true)"
    if [[ -z "${CARGO_BIN}" ]]; then
      echo "Error: Rust installation completed but cargo was not found on PATH." >&2
      exit 1
    fi
  fi
  echo "Building xrpl-validator (${PROFILE_DIR})..."
  "${CARGO_BIN}" build --manifest-path "${REPO_ROOT}/Cargo.toml" -p xrpl-validator ${CARGO_FLAGS[@]+"${CARGO_FLAGS[@]}"}
  if [[ "${RATTLE_NATIVE}" -eq 1 && "$(uname -s)" == "Linux" && "$(uname -m)" == "x86_64" ]]; then
    "${REPO_ROOT}/experimental/rattle/xrpl-ffi-rattle/tools/join-challenger.sh" \
      "${TARGET_DIR}/${PROFILE_DIR}/challenger" "${BIN_PATH}"
  fi
fi

if [[ ! -x "${BIN_PATH}" ]]; then
  echo "Error: xrpl-validator binary not found at ${BIN_PATH}" >&2
  exit 1
fi

fetch_bootstrap_ledger_hash() {
  local net="$1"
  local urls=()
  case "${net}" in
    mainnet)
      urls=("https://xrplcluster.com/" "https://s1.ripple.com:51234/")
      ;;
    testnet)
      urls=("https://s.altnet.rippletest.net:51234/")
      ;;
    devnet)
      urls=("https://s.devnet.rippletest.net:51234/")
      ;;
    *)
      return 1
      ;;
  esac

  local payload='{"method":"ledger","params":[{"ledger_index":"validated"}]}'
  local url resp hash
  for url in "${urls[@]}"; do
    resp=""
    if command -v curl >/dev/null 2>&1; then
      resp="$(curl -fsS --max-time 8 -H 'Content-Type: application/json' -d "${payload}" "${url}" 2>/dev/null || true)"
    elif command -v python3 >/dev/null 2>&1; then
      resp="$(python3 -c "import urllib.request; req=urllib.request.Request('${url}', data=b'${payload}', headers={'Content-Type':'application/json'}); print(urllib.request.urlopen(req, timeout=8).read().decode())" 2>/dev/null || true)"
    fi
    if [[ -n "${resp}" ]]; then
      hash="$(printf '%s' "${resp}" | sed -n 's/.*"ledger_hash"[[:space:]]*:[[:space:]]*"\([0-9A-Fa-f]\{64\}\)".*/\1/p' | head -n 1)"
      if [[ "${#hash}" -eq 64 ]]; then
        printf '%s' "${hash}"
        return 0
      fi
    fi
  done
  return 1
}

write_public_network_cfg() {
  local net="$1"
  local dir="$2"
  local cfg="${dir}/xrpld.cfg"
  local net_id=""
  local ips_block=""
  local vl_site=""
  local vl_key=""
  local bootstrap_hash=""

  case "${net}" in
    mainnet)
      net_id="0"
      ips_block=$'r.ripple.com 51235\ns1.ripple.com 51235\ns2.ripple.com 51235'
      vl_site="https://vl.ripple.com"
      vl_key="ED2677ABFFD1B33AC6FBC3062B71F1E8397C1505E1C42C64D11AD1B28FF73F4734"
      ;;
    testnet)
      net_id="1"
      ips_block="s.altnet.rippletest.net 51235"
      vl_site="https://vl.altnet.rippletest.net"
      vl_key="ED264807102805220DA0F312E71FC2C69E1552C9C5790F6C25E3729DEB573D5860"
      ;;
    devnet)
      net_id="2"
      ips_block="s.devnet.rippletest.net 51235"
      vl_site="https://vl.devnet.rippletest.net"
      vl_key="EDBB54B0D9AEE071BB37784AF5A9E7CC49AC7A0EFCE868C54532BCB966B9CFC13B"
      ;;
  esac

  echo "Fetching latest validated ${net} ledger hash for [bootstrap_ledger]..."
  bootstrap_hash="$(fetch_bootstrap_ledger_hash "${net}" || true)"
  if [[ -z "${bootstrap_hash}" ]]; then
    echo "Error: could not fetch validated ledger hash for ${net} (check network connectivity)" >&2
    exit 1
  fi

  mkdir -p "${dir}/db"
  if [[ "${FORCE_INIT}" -eq 1 ]]; then
    rm -rf "${dir}/db"
    mkdir -p "${dir}/db"
  fi

  cat >"${cfg}" <<EOF
# Challenger ${net} observing node configuration
[server]
port_rpc_admin_local
port_peer

[port_rpc_admin_local]
port = ${RPC_PORT}
ip = 127.0.0.1
admin = 127.0.0.1
protocol = http

[port_peer]
port = ${PEER_PORT}
ip = 0.0.0.0
protocol = peer

[node_db]
type=bonneville
path=${dir}/db
online_delete=${ONLINE_DELETE}

[debug_logfile]
${dir}/debug.log

[network_id]
${net_id}

[bootstrap_ledger]
${bootstrap_hash}

[ips]
${ips_block}

[validator_list_sites]
${vl_site}

[validator_list_keys]
${vl_key}
EOF
  echo "Initialized ${net} node config at ${cfg} (bootstrap=${bootstrap_hash}, online_delete=${ONLINE_DELETE})"
}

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
  if [[ "${NETWORK}" == "local" ]]; then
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
  else
    write_public_network_cfg "${NETWORK}" "${DATA_DIR}"
  fi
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
    # Wait up to 5s for graceful Bonneville flush, then force-kill any straggler.
    for _ in $(seq 1 20); do
      local alive=0
      for pid in "${PIDS[@]}"; do
        if kill -0 "${pid}" 2>/dev/null; then
          alive=1
          break
        fi
      done
      [[ "${alive}" -eq 0 ]] && break
      sleep 0.25
    done
    for pid in "${PIDS[@]}"; do
      if kill -0 "${pid}" 2>/dev/null; then
        kill -KILL "${pid}" 2>/dev/null || true
      fi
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
  if [[ "${NETWORK}" == "local" ]]; then
    if [[ "${START_GENESIS}" -eq 1 ]] || [[ ! -f "${node_dir}/db/nudb/nodes.log" && ! -f "${node_dir}/db/nudb/validated.dat" && ! -f "${node_dir}/db/nudb/journal.log" && ! -d "${node_dir}/db/nudb/flat_state" ]]; then
      run_args+=(--start)
    fi
    if [[ "${STANDALONE}" -eq 1 && "${CLUSTER_SIZE}" -eq 1 ]]; then
      run_args+=(--standalone)
    fi
  else
    if [[ -f "${node_dir}/db/validated.dat" || -f "${node_dir}/db/journal.log" ]]; then
      run_args+=(--load)
    fi
    run_args+=(--net --online-delete "${ONLINE_DELETE}")
  fi
  if [[ "${TELEMETRY:-0}" -eq 1 ]]; then
    run_args+=(--telemetry)
    if [[ -n "${TELEMETRY_NAME:-}" ]]; then
      run_args+=(--telemetry-name "${TELEMETRY_NAME}")
    fi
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
