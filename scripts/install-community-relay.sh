#!/usr/bin/env bash
# Challenger Mesh — One-Click Persistent Community Relay (macOS / Linux / Raspberry Pi)
# Works With or Without Docker · Zero Open Ports · Zero Home IP Exposure · Self-Healing
#
# Quick start (24/7 persistent background service — survives closing terminal & reboots):
#   curl -fsSL https://challenger.lukejudges.com/install-relay.sh | bash
#
# Optional custom label / region (note: env vars go on `bash`, not `curl`):
#   curl -fsSL https://challenger.lukejudges.com/install-relay.sh | CHALLENGER_LABEL="My Mac Mini" CHALLENGER_REGION=us-east bash
#
# Force native (non-Docker) mode (also selected automatically if Docker is unavailable):
#   curl -fsSL https://challenger.lukejudges.com/install-relay.sh | bash -s -- --native
#
# Check live status & tunnel URL:
#   curl -fsSL https://challenger.lukejudges.com/install-relay.sh | bash -s -- --status
#
# Stop & remove:
#   curl -fsSL https://challenger.lukejudges.com/install-relay.sh | bash -s -- --stop
#
# Foreground mode (Ctrl-C stops):
#   curl -fsSL https://challenger.lukejudges.com/install-relay.sh | bash -s -- --foreground
set -euo pipefail

DAEMON=1
STOP_ONLY=0
STATUS_ONLY=0
FORCE_NATIVE="${CHALLENGER_NATIVE:-0}"
if [ "${CHALLENGER_FOREGROUND:-0}" = "1" ] || [ "${CHALLENGER_DAEMON:-1}" = "0" ]; then
  DAEMON=0
fi
for arg in "$@"; do
  case "$arg" in
    --daemon|-d) DAEMON=1 ;;
    --foreground|-f) DAEMON=0 ;;
    --native|--no-docker) FORCE_NATIVE=1 ;;
    --stop) STOP_ONLY=1 ;;
    --status) STATUS_ONLY=1 ;;
    -h|--help)
      echo "Usage: install-relay.sh [--daemon | --foreground | --native | --status | --stop]"
      exit 0
      ;;
  esac
done

sanitize_json() {
  printf '%s' "$1" | tr -d '\000-\037"'"'"'\\`$' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | cut -c1-48
}

sanitize_region() {
  printf '%s' "$1" | tr -cd 'a-zA-Z0-9._-' | cut -c1-32
}

xml_escape() {
  printf '%s' "$1" | sed 's/&/\&amp;/g; s/</\&lt;/g; s/>/\&gt;/g; s/"/\&quot;/g; s/'"'"'/\&apos;/g'
}

reject_control_chars() {
  local val="$1" name="$2"
  case "$val" in
    *$'\n'*|*$'\r'*|*$'\t'*)
      echo "Error: Invalid ${name}: control characters/newlines are not allowed." >&2
      exit 1
      ;;
  esac
}

validate_https_url() {
  local val="$1" name="$2"
  reject_control_chars "$val" "$name"
  if [ -z "$val" ] || [ "${#val}" -gt 256 ] || [[ "$val" == *".."* ]] \
     || ! [[ "$val" =~ ^https://[A-Za-z0-9][A-Za-z0-9.-]*(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$ ]]; then
    echo "Error: Invalid ${name}: must be a clean https:// URL without metacharacters." >&2
    exit 1
  fi
  if [[ "$val" =~ ^https://[^/:]+:([0-9]{1,5})(/|$) ]]; then
    local url_port="${BASH_REMATCH[1]}"
    if [ "$((10#$url_port))" -lt 1 ] || [ "$((10#$url_port))" -gt 65535 ]; then
      echo "Error: Invalid ${name}: port must be between 1 and 65535." >&2
      exit 1
    fi
  fi
}

validate_bandwidth_mbps() {
  local val="$1" name="$2"
  reject_control_chars "$val" "$name"
  if [ -z "$val" ] || ! [[ "$val" =~ ^[0-9]+(\.[0-9]+)?$ ]]; then
    echo "Error: Invalid ${name}: must be a non-negative number between 0 and 100000." >&2
    exit 1
  fi
  if ! awk -v v="$val" 'BEGIN { exit !(v + 0 >= 0 && v + 0 <= 100000) }'; then
    echo "Error: Invalid ${name}: must be between 0 and 100000 Mbps." >&2
    exit 1
  fi
}

validate_port() {
  local val="$1" name="$2"
  reject_control_chars "$val" "$name"
  if [ -z "$val" ] || ! [[ "$val" =~ ^[1-9][0-9]{0,4}$ ]] || [ "$val" -lt 1 ] || [ "$val" -gt 65535 ]; then
    echo "Error: Invalid ${name}: must be a TCP port between 1 and 65535." >&2
    exit 1
  fi
}

validate_release_tag() {
  local val="$1" name="$2"
  reject_control_chars "$val" "$name"
  if [ -z "$val" ] || [ "${#val}" -gt 122 ] || [[ "$val" == *".."* ]] \
     || ! [[ "$val" =~ ^light-v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$ ]]; then
    echo "Error: Invalid ${name}: must match release tag format light-vX.Y.Z." >&2
    exit 1
  fi
}

validate_region() {
  local val="$1" name="$2"
  reject_control_chars "$val" "$name"
  if [ -z "$val" ] || ! [[ "$val" =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,31}$ ]]; then
    echo "Error: Invalid ${name}: must be 1-32 alphanumeric/._- characters." >&2
    exit 1
  fi
}

validate_image_ref() {
  local val="$1" name="$2"
  reject_control_chars "$val" "$name"
  if [ -z "$val" ] || [ "${#val}" -gt 256 ] || [[ "$val" == *".."* ]] \
     || ! [[ "$val" =~ ^[A-Za-z0-9][A-Za-z0-9._/:@-]*$ ]]; then
    echo "Error: Invalid ${name}: must be a clean container image reference." >&2
    exit 1
  fi
}

sha256_file() {
  local file="$1"
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$file" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$file" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$file" | awk '{print tolower($NF)}'
  else
    return 1
  fi
}

REGION="${CHALLENGER_REGION:-community}"
validate_region "$REGION" "REGION"
RAW_LABEL="${CHALLENGER_LABEL:-}"
LABEL=$(sanitize_json "${RAW_LABEL:-Community Relay}")
[ -z "$LABEL" ] && LABEL="Community Relay"

REGISTER_URL="${CHALLENGER_REGISTER_URL:-https://challenger.lukejudges.com/api/mesh/register}"
validate_https_url "$REGISTER_URL" "CHALLENGER_REGISTER_URL"
LAKEHOUSE_URL="${LAKEHOUSE_PUBLIC_URL:-https://archive.lukejudges.com}"
validate_https_url "$LAKEHOUSE_URL" "LAKEHOUSE_PUBLIC_URL"
MAX_BANDWIDTH_MBPS="${CHALLENGER_MAX_BANDWIDTH_MBPS:-10}"
validate_bandwidth_mbps "$MAX_BANDWIDTH_MBPS" "CHALLENGER_MAX_BANDWIDTH_MBPS"
if [ -n "${CHALLENGER_PORT:-}" ]; then
  validate_port "$CHALLENGER_PORT" "CHALLENGER_PORT"
fi
NET="challenger-mesh-net"
RELAY_CTR="challenger-community-relay"
TUNNEL_CTR="challenger-community-tunnel"
HB_CTR="challenger-community-heartbeat"
IMAGE="${CHALLENGER_RELAY_IMAGE:-ghcr.io/lj-xrpl/challenger-light:latest}"
CLOUDFLARED_IMAGE="${CHALLENGER_CLOUDFLARED_IMAGE:-cloudflare/cloudflared:2026.12.2@sha256:1984c699f48667554b8249e4f4953bf3d217ec20a9f6974a3770fb79712087e4}"
CURL_IMAGE="${CHALLENGER_CURL_IMAGE:-curlimages/curl:8.11.1@sha256:c1fe1679c34d9784c1b0d1e5f62ac0a79fca01fb6377cdd33e90473c6f9f9a69}"
validate_image_ref "$IMAGE" "CHALLENGER_RELAY_IMAGE"
validate_image_ref "$CLOUDFLARED_IMAGE" "CHALLENGER_CLOUDFLARED_IMAGE"
validate_image_ref "$CURL_IMAGE" "CHALLENGER_CURL_IMAGE"

NATIVE_DIR="${HOME}/.challenger-relay"
NATIVE_BIN_DIR="${HOME}/.local/bin"
NATIVE_PID_FILE="${NATIVE_DIR}/relay.pid"
NATIVE_LOG_FILE="${NATIVE_DIR}/relay.log"
NATIVE_PORT_FILE="${NATIVE_DIR}/relay.port"
IDENTITY_KEY_FILE="${NATIVE_DIR}/node_identity.pem"
DOCKER_HB_SCRIPT="${NATIVE_DIR}/docker-heartbeat.sh"
DOCKER_HB_PID_FILE="${NATIVE_DIR}/docker-heartbeat.pid"
DOCKER_HB_LOG_FILE="${NATIVE_DIR}/docker-heartbeat.log"
DOCKER_HB_PLIST="${HOME}/Library/LaunchAgents/com.challenger.relay.heartbeat.plist"
DOCKER_HB_USER_UNIT="${HOME}/.config/systemd/user/challenger-relay-heartbeat.service"
DOCKER_HB_SYS_UNIT="/etc/systemd/system/challenger-relay-heartbeat.service"
DOCKER_HB_SYS_DIR="/opt/challenger-relay"
DOCKER_HB_SYS_LOG_DIR="/var/log/challenger-relay"
NATIVE_PLIST="${HOME}/Library/LaunchAgents/com.challenger.relay.plist"
NATIVE_USER_UNIT="${HOME}/.config/systemd/user/challenger-relay.service"
NATIVE_SYS_UNIT="/etc/systemd/system/challenger-relay.service"
NATIVE_RELEASE_TAG="${CHALLENGER_LIGHT_VERSION:-light-v0.4.0}"
validate_release_tag "$NATIVE_RELEASE_TAG" "CHALLENGER_LIGHT_VERSION"

# Ensure Homebrew, Cargo, and ~/.local/bin are on PATH even in non-login SSH shells.
if [ "$(uname -s)" = "Darwin" ]; then
  export PATH="${NATIVE_BIN_DIR}:${HOME}/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:${PATH}"
else
  export PATH="${NATIVE_BIN_DIR}:${HOME}/.cargo/bin:${PATH}"
fi

ensure_systemd_user_env() {
  local uid
  uid=$(id -u)
  if [ -z "${XDG_RUNTIME_DIR:-}" ] && [ -d "/run/user/${uid}" ]; then
    export XDG_RUNTIME_DIR="/run/user/${uid}"
  fi
  if [ -z "${DBUS_SESSION_BUS_ADDRESS:-}" ] && [ -n "${XDG_RUNTIME_DIR:-}" ] && [ -S "${XDG_RUNTIME_DIR}/bus" ]; then
    export DBUS_SESSION_BUS_ADDRESS="unix:path=${XDG_RUNTIME_DIR}/bus"
  fi
}

systemd_user_ready() {
  command -v systemctl >/dev/null 2>&1 || return 1
  ensure_systemd_user_env
  systemctl --user show-environment >/dev/null 2>&1
}

systemd_system_ready() {
  [ "$(id -u)" = "0" ] || return 1
  command -v systemctl >/dev/null 2>&1 || return 1
  [ -d /run/systemd/system ] || return 1
  return 0
}

port_is_in_use() {
  local p="$1"
  if command -v lsof >/dev/null 2>&1; then
    lsof -nP -iTCP:"$p" -sTCP:LISTEN >/dev/null 2>&1 && return 0
  fi
  if command -v ss >/dev/null 2>&1; then
    if ss -tln 2>/dev/null | grep -E "[:.]${p}[[:space:]]" >/dev/null 2>&1; then
      return 0
    fi
  fi
  if command -v nc >/dev/null 2>&1; then
    nc -z 127.0.0.1 "$p" >/dev/null 2>&1 && return 0
  fi
  # Pure-bash TCP probe fallback (zero external deps)
  if (exec 3<>"/dev/tcp/127.0.0.1/${p}") >/dev/null 2>&1; then
    return 0
  fi
  return 1
}

pick_free_port() {
  if [ -n "${CHALLENGER_PORT:-}" ]; then
    echo "$CHALLENGER_PORT"
    return 0
  fi
  local p
  for p in $(seq 18080 18099); do
    if ! port_is_in_use "$p"; then
      echo "$p"
      return 0
    fi
  done
  echo "18080"
}

prepare_native_bin() {
  local bin="$1"
  chmod +x "$bin" 2>/dev/null || true
  if [ "$(uname -s)" = "Darwin" ]; then
    xattr -d com.apple.quarantine "$bin" >/dev/null 2>&1 || true
    if command -v codesign >/dev/null 2>&1; then
      if ! codesign -v "$bin" >/dev/null 2>&1; then
        codesign --force --sign - "$bin" >/dev/null 2>&1 || true
      fi
    fi
  fi
}

detect_effective_arch() {
  local arch
  arch=$(uname -m)
  # Handle 64-bit kernel + 32-bit userspace on Raspberry Pi OS 32-bit.
  if [ "$arch" = "aarch64" ] || [ "$arch" = "arm64" ]; then
    if [ "$(uname -s)" = "Linux" ] && [ "$(getconf LONG_BIT 2>/dev/null || echo 64)" = "32" ]; then
      echo "armv7l"
      return 0
    fi
  fi
  echo "$arch"
}

DOCKER_PERM_DENIED=0
HAS_DOCKER=0
if [ "$FORCE_NATIVE" != "1" ] && command -v docker >/dev/null 2>&1; then
  DOCKER_ERR=$(docker info 2>&1 >/dev/null || true)
  if docker info >/dev/null 2>&1; then
    HAS_DOCKER=1
  elif printf '%s' "$DOCKER_ERR" | grep -i "permission denied" >/dev/null 2>&1; then
    DOCKER_PERM_DENIED=1
  fi
fi

stop_native() {
  local old_port=""
  [ -f "$NATIVE_PORT_FILE" ] && old_port=$(cat "$NATIVE_PORT_FILE" 2>/dev/null || true)

  if [ "$(uname -s)" = "Darwin" ] && [ -f "$NATIVE_PLIST" ]; then
    local uid
    uid=$(id -u)
    launchctl bootout "gui/${uid}/com.challenger.relay" >/dev/null 2>&1 || launchctl unload "$NATIVE_PLIST" >/dev/null 2>&1 || true
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      launchctl print "gui/${uid}/com.challenger.relay" >/dev/null 2>&1 || break
      sleep 0.3
    done
    rm -f "$NATIVE_PLIST"
  fi
  if systemd_system_ready && [ -f "$NATIVE_SYS_UNIT" ]; then
    systemctl disable --now challenger-relay.service >/dev/null 2>&1 || true
    rm -f "$NATIVE_SYS_UNIT"
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  if systemd_user_ready && [ -f "$NATIVE_USER_UNIT" ]; then
    systemctl --user disable --now challenger-relay.service >/dev/null 2>&1 || true
    rm -f "$NATIVE_USER_UNIT"
    systemctl --user daemon-reload >/dev/null 2>&1 || true
  fi
  if [ -f "$NATIVE_PID_FILE" ]; then
    local old_pid
    old_pid=$(cat "$NATIVE_PID_FILE" 2>/dev/null || true)
    if [ -n "$old_pid" ] && kill -0 "$old_pid" >/dev/null 2>&1; then
      kill "$old_pid" >/dev/null 2>&1 || true
    fi
    rm -f "$NATIVE_PID_FILE"
  fi
  if command -v pkill >/dev/null 2>&1; then
    pkill -f "[c]hallenger-light .*--join-mesh" >/dev/null 2>&1 || true
    if [ -n "$old_port" ]; then
      pkill -f "[c]loudflared .*127\.0\.0\.1:${old_port}" >/dev/null 2>&1 || true
    fi
  fi
  # Wait briefly for old relay process to release its port cleanly.
  if command -v pgrep >/dev/null 2>&1; then
    for _ in 1 2 3 4 5 6; do
      pgrep -f "[c]hallenger-light .*--join-mesh" >/dev/null 2>&1 || break
      sleep 0.3
    done
  fi
}

stop_docker_heartbeat() {
  if [ "$(uname -s)" = "Darwin" ] && [ -f "$DOCKER_HB_PLIST" ]; then
    local uid
    uid=$(id -u)
    launchctl bootout "gui/${uid}/com.challenger.relay.heartbeat" >/dev/null 2>&1 || launchctl unload "$DOCKER_HB_PLIST" >/dev/null 2>&1 || true
    rm -f "$DOCKER_HB_PLIST"
  fi
  if systemd_system_ready && [ -f "$DOCKER_HB_SYS_UNIT" ]; then
    systemctl disable --now challenger-relay-heartbeat.service >/dev/null 2>&1 || true
    rm -f "$DOCKER_HB_SYS_UNIT"
    rm -f "${DOCKER_HB_SYS_DIR}/docker-heartbeat.sh"
    systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  if systemd_user_ready && [ -f "$DOCKER_HB_USER_UNIT" ]; then
    systemctl --user disable --now challenger-relay-heartbeat.service >/dev/null 2>&1 || true
    rm -f "$DOCKER_HB_USER_UNIT"
    systemctl --user daemon-reload >/dev/null 2>&1 || true
  fi
  if [ -f "$DOCKER_HB_PID_FILE" ]; then
    local hb_pid
    hb_pid=$(cat "$DOCKER_HB_PID_FILE" 2>/dev/null || true)
    if [ -n "$hb_pid" ] && kill -0 "$hb_pid" >/dev/null 2>&1; then
      kill "$hb_pid" >/dev/null 2>&1 || true
    fi
    rm -f "$DOCKER_HB_PID_FILE"
  fi
  if command -v pkill >/dev/null 2>&1; then
    pkill -f "[d]ocker-heartbeat\.sh" >/dev/null 2>&1 || true
  fi
  rm -f "$DOCKER_HB_SCRIPT"
}

stop_docker() {
  stop_docker_heartbeat
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    docker rm -f "$HB_CTR" "$TUNNEL_CTR" "$RELAY_CTR" >/dev/null 2>&1 || true
    docker network rm "$NET" >/dev/null 2>&1 || true
  fi
}

stop_all() {
  stop_docker
  stop_native
}

if [ "$STOP_ONLY" = "1" ]; then
  echo "Stopping Challenger Mesh community relay..."
  stop_all
  if [ "$DOCKER_PERM_DENIED" = "1" ]; then
    echo "Note: Docker requires elevated permissions; if you started via sudo, also run with sudo."
  fi
  echo "Stopped. Your node will automatically drop from network.json within 2 minutes."
  exit 0
fi

if [ "$STATUS_ONLY" = "1" ]; then
  echo "=== Challenger Mesh · Community Relay Status ==="
  FOUND=0
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    DOCKER_NAMES=$(docker ps --filter "name=challenger-community" --format "{{.Names}}" 2>/dev/null || true)
    if printf '%s' "$DOCKER_NAMES" | grep "challenger-community" >/dev/null 2>&1; then
      FOUND=1
      echo "[Docker mode]"
      docker ps --filter "name=challenger-community" --format "table {{.Names}}\t{{.Status}}\t{{.Image}}"
      echo ""
      LIVE_HOST=$(docker run --rm --network "$NET" --read-only --cap-drop ALL --security-opt no-new-privileges:true --user 65532:65532 --memory 128m --pids-limit 64 "$CURL_IMAGE" -fsS --max-time 4 "http://${TUNNEL_CTR}:2000/quicktunnel" 2>/dev/null | sed -n 's/.*"hostname":"\([^"]*\)".*/\1/p' || true)
      if [ -n "$LIVE_HOST" ]; then
        echo "Live tunnel: https://${LIVE_HOST}"
        curl -fsS --max-time 4 "https://${LIVE_HOST}/health" 2>/dev/null || echo "Health check pending..."
        echo ""
      fi
    fi
  elif [ "$DOCKER_PERM_DENIED" = "1" ]; then
    echo "Note: Docker daemon returned permission denied (re-run with sudo if started via Docker)."
  fi

  NATIVE_RUNNING=0
  if command -v pgrep >/dev/null 2>&1 && pgrep -f "[c]hallenger-light .*--join-mesh" >/dev/null 2>&1; then
    NATIVE_RUNNING=1
  elif [ -f "$NATIVE_PID_FILE" ] && kill -0 "$(cat "$NATIVE_PID_FILE" 2>/dev/null || echo 0)" >/dev/null 2>&1; then
    NATIVE_RUNNING=1
  elif systemd_user_ready && systemctl --user is-active --quiet challenger-relay.service 2>/dev/null; then
    NATIVE_RUNNING=1
  elif systemd_system_ready && systemctl is-active --quiet challenger-relay.service 2>/dev/null; then
    NATIVE_RUNNING=1
  fi

  if [ "$NATIVE_RUNNING" = "1" ]; then
    FOUND=1
    echo "[Native mode (non-Docker)]"
    if command -v pgrep >/dev/null 2>&1; then
      pgrep -lf "[c]hallenger-light .*--join-mesh" 2>/dev/null || true
    fi
    STATUS_LOG="$NATIVE_LOG_FILE"
    if systemd_system_ready && systemctl is-active --quiet challenger-relay.service 2>/dev/null && [ -f "/var/lib/challenger-relay/relay.log" ]; then
      STATUS_LOG="/var/lib/challenger-relay/relay.log"
    elif [ ! -s "$STATUS_LOG" ] && [ -f "/var/lib/challenger-relay/relay.log" ]; then
      STATUS_LOG="/var/lib/challenger-relay/relay.log"
    fi
    if [ -f "$STATUS_LOG" ]; then
      NATIVE_URL=$(grep -Eo 'https://[a-z0-9-]+\.trycloudflare\.com' "$STATUS_LOG" 2>/dev/null | tail -n 1 || true)
      if [ -n "$NATIVE_URL" ]; then
        echo "Live tunnel: ${NATIVE_URL}"
        curl -fsS --max-time 4 "${NATIVE_URL}/health" 2>/dev/null || echo "Health check pending..."
        echo ""
      fi
    fi
    NATIVE_PORT=$(cat "$NATIVE_PORT_FILE" 2>/dev/null || echo "18080")
    curl -fsS --max-time 3 "http://127.0.0.1:${NATIVE_PORT}/health" 2>/dev/null && echo "" || true
  fi
  if [ "$FOUND" = "0" ]; then
    echo "No Challenger Mesh community relay is currently running."
  fi
  exit 0
fi

install_native_cloudflared() {
  if command -v cloudflared >/dev/null 2>&1; then
    return 0
  fi
  mkdir -p "$NATIVE_BIN_DIR"
  local os_name arch_name cf_version cf_asset cf_expected_sha cf_actual_sha tmp_cf
  os_name=$(uname -s)
  arch_name=$(detect_effective_arch)
  cf_version="2025.4.0"
  cf_asset=""
  cf_expected_sha=""
  echo "  Installing cloudflared ${cf_version} (zero-port outbound tunnel)..."
  if [ "$os_name" = "Darwin" ]; then
    case "$arch_name" in
      arm64)
        cf_asset="cloudflared-darwin-arm64.tgz"
        cf_expected_sha="7326d8684d759ff93d728ad35f136f987dd275712ae65b68589f5d544e6e6622"
        ;;
      x86_64|amd64)
        cf_asset="cloudflared-darwin-amd64.tgz"
        cf_expected_sha="e401a9731a5975d441023c0c0e13184032fcedfda030d7397242025a98efe45d"
        ;;
    esac
  elif [ "$os_name" = "Linux" ]; then
    case "$arch_name" in
      x86_64|amd64)
        cf_asset="cloudflared-linux-amd64"
        cf_expected_sha="df13e7e0a027f648c410b5cc701fbcff028724d0e93209796cdbb79ec38695d4"
        ;;
      aarch64|arm64)
        cf_asset="cloudflared-linux-arm64"
        cf_expected_sha="2561391ee9abdc828afcc52f5ac314b6551a9a6a31ff59cbc64efc63aec04615"
        ;;
      armv7*|armhf)
        cf_asset="cloudflared-linux-armhf"
        cf_expected_sha="1b0890e10c5e8d1c3f683d989261e81174b80f86ab5d98a79dd1e079cc9d207b"
        ;;
      armv6*)
        cf_asset="cloudflared-linux-arm"
        cf_expected_sha="3269dbcc9302f1732aa490fd0b0b5d2a51b31f687595504ad356e9526049abab"
        ;;
    esac
  fi

  if [ -n "$cf_asset" ] && [ -n "$cf_expected_sha" ]; then
    tmp_cf=$(mktemp -d)
    if curl -fsSL "https://github.com/cloudflare/cloudflared/releases/download/${cf_version}/${cf_asset}" -o "${tmp_cf}/${cf_asset}" 2>/dev/null; then
      if ! cf_actual_sha=$(sha256_file "${tmp_cf}/${cf_asset}") || [ -z "$cf_actual_sha" ]; then
        echo "Error: No SHA-256 tool (sha256sum/shasum/openssl) available to verify ${cf_asset}; refusing to install cloudflared." >&2
        rm -rf "$tmp_cf"
        exit 1
      fi
      if [ "$cf_actual_sha" != "$cf_expected_sha" ]; then
        echo "Error: SHA-256 checksum mismatch for ${cf_asset} (expected ${cf_expected_sha}, got ${cf_actual_sha}); refusing to install cloudflared." >&2
        rm -rf "$tmp_cf"
        exit 1
      fi
      echo "  Verified SHA-256 checksum for ${cf_asset}."
      if [ "$os_name" = "Darwin" ]; then
        if tar -xzf "${tmp_cf}/${cf_asset}" -C "$tmp_cf" 2>/dev/null && [ -f "${tmp_cf}/cloudflared" ]; then
          mv "${tmp_cf}/cloudflared" "${NATIVE_BIN_DIR}/cloudflared"
          prepare_native_bin "${NATIVE_BIN_DIR}/cloudflared"
          rm -rf "$tmp_cf"
          return 0
        fi
      else
        mv "${tmp_cf}/${cf_asset}" "${NATIVE_BIN_DIR}/cloudflared"
        prepare_native_bin "${NATIVE_BIN_DIR}/cloudflared"
        rm -rf "$tmp_cf"
        if "${NATIVE_BIN_DIR}/cloudflared" --version >/dev/null 2>&1; then
          return 0
        fi
        rm -f "${NATIVE_BIN_DIR}/cloudflared"
        echo "Warning: Verified cloudflared binary failed smoke test on ${os_name}/${arch_name}." >&2
        return 1
      fi
    fi
    rm -rf "$tmp_cf"
  fi
  if [ "$os_name" = "Darwin" ] && command -v brew >/dev/null 2>&1; then
    HOMEBREW_NO_AUTO_UPDATE=1 HOMEBREW_NO_INSTALL_CLEANUP=1 brew install cloudflared </dev/null >/dev/null 2>&1 && return 0 || true
  fi
  echo "Warning: Could not auto-install verified cloudflared for ${os_name}/${arch_name}." >&2
  return 1
}

install_native_challenger_light() {
  if command -v challenger-light >/dev/null 2>&1; then
    if challenger-light --help 2>&1 | grep -- '--join-mesh' >/dev/null 2>&1; then
      return 0
    fi
    echo "  Existing challenger-light is older than light-v0.4.0 (missing --join-mesh); upgrading..."
  fi
  mkdir -p "$NATIVE_BIN_DIR"
  local os_name arch_name asset tmp_dl bin_path
  os_name=$(uname -s)
  arch_name=$(detect_effective_arch)
  asset=""
  case "${os_name}:${arch_name}" in
    Linux:x86_64|Linux:amd64) asset="challenger-light-linux-x86_64.tar.gz" ;;
    Darwin:arm64) asset="challenger-light-macos-arm64.tar.gz" ;;
    Darwin:x86_64) asset="challenger-light-macos-x86_64.tar.gz" ;;
  esac
  if [ -n "$asset" ]; then
    echo "  Downloading prebuilt ${asset} (${NATIVE_RELEASE_TAG})..."
    tmp_dl=$(mktemp -d)
    local release_base="https://github.com/LJ-XRPL/challenger/releases/download/${NATIVE_RELEASE_TAG}"
    if curl -fsSL "${release_base}/${asset}" -o "${tmp_dl}/${asset}" 2>/dev/null; then
      local sums_http_code
      sums_http_code=$(curl -sSL -w '%{http_code}' "${release_base}/SHA256SUMS.txt" -o "${tmp_dl}/SHA256SUMS.txt" 2>/dev/null || echo "000")
      if [ "$sums_http_code" = "200" ]; then
        local expected_sha actual_sha
        expected_sha=$(awk -v target="$asset" '{
          gsub(/\r$/, "", $0);
          fname = $2;
          sub(/^\*/, "", fname);
          sub(/^\.\//, "", fname);
          if (fname == target && $1 ~ /^[0-9a-fA-F]{64}$/) {
            print tolower($1);
            exit;
          }
        }' "${tmp_dl}/SHA256SUMS.txt")
        if [ -z "$expected_sha" ]; then
          echo "Error: SHA256SUMS.txt for ${NATIVE_RELEASE_TAG} does not contain an entry for ${asset}; refusing to extract." >&2
          rm -rf "$tmp_dl"
          exit 1
        fi
        if ! actual_sha=$(sha256_file "${tmp_dl}/${asset}") || [ -z "$actual_sha" ]; then
          echo "Error: No SHA-256 tool (sha256sum/shasum/openssl) available to verify ${asset}; refusing to extract." >&2
          rm -rf "$tmp_dl"
          exit 1
        fi
        if [ "$actual_sha" != "$expected_sha" ]; then
          echo "Error: SHA-256 checksum mismatch for ${asset} (expected ${expected_sha}, got ${actual_sha}); refusing to extract." >&2
          rm -rf "$tmp_dl"
          exit 1
        fi
        echo "  Verified SHA-256 checksum for ${asset}."
      else
        echo "Error: Failed to fetch SHA256SUMS.txt for ${NATIVE_RELEASE_TAG} (HTTP ${sums_http_code}); refusing to extract unverified binary." >&2
        rm -rf "$tmp_dl"
        exit 1
      fi
      if command -v tar >/dev/null 2>&1 && tar -xzf "${tmp_dl}/${asset}" -C "$tmp_dl" 2>/dev/null; then
        bin_path=$(find "$tmp_dl" -type f -name "challenger-light" | head -n 1 || true)
        if [ -n "$bin_path" ]; then
          mv "$bin_path" "${NATIVE_BIN_DIR}/challenger-light"
          prepare_native_bin "${NATIVE_BIN_DIR}/challenger-light"
          rm -rf "$tmp_dl"
          if "${NATIVE_BIN_DIR}/challenger-light" --help 2>&1 | grep -- '--join-mesh' >/dev/null 2>&1; then
            return 0
          fi
          echo "  Prebuilt binary failed smoke test on this host; falling back to source build..."
          rm -f "${NATIVE_BIN_DIR}/challenger-light"
        fi
      fi
    fi
    rm -rf "$tmp_dl"
  fi
  echo "  Prebuilt binary unavailable for ${os_name}/${arch_name}; checking source build requirements..."
  if ! command -v cargo >/dev/null 2>&1; then
    echo "Error: No prebuilt native binary for ${os_name}/${arch_name} and neither Docker nor Rust/cargo was found." >&2
    if [ "$os_name" = "Linux" ]; then
      echo "  Fastest option on ${arch_name} (Docker): curl -fsSL https://get.docker.com | sh && sudo usermod -aG docker \$(id -un)" >&2
    fi
    echo "  Or install Rust: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh" >&2
    exit 1
  fi
  # Guard against OOM on low-RAM SBCs (e.g. 512MB–1GB Raspberry Pi) when compiling vendored OpenSSL.
  if [ -r /proc/meminfo ]; then
    local mem_kb swap_kb total_mb
    mem_kb=$(awk '/^MemTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)
    swap_kb=$(awk '/^SwapTotal:/ {print $2}' /proc/meminfo 2>/dev/null || echo 0)
    total_mb=$(( (mem_kb + swap_kb) / 1024 ))
    if [ "$total_mb" -gt 0 ] && [ "$total_mb" -lt 1800 ]; then
      echo "Error: Only ${total_mb} MB RAM+swap detected — building from source needs >= 2 GB RAM." >&2
      echo "  On Raspberry Pi / low-RAM boards, install Docker instead: curl -fsSL https://get.docker.com | sh" >&2
      exit 1
    fi
  fi
  for tool in cc perl make; do
    if ! command -v "$tool" >/dev/null 2>&1; then
      echo "Error: Source build requires '${tool}' (install build-essential + perl, or install Docker)." >&2
      exit 1
    fi
  done
  local cargo_tag_args=()
  if [ -n "${NATIVE_RELEASE_TAG:-}" ]; then
    cargo_tag_args=(--tag "${NATIVE_RELEASE_TAG}")
  fi
  cargo install --locked --git https://github.com/LJ-XRPL/challenger ${cargo_tag_args[@]+"${cargo_tag_args[@]}"} xrpl-light-client --force </dev/null
}

run_native_relay() {
  echo "=== Challenger Mesh · Persistent Community Relay (Native / Non-Docker Mode) ==="
  echo "  - Label: ${LABEL} · Region: ${REGION}"
  echo "  - Zero Docker · Zero open router ports · home IP hidden via Cloudflare Quick Tunnel"
  echo "  - Mode: $([ "$DAEMON" = "1" ] && echo "24/7 Persistent Background Service" || echo "Foreground (Ctrl-C to stop)")"
  echo ""

  mkdir -p "$NATIVE_DIR" "$NATIVE_BIN_DIR"
  stop_native

  echo "[1/3] Ensuring challenger-light binary is installed..."
  install_native_challenger_light
  LIGHT_BIN=$(command -v challenger-light)
  echo "  Using: ${LIGHT_BIN}"

  echo "[2/3] Ensuring cloudflared is installed..."
  CF_OK=1
  install_native_cloudflared || CF_OK=0

  echo "[3/3] Starting challenger-light --join-mesh (auto-spawns Cloudflare Quick Tunnel)..."
  NATIVE_PORT=$(pick_free_port)
  echo "$NATIVE_PORT" > "$NATIVE_PORT_FILE"
  echo "  Local bind: 127.0.0.1:${NATIVE_PORT} (RPC ephemeral 127.0.0.1:0)"
  : > "$NATIVE_LOG_FILE"

  EXTRA_ARGS=()
  if [ -n "$RAW_LABEL" ]; then
    EXTRA_ARGS=(--callsign "$LABEL")
  fi

  if [ "$DAEMON" != "1" ]; then
    exec env LAKEHOUSE_PUBLIC_URL="${LAKEHOUSE_URL}" CHALLENGER_MAX_BANDWIDTH_MBPS="${MAX_BANDWIDTH_MBPS}" \
      "$LIGHT_BIN" --no-tui --rpc 127.0.0.1:0 --join-mesh \
      --mesh-listen "127.0.0.1:${NATIVE_PORT}" --mesh-region "$REGION" \
      ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"}
  fi

  OS_NAME=$(uname -s)
  STARTED_PERSISTENT=0

  if [ "$OS_NAME" = "Darwin" ]; then
    mkdir -p "$(dirname "$NATIVE_PLIST")"
    local x_bin x_port x_reg x_path x_lh x_bw x_log x_cs_xml=""
    x_bin=$(xml_escape "$LIGHT_BIN")
    x_port=$(xml_escape "$NATIVE_PORT")
    x_reg=$(xml_escape "$REGION")
    x_path=$(xml_escape "${NATIVE_BIN_DIR}:${HOME}/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
    x_lh=$(xml_escape "$LAKEHOUSE_URL")
    x_bw=$(xml_escape "$MAX_BANDWIDTH_MBPS")
    x_log=$(xml_escape "$NATIVE_LOG_FILE")
    if [ -n "$RAW_LABEL" ]; then
      x_cs_xml="    <string>--callsign</string><string>$(xml_escape "$LABEL")</string>"
    fi
    cat > "$NATIVE_PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.challenger.relay</string>
  <key>ProgramArguments</key>
  <array>
    <string>${x_bin}</string>
    <string>--no-tui</string>
    <string>--rpc</string><string>127.0.0.1:0</string>
    <string>--join-mesh</string>
    <string>--mesh-listen</string><string>127.0.0.1:${x_port}</string>
    <string>--mesh-region</string><string>${x_reg}</string>
${x_cs_xml}
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key><string>${x_path}</string>
    <key>LAKEHOUSE_PUBLIC_URL</key><string>${x_lh}</string>
    <key>CHALLENGER_MAX_BANDWIDTH_MBPS</key><string>${x_bw}</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>${x_log}</string>
  <key>StandardErrorPath</key><string>${x_log}</string>
</dict>
</plist>
EOF
    local uid
    uid=$(id -u)
    if launchctl bootstrap "gui/${uid}" "$NATIVE_PLIST" >/dev/null 2>&1 || launchctl load -w "$NATIVE_PLIST" >/dev/null 2>&1; then
      STARTED_PERSISTENT=1
      echo "  Installed macOS LaunchAgent: ${NATIVE_PLIST}"
    else
      rm -f "$NATIVE_PLIST"
      echo "  No macOS GUI launchd session (e.g. headless SSH); falling back to background process..."
    fi
  elif systemd_system_ready; then
    local cs_flag="" svc_user="challenger-relay" svc_data_dir="/var/lib/challenger-relay"
    local svc_light_bin="$LIGHT_BIN" svc_cf_bin=""
    [ -n "$RAW_LABEL" ] && cs_flag=" --callsign \"${LABEL}\""

    if ! getent group "$svc_user" >/dev/null 2>&1; then
      groupadd --system "$svc_user" 2>/dev/null || addgroup -S "$svc_user" 2>/dev/null || true
    fi
    if ! id -u "$svc_user" >/dev/null 2>&1; then
      if command -v useradd >/dev/null 2>&1; then
        useradd --system --no-create-home --home-dir "$svc_data_dir" --gid "$svc_user" --shell /usr/sbin/nologin "$svc_user" 2>/dev/null \
          || useradd -r -M -d "$svc_data_dir" -g "$svc_user" -s /sbin/nologin "$svc_user" 2>/dev/null || true
      elif command -v adduser >/dev/null 2>&1; then
        adduser -S -D -H -h "$svc_data_dir" -G "$svc_user" -s /sbin/nologin "$svc_user" 2>/dev/null || true
      fi
    fi

    # Install binaries to /usr/local/bin if under /root or /home (blocked by ProtectHome=yes).
    case "$svc_light_bin" in
      /root/*|/home/*)
        install -m 0755 "$svc_light_bin" /usr/local/bin/challenger-light
        svc_light_bin="/usr/local/bin/challenger-light"
        ;;
    esac
    svc_cf_bin=$(command -v cloudflared 2>/dev/null || true)
    case "$svc_cf_bin" in
      ""|/usr/local/bin/*|/usr/bin/*|/bin/*) ;;
      *)
        install -m 0755 "$svc_cf_bin" /usr/local/bin/cloudflared
        ;;
    esac

    mkdir -p "$svc_data_dir"
    NATIVE_LOG_FILE="${svc_data_dir}/relay.log"
    : > "$NATIVE_LOG_FILE"
    chown -R "${svc_user}:${svc_user}" "$svc_data_dir"
    chmod 750 "$svc_data_dir"

    cat > "$NATIVE_SYS_UNIT" <<EOF
[Unit]
Description=Challenger Mesh Native Community Relay (Zero-Port Cloudflare Tunnel)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=${svc_user}
Group=${svc_user}
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
CapabilityBoundingSet=
AmbientCapabilities=
ReadWritePaths=${svc_data_dir}
Environment="HOME=${svc_data_dir}"
Environment="PATH=/usr/local/bin:/usr/bin:/bin"
Environment="LAKEHOUSE_PUBLIC_URL=${LAKEHOUSE_URL}"
Environment="CHALLENGER_MAX_BANDWIDTH_MBPS=${MAX_BANDWIDTH_MBPS}"
ExecStart="${svc_light_bin}" --no-tui --rpc 127.0.0.1:0 --join-mesh --mesh-listen 127.0.0.1:${NATIVE_PORT} --mesh-region "${REGION}"${cs_flag}
Restart=always
RestartSec=5
StandardOutput=append:${NATIVE_LOG_FILE}
StandardError=append:${NATIVE_LOG_FILE}

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now challenger-relay.service
    STARTED_PERSISTENT=1
    echo "  Installed hardened systemd system service: ${NATIVE_SYS_UNIT} (user: ${svc_user})"
  elif systemd_user_ready; then
    local cs_flag=""
    [ -n "$RAW_LABEL" ] && cs_flag=" --callsign \"${LABEL}\""
    mkdir -p "$(dirname "$NATIVE_USER_UNIT")"
    cat > "$NATIVE_USER_UNIT" <<EOF
[Unit]
Description=Challenger Mesh Native Community Relay (Zero-Port Cloudflare Tunnel)
After=network-online.target

[Service]
Type=simple
Environment="PATH=${NATIVE_BIN_DIR}:${HOME}/.cargo/bin:/usr/local/bin:/usr/bin:/bin"
Environment="LAKEHOUSE_PUBLIC_URL=${LAKEHOUSE_URL}"
Environment="CHALLENGER_MAX_BANDWIDTH_MBPS=${MAX_BANDWIDTH_MBPS}"
ExecStart="${LIGHT_BIN}" --no-tui --rpc 127.0.0.1:0 --join-mesh --mesh-listen 127.0.0.1:${NATIVE_PORT} --mesh-region "${REGION}"${cs_flag}
Restart=always
RestartSec=5
StandardOutput=append:${NATIVE_LOG_FILE}
StandardError=append:${NATIVE_LOG_FILE}

[Install]
WantedBy=default.target
EOF
    systemctl --user daemon-reload
    systemctl --user enable --now challenger-relay.service
    STARTED_PERSISTENT=1
    local cur_user
    cur_user=$(id -un)
    loginctl enable-linger "$cur_user" >/dev/null 2>&1 || true
    echo "  Installed systemd user service: ${NATIVE_USER_UNIT}"
    if [ "$(loginctl show-user "$cur_user" -p Linger --value 2>/dev/null || echo "")" != "yes" ]; then
      echo "  Tip: To keep running after SSH logout, run once: sudo loginctl enable-linger ${cur_user}"
    fi
  fi

  if [ "$STARTED_PERSISTENT" != "1" ]; then
    nohup env PATH="${NATIVE_BIN_DIR}:${HOME}/.cargo/bin:${PATH}" LAKEHOUSE_PUBLIC_URL="${LAKEHOUSE_URL}" CHALLENGER_MAX_BANDWIDTH_MBPS="${MAX_BANDWIDTH_MBPS}" \
      "$LIGHT_BIN" --no-tui --rpc 127.0.0.1:0 --join-mesh \
      --mesh-listen "127.0.0.1:${NATIVE_PORT}" --mesh-region "$REGION" \
      ${EXTRA_ARGS[@]+"${EXTRA_ARGS[@]}"} \
      </dev/null >> "$NATIVE_LOG_FILE" 2>&1 &
    echo $! > "$NATIVE_PID_FILE"
    disown 2>/dev/null || true
    echo "  Started background process (PID $(cat "$NATIVE_PID_FILE")) — note: nohup mode does not auto-start after reboot."
  fi

  TUNNEL_URL=""
  if [ "$CF_OK" = "1" ]; then
    for _ in $(seq 1 30); do
      TUNNEL_URL=$(grep -Eo 'https://[a-z0-9-]+\.trycloudflare\.com' "$NATIVE_LOG_FILE" 2>/dev/null | tail -n 1 || true)
      if [ -n "$TUNNEL_URL" ]; then break; fi
      sleep 1
    done
  fi

  echo ""
  if [ -n "$TUNNEL_URL" ]; then
    echo "  Public tunnel URL: ${TUNNEL_URL}"
    echo "  Live in 24/7 native mode (no Docker required)!"
  elif [ "$CF_OK" != "1" ]; then
    echo "  Relay running locally on 127.0.0.1:${NATIVE_PORT}, but cloudflared is unavailable on this arch."
    echo "  To publish publicly, expose port ${NATIVE_PORT} via HTTPS and run with --mesh-url https://your-domain."
  else
    echo "  Relay starting in background (logs: ${NATIVE_LOG_FILE})."
  fi
  echo "  Check status: curl -fsSL https://challenger.lukejudges.com/install-relay.sh | bash -s -- --status"
  echo "  Stop anytime: curl -fsSL https://challenger.lukejudges.com/install-relay.sh | bash -s -- --stop"
  exit 0
}

if [ "$HAS_DOCKER" != "1" ]; then
  if [ "$FORCE_NATIVE" != "1" ]; then
    if [ "$DOCKER_PERM_DENIED" = "1" ]; then
      echo "Docker requires elevated permissions (tip: re-run with sudo, or add user to docker group)."
      echo "Falling back to Native (Non-Docker) mode..."
    else
      echo "Docker not detected (or daemon not running) — automatically using Native (Non-Docker) mode!"
    fi
    echo ""
  fi
  run_native_relay
fi

echo "=== Challenger Mesh · Persistent Community Relay ==="
echo "  - Multi-arch image: ${IMAGE} (amd64 / arm64)"
echo "  - Label: ${LABEL} · Region: ${REGION}"
echo "  - Zero open router ports · home IP hidden via Cloudflare Tunnel"
echo "  - Self-healing heartbeat: auto-updates tunnel URL after reboots"
echo "  - Public R2 Lakehouse: ${LAKEHOUSE_URL} (zero credentials, zero disk)"
echo "  - Bandwidth Cap:       ${MAX_BANDWIDTH_MBPS} Mbps (override via CHALLENGER_MAX_BANDWIDTH_MBPS)"
echo "  - Safe home caps: 500 max clients, 60 proofs/min/IP, 1200 proofs/min total"
echo "  - Mode: $([ "$DAEMON" = "1" ] && echo "24/7 Persistent Background Daemon" || echo "Foreground (Ctrl-C to stop)")"
echo ""

cleanup() {
  echo ""
  echo "Stopping community relay & tunnel..."
  stop_all
  echo "Stopped. Your node will automatically drop from network.json within 2 minutes."
}
if [ "$DAEMON" != "1" ]; then
  trap cleanup INT TERM EXIT
fi

stop_all
docker network create "$NET" >/dev/null 2>&1 || true

if [ "${CHALLENGER_NO_PULL:-0}" != "1" ]; then
  echo "Pulling ${IMAGE}..."
  if ! docker pull "$IMAGE" >/dev/null 2>&1; then
    if docker image inspect "$IMAGE" >/dev/null 2>&1; then
      echo "Using cached local ${IMAGE}."
    elif docker image inspect challenger-light:latest >/dev/null 2>&1; then
      IMAGE="challenger-light:latest"
    else
      echo "Docker pull failed — automatically falling back to Native (Non-Docker) mode..."
      stop_docker
      run_native_relay
    fi
  fi
fi

RESTART_ARGS=()
if [ "$DAEMON" = "1" ]; then
  RESTART_ARGS=(--restart unless-stopped)
fi

echo "[1/3] Starting hardened xrpl-light-relay container..."
if ! docker run -d \
  ${RESTART_ARGS[@]+"${RESTART_ARGS[@]}"} \
  --name "$RELAY_CTR" \
  --network "$NET" \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --user 65534:65534 \
  --memory 2g \
  --pids-limit 256 \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  -e "LAKEHOUSE_PUBLIC_URL=${LAKEHOUSE_URL}" \
  -e "CHALLENGER_MAX_BANDWIDTH_MBPS=${MAX_BANDWIDTH_MBPS}" \
  "$IMAGE" \
  --listen 0.0.0.0:8080 \
  --network mainnet \
  --peer r.ripple.com:51235 \
  --peer s1.ripple.com:51235 \
  --peer s2.ripple.com:51235 \
  --max-clients 500 \
  --max-clients-per-ip 16 \
  --max-connects-per-min 60 \
  --max-peers 6 \
  --max-proofs-per-min 60 \
  --max-global-proofs-per-min 1200 \
  --max-inflight-proofs 32 \
  --allowed-origin https://light.lukejudges.com \
  --allowed-origin https://challenger.lukejudges.com \
  --trust-cf-headers >/dev/null 2>&1; then
  echo "Docker relay container failed to start — automatically falling back to Native (Non-Docker) mode..."
  stop_docker
  run_native_relay
fi

echo "[2/3] Opening outbound Cloudflare Quick Tunnel (hides your home IP)..."
if ! docker run -d \
  ${RESTART_ARGS[@]+"${RESTART_ARGS[@]}"} \
  --name "$TUNNEL_CTR" \
  --network "$NET" \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --user 65532:65532 \
  --memory 256m \
  --pids-limit 128 \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  "$CLOUDFLARED_IMAGE" \
  tunnel --no-autoupdate --metrics 0.0.0.0:2000 --url "http://${RELAY_CTR}:8080" >/dev/null 2>&1; then
  echo "Docker tunnel container failed to start — automatically falling back to Native (Non-Docker) mode..."
  stop_docker
  run_native_relay
fi

TUNNEL_URL=""
for _ in $(seq 1 30); do
  TUNNEL_URL=$(docker logs "$TUNNEL_CTR" 2>&1 | grep -Eo 'https://[a-z0-9-]+\.trycloudflare\.com' | head -n 1 || true)
  if [ -n "$TUNNEL_URL" ]; then break; fi
  sleep 1
done

if [ -z "$TUNNEL_URL" ]; then
  echo "Could not obtain Cloudflare Quick Tunnel URL in Docker — falling back to Native mode..."
  stop_docker
  run_native_relay
fi

echo "  Public tunnel URL: ${TUNNEL_URL}"
echo "[3/3] Waiting for XRPL Mainnet UNL sync & registering with Challenger Mesh..."

for _ in $(seq 1 30); do
  HEALTH_BODY=$(curl -fsS --max-time 4 "${TUNNEL_URL}/health" 2>/dev/null || true)
  if printf '%s' "$HEALTH_BODY" | grep '"latest_ledger_seq":[1-9]' >/dev/null 2>&1; then
    break
  fi
  sleep 2
done

ensure_node_identity() {
  local key_dir
  key_dir=$(dirname "$IDENTITY_KEY_FILE")
  mkdir -p "$key_dir"
  chmod 700 "$key_dir" 2>/dev/null || true
  if [ ! -f "$IDENTITY_KEY_FILE" ]; then
    if command -v openssl >/dev/null 2>&1 && openssl genpkey -algorithm ED25519 -out "$IDENTITY_KEY_FILE" >/dev/null 2>&1; then
      chmod 600 "$IDENTITY_KEY_FILE" 2>/dev/null || true
    fi
  fi
  if [ -f "$IDENTITY_KEY_FILE" ]; then
    chmod 600 "$IDENTITY_KEY_FILE" 2>/dev/null || true
  fi
}

build_register_payload() {
  local url="$1"
  local ts pk="" sig="" tmp_msg=""
  ts=$(date -u +%s)
  if [ -f "$IDENTITY_KEY_FILE" ] && command -v openssl >/dev/null 2>&1; then
    pk=$(openssl pkey -in "$IDENTITY_KEY_FILE" -pubout -outform DER 2>/dev/null | tail -c 32 | od -An -v -tx1 | tr -d ' \n' || true)
    tmp_msg=$(mktemp 2>/dev/null || echo "/tmp/challenger_hb_$$")
    printf 'challenger-mesh-v1:%s:%s' "$url" "$ts" > "$tmp_msg"
    sig=$(openssl pkeyutl -sign -inkey "$IDENTITY_KEY_FILE" -rawin -in "$tmp_msg" 2>/dev/null | od -An -v -tx1 | tr -d ' \n' || true)
    rm -f "$tmp_msg"
  fi
  if [ "${#pk}" = "64" ] && [ "${#sig}" = "128" ]; then
    printf '{"url":"%s","region":"%s","label":"%s","node_pubkey":"%s","timestamp":%s,"signature":"%s"}' \
      "$url" "$REGION" "$LABEL" "$pk" "$ts" "$sig"
  else
    printf '{"url":"%s","region":"%s","label":"%s"}' "$url" "$REGION" "$LABEL"
  fi
}

if [ "$(uname -s)" != "Darwin" ] && systemd_system_ready; then
  OLD_IDENTITY_KEY_FILE="$IDENTITY_KEY_FILE"
  IDENTITY_KEY_FILE="${DOCKER_HB_SYS_DIR}/node_identity.pem"
  mkdir -p "$DOCKER_HB_SYS_DIR"
  chown 0:0 "$DOCKER_HB_SYS_DIR" 2>/dev/null || true
  chmod 700 "$DOCKER_HB_SYS_DIR"
  if [ ! -e "$IDENTITY_KEY_FILE" ] && [ -f "$OLD_IDENTITY_KEY_FILE" ] && [ ! -L "$OLD_IDENTITY_KEY_FILE" ] && [ "$OLD_IDENTITY_KEY_FILE" != "$IDENTITY_KEY_FILE" ]; then
    install -m 600 -o 0 -g 0 "$OLD_IDENTITY_KEY_FILE" "$IDENTITY_KEY_FILE"
  fi
fi
ensure_node_identity
if [ -f "$IDENTITY_KEY_FILE" ]; then
  echo "  Persistent Ed25519 node identity: ${IDENTITY_KEY_FILE}"
fi

PAYLOAD=$(build_register_payload "$TUNNEL_URL")
FIRST_RESP=$(curl -sS --max-time 8 -X POST "$REGISTER_URL" \
  -H "Content-Type: application/json" \
  -d "$PAYLOAD" 2>&1 || true)
echo "  Initial register -> ${FIRST_RESP}"

start_host_docker_heartbeat() {
  local os_name
  os_name=$(uname -s)

  local hb_use_sys=0
  local hb_dir="$NATIVE_DIR"
  local hb_log_dir="$NATIVE_DIR"
  local hb_script="$DOCKER_HB_SCRIPT"
  local hb_log="$DOCKER_HB_LOG_FILE"
  local hb_key="$IDENTITY_KEY_FILE"

  if [ "$os_name" != "Darwin" ] && systemd_system_ready; then
    hb_use_sys=1
    hb_dir="$DOCKER_HB_SYS_DIR"
    hb_log_dir="$DOCKER_HB_SYS_LOG_DIR"
    hb_script="${hb_dir}/docker-heartbeat.sh"
    hb_log="${hb_log_dir}/docker-heartbeat.log"
    hb_key="${hb_dir}/node_identity.pem"

    mkdir -p "$hb_dir" "$hb_log_dir"
    chown 0:0 "$hb_dir" "$hb_log_dir" 2>/dev/null || true
    chmod 700 "$hb_dir" "$hb_log_dir"
    if [ "$IDENTITY_KEY_FILE" != "$hb_key" ] && [ -f "$IDENTITY_KEY_FILE" ]; then
      cp -f "$IDENTITY_KEY_FILE" "$hb_key"
      chown 0:0 "$hb_key" 2>/dev/null || true
      chmod 600 "$hb_key"
    fi
  else
    mkdir -p "$hb_dir"
    chmod 700 "$hb_dir" 2>/dev/null || true
  fi

  local q_net q_tctr q_cimg q_rurl q_reg q_lbl q_key q_turl
  q_net=$(printf '%q' "$NET")
  q_tctr=$(printf '%q' "$TUNNEL_CTR")
  q_cimg=$(printf '%q' "$CURL_IMAGE")
  q_rurl=$(printf '%q' "$REGISTER_URL")
  q_reg=$(printf '%q' "$REGION")
  q_lbl=$(printf '%q' "$LABEL")
  q_key=$(printf '%q' "$hb_key")
  q_turl=$(printf '%q' "$TUNNEL_URL")

  cat > "$hb_script" <<EOF
#!/usr/bin/env bash
set -uo pipefail
NET=${q_net}
TUNNEL_CTR=${q_tctr}
CURL_IMAGE=${q_cimg}
REGISTER_URL=${q_rurl}
REGION=${q_reg}
LABEL=${q_lbl}
IDENTITY_KEY_FILE=${q_key}
LAST_URL=${q_turl}

build_register_payload() {
  local url="\$1"
  local ts pk="" sig="" tmp_msg=""
  ts=\$(date -u +%s)
  if [ -f "\$IDENTITY_KEY_FILE" ] && command -v openssl >/dev/null 2>&1; then
    pk=\$(openssl pkey -in "\$IDENTITY_KEY_FILE" -pubout -outform DER 2>/dev/null | tail -c 32 | od -An -v -tx1 | tr -d ' \n' || true)
    tmp_msg=\$(mktemp 2>/dev/null || echo "/tmp/challenger_hb_\$\$")
    printf 'challenger-mesh-v1:%s:%s' "\$url" "\$ts" > "\$tmp_msg"
    sig=\$(openssl pkeyutl -sign -inkey "\$IDENTITY_KEY_FILE" -rawin -in "\$tmp_msg" 2>/dev/null | od -An -v -tx1 | tr -d ' \n' || true)
    rm -f "\$tmp_msg"
  fi
  if [ "\${#pk}" = "64" ] && [ "\${#sig}" = "128" ]; then
    printf '{"url":"%s","region":"%s","label":"%s","node_pubkey":"%s","timestamp":%s,"signature":"%s"}' \\
      "\$url" "\$REGION" "\$LABEL" "\$pk" "\$ts" "\$sig"
  else
    printf '{"url":"%s","region":"%s","label":"%s"}' "\$url" "\$REGION" "\$LABEL"
  fi
}

while true; do
  sleep 45
  LIVE_HOST=\$(docker run --rm --network "\$NET" --read-only --cap-drop ALL --security-opt no-new-privileges:true --user 65532:65532 --memory 128m --pids-limit 64 "\$CURL_IMAGE" -fsS --max-time 4 "http://\${TUNNEL_CTR}:2000/quicktunnel" 2>/dev/null | sed -n 's/.*"hostname":"\\([^"]*\\)".*/\\1/p' || true)
  if [ -n "\$LIVE_HOST" ] && [[ "\$LIVE_HOST" =~ ^[a-zA-Z0-9.-]+\$ ]]; then
    LAST_URL="https://\${LIVE_HOST}"
  fi
  if [ -n "\$LAST_URL" ]; then
    CUR_PAYLOAD=\$(build_register_payload "\$LAST_URL")
    curl -sS --max-time 8 -X POST "\$REGISTER_URL" \\
      -H "Content-Type: application/json" \\
      -d "\$CUR_PAYLOAD" >/dev/null 2>&1 || true
  fi
done
EOF
  chmod 700 "$hb_script"
  : > "$hb_log"
  chmod 600 "$hb_log" 2>/dev/null || true
  if [ "$hb_use_sys" = "1" ]; then
    chown 0:0 "$hb_script" "$hb_log" 2>/dev/null || true
  fi

  local hb_started=0

  if [ "$os_name" = "Darwin" ]; then
    mkdir -p "$(dirname "$DOCKER_HB_PLIST")"
    local x_scr x_path x_log
    x_scr=$(xml_escape "$hb_script")
    x_path=$(xml_escape "${NATIVE_BIN_DIR}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin")
    x_log=$(xml_escape "$hb_log")
    cat > "$DOCKER_HB_PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.challenger.relay.heartbeat</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/bin/env</string>
    <string>bash</string>
    <string>${x_scr}</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key><string>${x_path}</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>${x_log}</string>
  <key>StandardErrorPath</key><string>${x_log}</string>
</dict>
</plist>
EOF
    local uid
    uid=$(id -u)
    if launchctl bootstrap "gui/${uid}" "$DOCKER_HB_PLIST" >/dev/null 2>&1 || launchctl load -w "$DOCKER_HB_PLIST" >/dev/null 2>&1; then
      hb_started=1
      echo "  Installed signed host-side heartbeat LaunchAgent: ${DOCKER_HB_PLIST}"
    else
      rm -f "$DOCKER_HB_PLIST"
    fi
  elif [ "$hb_use_sys" = "1" ]; then
    cat > "$DOCKER_HB_SYS_UNIT" <<EOF
[Unit]
Description=Challenger Mesh Signed Host-Side Docker Relay Heartbeat
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=simple
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
ReadWritePaths=${hb_log_dir}
Environment="PATH=/usr/local/bin:/usr/bin:/bin"
ExecStart=/usr/bin/env bash "${hb_script}"
Restart=always
RestartSec=5
StandardOutput=append:${hb_log}
StandardError=append:${hb_log}

[Install]
WantedBy=multi-user.target
EOF
    systemctl daemon-reload
    systemctl enable --now challenger-relay-heartbeat.service
    hb_started=1
    echo "  Installed signed host-side heartbeat systemd service: ${DOCKER_HB_SYS_UNIT}"
  elif systemd_user_ready; then
    mkdir -p "$(dirname "$DOCKER_HB_USER_UNIT")"
    cat > "$DOCKER_HB_USER_UNIT" <<EOF
[Unit]
Description=Challenger Mesh Signed Host-Side Docker Relay Heartbeat
After=network-online.target

[Service]
Type=simple
Environment="PATH=${NATIVE_BIN_DIR}:/usr/local/bin:/usr/bin:/bin"
ExecStart=/usr/bin/env bash "${hb_script}"
Restart=always
RestartSec=5
StandardOutput=append:${hb_log}
StandardError=append:${hb_log}

[Install]
WantedBy=default.target
EOF
    systemctl --user daemon-reload
    systemctl --user enable --now challenger-relay-heartbeat.service
    hb_started=1
    local cur_user
    cur_user=$(id -un)
    loginctl enable-linger "$cur_user" >/dev/null 2>&1 || true
    echo "  Installed signed host-side heartbeat systemd user service: ${DOCKER_HB_USER_UNIT}"
  fi

  if [ "$hb_started" != "1" ]; then
    nohup /usr/bin/env bash "$hb_script" </dev/null >> "$hb_log" 2>&1 &
    echo $! > "$DOCKER_HB_PID_FILE"
    disown 2>/dev/null || true
    echo "  Started signed host-side heartbeat loop (PID $(cat "$DOCKER_HB_PID_FILE"); key stays host-only)."
  fi
}

# Static unsigned heartbeat fallback (used only when no host Ed25519 identity key is available).
HB_SCRIPT='while true; do
  HOST=$(curl -fsS --max-time 4 "http://${TUNNEL_CTR}:2000/quicktunnel" 2>/dev/null | sed -n "s/.*\"hostname\":\"\([^\"]*\)\".*/\1/p")
  if [ -n "$HOST" ]; then
    curl -sS --max-time 8 -X POST "$REGISTER_URL" \
      -H "Content-Type: application/json" \
      -d "{\"url\":\"https://${HOST}\",\"region\":\"${REGION}\",\"label\":\"${LABEL}\"}" >/dev/null 2>&1 || true
  fi
  sleep 45
done'

if [ "$DAEMON" = "1" ]; then
  if [ -f "$IDENTITY_KEY_FILE" ] && command -v openssl >/dev/null 2>&1; then
    start_host_docker_heartbeat
  else
    docker run -d \
      --restart unless-stopped \
      --name "$HB_CTR" \
      --network "$NET" \
      --read-only \
      --cap-drop ALL \
      --security-opt no-new-privileges:true \
      --user 65532:65532 \
      --memory 128m \
      --pids-limit 64 \
      --tmpfs /tmp:rw,noexec,nosuid,size=16m \
      -e "TUNNEL_CTR=${TUNNEL_CTR}" \
      -e "REGISTER_URL=${REGISTER_URL}" \
      -e "REGION=${REGION}" \
      -e "LABEL=${LABEL}" \
      --entrypoint /bin/sh \
      "$CURL_IMAGE" \
      -c "$HB_SCRIPT" >/dev/null 2>&1 || echo "  Warning: Heartbeat sidecar unavailable on this arch (initial registration succeeded)."
  fi
  echo ""
  echo "  Live in 24/7 persistent mode! Your relay now serves real XRPL Mesh traffic."
  echo "  Check status: curl -fsSL https://challenger.lukejudges.com/install-relay.sh | bash -s -- --status"
  echo "  Stop anytime: curl -fsSL https://challenger.lukejudges.com/install-relay.sh | bash -s -- --stop"
  exit 0
fi

echo "  Live! Heartbeating to ${REGISTER_URL} every 45s (Ctrl-C to stop)."
while true; do
  sleep 45
  LIVE_HOST=$(docker run --rm --network "$NET" --read-only --cap-drop ALL --security-opt no-new-privileges:true --user 65532:65532 --memory 128m --pids-limit 64 "$CURL_IMAGE" -fsS --max-time 4 "http://${TUNNEL_CTR}:2000/quicktunnel" 2>/dev/null | sed -n 's/.*"hostname":"\([^"]*\)".*/\1/p' || true)
  CUR_URL="${TUNNEL_URL}"
  [ -n "$LIVE_HOST" ] && CUR_URL="https://${LIVE_HOST}"
  CUR_PAYLOAD=$(build_register_payload "$CUR_URL")
  RESP=$(curl -sS --max-time 8 -X POST "$REGISTER_URL" \
    -H "Content-Type: application/json" \
    -d "$CUR_PAYLOAD" 2>&1 || true)
  echo "  [$(date -u +%H:%M:%S)] register (${CUR_URL}) -> ${RESP}"
done
