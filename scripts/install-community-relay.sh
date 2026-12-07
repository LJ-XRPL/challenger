#!/usr/bin/env bash
# Challenger Mesh — One-Click Persistent Community Relay
# Zero Open Ports · Zero Home IP Exposure · Zero Disk · Self-Healing Across Reboots
#
# Quick start (24/7 persistent background daemon — survives closing terminal & reboots):
#   curl -fsSL https://challenger.lukejudges.com/install-relay.sh | bash
#
# Check live status & tunnel URL:
#   curl -fsSL https://challenger.lukejudges.com/install-relay.sh | bash -s -- --status
#
# Stop & remove:
#   curl -fsSL https://challenger.lukejudges.com/install-relay.sh | bash -s -- --stop
#
# Foreground mode (Ctrl-C stops):
#   curl -fsSL https://challenger.lukejudges.com/install-relay.sh | bash -s -- --foreground
#
# Force native (non-Docker) mode (also selected automatically if Docker is unavailable):
#   curl -fsSL https://challenger.lukejudges.com/install-relay.sh | bash -s -- --native
#
# Optional env vars:
#   CHALLENGER_LABEL="My Mac Mini"   CHALLENGER_REGION=us-east
#   CHALLENGER_NATIVE=1              LAKEHOUSE_PUBLIC_URL=https://archive.lukejudges.com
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
  printf '%s' "$1" | tr -d '\r\n"\\`' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' | cut -c1-48
}

REGION=$(sanitize_json "${CHALLENGER_REGION:-community}")
[ -z "$REGION" ] && REGION="community"
LABEL=$(sanitize_json "${CHALLENGER_LABEL:-Community Relay}")
[ -z "$LABEL" ] && LABEL="Community Relay"

REGISTER_URL="${CHALLENGER_REGISTER_URL:-https://challenger.lukejudges.com/api/mesh/register}"
LAKEHOUSE_URL="${LAKEHOUSE_PUBLIC_URL:-https://archive.lukejudges.com}"
NET="challenger-mesh-net"
RELAY_CTR="challenger-community-relay"
TUNNEL_CTR="challenger-community-tunnel"
HB_CTR="challenger-community-heartbeat"
IMAGE="${CHALLENGER_RELAY_IMAGE:-ghcr.io/lj-xrpl/challenger-light:latest}"
NATIVE_DIR="${HOME}/.challenger-relay"
NATIVE_BIN_DIR="${HOME}/.local/bin"
NATIVE_PID_FILE="${NATIVE_DIR}/relay.pid"
NATIVE_LOG_FILE="${NATIVE_DIR}/relay.log"
NATIVE_PORT_FILE="${NATIVE_DIR}/relay.port"
NATIVE_PLIST="${HOME}/Library/LaunchAgents/com.challenger.relay.plist"
NATIVE_UNIT="${HOME}/.config/systemd/user/challenger-relay.service"
NATIVE_RELEASE_TAG="${CHALLENGER_LIGHT_VERSION:-light-v0.4.0}"
export PATH="${NATIVE_BIN_DIR}:${HOME}/.cargo/bin:${PATH}"

port_is_in_use() {
  local p="$1"
  if command -v lsof >/dev/null 2>&1; then
    lsof -nP -iTCP:"$p" -sTCP:LISTEN >/dev/null 2>&1 && return 0
  elif command -v ss >/dev/null 2>&1; then
    ss -tln 2>/dev/null | grep -qE "[:.]${p}[[:space:]]" && return 0
  elif command -v nc >/dev/null 2>&1; then
    nc -z 127.0.0.1 "$p" >/dev/null 2>&1 && return 0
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

HAS_DOCKER=0
if [ "$FORCE_NATIVE" != "1" ] && command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
  HAS_DOCKER=1
fi

stop_native() {
  if [ "$(uname -s)" = "Darwin" ] && [ -f "$NATIVE_PLIST" ]; then
    launchctl bootout "gui/$(id -u)/com.challenger.relay" >/dev/null 2>&1 || launchctl unload "$NATIVE_PLIST" >/dev/null 2>&1 || true
    rm -f "$NATIVE_PLIST"
  fi
  if command -v systemctl >/dev/null 2>&1 && [ -f "$NATIVE_UNIT" ]; then
    systemctl --user disable --now challenger-relay.service >/dev/null 2>&1 || true
    rm -f "$NATIVE_UNIT"
    systemctl --user daemon-reload >/dev/null 2>&1 || true
  fi
  if [ -f "$NATIVE_PID_FILE" ]; then
    OLD_PID=$(cat "$NATIVE_PID_FILE" 2>/dev/null || true)
    if [ -n "$OLD_PID" ] && kill -0 "$OLD_PID" >/dev/null 2>&1; then
      kill "$OLD_PID" >/dev/null 2>&1 || true
    fi
    rm -f "$NATIVE_PID_FILE"
  fi
  pkill -f "challenger-light .*--join-mesh" >/dev/null 2>&1 || true
}

stop_docker() {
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
  echo "Stopped. Your node will automatically drop from network.json within 2 minutes."
  exit 0
fi

if [ "$STATUS_ONLY" = "1" ]; then
  echo "=== Challenger Mesh · Community Relay Status ==="
  FOUND=0
  if command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    if docker ps --filter "name=challenger-community" --format "{{.Names}}" | grep -q "challenger-community"; then
      FOUND=1
      echo "[Docker mode]"
      docker ps --filter "name=challenger-community" --format "table {{.Names}}\t{{.Status}}\t{{.Image}}"
      echo ""
      LIVE_HOST=$(docker run --rm --network "$NET" curlimages/curl:8.11.1 -fsS --max-time 4 "http://${TUNNEL_CTR}:2000/quicktunnel" 2>/dev/null | sed -n 's/.*"hostname":"\([^"]*\)".*/\1/p' || true)
      if [ -n "$LIVE_HOST" ]; then
        echo "Live tunnel: https://${LIVE_HOST}"
        curl -fsS --max-time 4 "https://${LIVE_HOST}/health" 2>/dev/null || echo "Health check pending..."
        echo ""
      fi
    fi
  fi
  if pgrep -f "challenger-light .*--join-mesh" >/dev/null 2>&1; then
    FOUND=1
    echo "[Native mode (non-Docker)]"
    pgrep -af "challenger-light .*--join-mesh" || true
    if [ -f "$NATIVE_LOG_FILE" ]; then
      NATIVE_URL=$(grep -Eo 'https://[a-z0-9-]+\.trycloudflare\.com' "$NATIVE_LOG_FILE" | tail -n 1 || true)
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
  OS_NAME=$(uname -s)
  ARCH_NAME=$(uname -m)
  echo "  Installing cloudflared (zero-port outbound tunnel)..."
  if [ "$OS_NAME" = "Darwin" ]; then
    if command -v brew >/dev/null 2>&1; then
      brew install cloudflared >/dev/null 2>&1 && return 0 || true
    fi
    CF_ARCH="amd64"
    [ "$ARCH_NAME" = "arm64" ] && CF_ARCH="arm64"
    TMP_CF=$(mktemp -d)
    if curl -fsSL "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-darwin-${CF_ARCH}.tgz" | tar -xz -C "$TMP_CF" 2>/dev/null; then
      mv "${TMP_CF}/cloudflared" "${NATIVE_BIN_DIR}/cloudflared"
      prepare_native_bin "${NATIVE_BIN_DIR}/cloudflared"
      rm -rf "$TMP_CF"
      return 0
    fi
    rm -rf "$TMP_CF"
  elif [ "$OS_NAME" = "Linux" ]; then
    CF_ARCH=""
    case "$ARCH_NAME" in
      x86_64|amd64) CF_ARCH="amd64" ;;
      aarch64|arm64) CF_ARCH="arm64" ;;
      armv7*|armhf) CF_ARCH="arm" ;;
    esac
    if [ -n "$CF_ARCH" ] && curl -fsSL "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-${CF_ARCH}" -o "${NATIVE_BIN_DIR}/cloudflared" 2>/dev/null; then
      prepare_native_bin "${NATIVE_BIN_DIR}/cloudflared"
      return 0
    fi
  fi
  echo "Warning: Could not auto-install cloudflared. Install it manually (https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/) for automatic Quick Tunnel." >&2
  return 1
}

install_native_challenger_light() {
  if command -v challenger-light >/dev/null 2>&1; then
    return 0
  fi
  mkdir -p "$NATIVE_BIN_DIR"
  OS_NAME=$(uname -s)
  ARCH_NAME=$(uname -m)
  ASSET=""
  case "${OS_NAME}:${ARCH_NAME}" in
    Linux:x86_64|Linux:amd64) ASSET="challenger-light-linux-x86_64.tar.gz" ;;
    Darwin:arm64) ASSET="challenger-light-macos-arm64.tar.gz" ;;
    Darwin:x86_64) ASSET="challenger-light-macos-x86_64.tar.gz" ;;
  esac
  if [ -n "$ASSET" ]; then
    echo "  Downloading prebuilt ${ASSET} (${NATIVE_RELEASE_TAG})..."
    TMP_DL=$(mktemp -d)
    if curl -fsSL "https://github.com/LJ-XRPL/challenger/releases/download/${NATIVE_RELEASE_TAG}/${ASSET}" -o "${TMP_DL}/${ASSET}" 2>/dev/null; then
      tar -xzf "${TMP_DL}/${ASSET}" -C "$TMP_DL"
      BIN_PATH=$(find "$TMP_DL" -type f -name "challenger-light" | head -n 1 || true)
      if [ -n "$BIN_PATH" ]; then
        mv "$BIN_PATH" "${NATIVE_BIN_DIR}/challenger-light"
        prepare_native_bin "${NATIVE_BIN_DIR}/challenger-light"
        rm -rf "$TMP_DL"
        if "${NATIVE_BIN_DIR}/challenger-light" --help >/dev/null 2>&1; then
          return 0
        fi
        echo "  Prebuilt binary failed smoke test on this host; falling back to source build..."
        rm -f "${NATIVE_BIN_DIR}/challenger-light"
      fi
    fi
    rm -rf "$TMP_DL"
  fi
  echo "  Prebuilt binary unavailable for ${OS_NAME}/${ARCH_NAME}; building from source via cargo..."
  if ! command -v cargo >/dev/null 2>&1; then
    echo "Error: Neither Docker, a prebuilt binary for ${OS_NAME}/${ARCH_NAME}, nor Rust/cargo was found." >&2
    echo "  Install Rust (1 line): curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh" >&2
    echo "  Then re-run: curl -fsSL https://challenger.lukejudges.com/install-relay.sh | bash -s -- --native" >&2
    exit 1
  fi
  cargo install --git https://github.com/LJ-XRPL/challenger xrpl-light-client --force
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
  install_native_cloudflared || true

  echo "[3/3] Starting challenger-light --join-mesh (auto-spawns Cloudflare Quick Tunnel)..."
  NATIVE_PORT=$(pick_free_port)
  echo "$NATIVE_PORT" > "$NATIVE_PORT_FILE"
  echo "  Local bind: 127.0.0.1:${NATIVE_PORT}"
  : > "$NATIVE_LOG_FILE"

  if [ "$DAEMON" != "1" ]; then
    exec "$LIGHT_BIN" --no-tui --join-mesh --mesh-listen "127.0.0.1:${NATIVE_PORT}" --mesh-region "$REGION"
  fi

  OS_NAME=$(uname -s)
  if [ "$OS_NAME" = "Darwin" ]; then
    mkdir -p "$(dirname "$NATIVE_PLIST")"
    cat > "$NATIVE_PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.challenger.relay</string>
  <key>ProgramArguments</key>
  <array>
    <string>${LIGHT_BIN}</string>
    <string>--no-tui</string>
    <string>--join-mesh</string>
    <string>--mesh-listen</string><string>127.0.0.1:${NATIVE_PORT}</string>
    <string>--mesh-region</string><string>${REGION}</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>PATH</key><string>${NATIVE_BIN_DIR}:${HOME}/.cargo/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string>
    <key>LAKEHOUSE_PUBLIC_URL</key><string>${LAKEHOUSE_URL}</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>${NATIVE_LOG_FILE}</string>
  <key>StandardErrorPath</key><string>${NATIVE_LOG_FILE}</string>
</dict>
</plist>
EOF
    launchctl bootout "gui/$(id -u)/com.challenger.relay" >/dev/null 2>&1 || true
    launchctl bootstrap "gui/$(id -u)" "$NATIVE_PLIST" >/dev/null 2>&1 || launchctl load -w "$NATIVE_PLIST"
    echo "  Installed macOS LaunchAgent: ${NATIVE_PLIST}"
  elif command -v systemctl >/dev/null 2>&1 && systemctl --user status >/dev/null 2>&1; then
    mkdir -p "$(dirname "$NATIVE_UNIT")"
    cat > "$NATIVE_UNIT" <<EOF
[Unit]
Description=Challenger Mesh Native Community Relay (Zero-Port Cloudflare Tunnel)
After=network-online.target

[Service]
Type=simple
Environment="PATH=${NATIVE_BIN_DIR}:${HOME}/.cargo/bin:/usr/local/bin:/usr/bin:/bin"
Environment="LAKEHOUSE_PUBLIC_URL=${LAKEHOUSE_URL}"
ExecStart=${LIGHT_BIN} --no-tui --join-mesh --mesh-listen 127.0.0.1:${NATIVE_PORT} --mesh-region ${REGION}
Restart=always
RestartSec=5
StandardOutput=append:${NATIVE_LOG_FILE}
StandardError=append:${NATIVE_LOG_FILE}

[Install]
WantedBy=default.target
EOF
    systemctl --user daemon-reload
    systemctl --user enable --now challenger-relay.service
    loginctl enable-linger "$USER" >/dev/null 2>&1 || true
    echo "  Installed systemd user service: ${NATIVE_UNIT}"
  else
    nohup env PATH="${NATIVE_BIN_DIR}:${HOME}/.cargo/bin:${PATH}" LAKEHOUSE_PUBLIC_URL="${LAKEHOUSE_URL}" \
      "$LIGHT_BIN" --no-tui --join-mesh --mesh-listen "127.0.0.1:${NATIVE_PORT}" --mesh-region "$REGION" \
      >> "$NATIVE_LOG_FILE" 2>&1 &
    echo $! > "$NATIVE_PID_FILE"
    echo "  Started background process (PID $(cat "$NATIVE_PID_FILE"))"
  fi

  TUNNEL_URL=""
  for _ in $(seq 1 25); do
    TUNNEL_URL=$(grep -Eo 'https://[a-z0-9-]+\.trycloudflare\.com' "$NATIVE_LOG_FILE" 2>/dev/null | tail -n 1 || true)
    if [ -n "$TUNNEL_URL" ]; then break; fi
    sleep 1
  done

  echo ""
  if [ -n "$TUNNEL_URL" ]; then
    echo "  Public tunnel URL: ${TUNNEL_URL}"
  else
    echo "  Relay starting in background (logs: ${NATIVE_LOG_FILE})."
  fi
  echo "  Live in 24/7 native mode (no Docker required)!"
  echo "  Check status: curl -fsSL https://challenger.lukejudges.com/install-relay.sh | bash -s -- --status"
  echo "  Stop anytime: curl -fsSL https://challenger.lukejudges.com/install-relay.sh | bash -s -- --stop"
  exit 0
}

if [ "$HAS_DOCKER" != "1" ]; then
  if [ "$FORCE_NATIVE" != "1" ]; then
    echo "Docker not detected (or daemon not running) — automatically using Native (Non-Docker) mode!"
    echo ""
  fi
  run_native_relay
fi

echo "=== Challenger Mesh · Persistent Community Relay ==="
echo "  - Multi-arch image: ${IMAGE} (amd64 / arm64 / armv7 / riscv64)"
echo "  - Label: ${LABEL} · Region: ${REGION}"
echo "  - Zero open router ports · home IP hidden via Cloudflare Tunnel"
echo "  - Self-healing heartbeat: auto-updates tunnel URL after reboots"
echo "  - Public R2 Lakehouse: ${LAKEHOUSE_URL} (zero credentials, zero disk)"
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
docker run -d \
  "${RESTART_ARGS[@]}" \
  --name "$RELAY_CTR" \
  --network "$NET" \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
  -e "LAKEHOUSE_PUBLIC_URL=${LAKEHOUSE_URL}" \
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
  --trust-cf-headers >/dev/null

echo "[2/3] Opening outbound Cloudflare Quick Tunnel (hides your home IP)..."
if ! docker run -d \
  "${RESTART_ARGS[@]}" \
  --name "$TUNNEL_CTR" \
  --network "$NET" \
  cloudflare/cloudflared:latest \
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
  echo "Error: Could not obtain Cloudflare Quick Tunnel URL. Check 'docker logs ${TUNNEL_CTR}'." >&2
  exit 1
fi

echo "  Public tunnel URL: ${TUNNEL_URL}"
echo "[3/3] Waiting for XRPL Mainnet UNL sync & registering with Challenger Mesh..."

for _ in $(seq 1 30); do
  if curl -fsS --max-time 4 "${TUNNEL_URL}/health" 2>/dev/null | grep -q '"latest_ledger_seq":[1-9]'; then
    break
  fi
  sleep 2
done

PAYLOAD="{\"url\":\"${TUNNEL_URL}\",\"region\":\"${REGION}\",\"label\":\"${LABEL}\"}"
FIRST_RESP=$(curl -sS --max-time 8 -X POST "$REGISTER_URL" \
  -H "Content-Type: application/json" \
  -d "$PAYLOAD" 2>&1 || true)
echo "  Initial register -> ${FIRST_RESP}"

# Self-healing heartbeat loop: queries cloudflared's live /quicktunnel endpoint on every
# tick so reboots or tunnel reconnects automatically re-register the new URL within 45s.
HB_SCRIPT='while true; do
  HOST=$(curl -fsS --max-time 4 "http://'"${TUNNEL_CTR}"':2000/quicktunnel" 2>/dev/null | sed -n "s/.*\"hostname\":\"\([^\"]*\)\".*/\1/p")
  if [ -n "$HOST" ]; then
    curl -sS --max-time 8 -X POST "'"${REGISTER_URL}"'" \
      -H "Content-Type: application/json" \
      -d "{\"url\":\"https://${HOST}\",\"region\":\"'"${REGION}"'\",\"label\":\"'"${LABEL}"'\"}" >/dev/null 2>&1 || true
  fi
  sleep 45
done'

if [ "$DAEMON" = "1" ]; then
  docker run -d \
    --restart unless-stopped \
    --name "$HB_CTR" \
    --network "$NET" \
    --entrypoint /bin/sh \
    curlimages/curl:8.11.1 \
    -c "$HB_SCRIPT" >/dev/null
  echo ""
  echo "  Live in 24/7 persistent mode! Your relay now serves real XRPL Mesh traffic."
  echo "  Check status: curl -fsSL https://challenger.lukejudges.com/install-relay.sh | bash -s -- --status"
  echo "  Stop anytime: curl -fsSL https://challenger.lukejudges.com/install-relay.sh | bash -s -- --stop"
  exit 0
fi

echo "  Live! Heartbeating to ${REGISTER_URL} every 45s (Ctrl-C to stop)."
while true; do
  sleep 45
  LIVE_HOST=$(docker run --rm --network "$NET" curlimages/curl:8.11.1 -fsS --max-time 4 "http://${TUNNEL_CTR}:2000/quicktunnel" 2>/dev/null | sed -n 's/.*"hostname":"\([^"]*\)".*/\1/p' || true)
  CUR_URL="${TUNNEL_URL}"
  [ -n "$LIVE_HOST" ] && CUR_URL="https://${LIVE_HOST}"
  RESP=$(curl -sS --max-time 8 -X POST "$REGISTER_URL" \
    -H "Content-Type: application/json" \
    -d "{\"url\":\"${CUR_URL}\",\"region\":\"${REGION}\",\"label\":\"${LABEL}\"}" 2>&1 || true)
  echo "  [$(date -u +%H:%M:%S)] register (${CUR_URL}) -> ${RESP}"
done
