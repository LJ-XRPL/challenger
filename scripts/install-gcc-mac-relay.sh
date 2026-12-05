#!/usr/bin/env bash
# Challenger Mesh — Permanent macOS GCC Relayer (gcc.light.lukejudges.com)
# Zero open router ports · Zero home IP exposure · Auto-starts via LaunchAgent
# Usage on Mac Pro:
#   curl -fsSL https://challenger.lukejudges.com/install-gcc-mac.sh | bash
set -euo pipefail

DOMAIN="gcc.lukejudges.com"
TUNNEL_NAME="challenger-gcc-relayer"
INSTALL_DIR="$HOME/.challenger-gcc-relay"
BIN_PATH="$INSTALL_DIR/xrpl-light-relay"
SRC_DIR="$INSTALL_DIR/src"
LA_DIR="$HOME/Library/LaunchAgents"
CF_DIR="$HOME/.cloudflared"

echo "=== Challenger Mesh · Permanent GCC Relayer Setup (macOS) ==="
echo "  Domain: ${DOMAIN} (outbound Cloudflare Tunnel — home IP hidden)"
echo ""

# 1. Ensure Homebrew + cloudflared
if ! command -v brew >/dev/null 2>&1; then
  echo "Error: Homebrew is required on macOS. Install from https://brew.sh and re-run."
  exit 1
fi
if ! command -v cloudflared >/dev/null 2>&1; then
  echo "[1/5] Installing cloudflared via Homebrew..."
  brew install cloudflared
fi
CLOUDFLARED_BIN="$(command -v cloudflared)"

# 2. Ensure Rust toolchain + build native xrpl-light-relay binary (~10 MB RAM)
if ! command -v cargo >/dev/null 2>&1; then
  echo "[2/5] Installing Rust toolchain..."
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
  # shellcheck disable=SC1091
  source "$HOME/.cargo/env"
fi

mkdir -p "$INSTALL_DIR" "$LA_DIR" "$CF_DIR"
if [ ! -d "$SRC_DIR/.git" ]; then
  echo "[2/5] Cloning LJ-XRPL/challenger..."
  git clone --depth 1 https://github.com/LJ-XRPL/challenger.git "$SRC_DIR"
else
  echo "[2/5] Updating LJ-XRPL/challenger..."
  git -C "$SRC_DIR" pull --ff-only || true
fi

echo "[2/5] Building native xrpl-light-relay (release)..."
(cd "$SRC_DIR" && cargo build --release -p xrpl-light-relay)
cp "$SRC_DIR/target/release/xrpl-light-relay" "$BIN_PATH"
chmod +x "$BIN_PATH"

# 3. Authorize Cloudflare Tunnel (1 click in browser if not already logged in)
if [ ! -f "$CF_DIR/cert.pem" ]; then
  echo "[3/5] Opening Cloudflare login in your browser — select lukejudges.com..."
  "$CLOUDFLARED_BIN" tunnel login
fi

# Create tunnel if not already present
TUNNEL_ID=$("$CLOUDFLARED_BIN" tunnel list -o json 2>/dev/null | python3 -c "
import json, sys
for t in json.load(sys.stdin):
    if t.get('name') == '${TUNNEL_NAME}' and not t.get('deleted_at'):
        print(t['id']); break
" || true)

if [ -z "$TUNNEL_ID" ]; then
  echo "[3/5] Creating named tunnel ${TUNNEL_NAME}..."
  OUT=$("$CLOUDFLARED_BIN" tunnel create "$TUNNEL_NAME" 2>&1)
  echo "$OUT"
  TUNNEL_ID=$(echo "$OUT" | grep -Eo '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -n 1 || true)
fi

echo "[3/5] Routing DNS ${DOMAIN} -> tunnel ${TUNNEL_ID}..."
"$CLOUDFLARED_BIN" tunnel route dns -f "$TUNNEL_NAME" "$DOMAIN"

cat > "$CF_DIR/gcc-relay.yml" <<EOF
tunnel: ${TUNNEL_ID}
credentials-file: ${CF_DIR}/${TUNNEL_ID}.json
ingress:
  - hostname: ${DOMAIN}
    service: http://127.0.0.1:8080
  - service: http_status:404
EOF

# 4. Install macOS LaunchAgents (auto-start on boot, auto-restart on exit)
echo "[4/5] Installing macOS LaunchAgents..."
cat > "$LA_DIR/com.challenger.gcc-relay.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.challenger.gcc-relay</string>
  <key>ProgramArguments</key>
  <array>
    <string>${BIN_PATH}</string>
    <string>--listen</string><string>127.0.0.1:8080</string>
    <string>--network</string><string>mainnet</string>
    <string>--peer</string><string>r.ripple.com:51235</string>
    <string>--peer</string><string>s1.ripple.com:51235</string>
    <string>--peer</string><string>s2.ripple.com:51235</string>
    <string>--max-clients</string><string>1000</string>
    <string>--max-clients-per-ip</string><string>32</string>
    <string>--max-connects-per-min</string><string>90</string>
    <string>--max-peers</string><string>16</string>
    <string>--max-proofs-per-min</string><string>120</string>
    <string>--max-global-proofs-per-min</string><string>2400</string>
    <string>--max-inflight-proofs</string><string>64</string>
    <string>--trust-cf-headers</string>
    <string>--allowed-origin</string><string>https://light.lukejudges.com</string>
    <string>--allowed-origin</string><string>https://challenger.lukejudges.com</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>${INSTALL_DIR}/relay.log</string>
  <key>StandardErrorPath</key><string>${INSTALL_DIR}/relay.log</string>
</dict>
</plist>
EOF

cat > "$LA_DIR/com.challenger.gcc-tunnel.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>com.challenger.gcc-tunnel</string>
  <key>ProgramArguments</key>
  <array>
    <string>${CLOUDFLARED_BIN}</string>
    <string>tunnel</string>
    <string>--config</string><string>${CF_DIR}/gcc-relay.yml</string>
    <string>run</string><string>${TUNNEL_NAME}</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>${INSTALL_DIR}/tunnel.log</string>
  <key>StandardErrorPath</key><string>${INSTALL_DIR}/tunnel.log</string>
</dict>
</plist>
EOF

launchctl unload "$LA_DIR/com.challenger.gcc-relay.plist" >/dev/null 2>&1 || true
launchctl unload "$LA_DIR/com.challenger.gcc-tunnel.plist" >/dev/null 2>&1 || true
launchctl load -w "$LA_DIR/com.challenger.gcc-relay.plist"
launchctl load -w "$LA_DIR/com.challenger.gcc-tunnel.plist"

echo "[5/5] Verifying https://${DOMAIN}/health..."
for i in $(seq 1 20); do
  if out=$(curl -fsS --max-time 4 "https://${DOMAIN}/health" 2>/dev/null); then
    echo "LIVE (${i}s): ${out}"
    echo ""
    echo "Done! Your Mac Pro is now permanently running gcc-relayer at https://${DOMAIN}"
    exit 0
  fi
  sleep 2
done
echo "Tunnel started — DNS/TLS may take 15-30s. Check: curl https://${DOMAIN}/health"
