#!/usr/bin/env bash
# Challenger Mesh — One-Click Community Relay (Zero Open Ports · Zero Home IP Exposure)
# Usage:
#   curl -fsSL https://challenger.lukejudges.com/install-relay.sh | bash
# Optional env vars:
#   CHALLENGER_REGION=us-east   CHALLENGER_LABEL="My Mac Relay"
set -euo pipefail

REGION="${CHALLENGER_REGION:-community}"
LABEL="${CHALLENGER_LABEL:-Community Relay}"
REGISTER_URL="${CHALLENGER_REGISTER_URL:-https://challenger.lukejudges.com/api/mesh/register}"
NET="challenger-mesh-net"
RELAY_CTR="challenger-community-relay"
TUNNEL_CTR="challenger-community-tunnel"
IMAGE="${CHALLENGER_RELAY_IMAGE:-ghcr.io/lukejudges/challenger-light:latest}"

echo "=== Challenger Mesh · Community Relay (Zero-Port-Forward Mode) ==="
echo "  - Binds strictly to private Docker network (no open router ports)"
echo "  - Routes public traffic via outbound Cloudflare Tunnel (home IP hidden)"
echo "  - Safe home caps: 500 max clients, 60 proofs/min/IP, 1200 proofs/min total"
echo ""

if ! command -v docker >/dev/null 2>&1; then
  echo "Error: Docker is required. Install Docker Desktop (macOS/Win) or Docker Engine (Linux) and re-run."
  exit 1
fi

cleanup() {
  echo ""
  echo "Stopping community relay & tunnel..."
  docker rm -f "$TUNNEL_CTR" "$RELAY_CTR" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  echo "Stopped. Your node will automatically drop from network.json within 2 minutes."
}
trap cleanup INT TERM EXIT

docker network create "$NET" >/dev/null 2>&1 || true
docker rm -f "$TUNNEL_CTR" "$RELAY_CTR" >/dev/null 2>&1 || true

# Fallback to local image if GHCR image isn't public yet
if ! docker image inspect "$IMAGE" >/dev/null 2>&1; then
  if docker image inspect challenger-light:latest >/dev/null 2>&1; then
    IMAGE="challenger-light:latest"
  else
    echo "Pulling ${IMAGE}..."
    docker pull "$IMAGE"
  fi
fi

echo "[1/3] Starting hardened xrpl-light-relay container..."
docker run -d \
  --name "$RELAY_CTR" \
  --network "$NET" \
  --read-only \
  --cap-drop ALL \
  --security-opt no-new-privileges:true \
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
  --allowed-origin https://mesh.lukejudges.com \
  --trust-cf-headers >/dev/null

echo "[2/3] Opening outbound Cloudflare Quick Tunnel (hides your home IP)..."
docker run -d \
  --name "$TUNNEL_CTR" \
  --network "$NET" \
  cloudflare/cloudflared:latest \
  tunnel --no-autoupdate --url "http://${RELAY_CTR}:8080" >/dev/null

TUNNEL_URL=""
for _ in $(seq 1 30); do
  TUNNEL_URL=$(docker logs "$TUNNEL_CTR" 2>&1 | grep -Eo 'https://[a-z0-9-]+\.trycloudflare\.com' | head -n 1 || true)
  if [ -n "$TUNNEL_URL" ]; then break; fi
  sleep 1
done

if [ -z "$TUNNEL_URL" ]; then
  echo "Error: Could not obtain Cloudflare Quick Tunnel URL. Check 'docker logs ${TUNNEL_CTR}'."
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

echo "  Live! Heartbeating to ${REGISTER_URL} every 45s (Ctrl-C to stop)."
while true; do
  RESP=$(curl -sS --max-time 8 -X POST "$REGISTER_URL" \
    -H "Content-Type: application/json" \
    -d "{\"url\":\"${TUNNEL_URL}\",\"region\":\"${REGION}\",\"label\":\"${LABEL}\"}" 2>&1 || true)
  echo "  [$(date -u +%H:%M:%S)] register -> ${RESP}"
  sleep 45
done
