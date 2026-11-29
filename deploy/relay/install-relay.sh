#!/usr/bin/env sh
set -eu

REPO_DIR="${CHALLENGER_RELAY_DIR:-$HOME/challenger-relay}"
NETWORK="${CHALLENGER_NETWORK:-mainnet}"
PORT="${CHALLENGER_RELAY_PORT:-8080}"

if ! command -v docker >/dev/null 2>&1; then
  echo "Error: Docker is required. Install Docker first: https://docs.docker.com/engine/install/" >&2
  exit 1
fi

if [ ! -d "$REPO_DIR/.git" ]; then
  echo "Cloning Challenger into $REPO_DIR..."
  git clone --depth 1 https://github.com/LJ-XRPL/challenger.git "$REPO_DIR"
else
  echo "Updating Challenger in $REPO_DIR..."
  git -C "$REPO_DIR" pull --ff-only
fi

echo "Building & starting hardened xrpl-light-relay (network=$NETWORK, port=$PORT)..."
cd "$REPO_DIR/deploy/relay"
CHALLENGER_NETWORK="$NETWORK" docker compose up -d --build

echo ""
echo "Challenger Light self-relay is starting!"
echo "  Health:    http://127.0.0.1:${PORT}/health"
echo "  WebSocket: ws://127.0.0.1:${PORT}/ws"
echo "  PWA UI:    http://127.0.0.1:${PORT}/"
echo ""
echo "Put Caddy (deploy/relay/Caddyfile), Tailscale Serve, or Cloudflare Tunnel in front for HTTPS/WSS."
