#!/usr/bin/env bash
# Deploy a hardened Challenger Light relay + Caddy auto-TLS on a fresh Ubuntu 24.04 VPS.
# Usage:
#   ./deploy-regional-relay.sh <ssh_host> <public_domain> [ssh_key_path]
# Example:
#   ./deploy-regional-relay.sh root@1.2.3.4 us-east.light.lukejudges.com ~/.ssh/challenger_mainnet
set -euo pipefail

SSH_HOST="${1:?Usage: $0 <user@ip> <domain> [ssh_key]}"
DOMAIN="${2:?Usage: $0 <user@ip> <domain> [ssh_key]}"
SSH_KEY="${3:-$HOME/.ssh/challenger_mainnet}"
SSH_KNOWN_HOSTS="${SSH_KNOWN_HOSTS:-$HOME/.ssh/known_hosts}"
SSH_OPTS=(-i "$SSH_KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=${SSH_KNOWN_HOSTS}" -o ConnectTimeout=10)

echo "==> [1/4] Streaming challenger-light:latest Docker image to ${SSH_HOST}..."
ssh "${SSH_OPTS[@]}" "$SSH_HOST" bash -s <<'REMOTE_PREP'
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive
if ! command -v docker >/dev/null 2>&1; then
  apt-get update -qq
  apt-get install -y -qq ca-certificates curl gnupg ufw fail2ban
  install -m 0755 -d /etc/apt/keyrings
  curl -fsSL https://download.docker.com/linux/ubuntu/gpg -o /etc/apt/keyrings/docker.asc
  chmod a+r /etc/apt/keyrings/docker.asc
  # shellcheck disable=SC1091
  . /etc/os-release
  ARCH="$(dpkg --print-architecture)"
  printf 'deb [arch=%s signed-by=/etc/apt/keyrings/docker.asc] https://download.docker.com/linux/ubuntu %s stable\n' \
    "$ARCH" "${VERSION_CODENAME:?missing VERSION_CODENAME}" > /etc/apt/sources.list.d/docker.list
  apt-get update -qq
  apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-compose-plugin
fi
ufw allow 22/tcp >/dev/null || true
ufw allow 80/tcp >/dev/null || true
ufw allow 443/tcp >/dev/null || true
ufw --force enable >/dev/null || true
mkdir -p /opt/challenger-relay/caddy
REMOTE_PREP

sudo -n docker save challenger-light:latest | gzip -1 | ssh "${SSH_OPTS[@]}" "$SSH_HOST" "gunzip | docker load"

echo "==> [2/4] Writing Caddyfile & docker-compose.yml for ${DOMAIN}..."
ssh "${SSH_OPTS[@]}" "$SSH_HOST" "cat > /opt/challenger-relay/caddy/Caddyfile" <<EOF
${DOMAIN} {
    encode zstd gzip
    header {
        Strict-Transport-Security "max-age=31536000; includeSubDomains"
        X-Content-Type-Options "nosniff"
        Referrer-Policy "strict-origin-when-cross-origin"
        -Server
    }
    reverse_proxy challenger-relay:8080 {
        flush_interval -1
        header_up CF-Connecting-IP {remote_host}
    }
}
EOF

ssh "${SSH_OPTS[@]}" "$SSH_HOST" "cat > /opt/challenger-relay/docker-compose.yml" <<'EOF'
services:
  challenger-relay:
    image: challenger-light:latest
    user: "65534:65534"
    restart: unless-stopped
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    mem_limit: 2g
    pids_limit: 512
    tmpfs:
      - /tmp:rw,noexec,nosuid,size=64m
    logging:
      driver: json-file
      options:
        max-size: "50m"
        max-file: "3"
    ulimits:
      nofile:
        soft: 65536
        hard: 65536
    env_file:
      - path: /opt/challenger-relay/.challenger-edge.env
        required: false
    command:
      - --listen
      - 0.0.0.0:8080
      - --network
      - mainnet
      - --peer
      - r.ripple.com:51235
      - --peer
      - s1.ripple.com:51235
      - --peer
      - s2.ripple.com:51235
      - --max-clients
      - "50000"
      - --max-clients-per-ip
      - "64"
      - --max-connects-per-min
      - "120"
      - --max-peers
      - "16"
      - --max-proofs-per-min
      - "180"
      - --max-global-proofs-per-min
      - "6000"
      - --max-inflight-proofs
      - "128"
      - --allowed-origin
      - https://light.lukejudges.com
      - --allowed-origin
      - https://challenger.lukejudges.com
      - --allowed-origin
      - https://mesh.lukejudges.com
      - --trust-cf-headers

  caddy:
    image: caddy:2-alpine@sha256:003a97808e781aa9f7e75cc2f43d34d461099031faf5e20faefb9f61126836f0
    restart: unless-stopped
    read_only: true
    cap_drop:
      - ALL
    cap_add:
      - NET_BIND_SERVICE
    security_opt:
      - no-new-privileges:true
    mem_limit: 512m
    pids_limit: 256
    tmpfs:
      - /tmp:rw,noexec,nosuid,size=64m
    logging:
      driver: json-file
      options:
        max-size: "50m"
        max-file: "3"
    ports:
      - "80:80"
      - "443:443"
    volumes:
      - ./caddy/Caddyfile:/etc/caddy/Caddyfile:ro
      - caddy_data:/data
      - caddy_config:/config
    depends_on:
      - challenger-relay

volumes:
  caddy_data:
  caddy_config:
EOF

echo "==> [3/4] Starting stack on ${SSH_HOST}..."
ssh "${SSH_OPTS[@]}" "$SSH_HOST" "cd /opt/challenger-relay && docker compose up -d --force-recreate"

echo "==> [4/4] Verifying https://${DOMAIN}/health..."
for i in $(seq 1 30); do
  if out=$(curl -fsS --max-time 4 "https://${DOMAIN}/health" 2>/dev/null); then
    echo "LIVE (${i}s): ${out}"
    exit 0
  fi
  sleep 2
done
echo "WARNING: HTTPS not ready yet — check DNS propagation or 'docker compose logs caddy' on ${SSH_HOST}."
exit 1
