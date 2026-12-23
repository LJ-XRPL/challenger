#!/usr/bin/env bash
# Safe, smoke-tested, canary-wave rollout for Challenger Mesh core relays.
#
# Usage:
#   ./scripts/rollout-mesh-relays.sh            # build, local smoke test, canary us-west, then Wave 2 (eu, us-east, apac, gcc)
#   ./scripts/rollout-mesh-relays.sh --rollback # instant rollback to challenger-light:prev across all 5 regions
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
SSH_KEY="${SSH_KEY:-$HOME/.ssh/challenger_mainnet}"
SSH_KNOWN_HOSTS="${SSH_KNOWN_HOSTS:-$HOME/.ssh/known_hosts}"
SSH_OPTS=(-i "$SSH_KEY" -o BatchMode=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=${SSH_KNOWN_HOSTS}" -o ConnectTimeout=10)
STAGE_CTR="challenger-light-smoke-stage"
STAGE_PORT="18448"
SMOKE_TMP_HTML=""

cleanup_all() {
  if [[ -n "${SMOKE_TMP_HTML:-}" ]]; then
    rm -f "$SMOKE_TMP_HTML"
    SMOKE_TMP_HTML=""
  fi
}
trap cleanup_all EXIT

smoke_check_http() {
  local base_url="$1"
  local label="$2"
  echo "  [smoke] Checking ${label} (${base_url})..."

  # 1. GET / must return 200 text/html with <html
  local root_ct tmp_html
  tmp_html=$(mktemp -t challenger-smoke-root.XXXXXX.html)
  SMOKE_TMP_HTML="$tmp_html"
  trap 'rm -f "${tmp_html:-}"; SMOKE_TMP_HTML=""' RETURN
  root_ct=$(curl -fsS -m 5 -D - -o "$tmp_html" "${base_url}/" | tr -d '\r' | awk -F': ' 'tolower($1)=="content-type"{print tolower($2)}' | tail -n1)
  if [[ "$root_ct" != *"text/html"* ]] || ! grep -qi "<html" "$tmp_html"; then
    echo "FAIL: ${label} GET / did not return HTML (content-type=${root_ct})" >&2
    return 1
  fi

  # 2. GET /health must return 200 JSON with status=ok
  if ! curl -fsS -m 5 "${base_url}/health" | grep -q '"status":"ok"'; then
    echo "FAIL: ${label} GET /health did not return status=ok" >&2
    return 1
  fi

  # 3. POST /rpc must return 200 JSON with status=success
  if ! curl -fsS -m 5 -X POST "${base_url}/rpc" -H 'Content-Type: application/json' -d '{"method":"ping","params":[{}]}' | grep -q '"status":"success"'; then
    echo "FAIL: ${label} POST /rpc ping failed" >&2
    return 1
  fi

  # 4. POST / must return 200 JSON with status=success
  if ! curl -fsS -m 5 -X POST "${base_url}/" -H 'Content-Type: application/json' -d '{"command":"ping"}' | grep -q '"status":"success"'; then
    echo "FAIL: ${label} POST / ping failed" >&2
    return 1
  fi

  echo "  [smoke] PASS: ${label}"
}

deploy_remote() {
  local host="$1" dir="$2" svc="$3"
  sudo -n docker save challenger-light:latest | gzip -1 | ssh "${SSH_OPTS[@]}" "$host" \
    "export PATH=\"/usr/local/bin:/opt/homebrew/bin:\$PATH\"; gunzip | docker load && cd \"${dir}\" && docker compose up -d --no-deps --force-recreate \"${svc}\""
}

if [[ "${1:-}" == "--rollback" ]]; then
  echo "==> Rolling back challenger-light:latest to challenger-light:prev..."
  sudo -n docker tag challenger-light:prev challenger-light:latest
  (cd /home/luke/sites && sudo -n docker compose up -d --no-build --force-recreate challenger-light)
  pids=()
  deploy_remote "root@5.78.219.226" "/opt/challenger-relay" "challenger-relay" & pids+=("$!")
  deploy_remote "root@87.99.138.114" "/opt/challenger-relay" "challenger-relay" & pids+=("$!")
  deploy_remote "root@5.223.55.175" "/opt/challenger-relay" "challenger-relay" & pids+=("$!")
  deploy_remote "test@tests-mac-pro" "/Users/test/.challenger-gcc-relay/docker" "challenger-gcc-relay" & pids+=("$!")
  failed=0
  for pid in "${pids[@]}"; do
    wait "$pid" || failed=1
  done
  if (( failed != 0 )); then
    echo "FAIL: One or more regional rollbacks failed." >&2
    exit 1
  fi
  echo "==> Rollback complete across all 5 regions."
  exit 0
fi

echo "==> [1/5] Backing up current challenger-light:latest -> challenger-light:prev..."
if sudo -n docker image inspect challenger-light:latest >/dev/null 2>&1; then
  sudo -n docker tag challenger-light:latest challenger-light:prev
fi

echo "==> [2/5] Running Rust unit & router tests..."
(cd "$REPO_ROOT" && cargo test --locked -p xrpl-light-relay)

echo "==> [3/5] Building challenger-light:latest..."
(cd "$REPO_ROOT" && sudo -n docker build -t challenger-light:latest -f crates/xrpl-light-relay/Dockerfile .)

echo "==> [4/5] Running local staging smoke test on 127.0.0.1:${STAGE_PORT}..."
cleanup_stage() {
  sudo -n docker rm -f "$STAGE_CTR" >/dev/null 2>&1 || true
  cleanup_all
}
trap cleanup_stage EXIT
cleanup_stage
sudo -n docker run -d --name "$STAGE_CTR" -p "127.0.0.1:${STAGE_PORT}:8080" \
  challenger-light:latest \
  --listen 0.0.0.0:8080 --network mainnet --static-dir /srv/light --max-peers 1 >/dev/null
sleep 2
smoke_check_http "http://127.0.0.1:${STAGE_PORT}" "local-staging"
cleanup_stage
trap cleanup_all EXIT

echo "==> [5/5] Wave 1 Canary: deploying to us-west (5.78.219.226)..."
deploy_remote "root@5.78.219.226" "/opt/challenger-relay" "challenger-relay"
sleep 4
smoke_check_http "https://us-west.light.lukejudges.com" "canary-us-west"

echo "==> Wave 2: deploying to EU, US-East, APAC, and GCC in parallel..."
pids=()
(cd /home/luke/sites && sudo -n docker compose up -d --no-build --force-recreate challenger-light) & pids+=("$!")
deploy_remote "root@87.99.138.114" "/opt/challenger-relay" "challenger-relay" & pids+=("$!")
deploy_remote "root@5.223.55.175" "/opt/challenger-relay" "challenger-relay" & pids+=("$!")
deploy_remote "test@tests-mac-pro" "/Users/test/.challenger-gcc-relay/docker" "challenger-gcc-relay" & pids+=("$!")
failed=0
for pid in "${pids[@]}"; do
  wait "$pid" || failed=1
done
if (( failed != 0 )); then
  echo "FAIL: One or more Wave 2 regional deployments failed." >&2
  exit 1
fi

sleep 3
smoke_check_http "http://127.0.0.1:8447" "eu-local"
smoke_check_http "https://us-east.light.lukejudges.com" "us-east"
smoke_check_http "https://apac.light.lukejudges.com" "apac"
smoke_check_http "https://gcc.lukejudges.com" "gcc"
echo "==> All 5 regions rolled out and smoke-verified!"
