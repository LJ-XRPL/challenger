#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
OUT="${1:-${REPO_ROOT}/target/challenger-xrpl.dxt}"

echo "Building release challenger-mcp binary..."
cargo build --manifest-path "${REPO_ROOT}/Cargo.toml" --release -p xrpl-mcp

STAGE="$(mktemp -d)"
trap 'rm -rf "${STAGE}"' EXIT
mkdir -p "${STAGE}/bin"
cp "${SCRIPT_DIR}/manifest.json" "${STAGE}/manifest.json"
cp "${REPO_ROOT}/target/release/challenger-mcp" "${STAGE}/bin/challenger-mcp"
chmod +x "${STAGE}/bin/challenger-mcp"

mkdir -p "$(dirname "${OUT}")"
(cd "${STAGE}" && python3 -c "
import os, sys, zipfile
out = sys.argv[1]
with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as zf:
    for root, _, files in os.walk('.'):
        for f in files:
            p = os.path.join(root, f)
            zf.write(p, os.path.relpath(p, '.'))
" "${OUT}")
echo "Built Claude Desktop Extension: ${OUT}"
