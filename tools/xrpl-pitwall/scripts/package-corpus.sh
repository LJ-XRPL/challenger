#!/usr/bin/env bash
set -euo pipefail

# Packages Pitwall's language-agnostic conformance schema + golden fixtures
# into a standalone tarball + SHA256SUMS (no Rust toolchain required by consumers).
TAG="${1:-v1-$(git rev-parse --short HEAD 2>/dev/null || echo snapshot)}"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PITWALL_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
DIST_DIR="${2:-${PITWALL_DIR}/dist}"
PKG="xrpl-pitwall-corpus-${TAG}"

mkdir -p "${DIST_DIR}/${PKG}"
cp -r "${PITWALL_DIR}/schema" "${PITWALL_DIR}/fixtures" "${PITWALL_DIR}/README.md" "${DIST_DIR}/${PKG}/"
tar -C "${DIST_DIR}" -czf "${DIST_DIR}/${PKG}.tar.gz" "${PKG}"
rm -rf "${DIST_DIR}/${PKG}"
(cd "${DIST_DIR}" && sha256sum "${PKG}.tar.gz" > SHA256SUMS)
echo "Packaged ${DIST_DIR}/${PKG}.tar.gz"
