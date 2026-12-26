#!/usr/bin/env sh
# One-line zero-Rust installer for Challenger Light (macOS & Linux).
# Downloads the prebuilt binary from GitHub Releases — no Rust or Cargo required.
set -eu

REPO="LJ-XRPL/challenger"
DEFAULT_TAG="light-v0.4.0"
INSTALL_DIR="${HOME}/.local/bin"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}:${ARCH}" in
  Darwin:arm64)  ASSET="challenger-light-macos-arm64.tar.gz" ;;
  Darwin:x86_64) ASSET="challenger-light-macos-x86_64.tar.gz" ;;
  Linux:x86_64)  ASSET="challenger-light-linux-x86_64.tar.gz" ;;
  *)
    echo "Unsupported platform: ${OS}/${ARCH}" >&2
    echo "Download manually from https://github.com/${REPO}/releases" >&2
    exit 1
    ;;
esac

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print tolower($1)}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print tolower($1)}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$1" | awk '{print tolower($NF)}'
  else
    return 1
  fi
}

validate_tag() {
  case "$1" in
    *".."*) return 1 ;;
  esac
  [ "${#1}" -le 122 ] || return 1
  [ "$(printf '%s\n' "$1" | wc -l)" -eq 1 ] || return 1
  printf '%s\n' "$1" | grep -Eq '^(light-)?v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.-]+)?$'
}

# Resolve the latest light-v* release tag (GitHub /releases/latest may point to relay-v* tags).
TAG="${CHALLENGER_LIGHT_VERSION:-${VERSION:-}}"
if [ -z "$TAG" ] || [ "$TAG" = "latest" ]; then
  TAG="$(curl -fsSL "https://api.github.com/repos/${REPO}/releases?per_page=20" 2>/dev/null \
    | grep -o '"tag_name"[[:space:]]*:[[:space:]]*"light-v[^"]*"' \
    | head -n 1 \
    | sed 's/.*"tag_name"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/' || true)"
  if [ -z "$TAG" ]; then
    TAG="$DEFAULT_TAG"
  fi
fi

case "$TAG" in
  v*) TAG="light-${TAG}" ;;
esac

if ! validate_tag "$TAG"; then
  echo "Error: Invalid release tag '${TAG}': expected format vX.Y.Z, light-vX.Y.Z, or latest." >&2
  exit 1
fi

RELEASE_BASE="https://github.com/${REPO}/releases/download/${TAG}"
URL="${RELEASE_BASE}/${ASSET}"
SUMS_URL="${RELEASE_BASE}/SHA256SUMS.txt"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "Downloading ${ASSET} (${TAG})..."
curl -fsSL "$URL" -o "${TMP}/${ASSET}"
if ! curl -fsSL "$SUMS_URL" -o "${TMP}/SHA256SUMS.txt"; then
  echo "Error: Failed to download SHA256SUMS.txt for ${TAG}; refusing to install unverified binary." >&2
  exit 1
fi

EXPECTED_SHA="$(awk -v target="$ASSET" '{
  gsub(/\r$/, "", $0);
  fname = $2;
  sub(/^\*/, "", fname);
  sub(/^\.\//, "", fname);
  if (fname == target && $1 ~ /^[0-9a-fA-F]{64}$/) {
    print tolower($1);
    exit;
  }
}' "${TMP}/SHA256SUMS.txt")"

if [ -z "$EXPECTED_SHA" ]; then
  echo "Error: SHA256SUMS.txt for ${TAG} does not contain an entry for ${ASSET}; refusing to install." >&2
  exit 1
fi

ACTUAL_SHA="$(sha256_file "${TMP}/${ASSET}" || true)"
if [ -z "$ACTUAL_SHA" ]; then
  echo "Error: No SHA-256 tool (sha256sum/shasum/openssl) available to verify ${ASSET}; refusing to install." >&2
  exit 1
fi

if [ "$ACTUAL_SHA" != "$EXPECTED_SHA" ]; then
  echo "Error: SHA-256 checksum mismatch for ${ASSET} (expected ${EXPECTED_SHA}, got ${ACTUAL_SHA}); refusing to install." >&2
  exit 1
fi

echo "Verified SHA-256 checksum for ${ASSET}."
tar -xzf "${TMP}/${ASSET}" -C "$TMP"

mkdir -p "$INSTALL_DIR"
mv "${TMP}/challenger-light" "${INSTALL_DIR}/challenger-light"
chmod +x "${INSTALL_DIR}/challenger-light"

echo ""
echo "Installed challenger-light (${TAG}) to ${INSTALL_DIR}/challenger-light"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *) echo "Add to PATH:  export PATH=\"\$HOME/.local/bin:\$PATH\"" ;;
esac
echo "Run it with:  ${INSTALL_DIR}/challenger-light"
