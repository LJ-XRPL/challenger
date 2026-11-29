#!/usr/bin/env sh
# One-line zero-Rust installer for Challenger Light (macOS & Linux).
# Downloads the prebuilt binary from GitHub Releases — no Rust or Cargo required.
set -eu

REPO="LJ-XRPL/challenger"
INSTALL_DIR="${HOME}/.local/bin"

OS="$(uname -s)"
ARCH="$(uname -m)"

case "${OS}:${ARCH}" in
  Darwin:arm64)  ASSET="challenger-light-macos-arm64.tar.gz" ;;
  Darwin:x86_64) ASSET="challenger-light-macos-x86_64.tar.gz" ;;
  Linux:x86_64)  ASSET="challenger-light-linux-x86_64.tar.gz" ;;
  *)
    echo "Unsupported platform: ${OS}/${ARCH}" >&2
    echo "Download manually from https://github.com/${REPO}/releases/latest" >&2
    exit 1
    ;;
esac

URL="https://github.com/${REPO}/releases/latest/download/${ASSET}"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

echo "Downloading ${ASSET}..."
curl -fsSL "$URL" -o "${TMP}/${ASSET}"
tar -xzf "${TMP}/${ASSET}" -C "$TMP"

mkdir -p "$INSTALL_DIR"
mv "${TMP}/challenger-light" "${INSTALL_DIR}/challenger-light"
chmod +x "${INSTALL_DIR}/challenger-light"

echo ""
echo "Installed challenger-light to ${INSTALL_DIR}/challenger-light"
case ":${PATH}:" in
  *":${INSTALL_DIR}:"*) ;;
  *) echo "Add to PATH:  export PATH=\"\$HOME/.local/bin:\$PATH\"" ;;
esac
echo "Run it with:  ${INSTALL_DIR}/challenger-light"
