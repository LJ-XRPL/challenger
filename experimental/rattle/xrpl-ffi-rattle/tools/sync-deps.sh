#!/usr/bin/env bash
# Copies the three dual-compile crates that `native/` exports into `deps/`, where this Bazel
# module can build them as packages: their sources, specs, proofs and BUILD file, nothing else.
# `deps/` is a build input only and is not checked in; rerun this after a sibling crate changes.
#
#   tools/sync-deps.sh [DIR_WITH_THE_SIBLING_CRATES]     (default: the folder above this crate)
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd -P)"
from="$(cd "${1:-$here/..}" && pwd -P)"
deps="$here/deps"
crates=(xrpl-shamap-rattle xrpl-light-rattle xrpl-base58-rattle)

if [ -L "$deps" ]; then
  echo "error: $deps must not be a symlink" >&2
  exit 1
fi

# Validate all source directories before touching deps/.
for crate in "${crates[@]}"; do
  for part in src specs proofs; do
    if [ ! -d "$from/$crate/$part" ]; then
      echo "error: missing source directory $from/$crate/$part" >&2
      exit 1
    fi
  done
  if [ ! -f "$from/$crate/BUILD.bazel" ]; then
    echo "error: missing $from/$crate/BUILD.bazel" >&2
    exit 1
  fi
done

# Stage the full replacement in a private temp directory under $here before swapping.
staging="$(mktemp -d "$here/.deps-staging.XXXXXX")"
trap 'rm -rf "$staging"' EXIT

for crate in "${crates[@]}"; do
  mkdir -p "$staging/$crate"
  for part in src specs proofs; do
    cp -R "$from/$crate/$part" "$staging/$crate/$part"
  done
  # Only the library: the siblings' tests and tools aren't needed here.
  cat > "$staging/$crate/BUILD.bazel" <<BUILD
load("@rattle//bazel:rules.bzl", "rattle_library")

rattle_library(
    name = "$(echo "${crate%-rattle}" | tr - _)",
    visibility = ["//visibility:public"],$(grep -q 'library/std' "$from/$crate/BUILD.bazel" && printf '\n    deps = ["@rattle//library/std"],')
)
BUILD
done

mkdir -p "$deps"
for crate in "${crates[@]}"; do
  if [ -L "$deps/$crate" ]; then
    echo "error: $deps/$crate must not be a symlink" >&2
    exit 1
  fi
  rm -rf "$deps/$crate"
  mv "$staging/$crate" "$deps/$crate"
done
echo "deps/ is in sync with $from"
