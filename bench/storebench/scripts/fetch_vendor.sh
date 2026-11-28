#!/usr/bin/env bash
# Downloads the third-party sources the benchmark builds against into vendor/.
# Versions are the ones rippled pins in conanfile.py / conan.lock
# (nudb/2.0.9, boost/1.91.0, lz4/1.10.0, rocksdb/10.5.1, snappy/1.1.10).
# No system packages, no sudo. Safe to re-run: finished steps are skipped.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
V="$HERE/vendor"
DL="$V/dl"
mkdir -p "$DL"

fetch() { # name url
  local name="$1" url="$2"
  if [ ! -s "$DL/$name" ]; then
    echo "fetch $name"
    curl -fL --retry 5 --retry-delay 3 -o "$DL/$name.part" "$url"
    mv "$DL/$name.part" "$DL/$name"
  fi
}

unpack() { # tarball dest [tar member filter...]
  local tarball="$1" dest="$2"
  shift 2
  if [ ! -e "$V/$dest/.unpacked" ]; then
    echo "unpack $dest"
    mkdir -p "$V/$dest"
    tar -xzf "$DL/$tarball" -C "$V/$dest" --strip-components=1 "$@"
    touch "$V/$dest/.unpacked"
  fi
}

fetch nudb-2.0.9.tar.gz     https://github.com/CPPAlliance/NuDB/archive/refs/tags/2.0.9.tar.gz
fetch lz4-1.10.0.tar.gz     https://github.com/lz4/lz4/archive/refs/tags/v1.10.0.tar.gz
fetch snappy-1.1.10.tar.gz  https://github.com/google/snappy/archive/refs/tags/1.1.10.tar.gz
fetch rocksdb-10.5.1.tar.gz https://github.com/facebook/rocksdb/archive/refs/tags/v10.5.1.tar.gz
fetch boost_1_91_0.tar.gz   https://archives.boost.io/release/1.91.0/source/boost_1_91_0.tar.gz

unpack nudb-2.0.9.tar.gz     nudb
unpack lz4-1.10.0.tar.gz     lz4
unpack snappy-1.1.10.tar.gz  snappy
unpack rocksdb-10.5.1.tar.gz rocksdb
# Boost: headers only (NuDB is header-only and needs Boost headers), plus the
# Boost.Thread sources in case the linker asks for them.
unpack boost_1_91_0.tar.gz   boost --wildcards 'boost_1_91_0/boost/*' 'boost_1_91_0/libs/thread/src/*' 'boost_1_91_0/LICENSE_1_0.txt'

( cd "$DL" && sha256sum *.tar.gz > "$V/SHA256SUMS" )
echo "vendor ready:"
cat "$V/SHA256SUMS"
