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

verify_sha256() { # name expected_sha256
  local name="$1" expected="$2"
  ( cd "$DL" && printf '%s  %s\n' "$expected" "$name" | sha256sum -c - >/dev/null ) || {
    echo "ERROR: SHA-256 verification failed for $DL/$name" >&2
    exit 1
  }
}

fetch() { # name expected_sha256 url
  local name="$1" expected="$2" url="$3"
  if [ ! -s "$DL/$name" ]; then
    echo "fetch $name"
    curl --proto '=https' --tlsv1.2 -fL --retry 5 --retry-delay 3 -o "$DL/$name.part" "$url"
    mv "$DL/$name.part" "$DL/$name"
  fi
  verify_sha256 "$name" "$expected"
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

fetch nudb-2.0.9.tar.gz     a088dac72931f7b51b4def1f1b505e4e6c4d1c8c8b41fa3c5f70b989ddcaeba9 https://github.com/CPPAlliance/NuDB/archive/refs/tags/2.0.9.tar.gz
fetch lz4-1.10.0.tar.gz     537512904744b35e232912055ccf8ec66d768639ff3abe5788d90d792ec5f48b https://github.com/lz4/lz4/archive/refs/tags/v1.10.0.tar.gz
fetch snappy-1.1.10.tar.gz  49d831bffcc5f3d01482340fe5af59852ca2fe76c3e05df0e67203ebbe0f1d90 https://github.com/google/snappy/archive/refs/tags/1.1.10.tar.gz
fetch rocksdb-10.5.1.tar.gz 7ec942baab802b2845188d02bc5d4e42c29236e61bcbc08f5b3a6bdd92290c22 https://github.com/facebook/rocksdb/archive/refs/tags/v10.5.1.tar.gz
fetch boost_1_91_0.tar.gz   5734305f40a76c30f951c9abd409a45a2a19fb546efe4162119250bbe4d3a463 https://archives.boost.io/release/1.91.0/source/boost_1_91_0.tar.gz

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
