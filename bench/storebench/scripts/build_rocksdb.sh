#!/usr/bin/env bash
# Builds RocksDB 10.5.1 (the version rippled pins) as a static library with
# upstream's own Makefile, with Snappy and LZ4 support compiled from the
# vendored sources. No cmake, no system packages, no sudo.
# Output: vendor/rocksdb/librocksdb.a  (Snappy/LZ4 objects are built by the
# storebench-native crate's build.rs, not here).
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
V="$HERE/vendor"
JOBS="${JOBS:-4}"

[ -e "$V/rocksdb/.unpacked" ] || { echo "run scripts/fetch_vendor.sh first" >&2; exit 1; }

# snappy-stubs-public.h is normally produced by snappy's cmake configure step.
GEN="$V/snappy-gen"
mkdir -p "$GEN"
sed -e 's/\${HAVE_SYS_UIO_H_01}/1/' \
    -e 's/\${PROJECT_VERSION_MAJOR}/1/' \
    -e 's/\${PROJECT_VERSION_MINOR}/1/' \
    -e 's/\${PROJECT_VERSION_PATCH}/10/' \
    "$V/snappy/snappy-stubs-public.h.in" > "$GEN/snappy-stubs-public.h"

cd "$V/rocksdb"
env \
  ROCKSDB_DISABLE_ZLIB=1 ROCKSDB_DISABLE_BZIP=1 ROCKSDB_DISABLE_ZSTD=1 \
  ROCKSDB_DISABLE_GFLAGS=1 ROCKSDB_DISABLE_JEMALLOC=1 ROCKSDB_DISABLE_TCMALLOC=1 \
  ROCKSDB_DISABLE_NUMA=1 ROCKSDB_DISABLE_TBB=1 ROCKSDB_DISABLE_MEMKIND=1 \
  ROCKSDB_DISABLE_BENCHMARK=1 ROCKSDB_USE_IO_URING=0 \
  make -j"$JOBS" static_lib \
    PORTABLE=1 USE_RTTI=1 DISABLE_WARNING_AS_ERROR=1 DEBUG_LEVEL=0 \
    EXTRA_CXXFLAGS="-I$GEN -I$V/snappy -I$V/lz4/lib"

grep -E 'SNAPPY|LZ4' make_config.mk | head -5
ls -la librocksdb.a
