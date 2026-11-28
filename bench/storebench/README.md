# storebench

Storage benchmark for the flat state design (`docs/design/FLAT_STATE.md`): the
same real XRPL mainnet state and the same ledger-by-ledger changes are run
through three engines on one machine, one after the other.

| engine | what it is |
|---|---|
| `flat` | `crates/xrpl-bonneville`: in-RAM SHAMap hash tree as index, append-only object log |
| `nudb` | rippled's layout (every SHAMap node, inner and leaf, a content-addressed node object keyed by its hash) stored in the real NuDB 2.0.9 C++ library, encoded by rippled's own `nodeobjectCompress` |
| `rocksdb` | the same layout in RocksDB 10.5.1, opened with the option handling of rippled's `RocksDBBackend` |

Status: locally verified on one cloud VM. Results are relative, not absolute.
See `REPORT.md` for methodology, results and caveats.

## What is real and what is simulated

Real third-party code, at the versions rippled pins in `conanfile.py` / `conan.lock`:

- NuDB 2.0.9 (header-only C++), Boost 1.91.0 headers (plus the two Boost.Thread sources NuDB's `shared_mutex` needs), LZ4 1.10.0.
- rippled's `include/xrpl/nodestore/detail/codec.h` and `Varint.h`, compiled unmodified from a rippled checkout. Four heavy headers that `codec.h` includes are replaced by small stand-ins in `native/cpp/rippled_stubs/` (`contract.h`, `safe_cast.h`, `NodeObject.h`, `HashPrefix.h`); they only provide `Throw<>`, `safeCast<>`, the `NodeObjectType` enum and the `HashPrefix` enum.
- RocksDB 10.5.1 built with upstream's Makefile, Snappy 1.1.10, LZ4 1.10.0.

Written for this benchmark (and therefore a model of rippled, not rippled):

- `native/cpp/nudb_shim.cpp`, `native/cpp/rocks_shim.cpp`: the open/insert/fetch paths of `NuDBFactory.cpp` and `RocksDBFactory.cpp`, including `EncodedBlob`/`DecodedBlob` (8 zero bytes, type byte, payload) and the RocksDB option handling.
- `src/rtree.rs`: the SHAMap over a node store (`addGiveItem`, `updateGiveItem`, `delItem`/`onlyBelow`, `walkTowardsKey`, `upperBound`, `flushDirty`, the lookup half of `getNodeFat`), node bytes exactly as `serializeWithPrefix` produces them. Unit-tested against the independent `xrpl_shamap::SHAMap`.
- `src/cache.rs`: the tree-node cache, a bounded LRU with a byte budget and/or item limit. rippled's `TreeNodeCache` is a `TaggedCache` (target size + age) and rippled also links fetched children into their parent node; neither is modelled.

## Layout

```
Cargo.toml            standalone workspace (excluded from the main one)
native/               C++ shims + build.rs (cc crate), safe Rust wrappers, tests
src/                  harness: data.rs backend.rs cache.rs rtree.rs engine.rs flat.rs workloads.rs metrics.rs main.rs
scripts/fetch_vendor.sh   download sources into vendor/ (gitignored)
scripts/build_rocksdb.sh  build vendor/rocksdb/librocksdb.a
scripts/run_bench.sh      the whole benchmark, resumable
scripts/report.py         run dir -> results.json + markdown tables
vendor/  runs/            gitignored
```

## Reproduce

Requirements: Linux, Rust (the run recorded in `REPORT.md` used rustc 1.100.0), g++ 13 or newer, make, curl, python3. No system packages and no sudo are needed to build. The cold-cache measurements need passwordless `sudo tee /proc/sys/vm/drop_caches`; that is the only sudo command the harness runs.

```sh
cd bench/storebench

# 1. third-party sources (prints SHA-256 of every tarball; see vendor/SHA256SUMS)
scripts/fetch_vendor.sh
# 2. RocksDB static library (about 6 minutes with 4 jobs)
JOBS=4 scripts/build_rocksdb.sh
# 3. rippled's codec.h: point RIPPLED_SRC at a rippled checkout
#    (default: vendor/rippled; otherwise RIPPLED_SRC is required)
export RIPPLED_SRC=/path/to/rippled

# 4. build and test (unit tests compare the baseline tree with xrpl_shamap::SHAMap,
#    and exercise real NuDB / RocksDB round trips)
CARGO_BUILD_JOBS=4 cargo build --release
CARGO_BUILD_JOBS=4 cargo test --release

# 5. smoke test on synthetic data whose account_hash values come from xrpl_shamap::SHAMap
target/release/storebench synth --out runs/synth-data --objects 150000 --ledgers 130 --changes 500
LEDGERS=130 READS=100000 MEMCAP=1G DEFAULT_CACHE_ITEMS=20000 \
  scripts/run_bench.sh runs/synth-data runs/smoke-synth

# 6. the full benchmark on the mainnet dataset
scripts/run_bench.sh "$XRPL_BENCH_DATA" runs/$(date -u +%Y%m%dT%H%M%SZ)
```

`run_bench.sh` runs the engines strictly one after another (`flat`, then `nudb`, then `rocksdb`), each step as its own `storebench` process writing one JSON file. Re-running the same command skips finished steps. It ends by calling `scripts/report.py`, which writes `results.json` and `tables.md` into the run directory. The exact command line of every step is appended to `commands.txt` in the run directory.

Without the RocksDB library or without a rippled checkout the other engines still build:

```sh
cargo build --release --no-default-features --features nudb,flat      # no RocksDB
cargo build --release --no-default-features --features rocksdb,flat   # no NuDB / rippled codec
```

## Dataset format

```
state.bin       all state objects of the base ledger, ascending by key: [key 32][len u32 LE][blob]
headers.tsv     seq <TAB> hex of the 118-byte ledger header (no hash)
diffs/<seq>.bin objects changed by that ledger, same record format, len 0 = deleted
```

`storebench mkprefix` assembles a smoke-test dataset from a prefix of the raw download. A prefix cannot reproduce any `account_hash`; use it with `NO_VERIFY=1` and only for performance smoke tests.

## Workloads

| | what | command |
|---|---|---|
| W1 | bulk load of the base ledger, root must equal `account_hash` | `load` |
| W2 | apply the ledger diffs in order, one batch per ledger, every root must equal that ledger's `account_hash` | `replay` |
| W3 | 1,000,000 point reads of existing keys, uniform and hot, 1 and 8 threads, cold then warm | `read` |
| W4 | 100,000 `succ(key, limit)` queries | `succ` |
| W5 | 20,000 nodes by `SHAMapNodeID` at the latest ledger and 100 ledgers back, 20,000 by hash | `peer` |
| W6 | new process: open, verify the latest root, first read | `restart` |
| W7 | W3 uniform, 8 threads, cold, under `systemd-run --user --scope -p MemoryMax=...` | `read` |

A verification failure (root mismatch) makes the step exit with status 2, is logged as `VERIFICATION FAILED` in `run.log`, leaves a `*.VERIFY-FAILED` marker and appears in the report. It is never retried or hidden.

`storebench digests` computes SHA-512 digests over the answers of every read-type workload so that the three engines can be checked for byte-identical results.

## Fairness rules built into the harness

- Same dataset, same inputs (`prep` derives all key lists once, deterministically), same machine, engines never run concurrently.
- The baselines' tree-node cache budget is the flat engine's measured `tree_ram_bytes + index_ram_bytes` after replay; a second pass uses rippled's default `TreeCacheSize` for the node size rippled would auto-select on this machine.
- Durability: one batch per ledger and no fsync per ledger for every engine; one final sync, timed separately. NuDB cannot be told not to sync: its own commit thread fsyncs about once a second, as it does inside rippled. `--sync-per-ledger` measures the durable variant (flat `SyncMode::PerLedger`, RocksDB `WriteOptions::sync`).
- Device bytes written come from `/proc/self/io` (`write_bytes`), which covers all threads of the process including NuDB's commit thread and RocksDB's flush and compaction threads.
