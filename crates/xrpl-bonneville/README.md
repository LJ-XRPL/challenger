# xrpl-bonneville

Flat state store for the XRP Ledger: state objects are stored once, in an
append-only log, and the SHAMap lives in RAM as a compact hash tree that doubles
as the index. Design: [`docs/design/FLAT_STATE.md`](../../docs/design/FLAT_STATE.md).
Diagram: [`docs/design/xrpl-bonneville-architecture.html`](../../docs/design/xrpl-bonneville-architecture.html).

**Status: active alpha — running live on XRPL Devnet and Mainnet, not yet externally audited.** Roots are checked
against `xrpl-shamap` (which mirrors `rippled`'s `SHAMap`) by property tests,
and against real mainnet `account_hash` values by an opt-in replay test (see
[Mainnet check](#mainnet-check)). It has not been run inside a validator and
must not hold anything of value.

## What it does

`rippled` stores every SHAMap node, inner and leaf, in a content-addressed
node store and walks the tree by hash to read one object. This crate keeps the
same tree, hashes and wire formats, but changes where things live:

| Piece | Where | Contents |
|---|---|---|
| Object log | `objects-NNNNNN.log` | append-only records `flags, key, seq, len, blob, CRC32C`; a delete is a tombstone |
| Journal | `journal.log` | one entry per committed ledger: raw header, root, log range of its records, undo pointers `(key, previous location)` |
| Tree | RAM | leaf = `hash[32] + location[8]`; inner = `hash[32] + two 16-bit masks + 4 bytes per child` |
| Checkpoint | `checkpoint.bin` | raw dump of the tree arena (every retained version) for restart |

- **Reads**: walk the tree in RAM, then one positioned read (`pread`) of the
  record. The record's key is compared with the requested key and its CRC is
  checked on every read.
- **Writes**: only validated ledgers are committed. `apply_ledger` appends one
  contiguous batch of records, then the journal entry, then (per `SyncMode`)
  `fsync`s, then publishes the new root.
- **Hashing**: leaves `sha512Half(MLN\0 || blob || key)`, inner nodes
  `sha512Half(MIN\0 || 16 child hashes)`, zero for empty branches, via
  `xrpl_shamap::compute_leaf_hash` / `compute_inner_hash`. Only the paths a
  ledger touched are rehashed, in parallel per tree level.
- **Shape**: exactly `rippled`'s canonical shape: an inner node exists at a
  nibble prefix if and only if at least two keys share it (the root always
  exists). Updates are applied as one sorted batch, which yields the same tree
  `addGiveItem` / `delItem` reach incrementally.
- **History**: tree nodes are immutable and shared between ledgers (path
  copying). The last `retention` ledgers stay readable; nodes only an expired
  ledger referenced are freed, and their log records become dead.
- **Peer protocol**: nodes are served by `SHAMapNodeID` or by hash in
  `rippled`'s wire format (compressed / full inner nodes, `blob || key || 0x01`
  leaves).

Keys are not kept in RAM. The tree path identifies a leaf's prefix; the full
key is read from the log when it is needed (every `get` confirms it, `succ`
reads the candidate's key, and `apply_ledger` reads the record a changed key
currently maps to so it can tell an update from a new key that lands next to
an existing one).

## API sketch

```rust,ignore
use xrpl_bonneville::{FlatState, FlatStateConfig, HashIndexMode, NodeId, SyncMode};

let mut cfg = FlatStateConfig::new("/var/lib/xrpl/flat");   // retention 256, fsync per ledger,
cfg.hash_index = HashIndexMode::Recent;                      // 256 MiB segments, checkpoint every 1000
let mut store = FlatState::create(cfg.clone())?;

// Load a full ledger state (sorted by key, streaming), verified against the header.
let root = store.bulk_load(seq, &raw_header, sorted_objects)?;

// Commit the next validated ledger: Some(blob) = created/modified, None = deleted.
let root = store.apply_ledger(seq + 1, &next_raw_header, &changes)?;

let blob = store.get(&key)?;                                  // latest ledger
let old = store.get_at(seq, &key)?;                           // any retained ledger
let next = store.succ(&key, Some(&limit));                    // ReadView::succ semantics
let wire = store.node_by_id(seq + 1, &NodeId::root())?;       // TMLedgerNode.nodedata
let wire = store.node_by_hash(&root)?;                        // TMGetObjectByHash
store.checkpoint()?;                                          // make the next open() replay nothing
drop(store);

let store = FlatState::open(cfg)?;                            // restart; roots re-verified
```

When the header passed to `bulk_load` / `apply_ledger` is a raw `rippled`
ledger header (118 bytes, or 150 with the hash) its `account_hash` must equal
the computed root; otherwise `FlatStateError::RootMismatch` is returned and
nothing is committed. Other header lengths are stored without being checked.

Reads take `&self` and are safe from many threads at once. Writes take
`&mut self`. A directory belongs to one `FlatState` at a time: `create` and
`open` take an exclusive advisory lock (a `LOCK` file) and fail with
`FlatStateError::Locked` while another instance, in this or another process,
holds it. `succ` panics if the log cannot be read; `try_succ` returns the
error instead.

Also available: `root_at`, `is_retained`, `retained_range`, `header_at`,
`succ_at`, `compact` / `compact_with`, `stats`, `detail`, `sync`,
`recovery_report`, `verify_ledger` / `verify_all` (re-reads and re-hashes every
object of a ledger and checks the shape).

## Crash safety and restart

Commit order per ledger: object records, journal entry, `fsync` (policy:
`PerLedger`, `EveryN(n)`, `Never`), publish.

`open` loads the checkpoint, checks every restored version's root node and
header, then replays the journal entries after the checkpoint from the log,
checking each replayed root against the journal and the ledger header. A
ledger whose records or journal entry did not fully reach disk is treated as
never committed (`recovery_report().discarded_ledgers`). If the checkpoint is
missing or fails its CRCs, the latest ledger's tree is rebuilt by scanning the
log and checked against the journal's root; older retained ledgers are then
reconstructed backwards from the journal's undo pointers, each checked against
its recorded root. Anything that cannot be explained by a torn tail is an
error. A wrong root is not served.

"Torn tail" is taken literally: the store comes back at the newest ledger for
which it and every ledger before it are intact. If a ledger in the middle is
unreadable, the ledgers after it are discarded as well, even if their bytes
are fine, and their records are trimmed from the log.

A ledger that changes nothing (or only deletes keys that do not exist) writes
no records; its journal entry alone commits it and it depends on no segment.

With `SyncMode::Never` nothing on the commit path calls `fsync` (including
checkpoints); a process crash is still safe, a power loss can lose recent
ledgers or, for files that were never synced, more. Call `sync()` when you
want a durable point.

## Retention and compaction

A log record is dead once no retained ledger references it. `compact()`
rewrites segments that are at least 25% dead: live records are copied to new
segments, tree leaves are repointed, journal undo pointers are remapped, a
checkpoint without the old segments is written, and only then are the old
files deleted. Tombstones are carried forward until no older record of the
same key can still be on disk (each segment records the newest ledger for
which it is known to be free of superseded records), so a log rebuild cannot
bring a deleted key back.

A compaction interrupted between any two of its steps is repaired on the next
`open`: unreferenced segment files are deleted, and journal entries that still
describe the layout from before the compaction have their stale log ranges and
undo pointers marked unusable (older ledgers reconstructed after a later log
rebuild are then limited to what the remaining undo lists cover).

## By-hash index

`HashIndexMode::Recent` (default) indexes the nodes created by ledgers inside
the retention window, plus the root of a bulk-loaded ledger. `Full` indexes
every node of every retained version (8.5-9.8 bytes of RAM per node measured
on a 2.2M-object tree, since the table stores 4-byte node references and the
hashes stay in the tree).
`Off` disables `node_by_hash`.

## Limits and known limitations

- Unix only (positioned I/O through `std::os::unix::fs::FileExt`).
- The whole tree is in RAM: about 61 bytes per state object including inner
  nodes (measured, see below). There is no paged or memory-mapped fallback yet.
- Checkpoints are synchronous: every `checkpoint_every` ledgers one
  `apply_ledger` call also writes the whole arena to disk.
- After a restart from a checkpoint, the retention window holds the versions
  that were in the checkpoint plus the replayed ones (the full window). After
  a log rebuild only ledgers whose journal undo lists are intact come back.
- `get` of a key that does not exist still costs one log read when the walk
  ends on another key's leaf.
- Every read is a `pread` system call and a CRC check; there is no in-process
  object cache, the operating system's page cache is the cache. For data that
  is already in memory this is slower than a store with its own cache.
- If a compaction is interrupted while it deletes the old segment files and
  the checkpoint is then lost too, a log rebuild can find records whose
  tombstones are already gone. The rebuild then fails with a root mismatch
  instead of opening (it does not serve the wrong state); the stale segment
  files have to be removed by hand.
- Ledger sequences must be strictly increasing; there is no rollback API and
  no fork handling here (open and unvalidated ledgers belong to the layers
  above).
- Fetch packs, the transaction tree, and acquiring a ledger from peers are
  not part of this crate.
- Format limits: 1,048,575 segments per store lifetime, segments up to 4 GiB,
  about 4.29 billion leaf entries and 268 million inner nodes per child-count
  class. Exceeding an arena limit panics.

## Tests

```text
CARGO_BUILD_JOBS=4 cargo test -p xrpl-bonneville --release
```

- `tests/props.rs`: random inserts, updates and deletes (thousands of keys,
  keys sharing up to 63 nibbles, deletion down to one and zero keys) against
  an incrementally updated `xrpl_shamap::SHAMap`, a freshly built one, and a
  fresh `bulk_load`; `succ` against a `BTreeSet`; every node served by id is
  decoded with `xrpl_shamap::DecodedNode`, hashed, and compared byte for byte
  with the reference wire encoding; by-hash index modes; input validation;
  concurrent readers; the directory lock; the `fsync` commit paths
  (`PerLedger`, `EveryN`) end to end.
- `tests/retention.rs`: every retained ledger answers like its snapshot and
  everything older answers `None`, through churn, compaction and restarts;
  tombstone handling; history reconstruction after losing the checkpoint.
- `tests/crash.rs`: truncation of the log and the journal at arbitrary byte
  offsets, trailing garbage, damaged or missing checkpoint, corruption under a
  checkpoint, interrupted bulk load, a compaction interrupted at each of its
  commit points.
- `tests/soak.rs`: a long random interleaving of ledgers, compactions,
  checkpoints, clean restarts, restarts without a checkpoint, torn tails and
  retention changes, checked against a model after every step, with the
  sync mode, segment size, retention and index mode drawn from the seed.
  `SOAK_SEED` and `SOAK_ROUNDS` select the run.
- `tests/mainnet_replay.rs`: see below.

## Mainnet check

`tests/mainnet_replay.rs` runs only when `XRPL_BENCH_DATA` points at a dataset
directory containing a `READY` marker; otherwise it prints a skip message and
passes. The dataset holds `state.bin` (all state objects of a base ledger,
sorted by key, records `[key 32][len u32 LE][blob]`), `headers.tsv`
(`seq<TAB>raw 118-byte header hex`) and `diffs/<seq>.bin` (objects changed by
each following ledger, `len 0` = deleted). The test bulk-loads the state,
checks the root against the base header's `account_hash`, applies every diff
in order checking each root against that ledger's `account_hash`, reads the
last ledger's objects back, checks root-to-leaf paths by node id, and
restarts the store.

```text
XRPL_BENCH_DATA=/path/to/dataset CARGO_BUILD_JOBS=4 \
  cargo test -p xrpl-bonneville --release --test mainnet_replay -- --nocapture
```

Optional environment: `XRPL_BENCH_STORE` (store directory, default: a temp
directory), `XRPL_BENCH_MAX_LEDGERS`, `XRPL_BENCH_DEEP=1` (re-read and re-hash
every object at the end), `XRPL_BENCH_KEEP=1`, `XRPL_BENCH_RESULT=<file>`.

The same file holds a differential check that needs no complete dataset:
with `XRPL_BENCH_PREFIX_FILES` (sorted record files, separated like `PATH`)
and optionally `XRPL_BENCH_PREFIX_DIFFS` (a directory of `<seq>.bin` diffs) it
loads real objects into both this store and an in-RAM `xrpl_shamap::SHAMap`
and compares the roots after the load and after every diff. A partial state
cannot reproduce an `account_hash`, so this compares two implementations on
real data; it checks nothing against mainnet.

`examples/bonneville_probe.rs` bulk-loads sorted record files and times the
main operations; it is a development probe, not a benchmark.

## Measured so far

Development machine: 8-core AMD EPYC-Genoa VM, 15 GiB RAM, ext4, shared with
other jobs while these ran. Treat the timings as indications, not benchmarks
(`bench/storebench` is the benchmark).

**Real objects, compared with `xrpl-shamap` (not with mainnet hashes).** The
first 4,000,000 objects of a partial download of mainnet ledger 108,623,000,
loaded into this store and into an in-RAM `xrpl_shamap::SHAMap`: equal roots.
143 real ledger diffs (36,956 changes) then applied to both: equal roots
after every ledger, 44,884 sampled reads equal, deep verification of the
final 4,005,060 objects passed. A prefix of the state cannot reproduce an
`account_hash`, so this says the two implementations agree on real data, not
that either matches mainnet.

**Probe on a larger prefix** (`examples/bonneville_probe.rs`, 9,993,851 real
objects, 2.0 GB of blobs, `SyncMode::Never`, one run, roots not compared with
anything; an earlier run on a busier machine took 15.1 s for the load):

| | |
|---|---|
| Bulk load, including the checkpoint | 11.5 s (870,000 objects/s) |
| Tree RAM after the load | 608.4 MB for 9,993,851 objects and 4,165,617 inner nodes: 60.9 bytes per object |
| Disk after the load | 3,063 MB: 2,457 MB of records, the rest is the checkpoint |
| `apply_ledger`, 1,100 changes per ledger, 300 ledgers | mean 8.0 ms, p50 7.3 ms, p99 15.5 ms, max 48.0 ms |
| Tree RAM with 256 retained ledgers | 706.0 MB |
| Checkpoint of that tree | 0.96 s |
| `open` from that checkpoint | 0.25 s |
| `get`, 1 thread, first pass after the load | 32,000 /s (30.8 µs each) |
| `get`, 1 thread, same keys again | 256,000 /s (3.9 µs each) |
| `get`, 8 threads, same keys | 992,000 /s |
| `succ`, first pass | 43,000 /s |
| `node_by_id` | 1,590,000 /s |
| Peak resident memory of the probe process | 768 MB |

At 60.9 bytes per object, mainnet's roughly 20.6 million objects would need
about 1.25 GB of tree RAM. That figure is an extrapolation, not a measurement.

**Mainnet `account_hash` replay**: MAINNET_RESULT_PLACEHOLDER
