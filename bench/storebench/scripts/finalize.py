#!/usr/bin/env python3
"""Writes REPORT.md (and optionally a summary file) from a finished or partial run.

    scripts/finalize.py <run-dir> [--summary <path>] [--note <file with extra markdown>]
                        [--kind mainnet|prefix|synthetic]

Static text (methodology, caveats) lives in this script. Every number comes
from <run-dir>/results.json via scripts/report.py; ratios are computed here
from two measured values and are labelled as ratios.
"""
import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
run = os.path.abspath(sys.argv[1])
args = sys.argv[2:]
summary_path = args[args.index("--summary") + 1] if "--summary" in args else None
note_path = args[args.index("--note") + 1] if "--note" in args else None
kind = args[args.index("--kind") + 1] if "--kind" in args else "mainnet"
WARN = {
    "mainnet": "",
    "prefix": ("> **SMOKE TEST, NOT THE BENCHMARK.** The full mainnet benchmark has not run. The numbers below come "
               "from a performance smoke test on a PREFIX of the mainnet state download (real objects, but only part "
               "of the key space) with the ledger diffs that were available. A prefix cannot reproduce any "
               "`account_hash`, so NOTHING here is hash-verified against mainnet and the tree shape differs from "
               "the real ledger. Do not quote these numbers as results.\n"),
    "synthetic": ("> **SMOKE TEST ON SYNTHETIC DATA, NOT THE BENCHMARK.** The full mainnet benchmark has not run. "
                  "The data below is synthetic (deliberately chain-heavy keys); roots are verified against the "
                  "independent `xrpl_shamap::SHAMap`, not against mainnet. The numbers say nothing about mainnet.\n"),
}[kind]

tables = subprocess.run([sys.executable, os.path.join(HERE, "scripts", "report.py"), run],
                        capture_output=True, text=True, check=True).stdout
with open(os.path.join(run, "tables.md"), "w") as tf:
    tf.write(tables)
res = json.load(open(os.path.join(run, "results.json")))
steps = res["steps"]


def get(v, path, default=None):
    for k in path.split("."):
        if isinstance(v, dict) and k in v:
            v = v[k]
        elif isinstance(v, list) and k.isdigit() and int(k) < len(v):
            v = v[int(k)]
        else:
            return default
    return v


def read(name):
    try:
        return open(os.path.join(run, name)).read()
    except OSError:
        return ""


def f(x, d=2):
    return "n/a" if x is None else f"{x:,.{d}f}"


def ratio(a, b):
    if a is None or b is None or not b:
        return None
    return a / b


engines_run = [e for e in ("flat", "nudb", "rocksdb") if f"{e}/load" in steps]
not_run = sorted(os.path.relpath(os.path.join(d, n), run)
                 for d, _, names in os.walk(run) for n in names if n.endswith(".NOT-RUN"))
failed = res.get("failed_steps", [])
prep = res.get("prep") or {}
cache_mb = res.get("baseline_cache_mb")
done = os.path.exists(os.path.join(run, "DONE"))
ledgers = prep.get("ledgers")

# ---------------------------------------------------------------- headline
lines = []


def cmp_line(title, step_a, step_b, path, unit, higher_is_better, d=2, scale=1.0):
    a = get(steps.get(step_a), path)
    b = get(steps.get(step_b), path)
    if a is None or b is None:
        return
    r = ratio(b, a) if not higher_is_better else ratio(a, b)
    ea, eb = step_a.split("/")[0], step_b.split("/")[0]
    word = "x" if r is None else f"{r:,.2f}x"
    better = "in flat's favour" if (r or 0) >= 1 else "in the baseline's favour"
    lines.append(f"- {title}: {ea} {f(a / scale, d)} {unit}, {eb} {f(b / scale, d)} {unit} "
                 f"(ratio {word} {better}).")


for b in ("nudb", "rocksdb"):
    if b not in engines_run or "flat" not in engines_run:
        continue
    cmp_line("W1 bulk load rate", "flat/load", f"{b}/load", "result.objects_per_sec", "objects/s", True, 0)
    cmp_line("W2 replay, median per-ledger latency", "flat/replay-main", f"{b}/replay-main",
             "result.per_ledger_latency.p50_us", "ms", False, 2, 1000.0)
    cmp_line("W2 replay, p99 per-ledger latency", "flat/replay-main", f"{b}/replay-main",
             "result.per_ledger_latency.p99_us", "ms", False, 2, 1000.0)
    cmp_line("W2 device bytes written per ledger (mean, incl. final sync and settle)", "flat/replay-main",
             f"{b}/replay-main", "result.device_write_bytes_per_ledger_mean_incl_settle", "KiB", False, 1, 1024.0)
    cmp_line("W3 uniform reads, 1 thread, cold", "flat/read-uniform-1t-main", f"{b}/read-uniform-1t-main",
             "result.passes.0.ops_per_sec", "ops/s", True, 0)
    cmp_line("W3 uniform reads, 8 threads, cold", "flat/read-uniform-8t-main", f"{b}/read-uniform-8t-main",
             "result.passes.0.ops_per_sec", "ops/s", True, 0)
    cmp_line("W3 uniform reads, 1 thread, warm", "flat/read-uniform-1t-main", f"{b}/read-uniform-1t-main",
             "result.warm_median.ops_per_sec", "ops/s", True, 0)
    cmp_line("W3 hot reads, 1 thread, warm", "flat/read-hot-1t-main", f"{b}/read-hot-1t-main",
             "result.warm_median.ops_per_sec", "ops/s", True, 0)
    cmp_line("W3 hot reads, 8 threads, warm", "flat/read-hot-8t-main", f"{b}/read-hot-8t-main",
             "result.warm_median.ops_per_sec", "ops/s", True, 0)
    cmp_line("W4 succ, pass 2", "flat/succ-main", f"{b}/succ-main", "result.warm_median.ops_per_sec", "ops/s", True, 0)
    cmp_line("W5 node by ID, latest ledger", "flat/peer-main", f"{b}/peer-main",
             "result.node_by_id_latest.ops_per_sec", "ops/s", True, 0)
    cmp_line("W5 node by hash", "flat/peer-main", f"{b}/peer-main", "result.by_hash.ops_per_sec", "ops/s", True, 0)
    cmp_line("W6 restart to first read, cold", "flat/restart-cold-main", f"{b}/restart-cold-main",
             "result.first_read_secs", "s", False, 3)
    cmp_line("On-disk size after W1", "flat/load", f"{b}/load", "disk.disk_bytes", "GiB", False, 2, 1024.0 ** 3)
    cmp_line("Peak RSS during W2", "flat/replay-main", f"{b}/replay-main", "peak_rss_bytes", "GiB", False, 2, 1024.0 ** 3)
ck = get(steps.get("flat/replay-main"), "result.explicit_checkpoint_after_replay", {})
applied = get(steps.get("flat/replay-main"), "result.ledgers_applied")
if ck.get("written"):
    lines.append(
        f"- Not included in flat's W2 figures above: the replayed range ({applied} ledgers) ended before the flat "
        f"engine's periodic tree checkpoint (default every 1,000 ledgers). The harness triggered one afterwards: "
        f"{ck.get('device_write_bytes', 0) / 1024.0 ** 2:,.1f} MiB written in {ck.get('secs', 0):.2f} s. Spread over "
        f"1,000 ledgers that is {ck.get('device_write_bytes', 0) / 1000.0 / 1024.0:,.1f} KiB per ledger (derived by "
        f"division, not measured per ledger).")
elif applied:
    mx = get(steps.get("flat/replay-main"), "result.device_write_bytes_per_ledger_max")
    lines.append(f"- Flat's W2 figures include its periodic tree checkpoint inside the replayed range; the largest "
                 f"single ledger wrote {(mx or 0) / 1024.0 ** 2:,.1f} MiB.")
headline = "\n".join(lines) if lines else "_No flat-vs-baseline pair has finished yet._"

fs = get(steps.get("flat/replay-main"), "engine_stats.flat_stats", {})
ram_line = ""
if fs:
    ram_line = (f"Flat engine RAM after replay: tree_ram_bytes = {fs.get('tree_ram_bytes'):,}, "
                f"index_ram_bytes = {fs.get('index_ram_bytes'):,} "
                f"(sum {fs.get('tree_ram_bytes', 0) + fs.get('index_ram_bytes', 0):,} bytes); "
                f"baseline tree-node cache budget: {cache_mb} MiB.")

verif = []
for e in engines_run:
    w1 = get(steps.get(f"{e}/load"), "result.verification")
    w2 = get(steps.get(f"{e}/replay-main"), "result.verification", "not run")
    verif.append(f"- {e}: W1 root == account_hash: {w1}; W2: {w2}.")
verif_text = "\n".join(verif) if verif else "_nothing has run_"

if not engines_run:
    status = "The full benchmark has NOT run yet. This file documents the harness and the smoke tests."
elif done and not failed and not not_run:
    status = "All steps of the run finished."
else:
    status = ("The run is PARTIAL (this file is regenerated as steps finish): " + ("still in progress or interrupted; " if not done else "") +
              (f"failed steps: {', '.join(failed)}; " if failed else "") +
              (f"steps not started because the time budget was exhausted: {', '.join(not_run)}" if not_run else ""))

caps = sorted(k for k, v in steps.items()
              if any(p.get("stopped_by_time_limit") for p in get(v, "result.passes", []) or []))
caps_text = ("Read passes cut short by the per-pass time cap (the table rows say how many reads completed): "
             + ", ".join(caps) + ".") if caps else "No read pass was cut short by a time cap."

machine = read("machine.txt").strip()
extra = open(note_path).read() if note_path else ""
rel = os.path.relpath(run, HERE)

report = f"""# storebench report: flat state store vs rippled's node-store layout

{WARN}
Status: locally verified, measured on ONE cloud VM with a virtual SSD. All numbers are
relative comparisons on that machine, not absolute performance claims. {status}

Run directory: `bench/storebench/{rel}` (machine-readable: `results.json`; exact
commands: `commands.txt`; log: `run.log`). Tables below are generated by
`scripts/report.py` from the JSON each benchmark process wrote.

## Question

Is the flat state design (`docs/design/FLAT_STATE.md`, `crates/xrpl-bonneville`) faster than
rippled's storage layout on real XRPL mainnet data, by how much, and at what RAM and disk cost?

## Short answer (ratios of two measured values, main configuration)

{headline}

{ram_line}

Verification:

{verif_text}

{extra}
## What was compared

| engine | storage layout | library |
|---|---|---|
| flat | objects stored once under their key in an append-only log; SHAMap hash tree in RAM as the index | `crates/xrpl-bonneville` |
| nudb | every SHAMap node (inner and leaf) is a node object keyed by its hash; payload = `serializeWithPrefix` bytes, wrapped as `EncodedBlob` and passed through rippled's `nodeobjectCompress` | real NuDB 2.0.9, Boost 1.91.0, LZ4 1.10.0; rippled's `codec.h`/`Varint.h` compiled unmodified |
| rocksdb | same node objects, `EncodedBlob` stored as is (rippled uses the codec only for NuDB), Snappy block compression | RocksDB 10.5.1, Snappy 1.1.10 |

NuDB parameters as in `NuDBFactory.cpp` and the shipped `cfg/xrpld-example.cfg`: key size 32,
block size 4096, load factor 0.5, appnum 1, burst size 32 MiB (rippled's `BurstSize` for
node_size "large", which rippled auto-selects on this 8-core / 15 GiB machine).

RocksDB: the current `cfg/xrpld-example.cfg` ships only a NuDB stanza, so the "defaults rippled
ships" for RocksDB are what the code fills in for `type=RocksDB` + `path`: `cache_mb` =
`HashNodeDbCache` (64 MiB at node_size large), `filter_bits=10`, Snappy, everything else RocksDB
defaults. The harness also has `--rocks-profile classic` (the stanza the example config carried
until it was removed: `open_files=2000 filter_bits=12 cache_mb=256 file_size_mb=8
file_size_mult=2`, upgraded by the backend to 8000 / 1024 MiB / 256 MiB); it was not part of this run
unless a table says so.

The SHAMap on top of the node store (`src/rtree.rs`) and the tree-node cache (`src/cache.rs`) were
written for this benchmark. They are a model of rippled, not rippled's code; see Caveats.

## Environment

```
{machine}
```

Shared machine: other processes (another build/test session, sync and indexing daemons) were
running. The 1-minute load average at the start of every step is recorded in `run.log`.

## Method

Dataset: full mainnet state at ledger {prep.get('base_seq', 108623000)} from Ripple's public Clio servers
(`ledger_data`), {f(prep.get('state_objects'), 0)} objects, plus the state diffs of the following
{ledgers} ledgers (`ledger` with `diff: true`). The dataset builder only marks the dataset READY
when the state root recomputed from `state.bin` equals the header's `account_hash`.
Header chain: {prep.get('header_chain_links_verified')} consecutive `parent_hash` links verified
against the `LWR\\0` hash of the previous header (first break: {prep.get('header_chain_first_break')}).

Workloads (one `storebench` process per step, engines strictly one after another):

- W1 bulk load. Baselines: streaming bottom-up build of the complete node set from the sorted
  input, leaves hashed in parallel, every node written through the backend in batches of 1,024
  (NuDB: one `insert` per node, as `storeBatch` does). Flat: `bulk_load`.
- W2 replay. Each ledger's changes are applied in key order and committed as one batch. Baselines:
  copy-on-write along each path with nodes fetched by hash through the tree-node cache, new nodes
  plus the ledger header object written as one batch (`rocksdb::WriteBatch`, default WriteOptions;
  NuDB inserts). Flat: `apply_ledger`. The harness stops at the first root that differs from the
  ledger's `account_hash`.
- W3 point reads of existing keys: 1,000,000 uniform (reservoir sample of the keys alive after the
  replay) and 1,000,000 hot (drawn from the replayed diffs, weighted by change count), 1 and 8
  threads. Each step is a new process: page cache dropped, engine opened, pass 1 (cold), then three
  warm passes over the same keys (the tables show the median warm pass and the range). After each drop the harness checks with `mincore` that no page of
  the database is left in the page cache.
- W4 100,000 `succ(key, limit)`: half random 256-bit positions without limit, half directory-style
  (existing key with the low 64 bits zeroed, limit = same prefix with the low 64 bits set).
- W5 20,000 nodes by `SHAMapNodeID` (depth 1..6 on the path of an existing key) at the latest ledger
  and 100 ledgers back, wire format; 20,000 by hash for nodes on the paths of keys changed in the
  last 100 ledgers. Baselines answer by hash straight from the node store, as rippled does.
- W6 new process: open, prove the latest root (baselines: ledger index -> header object ->
  root node, hashes checked; flat: `open()` verifies against its stored header), first read.
- W7 W3 uniform, 8 threads, under `systemd-run --user --scope -p MemoryMax=...`.

Fairness:

- RAM. The baselines' tree-node cache byte budget is the flat engine's measured
  `tree_ram_bytes + index_ram_bytes` after replay. A second configuration uses rippled's default
  `TreeCacheSize` for node_size large (4,194,304 nodes). RocksDB additionally has its own 64 MiB
  block cache and memtables; peak RSS is reported for every step so the real footprint is visible.
- Durability. One batch per ledger, no fsync per ledger for any engine: flat `SyncMode::Never`,
  RocksDB WAL without sync (rippled's default WriteOptions), and NuDB as it always works: inserts
  are buffered and NuDB's own commit thread writes and fsyncs about once a second or when the
  burst size is reached. That NuDB behaviour is not configurable and is what rippled runs with by
  default, so in this run NuDB is the only engine that fsyncs during W2. One final sync per
  engine is timed separately (flat `sync()`, RocksDB `FlushWAL(true)`, NuDB close and reopen).
- Device bytes written = `write_bytes` from `/proc/self/io` (whole process, including NuDB's commit
  thread and RocksDB's flush/compaction threads). Write amplification = device bytes / logical
  changed bytes, where logical = 32-byte key + new blob per changed object.
- The flat engine writes a tree checkpoint every 1,000 ledgers (its default). If the replayed range
  ends without one, the harness triggers one afterwards and reports its cost separately; it is part
  of the flat design's write cost and of its restart time.
- Same rustc and release profile for everything; the C++ libraries are built with -O2/-O3, no -march.

## Results

{tables}
{caps_text}

## How to read these numbers

- Cold passes are dominated by device reads. One flat `get` needs one read of the object log; the
  baselines need one or more node fetches per tree level not held in the tree-node cache, and one
  NuDB fetch is a key-file read plus a data-file read.
- Warm passes repeat the same keys (three times; the tables show the median pass and the range). For the baselines the nodes read in pass 1 are then in the
  tree-node cache, so a warm baseline read can be a pure in-memory walk, while a flat `get` always
  performs one positioned read of the log (served by the page cache). Where a baseline is faster
  than flat in a warm row, that is the reason; the flat engine has no object cache.
- W2 latency of the flat engine includes hashing on all cores (rayon); the baselines hash dirty
  nodes on one thread, as rippled's `flushDirty` does. The `flat (1thread)` row, when present, is
  the same replay with `RAYON_NUM_THREADS=1`. CPU seconds are listed next to wall time.
- W1 on NuDB is slow and writes many times the database size: every NuDB commit rewrites the
  touched 4 KiB buckets of the key file and logs their previous images first. rippled never bulk
  loads like this (it acquires ledgers node by node from peers), so W1 measures the store, not a
  rippled code path.
- W6: the baselines only need to fetch the root node; the flat engine must read its tree back from
  the checkpoint (and replay journal entries written after it) before it can serve anything.

## Caveats

1. One VM, one run per configuration, virtual SSD (QEMU disk), shared with other workloads. No
   repetition, so no confidence intervals: the spread visible in this report is p50/p99/max within a
   run, not run-to-run variance. Treat differences under roughly 1.5x as inconclusive.
2. Clio diffs, not transaction application. A diff holds the final value of every object a ledger
   changed. The engines therefore see one write per changed object per ledger, without the reads a
   transaction engine does while executing, and without intermediate versions.
3. The tree-node cache is a simulation. rippled's `TreeNodeCache` is a `TaggedCache` with a target
   size and an age, behind one mutex, and rippled also keeps fetched children linked inside their
   parent inner node for as long as the parent lives. The harness uses a 64-shard LRU with a strict
   byte budget and no child links, and stores inner nodes sparsely. That bounds memory exactly (the
   point of the equal-RAM comparison) but is not rippled's memory behaviour; a long-running rippled
   holds more of the tree in RAM than either cache configuration here.
4. The baseline tree code is a reimplementation of rippled's SHAMap algorithms in Rust, checked
   against `xrpl_shamap::SHAMap` (unit tests) and against mainnet `account_hash` values (this run),
   but its constant factors are not rippled's.
5. No history rotation: rippled's online_delete (rotating two backends, copying live nodes) and the
   flat engine's compaction were not exercised. Disk growth figures are for an append-only window.
6. Reads return the raw object bytes; no deserialisation into ledger entries on either side.
7. `node_by_hash` on the flat engine uses `HashIndexMode::Recent`: it can serve nodes created
   inside the retention window (256 ledgers), not arbitrary old nodes. The W5 by-hash requests were
   chosen inside that window on purpose; a rippled-layout store can serve any stored node by hash.
8. NuDB fsyncs during W2 and the other engines do not (see Durability). The headline W2 comparison
   therefore favours the engines that defer syncing.
9. The flat engine was integrated at the state its author handed off as API-ready; if it changes
   afterwards the numbers apply to the source state recorded in `xrpl-bonneville.sha256` in the run dir.

## Reproduction

See `README.md`. Every command of this run, in order, is in `{rel}/commands.txt`.
"""
with open(os.path.join(HERE, "REPORT.md"), "w") as out:
    out.write(report)
print(f"wrote {os.path.join(HERE, 'REPORT.md')}")

if summary_path:
    head = subprocess.run([sys.executable, os.path.join(HERE, "scripts", "headline.py"), run],
                          capture_output=True, text=True).stdout
    with open(summary_path, "w") as out:
        out.write(f"""# B-SUMMARY: storebench

{WARN}
Status: {status}

- Harness: bench/storebench (README.md, REPORT.md)
- Run directory: {run}
- results.json: {os.path.join(run, 'results.json')}
- Engines that ran: {', '.join(engines_run) or 'none'}
- Baseline tree-node cache budget: {cache_mb} MiB
- Failed steps: {failed or 'none'}
- Steps not started (time budget): {not_run or 'none'}
- {caps_text}

## Verification

{verif_text}

## Ratios (computed from two measured values each; main configuration)

{headline}

{ram_line}

## Headline numbers, copied verbatim from results.json (`step:path = value`)

```
{head}```
{extra}""")
    print(f"wrote {summary_path}")
