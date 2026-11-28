# Bonneville (`xrpl-bonneville`): design

Status: the crate is `xrpl-bonneville`. A local benchmark against NuDB and RocksDB has been run on one machine; it is not a proof about mainnet operation. Numbers in this note that are still marked "estimate" are not measurements.

Diagram: [xrpl-bonneville-architecture.html](xrpl-bonneville-architecture.html).

```mermaid
flowchart TB
  close[Validated ledger close]
  tree[RAM SHAMap index]
  log[Object log]
  journal[Ledger journal]
  ckpt[Tree checkpoint]
  peer[Peer request by node id or hash]

  close -->|changed objects, once| log
  close -->|undo pointers| journal
  close -->|rehash path| tree
  tree -->|every 1000 ledgers| ckpt
  peer -->|walk| tree
  tree -->|one read of the leaf| log
  ckpt -->|restart| tree
  journal -->|replay after checkpoint| tree
```

## Problem

`rippled` keeps ledger state in a 16-way Merkle radix tree (SHAMap) and stores every tree node, inner and leaf, in a content-addressed node store (NuDB or RocksDB) keyed by the node's hash. Reading one object means walking from the root by hash, one fetch per level (about 6 levels for mainnet's ~20.6M objects at ledger 108,623,000), minus whatever the tree-node cache holds. Changing one object writes a new leaf and a new copy of every inner node on its path, and the old copies stay on disk until history rotation.

## Idea

Keep the SHAMap for hashing and for the peer protocol; stop using it as the storage layout.

- Objects are stored once, flat, under their 32-byte ledger index.
- The tree lives in RAM as hashes plus object locations. It is the index.
- Only fully validated ledgers reach disk. Everything earlier lives in the existing in-memory views.

Externally nothing changes: same ledger hashes, same wire messages, same RPC results. Internally it is closer to Erigon/Reth (flat state tables plus a separately maintained trie) and Solana's AccountsDB (append-only account files plus an in-memory index).

## Goals

1. Bit-exact state hashing: the root equals `rippled`'s `account_hash` for every ledger.
2. One disk read per object lookup on the hot path; one record write per changed object.
3. Full peer-protocol participation: serve and acquire ledgers the way `rippled` peers expect.
4. Recent history with configurable retention (the `online_delete` equivalent) for RPC and peers.
5. Crash safety at validated-ledger granularity.

Non-goals for now: opening `rippled`'s NuDB/RocksDB files directly (an import tool can walk a `rippled` database from a validated root instead); full-history serving (Clio's job).

## On-disk layout

1. Object log: append-only segment files (`objects-NNNNNN.log`, default 256 MiB). Record = header (flags incl. tombstone, key 32 B, ledger seq u32, length u32) + blob + CRC32C. A delete is a tombstone record. Records are never modified in place.
2. Ledger journal: one entry per validated ledger: raw ledger header, the state root, where the ledger's records sit in the object log (so the log doubles as the redo log), and the undo list `(key, previous location | none)` for every key the ledger changed. Because the log is append-only the previous version is still on disk, so undo entries are pointers, not copies.
3. Tree checkpoint: periodic snapshot of the in-RAM tree (hashes and locations; keys stay in the log) at a validated ledger, so restart does not rescan the log. Tree nodes are shared between versions, so one snapshot of the node arena carries every retained ledger.

Commit order per validated ledger: append object records -> append journal entry -> fsync (policy configurable: per ledger, every N ledgers, or never for benchmarks that say so) -> publish the new root.

Restart: load the newest checkpoint, replay journal entries after it, verify the root against the stored header's `account_hash`. If the checkpoint is missing or bad, rebuild by scanning the log.

## In-memory tree

- Shape must be exactly `rippled`'s canonical SHAMap shape: an inner node exists at a nibble prefix if and only if at least two keys share that prefix; a leaf sits at the shallowest depth at which it is the only key with its prefix (chains of single-child inner nodes exist only while two or more keys still share the path; deletion pulls a lone leaf back up). Reference: `rippled` `SHAMap::addGiveItem`, `SHAMap::delItem`, `onlyBelow`.
- Hashing: leaf = `sha512Half(MLN\0 || blob || key)`; inner = `sha512Half(MIN\0 || 16 x 32-byte child hashes)` with zero hashes for empty branches. Use `xrpl_shamap::compute_leaf_hash(SHAMapKind::State, ..)` and `compute_inner_hash`.
- Leaf entry: leaf hash + object location (segment, offset, record length). The full key is in the log record, not in RAM. A read confirms it as part of its single log read. A commit has to read the record each changed key currently maps to, because without the stored key an update cannot be told apart from a new key that lands on the same leaf position (and a new key needs the old one to find where the two diverge). `succ` reads the candidate leaf's key.
- Inner node: own hash, 16-bit child bitmask, child references. Hashes are stored once per node.
- Versioning: nodes are immutable and shared between ledgers (path copying). Each retained ledger keeps its own root; unchanged subtrees are shared. Cost per retained ledger is roughly (changed objects x path length) new nodes.
- At ledger close only dirty paths are rehashed: for ~1,100 changed objects about 7,000 SHA-512 operations.
- Memory estimate for mainnet today (20.6M objects, roughly 7M inner nodes): 1.5-3 GB. Estimate only; the benchmark measures it.

## Compaction

A record version is dead when it was superseded or deleted in a ledger older than the retention window. Segment compaction copies live records forward and repoints the tree. It must never remove a version still reachable from a retained ledger root or journal entry.

Three consequences the implementation has to respect:

- Tombstones cannot simply be dropped once they leave the retention window. The rebuild-by-scan path picks the newest record per key, so a tombstone must stay until no older record of that key can still be on disk; otherwise a rebuild resurrects the deleted key. Each segment therefore records the newest ledger `X` for which it holds no record superseded at a ledger `<= X`, and a tombstone written at ledger `s` is dropped only when `s <= X` for every segment that remains.
- Compaction moves records that journal undo pointers refer to, so the retained journal entries are rewritten with the new locations (and the undo list of the oldest retained ledger, which points before the window, is discarded).
- The tree checkpoint holds record locations, so compaction writes a new checkpoint before it deletes the old segments.

## Network compatibility

| Surface | `rippled` behaviour | Flat store |
|---|---|---|
| Ledger hash | `LWR\0` header hash over header fields incl. `account_hash`, `transaction_hash` | unchanged; state root computed as above; tx tree rebuilt from stored tx+meta with `SND\0` leaves |
| `TMGetLedger` (`liBASE`, `liAS_NODE`, `liTX_NODE`, `liTS_CANDIDATE`) by `SHAMapNodeID` + `queryDepth` | main sync path between peers | walk the requested retained ledger's root in RAM; inner nodes in `rippled` wire format, leaves as `blob || key || type` read from the log; non-retained ledgers return nothing, like a pruned `rippled` |
| `TMGetObjectByHash` (`otSTATE_NODE`, `otTRANSACTION_NODE`, `otLEDGER`) | node store lookup by hash | RAM hash index over nodes created inside the retention window; optional full index of the current tree (more RAM) for operators who want to serve old unchanged nodes by hash; missing objects are omitted from the reply, which `rippled` already tolerates (it asks another peer) |
| Fetch packs (`otFETCH_PACK`) | nodes of ledger N+1 not in ledger N | diff of two retained roots; shared subtrees skipped |
| Acquiring a ledger (bootstrap, catch-up) | `InboundLedger` by node ID, verified against parent hashes | same: verify each node against its parent's child hash, write leaves to the log and inner hashes to RAM, finish when the root equals the validated header's `account_hash`; catch-up walks the new root and fetches only subtrees whose hash differs, so no global hash index is needed |
| Consensus, forks | open/closed ledgers in memory, validated ledgers persisted | open, candidate and closed-but-unvalidated ledgers stay as `xrpl-tx-engine` overlays on the flat state; only fully validated ledgers commit; the journal can rewind retained ledgers |
| `ReadView::read` / `exists` | SHAMap lookup | one log read located by the tree |
| `ReadView::succ` | SHAMap `upper_bound`; consensus-critical (BookTip order books, NFT pages, AccountDelete, invariants) | in-order successor in the tree, identical semantics: smallest key strictly greater than `key`, strictly less than `limit` |
| `ledger_data` paging | key-ordered, marker is a key | in-order tree iteration, same marker semantics |
| Historical RPC at `ledger_index` | any ledger in local history | any retained ledger via its root |
| `[node_db] online_delete`, `[ledger_history]`, `can_delete` | history rotation | retention window and compaction; new `type=flat` alongside the recognised `NuDB` / `RocksDB` names |

## Risks

- RAM grows with state size; the tree must stay affordable as mainnet grows (measured in the benchmark; a paged/mmapped tree is the fallback).
- Tree-shape mismatch with `rippled` silently forks the state hash. Guarded by checking the root against real mainnet `account_hash` for the base ledger and 1,000 consecutive replayed ledgers.
- Serving old unchanged nodes by hash needs the optional full hash index.
- Restart time depends on checkpoint frequency.

## Benchmark (see `bench/storebench/REPORT.md` when produced)

Real data: full mainnet state at ledger 108,623,000 (from Ripple's public full-history Clio servers, `ledger_data`) plus the per-ledger state diffs of the following 1,000 ledgers (`ledger` with `diff: true`). Compared: this design vs `rippled`'s layout (content-addressed SHAMap nodes with `rippled`'s node-object encoding) on real NuDB and on RocksDB with `rippled`'s options, at equal RAM budgets. Workloads: bulk load, 1,000-ledger replay with hash verification, point reads (cold and warm, 1 and 8 threads), successor scans, peer serving by node ID and by hash, restart.
