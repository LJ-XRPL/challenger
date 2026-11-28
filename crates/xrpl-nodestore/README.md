# xrpl-nodestore

`xrpl-nodestore` stores content-addressed XRPL node objects and can save or load a closed ledger (header plus state tree plus transaction-with-metadata tree). The 9-byte object prefix matches `rippled`'s `NodeObject` header. The disk backend is an append-only log with a CRC-32 index, not a NuDB or RocksDB volume.

It is a layer-3 crate. It depends on `xrpl-crypto` and `xrpl-shamap` (`crates/xrpl-nodestore/Cargo.toml`). It does not depend on `xrpl-codec` directly, and it does not depend on overlay, consensus, or the transaction engine. `xrpl-validator` is the crate that calls `save_ledger_with_base` on close.

## Modules

| File | Responsibility |
| --- | --- |
| `src/object.rs` | `NodeObjectType` (`0..=4`), 9-byte prefix codec |
| `src/store.rs` | `NodeStore` trait, sequence index hooks |
| `src/memory.rs` | `MemoryNodeStore` |
| `src/file.rs` | `FileNodeStore`, crash recovery, compaction, LRU cache |
| `src/cache.rs` | `LruCache`, `CacheStats` |
| `src/crc32.rs` | IEEE CRC-32 (`0xEDB88320`) |
| `src/ledger.rs` | `save_ledger`, `load_ledger`, `LedgerSnapshot` |
| `src/error.rs` | `NodeStoreError` |
| `src/lib.rs` | Re-exports |

## Public API

`NodeStore` is `Send + Sync`. `fetch` returns `Ok(None)` when the key is absent. `store` and `store_batch` are idempotent: the first write of a key wins. `sync` flushes durable state; the memory backend's default is a no-op. `fetch_ledger_hash_by_seq` / `record_ledger_seq` are how ledger sequence maps to a header hash. The trait defaults return "not found" and ignore records; both backends override them.

```rust,ignore
use xrpl_nodestore::{MemoryNodeStore, NodeObject, NodeObjectType, NodeStore};

let store = MemoryNodeStore::new();
let obj = NodeObject::new(NodeObjectType::HotAccountNode, [0xAB; 32], vec![1, 2, 3, 4]);
store.store(obj.clone())?;

let fetched = store.fetch(&[0xAB; 32])?.expect("present");
assert_eq!(fetched.data, obj.data);

let blob = obj.encode_blob();
assert_eq!(blob.len(), 9 + 4);
assert_eq!(&blob[..9], &[0, 0, 0, 0, 0, 0, 0, 0, 3]);
let round = NodeObject::decode_blob([0xAB; 32], &blob)?;
assert_eq!(round, obj);
```

`FileNodeStore::open(dir)` creates `nodes.log` and `nodes.idx` with `FileNodeStoreConfig::default` (cache capacity 16_384, `sync_on_write: true`). `open_with_config` overrides that. `verify` walks the log. `compact` rewrites unique records. `for_each` visits decoded objects and stops if the visitor returns `false`.

Ledger helpers take `&dyn NodeStore`:

- `save_shamap` / `load_shamap` persist one tree. A zero root loads as an empty immutable map and does not touch the store.
- `save_ledger` writes both trees and the header. `save_ledger_with_base` writes only state nodes that `visit_new_nodes` reports as new relative to `prev_state_map`, then the full transaction tree, then the header.
- `load_ledger` returns `Ok(None)` if the hash is absent, and `Err` if the header or any referenced node is the wrong type, truncated, or fails its hash check. `load_ledger_by_seq` uses the sequence index.

`NodeObject::from_ledger_header` and `from_shamap_node` are the constructors those helpers use.

## XRPL rules encoded here

**9-byte prefix** (`NODE_OBJECT_PREFIX_LEN`). `encode_blob` writes eight `0x00` bytes, then the type byte, then the payload. `decode_blob` ignores bytes `0..8` (legacy unused sequence slot), requires a type in `0..=4`, and rejects an empty payload (length 9 or shorter).

| `NodeObjectType` | Byte | Role |
| --- | --- | --- |
| `HotUnknown` | 0 | Accepted when loading a SHAMap node (NuDB v1 inner-node decompression) |
| `HotLedger` | 1 | 122-byte `LWR\0 \|\| 118-byte header` |
| `HotTransaction` | 2 | Legacy `hotTRANSACTION`. Encodable. Ledger save never emits it |
| `HotAccountNode` | 3 | State-tree node (`MLN\0` / `MIN\0` payload) |
| `HotTransactionNode` | 4 | Tx-tree node (`SND\0` / `MIN\0`, or `TXN\0` for a no-metadata tree) |

`load_shamap` accepts the expected type or `HotUnknown`, and rejects `HotLedger`, `HotTransaction`, and a cross-tree type (`src/ledger.rs`).

The object key is caller-supplied. This crate does not recompute `sha512_half` inside `NodeObject`. `save_ledger_with_base` checks that `header.hash` matches `compute_ledger_header_hash`, that `account_hash` matches the state root, and that `tx_hash` matches the transaction-tree root, before any write. Tree nodes are stored before the header and the sequence index, so a visible header does not point at missing nodes.

Empty state leaves (`hash == [0; 32]`) are skipped. They are represented as a zero child hash in the parent.

**Disk record** (`src/file.rs`). Log magic is `XRPLNSL1`, version 1, 16-byte header. Each record is `key[32] || blob_len_be[4] || blob || crc32_be[4]`. The CRC covers the key, the length, and the blob (IEEE polynomial `0xEDB88320`, `src/crc32.rs`). Maximum blob length is 128 MiB. On open, a torn or CRC-bad tail is truncated and the index is rebuilt from the last good offset. The index file magic is `XRPLNSI1`: header (magic, version, indexed log end, entry count, sequence count), then 44-byte key entries and 36-byte sequence entries, then a CRC-32. It is replaced by writing `nodes.idx.tmp` and renaming.

A later `HotLedger` for the same sequence updates the sequence index (`seq_index.insert` on replay). Object keys themselves are first-write-wins.

## Tests

`tests/nodestore_integration.rs` covers memory/file parity and reopen, concurrent store and fetch, idempotent store and empty-payload rejection, LRU hits, eviction, and a disabled cache, torn-tail and corrupt-index recovery, mid-file bit-flip detection and compaction, canonical blob vectors and a genesis header snapshot, a five-ledger incremental save/reload, negative cases and `HotUnknown`, `for_each`, concurrent compact with sequence updates, and a same-sequence fork switch. `src/object.rs` unit-tests the type byte, the legacy non-zero prefix, and the empty-tree ledger header object (`LWR\0`, type byte 1, 131-byte blob).

## Limits

- Not a NuDB or RocksDB backend. A directory named `db/nudb` in the validator still contains `nodes.log` and `nodes.idx` in this format. Do not point `rippled` at it or the reverse.
- Type `2` (`HotTransaction`) round-trips here. Current `rippled` rejects that discriminant. Nothing in `save_ledger` writes it.
- `NodeObject` will store a key that is not the hash of `data`. Ledger load checks hashes; a raw `store` call does not.
- First write wins. A second `store` of the same key does not replace the payload. Sequence-index updates are separate and can move a sequence to a different header hash.
- `cache_capacity: 0` disables the read cache. `sync_on_write: false` skips `sync_data` after each append; crash recovery still truncates a torn tail, but a crash can drop the last unsynced records.
- Compaction is explicit (`FileNodeStore::compact`). The validator close path does not call it.
