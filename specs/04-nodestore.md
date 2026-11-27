# Spec 04: `xrpl-nodestore` (`crates/xrpl-nodestore`)

## Objective
Provide content-addressable persistence for XRPL `NodeObject` blobs (keyed by 256-bit SHA-512Half digest) compatible with `rippled`'s 9-byte NodeObject header layout, supporting both in-memory caching and disk-backed database storage.

## Reference C++ `rippled` Files
- `include/xrpl/nodestore/NodeObject.h`
- `src/xrpld/nodestore/backend/NuDBFactory.cpp` & `RocksDBFactory.cpp`

## Requirements
1. **`NodeObjectType` (`u8` / `u32`)**:
   - `HotUnknown = 0`
   - `HotLedger = 1` (`hotLEDGER`)
   - `HotTransaction = 2` (`hotTRANSACTION`)
   - `HotAccountNode = 3` (`hotACCOUNT_NODE`)
   - `HotTransactionNode = 4` (`hotTRANSACTION_NODE`)
2. **Canonical 9-Byte Prefix Wire/Disk Format**:
   - `rippled` prepends 9 bytes to every `NodeObject` payload before storing in NuDB/RocksDB:
     - Bytes `0..8`: `0x00` (8 zero bytes, legacy unused ledger seq slot)
     - Byte `8`: `NodeObjectType as u8`
     - Bytes `9..`: raw node payload bytes.
   - Implement `NodeObject::encode_blob(&self) -> Vec<u8>` and `NodeObject::decode_blob(hash: [u8; 32], bytes: &[u8]) -> Result<NodeObject, _>`.
3. **`NodeStore` Trait & Backends**:
   - `fetch(&self, hash: &[u8; 32]) -> Result<Option<NodeObject>, NodeStoreError>`
   - `store(&self, obj: NodeObject) -> Result<(), NodeStoreError>`
   - `store_batch(&self, objs: &[NodeObject]) -> Result<(), NodeStoreError>`
   - Implement:
     - `MemoryNodeStore` (thread-safe `RwLock<HashMap<[u8; 32], NodeObject>>` + ledger seq index `HashMap<u32, [u8; 32]>`)
     - `FileNodeStore` (append-only binary log + index file on disk with crash-safe atomic flush and LRU read cache).
4. **Ledger Snapshot Persistence**:
   - Helper methods to persist and reload an entire closed ledger (`LedgerHeader` + `SHAMap` state & tx trees) into/from any `NodeStore`.
