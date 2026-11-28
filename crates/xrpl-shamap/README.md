# xrpl-shamap

`xrpl-shamap` is the 16-way radix Merkle tree used for XRPL account state and transactions, plus the canonical ledger header hash. Snapshots are copy-on-write. The crate also diffs trees, builds inclusion and exclusion proofs, and accepts partial trees during sync.

It is layer 2. It depends on `xrpl-crypto` and `xrpl-codec`. `xrpl-nodestore`, `xrpl-overlay`, `xrpl-consensus`, and `xrpl-tx-engine` depend on it. It does not store nodes on disk and it does not decide consensus.

## Modules

| File | Responsibility |
| --- | --- |
| `src/node_id.rs` | `SHAMapNodeID`, nibble select, depth cap 64 |
| `src/node.rs` | Leaf and inner hashes, wire types, `DecodedNode` |
| `src/map.rs` | `SHAMap` insert/get/delete, snapshots, visitors |
| `src/diff.rs` | `SHAMap::diff` / `try_diff` |
| `src/proof.rs` | `prove`, `verify_proof`, exclusion outcomes |
| `src/sync.rs` | Incomplete trees: missing nodes, `add_known_node_*` |
| `src/ledger_header.rs` | 118-byte header and `LWR\0` hash |
| `src/error.rs` | `SHAMapError` |
| `src/lib.rs` | Re-exports |

`src/diff.rs`, `src/proof.rs`, and `src/sync.rs` add methods on `SHAMap`. The types they export are listed in `src/lib.rs`.

## Public API

A map is one of `SHAMapKind::State`, `TransactionNoMeta`, or `TransactionWithMeta`. `SHAMap::new` starts empty and mutable. `snapshot` is a mutable copy that shares unchanged nodes. `immutable_snapshot` and `set_immutable` reject later writes with `SHAMapError::Immutable`.

```rust,ignore
use xrpl_shamap::{compute_leaf_hash, SHAMap, SHAMapKind};

let mut map = SHAMap::new(SHAMapKind::State);
let key = [0x11; 32];
let item = b"account-state-item".to_vec();
map.insert(key, item.clone())?;

let expected = compute_leaf_hash(SHAMapKind::State, &key, &item);
assert_ne!(map.root_hash(), [0u8; 32]);

let frozen = map.immutable_snapshot();
assert_eq!(frozen.get(&key), Some(item.as_slice()));
assert!(frozen.try_delete(&key).is_err());

let root = map.root_hash();
let proof = map.prove(&key)?;
assert!(proof.verify(&root)?.is_some());
```

`insert` fails on a duplicate key. `update` fails if the key is absent. `upsert` / `put` insert or replace and report whether the key was new. `insert_tx` hashes the item as a transaction ID and uses that as the key (`TransactionNoMeta`). `delete` returns `false` if the key was absent; `try_delete` returns `Result<bool, _>` and surfaces immutability.

`visit_nodes` walks every node. `visit_new_nodes(Some(base))` walks nodes whose hash differs from `base`, which is what the node store uses for incremental writes. `diff` classifies keys as `Added`, `Modified`, or `Deleted` (`SHAMapDiffItem`).

Sync: `SHAMap::new_syncing(kind, root_hash)` is incomplete until `add_root_node_wire` / `add_root_node_prefixed` and `add_known_node_*` fill `missing_nodes`. A zero root is an empty complete tree. `get_node_fat` is the reply helper (node id, wire bytes, depth, optional fat leaves).

Proofs: `prove` returns a `SHAMapProof` whose `path` runs terminal-to-root. `verify` against the root returns the leaf bytes on inclusion and `Ok(None)` on a valid exclusion. `verify_proof` is the boolean form of a raw path. Outcomes are `Included`, `ExcludedEmptyBranch`, and `ExcludedDivergentLeaf`.

## XRPL rules encoded here

Fan-out is 16 (`BRANCH_FACTOR`). A key is 32 bytes, so maximum depth is 64 nibbles (`MAX_DEPTH`). `select_branch(depth, key)` is the nibble at that depth. `SHAMapNodeID` is 33 bytes on the wire: `id[32] || depth`.

Leaf hash (`compute_leaf_hash`):

| Kind | Prefix | Formula |
| --- | --- | --- |
| `State` | `MLN\0` | `[0; 32]` if `data` is empty, else `sha512_half(MLN\0 \|\| data \|\| key)` |
| `TransactionNoMeta` | `TXN\0` | `sha512_half(TXN\0 \|\| data)` — key is not appended |
| `TransactionWithMeta` | `SND\0` | `sha512_half(SND\0 \|\| data \|\| key)` |

Inner hash (`compute_inner_hash`) is `sha512_half(MIN\0 || 16 child hashes)`, 516 bytes of input after the prefix, or `[0; 32]` if every child is zero. That is the hash stored in parents and in ledger roots. `compute_inner_hash_v2` is `INR\0 || u16be bitmask || non-empty children`. It is available for callers that need the v2 form. Canonical ledger and state roots use `MIN\0`.

Wire type bytes (`src/node.rs`): transaction leaf `0`, account-state leaf `1`, full inner `2`, compressed inner `3`, transaction-with-metadata leaf `4`. An inner node uses the compressed form when fewer than 12 branches are occupied (`FULL_INNER_WIRE_THRESHOLD`). `MIN_WIRE_ITEM_BYTES` (12) is the strict wire and node-store leaf floor (`from_wire_bytes_strict` / `from_prefixed_bytes_strict`).

Node-store prefixed bytes on a `SHAMapNodeInfo` start with `MIN\0`, `MLN\0`, `TXN\0`, or `SND\0`, not with the 9-byte `NodeObject` header. The node store adds that header.

**Ledger header** (`src/ledger_header.rs`). The hashed body is 118 bytes, big-endian:

| Offset | Field |
| --- | --- |
| 0 | `ledger_seq` u32 |
| 4 | `drops` u64 |
| 12 | `parent_hash` 32 |
| 44 | `tx_hash` 32 |
| 76 | `account_hash` 32 |
| 108 | `parent_close_time` u32 |
| 112 | `close_time` u32 |
| 116 | `close_time_resolution` u8 |
| 117 | `close_flags` u8 |

`compute_ledger_header_hash` is `sha512_half(LWR\0 || body)`. `encode_prefixed` is those 122 bytes. `encode_raw(true)` appends the 32-byte hash (150 bytes, `LEDGER_HEADER_HASHED_LEN`). `close_flags & LCF_NO_CONSENSUS_TIME` (`0x01`) means close time was not agreed; `close_agree` is the inverse. `validated` and `accepted` are not in the hashed body.

An empty state leaf is not a stored node. Its hash is the zero hash, and parents record a zero child. Deleting the last item under an inner node collapses that path (covered by `tests/rippled_vectors.rs`).

## Tests

`tests/rippled_vectors.rs` checks `Send + Sync`, cumulative key hashes against `rippled` insert/delete sequences, the three leaf-hash formulas and `insert_tx`, ledger-header codecs, collapse-only-when-a-single-leaf, depth-64 fan-out and proofs, copy-on-write isolation, proof forgeries and exclusion proofs, syncing reconstruction from wire and prefixed bytes, compressed versus full inner encoding and the v2 hash, and cached-hash invalidation. `src/ledger_header.rs` also has a genesis-header unit test for the empty-tree header (sequence 1, `10^17` drops, resolution 10).

## Limits

- Mutating an immutable or syncing map is `SHAMapError::Immutable` or `InvalidState`. Finish sync and only then treat the tree as a normal map (`set_immutable` is what `load_shamap` does).
- `get` on a syncing map can return `MissingNode` if a child hash has not been loaded. `missing_nodes` is the list to fetch.
- `compute_inner_hash_v2` does not replace `compute_inner_hash` in `root_hash`. Mixing them will not match a ledger header.
- This crate does not speak `TMGetLedger`. It only records which node IDs are missing and accepts the bytes a caller supplies.
- Proof verification checks the path against the root hash. It does not fetch missing nodes.
