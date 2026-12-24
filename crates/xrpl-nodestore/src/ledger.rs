//! Closed-ledger snapshot persistence (`LedgerHeader` + `State` / `TransactionWithMeta` `SHAMap`s).

use xrpl_shamap::{
    compute_ledger_header_hash, select_branch, DecodedNode, LedgerHeader, SHAMap, SHAMapError,
    SHAMapKind,
};

use crate::error::NodeStoreError;
use crate::object::{NodeObject, NodeObjectType};
use crate::store::NodeStore;

/// Hydrated immutable closed-ledger snapshot loaded from a [`NodeStore`].
#[derive(Debug, Clone)]
pub struct LedgerSnapshot {
    /// Canonical `LedgerHeader` decoded from `HotLedger` (`LWR\0 || 118B`).
    pub header: LedgerHeader,
    /// Immutable account state `SHAMap` (`SHAMapKind::State`).
    pub state_map: SHAMap,
    /// Immutable transaction-with-metadata `SHAMap` (`SHAMapKind::TransactionWithMeta`).
    pub tx_map: SHAMap,
}

/// Persists all nodes of `map` (or only nodes differing from `base` when `base` is `Some`)
/// into `store`, returning the number of [`NodeObject`]s written.
///
/// Empty `State` leaves (`info.hash == [0u8; 32]`) are skipped because `DecodedNode`
/// rejects 0-byte leaf payloads and empty branches are represented by `[0u8; 32]`
/// in parent inner nodes.
pub fn save_shamap(
    store: &dyn NodeStore,
    map: &SHAMap,
    base: Option<&SHAMap>,
) -> Result<usize, NodeStoreError> {
    let mut batch = Vec::with_capacity(SAVE_BATCH_SIZE);
    let mut written = 0usize;
    store_shamap_objects_chunked(store, map, base, &mut batch, &mut written)?;
    if !batch.is_empty() {
        store.store_batch(&batch)?;
        written += batch.len();
    }
    Ok(written)
}

/// Hydrates an immutable [`SHAMap`] of `kind` rooted at `root_hash` from `store`.
///
/// If `root_hash == [0u8; 32]`, returns an immediately complete empty immutable [`SHAMap`]
/// without querying `store`.
///
/// Accepts the expected SHAMap node type (`HotAccountNode` for `State`,
/// `HotTransactionNode` for transaction trees) or `HotUnknown (0)` (matching
/// `rippled` NuDB v1 inner-node decompression), while rejecting unrelated types
/// such as `HotLedger`, `HotTransaction`, or cross-tree node types.
pub fn load_shamap(
    store: &dyn NodeStore,
    kind: SHAMapKind,
    root_hash: [u8; 32],
) -> Result<SHAMap, NodeStoreError> {
    load_shamap_with_base(store, kind, root_hash, None)
}

/// Hydrates an immutable [`SHAMap`] of `kind` rooted at `root_hash` from `store`,
/// CoW-sharing any unchanged subtrees already resident in `base` with zero disk reads
/// and loading missing top-level branches in parallel.
pub fn load_shamap_with_base(
    store: &dyn NodeStore,
    kind: SHAMapKind,
    root_hash: [u8; 32],
    base: Option<&SHAMap>,
) -> Result<SHAMap, NodeStoreError> {
    let expected_type = expected_node_object_type(kind);
    SHAMap::load_with_base(kind, root_hash, base, |hash| {
        let obj = store
            .fetch(hash)?
            .ok_or(NodeStoreError::MissingNode { hash: *hash })?;
        validate_shamap_object_type(obj.object_type, expected_type)?;
        Ok(DecodedNode::from_prefixed_bytes(&obj.data)?)
    })
}

/// Persists a full closed ledger (`state_map`, `tx_map`, and `HotLedger` header)
/// into `store`, returning the total number of [`NodeObject`]s submitted.
///
/// Tree nodes are always persisted *before* the `HotLedger` header and `seq -> hash`
/// mapping so a visible ledger header never points to unpersisted tree nodes.
pub fn save_ledger(
    store: &dyn NodeStore,
    header: &LedgerHeader,
    state_map: &SHAMap,
    tx_map: &SHAMap,
) -> Result<usize, NodeStoreError> {
    save_ledger_with_base(store, header, state_map, None, tx_map)
}

/// Incrementally persists a closed ledger into `store`, writing only `state_map`
/// nodes that differ from `prev_state_map` (via `SHAMap::visit_new_nodes`), plus
/// `tx_map` nodes and the `HotLedger` header.
/// Number of `NodeObject`s buffered per `store_batch` call during ledger persistence.
/// Streaming in bounded chunks keeps peak RAM overhead at a few MiB even on a
/// 10M-node initial Mainnet ledger instead of materializing the full tree in RAM.
const SAVE_BATCH_SIZE: usize = 4_096;

/// Persists a closed ledger and any SHAMap nodes differing from `prev_state_map`
/// into `store` in bounded chunks, returning the number of `NodeObject`s written.
pub fn save_ledger_with_base(
    store: &dyn NodeStore,
    header: &LedgerHeader,
    state_map: &SHAMap,
    prev_state_map: Option<&SHAMap>,
    tx_map: &SHAMap,
) -> Result<usize, NodeStoreError> {
    validate_ledger_header_and_maps(header, state_map, prev_state_map, tx_map)?;

    let mut batch = Vec::with_capacity(SAVE_BATCH_SIZE);
    let mut written = 0usize;
    store_shamap_objects_chunked(store, state_map, prev_state_map, &mut batch, &mut written)?;
    store_shamap_objects_chunked(store, tx_map, None, &mut batch, &mut written)?;
    batch.push(NodeObject::from_ledger_header(header));
    store.store_batch(&batch)?;
    written += batch.len();
    batch.clear();

    store.record_ledger_seq(header.ledger_seq, header.hash)?;

    Ok(written)
}

/// Persists only a closed ledger's `tx_map`, `HotLedger` header, and `seq -> hash`
/// mapping into `store` (skipping `state_map` nodes when account state is owned by
/// Bonneville `FlatState`), returning the number of [`NodeObject`]s written.
pub fn save_ledger_header_and_tx_map(
    store: &dyn NodeStore,
    header: &LedgerHeader,
    tx_map: &SHAMap,
) -> Result<usize, NodeStoreError> {
    let computed_hash = compute_ledger_header_hash(header);
    if header.hash != computed_hash {
        return Err(NodeStoreError::InvalidObject(format!(
            "LedgerHeader hash mismatch: header has {}, computed {}",
            hex::encode_upper(header.hash),
            hex::encode_upper(computed_hash)
        )));
    }
    if tx_map.kind() != SHAMapKind::TransactionWithMeta {
        return Err(NodeStoreError::InvalidObject(format!(
            "expected SHAMapKind::TransactionWithMeta for tx_map, got {:?}",
            tx_map.kind()
        )));
    }
    if !tx_map.is_complete() {
        return Err(NodeStoreError::InvalidObject(
            "cannot save incomplete tx_map".to_owned(),
        ));
    }
    let tx_root = tx_map.root_hash();
    if header.tx_hash != tx_root {
        return Err(NodeStoreError::InvalidObject(format!(
            "header tx_hash {} does not match tx_map root {}",
            hex::encode_upper(header.tx_hash),
            hex::encode_upper(tx_root)
        )));
    }

    let mut batch = Vec::with_capacity(SAVE_BATCH_SIZE);
    let mut written = 0usize;
    store_shamap_objects_chunked(store, tx_map, None, &mut batch, &mut written)?;
    batch.push(NodeObject::from_ledger_header(header));
    store.store_batch(&batch)?;
    written += batch.len();
    batch.clear();

    store.record_ledger_seq(header.ledger_seq, header.hash)?;

    Ok(written)
}

/// Loads only the verified `LedgerHeader` and `tx_map` for `ledger_hash` from `store`,
/// without touching `state_map` nodes (used when account state is loaded from Bonneville).
pub fn load_ledger_header_and_tx_map(
    store: &dyn NodeStore,
    ledger_hash: &[u8; 32],
) -> Result<Option<(LedgerHeader, SHAMap)>, NodeStoreError> {
    let Some(obj) = store.fetch(ledger_hash)? else {
        return Ok(None);
    };
    if obj.object_type != NodeObjectType::HotLedger {
        return Err(NodeStoreError::UnexpectedObjectType {
            expected: "HotLedger",
            actual: obj.object_type,
        });
    }

    let header = LedgerHeader::decode_prefixed(&obj.data, false)?;
    if header.hash != *ledger_hash {
        return Err(NodeStoreError::SHAMap(SHAMapError::HashMismatch {
            expected: *ledger_hash,
            actual: header.hash,
        }));
    }

    let tx_map = load_shamap(store, SHAMapKind::TransactionWithMeta, header.tx_hash)?;
    Ok(Some((header, tx_map)))
}

/// Loads a closed [`LedgerSnapshot`] by `ledger_hash`, returning `Ok(None)` if
/// the `HotLedger` object is not present in `store`.
///
/// Returns `Err` if the header is corrupt/wrong-type, or if any referenced node in
/// `state_map` or `tx_map` is missing, corrupt, wrong-type, or fails hash verification.
pub fn load_ledger(
    store: &dyn NodeStore,
    ledger_hash: &[u8; 32],
) -> Result<Option<LedgerSnapshot>, NodeStoreError> {
    load_ledger_with_base(store, ledger_hash, None)
}

/// Like [`load_ledger`], CoW-sharing unchanged `state_map` subtrees from `base_state`
/// so reloading a nearby ledger only fetches the few changed nodes from disk.
pub fn load_ledger_with_base(
    store: &dyn NodeStore,
    ledger_hash: &[u8; 32],
    base_state: Option<&SHAMap>,
) -> Result<Option<LedgerSnapshot>, NodeStoreError> {
    let Some(obj) = store.fetch(ledger_hash)? else {
        return Ok(None);
    };
    if obj.object_type != NodeObjectType::HotLedger {
        return Err(NodeStoreError::UnexpectedObjectType {
            expected: "HotLedger",
            actual: obj.object_type,
        });
    }

    let header = LedgerHeader::decode_prefixed(&obj.data, false)?;
    if header.hash != *ledger_hash {
        return Err(NodeStoreError::SHAMap(SHAMapError::HashMismatch {
            expected: *ledger_hash,
            actual: header.hash,
        }));
    }

    let state_map =
        load_shamap_with_base(store, SHAMapKind::State, header.account_hash, base_state)?;
    let tx_map = load_shamap(store, SHAMapKind::TransactionWithMeta, header.tx_hash)?;

    Ok(Some(LedgerSnapshot {
        header,
        state_map,
        tx_map,
    }))
}

/// Looks up a single leaf payload by `key` directly along its SHAMap path in `store`,
/// fetching only `O(depth)` nodes (~5–8 reads) instead of hydrating the full tree.
pub fn load_shamap_leaf(
    store: &dyn NodeStore,
    kind: SHAMapKind,
    root_hash: [u8; 32],
    key: &[u8; 32],
) -> Result<Option<Vec<u8>>, NodeStoreError> {
    if root_hash == [0u8; 32] {
        return Ok(None);
    }
    let expected_type = expected_node_object_type(kind);
    let mut cur_hash = root_hash;
    for depth in 0..=64u8 {
        let obj = store
            .fetch(&cur_hash)?
            .ok_or(NodeStoreError::MissingNode { hash: cur_hash })?;
        validate_shamap_object_type(obj.object_type, expected_type)?;
        let decoded = DecodedNode::from_prefixed_bytes(&obj.data)?;
        let actual_hash = decoded.hash();
        if actual_hash != cur_hash {
            return Err(NodeStoreError::SHAMap(SHAMapError::HashMismatch {
                expected: cur_hash,
                actual: actual_hash,
            }));
        }
        match decoded {
            DecodedNode::Leaf {
                kind: leaf_kind,
                key: leaf_key,
                data,
                ..
            } => {
                if leaf_kind != kind {
                    return Err(NodeStoreError::DataCorrupt(format!(
                        "SHAMap leaf kind mismatch: expected {kind:?}, got {leaf_kind:?}"
                    )));
                }
                return Ok((&leaf_key == key).then_some(data));
            }
            DecodedNode::Inner { child_hashes, .. } => {
                if depth == 64 {
                    return Err(NodeStoreError::DataCorrupt(
                        "SHAMap inner node at depth 64 exceeds MAX_DEPTH".to_owned(),
                    ));
                }
                let next_hash = child_hashes[select_branch(depth, key) as usize];
                if next_hash == [0u8; 32] {
                    return Ok(None);
                }
                cur_hash = next_hash;
            }
            DecodedNode::InnerV2 { .. } => {
                return Err(NodeStoreError::DataCorrupt(
                    "SHAMap v2 (INR\\0) inner node rejected in v1 ledger lookup".to_owned(),
                ));
            }
        }
    }
    Ok(None)
}

/// Loads a closed [`LedgerSnapshot`] by ledger sequence number using `store`'s
/// sequence index, returning `Ok(None)` if the sequence is unknown or absent.
pub fn load_ledger_by_seq(
    store: &dyn NodeStore,
    seq: u32,
) -> Result<Option<LedgerSnapshot>, NodeStoreError> {
    let Some(hash) = store.fetch_ledger_hash_by_seq(seq)? else {
        return Ok(None);
    };
    load_ledger(store, &hash)
}

fn validate_ledger_header_and_maps(
    header: &LedgerHeader,
    state_map: &SHAMap,
    prev_state_map: Option<&SHAMap>,
    tx_map: &SHAMap,
) -> Result<(), NodeStoreError> {
    let computed_hash = compute_ledger_header_hash(header);
    if header.hash != computed_hash {
        return Err(NodeStoreError::InvalidObject(format!(
            "LedgerHeader hash mismatch: header has {}, computed {}",
            hex::encode_upper(header.hash),
            hex::encode_upper(computed_hash)
        )));
    }
    if state_map.kind() != SHAMapKind::State {
        return Err(NodeStoreError::InvalidObject(format!(
            "expected SHAMapKind::State for state_map, got {:?}",
            state_map.kind()
        )));
    }
    if let Some(prev) = prev_state_map {
        if prev.kind() != SHAMapKind::State {
            return Err(NodeStoreError::InvalidObject(format!(
                "expected SHAMapKind::State for prev_state_map, got {:?}",
                prev.kind()
            )));
        }
    }
    if tx_map.kind() != SHAMapKind::TransactionWithMeta {
        return Err(NodeStoreError::InvalidObject(format!(
            "expected SHAMapKind::TransactionWithMeta for tx_map, got {:?}",
            tx_map.kind()
        )));
    }

    let state_root = state_map.root_hash();
    if header.account_hash != state_root {
        return Err(NodeStoreError::InvalidObject(format!(
            "LedgerHeader account_hash {} does not match state_map root {}",
            hex::encode_upper(header.account_hash),
            hex::encode_upper(state_root)
        )));
    }

    let tx_root = tx_map.root_hash();
    if header.tx_hash != tx_root {
        return Err(NodeStoreError::InvalidObject(format!(
            "LedgerHeader tx_hash {} does not match tx_map root {}",
            hex::encode_upper(header.tx_hash),
            hex::encode_upper(tx_root)
        )));
    }

    Ok(())
}

fn store_shamap_objects_chunked(
    store: &dyn NodeStore,
    map: &SHAMap,
    base: Option<&SHAMap>,
    batch: &mut Vec<NodeObject>,
    written: &mut usize,
) -> Result<(), NodeStoreError> {
    let kind = map.kind();
    let mut store_err: Option<NodeStoreError> = None;
    map.visit_new_nodes(base, |info| {
        if info.hash != [0u8; 32] {
            batch.push(NodeObject::from_shamap_node(kind, info));
            if batch.len() >= SAVE_BATCH_SIZE {
                match store.store_batch(batch) {
                    Ok(()) => {
                        *written += batch.len();
                        batch.clear();
                    }
                    Err(e) => {
                        store_err = Some(e);
                        return false;
                    }
                }
            }
        }
        true
    })?;
    if let Some(e) = store_err {
        return Err(e);
    }
    Ok(())
}

const fn expected_node_object_type(kind: SHAMapKind) -> NodeObjectType {
    match kind {
        SHAMapKind::State => NodeObjectType::HotAccountNode,
        SHAMapKind::TransactionNoMeta | SHAMapKind::TransactionWithMeta => {
            NodeObjectType::HotTransactionNode
        }
    }
}

fn validate_shamap_object_type(
    actual: NodeObjectType,
    expected: NodeObjectType,
) -> Result<(), NodeStoreError> {
    if actual == expected || actual == NodeObjectType::HotUnknown {
        return Ok(());
    }
    let expected_str = match expected {
        NodeObjectType::HotAccountNode => "HotAccountNode or HotUnknown",
        NodeObjectType::HotTransactionNode => "HotTransactionNode or HotUnknown",
        _ => "SHAMap node type",
    };
    Err(NodeStoreError::UnexpectedObjectType {
        expected: expected_str,
        actual,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memory::MemoryNodeStore;

    #[test]
    fn load_shamap_leaf_reads_depth_64_leaves_and_rejects_mismatched_leaf_kind() {
        let store = MemoryNodeStore::new();
        let mut map = SHAMap::new(SHAMapKind::State);

        // Two keys differing ONLY in the 64th (final) nibble force an inner node at depth 63
        // and leaves at depth 64 (MAX_DEPTH).
        let mut k1 = [0xAAu8; 32];
        let mut k2 = [0xAAu8; 32];
        k1[31] = 0xA0;
        k2[31] = 0xA1;
        let v1 = vec![0x11u8; 24];
        let v2 = vec![0x22u8; 24];
        map.insert(k1, v1.clone()).unwrap();
        map.insert(k2, v2.clone()).unwrap();
        map.set_immutable();

        save_shamap(&store, &map, None).unwrap();
        let root = map.root_hash();

        assert_eq!(
            load_shamap_leaf(&store, SHAMapKind::State, root, &k1).unwrap(),
            Some(v1)
        );
        assert_eq!(
            load_shamap_leaf(&store, SHAMapKind::State, root, &k2).unwrap(),
            Some(v2)
        );

        // A TransactionWithMeta leaf stored under HotUnknown must be rejected when
        // querying SHAMapKind::State via load_shamap_leaf.
        let mut tx_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
        let tx_key = [0x55u8; 32];
        tx_map.insert(tx_key, vec![0x33u8; 24]).unwrap();
        tx_map.set_immutable();
        let tx_root = tx_map.root_hash();
        tx_map
            .visit_new_nodes(None, |info| {
                store
                    .store(NodeObject::new(
                        NodeObjectType::HotUnknown,
                        info.hash,
                        info.prefixed_bytes,
                    ))
                    .unwrap();
                true
            })
            .unwrap();
        assert!(matches!(
            load_shamap_leaf(&store, SHAMapKind::State, tx_root, &tx_key),
            Err(NodeStoreError::DataCorrupt(_))
        ));
    }
}
