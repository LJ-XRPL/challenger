//! Integration, concurrency, and closed-ledger snapshot tests for `xrpl-nodestore`.

use std::sync::Arc;
use std::thread;

use xrpl_shamap::{LedgerHeader, SHAMap, SHAMapError, SHAMapKind};

use xrpl_nodestore::{
    load_ledger, load_ledger_by_seq, load_shamap, save_ledger, save_ledger_with_base, save_shamap,
    MemoryNodeStore, NodeObject, NodeObjectType, NodeStore, NodeStoreError,
};

struct PredictableRng {
    state: u64,
}

impl PredictableRng {
    fn new(seed: u64) -> Self {
        Self { state: seed }
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    fn fill_bytes(&mut self, out: &mut [u8]) {
        for chunk in out.chunks_mut(8) {
            let v = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&v[..chunk.len()]);
        }
    }
}

fn create_predictable_batch(seed: u64, count: usize) -> Vec<NodeObject> {
    let mut rng = PredictableRng::new(seed);
    let types = [
        NodeObjectType::HotUnknown,
        NodeObjectType::HotLedger,
        NodeObjectType::HotAccountNode,
        NodeObjectType::HotTransactionNode,
    ];
    let mut batch = Vec::with_capacity(count);
    for _ in 0..count {
        let mut hash = [0u8; 32];
        rng.fill_bytes(&mut hash);
        let ty = types[(rng.next_u64() as usize) % types.len()];
        let len = 1 + ((rng.next_u64() as usize) % 2000);
        let mut data = vec![0u8; len];
        rng.fill_bytes(&mut data);
        batch.push(NodeObject::new(ty, hash, data));
    }
    batch
}

fn shuffle_indices(len: usize, seed: u64) -> Vec<usize> {
    let mut rng = PredictableRng::new(seed);
    let mut idx: Vec<usize> = (0..len).collect();
    for i in (1..len).rev() {
        let j = (rng.next_u64() as usize) % (i + 1);
        idx.swap(i, j);
    }
    idx
}

fn make_key(tag: u8, id: u32) -> [u8; 32] {
    let mut key = [0u8; 32];
    key[0] = tag;
    key[28..32].copy_from_slice(&id.to_be_bytes());
    key
}

fn make_deep_prefix_key(prefix: u8, tail: u8) -> [u8; 32] {
    let mut key = [prefix; 32];
    key[31] = tail;
    key
}

fn build_header(
    seq: u32,
    drops: u64,
    parent_hash: [u8; 32],
    state_map: &SHAMap,
    tx_map: &SHAMap,
) -> LedgerHeader {
    let mut header = LedgerHeader {
        ledger_seq: seq,
        drops,
        parent_hash,
        tx_hash: tx_map.root_hash(),
        account_hash: state_map.root_hash(),
        parent_close_time: seq.saturating_sub(1) * 10,
        close_time: seq * 10,
        close_time_resolution: 10,
        close_flags: 0,
        hash: [0u8; 32],
        validated: false,
        accepted: false,
    };
    header.update_hash();
    header
}

#[test]
fn test_predictable_batch_memory_store() {
    let batch = create_predictable_batch(50, 2000);
    let order = shuffle_indices(batch.len(), 999);

    let mem = MemoryNodeStore::new();
    mem.store_batch(&batch).unwrap();
    for obj in &batch {
        assert_eq!(mem.fetch(&obj.hash).unwrap().as_ref(), Some(obj));
    }
    for &i in &order {
        let obj = &batch[i];
        assert_eq!(mem.fetch(&obj.hash).unwrap().as_ref(), Some(obj));
    }
    assert_eq!(mem.fetch(&[0xFF; 32]).unwrap(), None);
}

#[test]
fn test_concurrent_store_and_fetch_threads() {
    for num_threads in [4usize, 8usize] {
        let per_thread = 100usize;
        let all_batches: Vec<Vec<NodeObject>> = (0..num_threads)
            .map(|t| create_predictable_batch(1000 + t as u64, per_thread))
            .collect();

        let mem = Arc::new(MemoryNodeStore::new());
        thread::scope(|s| {
            for batch in &all_batches {
                let store = Arc::clone(&mem);
                s.spawn(move || {
                    for obj in batch {
                        store.store(obj.clone()).unwrap();
                        assert_eq!(store.fetch(&obj.hash).unwrap().as_ref(), Some(obj));
                    }
                });
            }
        });
        assert_eq!(mem.len().unwrap(), num_threads * per_thread);
    }
}

#[test]
fn test_canonical_vectors_and_genesis_ledger_snapshot() {
    let key =
        hex::decode("B92891FE4EF6CEE585FDC6FDA1E09EB4D386363158EC3321B8123E5A772C6CA8").unwrap();
    let key_arr: [u8; 32] = key.try_into().unwrap();
    let data = vec![0xAAu8; 16];

    let mut state = SHAMap::new(SHAMapKind::State);
    state.insert(key_arr, data.clone()).unwrap();
    let mut state_leaf_hash = [0u8; 32];
    state
        .visit_nodes(|info| {
            if info.node_type == xrpl_shamap::SHAMapNodeType::AccountState {
                state_leaf_hash = info.hash;
            }
            true
        })
        .unwrap();
    assert_eq!(
        hex::encode_upper(state_leaf_hash),
        "ECCDCBDC28C29B7697FD6834880E6632096FD1A40137B83A2CF25D70CDB7C6BF"
    );

    let mut tx = SHAMap::new(SHAMapKind::TransactionWithMeta);
    tx.insert(key_arr, data).unwrap();
    let mut tx_leaf_hash = [0u8; 32];
    tx.visit_nodes(|info| {
        if info.node_type == xrpl_shamap::SHAMapNodeType::TransactionMd {
            tx_leaf_hash = info.hash;
        }
        true
    })
    .unwrap();
    assert_eq!(
        hex::encode_upper(tx_leaf_hash),
        "5BFE6308482C779B81E4CBFB9114D75B651737D23958E06D3222E5620E2AB54F"
    );

    let empty_state = SHAMap::new(SHAMapKind::State);
    let empty_tx = SHAMap::new(SHAMapKind::TransactionWithMeta);
    let mut genesis = LedgerHeader {
        ledger_seq: 1,
        drops: 100_000_000_000_000_000,
        parent_hash: [0u8; 32],
        tx_hash: empty_tx.root_hash(),
        account_hash: empty_state.root_hash(),
        parent_close_time: 0,
        close_time: 0,
        close_time_resolution: 10,
        close_flags: 0,
        hash: [0u8; 32],
        validated: false,
        accepted: false,
    };
    genesis.update_hash();
    assert_eq!(
        hex::encode_upper(genesis.hash),
        "A6E882A1DCE662A38B1CC195D28B23B5BE3838C14E4EC1A8A05260FFFCFB911E"
    );

    let store = MemoryNodeStore::new();
    let written = save_ledger(&store, &genesis, &empty_state, &empty_tx).unwrap();
    assert_eq!(written, 1);

    let loaded = load_ledger_by_seq(&store, 1).unwrap().unwrap();
    assert_eq!(loaded.header, genesis);
    assert!(loaded.state_map.is_empty());
    assert!(loaded.tx_map.is_empty());
    assert!(loaded.state_map.is_immutable());
    assert!(loaded.tx_map.is_immutable());
}

#[test]
fn test_five_ledger_incremental_progression_and_reload() {
    let mut state = SHAMap::new(SHAMapKind::State);
    for b in 0..16u8 {
        let mut k = [0x10u8; 32];
        k[0] = b << 4;
        k[31] = b;
        state.insert(k, vec![0xA0 + b; 24]).unwrap();
    }
    state
        .insert(make_deep_prefix_key(0x55, 0x01), vec![0x11; 20])
        .unwrap();
    state
        .insert(make_deep_prefix_key(0x55, 0x02), vec![0x22; 20])
        .unwrap();

    let mut saved_headers = Vec::new();
    let mut saved_state_roots = Vec::new();
    let mut saved_tx_roots = Vec::new();
    let mut prev_state: Option<SHAMap> = None;

    let store = MemoryNodeStore::new();
    let mut parent_hash = [0u8; 32];

    for seq in 1..=5u32 {
        if seq == 2 {
            state
                .update(make_deep_prefix_key(0x55, 0x01), vec![0x99; 24])
                .unwrap();
        } else if seq == 4 {
            state.insert(make_key(0x70, seq), vec![0x44; 32]).unwrap();
        } else if seq == 5 {
            state.delete(&make_deep_prefix_key(0x55, 0x02));
        }

        let mut tx = SHAMap::new(SHAMapKind::TransactionWithMeta);
        if seq % 2 == 1 {
            tx.insert(make_key(0xC0, seq), vec![seq as u8; 40]).unwrap();
        }

        let state_snap = state.immutable_snapshot();
        let tx_snap = tx.immutable_snapshot();
        let header = build_header(
            seq,
            100_000_000_000_000_000 - u64::from(seq) * 10,
            parent_hash,
            &state_snap,
            &tx_snap,
        );

        let full_count = {
            let mem_tmp = MemoryNodeStore::new();
            save_ledger(&mem_tmp, &header, &state_snap, &tx_snap).unwrap()
        };
        let inc_count =
            save_ledger_with_base(&store, &header, &state_snap, prev_state.as_ref(), &tx_snap)
                .unwrap();

        if seq > 1 {
            assert!(
                inc_count < full_count,
                "seq {seq}: incremental ({inc_count}) should write fewer objects than full ({full_count})"
            );
        }
        if seq == 3 {
            assert_eq!(inc_count, 3);
        }

        parent_hash = header.hash;
        saved_headers.push(header);
        saved_state_roots.push(state_snap.root_hash());
        saved_tx_roots.push(tx_snap.root_hash());
        prev_state = Some(state_snap);
    }

    assert!(load_ledger_by_seq(&store, 999).unwrap().is_none());
    assert!(load_ledger(&store, &[0xAB; 32]).unwrap().is_none());

    for idx in 0..5 {
        let header = &saved_headers[idx];
        let by_hash = load_ledger(&store, &header.hash).unwrap().unwrap();
        let by_seq = load_ledger_by_seq(&store, header.ledger_seq)
            .unwrap()
            .unwrap();

        assert_eq!(by_hash.header, *header);
        assert_eq!(by_seq.header, *header);
        assert_eq!(by_hash.state_map.root_hash(), saved_state_roots[idx]);
        assert_eq!(by_hash.tx_map.root_hash(), saved_tx_roots[idx]);
        assert!(by_hash.state_map.is_immutable());
        assert!(by_hash.tx_map.is_immutable());
        assert!(by_hash.state_map.is_complete());
        assert!(by_hash.tx_map.is_complete());
    }

    let l1 = load_ledger_by_seq(&store, 1).unwrap().unwrap();
    let l5 = load_ledger_by_seq(&store, 5).unwrap().unwrap();
    assert_eq!(
        l1.state_map.get(&make_deep_prefix_key(0x55, 0x02)),
        Some([0x22; 20].as_slice())
    );
    assert_eq!(l5.state_map.get(&make_deep_prefix_key(0x55, 0x02)), None);
    assert_eq!(
        l5.state_map.get(&make_deep_prefix_key(0x55, 0x01)),
        Some([0x99; 24].as_slice())
    );
}

#[test]
fn test_ledger_persistence_negative_cases_and_hot_unknown() {
    let mem = MemoryNodeStore::new();
    let mut state = SHAMap::new(SHAMapKind::State);
    state.insert(make_key(1, 1), vec![0xAA; 16]).unwrap();
    let tx = SHAMap::new(SHAMapKind::TransactionWithMeta);
    let header = build_header(1, 100_000_000_000_000_000, [0; 32], &state, &tx);

    let mut bad_hash = header.clone();
    bad_hash.hash[0] ^= 0xFF;
    assert!(matches!(
        save_ledger(&mem, &bad_hash, &state, &tx),
        Err(NodeStoreError::InvalidObject(_))
    ));

    let mut wrong_account_hash = header.clone();
    wrong_account_hash.account_hash[0] ^= 0xFF;
    wrong_account_hash.update_hash();
    assert!(matches!(
        save_ledger(&mem, &wrong_account_hash, &state, &tx),
        Err(NodeStoreError::InvalidObject(_))
    ));

    let mut wrong_tx_hash = header.clone();
    wrong_tx_hash.tx_hash[0] ^= 0xFF;
    wrong_tx_hash.update_hash();
    assert!(matches!(
        save_ledger(&mem, &wrong_tx_hash, &state, &tx),
        Err(NodeStoreError::InvalidObject(_))
    ));

    let missing_store = MemoryNodeStore::new();
    missing_store
        .store(NodeObject::from_ledger_header(&header))
        .unwrap();
    assert!(matches!(
        load_ledger(&missing_store, &header.hash),
        Err(NodeStoreError::MissingNode { hash }) if hash == header.account_hash
    ));

    let hot_unknown_store = MemoryNodeStore::new();
    save_ledger(&hot_unknown_store, &header, &state, &tx).unwrap();
    let root_obj = hot_unknown_store
        .fetch(&header.account_hash)
        .unwrap()
        .unwrap();
    let unknown_root_store = MemoryNodeStore::new();
    unknown_root_store
        .store(NodeObject::from_ledger_header(&header))
        .unwrap();
    unknown_root_store
        .store(NodeObject::new(
            NodeObjectType::HotUnknown,
            root_obj.hash,
            root_obj.data.clone(),
        ))
        .unwrap();
    state
        .visit_nodes(|info| {
            if info.hash != header.account_hash {
                unknown_root_store
                    .store(NodeObject::from_shamap_node(SHAMapKind::State, info))
                    .unwrap();
            }
            true
        })
        .unwrap();
    let loaded = load_ledger(&unknown_root_store, &header.hash)
        .unwrap()
        .unwrap();
    assert_eq!(loaded.state_map.root_hash(), header.account_hash);

    let wrong_type_store = MemoryNodeStore::new();
    wrong_type_store
        .store(NodeObject::from_ledger_header(&header))
        .unwrap();
    wrong_type_store
        .store(NodeObject::new(
            NodeObjectType::HotTransactionNode,
            root_obj.hash,
            root_obj.data.clone(),
        ))
        .unwrap();
    assert!(matches!(
        load_ledger(&wrong_type_store, &header.hash),
        Err(NodeStoreError::UnexpectedObjectType {
            actual: NodeObjectType::HotTransactionNode,
            ..
        })
    ));

    let bad_ledger_type = MemoryNodeStore::new();
    bad_ledger_type
        .store(NodeObject::new(
            NodeObjectType::HotAccountNode,
            header.hash,
            header.encode_prefixed().to_vec(),
        ))
        .unwrap();
    assert!(matches!(
        load_ledger(&bad_ledger_type, &header.hash),
        Err(NodeStoreError::UnexpectedObjectType {
            actual: NodeObjectType::HotAccountNode,
            ..
        })
    ));

    let tampered_store = MemoryNodeStore::new();
    tampered_store
        .store(NodeObject::from_ledger_header(&header))
        .unwrap();
    let mut bad_data = root_obj.data.clone();
    bad_data[10] ^= 0xFF;
    tampered_store
        .store(NodeObject::new(
            NodeObjectType::HotAccountNode,
            root_obj.hash,
            bad_data,
        ))
        .unwrap();
    assert!(matches!(
        load_ledger(&tampered_store, &header.hash),
        Err(NodeStoreError::SHAMap(SHAMapError::HashMismatch { .. }))
    ));

    let mut empty_leaf_map = SHAMap::new(SHAMapKind::State);
    empty_leaf_map.insert(make_key(2, 1), vec![]).unwrap();
    assert_eq!(save_shamap(&mem, &empty_leaf_map, None).unwrap(), 0);

    let fake_hash = [0x55; 32];
    let mut bad_leaf_bytes = Vec::from(*b"MLN\0");
    bad_leaf_bytes.extend_from_slice(&make_key(3, 1));
    let child_hash = xrpl_shamap::compute_inner_hash(&{
        let mut children = [[0u8; 32]; 16];
        children[0] = fake_hash;
        children
    });
    let mut inner_bytes = Vec::from(*b"MIN\0");
    inner_bytes.extend_from_slice(&fake_hash);
    inner_bytes.extend_from_slice(&[0u8; 15 * 32]);

    let bad_leaf_store = MemoryNodeStore::new();
    bad_leaf_store
        .store(NodeObject::new(
            NodeObjectType::HotAccountNode,
            child_hash,
            inner_bytes,
        ))
        .unwrap();
    bad_leaf_store
        .store(NodeObject::new(
            NodeObjectType::HotAccountNode,
            fake_hash,
            bad_leaf_bytes,
        ))
        .unwrap();
    assert!(matches!(
        load_shamap(&bad_leaf_store, SHAMapKind::State, child_hash),
        Err(NodeStoreError::SHAMap(SHAMapError::InvalidPrefixedNode(_)))
    ));

    let tx_type_store = MemoryNodeStore::new();
    tx_type_store
        .store(NodeObject::new(
            NodeObjectType::HotTransaction,
            root_obj.hash,
            root_obj.data.clone(),
        ))
        .unwrap();
    assert!(matches!(
        load_shamap(&tx_type_store, SHAMapKind::State, root_obj.hash),
        Err(NodeStoreError::UnexpectedObjectType {
            actual: NodeObjectType::HotTransaction,
            ..
        })
    ));

    let tx_leaf_key = make_key(0, 99);
    let tx_leaf_data = vec![0xCDu8; 16];
    let mut snd_bytes = Vec::from(*b"SND\0");
    snd_bytes.extend_from_slice(&tx_leaf_data);
    snd_bytes.extend_from_slice(&tx_leaf_key);
    let snd_hash = xrpl_shamap::compute_leaf_hash(
        SHAMapKind::TransactionWithMeta,
        &tx_leaf_key,
        &tx_leaf_data,
    );
    let mismatched_root_hash = xrpl_shamap::compute_inner_hash(&{
        let mut children = [[0u8; 32]; 16];
        children[0] = snd_hash;
        children
    });
    let mut mismatched_inner = Vec::from(*b"MIN\0");
    mismatched_inner.extend_from_slice(&snd_hash);
    mismatched_inner.extend_from_slice(&[0u8; 15 * 32]);

    let cross_kind_store = MemoryNodeStore::new();
    cross_kind_store
        .store(NodeObject::new(
            NodeObjectType::HotAccountNode,
            mismatched_root_hash,
            mismatched_inner,
        ))
        .unwrap();
    cross_kind_store
        .store(NodeObject::new(
            NodeObjectType::HotAccountNode,
            snd_hash,
            snd_bytes,
        ))
        .unwrap();
    assert!(matches!(
        load_shamap(&cross_kind_store, SHAMapKind::State, mismatched_root_hash),
        Err(NodeStoreError::SHAMap(SHAMapError::InvalidState(_)))
    ));
}

#[test]
fn test_for_each_iteration_memory() {
    let batch = create_predictable_batch(555, 12);
    let mem = MemoryNodeStore::new();
    mem.store_batch(&batch).unwrap();

    let mut mem_seen = 0usize;
    mem.for_each(|_| {
        mem_seen += 1;
        true
    })
    .unwrap();
    assert_eq!(mem_seen, 12);
}
