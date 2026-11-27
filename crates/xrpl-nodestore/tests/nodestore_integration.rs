//! Comprehensive integration, differential, concurrency, crash-recovery,
//! and closed-ledger snapshot tests for `xrpl-nodestore`.

use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;

use xrpl_shamap::{LedgerHeader, SHAMap, SHAMapError, SHAMapKind};

use xrpl_nodestore::{
    load_ledger, load_ledger_by_seq, load_shamap, save_ledger, save_ledger_with_base, save_shamap,
    FileNodeStore, FileNodeStoreConfig, MemoryNodeStore, NodeObject, NodeObjectType, NodeStore,
    NodeStoreError,
};

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

/// RAII temporary directory inside Cargo's target tmp directory (cleaned on drop).
struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(prefix: &str) -> Self {
        let base = PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        let id = NEXT_DIR_ID.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let path = base.join(format!("xrpl_nodestore_{prefix}_{pid}_{id}"));
        if path.exists() {
            let _ = fs::remove_dir_all(&path);
        }
        fs::create_dir_all(&path).expect("create test dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

/// Deterministic xorshift64 PRNG mirroring `rippled`'s `TestBase.h` predictable batches
/// (`kSeedValue = 50`, random 32B hashes, types in `{0, 1, 3, 4}`, sizes `1..=2000`).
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
fn test_predictable_batch_memory_and_file_parity_and_reopen() {
    let batch = create_predictable_batch(50, 2000);
    let order = shuffle_indices(batch.len(), 999);

    // 1. MemoryNodeStore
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

    // 2. FileNodeStore (store_batch + reopen + verify)
    let dir = TestDir::new("predictable_batch");
    {
        let file_store = FileNodeStore::open(dir.path()).unwrap();
        file_store.store_batch(&batch).unwrap();
        file_store.sync().unwrap();
        for &i in &order {
            let obj = &batch[i];
            assert_eq!(file_store.fetch(&obj.hash).unwrap().as_ref(), Some(obj));
        }
        assert_eq!(file_store.fetch(&[0xEE; 32]).unwrap(), None);
        let stats = file_store.verify().unwrap();
        assert_eq!(stats.record_count, batch.len() as u64);
    }

    // Reopen with cold cache and verify persistence across restart.
    let reopened = FileNodeStore::open(dir.path()).unwrap();
    assert_eq!(reopened.len().unwrap(), batch.len());
    for &i in &order {
        let obj = &batch[i];
        assert_eq!(reopened.fetch(&obj.hash).unwrap().as_ref(), Some(obj));
    }
    assert_eq!(reopened.verify().unwrap().record_count, batch.len() as u64);
}

#[test]
fn test_concurrent_store_and_fetch_threads() {
    for num_threads in [4usize, 8usize] {
        let per_thread = 100usize;
        let all_batches: Vec<Vec<NodeObject>> = (0..num_threads)
            .map(|t| create_predictable_batch(1000 + t as u64, per_thread))
            .collect();

        // MemoryNodeStore
        let mem = Arc::new(MemoryNodeStore::new());
        thread::scope(|s| {
            for batch in &all_batches {
                let store = Arc::clone(&mem);
                s.spawn(move || {
                    for obj in batch {
                        store.store(obj.clone()).unwrap();
                    }
                });
            }
        });
        thread::scope(|s| {
            for _ in 0..num_threads {
                let store = Arc::clone(&mem);
                let batches = &all_batches;
                s.spawn(move || {
                    for batch in batches {
                        for obj in batch {
                            assert_eq!(store.fetch(&obj.hash).unwrap().as_ref(), Some(obj));
                        }
                    }
                });
            }
        });

        // FileNodeStore
        let dir = TestDir::new("concurrent_file");
        let file_store = Arc::new(
            FileNodeStore::open_with_config(
                dir.path(),
                FileNodeStoreConfig {
                    cache_capacity: 64,
                    sync_on_write: false,
                },
            )
            .unwrap(),
        );
        thread::scope(|s| {
            for batch in &all_batches {
                let store = Arc::clone(&file_store);
                s.spawn(move || {
                    store.store_batch(&batch[..per_thread / 2]).unwrap();
                    for obj in &batch[per_thread / 2..] {
                        store.store(obj.clone()).unwrap();
                    }
                });
            }
        });
        file_store.sync().unwrap();

        thread::scope(|s| {
            for _ in 0..num_threads {
                let store = Arc::clone(&file_store);
                let batches = &all_batches;
                s.spawn(move || {
                    for batch in batches {
                        for obj in batch {
                            assert_eq!(store.fetch(&obj.hash).unwrap().as_ref(), Some(obj));
                        }
                    }
                });
            }
        });
        assert_eq!(
            file_store.verify().unwrap().record_count,
            (num_threads * per_thread) as u64
        );
    }
}

#[test]
fn test_idempotent_store_and_empty_payload_rejection() {
    let dir = TestDir::new("idempotent");
    let store = FileNodeStore::open(dir.path()).unwrap();

    let first = NodeObject::new(NodeObjectType::HotAccountNode, [0xAA; 32], vec![1, 2, 3, 4]);
    let duplicate = NodeObject::new(
        NodeObjectType::HotAccountNode,
        [0xAA; 32],
        vec![9, 9, 9, 9, 9],
    );
    let second = NodeObject::new(
        NodeObjectType::HotTransactionNode,
        [0xBB; 32],
        vec![5, 6, 7],
    );

    store
        .store_batch(&[first.clone(), duplicate.clone(), second.clone()])
        .unwrap();
    store.store(duplicate).unwrap();
    store.sync().unwrap();

    assert_eq!(store.len().unwrap(), 2);
    assert_eq!(store.verify().unwrap().record_count, 2);
    store.clear_cache().unwrap();
    assert_eq!(store.fetch(&[0xAA; 32]).unwrap(), Some(first));
    assert_eq!(store.fetch(&[0xBB; 32]).unwrap(), Some(second));

    let empty = NodeObject::new(NodeObjectType::HotUnknown, [0xCC; 32], vec![]);
    assert!(matches!(
        store.store(empty),
        Err(NodeStoreError::InvalidObject(_))
    ));
}

#[test]
fn test_file_store_lru_cache_hits_eviction_and_disabled() {
    // 1. Capacity = 0 disables caching
    let dir_zero = TestDir::new("cache_zero");
    let store_zero = FileNodeStore::open_with_config(
        dir_zero.path(),
        FileNodeStoreConfig {
            cache_capacity: 0,
            sync_on_write: false,
        },
    )
    .unwrap();
    let obj1 = NodeObject::new(NodeObjectType::HotAccountNode, [1; 32], vec![10, 20]);
    store_zero.store(obj1.clone()).unwrap();
    assert_eq!(store_zero.fetch(&[1; 32]).unwrap(), Some(obj1.clone()));
    assert_eq!(store_zero.fetch(&[1; 32]).unwrap(), Some(obj1));
    let stats = store_zero.cache_stats().unwrap();
    assert_eq!(stats.capacity, 0);
    assert_eq!(stats.len, 0);
    assert_eq!(stats.hits, 0);
    assert_eq!(stats.misses, 2);

    // 2. Capacity = 2 evicts LRU and re-reads from disk
    let dir_two = TestDir::new("cache_two");
    let store_two = FileNodeStore::open_with_config(
        dir_two.path(),
        FileNodeStoreConfig {
            cache_capacity: 2,
            sync_on_write: false,
        },
    )
    .unwrap();
    let a = NodeObject::new(NodeObjectType::HotAccountNode, [0xA1; 32], vec![1; 16]);
    let b = NodeObject::new(NodeObjectType::HotAccountNode, [0xB2; 32], vec![2; 16]);
    let c = NodeObject::new(NodeObjectType::HotAccountNode, [0xC3; 32], vec![3; 16]);
    store_two
        .store_batch(&[a.clone(), b.clone(), c.clone()])
        .unwrap();
    // Cache now holds [c, b] (a was evicted).
    assert_eq!(store_two.cache_stats().unwrap().len, 2);
    assert_eq!(store_two.fetch(&[0xC3; 32]).unwrap(), Some(c));
    assert_eq!(store_two.cache_stats().unwrap().hits, 1);
    // Fetching evicted `a` misses cache, loads from disk, and inserts into cache.
    assert_eq!(store_two.fetch(&[0xA1; 32]).unwrap(), Some(a));
    assert_eq!(store_two.cache_stats().unwrap().misses, 1);
    assert_eq!(store_two.cache_stats().unwrap().len, 2);
}

#[test]
fn test_crash_recovery_torn_tails_corrupt_index_and_unindexed_suffix() {
    let dir = TestDir::new("crash_recovery");
    let log_path = dir.path().join("nodes.log");
    let idx_path = dir.path().join("nodes.idx");

    let objs = create_predictable_batch(77, 10);
    let extra = NodeObject::new(NodeObjectType::HotAccountNode, [0x99; 32], vec![7; 32]);

    let valid_len_after_10: u64;
    {
        let store = FileNodeStore::open(dir.path()).unwrap();
        store.store_batch(&objs).unwrap();
        store.sync().unwrap();
        valid_len_after_10 = fs::metadata(&log_path).unwrap().len();
    }

    // Case A: Partial trailing bytes (1 byte, 10 bytes, 40 bytes) & corrupt trailing CRC
    for garbage in [
        vec![0xAB],
        vec![0xAB; 10],
        {
            // Valid 36-byte record header claiming blob_len=100, truncated after 4 bytes of blob.
            let mut v = vec![0x55; 32];
            v.extend_from_slice(&100u32.to_be_bytes());
            v.extend_from_slice(&[0x11; 4]);
            v
        },
        {
            // Full record length with bad CRC at the end.
            let bad_obj = NodeObject::new(NodeObjectType::HotUnknown, [0x77; 32], vec![1, 2, 3, 4]);
            let blob = bad_obj.encode_blob();
            let mut v = Vec::new();
            v.extend_from_slice(&bad_obj.hash);
            v.extend_from_slice(&(blob.len() as u32).to_be_bytes());
            v.extend_from_slice(&blob);
            v.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]); // bad CRC
            v
        },
    ] {
        {
            let mut f = OpenOptions::new().append(true).open(&log_path).unwrap();
            f.write_all(&garbage).unwrap();
            f.sync_data().unwrap();
        }
        let reopened = FileNodeStore::open(dir.path()).unwrap();
        assert_eq!(reopened.len().unwrap(), objs.len());
        assert_eq!(fs::metadata(&log_path).unwrap().len(), valid_len_after_10);
        for obj in &objs {
            assert_eq!(reopened.fetch(&obj.hash).unwrap().as_ref(), Some(obj));
        }
    }

    // Case B: Unindexed committed suffix (store without calling sync() -> drop -> reopen)
    {
        let store = FileNodeStore::open(dir.path()).unwrap();
        store.store(extra.clone()).unwrap();
        // Intentionally drop WITHOUT calling store.sync(), leaving indexed_log_end < log_len
    }
    {
        let reopened = FileNodeStore::open(dir.path()).unwrap();
        assert_eq!(reopened.len().unwrap(), objs.len() + 1);
        assert_eq!(reopened.fetch(&extra.hash).unwrap(), Some(extra.clone()));
    }

    // Case C: Deleted nodes.idx -> full rebuild from nodes.log
    fs::remove_file(&idx_path).unwrap();
    {
        let reopened = FileNodeStore::open(dir.path()).unwrap();
        assert_eq!(reopened.len().unwrap(), objs.len() + 1);
        assert_eq!(reopened.fetch(&extra.hash).unwrap(), Some(extra.clone()));
        assert!(idx_path.exists());
    }

    // Case D: Corrupt nodes.idx -> full rebuild from nodes.log
    fs::write(&idx_path, b"CORRUPT_INDEX_BYTES").unwrap();
    {
        let reopened = FileNodeStore::open(dir.path()).unwrap();
        assert_eq!(reopened.len().unwrap(), objs.len() + 1);
        assert_eq!(reopened.fetch(&extra.hash).unwrap(), Some(extra));
        assert_eq!(reopened.verify().unwrap().record_count, 11);
    }
}

#[test]
fn test_mid_file_bit_flip_detection_and_compaction() {
    let dir = TestDir::new("bitflip_and_compact");
    let log_path = dir.path().join("nodes.log");
    let idx_path = dir.path().join("nodes.idx");

    let batch = create_predictable_batch(123, 5);
    let mut header = LedgerHeader {
        ledger_seq: 7,
        drops: 100_000_000_000_000_000,
        close_time_resolution: 10,
        ..LedgerHeader::default()
    };
    header.update_hash();
    let ledger_obj = NodeObject::from_ledger_header(&header);

    {
        let store = FileNodeStore::open(dir.path()).unwrap();
        store.store_batch(&batch).unwrap();
        store.store(ledger_obj.clone()).unwrap();
        store.sync().unwrap();

        let compact_stats = store.compact().unwrap();
        assert_eq!(compact_stats.record_count, 6);
        assert_eq!(compact_stats.old_log_bytes, compact_stats.new_log_bytes);
        assert_eq!(
            store.fetch_ledger_hash_by_seq(7).unwrap(),
            Some(header.hash)
        );
    }

    // Simulate crash right after compact() removed nodes.idx and renamed nodes.log
    fs::remove_file(&idx_path).unwrap();
    {
        let reopened = FileNodeStore::open(dir.path()).unwrap();
        assert_eq!(reopened.len().unwrap(), 6);
        assert_eq!(
            reopened.fetch_ledger_hash_by_seq(7).unwrap(),
            Some(header.hash)
        );
        for obj in &batch {
            assert_eq!(reopened.fetch(&obj.hash).unwrap().as_ref(), Some(obj));
        }
    }

    // Flip 1 bit in the payload of the first record (at offset 16 header + 32 key + 4 len + 9 prefix + 1)
    {
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&log_path)
            .unwrap();
        let target_offset = 16 + 32 + 4 + 9;
        let mut byte = [0u8; 1];
        use std::io::Read;
        f.seek(SeekFrom::Start(target_offset)).unwrap();
        f.read_exact(&mut byte).unwrap();
        byte[0] ^= 0x01;
        f.seek(SeekFrom::Start(target_offset)).unwrap();
        f.write_all(&byte).unwrap();
        f.sync_data().unwrap();
    }

    let corrupted = FileNodeStore::open(dir.path()).unwrap();
    assert!(matches!(
        corrupted.fetch(&batch[0].hash),
        Err(NodeStoreError::DataCorrupt(_))
    ));
    assert!(matches!(
        corrupted.verify(),
        Err(NodeStoreError::DataCorrupt(_))
    ));
}

#[test]
fn test_canonical_vectors_and_genesis_ledger_snapshot() {
    // Verify canonical MLN\0 and SND\0 leaf hashes match SpecMiner §3.4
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

    // Genesis empty ledger roundtrip (seq = 1, empty state + empty tx, close_time = 0)
    let dir = TestDir::new("genesis_ledger");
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

    {
        let store = FileNodeStore::open(dir.path()).unwrap();
        let written = save_ledger(&store, &genesis, &empty_state, &empty_tx).unwrap();
        assert_eq!(written, 1); // Only HotLedger; 0 SHAMap nodes for empty trees
        store.sync().unwrap();
    }

    let reopened = FileNodeStore::open(dir.path()).unwrap();
    let loaded = load_ledger_by_seq(&reopened, 1).unwrap().unwrap();
    assert_eq!(loaded.header, genesis);
    assert!(loaded.state_map.is_empty());
    assert!(loaded.tx_map.is_empty());
    assert!(loaded.state_map.is_immutable());
    assert!(loaded.tx_map.is_immutable());
}

#[test]
fn test_five_ledger_incremental_progression_and_reload() {
    let dir = TestDir::new("five_ledgers");

    let mut state = SHAMap::new(SHAMapKind::State);
    // Insert >= 16 keys with distinct first nibbles so root has >= 12 branches (full wire/prefix inner),
    // plus deep-prefix keys forcing multi-level nibble splits.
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

    {
        let store = FileNodeStore::open(dir.path()).unwrap();
        let mut parent_hash = [0u8; 32];

        for seq in 1..=5u32 {
            // Mutate only 1-2 keys per ledger (except seq 3 where state is unchanged to test 0 delta!)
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
                // State unchanged, 1 tx + 1 root inner tx node + 1 ledger header = 3
                assert_eq!(inc_count, 3);
            }

            parent_hash = header.hash;
            saved_headers.push(header);
            saved_state_roots.push(state_snap.root_hash());
            saved_tx_roots.push(tx_snap.root_hash());
            prev_state = Some(state_snap);
        }
        store.sync().unwrap();
    }

    // Reopen FileNodeStore from disk and verify every single ledger 1..=5 by both hash and seq.
    let reopened = FileNodeStore::open(dir.path()).unwrap();
    assert!(load_ledger_by_seq(&reopened, 999).unwrap().is_none());
    assert!(load_ledger(&reopened, &[0xAB; 32]).unwrap().is_none());

    for idx in 0..5 {
        let header = &saved_headers[idx];
        let by_hash = load_ledger(&reopened, &header.hash).unwrap().unwrap();
        let by_seq = load_ledger_by_seq(&reopened, header.ledger_seq)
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

    // Verify seq 5 reflects deletion and seq 1 still has the original leaf
    let l1 = load_ledger_by_seq(&reopened, 1).unwrap().unwrap();
    let l5 = load_ledger_by_seq(&reopened, 5).unwrap().unwrap();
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

    // 1. Validation mismatches on save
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

    // 2. Missing child node on load
    let missing_store = MemoryNodeStore::new();
    missing_store
        .store(NodeObject::from_ledger_header(&header))
        .unwrap();
    assert!(matches!(
        load_ledger(&missing_store, &header.hash),
        Err(NodeStoreError::MissingNode { hash }) if hash == header.account_hash
    ));

    // 3. HotUnknown (0) is accepted for SHAMap inner/leaf nodes (NuDB v1 compatibility)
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

    // 4. Wrong NodeObjectType (e.g. HotLedger or HotTransactionNode for a State node)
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

    // 5. Wrong NodeObjectType for HotLedger itself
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

    // 6. Tampered node payload (hash mismatch)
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

    // 7. Empty State leaf payload caveat: save_shamap skips [0; 32], while loading a
    //    manually stored 0-byte MLN\0 leaf is rejected by DecodedNode::from_prefixed_bytes.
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

    // 8. HotTransaction (2) is rejected for SHAMap hydration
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

    // 9. SND\0 leaf disguised as HotAccountNode inside a State SHAMap is rejected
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
fn test_for_each_iteration_memory_and_file() {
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

    let dir = TestDir::new("for_each_file");
    let file_store = FileNodeStore::open(dir.path()).unwrap();
    file_store.store_batch(&batch).unwrap();
    let mut file_hashes = Vec::new();
    file_store
        .for_each(|obj| {
            file_hashes.push(obj.hash);
            file_hashes.len() < 5
        })
        .unwrap();
    assert_eq!(file_hashes.len(), 5);
    for (idx, h) in file_hashes.iter().enumerate() {
        assert_eq!(*h, batch[idx].hash);
    }
}

#[test]
fn test_concurrent_compact_sync_and_record_ledger_seq_no_lost_updates() {
    use std::sync::atomic::AtomicBool;
    use std::sync::Barrier;
    use std::time::Duration;

    let dir = TestDir::new("concurrent_compact_sync_seq");
    let store = Arc::new(
        FileNodeStore::open_with_config(
            dir.path(),
            FileNodeStoreConfig {
                cache_capacity: 64,
                sync_on_write: false,
            },
        )
        .unwrap(),
    );

    let batch = create_predictable_batch(2026, 200);
    store.store_batch(&batch).unwrap();
    store.sync().unwrap();

    let seq_hash = |seq: u32| -> [u8; 32] {
        let mut h = [0u8; 32];
        h[0..4].copy_from_slice(&seq.to_be_bytes());
        h[28..32].copy_from_slice(&(!seq).to_be_bytes());
        h
    };

    let total_seqs = 300u32;
    let done = AtomicBool::new(false);
    let barrier = Barrier::new(3);

    thread::scope(|s| {
        s.spawn(|| {
            barrier.wait();
            for seq in 1..=total_seqs {
                store.record_ledger_seq(seq, seq_hash(seq)).unwrap();
                if seq % 10 == 0 {
                    thread::yield_now();
                }
            }
            done.store(true, Ordering::Release);
        });

        s.spawn(|| {
            barrier.wait();
            let mut runs = 0usize;
            while !done.load(Ordering::Acquire) || runs < 3 {
                store.compact().unwrap();
                runs += 1;
                thread::sleep(Duration::from_millis(1));
            }
        });

        s.spawn(|| {
            barrier.wait();
            let mut runs = 0usize;
            while !done.load(Ordering::Acquire) || runs < 3 {
                store.sync().unwrap();
                runs += 1;
                thread::sleep(Duration::from_millis(1));
            }
        });
    });

    // Zero lost sequence entries in memory immediately after concurrent execution.
    for seq in 1..=total_seqs {
        assert_eq!(
            store.fetch_ledger_hash_by_seq(seq).unwrap(),
            Some(seq_hash(seq)),
            "lost seq {seq} in memory"
        );
    }

    // Flush any remaining dirty index state (would fail if sync() had cleared dirty_index early)
    // and verify full persistence after reopen.
    store.sync().unwrap();
    drop(store);

    let reopened = FileNodeStore::open(dir.path()).unwrap();
    for seq in 1..=total_seqs {
        assert_eq!(
            reopened.fetch_ledger_hash_by_seq(seq).unwrap(),
            Some(seq_hash(seq)),
            "lost seq {seq} on disk after reopen"
        );
    }
    assert_eq!(reopened.verify().unwrap().record_count, batch.len() as u64);
    for obj in &batch {
        assert_eq!(reopened.fetch(&obj.hash).unwrap().as_ref(), Some(obj));
    }
}

#[test]
fn test_fork_switch_same_seq_unsynced_reopen_preserves_latest() {
    let dir = TestDir::new("fork_switch_seq");
    let idx_path = dir.path().join("nodes.idx");

    let mut state1 = SHAMap::new(SHAMapKind::State);
    state1.insert(make_key(1, 1), vec![0x11; 20]).unwrap();
    let tx1 = SHAMap::new(SHAMapKind::TransactionWithMeta);
    let h1 = build_header(50, 100_000_000_000_000_000, [0xAA; 32], &state1, &tx1);

    let mut state2 = SHAMap::new(SHAMapKind::State);
    state2.insert(make_key(1, 1), vec![0x22; 20]).unwrap();
    let tx2 = SHAMap::new(SHAMapKind::TransactionWithMeta);
    let h2 = build_header(50, 99_999_999_999_999_990, [0xAA; 32], &state2, &tx2);
    assert_ne!(h1.hash, h2.hash);

    {
        let store = FileNodeStore::open(dir.path()).unwrap();
        save_ledger(&store, &h1, &state1, &tx1).unwrap();
        save_ledger(&store, &h2, &state2, &tx2).unwrap();
        // Intentionally do NOT call store.sync() before dropping.
        assert_eq!(store.fetch_ledger_hash_by_seq(50).unwrap(), Some(h2.hash));
    }

    // Reopen replays the un-synced log range and must retain the fork-switch winner (h2).
    {
        let reopened = FileNodeStore::open(dir.path()).unwrap();
        assert_eq!(
            reopened.fetch_ledger_hash_by_seq(50).unwrap(),
            Some(h2.hash)
        );
        let loaded = load_ledger_by_seq(&reopened, 50).unwrap().unwrap();
        assert_eq!(loaded.header, h2);
        assert_eq!(
            loaded.state_map.get(&make_key(1, 1)),
            Some([0x22; 20].as_slice())
        );
    }

    // Delete nodes.idx to force full log replay from offset 16 and verify h2 still wins.
    fs::remove_file(&idx_path).unwrap();
    let rebuilt = FileNodeStore::open(dir.path()).unwrap();
    assert_eq!(rebuilt.fetch_ledger_hash_by_seq(50).unwrap(), Some(h2.hash));
    assert_eq!(
        load_ledger_by_seq(&rebuilt, 50).unwrap().unwrap().header,
        h2
    );
}

#[test]
fn test_memory_and_file_parity_empty_payload_and_reentrant_for_each() {
    let valid = NodeObject::new(NodeObjectType::HotAccountNode, [0x10; 32], vec![1, 2, 3]);
    let empty = NodeObject::new(NodeObjectType::HotAccountNode, [0x20; 32], vec![]);

    let mem = MemoryNodeStore::new();
    assert!(matches!(
        mem.store(empty.clone()),
        Err(NodeStoreError::InvalidObject(_))
    ));
    assert!(matches!(
        mem.store_batch(&[valid.clone(), empty.clone()]),
        Err(NodeStoreError::InvalidObject(_))
    ));
    assert!(!mem.contains(&valid.hash).unwrap());
    mem.store(valid.clone()).unwrap();

    let extra_mem = NodeObject::new(NodeObjectType::HotTransactionNode, [0x30; 32], vec![9, 8]);
    mem.for_each(|_| {
        mem.store(extra_mem.clone()).unwrap();
        true
    })
    .unwrap();
    assert_eq!(mem.fetch(&extra_mem.hash).unwrap(), Some(extra_mem));

    let dir = TestDir::new("parity_for_each");
    let file = FileNodeStore::open(dir.path()).unwrap();
    assert!(matches!(
        file.store(empty.clone()),
        Err(NodeStoreError::InvalidObject(_))
    ));
    assert!(matches!(
        file.store_batch(&[valid.clone(), empty]),
        Err(NodeStoreError::InvalidObject(_))
    ));
    assert!(!file.contains(&valid.hash).unwrap());
    file.store(valid).unwrap();

    let extra_file = NodeObject::new(NodeObjectType::HotTransactionNode, [0x31; 32], vec![9, 8]);
    file.for_each(|_| {
        file.store(extra_file.clone()).unwrap();
        true
    })
    .unwrap();
    assert_eq!(file.fetch(&extra_file.hash).unwrap(), Some(extra_file));
}
