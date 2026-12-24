//! Shared helpers for the integration tests.
#![allow(dead_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use rand::rngs::StdRng;
use rand::{Rng, RngCore};
use xrpl_bonneville::{FlatState, FlatStateConfig, Hash, HashIndexMode, Key, NodeId, SyncMode};
use xrpl_shamap::{DecodedNode, LedgerHeader, SHAMap, SHAMapKind};

/// The reference model of a ledger state.
pub type Model = BTreeMap<Key, Vec<u8>>;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A unique scratch directory, removed on drop.
pub struct TempDir(PathBuf);

impl TempDir {
    pub fn new(tag: &str) -> Self {
        let n = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "xrpl-bonneville-test-{tag}-{}-{n}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    /// A sub-directory path (not created).
    pub fn join(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Test configuration: no fsync, small segments so rolling and compaction are exercised.
pub fn test_cfg(dir: impl Into<PathBuf>) -> FlatStateConfig {
    let mut cfg = FlatStateConfig::new(dir);
    cfg.sync = SyncMode::Never;
    cfg.segment_bytes = 64 << 10;
    cfg.hash_index = HashIndexMode::Recent;
    cfg.checkpoint_every = 0;
    cfg.retention = 16;
    cfg
}

/// A raw 118-byte `rippled` ledger header carrying `seq` and `account_hash`.
pub fn header(seq: u32, account_hash: Hash) -> Vec<u8> {
    LedgerHeader {
        ledger_seq: seq,
        drops: 99_986_000_000_000_000,
        parent_hash: [seq as u8; 32],
        tx_hash: [0x77; 32],
        account_hash,
        parent_close_time: 800_000_000 + seq,
        close_time: 800_000_003 + seq,
        close_time_resolution: 10,
        close_flags: 0,
        ..LedgerHeader::default()
    }
    .encode_raw(false)
}

/// Root of a fresh `xrpl_shamap::SHAMap` holding exactly `model`.
pub fn shamap_of(model: &Model) -> SHAMap {
    let mut map = SHAMap::new(SHAMapKind::State);
    for (k, v) in model {
        map.insert(*k, v.clone())
            .expect("insert into reference SHAMap");
    }
    map
}

pub fn shamap_root(model: &Model) -> Hash {
    shamap_of(model).root_hash()
}

pub fn random_key(rng: &mut StdRng) -> Key {
    let mut k = [0u8; 32];
    rng.fill_bytes(&mut k);
    k
}

/// A key sharing a random number of leading nibbles (up to 63) with `base`.
pub fn near_key(rng: &mut StdRng, base: &Key) -> Key {
    let mut k = random_key(rng);
    let shared = match rng.gen_range(0..10) {
        0..=3 => rng.gen_range(1..8),
        4..=7 => rng.gen_range(8..40),
        _ => rng.gen_range(40..64),
    };
    let full = shared / 2;
    k[..full].copy_from_slice(&base[..full]);
    if shared % 2 == 1 {
        k[full] = (base[full] & 0xF0) | (k[full] & 0x0F);
    }
    k
}

/// A plausible object blob (at least 12 bytes, like `rippled`'s minimum item size).
pub fn random_blob(rng: &mut StdRng) -> Vec<u8> {
    let len = match rng.gen_range(0..20) {
        0 => rng.gen_range(600..3000),
        1..=3 => rng.gen_range(200..600),
        _ => rng.gen_range(12..200),
    };
    let mut v = vec![0u8; len];
    rng.fill_bytes(&mut v);
    v
}

/// A random batch of changes against `model`: inserts (some clustered next to
/// existing keys), updates, deletes, and a few deletes of keys that do not exist.
pub fn random_changes(
    rng: &mut StdRng,
    model: &Model,
    inserts: usize,
    updates: usize,
    deletes: usize,
) -> Vec<(Key, Option<Vec<u8>>)> {
    let existing: Vec<Key> = model.keys().copied().collect();
    let mut out: BTreeMap<Key, Option<Vec<u8>>> = BTreeMap::new();
    for _ in 0..inserts {
        let key = if !existing.is_empty() && rng.gen_bool(0.5) {
            let base = existing[rng.gen_range(0..existing.len())];
            near_key(rng, &base)
        } else {
            random_key(rng)
        };
        out.insert(key, Some(random_blob(rng)));
    }
    if !existing.is_empty() {
        for _ in 0..updates {
            let key = existing[rng.gen_range(0..existing.len())];
            out.insert(key, Some(random_blob(rng)));
        }
        for _ in 0..deletes {
            let key = existing[rng.gen_range(0..existing.len())];
            out.insert(key, None);
        }
    }
    // Deleting something that is not there must be a no-op.
    for _ in 0..(deletes / 8 + 1) {
        let key = random_key(rng);
        out.entry(key).or_insert(None);
    }
    let mut v: Vec<_> = out.into_iter().collect();
    // The store must not depend on the caller's ordering.
    for i in (1..v.len()).rev() {
        v.swap(i, rng.gen_range(0..=i));
    }
    v
}

/// Applies `changes` to the reference model.
pub fn apply_to_model(model: &mut Model, changes: &[(Key, Option<Vec<u8>>)]) {
    for (k, v) in changes {
        match v {
            Some(v) => {
                model.insert(*k, v.clone());
            }
            None => {
                model.remove(k);
            }
        }
    }
}

/// Applies `changes` as ledger `seq`, with a real header, and checks the root
/// against a freshly built reference SHAMap.
pub fn apply_checked(
    fs: &mut FlatState,
    model: &mut Model,
    seq: u32,
    changes: &[(Key, Option<Vec<u8>>)],
) -> Hash {
    apply_to_model(model, changes);
    let expected = shamap_root(model);
    let root = fs
        .apply_ledger(seq, &header(seq, expected), changes)
        .expect("apply_ledger");
    assert_eq!(root, expected, "root after ledger {seq}");
    assert_eq!(fs.root_hash(), expected);
    assert_eq!(fs.latest_seq(), seq);
    root
}

/// Walks ledger `seq` from the root through `node_by_id`, decoding every node
/// with `xrpl_shamap`'s wire decoder, checking each node's hash against the
/// hash its parent holds, and returning the leaves found.
pub fn walk_by_id(fs: &FlatState, seq: u32, expected_root: Hash) -> Model {
    let mut found = Model::new();
    if expected_root == [0u8; 32] {
        assert_eq!(fs.node_by_id(seq, &NodeId::root()).unwrap(), None);
        return found;
    }
    let mut stack = vec![(NodeId::root(), expected_root)];
    while let Some((id, want)) = stack.pop() {
        let wire = fs
            .node_by_id(seq, &id)
            .expect("node_by_id")
            .unwrap_or_else(|| panic!("node {id:?} missing in ledger {seq}"));
        let decoded = DecodedNode::from_wire_bytes(&wire).expect("wire bytes decode");
        assert_eq!(decoded.hash(), want, "hash of node {id:?}");
        match decoded {
            DecodedNode::Inner { child_hashes, .. } | DecodedNode::InnerV2 { child_hashes, .. } => {
                for (b, h) in child_hashes.iter().enumerate() {
                    if *h != [0u8; 32] {
                        stack.push((id.child(b as u8).expect("child id"), *h));
                    } else {
                        // No node may answer for an empty branch.
                        let child = id.child(b as u8).expect("child id");
                        assert_eq!(fs.node_by_id(seq, &child).unwrap(), None);
                    }
                }
            }
            DecodedNode::Leaf {
                kind, key, data, ..
            } => {
                assert_eq!(kind, SHAMapKind::State);
                assert_eq!(
                    NodeId::new(id.depth, &key),
                    id,
                    "leaf filed under its own prefix"
                );
                assert!(found.insert(key, data).is_none());
            }
        }
    }
    found
}

/// Asserts that the latest ledger of `fs` holds exactly `model`.
pub fn assert_matches_model(fs: &FlatState, model: &Model, rng: &mut StdRng) {
    assert_eq!(fs.stats().objects, model.len() as u64);
    for (k, v) in model {
        assert_eq!(fs.get(k).unwrap().as_deref(), Some(v.as_slice()));
    }
    for _ in 0..64 {
        let k = random_key(rng);
        assert_eq!(fs.get(&k).unwrap(), model.get(&k).cloned());
    }
    // Keys that share a long prefix with a real key must not be confused with it.
    let keys: Vec<Key> = model.keys().copied().collect();
    if !keys.is_empty() {
        for _ in 0..64 {
            let base = keys[rng.gen_range(0..keys.len())];
            let k = near_key(rng, &base);
            assert_eq!(fs.get(&k).unwrap(), model.get(&k).cloned());
        }
    }
}
