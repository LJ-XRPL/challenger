//! Property tests: the flat store must produce exactly the roots, successors
//! and wire nodes of `xrpl_shamap::SHAMap` (which mirrors `rippled`).

mod common;

use std::collections::BTreeSet;
use std::ops::Bound;

use common::*;
use rand::rngs::StdRng;
use rand::{Rng, RngCore, SeedableRng};
use xrpl_bonneville::{
    CompactOptions, FlatState, FlatStateError, HashIndexMode, Key, NodeId, SyncMode,
};
use xrpl_shamap::{DecodedNode, SHAMapKind, SHAMapNodeID};

/// A fresh store bulk-loaded with `model` must give `expected`.
fn bulk_root(tmp: &TempDir, name: &str, model: &Model, seq: u32) -> (FlatState, [u8; 32]) {
    let mut fs = FlatState::create(test_cfg(tmp.join(name))).unwrap();
    let root = fs
        .bulk_load(seq, &[], model.iter().map(|(k, v)| (*k, v.clone())))
        .unwrap();
    (fs, root)
}

#[test]
fn random_ops_match_shamap_and_bulk_load() {
    for seed in 0..6u64 {
        let mut rng = StdRng::seed_from_u64(0xF1A7_0000 + seed);
        let tmp = TempDir::new("props");
        let mut fs = FlatState::create(test_cfg(tmp.join("live"))).unwrap();
        let mut model = Model::new();
        // An incrementally maintained reference map exercises rippled's own
        // insert/delete paths next to the store's batched ones.
        let mut incremental = xrpl_shamap::SHAMap::new(SHAMapKind::State);
        let mut seq = 100;
        assert_eq!(fs.root_hash(), [0u8; 32]);
        assert_eq!(fs.latest_seq(), 0);

        let rounds = 28;
        let mut peak = 0usize;
        for round in 0..rounds {
            let (ins, upd, del) = match round {
                0 => (1, 0, 0),
                1 => (1, 0, 0),
                2..=9 => (
                    rng.gen_range(200..700),
                    rng.gen_range(0..60),
                    rng.gen_range(0..40),
                ),
                10..=17 => (
                    rng.gen_range(0..80),
                    rng.gen_range(50..300),
                    rng.gen_range(50..300),
                ),
                _ => (
                    rng.gen_range(0..30),
                    rng.gen_range(0..30),
                    rng.gen_range(100..500),
                ),
            };
            let changes = random_changes(&mut rng, &model, ins, upd, del);
            for (k, v) in &changes {
                match v {
                    Some(v) => {
                        incremental.put(*k, v.clone()).unwrap();
                    }
                    None => {
                        incremental.delete(k);
                    }
                }
            }
            seq += 1;
            let root = apply_checked(&mut fs, &mut model, seq, &changes);
            assert_eq!(root, incremental.root_hash(), "seed {seed} round {round}");
            fs.verify_ledger(seq).unwrap();
            peak = peak.max(model.len());
            if round % 5 == 4 {
                assert_matches_model(&fs, &model, &mut rng);
                let (bulk, bulk_hash) = bulk_root(&tmp, &format!("bulk-{round}"), &model, seq);
                assert_eq!(bulk_hash, root, "bulk_load root, seed {seed} round {round}");
                bulk.verify_ledger(seq).unwrap();
                assert_eq!(bulk.stats().objects, fs.stats().objects);
                assert_eq!(bulk.stats().inner_nodes, fs.stats().inner_nodes);
            }
        }
        assert!(
            peak > 2000,
            "seed {seed}: test must reach thousands of keys (peak {peak})"
        );

        // Delete everything, in chunks, down to one key and then none.
        let mut keys: Vec<Key> = model.keys().copied().collect();
        while !keys.is_empty() {
            let take = match keys.len() {
                1 => 1,
                2..=4 => keys.len() - 1,
                n => rng.gen_range(1..=(n / 2).max(1)),
            };
            let mut changes = Vec::new();
            for _ in 0..take {
                let i = rng.gen_range(0..keys.len());
                changes.push((keys.swap_remove(i), None));
            }
            seq += 1;
            apply_checked(&mut fs, &mut model, seq, &changes);
            fs.verify_ledger(seq).unwrap();
            if keys.len() <= 3 {
                assert_matches_model(&fs, &model, &mut rng);
                let (_, bulk_hash) =
                    bulk_root(&tmp, &format!("bulk-tail-{}", keys.len()), &model, seq);
                assert_eq!(bulk_hash, fs.root_hash());
            }
        }
        assert_eq!(fs.root_hash(), [0u8; 32]);
        assert_eq!(fs.stats().objects, 0);
        assert_eq!(fs.stats().inner_nodes, 0);

        // And grow again from empty.
        let changes = random_changes(&mut rng, &model, 300, 0, 0);
        seq += 1;
        apply_checked(&mut fs, &mut model, seq, &changes);
        assert_matches_model(&fs, &model, &mut rng);
    }
}

#[test]
fn thousands_of_keys_with_long_shared_prefixes() {
    let mut rng = StdRng::seed_from_u64(0xDEE9);
    let tmp = TempDir::new("deep");
    let mut fs = FlatState::create(test_cfg(tmp.join("live"))).unwrap();
    let mut model = Model::new();
    // Families of keys that agree on up to 63 nibbles: forces long single-child chains.
    let mut changes = Vec::new();
    for _ in 0..40 {
        let base = random_key(&mut rng);
        changes.push((base, Some(random_blob(&mut rng))));
        for depth in [1usize, 2, 3, 7, 8, 15, 16, 31, 32, 47, 60, 61, 62, 63] {
            let mut k = base;
            // Flip exactly nibble `depth`, keep everything before it.
            let byte = depth / 2;
            k[byte] ^= if depth % 2 == 0 { 0x10 } else { 0x01 };
            for b in k.iter_mut().skip(byte + 1) {
                *b = rng.gen();
            }
            changes.push((k, Some(random_blob(&mut rng))));
        }
        // Pairs differing only in the very last nibble (leaves at depth 64).
        let mut twin = base;
        twin[31] ^= 0x0F;
        changes.push((twin, Some(random_blob(&mut rng))));
    }
    changes.sort_by_key(|c| c.0);
    changes.dedup_by_key(|c| c.0);
    apply_checked(&mut fs, &mut model, 1, &changes);
    fs.verify_ledger(1).unwrap();
    assert_matches_model(&fs, &model, &mut rng);
    assert_eq!(walk_by_id(&fs, 1, fs.root_hash()), model);

    // Bulk load of the same set gives the same tree.
    let (bulk, bulk_hash) = bulk_root(&tmp, "bulk", &model, 1);
    assert_eq!(bulk_hash, fs.root_hash());
    assert_eq!(walk_by_id(&bulk, 1, bulk_hash), model);

    // Remove one member of each deep pair: survivors must be pulled back up.
    let mut seq = 1;
    let keys: Vec<Key> = model.keys().copied().collect();
    for chunk in keys.chunks(37) {
        let dels: Vec<_> = chunk.iter().step_by(2).map(|k| (*k, None)).collect();
        seq += 1;
        apply_checked(&mut fs, &mut model, seq, &dels);
        fs.verify_ledger(seq).unwrap();
    }
    assert_eq!(walk_by_id(&fs, seq, fs.root_hash()), model);
    // Thousands of extra keys on top.
    for _ in 0..4 {
        let changes = random_changes(&mut rng, &model, 1500, 100, 100);
        seq += 1;
        apply_checked(&mut fs, &mut model, seq, &changes);
    }
    assert!(model.len() > 4000);
    fs.verify_ledger(seq).unwrap();
    let (_, bulk_hash) = bulk_root(&tmp, "bulk2", &model, seq);
    assert_eq!(bulk_hash, fs.root_hash());
}

fn brute_succ(set: &BTreeSet<Key>, key: &Key, limit: Option<&Key>) -> Option<Key> {
    let next = set
        .range((Bound::Excluded(*key), Bound::Unbounded))
        .next()
        .copied()?;
    match limit {
        Some(l) if next >= *l => None,
        _ => Some(next),
    }
}

#[test]
fn succ_matches_brute_force() {
    let mut rng = StdRng::seed_from_u64(0x5ACC);
    let tmp = TempDir::new("succ");
    let mut fs = FlatState::create(test_cfg(tmp.join("live"))).unwrap();
    let mut model = Model::new();
    assert_eq!(fs.succ(&[0u8; 32], None), None);
    let mut seq = 0;
    for round in 0..6 {
        let changes = random_changes(&mut rng, &model, 700, 50, if round > 2 { 500 } else { 20 });
        seq += 1;
        apply_checked(&mut fs, &mut model, seq, &changes);
        let set: BTreeSet<Key> = model.keys().copied().collect();
        let keys: Vec<Key> = set.iter().copied().collect();
        let pick = |rng: &mut StdRng| -> Key {
            match rng.gen_range(0..4) {
                0 => keys[rng.gen_range(0..keys.len())],
                1 => {
                    let base = keys[rng.gen_range(0..keys.len())];
                    near_key(rng, &base)
                }
                2 => {
                    // Immediately before / after an existing key.
                    let mut k = keys[rng.gen_range(0..keys.len())];
                    if rng.gen() {
                        k[31] = k[31].wrapping_add(1);
                    } else {
                        k[31] = k[31].wrapping_sub(1);
                    }
                    k
                }
                _ => random_key(rng),
            }
        };
        for _ in 0..3000 {
            let key = pick(&mut rng);
            let limit = match rng.gen_range(0..5) {
                0 => None,
                1 => Some(pick(&mut rng)),
                2 => brute_succ(&set, &key, None), // limit == the successor itself -> None
                3 => {
                    // Like BookTip: a limit a short distance above the key.
                    let mut l = key;
                    l[rng.gen_range(20..32)] = 0xFF;
                    Some(l)
                }
                _ => Some(random_key(&mut rng)),
            };
            assert_eq!(
                fs.succ(&key, limit.as_ref()),
                brute_succ(&set, &key, limit.as_ref()),
                "succ({}, {:?})",
                hex::encode(key),
                limit.map(hex::encode)
            );
        }
        // Edges.
        assert_eq!(fs.succ(&[0xFF; 32], None), None);
        assert_eq!(fs.succ(keys.last().unwrap(), None), None);
        let first = keys[0];
        if first != [0u8; 32] {
            assert_eq!(fs.succ(&[0u8; 32], None), Some(first));
            assert_eq!(fs.succ(&[0u8; 32], Some(&first)), None);
        }
        // Full in-order iteration through succ() visits every key once.
        let mut cur = [0u8; 32];
        let mut seen = Vec::new();
        if set.contains(&cur) {
            seen.push(cur);
        }
        while let Some(next) = fs.succ(&cur, None) {
            seen.push(next);
            cur = next;
        }
        assert_eq!(seen, keys);
        // Historical successor on a retained ledger.
        assert_eq!(
            fs.succ_at(seq, &keys[0], None).unwrap(),
            keys.get(1).copied()
        );
        assert_eq!(fs.succ_at(seq + 1, &keys[0], None).unwrap(), None);
    }
}

#[test]
fn nodes_by_id_decode_and_match_reference_wire_bytes() {
    let mut rng = StdRng::seed_from_u64(0x1D1D);
    let tmp = TempDir::new("byid");
    let mut cfg = test_cfg(tmp.join("live"));
    cfg.hash_index = HashIndexMode::Full;
    let mut fs = FlatState::create(cfg).unwrap();
    let mut model = Model::new();
    let mut seq = 0;
    for _ in 0..5 {
        let changes = random_changes(&mut rng, &model, 600, 80, 60);
        seq += 1;
        let root = apply_checked(&mut fs, &mut model, seq, &changes);
        // Every node reachable from the root decodes, hashes correctly, and the
        // leaves are exactly the model.
        assert_eq!(walk_by_id(&fs, seq, root), model);

        // Byte-for-byte equal to the reference implementation's wire nodes.
        let reference = shamap_of(&model);
        let mut nodes = 0;
        let mut ids = vec![SHAMapNodeID::root()];
        while let Some(id) = ids.pop() {
            let expect = reference.get_node_fat(&id, 0, false).unwrap();
            assert_eq!(expect.len(), 1, "reference returns exactly the wanted node");
            let ours = fs
                .node_by_id(seq, &NodeId::from_wire(&id.to_bytes()).unwrap())
                .unwrap()
                .expect("node present");
            assert_eq!(ours, expect[0].1, "wire bytes of {id}");
            nodes += 1;
            // Served by hash too (Full index), with identical bytes.
            let decoded = DecodedNode::from_wire_bytes(&ours).unwrap();
            assert_eq!(
                fs.node_by_hash(&decoded.hash()).unwrap().as_deref(),
                Some(ours.as_slice())
            );
            if let DecodedNode::Inner { child_hashes, .. } = decoded {
                for (b, h) in child_hashes.iter().enumerate() {
                    if *h != [0u8; 32] {
                        ids.push(id.child(b as u8).unwrap());
                    }
                }
            }
        }
        assert_eq!(nodes as u64, fs.stats().objects + fs.stats().inner_nodes);
    }

    // Ids that name no node: below a leaf, malformed, or too deep.
    let some_key = *model.keys().next().unwrap();
    let mut depth = 1;
    while fs
        .node_by_id(seq, &NodeId::new(depth, &some_key))
        .unwrap()
        .map(|w| *w.last().unwrap())
        != Some(xrpl_shamap::WIRE_TYPE_ACCOUNT_STATE)
    {
        depth += 1;
    }
    assert_eq!(
        fs.node_by_id(seq, &NodeId::new(depth + 1, &some_key))
            .unwrap(),
        None
    );
    assert_eq!(
        fs.node_by_id(seq, &NodeId::new(64, &some_key))
            .unwrap()
            .is_some(),
        depth == 64
    );
    let dirty = NodeId {
        depth: 1,
        path: [0xAB; 32],
    };
    assert!(!dirty.is_valid());
    assert_eq!(fs.node_by_id(seq, &dirty).unwrap(), None);
    let too_deep = NodeId {
        depth: 65,
        path: [0; 32],
    };
    assert_eq!(fs.node_by_id(seq, &too_deep).unwrap(), None);
    assert_eq!(fs.node_by_id(seq + 1, &NodeId::root()).unwrap(), None);
    assert_eq!(fs.node_by_hash(&[0u8; 32]).unwrap(), None);
    assert_eq!(fs.node_by_hash(&[0x5A; 32]).unwrap(), None);
}

#[test]
fn hash_index_modes() {
    let mut rng = StdRng::seed_from_u64(0xA5A5);
    let tmp = TempDir::new("hidx");
    let mut base = Model::new();
    for _ in 0..800 {
        base.insert(random_key(&mut rng), random_blob(&mut rng));
    }
    for mode in [
        HashIndexMode::Off,
        HashIndexMode::Recent,
        HashIndexMode::Full,
    ] {
        let mut cfg = test_cfg(tmp.join(&format!("{mode:?}")));
        cfg.hash_index = mode;
        cfg.retention = 4;
        let mut fs = FlatState::create(cfg).unwrap();
        let mut model = base.clone();
        let base_root = fs
            .bulk_load(10, &[], model.iter().map(|(k, v)| (*k, v.clone())))
            .unwrap();
        // An untouched leaf from the bulk load.
        let old_key = *model.keys().nth(400).unwrap();
        let old_leaf_hash =
            xrpl_shamap::compute_leaf_hash(SHAMapKind::State, &old_key, &model[&old_key]);
        let by_hash = |fs: &FlatState, h: &[u8; 32]| fs.node_by_hash(h).unwrap();
        match mode {
            HashIndexMode::Off => {
                assert_eq!(by_hash(&fs, &base_root), None);
                assert_eq!(by_hash(&fs, &old_leaf_hash), None);
            }
            HashIndexMode::Recent => {
                assert!(
                    by_hash(&fs, &base_root).is_some(),
                    "bulk-loaded root is served"
                );
                assert_eq!(by_hash(&fs, &old_leaf_hash), None);
            }
            HashIndexMode::Full => {
                assert!(by_hash(&fs, &base_root).is_some());
                assert!(by_hash(&fs, &old_leaf_hash).is_some());
            }
        }
        // Change a handful of other keys over several ledgers.
        let mut roots = vec![(10u32, base_root)];
        let mut changed_leaf_hashes = Vec::new();
        for seq in 11..=20u32 {
            let k = *model.keys().nth(seq as usize * 7).unwrap();
            let v = random_blob(&mut rng);
            changed_leaf_hashes.push((
                seq,
                xrpl_shamap::compute_leaf_hash(SHAMapKind::State, &k, &v),
            ));
            let root = apply_checked(&mut fs, &mut model, seq, &[(k, Some(v))]);
            roots.push((seq, root));
        }
        for (seq, root) in &roots {
            let retained = fs.is_retained(*seq);
            let got = by_hash(&fs, root);
            match mode {
                HashIndexMode::Off => assert_eq!(got, None),
                // Roots are rewritten by every ledger, so only retained ones exist anywhere.
                _ => assert_eq!(got.is_some(), retained, "{mode:?} root of {seq}"),
            }
            if let Some(wire) = got {
                assert_eq!(DecodedNode::from_wire_bytes(&wire).unwrap().hash(), *root);
            }
        }
        for (seq, h) in &changed_leaf_hashes {
            let got = by_hash(&fs, h);
            match mode {
                HashIndexMode::Off => assert_eq!(got, None),
                // The leaf is still part of the current tree, but "Recent" only
                // covers nodes created inside the window.
                HashIndexMode::Recent => assert_eq!(got.is_some(), fs.is_retained(*seq)),
                HashIndexMode::Full => assert!(got.is_some()),
            }
            if let Some(wire) = got {
                assert_eq!(DecodedNode::from_wire_bytes(&wire).unwrap().hash(), *h);
            }
        }
        if mode == HashIndexMode::Full {
            assert!(
                by_hash(&fs, &old_leaf_hash).is_some(),
                "old unchanged node still served"
            );
            assert_eq!(
                fs.detail().hash_index_entries,
                fs.detail().arena_leaf_entries + fs.detail().arena_inner_nodes
            );
        }
        fs.verify_all().unwrap();
    }
}

#[test]
fn input_validation() {
    let tmp = TempDir::new("input");
    let mut fs = FlatState::create(test_cfg(tmp.join("live"))).unwrap();
    assert!(matches!(
        FlatState::create(test_cfg(tmp.join("live"))),
        Err(FlatStateError::AlreadyExists(_))
    ));
    assert!(matches!(
        FlatState::open(test_cfg(tmp.join("nope"))),
        Err(FlatStateError::NotFound(_))
    ));
    let k1 = [1u8; 32];
    let k2 = [2u8; 32];
    let v = b"0123456789abcdef".to_vec();

    // Unsorted / duplicate bulk input is rejected and leaves an empty, usable store.
    let unsorted = vec![(k2, v.clone()), (k1, v.clone())];
    assert!(matches!(
        fs.bulk_load(5, &[], unsorted.into_iter()),
        Err(FlatStateError::InvalidInput(_))
    ));
    let dup = vec![(k1, v.clone()), (k1, v.clone())];
    assert!(matches!(
        fs.bulk_load(5, &[], dup.into_iter()),
        Err(FlatStateError::InvalidInput(_))
    ));
    assert_eq!(fs.latest_seq(), 0);
    assert_eq!(fs.stats().objects, 0);

    // A header whose account_hash is wrong commits nothing.
    let model: Model = [(k1, v.clone()), (k2, v.clone())].into_iter().collect();
    let good = shamap_root(&model);
    let err = fs
        .bulk_load(
            5,
            &header(5, [0xEE; 32]),
            model.iter().map(|(k, v)| (*k, v.clone())),
        )
        .unwrap_err();
    assert!(
        matches!(err, FlatStateError::RootMismatch { seq: 5, .. }),
        "{err}"
    );
    assert_eq!(fs.latest_seq(), 0);
    assert_eq!(
        fs.bulk_load(
            5,
            &header(5, good),
            model.iter().map(|(k, v)| (*k, v.clone()))
        )
        .unwrap(),
        good
    );
    assert!(matches!(
        fs.bulk_load(6, &[], std::iter::empty()),
        Err(FlatStateError::InvalidInput(_))
    ));

    // apply_ledger: stale sequence, duplicate keys, empty blob, wrong header.
    assert!(matches!(
        fs.apply_ledger(5, &[], &[]),
        Err(FlatStateError::InvalidInput(_))
    ));
    assert!(matches!(
        fs.apply_ledger(6, &[], &[(k1, None), (k1, Some(v.clone()))]),
        Err(FlatStateError::InvalidInput(_))
    ));
    assert!(matches!(
        fs.apply_ledger(6, &[], &[(k1, Some(Vec::new()))]),
        Err(FlatStateError::InvalidInput(_))
    ));
    assert!(matches!(
        fs.apply_ledger(6, &header(7, good), &[]),
        Err(FlatStateError::InvalidInput(_))
    ));
    let err = fs
        .apply_ledger(6, &header(6, [0xEE; 32]), &[(k1, None)])
        .unwrap_err();
    assert!(matches!(err, FlatStateError::RootMismatch { seq: 6, .. }));
    // Nothing of the rejected ledger is visible.
    assert_eq!(fs.latest_seq(), 5);
    assert_eq!(fs.root_hash(), good);
    assert_eq!(fs.get(&k1).unwrap(), Some(v.clone()));
    fs.verify_all().unwrap();
    let before = fs.detail();
    // An empty ledger is fine and keeps the root.
    assert_eq!(fs.apply_ledger(6, &header(6, good), &[]).unwrap(), good);
    assert_eq!(fs.detail().arena_leaf_entries, before.arena_leaf_entries);
    // The rejected attempts left no garbage behind after a restart either.
    drop(fs);
    let fs = FlatState::open(test_cfg(tmp.join("live"))).unwrap();
    assert_eq!(fs.latest_seq(), 6);
    assert_eq!(fs.root_hash(), good);
    fs.verify_all().unwrap();
}

#[test]
fn concurrent_readers() {
    let mut rng = StdRng::seed_from_u64(0xC0C0);
    let tmp = TempDir::new("threads");
    let mut fs = FlatState::create(test_cfg(tmp.join("live"))).unwrap();
    let mut model = Model::new();
    for seq in 1..=3 {
        let changes = random_changes(&mut rng, &model, 800, 50, 50);
        apply_checked(&mut fs, &mut model, seq, &changes);
    }
    let keys: Vec<Key> = model.keys().copied().collect();
    let fs = &fs;
    let model = &model;
    let keys = &keys;
    std::thread::scope(|scope| {
        for t in 0..8u64 {
            scope.spawn(move || {
                let mut rng = StdRng::seed_from_u64(t);
                for _ in 0..2000 {
                    let k = keys[rng.gen_range(0..keys.len())];
                    assert_eq!(fs.get(&k).unwrap().as_ref(), model.get(&k));
                    assert_eq!(fs.get_at(3, &k).unwrap().as_ref(), model.get(&k));
                    let probe = random_key(&mut rng);
                    let want = model
                        .range((Bound::Excluded(probe), Bound::Unbounded))
                        .next()
                        .map(|(k, _)| *k);
                    assert_eq!(fs.succ(&probe, None), want);
                    let id = NodeId::new(rng.gen_range(0..3), &k);
                    assert!(fs.node_by_id(3, &id).unwrap().is_some());
                }
            });
        }
    });
}

/// A store that never wrote a checkpoint (no bulk load, automatic checkpoints
/// off) comes back by scanning the log, including after an empty ledger.
#[test]
fn reopen_without_any_checkpoint_and_empty_ledgers() {
    let mut rng = StdRng::seed_from_u64(0x0E0E);
    let tmp = TempDir::new("nockpt");
    let dir = tmp.join("live");
    // A freshly created store reopens as empty.
    drop(FlatState::create(test_cfg(dir.clone())).unwrap());
    let mut fs = FlatState::open(test_cfg(dir.clone())).unwrap();
    assert_eq!((fs.latest_seq(), fs.root_hash()), (0, [0u8; 32]));
    assert_eq!(fs.get(&[7u8; 32]).unwrap(), None);
    assert_eq!(fs.succ(&[0u8; 32], None), None);
    assert_eq!(fs.root_at(0), None);

    let mut model = Model::new();
    let mut roots = Vec::new();
    for seq in 1..=9u32 {
        // Ledgers 4 and 5 change nothing: same root, shared root node.
        let changes = if seq == 4 || seq == 5 {
            Vec::new()
        } else {
            random_changes(&mut rng, &model, 80, 30, 20)
        };
        roots.push((seq, apply_checked(&mut fs, &mut model, seq, &changes)));
    }
    assert_eq!(roots[2].1, roots[3].1);
    assert_eq!(roots[3].1, roots[4].1);
    assert_eq!(fs.detail().checkpoint_seq, None);
    // The unchanged root is served by hash for as long as one of its ledgers is retained.
    assert!(fs.node_by_hash(&roots[4].1).unwrap().is_some());
    fs.verify_all().unwrap();
    drop(fs);

    let fs = FlatState::open(test_cfg(dir.clone())).unwrap();
    let report = fs.recovery_report().clone();
    assert!(report.rebuilt_from_log);
    assert_eq!(report.restored_ledgers, 8);
    assert_eq!(fs.latest_seq(), 9);
    for (seq, root) in &roots {
        assert_eq!(fs.root_at(*seq), Some(*root));
    }
    fs.verify_all().unwrap();
    assert_matches_model(&fs, &model, &mut rng);
    // The rebuild wrote a checkpoint, so the next open is the fast path.
    assert_eq!(fs.detail().checkpoint_seq, Some(9));
    drop(fs);
    let fs = FlatState::open(test_cfg(dir)).unwrap();
    assert!(!fs.recovery_report().rebuilt_from_log);
    assert_eq!(fs.stats().retained_ledgers, 9);
    fs.verify_all().unwrap();
}

/// With the "recent" index, the root of a ledger that changed nothing must
/// stay reachable by hash while that ledger is retained, even after the ledger
/// that first created the root node has left the window.
#[test]
fn recent_index_keeps_a_root_shared_by_empty_ledgers() {
    let mut rng = StdRng::seed_from_u64(0x0F0F);
    let tmp = TempDir::new("sharedroot");
    let mut cfg = test_cfg(tmp.join("live"));
    cfg.retention = 3;
    let mut fs = FlatState::create(cfg).unwrap();
    let mut model = Model::new();
    let changes = random_changes(&mut rng, &model, 200, 0, 0);
    let root = apply_checked(&mut fs, &mut model, 1, &changes);
    for seq in 2..=8u32 {
        assert_eq!(apply_checked(&mut fs, &mut model, seq, &[]), root);
        let wire = fs
            .node_by_hash(&root)
            .unwrap()
            .expect("shared root stays indexed");
        assert_eq!(DecodedNode::from_wire_bytes(&wire).unwrap().hash(), root);
        fs.verify_all().unwrap();
    }
    // Once a real change replaces the root and the last sharer leaves, it is gone.
    for seq in 9..=12u32 {
        let changes = random_changes(&mut rng, &model, 5, 5, 1);
        apply_checked(&mut fs, &mut model, seq, &changes);
    }
    assert_eq!(fs.node_by_hash(&root).unwrap(), None);
    fs.verify_all().unwrap();
}

/// A ledger that writes no records must not depend on any log segment.
/// Regression: with a full active segment such a ledger used to get a
/// header-only segment of its own; a log rebuild removed that file, and the
/// next log rebuild then treated the ledger, and every ledger after it, as a
/// torn tail and cut them off.
#[test]
fn empty_ledgers_survive_repeated_log_rebuilds() {
    let mut rng = StdRng::seed_from_u64(0x1D1E);
    let tmp = TempDir::new("emptyrebuild");
    let dir = tmp.join("live");
    let mut cfg = test_cfg(dir.clone());
    cfg.segment_bytes = 8 << 10;
    cfg.checkpoint_every = 0;
    cfg.retention = 4;
    let mut fs = FlatState::create(cfg.clone()).unwrap();
    let mut model = Model::new();
    let mut seq = 0u32;
    let mut roots = Vec::new();
    let absent = random_key(&mut rng);
    for round in 0..3 {
        // A batch much larger than a segment leaves the active segment over-full ...
        seq += 1;
        let changes = random_changes(&mut rng, &model, 300, 20, 10);
        roots.push((seq, apply_checked(&mut fs, &mut model, seq, &changes)));
        // ... then come ledgers without records: no changes at all, and a delete
        // of a key that does not exist.
        seq += 1;
        roots.push((seq, apply_checked(&mut fs, &mut model, seq, &[])));
        seq += 1;
        roots.push((
            seq,
            apply_checked(&mut fs, &mut model, seq, &[(absent, None)]),
        ));
        seq += 1;
        let changes = random_changes(&mut rng, &model, 40, 20, 10);
        roots.push((seq, apply_checked(&mut fs, &mut model, seq, &changes)));
        // Two log rebuilds in a row, each of which must come back at the tip.
        for pass in 0..2 {
            drop(fs);
            let _ = std::fs::remove_file(dir.join("checkpoint.bin"));
            fs = FlatState::open(cfg.clone()).unwrap();
            let report = fs.recovery_report().clone();
            assert!(report.rebuilt_from_log, "round {round} pass {pass}");
            assert_eq!(
                report.discarded_ledgers, 0,
                "round {round} pass {pass}: {report:?}"
            );
            assert_eq!(fs.latest_seq(), seq, "round {round} pass {pass}");
            assert_eq!(fs.root_hash(), roots.last().unwrap().1);
            fs.verify_all().unwrap();
        }
        // An empty ledger right after a rebuild (no active segment yet), then a
        // restart that replays it on top of the rebuild's checkpoint.
        seq += 1;
        roots.push((seq, apply_checked(&mut fs, &mut model, seq, &[])));
        drop(fs);
        fs = FlatState::open(cfg.clone()).unwrap();
        assert_eq!(fs.latest_seq(), seq);
        assert_eq!(fs.recovery_report().discarded_ledgers, 0);
    }
    // No segment file exists that holds nothing but a header.
    for entry in std::fs::read_dir(&dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with("objects-") {
            assert!(
                entry.metadata().unwrap().len() > 32,
                "{name} is header-only"
            );
        }
    }
    assert_matches_model(&fs, &model, &mut rng);
    for (s, root) in roots.iter().rev().take(4) {
        assert_eq!(fs.root_at(*s), Some(*root));
    }
}

/// One instance per directory: a second `open` or `create` is refused while
/// the first is alive, and leaves the directory untouched.
#[test]
fn a_store_directory_is_locked_while_open() {
    let mut rng = StdRng::seed_from_u64(0x10C4);
    let tmp = TempDir::new("lock");
    let dir = tmp.join("live");
    let mut fs = FlatState::create(test_cfg(dir.clone())).unwrap();
    let mut model = Model::new();
    let changes = random_changes(&mut rng, &model, 50, 0, 0);
    apply_checked(&mut fs, &mut model, 1, &changes);
    assert!(matches!(
        FlatState::open(test_cfg(dir.clone())),
        Err(FlatStateError::Locked(_))
    ));
    assert!(matches!(
        FlatState::create(test_cfg(dir.clone())),
        Err(FlatStateError::AlreadyExists(_))
    ));
    // The refused attempts changed nothing: the first instance keeps working.
    let changes = random_changes(&mut rng, &model, 20, 10, 5);
    let root = apply_checked(&mut fs, &mut model, 2, &changes);
    fs.verify_all().unwrap();
    drop(fs);
    // Dropping the instance releases the lock.
    let fs = FlatState::open(test_cfg(dir.clone())).unwrap();
    assert_eq!((fs.latest_seq(), fs.root_hash()), (2, root));
    drop(fs);
    // A directory that holds no store yet is locked by whoever creates one first.
    let fresh = tmp.join("fresh");
    let first = FlatState::create(test_cfg(fresh.clone())).unwrap();
    assert!(matches!(
        FlatState::open(test_cfg(fresh.clone())),
        Err(FlatStateError::Locked(_))
    ));
    drop(first);
    drop(FlatState::open(test_cfg(fresh)).unwrap());
}

/// The durable commit paths (`fsync` of segments, journal, checkpoint and
/// directory), which the rest of the suite skips for speed by running with
/// `SyncMode::Never`: bulk load, ledgers across segment rolls, automatic
/// checkpoints, compaction, restart, and a rebuild from the log.
#[test]
fn durable_sync_modes_end_to_end() {
    for (i, sync) in [SyncMode::PerLedger, SyncMode::EveryN(3)]
        .into_iter()
        .enumerate()
    {
        let mut rng = StdRng::seed_from_u64(0xD00D + i as u64);
        let tmp = TempDir::new("durable");
        let dir = tmp.join("live");
        let mut cfg = test_cfg(dir.clone());
        cfg.sync = sync;
        cfg.segment_bytes = 16 << 10;
        cfg.retention = 4;
        cfg.checkpoint_every = 5;
        let mut fs = FlatState::create(cfg.clone()).unwrap();
        let mut model = Model::new();
        for _ in 0..300 {
            model.insert(random_key(&mut rng), random_blob(&mut rng));
        }
        let root = shamap_root(&model);
        fs.bulk_load(
            1,
            &header(1, root),
            model.iter().map(|(k, v)| (*k, v.clone())),
        )
        .unwrap();
        let mut roots = vec![(1u32, root)];
        for seq in 2..=14u32 {
            // Ledger 9 writes no records at all.
            let changes = if seq == 9 {
                Vec::new()
            } else {
                random_changes(&mut rng, &model, 20, 20, 10)
            };
            roots.push((seq, apply_checked(&mut fs, &mut model, seq, &changes)));
        }
        fs.sync().unwrap();
        let stats = fs
            .compact_with(CompactOptions {
                force_all: true,
                ..CompactOptions::default()
            })
            .unwrap();
        assert!(stats.segments_compacted > 0, "{sync:?}: {stats:?}");
        for seq in 15..=17u32 {
            let changes = random_changes(&mut rng, &model, 20, 20, 10);
            roots.push((seq, apply_checked(&mut fs, &mut model, seq, &changes)));
        }
        fs.verify_all().unwrap();
        let tip = roots.last().unwrap().1;
        drop(fs);

        let check = |fs: &FlatState, what: &str| {
            assert_eq!(fs.latest_seq(), 17, "{sync:?} {what}");
            assert_eq!(fs.root_hash(), tip, "{sync:?} {what}");
            assert_eq!(fs.recovery_report().discarded_ledgers, 0, "{sync:?} {what}");
            for (seq, root) in &roots {
                if let Some(r) = fs.root_at(*seq) {
                    assert_eq!(r, *root, "{sync:?} {what}: ledger {seq}");
                }
            }
            fs.verify_all().unwrap();
        };
        // Checkpoint plus journal replay.
        let fs = FlatState::open(cfg.clone()).unwrap();
        check(&fs, "restart");
        drop(fs);
        // No checkpoint: rebuild from the log.
        std::fs::remove_file(dir.join("checkpoint.bin")).unwrap();
        let fs = FlatState::open(cfg.clone()).unwrap();
        assert!(fs.recovery_report().rebuilt_from_log);
        check(&fs, "log rebuild");
        assert_matches_model(&fs, &model, &mut rng);
    }
}

/// Objects around and far beyond the size a tree leaf can describe in its
/// location word (65,528 bytes on disk): larger records are read in two steps.
/// Also records larger than a whole segment.
#[test]
fn large_and_boundary_sized_objects() {
    let mut rng = StdRng::seed_from_u64(0xB16);
    let tmp = TempDir::new("large");
    let dir = tmp.join("live");
    let mut cfg = test_cfg(dir.clone());
    cfg.retention = 3;
    let mut fs = FlatState::create(cfg.clone()).unwrap();
    let mut model = Model::new();
    let blob = |rng: &mut StdRng, len: usize| -> Vec<u8> {
        let mut v = vec![0u8; len];
        rng.fill_bytes(&mut v);
        v
    };
    // 65,483 bytes is the largest blob whose record still fits the location
    // word; 65,484 is the first that does not.
    let sizes = [
        12usize, 13, 14, 15, 16, 65_479, 65_480, 65_482, 65_483, 65_484, 65_485, 65_487, 65_488,
        65_489, 70_000, 300_000, 1_000_000,
    ];
    let keys: Vec<Key> = sizes.iter().map(|_| random_key(&mut rng)).collect();
    let mut roots = Vec::new();

    // Ledger 1: one object of every size, plus small neighbours.
    let mut changes: Vec<(Key, Option<Vec<u8>>)> = keys
        .iter()
        .zip(sizes)
        .map(|(k, len)| (*k, Some(blob(&mut rng, len))))
        .collect();
    changes.extend(random_changes(&mut rng, &model, 60, 0, 0));
    roots.push(apply_checked(&mut fs, &mut model, 1, &changes));
    assert_eq!(walk_by_id(&fs, 1, roots[0]), model);

    // Ledger 2: every size is replaced by the next one (small <-> large both ways).
    let changes: Vec<(Key, Option<Vec<u8>>)> = keys
        .iter()
        .enumerate()
        .map(|(i, k)| (*k, Some(blob(&mut rng, sizes[(i + 5) % sizes.len()]))))
        .collect();
    roots.push(apply_checked(&mut fs, &mut model, 2, &changes));
    // Ledger 3: delete every third, rewrite another third.
    let changes: Vec<(Key, Option<Vec<u8>>)> = keys
        .iter()
        .enumerate()
        .filter(|(i, _)| i % 3 != 2)
        .map(|(i, k)| {
            if i % 3 == 0 {
                (*k, None)
            } else {
                (*k, Some(blob(&mut rng, sizes[(i + 11) % sizes.len()])))
            }
        })
        .collect();
    roots.push(apply_checked(&mut fs, &mut model, 3, &changes));

    let check = |fs: &FlatState, rng: &mut StdRng, what: &str| {
        assert_eq!(fs.latest_seq(), 3, "{what}");
        assert_eq!(fs.root_hash(), roots[2], "{what}");
        fs.verify_all().unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_matches_model(fs, &model, rng);
        assert_eq!(walk_by_id(fs, 3, roots[2]), model, "{what}");
        for k in &keys {
            assert_eq!(
                fs.get(k).unwrap().as_deref(),
                model.get(k).map(|v| v.as_slice()),
                "{what}"
            );
        }
    };
    check(&fs, &mut rng, "live");
    let before = fs.stats();
    let stats = fs
        .compact_with(CompactOptions {
            force_all: true,
            ..CompactOptions::default()
        })
        .unwrap();
    assert!(stats.records_moved > 0, "{stats:?}");
    assert_eq!(
        fs.stats().live_bytes,
        before.live_bytes,
        "live bytes survive compaction"
    );
    check(&fs, &mut rng, "after compaction");
    for (i, root) in roots.iter().enumerate() {
        assert_eq!(fs.root_at(i as u32 + 1), Some(*root));
    }
    drop(fs);
    let fs = FlatState::open(cfg.clone()).unwrap();
    check(&fs, &mut rng, "after restart");
    drop(fs);
    std::fs::remove_file(dir.join("checkpoint.bin")).unwrap();
    let fs = FlatState::open(cfg).unwrap();
    assert!(fs.recovery_report().rebuilt_from_log);
    check(&fs, &mut rng, "after log rebuild");

    // The same state loaded in bulk gives the same root.
    let (bulk, bulk_hash) = bulk_root(&tmp, "bulk", &model, 3);
    assert_eq!(bulk_hash, roots[2]);
    bulk.verify_all().unwrap();
}
