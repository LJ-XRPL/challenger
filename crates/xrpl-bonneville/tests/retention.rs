//! Retention window, compaction and restart of historical versions.

mod common;

use std::collections::BTreeMap;

use common::*;
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use xrpl_bonneville::{CompactOptions, FlatState, FlatStateConfig, Hash, Key, NodeId};
use xrpl_shamap::DecodedNode;

type Snapshots = BTreeMap<u32, (Hash, Model)>;

/// Every retained ledger answers exactly like its snapshot; everything older answers `None`.
fn check_window(fs: &FlatState, snaps: &Snapshots, retention: u32, rng: &mut StdRng, deep: bool) {
    let latest = fs.latest_seq();
    let retained: Vec<u32> = snaps
        .keys()
        .rev()
        .take(retention as usize)
        .copied()
        .collect();
    assert_eq!(fs.stats().retained_ledgers as usize, retained.len());
    assert_eq!(
        fs.retained_range(),
        Some((*retained.last().unwrap(), latest))
    );
    for (seq, (root, model)) in snaps {
        let keys: Vec<Key> = model.keys().copied().collect();
        if retained.contains(seq) {
            assert!(fs.is_retained(*seq));
            assert_eq!(fs.root_at(*seq), Some(*root), "root_at({seq})");
            assert_eq!(fs.header_at(*seq), Some(header(*seq, *root).as_slice()));
            for _ in 0..40.min(keys.len()) {
                let k = keys[rng.gen_range(0..keys.len())];
                assert_eq!(fs.get_at(*seq, &k).unwrap().as_ref(), model.get(&k));
            }
            // Keys of the newest ledger that this older ledger may not have (or has differently).
            if let Some((_, (_, newest))) = snaps.iter().next_back() {
                for (k, _) in newest.iter().take(60) {
                    assert_eq!(fs.get_at(*seq, k).unwrap().as_ref(), model.get(k));
                }
            }
            match fs.node_by_id(*seq, &NodeId::root()).unwrap() {
                Some(wire) => {
                    assert_eq!(DecodedNode::from_wire_bytes(&wire).unwrap().hash(), *root)
                }
                None => assert_eq!(*root, [0u8; 32]),
            }
            if deep {
                let report = fs.verify_ledger(*seq).unwrap();
                assert_eq!(report.objects, model.len() as u64);
                assert_eq!(&walk_by_id(fs, *seq, *root), model);
            }
        } else {
            assert!(!fs.is_retained(*seq));
            assert_eq!(fs.root_at(*seq), None, "root_at({seq}) beyond the window");
            assert_eq!(fs.header_at(*seq), None);
            if let Some(k) = keys.first() {
                assert_eq!(fs.get_at(*seq, k).unwrap(), None);
                assert_eq!(fs.succ_at(*seq, &[0u8; 32], None).unwrap(), None);
            }
            assert_eq!(fs.node_by_id(*seq, &NodeId::root()).unwrap(), None);
            assert!(fs.verify_ledger(*seq).is_err());
        }
    }
    assert_eq!(fs.root_at(latest + 1), None);
    assert_eq!(fs.get_at(latest + 1, &[0u8; 32]).unwrap(), None);
}

fn cfg_for(dir: std::path::PathBuf, retention: u32) -> FlatStateConfig {
    let mut cfg = test_cfg(dir);
    cfg.retention = retention;
    cfg.segment_bytes = 24 << 10;
    cfg
}

#[test]
fn retention_window_survives_churn_compaction_and_restart() {
    let mut rng = StdRng::seed_from_u64(0x7E7E);
    let tmp = TempDir::new("retention");
    let retention = 8;
    let dir = tmp.join("live");
    let mut fs = FlatState::create(cfg_for(dir.clone(), retention)).unwrap();
    let mut model = Model::new();
    for _ in 0..1500 {
        model.insert(random_key(&mut rng), random_blob(&mut rng));
    }
    let mut snaps = Snapshots::new();
    let base_root = shamap_root(&model);
    assert_eq!(
        fs.bulk_load(
            1000,
            &header(1000, base_root),
            model.iter().map(|(k, v)| (*k, v.clone()))
        )
        .unwrap(),
        base_root
    );
    snaps.insert(1000, (base_root, model.clone()));
    check_window(&fs, &snaps, retention, &mut rng, true);

    let mut peak_leaf_entries = 0;
    for seq in 1001..=1070u32 {
        let (ins, upd, del) = (
            rng.gen_range(20..120),
            rng.gen_range(20..120),
            rng.gen_range(10..100),
        );
        let changes = random_changes(&mut rng, &model, ins, upd, del);
        let root = apply_checked(&mut fs, &mut model, seq, &changes);
        snaps.insert(seq, (root, model.clone()));
        let deep = seq % 6 == 0;
        check_window(&fs, &snaps, retention, &mut rng, deep);
        peak_leaf_entries = peak_leaf_entries.max(fs.detail().arena_leaf_entries);

        if seq % 9 == 0 {
            let before = fs.stats();
            let stats = fs.compact().unwrap();
            assert_eq!(
                stats.log_bytes_before - stats.log_bytes_after,
                stats.bytes_reclaimed
            );
            assert!(stats.log_bytes_after <= stats.log_bytes_before);
            assert_eq!(
                fs.stats().live_bytes,
                before.live_bytes,
                "compaction moves, never drops, live data"
            );
            check_window(&fs, &snaps, retention, &mut rng, true);
        }
        if seq % 20 == 0 {
            let stats = fs
                .compact_with(CompactOptions {
                    force_all: true,
                    ..CompactOptions::default()
                })
                .unwrap();
            assert!(stats.segments_compacted >= 1);
            // After a full pass the log holds only live records, kept tombstones and headers.
            let d = fs.detail();
            let s = fs.stats();
            assert!(
                d.log_bytes <= s.live_bytes + d.tombstone_bytes + u64::from(d.segments) * 32,
                "log {} live {} tomb {}",
                d.log_bytes,
                s.live_bytes,
                d.tombstone_bytes
            );
            check_window(&fs, &snaps, retention, &mut rng, true);
        }
        if seq % 13 == 0 {
            // Restart: with a checkpoint the whole window comes back; without one
            // the tip is replayed on top of the previous checkpoint.
            if seq % 2 == 0 {
                fs.checkpoint().unwrap();
            }
            drop(fs);
            fs = FlatState::open(cfg_for(dir.clone(), retention)).unwrap();
            assert_eq!(fs.latest_seq(), seq);
            assert_eq!(fs.root_hash(), root);
            assert!(!fs.recovery_report().rebuilt_from_log);
            check_window(&fs, &snaps, retention, &mut rng, true);
        }
    }
    fs.verify_all().unwrap();
    // The arena does not grow with history: old versions are really freed.
    let d = fs.detail();
    let window_changes: u64 = 8 * 340;
    assert!(
        d.arena_leaf_entries <= fs.stats().objects + window_changes,
        "leaf entries {} for {} objects",
        d.arena_leaf_entries,
        fs.stats().objects
    );
    assert!(fs.stats().tree_ram_bytes > 0);
}

#[test]
fn retention_one_keeps_only_the_tip() {
    let mut rng = StdRng::seed_from_u64(0x0101);
    let tmp = TempDir::new("retention1");
    let mut fs = FlatState::create(cfg_for(tmp.join("live"), 1)).unwrap();
    let mut model = Model::new();
    let mut snaps = Snapshots::new();
    for seq in 1..=12u32 {
        let changes = random_changes(&mut rng, &model, 60, 20, 20);
        let root = apply_checked(&mut fs, &mut model, seq, &changes);
        snaps.insert(seq, (root, model.clone()));
        check_window(&fs, &snaps, 1, &mut rng, true);
        // With a single retained version every superseded node is freed at once.
        let d = fs.detail();
        assert_eq!(d.arena_leaf_entries, fs.stats().objects);
        assert_eq!(d.arena_inner_nodes, fs.stats().inner_nodes);
    }
    let stats = fs
        .compact_with(CompactOptions {
            force_all: true,
            ..CompactOptions::default()
        })
        .unwrap();
    assert!(stats.bytes_reclaimed > 0);
    check_window(&fs, &snaps, 1, &mut rng, true);
}

/// Heavy rewriting of the same keys: compaction must shrink the log a lot,
/// keep every retained version intact, and survive a restart with and
/// without the checkpoint.
#[test]
fn compaction_reclaims_space_and_history_survives_log_rebuild() {
    let mut rng = StdRng::seed_from_u64(0xC0DE);
    let tmp = TempDir::new("compact");
    let retention = 5;
    let dir = tmp.join("live");
    let mut fs = FlatState::create(cfg_for(dir.clone(), retention)).unwrap();
    let mut model = Model::new();
    let mut snaps = Snapshots::new();
    let hot: Vec<Key> = (0..200).map(|_| random_key(&mut rng)).collect();
    for seq in 1..=40u32 {
        let mut changes: Vec<(Key, Option<Vec<u8>>)> = Vec::new();
        for k in &hot {
            if !rng.gen_bool(0.7) {
                continue;
            }
            // Some hot keys are deleted and later re-created.
            let v = if rng.gen_bool(0.15) && model.contains_key(k) {
                None
            } else {
                Some(random_blob(&mut rng))
            };
            changes.push((*k, v));
        }
        changes.push((random_key(&mut rng), Some(random_blob(&mut rng))));
        let root = apply_checked(&mut fs, &mut model, seq, &changes);
        snaps.insert(seq, (root, model.clone()));
    }
    let before = fs.stats();
    let stats = fs.compact().unwrap();
    assert!(stats.segments_compacted > 0);
    assert!(stats.records_moved > 0);
    let after = fs.stats();
    assert!(
        stats.log_bytes_after * 2 < stats.log_bytes_before,
        "expected the log to at least halve: {stats:?}"
    );
    assert!(after.disk_bytes < before.disk_bytes);
    assert_eq!(after.live_bytes, before.live_bytes);
    check_window(&fs, &snaps, retention, &mut rng, true);

    // Ledgers applied after a compaction land in fresh segments.
    for seq in 41..=44u32 {
        let changes = random_changes(&mut rng, &model, 20, 40, 20);
        let root = apply_checked(&mut fs, &mut model, seq, &changes);
        snaps.insert(seq, (root, model.clone()));
    }
    check_window(&fs, &snaps, retention, &mut rng, true);
    let tip = fs.root_hash();
    drop(fs);

    // Restart from the checkpoint written by the compaction + journal replay.
    let fs = FlatState::open(cfg_for(dir.clone(), retention)).unwrap();
    assert_eq!(fs.recovery_report().replayed_ledgers, 4);
    assert_eq!(fs.root_hash(), tip);
    check_window(&fs, &snaps, retention, &mut rng, true);
    drop(fs);

    // Lose the checkpoint: the tree is rebuilt from the log. Deleted keys must
    // not come back (kept tombstones), and the older retained ledgers are
    // reconstructed from the journal's undo pointers, which compaction remapped.
    std::fs::remove_file(dir.join("checkpoint.bin")).unwrap();
    let mut fs = FlatState::open(cfg_for(dir.clone(), retention)).unwrap();
    let report = fs.recovery_report().clone();
    assert!(report.rebuilt_from_log);
    assert_eq!(report.checkpoint_seq, None);
    assert_eq!(fs.latest_seq(), 44);
    assert_eq!(fs.root_hash(), tip);
    // Entries 41..=44 still carry undo lists, so 40..=43 are restored: the full window.
    assert_eq!(report.restored_ledgers, retention - 1);
    check_window(&fs, &snaps, retention, &mut rng, true);

    // The rebuilt store keeps working: more ledgers, another compaction, another restart.
    for seq in 45..=52u32 {
        let changes = random_changes(&mut rng, &model, 20, 40, 20);
        let root = apply_checked(&mut fs, &mut model, seq, &changes);
        snaps.insert(seq, (root, model.clone()));
        check_window(&fs, &snaps, retention, &mut rng, seq == 52);
    }
    fs.compact_with(CompactOptions {
        force_all: true,
        ..CompactOptions::default()
    })
    .unwrap();
    check_window(&fs, &snaps, retention, &mut rng, true);
    let tip = fs.root_hash();
    drop(fs);
    std::fs::remove_file(dir.join("checkpoint.bin")).unwrap();
    let fs = FlatState::open(cfg_for(dir, retention)).unwrap();
    assert!(fs.recovery_report().rebuilt_from_log);
    assert_eq!(fs.root_hash(), tip);
    check_window(&fs, &snaps, retention, &mut rng, true);
}

/// A tombstone must outlive a partial compaction while an old segment still
/// holds the record it shadows; otherwise a log rebuild would resurrect the key.
#[test]
fn tombstones_are_kept_while_older_segments_remain() {
    let mut rng = StdRng::seed_from_u64(0x70B5);
    let tmp = TempDir::new("tomb");
    let retention = 2;
    let dir = tmp.join("live");
    let mut fs = FlatState::create(cfg_for(dir.clone(), retention)).unwrap();
    let mut model = Model::new();
    for _ in 0..1200 {
        model.insert(random_key(&mut rng), random_blob(&mut rng));
    }
    fs.bulk_load(1, &[], model.iter().map(|(k, v)| (*k, v.clone())))
        .unwrap();
    // Delete a few keys from the (mostly live) base segments.
    let victims: Vec<Key> = model.keys().step_by(100).copied().collect();
    // Churn a separate set of keys so the newer segments become mostly garbage.
    let churn: Vec<Key> = (0..150).map(|_| random_key(&mut rng)).collect();
    // The deletes share a ledger (and so a segment) with the first round of churn.
    let mut dels: Vec<_> = victims.iter().map(|k| (*k, None)).collect();
    dels.extend(churn.iter().map(|k| (*k, Some(random_blob(&mut rng)))));
    apply_checked(&mut fs, &mut model, 2, &dels);
    for seq in 3..=30u32 {
        let changes: Vec<_> = churn
            .iter()
            .map(|k| (*k, Some(random_blob(&mut rng))))
            .collect();
        apply_checked(&mut fs, &mut model, seq, &changes);
    }
    let stats = fs.compact().unwrap();
    assert!(stats.segments_compacted > 0);
    assert!(
        stats.segments_compacted < stats.segments_examined,
        "the base segments are mostly live and must be left alone"
    );
    assert!(stats.tombstones_kept >= victims.len() as u64, "{stats:?}");
    assert_eq!(stats.tombstones_dropped, 0);
    let tip = fs.root_hash();
    fs.verify_all().unwrap();
    drop(fs);

    std::fs::remove_file(dir.join("checkpoint.bin")).unwrap();
    let mut fs = FlatState::open(cfg_for(dir.clone(), retention)).unwrap();
    assert!(fs.recovery_report().rebuilt_from_log);
    assert_eq!(
        fs.root_hash(),
        tip,
        "deleted keys must stay deleted after a log rebuild"
    );
    for k in &victims {
        assert_eq!(fs.get(k).unwrap(), None);
    }
    assert_matches_model(&fs, &model, &mut rng);

    // A full pass rewrites the base segments too; now the tombstones can go.
    let stats = fs
        .compact_with(CompactOptions {
            force_all: true,
            ..CompactOptions::default()
        })
        .unwrap();
    assert!(
        stats.tombstones_dropped >= victims.len() as u64,
        "{stats:?}"
    );
    assert_eq!(fs.detail().tombstone_bytes, 0);
    drop(fs);
    std::fs::remove_file(dir.join("checkpoint.bin")).unwrap();
    let fs = FlatState::open(cfg_for(dir, retention)).unwrap();
    assert_eq!(fs.root_hash(), tip);
    assert_matches_model(&fs, &model, &mut rng);
    fs.verify_all().unwrap();
}

/// Reopening with a smaller retention drops the extra versions; with a larger
/// one the window grows again as ledgers are applied.
#[test]
fn retention_can_change_between_runs() {
    let mut rng = StdRng::seed_from_u64(0x2222);
    let tmp = TempDir::new("reretain");
    let dir = tmp.join("live");
    let mut fs = FlatState::create(cfg_for(dir.clone(), 10)).unwrap();
    let mut model = Model::new();
    let mut snaps = Snapshots::new();
    for seq in 1..=15u32 {
        let changes = random_changes(&mut rng, &model, 50, 20, 10);
        let root = apply_checked(&mut fs, &mut model, seq, &changes);
        snaps.insert(seq, (root, model.clone()));
    }
    fs.checkpoint().unwrap();
    drop(fs);
    let mut fs = FlatState::open(cfg_for(dir.clone(), 3)).unwrap();
    check_window(&fs, &snaps, 3, &mut rng, true);
    for seq in 16..=18u32 {
        let changes = random_changes(&mut rng, &model, 50, 20, 10);
        let root = apply_checked(&mut fs, &mut model, seq, &changes);
        snaps.insert(seq, (root, model.clone()));
    }
    check_window(&fs, &snaps, 3, &mut rng, true);
    drop(fs);
    // The checkpoint on disk still holds the ten versions of the first run, so a
    // wider window is filled straight away with what is really there.
    let mut fs = FlatState::open(cfg_for(dir, 6)).unwrap();
    assert_eq!(fs.recovery_report().replayed_ledgers, 3);
    check_window(&fs, &snaps, 6, &mut rng, true);
    for seq in 19..=25u32 {
        let changes = random_changes(&mut rng, &model, 50, 20, 10);
        let root = apply_checked(&mut fs, &mut model, seq, &changes);
        snaps.insert(seq, (root, model.clone()));
    }
    check_window(&fs, &snaps, 6, &mut rng, true);
}
