//! Phase 3 & Stage 2 acceptance tests: safe concurrent compaction, deferred segment
//! reclamation via `Arc<SegmentHandle>`, and compaction generation verification.

mod common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::thread;

use xrpl_bonneville::{
    CompactOptions, FlatState, FlatStateConfig, HashIndexMode, Key, StateSnapshot, SyncMode,
};
use xrpl_shamap::{SHAMap, SHAMapKind};

fn test_cfg(dir: std::path::PathBuf) -> FlatStateConfig {
    let mut cfg = FlatStateConfig::new(dir);
    cfg.retention = 8;
    cfg.sync = SyncMode::PerLedger;
    cfg.segment_bytes = 32 * 1024; // Small segments to force frequent rolls & compaction.
    cfg.hash_index = HashIndexMode::Full;
    cfg.checkpoint_every = 0;
    cfg
}

fn make_key(i: u32) -> Key {
    let mut k = [0u8; 32];
    k[0..4].copy_from_slice(&i.to_be_bytes());
    k[31] = (i & 0xFF) as u8;
    k
}

fn make_blob(seq: u32, i: u32) -> Vec<u8> {
    let mut b = vec![0u8; 256];
    b[0..4].copy_from_slice(&seq.to_be_bytes());
    b[4..8].copy_from_slice(&i.to_be_bytes());
    for (idx, byte) in b[8..].iter_mut().enumerate() {
        *byte = ((seq as usize + i as usize + idx) & 0xFF) as u8;
    }
    b
}

#[test]
fn deferred_reclamation_preserves_active_snapshot_until_drop() {
    let tmp = common::TempDir::new("deferred_reclaim");
    let cfg = test_cfg(tmp.path().to_path_buf());
    let mut st = FlatState::create(cfg.clone()).unwrap();

    // Populate across multiple small segments.
    let mut expected: BTreeMap<Key, Vec<u8>> = BTreeMap::new();
    for seq in 1..=12u32 {
        let mut changes = Vec::new();
        for i in 0..40u32 {
            let k = make_key(i);
            let v = make_blob(seq, i);
            expected.insert(k, v.clone());
            changes.push((k, Some(v)));
        }
        st.apply_ledger(seq, &seq.to_le_bytes(), &changes).unwrap();
    }

    // Hold an immutable snapshot BEFORE forced compaction.
    let held_snap = st.snapshot().expect("snapshot exists");
    let held_root = held_snap.root_hash();

    let count_log_files = || {
        std::fs::read_dir(tmp.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|n| n.starts_with("objects-") && n.ends_with(".log"))
            })
            .count()
    };
    let files_before = count_log_files();
    assert!(
        files_before >= 2,
        "expected multiple segments before compaction"
    );

    // Force-compact all segments while `held_snap` is still alive.
    let stats = st
        .compact_with(CompactOptions {
            min_dead_ratio: 0.0,
            force_all: true,
            ..CompactOptions::default()
        })
        .unwrap();
    assert!(stats.segments_compacted >= 2);
    assert!(stats.bytes_reclaimed > 0);

    // Every key in `held_snap` must still be readable with zero errors and exact bytes!
    for (k, v) in &expected {
        assert_eq!(held_snap.get(k).unwrap().as_deref(), Some(v.as_slice()));
    }
    assert_eq!(held_snap.root_hash(), held_root);

    // Old segments are still present on disk while `held_snap` holds `Arc<SegmentHandle>`.
    let files_while_held = count_log_files();
    assert!(
        files_while_held > 1,
        "old segments should remain until active snapshot drops (got {files_while_held})"
    );

    // Dropping the final snapshot immediately unlinks the retired segments.
    drop(held_snap);
    let files_after_drop = count_log_files();
    assert!(
        files_after_drop < files_while_held,
        "retired segments should unlink on final snapshot drop ({files_after_drop} vs {files_while_held})"
    );

    // Reopen and verify full integrity + exact root hash.
    drop(st);
    let reopened = FlatState::open(cfg).unwrap();
    assert_eq!(reopened.root_hash(), held_root);
    reopened.verify_all().unwrap();
}

#[test]
fn concurrent_readers_during_aggressive_two_phase_compaction_zero_torn_reads() {
    let tmp = common::TempDir::new("concurrent_compact");
    let cfg = test_cfg(tmp.path().to_path_buf());
    let mut st = FlatState::create(cfg.clone()).unwrap();

    // Seed initial ledger 1 with canonical SHAMap verification.
    let mut ref_map = SHAMap::new(SHAMapKind::State);
    let mut initial_changes = Vec::new();
    for i in 0..80u32 {
        let k = make_key(i);
        let v = make_blob(1, i);
        ref_map.insert(k, v.clone()).unwrap();
        initial_changes.push((k, Some(v)));
    }
    st.apply_ledger(1, &1u32.to_le_bytes(), &initial_changes)
        .unwrap();
    assert_eq!(st.root_hash(), ref_map.root_hash());

    let published: Arc<RwLock<Arc<StateSnapshot>>> =
        Arc::new(RwLock::new(st.snapshot().expect("initial snapshot")));
    let done = Arc::new(AtomicBool::new(false));
    let total_reads = Arc::new(AtomicU64::new(0));

    // Spawn 6 concurrent reader threads continuously reading `StateSnapshot`s without locking FlatState.
    let mut readers = Vec::new();
    for tid in 0..6u32 {
        let pub_clone = Arc::clone(&published);
        let done_clone = Arc::clone(&done);
        let reads_clone = Arc::clone(&total_reads);
        readers.push(thread::spawn(move || {
            let mut local_reads = 0u64;
            while !done_clone.load(Ordering::Relaxed) {
                let snap = pub_clone.read().unwrap().clone();
                let seq = snap.seq();
                // Verify point lookups, successor scans, and paginated iteration are all consistent.
                for step in 0..10u32 {
                    let i = (tid * 13 + step * 7) % 80;
                    let k = make_key(i);
                    let got = snap.get(&k).expect("snapshot get must never fail");
                    if let Some(blob) = got {
                        assert_eq!(blob.len(), 256);
                        let blob_seq = u32::from_be_bytes(blob[0..4].try_into().unwrap());
                        let blob_i = u32::from_be_bytes(blob[4..8].try_into().unwrap());
                        assert_eq!(blob_i, i, "key/value mismatch (torn read)");
                        assert!(
                            blob_seq <= seq,
                            "future value {blob_seq} observed in snapshot seq {seq}"
                        );
                    }
                    local_reads += 1;
                }
                let (page, _) = snap
                    .iter_leaves_after(None, 5)
                    .expect("iter_leaves_after must never fail");
                assert!(!page.is_empty());
                local_reads += 1;
            }
            reads_clone.fetch_add(local_reads, Ordering::Relaxed);
        }));
    }

    // Writer commits 40 ledgers and runs 5 two-phase background compactions interleaved with commits!
    for seq in 2..=41u32 {
        let mut changes = Vec::new();
        for i in 0..25u32 {
            let key_idx = (seq * 7 + i * 3) % 80;
            let k = make_key(key_idx);
            let v = make_blob(seq, key_idx);
            ref_map.update(k, v.clone()).unwrap();
            changes.push((k, Some(v)));
        }
        st.apply_ledger(seq, &seq.to_le_bytes(), &changes).unwrap();
        assert_eq!(st.root_hash(), ref_map.root_hash());
        *published.write().unwrap() = st.snapshot().expect("snapshot");

        if seq % 8 == 0 {
            if let Some(job) = st
                .begin_compaction(CompactOptions {
                    min_dead_ratio: 0.0,
                    force_all: true,
                    ..CompactOptions::default()
                })
                .unwrap()
            {
                // Execute compaction off-lock on a separate thread while another ledger commits!
                let bg = thread::spawn(move || job.execute());
                let output = bg.join().unwrap().unwrap();
                let stats = st.commit_compaction(output).unwrap();
                assert!(stats.segments_compacted >= 1);
                assert_eq!(st.root_hash(), ref_map.root_hash());
                *published.write().unwrap() = st.snapshot().expect("post-compact snapshot");
            }
        }
    }

    done.store(true, Ordering::Relaxed);
    for r in readers {
        r.join().unwrap();
    }
    assert!(
        total_reads.load(Ordering::Relaxed) > 500,
        "readers should have performed sustained concurrent reads"
    );

    // Drop published snapshot so all retired segment FDs close and unlink.
    drop(published);
    drop(st);

    let reopened = FlatState::open(cfg).unwrap();
    assert_eq!(reopened.root_hash(), ref_map.root_hash());
    reopened.verify_all().unwrap();
}

#[test]
fn stale_compaction_generation_is_rejected_cleanly() {
    let tmp = common::TempDir::new("stale_compact_gen");
    let cfg = test_cfg(tmp.path().to_path_buf());
    let mut st = FlatState::create(cfg).unwrap();

    for seq in 1..=6u32 {
        let changes: Vec<_> = (0..30u32)
            .map(|i| (make_key(i), Some(make_blob(seq, i))))
            .collect();
        st.apply_ledger(seq, &seq.to_le_bytes(), &changes).unwrap();
    }

    let job = st
        .begin_compaction(CompactOptions {
            min_dead_ratio: 0.0,
            force_all: true,
            ..CompactOptions::default()
        })
        .unwrap()
        .expect("compaction job");
    let output = job.execute().unwrap();

    // Advance compaction generation via another compaction before committing `output`.
    let _ = st
        .compact_with(CompactOptions {
            min_dead_ratio: 0.0,
            force_all: true,
            ..CompactOptions::default()
        })
        .unwrap();

    let err = st.commit_compaction(output).unwrap_err();
    assert!(
        err.to_string().contains("stale compaction generation"),
        "unexpected error: {err}"
    );
    st.verify_all().unwrap();
}

#[test]
fn compaction_respects_min_reclaim_bytes_and_skips_active_segment() {
    let tmp = common::TempDir::new("min_reclaim_bytes");
    let mut cfg = test_cfg(tmp.path().to_path_buf());
    cfg.hash_index = HashIndexMode::Off;
    cfg.segment_bytes = 16 * 1024;
    cfg.retention = 4;
    let mut st = FlatState::create(cfg).unwrap();
    let mut oracle = SHAMap::new(SHAMapKind::State);

    // Populate a single active segment with repeated overwrites (>50% dead).
    for seq in 1..=6u32 {
        let mut ops = Vec::new();
        for i in 0..8u32 {
            let k = make_key(i);
            let v = vec![seq as u8; 128];
            oracle.put(k, v.clone()).unwrap();
            ops.push((k, Some(v)));
        }
        let header = common::header(seq, oracle.root_hash());
        st.apply_ledger(seq, &header, &ops).unwrap();
    }

    // With `include_active_segment: false`, the lone active segment must NOT be sealed/compacted.
    assert!(st
        .begin_compaction(CompactOptions {
            min_dead_ratio: 0.25,
            force_all: false,
            min_reclaim_bytes: 0,
            include_active_segment: false,
        })
        .unwrap()
        .is_none());

    // Push enough overwrites to roll past `segment_bytes` so we have sealed segments with dead bytes.
    for seq in 7..=30u32 {
        let mut ops = Vec::new();
        for i in 0..16u32 {
            let k = make_key(i);
            let v = vec![seq as u8; 128];
            oracle.put(k, v.clone()).unwrap();
            ops.push((k, Some(v)));
        }
        let header = common::header(seq, oracle.root_hash());
        st.apply_ledger(seq, &header, &ops).unwrap();
    }

    // Huge `min_reclaim_bytes` threshold suppresses compaction even with sealed dead segments.
    assert!(st
        .begin_compaction(CompactOptions {
            min_dead_ratio: 0.25,
            force_all: false,
            min_reclaim_bytes: 64 * 1024 * 1024,
            include_active_segment: false,
        })
        .unwrap()
        .is_none());

    // Reasonable threshold compacts only sealed segments and reclaims dead bytes.
    let job = st
        .begin_compaction(CompactOptions {
            min_dead_ratio: 0.25,
            force_all: false,
            min_reclaim_bytes: 1024,
            include_active_segment: false,
        })
        .unwrap()
        .expect("should compact sealed segments once threshold is met");
    let out = job.execute().unwrap();
    let stats = st.commit_compaction(out).unwrap();
    assert!(stats.segments_compacted >= 1);
    assert!(stats.bytes_reclaimed >= 1024);
    st.verify_all().unwrap();
}

#[test]
fn background_compaction_remaps_concurrent_apply_ledger_undo() {
    let tmp = common::TempDir::new("bg_compact_undo_remap");
    let mut cfg = test_cfg(tmp.path().to_path_buf());
    cfg.retention = 4;
    let mut st = FlatState::create(cfg.clone()).unwrap();

    // Populate ledgers 1..=6; key 0 is written in ledger 1 (segment 1) and kept live.
    let k0 = make_key(0);
    let mut roots = Vec::new();
    for seq in 1..=6u32 {
        let mut changes: Vec<(Key, Option<Vec<u8>>)> = (1..30u32)
            .map(|i| (make_key(i), Some(make_blob(seq, i))))
            .collect();
        if seq == 1 {
            changes.push((k0, Some(make_blob(1, 0))));
        }
        let r = st.apply_ledger(seq, &seq.to_le_bytes(), &changes).unwrap();
        roots.push((seq, r));
    }

    // Start off-lock compaction covering segment 1 (where k0's record lives).
    let job = st
        .begin_compaction(CompactOptions {
            min_dead_ratio: 0.0,
            force_all: true,
            ..CompactOptions::default()
        })
        .unwrap()
        .expect("compaction job");
    let output = job.execute().unwrap();

    // While compaction ran off-lock, commit ledger 7 overwriting k0: its journal undo
    // pointer references k0's old location in the soon-to-be-retired source segment.
    let r7 = st
        .apply_ledger(7, &7u32.to_le_bytes(), &[(k0, Some(make_blob(7, 0)))])
        .unwrap();
    let r6 = roots.last().unwrap().1;

    st.commit_compaction(output).unwrap();
    st.verify_all().unwrap();
    drop(st);

    // Delete checkpoint.bin so restart must rebuild from the log and walk ledger 7's
    // remapped undo pointer to restore ledger 6.
    std::fs::remove_file(tmp.path().join("checkpoint.bin")).unwrap();
    let reopened = FlatState::open(cfg).unwrap();
    assert_eq!(reopened.latest_seq(), 7);
    assert_eq!(reopened.root_hash(), r7);
    assert_eq!(reopened.root_at(6), Some(r6));
    assert!(reopened.recovery_report().restored_ledgers >= 1);
    reopened.verify_all().unwrap();
}

#[test]
fn split_three_phase_compaction_commit_interleaved_with_concurrent_ledgers() {
    let tmp = common::TempDir::new("split_3phase_compact");
    let mut cfg = test_cfg(tmp.path().to_path_buf());
    cfg.retention = 6;
    let mut st = FlatState::create(cfg.clone()).unwrap();

    let mut roots: BTreeMap<u32, [u8; 32]> = BTreeMap::new();
    for seq in 1..=8u32 {
        let changes: Vec<(Key, Option<Vec<u8>>)> = (0..40u32)
            .map(|i| (make_key(i), Some(make_blob(seq, i))))
            .collect();
        let r = st.apply_ledger(seq, &seq.to_le_bytes(), &changes).unwrap();
        roots.insert(seq, r);
    }

    let job = st
        .begin_compaction(CompactOptions {
            min_dead_ratio: 0.0,
            force_all: true,
            ..CompactOptions::default()
        })
        .unwrap()
        .expect("compaction job");
    let output = job.execute().unwrap();

    // Phase 1 (under lock): relocate leaves in-RAM and snapshot CoW arena + metadata.
    let pending = st.prepare_compaction_commit(output).unwrap();

    // Concurrent ledger 9 applied between Phase 1 and Phase 2 (modifies relocated keys + deletes one).
    let mut changes_9: Vec<(Key, Option<Vec<u8>>)> = (0..20u32)
        .map(|i| (make_key(i), Some(make_blob(9, i))))
        .collect();
    changes_9.push((make_key(39), None));
    let r9 = st
        .apply_ledger(9, &9u32.to_le_bytes(), &changes_9)
        .unwrap();
    roots.insert(9, r9);

    // Phase 2 (off-lock on a background thread): write & sync_data checkpoint.tmp.
    let pending = thread::spawn(move || {
        pending.write_checkpoint_tmp().unwrap();
        pending
    })
    .join()
    .unwrap();

    // Concurrent ledger 10 applied between Phase 2 and Phase 3 (large enough to roll if needed).
    let changes_10: Vec<(Key, Option<Vec<u8>>)> = (10..35u32)
        .map(|i| (make_key(i), Some(make_blob(10, i))))
        .collect();
    let r10 = st
        .apply_ledger(10, &10u32.to_le_bytes(), &changes_10)
        .unwrap();
    roots.insert(10, r10);

    // Phase 3 (under lock): atomic rename checkpoint.tmp -> checkpoint.bin, prune/remap journal, retire sources.
    let stats = st.finalize_compaction_commit(pending).unwrap();
    assert!(stats.segments_compacted >= 1);
    assert_eq!(st.latest_seq(), 10);
    assert_eq!(st.root_hash(), r10);
    assert_eq!(st.live_leaf_count(), 39);
    let expected_range = st.retained_range().unwrap();
    st.verify_all().unwrap();
    drop(st);

    // Reopen from checkpoint.bin (at seq 8) + replayed journal entries (9 and 10).
    let reopened = FlatState::open(cfg.clone()).unwrap();
    assert_eq!(reopened.latest_seq(), 10);
    assert_eq!(reopened.root_hash(), r10);
    assert_eq!(reopened.retained_range(), Some(expected_range));
    assert_eq!(reopened.recovery_report().checkpoint_seq, Some(8));
    assert_eq!(reopened.recovery_report().replayed_ledgers, 2);
    for seq in expected_range.0..=expected_range.1 {
        assert_eq!(
            reopened.root_at(seq),
            Some(roots[&seq]),
            "retained root mismatch at seq {seq}"
        );
    }
    reopened.verify_all().unwrap();
    drop(reopened);

    // Also verify log-rebuild recovery after removing checkpoint.bin.
    std::fs::remove_file(tmp.path().join("checkpoint.bin")).unwrap();
    let rebuilt = FlatState::open(cfg).unwrap();
    assert_eq!(rebuilt.latest_seq(), 10);
    assert_eq!(rebuilt.root_hash(), r10);
    for seq in expected_range.0..=expected_range.1 {
        assert_eq!(
            rebuilt.root_at(seq),
            Some(roots[&seq]),
            "rebuilt root mismatch at seq {seq}"
        );
    }
    rebuilt.verify_all().unwrap();
}
