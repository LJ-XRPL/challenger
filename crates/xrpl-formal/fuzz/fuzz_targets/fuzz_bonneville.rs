#![no_main]

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use xrpl_bonneville::{
    FlatState, FlatStateConfig, FlatStateError, Hash, HashIndexMode, Key, SyncMode,
};

fn make_cfg(dir: &Path, hash_index: HashIndexMode, retention: u32, checkpoint_every: u32) -> FlatStateConfig {
    let mut cfg = FlatStateConfig::new(dir);
    cfg.sync = SyncMode::Never;
    cfg.hash_index = hash_index;
    cfg.record_cache_capacity = 64;
    cfg.retention = retention.max(1);
    cfg.segment_bytes = 4096; // small segments so multi-segment rotation is exercised
    cfg.checkpoint_every = checkpoint_every;
    cfg
}

fn collect_store_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .ok()
        .into_iter()
        .flatten()
        .filter_map(|e| e.ok().map(|ent| ent.path()))
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n != "LOCK" && !n.ends_with(".lock"))
        })
        .collect();
    files.sort();
    files
}

fn fuzz_raw_disk_bytes(dir: &Path, data: &[u8]) {
    if data.is_empty() || data.len() > 64 * 1024 {
        return;
    }
    let with_magic = (data[0] & 0x80) != 0;
    let payload = &data[1..];
    let n = payload.len();
    let a = n / 3;
    let b = (2 * n) / 3;

    if with_magic {
        let mut jnl = Vec::with_capacity(16 + a);
        jnl.extend_from_slice(b"XFSJNL01");
        jnl.extend_from_slice(&[0u8; 8]);
        jnl.extend_from_slice(&payload[..a]);
        let _ = fs::write(dir.join("journal.log"), &jnl);

        let mut seg_hdr = [0u8; 32];
        seg_hdr[..8].copy_from_slice(b"XFSLOG01");
        seg_hdr[8..12].copy_from_slice(&1u32.to_le_bytes());
        seg_hdr[12..16].copy_from_slice(&0u32.to_le_bytes());
        let crc = crc32c::crc32c(&seg_hdr[..28]);
        seg_hdr[28..32].copy_from_slice(&crc.to_le_bytes());

        let mut seg = Vec::with_capacity(32 + (n - b));
        seg.extend_from_slice(&seg_hdr);
        seg.extend_from_slice(&payload[b..]);
        let _ = fs::write(dir.join("objects-000001.log"), &seg);
    } else {
        let _ = fs::write(dir.join("journal.log"), &payload[..a]);
        let _ = fs::write(dir.join("objects-000001.log"), &payload[b..]);
    }
    let _ = fs::write(dir.join("checkpoint.bin"), &payload[a..b]);

    let cfg = make_cfg(dir, HashIndexMode::Recent, 4, 0);
    if let Ok(store) = FlatState::open(cfg) {
        let _ = store.root_hash();
        let _ = store.latest_seq();
        let _ = store.verify_all();
    }
}

fn fuzz_fault_injection(dir: &Path, data: &[u8]) {
    let mut u = Unstructured::new(data);

    let hi_mode = match u.int_in_range(0..=2).unwrap_or(1) {
        0 => HashIndexMode::Off,
        1 => HashIndexMode::Recent,
        _ => HashIndexMode::Full,
    };
    let retention = u.int_in_range(2..=6).unwrap_or(4);
    let checkpoint_every = u.int_in_range(0..=3).unwrap_or(2);

    let cfg = make_cfg(dir, hi_mode, retention, checkpoint_every);
    let Ok(mut store) = FlatState::create(cfg.clone()) else {
        return;
    };

    // 1. Commit 1..=6 valid ledgers with inserts, updates, and deletes
    let mut committed_roots: BTreeMap<u32, Hash> = BTreeMap::new();
    committed_roots.insert(0, store.root_hash());
    let num_ledgers = u.int_in_range(1..=6).unwrap_or(2);
    let mut tracked_keys: Vec<Key> = Vec::new();

    for seq in 1..=num_ledgers {
        let num_ops = u.int_in_range(1..=6).unwrap_or(2);
        let mut dedup: BTreeMap<Key, Option<Vec<u8>>> = BTreeMap::new();
        for _ in 0..num_ops {
            let is_delete: bool = u.arbitrary().unwrap_or(false);
            let key: Key = if is_delete && !tracked_keys.is_empty() {
                let idx = u.int_in_range(0..=tracked_keys.len() - 1).unwrap_or(0);
                tracked_keys[idx]
            } else {
                let k_id: u8 = u.int_in_range(0..=15).unwrap_or(0);
                let mut k = [0u8; 32];
                k[0] = k_id;
                k[31] = k_id.wrapping_mul(37);
                if !tracked_keys.contains(&k) {
                    tracked_keys.push(k);
                }
                k
            };
            if is_delete {
                dedup.insert(key, None);
            } else {
                let blob_len = u.int_in_range(16..=256).unwrap_or(64);
                let mut blob = vec![0u8; blob_len];
                let _ = u.fill_buffer(&mut blob);
                dedup.insert(key, Some(blob));
            }
        }
        let changes: Vec<(Key, Option<Vec<u8>>)> = dedup.into_iter().collect();
        // Empty header avoids raw rippled-header root check while exercising journal + slab commits
        let res = store.apply_ledger(seq, &[], &changes);
        assert!(
            res.is_ok(),
            "clean pre-fault apply_ledger failed at seq {seq}: {res:?}"
        );
        committed_roots.insert(seq, res.unwrap());
    }

    if u.arbitrary().unwrap_or(false) {
        let _ = store.checkpoint();
    }
    drop(store);

    // 2. Apply structured disk fault-injection mutations (truncation, byte flips, overwrite, append, delete)
    let num_faults = u.int_in_range(1..=6).unwrap_or(1);
    for _ in 0..num_faults {
        if u.is_empty() {
            break;
        }
        let files = collect_store_files(dir);
        if files.is_empty() {
            break;
        }
        let file_idx = u.int_in_range(0..=files.len() - 1).unwrap_or(0);
        let target = &files[file_idx];
        let fault_kind: u8 = u.int_in_range(0..=4).unwrap_or(0);

        match fault_kind {
            // 0: Truncate (torn tail, mid-record, mid-header, or 0 bytes)
            0 => {
                if let Ok(mut bytes) = fs::read(target) {
                    if !bytes.is_empty() {
                        let new_len = u.int_in_range(0..=bytes.len() - 1).unwrap_or(0);
                        bytes.truncate(new_len);
                        let _ = fs::write(target, &bytes);
                    }
                }
            }
            // 1: Bit/byte flip at arbitrary offset (magic, CRC32C, lengths, undo pointers, hashes)
            1 => {
                if let Ok(mut bytes) = fs::read(target) {
                    if !bytes.is_empty() {
                        let off = u.int_in_range(0..=bytes.len() - 1).unwrap_or(0);
                        let xor_mask: u8 = u.int_in_range(1..=255).unwrap_or(0xFF);
                        bytes[off] ^= xor_mask;
                        let _ = fs::write(target, &bytes);
                    }
                }
            }
            // 2: Overwrite a slice with arbitrary bytes
            2 => {
                if let Ok(mut bytes) = fs::read(target) {
                    if !bytes.is_empty() {
                        let off = u.int_in_range(0..=bytes.len() - 1).unwrap_or(0);
                        let patch_len = u.int_in_range(1..=32).unwrap_or(4);
                        let end = (off + patch_len).min(bytes.len());
                        let _ = u.fill_buffer(&mut bytes[off..end]);
                        let _ = fs::write(target, &bytes);
                    }
                }
            }
            // 3: Append trailing garbage bytes (torn write)
            3 => {
                if let Ok(mut bytes) = fs::read(target) {
                    let junk_len = u.int_in_range(1..=64).unwrap_or(8);
                    let mut junk = vec![0u8; junk_len];
                    let _ = u.fill_buffer(&mut junk);
                    bytes.extend_from_slice(&junk);
                    let _ = fs::write(target, &bytes);
                }
            }
            // 4: Delete file (e.g. missing checkpoint.bin forces log-rebuild; missing segment tests error handling)
            _ => {
                let _ = fs::remove_file(target);
            }
        }
    }

    // 3. Attempt crash-recovery open and verify no panics and root-hash integrity
    let reopen_hi = match u.int_in_range(0..=2).unwrap_or(1) {
        0 => HashIndexMode::Off,
        1 => HashIndexMode::Recent,
        _ => HashIndexMode::Full,
    };
    let reopen_cfg = make_cfg(dir, reopen_hi, retention, checkpoint_every);
    match FlatState::open(reopen_cfg) {
        Err(
            FlatStateError::Corrupt(_)
            | FlatStateError::Io(_)
            | FlatStateError::NotFound(_)
            | FlatStateError::RootMismatch { .. },
        ) => {
            // Expected when fault injection corrupts or removes on-disk store files.
        }
        Err(other) => {
            panic!("unexpected FlatState::open error after fault injection: {other:?}");
        }
        Ok(mut reopened) => {
            let seq = reopened.latest_seq();
            let root = reopened.root_hash();
            let _ = reopened.recovery_report();
            let _ = reopened.stats();
            let _ = reopened.detail();

            // Core Bonneville invariant: a reopened store must land on a known committed
            // sequence and its root hash must match the exact pre-crash root.
            let expected_root = committed_roots.get(&seq).unwrap_or_else(|| {
                panic!("Bonneville recovered unrecognized ledger sequence {seq}")
            });
            assert_eq!(
                root, *expected_root,
                "Bonneville recovered ledger {seq} with corrupted root hash"
            );

            match reopened.verify_all() {
                Ok(()) => {}
                Err(FlatStateError::Corrupt(_) | FlatStateError::Io(_)) => return,
                Err(other) => {
                    panic!("unexpected verify_all() error after fault injection: {other:?}");
                }
            }

            // Exercise post-recovery read & snapshot paths
            for key in &tracked_keys {
                let _ = reopened.get(key);
            }
            let _ = reopened.succ(&[0u8; 32], None);
            if let Some(snap) = reopened.snapshot() {
                assert_eq!(snap.root_hash(), root);
                for key in &tracked_keys {
                    let _ = snap.get(key);
                }
            }

            // Exercise one post-recovery commit if store recovered cleanly
            if seq > 0 && seq < u32::MAX {
                let mut k = [0xAAu8; 32];
                k[0] = (seq & 0xFF) as u8;
                let _ = reopened.apply_ledger(seq + 1, &[], &[(k, Some(vec![0x42; 32]))]);
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 64 * 1024 {
        return;
    }
    let dir = std::env::temp_dir().join(format!("fuzz-bonneville-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    if fs::create_dir_all(&dir).is_err() {
        return;
    }

    if data[0] & 1 == 0 {
        fuzz_fault_injection(&dir, &data[1..]);
    } else {
        fuzz_raw_disk_bytes(&dir, &data[1..]);
    }

    let _ = fs::remove_dir_all(&dir);
});
