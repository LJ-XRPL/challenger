//! Per-1M-Ledger Account Bloom Filter Builder (`state_v3/{base:09}.bloom.zst`).
//!
//! Scans `acct_idx_v3/{s:09}.roar.zst` shards across each 1,000,000-ledger window,
//! inserts every touched 20-byte `AccountId` into a 2 MiB (2^24 bit, k=5) Bloom filter,
//! compresses with zstd-6 (~10–600 KB per window, ~40 MB total for 13 years), and uploads
//! to R2 so relays can skip `acct_idx_v3` delta scans in 1 microsecond for untouched accounts.

use crate::binary::extract_nfts_from_roar;
use crate::nft_idx::XLS20_ACTIVATION_LEDGER;
use crate::r2::ObjectStore;
use sha2::{Digest, Sha256};
use std::io::{Cursor, Read};
use std::sync::Arc;
use std::time::Instant;
use tracing::{info, warn};

pub const BLOOM_BYTES: usize = 2 * 1024 * 1024; // 16,777,216 bits (2^24)
pub const BLOOM_MASK: u32 = (BLOOM_BYTES as u32 * 8) - 1;
pub const BLOOM_WINDOW_LEDGERS: u32 = 1_000_000;

#[inline]
pub fn bloom_hashes_bytes(key: &[u8]) -> [u32; 5] {
    let d = Sha256::digest(key);
    let mut out = [0u32; 5];
    for (i, slot) in out.iter_mut().enumerate() {
        let p = i * 4;
        let w = u32::from_le_bytes([d[p], d[p + 1], d[p + 2], d[p + 3]]);
        *slot = w & BLOOM_MASK;
    }
    out
}

#[inline]
pub fn bloom_hashes(acct_bytes: &[u8; 20]) -> [u32; 5] {
    bloom_hashes_bytes(acct_bytes)
}

#[inline]
pub fn bloom_hashes_32(nft_id: &[u8; 32]) -> [u32; 5] {
    bloom_hashes_bytes(nft_id)
}

/// Sets the 5 bit positions `indices` in `bits`.
///
/// Returns `false` without mutating `bits` if `bits` is empty or if any bit index
/// maps outside `bits` (`(h >> 3) >= bits.len()`).
#[inline]
pub fn bloom_set_indices(bits: &mut [u8], indices: [usize; 5]) -> bool {
    if bits.is_empty() || indices.iter().any(|&h| (h >> 3) >= bits.len()) {
        return false;
    }
    for h in indices {
        bits[h >> 3] |= 1u8 << (h & 7);
    }
    true
}

/// Tests whether all 5 bit positions `indices` are set in `bits`.
///
/// Fails closed (`false`) if `bits` is empty or if any bit index maps outside `bits`.
#[inline]
pub fn bloom_test_indices(bits: &[u8], indices: [usize; 5]) -> bool {
    if bits.is_empty() || indices.iter().any(|&h| (h >> 3) >= bits.len()) {
        return false;
    }
    indices
        .into_iter()
        .all(|h| (bits[h >> 3] & (1u8 << (h & 7))) != 0)
}

#[inline]
fn hashes_to_indices(hashes: [u32; 5]) -> [usize; 5] {
    [
        hashes[0] as usize,
        hashes[1] as usize,
        hashes[2] as usize,
        hashes[3] as usize,
        hashes[4] as usize,
    ]
}

#[inline]
pub fn bloom_insert(bits: &mut [u8], acct_bytes: &[u8; 20]) -> bool {
    if bits.len() != BLOOM_BYTES {
        return false;
    }
    bloom_set_indices(bits, hashes_to_indices(bloom_hashes(acct_bytes)))
}

#[inline]
pub fn bloom_insert_32(bits: &mut [u8], nft_id: &[u8; 32]) -> bool {
    if bits.len() != BLOOM_BYTES {
        return false;
    }
    bloom_set_indices(bits, hashes_to_indices(bloom_hashes_32(nft_id)))
}

#[inline]
pub fn bloom_contains(bits: &[u8], acct_bytes: &[u8; 20]) -> bool {
    if bits.len() != BLOOM_BYTES {
        return false;
    }
    bloom_test_indices(bits, hashes_to_indices(bloom_hashes(acct_bytes)))
}

#[inline]
pub fn bloom_contains_32(bits: &[u8], nft_id: &[u8; 32]) -> bool {
    if bits.len() != BLOOM_BYTES {
        return false;
    }
    bloom_test_indices(bits, hashes_to_indices(bloom_hashes_32(nft_id)))
}

pub async fn run_build_blooms(
    store: Arc<ObjectStore>,
    from_seq: u32,
    to_seq: u32,
    window: u32,
    zstd_level: i32,
    overwrite: bool,
) -> Result<(), String> {
    if window != BLOOM_WINDOW_LEDGERS {
        return Err(format!(
            "bloom window must be exactly {BLOOM_WINDOW_LEDGERS} ledgers (got {window})"
        ));
    }
    let start_win = (from_seq / window) * window;
    let end_win = (to_seq / window) * window;
    let t_all = Instant::now();
    let mut built = 0usize;

    let mut win = start_win;
    while win <= end_win {
        let bloom_key = format!("state_v3/{win:09}.bloom.zst");
        if !overwrite && store.exists(&bloom_key).await.unwrap_or(false) {
            let Some(next) = win.checked_add(window) else {
                break;
            };
            win = next;
            continue;
        }

        let t_win = Instant::now();
        let mut bits = vec![0u8; BLOOM_BYTES];
        let mut unique_insertions: u64 = 0;
        let mut shards_found: u32 = 0;
        let mut expected_shards: u32 = 0;

        // 1,000 shards per 1M-ledger window (each shard covers 1,000 ledgers)
        let shard_count = window / 1000;
        const BATCH: u32 = 32;
        let mut s_idx = 0u32;

        while s_idx < shard_count {
            let end_i = (s_idx + BATCH).min(shard_count);
            let mut handles = Vec::with_capacity((end_i - s_idx) as usize);
            for i in s_idx..end_i {
                let Some(base) = i.checked_mul(1000).and_then(|off| win.checked_add(off)) else {
                    break;
                };
                if base < 32_000 {
                    continue;
                }
                expected_shards += 1;
                let st = Arc::clone(&store);
                handles.push(tokio::spawn(async move {
                    let key = format!("acct_idx_v3/{base:09}.roar.zst");
                    for attempt in 1..=3 {
                        match st.get(&key).await {
                            Ok(Some(comp)) => {
                                let res = tokio::task::spawn_blocking(move || {
                                    extract_accounts_from_roar(&comp)
                                })
                                .await
                                .map_err(|e| format!("join error decoding {key}: {e}"))?;
                                return res.map(Some);
                            }
                            Ok(None) => return Ok(None),
                            Err(e) => {
                                if attempt == 3 {
                                    warn!(key, err = %e, "failed acct_idx_v3 fetch");
                                    return Err(format!("failed acct_idx_v3 fetch {key}: {e}"));
                                }
                                tokio::time::sleep(std::time::Duration::from_millis(250 * attempt))
                                    .await;
                            }
                        }
                    }
                    Ok(None)
                }));
            }
            for h in handles {
                let maybe_accts = h
                    .await
                    .map_err(|e| format!("bloom shard task panicked: {e}"))??;
                if let Some(accts) = maybe_accts {
                    shards_found += 1;
                    unique_insertions += accts.len() as u64;
                    for a in &accts {
                        bloom_insert(&mut bits, a);
                    }
                }
            }
            s_idx = end_i;
        }

        if expected_shards > 0 && shards_found == expected_shards {
            let comp = tokio::task::spawn_blocking(move || zstd::bulk::compress(&bits, zstd_level))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| format!("zstd bloom: {e}"))?;
            let kb = comp.len() / 1024;
            store
                .put(&bloom_key, comp, "application/octet-stream")
                .await?;
            built += 1;
            info!(
                window = win,
                shards = shards_found,
                expected_shards,
                acct_hits = unique_insertions,
                comp_kb = kb,
                ms = t_win.elapsed().as_millis() as u64,
                "uploaded CHALBLOOM v1 window to R2"
            );
        } else if expected_shards > 0 {
            warn!(
                window = win,
                shards_found,
                expected_shards,
                missing = expected_shards - shards_found,
                "skipping state_v3 bloom upload: incomplete shard coverage"
            );
        }
        let Some(next) = win.checked_add(window) else {
            break;
        };
        win = next;
    }

    info!(
        windows_built = built,
        elapsed_secs = t_all.elapsed().as_secs(),
        "ALL_BLOOMS_COMPLETE"
    );
    Ok(())
}

fn extract_accounts_from_roar(comp: &[u8]) -> Result<Vec<[u8; 20]>, String> {
    const MAX_ROAR_DECOMPRESSED: u64 = 32 * 1024 * 1024;
    let mut dec = zstd::stream::Decoder::new(Cursor::new(comp)).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    dec.by_ref()
        .take(MAX_ROAR_DECOMPRESSED + 1)
        .read_to_end(&mut raw)
        .map_err(|e| e.to_string())?;
    if raw.len() as u64 > MAX_ROAR_DECOMPRESSED {
        return Err("CHALROAR exceeds 32 MiB decompressed limit".into());
    }
    if raw.len() < 12 || &raw[0..8] != b"CHALROAR" {
        return Err("invalid CHALROAR".into());
    }
    let count = u32::from_le_bytes(
        raw[8..12]
            .try_into()
            .map_err(|_| "invalid CHALROAR".to_string())?,
    ) as usize;
    let mut out = Vec::with_capacity(count.min(raw.len().saturating_sub(12) / 24));
    let mut pos = 12usize;
    for _ in 0..count {
        if raw.len().saturating_sub(pos) < 24 {
            return Err("truncated CHALROAR entry header".into());
        }
        let mut acct = [0u8; 20];
        acct.copy_from_slice(&raw[pos..pos + 20]);
        let blen = u32::from_le_bytes(
            raw[pos + 20..pos + 24]
                .try_into()
                .map_err(|_| "truncated CHALROAR entry header".to_string())?,
        ) as usize;
        pos += 24;
        if raw.len().saturating_sub(pos) < blen {
            return Err("truncated CHALROAR bitmap payload".into());
        }
        out.push(acct);
        pos += blen;
    }
    Ok(out)
}

/// Builds 1M-ledger `nft_bloom_v1/{win:09}.bloom.zst` Bloom filters (2 MiB, 2^24 bits, k=5,
/// SHA-256 over 32-byte `NFTokenID`) by scanning `nft_idx_v1/{base:09}.roar.zst` shards.
pub async fn run_build_nft_blooms(
    store: Arc<ObjectStore>,
    from_seq: u32,
    to_seq: u32,
    window: u32,
    zstd_level: i32,
    overwrite: bool,
) -> Result<(), String> {
    if window != BLOOM_WINDOW_LEDGERS {
        return Err(format!(
            "bloom window must be exactly {BLOOM_WINDOW_LEDGERS} ledgers (got {window})"
        ));
    }
    let eff_from = from_seq.max((XLS20_ACTIVATION_LEDGER / window) * window);
    let start_win = (eff_from / window) * window;
    let end_win = (to_seq / window) * window;
    let t_all = Instant::now();
    let mut built = 0usize;

    let mut win = start_win;
    while win <= end_win {
        let bloom_key = format!("nft_bloom_v1/{win:09}.bloom.zst");
        if !overwrite && store.exists(&bloom_key).await.unwrap_or(false) {
            let Some(next) = win.checked_add(window) else {
                break;
            };
            win = next;
            continue;
        }

        let t_win = Instant::now();
        let mut bits = vec![0u8; BLOOM_BYTES];
        let mut unique_insertions: u64 = 0;
        let mut shards_found: u32 = 0;
        let mut expected_shards: u32 = 0;

        let shard_count = window / 1000;
        const BATCH: u32 = 32;
        let mut s_idx = 0u32;

        while s_idx < shard_count {
            let end_i = (s_idx + BATCH).min(shard_count);
            let mut handles = Vec::with_capacity((end_i - s_idx) as usize);
            for i in s_idx..end_i {
                let Some(base) = i.checked_mul(1000).and_then(|off| win.checked_add(off)) else {
                    break;
                };
                if base.saturating_add(1000) <= XLS20_ACTIVATION_LEDGER {
                    continue;
                }
                expected_shards += 1;
                let st = Arc::clone(&store);
                handles.push(tokio::spawn(async move {
                    let key = format!("nft_idx_v1/{base:09}.roar.zst");
                    for attempt in 1..=3 {
                        match st.get(&key).await {
                            Ok(Some(comp)) => {
                                let res = tokio::task::spawn_blocking(move || {
                                    extract_nfts_from_roar(&comp)
                                })
                                .await
                                .map_err(|e| format!("join error decoding {key}: {e}"))?;
                                return res.map(Some);
                            }
                            Ok(None) => return Ok(None),
                            Err(e) => {
                                if attempt == 3 {
                                    warn!(key, err = %e, "failed nft_idx_v1 fetch");
                                    return Err(format!("failed nft_idx_v1 fetch {key}: {e}"));
                                }
                                tokio::time::sleep(std::time::Duration::from_millis(250 * attempt))
                                    .await;
                            }
                        }
                    }
                    Ok(None)
                }));
            }
            for h in handles {
                let maybe_nfts = h
                    .await
                    .map_err(|e| format!("nft bloom shard task panicked: {e}"))??;
                if let Some(nfts) = maybe_nfts {
                    shards_found += 1;
                    unique_insertions += nfts.len() as u64;
                    for id in &nfts {
                        bloom_insert_32(&mut bits, id);
                    }
                }
            }
            s_idx = end_i;
        }

        if expected_shards > 0 && shards_found == expected_shards {
            let comp = tokio::task::spawn_blocking(move || zstd::bulk::compress(&bits, zstd_level))
                .await
                .map_err(|e| e.to_string())?
                .map_err(|e| format!("zstd nft bloom: {e}"))?;
            let kb = comp.len() / 1024;
            store
                .put(&bloom_key, comp, "application/octet-stream")
                .await?;
            built += 1;
            info!(
                window = win,
                shards = shards_found,
                expected_shards,
                nft_hits = unique_insertions,
                comp_kb = kb,
                ms = t_win.elapsed().as_millis() as u64,
                "uploaded nft_bloom_v1 window to R2"
            );
        } else if expected_shards > 0 {
            warn!(
                window = win,
                shards_found,
                expected_shards,
                missing = expected_shards - shards_found,
                "skipping nft_bloom_v1 upload: incomplete shard coverage"
            );
        }
        let Some(next) = win.checked_add(window) else {
            break;
        };
        win = next;
    }

    info!(
        windows_built = built,
        elapsed_secs = t_all.elapsed().as_secs(),
        "ALL_NFT_BLOOMS_COMPLETE"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::encode_roaring_nft_index;
    use roaring::RoaringBitmap;
    use std::collections::BTreeMap;

    #[test]
    fn nft_bloom_32_byte_insert_and_lookup() {
        let mut bits = vec![0u8; BLOOM_BYTES];
        let present = [0xAB; 32];
        let absent = [0xCD; 32];
        assert!(!bloom_contains_32(&bits, &present));
        bloom_insert_32(&mut bits, &present);
        assert!(bloom_contains_32(&bits, &present));
        assert!(!bloom_contains_32(&bits, &absent));
    }

    #[tokio::test]
    async fn nft_bloom_requires_complete_shard_coverage() {
        let dir =
            std::env::temp_dir().join(format!("challenger-nft-bloom-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(ObjectStore::Local(dir.clone()));

        // Non-1M window must fail closed.
        let err = run_build_nft_blooms(Arc::clone(&store), 75_000_000, 75_000_000, 2_000, 1, true)
            .await
            .unwrap_err();
        assert!(err.contains("1000000"), "unexpected error: {err}");

        // Fixed 1,000,000-ledger window [75_000_000 .. 76_000_000); shards start at 75_443_000.
        let win = 75_000_000u32;
        let window = BLOOM_WINDOW_LEDGERS;
        let present = [0x42; 32];
        let absent = [0x99; 32];

        let first_base = (XLS20_ACTIVATION_LEDGER / 1000) * 1000;
        let last_base = win + window - 1000;

        let mut map = BTreeMap::new();
        let mut bm = RoaringBitmap::new();
        bm.insert(XLS20_ACTIVATION_LEDGER + 123);
        map.insert(present, bm);
        let first_shard_zst =
            zstd::encode_all(encode_roaring_nft_index(&map).unwrap().as_slice(), 1).unwrap();
        let empty_zst = zstd::encode_all(
            encode_roaring_nft_index(&BTreeMap::new())
                .unwrap()
                .as_slice(),
            1,
        )
        .unwrap();

        // Populate all shards except the final shard `last_base`.
        store
            .put(
                &format!("nft_idx_v1/{first_base:09}.roar.zst"),
                first_shard_zst,
                "application/zstd",
            )
            .await
            .unwrap();
        let mut b = first_base + 1000;
        while b < last_base {
            store
                .put(
                    &format!("nft_idx_v1/{b:09}.roar.zst"),
                    empty_zst.clone(),
                    "application/zstd",
                )
                .await
                .unwrap();
            b += 1000;
        }

        // Missing final shard => incomplete coverage => bloom MUST NOT be published.
        run_build_nft_blooms(Arc::clone(&store), win, win, window, 1, true)
            .await
            .unwrap();
        let bloom_key = format!("nft_bloom_v1/{win:09}.bloom.zst");
        assert!(
            !store.exists(&bloom_key).await.unwrap(),
            "incomplete nft_bloom_v1 window must NOT be published"
        );

        // Add final shard => 100% coverage => bloom MUST be published.
        store
            .put(
                &format!("nft_idx_v1/{last_base:09}.roar.zst"),
                empty_zst,
                "application/zstd",
            )
            .await
            .unwrap();

        run_build_nft_blooms(Arc::clone(&store), win, win, window, 1, true)
            .await
            .unwrap();
        let comp = store
            .get(&bloom_key)
            .await
            .unwrap()
            .expect("complete nft_bloom_v1 window must be published");
        let bits = zstd::decode_all(Cursor::new(comp)).unwrap();
        assert_eq!(bits.len(), BLOOM_BYTES);
        assert!(bloom_contains_32(&bits, &present));
        assert!(!bloom_contains_32(&bits, &absent));

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn state_bloom_requires_complete_shard_coverage_and_valid_window() {
        use crate::binary::encode_roaring_account_index;

        let dir = std::env::temp_dir().join(format!(
            "challenger-state-bloom-test-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let store = Arc::new(ObjectStore::Local(dir.clone()));

        // Any window != 1,000,000 must fail closed.
        for bad_window in [0u32, 1_500, 2_000, 500_000] {
            let err = run_build_blooms(Arc::clone(&store), 0, 0, bad_window, 1, true)
                .await
                .unwrap_err();
            assert!(err.contains("1000000"), "unexpected error: {err}");
        }

        // Fixed 1,000,000-ledger window [0 .. 1_000_000); shards start at 32_000.
        let win = 0u32;
        let window = BLOOM_WINDOW_LEDGERS;
        let present = [0x33; 20];
        let absent = [0x77; 20];

        let mut map = BTreeMap::new();
        let mut bm = RoaringBitmap::new();
        bm.insert(32_570);
        map.insert(present, bm);
        let first_shard_zst =
            zstd::encode_all(encode_roaring_account_index(&map).unwrap().as_slice(), 1).unwrap();
        let empty_zst = zstd::encode_all(
            encode_roaring_account_index(&BTreeMap::new())
                .unwrap()
                .as_slice(),
            1,
        )
        .unwrap();

        let last_base = window - 1000;
        store
            .put(
                "acct_idx_v3/000032000.roar.zst",
                first_shard_zst,
                "application/zstd",
            )
            .await
            .unwrap();
        let mut b = 33_000u32;
        while b < last_base {
            store
                .put(
                    &format!("acct_idx_v3/{b:09}.roar.zst"),
                    empty_zst.clone(),
                    "application/zstd",
                )
                .await
                .unwrap();
            b += 1000;
        }

        // Missing final shard 999_000 => incomplete coverage => bloom MUST NOT be published.
        run_build_blooms(Arc::clone(&store), win, win, window, 1, true)
            .await
            .unwrap();
        let bloom_key = format!("state_v3/{win:09}.bloom.zst");
        assert!(
            !store.exists(&bloom_key).await.unwrap(),
            "incomplete state_v3 bloom window must NOT be published"
        );

        // Add final shard 999_000 => 100% coverage => bloom MUST be published.
        store
            .put(
                &format!("acct_idx_v3/{last_base:09}.roar.zst"),
                empty_zst,
                "application/zstd",
            )
            .await
            .unwrap();

        run_build_blooms(Arc::clone(&store), win, win, window, 1, true)
            .await
            .unwrap();
        let comp = store
            .get(&bloom_key)
            .await
            .unwrap()
            .expect("complete state_v3 bloom window must be published");
        let bits = zstd::decode_all(Cursor::new(comp)).unwrap();
        assert_eq!(bits.len(), BLOOM_BYTES);
        assert!(bloom_contains(&bits, &present));
        assert!(!bloom_contains(&bits, &absent));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
