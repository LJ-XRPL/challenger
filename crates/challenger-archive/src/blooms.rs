//! Per-1M-Ledger Account Bloom Filter Builder (`state_v3/{base:09}.bloom.zst`).
//!
//! Scans `acct_idx_v3/{s:09}.roar.zst` shards across each 1,000,000-ledger window,
//! inserts every touched 20-byte `AccountId` into a 2 MiB (2^24 bit, k=5) Bloom filter,
//! compresses with zstd-6 (~10–600 KB per window, ~40 MB total for 13 years), and uploads
//! to R2 so relays can skip `acct_idx_v3` delta scans in 1 microsecond for untouched accounts.

use crate::r2::ObjectStore;
use sha2::{Digest, Sha256};
use std::io::{Cursor, Read};
use std::sync::Arc;
use std::time::Instant;
use tracing::{info, warn};

pub const BLOOM_BYTES: usize = 2 * 1024 * 1024; // 16,777,216 bits (2^24)
pub const BLOOM_MASK: u32 = (BLOOM_BYTES as u32 * 8) - 1;

#[inline]
pub fn bloom_hashes(acct_bytes: &[u8; 20]) -> [u32; 5] {
    let d = Sha256::digest(acct_bytes);
    let mut out = [0u32; 5];
    for (i, slot) in out.iter_mut().enumerate() {
        let p = i * 4;
        let w = u32::from_le_bytes([d[p], d[p + 1], d[p + 2], d[p + 3]]);
        *slot = w & BLOOM_MASK;
    }
    out
}

#[inline]
fn bloom_insert(bits: &mut [u8], acct_bytes: &[u8; 20]) {
    for h in bloom_hashes(acct_bytes) {
        bits[(h >> 3) as usize] |= 1u8 << (h & 7);
    }
}

pub async fn run_build_blooms(
    store: Arc<ObjectStore>,
    from_seq: u32,
    to_seq: u32,
    window: u32,
    zstd_level: i32,
    overwrite: bool,
) -> Result<(), String> {
    if window == 0 {
        return Err("bloom window must be non-zero".into());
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

        if shards_found > 0 {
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
                acct_hits = unique_insertions,
                comp_kb = kb,
                ms = t_win.elapsed().as_millis() as u64,
                "uploaded CHALBLOOM v1 window to R2"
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
    let count = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
    let mut out = Vec::with_capacity(count.min(raw.len().saturating_sub(12) / 24));
    let mut pos = 12usize;
    for _ in 0..count {
        if raw.len().saturating_sub(pos) < 24 {
            return Err("truncated CHALROAR entry header".into());
        }
        let mut acct = [0u8; 20];
        acct.copy_from_slice(&raw[pos..pos + 20]);
        let blen = u32::from_le_bytes(raw[pos + 20..pos + 24].try_into().unwrap()) as usize;
        pos += 24;
        if raw.len().saturating_sub(pos) < blen {
            return Err("truncated CHALROAR bitmap payload".into());
        }
        out.push(acct);
        pos += blen;
    }
    Ok(out)
}
