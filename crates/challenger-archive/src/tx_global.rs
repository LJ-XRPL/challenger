//! Global 256-Shard `tx` Prefix Index Builder (`CHALTXG1` -> `tx_global/{b0:02x}.idx`).
//!
//! 1-pass scatter over all `tx_idx_v3/{base:09}.txfp.zst` shards into 256 local bucket files
//! keyed by `tx_hash[0]`, followed by parallel rayon sort + 4,096-sub-bucket 16 KB header
//! generation and upload to R2. Relays pre-warm all 256 headers (4 MB total RAM) and resolve
//! ANY unhinted 2013–2026 XRPL tx hash in 1 single ~60 KB R2 Range-GET (~35 ms).

use crate::r2::ObjectStore;
use rayon::prelude::*;
use std::fs::{self, File, OpenOptions};
use std::io::{BufWriter, Cursor, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
use tracing::{info, warn};

pub const TXG_MAGIC: &[u8; 8] = b"CHALTXG1";
pub const TXG_VERSION: u32 = 1;
pub const TXG_SUB_BUCKETS: usize = 4096; // 12 bits: (p8[1] << 4) | (p8[2] >> 4)
pub const TXG_HEADER_BYTES: usize = 16 + (TXG_SUB_BUCKETS + 1) * 4; // 16,404 bytes

pub async fn run_build_tx_global(
    store: Arc<ObjectStore>,
    from_seq: u32,
    to_seq: u32,
    work_dir: PathBuf,
    overwrite: bool,
) -> Result<(), String> {
    let t_all = Instant::now();
    fs::create_dir_all(&work_dir).map_err(|e| format!("create work_dir: {e}"))?;

    let scatter_done_marker = work_dir.join(".scatter_done");
    if !scatter_done_marker.exists() {
        info!(from = from_seq, to = to_seq, dir = %work_dir.display(), "phase 1: scattering tx_idx_v3 into 256 shards");
        let mut writers: Vec<BufWriter<File>> = Vec::with_capacity(256);
        for b0 in 0..256u16 {
            let p = work_dir.join(format!("{b0:02x}.raw"));
            let f = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(&p)
                .map_err(|e| format!("open {}: {e}", p.display()))?;
            writers.push(BufWriter::with_capacity(256 * 1024, f));
        }

        let start_base = ((from_seq.max(32_000)) / 1000) * 1000;
        let end_base = (to_seq / 1000) * 1000;
        const BATCH: u32 = 32;
        let mut base = start_base;
        let mut packs_done: u64 = 0;
        let mut total_txs: u64 = 0;

        while base <= end_base {
            let mut handles = Vec::with_capacity(BATCH as usize);
            for i in 0..BATCH {
                let b = base + i * 1000;
                if b > end_base {
                    break;
                }
                let st = Arc::clone(&store);
                handles.push(tokio::spawn(async move {
                    let key = format!("tx_idx_v3/{b:09}.txfp.zst");
                    for attempt in 1..=3 {
                        match st.get(&key).await {
                            Ok(Some(comp)) => {
                                let raw = tokio::task::spawn_blocking(move || {
                                    zstd::decode_all(Cursor::new(&comp)).ok()
                                })
                                .await
                                .ok()
                                .flatten();
                                return raw;
                            }
                            Ok(None) => return None,
                            Err(e) => {
                                if attempt == 3 {
                                    warn!(key, err = %e, "failed tx_idx_v3 fetch");
                                }
                                tokio::time::sleep(std::time::Duration::from_millis(250 * attempt))
                                    .await;
                            }
                        }
                    }
                    None
                }));
            }

            for h in handles {
                if let Ok(Some(raw)) = h.await {
                    if raw.len() >= 12 && &raw[0..8] == b"CHALTXFP" {
                        let count = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
                        let max_end = raw.len().min(12 + count * 12);
                        let mut pos = 12usize;
                        while pos + 12 <= max_end {
                            let rec = &raw[pos..pos + 12];
                            let b0 = rec[0] as usize;
                            writers[b0]
                                .write_all(rec)
                                .map_err(|e| format!("write shard {b0:02x}: {e}"))?;
                            total_txs += 1;
                            pos += 12;
                        }
                        packs_done += 1;
                    }
                }
            }

            base = base.saturating_add(BATCH * 1000);
            if packs_done % 1000 < BATCH as u64 {
                info!(
                    at_seq = base.min(end_base),
                    packs = packs_done,
                    txs = total_txs,
                    elapsed_s = t_all.elapsed().as_secs(),
                    "tx_global scatter progress"
                );
            }
        }

        for w in &mut writers {
            w.flush().map_err(|e| format!("flush shard: {e}"))?;
        }
        drop(writers);
        fs::write(&scatter_done_marker, format!("{total_txs}\n"))
            .map_err(|e| format!("write marker: {e}"))?;
        info!(
            packs = packs_done,
            total_txs,
            elapsed_s = t_all.elapsed().as_secs(),
            "phase 1 scatter complete"
        );
    } else {
        info!("resuming phase 2 (scatter already complete)");
    }

    // Phase 2: Sort each shard in RAM, build 16 KB 4096-sub-bucket header, upload to R2
    let mut uploaded = 0usize;
    for b0 in 0..256u16 {
        let key = format!("tx_global/{b0:02x}.idx");
        let raw_path = work_dir.join(format!("{b0:02x}.raw"));
        if !overwrite && store.exists(&key).await.unwrap_or(false) {
            let _ = fs::remove_file(&raw_path);
            continue;
        }
        if !raw_path.exists() {
            continue;
        }

        let t_s = Instant::now();
        let raw_path_c = raw_path.clone();
        let (out_bytes, entry_count) =
            tokio::task::spawn_blocking(move || -> Result<(Vec<u8>, usize), String> {
                let bytes = fs::read(&raw_path_c)
                    .map_err(|e| format!("read {}: {e}", raw_path_c.display()))?;
                let n = bytes.len() / 12;
                let mut recs: Vec<([u8; 8], u32)> = Vec::with_capacity(n);
                for i in 0..n {
                    let p = i * 12;
                    let mut p8 = [0u8; 8];
                    p8.copy_from_slice(&bytes[p..p + 8]);
                    let seq = u32::from_le_bytes(bytes[p + 8..p + 12].try_into().unwrap());
                    recs.push((p8, seq));
                }
                recs.par_sort_unstable();
                recs.dedup();
                let count = recs.len();

                // Build 4,096-sub-bucket cumulative offset table (12 bits: p8[1] << 4 | p8[2] >> 4)
                let mut counts = vec![0u32; TXG_SUB_BUCKETS];
                for (p8, _) in &recs {
                    let sb = ((p8[1] as usize) << 4) | ((p8[2] as usize) >> 4);
                    counts[sb] += 1;
                }
                let mut out = Vec::with_capacity(TXG_HEADER_BYTES + count * 12);
                out.extend_from_slice(TXG_MAGIC);
                out.extend_from_slice(&TXG_VERSION.to_le_bytes());
                out.extend_from_slice(&(count as u32).to_le_bytes());
                let mut acc = 0u32;
                for c in counts {
                    out.extend_from_slice(&acc.to_le_bytes());
                    acc += c;
                }
                out.extend_from_slice(&acc.to_le_bytes());
                for (p8, seq) in recs {
                    out.extend_from_slice(&p8);
                    out.extend_from_slice(&seq.to_le_bytes());
                }
                Ok((out, count))
            })
            .await
            .map_err(|e| e.to_string())??;

        let mb = out_bytes.len() as f64 / 1_048_576.0;
        for attempt in 1..=3 {
            match store
                .put(&key, out_bytes.clone(), "application/octet-stream")
                .await
            {
                Ok(()) => break,
                Err(e) if attempt < 3 => {
                    warn!(key, attempt, err = %e, "retrying tx_global PUT");
                    tokio::time::sleep(std::time::Duration::from_secs(2 * attempt)).await;
                }
                Err(e) => return Err(e),
            }
        }
        let _ = fs::remove_file(&raw_path);
        uploaded += 1;
        info!(
            shard = format!("{b0:02x}"),
            entries = entry_count,
            mb = format!("{mb:.2}"),
            ms = t_s.elapsed().as_millis() as u64,
            "uploaded CHALTXG1 shard to R2"
        );
    }

    let _ = fs::remove_file(&scatter_done_marker);
    info!(
        shards_uploaded = uploaded,
        elapsed_secs = t_all.elapsed().as_secs(),
        "ALL_TX_GLOBAL_SHARDS_COMPLETE"
    );
    Ok(())
}
