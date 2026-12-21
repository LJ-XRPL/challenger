//! Challenger Lakehouse Periodic State Checkpoint Builder (`CHALSTATE v1`).
//!
//! High-throughput streaming pipeline:
//!   1. Auto-resumes from the latest `state_v3/manifest.json` checkpoint in R2 (or genesis `#32,570`).
//!   2. Continuously prefetches up to 24 `CHALPACK v3` packs in the background over HTTP (`$0` R2 egress).
//!   3. Decodes zstd ledgers, parses tx `meta` (`AffectedNodes`), and re-encodes SLEs in parallel
//!      across all CPU cores with `rayon`.
//!   4. Applies `StateOp`s sequentially into an O(1) `HashMap<[u8; 32], Vec<u8>>` and only sorts
//!      in parallel (`par_sort_unstable_by_key`) at each 1M-ledger checkpoint boundary.

use crate::decode_binary_ledger;
use crate::r2::ObjectStore;
use rayon::prelude::*;
use serde_json::{json, Value};
use sha2::{Digest, Sha512};
use std::collections::HashMap;
use std::io::Read;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::mpsc;
use tracing::{info, warn};
use xrpl_codec::{
    deserialize as decode_stobject, serialize as encode_stobject, sf, LedgerEntryType, STAmount,
    STObject, STValue,
};
use xrpl_crypto::Hash256;

const PACK_SIZE: u32 = 1000;
const PACK_MAGIC: &[u8; 8] = b"CHALPACK";
const TRAILER_BYTES: usize = 20;
const DIR_ENTRY_BYTES: usize = 12;

pub const STATE_MAGIC: &[u8; 8] = b"CHALSTAT";
pub const STATE_VERSION: u32 = 1;
pub const STATE_BLOCK_ENTRIES: usize = 4096;

const MAX_ARCHIVE_BLOCKS: usize = 65_536;
const MAX_BLOCK_DECOMPRESSED_BYTES: usize = 32 * 1024 * 1024;
const MAX_TOTAL_DECOMPRESSED_BYTES: usize = 4 * 1024 * 1024 * 1024;

fn decompress_bounded<R: Read>(
    mut reader: R,
    max_block_bytes: usize,
    total_decompressed: &AtomicUsize,
    max_total_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut chunk = [0u8; 64 * 1024];
    loop {
        if total_decompressed.load(Ordering::Relaxed) > max_total_bytes {
            return Err(format!(
                "{label} cumulative decompressed size exceeds {max_total_bytes} byte limit"
            ));
        }
        let n = reader
            .read(&mut chunk)
            .map_err(|e| format!("{label} zstd decompress: {e}"))?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > max_block_bytes {
            return Err(format!(
                "{label} block exceeds {max_block_bytes} byte decompressed limit"
            ));
        }
        let mut cur = total_decompressed.load(Ordering::Relaxed);
        loop {
            let next = cur.saturating_add(n);
            match total_decompressed.compare_exchange_weak(
                cur,
                next,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    if next > max_total_bytes {
                        return Err(format!(
                            "{label} cumulative decompressed size exceeds {max_total_bytes} byte limit"
                        ));
                    }
                    break;
                }
                Err(actual) => cur = actual,
            }
        }
        out.extend_from_slice(&chunk[..n]);
    }
    Ok(out)
}

#[derive(Debug)]
enum StateOp {
    Insert([u8; 32], Vec<u8>),
    Delete([u8; 32]),
}

struct DecodedPackOps {
    pack_base: u32,
    ledgers: Vec<(u32, Vec<StateOp>)>,
}

#[allow(clippy::too_many_arguments)]
pub async fn run_build_checkpoints(
    store: Arc<ObjectStore>,
    archive_base: String,
    dict_bytes: Vec<u8>,
    from_seq: u32,
    to_seq: u32,
    interval: u32,
    zstd_level: i32,
    genesis_rpc: String,
    overwrite: bool,
) -> Result<(), String> {
    let http = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(60))
        .pool_max_idle_per_host(32)
        .build()
        .map_err(|e| format!("http client: {e}"))?;

    let mut state: HashMap<[u8; 32], Vec<u8>> = HashMap::with_capacity(2_000_000);
    let mut checkpoints_done: Vec<u32> = Vec::new();
    let mut cur_start = from_seq.max(32_570);

    // 1) Auto-resume from latest uploaded checkpoint in R2 `state_v3/manifest.json` (if not --overwrite)
    let mut resumed = false;
    if !overwrite {
        if let Ok(Some(mraw)) = store.get("state_v3/manifest.json").await {
            if let Ok(mval) = serde_json::from_slice::<Value>(&mraw) {
                let latest = mval
                    .get("latest_checkpoint")
                    .and_then(|v| v.as_u64())
                    .map(|n| n as u32)
                    .unwrap_or(0);
                if latest >= cur_start && latest < to_seq {
                    let cp_key = format!("state_v3/{latest:09}.cstate");
                    if let Ok(Some(cp_blob)) = store.get(&cp_key).await {
                        info!(
                            seq = latest,
                            mb = format!("{:.2}", cp_blob.len() as f64 / 1048576.0),
                            "resuming from existing R2 CHALSTATE checkpoint"
                        );
                        state = tokio::task::spawn_blocking(move || decode_chalstate_all(&cp_blob))
                            .await
                            .map_err(|e| e.to_string())??;
                        if let Some(arr) = mval.get("checkpoints").and_then(|v| v.as_array()) {
                            checkpoints_done = arr
                                .iter()
                                .filter_map(|x| x.as_u64().map(|n| n as u32))
                                .collect();
                        }
                        if !checkpoints_done.contains(&latest) {
                            checkpoints_done.push(latest);
                        }
                        cur_start = latest + 1;
                        resumed = true;
                        info!(
                            resume_from = cur_start,
                            entries = state.len(),
                            "resumed state map cleanly"
                        );
                    }
                }
            }
        }
    }

    // 2) Otherwise seed initial state from genesis #32,570
    if !resumed && cur_start <= 32_570 {
        info!(rpc = %genesis_rpc, "fetching genesis #32,570 state tree (260 objects)");
        state = fetch_genesis_state(&http, &genesis_rpc, 32_570).await?;
        info!(objects = state.len(), "loaded genesis #32,570 state");
        let key = format!("state_v3/{:09}.cstate", 32_570u32);
        if overwrite || !store.exists(&key).await.unwrap_or(false) {
            let blob = encode_chalstate(32_570, &state, zstd_level)?;
            let kb = blob.len() / 1024;
            store.put(&key, blob, "application/octet-stream").await?;
            info!(key = %key, kb, entries = state.len(), "uploaded genesis checkpoint");
        }
        checkpoints_done.push(32_570);
        cur_start = 32_571;
    }

    let t_start = Instant::now();
    let _ = populate_directory_indexes(&mut state);
    let mut ledgers_processed: u64 = 0;

    let start_base = (cur_start / PACK_SIZE) * PACK_SIZE;
    let end_base = (to_seq / PACK_SIZE) * PACK_SIZE;
    let dict_arc = Arc::new(dict_bytes);
    let base_url = archive_base.trim_end_matches('/').to_owned();

    // 3) Background streaming prefetch directly from R2 S3 (`store.get`, zero CF Free bottleneck!)
    //    + parallel rayon decode pipeline (8 packs in-flight: keeps 8 cores + 10Gbps saturated cleanly)
    const PREFETCH_DEPTH: usize = 8;
    let (tx, mut rx) = mpsc::channel::<Result<DecodedPackOps, String>>(PREFETCH_DEPTH);
    let store_bg = Arc::clone(&store);
    let dict_bg = Arc::clone(&dict_arc);
    let _ = (&archive_base, &base_url);

    let producer = tokio::spawn(async move {
        let mut in_flight = std::collections::VecDeque::with_capacity(PREFETCH_DEPTH);
        let mut next_b = start_base;

        loop {
            while in_flight.len() < PREFETCH_DEPTH && next_b <= end_base {
                let b = next_b;
                next_b += PACK_SIZE;
                let store_c = Arc::clone(&store_bg);
                let key = format!("ledgers_v3/{b:09}.cpack");
                let dict_c = Arc::clone(&dict_bg);
                in_flight.push_back(tokio::spawn(async move {
                    let raw = fetch_r2_pack_with_retry(&store_c, &key).await?;
                    let ledgers =
                        tokio::task::spawn_blocking(move || decode_cpack_to_ops(&raw, &dict_c))
                            .await
                            .map_err(|e| e.to_string())??;
                    Ok::<DecodedPackOps, String>(DecodedPackOps {
                        pack_base: b,
                        ledgers,
                    })
                }));
            }

            let Some(handle) = in_flight.pop_front() else {
                break;
            };
            let res = match handle.await {
                Ok(r) => r,
                Err(e) => Err(format!("worker join: {e}")),
            };
            if tx.send(res).await.is_err() {
                break;
            }
        }
    });

    while let Some(pack_res) = rx.recv().await {
        let pack = pack_res?;
        let b = pack.pack_base;
        for (seq, ops) in pack.ledgers {
            if seq < cur_start || seq > to_seq {
                continue;
            }
            for op in ops {
                match op {
                    StateOp::Insert(k, v) => {
                        state.insert(k, v);
                    }
                    StateOp::Delete(k) => {
                        state.remove(&k);
                    }
                }
            }
            ledgers_processed += 1;

            let is_cp = seq == 500_000 || (seq % interval == 0);
            if is_cp {
                let key = format!("state_v3/{:09}.cstate", seq);
                if overwrite || !store.exists(&key).await.unwrap_or(false) {
                    let t_enc = Instant::now();
                    let _ = populate_directory_indexes(&mut state);
                    let blob = encode_chalstate(seq, &state, zstd_level)?;
                    let mb = (blob.len() as f64) / (1024.0 * 1024.0);
                    store.put(&key, blob, "application/octet-stream").await?;
                    info!(
                        seq,
                        entries = state.len(),
                        mb = format!("{mb:.2}"),
                        encode_upload_ms = t_enc.elapsed().as_millis() as u64,
                        "uploaded CHALSTATE v1 checkpoint to R2"
                    );
                } else {
                    info!(
                        seq,
                        entries = state.len(),
                        "checkpoint already in R2; skipped upload"
                    );
                }
                if !checkpoints_done.contains(&seq) {
                    checkpoints_done.push(seq);
                    checkpoints_done.sort_unstable();
                }
                let manifest = serde_json::to_vec_pretty(&json!({
                    "schema": "challenger-state-v1",
                    "interval": interval,
                    "latest_checkpoint": seq,
                    "checkpoints": checkpoints_done,
                    "updated_at": std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs(),
                }))
                .unwrap_or_default();
                if let Err(e) = store
                    .put("state_v3/manifest.json", manifest, "application/json")
                    .await
                {
                    tracing::warn!(
                        seq,
                        error = %e,
                        "failed to publish state_v3/manifest.json"
                    );
                }
            }
        }

        if b % 100_000 == 0 {
            let elapsed = t_start.elapsed().as_secs_f64().max(0.001);
            let lps = (ledgers_processed as f64) / elapsed;
            let rem = to_seq.saturating_sub(b + PACK_SIZE) as f64;
            let eta_min = if lps > 0.0 { (rem / lps) / 60.0 } else { 0.0 };
            info!(
                pack = b,
                entries = state.len(),
                ledgers_per_sec = format!("{lps:.0}"),
                eta_min = format!("{eta_min:.1}"),
                "checkpoint replay progress"
            );
        }
    }

    let _ = producer.await;
    info!(
        total_ledgers = ledgers_processed,
        checkpoints = checkpoints_done.len(),
        final_entries = state.len(),
        elapsed_secs = t_start.elapsed().as_secs(),
        "ALL_CHECKPOINTS_COMPLETE"
    );
    Ok(())
}

fn decode_chalstate_all(blob: &[u8]) -> Result<HashMap<[u8; 32], Vec<u8>>, String> {
    decode_chalstate_all_with_limit(blob, MAX_TOTAL_DECOMPRESSED_BYTES)
}

fn decode_chalstate_all_with_limit(
    blob: &[u8],
    max_total_decompressed: usize,
) -> Result<HashMap<[u8; 32], Vec<u8>>, String> {
    if blob.len() < 36 {
        return Err("CHALSTATE too short".into());
    }
    let t_off = blob.len() - 36;
    if &blob[t_off..t_off + 8] != STATE_MAGIC {
        return Err("invalid CHALSTATE magic".into());
    }
    let entry_count = usize::try_from(u64::from_le_bytes(
        blob[t_off + 16..t_off + 24].try_into().unwrap(),
    ))
    .map_err(|_| "CHALSTATE entry_count overflow".to_string())?;
    let index_offset = usize::try_from(u64::from_le_bytes(
        blob[t_off + 24..t_off + 32].try_into().unwrap(),
    ))
    .map_err(|_| "CHALSTATE index_offset overflow".to_string())?;
    let block_count = u32::from_le_bytes(blob[t_off + 32..t_off + 36].try_into().unwrap()) as usize;
    if block_count > MAX_ARCHIVE_BLOCKS {
        return Err(format!(
            "CHALSTATE block_count {block_count} exceeds limit {MAX_ARCHIVE_BLOCKS}"
        ));
    }

    let index_bytes = block_count
        .checked_mul(44)
        .ok_or_else(|| "CHALSTATE index size overflow".to_string())?;
    let index_end = index_offset
        .checked_add(index_bytes)
        .ok_or_else(|| "CHALSTATE index range overflow".to_string())?;
    if index_end > t_off {
        return Err("CHALSTATE index out of bounds".into());
    }

    let mut ranges = Vec::with_capacity(block_count);
    let mut prev_end = 0usize;
    for i in 0..block_count {
        let p = index_offset + i * 44;
        let off = usize::try_from(u64::from_le_bytes(blob[p + 32..p + 40].try_into().unwrap()))
            .map_err(|_| "CHALSTATE block offset overflow".to_string())?;
        let len = u32::from_le_bytes(blob[p + 40..p + 44].try_into().unwrap()) as usize;
        let end = off
            .checked_add(len)
            .ok_or_else(|| "CHALSTATE block range overflow".to_string())?;
        if end > index_offset || off < prev_end {
            return Err("CHALSTATE block range out of bounds or overlapping".into());
        }
        prev_end = end;
        ranges.push((off, end));
    }

    let total_decompressed = AtomicUsize::new(0);
    let decoded_blocks: Result<Vec<Vec<([u8; 32], Vec<u8>)>>, String> = ranges
        .par_iter()
        .map(|&(off, end)| {
            let mut dec = zstd::stream::Decoder::new(&blob[off..end])
                .map_err(|e| format!("zstd resume block: {e}"))?;
            let raw = decompress_bounded(
                &mut dec,
                MAX_BLOCK_DECOMPRESSED_BYTES,
                &total_decompressed,
                max_total_decompressed,
                "CHALSTATE",
            )?;
            let mut items = Vec::with_capacity((raw.len() / 36).min(STATE_BLOCK_ENTRIES));
            let mut p = 0usize;
            while p + 36 <= raw.len() {
                let mut k = [0u8; 32];
                k.copy_from_slice(&raw[p..p + 32]);
                let vlen = u32::from_le_bytes(raw[p + 32..p + 36].try_into().unwrap()) as usize;
                p += 36;
                if vlen > raw.len().saturating_sub(p) {
                    return Err("truncated CHALSTATE block record".into());
                }
                items.push((k, raw[p..p + vlen].to_vec()));
                p += vlen;
            }
            if p != raw.len() {
                return Err("trailing bytes in CHALSTATE block".into());
            }
            Ok(items)
        })
        .collect();

    let mut map = HashMap::with_capacity(entry_count.clamp(1024, 1_048_576));
    for blk in decoded_blocks? {
        for (k, v) in blk {
            if map.insert(k, v).is_some() {
                return Err("duplicate key in CHALSTATE checkpoint".into());
            }
        }
    }
    if map.len() != entry_count {
        return Err(format!(
            "CHALSTATE entry count mismatch: expected {entry_count}, decoded {}",
            map.len()
        ));
    }
    Ok(map)
}

async fn fetch_genesis_state(
    http: &reqwest::Client,
    rpc_url: &str,
    seq: u32,
) -> Result<HashMap<[u8; 32], Vec<u8>>, String> {
    let mut map = HashMap::new();
    let mut marker: Option<Value> = None;
    loop {
        let mut p = json!({
            "ledger_index": seq,
            "binary": true,
            "limit": 2048
        });
        if let Some(ref m) = marker {
            p["marker"] = m.clone();
        }
        let body = json!({ "method": "ledger_data", "params": [p] });
        let resp = http
            .post(rpc_url)
            .json(&body)
            .send()
            .await
            .map_err(|e| format!("genesis ledger_data RPC: {e}"))?;
        let val: Value = resp.json().await.map_err(|e| e.to_string())?;
        let res = val.get("result").ok_or("missing result")?;
        if let Some(arr) = res.get("state").and_then(|s| s.as_array()) {
            for item in arr {
                let Some(idx_hex) = item.get("index").and_then(|v| v.as_str()) else {
                    continue;
                };
                let Some(data_hex) = item.get("data").and_then(|v| v.as_str()) else {
                    continue;
                };
                if let (Ok(k), Ok(v)) = (hex::decode(idx_hex), hex::decode(data_hex)) {
                    if let Ok(arr32) = <[u8; 32]>::try_from(k.as_slice()) {
                        map.insert(arr32, v);
                    }
                }
            }
        }
        marker = res.get("marker").cloned();
        if marker.is_none() {
            break;
        }
    }
    Ok(map)
}

async fn fetch_r2_pack_with_retry(store: &ObjectStore, key: &str) -> Result<Vec<u8>, String> {
    for attempt in 1..=5 {
        match store.get(key).await {
            Ok(Some(b)) => return Ok(b),
            Ok(None) => return Ok(Vec::new()),
            Err(e) => warn!(attempt, key, err = %e, "R2 pack fetch error; retrying"),
        }
        tokio::time::sleep(std::time::Duration::from_millis(500 * attempt)).await;
    }
    Err(format!("failed to fetch R2 {key} after 5 attempts"))
}

fn decode_cpack_to_ops(pack: &[u8], dict: &[u8]) -> Result<Vec<(u32, Vec<StateOp>)>, String> {
    decode_cpack_to_ops_with_limit(pack, dict, MAX_TOTAL_DECOMPRESSED_BYTES)
}

fn decode_cpack_to_ops_with_limit(
    pack: &[u8],
    dict: &[u8],
    max_total_decompressed: usize,
) -> Result<Vec<(u32, Vec<StateOp>)>, String> {
    if pack.len() < TRAILER_BYTES {
        return Ok(Vec::new());
    }
    let t_off = pack.len() - TRAILER_BYTES;
    if &pack[t_off..t_off + 8] != PACK_MAGIC {
        return Err("invalid CHALPACK magic".into());
    }
    let count = u32::from_le_bytes(pack[t_off + 16..t_off + 20].try_into().unwrap()) as usize;
    if count > MAX_ARCHIVE_BLOCKS {
        return Err(format!(
            "CHALPACK count {count} exceeds limit {MAX_ARCHIVE_BLOCKS}"
        ));
    }
    let dir_bytes = count
        .checked_mul(DIR_ENTRY_BYTES)
        .ok_or_else(|| "CHALPACK directory size overflow".to_string())?;
    if t_off < dir_bytes {
        return Err("CHALPACK directory truncated".into());
    }
    let dir_start = t_off - dir_bytes;
    let mut spans: Vec<(usize, usize)> = Vec::with_capacity(count);
    for i in 0..count {
        let p = dir_start + i * DIR_ENTRY_BYTES;
        let off = usize::try_from(u64::from_le_bytes(pack[p..p + 8].try_into().unwrap()))
            .map_err(|_| "CHALPACK slot offset overflow".to_string())?;
        let len = u32::from_le_bytes(pack[p + 8..p + 12].try_into().unwrap()) as usize;
        if len > 0 {
            let end = off
                .checked_add(len)
                .ok_or_else(|| "CHALPACK slot range overflow".to_string())?;
            if end > dir_start {
                return Err("CHALPACK slot range out of bounds".into());
            }
            spans.push((off, end));
        }
    }
    spans.sort_unstable_by_key(|&(off, _)| off);
    for w in spans.windows(2) {
        if w[1].0 < w[0].1 {
            return Err("CHALPACK overlapping slot ranges".into());
        }
    }
    let slices: Vec<&[u8]> = spans.iter().map(|&(off, end)| &pack[off..end]).collect();

    // Parallel zstd decompression + tx meta decode + SLE encode across all CPU cores!
    let total_decompressed = AtomicUsize::new(0);
    let ledgers: Result<Vec<(u32, Vec<StateOp>)>, String> = slices
        .par_iter()
        .map(|comp| {
            let mut dec = zstd::stream::Decoder::with_dictionary(*comp, dict)
                .map_err(|e| format!("zstd dict: {e}"))?;
            let raw = decompress_bounded(
                &mut dec,
                MAX_BLOCK_DECOMPRESSED_BYTES,
                &total_decompressed,
                max_total_decompressed,
                "CHALPACK",
            )?;
            let bl = decode_binary_ledger(&raw)?;
            let ops = extract_ledger_ops(&bl);
            Ok((bl.seq, ops))
        })
        .collect();
    let mut out = ledgers?;
    out.sort_unstable_by_key(|(seq, _)| *seq);
    Ok(out)
}

fn extract_ledger_ops(bl: &crate::BinaryLedger) -> Vec<StateOp> {
    if bl.txs.is_empty() {
        return Vec::new();
    }
    let mut ordered: Vec<(u32, STObject)> = Vec::with_capacity(bl.txs.len());
    for (i, (_tx_b, meta_b)) in bl.txs.iter().enumerate() {
        let Ok(meta) = decode_stobject(meta_b) else {
            continue;
        };
        let tx_idx = meta.get_u32(&sf::TRANSACTION_INDEX).unwrap_or(i as u32);
        ordered.push((tx_idx, meta));
    }
    ordered.sort_unstable_by_key(|(idx, _)| *idx);

    let mut ops = Vec::with_capacity(ordered.len() * 3);
    for (_tx_idx, meta) in ordered {
        let Some(STValue::Array(nodes)) = meta.get(&sf::AFFECTED_NODES) else {
            continue;
        };
        for (node_field, inner) in nodes.iter() {
            if *node_field == sf::CREATED_NODE {
                if let Some(keylet) = extract_h256(inner, &sf::LEDGER_INDEX) {
                    if let Some(STValue::Object(new_fields)) = inner.get(&sf::NEW_FIELDS) {
                        let mut sle = new_fields.clone();
                        if let Some(let_val) = inner.get(&sf::LEDGER_ENTRY_TYPE) {
                            let _ = sle.insert(sf::LEDGER_ENTRY_TYPE, let_val.clone());
                        }
                        if let Ok(bytes) = encode_stobject(&sle) {
                            ops.push(StateOp::Insert(keylet, bytes));
                        }
                    }
                }
            } else if *node_field == sf::MODIFIED_NODE {
                if let Some(keylet) = extract_h256(inner, &sf::LEDGER_INDEX) {
                    if let Some(STValue::Object(final_fields)) = inner.get(&sf::FINAL_FIELDS) {
                        let mut sle = final_fields.clone();
                        if let Some(let_val) = inner.get(&sf::LEDGER_ENTRY_TYPE) {
                            let _ = sle.insert(sf::LEDGER_ENTRY_TYPE, let_val.clone());
                        }
                        if let Ok(bytes) = encode_stobject(&sle) {
                            ops.push(StateOp::Insert(keylet, bytes));
                        }
                    }
                }
            } else if *node_field == sf::DELETED_NODE {
                if let Some(keylet) = extract_h256(inner, &sf::LEDGER_INDEX) {
                    ops.push(StateOp::Delete(keylet));
                }
            }
        }
    }
    ops
}

fn extract_h256(obj: &STObject, field: &'static xrpl_codec::SField) -> Option<[u8; 32]> {
    match obj.get(field) {
        Some(STValue::Hash256(h)) => Some(*h.as_bytes()),
        _ => None,
    }
}

fn encode_chalstate(
    ledger_seq: u32,
    state: &HashMap<[u8; 32], Vec<u8>>,
    zstd_level: i32,
) -> Result<Vec<u8>, String> {
    let mut entries: Vec<(&[u8; 32], &[u8])> =
        state.iter().map(|(k, v)| (k, v.as_slice())).collect();
    entries.par_sort_unstable_by_key(|(k, _)| **k);
    let chunks: Vec<&[(&[u8; 32], &[u8])]> = entries.chunks(STATE_BLOCK_ENTRIES).collect();

    let compressed_blocks: Result<Vec<([u8; 32], Vec<u8>)>, String> = chunks
        .par_iter()
        .map(|chunk| {
            let first_key = *chunk[0].0;
            let raw_cap: usize = chunk.iter().map(|(_, v)| 36 + v.len()).sum();
            let mut raw = Vec::with_capacity(raw_cap);
            for (k, v) in *chunk {
                raw.extend_from_slice(*k);
                raw.extend_from_slice(&(v.len() as u32).to_le_bytes());
                raw.extend_from_slice(v);
            }
            let comp = zstd::bulk::compress(&raw, zstd_level)
                .map_err(|e| format!("zstd state block: {e}"))?;
            Ok((first_key, comp))
        })
        .collect();
    let compressed_blocks = compressed_blocks?;

    let total_comp: usize = compressed_blocks.iter().map(|(_, c)| c.len()).sum();
    let block_count = compressed_blocks.len();
    let mut out = Vec::with_capacity(total_comp + block_count * 44 + 36);
    let mut index = Vec::with_capacity(block_count * 44);

    for (first_key, comp) in compressed_blocks {
        let off = out.len() as u64;
        let len = comp.len() as u32;
        out.extend_from_slice(&comp);
        index.extend_from_slice(&first_key);
        index.extend_from_slice(&off.to_le_bytes());
        index.extend_from_slice(&len.to_le_bytes());
    }

    let index_offset = out.len() as u64;
    out.extend_from_slice(&index);
    out.extend_from_slice(STATE_MAGIC);
    out.extend_from_slice(&STATE_VERSION.to_le_bytes());
    out.extend_from_slice(&ledger_seq.to_le_bytes());
    out.extend_from_slice(&(state.len() as u64).to_le_bytes());
    out.extend_from_slice(&index_offset.to_le_bytes());
    out.extend_from_slice(&(block_count as u32).to_le_bytes());
    Ok(out)
}

#[inline]
fn dir_page_keylet(root: [u8; 32], page: u64) -> [u8; 32] {
    if page == 0 {
        return root;
    }
    let mut pbuf = [0u8; 42];
    pbuf[0] = 0x00;
    pbuf[1] = b'd';
    pbuf[2..34].copy_from_slice(&root);
    pbuf[34..42].copy_from_slice(&page.to_be_bytes());
    let ph = Sha512::digest(pbuf);
    let mut out = [0u8; 32];
    out.copy_from_slice(&ph[..32]);
    out
}

#[inline]
fn owner_dir_page_keylet(acct: &[u8; 20], page: u64) -> [u8; 32] {
    let mut rbuf = [0u8; 22];
    rbuf[0] = 0x00;
    rbuf[1] = b'O';
    rbuf[2..22].copy_from_slice(acct);
    let rh = Sha512::digest(rbuf);
    let mut root = [0u8; 32];
    root.copy_from_slice(&rh[..32]);
    dir_page_keylet(root, page)
}

/// Reconstructs `DirectoryNode.Indexes` (which XRPL omits from tx metadata via `sMD_Never`)
/// directly from the SLEs' `OwnerNode` / `LowNode` / `HighNode` / `DestinationNode` and
/// `Offer.BookDirectory`/`BookNode` fields, preserving existing `Indexes` on directory types
/// not covered by the scanner.
pub fn populate_directory_indexes(state: &mut HashMap<[u8; 32], Vec<u8>>) -> usize {
    enum DirScan {
        Member([u8; 32], [u8; 32]),
    }

    let scanned: Vec<DirScan> = state
        .par_iter()
        .flat_map_iter(|(k, v)| {
            let mut out = Vec::new();
            let Ok(obj) = decode_stobject(v) else {
                return out;
            };
            if obj.get_u16(&sf::LEDGER_ENTRY_TYPE) == Some(LedgerEntryType::DirectoryNode as u16) {
                return out;
            }
            // RippleState trust lines belong to both LowLimit.issuer (LowNode) and HighLimit.issuer (HighNode)
            if let Some(STValue::Amount(STAmount::Iou { issuer, .. })) = obj.get(&sf::LOW_LIMIT) {
                let page = match obj.get(&sf::LOW_NODE) {
                    Some(STValue::UInt64(n)) => *n,
                    _ => 0,
                };
                out.push(DirScan::Member(
                    owner_dir_page_keylet(issuer.as_bytes(), page),
                    *k,
                ));
            }
            if let Some(STValue::Amount(STAmount::Iou { issuer, .. })) = obj.get(&sf::HIGH_LIMIT) {
                let page = match obj.get(&sf::HIGH_NODE) {
                    Some(STValue::UInt64(n)) => *n,
                    _ => 0,
                };
                out.push(DirScan::Member(
                    owner_dir_page_keylet(issuer.as_bytes(), page),
                    *k,
                ));
            }
            // All other owned SLEs (Offer, Escrow, PayChannel, Check, SignerList, Ticket, NFTokenOffer, etc.)
            if let Some(STValue::UInt64(page)) = obj.get(&sf::OWNER_NODE) {
                if let Some(STValue::Account(Some(acct))) = obj.get(&sf::ACCOUNT) {
                    out.push(DirScan::Member(
                        owner_dir_page_keylet(acct.as_bytes(), *page),
                        *k,
                    ));
                }
            }
            if let Some(STValue::UInt64(page)) = obj.get(&sf::DESTINATION_NODE) {
                if let Some(STValue::Account(Some(dest))) = obj.get(&sf::DESTINATION) {
                    out.push(DirScan::Member(
                        owner_dir_page_keylet(dest.as_bytes(), *page),
                        *k,
                    ));
                }
            }
            // Offer SLEs also belong to a BookDirectory page via BookDirectory (root) + BookNode (page, default 0)
            if let Some(STValue::Hash256(book_dir)) = obj.get(&sf::BOOK_DIRECTORY) {
                let page = match obj.get(&sf::BOOK_NODE) {
                    Some(STValue::UInt64(n)) => *n,
                    _ => 0,
                };
                out.push(DirScan::Member(
                    dir_page_keylet(*book_dir.as_bytes(), page),
                    *k,
                ));
            }
            out
        })
        .collect();

    let mut dir_map: HashMap<[u8; 32], Vec<[u8; 32]>> = HashMap::new();
    for DirScan::Member(dk, item_k) in scanned {
        dir_map.entry(dk).or_default().push(item_k);
    }

    let updates: Vec<([u8; 32], Vec<u8>)> = dir_map
        .into_par_iter()
        .filter_map(|(dk, mut items)| {
            let existing = state.get(&dk)?;
            let mut obj = decode_stobject(existing).ok()?;
            if obj.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::DirectoryNode as u16) {
                return None;
            }
            items.sort_unstable();
            items.dedup();
            let hashes: Vec<Hash256> = items.into_iter().map(Hash256::from_bytes).collect();
            let _ = obj.insert(sf::INDEXES, STValue::Vector256(hashes));
            let bytes = encode_stobject(&obj).ok()?;
            Some((dk, bytes))
        })
        .collect();

    let updated = updates.len();
    for (dk, bytes) in updates {
        state.insert(dk, bytes);
    }
    updated
}

/// Repairs `DirectoryNode.Indexes` across existing `state_v3/{seq:09}.cstate` checkpoints in R2
/// with zero ledger replay (~5–15 seconds per checkpoint).
pub async fn run_repair_dir_indexes(
    store: Arc<ObjectStore>,
    from_seq: u32,
    to_seq: u32,
    zstd_level: i32,
) -> Result<(), String> {
    let mraw = store
        .get("state_v3/manifest.json")
        .await?
        .ok_or("state_v3/manifest.json not found in R2")?;
    let mval: Value = serde_json::from_slice(&mraw).map_err(|e| e.to_string())?;
    let mut cps: Vec<u32> = mval
        .get("checkpoints")
        .and_then(|v| v.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_u64().map(|n| n as u32))
                .filter(|&c| c >= from_seq && c <= to_seq)
                .collect()
        })
        .unwrap_or_default();
    cps.sort_unstable();
    info!(
        count = cps.len(),
        from = from_seq,
        to = to_seq,
        "starting DirectoryNode.Indexes repair"
    );

    for seq in cps {
        let t0 = Instant::now();
        let key = format!("state_v3/{seq:09}.cstate");
        let Some(blob) = store.get(&key).await? else {
            continue;
        };
        let (repaired_blob, dirs_updated, total_entries) =
            tokio::task::spawn_blocking(move || -> Result<(Vec<u8>, usize, usize), String> {
                let mut state = decode_chalstate_all(&blob)?;
                let dirs = populate_directory_indexes(&mut state);
                let n = state.len();
                let out = encode_chalstate(seq, &state, zstd_level)?;
                Ok((out, dirs, n))
            })
            .await
            .map_err(|e| e.to_string())??;

        let mb = repaired_blob.len() as f64 / 1_048_576.0;
        store
            .put(&key, repaired_blob, "application/octet-stream")
            .await?;
        info!(
            seq,
            entries = total_entries,
            dirs_repaired = dirs_updated,
            mb = format!("{mb:.2}"),
            ms = t0.elapsed().as_millis() as u64,
            "repaired & uploaded CHALSTATE v1 DirectoryNode.Indexes"
        );
    }
    info!("ALL_DIR_INDEX_REPAIRS_COMPLETE");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_chalstate(block_payloads: &[Vec<u8>], entry_count: u64) -> Vec<u8> {
        let mut out = Vec::new();
        let mut index = Vec::new();
        for (i, raw) in block_payloads.iter().enumerate() {
            let comp = zstd::bulk::compress(raw, 1).expect("compress block");
            let off = out.len() as u64;
            let len = comp.len() as u32;
            out.extend_from_slice(&comp);
            let mut first_key = [0u8; 32];
            first_key[0..8].copy_from_slice(&(i as u64).to_be_bytes());
            index.extend_from_slice(&first_key);
            index.extend_from_slice(&off.to_le_bytes());
            index.extend_from_slice(&len.to_le_bytes());
        }
        let index_offset = out.len() as u64;
        out.extend_from_slice(&index);
        out.extend_from_slice(STATE_MAGIC);
        out.extend_from_slice(&STATE_VERSION.to_le_bytes());
        out.extend_from_slice(&32_570u32.to_le_bytes());
        out.extend_from_slice(&entry_count.to_le_bytes());
        out.extend_from_slice(&index_offset.to_le_bytes());
        out.extend_from_slice(&(block_payloads.len() as u32).to_le_bytes());
        out
    }

    fn build_synthetic_cpack(slot_payloads: &[Vec<u8>]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut dir = Vec::new();
        for raw in slot_payloads {
            let comp = zstd::bulk::compress(raw, 1).expect("compress slot");
            let off = out.len() as u64;
            let len = comp.len() as u32;
            out.extend_from_slice(&comp);
            dir.extend_from_slice(&off.to_le_bytes());
            dir.extend_from_slice(&len.to_le_bytes());
        }
        out.extend_from_slice(&dir);
        out.extend_from_slice(PACK_MAGIC);
        out.extend_from_slice(&3u32.to_le_bytes()); // version
        out.extend_from_slice(&32_000u32.to_le_bytes()); // base_seq
        out.extend_from_slice(&(slot_payloads.len() as u32).to_le_bytes());
        out
    }

    #[test]
    fn decode_chalstate_rejects_cumulative_decompression_bomb() {
        // 4 blocks, each containing 1 record of 32 KiB zeros (~128 KiB total decompressed, tiny on wire).
        let mut blocks = Vec::new();
        for i in 0..4u8 {
            let mut raw = Vec::with_capacity(36 + 32 * 1024);
            raw.extend_from_slice(&[i; 32]);
            raw.extend_from_slice(&(32 * 1024u32).to_le_bytes());
            raw.extend_from_slice(&vec![0u8; 32 * 1024]);
            blocks.push(raw);
        }
        let blob = build_synthetic_chalstate(&blocks, 4);

        let err = decode_chalstate_all_with_limit(&blob, 64 * 1024).unwrap_err();
        assert!(
            err.contains("cumulative decompressed size exceeds"),
            "expected cumulative cap error, got: {err}"
        );

        let ok = decode_chalstate_all_with_limit(&blob, 256 * 1024)
            .expect("should succeed under generous cap");
        assert_eq!(ok.len(), 4);
    }

    #[test]
    fn decode_cpack_rejects_cumulative_decompression_bomb() {
        // 4 slots, each 32 KiB zeros (~128 KiB total decompressed, tiny when zstd-compressed).
        let slots = vec![vec![0u8; 32 * 1024]; 4];
        let pack = build_synthetic_cpack(&slots);

        let err = decode_cpack_to_ops_with_limit(&pack, &[], 64 * 1024).unwrap_err();
        assert!(
            err.contains("cumulative decompressed size exceeds"),
            "expected cumulative cap error, got: {err}"
        );
    }

    #[test]
    fn rejects_excessive_block_and_slot_counts() {
        let mut chalstate_trailer = Vec::new();
        chalstate_trailer.extend_from_slice(STATE_MAGIC);
        chalstate_trailer.extend_from_slice(&STATE_VERSION.to_le_bytes());
        chalstate_trailer.extend_from_slice(&32_570u32.to_le_bytes());
        chalstate_trailer.extend_from_slice(&0u64.to_le_bytes());
        chalstate_trailer.extend_from_slice(&0u64.to_le_bytes());
        chalstate_trailer.extend_from_slice(&((MAX_ARCHIVE_BLOCKS + 1) as u32).to_le_bytes());
        let err = decode_chalstate_all(&chalstate_trailer).unwrap_err();
        assert!(
            err.contains("exceeds limit"),
            "expected CHALSTATE block_count limit error, got: {err}"
        );

        let mut cpack_trailer = Vec::new();
        cpack_trailer.extend_from_slice(PACK_MAGIC);
        cpack_trailer.extend_from_slice(&3u32.to_le_bytes());
        cpack_trailer.extend_from_slice(&32_000u32.to_le_bytes());
        cpack_trailer.extend_from_slice(&((MAX_ARCHIVE_BLOCKS + 1) as u32).to_le_bytes());
        let err = decode_cpack_to_ops(&cpack_trailer, &[]).unwrap_err();
        assert!(
            err.contains("exceeds limit"),
            "expected CHALPACK count limit error, got: {err}"
        );
    }
}
