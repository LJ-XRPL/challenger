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
use std::collections::{HashMap, HashSet};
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
const DIR_INDEX_ORDER_V1: &str = "insertion-v1";

fn ensure_manifest_dir_index_order(mval: &Value, context: &str) -> Result<(), String> {
    match mval.get("dir_index_order").and_then(Value::as_str) {
        Some(DIR_INDEX_ORDER_V1) => Ok(()),
        other => Err(format!(
            "{context}: existing state_v3/manifest.json has unsupported dir_index_order ({other:?}, expected Some(\"{DIR_INDEX_ORDER_V1}\")); legacy hash-sorted checkpoints cannot be safely resumed or repaired—run a full `--overwrite` rebuild from ledger 32,570"
        )),
    }
}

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
    Create([u8; 32], Vec<u8>, u16),
    Modify([u8; 32], Vec<u8>, u16),
    Delete([u8; 32]),
}

/// Amendment `fix1523` (`B9E739B8296B4A1BB29BE990B17D66E21B62A300A909F25AC55C22D6C72E1F9D`).
const AMENDMENT_FIX1523: [u8; 32] = [
    0xB9, 0xE7, 0x39, 0xB8, 0x29, 0x6B, 0x4A, 0x1B, 0xB2, 0x9B, 0xE9, 0x90, 0xB1, 0x7D, 0x66, 0xE2,
    0x1B, 0x62, 0xA3, 0x00, 0xA9, 0x09, 0xF2, 0x5A, 0xC5, 0x5C, 0x22, 0xD6, 0xC7, 0x2E, 0x1F, 0x9D,
];

/// Amendment `fixPayChanRecipientOwnerDir` (`621A0B264970359869E3C0363A899909AAB7A887C8B73519E4ECF952D33258A8`).
const AMENDMENT_FIX_PAY_CHAN_RECIPIENT_OWNER_DIR: [u8; 32] = [
    0x62, 0x1A, 0x0B, 0x26, 0x49, 0x70, 0x35, 0x98, 0x69, 0xE3, 0xC0, 0x36, 0x3A, 0x89, 0x99, 0x09,
    0xAA, 0xB7, 0xA8, 0x87, 0xC8, 0xB7, 0x35, 0x19, 0xE4, 0xEC, 0xF9, 0x52, 0xD3, 0x32, 0x58, 0xA8,
];

#[inline]
fn amendments_keylet() -> [u8; 32] {
    let h = Sha512::digest([0x00, b'f']);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h[..32]);
    out
}

#[derive(Debug, Default, Clone, Copy)]
struct DestDirAmendments {
    fix1523: bool,
    fix_paychan_dest_dir: bool,
}

impl DestDirAmendments {
    fn from_raw(raw: &[u8]) -> Self {
        let mut flags = Self::default();
        if let Ok(obj) = decode_stobject(raw) {
            if let Some(STValue::Vector256(amends)) = obj.get(&sf::AMENDMENTS) {
                for a in amends {
                    let b = a.as_bytes();
                    if *b == AMENDMENT_FIX1523 {
                        flags.fix1523 = true;
                    } else if *b == AMENDMENT_FIX_PAY_CHAN_RECIPIENT_OWNER_DIR {
                        flags.fix_paychan_dest_dir = true;
                    }
                }
            }
        }
        flags
    }

    fn from_state(state: &HashMap<[u8; 32], Vec<u8>>) -> Self {
        state
            .get(&amendments_keylet())
            .map(|raw| Self::from_raw(raw))
            .unwrap_or_default()
    }
}

fn apply_state_op(
    state: &mut HashMap<[u8; 32], Vec<u8>>,
    op: StateOp,
    amendments_key: [u8; 32],
    amend_flags: &mut DestDirAmendments,
    offer_order: &mut HashMap<[u8; 32], u64>,
    next_offer_order: &mut u64,
) {
    match op {
        StateOp::Create(k, mut v, letype) => {
            if letype == LedgerEntryType::Offer as u16 {
                offer_order.insert(k, *next_offer_order);
                *next_offer_order = next_offer_order.wrapping_add(1);
            } else if letype == LedgerEntryType::Escrow as u16 && amend_flags.fix1523 {
                if let Ok(mut obj) = decode_stobject(&v) {
                    if obj.get_u64(&sf::DESTINATION_NODE).is_none() {
                        let acct = obj.get_account(&sf::ACCOUNT);
                        let dest = obj.get_account(&sf::DESTINATION);
                        if dest.is_some() && dest != acct {
                            let _ = obj.insert(sf::DESTINATION_NODE, STValue::UInt64(0));
                            if let Ok(encoded) = encode_stobject(&obj) {
                                v = encoded;
                            }
                        }
                    }
                }
            } else if letype == LedgerEntryType::PayChannel as u16
                && amend_flags.fix_paychan_dest_dir
            {
                if let Ok(mut obj) = decode_stobject(&v) {
                    if obj.get_u64(&sf::DESTINATION_NODE).is_none()
                        && obj.get_account(&sf::DESTINATION).is_some()
                    {
                        let _ = obj.insert(sf::DESTINATION_NODE, STValue::UInt64(0));
                        if let Ok(encoded) = encode_stobject(&obj) {
                            v = encoded;
                        }
                    }
                }
            }
            if k == amendments_key {
                *amend_flags = DestDirAmendments::from_raw(&v);
            }
            state.insert(k, v);
        }
        StateOp::Modify(k, mut v, letype) => {
            if letype == LedgerEntryType::Offer as u16 {
                offer_order.entry(k).or_insert_with(|| {
                    let o = *next_offer_order;
                    *next_offer_order = next_offer_order.wrapping_add(1);
                    o
                });
            } else if letype == LedgerEntryType::DirectoryNode as u16 {
                if let Some(prev_raw) = state.get(&k) {
                    if let (Ok(prev_obj), Ok(mut new_obj)) =
                        (decode_stobject(prev_raw), decode_stobject(&v))
                    {
                        if prev_obj.get(&sf::EXCHANGE_RATE).is_some()
                            && new_obj.get(&sf::INDEXES).is_none()
                        {
                            if let Some(indexes) = prev_obj.get(&sf::INDEXES) {
                                let _ = new_obj.insert(sf::INDEXES, indexes.clone());
                                if let Ok(encoded) = encode_stobject(&new_obj) {
                                    v = encoded;
                                }
                            }
                        }
                    }
                }
            } else if letype == LedgerEntryType::Escrow as u16
                || letype == LedgerEntryType::PayChannel as u16
            {
                if let Some(prev_raw) = state.get(&k) {
                    if let (Ok(prev_obj), Ok(mut new_obj)) =
                        (decode_stobject(prev_raw), decode_stobject(&v))
                    {
                        if new_obj.get_u64(&sf::DESTINATION_NODE).is_none() {
                            if let Some(dest_node) = prev_obj.get_u64(&sf::DESTINATION_NODE) {
                                let _ = new_obj
                                    .insert(sf::DESTINATION_NODE, STValue::UInt64(dest_node));
                                if let Ok(encoded) = encode_stobject(&new_obj) {
                                    v = encoded;
                                }
                            }
                        }
                    }
                }
            }
            if k == amendments_key {
                *amend_flags = DestDirAmendments::from_raw(&v);
            }
            state.insert(k, v);
        }
        StateOp::Delete(k) => {
            offer_order.remove(&k);
            state.remove(&k);
        }
    }
}

#[derive(Debug)]
struct DecodedLedgerOps {
    seq: u32,
    parent_hash: [u8; 32],
    ledger_hash: [u8; 32],
    ops: Vec<StateOp>,
}

struct DecodedPackOps {
    pack_base: u32,
    ledgers: Vec<DecodedLedgerOps>,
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
                ensure_manifest_dir_index_order(&mval, "checkpoint resume")?;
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
                        state = tokio::task::spawn_blocking(move || {
                            let mut s = decode_chalstate_all(&cp_blob)?;
                            materialize_destination_nodes(&mut s);
                            Ok::<_, String>(s)
                        })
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
    let mut state_loaded = resumed;
    if !state_loaded && cur_start <= 32_570 {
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
        state_loaded = true;
    }

    if !state_loaded {
        return Err(format!(
            "refusing to build checkpoints from seq {cur_start} without a resumed baseline checkpoint in state_v3/manifest.json (start from <= 32570 or resume from an existing checkpoint)"
        ));
    }

    let t_start = Instant::now();
    let (_, init_incomplete_books) = populate_directory_indexes_with_order(&mut state, None);
    if init_incomplete_books > 0 {
        return Err(format!(
            "baseline state at seq {}: incomplete order-book directory reconstruction ({init_incomplete_books} book directories missing historical offer order)",
            cur_start.saturating_sub(1)
        ));
    }
    let amendments_key = amendments_keylet();
    let mut amend_flags = DestDirAmendments::from_state(&state);
    let mut offer_order: HashMap<[u8; 32], u64> = HashMap::new();
    let mut next_offer_order: u64 = 0;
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

    let mut expected_seq = cur_start;
    let mut prev_ledger: Option<(u32, [u8; 32])> = None;

    while let Some(pack_res) = rx.recv().await {
        let pack = pack_res?;
        let b = pack.pack_base;
        for item in pack.ledgers {
            let seq = item.seq;
            if seq < cur_start {
                if seq + 1 == cur_start {
                    prev_ledger = Some((seq, item.ledger_hash));
                }
                continue;
            }
            if seq > to_seq {
                continue;
            }
            if seq != expected_seq {
                return Err(format!(
                    "non-contiguous ledger replay in pack {b}: expected seq {expected_seq}, got {seq}"
                ));
            }
            if let Some((prev_seq, prev_hash)) = prev_ledger {
                if seq == prev_seq + 1 && item.parent_hash != prev_hash {
                    return Err(format!(
                        "ledger {seq} parent_hash chain broken across checkpoint replay: header has {}, expected {}",
                        hex::encode_upper(item.parent_hash),
                        hex::encode_upper(prev_hash)
                    ));
                }
            }
            expected_seq = seq.saturating_add(1);
            prev_ledger = Some((seq, item.ledger_hash));

            for op in item.ops {
                apply_state_op(
                    &mut state,
                    op,
                    amendments_key,
                    &mut amend_flags,
                    &mut offer_order,
                    &mut next_offer_order,
                );
            }
            ledgers_processed += 1;

            let is_cp = seq == 500_000 || (seq % interval == 0);
            if is_cp {
                let key = format!("state_v3/{:09}.cstate", seq);
                if overwrite || !store.exists(&key).await.unwrap_or(false) {
                    let t_enc = Instant::now();
                    let (_, incomplete_books) =
                        populate_directory_indexes_with_order(&mut state, Some(&offer_order));
                    if incomplete_books > 0 {
                        return Err(format!(
                            "checkpoint {seq}: incomplete order-book directory reconstruction ({incomplete_books} book directories missing historical offer order); refusing to upload incomplete checkpoint"
                        ));
                    }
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
                    "dir_index_order": DIR_INDEX_ORDER_V1,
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
    if cur_start <= to_seq && expected_seq <= to_seq {
        return Err(format!(
            "incomplete checkpoint replay: expected through ledger {to_seq}, stopped at {}",
            expected_seq.saturating_sub(1)
        ));
    }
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
        blob[t_off + 16..t_off + 24]
            .try_into()
            .map_err(|_| "CHALSTATE trailer truncated".to_string())?,
    ))
    .map_err(|_| "CHALSTATE entry_count overflow".to_string())?;
    let index_offset = usize::try_from(u64::from_le_bytes(
        blob[t_off + 24..t_off + 32]
            .try_into()
            .map_err(|_| "CHALSTATE trailer truncated".to_string())?,
    ))
    .map_err(|_| "CHALSTATE index_offset overflow".to_string())?;
    let block_count = u32::from_le_bytes(
        blob[t_off + 32..t_off + 36]
            .try_into()
            .map_err(|_| "CHALSTATE trailer truncated".to_string())?,
    ) as usize;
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
        let off = usize::try_from(u64::from_le_bytes(
            blob[p + 32..p + 40]
                .try_into()
                .map_err(|_| "CHALSTATE index entry truncated".to_string())?,
        ))
        .map_err(|_| "CHALSTATE block offset overflow".to_string())?;
        let len = u32::from_le_bytes(
            blob[p + 40..p + 44]
                .try_into()
                .map_err(|_| "CHALSTATE index entry truncated".to_string())?,
        ) as usize;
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
                let vlen = u32::from_le_bytes(
                    raw[p + 32..p + 36]
                        .try_into()
                        .map_err(|_| "truncated CHALSTATE block record".to_string())?,
                ) as usize;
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
    let mut seen_markers: std::collections::HashSet<String> = std::collections::HashSet::new();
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
        if !resp.status().is_success() {
            return Err(format!(
                "genesis ledger_data RPC HTTP error: {}",
                resp.status()
            ));
        }
        let val: Value = resp
            .json()
            .await
            .map_err(|e| format!("genesis ledger_data JSON decode: {e}"))?;
        if let Some(top_err) = val.get("error") {
            return Err(format!("genesis ledger_data RPC error: {top_err}"));
        }
        let res = val
            .get("result")
            .ok_or_else(|| "genesis ledger_data missing result".to_string())?;
        if let Some(err) = res.get("error") {
            return Err(format!("genesis ledger_data RPC result error: {err}"));
        }
        if res.get("status").and_then(Value::as_str) != Some("success") {
            return Err(format!(
                "genesis ledger_data RPC non-success status: {:?}",
                res.get("status")
            ));
        }
        if res.get("validated").and_then(Value::as_bool) != Some(true) {
            return Err(format!(
                "genesis ledger_data RPC response not validated (validated={:?})",
                res.get("validated")
            ));
        }
        let arr = res
            .get("state")
            .and_then(|s| s.as_array())
            .ok_or_else(|| "genesis ledger_data missing state array".to_string())?;
        for (idx, item) in arr.iter().enumerate() {
            let idx_hex = item
                .get("index")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("genesis state[{idx}] missing index"))?;
            let data_hex = item
                .get("data")
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("genesis state[{idx}] missing data"))?;
            let k = hex::decode(idx_hex)
                .map_err(|e| format!("genesis state[{idx}] invalid index hex: {e}"))?;
            let arr32 = <[u8; 32]>::try_from(k.as_slice())
                .map_err(|_| format!("genesis state[{idx}] index length {} != 32", k.len()))?;
            let v = hex::decode(data_hex)
                .map_err(|e| format!("genesis state[{idx}] invalid data hex: {e}"))?;
            map.insert(arr32, v);
        }
        marker = match res.get("marker") {
            None | Some(Value::Null) => None,
            Some(m) => {
                let marker_key = serde_json::to_string(m)
                    .map_err(|e| format!("genesis ledger_data marker serialize: {e}"))?;
                if !seen_markers.insert(marker_key.clone()) {
                    return Err(format!(
                        "genesis ledger_data RPC returned repeated pagination marker: {marker_key}"
                    ));
                }
                Some(m.clone())
            }
        };
        if marker.is_none() {
            break;
        }
    }
    if map.is_empty() {
        return Err(format!(
            "genesis ledger_data for ledger {seq} returned empty state"
        ));
    }
    Ok(map)
}

async fn fetch_r2_pack_with_retry(store: &ObjectStore, key: &str) -> Result<Vec<u8>, String> {
    for attempt in 1..=5 {
        match store.get(key).await {
            Ok(Some(b)) => return Ok(b),
            Ok(None) => return Err(format!("missing R2 pack {key} (404)")),
            Err(e) => warn!(attempt, key, err = %e, "R2 pack fetch error; retrying"),
        }
        tokio::time::sleep(std::time::Duration::from_millis(500 * attempt)).await;
    }
    Err(format!("failed to fetch R2 {key} after 5 attempts"))
}

fn decode_cpack_to_ops(pack: &[u8], dict: &[u8]) -> Result<Vec<DecodedLedgerOps>, String> {
    decode_cpack_to_ops_with_limit(pack, dict, MAX_TOTAL_DECOMPRESSED_BYTES)
}

fn decode_cpack_to_ops_with_limit(
    pack: &[u8],
    dict: &[u8],
    max_total_decompressed: usize,
) -> Result<Vec<DecodedLedgerOps>, String> {
    if pack.len() < TRAILER_BYTES {
        return Err(format!(
            "CHALPACK truncated: {} bytes < {TRAILER_BYTES} trailer bytes",
            pack.len()
        ));
    }
    let t_off = pack.len() - TRAILER_BYTES;
    if &pack[t_off..t_off + 8] != PACK_MAGIC {
        return Err("invalid CHALPACK magic".into());
    }
    let base_seq = u32::from_le_bytes(
        pack[t_off + 12..t_off + 16]
            .try_into()
            .map_err(|_| "CHALPACK trailer truncated".to_string())?,
    );
    let count = u32::from_le_bytes(
        pack[t_off + 16..t_off + 20]
            .try_into()
            .map_err(|_| "CHALPACK trailer truncated".to_string())?,
    ) as usize;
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
    let mut spans: Vec<(usize, usize, u32)> = Vec::with_capacity(count);
    for i in 0..count {
        let p = dir_start + i * DIR_ENTRY_BYTES;
        let off = usize::try_from(u64::from_le_bytes(
            pack[p..p + 8]
                .try_into()
                .map_err(|_| "CHALPACK directory entry truncated".to_string())?,
        ))
        .map_err(|_| "CHALPACK slot offset overflow".to_string())?;
        let len = u32::from_le_bytes(
            pack[p + 8..p + 12]
                .try_into()
                .map_err(|_| "CHALPACK directory entry truncated".to_string())?,
        ) as usize;
        if len > 0 {
            let end = off
                .checked_add(len)
                .ok_or_else(|| "CHALPACK slot range overflow".to_string())?;
            if end > dir_start {
                return Err("CHALPACK slot range out of bounds".into());
            }
            let expected_seq = base_seq
                .checked_add(i as u32)
                .ok_or_else(|| "CHALPACK slot sequence overflow".to_string())?;
            spans.push((off, end, expected_seq));
        }
    }
    spans.sort_unstable_by_key(|&(off, _, _)| off);
    for w in spans.windows(2) {
        if w[1].0 < w[0].1 {
            return Err("CHALPACK overlapping slot ranges".into());
        }
    }
    let slices: Vec<(&[u8], u32)> = spans
        .iter()
        .map(|&(off, end, expected_seq)| (&pack[off..end], expected_seq))
        .collect();

    // Parallel zstd decompression + cryptographic ledger verification + tx meta decode + SLE encode!
    let total_decompressed = AtomicUsize::new(0);
    let ledgers: Result<Vec<DecodedLedgerOps>, String> = slices
        .par_iter()
        .map(|&(comp, expected_seq)| {
            let mut dec = zstd::stream::Decoder::with_dictionary(comp, dict)
                .map_err(|e| format!("zstd dict: {e}"))?;
            let raw = decompress_bounded(
                &mut dec,
                MAX_BLOCK_DECOMPRESSED_BYTES,
                &total_decompressed,
                max_total_decompressed,
                "CHALPACK",
            )?;
            let bl = decode_binary_ledger(&raw)?;
            let hdr = crate::export::verify_binary_ledger(&bl, expected_seq, None)?;
            let ops = extract_ledger_ops(&bl)?;
            Ok(DecodedLedgerOps {
                seq: bl.seq,
                parent_hash: hdr.parent_hash,
                ledger_hash: hdr.ledger_hash,
                ops,
            })
        })
        .collect();
    let mut out = ledgers?;
    out.sort_unstable_by_key(|item| item.seq);
    for w in out.windows(2) {
        if w[1].seq == w[0].seq + 1 && w[1].parent_hash != w[0].ledger_hash {
            return Err(format!(
                "CHALPACK ledger {} parent_hash chain broken: header has {}, expected {}",
                w[1].seq,
                hex::encode_upper(w[1].parent_hash),
                hex::encode_upper(w[0].ledger_hash)
            ));
        }
    }
    Ok(out)
}

fn extract_ledger_ops(bl: &crate::BinaryLedger) -> Result<Vec<StateOp>, String> {
    if bl.txs.is_empty() {
        return Ok(Vec::new());
    }
    let mut ordered: Vec<(u32, STObject)> = Vec::with_capacity(bl.txs.len());
    for (i, (_tx_b, meta_b)) in bl.txs.iter().enumerate() {
        let meta = decode_stobject(meta_b)
            .map_err(|e| format!("ledger {} tx[{i}] meta decode failed: {e}", bl.seq))?;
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
                        let letype = inner.get_u16(&sf::LEDGER_ENTRY_TYPE).unwrap_or(0);
                        if let Some(let_val) = inner.get(&sf::LEDGER_ENTRY_TYPE) {
                            let _ = sle.insert(sf::LEDGER_ENTRY_TYPE, let_val.clone());
                        }
                        let bytes = encode_stobject(&sle).map_err(|e| {
                            format!("ledger {} CreatedNode SLE encode failed: {e}", bl.seq)
                        })?;
                        ops.push(StateOp::Create(keylet, bytes, letype));
                    }
                }
            } else if *node_field == sf::MODIFIED_NODE {
                if let Some(keylet) = extract_h256(inner, &sf::LEDGER_INDEX) {
                    if let Some(STValue::Object(final_fields)) = inner.get(&sf::FINAL_FIELDS) {
                        let mut sle = final_fields.clone();
                        let letype = inner.get_u16(&sf::LEDGER_ENTRY_TYPE).unwrap_or(0);
                        if let Some(let_val) = inner.get(&sf::LEDGER_ENTRY_TYPE) {
                            let _ = sle.insert(sf::LEDGER_ENTRY_TYPE, let_val.clone());
                        }
                        let bytes = encode_stobject(&sle).map_err(|e| {
                            format!("ledger {} ModifiedNode SLE encode failed: {e}", bl.seq)
                        })?;
                        ops.push(StateOp::Modify(keylet, bytes, letype));
                    }
                }
            } else if *node_field == sf::DELETED_NODE {
                if let Some(keylet) = extract_h256(inner, &sf::LEDGER_INDEX) {
                    ops.push(StateOp::Delete(keylet));
                }
            }
        }
    }
    Ok(ops)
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

const LSF_SELL_NFTOKEN: u32 = 0x0000_0001;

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

#[inline]
fn nft_offer_dir_keylet(nft_id: &[u8; 32], is_sell: bool) -> [u8; 32] {
    let mut rbuf = [0u8; 34];
    rbuf[0] = 0x00;
    rbuf[1] = if is_sell { b'i' } else { b'h' };
    rbuf[2..34].copy_from_slice(nft_id);
    let rh = Sha512::digest(rbuf);
    let mut root = [0u8; 32];
    root.copy_from_slice(&rh[..32]);
    root
}

#[inline]
fn signer_list_keylet(acct: &[u8; 20], signer_list_id: u32) -> [u8; 32] {
    let mut buf = [0u8; 26];
    buf[0] = 0x00;
    buf[1] = b'S';
    buf[2..22].copy_from_slice(acct);
    buf[22..26].copy_from_slice(&signer_list_id.to_be_bytes());
    let h = Sha512::digest(buf);
    let mut out = [0u8; 32];
    out.copy_from_slice(&h[..32]);
    out
}

/// Materializes `sf::DESTINATION_NODE = 0` on `Escrow` and `PayChannel` SLEs that omitted it
/// (due to `soeDEFAULT` in `NewFields`) when page 0 of the destination's owner directory already
/// references the SLE in `sf::INDEXES`. Self-destination `Escrow` entries are skipped.
fn materialize_destination_nodes(state: &mut HashMap<[u8; 32], Vec<u8>>) -> usize {
    let state_ref: &HashMap<[u8; 32], Vec<u8>> = state;
    let candidates: Vec<([u8; 32], [u8; 32])> = state_ref
        .par_iter()
        .filter_map(|(k, v)| {
            let obj = decode_stobject(v).ok()?;
            let letype = obj
                .get_u16(&sf::LEDGER_ENTRY_TYPE)
                .and_then(LedgerEntryType::from_u16)?;
            if obj.get_u64(&sf::DESTINATION_NODE).is_some() {
                return None;
            }
            match letype {
                LedgerEntryType::Escrow => {
                    let acct = obj.get_account(&sf::ACCOUNT);
                    let dest = obj.get_account(&sf::DESTINATION)?;
                    if Some(dest) == acct {
                        return None;
                    }
                    Some((*k, owner_dir_page_keylet(dest.as_bytes(), 0)))
                }
                LedgerEntryType::PayChannel => {
                    let dest = obj.get_account(&sf::DESTINATION)?;
                    Some((*k, owner_dir_page_keylet(dest.as_bytes(), 0)))
                }
                _ => None,
            }
        })
        .collect();

    if candidates.is_empty() {
        return 0;
    }

    let unique_dirs: Vec<[u8; 32]> = candidates
        .iter()
        .map(|(_, dk)| *dk)
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();

    let dest_dir_indexes: HashMap<[u8; 32], HashSet<[u8; 32]>> = unique_dirs
        .into_par_iter()
        .filter_map(|dk| {
            let raw = state_ref.get(&dk)?;
            let obj = decode_stobject(raw).ok()?;
            if obj.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::DirectoryNode as u16) {
                return None;
            }
            let STValue::Vector256(indexes) = obj.get(&sf::INDEXES)? else {
                return None;
            };
            let set: HashSet<[u8; 32]> = indexes.iter().map(|h| *h.as_bytes()).collect();
            Some((dk, set))
        })
        .collect();

    let updates: Vec<([u8; 32], Vec<u8>)> = candidates
        .into_par_iter()
        .filter_map(|(k, dk)| {
            if !dest_dir_indexes.get(&dk)?.contains(&k) {
                return None;
            }
            let raw = state_ref.get(&k)?;
            let mut obj = decode_stobject(raw).ok()?;
            let _ = obj.insert(sf::DESTINATION_NODE, STValue::UInt64(0));
            let encoded = encode_stobject(&obj).ok()?;
            Some((k, encoded))
        })
        .collect();

    let count = updates.len();
    for (k, bytes) in updates {
        state.insert(k, bytes);
    }
    count
}

/// Reconstructs `DirectoryNode.Indexes` (which XRPL omits from tx metadata via `sMD_Never`)
/// directly from SLE ownership and directory node fields per `LedgerEntryType`, treating omitted
/// node fields as page `0` (XRPL's `soeDEFAULT` omission in `NewFields`), while preserving
/// existing `Indexes` on directory types not covered by the scanner and preserving insertion
/// order on order-book directories.
#[cfg(test)]
pub fn populate_directory_indexes(state: &mut HashMap<[u8; 32], Vec<u8>>) -> usize {
    populate_directory_indexes_with_order(state, None).0
}

fn populate_directory_indexes_with_order(
    state: &mut HashMap<[u8; 32], Vec<u8>>,
    book_offer_order: Option<&HashMap<[u8; 32], u64>>,
) -> (usize, usize) {
    enum DirScan {
        Member([u8; 32], [u8; 32]),
        BookMember([u8; 32], [u8; 32]),
        BookDir([u8; 32]),
        OrphanSignerList([u8; 32], u64, u32),
    }

    let state_ref: &HashMap<[u8; 32], Vec<u8>> = state;
    let scanned: Vec<DirScan> = state_ref
        .par_iter()
        .flat_map_iter(|(k, v)| {
            let mut out = Vec::new();
            let Ok(obj) = decode_stobject(v) else {
                return out;
            };
            let Some(letype) = obj
                .get_u16(&sf::LEDGER_ENTRY_TYPE)
                .and_then(LedgerEntryType::from_u16)
            else {
                return out;
            };

            let push_owner = |out: &mut Vec<DirScan>, acct: &[u8; 20], page: u64| {
                out.push(DirScan::Member(owner_dir_page_keylet(acct, page), *k));
            };

            match letype {
                LedgerEntryType::RippleState => {
                    if let Some(STValue::Amount(STAmount::Iou { issuer, .. })) =
                        obj.get(&sf::LOW_LIMIT)
                    {
                        let page = obj.get_u64(&sf::LOW_NODE).unwrap_or(0);
                        push_owner(&mut out, issuer.as_bytes(), page);
                    }
                    if let Some(STValue::Amount(STAmount::Iou { issuer, .. })) =
                        obj.get(&sf::HIGH_LIMIT)
                    {
                        let page = obj.get_u64(&sf::HIGH_NODE).unwrap_or(0);
                        push_owner(&mut out, issuer.as_bytes(), page);
                    }
                }
                LedgerEntryType::Offer => {
                    if let Some(acct) = obj.get_account(&sf::ACCOUNT) {
                        let page = obj.get_u64(&sf::OWNER_NODE).unwrap_or(0);
                        push_owner(&mut out, acct.as_bytes(), page);
                    }
                    if let Some(STValue::Hash256(book_dir)) = obj.get(&sf::BOOK_DIRECTORY) {
                        let page = obj.get_u64(&sf::BOOK_NODE).unwrap_or(0);
                        out.push(DirScan::BookMember(
                            dir_page_keylet(*book_dir.as_bytes(), page),
                            *k,
                        ));
                    }
                    if let Some(STValue::Array(additional_books)) = obj.get(&sf::ADDITIONAL_BOOKS) {
                        for (_, book_obj) in &additional_books.0 {
                            if let Some(STValue::Hash256(book_dir)) =
                                book_obj.get(&sf::BOOK_DIRECTORY)
                            {
                                let page = book_obj.get_u64(&sf::BOOK_NODE).unwrap_or(0);
                                out.push(DirScan::BookMember(
                                    dir_page_keylet(*book_dir.as_bytes(), page),
                                    *k,
                                ));
                            }
                        }
                    }
                }
                LedgerEntryType::Escrow => {
                    let acct = obj.get_account(&sf::ACCOUNT);
                    let dest = obj.get_account(&sf::DESTINATION);
                    if let Some(a) = acct {
                        let page = obj.get_u64(&sf::OWNER_NODE).unwrap_or(0);
                        push_owner(&mut out, a.as_bytes(), page);
                    }
                    if let (Some(d), Some(page)) = (dest, obj.get_u64(&sf::DESTINATION_NODE)) {
                        push_owner(&mut out, d.as_bytes(), page);
                    }
                    if let Some(STValue::Amount(STAmount::Iou { issuer, .. })) =
                        obj.get(&sf::AMOUNT)
                    {
                        if (Some(*issuer) != acct && Some(*issuer) != dest)
                            || obj.get_u64(&sf::ISSUER_NODE).is_some()
                        {
                            let page = obj.get_u64(&sf::ISSUER_NODE).unwrap_or(0);
                            push_owner(&mut out, issuer.as_bytes(), page);
                        }
                    }
                }
                LedgerEntryType::PayChannel => {
                    if let Some(acct) = obj.get_account(&sf::ACCOUNT) {
                        let page = obj.get_u64(&sf::OWNER_NODE).unwrap_or(0);
                        push_owner(&mut out, acct.as_bytes(), page);
                    }
                    if let (Some(dest), Some(page)) = (
                        obj.get_account(&sf::DESTINATION),
                        obj.get_u64(&sf::DESTINATION_NODE),
                    ) {
                        push_owner(&mut out, dest.as_bytes(), page);
                    }
                }
                LedgerEntryType::Check => {
                    let acct = obj.get_account(&sf::ACCOUNT);
                    let dest = obj.get_account(&sf::DESTINATION);
                    if let Some(a) = acct {
                        let page = obj.get_u64(&sf::OWNER_NODE).unwrap_or(0);
                        push_owner(&mut out, a.as_bytes(), page);
                    }
                    if let Some(d) = dest {
                        if Some(d) != acct || obj.get_u64(&sf::DESTINATION_NODE).is_some() {
                            let page = obj.get_u64(&sf::DESTINATION_NODE).unwrap_or(0);
                            push_owner(&mut out, d.as_bytes(), page);
                        }
                    }
                }
                LedgerEntryType::NFTokenOffer => {
                    if let Some(owner) = obj.get_account(&sf::OWNER) {
                        let page = obj.get_u64(&sf::OWNER_NODE).unwrap_or(0);
                        push_owner(&mut out, owner.as_bytes(), page);
                    }
                    if let Some(STValue::Hash256(nft_id)) = obj.get(&sf::NFTOKEN_ID) {
                        let is_sell =
                            (obj.get_u32(&sf::FLAGS).unwrap_or(0) & LSF_SELL_NFTOKEN) != 0;
                        let root = nft_offer_dir_keylet(nft_id.as_bytes(), is_sell);
                        let page = obj.get_u64(&sf::NFTOKEN_OFFER_NODE).unwrap_or(0);
                        out.push(DirScan::Member(dir_page_keylet(root, page), *k));
                    }
                }
                LedgerEntryType::Oracle
                | LedgerEntryType::PermissionedDomain
                | LedgerEntryType::TransactionProposal
                | LedgerEntryType::Vault => {
                    if let Some(owner) = obj.get_account(&sf::OWNER) {
                        let page = obj.get_u64(&sf::OWNER_NODE).unwrap_or(0);
                        push_owner(&mut out, owner.as_bytes(), page);
                    }
                }
                LedgerEntryType::MPTokenIssuance => {
                    if let Some(issuer) = obj.get_account(&sf::ISSUER) {
                        let page = obj.get_u64(&sf::OWNER_NODE).unwrap_or(0);
                        push_owner(&mut out, issuer.as_bytes(), page);
                    }
                }
                LedgerEntryType::MPToken
                | LedgerEntryType::DID
                | LedgerEntryType::Ticket
                | LedgerEntryType::DepositPreauth
                | LedgerEntryType::Amm
                | LedgerEntryType::Bridge
                | LedgerEntryType::XChainOwnedClaimId
                | LedgerEntryType::XChainOwnedCreateAccountClaimId => {
                    if let Some(acct) = obj.get_account(&sf::ACCOUNT) {
                        let page = obj.get_u64(&sf::OWNER_NODE).unwrap_or(0);
                        push_owner(&mut out, acct.as_bytes(), page);
                    }
                }
                LedgerEntryType::Delegate => {
                    if let Some(acct) = obj.get_account(&sf::ACCOUNT) {
                        let page = obj.get_u64(&sf::OWNER_NODE).unwrap_or(0);
                        push_owner(&mut out, acct.as_bytes(), page);
                    }
                    if let Some(auth) = obj.get_account(&sf::AUTHORIZE) {
                        let page = obj.get_u64(&sf::DESTINATION_NODE).unwrap_or(0);
                        push_owner(&mut out, auth.as_bytes(), page);
                    }
                }
                LedgerEntryType::Credential => {
                    let issuer = obj.get_account(&sf::ISSUER);
                    let subject = obj.get_account(&sf::SUBJECT);
                    if let Some(iss) = issuer {
                        let page = obj.get_u64(&sf::ISSUER_NODE).unwrap_or(0);
                        push_owner(&mut out, iss.as_bytes(), page);
                    }
                    if let Some(subj) = subject {
                        if Some(subj) != issuer || obj.get_u64(&sf::SUBJECT_NODE).is_some() {
                            let page = obj.get_u64(&sf::SUBJECT_NODE).unwrap_or(0);
                            push_owner(&mut out, subj.as_bytes(), page);
                        }
                    }
                }
                LedgerEntryType::SignerList => {
                    let page = obj.get_u64(&sf::OWNER_NODE).unwrap_or(0);
                    if let Some(owner) = obj.get_account(&sf::OWNER) {
                        push_owner(&mut out, owner.as_bytes(), page);
                    } else {
                        let sl_id = obj.get_u32(&sf::SIGNER_LIST_ID).unwrap_or(0);
                        out.push(DirScan::OrphanSignerList(*k, page, sl_id));
                    }
                }
                LedgerEntryType::Sponsorship => {
                    if let Some(sponsor) = obj
                        .get_account(&sf::OWNER)
                        .or_else(|| obj.get_account(&sf::SPONSOR))
                    {
                        let page = obj.get_u64(&sf::OWNER_NODE).unwrap_or(0);
                        push_owner(&mut out, sponsor.as_bytes(), page);
                    }
                    if let Some(sponsee) = obj
                        .get_account(&sf::SPONSEE)
                        .or_else(|| obj.get_account(&sf::ACCOUNT))
                    {
                        let page = obj.get_u64(&sf::SPONSEE_NODE).unwrap_or(0);
                        push_owner(&mut out, sponsee.as_bytes(), page);
                    }
                }
                LedgerEntryType::LoanBroker => {
                    if let Some(owner) = obj.get_account(&sf::OWNER) {
                        let page = obj.get_u64(&sf::OWNER_NODE).unwrap_or(0);
                        push_owner(&mut out, owner.as_bytes(), page);
                    }
                    if let Some(STValue::Hash256(vault_id)) = obj.get(&sf::VAULT_ID) {
                        if let Some(vault_raw) = state_ref.get(vault_id.as_bytes()) {
                            if let Ok(vault_obj) = decode_stobject(vault_raw) {
                                if let Some(vault_pseudo) = vault_obj.get_account(&sf::ACCOUNT) {
                                    let page = obj.get_u64(&sf::VAULT_NODE).unwrap_or(0);
                                    push_owner(&mut out, vault_pseudo.as_bytes(), page);
                                }
                            }
                        }
                    }
                }
                LedgerEntryType::Loan => {
                    if let Some(borrower) = obj.get_account(&sf::BORROWER) {
                        let page = obj.get_u64(&sf::OWNER_NODE).unwrap_or(0);
                        push_owner(&mut out, borrower.as_bytes(), page);
                    }
                    if let Some(STValue::Hash256(broker_id)) = obj.get(&sf::LOAN_BROKER_ID) {
                        if let Some(broker_raw) = state_ref.get(broker_id.as_bytes()) {
                            if let Ok(broker_obj) = decode_stobject(broker_raw) {
                                if let Some(broker_pseudo) = broker_obj.get_account(&sf::ACCOUNT) {
                                    let page = obj.get_u64(&sf::LOAN_BROKER_NODE).unwrap_or(0);
                                    push_owner(&mut out, broker_pseudo.as_bytes(), page);
                                }
                            }
                        }
                    }
                }
                LedgerEntryType::DirectoryNode if obj.get(&sf::EXCHANGE_RATE).is_some() => {
                    out.push(DirScan::BookDir(*k));
                }
                _ => {}
            }
            out
        })
        .collect();

    let mut dir_map: HashMap<[u8; 32], (Vec<[u8; 32]>, bool)> = HashMap::new();
    let mut orphan_signer_lists: HashMap<[u8; 32], u64> = HashMap::new();
    let mut orphan_sl_ids: Vec<u32> = Vec::new();
    for item in scanned {
        match item {
            DirScan::Member(dk, item_k) => {
                dir_map.entry(dk).or_default().0.push(item_k);
            }
            DirScan::BookMember(dk, item_k) => {
                let entry = dir_map.entry(dk).or_default();
                entry.0.push(item_k);
                entry.1 = true;
            }
            DirScan::BookDir(dk) => {
                dir_map.entry(dk).or_default().1 = true;
            }
            DirScan::OrphanSignerList(sl_k, page, sl_id) => {
                orphan_signer_lists.insert(sl_k, page);
                if !orphan_sl_ids.contains(&sl_id) {
                    orphan_sl_ids.push(sl_id);
                }
            }
        }
    }

    if !orphan_signer_lists.is_empty() {
        let resolved: Vec<([u8; 32], [u8; 32])> = state_ref
            .par_iter()
            .flat_map_iter(|(_, v)| {
                let mut found = Vec::new();
                let Ok(obj) = decode_stobject(v) else {
                    return found;
                };
                let acct = match obj.get_u16(&sf::LEDGER_ENTRY_TYPE) {
                    Some(t) if t == LedgerEntryType::AccountRoot as u16 => {
                        obj.get_account(&sf::ACCOUNT)
                    }
                    Some(t) if t == LedgerEntryType::DirectoryNode as u16 => {
                        obj.get_account(&sf::OWNER)
                    }
                    _ => None,
                };
                if let Some(acct) = acct {
                    for &sl_id in &orphan_sl_ids {
                        let sl_k = signer_list_keylet(acct.as_bytes(), sl_id);
                        if let Some(&page) = orphan_signer_lists.get(&sl_k) {
                            found.push((owner_dir_page_keylet(acct.as_bytes(), page), sl_k));
                        }
                    }
                }
                found
            })
            .collect();
        for (dk, sl_k) in resolved {
            dir_map.entry(dk).or_default().0.push(sl_k);
        }
    }

    let incomplete_books = AtomicUsize::new(0);
    let updates: Vec<([u8; 32], Vec<u8>)> = dir_map
        .into_par_iter()
        .filter_map(|(dk, (mut items, is_book))| {
            let existing = state.get(&dk)?;
            let mut obj = decode_stobject(existing).ok()?;
            if obj.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::DirectoryNode as u16) {
                return None;
            }
            let is_book_dir = is_book || obj.get(&sf::EXCHANGE_RATE).is_some();
            if is_book_dir {
                let scanned_set: HashSet<[u8; 32]> = items.into_iter().collect();
                let (had_indexes, existing_indexes): (bool, Vec<[u8; 32]>) =
                    match obj.get(&sf::INDEXES) {
                        Some(STValue::Vector256(v)) => {
                            (true, v.iter().map(|h| *h.as_bytes()).collect())
                        }
                        _ => (false, Vec::new()),
                    };
                let mut seen = HashSet::with_capacity(existing_indexes.len());
                let mut preserved = Vec::with_capacity(scanned_set.len());
                for k in &existing_indexes {
                    if scanned_set.contains(k) && seen.insert(*k) {
                        preserved.push(*k);
                    }
                }
                let mut missing: Vec<[u8; 32]> = scanned_set
                    .into_iter()
                    .filter(|k| !seen.contains(k))
                    .collect();
                let final_items = if missing.is_empty() {
                    preserved
                } else if preserved.is_empty() && missing.len() == 1 {
                    missing
                } else if let Some(order_map) = book_offer_order {
                    if missing.iter().all(|k| order_map.contains_key(k)) {
                        missing.sort_unstable_by_key(|k| order_map[k]);
                        preserved.extend(missing);
                        preserved
                    } else {
                        incomplete_books.fetch_add(1, Ordering::Relaxed);
                        warn!(
                            dir = %hex::encode_upper(dk),
                            missing = missing.len(),
                            "order-book directory missing historical offer order; preserving existing Indexes"
                        );
                        return None;
                    }
                } else {
                    incomplete_books.fetch_add(1, Ordering::Relaxed);
                    warn!(
                        dir = %hex::encode_upper(dk),
                        missing = missing.len(),
                        "order-book directory missing historical offer order; refusing hash-order substitution"
                    );
                    return None;
                };
                if had_indexes && final_items == existing_indexes {
                    return None;
                }
                let hashes: Vec<Hash256> =
                    final_items.into_iter().map(Hash256::from_bytes).collect();
                let _ = obj.insert(sf::INDEXES, STValue::Vector256(hashes));
                let bytes = encode_stobject(&obj).ok()?;
                Some((dk, bytes))
            } else {
                items.sort_unstable();
                items.dedup();
                let hashes: Vec<Hash256> = items.into_iter().map(Hash256::from_bytes).collect();
                let _ = obj.insert(sf::INDEXES, STValue::Vector256(hashes));
                let bytes = encode_stobject(&obj).ok()?;
                Some((dk, bytes))
            }
        })
        .collect();

    let updated = updates.len();
    for (dk, bytes) in updates {
        state.insert(dk, bytes);
    }
    (updated, incomplete_books.load(Ordering::Relaxed))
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
    ensure_manifest_dir_index_order(&mval, "repair_dir_indexes")?;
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
                materialize_destination_nodes(&mut state);
                let (dirs, incomplete) = populate_directory_indexes_with_order(&mut state, None);
                if incomplete > 0 {
                    return Err(format!(
                        "checkpoint {seq}: incomplete order-book directory reconstruction ({incomplete} book directories missing historical offer order); refusing to upload incomplete checkpoint"
                    ));
                }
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
        // 4 valid verified ledgers, each ~32 KiB (~128 KiB total decompressed, tiny when zstd-compressed).
        let mut tx = STObject::new();
        tx.insert(sf::TRANSACTION_TYPE, STValue::UInt16(0)).unwrap();
        tx.insert(sf::MEMO_DATA, STValue::Vl(vec![0u8; 32 * 1024]))
            .unwrap();
        let tx_bytes = encode_stobject(&tx).unwrap();
        let mut meta = STObject::new();
        meta.insert(sf::TRANSACTION_RESULT, STValue::UInt8(0))
            .unwrap();
        let meta_bytes = encode_stobject(&meta).unwrap();
        let tx_root =
            crate::export::compute_tx_tree_root(&[(tx_bytes.clone(), meta_bytes.clone())]).unwrap();

        let mut slots = Vec::with_capacity(4);
        let mut prev_hash = [0x11; 32];
        for i in 0..4u32 {
            let seq = 32_000 + i;
            let mut hdr = Vec::with_capacity(118);
            hdr.extend_from_slice(&seq.to_be_bytes());
            hdr.extend_from_slice(&100_000_000_000_000_000u64.to_be_bytes());
            hdr.extend_from_slice(&prev_hash);
            hdr.extend_from_slice(&tx_root);
            hdr.extend_from_slice(&[0xAB; 32]);
            hdr.extend_from_slice(&700_000_000u32.to_be_bytes());
            hdr.extend_from_slice(&700_000_004u32.to_be_bytes());
            hdr.push(10);
            hdr.push(0);
            prev_hash = crate::export::sha512_half_prefixed(b"LWR\0", &[&hdr]);
            let bl = crate::BinaryLedger {
                seq,
                header: hdr,
                txs: vec![(tx_bytes.clone(), meta_bytes.clone())],
            };
            slots.push(crate::encode_binary_ledger(&bl));
        }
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

    #[test]
    fn decode_cpack_fails_closed_on_empty_or_truncated_pack() {
        let err_empty = decode_cpack_to_ops_with_limit(&[], &[], 64 * 1024).unwrap_err();
        assert!(
            err_empty.contains("truncated"),
            "expected truncated error on empty slice, got: {err_empty}"
        );

        let err_short =
            decode_cpack_to_ops_with_limit(&[0u8; TRAILER_BYTES - 1], &[], 64 * 1024).unwrap_err();
        assert!(
            err_short.contains("truncated"),
            "expected truncated error on short slice, got: {err_short}"
        );
    }

    #[tokio::test]
    async fn fetch_r2_pack_fails_closed_on_missing_404_pack() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "chal-cp-404-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let store = ObjectStore::Local(tmp_dir.clone());

        let err = fetch_r2_pack_with_retry(&store, "ledgers_v3/000032000.cpack")
            .await
            .unwrap_err();
        assert!(
            err.contains("missing R2 pack") || err.contains("404"),
            "expected missing pack error, got: {err}"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn fetch_genesis_state_fails_closed_on_rpc_error_or_unvalidated() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        async fn spawn_mock_rpc(status_line: &'static str, body: &'static str) -> String {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            tokio::spawn(async move {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    let resp = format!(
                        "HTTP/1.1 {status_line}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes()).await;
                }
            });
            format!("http://{addr}")
        }

        let http = reqwest::Client::new();

        // 1. HTTP 200 with XRPL RPC error (tooBusy) must fail closed.
        let url_busy = spawn_mock_rpc(
            "200 OK",
            r#"{"result":{"status":"error","error":"tooBusy"}}"#,
        )
        .await;
        let err_busy = fetch_genesis_state(&http, &url_busy, 32_570)
            .await
            .unwrap_err();
        assert!(
            err_busy.contains("tooBusy"),
            "expected tooBusy error, got: {err_busy}"
        );

        // 2. HTTP 503 must fail closed.
        let url_503 = spawn_mock_rpc("503 Service Unavailable", "overloaded").await;
        let err_503 = fetch_genesis_state(&http, &url_503, 32_570)
            .await
            .unwrap_err();
        assert!(
            err_503.contains("503"),
            "expected HTTP 503 error, got: {err_503}"
        );

        // 3. Unvalidated response (validated: false) must fail closed.
        let url_unval = spawn_mock_rpc(
            "200 OK",
            r#"{"result":{"status":"success","validated":false,"state":[]}}"#,
        )
        .await;
        let err_unval = fetch_genesis_state(&http, &url_unval, 32_570)
            .await
            .unwrap_err();
        assert!(
            err_unval.contains("not validated"),
            "expected unvalidated error, got: {err_unval}"
        );

        // 4. Explicit JSON `marker: null` must terminate cleanly instead of looping forever.
        let idx_hex = "01".repeat(32);
        let null_marker_body = format!(
            r#"{{"result":{{"status":"success","validated":true,"marker":null,"state":[{{"index":"{idx_hex}","data":"AABB"}}]}}}}"#
        );
        let listener_null = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_null = listener_null.local_addr().unwrap();
        let body_null = null_marker_body.clone();
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener_null.accept().await {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_null}",
                    body_null.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        let state_null = fetch_genesis_state(&http, &format!("http://{addr_null}"), 32_570)
            .await
            .expect("marker: null should terminate cleanly");
        assert_eq!(state_null.len(), 1);

        // 5. Repeated pagination marker must fail closed instead of looping forever.
        let repeat_body = format!(
            r#"{{"result":{{"status":"success","validated":true,"marker":"stuck-token","state":[{{"index":"{idx_hex}","data":"AABB"}}]}}}}"#
        );
        let listener_rep = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr_rep = listener_rep.local_addr().unwrap();
        tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut stream, _)) = listener_rep.accept().await else {
                    break;
                };
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{repeat_body}",
                    repeat_body.len()
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });
        let err_rep = fetch_genesis_state(&http, &format!("http://{addr_rep}"), 32_570)
            .await
            .unwrap_err();
        assert!(
            err_rep.contains("repeated pagination marker"),
            "expected repeated marker error, got: {err_rep}"
        );
    }

    #[tokio::test]
    async fn run_build_checkpoints_fails_closed_when_from_seq_above_genesis_without_baseline() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "chal-cp-nobase-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let store = Arc::new(ObjectStore::Local(tmp_dir.clone()));

        let err = run_build_checkpoints(
            store,
            "https://archive.example.com".to_owned(),
            Vec::new(),
            500_000,
            501_000,
            1_000_000,
            1,
            "http://127.0.0.1:1".to_owned(),
            false,
        )
        .await
        .unwrap_err();
        assert!(
            err.contains("without a resumed baseline checkpoint"),
            "expected missing baseline error, got: {err}"
        );
        assert!(
            !tmp_dir.join("state_v3").exists(),
            "no state_v3 checkpoints may be published without a baseline"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn populate_directory_indexes_covers_default_nodes_and_non_account_owners() {
        use xrpl_crypto::AccountId;

        let owner = AccountId([0x11; 20]);
        let dest = AccountId([0x22; 20]);
        let nft_id = Hash256::from_bytes([0xAA; 32]);

        let owner_dir_key = owner_dir_page_keylet(owner.as_bytes(), 0);
        let dest_dir_key = owner_dir_page_keylet(dest.as_bytes(), 0);
        let nft_sell_dir_key = nft_offer_dir_keylet(nft_id.as_bytes(), true);

        let mut state: HashMap<[u8; 32], Vec<u8>> = HashMap::new();

        // Root owner DirectoryNode for `owner`
        let mut owner_dir = STObject::new();
        owner_dir
            .insert(
                sf::LEDGER_ENTRY_TYPE,
                STValue::UInt16(LedgerEntryType::DirectoryNode as u16),
            )
            .unwrap();
        owner_dir
            .insert(sf::OWNER, STValue::Account(Some(owner)))
            .unwrap();
        state.insert(owner_dir_key, encode_stobject(&owner_dir).unwrap());

        // Root owner DirectoryNode for `dest`
        let mut dest_dir = STObject::new();
        dest_dir
            .insert(
                sf::LEDGER_ENTRY_TYPE,
                STValue::UInt16(LedgerEntryType::DirectoryNode as u16),
            )
            .unwrap();
        dest_dir
            .insert(sf::OWNER, STValue::Account(Some(dest)))
            .unwrap();
        state.insert(dest_dir_key, encode_stobject(&dest_dir).unwrap());

        // NFToken sell offers DirectoryNode
        let mut nft_sell_dir = STObject::new();
        nft_sell_dir
            .insert(
                sf::LEDGER_ENTRY_TYPE,
                STValue::UInt16(LedgerEntryType::DirectoryNode as u16),
            )
            .unwrap();
        state.insert(nft_sell_dir_key, encode_stobject(&nft_sell_dir).unwrap());

        // 1. Offer lacking OwnerNode (default 0 omitted by NewFields)
        let offer_key = [0x01; 32];
        let mut offer = STObject::new();
        offer
            .insert(
                sf::LEDGER_ENTRY_TYPE,
                STValue::UInt16(LedgerEntryType::Offer as u16),
            )
            .unwrap();
        offer
            .insert(sf::ACCOUNT, STValue::Account(Some(owner)))
            .unwrap();
        state.insert(offer_key, encode_stobject(&offer).unwrap());

        // 2. NFTokenOffer with Owner + OwnerNode=0 + sell flag + omitted NFTokenOfferNode
        let nft_offer_key = [0x02; 32];
        let mut nft_offer = STObject::new();
        nft_offer
            .insert(
                sf::LEDGER_ENTRY_TYPE,
                STValue::UInt16(LedgerEntryType::NFTokenOffer as u16),
            )
            .unwrap();
        nft_offer
            .insert(sf::OWNER, STValue::Account(Some(owner)))
            .unwrap();
        nft_offer
            .insert(sf::OWNER_NODE, STValue::UInt64(0))
            .unwrap();
        nft_offer
            .insert(sf::NFTOKEN_ID, STValue::Hash256(nft_id))
            .unwrap();
        nft_offer
            .insert(sf::FLAGS, STValue::UInt32(LSF_SELL_NFTOKEN))
            .unwrap();
        state.insert(nft_offer_key, encode_stobject(&nft_offer).unwrap());

        // 3. Oracle with Owner and omitted OwnerNode
        let oracle_key = [0x03; 32];
        let mut oracle = STObject::new();
        oracle
            .insert(
                sf::LEDGER_ENTRY_TYPE,
                STValue::UInt16(LedgerEntryType::Oracle as u16),
            )
            .unwrap();
        oracle
            .insert(sf::OWNER, STValue::Account(Some(owner)))
            .unwrap();
        state.insert(oracle_key, encode_stobject(&oracle).unwrap());

        // 4. MPTokenIssuance with Issuer and omitted OwnerNode
        let mpt_iss_key = [0x04; 32];
        let mut mpt_iss = STObject::new();
        mpt_iss
            .insert(
                sf::LEDGER_ENTRY_TYPE,
                STValue::UInt16(LedgerEntryType::MPTokenIssuance as u16),
            )
            .unwrap();
        mpt_iss
            .insert(sf::ISSUER, STValue::Account(Some(owner)))
            .unwrap();
        state.insert(mpt_iss_key, encode_stobject(&mpt_iss).unwrap());

        // 5. Post-fix1523 Escrow with Account + Destination, omitted OwnerNode, explicit DestinationNode=0
        let escrow_key = [0x05; 32];
        let mut escrow = STObject::new();
        escrow
            .insert(
                sf::LEDGER_ENTRY_TYPE,
                STValue::UInt16(LedgerEntryType::Escrow as u16),
            )
            .unwrap();
        escrow
            .insert(sf::ACCOUNT, STValue::Account(Some(owner)))
            .unwrap();
        escrow
            .insert(sf::DESTINATION, STValue::Account(Some(dest)))
            .unwrap();
        escrow
            .insert(sf::DESTINATION_NODE, STValue::UInt64(0))
            .unwrap();
        state.insert(escrow_key, encode_stobject(&escrow).unwrap());

        // 6. Legacy SignerList without Owner field and omitted OwnerNode
        let sl_key = signer_list_keylet(owner.as_bytes(), 0);
        let mut sl = STObject::new();
        sl.insert(
            sf::LEDGER_ENTRY_TYPE,
            STValue::UInt16(LedgerEntryType::SignerList as u16),
        )
        .unwrap();
        state.insert(sl_key, encode_stobject(&sl).unwrap());

        // 7. TransactionProposal with Owner (no Account field) and omitted OwnerNode
        let tx_prop_key = [0x07; 32];
        let mut tx_prop = STObject::new();
        tx_prop
            .insert(
                sf::LEDGER_ENTRY_TYPE,
                STValue::UInt16(LedgerEntryType::TransactionProposal as u16),
            )
            .unwrap();
        tx_prop
            .insert(sf::OWNER, STValue::Account(Some(owner)))
            .unwrap();
        state.insert(tx_prop_key, encode_stobject(&tx_prop).unwrap());

        let updated = populate_directory_indexes(&mut state);
        assert_eq!(updated, 3);

        let get_indexes = |dk: &[u8; 32]| -> Vec<[u8; 32]> {
            let obj = decode_stobject(state.get(dk).unwrap()).unwrap();
            match obj.get(&sf::INDEXES) {
                Some(STValue::Vector256(v)) => v.iter().map(|h| *h.as_bytes()).collect(),
                other => panic!("expected Vector256 Indexes, got {other:?}"),
            }
        };

        let owner_indexes = get_indexes(&owner_dir_key);
        for expected in [
            offer_key,
            nft_offer_key,
            oracle_key,
            mpt_iss_key,
            escrow_key,
            sl_key,
            tx_prop_key,
        ] {
            assert!(
                owner_indexes.contains(&expected),
                "owner directory missing keylet {expected:02x?}"
            );
        }
        assert_eq!(owner_indexes.len(), 7);

        let dest_indexes = get_indexes(&dest_dir_key);
        assert_eq!(dest_indexes, vec![escrow_key]);

        let nft_sell_indexes = get_indexes(&nft_sell_dir_key);
        assert_eq!(nft_sell_indexes, vec![nft_offer_key]);
    }

    #[test]
    fn populate_directory_indexes_preserves_order_book_offer_order() {
        use xrpl_codec::STArray;
        use xrpl_crypto::AccountId;

        let owner = AccountId([0x33; 20]);
        let owner_dir_key = owner_dir_page_keylet(owner.as_bytes(), 0);
        let primary_book_root = [0xB1; 32];
        let open_book_root = [0xB2; 32];
        let offer_hi = [0x90; 32];
        let offer_lo = [0x10; 32];

        let make_hybrid_offer = || -> Vec<u8> {
            let mut offer = STObject::new();
            offer
                .insert(
                    sf::LEDGER_ENTRY_TYPE,
                    STValue::UInt16(LedgerEntryType::Offer as u16),
                )
                .unwrap();
            offer
                .insert(sf::ACCOUNT, STValue::Account(Some(owner)))
                .unwrap();
            offer
                .insert(
                    sf::BOOK_DIRECTORY,
                    STValue::Hash256(Hash256::from_bytes(primary_book_root)),
                )
                .unwrap();
            let mut book_entry = STObject::new();
            book_entry
                .insert(
                    sf::BOOK_DIRECTORY,
                    STValue::Hash256(Hash256::from_bytes(open_book_root)),
                )
                .unwrap();
            book_entry
                .insert(sf::BOOK_NODE, STValue::UInt64(0))
                .unwrap();
            let mut additional = STArray::new();
            additional.push(sf::BOOK, book_entry).unwrap();
            offer
                .insert(sf::ADDITIONAL_BOOKS, STValue::Array(additional))
                .unwrap();
            encode_stobject(&offer).unwrap()
        };

        let make_book_dir = |indexes: Option<&[[u8; 32]]>| -> Vec<u8> {
            let mut dir = STObject::new();
            dir.insert(
                sf::LEDGER_ENTRY_TYPE,
                STValue::UInt16(LedgerEntryType::DirectoryNode as u16),
            )
            .unwrap();
            dir.insert(sf::EXCHANGE_RATE, STValue::UInt64(0x4900_0000_0000_0001))
                .unwrap();
            if let Some(list) = indexes {
                let hashes = list.iter().copied().map(Hash256::from_bytes).collect();
                dir.insert(sf::INDEXES, STValue::Vector256(hashes)).unwrap();
            }
            encode_stobject(&dir).unwrap()
        };

        // 1. Existing descending insertion order [offer_hi, offer_lo] must be preserved across
        //    both initial reconstruction and a second repair pass.
        let mut state: HashMap<[u8; 32], Vec<u8>> = HashMap::new();
        let mut owner_dir = STObject::new();
        owner_dir
            .insert(
                sf::LEDGER_ENTRY_TYPE,
                STValue::UInt16(LedgerEntryType::DirectoryNode as u16),
            )
            .unwrap();
        owner_dir
            .insert(sf::OWNER, STValue::Account(Some(owner)))
            .unwrap();
        state.insert(owner_dir_key, encode_stobject(&owner_dir).unwrap());
        state.insert(open_book_root, make_book_dir(Some(&[offer_hi, offer_lo])));
        state.insert(offer_hi, make_hybrid_offer());
        state.insert(offer_lo, make_hybrid_offer());

        let _ = populate_directory_indexes(&mut state);
        let _ = populate_directory_indexes(&mut state);

        let open_dir_obj = decode_stobject(state.get(&open_book_root).unwrap()).unwrap();
        let open_indexes: Vec<[u8; 32]> = match open_dir_obj.get(&sf::INDEXES) {
            Some(STValue::Vector256(v)) => v.iter().map(|h| *h.as_bytes()).collect(),
            other => panic!("expected Vector256 Indexes, got {other:?}"),
        };
        assert_eq!(
            open_indexes,
            vec![offer_hi, offer_lo],
            "existing insertion order must be preserved and first offer must stay offer_hi"
        );

        // 2. Book directory missing Indexes with >1 offers and no historical order must surface
        //    incomplete reconstruction rather than substituting lexicographic hash order.
        state.insert(open_book_root, make_book_dir(None));
        let (_, incomplete) = populate_directory_indexes_with_order(&mut state, None);
        assert_eq!(incomplete, 1);
        let open_dir_missing = decode_stobject(state.get(&open_book_root).unwrap()).unwrap();
        assert!(
            open_dir_missing.get(&sf::INDEXES).is_none(),
            "must not substitute hash order when historical insertion order is unknown"
        );

        // 3. Replaying CreatedNode ops records historical insertion order and reconstructs
        //    [offer_hi, offer_lo] accurately.
        let mut replay_state: HashMap<[u8; 32], Vec<u8>> = HashMap::new();
        replay_state.insert(open_book_root, make_book_dir(None));
        let amends_key = amendments_keylet();
        let mut amend_flags = DestDirAmendments::default();
        let mut offer_order = HashMap::new();
        let mut next_order = 0u64;
        apply_state_op(
            &mut replay_state,
            StateOp::Create(offer_hi, make_hybrid_offer(), LedgerEntryType::Offer as u16),
            amends_key,
            &mut amend_flags,
            &mut offer_order,
            &mut next_order,
        );
        apply_state_op(
            &mut replay_state,
            StateOp::Create(offer_lo, make_hybrid_offer(), LedgerEntryType::Offer as u16),
            amends_key,
            &mut amend_flags,
            &mut offer_order,
            &mut next_order,
        );
        let (_, incomplete_replay) =
            populate_directory_indexes_with_order(&mut replay_state, Some(&offer_order));
        assert_eq!(incomplete_replay, 0);
        let open_dir_replayed =
            decode_stobject(replay_state.get(&open_book_root).unwrap()).unwrap();
        let replayed_indexes: Vec<[u8; 32]> = match open_dir_replayed.get(&sf::INDEXES) {
            Some(STValue::Vector256(v)) => v.iter().map(|h| *h.as_bytes()).collect(),
            other => panic!("expected Vector256 Indexes, got {other:?}"),
        };
        assert_eq!(replayed_indexes, vec![offer_hi, offer_lo]);
    }

    #[test]
    fn populate_directory_indexes_respects_legacy_paychan_and_escrow_destination_node() {
        use xrpl_crypto::AccountId;

        let src = AccountId([0x41; 20]);
        let dst = AccountId([0x42; 20]);
        let src_dir_key = owner_dir_page_keylet(src.as_bytes(), 0);
        let dst_dir_key = owner_dir_page_keylet(dst.as_bytes(), 0);

        let make_owner_dir = |owner: AccountId| -> Vec<u8> {
            let mut dir = STObject::new();
            dir.insert(
                sf::LEDGER_ENTRY_TYPE,
                STValue::UInt16(LedgerEntryType::DirectoryNode as u16),
            )
            .unwrap();
            dir.insert(sf::OWNER, STValue::Account(Some(owner)))
                .unwrap();
            encode_stobject(&dir).unwrap()
        };

        let make_paychan = |acct: AccountId, dest: AccountId| -> Vec<u8> {
            let mut pc = STObject::new();
            pc.insert(
                sf::LEDGER_ENTRY_TYPE,
                STValue::UInt16(LedgerEntryType::PayChannel as u16),
            )
            .unwrap();
            pc.insert(sf::ACCOUNT, STValue::Account(Some(acct)))
                .unwrap();
            pc.insert(sf::DESTINATION, STValue::Account(Some(dest)))
                .unwrap();
            encode_stobject(&pc).unwrap()
        };

        let make_escrow = |acct: AccountId, dest: AccountId| -> Vec<u8> {
            let mut esc = STObject::new();
            esc.insert(
                sf::LEDGER_ENTRY_TYPE,
                STValue::UInt16(LedgerEntryType::Escrow as u16),
            )
            .unwrap();
            esc.insert(sf::ACCOUNT, STValue::Account(Some(acct)))
                .unwrap();
            esc.insert(sf::DESTINATION, STValue::Account(Some(dest)))
                .unwrap();
            encode_stobject(&esc).unwrap()
        };

        let make_amendments = |ids: &[[u8; 32]]| -> Vec<u8> {
            let mut sle = STObject::new();
            sle.insert(
                sf::LEDGER_ENTRY_TYPE,
                STValue::UInt16(LedgerEntryType::Amendments as u16),
            )
            .unwrap();
            sle.insert(
                sf::AMENDMENTS,
                STValue::Vector256(ids.iter().copied().map(Hash256::from_bytes).collect()),
            )
            .unwrap();
            encode_stobject(&sle).unwrap()
        };

        let mut state: HashMap<[u8; 32], Vec<u8>> = HashMap::new();
        state.insert(src_dir_key, make_owner_dir(src));
        state.insert(dst_dir_key, make_owner_dir(dst));

        let amends_key = amendments_keylet();
        let mut amend_flags = DestDirAmendments::default();
        let mut offer_order = HashMap::new();
        let mut next_order = 0u64;

        // 1. Pre-amendment PayChannel and Escrow (no DestinationNode) created before activation.
        let legacy_pc_key = [0x61; 32];
        let legacy_esc_key = [0x62; 32];
        apply_state_op(
            &mut state,
            StateOp::Create(
                legacy_pc_key,
                make_paychan(src, dst),
                LedgerEntryType::PayChannel as u16,
            ),
            amends_key,
            &mut amend_flags,
            &mut offer_order,
            &mut next_order,
        );
        apply_state_op(
            &mut state,
            StateOp::Create(
                legacy_esc_key,
                make_escrow(src, dst),
                LedgerEntryType::Escrow as u16,
            ),
            amends_key,
            &mut amend_flags,
            &mut offer_order,
            &mut next_order,
        );

        let _ = populate_directory_indexes(&mut state);
        let get_opt_indexes = |s: &HashMap<[u8; 32], Vec<u8>>, dk: &[u8; 32]| -> Vec<[u8; 32]> {
            let obj = decode_stobject(s.get(dk).unwrap()).unwrap();
            match obj.get(&sf::INDEXES) {
                Some(STValue::Vector256(v)) => v.iter().map(|h| *h.as_bytes()).collect(),
                _ => Vec::new(),
            }
        };

        let src_pre = get_opt_indexes(&state, &src_dir_key);
        let dst_pre = get_opt_indexes(&state, &dst_dir_key);
        assert!(src_pre.contains(&legacy_pc_key));
        assert!(src_pre.contains(&legacy_esc_key));
        assert!(
            dst_pre.is_empty(),
            "pre-amendment PayChannel and Escrow must not be added to destination directory"
        );

        // 2. Activate fix1523 and fixPayChanRecipientOwnerDir, then replay CreatedNode where
        //    DestinationNode=0 was omitted from NewFields.
        apply_state_op(
            &mut state,
            StateOp::Modify(
                amends_key,
                make_amendments(&[
                    AMENDMENT_FIX1523,
                    AMENDMENT_FIX_PAY_CHAN_RECIPIENT_OWNER_DIR,
                ]),
                LedgerEntryType::Amendments as u16,
            ),
            amends_key,
            &mut amend_flags,
            &mut offer_order,
            &mut next_order,
        );
        assert!(amend_flags.fix1523 && amend_flags.fix_paychan_dest_dir);

        let post_pc_key = [0x63; 32];
        let post_esc_key = [0x64; 32];
        let self_esc_key = [0x65; 32];
        apply_state_op(
            &mut state,
            StateOp::Create(
                post_pc_key,
                make_paychan(src, dst),
                LedgerEntryType::PayChannel as u16,
            ),
            amends_key,
            &mut amend_flags,
            &mut offer_order,
            &mut next_order,
        );
        // Subsequent ModifiedNode omitting DestinationNode=0 preserves materialized DestinationNode=0.
        apply_state_op(
            &mut state,
            StateOp::Modify(
                post_pc_key,
                make_paychan(src, dst),
                LedgerEntryType::PayChannel as u16,
            ),
            amends_key,
            &mut amend_flags,
            &mut offer_order,
            &mut next_order,
        );
        apply_state_op(
            &mut state,
            StateOp::Create(
                post_esc_key,
                make_escrow(src, dst),
                LedgerEntryType::Escrow as u16,
            ),
            amends_key,
            &mut amend_flags,
            &mut offer_order,
            &mut next_order,
        );
        apply_state_op(
            &mut state,
            StateOp::Create(
                self_esc_key,
                make_escrow(src, src),
                LedgerEntryType::Escrow as u16,
            ),
            amends_key,
            &mut amend_flags,
            &mut offer_order,
            &mut next_order,
        );

        let _ = populate_directory_indexes(&mut state);
        let src_post = get_opt_indexes(&state, &src_dir_key);
        let dst_post = get_opt_indexes(&state, &dst_dir_key);

        for k in [
            legacy_pc_key,
            legacy_esc_key,
            post_pc_key,
            post_esc_key,
            self_esc_key,
        ] {
            assert!(src_post.contains(&k), "source dir missing {k:02x?}");
        }
        assert!(dst_post.contains(&post_pc_key));
        assert!(dst_post.contains(&post_esc_key));
        assert!(!dst_post.contains(&legacy_pc_key));
        assert!(!dst_post.contains(&legacy_esc_key));
        assert_eq!(dst_post.len(), 2);

        // Self-destination Escrow must not have DestinationNode materialized.
        let self_esc_obj = decode_stobject(state.get(&self_esc_key).unwrap()).unwrap();
        assert!(self_esc_obj.get_u64(&sf::DESTINATION_NODE).is_none());
    }

    #[test]
    fn populate_directory_indexes_clears_emptied_book_directory_root() {
        use xrpl_crypto::AccountId;

        let owner = AccountId([0x51; 20]);
        let owner_dir_key = owner_dir_page_keylet(owner.as_bytes(), 0);
        let book_root = [0xC1; 32];
        let book_page1 = dir_page_keylet(book_root, 1);
        let deleted_offer = [0xD1; 32];
        let surviving_offer = [0xD2; 32];

        let make_book_dir = |indexes: &[[u8; 32]]| -> Vec<u8> {
            let mut dir = STObject::new();
            dir.insert(
                sf::LEDGER_ENTRY_TYPE,
                STValue::UInt16(LedgerEntryType::DirectoryNode as u16),
            )
            .unwrap();
            dir.insert(sf::EXCHANGE_RATE, STValue::UInt64(0x4900_0000_0000_0001))
                .unwrap();
            let hashes = indexes.iter().copied().map(Hash256::from_bytes).collect();
            dir.insert(sf::INDEXES, STValue::Vector256(hashes)).unwrap();
            encode_stobject(&dir).unwrap()
        };

        let mut owner_dir = STObject::new();
        owner_dir
            .insert(
                sf::LEDGER_ENTRY_TYPE,
                STValue::UInt16(LedgerEntryType::DirectoryNode as u16),
            )
            .unwrap();
        owner_dir
            .insert(sf::OWNER, STValue::Account(Some(owner)))
            .unwrap();

        // Surviving offer lives on book page 1; book root has 0 surviving offers
        // (its previous offer `deleted_offer` was deleted).
        let mut offer = STObject::new();
        offer
            .insert(
                sf::LEDGER_ENTRY_TYPE,
                STValue::UInt16(LedgerEntryType::Offer as u16),
            )
            .unwrap();
        offer
            .insert(sf::ACCOUNT, STValue::Account(Some(owner)))
            .unwrap();
        offer
            .insert(
                sf::BOOK_DIRECTORY,
                STValue::Hash256(Hash256::from_bytes(book_root)),
            )
            .unwrap();
        offer.insert(sf::BOOK_NODE, STValue::UInt64(1)).unwrap();

        let mut state: HashMap<[u8; 32], Vec<u8>> = HashMap::new();
        state.insert(owner_dir_key, encode_stobject(&owner_dir).unwrap());
        state.insert(book_root, make_book_dir(&[deleted_offer]));
        state.insert(book_page1, make_book_dir(&[surviving_offer]));
        state.insert(surviving_offer, encode_stobject(&offer).unwrap());

        let (_, incomplete) = populate_directory_indexes_with_order(&mut state, None);
        assert_eq!(incomplete, 0);

        let root_obj = decode_stobject(state.get(&book_root).unwrap()).unwrap();
        let root_indexes: Vec<[u8; 32]> = match root_obj.get(&sf::INDEXES) {
            Some(STValue::Vector256(v)) => v.iter().map(|h| *h.as_bytes()).collect(),
            other => panic!("expected Vector256 Indexes on book root, got {other:?}"),
        };
        assert!(
            root_indexes.is_empty(),
            "emptied book directory root must have sf::INDEXES cleared, got {root_indexes:02x?}"
        );

        let page1_obj = decode_stobject(state.get(&book_page1).unwrap()).unwrap();
        let page1_indexes: Vec<[u8; 32]> = match page1_obj.get(&sf::INDEXES) {
            Some(STValue::Vector256(v)) => v.iter().map(|h| *h.as_bytes()).collect(),
            other => panic!("expected Vector256 Indexes on book page 1, got {other:?}"),
        };
        assert_eq!(page1_indexes, vec![surviving_offer]);
    }

    #[test]
    fn materialize_destination_nodes_preserves_page0_escrow_and_paychan_entries() {
        use xrpl_crypto::AccountId;

        let src = AccountId([0x71; 20]);
        let dst = AccountId([0x72; 20]);
        let src_dir_key = owner_dir_page_keylet(src.as_bytes(), 0);
        let dst_dir_key = owner_dir_page_keylet(dst.as_bytes(), 0);

        let escrow_in_dir = [0x81; 32];
        let paychan_in_dir = [0x82; 32];
        let self_escrow = [0x83; 32];
        let legacy_escrow_not_in_dir = [0x84; 32];
        let legacy_paychan_not_in_dir = [0x85; 32];

        let make_owner_dir = |owner: AccountId, indexes: &[[u8; 32]]| -> Vec<u8> {
            let mut dir = STObject::new();
            dir.insert(
                sf::LEDGER_ENTRY_TYPE,
                STValue::UInt16(LedgerEntryType::DirectoryNode as u16),
            )
            .unwrap();
            dir.insert(sf::OWNER, STValue::Account(Some(owner)))
                .unwrap();
            let hashes = indexes.iter().copied().map(Hash256::from_bytes).collect();
            dir.insert(sf::INDEXES, STValue::Vector256(hashes)).unwrap();
            encode_stobject(&dir).unwrap()
        };

        let make_sle = |letype: LedgerEntryType, acct: AccountId, dest: AccountId| -> Vec<u8> {
            let mut sle = STObject::new();
            sle.insert(sf::LEDGER_ENTRY_TYPE, STValue::UInt16(letype as u16))
                .unwrap();
            sle.insert(sf::ACCOUNT, STValue::Account(Some(acct)))
                .unwrap();
            sle.insert(sf::DESTINATION, STValue::Account(Some(dest)))
                .unwrap();
            encode_stobject(&sle).unwrap()
        };

        let mut state: HashMap<[u8; 32], Vec<u8>> = HashMap::new();
        state.insert(
            src_dir_key,
            make_owner_dir(
                src,
                &[
                    escrow_in_dir,
                    paychan_in_dir,
                    self_escrow,
                    legacy_escrow_not_in_dir,
                    legacy_paychan_not_in_dir,
                ],
            ),
        );
        state.insert(
            dst_dir_key,
            make_owner_dir(dst, &[escrow_in_dir, paychan_in_dir]),
        );
        state.insert(escrow_in_dir, make_sle(LedgerEntryType::Escrow, src, dst));
        state.insert(
            paychan_in_dir,
            make_sle(LedgerEntryType::PayChannel, src, dst),
        );
        state.insert(self_escrow, make_sle(LedgerEntryType::Escrow, src, src));
        state.insert(
            legacy_escrow_not_in_dir,
            make_sle(LedgerEntryType::Escrow, src, dst),
        );
        state.insert(
            legacy_paychan_not_in_dir,
            make_sle(LedgerEntryType::PayChannel, src, dst),
        );

        let materialized = materialize_destination_nodes(&mut state);
        assert_eq!(materialized, 2);

        for k in [escrow_in_dir, paychan_in_dir] {
            let obj = decode_stobject(state.get(&k).unwrap()).unwrap();
            assert_eq!(
                obj.get_u64(&sf::DESTINATION_NODE),
                Some(0),
                "expected DestinationNode=0 materialized on {k:02x?}"
            );
        }
        for k in [
            self_escrow,
            legacy_escrow_not_in_dir,
            legacy_paychan_not_in_dir,
        ] {
            let obj = decode_stobject(state.get(&k).unwrap()).unwrap();
            assert!(
                obj.get_u64(&sf::DESTINATION_NODE).is_none(),
                "must not materialize DestinationNode on {k:02x?}"
            );
        }

        // Subsequent populate_directory_indexes must preserve the valid destination entries.
        let _ = populate_directory_indexes(&mut state);
        let dst_obj = decode_stobject(state.get(&dst_dir_key).unwrap()).unwrap();
        let dst_indexes: Vec<[u8; 32]> = match dst_obj.get(&sf::INDEXES) {
            Some(STValue::Vector256(v)) => v.iter().map(|h| *h.as_bytes()).collect(),
            other => panic!("expected Vector256 Indexes on dest dir, got {other:?}"),
        };
        assert_eq!(dst_indexes.len(), 2);
        assert!(dst_indexes.contains(&escrow_in_dir));
        assert!(dst_indexes.contains(&paychan_in_dir));
    }

    #[tokio::test]
    async fn legacy_manifest_and_incomplete_books_fail_closed() {
        use xrpl_crypto::AccountId;

        let tmp_dir = std::env::temp_dir().join(format!(
            "chal-cp-guard-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let store = Arc::new(ObjectStore::Local(tmp_dir.clone()));

        // 1. Legacy manifest lacking `"dir_index_order": "insertion-v1"` must fail closed
        //    on both repair and resume.
        let legacy_manifest = serde_json::to_vec(&json!({
            "schema": "challenger-state-v1",
            "interval": 1_000_000,
            "latest_checkpoint": 500_000,
            "checkpoints": [500_000],
        }))
        .unwrap();
        store
            .put(
                "state_v3/manifest.json",
                legacy_manifest,
                "application/json",
            )
            .await
            .unwrap();

        let repair_err = run_repair_dir_indexes(Arc::clone(&store), 500_000, 500_000, 1)
            .await
            .unwrap_err();
        assert!(
            repair_err.contains("dir_index_order") && repair_err.contains("--overwrite"),
            "expected legacy manifest error from repair, got: {repair_err}"
        );

        let resume_err = run_build_checkpoints(
            Arc::clone(&store),
            "https://archive.example.com".to_owned(),
            Vec::new(),
            32_570,
            1_000_000,
            1_000_000,
            1,
            "http://127.0.0.1:1".to_owned(),
            false,
        )
        .await
        .unwrap_err();
        assert!(
            resume_err.contains("dir_index_order") && resume_err.contains("--overwrite"),
            "expected legacy manifest error from resume, got: {resume_err}"
        );

        // 2. Manifest with `"dir_index_order": "insertion-v1"` but a checkpoint containing an
        //    incomplete book directory (>1 offers, missing Indexes) must fail closed during repair.
        let v1_manifest = serde_json::to_vec(&json!({
            "schema": "challenger-state-v1",
            "dir_index_order": DIR_INDEX_ORDER_V1,
            "interval": 1_000_000,
            "latest_checkpoint": 500_000,
            "checkpoints": [500_000],
        }))
        .unwrap();
        store
            .put("state_v3/manifest.json", v1_manifest, "application/json")
            .await
            .unwrap();

        let owner = AccountId([0x91; 20]);
        let book_root = [0xE1; 32];
        let mut book_dir = STObject::new();
        book_dir
            .insert(
                sf::LEDGER_ENTRY_TYPE,
                STValue::UInt16(LedgerEntryType::DirectoryNode as u16),
            )
            .unwrap();
        book_dir
            .insert(sf::EXCHANGE_RATE, STValue::UInt64(0x4900_0000_0000_0001))
            .unwrap();
        let make_offer = || -> Vec<u8> {
            let mut o = STObject::new();
            o.insert(
                sf::LEDGER_ENTRY_TYPE,
                STValue::UInt16(LedgerEntryType::Offer as u16),
            )
            .unwrap();
            o.insert(sf::ACCOUNT, STValue::Account(Some(owner)))
                .unwrap();
            o.insert(
                sf::BOOK_DIRECTORY,
                STValue::Hash256(Hash256::from_bytes(book_root)),
            )
            .unwrap();
            encode_stobject(&o).unwrap()
        };
        let mut cp_state: HashMap<[u8; 32], Vec<u8>> = HashMap::new();
        cp_state.insert(book_root, encode_stobject(&book_dir).unwrap());
        cp_state.insert([0xE2; 32], make_offer());
        cp_state.insert([0xE3; 32], make_offer());
        let cp_blob = encode_chalstate(500_000, &cp_state, 1).unwrap();
        store
            .put(
                "state_v3/000500000.cstate",
                cp_blob,
                "application/octet-stream",
            )
            .await
            .unwrap();

        let incomplete_err = run_repair_dir_indexes(Arc::clone(&store), 500_000, 500_000, 1)
            .await
            .unwrap_err();
        assert!(
            incomplete_err.contains("incomplete order-book directory reconstruction"),
            "expected incomplete book error from repair, got: {incomplete_err}"
        );

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
