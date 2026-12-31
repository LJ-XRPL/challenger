//! Structural XLS-20 NFT Index (`nft_idx_v1/{base:09}.roar.zst`) extractor & backfill pipeline.
//!
//! Mirrors `tx_or_meta_references_nft` in `xrpl-validator` so that `nft_history` lookups over the
//! R2 Lakehouse match Clio's structural semantics:
//! - Direct `tx.NFTokenID` (32-byte `Hash256`)
//! - Any `NFTokenOffer` node (`CreatedNode` / `ModifiedNode` / `DeletedNode`) `NewFields` /
//!   `FinalFields` / `PreviousFields` -> `sf::NFTOKEN_ID`
//! - Transaction-wide `NFTokenPage` diff across all affected `NFTokenPage` nodes: tracks
//!   `before[nft_id] = (owner_prefix, uri)` vs `after[nft_id] = (owner_prefix, uri)` and emits
//!   only `nft_id`s where `before.get(&id) != after.get(&id)`. Untouched neighbor NFTs and
//!   same-owner page split/merge relocations cancel out automatically.

use crate::binary::{decode_binary_ledger, encode_roaring_nft_index};
use crate::blooms::run_build_nft_blooms;
use crate::pack::{
    decode_footer, DIR_ENTRY_BYTES, PACK_VERSION_GZIP, PACK_VERSION_ZSTD_DICT, TRAILER_BYTES,
};
use crate::r2::ObjectStore;
use rayon::prelude::*;
use roaring::RoaringBitmap;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::Semaphore;
use tracing::{info, warn};
use xrpl_codec::{deserialize as decode_stobject, sf, LedgerEntryType, STObject};

/// XRPL mainnet XLS-20 (`NonFungibleTokensV1_1`) activation ledger (Oct 31, 2022).
pub const XLS20_ACTIVATION_LEDGER: u32 = 75_443_458;

/// Default `--start` pack base for `backfill-nft-idx` (first 1,000-ledger pack containing XLS-20).
pub const DEFAULT_NFT_BACKFILL_START: u32 = 75_443_000;

/// Per-ledger decompressed safety cap (128 MiB).
const MAX_LEDGER_DECOMPRESSED_BYTES: usize = 128 * 1024 * 1024;
/// Per-pack total decompressed safety cap (1 GiB).
const MAX_PACK_DECOMPRESSED_BYTES: usize = 1024 * 1024 * 1024;

type PageTokenState<'a> = ([u8; 20], Option<&'a [u8]>);

fn record_page_tokens<'a>(
    fields: &'a STObject,
    owner_prefix: [u8; 20],
    target: &mut BTreeMap<[u8; 32], PageTokenState<'a>>,
) {
    let Some(arr) = fields.get_array(&sf::NFTOKENS) else {
        return;
    };
    for (_f, tok) in arr.iter() {
        if let Some(id) = tok.get_h256(&sf::NFTOKEN_ID) {
            target.insert(*id.as_bytes(), (owner_prefix, tok.get_vl(&sf::URI)));
        }
    }
}

/// Structurally extracts all 32-byte `NFTokenID`s affected by a single transaction + metadata.
///
/// Mirrors `tx_or_meta_references_nft` in `crates/xrpl-validator/src/rpc/history/tx.rs`:
/// 1. Direct `tx.NFTokenID`
/// 2. Any `NFTokenOffer` node (`CreatedNode` / `ModifiedNode` / `DeletedNode`)
///    `NewFields` / `FinalFields` / `PreviousFields` -> `NFTokenID`
/// 3. Transaction-wide `NFTokenPage` diff across all affected `NFTokenPage` nodes:
///    `before[nft_id] = (owner_prefix, uri)` vs `after[nft_id] = (owner_prefix, uri)`,
///    emitting every `nft_id` where `before.get(&id) != after.get(&id)`.
pub fn extract_affected_nfts_from_tx_meta(
    tx: &STObject,
    meta: Option<&STObject>,
) -> BTreeSet<[u8; 32]> {
    let mut out = BTreeSet::new();

    if let Some(id) = tx.get_h256(&sf::NFTOKEN_ID) {
        out.insert(*id.as_bytes());
    }

    let Some(nodes) = meta.and_then(|m| m.get_array(&sf::AFFECTED_NODES)) else {
        return out;
    };

    let page_type = LedgerEntryType::NFTokenPage.as_u16();
    let offer_type = LedgerEntryType::NFTokenOffer.as_u16();

    let mut before: BTreeMap<[u8; 32], PageTokenState<'_>> = BTreeMap::new();
    let mut after: BTreeMap<[u8; 32], PageTokenState<'_>> = BTreeMap::new();

    for (kind, node) in nodes.iter() {
        let Some(let_type) = node.get_u16(&sf::LEDGER_ENTRY_TYPE) else {
            continue;
        };
        if let_type == offer_type {
            for field in [&sf::NEW_FIELDS, &sf::FINAL_FIELDS, &sf::PREVIOUS_FIELDS] {
                if let Some(id) = node
                    .get_object(field)
                    .and_then(|f| f.get_h256(&sf::NFTOKEN_ID))
                {
                    out.insert(*id.as_bytes());
                }
            }
        } else if let_type == page_type {
            // In XRPL, an NFTokenPage's LedgerIndex is `owner_account_id[0..20] || page_min[20..32]`.
            let mut owner_prefix = [0u8; 20];
            if let Some(idx) = node.get_h256(&sf::LEDGER_INDEX) {
                owner_prefix.copy_from_slice(&idx.as_bytes()[..20]);
            }
            if *kind == sf::CREATED_NODE {
                if let Some(fields) = node.get_object(&sf::NEW_FIELDS) {
                    record_page_tokens(fields, owner_prefix, &mut after);
                }
            } else if *kind == sf::DELETED_NODE {
                let del_fields = node
                    .get_object(&sf::PREVIOUS_FIELDS)
                    .filter(|f| f.get_array(&sf::NFTOKENS).is_some())
                    .or_else(|| node.get_object(&sf::FINAL_FIELDS));
                if let Some(fields) = del_fields {
                    record_page_tokens(fields, owner_prefix, &mut before);
                }
            } else if *kind == sf::MODIFIED_NODE {
                let prev_fields = node.get_object(&sf::PREVIOUS_FIELDS);
                // Only inspect ModifiedNode when NFTokens itself changed on this page.
                if let Some(prev) = prev_fields.filter(|f| f.get_array(&sf::NFTOKENS).is_some()) {
                    record_page_tokens(prev, owner_prefix, &mut before);
                    if let Some(final_f) = node.get_object(&sf::FINAL_FIELDS) {
                        record_page_tokens(final_f, owner_prefix, &mut after);
                    }
                }
            }
        }
    }

    for id in before.keys().chain(after.keys()) {
        if before.get(id) != after.get(id) {
            out.insert(*id);
        }
    }

    out
}

/// Decodes serialized XRPL `tx_bytes` and `meta_bytes` and appends all affected 32-byte
/// `NFTokenID`s into `out`. Fails closed if either blob cannot be decoded.
pub fn collect_tx_affected_nfts(
    tx_bytes: &[u8],
    meta_bytes: &[u8],
    out: &mut BTreeSet<[u8; 32]>,
) -> Result<(), String> {
    let tx_obj =
        decode_stobject(tx_bytes).map_err(|e| format!("failed to decode tx STObject: {e}"))?;
    let meta_obj =
        decode_stobject(meta_bytes).map_err(|e| format!("failed to decode meta STObject: {e}"))?;
    out.extend(extract_affected_nfts_from_tx_meta(&tx_obj, Some(&meta_obj)));
    Ok(())
}

fn read_bounded_slot<R: Read>(
    mut dec: R,
    total_decompressed: &AtomicUsize,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = dec.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        if out.len().saturating_add(n) > MAX_LEDGER_DECOMPRESSED_BYTES {
            return Err(format!(
                "decompressed CHALPACK ledger exceeds {MAX_LEDGER_DECOMPRESSED_BYTES}-byte limit"
            ));
        }
        let prev = total_decompressed.fetch_add(n, Ordering::Relaxed);
        if prev.saturating_add(n) > MAX_PACK_DECOMPRESSED_BYTES {
            return Err(format!(
                "decompressed CHALPACK total exceeds {MAX_PACK_DECOMPRESSED_BYTES}-byte limit"
            ));
        }
        out.extend_from_slice(&buf[..n]);
    }
    Ok(out)
}

/// Extracts the `NFTokenID -> RoaringBitmap<u32>` index from a single `CHALPACK` blob.
///
/// Packs whose ledger range lies strictly before `XLS20_ACTIVATION_LEDGER` (`base + count <= 75_443_458`)
/// immediately return an empty map.
pub fn extract_nft_index_from_pack(
    pack_bytes: &[u8],
    dict: Option<&[u8]>,
) -> Result<BTreeMap<[u8; 32], RoaringBitmap>, String> {
    let footer = decode_footer(pack_bytes)?;
    if footer.base_seq.saturating_add(footer.count) <= XLS20_ACTIVATION_LEDGER {
        return Ok(BTreeMap::new());
    }

    let dir_bytes = (footer.count as usize)
        .checked_mul(DIR_ENTRY_BYTES)
        .and_then(|n| n.checked_add(TRAILER_BYTES))
        .ok_or_else(|| "CHALPACK directory size overflow".to_string())?;
    let dir_start = pack_bytes
        .len()
        .checked_sub(dir_bytes)
        .ok_or_else(|| "CHALPACK directory out of bounds".to_string())?;

    let mut spans: Vec<(u32, usize, usize)> = Vec::new();
    for (idx, slot) in footer.slots.iter().enumerate() {
        if slot.len == 0 {
            continue;
        }
        let seq = footer
            .base_seq
            .checked_add(idx as u32)
            .ok_or_else(|| "CHALPACK slot sequence overflow".to_string())?;
        if seq < XLS20_ACTIVATION_LEDGER {
            continue;
        }
        let start = usize::try_from(slot.offset)
            .map_err(|_| "CHALPACK slot offset overflow".to_string())?;
        let end = start
            .checked_add(slot.len as usize)
            .ok_or_else(|| "CHALPACK slot range overflow".to_string())?;
        if end > dir_start {
            return Err("CHALPACK slot range out of bounds".into());
        }
        spans.push((seq, start, end));
    }

    spans.sort_unstable_by_key(|&(_, start, _)| start);
    for w in spans.windows(2) {
        if w[1].1 < w[0].2 {
            return Err("CHALPACK overlapping slot ranges".into());
        }
    }

    let version = footer.version;
    if version == PACK_VERSION_ZSTD_DICT && dict.is_none() {
        return Err("CHALPACK v3 requires --dict (or dicts/xrpl-v1.zdict in store)".into());
    }

    let total_decompressed = AtomicUsize::new(0);
    type LedgerNftBatch = Vec<(u32, BTreeSet<[u8; 32]>)>;
    let per_ledger: Result<LedgerNftBatch, String> = spans
        .par_iter()
        .map(|&(expected_seq, start, end)| {
            let comp = &pack_bytes[start..end];
            let raw = if version == PACK_VERSION_GZIP {
                let dec = flate2::read::GzDecoder::new(comp);
                read_bounded_slot(dec, &total_decompressed)?
            } else if version == PACK_VERSION_ZSTD_DICT {
                let d = dict.ok_or_else(|| {
                    "CHALPACK v3 requires --dict (or dicts/xrpl-v1.zdict in store)".to_string()
                })?;
                let dec = zstd::stream::Decoder::with_dictionary(comp, d)
                    .map_err(|e| format!("zstd dict: {e}"))?;
                read_bounded_slot(dec, &total_decompressed)?
            } else {
                let dec = zstd::stream::Decoder::new(comp).map_err(|e| e.to_string())?;
                read_bounded_slot(dec, &total_decompressed)?
            };
            let bl = decode_binary_ledger(&raw)?;
            if bl.seq != expected_seq {
                return Err(format!(
                    "CHALPACK slot sequence mismatch: directory expected ledger {expected_seq}, payload contains ledger {}",
                    bl.seq
                ));
            }
            let mut seen = BTreeSet::new();
            for (tx_idx, (tx_b, meta_b)) in bl.txs.iter().enumerate() {
                collect_tx_affected_nfts(tx_b, meta_b, &mut seen)
                    .map_err(|e| format!("ledger {} tx[{tx_idx}]: {e}", bl.seq))?;
            }
            Ok((bl.seq, seen))
        })
        .collect();

    let mut nft_idx: BTreeMap<[u8; 32], RoaringBitmap> = BTreeMap::new();
    for (seq, nfts) in per_ledger? {
        for id in nfts {
            nft_idx.entry(id).or_default().insert(seq);
        }
    }
    Ok(nft_idx)
}

async fn fetch_pack_with_retry(store: &ObjectStore, base: u32) -> Result<Option<Vec<u8>>, String> {
    let primary = format!("ledgers_v3/{base:09}.cpack");
    let fallback = format!("ledgers_v3/{base:09}.cpack.zst");
    for key in [primary, fallback] {
        for attempt in 1..=3 {
            match store.get(&key).await {
                Ok(Some(bytes)) => return Ok(Some(bytes)),
                Ok(None) => break,
                Err(e) => {
                    if attempt == 3 {
                        return Err(format!("failed fetch {key}: {e}"));
                    }
                    tokio::time::sleep(Duration::from_millis(250 * attempt)).await;
                }
            }
        }
    }
    Ok(None)
}

/// Backfills `nft_idx_v1/{base:09}.roar.zst` shards from existing `ledgers_v3/{base:09}.cpack`
/// packs in R2, and optionally builds 1M-window `nft_bloom_v1/{win:09}.bloom.zst` filters.
#[allow(clippy::too_many_arguments)]
pub async fn run_backfill_nft_idx(
    store: Arc<ObjectStore>,
    dict: Option<Vec<u8>>,
    start_seq: u32,
    end_seq: u32,
    pack_size: u32,
    concurrency: usize,
    zstd_level: i32,
    overwrite: bool,
    build_blooms: bool,
    bloom_window: u32,
) -> Result<(), String> {
    let pack_size = pack_size.max(1);
    let min_xls20_base = (XLS20_ACTIVATION_LEDGER / pack_size) * pack_size;
    let first_base = ((start_seq / pack_size) * pack_size).max(min_xls20_base);
    let last_base = (end_seq / pack_size) * pack_size;
    if last_base < first_base {
        return Err(format!(
            "backfill-nft-idx range [{first_base}..={last_base}] is empty (end_seq={end_seq})"
        ));
    }

    let dict_arc: Option<Arc<Vec<u8>>> = match dict {
        Some(d) => Some(Arc::new(d)),
        None => match store.get("dicts/xrpl-v1.zdict").await {
            Ok(Some(d)) => {
                info!(bytes = d.len(), "loaded dicts/xrpl-v1.zdict from store");
                Some(Arc::new(d))
            }
            Ok(None) => None,
            Err(e) => {
                warn!(err = %e, "could not fetch dicts/xrpl-v1.zdict from store");
                None
            }
        },
    };

    let mut bases = Vec::new();
    let mut b = first_base;
    while b <= last_base {
        if b.saturating_add(pack_size) > XLS20_ACTIVATION_LEDGER {
            bases.push(b);
        }
        let Some(next) = b.checked_add(pack_size) else {
            break;
        };
        b = next;
    }

    let total_packs = bases.len() as u64;
    let concurrency = concurrency.clamp(1, 64);
    let sem = Arc::new(Semaphore::new(concurrency));
    let done = Arc::new(AtomicU64::new(0));
    let uploaded = Arc::new(AtomicU64::new(0));
    let skipped = Arc::new(AtomicU64::new(0));
    let missing = Arc::new(AtomicU64::new(0));
    let t_start = Instant::now();

    info!(
        first_base,
        last_base,
        total_packs,
        concurrency,
        build_blooms,
        "starting backfill-nft-idx -> nft_idx_v1/"
    );

    let mut handles = Vec::with_capacity(bases.len());
    for base in bases {
        let permit = Arc::clone(&sem)
            .acquire_owned()
            .await
            .map_err(|e| format!("semaphore closed: {e}"))?;
        let st = Arc::clone(&store);
        let d_opt = dict_arc.clone();
        let done_c = Arc::clone(&done);
        let uploaded_c = Arc::clone(&uploaded);
        let skipped_c = Arc::clone(&skipped);
        let missing_c = Arc::clone(&missing);

        handles.push(tokio::spawn(async move {
            let _permit = permit;
            let nft_key = format!("nft_idx_v1/{base:09}.roar.zst");
            if !overwrite && st.exists(&nft_key).await.unwrap_or(false) {
                skipped_c.fetch_add(1, Ordering::Relaxed);
                done_c.fetch_add(1, Ordering::Relaxed);
                return Ok::<(), String>(());
            }

            let Some(pack_bytes) = fetch_pack_with_retry(&st, base).await? else {
                missing_c.fetch_add(1, Ordering::Relaxed);
                done_c.fetch_add(1, Ordering::Relaxed);
                return Ok(());
            };

            let (zst, n_nfts) =
                tokio::task::spawn_blocking(move || -> Result<(Vec<u8>, usize), String> {
                    let map = extract_nft_index_from_pack(
                        &pack_bytes,
                        d_opt.as_ref().map(|v| v.as_slice()),
                    )?;
                    let n_nfts = map.len();
                    let raw = encode_roaring_nft_index(&map)?;
                    let zst = zstd::encode_all(raw.as_slice(), zstd_level)
                        .map_err(|e| format!("zstd nft_idx_v1/{base:09}: {e}"))?;
                    Ok((zst, n_nfts))
                })
                .await
                .map_err(|e| format!("join backfill-nft-idx {base:09}: {e}"))??;

            st.put(&nft_key, zst, "application/zstd").await?;
            let up = uploaded_c.fetch_add(1, Ordering::Relaxed) + 1;
            let d = done_c.fetch_add(1, Ordering::Relaxed) + 1;
            if up.is_multiple_of(100) || d == total_packs {
                info!(
                    base,
                    nfts = n_nfts,
                    done = d,
                    total_packs,
                    uploaded = up,
                    elapsed_secs = t_start.elapsed().as_secs(),
                    "backfill-nft-idx progress"
                );
            }
            Ok(())
        }));
    }

    for h in handles {
        h.await
            .map_err(|e| format!("backfill-nft-idx task panicked: {e}"))??;
    }

    info!(
        total_packs,
        uploaded = uploaded.load(Ordering::Relaxed),
        skipped = skipped.load(Ordering::Relaxed),
        missing = missing.load(Ordering::Relaxed),
        elapsed_secs = t_start.elapsed().as_secs(),
        "BACKFILL_NFT_IDX_COMPLETE"
    );

    if build_blooms {
        run_build_nft_blooms(
            store,
            first_base,
            end_seq,
            bloom_window,
            zstd_level,
            overwrite,
        )
        .await?;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::{encode_binary_ledger, BinaryLedger};
    use crate::pack::{encode_pack, PackEntry};
    use xrpl_codec::{serialize, STArray, STValue};
    use xrpl_crypto::Hash256;

    fn nft_id(tag: u8) -> Hash256 {
        Hash256::from_bytes([tag; 32])
    }

    fn page_index(owner_tag: u8, page_tag: u8) -> Hash256 {
        let mut raw = [0u8; 32];
        raw[..20].fill(owner_tag);
        raw[20..].fill(page_tag);
        Hash256::from_bytes(raw)
    }

    fn make_nft_entry(id: Hash256, uri: Option<&[u8]>) -> STObject {
        let mut tok = STObject::new();
        tok.insert(sf::NFTOKEN_ID, STValue::Hash256(id)).unwrap();
        if let Some(u) = uri {
            tok.insert(sf::URI, STValue::Vl(u.to_vec())).unwrap();
        }
        tok
    }

    fn make_page_fields(tokens: &[(Hash256, Option<&[u8]>)]) -> STObject {
        let mut arr = STArray::new();
        for &(id, uri) in tokens {
            arr.push(sf::NFTOKEN, make_nft_entry(id, uri)).unwrap();
        }
        let mut fields = STObject::new();
        fields.insert(sf::NFTOKENS, STValue::Array(arr)).unwrap();
        fields
    }

    fn make_page_node(
        owner_tag: u8,
        page_tag: u8,
        new_fields: Option<STObject>,
        prev_fields: Option<STObject>,
        final_fields: Option<STObject>,
    ) -> STObject {
        let mut node = STObject::new();
        node.insert(
            sf::LEDGER_ENTRY_TYPE,
            STValue::UInt16(LedgerEntryType::NFTokenPage.as_u16()),
        )
        .unwrap();
        node.insert(
            sf::LEDGER_INDEX,
            STValue::Hash256(page_index(owner_tag, page_tag)),
        )
        .unwrap();
        if let Some(f) = new_fields {
            node.insert(sf::NEW_FIELDS, STValue::Object(f)).unwrap();
        }
        if let Some(f) = prev_fields {
            node.insert(sf::PREVIOUS_FIELDS, STValue::Object(f))
                .unwrap();
        }
        if let Some(f) = final_fields {
            node.insert(sf::FINAL_FIELDS, STValue::Object(f)).unwrap();
        }
        node
    }

    fn make_offer_node(
        new_id: Option<Hash256>,
        prev_id: Option<Hash256>,
        final_id: Option<Hash256>,
    ) -> STObject {
        let mut node = STObject::new();
        node.insert(
            sf::LEDGER_ENTRY_TYPE,
            STValue::UInt16(LedgerEntryType::NFTokenOffer.as_u16()),
        )
        .unwrap();
        if let Some(id) = new_id {
            let mut f = STObject::new();
            f.insert(sf::NFTOKEN_ID, STValue::Hash256(id)).unwrap();
            node.insert(sf::NEW_FIELDS, STValue::Object(f)).unwrap();
        }
        if let Some(id) = prev_id {
            let mut f = STObject::new();
            f.insert(sf::NFTOKEN_ID, STValue::Hash256(id)).unwrap();
            node.insert(sf::PREVIOUS_FIELDS, STValue::Object(f))
                .unwrap();
        }
        if let Some(id) = final_id {
            let mut f = STObject::new();
            f.insert(sf::NFTOKEN_ID, STValue::Hash256(id)).unwrap();
            node.insert(sf::FINAL_FIELDS, STValue::Object(f)).unwrap();
        }
        node
    }

    fn wrap_meta(nodes: STArray) -> STObject {
        let mut meta = STObject::new();
        meta.insert(sf::AFFECTED_NODES, STValue::Array(nodes))
            .unwrap();
        meta
    }

    #[test]
    fn mint_indexes_new_nft_and_rejects_untouched_page_neighbors() {
        let neighbor = nft_id(0x11);
        let minted = nft_id(0x22);

        let tx = STObject::new(); // NFTokenMint has no tx.NFTokenID
        let prev = make_page_fields(&[(neighbor, Some(b"ipfs://neighbor"))]);
        let fin = make_page_fields(&[
            (neighbor, Some(b"ipfs://neighbor")),
            (minted, Some(b"ipfs://minted")),
        ]);
        let mut nodes = STArray::new();
        nodes
            .push(
                sf::MODIFIED_NODE,
                make_page_node(0xAA, 0x01, None, Some(prev), Some(fin)),
            )
            .unwrap();
        let meta = wrap_meta(nodes);

        let affected = extract_affected_nfts_from_tx_meta(&tx, Some(&meta));
        assert!(affected.contains(minted.as_bytes()));
        assert!(
            !affected.contains(neighbor.as_bytes()),
            "untouched neighbor NFT on the same NFTokenPage must NOT be indexed"
        );
    }

    #[test]
    fn create_and_cancel_offer_index_offer_nft() {
        let offered = nft_id(0x33);

        // NFTokenCreateOffer: tx.NFTokenID + CreatedNode NFTokenOffer
        let mut create_tx = STObject::new();
        create_tx
            .insert(sf::NFTOKEN_ID, STValue::Hash256(offered))
            .unwrap();
        let mut create_nodes = STArray::new();
        create_nodes
            .push(sf::CREATED_NODE, make_offer_node(Some(offered), None, None))
            .unwrap();
        let create_meta = wrap_meta(create_nodes);
        let res_create = extract_affected_nfts_from_tx_meta(&create_tx, Some(&create_meta));
        assert_eq!(res_create, BTreeSet::from([*offered.as_bytes()]));

        // NFTokenCancelOffer: no tx.NFTokenID, only DeletedNode NFTokenOffer with FinalFields
        let cancel_tx = STObject::new();
        let mut cancel_nodes = STArray::new();
        cancel_nodes
            .push(sf::DELETED_NODE, make_offer_node(None, None, Some(offered)))
            .unwrap();
        let cancel_meta = wrap_meta(cancel_nodes);
        let res_cancel = extract_affected_nfts_from_tx_meta(&cancel_tx, Some(&cancel_meta));
        assert_eq!(res_cancel, BTreeSet::from([*offered.as_bytes()]));
    }

    #[test]
    fn burn_indexes_removed_nft_and_rejects_survivor_neighbor() {
        let burned = nft_id(0x44);
        let survivor = nft_id(0x55);

        let mut tx = STObject::new();
        tx.insert(sf::NFTOKEN_ID, STValue::Hash256(burned)).unwrap();

        let prev = make_page_fields(&[
            (burned, Some(b"ipfs://burn")),
            (survivor, Some(b"ipfs://keep")),
        ]);
        let fin = make_page_fields(&[(survivor, Some(b"ipfs://keep"))]);
        let mut nodes = STArray::new();
        nodes
            .push(
                sf::MODIFIED_NODE,
                make_page_node(0xAA, 0x01, None, Some(prev), Some(fin)),
            )
            .unwrap();
        let meta = wrap_meta(nodes);

        let affected = extract_affected_nfts_from_tx_meta(&tx, Some(&meta));
        assert!(affected.contains(burned.as_bytes()));
        assert!(!affected.contains(survivor.as_bytes()));
    }

    #[test]
    fn same_owner_page_split_and_merge_cancel_out_relocated_nfts() {
        let relocated = nft_id(0x66);
        let minted = nft_id(0x77);

        // Page split: `relocated` moves from owner 0xAA page 0x01 -> owner 0xAA page 0x02
        // with identical URI, while `minted` is newly added to page 0x02.
        let prev_p1 = make_page_fields(&[(relocated, Some(b"ipfs://reloc"))]);
        let fin_p1 = make_page_fields(&[]);
        let new_p2 = make_page_fields(&[
            (relocated, Some(b"ipfs://reloc")),
            (minted, Some(b"ipfs://new")),
        ]);

        let mut split_nodes = STArray::new();
        split_nodes
            .push(
                sf::MODIFIED_NODE,
                make_page_node(0xAA, 0x01, None, Some(prev_p1), Some(fin_p1)),
            )
            .unwrap();
        split_nodes
            .push(
                sf::CREATED_NODE,
                make_page_node(0xAA, 0x02, Some(new_p2), None, None),
            )
            .unwrap();
        let split_meta = wrap_meta(split_nodes);
        let split_affected =
            extract_affected_nfts_from_tx_meta(&STObject::new(), Some(&split_meta));
        assert!(split_affected.contains(minted.as_bytes()));
        assert!(
            !split_affected.contains(relocated.as_bytes()),
            "same-owner NFTokenPage split must cancel out relocated NFT"
        );

        // Page merge: page 0x02 is deleted and `relocated` moves back to page 0x01 (same owner 0xAA).
        let del_p2 = make_page_fields(&[(relocated, Some(b"ipfs://reloc"))]);
        let prev_p1_m = make_page_fields(&[(minted, Some(b"ipfs://new"))]);
        let fin_p1_m = make_page_fields(&[
            (minted, Some(b"ipfs://new")),
            (relocated, Some(b"ipfs://reloc")),
        ]);
        let mut merge_nodes = STArray::new();
        merge_nodes
            .push(
                sf::DELETED_NODE,
                make_page_node(0xAA, 0x02, None, None, Some(del_p2)),
            )
            .unwrap();
        merge_nodes
            .push(
                sf::MODIFIED_NODE,
                make_page_node(0xAA, 0x01, None, Some(prev_p1_m), Some(fin_p1_m)),
            )
            .unwrap();
        let merge_meta = wrap_meta(merge_nodes);
        let merge_affected =
            extract_affected_nfts_from_tx_meta(&STObject::new(), Some(&merge_meta));
        assert!(
            merge_affected.is_empty(),
            "same-owner NFTokenPage merge with no net change must emit nothing, got {merge_affected:?}"
        );
    }

    #[test]
    fn cross_owner_transfer_and_uri_modify_are_indexed() {
        let transferred = nft_id(0x88);
        let modified_uri = nft_id(0x99);

        // Cross-owner transfer: owner 0xAA -> owner 0xBB
        let prev_a = make_page_fields(&[(transferred, Some(b"ipfs://x"))]);
        let fin_a = make_page_fields(&[]);
        let new_b = make_page_fields(&[(transferred, Some(b"ipfs://x"))]);
        let mut nodes = STArray::new();
        nodes
            .push(
                sf::MODIFIED_NODE,
                make_page_node(0xAA, 0x01, None, Some(prev_a), Some(fin_a)),
            )
            .unwrap();
        nodes
            .push(
                sf::CREATED_NODE,
                make_page_node(0xBB, 0x01, Some(new_b), None, None),
            )
            .unwrap();
        let meta = wrap_meta(nodes);
        let affected = extract_affected_nfts_from_tx_meta(&STObject::new(), Some(&meta));
        assert!(affected.contains(transferred.as_bytes()));

        // Same-owner URI modification
        let prev_u = make_page_fields(&[(modified_uri, Some(b"ipfs://v1"))]);
        let fin_u = make_page_fields(&[(modified_uri, Some(b"ipfs://v2"))]);
        let mut nodes_u = STArray::new();
        nodes_u
            .push(
                sf::MODIFIED_NODE,
                make_page_node(0xAA, 0x01, None, Some(prev_u), Some(fin_u)),
            )
            .unwrap();
        let meta_u = wrap_meta(nodes_u);
        let affected_u = extract_affected_nfts_from_tx_meta(&STObject::new(), Some(&meta_u));
        assert!(affected_u.contains(modified_uri.as_bytes()));
    }

    #[test]
    fn extract_nft_index_from_pack_respects_xls20_activation() {
        let id = nft_id(0xAB);
        let mut tx = STObject::new();
        tx.insert(sf::NFTOKEN_ID, STValue::Hash256(id)).unwrap();
        let tx_bytes = serialize(&tx).unwrap();
        let meta_bytes = serialize(&STObject::new()).unwrap();

        // Pre-XLS-20 pack (base + count <= 75_443_458) returns empty map.
        let pre_bl = BinaryLedger {
            seq: 75_442_500,
            header: vec![0u8; 118],
            txs: vec![(tx_bytes.clone(), meta_bytes.clone())],
        };
        let pre_pack = encode_pack(
            75_442_000,
            1000,
            &[PackEntry {
                seq: 75_442_500,
                json_bytes: encode_binary_ledger(&pre_bl),
            }],
            1,
        )
        .unwrap();
        assert!(extract_nft_index_from_pack(&pre_pack, None)
            .unwrap()
            .is_empty());

        // Activation boundary pack (75_443_000..75_444_000): skips 75_443_457, indexes 75_443_458.
        let before_act = BinaryLedger {
            seq: 75_443_457,
            header: vec![0u8; 118],
            txs: vec![(tx_bytes.clone(), meta_bytes.clone())],
        };
        let at_act = BinaryLedger {
            seq: 75_443_458,
            header: vec![0u8; 118],
            txs: vec![(tx_bytes, meta_bytes)],
        };
        let act_pack = encode_pack(
            75_443_000,
            1000,
            &[
                PackEntry {
                    seq: 75_443_457,
                    json_bytes: encode_binary_ledger(&before_act),
                },
                PackEntry {
                    seq: 75_443_458,
                    json_bytes: encode_binary_ledger(&at_act),
                },
            ],
            1,
        )
        .unwrap();
        let idx = extract_nft_index_from_pack(&act_pack, None).unwrap();
        assert_eq!(
            idx.get(id.as_bytes()).unwrap().iter().collect::<Vec<_>>(),
            vec![75_443_458]
        );
    }

    #[test]
    fn extract_nft_index_from_pack_rejects_slot_sequence_mismatch() {
        let id = nft_id(0xCD);
        let mut tx = STObject::new();
        tx.insert(sf::NFTOKEN_ID, STValue::Hash256(id)).unwrap();
        let tx_bytes = serialize(&tx).unwrap();
        let meta_bytes = serialize(&STObject::new()).unwrap();

        // Directory slot is for ledger 75_443_458, but payload claims ledger 75_443_459.
        let spoofed_bl = BinaryLedger {
            seq: 75_443_459,
            header: vec![0u8; 118],
            txs: vec![(tx_bytes, meta_bytes)],
        };
        let pack = encode_pack(
            75_443_000,
            1000,
            &[PackEntry {
                seq: 75_443_458,
                json_bytes: encode_binary_ledger(&spoofed_bl),
            }],
            1,
        )
        .unwrap();

        let err = extract_nft_index_from_pack(&pack, None).unwrap_err();
        assert!(
            err.contains("75443458") && err.contains("75443459"),
            "expected slot sequence mismatch error naming expected and payload seqs, got: {err}"
        );
    }
}
