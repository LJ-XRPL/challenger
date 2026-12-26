//! Lazy state-slicing differential ledger replayer (`PitwallReplayer`).
//!
//! Streams validated ledgers from any `rippled` JSON-RPC endpoint (Mainnet, Testnet, or Devnet),
//! discovers the exact minimal pre-state SLE slice per transaction via `OpenView`'s read tracker,
//! executes each transaction through `xrpl-tx-engine`, and compares `(TER, TxMeta_bytes, post_SLE)`
//! byte-for-byte against `rippled`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use tracing::{info, warn};
use xrpl_codec::{
    deserialize, deserialize_with_options, sf, LedgerEntryType, STObject, TransactionType,
};
use xrpl_crypto::Hash256;
use xrpl_shamap::{LedgerHeader, SHAMap, SHAMapKind};
use xrpl_tx_engine::amendments::{read_enabled_amendments, retired_amendment_ids, Rules};
use xrpl_tx_engine::{ApplyFlags, FeeSettings, Keylet, OpenView, TransactionEngine, TER};

use crate::error::PitwallError;
use crate::repro::{
    replay_reproducer_with_view, save_reproducer, FixtureProvenance, ReplayOutcome, TxReproducer,
    PITWALL_SCHEMA_ID,
};
use crate::rpc::{RippledLedger, RippledRpcClient};

/// Configuration for [`PitwallReplayer`].
#[derive(Debug, Clone, Default)]
pub struct PitwallOptions {
    /// Optional `NetworkID` (None for Mainnet/Testnet, `Some(2)` for Devnet).
    pub network_id: Option<u32>,
    /// If set, every diverging transaction is automatically saved as a minimized JSON reproducer
    /// inside this directory.
    pub divergence_dir: Option<PathBuf>,
    /// If set, one passing golden reproducer per unique `(TransactionType, TER)` is harvested
    /// into this directory.
    pub golden_dir: Option<PathBuf>,
    /// If `true`, also verifies post-state SLE binary bytes against `rippled` at `seq` for
    /// keys not overwritten by a later tx in the same ledger (catches `smd::NEVER` diffs such as
    /// `DirectoryNode.Indexes`).
    pub check_post_state: bool,
    /// Network label prefix used in saved reproducer filenames (e.g. `"devnet"`, `"mainnet"`).
    pub network_label: String,
    /// Extra amendment IDs (64-char hex) merged into the parent ledger's `Amendments` SLE when
    /// constructing [`Rules`] and writing divergence/golden fixtures.
    pub extra_amendments: Vec<String>,
}

/// Parses newline-separated 64-hex amendment IDs, ignoring blank lines and `#` comments.
pub fn parse_amendments_list(input: &str) -> Result<Vec<String>, PitwallError> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for (idx, raw_line) in input.lines().enumerate() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let hash = crate::repro::decode_hash256(line).map_err(|e| {
            PitwallError::InvalidArg(format!("invalid amendment ID on line {}: {e}", idx + 1))
        })?;
        let norm = hex::encode_upper(hash.as_bytes());
        if seen.insert(norm.clone()) {
            out.push(norm);
        }
    }
    Ok(out)
}

/// Loads newline-separated 64-hex amendment IDs from `path` (ignoring blank lines and `#` comments).
pub fn load_amendments_file(path: &std::path::Path) -> Result<Vec<String>, PitwallError> {
    let content = std::fs::read_to_string(path)?;
    parse_amendments_list(&content)
}

/// Per-transaction differential execution report.
#[derive(Debug, Clone)]
pub struct TxReplayReport {
    /// Ledger sequence.
    pub ledger_seq: u32,
    /// `TransactionIndex` within the ledger.
    pub tx_index: u32,
    /// Canonical transaction hash (uppercase hex).
    pub tx_hash: String,
    /// Transaction type name (e.g. `"Payment"`, `"VaultDeposit"`).
    pub tx_type: String,
    /// Number of pre-state SLEs in the minimized slice.
    pub pre_state_sles: usize,
    /// Replay verification outcome.
    pub outcome: ReplayOutcome,
    /// Path where a divergence or golden fixture was written, if any.
    pub saved_path: Option<PathBuf>,
}

/// Summary of replaying an entire validated ledger.
#[derive(Debug, Clone)]
pub struct LedgerReplaySummary {
    /// Ledger sequence number.
    pub ledger_seq: u32,
    /// Total transactions checked (excluding already-folded Batch inner txs).
    pub total_txs: usize,
    /// Number of transactions matching `rippled` byte-for-byte.
    pub matched_txs: usize,
    /// Number of diverging transactions.
    pub diverged_txs: usize,
    /// Total `ledger_entry` RPC calls issued for this ledger.
    pub rpc_entry_fetches: usize,
    /// Per-transaction reports.
    pub reports: Vec<TxReplayReport>,
}

/// Maximum number of SLE entries retained across consecutive ledgers in [`PitwallReplayer`].
const MAX_CACHED_SLES: usize = 16_384;

/// Stateful Pitwall replayer with golden-harvest deduplication and cross-ledger SLE caching.
pub struct PitwallReplayer {
    rpc: RippledRpcClient,
    opts: PitwallOptions,
    harvested_kinds: HashSet<(String, String)>,
    cached_seq: Option<u32>,
    cached_header: Option<crate::rpc::RippledLedger>,
    cached_state: HashMap<Hash256, Option<Vec<u8>>>,
}

impl PitwallReplayer {
    /// Creates a new [`PitwallReplayer`] targeting `rpc`.
    #[must_use]
    pub fn new(rpc: RippledRpcClient, opts: PitwallOptions) -> Self {
        Self {
            rpc,
            opts,
            harvested_kinds: HashSet::new(),
            cached_seq: None,
            cached_header: None,
            cached_state: HashMap::new(),
        }
    }

    /// Replays every transaction in validated ledger `seq` against `rippled` using lazy
    /// on-demand state slicing and returns a [`LedgerReplaySummary`].
    pub async fn replay_ledger(&mut self, seq: u32) -> Result<LedgerReplaySummary, PitwallError> {
        if seq == 0 {
            return Err(PitwallError::InvalidArg("ledger_seq must be >= 1".into()));
        }
        let parent_seq = seq - 1;
        let amendments_key = Keylet::amendments().key;
        let fees_key = Keylet::fees().key;

        // Reuse the post-state SLE cache only on strictly consecutive ledgers (`parent_seq == cached_seq`).
        let mut ledger_state = if self.cached_seq == Some(parent_seq) {
            std::mem::take(&mut self.cached_state)
        } else {
            self.cached_seq = None;
            self.cached_header = None;
            self.cached_state.clear();
            HashMap::new()
        };
        let cached_parent = self
            .cached_header
            .take()
            .filter(|h| h.ledger_seq == parent_seq);
        let cached_am = ledger_state.get(&amendments_key).cloned();
        let cached_fee = ledger_state.get(&fees_key).cloned();
        let amendments_key_hex = hex::encode_upper(amendments_key.as_bytes());
        let fees_key_hex = hex::encode_upper(fees_key.as_bytes());

        let (parent, cur, am_res, fee_res) = tokio::try_join!(
            async {
                match cached_parent {
                    Some(h) => Ok(h),
                    None => self.rpc.ledger_header(parent_seq).await,
                }
            },
            self.rpc.ledger_expanded_binary(seq),
            async {
                match cached_am {
                    Some(v) => Ok((v, false)),
                    None => self
                        .rpc
                        .ledger_entry_binary(parent_seq, &amendments_key_hex)
                        .await
                        .map(|v| (v, true)),
                }
            },
            async {
                match cached_fee {
                    Some(v) => Ok((v, false)),
                    None => self
                        .rpc
                        .ledger_entry_binary(parent_seq, &fees_key_hex)
                        .await
                        .map(|v| (v, true)),
                }
            },
        )?;
        let (am_bytes, am_fetched) = am_res;
        let (fee_bytes, fee_fetched) = fee_res;

        let mut rpc_entry_fetches = usize::from(am_fetched) + usize::from(fee_fetched);
        let mut enabled_amendments: Vec<String> = match &am_bytes {
            Some(bytes) => {
                let sle = deserialize(bytes)?;
                read_enabled_amendments(&sle)
                    .into_iter()
                    .map(|h| hex::encode_upper(h.as_bytes()))
                    .collect()
            }
            None => Vec::new(),
        };
        if !self.opts.extra_amendments.is_empty() {
            let mut seen: HashSet<String> = enabled_amendments.iter().cloned().collect();
            for id_hex in &self.opts.extra_amendments {
                let norm = hex::encode_upper(crate::repro::decode_hash256(id_hex)?.as_bytes());
                if seen.insert(norm.clone()) {
                    enabled_amendments.push(norm);
                }
            }
        }

        let fees = match &fee_bytes {
            Some(bytes) => {
                let sle = deserialize(bytes)?;
                FeeSettings::from_sle(&sle)?
            }
            None => FeeSettings::default(),
        };
        ledger_state.insert(amendments_key, am_bytes);
        ledger_state.insert(fees_key, fee_bytes);

        let mut rule_ids: Vec<Hash256> = Vec::with_capacity(enabled_amendments.len() + 64);
        for id_hex in &enabled_amendments {
            rule_ids.push(crate::repro::decode_hash256(id_hex)?);
        }
        rule_ids.extend(retired_amendment_ids());
        let rules = Rules::from_ids(rule_ids);

        // Pre-parse each tx's metadata so we know which keys are touched and can prefetch in one wave.
        #[allow(clippy::type_complexity)]
        let mut parsed_metas: Vec<(STObject, Vec<(Hash256, bool)>, Vec<Hash256>)> =
            Vec::with_capacity(cur.txs.len());
        let mut last_touch_tx_idx: HashMap<Hash256, usize> = HashMap::new();
        let mut initial_pre_keys: BTreeSet<Hash256> = BTreeSet::new();
        for (idx, rtx) in cur.txs.iter().enumerate() {
            let meta_bytes = hex::decode(&rtx.meta_blob)?;
            let meta_obj = deserialize(&meta_bytes)?;
            let (touched, extra_pre_seeds) = extract_affected_keys(&meta_obj);
            for (k, existed_before) in &touched {
                if *existed_before && !last_touch_tx_idx.contains_key(k) {
                    initial_pre_keys.insert(*k);
                }
                last_touch_tx_idx.insert(*k, idx);
            }
            for k in &extra_pre_seeds {
                if !last_touch_tx_idx.contains_key(k) {
                    initial_pre_keys.insert(*k);
                }
            }
            parsed_metas.push((meta_obj, touched, extra_pre_seeds));
        }

        if xrpl_tx_engine::is_flag_ledger(seq) {
            initial_pre_keys.insert(Keylet::negative_unl().key);
        }

        // Batch-prefetch only uncached parent pre-state keys + optional post-state keys concurrently!
        const BATCH_CONCURRENCY: usize = 6;
        let pre_keys_vec: Vec<Hash256> = initial_pre_keys
            .into_iter()
            .filter(|k| !ledger_state.contains_key(k))
            .collect();
        let post_keys_vec: Vec<Hash256> = if self.opts.check_post_state {
            last_touch_tx_idx.keys().copied().collect()
        } else {
            Vec::new()
        };
        let (prefetched_pre, prefetched_post) = tokio::try_join!(
            self.rpc
                .ledger_entries_binary_batch(parent_seq, &pre_keys_vec, BATCH_CONCURRENCY),
            self.rpc
                .ledger_entries_binary_batch(seq, &post_keys_vec, BATCH_CONCURRENCY),
        )?;
        rpc_entry_fetches += prefetched_pre.len() + prefetched_post.len();

        ledger_state.extend(prefetched_pre);
        // On flag ledgers, apply `update_negative_unl` ONCE before any transaction executes
        // (matching `rippled`'s `Ledger::updateNegativeUNL` at open-ledger creation), so
        // multiple `UNLModify` transactions in the same flag ledger never re-run it against
        // an earlier same-ledger `UNLModify`'s `ValidatorToDisable`/`ValidatorToReEnable`.
        if xrpl_tx_engine::is_flag_ledger(seq) {
            let nunl_key = Keylet::negative_unl().key;
            if let Some(Some(nunl_bytes)) = ledger_state.get(&nunl_key) {
                let mut pre = BTreeMap::new();
                pre.insert(nunl_key, nunl_bytes.clone());
                let (mut nunl_view, _) = build_tx_view(&parent, seq, 0, &pre, rules.clone(), fees)?;
                xrpl_tx_engine::update_negative_unl(&mut nunl_view)?;
                let updated = nunl_view
                    .state_map()
                    .try_get(nunl_key.as_bytes())
                    .map_err(|e| PitwallError::TxEngine(e.into()))?
                    .map(ToOwned::to_owned);
                ledger_state.insert(nunl_key, updated);
            }
        }
        let post_state_map: HashMap<Hash256, Option<Vec<u8>>> =
            prefetched_post.into_iter().collect();

        // Map each outer Batch tx hash -> indices of its committed inner transactions in `cur.txs`
        // so we seed their pre-state keys and propagate their post-state mutations to `ledger_state`.
        let mut batch_children: HashMap<Hash256, Vec<usize>> = HashMap::new();
        for (j, (m_obj, _, _)) in parsed_metas.iter().enumerate() {
            if let Some(parent_id) = m_obj.get_h256(&sf::PARENT_BATCH_ID) {
                batch_children.entry(parent_id).or_default().push(j);
            }
        }

        let mut reports = Vec::new();
        let mut matched_txs = 0usize;
        let mut diverged_txs = 0usize;

        for (idx, rtx) in cur.txs.iter().enumerate() {
            let (meta_obj, touched_keys, extra_pre_seeds) = &parsed_metas[idx];
            // Batch inner transactions are executed atomically when their parent Batch runs.
            if meta_obj.contains(&sf::PARENT_BATCH_ID) {
                continue;
            }

            let tx_bytes = hex::decode(&rtx.tx_blob)?;
            let tx_obj = deserialize_with_options(&tx_bytes, false)?;
            let tx_type = tx_obj
                .get_u16(&sf::TRANSACTION_TYPE)
                .and_then(TransactionType::from_u16)
                .map_or_else(|| "Unknown".to_string(), |t| format!("{t:?}"));

            // Collect any committed inner Batch transactions belonging to this outer Batch.
            let child_indices: Vec<usize> = crate::repro::decode_hash256(&rtx.tx_hash)
                .ok()
                .and_then(|h| batch_children.get(&h).cloned())
                .unwrap_or_default();

            let expected_ter = meta_obj
                .get_u8(&sf::TRANSACTION_RESULT)
                .and_then(|b| TER::from_i32(i32::from(b)))
                .map_or_else(|| "unknown".to_string(), |t| t.token().to_string());

            // Seed pre-state with Modified/Deleted AffectedNodes keys (already prefetched!),
            // including keys touched by committed inner Batch transactions.
            let mut tx_pre_state: BTreeMap<Hash256, Vec<u8>> = BTreeMap::new();
            let mut probed: BTreeSet<Hash256> = BTreeSet::new();
            let mut uncached_seed: Vec<Hash256> = Vec::new();
            let mut all_touched_keys: Vec<Hash256> = Vec::with_capacity(touched_keys.len());
            let mut created_in_batch: BTreeSet<Hash256> = BTreeSet::new();
            for (key, existed_before) in touched_keys {
                all_touched_keys.push(*key);
                if *existed_before {
                    if probed.insert(*key) {
                        match ledger_state.get(key) {
                            Some(Some(bytes)) => {
                                tx_pre_state.insert(*key, bytes.clone());
                            }
                            Some(None) => {}
                            None => uncached_seed.push(*key),
                        }
                    }
                } else {
                    created_in_batch.insert(*key);
                }
            }
            for key in extra_pre_seeds {
                if probed.insert(*key) {
                    match ledger_state.get(key) {
                        Some(Some(bytes)) => {
                            tx_pre_state.insert(*key, bytes.clone());
                        }
                        Some(None) => {}
                        None => uncached_seed.push(*key),
                    }
                }
            }
            for &child_idx in &child_indices {
                let (_, child_touched, child_extra) = &parsed_metas[child_idx];
                for (key, existed_before) in child_touched {
                    all_touched_keys.push(*key);
                    if *existed_before && !created_in_batch.contains(key) && probed.insert(*key) {
                        match ledger_state.get(key) {
                            Some(Some(bytes)) => {
                                tx_pre_state.insert(*key, bytes.clone());
                            }
                            Some(None) => {}
                            None => uncached_seed.push(*key),
                        }
                    } else if !*existed_before {
                        created_in_batch.insert(*key);
                    }
                }
                for key in child_extra {
                    if !created_in_batch.contains(key) && probed.insert(*key) {
                        match ledger_state.get(key) {
                            Some(Some(bytes)) => {
                                tx_pre_state.insert(*key, bytes.clone());
                            }
                            Some(None) => {}
                            None => uncached_seed.push(*key),
                        }
                    }
                }
            }
            if !uncached_seed.is_empty() {
                let fetched = self
                    .rpc
                    .ledger_entries_binary_batch(parent_seq, &uncached_seed, BATCH_CONCURRENCY)
                    .await?;
                rpc_entry_fetches += fetched.len();
                for (k, v) in fetched {
                    ledger_state.insert(k, v.clone());
                    if let Some(bytes) = v {
                        tx_pre_state.insert(k, bytes);
                    }
                }
            }

            // Walk `PreviousPageMin` links from any `NFTokenPage` already seeded via metadata
            // (e.g. a Batch where inner tx #1 modified page N while inner tx #2 failed reserve
            // trying to split page N-1). Without this, `succ()` can skip missing earlier pages
            // and land directly on the already-probed seeded page N.
            const MAX_NFTOKEN_PAGE_WALK_PER_TX: usize = 4096;
            let mut prev_page_walk_remaining = MAX_NFTOKEN_PAGE_WALK_PER_TX;
            let mut seed_prev_pages: Vec<Hash256> = Vec::new();
            for bytes in tx_pre_state.values() {
                collect_prev_page_min(bytes, &probed, &mut seed_prev_pages);
            }
            if !seed_prev_pages.is_empty() {
                self.walk_nftoken_prev_pages(
                    parent_seq,
                    BATCH_CONCURRENCY,
                    seed_prev_pages,
                    &mut prev_page_walk_remaining,
                    &mut probed,
                    &mut ledger_state,
                    &mut tx_pre_state,
                    &mut rpc_entry_fetches,
                )
                .await?;
            }

            // Lazy read-tracking discovery loop: converge on the exact minimal pre-state slice.
            for pass in 0..128 {
                let (mut view, tracker) = build_tx_view(
                    &parent,
                    seq,
                    rtx.tx_index,
                    &tx_pre_state,
                    rules.clone(),
                    fees,
                )?;
                let mut engine = TransactionEngine::new();
                if let Some(nid) = self.opts.network_id {
                    engine = engine.with_network_id(nid);
                }
                let apply_res = engine.apply(&mut view, &tx_obj, ApplyFlags::NONE);

                let read_keys: Vec<Hash256> = tracker
                    .lock()
                    .map(|g| g.iter().copied().collect())
                    .unwrap_or_default();
                let missing: Vec<Hash256> = read_keys
                    .into_iter()
                    .filter(|k| !probed.contains(k))
                    .collect();
                if missing.is_empty() || pass == 127 {
                    let _ = apply_res?;
                    break;
                }
                let mut to_fetch: Vec<Hash256> = Vec::new();
                let mut next_prev_pages: Vec<Hash256> = Vec::new();
                for key in missing {
                    probed.insert(key);
                    match ledger_state.get(&key) {
                        Some(Some(bytes)) => {
                            collect_prev_page_min(bytes, &probed, &mut next_prev_pages);
                            tx_pre_state.insert(key, bytes.clone());
                        }
                        Some(None) => {}
                        None => to_fetch.push(key),
                    }
                }
                if !to_fetch.is_empty() {
                    let fetched = self
                        .rpc
                        .ledger_entries_binary_batch(parent_seq, &to_fetch, BATCH_CONCURRENCY)
                        .await?;
                    rpc_entry_fetches += fetched.len();
                    for (k, v) in fetched {
                        ledger_state.insert(k, v.clone());
                        if let Some(bytes) = v {
                            // If we fetched an NFTokenPage that links to an earlier page via
                            // `PreviousPageMin`, walk the chain so range-lookup `succ()` finds
                            // NFTs stored on non-tail pages.
                            collect_prev_page_min(&bytes, &probed, &mut next_prev_pages);
                            tx_pre_state.insert(k, bytes);
                        }
                    }
                }
                if !next_prev_pages.is_empty() {
                    self.walk_nftoken_prev_pages(
                        parent_seq,
                        BATCH_CONCURRENCY,
                        next_prev_pages,
                        &mut prev_page_walk_remaining,
                        &mut probed,
                        &mut ledger_state,
                        &mut tx_pre_state,
                        &mut rpc_entry_fetches,
                    )
                    .await?;
                }
            }

            // Optional post-state SLE verification (already batch-prefetched!), including
            // mutations made by committed inner `Batch` transactions.
            let mut expected_post_state: BTreeMap<String, Option<String>> = BTreeMap::new();
            if self.opts.check_post_state {
                for (key, _) in touched_keys {
                    if last_touch_tx_idx.get(key) == Some(&idx) {
                        let k_hex = hex::encode_upper(key.as_bytes());
                        let post_opt = post_state_map.get(key).and_then(|o| o.as_ref());
                        expected_post_state.insert(k_hex, post_opt.map(hex::encode_upper));
                    }
                }
                for &child_idx in &child_indices {
                    let (_, child_touched, _) = &parsed_metas[child_idx];
                    for (key, _) in child_touched {
                        if last_touch_tx_idx.get(key) == Some(&child_idx) {
                            let k_hex = hex::encode_upper(key.as_bytes());
                            let post_opt = post_state_map.get(key).and_then(|o| o.as_ref());
                            expected_post_state.insert(k_hex, post_opt.map(hex::encode_upper));
                        }
                    }
                }
            }

            let expected_inner_metas: Option<BTreeMap<String, String>> =
                if tx_type == "Batch" || !child_indices.is_empty() {
                    let mut map = BTreeMap::new();
                    for &child_idx in &child_indices {
                        let child_tx = &cur.txs[child_idx];
                        if !child_tx.tx_hash.is_empty() {
                            map.insert(
                                child_tx.tx_hash.to_ascii_uppercase(),
                                child_tx.meta_blob.to_ascii_uppercase(),
                            );
                        }
                    }
                    Some(map)
                } else {
                    None
                };

            let net_prefix = if self.opts.network_label.is_empty() {
                "xrpl"
            } else {
                self.opts.network_label.as_str()
            };
            let short_hash = &rtx.tx_hash[..12.min(rtx.tx_hash.len())];
            let label = format!(
                "{net_prefix}#{seq}/tx{:03}/{tx_type}/{short_hash}",
                rtx.tx_index
            );

            let mut repro = TxReproducer {
                schema: PITWALL_SCHEMA_ID.to_string(),
                label: label.clone(),
                network_id: self.opts.network_id,
                ledger_seq: seq,
                parent_hash: parent.ledger_hash.clone(),
                parent_close_time: parent.close_time,
                close_time_resolution: parent.close_time_resolution,
                parent_drops: parent.total_coins,
                enabled_amendments: enabled_amendments.clone(),
                fees,
                tx_index: rtx.tx_index,
                apply_flags: 0,
                tx_blob: rtx.tx_blob.clone(),
                pre_state: tx_pre_state
                    .iter()
                    .map(|(k, v)| (hex::encode_upper(k.as_bytes()), hex::encode_upper(v)))
                    .collect(),
                expected_ter: expected_ter.clone(),
                expected_meta_blob: rtx.meta_blob.clone(),
                expected_inner_metas,
                expected_post_state,
                provenance: Some(FixtureProvenance {
                    network: Some(net_prefix.to_string()),
                    rippled_version: None,
                    tx_hash: if rtx.tx_hash.is_empty() {
                        None
                    } else {
                        Some(rtx.tx_hash.clone())
                    },
                }),
            };

            let (mut outcome, mut validated_view) = replay_reproducer_with_view(&repro)?;

            // On-demand untouched-book seeding for multi-path Payments and OfferCreates:
            // `OpenView::succ()` on untouched alternative CLOB order books (or untouched
            // offers sitting behind consumed top-of-book offers) is not captured by
            // `AffectedNodes` or `read_tracker`, yet a live alternative CLOB strand flips
            // `ammContext.multiPath()` to `true` in `rippled`.
            if !outcome.matched && matches!(tx_type.as_str(), "Payment" | "OfferCreate" | "Batch") {
                let hops = extract_book_hops(&tx_obj, &tx_type);
                if !hops.is_empty() {
                    let book_limit = ledger_state.len().clamp(16, 64);
                    let mut book_keys: Vec<Hash256> = Vec::new();
                    let mut added_any = false;
                    for (tp, tg, domain_id) in &hops {
                        // 1) Seed any live same-ledger BookDirectorys + Offers already in
                        // `ledger_state` (created/modified by earlier txs in `seq` and thus
                        // invisible to `book_offers` at `parent_seq`).
                        if let (Some(tp_iss), Some(tg_iss)) =
                            (json_issue_to_issue(tp), json_issue_to_issue(tg))
                        {
                            let book_base =
                                xrpl_tx_engine::Keylet::book(&tp_iss, &tg_iss, *domain_id);
                            let book_end = xrpl_tx_engine::Keylet::next(&book_base).key;
                            let dir_entries: Vec<(Hash256, Vec<u8>)> = ledger_state
                                .iter()
                                .filter_map(|(&k, v)| {
                                    (k >= book_base.key && k < book_end)
                                        .then(|| v.as_ref().map(|b| (k, b.clone())))
                                        .flatten()
                                })
                                .collect();
                            for (dir_k, dir_bytes) in dir_entries {
                                if let std::collections::btree_map::Entry::Vacant(e) =
                                    tx_pre_state.entry(dir_k)
                                {
                                    probed.insert(dir_k);
                                    e.insert(dir_bytes.clone());
                                    added_any = true;
                                }
                                if let Ok(dir_obj) = deserialize(&dir_bytes) {
                                    if let Some(indexes) = dir_obj.get_vector256(&sf::INDEXES) {
                                        for &offer_k in indexes {
                                            if tx_pre_state.contains_key(&offer_k) {
                                                continue;
                                            }
                                            match ledger_state.get(&offer_k) {
                                                Some(Some(bytes)) => {
                                                    probed.insert(offer_k);
                                                    tx_pre_state.insert(offer_k, bytes.clone());
                                                    added_any = true;
                                                }
                                                Some(None) => {}
                                                None if !book_keys.contains(&offer_k) => {
                                                    book_keys.push(offer_k);
                                                }
                                                None => {}
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        // 2) Seed up to 16 live top-of-book offers from `parent_seq`, skipping
                        // offers deleted earlier in this ledger and reading modified ones from
                        // `ledger_state` rather than overwriting with stale `parent_seq` bytes.
                        let offers_res = match self
                            .rpc
                            .book_top_offer_keys(parent_seq, tp, tg, book_limit)
                            .await
                        {
                            Ok(o) => Ok(o),
                            Err(_) => {
                                tokio::time::sleep(std::time::Duration::from_millis(250)).await;
                                self.rpc
                                    .book_top_offer_keys(parent_seq, tp, tg, book_limit)
                                    .await
                            }
                        };
                        if let Ok(offers) = offers_res {
                            let live_offers: Vec<_> = offers
                                .into_iter()
                                .filter(|(idx, _)| {
                                    !tx_pre_state.contains_key(idx)
                                        && !matches!(ledger_state.get(idx), Some(None))
                                })
                                .take(16)
                                .collect();
                            for (idx, dir) in live_offers {
                                for k in std::iter::once(idx).chain(dir) {
                                    if tx_pre_state.contains_key(&k) {
                                        continue;
                                    }
                                    match ledger_state.get(&k) {
                                        Some(Some(bytes)) => {
                                            probed.insert(k);
                                            tx_pre_state.insert(k, bytes.clone());
                                            added_any = true;
                                        }
                                        Some(None) => {}
                                        None if !book_keys.contains(&k) => book_keys.push(k),
                                        None => {}
                                    }
                                }
                            }
                        }
                    }
                    if !book_keys.is_empty() {
                        let fetched = self
                            .rpc
                            .ledger_entries_binary_batch(parent_seq, &book_keys, BATCH_CONCURRENCY)
                            .await?;
                        rpc_entry_fetches += fetched.len();
                        for (k, v) in fetched {
                            probed.insert(k);
                            ledger_state.insert(k, v.clone());
                            if let Some(bytes) = v {
                                tx_pre_state.insert(k, bytes);
                                added_any = true;
                            }
                        }
                    }
                    if added_any {
                        // Re-run read-tracking convergence to pull any owner/trustline/dir
                        // entries referenced by the newly seeded book offers (up to 256 passes
                        // so deep multi-hop order books with up to 64 offers fully converge).
                        for _ in 0..256 {
                            let (mut view, tracker) = build_tx_view(
                                &parent,
                                seq,
                                rtx.tx_index,
                                &tx_pre_state,
                                rules.clone(),
                                fees,
                            )?;
                            let mut engine = TransactionEngine::new();
                            if let Some(nid) = self.opts.network_id {
                                engine = engine.with_network_id(nid);
                            }
                            let _ = engine.apply(&mut view, &tx_obj, ApplyFlags::NONE);
                            let missing: Vec<Hash256> = tracker
                                .lock()
                                .map(|g| g.iter().copied().collect::<Vec<_>>())
                                .unwrap_or_default()
                                .into_iter()
                                .filter(|k| !probed.contains(k))
                                .collect();
                            if missing.is_empty() {
                                break;
                            }
                            let mut to_fetch = Vec::new();
                            let mut next_prev_pages = Vec::new();
                            for k in missing {
                                probed.insert(k);
                                match ledger_state.get(&k) {
                                    Some(Some(bytes)) => {
                                        collect_prev_page_min(bytes, &probed, &mut next_prev_pages);
                                        tx_pre_state.insert(k, bytes.clone());
                                    }
                                    Some(None) => {}
                                    None => to_fetch.push(k),
                                }
                            }
                            if !to_fetch.is_empty() {
                                let more = self
                                    .rpc
                                    .ledger_entries_binary_batch(
                                        parent_seq,
                                        &to_fetch,
                                        BATCH_CONCURRENCY,
                                    )
                                    .await?;
                                rpc_entry_fetches += more.len();
                                for (k, v) in more {
                                    ledger_state.insert(k, v.clone());
                                    if let Some(bytes) = v {
                                        collect_prev_page_min(
                                            &bytes,
                                            &probed,
                                            &mut next_prev_pages,
                                        );
                                        tx_pre_state.insert(k, bytes);
                                    }
                                }
                            }
                            if !next_prev_pages.is_empty() {
                                self.walk_nftoken_prev_pages(
                                    parent_seq,
                                    BATCH_CONCURRENCY,
                                    next_prev_pages,
                                    &mut prev_page_walk_remaining,
                                    &mut probed,
                                    &mut ledger_state,
                                    &mut tx_pre_state,
                                    &mut rpc_entry_fetches,
                                )
                                .await?;
                            }
                        }
                        repro.pre_state = tx_pre_state
                            .iter()
                            .map(|(k, v)| (hex::encode_upper(k.as_bytes()), hex::encode_upper(v)))
                            .collect();
                        (outcome, validated_view) = replay_reproducer_with_view(&repro)?;
                    }
                }
            }

            // Advance `ledger_state` from the exact post-execution view validated by
            // `replay_reproducer_with_view`, including mutations made by any inner Batch txs.
            for key in &all_touched_keys {
                let next_bytes = validated_view
                    .state_map()
                    .try_get(key.as_bytes())
                    .map_err(|e| PitwallError::TxEngine(e.into()))?
                    .map(ToOwned::to_owned);
                ledger_state.insert(*key, next_bytes);
            }

            let mut saved_path = None;
            if outcome.matched {
                matched_txs += 1;
                if let Some(gdir) = &self.opts.golden_dir {
                    let kind_key = (tx_type.clone(), expected_ter.clone());
                    if self.harvested_kinds.insert(kind_key) {
                        let fname = format!(
                            "{net_prefix}_{seq}_tx{:03}_{tx_type}_{expected_ter}_{short_hash}.json",
                            rtx.tx_index
                        );
                        let path = gdir.join(fname);
                        save_reproducer(&path, &repro)?;
                        saved_path = Some(path);
                    }
                }
            } else {
                diverged_txs += 1;
                warn!(
                    ledger_seq = seq,
                    tx_index = rtx.tx_index,
                    tx_type = %tx_type,
                    tx_hash = %short_hash,
                    actual_ter = %outcome.actual_ter,
                    expected_ter = %outcome.expected_ter,
                    meta_matched = outcome.meta_matched,
                    post_mismatches = outcome.post_state_mismatches,
                    "Pitwall divergence detected"
                );
                if let Some(ddir) = &self.opts.divergence_dir {
                    let fname = format!(
                        "{net_prefix}_{seq}_tx{:03}_{tx_type}_{short_hash}.json",
                        rtx.tx_index
                    );
                    let path = ddir.join(fname);
                    save_reproducer(&path, &repro)?;
                    saved_path = Some(path);
                }
            }

            reports.push(TxReplayReport {
                ledger_seq: seq,
                tx_index: rtx.tx_index,
                tx_hash: rtx.tx_hash.clone(),
                tx_type,
                pre_state_sles: tx_pre_state.len(),
                outcome,
                saved_path,
            });
        }

        // Carry validated post-state forward to `seq + 1` when every tx matched cleanly.
        if diverged_txs == 0 {
            if ledger_state.len() > MAX_CACHED_SLES {
                ledger_state.retain(|k, _| {
                    *k == amendments_key
                        || *k == fees_key
                        || last_touch_tx_idx.contains_key(k)
                        || post_state_map.contains_key(k)
                });
            }
            self.cached_seq = Some(seq);
            self.cached_header = Some(crate::rpc::RippledLedger {
                txs: Vec::new(),
                ..cur
            });
            self.cached_state = ledger_state;
        } else {
            self.cached_seq = None;
            self.cached_header = None;
            self.cached_state.clear();
        }

        info!(
            ledger_seq = seq,
            total = reports.len(),
            matched = matched_txs,
            diverged = diverged_txs,
            rpc_fetches = rpc_entry_fetches,
            "Pitwall replayed ledger"
        );

        Ok(LedgerReplaySummary {
            ledger_seq: seq,
            total_txs: reports.len(),
            matched_txs,
            diverged_txs,
            rpc_entry_fetches,
            reports,
        })
    }

    /// Walks `PreviousPageMin` links of `NFTokenPage` entries so `succ()` range lookups in
    /// sparse pre-state views never skip over earlier pages that were not touched by metadata.
    #[allow(clippy::too_many_arguments)]
    async fn walk_nftoken_prev_pages(
        &self,
        parent_seq: u32,
        batch_concurrency: usize,
        mut next_prev_pages: Vec<Hash256>,
        remaining_budget: &mut usize,
        probed: &mut BTreeSet<Hash256>,
        ledger_state: &mut HashMap<Hash256, Option<Vec<u8>>>,
        tx_pre_state: &mut BTreeMap<Hash256, Vec<u8>>,
        rpc_entry_fetches: &mut usize,
    ) -> Result<(), PitwallError> {
        let chunk_size = batch_concurrency.max(1) * 4;
        while !next_prev_pages.is_empty() {
            let batch: Vec<Hash256> = next_prev_pages
                .drain(..)
                .filter(|k| probed.insert(*k))
                .collect();
            if batch.is_empty() {
                break;
            }
            if batch.len() > *remaining_budget {
                return Err(PitwallError::Rpc(format!(
                    "NFTokenPage PreviousPageMin walk exceeded per-tx page budget (need {}, remaining {})",
                    batch.len(),
                    *remaining_budget
                )));
            }
            *remaining_budget -= batch.len();

            let mut rpc_batch = Vec::new();
            for k in batch {
                match ledger_state.get(&k) {
                    Some(Some(bytes)) => {
                        collect_prev_page_min(bytes, probed, &mut next_prev_pages);
                        tx_pre_state.insert(k, bytes.clone());
                    }
                    Some(None) => {}
                    None => rpc_batch.push(k),
                }
            }
            for chunk in rpc_batch.chunks(chunk_size) {
                let fetched = self
                    .rpc
                    .ledger_entries_binary_batch(parent_seq, chunk, batch_concurrency)
                    .await?;
                *rpc_entry_fetches += fetched.len();
                for (k, v) in fetched {
                    ledger_state.insert(k, v.clone());
                    if let Some(bytes) = v {
                        collect_prev_page_min(&bytes, probed, &mut next_prev_pages);
                        tx_pre_state.insert(k, bytes);
                    }
                }
            }
        }
        Ok(())
    }

    /// Replays a single already-fetched [`RippledTx`] helper (exposes `rpc` reference).
    #[must_use]
    pub fn rpc(&self) -> &RippledRpcClient {
        &self.rpc
    }
}

fn collect_prev_page_min(bytes: &[u8], probed: &BTreeSet<Hash256>, out: &mut Vec<Hash256>) {
    if let Ok(sle) = deserialize(bytes) {
        if sle.get_u16(&sf::LEDGER_ENTRY_TYPE) == Some(LedgerEntryType::NFTokenPage.as_u16()) {
            if let Some(prev) = sle.get_h256(&sf::PREVIOUS_PAGE_MIN) {
                if !probed.contains(&prev) {
                    out.push(prev);
                }
            }
        }
    }
}

#[allow(clippy::type_complexity)]
fn build_tx_view(
    parent: &RippledLedger,
    seq: u32,
    tx_index: u32,
    pre_state: &BTreeMap<Hash256, Vec<u8>>,
    rules: Rules,
    fees: FeeSettings,
) -> Result<(OpenView, Arc<Mutex<BTreeSet<Hash256>>>), PitwallError> {
    let mut parent_hash = [0u8; 32];
    if let Ok(raw) = hex::decode(&parent.ledger_hash) {
        if raw.len() == 32 {
            parent_hash.copy_from_slice(&raw);
        }
    }
    let mut state_map = SHAMap::new(SHAMapKind::State);
    for (k, v) in pre_state {
        state_map
            .upsert(k.0, v.clone())
            .map_err(|e| PitwallError::TxEngine(e.into()))?;
    }
    let parent_header = LedgerHeader {
        ledger_seq: seq.saturating_sub(1),
        drops: parent.total_coins,
        parent_hash: [0u8; 32],
        tx_hash: [0u8; 32],
        account_hash: state_map.root_hash(),
        parent_close_time: parent.parent_close_time,
        close_time: parent.close_time,
        close_time_resolution: parent.close_time_resolution,
        close_flags: 0,
        hash: parent_hash,
        validated: true,
        accepted: true,
    };
    let mut view = OpenView::new_closing(&parent_header, &state_map, rules, fees);
    view.set_tx_count(tx_index);
    let tracker = Arc::new(Mutex::new(BTreeSet::new()));
    view.set_read_tracker(Some(Arc::clone(&tracker)));
    Ok((view, tracker))
}

/// Extracts `(LedgerIndex, existed_before_tx)` from `sfAffectedNodes`, plus auxiliary
/// read-only pre-state keys (such as unmodified `BookDirectory` pages referenced by
/// partially-filled `Offer`s so `OpenView::succ()` discovers the order book).
fn extract_affected_keys(meta: &STObject) -> (Vec<(Hash256, bool)>, Vec<Hash256>) {
    let Some(arr) = meta.get_array(&sf::AFFECTED_NODES) else {
        return (Vec::new(), Vec::new());
    };
    let mut out = Vec::with_capacity(arr.len());
    let mut extra_pre = Vec::new();
    for (wrapper, inner) in arr.iter() {
        if let Some(key) = inner.get_h256(&sf::LEDGER_INDEX) {
            let existed_before = *wrapper != sf::CREATED_NODE;
            out.push((key, existed_before));
            if existed_before {
                if let Some(fields) = inner.get_object(&sf::FINAL_FIELDS) {
                    if let Some(book_dir) = fields.get_h256(&sf::BOOK_DIRECTORY) {
                        extra_pre.push(book_dir);
                        if let Some(page) = fields.get_u64(&sf::BOOK_NODE) {
                            if page > 0 {
                                extra_pre.push(Keylet::page(book_dir, page).key);
                            }
                        }
                    }
                }
            }
        }
    }
    (out, extra_pre)
}

/// Converts a `rippled` JSON issue object (`{"currency":"XRP"}`, IOU, or MPT)
/// into an [`xrpl_codec::Issue`].
fn json_issue_to_issue(v: &serde_json::Value) -> Option<xrpl_codec::Issue> {
    if let Some(mpt_hex) = v.get("mpt_issuance_id").and_then(|x| x.as_str()) {
        let raw = hex::decode(mpt_hex).ok()?;
        let arr: [u8; 24] = raw.try_into().ok()?;
        return Some(xrpl_codec::Issue::Mpt { mpt_id: arr });
    }
    let cur = v.get("currency").and_then(|x| x.as_str())?;
    if cur == "XRP" {
        return Some(xrpl_codec::Issue::Xrp);
    }
    let currency: xrpl_codec::Currency = cur.parse().ok()?;
    let issuer = v
        .get("issuer")
        .and_then(|x| x.as_str())
        .and_then(|s| xrpl_crypto::AccountId::from_base58(s).ok())?;
    Some(xrpl_codec::Issue::Iou { currency, issuer })
}

/// Extracts candidate `(taker_pays, taker_gets, domain_id)` CLOB book hops from a `Payment`,
/// `OfferCreate`, or `Batch` transaction in `rippled` JSON format.
fn extract_book_hops(
    tx_obj: &STObject,
    tx_type: &str,
) -> Vec<(serde_json::Value, serde_json::Value, Option<Hash256>)> {
    if tx_type == "Batch" {
        let mut hops = Vec::new();
        if let Some(raw_txns) = tx_obj.get_array(&sf::RAW_TRANSACTIONS) {
            for (_, inner_tx) in raw_txns.iter() {
                let inner_type = match inner_tx
                    .get_u16(&sf::TRANSACTION_TYPE)
                    .and_then(TransactionType::from_u16)
                {
                    Some(TransactionType::Payment) => "Payment",
                    Some(TransactionType::OfferCreate) => "OfferCreate",
                    _ => continue,
                };
                for hop in extract_book_hops(inner_tx, inner_type) {
                    if !hops.contains(&hop) {
                        hops.push(hop);
                    }
                }
            }
        }
        return hops;
    }

    let Ok(json) = xrpl_codec::stobject_to_json(tx_obj) else {
        return Vec::new();
    };
    let domain_id = tx_obj.get_h256(&sf::DOMAIN_ID);
    let amount_to_issue = |v: &serde_json::Value| -> Option<serde_json::Value> {
        if v.is_string() {
            Some(serde_json::json!({ "currency": "XRP" }))
        } else if let Some(obj) = v.as_object() {
            if let Some(mpt_id) = obj.get("mpt_issuance_id").and_then(|x| x.as_str()) {
                Some(serde_json::json!({ "mpt_issuance_id": mpt_id }))
            } else if let Some(cur) = obj.get("currency").and_then(|x| x.as_str()) {
                if cur == "XRP" {
                    Some(serde_json::json!({ "currency": "XRP" }))
                } else {
                    obj.get("issuer")
                        .and_then(|x| x.as_str())
                        .map(|iss| serde_json::json!({ "currency": cur, "issuer": iss }))
                }
            } else {
                None
            }
        } else {
            None
        }
    };

    let mut hops: Vec<(serde_json::Value, serde_json::Value, Option<Hash256>)> = Vec::new();
    let mut push_hop = |a: &serde_json::Value, b: &serde_json::Value| {
        if a != b
            && !hops
                .iter()
                .any(|(x, y, d)| x == a && y == b && *d == domain_id)
        {
            hops.push((a.clone(), b.clone(), domain_id));
        }
    };

    let xrp = serde_json::json!({ "currency": "XRP" });
    let mut push_pair_and_autoxrp = |a: &serde_json::Value, b: &serde_json::Value| {
        push_hop(a, b);
        if *a != xrp && *b != xrp {
            push_hop(a, &xrp);
            push_hop(&xrp, b);
        }
    };

    if tx_type == "OfferCreate" {
        let (Some(taker_gets), Some(taker_pays)) = (
            json.get("TakerGets").and_then(amount_to_issue),
            json.get("TakerPays").and_then(amount_to_issue),
        ) else {
            return Vec::new();
        };
        push_pair_and_autoxrp(&taker_gets, &taker_pays);
        return hops;
    }

    let Some(dest_issue) = json.get("Amount").and_then(amount_to_issue) else {
        return Vec::new();
    };
    let send_issue = json
        .get("SendMax")
        .and_then(amount_to_issue)
        .unwrap_or_else(|| dest_issue.clone());

    push_pair_and_autoxrp(&send_issue, &dest_issue);

    if let Some(paths) = json.get("Paths").and_then(|v| v.as_array()) {
        for path in paths {
            let Some(steps) = path.as_array() else {
                continue;
            };
            let mut cur = send_issue.clone();
            for step in steps {
                let Some(obj) = step.as_object() else {
                    continue;
                };
                if let Some(c) = obj.get("currency").and_then(|x| x.as_str()) {
                    let next = if c == "XRP" {
                        serde_json::json!({ "currency": "XRP" })
                    } else if let Some(iss) = obj
                        .get("issuer")
                        .or_else(|| obj.get("account"))
                        .and_then(|x| x.as_str())
                    {
                        serde_json::json!({ "currency": c, "issuer": iss })
                    } else if let Some(iss) = cur.get("issuer").and_then(|x| x.as_str()) {
                        serde_json::json!({ "currency": c, "issuer": iss })
                    } else {
                        continue;
                    };
                    push_pair_and_autoxrp(&cur, &next);
                    cur = next;
                } else if let Some(acct) = obj.get("account").and_then(|x| x.as_str()) {
                    if let Some(c) = cur.get("currency").and_then(|x| x.as_str()) {
                        if c != "XRP" {
                            let next = serde_json::json!({ "currency": c, "issuer": acct });
                            push_pair_and_autoxrp(&cur, &next);
                            cur = next;
                        }
                    }
                }
            }
            push_pair_and_autoxrp(&cur, &dest_issue);
        }
    }

    hops
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_amendments_list_handles_comments_blanks_case_and_dupes() {
        let id1_lower = "a".repeat(64);
        let id1_upper = "A".repeat(64);
        let id2 = "0123456789abcdef".repeat(4);
        let id2_upper = id2.to_ascii_uppercase();
        let input = format!(
            "\n# full-line comment\n  # indented comment\n  {id1_lower}  \n\n{id2} # inline comment\n{id1_upper}\n"
        );
        let parsed = parse_amendments_list(&input).expect("valid amendments list");
        assert_eq!(parsed, vec![id1_upper, id2_upper]);
    }

    #[test]
    fn parse_amendments_list_rejects_bad_hex_or_length() {
        assert!(parse_amendments_list("deadbeef\n").is_err());
        assert!(parse_amendments_list(&format!("{}\n", "Z".repeat(64))).is_err());
    }

    #[test]
    fn collect_prev_page_min_extracts_unprobed_link() {
        let prev = Hash256([0xAB; 32]);
        let mut page = STObject::new();
        page.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::NFTokenPage.as_u16())
            .unwrap();
        page.set_h256(sf::PREVIOUS_PAGE_MIN, prev).unwrap();
        let bytes = xrpl_codec::serialize(&page).unwrap();

        let mut probed = BTreeSet::new();
        let mut out = Vec::new();
        collect_prev_page_min(&bytes, &probed, &mut out);
        assert_eq!(out, vec![prev]);

        // Already-probed keys are not queued again.
        probed.insert(prev);
        out.clear();
        collect_prev_page_min(&bytes, &probed, &mut out);
        assert!(out.is_empty());

        // Non-NFTokenPage entries are ignored even if malformed with PreviousPageMin.
        let mut non_nft = STObject::new();
        non_nft
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        non_nft
            .set_h256(sf::PREVIOUS_PAGE_MIN, Hash256([0xCD; 32]))
            .unwrap();
        let non_nft_bytes = xrpl_codec::serialize(&non_nft).unwrap();
        out.clear();
        collect_prev_page_min(&non_nft_bytes, &BTreeSet::new(), &mut out);
        assert!(out.is_empty());
    }
}
