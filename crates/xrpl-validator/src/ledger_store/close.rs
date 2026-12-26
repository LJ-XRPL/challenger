//! Prepare, execute and commit a consensus ledger close.

use super::*;

/// Extracts Bonneville `RecordCache` keys to prefetch in parallel before Pass 1 execution.
///
/// Covers singleton ledger metadata (`FeeSettings`, `Amendments`, short `LedgerHashes` skip list),
/// sender/destination `AccountRoot`s, optional `SignerList`/`Ticket`/`Offer` entries, IOU issuer
/// `AccountRoot`s and `RippleState` trustlines (`Amount`, `Amount2`, `SendMax`, `TakerPays`,
/// `TakerGets`, `LimitAmount`), `OwnerDir` roots for `OfferCreate`/`TrustSet`, and `AMM` pool
/// entries (`Asset`, `Asset2`).
pub(super) fn collect_block_stm_prefetch_keys<'a, I>(tx_objs: I) -> Vec<[u8; 32]>
where
    I: IntoIterator<Item = &'a STObject>,
{
    let mut keys: Vec<[u8; 32]> = Vec::new();
    keys.push(Keylet::fees().key.0);
    keys.push(Keylet::amendments().key.0);
    keys.push(Keylet::skip_list().key.0);

    for tx_obj in tx_objs {
        extract_tx_prefetch_keys(tx_obj, &mut keys);
    }

    keys.sort_unstable();
    keys.dedup();
    keys
}

fn extract_tx_prefetch_keys(tx_obj: &STObject, keys: &mut Vec<[u8; 32]>) {
    let acct = tx_obj.get_account(&sf::ACCOUNT);
    let dest = tx_obj.get_account(&sf::DESTINATION);

    if let Some(a) = acct {
        keys.push(Keylet::account(&a).key.0);
        if tx_obj.get(&sf::SIGNERS).is_some() {
            keys.push(Keylet::signers(&a).key.0);
        }
        if let Some(ticket_seq) = tx_obj.get_u32(&sf::TICKET_SEQUENCE) {
            keys.push(Keylet::ticket(&a, ticket_seq).key.0);
        }
        if let Some(offer_seq) = tx_obj.get_u32(&sf::OFFER_SEQUENCE) {
            keys.push(Keylet::offer(&a, offer_seq).key.0);
        }
    }
    if let Some(d) = dest {
        keys.push(Keylet::account(&d).key.0);
    }

    let push_iou_keys = |keys: &mut Vec<[u8; 32]>,
                         currency: &xrpl_codec::Currency,
                         issuer: &AccountId,
                         acct: Option<AccountId>,
                         dest: Option<AccountId>| {
        keys.push(Keylet::account(issuer).key.0);
        if let Some(a) = acct {
            if &a != issuer {
                keys.push(Keylet::ripple_state(&a, issuer, currency).key.0);
            }
        }
        if let Some(d) = dest {
            if &d != issuer {
                keys.push(Keylet::ripple_state(&d, issuer, currency).key.0);
            }
        }
    };

    let push_amount_iou = |keys: &mut Vec<[u8; 32]>, field: &xrpl_codec::SField| {
        if let Some(xrpl_codec::STAmount::Iou {
            currency, issuer, ..
        }) = tx_obj.get_amount(field)
        {
            push_iou_keys(keys, &currency, &issuer, acct, dest);
        }
    };

    let tx_type = tx_obj
        .get_u16(&sf::TRANSACTION_TYPE)
        .and_then(TransactionType::from_u16);

    match tx_type {
        Some(TransactionType::Payment) => {
            push_amount_iou(keys, &sf::AMOUNT);
            push_amount_iou(keys, &sf::SEND_MAX);
        }
        Some(TransactionType::OfferCreate) => {
            if let Some(a) = acct {
                keys.push(Keylet::owner_dir(&a).key.0);
            }
            push_amount_iou(keys, &sf::TAKER_PAYS);
            push_amount_iou(keys, &sf::TAKER_GETS);
        }
        Some(TransactionType::TrustSet) => {
            if let Some(a) = acct {
                keys.push(Keylet::owner_dir(&a).key.0);
            }
            push_amount_iou(keys, &sf::LIMIT_AMOUNT);
        }
        Some(
            TransactionType::AMMDeposit
            | TransactionType::AMMWithdraw
            | TransactionType::AMMCreate
            | TransactionType::AMMVote
            | TransactionType::AMMBid
            | TransactionType::AMMDelete
            | TransactionType::AMMClawback,
        ) => {
            push_amount_iou(keys, &sf::AMOUNT);
            push_amount_iou(keys, &sf::AMOUNT2);
            if let (Some(asset1), Some(asset2)) =
                (tx_obj.get_issue(&sf::ASSET), tx_obj.get_issue(&sf::ASSET2))
            {
                keys.push(Keylet::amm(&asset1, &asset2).key.0);
                for asset in [&asset1, &asset2] {
                    if let xrpl_codec::Issue::Iou { currency, issuer } = asset {
                        push_iou_keys(keys, currency, issuer, acct, None);
                    }
                }
            }
        }
        _ => {}
    }
}

/// Off-loop ledger close job prepared on the consensus event loop and executed on a
/// blocking worker thread so transaction execution, Merkle root hashing, and Bonneville
/// flat-state application never stall the main `NodeRuntime` event loop.
pub(crate) struct CloseLedgerJob {
    req: CloseLedgerRequest,
    view: OpenView,
    parent_snap: Option<LedgerSnapshot>,
    flat_snap: Option<Arc<StateSnapshot>>,
    flat: Option<Arc<Mutex<FlatState>>>,
    validated_tip_seq: Arc<AtomicU32>,
    store_metrics: Arc<StorageMetrics>,
    verified_sigs: Arc<Mutex<VerifiedSigCache>>,
    amendment_table: AmendmentTable,
    network_id: Option<u32>,
    allow_parallel: bool,
}

/// Finished off-loop ledger execution ready to be committed into [`LedgerManager`]
/// on the consensus event loop (<1ms).
pub(crate) struct ExecutedLedgerClose {
    header: LedgerHeader,
    tx_map: SHAMap,
    /// `Some((state_map, parent_state_map))` on the SHAMap path; `None` on the Bonneville path.
    shamap_state: Option<(SHAMap, SHAMap)>,
    new_fees: FeeSettings,
    applied_txs: Vec<Hash256>,
    failed_txs: Vec<Hash256>,
    retried_txs: Vec<Hash256>,
    validation_amendments: Vec<Hash256>,
}

impl CloseLedgerJob {
    /// Runs Phase 1 (off-loop): executes consensus transactions, computes the new account
    /// state root (and applies Bonneville flat-state changes when Bonneville-backed), and
    /// returns the original [`CloseLedgerRequest`] alongside the finished close result.
    pub(crate) fn execute(
        self,
    ) -> (
        CloseLedgerRequest,
        Result<ExecutedLedgerClose, ConsensusError>,
    ) {
        let Self {
            req,
            mut view,
            parent_snap: parent_snap_opt,
            flat_snap: flat_snap_opt,
            flat,
            validated_tip_seq,
            store_metrics,
            verified_sigs,
            amendment_table,
            network_id,
            allow_parallel,
        } = self;

        let res = (|| -> Result<ExecutedLedgerClose, ConsensusError> {
            const LEDGER_TOTAL_PASSES: usize = 3;
            const LEDGER_RETRY_PASSES: usize = 1;
            const PARALLEL_PREVERIFY_THRESHOLD: usize = 8;
            const PARALLEL_BLOCK_STM_THRESHOLD: usize = 12;
            const PARALLEL_ENCODE_THRESHOLD: usize = 16;
            const BLOCK_STM_WINDOW_SIZE: usize = 1_024;
            const BLOCK_STM_MIN_WAVE_SIZE: usize = 4;
            const BLOCK_STM_MAX_WAVES: usize = 24;

            update_skip_list(&mut view, &req.parent_header)
                .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?;

            // rippled `buildLedger`: a flag ledger first folds the pending
            // `ValidatorToDisable` / `ValidatorToReEnable` into the Negative UNL.
            if is_flag_ledger(view.seq()) {
                update_negative_unl(&mut view)
                    .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?;
            }

            let mut engine = TransactionEngine::new();
            if let Some(nid) = network_id {
                engine = engine.with_network_id(nid);
            }

            // Pre-decode and pre-verify stateless cryptographic signatures in parallel for
            // non-trivial ledgers (>= 16 txs). Any tx that fails pre-verification keeps
            // `sig_preverified = false` so `engine.apply` preserves exact `preflight0/1/2`
            // error precedence bit-for-bit.
            struct PreparedTx<'a> {
                tx_id: Hash256,
                raw_tx: &'a [u8],
                tx_obj: std::borrow::Cow<'a, STObject>,
                sig_preverified: bool,
            }

            struct SpeculativeExec {
                base_cursor: usize,
                wave_id: usize,
                res: xrpl_tx_engine::ApplyResult,
                read_keys: Vec<Hash256>,
                succ_ranges: Vec<xrpl_tx_engine::SuccRange>,
                delta: Vec<(Hash256, Option<Arc<STObject>>)>,
                drops_burned: u64,
            }

            enum SpecSlot {
                /// Not yet speculatively executed (or deferred due to same-sender in an earlier wave).
                Pending,
                /// Speculatively executed against `view` state at `base_cursor`.
                Executed(SpeculativeExec),
                /// Must execute sequentially when `cursor` reaches it (e.g. error or invariant).
                ForceSequential,
            }

            fn is_spec_invalidated(
                spec: &SpeculativeExec,
                last_write_cursor: &BTreeMap<Hash256, usize>,
            ) -> bool {
                if spec.read_keys.iter().any(|k| {
                    last_write_cursor
                        .get(k)
                        .is_some_and(|&w| w >= spec.base_cursor)
                }) {
                    return true;
                }
                if spec.delta.iter().any(|(k, _)| {
                    last_write_cursor
                        .get(k)
                        .is_some_and(|&w| w >= spec.base_cursor)
                }) {
                    return true;
                }
                spec.succ_ranges.iter().any(|r| {
                    if let Some(end) = r.end {
                        if r.start >= end {
                            return false;
                        }
                    }
                    let upper = match (r.end, r.end_inclusive) {
                        (Some(e), true) => std::ops::Bound::Included(e),
                        (Some(e), false) => std::ops::Bound::Excluded(e),
                        (None, _) => std::ops::Bound::Unbounded,
                    };
                    last_write_cursor
                        .range((std::ops::Bound::Excluded(r.start), upper))
                        .any(|(_, &w)| w >= spec.base_cursor)
                })
            }

            fn is_block_stm_barrier(tx_obj: &STObject) -> bool {
                if xrpl_tx_engine::is_pseudo_tx(tx_obj) {
                    return true;
                }
                let Some(raw_type) = tx_obj.get_u16(&sf::TRANSACTION_TYPE) else {
                    return true;
                };
                matches!(
                    TransactionType::from_u16(raw_type),
                    None | Some(
                        TransactionType::AccountDelete
                            | TransactionType::Batch
                            | TransactionType::EnableAmendment
                            | TransactionType::SetFee
                            | TransactionType::UNLModify
                    )
                )
            }

            fn extract_block_stm_conflict_accounts(
                tx_obj: &STObject,
            ) -> ([Option<AccountId>; 4], usize) {
                let mut out = [None; 4];
                let mut len = 0usize;
                let mut push = |acct: AccountId| {
                    if len < out.len() && !out[..len].contains(&Some(acct)) {
                        out[len] = Some(acct);
                        len += 1;
                    }
                };
                if let Some(a) = tx_obj.get_account(&sf::ACCOUNT) {
                    push(a);
                }
                if let Some(d) = tx_obj.get_account(&sf::DESTINATION) {
                    push(d);
                }
                // Keep IOU Payment issuer as a conservative pre-scheduler hint, but treat
                // OfferCreate (`TAKER_PAYS`/`TAKER_GETS`) and TrustSet (`LIMIT_AMOUNT`)
                // issuers as read-only so non-crossing DEX offers & trustlines execute in
                // parallel within the same wave (exact `read_keys`/`succ_ranges` validation
                // still guarantees deterministic conflict detection).
                if let Some(xrpl_codec::STAmount::Iou { issuer, .. }) =
                    tx_obj.get_amount(&sf::AMOUNT)
                {
                    push(issuer);
                }
                (out, len)
            }

            #[allow(clippy::too_many_arguments)]
            fn apply_one_sequential<'a>(
                engine: &TransactionEngine,
                view: &mut OpenView,
                ptx: PreparedTx<'a>,
                base_flags: ApplyFlags,
                applied_txs: &mut Vec<Hash256>,
                failed_txs: &mut Vec<Hash256>,
                next_remaining: &mut Vec<PreparedTx<'a>>,
                changes: &mut usize,
            ) -> Result<(), ConsensusError> {
                let flags = if ptx.sig_preverified {
                    base_flags | ApplyFlags::PREVERIFIED_SIG
                } else {
                    base_flags
                };
                // Match `rippled::BuildLedger` (`BuildLedger.cpp:168-173`): isolate per-tx
                // execution errors into `failed_txs` instead of aborting the entire ledger close.
                let res = match engine.apply_precomputed(
                    view,
                    &ptx.tx_obj,
                    ptx.tx_id,
                    Some(ptx.raw_tx),
                    flags,
                ) {
                    Ok(r) => r,
                    Err(e) => {
                        tracing::warn!(
                            tx_id = %ptx.tx_id,
                            error = %e,
                            "per-tx execution error isolated into failed_txs"
                        );
                        failed_txs.push(ptx.tx_id);
                        return Ok(());
                    }
                };
                if res.applied {
                    applied_txs.push(ptx.tx_id);
                    *changes += 1;
                } else if res.ter.is_tef_failure()
                    || res.ter.is_tem_malformed()
                    || res.ter.is_tel_local()
                {
                    failed_txs.push(ptx.tx_id);
                } else {
                    next_remaining.push(ptx);
                }
                Ok(())
            }

            let mut applied_txs = Vec::new();
            let mut failed_txs = Vec::new();
            let mut deferred_tx_metas: Vec<(
                Hash256,
                &[u8],
                xrpl_tx_engine::TransactionMetaData,
                u32,
            )> = Vec::new();

            let prep_rules = view.rules().clone();
            let rules_fp = prep_rules.fingerprint();
            let preverified_ids: HashSet<Hash256> = verified_sigs
                .lock()
                .map(|cache| {
                    req.ordered_txs
                        .iter()
                        .filter(|otx| cache.contains(otx.tx_id, rules_fp))
                        .map(|otx| otx.tx_id)
                        .collect()
                })
                .unwrap_or_default();

            fn prepare_one<'a>(
                otx: &'a OrderedTx,
                prep_rules: &xrpl_tx_engine::Rules,
                preverified_ids: &HashSet<Hash256>,
            ) -> Result<PreparedTx<'a>, Hash256> {
                let tx_obj = match otx.decoded_tx.as_deref() {
                    Some(decoded) => std::borrow::Cow::Borrowed(decoded),
                    None => {
                        let Ok(obj) = xrpl_codec::deserialize_with_options(&otx.raw_tx, false)
                        else {
                            return Err(otx.tx_id);
                        };
                        std::borrow::Cow::Owned(obj)
                    }
                };
                let is_pseudo = xrpl_tx_engine::is_pseudo_tx(&tx_obj);
                let sig_preverified = if is_pseudo {
                    false
                } else if preverified_ids.contains(&otx.tx_id) {
                    true
                } else {
                    xrpl_tx_engine::check_preflight_signatures(
                        &tx_obj,
                        ApplyFlags::NONE,
                        prep_rules,
                    )
                    .is_tes_success()
                };
                Ok(PreparedTx {
                    tx_id: otx.tx_id,
                    raw_tx: &otx.raw_tx,
                    tx_obj,
                    sig_preverified,
                })
            }

            let preverify_started = Instant::now();
            let prepared_results: Vec<Result<PreparedTx<'_>, Hash256>> =
                if allow_parallel && req.ordered_txs.len() >= PARALLEL_PREVERIFY_THRESHOLD {
                    use rayon::prelude::*;
                    req.ordered_txs
                        .par_iter()
                        .map(|otx| prepare_one(otx, &prep_rules, &preverified_ids))
                        .collect()
                } else {
                    req.ordered_txs
                        .iter()
                        .map(|otx| prepare_one(otx, &prep_rules, &preverified_ids))
                        .collect()
                };

            let mut remaining: Vec<PreparedTx> = Vec::with_capacity(prepared_results.len());
            for res in prepared_results {
                match res {
                    Ok(p) => remaining.push(p),
                    Err(id) => failed_txs.push(id),
                }
            }
            if let Ok(mut cache) = verified_sigs.lock() {
                for ptx in &remaining {
                    if ptx.sig_preverified && !preverified_ids.contains(&ptx.tx_id) {
                        cache.insert(ptx.tx_id, rules_fp);
                    }
                }
            }

            // Parallel Bonneville RecordCache prefetch before Pass 1: warm AccountRoots,
            // IOU trustlines, AMM pools, owner dirs, and singleton metadata concurrently
            // across rayon workers before speculative execution begins.
            if allow_parallel && remaining.len() >= PARALLEL_BLOCK_STM_THRESHOLD {
                if let Some(flat_snap) = &flat_snap_opt {
                    let keys = collect_block_stm_prefetch_keys(
                        remaining.iter().map(|ptx| ptx.tx_obj.as_ref()),
                    );
                    if !keys.is_empty() {
                        use rayon::prelude::*;
                        keys.par_iter().for_each(|k| {
                            let _ = flat_snap.get(k);
                        });
                    }
                }
            }

            let preverify_ms =
                u64::try_from(preverify_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            store_metrics
                .close_last_preverify_ms
                .store(preverify_ms, Ordering::Relaxed);

            // Align with rippled BuildLedger.cpp::applyTransactions: retry passes with
            // ApplyFlags::RETRY followed by a final non-retry pass.
            let exec_started = Instant::now();
            let mut certain_retry = true;

            for pass in 0..LEDGER_TOTAL_PASSES {
                let base_flags = if certain_retry {
                    ApplyFlags::RETRY
                } else {
                    ApplyFlags::NONE
                };
                let mut changes = 0usize;
                let mut next_remaining = Vec::with_capacity(remaining.len());

                if allow_parallel && remaining.len() >= PARALLEL_BLOCK_STM_THRESHOLD {
                    let mut remaining_slots: Vec<Option<PreparedTx>> =
                        remaining.into_iter().map(Some).collect();
                    let mut idx = 0usize;
                    while idx < remaining_slots.len() {
                        let is_barrier = remaining_slots[idx]
                            .as_ref()
                            .is_none_or(|ptx| is_block_stm_barrier(&ptx.tx_obj));
                        if is_barrier {
                            let Some(ptx) = remaining_slots[idx].take() else {
                                return Err(ConsensusError::ExecutionFailed(
                                    "block-stm barrier slot missing".to_owned(),
                                ));
                            };
                            idx += 1;
                            apply_one_sequential(
                                &engine,
                                &mut view,
                                ptx,
                                base_flags,
                                &mut applied_txs,
                                &mut failed_txs,
                                &mut next_remaining,
                                &mut changes,
                            )?;
                            continue;
                        }

                        let win_start = idx;
                        let mut win_end = win_start;
                        while win_end < remaining_slots.len()
                            && win_end - win_start < BLOCK_STM_WINDOW_SIZE
                            && remaining_slots[win_end]
                                .as_ref()
                                .is_some_and(|ptx| !is_block_stm_barrier(&ptx.tx_obj))
                        {
                            win_end += 1;
                        }
                        idx = win_end;

                        if win_end - win_start < 2 {
                            let Some(ptx) = remaining_slots[win_start].take() else {
                                return Err(ConsensusError::ExecutionFailed(
                                    "block-stm singleton slot missing".to_owned(),
                                ));
                            };
                            apply_one_sequential(
                                &engine,
                                &mut view,
                                ptx,
                                base_flags,
                                &mut applied_txs,
                                &mut failed_txs,
                                &mut next_remaining,
                                &mut changes,
                            )?;
                            continue;
                        }

                        let win_len = win_end - win_start;
                        let mut cursor = 0usize;
                        let mut waves_run = 0usize;
                        let mut last_write_cursor: BTreeMap<Hash256, usize> = BTreeMap::new();
                        let mut spec_slots: Vec<SpecSlot> =
                            (0..win_len).map(|_| SpecSlot::Pending).collect();
                        let tx_accounts: Vec<([Option<AccountId>; 4], usize)> = remaining_slots
                            [win_start..win_end]
                            .iter()
                            .map(|slot| {
                                let Some(ptx) = slot.as_ref() else {
                                    return ([None; 4], 0);
                                };
                                extract_block_stm_conflict_accounts(&ptx.tx_obj)
                            })
                            .collect();
                        let mut last_wave_size = 0usize;
                        let mut last_wave_commits = 0usize;

                        view.set_write_tracking(true);

                        while cursor < win_len {
                            let cursor_needs_exec = match &spec_slots[cursor] {
                                SpecSlot::Pending => true,
                                SpecSlot::Executed(spec) => {
                                    is_spec_invalidated(spec, &last_write_cursor)
                                }
                                SpecSlot::ForceSequential => false,
                            };

                            if cursor_needs_exec && waves_run < BLOCK_STM_MAX_WAVES {
                                // Adaptive wave backoff: if the previous wave suffered severe
                                // contention (<2 commits out of >=4 speculative txs), stop
                                // launching further waves in this window and finish sequentially.
                                if waves_run > 0 && last_wave_size >= 4 && last_wave_commits < 2 {
                                    waves_run = BLOCK_STM_MAX_WAVES;
                                }
                            }

                            if cursor_needs_exec && waves_run < BLOCK_STM_MAX_WAVES {
                                // Selectively schedule only pending or invalidated suffix txs
                                // whose sender/destination accounts are not already claimed by an
                                // earlier uncommitted tx in this window, preserving all still-valid
                                // speculative results.
                                let mut wave_indices: Vec<usize> =
                                    Vec::with_capacity(win_len - cursor);
                                let mut wave_accounts: HashSet<AccountId> = HashSet::new();
                                for j in cursor..win_len {
                                    let (accts, acct_len) = tx_accounts[j];
                                    let needs_exec = match &spec_slots[j] {
                                        SpecSlot::Pending => true,
                                        SpecSlot::Executed(spec) => {
                                            is_spec_invalidated(spec, &last_write_cursor)
                                        }
                                        SpecSlot::ForceSequential => false,
                                    };
                                    if !needs_exec {
                                        for a in accts[..acct_len].iter().flatten() {
                                            wave_accounts.insert(*a);
                                        }
                                        continue;
                                    }
                                    let conflicts = accts[..acct_len]
                                        .iter()
                                        .flatten()
                                        .any(|a| wave_accounts.contains(a));
                                    if conflicts {
                                        spec_slots[j] = SpecSlot::Pending;
                                        continue;
                                    }
                                    for a in accts[..acct_len].iter().flatten() {
                                        wave_accounts.insert(*a);
                                    }
                                    wave_indices.push(j);
                                }

                                if wave_indices.len() >= BLOCK_STM_MIN_WAVE_SIZE {
                                    waves_run += 1;
                                    last_wave_size = wave_indices.len();
                                    last_wave_commits = 0;
                                    let (frozen_overlay, active_overlay) = view.snapshot_overlays();
                                    let base_drops = view.header().drops;
                                    let base_cursor = cursor;

                                    let wave_results: Vec<(usize, SpecSlot)> = {
                                        use rayon::prelude::*;
                                        wave_indices
                                            .par_iter()
                                            .map(|&j| {
                                                let Some(ptx) =
                                                    remaining_slots[win_start + j].as_ref()
                                                else {
                                                    return (j, SpecSlot::ForceSequential);
                                                };
                                                let spec_tracker = Arc::new(Mutex::new(
                                                    xrpl_tx_engine::SpeculativeTracker::with_capacity(
                                                        32, 8,
                                                    ),
                                                ));
                                                let mut spec_view = view.fork_speculative_layered(
                                                    frozen_overlay.clone(),
                                                    active_overlay.clone(),
                                                    Arc::clone(&spec_tracker),
                                                );
                                                let flags = if ptx.sig_preverified {
                                                    base_flags | ApplyFlags::PREVERIFIED_SIG
                                                } else {
                                                    base_flags
                                                };
                                                let Ok(res) = engine.apply_precomputed(
                                                    &mut spec_view,
                                                    &ptx.tx_obj,
                                                    ptx.tx_id,
                                                    Some(ptx.raw_tx),
                                                    flags,
                                                ) else {
                                                    return (j, SpecSlot::ForceSequential);
                                                };
                                                let Ok((mut read_keys, succ_ranges)) =
                                                    spec_tracker.lock().map(|mut g| {
                                                        (
                                                            std::mem::take(&mut g.read_keys),
                                                            std::mem::take(&mut g.succ_ranges),
                                                        )
                                                    })
                                                else {
                                                    return (j, SpecSlot::ForceSequential);
                                                };
                                                read_keys.sort_unstable();
                                                read_keys.dedup();
                                                let delta = spec_view.take_speculative_delta();
                                                let drops_burned = base_drops
                                                    .saturating_sub(spec_view.header().drops);
                                                let consistent = if res.applied {
                                                    res.meta.is_some()
                                                } else {
                                                    delta.is_empty() && drops_burned == 0
                                                };
                                                if !consistent {
                                                    return (j, SpecSlot::ForceSequential);
                                                }
                                                (
                                                    j,
                                                    SpecSlot::Executed(SpeculativeExec {
                                                        base_cursor,
                                                        wave_id: waves_run,
                                                        res,
                                                        read_keys,
                                                        succ_ranges,
                                                        delta,
                                                        drops_burned,
                                                    }),
                                                )
                                            })
                                            .collect()
                                    };

                                    for (j, slot) in wave_results {
                                        spec_slots[j] = slot;
                                    }
                                }
                            }

                            let Some(ptx) = remaining_slots[win_start + cursor].take() else {
                                return Err(ConsensusError::ExecutionFailed(
                                    "block-stm cursor slot missing".to_owned(),
                                ));
                            };
                            let slot =
                                std::mem::replace(&mut spec_slots[cursor], SpecSlot::Pending);
                            let can_commit = match &slot {
                                SpecSlot::Executed(spec) => {
                                    !view.tx_exists(&ptx.tx_id)
                                        && !is_spec_invalidated(spec, &last_write_cursor)
                                }
                                SpecSlot::Pending | SpecSlot::ForceSequential => false,
                            };

                            if can_commit {
                                let SpecSlot::Executed(spec) = slot else {
                                    return Err(ConsensusError::ExecutionFailed(
                                        "block-stm commit slot not executed".to_owned(),
                                    ));
                                };
                                if spec.res.applied {
                                    if spec.wave_id == waves_run {
                                        last_wave_commits += 1;
                                    }
                                    for (k, _) in &spec.delta {
                                        last_write_cursor.insert(*k, cursor);
                                    }
                                    let Some(meta) = spec.res.meta else {
                                        return Err(ConsensusError::ExecutionFailed(
                                            "applied speculative tx missing metadata".to_owned(),
                                        ));
                                    };
                                    let tx_index = view
                                        .commit_speculative_tx_deferred(
                                            ptx.tx_id,
                                            spec.delta,
                                            spec.drops_burned,
                                        )
                                        .map_err(|e| {
                                            ConsensusError::ExecutionFailed(e.to_string())
                                        })?;
                                    deferred_tx_metas.push((ptx.tx_id, ptx.raw_tx, meta, tx_index));
                                    let _ = view.drain_tracked_writes();
                                    applied_txs.push(ptx.tx_id);
                                    changes += 1;
                                } else if spec.res.ter.is_tef_failure()
                                    || spec.res.ter.is_tem_malformed()
                                    || spec.res.ter.is_tel_local()
                                {
                                    failed_txs.push(ptx.tx_id);
                                } else {
                                    next_remaining.push(ptx);
                                }
                            } else {
                                let _ = view.drain_tracked_writes();
                                apply_one_sequential(
                                    &engine,
                                    &mut view,
                                    ptx,
                                    base_flags,
                                    &mut applied_txs,
                                    &mut failed_txs,
                                    &mut next_remaining,
                                    &mut changes,
                                )?;
                                for k in view.drain_tracked_writes() {
                                    last_write_cursor.insert(k, cursor);
                                }
                            }

                            cursor += 1;
                        }

                        view.set_write_tracking(false);
                    }
                } else {
                    for ptx in remaining {
                        apply_one_sequential(
                            &engine,
                            &mut view,
                            ptx,
                            base_flags,
                            &mut applied_txs,
                            &mut failed_txs,
                            &mut next_remaining,
                            &mut changes,
                        )?;
                    }
                }

                remaining = next_remaining;
                if changes == 0 && !certain_retry {
                    break;
                }
                if changes == 0 || pass >= LEDGER_RETRY_PASSES {
                    certain_retry = false;
                }
            }
            if !deferred_tx_metas.is_empty() {
                let with_meta = view.tx_map().kind() == SHAMapKind::TransactionWithMeta;
                let encode_one = |(tx_id, raw_tx, mut meta, tx_index): (
                    Hash256,
                    &[u8],
                    xrpl_tx_engine::TransactionMetaData,
                    u32,
                )|
                 -> Result<([u8; 32], Vec<u8>), ConsensusError> {
                    let payload = if with_meta {
                        meta.object
                            .set_u32(sf::TRANSACTION_INDEX, tx_index)
                            .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?;
                        let meta_bytes = meta
                            .to_bytes()
                            .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?;
                        xrpl_tx_engine::encode_tx_node_data(raw_tx, &meta_bytes)
                            .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?
                    } else {
                        raw_tx.to_vec()
                    };
                    Ok((*tx_id.as_bytes(), payload))
                };
                let encoded: Vec<([u8; 32], Vec<u8>)> =
                    if allow_parallel && deferred_tx_metas.len() >= PARALLEL_ENCODE_THRESHOLD {
                        use rayon::prelude::*;
                        deferred_tx_metas
                            .into_par_iter()
                            .map(encode_one)
                            .collect::<Result<Vec<_>, ConsensusError>>()?
                    } else {
                        deferred_tx_metas
                            .into_iter()
                            .map(encode_one)
                            .collect::<Result<Vec<_>, ConsensusError>>()?
                    };
                view.raw_tx_insert_preencoded_batch(encoded)
                    .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?;
            }

            let retried_txs: Vec<Hash256> = remaining.into_iter().map(|otx| otx.tx_id).collect();
            let tx_exec_ms = u64::try_from(exec_started.elapsed().as_millis()).unwrap_or(u64::MAX);
            store_metrics
                .close_last_tx_exec_ms
                .store(tx_exec_ms, Ordering::Relaxed);

            let validation_amendments = if view.seq().saturating_add(1).is_multiple_of(256) {
                let enabled_set: BTreeSet<Hash256> = view
                    .read(&Keylet::amendments())
                    .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?
                    .as_ref()
                    .map(read_enabled_amendments)
                    .unwrap_or_default()
                    .into_iter()
                    .collect();
                amendment_table.do_validation(&enabled_set)
            } else {
                Vec::new()
            };

            let close_flags = if req.close_time_agreed {
                0
            } else {
                LCF_NO_CONSENSUS_TIME
            };

            let (header, tx_map, shamap_state) = if view.is_externally_backed() {
                let encode_started = Instant::now();
                let dirty_entries = view.take_dirty_entries();
                let changes: Vec<([u8; 32], Option<Vec<u8>>)> =
                    if allow_parallel && dirty_entries.len() >= PARALLEL_ENCODE_THRESHOLD {
                        use rayon::prelude::*;
                        dirty_entries
                            .into_par_iter()
                            .map(|(key, val)| match val {
                                Some(sle) => xrpl_codec::serialize(&sle)
                                    .map(|bytes| (key, Some(bytes)))
                                    .map_err(|e| ConsensusError::ExecutionFailed(e.to_string())),
                                None => Ok((key, None)),
                            })
                            .collect::<Result<Vec<_>, ConsensusError>>()?
                    } else {
                        dirty_entries
                            .into_iter()
                            .map(|(key, val)| match val {
                                Some(sle) => xrpl_codec::serialize(&sle)
                                    .map(|bytes| (key, Some(bytes)))
                                    .map_err(|e| ConsensusError::ExecutionFailed(e.to_string())),
                                None => Ok((key, None)),
                            })
                            .collect::<Result<Vec<_>, ConsensusError>>()?
                    };
                let encode_ms =
                    u64::try_from(encode_started.elapsed().as_millis()).unwrap_or(u64::MAX);
                store_metrics
                    .close_last_encode_ms
                    .store(encode_ms, Ordering::Relaxed);
                let flat_lock = flat.as_ref().ok_or_else(|| {
                    ConsensusError::ExecutionFailed("bonneville flat state missing".into())
                })?;
                let diff_count = changes.len();
                let closed_seq = req.parent_header.ledger_seq.saturating_add(1);
                let started = Instant::now();
                let header = {
                    let mut flat = flat_lock.lock().map_err(|_| {
                        ConsensusError::ExecutionFailed(
                            "bonneville flat state lock poisoned".into(),
                        )
                    })?;
                    let validated_seq = store_metrics
                        .bonneville_validated_seq
                        .load(Ordering::Acquire)
                        .max(validated_tip_seq.load(Ordering::Acquire));
                    let header = if flat.latest_seq() == req.parent_header.ledger_seq
                        && flat.root_hash() == req.parent_header.account_hash
                    {
                        if validated_seq > req.parent_header.ledger_seq {
                            return Err(ConsensusError::ExecutionFailed(format!(
                                "refusing stale Bonneville close past validated seq {validated_seq} (parent seq {}, close seq {closed_seq})",
                                req.parent_header.ledger_seq,
                            )));
                        }
                        // Fast path (normal ledger close): single-pass hash, tree update,
                        // header finalization, and durable commit without preview+rollback.
                        let mut built_header = None;
                        flat.apply_ledger_with_header(closed_seq, &changes, |account_hash| {
                            let hdr = view.close_with_account_hash(
                                req.close_time,
                                req.close_time_resolution,
                                close_flags,
                                account_hash,
                            );
                            let raw = hdr.encode_raw(false);
                            built_header = Some(hdr);
                            raw
                        })
                        .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?;
                        built_header.ok_or_else(|| {
                            ConsensusError::ExecutionFailed(
                                "bonneville apply_ledger_with_header did not build header"
                                    .to_owned(),
                            )
                        })?
                    } else {
                        // Fallback (already-applied or same-seq fork replacement): preview
                        // against parent_seq, then verify or replace the tip.
                        // Verify the retained parent version matches `req.parent_header.account_hash`
                        // BEFORE previewing, so a stale close job cannot preview against a different
                        // branch at the same sequence.
                        if flat.root_at(req.parent_header.ledger_seq)
                            != Some(req.parent_header.account_hash)
                        {
                            return Err(ConsensusError::ExecutionFailed(format!(
                                "bonneville tip diverged before close: tip seq {} root {}, expected parent seq {} root {}",
                                flat.latest_seq(),
                                hex::encode_upper(flat.root_hash()),
                                req.parent_header.ledger_seq,
                                hex::encode_upper(req.parent_header.account_hash),
                            )));
                        }
                        let account_hash = flat
                            .preview_root_at(req.parent_header.ledger_seq, &changes)
                            .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?
                            .ok_or_else(|| {
                                ConsensusError::ExecutionFailed(format!(
                                    "parent seq {} evicted from Bonneville before close",
                                    req.parent_header.ledger_seq
                                ))
                            })?;
                        let header = view.close_with_account_hash(
                            req.close_time,
                            req.close_time_resolution,
                            close_flags,
                            account_hash,
                        );
                        let header_raw = header.encode_raw(false);
                        if flat.root_at(closed_seq) == Some(header.account_hash) {
                            // Already present in Bonneville with the exact same account_hash.
                        } else if flat.latest_seq() > req.parent_header.ledger_seq {
                            if validated_seq > req.parent_header.ledger_seq {
                                return Err(ConsensusError::ExecutionFailed(format!(
                                    "refusing stale Bonneville rollback past validated seq {validated_seq} (parent seq {}, close seq {closed_seq})",
                                    req.parent_header.ledger_seq,
                                )));
                            }
                            // Multi-ledger (or same-seq) fork rollback: rewind Bonneville cleanly
                            // to the validated parent, then apply `closed_seq` on the fast path.
                            let rolled_back = flat
                                .rollback_to_seq(
                                    req.parent_header.ledger_seq,
                                    req.parent_header.account_hash,
                                )
                                .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?;
                            tracing::warn!(
                                rolled_back,
                                parent_seq = req.parent_header.ledger_seq,
                                closed_seq,
                                "rolled back speculative Bonneville fork before close"
                            );
                            if let Err(e) = flat.apply_ledger(closed_seq, &header_raw, &changes) {
                                // Keep telemetry truthful if apply fails after rollback committed.
                                store_metrics
                                    .bonneville_latest_seq
                                    .store(flat.latest_seq(), Ordering::Relaxed);
                                return Err(ConsensusError::ExecutionFailed(e.to_string()));
                            }
                        } else {
                            return Err(ConsensusError::ExecutionFailed(format!(
                                "bonneville tip diverged before close: tip seq {} root {}, expected parent seq {} root {}",
                                flat.latest_seq(),
                                hex::encode_upper(flat.root_hash()),
                                req.parent_header.ledger_seq,
                                hex::encode_upper(req.parent_header.account_hash),
                            )));
                        }
                        header
                    };
                    let elapsed_ms =
                        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    store_metrics
                        .bonneville_latest_seq
                        .store(closed_seq, Ordering::Relaxed);
                    store_metrics
                        .bonneville_last_apply_ms
                        .store(elapsed_ms, Ordering::Relaxed);
                    store_metrics
                        .bonneville_last_diff_entries
                        .store(diff_count, Ordering::Relaxed);
                    header
                };
                crate::rpc::niche::record_gateway_ledger_delta(
                    header.parent_hash,
                    header.hash,
                    &changes,
                );
                let mut tx_map = view.tx_map().clone();
                tx_map.set_immutable();
                (header, tx_map, None)
            } else {
                let parent_snap = parent_snap_opt.ok_or_else(|| {
                    ConsensusError::ExecutionFailed(
                        "SHAMap close path missing parent snapshot".to_owned(),
                    )
                })?;
                let header = view
                    .try_close(req.close_time, req.close_time_resolution, close_flags)
                    .map_err(|e| {
                        ConsensusError::ExecutionFailed(format!("ledger view close failed: {e}"))
                    })?;

                let mut state_map = view.state_map().clone();
                let mut tx_map = view.tx_map().clone();
                state_map.set_immutable();
                tx_map.set_immutable();

                (header, tx_map, Some((state_map, parent_snap.state_map)))
            };

            Ok(ExecutedLedgerClose {
                header,
                tx_map,
                shamap_state,
                new_fees: *view.fees(),
                applied_txs,
                failed_txs,
                retried_txs,
                validation_amendments,
            })
        })();

        (req, res)
    }
}

impl LedgerManager {
    /// Phase 1 preparation (on-loop, <1ms): snapshots the parent ledger state, rules, fees,
    /// and amendments into a `Send + 'static` [`CloseLedgerJob`] that can execute off-loop.
    pub(crate) fn prepare_close_ledger(
        &mut self,
        req: CloseLedgerRequest,
    ) -> Result<CloseLedgerJob, ConsensusError> {
        self.prepare_close_ledger_with_mode(req, true)
    }

    fn prepare_close_ledger_with_mode(
        &mut self,
        req: CloseLedgerRequest,
        allow_parallel: bool,
    ) -> Result<CloseLedgerJob, ConsensusError> {
        let parent_hash = Hash256(req.parent_header.hash);
        let (view, parent_snap, flat_snap) = if let Some(snap) =
            self.flat_snapshot_for(&req.parent_header)
        {
            let rules = self
                .rules_for_header(&req.parent_header)
                .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?;
            let backing: Arc<dyn StateBacking> = Arc::new(BonnevilleBacking {
                snap: Arc::clone(&snap),
            });
            (
                OpenView::new_closing_backed(&req.parent_header, backing, rules, self.fees),
                None,
                Some(snap),
            )
        } else {
            let parent_snap = self
                .get_snapshot(&parent_hash)
                .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?
                .ok_or_else(|| {
                    ConsensusError::ExecutionFailed(format!(
                        "parent ledger {parent_hash} not found in NodeStore"
                    ))
                })?;
            let rules = self
                .rules_for_snapshot(&parent_snap)
                .map_err(|e| ConsensusError::ExecutionFailed(e.to_string()))?;
            let mut v =
                OpenView::new_closing(&req.parent_header, &parent_snap.state_map, rules, self.fees);
            let _ = v.set_deferred_flush(true);
            (v, Some(parent_snap), None)
        };

        Ok(CloseLedgerJob {
            req,
            view,
            parent_snap,
            flat_snap,
            flat: self.flat.as_ref().map(Arc::clone),
            validated_tip_seq: Arc::clone(&self.validated_tip_seq),
            store_metrics: Arc::clone(&self.store_metrics),
            verified_sigs: Arc::clone(&self.verified_sigs),
            amendment_table: self.amendment_table.clone(),
            network_id: self.network_id,
            allow_parallel,
        })
    }

    /// Phase 2 commit (on-loop, <1ms): registers the finished off-loop [`ExecutedLedgerClose`]
    /// in in-memory caches/LCL state and builds the deferred [`PreparedLedgerStore`] job for
    /// `ledger-writer`.
    pub(crate) fn commit_closed_ledger(
        &mut self,
        executed: ExecutedLedgerClose,
    ) -> Result<(CloseLedgerResult, Option<PreparedLedgerStore>), ConsensusError> {
        let ExecutedLedgerClose {
            mut header,
            tx_map,
            shamap_state,
            new_fees,
            applied_txs,
            failed_txs,
            retried_txs,
            validation_amendments,
        } = executed;

        let closed_hash = header.hash256();
        let closed_seq = header.ledger_seq;
        let already_validated = self.is_hash_validated(closed_seq, &closed_hash);
        header.accepted = true;
        header.validated = already_validated;

        let prepared = match shamap_state {
            None => {
                if !already_validated
                    && !self.flat_tx_cache.contains_key(&closed_hash)
                    && !self.snapshots_by_hash.contains_key(&closed_hash)
                    && !self.pending_persist.contains_key(&closed_hash)
                    && !self.pending_flat_persist.contains(&closed_hash)
                {
                    self.pending_flat_persist.insert(closed_hash);
                    self.cache_flat_tx(closed_hash, header.clone(), tx_map.clone());
                    Some(PreparedLedgerStore {
                        kind: StoreJobKind::Closed,
                        store: Arc::clone(&self.store),
                        flat: self.flat.as_ref().map(Arc::clone),
                        metrics: Arc::clone(&self.store_metrics),
                        header: header.clone(),
                        state_map: None,
                        tx_map,
                        base: None,
                        flat_parent: None,
                        needs_write: true,
                        already_validated: false,
                        allow_replace_latest: false,
                        validated_seq: self.validated_seqs.iter().next_back().copied().unwrap_or(0),
                    })
                } else {
                    None
                }
            }
            Some((state_map, parent_state_map)) => {
                if !already_validated
                    && !self.snapshots_by_hash.contains_key(&closed_hash)
                    && !self.pending_persist.contains_key(&closed_hash)
                {
                    let snap = LedgerSnapshot {
                        header: header.clone(),
                        state_map: state_map.clone(),
                        tx_map: tx_map.clone(),
                    };
                    self.pending_persist.insert(closed_hash, snap.clone());
                    self.cache_snapshot(closed_hash, snap);

                    Some(PreparedLedgerStore {
                        kind: StoreJobKind::Closed,
                        store: Arc::clone(&self.store),
                        flat: self.flat.as_ref().map(Arc::clone),
                        metrics: Arc::clone(&self.store_metrics),
                        header: header.clone(),
                        state_map: Some(state_map),
                        tx_map,
                        base: Some(parent_state_map.clone()),
                        flat_parent: Some(parent_state_map),
                        needs_write: true,
                        already_validated: false,
                        allow_replace_latest: !self.validated_seqs.contains(&closed_seq),
                        validated_seq: self.validated_seqs.iter().next_back().copied().unwrap_or(0),
                    })
                } else {
                    None
                }
            }
        };

        let conflicts_validated = self.validated_seqs.contains(&closed_seq)
            && self.seq_to_hash.get(&closed_seq) != Some(&closed_hash);
        if !self.validated_seqs.contains(&closed_seq) {
            self.seq_to_hash.insert(closed_seq, closed_hash);
        }
        if !conflicts_validated {
            self.lcl_hash = closed_hash;
            self.lcl_seq = closed_seq;
            // A `SetFee` applied in this ledger takes effect for the next open/closing view.
            self.fees = new_fees;
        }

        Ok((
            CloseLedgerResult {
                header,
                applied_txs,
                failed_txs,
                retried_txs,
                validation_amendments,
            },
            prepared,
        ))
    }

    /// Executes a consensus ledger close synchronously and returns the deferred
    /// [`PreparedLedgerStore`] job so callers can offload NodeStore + Bonneville disk writes
    /// onto `ledger-writer`.
    pub(crate) fn close_ledger_deferred(
        &mut self,
        req: &CloseLedgerRequest,
    ) -> Result<(CloseLedgerResult, Option<PreparedLedgerStore>), ConsensusError> {
        self.close_ledger_deferred_with_mode(req, true)
    }

    pub(super) fn close_ledger_deferred_with_mode(
        &mut self,
        req: &CloseLedgerRequest,
        allow_parallel: bool,
    ) -> Result<(CloseLedgerResult, Option<PreparedLedgerStore>), ConsensusError> {
        let job = self.prepare_close_ledger_with_mode(req.clone(), allow_parallel)?;
        let (_req, executed) = job.execute();
        self.commit_closed_ledger(executed?)
    }
}
