//! Transaction submission and proof requests over the peer overlay.

use super::*;

pub(super) async fn handle_submit_tx(
    state: &Arc<AppState>,
    id: String,
    tx_blob_hex: String,
) -> ServerMsg {
    const MAX_TX_BLOB_BYTES: usize = 7 * 1024;
    let make_err = |msg: String| ServerMsg::SubmitRes {
        id: id.clone(),
        tx_hash: None,
        peers_sent: 0,
        error: Some(msg),
    };
    let trimmed = tx_blob_hex.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_TX_BLOB_BYTES * 2 {
        return make_err("tx_blob is empty or exceeds size limit".to_owned());
    }
    let Ok(raw_tx) = hex::decode(trimmed) else {
        return make_err("malformed hex tx_blob".to_owned());
    };
    let tx_obj = match xrpl_codec::deserialize(&raw_tx) {
        Ok(o) => o,
        Err(e) => return make_err(format!("invalid canonical XRPL transaction: {e}")),
    };
    let tx_type = tx_obj
        .get_u16(&sf::TRANSACTION_TYPE)
        .and_then(xrpl_codec::TransactionType::from_u16);
    if tx_obj.contains(&sf::MASTER_SIGNATURE) {
        return make_err("unexpected non-signing field MasterSignature".to_owned());
    }
    if tx_obj.contains(&sf::SPONSOR_SIGNATURE) && tx_obj.get(&sf::SPONSOR).is_none() {
        return make_err(
            "unexpected non-signing field SponsorSignature without Sponsor".to_owned(),
        );
    }
    if tx_obj.contains(&sf::SIGNATURE)
        && tx_type != Some(xrpl_codec::TransactionType::PaymentChannelClaim)
    {
        return make_err("unexpected non-signing field Signature for transaction type".to_owned());
    }
    if tx_obj.contains(&sf::COUNTERPARTY_SIGNATURE)
        && tx_type != Some(xrpl_codec::TransactionType::LoanSet)
    {
        return make_err(
            "unexpected non-signing field CounterpartySignature for transaction type".to_owned(),
        );
    }
    if tx_obj.contains(&sf::BATCH_SIGNERS) && tx_type != Some(xrpl_codec::TransactionType::Batch) {
        return make_err(
            "unexpected non-signing field BatchSigners for transaction type".to_owned(),
        );
    }
    if tx_obj.get_account(&sf::ACCOUNT).is_none() {
        return make_err("transaction missing required Account field".to_owned());
    }
    match tx_obj.get_amount(&sf::FEE) {
        Some(xrpl_codec::STAmount::Xrp {
            drops,
            negative: false,
        }) if drops > 0 => {}
        Some(_) => {
            return make_err("transaction Fee must be a positive XRP drops amount".to_owned());
        }
        None => {
            return make_err("transaction missing required Fee field".to_owned());
        }
    }
    if let Some(sig) = tx_obj.get_vl(&sf::TXN_SIGNATURE) {
        if tx_obj.contains(&sf::SIGNERS) {
            return make_err("single-signed transaction must not include Signers".to_owned());
        }
        if sig.is_empty() || sig.len() > 72 {
            return make_err("invalid TxnSignature length".to_owned());
        }
        let Some(pk) = tx_obj.get_vl(&sf::SIGNING_PUB_KEY) else {
            return make_err("missing SigningPubKey for single-signed transaction".to_owned());
        };
        if pk.len() != 33 {
            return make_err("invalid SigningPubKey length (expected 33 bytes)".to_owned());
        }
        match xrpl_codec::sign::verify_transaction_signature(&tx_obj) {
            Ok(true) => {}
            Ok(false) | Err(_) => {
                return make_err("invalid transaction signature".to_owned());
            }
        }
    } else if let Some(signers) = tx_obj.get_array(&sf::SIGNERS) {
        if let Err(msg) = verify_multisign_signers(&tx_obj, signers) {
            return make_err(msg);
        }
    } else {
        return make_err("unsigned transaction rejected (sign locally in your wallet)".to_owned());
    }
    let canonical_raw = match xrpl_codec::serialize(&tx_obj) {
        Ok(b) => b,
        Err(e) => return make_err(format!("failed to serialize canonical transaction: {e}")),
    };
    let tx_id = match xrpl_codec::sign::transaction_id(&tx_obj) {
        Ok(id) => id,
        Err(e) => return make_err(format!("failed to hash canonical transaction: {e}")),
    };
    let tm_tx = TMTransaction {
        raw_transaction: canonical_raw,
        status: TransactionStatus::TsNew,
        receive_timestamp: None,
        deferred: None,
    };
    if state.is_tx_recently_relayed(tx_id).await {
        return make_err("duplicate transaction already relayed recently".to_owned());
    }
    let tx_hash = hex::encode(tx_id.as_bytes()).to_uppercase();
    let peers_sent = state.overlay.broadcast_transaction(tm_tx).await;
    if peers_sent == 0 {
        return make_err("no connected XRPL peers available to broadcast".to_owned());
    }
    let _ = state.record_tx_if_new(tx_id).await;
    info!(tx_hash = %tx_hash, peers_sent, "relayed signed tx_blob to XRPL P2P hubs");
    ServerMsg::SubmitRes {
        id,
        tx_hash: Some(tx_hash),
        peers_sent,
        error: None,
    }
}

pub(super) async fn handle_proof_request(
    state: &Arc<AppState>,
    client_ip: IpAddr,
    id: String,
    ledger_hash_hex: String,
    key_hex: String,
    map_type_str: String,
) -> ServerMsg {
    let make_err = |msg: String| ServerMsg::ProofRes {
        id: id.clone(),
        ledger_hash: ledger_hash_hex.clone(),
        key: key_hex.clone(),
        map_type: map_type_str.clone(),
        ledger_header_hex: None,
        path_hex: Vec::new(),
        error: Some(msg),
    };

    let Ok(lh_bytes) = hex::decode(&ledger_hash_hex) else {
        return make_err("invalid ledger_hash hex".to_owned());
    };
    let Ok(lh_arr): Result<[u8; 32], _> = lh_bytes.try_into() else {
        return make_err("ledger_hash must be 32 bytes".to_owned());
    };
    let Ok(key_bytes) = hex::decode(&key_hex) else {
        return make_err("invalid key hex".to_owned());
    };
    let Ok(key_arr): Result<[u8; 32], _> = key_bytes.try_into() else {
        return make_err("key must be 32 bytes".to_owned());
    };
    let map_type = match map_type_str.as_str() {
        "state" => TMLedgerMapType::LmAccountState,
        "tx" | "transaction" => TMLedgerMapType::LmTransaction,
        other => return make_err(format!("invalid map_type '{other}' (expected state or tx)")),
    };

    // Reject ledger hashes the relay has not seen quorum-validated (prevents upstream DoS
    // with random/unvalidated ledger hashes), reject ledgers below the local anti-replay
    // floor before querying peers, and short-circuit zero-root ledgers with a local empty
    // exclusion proof so honest peers are never penalized for empty-ledger responses.
    let empty_root_header_raw: Option<Vec<u8>> = {
        let ev = state.edge_verifier.read().await;
        if !ev.is_quorum_validated(&lh_arr) {
            return make_err("ledger_hash has not been quorum-validated by this relay".to_owned());
        }
        if let Some(hdr) = ev.header_by_hash(&lh_arr) {
            if peers::is_ledger_seq_below_replay_floor(&ev, hdr.ledger_seq) {
                return make_err("ledger_hash is below the relay anti-replay floor".to_owned());
            }
            let root_is_zero = match map_type {
                TMLedgerMapType::LmAccountState => hdr.account_hash == [0u8; 32],
                TMLedgerMapType::LmTransaction => hdr.tx_hash == [0u8; 32],
            };
            root_is_zero.then(|| hdr.encode_raw(false))
        } else {
            None
        }
    };

    let ledger_hash = Hash256(lh_arr);
    let key = Hash256(key_arr);
    let proof_key = (ledger_hash, key, map_type);

    if let Some(ledger_header) = empty_root_header_raw {
        state.proofs_served.fetch_add(1, Ordering::Relaxed);
        return format_proof_res(
            id,
            ledger_hash_hex,
            key_hex,
            map_type_str,
            TMProofPathResponse {
                key,
                ledger_hash,
                map_type,
                ledger_header: Some(ledger_header),
                path: Vec::new(),
                error: None,
            },
        );
    }

    // Track hot external state keys for proactive next-ledger pre-warming
    if map_type == TMLedgerMapType::LmAccountState && !id.starts_with("prewarm-") {
        if let Ok(mut hot) = state.hot_state_keys.lock() {
            let norm_key = key_hex.to_ascii_uppercase();
            if hot.len() >= 256 && !hot.contains_key(&norm_key) {
                let now = Instant::now();
                hot.retain(|_, (ts, _)| now.duration_since(*ts) <= Duration::from_secs(90));
                if hot.len() >= 256 {
                    hot.clear();
                }
            }
            let entry = hot.entry(norm_key).or_insert((Instant::now(), 0));
            entry.0 = Instant::now();
            entry.1 = entry.1.saturating_add(1);
        }
    }

    // 1. Fast path: serve from verified 25s positive cache or 20s negative cache BEFORE taking
    //    any per-IP/global inflight slot or charging the global upstream proof budget.
    if let Some(resp) = state.get_cached_proof(&proof_key).await {
        state.proofs_served.fetch_add(1, Ordering::Relaxed);
        state.proof_cache_hits.fetch_add(1, Ordering::Relaxed);
        return format_proof_res(id, ledger_hash_hex, key_hex, map_type_str, resp);
    }
    if let Some(cached_err) = state.get_neg_cached_proof(&proof_key).await {
        state.proof_cache_hits.fetch_add(1, Ordering::Relaxed);
        return make_err(cached_err);
    }

    let peers = state.overlay.peers().await;
    if peers.is_empty() {
        return make_err("relay has no connected XRPL peers yet".to_owned());
    }

    // RAII guard ensures cancellation (e.g. client disconnect mid-await) never leaks
    // `pending_proofs` or `cookie_to_proof` entries or poisons singleflight coalescing.
    // The generation token prevents a late-cancelling leader from removing a newer entry
    // for the same `proof_key` (`PPV-02`).
    struct ProofInflightGuard {
        state: Arc<AppState>,
        proof_key: ProofKey,
        generation: u64,
        cookie: Option<u32>,
        active: bool,
    }
    impl Drop for ProofInflightGuard {
        fn drop(&mut self) {
            if let Some(c) = self.cookie.take() {
                self.state
                    .cookie_to_proof
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&c);
            }
            if self.active {
                let mut pending = self
                    .state
                    .pending_proofs
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if pending
                    .get(&self.proof_key)
                    .is_some_and(|(gen_id, _)| *gen_id == self.generation)
                {
                    pending.remove(&self.proof_key);
                }
            }
        }
    }

    // 2. Coalesce onto an already-in-flight leader if one exists; otherwise acquire
    //    per-IP and global inflight permits BEFORE registering as singleflight leader
    //    so a saturated attacker cannot become leader and cancel victims' coalesced requests.
    let (tx, rx) = oneshot::channel();
    let mut tx_opt = Some(tx);
    let coalesced = {
        let mut pending = state
            .pending_proofs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(entry) = pending.get_mut(&proof_key) {
            if !entry.1.is_empty() {
                if let Some(t) = tx_opt.take() {
                    entry.1.push(t);
                }
                true
            } else {
                false
            }
        } else {
            false
        }
    };

    if coalesced {
        state.proof_coalesced.fetch_add(1, Ordering::Relaxed);
        return match tokio::time::timeout(PROOF_TIMEOUT, rx).await {
            Ok(Ok(resp)) => {
                state.proofs_served.fetch_add(1, Ordering::Relaxed);
                format_proof_res(id, ledger_hash_hex, key_hex, map_type_str, resp)
            }
            Ok(Err(_)) => make_err("proof request cancelled".to_owned()),
            Err(_) => make_err("timed out waiting for peer proof response".to_owned()),
        };
    }

    // 3. Acquire per-IP inflight, global inflight, and global proof budget BEFORE registering
    //    as singleflight leader so a budget-rejected caller never registers and cancels followers.
    let Some(per_ip_permit) = state.try_acquire_per_ip_inflight(client_ip) else {
        state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
        return make_err("too many concurrent upstream proof requests from this IP".to_owned());
    };
    let Ok(global_permit) = Arc::clone(&state.inflight_upstream).try_acquire_owned() else {
        state.rate_limited_requests.fetch_add(1, Ordering::Relaxed);
        return make_err("relay busy; try again shortly".to_owned());
    };
    if !state.is_ip_allowlisted(client_ip) && !state.try_charge_global_proof_budget().await {
        return make_err("rate limit exceeded".to_owned());
    }

    let (leader_tx, mut leader_rx) = oneshot::channel();
    let (is_first, generation) = {
        let mut pending = state
            .pending_proofs
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let entry = pending.entry(proof_key).or_insert_with(|| {
            let gen_id = state.next_cookie.fetch_add(1, Ordering::Relaxed);
            (gen_id, Vec::new())
        });
        let first = entry.1.is_empty();
        let gen_id = entry.0;
        if let Some(t) = tx_opt.take() {
            entry.1.push(t);
        }
        if first {
            entry.1.push(leader_tx);
        }
        (first, gen_id)
    };

    if !is_first {
        drop(global_permit);
        drop(per_ip_permit);
        state.proof_coalesced.fetch_add(1, Ordering::Relaxed);
        return match tokio::time::timeout(PROOF_TIMEOUT, rx).await {
            Ok(Ok(resp)) => {
                state.proofs_served.fetch_add(1, Ordering::Relaxed);
                format_proof_res(id, ledger_hash_hex, key_hex, map_type_str, resp)
            }
            Ok(Err(_)) => make_err("proof request cancelled".to_owned()),
            Err(_) => make_err("timed out waiting for peer proof response".to_owned()),
        };
    }

    // Run upstream P2P dispatch + ProofInflightGuard in a detached task so a disconnecting
    // leader client never cancels coalesced followers or discards in-flight verified replies.
    let task_state = Arc::clone(state);
    tokio::spawn(async move {
        let _per_ip_permit = per_ip_permit;
        let _global_permit = global_permit;
        let state = &task_state;
        let mut inflight_guard = ProofInflightGuard {
            state: Arc::clone(state),
            proof_key,
            generation,
            cookie: None,
            active: true,
        };

        // 3. Request depths 0..=63 along `key` in a single 1-RTT packet with unpredictable cookie.
        let itype = match map_type {
            TMLedgerMapType::LmAccountState => TMLedgerInfoType::LiAsNode,
            TMLedgerMapType::LmTransaction => TMLedgerInfoType::LiTxNode,
        };
        let mut node_ids = Vec::with_capacity(64);
        for depth in 0u8..=63 {
            if let Ok(nid) = SHAMapNodeID::new(depth, *key.as_bytes()) {
                node_ids.push(nid.to_bytes());
            }
        }
        let cookie = {
            let mut guard = state
                .cookie_to_proof
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let mut c = state.next_unpredictable_cookie();
            while guard.contains_key(&c) {
                c = state.next_unpredictable_cookie();
            }
            guard.insert(
                c,
                CookieProofEntry {
                    proof_key,
                    generation,
                    queried_peers: HashMap::new(),
                    timed_out_peers: HashSet::new(),
                    fallback_pending: peers.len() > 1,
                    last_error_resp: None,
                    unverified_resp: None,
                },
            );
            c
        };
        inflight_guard.cookie = Some(cookie);

        let msg = PeerMessage::GetLedger(TMGetLedger {
            itype,
            ltype: Some(TMLedgerType::LtClosed),
            ledger_hash: Some(ledger_hash),
            ledger_seq: None,
            node_ids,
            request_cookie: Some(u64::from(cookie)),
            query_type: None,
            query_depth: Some(1),
        });

        let rr = state.proof_rr.fetch_add(1, Ordering::Relaxed);
        let local_indices: Vec<usize> = peers
            .iter()
            .enumerate()
            .filter_map(|(i, p)| is_local_peer_ip(p.addr.ip()).then_some(i))
            .collect();
        let (idx, secondary_idx, adaptive_first_ms, use_fast_hedge, dual_cast_now) =
            if !local_indices.is_empty() {
                (
                    local_indices[rr % local_indices.len()],
                    None,
                    PROOF_FIRST_TRY_TIMEOUT.as_millis() as u64,
                    false,
                    false,
                )
            } else {
                let pm = state.peer_model.lock().ok();
                let ctx = PeerContext {
                    overlay_rtt_ms: 120,
                    seq_lag: 0.0,
                    is_backfill: false,
                    stalled: false,
                };
                let mut ranked: Vec<(usize, f64)> = peers
                    .iter()
                    .enumerate()
                    .map(|(i, p)| (i, pm.as_ref().map_or(0.0, |m| m.score(p.id, ctx))))
                    .collect();
                ranked.sort_by(|a, b| b.1.total_cmp(&a.1));
                let best_i = ranked.first().map(|x| x.0).unwrap_or(0);
                let second_i = ranked.get(1).map(|x| x.0);
                let primary_rtt = pm
                    .as_ref()
                    .and_then(|m| m.peer_rtt_ms(peers[best_i].id))
                    .unwrap_or(100.0);
                let first_ms =
                    pm.as_ref()
                        .map_or(PROOF_FIRST_TRY_TIMEOUT.as_millis() as u64, |m| {
                            m.slot_timeout_ms(
                                peers[best_i].id,
                                PROOF_FIRST_TRY_TIMEOUT.as_millis() as u64,
                            )
                        });
                // If best peer is >40ms away (e.g. APAC/GCC), dual-cast to top-2 peers immediately (0ms hedge)
                let dual_now = second_i.is_some() && primary_rtt > 40.0;
                (
                    best_i,
                    second_i,
                    first_ms,
                    second_i.is_some() && !dual_now,
                    dual_now,
                )
            };
        let primary = peers[idx].id;

        let register_queried = |peer_id: PeerId| {
            if let Some(entry) = state
                .cookie_to_proof
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_mut(&cookie)
            {
                entry.queried_peers.insert(peer_id, Instant::now());
            }
        };
        let unregister_queried = |peer_id: PeerId| {
            if let Some(entry) = state
                .cookie_to_proof
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_mut(&cookie)
            {
                entry.queried_peers.remove(&peer_id);
            }
            peers::maybe_complete_failed_cookie(state, cookie);
        };

        let outcome: Result<TMProofPathResponse, String> = async {
            register_queried(primary);
            let primary_ok = state.overlay.send_to(primary, &msg).await.is_ok();
            if !primary_ok {
                unregister_queried(primary);
            }
            let mut secondary_queried: Option<PeerId> = None;
            if dual_cast_now {
                let sec_ok = if let Some(sec_i) = secondary_idx {
                    let sec_id = peers[sec_i].id;
                    register_queried(sec_id);
                    let ok = state.overlay.send_to(sec_id, &msg).await.is_ok();
                    if ok {
                        secondary_queried = Some(sec_id);
                    } else {
                        unregister_queried(sec_id);
                    }
                    ok
                } else {
                    false
                };
                if !primary_ok && !sec_ok {
                    return Err("failed to send proof request to peers".to_owned());
                }
            } else if !primary_ok {
                if let Some(sec_i) = secondary_idx {
                    let sec_id = peers[sec_i].id;
                    register_queried(sec_id);
                    if state.overlay.send_to(sec_id, &msg).await.is_err() {
                        unregister_queried(sec_id);
                        return Err("failed to send proof request to peers".to_owned());
                    }
                    secondary_queried = Some(sec_id);
                } else if peers.len() > 1 {
                    let fallback = peers[(idx + 1) % peers.len()].id;
                    register_queried(fallback);
                    if state.overlay.send_to(fallback, &msg).await.is_err() {
                        unregister_queried(fallback);
                        return Err("failed to send proof request to peers".to_owned());
                    }
                    secondary_queried = Some(fallback);
                } else {
                    return Err("failed to send proof request to peer".to_owned());
                }
            }

            // Speculative 60ms hedge to 2nd-best peer for non-local relays (cuts APAC/GCC tail RTT in half).
            let mut waited_ms: u64 = 0;
            if use_fast_hedge && adaptive_first_ms > PROOF_HEDGE_DELAY.as_millis() as u64 {
                match tokio::time::timeout(PROOF_HEDGE_DELAY, &mut leader_rx).await {
                    Ok(Ok(resp)) => return Ok(resp),
                    Ok(Err(_)) => return Err("proof request cancelled".to_owned()),
                    Err(_) => {
                        waited_ms = PROOF_HEDGE_DELAY.as_millis() as u64;
                        if let Some(sec_i) = secondary_idx {
                            let sec_id = peers[sec_i].id;
                            register_queried(sec_id);
                            if state.overlay.send_to(sec_id, &msg).await.is_ok() {
                                secondary_queried = Some(sec_id);
                            } else {
                                unregister_queried(sec_id);
                            }
                        }
                    }
                }
            }

            let first_wait = if peers.len() > 1 {
                Duration::from_millis(adaptive_first_ms.saturating_sub(waited_ms).max(40))
            } else {
                PROOF_TIMEOUT
            };

            match tokio::time::timeout(first_wait, &mut leader_rx).await {
                Ok(Ok(resp)) => return Ok(resp),
                Ok(Err(_)) => return Err("proof request cancelled".to_owned()),
                Err(_) if peers.len() > 1 => {
                    let (prim_still_silent, sec_still_silent) = {
                        let mut map = state
                            .cookie_to_proof
                            .lock()
                            .unwrap_or_else(|e| e.into_inner());
                        if let Some(entry) = map.get_mut(&cookie) {
                            let p = entry.queried_peers.contains_key(&primary)
                                && entry.timed_out_peers.insert(primary);
                            let s = secondary_queried.filter(|sec_id| {
                                entry.queried_peers.contains_key(sec_id)
                                    && entry.timed_out_peers.insert(*sec_id)
                            });
                            (p, s)
                        } else {
                            (false, None)
                        }
                    };
                    if let Ok(mut pm) = state.peer_model.lock() {
                        if prim_still_silent {
                            pm.record_timeout(primary, adaptive_first_ms);
                        }
                        if let Some(sec_id) = sec_still_silent {
                            pm.record_timeout(sec_id, first_wait.as_millis() as u64);
                        }
                    }
                    let fallback_targets: Vec<PeerId> = peers
                        .iter()
                        .enumerate()
                        .filter(|(i, p)| {
                            *i != idx
                                && Some(*i) != secondary_idx
                                && Some(p.id) != secondary_queried
                        })
                        .map(|(_, p)| p.id)
                        .collect();
                    if let Some(entry) = state
                        .cookie_to_proof
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get_mut(&cookie)
                    {
                        let now = Instant::now();
                        for &pid in &fallback_targets {
                            entry.queried_peers.insert(pid, now);
                        }
                        entry.fallback_pending = false;
                    }
                    for pid in fallback_targets {
                        if state.overlay.send_to(pid, &msg).await.is_err() {
                            unregister_queried(pid);
                        }
                    }
                    peers::maybe_complete_failed_cookie(state, cookie);
                }
                Err(_) => return Err("timed out waiting for peer proof response".to_owned()),
            }

            let remaining = PROOF_TIMEOUT.saturating_sub(PROOF_FIRST_TRY_TIMEOUT);
            match tokio::time::timeout(remaining, leader_rx).await {
                Ok(Ok(resp)) => Ok(resp),
                Ok(Err(_)) => Err("proof request cancelled".to_owned()),
                Err(_) => Err("timed out waiting for peer proof response".to_owned()),
            }
        }
        .await;

        match outcome {
            Ok(_) => {
                inflight_guard.active = false;
                drop(inflight_guard);
            }
            Err(err) => {
                drop(inflight_guard);
                if err != "proof request cancelled"
                    && !err.starts_with("failed to send proof request")
                {
                    state.put_neg_cached_proof(proof_key, err).await;
                }
            }
        }
    });

    match tokio::time::timeout(PROOF_TIMEOUT, rx).await {
        Ok(Ok(resp)) => {
            state.proofs_served.fetch_add(1, Ordering::Relaxed);
            format_proof_res(id, ledger_hash_hex, key_hex, map_type_str, resp)
        }
        Ok(Err(_)) => make_err("proof request cancelled".to_owned()),
        Err(_) => make_err("timed out waiting for peer proof response".to_owned()),
    }
}

/// Converts a `TMLedgerData(LiAsNode/LiTxNode)` reply into a `TMProofPathResponse` ordered from
/// terminal node (`path[0]`) to root (`path[last]`), matching `SHAMapProof::verify`.
pub(super) fn ledger_data_to_proof_response(
    proof_key: ProofKey,
    data: TMLedgerData,
) -> TMProofPathResponse {
    let (ledger_hash, key, map_type) = proof_key;
    if let Some(err) = data.error {
        return TMProofPathResponse {
            key,
            ledger_hash,
            map_type,
            ledger_header: None,
            path: Vec::new(),
            error: Some(err),
        };
    }

    let mut by_depth: Vec<(u8, Vec<u8>)> = Vec::with_capacity(data.nodes.len());
    for node in data.nodes {
        let Ok(decoded) = DecodedNode::from_wire_bytes(&node.nodedata) else {
            continue;
        };
        let nid = if let Some(raw_id) = node.id.as_deref().or(node.nodeid.as_deref()) {
            let Ok(nid) = SHAMapNodeID::from_bytes(raw_id) else {
                continue;
            };
            nid
        } else if let (Some(d), DecodedNode::Leaf { key: leaf_key, .. }) = (node.depth, &decoded) {
            let Ok(nid) = SHAMapNodeID::new(d.min(255) as u8, *leaf_key) else {
                continue;
            };
            nid
        } else {
            continue;
        };
        if !nid.is_prefix_of(key.as_bytes()) {
            continue;
        }
        if !by_depth.iter().any(|(d, _)| *d == nid.depth()) {
            by_depth.push((nid.depth(), node.nodedata));
        }
    }

    by_depth.sort_by_key(|a| std::cmp::Reverse(a.0));
    let path: Vec<Vec<u8>> = by_depth.into_iter().map(|(_, blob)| blob).collect();

    TMProofPathResponse {
        key,
        ledger_hash,
        map_type,
        ledger_header: None,
        path,
        error: None,
    }
}

fn verify_multisign_signers(
    tx_obj: &xrpl_codec::STObject,
    signers: &xrpl_codec::STArray,
) -> Result<(), String> {
    const MAX_MULTI_SIGNERS: usize = 32;
    match tx_obj.get_vl(&sf::SIGNING_PUB_KEY) {
        Some([]) => {}
        Some(_) => {
            return Err("multi-sign transaction must have empty SigningPubKey".to_owned());
        }
        None => {
            return Err("multi-sign transaction missing SigningPubKey".to_owned());
        }
    }
    if signers.is_empty() {
        return Err("multi-sign transaction has empty Signers array".to_owned());
    }
    if signers.len() > MAX_MULTI_SIGNERS {
        return Err(format!(
            "multi-sign transaction exceeds maximum of {MAX_MULTI_SIGNERS} signers"
        ));
    }
    let mut seen_signers = HashSet::with_capacity(signers.len());
    for (idx, (wrapper, signer)) in signers.iter().enumerate() {
        if *wrapper != sf::SIGNER {
            return Err(format!("Signers[{idx}] is not a Signer object"));
        }
        let Some(signer_acct) = signer.get_account(&sf::ACCOUNT) else {
            return Err(format!("Signers[{idx}] missing Account"));
        };
        if !seen_signers.insert(signer_acct) {
            return Err(format!(
                "duplicate signer account {} in Signers array",
                signer_acct.to_base58()
            ));
        }
        let Some(pk_bytes) = signer.get_vl(&sf::SIGNING_PUB_KEY) else {
            return Err(format!("Signers[{idx}] missing SigningPubKey"));
        };
        if pk_bytes.len() != 33 {
            return Err(format!(
                "Signers[{idx}] has invalid SigningPubKey length (expected 33 bytes)"
            ));
        }
        let Ok(pk) = xrpl_crypto::PublicKey::from_slice(pk_bytes) else {
            return Err(format!("Signers[{idx}] has invalid SigningPubKey"));
        };
        let Some(sig_bytes) = signer.get_vl(&sf::TXN_SIGNATURE) else {
            return Err(format!("Signers[{idx}] missing TxnSignature"));
        };
        if sig_bytes.is_empty() || sig_bytes.len() > 72 {
            return Err(format!("Signers[{idx}] has invalid TxnSignature length"));
        }
        match xrpl_codec::sign::verify_multisigner(tx_obj, &signer_acct, &pk, sig_bytes) {
            Ok(true) => {}
            Ok(false) | Err(_) => {
                return Err(format!("Signers[{idx}] has invalid transaction signature"));
            }
        }
    }
    Ok(())
}

fn format_proof_res(
    id: String,
    ledger_hash: String,
    key: String,
    map_type: String,
    resp: TMProofPathResponse,
) -> ServerMsg {
    ServerMsg::ProofRes {
        id,
        ledger_hash,
        key,
        map_type,
        ledger_header_hex: resp.ledger_header.map(hex::encode),
        path_hex: resp.path.into_iter().map(hex::encode).collect(),
        error: resp.error.map(|e| format!("{e:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_codec::{STAmount, STArray, STObject, TransactionType};
    use xrpl_crypto::{AccountId, KeyType, SecretKey};

    fn make_multisig_base(acct: AccountId) -> STObject {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, acct).unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(24).unwrap()).unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        tx.set_vl(sf::SIGNING_PUB_KEY, Vec::new()).unwrap();
        tx
    }

    fn mk_signer_entry(acct: AccountId, pk: &[u8], sig: &[u8]) -> STObject {
        let mut s = STObject::new();
        s.set_account(sf::ACCOUNT, acct).unwrap();
        s.set_vl(sf::SIGNING_PUB_KEY, pk.to_vec()).unwrap();
        s.set_vl(sf::TXN_SIGNATURE, sig.to_vec()).unwrap();
        s
    }

    #[test]
    fn verify_multisign_signers_rejects_forged_and_accepts_valid() {
        let sk1 = SecretKey::random();
        let pk1 = sk1.derive_public_key(KeyType::Ed25519).unwrap();
        let acct1 = AccountId::from_public_key(pk1.as_bytes());

        let sk2 = SecretKey::random();
        let pk2 = sk2.derive_public_key(KeyType::Secp256k1).unwrap();
        let acct2 = AccountId::from_public_key(pk2.as_bytes());

        let base = make_multisig_base(acct1);
        let sig1 = xrpl_codec::sign::multisign_transaction(&base, &acct1, &pk1, &sk1).unwrap();
        let sig2 = xrpl_codec::sign::multisign_transaction(&base, &acct2, &pk2, &sk2).unwrap();

        // Valid multi-sig (Ed25519 + Secp256k1) passes.
        let mut valid_signers = STArray::new();
        valid_signers
            .push(
                sf::SIGNER,
                mk_signer_entry(acct1, pk1.as_bytes(), sig1.as_bytes()),
            )
            .unwrap();
        valid_signers
            .push(
                sf::SIGNER,
                mk_signer_entry(acct2, pk2.as_bytes(), sig2.as_bytes()),
            )
            .unwrap();
        assert!(verify_multisign_signers(&base, &valid_signers).is_ok());

        // Dummy/forged signature bytes rejected.
        let mut forged_signers = STArray::new();
        forged_signers
            .push(
                sf::SIGNER,
                mk_signer_entry(acct1, pk1.as_bytes(), &[0xAA; 64]),
            )
            .unwrap();
        let err = verify_multisign_signers(&base, &forged_signers).unwrap_err();
        assert!(err.contains("invalid transaction signature"), "{err}");

        // Non-empty SigningPubKey rejected.
        let mut bad_pk_tx = base.clone();
        bad_pk_tx
            .set_vl(sf::SIGNING_PUB_KEY, pk1.as_bytes().to_vec())
            .unwrap();
        let err = verify_multisign_signers(&bad_pk_tx, &valid_signers).unwrap_err();
        assert!(err.contains("empty SigningPubKey"), "{err}");

        // Duplicate signer account rejected.
        let mut dup_signers = STArray::new();
        dup_signers
            .push(
                sf::SIGNER,
                mk_signer_entry(acct1, pk1.as_bytes(), sig1.as_bytes()),
            )
            .unwrap();
        dup_signers
            .push(
                sf::SIGNER,
                mk_signer_entry(acct1, pk1.as_bytes(), sig1.as_bytes()),
            )
            .unwrap();
        let err = verify_multisign_signers(&base, &dup_signers).unwrap_err();
        assert!(err.contains("duplicate signer"), "{err}");
    }

    #[tokio::test]
    async fn handle_submit_tx_rejects_non_canonical_order_and_extra_non_signing_fields() {
        let sk = SecretKey::random();
        let pk = sk.derive_public_key(KeyType::Ed25519).unwrap();
        let acct = AccountId::from_public_key(pk.as_bytes());
        let dst = AccountId::from_public_key(
            SecretKey::random()
                .derive_public_key(KeyType::Ed25519)
                .unwrap()
                .as_bytes(),
        );

        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, acct).unwrap();
        tx.set_account(sf::DESTINATION, dst).unwrap();
        tx.set_amount(sf::AMOUNT, STAmount::xrp(1_000_000).unwrap())
            .unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        tx.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
            .unwrap();
        xrpl_codec::sign::sign_transaction(&mut tx, &pk, &sk).unwrap();
        let sig_bytes = tx.get_vl(&sf::TXN_SIGNATURE).unwrap().to_vec();

        let (state, _rx) = crate::peers::tests::make_test_relay_state(vec![], 4).await;

        // (a) Non-canonical field order: serialize Sequence (type 2, field 4) before TransactionType (type 1, field 2).
        let canonical = xrpl_codec::serialize(&tx).unwrap();
        // First field in canonical Payment is TransactionType (header 0x12 + 2 bytes = 3 bytes),
        // second is Sequence (header 0x24 + 4 bytes = 5 bytes). Swapping them yields valid
        // non-canonical bytes that decode with strict=false but must fail strict deserialize.
        assert_eq!(canonical[0], 0x12);
        assert_eq!(canonical[3], 0x24);
        let mut swapped = Vec::with_capacity(canonical.len());
        swapped.extend_from_slice(&canonical[3..8]);
        swapped.extend_from_slice(&canonical[0..3]);
        swapped.extend_from_slice(&canonical[8..]);
        let res_non_canon = handle_submit_tx(&state, "nc".to_owned(), hex::encode(&swapped)).await;
        match res_non_canon {
            ServerMsg::SubmitRes {
                tx_hash,
                peers_sent,
                error,
                ..
            } => {
                assert!(tx_hash.is_none());
                assert_eq!(peers_sent, 0);
                let err = error.expect("expected error for non-canonical field order");
                assert!(
                    err.contains("invalid canonical XRPL transaction"),
                    "unexpected error: {err}"
                );
            }
            other => panic!("unexpected response: {other:?}"),
        }

        // (b) Canonically ordered tx with injected sf::MASTER_SIGNATURE (a kNotSigning field).
        let mut tx_with_master_sig = tx.clone();
        tx_with_master_sig
            .set_vl(sf::MASTER_SIGNATURE, vec![0xDE, 0xAD, 0xBE, 0xEF])
            .unwrap();
        let master_blob = hex::encode(xrpl_codec::serialize(&tx_with_master_sig).unwrap());
        let res_master = handle_submit_tx(&state, "ms".to_owned(), master_blob).await;
        match res_master {
            ServerMsg::SubmitRes {
                tx_hash,
                peers_sent,
                error,
                ..
            } => {
                assert!(tx_hash.is_none());
                assert_eq!(peers_sent, 0);
                let err = error.expect("expected error for MasterSignature");
                assert!(err.contains("MasterSignature"), "unexpected error: {err}");
            }
            other => panic!("unexpected response: {other:?}"),
        }

        // (c) Single-signed tx with extraneous sf::SIGNERS array.
        let mut tx_with_signers = tx.clone();
        let mut extra_signers = STArray::new();
        extra_signers
            .push(sf::SIGNER, mk_signer_entry(acct, pk.as_bytes(), &sig_bytes))
            .unwrap();
        tx_with_signers
            .set_array(sf::SIGNERS, extra_signers)
            .unwrap();
        let signers_blob = hex::encode(xrpl_codec::serialize(&tx_with_signers).unwrap());
        let res_signers = handle_submit_tx(&state, "sg".to_owned(), signers_blob).await;
        match res_signers {
            ServerMsg::SubmitRes {
                tx_hash,
                peers_sent,
                error,
                ..
            } => {
                assert!(tx_hash.is_none());
                assert_eq!(peers_sent, 0);
                let err = error.expect("expected error for Signers alongside TxnSignature");
                assert!(err.contains("Signers"), "unexpected error: {err}");
            }
            other => panic!("unexpected response: {other:?}"),
        }

        // (d) SponsorSignature without sf::SPONSOR must be rejected.
        let mut tx_sponsor_sig_only = tx.clone();
        tx_sponsor_sig_only
            .set_object(sf::SPONSOR_SIGNATURE, STObject::new())
            .unwrap();
        let sponsor_only_blob = hex::encode(xrpl_codec::serialize(&tx_sponsor_sig_only).unwrap());
        let res_sponsor_only =
            handle_submit_tx(&state, "sp-no".to_owned(), sponsor_only_blob).await;
        match res_sponsor_only {
            ServerMsg::SubmitRes {
                tx_hash,
                peers_sent,
                error,
                ..
            } => {
                assert!(tx_hash.is_none());
                assert_eq!(peers_sent, 0);
                let err = error.expect("expected error for SponsorSignature without Sponsor");
                assert!(err.contains("SponsorSignature"), "unexpected error: {err}");
            }
            other => panic!("unexpected response: {other:?}"),
        }

        // (e) Valid sponsored tx (sf::SPONSOR + sf::SPONSOR_SIGNATURE) must pass validation
        // and signature checks (reaching peer broadcast check).
        let sponsor_sk = SecretKey::random();
        let sponsor_pk = sponsor_sk.derive_public_key(KeyType::Ed25519).unwrap();
        let sponsor_acct = AccountId::from_public_key(sponsor_pk.as_bytes());
        let mut sponsor_sig_obj = STObject::new();
        sponsor_sig_obj
            .set_vl(sf::SIGNING_PUB_KEY, sponsor_pk.as_bytes().to_vec())
            .unwrap();
        let mut sponsored_tx = STObject::new();
        sponsored_tx
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        sponsored_tx.set_account(sf::ACCOUNT, acct).unwrap();
        sponsored_tx.set_account(sf::DESTINATION, dst).unwrap();
        sponsored_tx
            .set_amount(sf::AMOUNT, STAmount::xrp(1_000_000).unwrap())
            .unwrap();
        sponsored_tx
            .set_amount(sf::FEE, STAmount::xrp(12).unwrap())
            .unwrap();
        sponsored_tx.set_u32(sf::SEQUENCE, 2).unwrap();
        sponsored_tx.set_account(sf::SPONSOR, sponsor_acct).unwrap();
        sponsored_tx
            .set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
            .unwrap();
        xrpl_codec::sign::sign_transaction(&mut sponsored_tx, &pk, &sk).unwrap();
        sponsored_tx
            .set_object(sf::SPONSOR_SIGNATURE, sponsor_sig_obj)
            .unwrap();
        let sponsored_blob = hex::encode(xrpl_codec::serialize(&sponsored_tx).unwrap());
        let res_sponsored = handle_submit_tx(&state, "sp-ok".to_owned(), sponsored_blob).await;
        match res_sponsored {
            ServerMsg::SubmitRes {
                tx_hash,
                peers_sent,
                error,
                ..
            } => {
                assert!(tx_hash.is_none());
                assert_eq!(peers_sent, 0);
                let err = error.expect("expected no-peers error after passing validation");
                assert!(
                    err.contains("no connected XRPL peers"),
                    "valid sponsored tx should pass validation, got: {err}"
                );
            }
            other => panic!("unexpected response: {other:?}"),
        }
    }
}
