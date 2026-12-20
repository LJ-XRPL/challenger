//! Outbound peer connections, overlay dispatch and ledger header fanout.

use super::*;

pub(super) async fn run_peer_connector(state: Arc<AppState>) {
    let mut attempt: u64 = 0;
    let mut seed_peer_ids: HashSet<PeerId> = HashSet::new();
    loop {
        let current = state.overlay.peers().await;
        // Prune disconnected PeerIds from seed_peer_ids so seed tracking never goes stale.
        let live_ids: HashSet<PeerId> = current.iter().map(|p| p.id).collect();
        seed_peer_ids.retain(|id| live_ids.contains(id));
        let connected_seed_count = current
            .iter()
            .filter(|p| seed_peer_ids.contains(&p.id) || is_local_peer_ip(p.addr.ip()))
            .count();

        // If peer table is full but all configured seed hubs disconnected, free one non-seed slot.
        if current.len() >= state.config.max_peers
            && !state.config.peers.is_empty()
            && connected_seed_count == 0
        {
            if let Some(victim) = current
                .iter()
                .find(|p| !is_local_peer_ip(p.addr.ip()) && !seed_peer_ids.contains(&p.id))
            {
                let _ = state.overlay.disconnect(victim.id).await;
                if let Ok(mut pm) = state.peer_model.lock() {
                    pm.remove_peer(victim.id);
                }
            }
        }

        let current = state.overlay.peers().await;
        if current.len() < state.config.max_peers {
            // 1. Dial configured seed hubs if needed (always ensure seed hubs stay connected).
            if current.len() < state.config.peers.len().min(state.config.max_peers)
                || (!state.config.peers.is_empty() && connected_seed_count == 0)
            {
                for target in &state.config.peers {
                    let connected_addrs: HashSet<SocketAddr> = state
                        .overlay
                        .peers()
                        .await
                        .into_iter()
                        .map(|p| p.addr)
                        .collect();
                    match lookup_host(target).await {
                        Ok(addrs) => {
                            for addr in addrs {
                                if connected_addrs.contains(&addr) {
                                    continue;
                                }
                                info!(target = %target, addr = %addr, "dialing XRPL hub");
                                let dial_t0 = Instant::now();
                                match state
                                    .overlay
                                    .connect_with_mode(addr, TransportMode::Tls)
                                    .await
                                {
                                    Ok(peer_id) => {
                                        seed_peer_ids.insert(peer_id);
                                        let connect_ms = dial_t0.elapsed().as_millis() as u64;
                                        if let Ok(mut pm) = state.peer_model.lock() {
                                            pm.observe_connect_rtt(peer_id, connect_ms);
                                        }
                                        info!(peer_id = %peer_id, addr = %addr, connect_ms, "connected to XRPL hub");
                                        break;
                                    }
                                    Err(e) => {
                                        warn!(target = %target, addr = %addr, error = %e, "hub dial failed");
                                    }
                                }
                            }
                        }
                        Err(e) => warn!(target = %target, error = %e, "DNS lookup failed"),
                    }
                }
            }

            // 2. Top up remaining slots from mtENDPOINTS-discovered public peers with
            //    per-IP (max 1) and per-/24 (/48 IPv6) subnet (max 2) diversity caps.
            while state.overlay.peers().await.len() < state.config.max_peers {
                let next_addr = { state.discovered_peers.lock().await.pop_front() };
                let Some(addr) = next_addr else {
                    break;
                };
                let target_ip = addr.ip().to_canonical();
                let target_subnet = peer_subnet_key(target_ip);
                let live_peers = state.overlay.peers().await;
                let already_same_ip = live_peers
                    .iter()
                    .any(|p| p.addr.ip().to_canonical() == target_ip);
                let same_subnet_count = live_peers
                    .iter()
                    .filter(|p| peer_subnet_key(p.addr.ip()) == target_subnet)
                    .count();
                if already_same_ip || same_subnet_count >= 2 {
                    continue;
                }
                debug!(addr = %addr, "dialing discovered XRPL peer");
                let dial_t0 = Instant::now();
                match state
                    .overlay
                    .connect_with_mode(addr, TransportMode::Tls)
                    .await
                {
                    Ok(peer_id) => {
                        let connect_ms = dial_t0.elapsed().as_millis() as u64;
                        if let Ok(mut pm) = state.peer_model.lock() {
                            pm.observe_connect_rtt(peer_id, connect_ms);
                        }
                        info!(peer_id = %peer_id, addr = %addr, connect_ms, "connected to discovered peer");
                    }
                    Err(e) => {
                        debug!(addr = %addr, error = %e, "discovered peer dial failed");
                    }
                }
            }
        } else {
            // Regional convergence: when peer slots are full and fresher discovered peers exist,
            // evict the single worst toxic or high-RTT (>110ms) non-local, non-seed peer so the
            // next cycle dials a potentially closer regional XRPL peer without risking seed eclipse.
            let has_candidates = !state.discovered_peers.lock().await.is_empty();
            if has_candidates && current.len() >= 4 {
                let candidate = state.peer_model.lock().ok().and_then(|pm| {
                    pm.worst_eviction_candidate(&current, 110.0, |p| {
                        is_local_peer_ip(p.addr.ip()) || seed_peer_ids.contains(&p.id)
                    })
                });
                if let Some((worst_id, rtt_ms)) = candidate {
                    info!(peer_id = %worst_id, rtt_ms = rtt_ms.round() as u64, "evicting slow/toxic peer to seek lower-RTT regional peer");
                    let _ = state.overlay.disconnect(worst_id).await;
                    if let Ok(mut pm) = state.peer_model.lock() {
                        pm.remove_peer(worst_id);
                    }
                }
            }
        }
        attempt += 1;
        let cur_peers = state.overlay.peers().await;
        let sleep_secs = if cur_peers.is_empty() {
            (attempt * 2).min(15)
        } else {
            attempt = 0;
            // Churn faster (every 8s) until at least 4 connected peers are <80ms regional peers.
            let fast_n = state
                .peer_model
                .lock()
                .ok()
                .map_or(0, |pm| pm.fast_peer_count(&cur_peers, 80.0));
            if fast_n < 4 {
                8
            } else {
                20
            }
        };
        tokio::time::sleep(Duration::from_secs(sleep_secs)).await;
    }
}

fn check_proof_response_bounds(resp: &TMProofPathResponse) -> bool {
    if resp.path.len() > MAX_PROOF_NODES {
        return false;
    }
    let total_bytes = resp
        .ledger_header
        .as_ref()
        .map_or(0, Vec::len)
        .saturating_add(resp.path.iter().map(Vec::len).sum::<usize>());
    total_bytes <= MAX_PROOF_BYTES
}

async fn verify_proof_for_cache(state: &AppState, resp: &TMProofPathResponse) -> Option<bool> {
    let ev = state.edge_verifier.read().await;
    let lh = resp.ledger_hash.as_bytes();
    if !ev.is_quorum_validated(lh) {
        return None;
    }
    let res = match resp.map_type {
        TMLedgerMapType::LmAccountState => ev
            .verify_state_proof_bytes(
                lh,
                resp.ledger_header.as_deref(),
                resp.key.as_bytes(),
                &resp.path,
            )
            .map(|_| ()),
        TMLedgerMapType::LmTransaction => ev
            .verify_tx_proof_bytes(
                lh,
                resp.ledger_header.as_deref(),
                resp.key.as_bytes(),
                &resp.path,
            )
            .map(|_| ()),
    };
    match res {
        Ok(_) => Some(true),
        // Missing header (in-flight LiBase) is not a corrupt peer proof.
        Err(xrpl_light_core::LightError::NotReady(_)) => None,
        Err(_) => Some(false),
    }
}

pub(super) async fn run_overlay_loop(
    state: Arc<AppState>,
    mut event_rx: xrpl_overlay::OverlayEventReceiver,
) {
    let mut seen_validations: VecDeque<Hash256> = VecDeque::with_capacity(DEDUP_CAPACITY);
    let mut seen_set: HashSet<Hash256> = HashSet::with_capacity(DEDUP_CAPACITY);
    let mut requested_headers: HashMap<Hash256, Instant> = HashMap::new();
    let mut received_headers: VecDeque<Hash256> = VecDeque::with_capacity(256);
    let mut received_header_set: HashSet<Hash256> = HashSet::with_capacity(256);
    // Dedicated replay-suppression set for already-broadcast quorum-validated headers so
    // unvalidated/pre-quorum header traffic can never evict validated replay history.
    let mut quorum_broadcast_headers: VecDeque<Hash256> = VecDeque::with_capacity(512);
    let mut quorum_broadcast_set: HashSet<Hash256> = HashSet::with_capacity(512);
    let mut quorum_retried_headers: VecDeque<Hash256> = VecDeque::with_capacity(256);
    let mut quorum_retried_set: HashSet<Hash256> = HashSet::with_capacity(256);
    let mut unvalidated_header_frames: HashMap<Hash256, (u32, Arc<Vec<u8>>)> = HashMap::new();
    let mut unvalidated_header_order: VecDeque<Hash256> = VecDeque::new();
    let mut header_peer_cursor: usize = 0;
    let mut endpoints_budget: HashMap<PeerId, (Instant, usize)> = HashMap::new();
    let mut status_header_per_peer: HashMap<PeerId, (Instant, usize)> = HashMap::new();
    let mut status_header_global: (Instant, usize) = (Instant::now(), 0);
    let mut local_hub_peers: HashSet<PeerId> = HashSet::new();

    while let Some(event) = event_rx.recv().await {
        match event {
            OverlayEvent::PeerConnected(info) => {
                if is_local_peer_ip(info.addr.ip()) {
                    local_hub_peers.insert(info.id);
                }
                info!(peer_id = %info.id, addr = %info.addr, ua = ?info.user_agent, "peer active");
                broadcast_peer_list(&state).await;
                if let Some(hash) = info.closed_ledger {
                    if should_request_header(&mut requested_headers, hash) {
                        request_ledger_header(&state.overlay, info.id, hash).await;
                    }
                }
            }
            OverlayEvent::PeerDisconnected {
                peer_id, reason, ..
            } => {
                endpoints_budget.remove(&peer_id);
                status_header_per_peer.remove(&peer_id);
                local_hub_peers.remove(&peer_id);
                if let Ok(mut pm) = state.peer_model.lock() {
                    pm.remove_peer(peer_id);
                }
                warn!(peer_id = %peer_id, reason = %reason, "peer disconnected");
                broadcast_peer_list(&state).await;
            }
            OverlayEvent::Message {
                peer_id, message, ..
            } => match message {
                PeerMessage::ProposeSet(prop) => {
                    if prop.node_pub_key.len() <= u8::MAX as usize
                        && prop.signature.len() <= u16::MAX as usize
                    {
                        let total_len = 75 + prop.node_pub_key.len() + prop.signature.len();
                        if total_len > 1024 {
                            continue;
                        }
                        let mut payload = Vec::with_capacity(total_len);
                        payload.extend_from_slice(&prop.propose_seq.to_be_bytes());
                        payload.extend_from_slice(&prop.close_time.to_be_bytes());
                        payload.extend_from_slice(prop.previous_ledger.as_bytes());
                        payload.extend_from_slice(prop.current_tx_hash.as_bytes());
                        payload.push(prop.node_pub_key.len() as u8);
                        payload.extend_from_slice(&prop.node_pub_key);
                        payload.extend_from_slice(&(prop.signature.len() as u16).to_be_bytes());
                        payload.extend_from_slice(&prop.signature);
                        let dedup_key = Hash256(xrpl_crypto::sha512_half(&payload));
                        if seen_set.insert(dedup_key) {
                            if seen_validations.len() >= DEDUP_CAPACITY {
                                if let Some(old) = seen_validations.pop_front() {
                                    seen_set.remove(&old);
                                }
                            }
                            seen_validations.push_back(dedup_key);
                            let allow_prop = {
                                let mut ev = state.edge_verifier.write().await;
                                if ev.unl_count() == 0 {
                                    false
                                } else {
                                    match ev.verify_proposal_bytes(&payload) {
                                        Ok(r) => r.valid_sig && r.in_unl,
                                        Err(_) => false,
                                    }
                                }
                            };
                            if !allow_prop {
                                state.non_unl_filtered.fetch_add(1, Ordering::Relaxed);
                            } else {
                                state.proposals_relayed.fetch_add(1, Ordering::Relaxed);
                                let _ = state.broadcast_tx.send(BroadcastItem::Proposal(
                                    pack_binary_frame(0x04, &payload),
                                ));
                            }
                        }
                    }
                }
                PeerMessage::Validation(val) => {
                    if val.validation.len() > 2048 {
                        state.non_unl_filtered.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let key = val.key();
                    if seen_set.insert(key) {
                        if seen_validations.len() >= DEDUP_CAPACITY {
                            if let Some(old) = seen_validations.pop_front() {
                                seen_set.remove(&old);
                            }
                        }
                        seen_validations.push_back(key);

                        let verdict = {
                            let mut ev = state.edge_verifier.write().await;
                            if ev.unl_count() == 0 {
                                None
                            } else {
                                match ev.verify_validation_bytes(&val.validation) {
                                    Ok(r) if r.valid_sig && r.on_unl => {
                                        let is_surplus = r.quorum_required > 0
                                            && r.quorum_count > r.quorum_required + 2;
                                        let verified_hdr_seq = if r.quorum_met {
                                            let mut lh_arr = [0u8; 32];
                                            if hex::decode_to_slice(&r.ledger_hash, &mut lh_arr)
                                                .is_ok()
                                            {
                                                ev.header_by_hash(&lh_arr)
                                                    .map(|h| h.ledger_seq)
                                                    .or_else(|| {
                                                        ev.latest_quorum_tip()
                                                            .filter(|(h, seq)| {
                                                                *h == lh_arr && *seq > 0
                                                            })
                                                            .map(|(_, seq)| seq)
                                                    })
                                            } else {
                                                None
                                            }
                                        } else {
                                            None
                                        };
                                        Some((
                                            r.ledger_hash,
                                            r.signing_key,
                                            r.quorum_met,
                                            is_surplus,
                                            verified_hdr_seq,
                                        ))
                                    }
                                    _ => None,
                                }
                            }
                        };

                        let Some((lh_hex, signing_key_hex, quorum_met, surplus, verified_hdr_seq)) =
                            verdict
                        else {
                            state.non_unl_filtered.fetch_add(1, Ordering::Relaxed);
                            continue;
                        };

                        let mut lh_bytes = [0u8; 32];
                        if hex::decode_to_slice(&lh_hex, &mut lh_bytes).is_err() {
                            continue;
                        }
                        let lh = Hash256(lh_bytes);

                        if quorum_met {
                            if let Some((seq, hdr_frame)) = unvalidated_header_frames.remove(&lh) {
                                let _ = state
                                    .broadcast_tx
                                    .send(BroadcastItem::HeaderOrManifest(Arc::clone(&hdr_frame)));
                                if quorum_broadcast_set.insert(lh) {
                                    if quorum_broadcast_headers.len() >= 512 {
                                        if let Some(old) = quorum_broadcast_headers.pop_front() {
                                            quorum_broadcast_set.remove(&old);
                                        }
                                    }
                                    quorum_broadcast_headers.push_back(lh);
                                }
                                state.record_quorum_header(lh, seq, hdr_frame).await;
                            } else if let Some(seq) = verified_hdr_seq {
                                state
                                    .latest_ledger_seq
                                    .fetch_max(u64::from(seq), Ordering::Relaxed);
                            }
                        }

                        if !quorum_broadcast_set.contains(&lh) && !received_header_set.contains(&lh)
                        {
                            if quorum_met && quorum_retried_set.insert(lh) {
                                if quorum_retried_headers.len() >= 256 {
                                    if let Some(old) = quorum_retried_headers.pop_front() {
                                        quorum_retried_set.remove(&old);
                                    }
                                }
                                quorum_retried_headers.push_back(lh);
                                requested_headers.insert(lh, Instant::now());
                                request_ledger_header_fanout(
                                    &state,
                                    peer_id,
                                    lh,
                                    &mut header_peer_cursor,
                                    6,
                                )
                                .await;
                                // If the header is still missing 500ms after quorum, fan out to
                                // all connected peers so no single slow/silent peer slice can
                                // drop a validated ledger header.
                                let retry_state = Arc::clone(&state);
                                tokio::spawn(async move {
                                    tokio::time::sleep(Duration::from_millis(500)).await;
                                    let missing = retry_state
                                        .edge_verifier
                                        .read()
                                        .await
                                        .header_by_hash(lh.as_bytes())
                                        .is_none();
                                    if missing {
                                        let peers = retry_state.overlay.peers().await;
                                        for p in peers {
                                            request_ledger_header(&retry_state.overlay, p.id, lh)
                                                .await;
                                        }
                                    }
                                });
                            } else if should_request_header(&mut requested_headers, lh) {
                                request_ledger_header_fanout(
                                    &state,
                                    peer_id,
                                    lh,
                                    &mut header_peer_cursor,
                                    4,
                                )
                                .await;
                            }
                        }

                        state.validations_relayed.fetch_add(1, Ordering::Relaxed);
                        let frame = pack_binary_frame(BIN_TAG_VALIDATION, &val.validation);
                        state
                            .record_validation(lh, signing_key_hex, Arc::clone(&frame))
                            .await;
                        let _ = state.broadcast_tx.send(BroadcastItem::Validation {
                            bytes: frame,
                            surplus,
                        });
                    }
                }
                PeerMessage::Manifests(manifests) => {
                    let mut accepted_frames = Vec::new();
                    let mut rejected_count = 0u64;
                    {
                        let mut ev = state.edge_verifier.write().await;
                        for m in manifests.list.into_iter().take(32) {
                            if ev.ingest_manifest_bytes(&m.stobject) {
                                accepted_frames
                                    .push(pack_binary_frame(BIN_TAG_MANIFEST, &m.stobject));
                            } else {
                                rejected_count += 1;
                            }
                        }
                        if !accepted_frames.is_empty() {
                            state
                                .overlay
                                .set_trusted_signers(Some(ev.trusted_signer_keys()));
                        }
                    }
                    if rejected_count > 0 {
                        state
                            .non_unl_filtered
                            .fetch_add(rejected_count, Ordering::Relaxed);
                    }
                    for frame in accepted_frames {
                        let _ = state
                            .broadcast_tx
                            .send(BroadcastItem::HeaderOrManifest(frame));
                    }
                }
                PeerMessage::Endpoints(eps) => {
                    const MAX_ENDPOINTS_PER_PEER_PER_MIN: usize = 16;
                    let now = Instant::now();
                    let entry = endpoints_budget.entry(peer_id).or_insert((now, 0));
                    if now.duration_since(entry.0) >= Duration::from_secs(60) {
                        *entry = (now, 0);
                    }
                    for ep in eps.endpoints_v2 {
                        if entry.1 >= MAX_ENDPOINTS_PER_PEER_PER_MIN {
                            break;
                        }
                        // Charge per-peer budget before parsing so malformed entries cannot bypass it.
                        entry.1 += 1;
                        if let Ok(addr) = ep.endpoint.parse::<SocketAddr>() {
                            state.add_discovered_peer(addr).await;
                        }
                    }
                }
                PeerMessage::LedgerData(data) => {
                    if data.info_type == TMLedgerInfoType::LiBase {
                        if let Some(first) = data.nodes.first() {
                            if let Some((header, raw_118)) = extract_header(&first.nodedata) {
                                let hash = Hash256(header.hash);
                                // Drop duplicate or unsolicited LiBase headers so peers cannot
                                // replay quorum-validated headers onto broadcast_tx or evict
                                // legitimate pre-quorum headers.
                                if quorum_broadcast_set.contains(&hash)
                                    || received_header_set.contains(&hash)
                                {
                                    requested_headers.remove(&hash);
                                    continue;
                                }
                                let was_requested = requested_headers.remove(&hash).is_some()
                                    || quorum_retried_set.contains(&hash);
                                if !was_requested {
                                    continue;
                                }
                                let hdr_verdict = state
                                    .edge_verifier
                                    .write()
                                    .await
                                    .verify_ledger_header_bytes(raw_118);
                                let Ok(hr) = hdr_verdict else {
                                    continue;
                                };
                                if received_header_set.insert(hash) {
                                    if received_headers.len() >= 256 {
                                        if let Some(old) = received_headers.pop_front() {
                                            received_header_set.remove(&old);
                                        }
                                    }
                                    received_headers.push_back(hash);
                                }
                                let frame = pack_binary_frame(BIN_TAG_LEDGER_HEADER, raw_118);
                                if hr.quorum_validated {
                                    unvalidated_header_frames.remove(&hash);
                                    if quorum_broadcast_set.insert(hash) {
                                        if quorum_broadcast_headers.len() >= 512 {
                                            if let Some(old) = quorum_broadcast_headers.pop_front()
                                            {
                                                quorum_broadcast_set.remove(&old);
                                            }
                                        }
                                        quorum_broadcast_headers.push_back(hash);
                                        let _ = state.broadcast_tx.send(
                                            BroadcastItem::HeaderOrManifest(Arc::clone(&frame)),
                                        );
                                        state
                                            .record_quorum_header(hash, header.ledger_seq, frame)
                                            .await;
                                    }
                                } else {
                                    if unvalidated_header_order.len() >= 128 {
                                        unvalidated_header_order
                                            .retain(|h| unvalidated_header_frames.contains_key(h));
                                    }
                                    while unvalidated_header_frames.len() >= 64 {
                                        let Some(old) = unvalidated_header_order.pop_front() else {
                                            unvalidated_header_frames.clear();
                                            break;
                                        };
                                        unvalidated_header_frames.remove(&old);
                                        received_header_set.remove(&old);
                                    }
                                    if unvalidated_header_frames
                                        .insert(hash, (header.ledger_seq, frame))
                                        .is_none()
                                    {
                                        unvalidated_header_order.push_back(hash);
                                    }
                                }
                            }
                        }
                    } else if matches!(
                        data.info_type,
                        TMLedgerInfoType::LiAsNode | TMLedgerInfoType::LiTxNode
                    ) {
                        if data.nodes.len() > MAX_LEDGER_DATA_NODES {
                            continue;
                        }
                        let raw_bytes: usize = data.nodes.iter().map(|n| n.nodedata.len()).sum();
                        if raw_bytes > MAX_LEDGER_DATA_BYTES {
                            continue;
                        }
                        if let Some(cookie64) = data.request_cookie {
                            let cookie = cookie64;
                            if u64::from(cookie) != u64::from(cookie64) {
                                continue;
                            }
                            let entry = state
                                .cookie_to_proof
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .get(&cookie)
                                .copied();
                            if let Some((proof_key, has_fallback, sent_at)) = entry {
                                let expected_info_type = match proof_key.2 {
                                    TMLedgerMapType::LmAccountState => TMLedgerInfoType::LiAsNode,
                                    TMLedgerMapType::LmTransaction => TMLedgerInfoType::LiTxNode,
                                };
                                if data.info_type != expected_info_type
                                    || data.ledger_hash != proof_key.0
                                {
                                    continue;
                                }
                                if !state
                                    .pending_proofs
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .contains_key(&proof_key)
                                {
                                    state
                                        .cookie_to_proof
                                        .lock()
                                        .unwrap_or_else(|e| e.into_inner())
                                        .remove(&cookie);
                                    continue;
                                }
                                let mut resp = ledger_data_to_proof_response(proof_key, data);
                                if resp.ledger_header.is_none() {
                                    resp.ledger_header =
                                        state.get_cached_header_raw(&proof_key.0).await;
                                }
                                if !check_proof_response_bounds(&resp) {
                                    continue;
                                }
                                let has_proof_payload =
                                    resp.error.is_none() && !resp.path.is_empty();
                                let cache_verdict = if has_proof_payload {
                                    verify_proof_for_cache(&state, &resp).await
                                } else {
                                    None
                                };
                                let is_corrupt = has_proof_payload && cache_verdict == Some(false);
                                // Always penalize genuinely corrupt proof payloads BEFORE the
                                // fallback continue, while preserving the shared cookie so
                                // hedged/fallback peers can still fulfill the request.
                                if is_corrupt {
                                    if let Ok(mut pm) = state.peer_model.lock() {
                                        pm.record_reply(
                                            peer_id,
                                            sent_at.elapsed().as_millis() as u64,
                                            false,
                                            true,
                                        );
                                    }
                                    continue;
                                }
                                let is_usable = has_proof_payload;
                                if !is_usable && has_fallback {
                                    continue;
                                }
                                state
                                    .cookie_to_proof
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&cookie);
                                if let Ok(mut pm) = state.peer_model.lock() {
                                    pm.record_reply(
                                        peer_id,
                                        sent_at.elapsed().as_millis() as u64,
                                        is_usable,
                                        false,
                                    );
                                }
                                if is_usable && cache_verdict == Some(true) {
                                    state.put_cached_proof(proof_key, resp.clone()).await;
                                }
                                if let Some((_, waiters)) = state
                                    .pending_proofs
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner())
                                    .remove(&proof_key)
                                {
                                    for tx in waiters {
                                        let _ = tx.send(resp.clone());
                                    }
                                }
                            }
                        }
                    }
                }
                PeerMessage::StatusChange(st) => {
                    // Only allow unauthenticated StatusChange to pre-fetch LiBase headers from
                    // local trusted hubs (O(1) HashSet lookup, zero locks/allocations).
                    if local_hub_peers.contains(&peer_id) {
                        if let Some(lh) = st.ledger_hash {
                            const STATUS_WINDOW: Duration = Duration::from_secs(4);
                            const MAX_PER_PEER_PER_WINDOW: usize = 4;
                            const MAX_GLOBAL_PER_WINDOW: usize = 16;
                            if !quorum_broadcast_set.contains(&lh)
                                && !received_header_set.contains(&lh)
                            {
                                let now = Instant::now();
                                if now.duration_since(status_header_global.0) >= STATUS_WINDOW {
                                    status_header_global = (now, 0);
                                }
                                let peer_entry =
                                    status_header_per_peer.entry(peer_id).or_insert((now, 0));
                                if now.duration_since(peer_entry.0) >= STATUS_WINDOW {
                                    *peer_entry = (now, 0);
                                }
                                if peer_entry.1 < MAX_PER_PEER_PER_WINDOW
                                    && status_header_global.1 < MAX_GLOBAL_PER_WINDOW
                                    && should_request_header(&mut requested_headers, lh)
                                {
                                    peer_entry.1 += 1;
                                    status_header_global.1 += 1;
                                    request_ledger_header_fanout(
                                        &state,
                                        peer_id,
                                        lh,
                                        &mut header_peer_cursor,
                                        4,
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                }
                _ => {}
            },
        }
    }
}

fn extract_header(raw: &[u8]) -> Option<(LedgerHeader, &[u8])> {
    if raw.len() == LEDGER_HEADER_RAW_LEN {
        let hdr = LedgerHeader::decode_raw(raw, false).ok()?;
        Some((hdr, raw))
    } else if raw.len() == LEDGER_HEADER_HASHED_LEN {
        let hdr = LedgerHeader::decode_raw(raw, true).ok()?;
        Some((hdr, &raw[..LEDGER_HEADER_RAW_LEN]))
    } else {
        None
    }
}

fn select_header_fanout_targets(
    peers: &[(PeerId, IpAddr)],
    preferred: PeerId,
    peer_rtts: &HashMap<PeerId, f64>,
    cursor: &mut usize,
    fanout: usize,
) -> Vec<PeerId> {
    if peers.is_empty() {
        return vec![preferred];
    }
    let cap = fanout.max(1).min(peers.len());
    let mut targets: Vec<PeerId> = Vec::with_capacity(cap);

    // 1. Always prioritize co-located local hub peers first.
    for &(id, ip) in peers {
        if is_local_peer_ip(ip) && !targets.contains(&id) {
            targets.push(id);
            if targets.len() >= cap {
                return targets;
            }
        }
    }

    // 2. Always include the peer that actually announced this ledger (if still connected).
    if peers.iter().any(|&(id, _)| id == preferred) && !targets.contains(&preferred) {
        targets.push(preferred);
        if targets.len() >= cap {
            return targets;
        }
    }

    // 3. Fill remaining slots from the remaining peers ordered by lowest observed RTT,
    // advancing the cursor by `cap` so retries probe distinct peers rather than overlapping
    // the same slow/unresponsive slice.
    let mut remaining: Vec<(PeerId, f64)> = peers
        .iter()
        .filter(|&&(id, _)| !targets.contains(&id))
        .map(|&(id, _)| (id, peer_rtts.get(&id).copied().unwrap_or(200.0)))
        .collect();
    remaining.sort_by(|a, b| a.1.total_cmp(&b.1));

    if !remaining.is_empty() {
        let len = remaining.len();
        let start = *cursor % len;
        *cursor = cursor.wrapping_add(cap);
        for i in 0..len {
            let id = remaining[(start + i) % len].0;
            targets.push(id);
            if targets.len() >= cap {
                break;
            }
        }
    }
    targets
}

async fn request_ledger_header_fanout(
    state: &Arc<AppState>,
    preferred: PeerId,
    ledger_hash: Hash256,
    cursor: &mut usize,
    fanout: usize,
) {
    let peers = state.overlay.peers().await;
    let peer_addrs: Vec<(PeerId, IpAddr)> = peers.iter().map(|p| (p.id, p.addr.ip())).collect();
    let peer_rtts: HashMap<PeerId, f64> = state
        .peer_model
        .lock()
        .map(|pm| {
            peers
                .iter()
                .filter_map(|p| pm.peer_rtt_ms(p.id).map(|rtt| (p.id, rtt)))
                .collect()
        })
        .unwrap_or_default();
    let targets = select_header_fanout_targets(&peer_addrs, preferred, &peer_rtts, cursor, fanout);
    for peer_id in targets {
        request_ledger_header(&state.overlay, peer_id, ledger_hash).await;
    }
}

async fn request_ledger_header(overlay: &OverlayHandle, peer_id: PeerId, ledger_hash: Hash256) {
    let req = TMGetLedger {
        itype: TMLedgerInfoType::LiBase,
        ltype: Some(TMLedgerType::LtClosed),
        ledger_hash: Some(ledger_hash),
        ledger_seq: None,
        node_ids: Vec::new(),
        request_cookie: None,
        query_type: None,
        query_depth: None,
    };
    if let Err(e) = overlay.request_ledger(peer_id, req).await {
        debug!(peer_id = %peer_id, error = %e, "failed to request ledger header");
    }
}

async fn broadcast_peer_list(state: &Arc<AppState>) {
    let peers = state.overlay.peers().await;
    let endpoints = peers.iter().map(|p| p.addr.to_string()).collect();
    let msg = ServerMsg::Peers {
        count: peers.len(),
        endpoints,
    };
    if let Ok(json) = serde_json::to_string(&msg) {
        let _ = state.broadcast_tx.send(BroadcastItem::Text {
            text: Arc::new(json),
            skip_in_compact: true,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn select_header_fanout_prioritizes_local_preferred_and_low_rtt() {
        let peers = vec![
            (PeerId(1), "34.218.224.88".parse().unwrap()),
            (PeerId(2), "172.18.0.4".parse().unwrap()), // local hub
            (PeerId(3), "52.43.120.104".parse().unwrap()),
            (PeerId(4), "15.204.104.198".parse().unwrap()),
            (PeerId(5), "46.4.100.69".parse().unwrap()),
            (PeerId(6), "81.56.168.155".parse().unwrap()),
        ];
        let mut rtts = HashMap::new();
        rtts.insert(PeerId(1), 150.0);
        rtts.insert(PeerId(3), 12.0);
        rtts.insert(PeerId(4), 25.0);
        rtts.insert(PeerId(5), 80.0);
        rtts.insert(PeerId(6), 300.0);

        let mut cursor = 0;
        let first = select_header_fanout_targets(&peers, PeerId(6), &rtts, &mut cursor, 4);
        // Local hub first, then preferred announcing peer, then lowest-RTT remaining peers.
        assert_eq!(first, vec![PeerId(2), PeerId(6), PeerId(3), PeerId(4)]);
        // Next call with a different preferred peer rotates past the previously probed slice.
        let second = select_header_fanout_targets(&peers, PeerId(6), &rtts, &mut cursor, 4);
        assert_eq!(second[0], PeerId(2));
        assert_eq!(second[1], PeerId(6));
        assert_eq!(second.len(), 4);
    }

    #[test]
    fn proof_response_bounds_reject_oversized_or_deep_payloads() {
        let ok_resp = TMProofPathResponse {
            key: Hash256([0u8; 32]),
            ledger_hash: Hash256([0u8; 32]),
            map_type: TMLedgerMapType::LmAccountState,
            ledger_header: Some(vec![0u8; 118]),
            path: vec![vec![0u8; 513]; 10],
            error: None,
        };
        assert!(check_proof_response_bounds(&ok_resp));

        let too_many_nodes = TMProofPathResponse {
            path: vec![vec![0u8; 16]; 65],
            ..ok_resp.clone()
        };
        assert!(!check_proof_response_bounds(&too_many_nodes));

        let too_many_bytes = TMProofPathResponse {
            path: vec![vec![0u8; 4096]; 33],
            ..ok_resp
        };
        assert!(!check_proof_response_bounds(&too_many_bytes));
    }
}
