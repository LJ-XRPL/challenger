//! Outbound peer connections, overlay dispatch and ledger header fanout.

use super::*;

const DISCOVERED_MAX_DIALS_PER_CYCLE: usize = 3;
const DISCOVERED_DIAL_CONCURRENCY: usize = 2;
const DISCOVERED_DIAL_TIMEOUT: Duration = Duration::from_secs(4);
const DISCOVERED_CYCLE_BUDGET: Duration = Duration::from_secs(8);
const FAILED_IP_BACKOFF_BASE: Duration = Duration::from_secs(60);
const FAILED_IP_BACKOFF_MAX: Duration = Duration::from_secs(15 * 60);
const FAILED_SUBNET_BACKOFF_BASE: Duration = Duration::from_secs(30);
const FAILED_SUBNET_BACKOFF_MAX: Duration = Duration::from_secs(10 * 60);
const FAILED_SUBNET_FAILURE_THRESHOLD: u32 = 2;
const FAILED_BACKOFF_HISTORY_TTL: Duration = Duration::from_secs(30 * 60);
const FAILED_BACKOFF_CAPACITY: usize = 512;

#[derive(Clone, Copy, Debug)]
struct PeerConnectorPolicy {
    max_discovered_dials_per_cycle: usize,
    discovered_dial_concurrency: usize,
    discovered_dial_timeout: Duration,
    discovered_cycle_budget: Duration,
    failed_ip_backoff_base: Duration,
    failed_ip_backoff_max: Duration,
    failed_subnet_backoff_base: Duration,
    failed_subnet_backoff_max: Duration,
    failed_subnet_threshold: u32,
    failure_history_ttl: Duration,
}

impl Default for PeerConnectorPolicy {
    fn default() -> Self {
        Self {
            max_discovered_dials_per_cycle: DISCOVERED_MAX_DIALS_PER_CYCLE,
            discovered_dial_concurrency: DISCOVERED_DIAL_CONCURRENCY,
            discovered_dial_timeout: DISCOVERED_DIAL_TIMEOUT,
            discovered_cycle_budget: DISCOVERED_CYCLE_BUDGET,
            failed_ip_backoff_base: FAILED_IP_BACKOFF_BASE,
            failed_ip_backoff_max: FAILED_IP_BACKOFF_MAX,
            failed_subnet_backoff_base: FAILED_SUBNET_BACKOFF_BASE,
            failed_subnet_backoff_max: FAILED_SUBNET_BACKOFF_MAX,
            failed_subnet_threshold: FAILED_SUBNET_FAILURE_THRESHOLD,
            failure_history_ttl: FAILED_BACKOFF_HISTORY_TTL,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct BackoffEntry {
    failures: u32,
    until: Instant,
    retain_until: Instant,
}

#[derive(Default)]
struct PeerConnectorState {
    seed_peer_ids: HashSet<PeerId>,
    failed_ips: HashMap<IpAddr, BackoffEntry>,
    failed_subnets: HashMap<IpAddr, BackoffEntry>,
}

impl PeerConnectorState {
    fn prune_seed_ids(&mut self, live_peers: &[xrpl_overlay::PeerInfo]) -> usize {
        let live_ids: HashSet<PeerId> = live_peers.iter().map(|p| p.id).collect();
        self.seed_peer_ids.retain(|id| live_ids.contains(id));
        live_peers
            .iter()
            .filter(|p| self.seed_peer_ids.contains(&p.id) || is_local_peer_ip(p.addr.ip()))
            .count()
    }

    fn prune_backoffs(&mut self, now: Instant) {
        self.failed_ips.retain(|_, e| e.retain_until > now);
        self.failed_subnets.retain(|_, e| e.retain_until > now);
    }

    fn insert_capped(
        map: &mut HashMap<IpAddr, BackoffEntry>,
        key: IpAddr,
        entry: BackoffEntry,
        now: Instant,
    ) {
        if !map.contains_key(&key) && map.len() >= FAILED_BACKOFF_CAPACITY {
            map.retain(|_, e| e.retain_until > now);
            if map.len() >= FAILED_BACKOFF_CAPACITY {
                if let Some(oldest_key) = map
                    .iter()
                    .min_by_key(|(_, e)| (e.until > now, e.retain_until))
                    .map(|(k, _)| *k)
                {
                    map.remove(&oldest_key);
                }
            }
        }
        map.insert(key, entry);
    }

    fn is_backed_off(
        &self,
        ip: IpAddr,
        subnet: IpAddr,
        now: Instant,
        policy: &PeerConnectorPolicy,
    ) -> bool {
        self.failed_ips.get(&ip).is_some_and(|e| e.until > now)
            || self
                .failed_subnets
                .get(&subnet)
                .is_some_and(|e| e.failures >= policy.failed_subnet_threshold && e.until > now)
    }

    fn record_failure(
        &mut self,
        ip: IpAddr,
        subnet: IpAddr,
        now: Instant,
        policy: &PeerConnectorPolicy,
    ) {
        let ip_failures = self
            .failed_ips
            .get(&ip)
            .filter(|e| e.retain_until > now)
            .map_or(0, |e| e.failures)
            .saturating_add(1);
        let ip_backoff = policy
            .failed_ip_backoff_base
            .saturating_mul(1u32 << ip_failures.saturating_sub(1).min(4))
            .min(policy.failed_ip_backoff_max);
        let ip_until = now + ip_backoff;
        Self::insert_capped(
            &mut self.failed_ips,
            ip,
            BackoffEntry {
                failures: ip_failures,
                until: ip_until,
                retain_until: ip_until + policy.failure_history_ttl,
            },
            now,
        );

        let sub_failures = self
            .failed_subnets
            .get(&subnet)
            .filter(|e| e.retain_until > now)
            .map_or(0, |e| e.failures)
            .saturating_add(1);
        let sub_shift = sub_failures
            .saturating_sub(policy.failed_subnet_threshold)
            .min(4);
        let sub_backoff = policy
            .failed_subnet_backoff_base
            .saturating_mul(1u32 << sub_shift)
            .min(policy.failed_subnet_backoff_max);
        let sub_until = now + sub_backoff;
        Self::insert_capped(
            &mut self.failed_subnets,
            subnet,
            BackoffEntry {
                failures: sub_failures,
                until: sub_until,
                retain_until: sub_until + policy.failure_history_ttl,
            },
            now,
        );
    }

    fn record_success(&mut self, ip: IpAddr, subnet: IpAddr) {
        self.failed_ips.remove(&ip);
        self.failed_subnets.remove(&subnet);
    }
}

struct DiscoveredDialOutcome {
    addr: SocketAddr,
    target_ip: IpAddr,
    target_subnet: IpAddr,
    elapsed_ms: u64,
    result: Result<Result<PeerId, xrpl_overlay::OverlayError>, tokio::time::error::Elapsed>,
}

#[derive(Clone, Copy, Debug, Default)]
struct ConnectorCycleStats {
    discovered_dials_attempted: usize,
    seed_lost_mid_cycle: bool,
}

async fn dial_discovered_peers_bounded(
    state: &Arc<AppState>,
    connector: &mut PeerConnectorState,
    policy: &PeerConnectorPolicy,
    had_seed_at_start: bool,
) -> ConnectorCycleStats {
    let cycle_started = Instant::now();
    let deadline = tokio::time::Instant::now() + policy.discovered_cycle_budget;
    let max_dials = policy.max_discovered_dials_per_cycle;
    let max_concurrency = policy
        .discovered_dial_concurrency
        .max(1)
        .min(max_dials.max(1));

    let mut stats = ConnectorCycleStats::default();
    let mut inflight_ips: HashSet<IpAddr> = HashSet::new();
    let mut inflight_subnets: HashMap<IpAddr, usize> = HashMap::new();
    let mut join_set: tokio::task::JoinSet<DiscoveredDialOutcome> = tokio::task::JoinSet::new();

    loop {
        while join_set.len() < max_concurrency && stats.discovered_dials_attempted < max_dials {
            let remaining_budget = policy
                .discovered_cycle_budget
                .saturating_sub(cycle_started.elapsed());
            if remaining_budget.is_zero() {
                break;
            }

            // Re-check live peer table and seed connectivity before each dial.
            let live_peers = state.overlay.peers().await;
            let live_seed_count = connector.prune_seed_ids(&live_peers);
            if !state.config.peers.is_empty() && had_seed_at_start && live_seed_count == 0 {
                stats.seed_lost_mid_cycle = true;
                break;
            }
            if live_peers.len().saturating_add(join_set.len()) >= state.config.max_peers {
                break;
            }

            let next_addr = { state.discovered_peers.lock().await.pop_front() };
            let Some(addr) = next_addr else {
                break;
            };

            let now = Instant::now();
            let target_ip = addr.ip().to_canonical();
            let target_subnet = peer_subnet_key(target_ip);
            if connector.is_backed_off(target_ip, target_subnet, now, policy) {
                debug!(addr = %addr, "skipping backed-off discovered peer");
                continue;
            }
            let already_same_ip = inflight_ips.contains(&target_ip)
                || live_peers
                    .iter()
                    .any(|p| p.addr.ip().to_canonical() == target_ip);
            let same_subnet_count = live_peers
                .iter()
                .filter(|p| peer_subnet_key(p.addr.ip()) == target_subnet)
                .count()
                + inflight_subnets.get(&target_subnet).copied().unwrap_or(0);
            if already_same_ip || same_subnet_count >= 2 {
                continue;
            }

            stats.discovered_dials_attempted += 1;
            inflight_ips.insert(target_ip);
            *inflight_subnets.entry(target_subnet).or_insert(0) += 1;

            let dial_timeout = policy.discovered_dial_timeout.min(remaining_budget);
            let st = Arc::clone(state);
            debug!(
                addr = %addr,
                timeout_ms = dial_timeout.as_millis() as u64,
                "dialing discovered XRPL peer"
            );
            join_set.spawn(async move {
                let dial_t0 = Instant::now();
                let result = tokio::time::timeout(
                    dial_timeout,
                    st.overlay.connect_with_mode(addr, TransportMode::Tls),
                )
                .await;
                DiscoveredDialOutcome {
                    addr,
                    target_ip,
                    target_subnet,
                    elapsed_ms: dial_t0.elapsed().as_millis() as u64,
                    result,
                }
            });
        }

        if stats.seed_lost_mid_cycle {
            join_set.abort_all();
            break;
        }
        if join_set.is_empty() {
            break;
        }

        match tokio::time::timeout_at(deadline, join_set.join_next()).await {
            Ok(Some(Ok(outcome))) => {
                inflight_ips.remove(&outcome.target_ip);
                if let Some(cnt) = inflight_subnets.get_mut(&outcome.target_subnet) {
                    *cnt = cnt.saturating_sub(1);
                    if *cnt == 0 {
                        inflight_subnets.remove(&outcome.target_subnet);
                    }
                }
                match outcome.result {
                    Ok(Ok(peer_id)) => {
                        connector.record_success(outcome.target_ip, outcome.target_subnet);
                        let live_ids: std::collections::HashSet<PeerId> = state
                            .overlay
                            .peers()
                            .await
                            .into_iter()
                            .map(|p| p.id)
                            .collect();
                        if let Ok(mut pm) = state.peer_model.lock() {
                            pm.prune_to_live_peers(&live_ids);
                            if live_ids.contains(&peer_id) {
                                pm.observe_connect_rtt(peer_id, outcome.elapsed_ms);
                            }
                        }
                        info!(
                            peer_id = %peer_id,
                            addr = %outcome.addr,
                            connect_ms = outcome.elapsed_ms,
                            "connected to discovered peer"
                        );
                    }
                    Ok(Err(e)) => {
                        connector.record_failure(
                            outcome.target_ip,
                            outcome.target_subnet,
                            Instant::now(),
                            policy,
                        );
                        debug!(
                            addr = %outcome.addr,
                            error = %e,
                            "discovered peer dial failed"
                        );
                    }
                    Err(_) => {
                        connector.record_failure(
                            outcome.target_ip,
                            outcome.target_subnet,
                            Instant::now(),
                            policy,
                        );
                        debug!(
                            addr = %outcome.addr,
                            elapsed_ms = outcome.elapsed_ms,
                            "discovered peer dial timed out"
                        );
                    }
                }
            }
            Ok(Some(Err(_))) => {}
            Ok(None) => break,
            Err(_) => {
                let now = Instant::now();
                for ip in inflight_ips.drain() {
                    connector.record_failure(ip, peer_subnet_key(ip), now, policy);
                }
                inflight_subnets.clear();
                join_set.abort_all();
                break;
            }
        }
    }

    stats
}

fn has_dialable_discovered_candidate(
    discovered: &VecDeque<SocketAddr>,
    live_peers: &[xrpl_overlay::PeerInfo],
    connector: &PeerConnectorState,
    now: Instant,
    policy: &PeerConnectorPolicy,
) -> bool {
    discovered.iter().any(|addr| {
        let target_ip = addr.ip().to_canonical();
        let target_subnet = peer_subnet_key(target_ip);
        !connector.is_backed_off(target_ip, target_subnet, now, policy)
            && !live_peers
                .iter()
                .any(|p| p.addr.ip().to_canonical() == target_ip)
            && live_peers
                .iter()
                .filter(|p| peer_subnet_key(p.addr.ip()) == target_subnet)
                .count()
                < 2
    })
}

async fn run_peer_connector_cycle(
    state: &Arc<AppState>,
    connector: &mut PeerConnectorState,
    policy: &PeerConnectorPolicy,
) -> ConnectorCycleStats {
    connector.prune_backoffs(Instant::now());
    let current = state.overlay.peers().await;
    // Prune disconnected PeerIds from seed_peer_ids so seed tracking never goes stale.
    let mut connected_seed_count = connector.prune_seed_ids(&current);

    // Promote any already-connected peer whose SocketAddr matches a configured seed hub
    // into seed_peer_ids BEFORE checking whether to evict a non-seed peer.
    if !state.config.peers.is_empty() && connector.seed_peer_ids.len() < state.config.peers.len() {
        let connected_by_addr: HashMap<SocketAddr, PeerId> =
            current.iter().map(|p| (p.addr, p.id)).collect();
        for target in &state.config.peers {
            if let Ok(addrs) = lookup_host(target).await {
                for addr in addrs {
                    if let Some(&peer_id) = connected_by_addr.get(&addr) {
                        connector.seed_peer_ids.insert(peer_id);
                        break;
                    }
                }
            }
        }
        connected_seed_count = connector.prune_seed_ids(&current);
    }

    // If peer table is full but all configured seed hubs disconnected, free one non-seed slot.
    if current.len() >= state.config.max_peers
        && !state.config.peers.is_empty()
        && connected_seed_count == 0
    {
        if let Some(victim) = current
            .iter()
            .find(|p| !is_local_peer_ip(p.addr.ip()) && !connector.seed_peer_ids.contains(&p.id))
        {
            let _ = state.overlay.disconnect(victim.id).await;
            if let Ok(mut pm) = state.peer_model.lock() {
                pm.remove_peer(victim.id);
            }
        }
    }

    let current = state.overlay.peers().await;
    let connected_seed_count = connector.prune_seed_ids(&current);
    if current.len() < state.config.max_peers {
        // 1. Dial configured seed hubs if needed (always ensure seed hubs stay connected).
        if current.len() < state.config.peers.len().min(state.config.max_peers)
            || (!state.config.peers.is_empty() && connected_seed_count == 0)
        {
            for target in &state.config.peers {
                let connected_by_addr: HashMap<SocketAddr, PeerId> = state
                    .overlay
                    .peers()
                    .await
                    .into_iter()
                    .map(|p| (p.addr, p.id))
                    .collect();
                match lookup_host(target).await {
                    Ok(addrs) => {
                        for addr in addrs {
                            if let Some(&peer_id) = connected_by_addr.get(&addr) {
                                connector.seed_peer_ids.insert(peer_id);
                                break;
                            }
                            info!(target = %target, addr = %addr, "dialing XRPL hub");
                            let dial_t0 = Instant::now();
                            match state
                                .overlay
                                .connect_with_mode(addr, TransportMode::Tls)
                                .await
                            {
                                Ok(peer_id) => {
                                    connector.seed_peer_ids.insert(peer_id);
                                    let connect_ms = dial_t0.elapsed().as_millis() as u64;
                                    let live_ids: std::collections::HashSet<PeerId> = state
                                        .overlay
                                        .peers()
                                        .await
                                        .into_iter()
                                        .map(|p| p.id)
                                        .collect();
                                    if let Ok(mut pm) = state.peer_model.lock() {
                                        pm.prune_to_live_peers(&live_ids);
                                        if live_ids.contains(&peer_id) {
                                            pm.observe_connect_rtt(peer_id, connect_ms);
                                        }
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
        //    per-IP (max 1) and per-/24 (/48 IPv6) subnet (max 2) diversity caps,
        //    strict per-cycle dial/time bounds, shorter dial timeouts, and failure backoff.
        let post_seed_peers = state.overlay.peers().await;
        let post_seed_count = connector.prune_seed_ids(&post_seed_peers);
        if post_seed_peers.len() < state.config.max_peers {
            return dial_discovered_peers_bounded(state, connector, policy, post_seed_count > 0)
                .await;
        }
    } else {
        // Regional convergence: when peer slots are full and fresher dialable discovered peers exist,
        // evict the single worst toxic or high-RTT (>110ms) non-local, non-seed peer so the
        // next cycle dials a potentially closer regional XRPL peer without risking seed eclipse.
        let has_candidates = {
            let discovered = state.discovered_peers.lock().await;
            has_dialable_discovered_candidate(
                &discovered,
                &current,
                connector,
                Instant::now(),
                policy,
            )
        };
        if has_candidates && current.len() >= 4 {
            let candidate = state.peer_model.lock().ok().and_then(|pm| {
                pm.worst_eviction_candidate(&current, 110.0, |p| {
                    is_local_peer_ip(p.addr.ip()) || connector.seed_peer_ids.contains(&p.id)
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

    ConnectorCycleStats::default()
}

pub(super) async fn run_peer_connector(state: Arc<AppState>) {
    let mut attempt: u64 = 0;
    let mut connector = PeerConnectorState::default();
    let policy = PeerConnectorPolicy::default();
    loop {
        let stats = run_peer_connector_cycle(&state, &mut connector, &policy).await;
        attempt += 1;
        let cur_peers = state.overlay.peers().await;
        let connected_seed_count = connector.prune_seed_ids(&cur_peers);
        let sleep_secs = if stats.seed_lost_mid_cycle {
            1
        } else if cur_peers.is_empty()
            || (!state.config.peers.is_empty() && connected_seed_count == 0)
        {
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

fn record_consensus_dedup(queue: &mut VecDeque<Hash256>, set: &mut HashSet<Hash256>, key: Hash256) {
    if set.insert(key) {
        if queue.len() >= DEDUP_CAPACITY {
            if let Some(old) = queue.pop_front() {
                set.remove(&old);
            }
        }
        queue.push_back(key);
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

/// Matches `xrpl_light_core`'s `REPLAY_FLOOR_WINDOW` (256 ledgers behind `latest_quorum_seq`).
const PROOF_REPLAY_FLOOR_WINDOW: u32 = 256;

pub(crate) fn is_ledger_seq_below_replay_floor(ev: &LightVerifier, seq: u32) -> bool {
    let Some((_, latest_seq)) = ev.latest_quorum_tip() else {
        return false;
    };
    seq > 0
        && latest_seq > PROOF_REPLAY_FLOOR_WINDOW
        && seq.saturating_add(PROOF_REPLAY_FLOOR_WINDOW) < latest_seq
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProofCacheVerdict {
    /// Cryptographically verified against a quorum-validated ledger header.
    Verified,
    /// Cryptographically invalid against a quorum-validated ledger header.
    Corrupt,
    /// Quorum-validated ledger whose `LiBase` header is still in flight (`LightError::NotReady`).
    HeaderInFlight,
    /// Quorum-validated ledger is below the local anti-replay floor (not peer corruption).
    StaleBelowReplayFloor,
    /// Ledger is not in `edge_verifier`'s quorum-validated set (e.g. historical query).
    NotQuorumTracked,
}

async fn verify_proof_for_cache(state: &AppState, resp: &TMProofPathResponse) -> ProofCacheVerdict {
    let ev = state.edge_verifier.read().await;
    let lh = resp.ledger_hash.as_bytes();
    if !ev.is_quorum_validated(lh) {
        return ProofCacheVerdict::NotQuorumTracked;
    }
    let resolved_seq = if let Some(raw) = resp.ledger_header.as_deref() {
        match xrpl_light_core::decode_header_bytes(raw) {
            Ok(h) if h.hash == *lh => Some(h.ledger_seq),
            _ => None,
        }
    } else {
        ev.header_by_hash(lh).map(|h| h.ledger_seq)
    };
    if resolved_seq.is_some_and(|seq| is_ledger_seq_below_replay_floor(&ev, seq)) {
        return ProofCacheVerdict::StaleBelowReplayFloor;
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
        Ok(_) => ProofCacheVerdict::Verified,
        // Missing header (in-flight LiBase) is not a corrupt peer proof.
        Err(xrpl_light_core::LightError::NotReady(_)) => ProofCacheVerdict::HeaderInFlight,
        Err(_) => ProofCacheVerdict::Corrupt,
    }
}

pub(super) async fn run_overlay_loop(
    state: Arc<AppState>,
    event_rx: xrpl_overlay::OverlayEventReceiver,
) {
    let _ = run_overlay_loop_inner(state, event_rx, None).await;
}

async fn run_overlay_loop_inner(
    state: Arc<AppState>,
    mut event_rx: xrpl_overlay::OverlayEventReceiver,
    mut stop_rx: Option<oneshot::Receiver<()>>,
) -> HashMap<PeerId, (Instant, usize)> {
    let mut seen_validations: VecDeque<Hash256> = VecDeque::with_capacity(DEDUP_CAPACITY);
    let mut seen_validation_set: HashSet<Hash256> = HashSet::with_capacity(DEDUP_CAPACITY);
    let mut seen_proposals: VecDeque<Hash256> = VecDeque::with_capacity(DEDUP_CAPACITY);
    let mut seen_proposal_set: HashSet<Hash256> = HashSet::with_capacity(DEDUP_CAPACITY);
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
    let mut active_peers: HashSet<PeerId> = HashSet::new();
    let mut endpoints_budget: HashMap<PeerId, (Instant, usize)> = HashMap::new();
    let mut status_header_per_peer: HashMap<PeerId, (Instant, usize)> = HashMap::new();
    let mut status_header_global: (Instant, usize) = (Instant::now(), 0);
    let mut local_hub_peers: HashSet<PeerId> = HashSet::new();

    loop {
        let event = match &mut stop_rx {
            Some(stop) => {
                tokio::select! {
                    biased;
                    ev = event_rx.recv() => match ev {
                        Some(ev) => ev,
                        None => break,
                    },
                    _ = stop => break,
                }
            }
            None => match event_rx.recv().await {
                Some(ev) => ev,
                None => break,
            },
        };
        match event {
            OverlayEvent::PeerConnected(info) => {
                active_peers.insert(info.id);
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
                active_peers.remove(&peer_id);
                endpoints_budget.remove(&peer_id);
                status_header_per_peer.remove(&peer_id);
                local_hub_peers.remove(&peer_id);
                if let Ok(mut pm) = state.peer_model.lock() {
                    pm.remove_peer(peer_id);
                }
                prune_disconnected_peer_from_cookies(&state, peer_id);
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
                        let dedup_key = prop.suppression_id();
                        if seen_proposal_set.contains(&dedup_key) {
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
                            record_consensus_dedup(
                                &mut seen_proposals,
                                &mut seen_proposal_set,
                                dedup_key,
                            );
                            state.proposals_relayed.fetch_add(1, Ordering::Relaxed);
                            let _ = state
                                .broadcast_tx
                                .send(BroadcastItem::Proposal(pack_binary_frame(0x04, &payload)));
                        }
                    }
                }
                PeerMessage::Validation(val) => {
                    if val.validation.len() > 2048 {
                        state.non_unl_filtered.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let key = val.signing_key().unwrap_or_else(|_| val.key());
                    if seen_validation_set.contains(&key) {
                        continue;
                    }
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
                                        if hex::decode_to_slice(&r.ledger_hash, &mut lh_arr).is_ok()
                                        {
                                            ev.header_by_hash(&lh_arr)
                                                .map(|h| h.ledger_seq)
                                                .or_else(|| {
                                                    ev.latest_quorum_tip()
                                                        .filter(|(h, seq)| *h == lh_arr && *seq > 0)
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

                    record_consensus_dedup(&mut seen_validations, &mut seen_validation_set, key);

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

                    if !quorum_broadcast_set.contains(&lh) && !received_header_set.contains(&lh) {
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
                                        request_ledger_header(&retry_state.overlay, p.id, lh).await;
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
                    if !active_peers.contains(&peer_id) {
                        continue;
                    }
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
                        handle_proof_ledger_data(&state, peer_id, data).await;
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
    endpoints_budget
}

/// Removes a disconnected peer from all in-flight proof cookies and immediately completes
/// any cookie that now has no remaining queried peers and no pending fallback.
pub(crate) fn prune_disconnected_peer_from_cookies(state: &AppState, peer_id: PeerId) {
    let cookies_to_check: Vec<u32> = {
        let mut guard = state
            .cookie_to_proof
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let mut ready = Vec::new();
        for (&cookie, entry) in guard.iter_mut() {
            if entry.queried_peers.remove(&peer_id).is_some()
                && !entry.fallback_pending
                && entry.queried_peers.is_empty()
            {
                ready.push(cookie);
            }
        }
        ready
    };
    for cookie in cookies_to_check {
        maybe_complete_failed_cookie(state, cookie);
    }
}

/// Removes waiters for `proof_key` ONLY if `pending_proofs` still holds `expected_gen`,
/// preventing a late completion from an expired cookie from removing a newer generation's waiters.
fn take_pending_waiters_if_generation(
    state: &AppState,
    proof_key: &ProofKey,
    expected_gen: u64,
) -> Option<Vec<oneshot::Sender<TMProofPathResponse>>> {
    let mut pending = state
        .pending_proofs
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if pending
        .get(proof_key)
        .is_some_and(|(gen_id, _)| *gen_id == expected_gen)
    {
        pending.remove(proof_key).map(|(_, waiters)| waiters)
    } else {
        None
    }
}

/// Centralized cookie completion: when `fallback_pending` is false and all queried peers
/// have failed or been removed, immediately remove the cookie and resolve waiting clients
/// with any stashed unverified reply, else the last error response (or a synthetic `ReNoLedger`).
pub(crate) fn maybe_complete_failed_cookie(state: &AppState, cookie: u32) {
    let completed = {
        let mut guard = state
            .cookie_to_proof
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let should_complete = guard
            .get(&cookie)
            .is_some_and(|e| !e.fallback_pending && e.queried_peers.is_empty());
        if should_complete {
            guard.remove(&cookie)
        } else {
            None
        }
    };
    if let Some(entry) = completed {
        let (ledger_hash, key, map_type) = entry.proof_key;
        let resp = entry
            .unverified_resp
            .or(entry.last_error_resp)
            .unwrap_or(TMProofPathResponse {
                key,
                ledger_hash,
                map_type,
                ledger_header: None,
                path: Vec::new(),
                error: Some(xrpl_overlay::messages::TMReplyError::ReNoLedger),
            });
        if let Some(waiters) =
            take_pending_waiters_if_generation(state, &entry.proof_key, entry.generation)
        {
            for tx in waiters {
                let _ = tx.send(resp.clone());
            }
        }
    }
}

fn penalize_bad_proof_peer(state: &AppState, cookie: u32, peer_id: PeerId, sent_at: Instant) {
    if let Some(e) = state
        .cookie_to_proof
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_mut(&cookie)
    {
        e.queried_peers.remove(&peer_id);
    }
    if let Ok(mut pm) = state.peer_model.lock() {
        pm.record_reply(peer_id, sent_at.elapsed().as_millis() as u64, false, true);
    }
    maybe_complete_failed_cookie(state, cookie);
}

async fn handle_proof_ledger_data(
    state: &Arc<AppState>,
    peer_id: PeerId,
    data: xrpl_overlay::messages::TMLedgerData,
) {
    handle_proof_ledger_data_with_verdict(state, peer_id, data, None).await;
}

async fn handle_proof_ledger_data_with_verdict(
    state: &Arc<AppState>,
    peer_id: PeerId,
    data: xrpl_overlay::messages::TMLedgerData,
    verdict_override: Option<ProofCacheVerdict>,
) {
    let Some(cookie) = data.request_cookie else {
        return;
    };
    let entry = {
        let guard = state
            .cookie_to_proof
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        guard.get(&cookie).and_then(|e| {
            e.queried_peers
                .get(&peer_id)
                .copied()
                .map(|sent_at| (e.proof_key, e.generation, sent_at))
        })
    };
    let Some((proof_key, expected_gen, sent_at)) = entry else {
        return;
    };
    // Enforce node/byte bounds AFTER verifying (cookie, peer_id) so oversized replies from a
    // queried peer still incur a `bad_peer` penalty and do not leave `queried_peers` stale.
    let raw_bytes: usize = data.nodes.iter().map(|n| n.nodedata.len()).sum();
    if data.nodes.len() > MAX_LEDGER_DATA_NODES || raw_bytes > MAX_LEDGER_DATA_BYTES {
        penalize_bad_proof_peer(state, cookie, peer_id, sent_at);
        return;
    }
    let expected_info_type = match proof_key.2 {
        TMLedgerMapType::LmAccountState => TMLedgerInfoType::LiAsNode,
        TMLedgerMapType::LmTransaction => TMLedgerInfoType::LiTxNode,
    };
    if data.info_type != expected_info_type || data.ledger_hash != proof_key.0 {
        penalize_bad_proof_peer(state, cookie, peer_id, sent_at);
        return;
    }
    let pending_matches_gen = state
        .pending_proofs
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&proof_key)
        .is_some_and(|(gen_id, _)| *gen_id == expected_gen);
    if !pending_matches_gen {
        state
            .cookie_to_proof
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&cookie);
        return;
    }
    let had_raw_nodes = !data.nodes.is_empty();
    let raw_error = data.error;
    let mut resp = ledger_data_to_proof_response(proof_key, data);
    if resp.ledger_header.is_none() {
        resp.ledger_header = state.get_cached_header_raw(&proof_key.0).await;
    }
    if !check_proof_response_bounds(&resp) {
        penalize_bad_proof_peer(state, cookie, peer_id, sent_at);
        return;
    }
    // An `error: None` reply whose non-empty nodes all failed decoding/prefix checks is
    // malformed garbage — penalize the peer rather than treating it as a benign empty reply.
    if raw_error.is_none() && had_raw_nodes && resp.path.is_empty() {
        penalize_bad_proof_peer(state, cookie, peer_id, sent_at);
        return;
    }
    let has_proof_payload = resp.error.is_none() && !resp.path.is_empty();
    if !has_proof_payload {
        if let Ok(mut pm) = state.peer_model.lock() {
            pm.record_reply(peer_id, sent_at.elapsed().as_millis() as u64, false, false);
        }
        if let Some(e) = state
            .cookie_to_proof
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_mut(&cookie)
        {
            e.queried_peers.remove(&peer_id);
            e.last_error_resp = Some(resp);
        }
        maybe_complete_failed_cookie(state, cookie);
        return;
    }
    let cache_verdict = match verdict_override {
        Some(v) => v,
        None => verify_proof_for_cache(state, &resp).await,
    };
    match cache_verdict {
        ProofCacheVerdict::Corrupt => {
            penalize_bad_proof_peer(state, cookie, peer_id, sent_at);
        }
        ProofCacheVerdict::StaleBelowReplayFloor => {
            // Local anti-replay floor rejection is not peer corruption: do not penalize the
            // peer, do not cache, and fail waiting clients immediately.
            state
                .cookie_to_proof
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&cookie);
            let stale_resp = TMProofPathResponse {
                key: proof_key.1,
                ledger_hash: proof_key.0,
                map_type: proof_key.2,
                ledger_header: None,
                path: Vec::new(),
                error: Some(xrpl_overlay::messages::TMReplyError::ReNoLedger),
            };
            if let Some(waiters) =
                take_pending_waiters_if_generation(state, &proof_key, expected_gen)
            {
                for tx in waiters {
                    let _ = tx.send(stale_resp.clone());
                }
            }
        }
        ProofCacheVerdict::HeaderInFlight => {
            // Do not reward `useful=true` RTT or abort pending honest peers during a
            // header-in-flight window. Stash the unverified reply as a fallback and wait for
            // remaining peers (or complete immediately if this was the last queried peer).
            if let Some(e) = state
                .cookie_to_proof
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get_mut(&cookie)
            {
                e.queried_peers.remove(&peer_id);
                if e.unverified_resp.is_none() {
                    e.unverified_resp = Some(resp);
                }
            }
            maybe_complete_failed_cookie(state, cookie);
        }
        ProofCacheVerdict::Verified => {
            let removed = state
                .cookie_to_proof
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&cookie);
            if let Ok(mut pm) = state.peer_model.lock() {
                pm.record_reply(peer_id, sent_at.elapsed().as_millis() as u64, true, false);
                if let Some(entry) = removed {
                    for (other_id, other_sent_at) in entry.queried_peers {
                        if other_id != peer_id && !entry.timed_out_peers.contains(&other_id) {
                            let elapsed_ms = other_sent_at.elapsed().as_millis() as u64;
                            if sent_at >= other_sent_at
                                && sent_at.duration_since(other_sent_at) >= PROOF_HEDGE_DELAY
                            {
                                pm.record_hedge_miss(other_id, elapsed_ms);
                            } else {
                                let gap = if sent_at >= other_sent_at {
                                    sent_at.duration_since(other_sent_at)
                                } else {
                                    other_sent_at.duration_since(sent_at)
                                };
                                if gap < PROOF_HEDGE_DELAY {
                                    pm.record_dual_cast_loss(other_id, elapsed_ms);
                                }
                            }
                        }
                    }
                }
            }
            state.put_cached_proof(proof_key, resp.clone()).await;
            if let Some(waiters) =
                take_pending_waiters_if_generation(state, &proof_key, expected_gen)
            {
                for tx in waiters {
                    let _ = tx.send(resp.clone());
                }
            }
        }
        ProofCacheVerdict::NotQuorumTracked => {
            // Historical/non-quorum ledger: deliver to waiters without caching or awarding
            // `useful=true` RTT reduction in PeerDecisionModel.
            state
                .cookie_to_proof
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&cookie);
            if let Some(waiters) =
                take_pending_waiters_if_generation(state, &proof_key, expected_gen)
            {
                for tx in waiters {
                    let _ = tx.send(resp.clone());
                }
            }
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
pub(crate) mod tests {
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

    pub(crate) async fn make_test_relay_state(
        seed_peers: Vec<String>,
        max_peers: usize,
    ) -> (Arc<AppState>, xrpl_overlay::OverlayEventReceiver) {
        let mut cfg = parse_args_from(std::iter::empty::<&str>()).unwrap();
        cfg.peers = seed_peers;
        cfg.max_peers = max_peers;

        let node_sk = NodePrivateKey::from_secret_key(SecretKey::random());
        let node_pk = node_sk.derive_public_key(KeyType::Secp256k1).unwrap();
        let mut overlay_cfg = OverlayConfig::new(node_pk, node_sk, "127.0.0.1:0".parse().unwrap());
        overlay_cfg.max_peers = max_peers;
        overlay_cfg.transport_mode = TransportMode::Tls;
        let (overlay, rx) = OverlayManager::start(overlay_cfg).await.unwrap();
        let (broadcast_tx, _) = broadcast::channel::<BroadcastItem>(16);
        let edge_verifier = LightVerifier::new(&cfg.publisher_key).unwrap();

        let state = Arc::new(AppState {
            config: cfg.clone(),
            overlay,
            broadcast_tx,
            pending_proofs: std::sync::Mutex::new(HashMap::new()),
            cookie_to_proof: std::sync::Mutex::new(HashMap::new()),
            peer_model: std::sync::Mutex::new(PeerDecisionModel::new()),
            next_cookie: AtomicU64::new(1),
            cookie_secret: 0x1234_5678,
            proof_cache: RwLock::new(ProofCache::new()),
            proof_neg_cache: RwLock::new(HashMap::new()),
            hot_state_keys: std::sync::Mutex::new(HashMap::new()),
            fetch_closed_txs_sem: Arc::new(Semaphore::new(FETCH_CLOSED_TXS_CONCURRENCY)),
            hot_prewarm_sem: Arc::new(Semaphore::new(HOT_PREWARM_CONCURRENCY)),
            pending_closed_ledgers: std::sync::Mutex::new((0, std::collections::BTreeMap::new())),
            hot_hub_rpcs: std::sync::Mutex::new(HashMap::new()),
            recent_tx_hashes: Mutex::new(HashMap::new()),
            banned_ips: Mutex::new(HashMap::new()),
            proof_rr: AtomicUsize::new(0),
            discovered_peers: Mutex::new(VecDeque::new()),
            cached_unl: RwLock::new(None),
            cached_health: RwLock::new(None),
            edge_verifier: RwLock::new(edge_verifier),
            verified_fee_cache: std::sync::Mutex::new(None),
            live_fee_cache: RwLock::new(None),
            live_fee_refresh_lock: Mutex::new(()),
            recent_headers: RwLock::new(VecDeque::new()),
            recent_validations: RwLock::new(VecDeque::new()),
            latest_ledger_seq: AtomicU64::new(0),
            active_clients: AtomicUsize::new(0),
            compact_clients: AtomicUsize::new(0),
            mesh_clients: AtomicUsize::new(0),
            rpc_stream_subscribers: AtomicUsize::new(0),
            active_path_find_subs: std::sync::Mutex::new(HashMap::new()),
            active_path_find_total: AtomicUsize::new(0),
            mesh_connections_total: AtomicU64::new(0),
            rpc_telemetry: RpcTelemetry::new(),
            active_per_ip: std::sync::Mutex::new(HashMap::new()),
            validations_relayed: AtomicU64::new(0),
            proposals_relayed: AtomicU64::new(0),
            non_unl_filtered: AtomicU64::new(0),
            proofs_served: AtomicU64::new(0),
            bytes_served_total: AtomicU64::new(0),
            bandwidth_bucket: std::sync::Mutex::new((0.0, Instant::now())),
            proof_cache_hits: AtomicU64::new(0),
            proof_coalesced: AtomicU64::new(0),
            rejected_connections: AtomicU64::new(0),
            reject_counters: RejectCounters::default(),
            rate_limited_requests: AtomicU64::new(0),
            rate_limits: Mutex::new(RateLimitMap::new()),
            rpc_rate_limits: Mutex::new(RateLimitMap::new()),
            submit_rate_limits: Mutex::new(RateLimitMap::new()),
            connect_rate_limits: Mutex::new(RateLimitMap::new()),
            global_proof_window: Mutex::new(VecDeque::new()),
            inflight_upstream: Arc::new(Semaphore::new(cfg.max_inflight_proofs.max(1))),
            hub_rpc_sem: Arc::new(Semaphore::new(192)),
            heavy_hub_sem: Arc::new(Semaphore::new(8)),
            hub_read_cache: RwLock::new(rpc::HubReadCache::new()),
            hub_read_inflight: std::sync::Mutex::new(HashMap::new()),
            hub_inflight_gen: AtomicU64::new(1),
            ws_outbound_byte_sem: Arc::new(Semaphore::new(WS_GLOBAL_OUTBOUND_MAX_BYTES)),
            ws_stream_byte_sem: Arc::new(Semaphore::new(WS_GLOBAL_STREAM_MAX_BYTES)),
            cheap_rpc_cache: std::sync::RwLock::new(None),
            inflight_per_ip: std::sync::Mutex::new(HashMap::new()),
            rpc_http: reqwest::Client::builder()
                .timeout(Duration::from_secs(8))
                .build()
                .unwrap(),
            lakehouse: None,
            vpn_exit: vpn::VpnExitState::new(vpn::VpnExitConfig::default()),
            started_at: Instant::now(),
        });
        (state, rx)
    }

    async fn spawn_tarpit_listeners(
        count: usize,
    ) -> (Vec<SocketAddr>, Vec<tokio::task::JoinHandle<()>>) {
        let mut addrs = Vec::with_capacity(count);
        let mut tasks = Vec::with_capacity(count);
        let mut used_ipv6_loopback = false;
        for i in 1..=count {
            let bind_addr: SocketAddr = format!("127.0.{i}.1:0").parse().unwrap();
            match tokio::net::TcpListener::bind(bind_addr).await {
                Ok(listener) => {
                    let local_addr = listener.local_addr().unwrap();
                    addrs.push(local_addr);
                    tasks.push(tokio::spawn(async move {
                        let mut held = Vec::new();
                        while let Ok((stream, _)) = listener.accept().await {
                            // Hold accepted socket open without writing bytes (TCP tarpit).
                            held.push(stream);
                        }
                    }));
                }
                Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => {
                    // macOS `lo0` only configures `127.0.0.1` and `::1` by default, so
                    // `127.0.{i}.1` returns EADDRNOTAVAIL. Bind `[::1]:0` for the first
                    // tarpit (distinct from `127.0.0.1` seed hubs so dials genuinely stall
                    // until timeout) and use distinct `/24` RFC 2544 addresses for the rest.
                    if !used_ipv6_loopback {
                        if let Ok(listener) = tokio::net::TcpListener::bind("[::1]:0").await {
                            used_ipv6_loopback = true;
                            let local_addr = listener.local_addr().unwrap();
                            addrs.push(local_addr);
                            tasks.push(tokio::spawn(async move {
                                let mut held = Vec::new();
                                while let Ok((stream, _)) = listener.accept().await {
                                    held.push(stream);
                                }
                            }));
                            continue;
                        }
                    }
                    let fallback: SocketAddr = format!("198.18.{i}.1:9").parse().unwrap();
                    addrs.push(fallback);
                }
                Err(e) => panic!("failed to bind tarpit listener {bind_addr}: {e}"),
            }
        }
        (addrs, tasks)
    }

    #[tokio::test]
    async fn connector_cycle_bounds_tarpit_dials_and_redials_reachable_seed_hub() {
        // Start a reachable TLS seed hub.
        let seed_sk = NodePrivateKey::from_secret_key(SecretKey::random());
        let seed_pk = seed_sk.derive_public_key(KeyType::Secp256k1).unwrap();
        let mut seed_cfg = OverlayConfig::new(seed_pk, seed_sk, "127.0.0.1:0".parse().unwrap());
        seed_cfg.transport_mode = TransportMode::Tls;
        let (seed_overlay, _seed_rx) = OverlayManager::start(seed_cfg).await.unwrap();
        let seed_addr = seed_overlay.local_addr();

        // Spawn 8 distinct-/24 TCP tarpit listeners.
        let (tarpit_addrs, tarpit_tasks) = spawn_tarpit_listeners(8).await;

        let policy = PeerConnectorPolicy {
            max_discovered_dials_per_cycle: 3,
            discovered_dial_concurrency: 2,
            discovered_dial_timeout: Duration::from_millis(150),
            discovered_cycle_budget: Duration::from_millis(450),
            failed_ip_backoff_base: Duration::from_secs(60),
            failed_ip_backoff_max: Duration::from_secs(300),
            failed_subnet_backoff_base: Duration::from_secs(30),
            failed_subnet_backoff_max: Duration::from_secs(300),
            failed_subnet_threshold: 2,
            ..PeerConnectorPolicy::default()
        };

        // 1. With connected_seed_count == 0 and 8 blackhole/stalling sockets queued in
        //    discovered_peers, a discovered-peer pass must bound dials & wall-clock time
        //    instead of draining all 8 sockets at 15s each.
        let (state, _relay_rx) = make_test_relay_state(vec![seed_addr.to_string()], 8).await;
        {
            let mut q = state.discovered_peers.lock().await;
            for addr in &tarpit_addrs {
                q.push_back(*addr);
            }
        }
        let mut connector = PeerConnectorState::default();
        assert_eq!(connector.prune_seed_ids(&state.overlay.peers().await), 0);

        let t0 = Instant::now();
        let first_stats =
            dial_discovered_peers_bounded(&state, &mut connector, &policy, false).await;
        let elapsed = t0.elapsed();

        assert!(
            elapsed < Duration::from_secs(2),
            "tarpit pass took too long: {elapsed:?}"
        );
        assert!(
            first_stats.discovered_dials_attempted >= 1
                && first_stats.discovered_dials_attempted <= policy.max_discovered_dials_per_cycle,
            "expected bounded discovered dials <= {}, got {}",
            policy.max_discovered_dials_per_cycle,
            first_stats.discovered_dials_attempted
        );
        assert_eq!(
            state.discovered_peers.lock().await.len(),
            8 - first_stats.discovered_dials_attempted,
            "unattempted discovered peers should remain queued"
        );
        assert!(
            !connector.failed_ips.is_empty(),
            "timed-out tarpit IPs must be recorded in failure backoff"
        );

        // 2. Returning to a full connector cycle while remaining tarpits are still queued
        //    and connected_seed_count == 0 must promptly redial and connect to the reachable
        //    configured seed hub within a short deterministic timeout.
        let t1 = Instant::now();
        let cycle_stats = run_peer_connector_cycle(&state, &mut connector, &policy).await;
        let cycle_elapsed = t1.elapsed();

        assert!(
            cycle_elapsed < Duration::from_secs(3),
            "connector cycle with reachable seed + tarpits took too long: {cycle_elapsed:?}"
        );
        assert!(
            cycle_stats.discovered_dials_attempted <= policy.max_discovered_dials_per_cycle,
            "discovered dials exceeded per-cycle cap: {}",
            cycle_stats.discovered_dials_attempted
        );
        let live_peers = state.overlay.peers().await;
        assert_eq!(
            connector.prune_seed_ids(&live_peers),
            1,
            "connector must reconnect to the reachable configured seed hub"
        );
        assert_eq!(connector.seed_peer_ids.len(), 1);

        // Clean up background tarpits and overlays.
        for t in tarpit_tasks {
            t.abort();
        }
        state.overlay.shutdown().await;
        seed_overlay.shutdown().await;
    }

    #[tokio::test]
    async fn connector_aborts_discovered_dials_when_seed_disconnects_mid_cycle() {
        let seed_sk = NodePrivateKey::from_secret_key(SecretKey::random());
        let seed_pk = seed_sk.derive_public_key(KeyType::Secp256k1).unwrap();
        let mut seed_cfg = OverlayConfig::new(seed_pk, seed_sk, "127.0.0.1:0".parse().unwrap());
        seed_cfg.transport_mode = TransportMode::Tls;
        let (seed_overlay, _seed_rx) = OverlayManager::start(seed_cfg).await.unwrap();
        let seed_addr = seed_overlay.local_addr();

        let (tarpit_addrs, tarpit_tasks) = spawn_tarpit_listeners(6).await;

        let (state, _relay_rx) = make_test_relay_state(vec![seed_addr.to_string()], 8).await;
        let mut connector = PeerConnectorState::default();
        let seed_peer_id = state
            .overlay
            .connect_with_mode(seed_addr, TransportMode::Tls)
            .await
            .unwrap();
        connector.seed_peer_ids.insert(seed_peer_id);
        assert_eq!(connector.prune_seed_ids(&state.overlay.peers().await), 1);

        {
            let mut q = state.discovered_peers.lock().await;
            for addr in &tarpit_addrs {
                q.push_back(*addr);
            }
        }

        // Disconnect the seed while the first sequential tarpit dial is in flight.
        let disconnect_overlay = state.overlay.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            let _ = disconnect_overlay.disconnect(seed_peer_id).await;
        });

        let policy = PeerConnectorPolicy {
            max_discovered_dials_per_cycle: 4,
            discovered_dial_concurrency: 1,
            discovered_dial_timeout: Duration::from_millis(150),
            discovered_cycle_budget: Duration::from_secs(2),
            ..PeerConnectorPolicy::default()
        };

        let stats = dial_discovered_peers_bounded(&state, &mut connector, &policy, true).await;
        assert!(
            stats.seed_lost_mid_cycle,
            "connector must detect seed disconnection before dialing remaining discovered peers"
        );
        assert_eq!(
            stats.discovered_dials_attempted, 1,
            "should abort immediately after first dial once seed connectivity drops to 0"
        );

        for t in tarpit_tasks {
            t.abort();
        }
        state.overlay.shutdown().await;
        seed_overlay.shutdown().await;
    }

    #[test]
    fn connector_backoff_tracks_failed_ips_subnets_and_caps_memory() {
        let policy = PeerConnectorPolicy::default();
        let mut connector = PeerConnectorState::default();
        let now = Instant::now();

        let ip1: IpAddr = "203.0.113.10".parse().unwrap();
        let ip2: IpAddr = "203.0.113.20".parse().unwrap();
        let ip3: IpAddr = "203.0.113.30".parse().unwrap();
        let subnet = peer_subnet_key(ip1);

        assert!(!connector.is_backed_off(ip1, subnet, now, &policy));

        // 1st failure backs off ip1 only, not the entire /24 yet.
        connector.record_failure(ip1, subnet, now, &policy);
        assert!(connector.is_backed_off(ip1, subnet, now, &policy));
        assert!(!connector.is_backed_off(ip2, subnet, now, &policy));

        // 2nd failure in the same /24 triggers subnet-level backoff.
        connector.record_failure(ip2, subnet, now, &policy);
        assert!(connector.is_backed_off(ip3, subnet, now, &policy));

        // Success clears IP and subnet backoff.
        connector.record_success(ip1, subnet);
        assert!(!connector.is_backed_off(ip1, subnet, now, &policy));
        assert!(!connector.is_backed_off(ip3, subnet, now, &policy));

        // Backoff tables remain strictly capped under a flood of distinct IPs.
        for i in 0..(FAILED_BACKOFF_CAPACITY + 64) {
            let a = ((i / 256) % 200) as u8 + 1;
            let b = (i % 256) as u8;
            let ip: IpAddr = format!("198.{a}.{b}.1").parse().unwrap();
            connector.record_failure(ip, peer_subnet_key(ip), now, &policy);
        }
        assert!(connector.failed_ips.len() <= FAILED_BACKOFF_CAPACITY);
        assert!(connector.failed_subnets.len() <= FAILED_BACKOFF_CAPACITY);
    }

    #[test]
    fn connector_backoff_escalates_exponentially_across_expirations() {
        let policy = PeerConnectorPolicy::default();
        let mut connector = PeerConnectorState::default();
        let ip: IpAddr = "203.0.113.42".parse().unwrap();
        let other_ip_same_subnet: IpAddr = "203.0.113.99".parse().unwrap();
        let subnet = peer_subnet_key(ip);

        // Failure #1 -> 60s IP backoff.
        let t0 = Instant::now();
        connector.record_failure(ip, subnet, t0, &policy);
        assert_eq!(connector.failed_ips[&ip].failures, 1);
        assert!(connector.is_backed_off(ip, subnet, t0 + Duration::from_secs(59), &policy));
        assert!(!connector.is_backed_off(ip, subnet, t0 + Duration::from_secs(60), &policy));

        // Prune after backoff #1 expires (within failure_history_ttl) -> history must persist.
        let t1 = t0 + Duration::from_secs(61);
        connector.prune_backoffs(t1);
        assert!(connector.failed_ips.contains_key(&ip));

        // Failure #2 -> escalates to 120s IP backoff (and 30s subnet backoff at threshold=2).
        connector.record_failure(ip, subnet, t1, &policy);
        assert_eq!(connector.failed_ips[&ip].failures, 2);
        assert!(connector.is_backed_off(ip, subnet, t1 + Duration::from_secs(119), &policy));
        assert!(!connector.is_backed_off(ip, subnet, t1 + Duration::from_secs(120), &policy));
        assert!(connector.is_backed_off(
            other_ip_same_subnet,
            subnet,
            t1 + Duration::from_secs(29),
            &policy
        ));
        assert!(!connector.is_backed_off(
            other_ip_same_subnet,
            subnet,
            t1 + Duration::from_secs(30),
            &policy
        ));

        // Prune after backoff #2 expires -> Failure #3 escalates to 240s IP backoff (60s subnet).
        let t2 = t1 + Duration::from_secs(121);
        connector.prune_backoffs(t2);
        connector.record_failure(ip, subnet, t2, &policy);
        assert_eq!(connector.failed_ips[&ip].failures, 3);
        assert!(connector.is_backed_off(ip, subnet, t2 + Duration::from_secs(239), &policy));
        assert!(!connector.is_backed_off(ip, subnet, t2 + Duration::from_secs(240), &policy));
        assert!(connector.is_backed_off(
            other_ip_same_subnet,
            subnet,
            t2 + Duration::from_secs(59),
            &policy
        ));
        assert!(!connector.is_backed_off(
            other_ip_same_subnet,
            subnet,
            t2 + Duration::from_secs(60),
            &policy
        ));

        // After until + failure_history_ttl elapses, prune_backoffs reclaims the entry and
        // a subsequent failure resets to 60s.
        let t3 =
            t2 + Duration::from_secs(240) + policy.failure_history_ttl + Duration::from_secs(1);
        connector.prune_backoffs(t3);
        assert!(!connector.failed_ips.contains_key(&ip));
        assert!(!connector.failed_subnets.contains_key(&subnet));
        connector.record_failure(ip, subnet, t3, &policy);
        assert_eq!(connector.failed_ips[&ip].failures, 1);
        assert!(connector.is_backed_off(ip, subnet, t3 + Duration::from_secs(59), &policy));
        assert!(!connector.is_backed_off(ip, subnet, t3 + Duration::from_secs(60), &policy));
    }

    #[tokio::test]
    async fn fallback_proof_fanout_ignores_single_no_ledger_and_does_not_reward_rtt() {
        use xrpl_overlay::messages::{TMLedgerNode, TMReplyError};

        // 1) PeerDecisionModel must NOT improve RTT or decay timeout_ewma on negative replies.
        let mut pm = PeerDecisionModel::new();
        let peer2 = PeerId(2);
        pm.observe_connect_rtt(peer2, 200); // initial rtt_ewma_ms = 100.0
        let rtt_initial = pm.peer_rtt_ms(peer2).unwrap();
        pm.record_timeout(peer2, 500);
        let rtt_after_timeout = pm.peer_rtt_ms(peer2).unwrap();
        assert!(
            rtt_after_timeout > rtt_initial,
            "timeout must penalize peer rtt_ewma_ms"
        );
        // Simulate 1ms ReNoLedger reply (useful=false, bad_peer=false)
        pm.record_reply(peer2, 1, false, false);
        let rtt_after = pm.peer_rtt_ms(peer2).unwrap();
        assert_eq!(
            rtt_after, rtt_after_timeout,
            "negative ReNoLedger reply must not lower peer rtt_ewma_ms"
        );

        // 2) Full fallback fanout with 3 peers: peer 2 sends ReNoLedger immediately while
        // peer 3 responds later with a valid proof for the same cookie.
        let (state, _rx) = make_test_relay_state(vec![], 4).await;
        let ledger_hash = Hash256([0xAB; 32]);
        let key = Hash256([0xCD; 32]);
        let proof_key: ProofKey = (ledger_hash, key, TMLedgerMapType::LmAccountState);
        let cookie = 4242u32;

        let (tx, mut rx_waiter) = oneshot::channel();
        state
            .pending_proofs
            .lock()
            .unwrap()
            .insert(proof_key, (1, vec![tx]));
        let now = Instant::now();
        state.cookie_to_proof.lock().unwrap().insert(
            cookie,
            CookieProofEntry {
                proof_key,
                generation: 1,
                queried_peers: HashMap::from([
                    (PeerId(1), now),
                    (PeerId(2), now),
                    (PeerId(3), now),
                ]),
                timed_out_peers: HashSet::new(),
                fallback_pending: false,
                last_error_resp: None,
                unverified_resp: None,
            },
        );
        state
            .peer_model
            .lock()
            .unwrap()
            .observe_connect_rtt(PeerId(2), 200);
        let p2_rtt_before = state
            .peer_model
            .lock()
            .unwrap()
            .peer_rtt_ms(PeerId(2))
            .unwrap();

        // Unqueried peer 99 sends ReNoLedger -> must be ignored completely.
        handle_proof_ledger_data(
            &state,
            PeerId(99),
            xrpl_overlay::messages::TMLedgerData {
                ledger_hash,
                ledger_seq: 95_000_000,
                info_type: TMLedgerInfoType::LiAsNode,
                nodes: vec![],
                request_cookie: Some(cookie),
                error: Some(TMReplyError::ReNoLedger),
            },
        )
        .await;

        // Queried peer 2 responds immediately with ReNoLedger -> must NOT abort proof or lower RTT.
        handle_proof_ledger_data(
            &state,
            PeerId(2),
            xrpl_overlay::messages::TMLedgerData {
                ledger_hash,
                ledger_seq: 95_000_000,
                info_type: TMLedgerInfoType::LiAsNode,
                nodes: vec![],
                request_cookie: Some(cookie),
                error: Some(TMReplyError::ReNoLedger),
            },
        )
        .await;

        assert!(
            rx_waiter.try_recv().is_err(),
            "single ReNoLedger during fallback fanout must not abort waiting client"
        );
        assert!(
            state.cookie_to_proof.lock().unwrap().contains_key(&cookie),
            "cookie must be preserved while other queried peers remain"
        );
        let p2_rtt_after = state
            .peer_model
            .lock()
            .unwrap()
            .peer_rtt_ms(PeerId(2))
            .unwrap();
        assert_eq!(
            p2_rtt_after, p2_rtt_before,
            "peer 2 RTT must not be rewarded on ReNoLedger"
        );

        // Queried peer 3 responds later with a valid proof payload -> waiter receives it.
        let mut leaf_wire = vec![0xAA; 16];
        leaf_wire.extend_from_slice(key.as_bytes());
        leaf_wire.push(1u8); // SHAMap state leaf wire type
        let root_nid = xrpl_shamap::SHAMapNodeID::new(0, *key.as_bytes())
            .unwrap()
            .to_bytes()
            .to_vec();
        handle_proof_ledger_data(
            &state,
            PeerId(3),
            xrpl_overlay::messages::TMLedgerData {
                ledger_hash,
                ledger_seq: 95_000_000,
                info_type: TMLedgerInfoType::LiAsNode,
                nodes: vec![TMLedgerNode {
                    nodedata: leaf_wire.clone(),
                    nodeid: Some(root_nid),
                    id: None,
                    depth: None,
                }],
                request_cookie: Some(cookie),
                error: None,
            },
        )
        .await;

        let got = rx_waiter
            .try_recv()
            .expect("client should receive peer 3 proof");
        assert!(got.error.is_none());
        assert_eq!(got.path.len(), 1);
        assert_eq!(got.path[0], leaf_wire);
    }

    #[tokio::test]
    async fn connector_promotes_already_connected_seed_peer_without_eviction() {
        // Start a real mock XRPL overlay peer acting as our configured seed hub.
        let seed_sk = NodePrivateKey::from_secret_key(SecretKey::random());
        let seed_pk = seed_sk.derive_public_key(KeyType::Secp256k1).unwrap();
        let mut seed_cfg = OverlayConfig::new(seed_pk, seed_sk, "127.0.0.1:0".parse().unwrap());
        seed_cfg.transport_mode = TransportMode::Tls;
        let (seed_overlay, _seed_rx) = OverlayManager::start(seed_cfg).await.unwrap();
        let seed_addr = seed_overlay.local_addr();

        // Relay has max_peers=1 and seed_addr configured in `peers`, but seed_addr was
        // connected outside the seed dial loop (simulating discovery dial), so
        // connector.seed_peer_ids is initially empty while the peer table is full.
        let (state, _rx) = make_test_relay_state(vec![seed_addr.to_string()], 1).await;
        let connected_id = state
            .overlay
            .connect_with_mode(seed_addr, TransportMode::Tls)
            .await
            .unwrap();

        let mut connector = PeerConnectorState::default();
        assert!(connector.seed_peer_ids.is_empty());

        let policy = PeerConnectorPolicy::default();
        let _stats = run_peer_connector_cycle(&state, &mut connector, &policy).await;

        assert!(
            connector.seed_peer_ids.contains(&connected_id),
            "already-connected seed peer must be promoted into seed_peer_ids"
        );
        let live_peers = state.overlay.peers().await;
        assert_eq!(
            live_peers.len(),
            1,
            "must not evict any peer when seed hub is already connected"
        );
        assert_eq!(connector.prune_seed_ids(&live_peers), 1);
    }

    #[tokio::test]
    async fn oversized_and_malformed_proof_replies_penalize_peer_and_complete_waiter() {
        let (state, _rx) = make_test_relay_state(vec![], 4).await;
        let peer_id = PeerId(7);
        state
            .peer_model
            .lock()
            .unwrap()
            .observe_connect_rtt(peer_id, 20);

        let ledger_hash = Hash256([0x11; 32]);
        let key = Hash256([0x22; 32]);
        let proof_key: ProofKey = (ledger_hash, key, TMLedgerMapType::LmAccountState);

        // (a) Oversized TMLedgerData (257 nodes > MAX_LEDGER_DATA_NODES)
        let cookie_a = 9001u32;
        let (tx_a, mut rx_a) = oneshot::channel();
        state
            .pending_proofs
            .lock()
            .unwrap()
            .insert(proof_key, (1, vec![tx_a]));
        state.cookie_to_proof.lock().unwrap().insert(
            cookie_a,
            CookieProofEntry {
                proof_key,
                generation: 1,
                queried_peers: HashMap::from([(peer_id, Instant::now())]),
                timed_out_peers: HashSet::new(),
                fallback_pending: false,
                last_error_resp: None,
                unverified_resp: None,
            },
        );
        let oversized_nodes = vec![
            xrpl_overlay::messages::TMLedgerNode {
                nodedata: vec![0u8; 4],
                nodeid: None,
                id: None,
                depth: None,
            };
            MAX_LEDGER_DATA_NODES + 1
        ];
        handle_proof_ledger_data(
            &state,
            peer_id,
            xrpl_overlay::messages::TMLedgerData {
                ledger_hash,
                ledger_seq: 95_000_000,
                info_type: TMLedgerInfoType::LiAsNode,
                nodes: oversized_nodes,
                request_cookie: Some(cookie_a),
                error: None,
            },
        )
        .await;
        assert!(
            !state
                .cookie_to_proof
                .lock()
                .unwrap()
                .contains_key(&cookie_a),
            "oversized reply must remove peer and complete cookie"
        );
        assert!(
            rx_a.try_recv().is_ok(),
            "waiter must complete immediately without waiting for PROOF_TIMEOUT"
        );

        // (b) Malformed-node reply (error: None with 1 undecodable node collapsing to path: [])
        let cookie_b = 9002u32;
        let (tx_b, mut rx_b) = oneshot::channel();
        state
            .pending_proofs
            .lock()
            .unwrap()
            .insert(proof_key, (2, vec![tx_b]));
        state.cookie_to_proof.lock().unwrap().insert(
            cookie_b,
            CookieProofEntry {
                proof_key,
                generation: 2,
                queried_peers: HashMap::from([(peer_id, Instant::now())]),
                timed_out_peers: HashSet::new(),
                fallback_pending: false,
                last_error_resp: None,
                unverified_resp: None,
            },
        );
        handle_proof_ledger_data(
            &state,
            peer_id,
            xrpl_overlay::messages::TMLedgerData {
                ledger_hash,
                ledger_seq: 95_000_000,
                info_type: TMLedgerInfoType::LiAsNode,
                nodes: vec![xrpl_overlay::messages::TMLedgerNode {
                    nodedata: vec![0xFF],        // too short / undecodable node
                    nodeid: Some(vec![0xAA; 5]), // invalid nodeid length
                    id: None,
                    depth: None,
                }],
                request_cookie: Some(cookie_b),
                error: None,
            },
        )
        .await;
        assert!(
            !state
                .cookie_to_proof
                .lock()
                .unwrap()
                .contains_key(&cookie_b),
            "malformed-node reply must remove peer and complete cookie"
        );
        assert!(
            rx_b.try_recv().is_ok(),
            "waiter must complete immediately on malformed-node reply"
        );

        // After 2 bad_peer faults, PeerDecisionModel must classify peer_id as toxic for eviction.
        let sk = NodePrivateKey::from_secret_key(SecretKey::random());
        let pk = sk.derive_public_key(KeyType::Secp256k1).unwrap();
        let info = xrpl_overlay::PeerInfo {
            id: peer_id,
            addr: "203.0.113.7:51235".parse().unwrap(),
            direction: xrpl_overlay::PeerDirection::Outbound,
            tls: true,
            tls_version: Some("TLSv1.3".to_owned()),
            user_agent: None,
            state: xrpl_overlay::PeerState::Active,
            protocol_version: xrpl_overlay::ProtocolVersion { major: 2, minor: 1 },
            public_key: pk,
            closed_ledger: None,
            previous_ledger: None,
            ledger_seq: None,
            node_status: None,
            tracking: xrpl_overlay::TrackingState::Diverged,
            latency: None,
        };
        let evicted =
            state
                .peer_model
                .lock()
                .unwrap()
                .worst_eviction_candidate(&[info], 110.0, |_| false);
        assert!(
            matches!(evicted, Some((id, _)) if id == peer_id),
            "2 faults (oversized + malformed) must make peer toxic and evictable, got {evicted:?}"
        );

        // (c) PeerDisconnected prunes peer_id from cookie_to_proof and completes waiter.
        let cookie_c = 9003u32;
        let (tx_c, mut rx_c) = oneshot::channel();
        state
            .pending_proofs
            .lock()
            .unwrap()
            .insert(proof_key, (3, vec![tx_c]));
        state.cookie_to_proof.lock().unwrap().insert(
            cookie_c,
            CookieProofEntry {
                proof_key,
                generation: 3,
                queried_peers: HashMap::from([(peer_id, Instant::now())]),
                timed_out_peers: HashSet::new(),
                fallback_pending: false,
                last_error_resp: None,
                unverified_resp: None,
            },
        );
        prune_disconnected_peer_from_cookies(&state, peer_id);
        assert!(!state
            .cookie_to_proof
            .lock()
            .unwrap()
            .contains_key(&cookie_c));
        assert!(rx_c.try_recv().is_ok());
    }

    #[tokio::test]
    async fn unverified_proof_reply_during_header_inflight_does_not_reward_rtt_or_abort_honest_peer(
    ) {
        let (state, _rx) = make_test_relay_state(vec![], 4).await;
        let ledger_hash = Hash256([0x44; 32]);
        let key = Hash256([0x55; 32]);

        let proof_key: ProofKey = (ledger_hash, key, TMLedgerMapType::LmAccountState);
        let cookie = 9100u32;
        let (tx, mut rx_waiter) = oneshot::channel();
        state
            .pending_proofs
            .lock()
            .unwrap()
            .insert(proof_key, (1, vec![tx]));
        state.cookie_to_proof.lock().unwrap().insert(
            cookie,
            CookieProofEntry {
                proof_key,
                generation: 1,
                queried_peers: HashMap::from([
                    (PeerId(1), Instant::now()),
                    (PeerId(2), Instant::now()),
                ]),
                timed_out_peers: HashSet::new(),
                fallback_pending: false,
                last_error_resp: None,
                unverified_resp: None,
            },
        );
        state
            .peer_model
            .lock()
            .unwrap()
            .observe_connect_rtt(PeerId(1), 200);
        let rtt_before = state
            .peer_model
            .lock()
            .unwrap()
            .peer_rtt_ms(PeerId(1))
            .unwrap();

        // Fast PeerId(1) replies with a forged 1-leaf payload during header-in-flight window.
        let mut forged_leaf = vec![0xBE; 16];
        forged_leaf.extend_from_slice(key.as_bytes());
        forged_leaf.push(1u8);
        let root_nid = xrpl_shamap::SHAMapNodeID::new(0, *key.as_bytes())
            .unwrap()
            .to_bytes()
            .to_vec();
        handle_proof_ledger_data_with_verdict(
            &state,
            PeerId(1),
            xrpl_overlay::messages::TMLedgerData {
                ledger_hash,
                ledger_seq: 95_000_000,
                info_type: TMLedgerInfoType::LiAsNode,
                nodes: vec![xrpl_overlay::messages::TMLedgerNode {
                    nodedata: forged_leaf,
                    nodeid: Some(root_nid),
                    id: None,
                    depth: None,
                }],
                request_cookie: Some(cookie),
                error: None,
            },
            Some(ProofCacheVerdict::HeaderInFlight),
        )
        .await;

        let rtt_after = state
            .peer_model
            .lock()
            .unwrap()
            .peer_rtt_ms(PeerId(1))
            .unwrap();
        assert_eq!(
            rtt_after, rtt_before,
            "unverified proof reply during header-in-flight must NOT earn useful=true RTT reduction"
        );
        assert!(
            rx_waiter.try_recv().is_err(),
            "unverified reply must not abort pending honest PeerId(2)"
        );
        assert!(
            state.cookie_to_proof.lock().unwrap().contains_key(&cookie),
            "cookie must remain open for PeerId(2)"
        );
    }

    #[tokio::test]
    async fn stale_cookie_generation_cannot_complete_newer_pending_waiters() {
        let (state, _rx) = make_test_relay_state(vec![], 4).await;
        let ledger_hash = Hash256([0x66; 32]);
        let key = Hash256([0x77; 32]);
        let proof_key: ProofKey = (ledger_hash, key, TMLedgerMapType::LmAccountState);

        // Newer generation (gen = 2) is currently waiting in pending_proofs.
        let (tx_new, mut rx_new) = oneshot::channel();
        state
            .pending_proofs
            .lock()
            .unwrap()
            .insert(proof_key, (2, vec![tx_new]));

        // Stale cookie from expired generation (gen = 1) completes with an error.
        let stale_cookie = 9200u32;
        state.cookie_to_proof.lock().unwrap().insert(
            stale_cookie,
            CookieProofEntry {
                proof_key,
                generation: 1,
                queried_peers: HashMap::new(),
                timed_out_peers: HashSet::new(),
                fallback_pending: false,
                last_error_resp: None,
                unverified_resp: None,
            },
        );
        maybe_complete_failed_cookie(&state, stale_cookie);

        assert!(
            rx_new.try_recv().is_err(),
            "stale gen=1 cookie completion must not resolve gen=2 waiters"
        );
        assert!(
            state
                .pending_proofs
                .lock()
                .unwrap()
                .contains_key(&proof_key),
            "gen=2 pending_proofs entry must remain intact"
        );
    }

    #[tokio::test]
    async fn r9_mismatched_info_type_or_ledger_hash_penalizes_peer_and_wakes_waiter() {
        let (state, _rx) = make_test_relay_state(vec![], 4).await;
        let ledger_hash = Hash256([0x41; 32]);
        let wrong_hash = Hash256([0x42; 32]);
        let key = Hash256([0x43; 32]);
        let proof_key: ProofKey = (ledger_hash, key, TMLedgerMapType::LmAccountState);
        let peer = PeerId(77);

        for (cookie, info_type, resp_hash) in [
            (9301u32, TMLedgerInfoType::LiBase, ledger_hash),
            (9302u32, TMLedgerInfoType::LiAsNode, wrong_hash),
        ] {
            let (tx, mut rx) = oneshot::channel();
            state
                .pending_proofs
                .lock()
                .unwrap()
                .insert(proof_key, (cookie as u64, vec![tx]));
            let mut queried = HashMap::new();
            queried.insert(peer, Instant::now());
            state.cookie_to_proof.lock().unwrap().insert(
                cookie,
                CookieProofEntry {
                    proof_key,
                    generation: cookie as u64,
                    queried_peers: queried,
                    timed_out_peers: HashSet::new(),
                    fallback_pending: false,
                    last_error_resp: None,
                    unverified_resp: None,
                },
            );
            handle_proof_ledger_data_with_verdict(
                &state,
                peer,
                xrpl_overlay::messages::TMLedgerData {
                    ledger_hash: resp_hash,
                    ledger_seq: 95_000_000,
                    info_type,
                    nodes: vec![],
                    request_cookie: Some(cookie),
                    error: None,
                },
                None,
            )
            .await;
            assert!(
                !state.cookie_to_proof.lock().unwrap().contains_key(&cookie),
                "mismatched reply must complete and remove cookie {cookie}"
            );
            assert!(
                rx.try_recv().is_ok(),
                "mismatched reply must immediately wake pending waiter"
            );
        }
        let sk = NodePrivateKey::from_secret_key(SecretKey::random());
        let pk = sk.derive_public_key(KeyType::Secp256k1).unwrap();
        let info = xrpl_overlay::PeerInfo {
            id: peer,
            addr: "203.0.113.8:51235".parse().unwrap(),
            direction: xrpl_overlay::PeerDirection::Outbound,
            tls: true,
            tls_version: Some("TLSv1.3".to_owned()),
            user_agent: None,
            state: xrpl_overlay::PeerState::Active,
            protocol_version: xrpl_overlay::ProtocolVersion { major: 2, minor: 1 },
            public_key: pk,
            closed_ledger: None,
            previous_ledger: None,
            ledger_seq: None,
            node_status: None,
            tracking: xrpl_overlay::TrackingState::Diverged,
            latency: None,
        };
        let evicted =
            state
                .peer_model
                .lock()
                .unwrap()
                .worst_eviction_candidate(&[info], 110.0, |_| false);
        assert!(
            matches!(evicted, Some((id, _)) if id == peer),
            "peer must be marked toxic/evictable after 2 mismatched proof replies, got {evicted:?}"
        );
    }

    #[test]
    fn r9_propose_set_suppression_id_normalizes_and_dedup_bounds() {
        // Low-S (r=1, s=1) and high-S twin (r=1, s=n-1) for secp256k1 order n.
        let low_s = vec![0x30, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x01];
        let mut high_s = vec![0x30, 0x26, 0x02, 0x01, 0x01, 0x02, 0x21, 0x00];
        high_s.extend_from_slice(&[
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C,
            0xD0, 0x36, 0x41, 0x40,
        ]);
        let mut prop = xrpl_overlay::messages::TMProposeSet {
            propose_seq: 1,
            current_tx_hash: Hash256([0x11; 32]),
            node_pub_key: vec![0x02; 33],
            close_time: 100,
            signature: low_s,
            previous_ledger: Hash256([0x22; 32]),
            added_transactions: vec![],
            removed_transactions: vec![],
            checked_signature: Some(false),
            sig_preverified: false,
            hops: Some(0),
        };
        let id1 = prop.suppression_id();
        prop.signature = high_s;
        assert_eq!(
            id1,
            prop.suppression_id(),
            "suppression_id must normalize high-S ECDSA twin to identical dedup key"
        );
        let mut q = VecDeque::new();
        let mut s = HashSet::new();
        record_consensus_dedup(&mut q, &mut s, id1);
        assert!(s.contains(&id1));
        assert_eq!(q.len(), 1);
    }

    #[tokio::test]
    async fn silent_low_rtt_peer_penalized_and_evicted_on_hedged_proof_completions() {
        let (state, _rx) = make_test_relay_state(vec![], 4).await;
        let ledger_hash = Hash256([0x51; 32]);
        let key = Hash256([0x52; 32]);
        let proof_key: ProofKey = (ledger_hash, key, TMLedgerMapType::LmAccountState);

        {
            let mut pm = state.peer_model.lock().unwrap();
            pm.observe_connect_rtt(PeerId(1), 20);
            pm.observe_connect_rtt(PeerId(2), 80);
        }

        let mut leaf = vec![0xAB; 16];
        leaf.extend_from_slice(key.as_bytes());
        leaf.push(1u8);
        let root_nid = xrpl_shamap::SHAMapNodeID::new(0, *key.as_bytes())
            .unwrap()
            .to_bytes()
            .to_vec();

        for i in 1..=8u32 {
            let cookie = 9400 + i;
            let (tx, mut rx) = oneshot::channel();
            state
                .pending_proofs
                .lock()
                .unwrap()
                .insert(proof_key, (i as u64, vec![tx]));
            let now = Instant::now();
            let primary_sent = now - Duration::from_millis(80);
            let secondary_sent = now - Duration::from_millis(10);
            state.cookie_to_proof.lock().unwrap().insert(
                cookie,
                CookieProofEntry {
                    proof_key,
                    generation: i as u64,
                    queried_peers: HashMap::from([
                        (PeerId(1), primary_sent),
                        (PeerId(2), secondary_sent),
                    ]),
                    timed_out_peers: HashSet::new(),
                    fallback_pending: true,
                    last_error_resp: None,
                    unverified_resp: None,
                },
            );
            handle_proof_ledger_data_with_verdict(
                &state,
                PeerId(2),
                xrpl_overlay::messages::TMLedgerData {
                    ledger_hash,
                    ledger_seq: 95_000_000,
                    info_type: TMLedgerInfoType::LiAsNode,
                    nodes: vec![xrpl_overlay::messages::TMLedgerNode {
                        nodedata: leaf.clone(),
                        nodeid: Some(root_nid.clone()),
                        id: None,
                        depth: None,
                    }],
                    request_cookie: Some(cookie),
                    error: None,
                },
                Some(ProofCacheVerdict::Verified),
            )
            .await;
            assert!(rx.try_recv().is_ok());
        }

        let make_info = |id: PeerId, ip: &str| {
            let sk = NodePrivateKey::from_secret_key(SecretKey::random());
            let pk = sk.derive_public_key(KeyType::Secp256k1).unwrap();
            xrpl_overlay::PeerInfo {
                id,
                addr: ip.parse().unwrap(),
                direction: xrpl_overlay::PeerDirection::Outbound,
                tls: true,
                tls_version: Some("TLSv1.3".to_owned()),
                user_agent: None,
                state: xrpl_overlay::PeerState::Active,
                protocol_version: xrpl_overlay::ProtocolVersion { major: 2, minor: 1 },
                public_key: pk,
                closed_ledger: None,
                previous_ledger: None,
                ledger_seq: None,
                node_status: None,
                tracking: xrpl_overlay::TrackingState::Diverged,
                latency: None,
            }
        };
        let peers = vec![
            make_info(PeerId(1), "203.0.113.1:51235"),
            make_info(PeerId(2), "203.0.113.2:51235"),
        ];
        let ctx = PeerContext {
            overlay_rtt_ms: 120,
            seq_lag: 0.0,
            is_backfill: false,
            stalled: false,
        };
        let pm = state.peer_model.lock().unwrap();
        assert!(
            pm.score(PeerId(1), ctx) < pm.score(PeerId(2), ctx),
            "silent PeerId(1) must score below responding PeerId(2)"
        );
        assert_eq!(
            pm.fast_peer_count(&peers, 80.0),
            1,
            "silent PeerId(1) must be excluded from fast_peer_count"
        );
        let evicted = pm.worst_eviction_candidate(&peers, 110.0, |_| false);
        assert!(
            matches!(evicted, Some((id, _)) if id == PeerId(1)),
            "silent PeerId(1) must be selected by worst_eviction_candidate, got {evicted:?}"
        );
    }

    #[tokio::test]
    async fn regional_eviction_skips_when_discovered_peers_are_undialable() {
        let (state, _relay_rx) = make_test_relay_state(vec![], 4).await;
        let mut peer_overlays = Vec::new();
        for i in 1..=4u8 {
            let sk = NodePrivateKey::from_secret_key(SecretKey::random());
            let pk = sk.derive_public_key(KeyType::Secp256k1).unwrap();
            let mut cfg = OverlayConfig::new(pk, sk, format!("127.0.{i}.1:0").parse().unwrap());
            cfg.transport_mode = TransportMode::Tls;
            let (ov, _rx) = OverlayManager::start(cfg).await.unwrap();
            let addr = ov.local_addr();
            let pid = state
                .overlay
                .connect_with_mode(addr, TransportMode::Tls)
                .await
                .unwrap();
            state
                .peer_model
                .lock()
                .unwrap()
                .observe_connect_rtt(pid, 300);
            peer_overlays.push(ov);
        }

        let live = state.overlay.peers().await;
        assert_eq!(live.len(), 4);

        let policy = PeerConnectorPolicy::default();
        let mut connector = PeerConnectorState::default();
        let backed_off_addr: SocketAddr = "198.51.100.77:51235".parse().unwrap();
        connector.record_failure(
            backed_off_addr.ip(),
            peer_subnet_key(backed_off_addr.ip()),
            Instant::now(),
            &policy,
        );

        {
            let mut q = state.discovered_peers.lock().await;
            q.push_back(live[0].addr);
            q.push_back(backed_off_addr);
        }

        assert!(
            !has_dialable_discovered_candidate(
                &*state.discovered_peers.lock().await,
                &live,
                &connector,
                Instant::now(),
                &policy,
            ),
            "already-connected and backed-off discovered peers must not count as dialable"
        );

        let _ = run_peer_connector_cycle(&state, &mut connector, &policy).await;
        assert_eq!(
            state.overlay.peers().await.len(),
            4,
            "all 4 healthy >110ms peers must remain connected with zero evictions"
        );

        state.overlay.shutdown().await;
        for ov in peer_overlays {
            ov.shutdown().await;
        }
    }

    #[tokio::test]
    async fn two_peer_late_proof_survives_first_wait_and_skips_double_penalty() {
        use xrpl_codec::{serialize, serialize_for_signing, sf, STObject, STValue};
        use xrpl_crypto::{HashPrefix, KeyType, NodePrivateKey, SecretKey};
        use xrpl_overlay::messages::TMLedgerNode;

        let (state, _rx) = make_test_relay_state(vec![], 4).await;

        // Connect 2 loopback TLS peers so `handle_proof_request` runs the 2-peer first_wait path.
        let mut peer_overlays = Vec::new();
        for _ in 0..2 {
            let sk = NodePrivateKey::from_secret_key(SecretKey::random());
            let pk = sk.derive_public_key(KeyType::Secp256k1).unwrap();
            let mut cfg = OverlayConfig::new(pk, sk, "127.0.0.1:0".parse().unwrap());
            cfg.transport_mode = TransportMode::Tls;
            let (ov, _prx) = OverlayManager::start(cfg).await.unwrap();
            let addr = ov.local_addr();
            state
                .overlay
                .connect_with_mode(addr, TransportMode::Tls)
                .await
                .unwrap();
            peer_overlays.push(ov);
        }
        assert_eq!(state.overlay.peers().await.len(), 2);

        // Seed a 1-validator UNL + signed validation so `ledger_hash` is quorum-validated.
        let mk_kp = || {
            let sk = NodePrivateKey::from_secret_key(SecretKey::random());
            let pk = sk.derive_public_key(KeyType::Ed25519).unwrap();
            (sk, pk)
        };
        let (pub_m_sk, pub_m_pk) = mk_kp();
        let (pub_e_sk, pub_e_pk) = mk_kp();
        let (val_sk, val_pk) = mk_kp();

        let mut man = STObject::new();
        man.insert(sf::SEQUENCE, STValue::UInt32(1)).unwrap();
        man.insert(sf::PUBLIC_KEY, STValue::Vl(pub_m_pk.as_bytes().to_vec()))
            .unwrap();
        man.insert(
            sf::SIGNING_PUB_KEY,
            STValue::Vl(pub_e_pk.as_bytes().to_vec()),
        )
        .unwrap();
        let man_payload = serialize_for_signing(&man).unwrap();
        let msig = pub_m_sk
            .sign_prefixed(KeyType::Ed25519, HashPrefix::Manifest, &[&man_payload])
            .unwrap();
        let esig = pub_e_sk
            .sign_prefixed(KeyType::Ed25519, HashPrefix::Manifest, &[&man_payload])
            .unwrap();
        man.insert(sf::MASTER_SIGNATURE, STValue::Vl(msig.0))
            .unwrap();
        man.insert(sf::SIGNATURE, STValue::Vl(esig.0)).unwrap();
        let manifest_b64 = openssl::base64::encode_block(&serialize(&man).unwrap());
        let blob_json = serde_json::json!({
            "sequence": 1,
            "effective": 100,
            "expiration": 1000,
            "validators": [{
                "validation_public_key": hex::encode_upper(val_pk.as_bytes())
            }],
        })
        .to_string();
        let blob_sig = hex::encode(
            pub_e_sk
                .sign(KeyType::Ed25519, blob_json.as_bytes())
                .unwrap()
                .0,
        );
        let unl_json = serde_json::json!({
            "version": 1,
            "manifest": manifest_b64,
            "blob": openssl::base64::encode_block(blob_json.as_bytes()),
            "signature": blob_sig,
        })
        .to_string();

        let ledger_hash = Hash256([0x5Au8; 32]);
        let key = Hash256([0xA5u8; 32]);
        let mut val_obj = STObject::new();
        val_obj
            .insert(sf::FLAGS, STValue::UInt32(xrpl_codec::VF_FULL_VALIDATION))
            .unwrap();
        val_obj
            .insert(sf::LEDGER_SEQUENCE, STValue::UInt32(95_000_000))
            .unwrap();
        val_obj
            .insert(sf::SIGNING_TIME, STValue::UInt32(200))
            .unwrap();
        val_obj
            .insert(sf::LEDGER_HASH, STValue::Hash256(ledger_hash))
            .unwrap();
        xrpl_codec::sign::sign_validation(
            &mut val_obj,
            val_pk.as_public_key(),
            val_sk.as_secret_key(),
        )
        .unwrap();
        let val_bytes = serialize(&val_obj).unwrap();

        let mut verifier = LightVerifier::new(&hex::encode(pub_m_pk.as_bytes())).unwrap();
        verifier.ingest_unl(&unl_json, 200).unwrap();
        assert!(
            verifier
                .verify_validation_bytes_at(&val_bytes, 200)
                .unwrap()
                .quorum_met
        );
        assert!(verifier.is_quorum_validated(ledger_hash.as_bytes()));
        *state.edge_verifier.write().await = verifier;

        let st_req = Arc::clone(&state);
        let req_task = tokio::spawn(async move {
            crate::requests::handle_proof_request(
                &st_req,
                "203.0.113.5".parse().unwrap(),
                "late-2peer".to_owned(),
                hex::encode(ledger_hash.as_bytes()),
                hex::encode(key.as_bytes()),
                "state".to_owned(),
            )
            .await
        });

        // Wait past PROOF_FIRST_TRY_TIMEOUT (350ms) and verify the 2-peer cookie was NOT aborted.
        let mut cookie_and_peer = None;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(25)).await;
            let guard = state.cookie_to_proof.lock().unwrap();
            if let Some((&c, e)) = guard.iter().next() {
                if !e.fallback_pending {
                    assert!(
                        !e.queried_peers.is_empty(),
                        "primary/secondary must remain in queried_peers after first_wait"
                    );
                    assert!(
                        !e.timed_out_peers.is_empty(),
                        "timed-out peer must be recorded in timed_out_peers"
                    );
                    let pid = *e.timed_out_peers.iter().next().unwrap();
                    cookie_and_peer = Some((c, pid));
                    break;
                }
            }
        }
        let (cookie, late_peer) =
            cookie_and_peer.expect("cookie must survive first_wait with timed_out_peers populated");
        assert!(
            !req_task.is_finished(),
            "2-peer request must not abort with ReNoLedger"
        );

        let mut leaf = vec![0x11u8; 40];
        leaf.extend_from_slice(key.as_bytes());
        leaf.push(1u8);
        let root_nid = xrpl_shamap::SHAMapNodeID::root().to_bytes().to_vec();
        handle_proof_ledger_data_with_verdict(
            &state,
            late_peer,
            xrpl_overlay::messages::TMLedgerData {
                ledger_hash,
                ledger_seq: 95_000_000,
                info_type: TMLedgerInfoType::LiAsNode,
                nodes: vec![TMLedgerNode {
                    nodedata: leaf.clone(),
                    nodeid: Some(root_nid.clone()),
                    id: None,
                    depth: None,
                }],
                request_cookie: Some(cookie),
                error: None,
            },
            Some(ProofCacheVerdict::Verified),
        )
        .await;

        match req_task.await.unwrap() {
            ServerMsg::ProofRes {
                error: None,
                path_hex,
                ..
            } => assert!(
                !path_hex.is_empty(),
                "late valid reply must yield verified proof"
            ),
            other => panic!("expected verified ProofRes, got {other:?}"),
        }

        // (b) Already timed-out peer in `timed_out_peers` must NOT be double-penalized by
        // `record_hedge_miss` when another peer later delivers a verified reply.
        let p_slow = PeerId(901);
        let p_fast = PeerId(902);
        let rtt_after_timeout = {
            let mut pm = state.peer_model.lock().unwrap();
            pm.observe_connect_rtt(p_slow, 120);
            pm.record_timeout(p_slow, PROOF_FIRST_TRY_TIMEOUT.as_millis() as u64);
            pm.peer_rtt_ms(p_slow).unwrap()
        };
        let proof_key2: ProofKey = (Hash256([0x6Bu8; 32]), key, TMLedgerMapType::LmAccountState);
        let cookie2 = 7777u32;
        let (tx2, mut rx2) = oneshot::channel();
        state
            .pending_proofs
            .lock()
            .unwrap()
            .insert(proof_key2, (1, vec![tx2]));
        let now = Instant::now();
        state.cookie_to_proof.lock().unwrap().insert(
            cookie2,
            CookieProofEntry {
                proof_key: proof_key2,
                generation: 1,
                queried_peers: HashMap::from([
                    (p_slow, now - Duration::from_millis(500)),
                    (p_fast, now - Duration::from_millis(10)),
                ]),
                timed_out_peers: HashSet::from([p_slow]),
                fallback_pending: false,
                last_error_resp: None,
                unverified_resp: None,
            },
        );
        handle_proof_ledger_data_with_verdict(
            &state,
            p_fast,
            xrpl_overlay::messages::TMLedgerData {
                ledger_hash: proof_key2.0,
                ledger_seq: 95_000_000,
                info_type: TMLedgerInfoType::LiAsNode,
                nodes: vec![TMLedgerNode {
                    nodedata: leaf.clone(),
                    nodeid: Some(root_nid.clone()),
                    id: None,
                    depth: None,
                }],
                request_cookie: Some(cookie2),
                error: None,
            },
            Some(ProofCacheVerdict::Verified),
        )
        .await;
        assert!(rx2.try_recv().is_ok());
        let rtt_after_reply = state
            .peer_model
            .lock()
            .unwrap()
            .peer_rtt_ms(p_slow)
            .unwrap();
        assert_eq!(
            rtt_after_reply, rtt_after_timeout,
            "peer already in timed_out_peers must not incur a second hedge-miss penalty"
        );

        // (c) Simultaneous dual-cast silent blackhole peer (sent_at - other_sent_at < PROOF_HEDGE_DELAY)
        // must accrue dual-cast losses and become evictable after repeated wins by another peer.
        let p_blackhole = PeerId(903);
        state
            .peer_model
            .lock()
            .unwrap()
            .observe_connect_rtt(p_blackhole, 16);
        for round in 0..6u32 {
            let pk_dc: ProofKey = (
                Hash256([0x70u8.wrapping_add(round as u8); 32]),
                key,
                TMLedgerMapType::LmAccountState,
            );
            let c_dc = 8800u32 + round;
            let (tx_dc, _rx_dc) = oneshot::channel();
            state
                .pending_proofs
                .lock()
                .unwrap()
                .insert(pk_dc, (1, vec![tx_dc]));
            let t_send = Instant::now() - Duration::from_millis(20);
            state.cookie_to_proof.lock().unwrap().insert(
                c_dc,
                CookieProofEntry {
                    proof_key: pk_dc,
                    generation: 1,
                    queried_peers: HashMap::from([(p_blackhole, t_send), (p_fast, t_send)]),
                    timed_out_peers: HashSet::new(),
                    fallback_pending: false,
                    last_error_resp: None,
                    unverified_resp: None,
                },
            );
            handle_proof_ledger_data_with_verdict(
                &state,
                p_fast,
                xrpl_overlay::messages::TMLedgerData {
                    ledger_hash: pk_dc.0,
                    ledger_seq: 95_000_000,
                    info_type: TMLedgerInfoType::LiAsNode,
                    nodes: vec![TMLedgerNode {
                        nodedata: leaf.clone(),
                        nodeid: Some(root_nid.clone()),
                        id: None,
                        depth: None,
                    }],
                    request_cookie: Some(c_dc),
                    error: None,
                },
                Some(ProofCacheVerdict::Verified),
            )
            .await;
        }
        let sk = xrpl_crypto::NodePrivateKey::from_secret_key(xrpl_crypto::SecretKey::random());
        let pk_bh = sk
            .derive_public_key(xrpl_crypto::KeyType::Secp256k1)
            .unwrap();
        let bh_info = xrpl_overlay::PeerInfo {
            id: p_blackhole,
            addr: "203.0.113.99:51235".parse().unwrap(),
            direction: xrpl_overlay::PeerDirection::Outbound,
            tls: true,
            tls_version: Some("TLSv1.3".to_owned()),
            user_agent: None,
            state: xrpl_overlay::PeerState::Active,
            protocol_version: xrpl_overlay::ProtocolVersion { major: 2, minor: 1 },
            public_key: pk_bh,
            closed_ledger: None,
            previous_ledger: None,
            ledger_seq: None,
            node_status: None,
            tracking: xrpl_overlay::TrackingState::Diverged,
            latency: None,
        };
        let evicted =
            state
                .peer_model
                .lock()
                .unwrap()
                .worst_eviction_candidate(&[bh_info], 110.0, |_| false);
        assert!(
            matches!(evicted, Some((id, _)) if id == p_blackhole),
            "silent dual-cast blackhole peer must be selected for toxic eviction, got {evicted:?}"
        );

        state.overlay.shutdown().await;
        for ov in peer_overlays {
            ov.shutdown().await;
        }
    }

    fn make_single_validator_verifier(
    ) -> (LightVerifier, NodePrivateKey, xrpl_crypto::NodePublicKey) {
        use xrpl_codec::{serialize, serialize_for_signing, sf, STObject, STValue};
        use xrpl_crypto::{HashPrefix, KeyType, NodePrivateKey, SecretKey};

        let mk_kp = || {
            let sk = NodePrivateKey::from_secret_key(SecretKey::random());
            let pk = sk.derive_public_key(KeyType::Ed25519).unwrap();
            (sk, pk)
        };
        let (pub_m_sk, pub_m_pk) = mk_kp();
        let (pub_e_sk, pub_e_pk) = mk_kp();
        let (val_sk, val_pk) = mk_kp();

        let mut man = STObject::new();
        man.insert(sf::SEQUENCE, STValue::UInt32(1)).unwrap();
        man.insert(sf::PUBLIC_KEY, STValue::Vl(pub_m_pk.as_bytes().to_vec()))
            .unwrap();
        man.insert(
            sf::SIGNING_PUB_KEY,
            STValue::Vl(pub_e_pk.as_bytes().to_vec()),
        )
        .unwrap();
        let man_payload = serialize_for_signing(&man).unwrap();
        let msig = pub_m_sk
            .sign_prefixed(KeyType::Ed25519, HashPrefix::Manifest, &[&man_payload])
            .unwrap();
        let esig = pub_e_sk
            .sign_prefixed(KeyType::Ed25519, HashPrefix::Manifest, &[&man_payload])
            .unwrap();
        man.insert(sf::MASTER_SIGNATURE, STValue::Vl(msig.0))
            .unwrap();
        man.insert(sf::SIGNATURE, STValue::Vl(esig.0)).unwrap();
        let manifest_b64 = openssl::base64::encode_block(&serialize(&man).unwrap());
        let blob_json = serde_json::json!({
            "sequence": 1,
            "effective": 100,
            "expiration": 1000,
            "validators": [{
                "validation_public_key": hex::encode_upper(val_pk.as_bytes())
            }],
        })
        .to_string();
        let blob_sig = hex::encode(
            pub_e_sk
                .sign(KeyType::Ed25519, blob_json.as_bytes())
                .unwrap()
                .0,
        );
        let unl_json = serde_json::json!({
            "version": 1,
            "manifest": manifest_b64,
            "blob": openssl::base64::encode_block(blob_json.as_bytes()),
            "signature": blob_sig,
        })
        .to_string();

        let mut verifier = LightVerifier::new(&hex::encode(pub_m_pk.as_bytes())).unwrap();
        verifier.ingest_unl(&unl_json, 200).unwrap();
        (verifier, val_sk, val_pk)
    }

    fn sign_test_validation(
        val_sk: &NodePrivateKey,
        val_pk: &xrpl_crypto::NodePublicKey,
        ledger_seq: u32,
        ledger_hash: Hash256,
    ) -> Vec<u8> {
        use xrpl_codec::{serialize, sf, STObject, STValue};

        let mut val_obj = STObject::new();
        val_obj
            .insert(sf::FLAGS, STValue::UInt32(xrpl_codec::VF_FULL_VALIDATION))
            .unwrap();
        val_obj
            .insert(sf::LEDGER_SEQUENCE, STValue::UInt32(ledger_seq))
            .unwrap();
        val_obj
            .insert(sf::SIGNING_TIME, STValue::UInt32(200))
            .unwrap();
        val_obj
            .insert(sf::LEDGER_HASH, STValue::Hash256(ledger_hash))
            .unwrap();
        xrpl_codec::sign::sign_validation(
            &mut val_obj,
            val_pk.as_public_key(),
            val_sk.as_secret_key(),
        )
        .unwrap();
        serialize(&val_obj).unwrap()
    }

    #[tokio::test]
    async fn replay_floor_rejection_does_not_penalize_peer_and_rejects_request_locally() {
        use xrpl_overlay::messages::TMLedgerNode;

        let (state, _rx) = make_test_relay_state(vec![], 4).await;
        let (mut verifier, val_sk, val_pk) = make_single_validator_verifier();

        // Build a valid single-leaf state SHAMap for ledger N.
        let key = Hash256([0xA5u8; 32]);
        let mut leaf = vec![0x11u8; 40];
        leaf.extend_from_slice(key.as_bytes());
        let state_root =
            xrpl_crypto::sha512_half_prefixed(xrpl_crypto::HashPrefix::LeafNode, &[&leaf]);
        let mut leaf_wire = leaf.clone();
        leaf_wire.push(1u8); // wire type 1 = account state leaf

        let seq_n = 95_000_000u32;
        let mut hdr_n = LedgerHeader {
            ledger_seq: seq_n,
            drops: 100_000_000_000,
            parent_hash: [0x01; 32],
            tx_hash: [0x02; 32],
            account_hash: state_root,
            parent_close_time: 190,
            close_time: 200,
            close_time_resolution: 10,
            close_flags: 0,
            hash: [0u8; 32],
            validated: true,
            accepted: true,
        };
        let raw_hdr_n = hdr_n.encode_raw(false);
        hdr_n.hash = xrpl_light_core::decode_header_bytes(&raw_hdr_n)
            .unwrap()
            .hash;
        let lh_n = Hash256(hdr_n.hash);

        let val_n = sign_test_validation(&val_sk, &val_pk, seq_n, lh_n);
        assert!(
            verifier
                .verify_validation_bytes_at(&val_n, 200)
                .unwrap()
                .quorum_met
        );
        assert!(
            verifier
                .verify_ledger_header_bytes(&raw_hdr_n)
                .unwrap()
                .quorum_validated
        );

        // Advance latest_quorum_seq to N + 300 with only 1 intervening quorum hash so N remains
        // retained in `quorum_ledgers` (cap 256) while falling below the replay floor (N + 300 - 256).
        let lh_tip = Hash256([0xEEu8; 32]);
        let val_tip = sign_test_validation(&val_sk, &val_pk, seq_n + 300, lh_tip);
        assert!(
            verifier
                .verify_validation_bytes_at(&val_tip, 200)
                .unwrap()
                .quorum_met
        );
        assert!(verifier.is_quorum_validated(lh_n.as_bytes()));
        assert!(is_ledger_seq_below_replay_floor(&verifier, seq_n));

        *state.edge_verifier.write().await = verifier;

        // (a) Deliver a valid proof for stale ledger N through handle_proof_ledger_data.
        // The peer must NOT be penalized (bad_replies stays 0).
        let peer_id = PeerId(42);
        state
            .peer_model
            .lock()
            .unwrap()
            .observe_connect_rtt(peer_id, 25);
        let proof_key: ProofKey = (lh_n, key, TMLedgerMapType::LmAccountState);
        let cookie = 4242u32;
        let (tx, mut rx) = oneshot::channel();
        state
            .pending_proofs
            .lock()
            .unwrap()
            .insert(proof_key, (1, vec![tx]));
        state.cookie_to_proof.lock().unwrap().insert(
            cookie,
            CookieProofEntry {
                proof_key,
                generation: 1,
                queried_peers: HashMap::from([(peer_id, Instant::now())]),
                timed_out_peers: HashSet::new(),
                fallback_pending: false,
                last_error_resp: None,
                unverified_resp: None,
            },
        );

        let root_nid = xrpl_shamap::SHAMapNodeID::root().to_bytes().to_vec();
        handle_proof_ledger_data(
            &state,
            peer_id,
            xrpl_overlay::messages::TMLedgerData {
                ledger_hash: lh_n,
                ledger_seq: seq_n,
                info_type: TMLedgerInfoType::LiAsNode,
                nodes: vec![TMLedgerNode {
                    nodedata: leaf_wire,
                    nodeid: Some(root_nid),
                    id: None,
                    depth: None,
                }],
                request_cookie: Some(cookie),
                error: None,
            },
        )
        .await;

        let delivered = rx.try_recv().expect("waiter should complete immediately");
        assert!(delivered.error.is_some());
        let (_obs, _replies, bad_replies) = state
            .peer_model
            .lock()
            .unwrap()
            .peer_stats_snapshot(peer_id)
            .expect("peer should exist in model");
        assert_eq!(
            bad_replies, 0,
            "replay-floor rejection must not penalize honest peer as corrupt"
        );

        // (b) Connect a loopback peer and confirm handle_proof_request rejects N locally without
        // sending any TMGetLedger upstream.
        let p_sk = NodePrivateKey::from_secret_key(SecretKey::random());
        let p_pk = p_sk.derive_public_key(KeyType::Secp256k1).unwrap();
        let mut p_cfg = OverlayConfig::new(p_pk, p_sk, "127.0.0.1:0".parse().unwrap());
        p_cfg.transport_mode = TransportMode::Tls;
        let (peer_ov, mut peer_rx) = OverlayManager::start(p_cfg).await.unwrap();
        state
            .overlay
            .connect_with_mode(peer_ov.local_addr(), TransportMode::Tls)
            .await
            .unwrap();

        let res = crate::requests::handle_proof_request(
            &state,
            "203.0.113.10".parse().unwrap(),
            "stale-req".to_owned(),
            hex::encode(lh_n.as_bytes()),
            hex::encode(key.as_bytes()),
            "state".to_owned(),
        )
        .await;
        match res {
            ServerMsg::ProofRes { error: Some(e), .. } => {
                assert!(
                    e.contains("anti-replay floor"),
                    "expected anti-replay floor rejection, got: {e}"
                );
            }
            other => panic!("expected anti-replay floor error, got {other:?}"),
        }

        // Confirm no TMGetLedger reached the connected peer.
        let mut got_get_ledger = false;
        while let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_millis(80), peer_rx.recv()).await
        {
            if matches!(
                ev,
                OverlayEvent::Message {
                    message: PeerMessage::GetLedger(_),
                    ..
                }
            ) {
                got_get_ledger = true;
            }
        }
        assert!(
            !got_get_ledger,
            "stale ledger below replay floor must not trigger upstream TMGetLedger"
        );

        state.overlay.shutdown().await;
        peer_ov.shutdown().await;
    }

    #[tokio::test]
    async fn empty_tx_root_ledger_returns_local_exclusion_without_querying_or_scoring_peers() {
        let (state, _rx) = make_test_relay_state(vec![], 4).await;
        let (mut verifier, val_sk, val_pk) = make_single_validator_verifier();

        let seq = 95_000_100u32;
        let mut hdr = LedgerHeader {
            ledger_seq: seq,
            drops: 100_000_000_000,
            parent_hash: [0x11; 32],
            tx_hash: [0u8; 32], // empty transaction tree
            account_hash: [0x22; 32],
            parent_close_time: 190,
            close_time: 200,
            close_time_resolution: 10,
            close_flags: 0,
            hash: [0u8; 32],
            validated: true,
            accepted: true,
        };
        let raw_hdr = hdr.encode_raw(false);
        hdr.hash = xrpl_light_core::decode_header_bytes(&raw_hdr).unwrap().hash;
        let lh = Hash256(hdr.hash);

        let val_bytes = sign_test_validation(&val_sk, &val_pk, seq, lh);
        assert!(
            verifier
                .verify_validation_bytes_at(&val_bytes, 200)
                .unwrap()
                .quorum_met
        );
        assert!(
            verifier
                .verify_ledger_header_bytes(&raw_hdr)
                .unwrap()
                .quorum_validated
        );
        *state.edge_verifier.write().await = verifier;

        let p_sk = NodePrivateKey::from_secret_key(SecretKey::random());
        let p_pk = p_sk.derive_public_key(KeyType::Secp256k1).unwrap();
        let mut p_cfg = OverlayConfig::new(p_pk, p_sk, "127.0.0.1:0".parse().unwrap());
        p_cfg.transport_mode = TransportMode::Tls;
        let (peer_ov, mut peer_rx) = OverlayManager::start(p_cfg).await.unwrap();
        let peer_id = state
            .overlay
            .connect_with_mode(peer_ov.local_addr(), TransportMode::Tls)
            .await
            .unwrap();
        state
            .peer_model
            .lock()
            .unwrap()
            .observe_connect_rtt(peer_id, 30);
        let stats_before = state
            .peer_model
            .lock()
            .unwrap()
            .peer_stats_snapshot(peer_id);

        for i in 0u8..6 {
            let key = Hash256([i.wrapping_add(1); 32]);
            let res = crate::requests::handle_proof_request(
                &state,
                "203.0.113.11".parse().unwrap(),
                format!("empty-tx-{i}"),
                hex::encode(lh.as_bytes()),
                hex::encode(key.as_bytes()),
                "tx".to_owned(),
            )
            .await;
            match res {
                ServerMsg::ProofRes {
                    error: None,
                    ledger_header_hex: Some(hdr_hex),
                    path_hex,
                    ..
                } => {
                    assert!(
                        path_hex.is_empty(),
                        "empty tx root exclusion proof must have empty path"
                    );
                    let hdr_bytes = hex::decode(hdr_hex).unwrap();
                    let ev = state.edge_verifier.read().await;
                    let verified = ev
                        .verify_tx_proof_bytes(lh.as_bytes(), Some(&hdr_bytes), key.as_bytes(), &[])
                        .expect("empty-path exclusion proof must verify against zero tx_hash");
                    assert!(verified.tx.is_none());
                }
                other => panic!("expected successful empty-path ProofRes, got {other:?}"),
            }
        }

        // Confirm no TMGetLedger was sent to the peer and peer_model stats are untouched.
        let mut got_get_ledger = false;
        while let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_millis(80), peer_rx.recv()).await
        {
            if matches!(
                ev,
                OverlayEvent::Message {
                    message: PeerMessage::GetLedger(_),
                    ..
                }
            ) {
                got_get_ledger = true;
            }
        }
        assert!(
            !got_get_ledger,
            "zero-root tx proof requests must be answered locally without sending TMGetLedger"
        );
        let stats_after = state
            .peer_model
            .lock()
            .unwrap()
            .peer_stats_snapshot(peer_id);
        assert_eq!(
            stats_after, stats_before,
            "peer model statistics must remain unchanged for local empty-root exclusion proofs"
        );

        state.overlay.shutdown().await;
        peer_ov.shutdown().await;
    }

    #[tokio::test]
    async fn queued_endpoints_after_peer_disconnect_does_not_recreate_budget_entry() {
        use xrpl_overlay::messages::{TMEndpointV2, TMEndpoints};

        let (state, event_rx) = make_test_relay_state(vec![], 4).await;

        let p_sk = NodePrivateKey::from_secret_key(SecretKey::random());
        let p_pk = p_sk.derive_public_key(KeyType::Secp256k1).unwrap();
        let mut p_cfg = OverlayConfig::new(p_pk, p_sk, "127.0.0.1:0".parse().unwrap());
        p_cfg.transport_mode = TransportMode::Tls;
        let (peer_ov, mut peer_rx) = OverlayManager::start(p_cfg).await.unwrap();

        let _relay_peer_id = state
            .overlay
            .connect_with_mode(peer_ov.local_addr(), TransportMode::Tls)
            .await
            .unwrap();

        // Wait for the remote side to see the inbound relay connection so it can send Endpoints.
        let remote_id = loop {
            match tokio::time::timeout(Duration::from_secs(2), peer_rx.recv())
                .await
                .expect("timed out waiting for peer connect")
                .expect("peer_rx closed")
            {
                OverlayEvent::PeerConnected(info) => break info.id,
                _ => continue,
            }
        };

        // Queue a bulk Endpoints message and immediately disconnect BEFORE polling `event_rx`
        // so `PeerDisconnected` (lifecycle lane) is delivered ahead of `Endpoints` (bulk lane).
        peer_ov
            .send_to(
                remote_id,
                &PeerMessage::Endpoints(TMEndpoints {
                    version: 2,
                    endpoints_v2: vec![TMEndpointV2 {
                        endpoint: "203.0.113.42:51235".to_owned(),
                        hops: 0,
                    }],
                }),
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let _ = peer_ov.disconnect(remote_id).await;
        tokio::time::sleep(Duration::from_millis(100)).await;

        // Drain all already-queued events (PeerConnected, PeerDisconnected on lifecycle lane,
        // and Endpoints on bulk lane) and stop immediately once the receiver is idle.
        let (stop_tx, stop_rx) = oneshot::channel();
        let _ = stop_tx.send(());
        let endpoints_budget =
            run_overlay_loop_inner(Arc::clone(&state), event_rx, Some(stop_rx)).await;
        assert!(
            endpoints_budget.is_empty(),
            "disconnected peer must not leave a recreated entry in endpoints_budget: {endpoints_budget:?}"
        );
        assert!(
            state.discovered_peers.lock().await.is_empty(),
            "queued Endpoints from disconnected peer must be ignored"
        );

        state.overlay.shutdown().await;
        peer_ov.shutdown().await;
    }
}
