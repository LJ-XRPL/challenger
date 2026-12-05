//! Proof peer scoring, local-hub prioritization, 300ms/700ms hedged dispatch,
//! and immutable `tx` proof LRU caching for `xrpl-light-relay`.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use tokio::sync::oneshot;
use xrpl_crypto::Hash256;
use xrpl_overlay::{PeerId, PeerInfo, TMProofPathResponse};

/// Delay before hedging a proof request to the #2 ranked peer.
pub(crate) const HEDGE_1_DELAY: Duration = Duration::from_millis(300);
/// Delay from initial dispatch before hedging to the #3 ranked peer.
pub(crate) const HEDGE_2_DELAY: Duration = Duration::from_millis(700);
/// Maximum number of ranked peers to hedge across (primary + 2 speculative hedges).
pub(crate) const MAX_HEDGE_PEERS: usize = 3;

/// TTL for immutable `TMLedgerMapType::LmTransaction` proofs (10 minutes).
pub(crate) const TX_PROOF_CACHE_TTL: Duration = Duration::from_secs(600);
/// Maximum LRU capacity for immutable `tx` proofs.
pub(crate) const TX_PROOF_CACHE_CAPACITY: usize = 4096;

/// Maximum number of hot state accounts to pre-warm on each `ledgerClosed`.
pub(crate) const HOT_PREWARM_CAP: usize = 64;
/// Bounded concurrency for background pre-warming so live requests are never starved.
pub(crate) const HOT_PREWARM_CONCURRENCY: usize = 8;

const EWMA_ALPHA: f64 = 0.25;
const DEFAULT_INITIAL_RTT_MS: f64 = 120.0;
const LOCAL_HUB_INITIAL_RTT_MS: f64 = 10.0;
const LOCAL_HUB_BONUS_MS: f64 = 80.0;
const CONFIGURED_HUB_BONUS_MS: f64 = 40.0;
const TIMEOUT_RATE_WEIGHT_MS: f64 = 800.0;
const ACTIVE_BACKOFF_PENALTY_MS: f64 = 10_000.0;
const CONSECUTIVE_TIMEOUT_STEP_MS: f64 = 2_000.0;
const BASE_BACKOFF_MS: u64 = 2_000;
const MAX_BACKOFF_MS: u64 = 60_000;
const RECOVERY_HALF_LIFE_SECS: f64 = 30.0;
const MAX_TRACKED_PEERS: usize = 512;

/// Returns true if `ip` is loopback, RFC1918 private, link-local, or IPv6 ULA.
pub(crate) fn is_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                v4.is_loopback() || v4.is_private() || v4.is_link_local()
            } else {
                v6.is_loopback()
                    || (v6.segments()[0] & 0xfe00) == 0xfc00
                    || (v6.segments()[0] & 0xffc0) == 0xfe80
            }
        }
    }
}

/// Returns true if `target` (e.g. `challenger-eu-hub:51235` or `127.0.0.1:51235`)
/// names a local or dedicated Challenger hub host.
pub(crate) fn is_local_hub_target(target: &str, resolved_ip: IpAddr) -> bool {
    if is_local_ip(resolved_ip) {
        return true;
    }
    let host = extract_host(target).to_ascii_lowercase();
    host == "localhost"
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || (host.starts_with("challenger-") && host.ends_with("-hub"))
}

fn extract_host(target: &str) -> &str {
    if let Some(rest) = target.strip_prefix('[') {
        rest.split(']').next().unwrap_or(target)
    } else {
        target.rsplit_once(':').map_or(target, |(h, _)| h)
    }
}

/// Per-peer proof routing metrics tracked by [`ProofRouter`].
#[derive(Debug, Clone)]
pub(crate) struct PeerProofMetrics {
    pub rtt_ewma_ms: f64,
    pub successes: u64,
    pub timeouts: u64,
    pub consecutive_timeouts: u32,
    pub is_configured_hub: bool,
    pub is_local_hub: bool,
    pub backoff_until: Option<Instant>,
    pub last_timeout_at: Option<Instant>,
    pub last_success_at: Option<Instant>,
}

impl PeerProofMetrics {
    fn new(initial_rtt_ms: f64, is_configured_hub: bool, is_local_hub: bool) -> Self {
        Self {
            rtt_ewma_ms: initial_rtt_ms.clamp(1.0, 2_000.0),
            successes: 0,
            timeouts: 0,
            consecutive_timeouts: 0,
            is_configured_hub: is_configured_hub || is_local_hub,
            is_local_hub,
            backoff_until: None,
            last_timeout_at: None,
            last_success_at: None,
        }
    }

    /// Fraction of proof requests that timed out (`[0.0, 1.0]`).
    pub(crate) fn timeout_rate(&self) -> f64 {
        let total = self.successes.saturating_add(self.timeouts);
        if total == 0 {
            0.0
        } else {
            self.timeouts as f64 / total as f64
        }
    }

    /// True if this peer is currently inside an active exponential timeout backoff window.
    pub(crate) fn in_backoff(&self, now: Instant) -> bool {
        self.backoff_until.is_some_and(|until| now < until)
    }

    /// Lower effective cost (ms) means higher priority for `TMGetLedger` dispatch.
    fn effective_cost_ms(&self, now: Instant) -> f64 {
        let mut cost = self.rtt_ewma_ms;
        cost += self.timeout_rate() * TIMEOUT_RATE_WEIGHT_MS;

        let in_active_backoff = self.in_backoff(now);
        if in_active_backoff {
            cost += ACTIVE_BACKOFF_PENALTY_MS
                + f64::from(self.consecutive_timeouts.min(8)) * CONSECUTIVE_TIMEOUT_STEP_MS;
        } else if self.consecutive_timeouts > 0 {
            // Exponential recovery after the backoff window expires so recovered peers
            // gradually regain priority and fully reset on their next successful reply.
            let elapsed_secs = self
                .backoff_until
                .map_or(0.0, |until| now.saturating_duration_since(until).as_secs_f64());
            let decay = 0.5_f64.powf(elapsed_secs / RECOVERY_HALF_LIFE_SECS);
            cost += f64::from(self.consecutive_timeouts.min(8)) * 500.0 * decay;
        }

        // Apply configured/local hub priority boost when the hub is healthy (not in active backoff).
        if !in_active_backoff {
            if self.is_local_hub {
                cost -= LOCAL_HUB_BONUS_MS;
            } else if self.is_configured_hub {
                cost -= CONFIGURED_HUB_BONUS_MS;
            }
        }

        cost
    }
}

/// Scores and ranks connected XRPL peers for `TMGetLedger` proof dispatch.
#[derive(Debug, Default)]
pub(crate) struct ProofRouter {
    peers: HashMap<PeerId, PeerProofMetrics>,
}

impl ProofRouter {
    pub(crate) fn new() -> Self {
        Self {
            peers: HashMap::new(),
        }
    }

    /// Registers a newly connected peer along with its TCP+TLS connect time and hub flags.
    pub(crate) fn register_peer(
        &mut self,
        peer_id: PeerId,
        connect_ms: u64,
        is_configured_hub: bool,
        is_local_hub: bool,
    ) {
        if self.peers.len() >= MAX_TRACKED_PEERS && !self.peers.contains_key(&peer_id) {
            self.peers.clear();
        }
        let est_rtt = if is_local_hub {
            (connect_ms as f64 / 2.0).clamp(1.0, 250.0)
        } else {
            (connect_ms as f64 / 2.0).clamp(5.0, 2_000.0)
        };
        self.peers
            .entry(peer_id)
            .and_modify(|m| {
                m.is_configured_hub |= is_configured_hub || is_local_hub;
                m.is_local_hub |= is_local_hub;
                if m.successes == 0 {
                    m.rtt_ewma_ms = est_rtt;
                }
            })
            .or_insert_with(|| PeerProofMetrics::new(est_rtt, is_configured_hub, is_local_hub));
    }

    /// Removes a disconnected peer's state.
    pub(crate) fn remove_peer(&mut self, peer_id: PeerId) {
        self.peers.remove(&peer_id);
    }

    /// Records a verified proof reply from `peer_id`, updating its RTT EWMA and
    /// clearing any active timeout backoff.
    pub(crate) fn record_success(&mut self, peer_id: PeerId, rtt_ms: u64, now: Instant) {
        let rtt = (rtt_ms as f64).clamp(0.5, 10_000.0);
        let entry = self
            .peers
            .entry(peer_id)
            .or_insert_with(|| PeerProofMetrics::new(rtt, false, false));
        if entry.successes == 0 {
            entry.rtt_ewma_ms = rtt;
        } else {
            entry.rtt_ewma_ms = (1.0 - EWMA_ALPHA) * entry.rtt_ewma_ms + EWMA_ALPHA * rtt;
        }
        entry.successes = entry.successes.saturating_add(1);
        entry.consecutive_timeouts = 0;
        entry.backoff_until = None;
        entry.last_success_at = Some(now);
    }

    /// Records a proof timeout (or corrupt/failed reply) for `peer_id` and applies
    /// exponential backoff so silent-drop peers are automatically demoted.
    pub(crate) fn record_timeout(&mut self, peer_id: PeerId, now: Instant) {
        let entry = self
            .peers
            .entry(peer_id)
            .or_insert_with(|| PeerProofMetrics::new(DEFAULT_INITIAL_RTT_MS, false, false));
        entry.timeouts = entry.timeouts.saturating_add(1);
        entry.consecutive_timeouts = entry.consecutive_timeouts.saturating_add(1);
        entry.last_timeout_at = Some(now);
        let shift = entry.consecutive_timeouts.saturating_sub(1).min(5);
        let backoff_ms = BASE_BACKOFF_MS
            .saturating_mul(1u64 << shift)
            .min(MAX_BACKOFF_MS);
        entry.backoff_until = Some(now + Duration::from_millis(backoff_ms));
    }

    /// Returns a snapshot of metrics for `peer_id`, if tracked.
    #[cfg(test)]
    pub(crate) fn metrics(&self, peer_id: PeerId) -> Option<&PeerProofMetrics> {
        self.peers.get(&peer_id)
    }

    /// Ranks connected peers from best (#1) to worst for `TMGetLedger` dispatch.
    pub(crate) fn rank_peers(&self, peers: &[PeerInfo], now: Instant) -> Vec<PeerId> {
        let mut scored: Vec<(PeerId, f64)> = peers
            .iter()
            .map(|p| {
                let cost = match self.peers.get(&p.id) {
                    Some(m) => m.effective_cost_ms(now),
                    None => {
                        let local = is_local_ip(p.addr.ip());
                        let init_rtt = if local {
                            LOCAL_HUB_INITIAL_RTT_MS
                        } else {
                            DEFAULT_INITIAL_RTT_MS
                        };
                        PeerProofMetrics::new(init_rtt, local, local).effective_cost_ms(now)
                    }
                };
                (p.id, cost)
            })
            .collect();
        scored.sort_by(|a, b| a.1.total_cmp(&b.1).then_with(|| a.0.0.cmp(&b.0.0)));
        scored.into_iter().map(|(id, _)| id).collect()
    }

    /// Builds a 3-stage hedged dispatch plan (`0ms`, `300ms`, `700ms`) for the top peers.
    pub(crate) fn build_hedge_plan(&self, peers: &[PeerInfo], now: Instant) -> Vec<HedgeStep> {
        let ranked = self.rank_peers(peers, now);
        build_hedge_plan_from_ranked(&ranked, HEDGE_1_DELAY, HEDGE_2_DELAY)
    }
}

/// One step in a hedged proof dispatch plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HedgeStep {
    pub peer: PeerId,
    /// Target offset from initial dispatch when this peer should be tried.
    pub delay_from_start: Duration,
    /// True if no further peers will be tried after this one.
    pub is_last: bool,
}

/// Builds a hedged plan of up to [`MAX_HEDGE_PEERS`] steps with configurable hedge delays.
pub(crate) fn build_hedge_plan_from_ranked(
    ranked: &[PeerId],
    hedge1_delay: Duration,
    hedge2_delay: Duration,
) -> Vec<HedgeStep> {
    let take = ranked.len().min(MAX_HEDGE_PEERS);
    let delays = [Duration::ZERO, hedge1_delay, hedge2_delay];
    (0..take)
        .map(|i| HedgeStep {
            peer: ranked[i],
            delay_from_start: delays[i],
            is_last: i + 1 == take,
        })
        .collect()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HedgeError {
    SendFailed,
    Cancelled,
    Timeout,
}

/// Result of executing a hedged proof dispatch.
#[derive(Debug)]
pub(crate) struct HedgeOutcome<T> {
    pub result: Result<(PeerId, T), HedgeError>,
    pub hedges_sent: u64,
    pub timed_out_peers: Vec<PeerId>,
}

/// Executes a hedged proof dispatch plan (`#1` at 0ms, `#2` at 300ms, `#3` at 700ms),
/// respecting `overall_timeout`. First valid reply wins; peers that were hedged past
/// without winning (or failed to send / timed out overall) are reported in `timed_out_peers`.
pub(crate) async fn execute_hedged<T, F, Fut>(
    plan: &[HedgeStep],
    overall_timeout: Duration,
    rx: &mut oneshot::Receiver<(PeerId, T)>,
    mut send_to_peer: F,
) -> HedgeOutcome<T>
where
    F: FnMut(PeerId, bool) -> Fut,
    Fut: Future<Output = bool>,
{
    let start = Instant::now();
    let mut dispatched: Vec<PeerId> = Vec::with_capacity(plan.len());
    let mut hedges_sent: u64 = 0;
    let mut timed_out_peers: Vec<PeerId> = Vec::new();

    for (idx, step) in plan.iter().enumerate() {
        let has_fallback = !step.is_last;
        let sent_ok = send_to_peer(step.peer, has_fallback).await;
        if sent_ok {
            if !dispatched.is_empty() {
                hedges_sent += 1;
            }
            dispatched.push(step.peer);
        } else {
            timed_out_peers.push(step.peer);
            continue;
        }

        let elapsed = start.elapsed();
        let remaining = overall_timeout.saturating_sub(elapsed);
        if remaining.is_zero() {
            break;
        }

        let wait = if step.is_last {
            remaining
        } else {
            let next_target = plan[idx + 1].delay_from_start;
            next_target.saturating_sub(elapsed).min(remaining)
        };

        match tokio::time::timeout(wait, &mut *rx).await {
            Ok(Ok((winner, value))) => {
                // Any peer dispatched in an earlier step (that we already hedged past)
                // and did not win is counted as timed out.
                let earlier_count = dispatched.len().saturating_sub(1);
                for &p in &dispatched[..earlier_count] {
                    if p != winner {
                        timed_out_peers.push(p);
                    }
                }
                return HedgeOutcome {
                    result: Ok((winner, value)),
                    hedges_sent,
                    timed_out_peers,
                };
            }
            Ok(Err(_)) => {
                return HedgeOutcome {
                    result: Err(HedgeError::Cancelled),
                    hedges_sent,
                    timed_out_peers,
                };
            }
            Err(_) => {
                // Hedge timer or overall timeout elapsed; proceed to next step if any.
            }
        }
    }

    if dispatched.is_empty() {
        HedgeOutcome {
            result: Err(HedgeError::SendFailed),
            hedges_sent,
            timed_out_peers,
        }
    } else {
        timed_out_peers.extend(dispatched);
        HedgeOutcome {
            result: Err(HedgeError::Timeout),
            hedges_sent,
            timed_out_peers,
        }
    }
}

/// Key for immutable `TMLedgerMapType::LmTransaction` proofs: `(ledger_hash, tx_hash)`.
pub(crate) type TxProofKey = (Hash256, Hash256);

/// Dedicated LRU cache with generous TTL (600s, 4096 entries) for immutable
/// `LmTransaction` Merkle proofs. Never evicted when the tip ledger advances.
pub(crate) struct TxProofCache {
    capacity: usize,
    ttl: Duration,
    seq: u64,
    entries: HashMap<TxProofKey, (Instant, u64, TMProofPathResponse)>,
    lru: VecDeque<(TxProofKey, u64)>,
}

impl TxProofCache {
    pub(crate) fn new(capacity: usize, ttl: Duration) -> Self {
        Self {
            capacity: capacity.max(1),
            ttl,
            seq: 0,
            entries: HashMap::new(),
            lru: VecDeque::new(),
        }
    }

    /// Looks up a cached `tx` proof, refreshing its LRU recency on hit.
    pub(crate) fn get(&mut self, key: &TxProofKey, now: Instant) -> Option<TMProofPathResponse> {
        let (ts, last_seq, resp) = self.entries.get_mut(key)?;
        if now.saturating_duration_since(*ts) > self.ttl {
            self.entries.remove(key);
            return None;
        }
        self.seq = self.seq.wrapping_add(1);
        *last_seq = self.seq;
        let out = resp.clone();
        self.lru.push_back((*key, self.seq));
        self.compact_lru();
        Some(out)
    }

    /// Inserts or refreshes a verified `tx` proof, evicting expired or LRU entries at capacity.
    pub(crate) fn put(&mut self, key: TxProofKey, resp: TMProofPathResponse, now: Instant) {
        self.seq = self.seq.wrapping_add(1);
        let touch_seq = self.seq;
        let is_new = !self.entries.contains_key(&key);
        if is_new && self.entries.len() >= self.capacity {
            self.evict_expired(now);
            while self.entries.len() >= self.capacity {
                if let Some((old_key, old_seq)) = self.lru.pop_front() {
                    if self
                        .entries
                        .get(&old_key)
                        .is_some_and(|(_, s, _)| *s == old_seq)
                    {
                        self.entries.remove(&old_key);
                    }
                } else {
                    break;
                }
            }
        }
        self.entries.insert(key, (now, touch_seq, resp));
        self.lru.push_back((key, touch_seq));
        self.compact_lru();
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    fn evict_expired(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.entries
            .retain(|_, (ts, _, _)| now.saturating_duration_since(*ts) <= ttl);
    }

    fn compact_lru(&mut self) {
        let limit = self.capacity.saturating_mul(4).max(64);
        if self.lru.len() > limit {
            self.lru.retain(|(k, s)| {
                self.entries
                    .get(k)
                    .is_some_and(|(_, cur_seq, _)| cur_seq == s)
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddr};
    use std::sync::{Arc, Mutex};
    use xrpl_crypto::{KeyType, NodePrivateKey, SecretKey};
    use xrpl_overlay::{
        PeerDirection, PeerState, ProtocolVersion, TMLedgerMapType, TrackingState,
    };

    fn peer_info(id: u64, ip: Ipv4Addr, port: u16) -> PeerInfo {
        let sk = NodePrivateKey::from_secret_key(SecretKey::random());
        let pk = sk.derive_public_key(KeyType::Secp256k1).unwrap();
        PeerInfo {
            id: PeerId(id),
            addr: SocketAddr::from((ip, port)),
            direction: PeerDirection::Outbound,
            tls: true,
            tls_version: Some("TLSv1.3".to_owned()),
            user_agent: None,
            state: PeerState::Active,
            protocol_version: ProtocolVersion { major: 2, minor: 3 },
            public_key: pk,
            closed_ledger: None,
            previous_ledger: None,
            ledger_seq: None,
            node_status: None,
            tracking: TrackingState::Converged,
            latency: None,
        }
    }

    fn dummy_tx_proof(seed: u8) -> TMProofPathResponse {
        TMProofPathResponse {
            key: Hash256([seed; 32]),
            ledger_hash: Hash256([seed.wrapping_add(1); 32]),
            map_type: TMLedgerMapType::LmTransaction,
            ledger_header: Some(vec![0u8; 118]),
            path: vec![vec![seed; 32]],
            error: None,
        }
    }

    #[test]
    fn ranks_local_and_configured_hubs_ahead_of_public_peers() {
        let now = Instant::now();
        let mut router = ProofRouter::new();
        let local_hub = peer_info(1, Ipv4Addr::new(10, 0, 0, 5), 51235);
        let cfg_hub = peer_info(2, Ipv4Addr::new(198, 51, 100, 10), 51235);
        let public_fast = peer_info(3, Ipv4Addr::new(203, 0, 113, 20), 51235);
        let public_slow = peer_info(4, Ipv4Addr::new(203, 0, 113, 21), 51235);

        router.register_peer(local_hub.id, 4, true, true);
        router.register_peer(cfg_hub.id, 60, true, false);
        router.register_peer(public_fast.id, 40, false, false);
        router.register_peer(public_slow.id, 300, false, false);

        router.record_success(local_hub.id, 2, now);
        router.record_success(cfg_hub.id, 30, now);
        router.record_success(public_fast.id, 25, now);
        router.record_success(public_slow.id, 180, now);

        let ranked = router.rank_peers(&[public_slow, public_fast, cfg_hub, local_hub], now);
        assert_eq!(ranked, vec![PeerId(1), PeerId(2), PeerId(3), PeerId(4)]);
    }

    #[test]
    fn detects_local_hub_targets_by_hostname_and_ip() {
        let pub_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1));
        let priv_ip = IpAddr::V4(Ipv4Addr::new(172, 18, 0, 4));
        let lo_ip = IpAddr::V4(Ipv4Addr::LOCALHOST);

        assert!(is_local_hub_target("challenger-eu-hub:51235", pub_ip));
        assert!(is_local_hub_target("challenger-us-hub:51235", pub_ip));
        assert!(is_local_hub_target("localhost:51235", pub_ip));
        assert!(is_local_hub_target("hub.internal:51235", pub_ip));
        assert!(is_local_hub_target("s1.ripple.com:51235", priv_ip));
        assert!(is_local_hub_target("s1.ripple.com:51235", lo_ip));
        assert!(!is_local_hub_target("s1.ripple.com:51235", pub_ip));
    }

    #[test]
    fn demotes_timing_out_peer_with_exponential_backoff_and_recovers() {
        let t0 = Instant::now();
        let mut router = ProofRouter::new();
        let p_drop = peer_info(1, Ipv4Addr::new(203, 0, 113, 1), 51235);
        let p_healthy = peer_info(2, Ipv4Addr::new(203, 0, 113, 2), 51235);

        router.record_success(p_drop.id, 15, t0);
        router.record_success(p_healthy.id, 90, t0);
        assert_eq!(
            router.rank_peers(&[p_drop.clone(), p_healthy.clone()], t0),
            vec![PeerId(1), PeerId(2)]
        );

        // Single timeout puts p_drop into 2s backoff and demotes it below p_healthy.
        router.record_timeout(p_drop.id, t0);
        assert!(router.metrics(p_drop.id).unwrap().in_backoff(t0));
        assert_eq!(
            router.rank_peers(&[p_drop.clone(), p_healthy.clone()], t0),
            vec![PeerId(2), PeerId(1)]
        );

        // Second consecutive timeout extends backoff to 4s.
        let t1 = t0 + Duration::from_secs(1);
        router.record_timeout(p_drop.id, t1);
        let until = router.metrics(p_drop.id).unwrap().backoff_until.unwrap();
        assert_eq!(until.duration_since(t1), Duration::from_secs(4));

        // After backoff expires and peer succeeds again, consecutive timeouts clear and it recovers.
        let t2 = t1 + Duration::from_secs(10);
        assert!(!router.metrics(p_drop.id).unwrap().in_backoff(t2));
        for i in 0..8 {
            router.record_success(p_drop.id, 15, t2 + Duration::from_millis(i * 10));
        }
        assert_eq!(router.metrics(p_drop.id).unwrap().consecutive_timeouts, 0);
        assert!(router.metrics(p_drop.id).unwrap().backoff_until.is_none());
        // Low RTT + low timeout rate regains #1 once healthy again.
        for i in 0..15 {
            router.record_success(p_drop.id, 15, t2 + Duration::from_millis(100 + i * 10));
        }
        assert_eq!(
            router.rank_peers(&[p_drop, p_healthy], t2 + Duration::from_secs(1)),
            vec![PeerId(1), PeerId(2)]
        );
    }

    #[test]
    fn local_hub_timing_out_fails_over_to_healthy_peer() {
        let now = Instant::now();
        let mut router = ProofRouter::new();
        let local_hub = peer_info(1, Ipv4Addr::LOCALHOST, 51235);
        let public_ok = peer_info(2, Ipv4Addr::new(203, 0, 113, 9), 51235);

        router.register_peer(local_hub.id, 2, true, true);
        router.register_peer(public_ok.id, 80, false, false);
        router.record_success(public_ok.id, 50, now);

        assert_eq!(
            router.rank_peers(&[local_hub.clone(), public_ok.clone()], now),
            vec![PeerId(1), PeerId(2)]
        );

        router.record_timeout(local_hub.id, now);
        assert_eq!(
            router.rank_peers(&[local_hub, public_ok], now),
            vec![PeerId(2), PeerId(1)]
        );
    }

    #[test]
    fn hedge_plan_uses_300ms_and_700ms_offsets_up_to_three_peers() {
        let now = Instant::now();
        let mut router = ProofRouter::new();
        let peers = vec![
            peer_info(10, Ipv4Addr::new(203, 0, 113, 10), 51235),
            peer_info(20, Ipv4Addr::new(203, 0, 113, 20), 51235),
            peer_info(30, Ipv4Addr::new(203, 0, 113, 30), 51235),
            peer_info(40, Ipv4Addr::new(203, 0, 113, 40), 51235),
        ];
        router.record_success(PeerId(30), 12, now);
        router.record_success(PeerId(10), 40, now);
        router.record_success(PeerId(40), 90, now);
        router.record_success(PeerId(20), 250, now);

        let plan = router.build_hedge_plan(&peers, now);
        assert_eq!(plan.len(), 3);
        assert_eq!(
            plan[0],
            HedgeStep {
                peer: PeerId(30),
                delay_from_start: Duration::ZERO,
                is_last: false,
            }
        );
        assert_eq!(
            plan[1],
            HedgeStep {
                peer: PeerId(10),
                delay_from_start: Duration::from_millis(300),
                is_last: false,
            }
        );
        assert_eq!(
            plan[2],
            HedgeStep {
                peer: PeerId(40),
                delay_from_start: Duration::from_millis(700),
                is_last: true,
            }
        );
    }

    #[tokio::test]
    async fn hedged_dispatch_hedges_to_second_then_third_and_records_timeouts() {
        let plan = build_hedge_plan_from_ranked(
            &[PeerId(1), PeerId(2), PeerId(3)],
            Duration::from_millis(30),
            Duration::from_millis(70),
        );
        let sent_order = Arc::new(Mutex::new(Vec::new()));
        let (tx, mut rx) = oneshot::channel::<(PeerId, &'static str)>();
        let tx_slot = Arc::new(Mutex::new(Some(tx)));

        let sent_clone = Arc::clone(&sent_order);
        let tx_clone = Arc::clone(&tx_slot);
        let outcome = execute_hedged(
            &plan,
            Duration::from_millis(500),
            &mut rx,
            move |peer, _has_fallback| {
                let sent = Arc::clone(&sent_clone);
                let tx_box = Arc::clone(&tx_clone);
                async move {
                    sent.lock().unwrap().push(peer);
                    // Only peer #3 replies (simulating silent-drop #1 and #2).
                    if peer == PeerId(3) {
                        if let Some(sender) = tx_box.lock().unwrap().take() {
                            let _ = sender.send((peer, "proof-ok"));
                        }
                    }
                    true
                }
            },
        )
        .await;

        assert_eq!(*sent_order.lock().unwrap(), vec![PeerId(1), PeerId(2), PeerId(3)]);
        assert_eq!(outcome.result, Ok((PeerId(3), "proof-ok")));
        assert_eq!(outcome.hedges_sent, 2);
        assert_eq!(outcome.timed_out_peers, vec![PeerId(1), PeerId(2)]);
    }

    #[tokio::test]
    async fn hedged_dispatch_fast_primary_does_not_hedge() {
        let plan = build_hedge_plan_from_ranked(
            &[PeerId(1), PeerId(2), PeerId(3)],
            Duration::from_millis(300),
            Duration::from_millis(700),
        );
        let sent_order = Arc::new(Mutex::new(Vec::new()));
        let (tx, mut rx) = oneshot::channel::<(PeerId, &'static str)>();
        let tx_slot = Arc::new(Mutex::new(Some(tx)));

        let sent_clone = Arc::clone(&sent_order);
        let tx_clone = Arc::clone(&tx_slot);
        let outcome = execute_hedged(
            &plan,
            Duration::from_secs(2),
            &mut rx,
            move |peer, _has_fallback| {
                let sent = Arc::clone(&sent_clone);
                let tx_box = Arc::clone(&tx_clone);
                async move {
                    sent.lock().unwrap().push(peer);
                    if peer == PeerId(1) {
                        if let Some(sender) = tx_box.lock().unwrap().take() {
                            let _ = sender.send((peer, "fast-primary"));
                        }
                    }
                    true
                }
            },
        )
        .await;

        assert_eq!(*sent_order.lock().unwrap(), vec![PeerId(1)]);
        assert_eq!(outcome.result, Ok((PeerId(1), "fast-primary")));
        assert_eq!(outcome.hedges_sent, 0);
        assert!(outcome.timed_out_peers.is_empty());
    }

    #[tokio::test]
    async fn hedged_dispatch_send_failure_falls_through_immediately() {
        let plan = build_hedge_plan_from_ranked(
            &[PeerId(1), PeerId(2), PeerId(3)],
            Duration::from_millis(300),
            Duration::from_millis(700),
        );
        let sent_order = Arc::new(Mutex::new(Vec::new()));
        let (tx, mut rx) = oneshot::channel::<(PeerId, &'static str)>();
        let tx_slot = Arc::new(Mutex::new(Some(tx)));

        let t0 = Instant::now();
        let sent_clone = Arc::clone(&sent_order);
        let tx_clone = Arc::clone(&tx_slot);
        let outcome = execute_hedged(
            &plan,
            Duration::from_secs(2),
            &mut rx,
            move |peer, _has_fallback| {
                let sent = Arc::clone(&sent_clone);
                let tx_box = Arc::clone(&tx_clone);
                async move {
                    sent.lock().unwrap().push(peer);
                    if peer == PeerId(1) {
                        return false;
                    }
                    if peer == PeerId(2) {
                        if let Some(sender) = tx_box.lock().unwrap().take() {
                            let _ = sender.send((peer, "fallback-ok"));
                        }
                    }
                    true
                }
            },
        )
        .await;

        assert!(t0.elapsed() < Duration::from_millis(150));
        assert_eq!(*sent_order.lock().unwrap(), vec![PeerId(1), PeerId(2)]);
        assert_eq!(outcome.result, Ok((PeerId(2), "fallback-ok")));
        assert_eq!(outcome.timed_out_peers, vec![PeerId(1)]);
    }

    #[tokio::test]
    async fn hedged_dispatch_overall_timeout_penalizes_all_dispatched_peers() {
        let plan = build_hedge_plan_from_ranked(
            &[PeerId(1), PeerId(2), PeerId(3)],
            Duration::from_millis(20),
            Duration::from_millis(45),
        );
        let (_tx, mut rx) = oneshot::channel::<(PeerId, &'static str)>();

        let outcome = execute_hedged(
            &plan,
            Duration::from_millis(80),
            &mut rx,
            move |_peer, _has_fallback| async { true },
        )
        .await;

        assert_eq!(outcome.result, Err(HedgeError::Timeout));
        assert_eq!(outcome.hedges_sent, 2);
        assert_eq!(outcome.timed_out_peers, vec![PeerId(1), PeerId(2), PeerId(3)]);
    }

    #[test]
    fn tx_proof_cache_preserves_lru_order_and_respects_600s_ttl() {
        let t0 = Instant::now();
        let mut cache = TxProofCache::new(2, TX_PROOF_CACHE_TTL);
        let k1 = (Hash256([1; 32]), Hash256([11; 32]));
        let k2 = (Hash256([2; 32]), Hash256([22; 32]));
        let k3 = (Hash256([3; 32]), Hash256([33; 32]));

        cache.put(k1, dummy_tx_proof(1), t0);
        cache.put(k2, dummy_tx_proof(2), t0 + Duration::from_secs(1));
        // Touch k1 so k2 becomes least-recently-used.
        assert!(cache.get(&k1, t0 + Duration::from_secs(2)).is_some());
        cache.put(k3, dummy_tx_proof(3), t0 + Duration::from_secs(3));

        assert_eq!(cache.len(), 2);
        assert!(cache.get(&k1, t0 + Duration::from_secs(4)).is_some());
        assert!(cache.get(&k2, t0 + Duration::from_secs(4)).is_none());
        assert!(cache.get(&k3, t0 + Duration::from_secs(4)).is_some());

        // Still valid at 599s, expired at 601s.
        assert!(cache.get(&k1, t0 + Duration::from_secs(599)).is_some());
        assert!(cache.get(&k1, t0 + Duration::from_secs(601)).is_none());
    }
}
