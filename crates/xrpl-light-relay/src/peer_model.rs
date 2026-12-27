#![allow(dead_code)]
//! Online contextual-bandit peer decision model for `xrpl-light-relay`
//! (ported from `xrpl-validator::sync::peer_model` with regional slow-peer eviction).
//!
//! Scores candidate peers for each `TMGetLedger` proof ask using a lightweight online
//! linear UCB model (`w · x + α / sqrt(n + 1)`) updated on every reply, timeout, and
//! corrupt-reply fault, plus a per-peer EWMA latency/deviation tracker for adaptive
//! hedge timeouts and slow-peer eviction. Zero external dependencies, O(1) per update.

use std::collections::HashMap;

use xrpl_overlay::{PeerId, PeerInfo};

const NUM_FEATURES: usize = 6;
const EWMA_ALPHA: f64 = 0.25;
const SGD_LR: f64 = 0.05;
const L2_DECAY: f64 = 0.002;
const UCB_ALPHA: f64 = 0.35;
const MIN_ADAPTIVE_TIMEOUT_MS: u64 = 250;

#[derive(Debug, Clone, Copy)]
pub(crate) struct PeerContext {
    pub overlay_rtt_ms: u64,
    pub seq_lag: f64,
    pub is_backfill: bool,
    pub stalled: bool,
}

#[derive(Debug, Clone)]
struct PeerStats {
    obs: u32,
    replies: u32,
    rtt_ewma_ms: f64,
    rtt_dev_ms: f64,
    useful_ewma: f64,
    backfill_useful_ewma: f64,
    timeout_ewma: f64,
    bad_replies: u32,
}

impl PeerStats {
    fn new(initial_rtt_ms: f64) -> Self {
        Self {
            obs: 0,
            replies: 0,
            rtt_ewma_ms: initial_rtt_ms.clamp(5.0, 2_000.0),
            rtt_dev_ms: (initial_rtt_ms * 0.35).clamp(20.0, 400.0),
            useful_ewma: 0.75,
            backfill_useful_ewma: 0.65,
            timeout_ewma: 0.0,
            bad_replies: 0,
        }
    }

    fn is_toxic(&self) -> bool {
        self.bad_replies >= 2
            || (self.obs >= 6 && (self.timeout_ewma > 0.70 || self.useful_ewma < 0.15))
    }
}

#[derive(Debug)]
pub(crate) struct PeerDecisionModel {
    peers: HashMap<PeerId, PeerStats>,
    weights: [f64; NUM_FEATURES],
}

impl Default for PeerDecisionModel {
    fn default() -> Self {
        Self::new()
    }
}

impl PeerDecisionModel {
    pub(crate) fn new() -> Self {
        Self {
            peers: HashMap::new(),
            weights: [0.20, -0.45, 0.75, -0.90, -0.60, 0.35],
        }
    }

    pub(crate) fn remove_peer(&mut self, peer: PeerId) {
        self.peers.remove(&peer);
    }

    pub(crate) fn prune_to_live_peers(&mut self, live: &std::collections::HashSet<PeerId>) {
        self.peers.retain(|id, _| live.contains(id));
    }

    fn evict_if_full(&mut self, incoming: PeerId) {
        const MAX_TRACKED_PEERS: usize = 256;
        if self.peers.len() < MAX_TRACKED_PEERS || self.peers.contains_key(&incoming) {
            return;
        }
        // Evict one lowest-value entry (preferring non-toxic peers with fewest observations)
        // instead of clearing the entire table and wiping toxicity state for live peers.
        if let Some((&victim, _)) = self
            .peers
            .iter()
            .min_by_key(|(id, st)| (st.is_toxic(), st.bad_replies > 0, st.obs, *id))
        {
            self.peers.remove(&victim);
        }
    }

    #[cfg(test)]
    pub(crate) fn peer_stats_snapshot(&self, peer: PeerId) -> Option<(u32, u32, u32)> {
        self.peers
            .get(&peer)
            .map(|st| (st.obs, st.replies, st.bad_replies))
    }

    /// Seeds a peer's initial RTT estimate from its TCP+TLS connect handshake time
    /// so regional relays immediately know which peers are local vs cross-ocean.
    pub(crate) fn observe_connect_rtt(&mut self, peer: PeerId, connect_ms: u64) {
        self.evict_if_full(peer);
        // TCP+TLS handshake is roughly ~2 RTTs; divide by 2 for a realistic 1-RTT estimate.
        let est_rtt = (connect_ms as f64 / 2.0).clamp(5.0, 2_000.0);
        self.peers
            .entry(peer)
            .or_insert_with(|| PeerStats::new(est_rtt));
    }

    pub(crate) fn slot_timeout_ms(&self, peer: PeerId, default_stall_ms: u64) -> u64 {
        let Some(st) = self.peers.get(&peer) else {
            return default_stall_ms;
        };
        if st.replies < 2 {
            return default_stall_ms;
        }
        let adaptive = (st.rtt_ewma_ms + 2.5 * st.rtt_dev_ms).round() as u64;
        adaptive.clamp(
            MIN_ADAPTIVE_TIMEOUT_MS.min(default_stall_ms),
            default_stall_ms,
        )
    }

    pub(crate) fn score(&self, peer: PeerId, ctx: PeerContext) -> f64 {
        let (x, obs, bad_replies, toxic) = match self.peers.get(&peer) {
            Some(st) => (
                Self::features(st, ctx),
                st.obs,
                st.bad_replies,
                st.is_toxic(),
            ),
            None => {
                let tmp = PeerStats::new(ctx.overlay_rtt_ms as f64);
                (Self::features(&tmp, ctx), 0, 0, false)
            }
        };

        let pred = dot(&self.weights, &x).clamp(-1.0, 2.0);
        let explore = UCB_ALPHA / (f64::from(obs) + 1.0).sqrt();
        let bad_pen = -0.50 * f64::from(bad_replies.min(4));
        let stall_pen = if ctx.stalled { -1.50 } else { 0.0 };
        let toxic_pen = if toxic { -2.00 } else { 0.0 };
        pred + explore + bad_pen + stall_pen + toxic_pen
    }

    pub(crate) fn record_reply(
        &mut self,
        peer: PeerId,
        latency_ms: u64,
        useful: bool,
        bad_peer: bool,
    ) {
        let useful_ratio = if bad_peer || !useful { 0.0 } else { 1.0 };
        let lat = (latency_ms as f64).clamp(1.0, 10_000.0);
        let reward = if bad_peer {
            -1.0
        } else if !useful {
            0.0
        } else {
            useful_ratio / (1.0 + lat / 250.0)
        };

        let ctx = PeerContext {
            overlay_rtt_ms: latency_ms,
            seq_lag: 0.0,
            is_backfill: false,
            stalled: false,
        };
        self.evict_if_full(peer);
        let st = self
            .peers
            .entry(peer)
            .or_insert_with(|| PeerStats::new(lat));
        let x = Self::features(st, ctx);
        Self::sgd_update(&mut self.weights, &x, reward);

        st.obs = st.obs.saturating_add(1);
        if bad_peer {
            st.bad_replies = st.bad_replies.saturating_add(1);
            st.useful_ewma *= 1.0 - EWMA_ALPHA;
        } else if !useful {
            // Negative/empty reply (e.g. ReNoLedger/ReNoNode): decay usefulness without
            // lowering rtt_ewma_ms, incrementing replies, or clearing timeout_ewma.
            st.useful_ewma *= 1.0 - EWMA_ALPHA;
        } else {
            st.replies = st.replies.saturating_add(1);
            let err = (lat - st.rtt_ewma_ms).abs();
            st.rtt_ewma_ms = (1.0 - EWMA_ALPHA) * st.rtt_ewma_ms + EWMA_ALPHA * lat;
            st.rtt_dev_ms = (1.0 - EWMA_ALPHA) * st.rtt_dev_ms + EWMA_ALPHA * err;
            st.useful_ewma = (1.0 - EWMA_ALPHA) * st.useful_ewma + EWMA_ALPHA * useful_ratio;
            st.timeout_ewma *= 1.0 - EWMA_ALPHA;
        }
    }

    pub(crate) fn record_timeout(&mut self, peer: PeerId, elapsed_ms: u64) {
        let lat = (elapsed_ms as f64).clamp(1.0, 10_000.0);
        let ctx = PeerContext {
            overlay_rtt_ms: elapsed_ms,
            seq_lag: 0.0,
            is_backfill: false,
            stalled: false,
        };
        self.evict_if_full(peer);
        let st = self
            .peers
            .entry(peer)
            .or_insert_with(|| PeerStats::new(lat));
        let x = Self::features(st, ctx);
        Self::sgd_update(&mut self.weights, &x, 0.0);

        st.obs = st.obs.saturating_add(1);
        st.useful_ewma *= 1.0 - EWMA_ALPHA;
        if lat > st.rtt_ewma_ms {
            st.rtt_ewma_ms = (1.0 - EWMA_ALPHA) * st.rtt_ewma_ms + EWMA_ALPHA * lat;
        }
        st.timeout_ewma = (1.0 - EWMA_ALPHA) * st.timeout_ewma + EWMA_ALPHA;
    }

    pub(crate) fn record_hedge_miss(&mut self, peer: PeerId, elapsed_ms: u64) {
        let lat = (elapsed_ms as f64).clamp(1.0, 10_000.0);
        let ctx = PeerContext {
            overlay_rtt_ms: elapsed_ms,
            seq_lag: 0.0,
            is_backfill: false,
            stalled: false,
        };
        self.evict_if_full(peer);
        let st = self
            .peers
            .entry(peer)
            .or_insert_with(|| PeerStats::new(lat));
        let x = Self::features(st, ctx);
        Self::sgd_update(&mut self.weights, &x, 0.0);

        st.obs = st.obs.saturating_add(1);
        st.useful_ewma *= 1.0 - EWMA_ALPHA;
        if lat > st.rtt_ewma_ms {
            st.rtt_ewma_ms = (1.0 - EWMA_ALPHA) * st.rtt_ewma_ms + EWMA_ALPHA * lat;
        }
        if st.replies == 0 {
            st.timeout_ewma = (1.0 - EWMA_ALPHA) * st.timeout_ewma + EWMA_ALPHA;
        }
    }

    /// Records that a peer lost a simultaneous dual-cast proof race before replying.
    /// Only penalizes peers that have never delivered a useful reply (`replies == 0`) so
    /// silent blackhole peers cannot stay frozen at `obs == 0` forever while healthy peers
    /// that occasionally lose a simultaneous race are not unfairly crushed.
    pub(crate) fn record_dual_cast_loss(&mut self, peer: PeerId, elapsed_ms: u64) {
        let lat = (elapsed_ms as f64).clamp(1.0, 10_000.0);
        self.evict_if_full(peer);
        let st = self
            .peers
            .entry(peer)
            .or_insert_with(|| PeerStats::new(lat));
        if st.replies > 0 {
            return;
        }
        let ctx = PeerContext {
            overlay_rtt_ms: elapsed_ms,
            seq_lag: 0.0,
            is_backfill: false,
            stalled: false,
        };
        let x = Self::features(st, ctx);
        Self::sgd_update(&mut self.weights, &x, 0.0);

        st.obs = st.obs.saturating_add(1);
        st.useful_ewma *= 1.0 - EWMA_ALPHA;
        if lat > st.rtt_ewma_ms {
            st.rtt_ewma_ms = (1.0 - EWMA_ALPHA) * st.rtt_ewma_ms + EWMA_ALPHA * lat;
        }
        st.timeout_ewma = (1.0 - EWMA_ALPHA) * st.timeout_ewma + EWMA_ALPHA;
    }

    /// Returns the current EWMA RTT estimate in ms for `peer`, if known.
    pub(crate) fn peer_rtt_ms(&self, peer: PeerId) -> Option<f64> {
        self.peers.get(&peer).map(|st| st.rtt_ewma_ms)
    }

    /// Counts how many connected peers currently have an EWMA RTT below `threshold_ms`
    /// and are actively useful (or newly connected with too few observations to judge).
    pub(crate) fn fast_peer_count(&self, peers: &[PeerInfo], threshold_ms: f64) -> usize {
        peers
            .iter()
            .filter(|p| {
                self.peers.get(&p.id).is_some_and(|st| {
                    !st.is_toxic()
                        && st.rtt_ewma_ms <= threshold_ms
                        && st.useful_ewma >= 0.40
                        && (st.replies > 0 || st.obs < 3)
                })
            })
            .count()
    }

    /// Picks the worst non-local connected peer to evict when peer slots are full and
    /// fresher discovered peers are available: toxic peers first, else the highest-RTT
    /// peer exceeding `evict_above_rtt_ms`.
    pub(crate) fn worst_eviction_candidate(
        &self,
        peers: &[PeerInfo],
        evict_above_rtt_ms: f64,
        is_protected: impl Fn(&PeerInfo) -> bool,
    ) -> Option<(PeerId, f64)> {
        let mut worst: Option<(PeerId, bool, f64)> = None;
        for p in peers {
            if is_protected(p) {
                continue;
            }
            let Some(st) = self.peers.get(&p.id) else {
                continue;
            };
            let toxic = st.is_toxic();
            if !toxic && st.rtt_ewma_ms <= evict_above_rtt_ms {
                continue;
            }
            let replace = match worst {
                None => true,
                Some((_, w_toxic, w_rtt)) => {
                    (toxic && !w_toxic) || (toxic == w_toxic && st.rtt_ewma_ms > w_rtt)
                }
            };
            if replace {
                worst = Some((p.id, toxic, st.rtt_ewma_ms));
            }
        }
        worst.map(|(id, _, rtt)| (id, rtt))
    }

    fn features(st: &PeerStats, ctx: PeerContext) -> [f64; NUM_FEATURES] {
        let rtt_ms = if st.replies > 0 || st.rtt_ewma_ms > 0.0 {
            st.rtt_ewma_ms
        } else {
            ctx.overlay_rtt_ms as f64
        };
        let norm_rtt = (rtt_ms / 500.0).clamp(0.0, 4.0);
        let backfill_feat = if ctx.is_backfill {
            st.backfill_useful_ewma
        } else {
            0.0
        };
        [
            1.0,
            norm_rtt,
            st.useful_ewma,
            st.timeout_ewma,
            ctx.seq_lag,
            backfill_feat,
        ]
    }

    fn sgd_update(weights: &mut [f64; NUM_FEATURES], x: &[f64; NUM_FEATURES], reward: f64) {
        let pred = dot(weights, x);
        let err = (reward - pred).clamp(-2.0, 2.0);
        for (w, &xi) in weights.iter_mut().zip(x.iter()) {
            *w = (*w * (1.0 - L2_DECAY) + SGD_LR * err * xi).clamp(-3.0, 3.0);
        }
    }
}

fn dot(a: &[f64; NUM_FEATURES], b: &[f64; NUM_FEATURES]) -> f64 {
    a.iter().zip(b.iter()).map(|(x, y)| x * y).sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_low_rtt_reliable_peer_over_slow_peer() {
        let mut m = PeerDecisionModel::new();
        let fast = PeerId(1);
        let slow = PeerId(2);
        for _ in 0..6 {
            m.record_reply(fast, 18, true, false);
            m.record_reply(slow, 260, true, false);
        }
        let ctx = PeerContext {
            overlay_rtt_ms: 100,
            seq_lag: 0.0,
            is_backfill: false,
            stalled: false,
        };
        assert!(m.score(fast, ctx) > m.score(slow, ctx));
        assert!(m.slot_timeout_ms(fast, 800) < m.slot_timeout_ms(slow, 800));
    }

    #[test]
    fn zero_usefulness_low_rtt_peer_becomes_toxic_evictable_and_not_fast() {
        let mut m = PeerDecisionModel::new();
        let peer_id = PeerId(1);
        m.observe_connect_rtt(peer_id, 30);
        for _ in 0..8 {
            m.record_reply(peer_id, 10, false, false);
        }
        let sk = xrpl_crypto::NodePrivateKey::from_secret_key(xrpl_crypto::SecretKey::random());
        let pk = sk
            .derive_public_key(xrpl_crypto::KeyType::Secp256k1)
            .unwrap();
        let info = PeerInfo {
            id: peer_id,
            addr: "203.0.113.1:51235".parse().unwrap(),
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
        let peers = [info];
        assert_eq!(
            m.fast_peer_count(&peers, 80.0),
            0,
            "zero-usefulness low-RTT peer must not count as a fast peer"
        );
        let evicted = m.worst_eviction_candidate(&peers, 110.0, |_| false);
        assert!(
            matches!(evicted, Some((id, _)) if id == peer_id),
            "zero-usefulness low-RTT peer must be selected for toxic eviction, got {evicted:?}"
        );
    }

    #[test]
    fn dual_cast_loss_evicts_silent_blackhole_without_crushing_healthy_peer() {
        let mut m = PeerDecisionModel::new();
        let blackhole = PeerId(10);
        let healthy = PeerId(11);
        m.observe_connect_rtt(blackhole, 20);
        m.observe_connect_rtt(healthy, 20);
        m.record_reply(healthy, 15, true, false);
        let healthy_rtt_before = m.peer_rtt_ms(healthy).unwrap();

        for _ in 0..6 {
            m.record_dual_cast_loss(blackhole, 25);
            m.record_dual_cast_loss(healthy, 250);
        }

        let make_info = |id: PeerId, octet: u8| {
            let sk = xrpl_crypto::NodePrivateKey::from_secret_key(xrpl_crypto::SecretKey::random());
            let pk = sk
                .derive_public_key(xrpl_crypto::KeyType::Secp256k1)
                .unwrap();
            PeerInfo {
                id,
                addr: format!("203.0.113.{octet}:51235").parse().unwrap(),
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
        let peers = [make_info(blackhole, 10), make_info(healthy, 11)];

        assert_eq!(
            m.fast_peer_count(&peers, 80.0),
            1,
            "silent blackhole must drop out of fast_peer_count while healthy peer remains fast"
        );
        assert_eq!(
            m.peer_rtt_ms(healthy).unwrap(),
            healthy_rtt_before,
            "healthy peer with replies > 0 must not be penalized by record_dual_cast_loss"
        );
        let evicted = m.worst_eviction_candidate(&peers, 110.0, |_| false);
        assert!(
            matches!(evicted, Some((id, _)) if id == blackhole),
            "silent dual-cast blackhole must become toxic and evictable, got {evicted:?}"
        );
    }

    #[test]
    fn record_timeout_decays_usefulness_penalizes_rtt_clamps_and_caps_peers() {
        let mut m = PeerDecisionModel::new();
        let peer = PeerId(42);
        m.record_reply(peer, 20, true, false);
        let before_useful = m.peers.get(&peer).unwrap().useful_ewma;
        let before_rtt = m.peers.get(&peer).unwrap().rtt_ewma_ms;

        // Elapsed above 10_000ms must clamp to 10_000ms, decay useful_ewma, and raise rtt_ewma_ms.
        m.record_timeout(peer, 50_000);
        let st = m.peers.get(&peer).unwrap();
        assert!(st.useful_ewma < before_useful);
        let expected_rtt = (1.0 - EWMA_ALPHA) * before_rtt + EWMA_ALPHA * 10_000.0;
        assert!((st.rtt_ewma_ms - expected_rtt).abs() < 1e-6);
        assert!(st.timeout_ewma > 0.0);

        // Peer map cap (> 256) must prevent unbounded growth on record_timeout.
        for i in 100u64..400 {
            m.record_timeout(PeerId(i), 500);
        }
        assert!(m.peers.len() <= 257);
    }
}
