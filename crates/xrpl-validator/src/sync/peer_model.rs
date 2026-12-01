//! Online contextual-bandit peer decision model for [`SyncEngine`](super::SyncEngine).
//!
//! Scores candidate peers for each `TMGetLedger` ask using a lightweight online linear UCB
//! model (`w · x + α / sqrt(n + 1)`) updated on every reply, timeout, and corrupt-reply fault,
//! plus a per-peer EWMA latency/deviation tracker for adaptive slot timeouts.
//! Zero external dependencies, O(1) per update, deterministic, and strictly off-consensus.

use std::collections::HashMap;

use xrpl_overlay::PeerId;

/// Feature vector length: `[bias, norm_rtt, useful_ratio, timeout_rate, seq_lag, backfill_useful]`.
const NUM_FEATURES: usize = 6;
/// EWMA smoothing factor for per-peer latency, usefulness, and timeout rate.
const EWMA_ALPHA: f64 = 0.25;
/// Online SGD learning rate for contextual bandit weights.
const SGD_LR: f64 = 0.05;
/// L2 regularization to prevent weight drift on noisy sessions.
const L2_DECAY: f64 = 0.002;
/// UCB exploration coefficient so newly connected peers get probed quickly.
const UCB_ALPHA: f64 = 0.35;
/// Minimum adaptive slot timeout (ms) once a peer's latency distribution is known.
const MIN_ADAPTIVE_TIMEOUT_MS: u64 = 350;

/// Context describing a candidate `(peer, ask)` pair.
#[derive(Debug, Clone, Copy)]
pub(super) struct PeerContext {
    /// Overlay-reported RTT in ms (fallback when peer has no sync observations yet).
    pub overlay_rtt_ms: u64,
    /// `0.0` if peer is at/ahead of requested seq, `0.5` if unknown, `1.0` if behind.
    pub seq_lag: f64,
    /// `true` when asking for historical backfill rather than live tip.
    pub is_backfill: bool,
    /// `true` if peer is currently in the short-term `stalled_peers` cooldown.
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
            rtt_ewma_ms: initial_rtt_ms.clamp(10.0, 2_000.0),
            rtt_dev_ms: (initial_rtt_ms * 0.35).clamp(25.0, 400.0),
            useful_ewma: 0.75,
            backfill_useful_ewma: 0.65,
            timeout_ewma: 0.0,
            bad_replies: 0,
        }
    }

    fn is_toxic(&self) -> bool {
        self.bad_replies >= 2 || (self.obs >= 6 && self.timeout_ewma > 0.70)
    }
}

/// Online contextual-bandit scorer + adaptive latency model for sync peer selection.
#[derive(Debug)]
pub(super) struct PeerDecisionModel {
    peers: HashMap<PeerId, PeerStats>,
    /// Linear reward weights for `[bias, norm_rtt, useful_ratio, timeout_rate, seq_lag, backfill_useful]`.
    weights: [f64; NUM_FEATURES],
}

impl Default for PeerDecisionModel {
    fn default() -> Self {
        Self::new()
    }
}

impl PeerDecisionModel {
    pub(super) fn new() -> Self {
        Self {
            peers: HashMap::new(),
            // Priors: reward high useful_ratio & backfill_useful, penalize RTT, timeouts, and seq lag.
            weights: [0.20, -0.45, 0.75, -0.90, -0.60, 0.35],
        }
    }

    /// Removes per-peer state when a peer disconnects.
    pub(super) fn remove_peer(&mut self, peer: PeerId) {
        self.peers.remove(&peer);
    }

    /// Returns an adaptive slot timeout for `peer` based on its EWMA latency distribution
    /// (`μ + 2.5σ`, clamped to `[MIN_ADAPTIVE_TIMEOUT_MS, default_stall_ms]`).
    pub(super) fn slot_timeout_ms(&self, peer: PeerId, default_stall_ms: u64) -> u64 {
        let Some(st) = self.peers.get(&peer) else {
            return default_stall_ms;
        };
        if st.replies < 3 {
            return default_stall_ms;
        }
        let adaptive = (st.rtt_ewma_ms + 2.5 * st.rtt_dev_ms).round() as u64;
        adaptive.clamp(
            MIN_ADAPTIVE_TIMEOUT_MS.min(default_stall_ms),
            default_stall_ms,
        )
    }

    /// Scores `peer` in `ctx` (higher is better) using `w · x + UCB(n) - penalties`.
    pub(super) fn score(&self, peer: PeerId, ctx: PeerContext) -> f64 {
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

    /// Updates peer statistics and bandit weights on a completed reply.
    pub(super) fn record_reply(
        &mut self,
        peer: PeerId,
        latency_ms: u64,
        applied: usize,
        unused: usize,
        bad_peer: bool,
        is_backfill: bool,
    ) {
        let total = applied.saturating_add(unused);
        let useful_ratio = if bad_peer {
            0.0
        } else if total == 0 {
            0.5
        } else {
            applied as f64 / total as f64
        };
        let lat = (latency_ms as f64).clamp(1.0, 10_000.0);
        let reward = if bad_peer {
            -1.0
        } else {
            useful_ratio / (1.0 + lat / 250.0)
        };

        let ctx = PeerContext {
            overlay_rtt_ms: latency_ms,
            seq_lag: 0.0,
            is_backfill,
            stalled: false,
        };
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
        } else {
            st.replies = st.replies.saturating_add(1);
            let err = (lat - st.rtt_ewma_ms).abs();
            st.rtt_ewma_ms = (1.0 - EWMA_ALPHA) * st.rtt_ewma_ms + EWMA_ALPHA * lat;
            st.rtt_dev_ms = (1.0 - EWMA_ALPHA) * st.rtt_dev_ms + EWMA_ALPHA * err;
            st.useful_ewma = (1.0 - EWMA_ALPHA) * st.useful_ewma + EWMA_ALPHA * useful_ratio;
            if is_backfill {
                st.backfill_useful_ewma =
                    (1.0 - EWMA_ALPHA) * st.backfill_useful_ewma + EWMA_ALPHA * useful_ratio;
            }
            st.timeout_ewma *= 1.0 - EWMA_ALPHA;
        }
    }

    /// Updates peer statistics and bandit weights on a slot timeout.
    pub(super) fn record_timeout(&mut self, peer: PeerId, elapsed_ms: u64, is_backfill: bool) {
        let ctx = PeerContext {
            overlay_rtt_ms: elapsed_ms,
            seq_lag: 0.0,
            is_backfill,
            stalled: false,
        };
        let st = self
            .peers
            .entry(peer)
            .or_insert_with(|| PeerStats::new(elapsed_ms as f64));
        let x = Self::features(st, ctx);
        Self::sgd_update(&mut self.weights, &x, 0.0);

        st.obs = st.obs.saturating_add(1);
        st.timeout_ewma = (1.0 - EWMA_ALPHA) * st.timeout_ewma + EWMA_ALPHA;
        if is_backfill {
            st.backfill_useful_ewma *= 1.0 - EWMA_ALPHA;
        }
    }

    fn features(st: &PeerStats, ctx: PeerContext) -> [f64; NUM_FEATURES] {
        let rtt_ms = if st.replies > 0 {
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
    fn bandit_ranks_fast_useful_peer_above_noisy_or_timing_out_peer() {
        let mut model = PeerDecisionModel::new();
        let fast = PeerId(1);
        let noisy = PeerId(2);
        let slow_to = PeerId(3);
        let corrupt = PeerId(4);

        for _ in 0..8 {
            model.record_reply(fast, 40, 24, 0, false, false);
            model.record_reply(noisy, 60, 2, 22, false, false);
            model.record_timeout(slow_to, 2_000, false);
        }
        model.record_reply(corrupt, 30, 0, 16, true, false);
        model.record_reply(corrupt, 30, 0, 16, true, false);

        let ctx = PeerContext {
            overlay_rtt_ms: 50,
            seq_lag: 0.0,
            is_backfill: false,
            stalled: false,
        };
        let s_fast = model.score(fast, ctx);
        let s_noisy = model.score(noisy, ctx);
        let s_to = model.score(slow_to, ctx);
        let s_corrupt = model.score(corrupt, ctx);

        assert!(s_fast > s_noisy, "fast={s_fast} noisy={s_noisy}");
        assert!(s_noisy > s_to, "noisy={s_noisy} to={s_to}");
        assert!(s_to > s_corrupt || s_corrupt < -1.0, "corrupt={s_corrupt}");
    }

    #[test]
    fn adaptive_timeout_tightens_for_fast_peer_and_respects_bounds() {
        let mut model = PeerDecisionModel::new();
        let fast = PeerId(10);
        assert_eq!(model.slot_timeout_ms(fast, 2_000), 2_000);
        for _ in 0..5 {
            model.record_reply(fast, 45, 16, 0, false, false);
        }
        let t = model.slot_timeout_ms(fast, 2_000);
        assert!(
            (MIN_ADAPTIVE_TIMEOUT_MS..=700).contains(&t),
            "expected tightened timeout for 45ms peer, got {t}"
        );
    }

    #[test]
    fn ucb_explores_unseen_peer_over_degraded_peer() {
        let mut model = PeerDecisionModel::new();
        let degraded = PeerId(20);
        let fresh = PeerId(21);
        for _ in 0..5 {
            model.record_timeout(degraded, 1_500, false);
        }
        let ctx = PeerContext {
            overlay_rtt_ms: 120,
            seq_lag: 0.0,
            is_backfill: false,
            stalled: false,
        };
        assert!(model.score(fresh, ctx) > model.score(degraded, ctx));
    }
}
