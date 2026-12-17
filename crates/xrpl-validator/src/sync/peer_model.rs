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
/// Minimum adaptive hard slot timeout (ms) once a peer's latency distribution is known.
/// High enough that healthy fast peers serving large 128-ID batches from disk aren't
/// falsely expired; tail latency is handled earlier by hedging (`MIN_HEDGE_DELAY_MS`).
const MIN_ADAPTIVE_TIMEOUT_MS: u64 = 900;
/// Minimum delay (ms) before hedging an unanswered request to another healthy idle peer.
const MIN_HEDGE_DELAY_MS: u64 = 250;
/// Base cooldown (ms) after a peer's first consecutive slot timeout; doubles per timeout.
const STALLED_BACKOFF_BASE_MS: u64 = 15_000;
/// Maximum exponential backoff cooldown (ms) for repeatedly timing-out peers.
const STALLED_BACKOFF_MAX_MS: u64 = 240_000;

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
    consecutive_timeouts: u32,
    backoff_until_ms: u64,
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
            consecutive_timeouts: 0,
            backoff_until_ms: 0,
        }
    }

    fn is_toxic(&self) -> bool {
        self.bad_replies >= 2
            || self.consecutive_timeouts >= 3
            || (self.obs >= 6 && self.timeout_ewma > 0.70)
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

    /// Returns an adaptive hard slot timeout for `peer` based on its EWMA latency distribution
    /// (`max(μ + 4σ, 3μ)`, clamped to `[MIN_ADAPTIVE_TIMEOUT_MS, default_stall_ms]`).
    pub(super) fn slot_timeout_ms(&self, peer: PeerId, default_stall_ms: u64) -> u64 {
        let Some(st) = self.peers.get(&peer) else {
            return default_stall_ms;
        };
        if st.replies < 3 {
            return default_stall_ms;
        }
        let adaptive = (st.rtt_ewma_ms + 4.0 * st.rtt_dev_ms)
            .max(st.rtt_ewma_ms * 3.0)
            .round() as u64;
        adaptive.clamp(
            MIN_ADAPTIVE_TIMEOUT_MS.min(default_stall_ms),
            default_stall_ms,
        )
    }

    /// Returns the delay (ms) after which an unanswered request to `peer` should be hedged
    /// to another healthy idle peer (`μ + 2.5σ`, clamped to `[MIN_HEDGE_DELAY_MS, default_hedge_ms]`).
    pub(super) fn hedge_delay_ms(&self, peer: PeerId, default_hedge_ms: u64) -> u64 {
        let Some(st) = self.peers.get(&peer) else {
            return default_hedge_ms;
        };
        if st.replies < 3 {
            return default_hedge_ms;
        }
        let adaptive = (st.rtt_ewma_ms + 2.5 * st.rtt_dev_ms).round() as u64;
        adaptive.clamp(MIN_HEDGE_DELAY_MS.min(default_hedge_ms), default_hedge_ms)
    }

    /// Returns `true` while `peer` is in exponential backoff after one or more slot timeouts.
    pub(super) fn is_backed_off(&self, peer: PeerId, now_ms: u64) -> bool {
        self.peers
            .get(&peer)
            .is_some_and(|st| st.backoff_until_ms > 0 && now_ms < st.backoff_until_ms)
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
            st.consecutive_timeouts = 0;
            st.backoff_until_ms = 0;
        }
    }

    /// Updates peer statistics, bandit weights, and exponential backoff on a slot timeout.
    pub(super) fn record_timeout(
        &mut self,
        peer: PeerId,
        elapsed_ms: u64,
        is_backfill: bool,
        now_ms: u64,
    ) {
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
        Self::sgd_update(&mut self.weights, &x, -0.5);

        st.obs = st.obs.saturating_add(1);
        st.consecutive_timeouts = st.consecutive_timeouts.saturating_add(1);
        st.timeout_ewma = (1.0 - EWMA_ALPHA) * st.timeout_ewma + EWMA_ALPHA;
        st.useful_ewma *= 1.0 - EWMA_ALPHA;
        if is_backfill {
            st.backfill_useful_ewma *= 1.0 - EWMA_ALPHA;
        }
        if st.replies == 0 {
            st.rtt_ewma_ms = st.rtt_ewma_ms.max((elapsed_ms as f64).clamp(10.0, 2_000.0));
        }
        let shift = st.consecutive_timeouts.saturating_sub(1).min(4);
        let backoff_ms = (STALLED_BACKOFF_BASE_MS << shift).min(STALLED_BACKOFF_MAX_MS);
        st.backoff_until_ms = now_ms.saturating_add(backoff_ms);
    }

    /// Records a protocol-level `TMReplyError` (e.g. `ReNoLedger`/`ReNoNode`) so peers
    /// lacking requested data rank below responsive peers without counting as corrupt.
    pub(super) fn record_error(&mut self, peer: PeerId, is_backfill: bool) {
        let st = self
            .peers
            .entry(peer)
            .or_insert_with(|| PeerStats::new(120.0));
        st.obs = st.obs.saturating_add(1);
        if is_backfill {
            st.backfill_useful_ewma *= 1.0 - EWMA_ALPHA;
        } else {
            st.useful_ewma *= 1.0 - EWMA_ALPHA;
        }
    }

    /// Records that another peer answered a hedged request faster than `peer`, nudging
    /// `peer`'s latency estimate upward without counting a hard slot timeout.
    pub(super) fn record_hedge_loss(&mut self, peer: PeerId, elapsed_ms: u64) {
        let lat = (elapsed_ms as f64).clamp(10.0, 2_500.0);
        let st = self
            .peers
            .entry(peer)
            .or_insert_with(|| PeerStats::new(lat));
        if st.replies == 0 {
            st.obs = st.obs.saturating_add(1);
            st.rtt_ewma_ms = st.rtt_ewma_ms.max(lat);
        } else if lat > st.rtt_ewma_ms {
            st.rtt_ewma_ms = (1.0 - EWMA_ALPHA) * st.rtt_ewma_ms + EWMA_ALPHA * lat;
        }
    }

    fn features(st: &PeerStats, ctx: PeerContext) -> [f64; NUM_FEATURES] {
        let rtt_ms = if st.replies > 0 {
            st.rtt_ewma_ms
        } else if st.obs > 0 {
            st.rtt_ewma_ms.max(ctx.overlay_rtt_ms as f64)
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

        for i in 0..8u64 {
            model.record_reply(fast, 40, 24, 0, false, false);
            model.record_reply(noisy, 60, 2, 22, false, false);
            model.record_timeout(slow_to, 2_000, false, 1_000 + i * 30_000);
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
        let t = model.slot_timeout_ms(fast, 2_500);
        assert!(
            (MIN_ADAPTIVE_TIMEOUT_MS..=1_200).contains(&t),
            "expected tightened timeout for 45ms peer, got {t}"
        );
        let h = model.hedge_delay_ms(fast, 350);
        assert!(
            (MIN_HEDGE_DELAY_MS..=350).contains(&h),
            "expected tightened hedge delay for 45ms peer, got {h}"
        );
    }

    #[test]
    fn ucb_explores_unseen_peer_over_degraded_peer() {
        let mut model = PeerDecisionModel::new();
        let degraded = PeerId(20);
        let fresh = PeerId(21);
        for i in 0..5u64 {
            model.record_timeout(degraded, 1_500, false, 1_000 + i * 30_000);
        }
        let ctx = PeerContext {
            overlay_rtt_ms: 120,
            seq_lag: 0.0,
            is_backfill: false,
            stalled: false,
        };
        assert!(model.score(fresh, ctx) > model.score(degraded, ctx));
    }

    #[test]
    fn exponential_backoff_grows_on_consecutive_timeouts_and_resets_on_reply() {
        let mut model = PeerDecisionModel::new();
        let flaky = PeerId(30);
        assert!(!model.is_backed_off(flaky, 1_000));

        // 1st timeout -> 15s backoff
        model.record_timeout(flaky, 2_500, false, 1_000);
        assert!(model.is_backed_off(flaky, 15_999));
        assert!(!model.is_backed_off(flaky, 16_000));

        // 2nd consecutive timeout -> 30s backoff
        model.record_timeout(flaky, 2_500, false, 16_000);
        assert!(model.is_backed_off(flaky, 45_999));
        assert!(!model.is_backed_off(flaky, 46_000));

        // 3rd consecutive timeout -> 60s backoff
        model.record_timeout(flaky, 2_500, false, 46_000);
        assert!(model.is_backed_off(flaky, 105_999));
        assert!(!model.is_backed_off(flaky, 106_000));

        // A valid reply resets backoff immediately
        model.record_reply(flaky, 40, 16, 0, false, false);
        assert!(!model.is_backed_off(flaky, 106_000));
    }

    #[test]
    fn score_and_weights_stay_finite_and_bounded_under_adversarial_inputs() {
        let mut model = PeerDecisionModel::new();
        let peer = PeerId(40);
        let extreme_latencies = [0u64, 1, 50, 2_000, 100_000, u64::MAX];
        let extreme_counts = [0usize, 1, 64, usize::MAX];

        for (step, &lat) in extreme_latencies.iter().enumerate() {
            for &applied in &extreme_counts {
                for &unused in &extreme_counts {
                    let bad = (step % 3) == 0;
                    let backfill = (step % 2) == 1;
                    model.record_reply(peer, lat, applied, unused, bad, backfill);
                    model.record_error(peer, backfill);
                    model.record_hedge_loss(peer, lat);
                    model.record_timeout(peer, lat, backfill, (step as u64).saturating_mul(1_000));

                    for w in model.weights {
                        assert!(w.is_finite(), "weight became non-finite: {w}");
                        assert!((-3.0..=3.0).contains(&w), "weight escaped [-3.0, 3.0]: {w}");
                    }

                    for stalled in [false, true] {
                        for seq_lag in [0.0, 0.5, 1.0] {
                            let ctx = PeerContext {
                                overlay_rtt_ms: lat,
                                seq_lag,
                                is_backfill: backfill,
                                stalled,
                            };
                            let s = model.score(peer, ctx);
                            assert!(s.is_finite(), "score became non-finite: {s}");
                            // pred in [-1.0, 2.0], explore in (0, UCB_ALPHA],
                            // bad_pen in [-2.0, 0], stall_pen in [-1.5, 0], toxic_pen in [-2.0, 0].
                            assert!(
                                (-6.5..=(2.0 + UCB_ALPHA + 1e-9)).contains(&s),
                                "score out of theoretical bounds: {s}"
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn cooldown_backoff_is_monotonic_capped_and_overflow_safe() {
        let mut model = PeerDecisionModel::new();
        let peer = PeerId(41);
        let mut now_ms = 10_000u64;
        let mut prev_duration = 0u64;

        for attempt in 1..=10u32 {
            model.record_timeout(peer, 3_000, false, now_ms);
            let until = model.peers.get(&peer).expect("peer stats").backoff_until_ms;
            let duration = until.saturating_sub(now_ms);
            assert!(
                duration >= prev_duration,
                "backoff decreased on attempt {attempt}: {duration} < {prev_duration}"
            );
            assert!(
                duration <= STALLED_BACKOFF_MAX_MS,
                "backoff exceeded cap on attempt {attempt}: {duration} > {STALLED_BACKOFF_MAX_MS}"
            );
            assert!(
                duration >= STALLED_BACKOFF_BASE_MS,
                "backoff below base on attempt {attempt}: {duration}"
            );
            assert!(model.is_backed_off(peer, now_ms));
            assert!(model.is_backed_off(peer, until - 1));
            assert!(!model.is_backed_off(peer, until));
            prev_duration = duration;
            now_ms = until;
        }
        assert_eq!(prev_duration, STALLED_BACKOFF_MAX_MS);

        // Overflow safety when `now_ms` is near `u64::MAX`.
        model.record_timeout(peer, 3_000, false, u64::MAX - 5);
        let until_sat = model.peers.get(&peer).expect("peer stats").backoff_until_ms;
        assert_eq!(until_sat, u64::MAX);
        assert!(model.is_backed_off(peer, u64::MAX - 1));
        assert!(!model.is_backed_off(peer, u64::MAX));
    }

    #[test]
    fn penalty_monotonicity_adaptive_timeout_bounds_and_remove_peer_reset() {
        let mut model = PeerDecisionModel::new();
        let peer = PeerId(42);
        let base_ctx = PeerContext {
            overlay_rtt_ms: 50,
            seq_lag: 0.0,
            is_backfill: false,
            stalled: false,
        };
        let stalled_ctx = PeerContext {
            stalled: true,
            ..base_ctx
        };

        // Stalled penalty is strictly -1.50.
        let s_normal = model.score(peer, base_ctx);
        let s_stalled = model.score(peer, stalled_ctx);
        assert!(
            ((s_normal - s_stalled) - 1.50).abs() < 1e-9,
            "expected exact -1.50 stall penalty, got {}",
            s_normal - s_stalled
        );

        // Corrupt replies monotonically degrade score and trigger toxicity at 2 bad replies.
        for _ in 0..4 {
            model.record_reply(peer, 30, 16, 0, false, false);
        }
        let s0 = model.score(peer, base_ctx);
        model.record_reply(peer, 30, 0, 16, true, false);
        let s1 = model.score(peer, base_ctx);
        model.record_reply(peer, 30, 0, 16, true, false);
        let s2 = model.score(peer, base_ctx);
        assert!(s0 > s1 && s1 > s2, "expected s0={s0} > s1={s1} > s2={s2}");
        assert!(model.peers.get(&peer).expect("peer").is_toxic());

        // Adaptive timeouts always respect [MIN.min(default), default] even for tiny/zero defaults.
        for default_ms in [0u64, 50, 250, 900, 5_000, 60_000] {
            let t = model.slot_timeout_ms(peer, default_ms);
            assert!(
                (MIN_ADAPTIVE_TIMEOUT_MS.min(default_ms)..=default_ms).contains(&t),
                "slot_timeout_ms({default_ms}) = {t} out of bounds"
            );
            let h = model.hedge_delay_ms(peer, default_ms);
            assert!(
                (MIN_HEDGE_DELAY_MS.min(default_ms)..=default_ms).contains(&h),
                "hedge_delay_ms({default_ms}) = {h} out of bounds"
            );
        }

        // Removing peer clears backoff and toxicity completely.
        model.record_timeout(peer, 2_000, false, 1_000);
        assert!(model.is_backed_off(peer, 1_500));
        model.remove_peer(peer);
        assert!(!model.is_backed_off(peer, 1_500));
        assert!(!model.peers.contains_key(&peer));
    }
}
