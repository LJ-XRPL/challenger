//! Zero-dependency mini-Jev System-1 decision model for XRPL validator peering
//! and background compaction scheduling.

#![warn(missing_docs)]
#![forbid(unsafe_code)]

const IN_DIM: usize = 8;
const HIDDEN_DIM: usize = 16;
const OUT_DIM: usize = 4;

/// A calibrated System-1 decision with probability and margin confidence.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Decision<T> {
    /// Selected action or boolean outcome.
    pub value: T,
    /// Calibrated probability assigned to `value` in `[0.0, 1.0]`.
    pub prob: f32,
    /// Margin confidence (`p_max - p_second` for choices, `|2p - 1|` for bools).
    pub confidence: f32,
}

/// Peering action selected by [`MiniJevDecider::classify_peer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerAction {
    /// Keep the peer in the active peering set.
    Keep,
    /// Keep connected but deprioritize for sync/gossip.
    Deprioritize,
    /// Evict the peer to free a slot for a higher-utility peer.
    Evict,
    /// Disconnect and ban a persistently faulty/corrupt peer.
    Ban,
}

impl PeerAction {
    const ALL: [Self; OUT_DIM] = [Self::Keep, Self::Deprioritize, Self::Evict, Self::Ban];

    fn index(self) -> usize {
        match self {
            Self::Keep => 0,
            Self::Deprioritize => 1,
            Self::Evict => 2,
            Self::Ban => 3,
        }
    }
}

/// Per-peer telemetry features consumed by [`MiniJevDecider`].
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PeerFeatures {
    /// Smoothed round-trip latency in milliseconds.
    pub rtt_ms: f32,
    /// Share of consensus messages first delivered by this peer in `[0.0, 1.0]`.
    pub first_seen_rate: f32,
    /// Fraction of sync/ledger requests answered usefully in `[0.0, 1.0]`.
    pub sync_useful_ratio: f32,
    /// Fraction of requests to this peer that timed out in `[0.0, 1.0]`.
    pub timeout_rate: f32,
    /// Count of active peers sharing this peer's `/24` (or `/48`) subnet.
    pub subnet_density: f32,
    /// Rate of protocol/signature faults attributed to this peer in `[0.0, 1.0]`.
    pub fault_rate: f32,
    /// Connection tenure in seconds.
    pub tenure_secs: f32,
    /// Whether the peer initiated the TCP connection (inbound).
    pub is_inbound: bool,
}

impl PeerFeatures {
    fn encode(&self) -> [f32; IN_DIM] {
        [
            (self.rtt_ms / 2500.0).clamp(0.0, 1.0),
            self.first_seen_rate.clamp(0.0, 1.0),
            self.sync_useful_ratio.clamp(0.0, 1.0),
            self.timeout_rate.clamp(0.0, 1.0),
            (self.subnet_density / 4.0).clamp(0.0, 1.0),
            self.fault_rate.clamp(0.0, 1.0),
            (self.tenure_secs / 3600.0).clamp(0.0, 1.0),
            if self.is_inbound { 1.0 } else { 0.0 },
        ]
    }
}

/// Node runtime features used to decide whether to defer background compaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactionFeatures {
    /// True while consensus is in the latency-sensitive `Establish` phase.
    pub in_establish: bool,
    /// Ledgers remaining until the next 256-ledger flag ledger.
    pub ledgers_until_flag: u32,
    /// Recent maximum event-loop stall duration in milliseconds.
    pub recent_stall_ms: u64,
    /// Number of in-flight ledger or tx-set sync acquisitions.
    pub pending_syncs: usize,
}

/// Tiny 2-layer discriminative MLP (`8 -> 16 -> 4`) with online SGD updates and
/// a calibrated logistic head for compaction deferral.
#[derive(Debug, Clone)]
pub struct MiniJevDecider {
    w1: [[f32; IN_DIM]; HIDDEN_DIM],
    b1: [f32; HIDDEN_DIM],
    w2: [[f32; HIDDEN_DIM]; OUT_DIM],
    b2: [f32; OUT_DIM],
    w_compact: [f32; 4],
    b_compact: f32,
    lr: f32,
}

impl Default for MiniJevDecider {
    fn default() -> Self {
        Self::new()
    }
}

impl MiniJevDecider {
    /// Constructs a `MiniJevDecider` initialized with calibrated default weights.
    #[must_use]
    pub fn new() -> Self {
        let w1 = [
            [-2.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0], // 0: low RTT
            [0.0, 2.5, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],  // 1: first-seen signal
            [0.0, 0.0, 2.0, 0.0, 0.0, 0.0, 0.0, 0.0],  // 2: sync usefulness
            [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 1.0, 0.0],  // 3: stable tenure
            [2.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],  // 4: moderate RTT
            [3.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0],  // 5: very high RTT
            [0.0, -3.0, -2.0, 0.0, 0.0, 0.0, 0.0, 0.0], // 6: zero-signal
            [2.5, -2.5, -1.5, 0.0, 0.0, 0.0, 0.0, 0.0], // 7: slow + zero-signal
            [0.0, 0.0, 0.0, 2.5, 0.0, 0.0, 0.0, 0.0],  // 8: moderate timeout
            [0.0, 0.0, 0.0, 3.5, 0.0, 0.0, 0.0, 0.0],  // 9: severe timeout
            [0.0, 0.0, 0.0, 0.0, 2.0, 0.0, 0.0, 0.0],  // 10: subnet crowding
            [0.0, 0.0, 0.0, 0.0, 1.5, 0.0, 0.0, 0.8],  // 11: inbound crowding
            [0.0, 0.0, 0.0, 0.0, 0.0, 3.0, 0.0, 0.0],  // 12: moderate fault
            [0.0, 0.0, 0.0, 0.0, 0.0, 5.0, 0.0, 0.0],  // 13: severe fault
            [0.0, 0.0, 0.0, -1.5, 0.0, -4.0, 0.0, 0.0], // 14: healthy non-faulty
            [0.0, 0.0, 0.0, 0.0, 0.0, 0.0, -2.0, 0.0], // 15: low-tenure grace
        ];
        let b1 = [
            1.0, 0.0, 0.0, 0.0, -0.3, -1.5, 1.5, 0.0, -0.2, -1.2, -0.5, -0.8, -0.15, -0.6, 1.0,
            1.0,
        ];
        #[rustfmt::skip]
        let w2 = [
            // h0    h1    h2    h3    h4    h5    h6    h7    h8    h9   h10   h11   h12   h13   h14   h15
            [ 1.4,  1.6,  1.3,  0.5, -0.4, -1.6, -1.0, -1.4, -0.6, -1.4, -0.3, -0.2, -1.4, -2.4,  1.2,  0.5], // Keep
            [-0.2, -0.4, -0.2,  0.1,  1.1, -0.3,  0.4,  0.1,  1.2,  0.2,  1.1,  0.9,  0.3, -0.6,  0.1,  0.2], // Deprioritize
            [-0.8, -1.2, -1.0, -0.1,  0.2,  1.8,  1.3,  1.7,  0.3,  1.5,  0.5,  0.4, -0.2, -0.5, -0.4, -0.9], // Evict
            [-0.4, -0.8, -0.6, -0.2, -0.2,  0.0,  0.1,  0.0,  0.1,  0.6,  0.0,  0.0,  1.8,  3.2, -1.2, -0.2], // Ban
        ];
        let b2 = [0.2, -0.3, -0.8, -1.4];

        Self {
            w1,
            b1,
            w2,
            b2,
            w_compact: [3.2, 2.6, 2.0, 1.8],
            b_compact: -1.8,
            lr: 0.08,
        }
    }

    fn forward(&self, x: &[f32; IN_DIM]) -> ([f32; HIDDEN_DIM], [f32; OUT_DIM]) {
        let mut h = [0.0f32; HIDDEN_DIM];
        for j in 0..HIDDEN_DIM {
            let mut sum = self.b1[j];
            for i in 0..IN_DIM {
                sum += self.w1[j][i] * x[i];
            }
            h[j] = sum.max(0.0);
        }
        let mut logits = self.b2;
        for c in 0..OUT_DIM {
            for j in 0..HIDDEN_DIM {
                logits[c] += self.w2[c][j] * h[j];
            }
        }
        (h, softmax(&logits))
    }

    /// Classifies a peer into [`PeerAction`] with calibrated probability and margin confidence.
    #[must_use]
    pub fn classify_peer(&self, f: &PeerFeatures) -> Decision<PeerAction> {
        let (_, probs) = self.forward(&f.encode());
        let mut best_i = 0;
        let mut best_p = probs[0];
        let mut second_p = 0.0f32;
        for (i, &p) in probs.iter().enumerate().skip(1) {
            if p > best_p {
                second_p = best_p;
                best_p = p;
                best_i = i;
            } else if p > second_p {
                second_p = p;
            }
        }
        Decision {
            value: PeerAction::ALL[best_i],
            prob: best_p,
            confidence: (best_p - second_p).clamp(0.0, 1.0),
        }
    }

    /// Returns a scalar peer utility score in `[0.0, 1.0]` (higher is better).
    #[must_use]
    pub fn peer_utility(&self, f: &PeerFeatures) -> f32 {
        let (_, p) = self.forward(&f.encode());
        (p[0] + 0.45 * p[1] + 0.1 * p[2]).clamp(0.0, 1.0)
    }

    /// Decides whether background compaction should be deferred right now.
    #[must_use]
    pub fn should_defer_compaction(&self, f: &CompactionFeatures) -> Decision<bool> {
        let c = [
            if f.in_establish { 1.0 } else { 0.0 },
            1.0 - (f.ledgers_until_flag as f32 / 16.0).min(1.0),
            (f.recent_stall_ms as f32 / 500.0).min(1.0),
            (f.pending_syncs as f32 / 4.0).min(1.0),
        ];
        let mut z = self.b_compact;
        for i in 0..4 {
            z += self.w_compact[i] * c[i];
        }
        let p_defer = sigmoid(z);
        let value = p_defer >= 0.5;
        Decision {
            value,
            prob: if value { p_defer } else { 1.0 - p_defer },
            confidence: (2.0 * p_defer - 1.0).abs().clamp(0.0, 1.0),
        }
    }

    /// Applies one online SGD step using cross-entropy loss against `target`.
    pub fn update_peer_outcome(&mut self, f: &PeerFeatures, target: PeerAction) {
        let x = f.encode();
        let (h, probs) = self.forward(&x);
        let target_i = target.index();

        let mut d_logits = probs;
        d_logits[target_i] -= 1.0;

        let mut d_h = [0.0f32; HIDDEN_DIM];
        for j in 0..HIDDEN_DIM {
            if h[j] > 0.0 {
                let mut g = 0.0f32;
                for c in 0..OUT_DIM {
                    g += d_logits[c] * self.w2[c][j];
                }
                d_h[j] = g;
            }
        }

        let lr = self.lr;
        for c in 0..OUT_DIM {
            self.b2[c] -= lr * d_logits[c];
            for j in 0..HIDDEN_DIM {
                self.w2[c][j] -= lr * d_logits[c] * h[j];
            }
        }
        for j in 0..HIDDEN_DIM {
            self.b1[j] -= lr * d_h[j];
            for i in 0..IN_DIM {
                self.w1[j][i] -= lr * d_h[j] * x[i];
            }
        }
    }
}

fn sigmoid(z: f32) -> f32 {
    1.0 / (1.0 + (-z.clamp(-30.0, 30.0)).exp())
}

fn softmax(logits: &[f32; OUT_DIM]) -> [f32; OUT_DIM] {
    let max = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    let mut exps = [0.0f32; OUT_DIM];
    let mut sum = 0.0f32;
    for i in 0..OUT_DIM {
        exps[i] = (logits[i] - max).exp();
        sum += exps[i];
    }
    for v in &mut exps {
        *v /= sum;
    }
    exps
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fast_converged_peer_is_kept_with_high_confidence() {
        let decider = MiniJevDecider::new();
        let fast = PeerFeatures {
            rtt_ms: 35.0,
            first_seen_rate: 0.35,
            sync_useful_ratio: 0.9,
            timeout_rate: 0.0,
            subnet_density: 1.0,
            fault_rate: 0.0,
            tenure_secs: 1800.0,
            is_inbound: false,
        };
        let d = decider.classify_peer(&fast);
        assert_eq!(d.value, PeerAction::Keep);
        assert!(d.confidence > 0.85, "expected high confidence, got {}", d.confidence);
        assert!(decider.peer_utility(&fast) > 0.85);
    }

    #[test]
    fn slow_zero_signal_peer_is_evicted() {
        let decider = MiniJevDecider::new();
        let slow = PeerFeatures {
            rtt_ms: 2400.0,
            first_seen_rate: 0.0,
            sync_useful_ratio: 0.0,
            timeout_rate: 0.2,
            subnet_density: 1.0,
            fault_rate: 0.0,
            tenure_secs: 1200.0,
            is_inbound: true,
        };
        let d = decider.classify_peer(&slow);
        assert_eq!(d.value, PeerAction::Evict);
        assert!(d.confidence > 0.65, "expected confident evict, got {}", d.confidence);
        assert!(decider.peer_utility(&slow) < 0.25);
    }

    #[test]
    fn high_fault_corrupt_peer_is_banned() {
        let decider = MiniJevDecider::new();
        let corrupt = PeerFeatures {
            rtt_ms: 80.0,
            first_seen_rate: 0.0,
            sync_useful_ratio: 0.0,
            timeout_rate: 0.4,
            subnet_density: 1.0,
            fault_rate: 0.85,
            tenure_secs: 600.0,
            is_inbound: true,
        };
        let d = decider.classify_peer(&corrupt);
        assert_eq!(d.value, PeerAction::Ban);
        assert!(d.confidence > 0.85, "expected high confidence ban, got {}", d.confidence);
    }

    #[test]
    fn compaction_defers_during_establish_or_flag_and_allows_quiet_open() {
        let decider = MiniJevDecider::new();
        let establish = CompactionFeatures {
            in_establish: true,
            ledgers_until_flag: 120,
            recent_stall_ms: 10,
            pending_syncs: 0,
        };
        assert!(decider.should_defer_compaction(&establish).value);

        let near_flag = CompactionFeatures {
            in_establish: false,
            ledgers_until_flag: 2,
            recent_stall_ms: 10,
            pending_syncs: 0,
        };
        assert!(decider.should_defer_compaction(&near_flag).value);

        let quiet_open = CompactionFeatures {
            in_establish: false,
            ledgers_until_flag: 120,
            recent_stall_ms: 10,
            pending_syncs: 0,
        };
        let d = decider.should_defer_compaction(&quiet_open);
        assert!(!d.value);
        assert!(d.confidence > 0.6);
    }

    #[test]
    fn online_sgd_shifts_peer_probability_toward_target() {
        let mut decider = MiniJevDecider::new();
        let borderline = PeerFeatures {
            rtt_ms: 900.0,
            first_seen_rate: 0.08,
            sync_useful_ratio: 0.2,
            timeout_rate: 0.15,
            subnet_density: 2.0,
            fault_rate: 0.0,
            tenure_secs: 900.0,
            is_inbound: true,
        };
        let util_before = decider.peer_utility(&borderline);
        for _ in 0..8 {
            decider.update_peer_outcome(&borderline, PeerAction::Evict);
        }
        let util_after = decider.peer_utility(&borderline);
        assert!(
            util_after < util_before,
            "utility should drop after Evict updates: {util_before} -> {util_after}"
        );
        assert_eq!(decider.classify_peer(&borderline).value, PeerAction::Evict);
    }
}
