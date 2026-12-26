//! Zero-dependency mini-Jev System-1 decision model for XRPL validator peering
//! and background compaction scheduling.

#![forbid(unsafe_code)]

const IN_DIM: usize = 8;
const HIDDEN_DIM: usize = 16;
const OUT_DIM: usize = 4;

/// Calibrated System-1 decision with probability and margin confidence.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Decision<T> {
    pub value: T,
    pub prob: f32,
    pub confidence: f32,
}

#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerAction {
    Keep = 0,
    Deprioritize = 1,
    Evict = 2,
    Ban = 3,
}

impl PeerAction {
    const ALL: [Self; OUT_DIM] = [Self::Keep, Self::Deprioritize, Self::Evict, Self::Ban];
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PeerFeatures {
    pub rtt_ms: f32,
    pub first_seen_rate: f32,
    pub sync_useful_ratio: f32,
    pub timeout_rate: f32,
    pub subnet_density: f32,
    pub fault_rate: f32,
    pub tenure_secs: f32,
    pub is_inbound: bool,
}

fn sanitize_unit(v: f32) -> f32 {
    if v.is_finite() {
        v.clamp(0.0, 1.0)
    } else {
        0.0
    }
}

impl PeerFeatures {
    fn encode(&self) -> [f32; IN_DIM] {
        [
            sanitize_unit(self.rtt_ms / 2500.0),
            sanitize_unit(self.first_seen_rate),
            sanitize_unit(self.sync_useful_ratio),
            sanitize_unit(self.timeout_rate),
            sanitize_unit(self.subnet_density / 4.0),
            sanitize_unit(self.fault_rate),
            sanitize_unit(self.tenure_secs / 3600.0),
            f32::from(self.is_inbound),
        ]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactionFeatures {
    pub in_establish: bool,
    pub ledgers_until_flag: u32,
    pub recent_stall_ms: u64,
    pub pending_syncs: usize,
}

/// Tiny 2-layer discriminative MLP (`8 -> 16 -> 4`) with online SGD and a
/// calibrated logistic head for compaction deferral.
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
    #[must_use]
    pub fn new() -> Self {
        #[rustfmt::skip]
        let w1 = [
            [-2.0,  0.0,  0.0,  0.0, 0.0,  0.0,  0.0, 0.0], // low RTT
            [ 0.0,  2.5,  0.0,  0.0, 0.0,  0.0,  0.0, 0.0], // first-seen
            [ 0.0,  0.0,  2.0,  0.0, 0.0,  0.0,  0.0, 0.0], // sync useful
            [ 0.0,  0.0,  0.0,  0.0, 0.0,  0.0,  1.0, 0.0], // tenure
            [ 2.0,  0.0,  0.0,  0.0, 0.0,  0.0,  0.0, 0.0], // moderate RTT
            [ 3.0,  0.0,  0.0,  0.0, 0.0,  0.0,  0.0, 0.0], // high RTT
            [ 0.0, -3.0, -2.0,  0.0, 0.0,  0.0,  0.0, 0.0], // zero-signal
            [ 2.5, -2.5, -1.5,  0.0, 0.0,  0.0,  0.0, 0.0], // slow + zero-signal
            [ 0.0,  0.0,  0.0,  2.5, 0.0,  0.0,  0.0, 0.0], // moderate timeout
            [ 0.0,  0.0,  0.0,  3.5, 0.0,  0.0,  0.0, 0.0], // severe timeout
            [ 0.0,  0.0,  0.0,  0.0, 2.0,  0.0,  0.0, 0.0], // subnet crowding
            [ 0.0,  0.0,  0.0,  0.0, 1.5,  0.0,  0.0, 0.8], // inbound crowding
            [ 0.0,  0.0,  0.0,  0.0, 0.0,  3.0,  0.0, 0.0], // moderate fault
            [ 0.0,  0.0,  0.0,  0.0, 0.0,  5.0,  0.0, 0.0], // severe fault
            [ 0.0,  0.0,  0.0, -1.5, 0.0, -4.0,  0.0, 0.0], // healthy non-faulty
            [ 0.0,  0.0,  0.0,  0.0, 0.0,  0.0, -2.0, 0.0], // low-tenure grace
        ];
        #[rustfmt::skip]
        let b1 = [
            1.0, 0.0, 0.0, 0.0, -0.3, -1.5, 1.5, 0.0,
            -0.2, -1.2, -0.5, -0.8, -0.15, -0.6, 1.0, 1.0,
        ];
        #[rustfmt::skip]
        let w2 = [
            [ 1.4,  1.6,  1.3,  0.5, -0.4, -1.6, -1.0, -1.4, -0.6, -1.4, -0.3, -0.2, -1.4, -2.4,  1.2,  0.5],
            [-0.2, -0.4, -0.2,  0.1,  1.1, -0.3,  0.4,  0.1,  1.2,  0.2,  1.1,  0.9,  0.3, -0.6,  0.1,  0.2],
            [-0.8, -1.2, -1.0, -0.1,  0.2,  1.8,  1.3,  1.7,  0.3,  1.5,  0.5,  0.4, -0.2, -0.5, -0.4, -0.9],
            [-0.4, -0.8, -0.6, -0.2, -0.2,  0.0,  0.1,  0.0,  0.1,  0.6,  0.0,  0.0,  1.8,  3.2, -1.2, -0.2],
        ];
        Self {
            w1,
            b1,
            w2,
            b2: [0.2, -0.3, -0.8, -1.4],
            w_compact: [3.2, 2.6, 2.0, 1.8],
            b_compact: -1.8,
            lr: 0.08,
        }
    }

    fn forward(&self, x: &[f32; IN_DIM]) -> ([f32; HIDDEN_DIM], [f32; OUT_DIM]) {
        let mut h = [0.0f32; HIDDEN_DIM];
        for j in 0..HIDDEN_DIM {
            let sum = self.b1[j] + dot(&self.w1[j], x);
            h[j] = sum.max(0.0);
        }
        let mut logits = self.b2;
        for c in 0..OUT_DIM {
            logits[c] += dot(&self.w2[c], &h);
        }
        (h, softmax(&logits))
    }

    #[must_use]
    pub fn classify_peer(&self, f: &PeerFeatures) -> Decision<PeerAction> {
        let (_, probs) = self.forward(&f.encode());
        let (mut best_i, mut best_p, mut second_p) = (0, probs[0], 0.0f32);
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

    #[must_use]
    pub fn should_defer_compaction(&self, f: &CompactionFeatures) -> Decision<bool> {
        let c = [
            f32::from(f.in_establish),
            1.0 - (f.ledgers_until_flag as f32 / 16.0).min(1.0),
            (f.recent_stall_ms as f32 / 500.0).min(1.0),
            (f.pending_syncs as f32 / 4.0).min(1.0),
        ];
        let p_defer = sigmoid(self.b_compact + dot(&self.w_compact, &c));
        let value = p_defer >= 0.5;
        Decision {
            value,
            prob: if value { p_defer } else { 1.0 - p_defer },
            confidence: (2.0 * p_defer - 1.0).abs().clamp(0.0, 1.0),
        }
    }

    /// One online SGD step (cross-entropy loss) against observed `target`.
    pub fn update_peer_outcome(&mut self, f: &PeerFeatures, target: PeerAction) {
        if !self.lr.is_finite()
            || !f.rtt_ms.is_finite()
            || !f.first_seen_rate.is_finite()
            || !f.sync_useful_ratio.is_finite()
            || !f.timeout_rate.is_finite()
            || !f.subnet_density.is_finite()
            || !f.fault_rate.is_finite()
            || !f.tenure_secs.is_finite()
        {
            return;
        }
        let x = f.encode();
        let (h, mut d_logits) = self.forward(&x);
        if !h.iter().all(|v| v.is_finite()) || !d_logits.iter().all(|v| v.is_finite()) {
            return;
        }
        d_logits[target as usize] -= 1.0;

        let mut d_h = [0.0f32; HIDDEN_DIM];
        for j in 0..HIDDEN_DIM {
            if h[j] > 0.0 {
                d_h[j] = (0..OUT_DIM).map(|c| d_logits[c] * self.w2[c][j]).sum();
            }
        }
        if !d_h.iter().all(|v| v.is_finite()) {
            return;
        }
        const WEIGHT_BOUND: f32 = 32.0;
        let lr = self.lr;
        for c in 0..OUT_DIM {
            let db2 = lr * d_logits[c];
            if db2.is_finite() {
                self.b2[c] = (self.b2[c] - db2).clamp(-WEIGHT_BOUND, WEIGHT_BOUND);
            }
            for j in 0..HIDDEN_DIM {
                let dw2 = lr * d_logits[c] * h[j];
                if dw2.is_finite() {
                    self.w2[c][j] = (self.w2[c][j] - dw2).clamp(-WEIGHT_BOUND, WEIGHT_BOUND);
                }
            }
        }
        for j in 0..HIDDEN_DIM {
            let db1 = lr * d_h[j];
            if db1.is_finite() {
                self.b1[j] = (self.b1[j] - db1).clamp(-WEIGHT_BOUND, WEIGHT_BOUND);
            }
            for i in 0..IN_DIM {
                let dw1 = lr * d_h[j] * x[i];
                if dw1.is_finite() {
                    self.w1[j][i] = (self.w1[j][i] - dw1).clamp(-WEIGHT_BOUND, WEIGHT_BOUND);
                }
            }
        }
    }
}

fn dot<const N: usize>(a: &[f32; N], b: &[f32; N]) -> f32 {
    let mut s = 0.0f32;
    for i in 0..N {
        s += a[i] * b[i];
    }
    s
}

fn sigmoid(z: f32) -> f32 {
    1.0 / (1.0 + (-z.clamp(-30.0, 30.0)).exp())
}

fn softmax(logits: &[f32; OUT_DIM]) -> [f32; OUT_DIM] {
    let max = logits.iter().copied().fold(f32::NEG_INFINITY, f32::max);
    if !max.is_finite() {
        return [1.0 / OUT_DIM as f32; OUT_DIM];
    }
    let mut exps = [0.0f32; OUT_DIM];
    let mut sum = 0.0f32;
    for i in 0..OUT_DIM {
        exps[i] = (logits[i] - max).exp();
        sum += exps[i];
    }
    if !sum.is_finite() || sum <= 0.0 {
        return [1.0 / OUT_DIM as f32; OUT_DIM];
    }
    for e in &mut exps {
        *e /= sum;
    }
    exps
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(rtt_ms: f32, first_seen: f32, sync: f32, timeout: f32, fault: f32) -> PeerFeatures {
        PeerFeatures {
            rtt_ms,
            first_seen_rate: first_seen,
            sync_useful_ratio: sync,
            timeout_rate: timeout,
            subnet_density: 1.0,
            fault_rate: fault,
            tenure_secs: 1200.0,
            is_inbound: true,
        }
    }

    #[test]
    fn classifies_fast_slow_and_corrupt_peers() {
        let d = MiniJevDecider::new();
        let keep = d.classify_peer(&peer(35.0, 0.35, 0.9, 0.0, 0.0));
        assert_eq!(keep.value, PeerAction::Keep);
        assert!(keep.confidence > 0.85);

        let evict = d.classify_peer(&peer(2400.0, 0.0, 0.0, 0.2, 0.0));
        assert_eq!(evict.value, PeerAction::Evict);
        assert!(evict.confidence > 0.65);

        let ban = d.classify_peer(&peer(80.0, 0.0, 0.0, 0.4, 0.85));
        assert_eq!(ban.value, PeerAction::Ban);
        assert!(ban.confidence > 0.85);
    }

    #[test]
    fn compaction_defers_under_pressure_and_allows_quiet_open() {
        let d = MiniJevDecider::new();
        let mk = |in_establish, ledgers_until_flag| CompactionFeatures {
            in_establish,
            ledgers_until_flag,
            recent_stall_ms: 10,
            pending_syncs: 0,
        };
        assert!(d.should_defer_compaction(&mk(true, 120)).value);
        assert!(d.should_defer_compaction(&mk(false, 2)).value);
        let quiet = d.should_defer_compaction(&mk(false, 120));
        assert!(!quiet.value && quiet.confidence > 0.6);
    }

    #[test]
    fn online_sgd_shifts_peer_toward_target() {
        let mut d = MiniJevDecider::new();
        let borderline = peer(900.0, 0.08, 0.2, 0.15, 0.0);
        for _ in 0..8 {
            d.update_peer_outcome(&borderline, PeerAction::Evict);
        }
        assert_eq!(d.classify_peer(&borderline).value, PeerAction::Evict);
    }

    #[test]
    fn non_finite_features_never_poison_weights_or_classification() {
        let mut d = MiniJevDecider::new();
        let poisoned = PeerFeatures {
            rtt_ms: f32::NAN,
            first_seen_rate: f32::INFINITY,
            sync_useful_ratio: f32::NEG_INFINITY,
            timeout_rate: f32::NAN,
            subnet_density: f32::NAN,
            fault_rate: f32::NAN,
            tenure_secs: f32::INFINITY,
            is_inbound: true,
        };
        d.update_peer_outcome(&poisoned, PeerAction::Ban);

        assert!(d.w1.iter().flatten().all(|w| w.is_finite()));
        assert!(d.b1.iter().all(|b| b.is_finite()));
        assert!(d.w2.iter().flatten().all(|w| w.is_finite()));
        assert!(d.b2.iter().all(|b| b.is_finite()));

        let nan_decision = d.classify_peer(&poisoned);
        assert!(nan_decision.prob.is_finite());
        assert!(nan_decision.confidence.is_finite());

        let healthy = d.classify_peer(&peer(35.0, 0.35, 0.9, 0.0, 0.0));
        assert_eq!(healthy.value, PeerAction::Keep);
        assert!(healthy.prob.is_finite() && healthy.confidence > 0.85);
    }

    #[test]
    fn sustained_online_sgd_keeps_weights_bounded_and_probabilities_finite() {
        let mut d = MiniJevDecider::new();
        let sample = peer(100.0, 0.5, 0.5, 0.1, 0.1);
        for step in 0..10_000usize {
            let target = PeerAction::ALL[step % OUT_DIM];
            d.update_peer_outcome(&sample, target);
        }
        for w in
            d.w1.iter()
                .flatten()
                .chain(d.b1.iter())
                .chain(d.w2.iter().flatten())
                .chain(d.b2.iter())
        {
            assert!(
                w.is_finite() && w.abs() <= 32.0,
                "weight out of bounds: {w}"
            );
        }
        let decision = d.classify_peer(&sample);
        assert!(decision.prob.is_finite() && (0.0..=1.0).contains(&decision.prob));
        assert!(decision.confidence.is_finite() && (0.0..=1.0).contains(&decision.confidence));

        // Direct softmax guard on non-finite logits returns a valid uniform distribution.
        let probs = softmax(&[f32::INFINITY, f32::INFINITY, 0.0, f32::NAN]);
        for p in probs {
            assert!(p.is_finite() && (p - 0.25).abs() < 1e-6);
        }
    }
}
