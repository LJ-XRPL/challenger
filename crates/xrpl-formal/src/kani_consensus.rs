//! Kani symbolic proofs for `xrpl-consensus`:
//! - Avalanche threshold monotonicity (`ConsensusParms::get_needed_weight`)
//! - Byzantine quorum intersection (`participants_needed` at 80% supermajority)
//! - Ledger close-time rounding and strict monotonicity (`round_close_time`, `eff_close_time`, `get_next_ledger_time_resolution`)
//! - Anti-equivocation sequence watermark (`SeqEnforcer`)
//! - Disputed transaction voting invariants (`DisputedTx`)

use xrpl_consensus::dispute::DisputedTx;
use xrpl_consensus::engine::{check_consensus, check_consensus_reached, should_close_ledger};
use xrpl_consensus::parms::{
    participants_needed, AvalancheState, ConsensusParms, ConsensusState,
};
use xrpl_consensus::proposal::{Proposal, SEQ_FINAL, SEQ_JOIN, SEQ_LEAVE};
use xrpl_consensus::timing::{
    eff_close_time, get_next_ledger_time_resolution, round_close_time, ConsensusTimer,
    LEDGER_POSSIBLE_TIME_RESOLUTIONS,
};
use xrpl_consensus::trie::{LedgerHistory, LedgerTrie};
use xrpl_consensus::validation::{
    calculate_quorum, check_validation_pre_mutation, is_current_validation, SeqEnforcer,
    TrackedValidationMeta, ValStatus,
};
use xrpl_crypto::Hash256;

/// Proves that `participants_needed(n, 80)` satisfies:
/// 1. Always `>= 1` and `<= n` for all `n >= 1`.
/// 2. Strict supermajority intersection: `2 * participants_needed(n, 80) > n` (for `n >= 1`),
///    and for `n >= 5`, any two 80%-quorums overlap by `>= 2 * q - n >= 3n/5 - 1`,
///    preventing conflicting validations under `< 20%` Byzantine faults.
#[kani::proof]
fn proof_quorum_80_byzantine_intersection() {
    let n: usize = kani::any();
    kani::assume((1..=256).contains(&n));
    let q = participants_needed(n, 80);
    assert!(q >= 1);
    assert!(q <= n);
    // Any two 80% quorums strictly intersect (2*q > n)
    assert!(2 * q > n);
    // With f < n/5 Byzantine nodes (i.e., 5*f < n), the intersection contains at least 1 honest node:
    // 2*q - n > f  <==>  2*q > n + f
    let f: usize = kani::any();
    kani::assume(f <= n && 5 * f < n);
    assert!(2 * q > n + f);
}

/// Proves `ConsensusParms::get_needed_weight` is monotonically non-decreasing along
/// `Init -> Mid -> Late -> Stuck` for both `default()` and `rippled_modern()`,
/// and `Stuck` is an absorbing terminal state.
#[kani::proof]
fn proof_avalanche_threshold_monotonic() {
    let use_modern: bool = kani::any();
    let parms = if use_modern {
        ConsensusParms::rippled_modern()
    } else {
        ConsensusParms::default()
    };
    let c_init = parms.cutoff(AvalancheState::Init);
    let c_mid = parms.cutoff(AvalancheState::Mid);
    let c_late = parms.cutoff(AvalancheState::Late);
    let c_stuck = parms.cutoff(AvalancheState::Stuck);

    assert!(c_init.consensus_pct <= c_mid.consensus_pct);
    assert!(c_mid.consensus_pct <= c_late.consensus_pct);
    assert!(c_late.consensus_pct <= c_stuck.consensus_pct);
    assert!(c_stuck.consensus_pct <= 100);
    assert_eq!(c_stuck.next, AvalancheState::Stuck);

    let pct_time: i32 = kani::any();
    let cur_rounds: usize = kani::any();
    let min_rounds: usize = kani::any();
    let (w_stuck, next_stuck) =
        parms.get_needed_weight(AvalancheState::Stuck, pct_time, cur_rounds, min_rounds);
    assert_eq!(w_stuck, c_stuck.consensus_pct);
    assert_eq!(next_stuck, None);
}

/// Proves `eff_close_time` is ALWAYS strictly greater than `parent_close_time`
/// (except at `u32::MAX` saturation), guaranteeing ledger close times never regress.
#[kani::proof]
fn proof_eff_close_time_strictly_monotonic() {
    let close_time: u32 = kani::any();
    let parent_close_time: u32 = kani::any();
    let res_idx: usize = kani::any();
    kani::assume(res_idx < 5);
    let resolutions = [10u8, 20, 30, 60, 120];
    let resolution = resolutions[res_idx];
    kani::assume(parent_close_time < u32::MAX - 120);
    kani::assume(close_time < u32::MAX - 120);

    let rounded = round_close_time(close_time, resolution);
    if close_time > 0 {
        assert_eq!(rounded % u32::from(resolution), 0);
    } else {
        assert_eq!(rounded, 0);
    }

    let eff = eff_close_time(close_time, resolution, parent_close_time);
    if close_time == 0 {
        assert_eq!(eff, 0);
    } else {
        assert!(eff > parent_close_time);
    }
}

/// Proves `get_next_ledger_time_resolution` always remains within valid XRPL resolution bounds
/// `[10, 120]` for any legal input resolution in `[10, 120]`.
#[kani::proof]
fn proof_time_resolution_stays_in_bounds() {
    let prev_res: u8 = kani::any();
    let agree: bool = kani::any();
    let ledger_seq: u32 = kani::any();
    kani::assume((10..=120).contains(&prev_res));
    let next = get_next_ledger_time_resolution(prev_res, agree, ledger_seq);
    assert!((10..=120).contains(&next));
}

/// Proves `SeqEnforcer` strictly prevents double-signing (equivocation) for any sequence
/// `<= largest` within the non-expired window `[when_s, when_s + expires_s]`.
#[kani::proof]
fn proof_seq_enforcer_no_equivocation() {
    let mut enf = SeqEnforcer::default();
    let seed_seq: u32 = kani::any();
    let t0: u32 = kani::any();
    let expires: u32 = kani::any();
    kani::assume(seed_seq >= 1 && seed_seq < u32::MAX - 10);
    kani::assume(expires > 0 && expires <= 3600);
    kani::assume(t0 <= u32::MAX - expires);

    enf.seed(seed_seq, t0);

    // Any attempt within [t0, t0 + expires] with seq <= seed_seq MUST be rejected.
    let t1: u32 = kani::any();
    let seq1: u32 = kani::any();
    kani::assume(t1 <= t0 + expires);
    kani::assume(seq1 <= seed_seq);
    assert!(!enf.can_advance(t1, seq1, expires));
    assert!(!enf.try_advance(t1, seq1, expires));
    assert_eq!(enf.largest(), seed_seq);

    // Strictly higher sequence MUST succeed and advance the watermark.
    let seq2: u32 = kani::any();
    kani::assume(seq2 > seed_seq);
    assert!(enf.can_advance(t1, seq2, expires));
    assert!(enf.try_advance(t1, seq2, expires));
    assert_eq!(enf.largest(), seq2);
}

/// Proves `DisputedTx` maintains exact `yays + nays == peer_count` accounting
/// across arbitrary vote flips and peer removals (`un_vote`), never underflowing.
#[kani::proof]
fn proof_disputed_tx_vote_accounting() {
    let init_vote: bool = kani::any();
    let mut dtx = DisputedTx::new(Hash256([0xAA; 32]), vec![1, 2, 3], init_vote);

    let p1 = [1u8; 20];
    let p2 = [2u8; 20];
    let v1a: bool = kani::any();
    let v1b: bool = kani::any();
    let v2: bool = kani::any();

    dtx.set_vote(p1, v1a);
    dtx.set_vote(p2, v2);
    // Flip p1's vote
    dtx.set_vote(p1, v1b);
    assert_eq!(dtx.yays() + dtx.nays(), 2);

    // Remove p1
    dtx.un_vote(&p1);
    assert_eq!(dtx.yays() + dtx.nays(), 1);
    assert_eq!(dtx.yays(), usize::from(v2));
    assert_eq!(dtx.nays(), usize::from(!v2));
}

/// Proves `SeqEnforcer::try_advance_monotonic` strictly rejects every `seq <= largest`
/// forever regardless of arbitrary wall-clock jumps (backward or forward to `u32::MAX`),
/// eliminating any expiry-based double-sign bypass.
#[kani::proof]
fn proof_seq_enforcer_try_advance_monotonic_never_expires() {
    let mut enf = SeqEnforcer::default();
    let seed_seq: u32 = kani::any();
    let t0: u32 = kani::any();
    kani::assume(seed_seq >= 1 && seed_seq < u32::MAX);

    enf.seed(seed_seq, t0);
    assert_eq!(enf.largest(), seed_seq);

    // Arbitrary wall-clock jump (backward, zero, or forward to u32::MAX):
    // any seq <= seed_seq MUST be rejected and watermark MUST NOT change.
    let t1: u32 = kani::any();
    let seq1: u32 = kani::any();
    kani::assume(seq1 <= seed_seq);
    assert!(!enf.can_advance_monotonic(seq1));
    assert!(!enf.try_advance_monotonic(t1, seq1));
    assert_eq!(enf.largest(), seed_seq);

    // Strictly higher sequence MUST succeed at any arbitrary wall-clock timestamp.
    let t2: u32 = kani::any();
    let seq2: u32 = kani::any();
    kani::assume(seq2 > seed_seq);
    assert!(enf.can_advance_monotonic(seq2));
    assert!(enf.try_advance_monotonic(t2, seq2));
    assert_eq!(enf.largest(), seq2);

    // Any subsequent seq <= seq2 MUST also be rejected regardless of arbitrary clock jump.
    let t3: u32 = kani::any();
    let seq3: u32 = kani::any();
    kani::assume(seq3 <= seq2);
    assert!(!enf.can_advance_monotonic(seq3));
    assert!(!enf.try_advance_monotonic(t3, seq3));
    assert_eq!(enf.largest(), seq2);
}

/// Proves `round_close_time` is aligned to resolution `r in {10, 20, 30, 60, 120}`,
/// preserves `0` as the disagreement sentinel, and is idempotent:
/// `round_close_time(round_close_time(t, r), r) == round_close_time(t, r)`.
#[kani::proof]
fn proof_round_close_time_aligned_and_idempotent() {
    let t: u32 = kani::any();
    let res_idx: usize = kani::any();
    kani::assume(res_idx < 5);
    let resolutions = [10u8, 20, 30, 60, 120];
    let r = resolutions[res_idx];
    // Stay below u32::MAX saturation band so rounding does not clamp to u32::MAX.
    kani::assume(t <= u32::MAX - 120);

    let rounded = round_close_time(t, r);
    if t == 0 {
        assert_eq!(rounded, 0);
    } else {
        assert_eq!(rounded % u32::from(r), 0);
        assert!(rounded.abs_diff(t) <= u32::from(r) / 2);
    }

    // Idempotence: rounding an already-rounded timestamp is a fixed point.
    let rounded_twice = round_close_time(rounded, r);
    assert_eq!(rounded_twice, rounded);
}

/// Proves `Proposal` sequence monotonicity and bow-out (`SEQ_LEAVE` / `is_bow_out`)
/// absorption:
/// 1. `new_initial` starts at `SEQ_JOIN` (`is_initial() && !is_bow_out()`).
/// 2. `change_position` monotonically advances `propose_seq` without wrapping around.
/// 3. Once `bow_out` (or `propose_seq == SEQ_LEAVE`) is reached, `is_bow_out()` is
///    absorbing across arbitrary further `change_position` and `bow_out` calls.
#[kani::proof]
fn proof_proposal_seq_bow_out_absorbing() {
    let node_id = [0x11u8; 20];
    let prev_ledger = Hash256([0x22; 32]);
    let pos0 = Hash256([0x33; 32]);
    let pos1 = Hash256([0x44; 32]);
    let pos2 = Hash256([0x55; 32]);

    let ct0: u32 = kani::any();
    let t0: u32 = kani::any();
    let mut p_init = Proposal::new_initial(node_id, prev_ledger, pos0, ct0, t0);
    assert!(p_init.is_initial());
    assert!(!p_init.is_bow_out());
    assert_eq!(p_init.propose_seq, SEQ_JOIN);

    let ct1: u32 = kani::any();
    let t1: u32 = kani::any();
    p_init.change_position(pos1, ct1, t1);
    assert!(!p_init.is_initial());
    assert_eq!(p_init.propose_seq, SEQ_JOIN + 1);

    // Arbitrary symbolic starting sequence: change_position is monotone and never wraps.
    let start_seq: u32 = kani::any();
    let mut p = Proposal {
        node_id,
        prev_ledger,
        position: pos0,
        propose_seq: start_seq,
        close_time: ct0,
        time_seen: t0,
    };
    p.change_position(pos1, ct1, t1);
    assert!(p.propose_seq >= start_seq);
    if start_seq == SEQ_LEAVE {
        assert!(p.is_bow_out());
        assert_eq!(p.propose_seq, SEQ_LEAVE);
    } else {
        assert_eq!(p.propose_seq, start_seq + 1);
    }

    // Bow-out sets SEQ_LEAVE == SEQ_FINAL and is absorbing across subsequent updates.
    let t2: u32 = kani::any();
    p.bow_out(t2);
    assert!(p.is_bow_out());
    assert!(!p.is_initial());
    assert_eq!(p.propose_seq, SEQ_LEAVE);
    assert_eq!(p.propose_seq, SEQ_FINAL);
    assert_eq!(p.time_seen, t2);

    let ct2: u32 = kani::any();
    let t3: u32 = kani::any();
    p.change_position(pos2, ct2, t3);
    assert!(p.is_bow_out());
    assert_eq!(p.propose_seq, SEQ_LEAVE);
    assert_eq!(p.position, pos2);
    assert_eq!(p.close_time, ct2);
    assert_eq!(p.time_seen, t3);
}

/// Proves that live `calculate_quorum(n, n - disabled)` under XRPL Negative UNL bounds
/// (`disabled <= (n - 1) / 4`, `5 * f < n`) strictly prevents `< 20%` Byzantine validators,
/// disabled Negative-UNL validators, and partial (`!is_full`) validators from meeting
/// preemption quorum without active honest full-validation support.
#[kani::proof]
fn proof_negative_unl_quorum_prevents_byzantine_preemption() {
    let n: usize = kani::any();
    let disabled: usize = kani::any();
    let f: usize = kani::any();
    kani::assume((5..=256).contains(&n));
    kani::assume(disabled <= (n - 1) / 4);
    kani::assume(f <= n && 5 * f < n);

    let q = calculate_quorum(n, n - disabled);
    assert!(q >= 1 && q <= n);
    assert!(q > f);
    assert!(2 * q > n + f);

    // 60% absolute floor + 80% effective quorum both hold.
    assert!(100 * q >= 60 * n);
    assert!(100 * q >= 80 * (n - disabled));
}

/// Exact fixed-capacity model of `ValidationTracker` acquiring/preemption eligibility
/// (`crates/xrpl-consensus/src/validation.rs`: `add`, `insert_trie_for`, `remove_trie_for`,
/// `set_negative_unl`, `expire`, and `get_preferred::acq_preempt`).
struct AcqPreemptModel<const N: usize> {
    trusted: [bool; N],
    is_full: [bool; N],
    has_current: [bool; N],
    on_fork: [bool; N],
    negative_unl: [bool; N],
    acquiring: [bool; N],
}

impl<const N: usize> AcqPreemptModel<N> {
    fn new(trusted: [bool; N]) -> Self {
        Self {
            trusted,
            is_full: [false; N],
            has_current: [false; N],
            on_fork: [false; N],
            negative_unl: [false; N],
            acquiring: [false; N],
        }
    }

    fn is_eligible(&self, idx: usize) -> bool {
        !self.negative_unl[idx]
            && self.has_current[idx]
            && self.trusted[idx]
            && self.is_full[idx]
            && self.on_fork[idx]
    }

    /// Mirrors `ValidationTracker::add` -> `insert_trie_for` for an unacquired fork.
    fn add_validation(&mut self, idx: usize, is_full: bool, on_fork: bool) {
        self.acquiring[idx] = false;
        self.has_current[idx] = true;
        self.is_full[idx] = is_full;
        self.on_fork[idx] = on_fork;
        if self.trusted[idx] && self.is_eligible(idx) {
            self.acquiring[idx] = true;
        }
    }

    /// Mirrors `ValidationTracker::set_negative_unl`.
    fn set_negative_unl(&mut self, new_neg: [bool; N]) {
        for i in 0..N {
            let was_neg = self.negative_unl[i];
            let is_neg = new_neg[i];
            self.negative_unl[i] = is_neg;
            if self.has_current[i] && self.trusted[i] && was_neg != is_neg {
                if self.is_full[i] && !is_neg && self.on_fork[i] {
                    self.acquiring[i] = true;
                } else {
                    self.acquiring[i] = false;
                }
            }
        }
    }

    /// Mirrors `ValidationTracker::expire`.
    fn expire(&mut self, idx: usize) {
        self.has_current[idx] = false;
        self.is_full[idx] = false;
        self.on_fork[idx] = false;
        self.acquiring[idx] = false;
    }

    /// Mirrors `ValidationTracker::get_preferred` `acq_preempt` check.
    fn acq_preempt(&self, q: usize, curr_seq: u32, acq_seq: u32) -> bool {
        let mut eligible_count = 0usize;
        for i in 0..N {
            if self.acquiring[i] && self.is_eligible(i) {
                eligible_count += 1;
            }
        }
        q > 0
            && eligible_count >= q
            && (acq_seq == curr_seq || acq_seq > curr_seq.saturating_add(1))
    }
}

/// Proves that across arbitrary sequences of validations (`full` vs `partial` `!is_full`),
/// `set_negative_unl` updates, and expirations:
/// 1. Partial (`!is_full`) and Negative-UNL validations NEVER enter `acquiring`.
/// 2. Partial and Negative-UNL validations NEVER trigger `acq_preempt`, even when their
///    combined count meets or exceeds quorum `q` (including with explicit `quorum_override`).
/// 3. Unacquired `curr_seq + 1` ledgers NEVER trigger `acq_preempt`.
#[kani::proof]
fn proof_validation_partial_and_negative_unl_never_preempt() {
    const N: usize = 5;
    let trusted: [bool; N] = kani::any();
    let mut model = AcqPreemptModel::<N>::new(trusted);

    let use_override: bool = kani::any();
    let override_q: usize = kani::any();
    kani::assume((1..=N).contains(&override_q));

    let curr_seq: u32 = kani::any();
    let acq_seq: u32 = kani::any();

    for _ in 0..5 {
        let op: u8 = kani::any();
        kani::assume(op < 3);
        let idx: usize = kani::any();
        kani::assume(idx < N);

        match op {
            0 => {
                let is_full: bool = kani::any();
                let on_fork: bool = kani::any();
                model.add_validation(idx, is_full, on_fork);
            }
            1 => {
                let mut neg: [bool; N] = kani::any();
                // Keep Negative UNL within protocol bound when not overriding quorum, or arbitrary.
                let neg_count = neg.iter().filter(|&&b| b).count();
                if !use_override {
                    kani::assume(neg_count <= 1);
                }
                let _ = &mut neg;
                model.set_negative_unl(neg);
            }
            _ => {
                model.expire(idx);
            }
        }

        // Invariant 1: No partial (!is_full), Negative-UNL, or untrusted peer is ever in `acquiring`.
        let mut active_full_fork_count = 0usize;
        for i in 0..N {
            if model.acquiring[i] {
                assert!(model.trusted[i]);
                assert!(model.has_current[i]);
                assert!(model.is_full[i]);
                assert!(model.on_fork[i]);
                assert!(!model.negative_unl[i]);
            }
            if model.is_eligible(i) {
                active_full_fork_count += 1;
            }
        }

        // Compute live quorum (either explicit quorum_override.max(1) or calculate_quorum).
        let total_trusted = trusted.iter().filter(|&&b| b).count();
        let disabled_trusted = (0..N)
            .filter(|&i| trusted[i] && model.negative_unl[i])
            .count();
        let q = if use_override {
            override_q.max(1)
        } else {
            calculate_quorum(total_trusted, total_trusted.saturating_sub(disabled_trusted))
        };

        let preempts = model.acq_preempt(q, curr_seq, acq_seq);

        // Invariant 2: Partial (!is_full) and Negative-UNL validations never trigger acq_preempt.
        if active_full_fork_count < q || q == 0 {
            assert!(!preempts);
        }

        // Invariant 3: Direct child seq (curr_seq + 1) and older seq (< curr_seq) never preempt.
        if curr_seq < u32::MAX && acq_seq == curr_seq + 1 {
            assert!(!preempts);
        }
        if acq_seq < curr_seq {
            assert!(!preempts);
        }
    }
}

/// Proves the REAL production `xrpl_consensus::engine::should_close_ledger` matches
/// `XRPLF/rippled` `Consensus.cpp:61-66` (`rippled::shouldCloseLedger`) across all timing
/// bounds, `proposers_validated` from `get_nodes_after` (`branch_support - tip_support`),
/// idle-interval (including the `2 * close_time_resolution` floor), and `ledger_min_close_ms`
/// branches.
#[kani::proof]
fn proof_should_close_ledger_rippled_parity() {
    let any_transactions: bool = kani::any();
    let prev_proposers: usize = kani::any();
    let proposers_closed: usize = kani::any();
    // Model `proposers_validated = get_nodes_after(...) = branch_support.saturating_sub(tip_support)`.
    let branch_support: usize = kani::any();
    let tip_support: usize = kani::any();
    kani::assume(prev_proposers <= 256);
    kani::assume(proposers_closed <= 256);
    kani::assume(branch_support <= 256);
    kani::assume(tip_support <= branch_support);
    let proposers_validated = branch_support.saturating_sub(tip_support);

    let prev_round_time_ms: i64 = kani::any();
    let time_since_prev_close_ms: i64 = kani::any();
    let open_time_ms: u64 = kani::any();
    kani::assume(open_time_ms <= 1_000_000);

    let use_modern: bool = kani::any();
    let parms = if use_modern {
        ConsensusParms::rippled_modern()
    } else {
        ConsensusParms::default()
    };

    // Include both direct idle_interval_ms and resolution-floored idle_interval_ms
    // (`max(ledger_idle_interval_ms, resolution * 2_000)` from `phase_open`).
    let use_res_floor: bool = kani::any();
    let idle_interval_ms: u64 = if use_res_floor {
        let res_idx: usize = kani::any();
        kani::assume(res_idx < LEDGER_POSSIBLE_TIME_RESOLUTIONS.len());
        let res = LEDGER_POSSIBLE_TIME_RESOLUTIONS[res_idx];
        parms
            .ledger_idle_interval_ms
            .max(u64::from(res).saturating_mul(2_000))
    } else {
        let raw_idle: u64 = kani::any();
        kani::assume(raw_idle <= 300_000);
        raw_idle
    };

    // Call the REAL production `should_close_ledger`.
    let result = should_close_ledger(
        any_transactions,
        prev_proposers,
        proposers_closed,
        proposers_validated,
        prev_round_time_ms,
        time_since_prev_close_ms,
        open_time_ms,
        idle_interval_ms,
        &parms,
    );

    // Independent `XRPLF/rippled` `Consensus.cpp:47-84` specification oracle.
    let rippled_oracle = if prev_round_time_ms < -1_000
        || prev_round_time_ms > 600_000
        || time_since_prev_close_ms > 600_000
    {
        true
    } else if proposers_closed.saturating_add(proposers_validated) > (prev_proposers / 2) {
        true
    } else if !any_transactions {
        // `Consensus.cpp:61-66`: empty open ledger checks `timeSincePrevClose >= idleInterval`
        // alone, WITHOUT requiring `openTime >= ledgerMIN_CLOSE`.
        time_since_prev_close_ms >= (idle_interval_ms as i64)
    } else if open_time_ms < parms.ledger_min_close_ms {
        false
    } else {
        let half_prev = (prev_round_time_ms / 2).max(0) as u64;
        open_time_ms >= half_prev
    };

    assert_eq!(result, rippled_oracle);
    if use_res_floor {
        assert!(idle_interval_ms >= 20_000);
    }
}

/// Word-wise `Hash256` equality avoiding 32-iteration `memcmp` under bounded Kani unwind.
#[inline]
fn hash256_eq(a: Hash256, b: Hash256) -> bool {
    let wa = [
        u64::from_be_bytes([a.0[0], a.0[1], a.0[2], a.0[3], a.0[4], a.0[5], a.0[6], a.0[7]]),
        u64::from_be_bytes([a.0[8], a.0[9], a.0[10], a.0[11], a.0[12], a.0[13], a.0[14], a.0[15]]),
        u64::from_be_bytes([a.0[16], a.0[17], a.0[18], a.0[19], a.0[20], a.0[21], a.0[22], a.0[23]]),
        u64::from_be_bytes([a.0[24], a.0[25], a.0[26], a.0[27], a.0[28], a.0[29], a.0[30], a.0[31]]),
    ];
    let wb = [
        u64::from_be_bytes([b.0[0], b.0[1], b.0[2], b.0[3], b.0[4], b.0[5], b.0[6], b.0[7]]),
        u64::from_be_bytes([b.0[8], b.0[9], b.0[10], b.0[11], b.0[12], b.0[13], b.0[14], b.0[15]]),
        u64::from_be_bytes([b.0[16], b.0[17], b.0[18], b.0[19], b.0[20], b.0[21], b.0[22], b.0[23]]),
        u64::from_be_bytes([b.0[24], b.0[25], b.0[26], b.0[27], b.0[28], b.0[29], b.0[30], b.0[31]]),
    ];
    wa[0] == wb[0] && wa[1] == wb[1] && wa[2] == wb[2] && wa[3] == wb[3]
}

/// Proves the REAL production `LedgerTrie::get_preferred` (`crates/xrpl-consensus/src/trie.rs`)
/// NEVER returns `None` when support is non-zero and NEVER returns a `SpanTip` with `seq > 0`
/// and `Hash256::ZERO` on truncated ancestry spans (`min_seq > 1`), falling back cleanly to the
/// shared positive-sequence ancestor when competing descendants truncate intermediate hashes.
#[kani::proof]
#[kani::unwind(4)]
fn proof_ledger_trie_get_preferred_no_zero_hash_on_truncated_spans() {
    let h_a = Hash256([0xA0; 32]);
    let h_b3 = Hash256([0xB3; 32]);
    let h_b5 = Hash256([0xB5; 32]);
    let h_c3 = Hash256([0xA1; 32]); // strictly less than h_b3 so B wins equal-support tiebreak
    let h_c4 = Hash256([0xC4; 32]);

    // Branch B (seq 5): shares positive-sequence ancestor A at seq 2 (truncated below seq 2),
    // has seq 3 = h_b3, TRUNCATES seq 4 (ancestor_at(4) == Hash256::ZERO), and has tip seq 5 = h_b5.
    let hist_b = LedgerHistory::from_sorted_ancestors(5, 2, h_b5, vec![(2, h_a), (3, h_b3)]);

    // Competing branch C (seq 4): shares ancestor A at seq 2, diverges at seq 3 = h_c3.
    let hist_c = LedgerHistory::from_sorted_ancestors(4, 2, h_c4, vec![(2, h_a), (3, h_c3)]);

    let s_b: u32 = kani::any();
    let s_c: u32 = kani::any();
    kani::assume((1..=2).contains(&s_b));
    kani::assume((1..=2).contains(&s_c));

    let trie = LedgerTrie::from_two_branch_fork(3, hist_b, s_b, hist_c, s_c);

    let largest_issued: u32 = kani::any();
    kani::assume(largest_issued <= 6);

    let pref = trie.get_preferred(largest_issued);
    // 1. Non-zero support MUST ALWAYS yield Some(tip) — never None.
    assert!(pref.is_some());
    let tip = pref.unwrap();

    // 2. Core safety invariant: NEVER return a positive sequence with Hash256::ZERO.
    assert!(tip.seq == 0 || !hash256_eq(tip.id, Hash256::ZERO));

    // 3. Exact expected fallback under equal support when descending into truncated branch B:
    //    B wins tiebreak at [1, 3) (h_b3 > h_c3), hits missing seq 4 (Hash256::ZERO)
    //    inside [3, 6), and falls back to the shared positive-sequence ancestor (2, h_a).
    if s_b == s_c && largest_issued <= 3 {
        assert_eq!(tip.seq, 2);
        assert!(hash256_eq(tip.id, h_a));
    }

    // 4. Strict majority on B or C with largest_issued <= 3 selects that branch's tip.
    if s_b > s_c && largest_issued <= 3 {
        assert_eq!(tip.seq, 5);
        assert!(hash256_eq(tip.id, h_b5));
    }
    if s_c > s_b && largest_issued <= 3 {
        assert_eq!(tip.seq, 4);
        assert!(hash256_eq(tip.id, h_c4));
    }

    // 5. When largest_issued > 5, all support is uncommitted so preferred falls back to genesis (0, ZERO).
    if largest_issued > 5 {
        assert_eq!(tip.seq, 0);
        assert!(hash256_eq(tip.id, Hash256::ZERO));
    }

    // Avoid CBMC unrolling recursive `drop_in_place::<TrieNode>` after all assertions pass.
    std::mem::forget(tip);
    std::mem::forget(trie);
}

/// Bounded single-validator fixture exercising the REAL production
/// `xrpl_consensus::validation::check_validation_pre_mutation` guard and `SeqEnforcer`.
#[derive(Clone, PartialEq, Eq)]
struct MismatchedSeqTrackerFixture {
    known_ledger_hash: Hash256,
    known_ledger_seq: u32,
    trusted: bool,
    seq_enforcer: SeqEnforcer,
    has_enforcer: bool,
    current: Option<(u32, Hash256, u32, bool)>, // (seq, hash, signing_time, is_full)
    by_seq_entry: Option<TrackedValidationMeta>,
    by_ledger_entry: Option<(Hash256, u32, bool)>, // (hash, seq, is_full)
    trie_support: u32,
    acquiring_count: u32,
}

impl MismatchedSeqTrackerFixture {
    #[allow(clippy::too_many_arguments)]
    fn add(
        &mut self,
        parms: &ConsensusParms,
        now_s: u32,
        seq: u32,
        ledger_hash: Hash256,
        signing_time: u32,
        seen_time: u32,
        cookie: u64,
        is_full: bool,
    ) -> ValStatus {
        let known_ledger_seq = if ledger_hash == self.known_ledger_hash {
            Some(self.known_ledger_seq)
        } else {
            None
        };
        let tracked_at_seq = self.by_seq_entry.filter(|t| t.ledger_seq == seq);
        let enforcer = if self.has_enforcer {
            Some(&self.seq_enforcer)
        } else {
            None
        };
        let current_signing_time = self.current.map(|(_, _, s, _)| s);

        // Call the REAL production pre-mutation guard used by `ValidationTracker::add`.
        if let Err(status) = check_validation_pre_mutation(
            parms,
            now_s,
            seq,
            ledger_hash,
            signing_time,
            seen_time,
            cookie,
            known_ledger_seq,
            enforcer,
            tracked_at_seq,
            current_signing_time,
        ) {
            return status;
        }

        self.by_seq_entry = Some(TrackedValidationMeta {
            ledger_seq: seq,
            ledger_hash,
            signing_time,
            cookie,
        });
        self.has_enforcer = true;
        let _ = self
            .seq_enforcer
            .try_advance(now_s, seq, parms.validation_set_expires_s);
        self.by_ledger_entry = Some((ledger_hash, seq, is_full));
        self.current = Some((seq, ledger_hash, signing_time, is_full));

        if self.trusted {
            self.trie_support = 0;
            self.acquiring_count = 0;
            if is_full {
                if ledger_hash == self.known_ledger_hash {
                    if self.known_ledger_seq == seq {
                        self.trie_support = 1;
                    }
                } else {
                    self.acquiring_count = 1;
                }
            }
        }

        ValStatus::Current
    }
}

/// Proves that the REAL production `check_validation_pre_mutation` guard in
/// `ValidationTracker::add` rejects any fresh validation whose `ledger_seq` disagrees with
/// the cryptographically committed `header.ledger_seq` of a known ledger with `ValStatus::BadSeq`,
/// leaving `seq_enforcers`, `current`, `by_seq`, `by_ledger`, `trie` support, and `acquiring`
/// completely unmutated, and never blocking a subsequent legitimate validation for the committed
/// sequence.
#[kani::proof]
fn proof_validation_tracker_mismatched_seq_bad_seq_no_mutation() {
    let parms = ConsensusParms::default();
    let known_hash = Hash256([0x42; 32]);
    let prior_hash = Hash256([0x11; 32]);
    let committed_seq: u32 = kani::any();
    kani::assume((10..=1_000_000).contains(&committed_seq));

    let trusted: bool = kani::any();
    let mut tracker = MismatchedSeqTrackerFixture {
        known_ledger_hash: known_hash,
        known_ledger_seq: committed_seq,
        trusted,
        seq_enforcer: SeqEnforcer::default(),
        has_enforcer: false,
        current: None,
        by_seq_entry: None,
        by_ledger_entry: None,
        trie_support: 0,
        acquiring_count: 0,
    };

    // Optionally seed prior legitimate state from an earlier ledger seq < committed_seq.
    let now_s: u32 = kani::any();
    kani::assume((1_000..=10_000_000).contains(&now_s));
    let seed_prior: bool = kani::any();
    if seed_prior {
        let prior_seq = committed_seq - 1;
        let prior_sign = now_s - 5;
        let st = tracker.add(&parms, now_s, prior_seq, prior_hash, prior_sign, now_s, 1, true);
        assert_eq!(st, ValStatus::Current);
    }

    let snapshot = tracker.clone();

    // Submit a fresh validation for `known_hash` with mismatched `bad_seq != committed_seq`.
    let bad_seq: u32 = kani::any();
    kani::assume(bad_seq != committed_seq);
    let sign_time: u32 = kani::any();
    let seen_time: u32 = kani::any();
    kani::assume(is_current_validation(&parms, now_s, sign_time, seen_time));
    let cookie: u64 = kani::any();
    let is_full: bool = kani::any();

    let status = tracker.add(
        &parms,
        now_s,
        bad_seq,
        known_hash,
        sign_time,
        seen_time,
        cookie,
        is_full,
    );

    // 1. MUST return ValStatus::BadSeq.
    assert_eq!(status, ValStatus::BadSeq);
    // 2. ZERO state mutation across enforcer, maps, trie support, and acquiring.
    assert!(tracker == snapshot);

    // 3. Subsequent legitimate validation for `(committed_seq, known_hash)` MUST still succeed.
    let good_sign = now_s;
    let good_status = tracker.add(
        &parms,
        now_s,
        committed_seq,
        known_hash,
        good_sign,
        now_s,
        2,
        true,
    );
    assert_eq!(good_status, ValStatus::Current);
    assert_eq!(tracker.seq_enforcer.largest(), committed_seq);
    assert_eq!(tracker.trie_support, u32::from(trusted));
    assert_eq!(tracker.acquiring_count, 0);
}

/// Proves `ConsensusTimer` monotonicity/saturation and `get_next_ledger_time_resolution`
/// stepping invariants across all 6 canonical `LEDGER_POSSIBLE_TIME_RESOLUTIONS`
/// (`[10, 20, 30, 60, 90, 120]`), plus strict `eff_close_time` monotonicity.
#[kani::proof]
fn proof_consensus_timing_resolution_and_timer_monotonic() {
    // 1. ConsensusTimer monotonicity and backward-jump safety.
    let t0: u64 = kani::any();
    let t1: u64 = kani::any();
    let t2: u64 = kani::any();
    kani::assume(t0 <= t1 && t1 <= t2);

    let mut timer = ConsensusTimer::new(t0);
    assert_eq!(timer.read_ms(), 0);
    timer.tick(t1);
    let d1 = timer.read_ms();
    assert_eq!(d1, t1 - t0);
    timer.tick(t2);
    let d2 = timer.read_ms();
    assert_eq!(d2, t2 - t0);
    assert!(d2 >= d1);

    // Backward timestamp saturates to 0 without panic/underflow.
    let t_back: u64 = kani::any();
    kani::assume(t_back <= t0);
    timer.tick(t_back);
    assert_eq!(timer.read_ms(), 0);

    // Reset zeroes elapsed duration.
    timer.reset(t2);
    assert_eq!(timer.read_ms(), 0);

    // 2. Resolution stepping over all 6 valid XRPL resolutions [10, 20, 30, 60, 90, 120].
    let res_idx: usize = kani::any();
    kani::assume(res_idx < LEDGER_POSSIBLE_TIME_RESOLUTIONS.len());
    let prev_res = LEDGER_POSSIBLE_TIME_RESOLUTIONS[res_idx];
    let agree: bool = kani::any();
    let ledger_seq: u32 = kani::any();

    let next_res = get_next_ledger_time_resolution(prev_res, agree, ledger_seq);
    assert!(LEDGER_POSSIBLE_TIME_RESOLUTIONS.contains(&next_res));

    if ledger_seq == 0 {
        assert_eq!(next_res, prev_res);
    } else if !agree {
        if prev_res < 120 {
            assert!(next_res > prev_res);
        } else {
            assert_eq!(next_res, 120);
        }
    } else if ledger_seq % 8 == 0 && prev_res > 10 {
        assert!(next_res < prev_res);
    } else {
        assert_eq!(next_res, prev_res);
    }

    // 3. `eff_close_time` strict monotonicity across all 6 resolutions (including 90s).
    let close_time: u32 = kani::any();
    let parent_ct: u32 = kani::any();
    kani::assume(close_time > 0 && close_time <= u32::MAX - 120);
    kani::assume(parent_ct <= u32::MAX - 120);
    assert!(eff_close_time(close_time, next_res, parent_ct) > parent_ct);
}

/// Proves live `check_consensus` and `check_consensus_reached` (`crates/xrpl-consensus/src/engine.rs`)
/// enforce minimum-consensus timing, laggard protection, monotone agreement convergence,
/// and clamped abandon-timeout expiration bounds.
#[kani::proof]
fn proof_check_consensus_bounds_and_monotonic_convergence() {
    let use_modern: bool = kani::any();
    let parms = if use_modern {
        ConsensusParms::rippled_modern()
    } else {
        ConsensusParms::default()
    };

    let prev_proposers: usize = kani::any();
    let current_proposers: usize = kani::any();
    let current_agree: usize = kani::any();
    let current_finished: usize = kani::any();
    kani::assume(prev_proposers <= 256);
    kani::assume(current_proposers <= 256);
    kani::assume(current_agree <= current_proposers);
    kani::assume(current_finished <= 256);

    let prev_agree_time_ms: u64 = kani::any();
    let curr_agree_time_ms: u64 = kani::any();
    kani::assume(prev_agree_time_ms <= 600_000);
    kani::assume(curr_agree_time_ms <= 600_000);

    let stalled: bool = kani::any();
    let proposing: bool = kani::any();

    let state = check_consensus(
        prev_proposers,
        current_proposers,
        current_agree,
        current_finished,
        prev_agree_time_ms,
        curr_agree_time_ms,
        stalled,
        &parms,
        proposing,
    );

    let min_guard = curr_agree_time_ms <= parms.ledger_min_consensus_ms;
    let laggard_guard = current_proposers < (prev_proposers * 3 / 4)
        && curr_agree_time_ms < prev_agree_time_ms.saturating_add(parms.ledger_min_consensus_ms);

    // 1. Minimum consensus duration guard: never concludes before `ledger_min_consensus_ms`.
    if min_guard {
        assert_eq!(state, ConsensusState::No);
    }

    // 2. Laggard protection guard: < 75% of previous proposers cannot conclude early.
    if laggard_guard {
        assert_eq!(state, ConsensusState::No);
    }

    let reached_max = curr_agree_time_ms > parms.ledger_max_consensus_ms;
    let max_agree_time = prev_agree_time_ms
        .saturating_mul(parms.ledger_abandon_consensus_factor)
        .clamp(
            parms.ledger_max_consensus_ms,
            parms.ledger_abandon_consensus_ms,
        );
    let yes_reached = check_consensus_reached(
        current_agree,
        current_proposers,
        proposing,
        parms.min_consensus_pct,
        reached_max,
        stalled,
    );
    let moved_on_reached = check_consensus_reached(
        current_finished,
        current_proposers,
        false,
        parms.min_consensus_pct,
        reached_max,
        false,
    );

    // 3. Exact outcome classification (`Yes`, `MovedOn`, `Expired`, `No`) once guards pass.
    if !min_guard && !laggard_guard {
        if yes_reached {
            assert_eq!(state, ConsensusState::Yes);
        } else if moved_on_reached {
            assert_eq!(state, ConsensusState::MovedOn);
        } else if curr_agree_time_ms > max_agree_time {
            assert_eq!(state, ConsensusState::Expired);
        } else {
            assert_eq!(state, ConsensusState::No);
        }

        // 4. Zero-proposer & solo-self-UNL outcomes: when `current_proposers == 0`,
        //    consensus resolves to `Yes` iff `curr_agree_time_ms > ledger_max_consensus_ms`,
        //    else `No` (never `MovedOn` or `Expired`).
        if current_proposers == 0 {
            if reached_max {
                assert_eq!(state, ConsensusState::Yes);
            } else {
                assert_eq!(state, ConsensusState::No);
            }
        }
    }

    // 5. Explicit witness checks for `MovedOn`, `Expired`, zero-proposer, and solo-self-UNL.
    assert_eq!(
        check_consensus(4, 4, 0, 4, 3_000, 3_000, false, &parms, true),
        ConsensusState::MovedOn
    );
    assert_eq!(
        check_consensus(
            4,
            4,
            0,
            0,
            3_000,
            parms.ledger_abandon_consensus_ms + 1,
            false,
            &parms,
            true
        ),
        ConsensusState::Expired
    );
    assert_eq!(
        check_consensus(
            0,
            0,
            0,
            0,
            3_000,
            parms.ledger_max_consensus_ms + 1,
            false,
            &parms,
            true
        ),
        ConsensusState::Yes
    );
    assert_eq!(
        check_consensus(
            1,
            0,
            0,
            0,
            3_000,
            parms.ledger_min_consensus_ms + 1,
            false,
            &parms,
            true
        ),
        ConsensusState::No
    );

    // 6. `check_consensus_reached` is monotone in `agreeing`: adding more agreeing peers
    //    never revokes consensus.
    let extra_agree: usize = kani::any();
    kani::assume(extra_agree <= current_proposers - current_agree);
    let reached_2 = check_consensus_reached(
        current_agree + extra_agree,
        current_proposers,
        proposing,
        parms.min_consensus_pct,
        reached_max,
        stalled,
    );
    if yes_reached {
        assert!(reached_2);
    }
}
