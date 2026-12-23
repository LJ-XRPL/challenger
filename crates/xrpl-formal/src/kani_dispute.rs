//! Kani symbolic proofs for `xrpl-consensus::DisputedTx` vote tallying and avalanche transitions.
//!
//! Calls the REAL production `xrpl_consensus::dispute::{apply_peer_vote_delta, update_dispute_vote}`
//! logic (shared directly with `DisputedTx::{set_vote, un_vote, update_vote}`) over bounded
//! peer slot tables and interleaved vote-update sequences.

use xrpl_consensus::dispute::{apply_peer_vote_delta, update_dispute_vote};
use xrpl_consensus::parms::{AvalancheState, ConsensusParms};

/// Bounded peer-table wrapper delegating all vote-tally and avalanche decision logic directly
/// to the REAL production `apply_peer_vote_delta` and `update_dispute_vote` functions in
/// `xrpl_consensus::dispute`.
struct DisputedTxHarness<const N: usize> {
    our_vote: bool,
    yays: usize,
    nays: usize,
    votes: [Option<bool>; N],
    current_vote_counter: usize,
    avalanche_state: AvalancheState,
    avalanche_counter: usize,
}

impl<const N: usize> DisputedTxHarness<N> {
    const fn new(our_vote: bool) -> Self {
        Self {
            our_vote,
            yays: 0,
            nays: 0,
            votes: [None; N],
            current_vote_counter: 0,
            avalanche_state: AvalancheState::Init,
            avalanche_counter: 0,
        }
    }

    /// Delegates directly to production `xrpl_consensus::dispute::apply_peer_vote_delta`.
    fn set_vote(&mut self, peer_idx: usize, votes_yes: bool) -> bool {
        let prev = self.votes[peer_idx].replace(votes_yes);
        apply_peer_vote_delta(&mut self.yays, &mut self.nays, prev, Some(votes_yes))
    }

    /// Delegates directly to production `xrpl_consensus::dispute::apply_peer_vote_delta`.
    fn un_vote(&mut self, peer_idx: usize) {
        let prev = self.votes[peer_idx].take();
        let _ = apply_peer_vote_delta(&mut self.yays, &mut self.nays, prev, None);
    }

    /// Delegates directly to production `xrpl_consensus::dispute::update_dispute_vote`.
    fn update_vote(&mut self, percent_time: i32, proposing: bool, parms: &ConsensusParms) -> bool {
        update_dispute_vote(
            &mut self.our_vote,
            self.yays,
            self.nays,
            &mut self.current_vote_counter,
            &mut self.avalanche_state,
            &mut self.avalanche_counter,
            percent_time,
            proposing,
            parms,
        )
    }
}

fn any_avalanche_state() -> AvalancheState {
    let tag: u8 = kani::any();
    kani::assume(tag < 4);
    match tag {
        0 => AvalancheState::Init,
        1 => AvalancheState::Mid,
        2 => AvalancheState::Late,
        _ => AvalancheState::Stuck,
    }
}

/// Proves that across arbitrary sequences of `set_vote` and `un_vote` for distinct peers:
/// 1. `yays + nays <= num_peers` always holds.
/// 2. `yays` and `nays` match the exact shadow vote map at every step.
/// 3. Re-voting the same peer with the same vote returns `false` and never double-counts.
/// 4. `un_vote` cleanly decrements the matching tally (or is a no-op if absent).
#[kani::proof]
fn proof_disputed_tx_vote_tally_no_double_count() {
    const NUM_PEERS: usize = 4;
    let init_vote: bool = kani::any();
    let mut dtx = DisputedTxHarness::<NUM_PEERS>::new(init_vote);
    let mut shadow: [Option<bool>; NUM_PEERS] = [None; NUM_PEERS];
    let parms = ConsensusParms::default();

    for _ in 0..6 {
        let op: u8 = kani::any();
        kani::assume(op < 3);

        let prev_yays = dtx.yays;
        let prev_nays = dtx.nays;
        let prev_state = dtx.avalanche_state;

        if op == 0 {
            let idx: usize = kani::any();
            kani::assume(idx < NUM_PEERS);
            let vote: bool = kani::any();
            let changed = dtx.set_vote(idx, vote);
            match shadow[idx] {
                None => {
                    assert!(changed);
                    if vote {
                        assert_eq!(dtx.yays, prev_yays + 1);
                        assert_eq!(dtx.nays, prev_nays);
                    } else {
                        assert_eq!(dtx.yays, prev_yays);
                        assert_eq!(dtx.nays, prev_nays + 1);
                    }
                }
                Some(prev) if prev == vote => {
                    // Re-voting the same peer with the same vote MUST NOT double-count.
                    assert!(!changed);
                    assert_eq!(dtx.yays, prev_yays);
                    assert_eq!(dtx.nays, prev_nays);
                }
                Some(_) => {
                    assert!(changed);
                    if vote {
                        assert_eq!(dtx.yays, prev_yays + 1);
                        assert_eq!(dtx.nays, prev_nays - 1);
                    } else {
                        assert_eq!(dtx.yays, prev_yays - 1);
                        assert_eq!(dtx.nays, prev_nays + 1);
                    }
                }
            }
            shadow[idx] = Some(vote);
        } else if op == 1 {
            let idx: usize = kani::any();
            kani::assume(idx < NUM_PEERS);
            dtx.un_vote(idx);
            match shadow[idx] {
                None => {
                    assert_eq!(dtx.yays, prev_yays);
                    assert_eq!(dtx.nays, prev_nays);
                }
                Some(true) => {
                    assert_eq!(dtx.yays, prev_yays - 1);
                    assert_eq!(dtx.nays, prev_nays);
                }
                Some(false) => {
                    assert_eq!(dtx.yays, prev_yays);
                    assert_eq!(dtx.nays, prev_nays - 1);
                }
            }
            shadow[idx] = None;
        } else {
            // Interleaved real production `update_dispute_vote` step in the sequence.
            let percent_time: i32 = kani::any();
            let proposing: bool = kani::any();
            let prev_vote = dtx.our_vote;
            let flipped = dtx.update_vote(percent_time, proposing, &parms);
            assert_eq!(flipped, dtx.our_vote != prev_vote);
            assert!(dtx.avalanche_state >= prev_state);
            assert_eq!(dtx.yays, prev_yays);
            assert_eq!(dtx.nays, prev_nays);
        }

        let mut expected_yays = 0usize;
        let mut expected_nays = 0usize;
        let mut i = 0;
        while i < NUM_PEERS {
            match shadow[i] {
                Some(true) => expected_yays += 1,
                Some(false) => expected_nays += 1,
                None => {}
            }
            i += 1;
        }
        assert_eq!(dtx.yays, expected_yays);
        assert_eq!(dtx.nays, expected_nays);
        assert!(dtx.yays + dtx.nays <= NUM_PEERS);
    }
}

/// Proves that when `our_vote == true && nays == 0` or `our_vote == false && yays == 0`,
/// `update_vote` short-circuits and never flips `our_vote` or advances `avalanche_state`.
#[kani::proof]
fn proof_disputed_tx_unanimous_never_flips() {
    let our_vote: bool = kani::any();
    let supporting_peers: usize = kani::any();
    kani::assume(supporting_peers <= 256);

    let mut dtx = DisputedTxHarness::<0>::new(our_vote);
    if our_vote {
        dtx.yays = supporting_peers;
        dtx.nays = 0;
    } else {
        dtx.yays = 0;
        dtx.nays = supporting_peers;
    }
    dtx.avalanche_state = any_avalanche_state();
    dtx.avalanche_counter = kani::any();
    kani::assume(dtx.avalanche_counter <= 100);
    dtx.current_vote_counter = kani::any();
    kani::assume(dtx.current_vote_counter <= 100);

    let use_modern: bool = kani::any();
    let parms = if use_modern {
        ConsensusParms::rippled_modern()
    } else {
        ConsensusParms::default()
    };
    let percent_time: i32 = kani::any();
    let proposing: bool = kani::any();

    let state_before = dtx.avalanche_state;
    let av_counter_before = dtx.avalanche_counter;
    let vote_counter_before = dtx.current_vote_counter;

    let flipped = dtx.update_vote(percent_time, proposing, &parms);
    assert!(!flipped);
    assert_eq!(dtx.our_vote, our_vote);
    assert_eq!(dtx.avalanche_state, state_before);
    assert_eq!(dtx.avalanche_counter, av_counter_before);
    assert_eq!(dtx.current_vote_counter, vote_counter_before);
}

/// Proves that when proposing, `update_vote`:
/// 1. Sets `our_vote` to `true` iff `weight > required_pct` (and `false` iff `weight <= required_pct`),
///    where `weight = (yays * 100 + if prev_vote { 100 } else { 0 }) / (yays + nays + 1)`.
/// 2. Returns `true` iff `our_vote` actually flipped.
/// 3. Never regresses `avalanche_state` across multi-round avalanche transitions (`Init <= Mid <= Late <= Stuck`).
#[kani::proof]
fn proof_disputed_tx_avalanche_flip_requires_threshold() {
    let init_vote: bool = kani::any();
    let yays: usize = kani::any();
    let nays: usize = kani::any();
    kani::assume(yays <= 256 && nays <= 256);

    let mut dtx = DisputedTxHarness::<0>::new(init_vote);
    dtx.yays = yays;
    dtx.nays = nays;
    dtx.avalanche_state = any_avalanche_state();
    dtx.avalanche_counter = kani::any();
    kani::assume(dtx.avalanche_counter <= 16);

    let use_modern: bool = kani::any();
    let parms = if use_modern {
        ConsensusParms::rippled_modern()
    } else {
        ConsensusParms::default()
    };

    for _ in 0..2 {
        let prev_vote = dtx.our_vote;
        let prev_state = dtx.avalanche_state;
        let prev_av_counter = dtx.avalanche_counter;
        let prev_vote_counter = dtx.current_vote_counter;
        let percent_time: i32 = kani::any();

        let short_circuit = (prev_vote && dtx.nays == 0) || (!prev_vote && dtx.yays == 0);
        let weight = ((dtx.yays * 100) + if prev_vote { 100 } else { 0 })
            / (dtx.nays + dtx.yays + 1);

        let expected_required_pct = if short_circuit {
            parms.cutoff(prev_state).consensus_pct
        } else {
            let (req_pct, _) = parms.get_needed_weight(
                prev_state,
                percent_time,
                prev_av_counter + 1,
                parms.av_min_rounds,
            );
            req_pct
        };

        let flipped = dtx.update_vote(percent_time, true, &parms);

        // Avalanche state MUST NEVER regress (Init <= Mid <= Late <= Stuck).
        assert!(dtx.avalanche_state >= prev_state);
        assert!(dtx.avalanche_state <= AvalancheState::Stuck);

        // Exact threshold iff condition (holds even under unanimous short-circuit since
        // weight is 100 > required_pct <= 95 when unanimous YES, and 0 <= required_pct >= 50 when NO).
        let expected_vote = weight > expected_required_pct;
        assert_eq!(dtx.our_vote, expected_vote);
        assert_eq!(flipped, expected_vote != prev_vote);

        if short_circuit {
            assert_eq!(dtx.avalanche_state, prev_state);
            assert_eq!(dtx.current_vote_counter, prev_vote_counter);
        } else if flipped {
            assert_eq!(dtx.current_vote_counter, 0);
        } else {
            assert_eq!(dtx.current_vote_counter, prev_vote_counter + 1);
        }
    }
}

/// Proves `DisputedTx` vote stability under `< 20%` Byzantine minority flips (`5 * f < n_total`):
/// 1. When all honest validators vote NO (`our_vote == false`, `yays <= f`), `< 20%` Byzantine
///    validators flipping arbitrarily between YES and NO NEVER flip `our_vote` to YES across
///    ALL avalanche stages (`Init`, `Mid`, `Late`, `Stuck`) and BOTH `ConsensusParms::default()`
///    and `ConsensusParms::rippled_modern()`.
/// 2. When all honest validators vote YES (`our_vote == true`, `nays <= f`), `< 20%` Byzantine
///    validators flipping arbitrarily NEVER flip `our_vote` to NO in any non-`Stuck` avalanche
///    stage (`Init`, `Mid`, `Late`, where `required_pct <= 75 < 80`) when the next transition
///    does not enter `Stuck`.
/// 3. When observing (`proposing == false`), BOTH honest unanimous YES and honest unanimous NO
///    are strictly stable against `< 20%` Byzantine minority flips.
#[kani::proof]
fn proof_disputed_tx_stable_under_byzantine_minority_flips() {
    let n_peers: usize = kani::any();
    kani::assume((4..=255).contains(&n_peers));
    let n_total = n_peers + 1;

    let f: usize = kani::any();
    kani::assume(f <= n_peers && 5 * f < n_total);

    let use_modern: bool = kani::any();
    let parms = if use_modern {
        ConsensusParms::rippled_modern()
    } else {
        ConsensusParms::default()
    };

    // Case 1: Honest unanimous NO (our_vote == false). Up to `f` Byzantine peers flip to YES.
    let byz_yes_1: usize = kani::any();
    let byz_yes_2: usize = kani::any();
    kani::assume(byz_yes_1 <= f && byz_yes_2 <= f);

    let mut dtx_no = DisputedTxHarness::<0>::new(false);
    dtx_no.avalanche_state = any_avalanche_state();
    dtx_no.avalanche_counter = kani::any();
    kani::assume(dtx_no.avalanche_counter <= 16);

    let pct_1: i32 = kani::any();
    let pct_2: i32 = kani::any();
    let proposing: bool = kani::any();

    dtx_no.yays = byz_yes_1;
    dtx_no.nays = n_peers - byz_yes_1;
    let flipped_1 = dtx_no.update_vote(pct_1, proposing, &parms);
    assert!(!flipped_1);
    assert!(!dtx_no.our_vote);

    // Byzantine peers flip votes in the next round.
    dtx_no.yays = byz_yes_2;
    dtx_no.nays = n_peers - byz_yes_2;
    let flipped_2 = dtx_no.update_vote(pct_2, proposing, &parms);
    assert!(!flipped_2);
    assert!(!dtx_no.our_vote);

    // Case 2: Honest unanimous YES (our_vote == true). Up to `f` Byzantine peers flip to NO.
    let byz_no_1: usize = kani::any();
    let byz_no_2: usize = kani::any();
    kani::assume(byz_no_1 <= f && byz_no_2 <= f);

    let mut dtx_yes = DisputedTxHarness::<0>::new(true);
    let stage_tag: u8 = kani::any();
    kani::assume(stage_tag < 3); // Init, Mid, Late
    dtx_yes.avalanche_state = match stage_tag {
        0 => AvalancheState::Init,
        1 => AvalancheState::Mid,
        _ => AvalancheState::Late,
    };
    dtx_yes.avalanche_counter = kani::any();
    kani::assume(dtx_yes.avalanche_counter <= 16);

    // Stay before Stuck threshold (percent_time < av_stuck_time_pct == 200) so required_pct <= 75.
    let pct_yes_1: i32 = kani::any();
    let pct_yes_2: i32 = kani::any();
    kani::assume(pct_yes_1 < parms.av_stuck_time_pct);
    kani::assume(pct_yes_2 < parms.av_stuck_time_pct);

    dtx_yes.nays = byz_no_1;
    dtx_yes.yays = n_peers - byz_no_1;
    let flipped_yes_1 = dtx_yes.update_vote(pct_yes_1, proposing, &parms);
    assert!(!flipped_yes_1);
    assert!(dtx_yes.our_vote);

    dtx_yes.nays = byz_no_2;
    dtx_yes.yays = n_peers - byz_no_2;
    let flipped_yes_2 = dtx_yes.update_vote(pct_yes_2, proposing, &parms);
    assert!(!flipped_yes_2);
    assert!(dtx_yes.our_vote);

    // Case 3: Observing (`proposing == false`) is stable for YES even in Stuck stage.
    let mut dtx_obs = DisputedTxHarness::<0>::new(true);
    dtx_obs.avalanche_state = AvalancheState::Stuck;
    dtx_obs.nays = byz_no_1;
    dtx_obs.yays = n_peers - byz_no_1;
    let flipped_obs = dtx_obs.update_vote(pct_1, false, &parms);
    assert!(!flipped_obs);
    assert!(dtx_obs.our_vote);
}
