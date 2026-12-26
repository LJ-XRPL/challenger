#![no_main]

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use xrpl_consensus::parms::ConsensusParms;
use xrpl_consensus::timing::{
    eff_close_time, eff_close_time_subsecond, get_next_ledger_time_resolution, median_close_offset,
    round_close_time, ConsensusCloseTimes, LEDGER_POSSIBLE_TIME_RESOLUTIONS,
};
use xrpl_consensus::{check_consensus, participants_needed, should_close_ledger, ConsensusState};

#[derive(Arbitrary, Debug)]
struct ConsensusInput {
    subsecond: bool,
    any_transactions: bool,
    prev_proposers: u8,
    proposers_closed: u8,
    proposers_validated: u8,
    current_proposers: u8,
    current_agree: u8,
    current_finished: u8,
    prev_round_time_ms: i32,
    time_since_prev_close_ms: i32,
    open_time_ms: u32,
    prev_agree_time_ms: u32,
    curr_agree_time_ms: u32,
    stalled: bool,
    proposing: bool,
    close_time: u32,
    parent_close_time: u32,
    resolution: u8,
    use_ladder_res: bool,
    prev_agree: bool,
    ledger_seq: u32,
    peer_offsets: Vec<i16>,
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 4096 {
        return;
    }
    let mut u = Unstructured::new(data);
    let Ok(inp) = ConsensusInput::arbitrary(&mut u) else {
        return;
    };

    let mut parms = ConsensusParms::rippled_modern();
    if inp.subsecond {
        // Documented 350ms Alphanet preset (docs/ALPHANET.md).
        parms.ledger_min_close_ms = 166;
        parms.ledger_min_consensus_ms = 180;
        parms.ledger_max_consensus_ms = 600;
        parms.ledger_idle_interval_ms = 170;
        parms.ledger_granularity_ms = 50;
        parms.tx_cutover_before_close_ms = 95;
        parms.allow_subsecond_validation_signing_time = true;
        parms.use_monotonic_idle_timer = true;
        parms.enforce_resolution_idle_floor = false;
    }
    assert!(
        parms.validate().is_ok(),
        "consensus preset must pass ConsensusParms::validate()"
    );

    let res = if inp.use_ladder_res {
        LEDGER_POSSIBLE_TIME_RESOLUTIONS
            [(inp.resolution as usize) % LEDGER_POSSIBLE_TIME_RESOLUTIONS.len()]
    } else {
        inp.resolution.max(1)
    };
    let idle_ms = if parms.enforce_resolution_idle_floor {
        parms.ledger_idle_interval_ms.max((res as u64) * 2_000)
    } else {
        parms.ledger_idle_interval_ms
    };

    let prev_p = inp.prev_proposers as usize;
    let curr_p = inp.current_proposers as usize;
    let curr_agree = (inp.current_agree as usize).min(curr_p);
    let curr_fin = (inp.current_finished as usize).min(curr_p);

    let _ = should_close_ledger(
        inp.any_transactions,
        prev_p,
        inp.proposers_closed as usize,
        inp.proposers_validated as usize,
        inp.prev_round_time_ms as i64,
        inp.time_since_prev_close_ms as i64,
        inp.open_time_ms as u64,
        idle_ms,
        &parms,
    );

    let state = check_consensus(
        prev_p,
        curr_p,
        curr_agree,
        curr_fin,
        inp.prev_agree_time_ms as u64,
        inp.curr_agree_time_ms as u64,
        inp.stalled,
        &parms,
        inp.proposing,
    );

    // Safety invariant: check_consensus must never declare Yes before ledger_min_consensus_ms.
    if (inp.curr_agree_time_ms as u64) <= parms.ledger_min_consensus_ms {
        assert_eq!(state, ConsensusState::No);
    }

    let _ = participants_needed(curr_p, 80);

    let _ = round_close_time(inp.close_time, res);
    let eff_main = eff_close_time(inp.close_time, res, inp.parent_close_time);
    let eff_sub = eff_close_time_subsecond(inp.close_time, res, inp.parent_close_time);
    if inp.close_time == 0 {
        // 0 is the XRPL close-time disagreement sentinel.
        assert_eq!(eff_main, 0);
        assert_eq!(eff_sub, 0);
    } else {
        assert!(
            eff_main >= inp.parent_close_time.saturating_add(1),
            "mainnet eff_close_time must strictly advance unless saturated"
        );
        assert!(
            eff_sub >= inp.parent_close_time,
            "sub-second eff_close_time must never regress below parent_close_time"
        );
    }
    let next_res = get_next_ledger_time_resolution(res, inp.prev_agree, inp.ledger_seq);
    assert!(next_res >= 1, "ledger time resolution must remain non-zero");

    let mut close_times = ConsensusCloseTimes::default();
    for off in inp.peer_offsets.into_iter().take(64) {
        let ct = inp.close_time.saturating_add_signed(off as i32);
        *close_times.peers.entry(ct).or_insert(0) += 1;
    }
    close_times.self_time = inp.close_time;
    let _ = median_close_offset(&close_times);
});
