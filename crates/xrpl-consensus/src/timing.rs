//! Close-time rounding, adaptive resolution stepping, clock offset median, and round timers.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Ripple epoch (`2000-01-01T00:00:00Z`) offset from Unix epoch in seconds.
pub const RIPPLE_EPOCH_UNIX_OFFSET: u64 = 946_684_800;

/// Possible adaptive ledger close-time resolutions in seconds (`rippled::kLedgerPossibleTimeResolutions`).
pub const LEDGER_POSSIBLE_TIME_RESOLUTIONS: [u8; 6] = [10, 20, 30, 60, 90, 120];

/// Initial close-time resolution for the genesis ledger (`10s`).
pub const GENESIS_TIME_RESOLUTION: u8 = LEDGER_POSSIBLE_TIME_RESOLUTIONS[0];

/// Default close-time resolution (`30s`).
pub const DEFAULT_TIME_RESOLUTION: u8 = LEDGER_POSSIBLE_TIME_RESOLUTIONS[2];

/// Ledger cadence for stepping close-time resolution finer (every 8 ledgers on agreement).
pub const INCREASE_LEDGER_TIME_RESOLUTION_EVERY: u32 = 8;

/// Ledger cadence for stepping close-time resolution coarser (every 1 ledger on disagreement).
pub const DECREASE_LEDGER_TIME_RESOLUTION_EVERY: u32 = 1;

/// Rounds `close_time` to the nearest multiple of `resolution` seconds, rounding
/// exact midpoints **up** (`rippled::roundCloseTime`).
///
/// Preserves `0` as the sentinel indicating close-time disagreement.
#[must_use]
pub fn round_close_time(close_time: u32, resolution: u8) -> u32 {
    #[cfg(feature = "rattle-native")]
    {
        xrpl_ffi_rattle_bridge::round_close_time(close_time, resolution)
    }
    #[cfg(not(feature = "rattle-native"))]
    {
        if close_time == 0 {
            return 0;
        }
        let res = u64::from(resolution.max(1));
        let t = u64::from(close_time) + (res / 2);
        let rounded = t - (t % res);
        u32::try_from(rounded).unwrap_or(u32::MAX)
    }
}

/// Computes the effective ledger close time (`rippled::effCloseTime`).
///
/// Preserves `0` as the disagreement sentinel. Otherwise rounds `close_time` to
/// `resolution` and clamps to at least `parent_close_time + 1` so ledger close
/// times are strictly monotonic.
#[must_use]
pub fn eff_close_time(close_time: u32, resolution: u8, parent_close_time: u32) -> u32 {
    #[cfg(feature = "rattle-native")]
    {
        xrpl_ffi_rattle_bridge::eff_close_time(close_time, resolution, parent_close_time)
    }
    #[cfg(not(feature = "rattle-native"))]
    {
        if close_time == 0 {
            return 0;
        }
        round_close_time(close_time, resolution).max(parent_close_time.saturating_add(1))
    }
}

/// Computes the effective ledger close time for accelerated sub-second networks.
///
/// Preserves `0` as the disagreement sentinel. Otherwise rounds `close_time` to
/// `resolution` and clamps to at least `parent_close_time` (monotonic non-decreasing)
/// rather than `parent_close_time + 1`, preventing ledger close time from drifting
/// ahead of wall-clock time when multiple ledgers close within a single second.
#[must_use]
pub fn eff_close_time_subsecond(close_time: u32, resolution: u8, parent_close_time: u32) -> u32 {
    if close_time == 0 {
        return 0;
    }
    round_close_time(close_time, resolution).max(parent_close_time)
}

/// Computes the next ledger's close-time resolution (`rippled::getNextLedgerTimeResolution`).
///
/// - On disagreement (`!prev_agree`) at multiples of `1`: steps coarser toward `120s`.
/// - On agreement (`prev_agree`) at multiples of `8`: steps finer toward `10s`.
/// - If `ledger_seq == 0` or `prev_resolution` is not in [`LEDGER_POSSIBLE_TIME_RESOLUTIONS`],
///   returns `prev_resolution` unchanged.
#[must_use]
pub fn get_next_ledger_time_resolution(
    prev_resolution: u8,
    prev_agree: bool,
    ledger_seq: u32,
) -> u8 {
    if ledger_seq == 0 {
        return prev_resolution;
    }
    let Some(idx) = LEDGER_POSSIBLE_TIME_RESOLUTIONS
        .iter()
        .position(|&r| r == prev_resolution)
    else {
        return prev_resolution;
    };

    if !prev_agree
        && (DECREASE_LEDGER_TIME_RESOLUTION_EVERY == 1
            || ledger_seq.is_multiple_of(DECREASE_LEDGER_TIME_RESOLUTION_EVERY))
    {
        if let Some(&coarser) = LEDGER_POSSIBLE_TIME_RESOLUTIONS.get(idx + 1) {
            return coarser;
        }
    }

    if prev_agree && ledger_seq.is_multiple_of(INCREASE_LEDGER_TIME_RESOLUTION_EVERY) && idx > 0 {
        return LEDGER_POSSIBLE_TIME_RESOLUTIONS[idx - 1];
    }

    prev_resolution
}

/// Initial raw close times reported by self and peers in `propose_seq == 0` proposals.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsensusCloseTimes {
    /// Map from peer raw close time (Ripple seconds) to number of peers reporting it.
    pub peers: BTreeMap<u32, i64>,
    /// Local validator's raw close time when closing the open ledger.
    pub self_time: u32,
}

/// Computes the lower weighted median close-time offset (`median - self_time`) in seconds,
/// matching `rippled::medianCloseOffset`.
#[must_use]
pub fn median_close_offset(times: &ConsensusCloseTimes) -> i64 {
    let mut total_weight: i64 = 1;
    for &w in times.peers.values() {
        if w > 0 {
            total_weight += w;
        }
    }
    let half_weight = (total_weight + 1) / 2;

    let mut median: Option<u32> = None;
    let mut tally: i64 = 0;
    let mut self_placed = false;

    for (&t, &w) in &times.peers {
        if w <= 0 {
            continue;
        }
        if !self_placed && times.self_time <= t {
            self_placed = true;
            tally += 1;
            if tally >= half_weight {
                median = Some(times.self_time);
                break;
            }
        }
        tally += w;
        if tally >= half_weight {
            median = Some(t);
            break;
        }
    }

    if !self_placed && median.is_none() {
        tally += 1;
        if tally >= half_weight {
            median = Some(times.self_time);
        }
    }

    let med = median.unwrap_or(times.self_time);
    i64::from(med) - i64::from(times.self_time)
}

/// Deterministic monotonic millisecond duration tracker (`rippled::ConsensusTimer`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsensusTimer {
    start_ms: u64,
    dur_ms: u64,
}

impl ConsensusTimer {
    /// Creates a timer reset to `start_ms`.
    #[must_use]
    pub const fn new(start_ms: u64) -> Self {
        Self {
            start_ms,
            dur_ms: 0,
        }
    }

    /// Returns the monotonic anchor timestamp in milliseconds.
    #[must_use]
    pub const fn start_ms(&self) -> u64 {
        self.start_ms
    }

    /// Resets elapsed duration to `0` anchored at `now_mono_ms`.
    pub fn reset(&mut self, now_mono_ms: u64) {
        self.start_ms = now_mono_ms;
        self.dur_ms = 0;
    }

    /// Updates elapsed duration relative to `now_mono_ms`.
    pub fn tick(&mut self, now_mono_ms: u64) {
        self.dur_ms = now_mono_ms.saturating_sub(self.start_ms);
    }

    /// Advances elapsed duration by `delta_ms` (used in simulation).
    pub fn tick_by(&mut self, delta_ms: u64) {
        self.dur_ms = self.dur_ms.saturating_add(delta_ms);
    }

    /// Returns elapsed duration in milliseconds.
    #[must_use]
    pub const fn read_ms(&self) -> u64 {
        self.dur_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_close_time_preserves_zero_and_rounds_midpoint_up() {
        assert_eq!(round_close_time(0, 30), 0);
        assert_eq!(round_close_time(0, 60), 0);

        assert_eq!(round_close_time(29, 60), 0);
        assert_eq!(round_close_time(30, 60), 60);
        assert_eq!(round_close_time(31, 60), 60);

        assert_eq!(round_close_time(14, 30), 0);
        assert_eq!(round_close_time(15, 30), 30);
        assert_eq!(round_close_time(44, 30), 30);
        assert_eq!(round_close_time(45, 30), 60);

        assert_eq!(round_close_time(5, 10), 10);
        assert_eq!(round_close_time(4, 10), 0);
    }

    #[test]
    fn eff_close_time_enforces_monotonicity_and_preserves_zero() {
        assert_eq!(eff_close_time(0, 30, 100), 0);
        assert_eq!(eff_close_time(10, 30, 0), 1);
        assert_eq!(eff_close_time(100, 30, 100), 101);
        assert_eq!(eff_close_time(105, 30, 100), 120);
        assert_eq!(eff_close_time(95, 30, 100), 101);
    }

    #[test]
    fn resolution_steps_coarser_on_disagree_and_finer_every_8_on_agree() {
        assert_eq!(get_next_ledger_time_resolution(30, false, 1), 60);
        assert_eq!(get_next_ledger_time_resolution(60, false, 2), 90);
        assert_eq!(get_next_ledger_time_resolution(90, false, 3), 120);
        assert_eq!(get_next_ledger_time_resolution(120, false, 4), 120);

        assert_eq!(get_next_ledger_time_resolution(30, true, 7), 30);
        assert_eq!(get_next_ledger_time_resolution(30, true, 8), 20);
        assert_eq!(get_next_ledger_time_resolution(20, true, 16), 10);
        assert_eq!(get_next_ledger_time_resolution(10, true, 24), 10);
    }

    #[test]
    fn median_close_offset_computes_lower_weighted_median() {
        let mut times = ConsensusCloseTimes {
            self_time: 100,
            peers: BTreeMap::new(),
        };
        assert_eq!(median_close_offset(&times), 0);

        // Total weight = 1 (self@100) + 1 (@110) = 2 -> halfWeight = 1 -> lower median = 100 -> offset 0
        times.peers.insert(110, 1);
        assert_eq!(median_close_offset(&times), 0);

        // Total weight = 1 (self@100) + 2 (@110) = 3 -> halfWeight = 2 -> median = 110 -> offset +10
        times.peers.insert(110, 2);
        assert_eq!(median_close_offset(&times), 10);

        // Self ahead of peers
        times.peers.clear();
        times.peers.insert(90, 3);
        assert_eq!(median_close_offset(&times), -10);
    }
}
