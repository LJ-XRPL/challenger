//! Consensus protocol parameters, avalanche thresholds, and quorum helpers.

use serde::{Deserialize, Serialize};

/// Canonical UNL agreement quorum percentage (`minCONSENSUS_PCT = 80%`).
pub const MIN_CONSENSUS_PCT: usize = 80;

/// Spec-mandated final stuck-avalanche percentage threshold (`avSTUCK_CONSENSUS_PCT = 85%`).
pub const AV_STUCK_CONSENSUS_PCT: usize = 85;

/// Default proposal freshness window in seconds (`proposeFRESHNESS = 20s`).
pub const PROPOSE_FRESHNESS_S: u32 = 20;

/// Default proposal re-broadcast interval in seconds (`proposeINTERVAL = 12s`).
pub const PROPOSE_INTERVAL_S: u32 = 12;

/// Outcome of [`crate::engine::check_consensus`] for the current `Establish` round.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ConsensusState {
    /// Consensus has not yet been reached.
    No,
    /// Network (`>= 80%`) has moved on to a descendant ledger without us.
    MovedOn,
    /// Consensus round exceeded the abandon timeout.
    Expired,
    /// Consensus reached with the network.
    Yes,
}

/// Avalanche convergence stage for disputed transaction voting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum AvalancheState {
    /// Initial consensus stage (`0%` elapsed round time).
    Init,
    /// Mid-consensus stage (`>= 50%` of previous round time).
    Mid,
    /// Late-consensus stage (`>= 85%` of previous round time).
    Late,
    /// Stuck-consensus stage (`>= 200%` of previous round time).
    Stuck,
}

/// Threshold cutoff configuration for a single [`AvalancheState`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvalancheCutoff {
    /// Elapsed round percentage required to enter this stage.
    pub consensus_time_pct: i32,
    /// Required peer agreement percentage (`weight > consensus_pct`) at this stage.
    pub consensus_pct: usize,
    /// Next stage in the progression (`Stuck` loops to `Stuck`).
    pub next: AvalancheState,
}

/// Parameters controlling RCPA round timing, freshness, quorum, and avalanche voting.
///
/// `ConsensusParms::default()` uses the spec-mandated avalanche progression from
/// `specs/06-consensus.md` (`50% -> 50% -> 65% -> 75% -> 85%`, `av_stuck_pct = 85%`,
/// `min_consensus_pct = 80%`). Use [`ConsensusParms::rippled_modern`] for newer
/// `rippled` (`50% -> 65% -> 70% -> 95%`) tuning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsensusParms {
    /// Max future offset from `sign_time` relative to local `now` (`300s`).
    pub validation_valid_wall_s: u32,
    /// Max future offset from `seen_time` relative to local `now` (`180s`).
    pub validation_valid_local_s: u32,
    /// Max past offset from `sign_time` relative to local `now` (`180s`).
    pub validation_valid_early_s: u32,
    /// Validation cache & `SeqEnforcer` expiration window (`600s`).
    pub validation_set_expires_s: u32,
    /// Online validator laggard freshness window (`20s`).
    pub validation_freshness_s: u32,

    /// Peer proposal freshness window (`proposeFRESHNESS = 20s`).
    pub propose_freshness_s: u32,
    /// Self proposal re-broadcast interval (`proposeINTERVAL = 12s`).
    pub propose_interval_s: u32,

    /// UNL consensus quorum percentage (`minCONSENSUS_PCT = 80%`).
    pub min_consensus_pct: usize,

    /// Maximum idle ledger open interval (`15_000ms`).
    pub ledger_idle_interval_ms: u64,
    /// Whether `phase_open` enforces `idle_interval_ms >= 2 * close_time_resolution`
    /// (`20s` at genesis `10s` resolution). Defaults to `true` for strict `rippled` parity.
    pub enforce_resolution_idle_floor: bool,
    /// Whether `phase_open` measures idle time using the monotonic open-phase timer
    /// (`open_time_ms`) instead of whole-second `(now_s - last_close_time) * 1000`.
    /// Required for sub-second block times; defaults to `false` for strict `rippled` parity.
    pub use_monotonic_idle_timer: bool,
    /// Whether validators may emit multiple strictly-increasing ledger validations within
    /// the same wall-clock second (`signing_time >= old_sign` instead of `>`).
    /// Prevents `sign_time` from drifting past `validation_valid_wall_s` on sub-second
    /// networks while `SeqEnforcer` still strictly enforces monotonic `ledger_seq`.
    /// Defaults to `false` for strict `rippled` parity.
    pub allow_subsecond_validation_signing_time: bool,
    /// Minimum duration of `Establish` phase before consensus (`1_950ms`).
    pub ledger_min_consensus_ms: u64,
    /// Maximum duration to pause for laggards or wait solo (`15_000ms`).
    pub ledger_max_consensus_ms: u64,
    /// Minimum open ledger duration when transactions exist (`2_000ms`).
    pub ledger_min_close_ms: u64,
    /// Timer tick granularity (`1_000ms`).
    pub ledger_granularity_ms: u64,
    /// Multiplier applied to previous round time for abandon cutoff (`10`).
    pub ledger_abandon_consensus_factor: u64,
    /// Upper clamp for consensus abandon timeout (`120_000ms`).
    pub ledger_abandon_consensus_ms: u64,
    /// Floor on previous round time used when computing `converge_percent` (`5_000ms`).
    pub av_min_consensus_time_ms: u64,

    /// Required percentage of close-time bin agreement (`avCtConsensusPct = 75%`).
    pub av_ct_consensus_pct: usize,
    /// Minimum establish rounds in an avalanche stage before advancing (`avMinRounds = 2`).
    pub av_min_rounds: usize,
    /// Optional pre-close transaction cutover buffer in milliseconds (`0` = disabled).
    ///
    /// When `> 0`, transactions received within the final `tx_cutover_before_close_ms`
    /// of the open ledger window are still immediately relayed over P2P and kept in
    /// `deferred_txs`, but deferred into the next round's `tx_set` rather than the
    /// closing round — avoiding cross-region tx-set disputes on sub-second networks.
    pub tx_cutover_before_close_ms: u64,
    /// Unchanged establish rounds before a stuck dispute is considered stalled (`avStalledRounds = 4`).
    pub av_stalled_rounds: usize,

    /// Avalanche stage 1 cutoff (`Init`, default `0%` time -> `50%`).
    pub av_init_time_pct: i32,
    /// Avalanche stage 1 required agreement percentage (`50%`).
    pub av_init_pct: usize,
    /// Avalanche stage 2 time cutoff (`50%`).
    pub av_mid_time_pct: i32,
    /// Avalanche stage 2 required agreement percentage (`65%`).
    pub av_mid_pct: usize,
    /// Avalanche stage 3 time cutoff (`85%`).
    pub av_late_time_pct: i32,
    /// Avalanche stage 3 required agreement percentage (`75%` default; `70%` in modern `rippled`).
    pub av_late_pct: usize,
    /// Avalanche stage 4 time cutoff (`200%`).
    pub av_stuck_time_pct: i32,
    /// Avalanche stage 4 required agreement percentage (`85%` default; `95%` in modern `rippled`).
    pub av_stuck_pct: usize,
}

impl Default for ConsensusParms {
    fn default() -> Self {
        Self {
            validation_valid_wall_s: 300,
            validation_valid_local_s: 180,
            validation_valid_early_s: 180,
            validation_set_expires_s: 600,
            validation_freshness_s: 20,
            propose_freshness_s: PROPOSE_FRESHNESS_S,
            propose_interval_s: PROPOSE_INTERVAL_S,
            min_consensus_pct: MIN_CONSENSUS_PCT,
            ledger_idle_interval_ms: 15_000,
            enforce_resolution_idle_floor: true,
            use_monotonic_idle_timer: false,
            allow_subsecond_validation_signing_time: false,
            ledger_min_consensus_ms: 1_950,
            ledger_max_consensus_ms: 15_000,
            ledger_min_close_ms: 2_000,
            ledger_granularity_ms: 1_000,
            ledger_abandon_consensus_factor: 10,
            ledger_abandon_consensus_ms: 120_000,
            av_min_consensus_time_ms: 5_000,
            av_ct_consensus_pct: 75,
            av_min_rounds: 2,
            tx_cutover_before_close_ms: 0,
            av_stalled_rounds: 4,
            av_init_time_pct: 0,
            av_init_pct: 50,
            av_mid_time_pct: 50,
            av_mid_pct: 65,
            av_late_time_pct: 85,
            av_late_pct: 75,
            av_stuck_time_pct: 200,
            av_stuck_pct: AV_STUCK_CONSENSUS_PCT,
        }
    }
}

impl ConsensusParms {
    /// Returns parameters matching newer upstream `rippled` (`50% -> 65% -> 70% -> 95%`).
    #[must_use]
    pub fn rippled_modern() -> Self {
        Self {
            av_late_pct: 70,
            av_stuck_pct: 95,
            ..Self::default()
        }
    }

    /// Returns the effective establish-phase step period in milliseconds.
    #[must_use]
    pub fn effective_establish_step_ms(&self) -> u64 {
        self.ledger_granularity_ms
            .min(self.ledger_min_consensus_ms)
            .max(1)
    }

    /// Returns `true` when the minimum possible block time (`min(idle, min_close) + min_consensus`)
    /// is strictly below 1 second (`1_000ms`).
    #[must_use]
    pub const fn is_subsecond(&self) -> bool {
        (if self.ledger_idle_interval_ms < self.ledger_min_close_ms {
            self.ledger_idle_interval_ms
        } else {
            self.ledger_min_close_ms
        })
        .saturating_add(self.ledger_min_consensus_ms)
            < 1_000
    }

    /// Validates internal ordering and sub-second consistency invariants.
    pub fn validate(&self) -> Result<(), String> {
        if self.ledger_max_consensus_ms < self.ledger_min_consensus_ms {
            return Err(format!(
                "`ledger_max_consensus_ms` ({}) must be >= `ledger_min_consensus_ms` ({})",
                self.ledger_max_consensus_ms, self.ledger_min_consensus_ms
            ));
        }
        if self.ledger_abandon_consensus_ms < self.ledger_max_consensus_ms {
            return Err(format!(
                "`ledger_abandon_consensus_ms` ({}) must be >= `ledger_max_consensus_ms` ({})",
                self.ledger_abandon_consensus_ms, self.ledger_max_consensus_ms
            ));
        }
        if self.tx_cutover_before_close_ms > 0 {
            let open_floor = self.ledger_idle_interval_ms.min(self.ledger_min_close_ms);
            if self.tx_cutover_before_close_ms >= open_floor {
                return Err(format!(
                    "`tx_cutover_before_close_ms` ({}) must be < min(ledger_idle_interval_ms, ledger_min_close_ms) ({open_floor})",
                    self.tx_cutover_before_close_ms
                ));
            }
        }
        if self.is_subsecond() {
            if self.enforce_resolution_idle_floor {
                return Err(
                    "sub-second consensus timing requires `enforce_resolution_idle_floor = false`"
                        .to_owned(),
                );
            }
            if !self.use_monotonic_idle_timer {
                return Err(
                    "sub-second consensus timing requires `use_monotonic_idle_timer = true`"
                        .to_owned(),
                );
            }
            if !self.allow_subsecond_validation_signing_time {
                return Err(
                    "sub-second consensus timing requires `allow_subsecond_validation_signing_time = true`"
                        .to_owned(),
                );
            }
        }
        Ok(())
    }

    /// Returns the [`AvalancheCutoff`] for the specified [`AvalancheState`].
    #[must_use]
    pub const fn cutoff(&self, state: AvalancheState) -> AvalancheCutoff {
        match state {
            AvalancheState::Init => AvalancheCutoff {
                consensus_time_pct: self.av_init_time_pct,
                consensus_pct: self.av_init_pct,
                next: AvalancheState::Mid,
            },
            AvalancheState::Mid => AvalancheCutoff {
                consensus_time_pct: self.av_mid_time_pct,
                consensus_pct: self.av_mid_pct,
                next: AvalancheState::Late,
            },
            AvalancheState::Late => AvalancheCutoff {
                consensus_time_pct: self.av_late_time_pct,
                consensus_pct: self.av_late_pct,
                next: AvalancheState::Stuck,
            },
            AvalancheState::Stuck => AvalancheCutoff {
                consensus_time_pct: self.av_stuck_time_pct,
                consensus_pct: self.av_stuck_pct,
                next: AvalancheState::Stuck,
            },
        }
    }

    /// Number of avalanche cutoff states (`4`: `Init`, `Mid`, `Late`, `Stuck`).
    #[must_use]
    pub const fn avalanche_stage_count(&self) -> usize {
        4
    }

    /// Computes the required agreement percentage and optional state transition
    /// given the current [`AvalancheState`], round `percent_time`, and rounds spent
    /// in the current state (`current_rounds` vs `minimum_rounds`).
    ///
    /// Matches `rippled::getNeededWeight`.
    #[must_use]
    pub fn get_needed_weight(
        &self,
        current_state: AvalancheState,
        percent_time: i32,
        current_rounds: usize,
        minimum_rounds: usize,
    ) -> (usize, Option<AvalancheState>) {
        let current_cutoff = self.cutoff(current_state);
        if current_cutoff.next != current_state && current_rounds >= minimum_rounds {
            let next_cutoff = self.cutoff(current_cutoff.next);
            if percent_time >= next_cutoff.consensus_time_pct {
                return (next_cutoff.consensus_pct, Some(current_cutoff.next));
            }
        }
        (current_cutoff.consensus_pct, None)
    }
}

/// Computes how many participants must agree to satisfy `percent`, matching
/// `rippled::participantsNeeded`: `max(1, ((participants * percent) + (percent / 2)) / 100)`.
#[must_use]
pub const fn participants_needed(participants: usize, percent: usize) -> usize {
    let result = ((participants * percent) + (percent / 2)) / 100;
    if result == 0 {
        1
    } else {
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_avalanche_progression_matches_spec() {
        let p = ConsensusParms::default();
        assert_eq!(p.min_consensus_pct, 80);
        assert_eq!(p.av_ct_consensus_pct, 75);
        assert_eq!(p.av_min_rounds, 2);
        assert_eq!(p.av_stalled_rounds, 4);

        // Init stays at 50% if rounds < av_min_rounds
        assert_eq!(
            p.get_needed_weight(AvalancheState::Init, 100, 1, p.av_min_rounds),
            (50, None)
        );
        // Init -> Mid at >= 50% time and >= 2 rounds
        assert_eq!(
            p.get_needed_weight(AvalancheState::Init, 50, 2, p.av_min_rounds),
            (65, Some(AvalancheState::Mid))
        );
        // Mid -> Late at >= 85% time and >= 2 rounds (75% in spec default)
        assert_eq!(
            p.get_needed_weight(AvalancheState::Mid, 85, 2, p.av_min_rounds),
            (75, Some(AvalancheState::Late))
        );
        // Late -> Stuck at >= 200% time and >= 2 rounds (85% in spec default)
        assert_eq!(
            p.get_needed_weight(AvalancheState::Late, 200, 2, p.av_min_rounds),
            (85, Some(AvalancheState::Stuck))
        );
        // Stuck loops back to Stuck
        assert_eq!(
            p.get_needed_weight(AvalancheState::Stuck, 500, 10, p.av_min_rounds),
            (85, None)
        );
    }

    #[test]
    fn rippled_modern_preset_matches_upstream() {
        let p = ConsensusParms::rippled_modern();
        assert_eq!(
            p.get_needed_weight(AvalancheState::Mid, 85, 2, 2),
            (70, Some(AvalancheState::Late))
        );
        assert_eq!(
            p.get_needed_weight(AvalancheState::Late, 200, 2, 2),
            (95, Some(AvalancheState::Stuck))
        );
    }

    #[test]
    fn participants_needed_matches_rippled() {
        assert_eq!(participants_needed(0, 75), 1);
        assert_eq!(participants_needed(1, 75), 1);
        assert_eq!(participants_needed(5, 70), 3);
        assert_eq!(participants_needed(5, 75), 4);
        assert_eq!(participants_needed(4, 75), 3);
        assert_eq!(participants_needed(10, 75), 7);
    }

    #[test]
    fn is_subsecond_uses_min_open_plus_consensus() {
        let mut p = ConsensusParms::rippled_modern();
        assert!(!p.is_subsecond());

        // Fast min_close alone is NOT sub-second when min_consensus keeps total >= 1_000ms.
        p.ledger_min_close_ms = 500;
        p.ledger_idle_interval_ms = 15_000;
        p.ledger_min_consensus_ms = 500;
        assert!(!p.is_subsecond());

        // Strictly below 1_000ms via min_close + min_consensus.
        p.ledger_min_consensus_ms = 499;
        assert!(p.is_subsecond());

        // Strictly below 1_000ms via idle_interval + min_consensus even when min_close >= 1_000ms.
        p.ledger_min_close_ms = 2_000;
        p.ledger_idle_interval_ms = 300;
        p.ledger_min_consensus_ms = 500;
        assert!(p.is_subsecond());
    }
}
