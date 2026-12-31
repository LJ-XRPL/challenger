//! RCPA state machine coordinator (`ConsensusEngine`) and pure consensus decision helpers.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;

use tracing::{debug, info, warn};
use xrpl_crypto::{Hash256, NodePrivateKey, NodePublicKey};
use xrpl_shamap::LedgerHeader;

use crate::adaptor::{
    CloseLedgerRequest, ConsensusAction, ConsensusInfo, ConsensusMode, ConsensusPhase,
    LedgerExecutor,
};
use crate::dispute::{canonical_tx_order, DisputedTx, OrderedTx, SeqProxy, TxSet};
use crate::error::ConsensusError;
use crate::parms::{participants_needed, AvalancheState, ConsensusParms, ConsensusState};
use crate::proposal::{PeerProposal, Proposal, SEQ_LEAVE};
use crate::timing::{
    eff_close_time, eff_close_time_subsecond, get_next_ledger_time_resolution, median_close_offset,
    round_close_time, ConsensusCloseTimes, ConsensusTimer,
};
use crate::validation::{SignedValidation, ValStatus, ValidationPayload, ValidationTracker};

/// Maximum number of recent proposals retained per peer for wrong-ledger playback.
const MAX_RECENT_PROPOSALS_PER_PEER: usize = 10;
/// Dedicated quota of `close_time == 0` (close-time disagreement) entries per peer so
/// replayed `close_time == 0` proposals can never evict live positive-`close_time` entries
/// and positive-`close_time` replays can never evict live `close_time == 0` entries.
const MAX_ZERO_CLOSE_TIME_PROPOSALS_PER_PEER: usize = 3;
/// Remaining per-peer quota for positive-`close_time` entries.
const MAX_POSITIVE_CLOSE_TIME_PROPOSALS_PER_PEER: usize =
    MAX_RECENT_PROPOSALS_PER_PEER - MAX_ZERO_CLOSE_TIME_PROPOSALS_PER_PEER;
/// Maximum allowed clock skew between a peer proposal's `close_time` and `now_s` (5 minutes).
const MAX_PROPOSAL_CLOSE_TIME_SKEW_S: u32 = 300;
/// Maximum non-bow-out proposal updates accepted from a single validator within one round.
const MAX_PROPOSALS_PER_PEER_PER_ROUND: u32 = 64;
/// Hard ceiling on tracked disputed transactions per round to bound Byzantine flood memory.
const MAX_DISPUTES_PER_ROUND: usize = 8_192;

/// Determines whether an `Open` ledger should close and transition to `Establish`
/// (`rippled::shouldCloseLedger`).
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn should_close_ledger(
    any_transactions: bool,
    prev_proposers: usize,
    proposers_closed: usize,
    proposers_validated: usize,
    prev_round_time_ms: i64,
    time_since_prev_close_ms: i64,
    open_time_ms: u64,
    idle_interval_ms: u64,
    parms: &ConsensusParms,
) -> bool {
    if !(-1_000..=600_000).contains(&prev_round_time_ms) || time_since_prev_close_ms > 600_000 {
        #[cfg(not(kani))]
        warn!(
            prev_round_time_ms,
            time_since_prev_close_ms, "should_close_ledger: abnormal timing, forcing close"
        );
        return true;
    }

    if proposers_closed.saturating_add(proposers_validated) > (prev_proposers / 2) {
        return true;
    }

    if !any_transactions {
        return time_since_prev_close_ms >= i64::try_from(idle_interval_ms).unwrap_or(i64::MAX);
    }

    if open_time_ms < parms.ledger_min_close_ms {
        return false;
    }

    let min_from_prev = (prev_round_time_ms / 2).max(0) as u64;
    open_time_ms >= min_from_prev
}

/// Evaluates whether consensus threshold `min_consensus_pct` is reached (`rippled::checkConsensusReached`).
#[must_use]
pub fn check_consensus_reached(
    mut agreeing: usize,
    mut total: usize,
    count_self: bool,
    min_consensus_pct: usize,
    reached_max: bool,
    stalled: bool,
) -> bool {
    if total == 0 {
        return reached_max;
    }

    if stalled {
        return true;
    }

    if count_self {
        agreeing = agreeing.saturating_add(1);
        total = total.saturating_add(1);
    }

    ((agreeing.saturating_mul(100)) / total) >= min_consensus_pct
}

/// Evaluates overall `Establish` consensus status (`rippled::checkConsensus`).
#[allow(clippy::too_many_arguments)]
#[must_use]
pub fn check_consensus(
    prev_proposers: usize,
    current_proposers: usize,
    current_agree: usize,
    current_finished: usize,
    prev_agree_time_ms: u64,
    curr_agree_time_ms: u64,
    stalled: bool,
    parms: &ConsensusParms,
    proposing: bool,
) -> ConsensusState {
    if curr_agree_time_ms <= parms.ledger_min_consensus_ms {
        return ConsensusState::No;
    }

    if current_proposers < (prev_proposers * 3 / 4)
        && curr_agree_time_ms < prev_agree_time_ms.saturating_add(parms.ledger_min_consensus_ms)
    {
        return ConsensusState::No;
    }

    let reached_max = curr_agree_time_ms > parms.ledger_max_consensus_ms;

    if check_consensus_reached(
        current_agree,
        current_proposers,
        proposing,
        parms.min_consensus_pct,
        reached_max,
        stalled,
    ) {
        return ConsensusState::Yes;
    }

    if check_consensus_reached(
        current_finished,
        current_proposers,
        false,
        parms.min_consensus_pct,
        reached_max,
        false,
    ) {
        return ConsensusState::MovedOn;
    }

    let abandon_cap = parms
        .ledger_abandon_consensus_ms
        .max(parms.ledger_max_consensus_ms);
    let max_agree_time = prev_agree_time_ms
        .saturating_mul(parms.ledger_abandon_consensus_factor)
        .clamp(parms.ledger_max_consensus_ms, abandon_cap);

    if curr_agree_time_ms > max_agree_time {
        return ConsensusState::Expired;
    }

    ConsensusState::No
}

/// Configuration for [`ConsensusEngine`].
#[derive(Debug, Clone)]
pub struct ConsensusConfig {
    /// Local validator keypair `(public_key, private_key)` if acting as a validator.
    pub validator_keys: Option<(NodePublicKey, NodePrivateKey)>,
    /// RCPA protocol parameters.
    pub parms: ConsensusParms,
    /// Trusted UNL validator public keys.
    pub trusted_unl: Vec<NodePublicKey>,
    /// Whether this node is configured to propose and sign validations.
    pub proposing: bool,
    /// If `true`, reject proposals from nodes not in `trusted_unl`.
    pub require_trusted_proposals: bool,
    /// Validation cookie included in `STValidation` (`sfCookie`).
    pub validation_cookie: u64,
    /// Optional explicit UNL validation quorum override (`None` = standard `80%`/`60%` rule).
    pub quorum_override: Option<usize>,
}

impl Default for ConsensusConfig {
    fn default() -> Self {
        Self {
            validator_keys: None,
            parms: ConsensusParms::default(),
            trusted_unl: Vec::new(),
            proposing: false,
            require_trusted_proposals: true,
            validation_cookie: 1,
            quorum_override: None,
        }
    }
}

#[derive(Debug, Clone)]
struct RoundState {
    txns: TxSet,
    position: Proposal,
    disputes: BTreeMap<Hash256, DisputedTx>,
    compares: BTreeSet<Hash256>,
    /// Persistent per-proposer count of non-`in_ours` disputes introduced in this round.
    disputes_added_by_peer: BTreeMap<[u8; 20], usize>,
    /// `(proposer_id, tx_set_id)` pairs that hit the proposer's external dispute cap during
    /// `create_disputes`. Suppresses repeated `O(N)` `compare()` retries for that capped
    /// proposer while still allowing uncapped honest proposers to create disputes for `tx_set_id`.
    capped_peer_compares: BTreeSet<([u8; 20], Hash256)>,
    round_time: ConsensusTimer,
    state: ConsensusState,
    consensus_fail: bool,
    last_establish_step_ms: u64,
    close_time_avalanche_rounds: usize,
}

#[derive(Debug, Clone)]
enum PhaseState {
    Open { open_time: ConsensusTimer },
    Establish(RoundState),
    Processing(RoundState),
    Accepted(RoundState),
}

impl PhaseState {
    const fn phase(&self) -> ConsensusPhase {
        match self {
            Self::Open { .. } => ConsensusPhase::Open,
            Self::Establish(_) => ConsensusPhase::Establish,
            Self::Processing(_) => ConsensusPhase::Processing,
            Self::Accepted(_) => ConsensusPhase::Accepted,
        }
    }

    const fn round(&self) -> Option<&RoundState> {
        match self {
            Self::Open { .. } => None,
            Self::Establish(r) | Self::Processing(r) | Self::Accepted(r) => Some(r),
        }
    }

    fn round_mut(&mut self) -> Option<&mut RoundState> {
        match self {
            Self::Open { .. } => None,
            Self::Establish(r) | Self::Processing(r) | Self::Accepted(r) => Some(r),
        }
    }

    fn elapsed_ms(&self) -> u64 {
        match self {
            Self::Open { open_time } => open_time.read_ms(),
            Self::Establish(r) | Self::Processing(r) | Self::Accepted(r) => r.round_time.read_ms(),
        }
    }
}

/// Deterministic, sans-IO Ripple Consensus Protocol Algorithm (RCPA) state machine.
#[derive(Debug, Clone)]
pub struct ConsensusEngine {
    config: ConsensusConfig,
    phase_state: PhaseState,
    mode: ConsensusMode,
    prev_ledger_id: Hash256,
    prev_ledger: LedgerHeader,
    close_resolution: u8,
    open_txs: TxSet,
    open_pseudo_txs: Vec<Vec<u8>>,
    now_s: u32,
    curr_peer_positions: BTreeMap<[u8; 20], PeerProposal>,
    recent_peer_positions: BTreeMap<[u8; 20], VecDeque<PeerProposal>>,
    acquired: BTreeMap<Hash256, Arc<TxSet>>,
    requested_tx_sets: BTreeSet<Hash256>,
    round_proposal_counts: BTreeMap<[u8; 20], u32>,
    dead_nodes: BTreeSet<[u8; 20]>,
    initial_close_time_peers: BTreeSet<[u8; 20]>,
    raw_close_times: ConsensusCloseTimes,
    prev_proposers: usize,
    prev_round_time_ms: u64,
    prev_close_time_s: u32,
    converge_percent: i32,
    close_time_avalanche_state: AvalancheState,
    have_close_time_consensus: bool,
    peer_unchanged_counter: usize,
    establish_counter: usize,
    last_validation_time_s: u32,
    boot_lcl_seq: u32,
    proposal_fallback_target: Option<Hash256>,
    wrong_ledger_target_since_mono_ms: Option<u64>,
    validated_seq: u32,
    validated_hash: Option<Hash256>,
    last_clock_offset_s: i64,
    last_expire_mono_ms: u64,
    validation_tracker: ValidationTracker,
    validator_signers: Option<BTreeMap<NodePublicKey, NodePublicKey>>,
    fee_vote: (Option<u64>, Option<u64>, Option<u64>),
}

impl ConsensusEngine {
    /// Creates a new [`ConsensusEngine`] anchored at `initial_lcl` (usually genesis or
    /// the last known closed ledger).
    #[must_use]
    pub fn new(
        config: ConsensusConfig,
        initial_lcl: LedgerHeader,
        now_s: u32,
        now_mono_ms: u64,
    ) -> Self {
        let mut validation_tracker =
            ValidationTracker::new(config.trusted_unl.clone(), config.parms.clone());
        validation_tracker.set_quorum_override(config.quorum_override);
        validation_tracker.register_ledger_header(initial_lcl.clone());

        let boot_lcl_seq = initial_lcl.ledger_seq;
        let prev_ledger_id = initial_lcl.hash256();
        let (validated_seq, validated_hash) = if initial_lcl.validated && initial_lcl.ledger_seq > 0
        {
            (initial_lcl.ledger_seq, Some(prev_ledger_id))
        } else {
            (0, None)
        };
        let prev_close_time_s = if initial_lcl.close_time == 0 {
            now_s
        } else {
            initial_lcl.close_time
        };
        let close_resolution = get_next_ledger_time_resolution(
            initial_lcl.close_time_resolution,
            initial_lcl.close_agree(),
            initial_lcl.ledger_seq.saturating_add(1),
        );
        let mode = if config.proposing && config.validator_keys.is_some() {
            ConsensusMode::Proposing
        } else {
            ConsensusMode::Observing
        };
        let prev_round_time_ms = config.parms.ledger_idle_interval_ms;

        Self {
            config,
            phase_state: PhaseState::Open {
                open_time: ConsensusTimer::new(now_mono_ms),
            },
            mode,
            prev_ledger_id,
            prev_ledger: initial_lcl,
            close_resolution,
            open_txs: TxSet::new(),
            open_pseudo_txs: Vec::new(),
            now_s,
            curr_peer_positions: BTreeMap::new(),
            recent_peer_positions: BTreeMap::new(),
            acquired: BTreeMap::new(),
            requested_tx_sets: BTreeSet::new(),
            round_proposal_counts: BTreeMap::new(),
            dead_nodes: BTreeSet::new(),
            initial_close_time_peers: BTreeSet::new(),
            raw_close_times: ConsensusCloseTimes::default(),
            prev_proposers: 0,
            prev_round_time_ms,
            prev_close_time_s,
            converge_percent: 0,
            close_time_avalanche_state: AvalancheState::Init,
            have_close_time_consensus: false,
            peer_unchanged_counter: 0,
            establish_counter: 0,
            last_validation_time_s: 0,
            boot_lcl_seq,
            proposal_fallback_target: None,
            wrong_ledger_target_since_mono_ms: None,
            validated_seq,
            validated_hash,
            last_clock_offset_s: 0,
            last_expire_mono_ms: now_mono_ms,
            validation_tracker,
            validator_signers: None,
            fee_vote: (None, None, None),
        }
    }

    /// Configures preferred fee schedule votes attached to `STValidation` on flag-voting ledgers
    /// (`ledger_seq % 256 == 255`, matching `rippled`'s `FeeVoteImpl::doValidation`).
    pub fn set_fee_vote(
        &mut self,
        base_fee_drops: Option<u64>,
        reserve_base_drops: Option<u64>,
        reserve_increment_drops: Option<u64>,
    ) {
        self.fee_vote = (base_fee_drops, reserve_base_drops, reserve_increment_drops);
    }

    /// Returns the local node ID (`[0; 20]` if no validator keys are configured).
    #[must_use]
    pub fn self_node_id(&self) -> [u8; 20] {
        self.config
            .validator_keys
            .as_ref()
            .map_or([0u8; 20], |(pk, _)| pk.node_id())
    }

    /// Returns the current [`ConsensusPhase`].
    #[must_use]
    pub const fn phase(&self) -> ConsensusPhase {
        self.phase_state.phase()
    }

    /// Returns the current [`ConsensusMode`].
    #[must_use]
    pub const fn mode(&self) -> ConsensusMode {
        self.mode
    }

    /// Returns the hash of the prior closed ledger this round builds upon.
    #[must_use]
    pub const fn prev_ledger_id(&self) -> Hash256 {
        self.prev_ledger_id
    }

    /// Returns a reference to the current prior [`LedgerHeader`].
    #[must_use]
    pub const fn prev_ledger(&self) -> &LedgerHeader {
        &self.prev_ledger
    }

    /// Seeds the local anti-double-sign watermark from a persisted `last_validation.dat`
    /// file on startup so a restarted validator cannot double-sign a prior ledger sequence.
    ///
    /// If the node's local base ledger is behind the persisted watermark (so the next ledger
    /// `prev_ledger.ledger_seq + 1` cannot legally be validated), this also switches the engine
    /// from `Proposing` into `Observing` until peers advance us past `seq`.
    pub fn seed_last_validation(&mut self, seq: u32, sign_time_s: u32) {
        self.validation_tracker
            .seed_local_seq_enforcer(seq, sign_time_s);
        self.last_validation_time_s = self.last_validation_time_s.max(sign_time_s);
        let can_validate_next =
            self.prev_ledger
                .ledger_seq
                .checked_add(1)
                .is_some_and(|next_seq| {
                    self.validation_tracker
                        .would_allow_validate_seq(self.now_s, next_seq)
                });
        if self.mode == ConsensusMode::Proposing && !can_validate_next {
            warn!(
                boot_seq = self.prev_ledger.ledger_seq,
                last_signed_seq = seq,
                "boot ledger is below persisted last_validation.dat watermark; starting in Observing mode until synced past watermark"
            );
            self.mode = ConsensusMode::Observing;
        }
    }

    /// Returns the highest `(seq, hash)` ledger validated by `>= 80%` UNL quorum.
    #[must_use]
    pub const fn validated_ledger(&self) -> Option<(u32, Hash256)> {
        match self.validated_hash {
            Some(h) => Some((self.validated_seq, h)),
            None => None,
        }
    }

    /// Returns the most recently computed `median_close_offset` (seconds).
    #[must_use]
    pub const fn last_clock_offset_s(&self) -> i64 {
        self.last_clock_offset_s
    }

    /// Returns a reference to the internal [`ValidationTracker`].
    #[must_use]
    pub const fn validation_tracker(&self) -> &ValidationTracker {
        &self.validation_tracker
    }

    /// Returns a mutable reference to the internal [`ValidationTracker`].
    pub fn validation_tracker_mut(&mut self) -> &mut ValidationTracker {
        &mut self.validation_tracker
    }

    /// Returns a snapshot of consensus state for `consensus_info` RPC responses.
    #[must_use]
    pub fn consensus_info(&self) -> ConsensusInfo {
        let round = self.phase_state.round();
        ConsensusInfo {
            phase: self.phase(),
            mode: self.mode,
            proposing: self.mode == ConsensusMode::Proposing,
            synched: self.mode != ConsensusMode::WrongLedger,
            ledger_seq: self.prev_ledger.ledger_seq.saturating_add(1),
            prev_ledger_hash: self.prev_ledger_id,
            propose_seq: round.map(|r| r.position.propose_seq),
            peer_proposals: self.curr_peer_positions.len(),
            prev_proposers: self.prev_proposers,
            disputed_txs: round.map_or(0, |r| r.disputes.len()),
            close_resolution: self.close_resolution,
            have_time_consensus: self.have_close_time_consensus,
            converge_percent: self.converge_percent,
            prev_round_ms: self.prev_round_time_ms,
            consensus_state: round.map(|r| r.state),
            validated_ledger_seq: self.validated_seq,
        }
    }

    /// Returns a read-only reference to the active [`ConsensusParms`].
    #[must_use]
    pub const fn parms(&self) -> &ConsensusParms {
        &self.config.parms
    }

    /// Returns `true` if a newly received transaction should be admitted into the
    /// currently open round's `tx_set`, or `false` if it falls inside the configured
    /// `tx_cutover_before_close_ms` pre-close buffer (or the engine is not in `Open`).
    ///
    /// Uses the engine's own `PhaseState::Open` monotonic timer so the cutover origin
    /// matches the consensus close timer exactly.
    #[must_use]
    pub fn should_admit_open_tx(&self, now_mono_ms: u64) -> bool {
        self.should_admit_open_tx_with_cutover(
            now_mono_ms,
            self.config.parms.tx_cutover_before_close_ms,
        )
    }

    /// Like [`Self::should_admit_open_tx`], but accepts an explicit runtime `cutover_ms`
    /// override (e.g., an adaptive peer-RTT-derived cutover window).
    #[must_use]
    pub fn should_admit_open_tx_with_cutover(&self, now_mono_ms: u64, cutover_ms: u64) -> bool {
        let PhaseState::Open { open_time } = &self.phase_state else {
            return false;
        };
        if cutover_ms == 0 {
            return true;
        }
        let open_window = if self.open_txs.is_empty() && !self.config.parms.use_monotonic_idle_timer
        {
            self.config.parms.ledger_idle_interval_ms
        } else {
            self.config
                .parms
                .ledger_idle_interval_ms
                .min(self.config.parms.ledger_min_close_ms)
        };
        let elapsed_ms = now_mono_ms.saturating_sub(open_time.start_ms());
        elapsed_ms < open_window.saturating_sub(cutover_ms)
    }

    /// Returns the current close-time avalanche stage.
    #[must_use]
    pub const fn close_time_avalanche_state(&self) -> AvalancheState {
        self.close_time_avalanche_state
    }

    /// Returns active peer proposals keyed by 20-byte validator `node_id`.
    #[must_use]
    pub const fn peer_proposals(&self) -> &BTreeMap<[u8; 20], PeerProposal> {
        &self.curr_peer_positions
    }

    /// Returns active disputed transactions for the current `Establish` round.
    #[must_use]
    pub fn disputes(&self) -> Vec<&DisputedTx> {
        self.phase_state
            .round()
            .map_or_else(Vec::new, |r| r.disputes.values().collect())
    }

    /// Returns the number of transactions currently queued in `open_txs`.
    #[must_use]
    pub fn open_tx_count(&self) -> usize {
        self.open_txs.len()
    }

    /// Returns elapsed milliseconds in the active `Open` or `Establish` timer.
    #[must_use]
    pub fn round_elapsed_ms(&self) -> u64 {
        self.phase_state.elapsed_ms()
    }

    /// Adds a serialized candidate transaction to the open transaction set.
    pub fn submit_open_tx(&mut self, raw_tx: Vec<u8>) -> Result<Hash256, ConsensusError> {
        self.open_txs.insert_raw(raw_tx)
    }

    /// Replaces the open transaction set directly (e.g., from `OpenView`).
    pub fn set_open_txs(&mut self, tx_set: TxSet) {
        self.open_txs = tx_set;
    }

    /// Sets pre-consensus pseudo-transactions (e.g., flag-ledger `EnableAmendment`)
    /// to inject into the initial `TxSet` when transitioning `Open -> Establish`.
    pub fn set_open_pseudo_txs(&mut self, pseudo_txs: Vec<Vec<u8>>) {
        self.open_pseudo_txs = pseudo_txs;
    }

    /// Registers a known closed [`LedgerHeader`] in the validation tracker.
    pub fn register_ledger_header(&mut self, header: LedgerHeader) {
        self.validation_tracker.register_ledger_header(header);
    }

    /// Anchors a new engine at a verified, externally selected initial ledger.
    /// Refuses to bypass consensus on an already initialized engine.
    pub fn set_initial_checkpoint(&mut self, header: LedgerHeader, now_s: u32, now_ms: u64) {
        if self.prev_ledger.ledger_seq != 0 || header.ledger_seq == 0 || !header.validated {
            return;
        }
        self.validated_seq = header.ledger_seq;
        let hash = header.hash256();
        self.validated_hash = Some(hash);
        self.start_round(now_s, now_ms, hash, header, &[], self.config.proposing);
    }

    /// Starts a new consensus round on `prev_ledger_id` / `prev_ledger` (`rippled::Consensus::startRound`).
    pub fn start_round(
        &mut self,
        now_s: u32,
        now_mono_ms: u64,
        prev_ledger_id: Hash256,
        prev_ledger: LedgerHeader,
        now_untrusted: &[[u8; 20]],
        proposing: bool,
    ) -> Vec<ConsensusAction> {
        self.start_round_with_pseudo_txs(
            now_s,
            now_mono_ms,
            prev_ledger_id,
            prev_ledger,
            now_untrusted,
            proposing,
            Vec::new(),
        )
    }

    /// Starts a new consensus round with pre-populated open-phase pseudo-transactions.
    #[allow(clippy::too_many_arguments)]
    pub fn start_round_with_pseudo_txs(
        &mut self,
        now_s: u32,
        now_mono_ms: u64,
        prev_ledger_id: Hash256,
        mut prev_ledger: LedgerHeader,
        now_untrusted: &[[u8; 20]],
        proposing: bool,
        pseudo_txs: Vec<Vec<u8>>,
    ) -> Vec<ConsensusAction> {
        let mut actions = Vec::new();

        if self.raw_close_times.self_time != 0 {
            self.prev_close_time_s = self.raw_close_times.self_time;
        } else if prev_ledger.close_time != 0 {
            self.prev_close_time_s = prev_ledger.close_time;
        } else {
            self.prev_close_time_s = now_s;
        }

        for id in now_untrusted {
            self.recent_peer_positions.remove(id);
        }

        self.validation_tracker
            .register_ledger_header(prev_ledger.clone());
        let prev_seq = prev_ledger.ledger_seq;
        self.validation_tracker.expire(
            now_s,
            Some(prev_seq.saturating_sub(2)),
            Some(prev_seq.saturating_add(2)),
        );
        self.last_expire_mono_ms = now_mono_ms;

        let mut needs_acquire = false;
        if prev_ledger.hash256() != prev_ledger_id {
            if let Some(known) = self.validation_tracker.get_ledger(&prev_ledger_id).cloned() {
                prev_ledger = known;
            } else {
                needs_acquire = true;
            }
        }

        let start_mode = if needs_acquire {
            actions.push(ConsensusAction::AcquireLedger {
                ledger_hash: prev_ledger_id,
                ledger_seq: None,
            });
            ConsensusMode::WrongLedger
        } else {
            let can_validate_next = prev_ledger
                .ledger_seq
                .checked_add(1)
                .is_some_and(|next_seq| {
                    self.validation_tracker
                        .would_allow_validate_seq(now_s, next_seq)
                });
            if proposing && self.config.validator_keys.is_some() && can_validate_next {
                ConsensusMode::Proposing
            } else {
                ConsensusMode::Observing
            }
        };

        self.open_txs = TxSet::new();
        self.open_pseudo_txs = pseudo_txs;
        self.start_round_internal(
            now_s,
            now_mono_ms,
            prev_ledger_id,
            prev_ledger,
            start_mode,
            &mut actions,
        );
        actions
    }

    fn set_mode(&mut self, new_mode: ConsensusMode, actions: &mut Vec<ConsensusAction>) {
        if self.mode != new_mode {
            let before = self.mode;
            self.mode = new_mode;
            actions.push(ConsensusAction::ModeChanged {
                before,
                after: new_mode,
            });
        }
    }

    fn start_round_internal(
        &mut self,
        now_s: u32,
        now_mono_ms: u64,
        prev_ledger_id: Hash256,
        prev_ledger: LedgerHeader,
        mode: ConsensusMode,
        actions: &mut Vec<ConsensusAction>,
    ) {
        self.phase_state = PhaseState::Open {
            open_time: ConsensusTimer::new(now_mono_ms),
        };
        self.proposal_fallback_target = None;
        self.wrong_ledger_target_since_mono_ms = None;
        self.set_mode(mode, actions);
        self.now_s = now_s;
        self.prev_ledger_id = prev_ledger_id;
        self.prev_ledger = prev_ledger;
        self.converge_percent = 0;
        self.close_time_avalanche_state = AvalancheState::Init;
        self.have_close_time_consensus = false;
        self.curr_peer_positions.clear();
        self.acquired.clear();
        self.requested_tx_sets.clear();
        self.round_proposal_counts.clear();
        self.raw_close_times = ConsensusCloseTimes::default();
        self.dead_nodes.clear();
        self.initial_close_time_peers.clear();

        self.close_resolution = get_next_ledger_time_resolution(
            self.prev_ledger.close_time_resolution,
            self.prev_ledger.close_agree(),
            self.prev_ledger.ledger_seq.saturating_add(1),
        );

        self.prune_stale_recent_positions(now_s);
        self.playback_proposals(actions);
    }

    fn is_recent_proposal_stale(p: &PeerProposal, peer_cutoff: u32) -> bool {
        p.proposal.is_stale(peer_cutoff)
    }

    fn prune_stale_recent_positions(&mut self, now_s: u32) {
        let peer_cutoff = now_s.saturating_sub(self.config.parms.propose_freshness_s);
        self.recent_peer_positions.retain(|_, positions| {
            positions.retain(|p| !Self::is_recent_proposal_stale(p, peer_cutoff));
            !positions.is_empty()
        });
    }

    /// Handles a periodic consensus timer tick (`rippled::Consensus::timerEntry`).
    pub fn timer_entry(&mut self, now_s: u32, now_mono_ms: u64) -> Vec<ConsensusAction> {
        let mut actions = Vec::new();
        if matches!(
            self.phase_state,
            PhaseState::Accepted(_) | PhaseState::Processing(_)
        ) {
            return actions;
        }

        self.now_s = now_s;
        self.prune_stale_recent_positions(now_s);
        let expire_interval_ms =
            u64::from(self.config.parms.validation_freshness_s).saturating_mul(1_000);
        if now_mono_ms.saturating_sub(self.last_expire_mono_ms) >= expire_interval_ms {
            let prev_seq = self.prev_ledger.ledger_seq;
            self.validation_tracker.expire(
                now_s,
                Some(prev_seq.saturating_sub(2)),
                Some(prev_seq.saturating_add(2)),
            );
            self.last_expire_mono_ms = now_mono_ms;
        }
        self.check_ledger(now_s, now_mono_ms, &mut actions);

        if self.mode == ConsensusMode::WrongLedger {
            return actions;
        }

        match self.phase() {
            ConsensusPhase::Open => {
                self.phase_open(now_s, now_mono_ms, &mut actions);
            }
            ConsensusPhase::Establish => {
                self.phase_establish(now_s, now_mono_ms, &mut actions);
            }
            ConsensusPhase::Processing | ConsensusPhase::Accepted => {}
        }

        actions
    }

    /// Replaces the UNL and its authenticated signer-to-master mapping. A master has
    /// one active signer; the master identity (not its rotating signing key) votes.
    pub fn set_validator_signers(
        &mut self,
        masters: &std::collections::HashMap<NodePublicKey, NodePublicKey>,
    ) {
        let mut signers = BTreeMap::new();
        let mut ambiguous = BTreeSet::new();
        for (&master, &signer) in masters {
            if signers.insert(signer, master).is_some() {
                ambiguous.insert(signer);
            }
        }
        for key in ambiguous {
            signers.remove(&key);
        }
        let mut trusted: Vec<_> = masters.keys().copied().collect();
        trusted.sort_unstable();
        trusted.dedup();
        let mut current_trusted = self.config.trusted_unl.clone();
        current_trusted.sort_unstable();
        current_trusted.dedup();
        if self.validator_signers.as_ref() == Some(&signers) && current_trusted == trusted {
            return;
        }
        let ids: BTreeSet<_> = trusted.iter().map(NodePublicKey::node_id).collect();
        let removed: Vec<_> = self
            .validation_tracker
            .trusted_node_ids()
            .into_iter()
            .filter(|id| !ids.contains(id))
            .collect();
        let added: Vec<_> = trusted
            .iter()
            .copied()
            .filter(|key| !self.validation_tracker.is_trusted(&key.node_id()))
            .collect();
        self.validation_tracker.trust_changed(&added, &removed);
        let eligible = |p: &PeerProposal| {
            signers
                .get(&p.public_key)
                .is_some_and(|master| master.node_id() == p.proposal.node_id)
        };
        let retired: Vec<_> = self
            .curr_peer_positions
            .iter()
            .filter(|(_, p)| !eligible(p))
            .map(|(&id, _)| id)
            .collect();
        for id in retired {
            self.curr_peer_positions.remove(&id);
            if let Some(round) = self.phase_state.round_mut() {
                for dispute in round.disputes.values_mut() {
                    dispute.un_vote(&id);
                }
            }
        }
        self.recent_peer_positions.retain(|_, positions| {
            positions.retain(eligible);
            !positions.is_empty()
        });
        self.config.trusted_unl = trusted;
        self.config.require_trusted_proposals = true;
        self.validator_signers = Some(signers);
    }

    /// Processes an incoming signed [`PeerProposal`] (`rippled::Consensus::peerProposal`).
    pub fn peer_proposal(
        &mut self,
        now_s: u32,
        peer_pos: PeerProposal,
    ) -> Result<Vec<ConsensusAction>, ConsensusError> {
        self.peer_proposal_with_preverified(now_s, peer_pos, false)
    }

    /// Processes an incoming [`PeerProposal`], skipping redundant `PRP\0` cryptographic
    /// signature verification when `sig_preverified` is `true` (e.g. verified in parallel
    /// at the P2P peer edge in `xrpl-overlay`).
    ///
    /// Always checks `public_key.node_id() == proposal.node_id`, manifest signer mapping,
    /// and UNL trust.
    pub fn peer_proposal_with_preverified(
        &mut self,
        now_s: u32,
        mut peer_pos: PeerProposal,
        sig_preverified: bool,
    ) -> Result<Vec<ConsensusAction>, ConsensusError> {
        // 1. Cheap O(1) UNL / signer trust check BEFORE expensive signature verification
        //    so untrusted proposal floods cannot burn CPU on ECDSA/Ed25519 verification.
        let canonical_peer_id = if let Some(signers) = &self.validator_signers {
            let master =
                signers
                    .get(&peer_pos.public_key)
                    .ok_or(ConsensusError::UntrustedValidator(
                        peer_pos.proposal.node_id,
                    ))?;
            if peer_pos.public_key.node_id() != peer_pos.proposal.node_id {
                return Err(ConsensusError::InvalidProposal(
                    "proposal node_id does not match signing public key".to_owned(),
                ));
            }
            master.node_id()
        } else {
            if peer_pos.public_key.node_id() != peer_pos.proposal.node_id {
                return Err(ConsensusError::InvalidProposal(
                    "proposal node_id does not match signing public key".to_owned(),
                ));
            }
            peer_pos.proposal.node_id
        };

        if self.config.require_trusted_proposals
            && !self.validation_tracker.is_trusted(&canonical_peer_id)
        {
            return Err(ConsensusError::UntrustedValidator(canonical_peer_id));
        }

        // Ignore proposals from our own validator (including reflected/malleated copies)
        // so the local validator is never double-counted in `curr_peer_positions` + `count_self`.
        if self.canonical_self_key().map(|k| k.node_id()) == Some(canonical_peer_id)
            || self
                .config
                .validator_keys
                .as_ref()
                .is_some_and(|(pk, _)| pk.node_id() == canonical_peer_id)
        {
            return Ok(Vec::new());
        }

        // 2. Reject wildly skewed proposal close_times (preserving `close_time == 0`,
        //    which is the XRPL protocol sentinel for close-time disagreement; `close_time == 0`
        //    is excluded from `preferred_ledger_from_proposals` so it cannot drive WrongLedger).
        //    Apply this bound to bow-out proposals as well so historical bow-outs cannot bypass it.
        if peer_pos.proposal.close_time != 0
            && peer_pos.proposal.close_time.abs_diff(now_s) > MAX_PROPOSAL_CLOSE_TIME_SKEW_S
        {
            return Err(ConsensusError::InvalidProposal(
                "proposal close_time exceeds maximum clock skew".to_owned(),
            ));
        }

        // 3. Cryptographic signature verification (only reached for trusted validators).
        //    Must run BEFORE rewriting `proposal.node_id` to the master key's node_id
        //    so ephemeral manifest-signed proposals pass `public_key.node_id() == proposal.node_id`.
        if !sig_preverified {
            peer_pos.verify()?;
        }

        peer_pos.proposal.node_id = canonical_peer_id;
        let peer_id = canonical_peer_id;

        let peer_cutoff = now_s.saturating_sub(self.config.parms.propose_freshness_s);
        let is_stale_replay = Self::is_recent_proposal_stale(&peer_pos, peer_cutoff);
        let incoming_known_seq = self
            .validation_tracker
            .get_ledger(&peer_pos.proposal.prev_ledger)
            .map(|h| h.ledger_seq);
        let below_validated = self.validated_seq > 0
            && incoming_known_seq.is_some_and(|seq| seq < self.validated_seq);
        if !is_stale_replay && !below_validated {
            let validation_tracker = &self.validation_tracker;
            let prev_ledger_id = self.prev_ledger_id;
            let min_live_seq = self.prev_ledger.ledger_seq.max(self.validated_seq);
            let pos_recency_key = |p: &PeerProposal| {
                let known_seq = validation_tracker
                    .get_ledger(&p.proposal.prev_ledger)
                    .map(|h| h.ledger_seq)
                    .unwrap_or(0);
                (p.proposal.close_time, known_seq, p.proposal.propose_seq)
            };
            let zero_class = |p: &PeerProposal| -> u8 {
                if p.proposal.prev_ledger == prev_ledger_id {
                    0
                } else {
                    match validation_tracker.get_ledger(&p.proposal.prev_ledger) {
                        Some(h) if h.ledger_seq >= min_live_seq => 1,
                        None => 2,
                        Some(_) => 3,
                    }
                }
            };
            let zero_class_rank = |p: &PeerProposal, class: u8| {
                let is_non_bow_out = u8::from(!p.proposal.is_bow_out());
                let known_seq = validation_tracker
                    .get_ledger(&p.proposal.prev_ledger)
                    .map(|h| h.ledger_seq)
                    .unwrap_or(0);
                match class {
                    0 | 2 => (is_non_bow_out, p.proposal.time_seen, p.proposal.propose_seq),
                    _ => (is_non_bow_out, known_seq, p.proposal.propose_seq),
                }
            };
            let recent = self.recent_peer_positions.entry(peer_id).or_default();
            recent.retain(|p| !Self::is_recent_proposal_stale(p, peer_cutoff));
            let dominated_or_dup = recent.iter().any(|existing| {
                existing.suppression_id() == peer_pos.suppression_id()
                    || (existing.proposal.prev_ledger == peer_pos.proposal.prev_ledger
                        && ((existing.proposal.position == peer_pos.proposal.position
                            && existing.proposal.propose_seq == peer_pos.proposal.propose_seq
                            && existing.proposal.close_time == peer_pos.proposal.close_time)
                            || (!peer_pos.proposal.is_bow_out()
                                && (existing.proposal.propose_seq, existing.proposal.close_time)
                                    > (
                                        peer_pos.proposal.propose_seq,
                                        peer_pos.proposal.close_time,
                                    ))))
            });
            if !dominated_or_dup {
                fn insert_bounded_recent_proposal<K: Ord + Copy>(
                    recent: &mut VecDeque<PeerProposal>,
                    peer_pos: &PeerProposal,
                    cap: usize,
                    in_bucket: impl Fn(&PeerProposal) -> bool,
                    class_of: impl Fn(&PeerProposal) -> u8,
                    rank_of: impl Fn(&PeerProposal, u8) -> K,
                ) {
                    if recent.iter().filter(|p| in_bucket(p)).count() < cap {
                        recent.push_back(peer_pos.clone());
                        return;
                    }
                    let incoming_class = class_of(peer_pos);
                    let incoming_rank = rank_of(peer_pos, incoming_class);
                    // Evict the worst lower-priority entry (higher class number first) if any,
                    // otherwise compete within the incoming proposal's own class (ties go to
                    // the newcomer in class 2 so same-second 350ms unacquired arrivals survive).
                    let victim = recent
                        .iter()
                        .enumerate()
                        .filter_map(|(idx, p)| {
                            if !in_bucket(p) {
                                return None;
                            }
                            let class = class_of(p);
                            (class > incoming_class)
                                .then(|| (idx, std::cmp::Reverse(class), rank_of(p, class)))
                        })
                        .min_by_key(|&(_, rev_class, rank)| (rev_class, rank))
                        .map(|(idx, _, _)| idx)
                        .or_else(|| {
                            let (min_idx, min_rank) = recent
                                .iter()
                                .enumerate()
                                .filter(|(_, p)| in_bucket(p) && class_of(p) == incoming_class)
                                .map(|(idx, p)| (idx, rank_of(p, incoming_class)))
                                .min_by_key(|&(_, rank)| rank)?;
                            let beats = if incoming_class == 2 {
                                incoming_rank >= min_rank
                            } else {
                                incoming_rank > min_rank
                            };
                            beats.then_some(min_idx)
                        });
                    if let Some(idx) = victim {
                        recent.remove(idx);
                        recent.push_back(peer_pos.clone());
                    }
                }

                if peer_pos.proposal.close_time == 0 {
                    // Keep only the highest-propose_seq zero-close-time entry per (peer, prev_ledger)
                    // so repeated current-ledger updates cannot consume all slots and crowd out a
                    // live successor-ledger proposal.
                    recent.retain(|p| {
                        !(p.proposal.close_time == 0
                            && p.proposal.prev_ledger == peer_pos.proposal.prev_ledger)
                    });
                    insert_bounded_recent_proposal(
                        recent,
                        &peer_pos,
                        MAX_ZERO_CLOSE_TIME_PROPOSALS_PER_PEER,
                        |p| p.proposal.close_time == 0,
                        zero_class,
                        zero_class_rank,
                    );
                } else {
                    // Deduplicate non-initial positive-close-time updates per (peer, prev_ledger)
                    // while preserving initial (`propose_seq == 0`) close-time samples needed by
                    // `median_close_offset` playback.
                    recent.retain(|p| {
                        !(p.proposal.close_time > 0
                            && p.proposal.prev_ledger == peer_pos.proposal.prev_ledger
                            && !p.proposal.is_initial())
                    });
                    insert_bounded_recent_proposal(
                        recent,
                        &peer_pos,
                        MAX_POSITIVE_CLOSE_TIME_PROPOSALS_PER_PEER,
                        |p| p.proposal.close_time > 0,
                        zero_class,
                        |p, _| pos_recency_key(p),
                    );
                }
            }
        }

        let mut actions = Vec::new();
        if self.peer_proposal_internal(now_s, peer_pos.clone(), &mut actions) {
            actions.push(ConsensusAction::RelayProposal(peer_pos));
        }
        Ok(actions)
    }

    fn peer_proposal_internal(
        &mut self,
        now_s: u32,
        new_peer_pos: PeerProposal,
        actions: &mut Vec<ConsensusAction>,
    ) -> bool {
        if matches!(
            self.phase_state,
            PhaseState::Accepted(_) | PhaseState::Processing(_)
        ) {
            return false;
        }

        self.now_s = now_s;
        let prop = &new_peer_pos.proposal;

        if prop.prev_ledger != self.prev_ledger_id {
            return false;
        }

        let peer_id = prop.node_id;
        if self.canonical_self_key().map(|k| k.node_id()) == Some(peer_id)
            || self
                .config
                .validator_keys
                .as_ref()
                .is_some_and(|(pk, _)| pk.node_id() == peer_id)
        {
            return false;
        }
        if self.dead_nodes.contains(&peer_id) {
            return false;
        }

        if let Some(existing) = self.curr_peer_positions.get(&peer_id) {
            if prop.propose_seq <= existing.proposal.propose_seq {
                return false;
            }
        }

        if prop.is_bow_out() {
            if let Some(round) = self.phase_state.round_mut() {
                for dispute in round.disputes.values_mut() {
                    dispute.un_vote(&peer_id);
                }
            }
            self.curr_peer_positions.remove(&peer_id);
            self.dead_nodes.insert(peer_id);
            return true;
        }

        let peer_count = self.round_proposal_counts.entry(peer_id).or_insert(0);
        if *peer_count >= MAX_PROPOSALS_PER_PEER_PER_ROUND {
            return false;
        }
        *peer_count += 1;

        let pos_hash = prop.position;
        let close_time = prop.close_time;
        let is_initial = prop.is_initial();

        self.curr_peer_positions.insert(peer_id, new_peer_pos);

        if is_initial && self.initial_close_time_peers.insert(peer_id) {
            *self.raw_close_times.peers.entry(close_time).or_insert(0) += 1;
        }

        if let Some(tx_set) = self.acquired.get(&pos_hash).cloned() {
            if self.phase_state.round().is_some() {
                self.update_disputes(peer_id, &tx_set, actions);
            }
        } else if self.mode != ConsensusMode::WrongLedger && self.requested_tx_sets.insert(pos_hash)
        {
            actions.push(ConsensusAction::AcquireTxSet(pos_hash));
        }

        true
    }

    /// Supplies a requested transaction set (`rippled::Consensus::gotTxSet`).
    pub fn got_tx_set(&mut self, now_s: u32, tx_set: TxSet) -> Vec<ConsensusAction> {
        let mut actions = Vec::new();
        if matches!(
            self.phase_state,
            PhaseState::Accepted(_) | PhaseState::Processing(_)
        ) || self.mode == ConsensusMode::WrongLedger
        {
            return actions;
        }

        self.now_s = now_s;
        let id = tx_set.id();
        if !self.requested_tx_sets.remove(&id) || self.acquired.contains_key(&id) {
            return actions;
        }
        let tx_set = Arc::new(tx_set);
        self.acquired.insert(id, Arc::clone(&tx_set));

        if self.phase_state.round().is_some() {
            let matching_peers: Vec<[u8; 20]> = self
                .curr_peer_positions
                .iter()
                .filter_map(|(&node_id, pp)| {
                    if pp.proposal.position == id {
                        Some(node_id)
                    } else {
                        None
                    }
                })
                .collect();

            for node_id in matching_peers {
                self.update_disputes(node_id, &tx_set, &mut actions);
            }
        }

        actions
    }

    /// Processes an incoming [`SignedValidation`], verifying its signature first.
    pub fn peer_validation(
        &mut self,
        now_s: u32,
        val: SignedValidation,
    ) -> Result<Vec<ConsensusAction>, ConsensusError> {
        // Cheap O(1) UNL / signer trust check BEFORE expensive signature verification
        // so untrusted validation floods cannot burn CPU on ECDSA/Ed25519 verification.
        let canonical_node_id = if let Some(signers) = &self.validator_signers {
            let Some(master) = signers.get(&val.signer_pub_key) else {
                return Ok(Vec::new());
            };
            master.node_id()
        } else {
            val.node_id
        };
        if self.validation_tracker.unl_size() > 0
            && !self.validation_tracker.is_trusted(&canonical_node_id)
        {
            return Ok(Vec::new());
        }

        if !val.verify()? {
            return Err(ConsensusError::InvalidValidation(
                "VAL\\0 signature verification failed".to_owned(),
            ));
        }
        Ok(self.peer_validation_verified(now_s, val))
    }

    /// Resolves an ephemeral validator signing key to its manifest master public key, if known.
    #[must_use]
    pub fn resolve_validator_master(&self, signer: &NodePublicKey) -> Option<&NodePublicKey> {
        self.validator_signers
            .as_ref()
            .and_then(|signers| signers.get(signer))
    }

    /// Processes an already-verified [`SignedValidation`] (e.g. parsed via
    /// [`SignedValidation::from_bytes`]), avoiding duplicate cryptographic verification.
    pub fn peer_validation_verified(
        &mut self,
        now_s: u32,
        mut val: SignedValidation,
    ) -> Vec<ConsensusAction> {
        if let Some(signers) = &self.validator_signers {
            let Some(master) = signers.get(&val.signer_pub_key) else {
                return Vec::new();
            };
            val.node_id = master.node_id();
        }
        if val.seen_time == 0 {
            val.seen_time = now_s;
        }

        let is_trusted = self.validation_tracker.is_trusted(&val.node_id);
        if !is_trusted {
            return Vec::new();
        }

        let mut actions = Vec::new();
        let ledger_hash = val.ledger_hash;
        let ledger_seq = val.ledger_seq;

        let status = self.validation_tracker.add(now_s, val.clone());
        if status != ValStatus::Current {
            debug!(?status, %ledger_hash, ledger_seq, "ignoring non-current validation");
            return actions;
        }

        let val_is_full = val.is_full;
        let val_node_id = val.node_id;
        actions.push(ConsensusAction::RelayValidation(val));
        if val_is_full
            && self.validation_tracker.is_effective_trusted(&val_node_id)
            && !self.conflicts_with_validated(ledger_hash, ledger_seq)
            && !self.validation_tracker.has_ledger(&ledger_hash)
        {
            actions.push(ConsensusAction::AcquireLedger {
                ledger_hash,
                ledger_seq: Some(ledger_seq),
            });
        }

        self.maybe_emit_ledger_validated(ledger_hash, &mut actions);
        actions
    }

    /// Completes `Processing -> Accepted` once `LedgerExecutor` has closed the ledger.
    pub fn on_ledger_closed(
        &mut self,
        now_s: u32,
        now_mono_ms: u64,
        closed_header: LedgerHeader,
    ) -> Result<Vec<ConsensusAction>, ConsensusError> {
        self.on_ledger_closed_with_amendments(now_s, now_mono_ms, closed_header, Vec::new())
    }

    /// Completes `Processing -> Accepted` with optional flag-ledger amendment votes
    /// (`sfAmendments` attached when `(closed_header.ledger_seq + 1) % 256 == 0`).
    pub fn on_ledger_closed_with_amendments(
        &mut self,
        now_s: u32,
        _now_mono_ms: u64,
        mut closed_header: LedgerHeader,
        validation_amendments: Vec<Hash256>,
    ) -> Result<Vec<ConsensusAction>, ConsensusError> {
        if self.phase() != ConsensusPhase::Processing {
            return Err(ConsensusError::InvalidPhase {
                expected: "processing",
                actual: self.phase(),
            });
        }

        closed_header.accepted = true;
        let ledger_hash = closed_header.hash256();
        let ledger_seq = closed_header.ledger_seq;
        self.validation_tracker
            .register_ledger_header(closed_header.clone());

        self.last_clock_offset_s = median_close_offset(&self.raw_close_times);
        let prev_state = std::mem::replace(
            &mut self.phase_state,
            PhaseState::Open {
                open_time: ConsensusTimer::new(0),
            },
        );
        let PhaseState::Processing(round) = prev_state else {
            unreachable!("checked Processing above");
        };
        let consensus_fail = round.consensus_fail;
        let consensus_hash = Some(round.txns.id());
        self.phase_state = PhaseState::Accepted(round);

        let mut actions = Vec::new();
        let empty_required_unl =
            self.config.require_trusted_proposals && self.validation_tracker.unl_size() == 0;
        let quorum = self.validation_tracker.quorum();
        let max_unvalidated_gap: u32 = if self.config.parms.is_subsecond() {
            4
        } else {
            2
        };
        let anchor_seq = self.validated_seq.max(self.boot_lcl_seq);
        let unvalidated_gap = ledger_seq.saturating_sub(anchor_seq);
        let out_of_quorum_capped = if quorum > 1 && unvalidated_gap > max_unvalidated_gap {
            let self_canonical_id = self.canonical_self_key().map(|k| k.node_id());
            let trusted_peer_proposers = self
                .curr_peer_positions
                .keys()
                .filter(|id| {
                    self.validation_tracker.is_effective_trusted(id)
                        && self_canonical_id.as_ref() != Some(*id)
                })
                .count();
            let self_trusted = self_canonical_id
                .as_ref()
                .is_some_and(|id| self.validation_tracker.is_effective_trusted(id));
            let participating_trusted =
                trusted_peer_proposers.saturating_add(usize::from(self_trusted));
            if participating_trusted < quorum {
                warn!(
                    ledger_seq,
                    validated_seq = self.validated_seq,
                    unvalidated_gap,
                    max_unvalidated_gap,
                    participating_trusted,
                    quorum,
                    "pausing validation signing while out of quorum to bound anti-double-sign watermark drift"
                );
                true
            } else {
                false
            }
        } else {
            false
        };
        let should_validate = self.config.proposing
            && self.mode == ConsensusMode::Proposing
            && !consensus_fail
            && !empty_required_unl
            && !out_of_quorum_capped
            && self
                .validation_tracker
                .would_allow_validate_seq(now_s, ledger_seq);

        if should_validate {
            if let Some((pk, sk)) = &self.config.validator_keys {
                let sign_time = if self.config.parms.allow_subsecond_validation_signing_time {
                    now_s.max(self.last_validation_time_s)
                } else {
                    now_s.max(self.last_validation_time_s.saturating_add(1))
                };
                let is_voting_ledger = ledger_seq.saturating_add(1).is_multiple_of(256);
                let amendments = if is_voting_ledger && !validation_amendments.is_empty() {
                    Some(validation_amendments)
                } else {
                    None
                };
                let (base_fee_drops, reserve_base_drops, reserve_increment_drops) =
                    if is_voting_ledger {
                        self.fee_vote
                    } else {
                        (None, None, None)
                    };

                let payload = ValidationPayload {
                    ledger_seq,
                    ledger_hash,
                    signing_time: sign_time,
                    is_full: true,
                    consensus_hash,
                    close_time: Some(closed_header.close_time),
                    cookie: Some(self.config.validation_cookie),
                    validated_hash: self.validated_hash,
                    load_fee: None,
                    server_version: None,
                    base_fee_drops,
                    reserve_base_drops,
                    reserve_increment_drops,
                    amendments,
                };
                let mut signed_val = SignedValidation::build_and_sign(&payload, pk, sk)?;
                if self.validation_tracker.can_validate_seq(now_s, ledger_seq) {
                    self.last_validation_time_s = sign_time;
                    signed_val.seen_time = now_s;
                    // Attribute our own ephemeral-signed validation to our canonical UNL master key
                    // so local quorum, LedgerTrie, laggards(), and flag-ledger voting include us.
                    let mut tracker_val = signed_val.clone();
                    if let Some(master) = self.canonical_self_key() {
                        tracker_val.node_id = master.node_id();
                    }
                    let _ = self.validation_tracker.add(now_s, tracker_val);
                    actions.push(ConsensusAction::BroadcastValidation(signed_val));
                    self.maybe_emit_ledger_validated(ledger_hash, &mut actions);
                }
            }
        }

        Ok(actions)
    }

    /// Supplies a previously requested [`LedgerHeader`] (`AcquireLedger` response),
    /// promoting waiting validations and recovering from `WrongLedger` to `SwitchedLedger`.
    pub fn on_ledger_acquired(
        &mut self,
        now_s: u32,
        now_mono_ms: u64,
        header: LedgerHeader,
    ) -> Vec<ConsensusAction> {
        let mut actions = Vec::new();
        let hash = header.hash256();
        let seq = header.ledger_seq;

        self.validation_tracker
            .register_ledger_header(header.clone());
        self.maybe_emit_ledger_validated(hash, &mut actions);

        if self.mode == ConsensusMode::WrongLedger {
            let conflicts_with_validated = self.conflicts_with_validated(hash, seq);
            let max_unvalidated_gap: u32 = if self.config.parms.is_subsecond() {
                4
            } else {
                2
            };
            let anchor_seq = self.validated_seq.max(self.boot_lcl_seq);
            let tiebreak_active =
                self.prev_ledger.ledger_seq.saturating_sub(anchor_seq) > max_unvalidated_gap;
            let fails_proposal_advancement = self.proposal_fallback_target == Some(hash)
                && !self.validation_tracker.is_quorum_met(&hash)
                && (seq <= self.validated_seq
                    || (!tiebreak_active && seq <= self.prev_ledger.ledger_seq)
                    || (tiebreak_active && seq < self.prev_ledger.ledger_seq));
            if hash == self.prev_ledger_id
                && !conflicts_with_validated
                && !fails_proposal_advancement
            {
                info!(%hash, seq, "acquired preferred ledger; switching from WrongLedger to SwitchedLedger");
                self.open_pseudo_txs.clear();
                actions.push(ConsensusAction::SwitchedLedger(header.clone()));
                self.start_round_internal(
                    now_s,
                    now_mono_ms,
                    hash,
                    header,
                    ConsensusMode::SwitchedLedger,
                    &mut actions,
                );
            } else if hash == self.prev_ledger_id {
                warn!(
                    %hash,
                    seq,
                    prev_seq = self.prev_ledger.ledger_seq,
                    validated_seq = self.validated_seq,
                    fails_proposal_advancement,
                    "ignoring acquired ledger that conflicts with validated_seq or fails proposal advancement"
                );
                let restore = self.prev_ledger.clone();
                let restore_id = restore.hash256();
                self.start_round_internal(
                    now_s,
                    now_mono_ms,
                    restore_id,
                    restore,
                    ConsensusMode::SwitchedLedger,
                    &mut actions,
                );
            } else if seq > self.prev_ledger.ledger_seq
                && !conflicts_with_validated
                && self.validation_tracker.is_quorum_met(&hash)
            {
                // Advance our local base ledger along the UNL-validated chain even if
                // `prev_ledger_id` moved ahead while this download was in flight, so the
                // next acquisition is a small delta instead of staying stuck on a stale base.
                info!(
                    %hash,
                    seq,
                    prev_seq = self.prev_ledger.ledger_seq,
                    preferred = %self.prev_ledger_id,
                    "acquired newer UNL-validated ledger during WrongLedger; advancing base LCL"
                );
                self.open_pseudo_txs.clear();
                self.prev_ledger = header.clone();
                actions.push(ConsensusAction::SwitchedLedger(header));
            }
        }

        actions
    }

    /// Standalone simulation mode (`rippled::Consensus::simulate`): closes the open ledger
    /// immediately without peer proposals and emits [`ConsensusAction::CloseLedger`].
    pub fn simulate(
        &mut self,
        now_s: u32,
        now_mono_ms: u64,
        consensus_delay_ms: Option<u64>,
    ) -> Vec<ConsensusAction> {
        if matches!(
            self.phase_state,
            PhaseState::Processing(_) | PhaseState::Accepted(_)
        ) {
            return Vec::new();
        }
        let mut actions = Vec::new();
        self.now_s = now_s;
        if matches!(self.phase_state, PhaseState::Open { .. }) {
            self.close_ledger(now_s, now_mono_ms, &mut actions);
        }
        let delay = consensus_delay_ms.unwrap_or(100);
        if let PhaseState::Establish(round) = &mut self.phase_state {
            round.round_time.tick_by(delay);
            round.state = ConsensusState::Yes;
            round.consensus_fail = false;
            self.prev_proposers = self.curr_peer_positions.len();
            self.prev_round_time_ms = round.round_time.read_ms();
        }
        self.have_close_time_consensus = true;
        self.emit_close_ledger(false, &mut actions);
        actions
    }

    /// Synchronous convenience helper that executes any [`ConsensusAction::CloseLedger`]
    /// via `executor` and feeds the resulting closed header into [`Self::on_ledger_closed`].
    pub fn drive_with_executor(
        &mut self,
        actions: Vec<ConsensusAction>,
        now_s: u32,
        now_mono_ms: u64,
        executor: &mut impl LedgerExecutor,
    ) -> Result<Vec<ConsensusAction>, ConsensusError> {
        let mut out = Vec::with_capacity(actions.len());
        for action in actions {
            match action {
                ConsensusAction::CloseLedger(req) => {
                    let outcome = executor.close_ledger_with_outcome(&req)?;
                    out.push(ConsensusAction::CloseLedger(req));
                    let mut post = self.on_ledger_closed_with_amendments(
                        now_s,
                        now_mono_ms,
                        outcome.header,
                        outcome.validation_amendments,
                    )?;
                    out.append(&mut post);
                }
                other => out.push(other),
            }
        }
        Ok(out)
    }

    /// Evaluates laggard pausing (`rippled::Consensus::shouldPause`).
    #[must_use]
    pub fn should_pause(&self, now_s: u32) -> bool {
        let Some(round) = self.phase_state.round() else {
            return false;
        };
        let ahead = self
            .prev_ledger
            .ledger_seq
            .saturating_sub(self.validated_seq.min(self.prev_ledger.ledger_seq));

        let trusted_keys = self.validation_tracker.trusted_node_ids();
        let total_validators = trusted_keys.len();
        let quorum = self.validation_tracker.quorum();
        let (laggards, offline) =
            self.validation_tracker
                .laggards(self.prev_ledger.ledger_seq, &trusted_keys, now_s);

        if ahead == 0
            || laggards == 0
            || total_validators == 0
            || self.mode != ConsensusMode::Proposing
            || self.validated_hash.is_none()
            || round.round_time.read_ms() > self.config.parms.ledger_max_consensus_ms
        {
            return false;
        }

        const MAX_PAUSE_PHASE: usize = 4;
        let phase = ((ahead - 1) as usize) % (MAX_PAUSE_PHASE + 1);
        match phase {
            0 => laggards.saturating_add(offline) > total_validators.saturating_sub(quorum),
            MAX_PAUSE_PHASE => true,
            _ => {
                let non_laggards =
                    total_validators.saturating_sub(laggards.saturating_add(offline)) as f64;
                let total_f = total_validators as f64;
                let quorum_ratio = (quorum as f64) / total_f;
                let allowed_dissent = 1.0 - quorum_ratio;
                let phase_factor = (phase as f64) / (MAX_PAUSE_PHASE as f64);
                (non_laggards / total_f) < (quorum_ratio + allowed_dissent * phase_factor)
            }
        }
    }

    fn maybe_emit_ledger_validated(
        &mut self,
        ledger_hash: Hash256,
        actions: &mut Vec<ConsensusAction>,
    ) {
        let Some(header) = self.validation_tracker.get_ledger(&ledger_hash) else {
            return;
        };
        let ledger_seq = header.ledger_seq;
        if self.validation_tracker.is_quorum_met(&ledger_hash) && ledger_seq > self.validated_seq {
            self.validated_seq = ledger_seq;
            self.validated_hash = Some(ledger_hash);
            actions.push(ConsensusAction::LedgerValidated {
                ledger_hash,
                ledger_seq,
            });
        }
    }

    fn preferred_ledger_from_proposals(&self, now_s: u32) -> Option<Hash256> {
        let quorum = self.validation_tracker.quorum();
        if quorum <= 1 {
            return None;
        }
        let effective_unl = self
            .validation_tracker
            .trusted_node_ids()
            .into_iter()
            .filter(|id| self.validation_tracker.is_effective_trusted(id))
            .count();
        if effective_unl < 2 {
            return None;
        }
        let majority = (effective_unl / 2).saturating_add(1);
        let plurality_min = (effective_unl / 3).saturating_add(1).max(2);
        let max_unvalidated_gap: u32 = if self.config.parms.is_subsecond() {
            4
        } else {
            2
        };
        let anchor_seq = self.validated_seq.max(self.boot_lcl_seq);
        let tiebreak_active =
            self.prev_ledger.ledger_seq.saturating_sub(anchor_seq) > max_unvalidated_gap;
        let self_id = self.canonical_self_key().map(|k| k.node_id());
        let peer_cutoff = now_s.saturating_sub(self.config.parms.propose_freshness_s);
        let close_time_cutoff = peer_cutoff.saturating_sub(u32::from(self.close_resolution) / 2);
        let min_unknown_close_time = if self.prev_ledger.close_time > 0 {
            round_close_time(self.prev_ledger.close_time, self.close_resolution)
        } else {
            0
        };

        let mut counts: BTreeMap<Hash256, usize> = BTreeMap::new();
        let mut total_fresh_votes = 0usize;
        for (&peer_id, history) in &self.recent_peer_positions {
            if self_id == Some(peer_id) || !self.validation_tracker.is_effective_trusted(&peer_id) {
                continue;
            }
            // Select the highest-ordered proposal for this peer by
            // `(close_time, known_ledger_seq, propose_seq)` rather than arrival time (`time_seen`),
            // so replayed older proposals cannot supersede newer positions while subsecond rounds
            // sharing the same 1-second `close_time` still advance cleanly by `known_ledger_seq`.
            let Some(latest) = history.iter().max_by_key(|p| {
                let known_seq = self
                    .validation_tracker
                    .get_ledger(&p.proposal.prev_ledger)
                    .map(|h| h.ledger_seq)
                    .unwrap_or(0);
                let non_bow_order = if p.proposal.is_bow_out() { 0u32 } else { 1u32 };
                (
                    p.proposal.close_time,
                    known_seq,
                    non_bow_order,
                    p.proposal.propose_seq,
                )
            }) else {
                continue;
            };
            let bowed_out_same_ledger = history.iter().any(|p| {
                p.proposal.prev_ledger == latest.proposal.prev_ledger
                    && p.proposal.is_bow_out()
                    && p.proposal.close_time >= latest.proposal.close_time
            });
            if latest.proposal.is_bow_out()
                || bowed_out_same_ledger
                || latest.proposal.close_time == 0
                || latest.proposal.is_stale(peer_cutoff)
                || latest.proposal.close_time <= close_time_cutoff
            {
                continue;
            }
            if latest.proposal.prev_ledger != self.prev_ledger_id
                && self
                    .validation_tracker
                    .get_ledger(&latest.proposal.prev_ledger)
                    .is_none()
                && min_unknown_close_time > 0
                && latest.proposal.close_time < min_unknown_close_time
            {
                continue;
            }
            *counts.entry(latest.proposal.prev_ledger).or_insert(0) += 1;
            total_fresh_votes += 1;
        }

        // During extended quorum loss (`unvalidated_gap > max_unvalidated_gap`), include our own
        // locally held `prev_ledger` vote ONLY when we are actively `Proposing` and effective-trusted.
        if tiebreak_active && self.mode == ConsensusMode::Proposing {
            if let Some(sid) = self_id {
                if self.validation_tracker.is_effective_trusted(&sid) {
                    *counts.entry(self.prev_ledger.hash256()).or_insert(0) += 1;
                    total_fresh_votes += 1;
                }
            }
        }

        let (best_hash, best_count) = counts
            .into_iter()
            .max_by_key(|&(hash, count)| (count, hash))?;
        // Only relax from strict majority to scaled plurality (`> effective_unl / 3`) when
        // we have affirmative evidence of a live split across at least `quorum` fresh trusted
        // proposers while validation quorum has been absent past `max_unvalidated_gap`.
        // In sub-second mode, also break total 1-1-1-1-1 fragmentation (e.g. after an
        // uncoordinated rolling restart across distinct LCLs) via deterministic highest-hash
        // selection once at least `quorum` trusted proposers are actively proposing.
        let min_required = if tiebreak_active && total_fresh_votes >= quorum {
            if self.config.parms.is_subsecond() {
                1
            } else {
                plurality_min
            }
        } else {
            majority
        };
        if best_count < min_required {
            return None;
        }
        if let Some(known) = self.validation_tracker.get_ledger(&best_hash) {
            // Allow staying on our own current `prev_ledger_id` (above `validated_seq`) so stale
            // pre-partition validations don't pull us backwards; otherwise require strictly
            // higher sequence than `validated_seq` and (outside extended tie-break) strictly
            // higher than `prev_ledger`.
            if known.ledger_seq <= self.validated_seq {
                return None;
            }
            if best_hash != self.prev_ledger_id {
                if tiebreak_active {
                    if known.ledger_seq < self.prev_ledger.ledger_seq {
                        return None;
                    }
                } else if known.ledger_seq <= self.prev_ledger.ledger_seq {
                    return None;
                }
            }
        }
        Some(best_hash)
    }

    fn check_ledger(&mut self, now_s: u32, now_mono_ms: u64, actions: &mut Vec<ConsensusAction>) {
        // Ignore any stale `get_preferred` candidate that conflicts with our irreversible
        // `validated_seq` / `validated_hash` watermark (e.g., an older ancestor ledger whose
        // validations lingered after fast-forward sync). Also inspect `raw_preferred` before
        // filtering so an unacquired `prev_ledger_id` whose sequence is known via validations
        // to conflict with `validated_seq` is cleanly abandoned instead of re-requested forever.
        let raw_preferred = self.validation_tracker.get_preferred(&self.prev_ledger);
        let prev_id_conflicts = self
            .validation_tracker
            .get_ledger(&self.prev_ledger_id)
            .is_some_and(|h| self.conflicts_with_validated(self.prev_ledger_id, h.ledger_seq))
            || raw_preferred.is_some_and(|(seq, hash)| {
                hash == self.prev_ledger_id && self.conflicts_with_validated(hash, seq)
            });
        let fallback_lgr = if prev_id_conflicts
            && !self
                .conflicts_with_validated(self.prev_ledger.hash256(), self.prev_ledger.ledger_seq)
        {
            self.prev_ledger.hash256()
        } else {
            self.prev_ledger_id
        };
        let preferred = raw_preferred.filter(|&(seq, hash)| {
            if self.conflicts_with_validated(hash, seq) {
                return false;
            }
            if self.config.parms.is_subsecond() && seq < self.prev_ledger.ledger_seq {
                // Only ignore lower-sequence targets that are known ancestors on our own
                // chain; never suppress a diverging fork branch selected by LedgerTrie.
                let is_known_ancestor = self
                    .validation_tracker
                    .build_history(&self.prev_ledger.hash256())
                    .is_some_and(|h| h.ancestor_at(seq) == hash);
                if is_known_ancestor {
                    return false;
                }
            }
            true
        });
        let mut net_lgr = preferred.map_or(fallback_lgr, |(_, h)| h);
        let mut net_seq = preferred.map(|(s, _)| s);

        // When validation quorum is absent (or `get_preferred` only reflects a stale
        // pre-partition validated ledger behind the active proposal majority), prefer
        // the ledger that a strict majority of effective trusted UNL peers are actively
        // proposing on. Never override a newer quorum-backed validation preference.
        let mut from_proposal_fallback = false;
        if let Some(proposal_lgr) = self.preferred_ledger_from_proposals(now_s) {
            let proposal_header_seq = self
                .validation_tracker
                .get_ledger(&proposal_lgr)
                .map(|h| h.ledger_seq);
            let proposal_pref_seq =
                raw_preferred.and_then(|(s, h)| (h == proposal_lgr).then_some(s));
            let proposal_conflicts = proposal_header_seq
                .is_some_and(|p_seq| self.conflicts_with_validated(proposal_lgr, p_seq))
                || proposal_pref_seq
                    .is_some_and(|p_seq| self.conflicts_with_validated(proposal_lgr, p_seq));
            let proposal_seq = proposal_header_seq.or(proposal_pref_seq);
            let no_newer_validated = !proposal_conflicts
                && match (net_seq, proposal_seq) {
                    (Some(v_seq), Some(p_seq)) => p_seq > v_seq && p_seq > self.validated_seq,
                    (Some(v_seq), None) => {
                        // Use the unknown-ledger proposal fallback only when validation quorum
                        // is genuinely missing on `prev_ledger`.
                        (net_lgr == self.prev_ledger_id || net_lgr == self.prev_ledger.hash256())
                            && self.prev_ledger.ledger_seq > self.validated_seq
                            && !self.validation_tracker.is_quorum_met(&self.prev_ledger_id)
                            && !self
                                .validation_tracker
                                .is_quorum_met(&self.prev_ledger.hash256())
                            && v_seq <= self.prev_ledger.ledger_seq
                            && self
                                .validation_tracker
                                .get_nodes_after(&self.prev_ledger, &self.prev_ledger_id)
                                == 0
                    }
                    (None, _) => {
                        // Do not cancel a freshly requested non-fallback target (`net_lgr != prev_ledger`)
                        // in favor of an unknown-sequence proposal hash; allow switching when:
                        // 1. We are already on `prev_ledger`, OR
                        // 2. The proposal target is known to advance past `validated_seq`, OR
                        // 3. The current unacquired target itself came from proposal fallback
                        //    (so abandoning a dead/superseded unacquired fallback target never
                        //    wedges `WrongLedger`), OR
                        // 4. An unacquired non-fallback target whose validations have expired
                        //    has exceeded the bounded acquisition timeout.
                        let target_timed_out =
                            self.wrong_ledger_target_since_mono_ms.is_some_and(|since| {
                                let timeout_ms = self
                                    .config
                                    .parms
                                    .ledger_idle_interval_ms
                                    .max(self.config.parms.ledger_min_close_ms)
                                    .max(1_000);
                                now_mono_ms.saturating_sub(since) >= timeout_ms
                            });
                        net_lgr == self.prev_ledger.hash256()
                            || self.proposal_fallback_target == Some(net_lgr)
                            || target_timed_out
                            || proposal_seq.is_some_and(|p_seq| p_seq > self.validated_seq)
                    }
                };
            if no_newer_validated {
                from_proposal_fallback = proposal_lgr != self.prev_ledger_id;
                net_lgr = proposal_lgr;
                net_seq = proposal_seq;
            }
        }
        if from_proposal_fallback {
            self.proposal_fallback_target = Some(net_lgr);
        } else if net_lgr != self.prev_ledger_id {
            self.proposal_fallback_target = None;
        }

        // If we are in `WrongLedger` and already hold `net_lgr` as our local `prev_ledger`
        // (e.g. `on_ledger_acquired` advanced `prev_ledger` to a newer UNL-validated ledger
        // milliseconds before `get_preferred` updated to it), exit `WrongLedger` immediately
        // instead of re-requesting a ledger we already have.
        if self.mode == ConsensusMode::WrongLedger && self.prev_ledger.hash256() == net_lgr {
            let header = self.prev_ledger.clone();
            info!(
                hash = %net_lgr,
                seq = header.ledger_seq,
                "local base ledger matches preferred network ledger; switching from WrongLedger to SwitchedLedger"
            );
            actions.push(ConsensusAction::SwitchedLedger(header.clone()));
            self.start_round_internal(
                now_s,
                now_mono_ms,
                net_lgr,
                header,
                ConsensusMode::SwitchedLedger,
                actions,
            );
            return;
        }

        if net_lgr != self.prev_ledger_id || self.prev_ledger.hash256() != self.prev_ledger_id {
            if self.mode != ConsensusMode::WrongLedger {
                warn!(
                    current = %self.prev_ledger.hash256(),
                    preferred = %net_lgr,
                    preferred_seq = ?net_seq,
                    phase = %self.phase(),
                    mode = %self.mode,
                    "local ledger differs from network consensus — switching to preferred ledger"
                );
            } else if net_lgr != self.prev_ledger_id {
                info!(
                    current = %self.prev_ledger.hash256(),
                    preferred = %net_lgr,
                    preferred_seq = ?net_seq,
                    "catching up to newer network ledger (normal during sync)"
                );
            } else {
                debug!(
                    current = %self.prev_ledger.hash256(),
                    preferred = %net_lgr,
                    phase = %self.phase(),
                    mode = %self.mode,
                    "awaiting preferred ledger acquisition"
                );
            }
            self.handle_wrong_ledger(now_s, now_mono_ms, net_lgr, net_seq, actions);
        }
    }

    fn conflicts_with_validated(&self, hash: Hash256, seq: u32) -> bool {
        self.validated_seq > 0
            && (seq < self.validated_seq
                || (seq == self.validated_seq && self.validated_hash.is_some_and(|vh| vh != hash)))
    }

    fn handle_wrong_ledger(
        &mut self,
        now_s: u32,
        now_mono_ms: u64,
        target_lgr_id: Hash256,
        target_seq: Option<u32>,
        actions: &mut Vec<ConsensusAction>,
    ) {
        let effective_seq = self
            .validation_tracker
            .get_ledger(&target_lgr_id)
            .map(|h| h.ledger_seq)
            .or(target_seq);
        if effective_seq.is_some_and(|seq| self.conflicts_with_validated(target_lgr_id, seq)) {
            warn!(
                target = %target_lgr_id,
                target_seq = ?effective_seq,
                validated_seq = self.validated_seq,
                validated_hash = ?self.validated_hash,
                "refusing handle_wrong_ledger switch to ledger conflicting with validated_seq"
            );
            return;
        }

        self.leave_consensus(actions);

        let ledger_changed = self.prev_ledger_id != target_lgr_id;
        if ledger_changed {
            self.prev_ledger_id = target_lgr_id;
            if let Some(round) = self.phase_state.round_mut() {
                round.disputes.clear();
                round.compares.clear();
                round.disputes_added_by_peer.clear();
                round.capped_peer_compares.clear();
            }
            self.curr_peer_positions.clear();
            self.raw_close_times.peers.clear();
            self.dead_nodes.clear();
            self.initial_close_time_peers.clear();
            self.requested_tx_sets.clear();
            self.acquired.clear();
            self.round_proposal_counts.clear();
        }

        if self.prev_ledger.hash256() == self.prev_ledger_id {
            self.wrong_ledger_target_since_mono_ms = None;
            if ledger_changed {
                self.playback_proposals(actions);
            }
            return;
        }

        if let Some(new_ledger) = self
            .validation_tracker
            .get_ledger(&self.prev_ledger_id)
            .cloned()
        {
            self.open_pseudo_txs.clear();
            actions.push(ConsensusAction::SwitchedLedger(new_ledger.clone()));
            self.start_round_internal(
                now_s,
                now_mono_ms,
                target_lgr_id,
                new_ledger,
                ConsensusMode::SwitchedLedger,
                actions,
            );
        } else {
            self.phase_state = PhaseState::Open {
                open_time: ConsensusTimer::new(now_mono_ms),
            };
            if ledger_changed || self.wrong_ledger_target_since_mono_ms.is_none() {
                self.wrong_ledger_target_since_mono_ms = Some(now_mono_ms);
            }
            self.set_mode(ConsensusMode::WrongLedger, actions);
            if ledger_changed {
                self.playback_proposals(actions);
            }
            actions.push(ConsensusAction::AcquireLedger {
                ledger_hash: self.prev_ledger_id,
                ledger_seq: target_seq,
            });
        }
    }

    fn playback_proposals(&mut self, actions: &mut Vec<ConsensusAction>) {
        let all_recent: Vec<PeerProposal> = self
            .recent_peer_positions
            .values()
            .flat_map(|q| q.iter().cloned())
            .collect();
        let now_s = self.now_s;
        for prop in all_recent {
            if prop.proposal.prev_ledger == self.prev_ledger_id
                && self.peer_proposal_internal(now_s, prop.clone(), actions)
            {
                actions.push(ConsensusAction::RelayProposal(prop));
            }
        }
    }

    fn phase_open(&mut self, now_s: u32, now_mono_ms: u64, actions: &mut Vec<ConsensusAction>) {
        let any_txs = !self.open_txs.is_empty();
        let proposers_closed = self.curr_peer_positions.len();
        let proposers_validated = self
            .validation_tracker
            .get_nodes_after(&self.prev_ledger, &self.prev_ledger_id);

        let open_time_ms = {
            let PhaseState::Open { open_time } = &mut self.phase_state else {
                return;
            };
            open_time.tick(now_mono_ms);
            open_time.read_ms()
        };

        let prev_close_agree = self.prev_ledger.close_agree();
        let prev_ct = self.prev_ledger.close_time;
        let prev_parent_plus_1 = self.prev_ledger.parent_close_time.saturating_add(1);
        let previous_close_correct = (self.mode != ConsensusMode::WrongLedger)
            && prev_close_agree
            && prev_ct != 0
            && (prev_ct != prev_parent_plus_1);
        let last_close_time = if previous_close_correct {
            prev_ct
        } else {
            self.prev_close_time_s
        };

        let since_close_ms = if self.config.parms.use_monotonic_idle_timer {
            i64::try_from(open_time_ms).unwrap_or(i64::MAX)
        } else {
            (i64::from(now_s) - i64::from(last_close_time)).saturating_mul(1_000)
        };
        let idle_interval_ms = if self.config.parms.enforce_resolution_idle_floor {
            self.config
                .parms
                .ledger_idle_interval_ms
                .max(u64::from(self.prev_ledger.close_time_resolution).saturating_mul(2_000))
        } else {
            self.config.parms.ledger_idle_interval_ms
        };

        if should_close_ledger(
            any_txs,
            self.prev_proposers,
            proposers_closed,
            proposers_validated,
            i64::try_from(self.prev_round_time_ms).unwrap_or(i64::MAX),
            since_close_ms,
            open_time_ms,
            idle_interval_ms,
            &self.config.parms,
        ) {
            self.close_ledger(now_s, now_mono_ms, actions);
        }
    }

    fn close_ledger(&mut self, now_s: u32, now_mono_ms: u64, actions: &mut Vec<ConsensusAction>) {
        self.raw_close_times.self_time = now_s;
        self.peer_unchanged_counter = 0;
        self.establish_counter = 0;

        let mut txns = self.open_txs.snapshot();
        for raw_tx in &self.open_pseudo_txs {
            let _ = txns.insert_raw(raw_tx.clone());
        }
        let tx_hash = txns.id();
        let position = Proposal::new_initial(
            self.self_node_id(),
            self.prev_ledger_id,
            tx_hash,
            now_s,
            now_s,
        );

        let mut round_time = ConsensusTimer::new(now_mono_ms);
        round_time.reset(now_mono_ms);

        self.phase_state = PhaseState::Establish(RoundState {
            txns: txns.clone(),
            position: position.clone(),
            disputes: BTreeMap::new(),
            compares: BTreeSet::new(),
            disputes_added_by_peer: BTreeMap::new(),
            capped_peer_compares: BTreeSet::new(),
            round_time,
            state: ConsensusState::No,
            consensus_fail: false,
            last_establish_step_ms: 0,
            close_time_avalanche_rounds: 0,
        });

        if let std::collections::btree_map::Entry::Vacant(e) = self.acquired.entry(tx_hash) {
            e.insert(Arc::new(txns.clone()));
            actions.push(ConsensusAction::ShareTxSet(txns));
        }

        if self.mode == ConsensusMode::Proposing {
            if let Some(signed) = self.sign_our_proposal(&position) {
                actions.push(ConsensusAction::BroadcastProposal(signed));
            }
        }

        let mut missing_sets = BTreeSet::new();
        let mut peer_sets = Vec::new();
        for (&node_id, pp) in &self.curr_peer_positions {
            let pos = pp.proposal.position;
            if let Some(set) = self.acquired.get(&pos).cloned() {
                peer_sets.push((node_id, set));
            } else if !pos.is_zero() && self.requested_tx_sets.insert(pos) {
                missing_sets.insert(pos);
            }
        }
        for pos in missing_sets {
            actions.push(ConsensusAction::AcquireTxSet(pos));
        }
        for (node_id, set) in peer_sets {
            self.create_disputes(node_id, &set, actions);
        }
    }

    fn sign_our_proposal(&self, proposal: &Proposal) -> Option<PeerProposal> {
        let (pk, sk) = self.config.validator_keys.as_ref()?;
        PeerProposal::sign_new(proposal.clone(), pk, sk).ok()
    }

    fn phase_establish(
        &mut self,
        now_s: u32,
        now_mono_ms: u64,
        actions: &mut Vec<ConsensusAction>,
    ) {
        let denom = self
            .prev_round_time_ms
            .max(self.config.parms.av_min_consensus_time_ms)
            .max(1);

        let (round_ms, last_step_ms) = {
            let PhaseState::Establish(round) = &mut self.phase_state else {
                return;
            };
            round.round_time.tick(now_mono_ms);
            (round.round_time.read_ms(), round.last_establish_step_ms)
        };

        self.converge_percent =
            i32::try_from((round_ms.saturating_mul(100)) / denom).unwrap_or(i32::MAX);

        if round_ms < self.config.parms.ledger_min_consensus_ms {
            return;
        }

        let step_ms = self.config.parms.effective_establish_step_ms();
        if round_ms.saturating_sub(last_step_ms) >= step_ms {
            if let PhaseState::Establish(round) = &mut self.phase_state {
                round.last_establish_step_ms = round_ms;
                round.close_time_avalanche_rounds += 1;
            }
            self.peer_unchanged_counter += 1;
            self.establish_counter += 1;
            self.update_our_positions(now_s, actions);
        }

        if self.should_pause(now_s) || !self.have_consensus(actions) {
            return;
        }

        let state = self
            .phase_state
            .round()
            .map_or(ConsensusState::No, |r| r.state);
        // Match `rippled::Consensus::stateEstablish` (`Consensus.h:1448-1453`):
        // block ledger acceptance whenever `!have_close_time_consensus`, regardless of
        // whether `state` is `Yes`, `MovedOn`, or `Expired`.
        if !self.have_close_time_consensus {
            return;
        }

        self.prev_proposers = self.curr_peer_positions.len();
        self.prev_round_time_ms = round_ms;

        let consensus_fail = state != ConsensusState::Yes;
        self.emit_close_ledger(consensus_fail, actions);
    }

    fn emit_close_ledger(&mut self, consensus_fail: bool, actions: &mut Vec<ConsensusAction>) {
        let prev_state = std::mem::replace(
            &mut self.phase_state,
            PhaseState::Open {
                open_time: ConsensusTimer::new(0),
            },
        );
        let PhaseState::Establish(mut round) = prev_state else {
            self.phase_state = prev_state;
            return;
        };
        round.consensus_fail = consensus_fail;
        let pos_close = round.position.close_time;
        let (close_time, close_time_agreed) = if pos_close == 0 {
            let fallback_ct = if self.config.parms.allow_subsecond_validation_signing_time {
                self.prev_ledger.close_time
            } else {
                self.prev_ledger.close_time.saturating_add(1)
            };
            (fallback_ct, false)
        } else if self.config.parms.allow_subsecond_validation_signing_time {
            (
                eff_close_time_subsecond(
                    pos_close,
                    self.close_resolution,
                    self.prev_ledger.close_time,
                ),
                true,
            )
        } else {
            (
                eff_close_time(
                    pos_close,
                    self.close_resolution,
                    self.prev_ledger.close_time,
                ),
                true,
            )
        };

        let decoded = canonical_tx_order(&round.txns).unwrap_or_default();
        let ordered_txs = if decoded.is_empty() && !round.txns.is_empty() {
            // Synthetic unit-test payloads are not STObjects. Real sets that
            // contain one bad tx keep canonical order for the ones that decode.
            let salt = round.txns.id().0;
            let mut v: Vec<OrderedTx> = round
                .txns
                .iter()
                .map(|(tx_id, raw)| {
                    let mut account_key = tx_id.0;
                    for (dst, s) in account_key.iter_mut().zip(salt.iter()) {
                        *dst ^= *s;
                    }
                    OrderedTx {
                        tx_id,
                        account_key,
                        seq_proxy: SeqProxy::seq(0),
                        raw_tx: raw.to_vec(),
                        decoded_tx: None,
                    }
                })
                .collect();
            v.sort_by_key(|a| (a.account_key, a.tx_id));
            v
        } else {
            decoded
        };

        let tx_set = round.txns.clone();
        self.phase_state = PhaseState::Processing(round);
        actions.push(ConsensusAction::CloseLedger(CloseLedgerRequest {
            parent_header: self.prev_ledger.clone(),
            tx_set,
            ordered_txs,
            close_time,
            close_time_agreed,
            close_time_resolution: self.close_resolution,
            consensus_fail,
        }));
    }

    fn update_our_positions(&mut self, now_s: u32, actions: &mut Vec<ConsensusAction>) {
        let parms = self.config.parms.clone();
        let peer_cutoff = now_s.saturating_sub(parms.propose_freshness_s);
        let our_cutoff = now_s.saturating_sub(parms.propose_interval_s);
        let proposing = self.mode == ConsensusMode::Proposing;

        let mut close_time_votes: BTreeMap<u32, usize> = BTreeMap::new();
        let mut stale_peers = Vec::new();
        for (&peer_id, peer_pos) in &self.curr_peer_positions {
            if peer_pos.proposal.is_stale(peer_cutoff) {
                stale_peers.push(peer_id);
            } else {
                let binned = round_close_time(peer_pos.proposal.close_time, self.close_resolution);
                *close_time_votes.entry(binned).or_insert(0) += 1;
            }
        }

        if let Some(round) = self.phase_state.round_mut() {
            for peer_id in &stale_peers {
                for dispute in round.disputes.values_mut() {
                    dispute.un_vote(peer_id);
                }
                self.curr_peer_positions.remove(peer_id);
            }
        }

        let mut our_new_set: Option<TxSet> = None;
        if let Some(round) = self.phase_state.round_mut() {
            let mut mutable_set: Option<TxSet> = None;
            for (&tx_id, dispute) in &mut round.disputes {
                if dispute.update_vote(self.converge_percent, proposing, &parms) {
                    let set = mutable_set.get_or_insert_with(|| round.txns.snapshot());
                    if dispute.our_vote() {
                        let _ = set.insert(tx_id, dispute.raw_tx().to_vec());
                    } else {
                        set.remove(&tx_id);
                    }
                }
            }
            if let Some(set) = mutable_set {
                our_new_set = Some(set);
            }
        }

        let mut consensus_close_time = 0u32;
        self.have_close_time_consensus = false;

        let our_raw_ct = self.phase_state.round().map_or(0, |r| {
            round_close_time(r.position.close_time, self.close_resolution)
        });

        if self.curr_peer_positions.is_empty() {
            self.have_close_time_consensus = true;
            consensus_close_time = our_raw_ct;
        } else {
            // Match `rippled::Consensus::updateOurPositions` (`Consensus.h:1615-1630`):
            // close-time avalanche is not gated on `av_min_rounds` (`(0, 0)`) and uses
            // `needed_weight` unclamped (reaching 95% in `Stuck`).
            let (needed_weight, new_state) = parms.get_needed_weight(
                self.close_time_avalanche_state,
                self.converge_percent,
                0,
                0,
            );
            if let Some(s) = new_state {
                self.close_time_avalanche_state = s;
                if let Some(round) = self.phase_state.round_mut() {
                    round.close_time_avalanche_rounds = 0;
                }
            }

            let mut participants = self.curr_peer_positions.len();
            if proposing {
                *close_time_votes.entry(our_raw_ct).or_insert(0) += 1;
                participants += 1;
            }

            let mut thresh_vote = participants_needed(participants, needed_weight);
            let thresh_consensus = participants_needed(participants, parms.av_ct_consensus_pct);

            // Walk in reverse time order so ties break to the earliest close time
            for (&t, &v) in close_time_votes.iter().rev() {
                if v >= thresh_vote {
                    consensus_close_time = t;
                    thresh_vote = v;
                    if thresh_vote >= thresh_consensus {
                        self.have_close_time_consensus = true;
                    }
                }
            }
        }

        if our_new_set.is_none() {
            if let Some(round) = self.phase_state.round() {
                if consensus_close_time
                    != round_close_time(round.position.close_time, self.close_resolution)
                    || round.position.is_stale(our_cutoff)
                {
                    our_new_set = Some(round.txns.clone());
                }
            }
        }

        if let Some(new_set) = our_new_set {
            let new_id = new_set.id();
            let (is_bow_out, updated_pos) = {
                let round = self.phase_state.round_mut().expect("round set");
                round.txns = new_set.clone();
                round
                    .position
                    .change_position(new_id, consensus_close_time, now_s);
                (round.position.is_bow_out(), round.position.clone())
            };

            if let std::collections::btree_map::Entry::Vacant(e) = self.acquired.entry(new_id) {
                e.insert(Arc::new(new_set.clone()));
                if !is_bow_out {
                    actions.push(ConsensusAction::ShareTxSet(new_set.clone()));
                }

                let matching: Vec<[u8; 20]> = self
                    .curr_peer_positions
                    .iter()
                    .filter_map(|(&node_id, pp)| {
                        if pp.proposal.position == new_id {
                            Some(node_id)
                        } else {
                            None
                        }
                    })
                    .collect();
                for node_id in matching {
                    self.update_disputes(node_id, &new_set, actions);
                }
            }

            if !is_bow_out && self.mode == ConsensusMode::Proposing {
                if let Some(signed) = self.sign_our_proposal(&updated_pos) {
                    actions.push(ConsensusAction::BroadcastProposal(signed));
                }
            }
        }
    }

    /// Resolves our own configured validator signing key through `validator_signers` to its
    /// canonical UNL master key (falling back to the raw configured key when unmapped).
    fn canonical_self_key(&self) -> Option<NodePublicKey> {
        let (pk, _) = self.config.validator_keys.as_ref()?;
        Some(
            self.validator_signers
                .as_ref()
                .and_then(|m| m.get(pk))
                .copied()
                .unwrap_or(*pk),
        )
    }

    /// Halts proposing immediately (e.g., if `last_validation.dat` persistence fails) so any
    /// already-started round cannot continue proposing or signing.
    pub fn disable_proposing(&mut self) -> Vec<ConsensusAction> {
        self.config.proposing = false;
        let mut actions = Vec::new();
        self.leave_consensus(&mut actions);
        actions
    }

    fn is_solo_self_unl(&self) -> bool {
        self.mode == ConsensusMode::Proposing
            && self.config.proposing
            && self.validation_tracker.quorum() <= 1
            && self.canonical_self_key().is_some_and(|master| {
                self.config.trusted_unl.len() == 1 && self.config.trusted_unl[0] == master
            })
    }

    fn have_consensus(&mut self, actions: &mut Vec<ConsensusAction>) -> bool {
        let solo_self_unl = self.is_solo_self_unl();
        let empty_required_unl =
            self.config.require_trusted_proposals && self.validation_tracker.unl_size() == 0;
        let Some(round) = self.phase_state.round_mut() else {
            return false;
        };
        let our_pos = round.position.position;
        let mut agree = 0usize;
        let mut disagree = 0usize;
        for pp in self.curr_peer_positions.values() {
            if pp.proposal.position == our_pos {
                agree += 1;
            } else {
                disagree += 1;
            }
        }

        let current_finished = self
            .validation_tracker
            .get_nodes_after(&self.prev_ledger, &self.prev_ledger_id);

        let proposing = self.mode == ConsensusMode::Proposing;
        let stalled = self.have_close_time_consensus
            && !round.disputes.is_empty()
            && round
                .disputes
                .values()
                .all(|d| d.stalled(&self.config.parms, proposing, self.peer_unchanged_counter));

        // When our entire trusted UNL consists solely of this node (`quorum <= 1`)
        // and no peer proposers exist, we hold 100% (1/1) of UNL weight and do not
        // stall `ledger_max_consensus_ms` (15s) waiting for non-existent UNL peers.
        let (effective_proposers, effective_agree, effective_proposing) =
            if agree + disagree == 0 && solo_self_unl {
                (1, 1, false)
            } else {
                (agree + disagree, agree, proposing)
            };

        let mut state = check_consensus(
            self.prev_proposers,
            effective_proposers,
            effective_agree,
            current_finished,
            self.prev_round_time_ms,
            round.round_time.read_ms(),
            stalled,
            &self.config.parms,
            effective_proposing,
        );
        if empty_required_unl && state == ConsensusState::Yes {
            state = ConsensusState::No;
        }
        round.state = state;

        match state {
            ConsensusState::No => false,
            ConsensusState::Expired => {
                let min_counter = self
                    .config
                    .parms
                    .avalanche_stage_count()
                    .saturating_mul(self.config.parms.av_min_rounds);
                if self.establish_counter < min_counter {
                    return false;
                }
                self.leave_consensus(actions);
                true
            }
            ConsensusState::MovedOn | ConsensusState::Yes => true,
        }
    }

    fn leave_consensus(&mut self, actions: &mut Vec<ConsensusAction>) {
        if self.mode == ConsensusMode::Proposing {
            let bow_out_prop = if let Some(round) = self.phase_state.round_mut() {
                if !round.position.is_bow_out() {
                    round.position.bow_out(self.now_s);
                    Some(round.position.clone())
                } else {
                    None
                }
            } else {
                None
            };

            if let Some(prop) = bow_out_prop {
                if let Some(signed) = self.sign_our_proposal(&prop) {
                    actions.push(ConsensusAction::BroadcastProposal(signed));
                }
            }
            self.set_mode(ConsensusMode::Observing, actions);
        }
    }

    fn create_disputes(
        &mut self,
        proposer_id: [u8; 20],
        other: &TxSet,
        actions: &mut Vec<ConsensusAction>,
    ) {
        let max_disputes = if self.parms().is_subsecond() {
            16_384
        } else {
            MAX_DISPUTES_PER_ROUND
        };
        // Persistent per-validator budget across the entire round (non-resetting across retries or
        // position changes) so a single Byzantine validator can use at most 25% of `round.disputes`
        // for external (`!in_ours`) transactions, always leaving headroom for honest TxSets.
        let per_validator_ext_cap = (max_disputes / 4).max(1);

        let Some(round) = self.phase_state.round_mut() else {
            return;
        };
        if round.compares.contains(&other.id())
            || round
                .capped_peer_compares
                .contains(&(proposer_id, other.id()))
        {
            return;
        }
        if round.txns.id() == other.id() {
            round.compares.insert(other.id());
            return;
        }

        let Ok(differences) = round.txns.compare(other) else {
            round.compares.insert(other.id());
            return;
        };

        let mut peer_used = *round.disputes_added_by_peer.get(&proposer_id).unwrap_or(&0);
        let mut peer_capped = false;
        let mut cap_hit = false;

        for (tx_id, in_ours) in differences {
            if round.disputes.contains_key(&tx_id) {
                continue;
            }
            // Always allow `in_ours` disputes (bounded by our own set) so honest nodes can drop an
            // extra transaction they hold; enforce per-validator cap on external (`!in_ours`) txs.
            if !in_ours && peer_used >= per_validator_ext_cap {
                peer_capped = true;
                continue;
            }
            if round.disputes.len() >= max_disputes {
                cap_hit = true;
                break;
            }
            let raw_opt = if in_ours {
                round.txns.get(&tx_id).map(|s| s.to_vec())
            } else {
                other.get(&tx_id).map(|s| s.to_vec())
            };
            let Some(raw_tx) = raw_opt else {
                continue;
            };

            let mut dispute = DisputedTx::new(tx_id, raw_tx.clone(), in_ours);
            let mut changed = false;
            for (&node_id, peer_pos) in &self.curr_peer_positions {
                if let Some(peer_set) = self.acquired.get(&peer_pos.proposal.position) {
                    if dispute.set_vote(node_id, peer_set.exists(&tx_id)) {
                        changed = true;
                    }
                }
            }
            if changed {
                self.peer_unchanged_counter = 0;
            }
            actions.push(ConsensusAction::ShareDisputedTx { tx_id, raw_tx });
            round.disputes.insert(tx_id, dispute);
            if !in_ours {
                peer_used += 1;
            }
        }
        round.disputes_added_by_peer.insert(proposer_id, peer_used);
        // Only mark `other.id()` globally compared when neither the global cap nor this
        // proposer's per-validator cap skipped external disputes. Otherwise, a single capped
        // Byzantine proposer adopting an honest TxSet hash could poison `round.compares` and
        // permanently suppress honest proposers of the same TxSet. Track per-proposer
        // suppression separately so capped proposers cannot re-trigger `O(N)` compare loops.
        if !cap_hit && !peer_capped {
            round.compares.insert(other.id());
        } else if peer_capped {
            round.capped_peer_compares.insert((proposer_id, other.id()));
        }
    }

    fn update_disputes(
        &mut self,
        node_id: [u8; 20],
        other: &TxSet,
        actions: &mut Vec<ConsensusAction>,
    ) {
        let needs_create = self.phase_state.round().is_some_and(|r| {
            !r.compares.contains(&other.id())
                && !r.capped_peer_compares.contains(&(node_id, other.id()))
        });
        if needs_create {
            self.create_disputes(node_id, other, actions);
        }

        let Some(round) = self.phase_state.round_mut() else {
            return;
        };
        for dispute in round.disputes.values_mut() {
            if dispute.set_vote(node_id, other.exists(&dispute.id())) {
                self.peer_unchanged_counter = 0;
            }
        }
    }
}

/// Sentinel sequence helper re-export check for bow-out verification.
#[must_use]
pub const fn is_leave_seq(seq: u32) -> bool {
    seq == SEQ_LEAVE
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_codec::{serialize, sf, STObject, TransactionType};
    use xrpl_crypto::{AccountId, KeyType, Seed};

    fn make_key(name: &str) -> (NodePublicKey, NodePrivateKey) {
        let seed = Seed::from_passphrase(name);
        seed.derive_node_keypair(KeyType::Secp256k1).unwrap()
    }

    fn make_genesis() -> LedgerHeader {
        let mut h = LedgerHeader {
            ledger_seq: 1,
            drops: 100_000_000_000_000_000,
            parent_hash: [0u8; 32],
            tx_hash: [0u8; 32],
            account_hash: [0u8; 32],
            parent_close_time: 0,
            close_time: 100,
            close_time_resolution: 10,
            close_flags: 0,
            hash: [0u8; 32],
            validated: true,
            accepted: true,
        };
        h.update_hash();
        h
    }

    fn make_valid_tx(acct: u8, seq: u32) -> Vec<u8> {
        let mut obj = STObject::new();
        obj.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet as u16)
            .unwrap();
        obj.set_account(sf::ACCOUNT, AccountId([acct; 20])).unwrap();
        obj.set_u32(sf::SEQUENCE, seq).unwrap();
        serialize(&obj).unwrap()
    }

    struct MockExecutor;
    impl LedgerExecutor for MockExecutor {
        fn close_ledger(
            &mut self,
            req: &CloseLedgerRequest,
        ) -> Result<LedgerHeader, ConsensusError> {
            let mut h = LedgerHeader {
                ledger_seq: req.parent_header.ledger_seq + 1,
                drops: req.parent_header.drops,
                parent_hash: req.parent_header.hash,
                tx_hash: req.tx_set.id().0,
                account_hash: [0x11; 32],
                parent_close_time: req.parent_header.close_time,
                close_time: req.close_time,
                close_time_resolution: req.close_time_resolution,
                close_flags: if req.close_time_agreed {
                    0
                } else {
                    xrpl_shamap::LCF_NO_CONSENSUS_TIME
                },
                hash: [0u8; 32],
                validated: false,
                accepted: true,
            };
            h.update_hash();
            Ok(h)
        }
    }

    #[test]
    fn should_close_ledger_and_check_consensus_edge_cases() {
        let p = ConsensusParms::default();
        // Abnormal timings force close
        assert!(should_close_ledger(
            false, 5, 0, 0, -2_000, 1_000, 0, 15_000, &p
        ));
        assert!(should_close_ledger(
            false, 5, 0, 0, 1_000, 700_000, 0, 15_000, &p
        ));
        // > 50% peers closed forces close
        assert!(should_close_ledger(
            false, 4, 3, 0, 3_000, 1_000, 500, 15_000, &p
        ));
        // Empty ledger waits idle_interval
        assert!(!should_close_ledger(
            false, 4, 0, 0, 3_000, 14_999, 14_999, 15_000, &p
        ));
        assert!(should_close_ledger(
            false, 4, 0, 0, 3_000, 15_000, 15_000, 15_000, &p
        ));
        // rippled Consensus.cpp:61-66 parity: empty ledger closes once
        // time_since_prev_close_ms >= idle_interval_ms even when open_time_ms < ledger_min_close_ms.
        assert!(should_close_ledger(
            false, 10, 0, 0, 4_000, 20_000, 1_000, 20_000, &p
        ));
        assert!(!should_close_ledger(
            false, 10, 0, 0, 4_000, 19_999, 1_000, 20_000, &p
        ));
        // Non-empty ledger respects min_close and prev_round_time/2
        assert!(!should_close_ledger(
            true, 4, 0, 0, 8_000, 2_000, 1_999, 15_000, &p
        ));
        assert!(!should_close_ledger(
            true, 4, 0, 0, 8_000, 3_000, 3_000, 15_000, &p
        ));
        assert!(should_close_ledger(
            true, 4, 0, 0, 8_000, 4_000, 4_000, 15_000, &p
        ));

        // check_consensus boundary cases
        assert_eq!(
            check_consensus(4, 4, 4, 0, 3_000, 1_950, false, &p, true),
            ConsensusState::No
        );
        assert_eq!(
            check_consensus(4, 2, 2, 0, 3_000, 4_000, false, &p, true),
            ConsensusState::No
        );
        assert_eq!(
            check_consensus(4, 4, 3, 0, 3_000, 2_500, false, &p, true),
            ConsensusState::Yes
        ); // 4/5 = 80%
        assert_eq!(
            check_consensus(4, 4, 2, 4, 3_000, 2_500, false, &p, true),
            ConsensusState::MovedOn
        );
        assert_eq!(
            check_consensus(4, 0, 0, 0, 3_000, 15_001, false, &p, true),
            ConsensusState::Yes
        ); // solo after max_consensus
        assert_eq!(
            check_consensus(4, 4, 1, 0, 1_000, 16_000, false, &p, true),
            ConsensusState::Expired
        );
        assert_eq!(
            check_consensus(4, 4, 1, 0, 1_000, 16_000, true, &p, true),
            ConsensusState::Yes
        ); // stalled overrides
    }

    #[test]
    fn standalone_simulate_closes_and_signs_validation() {
        let (pk, sk) = make_key("solo");
        let genesis = make_genesis();
        let cfg = ConsensusConfig {
            validator_keys: Some((pk, sk)),
            parms: ConsensusParms::default(),
            trusted_unl: vec![pk],
            proposing: true,
            require_trusted_proposals: false,
            validation_cookie: 77,
            quorum_override: None,
        };
        let mut engine = ConsensusEngine::new(cfg, genesis, 110, 1_000);
        engine.submit_open_tx(make_valid_tx(1, 1)).unwrap();

        let actions = engine.simulate(115, 6_000, Some(200));
        assert_eq!(engine.phase(), ConsensusPhase::Processing);
        assert!(actions
            .iter()
            .any(|a| matches!(a, ConsensusAction::CloseLedger(_))));

        let mut exec = MockExecutor;
        let post = engine
            .drive_with_executor(actions, 115, 6_200, &mut exec)
            .unwrap();
        assert_eq!(engine.phase(), ConsensusPhase::Accepted);
        assert!(post
            .iter()
            .any(|a| matches!(a, ConsensusAction::BroadcastValidation(_))));
        assert!(post
            .iter()
            .any(|a| matches!(a, ConsensusAction::LedgerValidated { ledger_seq: 2, .. })));
    }

    #[test]
    fn should_pause_delays_for_online_laggards_until_max_consensus() {
        let keys: Vec<(NodePublicKey, NodePrivateKey)> =
            (0..5).map(|i| make_key(&format!("pause-{i}"))).collect();
        let unl: Vec<NodePublicKey> = keys.iter().map(|(pk, _)| *pk).collect();
        let genesis = make_genesis();
        let mut l2 = genesis.clone();
        l2.ledger_seq = 2;
        l2.parent_hash = genesis.hash;
        l2.close_time = 110;
        l2.update_hash();

        let cfg = ConsensusConfig {
            validator_keys: Some((keys[0].0, keys[0].1.clone())),
            parms: ConsensusParms::default(),
            trusted_unl: unl,
            proposing: true,
            require_trusted_proposals: false,
            validation_cookie: 1,
            quorum_override: None,
        };
        let mut engine = ConsensusEngine::new(cfg, genesis.clone(), 120, 1_000);
        engine.register_ledger_header(l2.clone());

        // Self + 3 peers validate l2 (seq 2), node 4 stays online validating genesis (seq 1)
        let now = 120u32;
        for (idx, (pk, sk)) in keys.iter().enumerate() {
            let (seq, hash) = if idx < 4 {
                (2, l2.hash256())
            } else {
                (1, genesis.hash256())
            };
            let mut v = SignedValidation::build_and_sign(
                &ValidationPayload {
                    ledger_seq: seq,
                    ledger_hash: hash,
                    signing_time: now,
                    is_full: true,
                    consensus_hash: None,
                    close_time: Some(110),
                    cookie: Some(idx as u64),
                    validated_hash: None,
                    load_fee: None,
                    server_version: None,
                    base_fee_drops: None,
                    reserve_base_drops: None,
                    reserve_increment_drops: None,
                    amendments: None,
                },
                pk,
                sk,
            )
            .unwrap();
            v.seen_time = now;
            let _ = engine.peer_validation(now, v).unwrap();
        }
        // Advance engine to round on l3 (ahead = 3 - 2 = 1), while node 4 is online at seq 1
        let mut l3 = l2.clone();
        l3.ledger_seq = 3;
        l3.parent_hash = l2.hash;
        l3.close_time = 120;
        l3.update_hash();
        let _ = engine.on_ledger_acquired(now, 1_000, l2.clone());
        let _ = engine.start_round(now, 1_000, l3.hash256(), l3, &[], true);
        engine.submit_open_tx(make_valid_tx(1, 1)).unwrap();
        // Close into Establish at now + 10s (within 20s validation_freshness_s, >= 7.5s open time)
        let _ = engine.timer_entry(now + 10, 11_000);
        assert_eq!(engine.phase(), ConsensusPhase::Establish);
        assert!(engine.should_pause(now + 10));
        // Once max_consensus_ms elapses, should_pause becomes false
        if let Some(round) = engine.phase_state.round_mut() {
            round.round_time.tick_by(20_000);
        }
        assert!(!engine.should_pause(now + 10));
    }

    #[test]
    fn on_ledger_closed_and_peer_validation_keep_online_laggard_count_accurate() {
        let keys: Vec<(NodePublicKey, NodePrivateKey)> = (0..5)
            .map(|i| make_key(&format!("laggard-self-{i}")))
            .collect();
        let unl: Vec<NodePublicKey> = keys.iter().map(|(pk, _)| *pk).collect();
        let genesis = make_genesis();
        let now = 1_000u32;

        let cfg = ConsensusConfig {
            validator_keys: Some((keys[0].0, keys[0].1.clone())),
            parms: ConsensusParms::default(),
            trusted_unl: unl,
            proposing: true,
            require_trusted_proposals: false,
            validation_cookie: 1,
            quorum_override: None,
        };
        let mut engine = ConsensusEngine::new(cfg, genesis.clone(), now, 1_000);
        engine.submit_open_tx(make_valid_tx(1, 1)).unwrap();

        let mut exec = MockExecutor;
        let mut l2 = genesis.clone();
        l2.ledger_seq = 2;
        l2.parent_hash = genesis.hash;
        l2.close_time = now;
        l2.update_hash();
        engine.register_ledger_header(l2.clone());

        // Reach validated_seq = 2 on l2
        for (idx, (pk, sk)) in keys.iter().enumerate().take(4) {
            let v = SignedValidation::build_and_sign(
                &ValidationPayload {
                    ledger_seq: 2,
                    ledger_hash: l2.hash256(),
                    signing_time: now,
                    is_full: true,
                    consensus_hash: None,
                    close_time: Some(now),
                    cookie: Some(idx as u64 + 10),
                    validated_hash: None,
                    load_fee: None,
                    server_version: None,
                    base_fee_drops: None,
                    reserve_base_drops: None,
                    reserve_increment_drops: None,
                    amendments: None,
                },
                pk,
                sk,
            )
            .unwrap();
            let _ = engine.peer_validation(now, v).unwrap();
        }
        assert_eq!(engine.validated_ledger(), Some((2, l2.hash256())));

        // Advance to round on l2 -> close l3 at t = now + 5 via on_ledger_closed
        let t_l3 = now + 5;
        let _ = engine.start_round(t_l3, 6_500, l2.hash256(), l2.clone(), &[], true);
        engine.submit_open_tx(make_valid_tx(1, 1)).unwrap();
        let sim_actions = engine.simulate(t_l3, 7_000, Some(200));
        let post = engine
            .drive_with_executor(sim_actions, t_l3, 7_200, &mut exec)
            .unwrap();
        let l3 = exec
            .close_ledger(
                post.iter()
                    .find_map(|a| match a {
                        ConsensusAction::CloseLedger(req) => Some(req),
                        _ => None,
                    })
                    .expect("expected CloseLedger"),
            )
            .unwrap();
        assert!(post
            .iter()
            .any(|a| matches!(a, ConsensusAction::BroadcastValidation(v) if v.seen_time == t_l3)));

        // Peers 1, 2 send full validations for l3; Peer 3 sends partial validation for l3
        // (so 4/5 including self are at seq 3, while validated_seq stays 2 -> ahead = 1);
        // Peer 4 stays online at seq 2 (1 online laggard).
        // Explicitly set seen_time = 0 to verify peer_validation stamps seen_time = t_l3.
        for (idx, (pk, sk)) in keys.iter().enumerate().skip(1) {
            let (seq, hash, is_full) = if idx < 3 {
                (3, l3.hash256(), true)
            } else if idx == 3 {
                (3, l3.hash256(), false)
            } else {
                (2, l2.hash256(), true)
            };
            let mut v = SignedValidation::build_and_sign(
                &ValidationPayload {
                    ledger_seq: seq,
                    ledger_hash: hash,
                    signing_time: t_l3,
                    is_full,
                    consensus_hash: None,
                    close_time: Some(t_l3),
                    cookie: Some(idx as u64 + 20),
                    validated_hash: None,
                    load_fee: None,
                    server_version: None,
                    base_fee_drops: None,
                    reserve_base_drops: None,
                    reserve_increment_drops: None,
                    amendments: None,
                },
                pk,
                sk,
            )
            .unwrap();
            v.seen_time = 0;
            let _ = engine.peer_validation(t_l3, v).unwrap();
        }

        let trusted_ids = engine.validation_tracker().trusted_node_ids();
        // Start round on l3 (ahead = 3 - 2 = 1, phase = 0)
        let _ = engine.start_round(t_l3 + 1, 8_000, l3.hash256(), l3, &[], true);
        engine.submit_open_tx(make_valid_tx(2, 1)).unwrap();
        let _ = engine.timer_entry(t_l3 + 5, 12_000);
        assert_eq!(engine.phase(), ConsensusPhase::Establish);

        // 4/5 online (including self) at seq 3, 1 online laggard at seq 2 -> (1, 0), NOT paused!
        assert_eq!(
            engine
                .validation_tracker()
                .laggards(3, &trusted_ids, t_l3 + 5),
            (1, 0)
        );
        assert!(!engine.should_pause(t_l3 + 5));
    }

    #[test]
    fn handle_wrong_ledger_onto_cached_ledger_emits_single_relay_and_acquire_tx_set() {
        let keys: Vec<(NodePublicKey, NodePrivateKey)> = (0..5)
            .map(|i| make_key(&format!("dup-playback-{i}")))
            .collect();
        let unl: Vec<NodePublicKey> = keys.iter().map(|(pk, _)| *pk).collect();
        let genesis = make_genesis();

        let mut l_main = genesis.clone();
        l_main.ledger_seq = 2;
        l_main.parent_hash = genesis.hash;
        l_main.account_hash = [0x11; 32];
        l_main.close_time = 110;
        l_main.update_hash();

        let mut l_fork = genesis.clone();
        l_fork.ledger_seq = 2;
        l_fork.parent_hash = genesis.hash;
        l_fork.account_hash = [0x22; 32];
        l_fork.close_time = 110;
        l_fork.update_hash();

        let now = 200u32;
        let cfg = ConsensusConfig {
            validator_keys: Some((keys[4].0, keys[4].1.clone())),
            parms: ConsensusParms::default(),
            trusted_unl: unl,
            proposing: true,
            require_trusted_proposals: true,
            validation_cookie: 5,
            quorum_override: None,
        };
        let mut engine = ConsensusEngine::new(cfg, genesis, now - 10, 1_000);
        engine.register_ledger_header(l_main.clone());
        engine.start_round(now, 2_000, l_fork.hash256(), l_fork, &[], true);

        // Peer 0 sends a proposal on l_main (stored in recent_peer_positions while engine is on l_fork)
        let mut tx_set = TxSet::new();
        tx_set.insert_raw(make_valid_tx(7, 1)).unwrap();
        let prop = PeerProposal::sign_new(
            Proposal::new_initial(keys[0].0.node_id(), l_main.hash256(), tx_set.id(), 210, now),
            &keys[0].0,
            &keys[0].1,
        )
        .unwrap();
        let prop_actions = engine.peer_proposal(now, prop).unwrap();
        assert!(prop_actions.is_empty());

        // 4/5 UNL peers validate cached l_main
        for (idx, (pk, sk)) in keys.iter().take(4).enumerate() {
            let v = SignedValidation::build_and_sign(
                &ValidationPayload {
                    ledger_seq: 2,
                    ledger_hash: l_main.hash256(),
                    signing_time: now,
                    is_full: true,
                    consensus_hash: None,
                    close_time: Some(110),
                    cookie: Some(idx as u64),
                    validated_hash: None,
                    load_fee: None,
                    server_version: None,
                    base_fee_drops: None,
                    reserve_base_drops: None,
                    reserve_increment_drops: None,
                    amendments: None,
                },
                pk,
                sk,
            )
            .unwrap();
            let _ = engine.peer_validation(now, v).unwrap();
        }

        // Next timer_entry switches directly to cached l_main (SwitchedLedger) and must replay once
        let actions = engine.timer_entry(now + 1, 3_000);
        assert_eq!(engine.mode(), ConsensusMode::SwitchedLedger);
        assert_eq!(engine.prev_ledger_id(), l_main.hash256());

        let relay_count = actions
            .iter()
            .filter(|a| matches!(a, ConsensusAction::RelayProposal(_)))
            .count();
        let acq_tx_count = actions
            .iter()
            .filter(|a| matches!(a, ConsensusAction::AcquireTxSet(h) if *h == tx_set.id()))
            .count();
        assert_eq!(relay_count, 1);
        assert_eq!(acq_tx_count, 1);
    }

    #[test]
    fn enforce_resolution_idle_floor_controls_empty_ledger_close_delay() {
        let genesis = make_genesis(); // close_time = 100, close_time_resolution = 10 => 20s floor
        let (pk, sk) = make_key("idle-floor");

        // Default (`enforce_resolution_idle_floor = true`): 3s idle does NOT close at +3s
        let mut cfg_default = ConsensusConfig {
            validator_keys: Some((pk, sk.clone())),
            parms: ConsensusParms {
                ledger_idle_interval_ms: 3_000,
                ..ConsensusParms::default()
            },
            trusted_unl: vec![pk],
            proposing: true,
            require_trusted_proposals: false,
            validation_cookie: 1,
            quorum_override: None,
        };
        assert!(cfg_default.parms.enforce_resolution_idle_floor);
        let mut eng_floor = ConsensusEngine::new(cfg_default.clone(), genesis.clone(), 100, 1_000);
        let _ = eng_floor.timer_entry(103, 4_000);
        assert_eq!(eng_floor.phase(), ConsensusPhase::Open);

        // `enforce_resolution_idle_floor = false`: 3s idle DOES close at +3s
        cfg_default.parms.enforce_resolution_idle_floor = false;
        let mut eng_fast = ConsensusEngine::new(cfg_default, genesis, 100, 1_000);
        let actions = eng_fast.timer_entry(103, 4_000);
        assert_eq!(eng_fast.phase(), ConsensusPhase::Establish);
        assert!(actions
            .iter()
            .any(|a| matches!(a, ConsensusAction::BroadcastProposal(_))));
    }

    #[test]
    fn genesis_zero_close_time_does_not_force_immediate_close() {
        let mut genesis = make_genesis();
        genesis.close_time = 0;
        genesis.update_hash();
        let (pk, sk) = make_key("gen-zero-ct");
        let cfg = ConsensusConfig {
            validator_keys: Some((pk, sk)),
            parms: ConsensusParms {
                ledger_idle_interval_ms: 3_000,
                enforce_resolution_idle_floor: false,
                ..ConsensusParms::default()
            },
            trusted_unl: vec![pk],
            proposing: true,
            require_trusted_proposals: false,
            validation_cookie: 1,
            quorum_override: None,
        };
        let mut engine = ConsensusEngine::new(cfg, genesis, 850_000_000, 0);
        let actions = engine.timer_entry(850_000_000, 250);
        assert!(actions.is_empty());
        assert_eq!(engine.phase(), ConsensusPhase::Open);

        let actions2 = engine.timer_entry(850_000_003, 3_000);
        assert_eq!(engine.phase(), ConsensusPhase::Establish);
        assert!(actions2
            .iter()
            .any(|a| matches!(a, ConsensusAction::BroadcastProposal(_))));
    }

    #[test]
    fn flag_ledger_validation_attaches_amendments_only_on_voting_ledger_and_tracks_prev_proposers()
    {
        let mut parent_254 = make_genesis();
        parent_254.ledger_seq = 254;
        parent_254.update_hash();

        let (pk, sk) = make_key("flag-val");
        let (peer1_pk, peer1_sk) = make_key("flag-peer-1");
        let (peer2_pk, peer2_sk) = make_key("flag-peer-2");
        let vote_id = Hash256([0x42; 32]);

        struct VotingMockExecutor {
            amendments: Vec<Hash256>,
        }
        impl LedgerExecutor for VotingMockExecutor {
            fn close_ledger(
                &mut self,
                req: &CloseLedgerRequest,
            ) -> Result<LedgerHeader, ConsensusError> {
                MockExecutor.close_ledger(req)
            }

            fn close_ledger_with_outcome(
                &mut self,
                req: &CloseLedgerRequest,
            ) -> Result<crate::adaptor::CloseLedgerResult, ConsensusError> {
                let header = self.close_ledger(req)?;
                let validation_amendments = if (header.ledger_seq + 1) % 256 == 0 {
                    self.amendments.clone()
                } else {
                    Vec::new()
                };
                Ok(crate::adaptor::CloseLedgerResult {
                    header,
                    applied_txs: Vec::new(),
                    failed_txs: Vec::new(),
                    retried_txs: Vec::new(),
                    validation_amendments,
                })
            }
        }

        let cfg = ConsensusConfig {
            validator_keys: Some((pk, sk)),
            parms: ConsensusParms {
                ledger_idle_interval_ms: 1_000,
                enforce_resolution_idle_floor: false,
                ..ConsensusParms::default()
            },
            trusted_unl: vec![pk, peer1_pk, peer2_pk],
            proposing: true,
            require_trusted_proposals: true,
            validation_cookie: 7,
            quorum_override: None,
        };

        let mut engine = ConsensusEngine::new(cfg, parent_254.clone(), 100, 0);
        assert_eq!(engine.consensus_info().prev_proposers, 0);

        // Enter Establish on ledger 255
        let _ = engine.timer_entry(102, 2_000);
        assert_eq!(engine.phase(), ConsensusPhase::Establish);

        // Two peers propose matching empty tx_set at rounded close_time
        for (ppk, psk) in [(&peer1_pk, &peer1_sk), (&peer2_pk, &peer2_sk)] {
            let prop = PeerProposal::sign_new(
                Proposal::new_initial(ppk.node_id(), parent_254.hash256(), Hash256::ZERO, 100, 102),
                ppk,
                psk,
            )
            .unwrap();
            let _ = engine.peer_proposal(102, prop).unwrap();
        }
        assert_eq!(engine.consensus_info().peer_proposals, 2);

        let actions = engine.timer_entry(105, 5_000);
        let mut exec = VotingMockExecutor {
            amendments: vec![vote_id],
        };
        let post = engine
            .drive_with_executor(actions, 105, 5_000, &mut exec)
            .unwrap();

        // prev_proposers updated to 2
        assert_eq!(engine.consensus_info().prev_proposers, 2);

        // Ledger 255 ((255 + 1) % 256 == 0) validation carries sfAmendments
        let val_255 = post
            .iter()
            .find_map(|a| match a {
                ConsensusAction::BroadcastValidation(v) => Some(v),
                _ => None,
            })
            .expect("must broadcast validation for ledger 255");
        assert_eq!(val_255.ledger_seq, 255);
        assert_eq!(
            val_255.stobject.get_vector256(&sf::AMENDMENTS),
            Some(&[vote_id][..])
        );

        // Advance to ledger 256 (non-voting ledger): sfAmendments must be omitted
        let l255 = engine
            .validation_tracker()
            .get_ledger(&val_255.ledger_hash)
            .unwrap()
            .clone();
        let _ = engine.start_round(106, 6_000, l255.hash256(), l255, &[], true);
        let sim_actions = engine.simulate(107, 7_000, Some(100));
        let post_256 = engine
            .drive_with_executor(sim_actions, 107, 7_000, &mut exec)
            .unwrap();
        let val_256 = post_256
            .iter()
            .find_map(|a| match a {
                ConsensusAction::BroadcastValidation(v) => Some(v),
                _ => None,
            })
            .expect("must broadcast validation for ledger 256");
        assert_eq!(val_256.ledger_seq, 256);
        assert!(val_256.stobject.get_vector256(&sf::AMENDMENTS).is_none());
    }

    #[test]
    fn empty_ledger_closes_at_idle_interval_matching_rippled() {
        let (pk, sk) = make_key("rippled-idle-empty");
        let genesis = make_genesis(); // close_time = 100
        let mut l2 = genesis.clone();
        l2.ledger_seq = 2;
        l2.parent_hash = genesis.hash;
        // Simulate seq=2 closing at 100s and validating 19s later at 119s:
        // since_close_ms = (119 - 100) * 1000 = 19_000ms >= idle_interval_ms (3_000ms).
        l2.parent_close_time = 90;
        l2.close_time = 100;
        l2.close_flags = 0; // close_agree = true
        l2.update_hash();

        let cfg = ConsensusConfig {
            validator_keys: Some((pk, sk)),
            parms: ConsensusParms {
                ledger_idle_interval_ms: 3_000,
                enforce_resolution_idle_floor: false,
                ..ConsensusParms::default()
            },
            trusted_unl: vec![pk],
            proposing: true,
            require_trusted_proposals: true,
            validation_cookie: 1,
            quorum_override: None,
        };
        let mut engine = ConsensusEngine::new(cfg, genesis, 100, 0);
        let _ = engine.start_round(119, 19_000, l2.hash256(), l2, &[], true);
        assert_eq!(engine.phase(), ConsensusPhase::Open);

        // Matching rippled Consensus.cpp:61-66: once since_close_ms >= idle_interval_ms,
        // an empty open ledger closes immediately without waiting for ledger_min_close_ms.
        let actions = engine.timer_entry(119, 19_000);
        assert_eq!(engine.phase(), ConsensusPhase::Establish);
        assert!(actions
            .iter()
            .any(|a| matches!(a, ConsensusAction::BroadcastProposal(_))));
    }

    #[test]
    fn solo_self_unl_reaches_consensus_after_min_consensus_while_multi_unl_waits_max() {
        let (pk, sk) = make_key("solo-self-unl");
        let (peer_pk, _) = make_key("other-unl-peer");
        let genesis = make_genesis();

        // 1) Solo self-UNL (`trusted_unl = [pk]`, `quorum = 1`, `proposing = true`):
        //    reaches consensus right after ledger_min_consensus_ms (1_950ms) instead of 15s.
        let solo_cfg = ConsensusConfig {
            validator_keys: Some((pk, sk.clone())),
            parms: ConsensusParms {
                ledger_idle_interval_ms: 3_000,
                enforce_resolution_idle_floor: false,
                ..ConsensusParms::default()
            },
            trusted_unl: vec![pk],
            proposing: true,
            require_trusted_proposals: true,
            validation_cookie: 1,
            quorum_override: Some(1),
        };
        let mut solo = ConsensusEngine::new(solo_cfg, genesis.clone(), 100, 0);
        solo.submit_open_tx(make_valid_tx(1, 1)).unwrap();
        let _ = solo.timer_entry(102, 2_000);
        assert_eq!(solo.phase(), ConsensusPhase::Establish);

        // Before min_consensus_ms (1_950ms), still Establish
        let _ = solo.timer_entry(103, 3_750);
        assert_eq!(solo.phase(), ConsensusPhase::Establish);

        // At 2_000ms in Establish (> 1_950ms), solo self-UNL reaches ConsensusState::Yes
        let actions = solo.timer_entry(104, 4_000);
        assert_eq!(solo.phase(), ConsensusPhase::Processing);
        assert!(actions
            .iter()
            .any(|a| matches!(a, ConsensusAction::CloseLedger(_))));
        assert_eq!(solo.consensus_info().prev_proposers, 0);

        // 2) Multi-validator UNL (`trusted_unl = [pk, peer_pk]`): with 0 peer proposals,
        //    must still wait until > ledger_max_consensus_ms (15_000ms).
        let multi_cfg = ConsensusConfig {
            validator_keys: Some((pk, sk)),
            parms: ConsensusParms {
                ledger_idle_interval_ms: 3_000,
                enforce_resolution_idle_floor: false,
                ..ConsensusParms::default()
            },
            trusted_unl: vec![pk, peer_pk],
            proposing: true,
            require_trusted_proposals: true,
            validation_cookie: 1,
            quorum_override: None,
        };
        let mut multi = ConsensusEngine::new(multi_cfg, genesis, 100, 0);
        multi.submit_open_tx(make_valid_tx(1, 1)).unwrap();
        let _ = multi.timer_entry(102, 2_000);
        assert_eq!(multi.phase(), ConsensusPhase::Establish);

        let _ = multi.timer_entry(104, 4_000);
        assert_eq!(multi.phase(), ConsensusPhase::Establish);
        let _ = multi.timer_entry(117, 17_000);
        assert_eq!(multi.phase(), ConsensusPhase::Establish);
        let actions_max = multi.timer_entry(118, 17_250);
        assert_eq!(multi.phase(), ConsensusPhase::Processing);
        assert!(actions_max
            .iter()
            .any(|a| matches!(a, ConsensusAction::CloseLedger(_))));
    }

    #[test]
    fn telemetry_getters_expose_open_establish_and_disputes_read_only() {
        let (pk, sk) = make_key("tel-self");
        let (peer_pk, peer_sk) = make_key("tel-peer");
        let genesis = make_genesis();
        let cfg = ConsensusConfig {
            validator_keys: Some((pk, sk)),
            parms: ConsensusParms {
                ledger_idle_interval_ms: 3_000,
                enforce_resolution_idle_floor: false,
                ..ConsensusParms::default()
            },
            trusted_unl: vec![pk, peer_pk],
            proposing: true,
            require_trusted_proposals: true,
            validation_cookie: 1,
            quorum_override: None,
        };
        let mut engine = ConsensusEngine::new(cfg, genesis.clone(), 100, 1_000);
        assert_eq!(engine.parms().min_consensus_pct, 80);
        assert_eq!(engine.close_time_avalanche_state(), AvalancheState::Init);
        assert!(engine.peer_proposals().is_empty());
        assert!(engine.disputes().is_empty());
        assert_eq!(engine.open_tx_count(), 0);
        assert_eq!(engine.round_elapsed_ms(), 0);

        let raw_tx = make_valid_tx(1, 1);
        engine.submit_open_tx(raw_tx.clone()).unwrap();
        assert_eq!(engine.open_tx_count(), 1);
        let _ = engine.timer_entry(101, 2_000);
        assert_eq!(engine.phase(), ConsensusPhase::Open);
        assert_eq!(engine.round_elapsed_ms(), 1_000);

        // Transition Open -> Establish at 2_000ms (open_time >= ledger_min_close_ms)
        let _ = engine.timer_entry(102, 3_000);
        assert_eq!(engine.phase(), ConsensusPhase::Establish);
        assert_eq!(engine.round_elapsed_ms(), 0);

        // Peer proposes an empty TxSet -> dispute created for raw_tx
        let peer_prop = PeerProposal::sign_new(
            Proposal::new_initial(
                peer_pk.node_id(),
                genesis.hash256(),
                Hash256::ZERO,
                100,
                102,
            ),
            &peer_pk,
            &peer_sk,
        )
        .unwrap();
        let _ = engine.peer_proposal(102, peer_prop).unwrap();
        let _ = engine.got_tx_set(102, TxSet::new());
        assert_eq!(engine.peer_proposals().len(), 1);
        assert_eq!(engine.disputes().len(), 1);
        assert!(engine.disputes()[0].our_vote());

        let _ = engine.timer_entry(104, 5_000);
        assert_eq!(engine.round_elapsed_ms(), 2_000);
    }

    #[test]
    fn establish_granularity_gating_prevents_50ms_avalanche_acceleration() {
        let (pk, sk) = make_key("gran-self");
        let (peer1_pk, peer1_sk) = make_key("gran-peer-1");
        let (peer2_pk, peer2_sk) = make_key("gran-peer-2");
        let genesis = make_genesis();
        let cfg = ConsensusConfig {
            validator_keys: Some((pk, sk)),
            parms: ConsensusParms {
                ledger_idle_interval_ms: 2_000,
                enforce_resolution_idle_floor: false,
                ..ConsensusParms::default()
            },
            trusted_unl: vec![pk, peer1_pk, peer2_pk],
            proposing: true,
            require_trusted_proposals: true,
            validation_cookie: 1,
            quorum_override: None,
        };
        let mut engine = ConsensusEngine::new(cfg, genesis.clone(), 100, 0);
        let raw_tx = make_valid_tx(1, 1);
        engine.submit_open_tx(raw_tx.clone()).unwrap();
        let mut our_set = TxSet::new();
        our_set.insert_raw(raw_tx).unwrap();
        let _ = engine.timer_entry(102, 2_000);
        assert_eq!(engine.phase(), ConsensusPhase::Establish);

        // Peer 1 agrees with us, Peer 2 proposes empty set (2/3 = 66% < 80% -> stays Establish)
        let p1 = PeerProposal::sign_new(
            Proposal::new_initial(
                peer1_pk.node_id(),
                genesis.hash256(),
                our_set.id(),
                100,
                102,
            ),
            &peer1_pk,
            &peer1_sk,
        )
        .unwrap();
        let p2 = PeerProposal::sign_new(
            Proposal::new_initial(
                peer2_pk.node_id(),
                genesis.hash256(),
                Hash256::ZERO,
                100,
                102,
            ),
            &peer2_pk,
            &peer2_sk,
        )
        .unwrap();
        let _ = engine.peer_proposal(102, p1).unwrap();
        let _ = engine.peer_proposal(102, p2).unwrap();
        let _ = engine.got_tx_set(102, TxSet::new());

        // 20 ticks at 50ms spacing over 1 second (round_ms = 2000..2950):
        // must only step establish_counter ONCE (at round_ms = 2000), not 20 times!
        for i in 0..20u64 {
            let mono = 4_000 + i * 50;
            let _ = engine.timer_entry(104, mono);
        }
        assert_eq!(engine.phase(), ConsensusPhase::Establish);
        assert_eq!(engine.establish_counter, 1);
        assert_eq!(engine.close_time_avalanche_state(), AvalancheState::Init);

        // Next tick at round_ms = 3000 (>= 1000ms after 2000ms) advances by 1
        let _ = engine.timer_entry(105, 5_000);
        assert_eq!(engine.establish_counter, 2);
    }

    #[test]
    fn handle_wrong_ledger_emits_switched_ledger_on_consecutive_switches() {
        let keys: Vec<(NodePublicKey, NodePrivateKey)> = (0..5)
            .map(|i| make_key(&format!("sw-consec-{i}")))
            .collect();
        let unl: Vec<NodePublicKey> = keys.iter().map(|(pk, _)| *pk).collect();
        let genesis = make_genesis();

        let mut l2a = genesis.clone();
        l2a.ledger_seq = 2;
        l2a.parent_hash = genesis.hash;
        l2a.account_hash = [0x11; 32];
        l2a.close_time = 110;
        l2a.update_hash();

        let mut l2b = genesis.clone();
        l2b.ledger_seq = 2;
        l2b.parent_hash = genesis.hash;
        l2b.account_hash = [0x22; 32];
        l2b.close_time = 110;
        l2b.update_hash();

        let mut l3b = l2b.clone();
        l3b.ledger_seq = 3;
        l3b.parent_hash = l2b.hash;
        l3b.account_hash = [0x33; 32];
        l3b.close_time = 120;
        l3b.update_hash();

        let mut l4b = l3b.clone();
        l4b.ledger_seq = 4;
        l4b.parent_hash = l3b.hash;
        l4b.account_hash = [0x44; 32];
        l4b.close_time = 130;
        l4b.update_hash();

        let now = 200u32;
        let cfg = ConsensusConfig {
            validator_keys: Some((keys[4].0, keys[4].1.clone())),
            parms: ConsensusParms::default(),
            trusted_unl: unl,
            proposing: true,
            require_trusted_proposals: true,
            validation_cookie: 1,
            quorum_override: None,
        };
        let mut engine = ConsensusEngine::new(cfg, genesis, now - 10, 1_000);
        engine.register_ledger_header(l2b.clone());
        engine.register_ledger_header(l3b.clone());
        engine.register_ledger_header(l4b.clone());
        let _ = engine.start_round(now, 2_000, l2a.hash256(), l2a, &[], true);

        let send_vals = |eng: &mut ConsensusEngine, seq: u32, hash: Hash256, t: u32| {
            for (idx, (pk, sk)) in keys.iter().take(4).enumerate() {
                let v = SignedValidation::build_and_sign(
                    &ValidationPayload {
                        ledger_seq: seq,
                        ledger_hash: hash,
                        signing_time: t,
                        is_full: true,
                        consensus_hash: None,
                        close_time: Some(t),
                        cookie: Some(idx as u64 + 1),
                        validated_hash: None,
                        load_fee: None,
                        server_version: None,
                        base_fee_drops: None,
                        reserve_base_drops: None,
                        reserve_increment_drops: None,
                        amendments: None,
                    },
                    pk,
                    sk,
                )
                .unwrap();
                let _ = eng.peer_validation(t, v).unwrap();
            }
        };

        // First switch: Proposing -> SwitchedLedger (onto l2b)
        send_vals(&mut engine, 2, l2b.hash256(), now);
        let acts1 = engine.timer_entry(now + 1, 3_000);
        assert_eq!(engine.mode(), ConsensusMode::SwitchedLedger);
        assert!(acts1.iter().any(
            |a| matches!(a, ConsensusAction::SwitchedLedger(h) if h.hash256() == l2b.hash256())
        ));

        // Second consecutive switch: SwitchedLedger -> SwitchedLedger (onto l4b)
        // ModeChanged does NOT fire, but SwitchedLedger(l4b) MUST fire!
        send_vals(&mut engine, 4, l4b.hash256(), now + 2);
        let acts2 = engine.timer_entry(now + 2, 4_000);
        assert_eq!(engine.mode(), ConsensusMode::SwitchedLedger);
        assert!(!acts2
            .iter()
            .any(|a| matches!(a, ConsensusAction::ModeChanged { .. })));
        assert!(acts2.iter().any(
            |a| matches!(a, ConsensusAction::SwitchedLedger(h) if h.hash256() == l4b.hash256())
        ));
    }

    #[test]
    fn peer_proposal_rejects_forged_when_not_preverified_and_accepts_preverified() {
        let (pk, sk) = make_key("preverify-prop");
        let lcl = make_genesis();
        let lcl_hash = lcl.hash256();
        let cfg = ConsensusConfig {
            trusted_unl: vec![pk],
            require_trusted_proposals: true,
            ..ConsensusConfig::default()
        };
        let mut engine = ConsensusEngine::new(cfg, lcl, 100, 0);

        let prop = Proposal::new_initial(pk.node_id(), lcl_hash, Hash256([0x33; 32]), 110, 102);
        let valid = PeerProposal::sign_new(prop, &pk, &sk).unwrap();

        // Forged proposal (mutated close_time) must be rejected when sig_preverified == false.
        let mut forged = valid.clone();
        forged.proposal.close_time += 10;
        assert!(engine.peer_proposal(102, forged.clone()).is_err());
        assert!(engine
            .peer_proposal_with_preverified(102, forged, false)
            .is_err());
        assert!(engine.peer_proposals().is_empty());

        // Mismatched node_id is still rejected even if sig_preverified == true.
        let mut bad_id = valid.clone();
        bad_id.proposal.node_id[0] ^= 0xFF;
        assert!(engine
            .peer_proposal_with_preverified(102, bad_id, true)
            .is_err());

        // Valid preverified proposal is accepted without redundant signature re-verification.
        let actions = engine
            .peer_proposal_with_preverified(102, valid, true)
            .expect("preverified proposal should be accepted");
        assert!(actions
            .iter()
            .any(|a| matches!(a, ConsensusAction::RelayProposal(_))));
        assert_eq!(engine.peer_proposals().len(), 1);
    }

    #[test]
    fn wrong_ledger_advances_base_on_newer_quorum_validated_ledger() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("wl-advance-{i}")))
            .collect();
        let unl: Vec<_> = keys.iter().map(|(pk, _)| *pk).collect();
        let l1 = make_genesis();
        let l2 = LedgerHeader {
            ledger_seq: 10,
            parent_hash: [0x19; 32],
            account_hash: [0x22; 32],
            hash: [0x22; 32],
            ..LedgerHeader::default()
        };
        let l3 = LedgerHeader {
            ledger_seq: 11,
            parent_hash: l2.hash,
            account_hash: [0x33; 32],
            hash: [0x33; 32],
            ..LedgerHeader::default()
        };

        let cfg = ConsensusConfig {
            trusted_unl: unl,
            ..ConsensusConfig::default()
        };
        let mut engine = ConsensusEngine::new(cfg, l1, 100, 0);

        let send_vals = |eng: &mut ConsensusEngine, seq: u32, hash: Hash256, t: u32| {
            for (idx, (pk, sk)) in keys.iter().take(4).enumerate() {
                let v = SignedValidation::build_and_sign(
                    &ValidationPayload {
                        ledger_seq: seq,
                        ledger_hash: hash,
                        signing_time: t,
                        is_full: true,
                        consensus_hash: None,
                        close_time: Some(t),
                        cookie: Some(idx as u64 + 1),
                        validated_hash: None,
                        load_fee: None,
                        server_version: None,
                        base_fee_drops: None,
                        reserve_base_drops: None,
                        reserve_increment_drops: None,
                        amendments: None,
                    },
                    pk,
                    sk,
                )
                .unwrap();
                let _ = eng.peer_validation(t, v);
            }
        };

        // Quorum validates l2 (seq 10), then moves on to l3 (seq 11) before l2 finishes downloading.
        send_vals(&mut engine, 10, l2.hash256(), 101);
        let _ = engine.timer_entry(101, 1_000);
        assert_eq!(engine.mode(), ConsensusMode::WrongLedger);

        send_vals(&mut engine, 11, l3.hash256(), 104);
        let _ = engine.timer_entry(104, 4_000);
        assert_eq!(engine.mode(), ConsensusMode::WrongLedger);

        // l2 arrives after preferred already moved to l3: must advance base LCL to l2
        // and emit SwitchedLedger(l2) while remaining in WrongLedger for l3.
        let acts_l2 = engine.on_ledger_acquired(105, 5_000, l2.clone());
        assert_eq!(engine.mode(), ConsensusMode::WrongLedger);
        assert_eq!(engine.prev_ledger().ledger_seq, 10);
        assert!(acts_l2.iter().any(
            |a| matches!(a, ConsensusAction::SwitchedLedger(h) if h.hash256() == l2.hash256())
        ));

        // Now l3 arrives quickly (tiny delta from l2): exits WrongLedger -> SwitchedLedger.
        let acts_l3 = engine.on_ledger_acquired(106, 6_000, l3.clone());
        assert_eq!(engine.mode(), ConsensusMode::SwitchedLedger);
        assert_eq!(engine.prev_ledger().ledger_seq, 11);
        assert!(acts_l3.iter().any(
            |a| matches!(a, ConsensusAction::SwitchedLedger(h) if h.hash256() == l3.hash256())
        ));
    }

    #[test]
    fn trust_checked_before_signature_skew_rejected_and_anti_double_sign_seeded() {
        let trusted_sk = NodePrivateKey::from_bytes([0x11; 32]);
        let trusted_pk = trusted_sk.derive_public_key(KeyType::Ed25519).unwrap();
        let untrusted_sk = NodePrivateKey::from_bytes([0x22; 32]);
        let untrusted_pk = untrusted_sk.derive_public_key(KeyType::Ed25519).unwrap();

        let cfg = ConsensusConfig {
            trusted_unl: vec![trusted_pk],
            require_trusted_proposals: true,
            ..ConsensusConfig::default()
        };
        let hdr = LedgerHeader {
            ledger_seq: 100,
            ..Default::default()
        };
        let mut engine = ConsensusEngine::new(cfg, hdr.clone(), 1_000, 0);

        // 1. Untrusted proposal with garbage signature must fail as UntrustedValidator
        //    BEFORE signature verification runs.
        let bad_untrusted = PeerProposal {
            proposal: Proposal {
                node_id: untrusted_pk.node_id(),
                prev_ledger: hdr.hash256(),
                position: Hash256([0xAA; 32]),
                propose_seq: 0,
                close_time: 1_000,
                time_seen: 1_000,
            },
            public_key: untrusted_pk,
            signature: vec![0xDE, 0xAD, 0xBE, 0xEF],
        };
        let err = engine
            .peer_proposal_with_preverified(1_000, bad_untrusted, false)
            .unwrap_err();
        assert!(matches!(err, ConsensusError::UntrustedValidator(_)));

        // 2. Trusted proposal with wildly skewed close_time (> 300s) is rejected.
        let skewed = PeerProposal {
            proposal: Proposal {
                node_id: trusted_pk.node_id(),
                prev_ledger: hdr.hash256(),
                position: Hash256([0xBB; 32]),
                propose_seq: 0,
                close_time: 1_000 + MAX_PROPOSAL_CLOSE_TIME_SKEW_S + 50,
                time_seen: 1_000,
            },
            public_key: trusted_pk,
            signature: vec![0xDE, 0xAD],
        };
        let err = engine
            .peer_proposal_with_preverified(1_000, skewed, false)
            .unwrap_err();
        assert!(matches!(err, ConsensusError::InvalidProposal(_)));

        // 3. Seeded anti-double-sign watermark blocks re-validating <= seeded seq.
        engine.seed_last_validation(100, 1_000);
        assert!(!engine
            .validation_tracker_mut()
            .would_allow_validate_seq(1_005, 100));
        assert!(engine
            .validation_tracker_mut()
            .would_allow_validate_seq(1_005, 101));
        // Non-mutating check must not advance the enforcer.
        assert!(engine
            .validation_tracker_mut()
            .would_allow_validate_seq(1_005, 101));
        assert!(!engine.validation_tracker_mut().can_validate_seq(1_005, 100));
        assert!(engine.validation_tracker_mut().can_validate_seq(1_005, 101));
        assert!(!engine
            .validation_tracker_mut()
            .would_allow_validate_seq(1_005, 101));
    }

    #[test]
    fn spoofed_validation_max_seq_cannot_poison_validated_seq() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("crit01-val-{i}")))
            .collect();
        let unl: Vec<_> = keys.iter().map(|(pk, _)| *pk).collect();
        let l1 = make_genesis();
        let l2 = LedgerHeader {
            ledger_seq: 2,
            parent_hash: l1.hash,
            account_hash: [0x22; 32],
            hash: [0x22; 32],
            ..LedgerHeader::default()
        };
        let l2_hash = l2.hash256();

        let cfg = ConsensusConfig {
            trusted_unl: unl,
            ..ConsensusConfig::default()
        };
        let mut engine = ConsensusEngine::new(cfg, l1, 100, 0);
        let _ = engine.on_ledger_acquired(101, 1_000, l2);

        // Quorum (4/5) validates l2 at its true ledger_seq = 2.
        let mut validated_emitted = false;
        for (idx, (pk, sk)) in keys.iter().take(4).enumerate() {
            let v = SignedValidation::build_and_sign(
                &ValidationPayload {
                    ledger_seq: 2,
                    ledger_hash: l2_hash,
                    signing_time: 102,
                    is_full: true,
                    consensus_hash: None,
                    close_time: Some(102),
                    cookie: Some(idx as u64 + 1),
                    validated_hash: None,
                    load_fee: None,
                    server_version: None,
                    base_fee_drops: None,
                    reserve_base_drops: None,
                    reserve_increment_drops: None,
                    amendments: None,
                },
                pk,
                sk,
            )
            .unwrap();
            let acts = engine.peer_validation(102, v).unwrap();
            if acts.iter().any(|a| {
                matches!(
                    a,
                    ConsensusAction::LedgerValidated {
                        ledger_hash,
                        ledger_seq: 2,
                    } if *ledger_hash == l2_hash
                )
            }) {
                validated_emitted = true;
            }
        }
        assert!(validated_emitted);
        assert_eq!(engine.validated_seq, 2);

        // 1) Untrusted peer sends a valid STValidation with ledger_seq = u32::MAX for l2_hash.
        let (untrusted_pk, untrusted_sk) = make_key("crit01-untrusted");
        let spoofed_untrusted = SignedValidation::build_and_sign(
            &ValidationPayload {
                ledger_seq: u32::MAX,
                ledger_hash: l2_hash,
                signing_time: 103,
                is_full: true,
                consensus_hash: None,
                close_time: Some(103),
                cookie: Some(99),
                validated_hash: None,
                load_fee: None,
                server_version: None,
                base_fee_drops: None,
                reserve_base_drops: None,
                reserve_increment_drops: None,
                amendments: None,
            },
            &untrusted_pk,
            &untrusted_sk,
        )
        .unwrap();
        let acts = engine.peer_validation(103, spoofed_untrusted).unwrap();
        assert!(!acts
            .iter()
            .any(|a| matches!(a, ConsensusAction::LedgerValidated { .. })));
        assert_eq!(engine.validated_seq, 2);

        // 2) Even a Byzantine 5th trusted validator sending ledger_seq = u32::MAX for l2_hash
        //    must NOT poison validated_seq or emit a forged LedgerValidated.
        let (byz_pk, byz_sk) = &keys[4];
        let spoofed_trusted = SignedValidation::build_and_sign(
            &ValidationPayload {
                ledger_seq: u32::MAX,
                ledger_hash: l2_hash,
                signing_time: 104,
                is_full: true,
                consensus_hash: None,
                close_time: Some(104),
                cookie: Some(100),
                validated_hash: None,
                load_fee: None,
                server_version: None,
                base_fee_drops: None,
                reserve_base_drops: None,
                reserve_increment_drops: None,
                amendments: None,
            },
            byz_pk,
            byz_sk,
        )
        .unwrap();
        let acts = engine.peer_validation(104, spoofed_trusted).unwrap();
        assert!(!acts
            .iter()
            .any(|a| matches!(a, ConsensusAction::LedgerValidated { .. })));
        assert_eq!(engine.validated_seq, 2);
    }

    #[test]
    fn ephemeral_manifest_signed_proposal_passes_full_verification() {
        let (master_pk, _master_sk) = make_key("high01-master");
        let (eph_pk, eph_sk) = make_key("high01-ephemeral");
        assert_ne!(master_pk.node_id(), eph_pk.node_id());

        let lcl = make_genesis();
        let lcl_hash = lcl.hash256();
        let mut engine = ConsensusEngine::new(ConsensusConfig::default(), lcl, 100, 0);

        let mut masters = std::collections::HashMap::new();
        masters.insert(master_pk, eph_pk);
        engine.set_validator_signers(&masters);

        let prop = Proposal::new_initial(eph_pk.node_id(), lcl_hash, Hash256([0x44; 32]), 110, 102);
        let signed = PeerProposal::sign_new(prop, &eph_pk, &eph_sk).unwrap();

        let actions = engine
            .peer_proposal_with_preverified(102, signed, false)
            .expect("ephemeral manifest-signed proposal must pass verification");
        assert!(actions
            .iter()
            .any(|a| matches!(a, ConsensusAction::RelayProposal(p) if p.proposal.node_id == master_pk.node_id())));
        assert!(engine.peer_proposals().contains_key(&master_pk.node_id()));
        assert!(!engine.peer_proposals().contains_key(&eph_pk.node_id()));
    }

    #[test]
    fn untrusted_validation_flood_does_not_grow_tracker_maps() {
        let (trusted_pk, _trusted_sk) = make_key("high02-trusted");
        let lcl = make_genesis();
        let cfg = ConsensusConfig {
            trusted_unl: vec![trusted_pk],
            ..ConsensusConfig::default()
        };
        let mut engine = ConsensusEngine::new(cfg, lcl, 100, 0);

        for i in 0..32u32 {
            let (upk, usk) = make_key(&format!("high02-attacker-{i}"));
            let mut val = SignedValidation::build_and_sign(
                &ValidationPayload {
                    ledger_seq: 10 + i,
                    ledger_hash: Hash256([(i + 1) as u8; 32]),
                    signing_time: 102,
                    is_full: true,
                    consensus_hash: None,
                    close_time: Some(102),
                    cookie: Some(i as u64 + 1),
                    validated_hash: None,
                    load_fee: None,
                    server_version: None,
                    base_fee_drops: None,
                    reserve_base_drops: None,
                    reserve_increment_drops: None,
                    amendments: None,
                },
                &upk,
                &usk,
            )
            .unwrap();

            // Direct peer_validation_verified must drop untrusted before inserting.
            let acts = engine.peer_validation_verified(102, val.clone());
            assert!(acts.is_empty());

            // peer_validation must also reject untrusted BEFORE signature verification
            // (garbage signature still returns Ok(empty) rather than InvalidValidation).
            val.raw_bytes = vec![0xDE, 0xAD, 0xBE, 0xEF];
            let acts = engine.peer_validation(102, val).unwrap();
            assert!(acts.is_empty());
        }

        let tracker = engine.validation_tracker();
        assert!(tracker.current_validations().is_empty());
        assert_eq!(tracker.by_ledger_len(), 0);
        assert_eq!(tracker.by_seq_len(), 0);
        assert_eq!(tracker.seq_enforcers_len(), 0);
    }

    #[test]
    fn phase_open_does_not_close_early_from_prior_ledger_validations() {
        let keys: Vec<(NodePublicKey, NodePrivateKey)> = (0..5)
            .map(|i| make_key(&format!("open-pace-{i}")))
            .collect();
        let unl: Vec<NodePublicKey> = keys.iter().map(|(pk, _)| *pk).collect();

        let genesis = make_genesis();
        let mut l2 = make_genesis();
        l2.ledger_seq = 2;
        l2.parent_hash = genesis.hash;
        l2.close_time = 100;
        l2.parent_close_time = 90;
        l2.close_time_resolution = 10;
        l2.close_flags = 0; // close_agree = true
        l2.hash = [0x22; 32];
        let l2_hash = l2.hash256();

        let mut cfg = ConsensusConfig {
            validator_keys: Some((keys[0].0, keys[0].1.clone())),
            trusted_unl: unl,
            ..ConsensusConfig::default()
        };
        cfg.parms.enforce_resolution_idle_floor = false;

        let mut engine = ConsensusEngine::new(cfg, l2.clone(), 100, 0);
        engine.register_ledger_header(genesis);
        engine.register_ledger_header(l2.clone());
        engine.prev_proposers = 4;

        // 4 peer full validations on the already-closed prior ledger L2.
        for (idx, (pk, sk)) in keys.iter().skip(1).enumerate() {
            let val = SignedValidation::build_and_sign(
                &ValidationPayload {
                    ledger_seq: 2,
                    ledger_hash: l2_hash,
                    signing_time: 100,
                    is_full: true,
                    consensus_hash: None,
                    close_time: Some(100),
                    cookie: Some(idx as u64 + 1),
                    validated_hash: None,
                    load_fee: None,
                    server_version: None,
                    base_fee_drops: None,
                    reserve_base_drops: None,
                    reserve_increment_drops: None,
                    amendments: None,
                },
                pk,
                sk,
            )
            .unwrap();
            let _ = engine.peer_validation(100, val).unwrap();
        }

        // At +1s with empty open_txs and zero peer proposals for L3, must stay Open.
        let _ = engine.timer_entry(101, 1_000);
        assert_eq!(engine.phase(), ConsensusPhase::Open);

        // Even with a pending tx, at +1.5s (< ledger_min_close_ms = 2s), must still stay Open.
        let _ = engine.open_txs.insert_raw(vec![0xAB; 32]);
        let _ = engine.timer_entry(101, 1_500);
        assert_eq!(engine.phase(), ConsensusPhase::Open);

        // Once > prev_proposers / 2 (3) peers validate a descendant L3 of L2, close triggers early.
        let mut l3 = l2.clone();
        l3.ledger_seq = 3;
        l3.parent_hash = l2.hash;
        l3.close_time = 102;
        l3.parent_close_time = l2.close_time;
        l3.hash = [0x33; 32];
        engine.register_ledger_header(l3.clone());
        for (idx, (pk, sk)) in keys.iter().skip(1).take(3).enumerate() {
            let val = SignedValidation::build_and_sign(
                &ValidationPayload {
                    ledger_seq: 3,
                    ledger_hash: l3.hash256(),
                    signing_time: 101,
                    is_full: true,
                    consensus_hash: None,
                    close_time: Some(102),
                    cookie: Some(idx as u64 + 10),
                    validated_hash: None,
                    load_fee: None,
                    server_version: None,
                    base_fee_drops: None,
                    reserve_base_drops: None,
                    reserve_increment_drops: None,
                    amendments: None,
                },
                pk,
                sk,
            )
            .unwrap();
            let _ = engine.peer_validation(101, val).unwrap();
        }

        let _ = engine.timer_entry(101, 1_600);
        assert_eq!(engine.phase(), ConsensusPhase::Establish);
    }

    #[test]
    fn out_of_quorum_validation_cap_bounds_watermark_and_resumes_on_quorum_return() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("quorum-cap-val-{i}")))
            .collect();
        let unl: Vec<_> = keys.iter().map(|(pk, _)| *pk).collect();
        let start_s = 20_000u32;
        let mut l10 = make_genesis();
        l10.ledger_seq = 10;
        l10.validated = true;
        l10.close_time = start_s;
        l10.hash = xrpl_crypto::sha512_half(b"quorum-cap-l10");

        let mut engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some(keys[0].clone()),
                parms: ConsensusParms::rippled_modern(),
                trusted_unl: unl,
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 9,
                quorum_override: None,
            },
            l10.clone(),
            start_s,
            0,
        );
        assert_eq!(engine.validation_tracker().quorum(), 4);

        let make_child = |parent: &LedgerHeader, seq: u32, close_time: u32| -> LedgerHeader {
            let mut h = parent.clone();
            h.ledger_seq = seq;
            h.parent_hash = parent.hash;
            h.parent_close_time = parent.close_time;
            h.close_time = close_time;
            h.validated = false;
            h.hash = xrpl_crypto::sha512_half(&seq.to_be_bytes());
            h
        };

        let feed_peer_proposals =
            |eng: &mut ConsensusEngine, peer_indices: &[usize], prev_hash: Hash256, now_s: u32| {
                let empty_tx_hash = TxSet::new().id();
                for &idx in peer_indices {
                    let (pk, sk) = &keys[idx];
                    let prop =
                        Proposal::new_initial(pk.node_id(), prev_hash, empty_tx_hash, now_s, now_s);
                    let signed = PeerProposal::sign_new(prop, pk, sk).unwrap();
                    let _ = eng.peer_proposal(now_s, signed).unwrap();
                }
            };

        let mut prev = l10;
        let mut now_s = start_s;
        let mut mono_ms = 0u64;

        // Ledgers 11 and 12: only 2 peers + self = 3 < quorum 4, but gap <= 2 so still signs.
        for seq in 11..=12 {
            now_s += 4;
            mono_ms += 4_000;
            feed_peer_proposals(&mut engine, &[1, 2], prev.hash256(), now_s);
            let _ = engine.simulate(now_s, mono_ms, Some(100));
            let closed = make_child(&prev, seq, now_s);
            let actions = engine
                .on_ledger_closed(now_s, mono_ms, closed.clone())
                .unwrap();
            assert!(
                actions.iter().any(
                    |a| matches!(a, ConsensusAction::BroadcastValidation(v) if v.ledger_seq == seq)
                ),
                "expected BroadcastValidation for seq={seq} within max_unvalidated_gap"
            );
            let _ = engine.start_round(now_s, mono_ms, closed.hash256(), closed.clone(), &[], true);
            prev = closed;
        }

        // Ledger 13: gap = 3 > 2 AND participating_trusted = 3 < quorum 4 -> validation paused!
        now_s += 4;
        mono_ms += 4_000;
        feed_peer_proposals(&mut engine, &[1, 2], prev.hash256(), now_s);
        let _ = engine.simulate(now_s, mono_ms, Some(100));
        let l13 = make_child(&prev, 13, now_s);
        let actions_13 = engine
            .on_ledger_closed(now_s, mono_ms, l13.clone())
            .unwrap();
        assert!(
            !actions_13
                .iter()
                .any(|a| matches!(a, ConsensusAction::BroadcastValidation(_))),
            "must pause validation signing when out of quorum past max_unvalidated_gap"
        );
        // Watermark must NOT have advanced to 13 (stays bounded at 12).
        assert!(engine
            .validation_tracker()
            .would_allow_validate_seq(now_s, 13));
        let _ = engine.start_round(now_s, mono_ms, l13.hash256(), l13.clone(), &[], true);
        prev = l13;

        // Ledger 14: 3rd peer returns (3 peers + self = 4 >= quorum 4) -> immediately resumes!
        now_s += 4;
        mono_ms += 4_000;
        feed_peer_proposals(&mut engine, &[1, 2, 3], prev.hash256(), now_s);
        let _ = engine.simulate(now_s, mono_ms, Some(100));
        let l14 = make_child(&prev, 14, now_s);
        let actions_14 = engine
            .on_ledger_closed(now_s, mono_ms, l14.clone())
            .unwrap();
        assert!(
            actions_14.iter().any(
                |a| matches!(a, ConsensusAction::BroadcastValidation(v) if v.ledger_seq == 14)
            ),
            "must immediately resume validation signing once quorum proposers participate"
        );
    }

    #[test]
    fn seed_last_validation_below_watermark_enters_observing_until_synced_past_watermark() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("watermark-boot-val-{i}")))
            .collect();
        let unl: Vec<_> = keys.iter().map(|(pk, _)| *pk).collect();
        let start_s = 30_000u32;
        let mut l10 = make_genesis();
        l10.ledger_seq = 10;
        l10.validated = true;
        l10.close_time = start_s;
        l10.hash = xrpl_crypto::sha512_half(b"watermark-boot-l10");

        let mut engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some(keys[0].clone()),
                parms: ConsensusParms::rippled_modern(),
                trusted_unl: unl,
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 11,
                quorum_override: None,
            },
            l10.clone(),
            start_s,
            0,
        );
        assert_eq!(engine.mode(), ConsensusMode::Proposing);

        // Seeding watermark 14 while booted at 10 (next_seq = 11 <= 14) switches to Observing.
        engine.seed_last_validation(14, start_s);
        assert_eq!(engine.mode(), ConsensusMode::Observing);

        // Starting a round on ledger 13 (next_seq = 14 <= 14) stays Observing.
        let mut l13 = l10.clone();
        l13.ledger_seq = 13;
        l13.hash = xrpl_crypto::sha512_half(b"watermark-boot-l13");
        let _ = engine.start_round(start_s + 12, 12_000, l13.hash256(), l13, &[], true);
        assert_eq!(engine.mode(), ConsensusMode::Observing);

        // Starting a round on ledger 14 (next_seq = 15 > 14) automatically resumes Proposing.
        let mut l14 = l10;
        l14.ledger_seq = 14;
        l14.hash = xrpl_crypto::sha512_half(b"watermark-boot-l14");
        let _ = engine.start_round(start_s + 16, 16_000, l14.hash256(), l14, &[], true);
        assert_eq!(engine.mode(), ConsensusMode::Proposing);
    }

    #[test]
    fn start_round_resolves_known_parent_before_watermark_check_and_handles_u32_max() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("resolved-parent-val-{i}")))
            .collect();
        let unl: Vec<_> = keys.iter().map(|(pk, _)| *pk).collect();
        let start_s = 35_000u32;
        let mut l10 = make_genesis();
        l10.ledger_seq = 10;
        l10.validated = true;
        l10.close_time = start_s;
        l10.hash = xrpl_crypto::sha512_half(b"resolved-parent-l10");

        let mut engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some(keys[0].clone()),
                parms: ConsensusParms::rippled_modern(),
                trusted_unl: unl,
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 12,
                quorum_override: None,
            },
            l10.clone(),
            start_s,
            0,
        );
        engine.seed_last_validation(14, start_s);
        assert_eq!(engine.mode(), ConsensusMode::Observing);

        // Register a known parent ledger 15 (> watermark 14) and a known parent ledger 12 (< 14).
        let mut l15 = l10.clone();
        l15.ledger_seq = 15;
        l15.hash = xrpl_crypto::sha512_half(b"resolved-parent-l15");
        let mut l12 = l10.clone();
        l12.ledger_seq = 12;
        l12.hash = xrpl_crypto::sha512_half(b"resolved-parent-l12");
        engine.register_ledger_header(l15.clone());
        engine.register_ledger_header(l12.clone());

        // Passing stale header l10 with prev_ledger_id = l15 resolves to l15 -> Proposing!
        let _ = engine.start_round(start_s + 4, 4_000, l15.hash256(), l10.clone(), &[], true);
        assert_eq!(engine.mode(), ConsensusMode::Proposing);

        // Passing header l15 with prev_ledger_id = l12 resolves to l12 (<= watermark) -> Observing!
        let _ = engine.start_round(start_s + 8, 8_000, l12.hash256(), l15, &[], true);
        assert_eq!(engine.mode(), ConsensusMode::Observing);

        // Sequence exhaustion at u32::MAX must not wrap or saturate into Proposing.
        let mut lmax = l10;
        lmax.ledger_seq = u32::MAX;
        lmax.hash = xrpl_crypto::sha512_half(b"resolved-parent-lmax");
        let _ = engine.start_round(start_s + 12, 12_000, lmax.hash256(), lmax, &[], true);
        assert_eq!(engine.mode(), ConsensusMode::Observing);
    }

    /// Drives a deterministic 5-validator network with real `timer_entry`, proposal/validation
    /// broadcast, ledger closing, and `AcquireLedger` delivery (no `simulate()`).
    fn step_multi_validator_network(
        engines: &mut [ConsensusEngine],
        online: &[bool],
        known_ledgers: &mut BTreeMap<Hash256, LedgerHeader>,
        max_signed_seq: &mut [u32],
        now_s: u32,
        mono_ms: u64,
    ) {
        let mut proposals: Vec<(usize, PeerProposal)> = Vec::new();
        let mut validations: Vec<(usize, SignedValidation)> = Vec::new();
        let mut closes: Vec<(usize, CloseLedgerRequest)> = Vec::new();
        let mut acquires: Vec<(usize, Hash256)> = Vec::new();

        for (i, eng) in engines.iter_mut().enumerate() {
            if !online[i] {
                continue;
            }
            for action in eng.timer_entry(now_s, mono_ms) {
                match action {
                    ConsensusAction::BroadcastProposal(p) => proposals.push((i, p)),
                    ConsensusAction::BroadcastValidation(v) => {
                        assert!(
                            v.ledger_seq > max_signed_seq[i],
                            "node {i} double-signed seq {} <= {}",
                            v.ledger_seq,
                            max_signed_seq[i]
                        );
                        max_signed_seq[i] = v.ledger_seq;
                        validations.push((i, v));
                    }
                    ConsensusAction::CloseLedger(req) => closes.push((i, req)),
                    ConsensusAction::AcquireLedger { ledger_hash, .. } => {
                        acquires.push((i, ledger_hash));
                    }
                    _ => {}
                }
            }
        }

        // Execute closed ledgers deterministically from (parent_hash, ledger_seq, close_time).
        for (i, req) in closes {
            let mut closed = req.parent_header.clone();
            closed.ledger_seq = req.parent_header.ledger_seq + 1;
            closed.parent_hash = req.parent_header.hash;
            closed.parent_close_time = req.parent_header.close_time;
            closed.close_time = req.close_time;
            closed.close_time_resolution = req.close_time_resolution;
            closed.close_flags = if req.close_time_agreed { 0 } else { 1 };
            closed.validated = false;
            let mut preimage = Vec::with_capacity(40);
            preimage.extend_from_slice(&closed.parent_hash);
            preimage.extend_from_slice(&closed.ledger_seq.to_be_bytes());
            preimage.extend_from_slice(&closed.close_time.to_be_bytes());
            closed.hash = xrpl_crypto::sha512_half(&preimage);
            known_ledgers.insert(closed.hash256(), closed.clone());

            let post = engines[i]
                .on_ledger_closed(now_s, mono_ms, closed.clone())
                .unwrap();
            for action in post {
                if let ConsensusAction::BroadcastValidation(v) = action {
                    assert!(
                        v.ledger_seq > max_signed_seq[i],
                        "node {i} double-signed seq {} <= {}",
                        v.ledger_seq,
                        max_signed_seq[i]
                    );
                    max_signed_seq[i] = v.ledger_seq;
                    validations.push((i, v));
                }
            }
            if engines[i].phase() == ConsensusPhase::Accepted {
                let _ = engines[i].start_round(now_s, mono_ms, closed.hash256(), closed, &[], true);
            }
        }

        // Deliver proposals to all other online nodes.
        for (sender, prop) in proposals {
            for (j, eng) in engines.iter_mut().enumerate() {
                if j != sender && online[j] {
                    let _ = eng.peer_proposal(now_s, prop.clone());
                }
            }
        }

        // Deliver validations to all other online nodes (and fulfill any AcquireLedger).
        for (sender, val) in validations {
            for (j, eng) in engines.iter_mut().enumerate() {
                if j != sender && online[j] {
                    for action in eng.peer_validation(now_s, val.clone()).unwrap_or_default() {
                        if let ConsensusAction::AcquireLedger { ledger_hash, .. } = action {
                            acquires.push((j, ledger_hash));
                        }
                    }
                }
            }
        }

        // Fulfill AcquireLedger requests from the shared network ledger store.
        for (node_idx, hash) in acquires {
            if online[node_idx] {
                if let Some(hdr) = known_ledgers.get(&hash).cloned() {
                    let _ = engines[node_idx].on_ledger_acquired(now_s, mono_ms, hdr);
                }
            }
        }
    }

    #[test]
    fn multi_validator_quorum_loss_caps_watermark_and_recovers_on_reconnect() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("mv-quorum-loss-{i}")))
            .collect();
        let unl: Vec<_> = keys.iter().map(|(pk, _)| *pk).collect();
        let parms = ConsensusParms {
            enforce_resolution_idle_floor: false,
            ledger_min_close_ms: 1_000,
            ledger_idle_interval_ms: 1_000,
            ledger_min_consensus_ms: 1_000,
            ledger_max_consensus_ms: 4_000,
            av_min_consensus_time_ms: 1_000,
            av_min_rounds: 1,
            ..ConsensusParms::rippled_modern()
        };

        let start_s = 40_000u32;
        let mut l10 = make_genesis();
        l10.ledger_seq = 10;
        l10.validated = true;
        l10.close_time = start_s;
        l10.hash = xrpl_crypto::sha512_half(b"mv-quorum-loss-l10");

        let mut known_ledgers = BTreeMap::new();
        known_ledgers.insert(l10.hash256(), l10.clone());

        let mut engines: Vec<_> = (0..5)
            .map(|i| {
                ConsensusEngine::new(
                    ConsensusConfig {
                        validator_keys: Some(keys[i].clone()),
                        parms: parms.clone(),
                        trusted_unl: unl.clone(),
                        proposing: true,
                        require_trusted_proposals: true,
                        validation_cookie: (i as u64) + 1,
                        quorum_override: None,
                    },
                    l10.clone(),
                    start_s,
                    0,
                )
            })
            .collect();
        let mut online = [true; 5];
        let mut max_signed_seq = [10u32; 5];
        let mut mono_ms = 0u64;

        // Phase 1: All 5 online -> validate up to ledger 12.
        for _ in 0..200 {
            mono_ms += 250;
            let now_s = start_s + (mono_ms / 1_000) as u32;
            step_multi_validator_network(
                &mut engines,
                &online,
                &mut known_ledgers,
                &mut max_signed_seq,
                now_s,
                mono_ms,
            );
            if engines
                .iter()
                .all(|e| e.validated_ledger().is_some_and(|(s, _)| s >= 12))
            {
                break;
            }
        }
        let pre_partition_val_seq = engines[0]
            .validated_ledger()
            .expect("phase 1 validated ledger")
            .0;
        assert!(pre_partition_val_seq >= 12);

        // Phase 2: Partition! Nodes 3 & 4 go offline (only 3/5 remain < quorum 4).
        online[3] = false;
        online[4] = false;
        for _ in 0..400 {
            mono_ms += 250;
            let now_s = start_s + (mono_ms / 1_000) as u32;
            step_multi_validator_network(
                &mut engines,
                &online,
                &mut known_ledgers,
                &mut max_signed_seq,
                now_s,
                mono_ms,
            );
            if engines[0].prev_ledger().ledger_seq >= pre_partition_val_seq + 8 {
                break;
            }
        }
        assert!(
            engines[0].prev_ledger().ledger_seq >= pre_partition_val_seq + 8,
            "online partition should advance unvalidated ledgers"
        );
        // Watermark MUST remain bounded at <= pre_partition_val_seq + 2 (sub-second cap = 4).
        for (i, signed_seq) in max_signed_seq.iter().enumerate().take(3) {
            assert!(
                *signed_seq <= pre_partition_val_seq + 2,
                "node {i} watermark {} exceeded cap {}",
                signed_seq,
                pre_partition_val_seq + 2
            );
        }

        // Phase 3: Node 3 reconnects WITHOUT manual `start_round` injection.
        // It must automatically discover the active partition's tip via peer proposals,
        // acquire it via `AcquireLedger`, catch up, and restore 4/5 validated quorum.
        online[3] = true;

        let target_val_seq = pre_partition_val_seq + 9;
        let mut recovered = false;
        for _ in 0..300 {
            mono_ms += 250;
            let now_s = start_s + (mono_ms / 1_000) as u32;
            step_multi_validator_network(
                &mut engines,
                &online,
                &mut known_ledgers,
                &mut max_signed_seq,
                now_s,
                mono_ms,
            );
            let vals: Vec<_> = (0..4)
                .filter_map(|i| engines[i].validated_ledger())
                .collect();
            if vals.len() == 4
                && vals.iter().all(|(s, _)| *s >= target_val_seq)
                && vals.windows(2).all(|w| w[0] == w[1])
            {
                recovered = true;
                break;
            }
        }
        assert!(
            recovered,
            "4/5 validators must resume validating and converge on a common validated ledger after quorum returns; states: {:?}",
            (0..4)
                .map(|i| (
                    i,
                    engines[i].mode(),
                    engines[i].phase(),
                    engines[i].prev_ledger().ledger_seq,
                    engines[i].prev_ledger_id(),
                    engines[i].peer_proposals().len(),
                    max_signed_seq[i],
                    engines[i].validated_ledger(),
                ))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn multi_validator_simultaneous_restart_below_watermark_recovers() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("mv-restart-wm-{i}")))
            .collect();
        let unl: Vec<_> = keys.iter().map(|(pk, _)| *pk).collect();
        let parms = ConsensusParms {
            enforce_resolution_idle_floor: false,
            ledger_min_close_ms: 1_000,
            ledger_idle_interval_ms: 1_000,
            ledger_min_consensus_ms: 1_000,
            ledger_max_consensus_ms: 4_000,
            av_min_consensus_time_ms: 1_000,
            av_min_rounds: 1,
            ..ConsensusParms::rippled_modern()
        };

        let start_s = 50_000u32;
        let mut l10 = make_genesis();
        l10.ledger_seq = 10;
        l10.validated = true;
        l10.close_time = start_s;
        l10.hash = xrpl_crypto::sha512_half(b"mv-restart-wm-l10");

        let mut known_ledgers = BTreeMap::new();
        known_ledgers.insert(l10.hash256(), l10.clone());

        // Heterogeneous watermarks ahead of durable validated ledger 10.
        let seeded_watermarks = [14u32, 14, 14, 14, 12];
        let mut engines: Vec<_> = (0..5)
            .map(|i| {
                let mut eng = ConsensusEngine::new(
                    ConsensusConfig {
                        validator_keys: Some(keys[i].clone()),
                        parms: parms.clone(),
                        trusted_unl: unl.clone(),
                        proposing: true,
                        require_trusted_proposals: true,
                        validation_cookie: (i as u64) + 10,
                        quorum_override: None,
                    },
                    l10.clone(),
                    start_s,
                    0,
                );
                eng.seed_last_validation(seeded_watermarks[i], start_s);
                assert_eq!(
                    eng.mode(),
                    ConsensusMode::Observing,
                    "node {i} must boot in Observing when below watermark"
                );
                eng
            })
            .collect();

        let online = [true; 5];
        let mut max_signed_seq = seeded_watermarks;
        let mut mono_ms = 0u64;
        let mut recovered = false;

        for _ in 0..400 {
            mono_ms += 250;
            let now_s = start_s + (mono_ms / 1_000) as u32;
            step_multi_validator_network(
                &mut engines,
                &online,
                &mut known_ledgers,
                &mut max_signed_seq,
                now_s,
                mono_ms,
            );
            let vals: Vec<_> = engines
                .iter()
                .filter_map(|e| e.validated_ledger())
                .collect();
            if vals.len() == 5
                && vals.iter().all(|(s, _)| *s >= 16)
                && vals.windows(2).all(|w| w[0] == w[1])
                && engines.iter().all(|e| e.mode() == ConsensusMode::Proposing)
            {
                recovered = true;
                break;
            }
        }
        assert!(
            recovered,
            "all 5 validators must exit Observing and converge on a common validated ledger > 14; states: {:?}",
            engines
                .iter()
                .map(|e| (e.mode(), e.prev_ledger().ledger_seq, e.validated_ledger()))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn proposal_fallback_acquisition_rejects_non_advancing_ledger() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("prop-adv-guard-{i}")))
            .collect();
        let unl: Vec<_> = keys.iter().map(|(pk, _)| *pk).collect();
        let start_s = 60_000u32;
        let mut l9 = make_genesis();
        l9.ledger_seq = 9;
        l9.validated = true;
        l9.close_time = start_s - 4;
        l9.hash = xrpl_crypto::sha512_half(b"prop-adv-guard-l9");

        let mut engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some(keys[0].clone()),
                parms: ConsensusParms::rippled_modern(),
                trusted_unl: unl,
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 99,
                quorum_override: None,
            },
            l9.clone(),
            start_s - 4,
            0,
        );

        // Advance local LCL to unvalidated seq=10 while validated_seq stays at 9,
        // so `conflicts_with_validated` is false for seq=10 and `fails_proposal_advancement`
        // is isolated directly.
        let mut l10 = l9.clone();
        l10.ledger_seq = 10;
        l10.parent_hash = l9.hash;
        l10.validated = false;
        l10.close_time = start_s;
        l10.hash = xrpl_crypto::sha512_half(b"prop-adv-guard-l10");
        let _ = engine.start_round(start_s, 1_000, l10.hash256(), l10.clone(), &[], true);

        // 3/5 trusted peers propose on an unknown ledger hash that turns out to be
        // same-sequence (seq=10, conflicting fork) when acquired.
        let mut fake_same_seq = l10.clone();
        fake_same_seq.ledger_seq = 10;
        fake_same_seq.validated = false;
        fake_same_seq.hash = xrpl_crypto::sha512_half(b"prop-adv-guard-fake-same-seq");
        let fake_hash = fake_same_seq.hash256();

        let empty_tx = TxSet::new().id();
        for (pk, sk) in &keys[1..=3] {
            let prop = Proposal::new_initial(pk.node_id(), fake_hash, empty_tx, start_s, start_s);
            let signed = PeerProposal::sign_new(prop, pk, sk).unwrap();
            let _ = engine.peer_proposal(start_s, signed).unwrap();
        }

        // check_ledger enters WrongLedger to inspect the unknown hash.
        let actions = engine.timer_entry(start_s + 1, 1_000);
        assert_eq!(engine.mode(), ConsensusMode::WrongLedger);
        assert!(actions.iter().any(|a| matches!(
            a,
            ConsensusAction::AcquireLedger { ledger_hash, .. } if *ledger_hash == fake_hash
        )));

        // Acquiring the non-advancing same-seq header must NOT switch prev_ledger to fake_same_seq.
        let post = engine.on_ledger_acquired(start_s + 1, 1_100, fake_same_seq);
        assert!(
            !post.iter().any(
                |a| matches!(a, ConsensusAction::SwitchedLedger(h) if h.hash256() == fake_hash)
            ),
            "must reject non-advancing proposal-fallback acquisition"
        );
        assert_eq!(engine.prev_ledger_id(), l10.hash256());
        assert_eq!(engine.prev_ledger().ledger_seq, 10);
    }

    #[test]
    fn multi_validator_2_2_1_split_auto_heals_without_restart() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("mv-221-split-{i}")))
            .collect();
        let unl: Vec<_> = keys.iter().map(|(pk, _)| *pk).collect();
        let parms = ConsensusParms {
            enforce_resolution_idle_floor: false,
            ledger_min_close_ms: 1_000,
            ledger_idle_interval_ms: 1_000,
            ledger_min_consensus_ms: 1_000,
            ledger_max_consensus_ms: 4_000,
            av_min_consensus_time_ms: 1_000,
            av_min_rounds: 1,
            ..ConsensusParms::rippled_modern()
        };

        let start_s = 70_000u32;
        let mut l10 = make_genesis();
        l10.ledger_seq = 10;
        l10.validated = true;
        l10.close_time = start_s;
        l10.hash = xrpl_crypto::sha512_half(b"mv-221-split-l10");

        let mut known_ledgers = BTreeMap::new();
        known_ledgers.insert(l10.hash256(), l10.clone());

        let make_fork = |tag: &[u8]| -> LedgerHeader {
            let mut h = l10.clone();
            h.ledger_seq = 14;
            h.validated = false;
            h.close_time = start_s + 16;
            h.hash = xrpl_crypto::sha512_half(tag);
            h
        };
        let fork_a = make_fork(b"mv-221-fork-a");
        let fork_b = make_fork(b"mv-221-fork-b");
        let fork_c = make_fork(b"mv-221-fork-c");
        known_ledgers.insert(fork_a.hash256(), fork_a.clone());
        known_ledgers.insert(fork_b.hash256(), fork_b.clone());
        known_ledgers.insert(fork_c.hash256(), fork_c.clone());

        let mut engines: Vec<_> = (0..5)
            .map(|i| {
                let mut eng = ConsensusEngine::new(
                    ConsensusConfig {
                        validator_keys: Some(keys[i].clone()),
                        parms: parms.clone(),
                        trusted_unl: unl.clone(),
                        proposing: true,
                        require_trusted_proposals: true,
                        validation_cookie: (i as u64) + 50,
                        quorum_override: None,
                    },
                    l10.clone(),
                    start_s,
                    0,
                );
                let fork = match i {
                    0 | 1 => fork_a.clone(),
                    2 | 3 => fork_b.clone(),
                    _ => fork_c.clone(),
                };
                let _ = eng.start_round(start_s + 16, 16_000, fork.hash256(), fork, &[], true);
                eng
            })
            .collect();

        let online = [true; 5];
        let mut max_signed_seq = [12u32; 5];
        let mut mono_ms = 16_000u64;
        let mut healed = false;

        for _ in 0..300 {
            mono_ms += 250;
            let now_s = start_s + (mono_ms / 1_000) as u32;
            step_multi_validator_network(
                &mut engines,
                &online,
                &mut known_ledgers,
                &mut max_signed_seq,
                now_s,
                mono_ms,
            );
            let vals: Vec<_> = engines
                .iter()
                .filter_map(|e| e.validated_ledger())
                .collect();
            if vals.len() == 5
                && vals.iter().all(|(s, _)| *s >= 15)
                && vals.windows(2).all(|w| w[0] == w[1])
            {
                healed = true;
                break;
            }
        }
        assert!(
            healed,
            "2+2+1 split must self-heal via deterministic plurality tie-break; states: {:?}",
            engines
                .iter()
                .map(|e| (e.mode(), e.prev_ledger().ledger_seq, e.validated_ledger()))
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn replayed_proposals_do_not_push_proposing_validator_to_wrong_ledger() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("replay-guard-{i}")))
            .collect();
        let unl: Vec<_> = keys.iter().map(|(pk, _)| *pk).collect();
        let start_s = 80_000u32;

        let mut l10 = make_genesis();
        l10.ledger_seq = 10;
        l10.validated = true;
        l10.close_time = start_s;
        l10.hash = xrpl_crypto::sha512_half(b"replay-guard-l10");

        let mut engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some(keys[0].clone()),
                parms: ConsensusParms::rippled_modern(),
                trusted_unl: unl,
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 77,
                quorum_override: None,
            },
            l10.clone(),
            start_s,
            0,
        );
        let _ = engine.start_round(start_s, 1_000, l10.hash256(), l10.clone(), &[], true);
        assert_eq!(engine.mode(), ConsensusMode::Proposing);

        // Give l10 full validation quorum from 4/5 validators.
        for (pk, sk) in &keys[1..5] {
            let mut val = SignedValidation::build_and_sign(
                &ValidationPayload {
                    ledger_seq: 10,
                    ledger_hash: l10.hash256(),
                    signing_time: start_s,
                    is_full: true,
                    consensus_hash: None,
                    close_time: Some(start_s),
                    cookie: Some(77),
                    validated_hash: None,
                    load_fee: None,
                    server_version: None,
                    base_fee_drops: None,
                    reserve_base_drops: None,
                    reserve_increment_drops: None,
                    amendments: None,
                },
                pk,
                sk,
            )
            .unwrap();
            val.seen_time = start_s;
            let _ = engine.peer_validation(start_s, val).unwrap();
        }

        let empty_tx = TxSet::new().id();
        let unknown_old_hash = Hash256(xrpl_crypto::sha512_half(b"replay-guard-old-unknown"));

        // 1. Legitimate current-round proposals on l10 from peers 1..=3.
        for (pk, sk) in &keys[1..=3] {
            let prop =
                Proposal::new_initial(pk.node_id(), l10.hash256(), empty_tx, start_s, start_s);
            let signed = PeerProposal::sign_new(prop, pk, sk).unwrap();
            let _ = engine.peer_proposal(start_s, signed).unwrap();
        }

        // 2. Attacker replays 3 proposals on an unknown ledger with `close_time == 0`
        //    and with an older `close_time` (`start_s - 30`) at `now_s = start_s + 2`.
        let replay_now = start_s + 2;
        for (pk, sk) in &keys[1..=3] {
            let zero_ct =
                Proposal::new_initial(pk.node_id(), unknown_old_hash, empty_tx, 0, replay_now);
            let signed_zero = PeerProposal::sign_new(zero_ct, pk, sk).unwrap();
            let _ = engine.peer_proposal(replay_now, signed_zero).unwrap();

            let older_ct = Proposal::new_initial(
                pk.node_id(),
                unknown_old_hash,
                empty_tx,
                start_s - 30,
                replay_now,
            );
            let signed_older = PeerProposal::sign_new(older_ct, pk, sk).unwrap();
            let _ = engine.peer_proposal(replay_now, signed_older).unwrap();
        }

        let _ = engine.timer_entry(replay_now, 3_000);
        assert_eq!(
            engine.mode(),
            ConsensusMode::Proposing,
            "replayed proposals (close_time == 0 or older close_time) must not push Proposing validator to WrongLedger"
        );
        assert_eq!(engine.prev_ledger_id(), l10.hash256());

        // 3. Even if peers had no prior proposals in `recent_peer_positions` and 3 peers
        //    send proposals on an unknown ledger with `close_time == replay_now`, validation
        //    quorum on `l10` is present, so unknown-ledger fallback must NOT push to WrongLedger.
        let mut fresh_engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some(keys[0].clone()),
                parms: ConsensusParms::rippled_modern(),
                trusted_unl: keys.iter().map(|(pk, _)| *pk).collect(),
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 77,
                quorum_override: None,
            },
            l10.clone(),
            start_s,
            0,
        );
        let _ = fresh_engine.start_round(start_s, 1_000, l10.hash256(), l10.clone(), &[], true);
        for (pk, sk) in &keys[1..5] {
            let mut val = SignedValidation::build_and_sign(
                &ValidationPayload {
                    ledger_seq: 10,
                    ledger_hash: l10.hash256(),
                    signing_time: start_s,
                    is_full: true,
                    consensus_hash: None,
                    close_time: Some(start_s),
                    cookie: Some(77),
                    validated_hash: None,
                    load_fee: None,
                    server_version: None,
                    base_fee_drops: None,
                    reserve_base_drops: None,
                    reserve_increment_drops: None,
                    amendments: None,
                },
                pk,
                sk,
            )
            .unwrap();
            val.seen_time = start_s;
            let _ = fresh_engine.peer_validation(start_s, val).unwrap();
        }
        for (pk, sk) in &keys[1..=3] {
            let prop = Proposal::new_initial(
                pk.node_id(),
                unknown_old_hash,
                empty_tx,
                replay_now,
                replay_now,
            );
            let signed = PeerProposal::sign_new(prop, pk, sk).unwrap();
            let _ = fresh_engine.peer_proposal(replay_now, signed).unwrap();
        }
        let _ = fresh_engine.timer_entry(replay_now, 3_000);
        assert_eq!(
            fresh_engine.mode(),
            ConsensusMode::Proposing,
            "unknown-ledger fallback must not trigger when validation quorum on prev_ledger is present"
        );
    }

    #[test]
    fn replayed_historical_proposals_cannot_evict_live_recent_peer_positions() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("recent-evict-{i}")))
            .collect();
        let now_s = 1_000u32;
        let mut l10 = make_genesis();
        l10.ledger_seq = 10;
        l10.close_time = now_s - 4;
        l10.hash = xrpl_crypto::sha512_half(b"recent-evict-l10");

        let mut live_l11 = make_genesis();
        live_l11.ledger_seq = 11;
        live_l11.parent_hash = l10.hash;
        live_l11.close_time = now_s;
        live_l11.hash = xrpl_crypto::sha512_half(b"recent-evict-l11");
        let empty_tx = Hash256::from_bytes([0xAA; 32]);

        let mut engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some(keys[0].clone()),
                parms: ConsensusParms::rippled_modern(),
                trusted_unl: keys.iter().map(|(pk, _)| *pk).collect(),
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 88,
                quorum_override: None,
            },
            l10.clone(),
            now_s,
            0,
        );
        let _ = engine.start_round(now_s, 1_000, l10.hash256(), l10.clone(), &[], true);

        let (ref peer_pk, ref peer_sk) = keys[1];
        let peer_id = peer_pk.node_id();

        // 1. Peer submits a live proposal on `live_l11` at `now_s`.
        let live_prop = Proposal::new_initial(peer_id, live_l11.hash256(), empty_tx, now_s, now_s);
        let live_signed = PeerProposal::sign_new(live_prop, peer_pk, peer_sk).unwrap();
        let _ = engine.peer_proposal(now_s, live_signed).unwrap();

        // 2. Flood stale replayed proposals (`close_time <= peer_cutoff`) AND older in-window
        //    replays across > MAX_RECENT_PROPOSALS_PER_PEER distinct historical ledgers.
        let peer_cutoff = now_s.saturating_sub(engine.config.parms.propose_freshness_s);
        for i in 0..(MAX_RECENT_PROPOSALS_PER_PEER + 5) {
            let stale_hash = Hash256::from_bytes([(i as u8).wrapping_add(0x40); 32]);
            let stale_prop = Proposal::new_initial(
                peer_id,
                stale_hash,
                empty_tx,
                peer_cutoff.saturating_sub(i as u32),
                now_s,
            );
            let stale_signed = PeerProposal::sign_new(stale_prop, peer_pk, peer_sk).unwrap();
            let _ = engine.peer_proposal(now_s, stale_signed).unwrap();
        }

        for i in 1..=(MAX_RECENT_PROPOSALS_PER_PEER + 5) {
            let old_hash = Hash256::from_bytes([(i as u8).wrapping_add(0x80); 32]);
            let old_ct = now_s - (i as u32).min(engine.config.parms.propose_freshness_s - 1);
            let old_prop = Proposal::new_initial(peer_id, old_hash, empty_tx, old_ct, now_s);
            let old_signed = PeerProposal::sign_new(old_prop, peer_pk, peer_sk).unwrap();
            let _ = engine.peer_proposal(now_s, old_signed).unwrap();
        }

        let recent = engine
            .recent_peer_positions
            .get(&peer_id)
            .expect("peer should retain live proposal");
        assert!(
            recent.len() <= MAX_RECENT_PROPOSALS_PER_PEER,
            "recent_peer_positions must remain bounded"
        );
        assert!(
            recent
                .iter()
                .any(|p| p.proposal.prev_ledger == live_l11.hash256()
                    && p.proposal.close_time == now_s),
            "replayed historical proposals must never evict the live peer position"
        );
        assert!(
            recent
                .iter()
                .all(|p| p.proposal.close_time == 0 || p.proposal.close_time > peer_cutoff),
            "stale replayed proposals at or below peer_cutoff must not enter recent_peer_positions"
        );
    }

    #[test]
    fn live_zero_close_time_proposal_not_evicted_and_skewed_bow_out_rejected() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("zero-ct-evict-{i}")))
            .collect();
        let now_s = 1_000u32;
        let mut l10 = make_genesis();
        l10.ledger_seq = 10;
        l10.close_time = now_s - 4;
        l10.hash = xrpl_crypto::sha512_half(b"zero-ct-evict-l10");

        let mut live_l11 = make_genesis();
        live_l11.ledger_seq = 11;
        live_l11.parent_hash = l10.hash;
        live_l11.close_time = now_s;
        live_l11.hash = xrpl_crypto::sha512_half(b"zero-ct-evict-l11");
        let empty_tx = Hash256::from_bytes([0xBB; 32]);

        let mut engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some(keys[0].clone()),
                parms: ConsensusParms::rippled_modern(),
                trusted_unl: keys.iter().map(|(pk, _)| *pk).collect(),
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 89,
                quorum_override: None,
            },
            l10.clone(),
            now_s,
            0,
        );
        let _ = engine.start_round(now_s, 1_000, l10.hash256(), l10.clone(), &[], true);

        let (ref peer_pk, ref peer_sk) = keys[1];
        let peer_id = peer_pk.node_id();

        // (a) Peer submits a live close-time-disagreement (`close_time == 0`) proposal at `now_s`.
        let live_zero_ct = Proposal::new_initial(peer_id, live_l11.hash256(), empty_tx, 0, now_s);
        let live_signed = PeerProposal::sign_new(live_zero_ct, peer_pk, peer_sk).unwrap();
        let _ = engine.peer_proposal(now_s, live_signed).unwrap();

        // Replay `MAX_RECENT_PROPOSALS_PER_PEER + 5` older positive-close_time historical proposals.
        for i in 1..=(MAX_RECENT_PROPOSALS_PER_PEER + 5) {
            let old_hash = Hash256::from_bytes([(i as u8).wrapping_add(0x20); 32]);
            let old_ct = now_s - (i as u32);
            let old_prop = Proposal::new_initial(peer_id, old_hash, empty_tx, old_ct, now_s);
            let old_signed = PeerProposal::sign_new(old_prop, peer_pk, peer_sk).unwrap();
            let _ = engine.peer_proposal(now_s, old_signed).unwrap();
        }

        let recent = engine
            .recent_peer_positions
            .get(&peer_id)
            .expect("peer should retain live close_time == 0 proposal");
        assert!(
            recent.len() <= MAX_RECENT_PROPOSALS_PER_PEER,
            "recent_peer_positions must remain bounded"
        );
        assert!(
            recent
                .iter()
                .any(|p| p.proposal.prev_ledger == live_l11.hash256()
                    && p.proposal.close_time == 0),
            "replayed historical proposals must never evict a live close_time == 0 proposal"
        );

        // (b) Historical bow-out with non-zero skewed `close_time = 100` must fail clock-skew check.
        let mut skewed_bow_out =
            Proposal::new_initial(peer_id, live_l11.hash256(), empty_tx, 100, now_s);
        skewed_bow_out.bow_out(now_s);
        let signed_bow_out = PeerProposal::sign_new(skewed_bow_out, peer_pk, peer_sk).unwrap();
        let err = engine
            .peer_proposal(now_s, signed_bow_out)
            .expect_err("historical bow-out with skewed close_time must be rejected");
        assert!(
            matches!(err, ConsensusError::InvalidProposal(ref msg) if msg.contains("clock skew")),
            "expected clock-skew InvalidProposal, got: {err:?}"
        );
    }

    #[test]
    fn handle_wrong_ledger_refuses_switch_conflicting_with_validated_seq() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("finality-guard-{i}")))
            .collect();
        let now_s = 2_000u32;
        let mut l10 = make_genesis();
        l10.ledger_seq = 10;
        l10.close_time = now_s;
        l10.validated = true;
        l10.hash = xrpl_crypto::sha512_half(b"finality-guard-l10");

        let mut engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some(keys[0].clone()),
                parms: ConsensusParms::rippled_modern(),
                trusted_unl: keys.iter().map(|(pk, _)| *pk).collect(),
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 99,
                quorum_override: None,
            },
            l10.clone(),
            now_s,
            0,
        );
        let _ = engine.start_round(now_s, 1_000, l10.hash256(), l10.clone(), &[], true);
        assert_eq!(engine.validated_seq, 10);
        assert_eq!(engine.validated_hash, Some(l10.hash256()));

        // Cache a conflicting same-seq fork (seq 10, different hash) and an older ledger (seq 9).
        let mut fork_same_seq = make_genesis();
        fork_same_seq.ledger_seq = 10;
        fork_same_seq.close_time = now_s;
        fork_same_seq.hash = xrpl_crypto::sha512_half(b"finality-guard-fork-10");

        let mut older_seq = make_genesis();
        older_seq.ledger_seq = 9;
        older_seq.close_time = now_s - 4;
        older_seq.hash = xrpl_crypto::sha512_half(b"finality-guard-older-9");

        assert_ne!(fork_same_seq.hash256(), l10.hash256());
        engine
            .validation_tracker
            .register_ledger_header(fork_same_seq.clone());
        engine
            .validation_tracker
            .register_ledger_header(older_seq.clone());

        let mut actions = Vec::new();
        engine.handle_wrong_ledger(
            now_s,
            2_000,
            fork_same_seq.hash256(),
            Some(10),
            &mut actions,
        );
        assert_eq!(
            engine.prev_ledger_id(),
            l10.hash256(),
            "handle_wrong_ledger must refuse cached conflicting ledger at validated_seq"
        );
        assert_eq!(engine.prev_ledger.hash256(), l10.hash256());
        assert!(
            !actions
                .iter()
                .any(|a| matches!(a, ConsensusAction::SwitchedLedger(_))),
            "must not emit SwitchedLedger for conflicting ledger at validated_seq"
        );

        let mut actions_old = Vec::new();
        engine.handle_wrong_ledger(now_s, 2_500, older_seq.hash256(), Some(9), &mut actions_old);
        assert_eq!(
            engine.prev_ledger_id(),
            l10.hash256(),
            "handle_wrong_ledger must refuse cached ledger below validated_seq"
        );
        assert_eq!(engine.prev_ledger.hash256(), l10.hash256());
        assert!(
            !actions_old
                .iter()
                .any(|a| matches!(a, ConsensusAction::SwitchedLedger(_))),
            "must not emit SwitchedLedger for ledger below validated_seq"
        );
    }

    #[test]
    fn replayed_zero_close_time_proposals_cannot_evict_live_positive_close_time() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("zero-replay-evict-{i}")))
            .collect();
        let now_s = 1_000u32;
        let mut l10 = make_genesis();
        l10.ledger_seq = 10;
        l10.close_time = now_s - 4;
        l10.hash = xrpl_crypto::sha512_half(b"zero-replay-evict-l10");

        let mut live_l11 = make_genesis();
        live_l11.ledger_seq = 11;
        live_l11.parent_hash = l10.hash;
        live_l11.close_time = now_s;
        live_l11.hash = xrpl_crypto::sha512_half(b"zero-replay-evict-l11");
        let empty_tx = Hash256::from_bytes([0xCC; 32]);

        let mut engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some(keys[0].clone()),
                parms: ConsensusParms::rippled_modern(),
                trusted_unl: keys.iter().map(|(pk, _)| *pk).collect(),
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 90,
                quorum_override: None,
            },
            l10.clone(),
            now_s,
            0,
        );
        let _ = engine.start_round(now_s, 1_000, l10.hash256(), l10.clone(), &[], true);

        let (ref peer_pk, ref peer_sk) = keys[1];
        let peer_id = peer_pk.node_id();

        // 1. Peer submits a live positive-close_time proposal on `live_l11` at `now_s`.
        let live_prop = Proposal::new_initial(peer_id, live_l11.hash256(), empty_tx, now_s, now_s);
        let live_signed = PeerProposal::sign_new(live_prop, peer_pk, peer_sk).unwrap();
        let _ = engine.peer_proposal(now_s, live_signed).unwrap();

        // 2. Flood 12 replayed `close_time == 0` proposals with advancing `time_seen`.
        for i in 1..=12u32 {
            let replay_hash = Hash256::from_bytes([(i as u8).wrapping_add(0x50); 32]);
            let replay_prop = Proposal::new_initial(peer_id, replay_hash, empty_tx, 0, now_s + i);
            let replay_signed = PeerProposal::sign_new(replay_prop, peer_pk, peer_sk).unwrap();
            let _ = engine.peer_proposal(now_s + i, replay_signed).unwrap();
        }

        let recent = engine
            .recent_peer_positions
            .get(&peer_id)
            .expect("peer should retain live positive-close_time proposal");
        assert!(
            recent.len() <= MAX_RECENT_PROPOSALS_PER_PEER,
            "recent_peer_positions must remain bounded"
        );
        let zero_count = recent.iter().filter(|p| p.proposal.close_time == 0).count();
        assert!(
            zero_count <= MAX_ZERO_CLOSE_TIME_PROPOSALS_PER_PEER,
            "close_time == 0 entries must stay within dedicated quota"
        );
        assert!(
            recent
                .iter()
                .any(|p| p.proposal.prev_ledger == live_l11.hash256()
                    && p.proposal.close_time == now_s),
            "12 replayed close_time == 0 proposals must never evict a live positive-close_time proposal"
        );
    }

    #[test]
    fn same_ledger_zero_close_time_higher_seq_not_dropped_as_dominated() {
        let keys: Vec<_> = (0..5).map(|i| make_key(&format!("seq-dom-{i}"))).collect();
        let now_s = 1_000u32;
        let mut l10 = make_genesis();
        l10.ledger_seq = 10;
        l10.close_time = now_s - 4;
        l10.hash = xrpl_crypto::sha512_half(b"seq-dom-l10");

        let mut live_l11 = make_genesis();
        live_l11.ledger_seq = 11;
        live_l11.parent_hash = l10.hash;
        live_l11.close_time = now_s;
        live_l11.hash = xrpl_crypto::sha512_half(b"seq-dom-l11");
        let tx_a = Hash256::from_bytes([0xD1; 32]);
        let tx_b = Hash256::from_bytes([0xD2; 32]);

        let mut engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some(keys[0].clone()),
                parms: ConsensusParms::rippled_modern(),
                trusted_unl: keys.iter().map(|(pk, _)| *pk).collect(),
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 91,
                quorum_override: None,
            },
            l10.clone(),
            now_s,
            0,
        );
        let _ = engine.start_round(now_s, 1_000, l10.hash256(), l10.clone(), &[], true);

        let (ref peer_pk, ref peer_sk) = keys[1];
        let peer_id = peer_pk.node_id();

        // 1. Peer submits initial proposal `(close_time = T, propose_seq = 0)` on `live_l11`.
        let mut prop = Proposal::new_initial(peer_id, live_l11.hash256(), tx_a, now_s, now_s);
        let signed_seq0 = PeerProposal::sign_new(prop.clone(), peer_pk, peer_sk).unwrap();
        let _ = engine.peer_proposal(now_s, signed_seq0).unwrap();

        // 2. Peer updates on the same `prev_ledger` to `(close_time = 0, propose_seq = 1)`
        //    (close-time disagreement after advancing proposal sequence).
        prop.change_position(tx_b, 0, now_s + 1);
        assert_eq!(prop.propose_seq, 1);
        assert_eq!(prop.close_time, 0);
        let signed_seq1 = PeerProposal::sign_new(prop, peer_pk, peer_sk).unwrap();
        let _ = engine.peer_proposal(now_s + 1, signed_seq1).unwrap();

        let recent = engine
            .recent_peer_positions
            .get(&peer_id)
            .expect("peer should have recent proposals");
        assert!(
            recent.iter().any(|p| p.proposal.prev_ledger == live_l11.hash256()
                && p.proposal.propose_seq == 1
                && p.proposal.close_time == 0
                && p.proposal.position == tx_b),
            "(close_time=T, seq=0) -> (close_time=0, seq=1) on same prev_ledger must not be dropped as dominated"
        );
    }

    #[test]
    fn historical_zero_close_time_bow_outs_and_older_ledgers_cannot_evict_or_wedge_live_slots() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("zero-wedge-{i}")))
            .collect();
        let now_s = 2_000u32;
        let mut l8 = make_genesis();
        l8.ledger_seq = 8;
        l8.close_time = now_s - 12;
        l8.hash = xrpl_crypto::sha512_half(b"zero-wedge-l8");

        let mut l9 = make_genesis();
        l9.ledger_seq = 9;
        l9.parent_hash = l8.hash;
        l9.close_time = now_s - 8;
        l9.hash = xrpl_crypto::sha512_half(b"zero-wedge-l9");

        let mut l10 = make_genesis();
        l10.ledger_seq = 10;
        l10.parent_hash = l9.hash;
        l10.close_time = now_s - 4;
        l10.hash = xrpl_crypto::sha512_half(b"zero-wedge-l10");

        let l11_hash = Hash256::from_bytes(xrpl_crypto::sha512_half(b"zero-wedge-l11"));
        let l12_hash = Hash256::from_bytes(xrpl_crypto::sha512_half(b"zero-wedge-l12"));
        let tx = Hash256::from_bytes([0xE1; 32]);

        let make_engine = || {
            let mut engine = ConsensusEngine::new(
                ConsensusConfig {
                    validator_keys: Some(keys[0].clone()),
                    parms: ConsensusParms::rippled_modern(),
                    trusted_unl: keys.iter().map(|(pk, _)| *pk).collect(),
                    proposing: true,
                    require_trusted_proposals: true,
                    validation_cookie: 92,
                    quorum_override: None,
                },
                l10.clone(),
                now_s,
                0,
            );
            engine.validation_tracker.register_ledger_header(l8.clone());
            engine.validation_tracker.register_ledger_header(l9.clone());
            let _ = engine.start_round(now_s, 1_000, l10.hash256(), l10.clone(), &[], true);
            engine
        };

        let (ref peer_pk, ref peer_sk) = keys[1];
        let peer_id = peer_pk.node_id();

        // Case A: Two historical `close_time == 0` bow-outs cannot evict `l11` or block `l12`.
        let mut engine = make_engine();
        let live_l11 = PeerProposal::sign_new(
            Proposal::new_initial(peer_id, l11_hash, tx, 0, now_s),
            peer_pk,
            peer_sk,
        )
        .unwrap();
        let _ = engine.peer_proposal(now_s, live_l11).unwrap();

        for i in 1..=2u8 {
            let mut bow =
                Proposal::new_initial(peer_id, Hash256::from_bytes([0xA0 + i; 32]), tx, 0, now_s);
            bow.bow_out(now_s);
            let signed_bow = PeerProposal::sign_new(bow, peer_pk, peer_sk).unwrap();
            let _ = engine.peer_proposal(now_s, signed_bow).unwrap();
        }
        let recent = engine.recent_peer_positions.get(&peer_id).unwrap();
        assert!(
            recent
                .iter()
                .any(|p| p.proposal.prev_ledger == l11_hash && p.proposal.close_time == 0),
            "historical bow-outs must not evict live close_time==0 proposal on l11"
        );
        let live_l12 = PeerProposal::sign_new(
            Proposal::new_initial(peer_id, l12_hash, tx, 0, now_s),
            peer_pk,
            peer_sk,
        )
        .unwrap();
        let _ = engine.peer_proposal(now_s, live_l12).unwrap();
        let recent = engine.recent_peer_positions.get(&peer_id).unwrap();
        assert!(
            recent
                .iter()
                .any(|p| p.proposal.prev_ledger == l12_hash && p.proposal.close_time == 0),
            "subsequent live close_time==0 proposal on l12 must be accepted"
        );

        // Case B: Two historical `close_time == 0` proposals on older known ledgers (l8, l9)
        // cannot evict `l11` or block `l12`.
        let mut engine = make_engine();
        let live_l11 = PeerProposal::sign_new(
            Proposal::new_initial(peer_id, l11_hash, tx, 0, now_s),
            peer_pk,
            peer_sk,
        )
        .unwrap();
        let _ = engine.peer_proposal(now_s, live_l11).unwrap();

        for old_hash in [l8.hash256(), l9.hash256()] {
            let old_prop = PeerProposal::sign_new(
                Proposal::new_initial(peer_id, old_hash, tx, 0, now_s),
                peer_pk,
                peer_sk,
            )
            .unwrap();
            let _ = engine.peer_proposal(now_s, old_prop).unwrap();
        }
        let recent = engine.recent_peer_positions.get(&peer_id).unwrap();
        assert!(
            recent
                .iter()
                .any(|p| p.proposal.prev_ledger == l11_hash && p.proposal.close_time == 0),
            "older known ledgers l8/l9 must not evict live close_time==0 proposal on l11"
        );
        let live_l12 = PeerProposal::sign_new(
            Proposal::new_initial(peer_id, l12_hash, tx, 0, now_s),
            peer_pk,
            peer_sk,
        )
        .unwrap();
        let _ = engine.peer_proposal(now_s, live_l12).unwrap();
        let recent = engine.recent_peer_positions.get(&peer_id).unwrap();
        assert!(
            recent
                .iter()
                .any(|p| p.proposal.prev_ledger == l12_hash && p.proposal.close_time == 0),
            "subsequent live close_time==0 proposal on l12 must be accepted after l8/l9 replays"
        );
    }

    #[test]
    fn zero_close_time_current_ledger_updates_do_not_drop_successor_ledger_proposal() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("zero-succ-{i}")))
            .collect();
        let now_s = 3_000u32;
        let mut l10 = make_genesis();
        l10.ledger_seq = 10;
        l10.close_time = now_s - 4;
        l10.hash = xrpl_crypto::sha512_half(b"zero-succ-l10");

        let mut l11 = make_genesis();
        l11.ledger_seq = 11;
        l11.parent_hash = l10.hash;
        l11.close_time = now_s;
        l11.hash = xrpl_crypto::sha512_half(b"zero-succ-l11");

        let tx_a = Hash256::from_bytes([0xF1; 32]);
        let tx_b = Hash256::from_bytes([0xF2; 32]);
        let tx_c = Hash256::from_bytes([0xF3; 32]);

        let mut engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some(keys[0].clone()),
                parms: ConsensusParms::rippled_modern(),
                trusted_unl: keys.iter().map(|(pk, _)| *pk).collect(),
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 93,
                quorum_override: None,
            },
            l10.clone(),
            now_s,
            0,
        );
        let _ = engine.start_round(now_s, 1_000, l10.hash256(), l10.clone(), &[], true);

        let (ref peer_pk, ref peer_sk) = keys[1];
        let peer_id = peer_pk.node_id();

        // Submit close_time=0 proposals at propose_seq 1 and 2 on current ledger L10.
        let mut p10 = Proposal::new_initial(peer_id, l10.hash256(), tx_a, 0, now_s);
        p10.change_position(tx_a, 0, now_s);
        assert_eq!(p10.propose_seq, 1);
        let _ = engine
            .peer_proposal(
                now_s,
                PeerProposal::sign_new(p10.clone(), peer_pk, peer_sk).unwrap(),
            )
            .unwrap();

        p10.change_position(tx_b, 0, now_s);
        assert_eq!(p10.propose_seq, 2);
        let _ = engine
            .peer_proposal(
                now_s,
                PeerProposal::sign_new(p10, peer_pk, peer_sk).unwrap(),
            )
            .unwrap();

        // Submit close_time=0 proposal at propose_seq 1 on successor ledger L11.
        let mut p11 = Proposal::new_initial(peer_id, l11.hash256(), tx_c, 0, now_s);
        p11.change_position(tx_c, 0, now_s);
        assert_eq!(p11.propose_seq, 1);
        let _ = engine
            .peer_proposal(
                now_s,
                PeerProposal::sign_new(p11, peer_pk, peer_sk).unwrap(),
            )
            .unwrap();

        let recent = engine.recent_peer_positions.get(&peer_id).unwrap();
        assert!(
            recent.iter().any(|p| p.proposal.prev_ledger == l11.hash256()
                && p.proposal.close_time == 0
                && p.proposal.propose_seq == 1),
            "successor-ledger close_time==0 proposal on L11 must be retained in recent_peer_positions"
        );

        // Start a round on L11 and assert playback replays the peer's L11 position.
        let _ = engine.start_round(now_s, 2_000, l11.hash256(), l11.clone(), &[], true);
        let curr = engine
            .curr_peer_positions
            .get(&peer_id)
            .expect("L11 close_time==0 proposal must be replayed into curr_peer_positions");
        assert_eq!(curr.proposal.prev_ledger, l11.hash256());
        assert_eq!(curr.proposal.position, tx_c);
        assert_eq!(curr.proposal.propose_seq, 1);
    }

    #[test]
    fn stale_higher_seq_or_bow_out_does_not_dominate_restarted_proposer() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("restart-dom-{i}")))
            .collect();
        let t0 = 4_000u32;
        let mut l_local = make_genesis();
        l_local.ledger_seq = 10;
        l_local.close_time = t0 - 4;
        l_local.hash = xrpl_crypto::sha512_half(b"restart-dom-local");

        let mut l_target = make_genesis();
        l_target.ledger_seq = 11;
        l_target.parent_hash = l_local.hash;
        l_target.close_time = t0;
        l_target.hash = xrpl_crypto::sha512_half(b"restart-dom-target");

        let tx_a = Hash256::from_bytes([0x1A; 32]);
        let tx_b = Hash256::from_bytes([0x1B; 32]);

        for prior_bow_out in [false, true] {
            let mut engine = ConsensusEngine::new(
                ConsensusConfig {
                    validator_keys: Some(keys[0].clone()),
                    parms: ConsensusParms::rippled_modern(),
                    trusted_unl: keys.iter().map(|(pk, _)| *pk).collect(),
                    proposing: true,
                    require_trusted_proposals: true,
                    validation_cookie: 94,
                    quorum_override: None,
                },
                l_local.clone(),
                t0,
                0,
            );
            let _ = engine.start_round(t0, 1_000, l_local.hash256(), l_local.clone(), &[], true);

            // Peers 1, 2, 3 submit either (propose_seq=3, close_time=t0) or a bow-out on l_target.
            for (peer_pk, peer_sk) in &keys[1..=3] {
                let peer_id = peer_pk.node_id();
                let mut prop = Proposal::new_initial(peer_id, l_target.hash256(), tx_a, t0, t0);
                if prior_bow_out {
                    prop.bow_out(t0);
                } else {
                    for _ in 0..3 {
                        prop.change_position(tx_a, t0, t0);
                    }
                    assert_eq!(prop.propose_seq, 3);
                }
                let signed = PeerProposal::sign_new(prop, peer_pk, peer_sk).unwrap();
                let _ = engine.peer_proposal(t0, signed).unwrap();
            }

            // Advance beyond propose_freshness_s so prior entries are stale.
            let t1 = t0 + engine.config.parms.propose_freshness_s + 5;
            for (peer_pk, peer_sk) in &keys[1..=3] {
                let peer_id = peer_pk.node_id();
                let restarted = Proposal::new_initial(peer_id, l_target.hash256(), tx_b, t1, t1);
                assert_eq!(restarted.propose_seq, 0);
                let signed = PeerProposal::sign_new(restarted, peer_pk, peer_sk).unwrap();
                let _ = engine.peer_proposal(t1, signed).unwrap();

                let recent = engine.recent_peer_positions.get(&peer_id).unwrap();
                assert!(
                    recent.iter().any(|p| p.proposal.prev_ledger == l_target.hash256()
                        && p.proposal.propose_seq == 0
                        && p.proposal.close_time == t1),
                    "restarted seq-0 proposal must be retained after stale prior entry (bow_out={prior_bow_out})"
                );
            }

            assert_eq!(
                engine.preferred_ledger_from_proposals(t1),
                Some(l_target.hash256()),
                "restarted proposers must be counted by preferred_ledger_from_proposals (bow_out={prior_bow_out})"
            );
        }
    }

    #[test]
    fn check_ledger_ignores_stale_preferred_below_validated_seq_and_exits_wrong_ledger() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("stale-pref-{i}")))
            .collect();
        let now_s = 2_000u32;
        let mut l10 = make_genesis();
        l10.ledger_seq = 10;
        l10.close_time = now_s;
        l10.validated = true;
        l10.hash = xrpl_crypto::sha512_half(b"stale-pref-l10");

        let mut engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some(keys[0].clone()),
                parms: ConsensusParms::rippled_modern(),
                trusted_unl: keys.iter().map(|(pk, _)| *pk).collect(),
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 77,
                quorum_override: None,
            },
            l10.clone(),
            now_s,
            0,
        );
        let _ = engine.start_round(now_s, 1_000, l10.hash256(), l10.clone(), &[], true);
        assert_eq!(engine.validated_seq, 10);

        // Register a stale older ledger (seq 5) and populate trusted validations for it so
        // `validation_tracker.get_preferred(&l10)` returns `Some((5, l5.hash256()))`.
        let mut l5 = make_genesis();
        l5.ledger_seq = 5;
        l5.close_time = now_s - 20;
        l5.hash = xrpl_crypto::sha512_half(b"stale-pref-l5");
        engine.validation_tracker.register_ledger_header(l5.clone());
        for (idx, (pk, sk)) in keys.iter().enumerate().skip(1) {
            let mut v = SignedValidation::build_and_sign(
                &ValidationPayload {
                    ledger_seq: 5,
                    ledger_hash: l5.hash256(),
                    signing_time: now_s - 1,
                    is_full: true,
                    consensus_hash: None,
                    close_time: Some(l5.close_time),
                    cookie: Some(idx as u64 + 1),
                    validated_hash: None,
                    load_fee: None,
                    server_version: None,
                    base_fee_drops: None,
                    reserve_base_drops: None,
                    reserve_increment_drops: None,
                    amendments: None,
                },
                pk,
                sk,
            )
            .unwrap();
            v.seen_time = now_s;
            let _ = engine.validation_tracker.add(now_s, v);
        }
        assert_eq!(
            engine.validation_tracker.get_preferred(&l10),
            Some((5, l5.hash256())),
            "test setup requires get_preferred to return the stale seq=5 ledger"
        );

        // Put engine into WrongLedger while already holding validated l10.
        engine.mode = ConsensusMode::WrongLedger;
        let mut actions = Vec::new();
        engine.check_ledger(now_s, 2_000, &mut actions);

        // check_ledger must ignore stale seq=5 (< validated_seq=10) and exit WrongLedger onto l10.
        assert_eq!(engine.mode, ConsensusMode::SwitchedLedger);
        assert_eq!(engine.prev_ledger_id(), l10.hash256());
        assert!(actions
            .iter()
            .any(|a| matches!(a, ConsensusAction::SwitchedLedger(h) if h.ledger_seq == 10)));
    }

    #[test]
    fn subsecond_600_rounds_zero_signing_and_close_time_drift_and_no_clamp_panic() {
        // H1 defensive check: even if a programmatic caller supplies inverted bounds,
        // `check_consensus` must not panic.
        let inverted = ConsensusParms {
            ledger_max_consensus_ms: 5_000,
            ledger_abandon_consensus_ms: 1_000,
            ..ConsensusParms::default()
        };
        assert!(inverted.validate().is_err());
        let _ = check_consensus(4, 4, 0, 0, 1_000, 10_000, false, &inverted, true);

        // M3 + H2: run 600 real ConsensusEngine rounds at 350ms cadence (~210s wall clock)
        // and verify neither signing_time nor ledger close_time drifts ahead of wall clock.
        let (pk, sk) = make_key("subsec-engine-600");
        let parms = ConsensusParms {
            ledger_idle_interval_ms: 166,
            enforce_resolution_idle_floor: false,
            use_monotonic_idle_timer: true,
            allow_subsecond_validation_signing_time: true,
            ledger_min_close_ms: 166,
            ledger_min_consensus_ms: 175,
            ledger_max_consensus_ms: 1_500,
            ledger_granularity_ms: 20,
            ledger_abandon_consensus_ms: 10_000,
            av_min_consensus_time_ms: 350,
            av_min_rounds: 1,
            ..ConsensusParms::rippled_modern()
        };
        assert!(parms.validate().is_ok());

        let start_s = 10_000u32;
        let mut genesis = make_genesis();
        genesis.close_time = start_s;
        genesis.close_time_resolution = 10;

        let mut engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some((pk, sk)),
                parms: parms.clone(),
                trusted_unl: vec![pk],
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 7,
                quorum_override: Some(1),
            },
            genesis.clone(),
            start_s,
            0,
        );

        let mut remote_tracker = ValidationTracker::new(vec![pk], parms);
        remote_tracker.register_ledger_header(genesis);

        let mut mono_ms = 0u64;
        for round_idx in 0..600u32 {
            // 1. Open -> Establish after 170ms monotonic
            mono_ms += 170;
            let now_s = start_s + (mono_ms / 1_000) as u32;
            let _ = engine.timer_entry(now_s, mono_ms);
            assert_eq!(
                engine.phase(),
                ConsensusPhase::Establish,
                "round={round_idx}"
            );

            // 2. Establish -> CloseLedger after 180ms monotonic (350ms total)
            mono_ms += 180;
            let now_s = start_s + (mono_ms / 1_000) as u32;
            let actions = engine.timer_entry(now_s, mono_ms);
            let close_req = actions
                .into_iter()
                .find_map(|a| match a {
                    ConsensusAction::CloseLedger(req) => Some(req),
                    _ => None,
                })
                .expect("expected CloseLedger action");

            // H2: close_time must stay within 10s (resolution) of wall clock, never +390s!
            assert!(
                close_req.close_time.abs_diff(now_s) <= 10,
                "round={round_idx} close_time={} drifted from now_s={now_s}",
                close_req.close_time
            );

            let mut closed = close_req.parent_header.clone();
            closed.ledger_seq = close_req.parent_header.ledger_seq + 1;
            closed.parent_hash = close_req.parent_header.hash;
            closed.parent_close_time = close_req.parent_header.close_time;
            closed.close_time = close_req.close_time;
            closed.close_time_resolution = close_req.close_time_resolution;
            closed.hash = xrpl_crypto::sha512_half(&closed.ledger_seq.to_be_bytes());

            let val_actions = engine
                .on_ledger_closed(now_s, mono_ms, closed.clone())
                .unwrap();
            let emitted_val = val_actions
                .into_iter()
                .find_map(|a| match a {
                    ConsensusAction::BroadcastValidation(v) => Some(v),
                    _ => None,
                })
                .expect("expected BroadcastValidation");

            // Emitted signing_time must stay locked to wall clock (zero drift)
            assert!(
                emitted_val.signing_time.abs_diff(now_s) <= 1,
                "round={round_idx} signing_time={} drifted from now_s={now_s}",
                emitted_val.signing_time
            );

            remote_tracker.register_ledger_header(closed.clone());
            assert_eq!(
                remote_tracker.add(now_s, emitted_val),
                ValStatus::Current,
                "remote tracker must admit round={round_idx} validation"
            );

            let _ = engine.start_round(now_s, mono_ms, closed.hash256(), closed, &[], true);
        }
    }

    #[test]
    fn should_admit_open_tx_respects_cutover_buffer_and_phase() {
        let (pk, sk) = make_key("cutover-test");
        let parms = ConsensusParms {
            ledger_idle_interval_ms: 170,
            enforce_resolution_idle_floor: false,
            use_monotonic_idle_timer: true,
            allow_subsecond_validation_signing_time: true,
            ledger_min_close_ms: 170,
            ledger_min_consensus_ms: 180,
            ledger_max_consensus_ms: 1_500,
            ledger_granularity_ms: 20,
            ledger_abandon_consensus_ms: 10_000,
            av_min_consensus_time_ms: 350,
            av_min_rounds: 1,
            tx_cutover_before_close_ms: 50,
            ..ConsensusParms::rippled_modern()
        };
        assert!(parms.validate().is_ok());

        let start_s = 10_000u32;
        let mut genesis = make_genesis();
        genesis.close_time = start_s;
        let mut engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some((pk, sk)),
                parms,
                trusted_unl: vec![pk],
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 9,
                quorum_override: Some(1),
            },
            genesis,
            start_s,
            1_000,
        );

        // Open starts at 1_000ms; cutover threshold is 170 - 50 = 120ms elapsed (mono 1_120).
        assert!(engine.should_admit_open_tx(1_000));
        assert!(engine.should_admit_open_tx(1_119));
        assert!(!engine.should_admit_open_tx(1_120));
        assert!(!engine.should_admit_open_tx(1_169));

        // Transition to Establish -> never admits open tx.
        let _ = engine.timer_entry(start_s, 1_175);
        assert_eq!(engine.phase(), ConsensusPhase::Establish);
        assert!(!engine.should_admit_open_tx(1_175));
    }

    #[test]
    fn zero_close_time_known_live_ledgers_do_not_wedge_unacquired_successor() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("zero-unacq-{i}")))
            .collect();
        let t0 = 4_000u32;

        let mut l10 = make_genesis();
        l10.ledger_seq = 10;
        l10.close_time = t0 - 8;
        l10.hash = xrpl_crypto::sha512_half(b"zero-unacq-l10");

        let mut l11 = make_genesis();
        l11.ledger_seq = 11;
        l11.parent_hash = l10.hash;
        l11.close_time = t0 - 4;
        l11.hash = xrpl_crypto::sha512_half(b"zero-unacq-l11");

        let mut l12 = make_genesis();
        l12.ledger_seq = 12;
        l12.parent_hash = l11.hash;
        l12.close_time = t0;
        l12.hash = xrpl_crypto::sha512_half(b"zero-unacq-l12");

        let tx10 = Hash256::from_bytes([0x10; 32]);
        let tx11 = Hash256::from_bytes([0x11; 32]);
        let tx12 = Hash256::from_bytes([0x12; 32]);

        let mut engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some(keys[0].clone()),
                parms: ConsensusParms::rippled_modern(),
                trusted_unl: keys.iter().map(|(pk, _)| *pk).collect(),
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 94,
                quorum_override: None,
            },
            l10.clone(),
            t0,
            0,
        );
        engine
            .validation_tracker
            .register_ledger_header(l11.clone());
        let _ = engine.start_round(t0, 1_000, l10.hash256(), l10.clone(), &[], true);

        let (ref peer_pk, ref peer_sk) = keys[1];
        let peer_id = peer_pk.node_id();

        let p10 = PeerProposal::sign_new(
            Proposal::new_initial(peer_id, l10.hash256(), tx10, 0, t0),
            peer_pk,
            peer_sk,
        )
        .unwrap();
        let _ = engine.peer_proposal(t0, p10).unwrap();

        let p11 = PeerProposal::sign_new(
            Proposal::new_initial(peer_id, l11.hash256(), tx11, 0, t0 + 1),
            peer_pk,
            peer_sk,
        )
        .unwrap();
        let _ = engine.peer_proposal(t0 + 1, p11).unwrap();

        // L12 is not yet registered in validation_tracker (unacquired successor).
        let p12 = PeerProposal::sign_new(
            Proposal::new_initial(peer_id, l12.hash256(), tx12, 0, t0 + 2),
            peer_pk,
            peer_sk,
        )
        .unwrap();
        let _ = engine.peer_proposal(t0 + 2, p12).unwrap();

        let recent = engine.recent_peer_positions.get(&peer_id).unwrap();
        assert!(
            recent
                .iter()
                .any(|p| p.proposal.prev_ledger == l12.hash256() && p.proposal.close_time == 0),
            "unacquired successor L12 close_time==0 proposal must not be wedged out by known L10+L11"
        );

        let _ = engine.start_round(t0 + 2, 2_000, l12.hash256(), l12.clone(), &[], true);
        let curr = engine
            .curr_peer_positions
            .get(&peer_id)
            .expect("L12 close_time==0 proposal must be replayed into curr_peer_positions");
        assert_eq!(curr.proposal.prev_ledger, l12.hash256());
        assert_eq!(curr.proposal.position, tx12);
    }

    #[test]
    fn zero_close_time_same_second_subsecond_arrivals_preserve_current_known_and_unacquired() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("zero-subsec-{i}")))
            .collect();
        let t0 = 5_000u32;

        let mut l10 = make_genesis();
        l10.ledger_seq = 10;
        l10.close_time = t0 - 1;
        l10.hash = xrpl_crypto::sha512_half(b"zero-subsec-l10");

        let mut l11 = make_genesis();
        l11.ledger_seq = 11;
        l11.parent_hash = l10.hash;
        l11.close_time = t0;
        l11.hash = xrpl_crypto::sha512_half(b"zero-subsec-l11");

        let l12_hash = Hash256::from_bytes(xrpl_crypto::sha512_half(b"zero-subsec-l12"));
        let l13_hash = Hash256::from_bytes(xrpl_crypto::sha512_half(b"zero-subsec-l13"));

        let tx10 = Hash256::from_bytes([0x10; 32]);
        let tx11 = Hash256::from_bytes([0x11; 32]);
        let tx12 = Hash256::from_bytes([0x12; 32]);
        let tx13 = Hash256::from_bytes([0x13; 32]);

        let mut engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some(keys[0].clone()),
                parms: ConsensusParms::rippled_modern(),
                trusted_unl: keys.iter().map(|(pk, _)| *pk).collect(),
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 95,
                quorum_override: None,
            },
            l10.clone(),
            t0,
            0,
        );
        engine
            .validation_tracker
            .register_ledger_header(l11.clone());
        let _ = engine.start_round(t0, 1_000, l10.hash256(), l10.clone(), &[], true);

        let (ref peer_pk, ref peer_sk) = keys[1];
        let peer_id = peer_pk.node_id();

        // L10 (current, class 0), L11 (known successor, class 1), and unacquired L12 (class 2)
        // all arrive within the same second `t0`.
        for (prev, tx) in [
            (l10.hash256(), tx10),
            (l11.hash256(), tx11),
            (l12_hash, tx12),
        ] {
            let prop = PeerProposal::sign_new(
                Proposal::new_initial(peer_id, prev, tx, 0, t0),
                peer_pk,
                peer_sk,
            )
            .unwrap();
            let _ = engine.peer_proposal(t0, prop).unwrap();
        }

        let recent = engine.recent_peer_positions.get(&peer_id).unwrap();
        assert_eq!(
            recent.iter().filter(|p| p.proposal.close_time == 0).count(),
            MAX_ZERO_CLOSE_TIME_PROPOSALS_PER_PEER
        );
        assert!(
            recent
                .iter()
                .any(|p| p.proposal.prev_ledger == l10.hash256() && p.proposal.close_time == 0),
            "current ledger L10 must be retained"
        );
        assert!(
            recent
                .iter()
                .any(|p| p.proposal.prev_ledger == l11.hash256() && p.proposal.close_time == 0),
            "known successor L11 must be retained"
        );
        assert!(
            recent
                .iter()
                .any(|p| p.proposal.prev_ledger == l12_hash && p.proposal.close_time == 0),
            "unacquired L12 must be retained"
        );

        // A newer unacquired L13 arriving at the same `t0` must replace L12 (tie goes to newcomer)
        // without evicting L10 or L11.
        let p13 = PeerProposal::sign_new(
            Proposal::new_initial(peer_id, l13_hash, tx13, 0, t0),
            peer_pk,
            peer_sk,
        )
        .unwrap();
        let _ = engine.peer_proposal(t0, p13).unwrap();

        let recent = engine.recent_peer_positions.get(&peer_id).unwrap();
        assert_eq!(
            recent.iter().filter(|p| p.proposal.close_time == 0).count(),
            MAX_ZERO_CLOSE_TIME_PROPOSALS_PER_PEER
        );
        assert!(
            recent
                .iter()
                .any(|p| p.proposal.prev_ledger == l10.hash256() && p.proposal.close_time == 0),
            "L10 must remain after same-second unacquired L13 replaces L12"
        );
        assert!(
            recent
                .iter()
                .any(|p| p.proposal.prev_ledger == l11.hash256() && p.proposal.close_time == 0),
            "L11 must remain after same-second unacquired L13 replaces L12"
        );
        assert!(
            recent
                .iter()
                .any(|p| p.proposal.prev_ledger == l13_hash && p.proposal.close_time == 0),
            "newer same-second unacquired L13 must replace L12"
        );
        assert!(
            !recent
                .iter()
                .any(|p| p.proposal.prev_ledger == l12_hash && p.proposal.close_time == 0),
            "older unacquired L12 should be replaced by L13"
        );
    }

    #[test]
    fn zero_close_time_unknown_replay_cannot_evict_known_successor() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("zero-replay-succ-{i}")))
            .collect();
        let t0 = 6_000u32;

        let mut l10 = make_genesis();
        l10.ledger_seq = 10;
        l10.close_time = t0 - 2;
        l10.hash = xrpl_crypto::sha512_half(b"zero-replay-l10");

        let mut l11 = make_genesis();
        l11.ledger_seq = 11;
        l11.parent_hash = l10.hash;
        l11.close_time = t0 - 1;
        l11.hash = xrpl_crypto::sha512_half(b"zero-replay-l11");

        let mut l12_known = make_genesis();
        l12_known.ledger_seq = 12;
        l12_known.parent_hash = l11.hash;
        l12_known.close_time = t0;
        l12_known.hash = xrpl_crypto::sha512_half(b"zero-replay-l12-known");

        let l12_unacq = Hash256::from_bytes(xrpl_crypto::sha512_half(b"zero-replay-l12-unacq"));
        let unknown_replay = Hash256::from_bytes(xrpl_crypto::sha512_half(b"zero-replay-unknown"));
        let tx = Hash256::from_bytes([0x22; 32]);

        let (ref peer_pk, ref peer_sk) = keys[1];
        let peer_id = peer_pk.node_id();

        // Case A: Slots hold L10 (class 0), L11 (class 1), and unacquired L12 (class 2).
        // An unknown-ledger replay at `t0 + 1` (class 2) may only compete within class 2 and must
        // never evict known successor L11 (or current L10).
        let mut engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some(keys[0].clone()),
                parms: ConsensusParms::rippled_modern(),
                trusted_unl: keys.iter().map(|(pk, _)| *pk).collect(),
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 96,
                quorum_override: None,
            },
            l10.clone(),
            t0,
            0,
        );
        engine
            .validation_tracker
            .register_ledger_header(l11.clone());
        let _ = engine.start_round(t0, 1_000, l10.hash256(), l10.clone(), &[], true);

        for prev in [l10.hash256(), l11.hash256(), l12_unacq] {
            let prop = PeerProposal::sign_new(
                Proposal::new_initial(peer_id, prev, tx, 0, t0),
                peer_pk,
                peer_sk,
            )
            .unwrap();
            let _ = engine.peer_proposal(t0, prop).unwrap();
        }
        let replay = PeerProposal::sign_new(
            Proposal::new_initial(peer_id, unknown_replay, tx, 0, t0 + 1),
            peer_pk,
            peer_sk,
        )
        .unwrap();
        let _ = engine.peer_proposal(t0 + 1, replay).unwrap();

        let recent = engine.recent_peer_positions.get(&peer_id).unwrap();
        assert!(
            recent
                .iter()
                .any(|p| p.proposal.prev_ledger == l10.hash256() && p.proposal.close_time == 0),
            "unknown-ledger replay at t0+1 must not evict current ledger L10"
        );
        assert!(
            recent
                .iter()
                .any(|p| p.proposal.prev_ledger == l11.hash256() && p.proposal.close_time == 0),
            "unknown-ledger replay at t0+1 must not evict known successor L11"
        );

        // Case B: Slots hold L10 (class 0), L11 (class 1), and known L12 (class 1).
        // With no class 2 or class 3 entries present, an unknown-ledger replay at `t0 + 1` must be
        // dropped completely without evicting L10, L11, or L12.
        let mut engine_b = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some(keys[0].clone()),
                parms: ConsensusParms::rippled_modern(),
                trusted_unl: keys.iter().map(|(pk, _)| *pk).collect(),
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 97,
                quorum_override: None,
            },
            l10.clone(),
            t0,
            0,
        );
        engine_b
            .validation_tracker
            .register_ledger_header(l11.clone());
        engine_b
            .validation_tracker
            .register_ledger_header(l12_known.clone());
        let _ = engine_b.start_round(t0, 1_000, l10.hash256(), l10.clone(), &[], true);

        for prev in [l10.hash256(), l11.hash256(), l12_known.hash256()] {
            let prop = PeerProposal::sign_new(
                Proposal::new_initial(peer_id, prev, tx, 0, t0),
                peer_pk,
                peer_sk,
            )
            .unwrap();
            let _ = engine_b.peer_proposal(t0, prop).unwrap();
        }
        let replay_b = PeerProposal::sign_new(
            Proposal::new_initial(peer_id, unknown_replay, tx, 0, t0 + 1),
            peer_pk,
            peer_sk,
        )
        .unwrap();
        let _ = engine_b.peer_proposal(t0 + 1, replay_b).unwrap();

        let recent_b = engine_b.recent_peer_positions.get(&peer_id).unwrap();
        assert!(
            recent_b
                .iter()
                .any(|p| p.proposal.prev_ledger == l11.hash256() && p.proposal.close_time == 0),
            "unknown-ledger replay at t0+1 must not evict known successor L11"
        );
        assert!(
            recent_b.iter().any(
                |p| p.proposal.prev_ledger == l12_known.hash256() && p.proposal.close_time == 0
            ),
            "unknown-ledger replay at t0+1 must not evict known successor L12"
        );
        assert!(
            !recent_b
                .iter()
                .any(|p| p.proposal.prev_ledger == unknown_replay),
            "unknown-ledger replay must be dropped when all slots hold class 0/1 entries"
        );
    }

    #[test]
    fn check_ledger_retargets_abandoned_proposal_fallback_in_wrong_ledger() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("fallback-retarget-{i}")))
            .collect();
        let now_s = 3_000u32;
        let mut l10 = make_genesis();
        l10.ledger_seq = 10;
        l10.close_time = now_s;
        l10.validated = true;
        l10.hash = xrpl_crypto::sha512_half(b"fallback-retarget-l10");

        let mut subsecond_parms = ConsensusParms::rippled_modern();
        subsecond_parms.ledger_min_close_ms = 166;
        subsecond_parms.ledger_idle_interval_ms = 166;
        subsecond_parms.ledger_min_consensus_ms = 180;
        subsecond_parms.enforce_resolution_idle_floor = false;
        subsecond_parms.use_monotonic_idle_timer = true;
        subsecond_parms.allow_subsecond_validation_signing_time = true;

        for parms in [ConsensusParms::rippled_modern(), subsecond_parms] {
            let mut engine = ConsensusEngine::new(
                ConsensusConfig {
                    validator_keys: Some(keys[0].clone()),
                    parms,
                    trusted_unl: keys.iter().map(|(pk, _)| *pk).collect(),
                    proposing: true,
                    require_trusted_proposals: true,
                    validation_cookie: 88,
                    quorum_override: None,
                },
                l10.clone(),
                now_s,
                0,
            );
            let _ = engine.start_round(now_s, 1_000, l10.hash256(), l10.clone(), &[], true);

            let h11_a = Hash256(xrpl_crypto::sha512_half(b"unacquired-h11-a"));
            let h12 = Hash256(xrpl_crypto::sha512_half(b"unacquired-h12"));
            let tx_a = Hash256(xrpl_crypto::sha512_half(b"tx-a"));
            let tx_b = Hash256(xrpl_crypto::sha512_half(b"tx-b"));

            // 3/5 trusted peers propose on unacquired H11_A with no newer validations.
            for (pk, sk) in keys.iter().skip(1).take(3) {
                let prop = PeerProposal::sign_new(
                    Proposal::new_initial(pk.node_id(), h11_a, tx_a, now_s, now_s),
                    pk,
                    sk,
                )
                .unwrap();
                let _ = engine.peer_proposal(now_s, prop).unwrap();
            }

            let mut actions_a = Vec::new();
            engine.check_ledger(now_s, 1_200, &mut actions_a);
            assert_eq!(engine.mode, ConsensusMode::WrongLedger);
            assert_eq!(engine.prev_ledger_id(), h11_a);
            assert_eq!(engine.proposal_fallback_target, Some(h11_a));
            assert!(actions_a.iter().any(|a| matches!(
                a,
                ConsensusAction::AcquireLedger { ledger_hash, .. } if *ledger_hash == h11_a
            )));

            // Proposing majority abandons H11_A and moves on to unacquired H12.
            for (pk, sk) in keys.iter().skip(1).take(3) {
                let prop = PeerProposal::sign_new(
                    Proposal::new_initial(pk.node_id(), h12, tx_b, now_s + 1, now_s + 1),
                    pk,
                    sk,
                )
                .unwrap();
                let _ = engine.peer_proposal(now_s + 1, prop).unwrap();
            }

            let mut actions_b = Vec::new();
            engine.check_ledger(now_s + 1, 1_550, &mut actions_b);
            assert_eq!(engine.mode, ConsensusMode::WrongLedger);
            assert_eq!(engine.prev_ledger_id(), h12);
            assert_eq!(engine.proposal_fallback_target, Some(h12));
            assert!(actions_b.iter().any(|a| matches!(
                a,
                ConsensusAction::AcquireLedger { ledger_hash, .. } if *ledger_hash == h12
            )));
        }
    }

    #[test]
    fn check_ledger_retargets_unacquirable_non_fallback_target_after_timeout() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("timeout-retarget-{i}")))
            .collect();
        let now_s = 4_000u32;
        let mut l10 = make_genesis();
        l10.ledger_seq = 10;
        l10.close_time = now_s;
        l10.validated = true;
        l10.hash = xrpl_crypto::sha512_half(b"timeout-retarget-l10");

        let parms = ConsensusParms::rippled_modern();
        let timeout_ms = parms
            .ledger_idle_interval_ms
            .max(parms.ledger_min_close_ms)
            .max(1_000);
        let mut engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some(keys[0].clone()),
                parms,
                trusted_unl: keys.iter().map(|(pk, _)| *pk).collect(),
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 89,
                quorum_override: None,
            },
            l10.clone(),
            now_s,
            0,
        );
        let _ = engine.start_round(now_s, 1_000, l10.hash256(), l10.clone(), &[], true);

        // Enter WrongLedger targeting an unacquired non-fallback ledger X (e.g. whose
        // validations later expired so `get_preferred` returns `None`).
        let dead_x = Hash256(xrpl_crypto::sha512_half(b"dead-non-fallback-x"));
        let live_y = Hash256(xrpl_crypto::sha512_half(b"live-proposal-majority-y"));
        let mut init_actions = Vec::new();
        engine.handle_wrong_ledger(now_s, 2_000, dead_x, None, &mut init_actions);
        assert_eq!(engine.mode, ConsensusMode::WrongLedger);
        assert_eq!(engine.prev_ledger_id(), dead_x);
        assert_eq!(engine.proposal_fallback_target, None);

        // Trusted majority proposes on unknown ledger Y.
        let tx_y = Hash256(xrpl_crypto::sha512_half(b"tx-y"));
        for (pk, sk) in keys.iter().skip(1).take(3) {
            let prop = PeerProposal::sign_new(
                Proposal::new_initial(pk.node_id(), live_y, tx_y, now_s + 1, now_s + 1),
                pk,
                sk,
            )
            .unwrap();
            let _ = engine.peer_proposal(now_s + 1, prop).unwrap();
        }

        // Before timeout: anti-thrash guard keeps targeting X.
        let actions_early = engine.timer_entry(now_s + 1, 2_000 + timeout_ms - 1);
        assert_eq!(engine.prev_ledger_id(), dead_x);
        assert!(actions_early.iter().any(|a| matches!(
            a,
            ConsensusAction::AcquireLedger { ledger_hash, .. } if *ledger_hash == dead_x
        )));

        // After timeout: timer_entry retargets to live proposal majority Y.
        let actions_after = engine.timer_entry(now_s + 16, 2_000 + timeout_ms);
        assert_eq!(engine.prev_ledger_id(), live_y);
        assert_eq!(engine.proposal_fallback_target, Some(live_y));
        assert!(actions_after.iter().any(|a| matches!(
            a,
            ConsensusAction::AcquireLedger { ledger_hash, .. } if *ledger_hash == live_y
        )));
    }

    #[test]
    fn self_proposal_high_s_reflection_is_rejected_and_not_double_counted() {
        const SECP256K1_N: [u8; 32] = [
            0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
            0xFF, 0xFE, 0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C,
            0xD0, 0x36, 0x41, 0x41,
        ];

        fn encode_der_int(val: &[u8; 32]) -> Vec<u8> {
            let trimmed = match val.iter().position(|&b| b != 0) {
                Some(idx) => &val[idx..],
                None => &[0u8][..],
            };
            let mut out = Vec::with_capacity(2 + 1 + trimmed.len());
            out.push(0x02);
            if (trimmed[0] & 0x80) != 0 {
                out.push((trimmed.len() + 1) as u8);
                out.push(0x00);
            } else {
                out.push(trimmed.len() as u8);
            }
            out.extend_from_slice(trimmed);
            out
        }

        fn to_high_s_der(sig: &[u8]) -> Vec<u8> {
            assert_eq!(sig[0], 0x30);
            let r_len = usize::from(sig[3]);
            let r_slice = &sig[4..4 + r_len];
            let s_offset = 4 + r_len;
            let s_len = usize::from(sig[s_offset + 1]);
            let s_slice = &sig[s_offset + 2..s_offset + 2 + s_len];

            let mut s_be = [0u8; 32];
            let s_trimmed = if s_slice.len() == 33 {
                &s_slice[1..]
            } else {
                s_slice
            };
            s_be[32 - s_trimmed.len()..].copy_from_slice(s_trimmed);

            let mut high_s = [0u8; 32];
            let mut borrow = 0u16;
            for i in (0..32).rev() {
                let n_byte = u16::from(SECP256K1_N[i]);
                let s_byte = u16::from(s_be[i]) + borrow;
                if n_byte >= s_byte {
                    high_s[i] = (n_byte - s_byte) as u8;
                    borrow = 0;
                } else {
                    high_s[i] = (n_byte + 256 - s_byte) as u8;
                    borrow = 1;
                }
            }

            let mut r_part = Vec::with_capacity(2 + r_len);
            r_part.push(0x02);
            r_part.push(r_len as u8);
            r_part.extend_from_slice(r_slice);
            let s_part = encode_der_int(&high_s);

            let mut der = Vec::with_capacity(2 + r_part.len() + s_part.len());
            der.push(0x30);
            der.push((r_part.len() + s_part.len()) as u8);
            der.extend_from_slice(&r_part);
            der.extend_from_slice(&s_part);
            der
        }

        let keys: Vec<_> = (0..5)
            .map(|i| {
                let seed = Seed::from_passphrase(&format!("self-reflect-secp-{i}"));
                seed.derive_node_keypair(KeyType::Secp256k1).unwrap()
            })
            .collect();
        let now_s = 1_000u32;
        let mut l1 = make_genesis();
        l1.close_time = now_s.saturating_sub(5);
        let parms = ConsensusParms::rippled_modern();
        let max_cons_ms = parms.ledger_max_consensus_ms;
        let mut engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some(keys[0].clone()),
                parms,
                trusted_unl: keys.iter().map(|(pk, _)| *pk).collect(),
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 7,
                quorum_override: None,
            },
            l1.clone(),
            now_s,
            0,
        );
        let _ = engine.start_round(now_s, 1_000, l1.hash256(), l1, &[], true);
        let _ = engine.open_txs.insert_raw(vec![0xAA; 8]);

        // Enter Establish and capture our broadcast proposal.
        let open_actions = engine.timer_entry(now_s + 10, 11_000);
        assert_eq!(engine.phase(), ConsensusPhase::Establish);
        let low_s = open_actions
            .into_iter()
            .find_map(|a| match a {
                ConsensusAction::BroadcastProposal(p) => Some(p),
                _ => None,
            })
            .expect("must broadcast initial proposal");

        let mut high_s = low_s.clone();
        high_s.signature = to_high_s_der(&low_s.signature);
        assert_ne!(high_s.signature, low_s.signature);
        assert!(
            high_s.verify().is_ok(),
            "high-S twin must still pass verify()"
        );
        assert_eq!(
            high_s.suppression_id(),
            low_s.suppression_id(),
            "suppression_id must normalize high-S Secp256k1 twin"
        );

        // Reflect the high-S proposal back to the local validator (both unverified and preverified).
        let reflected_actions = engine
            .peer_proposal_with_preverified(now_s + 10, high_s.clone(), false)
            .unwrap();
        assert!(
            !reflected_actions
                .iter()
                .any(|a| matches!(a, ConsensusAction::RelayProposal(_))),
            "reflected self-proposal must not be relayed"
        );
        assert!(
            engine.peer_proposals().is_empty(),
            "reflected self-proposal must not enter curr_peer_positions"
        );

        let preverified_actions = engine
            .peer_proposal_with_preverified(now_s + 10, high_s, true)
            .unwrap();
        assert!(preverified_actions.is_empty());
        assert!(engine.peer_proposals().is_empty());

        // An isolated validator must not reach ConsensusState::Yes before ledger_max_consensus_ms.
        let before_max_ms = 11_000 + max_cons_ms - 1_000;
        let _ = engine.timer_entry(now_s + 13, before_max_ms);
        assert_eq!(engine.phase(), ConsensusPhase::Establish);
        assert_ne!(
            engine.phase_state.round().map(|r| r.state),
            Some(ConsensusState::Yes)
        );
    }

    #[test]
    fn set_validator_signers_preserves_full_unl_quorum_on_colliding_ephemeral_keys() {
        let masters: Vec<_> = (0..10)
            .map(|i| make_key(&format!("unl-master-{i}")))
            .collect();
        let eph: Vec<_> = (0..10).map(|i| make_key(&format!("unl-eph-{i}"))).collect();

        let now_s = 2_000u32;
        let l1 = make_genesis();
        let mut engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: None,
                parms: ConsensusParms::rippled_modern(),
                trusted_unl: Vec::new(),
                proposing: false,
                require_trusted_proposals: true,
                validation_cookie: 9,
                quorum_override: None,
            },
            l1.clone(),
            now_s,
            0,
        );

        // Masters 0 and 1 collide on the same ephemeral signing key `eph[0]`.
        let mut signer_map = std::collections::HashMap::new();
        signer_map.insert(masters[0].0, eph[0].0);
        signer_map.insert(masters[1].0, eph[0].0);
        for i in 2..10 {
            signer_map.insert(masters[i].0, eph[i].0);
        }
        engine.set_validator_signers(&signer_map);

        // Put 2 non-colliding masters (8 and 9) on the Negative UNL.
        let neg: std::collections::HashSet<[u8; 20]> =
            [masters[8].0.node_id(), masters[9].0.node_id()]
                .into_iter()
                .collect();
        engine.validation_tracker_mut().set_negative_unl(neg);

        // Full UNL size must remain 10 (not 8), and quorum for (total=10, effective=8) is 7.
        assert_eq!(engine.validation_tracker().unl_size(), 10);
        assert_eq!(engine.validation_tracker().quorum(), 7);

        // Proposals signed by the colliding ephemeral key must be rejected.
        let colliding_prop = PeerProposal::sign_new(
            Proposal::new_initial(
                eph[0].0.node_id(),
                l1.hash256(),
                Hash256([0x33; 32]),
                now_s,
                now_s,
            ),
            &eph[0].0,
            &eph[0].1,
        )
        .unwrap();
        assert!(engine.peer_proposal(now_s, colliding_prop).is_err());

        // Validations signed by the colliding ephemeral key must also be rejected.
        let colliding_val = SignedValidation::build_and_sign(
            &ValidationPayload {
                ledger_hash: l1.hash256(),
                ledger_seq: l1.ledger_seq,
                signing_time: now_s,
                is_full: true,
                consensus_hash: None,
                close_time: None,
                cookie: Some(1),
                validated_hash: None,
                load_fee: None,
                server_version: None,
                base_fee_drops: None,
                reserve_base_drops: None,
                reserve_increment_drops: None,
                amendments: None,
            },
            &eph[0].0,
            &eph[0].1,
        )
        .unwrap();
        let val_actions = engine.peer_validation(now_s, colliding_val).unwrap();
        assert!(val_actions.is_empty());
        assert_eq!(
            engine
                .validation_tracker()
                .trusted_full_count(&l1.hash256()),
            0
        );
    }

    #[test]
    fn preferred_ledger_from_proposals_accepts_rounded_close_time_at_coarse_resolution() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("coarse-res-{i}")))
            .collect();
        let now_s = 1_049u32;
        let mut prev = make_genesis();
        prev.ledger_seq = 50;
        prev.close_time = 1_030;
        prev.close_time_resolution = 60;
        prev.hash = xrpl_crypto::sha512_half(b"coarse-res-prev");

        let mut engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some(keys[0].clone()),
                parms: ConsensusParms::rippled_modern(),
                trusted_unl: keys.iter().map(|(pk, _)| *pk).collect(),
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 11,
                quorum_override: None,
            },
            prev.clone(),
            now_s,
            0,
        );
        let _ = engine.start_round(now_s, 0, prev.hash256(), prev, &[], true);
        engine.close_resolution = 60;

        // Verify close_ledger sends unrounded `now_s` in initial `propose_seq == 0` proposal.
        let mut close_actions = Vec::new();
        engine.close_ledger(now_s, 2_000, &mut close_actions);
        let init_prop = close_actions
            .iter()
            .find_map(|a| match a {
                ConsensusAction::BroadcastProposal(p) => Some(p),
                _ => None,
            })
            .expect("must broadcast initial proposal");
        assert_eq!(init_prop.proposal.propose_seq, 0);
        assert_eq!(init_prop.proposal.close_time, now_s);

        // At now_s = 1049 with close_resolution = 60, round_close_time(1049, 60) == 1020
        // which is <= now_s - propose_freshness_s (1029) and < prev_ledger.close_time (1030).
        let rounded_ct = round_close_time(now_s, 60);
        assert_eq!(rounded_ct, 1_020);
        let successor = Hash256(xrpl_crypto::sha512_half(b"coarse-res-successor"));
        let tx_hash = Hash256([0x55; 32]);
        for (pk, sk) in keys.iter().skip(1).take(3) {
            let prop = PeerProposal::sign_new(
                Proposal::new_initial(pk.node_id(), successor, tx_hash, rounded_ct, now_s),
                pk,
                sk,
            )
            .unwrap();
            let _ = engine.peer_proposal(now_s, prop).unwrap();
        }

        assert_eq!(
            engine.preferred_ledger_from_proposals(now_s),
            Some(successor)
        );
    }

    #[test]
    fn subsecond_check_ledger_switches_to_majority_lower_seq_fork_branch() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("subsec-fork-{i}")))
            .collect();
        let now_s = 5_000u32;

        let mut l100 = make_genesis();
        l100.ledger_seq = 100;
        l100.close_time = now_s.saturating_sub(2);
        l100.validated = true;
        l100.hash = xrpl_crypto::sha512_half(b"subsec-fork-l100");

        let mut l101f = l100.clone();
        l101f.ledger_seq = 101;
        l101f.parent_hash = l100.hash;
        l101f.validated = false;
        l101f.hash = xrpl_crypto::sha512_half(b"subsec-fork-l101f");

        let mut l102f = l101f.clone();
        l102f.ledger_seq = 102;
        l102f.parent_hash = l101f.hash;
        l102f.hash = xrpl_crypto::sha512_half(b"subsec-fork-l102f");

        let mut l101m = l100.clone();
        l101m.ledger_seq = 101;
        l101m.parent_hash = l100.hash;
        l101m.validated = false;
        l101m.hash = xrpl_crypto::sha512_half(b"subsec-fork-l101m");

        let mut parms = ConsensusParms::rippled_modern();
        parms.ledger_min_close_ms = 150;
        parms.ledger_idle_interval_ms = 200;
        parms.ledger_min_consensus_ms = 150;
        parms.allow_subsecond_validation_signing_time = true;
        assert!(parms.is_subsecond());

        let mut engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some(keys[0].clone()),
                parms,
                trusted_unl: keys.iter().map(|(pk, _)| *pk).collect(),
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 12,
                quorum_override: None,
            },
            l100.clone(),
            now_s,
            0,
        );
        engine.validation_tracker_mut().register_ledger_header(l100);
        engine
            .validation_tracker_mut()
            .register_ledger_header(l101f);
        engine
            .validation_tracker_mut()
            .register_ledger_header(l102f.clone());
        engine
            .validation_tracker_mut()
            .register_ledger_header(l101m.clone());
        engine.validated_seq = 100;
        let _ = engine.start_round(now_s, 100, l102f.hash256(), l102f, &[], true);
        assert_eq!(engine.validation_tracker().quorum(), 4);

        // 3 of 5 validators (majority, below quorum=4) validate competing fork 101M.
        for (idx, (pk, sk)) in keys.iter().enumerate().skip(2) {
            let val = SignedValidation::build_and_sign(
                &ValidationPayload {
                    ledger_hash: l101m.hash256(),
                    ledger_seq: 101,
                    signing_time: now_s,
                    is_full: true,
                    consensus_hash: None,
                    close_time: None,
                    cookie: Some(idx as u64),
                    validated_hash: None,
                    load_fee: None,
                    server_version: None,
                    base_fee_drops: None,
                    reserve_base_drops: None,
                    reserve_increment_drops: None,
                    amendments: None,
                },
                pk,
                sk,
            )
            .unwrap();
            let _ = engine.peer_validation(now_s, val).unwrap();
        }
        assert!(!engine.validation_tracker().is_quorum_met(&l101m.hash256()));

        // Running timer_entry on the 102F validator must switch to competing majority fork 101M.
        let actions = engine.timer_entry(now_s, 150);
        assert!(
            actions.iter().any(|a| matches!(
                a,
                ConsensusAction::SwitchedLedger(h) if h.hash256() == l101m.hash256()
            )),
            "102F validator must emit SwitchedLedger(101M), got {actions:?}"
        );
        assert_eq!(engine.prev_ledger_id(), l101m.hash256());
    }

    #[test]
    fn handle_wrong_ledger_clears_acquired_and_round_proposal_counts_across_hops() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("wrong-ledger-hop-{i}")))
            .collect();
        let now_s = 6_000u32;
        let l1 = make_genesis();
        let mut engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some(keys[0].clone()),
                parms: ConsensusParms::rippled_modern(),
                trusted_unl: keys.iter().map(|(pk, _)| *pk).collect(),
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 13,
                quorum_override: None,
            },
            l1.clone(),
            now_s,
            0,
        );
        let _ = engine.start_round(now_s, 0, l1.hash256(), l1, &[], true);

        let (peer_pk, peer_sk) = &keys[1];
        let mut last_prop_actions = Vec::new();
        for hop in 0..70u32 {
            let target = Hash256(xrpl_crypto::sha512_half(&hop.to_be_bytes()));
            let mut tx_set = TxSet::new();
            let tx_id = Hash256(xrpl_crypto::sha512_half(format!("hop-tx-{hop}").as_bytes()));
            let _ = tx_set.insert(tx_id, vec![(hop & 0xFF) as u8; 16]);
            let pos_hash = tx_set.id();

            let mut wrong_actions = Vec::new();
            engine.handle_wrong_ledger(
                now_s,
                u64::from(hop + 1) * 100,
                target,
                Some(10 + hop),
                &mut wrong_actions,
            );
            assert_eq!(engine.mode(), ConsensusMode::WrongLedger);

            let prop = PeerProposal::sign_new(
                Proposal::new_initial(peer_pk.node_id(), target, pos_hash, now_s, now_s),
                peer_pk,
                peer_sk,
            )
            .unwrap();
            let prop_actions = engine.peer_proposal(now_s, prop).unwrap();
            assert!(
                !prop_actions
                    .iter()
                    .any(|a| matches!(a, ConsensusAction::AcquireTxSet(_))),
                "must not emit AcquireTxSet while in WrongLedger"
            );
            let _ = engine.got_tx_set(now_s, tx_set);
            assert!(
                engine.acquired.is_empty(),
                "acquired TxSets must not accumulate in WrongLedger"
            );
            last_prop_actions = prop_actions;
        }

        // The 70th proposal (> MAX_PROPOSALS_PER_PEER_PER_ROUND = 64) must still be accepted & relayed.
        assert!(
            last_prop_actions
                .iter()
                .any(|a| matches!(a, ConsensusAction::RelayProposal(_))),
            "70th hop proposal must still be accepted and relayed"
        );
    }

    #[test]
    fn capped_byzantine_proposer_cannot_poison_round_compares_for_honest_tx_set() {
        let v_key = make_key("compares-poison-honest-v");
        let k1 = make_key("compares-poison-peer-1");
        let k2 = make_key("compares-poison-peer-2");
        // Ensure Byzantine proposer B has strictly smaller node_id than honest proposer H so
        // `got_tx_set` iterates `curr_peer_positions` (BTreeMap) with B before H.
        let (b_key, h_key) = if k1.0.node_id() < k2.0.node_id() {
            (k1, k2)
        } else {
            (k2, k1)
        };
        assert!(b_key.0.node_id() < h_key.0.node_id());

        let now_s = 7_000u32;
        let l1 = make_genesis();
        let mut engine = ConsensusEngine::new(
            ConsensusConfig {
                validator_keys: Some(v_key.clone()),
                parms: ConsensusParms::rippled_modern(),
                trusted_unl: vec![v_key.0, b_key.0, h_key.0],
                proposing: true,
                require_trusted_proposals: true,
                validation_cookie: 42,
                quorum_override: None,
            },
            l1.clone(),
            now_s,
            0,
        );
        let _ = engine.start_round(now_s, 0, l1.hash256(), l1.clone(), &[], true);
        // Transition V from Open -> Establish with an empty local TxSet.
        let open_close_ms = engine.parms().ledger_max_consensus_ms + 100;
        let _ = engine.timer_entry(now_s + 5, open_close_ms);
        assert_eq!(engine.phase(), ConsensusPhase::Establish);

        // Step 1: Byzantine proposer B exhausts `per_validator_ext_cap` (8192 / 4 = 2048) via spam TxSet J.
        let per_validator_ext_cap = MAX_DISPUTES_PER_ROUND / 4;
        let mut spam_set = TxSet::new();
        for i in 0..(per_validator_ext_cap + 16) {
            let tx_id = Hash256(xrpl_crypto::sha512_half(format!("spam-tx-{i}").as_bytes()));
            spam_set.insert(tx_id, vec![0xAA; 16]).unwrap();
        }
        let spam_hash = spam_set.id();
        let b_prop_spam = PeerProposal::sign_new(
            Proposal::new_initial(
                b_key.0.node_id(),
                l1.hash256(),
                spam_hash,
                now_s + 5,
                now_s + 5,
            ),
            &b_key.0,
            &b_key.1,
        )
        .unwrap();
        let _ = engine.peer_proposal(now_s + 5, b_prop_spam).unwrap();
        let _ = engine.got_tx_set(now_s + 5, spam_set);
        {
            let round = engine.phase_state.round().unwrap();
            assert_eq!(
                round
                    .disputes_added_by_peer
                    .get(&b_key.0.node_id())
                    .copied(),
                Some(per_validator_ext_cap),
                "B must have exhausted its per-validator external dispute cap"
            );
            assert!(
                !round.compares.contains(&spam_hash),
                "capped spam TxSet J must not be marked globally compared"
            );
            assert!(
                round
                    .capped_peer_compares
                    .contains(&(b_key.0.node_id(), spam_hash)),
                "(B, J) must be recorded in capped_peer_compares"
            );
        }

        // Step 2: Both B (with node_id < H) and honest H propose S_honest containing tx X
        // BEFORE `got_tx_set(S_honest)` arrives.
        let mut honest_set = TxSet::new();
        let tx_x_raw = make_valid_tx(7, 1);
        let tx_x_id = honest_set.insert_raw(tx_x_raw).unwrap();
        let honest_hash = honest_set.id();

        let mut b_pos_honest = Proposal::new_initial(
            b_key.0.node_id(),
            l1.hash256(),
            honest_hash,
            now_s + 5,
            now_s + 6,
        );
        b_pos_honest.propose_seq = 1;
        let b_prop_honest = PeerProposal::sign_new(b_pos_honest, &b_key.0, &b_key.1).unwrap();
        let _ = engine.peer_proposal(now_s + 6, b_prop_honest).unwrap();

        let h_prop_honest = PeerProposal::sign_new(
            Proposal::new_initial(
                h_key.0.node_id(),
                l1.hash256(),
                honest_hash,
                now_s + 5,
                now_s + 6,
            ),
            &h_key.0,
            &h_key.1,
        )
        .unwrap();
        let _ = engine.peer_proposal(now_s + 6, h_prop_honest).unwrap();

        // Step 3: `got_tx_set(S_honest)` iterates [B, H]. B is capped and skips X, but must NOT
        // poison `round.compares`; H must still create a DisputedTx for X.
        let got_actions = engine.got_tx_set(now_s + 6, honest_set);
        assert!(
            got_actions.iter().any(|a| matches!(
                a,
                ConsensusAction::ShareDisputedTx { tx_id, .. } if *tx_id == tx_x_id
            )),
            "honest proposer H must create DisputedTx for tx X despite B being capped"
        );
        {
            let round = engine.phase_state.round().unwrap();
            assert!(
                round.disputes.contains_key(&tx_x_id),
                "round.disputes must contain tx X"
            );
            assert!(
                round.compares.contains(&honest_hash),
                "S_honest must be marked globally compared once uncapped H completes"
            );
        }

        // Step 4: Advance establish timer so V updates its position to include X and converge to S_honest.
        let mut converged = false;
        for step in 1..=20u64 {
            let t_ms = open_close_ms + step * 500;
            let _ = engine.timer_entry(now_s + 6 + (step as u32), t_ms);
            if let Some(round) = engine.phase_state.round() {
                if round.position.position == honest_hash {
                    converged = true;
                    break;
                }
            }
        }
        assert!(
            converged,
            "honest validator V must converge its position to S_honest"
        );
    }
}
