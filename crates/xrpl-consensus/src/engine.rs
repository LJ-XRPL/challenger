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
    eff_close_time, get_next_ledger_time_resolution, median_close_offset, round_close_time,
    ConsensusCloseTimes, ConsensusTimer,
};
use crate::validation::{SignedValidation, ValStatus, ValidationPayload, ValidationTracker};

/// Maximum number of recent proposals retained per peer for wrong-ledger playback.
const MAX_RECENT_PROPOSALS_PER_PEER: usize = 10;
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
        let min_open_ms = parms.ledger_min_close_ms.min(idle_interval_ms);
        return open_time_ms >= min_open_ms
            && time_since_prev_close_ms >= i64::try_from(idle_interval_ms).unwrap_or(i64::MAX);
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

    let max_agree_time = prev_agree_time_ms
        .saturating_mul(parms.ledger_abandon_consensus_factor)
        .clamp(
            parms.ledger_max_consensus_ms,
            parms.ledger_abandon_consensus_ms,
        );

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
    pub fn seed_last_validation(&mut self, seq: u32, sign_time_s: u32) {
        self.validation_tracker
            .seed_local_seq_enforcer(seq, sign_time_s);
        self.last_validation_time_s = self.last_validation_time_s.max(sign_time_s);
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

        let can_propose = proposing && self.config.validator_keys.is_some();
        let mut start_mode = if can_propose {
            ConsensusMode::Proposing
        } else {
            ConsensusMode::Observing
        };

        if prev_ledger.hash256() != prev_ledger_id {
            if let Some(known) = self.validation_tracker.get_ledger(&prev_ledger_id).cloned() {
                prev_ledger = known;
            } else {
                start_mode = ConsensusMode::WrongLedger;
                actions.push(ConsensusAction::AcquireLedger {
                    ledger_hash: prev_ledger_id,
                    ledger_seq: None,
                });
            }
        }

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

        self.playback_proposals(actions);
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
        if self.validator_signers.as_ref() == Some(&signers) {
            return;
        }
        let trusted: Vec<_> = signers.values().copied().collect();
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

        // 2. Reject wildly skewed proposal close_times before verifying or relaying.
        if peer_pos.proposal.close_time != 0
            && !peer_pos.proposal.is_bow_out()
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

        let recent = self.recent_peer_positions.entry(peer_id).or_default();
        if recent.len() >= MAX_RECENT_PROPOSALS_PER_PEER {
            recent.pop_front();
        }
        recent.push_back(peer_pos.clone());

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
        } else if self.requested_tx_sets.insert(pos_hash) {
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
        ) {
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

        actions.push(ConsensusAction::RelayValidation(val));
        if !self.validation_tracker.has_ledger(&ledger_hash) {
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
        let should_validate = self.config.proposing
            && self.mode == ConsensusMode::Proposing
            && !consensus_fail
            && !empty_required_unl
            && self
                .validation_tracker
                .would_allow_validate_seq(now_s, ledger_seq);

        if should_validate {
            if let Some((pk, sk)) = &self.config.validator_keys {
                let sign_time = now_s.max(self.last_validation_time_s.saturating_add(1));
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
            if hash == self.prev_ledger_id {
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
            } else if seq > self.prev_ledger.ledger_seq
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
            || !self.config.proposing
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

    fn check_ledger(&mut self, now_s: u32, now_mono_ms: u64, actions: &mut Vec<ConsensusAction>) {
        let preferred = self.validation_tracker.get_preferred(&self.prev_ledger);
        let net_lgr = preferred.map_or(self.prev_ledger_id, |(_, h)| h);
        let net_seq = preferred.map(|(s, _)| s);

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

    fn handle_wrong_ledger(
        &mut self,
        now_s: u32,
        now_mono_ms: u64,
        target_lgr_id: Hash256,
        target_seq: Option<u32>,
        actions: &mut Vec<ConsensusAction>,
    ) {
        self.leave_consensus(actions);

        let ledger_changed = self.prev_ledger_id != target_lgr_id;
        if ledger_changed {
            self.prev_ledger_id = target_lgr_id;
            if let Some(round) = self.phase_state.round_mut() {
                round.disputes.clear();
                round.compares.clear();
            }
            self.curr_peer_positions.clear();
            self.raw_close_times.peers.clear();
            self.dead_nodes.clear();
            self.initial_close_time_peers.clear();
            self.requested_tx_sets.clear();
        }

        if self.prev_ledger.hash256() == self.prev_ledger_id {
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
            if ledger_changed {
                self.playback_proposals(actions);
            }
            self.set_mode(ConsensusMode::WrongLedger, actions);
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

        let since_close_ms = (i64::from(now_s) - i64::from(last_close_time)).saturating_mul(1_000);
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
        let rounded_close = round_close_time(now_s, self.close_resolution);
        let position = Proposal::new_initial(
            self.self_node_id(),
            self.prev_ledger_id,
            tx_hash,
            rounded_close,
            now_s,
        );

        let mut round_time = ConsensusTimer::new(now_mono_ms);
        round_time.reset(now_mono_ms);

        self.phase_state = PhaseState::Establish(RoundState {
            txns: txns.clone(),
            position: position.clone(),
            disputes: BTreeMap::new(),
            compares: BTreeSet::new(),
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
        for pp in self.curr_peer_positions.values() {
            let pos = pp.proposal.position;
            if let Some(set) = self.acquired.get(&pos).cloned() {
                peer_sets.push(set);
            } else if !pos.is_zero() && self.requested_tx_sets.insert(pos) {
                missing_sets.insert(pos);
            }
        }
        for pos in missing_sets {
            actions.push(ConsensusAction::AcquireTxSet(pos));
        }
        for set in peer_sets {
            self.create_disputes(&set, actions);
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

        let step_ms = self
            .config
            .parms
            .ledger_granularity_ms
            .min(self.config.parms.ledger_min_consensus_ms)
            .max(1);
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
            (self.prev_ledger.close_time.saturating_add(1), false)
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

    fn create_disputes(&mut self, other: &TxSet, actions: &mut Vec<ConsensusAction>) {
        let Some(round) = self.phase_state.round_mut() else {
            return;
        };
        if !round.compares.insert(other.id()) {
            return;
        }
        if round.txns.id() == other.id() {
            return;
        }

        let Ok(differences) = round.txns.compare(other) else {
            return;
        };

        for (tx_id, in_ours) in differences {
            if round.disputes.contains_key(&tx_id) {
                continue;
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
            for (&node_id, peer_pos) in &self.curr_peer_positions {
                if let Some(peer_set) = self.acquired.get(&peer_pos.proposal.position) {
                    if dispute.set_vote(node_id, peer_set.exists(&tx_id)) {
                        self.peer_unchanged_counter = 0;
                    }
                }
            }
            if round.disputes.len() >= MAX_DISPUTES_PER_ROUND {
                break;
            }
            actions.push(ConsensusAction::ShareDisputedTx { tx_id, raw_tx });
            round.disputes.insert(tx_id, dispute);
        }
    }

    fn update_disputes(
        &mut self,
        node_id: [u8; 20],
        other: &TxSet,
        actions: &mut Vec<ConsensusAction>,
    ) {
        let needs_create = self
            .phase_state
            .round()
            .is_some_and(|r| !r.compares.contains(&other.id()));
        if needs_create {
            self.create_disputes(other, actions);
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
    fn empty_ledger_does_not_close_immediately_on_open_tick_zero_after_round_delay() {
        let (pk, sk) = make_key("no-tick0-empty");
        let genesis = make_genesis(); // close_time = 100
        let mut l2 = genesis.clone();
        l2.ledger_seq = 2;
        l2.parent_hash = genesis.hash;
        // Simulate seq=2 closing at 104s (rounded down to 100s) and validating 15s later at 119s:
        // since_close_ms = (119 - 100) * 1000 = 19_000ms >> idle_interval_ms (3_000ms).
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

        // Even though since_close_ms == 19_000 >= 3_000, empty Open must stay open for
        // ledger_min_close_ms (2_000ms) so incoming transactions do not miss the round.
        for delta_ms in [0u64, 250, 1_000, 1_750] {
            let actions = engine.timer_entry(119 + (delta_ms / 1_000) as u32, 19_000 + delta_ms);
            assert_eq!(
                engine.phase(),
                ConsensusPhase::Open,
                "must stay Open at open_time={delta_ms}ms"
            );
            assert!(actions.is_empty());
        }

        // Once open_time_ms reaches ledger_min_close_ms (2_000ms) and since_close >= 3_000ms,
        // the idle empty ledger closes into Establish.
        let actions = engine.timer_entry(121, 21_000);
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
        let keys: Vec<(NodePublicKey, NodePrivateKey)> =
            (0..5).map(|i| make_key(&format!("open-pace-{i}"))).collect();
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
}
