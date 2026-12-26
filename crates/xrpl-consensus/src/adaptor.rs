//! RCPA phase/mode state enums, sans-IO `ConsensusAction`, and decoupled `LedgerExecutor`/`ConsensusAdaptor` boundary.

use std::fmt;

use serde::{Deserialize, Serialize};
use xrpl_crypto::Hash256;
use xrpl_shamap::LedgerHeader;

use crate::dispute::{OrderedTx, TxSet};
use crate::error::ConsensusError;
use crate::parms::ConsensusState;
use crate::proposal::PeerProposal;
use crate::validation::SignedValidation;

/// RCPA round phase (`Open -> Establish -> Processing -> Accepted`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ConsensusPhase {
    /// Collecting candidate transactions prior to closing the open ledger.
    Open,
    /// Exchanging proposals and resolving disputed transactions and close time.
    Establish,
    /// Executing the agreed transaction set onto the parent ledger to build a closed header.
    Processing,
    /// Ledger closed and validation broadcast; awaiting UNL quorum and next `start_round`.
    Accepted,
}

impl fmt::Display for ConsensusPhase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open => f.write_str("open"),
            Self::Establish => f.write_str("establish"),
            Self::Processing => f.write_str("processing"),
            Self::Accepted => f.write_str("accepted"),
        }
    }
}

/// Operating mode of a consensus participant (`rippled::ConsensusMode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ConsensusMode {
    /// Normal validator proposing positions and signing full validations.
    Proposing,
    /// Observing peer proposals without proposing (or after bowing out).
    Observing,
    /// Working on the wrong prior ledger; acquiring the UNL-preferred ledger.
    WrongLedger,
    /// Recovered from `WrongLedger` onto the preferred ledger; observing for this round.
    SwitchedLedger,
}

impl fmt::Display for ConsensusMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Proposing => f.write_str("proposing"),
            Self::Observing => f.write_str("observing"),
            Self::WrongLedger => f.write_str("wrongLedger"),
            Self::SwitchedLedger => f.write_str("switchedLedger"),
        }
    }
}

/// Payload emitted when consensus transitions `Establish -> Processing` to execute and close a ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloseLedgerRequest {
    /// Parent closed ledger header.
    pub parent_header: LedgerHeader,
    /// Agreed transaction set (`SHAMap(TransactionNoMeta)`).
    pub tx_set: TxSet,
    /// Deterministically sorted transaction list (`CanonicalTXSet` salted order).
    pub ordered_txs: Vec<OrderedTx>,
    /// Effective ledger close time (Ripple seconds). When `!close_time_agreed`, equals
    /// `parent_close_time + 1` in standard `rippled` mode, or `parent_close_time` when
    /// `allow_subsecond_validation_signing_time` is enabled.
    pub close_time: u32,
    /// Whether close-time consensus succeeded (`false` sets `LCF_NO_CONSENSUS_TIME`).
    pub close_time_agreed: bool,
    /// Close-time rounding resolution used for this ledger.
    pub close_time_resolution: u8,
    /// Whether consensus failed (`MovedOn` or `Expired`) rather than reaching normal agreement.
    pub consensus_fail: bool,
}

/// Sans-IO output actions emitted by [`crate::engine::ConsensusEngine`].
#[derive(Debug, Clone)]
pub enum ConsensusAction {
    /// Broadcast our own newly signed proposal (`TMProposeSet`).
    BroadcastProposal(PeerProposal),
    /// Relay a newly received valid peer proposal.
    RelayProposal(PeerProposal),
    /// Share our candidate transaction set with peers.
    ShareTxSet(TxSet),
    /// Request an unknown transaction set by root hash.
    AcquireTxSet(Hash256),
    /// Share a disputed transaction payload with peers.
    ShareDisputedTx {
        /// Transaction ID (`TXN\0`).
        tx_id: Hash256,
        /// Raw serialized transaction bytes.
        raw_tx: Vec<u8>,
    },
    /// Execute agreed transactions and close the ledger (`Establish -> Processing`).
    CloseLedger(CloseLedgerRequest),
    /// Broadcast our signed `STValidation` (`TMValidation`, `VAL\0`).
    BroadcastValidation(SignedValidation),
    /// Relay a newly received current, trusted peer validation (`TMValidation`).
    RelayValidation(SignedValidation),
    /// A ledger reached `>= 80%` UNL full validation quorum.
    LedgerValidated {
        /// Canonical `LWR\0` ledger hash.
        ledger_hash: Hash256,
        /// Validated ledger sequence number.
        ledger_seq: u32,
    },
    /// Request an unknown ledger header/state from peers (`TMGetLedger`).
    AcquireLedger {
        /// Target ledger hash.
        ledger_hash: Hash256,
        /// Target ledger sequence if known.
        ledger_seq: Option<u32>,
    },
    /// Switched working prior ledger (`prev_ledger`) to a different ledger header.
    SwitchedLedger(LedgerHeader),
    /// Consensus operating mode changed.
    ModeChanged {
        /// Previous mode.
        before: ConsensusMode,
        /// New mode.
        after: ConsensusMode,
    },
}

/// Full outcome of executing and closing a consensus ledger via [`LedgerExecutor::close_ledger_with_outcome`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloseLedgerResult {
    /// Resulting closed ledger header (`accepted = true`, `validated = false`).
    pub header: LedgerHeader,
    /// Transaction IDs from `CloseLedgerRequest::ordered_txs` that applied (`tesSUCCESS`/`tec*`).
    pub applied_txs: Vec<Hash256>,
    /// Transaction IDs that permanently failed (`tef*`/`tem*`/`tel*`/malformed).
    pub failed_txs: Vec<Hash256>,
    /// Transaction IDs that remained unapplied with retryable `ter*` after the final pass.
    pub retried_txs: Vec<Hash256>,
    /// Amendment IDs to include in `sfAmendments` when validating a voting ledger
    /// (`(header.ledger_seq + 1) % 256 == 0`).
    pub validation_amendments: Vec<Hash256>,
}

/// Decoupled ledger execution boundary implemented downstream (e.g. by `xrpl-validator`
/// using `xrpl-tx-engine`) without `xrpl-consensus` depending on `xrpl-tx-engine`.
pub trait LedgerExecutor {
    /// Executes `req.ordered_txs` against `req.parent_header` and returns the closed [`LedgerHeader`].
    fn close_ledger(&mut self, req: &CloseLedgerRequest) -> Result<LedgerHeader, ConsensusError>;

    /// Executes `req` and returns full close outcome (closed header, per-tx disposition lists,
    /// and flag-ledger amendment validation votes).
    fn close_ledger_with_outcome(
        &mut self,
        req: &CloseLedgerRequest,
    ) -> Result<CloseLedgerResult, ConsensusError> {
        let header = self.close_ledger(req)?;
        Ok(CloseLedgerResult {
            header,
            applied_txs: req.ordered_txs.iter().map(|t| t.tx_id).collect(),
            failed_txs: Vec::new(),
            retried_txs: Vec::new(),
            validation_amendments: Vec::new(),
        })
    }
}

/// Full synchronous adaptor boundary combining ledger execution and local cache lookups.
pub trait ConsensusAdaptor: LedgerExecutor {
    /// Looks up a locally cached closed ledger header by hash.
    fn get_ledger(&self, hash: &Hash256) -> Option<LedgerHeader>;

    /// Looks up a locally cached transaction set by root hash.
    fn get_tx_set(&self, hash: &Hash256) -> Option<TxSet>;
}

/// Snapshot of consensus state for `consensus_info` JSON-RPC reporting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsensusInfo {
    /// Current phase (`open`, `establish`, `processing`, `accepted`).
    pub phase: ConsensusPhase,
    /// Current operating mode.
    pub mode: ConsensusMode,
    /// Whether this node is actively proposing.
    pub proposing: bool,
    /// Whether this node is synchronized with the UNL (`mode != WrongLedger`).
    pub synched: bool,
    /// Sequence number of the ledger currently under consensus (`prev_ledger.ledger_seq + 1`).
    pub ledger_seq: u32,
    /// Hash of the prior closed ledger.
    pub prev_ledger_hash: Hash256,
    /// Our current proposal sequence (`0..`, or `u32::MAX` if bowed out), if in a round.
    pub propose_seq: Option<u32>,
    /// Number of active peer proposals in the current round.
    pub peer_proposals: usize,
    /// Number of peer proposals in the previous consensus round (`previous_proposers`).
    pub prev_proposers: usize,
    /// Number of disputed transactions in the current round.
    pub disputed_txs: usize,
    /// Current close-time rounding resolution in seconds.
    pub close_resolution: u8,
    /// Whether close-time consensus has been achieved in the current round.
    pub have_time_consensus: bool,
    /// Current round duration as a percentage of previous round time.
    pub converge_percent: i32,
    /// Previous round consensus duration in milliseconds.
    pub prev_round_ms: u64,
    /// Most recent `ConsensusState` evaluation, if in `Establish` / `Processing` / `Accepted`.
    pub consensus_state: Option<ConsensusState>,
    /// Sequence number of the highest UNL-validated ledger observed.
    pub validated_ledger_seq: u32,
}
