//! Ripple Consensus Protocol Algorithm (`RCPA`) state machine, avalanche voting,
//! close-time consensus rounding, canonical proposals (`PRP\0`) & validations (`VAL\0`),
//! and UNL fork recovery for `xrpl-rs`.

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod adaptor;
pub mod dispute;
pub mod engine;
pub mod error;
pub mod parms;
pub mod proposal;
pub mod timing;
pub mod trie;
pub mod validation;

pub use adaptor::{
    CloseLedgerRequest, CloseLedgerResult, ConsensusAction, ConsensusAdaptor, ConsensusInfo,
    ConsensusMode, ConsensusPhase, LedgerExecutor,
};
pub use dispute::{canonical_tx_order, DisputedTx, OrderedTx, SeqProxy, TxSet};
pub use engine::{
    check_consensus, check_consensus_reached, is_leave_seq, should_close_ledger, ConsensusConfig,
    ConsensusEngine,
};
pub use error::ConsensusError;
pub use parms::{
    participants_needed, AvalancheCutoff, AvalancheState, ConsensusParms, ConsensusState,
    AV_STUCK_CONSENSUS_PCT, MIN_CONSENSUS_PCT, PROPOSE_FRESHNESS_S, PROPOSE_INTERVAL_S,
};
pub use proposal::{PeerProposal, Proposal, SEQ_FINAL, SEQ_JOIN, SEQ_LEAVE};
pub use timing::{
    eff_close_time, get_next_ledger_time_resolution, median_close_offset, round_close_time,
    ConsensusCloseTimes, ConsensusTimer, DECREASE_LEDGER_TIME_RESOLUTION_EVERY,
    DEFAULT_TIME_RESOLUTION, GENESIS_TIME_RESOLUTION, INCREASE_LEDGER_TIME_RESOLUTION_EVERY,
    LEDGER_POSSIBLE_TIME_RESOLUTIONS, RIPPLE_EPOCH_UNIX_OFFSET,
};
pub use trie::{LedgerHistory, LedgerTrie, SpanTip};
pub use validation::{
    calculate_quorum, is_current_validation, SeqEnforcer, SignedValidation, ValStatus,
    ValidationPayload, ValidationTracker, MIN_VALIDATION_WIRE_BYTES,
};
