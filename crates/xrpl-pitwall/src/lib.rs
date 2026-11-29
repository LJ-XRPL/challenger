//! Pitwall: continuous differential execution oracle and auto-minimized reproducer
//! harness comparing Challenger (`xrpl-tx-engine`) byte-for-byte against `rippled`.

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod error;
pub mod repro;
pub mod rpc;
pub mod slice;

pub use error::PitwallError;
pub use repro::{
    load_reproducer, replay_reproducer, save_reproducer, verify_dir, ReplayOutcome, TxReproducer,
};
pub use rpc::{RippledLedger, RippledRpcClient, RippledTx};
pub use slice::{LedgerReplaySummary, PitwallOptions, PitwallReplayer, TxReplayReport};
