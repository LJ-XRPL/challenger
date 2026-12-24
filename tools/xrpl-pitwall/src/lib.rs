//! Pitwall: continuous differential execution oracle and auto-minimized reproducer
//! harness comparing Challenger (`xrpl-tx-engine`) — or any pluggable XRPL client —
//! byte-for-byte against `rippled`.

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod driver;
pub mod error;
pub mod parity;
pub mod repro;
pub mod rpc;
pub mod slice;

pub use driver::{
    eval_with_external_cmd, run_matrix, verify_dir_with_client, ClientTarget, MatrixReport,
    MatrixRow,
};
pub use error::PitwallError;
pub use parity::{run_parity, ParityOptions, ParityRow, ParityStatus, ParitySummary};
pub use repro::{
    compare_exec_response, eval_builtin, load_reproducer, replay_reproducer, save_reproducer,
    verify_dir, ExecResponse, FixtureProvenance, ReplayOutcome, TxReproducer, PITWALL_SCHEMA_ID,
};
pub use rpc::{RippledLedger, RippledRpcClient, RippledTx};
pub use slice::{
    load_amendments_file, parse_amendments_list, LedgerReplaySummary, PitwallOptions,
    PitwallReplayer, TxReplayReport,
};
