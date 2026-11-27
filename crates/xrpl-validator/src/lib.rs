//! `xrpl-validator`: Full XRPL validator node coordinating crypto, binary codec, SHAMap,
//! NodeStore, P2P overlay, RCPA consensus, transaction engine, and JSON-RPC admin server.

pub mod config;
pub mod error;
pub mod ledger_store;
pub mod node;
pub mod rpc;
pub mod sync;

pub use config::{
    CliArgs, LedgerHistorySetting, NodeDbConfig, PortConfig, ValidatorConfig, ValidatorKeysConfig,
};
pub use error::{RpcError, ValidatorError};
pub use ledger_store::{genesis_account_id, LedgerManager};
pub use node::{RunningValidator, ValidatorHandle, ValidatorNode};
