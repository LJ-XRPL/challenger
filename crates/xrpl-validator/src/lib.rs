#![doc = include_str!("../README.md")]
pub mod config;
pub mod dashboard;
mod decider_plugin;
pub mod error;
pub mod fleet_beacon;
mod handle;
mod history_rpc;
pub mod init;
pub mod ledger_store;
mod niche_rpc;
pub mod node;
pub mod ops;
pub mod probe;
pub mod rpc;
mod pathfind_rpc;
mod rpc_handlers;
mod simulate_rpc;
pub mod sync;
pub mod telemetry;
pub mod tui;
mod tx_queue;
pub mod tx_store;
mod validator_list;

pub use config::{
    CliArgs, CliCommand, InitArgs, LedgerHistorySetting, NodeDbConfig, PortConfig, ValidatorConfig,
    ValidatorKeysConfig,
};
pub use error::{RpcError, ValidatorError};
pub use fleet_beacon::{spawn_fleet_beacon, FleetBeaconConfig, DEFAULT_FLEET_TELEMETRY_URL};
pub use handle::ValidatorHandle;
pub use init::{dashboard_host, run_init, InitNodeInfo, InitSummary, DASHBOARD_HOST_ENV};
pub use ledger_store::{genesis_account_id, LedgerManager};
pub use node::{RunningValidator, ValidatorNode};
pub use probe::{run_peer_probe, PeerProbeArgs, PeerProbeReport};
pub use telemetry::TelemetrySnapshot;
pub use tui::{run_tui, TuiArgs};
pub use xrpl_overlay::TransportMode;
