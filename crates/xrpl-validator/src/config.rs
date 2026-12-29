//! CLI argument parser and `rippled`-compatible `xrpld.cfg` INI configuration loader.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};

use serde_json::Value;
use xrpl_codec::{deserialize, sf};
use xrpl_crypto::keys::Zeroizing;
use xrpl_crypto::{Hash256, KeyType, NodePrivateKey, NodePublicKey, Seed};
use xrpl_overlay::handshake::decode_base64;
use xrpl_overlay::TransportMode;
use xrpl_tx_engine::{parse_amendments_cfg, FeeSettings};

use crate::error::ValidatorError;
use crate::probe::PeerProbeArgs;
use crate::tui::TuiArgs;

/// Parsed command-line arguments for `xrpl-validator`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CliArgs {
    /// Path passed via `--conf <path>`.
    pub conf: Option<PathBuf>,
    /// Standalone single-node mode (`--standalone` / `-a`).
    pub standalone: bool,
    /// Initialize a fresh genesis ledger on startup (`--start`).
    pub start: bool,
    /// Explicit validation quorum override (`--quorum <N>`).
    pub quorum: Option<usize>,
    /// Load existing ledger state (`--load`).
    pub load: bool,
    /// Network mode (`--net`).
    pub net: bool,
    /// Reduce log verbosity (`--quiet` / `-q`).
    pub quiet: bool,
    /// Increase log verbosity (`--verbose` / `-v`).
    pub verbose: bool,
    /// Suppress console logging (`--silent`).
    pub silent: bool,
    /// Foreground flag (`--fg`).
    pub fg: bool,
    /// Optional P2P overlay transport override (`--peer-tls` or `--peer-tls=<plain|tls|auto>`).
    pub peer_tls: Option<TransportMode>,
    /// Optional `online_delete` ledger retention override (`--online-delete <N>`, `0` disables pruning).
    pub online_delete: Option<u32>,
    /// Opt-in anonymous fleet telemetry (`--telemetry`, default `false`).
    pub telemetry: bool,
    /// Optional custom fleet telemetry collector URL (`--telemetry-url <URL>`, implies `--telemetry`).
    pub telemetry_url: Option<String>,
    /// Optional public node label for fleet telemetry (`--telemetry-name <NAME>`).
    pub telemetry_name: Option<String>,
    /// Optional `CHSNAP01` snapshot file path or HTTPS URL (`.chsnap` or `.chsnap.zst`)
    /// used to fast-bootstrap an empty database before joining live consensus.
    pub bootstrap_snapshot: Option<String>,
    /// Expected 64-hex ledger hash trust anchor for `--bootstrap-snapshot`
    /// (`--bootstrap-snapshot-hash <64-HEX>`).
    pub bootstrap_snapshot_hash: Option<Hash256>,
    /// Print help (`--help` / `-h`).
    pub help: bool,
    /// Print version (`--version`).
    pub version: bool,
}

impl CliArgs {
    /// Parses CLI arguments from an iterator (typically `std::env::args().skip(1)`).
    pub fn parse_from<I, S>(args: I) -> Result<Self, ValidatorError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut parsed = Self::default();
        let mut iter = args.into_iter().map(|s| s.as_ref().to_owned());

        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--conf" | "--config" => {
                    let val = iter.next().ok_or_else(|| {
                        ValidatorError::Config(format!("missing path after {arg}"))
                    })?;
                    if val.is_empty() {
                        return Err(ValidatorError::Config(format!(
                            "empty path provided for {arg}"
                        )));
                    }
                    parsed.conf = Some(PathBuf::from(val));
                }
                s if s.starts_with("--conf=") => {
                    let val = &s["--conf=".len()..];
                    if val.is_empty() {
                        return Err(ValidatorError::Config(
                            "empty path provided for --conf=".to_owned(),
                        ));
                    }
                    parsed.conf = Some(PathBuf::from(val));
                }
                s if s.starts_with("--config=") => {
                    let val = &s["--config=".len()..];
                    if val.is_empty() {
                        return Err(ValidatorError::Config(
                            "empty path provided for --config=".to_owned(),
                        ));
                    }
                    parsed.conf = Some(PathBuf::from(val));
                }
                "--standalone" | "-a" => parsed.standalone = true,
                "--start" => parsed.start = true,
                "--quorum" => {
                    let val = iter.next().ok_or_else(|| {
                        ValidatorError::Config("missing integer after --quorum".to_owned())
                    })?;
                    parsed.quorum = Some(parse_positive_quorum(&val)?);
                }
                s if s.starts_with("--quorum=") => {
                    let val = &s["--quorum=".len()..];
                    parsed.quorum = Some(parse_positive_quorum(val)?);
                }
                "--load" => parsed.load = true,
                "--net" => parsed.net = true,
                "--quiet" | "-q" => parsed.quiet = true,
                "--verbose" | "-v" => parsed.verbose = true,
                "--silent" => parsed.silent = true,
                "--fg" => parsed.fg = true,
                "--peer-tls" => parsed.peer_tls = Some(TransportMode::Tls),
                s if s.starts_with("--peer-tls=") => {
                    let val = &s["--peer-tls=".len()..];
                    parsed.peer_tls = Some(parse_transport_mode(val, "--peer-tls")?);
                }
                "--online-delete" => {
                    let val = iter.next().ok_or_else(|| {
                        ValidatorError::Config("missing integer after --online-delete".to_owned())
                    })?;
                    let n: u32 = val.parse().map_err(|_| {
                        ValidatorError::Config(format!("invalid --online-delete value `{val}`"))
                    })?;
                    parsed.online_delete = Some(n);
                }
                s if s.starts_with("--online-delete=") => {
                    let val = &s["--online-delete=".len()..];
                    let n: u32 = val.parse().map_err(|_| {
                        ValidatorError::Config(format!("invalid --online-delete value `{val}`"))
                    })?;
                    parsed.online_delete = Some(n);
                }
                "--telemetry" => parsed.telemetry = true,
                "--telemetry-url" => {
                    let val = iter.next().ok_or_else(|| {
                        ValidatorError::Config("missing URL after --telemetry-url".to_owned())
                    })?;
                    parsed.telemetry = true;
                    parsed.telemetry_url = Some(val);
                }
                s if s.starts_with("--telemetry-url=") => {
                    parsed.telemetry = true;
                    parsed.telemetry_url = Some(s["--telemetry-url=".len()..].to_owned());
                }
                "--telemetry-name" => {
                    let val = iter.next().ok_or_else(|| {
                        ValidatorError::Config("missing value after --telemetry-name".to_owned())
                    })?;
                    parsed.telemetry_name = Some(val);
                }
                s if s.starts_with("--telemetry-name=") => {
                    parsed.telemetry_name = Some(s["--telemetry-name=".len()..].to_owned());
                }
                "--bootstrap-snapshot" => {
                    let val = iter.next().ok_or_else(|| {
                        ValidatorError::Config(
                            "missing path or URL after --bootstrap-snapshot".to_owned(),
                        )
                    })?;
                    parsed.bootstrap_snapshot = Some(val);
                }
                s if s.starts_with("--bootstrap-snapshot=") => {
                    parsed.bootstrap_snapshot = Some(s["--bootstrap-snapshot=".len()..].to_owned());
                }
                "--bootstrap-snapshot-hash" => {
                    let val = iter.next().ok_or_else(|| {
                        ValidatorError::Config(
                            "missing 64-hex ledger hash after --bootstrap-snapshot-hash".to_owned(),
                        )
                    })?;
                    let hash = val.parse::<Hash256>().ok().filter(|h| !h.is_zero()).ok_or_else(
                        || {
                            ValidatorError::Config(format!(
                                "invalid --bootstrap-snapshot-hash `{val}` (expected non-zero 64 hex chars)"
                            ))
                        },
                    )?;
                    parsed.bootstrap_snapshot_hash = Some(hash);
                }
                s if s.starts_with("--bootstrap-snapshot-hash=") => {
                    let val = &s["--bootstrap-snapshot-hash=".len()..];
                    let hash = val.parse::<Hash256>().ok().filter(|h| !h.is_zero()).ok_or_else(
                        || {
                            ValidatorError::Config(format!(
                                "invalid --bootstrap-snapshot-hash `{val}` (expected non-zero 64 hex chars)"
                            ))
                        },
                    )?;
                    parsed.bootstrap_snapshot_hash = Some(hash);
                }
                "--help" | "-h" => parsed.help = true,
                "--version" => parsed.version = true,
                other => {
                    return Err(ValidatorError::Config(format!(
                        "unrecognized CLI flag `{other}`"
                    )));
                }
            }
        }
        Ok(parsed)
    }

    /// Returns CLI usage text.
    #[must_use]
    pub fn help_text() -> &'static str {
        "Usage: xrpl-validator [OPTIONS]\n\
         \x20      xrpl-validator init [INIT_OPTIONS]\n\
         \x20      xrpl-validator tui [TUI_OPTIONS]\n\
         \x20      xrpl-validator peer-probe <host:port> [PROBE_OPTIONS]\n\n\
         Run Options:\n\
         \x20 --conf <path>     Path to xrpld.cfg (alias: --config)\n\
         \x20 -a, --standalone  Run in single-node standalone mode\n\
         \x20 --start           Create a fresh genesis ledger\n\
         \x20 --quorum <N>      Override UNL validation quorum (>= 1)\n\
         \x20 --load            Load persisted ledger database\n\
         \x20 --net             Run in networked mode\n\
         \x20 -q, --quiet       Reduce log verbosity\n\
         \x20 -v, --verbose     Enable debug logging\n\
         \x20 --silent          Suppress console logs\n\
         \x20 --fg              Run in foreground\n\
         \x20 --peer-tls[=MODE] Peer TLS transport mode (plain|tls|auto; bare enables tls)\n\
         \x20 --online-delete N Rotate/prune tx history every N ledgers (0 = keep all, default 2000)\n\
         \x20 --telemetry       Opt-in anonymous performance telemetry to Challenger Fleet\n\
         \x20 --telemetry-url U Custom fleet telemetry endpoint URL (implies --telemetry)\n\
         \x20 --telemetry-name  Optional public label on the Challenger Fleet timing sheet\n\
         \x20 --bootstrap-snapshot S  Fast-bootstrap empty DB from a verified CHSNAP01 file/HTTPS URL\n\
         \x20 --bootstrap-snapshot-hash H  Expected 64-hex ledger hash trust anchor for --bootstrap-snapshot\n\
         \x20 --init [DIR]      Alias for `xrpl-validator init --dir <DIR>`\n\
         \x20 -h, --help        Show this help\n\
         \x20 --version         Show version\n"
    }
}

/// Parsed arguments for `xrpl-validator init` (or `--init`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitArgs {
    /// Output directory for `xrpld.cfg` and `db/nudb` (or `node0..node{N-1}`).
    pub dir: PathBuf,
    /// Base HTTP JSON-RPC / dashboard listen port.
    pub rpc_port: u16,
    /// Base P2P overlay listen port.
    pub peer_port: u16,
    /// HTTP/RPC bind IP (`0.0.0.0` by default so the dashboard is reachable from other machines).
    pub rpc_ip: IpAddr,
    /// P2P overlay bind IP (`127.0.0.1` by default).
    pub peer_ip: IpAddr,
    /// Overlay peer transport security mode (`tls` by default).
    pub peer_tls: TransportMode,
    /// Number of validator nodes to initialize (`1` single node, or `>= 2` local mesh cluster).
    pub cluster: usize,
    /// Mark config for standalone single-node operation.
    pub standalone: bool,
    /// Optional deployment topology (`shielded-validator`).
    pub topology: Option<String>,
    /// Overwrite existing `xrpld.cfg` files if present.
    pub force: bool,
    /// Print `init` help.
    pub help: bool,
}

impl Default for InitArgs {
    fn default() -> Self {
        Self {
            dir: PathBuf::from("./xrpl-validator-data"),
            rpc_port: 5005,
            peer_port: 51235,
            rpc_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            peer_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
            peer_tls: TransportMode::Tls,
            cluster: 1,
            standalone: false,
            topology: None,
            force: false,
            help: false,
        }
    }
}

impl InitArgs {
    /// Parses `xrpl-validator init` flags (excluding the leading `init` / `--init` token).
    pub fn parse_from<I, S>(args: I) -> Result<Self, ValidatorError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut parsed = Self::default();
        let mut iter = args.into_iter().map(|s| s.as_ref().to_owned()).peekable();

        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "--dir" | "-d" => {
                    let val = iter.next().ok_or_else(|| {
                        ValidatorError::Config(format!("missing path after {arg}"))
                    })?;
                    if val.is_empty() {
                        return Err(ValidatorError::Config(format!(
                            "empty path provided for {arg}"
                        )));
                    }
                    parsed.dir = PathBuf::from(val);
                }
                s if s.starts_with("--dir=") => {
                    let val = &s["--dir=".len()..];
                    if val.is_empty() {
                        return Err(ValidatorError::Config(
                            "empty path provided for --dir=".to_owned(),
                        ));
                    }
                    parsed.dir = PathBuf::from(val);
                }
                "--rpc-port" => {
                    let val = iter.next().ok_or_else(|| {
                        ValidatorError::Config("missing port after --rpc-port".to_owned())
                    })?;
                    parsed.rpc_port = parse_nonzero_port(&val, "--rpc-port")?;
                }
                s if s.starts_with("--rpc-port=") => {
                    parsed.rpc_port = parse_nonzero_port(&s["--rpc-port=".len()..], "--rpc-port")?;
                }
                "--peer-port" => {
                    let val = iter.next().ok_or_else(|| {
                        ValidatorError::Config("missing port after --peer-port".to_owned())
                    })?;
                    parsed.peer_port = parse_nonzero_port(&val, "--peer-port")?;
                }
                s if s.starts_with("--peer-port=") => {
                    parsed.peer_port =
                        parse_nonzero_port(&s["--peer-port=".len()..], "--peer-port")?;
                }
                "--rpc-ip" => {
                    let val = iter.next().ok_or_else(|| {
                        ValidatorError::Config("missing IP after --rpc-ip".to_owned())
                    })?;
                    parsed.rpc_ip = val
                        .parse()
                        .map_err(|_| ValidatorError::Config(format!("invalid --rpc-ip `{val}`")))?;
                }
                s if s.starts_with("--rpc-ip=") => {
                    let val = &s["--rpc-ip=".len()..];
                    parsed.rpc_ip = val
                        .parse()
                        .map_err(|_| ValidatorError::Config(format!("invalid --rpc-ip `{val}`")))?;
                }
                "--peer-ip" => {
                    let val = iter.next().ok_or_else(|| {
                        ValidatorError::Config("missing IP after --peer-ip".to_owned())
                    })?;
                    parsed.peer_ip = val.parse().map_err(|_| {
                        ValidatorError::Config(format!("invalid --peer-ip `{val}`"))
                    })?;
                }
                s if s.starts_with("--peer-ip=") => {
                    let val = &s["--peer-ip=".len()..];
                    parsed.peer_ip = val.parse().map_err(|_| {
                        ValidatorError::Config(format!("invalid --peer-ip `{val}`"))
                    })?;
                }
                "--peer-tls" => {
                    if let Some(next) = iter.peek() {
                        if !next.starts_with('-') {
                            if let Some(val) = iter.next() {
                                parsed.peer_tls = parse_transport_mode(&val, "--peer-tls")?;
                                continue;
                            }
                        }
                    }
                    parsed.peer_tls = TransportMode::Tls;
                }
                s if s.starts_with("--peer-tls=") => {
                    parsed.peer_tls =
                        parse_transport_mode(&s["--peer-tls=".len()..], "--peer-tls")?;
                }
                "--cluster" => {
                    if let Some(next) = iter.peek() {
                        if !next.starts_with('-') {
                            if let Some(val) = iter.next() {
                                parsed.cluster = parse_positive_quorum(&val)?;
                                continue;
                            }
                        }
                    }
                    parsed.cluster = 5;
                }
                s if s.starts_with("--cluster=") => {
                    parsed.cluster = parse_positive_quorum(&s["--cluster=".len()..])?;
                }
                "--standalone" | "-a" => parsed.standalone = true,
                "--topology" => {
                    let val = iter.next().ok_or_else(|| {
                        ValidatorError::Config("missing topology name after --topology".to_owned())
                    })?;
                    parsed.topology = Some(val);
                }
                s if s.starts_with("--topology=") => {
                    parsed.topology = Some(s["--topology=".len()..].to_owned());
                }
                "--force" | "-f" => parsed.force = true,
                "--help" | "-h" => parsed.help = true,
                other => {
                    return Err(ValidatorError::Config(format!(
                        "unrecognized init CLI flag `{other}`"
                    )));
                }
            }
        }
        Ok(parsed)
    }

    /// Returns `init` subcommand usage text.
    #[must_use]
    pub fn help_text() -> &'static str {
        "Usage: xrpl-validator init [OPTIONS]\n\n\
         Options:\n\
         \x20 -d, --dir <path>      Output directory (default: ./xrpl-validator-data)\n\
         \x20 --rpc-port <port>     Base HTTP/RPC/Dashboard port (default: 5005)\n\
         \x20 --peer-port <port>    Base P2P overlay port (default: 51235)\n\
         \x20 --rpc-ip <ip>         RPC/Dashboard bind IP (default: 127.0.0.1)\n\
         \x20 --peer-ip <ip>        Peer bind IP (default: 127.0.0.1)\n\
         \x20 --peer-tls[=MODE]     Transport mode plain|tls|auto (default: tls)\n\
         \x20 --cluster [N]         Initialize N-node TLS UNL mesh (default 5 if bare)\n\
         \x20 --topology <NAME>     Generate production topology (e.g. shielded-validator)\n\
         \x20 -a, --standalone      Configure single-node standalone mode\n\
         \x20 -f, --force           Overwrite existing xrpld.cfg files\n\
         \x20 -h, --help            Show init help\n"
    }
}

/// Top-level CLI dispatch command (`Run`, `Init`, `Tui`, `PeerProbe`, or `Ops`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CliCommand {
    /// Run a validator node.
    Run(CliArgs),
    /// Initialize validator keypair(s), `xrpld.cfg`, and `db/nudb` directories.
    Init(InitArgs),
    /// Launch the built-in live terminal telemetry dashboard.
    Tui(TuiArgs),
    /// Dial one peer over TLS with a throwaway key and report what it sends.
    PeerProbe(PeerProbeArgs),
    /// Operator tooling subcommands (`doctor`, `keys`, `watch`, `shadow`, `amendments`, `snapshot`, `upgrade`).
    Ops {
        /// Subcommand name.
        subcommand: String,
        /// Remaining CLI arguments.
        args: Vec<String>,
    },
}

impl CliCommand {
    /// Parses CLI arguments into [`CliCommand`].
    pub fn parse_from<I, S>(args: I) -> Result<Self, ValidatorError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let items: Vec<String> = args.into_iter().map(|s| s.as_ref().to_owned()).collect();
        match items.first().map(String::as_str) {
            Some("init") => Ok(Self::Init(InitArgs::parse_from(&items[1..])?)),
            Some("tui") => Ok(Self::Tui(TuiArgs::parse_from(&items[1..])?)),
            Some("peer-probe") => Ok(Self::PeerProbe(PeerProbeArgs::parse_from(&items[1..])?)),
            Some(
                sub @ ("doctor" | "keys" | "watch" | "shadow" | "amendments" | "snapshot"
                | "upgrade"),
            ) => Ok(Self::Ops {
                subcommand: (*sub).to_owned(),
                args: items[1..].to_vec(),
            }),
            Some("--init") => {
                let mut rest = items[1..].to_vec();
                if let Some(first) = rest.first() {
                    if !first.starts_with('-') && !first.is_empty() {
                        let dir = rest.remove(0);
                        let mut init = InitArgs::parse_from(rest)?;
                        init.dir = PathBuf::from(dir);
                        return Ok(Self::Init(init));
                    }
                }
                Ok(Self::Init(InitArgs::parse_from(rest)?))
            }
            Some(s) if s.starts_with("--init=") => {
                let dir = &s["--init=".len()..];
                if dir.is_empty() {
                    return Err(ValidatorError::Config(
                        "empty path provided for --init=".to_owned(),
                    ));
                }
                let mut init = InitArgs::parse_from(&items[1..])?;
                init.dir = PathBuf::from(dir);
                Ok(Self::Init(init))
            }
            _ => Ok(Self::Run(CliArgs::parse_from(items)?)),
        }
    }
}

fn parse_nonzero_port(s: &str, flag: &str) -> Result<u16, ValidatorError> {
    let p: u16 = s
        .trim()
        .parse()
        .map_err(|_| ValidatorError::Config(format!("invalid {flag} value `{s}`")))?;
    if p == 0 {
        return Err(ValidatorError::Config(format!("{flag} must be >= 1")));
    }
    Ok(p)
}

fn parse_positive_quorum(s: &str) -> Result<usize, ValidatorError> {
    let q: usize = s.trim().parse().map_err(|_| {
        ValidatorError::Config(format!(
            "invalid --quorum value `{s}` (expected integer >= 1)"
        ))
    })?;
    if q == 0 {
        return Err(ValidatorError::Config("--quorum must be >= 1".to_owned()));
    }
    Ok(q)
}

/// Parsed `[port_*]` endpoint listener definition.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PortConfig {
    /// Section name (e.g. `port_rpc_admin_local`, `port_peer`).
    pub name: String,
    /// Bound IP address.
    pub ip: IpAddr,
    /// Non-zero TCP port.
    pub port: u16,
    /// Allowed admin IPs / CIDRs (`admin = ...`).
    pub admin: Vec<String>,
    /// Protocol tokens (`http`, `https`, `peer`, `peer_tls`, `tls`, `ws`, `ws2`).
    pub protocols: Vec<String>,
    /// Optional explicit peer TLS transport override (`tls = ...` / `ssl = ...`).
    pub tls: Option<TransportMode>,
}

impl PortConfig {
    /// Returns the combined `SocketAddr`.
    #[must_use]
    pub const fn socket_addr(&self) -> SocketAddr {
        SocketAddr::new(self.ip, self.port)
    }
}

/// Parsed `[node_db]` settings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeDbConfig {
    /// Backend type. `bonneville` is the store this node opens. `NuDB` and `RocksDB` are not opened.
    pub db_type: String,
    /// Directory path for Bonneville FlatState and `txs.log`.
    pub path: Option<PathBuf>,
    /// Online deletion retention count.
    pub online_delete: Option<u32>,
    /// Optional Bonneville retained state version count (`16..=65536`).
    /// When `None`, auto-sized from effective (cgroup-aware) RAM.
    pub retained_versions: Option<u32>,
    /// Advisory delete toggle.
    pub advisory_delete: bool,
    /// Fast load toggle.
    pub fast_load: bool,
}

impl Default for NodeDbConfig {
    fn default() -> Self {
        Self {
            db_type: "bonneville".to_owned(),
            path: None,
            online_delete: None,
            retained_versions: None,
            advisory_delete: false,
            fast_load: false,
        }
    }
}

/// `[ledger_history]` retention setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LedgerHistorySetting {
    /// Keep full history.
    Full,
    /// Keep no history.
    None,
    /// Keep `N` recent ledgers.
    Count(u32),
}

impl Default for LedgerHistorySetting {
    fn default() -> Self {
        Self::Count(256)
    }
}

/// Validator signing keypair and optional manifest loaded from `[validation_seed]` or `[validator_token]`.
#[derive(Debug, Clone)]
pub struct ValidatorKeysConfig {
    /// Secp256k1 validator public key (`n9...`).
    pub public_key: NodePublicKey,
    /// Secp256k1 validator private key.
    pub private_key: NodePrivateKey,
    /// Optional raw manifest bytes from `[validator_token]`.
    pub manifest: Option<Vec<u8>>,
}

/// `[transaction_queue]` fee-escalation and queue-sizing configuration.
///
/// Matches `rippled.cfg`'s `[transaction_queue]` stanza keys so operators can use
/// the same config file across C++ `rippled` and Challenger Rust nodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransactionQueueConfig {
    /// Minimum open-ledger transaction floor before fee escalation activates in networked mode (`32`).
    pub minimum_txn_in_ledger: usize,
    /// Minimum open-ledger transaction floor in `--standalone` mode (`1000`).
    pub minimum_txn_in_ledger_standalone: usize,
    /// Optional upper cap on the adaptive open-ledger target (`0` = uncapped).
    pub target_txn_in_ledger: usize,
    /// Minimum escalation multiplier in fee-level multiples of `BASE_LEVEL=256` (`500` => `128,000`).
    pub minimum_escalation_multiplier: u128,
    /// Maximum queued transactions per account (`10`).
    pub maximum_txn_per_account: usize,
    /// Number of expected ledgers worth of transactions retained in the queue (`20`).
    pub ledgers_in_queue: usize,
}

impl Default for TransactionQueueConfig {
    fn default() -> Self {
        Self {
            minimum_txn_in_ledger: 32,
            minimum_txn_in_ledger_standalone: 1000,
            target_txn_in_ledger: 0,
            minimum_escalation_multiplier: 500,
            maximum_txn_per_account: 10,
            ledgers_in_queue: 20,
        }
    }
}

/// Complete validated configuration for `ValidatorNode`.
#[derive(Debug, Clone)]
pub struct ValidatorConfig {
    /// HTTP JSON-RPC listen address (`[port_rpc_admin_local]`).
    pub rpc_addr: Option<SocketAddr>,
    /// Admin allowlist from the selected HTTP port. An empty list grants no admin rights.
    pub rpc_admin: Vec<String>,
    /// P2P overlay TCP listen address (`[port_peer]`).
    pub peer_addr: SocketAddr,
    /// Optional WebSocket listen address (`[port_ws_admin_local]` / `[port_ws_public]`).
    pub ws_addr: Option<SocketAddr>,
    /// Allowed admin IP/CIDR strings for the dedicated WebSocket listener (empty = read-only).
    pub ws_admin: Vec<String>,
    /// Non-peer HTTP/WS port sections skipped because TLS was requested (logged on node startup).
    pub skipped_tls_ports: Vec<String>,
    /// All parsed `[port_*]` definitions.
    pub ports: Vec<PortConfig>,
    /// `[node_db]` configuration.
    pub node_db: NodeDbConfig,
    /// `[database_path]` directory.
    pub database_path: PathBuf,
    /// Resolved directory where Bonneville FlatState and `txs.log` are persisted.
    pub resolved_node_db_path: PathBuf,
    /// Optional `[debug_logfile]`.
    pub debug_logfile: Option<PathBuf>,
    /// `[ssl_verify]` flag.
    pub ssl_verify: bool,
    /// P2P overlay transport security mode (`Plain`, `Tls`, `Auto`; default `Tls`).
    pub peer_transport: TransportMode,
    /// Maximum total P2P overlay peers (`[peers_max]`, default 64, clamped 1..=1000).
    pub peers_max: usize,
    /// Optional cap on simultaneous inbound P2P peers (`[peers_max_inbound]`, clamped 0..=peers_max).
    pub peers_max_inbound: Option<usize>,
    /// Private peer mode (`[peer_private]`, default `false`).
    /// When `true`, disables outbound peer discovery / endpoint gossip advertisement and restricts
    /// inbound peers to `[ips_fixed]` IPs.
    pub peer_private: bool,
    /// Optional public operator domain (`[server_domain]`) advertised in `Server-Domain`
    /// handshakes and `GET /crawl`.
    pub server_domain: Option<String>,
    /// Whether `GET /crawl` is enabled on the peer port (`[crawl]`, default `true`).
    pub crawl_enabled: bool,
    /// Whether `GET /crawl` includes the `overlay` section (default `true`).
    pub crawl_overlay: bool,
    /// Whether `GET /crawl` includes the `server` section (default `true`).
    pub crawl_server: bool,
    /// Whether `GET /crawl` includes the `unl` section (default `true`).
    pub crawl_unl: bool,
    /// Optional configured validator keys (`[validation_seed]` or `[validator_token]`).
    pub validator_keys: Option<ValidatorKeysConfig>,
    /// Ephemeral or derived Secp256k1 overlay node identity keypair.
    pub node_public_key: NodePublicKey,
    /// Ephemeral or derived Secp256k1 overlay node private key.
    pub node_private_key: NodePrivateKey,
    /// Trusted UNL public keys from `[validators]`.
    pub validators: Vec<NodePublicKey>,
    /// Publisher URL and pinned master key from the validator-list sections.
    pub validator_list: Option<(String, NodePublicKey)>,
    /// Operator-pinned published ledger hash used only on an uninitialized store.
    pub bootstrap_ledger: Option<Hash256>,
    /// Outbound peer addresses from `[ips]`.
    pub ips: Vec<SocketAddr>,
    /// Persistent outbound peer addresses from `[ips_fixed]`.
    pub ips_fixed: Vec<SocketAddr>,
    /// Configured `[amendments]` (`(id, name)`).
    pub amendments: Vec<(Hash256, String)>,
    /// Configured `[veto_amendments]` (`(id, name)`).
    pub veto_amendments: Vec<(Hash256, String)>,
    /// `[ledger_history]` setting.
    pub ledger_history: LedgerHistorySetting,
    /// Optional `[network_id]`.
    pub network_id: Option<u32>,
    /// Fee settings from `[voting]` (defaults to XRPL standard).
    pub fees: FeeSettings,
    /// Fee-escalation and local tx queue settings from `[transaction_queue]`.
    pub transaction_queue: TransactionQueueConfig,
    /// Optional `[rpc_startup]` JSON commands.
    pub rpc_startup: Vec<Value>,
    /// Standalone single-node flag (`--standalone`).
    pub standalone: bool,
    /// Fresh genesis start (`--start`).
    pub start_fresh: bool,
    /// Explicit quorum override (`--quorum <N>`).
    pub quorum_override: Option<usize>,
    /// Consensus idle interval in milliseconds. Matches `rippled`'s `ledgerIDLE_INTERVAL` (15s).
    pub idle_interval_ms: u64,
    /// Whether to enforce `2 * close_time_resolution` idle floor, as `rippled` does.
    pub enforce_resolution_idle_floor: bool,
    /// Optional full [`xrpl_consensus::ConsensusParms`] override for private/custom networks
    /// and benchmarks. `None` uses `ConsensusParms::rippled_modern()`.
    pub consensus_parms_override: Option<xrpl_consensus::ConsensusParms>,
}

impl ValidatorConfig {
    /// Loads and validates `xrpld.cfg` from disk and applies `cli` overrides.
    pub fn from_cli_and_file(cli: &CliArgs) -> Result<Self, ValidatorError> {
        let mut cfg = if let Some(conf_path) = &cli.conf {
            let text = Zeroizing::new(fs::read_to_string(conf_path).map_err(|e| {
                ValidatorError::Config(format!(
                    "failed to read config file `{}`: {e}",
                    conf_path.display()
                ))
            })?);
            let base_dir = conf_path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            Self::from_ini_str(&text, base_dir)?
        } else {
            Self::default_for_standalone()
        };

        cfg.standalone = cli.standalone;
        cfg.start_fresh = cli.start;
        cfg.quorum_override = cli.quorum;
        if let Some(mode) = cli.peer_tls {
            cfg.peer_transport = mode;
        }
        if let Some(n) = cli.online_delete {
            cfg.node_db.online_delete = Some(n);
        }

        if cfg.standalone && cfg.validators.is_empty() {
            let pk = cfg
                .validator_keys
                .as_ref()
                .map_or(cfg.node_public_key, |vk| vk.public_key);
            cfg.validators.push(pk);
        }

        Ok(cfg)
    }

    /// Creates a minimal valid in-memory configuration for standalone/test use.
    #[must_use]
    pub fn default_for_standalone() -> Self {
        let seed = Seed::random();
        let (node_public_key, node_private_key) = seed
            .derive_node_keypair(KeyType::Secp256k1)
            .expect("random secp256k1 keypair");
        let db = PathBuf::from("./db");
        let nudb = db.join("nudb");
        Self {
            rpc_addr: Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 5005)),
            rpc_admin: vec![Ipv4Addr::LOCALHOST.to_string()],
            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51235),
            ws_addr: None,
            ws_admin: Vec::new(),
            skipped_tls_ports: Vec::new(),
            ports: Vec::new(),
            node_db: NodeDbConfig::default(),
            database_path: db,
            resolved_node_db_path: nudb,
            debug_logfile: None,
            ssl_verify: false,
            peer_transport: TransportMode::Tls,
            peers_max: 64,
            peers_max_inbound: None,
            peer_private: false,
            server_domain: None,
            crawl_enabled: true,
            crawl_overlay: true,
            crawl_server: true,
            crawl_unl: true,
            validator_keys: Some(ValidatorKeysConfig {
                public_key: node_public_key,
                private_key: node_private_key.clone(),
                manifest: None,
            }),
            node_public_key,
            node_private_key,
            validators: vec![node_public_key],
            validator_list: None,
            bootstrap_ledger: None,
            ips: Vec::new(),
            ips_fixed: Vec::new(),
            amendments: Vec::new(),
            veto_amendments: Vec::new(),
            ledger_history: LedgerHistorySetting::default(),
            network_id: None,
            fees: FeeSettings::default(),
            transaction_queue: TransactionQueueConfig::default(),
            rpc_startup: Vec::new(),
            standalone: true,
            start_fresh: true,
            quorum_override: None,
            idle_interval_ms: 15_000,
            enforce_resolution_idle_floor: true,
            consensus_parms_override: None,
        }
    }

    /// Parses `xrpld.cfg` INI text using `base_dir` for relative paths.
    pub fn from_ini_str(contents: &str, base_dir: &Path) -> Result<Self, ValidatorError> {
        let sections = parse_ini_sections(contents)?;

        if sections.contains_key("validation_seed") && sections.contains_key("validator_token") {
            return Err(ValidatorError::Config(
                "[validation_seed] and [validator_token] are mutually exclusive".to_owned(),
            ));
        }

        let mut rpc_addr: Option<SocketAddr> = None;
        let mut rpc_admin = Vec::new();
        let mut peer_addr: Option<SocketAddr> = None;
        let mut ws_addr: Option<SocketAddr> = None;
        let mut ws_admin: Vec<String> = Vec::new();
        let mut skipped_tls_ports: Vec<String> = Vec::new();
        let mut peer_transport = TransportMode::Tls;
        let mut ports = Vec::new();
        let mut parsed_port_sections = BTreeSet::new();

        let has_server_section = sections.contains_key("server");
        if let Some(server_lines) = sections.get("server") {
            for sec_name in server_lines {
                let sec_lines = sections.get(sec_name).ok_or_else(|| {
                    ValidatorError::Config(format!(
                        "[server] references missing section `[{sec_name}]`"
                    ))
                })?;
                let port_cfg = parse_port_section(sec_name, sec_lines)?;
                assign_port_role(
                    &port_cfg,
                    &mut rpc_addr,
                    &mut rpc_admin,
                    &mut peer_addr,
                    &mut ws_addr,
                    &mut ws_admin,
                    &mut peer_transport,
                    &mut skipped_tls_ports,
                )?;
                ports.push(port_cfg);
                parsed_port_sections.insert(sec_name.clone());
            }
        }

        // Validate any `[port_*]` sections not explicitly listed under `[server]` so
        // invalid port values are always caught fail-fast. Only activate their roles
        // when no `[server]` stanza is present; when `[server]` is present, unlisted
        // `[port_*]` sections remain inactive (matching `rippled`).
        for (sec_name, sec_lines) in sections.iter() {
            if sec_name.starts_with("port_") && !parsed_port_sections.contains(sec_name) {
                let port_cfg = parse_port_section(sec_name, sec_lines)?;
                if !has_server_section {
                    assign_port_role(
                        &port_cfg,
                        &mut rpc_addr,
                        &mut rpc_admin,
                        &mut peer_addr,
                        &mut ws_addr,
                        &mut ws_admin,
                        &mut peer_transport,
                        &mut skipped_tls_ports,
                    )?;
                    ports.push(port_cfg);
                }
            }
        }

        if let Some(lines) = sections.get("peer_tls") {
            let val = parse_single_line("peer_tls", lines)?;
            peer_transport = parse_transport_mode(val, "peer_tls")?;
        }

        let peers_max = if let Some(lines) = sections.get("peers_max") {
            let val = parse_single_line("peers_max", lines)?;
            let parsed: usize = val
                .parse()
                .map_err(|e| ValidatorError::Config(format!("invalid [peers_max] `{val}`: {e}")))?;
            parsed.clamp(1, 1_000)
        } else {
            64
        };

        let peers_max_inbound = if let Some(lines) = sections.get("peers_max_inbound") {
            let val = parse_single_line("peers_max_inbound", lines)?;
            let parsed: usize = val.parse().map_err(|e| {
                ValidatorError::Config(format!("invalid [peers_max_inbound] `{val}`: {e}"))
            })?;
            Some(parsed.min(peers_max))
        } else {
            None
        };

        let peer_private = if let Some(lines) = sections.get("peer_private") {
            let val = parse_single_line("peer_private", lines)?;
            parse_bool_flag(val, "peer_private")?
        } else {
            false
        };

        let server_domain = if let Some(lines) = sections.get("server_domain") {
            let val = parse_single_line("server_domain", lines)?.trim();
            if !is_valid_server_domain(val) {
                return Err(ValidatorError::Config(format!(
                    "invalid [server_domain] `{val}`"
                )));
            }
            Some(val.to_owned())
        } else {
            None
        };

        let (crawl_enabled, crawl_overlay, crawl_server, crawl_unl) =
            if let Some(lines) = sections.get("crawl") {
                parse_crawl_section(lines)?
            } else {
                (true, true, true, true)
            };

        let peer_addr =
            peer_addr.unwrap_or_else(|| SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));

        let node_db = if let Some(lines) = sections.get("node_db") {
            parse_node_db(lines, base_dir)?
        } else {
            NodeDbConfig::default()
        };

        let database_path = if let Some(lines) = sections.get("database_path") {
            let p = parse_single_line("database_path", lines)?;
            resolve_path(base_dir, p)
        } else {
            base_dir.join("db")
        };

        let resolved_node_db_path = node_db
            .path
            .clone()
            .unwrap_or_else(|| database_path.join("nudb"));

        let debug_logfile = if let Some(lines) = sections.get("debug_logfile") {
            let p = parse_single_line("debug_logfile", lines)?;
            Some(resolve_path(base_dir, p))
        } else {
            None
        };

        let ssl_verify = if let Some(lines) = sections.get("ssl_verify") {
            let val = parse_single_line("ssl_verify", lines)?;
            parse_bool_flag(val, "ssl_verify")?
        } else {
            false
        };

        let validator_keys = if let Some(lines) = sections.get("validation_seed") {
            Some(parse_validation_seed(lines)?)
        } else if let Some(lines) = sections.get("validator_token") {
            Some(parse_validator_token(lines)?)
        } else {
            None
        };

        let (node_public_key, node_private_key) = if let Some(lines) = sections.get("node_seed") {
            let (pk, sk) = parse_node_seed(lines)?;
            if validator_keys
                .as_ref()
                .is_some_and(|vk| vk.public_key == pk)
            {
                return Err(ValidatorError::Config(
                    "[node_seed] must not reuse the validator signing key".to_owned(),
                ));
            }
            (pk, sk)
        } else {
            Seed::random().derive_node_keypair(KeyType::Secp256k1)?
        };

        let validators = if let Some(lines) = sections.get("validators") {
            parse_validators(lines)?
        } else {
            Vec::new()
        };

        let validator_list = match (sections.get("validator_list_sites"), sections.get("validator_list_keys")) {
            (None, None) => None,
            (Some(sites), Some(keys)) if sites.len() == 1 && keys.len() == 1 => {
                let url = &sites[0];
                if !(url.starts_with("https://") || url.starts_with("http://"))
                    || url.bytes().any(|c| c.is_ascii_whitespace() || c.is_ascii_control())
                {
                    return Err(ValidatorError::Config("invalid validator-list HTTP(S) URL".into()));
                }
                let key = hex::decode(&keys[0])
                    .ok()
                    .and_then(|raw| NodePublicKey::from_slice(&raw).ok())
                    .or_else(|| NodePublicKey::from_base58(&keys[0]).ok())
                    .ok_or_else(|| {
                        ValidatorError::Config(
                            "invalid hexadecimal or base58 validator-list master key".into(),
                        )
                    })?;
                Some((url.clone(), key))
            }
            _ => return Err(ValidatorError::Config("configure one [validator_list_sites] URL with one [validator_list_keys] master key".into())),
        };
        let bootstrap_ledger = match sections.get("bootstrap_ledger") {
            None => None,
            Some(lines) if lines.len() == 1 => Some(
                lines[0]
                    .parse::<Hash256>()
                    .ok()
                    .filter(|hash| !hash.is_zero())
                    .ok_or_else(|| {
                        ValidatorError::Config("invalid [bootstrap_ledger] hash".into())
                    })?,
            ),
            Some(_) => {
                return Err(ValidatorError::Config(
                    "[bootstrap_ledger] requires one published hash".into(),
                ))
            }
        };
        let ips = if let Some(lines) = sections.get("ips") {
            parse_socket_list("ips", lines)?
        } else {
            Vec::new()
        };

        let ips_fixed = if let Some(lines) = sections.get("ips_fixed") {
            parse_socket_list("ips_fixed", lines)?
        } else {
            Vec::new()
        };

        let amendments = if let Some(lines) = sections.get("amendments") {
            let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
            parse_amendments_cfg(&refs)?
        } else {
            Vec::new()
        };

        let veto_amendments = if let Some(lines) = sections.get("veto_amendments") {
            let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
            parse_amendments_cfg(&refs)?
        } else {
            Vec::new()
        };

        let ledger_history = if let Some(lines) = sections.get("ledger_history") {
            let raw = parse_single_line("ledger_history", lines)?;
            if raw.eq_ignore_ascii_case("full") {
                LedgerHistorySetting::Full
            } else if raw.eq_ignore_ascii_case("none") {
                LedgerHistorySetting::None
            } else {
                let n: u32 = raw.parse().map_err(|_| {
                    ValidatorError::Config(format!("invalid [ledger_history] value `{raw}`"))
                })?;
                LedgerHistorySetting::Count(n)
            }
        } else {
            LedgerHistorySetting::default()
        };

        let network_id = if let Some(lines) = sections.get("network_id") {
            let raw = parse_single_line("network_id", lines)?;
            Some(parse_network_id(raw)?)
        } else {
            None
        };

        let fees = if let Some(lines) = sections.get("voting") {
            parse_voting(lines)?
        } else {
            FeeSettings::default()
        };

        let transaction_queue = if let Some(lines) = sections.get("transaction_queue") {
            parse_transaction_queue(lines)?
        } else {
            TransactionQueueConfig::default()
        };

        let rpc_startup = if let Some(lines) = sections.get("rpc_startup") {
            let mut cmds = Vec::with_capacity(lines.len());
            for line in lines {
                let val: Value = serde_json::from_str(line).map_err(|e| {
                    ValidatorError::Config(format!("invalid JSON in [rpc_startup]: {e}"))
                })?;
                cmds.push(val);
            }
            cmds
        } else {
            Vec::new()
        };

        if let (Some(rpc), Some(ws)) = (rpc_addr, ws_addr) {
            if rpc == ws
                && normalize_admin_allowlist(&rpc_admin) != normalize_admin_allowlist(&ws_admin)
            {
                return Err(ValidatorError::Config(format!(
                    "HTTP RPC and WebSocket ports share {rpc} with conflicting `admin` allowlists"
                )));
            }
        }

        if sections.contains_key("consensus") && sections.contains_key("consensus_parms") {
            return Err(ValidatorError::Config(
                "[consensus] and [consensus_parms] are mutually exclusive".to_owned(),
            ));
        }
        for sec_name in sections.keys() {
            if sec_name.starts_with("consensus")
                && sec_name != "consensus"
                && sec_name != "consensus_parms"
            {
                return Err(ValidatorError::Config(format!(
                    "unknown consensus section `[{sec_name}]`; use `[consensus]` (or `[consensus_parms]`)"
                )));
            }
        }
        let consensus_parms_override = if let Some(lines) = sections
            .get("consensus")
            .or_else(|| sections.get("consensus_parms"))
        {
            Some(parse_consensus(lines)?)
        } else {
            None
        };
        let idle_interval_ms = consensus_parms_override
            .as_ref()
            .map_or(15_000, |p| p.ledger_idle_interval_ms);
        let enforce_resolution_idle_floor = consensus_parms_override
            .as_ref()
            .is_none_or(|p| p.enforce_resolution_idle_floor);

        Ok(Self {
            rpc_addr,
            rpc_admin,
            peer_addr,
            ws_addr,
            ws_admin,
            skipped_tls_ports,
            ports,
            node_db,
            database_path,
            resolved_node_db_path,
            debug_logfile,
            ssl_verify,
            peer_transport,
            peers_max,
            peers_max_inbound,
            peer_private,
            server_domain,
            crawl_enabled,
            crawl_overlay,
            crawl_server,
            crawl_unl,
            validator_keys,
            node_public_key,
            node_private_key,
            validators,
            validator_list,
            bootstrap_ledger,
            ips,
            ips_fixed,
            amendments,
            veto_amendments,
            ledger_history,
            network_id,
            fees,
            transaction_queue,
            rpc_startup,
            standalone: false,
            start_fresh: false,
            quorum_override: None,
            idle_interval_ms,
            enforce_resolution_idle_floor,
            consensus_parms_override,
        })
    }

    /// Returns the effective [`xrpl_consensus::ConsensusParms`].
    ///
    /// Single source of truth used by `NodeRuntime`: returns `consensus_parms_override`
    /// when configured, otherwise `ConsensusParms::rippled_modern()` with `idle_interval_ms`
    /// and `enforce_resolution_idle_floor` applied.
    #[must_use]
    pub fn effective_consensus_parms(&self) -> xrpl_consensus::ConsensusParms {
        self.consensus_parms_override
            .clone()
            .unwrap_or_else(|| xrpl_consensus::ConsensusParms {
                ledger_idle_interval_ms: self.idle_interval_ms,
                enforce_resolution_idle_floor: self.enforce_resolution_idle_floor,
                ..xrpl_consensus::ConsensusParms::rippled_modern()
            })
    }

    /// Returns the effective UNL validation quorum.
    #[must_use]
    pub fn effective_quorum(&self) -> usize {
        if let Some(q) = self.quorum_override {
            return q;
        }
        if self.standalone {
            return 1;
        }
        let unl_len = self.validators.len();
        if unl_len == 0 {
            1
        } else {
            xrpl_consensus::calculate_quorum(unl_len, unl_len)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn assign_port_role(
    port_cfg: &PortConfig,
    rpc_addr: &mut Option<SocketAddr>,
    rpc_admin: &mut Vec<String>,
    peer_addr: &mut Option<SocketAddr>,
    ws_addr: &mut Option<SocketAddr>,
    ws_admin: &mut Vec<String>,
    peer_transport: &mut TransportMode,
    skipped_tls_ports: &mut Vec<String>,
) -> Result<(), ValidatorError> {
    let has_http_plain = port_cfg
        .protocols
        .iter()
        .any(|p| p.eq_ignore_ascii_case("http"));
    let has_http_tls = port_cfg
        .protocols
        .iter()
        .any(|p| p.eq_ignore_ascii_case("https"));
    let has_peer = port_cfg
        .protocols
        .iter()
        .any(|p| p.eq_ignore_ascii_case("peer") || p.eq_ignore_ascii_case("peer_tls"));
    let has_ws = port_cfg
        .protocols
        .iter()
        .any(|p| p.eq_ignore_ascii_case("ws") || p.eq_ignore_ascii_case("ws2"));
    let has_ws_tls_proto = port_cfg
        .protocols
        .iter()
        .any(|p| p.eq_ignore_ascii_case("wss") || p.eq_ignore_ascii_case("wss2"));
    let has_tls_or_ssl_proto = port_cfg
        .protocols
        .iter()
        .any(|p| p.eq_ignore_ascii_case("ssl") || p.eq_ignore_ascii_case("tls"));

    let non_peer_tls = has_http_tls
        || has_ws_tls_proto
        || has_tls_or_ssl_proto
        || matches!(port_cfg.tls, Some(TransportMode::Tls | TransportMode::Auto));

    if has_peer
        || (port_cfg.name == "port_peer"
            && !has_http_plain
            && !has_http_tls
            && !has_ws
            && !has_ws_tls_proto)
    {
        if let Some(prev) = *peer_addr {
            return Err(ValidatorError::Config(format!(
                "multiple active peer ports configured ({prev} and `[{}]` at {}); only one peer listener is supported",
                port_cfg.name,
                port_cfg.socket_addr()
            )));
        }
        *peer_addr = Some(port_cfg.socket_addr());
        *peer_transport = port_cfg.tls.unwrap_or(TransportMode::Tls);
    } else if has_http_plain
        || has_http_tls
        || (port_cfg.name.contains("rpc") && !has_ws && !has_ws_tls_proto)
    {
        if non_peer_tls {
            skipped_tls_ports.push(format!(
                "RPC section `{}` ({})",
                port_cfg.name,
                port_cfg.socket_addr()
            ));
        } else {
            if let Some(prev) = *rpc_addr {
                return Err(ValidatorError::Config(format!(
                    "multiple active HTTP RPC ports configured ({prev} and `[{}]` at {}); only one HTTP RPC listener is supported",
                    port_cfg.name,
                    port_cfg.socket_addr()
                )));
            }
            *rpc_addr = Some(port_cfg.socket_addr());
            rpc_admin.clone_from(&port_cfg.admin);
        }
    } else if has_ws || has_ws_tls_proto || port_cfg.name.contains("ws") {
        if non_peer_tls {
            skipped_tls_ports.push(format!(
                "WebSocket section `{}` ({})",
                port_cfg.name,
                port_cfg.socket_addr()
            ));
        } else {
            if let Some(prev) = *ws_addr {
                return Err(ValidatorError::Config(format!(
                    "multiple active WebSocket ports configured ({prev} and `[{}]` at {}); only one WebSocket listener is supported",
                    port_cfg.name,
                    port_cfg.socket_addr()
                )));
            }
            *ws_addr = Some(port_cfg.socket_addr());
            ws_admin.clone_from(&port_cfg.admin);
        }
    }
    Ok(())
}

struct ZeroizingIniSections(BTreeMap<String, Vec<String>>);

impl std::ops::Deref for ZeroizingIniSections {
    type Target = BTreeMap<String, Vec<String>>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Drop for ZeroizingIniSections {
    fn drop(&mut self) {
        for lines in self.0.values_mut() {
            for line in lines.iter_mut() {
                drop(Zeroizing::new(std::mem::take(line)));
            }
        }
    }
}

fn parse_ini_sections(contents: &str) -> Result<ZeroizingIniSections, ValidatorError> {
    let step1 = Zeroizing::new(contents.replace("\r\n", "\n"));
    let normalized = Zeroizing::new(step1.replace('\r', "\n"));
    let mut map = ZeroizingIniSections(BTreeMap::new());
    let mut current_section: Option<String> = None;

    for (idx, raw_line) in normalized.split('\n').enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let sec = line[1..line.len() - 1].trim();
            if sec.is_empty() || sec.contains('[') || sec.contains(']') {
                return Err(ValidatorError::Config(format!(
                    "line {}: malformed section header",
                    idx + 1
                )));
            }
            current_section = Some(sec.to_owned());
            map.0.entry(sec.to_owned()).or_default();
        } else if let Some(sec) = &current_section {
            map.0.entry(sec.clone()).or_default().push(line.to_owned());
        } else {
            return Err(ValidatorError::Config(format!(
                "line {}: content outside any [section]",
                idx + 1
            )));
        }
    }

    Ok(map)
}

fn is_valid_server_domain(domain: &str) -> bool {
    // Match `rippled`'s `isProperlyFormedDomain` (`StringUtilities.cpp:145-169`):
    // length 4..=128, dot-separated labels of 1..=63 ASCII alnum/hyphen chars,
    // no leading/trailing hyphen, at least 2 labels, alphabetic TLD of >= 2 chars.
    if !(4..=128).contains(&domain.len()) || !domain.is_ascii() {
        return false;
    }
    let labels: Vec<&str> = domain.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    for label in &labels {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
    }
    let tld = labels[labels.len() - 1];
    tld.len() >= 2 && tld.bytes().all(|b| b.is_ascii_alphabetic())
}

fn parse_crawl_section(lines: &[String]) -> Result<(bool, bool, bool, bool), ValidatorError> {
    if lines.is_empty() {
        return Ok((true, true, true, true));
    }
    if lines.len() == 1 && !lines[0].contains('=') {
        let enabled = parse_bool_flag(&lines[0], "crawl")?;
        return Ok((enabled, enabled, enabled, enabled));
    }
    let mut overlay = true;
    let mut server = true;
    let mut unl = true;
    for line in lines {
        let (k, v) = line.split_once('=').ok_or_else(|| {
            ValidatorError::Config(format!("invalid [crawl] entry `{line}` (expected key=0|1)"))
        })?;
        let key = k.trim();
        let val = parse_bool_flag(v.trim(), "crawl")?;
        match key {
            "overlay" => overlay = val,
            "server" => server = val,
            "unl" => unl = val,
            "counts" if !val => {}
            "counts" => {
                return Err(ValidatorError::Config(
                    "[crawl] counts=1 is not supported".to_owned(),
                ));
            }
            other => {
                return Err(ValidatorError::Config(format!(
                    "unknown [crawl] option `{other}`"
                )));
            }
        }
    }
    let enabled = overlay || server || unl;
    Ok((enabled, overlay, server, unl))
}

fn parse_single_line<'a>(section: &str, lines: &'a [String]) -> Result<&'a str, ValidatorError> {
    if lines.len() != 1 {
        return Err(ValidatorError::Config(format!(
            "[{section}] must contain exactly 1 line, found {}",
            lines.len()
        )));
    }
    Ok(lines[0].as_str())
}

fn parse_kv_line<'a>(section: &str, line: &'a str) -> Result<(&'a str, &'a str), ValidatorError> {
    let (k, v) = line.split_once('=').ok_or_else(|| {
        ValidatorError::Config(format!("[{section}] expected `key = value`, got `{line}`"))
    })?;
    let key = k.trim();
    let val = v.trim();
    if key.is_empty() {
        return Err(ValidatorError::Config(format!(
            "[{section}] empty key in `{line}`"
        )));
    }
    Ok((key, val))
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
enum NormalizedAdminEntry {
    Network(IpAddr, u8),
    Raw(String),
}

/// Normalize an `admin` allowlist into a canonical, deduplicated, order-independent set
/// matching `rpc::parse_admin_network` / `rpc::is_rpc_admin` CIDR semantics.
fn normalize_admin_allowlist(entries: &[String]) -> BTreeSet<NormalizedAdminEntry> {
    entries
        .iter()
        .map(|entry| {
            let trimmed = entry.trim();
            let (host, prefix) = trimmed
                .split_once('/')
                .map_or((trimmed, None), |(h, p)| (h, Some(p)));
            let parsed = host.parse::<IpAddr>().ok().and_then(|raw_ip| {
                let raw_bits = if raw_ip.is_ipv4() { 32 } else { 128 };
                let raw_prefix = match prefix {
                    Some(p) => p.parse::<u8>().ok().filter(|n| *n <= raw_bits)?,
                    None => raw_bits,
                };
                let ip = raw_ip.to_canonical();
                let prefix = if raw_ip.is_ipv6() && ip.is_ipv4() {
                    raw_prefix.saturating_sub(96)
                } else {
                    raw_prefix
                };
                let masked = match ip {
                    IpAddr::V4(v4) => {
                        let bits = if prefix == 0 {
                            0
                        } else {
                            u32::from(v4) & (!0u32 << (32 - prefix))
                        };
                        IpAddr::V4(Ipv4Addr::from(bits))
                    }
                    IpAddr::V6(v6) => {
                        let bits = if prefix == 0 {
                            0
                        } else {
                            u128::from(v6) & (!0u128 << (128 - prefix))
                        };
                        IpAddr::V6(Ipv6Addr::from(bits))
                    }
                };
                Some(NormalizedAdminEntry::Network(masked, prefix))
            });
            parsed.unwrap_or_else(|| NormalizedAdminEntry::Raw(trimmed.to_owned()))
        })
        .collect()
}

fn parse_port_section(name: &str, lines: &[String]) -> Result<PortConfig, ValidatorError> {
    let mut ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut port: Option<u16> = None;
    let mut admin = Vec::new();
    let mut protocols = Vec::new();
    let mut tls: Option<TransportMode> = None;

    for line in lines {
        let (key, val) = parse_kv_line(name, line)?;
        match key {
            "port" => {
                let p: u16 = val.parse().map_err(|_| {
                    ValidatorError::Config(format!("[{name}] invalid port `{val}`"))
                })?;
                if p == 0 {
                    return Err(ValidatorError::Config(format!("[{name}] port cannot be 0")));
                }
                port = Some(p);
            }
            "ip" => {
                ip = val.parse::<IpAddr>().map_err(|_| {
                    ValidatorError::Config(format!("[{name}] invalid IP address `{val}`"))
                })?;
            }
            "admin" => {
                admin = val
                    .split(',')
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            "protocol" => {
                protocols = val
                    .split(',')
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .collect();
            }
            "tls" => {
                tls = Some(parse_transport_mode(val, &format!("{name}.tls"))?);
            }
            "ssl" => {
                let enabled = parse_bool_flag(val, &format!("{name}.ssl"))?;
                tls = Some(if enabled {
                    TransportMode::Tls
                } else {
                    TransportMode::Plain
                });
            }
            _ => {}
        }
    }

    let port = port.ok_or_else(|| {
        ValidatorError::Config(format!("[{name}] missing required `port = <u16>` entry"))
    })?;

    Ok(PortConfig {
        name: name.to_owned(),
        ip,
        port,
        admin,
        protocols,
        tls,
    })
}

fn parse_node_db(lines: &[String], base_dir: &Path) -> Result<NodeDbConfig, ValidatorError> {
    let mut cfg = NodeDbConfig::default();
    for line in lines {
        let (key, val) = parse_kv_line("node_db", line)?;
        match key {
            "type" => cfg.db_type = val.to_owned(),
            "path" => {
                if val.is_empty() {
                    return Err(ValidatorError::Config(
                        "[node_db] path cannot be empty".to_owned(),
                    ));
                }
                cfg.path = Some(resolve_path(base_dir, val));
            }
            "online_delete" => {
                let n: u32 = val.parse().map_err(|_| {
                    ValidatorError::Config(format!("[node_db] invalid online_delete `{val}`"))
                })?;
                cfg.online_delete = Some(n);
            }
            "retained_versions" => {
                let n: u32 = val.parse().map_err(|_| {
                    ValidatorError::Config(format!("[node_db] invalid retained_versions `{val}`"))
                })?;
                if !(16..=65_536).contains(&n) {
                    return Err(ValidatorError::Config(format!(
                        "[node_db] `retained_versions`={n} out of allowed range 16..=65536"
                    )));
                }
                cfg.retained_versions = Some(n);
            }
            "advisory_delete" => {
                cfg.advisory_delete = parse_bool_flag(val, "node_db.advisory_delete")?;
            }
            "fast_load" => {
                cfg.fast_load = parse_bool_flag(val, "node_db.fast_load")?;
            }
            _ => {}
        }
    }
    Ok(cfg)
}

fn parse_bool_flag(val: &str, field: &str) -> Result<bool, ValidatorError> {
    match val.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" | "on" => Ok(true),
        "0" | "false" | "no" | "off" => Ok(false),
        _ => Err(ValidatorError::Config(format!(
            "invalid boolean `{val}` for {field}"
        ))),
    }
}

fn parse_transport_mode(val: &str, field: &str) -> Result<TransportMode, ValidatorError> {
    val.parse::<TransportMode>().map_err(|_| {
        ValidatorError::Config(format!(
            "invalid peer TLS transport mode `{val}` for {field} (expected plain, tls, auto, or boolean)"
        ))
    })
}

fn parse_node_seed(lines: &[String]) -> Result<(NodePublicKey, NodePrivateKey), ValidatorError> {
    let raw = parse_single_line("node_seed", lines)?.trim();
    if raw.is_empty() {
        return Err(ValidatorError::Config(
            "[node_seed] cannot be empty".to_owned(),
        ));
    }
    // Require strict Base58Check XRPL seed (`s...`) matching `rippled`'s `[node_seed]`
    // so typos never silently derive a weak passphrase key. Never echo `raw` in errors.
    let seed = Seed::from_base58(raw).map_err(|_| {
        ValidatorError::Config("invalid Base58Check [node_seed] (expected s...)".to_owned())
    })?;
    Ok(seed.derive_node_keypair(KeyType::Secp256k1)?)
}

fn parse_validation_seed(lines: &[String]) -> Result<ValidatorKeysConfig, ValidatorError> {
    let raw = parse_single_line("validation_seed", lines)?.trim();
    if raw.is_empty() {
        return Err(ValidatorError::Config(
            "[validation_seed] cannot be empty".to_owned(),
        ));
    }
    let seed = if raw.starts_with('s') {
        Seed::from_base58(raw).map_err(|e| {
            ValidatorError::Config(format!("invalid Base58Check [validation_seed]: {e}"))
        })?
    } else {
        Seed::from_passphrase(raw)
    };
    let (public_key, private_key) = seed.derive_node_keypair(KeyType::Secp256k1)?;
    Ok(ValidatorKeysConfig {
        public_key,
        private_key,
        manifest: None,
    })
}

fn parse_validator_token(lines: &[String]) -> Result<ValidatorKeysConfig, ValidatorError> {
    if lines.is_empty() {
        return Err(ValidatorError::Config(
            "[validator_token] cannot be empty".to_owned(),
        ));
    }
    let b64_joined: Zeroizing<String> = Zeroizing::new(lines.iter().map(|s| s.trim()).collect());
    let decoded =
        Zeroizing::new(decode_base64(&b64_joined).map_err(|e| {
            ValidatorError::Config(format!("invalid [validator_token] base64: {e}"))
        })?);
    let mut json_val: Value = serde_json::from_slice(&decoded)
        .map_err(|e| ValidatorError::Config(format!("invalid [validator_token] JSON: {e}")))?;
    let obj = json_val.as_object_mut().ok_or_else(|| {
        ValidatorError::Config("[validator_token] JSON must be an object".to_owned())
    })?;

    let sk_hex = match obj.remove("validation_secret_key") {
        Some(Value::String(s)) => Zeroizing::new(s),
        _ => {
            return Err(ValidatorError::Config(
                "[validator_token] missing string `validation_secret_key`".to_owned(),
            ));
        }
    };
    let sk_bytes = Zeroizing::new(hex::decode(sk_hex.trim()).map_err(|e| {
        ValidatorError::Config(format!(
            "[validator_token] invalid hex validation_secret_key: {e}"
        ))
    })?);
    let private_key = NodePrivateKey::from_slice(&sk_bytes).map_err(|e| {
        ValidatorError::Config(format!(
            "[validator_token] invalid 32-byte validation_secret_key: {e}"
        ))
    })?;
    let public_key = private_key.derive_public_key(KeyType::Secp256k1)?;

    let manifest_b64 = obj.get("manifest").and_then(Value::as_str).ok_or_else(|| {
        ValidatorError::Config("[validator_token] missing string `manifest`".to_owned())
    })?;
    let manifest = decode_base64(manifest_b64.trim()).map_err(|e| {
        ValidatorError::Config(format!("[validator_token] invalid manifest base64: {e}"))
    })?;
    if manifest.is_empty() {
        return Err(ValidatorError::Config(
            "[validator_token] manifest cannot be empty".to_owned(),
        ));
    }
    if let Ok(man_obj) = deserialize(&manifest) {
        if let Some(spk) = man_obj.get_vl(&sf::SIGNING_PUB_KEY) {
            let man_pk = NodePublicKey::from_slice(spk).map_err(|e| {
                ValidatorError::Config(format!(
                    "[validator_token] invalid manifest SigningPubKey: {e}"
                ))
            })?;
            if man_pk != public_key {
                return Err(ValidatorError::Config(
                    "[validator_token] manifest SigningPubKey does not match validation_secret_key"
                        .to_owned(),
                ));
            }
        }
    }

    Ok(ValidatorKeysConfig {
        public_key,
        private_key,
        manifest: Some(manifest),
    })
}

fn parse_validators(lines: &[String]) -> Result<Vec<NodePublicKey>, ValidatorError> {
    let mut keys = Vec::new();
    for line in lines {
        let Some(token) = line.split_whitespace().next() else {
            continue;
        };
        let pk = NodePublicKey::from_base58(token).map_err(|e| {
            ValidatorError::Config(format!(
                "invalid validator key `{token}` in [validators]: {e}"
            ))
        })?;
        keys.push(pk);
    }
    Ok(keys)
}

fn parse_socket_list(section: &str, lines: &[String]) -> Result<Vec<SocketAddr>, ValidatorError> {
    let mut addrs = Vec::new();
    for line in lines {
        let addr = parse_host_port(section, line)?;
        addrs.push(addr);
    }
    Ok(addrs)
}

fn parse_host_port(section: &str, line: &str) -> Result<SocketAddr, ValidatorError> {
    let trimmed = line.trim();
    if let Ok(addr) = trimmed.parse::<SocketAddr>() {
        if addr.port() == 0 {
            return Err(ValidatorError::Config(format!(
                "[{section}] port cannot be 0 in `{line}`"
            )));
        }
        return Ok(addr);
    }

    let parts: Vec<&str> = trimmed.split_whitespace().collect();
    let (host, port_str) = if parts.len() == 2 {
        (parts[0], parts[1])
    } else if parts.len() == 1 {
        if let Some((h, p)) = trimmed.rsplit_once(':') {
            (h.trim_matches(|c| c == '[' || c == ']'), p)
        } else {
            return Err(ValidatorError::Config(format!(
                "[{section}] invalid host/port `{line}`"
            )));
        }
    } else {
        return Err(ValidatorError::Config(format!(
            "[{section}] invalid host/port `{line}`"
        )));
    };

    let port: u16 = port_str.parse().map_err(|_| {
        ValidatorError::Config(format!("[{section}] invalid port `{port_str}` in `{line}`"))
    })?;
    if port == 0 {
        return Err(ValidatorError::Config(format!(
            "[{section}] port cannot be 0 in `{line}`"
        )));
    }

    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, port));
    }

    let resolved = (host, port)
        .to_socket_addrs()
        .map_err(|e| {
            ValidatorError::Config(format!(
                "[{section}] failed to resolve `{host}:{port}`: {e}"
            ))
        })?
        .next()
        .ok_or_else(|| {
            ValidatorError::Config(format!(
                "[{section}] `{host}:{port}` resolved to no address"
            ))
        })?;
    Ok(resolved)
}

fn parse_network_id(raw: &str) -> Result<u32, ValidatorError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "main" | "mainnet" => Ok(0),
        "testnet" => Ok(1),
        "devnet" => Ok(2),
        other => other
            .parse::<u32>()
            .map_err(|_| ValidatorError::Config(format!("invalid [network_id] `{raw}`"))),
    }
}

fn parse_voting(lines: &[String]) -> Result<FeeSettings, ValidatorError> {
    let mut fees = FeeSettings::default();
    for line in lines {
        let (key, val) = parse_kv_line("voting", line)?;
        let n: u64 = val.parse().map_err(|_| {
            ValidatorError::Config(format!("[voting] invalid integer `{val}` for `{key}`"))
        })?;
        match key {
            "reference_fee" => fees.base_drops = n,
            "account_reserve" => fees.reserve_base_drops = n,
            "owner_reserve" => fees.reserve_increment_drops = n,
            _ => {}
        }
    }
    Ok(fees)
}

fn parse_consensus(lines: &[String]) -> Result<xrpl_consensus::ConsensusParms, ValidatorError> {
    let mut parms = xrpl_consensus::ConsensusParms::rippled_modern();
    let mut seen_keys = BTreeSet::new();
    let parse_u64 = |key: &str, val: &str, min: u64, max: u64| -> Result<u64, ValidatorError> {
        let n: u64 = val.parse().map_err(|_| {
            ValidatorError::Config(format!("[consensus] invalid integer `{val}` for `{key}`"))
        })?;
        if !(min..=max).contains(&n) {
            return Err(ValidatorError::Config(format!(
                "[consensus] `{key}`={n} out of allowed range {min}..={max}"
            )));
        }
        Ok(n)
    };
    let parse_usize =
        |key: &str, val: &str, min: usize, max: usize| -> Result<usize, ValidatorError> {
            let n: usize = val.parse().map_err(|_| {
                ValidatorError::Config(format!("[consensus] invalid integer `{val}` for `{key}`"))
            })?;
            if !(min..=max).contains(&n) {
                return Err(ValidatorError::Config(format!(
                    "[consensus] `{key}`={n} out of allowed range {min}..={max}"
                )));
            }
            Ok(n)
        };
    for line in lines {
        let (key, val) = parse_kv_line("consensus", line)?;
        if !seen_keys.insert(key) {
            return Err(ValidatorError::Config(format!(
                "[consensus] duplicate key `{key}`"
            )));
        }
        match key {
            "ledger_idle_interval_ms" => {
                parms.ledger_idle_interval_ms = parse_u64(key, val, 20, 600_000)?;
            }
            "enforce_resolution_idle_floor" => {
                parms.enforce_resolution_idle_floor = parse_bool_flag(val, key)?;
            }
            "use_monotonic_idle_timer" => {
                parms.use_monotonic_idle_timer = parse_bool_flag(val, key)?;
            }
            "allow_subsecond_validation_signing_time" => {
                parms.allow_subsecond_validation_signing_time = parse_bool_flag(val, key)?;
            }
            "ledger_min_close_ms" => {
                parms.ledger_min_close_ms = parse_u64(key, val, 10, 600_000)?;
            }
            "ledger_min_consensus_ms" => {
                parms.ledger_min_consensus_ms = parse_u64(key, val, 10, 600_000)?;
            }
            "ledger_max_consensus_ms" => {
                parms.ledger_max_consensus_ms = parse_u64(key, val, 100, 600_000)?;
            }
            "ledger_granularity_ms" => {
                parms.ledger_granularity_ms = parse_u64(key, val, 5, 10_000)?;
            }
            "ledger_abandon_consensus_ms" => {
                parms.ledger_abandon_consensus_ms = parse_u64(key, val, 1_000, 600_000)?;
            }
            "av_min_consensus_time_ms" => {
                parms.av_min_consensus_time_ms = parse_u64(key, val, 50, 60_000)?;
            }
            "av_min_rounds" => {
                parms.av_min_rounds = parse_usize(key, val, 1, 10)?;
            }
            "tx_cutover_before_close_ms" => {
                parms.tx_cutover_before_close_ms = parse_u64(key, val, 0, 60_000)?;
            }
            _ => {
                return Err(ValidatorError::Config(format!(
                    "[consensus] unknown key `{key}`"
                )));
            }
        }
    }
    parms
        .validate()
        .map_err(|msg| ValidatorError::Config(format!("[consensus] {msg}")))?;
    Ok(parms)
}

fn parse_transaction_queue(lines: &[String]) -> Result<TransactionQueueConfig, ValidatorError> {
    let mut cfg = TransactionQueueConfig::default();
    for line in lines {
        let (key, val) = parse_kv_line("transaction_queue", line)?;
        let n: u64 = val.parse().map_err(|_| {
            ValidatorError::Config(format!(
                "[transaction_queue] invalid integer `{val}` for `{key}`"
            ))
        })?;
        let nz = |name: &str| -> Result<usize, ValidatorError> {
            let v = usize::try_from(n).map_err(|_| {
                ValidatorError::Config(format!("[transaction_queue] `{name}` out of range: {n}"))
            })?;
            if v == 0 {
                return Err(ValidatorError::Config(format!(
                    "[transaction_queue] `{name}` must be >= 1"
                )));
            }
            Ok(v)
        };
        match key {
            "minimum_txn_in_ledger" => cfg.minimum_txn_in_ledger = nz(key)?,
            "minimum_txn_in_ledger_standalone" => cfg.minimum_txn_in_ledger_standalone = nz(key)?,
            "target_txn_in_ledger" => {
                cfg.target_txn_in_ledger = usize::try_from(n).map_err(|_| {
                    ValidatorError::Config(format!(
                        "[transaction_queue] `target_txn_in_ledger` out of range: {n}"
                    ))
                })?;
            }
            "minimum_escalation_multiplier" => {
                if n == 0 {
                    return Err(ValidatorError::Config(
                        "[transaction_queue] `minimum_escalation_multiplier` must be >= 1".into(),
                    ));
                }
                cfg.minimum_escalation_multiplier = u128::from(n);
            }
            "maximum_txn_per_account" => cfg.maximum_txn_per_account = nz(key)?,
            "ledgers_in_queue" => cfg.ledgers_in_queue = nz(key)?,
            _ => {}
        }
    }
    Ok(cfg)
}

fn resolve_path(base_dir: &Path, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        base_dir.join(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_flags_and_rejects_bad_quorum_and_unknown() {
        let args = CliArgs::parse_from([
            "--conf",
            "/tmp/xrpld.cfg",
            "--standalone",
            "--start",
            "--quorum",
            "4",
            "-v",
        ])
        .unwrap();
        assert_eq!(args.conf, Some(PathBuf::from("/tmp/xrpld.cfg")));
        assert!(args.standalone);
        assert!(args.start);
        assert_eq!(args.quorum, Some(4));
        assert!(args.verbose);

        assert!(CliArgs::parse_from(["--quorum", "0"]).is_err());
        assert!(CliArgs::parse_from(["--quorum", "abc"]).is_err());
        assert!(CliArgs::parse_from(["--conf"]).is_err());
        assert!(CliArgs::parse_from(["--unknown-flag"]).is_err());
    }

    #[test]
    fn parses_real_xrpld_cfg_with_96_amendments() {
        let text = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../fixtures/xrpld.cfg"
        ));
        let cfg = ValidatorConfig::from_ini_str(text, Path::new("fixtures")).unwrap();
        assert_eq!(cfg.rpc_addr, Some("0.0.0.0:5005".parse().unwrap()));
        assert_eq!(cfg.ws_addr, Some("0.0.0.0:6006".parse().unwrap()));
        assert_eq!(cfg.amendments.len(), 96);
        assert_eq!(
            cfg.resolved_node_db_path,
            PathBuf::from("/var/lib/xrpld/db/nudb")
        );
    }

    #[test]
    fn rejects_mutually_exclusive_seed_and_token_and_bad_ports_and_amendments() {
        let seed = Seed::from_passphrase("test-seed").to_base58();
        let conflict_ini = format!(
            "[server]\nport_rpc_admin_local\n[port_rpc_admin_local]\nport = 5005\nip = 127.0.0.1\nprotocol = http\n[validation_seed]\n{}\n[validator_token]\neyJ2YWxpZGF0aW9uX3NlY3JldF9rZXkiOiAiMDAwMCIsICJtYW5pZmVzdCI6ICJBQUFBIn0=\n",
            seed.as_str()
        );
        assert!(ValidatorConfig::from_ini_str(&conflict_ini, Path::new(".")).is_err());

        let bad_port_ini = "[server]\nport_peer\n[port_peer]\nport = not_a_valid_port\nip = 127.0.0.1\nprotocol = peer\n";
        assert!(ValidatorConfig::from_ini_str(bad_port_ini, Path::new(".")).is_err());

        let zero_port_ini =
            "[server]\nport_peer\n[port_peer]\nport = 0\nip = 127.0.0.1\nprotocol = peer\n";
        assert!(ValidatorConfig::from_ini_str(zero_port_ini, Path::new(".")).is_err());

        let bad_amend_ini = "[amendments]\nZZZZ_NOT_64_HEX Escrow\n";
        assert!(ValidatorConfig::from_ini_str(bad_amend_ini, Path::new(".")).is_err());
    }

    #[test]
    fn parses_validator_token_and_ips_fixed() {
        let sk_bytes = [0x42u8; 32];
        let sk = NodePrivateKey::from_bytes(sk_bytes);
        let pk = sk.derive_public_key(KeyType::Secp256k1).unwrap();
        let json_token = serde_json::json!({
            "validation_secret_key": hex::encode(sk_bytes),
            "manifest": xrpl_overlay::handshake::encode_base64(b"dummy-manifest"),
        })
        .to_string();
        let b64_token = xrpl_overlay::handshake::encode_base64(json_token.as_bytes());
        let ini = format!(
            "[server]\nport_peer\n[port_peer]\nport = 51235\nip = 127.0.0.1\nprotocol = peer\n\
             [validator_token]\n{b64_token}\n\
             [ips_fixed]\n127.0.0.1 51236\n127.0.0.1:51237\n"
        );
        let cfg = ValidatorConfig::from_ini_str(&ini, Path::new(".")).unwrap();
        assert_eq!(cfg.validator_keys.as_ref().unwrap().public_key, pk);
        assert_eq!(cfg.ips_fixed.len(), 2);
        assert_eq!(cfg.peer_transport, TransportMode::Tls);
    }

    #[test]
    fn peer_defaults_to_tls_and_plain_requires_an_explicit_override() {
        // Certificate verification settings must not switch off TLS transport.
        let peer_ini = "\
[server]
port_rpc_admin_local
port_peer

[port_rpc_admin_local]
port = 5005
ip = 127.0.0.1
admin = 127.0.0.1
protocol = http

[port_peer]
port = 51235
ip = 127.0.0.1
protocol = peer

[ssl_verify]
0
";
        let cfg = ValidatorConfig::from_ini_str(peer_ini, Path::new(".")).unwrap();
        assert!(!cfg.ssl_verify);
        assert_eq!(cfg.peer_transport, TransportMode::Tls);
        let plain_ini = peer_ini.replace("protocol = peer", "protocol = peer\ntls = plain");
        let plain_cfg = ValidatorConfig::from_ini_str(&plain_ini, Path::new(".")).unwrap();
        assert_eq!(plain_cfg.peer_transport, TransportMode::Plain);

        // 2. [port_peer] `tls = true` / `tls = auto` / `ssl = 1`
        let tls_key_ini =
            "[server]\nport_peer\n[port_peer]\nport = 51235\nip = 127.0.0.1\nprotocol = peer\ntls = true\n";
        assert_eq!(
            ValidatorConfig::from_ini_str(tls_key_ini, Path::new("."))
                .unwrap()
                .peer_transport,
            TransportMode::Tls
        );

        let auto_key_ini =
            "[server]\nport_peer\n[port_peer]\nport = 51235\nip = 127.0.0.1\nprotocol = peer\ntls = auto\n";
        assert_eq!(
            ValidatorConfig::from_ini_str(auto_key_ini, Path::new("."))
                .unwrap()
                .peer_transport,
            TransportMode::Auto
        );

        let ssl_key_ini =
            "[server]\nport_peer\n[port_peer]\nport = 51235\nip = 127.0.0.1\nprotocol = peer\nssl = 1\n";
        assert_eq!(
            ValidatorConfig::from_ini_str(ssl_key_ini, Path::new("."))
                .unwrap()
                .peer_transport,
            TransportMode::Tls
        );

        // 3. `protocol = peer_tls` and `protocol = peer,tls`
        let proto_peer_tls =
            "[server]\nport_peer\n[port_peer]\nport = 51235\nip = 127.0.0.1\nprotocol = peer_tls\n";
        assert_eq!(
            ValidatorConfig::from_ini_str(proto_peer_tls, Path::new("."))
                .unwrap()
                .peer_transport,
            TransportMode::Tls
        );

        let proto_peer_comma_tls =
            "[server]\nport_peer\n[port_peer]\nport = 51235\nip = 127.0.0.1\nprotocol = peer,tls\n";
        assert_eq!(
            ValidatorConfig::from_ini_str(proto_peer_comma_tls, Path::new("."))
                .unwrap()
                .peer_transport,
            TransportMode::Tls
        );

        // 4. [peer_tls] section
        let section_auto =
            "[server]\nport_peer\n[port_peer]\nport = 51235\nip = 127.0.0.1\nprotocol = peer\n[peer_tls]\nauto\n";
        assert_eq!(
            ValidatorConfig::from_ini_str(section_auto, Path::new("."))
                .unwrap()
                .peer_transport,
            TransportMode::Auto
        );

        let section_tls =
            "[server]\nport_peer\n[port_peer]\nport = 51235\nip = 127.0.0.1\nprotocol = peer\n[peer_tls]\n1\n";
        assert_eq!(
            ValidatorConfig::from_ini_str(section_tls, Path::new("."))
                .unwrap()
                .peer_transport,
            TransportMode::Tls
        );

        // Invalid tls value rejected
        let bad_tls =
            "[server]\nport_peer\n[port_peer]\nport = 51235\nip = 127.0.0.1\nprotocol = peer\ntls = bogus\n";
        assert!(ValidatorConfig::from_ini_str(bad_tls, Path::new(".")).is_err());

        // 5. CLI --peer-tls and --peer-tls=<plain|tls|auto>
        let cli_bare = CliArgs::parse_from(["--peer-tls"]).unwrap();
        assert_eq!(cli_bare.peer_tls, Some(TransportMode::Tls));
        let cli_auto = CliArgs::parse_from(["--peer-tls=auto"]).unwrap();
        assert_eq!(cli_auto.peer_tls, Some(TransportMode::Auto));
        let cli_plain = CliArgs::parse_from(["--peer-tls=plain"]).unwrap();
        assert_eq!(cli_plain.peer_tls, Some(TransportMode::Plain));
        assert!(CliArgs::parse_from(["--peer-tls=invalid"]).is_err());

        // CLI overrides the explicit plaintext file config.
        let tmp_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/validator_unit_tmp");
        fs::create_dir_all(&tmp_dir).unwrap();
        let tmp_path = tmp_dir.join(format!("cli_tls_test_{}.cfg", std::process::id()));
        fs::write(&tmp_path, &plain_ini).unwrap();
        let merged = ValidatorConfig::from_cli_and_file(
            &CliArgs::parse_from(["--conf", tmp_path.to_str().unwrap(), "--peer-tls=tls"]).unwrap(),
        )
        .unwrap();
        let _ = fs::remove_file(&tmp_path);
        assert_eq!(merged.peer_transport, TransportMode::Tls);
    }

    #[test]
    fn cli_parses_online_delete_and_overrides_file() {
        let cli_space = CliArgs::parse_from(["--online-delete", "512"]).unwrap();
        assert_eq!(cli_space.online_delete, Some(512));
        let cli_eq = CliArgs::parse_from(["--online-delete=0"]).unwrap();
        assert_eq!(cli_eq.online_delete, Some(0));
        assert!(CliArgs::parse_from(["--online-delete"]).is_err());
        assert!(CliArgs::parse_from(["--online-delete=abc"]).is_err());

        let tmp_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/validator_unit_tmp");
        fs::create_dir_all(&tmp_dir).unwrap();
        let tmp_path = tmp_dir.join(format!("cli_online_delete_{}.cfg", std::process::id()));
        fs::write(&tmp_path, "[node_db]\nonline_delete = 4000\n").unwrap();
        let merged = ValidatorConfig::from_cli_and_file(
            &CliArgs::parse_from([
                "--conf",
                tmp_path.to_str().unwrap(),
                "--online-delete",
                "256",
            ])
            .unwrap(),
        )
        .unwrap();
        let _ = fs::remove_file(&tmp_path);
        assert_eq!(merged.node_db.online_delete, Some(256));
    }

    #[test]
    fn parses_transaction_queue_and_example_cfg() {
        let cfg = ValidatorConfig::from_ini_str(
            "[transaction_queue]\n\
             minimum_txn_in_ledger = 500\n\
             minimum_txn_in_ledger_standalone = 2000\n\
             target_txn_in_ledger = 1000\n\
             minimum_escalation_multiplier = 250\n\
             maximum_txn_per_account = 25\n\
             ledgers_in_queue = 10\n",
            Path::new("."),
        )
        .expect("parse transaction_queue");
        assert_eq!(cfg.transaction_queue.minimum_txn_in_ledger, 500);
        assert_eq!(cfg.transaction_queue.minimum_txn_in_ledger_standalone, 2000);
        assert_eq!(cfg.transaction_queue.target_txn_in_ledger, 1000);
        assert_eq!(cfg.transaction_queue.minimum_escalation_multiplier, 250);
        assert_eq!(cfg.transaction_queue.maximum_txn_per_account, 25);
        assert_eq!(cfg.transaction_queue.ledgers_in_queue, 10);

        let example_path =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../challenger-example.cfg");
        let example_text = fs::read_to_string(&example_path).expect("read challenger-example.cfg");
        let example_cfg = ValidatorConfig::from_ini_str(&example_text, Path::new("."))
            .expect("challenger-example.cfg must parse cleanly");
        assert_eq!(
            example_cfg.transaction_queue,
            TransactionQueueConfig::default()
        );
    }

    #[test]
    fn adversarial_ini_inputs_never_panic_and_reject_malformed() {
        let base = Path::new(".");
        // 1. Truncated / malformed section headers & orphan content outside sections.
        let malformed_headers = [
            "[",
            "]",
            "[]",
            "[   ]",
            "[a[b]]",
            "[a]b",
            "[unclosed_section\nkey = val\n",
            "orphan_key = orphan_val\n",
            "[server]\nmissing_section\n",
            "[port_peer]\nno_equals_sign\n",
            "[port_peer]\n= empty_key\n",
            "[port_peer]\nport = 51235\nip = 127.0.0.1\n\0[broken",
        ];
        for input in malformed_headers {
            assert!(
                ValidatorConfig::from_ini_str(input, base).is_err(),
                "expected Err for malformed INI: {input:?}"
            );
        }

        // 2. Invalid ports and IPs (including port 0, > u16::MAX, negative, non-IPs).
        let bad_ports_and_ips = [
            "[port_peer]\nport = 0\nip = 127.0.0.1\n",
            "[port_peer]\nport = 65536\nip = 127.0.0.1\n",
            "[port_peer]\nport = -1\nip = 127.0.0.1\n",
            "[port_peer]\nport = 99999999999999999999999\nip = 127.0.0.1\n",
            "[port_peer]\nip = 127.0.0.1\n", // missing required port
            "[port_peer]\nport = 51235\nip = 999.999.999.999\n",
            "[port_peer]\nport = 51235\nip = not-an-ip\n",
            "[port_peer]\nport = 51235\nip = [::1\n",
            "[ips]\n127.0.0.1 0\n",
            "[ips]\n127.0.0.1:0\n",
            "[ips]\n127.0.0.1 70000\n",
            "[ips]\njust_a_host_no_port\n",
            "[ips_fixed]\na b c\n",
        ];
        for input in bad_ports_and_ips {
            assert!(
                ValidatorConfig::from_ini_str(input, base).is_err(),
                "expected Err for bad port/IP INI: {input:?}"
            );
        }

        // 3. Extreme integers across [node_db], [ledger_history], [network_id], [voting], [transaction_queue].
        let bad_integers = [
            "[node_db]\nonline_delete = 4294967296\n", // u32::MAX + 1
            "[node_db]\nonline_delete = -5\n",
            "[node_db]\npath =\n",
            "[node_db]\nadvisory_delete = maybe\n",
            "[ledger_history]\n4294967296\n",
            "[ledger_history]\n-1\n",
            "[network_id]\n4294967296\n",
            "[network_id]\nunknown_net\n",
            "[voting]\nreference_fee = 18446744073709551616\n", // u64::MAX + 1
            "[voting]\naccount_reserve = -10\n",
            "[transaction_queue]\nminimum_txn_in_ledger = 0\n",
            "[transaction_queue]\nminimum_txn_in_ledger_standalone = 0\n",
            "[transaction_queue]\nminimum_escalation_multiplier = 0\n",
            "[transaction_queue]\nmaximum_txn_per_account = 0\n",
            "[transaction_queue]\nledgers_in_queue = 0\n",
            "[transaction_queue]\nminimum_txn_in_ledger = 18446744073709551616\n",
            "[bootstrap_ledger]\n0000000000000000000000000000000000000000000000000000000000000000\n",
            "[bootstrap_ledger]\nnot_a_hash\n",
            "[validator_list_sites]\nhttps://vl.ripple.com\n", // missing [validator_list_keys]
            "[validator_list_sites]\nftp://vl.ripple.com\n[validator_list_keys]\nED2677ABFFD1B33AC6FBC3062B71F1E8397C1505E1C42C64D11AD1B28FF73F4734\n",
            "[rpc_startup]\n{not valid json\n",
            "[validation_seed]\n\n",
            "[validator_token]\n!!!not_base64!!!\n",
        ];
        for input in bad_integers {
            assert!(
                ValidatorConfig::from_ini_str(input, base).is_err(),
                "expected Err for extreme/malformed INI: {input:?}"
            );
        }

        // 4. Boundary-valid extreme integers parse without panic.
        let max_valid_ini = "\
[node_db]\r\n\
online_delete = 4294967295\r\n\
[ledger_history]\r\n\
4294967295\r\n\
[network_id]\r\n\
4294967295\r\n\
[voting]\r\n\
reference_fee = 18446744073709551615\r\n";
        let cfg = ValidatorConfig::from_ini_str(max_valid_ini, base).unwrap();
        assert_eq!(cfg.node_db.online_delete, Some(u32::MAX));
        assert_eq!(cfg.ledger_history, LedgerHistorySetting::Count(u32::MAX));
        assert_eq!(cfg.network_id, Some(u32::MAX));
        assert_eq!(cfg.fees.base_drops, u64::MAX);

        // 5. Duplicate sections: kv sections merge deterministically; single-line sections fail closed.
        let dup_kv = "[node_db]\nonline_delete = 100\n[node_db]\nonline_delete = 256\n";
        let dup_cfg = ValidatorConfig::from_ini_str(dup_kv, base).unwrap();
        assert_eq!(dup_cfg.node_db.online_delete, Some(256));

        let dup_single = "[database_path]\n/tmp/a\n[database_path]\n/tmp/b\n";
        assert!(
            ValidatorConfig::from_ini_str(dup_single, base).is_err(),
            "duplicate single-line [database_path] must fail closed"
        );
    }

    #[test]
    fn safe_defaults_loopback_rpc_and_quorum_override_clamp_invariants() {
        // Standalone default config binds RPC and peer strictly to loopback with TLS enabled.
        let standalone = ValidatorConfig::default_for_standalone();
        let rpc = standalone.rpc_addr.expect("standalone rpc_addr");
        assert!(rpc.ip().is_loopback(), "default rpc_addr must be loopback");
        assert_eq!(standalone.rpc_admin, vec!["127.0.0.1"]);
        assert!(
            standalone.peer_addr.ip().is_loopback(),
            "default peer_addr must be loopback"
        );
        assert_eq!(standalone.peer_transport, TransportMode::Tls);
        assert_eq!(standalone.node_db.online_delete, None);
        assert_eq!(standalone.quorum_override, None);
        assert_eq!(standalone.effective_quorum(), 1);

        // InitArgs defaults also bind RPC and peer strictly to loopback with TLS.
        let init_defaults = InitArgs::default();
        assert!(init_defaults.rpc_ip.is_loopback());
        assert!(init_defaults.peer_ip.is_loopback());
        assert_eq!(init_defaults.peer_tls, TransportMode::Tls);

        // Empty INI produces fail-closed defaults: no RPC exposed, no admin rights,
        // loopback peer addr, TLS transport, online_delete None, effective_quorum >= 1.
        let empty = ValidatorConfig::from_ini_str("", Path::new(".")).unwrap();
        assert_eq!(empty.rpc_addr, None);
        assert!(empty.rpc_admin.is_empty());
        assert!(empty.peer_addr.ip().is_loopback());
        assert_eq!(empty.peer_transport, TransportMode::Tls);
        assert_eq!(empty.node_db.online_delete, None);
        assert_eq!(empty.quorum_override, None);
        assert!(empty.effective_quorum() >= 1);

        // CLI quorum override strictly rejects 0, negative, and overflowing values.
        for bad in ["0", "-1", "999999999999999999999999", ""] {
            assert!(CliArgs::parse_from(["--quorum", bad]).is_err());
            assert!(CliArgs::parse_from([format!("--quorum={bad}")]).is_err());
        }
        let q1 = CliArgs::parse_from(["--quorum", "1"]).unwrap();
        assert_eq!(q1.quorum, Some(1));

        // InitArgs rejects zero cluster size and zero ports.
        assert!(InitArgs::parse_from(["--cluster", "0"]).is_err());
        assert!(InitArgs::parse_from(["--rpc-port", "0"]).is_err());
        assert!(InitArgs::parse_from(["--peer-port", "0"]).is_err());

        // Effective quorum is strictly >= 1 for any UNL size without override.
        let mut cfg = ValidatorConfig::from_ini_str("", Path::new(".")).unwrap();
        for n in 0..=15 {
            cfg.validators.clear();
            for i in 0..n {
                let (pk, _) = Seed::from_passphrase(&format!("val-{i}"))
                    .derive_node_keypair(KeyType::Secp256k1)
                    .unwrap();
                cfg.validators.push(pk);
            }
            assert!(
                cfg.effective_quorum() >= 1,
                "effective_quorum must be >= 1 for UNL size {n}"
            );
        }
    }

    #[test]
    fn parses_peer_private_and_shielded_validator_topology() {
        // Default is false.
        let default_cfg = ValidatorConfig::from_ini_str("", Path::new(".")).unwrap();
        assert!(!default_cfg.peer_private);

        // Truthy values -> true.
        for val in ["1", "true", "yes", "TRUE", "Yes"] {
            let ini = format!("[peer_private]\n{val}\n");
            let cfg = ValidatorConfig::from_ini_str(&ini, Path::new(".")).unwrap();
            assert!(cfg.peer_private, "expected peer_private=true for `{val}`");
        }

        // Falsy values -> false.
        for val in ["0", "false", "no", "FALSE", "No"] {
            let ini = format!("[peer_private]\n{val}\n");
            let cfg = ValidatorConfig::from_ini_str(&ini, Path::new(".")).unwrap();
            assert!(!cfg.peer_private, "expected peer_private=false for `{val}`");
        }

        // Invalid value fails closed.
        assert!(ValidatorConfig::from_ini_str("[peer_private]\nmaybe\n", Path::new(".")).is_err());

        // `init --topology shielded-validator` generates validator-private with `[peer_private]\n1`.
        let tmp_dir = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/validator_unit_tmp")
            .join(format!("shielded_peer_private_{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp_dir);
        let init_args = InitArgs::parse_from([
            "--dir",
            tmp_dir.to_str().unwrap(),
            "--topology",
            "shielded-validator",
            "--force",
        ])
        .unwrap();
        let summary = crate::init::init_shielded_validator_with_bootstrap(
            &init_args,
            Some("0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"),
        )
        .unwrap();
        let val_node = summary
            .nodes
            .iter()
            .find(|n| n.dir.ends_with("validator-private"))
            .expect("shielded-validator must generate validator-private node");
        let raw_cfg = fs::read_to_string(&val_node.config_path).unwrap();
        // Docker service hostnames (`hub-1`, `hub-2`) don't resolve outside compose; substitute
        // loopback IPs so `from_ini_str` parses the full generated config.
        let resolvable_cfg = raw_cfg
            .replace("hub-1 51235", "127.0.0.1 51235")
            .replace("hub-2 51236", "127.0.0.1 51236");
        let parsed = ValidatorConfig::from_ini_str(&resolvable_cfg, &val_node.dir).unwrap();
        let _ = fs::remove_dir_all(&tmp_dir);
        assert!(
            parsed.peer_private,
            "shielded-validator validator-private config must parse with peer_private == true"
        );
        assert_eq!(parsed.ips_fixed.len(), 2);
    }

    #[test]
    fn unlisted_port_sections_do_not_override_server_ports() {
        // Case 1: `[port_rpc_admin_local]` removed from `[server]` while section remains in file;
        // `rpc_addr` must stay None and `rpc_admin` must stay empty.
        let rpc_removed_ini = "\
[server]
port_peer

[port_peer]
port = 51235
ip = 127.0.0.1
protocol = peer

[port_rpc_admin_local]
port = 5005
ip = 127.0.0.1
admin = 127.0.0.1
protocol = http
";
        let cfg = ValidatorConfig::from_ini_str(rpc_removed_ini, Path::new(".")).unwrap();
        assert_eq!(cfg.rpc_addr, None);
        assert!(cfg.rpc_admin.is_empty());
        assert_eq!(cfg.peer_addr, "127.0.0.1:51235".parse().unwrap());

        // Case 2: `[server]` selects `port_rpc_public` (no admin) while `[port_rpc_admin_local]`
        // remains in the file; `[port_rpc_admin_local]` must NOT overwrite `rpc_addr` or `rpc_admin`.
        let rpc_public_only_ini = "\
[server]
port_rpc_public
port_peer

[port_rpc_public]
port = 5006
ip = 127.0.0.1
protocol = http

[port_rpc_admin_local]
port = 5005
ip = 127.0.0.1
admin = 127.0.0.1
protocol = http

[port_peer]
port = 51235
ip = 127.0.0.1
protocol = peer
";
        let cfg2 = ValidatorConfig::from_ini_str(rpc_public_only_ini, Path::new(".")).unwrap();
        assert_eq!(cfg2.rpc_addr, Some("127.0.0.1:5006".parse().unwrap()));
        assert!(cfg2.rpc_admin.is_empty());
    }

    #[test]
    fn parses_consensus_section_and_rejects_unknown_keys() {
        let ini = "\
[server]
port_peer

[port_peer]
port = 51235
ip = 127.0.0.1
protocol = peer

[consensus]
ledger_idle_interval_ms = 160
enforce_resolution_idle_floor = false
use_monotonic_idle_timer = true
allow_subsecond_validation_signing_time = true
ledger_min_close_ms = 160
ledger_min_consensus_ms = 175
ledger_max_consensus_ms = 1500
ledger_granularity_ms = 20
ledger_abandon_consensus_ms = 10000
av_min_consensus_time_ms = 350
av_min_rounds = 1
tx_cutover_before_close_ms = 70
";
        let cfg = ValidatorConfig::from_ini_str(ini, Path::new(".")).unwrap();
        let parms = cfg.consensus_parms_override.expect("consensus override");
        assert_eq!(parms.ledger_idle_interval_ms, 160);
        assert!(!parms.enforce_resolution_idle_floor);
        assert!(parms.use_monotonic_idle_timer);
        assert!(parms.allow_subsecond_validation_signing_time);
        assert_eq!(parms.ledger_min_close_ms, 160);
        assert_eq!(parms.ledger_min_consensus_ms, 175);
        assert_eq!(parms.ledger_max_consensus_ms, 1_500);
        assert_eq!(parms.ledger_granularity_ms, 20);
        assert_eq!(parms.ledger_abandon_consensus_ms, 10_000);
        assert_eq!(parms.av_min_consensus_time_ms, 350);
        assert_eq!(parms.av_min_rounds, 1);
        assert_eq!(parms.tx_cutover_before_close_ms, 70);

        let bad_ini = "\
[server]
port_peer

[port_peer]
port = 51235
ip = 127.0.0.1
protocol = peer

[consensus]
nonexistent_knob = 42
";
        assert!(ValidatorConfig::from_ini_str(bad_ini, Path::new(".")).is_err());

        // H1: abandon timeout < max consensus timeout must be rejected.
        let inverted_abandon_ini = "\
[server]
port_peer

[port_peer]
port = 51235
ip = 127.0.0.1
protocol = peer

[consensus]
ledger_max_consensus_ms = 5000
ledger_abandon_consensus_ms = 1000
";
        assert!(ValidatorConfig::from_ini_str(inverted_abandon_ini, Path::new(".")).is_err());

        // L1: duplicate keys must be rejected.
        let dup_key_ini = "\
[server]
port_peer

[port_peer]
port = 51235
ip = 127.0.0.1
protocol = peer

[consensus]
av_min_rounds = 1
av_min_rounds = 2
";
        assert!(ValidatorConfig::from_ini_str(dup_key_ini, Path::new(".")).is_err());

        // M1: sub-second timing without required sub-second flags must be rejected.
        let inconsistent_subsec_ini = "\
[server]
port_peer

[port_peer]
port = 51235
ip = 127.0.0.1
protocol = peer

[consensus]
ledger_idle_interval_ms = 166
ledger_min_close_ms = 166
ledger_min_consensus_ms = 175
enforce_resolution_idle_floor = false
";
        assert!(ValidatorConfig::from_ini_str(inconsistent_subsec_ini, Path::new(".")).is_err());
    }

    #[test]
    fn parses_node_db_retained_versions_and_enforces_bounds() {
        let valid_ini = "\
[server]
port_peer

[port_peer]
port = 51235
ip = 127.0.0.1
protocol = peer

[node_db]
type = bonneville
path = db/nudb
online_delete = 32768
retained_versions = 1024
";
        let cfg = ValidatorConfig::from_ini_str(valid_ini, Path::new(".")).unwrap();
        assert_eq!(cfg.node_db.online_delete, Some(32_768));
        assert_eq!(cfg.node_db.retained_versions, Some(1_024));

        for bad in ["0", "8", "100000", "abc"] {
            let bad_ini = format!(
                "[server]\nport_peer\n[port_peer]\nport = 51235\nip = 127.0.0.1\nprotocol = peer\n[node_db]\nretained_versions = {bad}\n"
            );
            assert!(
                ValidatorConfig::from_ini_str(&bad_ini, Path::new(".")).is_err(),
                "expected retained_versions={bad} to be rejected"
            );
        }
    }

    #[test]
    fn ws_port_parsing_respects_admin_and_skips_tls_plaintext_binding() {
        let plain_ws_ini = "\
[server]
port_peer
port_ws_admin_local

[port_peer]
port = 51235
ip = 127.0.0.1
protocol = peer

[port_ws_admin_local]
port = 6006
ip = 127.0.0.1
admin = 127.0.0.1
protocol = ws
";
        let cfg = ValidatorConfig::from_ini_str(plain_ws_ini, Path::new(".")).unwrap();
        assert_eq!(cfg.ws_addr, Some("127.0.0.1:6006".parse().unwrap()));
        assert_eq!(cfg.ws_admin, vec!["127.0.0.1".to_string()]);

        let wss_ini = "\
[server]
port_peer
port_ws_public

[port_peer]
port = 51235
ip = 127.0.0.1
protocol = peer

[port_ws_public]
port = 6007
ip = 0.0.0.0
protocol = wss
";
        let cfg = ValidatorConfig::from_ini_str(wss_ini, Path::new(".")).unwrap();
        assert_eq!(cfg.ws_addr, None);
        assert!(cfg.ws_admin.is_empty());

        let ws_tls_flag_ini = "\
[server]
port_peer
port_ws_public

[port_peer]
port = 51235
ip = 127.0.0.1
protocol = peer

[port_ws_public]
port = 6008
ip = 0.0.0.0
protocol = ws
tls = tls
";
        let cfg = ValidatorConfig::from_ini_str(ws_tls_flag_ini, Path::new(".")).unwrap();
        assert_eq!(cfg.ws_addr, None);

        let rpc_wss_ini = "\
[server]
port_peer
port_rpc_ws

[port_peer]
port = 51235
ip = 127.0.0.1
protocol = peer

[port_rpc_ws]
port = 6009
ip = 0.0.0.0
protocol = wss
";
        let cfg = ValidatorConfig::from_ini_str(rpc_wss_ini, Path::new(".")).unwrap();
        assert_eq!(cfg.ws_addr, None);
        assert_eq!(cfg.rpc_addr, None);

        // Mixed HTTP+WSS, HTTP+TLS, HTTP+tls=tls/auto, and HTTPS must not bind plaintext listeners.
        for bad_rpc in [
            "protocol = http, wss\n",
            "protocol = http, tls\n",
            "protocol = http\ntls = tls\n",
            "protocol = http\ntls = auto\n",
            "protocol = https\n",
        ] {
            let ini = format!(
                "[server]\nport_peer\nport_rpc_public\n[port_peer]\nport = 51235\nip = 127.0.0.1\nprotocol = peer\n[port_rpc_public]\nport = 5005\nip = 0.0.0.0\n{bad_rpc}"
            );
            let cfg = ValidatorConfig::from_ini_str(&ini, Path::new(".")).unwrap();
            assert_eq!(
                cfg.rpc_addr, None,
                "must not bind plaintext rpc for {bad_rpc}"
            );
            assert_eq!(
                cfg.ws_addr, None,
                "must not bind plaintext ws for {bad_rpc}"
            );
            assert_eq!(cfg.skipped_tls_ports.len(), 1);
        }

        // WS with `tls` token or `tls = auto` must also skip plaintext binding.
        for bad_ws in ["protocol = ws, tls\n", "protocol = ws\ntls = auto\n"] {
            let ini = format!(
                "[server]\nport_peer\nport_ws_public\n[port_peer]\nport = 51235\nip = 127.0.0.1\nprotocol = peer\n[port_ws_public]\nport = 6010\nip = 0.0.0.0\n{bad_ws}"
            );
            let cfg = ValidatorConfig::from_ini_str(&ini, Path::new(".")).unwrap();
            assert_eq!(cfg.ws_addr, None, "must not bind plaintext ws for {bad_ws}");
            assert_eq!(cfg.skipped_tls_ports.len(), 1);
        }

        // [port_peer] with tls = tls and no explicit protocol must still bind as peer_addr (TLS).
        let peer_no_proto_tls = "\
[server]
port_peer

[port_peer]
port = 51235
ip = 0.0.0.0
tls = tls
";
        let cfg = ValidatorConfig::from_ini_str(peer_no_proto_tls, Path::new(".")).unwrap();
        assert_eq!(cfg.peer_addr, "0.0.0.0:51235".parse().unwrap());
        assert_eq!(cfg.peer_transport, TransportMode::Tls);
        assert_eq!(cfg.rpc_addr, None);
        assert_eq!(cfg.ws_addr, None);
    }

    #[test]
    fn consensus_parms_alias_alphanet_sample_and_typo_rejection() {
        let base_port = "\
[server]
port_peer

[port_peer]
port = 51235
ip = 127.0.0.1
protocol = peer

[network_id]
21339
";
        let alphanet_body = "\
ledger_idle_interval_ms = 170
ledger_min_close_ms = 166
ledger_min_consensus_ms = 180
ledger_max_consensus_ms = 600
ledger_granularity_ms = 50
tx_cutover_before_close_ms = 95
use_monotonic_idle_timer = true
enforce_resolution_idle_floor = false
allow_subsecond_validation_signing_time = true
";
        // Canonical [consensus] section from docs/ALPHANET.md
        let ini_canonical = format!("{base_port}\n[consensus]\n{alphanet_body}");
        let cfg = ValidatorConfig::from_ini_str(&ini_canonical, Path::new(".")).unwrap();
        let parms = cfg.consensus_parms_override.expect("consensus override");
        assert_eq!(parms.ledger_min_close_ms, 166);
        assert!(!parms.enforce_resolution_idle_floor);
        assert!(parms.allow_subsecond_validation_signing_time);

        // Legacy [consensus_parms] alias
        let ini_alias = format!("{base_port}\n[consensus_parms]\n{alphanet_body}");
        let cfg_alias = ValidatorConfig::from_ini_str(&ini_alias, Path::new(".")).unwrap();
        let parms_alias = cfg_alias
            .consensus_parms_override
            .expect("consensus_parms alias override");
        assert_eq!(parms_alias.ledger_min_close_ms, 166);

        // Both [consensus] and [consensus_parms] must fail fast
        let ini_both = format!(
            "{base_port}\n[consensus]\n{alphanet_body}\n[consensus_parms]\n{alphanet_body}"
        );
        assert!(ValidatorConfig::from_ini_str(&ini_both, Path::new(".")).is_err());

        // Misspelled consensus section must fail fast
        let ini_typo = format!("{base_port}\n[consensus_params]\n{alphanet_body}");
        assert!(ValidatorConfig::from_ini_str(&ini_typo, Path::new(".")).is_err());
    }

    #[test]
    fn duplicate_active_rpc_ws_peer_ports_fail_fast() {
        let dup_rpc = "\
[server]
port_peer
port_rpc_admin_local
port_rpc_public

[port_peer]
port = 51235
ip = 127.0.0.1
protocol = peer

[port_rpc_admin_local]
port = 5005
ip = 127.0.0.1
admin = 127.0.0.1
protocol = http

[port_rpc_public]
port = 5006
ip = 0.0.0.0
protocol = http
";
        assert!(ValidatorConfig::from_ini_str(dup_rpc, Path::new(".")).is_err());

        let dup_ws = "\
[server]
port_peer
port_ws_admin_local
port_ws_public

[port_peer]
port = 51235
ip = 127.0.0.1
protocol = peer

[port_ws_admin_local]
port = 6006
ip = 127.0.0.1
admin = 127.0.0.1
protocol = ws

[port_ws_public]
port = 6007
ip = 0.0.0.0
protocol = ws
";
        assert!(ValidatorConfig::from_ini_str(dup_ws, Path::new(".")).is_err());

        let same_addr_diff_admin = "\
[server]
port_peer
port_rpc_admin_local
port_ws_public

[port_peer]
port = 51235
ip = 127.0.0.1
protocol = peer

[port_rpc_admin_local]
port = 5005
ip = 127.0.0.1
admin = 127.0.0.1
protocol = http

[port_ws_public]
port = 5005
ip = 127.0.0.1
protocol = ws
";
        assert!(ValidatorConfig::from_ini_str(same_addr_diff_admin, Path::new(".")).is_err());

        // Equivalent allowlists in opposite order must be accepted.
        let same_addr_reordered_admin = "\
[server]
port_peer
port_rpc_admin_local
port_ws_admin_local

[port_peer]
port = 51235
ip = 127.0.0.1
protocol = peer

[port_rpc_admin_local]
port = 5005
ip = 127.0.0.1
admin = 127.0.0.1, 10.0.0.2
protocol = http

[port_ws_admin_local]
port = 5005
ip = 127.0.0.1
admin = 10.0.0.2, 127.0.0.1
protocol = ws
";
        let cfg_reordered =
            ValidatorConfig::from_ini_str(same_addr_reordered_admin, Path::new("."))
                .expect("shared listener with reordered equivalent admin allowlists must succeed");
        assert_eq!(cfg_reordered.rpc_addr, cfg_reordered.ws_addr);

        // Equivalent allowlists with duplicates and canonical CIDR forms must be accepted.
        let same_addr_dup_and_cidr_admin = "\
[server]
port_peer
port_rpc_admin_local
port_ws_admin_local

[port_peer]
port = 51235
ip = 127.0.0.1
protocol = peer

[port_rpc_admin_local]
port = 5005
ip = 127.0.0.1
admin = 127.0.0.1, 127.0.0.1, 10.0.0.5/24
protocol = http

[port_ws_admin_local]
port = 5005
ip = 127.0.0.1
admin = 10.0.0.0/24, ::ffff:127.0.0.1/128
protocol = ws
";
        assert!(
            ValidatorConfig::from_ini_str(same_addr_dup_and_cidr_admin, Path::new(".")).is_ok()
        );

        // Genuinely different non-empty allowlists must still be rejected.
        let same_addr_different_nonempty_admin = "\
[server]
port_peer
port_rpc_admin_local
port_ws_admin_local

[port_peer]
port = 51235
ip = 127.0.0.1
protocol = peer

[port_rpc_admin_local]
port = 5005
ip = 127.0.0.1
admin = 127.0.0.1, 10.0.0.2
protocol = http

[port_ws_admin_local]
port = 5005
ip = 127.0.0.1
admin = 127.0.0.1, 10.0.0.3
protocol = ws
";
        assert!(
            ValidatorConfig::from_ini_str(same_addr_different_nonempty_admin, Path::new("."))
                .is_err()
        );
    }

    #[test]
    fn parses_server_domain_and_crawl_sections() {
        let cfg = ValidatorConfig::from_ini_str(
            "[server_domain]\nhub.challenger.sh\n[crawl]\n0\n",
            Path::new("."),
        )
        .unwrap();
        assert_eq!(cfg.server_domain.as_deref(), Some("hub.challenger.sh"));
        assert!(!cfg.crawl_enabled);
        assert!(!cfg.crawl_overlay);
        assert!(!cfg.crawl_server);

        let partial =
            ValidatorConfig::from_ini_str("[crawl]\noverlay=0\nserver=0\nunl=1\n", Path::new("."))
                .unwrap();
        assert!(partial.crawl_enabled);
        assert!(!partial.crawl_overlay);
        assert!(!partial.crawl_server);
        assert!(partial.crawl_unl);

        let no_unl = ValidatorConfig::from_ini_str("[crawl]\nunl=0\n", Path::new(".")).unwrap();
        assert!(no_unl.crawl_enabled);
        assert!(no_unl.crawl_overlay);
        assert!(no_unl.crawl_server);
        assert!(!no_unl.crawl_unl);

        assert!(ValidatorConfig::from_ini_str("[crawl]\ncounts=1\n", Path::new(".")).is_err());
        assert!(ValidatorConfig::from_ini_str("[crawl]\nunknown=1\n", Path::new(".")).is_err());
        for bad_domain in [
            "a.b",
            "localhost",
            "-bad.example.com",
            "bad-.example.com",
            "127.0.0.1",
            "hub.challenger.sh/path",
        ] {
            let ini = format!("[server_domain]\n{bad_domain}\n");
            assert!(
                ValidatorConfig::from_ini_str(&ini, Path::new(".")).is_err(),
                "expected invalid domain `{bad_domain}` to be rejected"
            );
        }
    }

    #[test]
    fn parses_node_seed_deterministically_and_rejects_invalid_without_leaking() {
        let seed_a = Seed::from_passphrase("persistent-hub-node-seed-a");
        let seed_a_b58 = seed_a.to_base58();
        let (expected_pk, _) = seed_a.derive_node_keypair(KeyType::Secp256k1).unwrap();

        let ini = format!("[node_seed]\n{}\n", seed_a_b58.as_str());
        let cfg1 = ValidatorConfig::from_ini_str(&ini, Path::new(".")).unwrap();
        let cfg2 = ValidatorConfig::from_ini_str(&ini, Path::new(".")).unwrap();
        assert_eq!(cfg1.node_public_key, expected_pk);
        assert_eq!(cfg2.node_public_key, expected_pk);
        assert!(cfg1.validator_keys.is_none());

        // [node_seed] takes precedence over [validation_seed] for overlay node identity.
        let val_seed = Seed::from_passphrase("separate-validator-key");
        let (val_pk, _) = val_seed.derive_node_keypair(KeyType::Secp256k1).unwrap();
        let both = format!(
            "[node_seed]\n{}\n[validation_seed]\n{}\n",
            seed_a_b58.as_str(),
            val_seed.to_base58().as_str()
        );
        let cfg_both = ValidatorConfig::from_ini_str(&both, Path::new(".")).unwrap();
        assert_eq!(cfg_both.node_public_key, expected_pk);
        assert_eq!(cfg_both.validator_keys.as_ref().unwrap().public_key, val_pk);
        assert_ne!(cfg_both.node_public_key, val_pk);

        // Reusing the same seed for both [node_seed] and [validation_seed] must be rejected.
        let reused = format!(
            "[node_seed]\n{}\n[validation_seed]\n{}\n",
            seed_a_b58.as_str(),
            seed_a_b58.as_str()
        );
        assert!(ValidatorConfig::from_ini_str(&reused, Path::new(".")).is_err());

        // Invalid seed or content outside a section must be rejected without echoing the secret.
        let secret_typo = "sNotAValidBase58SeedSecret12345";
        let err =
            ValidatorConfig::from_ini_str(&format!("[node_seed]\n{secret_typo}\n"), Path::new("."))
                .unwrap_err()
                .to_string();
        assert!(
            !err.contains(secret_typo),
            "error message must not echo [node_seed]: {err}"
        );
        let stray_err = ValidatorConfig::from_ini_str(secret_typo, Path::new("."))
            .unwrap_err()
            .to_string();
        assert!(
            !stray_err.contains(secret_typo),
            "stray INI line error must not echo secret: {stray_err}"
        );
    }

    #[test]
    fn omitting_node_seed_never_reuses_validator_signing_key() {
        let val_seed = Seed::from_passphrase("validator-without-node-seed");
        let (val_pk, _) = val_seed.derive_node_keypair(KeyType::Secp256k1).unwrap();
        let ini = format!("[validation_seed]\n{}\n", val_seed.to_base58().as_str());
        let cfg1 = ValidatorConfig::from_ini_str(&ini, Path::new(".")).unwrap();
        let cfg2 = ValidatorConfig::from_ini_str(&ini, Path::new(".")).unwrap();
        assert_eq!(cfg1.validator_keys.as_ref().unwrap().public_key, val_pk);
        assert_ne!(
            cfg1.node_public_key, val_pk,
            "omitting [node_seed] must generate an ephemeral overlay identity, never reuse validator signing key"
        );
        assert_ne!(
            cfg1.node_public_key, cfg2.node_public_key,
            "ephemeral overlay identity without [node_seed] must be freshly randomized"
        );
    }
}
