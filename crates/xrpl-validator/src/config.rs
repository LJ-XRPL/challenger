//! CLI argument parser and `rippled`-compatible `xrpld.cfg` INI configuration loader.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, ToSocketAddrs};
use std::path::{Path, PathBuf};

use serde_json::Value;
use xrpl_codec::{deserialize, sf};
use xrpl_crypto::{Hash256, KeyType, NodePrivateKey, NodePublicKey, Seed};
use xrpl_overlay::handshake::decode_base64;
use xrpl_tx_engine::{parse_amendments_cfg, FeeSettings};

use crate::error::ValidatorError;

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
                "--conf" => {
                    let val = iter.next().ok_or_else(|| {
                        ValidatorError::Config("missing path after --conf".to_owned())
                    })?;
                    if val.is_empty() {
                        return Err(ValidatorError::Config(
                            "empty path provided for --conf".to_owned(),
                        ));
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
        "Usage: xrpl-validator [OPTIONS]\n\n\
         Options:\n\
         \x20 --conf <path>     Path to xrpld.cfg\n\
         \x20 -a, --standalone  Run in single-node standalone mode\n\
         \x20 --start           Create a fresh genesis ledger\n\
         \x20 --quorum <N>      Override UNL validation quorum (>= 1)\n\
         \x20 --load            Load persisted ledger database\n\
         \x20 --net             Run in networked mode\n\
         \x20 -q, --quiet       Reduce log verbosity\n\
         \x20 -v, --verbose     Enable debug logging\n\
         \x20 --silent          Suppress console logs\n\
         \x20 --fg              Run in foreground\n\
         \x20 -h, --help        Show this help\n\
         \x20 --version         Show version\n"
    }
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
    /// Protocol tokens (`http`, `https`, `peer`, `ws`, `ws2`).
    pub protocols: Vec<String>,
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
    /// Backend type (`NuDB`, `RocksDB`, etc.).
    pub db_type: String,
    /// Directory path for node objects (`nodes.log`, `nodes.idx`).
    pub path: Option<PathBuf>,
    /// Online deletion retention count.
    pub online_delete: Option<u32>,
    /// Advisory delete toggle.
    pub advisory_delete: bool,
    /// Fast load toggle.
    pub fast_load: bool,
}

impl Default for NodeDbConfig {
    fn default() -> Self {
        Self {
            db_type: "NuDB".to_owned(),
            path: None,
            online_delete: None,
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

/// Complete validated configuration for `ValidatorNode`.
#[derive(Debug, Clone)]
pub struct ValidatorConfig {
    /// HTTP JSON-RPC listen address (`[port_rpc_admin_local]`).
    pub rpc_addr: Option<SocketAddr>,
    /// P2P overlay TCP listen address (`[port_peer]`).
    pub peer_addr: SocketAddr,
    /// Optional WebSocket admin listen address (`[port_ws_admin_local]`).
    pub ws_addr: Option<SocketAddr>,
    /// All parsed `[port_*]` definitions.
    pub ports: Vec<PortConfig>,
    /// `[node_db]` configuration.
    pub node_db: NodeDbConfig,
    /// `[database_path]` directory.
    pub database_path: PathBuf,
    /// Resolved directory where `FileNodeStore` files are persisted.
    pub resolved_node_db_path: PathBuf,
    /// Optional `[debug_logfile]`.
    pub debug_logfile: Option<PathBuf>,
    /// `[ssl_verify]` flag.
    pub ssl_verify: bool,
    /// Optional configured validator keys (`[validation_seed]` or `[validator_token]`).
    pub validator_keys: Option<ValidatorKeysConfig>,
    /// Ephemeral or derived Secp256k1 overlay node identity keypair.
    pub node_public_key: NodePublicKey,
    /// Ephemeral or derived Secp256k1 overlay node private key.
    pub node_private_key: NodePrivateKey,
    /// Trusted UNL public keys from `[validators]`.
    pub validators: Vec<NodePublicKey>,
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
    /// Optional `[rpc_startup]` JSON commands.
    pub rpc_startup: Vec<Value>,
    /// Standalone single-node flag (`--standalone`).
    pub standalone: bool,
    /// Fresh genesis start (`--start`).
    pub start_fresh: bool,
    /// Explicit quorum override (`--quorum <N>`).
    pub quorum_override: Option<usize>,
    /// Consensus idle interval in milliseconds (fast local default: `3_000ms`).
    pub idle_interval_ms: u64,
    /// Whether to enforce `2 * close_time_resolution` idle floor (default `false` for local clusters).
    pub enforce_resolution_idle_floor: bool,
}

impl ValidatorConfig {
    /// Loads and validates `xrpld.cfg` from disk and applies `cli` overrides.
    pub fn from_cli_and_file(cli: &CliArgs) -> Result<Self, ValidatorError> {
        let mut cfg = if let Some(conf_path) = &cli.conf {
            let text = fs::read_to_string(conf_path).map_err(|e| {
                ValidatorError::Config(format!(
                    "failed to read config file `{}`: {e}",
                    conf_path.display()
                ))
            })?;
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

        if cfg.standalone && cfg.validators.is_empty() {
            cfg.validators.push(cfg.node_public_key);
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
            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 51235),
            ws_addr: None,
            ports: Vec::new(),
            node_db: NodeDbConfig::default(),
            database_path: db,
            resolved_node_db_path: nudb,
            debug_logfile: None,
            ssl_verify: false,
            validator_keys: Some(ValidatorKeysConfig {
                public_key: node_public_key,
                private_key: node_private_key.clone(),
                manifest: None,
            }),
            node_public_key,
            node_private_key,
            validators: vec![node_public_key],
            ips: Vec::new(),
            ips_fixed: Vec::new(),
            amendments: Vec::new(),
            veto_amendments: Vec::new(),
            ledger_history: LedgerHistorySetting::default(),
            network_id: None,
            fees: FeeSettings::default(),
            rpc_startup: Vec::new(),
            standalone: true,
            start_fresh: true,
            quorum_override: None,
            idle_interval_ms: 3_000,
            enforce_resolution_idle_floor: false,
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
        let mut peer_addr: Option<SocketAddr> = None;
        let mut ws_addr: Option<SocketAddr> = None;
        let mut ports = Vec::new();
        let mut parsed_port_sections = BTreeSet::new();

        if let Some(server_lines) = sections.get("server") {
            for sec_name in server_lines {
                let sec_lines = sections.get(sec_name).ok_or_else(|| {
                    ValidatorError::Config(format!(
                        "[server] references missing section `[{sec_name}]`"
                    ))
                })?;
                let port_cfg = parse_port_section(sec_name, sec_lines)?;
                assign_port_role(&port_cfg, &mut rpc_addr, &mut peer_addr, &mut ws_addr);
                ports.push(port_cfg);
                parsed_port_sections.insert(sec_name.clone());
            }
        }

        // Also parse any `[port_*]` sections not explicitly listed under `[server]` so
        // invalid port values are always caught fail-fast.
        for (sec_name, sec_lines) in &sections {
            if sec_name.starts_with("port_") && !parsed_port_sections.contains(sec_name) {
                let port_cfg = parse_port_section(sec_name, sec_lines)?;
                assign_port_role(&port_cfg, &mut rpc_addr, &mut peer_addr, &mut ws_addr);
                ports.push(port_cfg);
            }
        }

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

        let (node_public_key, node_private_key) = if let Some(vk) = &validator_keys {
            (vk.public_key, vk.private_key.clone())
        } else {
            Seed::random().derive_node_keypair(KeyType::Secp256k1)?
        };

        let validators = if let Some(lines) = sections.get("validators") {
            parse_validators(lines)?
        } else {
            Vec::new()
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

        Ok(Self {
            rpc_addr,
            peer_addr,
            ws_addr,
            ports,
            node_db,
            database_path,
            resolved_node_db_path,
            debug_logfile,
            ssl_verify,
            validator_keys,
            node_public_key,
            node_private_key,
            validators,
            ips,
            ips_fixed,
            amendments,
            veto_amendments,
            ledger_history,
            network_id,
            fees,
            rpc_startup,
            standalone: false,
            start_fresh: false,
            quorum_override: None,
            idle_interval_ms: 3_000,
            enforce_resolution_idle_floor: false,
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

fn assign_port_role(
    port_cfg: &PortConfig,
    rpc_addr: &mut Option<SocketAddr>,
    peer_addr: &mut Option<SocketAddr>,
    ws_addr: &mut Option<SocketAddr>,
) {
    let has_http = port_cfg
        .protocols
        .iter()
        .any(|p| p.eq_ignore_ascii_case("http") || p.eq_ignore_ascii_case("https"));
    let has_peer = port_cfg
        .protocols
        .iter()
        .any(|p| p.eq_ignore_ascii_case("peer"));
    let has_ws = port_cfg
        .protocols
        .iter()
        .any(|p| p.eq_ignore_ascii_case("ws") || p.eq_ignore_ascii_case("ws2"));

    if has_peer || (port_cfg.name == "port_peer" && !has_http && !has_ws) {
        *peer_addr = Some(port_cfg.socket_addr());
    } else if has_http || (port_cfg.name.contains("rpc") && !has_ws) {
        *rpc_addr = Some(port_cfg.socket_addr());
    } else if has_ws || port_cfg.name.contains("ws") {
        *ws_addr = Some(port_cfg.socket_addr());
    }
}

fn parse_ini_sections(contents: &str) -> Result<BTreeMap<String, Vec<String>>, ValidatorError> {
    let normalized = contents.replace("\r\n", "\n").replace('\r', "\n");
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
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
                    "line {}: malformed section header `{line}`",
                    idx + 1
                )));
            }
            current_section = Some(sec.to_owned());
            map.entry(sec.to_owned()).or_default();
        } else if let Some(sec) = &current_section {
            map.entry(sec.clone()).or_default().push(line.to_owned());
        } else {
            return Err(ValidatorError::Config(format!(
                "line {}: content outside any [section]: `{line}`",
                idx + 1
            )));
        }
    }

    Ok(map)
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

fn parse_port_section(name: &str, lines: &[String]) -> Result<PortConfig, ValidatorError> {
    let mut ip = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let mut port: Option<u16> = None;
    let mut admin = Vec::new();
    let mut protocols = Vec::new();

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
    let b64_joined: String = lines.iter().map(|s| s.trim()).collect();
    let decoded = decode_base64(&b64_joined)
        .map_err(|e| ValidatorError::Config(format!("invalid [validator_token] base64: {e}")))?;
    let json_val: Value = serde_json::from_slice(&decoded)
        .map_err(|e| ValidatorError::Config(format!("invalid [validator_token] JSON: {e}")))?;
    let obj = json_val.as_object().ok_or_else(|| {
        ValidatorError::Config("[validator_token] JSON must be an object".to_owned())
    })?;

    let sk_hex = obj
        .get("validation_secret_key")
        .and_then(Value::as_str)
        .ok_or_else(|| {
            ValidatorError::Config(
                "[validator_token] missing string `validation_secret_key`".to_owned(),
            )
        })?;
    let sk_bytes = hex::decode(sk_hex.trim()).map_err(|e| {
        ValidatorError::Config(format!(
            "[validator_token] invalid hex validation_secret_key: {e}"
        ))
    })?;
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
        let cfg_path = Path::new("/home/luke/xrpl-local/xrpld.cfg");
        if !cfg_path.exists() {
            return;
        }
        let text = fs::read_to_string(cfg_path).unwrap();
        let cfg = ValidatorConfig::from_ini_str(&text, Path::new("/home/luke/xrpl-local")).unwrap();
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
            "[server]\nport_rpc_admin_local\n[port_rpc_admin_local]\nport = 5005\nip = 127.0.0.1\nprotocol = http\n[validation_seed]\n{seed}\n[validator_token]\neyJ2YWxpZGF0aW9uX3NlY3JldF9rZXkiOiAiMDAwMCIsICJtYW5pZmVzdCI6ICJBQUFBIn0=\n"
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
    }
}
