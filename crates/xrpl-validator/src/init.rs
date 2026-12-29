//! One-click validator & local TLS cluster initialization (`xrpl-validator init`).

use std::fmt::Write as _;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::OnceLock;

use xrpl_crypto::{Hash256, KeyType, NodePublicKey, Seed};
use xrpl_overlay::TransportMode;
use xrpl_tx_engine::AMENDMENTS_96;

use crate::config::InitArgs;
use crate::error::ValidatorError;

/// Environment variable that overrides the host shown in operator dashboard URLs.
pub const DASHBOARD_HOST_ENV: &str = "XRPL_DASHBOARD_HOST";

/// Host shown in operator dashboard URLs.
///
/// Resolution order: the [`DASHBOARD_HOST_ENV`] environment variable if set and non-empty,
/// otherwise `127.0.0.1`. This only affects printed URLs; it never changes which address
/// the server binds.
#[must_use]
pub fn dashboard_host() -> String {
    static HOST: OnceLock<String> = OnceLock::new();
    HOST.get_or_init(|| {
        std::env::var(DASHBOARD_HOST_ENV)
            .ok()
            .map(|h| h.trim().to_owned())
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "127.0.0.1".to_owned())
    })
    .clone()
}

/// Metadata for one initialized validator directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitNodeInfo {
    /// Zero-based node index (`0` for single node, `0..cluster` for cluster).
    pub index: usize,
    /// Node root directory containing `xrpld.cfg` and `db/nudb`.
    pub dir: PathBuf,
    /// Path to generated `xrpld.cfg`.
    pub config_path: PathBuf,
    /// Generated Secp256k1 validator `n9...` public key.
    pub public_key: NodePublicKey,
    /// Bound RPC/Dashboard socket address.
    pub rpc_addr: SocketAddr,
    /// Bound P2P overlay socket address.
    pub peer_addr: SocketAddr,
    /// Operator dashboard URL at the configured bind address.
    pub dashboard_url: String,
}

/// Summary returned by [`run_init`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitSummary {
    /// Root output directory.
    pub root_dir: PathBuf,
    /// Number of nodes initialized.
    pub cluster_size: usize,
    /// Configured P2P transport mode.
    pub peer_tls: TransportMode,
    /// Initialized node descriptors.
    pub nodes: Vec<InitNodeInfo>,
}

/// Generates validator keypair(s), `db/nudb` data directories, and ready-to-run `xrpld.cfg`
/// configuration file(s) with TLS and all 96 mainnet amendments.
pub fn run_init(args: &InitArgs) -> Result<InitSummary, ValidatorError> {
    if let Some(topo) = args.topology.as_deref() {
        return match topo {
            "shielded-validator" => init_shielded_validator_topology(args),
            other => Err(ValidatorError::Config(format!(
                "unknown --topology `{other}` (supported: shielded-validator)"
            ))),
        };
    }
    if args.cluster == 0 {
        return Err(ValidatorError::Config("--cluster must be >= 1".to_owned()));
    }
    if args.rpc_ip.is_unspecified() {
        return Err(ValidatorError::Config(
            "--rpc-ip must name a specific bind address".to_owned(),
        ));
    }

    let count_u16 = u16::try_from(args.cluster - 1).map_err(|_| {
        ValidatorError::Config(format!("--cluster {} exceeds u16 port range", args.cluster))
    })?;
    let max_rpc = args
        .rpc_port
        .checked_add(count_u16)
        .ok_or_else(|| ValidatorError::Config("--rpc-port + cluster overflows u16".to_owned()))?;
    let max_peer = args
        .peer_port
        .checked_add(count_u16)
        .ok_or_else(|| ValidatorError::Config("--peer-port + cluster overflows u16".to_owned()))?;

    let rpc_range = args.rpc_port..=max_rpc;
    for port in args.peer_port..=max_peer {
        if rpc_range.contains(&port) {
            return Err(ValidatorError::Config(format!(
                "RPC port range {}..={max_rpc} overlaps peer port range {}..={max_peer}",
                args.rpc_port, args.peer_port
            )));
        }
    }

    let node_dirs: Vec<PathBuf> = if args.cluster == 1 {
        vec![args.dir.clone()]
    } else {
        (0..args.cluster)
            .map(|i| args.dir.join(format!("node{i}")))
            .collect()
    };

    if !args.force {
        for dir in &node_dirs {
            let cfg_path = dir.join("xrpld.cfg");
            if cfg_path.exists() {
                return Err(ValidatorError::Config(format!(
                    "config already exists at `{}`; pass --force to overwrite",
                    cfg_path.display()
                )));
            }
        }
    }

    let mut seeds = Vec::with_capacity(args.cluster);
    let mut pubkeys = Vec::with_capacity(args.cluster);
    for _ in 0..args.cluster {
        let seed = Seed::random();
        let (pk, _) = seed.derive_node_keypair(KeyType::Secp256k1)?;
        seeds.push(seed.to_base58());
        pubkeys.push(pk);
    }

    let peer_connect_ip = if args.peer_ip.is_unspecified() {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    } else {
        args.peer_ip
    };

    let mut nodes = Vec::with_capacity(args.cluster);
    for (i, node_dir) in node_dirs.iter().enumerate() {
        let nudb_dir = node_dir.join("db").join("nudb");
        fs::create_dir_all(&nudb_dir)?;

        let rpc_port = args.rpc_port + i as u16;
        let peer_port = args.peer_port + i as u16;
        let rpc_addr = SocketAddr::new(args.rpc_ip, rpc_port);
        let peer_addr = SocketAddr::new(args.peer_ip, peer_port);

        let mut fixed_peers = Vec::new();
        if args.cluster > 1 {
            for j in 0..args.cluster {
                if j != i {
                    fixed_peers.push(SocketAddr::new(peer_connect_ip, args.peer_port + j as u16));
                }
            }
        }

        let cfg_text = render_xrpld_cfg(
            rpc_addr,
            peer_addr,
            args.peer_tls,
            &seeds[i],
            &pubkeys,
            &fixed_peers,
            args.standalone,
        );
        let config_path = node_dir.join("xrpld.cfg");
        write_owner_only(&config_path, cfg_text.as_bytes())?;

        nodes.push(InitNodeInfo {
            index: i,
            dir: node_dir.clone(),
            config_path,
            public_key: pubkeys[i],
            rpc_addr,
            peer_addr,
            dashboard_url: format!("http://{rpc_addr}/dashboard"),
        });
    }

    Ok(InitSummary {
        root_dir: args.dir.clone(),
        cluster_size: args.cluster,
        peer_tls: args.peer_tls,
        nodes,
    })
}

fn render_xrpld_cfg(
    rpc_addr: SocketAddr,
    peer_addr: SocketAddr,
    peer_tls: TransportMode,
    seed_b58: &str,
    validators: &[NodePublicKey],
    ips_fixed: &[SocketAddr],
    standalone: bool,
) -> String {
    let mut out = String::with_capacity(8192);
    let _ = writeln!(
        out,
        "# Generated by xrpl-validator init (standalone={standalone})"
    );
    let _ = writeln!(out, "[server]");
    let _ = writeln!(out, "port_rpc_admin_local");
    let _ = writeln!(out, "port_peer");
    let _ = writeln!(out);
    let _ = writeln!(out, "[port_rpc_admin_local]");
    let _ = writeln!(out, "port = {}", rpc_addr.port());
    let _ = writeln!(out, "ip = {}", rpc_addr.ip());
    let admin_ip = if rpc_addr.is_ipv4() {
        "127.0.0.1"
    } else {
        "::1"
    };
    let _ = writeln!(out, "admin = {admin_ip}");
    let _ = writeln!(out, "protocol = http");
    let _ = writeln!(out);
    let _ = writeln!(out, "[port_peer]");
    let _ = writeln!(out, "port = {}", peer_addr.port());
    let _ = writeln!(out, "ip = {}", peer_addr.ip());
    let _ = writeln!(out, "protocol = peer");
    let _ = writeln!(out, "tls = {peer_tls}");
    let _ = writeln!(out);
    let _ = writeln!(out, "[peer_tls]");
    let _ = writeln!(out, "{peer_tls}");
    let _ = writeln!(out);
    let _ = writeln!(out, "[node_db]");
    let _ = writeln!(out, "type=bonneville");
    let _ = writeln!(out, "path=db/nudb");
    let _ = writeln!(out, "online_delete=512");
    let _ = writeln!(out, "advisory_delete=0");
    let _ = writeln!(out);
    let _ = writeln!(out, "[database_path]");
    let _ = writeln!(out, "db");
    let _ = writeln!(out);
    let _ = writeln!(out, "[debug_logfile]");
    let _ = writeln!(out, "debug.log");
    let _ = writeln!(out);
    let _ = writeln!(out, "[ssl_verify]");
    let _ = writeln!(out, "0");
    let _ = writeln!(out);
    let _ = writeln!(out, "[validation_seed]");
    let _ = writeln!(out, "{seed_b58}");
    let _ = writeln!(out);
    let _ = writeln!(out, "[validators]");
    for pk in validators {
        let _ = writeln!(out, "{}", pk.to_base58());
    }
    if !ips_fixed.is_empty() {
        let _ = writeln!(out);
        let _ = writeln!(out, "[ips_fixed]");
        for addr in ips_fixed {
            let _ = writeln!(out, "{} {}", addr.ip(), addr.port());
        }
    }
    let _ = writeln!(out);
    let _ = writeln!(out, "[amendments]");
    for info in &AMENDMENTS_96 {
        let _ = writeln!(out, "{} {}", info.id, info.name);
    }
    out
}

/// Environment variable supplying the trusted `[bootstrap_ledger]` hash (recent validated
/// Mainnet 64-hex ledger hash) required by `init --topology shielded-validator`.
pub const BOOTSTRAP_LEDGER_ENV: &str = "XRPL_BOOTSTRAP_LEDGER";

const MAINNET_VL_SITE: &str = "https://vl.ripple.com";
const MAINNET_VL_KEY: &str = "ED2677ABFFD1B33AC6FBC3062B71F1E8397C1505E1C42C64D11AD1B28FF73F4734";

fn resolve_shielded_bootstrap_ledger(
    bootstrap_ledger: Option<&str>,
) -> Result<String, ValidatorError> {
    let raw = match bootstrap_ledger {
        Some(value) => value.trim().to_owned(),
        None => std::env::var(BOOTSTRAP_LEDGER_ENV)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                ValidatorError::Config(format!(
                    "{BOOTSTRAP_LEDGER_ENV} is required for `--topology shielded-validator`: \
                     set it to a recent validated 64-hex XRPL Mainnet ledger hash"
                ))
            })?,
    };
    if raw.is_empty() {
        return Err(ValidatorError::Config(format!(
            "invalid {BOOTSTRAP_LEDGER_ENV} `` (expected non-zero 64-hex ledger hash)"
        )));
    }
    let parsed = raw
        .parse::<Hash256>()
        .ok()
        .filter(|h| !h.is_zero())
        .ok_or_else(|| {
            ValidatorError::Config(format!(
                "invalid {BOOTSTRAP_LEDGER_ENV} `{raw}` (expected non-zero 64-hex ledger hash)"
            ))
        })?;
    Ok(hex::encode_upper(parsed.as_bytes()))
}

/// Generates a production 3-node shielded-validator topology:
/// `hub-1` (public stock), `hub-2` (public stock), and `validator-private` (`[peer_private] 1`,
/// peering ONLY with `hub-1` and `hub-2`), plus `docker-compose.yml` and `ufw-hardening.sh`.
fn init_shielded_validator_topology(args: &InitArgs) -> Result<InitSummary, ValidatorError> {
    init_shielded_validator_with_bootstrap(args, None)
}

/// Generates the 3-node shielded-validator topology using an explicit `bootstrap_ledger` hash
/// when `Some`, or falling back to [`BOOTSTRAP_LEDGER_ENV`] when `None`.
pub(crate) fn init_shielded_validator_with_bootstrap(
    args: &InitArgs,
    bootstrap_ledger: Option<&str>,
) -> Result<InitSummary, ValidatorError> {
    let bootstrap_ledger = resolve_shielded_bootstrap_ledger(bootstrap_ledger)?;
    let roles = [
        (
            "hub-1",
            false,
            51235u16,
            5005u16,
            "172.30.2.2",
            "172.30.2.1",
        ),
        ("hub-2", false, 51236, 5006, "172.30.2.3", "172.30.2.1"),
        (
            "validator-private",
            true,
            51237,
            5007,
            "172.30.1.2",
            "172.30.1.1",
        ),
    ];
    let mut nodes = Vec::with_capacity(3);
    let mut fixed_validator_peers = Vec::new();
    let mut hub_keys = Vec::new();

    for (idx, &(name, is_validator, peer_port, rpc_port, rpc_bind_ip, admin_gateway)) in
        roles.iter().enumerate()
    {
        let dir = args.dir.join(name);
        let cfg_path = dir.join("xrpld.cfg");
        if !args.force && cfg_path.exists() {
            return Err(ValidatorError::Config(format!(
                "config already exists at `{}`; pass --force to overwrite",
                cfg_path.display()
            )));
        }
        fs::create_dir_all(dir.join("db/bonneville"))?;
        let seed = Seed::random();
        let (pub_key, _) = seed.derive_node_keypair(KeyType::Secp256k1)?;
        let seed_b58 = seed.to_base58();

        let mut cfg = String::new();
        let _ = writeln!(cfg, "# Challenger shielded-validator topology — {name}");
        let _ = writeln!(cfg, "[server]\nport_rpc_admin_local\nport_peer\n");
        let _ = writeln!(
            cfg,
            "[port_rpc_admin_local]\nport = {rpc_port}\nip = {rpc_bind_ip}\nadmin = 127.0.0.1, {admin_gateway}\nprotocol = http\n"
        );
        let bind_ip = "0.0.0.0";
        let _ = writeln!(
            cfg,
            "[port_peer]\nport = {peer_port}\nip = {bind_ip}\nprotocol = peer\n"
        );
        let _ = writeln!(
            cfg,
            "[node_db]\ntype=bonneville\npath=/data/db/bonneville\n"
        );
        let _ = writeln!(cfg, "[database_path]\n/data/db\n");
        let _ = writeln!(cfg, "[network_id]\n0\n");
        let _ = writeln!(cfg, "[bootstrap_ledger]\n{bootstrap_ledger}\n");
        let _ = writeln!(cfg, "[validator_list_sites]\n{MAINNET_VL_SITE}\n");
        let _ = writeln!(cfg, "[validator_list_keys]\n{MAINNET_VL_KEY}\n");
        let _ = writeln!(cfg, "[peer_tls]\ntls\n");
        if is_validator {
            let _ = writeln!(cfg, "[peer_private]\n1\n");
            let _ = writeln!(cfg, "[validation_seed]\n{}\n", seed_b58.as_str());
            let _ = writeln!(cfg, "[ips_fixed]\nhub-1 51235\nhub-2 51236\n");
        } else {
            let _ = writeln!(cfg, "[crawl]\n0\n");
            let _ = writeln!(cfg, "[ips]\nr.ripple.com 51235\ns1.ripple.com 51235\n");
            let _ = writeln!(cfg, "[ips_fixed]\nvalidator-private 51237\n");
            fixed_validator_peers.push(format!("{name} {peer_port}"));
            hub_keys.push(pub_key.to_base58());
        }
        let _ = writeln!(cfg, "[amendments]");
        for a in AMENDMENTS_96 {
            let _ = writeln!(cfg, "{} {}", hex::encode_upper(a.id.as_bytes()), a.name);
        }
        if is_validator {
            write_owner_only(&cfg_path, cfg.as_bytes())?;
        } else {
            fs::write(&cfg_path, cfg)?;
        }

        nodes.push(InitNodeInfo {
            index: idx,
            dir,
            config_path: cfg_path,
            public_key: pub_key,
            rpc_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), rpc_port),
            peer_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), peer_port),
            dashboard_url: format!("http://127.0.0.1:{rpc_port}/dashboard"),
        });
    }

    let compose = r#"# Before first start, align host data directory ownership for UID 65532:
#   sudo chown -R 65532:65532 hub-1 hub-2 validator-private && sudo chmod 600 validator-private/xrpld.cfg
# Access host-only admin RPC directly on the internal bridge IPs (no published RPC ports):
#   hub-1: http://172.30.2.2:5005  hub-2: http://172.30.2.3:5006  validator-private: http://172.30.1.2:5007
services:
  hub-1:
    image: ghcr.io/lj-xrpl/challenger:v0.1.9
    user: "65532:65532"
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    mem_limit: 4g
    pids_limit: 512
    tmpfs: ["/tmp:rw,noexec,nosuid,size=64m"]
    logging:
      driver: json-file
      options:
        max-size: "50m"
        max-file: "3"
    command: ["--conf", "/data/xrpld.cfg", "--net"]
    ports:
      - "51235:51235"
    volumes:
      - ./hub-1:/data
    networks:
      public_net:
      validator_internal:
      hub_admin:
        ipv4_address: 172.30.2.2
    restart: unless-stopped

  hub-2:
    image: ghcr.io/lj-xrpl/challenger:v0.1.9
    user: "65532:65532"
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    mem_limit: 4g
    pids_limit: 512
    tmpfs: ["/tmp:rw,noexec,nosuid,size=64m"]
    logging:
      driver: json-file
      options:
        max-size: "50m"
        max-file: "3"
    command: ["--conf", "/data/xrpld.cfg", "--net"]
    ports:
      - "51236:51236"
    volumes:
      - ./hub-2:/data
    networks:
      public_net:
      validator_internal:
      hub_admin:
        ipv4_address: 172.30.2.3
    restart: unless-stopped

  validator-private:
    image: ghcr.io/lj-xrpl/challenger:v0.1.9
    user: "65532:65532"
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    mem_limit: 4g
    pids_limit: 512
    tmpfs: ["/tmp:rw,noexec,nosuid,size=64m"]
    logging:
      driver: json-file
      options:
        max-size: "50m"
        max-file: "3"
    command: ["--conf", "/data/xrpld.cfg", "--net"]
    volumes:
      - ./validator-private:/data
    networks:
      validator_internal:
      validator_admin:
        ipv4_address: 172.30.1.2
    restart: unless-stopped

networks:
  public_net:
  validator_internal:
    internal: true
  validator_admin:
    driver: bridge
    internal: true
    ipam:
      config:
        - subnet: 172.30.1.0/29
          gateway: 172.30.1.1
  hub_admin:
    driver: bridge
    internal: true
    ipam:
      config:
        - subnet: 172.30.2.0/29
          gateway: 172.30.2.1
"#;
    fs::write(args.dir.join("docker-compose.yml"), compose)?;

    let ufw = r#"#!/usr/bin/env bash
set -euo pipefail
# Shielded XRPL validator firewall rules: expose ONLY hub P2P ports publicly.
ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp comment 'SSH'
ufw allow 51235/tcp comment 'Challenger hub-1 P2P'
ufw allow 51236/tcp comment 'Challenger hub-2 P2P'
# Validator P2P (51237) and RPC/Dashboard (5005-5007) stay loopback / internal-only.
ufw --force enable
ufw status verbose
"#;
    fs::write(args.dir.join("ufw-hardening.sh"), ufw)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(
            args.dir.join("ufw-hardening.sh"),
            fs::Permissions::from_mode(0o755),
        );
    }

    Ok(InitSummary {
        root_dir: args.dir.clone(),
        cluster_size: nodes.len(),
        peer_tls: TransportMode::Tls,
        nodes,
    })
}

/// Writes sensitive config files (containing `[validation_seed]`) with owner-only `0600`
/// permissions on Unix so validator seeds are never created world-readable (`0644`).
fn write_owner_only(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        let mut f = fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)?;
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
        f.write_all(data)?;
        f.flush()
    }
    #[cfg(not(unix))]
    {
        fs::write(path, data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{CliCommand, ValidatorConfig};

    const TEST_BOOTSTRAP_LEDGER: &str =
        "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF";

    fn temp_dir(name: &str) -> PathBuf {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/validator_unit_tmp")
            .join(format!(
                "{}_{}_{}",
                name,
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn init_single_node_generates_valid_tls_96_amendment_cfg_and_guards_overwrite() {
        let dir = temp_dir("init_single");
        let cmd = CliCommand::parse_from([
            "init",
            "--dir",
            dir.to_str().unwrap(),
            "--rpc-port",
            "5505",
            "--peer-port",
            "52235",
        ])
        .unwrap();
        let CliCommand::Init(args) = cmd else {
            panic!("expected Init");
        };

        let summary = run_init(&args).unwrap();
        assert_eq!(summary.cluster_size, 1);
        assert_eq!(summary.peer_tls, TransportMode::Tls);
        assert_eq!(summary.nodes.len(), 1);
        assert!(summary.nodes[0].dir.join("db").join("nudb").is_dir());
        assert_eq!(
            summary.nodes[0].dashboard_url,
            "http://127.0.0.1:5505/dashboard"
        );

        let raw = fs::read_to_string(&summary.nodes[0].config_path).unwrap();
        let cfg = ValidatorConfig::from_ini_str(&raw, &summary.nodes[0].dir).unwrap();
        assert_eq!(cfg.rpc_addr, Some("127.0.0.1:5505".parse().unwrap()));
        assert_eq!(cfg.rpc_admin, ["127.0.0.1"]);
        assert_eq!(cfg.peer_addr, "127.0.0.1:52235".parse().unwrap());
        assert_eq!(cfg.peer_transport, TransportMode::Tls);
        assert_eq!(cfg.amendments.len(), 96);
        assert_eq!(cfg.validators, vec![summary.nodes[0].public_key]);
        assert!(cfg.validator_keys.is_some());

        // Refuses overwrite without --force
        assert!(run_init(&args).is_err());

        // Overwrites cleanly with --force
        let mut force_args = args;
        force_args.force = true;
        let summary2 = run_init(&force_args).unwrap();
        assert_ne!(summary2.nodes[0].public_key, summary.nodes[0].public_key);

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn init_cluster_5_builds_full_tls_mesh_and_unl() {
        let dir = temp_dir("init_cluster5");
        let cmd = CliCommand::parse_from([
            "--init",
            dir.to_str().unwrap(),
            "--cluster",
            "5",
            "--rpc-port",
            "15000",
            "--peer-port",
            "15100",
        ])
        .unwrap();
        let CliCommand::Init(args) = cmd else {
            panic!("expected Init");
        };

        let summary = run_init(&args).unwrap();
        assert_eq!(summary.cluster_size, 5);
        assert_eq!(summary.nodes.len(), 5);

        let all_keys: Vec<NodePublicKey> = summary.nodes.iter().map(|n| n.public_key).collect();
        let unique_keys: std::collections::HashSet<_> = all_keys.iter().copied().collect();
        assert_eq!(unique_keys.len(), 5);

        for (i, node) in summary.nodes.iter().enumerate() {
            let raw = fs::read_to_string(&node.config_path).unwrap();
            let cfg = ValidatorConfig::from_ini_str(&raw, &node.dir).unwrap();
            assert_eq!(
                cfg.rpc_addr,
                Some(format!("127.0.0.1:{}", 15000 + i).parse().unwrap())
            );
            assert_eq!(
                cfg.peer_addr,
                format!("127.0.0.1:{}", 15100 + i).parse().unwrap()
            );
            assert_eq!(cfg.peer_transport, TransportMode::Tls);
            assert_eq!(cfg.validators, all_keys);
            assert_eq!(cfg.ips_fixed.len(), 4);
            assert!(!cfg.ips_fixed.contains(&cfg.peer_addr));
            assert_eq!(cfg.amendments.len(), 96);
            assert_eq!(
                node.dashboard_url,
                format!("http://127.0.0.1:{}/dashboard", 15000 + i)
            );
        }

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn init_invariants_valid_keys_loopback_defaults_and_owner_only_secret_permissions() {
        // 1) Default single-node init: valid non-empty keys, loopback-safe binds, 0600 permissions.
        let dir_single = temp_dir("init_inv_single");
        let cmd = CliCommand::parse_from(["init", "--dir", dir_single.to_str().unwrap()]).unwrap();
        let CliCommand::Init(args) = cmd else {
            panic!("expected Init");
        };
        let summary = run_init(&args).unwrap();
        assert_eq!(summary.nodes.len(), 1);
        let node = &summary.nodes[0];

        let pk_b58 = node.public_key.to_base58();
        assert!(!pk_b58.is_empty());
        assert!(
            pk_b58.starts_with('n'),
            "validator node public key must use XRPL node-key base58 prefix: {pk_b58}"
        );
        assert!(
            node.rpc_addr.ip().is_loopback(),
            "default RPC bind address must be loopback-safe: {}",
            node.rpc_addr
        );
        assert!(
            node.peer_addr.ip().is_loopback(),
            "default peer bind address must be loopback-safe: {}",
            node.peer_addr
        );

        let raw = fs::read_to_string(&node.config_path).unwrap();
        let cfg = ValidatorConfig::from_ini_str(&raw, &node.dir).unwrap();
        let parsed_keys = cfg
            .validator_keys
            .expect("generated config must contain valid non-empty validator keypair");
        assert_eq!(parsed_keys.public_key, node.public_key);
        assert!(cfg.rpc_addr.unwrap().ip().is_loopback());
        assert!(cfg
            .rpc_admin
            .iter()
            .all(|ip| ip == "127.0.0.1" || ip == "::1"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(&node.config_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode, 0o600,
                "config containing [validation_seed] must have 0600 permissions, got {mode:04o}"
            );
        }

        // Unspecified RPC bind address (0.0.0.0) must be rejected.
        let mut bad_args = args;
        bad_args.rpc_ip = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        bad_args.force = true;
        assert!(run_init(&bad_args).is_err());

        let _ = fs::remove_dir_all(dir_single);

        // 2) Shielded-validator topology: validator-private config must have 0600 permissions
        //    and all generated node keys must be distinct and valid.
        let dir_shielded = temp_dir("init_inv_shielded");
        let cmd_s = CliCommand::parse_from([
            "init",
            "--dir",
            dir_shielded.to_str().unwrap(),
            "--topology",
            "shielded-validator",
        ])
        .unwrap();
        let CliCommand::Init(args_s) = cmd_s else {
            panic!("expected Init");
        };
        let summary_s =
            init_shielded_validator_with_bootstrap(&args_s, Some(TEST_BOOTSTRAP_LEDGER)).unwrap();
        assert_eq!(summary_s.nodes.len(), 3);
        let keys: std::collections::HashSet<_> =
            summary_s.nodes.iter().map(|n| n.public_key).collect();
        assert_eq!(keys.len(), 3);
        for n in &summary_s.nodes {
            assert!(n.rpc_addr.ip().is_loopback());
            assert!(n.public_key.to_base58().starts_with('n'));
        }

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let val_node = &summary_s.nodes[2];
            assert!(val_node.dir.ends_with("validator-private"));
            let mode = fs::metadata(&val_node.config_path)
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(
                mode, 0o600,
                "shielded validator-private config must have 0600 permissions, got {mode:04o}"
            );
        }

        let _ = fs::remove_dir_all(dir_shielded);
    }

    #[test]
    fn shielded_validator_compose_is_hardened_pinned_and_binds_container_rpc() {
        let dir = temp_dir("init_shielded_hardened");
        let cmd = CliCommand::parse_from([
            "init",
            "--dir",
            dir.to_str().unwrap(),
            "--topology",
            "shielded-validator",
        ])
        .unwrap();
        let CliCommand::Init(args) = cmd else {
            panic!("expected Init");
        };
        let summary =
            init_shielded_validator_with_bootstrap(&args, Some(TEST_BOOTSTRAP_LEDGER)).unwrap();
        let compose = fs::read_to_string(dir.join("docker-compose.yml")).unwrap();

        assert!(!compose.contains(":latest"));
        assert_eq!(
            compose
                .matches("image: ghcr.io/lj-xrpl/challenger:v0.1.9")
                .count(),
            3
        );
        for directive in [
            r#"user: "65532:65532""#,
            "read_only: true",
            "cap_drop: [ALL]",
            "security_opt: [no-new-privileges:true]",
            "mem_limit: 4g",
            "pids_limit: 512",
            r#"tmpfs: ["/tmp:rw,noexec,nosuid,size=64m"]"#,
            "driver: json-file",
            r#"max-size: "50m""#,
            r#"max-file: "3""#,
        ] {
            assert_eq!(
                compose.matches(directive).count(),
                3,
                "expected 3 occurrences of `{directive}` in docker-compose.yml"
            );
        }
        assert!(
            !compose.contains("tmpfs: [/tmp]"),
            "bare executable/unbounded tmpfs: [/tmp] must not be emitted"
        );

        // Dedicated admin bridge subnets isolate validator-private RPC from hubs and validator_internal.
        for snippet in [
            "validator_admin:",
            "subnet: 172.30.1.0/29",
            "gateway: 172.30.1.1",
            "ipv4_address: 172.30.1.2",
            "hub_admin:",
            "subnet: 172.30.2.0/29",
            "gateway: 172.30.2.1",
            "ipv4_address: 172.30.2.2",
            "ipv4_address: 172.30.2.3",
        ] {
            assert!(
                compose.contains(snippet),
                "expected `{snippet}` in docker-compose.yml"
            );
        }
        // Only validator-private attaches to validator_admin (1 service ref + 1 network definition).
        assert_eq!(compose.matches("validator_admin:").count(), 2);
        // Only hub-1 and hub-2 attach to hub_admin (2 service refs + 1 network definition).
        assert_eq!(compose.matches("hub_admin:").count(), 3);
        // validator_internal, validator_admin, and hub_admin must all be internal: true,
        // and admin RPC ports must not be published via Docker `ports:` (host accesses bridge IPs directly).
        assert_eq!(compose.matches("internal: true").count(), 3);
        assert_eq!(compose.matches("ports:").count(), 2);
        for forbidden in [
            "127.0.0.1:5005:5005",
            "127.0.0.1:5006:5006",
            "127.0.0.1:5007:5007",
        ] {
            assert!(
                !compose.contains(forbidden),
                "admin RPC port `{forbidden}` must not be published in docker-compose.yml"
            );
        }

        let expected_rpc = [
            (5005u16, "172.30.2.2", "172.30.2.1"),
            (5006, "172.30.2.3", "172.30.2.1"),
            (5007, "172.30.1.2", "172.30.1.1"),
        ];
        for (node, (port, bind_ip, gateway)) in summary.nodes.iter().zip(expected_rpc) {
            let cfg = fs::read_to_string(&node.config_path).unwrap();
            let expected_block = format!(
                "[port_rpc_admin_local]\nport = {port}\nip = {bind_ip}\nadmin = 127.0.0.1, {gateway}\nprotocol = http\n"
            );
            assert!(
                cfg.contains(&expected_block),
                "unexpected [port_rpc_admin_local] in {}: {cfg}",
                node.config_path.display()
            );
            assert!(
                !cfg.contains(&format!(
                    "[port_rpc_admin_local]\nport = {port}\nip = 0.0.0.0"
                )),
                "RPC must not bind to 0.0.0.0 in {}",
                node.config_path.display()
            );
        }

        // Hub configs must disable public /crawl so validator-private is never leaked,
        // and validator-private must use an ephemeral overlay identity distinct from its
        // validator signing key while maintaining a P2P UNL relay path via hub-1/hub-2.
        let remap = |node_dir: &std::path::Path, cfg_path: &std::path::Path| -> String {
            fs::read_to_string(cfg_path)
                .unwrap()
                .replace("/data", node_dir.to_str().unwrap())
                .replace("validator-private ", "127.0.0.1 ")
                .replace("hub-1 ", "127.0.0.1 ")
                .replace("hub-2 ", "127.0.0.1 ")
                .replace("r.ripple.com ", "127.0.0.1 ")
                .replace("s1.ripple.com ", "127.0.0.1 ")
        };
        for hub in &summary.nodes[..2] {
            let parsed =
                ValidatorConfig::from_ini_str(&remap(&hub.dir, &hub.config_path), &hub.dir)
                    .unwrap();
            assert!(
                !parsed.crawl_overlay && !parsed.crawl_enabled,
                "hub {} must disable public /crawl overlay disclosure",
                hub.dir.display()
            );
        }
        let val_node = &summary.nodes[2];
        let val_raw = fs::read_to_string(&val_node.config_path).unwrap();
        let val_cfg = ValidatorConfig::from_ini_str(
            &remap(&val_node.dir, &val_node.config_path),
            &val_node.dir,
        )
        .unwrap();
        assert_ne!(
            val_cfg.node_public_key,
            val_cfg.validator_keys.as_ref().unwrap().public_key,
            "validator-private must never reuse its validator signing key as P2P overlay identity"
        );
        assert!(
            val_raw.contains("hub-1 51235") && val_raw.contains("hub-2 51236"),
            "internal-only validator-private must peer with public hubs for TMValidatorListCollection UNL relay"
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn shielded_validator_cold_start_and_restart_preserve_state() {
        use crate::ledger_store::LedgerManager;

        let dir = temp_dir("init_shielded_cold_start");
        let cmd = CliCommand::parse_from([
            "init",
            "--dir",
            dir.to_str().unwrap(),
            "--topology",
            "shielded-validator",
        ])
        .unwrap();
        let CliCommand::Init(args) = cmd else {
            panic!("expected Init");
        };
        let summary =
            init_shielded_validator_with_bootstrap(&args, Some(TEST_BOOTSTRAP_LEDGER)).unwrap();

        let remap_for_host = |node_dir: &std::path::Path, cfg_path: &std::path::Path| -> String {
            fs::read_to_string(cfg_path)
                .unwrap()
                .replace("/data", node_dir.to_str().unwrap())
                .replace("validator-private ", "127.0.0.1 ")
                .replace("hub-1 ", "127.0.0.1 ")
                .replace("hub-2 ", "127.0.0.1 ")
                .replace("r.ripple.com ", "127.0.0.1 ")
                .replace("s1.ripple.com ", "127.0.0.1 ")
        };

        // 1) Cold start on empty DB: every generated node config must parse and open without crash-looping.
        for node in &summary.nodes {
            let raw = remap_for_host(&node.dir, &node.config_path);
            let cfg = ValidatorConfig::from_ini_str(&raw, &node.dir).unwrap();
            assert_eq!(cfg.network_id, Some(0));
            assert!(
                cfg.bootstrap_ledger.is_some(),
                "shielded node {} must emit [bootstrap_ledger]",
                node.dir.display()
            );
            assert!(
                cfg.validator_list.is_some(),
                "shielded node {} must emit [validator_list_sites]/[validator_list_keys]",
                node.dir.display()
            );
            let mgr = LedgerManager::open_or_init(&cfg).unwrap_or_else(|e| {
                panic!(
                    "cold-start LedgerManager::open_or_init failed for {}: {e}",
                    node.dir.display()
                )
            });
            assert_eq!(mgr.lcl().0, 0);
        }

        // 2) Restart case: existing persisted ledger state must be preserved when reopening with [bootstrap_ledger].
        let node = &summary.nodes[0];
        let raw = remap_for_host(&node.dir, &node.config_path);
        let mut seed_cfg = ValidatorConfig::from_ini_str(&raw, &node.dir).unwrap();
        seed_cfg.bootstrap_ledger = None;
        seed_cfg.start_fresh = true;
        let (initial_seq, initial_hash) = {
            let mgr = LedgerManager::open_or_init(&seed_cfg).unwrap();
            mgr.lcl()
        };
        assert_eq!(initial_seq, 1);

        let restart_cfg = ValidatorConfig::from_ini_str(&raw, &node.dir).unwrap();
        assert!(!restart_cfg.start_fresh);
        let reopened = LedgerManager::open_or_init(&restart_cfg).unwrap();
        assert_eq!(reopened.lcl(), (initial_seq, initial_hash));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn shielded_validator_requires_valid_non_zero_bootstrap_ledger() {
        let dir = temp_dir("init_shielded_bootstrap_validation");
        let cmd = CliCommand::parse_from([
            "init",
            "--dir",
            dir.to_str().unwrap(),
            "--topology",
            "shielded-validator",
        ])
        .unwrap();
        let CliCommand::Init(args) = cmd else {
            panic!("expected Init");
        };

        for bad in ["", "   ", "not-a-hex-hash", &"0".repeat(64)] {
            let err = init_shielded_validator_with_bootstrap(&args, Some(bad)).unwrap_err();
            assert!(
                matches!(err, ValidatorError::Config(_)),
                "expected Config error for `{bad}`, got {err:?}"
            );
        }

        if std::env::var_os(BOOTSTRAP_LEDGER_ENV).is_none() {
            let err = run_init(&args).unwrap_err();
            assert!(
                matches!(err, ValidatorError::Config(ref msg) if msg.contains(BOOTSTRAP_LEDGER_ENV)),
                "expected missing {BOOTSTRAP_LEDGER_ENV} Config error, got {err:?}"
            );
        }

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn release_validator_workflow_and_regional_relay_script_are_hardened() {
        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .and_then(std::path::Path::parent)
            .expect("workspace root");

        let workflow =
            fs::read_to_string(repo_root.join(".github/workflows/release-validator.yml"))
                .expect("read release-validator.yml");
        assert!(
            workflow.contains("FROM --platform=$BUILDPLATFORM alpine:3.21 AS prep"),
            "GHCR Dockerfile must prepare /data in a native $BUILDPLATFORM stage (no QEMU for arm64)"
        );
        assert!(
            workflow.contains("install -d -o 65532 -g 65532 -m 0750 /data"),
            "GHCR Dockerfile must create /data owned by 65532:65532"
        );
        assert!(
            workflow.contains("COPY --from=prep --chown=65532:65532 /data /data"),
            "GHCR Dockerfile must copy prepared /data into the target-arch stage"
        );
        assert!(
            workflow.contains("WORKDIR /data"),
            "GHCR Dockerfile must set WORKDIR /data"
        );
        assert!(
            workflow.contains("--chmod=555"),
            "GHCR Dockerfile must install binary read/exec-only (--chmod=555)"
        );
        assert!(
            !workflow.contains("--telemetry"),
            "GHCR Dockerfile CMD must not enable opt-in --telemetry by default"
        );
        assert!(
            workflow.contains(r#"CMD ["--net"]"#),
            "GHCR Dockerfile CMD must default to networked mode without --telemetry"
        );

        let script = fs::read_to_string(repo_root.join("scripts/deploy-regional-relay.sh"))
            .expect("read deploy-regional-relay.sh");
        assert!(
            !script.contains("get.docker.com") && !script.contains("| sh"),
            "deploy-regional-relay.sh must not pipe remote scripts to sh"
        );
        assert!(
            script.contains("StrictHostKeyChecking=yes")
                && script.contains("BatchMode=yes")
                && script.contains("UserKnownHostsFile="),
            "deploy-regional-relay.sh must enforce strict SSH host-key verification"
        );
        assert!(
            script.contains("image: caddy:2-alpine@sha256:"),
            "deploy-regional-relay.sh must digest-pin caddy image"
        );
        for required in [
            "cap_drop:",
            "NET_BIND_SERVICE",
            "no-new-privileges:true",
            "mem_limit:",
            "pids_limit:",
            r#"user: "65534:65534""#,
        ] {
            assert!(
                script.contains(required),
                "deploy-regional-relay.sh missing hardening directive `{required}`"
            );
        }
    }
}
