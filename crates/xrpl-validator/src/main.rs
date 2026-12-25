//! `xrpl-validator` CLI entrypoint.

use std::fs::OpenOptions;
use std::process::ExitCode;

use tracing::error;
use tracing_subscriber::EnvFilter;
use xrpl_validator::{
    dashboard_host, run_init, run_peer_probe, run_tui, spawn_fleet_beacon, CliArgs, CliCommand,
    FleetBeaconConfig, InitArgs, PeerProbeArgs, TuiArgs, ValidatorConfig, ValidatorNode,
    DEFAULT_FLEET_TELEMETRY_URL,
};

#[cfg(all(unix, not(target_env = "msvc")))]
#[global_allocator]
static GLOBAL_ALLOC: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

// Aggressively return freed CoW slab chunks (160 KB–640 KB) and RPC buffers to the OS
// via jemalloc's background decay threads on Linux (macOS does not support jemalloc
// background_thread and prints a warning if set).
#[cfg(target_os = "linux")]
#[allow(non_upper_case_globals)]
#[export_name = "_rjem_malloc_conf"]
pub static malloc_conf: &[u8] = b"dirty_decay_ms:1000,muzzy_decay_ms:1000,background_thread:true\0";

#[cfg(all(unix, not(target_os = "linux"), not(target_env = "msvc")))]
#[allow(non_upper_case_globals)]
#[export_name = "_rjem_malloc_conf"]
pub static malloc_conf: &[u8] = b"dirty_decay_ms:1000,muzzy_decay_ms:1000\0";

#[tokio::main]
async fn main() -> ExitCode {
    let cmd = match CliCommand::parse_from(std::env::args().skip(1)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("xrpl-validator error: {e}");
            return ExitCode::from(1);
        }
    };

    let cli = match cmd {
        CliCommand::Init(init_args) => {
            if init_args.help {
                print!("{}", InitArgs::help_text());
                return ExitCode::SUCCESS;
            }
            match run_init(&init_args) {
                Ok(summary) => {
                    println!(
                        "Initialized {} validator(s) at {} (peer_tls={})",
                        summary.cluster_size,
                        summary.root_dir.display(),
                        summary.peer_tls
                    );
                    for node in &summary.nodes {
                        println!(
                            "  node{}: key={} cfg={} dashboard={}",
                            node.index,
                            node.public_key,
                            node.config_path.display(),
                            node.dashboard_url
                        );
                    }
                    if init_args.topology.as_deref() == Some("shielded-validator") {
                        println!(
                            "Prepare data dirs for UID 65532: sudo chown -R 65532:65532 {0}/hub-1 {0}/hub-2 {0}/validator-private && sudo chmod 600 {0}/validator-private/xrpld.cfg",
                            summary.root_dir.display()
                        );
                        println!(
                            "Launch with: docker compose -f {}/docker-compose.yml up -d",
                            summary.root_dir.display()
                        );
                    } else if let Some(first) = summary.nodes.first() {
                        println!(
                            "Launch with: xrpl-validator --conf {} --start",
                            first.config_path.display()
                        );
                    }
                    return ExitCode::SUCCESS;
                }
                Err(e) => {
                    eprintln!("xrpl-validator init error: {e}");
                    return ExitCode::from(1);
                }
            }
        }
        CliCommand::Tui(tui_args) => {
            if tui_args.help {
                print!("{}", TuiArgs::help_text());
                return ExitCode::SUCCESS;
            }
            return match run_tui(&tui_args).await {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("challenger tui error: {e}");
                    ExitCode::from(1)
                }
            };
        }
        CliCommand::PeerProbe(probe_args) => {
            if probe_args.help {
                print!("{}", PeerProbeArgs::help_text());
                return ExitCode::SUCCESS;
            }
            // Overlay debug lines carry the TLS version, cipher and handshake verdict.
            let filter = EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new("warn,xrpl_overlay=debug"));
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_writer(std::io::stderr)
                .with_ansi(false)
                .try_init();
            return match run_peer_probe(&probe_args).await {
                Ok(report) if report.passed() => ExitCode::SUCCESS,
                Ok(_) => ExitCode::from(2),
                Err(e) => {
                    eprintln!("xrpl-validator peer-probe error: {e}");
                    ExitCode::from(1)
                }
            };
        }
        CliCommand::Ops { subcommand, args } => {
            return xrpl_validator::ops::run_ops_subcommand(&subcommand, &args).await;
        }
        CliCommand::Run(c) => c,
    };

    if cli.help {
        print!("{}", CliArgs::help_text());
        return ExitCode::SUCCESS;
    }
    if cli.version {
        let sha_backend = xrpl_crypto::sha512_backend();
        if sha_backend != "sha2" {
            println!(
                "xrpl-validator {} (rattle-native: {sha_backend}; kernels: sha512_half, base58, vl, timing, shamap)",
                env!("CARGO_PKG_VERSION"),
            );
        } else {
            println!("xrpl-validator {}", env!("CARGO_PKG_VERSION"));
        }
        return ExitCode::SUCCESS;
    }

    let cfg = match ValidatorConfig::from_cli_and_file(&cli) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("xrpl-validator configuration error: {e}");
            return ExitCode::from(1);
        }
    };

    init_tracing(&cli, &cfg);

    let sha_backend = xrpl_crypto::sha512_backend();
    if sha_backend != "sha2" {
        tracing::info!(
            backend = sha_backend,
            kernels = "sha512_half,base58,vl,timing,shamap",
            "experimental rattle-native kernel backend enabled"
        );
    }

    if let Some(ref snapshot_src) = cli.bootstrap_snapshot {
        let Some(expected_hash) = cli.bootstrap_snapshot_hash.or(cfg.bootstrap_ledger) else {
            let msg = "--bootstrap-snapshot requires an explicit ledger hash trust anchor via --bootstrap-snapshot-hash <64-HEX> or [bootstrap_ledger]";
            eprintln!("xrpl-validator bootstrap-snapshot failed: {msg}");
            error!("{msg}");
            return ExitCode::from(1);
        };
        match xrpl_validator::ops::snapshot::bootstrap_snapshot_into_db(
            snapshot_src,
            &cfg.resolved_node_db_path,
            expected_hash,
        ) {
            Ok(Some((seq, hash, count))) => {
                eprintln!(
                    "xrpl-validator bootstrap-snapshot: verified & imported ledger #{seq} ({hash}, {count} SLEs)"
                );
            }
            Ok(None) => {
                eprintln!(
                    "xrpl-validator bootstrap-snapshot: existing validated.dat found, skipping"
                );
            }
            Err(e) => {
                eprintln!("xrpl-validator bootstrap-snapshot failed: {e}");
                error!(error = %e, "bootstrap-snapshot failed");
                return ExitCode::from(1);
            }
        }
    }

    let running = match ValidatorNode::start(cfg).await {
        Ok(r) => r,
        Err(e) => {
            eprintln!("xrpl-validator startup failed: {e}");
            error!(error = %e, "startup failed");
            return ExitCode::from(1);
        }
    };

    if let Some(rpc_addr) = running.handle().rpc_addr() {
        eprintln!(
            "xrpl-validator dashboard: http://{}/dashboard",
            if rpc_addr.ip().is_unspecified() {
                format!("{}:{}", dashboard_host(), rpc_addr.port())
            } else {
                rpc_addr.to_string()
            }
        );
    }

    let _beacon_task = if cli.telemetry {
        let beacon_cfg = FleetBeaconConfig {
            url: cli
                .telemetry_url
                .clone()
                .unwrap_or_else(|| DEFAULT_FLEET_TELEMETRY_URL.to_owned()),
            name: cli.telemetry_name.clone(),
            ..FleetBeaconConfig::default()
        };
        eprintln!(
            "xrpl-validator fleet telemetry: opt-in enabled -> {}",
            beacon_cfg.url
        );
        Some(spawn_fleet_beacon(running.handle().clone(), beacon_cfg))
    } else {
        None
    };

    wait_for_shutdown_signal().await;

    if let Err(e) = running.shutdown().await {
        eprintln!("xrpl-validator shutdown error: {e}");
        return ExitCode::from(1);
    }

    ExitCode::SUCCESS
}

fn init_tracing(cli: &CliArgs, cfg: &ValidatorConfig) {
    let level = if cli.silent {
        "off"
    } else if cli.verbose {
        "debug"
    } else if cli.quiet {
        "warn"
    } else {
        "info"
    };
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(level));

    if let Some(log_path) = &cfg.debug_logfile {
        if let Some(parent) = log_path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(file) = OpenOptions::new().create(true).append(true).open(log_path) {
            let _ = tracing_subscriber::fmt()
                .with_env_filter(filter)
                .with_writer(file)
                .with_ansi(false)
                .try_init();
            return;
        }
    }

    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
}

async fn wait_for_shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm =
            signal(SignalKind::terminate()).expect("failed to install SIGTERM handler");
        let mut sigint = signal(SignalKind::interrupt()).expect("failed to install SIGINT handler");
        tokio::select! {
            _ = sigterm.recv() => {}
            _ = sigint.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}
