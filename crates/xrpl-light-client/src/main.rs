//! `challenger-light` — zero-trust local XRPL JSON-RPC server (`127.0.0.1:5005`).
//!
//! Connects directly to XRPL hubs over `XRPL/2.3` TLS (no relay needed, no disk state),
//! verifies the signed UNL, live `VAL\0` validator signatures, 80% UNL quorum, `LWR\0`
//! ledger headers, and 16-way SHAMap Merkle proofs locally in [`xrpl_light_core::LightVerifier`].

mod mesh_relay;
mod pay_cli;
mod stateless;
mod stateless_exec;
mod tui;
mod tx_set;
mod wallet_ws;

use std::io::IsTerminal;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::net::lookup_host;
use tokio::sync::{oneshot, Mutex, RwLock};
use tracing::{debug, info, warn};
use xrpl_codec::{sf, stobject_to_json};
use xrpl_crypto::{Hash256, KeyType, NodePrivateKey, SecretKey};
use xrpl_light_core::{
    account_keylet_bytes, try_pack_proposal_wire, LightVerifier, DEVNET_PEERS,
    DEVNET_PUBLISHER_KEY, DEVNET_UNL_URL, MAINNET_PEERS, MAINNET_PUBLISHER_KEY, MAINNET_UNL_URL,
    TESTNET_PEERS, TESTNET_PUBLISHER_KEY, TESTNET_UNL_URL,
};
use xrpl_overlay::{
    OverlayConfig, OverlayEvent, OverlayHandle, OverlayManager, PeerId, PeerMessage, TMGetLedger,
    TMLedgerData, TMLedgerInfoType, TMLedgerMapType, TMLedgerType, TMProofPathResponse,
    TMTransaction, TransactionStatus, TransportMode,
};
use xrpl_shamap::{
    DecodedNode, LedgerHeader, SHAMapNodeID, LEDGER_HEADER_HASHED_LEN, LEDGER_HEADER_RAW_LEN,
};

const RIPPLE_EPOCH_OFFSET: u64 = 946_684_800;
const DEFAULT_MAX_TIP_AGE_SECS: u64 = 120;
const PROOF_TIMEOUT: Duration = Duration::from_secs(10);
const PROOF_FIRST_TRY: Duration = Duration::from_secs(3);
/// Hedge a slow primary proof request to the 2nd-fastest peer after 300ms.
const PROOF_HEDGE_DELAY: Duration = Duration::from_millis(300);
const UNL_REFRESH_INTERVAL: Duration = Duration::from_secs(3600);
const UNL_REFRESH_JITTER_MAX_SECS: u64 = 300;
const UNL_RETRY_BASE_SECS: u64 = 5;
const UNL_RETRY_MAX_SECS: u64 = 60;
/// Minimum gap before the same peer is asked again for the same ledger header.
const HEADER_REREQUEST_INTERVAL: Duration = Duration::from_millis(500);
/// Background retry cadence for an in-flight quorum ledger header if no further validations arrive.
const HEADER_RETRY_TICK_INTERVAL: Duration = Duration::from_millis(250);
/// Ledger hashes remembered by the header-request tracker before FIFO eviction.
const MAX_TRACKED_HEADER_REQUESTS: usize = 512;
/// Maximum distinct peers remembered per tracked ledger hash.
const MAX_TRACKED_PEERS_PER_HASH: usize = 16;
/// Verified validation/proposal payloads remembered per generation for duplicate suppression.
const RECENT_SIGNED_MESSAGES_CAPACITY: usize = 4096;
/// Maximum manifests inspected from a single `TMManifests` frame.
const MAX_MANIFESTS_PER_MESSAGE: usize = 64;
/// Maximum manifests accepted per peer per rate-limit window.
const MAX_MANIFESTS_PER_PEER_WINDOW: usize = 128;
/// Per-peer manifest rate-limit window duration.
const MANIFEST_RATE_WINDOW: Duration = Duration::from_secs(60);
/// Maximum serialized byte size of a single `TMManifest` STObject.
const MAX_MANIFEST_BYTES: usize = 4096;
/// Maximum recent manifest digests cached for deduplication.
const MAX_MANIFEST_DEDUP_ENTRIES: usize = 4096;
/// Maximum distinct peer entries retained in the manifest rate limiter.
const MAX_MANIFEST_RATE_TRACKED_PEERS: usize = 256;
const DEFAULT_MAX_PEERS: usize = 2;
const DEFAULT_MESH_MAX_PEERS: usize = 6;
const MAX_UNL_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Network {
    Mainnet,
    Testnet,
    Devnet,
}

impl Network {
    fn parse(s: &str) -> Result<Self, String> {
        match s.to_ascii_lowercase().as_str() {
            "mainnet" | "main" => Ok(Self::Mainnet),
            "testnet" | "test" | "altnet" => Ok(Self::Testnet),
            "devnet" | "dev" => Ok(Self::Devnet),
            other => Err(format!("unknown --network '{other}'")),
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Mainnet => "mainnet",
            Self::Testnet => "testnet",
            Self::Devnet => "devnet",
        }
    }

    fn network_id(self) -> Option<u32> {
        match self {
            Self::Mainnet => None,
            Self::Testnet => Some(1),
            Self::Devnet => Some(2),
        }
    }

    fn tx_network_id(self) -> u32 {
        match self {
            Self::Mainnet => 0,
            Self::Testnet => 1,
            Self::Devnet => 2,
        }
    }

    fn default_peers(self) -> &'static [&'static str] {
        match self {
            Self::Mainnet => MAINNET_PEERS,
            Self::Testnet => TESTNET_PEERS,
            Self::Devnet => DEVNET_PEERS,
        }
    }

    fn default_unl_url(self) -> &'static str {
        match self {
            Self::Mainnet => MAINNET_UNL_URL,
            Self::Testnet => TESTNET_UNL_URL,
            Self::Devnet => DEVNET_UNL_URL,
        }
    }

    fn publisher_key(self) -> &'static str {
        match self {
            Self::Mainnet => MAINNET_PUBLISHER_KEY,
            Self::Testnet => TESTNET_PUBLISHER_KEY,
            Self::Devnet => DEVNET_PUBLISHER_KEY,
        }
    }
}

#[derive(Debug, Clone)]
struct CliConfig {
    rpc_listen: SocketAddr,
    network: Network,
    peers: Vec<String>,
    unl_url: String,
    publisher_key: String,
    max_peers: usize,
    max_tip_age_secs: u64,
    stateless_propose: bool,
    stateless_verify: bool,
    verify_proposals: bool,
    proposer_seed: Option<String>,
    tui: Option<bool>,
    callsign: Option<String>,
    pair_code: Option<String>,
    leaderboard: bool,
    upgrade: bool,
    wallet_ws: Option<SocketAddr>,
    wallet_ws_allow_any_origin: bool,
    mesh: mesh_relay::MeshConfig,
}

fn parse_args() -> Result<CliConfig, String> {
    parse_args_from(std::env::args().skip(1))
}

fn parse_args_from<I, S>(iter: I) -> Result<CliConfig, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut rpc_listen: SocketAddr = SocketAddr::from(([127, 0, 0, 1], 5005));
    let mut network = Network::Mainnet;
    let mut peers: Vec<String> = Vec::new();
    let mut unl_url: Option<String> = None;
    let mut publisher_key: Option<String> = None;
    let mut max_peers: usize = DEFAULT_MAX_PEERS;
    let mut max_peers_explicit = false;
    let mut max_tip_age_secs: u64 = DEFAULT_MAX_TIP_AGE_SECS;
    let mut stateless_propose = false;
    let mut allow_mainnet_propose = false;
    let mut stateless_verify = false;
    let mut verify_proposals_explicit = false;
    let mut proposer_seed: Option<String> = None;
    let mut tui: Option<bool> = None;
    let mut callsign: Option<String> = None;
    let mut pair_code: Option<String> = None;
    let mut leaderboard = true;
    let mut upgrade = false;
    let mut wallet_ws: Option<SocketAddr> = None;
    let mut wallet_ws_allow_any_origin = false;
    let mut mesh = mesh_relay::MeshConfig::default();

    let mut args = iter.into_iter().peekable();
    while let Some(raw_arg) = args.next() {
        let arg = raw_arg.as_ref();
        match arg {
            "-h" | "--help" => {
                println!(
                    "\
challenger-light — zero-trust local XRPL JSON-RPC server

USAGE:
  challenger-light [OPTIONS]

OPTIONS:
  --rpc <ADDR>             Local JSON-RPC bind address (default: 127.0.0.1:5005)
  --wallet-ws [ADDR]       Enable rippled-compatible WebSocket server for wallets (default: 127.0.0.1:6006)
  --wallet-ws-allow-any-origin  Allow non-loopback/web Origin & Host headers on --wallet-ws (e.g. behind Tailscale Serve)
  --join-mesh              Serve public mesh relay endpoints (/health, /ready, /rpc HTTP+WS) from this node
  --mesh-listen <ADDR>     Bind address for the public mesh relay server (default: 0.0.0.0:8080)
  --mesh-url <HTTPS_URL>   Public HTTPS origin (e.g. https://my-node.example.com) to auto-register every 60s
  --mesh-region <REGION>   Optional region tag (e.g. eu-central, us-east, apac, gcc; auto-detected if omitted)
  --network <NET>          mainnet | testnet | devnet (default: mainnet)
  --peer <HOST:PORT>       XRPL hub to dial directly over TLS (repeatable)
  --unl-url <URL>          Override signed UNL publisher URL
  --publisher-key <HEX>    Override pinned UNL publisher master public key
  --max-peers <N>          Maximum direct XRPL hub connections (default: 2)
  --max-tip-age-secs <S>   Maximum quorum header age in seconds for tip queries (default: 120)
  --stateless-propose      Build candidate tx_sets & broadcast PRP\\0 proposals directly from this device (no third-party hub)
  --allow-mainnet-propose  Allow --stateless-propose PRP\\0 broadcasts on Mainnet (off by default to protect public hubs)
  --stateless-verify       Shadow stateless validator: execute closed ledgers via xrpl-tx-engine + SparseSHAMap and verify LWR\\0 hash against UNL quorum
  --proposer-seed <HEX>    Optional 32-byte hex Ed25519 seed for --stateless-propose (ephemeral if omitted)
  --tui                    Force interactive terminal dashboard on (default: auto when attached to a TTY)
  --no-tui, --logs         Disable TUI and emit plain tracing logs (for daemons / pipes)
  --callsign <NAME>        Set and save your custom node callsign on the Uptime Leaderboard
  --pair <CODE>            Import your mobile/browser node identity via 6-char sync code (e.g. K7M-4P2)
  --no-leaderboard         Disable anonymous 60s verified uptime heartbeats
  --upgrade, upgrade       Download, SHA-256 verify, and install the latest Challenger Light binary
  -V, --version            Show version
  -h, --help               Show this help"
                );
                std::process::exit(0);
            }
            "-V" | "--version" => {
                println!("challenger-light {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            "--rpc" => {
                let v = args.next().ok_or("--rpc requires host:port")?;
                let v = v.as_ref();
                rpc_listen = v.parse().map_err(|e| format!("invalid --rpc '{v}': {e}"))?;
            }
            "--wallet-ws" => {
                let default_addr: SocketAddr = wallet_ws::DEFAULT_WALLET_WS_ADDR
                    .parse()
                    .map_err(|e| format!("invalid default wallet ws addr: {e}"))?;
                if let Some(next) = args.peek() {
                    if !next.as_ref().starts_with('-') {
                        if let Some(v) = args.next() {
                            let v_str = v.as_ref();
                            wallet_ws = Some(
                                v_str
                                    .parse()
                                    .map_err(|e| format!("invalid --wallet-ws '{v_str}': {e}"))?,
                            );
                        }
                    } else {
                        wallet_ws = Some(default_addr);
                    }
                } else {
                    wallet_ws = Some(default_addr);
                }
            }
            "--wallet-ws-allow-any-origin" => {
                wallet_ws_allow_any_origin = true;
            }
            "--join-mesh" => {
                mesh.enabled = true;
            }
            "--mesh-listen" => {
                let v = args.next().ok_or("--mesh-listen requires host:port")?;
                let v = v.as_ref();
                mesh.listen = v
                    .parse()
                    .map_err(|e| format!("invalid --mesh-listen '{v}': {e}"))?;
            }
            "--mesh-url" => {
                let v = args.next().ok_or("--mesh-url requires an https:// URL")?;
                let trimmed = v.as_ref().trim();
                if trimmed.is_empty() {
                    return Err("--mesh-url cannot be empty".to_owned());
                }
                mesh.public_url = Some(trimmed.to_owned());
            }
            "--mesh-region" => {
                let v = args.next().ok_or("--mesh-region requires a region tag")?;
                let trimmed = v.as_ref().trim();
                if trimmed.is_empty() {
                    return Err("--mesh-region cannot be empty".to_owned());
                }
                mesh.region = Some(trimmed.to_owned());
            }
            "--network" => {
                let v = args.next().ok_or("--network requires a value")?;
                network = Network::parse(v.as_ref())?;
            }
            "--peer" => {
                peers.push(
                    args.next()
                        .ok_or("--peer requires host:port")?
                        .as_ref()
                        .to_owned(),
                );
            }
            "--unl-url" => {
                unl_url = Some(
                    args.next()
                        .ok_or("--unl-url requires a URL")?
                        .as_ref()
                        .to_owned(),
                );
            }
            "--publisher-key" => {
                publisher_key = Some(
                    args.next()
                        .ok_or("--publisher-key requires hex")?
                        .as_ref()
                        .to_owned(),
                );
            }
            "--max-peers" => {
                let v = args.next().ok_or("--max-peers requires a number")?;
                let v = v.as_ref();
                max_peers = v
                    .parse()
                    .map_err(|e| format!("invalid --max-peers '{v}': {e}"))?;
                max_peers_explicit = true;
            }
            "--max-tip-age-secs" => {
                let v = args.next().ok_or("--max-tip-age-secs requires seconds")?;
                let v = v.as_ref();
                max_tip_age_secs = v
                    .parse()
                    .map_err(|e| format!("invalid --max-tip-age-secs '{v}': {e}"))?;
            }
            "--stateless-propose" => {
                stateless_propose = true;
            }
            "--allow-mainnet-propose" => {
                allow_mainnet_propose = true;
            }
            "--stateless-verify" => {
                stateless_verify = true;
            }
            "--verify-proposals" => {
                verify_proposals_explicit = true;
            }
            "--proposer-seed" => {
                proposer_seed = Some(
                    args.next()
                        .ok_or("--proposer-seed requires 64 hex chars")?
                        .as_ref()
                        .to_owned(),
                );
            }
            "--tui" => {
                tui = Some(true);
            }
            "--no-tui" | "--logs" => {
                tui = Some(false);
            }
            "--callsign" => {
                callsign = Some(
                    args.next()
                        .ok_or("--callsign requires a name")?
                        .as_ref()
                        .to_owned(),
                );
            }
            "--pair" => {
                pair_code = Some(
                    args.next()
                        .ok_or("--pair requires a 6-character sync code (e.g. K7M-4P2)")?
                        .as_ref()
                        .to_owned(),
                );
            }
            "--no-leaderboard" => {
                leaderboard = false;
            }
            "--upgrade" | "upgrade" => {
                upgrade = true;
            }
            other => return Err(format!("unknown flag: {other} (try --help)")),
        }
    }

    if stateless_propose && network == Network::Mainnet && !allow_mainnet_propose {
        return Err(
            "--stateless-propose is disabled by default on Mainnet because untrusted PRP\\0 broadcasts add ingress load to public Mainnet hubs; use --network testnet or --network devnet, or pass --allow-mainnet-propose"
                .to_owned(),
        );
    }

    if mesh.enabled && !max_peers_explicit {
        max_peers = DEFAULT_MESH_MAX_PEERS;
    }

    if peers.is_empty() {
        peers = network
            .default_peers()
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
    }

    let proposer_seed = proposer_seed.or_else(|| {
        std::env::var("CHALLENGER_PROPOSER_SEED")
            .ok()
            .filter(|s| !s.trim().is_empty())
    });

    Ok(CliConfig {
        rpc_listen,
        network,
        peers,
        unl_url: unl_url.unwrap_or_else(|| network.default_unl_url().to_owned()),
        publisher_key: publisher_key.unwrap_or_else(|| network.publisher_key().to_owned()),
        max_peers,
        max_tip_age_secs,
        stateless_propose,
        stateless_verify,
        verify_proposals: verify_proposals_explicit || stateless_propose || tui == Some(true),
        proposer_seed,
        tui,
        callsign,
        pair_code,
        leaderboard,
        upgrade,
        wallet_ws,
        wallet_ws_allow_any_origin,
        mesh,
    })
}

fn release_asset_info() -> Result<(&'static str, &'static str, bool), String> {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Ok((
            "challenger-light-macos-arm64.tar.gz",
            "challenger-light",
            false,
        ))
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        Ok((
            "challenger-light-macos-x86_64.tar.gz",
            "challenger-light",
            false,
        ))
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Ok((
            "challenger-light-linux-x86_64.tar.gz",
            "challenger-light",
            false,
        ))
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        Ok((
            "challenger-light-windows-x86_64.zip",
            "challenger-light.exe",
            true,
        ))
    } else {
        Err(format!(
            "no prebuilt binary for {}/{}; build from source or check https://github.com/LJ-XRPL/challenger/releases/latest",
            std::env::consts::OS,
            std::env::consts::ARCH
        ))
    }
}

fn parse_sha256sum_for_asset(sums_txt: &str, asset_name: &str) -> Option<String> {
    for line in sums_txt.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let (Some(hash), Some(raw_name)) = (parts.next(), parts.next()) else {
            continue;
        };
        let name = raw_name.trim_start_matches('*');
        if name == asset_name && hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

fn create_secure_upgrade_temp_dir(
    base: &std::path::Path,
) -> Result<(std::path::PathBuf, String), String> {
    let mut rand_bytes = [0u8; 16];
    openssl::rand::rand_bytes(&mut rand_bytes)
        .map_err(|e| format!("CSPRNG failure generating upgrade temp dir: {e}"))?;
    let rand_hex = hex::encode(rand_bytes);
    let pid = std::process::id();
    let tmp_dir = base.join(format!("challenger-light-upgrade-{pid}-{rand_hex}"));

    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder
        .create(&tmp_dir)
        .map_err(|e| format!("mkdir temp dir {}: {e}", tmp_dir.display()))?;
    Ok((tmp_dir, rand_hex))
}

/// Builds the Windows PowerShell `Expand-Archive` command passing paths via environment
/// variables and `-LiteralPath` so spaces and PowerShell metacharacters in `%TEMP%` are
/// never parsed as script syntax.
fn build_windows_expand_archive_command(
    archive_path: &std::path::Path,
    dest_dir: &std::path::Path,
) -> std::process::Command {
    let mut cmd = std::process::Command::new("powershell");
    cmd.args([
        "-NoProfile",
        "-NonInteractive",
        "-Command",
        "Expand-Archive -Force -LiteralPath $env:CHALLENGER_ZIP -DestinationPath $env:CHALLENGER_DEST",
    ])
    .env("CHALLENGER_ZIP", archive_path)
    .env("CHALLENGER_DEST", dest_dir);
    cmd
}

async fn run_self_upgrade() -> Result<(), String> {
    let (asset_name, bin_name, is_zip) = release_asset_info()?;
    println!("Checking latest Challenger Light release on GitHub...");

    let (status, body) = xrpl_overlay::http::http_request(
        "GET",
        "https://api.github.com/repos/LJ-XRPL/challenger/releases/latest",
        None,
        &[("Accept", "application/vnd.github+json")],
        Duration::from_secs(15),
        256 * 1024,
    )
    .await?;
    if status != 200 {
        return Err(format!("GitHub API returned HTTP {status}"));
    }
    let rel: Value = serde_json::from_str(&body).map_err(|e| format!("bad GitHub JSON: {e}"))?;
    let tag = rel
        .get("tag_name")
        .and_then(Value::as_str)
        .ok_or("release JSON missing tag_name")?;
    let assets = rel
        .get("assets")
        .and_then(Value::as_array)
        .ok_or("release JSON missing assets")?;

    let mut asset_url = None;
    let mut sums_url = None;
    for a in assets {
        let name = a.get("name").and_then(Value::as_str).unwrap_or("");
        let dl = a
            .get("browser_download_url")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !dl.starts_with("https://github.com/LJ-XRPL/challenger/releases/download/") {
            continue;
        }
        if name == asset_name {
            asset_url = Some(dl.to_owned());
        } else if name == "SHA256SUMS.txt" {
            sums_url = Some(dl.to_owned());
        }
    }
    let asset_url =
        asset_url.ok_or_else(|| format!("release {tag} is missing asset {asset_name}"))?;
    let sums_url = sums_url.ok_or_else(|| format!("release {tag} is missing SHA256SUMS.txt"))?;

    let (tmp_dir, rand_hex) = create_secure_upgrade_temp_dir(&std::env::temp_dir())?;

    struct TempGuard(std::path::PathBuf);
    impl Drop for TempGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _guard = TempGuard(tmp_dir.clone());

    let sums_path = tmp_dir.join("SHA256SUMS.txt");
    let archive_path = tmp_dir.join(asset_name);

    println!("Downloading {tag} ({asset_name})...");
    let dl_file = |url: &str, dest: &std::path::Path| -> Result<(), String> {
        let st = std::process::Command::new("curl")
            .args(["-fsSL", url, "-o"])
            .arg(dest)
            .status()
            .map_err(|e| format!("failed to run curl: {e}"))?;
        if !st.success() {
            return Err(format!("curl download failed for {url}"));
        }
        Ok(())
    };
    dl_file(&sums_url, &sums_path)?;
    dl_file(&asset_url, &archive_path)?;

    let sums_txt =
        std::fs::read_to_string(&sums_path).map_err(|e| format!("read SHA256SUMS.txt: {e}"))?;
    let expected_sha = parse_sha256sum_for_asset(&sums_txt, asset_name)
        .ok_or_else(|| format!("SHA256SUMS.txt has no entry for {asset_name}"))?;
    let archive_bytes =
        std::fs::read(&archive_path).map_err(|e| format!("read downloaded archive: {e}"))?;
    let actual_sha = hex::encode(openssl::sha::sha256(&archive_bytes));
    if actual_sha != expected_sha {
        return Err(format!(
            "SHA-256 mismatch for {asset_name}: expected {expected_sha}, got {actual_sha}"
        ));
    }
    println!("SHA-256 verified ({}...).", &actual_sha[..16]);

    if is_zip {
        let st = build_windows_expand_archive_command(&archive_path, &tmp_dir)
            .status()
            .map_err(|e| format!("failed to run Expand-Archive: {e}"))?;
        if !st.success() {
            return Err("Expand-Archive failed".to_owned());
        }
    } else {
        let st = std::process::Command::new("tar")
            .arg("-xzf")
            .arg(&archive_path)
            .arg("-C")
            .arg(&tmp_dir)
            .status()
            .map_err(|e| format!("failed to run tar: {e}"))?;
        if !st.success() {
            return Err("tar extraction failed".to_owned());
        }
    }

    let extracted_bin = tmp_dir.join(bin_name);
    if !extracted_bin.exists() {
        return Err(format!("extracted archive missing {bin_name}"));
    }

    let current_exe =
        std::env::current_exe().map_err(|e| format!("cannot locate current executable: {e}"))?;
    let parent = current_exe
        .parent()
        .ok_or("cannot determine parent directory of current executable")?;
    let staged = parent.join(format!(".{bin_name}.new.{}-{rand_hex}", std::process::id()));
    std::fs::copy(&extracted_bin, &staged)
        .map_err(|e| format!("failed to stage new binary in {}: {e}", parent.display()))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod failed: {e}"))?;
        std::fs::rename(&staged, &current_exe).map_err(|e| {
            let _ = std::fs::remove_file(&staged);
            format!("failed to replace {}: {e}", current_exe.display())
        })?;
    }
    #[cfg(windows)]
    {
        let backup = parent.join(format!("{bin_name}.old"));
        let _ = std::fs::remove_file(&backup);
        std::fs::rename(&current_exe, &backup)
            .map_err(|e| format!("failed to move running exe aside: {e}"))?;
        if let Err(e) = std::fs::rename(&staged, &current_exe) {
            let _ = std::fs::rename(&backup, &current_exe);
            let _ = std::fs::remove_file(&staged);
            return Err(format!("failed to install upgraded exe: {e}"));
        }
    }

    println!(
        "Upgraded challenger-light to {tag} at {}\nYour identity, callsign, and streak in ~/.challenger-light are preserved.",
        current_exe.display()
    );
    Ok(())
}

type ProofKey = (Hash256, Hash256, TMLedgerMapType);

/// Maximum concurrent CPU-bound `verify_witness` tasks.
const WITNESS_MAX_CONCURRENT: usize = 4;

struct StatelessVerifyStats {
    enabled: bool,
    in_flight: AtomicBool,
    ledgers_verified: AtomicU64,
    ledgers_matched: AtomicU64,
    ledgers_mismatched: AtomicU64,
    ledgers_failed: AtomicU64,
    last_verified_seq: AtomicU32,
    last_elapsed_ms: AtomicU64,
    last_witness_fetches: AtomicU64,
    witness_verifications: AtomicU64,
    witness_sem: Arc<tokio::sync::Semaphore>,
    last_error: Mutex<Option<String>>,
}

impl StatelessVerifyStats {
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            in_flight: AtomicBool::new(false),
            ledgers_verified: AtomicU64::new(0),
            ledgers_matched: AtomicU64::new(0),
            ledgers_mismatched: AtomicU64::new(0),
            ledgers_failed: AtomicU64::new(0),
            last_verified_seq: AtomicU32::new(0),
            last_elapsed_ms: AtomicU64::new(0),
            last_witness_fetches: AtomicU64::new(0),
            witness_verifications: AtomicU64::new(0),
            witness_sem: Arc::new(tokio::sync::Semaphore::new(WITNESS_MAX_CONCURRENT)),
            last_error: Mutex::new(None),
        }
    }

    async fn status_json(&self) -> Value {
        let last_err = self.last_error.lock().await.clone();
        json!({
            "enabled": self.enabled,
            "mode": "shadow-stateless-0db",
            "ledgers_verified": self.ledgers_verified.load(Ordering::Relaxed),
            "ledgers_matched": self.ledgers_matched.load(Ordering::Relaxed),
            "ledgers_mismatched": self.ledgers_mismatched.load(Ordering::Relaxed),
            "ledgers_failed": self.ledgers_failed.load(Ordering::Relaxed),
            "last_verified_seq": self.last_verified_seq.load(Ordering::Relaxed),
            "last_elapsed_ms": self.last_elapsed_ms.load(Ordering::Relaxed),
            "last_witness_fetches": self.last_witness_fetches.load(Ordering::Relaxed),
            "witness_verifications": self.witness_verifications.load(Ordering::Relaxed),
            "last_error": last_err,
        })
    }
}

struct ClientState {
    config: CliConfig,
    overlay: OverlayHandle,
    verifier: RwLock<LightVerifier>,
    proposer: Mutex<stateless::StatelessProposer>,
    verify_stats: StatelessVerifyStats,
    pending_proofs: Mutex<HashMap<ProofKey, Vec<oneshot::Sender<TMProofPathResponse>>>>,
    #[allow(clippy::type_complexity)]
    cookie_to_proof:
        std::sync::Mutex<HashMap<u32, (PeerId, ProofKey, oneshot::Sender<TMProofPathResponse>)>>,
    pending_raw_ledger_data: Arc<PendingRawLedgerData>,
    next_cookie: AtomicU64,
    proof_rr: AtomicUsize,
    peer_latency: PeerLatencyTracker,
    discovered_peers: Mutex<VecDeque<SocketAddr>>,
    rpc_requests: AtomicU64,
    header_requests: HeaderRequestStats,
    duplicate_signed_messages: AtomicU64,
    started_at: Instant,
    ledger_tx: tokio::sync::broadcast::Sender<wallet_ws::LedgerClosedEvent>,
    last_broadcast_seq: AtomicU32,
    fee_cache: RwLock<Option<wallet_ws::CachedFeeSettings>>,
    fee_fetch_lock: Mutex<()>,
    account_objects_sem: tokio::sync::Semaphore,
    object_proof_sem: tokio::sync::Semaphore,
    tx_set_sem: tokio::sync::Semaphore,
    recent_submits: Mutex<HashMap<[u8; 32], Instant>>,
    mesh_metrics: Arc<mesh_relay::MeshMetrics>,
    mesh_controller: Arc<mesh_relay::MeshRelayController>,
}

#[derive(Deserialize)]
struct RpcRequest {
    method: String,
    #[serde(default)]
    params: Vec<Value>,
}

#[tokio::main]
async fn main() {
    let raw_args: Vec<String> = std::env::args().collect();
    if raw_args.get(1).map(String::as_str) == Some("pay") {
        if let Err(e) = pay_cli::run_pay_cli(&raw_args[2..]).await {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
        return;
    }

    let config = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };

    if config.upgrade {
        if let Err(e) = run_self_upgrade().await {
            eprintln!("upgrade failed: {e}");
            std::process::exit(1);
        }
        return;
    }

    if let Some(code) = config.pair_code.as_deref() {
        match tui::claim_pair_code_and_save(code).await {
            Ok(ident) => {
                eprintln!(
                    "Synced node identity: {} (ID {}) — launching Challenger Light...",
                    ident.callsign,
                    &ident.node_id[..8.min(ident.node_id.len())]
                );
            }
            Err(e) => {
                eprintln!("pair failed: {e}");
                std::process::exit(1);
            }
        }
    }

    let use_tui = config
        .tui
        .unwrap_or_else(|| std::io::stdout().is_terminal());
    if !use_tui {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .init();
    }

    let mut verifier = match LightVerifier::new(&config.publisher_key) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: invalid UNL publisher public key: {e}");
            std::process::exit(2);
        }
    };
    // Only UNL validators can move quorum, so do not spend signature checks on anyone else.
    verifier.set_unl_signers_only(true);

    let priv_key = NodePrivateKey::from_secret_key(SecretKey::random());
    let pub_key = match priv_key.derive_public_key(KeyType::Secp256k1) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("error: failed to derive secp256k1 pubkey: {e}");
            std::process::exit(1);
        }
    };
    // Enable proposal verification automatically whenever the TUI dashboard is active.
    let mut config = config;
    if use_tui {
        config.verify_proposals = true;
    }

    let mut overlay_cfg =
        OverlayConfig::new(pub_key, priv_key, SocketAddr::from(([127, 0, 0, 1], 0)));
    overlay_cfg.network_id = config.network.network_id();
    overlay_cfg.transport_mode = TransportMode::Tls;
    overlay_cfg.max_peers = config.max_peers;
    // `LightVerifier` is the single place validation and proposal signatures are checked; the
    // overlay's peer-edge check would verify every one of them a second time.
    overlay_cfg.verify_consensus_signatures = false;
    // Drop mempool transactions (and disable txrr2 pulls) at the peer edge unless stateless
    // proposing is enabled, and drop inbound consensus proposals unless proposal verification
    // is enabled (explicit --verify-proposals, --stateless-propose, or TUI).
    overlay_cfg.drop_inbound_transactions = !config.stateless_propose;
    overlay_cfg.txrr2_enabled = config.stateless_propose;
    overlay_cfg.drop_inbound_proposals = !config.verify_proposals;
    overlay_cfg.user_agent = "challenger-light/0.1.0".to_owned();

    let (overlay, event_rx) = match OverlayManager::start(overlay_cfg).await {
        Ok(v) => v,
        Err(e) => {
            eprintln!("error: failed to start XRPL overlay: {e}");
            std::process::exit(1);
        }
    };

    let proposer = match stateless::StatelessProposer::new(
        config.stateless_propose,
        config.proposer_seed.as_deref(),
        Some(config.network.tx_network_id()),
    ) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };
    let proposer_pubkey_banner = if proposer.is_enabled() {
        Some(proposer.public_key_hex().to_owned())
    } else {
        None
    };

    let identity = match tui::load_or_create_identity(config.callsign.as_deref()) {
        Ok(id) => id,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };
    let (ledger_tx, _) = tokio::sync::broadcast::channel(64);
    let (account_objects_sem, object_proof_sem) = wallet_ws::new_wallet_semaphores();
    let mesh_metrics = Arc::new(mesh_relay::MeshMetrics::from_config(&config.mesh));
    let mesh_controller = Arc::new(mesh_relay::MeshRelayController::new(
        config.mesh.clone(),
        identity.callsign.clone(),
        Arc::clone(&mesh_metrics),
    ));
    let state = Arc::new(ClientState {
        config: config.clone(),
        overlay,
        verifier: RwLock::new(verifier),
        proposer: Mutex::new(proposer),
        verify_stats: StatelessVerifyStats::new(config.stateless_verify),
        pending_proofs: Mutex::new(HashMap::new()),
        cookie_to_proof: std::sync::Mutex::new(HashMap::new()),
        pending_raw_ledger_data: Arc::new(Mutex::new(HashMap::new())),
        next_cookie: AtomicU64::new(1),
        proof_rr: AtomicUsize::new(0),
        peer_latency: PeerLatencyTracker::default(),
        discovered_peers: Mutex::new(VecDeque::with_capacity(64)),
        rpc_requests: AtomicU64::new(0),
        header_requests: HeaderRequestStats::default(),
        duplicate_signed_messages: AtomicU64::new(0),
        started_at: Instant::now(),
        ledger_tx,
        last_broadcast_seq: AtomicU32::new(0),
        fee_cache: RwLock::new(None),
        fee_fetch_lock: Mutex::new(()),
        account_objects_sem,
        object_proof_sem,
        tx_set_sem: tokio::sync::Semaphore::new(TX_SET_MAX_CONCURRENT),
        recent_submits: Mutex::new(HashMap::new()),
        mesh_metrics,
        mesh_controller,
    });

    // Fetch and cryptographically verify the signed UNL locally.
    {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            let mut consecutive_failures: u32 = 0;
            loop {
                let succeeded =
                    match xrpl_overlay::http::fetch_https_body(&st.config.unl_url, MAX_UNL_BYTES)
                        .await
                    {
                        Ok(body) => {
                            let now = ripple_epoch_now();
                            // Ingest and publish trusted_signers under a single write guard so
                            // UNL and manifest updates stay strictly ordered and never deadlock.
                            let ingest_res = {
                                let mut v = st.verifier.write().await;
                                let r = v.ingest_unl(&body, now);
                                st.overlay.set_trusted_signers(v.trusted_signing_keys());
                                r
                            };
                            match ingest_res {
                                Ok(summary) => {
                                    info!(
                                        seq = summary.sequence,
                                        validators = summary.validator_count,
                                        quorum = summary.quorum_required,
                                        "verified signed UNL locally"
                                    );
                                    true
                                }
                                Err(e) => {
                                    warn!(error = %e, "UNL cryptographic verification failed");
                                    false
                                }
                            }
                        }
                        Err(e) => {
                            warn!(error = %e, "failed to fetch UNL");
                            false
                        }
                    };
                let unl_count = st.verifier.read().await.unl_count();
                if succeeded && unl_count > 0 {
                    consecutive_failures = 0;
                } else {
                    consecutive_failures = consecutive_failures.saturating_add(1);
                }
                let delay = unl_fetch_sleep_duration(
                    succeeded,
                    unl_count,
                    consecutive_failures,
                    unl_refresh_jitter(),
                );
                tokio::time::sleep(delay).await;
            }
        });
    }

    // Peer connector loop.
    {
        let st = Arc::clone(&state);
        tokio::spawn(run_peer_connector(st));
    }

    // Local verification event loop.
    {
        let st = Arc::clone(&state);
        tokio::spawn(run_overlay_loop(st, event_rx));
    }

    let app = Router::new()
        .route("/", post(rpc_handler))
        .route("/rpc", post(rpc_handler))
        .route("/health", get(health_handler))
        .layer(DefaultBodyLimit::max(256 * 1024))
        .with_state(Arc::clone(&state));

    let listener = match tokio::net::TcpListener::bind(config.rpc_listen).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!(
                "error: failed to bind local JSON-RPC listener {}: {e}",
                config.rpc_listen
            );
            std::process::exit(1);
        }
    };
    let rpc_url = format!("http://{}", config.rpc_listen);

    if let Some(ws_addr) = config.wallet_ws {
        if let Err(e) = wallet_ws::spawn_wallet_ws_server(
            Arc::clone(&state),
            ws_addr,
            config.wallet_ws_allow_any_origin,
        )
        .await
        {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }

    let lb_snap = Arc::new(RwLock::new(tui::LeaderboardSnapshot::default()));
    if config.leaderboard && config.network == Network::Mainnet {
        tui::spawn_leaderboard_loop(Arc::clone(&state), identity.clone(), Arc::clone(&lb_snap));
    }

    if config.mesh.enabled {
        if let Err(e) = state.mesh_controller.start(Arc::clone(&state)).await {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }

    if use_tui {
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        tui::run_tui(
            Arc::clone(&state),
            identity,
            lb_snap,
            config.leaderboard && config.network == Network::Mainnet,
        )
        .await;
        return;
    }

    println!(
        "\nChallenger Light — Zero-Trust XRPL Light Node ({})\n  \
         Callsign:   {} (id: {})\n  \
         JSON-RPC:   {rpc_url}  (POST / or /rpc)\n  \
         Health:     {rpc_url}/health\n  \
         Methods:    server_info, server_state, fee, ping, ledger, ledger_closed, ledger_current, account_info, account_objects, account_lines, ledger_entry, submit, tx, tx_set, verify_witness\n  \
         Quick test: curl -s {rpc_url} -H 'Content-Type: application/json' -d '{{\"method\":\"server_info\",\"params\":[{{}}]}}'\n",
        config.network.as_str(),
        identity.callsign,
        &identity.node_id[..8],
    );
    if let Some(ws_addr) = config.wallet_ws {
        println!(
            "  Wallet WS:  ws://{ws_addr}  (rippled-compatible WebSocket for Xaman / Crossmark / GemWallet / xrpl.js)\n"
        );
    }
    if config.mesh.enabled {
        println!(
            "  Mesh Relay: http://{}  (GET /health, /ready, /rpc WS; POST / or /rpc; public_url={}, region={})\n",
            config.mesh.listen,
            config.mesh.public_url.as_deref().unwrap_or("none"),
            config.mesh.region.as_deref().unwrap_or("auto"),
        );
    }
    if let Some(pk) = proposer_pubkey_banner {
        println!(
            "  Stateless:  ENABLED (on-device P2P proposer, zero third-party hub)\n  \
             Proposer:   {pk}\n"
        );
    }
    if config.stateless_verify {
        println!(
            "  ShadowVal:  ENABLED (--stateless-verify: 0-DB xrpl-tx-engine + SparseSHAMap LWR\\0 verification)\n"
        );
    }
    info!(
        rpc_url = %rpc_url,
        network = config.network.as_str(),
        callsign = %identity.callsign,
        stateless_propose = config.stateless_propose,
        stateless_verify = config.stateless_verify,
        "challenger-light zero-trust local JSON-RPC ready"
    );

    if let Err(e) = axum::serve(listener, app).await {
        eprintln!("error: local JSON-RPC server failed: {e}");
        std::process::exit(1);
    }
}

fn unl_fetch_sleep_duration(
    succeeded: bool,
    unl_count: usize,
    consecutive_failures: u32,
    refresh_jitter: Duration,
) -> Duration {
    if succeeded && unl_count > 0 {
        return UNL_REFRESH_INTERVAL + refresh_jitter;
    }
    let shift = consecutive_failures.saturating_sub(1).min(4);
    let secs = UNL_RETRY_BASE_SECS
        .saturating_mul(1u64 << shift)
        .min(UNL_RETRY_MAX_SECS);
    Duration::from_secs(secs)
}

fn unl_refresh_jitter() -> Duration {
    let mut buf = [0u8; 8];
    let raw = if openssl::rand::rand_bytes(&mut buf).is_ok() {
        u64::from_le_bytes(buf)
    } else {
        u64::from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .subsec_nanos(),
        )
    };
    Duration::from_millis(raw % (UNL_REFRESH_JITTER_MAX_SECS * 1_000))
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn ripple_epoch_now() -> u32 {
    unix_now_secs().saturating_sub(RIPPLE_EPOCH_OFFSET) as u32
}

fn is_header_stale(close_time: u32, now_unix_secs: u64, max_tip_age_secs: u64) -> bool {
    let hdr_unix = RIPPLE_EPOCH_OFFSET.saturating_add(u64::from(close_time));
    now_unix_secs.saturating_sub(hdr_unix) > max_tip_age_secs
}

/// Per-peer rate limiter and bounded hash deduplicator for inbound `TMManifests` frames.
#[derive(Default)]
struct ManifestIngestGuard {
    per_peer: HashMap<PeerId, (Instant, usize)>,
    seen_set: HashSet<[u8; 32]>,
    seen_order: VecDeque<[u8; 32]>,
}

impl ManifestIngestGuard {
    fn allow_peer_item(&mut self, peer_id: PeerId, now: Instant) -> bool {
        if !self.per_peer.contains_key(&peer_id)
            && self.per_peer.len() >= MAX_MANIFEST_RATE_TRACKED_PEERS
        {
            self.per_peer.retain(|_, (start, _)| {
                now.saturating_duration_since(*start) < MANIFEST_RATE_WINDOW
            });
            if self.per_peer.len() >= MAX_MANIFEST_RATE_TRACKED_PEERS {
                if let Some((&oldest_peer, _)) = self.per_peer.iter().min_by_key(|(_, (t, _))| *t) {
                    self.per_peer.remove(&oldest_peer);
                }
            }
        }
        let entry = self.per_peer.entry(peer_id).or_insert((now, 0));
        if now.saturating_duration_since(entry.0) >= MANIFEST_RATE_WINDOW {
            *entry = (now, 0);
        }
        if entry.1 >= MAX_MANIFESTS_PER_PEER_WINDOW {
            return false;
        }
        entry.1 += 1;
        true
    }

    fn mark_seen_if_new(&mut self, digest: [u8; 32]) -> bool {
        if !self.seen_set.insert(digest) {
            return false;
        }
        if self.seen_order.len() >= MAX_MANIFEST_DEDUP_ENTRIES {
            if let Some(evicted) = self.seen_order.pop_front() {
                self.seen_set.remove(&evicted);
            }
        }
        self.seen_order.push_back(digest);
        true
    }
}

/// Bounds, deduplicates, UNL/publisher pre-filters, and cryptographically pre-verifies inbound
/// `TMManifest` blobs completely outside `LightVerifier`'s exclusive write lock.
///
/// Returns `(verified_blobs, sig_verifications_performed)`.
fn prefilter_and_verify_manifests(
    peer_id: PeerId,
    now: Instant,
    guard: &mut ManifestIngestGuard,
    trusted_keys: &HashSet<Vec<u8>>,
    pinned_publisher: Option<&[u8; 33]>,
    raw_manifests: Vec<Vec<u8>>,
) -> (Vec<Vec<u8>>, usize) {
    let mut verified = Vec::new();
    let mut sig_verifications = 0usize;

    for raw in raw_manifests.into_iter().take(MAX_MANIFESTS_PER_MESSAGE) {
        if !guard.allow_peer_item(peer_id, now) {
            break;
        }
        if raw.is_empty() || raw.len() > MAX_MANIFEST_BYTES {
            continue;
        }
        let Ok(obj) = xrpl_codec::deserialize_with_options(&raw, true) else {
            continue;
        };
        if obj
            .iter()
            .any(|(f, _)| !f.is_signing && *f != sf::SIGNATURE && *f != sf::MASTER_SIGNATURE)
        {
            continue;
        }
        let Some(pub_bytes) = obj.get_vl(&sf::PUBLIC_KEY) else {
            continue;
        };
        let Ok(master) = xrpl_crypto::NodePublicKey::from_slice(pub_bytes) else {
            continue;
        };
        let is_publisher = pinned_publisher.is_some_and(|p| p == master.as_bytes());
        if !is_publisher && !trusted_keys.contains(master.as_bytes().as_slice()) {
            // Non-UNL, non-publisher manifest: skip BEFORE dedup recording and signature
            // verification so a validator entering the UNL later is not suppressed.
            continue;
        }
        let digest = xrpl_crypto::sha512_half(&raw);
        if !guard.mark_seen_if_new(digest) {
            continue;
        }
        let Some(sequence) = obj.get_u32(&sf::SEQUENCE) else {
            continue;
        };
        let Ok(payload) = xrpl_codec::serialize_for_signing(&obj) else {
            continue;
        };
        let Some(master_sig) = obj.get_vl(&sf::MASTER_SIGNATURE) else {
            continue;
        };
        sig_verifications += 1;
        if !master.verify_prefixed(xrpl_crypto::HashPrefix::Manifest, &[&payload], master_sig) {
            continue;
        }
        if sequence == u32::MAX {
            if obj.get_vl(&sf::SIGNING_PUB_KEY).is_some() || obj.get_vl(&sf::SIGNATURE).is_some() {
                continue;
            }
        } else {
            let Some(signing_bytes) = obj.get_vl(&sf::SIGNING_PUB_KEY) else {
                continue;
            };
            let Ok(signing_key) = xrpl_crypto::NodePublicKey::from_slice(signing_bytes) else {
                continue;
            };
            let Some(sig) = obj.get_vl(&sf::SIGNATURE) else {
                continue;
            };
            sig_verifications += 1;
            if !signing_key.verify_prefixed(xrpl_crypto::HashPrefix::Manifest, &[&payload], sig) {
                continue;
            }
        }
        verified.push(raw);
    }

    (verified, sig_verifications)
}

async fn run_peer_connector(state: Arc<ClientState>) {
    let mut attempt: u64 = 0;
    loop {
        let current = state.overlay.peers().await;
        if current.len() < state.config.max_peers {
            if current.len() < state.config.peers.len().min(state.config.max_peers) {
                for target in &state.config.peers {
                    let connected: HashSet<SocketAddr> = state
                        .overlay
                        .peers()
                        .await
                        .into_iter()
                        .map(|p| p.addr)
                        .collect();
                    if let Ok(addrs) = lookup_host(target).await {
                        for addr in addrs {
                            if connected.contains(&addr) {
                                continue;
                            }
                            info!(target = %target, addr = %addr, "dialing XRPL hub");
                            match state
                                .overlay
                                .connect_with_mode(addr, TransportMode::Tls)
                                .await
                            {
                                Ok(id) => {
                                    info!(peer_id = %id, addr = %addr, "connected to hub");
                                    break;
                                }
                                Err(e) => warn!(addr = %addr, error = %e, "hub dial failed"),
                            }
                        }
                    }
                }
            }
            while state.overlay.peers().await.len() < state.config.max_peers {
                let next = { state.discovered_peers.lock().await.pop_front() };
                let Some(addr) = next else { break };
                let connected: HashSet<SocketAddr> = state
                    .overlay
                    .peers()
                    .await
                    .into_iter()
                    .map(|p| p.addr)
                    .collect();
                if connected.contains(&addr) {
                    continue;
                }
                if let Ok(id) = state
                    .overlay
                    .connect_with_mode(addr, TransportMode::Tls)
                    .await
                {
                    info!(peer_id = %id, addr = %addr, "connected to discovered peer");
                }
            }
        }
        attempt += 1;
        let sleep_secs = if state.overlay.peers().await.is_empty() {
            (attempt * 2).min(15)
        } else {
            attempt = 0;
            20
        };
        tokio::time::sleep(Duration::from_secs(sleep_secs)).await;
    }
}

async fn run_overlay_loop(
    state: Arc<ClientState>,
    mut event_rx: xrpl_overlay::OverlayEventReceiver,
) {
    let mut header_requests = HeaderRequestTracker::default();
    let mut recent_signed = RecentSignedMessages::new(RECENT_SIGNED_MESSAGES_CAPACITY);
    let mut manifest_guard = ManifestIngestGuard::default();
    let pinned_publisher_bytes: Option<[u8; 33]> = hex::decode(&state.config.publisher_key)
        .ok()
        .and_then(|v| v.try_into().ok());
    let mut first_quorum_logged = false;
    let mut retry_tick = tokio::time::interval(HEADER_RETRY_TICK_INTERVAL);
    retry_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        let event = tokio::select! {
            ev = event_rx.recv() => match ev {
                Some(ev) => ev,
                None => break,
            },
            _ = retry_tick.tick() => {
                let missing_tip = {
                    let v = state.verifier.read().await;
                    v.latest_quorum_tip()
                        .map(|(h, _)| h)
                        .filter(|h| v.header_by_hash(h).is_none())
                };
                if let Some(arr) = missing_tip {
                    let lh = Hash256(arr);
                    let peers = state.overlay.peers().await;
                    let now = Instant::now();
                    for peer in peers {
                        if header_requests.can_request(lh, peer.id, true, now)
                            && request_ledger_header(&state.overlay, peer.id, lh).await
                        {
                            header_requests.record_request(lh, peer.id, now);
                            state.header_requests.sent.fetch_add(1, Ordering::Relaxed);
                            break;
                        }
                    }
                }
                continue;
            }
        };
        match event {
            OverlayEvent::PeerConnected(info) => {
                if let Some(hash) = info.closed_ledger {
                    request_ledger_header(&state.overlay, info.id, hash).await;
                }
            }
            OverlayEvent::Message {
                peer_id, message, ..
            } => match message {
                PeerMessage::Transaction(tx) => {
                    if state.config.stateless_propose {
                        let _ = state
                            .proposer
                            .lock()
                            .await
                            .ingest_p2p_transaction(&tx.raw_transaction);
                    }
                }
                PeerMessage::ProposeSet(prop) => {
                    if !state.config.verify_proposals {
                        continue;
                    }
                    if let Ok(wire) = try_pack_proposal_wire(
                        prop.propose_seq,
                        prop.close_time,
                        prop.previous_ledger.as_bytes(),
                        prop.current_tx_hash.as_bytes(),
                        &prop.node_pub_key,
                        &prop.signature,
                    ) {
                        let key = xrpl_crypto::sha512_half(&wire);
                        if recent_signed.get(&key).is_some() {
                            state
                                .duplicate_signed_messages
                                .fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                        let res = state.verifier.write().await.verify_proposal_bytes(&wire);
                        if res.is_ok_and(|r| r.valid_sig && r.in_unl) {
                            recent_signed.insert(key, None);
                        }
                    }
                }
                PeerMessage::Validation(val) => {
                    if val.validation.len() > 2048 {
                        continue;
                    }
                    let key = xrpl_crypto::sha512_half(&val.validation);
                    if let Some(remembered) = recent_signed.get(&key) {
                        state
                            .duplicate_signed_messages
                            .fetch_add(1, Ordering::Relaxed);
                        // The signature is not re-checked, but this peer's copy must still be
                        // able to trigger a header fetch from this peer. Otherwise a peer that
                        // relays validations first and withholds headers could stall the tip.
                        if let Some(arr) = remembered {
                            let wants_header = {
                                let v = state.verifier.read().await;
                                v.is_quorum_validated(&arr) && v.header_by_hash(&arr).is_none()
                            };
                            if wants_header {
                                request_header_if_due(
                                    &state,
                                    &mut header_requests,
                                    Hash256(arr),
                                    peer_id,
                                    true,
                                )
                                .await;
                            }
                        }
                        continue;
                    }
                    let res = state
                        .verifier
                        .write()
                        .await
                        .verify_validation_bytes_at(&val.validation, ripple_epoch_now());
                    if let Ok(vr) = res {
                        // Act only on validations whose signature was checked and is valid.
                        if !vr.valid_sig {
                            continue;
                        }
                        // Cache only UNL-counted validations so messages seen before the UNL or
                        // a validator manifest loads can still be counted when relayed again.
                        let Some(arr) = vr.ledger_hash_bytes() else {
                            continue;
                        };
                        if vr.on_unl {
                            recent_signed.insert(key, Some(arr));
                        }
                        if vr.quorum_met && !first_quorum_logged {
                            first_quorum_logged = true;
                            info!(
                                ledger_seq = vr.ledger_seq,
                                quorum = format!("{}/{}", vr.quorum_count, vr.quorum_required),
                                rpc_url = %format!("http://{}", state.config.rpc_listen),
                                "80% UNL quorum reached — ready for zero-trust JSON-RPC queries"
                            );
                        }
                        if vr.valid_sig && vr.on_unl {
                            let lh = Hash256(arr);
                            let need_header =
                                state.verifier.read().await.header_by_hash(&arr).is_none();
                            if need_header {
                                request_header_if_due(
                                    &state,
                                    &mut header_requests,
                                    lh,
                                    peer_id,
                                    vr.quorum_met,
                                )
                                .await;
                            } else if vr.quorum_met {
                                maybe_broadcast_quorum_ledger(&state).await;
                                if state.config.stateless_verify {
                                    maybe_spawn_stateless_verify(&state).await;
                                }
                            }
                            if vr.quorum_met && state.config.stateless_propose {
                                let prop_res = state
                                    .proposer
                                    .lock()
                                    .await
                                    .build_and_sign_proposal(arr, ripple_epoch_now());
                                match prop_res {
                                    Ok(Some(prop)) => {
                                        let tx_hash = hex::encode(prop.current_tx_hash.as_bytes());
                                        let sent = state
                                            .overlay
                                            .broadcast(&PeerMessage::ProposeSet(prop))
                                            .await;
                                        info!(
                                            parent_seq = vr.ledger_seq,
                                            tx_set = %tx_hash,
                                            peers_sent = sent,
                                            "broadcast on-device stateless PRP\\0 proposal directly to P2P peers"
                                        );
                                    }
                                    Ok(None) => {}
                                    Err(e) => {
                                        warn!(error = %e, "stateless proposal build failed")
                                    }
                                }
                            }
                        }
                    }
                }
                PeerMessage::StatusChange(st) => {
                    if let Some(lh) = st.ledger_hash {
                        let (need_header, quorum_met) = {
                            let v = state.verifier.read().await;
                            (
                                v.header_by_hash(&lh.0).is_none(),
                                v.is_quorum_validated(&lh.0),
                            )
                        };
                        if need_header {
                            let now = Instant::now();
                            if header_requests.can_request(lh, peer_id, quorum_met, now)
                                && request_ledger_header(&state.overlay, peer_id, lh).await
                            {
                                header_requests.record_request(lh, peer_id, now);
                                state.header_requests.sent.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }
                }
                PeerMessage::Manifests(manifests) => {
                    let trusted_keys = state.verifier.read().await.trusted_signer_keys();
                    let raw_list: Vec<Vec<u8>> =
                        manifests.list.into_iter().map(|m| m.stobject).collect();
                    let (verified, _sig_checks) = prefilter_and_verify_manifests(
                        peer_id,
                        Instant::now(),
                        &mut manifest_guard,
                        &trusted_keys,
                        pinned_publisher_bytes.as_ref(),
                        raw_list,
                    );
                    if !verified.is_empty() {
                        let mut updated = false;
                        for blob in verified {
                            let mut v = state.verifier.write().await;
                            if v.ingest_manifest_bytes(&blob) {
                                updated = true;
                            }
                        }
                        if updated {
                            let signers = state.verifier.read().await.trusted_signing_keys();
                            state.overlay.set_trusted_signers(signers);
                        }
                    }
                }
                PeerMessage::Endpoints(eps) => {
                    let mut guard = state.discovered_peers.lock().await;
                    for ep in eps.endpoints_v2 {
                        if let Ok(addr) = ep.endpoint.parse::<SocketAddr>() {
                            let canon_ip = addr.ip().to_canonical();
                            if is_public_ip(canon_ip)
                                && addr.port() != 0
                                && !guard
                                    .iter()
                                    .any(|existing| existing.ip().to_canonical() == canon_ip)
                            {
                                if guard.len() >= 64 {
                                    guard.pop_front();
                                }
                                guard.push_back(SocketAddr::new(canon_ip, addr.port()));
                            }
                        }
                    }
                }
                PeerMessage::LedgerData(data) => {
                    if data.info_type == TMLedgerInfoType::LiBase {
                        if let Some(first) = data.nodes.first() {
                            if let Some(raw_118) = extract_raw_header(&first.nodedata) {
                                let verified_hdr = state
                                    .verifier
                                    .write()
                                    .await
                                    .verify_ledger_header_bytes(raw_118)
                                    .ok();
                                if verified_hdr.is_some() {
                                    maybe_broadcast_quorum_ledger(&state).await;
                                    if state.config.stateless_verify {
                                        maybe_spawn_stateless_verify(&state).await;
                                    }
                                }
                            }
                        }
                    } else if matches!(
                        data.info_type,
                        TMLedgerInfoType::LiAsNode | TMLedgerInfoType::LiTxNode
                    ) {
                        if let Some(cookie) = data.request_cookie {
                            let raw_waiter = {
                                let mut g = state.pending_raw_ledger_data.lock().await;
                                if g.get(&cookie).is_some_and(|(pid, _)| *pid == peer_id) {
                                    g.remove(&cookie).map(|(_, tx)| tx)
                                } else {
                                    None
                                }
                            };
                            if let Some(raw_tx) = raw_waiter {
                                let _ = raw_tx.send(data);
                            } else {
                                let proof_waiter = {
                                    let mut g = state
                                        .cookie_to_proof
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                                    if g.get(&cookie).is_some_and(|(pid, _, _)| *pid == peer_id) {
                                        g.remove(&cookie).map(|(_, pk, tx)| (pk, tx))
                                    } else {
                                        None
                                    }
                                };
                                if let Some((proof_key, tx)) = proof_waiter {
                                    let resp = ledger_data_to_proof_response(proof_key, data);
                                    let _ = tx.send(resp);
                                }
                            }
                        }
                    }
                }
                PeerMessage::ProofPathResponse(resp) => {
                    if resp.error.is_some() {
                        continue;
                    }
                    let key = (resp.ledger_hash, resp.key, resp.map_type);
                    if !state.pending_proofs.lock().await.contains_key(&key) {
                        continue;
                    }
                    let total_bytes = resp
                        .ledger_header
                        .as_ref()
                        .map_or(0, Vec::len)
                        .saturating_add(resp.path.iter().map(Vec::len).sum::<usize>());
                    if resp.path.len() > 64 || total_bytes > 128 * 1024 {
                        continue;
                    }
                    let waiters = state.pending_proofs.lock().await.remove(&key);
                    if let Some(waiters) = waiters {
                        for tx in waiters {
                            let _ = tx.send(resp.clone());
                        }
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }
}

/// Bounded memory of recently verified validation and proposal payloads, keyed by
/// `sha512_half` of the exact wire bytes, so a copy relayed by a second peer is not verified again.
struct RecentSignedMessages {
    current: HashMap<[u8; 32], Option<[u8; 32]>>,
    previous: HashMap<[u8; 32], Option<[u8; 32]>>,
    capacity: usize,
}

impl RecentSignedMessages {
    fn new(capacity: usize) -> Self {
        Self {
            current: HashMap::new(),
            previous: HashMap::new(),
            capacity,
        }
    }

    /// Returns `None` if `key` is not remembered, otherwise the ledger hash stored with it
    /// (`Some(hash)` for a validation, `None` for a proposal).
    fn get(&self, key: &[u8; 32]) -> Option<Option<[u8; 32]>> {
        self.current
            .get(key)
            .or_else(|| self.previous.get(key))
            .copied()
    }

    fn insert(&mut self, key: [u8; 32], ledger_hash: Option<[u8; 32]>) {
        if self.current.len() >= self.capacity {
            self.previous = std::mem::take(&mut self.current);
        }
        self.current.insert(key, ledger_hash);
    }
}

/// Counters for ledger-header requests, reported by `/health`.
///
/// `sent` counts successfully dispatched `TMGetLedger(liBase)` requests; `deduplicated` counts
/// post-quorum validation bursts suppressed by the per-peer cooldown.
#[derive(Default)]
struct HeaderRequestStats {
    sent: AtomicU64,
    deduplicated: AtomicU64,
}

/// Decides when a ledger-header request (`TMGetLedger liBase`) goes to a peer.
#[derive(Default)]
struct HeaderRequestTracker {
    asked: HashMap<Hash256, Vec<(PeerId, Instant)>>,
    order: VecDeque<Hash256>,
}

impl HeaderRequestTracker {
    /// Returns `true` if `peer` is permitted to be asked for the header of `hash` at `now`.
    ///
    /// Call [`Self::record_request`] only after the overlay dispatch succeeds so failed sends do
    /// not consume the cooldown window.
    fn can_request(&self, hash: Hash256, peer: PeerId, quorum_met: bool, now: Instant) -> bool {
        let Some(asked) = self.asked.get(&hash) else {
            return true;
        };
        if asked.is_empty() {
            return true;
        }
        if !quorum_met {
            return false;
        }
        match asked.iter().find(|(p, _)| *p == peer) {
            Some((_, last)) => now.saturating_duration_since(*last) >= HEADER_REREQUEST_INTERVAL,
            None => true,
        }
    }

    /// Records a successfully dispatched header request for `(hash, peer)` at `now`, enforcing
    /// FIFO hash eviction at [`MAX_TRACKED_HEADER_REQUESTS`] and a per-hash peer cap of
    /// [`MAX_TRACKED_PEERS_PER_HASH`].
    fn record_request(&mut self, hash: Hash256, peer: PeerId, now: Instant) {
        if !self.asked.contains_key(&hash) {
            while self.asked.len() >= MAX_TRACKED_HEADER_REQUESTS {
                let Some(oldest) = self.order.pop_front() else {
                    break;
                };
                self.asked.remove(&oldest);
            }
            self.order.push_back(hash);
        }
        let asked = self.asked.entry(hash).or_default();
        if let Some((_, last)) = asked.iter_mut().find(|(p, _)| *p == peer) {
            *last = now;
            return;
        }
        if asked.len() >= MAX_TRACKED_PEERS_PER_HASH {
            asked.remove(0);
        }
        asked.push((peer, now));
    }

    #[cfg(test)]
    fn should_request(
        &mut self,
        hash: Hash256,
        peer: PeerId,
        quorum_met: bool,
        now: Instant,
    ) -> bool {
        if !self.can_request(hash, peer, quorum_met, now) {
            return false;
        }
        self.record_request(hash, peer, now);
        true
    }
}

/// Asks `peer_id` for the header of ledger `lh` if the tracker allows it, and keeps the
/// `/health` header-request counters.
async fn request_header_if_due(
    state: &Arc<ClientState>,
    tracker: &mut HeaderRequestTracker,
    lh: Hash256,
    peer_id: PeerId,
    quorum_met: bool,
) {
    let now = Instant::now();
    if tracker.can_request(lh, peer_id, quorum_met, now) {
        // Count and start the cooldown only when the request was actually dispatched.
        if request_ledger_header(&state.overlay, peer_id, lh).await {
            tracker.record_request(lh, peer_id, now);
            state.header_requests.sent.fetch_add(1, Ordering::Relaxed);
        }
    } else if quorum_met {
        state
            .header_requests
            .deduplicated
            .fetch_add(1, Ordering::Relaxed);
    }
}

fn extract_raw_header(raw: &[u8]) -> Option<&[u8]> {
    if raw.len() == LEDGER_HEADER_RAW_LEN {
        Some(raw)
    } else if raw.len() == LEDGER_HEADER_HASHED_LEN {
        Some(&raw[..LEDGER_HEADER_RAW_LEN])
    } else {
        None
    }
}

async fn maybe_broadcast_quorum_ledger(state: &Arc<ClientState>) {
    if state.ledger_tx.receiver_count() == 0 {
        return;
    }
    let (fee_base, reserve_base, reserve_inc) = wallet_ws::peek_cached_fee_settings(state).await;
    let event = {
        let v = state.verifier.read().await;
        let Some(h) = v.latest_quorum_header() else {
            return;
        };
        let prev = state.last_broadcast_seq.load(Ordering::Relaxed);
        if h.ledger_seq <= prev {
            return;
        }
        if state
            .last_broadcast_seq
            .compare_exchange(prev, h.ledger_seq, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        wallet_ws::LedgerClosedEvent {
            ledger_seq: h.ledger_seq,
            ledger_hash: hex::encode(h.hash).to_uppercase(),
            close_time: h.close_time,
            validated_ledgers: wallet_ws::validated_ledgers_range(&v),
            fee_base,
            reserve_base,
            reserve_inc,
        }
    };
    let _ = state.ledger_tx.send(event);
}

async fn maybe_spawn_stateless_verify(state: &Arc<ClientState>) {
    let pair = {
        let v = state.verifier.read().await;
        let Some(target) = v.latest_quorum_header().cloned() else {
            return;
        };
        if target.ledger_seq <= state.verify_stats.last_verified_seq.load(Ordering::Relaxed) {
            return;
        }
        let Some(parent) = v.header_by_hash(&target.parent_hash).cloned() else {
            return;
        };
        (parent, target)
    };
    if state
        .verify_stats
        .in_flight
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    let st = Arc::clone(state);
    tokio::spawn(async move {
        verify_closed_ledger_stateless(Arc::clone(&st), pair.0, pair.1).await;
        st.verify_stats.in_flight.store(false, Ordering::Release);
    });
}

type PendingRawLedgerData = Mutex<HashMap<u32, (PeerId, oneshot::Sender<TMLedgerData>)>>;

/// Removes a `pending_raw_ledger_data` entry when dropped, so a request that is cancelled
/// (for example by a deadline around the whole fetch) does not leave its cookie behind.
struct PendingRawCookie {
    map: Arc<PendingRawLedgerData>,
    cookie: u32,
}

impl Drop for PendingRawCookie {
    fn drop(&mut self) {
        if let Ok(mut pending) = self.map.try_lock() {
            pending.remove(&self.cookie);
        } else if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let (map, cookie) = (Arc::clone(&self.map), self.cookie);
            runtime.spawn(async move {
                map.lock().await.remove(&cookie);
            });
        }
    }
}

async fn fetch_raw_ledger_data(
    state: &Arc<ClientState>,
    ledger_hash: [u8; 32],
    itype: TMLedgerInfoType,
    node_ids: Vec<[u8; 33]>,
) -> Result<TMLedgerData, String> {
    fetch_raw_ledger_data_with_depth(state, ledger_hash, itype, node_ids, 1, None).await
}

async fn fetch_raw_ledger_data_with_depth(
    state: &Arc<ClientState>,
    ledger_hash: [u8; 32],
    itype: TMLedgerInfoType,
    node_ids: Vec<[u8; 33]>,
    query_depth: u32,
    required_node_id: Option<SHAMapNodeID>,
) -> Result<TMLedgerData, String> {
    let peers = state.overlay.peers().await;
    if peers.is_empty() {
        return Err("no connected XRPL peers".to_owned());
    }
    let start_idx = state.proof_rr.fetch_add(1, Ordering::Relaxed) % peers.len();
    let mut last_err = "timed out waiting for peer ledger data".to_owned();

    for offset in 0..peers.len() {
        let peer_id = peers[(start_idx + offset) % peers.len()].id;
        let is_last = offset + 1 == peers.len();
        let timeout = if is_last {
            PROOF_TIMEOUT
        } else {
            PROOF_FIRST_TRY
        };

        let mut rnd_bytes = [0u8; 4];
        openssl::rand::rand_bytes(&mut rnd_bytes)
            .map_err(|e| format!("CSPRNG failed generating ledger-data cookie: {e}"))?;
        let cookie = ((u32::from_ne_bytes(rnd_bytes)
            ^ (state.next_cookie.fetch_add(1, Ordering::Relaxed) as u32))
            & 0x7fff_ffff)
            .max(1);
        let (tx, rx) = oneshot::channel();
        state
            .pending_raw_ledger_data
            .lock()
            .await
            .insert(cookie, (peer_id, tx));
        let _pending = PendingRawCookie {
            map: Arc::clone(&state.pending_raw_ledger_data),
            cookie,
        };

        let req = PeerMessage::GetLedger(TMGetLedger {
            itype,
            ltype: Some(TMLedgerType::LtClosed),
            ledger_hash: Some(Hash256(ledger_hash)),
            ledger_seq: None,
            node_ids: node_ids.clone(),
            request_cookie: Some(u64::from(cookie)),
            query_type: None,
            query_depth: Some(query_depth),
        });
        if state.overlay.send_to(peer_id, &req).await.is_err() {
            last_err = "failed to send ledger data request to peer".to_owned();
            continue;
        }
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(resp)) => {
                if let Some(err) = resp.error {
                    last_err = format!("peer ledger data error: {err:?}");
                    continue;
                }
                if resp.ledger_hash != Hash256(ledger_hash) || resp.info_type != itype {
                    last_err =
                        "peer returned ledger data for mismatched hash or info_type".to_owned();
                    continue;
                }
                if resp.nodes.is_empty() {
                    last_err = "peer returned empty ledger data".to_owned();
                    continue;
                }
                if let Some(target_id) = required_node_id {
                    let has_matching = resp.nodes.iter().any(|n| {
                        n.resolve_node_id().ok().flatten() == Some(target_id)
                            && DecodedNode::from_wire_bytes(&n.nodedata).is_ok()
                    });
                    if !has_matching {
                        last_err = "peer returned no matching decodable SHAMap node".to_owned();
                        continue;
                    }
                }
                return Ok(resp);
            }
            Ok(Err(_)) => {
                last_err = "ledger data request cancelled".to_owned();
            }
            Err(_) => {
                last_err = "timed out waiting for peer ledger data".to_owned();
            }
        }
    }
    Err(last_err)
}

/// Fetches and proves the transaction set of `target` from connected peers.
async fn fetch_proven_tx_set(
    state: &Arc<ClientState>,
    target: &LedgerHeader,
    stats: &mut tx_set::Stats,
) -> Result<Vec<tx_set::TxEntry>, tx_set::TxSetFail> {
    let ledger_hash = target.hash;
    tx_set::fetch_tx_set(target.tx_hash, &tx_set::Limits::default(), stats, |ids| {
        let st = Arc::clone(state);
        async move {
            let data =
                fetch_raw_ledger_data(&st, ledger_hash, TMLedgerInfoType::LiTxNode, ids).await?;
            if let Some(err) = data.error {
                return Err(format!("peer LiTxNode error: {err:?}"));
            }
            Ok(data.nodes)
        }
    })
    .await
}

async fn fetch_ledger_txs_from_peers(
    state: &Arc<ClientState>,
    target: &LedgerHeader,
) -> Result<Vec<Vec<u8>>, tx_set::TxSetFail> {
    let mut stats = tx_set::Stats::default();
    let seq = target.ledger_seq;
    let res = fetch_proven_tx_set(state, target, &mut stats).await;
    match &res {
        Ok(entries) => debug!(seq, txs = entries.len(), %stats, "tx_set proven"),
        Err(e) => warn!(seq, error = %e, %stats, "stateless-verify: failed to fetch tx_set"),
    }
    res.map(|entries| entries.into_iter().map(|e| e.tx).collect())
}

#[derive(Clone)]
struct P2pWitnessFetcher {
    state: Arc<ClientState>,
    parent_hash: [u8; 32],
    rt: tokio::runtime::Handle,
}

impl std::fmt::Debug for P2pWitnessFetcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("P2pWitnessFetcher")
            .field("parent_hash", &hex::encode(self.parent_hash))
            .finish()
    }
}

impl stateless_exec::WitnessFetcher for P2pWitnessFetcher {
    fn fetch_proof(&self, key: &[u8; 32]) -> Result<Vec<Vec<u8>>, String> {
        let resp = self.rt.block_on(fetch_proof_from_peers(
            &self.state,
            self.parent_hash,
            *key,
            TMLedgerMapType::LmAccountState,
        ))?;
        if let Some(err) = resp.error {
            return Err(format!("peer proof error: {err:?}"));
        }
        Ok(resp.path)
    }

    fn fetch_node(&self, node_id: SHAMapNodeID) -> Result<DecodedNode, String> {
        let data = self.rt.block_on(fetch_raw_ledger_data_with_depth(
            &self.state,
            self.parent_hash,
            TMLedgerInfoType::LiAsNode,
            vec![node_id.to_bytes()],
            0,
            Some(node_id),
        ))?;
        if let Some(err) = data.error {
            return Err(format!("peer node error: {err:?}"));
        }
        for node in &data.nodes {
            if node.resolve_node_id().ok().flatten() == Some(node_id) {
                if let Ok(decoded) = DecodedNode::from_wire_bytes(&node.nodedata) {
                    return Ok(decoded);
                }
            }
        }
        Err("peer returned no matching decodable LiAsNode".to_owned())
    }
}

async fn verify_closed_ledger_stateless(
    state: Arc<ClientState>,
    parent: LedgerHeader,
    target: LedgerHeader,
) {
    let seq = target.ledger_seq;
    let txs = match fetch_ledger_txs_from_peers(&state, &target).await {
        Ok(t) => t,
        Err(e) => {
            state
                .verify_stats
                .ledgers_failed
                .fetch_add(1, Ordering::Relaxed);
            *state.verify_stats.last_error.lock().await = Some(format!("seq {seq} tx fetch: {e}"));
            return;
        }
    };

    let fetcher = P2pWitnessFetcher {
        state: Arc::clone(&state),
        parent_hash: parent.hash,
        rt: tokio::runtime::Handle::current(),
    };
    let target_clone = target.clone();
    let tx_network_id = Some(state.config.network.tx_network_id());
    let exec_res = tokio::task::spawn_blocking(move || {
        stateless_exec::execute_stateless_ledger(
            &parent,
            target_clone.close_time,
            target_clone.close_time_resolution,
            target_clone.close_flags,
            tx_network_id,
            &txs,
            fetcher,
        )
    })
    .await;

    match exec_res {
        Ok(Ok(report)) => {
            state
                .verify_stats
                .ledgers_verified
                .fetch_add(1, Ordering::Relaxed);
            state
                .verify_stats
                .last_verified_seq
                .store(seq, Ordering::Relaxed);
            state
                .verify_stats
                .last_elapsed_ms
                .store(report.elapsed_ms, Ordering::Relaxed);
            state
                .verify_stats
                .last_witness_fetches
                .store(report.witness_fetches, Ordering::Relaxed);

            if report.computed_header.hash == target.hash {
                state
                    .verify_stats
                    .ledgers_matched
                    .fetch_add(1, Ordering::Relaxed);
                *state.verify_stats.last_error.lock().await = None;
                info!(
                    seq,
                    tx_applied = report.tx_applied,
                    tx_failed = report.tx_failed,
                    witness_fetches = report.witness_fetches,
                    elapsed_ms = report.elapsed_ms,
                    ledger_hash = %hex::encode(report.computed_header.hash).to_uppercase(),
                    "stateless-verify: EXACT LWR\\0 LEDGER HASH MATCH (0-DB shadow validation)"
                );
            } else {
                state
                    .verify_stats
                    .ledgers_mismatched
                    .fetch_add(1, Ordering::Relaxed);
                let msg = format!(
                    "seq {seq} hash mismatch: computed {} != quorum {}",
                    hex::encode(report.computed_header.hash),
                    hex::encode(target.hash)
                );
                *state.verify_stats.last_error.lock().await = Some(msg.clone());
                warn!(
                    seq,
                    computed_account = %hex::encode(report.computed_header.account_hash),
                    quorum_account = %hex::encode(target.account_hash),
                    computed_tx = %hex::encode(report.computed_header.tx_hash),
                    quorum_tx = %hex::encode(target.tx_hash),
                    witness_fetches = report.witness_fetches,
                    elapsed_ms = report.elapsed_ms,
                    "{msg}"
                );
            }
        }
        Ok(Err(e)) => {
            state
                .verify_stats
                .ledgers_failed
                .fetch_add(1, Ordering::Relaxed);
            *state.verify_stats.last_error.lock().await = Some(format!("seq {seq}: {e}"));
            warn!(seq, error = %e, "stateless-verify: execution failed");
        }
        Err(e) => {
            state
                .verify_stats
                .ledgers_failed
                .fetch_add(1, Ordering::Relaxed);
            *state.verify_stats.last_error.lock().await = Some(format!("seq {seq} join: {e}"));
        }
    }
}

async fn request_ledger_header(
    overlay: &OverlayHandle,
    peer_id: PeerId,
    ledger_hash: Hash256,
) -> bool {
    let req = TMGetLedger {
        itype: TMLedgerInfoType::LiBase,
        ltype: Some(TMLedgerType::LtClosed),
        ledger_hash: Some(ledger_hash),
        ledger_seq: None,
        node_ids: Vec::new(),
        request_cookie: None,
        query_type: None,
        query_depth: None,
    };
    if let Err(e) = overlay.request_ledger(peer_id, req).await {
        debug!(peer_id = %peer_id, error = %e, "ledger header request failed");
        false
    } else {
        true
    }
}

#[derive(Debug)]
enum PeerProofFailure {
    NoPeers,
    Network(String),
    PeerError(String),
    Verification(xrpl_light_core::LightError),
}

#[cfg(test)]
async fn try_peers_with_verifier<P, Fut, T, F>(
    verifier: &RwLock<LightVerifier>,
    peer_ids: &[P],
    start_idx: usize,
    mut fetch_one: impl FnMut(P, bool) -> Fut,
    mut verify_fn: F,
) -> Result<T, PeerProofFailure>
where
    P: Copy,
    Fut: std::future::Future<Output = Result<TMProofPathResponse, String>>,
    F: FnMut(&LightVerifier, &TMProofPathResponse) -> Result<T, xrpl_light_core::LightError>,
{
    if peer_ids.is_empty() {
        return Err(PeerProofFailure::NoPeers);
    }
    let mut last_err = PeerProofFailure::Network("timed out waiting for peer proof".to_owned());
    for offset in 0..peer_ids.len() {
        let pid = peer_ids[(start_idx + offset) % peer_ids.len()];
        let is_last = offset + 1 == peer_ids.len();
        let resp = match fetch_one(pid, is_last).await {
            Ok(r) => r,
            Err(e) => {
                last_err = PeerProofFailure::Network(e);
                continue;
            }
        };
        if let Some(err) = resp.error {
            last_err = PeerProofFailure::PeerError(format!("peer proof error: {err:?}"));
            continue;
        }
        let verified = {
            let v = verifier.read().await;
            verify_fn(&v, &resp)
        };
        match verified {
            Ok(val) => return Ok(val),
            Err(e) => {
                last_err = PeerProofFailure::Verification(e);
                continue;
            }
        }
    }
    Err(last_err)
}

struct CookieGuard {
    state: Arc<ClientState>,
    cookie: u32,
}

impl Drop for CookieGuard {
    fn drop(&mut self) {
        self.state
            .cookie_to_proof
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&self.cookie);
    }
}

async fn request_proof_from_single_peer(
    state: &Arc<ClientState>,
    peer_id: PeerId,
    ledger_hash: [u8; 32],
    key: [u8; 32],
    map_type: TMLedgerMapType,
    timeout: Duration,
) -> Result<TMProofPathResponse, String> {
    let proof_key = (Hash256(ledger_hash), Hash256(key), map_type);
    let itype = match map_type {
        TMLedgerMapType::LmAccountState => TMLedgerInfoType::LiAsNode,
        TMLedgerMapType::LmTransaction => TMLedgerInfoType::LiTxNode,
    };
    let mut node_ids = Vec::with_capacity(64);
    for depth in 0u8..=63 {
        if let Ok(nid) = SHAMapNodeID::new(depth, key) {
            node_ids.push(nid.to_bytes());
        }
    }
    let (tx, rx) = oneshot::channel();
    let cookie = {
        let mut guard = state
            .cookie_to_proof
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut cookie;
        loop {
            let mut rnd_bytes = [0u8; 4];
            openssl::rand::rand_bytes(&mut rnd_bytes)
                .map_err(|e| format!("CSPRNG failed generating proof cookie: {e}"))?;
            cookie = ((u32::from_ne_bytes(rnd_bytes)
                ^ (state.next_cookie.fetch_add(1, Ordering::Relaxed) as u32))
                & 0x7fff_ffff)
                .max(1);
            if !guard.contains_key(&cookie) {
                break;
            }
        }
        guard.insert(cookie, (peer_id, proof_key, tx));
        cookie
    };
    let _cookie_guard = CookieGuard {
        state: Arc::clone(state),
        cookie,
    };

    let req = PeerMessage::GetLedger(TMGetLedger {
        itype,
        ltype: Some(TMLedgerType::LtClosed),
        ledger_hash: Some(Hash256(ledger_hash)),
        ledger_seq: None,
        node_ids,
        request_cookie: Some(u64::from(cookie)),
        query_type: None,
        query_depth: Some(1),
    });
    if state.overlay.send_to(peer_id, &req).await.is_err() {
        return Err("failed to send proof request to peer".to_owned());
    }
    match tokio::time::timeout(timeout, rx).await {
        Ok(Ok(resp)) => Ok(resp),
        Ok(Err(_)) => Err("proof request cancelled".to_owned()),
        Err(_) => Err("timed out waiting for peer proof".to_owned()),
    }
}

/// Tracks per-peer proof RTT EWMA and consecutive failures so proof queries prefer the fastest
/// healthy peer and hedge slow requests after [`PROOF_HEDGE_DELAY`].
#[derive(Default)]
struct PeerLatencyTracker {
    peers: std::sync::Mutex<HashMap<PeerId, PeerPerf>>,
}

#[derive(Clone, Copy)]
struct PeerPerf {
    ewma_ms: f64,
    consecutive_failures: u32,
}

impl PeerLatencyTracker {
    const MAX_ENTRIES: usize = 64;
    const DEFAULT_EWMA_MS: f64 = 120.0;
    const FAILURE_PENALTY_MS: f64 = 1_500.0;

    fn rank_peers(&self, peers: &[PeerId], rr_tiebreak: usize) -> Vec<PeerId> {
        let mut scored: Vec<(f64, usize, PeerId)> = {
            let guard = self
                .peers
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            peers
                .iter()
                .enumerate()
                .map(|(i, &pid)| {
                    let score = match guard.get(&pid) {
                        Some(p) => {
                            p.ewma_ms
                                + f64::from(p.consecutive_failures.min(4))
                                    * Self::FAILURE_PENALTY_MS
                        }
                        None => Self::DEFAULT_EWMA_MS,
                    };
                    let tie =
                        (i + peers.len() - (rr_tiebreak % peers.len().max(1))) % peers.len().max(1);
                    (score, tie, pid)
                })
                .collect()
        };
        scored.sort_by(|a, b| a.0.total_cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        scored.into_iter().map(|(_, _, pid)| pid).collect()
    }

    fn record_success(&self, peer_id: PeerId, rtt: Duration) {
        let ms = (rtt.as_secs_f64() * 1_000.0).clamp(1.0, 30_000.0);
        let mut guard = self
            .peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= Self::MAX_ENTRIES && !guard.contains_key(&peer_id) {
            if let Some(&victim) = guard.keys().next() {
                guard.remove(&victim);
            }
        }
        guard
            .entry(peer_id)
            .and_modify(|p| {
                p.ewma_ms = p.ewma_ms * 0.75 + ms * 0.25;
                p.consecutive_failures = 0;
            })
            .or_insert(PeerPerf {
                ewma_ms: ms,
                consecutive_failures: 0,
            });
    }

    fn record_failure(&self, peer_id: PeerId) {
        let mut guard = self
            .peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= Self::MAX_ENTRIES && !guard.contains_key(&peer_id) {
            if let Some(&victim) = guard.keys().next() {
                guard.remove(&victim);
            }
        }
        guard
            .entry(peer_id)
            .and_modify(|p| {
                p.consecutive_failures = p.consecutive_failures.saturating_add(1);
            })
            .or_insert(PeerPerf {
                ewma_ms: Self::DEFAULT_EWMA_MS,
                consecutive_failures: 1,
            });
    }

    /// Penalizes a primary peer that lost a hedged race while still pending so a stalled peer
    /// does not retain top rank on subsequent requests.
    fn record_stalled(&self, peer_id: PeerId, elapsed: Duration) {
        let floor_ms = (elapsed.as_secs_f64() * 1_000.0).clamp(300.0, 30_000.0);
        let mut guard = self
            .peers
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= Self::MAX_ENTRIES && !guard.contains_key(&peer_id) {
            if let Some(&victim) = guard.keys().next() {
                guard.remove(&victim);
            }
        }
        guard
            .entry(peer_id)
            .and_modify(|p| {
                p.ewma_ms = p.ewma_ms.max(floor_ms);
                p.consecutive_failures = p.consecutive_failures.saturating_add(1);
            })
            .or_insert(PeerPerf {
                ewma_ms: floor_ms,
                consecutive_failures: 1,
            });
    }
}

async fn classify_and_verify_proof<T, F>(
    state: &Arc<ClientState>,
    peer_id: PeerId,
    started: Instant,
    resp: TMProofPathResponse,
    verify_fn: &mut F,
) -> Result<T, PeerProofFailure>
where
    F: FnMut(&LightVerifier, &TMProofPathResponse) -> Result<T, xrpl_light_core::LightError>,
{
    if let Some(err) = resp.error {
        state.peer_latency.record_failure(peer_id);
        return Err(PeerProofFailure::PeerError(format!(
            "peer returned proof error {err:?}"
        )));
    }
    let verified = {
        let v = state.verifier.read().await;
        verify_fn(&v, &resp)
    };
    match verified {
        Ok(val) => {
            state
                .peer_latency
                .record_success(peer_id, started.elapsed());
            Ok(val)
        }
        Err(e) => {
            state.peer_latency.record_failure(peer_id);
            Err(PeerProofFailure::Verification(e))
        }
    }
}

async fn fetch_verified_proof_from_peers<T, F>(
    state: &Arc<ClientState>,
    ledger_hash: [u8; 32],
    key: [u8; 32],
    map_type: TMLedgerMapType,
    mut verify_fn: F,
) -> Result<T, PeerProofFailure>
where
    F: FnMut(&LightVerifier, &TMProofPathResponse) -> Result<T, xrpl_light_core::LightError>,
{
    let peers = state.overlay.peers().await;
    if peers.is_empty() {
        return Err(PeerProofFailure::NoPeers);
    }
    let peer_ids: Vec<PeerId> = peers.into_iter().map(|p| p.id).collect();
    let rr = state.proof_rr.fetch_add(1, Ordering::Relaxed);
    let ranked = state.peer_latency.rank_peers(&peer_ids, rr);

    // Fast path for >= 2 peers: race peer[0] with a 300ms hedged request to peer[1] so a slow
    // or stalled primary peer never forces a 3-second stall.
    let mut last_err: Option<PeerProofFailure> = None;
    let remaining_start = if ranked.len() >= 2 {
        let p0 = ranked[0];
        let p1 = ranked[1];
        let t0 = Instant::now();
        let f0 =
            request_proof_from_single_peer(state, p0, ledger_hash, key, map_type, PROOF_FIRST_TRY);
        tokio::pin!(f0);

        match tokio::time::timeout(PROOF_HEDGE_DELAY, &mut f0).await {
            Ok(Ok(resp)) => {
                match classify_and_verify_proof(state, p0, t0, resp, &mut verify_fn).await {
                    Ok(val) => return Ok(val),
                    Err(e) => last_err = Some(e),
                }
                1
            }
            Ok(Err(e)) => {
                state.peer_latency.record_failure(p0);
                last_err = Some(PeerProofFailure::Network(e));
                1
            }
            Err(_) => {
                // Primary did not respond within 300ms: hedge to peer[1] while keeping f0 alive.
                let t1 = Instant::now();
                let f1_timeout = if ranked.len() == 2 {
                    PROOF_TIMEOUT
                } else {
                    PROOF_FIRST_TRY
                };
                let f1 = request_proof_from_single_peer(
                    state,
                    p1,
                    ledger_hash,
                    key,
                    map_type,
                    f1_timeout,
                );
                tokio::pin!(f1);
                let mut f0_done = false;
                let mut f1_done = false;
                while !(f0_done && f1_done) {
                    let (winner_pid, started, res) = tokio::select! {
                        r0 = &mut f0, if !f0_done => {
                            f0_done = true;
                            (p0, t0, r0)
                        }
                        r1 = &mut f1, if !f1_done => {
                            f1_done = true;
                            (p1, t1, r1)
                        }
                    };
                    match res {
                        Ok(resp) => {
                            match classify_and_verify_proof(
                                state,
                                winner_pid,
                                started,
                                resp,
                                &mut verify_fn,
                            )
                            .await
                            {
                                Ok(val) => {
                                    // If p1 won while p0 is still stalled, penalize p0 so it
                                    // doesn't keep ranking first on subsequent queries.
                                    if winner_pid == p1 && !f0_done {
                                        state.peer_latency.record_stalled(p0, t0.elapsed());
                                    }
                                    return Ok(val);
                                }
                                Err(e) => last_err = Some(e),
                            }
                        }
                        Err(e) => {
                            state.peer_latency.record_failure(winner_pid);
                            last_err = Some(PeerProofFailure::Network(e));
                        }
                    }
                }
                2
            }
        }
    } else {
        0
    };

    for (idx, &pid) in ranked[remaining_start..].iter().enumerate() {
        let is_last = remaining_start + idx + 1 == ranked.len();
        let timeout = if is_last {
            PROOF_TIMEOUT
        } else {
            PROOF_FIRST_TRY
        };
        let started = Instant::now();
        match request_proof_from_single_peer(state, pid, ledger_hash, key, map_type, timeout).await
        {
            Ok(resp) => {
                match classify_and_verify_proof(state, pid, started, resp, &mut verify_fn).await {
                    Ok(val) => return Ok(val),
                    Err(e) => last_err = Some(e),
                }
            }
            Err(e) => {
                state.peer_latency.record_failure(pid);
                last_err = Some(PeerProofFailure::Network(e));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| PeerProofFailure::Network("all peers failed".to_owned())))
}

async fn fetch_proof_from_peers(
    state: &Arc<ClientState>,
    ledger_hash: [u8; 32],
    key: [u8; 32],
    map_type: TMLedgerMapType,
) -> Result<TMProofPathResponse, String> {
    fetch_verified_proof_from_peers(state, ledger_hash, key, map_type, |v, resp| {
        if map_type == TMLedgerMapType::LmAccountState {
            if let Some(hdr) = v.header_by_hash(&ledger_hash) {
                let mut sparse = xrpl_shamap::SparseSHAMap::new(
                    xrpl_shamap::SHAMapKind::State,
                    hdr.account_hash,
                );
                sparse
                    .ingest_verified_proof(&key, &resp.path)
                    .map_err(|e| xrpl_light_core::LightError::Verification(e.to_string()))?;
            }
        }
        Ok(resp.clone())
    })
    .await
    .map_err(|e| match e {
        PeerProofFailure::NoPeers => "no connected XRPL peers".to_owned(),
        PeerProofFailure::Network(m) | PeerProofFailure::PeerError(m) => m,
        PeerProofFailure::Verification(le) => le.to_string(),
    })
}

fn peer_proof_failure_to_rpc(err: PeerProofFailure) -> Response {
    match err {
        PeerProofFailure::NoPeers => rpc_err("noNetwork", "no connected XRPL peers"),
        PeerProofFailure::PeerError(msg) => rpc_err("noNetwork", &msg),
        PeerProofFailure::Network(msg) => rpc_err("internal", &msg),
        PeerProofFailure::Verification(e) => rpc_err(
            "verificationFailed",
            &format!("local SHAMap proof failed: {e}"),
        ),
    }
}

fn ledger_data_to_proof_response(proof_key: ProofKey, data: TMLedgerData) -> TMProofPathResponse {
    let (ledger_hash, key, map_type) = proof_key;
    if let Some(err) = data.error {
        return TMProofPathResponse {
            key,
            ledger_hash,
            map_type,
            ledger_header: None,
            path: Vec::new(),
            error: Some(err),
        };
    }
    let mut by_depth: Vec<(u8, Vec<u8>)> = Vec::with_capacity(data.nodes.len());
    for node in data.nodes {
        let Ok(decoded) = DecodedNode::from_wire_bytes(&node.nodedata) else {
            continue;
        };
        let nid = if let Some(raw_id) = node.id.as_deref().or(node.nodeid.as_deref()) {
            let Ok(nid) = SHAMapNodeID::from_bytes(raw_id) else {
                continue;
            };
            nid
        } else if let (Some(d), DecodedNode::Leaf { key: leaf_key, .. }) = (node.depth, &decoded) {
            let Ok(nid) = SHAMapNodeID::new(d.min(255) as u8, *leaf_key) else {
                continue;
            };
            nid
        } else {
            continue;
        };
        if !nid.is_prefix_of(key.as_bytes()) {
            continue;
        }
        if !by_depth.iter().any(|(d, _)| *d == nid.depth()) {
            by_depth.push((nid.depth(), node.nodedata));
        }
    }
    by_depth.sort_by_key(|a| std::cmp::Reverse(a.0));
    TMProofPathResponse {
        key,
        ledger_hash,
        map_type,
        ledger_header: None,
        path: by_depth.into_iter().map(|(_, blob)| blob).collect(),
        error: None,
    }
}

fn is_allowed_host_authority(authority: &str, allowed_ip: IpAddr) -> bool {
    let trimmed = authority.trim();
    if trimmed.is_empty()
        || trimmed.contains(['@', '/', '\\'])
        || trimmed.chars().any(char::is_whitespace)
    {
        return false;
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((ipv6_str, suffix)) = rest.split_once(']') else {
            return false;
        };
        if !suffix.is_empty() {
            let Some(port_str) = suffix.strip_prefix(':') else {
                return false;
            };
            if port_str.parse::<u16>().is_err() {
                return false;
            }
        }
        return ipv6_str
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback() || ip == allowed_ip);
    }
    let host_part = match trimmed.rsplit_once(':') {
        Some((h, p)) => {
            if p.parse::<u16>().is_err() {
                return false;
            }
            h
        }
        None => trimmed,
    };
    if host_part.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host_part
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback() || ip == allowed_ip)
}

fn is_allowed_origin(origin: &str, allowed_ip: IpAddr) -> bool {
    let trimmed = origin.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    let rest = if let Some(r) = lower.strip_prefix("http://") {
        &trimmed[7..7 + r.len()]
    } else if let Some(r) = lower.strip_prefix("https://") {
        &trimmed[8..8 + r.len()]
    } else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    is_allowed_host_authority(authority, allowed_ip)
}

// Err is the HTTP `Response` sent straight back to the client; boxing it buys nothing.
#[allow(clippy::result_large_err)]
fn validate_http_request_headers(
    headers: &HeaderMap,
    rpc_listen: SocketAddr,
    require_json_content_type: bool,
) -> Result<(), Response> {
    let allowed_ip = rpc_listen.ip();

    let mut host_vals = headers.get_all(header::HOST).iter();
    let Some(host_val) = host_vals.next() else {
        return Err(json_response(
            StatusCode::FORBIDDEN,
            json!({
                "result": {
                    "status": "error",
                    "error": "forbidden",
                    "error_message": "missing Host header",
                }
            }),
        ));
    };
    if host_vals.next().is_some() {
        return Err(json_response(
            StatusCode::FORBIDDEN,
            json!({
                "result": {
                    "status": "error",
                    "error": "forbidden",
                    "error_message": "duplicate Host header rejected",
                }
            }),
        ));
    }
    let Ok(host_str) = host_val.to_str() else {
        return Err(json_response(
            StatusCode::FORBIDDEN,
            json!({
                "result": {
                    "status": "error",
                    "error": "forbidden",
                    "error_message": "invalid Host header",
                }
            }),
        ));
    };
    if !is_allowed_host_authority(host_str, allowed_ip) {
        return Err(json_response(
            StatusCode::FORBIDDEN,
            json!({
                "result": {
                    "status": "error",
                    "error": "forbidden",
                    "error_message": "non-loopback Host header rejected",
                }
            }),
        ));
    }

    let mut origin_vals = headers.get_all(header::ORIGIN).iter();
    if let Some(origin_val) = origin_vals.next() {
        if origin_vals.next().is_some() {
            return Err(json_response(
                StatusCode::FORBIDDEN,
                json!({
                    "result": {
                        "status": "error",
                        "error": "forbidden",
                        "error_message": "duplicate Origin header rejected",
                    }
                }),
            ));
        }
        let ok = origin_val
            .to_str()
            .is_ok_and(|s| is_allowed_origin(s, allowed_ip));
        if !ok {
            return Err(json_response(
                StatusCode::FORBIDDEN,
                json!({
                    "result": {
                        "status": "error",
                        "error": "forbidden",
                        "error_message": "cross-origin browser request rejected",
                    }
                }),
            ));
        }
    }

    let mut ct_vals = headers.get_all(header::CONTENT_TYPE).iter();
    let first_ct = ct_vals.next();
    if ct_vals.next().is_some() {
        return Err(json_response(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            json!({
                "result": {
                    "status": "error",
                    "error": "unsupportedMediaType",
                    "error_message": "duplicate Content-Type header rejected",
                }
            }),
        ));
    }
    if require_json_content_type {
        let is_json = first_ct
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.split(';').next())
            .is_some_and(|essence| essence.trim().eq_ignore_ascii_case("application/json"));
        if !is_json {
            return Err(json_response(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                json!({
                    "result": {
                        "status": "error",
                        "error": "unsupportedMediaType",
                        "error_message": "POST requires Content-Type: application/json",
                    }
                }),
            ));
        }
    }

    Ok(())
}

async fn health_handler(State(state): State<Arc<ClientState>>, headers: HeaderMap) -> Response {
    if let Err(resp) = validate_http_request_headers(&headers, state.config.rpc_listen, false) {
        return resp;
    }
    let peers = state.overlay.peers().await.len();
    let proposer_status = state.proposer.lock().await.status_json();
    let verifier_status = state.verify_stats.status_json().await;
    let v = state.verifier.read().await;
    let tip = v.latest_quorum_header().map(|h| {
        json!({
            "seq": h.ledger_seq,
            "hash": hex::encode(h.hash),
            "account_hash": hex::encode(h.account_hash),
        })
    });
    json_response(
        StatusCode::OK,
        json!({
            "status": "ok",
            "trust_model": "zero-trust-local",
            "network": state.config.network.as_str(),
            "peers": peers,
            "unl_validators": v.unl_count(),
            "quorum_required": v.quorum_required(),
            "verified_sigs": v.total_verified_sigs(),
            "verified_proposals": v.total_verified_proposals(),
            "consensus_round": v.latest_proposal_round(),
            "stateless_proposer": proposer_status,
            "stateless_verifier": verifier_status,
            "validated_ledger": tip,
            "signatures": {
                "skipped_non_unl": v.skipped_untrusted_sigs(),
                "skipped_duplicate": state.duplicate_signed_messages.load(Ordering::Relaxed),
            },
            "header_requests": {
                "sent": state.header_requests.sent.load(Ordering::Relaxed),
                "deduplicated": state.header_requests.deduplicated.load(Ordering::Relaxed),
            },
            "uptime_secs": state.started_at.elapsed().as_secs(),
        }),
    )
}

async fn rpc_handler(
    State(state): State<Arc<ClientState>>,
    headers: HeaderMap,
    body: String,
) -> Response {
    if let Err(resp) = validate_http_request_headers(&headers, state.config.rpc_listen, true) {
        return resp;
    }
    state.rpc_requests.fetch_add(1, Ordering::Relaxed);
    let req: RpcRequest = match serde_json::from_str(&body) {
        Ok(r) => r,
        Err(e) => return rpc_err("invalidRequest", &format!("invalid JSON-RPC body: {e}")),
    };
    let param = req.params.first().cloned().unwrap_or_else(|| json!({}));

    match req.method.as_str() {
        "ping" => json_response(StatusCode::OK, json!({ "result": { "status": "success" } })),
        "fee" => json_response(
            StatusCode::OK,
            json!({ "result": wallet_ws::handle_fee_value(&state).await }),
        ),
        "server_state" => json_response(
            StatusCode::OK,
            json!({ "result": wallet_ws::handle_server_state_value(&state).await }),
        ),
        "ledger_closed" => json_response(
            StatusCode::OK,
            json!({ "result": wallet_ws::handle_ledger_closed_value(&state).await }),
        ),
        "ledger_current" => json_response(
            StatusCode::OK,
            json!({ "result": wallet_ws::handle_ledger_current_value(&state).await }),
        ),
        "account_objects" => json_response(
            StatusCode::OK,
            json!({ "result": wallet_ws::handle_account_objects_value(&state, &param).await }),
        ),
        "account_lines" => json_response(
            StatusCode::OK,
            json!({ "result": wallet_ws::handle_account_lines_value(&state, &param).await }),
        ),
        "server_info" => handle_server_info(&state).await,
        "ledger" => handle_ledger(&state, &param).await,
        "account_info" => handle_account_info(&state, &param).await,
        "ledger_entry" => handle_ledger_entry(&state, &param).await,
        "submit" => handle_submit(&state, &param).await,
        "tx" => handle_tx(&state, &param).await,
        "tx_set" => handle_tx_set(&state, &param).await,
        "verify_witness" => handle_verify_witness(&state, &param).await,
        other => rpc_err(
            "unknownCmd",
            &format!(
                "unsupported method '{other}' (supported: ping, fee, server_info, server_state, ledger, ledger_closed, ledger_current, account_info, account_objects, account_lines, ledger_entry, submit, tx, tx_set, verify_witness)"
            ),
        ),
    }
}

fn witness_err(code: &str, message: &str) -> Response {
    json_response(
        StatusCode::OK,
        json!({
            "result": {
                "status": "error",
                "error": code,
                "verified": false,
                "quorum_validated": false,
                "error_message": message,
            }
        }),
    )
}

async fn handle_verify_witness(state: &Arc<ClientState>, param: &Value) -> Response {
    let parse_h256 = |field: &str| -> Result<[u8; 32], String> {
        let s = param
            .get(field)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("missing '{field}' hex string"))?;
        let raw = hex::decode(s.trim()).map_err(|e| format!("invalid hex in '{field}': {e}"))?;
        raw.try_into()
            .map_err(|_| format!("'{field}' must be 32 bytes (64 hex chars)"))
    };

    let explicit_ledger_hash = if param.get("ledger_hash").is_some() {
        match parse_h256("ledger_hash") {
            Ok(h) => Some(h),
            Err(e) => return witness_err("invalidParams", &e),
        }
    } else {
        None
    };

    let base_account_hash = match parse_h256("base_account_hash") {
        Ok(h) => h,
        Err(e) => return witness_err("invalidParams", &e),
    };
    let expected_post_account_hash = match parse_h256("expected_post_account_hash") {
        Ok(h) => h,
        Err(e) => return witness_err("invalidParams", &e),
    };

    // Anchor base_account_hash to a quorum-validated LedgerHeader in LightVerifier.
    let anchor_header = {
        let v = state.verifier.read().await;
        if let Some(lh) = explicit_ledger_hash {
            if !v.is_quorum_validated(&lh) {
                return witness_err(
                    "ledgerNotValidated",
                    "requested ledger_hash has not reached 80% UNL quorum",
                );
            }
            let Some(hdr) = v.header_by_hash(&lh).cloned() else {
                return witness_err(
                    "lgrNotFound",
                    "verified ledger header for ledger_hash is not available locally",
                );
            };
            if hdr.account_hash != base_account_hash {
                return witness_err(
                    "verificationFailed",
                    "base_account_hash does not match quorum-validated ledger header account_hash",
                );
            }
            hdr
        } else {
            let Some(hdr) = v
                .recent_quorum_headers(256)
                .into_iter()
                .find(|h| h.account_hash == base_account_hash)
            else {
                return witness_err(
                    "verificationFailed",
                    "base_account_hash is not anchored to a quorum-validated ledger header",
                );
            };
            if is_header_stale(
                hdr.close_time,
                unix_now_secs(),
                state.config.max_tip_age_secs,
            ) {
                return witness_err(
                    "noCurrent",
                    "anchored quorum header is stale; specify ledger_hash explicitly or wait for sync",
                );
            }
            hdr
        }
    };

    let mut proofs: Vec<([u8; 32], Vec<Vec<u8>>)> = Vec::new();
    if let Some(arr) = param.get("proofs").and_then(Value::as_array) {
        if arr.len() > stateless::MAX_WITNESS_PROOFS {
            return witness_err(
                "invalidParams",
                &format!(
                    "proofs array length {} exceeds maximum {}",
                    arr.len(),
                    stateless::MAX_WITNESS_PROOFS
                ),
            );
        }
        proofs.reserve(arr.len());
        for item in arr {
            let Some(key_hex) = item.get("key").and_then(Value::as_str) else {
                return witness_err("invalidParams", "each proof requires 'key' hex");
            };
            let Ok(key_bytes) = hex::decode(key_hex) else {
                return witness_err("invalidParams", "invalid hex in proof 'key'");
            };
            let Ok(key) = <[u8; 32]>::try_from(key_bytes) else {
                return witness_err("invalidParams", "proof 'key' must be 32 bytes");
            };
            let Some(path_arr) = item.get("path").and_then(Value::as_array) else {
                return witness_err(
                    "invalidParams",
                    "each proof requires 'path' array of hex nodes",
                );
            };
            if path_arr.len() > stateless::MAX_WITNESS_PATH_DEPTH {
                return witness_err(
                    "invalidParams",
                    &format!(
                        "proof path length {} exceeds maximum {}",
                        path_arr.len(),
                        stateless::MAX_WITNESS_PATH_DEPTH
                    ),
                );
            }
            let mut path = Vec::with_capacity(path_arr.len());
            for node_val in path_arr {
                let Some(hex_node) = node_val.as_str() else {
                    return witness_err("invalidParams", "proof path elements must be hex strings");
                };
                if hex_node.len() > stateless::MAX_WITNESS_NODE_BYTES * 2 {
                    return witness_err(
                        "invalidParams",
                        &format!(
                            "proof path node exceeds maximum {} bytes",
                            stateless::MAX_WITNESS_NODE_BYTES
                        ),
                    );
                }
                match hex::decode(hex_node) {
                    Ok(bytes) => path.push(bytes),
                    Err(e) => {
                        return witness_err("invalidParams", &format!("invalid path hex: {e}"))
                    }
                }
            }
            proofs.push((key, path));
        }
    }

    let mut mutations: Vec<stateless::StateMutation> = Vec::new();
    if let Some(arr) = param.get("mutations").and_then(Value::as_array) {
        if arr.len() > stateless::MAX_WITNESS_MUTATIONS {
            return witness_err(
                "invalidParams",
                &format!(
                    "mutations array length {} exceeds maximum {}",
                    arr.len(),
                    stateless::MAX_WITNESS_MUTATIONS
                ),
            );
        }
        mutations.reserve(arr.len());
        for item in arr {
            let Some(key_hex) = item.get("key").and_then(Value::as_str) else {
                return witness_err("invalidParams", "each mutation requires 'key' hex");
            };
            let Ok(key_bytes) = hex::decode(key_hex) else {
                return witness_err("invalidParams", "invalid hex in mutation 'key'");
            };
            let Ok(key) = <[u8; 32]>::try_from(key_bytes) else {
                return witness_err("invalidParams", "mutation 'key' must be 32 bytes");
            };
            let op = item.get("op").and_then(Value::as_str).unwrap_or("upsert");
            match op {
                "upsert" => {
                    let Some(data_hex) = item.get("data").and_then(Value::as_str) else {
                        return witness_err("invalidParams", "upsert mutation requires 'data' hex");
                    };
                    if data_hex.len() > stateless::MAX_WITNESS_MUTATION_BYTES * 2 {
                        return witness_err(
                            "invalidParams",
                            &format!(
                                "mutation data exceeds maximum {} bytes",
                                stateless::MAX_WITNESS_MUTATION_BYTES
                            ),
                        );
                    }
                    match hex::decode(data_hex) {
                        Ok(bytes) => mutations.push(stateless::StateMutation::Upsert(key, bytes)),
                        Err(e) => {
                            return witness_err("invalidParams", &format!("invalid data hex: {e}"));
                        }
                    }
                }
                "remove" => mutations.push(stateless::StateMutation::Remove(key)),
                other => {
                    return witness_err(
                        "invalidParams",
                        &format!("unknown mutation op '{other}' (expected 'upsert' or 'remove')"),
                    );
                }
            }
        }
    }

    let Ok(permit) = state.verify_stats.witness_sem.clone().try_acquire_owned() else {
        return witness_err("tooBusy", "witness verification concurrency limit reached");
    };

    let proofs_len = proofs.len();
    let mutations_len = mutations.len();
    let res = match tokio::task::spawn_blocking(move || {
        let _permit = permit;
        stateless::verify_state_transition_witness(
            base_account_hash,
            &proofs,
            &mutations,
            expected_post_account_hash,
        )
    })
    .await
    {
        Ok(inner) => inner,
        Err(e) => Err(format!("witness verification task failed: {e}")),
    };
    match res {
        Ok(post_root) => {
            state
                .verify_stats
                .witness_verifications
                .fetch_add(1, Ordering::Relaxed);
            json_response(
                StatusCode::OK,
                json!({
                    "result": {
                        "status": "success",
                        "verified": true,
                        "quorum_validated": true,
                        "ledger_index": anchor_header.ledger_seq,
                        "ledger_hash": hex::encode(anchor_header.hash).to_uppercase(),
                        "post_account_hash": hex::encode(post_root).to_uppercase(),
                        "proofs_ingested": proofs_len,
                        "mutations_applied": mutations_len,
                    }
                }),
            )
        }
        Err(e) => witness_err("verificationFailed", &e),
    }
}

async fn handle_server_info(state: &Arc<ClientState>) -> Response {
    let peers = state.overlay.peers().await.len();
    let proposer_status = state.proposer.lock().await.status_json();
    let verifier_status = state.verify_stats.status_json().await;
    let (base_fee, reserve_base, reserve_inc) = wallet_ws::peek_cached_fee_settings(state).await;
    let v = state.verifier.read().await;
    let complete_ledgers = wallet_ws::validated_ledgers_range(&v);
    let validated_ledger = v.latest_quorum_header().map(|h| {
        json!({
            "seq": h.ledger_seq,
            "hash": hex::encode(h.hash).to_uppercase(),
            "close_time": h.close_time,
            "base_fee_xrp": (base_fee as f64) / 1_000_000.0,
            "reserve_base_xrp": (reserve_base as f64) / 1_000_000.0,
            "reserve_inc_xrp": (reserve_inc as f64) / 1_000_000.0,
        })
    });
    json_response(
        StatusCode::OK,
        json!({
            "result": {
                "status": "success",
                "info": {
                    "build_version": format!("challenger-light-{}", env!("CARGO_PKG_VERSION")),
                    "complete_ledgers": complete_ledgers,
                    "load_factor": 1,
                    "network": state.config.network.as_str(),
                    "network_id": state.config.network.tx_network_id(),
                    "peers": peers,
                    "server_state": if validated_ledger.is_some() { "full" } else { "syncing" },
                    "trust_model": "zero-trust-local",
                    "unl_validators": v.unl_count(),
                    "quorum_required": v.quorum_required(),
                    "verified_sigs": v.total_verified_sigs(),
                    "verified_proposals": v.total_verified_proposals(),
                    "consensus_round": v.latest_proposal_round(),
                    "stateless_proposer": proposer_status,
                    "stateless_verifier": verifier_status,
                    "validated_ledger": validated_ledger,
                }
            }
        }),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LedgerSelector {
    Tip,
    Seq(u32),
    Hash([u8; 32]),
}

// Err is the HTTP `Response` sent straight back to the client; boxing it buys nothing.
#[allow(clippy::result_large_err)]
fn parse_ledger_selector(param: &Value) -> Result<LedgerSelector, Response> {
    if let Some(lh_val) = param.get("ledger_hash") {
        let Some(lh_hex) = lh_val.as_str() else {
            return Err(rpc_err(
                "invalidParams",
                "'ledger_hash' must be a 32-byte hex string",
            ));
        };
        let Some(h) = hex::decode(lh_hex.trim())
            .ok()
            .and_then(|b| <[u8; 32]>::try_from(b).ok())
        else {
            return Err(rpc_err(
                "invalidParams",
                "'ledger_hash' must be a 32-byte hex string",
            ));
        };
        return Ok(LedgerSelector::Hash(h));
    }
    if let Some(li_val) = param.get("ledger_index") {
        if let Some(raw_seq) = li_val.as_u64() {
            let Ok(seq) = u32::try_from(raw_seq) else {
                return Err(rpc_err("invalidParams", "'ledger_index' exceeds u32::MAX"));
            };
            return Ok(LedgerSelector::Seq(seq));
        }
        if let Some(tag) = li_val.as_str() {
            match tag.trim() {
                "validated" | "current" | "closed" => return Ok(LedgerSelector::Tip),
                other => {
                    let Ok(seq) = other.parse::<u32>() else {
                        return Err(rpc_err("invalidParams", "invalid 'ledger_index' string"));
                    };
                    return Ok(LedgerSelector::Seq(seq));
                }
            }
        }
        return Err(rpc_err("invalidParams", "invalid 'ledger_index' parameter"));
    }
    Ok(LedgerSelector::Tip)
}

// Err is the HTTP `Response` sent straight back to the client; boxing it buys nothing.
#[allow(clippy::result_large_err)]
fn resolve_state_target_ledger(
    v: &LightVerifier,
    selector: LedgerSelector,
    now_unix_secs: u64,
    max_tip_age_secs: u64,
) -> Result<[u8; 32], Response> {
    match selector {
        LedgerSelector::Tip => {
            let Some(hdr) = v.latest_quorum_header() else {
                return Err(rpc_err(
                    "noCurrent",
                    "waiting for first 80% UNL quorum ledger",
                ));
            };
            if is_header_stale(hdr.close_time, now_unix_secs, max_tip_age_secs) {
                return Err(rpc_err(
                    "noCurrent",
                    "latest verified quorum header is stale; syncing",
                ));
            }
            Ok(hdr.hash)
        }
        LedgerSelector::Seq(seq) => {
            let Some(hdr) = v.header_by_seq(seq) else {
                return Err(rpc_err(
                    "lgrNotFound",
                    "requested ledger_index not yet verified locally",
                ));
            };
            if !v.is_quorum_validated(&hdr.hash) {
                return Err(rpc_err(
                    "lgrNotFound",
                    "requested ledger_index has not reached 80% UNL quorum",
                ));
            }
            Ok(hdr.hash)
        }
        LedgerSelector::Hash(hash) => {
            if !v.is_quorum_validated(&hash) {
                return Err(rpc_err(
                    "lgrNotFound",
                    "requested ledger_hash has not reached 80% UNL quorum",
                ));
            }
            Ok(hash)
        }
    }
}

async fn handle_ledger(state: &Arc<ClientState>, param: &Value) -> Response {
    let selector = match parse_ledger_selector(param) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let v = state.verifier.read().await;
    let header: Option<&LedgerHeader> = match selector {
        LedgerSelector::Seq(seq) => v.header_by_seq(seq),
        LedgerSelector::Hash(h) => v.header_by_hash(&h),
        LedgerSelector::Tip => {
            let Some(tip) = v.latest_quorum_header() else {
                return rpc_err("lgrNotFound", "verified ledger header not available yet");
            };
            if is_header_stale(
                tip.close_time,
                unix_now_secs(),
                state.config.max_tip_age_secs,
            ) {
                return rpc_err(
                    "noCurrent",
                    "latest verified quorum header is stale; syncing",
                );
            }
            Some(tip)
        }
    };

    let Some(h) = header else {
        return rpc_err("lgrNotFound", "verified ledger header not available yet");
    };
    let validated = v.is_quorum_validated(&h.hash);
    json_response(
        StatusCode::OK,
        json!({
            "result": {
                "status": "success",
                "validated": validated,
                "ledger_index": h.ledger_seq,
                "ledger_hash": hex::encode(h.hash).to_uppercase(),
                "ledger": {
                    "ledger_index": h.ledger_seq.to_string(),
                    "ledger_hash": hex::encode(h.hash).to_uppercase(),
                    "parent_hash": hex::encode(h.parent_hash).to_uppercase(),
                    "account_hash": hex::encode(h.account_hash).to_uppercase(),
                    "transaction_hash": hex::encode(h.tx_hash).to_uppercase(),
                    "total_coins": h.drops.to_string(),
                    "close_time": h.close_time,
                    "closed": true,
                },
                "challenger_proof": {
                    "verified_locally": true,
                    "quorum_validated": validated,
                }
            }
        }),
    )
}

/// Maximum concurrent `tx_set` P2P walks allowed at once.
const TX_SET_MAX_CONCURRENT: usize = 2;
/// How long a `tx_set` request waits for a concurrency permit before returning `tooBusy`.
const TX_SET_SEMAPHORE_WAIT: Duration = Duration::from_secs(2);

// Err is the HTTP `Response` sent straight back to the client; boxing it buys nothing.
#[allow(clippy::result_large_err)]
async fn acquire_tx_set_permit(
    sem: &tokio::sync::Semaphore,
    wait: Duration,
) -> Result<tokio::sync::SemaphorePermit<'_>, Response> {
    match tokio::time::timeout(wait, sem.acquire()).await {
        Ok(Ok(permit)) => Ok(permit),
        _ => Err(rpc_err(
            "tooBusy",
            "too many concurrent tx_set fetches in flight; retry shortly",
        )),
    }
}

async fn handle_tx_set(state: &Arc<ClientState>, param: &Value) -> Response {
    let selector = match parse_ledger_selector(param) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let header = {
        let v = state.verifier.read().await;
        let hash = match resolve_state_target_ledger(
            &v,
            selector,
            unix_now_secs(),
            state.config.max_tip_age_secs,
        ) {
            Ok(h) => h,
            Err(resp) => return resp,
        };
        let Some(header) = v.header_by_hash(&hash).cloned() else {
            return rpc_err("lgrNotFound", "verified ledger header not available yet");
        };
        if !v.is_quorum_validated(&header.hash) {
            return rpc_err(
                "lgrNotFound",
                "requested ledger has not reached 80% UNL quorum",
            );
        }
        header
    };

    let _permit = match acquire_tx_set_permit(&state.tx_set_sem, TX_SET_SEMAPHORE_WAIT).await {
        Ok(p) => p,
        Err(resp) => return resp,
    };

    let mut stats = tx_set::Stats::default();
    let entries = match fetch_proven_tx_set(state, &header, &mut stats).await {
        Ok(entries) => entries,
        Err(e) => return rpc_err("txSetUnavailable", &e.to_string()),
    };
    let validated = true;
    json_response(
        StatusCode::OK,
        json!({
            "result": tx_set::tx_set_success_json(
                header.ledger_seq,
                &header.hash,
                &header.tx_hash,
                header.close_time,
                validated,
                &entries,
                &stats,
            )
        }),
    )
}

async fn handle_account_info(state: &Arc<ClientState>, param: &Value) -> Response {
    let Some(account) = param.get("account").and_then(Value::as_str).map(str::trim) else {
        return rpc_err("invalidParams", "missing 'account' parameter");
    };
    let key = match account_keylet_bytes(account) {
        Ok(k) => k,
        Err(e) => return rpc_err("actMalformed", &e.to_string()),
    };
    let selector = match parse_ledger_selector(param) {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    let target_hash = {
        let v = state.verifier.read().await;
        match resolve_state_target_ledger(
            &v,
            selector,
            unix_now_secs(),
            state.config.max_tip_age_secs,
        ) {
            Ok(h) => h,
            Err(resp) => return resp,
        }
    };

    let proof = match fetch_verified_proof_from_peers(
        state,
        target_hash,
        key,
        TMLedgerMapType::LmAccountState,
        |v, resp| {
            v.verify_account_proof_bytes(
                &target_hash,
                resp.ledger_header.as_deref(),
                account,
                &resp.path,
            )
        },
    )
    .await
    {
        Ok(p) => p,
        Err(err) => return peer_proof_failure_to_rpc(err),
    };

    if !proof.included {
        return json_response(
            StatusCode::OK,
            json!({
                "result": {
                    "status": "error",
                    "error": "actNotFound",
                    "error_message": "Account not found (cryptographically proven absent)",
                    "verified": true,
                    "exists": false,
                    "validated": proof.quorum_validated,
                    "ledger_index": proof.ledger_seq,
                    "ledger_hash": proof.ledger_hash.to_uppercase(),
                    "challenger_proof": {
                        "verified": true,
                        "exists": false,
                        "verified_locally": true,
                        "quorum_validated": proof.quorum_validated,
                        "account_hash": proof.account_hash.to_uppercase(),
                        "shamap_depth": proof.path_depth,
                    }
                }
            }),
        );
    }

    json_response(
        StatusCode::OK,
        json!({
            "result": {
                "status": "success",
                "validated": proof.quorum_validated,
                "ledger_index": proof.ledger_seq,
                "ledger_hash": proof.ledger_hash.to_uppercase(),
                "account_data": {
                    "LedgerEntryType": "AccountRoot",
                    "Account": proof.address,
                    "Balance": proof.balance_drops.unwrap_or_else(|| "0".to_owned()),
                    "Sequence": proof.sequence.unwrap_or(0),
                    "OwnerCount": proof.owner_count.unwrap_or(0),
                    "Flags": proof.flags.unwrap_or(0),
                    "index": proof.keylet.to_uppercase(),
                },
                "challenger_proof": {
                    "verified_locally": true,
                    "quorum_validated": proof.quorum_validated,
                    "account_hash": proof.account_hash.to_uppercase(),
                    "shamap_depth": proof.path_depth,
                }
            }
        }),
    )
}

async fn handle_ledger_entry(state: &Arc<ClientState>, param: &Value) -> Response {
    let Some(index_hex) = param.get("index").and_then(Value::as_str) else {
        return rpc_err(
            "invalidParams",
            "missing 'index' (64-char hex SHAMap keylet)",
        );
    };
    let key: [u8; 32] = match hex::decode(index_hex.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
    {
        Some(k) => k,
        None => return rpc_err("invalidParams", "'index' must be a 32-byte hex string"),
    };
    let binary = param
        .get("binary")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let selector = match parse_ledger_selector(param) {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    let target_hash = {
        let v = state.verifier.read().await;
        match resolve_state_target_ledger(
            &v,
            selector,
            unix_now_secs(),
            state.config.max_tip_age_secs,
        ) {
            Ok(h) => h,
            Err(resp) => return resp,
        }
    };

    let proof = match fetch_verified_proof_from_peers(
        state,
        target_hash,
        key,
        TMLedgerMapType::LmAccountState,
        |v, resp| {
            v.verify_state_proof_bytes(
                &target_hash,
                resp.ledger_header.as_deref(),
                &key,
                &resp.path,
            )
        },
    )
    .await
    {
        Ok(p) => p,
        Err(err) => return peer_proof_failure_to_rpc(err),
    };

    let Some(entry) = proof.entry else {
        return json_response(
            StatusCode::OK,
            json!({
                "result": {
                    "status": "error",
                    "error": "entryNotFound",
                    "error_message": "Ledger entry not found (cryptographically proven absent)",
                    "verified": true,
                    "exists": false,
                    "validated": proof.quorum_validated,
                    "index": hex::encode(key).to_uppercase(),
                    "ledger_index": proof.header.ledger_seq,
                    "ledger_hash": hex::encode(proof.header.hash).to_uppercase(),
                    "challenger_proof": {
                        "verified": true,
                        "exists": false,
                        "verified_locally": true,
                        "quorum_validated": proof.quorum_validated,
                        "account_hash": hex::encode(proof.header.account_hash).to_uppercase(),
                        "shamap_depth": proof.path_depth,
                    }
                }
            }),
        );
    };

    let index_upper = hex::encode(key).to_uppercase();
    let mut result = json!({
        "status": "success",
        "validated": proof.quorum_validated,
        "index": index_upper,
        "ledger_index": proof.header.ledger_seq,
        "ledger_hash": hex::encode(proof.header.hash).to_uppercase(),
        "challenger_proof": {
            "verified_locally": true,
            "quorum_validated": proof.quorum_validated,
            "account_hash": hex::encode(proof.header.account_hash).to_uppercase(),
            "shamap_depth": proof.path_depth,
        }
    });
    if binary {
        let Some(raw_sle) = proof.raw_sle else {
            return rpc_err("internal", "missing raw_sle on included state proof");
        };
        result["node_binary"] = json!(hex::encode(raw_sle).to_uppercase());
    } else {
        let mut node_json = match stobject_to_json(&entry) {
            Ok(v) => v,
            Err(e) => {
                return rpc_err(
                    "verificationFailed",
                    &format!("failed to render verified SLE JSON: {e}"),
                )
            }
        };
        if let Some(obj) = node_json.as_object_mut() {
            obj.insert("index".to_owned(), json!(index_upper));
        }
        result["node"] = node_json;
    }

    json_response(StatusCode::OK, json!({ "result": result }))
}

async fn handle_submit(state: &Arc<ClientState>, param: &Value) -> Response {
    let Some(tx_blob_hex) = param.get("tx_blob").and_then(Value::as_str) else {
        return rpc_err(
            "invalidParams",
            "missing 'tx_blob' (hex-encoded signed transaction; sign locally in your wallet)",
        );
    };
    let tx_blob_trimmed = tx_blob_hex.trim();
    if tx_blob_trimmed.len() > 128 * 1024 {
        return rpc_err("invalidParams", "tx_blob exceeds 64 KiB maximum size");
    }
    let raw_tx = match hex::decode(tx_blob_trimmed) {
        Ok(b) if !b.is_empty() => b,
        _ => return rpc_err("invalidParams", "malformed hex 'tx_blob'"),
    };
    let tx_obj = match xrpl_codec::deserialize_with_options(&raw_tx, true) {
        Ok(o) => o,
        Err(e) => {
            return rpc_err(
                "invalidTransaction",
                &format!("non-canonical or invalid tx_blob: {e}"),
            )
        }
    };
    if tx_obj.get_vl(&sf::TXN_SIGNATURE).is_none() && tx_obj.get_array(&sf::SIGNERS).is_none() {
        return rpc_err(
            "invalidTransaction",
            "transaction is unsigned (challenger-light never holds private keys; pass a signed tx_blob)",
        );
    }
    if let Err(reason) =
        stateless::validate_user_tx_preflight(&tx_obj, Some(state.config.network.tx_network_id()))
    {
        return rpc_err("invalidTransaction", &reason);
    }

    let tm_tx = TMTransaction {
        raw_transaction: raw_tx,
        status: TransactionStatus::TsNew,
        receive_timestamp: Some(u64::from(ripple_epoch_now())),
        deferred: None,
    };
    let tx_id = tm_tx.transaction_id();
    let tx_id_bytes = *tx_id.as_bytes();
    let tx_hash_hex = hex::encode(tx_id_bytes).to_uppercase();
    let mut tx_json = match stobject_to_json(&tx_obj) {
        Ok(v) => v,
        Err(e) => return rpc_err("internal", &format!("failed to render tx_json: {e}")),
    };
    if let Some(obj) = tx_json.as_object_mut() {
        obj.insert("hash".to_owned(), json!(tx_hash_hex));
    }

    // Deduplicate identical tx_hash broadcasts within 30s to protect P2P hub reputation.
    {
        let mut recent = state.recent_submits.lock().await;
        let now = Instant::now();
        recent.retain(|_, ts| now.duration_since(*ts) < Duration::from_secs(30));
        if recent.contains_key(&tx_id_bytes) {
            return json_response(
                StatusCode::OK,
                json!({
                    "result": {
                        "status": "success",
                        "broadcast": true,
                        "applied": false,
                        "accepted": false,
                        "deduplicated": true,
                        "engine_result": "terQUEUED",
                        "engine_result_code": -89,
                        "engine_result_message": "Transaction already broadcast within the last 30s; verify inclusion via tx proof.",
                        "tx_hash": tx_hash_hex,
                        "tx_blob": tx_blob_trimmed.to_uppercase(),
                        "tx_json": tx_json,
                    }
                }),
            );
        }
        if recent.len() >= 1024 {
            recent.clear();
        }
        recent.insert(tx_id_bytes, now);
    }

    let peers_sent = state.overlay.broadcast_transaction(tm_tx).await;
    if peers_sent == 0 {
        state.recent_submits.lock().await.remove(&tx_id_bytes);
        return rpc_err(
            "noNetwork",
            "no connected XRPL peers available to broadcast transaction",
        );
    }
    info!(tx_hash = %tx_hash_hex, peers_sent, "broadcast signed tx_blob directly to XRPL P2P hubs");

    json_response(
        StatusCode::OK,
        json!({
            "result": {
                "status": "success",
                "broadcast": true,
                "applied": false,
                "accepted": false,
                "engine_result": "terQUEUED",
                "engine_result_code": -89,
                "engine_result_message": "Signed transaction broadcast to XRPL P2P peers; verify inclusion via tx proof.",
                "peers_sent": peers_sent,
                "tx_hash": tx_hash_hex,
                "tx_blob": tx_blob_hex.trim().to_uppercase(),
                "tx_json": tx_json,
            }
        }),
    )
}

async fn handle_tx(state: &Arc<ClientState>, param: &Value) -> Response {
    let Some(tx_hex) = param.get("transaction").and_then(Value::as_str) else {
        return rpc_err(
            "invalidParams",
            "missing 'transaction' (64-char hex tx hash)",
        );
    };
    let tx_hash: [u8; 32] = match hex::decode(tx_hex.trim())
        .ok()
        .and_then(|b| b.try_into().ok())
    {
        Some(k) => k,
        None => return rpc_err("invalidParams", "'transaction' must be a 32-byte hex hash"),
    };
    let binary = param
        .get("binary")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let selector = match parse_ledger_selector(param) {
        Ok(s) => s,
        Err(resp) => return resp,
    };

    // Determine candidate ledger hashes to prove against:
    // 1. Explicit `ledger_hash` or `ledger_index` if provided by the caller.
    // 2. Otherwise walk contiguous `parent_hash` links back from a fresh quorum tip (up to 10).
    let (targets, ledger_index_min, ledger_index_max): (Vec<[u8; 32]>, Option<u32>, Option<u32>) = {
        let v = state.verifier.read().await;
        match selector {
            LedgerSelector::Hash(h) => {
                if !v.is_quorum_validated(&h) {
                    return rpc_err(
                        "lgrNotFound",
                        "requested ledger_hash has not reached 80% UNL quorum",
                    );
                }
                let seq = v.header_by_hash(&h).map(|hdr| hdr.ledger_seq);
                (vec![h], seq, seq)
            }
            LedgerSelector::Seq(seq) => match v.header_by_seq(seq) {
                Some(h) if v.is_quorum_validated(&h.hash) => {
                    (vec![h.hash], Some(h.ledger_seq), Some(h.ledger_seq))
                }
                Some(_) => {
                    return rpc_err(
                        "lgrNotFound",
                        "requested ledger_index has not reached 80% UNL quorum",
                    )
                }
                None => {
                    return rpc_err(
                        "lgrNotFound",
                        "requested ledger_index not yet verified locally",
                    )
                }
            },
            LedgerSelector::Tip => {
                let Some(tip) = v.latest_quorum_header().cloned() else {
                    return rpc_err("noCurrent", "waiting for first 80% UNL quorum ledger");
                };
                if is_header_stale(
                    tip.close_time,
                    unix_now_secs(),
                    state.config.max_tip_age_secs,
                ) {
                    return rpc_err(
                        "noCurrent",
                        "latest verified quorum header is stale; syncing",
                    );
                }
                let recent = v.recent_quorum_headers(10);
                let mut chain: Vec<[u8; 32]> = Vec::with_capacity(recent.len());
                let max_seq = tip.ledger_seq;
                let mut min_seq = tip.ledger_seq;
                let mut cur = tip;
                chain.push(cur.hash);
                for prev_hdr in recent.into_iter().skip(1) {
                    if cur.parent_hash != prev_hdr.hash
                        || cur.ledger_seq != prev_hdr.ledger_seq.saturating_add(1)
                    {
                        return rpc_err(
                            "proofUnavailable",
                            "quorum ledger chain has a gap; cannot prove contiguous transaction absence",
                        );
                    }
                    if !v.is_quorum_validated(&prev_hdr.hash) {
                        return rpc_err(
                            "proofUnavailable",
                            "parent ledger in chain is not quorum-validated",
                        );
                    }
                    min_seq = prev_hdr.ledger_seq;
                    chain.push(prev_hdr.hash);
                    cur = prev_hdr;
                }
                (chain, Some(min_seq), Some(max_seq))
            }
        }
    };

    let checked_ledgers = targets.len();
    let mut all_proven_excluded = !targets.is_empty();
    let mut latest_absent_proof: Option<(LedgerHeader, usize)> = None;

    for target_hash in targets {
        let verified = fetch_verified_proof_from_peers(
            state,
            target_hash,
            tx_hash,
            TMLedgerMapType::LmTransaction,
            |v, resp| {
                v.verify_tx_proof_bytes(
                    &target_hash,
                    resp.ledger_header.as_deref(),
                    &tx_hash,
                    &resp.path,
                )
            },
        )
        .await;
        let Ok(proof) = verified else {
            all_proven_excluded = false;
            continue;
        };
        if !proof.quorum_validated {
            all_proven_excluded = false;
            continue;
        }
        match (proof.tx, proof.meta) {
            (Some(tx_obj), Some(meta_obj)) => {
                let mut out = match stobject_to_json(&tx_obj) {
                    Ok(v) => v,
                    Err(e) => {
                        return rpc_err(
                            "verificationFailed",
                            &format!("failed to render verified tx JSON: {e}"),
                        )
                    }
                };
                let mut meta_json = match stobject_to_json(&meta_obj) {
                    Ok(v) => v,
                    Err(e) => {
                        return rpc_err(
                            "verificationFailed",
                            &format!("failed to render verified meta JSON: {e}"),
                        )
                    }
                };
                let (tx_succeeded, delivered_amount) = xrpl_light_core::synthesize_tx_delivery(
                    &tx_obj,
                    &meta_obj,
                    &out,
                    &meta_json,
                    proof.header.ledger_seq,
                    proof.header.close_time,
                );
                let tx_result = meta_json
                    .get("TransactionResult")
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned);
                let challenger_proof = json!({
                    "verified_locally": true,
                    "quorum_validated": proof.quorum_validated,
                    "transaction_hash": hex::encode(proof.header.tx_hash).to_uppercase(),
                    "shamap_depth": proof.path_depth,
                    "tx_result": tx_result,
                    "tx_succeeded": tx_succeeded,
                    "delivered_amount": delivered_amount,
                });
                let hash_upper = hex::encode(tx_hash).to_uppercase();
                if binary {
                    let mut res_obj = json!({
                        "status": "success",
                        "hash": hash_upper,
                        "ledger_index": proof.header.ledger_seq,
                        "date": proof.header.close_time,
                        "validated": proof.quorum_validated,
                        "tx": hex::encode(proof.raw_tx.unwrap_or_default()).to_uppercase(),
                        "meta": hex::encode(proof.raw_meta.unwrap_or_default()).to_uppercase(),
                        "challenger_proof": challenger_proof,
                    });
                    if let Some(da) = delivered_amount {
                        res_obj["delivered_amount"] = da;
                    }
                    return json_response(StatusCode::OK, json!({ "result": res_obj }));
                }
                if let (Some(da), Some(m_obj)) = (&delivered_amount, meta_json.as_object_mut()) {
                    m_obj.insert("delivered_amount".to_owned(), da.clone());
                }
                if let Some(obj) = out.as_object_mut() {
                    obj.insert("status".to_owned(), json!("success"));
                    obj.insert("hash".to_owned(), json!(hash_upper));
                    obj.insert("ledger_index".to_owned(), json!(proof.header.ledger_seq));
                    obj.insert("date".to_owned(), json!(proof.header.close_time));
                    obj.insert("validated".to_owned(), json!(proof.quorum_validated));
                    if let Some(da) = delivered_amount {
                        obj.insert("delivered_amount".to_owned(), da);
                    }
                    obj.insert("meta".to_owned(), meta_json);
                    obj.insert("challenger_proof".to_owned(), challenger_proof);
                }
                return json_response(StatusCode::OK, json!({ "result": out }));
            }
            (None, None) => {
                if latest_absent_proof.is_none() {
                    latest_absent_proof = Some((proof.header, proof.path_depth));
                }
            }
            _ => {
                all_proven_excluded = false;
            }
        }
    }

    if !all_proven_excluded {
        return rpc_err(
            "proofUnavailable",
            "Cryptographic exclusion proof unavailable from peers; transaction is NOT proven absent",
        );
    }

    let mut err_obj = json!({
        "status": "error",
        "error": "txnNotFound",
        "verified": true,
        "exists": false,
        "searched_all": false,
        "checked_ledgers": checked_ledgers,
        "error_message": match (ledger_index_min, ledger_index_max) {
            (Some(lo), Some(hi)) => format!(
                "Transaction cryptographically proven absent in contiguous quorum-validated ledger range {lo}..={hi} ({checked_ledgers} ledger(s)); earlier history not searched"
            ),
            _ => format!(
                "Transaction cryptographically proven absent in {checked_ledgers} quorum-validated ledger(s); earlier history not searched"
            ),
        },
    });
    if let (Some(lo), Some(hi)) = (ledger_index_min, ledger_index_max) {
        err_obj["ledger_index_min"] = json!(lo);
        err_obj["ledger_index_max"] = json!(hi);
    }
    if let Some((hdr, depth)) = latest_absent_proof {
        err_obj["ledger_index"] = json!(hdr.ledger_seq);
        err_obj["ledger_hash"] = json!(hex::encode(hdr.hash).to_uppercase());
        err_obj["challenger_proof"] = json!({
            "verified": true,
            "exists": false,
            "searched_all": false,
            "verified_locally": true,
            "quorum_validated": true,
            "checked_ledgers": checked_ledgers,
            "ledger_index_min": ledger_index_min,
            "ledger_index_max": ledger_index_max,
            "shamap_depth": depth,
        });
    }
    json_response(StatusCode::OK, json!({ "result": err_obj }))
}

fn rpc_err(code: &str, message: &str) -> Response {
    json_response(
        StatusCode::OK,
        json!({
            "result": {
                "status": "error",
                "error": code,
                "error_message": message,
            }
        }),
    )
}

fn json_response(status: StatusCode, body: Value) -> Response {
    let mut headers = HeaderMap::new();
    headers.insert(
        header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/json"),
    );
    (status, headers, body.to_string()).into_response()
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            let is_cgnat = a == 100 && (64..=127).contains(&b);
            let is_this_network = a == 0;
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_documentation()
                && !v4.is_unspecified()
                && !v4.is_multicast()
                && !is_cgnat
                && !is_this_network
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback()
                && !v6.is_unspecified()
                && !v6.is_multicast()
                && !v6.is_unique_local()
                && !v6.is_unicast_link_local()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_latency_tracker_ranks_fastest_and_penalizes_failures() {
        let tracker = PeerLatencyTracker::default();
        let peers = [PeerId(1), PeerId(2), PeerId(3)];
        tracker.record_success(PeerId(1), Duration::from_millis(250));
        tracker.record_success(PeerId(2), Duration::from_millis(35));
        tracker.record_success(PeerId(3), Duration::from_millis(90));
        assert_eq!(
            tracker.rank_peers(&peers, 0),
            vec![PeerId(2), PeerId(3), PeerId(1)]
        );

        // A failure on the fastest peer pushes it behind healthy peers.
        tracker.record_failure(PeerId(2));
        assert_eq!(
            tracker.rank_peers(&peers, 0),
            vec![PeerId(3), PeerId(1), PeerId(2)]
        );

        // Recovery clears the consecutive-failure penalty.
        tracker.record_success(PeerId(2), Duration::from_millis(30));
        assert_eq!(tracker.rank_peers(&peers, 0)[0], PeerId(2));

        // Stalled primary peer that loses a hedged race drops behind healthy peers.
        tracker.record_stalled(PeerId(2), Duration::from_millis(350));
        assert_ne!(tracker.rank_peers(&peers, 0)[0], PeerId(2));

        // Map stays bounded under peer churn.
        for id in 0..200u64 {
            tracker.record_success(PeerId(id), Duration::from_millis(50));
        }
        assert!(tracker.peers.lock().unwrap().len() <= PeerLatencyTracker::MAX_ENTRIES);
    }

    #[test]
    fn recent_signed_messages_remembers_keys_with_their_ledger() {
        let mut seen = RecentSignedMessages::new(4);
        assert_eq!(seen.get(&[1; 32]), None);
        seen.insert([1; 32], Some([9; 32]));
        seen.insert([2; 32], None);
        assert_eq!(
            seen.get(&[1; 32]),
            Some(Some([9; 32])),
            "validation keeps its ledger hash"
        );
        assert_eq!(
            seen.get(&[2; 32]),
            Some(None),
            "proposal has no ledger hash"
        );
        assert_eq!(seen.get(&[3; 32]), None);
    }

    #[test]
    fn recent_signed_messages_is_bounded_and_keeps_the_newest_generation() {
        let mut seen = RecentSignedMessages::new(4);
        for i in 0..100u8 {
            seen.insert([i; 32], Some([i; 32]));
            assert_eq!(seen.get(&[i; 32]), Some(Some([i; 32])));
            assert!(seen.current.len() + seen.previous.len() <= 8);
        }
        assert!(
            seen.get(&[98; 32]).is_some(),
            "recent keys survive a rotation"
        );
        assert!(seen.get(&[0; 32]).is_none(), "old keys are forgotten");
    }

    #[test]
    fn header_request_before_quorum_goes_out_once() {
        let mut t = HeaderRequestTracker::default();
        let (h, now) = (Hash256([7; 32]), Instant::now());
        assert!(t.should_request(h, PeerId(1), false, now));
        assert!(!t.should_request(h, PeerId(1), false, now));
        assert!(!t.should_request(h, PeerId(2), false, now));
    }

    #[test]
    fn header_request_after_quorum_is_limited_to_one_per_peer_per_interval() {
        let mut t = HeaderRequestTracker::default();
        let (h, t0) = (Hash256([8; 32]), Instant::now());
        assert!(t.should_request(h, PeerId(1), false, t0));
        // Quorum reached, header still in flight: a burst of later validations arrives.
        let burst = t0 + Duration::from_millis(50);
        assert!(
            !t.should_request(h, PeerId(1), true, burst),
            "peer 1 was asked 50ms ago"
        );
        assert!(
            t.should_request(h, PeerId(2), true, burst),
            "peer 2 not asked yet"
        );
        for _ in 0..20 {
            assert!(!t.should_request(h, PeerId(1), true, burst));
            assert!(!t.should_request(h, PeerId(2), true, burst));
        }
        // Still missing after the retry interval: each peer may be asked again, once.
        let later = burst + HEADER_REREQUEST_INTERVAL;
        assert!(t.should_request(h, PeerId(2), true, later));
        assert!(!t.should_request(h, PeerId(2), true, later));
    }

    #[test]
    fn header_request_tracker_stays_bounded() {
        let mut t = HeaderRequestTracker::default();
        let now = Instant::now();
        for i in 0..(MAX_TRACKED_HEADER_REQUESTS as u32 * 3) {
            let mut b = [0u8; 32];
            b[..4].copy_from_slice(&i.to_be_bytes());
            assert!(t.should_request(Hash256(b), PeerId(1), false, now));
        }
        assert_eq!(t.asked.len(), MAX_TRACKED_HEADER_REQUESTS);
        assert_eq!(t.order.len(), MAX_TRACKED_HEADER_REQUESTS);

        // Most recent hash stays tracked (FIFO eviction does not wipe active cooldowns).
        let mut newest = [0u8; 32];
        newest[..4].copy_from_slice(&(MAX_TRACKED_HEADER_REQUESTS as u32 * 3 - 1).to_be_bytes());
        assert!(!t.can_request(Hash256(newest), PeerId(1), true, now));

        // Per-hash peer list is capped under peer churn.
        let churn_hash = Hash256([0xEE; 32]);
        for p in 0..(MAX_TRACKED_PEERS_PER_HASH as u64 * 2) {
            assert!(t.should_request(churn_hash, PeerId(p), true, now));
        }
        assert_eq!(
            t.asked.get(&churn_hash).map(Vec::len),
            Some(MAX_TRACKED_PEERS_PER_HASH)
        );

        // Unrecorded (failed) send does not burn the cooldown window.
        let retry_hash = Hash256([0xDD; 32]);
        assert!(t.can_request(retry_hash, PeerId(1), true, now));
        assert!(t.can_request(retry_hash, PeerId(1), true, now));
        t.record_request(retry_hash, PeerId(1), now);
        assert!(!t.can_request(retry_hash, PeerId(1), true, now));
    }

    #[tokio::test]
    async fn cancelled_raw_ledger_request_leaves_no_pending_cookie() {
        let map: Arc<PendingRawLedgerData> = Arc::new(Mutex::new(HashMap::new()));
        let request = {
            let map = Arc::clone(&map);
            async move {
                let (tx, rx) = oneshot::channel();
                map.lock().await.insert(7, (PeerId(0), tx));
                let _pending = PendingRawCookie { map, cookie: 7 };
                let _ = rx.await;
            }
        };
        // The deadline in `tx_set::fetch_tx_set` drops the request like this.
        let res = tokio::time::timeout(Duration::from_millis(50), request).await;
        assert!(res.is_err(), "the request should still be waiting");
        assert!(
            map.lock().await.is_empty(),
            "cookie left behind after a timeout"
        );
    }

    #[tokio::test]
    async fn pending_cookie_is_removed_even_when_the_map_is_locked_at_drop() {
        let map: Arc<PendingRawLedgerData> = Arc::new(Mutex::new(HashMap::new()));
        let (tx, _rx) = oneshot::channel();
        map.lock().await.insert(9, (PeerId(0), tx));
        let guard = PendingRawCookie {
            map: Arc::clone(&map),
            cookie: 9,
        };
        let held = map.lock().await;
        drop(guard);
        drop(held);
        for _ in 0..50 {
            if map.lock().await.is_empty() {
                return;
            }
            tokio::task::yield_now().await;
        }
        panic!("cookie not removed after a contended drop");
    }

    #[test]
    fn default_max_peers_is_capped_at_two() {
        let cfg = parse_args_from(std::iter::empty::<&str>()).expect("default args valid");
        assert_eq!(cfg.max_peers, 2);
        assert_eq!(cfg.network, Network::Mainnet);
        assert!(!cfg.stateless_propose);
    }

    #[test]
    fn unl_refresh_interval_is_60m_plus_bounded_jitter() {
        assert_eq!(UNL_REFRESH_INTERVAL, Duration::from_secs(3600));
        for _ in 0..64 {
            let jitter = unl_refresh_jitter();
            assert!(jitter < Duration::from_secs(300));
        }
    }

    #[test]
    fn unl_fetch_sleep_duration_uses_short_backoff_on_failure_and_full_interval_on_success() {
        let jitter = Duration::from_secs(42);
        // Initial bootstrap failures (unl_count == 0) use bounded exponential backoff <= 60s.
        assert_eq!(
            unl_fetch_sleep_duration(false, 0, 1, jitter),
            Duration::from_secs(5)
        );
        assert_eq!(
            unl_fetch_sleep_duration(false, 0, 2, jitter),
            Duration::from_secs(10)
        );
        assert_eq!(
            unl_fetch_sleep_duration(false, 0, 3, jitter),
            Duration::from_secs(20)
        );
        assert_eq!(
            unl_fetch_sleep_duration(false, 0, 4, jitter),
            Duration::from_secs(40)
        );
        assert_eq!(
            unl_fetch_sleep_duration(false, 0, 5, jitter),
            Duration::from_secs(60)
        );
        assert_eq!(
            unl_fetch_sleep_duration(false, 0, 20, jitter),
            Duration::from_secs(60)
        );

        // Refresh failures with an existing UNL also retry quickly (<= 60s).
        assert!(unl_fetch_sleep_duration(false, 35, 1, jitter) <= Duration::from_secs(60));
        // Even if succeeded=true, unl_count == 0 must NOT sleep 60 minutes.
        assert!(unl_fetch_sleep_duration(true, 0, 1, jitter) <= Duration::from_secs(60));

        // Only a successful load with unl_count > 0 sleeps UNL_REFRESH_INTERVAL + jitter.
        assert_eq!(
            unl_fetch_sleep_duration(true, 35, 0, jitter),
            UNL_REFRESH_INTERVAL + jitter
        );
    }

    #[test]
    fn stateless_propose_gated_on_mainnet_without_override() {
        let err = parse_args_from(["--stateless-propose"]).unwrap_err();
        assert!(
            err.contains("--allow-mainnet-propose"),
            "unexpected err: {err}"
        );
        assert!(err.contains("PRP\\0"), "unexpected err: {err}");

        let ok_main =
            parse_args_from(["--stateless-propose", "--allow-mainnet-propose"]).expect("override");
        assert!(ok_main.stateless_propose);
        assert_eq!(ok_main.network, Network::Mainnet);

        let ok_test =
            parse_args_from(["--stateless-propose", "--network", "testnet"]).expect("testnet ok");
        assert!(ok_test.stateless_propose);
        assert_eq!(ok_test.network, Network::Testnet);

        let ok_dev =
            parse_args_from(["--network", "devnet", "--stateless-propose"]).expect("devnet ok");
        assert!(ok_dev.stateless_propose);
        assert_eq!(ok_dev.network, Network::Devnet);
    }

    #[test]
    fn header_proof_matches_sha256_prefix_spec() {
        let node_id = "0123456789abcdef";
        let seq = 95_000_123u32;
        let hash_hex = "aa".repeat(32);
        let acct_hex = "bb".repeat(32);
        let proof = tui::compute_header_proof(node_id, seq, &hash_hex, &acct_hex);
        assert_eq!(proof.len(), 32);
        assert!(proof
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

        let expected_full = hex::encode(openssl::sha::sha256(
            format!("{node_id}:{seq}:{hash_hex}:{acct_hex}").as_bytes(),
        ));
        assert_eq!(proof, &expected_full[..32]);
    }

    #[test]
    fn auth_token_generates_64_hex_and_persists_with_0600_mode() {
        let mut raw = [0u8; 8];
        let _ = openssl::rand::rand_bytes(&mut raw);
        let dir = std::env::temp_dir().join(format!("challenger-light-test-{}", hex::encode(raw)));
        let token_path = dir.join("auth_token");

        let t1 = tui::load_or_create_auth_token_at(&token_path).unwrap();
        assert_eq!(t1.len(), 64);
        assert!(t1
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

        let t2 = tui::load_or_create_auth_token_at(&token_path).unwrap();
        assert_eq!(t1, t2);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn http_header_guard_enforces_loopback_host_origin_and_json_content_type() {
        let listen: SocketAddr = "127.0.0.1:5005".parse().unwrap();

        let mk_headers = |host: Option<&str>, origin: Option<&str>, ct: Option<&str>| {
            let mut h = HeaderMap::new();
            if let Some(v) = host {
                h.insert(header::HOST, v.parse().unwrap());
            }
            if let Some(v) = origin {
                h.insert(header::ORIGIN, v.parse().unwrap());
            }
            if let Some(v) = ct {
                h.insert(header::CONTENT_TYPE, v.parse().unwrap());
            }
            h
        };

        // Valid loopback POSTs.
        assert!(validate_http_request_headers(
            &mk_headers(Some("127.0.0.1:5005"), None, Some("application/json")),
            listen,
            true
        )
        .is_ok());
        assert!(validate_http_request_headers(
            &mk_headers(
                Some("localhost:5005"),
                Some("http://localhost:3000"),
                Some("application/json; charset=utf-8")
            ),
            listen,
            true
        )
        .is_ok());
        assert!(validate_http_request_headers(
            &mk_headers(
                Some("[::1]:5005"),
                Some("http://[::1]:8080"),
                Some("application/json")
            ),
            listen,
            true
        )
        .is_ok());

        // DNS rebinding Host rejected.
        assert_eq!(
            validate_http_request_headers(
                &mk_headers(Some("evil-rebind.com:5005"), None, Some("application/json")),
                listen,
                true
            )
            .unwrap_err()
            .status(),
            StatusCode::FORBIDDEN
        );
        // Missing Host rejected.
        assert_eq!(
            validate_http_request_headers(
                &mk_headers(None, None, Some("application/json")),
                listen,
                true
            )
            .unwrap_err()
            .status(),
            StatusCode::FORBIDDEN
        );
        // Cross-origin browser Origin and "null" Origin rejected.
        for bad_origin in ["https://evil.example", "null", "http://127.0.0.1.evil.com"] {
            assert_eq!(
                validate_http_request_headers(
                    &mk_headers(
                        Some("127.0.0.1:5005"),
                        Some(bad_origin),
                        Some("application/json")
                    ),
                    listen,
                    true
                )
                .unwrap_err()
                .status(),
                StatusCode::FORBIDDEN
            );
        }
        // Missing or non-JSON Content-Type on POST rejected with 415.
        for bad_ct in [
            None,
            Some("text/plain"),
            Some("application/x-www-form-urlencoded"),
        ] {
            assert_eq!(
                validate_http_request_headers(
                    &mk_headers(Some("127.0.0.1:5005"), None, bad_ct),
                    listen,
                    true
                )
                .unwrap_err()
                .status(),
                StatusCode::UNSUPPORTED_MEDIA_TYPE
            );
        }
    }

    #[test]
    fn quorum_tip_freshness_and_ledger_index_u32_overflow_checked() {
        let cfg = parse_args_from(["--max-tip-age-secs", "90"]).unwrap();
        assert_eq!(cfg.max_tip_age_secs, 90);

        // u32 overflow in ledger_index must be rejected, not silently truncated.
        let overflow = json!({ "ledger_index": u64::from(u32::MAX) + 5 });
        assert!(parse_ledger_selector(&overflow).is_err());
        let negative = json!({ "ledger_index": -1 });
        assert!(parse_ledger_selector(&negative).is_err());
        assert_eq!(
            parse_ledger_selector(&json!({ "ledger_index": "validated" })).unwrap(),
            LedgerSelector::Tip
        );
        assert_eq!(
            parse_ledger_selector(&json!({ "ledger_index": 42 })).unwrap(),
            LedgerSelector::Seq(42)
        );

        let close_time = 820_000_000u32;
        let hdr_unix = RIPPLE_EPOCH_OFFSET + u64::from(close_time);
        assert!(!is_header_stale(close_time, hdr_unix + 120, 120));
        assert!(is_header_stale(close_time, hdr_unix + 121, 120));
    }

    #[test]
    fn secure_upgrade_temp_dir_uses_csprng_0700_and_rejects_preexisting() {
        let base = std::env::temp_dir();
        let (dir, rand_hex) = create_secure_upgrade_temp_dir(&base).unwrap();
        assert_eq!(rand_hex.len(), 32);
        assert!(rand_hex.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(dir.exists());

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o700);
        }

        // Non-recursive DirBuilder without remove_dir_all must fail if pre-existing.
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(false);
        assert!(builder.create(&dir).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn peer_proof_fallback_skips_error_and_corrupt_peers_until_verified() {
        use xrpl_codec::{
            serialize, serialize_for_signing, sign_validation, STValue, VF_FULL_VALIDATION,
        };
        use xrpl_crypto::{HashPrefix, SecretKey};

        let pub_sk = NodePrivateKey::from_secret_key(SecretKey::from_bytes([11u8; 32]));
        let pub_pk = pub_sk.derive_public_key(KeyType::Ed25519).unwrap();
        let eph_sk = NodePrivateKey::from_secret_key(SecretKey::from_bytes([12u8; 32]));
        let eph_pk = eph_sk.derive_public_key(KeyType::Ed25519).unwrap();
        let val_sk = NodePrivateKey::from_secret_key(SecretKey::from_bytes([13u8; 32]));
        let val_pk = val_sk.derive_public_key(KeyType::Ed25519).unwrap();

        let mut man_obj = xrpl_codec::STObject::new();
        man_obj.insert(sf::SEQUENCE, STValue::UInt32(1)).unwrap();
        man_obj
            .insert(sf::PUBLIC_KEY, STValue::Vl(pub_pk.as_bytes().to_vec()))
            .unwrap();
        man_obj
            .insert(sf::SIGNING_PUB_KEY, STValue::Vl(eph_pk.as_bytes().to_vec()))
            .unwrap();
        let payload = serialize_for_signing(&man_obj).unwrap();
        let msig = pub_sk
            .sign_prefixed(KeyType::Ed25519, HashPrefix::Manifest, &[&payload])
            .unwrap();
        let ssig = eph_sk
            .sign_prefixed(KeyType::Ed25519, HashPrefix::Manifest, &[&payload])
            .unwrap();
        man_obj
            .insert(sf::MASTER_SIGNATURE, STValue::Vl(msig.0))
            .unwrap();
        man_obj.insert(sf::SIGNATURE, STValue::Vl(ssig.0)).unwrap();
        let manifest_b64 = openssl::base64::encode_block(&serialize(&man_obj).unwrap());

        let blob_str = json!({
            "sequence": 1,
            "effective": 100,
            "expiration": 900_000_000u32,
            "validators": [{
                "validation_public_key": hex::encode(val_pk.as_bytes()).to_uppercase()
            }]
        })
        .to_string();
        let unl_sig = hex::encode(
            eph_sk
                .sign(KeyType::Ed25519, blob_str.as_bytes())
                .unwrap()
                .0,
        );
        let unl_json = json!({
            "version": 1,
            "manifest": manifest_b64,
            "blob": openssl::base64::encode_block(blob_str.as_bytes()),
            "signature": unl_sig,
        })
        .to_string();

        let mut verifier = LightVerifier::new(&hex::encode(pub_pk.as_bytes())).unwrap();
        verifier.ingest_unl(&unl_json, 800_000_000).unwrap();

        let mut hdr = LedgerHeader {
            ledger_seq: 100,
            drops: 100_000_000_000_000_000,
            parent_hash: [0x11; 32],
            tx_hash: [0u8; 32],
            account_hash: [0u8; 32],
            parent_close_time: 800_000_096,
            close_time: 800_000_100,
            close_time_resolution: 10,
            close_flags: 0,
            hash: [0u8; 32],
            validated: false,
            accepted: true,
        };
        hdr.update_hash();
        let raw_hdr = hdr.encode_raw(false);

        let mut val_obj = xrpl_codec::STObject::new();
        val_obj
            .insert(sf::FLAGS, STValue::UInt32(VF_FULL_VALIDATION))
            .unwrap();
        val_obj
            .insert(sf::LEDGER_SEQUENCE, STValue::UInt32(100))
            .unwrap();
        val_obj
            .insert(sf::SIGNING_TIME, STValue::UInt32(800_000_100))
            .unwrap();
        val_obj
            .insert(sf::LEDGER_HASH, STValue::Hash256(Hash256(hdr.hash)))
            .unwrap();
        sign_validation(&mut val_obj, val_pk.as_public_key(), val_sk.as_secret_key()).unwrap();
        verifier
            .verify_validation_bytes_at(&serialize(&val_obj).unwrap(), 800_000_100)
            .unwrap();
        verifier.verify_ledger_header_bytes(&raw_hdr).unwrap();

        let lock = RwLock::new(verifier);
        let tx_hash = [0xAB; 32];
        let peers = [1u32, 2u32, 3u32];

        let proof = try_peers_with_verifier(
            &lock,
            &peers,
            0,
            |pid, _is_last| async move {
                match pid {
                    // Peer 1: returns explicit P2P error
                    1 => Ok(TMProofPathResponse {
                        key: Hash256(tx_hash),
                        ledger_hash: Hash256(hdr.hash),
                        map_type: TMLedgerMapType::LmTransaction,
                        ledger_header: None,
                        path: Vec::new(),
                        error: Some(xrpl_overlay::TMReplyError::ReNoLedger),
                    }),
                    // Peer 2: returns tampered non-empty path for zero root (fails SHAMap verify)
                    2 => Ok(TMProofPathResponse {
                        key: Hash256(tx_hash),
                        ledger_hash: Hash256(hdr.hash),
                        map_type: TMLedgerMapType::LmTransaction,
                        ledger_header: None,
                        path: vec![vec![0xDE, 0xAD]],
                        error: None,
                    }),
                    // Peer 3: honest exclusion proof (empty path for zero tx_hash root)
                    _ => Ok(TMProofPathResponse {
                        key: Hash256(tx_hash),
                        ledger_hash: Hash256(hdr.hash),
                        map_type: TMLedgerMapType::LmTransaction,
                        ledger_header: None,
                        path: Vec::new(),
                        error: None,
                    }),
                }
            },
            |v, resp| {
                v.verify_tx_proof_bytes(
                    &hdr.hash,
                    resp.ledger_header.as_deref(),
                    &tx_hash,
                    &resp.path,
                )
            },
        )
        .await
        .expect("should fall back past bad peers 1 & 2 to honest peer 3");

        assert!(proof.quorum_validated);
        assert!(proof.tx.is_none());
    }

    #[tokio::test]
    async fn verify_witness_submit_and_ledger_rpc_contracts_enforced() {
        use axum::body::to_bytes;
        use xrpl_codec::{
            serialize, serialize_for_signing, sign_transaction, sign_validation, STAmount,
            STObject, STValue, TransactionType, VF_FULL_VALIDATION,
        };
        use xrpl_crypto::{HashPrefix, Seed};

        let pub_sk = NodePrivateKey::from_secret_key(SecretKey::from_bytes([21u8; 32]));
        let pub_pk = pub_sk.derive_public_key(KeyType::Ed25519).unwrap();
        let eph_sk = NodePrivateKey::from_secret_key(SecretKey::from_bytes([22u8; 32]));
        let eph_pk = eph_sk.derive_public_key(KeyType::Ed25519).unwrap();
        let val_sk = NodePrivateKey::from_secret_key(SecretKey::from_bytes([23u8; 32]));
        let val_pk = val_sk.derive_public_key(KeyType::Ed25519).unwrap();

        let mut man_obj = STObject::new();
        man_obj.insert(sf::SEQUENCE, STValue::UInt32(1)).unwrap();
        man_obj
            .insert(sf::PUBLIC_KEY, STValue::Vl(pub_pk.as_bytes().to_vec()))
            .unwrap();
        man_obj
            .insert(sf::SIGNING_PUB_KEY, STValue::Vl(eph_pk.as_bytes().to_vec()))
            .unwrap();
        let payload = serialize_for_signing(&man_obj).unwrap();
        man_obj
            .insert(
                sf::MASTER_SIGNATURE,
                STValue::Vl(
                    pub_sk
                        .sign_prefixed(KeyType::Ed25519, HashPrefix::Manifest, &[&payload])
                        .unwrap()
                        .0,
                ),
            )
            .unwrap();
        man_obj
            .insert(
                sf::SIGNATURE,
                STValue::Vl(
                    eph_sk
                        .sign_prefixed(KeyType::Ed25519, HashPrefix::Manifest, &[&payload])
                        .unwrap()
                        .0,
                ),
            )
            .unwrap();
        let blob_str = json!({
            "sequence": 1,
            "effective": 100,
            "expiration": 999_999_999u32,
            "validators": [{
                "validation_public_key": hex::encode(val_pk.as_bytes()).to_uppercase()
            }]
        })
        .to_string();
        let unl_json = json!({
            "version": 1,
            "manifest": openssl::base64::encode_block(&serialize(&man_obj).unwrap()),
            "blob": openssl::base64::encode_block(blob_str.as_bytes()),
            "signature": hex::encode(eph_sk.sign(KeyType::Ed25519, blob_str.as_bytes()).unwrap().0),
        })
        .to_string();

        let mut cfg = parse_args_from(std::iter::empty::<&str>()).unwrap();
        cfg.publisher_key = hex::encode(pub_pk.as_bytes());
        let mut verifier = LightVerifier::new(&cfg.publisher_key).unwrap();
        verifier.ingest_unl(&unl_json, 800_000_000).unwrap();

        let mut hdr = LedgerHeader {
            ledger_seq: 500,
            drops: 100_000_000_000_000_000,
            parent_hash: [0x22; 32],
            tx_hash: [0u8; 32],
            account_hash: [0u8; 32],
            parent_close_time: 800_000_196,
            close_time: 800_000_200, // stale vs wall clock
            close_time_resolution: 10,
            close_flags: 0,
            hash: [0u8; 32],
            validated: false,
            accepted: true,
        };
        hdr.update_hash();
        let mut val_obj = STObject::new();
        val_obj
            .insert(sf::FLAGS, STValue::UInt32(VF_FULL_VALIDATION))
            .unwrap();
        val_obj
            .insert(sf::LEDGER_SEQUENCE, STValue::UInt32(500))
            .unwrap();
        val_obj
            .insert(sf::SIGNING_TIME, STValue::UInt32(800_000_200))
            .unwrap();
        val_obj
            .insert(sf::LEDGER_HASH, STValue::Hash256(Hash256(hdr.hash)))
            .unwrap();
        sign_validation(&mut val_obj, val_pk.as_public_key(), val_sk.as_secret_key()).unwrap();
        verifier
            .verify_validation_bytes_at(&serialize(&val_obj).unwrap(), 800_000_200)
            .unwrap();
        verifier
            .verify_ledger_header_bytes(&hdr.encode_raw(false))
            .unwrap();

        let node_sk = NodePrivateKey::from_secret_key(SecretKey::random());
        let node_pk = node_sk.derive_public_key(KeyType::Secp256k1).unwrap();
        let overlay_cfg = OverlayConfig::new(node_pk, node_sk, "127.0.0.1:0".parse().unwrap());
        let (overlay, _rx) = OverlayManager::start(overlay_cfg).await.unwrap();
        let proposer = stateless::StatelessProposer::new(false, None, Some(0)).unwrap();

        let state = Arc::new(ClientState {
            config: cfg,
            overlay,
            verifier: RwLock::new(verifier),
            proposer: Mutex::new(proposer),
            verify_stats: StatelessVerifyStats::new(false),
            pending_proofs: Mutex::new(HashMap::new()),
            cookie_to_proof: std::sync::Mutex::new(HashMap::new()),
            pending_raw_ledger_data: Arc::new(Mutex::new(HashMap::new())),
            next_cookie: AtomicU64::new(1),
            proof_rr: AtomicUsize::new(0),
            peer_latency: PeerLatencyTracker::default(),
            discovered_peers: Mutex::new(VecDeque::new()),
            rpc_requests: AtomicU64::new(0),
            header_requests: HeaderRequestStats::default(),
            duplicate_signed_messages: AtomicU64::new(0),
            started_at: Instant::now(),
            ledger_tx: tokio::sync::broadcast::channel(16).0,
            last_broadcast_seq: AtomicU32::new(0),
            fee_cache: RwLock::new(None),
            fee_fetch_lock: Mutex::new(()),
            account_objects_sem: tokio::sync::Semaphore::new(4),
            object_proof_sem: tokio::sync::Semaphore::new(16),
            tx_set_sem: tokio::sync::Semaphore::new(TX_SET_MAX_CONCURRENT),
            recent_submits: Mutex::new(HashMap::new()),
            mesh_metrics: Arc::new(mesh_relay::MeshMetrics::from_config(
                &mesh_relay::MeshConfig::default(),
            )),
            mesh_controller: Arc::new(mesh_relay::MeshRelayController::new(
                mesh_relay::MeshConfig::default(),
                "Test-Node".to_owned(),
                Arc::new(mesh_relay::MeshMetrics::from_config(
                    &mesh_relay::MeshConfig::default(),
                )),
            )),
        });

        let body_json = |resp: Response| async move {
            let b = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
            serde_json::from_slice::<Value>(&b).unwrap()
        };

        // 1. handle_ledger rejects stale Tip with noCurrent, but explicit ledger_index succeeds with challenger_proof.
        let stale_lgr = body_json(handle_ledger(&state, &json!({})).await).await;
        assert_eq!(stale_lgr["result"]["error"], "noCurrent");

        let lgr_resp =
            body_json(handle_ledger(&state, &json!({ "ledger_index": 500 })).await).await;
        assert_eq!(lgr_resp["result"]["status"], "success");
        assert_eq!(
            lgr_resp["result"]["challenger_proof"]["verified_locally"],
            true
        );
        assert_eq!(
            lgr_resp["result"]["challenger_proof"]["quorum_validated"],
            true
        );

        // 2. Stale quorum tip rejected on account_info and ledger_entry with noCurrent.
        let stale_acct = body_json(
            handle_account_info(
                &state,
                &json!({ "account": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh" }),
            )
            .await,
        )
        .await;
        assert_eq!(stale_acct["result"]["error"], "noCurrent");
        assert!(stale_acct["result"]["error_message"]
            .as_str()
            .unwrap()
            .contains("stale"));

        let stale_le =
            body_json(handle_ledger_entry(&state, &json!({ "index": "aa".repeat(32) })).await)
                .await;
        assert_eq!(stale_le["result"]["error"], "noCurrent");

        // 3. handle_verify_witness rejects unanchored base_account_hash with verified: false,
        //    and accepts quorum-validated base_account_hash ([0u8; 32]).
        let unanchored = body_json(
            handle_verify_witness(
                &state,
                &json!({
                    "base_account_hash": "ff".repeat(32),
                    "expected_post_account_hash": "ff".repeat(32),
                    "proofs": [],
                    "mutations": []
                }),
            )
            .await,
        )
        .await;
        assert_eq!(unanchored["result"]["status"], "error");
        assert_eq!(unanchored["result"]["verified"], false);

        let anchored = body_json(
            handle_verify_witness(
                &state,
                &json!({
                    "ledger_hash": hex::encode(hdr.hash),
                    "base_account_hash": "00".repeat(32),
                    "expected_post_account_hash": "00".repeat(32),
                    "proofs": [],
                    "mutations": []
                }),
            )
            .await,
        )
        .await;
        assert_eq!(anchored["result"]["status"], "success");
        assert_eq!(anchored["result"]["verified"], true);

        // 3b. handle_verify_witness fallback without ledger_hash rejects stale header.
        let stale_witness = body_json(
            handle_verify_witness(
                &state,
                &json!({
                    "base_account_hash": "00".repeat(32),
                    "expected_post_account_hash": "00".repeat(32),
                    "proofs": [],
                    "mutations": []
                }),
            )
            .await,
        )
        .await;
        assert_eq!(stale_witness["result"]["error"], "noCurrent");
        assert_eq!(stale_witness["result"]["verified"], false);

        // 4. handle_submit rejects invalid signatures and wrong NetworkID BEFORE peer check.
        let (pk, sk) = Seed::from_passphrase("submit-preflight")
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap();
        let (dest_pk, _) = Seed::from_passphrase("submit-dest")
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap();
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        tx.set_account(sf::ACCOUNT, pk.account_id()).unwrap();
        tx.set_account(sf::DESTINATION, dest_pk.account_id())
            .unwrap();
        tx.set_amount(sf::AMOUNT, STAmount::xrp(1_000_000).unwrap())
            .unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        sign_transaction(&mut tx, pk.as_public_key(), sk.as_secret_key()).unwrap();
        let mut tampered_raw = serialize(&tx).unwrap();
        let last = tampered_raw.len() - 1;
        tampered_raw[last] ^= 0xff;

        let bad_sig_res = body_json(
            handle_submit(&state, &json!({ "tx_blob": hex::encode(&tampered_raw) })).await,
        )
        .await;
        assert_eq!(bad_sig_res["result"]["error"], "invalidTransaction");

        // Valid signature passes preflight and hits noNetwork (since 0 peers in unit test).
        let good_raw = serialize(&tx).unwrap();
        let good_sig_res =
            body_json(handle_submit(&state, &json!({ "tx_blob": hex::encode(&good_raw) })).await)
                .await;
        assert_eq!(good_sig_res["result"]["error"], "noNetwork");

        // 4b. handle_submit rejects self-signed txs missing Account or with zero Fee BEFORE peer broadcast.
        let mut no_acct_tx = STObject::new();
        no_acct_tx
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        no_acct_tx
            .set_account(sf::DESTINATION, dest_pk.account_id())
            .unwrap();
        no_acct_tx
            .set_amount(sf::AMOUNT, STAmount::xrp(1_000_000).unwrap())
            .unwrap();
        no_acct_tx
            .set_amount(sf::FEE, STAmount::xrp(12).unwrap())
            .unwrap();
        no_acct_tx.set_u32(sf::SEQUENCE, 1).unwrap();
        sign_transaction(&mut no_acct_tx, pk.as_public_key(), sk.as_secret_key()).unwrap();
        let no_acct_res = body_json(
            handle_submit(
                &state,
                &json!({ "tx_blob": hex::encode(serialize(&no_acct_tx).unwrap()) }),
            )
            .await,
        )
        .await;
        assert_eq!(no_acct_res["result"]["error"], "invalidTransaction");

        let mut zero_fee_tx = STObject::new();
        zero_fee_tx
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        zero_fee_tx
            .set_account(sf::ACCOUNT, pk.account_id())
            .unwrap();
        zero_fee_tx
            .set_account(sf::DESTINATION, dest_pk.account_id())
            .unwrap();
        zero_fee_tx
            .set_amount(sf::AMOUNT, STAmount::xrp(1_000_000).unwrap())
            .unwrap();
        zero_fee_tx
            .set_amount(sf::FEE, STAmount::xrp(0).unwrap())
            .unwrap();
        zero_fee_tx.set_u32(sf::SEQUENCE, 1).unwrap();
        sign_transaction(&mut zero_fee_tx, pk.as_public_key(), sk.as_secret_key()).unwrap();
        let zero_fee_res = body_json(
            handle_submit(
                &state,
                &json!({ "tx_blob": hex::encode(serialize(&zero_fee_tx).unwrap()) }),
            )
            .await,
        )
        .await;
        assert_eq!(zero_fee_res["result"]["error"], "invalidTransaction");

        // 4c. handle_verify_witness runs off-loop WITHOUT locking state.proposer and rejects oversized arrays.
        {
            let _held_proposer_guard = state.proposer.lock().await;
            let unlocked_witness = tokio::time::timeout(
                Duration::from_secs(2),
                handle_verify_witness(
                    &state,
                    &json!({
                        "ledger_hash": hex::encode(hdr.hash),
                        "base_account_hash": "00".repeat(32),
                        "expected_post_account_hash": "00".repeat(32),
                        "proofs": [],
                        "mutations": []
                    }),
                ),
            )
            .await
            .expect("handle_verify_witness must not deadlock on state.proposer mutex");
            let unlocked_json = body_json(unlocked_witness).await;
            assert_eq!(unlocked_json["result"]["status"], "success");
            assert_eq!(unlocked_json["result"]["verified"], true);

            let oversized_proofs: Vec<Value> = (0..=stateless::MAX_WITNESS_PROOFS)
                .map(|_| json!({ "key": "11".repeat(32), "path": [] }))
                .collect();
            let too_many_res = body_json(
                handle_verify_witness(
                    &state,
                    &json!({
                        "ledger_hash": hex::encode(hdr.hash),
                        "base_account_hash": "00".repeat(32),
                        "expected_post_account_hash": "00".repeat(32),
                        "proofs": oversized_proofs,
                        "mutations": []
                    }),
                )
                .await,
            )
            .await;
            assert_eq!(too_many_res["result"]["error"], "invalidParams");
            assert_eq!(too_many_res["result"]["verified"], false);
        }

        // 5. handle_tx on stale Tip returns noCurrent; with explicit ledger_hash & 0 peers returns proofUnavailable, NEVER txnNotFound!
        let tx_stale =
            body_json(handle_tx(&state, &json!({ "transaction": "cc".repeat(32) })).await).await;
        assert_eq!(tx_stale["result"]["error"], "noCurrent");

        let tx_unavail = body_json(
            handle_tx(
                &state,
                &json!({ "transaction": "cc".repeat(32), "ledger_hash": hex::encode(hdr.hash) }),
            )
            .await,
        )
        .await;
        assert_eq!(tx_unavail["result"]["error"], "proofUnavailable");

        // 6. handle_tx Tip path detects non-contiguous parent_hash gap and returns proofUnavailable.
        let fresh_now = ripple_epoch_now();
        {
            let mut v = state.verifier.write().await;
            let mut hdr_a = LedgerHeader {
                ledger_seq: 600,
                drops: 100_000_000_000_000_000,
                parent_hash: [0x11; 32],
                tx_hash: [0u8; 32],
                account_hash: [0u8; 32],
                parent_close_time: fresh_now - 10,
                close_time: fresh_now - 6,
                close_time_resolution: 10,
                close_flags: 0,
                hash: [0u8; 32],
                validated: false,
                accepted: true,
            };
            hdr_a.update_hash();
            // Ledger 602 skips 601 (non-contiguous gap!)
            let mut hdr_b = LedgerHeader {
                ledger_seq: 602,
                drops: 100_000_000_000_000_000,
                parent_hash: [0x22; 32],
                tx_hash: [0u8; 32],
                account_hash: [0u8; 32],
                parent_close_time: fresh_now - 4,
                close_time: fresh_now,
                close_time_resolution: 10,
                close_flags: 0,
                hash: [0u8; 32],
                validated: false,
                accepted: true,
            };
            hdr_b.update_hash();
            for h in [&hdr_a, &hdr_b] {
                let mut vo = STObject::new();
                vo.insert(sf::FLAGS, STValue::UInt32(VF_FULL_VALIDATION))
                    .unwrap();
                vo.insert(sf::LEDGER_SEQUENCE, STValue::UInt32(h.ledger_seq))
                    .unwrap();
                vo.insert(sf::SIGNING_TIME, STValue::UInt32(fresh_now))
                    .unwrap();
                vo.insert(sf::LEDGER_HASH, STValue::Hash256(Hash256(h.hash)))
                    .unwrap();
                sign_validation(&mut vo, val_pk.as_public_key(), val_sk.as_secret_key()).unwrap();
                v.verify_validation_bytes_at(&serialize(&vo).unwrap(), fresh_now)
                    .unwrap();
                v.verify_ledger_header_bytes(&h.encode_raw(false)).unwrap();
            }
        }
        let tx_gap =
            body_json(handle_tx(&state, &json!({ "transaction": "dd".repeat(32) })).await).await;
        assert_eq!(tx_gap["result"]["error"], "proofUnavailable");
        assert!(tx_gap["result"]["error_message"]
            .as_str()
            .unwrap()
            .contains("gap"));
    }

    #[test]
    fn http_header_guard_rejects_duplicates_and_empty_origin() {
        let listen: SocketAddr = "127.0.0.1:5005".parse().unwrap();

        // Empty Origin rejected
        assert!(!is_allowed_origin("", listen.ip()));
        assert!(!is_allowed_origin("   ", listen.ip()));
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "127.0.0.1:5005".parse().unwrap());
        h.insert(header::ORIGIN, "".parse().unwrap());
        assert!(validate_http_request_headers(&h, listen, false).is_err());

        // Duplicate Host rejected
        let mut h = HeaderMap::new();
        h.append(header::HOST, "127.0.0.1:5005".parse().unwrap());
        h.append(header::HOST, "evil.example".parse().unwrap());
        assert!(validate_http_request_headers(&h, listen, false).is_err());

        // Duplicate Origin rejected
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "127.0.0.1:5005".parse().unwrap());
        h.append(header::ORIGIN, "http://127.0.0.1:5005".parse().unwrap());
        h.append(header::ORIGIN, "https://evil.example".parse().unwrap());
        assert!(validate_http_request_headers(&h, listen, false).is_err());

        // Duplicate Content-Type rejected
        let mut h = HeaderMap::new();
        h.insert(header::HOST, "127.0.0.1:5005".parse().unwrap());
        h.append(header::CONTENT_TYPE, "application/json".parse().unwrap());
        h.append(header::CONTENT_TYPE, "text/plain".parse().unwrap());
        assert!(validate_http_request_headers(&h, listen, true).is_err());
    }

    #[tokio::test]
    async fn tx_set_rpc_without_a_quorum_header_does_not_fetch() {
        use axum::body::to_bytes;

        let cfg = parse_args_from(std::iter::empty::<&str>()).unwrap();
        let verifier = LightVerifier::new(&cfg.publisher_key).unwrap();
        let node_sk = NodePrivateKey::from_secret_key(SecretKey::random());
        let node_pk = node_sk.derive_public_key(KeyType::Secp256k1).unwrap();
        let overlay_cfg = OverlayConfig::new(node_pk, node_sk, "127.0.0.1:0".parse().unwrap());
        let (overlay, _rx) = OverlayManager::start(overlay_cfg).await.unwrap();
        let proposer = stateless::StatelessProposer::new(false, None, Some(0)).unwrap();
        let mesh_metrics = Arc::new(mesh_relay::MeshMetrics::from_config(
            &mesh_relay::MeshConfig::default(),
        ));
        let state = Arc::new(ClientState {
            config: cfg,
            overlay,
            verifier: RwLock::new(verifier),
            proposer: Mutex::new(proposer),
            verify_stats: StatelessVerifyStats::new(false),
            pending_proofs: Mutex::new(HashMap::new()),
            cookie_to_proof: std::sync::Mutex::new(HashMap::new()),
            pending_raw_ledger_data: Arc::new(Mutex::new(HashMap::new())),
            next_cookie: AtomicU64::new(1),
            proof_rr: AtomicUsize::new(0),
            peer_latency: PeerLatencyTracker::default(),
            discovered_peers: Mutex::new(VecDeque::new()),
            rpc_requests: AtomicU64::new(0),
            header_requests: HeaderRequestStats::default(),
            duplicate_signed_messages: AtomicU64::new(0),
            started_at: Instant::now(),
            ledger_tx: tokio::sync::broadcast::channel(16).0,
            last_broadcast_seq: AtomicU32::new(0),
            fee_cache: RwLock::new(None),
            fee_fetch_lock: Mutex::new(()),
            account_objects_sem: tokio::sync::Semaphore::new(4),
            object_proof_sem: tokio::sync::Semaphore::new(16),
            tx_set_sem: tokio::sync::Semaphore::new(TX_SET_MAX_CONCURRENT),
            recent_submits: Mutex::new(HashMap::new()),
            mesh_metrics: Arc::clone(&mesh_metrics),
            mesh_controller: Arc::new(mesh_relay::MeshRelayController::new(
                mesh_relay::MeshConfig::default(),
                "TxSet-Test".to_owned(),
                mesh_metrics,
            )),
        });

        let body_json = |resp: Response| async move {
            let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
            serde_json::from_slice::<Value>(&bytes).unwrap()
        };

        let tip = body_json(handle_tx_set(&state, &json!({})).await).await;
        assert_eq!(tip["result"]["error"], "noCurrent");

        let missing = body_json(handle_tx_set(&state, &json!({ "ledger_index": 1 })).await).await;
        assert_eq!(missing["result"]["error"], "lgrNotFound");

        let bad = body_json(handle_tx_set(&state, &json!({ "ledger_hash": "zz" })).await).await;
        assert_eq!(bad["result"]["error"], "invalidParams");

        let ws = wallet_ws::dispatch_wallet_command(&state, "tx_set", &json!({})).await;
        assert_eq!(ws["error"], "noCurrent");
    }

    #[tokio::test]
    async fn tx_set_semaphore_returns_too_busy_when_saturated() {
        use axum::body::to_bytes;

        let sem = tokio::sync::Semaphore::new(TX_SET_MAX_CONCURRENT);
        let mut held = Vec::new();
        for _ in 0..TX_SET_MAX_CONCURRENT {
            held.push(sem.acquire().await.unwrap());
        }
        let resp = acquire_tx_set_permit(&sem, Duration::from_millis(20))
            .await
            .expect_err("saturated semaphore must return tooBusy");
        let bytes = to_bytes(resp.into_body(), 1024 * 1024).await.unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["result"]["error"], "tooBusy");

        drop(held);
        assert!(acquire_tx_set_permit(&sem, Duration::from_millis(20))
            .await
            .is_ok());
    }

    #[test]
    fn windows_expand_archive_command_passes_paths_via_env_and_literal_path() {
        use std::ffi::OsStr;
        use std::path::Path;

        let dir = Path::new("/tmp/temp dir;Start-Process calc $(whoami)[0]");
        let archive = dir.join("challenger-light-windows-x86_64.zip");
        let cmd = build_windows_expand_archive_command(&archive, dir);

        assert_eq!(cmd.get_program(), OsStr::new("powershell"));
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(args.iter().any(|a| a == "-NoProfile"));
        assert!(args.iter().any(|a| a == "-NonInteractive"));
        assert!(
            args.iter().any(|a| {
                a.contains("Expand-Archive")
                    && a.contains("-LiteralPath $env:CHALLENGER_ZIP")
                    && a.contains("-DestinationPath $env:CHALLENGER_DEST")
            }),
            "unexpected powershell args: {args:?}"
        );
        // Paths containing spaces / metacharacters must never appear in CLI arguments.
        for a in &args {
            assert!(
                !a.contains("temp dir") && !a.contains("Start-Process") && !a.contains("whoami"),
                "untrusted path leaked into powershell command args: {a:?}"
            );
        }

        let envs: Vec<(String, Option<String>)> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|vv| vv.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert!(envs.contains(&(
            "CHALLENGER_ZIP".to_owned(),
            Some(archive.to_string_lossy().into_owned())
        )));
        assert!(envs.contains(&(
            "CHALLENGER_DEST".to_owned(),
            Some(dir.to_string_lossy().into_owned())
        )));
    }

    #[tokio::test]
    async fn handle_submit_no_network_does_not_poison_recent_submits() {
        use axum::body::to_bytes;
        use xrpl_codec::{serialize, sf, sign_transaction, STAmount, STObject, TransactionType};
        use xrpl_crypto::{KeyType, Seed};

        let cfg = parse_args_from(std::iter::empty::<&str>()).unwrap();
        let verifier = LightVerifier::new(&cfg.publisher_key).unwrap();
        let node_sk = NodePrivateKey::from_secret_key(SecretKey::random());
        let node_pk = node_sk.derive_public_key(KeyType::Secp256k1).unwrap();
        let overlay_cfg = OverlayConfig::new(node_pk, node_sk, "127.0.0.1:0".parse().unwrap());
        let (overlay, _rx) = OverlayManager::start(overlay_cfg).await.unwrap();
        let proposer = stateless::StatelessProposer::new(false, None, Some(0)).unwrap();
        let mesh_metrics = Arc::new(mesh_relay::MeshMetrics::from_config(
            &mesh_relay::MeshConfig::default(),
        ));
        let state = Arc::new(ClientState {
            config: cfg,
            overlay,
            verifier: RwLock::new(verifier),
            proposer: Mutex::new(proposer),
            verify_stats: StatelessVerifyStats::new(false),
            pending_proofs: Mutex::new(HashMap::new()),
            cookie_to_proof: std::sync::Mutex::new(HashMap::new()),
            pending_raw_ledger_data: Arc::new(Mutex::new(HashMap::new())),
            next_cookie: AtomicU64::new(1),
            proof_rr: AtomicUsize::new(0),
            peer_latency: PeerLatencyTracker::default(),
            discovered_peers: Mutex::new(VecDeque::new()),
            rpc_requests: AtomicU64::new(0),
            header_requests: HeaderRequestStats::default(),
            duplicate_signed_messages: AtomicU64::new(0),
            started_at: Instant::now(),
            ledger_tx: tokio::sync::broadcast::channel(16).0,
            last_broadcast_seq: AtomicU32::new(0),
            fee_cache: RwLock::new(None),
            fee_fetch_lock: Mutex::new(()),
            account_objects_sem: tokio::sync::Semaphore::new(4),
            object_proof_sem: tokio::sync::Semaphore::new(16),
            tx_set_sem: tokio::sync::Semaphore::new(TX_SET_MAX_CONCURRENT),
            recent_submits: Mutex::new(HashMap::new()),
            mesh_metrics: Arc::clone(&mesh_metrics),
            mesh_controller: Arc::new(mesh_relay::MeshRelayController::new(
                mesh_relay::MeshConfig::default(),
                "Submit-Test".to_owned(),
                mesh_metrics,
            )),
        });

        let (pk, sk) = Seed::from_passphrase("submit-nonetwork-retry")
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap();
        let (dest_pk, _) = Seed::from_passphrase("submit-nonetwork-dest")
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap();
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        tx.set_account(sf::ACCOUNT, pk.account_id()).unwrap();
        tx.set_account(sf::DESTINATION, dest_pk.account_id())
            .unwrap();
        tx.set_amount(sf::AMOUNT, STAmount::xrp(1_000_000).unwrap())
            .unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        sign_transaction(&mut tx, pk.as_public_key(), sk.as_secret_key()).unwrap();
        let blob_hex = hex::encode(serialize(&tx).unwrap());

        let first_bytes = to_bytes(
            handle_submit(&state, &json!({ "tx_blob": &blob_hex }))
                .await
                .into_body(),
            1024 * 1024,
        )
        .await
        .unwrap();
        let first: Value = serde_json::from_slice(&first_bytes).unwrap();
        assert_eq!(first["result"]["error"], "noNetwork");
        assert!(
            state.recent_submits.lock().await.is_empty(),
            "noNetwork submission must not remain in recent_submits"
        );

        let retry_bytes = to_bytes(
            handle_submit(&state, &json!({ "tx_blob": &blob_hex }))
                .await
                .into_body(),
            1024 * 1024,
        )
        .await
        .unwrap();
        let retry: Value = serde_json::from_slice(&retry_bytes).unwrap();
        assert_eq!(retry["result"]["error"], "noNetwork");
        assert_ne!(retry["result"]["broadcast"], true);
        assert!(state.recent_submits.lock().await.is_empty());
    }

    #[test]
    fn parse_sha256sum_skips_blank_comment_and_single_token_lines() {
        let expected = "a".repeat(64);
        let sums = format!(
            "\n  \n# SHA256SUMS header\nSINGLE_TOKEN\n{}  *challenger-light-macos-arm64.tar.gz\n",
            expected.to_ascii_uppercase()
        );
        assert_eq!(
            parse_sha256sum_for_asset(&sums, "challenger-light-macos-arm64.tar.gz"),
            Some(expected)
        );
        assert_eq!(
            parse_sha256sum_for_asset(&sums, "challenger-light-linux-x86_64.tar.gz"),
            None
        );
    }

    #[test]
    fn manifest_ingest_prefilter_skips_non_unl_and_bounds_large_batches() {
        use xrpl_codec::{serialize, serialize_for_signing, STObject};
        use xrpl_crypto::{HashPrefix, KeyType, Seed};

        let make_signed_manifest = |seed_label: &str, seq: u32| -> (Vec<u8>, [u8; 33]) {
            let (master_pk, master_sk) = Seed::from_passphrase(seed_label)
                .derive_node_keypair(KeyType::Ed25519)
                .unwrap();
            let mut obj = STObject::new();
            obj.set_u32(sf::SEQUENCE, seq).unwrap();
            obj.set_vl(sf::PUBLIC_KEY, master_pk.as_bytes().to_vec())
                .unwrap();
            if seq != u32::MAX {
                let (sign_pk, sign_sk) = Seed::from_passphrase(&format!("{seed_label}-ephemeral"))
                    .derive_node_keypair(KeyType::Ed25519)
                    .unwrap();
                obj.set_vl(sf::SIGNING_PUB_KEY, sign_pk.as_bytes().to_vec())
                    .unwrap();
                let payload = serialize_for_signing(&obj).unwrap();
                let sig = sign_sk
                    .sign_prefixed(KeyType::Ed25519, HashPrefix::Manifest, &[&payload])
                    .unwrap();
                let master_sig = master_sk
                    .sign_prefixed(KeyType::Ed25519, HashPrefix::Manifest, &[&payload])
                    .unwrap();
                obj.set_vl(sf::SIGNATURE, sig.as_bytes().to_vec()).unwrap();
                obj.set_vl(sf::MASTER_SIGNATURE, master_sig.as_bytes().to_vec())
                    .unwrap();
            } else {
                let payload = serialize_for_signing(&obj).unwrap();
                let master_sig = master_sk
                    .sign_prefixed(KeyType::Ed25519, HashPrefix::Manifest, &[&payload])
                    .unwrap();
                obj.set_vl(sf::MASTER_SIGNATURE, master_sig.as_bytes().to_vec())
                    .unwrap();
            }
            (serialize(&obj).unwrap(), *master_pk.as_bytes())
        };

        let (unl_manifest, unl_pub) = make_signed_manifest("trusted-unl-validator", 1);
        let (pub_revocation, pub_key) = make_signed_manifest("pinned-publisher", u32::MAX);
        let mut trusted = HashSet::new();
        trusted.insert(unl_pub.to_vec());

        // 1) 1,024 syntactically valid non-UNL manifests must trigger ZERO signature verifications
        //    and only consume MAX_MANIFESTS_PER_MESSAGE (64) from the peer's rate-limit budget.
        let mut flood = Vec::with_capacity(1024);
        for i in 0..1024 {
            let (raw, _) = make_signed_manifest(&format!("non-unl-attacker-{i}"), 1);
            flood.push(raw);
        }
        let mut guard = ManifestIngestGuard::default();
        let now = Instant::now();
        let peer = PeerId(7);
        let (verified, sig_checks) =
            prefilter_and_verify_manifests(peer, now, &mut guard, &trusted, Some(&pub_key), flood);
        assert!(verified.is_empty());
        assert_eq!(
            sig_checks, 0,
            "non-UNL manifests must be skipped before signature verification"
        );
        assert_eq!(
            guard.per_peer.get(&peer).map(|(_, count)| *count),
            Some(MAX_MANIFESTS_PER_MESSAGE),
            "per-message cap must bound inspected manifests per TMManifests frame"
        );

        // 2) Valid UNL manifest and pinned-publisher revocation manifest pass pre-verification,
        //    and duplicate submissions are deduplicated without re-verifying signatures.
        let (verified_ok, sig_checks_ok) = prefilter_and_verify_manifests(
            peer,
            now,
            &mut guard,
            &trusted,
            Some(&pub_key),
            vec![unl_manifest.clone(), unl_manifest, pub_revocation],
        );
        assert_eq!(verified_ok.len(), 2);
        assert_eq!(
            sig_checks_ok, 3,
            "expected 2 sigs for UNL manifest + 1 sig for publisher revocation (duplicate skipped)"
        );

        // 3) A validator whose manifest was seen BEFORE entering the UNL must still be
        //    accepted and verified once it is later added to `trusted_keys`.
        let (future_unl_manifest, future_unl_pub) = make_signed_manifest("future-unl-validator", 1);
        let peer2 = PeerId(8);
        let (before_verified, before_sigs) = prefilter_and_verify_manifests(
            peer2,
            now,
            &mut guard,
            &trusted,
            Some(&pub_key),
            vec![future_unl_manifest.clone()],
        );
        assert!(before_verified.is_empty());
        assert_eq!(before_sigs, 0);

        trusted.insert(future_unl_pub.to_vec());
        let (after_verified, after_sigs) = prefilter_and_verify_manifests(
            peer2,
            now,
            &mut guard,
            &trusted,
            Some(&pub_key),
            vec![future_unl_manifest],
        );
        assert_eq!(
            after_verified.len(),
            1,
            "manifest seen prior to UNL inclusion must not be suppressed by dedup cache"
        );
        assert_eq!(after_sigs, 2);
    }
}
