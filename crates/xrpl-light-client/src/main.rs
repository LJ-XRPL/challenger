//! `challenger-light` — zero-trust local XRPL JSON-RPC server (`127.0.0.1:5005`).
//!
//! Connects directly to XRPL hubs over `XRPL/2.3` TLS (no relay needed, no disk state),
//! verifies the signed UNL, live `VAL\0` validator signatures, 80% UNL quorum, `LWR\0`
//! ledger headers, and 16-way SHAMap Merkle proofs locally in [`xrpl_light_core::LightVerifier`].

mod relay;
mod stateless;
mod stateless_exec;
mod tui;

use std::io::IsTerminal;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::State;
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
    account_keylet_bytes, pack_proposal_wire, LightVerifier, DEVNET_PEERS, DEVNET_PUBLISHER_KEY,
    DEVNET_UNL_URL, MAINNET_PEERS, MAINNET_PUBLISHER_KEY, MAINNET_UNL_URL, TESTNET_PEERS,
    TESTNET_PUBLISHER_KEY, TESTNET_UNL_URL,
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
const PROOF_TIMEOUT: Duration = Duration::from_secs(10);
const PROOF_FIRST_TRY: Duration = Duration::from_secs(3);
const UNL_REFRESH_INTERVAL: Duration = Duration::from_secs(3600);
const UNL_REFRESH_JITTER_MAX_SECS: u64 = 300;
const DEFAULT_MAX_PEERS: usize = 2;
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
    relays: Vec<String>,
    direct_p2p: bool,
    fallback_relay: Option<String>,
    unl_url: String,
    publisher_key: String,
    max_peers: usize,
    stateless_propose: bool,
    stateless_verify: bool,
    proposer_seed: Option<String>,
    tui: Option<bool>,
    callsign: Option<String>,
    pair_code: Option<String>,
    leaderboard: bool,
    upgrade: bool,
}

fn parse_args() -> Result<CliConfig, String> {
    parse_args_from(std::env::args().skip(1))
}

fn parse_args_from<I, S>(iter: I) -> Result<CliConfig, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut rpc_listen: SocketAddr = "127.0.0.1:5005".parse().expect("valid default loopback");
    let mut network = Network::Mainnet;
    let mut peers: Vec<String> = Vec::new();
    let mut relays: Vec<String> = Vec::new();
    let mut explicit_direct_p2p = false;
    let mut unl_url: Option<String> = None;
    let mut publisher_key: Option<String> = None;
    let mut max_peers: usize = DEFAULT_MAX_PEERS;
    let mut stateless_propose = false;
    let mut allow_mainnet_propose = false;
    let mut stateless_verify = false;
    let mut proposer_seed: Option<String> = None;
    let mut tui: Option<bool> = None;
    let mut callsign: Option<String> = None;
    let mut pair_code: Option<String> = None;
    let mut leaderboard = true;
    let mut upgrade = false;

    let mut args = iter.into_iter();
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
  --network <NET>          mainnet | testnet | devnet (default: mainnet)
  --relay <URL>            Zero-trust XRPL WebSocket relay URL (repeatable; default on Mainnet: https://light.lukejudges.com)
  --direct-p2p             Force direct XRPL/2.3 TLS peering without relays (auto-falls back to relay after 15s if 0 peers)
  --peer <HOST:PORT>       XRPL hub to dial directly over TLS (repeatable)
  --unl-url <URL>          Override signed UNL publisher URL
  --publisher-key <HEX>    Override pinned UNL publisher master public key
  --max-peers <N>          Maximum direct XRPL hub connections (default: 2)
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
            "--network" => {
                let v = args.next().ok_or("--network requires a value")?;
                network = Network::parse(v.as_ref())?;
            }
            "--relay" => {
                let v = args
                    .next()
                    .ok_or("--relay requires a URL (e.g. https://light.lukejudges.com)")?
                    .as_ref()
                    .to_owned();
                relay::parse_relay_ws_url(&v)?;
                relays.push(v);
            }
            "--direct-p2p" => {
                explicit_direct_p2p = true;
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

    let explicit_peer = !peers.is_empty();
    let explicit_relay = !relays.is_empty();
    let (direct_p2p, fallback_relay) = if explicit_relay {
        (
            explicit_direct_p2p || explicit_peer || stateless_propose || stateless_verify,
            None,
        )
    } else if explicit_direct_p2p {
        (
            true,
            (network == Network::Mainnet).then(|| relay::DEFAULT_MAINNET_RELAY.to_owned()),
        )
    } else if explicit_peer
        || stateless_propose
        || stateless_verify
        || network != Network::Mainnet
    {
        (true, None)
    } else {
        relays.extend(relay::DEFAULT_MAINNET_RELAYS.iter().map(|s| (*s).to_owned()));
        (false, None)
    };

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
        relays,
        direct_p2p,
        fallback_relay,
        unl_url: unl_url.unwrap_or_else(|| network.default_unl_url().to_owned()),
        publisher_key: publisher_key.unwrap_or_else(|| network.publisher_key().to_owned()),
        max_peers,
        stateless_propose,
        stateless_verify,
        proposer_seed,
        tui,
        callsign,
        pair_code,
        leaderboard,
        upgrade,
    })
}

fn release_asset_info() -> Result<(&'static str, &'static str, bool), String> {
    if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
        Ok(("challenger-light-macos-arm64.tar.gz", "challenger-light", false))
    } else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
        Ok(("challenger-light-macos-x86_64.tar.gz", "challenger-light", false))
    } else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
        Ok(("challenger-light-linux-x86_64.tar.gz", "challenger-light", false))
    } else if cfg!(all(target_os = "windows", target_arch = "x86_64")) {
        Ok(("challenger-light-windows-x86_64.zip", "challenger-light.exe", true))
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
        let mut parts = line.split_whitespace();
        let hash = parts.next()?;
        let name = parts.next()?.trim_start_matches('*');
        if name == asset_name
            && hash.len() == 64
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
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
        let dl = a.get("browser_download_url").and_then(Value::as_str).unwrap_or("");
        if !dl.starts_with("https://github.com/LJ-XRPL/challenger/releases/download/") {
            continue;
        }
        if name == asset_name {
            asset_url = Some(dl.to_owned());
        } else if name == "SHA256SUMS.txt" {
            sums_url = Some(dl.to_owned());
        }
    }
    let asset_url = asset_url.ok_or_else(|| format!("release {tag} is missing asset {asset_name}"))?;
    let sums_url = sums_url.ok_or_else(|| format!("release {tag} is missing SHA256SUMS.txt"))?;

    let tmp_dir = std::env::temp_dir().join(format!(
        "challenger-light-upgrade-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&tmp_dir);
    std::fs::create_dir_all(&tmp_dir).map_err(|e| format!("mkdir temp dir: {e}"))?;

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
        let st = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", "Expand-Archive", "-Force", "-Path"])
            .arg(&archive_path)
            .arg("-DestinationPath")
            .arg(&tmp_dir)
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
    let staged = parent.join(format!(".{bin_name}.new.{}", std::process::id()));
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
            "last_error": last_err,
        })
    }
}

struct ClientState {
    config: CliConfig,
    overlay: OverlayHandle,
    relay: relay::RelayPool,
    verifier: RwLock<LightVerifier>,
    proposer: Mutex<stateless::StatelessProposer>,
    verify_stats: StatelessVerifyStats,
    pending_proofs: Mutex<HashMap<ProofKey, Vec<oneshot::Sender<TMProofPathResponse>>>>,
    cookie_to_proof: Mutex<HashMap<u32, ProofKey>>,
    pending_raw_ledger_data: Mutex<HashMap<u32, oneshot::Sender<TMLedgerData>>>,
    next_cookie: AtomicU64,
    proof_rr: AtomicUsize,
    discovered_peers: Mutex<VecDeque<SocketAddr>>,
    rpc_requests: AtomicU64,
    started_at: Instant,
}

impl ClientState {
    async fn connected_peer_count(&self) -> usize {
        self.overlay.peers().await.len() + self.relay.connected_count()
    }

    async fn transport_label(&self) -> &'static str {
        let p2p = self.overlay.peers().await.len();
        let relays = self.relay.connected_count();
        if p2p > 0 && relays > 0 {
            "hybrid"
        } else if relays > 0 {
            if self.relay.is_fallback_active() {
                "relay-fallback"
            } else {
                "relay"
            }
        } else if self.config.direct_p2p {
            "direct-p2p"
        } else {
            "relay"
        }
    }
}

#[derive(Deserialize)]
struct RpcRequest {
    method: String,
    #[serde(default)]
    params: Vec<Value>,
}

#[tokio::main]
async fn main() {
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

    let use_tui = config.tui.unwrap_or_else(|| std::io::stdout().is_terminal());
    if !use_tui {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
            )
            .init();
    }

    let verifier =
        LightVerifier::new(&config.publisher_key).expect("invalid pinned UNL publisher public key");

    let priv_key = NodePrivateKey::from_secret_key(SecretKey::random());
    let pub_key = priv_key
        .derive_public_key(KeyType::Secp256k1)
        .expect("derive secp256k1 pubkey");
    let mut overlay_cfg = OverlayConfig::new(
        pub_key,
        priv_key,
        "127.0.0.1:0".parse().expect("loopback ephemeral addr"),
    );
    overlay_cfg.network_id = config.network.network_id();
    overlay_cfg.transport_mode = TransportMode::Tls;
    overlay_cfg.max_peers = config.max_peers;
    overlay_cfg.user_agent = "challenger-light/0.1.0".to_owned();

    let (overlay, event_rx) = OverlayManager::start(overlay_cfg)
        .await
        .expect("failed to start XRPL overlay");

    let proposer = match stateless::StatelessProposer::new(
        config.stateless_propose,
        config.proposer_seed.as_deref(),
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

    let state = Arc::new(ClientState {
        config: config.clone(),
        overlay,
        relay: relay::RelayPool::new(),
        verifier: RwLock::new(verifier),
        proposer: Mutex::new(proposer),
        verify_stats: StatelessVerifyStats::new(config.stateless_verify),
        pending_proofs: Mutex::new(HashMap::new()),
        cookie_to_proof: Mutex::new(HashMap::new()),
        pending_raw_ledger_data: Mutex::new(HashMap::new()),
        next_cookie: AtomicU64::new(1),
        proof_rr: AtomicUsize::new(0),
        discovered_peers: Mutex::new(VecDeque::with_capacity(64)),
        rpc_requests: AtomicU64::new(0),
        started_at: Instant::now(),
    });

    // Fetch and cryptographically verify the signed UNL locally.
    {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                match xrpl_overlay::http::fetch_https_body(&st.config.unl_url, MAX_UNL_BYTES).await
                {
                    Ok(body) => {
                        let now = ripple_epoch_now();
                        match st.verifier.write().await.ingest_unl(&body, now) {
                            Ok(summary) => info!(
                                seq = summary.sequence,
                                validators = summary.validator_count,
                                quorum = summary.quorum_required,
                                "verified signed UNL locally"
                            ),
                            Err(e) => warn!(error = %e, "UNL cryptographic verification failed"),
                        }
                    }
                    Err(e) => warn!(error = %e, "failed to fetch UNL"),
                }
                tokio::time::sleep(UNL_REFRESH_INTERVAL + unl_refresh_jitter()).await;
            }
        });
    }

    // Zero-trust relay transport (default on Mainnet or when --relay is passed).
    if !config.relays.is_empty() {
        relay::spawn_relay_workers(Arc::clone(&state), config.relays.clone());
    }

    // Direct XRPL/2.3 P2P peering (when --direct-p2p, --peer, testnet/devnet, or stateless modes are active).
    if config.direct_p2p {
        let st = Arc::clone(&state);
        tokio::spawn(run_peer_connector(st));

        let st = Arc::clone(&state);
        tokio::spawn(run_overlay_loop(st, event_rx));

        if let Some(fb_url) = config.fallback_relay.clone() {
            let st = Arc::clone(&state);
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(15)).await;
                if st.overlay.peers().await.is_empty() && st.relay.connected_count() == 0 {
                    warn!(
                        relay = %fb_url,
                        "0 direct XRPL P2P peers connected after 15s — automatically falling back to zero-trust relay"
                    );
                    st.relay.mark_fallback_active();
                    relay::spawn_relay_workers(st, vec![fb_url]);
                }
            });
        }
    } else {
        drop(event_rx);
    }

    let app = Router::new()
        .route("/", post(rpc_handler))
        .route("/rpc", post(rpc_handler))
        .route("/health", get(health_handler))
        .with_state(Arc::clone(&state));

    let listener = tokio::net::TcpListener::bind(config.rpc_listen)
        .await
        .expect("failed to bind local JSON-RPC listener");
    let rpc_url = format!("http://{}", config.rpc_listen);

    let identity = tui::load_or_create_identity(config.callsign.as_deref());
    let lb_snap = Arc::new(RwLock::new(tui::LeaderboardSnapshot::default()));
    if config.leaderboard && config.network == Network::Mainnet {
        tui::spawn_leaderboard_loop(Arc::clone(&state), identity.clone(), Arc::clone(&lb_snap));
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
         Methods:    server_info, ledger, account_info, ledger_entry, submit, tx, verify_witness\n  \
         Quick test: curl -s {rpc_url} -H 'Content-Type: application/json' -d '{{\"method\":\"server_info\",\"params\":[{{}}]}}'\n",
        config.network.as_str(),
        identity.callsign,
        &identity.node_id[..8],
    );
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

    axum::serve(listener, app)
        .await
        .expect("local JSON-RPC server failed");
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

fn ripple_epoch_now() -> u32 {
    let unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    unix.saturating_sub(RIPPLE_EPOCH_OFFSET) as u32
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
    let mut requested_headers: HashSet<Hash256> = HashSet::new();
    let mut first_quorum_logged = false;
    while let Some(event) = event_rx.recv().await {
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
                    let wire = pack_proposal_wire(
                        prop.propose_seq,
                        prop.close_time,
                        prop.previous_ledger.as_bytes(),
                        prop.current_tx_hash.as_bytes(),
                        &prop.node_pub_key,
                        &prop.signature,
                    );
                    let _ = state.verifier.write().await.verify_proposal_bytes(&wire);
                }
                PeerMessage::Validation(val) => {
                    let res = state
                        .verifier
                        .write()
                        .await
                        .verify_validation_bytes(&val.validation);
                    if let Ok(vr) = res {
                        if vr.quorum_met && !first_quorum_logged {
                            first_quorum_logged = true;
                            info!(
                                ledger_seq = vr.ledger_seq,
                                quorum = format!("{}/{}", vr.quorum_count, vr.quorum_required),
                                rpc_url = %format!("http://{}", state.config.rpc_listen),
                                "80% UNL quorum reached — ready for zero-trust JSON-RPC queries"
                            );
                        }
                        if let Ok(lh_bytes) = hex::decode(&vr.ledger_hash) {
                            if let Ok(arr) = <[u8; 32]>::try_from(lh_bytes) {
                                let lh = Hash256(arr);
                                if requested_headers.len() > 512 {
                                    requested_headers.clear();
                                }
                                let need_header =
                                    state.verifier.read().await.header_by_hash(&arr).is_none();
                                if need_header && (requested_headers.insert(lh) || vr.quorum_met) {
                                    request_ledger_header(&state.overlay, peer_id, lh).await;
                                } else if vr.quorum_met && state.config.stateless_verify {
                                    maybe_spawn_stateless_verify(&state).await;
                                }
                                if vr.quorum_met && state.config.stateless_propose {
                                    let prop_res = state
                                        .proposer
                                        .lock()
                                        .await
                                        .build_and_sign_proposal(arr, ripple_epoch_now());
                                    match prop_res {
                                        Ok(Some(prop)) => {
                                            let tx_hash =
                                                hex::encode(prop.current_tx_hash.as_bytes());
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
                }
                PeerMessage::StatusChange(st) => {
                    if let Some(lh) = st.ledger_hash {
                        if requested_headers.insert(lh) {
                            request_ledger_header(&state.overlay, peer_id, lh).await;
                        }
                    }
                }
                PeerMessage::Manifests(manifests) => {
                    let mut v = state.verifier.write().await;
                    for m in manifests.list {
                        v.ingest_manifest_bytes(&m.stobject);
                    }
                }
                PeerMessage::Endpoints(eps) => {
                    let mut guard = state.discovered_peers.lock().await;
                    for ep in eps.endpoints_v2 {
                        if let Ok(addr) = ep.endpoint.parse::<SocketAddr>() {
                            if is_public_ip(addr.ip()) && addr.port() != 0 && !guard.contains(&addr)
                            {
                                if guard.len() >= 64 {
                                    guard.pop_front();
                                }
                                guard.push_back(addr);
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
                                if state.config.stateless_verify && verified_hdr.is_some() {
                                    maybe_spawn_stateless_verify(&state).await;
                                }
                            }
                        }
                    } else if matches!(
                        data.info_type,
                        TMLedgerInfoType::LiAsNode | TMLedgerInfoType::LiTxNode
                    ) {
                        if let Some(cookie) = data.request_cookie {
                            if let Some(raw_tx) =
                                state.pending_raw_ledger_data.lock().await.remove(&cookie)
                            {
                                let _ = raw_tx.send(data);
                            } else if let Some(proof_key) =
                                state.cookie_to_proof.lock().await.remove(&cookie)
                            {
                                let resp = ledger_data_to_proof_response(proof_key, data);
                                if let Some(waiters) =
                                    state.pending_proofs.lock().await.remove(&proof_key)
                                {
                                    for tx in waiters {
                                        let _ = tx.send(resp.clone());
                                    }
                                }
                            }
                        }
                    }
                }
                PeerMessage::ProofPathResponse(resp) => {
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
                    state.cookie_to_proof.lock().await.retain(|_, v| *v != key);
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

fn extract_raw_header(raw: &[u8]) -> Option<&[u8]> {
    if raw.len() == LEDGER_HEADER_RAW_LEN {
        Some(raw)
    } else if raw.len() == LEDGER_HEADER_HASHED_LEN {
        Some(&raw[..LEDGER_HEADER_RAW_LEN])
    } else {
        None
    }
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

async fn fetch_raw_ledger_data(
    state: &Arc<ClientState>,
    ledger_hash: [u8; 32],
    itype: TMLedgerInfoType,
    node_ids: Vec<[u8; 33]>,
) -> Result<TMLedgerData, String> {
    let peers = state.overlay.peers().await;
    if peers.is_empty() {
        return Err("no connected XRPL peers".to_owned());
    }
    let cookie = ((state.next_cookie.fetch_add(1, Ordering::Relaxed) & 0x7fff_ffff) as u32).max(1);
    let (tx, mut rx) = oneshot::channel();
    state
        .pending_raw_ledger_data
        .lock()
        .await
        .insert(cookie, tx);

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
    let idx = state.proof_rr.fetch_add(1, Ordering::Relaxed) % peers.len();
    let _ = state.overlay.send_to(peers[idx].id, &req).await;
    if peers.len() > 1 {
        if let Ok(Ok(resp)) = tokio::time::timeout(PROOF_FIRST_TRY, &mut rx).await {
            return Ok(resp);
        }
        for (i, p) in peers.iter().enumerate() {
            if i != idx {
                let _ = state.overlay.send_to(p.id, &req).await;
            }
        }
    }
    match tokio::time::timeout(PROOF_TIMEOUT, rx).await {
        Ok(Ok(resp)) => Ok(resp),
        Ok(Err(_)) => Err("ledger data request cancelled".to_owned()),
        Err(_) => {
            state.pending_raw_ledger_data.lock().await.remove(&cookie);
            Err("timed out waiting for peer ledger data".to_owned())
        }
    }
}

async fn fetch_ledger_txs_from_peers(
    state: &Arc<ClientState>,
    target: &LedgerHeader,
) -> Result<Vec<Vec<u8>>, String> {
    if target.tx_hash == [0u8; 32] {
        return Ok(Vec::new());
    }
    let mut queue: VecDeque<SHAMapNodeID> = VecDeque::new();
    queue.push_back(SHAMapNodeID::root());
    let mut expected: HashMap<SHAMapNodeID, [u8; 32]> = HashMap::new();
    expected.insert(SHAMapNodeID::root(), target.tx_hash);
    let mut resolved: HashSet<SHAMapNodeID> = HashSet::new();
    let mut seen_leaves: HashSet<[u8; 32]> = HashSet::new();
    let mut indexed_txs: Vec<(u32, Vec<u8>)> = Vec::new();

    for _ in 0..32 {
        if queue.is_empty() {
            break;
        }
        let mut batch_ids = Vec::with_capacity(queue.len().min(64));
        let mut batch = Vec::with_capacity(queue.len().min(64));
        while batch.len() < 64 {
            let Some(nid) = queue.pop_front() else {
                break;
            };
            batch.push(nid.to_bytes());
            batch_ids.push(nid);
        }
        let data =
            fetch_raw_ledger_data(state, target.hash, TMLedgerInfoType::LiTxNode, batch).await?;
        if let Some(err) = data.error {
            return Err(format!("peer LiTxNode error: {err:?}"));
        }
        for node in data.nodes {
            let Ok(decoded) = DecodedNode::from_wire_bytes(&node.nodedata) else {
                continue;
            };
            let Some(nid) = node
                .id
                .as_deref()
                .or(node.nodeid.as_deref())
                .and_then(|b| SHAMapNodeID::from_bytes(b).ok())
            else {
                continue;
            };
            let Some(&exp_hash) = expected.get(&nid) else {
                continue;
            };
            if decoded.hash() != exp_hash || !resolved.insert(nid) {
                continue;
            }
            match decoded {
                DecodedNode::Inner { child_hashes, .. } => {
                    for (branch, h) in child_hashes.iter().enumerate() {
                        if *h != [0u8; 32] {
                            if let Ok(child_id) = nid.child(branch as u8) {
                                if let std::collections::hash_map::Entry::Vacant(e) =
                                    expected.entry(child_id)
                                {
                                    e.insert(*h);
                                    queue.push_back(child_id);
                                }
                            }
                        }
                    }
                }
                DecodedNode::Leaf {
                    key, data: payload, ..
                } => {
                    if seen_leaves.insert(key) {
                        if let Some(pair) =
                            stateless_exec::extract_tx_and_index_from_tx_meta_leaf(&payload)
                        {
                            indexed_txs.push(pair);
                        }
                    }
                }
            }
        }
        for nid in batch_ids {
            if !resolved.contains(&nid) {
                queue.push_back(nid);
            }
        }
    }

    if !queue.is_empty() {
        return Err(format!(
            "incomplete LiTxNode traversal: {} unverified node(s) remaining",
            queue.len()
        ));
    }

    indexed_txs.sort_by_key(|(idx, _)| *idx);
    Ok(indexed_txs.into_iter().map(|(_, raw)| raw).collect())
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
        let data = self.rt.block_on(fetch_raw_ledger_data(
            &self.state,
            self.parent_hash,
            TMLedgerInfoType::LiAsNode,
            vec![node_id.to_bytes()],
        ))?;
        if let Some(err) = data.error {
            return Err(format!("peer node error: {err:?}"));
        }
        let target_bytes = node_id.to_bytes();
        for node in &data.nodes {
            let matches_id = node
                .id
                .as_deref()
                .or(node.nodeid.as_deref())
                .map(|b| b == target_bytes)
                .unwrap_or(false);
            if matches_id {
                return DecodedNode::from_wire_bytes(&node.nodedata).map_err(|e| e.to_string());
            }
        }
        data.nodes
            .first()
            .ok_or_else(|| "peer returned empty LiAsNode response".to_owned())
            .and_then(|n| DecodedNode::from_wire_bytes(&n.nodedata).map_err(|e| e.to_string()))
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
            warn!(seq, error = %e, "stateless-verify: failed to fetch tx_set");
            return;
        }
    };

    let fetcher = P2pWitnessFetcher {
        state: Arc::clone(&state),
        parent_hash: parent.hash,
        rt: tokio::runtime::Handle::current(),
    };
    let target_clone = target.clone();
    let exec_res = tokio::task::spawn_blocking(move || {
        stateless_exec::execute_stateless_ledger(
            &parent,
            target_clone.close_time,
            target_clone.close_time_resolution,
            target_clone.close_flags,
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

async fn request_ledger_header(overlay: &OverlayHandle, peer_id: PeerId, ledger_hash: Hash256) {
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
    }
}

async fn fetch_proof_from_peers(
    state: &Arc<ClientState>,
    ledger_hash: [u8; 32],
    key: [u8; 32],
    map_type: TMLedgerMapType,
) -> Result<TMProofPathResponse, String> {
    let peers = state.overlay.peers().await;
    if peers.is_empty() {
        if state.relay.connected_count() == 0 {
            return Err("no connected XRPL peers or relays".to_owned());
        }
        let proof_key = (Hash256(ledger_hash), Hash256(key), map_type);
        let (tx, rx) = oneshot::channel();
        let is_first = {
            let mut pending = state.pending_proofs.lock().await;
            let entry = pending.entry(proof_key).or_default();
            let first = entry.is_empty();
            entry.push(tx);
            first
        };
        if is_first {
            if let Err(e) = state.relay.send_proof_req(ledger_hash, key, map_type).await {
                state.pending_proofs.lock().await.remove(&proof_key);
                return Err(e);
            }
        }
        return match tokio::time::timeout(PROOF_TIMEOUT, rx).await {
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(_)) => Err("relay proof request cancelled".to_owned()),
            Err(_) => {
                if is_first {
                    state.pending_proofs.lock().await.remove(&proof_key);
                }
                Err("timed out waiting for relay proof".to_owned())
            }
        };
    }
    let proof_key = (Hash256(ledger_hash), Hash256(key), map_type);
    let (tx, mut rx) = oneshot::channel();
    let is_first = {
        let mut pending = state.pending_proofs.lock().await;
        let entry = pending.entry(proof_key).or_default();
        let first = entry.is_empty();
        entry.push(tx);
        first
    };

    let mut cookie_opt = None;
    if is_first {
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
        let mut rnd_bytes = [0u8; 4];
        let _ = openssl::rand::rand_bytes(&mut rnd_bytes);
        let cookie = (u32::from_ne_bytes(rnd_bytes)
            ^ (state.next_cookie.fetch_add(1, Ordering::Relaxed) as u32))
            .max(1);
        state.cookie_to_proof.lock().await.insert(cookie, proof_key);
        cookie_opt = Some(cookie);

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
        let idx = state.proof_rr.fetch_add(1, Ordering::Relaxed) % peers.len();
        let _ = state.overlay.send_to(peers[idx].id, &req).await;
        if peers.len() > 1 {
            if let Ok(Ok(resp)) = tokio::time::timeout(PROOF_FIRST_TRY, &mut rx).await {
                return Ok(resp);
            }
            for (i, p) in peers.iter().enumerate() {
                if i != idx {
                    let _ = state.overlay.send_to(p.id, &req).await;
                }
            }
        }
    }

    match tokio::time::timeout(PROOF_TIMEOUT, rx).await {
        Ok(Ok(resp)) => Ok(resp),
        Ok(Err(_)) => Err("proof request cancelled".to_owned()),
        Err(_) => {
            if is_first {
                if let Some(c) = cookie_opt {
                    state.cookie_to_proof.lock().await.remove(&c);
                }
                state.pending_proofs.lock().await.remove(&proof_key);
            }
            Err("timed out waiting for peer proof".to_owned())
        }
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

async fn health_handler(State(state): State<Arc<ClientState>>) -> Response {
    let peers = state.connected_peer_count().await;
    let relays = state.relay.connected_count();
    let transport = state.transport_label().await;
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
            "transport": transport,
            "network": state.config.network.as_str(),
            "peers": peers,
            "relays": relays,
            "unl_validators": v.unl_count(),
            "quorum_required": v.quorum_required(),
            "verified_sigs": v.total_verified_sigs(),
            "verified_proposals": v.total_verified_proposals(),
            "consensus_round": v.latest_proposal_round(),
            "stateless_proposer": proposer_status,
            "stateless_verifier": verifier_status,
            "validated_ledger": tip,
            "uptime_secs": state.started_at.elapsed().as_secs(),
        }),
    )
}

async fn rpc_handler(State(state): State<Arc<ClientState>>, body: String) -> Response {
    state.rpc_requests.fetch_add(1, Ordering::Relaxed);
    let req: RpcRequest = match serde_json::from_str(&body) {
        Ok(r) => r,
        Err(e) => return rpc_err("invalidRequest", &format!("invalid JSON-RPC body: {e}")),
    };
    let param = req.params.first().cloned().unwrap_or_else(|| json!({}));

    match req.method.as_str() {
        "server_info" => handle_server_info(&state).await,
        "ledger" => handle_ledger(&state, &param).await,
        "account_info" => handle_account_info(&state, &param).await,
        "ledger_entry" => handle_ledger_entry(&state, &param).await,
        "submit" => handle_submit(&state, &param).await,
        "tx" => handle_tx(&state, &param).await,
        "verify_witness" => handle_verify_witness(&state, &param).await,
        other => rpc_err(
            "unknownCmd",
            &format!(
                "unsupported method '{other}' (supported: server_info, ledger, account_info, ledger_entry, submit, tx, verify_witness)"
            ),
        ),
    }
}

async fn handle_verify_witness(state: &Arc<ClientState>, param: &Value) -> Response {
    let parse_h256 = |field: &str| -> Result<[u8; 32], String> {
        let s = param
            .get(field)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("missing '{field}' hex string"))?;
        let raw = hex::decode(s).map_err(|e| format!("invalid hex in '{field}': {e}"))?;
        raw.try_into()
            .map_err(|_| format!("'{field}' must be 32 bytes (64 hex chars)"))
    };

    let base_account_hash = match parse_h256("base_account_hash") {
        Ok(h) => h,
        Err(e) => return rpc_err("invalidParams", &e),
    };
    let expected_post_account_hash = match parse_h256("expected_post_account_hash") {
        Ok(h) => h,
        Err(e) => return rpc_err("invalidParams", &e),
    };

    let mut proofs: Vec<([u8; 32], Vec<Vec<u8>>)> = Vec::new();
    if let Some(arr) = param.get("proofs").and_then(Value::as_array) {
        for item in arr {
            let Some(key_hex) = item.get("key").and_then(Value::as_str) else {
                return rpc_err("invalidParams", "each proof requires 'key' hex");
            };
            let Ok(key_bytes) = hex::decode(key_hex) else {
                return rpc_err("invalidParams", "invalid hex in proof 'key'");
            };
            let Ok(key) = <[u8; 32]>::try_from(key_bytes) else {
                return rpc_err("invalidParams", "proof 'key' must be 32 bytes");
            };
            let Some(path_arr) = item.get("path").and_then(Value::as_array) else {
                return rpc_err(
                    "invalidParams",
                    "each proof requires 'path' array of hex nodes",
                );
            };
            let mut path = Vec::with_capacity(path_arr.len());
            for node_val in path_arr {
                let Some(hex_node) = node_val.as_str() else {
                    return rpc_err("invalidParams", "proof path elements must be hex strings");
                };
                match hex::decode(hex_node) {
                    Ok(bytes) => path.push(bytes),
                    Err(e) => return rpc_err("invalidParams", &format!("invalid path hex: {e}")),
                }
            }
            proofs.push((key, path));
        }
    }

    let mut mutations: Vec<stateless::StateMutation> = Vec::new();
    if let Some(arr) = param.get("mutations").and_then(Value::as_array) {
        for item in arr {
            let Some(key_hex) = item.get("key").and_then(Value::as_str) else {
                return rpc_err("invalidParams", "each mutation requires 'key' hex");
            };
            let Ok(key_bytes) = hex::decode(key_hex) else {
                return rpc_err("invalidParams", "invalid hex in mutation 'key'");
            };
            let Ok(key) = <[u8; 32]>::try_from(key_bytes) else {
                return rpc_err("invalidParams", "mutation 'key' must be 32 bytes");
            };
            let op = item.get("op").and_then(Value::as_str).unwrap_or("upsert");
            match op {
                "upsert" => {
                    let Some(data_hex) = item.get("data").and_then(Value::as_str) else {
                        return rpc_err("invalidParams", "upsert mutation requires 'data' hex");
                    };
                    match hex::decode(data_hex) {
                        Ok(bytes) => mutations.push(stateless::StateMutation::Upsert(key, bytes)),
                        Err(e) => {
                            return rpc_err("invalidParams", &format!("invalid data hex: {e}"));
                        }
                    }
                }
                "remove" => mutations.push(stateless::StateMutation::Remove(key)),
                other => {
                    return rpc_err(
                        "invalidParams",
                        &format!("unknown mutation op '{other}' (expected 'upsert' or 'remove')"),
                    );
                }
            }
        }
    }

    let res = state.proposer.lock().await.verify_state_transition_witness(
        base_account_hash,
        &proofs,
        &mutations,
        expected_post_account_hash,
    );
    match res {
        Ok(post_root) => json_response(
            StatusCode::OK,
            json!({
                "result": {
                    "status": "success",
                    "verified": true,
                    "post_account_hash": hex::encode(post_root).to_uppercase(),
                    "proofs_ingested": proofs.len(),
                    "mutations_applied": mutations.len(),
                }
            }),
        ),
        Err(e) => rpc_err("verificationFailed", &e),
    }
}

async fn handle_server_info(state: &Arc<ClientState>) -> Response {
    let peers = state.connected_peer_count().await;
    let relays = state.relay.connected_count();
    let transport = state.transport_label().await;
    let proposer_status = state.proposer.lock().await.status_json();
    let verifier_status = state.verify_stats.status_json().await;
    let v = state.verifier.read().await;
    let validated_ledger = v.latest_quorum_header().map(|h| {
        json!({
            "seq": h.ledger_seq,
            "hash": hex::encode(h.hash).to_uppercase(),
            "close_time": h.close_time,
        })
    });
    json_response(
        StatusCode::OK,
        json!({
            "result": {
                "status": "success",
                "info": {
                    "build_version": concat!("challenger-light-", env!("CARGO_PKG_VERSION")),
                    "network": state.config.network.as_str(),
                    "transport": transport,
                    "peers": peers,
                    "relays": relays,
                    "server_state": if validated_ledger.is_some() { "connected" } else { "syncing" },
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

async fn handle_ledger(state: &Arc<ClientState>, param: &Value) -> Response {
    let v = state.verifier.read().await;
    let header: Option<&LedgerHeader> =
        if let Some(seq) = param.get("ledger_index").and_then(Value::as_u64) {
            v.header_by_seq(seq as u32)
        } else if let Some(hash_hex) = param.get("ledger_hash").and_then(Value::as_str) {
            hex::decode(hash_hex)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
                .and_then(|h| v.header_by_hash(&h))
        } else {
            v.latest_quorum_header()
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
                }
            }
        }),
    )
}

async fn handle_account_info(state: &Arc<ClientState>, param: &Value) -> Response {
    let Some(account) = param.get("account").and_then(Value::as_str) else {
        return rpc_err("invalidParams", "missing 'account' parameter");
    };
    let key = match account_keylet_bytes(account) {
        Ok(k) => k,
        Err(e) => return rpc_err("actMalformed", &e.to_string()),
    };

    let target_hash = {
        let v = state.verifier.read().await;
        match v.latest_quorum_tip() {
            Some((h, _)) => h,
            None => return rpc_err("noCurrent", "waiting for first 80% UNL quorum ledger"),
        }
    };

    let resp = match fetch_proof_from_peers(
        state,
        target_hash,
        key,
        TMLedgerMapType::LmAccountState,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => return rpc_err("internal", &e),
    };
    if let Some(err) = resp.error {
        return rpc_err("noNetwork", &format!("peer proof error: {err:?}"));
    }

    let verified = {
        let v = state.verifier.read().await;
        v.verify_account_proof_bytes(
            &target_hash,
            resp.ledger_header.as_deref(),
            account,
            &resp.path,
        )
    };
    let proof = match verified {
        Ok(p) => p,
        Err(e) => {
            return rpc_err(
                "verificationFailed",
                &format!("local SHAMap proof failed: {e}"),
            )
        }
    };

    if !proof.included {
        return rpc_err(
            "actNotFound",
            "Account not found (cryptographically proven absent)",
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
    let key: [u8; 32] = match hex::decode(index_hex).ok().and_then(|b| b.try_into().ok()) {
        Some(k) => k,
        None => return rpc_err("invalidParams", "'index' must be a 32-byte hex string"),
    };

    let target_hash = {
        let v = state.verifier.read().await;
        match v.latest_quorum_tip() {
            Some((h, _)) => h,
            None => return rpc_err("noCurrent", "waiting for first 80% UNL quorum ledger"),
        }
    };

    let resp = match fetch_proof_from_peers(
        state,
        target_hash,
        key,
        TMLedgerMapType::LmAccountState,
    )
    .await
    {
        Ok(r) => r,
        Err(e) => return rpc_err("internal", &e),
    };
    if let Some(err) = resp.error {
        return rpc_err("noNetwork", &format!("peer proof error: {err:?}"));
    }

    let verified = {
        let v = state.verifier.read().await;
        v.verify_state_proof_bytes(
            &target_hash,
            resp.ledger_header.as_deref(),
            &key,
            &resp.path,
        )
    };
    let proof = match verified {
        Ok(p) => p,
        Err(e) => {
            return rpc_err(
                "verificationFailed",
                &format!("local SHAMap proof failed: {e}"),
            )
        }
    };

    let Some(entry) = proof.entry else {
        return rpc_err(
            "entryNotFound",
            "Ledger entry not found (cryptographically proven absent)",
        );
    };

    json_response(
        StatusCode::OK,
        json!({
            "result": {
                "status": "success",
                "validated": proof.quorum_validated,
                "index": hex::encode(key).to_uppercase(),
                "ledger_index": proof.header.ledger_seq,
                "ledger_hash": hex::encode(proof.header.hash).to_uppercase(),
                "node": entry,
                "challenger_proof": {
                    "verified_locally": true,
                    "quorum_validated": proof.quorum_validated,
                    "account_hash": hex::encode(proof.header.account_hash).to_uppercase(),
                    "shamap_depth": proof.path_depth,
                }
            }
        }),
    )
}

async fn handle_submit(state: &Arc<ClientState>, param: &Value) -> Response {
    let Some(tx_blob_hex) = param.get("tx_blob").and_then(Value::as_str) else {
        return rpc_err(
            "invalidParams",
            "missing 'tx_blob' (hex-encoded signed transaction; sign locally in your wallet)",
        );
    };
    let raw_tx = match hex::decode(tx_blob_hex.trim()) {
        Ok(b) if !b.is_empty() => b,
        _ => return rpc_err("invalidParams", "malformed hex 'tx_blob'"),
    };
    let tm_tx = TMTransaction {
        raw_transaction: raw_tx,
        status: TransactionStatus::TsNew,
        receive_timestamp: Some(u64::from(ripple_epoch_now())),
        deferred: None,
    };
    let tx_obj = match tm_tx.decode_stobject() {
        Ok(o) => o,
        Err(e) => return rpc_err("invalidTransaction", &format!("invalid tx_blob: {e}")),
    };
    if tx_obj.get_vl(&sf::TXN_SIGNATURE).is_none() && tx_obj.get_array(&sf::SIGNERS).is_none() {
        return rpc_err(
            "invalidTransaction",
            "transaction is unsigned (challenger-light never holds private keys; pass a signed tx_blob)",
        );
    }
    let tx_id = tm_tx.transaction_id();
    let tx_hash_hex = hex::encode(tx_id.as_bytes()).to_uppercase();
    let mut tx_json = match stobject_to_json(&tx_obj) {
        Ok(v) => v,
        Err(e) => return rpc_err("internal", &format!("failed to render tx_json: {e}")),
    };
    if let Some(obj) = tx_json.as_object_mut() {
        obj.insert("hash".to_owned(), json!(tx_hash_hex));
    }

    let peers_sent = if !state.overlay.peers().await.is_empty() {
        let sent = state.overlay.broadcast_transaction(tm_tx).await;
        if sent == 0 {
            return rpc_err(
                "noNetwork",
                "no connected XRPL peers available to broadcast transaction",
            );
        }
        info!(tx_hash = %tx_hash_hex, peers_sent = sent, "broadcast signed tx_blob directly to XRPL P2P hubs");
        sent
    } else if state.relay.connected_count() > 0 {
        match state.relay.submit_tx(tx_blob_hex.trim()).await {
            Ok(res) => {
                if let Some(err) = res.error {
                    return rpc_err("noNetwork", &err);
                }
                if res.peers_sent == 0 {
                    return rpc_err(
                        "noNetwork",
                        "relay has no connected XRPL peers available to broadcast transaction",
                    );
                }
                info!(tx_hash = %tx_hash_hex, peers_sent = res.peers_sent, "broadcast signed tx_blob via zero-trust relay");
                res.peers_sent
            }
            Err(e) => return rpc_err("noNetwork", &e),
        }
    } else {
        return rpc_err(
            "noNetwork",
            "no connected XRPL peers or relays available to broadcast transaction",
        );
    };

    json_response(
        StatusCode::OK,
        json!({
            "result": {
                "status": "success",
                "accepted": true,
                "broadcast": true,
                "engine_result": "tesSUCCESS",
                "engine_result_code": 0,
                "engine_result_message": format!("Broadcast directly to {peers_sent} XRPL P2P hub(s); verify finality via 'tx' once ledger closes."),
                "peers_sent": peers_sent,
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

    // Determine candidate ledger hashes to prove against:
    // 1. Explicit `ledger_hash` or `ledger_index` if provided by the caller.
    // 2. Otherwise search up to the 10 most recent quorum-validated ledgers.
    let targets: Vec<[u8; 32]> = {
        let v = state.verifier.read().await;
        if let Some(lh_hex) = param.get("ledger_hash").and_then(Value::as_str) {
            match hex::decode(lh_hex.trim())
                .ok()
                .and_then(|b| b.try_into().ok())
            {
                Some(h) => vec![h],
                None => {
                    return rpc_err("invalidParams", "'ledger_hash' must be a 32-byte hex hash")
                }
            }
        } else if let Some(seq) = param.get("ledger_index").and_then(Value::as_u64) {
            match v.header_by_seq(seq as u32) {
                Some(h) => vec![h.hash],
                None => {
                    return rpc_err(
                        "lgrNotFound",
                        "requested ledger_index not yet verified locally",
                    )
                }
            }
        } else {
            let recent: Vec<[u8; 32]> = v
                .recent_quorum_headers(10)
                .into_iter()
                .map(|h| h.hash)
                .collect();
            if recent.is_empty() {
                return rpc_err("noCurrent", "waiting for first 80% UNL quorum ledger");
            }
            recent
        }
    };

    for target_hash in targets {
        let resp = match fetch_proof_from_peers(
            state,
            target_hash,
            tx_hash,
            TMLedgerMapType::LmTransaction,
        )
        .await
        {
            Ok(r) => r,
            Err(_) => continue,
        };
        if resp.error.is_some() {
            continue;
        }
        let verified = {
            let v = state.verifier.read().await;
            v.verify_tx_proof_bytes(
                &target_hash,
                resp.ledger_header.as_deref(),
                &tx_hash,
                &resp.path,
            )
        };
        let Ok(proof) = verified else {
            continue;
        };
        let (Some(tx_obj), Some(meta_obj)) = (proof.tx, proof.meta) else {
            continue;
        };
        let hash_upper = hex::encode(tx_hash).to_uppercase();
        if binary {
            return json_response(
                StatusCode::OK,
                json!({
                    "result": {
                        "status": "success",
                        "hash": hash_upper,
                        "ledger_index": proof.header.ledger_seq,
                        "date": proof.header.close_time,
                        "validated": proof.quorum_validated,
                        "tx": hex::encode(proof.raw_tx.unwrap_or_default()).to_uppercase(),
                        "meta": hex::encode(proof.raw_meta.unwrap_or_default()).to_uppercase(),
                        "challenger_proof": {
                            "verified_locally": true,
                            "quorum_validated": proof.quorum_validated,
                            "transaction_hash": hex::encode(proof.header.tx_hash).to_uppercase(),
                            "shamap_depth": proof.path_depth,
                        }
                    }
                }),
            );
        }
        let mut out = match stobject_to_json(&tx_obj) {
            Ok(v) => v,
            Err(e) => return rpc_err("internal", &format!("failed to render tx JSON: {e}")),
        };
        let meta_json = match stobject_to_json(&meta_obj) {
            Ok(v) => v,
            Err(e) => return rpc_err("internal", &format!("failed to render meta JSON: {e}")),
        };
        if let Some(obj) = out.as_object_mut() {
            obj.insert("status".to_owned(), json!("success"));
            obj.insert("hash".to_owned(), json!(hash_upper));
            obj.insert("ledger_index".to_owned(), json!(proof.header.ledger_seq));
            obj.insert("date".to_owned(), json!(proof.header.close_time));
            obj.insert("validated".to_owned(), json!(proof.quorum_validated));
            obj.insert("meta".to_owned(), meta_json);
            obj.insert(
                "challenger_proof".to_owned(),
                json!({
                    "verified_locally": true,
                    "quorum_validated": proof.quorum_validated,
                    "transaction_hash": hex::encode(proof.header.tx_hash).to_uppercase(),
                    "shamap_depth": proof.path_depth,
                }),
            );
        }
        return json_response(StatusCode::OK, json!({ "result": out }));
    }

    rpc_err(
        "txnNotFound",
        "Transaction not found in verified ledger(s) (pass ledger_index or ledger_hash for older ledgers)",
    )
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
    headers.insert(header::CONTENT_TYPE, "application/json".parse().unwrap());
    (status, headers, body.to_string()).into_response()
}

fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_broadcast()
                && !v4.is_documentation()
                && !v4.is_unspecified()
                && !v4.is_multicast()
        }
        IpAddr::V6(v6) => {
            !v6.is_loopback() && !v6.is_unspecified() && !v6.is_multicast() && !v6.is_unique_local()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_max_peers_is_capped_at_two() {
        let cfg = parse_args_from(std::iter::empty::<&str>()).expect("default args valid");
        assert_eq!(cfg.max_peers, 2);
        assert_eq!(cfg.network, Network::Mainnet);
        assert!(!cfg.stateless_propose);
        assert!(!cfg.direct_p2p);
        assert_eq!(
            cfg.relays,
            relay::DEFAULT_MAINNET_RELAYS
                .iter()
                .map(|s| (*s).to_owned())
                .collect::<Vec<_>>()
        );
        assert!(cfg.fallback_relay.is_none());
    }

    #[test]
    fn cli_relay_and_direct_p2p_flags_select_expected_transport() {
        // Explicit repeatable --relay
        let cfg_relays = parse_args_from([
            "--relay",
            "https://light.lukejudges.com",
            "--relay",
            "wss://relay2.example.com/ws",
        ])
        .expect("repeatable --relay valid");
        assert!(!cfg_relays.direct_p2p);
        assert_eq!(
            cfg_relays.relays,
            vec![
                "https://light.lukejudges.com".to_owned(),
                "wss://relay2.example.com/ws".to_owned()
            ]
        );
        assert!(cfg_relays.fallback_relay.is_none());

        // --direct-p2p on Mainnet enables P2P with 15s relay fallback
        let cfg_p2p = parse_args_from(["--direct-p2p"]).expect("--direct-p2p valid");
        assert!(cfg_p2p.direct_p2p);
        assert!(cfg_p2p.relays.is_empty());
        assert_eq!(
            cfg_p2p.fallback_relay.as_deref(),
            Some(relay::DEFAULT_MAINNET_RELAY)
        );

        // Explicit --peer uses direct P2P without forcing mainnet relay
        let cfg_peer =
            parse_args_from(["--peer", "127.0.0.1:51235"]).expect("--peer valid");
        assert!(cfg_peer.direct_p2p);
        assert!(cfg_peer.relays.is_empty());
        assert_eq!(cfg_peer.peers, vec!["127.0.0.1:51235".to_owned()]);
        assert!(cfg_peer.fallback_relay.is_none());

        // Testnet defaults to direct P2P when no --relay is given
        let cfg_test =
            parse_args_from(["--network", "testnet"]).expect("testnet valid");
        assert!(cfg_test.direct_p2p);
        assert!(cfg_test.relays.is_empty());

        // Invalid --relay URL fails fast
        assert!(parse_args_from(["--relay", "not-a-url"]).is_err());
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
    fn stateless_propose_gated_on_mainnet_without_override() {
        let err = parse_args_from(["--stateless-propose"]).unwrap_err();
        assert!(err.contains("--allow-mainnet-propose"), "unexpected err: {err}");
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
        assert!(proof.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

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

        let t1 = tui::load_or_create_auth_token_at(&token_path);
        assert_eq!(t1.len(), 64);
        assert!(t1.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));

        let t2 = tui::load_or_create_auth_token_at(&token_path);
        assert_eq!(t1, t2);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
