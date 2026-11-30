//! `challenger-light` — zero-trust local XRPL JSON-RPC server (`127.0.0.1:5005`).
//!
//! Connects directly to XRPL hubs over `XRPL/2.3` TLS (no relay needed, no disk state),
//! verifies the signed UNL, live `VAL\0` validator signatures, 80% UNL quorum, `LWR\0`
//! ledger headers, and 16-way SHAMap Merkle proofs locally in [`xrpl_light_core::LightVerifier`].

mod stateless;
mod stateless_exec;

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use openssl::ssl::{SslConnector, SslMethod};
use serde::Deserialize;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{lookup_host, TcpStream};
use tokio::sync::{oneshot, Mutex, RwLock};
use tokio_openssl::SslStream;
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
const UNL_REFRESH_INTERVAL: Duration = Duration::from_secs(300);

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
    unl_url: String,
    publisher_key: String,
    max_peers: usize,
    stateless_propose: bool,
    stateless_verify: bool,
    proposer_seed: Option<String>,
}

fn parse_args() -> Result<CliConfig, String> {
    let mut rpc_listen: SocketAddr = "127.0.0.1:5005".parse().expect("valid default loopback");
    let mut network = Network::Mainnet;
    let mut peers: Vec<String> = Vec::new();
    let mut unl_url: Option<String> = None;
    let mut publisher_key: Option<String> = None;
    let mut max_peers: usize = 4;
    let mut stateless_propose = false;
    let mut stateless_verify = false;
    let mut proposer_seed: Option<String> = None;

    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                println!(
                    "\
challenger-light — zero-trust local XRPL JSON-RPC server

USAGE:
  challenger-light [OPTIONS]

OPTIONS:
  --rpc <ADDR>             Local JSON-RPC bind address (default: 127.0.0.1:5005)
  --network <NET>          mainnet | testnet | devnet (default: mainnet)
  --peer <HOST:PORT>       XRPL hub to dial directly over TLS (repeatable)
  --unl-url <URL>          Override signed UNL publisher URL
  --publisher-key <HEX>    Override pinned UNL publisher master public key
  --max-peers <N>          Maximum direct XRPL hub connections (default: 4)
  --stateless-propose      Build candidate tx_sets & broadcast PRP\\0 proposals directly from this device (no third-party hub)
  --stateless-verify       Shadow stateless validator: execute closed ledgers via xrpl-tx-engine + SparseSHAMap and verify LWR\\0 hash against UNL quorum
  --proposer-seed <HEX>    Optional 32-byte hex Ed25519 seed for --stateless-propose (ephemeral if omitted)
  -h, --help               Show this help"
                );
                std::process::exit(0);
            }
            "--rpc" => {
                let v = args.next().ok_or("--rpc requires host:port")?;
                rpc_listen = v.parse().map_err(|e| format!("invalid --rpc '{v}': {e}"))?;
            }
            "--network" => {
                let v = args.next().ok_or("--network requires a value")?;
                network = Network::parse(&v)?;
            }
            "--peer" => {
                peers.push(args.next().ok_or("--peer requires host:port")?);
            }
            "--unl-url" => {
                unl_url = Some(args.next().ok_or("--unl-url requires a URL")?);
            }
            "--publisher-key" => {
                publisher_key = Some(args.next().ok_or("--publisher-key requires hex")?);
            }
            "--max-peers" => {
                let v = args.next().ok_or("--max-peers requires a number")?;
                max_peers = v
                    .parse()
                    .map_err(|e| format!("invalid --max-peers '{v}': {e}"))?;
            }
            "--stateless-propose" => {
                stateless_propose = true;
            }
            "--stateless-verify" => {
                stateless_verify = true;
            }
            "--proposer-seed" => {
                proposer_seed = Some(args.next().ok_or("--proposer-seed requires 64 hex chars")?);
            }
            other => return Err(format!("unknown flag: {other} (try --help)")),
        }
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
        stateless_propose,
        stateless_verify,
        proposer_seed,
    })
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
    verifier: RwLock<LightVerifier>,
    proposer: Mutex<stateless::StatelessProposer>,
    verify_stats: StatelessVerifyStats,
    pending_proofs: Mutex<HashMap<ProofKey, Vec<oneshot::Sender<TMProofPathResponse>>>>,
    cookie_to_proof: Mutex<HashMap<u32, ProofKey>>,
    pending_raw_ledger_data: Mutex<HashMap<u32, oneshot::Sender<TMLedgerData>>>,
    next_cookie: AtomicU64,
    proof_rr: AtomicUsize,
    discovered_peers: Mutex<VecDeque<SocketAddr>>,
    started_at: Instant,
}

#[derive(Deserialize)]
struct RpcRequest {
    method: String,
    #[serde(default)]
    params: Vec<Value>,
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let config = match parse_args() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(2);
        }
    };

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
        verifier: RwLock::new(verifier),
        proposer: Mutex::new(proposer),
        verify_stats: StatelessVerifyStats::new(config.stateless_verify),
        pending_proofs: Mutex::new(HashMap::new()),
        cookie_to_proof: Mutex::new(HashMap::new()),
        pending_raw_ledger_data: Mutex::new(HashMap::new()),
        next_cookie: AtomicU64::new(1),
        proof_rr: AtomicUsize::new(0),
        discovered_peers: Mutex::new(VecDeque::with_capacity(64)),
        started_at: Instant::now(),
    });

    // Fetch and cryptographically verify the signed UNL locally.
    {
        let st = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                match fetch_https_body(&st.config.unl_url).await {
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
                tokio::time::sleep(UNL_REFRESH_INTERVAL).await;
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
        .with_state(Arc::clone(&state));

    let listener = tokio::net::TcpListener::bind(config.rpc_listen)
        .await
        .expect("failed to bind local JSON-RPC listener");
    let rpc_url = format!("http://{}", config.rpc_listen);
    println!(
        "\nChallenger Light — Zero-Trust XRPL Light Node ({})\n  \
         JSON-RPC:   {rpc_url}  (POST / or /rpc)\n  \
         Health:     {rpc_url}/health\n  \
         Methods:    server_info, ledger, account_info, ledger_entry, submit, tx, verify_witness\n  \
         Quick test: curl -s {rpc_url} -H 'Content-Type: application/json' -d '{{\"method\":\"server_info\",\"params\":[{{}}]}}'\n",
        config.network.as_str(),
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
        stateless_propose = config.stateless_propose,
        stateless_verify = config.stateless_verify,
        "challenger-light zero-trust local JSON-RPC ready"
    );

    axum::serve(listener, app)
        .await
        .expect("local JSON-RPC server failed");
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
    mut event_rx: tokio::sync::mpsc::Receiver<OverlayEvent>,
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
                    state
                        .cookie_to_proof
                        .lock()
                        .await
                        .retain(|_, v| *v != key);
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
                                if !expected.contains_key(&child_id) {
                                    expected.insert(child_id, *h);
                                    queue.push_back(child_id);
                                }
                            }
                        }
                    }
                }
                DecodedNode::Leaf {
                    key,
                    data: payload,
                    ..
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
        return Err("no connected XRPL peers".to_owned());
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
        let mut node_ids = Vec::with_capacity(12);
        for depth in 0u8..=11 {
            if let Ok(nid) = SHAMapNodeID::new(depth, key) {
                node_ids.push(nid.to_bytes());
            }
        }
        let cookie =
            ((state.next_cookie.fetch_add(1, Ordering::Relaxed) & 0x7fff_ffff) as u32).max(1);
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
            let Ok(nid) = SHAMapNodeID::new(d as u8, *leaf_key) else {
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
            "uptime_secs": state.started_at.elapsed().as_secs(),
        }),
    )
}

async fn rpc_handler(State(state): State<Arc<ClientState>>, body: String) -> Response {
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
    let peers = state.overlay.peers().await.len();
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
                    "build_version": "challenger-light-0.1.0",
                    "network": state.config.network.as_str(),
                    "peers": peers,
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

    let peers_sent = state.overlay.broadcast_transaction(tm_tx).await;
    if peers_sent == 0 {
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

async fn fetch_https_body(url: &str) -> Result<String, String> {
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| format!("only https:// URLs are supported: {url}"))?;
    let (host_port, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let (host, port) = match host_port.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().map_err(|e| format!("bad port: {e}"))?),
        None => (host_port, 443),
    };

    let tcp = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((host, port)))
        .await
        .map_err(|_| "HTTPS connect timeout".to_owned())?
        .map_err(|e| format!("TCP connect failed: {e}"))?;

    let mut builder =
        SslConnector::builder(SslMethod::tls()).map_err(|e| format!("SSL builder error: {e}"))?;
    let mut loaded_ca = false;
    for ca_path in [
        "/etc/ssl/certs/ca-certificates.crt",
        "/etc/pki/tls/certs/ca-bundle.crt",
        "/etc/ssl/cert.pem",
    ] {
        if Path::new(ca_path).exists() && builder.set_ca_file(ca_path).is_ok() {
            loaded_ca = true;
            break;
        }
    }
    if !loaded_ca {
        let _ = builder.set_default_verify_paths();
    }
    let ssl = builder
        .build()
        .configure()
        .map_err(|e| format!("SSL configure error: {e}"))?
        .into_ssl(host)
        .map_err(|e| format!("SSL SNI error: {e}"))?;

    let mut stream = SslStream::new(ssl, tcp).map_err(|e| format!("SslStream init error: {e}"))?;
    std::pin::Pin::new(&mut stream)
        .connect()
        .await
        .map_err(|e| format!("TLS handshake failed: {e}"))?;

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: challenger-light/0.1.0\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("HTTPS write failed: {e}"))?;

    const MAX_UNL_HTTP_BYTES: u64 = 2 * 1024 * 1024;
    let mut raw = Vec::new();
    tokio::time::timeout(
        Duration::from_secs(15),
        (&mut stream).take(MAX_UNL_HTTP_BYTES + 1).read_to_end(&mut raw),
    )
    .await
    .map_err(|_| "HTTPS read timeout".to_owned())?
    .map_err(|e| format!("HTTPS read failed: {e}"))?;
    if raw.len() as u64 > MAX_UNL_HTTP_BYTES {
        return Err(format!(
            "HTTPS response exceeded {MAX_UNL_HTTP_BYTES} byte limit"
        ));
    }

    let split = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| "malformed HTTP response".to_owned())?;
    let head = std::str::from_utf8(&raw[..split]).map_err(|e| format!("bad headers: {e}"))?;
    let first_line = head.lines().next().unwrap_or("");
    if !first_line.contains(" 200 ") {
        return Err(format!("non-200 status: {first_line}"));
    }
    let body_bytes = &raw[split + 4..];
    let is_chunked = head.lines().any(|l| {
        l.to_ascii_lowercase().starts_with("transfer-encoding:")
            && l.to_ascii_lowercase().contains("chunked")
    });
    let decoded = if is_chunked {
        decode_chunked(body_bytes)?
    } else {
        body_bytes.to_vec()
    };
    String::from_utf8(decoded).map_err(|e| format!("non-UTF8 UNL body: {e}"))
}

fn decode_chunked(mut input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let Some(pos) = input.windows(2).position(|w| w == b"\r\n") else {
            return Err("truncated chunked body".to_owned());
        };
        let size_str = std::str::from_utf8(&input[..pos])
            .map_err(|_| "invalid chunk size".to_owned())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| format!("invalid hex chunk size '{size_str}'"))?;
        input = &input[pos + 2..];
        if size == 0 {
            break;
        }
        let Some(need) = size.checked_add(2) else {
            return Err("chunk size overflow".to_owned());
        };
        if input.len() < need {
            return Err("chunk exceeds remaining bytes".to_owned());
        }
        out.extend_from_slice(&input[..size]);
        input = &input[need..];
    }
    Ok(out)
}
