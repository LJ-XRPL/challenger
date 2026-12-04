//! Zero-dependency ANSI truecolor TUI + Uptime Leaderboard heartbeat for `challenger-light`.
//!
//! Renders a Pitwall-style terminal dashboard (alternate screen, 24-bit Challenger palette,
//! deterministic 5x5 SHAMap block-art PFP, live UNL quorum bar, verified ledger tip, and
//! live Uptime Leaderboard shared with the Light Node PWA).

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::RwLock;

use crate::ClientState;

const LB_BASE_URL: &str = "https://challenger.lukejudges.com";
const MAX_LB_RESPONSE_BYTES: usize = 512 * 1024;

const ADJS: &[&str] = &[
    "Quorum", "Merkle", "ShaMap", "Ledger", "Apex", "Turbo", "Salt", "Zero",
    "Pulse", "Beacon", "Proof", "Delta", "Vortex", "Vector", "Prism", "Cipher",
    "Flux", "Orbit", "Nova", "Cobalt", "Nitro", "Mach", "Kinetic", "Verify",
];

const NOUNS: &[&str] = &[
    "Falcon", "Kestrel", "Sentinel", "Racer", "Watch", "Node", "Runner", "Relay",
    "Scout", "Spark", "Arrow", "Comet", "Anchor", "Forge", "Vanguard", "Pilot",
    "Drifter", "Specter", "Striker", "Harrier", "Sabre", "Mirage", "Viper", "Hornet",
];

const PALETTE: &[(u8, u8, u8)] = &[
    (46, 232, 152),  // emerald
    (255, 178, 62),  // amber
    (56, 189, 248),  // sky
    (243, 239, 230), // salt
    (255, 82, 64),   // signal red
    (167, 139, 250), // violet
    (251, 146, 60),  // tangerine
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeIdentity {
    pub node_id: String,
    pub callsign: String,
    #[serde(default, skip_serializing)]
    pub auth_token: String,
}

#[derive(Debug, Clone, Default)]
pub struct LeaderboardSnapshot {
    pub rank: Option<u64>,
    pub tier: String,
    pub uptime_s: u64,
    pub streak_s: u64,
    pub ledgers_verified: u64,
    pub live_count: u64,
    pub total_count: u64,
    pub total_ledgers_verified: u64,
    pub entries: Vec<LeaderboardEntry>,
    pub last_error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct LeaderboardEntry {
    pub rank: u64,
    pub node_id: String,
    pub is_me: bool,
    pub callsign: String,
    pub tier: String,
    pub uptime_s: u64,
    pub streak_s: u64,
    pub ledgers_verified: u64,
    pub platform: String,
    pub live: bool,
}

fn fnv1a(s: &str) -> u32 {
    let mut h: u32 = 2_166_136_261;
    for b in s.as_bytes() {
        h ^= u32::from(*b);
        h = h.wrapping_mul(16_777_619);
    }
    h
}

pub fn generate_callsign(seed: &str) -> String {
    let h1 = fnv1a(&format!("{seed}:adj")) as usize;
    let h2 = fnv1a(&format!("{seed}:noun")) as usize;
    let tag = seed.get(..2).unwrap_or("00").to_ascii_uppercase();
    format!("{}-{}-{}", ADJS[h1 % ADJS.len()], NOUNS[h2 % NOUNS.len()], tag)
}

fn identity_path() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(|h| PathBuf::from(h).join(".challenger-light").join("identity.json"))
}

fn data_share_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(|h| {
            PathBuf::from(h)
                .join(".local")
                .join("share")
                .join("challenger-light")
        })
}

fn write_secret_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if let Ok(mut file) = std::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
        {
            let _ = file.write_all(content.as_bytes());
        }
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = std::fs::write(path, content);
    }
}

pub fn load_or_create_auth_token_at(path: &Path) -> String {
    if let Ok(raw) = std::fs::read_to_string(path) {
        let trimmed = raw.trim().to_ascii_lowercase();
        if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
            }
            return trimmed;
        }
    }
    let mut raw = [0u8; 32];
    let _ = openssl::rand::rand_bytes(&mut raw);
    let token = hex::encode(raw);
    write_secret_file(path, &token);
    token
}

pub fn load_or_create_identity(override_callsign: Option<&str>) -> NodeIdentity {
    let path = identity_path();
    let share_dir = data_share_dir();
    let shared_node_id_path = share_dir.as_ref().map(|d| d.join("node_id"));

    let mut ident = path
        .as_ref()
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str::<NodeIdentity>(&s).ok())
        .filter(|id| id.node_id.len() >= 16 && id.node_id.chars().all(|c| c.is_ascii_hexdigit()))
        .or_else(|| {
            let nid = shared_node_id_path
                .as_ref()
                .and_then(|p| std::fs::read_to_string(p).ok())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| s.len() >= 16 && s.chars().all(|c| c.is_ascii_hexdigit()))?;
            let callsign = generate_callsign(&nid);
            Some(NodeIdentity {
                node_id: nid,
                callsign,
                auth_token: String::new(),
            })
        })
        .unwrap_or_else(|| {
            let mut raw = [0u8; 8];
            let _ = openssl::rand::rand_bytes(&mut raw);
            let node_id = hex::encode(raw);
            let callsign = generate_callsign(&node_id);
            NodeIdentity {
                node_id,
                callsign,
                auth_token: String::new(),
            }
        });

    if let Some(name) = override_callsign {
        let clean: String = name.trim().chars().take(28).collect();
        if !clean.is_empty() {
            ident.callsign = clean;
        }
    }

    ident.auth_token = match share_dir {
        Some(dir) => {
            write_secret_file(&dir.join("node_id"), &ident.node_id);
            load_or_create_auth_token_at(&dir.join("auth_token"))
        }
        None => {
            let mut raw = [0u8; 32];
            let _ = openssl::rand::rand_bytes(&mut raw);
            hex::encode(raw)
        }
    };

    if let Some(p) = path {
        if let Some(parent) = p.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json) = serde_json::to_string_pretty(&ident) {
            let _ = std::fs::write(p, json);
        }
    }
    ident
}

pub async fn claim_pair_code_and_save(raw_code: &str) -> Result<NodeIdentity, String> {
    let cleaned: String = raw_code
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.len() != 6 {
        return Err("sync code must be 6 characters (e.g. K7M-4P2)".to_owned());
    }
    let body = json!({ "code": cleaned }).to_string();
    let v = https_json_request("POST", "/api/light/pair/claim", Some(&body)).await?;
    if v.get("ok").and_then(Value::as_bool) != Some(true) {
        let msg = v.get("error").and_then(Value::as_str).unwrap_or("pair claim failed");
        return Err(msg.to_owned());
    }
    let node_id = v
        .get("node_id")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let auth_token = v
        .get("auth_token")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if node_id.len() < 8
        || !node_id.chars().all(|c| c.is_ascii_hexdigit())
        || auth_token.len() < 32
        || !auth_token.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Err("invalid identity payload returned by pairing endpoint".to_owned());
    }
    let callsign = v
        .get("callsign")
        .and_then(Value::as_str)
        .map(|s| s.trim().chars().take(28).collect::<String>())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| generate_callsign(&node_id));

    let ident = NodeIdentity {
        node_id: node_id.clone(),
        callsign,
        auth_token: auth_token.clone(),
    };

    if let Some(dir) = data_share_dir() {
        write_secret_file(&dir.join("node_id"), &node_id);
        write_secret_file(&dir.join("auth_token"), &auth_token);
    }
    if let Some(p) = identity_path() {
        if let Some(parent) = p.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(json_str) = serde_json::to_string_pretty(&ident) {
            let _ = std::fs::write(p, json_str);
        }
    }
    Ok(ident)
}

fn cli_platform() -> &'static str {
    if cfg!(target_os = "macos") {
        "macos-cli"
    } else if cfg!(target_os = "linux") {
        "linux-cli"
    } else if cfg!(target_os = "windows") {
        "win-cli"
    } else {
        "cli"
    }
}

fn render_pfp_rows(node_id: &str) -> Vec<String> {
    let h1 = fnv1a(&format!("{node_id}:c1")) as usize;
    let h2 = fnv1a(&format!("{node_id}:c2")) as usize;
    let c1 = PALETTE[h1 % PALETTE.len()];
    let c2 = if h2 % PALETTE.len() == h1 % PALETTE.len() {
        PALETTE[(h2 + 2) % PALETTE.len()]
    } else {
        PALETTE[h2 % PALETTE.len()]
    };
    let bits = fnv1a(&format!("{node_id}:grid"));

    let mut rows = Vec::with_capacity(5);
    for row in 0..5 {
        let mut line = String::new();
        for col in 0..5 {
            let mcol = if col < 3 { col } else { 4 - col };
            let bit = (bits >> (row * 3 + mcol)) & 1;
            let alt = ((h1 >> (row * 3 + mcol)) & 1) == 1;
            if bit == 1 || (row == 2 && mcol == 2) {
                let (r, g, b) = if row == 2 && mcol == 2 {
                    c2
                } else if alt {
                    c2
                } else {
                    c1
                };
                line.push_str(&format!("\x1b[38;2;{r};{g};{b}m██\x1b[0m"));
            } else {
                line.push_str("\x1b[38;2;28;26;24m░░\x1b[0m");
            }
        }
        rows.push(line);
    }
    rows
}

async fn https_json_request(method: &str, path: &str, body: Option<&str>) -> Result<Value, String> {
    let url = format!("{LB_BASE_URL}{path}");
    let headers: &[(&str, &str)] = if body.is_some() {
        &[
            ("Accept", "application/json"),
            ("Content-Type", "application/json"),
        ]
    } else {
        &[("Accept", "application/json")]
    };
    let (status, resp_body) = xrpl_overlay::http::http_request(
        method,
        &url,
        body,
        headers,
        Duration::from_secs(10),
        MAX_LB_RESPONSE_BYTES,
    )
    .await?;
    if status < 200 || status >= 300 {
        return Err(format!("HTTP {status}"));
    }
    serde_json::from_str(&resp_body).map_err(|e| format!("json: {e}"))
}

pub fn compute_header_proof(
    node_id: &str,
    cur_seq: u32,
    hash_hex: &str,
    acct_hex: &str,
) -> String {
    let digest = openssl::sha::sha256(
        format!("{node_id}:{cur_seq}:{hash_hex}:{acct_hex}").as_bytes(),
    );
    hex::encode(digest)[..32].to_owned()
}

pub fn spawn_leaderboard_loop(
    state: Arc<ClientState>,
    identity: NodeIdentity,
    snap: Arc<RwLock<LeaderboardSnapshot>>,
) {
    tokio::spawn(async move {
        let mut last_seq: u32 = 0;
        let mut ledgers_delta: u64 = 0;
        let mut last_beat = std::time::Instant::now() - Duration::from_secs(60);
        let mut last_fetch = std::time::Instant::now() - Duration::from_secs(30);

        loop {
            let (cur_seq, hash_hex, acct_hex) = {
                let v = state.verifier.read().await;
                match v.latest_quorum_header() {
                    Some(h) => (
                        h.ledger_seq,
                        hex::encode(h.hash),
                        hex::encode(h.account_hash),
                    ),
                    None => (0, String::new(), String::new()),
                }
            };
            if cur_seq > last_seq {
                if last_seq > 0 {
                    ledgers_delta = ledgers_delta.saturating_add(u64::from(cur_seq - last_seq));
                } else {
                    ledgers_delta = ledgers_delta.saturating_add(1);
                }
                last_seq = cur_seq;
            }

            if cur_seq > 0 && last_beat.elapsed() >= Duration::from_secs(60) {
                let send_delta = ledgers_delta.min(30);
                ledgers_delta = 0;
                last_beat = std::time::Instant::now();
                let header_proof =
                    compute_header_proof(&identity.node_id, cur_seq, &hash_hex, &acct_hex);
                let body = json!({
                    "node_id": identity.node_id,
                    "auth_token": identity.auth_token,
                    "callsign": identity.callsign,
                    "platform": cli_platform(),
                    "client_mode": "cli",
                    "verified_seq": cur_seq,
                    "ledgers_delta": send_delta,
                    "ledger_hash": hash_hex,
                    "account_hash": acct_hex,
                    "header_proof": header_proof,
                })
                .to_string();
                match https_json_request("POST", "/api/light/heartbeat", Some(&body)).await {
                    Ok(v) if v.get("ok").and_then(Value::as_bool) == Some(true) => {
                        let mut s = snap.write().await;
                        s.rank = v.get("rank").and_then(Value::as_u64);
                        s.tier = v.get("tier").and_then(Value::as_str).unwrap_or("Spark").to_owned();
                        s.uptime_s = v.get("uptime_s").and_then(Value::as_u64).unwrap_or(s.uptime_s);
                        s.streak_s = v.get("streak_s").and_then(Value::as_u64).unwrap_or(s.streak_s);
                        s.ledgers_verified = v
                            .get("ledgers_verified")
                            .and_then(Value::as_u64)
                            .unwrap_or(s.ledgers_verified);
                        s.live_count = v.get("live_nodes").and_then(Value::as_u64).unwrap_or(s.live_count);
                        s.total_count = v.get("total_nodes").and_then(Value::as_u64).unwrap_or(s.total_count);
                        s.last_error = None;
                    }
                    Ok(_) => {}
                    Err(e) => {
                        snap.write().await.last_error = Some(e);
                    }
                }
            }

            if last_fetch.elapsed() >= Duration::from_secs(20) {
                last_fetch = std::time::Instant::now();
                let path = format!("/api/light/leaderboard?window=all&node_id={}", identity.node_id);
                match https_json_request("GET", &path, None).await {
                    Ok(v) => {
                        let mut s = snap.write().await;
                        s.last_error = None;
                        s.live_count = v.get("live_count").and_then(Value::as_u64).unwrap_or(0);
                        s.total_count = v.get("total_count").and_then(Value::as_u64).unwrap_or(0);
                        s.total_ledgers_verified = v
                            .get("total_ledgers_verified")
                            .and_then(Value::as_u64)
                            .unwrap_or(0);
                        if let Some(me) = v.get("me").and_then(Value::as_object) {
                            s.rank = me.get("rank").and_then(Value::as_u64);
                            s.tier = me.get("tier").and_then(Value::as_str).unwrap_or("Spark").to_owned();
                            s.uptime_s = me.get("uptime_s").and_then(Value::as_u64).unwrap_or(0);
                            s.streak_s = me.get("streak_s").and_then(Value::as_u64).unwrap_or(0);
                            s.ledgers_verified = me.get("ledgers_verified").and_then(Value::as_u64).unwrap_or(0);
                        }
                        if let Some(arr) = v.get("entries").and_then(Value::as_array) {
                            s.entries = arr
                                .iter()
                                .take(6)
                                .map(|e| LeaderboardEntry {
                                    rank: e.get("rank").and_then(Value::as_u64).unwrap_or(0),
                                    node_id: e
                                        .get("node_id")
                                        .or_else(|| e.get("public_id"))
                                        .and_then(Value::as_str)
                                        .unwrap_or("")
                                        .to_owned(),
                                    is_me: e.get("is_me").and_then(Value::as_bool).unwrap_or(false),
                                    callsign: e.get("callsign").and_then(Value::as_str).unwrap_or("?").to_owned(),
                                    tier: e.get("tier").and_then(Value::as_str).unwrap_or("Spark").to_owned(),
                                    uptime_s: e.get("uptime_s").and_then(Value::as_u64).unwrap_or(0),
                                    streak_s: e.get("streak_s").and_then(Value::as_u64).unwrap_or(0),
                                    ledgers_verified: e.get("ledgers_verified").and_then(Value::as_u64).unwrap_or(0),
                                    platform: e.get("platform").and_then(Value::as_str).unwrap_or("web").to_owned(),
                                    live: e.get("live").and_then(Value::as_bool).unwrap_or(false),
                                })
                                .collect();
                        }
                    }
                    Err(e) => {
                        snap.write().await.last_error = Some(e);
                    }
                }
            }

            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    });
}

fn fmt_dur(sec: u64) -> String {
    if sec < 60 {
        return format!("{sec}s");
    }
    let d = sec / 86_400;
    let h = (sec % 86_400) / 3600;
    let m = (sec % 3600) / 60;
    if d > 0 {
        format!("{d}d {h}h")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else {
        format!("{m}m")
    }
}

fn fmt_num(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out.chars().rev().collect()
}

fn bar(frac: f64, width: usize) -> String {
    let f = frac.clamp(0.0, 1.0);
    let filled = ((f * width as f64).round() as usize).min(width);
    format!(
        "\x1b[38;2;46;232;152m{}\x1b[38;2;60;57;53m{}\x1b[0m",
        "█".repeat(filled),
        "░".repeat(width - filled)
    )
}

fn next_tier_progress(uptime_s: u64) -> (&'static str, f64, &'static str) {
    if uptime_s >= 14 * 86_400 {
        ("Bonneville", 1.0, "MAX TIER")
    } else if uptime_s >= 3 * 86_400 {
        let p = (uptime_s - 3 * 86_400) as f64 / (11 * 86_400) as f64;
        ("Salt Flat", p, "Bonneville (14d)")
    } else if uptime_s >= 12 * 3600 {
        let p = (uptime_s - 12 * 3600) as f64 / (60 * 3600) as f64;
        ("Runner", p, "Salt Flat (3d)")
    } else if uptime_s >= 3600 {
        let p = (uptime_s - 3600) as f64 / (11 * 3600) as f64;
        ("Cruiser", p, "Runner (12h)")
    } else {
        let p = uptime_s as f64 / 3600.0;
        ("Spark", p, "Cruiser (1h)")
    }
}

struct ScreenGuard;
impl Drop for ScreenGuard {
    fn drop(&mut self) {
        let mut out = io::stdout();
        let _ = write!(out, "\x1b[?25h\x1b[?1049l\x1b[0m");
        let _ = out.flush();
    }
}

pub async fn run_tui(
    state: Arc<ClientState>,
    identity: NodeIdentity,
    snap: Arc<RwLock<LeaderboardSnapshot>>,
    leaderboard_enabled: bool,
) {
    let _guard = ScreenGuard;
    let pfp = render_pfp_rows(&identity.node_id);
    {
        let mut out = io::stdout();
        let _ = write!(out, "\x1b[?1049h\x1b[?25l");
        let _ = out.flush();
    }

    let mut tick = tokio::time::interval(Duration::from_millis(500));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                break;
            }
            _ = tick.tick() => {
                render_frame(&state, &identity, &pfp, &snap, leaderboard_enabled).await;
            }
        }
    }
}

async fn render_frame(
    state: &ClientState,
    identity: &NodeIdentity,
    pfp: &[String],
    snap: &RwLock<LeaderboardSnapshot>,
    leaderboard_enabled: bool,
) {
    let p2p_peers = state.overlay.peers().await.len();
    let relay_count = state.relay.connected_count();
    let peers = p2p_peers + relay_count;
    let peer_label = if relay_count > 0 && p2p_peers == 0 {
        "RELAYS:"
    } else {
        "HUBS:"
    };
    let (unl_count, quorum_req, sigs, props, tip_seq, tip_hash, acct_hash) = {
        let v = state.verifier.read().await;
        let tip = v.latest_quorum_header().cloned();
        (
            v.unl_count(),
            v.quorum_required(),
            v.total_verified_sigs(),
            v.total_verified_proposals(),
            tip.as_ref().map(|h| h.ledger_seq).unwrap_or(0),
            tip.as_ref()
                .map(|h| hex::encode(h.hash)[..14].to_owned())
                .unwrap_or_else(|| "waiting…".to_owned()),
            tip.as_ref()
                .map(|h| hex::encode(h.account_hash)[..14].to_owned())
                .unwrap_or_else(|| "—".to_owned()),
        )
    };
    let rpc_reqs = state.rpc_requests.load(Ordering::Relaxed);
    let session_up = state.started_at.elapsed().as_secs();
    let lb = snap.read().await.clone();

    let (tier_name, tier_prog, next_tier) = next_tier_progress(lb.uptime_s.max(session_up));
    let rank_str = lb.rank.map(|r| format!("#{r}")).unwrap_or_else(|| "—".to_owned());
    let live_dot = if tip_seq > 0 {
        "\x1b[38;2;46;232;152m● LIVE\x1b[0m"
    } else {
        "\x1b[38;2;255;178;62m● SYNCING\x1b[0m"
    };

    let c_ink = "\x1b[38;2;243;239;230m";
    let c_mut = "\x1b[38;2;156;148;138m";
    let c_ok = "\x1b[38;2;46;232;152m";
    let c_warn = "\x1b[38;2;255;178;62m";
    let c_dim = "\x1b[38;2;74;70;65m";
    let r = "\x1b[0m";

    let mut f = String::with_capacity(4096);
    f.push_str("\x1b[H\x1b[J");

    // Header
    f.push_str(&format!(
        "{c_ink}\x1b[1m CHALLENGER LIGHT {r} {c_dim}│{r} {c_ok}ZERO-TRUST XRPL{r} {c_dim}│{r} {c_warn}{}{r} {c_dim}│{r} {live_dot} {c_dim}│{r} {c_mut}RPC http://{}{r}\n",
        state.config.network.as_str().to_ascii_uppercase(),
        state.config.rpc_listen
    ));
    f.push_str(&format!("{c_dim}{}{r}\n", "─".repeat(86)));

    // Identity + Verification Grid (5 lines matching the 5x5 PFP!)
    let tip_display = if tip_seq > 0 {
        format!("{c_ok}\x1b[1m#{}{r}", fmt_num(u64::from(tip_seq)))
    } else {
        format!("{c_warn}waiting for 80% quorum…{r}")
    };
    let quorum_bar = if unl_count > 0 {
        bar(if tip_seq > 0 { 1.0 } else { 0.25 }, 16)
    } else {
        bar(0.0, 16)
    };
    let tier_bar = bar(tier_prog, 16);

    f.push_str(&format!(
        " {}   {c_ink}\x1b[1m{:<22}{r} {c_warn}[{}]{r}   {c_dim}│{r} {c_mut}VERIFIED TIP:{r} {}\n",
        pfp[0], identity.callsign, tier_name, tip_display
    ));
    f.push_str(&format!(
        " {}   {c_mut}RANK:{r} {c_ok}\x1b[1m{:<8}{r} {c_mut}UPTIME:{r} {c_ink}{:<10}{r}  {c_dim}│{r} {c_mut}HASH:{r} {c_ink}{tip_hash}{r}  {c_mut}STATE:{r} {c_ink}{acct_hash}{r}\n",
        pfp[1], rank_str, fmt_dur(lb.uptime_s.max(session_up))
    ));
    f.push_str(&format!(
        " {}   {c_mut}STREAK:{r} {c_ink}{:<6}{r} {c_mut}LEDGERS:{r} {c_ink}{:<9}{r}  {c_dim}│{r} {c_mut}UNL:{r}  [{quorum_bar}] {c_ink}{quorum_req}/{unl_count}{r} VAL\\0\n",
        pfp[2],
        fmt_dur(lb.streak_s.max(session_up)),
        fmt_num(lb.ledgers_verified)
    ));
    f.push_str(&format!(
        " {}   {c_mut}NEXT:{r} [{tier_bar}] {c_mut}{:<14}{r} {c_dim}│{r} {c_mut}SIGS:{r} {c_ink}{:<9}{r} {c_mut}PROPS:{r} {c_ink}{:<8}{r}\n",
        pfp[3],
        next_tier,
        fmt_num(sigs),
        fmt_num(props)
    ));
    f.push_str(&format!(
        " {}   {c_mut}ID:{r} {c_dim}{}{r}  {c_mut}BOARD:{r} {:<10}  {c_dim}│{r} {c_mut}{peer_label}{r} {c_ok}{:<4}{r} {c_mut}RPC CALLS:{r} {c_ink}{:<8}{r} {c_mut}SESSION:{r} {c_ink}{}{r}\n",
        pfp[4],
        &identity.node_id[..8],
        if leaderboard_enabled { format!("{c_ok}ON{r}") } else { format!("{c_mut}OFF{r}") },
        peers,
        fmt_num(rpc_reqs),
        fmt_dur(session_up)
    ));

    // Leaderboard section
    f.push_str(&format!("{c_dim}{}{r}\n", "─".repeat(86)));
    f.push_str(&format!(
        " {c_ink}\x1b[1mUPTIME LEADERBOARD{r}  {c_ok}{} live{r} {c_dim}·{r} {c_mut}{} nodes · {} ledgers verified{r}\n",
        fmt_num(lb.live_count),
        fmt_num(lb.total_count),
        fmt_num(lb.total_ledgers_verified)
    ));
    f.push_str(&format!(
        " {c_mut}{:<4} {:<24} {:<11} {:>9} {:>9} {:>10}  {:<10}{r}\n",
        "#", "NODE", "TIER", "UPTIME", "STREAK", "LEDGERS", "PLATFORM"
    ));

    if lb.entries.is_empty() {
        if let Some(err) = lb.last_error.as_deref() {
            f.push_str(&format!(
                " {c_warn}Leaderboard sync retrying ({err})…{r}\n"
            ));
        } else {
            f.push_str(&format!(
                " {c_mut}Waiting for first leaderboard sync from challenger.lukejudges.com…{r}\n"
            ));
        }
    } else {
        for e in &lb.entries {
            let is_me = e.is_me || e.node_id == identity.node_id;
            let dot = if e.live {
                format!("{c_ok}●{r}")
            } else {
                format!("{c_dim}○{r}")
            };
            let r_col = match e.rank {
                1 => c_warn,
                2 => c_ink,
                3 => "\x1b[38;2;251;146;60m",
                _ => c_mut,
            };
            let name_col = if is_me { c_ok } else { c_ink };
            let label = if is_me {
                format!("{} (YOU)", e.callsign)
            } else {
                e.callsign.clone()
            };
            f.push_str(&format!(
                " {r_col}#{:<3}{r} {dot} {name_col}{:<22}{r} {c_warn}{:<11}{r} {c_ink}{:>9}{r} {c_mut}{:>9}{r} {c_ink}{:>10}{r}  {c_mut}{:<10}{r}\n",
                e.rank,
                label.chars().take(22).collect::<String>(),
                e.tier,
                fmt_dur(e.uptime_s),
                fmt_dur(e.streak_s),
                fmt_num(e.ledgers_verified),
                e.platform
            ));
        }
    }

    f.push_str(&format!("{c_dim}{}{r}\n", "─".repeat(86)));
    f.push_str(&format!(
        " {c_mut}Ctrl+C quit · --no-tui plain logs · --callsign NAME rename · https://light.lukejudges.com{r}\n"
    ));

    let mut out = io::stdout();
    let _ = out.write_all(f.as_bytes());
    let _ = out.flush();
}
