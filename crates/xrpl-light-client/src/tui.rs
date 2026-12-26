//! Zero-dependency ANSI truecolor TUI + Uptime Leaderboard heartbeat for `challenger-light`.
//!
//! Renders a Pitwall-style terminal dashboard (alternate screen, 24-bit Challenger palette,
//! deterministic 5x5 SHAMap block-art PFP, live UNL quorum bar, verified ledger tip, and
//! live Uptime Leaderboard shared with the Light Node PWA).

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::RwLock;
use xrpl_tui_arcade::{parse_key, ArcadeState, ArcadeTheme, NodeHud};

use crate::ClientState;

const LB_BASE_URL: &str = "https://challenger.lukejudges.com";
const MAX_LB_RESPONSE_BYTES: usize = 512 * 1024;

const ADJS: &[&str] = &[
    "Quorum", "Merkle", "ShaMap", "Ledger", "Apex", "Turbo", "Salt", "Zero", "Pulse", "Beacon",
    "Proof", "Delta", "Vortex", "Vector", "Prism", "Cipher", "Flux", "Orbit", "Nova", "Cobalt",
    "Nitro", "Mach", "Kinetic", "Verify",
];

const NOUNS: &[&str] = &[
    "Falcon", "Kestrel", "Sentinel", "Racer", "Watch", "Node", "Runner", "Relay", "Scout", "Spark",
    "Arrow", "Comet", "Anchor", "Forge", "Vanguard", "Pilot", "Drifter", "Specter", "Striker",
    "Harrier", "Sabre", "Mirage", "Viper", "Hornet",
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
    format!(
        "{}-{}-{}",
        ADJS[h1 % ADJS.len()],
        NOUNS[h2 % NOUNS.len()],
        tag
    )
}

fn identity_path() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(|h| {
            PathBuf::from(h)
                .join(".challenger-light")
                .join("identity.json")
        })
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

fn write_secret_file(path: &Path, content: &str) -> Result<(), String> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)
        .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700));
    }

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("secret");
    let mut rand_bytes = [0u8; 8];
    openssl::rand::rand_bytes(&mut rand_bytes)
        .map_err(|e| format!("CSPRNG failure generating temp file name: {e}"))?;
    let tmp_path = parent.join(format!(
        ".{file_name}.{}.{}.tmp",
        std::process::id(),
        hex::encode(rand_bytes)
    ));

    let write_res: Result<(), String> = (|| {
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(&tmp_path)
                .map_err(|e| format!("failed to open {}: {e}", tmp_path.display()))?;
            file.write_all(content.as_bytes())
                .map_err(|e| format!("failed to write {}: {e}", tmp_path.display()))?;
            file.sync_all()
                .map_err(|e| format!("failed to sync {}: {e}", tmp_path.display()))?;
            std::fs::set_permissions(&tmp_path, std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("failed to chmod 0600 {}: {e}", tmp_path.display()))?;
        }
        #[cfg(not(unix))]
        {
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(&tmp_path)
                .map_err(|e| format!("failed to open {}: {e}", tmp_path.display()))?;
            file.write_all(content.as_bytes())
                .map_err(|e| format!("failed to write {}: {e}", tmp_path.display()))?;
            file.sync_all()
                .map_err(|e| format!("failed to sync {}: {e}", tmp_path.display()))?;
        }
        std::fs::rename(&tmp_path, path).map_err(|e| {
            format!(
                "failed to rename {} to {}: {e}",
                tmp_path.display(),
                path.display()
            )
        })?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

pub fn load_or_create_auth_token_at(path: &Path) -> Result<String, String> {
    if let Ok(raw) = std::fs::read_to_string(path) {
        let trimmed = raw.trim().to_ascii_lowercase();
        if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
            }
            return Ok(trimmed);
        }
    }
    let mut raw = [0u8; 32];
    openssl::rand::rand_bytes(&mut raw)
        .map_err(|e| format!("CSPRNG failure generating light-client auth_token: {e}"))?;
    let token = hex::encode(raw);
    write_secret_file(path, &token)?;
    Ok(token)
}

/// Strips ANSI/OSC/CSI escape sequences and all C0/DEL/C1 control characters
/// so untrusted remote or user strings cannot inject terminal control sequences.
pub(crate) fn sanitize_terminal_text(s: &str, max_chars: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_chars));
    let mut count = 0usize;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        if count >= max_chars {
            break;
        }
        if c == '\x1b' {
            match chars.peek().copied() {
                Some(']') => {
                    chars.next();
                    while let Some(oc) = chars.next() {
                        if oc == '\x07' {
                            break;
                        }
                        if oc == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some('[') => {
                    chars.next();
                    for cc in chars.by_ref() {
                        if ('@'..='~').contains(&cc) {
                            break;
                        }
                    }
                }
                Some('P' | 'X' | '^' | '_') => {
                    chars.next();
                    while let Some(oc) = chars.next() {
                        if oc == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                Some(_) => {
                    chars.next();
                }
                None => {}
            }
            continue;
        }
        if c == '\u{9d}' {
            while let Some(oc) = chars.next() {
                if oc == '\x07' || oc == '\u{9c}' {
                    break;
                }
                if oc == '\x1b' && chars.peek() == Some(&'\\') {
                    chars.next();
                    break;
                }
            }
            continue;
        }
        if c == '\u{9b}' {
            for cc in chars.by_ref() {
                if ('@'..='~').contains(&cc) {
                    break;
                }
            }
            continue;
        }
        if c.is_control() {
            continue;
        }
        out.push(c);
        count += 1;
    }
    out.trim().to_owned()
}

pub fn load_or_create_identity(override_callsign: Option<&str>) -> Result<NodeIdentity, String> {
    let path = identity_path();
    let share_dir = data_share_dir();
    load_or_create_identity_at(path.as_deref(), share_dir.as_deref(), override_callsign)
}

fn load_or_create_identity_at(
    path: Option<&Path>,
    share_dir: Option<&Path>,
    override_callsign: Option<&str>,
) -> Result<NodeIdentity, String> {
    let shared_node_id_path = share_dir.map(|d| d.join("node_id"));

    let mut ident = match path
        .and_then(|p| std::fs::read_to_string(p).ok())
        .and_then(|s| serde_json::from_str::<NodeIdentity>(&s).ok())
        .filter(|id| {
            (16..=64).contains(&id.node_id.len())
                && id.node_id.chars().all(|c| c.is_ascii_hexdigit())
        })
        .or_else(|| {
            let nid = shared_node_id_path
                .as_ref()
                .and_then(|p| std::fs::read_to_string(p).ok())
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| {
                    (16..=64).contains(&s.len()) && s.chars().all(|c| c.is_ascii_hexdigit())
                })?;
            let callsign = generate_callsign(&nid);
            Some(NodeIdentity {
                node_id: nid,
                callsign,
                auth_token: String::new(),
            })
        }) {
        Some(existing) => existing,
        None => {
            let mut raw = [0u8; 8];
            openssl::rand::rand_bytes(&mut raw)
                .map_err(|e| format!("CSPRNG failure generating light-client node_id: {e}"))?;
            let node_id = hex::encode(raw);
            let callsign = generate_callsign(&node_id);
            NodeIdentity {
                node_id,
                callsign,
                auth_token: String::new(),
            }
        }
    };

    ident.callsign = {
        let clean = sanitize_terminal_text(&ident.callsign, 28);
        if clean.is_empty() {
            generate_callsign(&ident.node_id)
        } else {
            clean
        }
    };

    if let Some(name) = override_callsign {
        let clean = sanitize_terminal_text(name, 28);
        if !clean.is_empty() {
            ident.callsign = clean;
        }
    }

    ident.auth_token = match share_dir {
        Some(dir) => {
            let node_id_path = dir.join("node_id");
            let stored_node_id_matches = std::fs::read_to_string(&node_id_path)
                .ok()
                .is_some_and(|s| s.trim() == ident.node_id);
            if !stored_node_id_matches {
                if let Err(e) = write_secret_file(&node_id_path, &ident.node_id) {
                    tracing::warn!(
                        error = %e,
                        "failed to persist light-client node_id; continuing with in-memory identity"
                    );
                }
            }
            match load_or_create_auth_token_at(&dir.join("auth_token")) {
                Ok(token) => token,
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        "failed to persist light-client auth_token; continuing with ephemeral in-memory token"
                    );
                    let mut raw = [0u8; 32];
                    openssl::rand::rand_bytes(&mut raw).map_err(|re| {
                        format!("CSPRNG failure generating ephemeral auth_token: {re}")
                    })?;
                    hex::encode(raw)
                }
            }
        }
        None => {
            let mut raw = [0u8; 32];
            openssl::rand::rand_bytes(&mut raw)
                .map_err(|e| format!("CSPRNG failure generating ephemeral auth_token: {e}"))?;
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
    Ok(ident)
}

fn parse_and_validate_pair_identity(v: &Value) -> Result<NodeIdentity, String> {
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
    if !(16..=64).contains(&node_id.len())
        || !node_id.chars().all(|c| c.is_ascii_hexdigit())
        || auth_token.len() != 64
        || !auth_token.chars().all(|c| c.is_ascii_hexdigit())
    {
        return Err("invalid identity payload returned by pairing endpoint".to_owned());
    }
    let callsign = v
        .get("callsign")
        .and_then(Value::as_str)
        .map(|s| sanitize_terminal_text(s, 28))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| generate_callsign(&node_id));

    Ok(NodeIdentity {
        node_id,
        callsign,
        auth_token,
    })
}

fn save_paired_identity_to(
    ident: &NodeIdentity,
    share_dir: Option<&Path>,
    ident_path: Option<&Path>,
) -> Result<(), String> {
    if let Some(dir) = share_dir {
        write_secret_file(&dir.join("node_id"), &ident.node_id)?;
        write_secret_file(&dir.join("auth_token"), &ident.auth_token)?;
    }
    if let Some(p) = ident_path {
        if let Some(parent) = p.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create directory {}: {e}", parent.display()))?;
        }
        let json_str = serde_json::to_string_pretty(ident)
            .map_err(|e| format!("failed to serialize identity: {e}"))?;
        std::fs::write(p, json_str).map_err(|e| format!("failed to write {}: {e}", p.display()))?;
    }
    Ok(())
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
        let msg = v
            .get("error")
            .and_then(Value::as_str)
            .map(|s| sanitize_terminal_text(s, 200))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "pair claim failed".to_owned());
        return Err(msg);
    }
    let ident = parse_and_validate_pair_identity(&v)?;
    save_paired_identity_to(
        &ident,
        data_share_dir().as_deref(),
        identity_path().as_deref(),
    )?;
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
                let (r, g, b) = if (row == 2 && mcol == 2) || alt {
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

pub(crate) async fn https_json_request(
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<Value, String> {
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
    if !(200..300).contains(&status) {
        return Err(format!("HTTP {status}"));
    }
    serde_json::from_str(&resp_body).map_err(|e| format!("json: {e}"))
}

pub fn compute_header_proof(node_id: &str, cur_seq: u32, hash_hex: &str, acct_hex: &str) -> String {
    let digest =
        openssl::sha::sha256(format!("{node_id}:{cur_seq}:{hash_hex}:{acct_hex}").as_bytes());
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
                        s.tier = v
                            .get("tier")
                            .and_then(Value::as_str)
                            .map(|t| sanitize_terminal_text(t, 24))
                            .filter(|t| !t.is_empty())
                            .unwrap_or_else(|| "Spark".to_owned());
                        s.uptime_s = v
                            .get("uptime_s")
                            .and_then(Value::as_u64)
                            .unwrap_or(s.uptime_s);
                        s.streak_s = v
                            .get("streak_s")
                            .and_then(Value::as_u64)
                            .unwrap_or(s.streak_s);
                        s.ledgers_verified = v
                            .get("ledgers_verified")
                            .and_then(Value::as_u64)
                            .unwrap_or(s.ledgers_verified);
                        s.live_count = v
                            .get("live_nodes")
                            .and_then(Value::as_u64)
                            .unwrap_or(s.live_count);
                        s.total_count = v
                            .get("total_nodes")
                            .and_then(Value::as_u64)
                            .unwrap_or(s.total_count);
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
                let path = format!(
                    "/api/light/leaderboard?window=all&node_id={}",
                    identity.node_id
                );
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
                            s.tier = me
                                .get("tier")
                                .and_then(Value::as_str)
                                .map(|t| sanitize_terminal_text(t, 24))
                                .filter(|t| !t.is_empty())
                                .unwrap_or_else(|| "Spark".to_owned());
                            s.uptime_s = me.get("uptime_s").and_then(Value::as_u64).unwrap_or(0);
                            s.streak_s = me.get("streak_s").and_then(Value::as_u64).unwrap_or(0);
                            s.ledgers_verified = me
                                .get("ledgers_verified")
                                .and_then(Value::as_u64)
                                .unwrap_or(0);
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
                                        .map(|s| sanitize_terminal_text(s, 64))
                                        .unwrap_or_default(),
                                    is_me: e.get("is_me").and_then(Value::as_bool).unwrap_or(false),
                                    callsign: e
                                        .get("callsign")
                                        .and_then(Value::as_str)
                                        .map(|s| sanitize_terminal_text(s, 28))
                                        .filter(|s| !s.is_empty())
                                        .unwrap_or_else(|| "?".to_owned()),
                                    tier: e
                                        .get("tier")
                                        .and_then(Value::as_str)
                                        .map(|s| sanitize_terminal_text(s, 24))
                                        .filter(|s| !s.is_empty())
                                        .unwrap_or_else(|| "Spark".to_owned()),
                                    uptime_s: e
                                        .get("uptime_s")
                                        .and_then(Value::as_u64)
                                        .unwrap_or(0),
                                    streak_s: e
                                        .get("streak_s")
                                        .and_then(Value::as_u64)
                                        .unwrap_or(0),
                                    ledgers_verified: e
                                        .get("ledgers_verified")
                                        .and_then(Value::as_u64)
                                        .unwrap_or(0),
                                    platform: e
                                        .get("platform")
                                        .and_then(Value::as_str)
                                        .map(|s| sanitize_terminal_text(s, 16))
                                        .filter(|s| !s.is_empty())
                                        .unwrap_or_else(|| "web".to_owned()),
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

fn util_bar(frac: f64, width: usize) -> String {
    let f = frac.clamp(0.0, 1.0);
    let filled = ((f * width as f64).round() as usize).min(width);
    let fg = if f >= 0.85 {
        "\x1b[38;2;255;82;64m"
    } else if f >= 0.65 {
        "\x1b[38;2;255;178;62m"
    } else {
        "\x1b[38;2;46;232;152m"
    };
    format!(
        "{fg}{}\x1b[38;2;60;57;53m{}\x1b[0m",
        "█".repeat(filled),
        "░".repeat(width - filled)
    )
}

fn fmt_bytes_iec(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = 1024.0 * 1024.0;
    const GIB: f64 = 1024.0 * 1024.0 * 1024.0;
    const TIB: f64 = 1024.0 * 1024.0 * 1024.0 * 1024.0;
    let b = bytes as f64;
    if bytes >= (1024u64 << 30) {
        format!("{:.2} TiB", b / TIB)
    } else if bytes >= (1u64 << 30) {
        format!("{:.1} GiB", b / GIB)
    } else if bytes >= (1u64 << 20) {
        format!("{:.1} MiB", b / MIB)
    } else if bytes >= 1024 {
        format!("{:.0} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn mini_sparkline(samples: &VecDeque<u64>, width: usize) -> String {
    const TICKS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    if width == 0 {
        return String::new();
    }
    let mut out = String::with_capacity(width * 3);
    let pad = width.saturating_sub(samples.len());
    for _ in 0..pad {
        out.push('·');
    }
    let skip = samples.len().saturating_sub(width);
    for &v in samples.iter().skip(skip) {
        let clamped = v.min(1000);
        let idx = ((clamped * 7 + 500) / 1000).min(7) as usize;
        out.push(TICKS[idx]);
    }
    out
}

#[derive(Debug, Clone, Default)]
struct MachineMetrics {
    host_cpu_pct: f64,
    proc_cpu_pct: f64,
    cpu_cores: usize,
    load_1m: f64,
    rss_bytes: u64,
    mem_used_bytes: u64,
    mem_total_bytes: u64,
    disk_used_bytes: u64,
    disk_total_bytes: u64,
    threads: u64,
    cpu_history_x10: VecDeque<u64>,
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
struct MachineMetricsSampler {
    prev_host_ticks: Option<(u64, u64)>,
    prev_proc_ticks: Option<u64>,
    last_heavy_sample: Option<Instant>,
    cached_disk: (u64, u64),
    #[cfg(target_os = "macos")]
    cached_macos: (f64, f64, u64, u64, u64, f64, u64),
    metrics: MachineMetrics,
}

impl MachineMetricsSampler {
    fn new() -> Self {
        let cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        let mut s = Self {
            prev_host_ticks: None,
            prev_proc_ticks: None,
            last_heavy_sample: None,
            cached_disk: (0, 0),
            #[cfg(target_os = "macos")]
            cached_macos: (0.0, 0.0, 0, 0, 0, 0.0, 1),
            metrics: MachineMetrics {
                cpu_cores: cores,
                cpu_history_x10: VecDeque::with_capacity(20),
                ..MachineMetrics::default()
            },
        };
        s.sample_sync();
        s
    }

    fn sample_sync(&mut self) {
        let now = Instant::now();
        let refresh_heavy = self
            .last_heavy_sample
            .is_none_or(|t| now.duration_since(t) >= Duration::from_secs(10));
        if refresh_heavy {
            self.cached_disk = sample_disk_df_bytes();
            self.last_heavy_sample = Some(now);
        }
        self.metrics.disk_used_bytes = self.cached_disk.0;
        self.metrics.disk_total_bytes = self.cached_disk.1;

        #[cfg(target_os = "linux")]
        {
            if let Ok(stat) = std::fs::read_to_string("/proc/stat") {
                if let Some((busy, total)) = parse_linux_proc_stat_cpu(&stat) {
                    let proc_ticks = std::fs::read_to_string("/proc/self/stat")
                        .ok()
                        .and_then(|s| parse_linux_self_stat(&s));
                    if let Some((_, threads, rss_pages)) = proc_ticks {
                        self.metrics.threads = threads;
                        self.metrics.rss_bytes = rss_pages.saturating_mul(4096);
                    }
                    if let Some((prev_busy, prev_total)) = self.prev_host_ticks {
                        let d_total = total.saturating_sub(prev_total);
                        let d_busy = busy.saturating_sub(prev_busy);
                        if d_total > 0 {
                            self.metrics.host_cpu_pct =
                                ((d_busy as f64 / d_total as f64) * 100.0).clamp(0.0, 100.0);
                            if let (Some((cur_pt, _, _)), Some(prev_pt)) =
                                (proc_ticks, self.prev_proc_ticks)
                            {
                                let d_proc = cur_pt.saturating_sub(prev_pt);
                                self.metrics.proc_cpu_pct =
                                    ((d_proc as f64 / d_total as f64) * 100.0).clamp(0.0, 100.0);
                            }
                        }
                    }
                    self.prev_host_ticks = Some((busy, total));
                    self.prev_proc_ticks = proc_ticks.map(|(pt, _, _)| pt);
                }
            }
            if let Ok(meminfo) = std::fs::read_to_string("/proc/meminfo") {
                if let Some((used, total)) = parse_linux_meminfo_bytes(&meminfo) {
                    self.metrics.mem_used_bytes = used;
                    self.metrics.mem_total_bytes = total;
                }
            }
            if let Ok(loadavg) = std::fs::read_to_string("/proc/loadavg") {
                if let Some(l1) = loadavg
                    .split_whitespace()
                    .next()
                    .and_then(|s| s.parse::<f64>().ok())
                {
                    self.metrics.load_1m = l1;
                }
            }
        }

        #[cfg(target_os = "macos")]
        {
            if refresh_heavy
                || self
                    .last_heavy_sample
                    .is_some_and(|_| self.metrics.mem_total_bytes == 0)
            {
                self.cached_macos = sample_macos_metrics(self.metrics.cpu_cores);
            } else {
                // Lightweight 2s refresh for ps %cpu/rss on macOS
                let (p_cpu, h_cpu, rss, used, tot, l1, thr) =
                    sample_macos_metrics(self.metrics.cpu_cores);
                self.cached_macos = (p_cpu, h_cpu, rss, used, tot, l1, thr);
            }
            let (p_cpu, h_cpu, rss, used, tot, l1, thr) = self.cached_macos;
            self.metrics.proc_cpu_pct = p_cpu;
            self.metrics.host_cpu_pct = h_cpu;
            self.metrics.rss_bytes = rss;
            self.metrics.mem_used_bytes = used;
            self.metrics.mem_total_bytes = tot;
            self.metrics.load_1m = l1;
            self.metrics.threads = thr;
        }

        if self.metrics.cpu_history_x10.len() >= 18 {
            self.metrics.cpu_history_x10.pop_front();
        }
        self.metrics
            .cpu_history_x10
            .push_back((self.metrics.host_cpu_pct * 10.0).round() as u64);
    }
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_proc_stat_cpu(stat: &str) -> Option<(u64, u64)> {
    let line = stat.lines().find(|l| l.starts_with("cpu "))?;
    let vals: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .filter_map(|v| v.parse::<u64>().ok())
        .collect();
    if vals.len() < 4 {
        return None;
    }
    let total: u64 = vals.iter().copied().sum();
    let idle = vals[3].saturating_add(vals.get(4).copied().unwrap_or(0));
    Some((total.saturating_sub(idle), total))
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_self_stat(stat: &str) -> Option<(u64, u64, u64)> {
    let close = stat.rfind(')')?;
    let after = stat.get(close + 1..)?.trim_start();
    let fields: Vec<&str> = after.split_whitespace().collect();
    if fields.len() <= 21 {
        return None;
    }
    let utime = fields[11].parse::<u64>().ok()?;
    let stime = fields[12].parse::<u64>().ok()?;
    let threads = fields[17].parse::<u64>().ok().unwrap_or(1);
    let rss_pages = fields[21].parse::<u64>().ok().unwrap_or(0);
    Some((utime.saturating_add(stime), threads, rss_pages))
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_meminfo_bytes(meminfo: &str) -> Option<(u64, u64)> {
    let mut total_kib = None;
    let mut avail_kib = None;
    let mut free_kib = 0u64;
    let mut buffers_kib = 0u64;
    let mut cached_kib = 0u64;
    for line in meminfo.lines() {
        let mut parts = line.split_whitespace();
        let Some(key) = parts.next() else { continue };
        let Some(val) = parts.next().and_then(|v| v.parse::<u64>().ok()) else {
            continue;
        };
        match key {
            "MemTotal:" => total_kib = Some(val),
            "MemAvailable:" => avail_kib = Some(val),
            "MemFree:" => free_kib = val,
            "Buffers:" => buffers_kib = val,
            "Cached:" => cached_kib = val,
            _ => {}
        }
    }
    let tot = total_kib?;
    if tot == 0 {
        return None;
    }
    let avail = avail_kib.unwrap_or_else(|| free_kib + buffers_kib + cached_kib);
    let used = tot.saturating_sub(avail);
    Some((used.saturating_mul(1024), tot.saturating_mul(1024)))
}

fn parse_df_pk_bytes(df_out: &str) -> Option<(u64, u64)> {
    let line = df_out.lines().nth(1)?;
    let cols: Vec<&str> = line.split_whitespace().collect();
    if cols.len() < 4 {
        return None;
    }
    let total_kib = cols[1].parse::<u64>().ok()?;
    let used_kib = cols[2].parse::<u64>().ok()?;
    if total_kib == 0 {
        return None;
    }
    Some((
        used_kib.saturating_mul(1024),
        total_kib.saturating_mul(1024),
    ))
}

fn sample_disk_df_bytes() -> (u64, u64) {
    #[cfg(unix)]
    {
        std::process::Command::new("df")
            .args(["-Pk", "."])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .and_then(|s| parse_df_pk_bytes(&s))
            .unwrap_or((0, 0))
    }
    #[cfg(not(unix))]
    {
        (0, 0)
    }
}

#[cfg(target_os = "macos")]
fn sample_macos_metrics(cores: usize) -> (f64, f64, u64, u64, u64, f64, u64) {
    use std::process::Command;
    let pid = std::process::id().to_string();
    let (mut proc_cpu, mut rss_bytes) = (0.0f64, 0u64);
    if let Some(out) = Command::new("ps")
        .args(["-o", "%cpu=,rss=", "-p", &pid])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| String::from_utf8(o.stdout).ok())
    {
        let mut it = out.split_whitespace();
        let raw_cpu = it.next().and_then(|s| s.parse::<f64>().ok()).unwrap_or(0.0);
        let rss_kib = it.next().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
        proc_cpu = (raw_cpu / cores.max(1) as f64).clamp(0.0, 100.0);
        rss_bytes = rss_kib.saturating_mul(1024);
    }
    let total_mem = Command::new("sysctl")
        .args(["-n", "hw.memsize"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let load_1m = Command::new("sysctl")
        .args(["-n", "vm.loadavg"])
        .output()
        .ok()
        .and_then(|o| String::from_utf8(o.stdout).ok())
        .and_then(|s| {
            s.trim_matches(|c: char| c == '{' || c == '}' || c.is_whitespace())
                .split_whitespace()
                .next()
                .and_then(|v| v.parse::<f64>().ok())
        })
        .unwrap_or(0.0);
    let host_cpu = ((load_1m / cores.max(1) as f64) * 100.0)
        .max(proc_cpu)
        .clamp(0.0, 100.0);
    let used_mem = if total_mem > 0 {
        Command::new("vm_stat")
            .output()
            .ok()
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|vm| {
                let mut free_pages = 0u64;
                for l in vm.lines() {
                    if l.starts_with("Pages free:") || l.starts_with("Pages speculative:") {
                        if let Some(n) = l
                            .split(':')
                            .nth(1)
                            .and_then(|v| v.trim().trim_end_matches('.').parse::<u64>().ok())
                        {
                            free_pages += n;
                        }
                    }
                }
                total_mem.saturating_sub(free_pages.saturating_mul(4096))
            })
            .unwrap_or(rss_bytes)
    } else {
        0
    };
    (
        proc_cpu, host_cpu, rss_bytes, used_mem, total_mem, load_1m, 1,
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

// ---------------------------------------------------------------------------
// Live 24-bit ANSI Truecolor Themes (Pitwall Emerald / Amber CRT / Synthwave / Paper Pro)
// ---------------------------------------------------------------------------

const RESET: &str = "\x1b[0m";
const BOLD: &str = "\x1b[1m";

/// Resolved ANSI color palette for [`TuiTheme`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ThemePalette {
    pub primary: &'static str,
    pub accent: &'static str,
    pub warn: &'static str,
    pub danger: &'static str,
    pub muted: &'static str,
    pub border: &'static str,
    pub bright: &'static str,
    pub soft: &'static str,
}

impl ThemePalette {
    /// Converts this palette to an [`ArcadeTheme`] so live theme switching applies
    /// seamlessly inside the Node Arcade (`g`).
    #[must_use]
    pub const fn to_arcade_theme(self) -> ArcadeTheme {
        ArcadeTheme {
            primary: self.primary,
            accent: self.accent,
            warn: self.warn,
            danger: self.danger,
            muted: self.muted,
            border: self.border,
            bright: self.bright,
            soft: self.soft,
        }
    }
}

/// Interactive color themes cycled via the `t` hotkey.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TuiTheme {
    #[default]
    PitwallEmerald,
    AmberCrt,
    SynthwaveNeon,
    PaperProMono,
}

impl TuiTheme {
    /// All supported TUI themes in cycle order.
    #[cfg(test)]
    pub const ALL: [Self; 4] = [
        Self::PitwallEmerald,
        Self::AmberCrt,
        Self::SynthwaveNeon,
        Self::PaperProMono,
    ];

    /// Cycles to the next theme.
    #[must_use]
    pub const fn cycle(self) -> Self {
        match self {
            Self::PitwallEmerald => Self::AmberCrt,
            Self::AmberCrt => Self::SynthwaveNeon,
            Self::SynthwaveNeon => Self::PaperProMono,
            Self::PaperProMono => Self::PitwallEmerald,
        }
    }

    /// Human-readable display name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::PitwallEmerald => "Pitwall Emerald",
            Self::AmberCrt => "Amber CRT",
            Self::SynthwaveNeon => "Synthwave Neon",
            Self::PaperProMono => "Paper Pro Mono",
        }
    }

    /// Returns the ANSI truecolor palette for this theme.
    #[must_use]
    pub const fn palette(self) -> ThemePalette {
        match self {
            Self::PitwallEmerald => ThemePalette {
                primary: "\x1b[38;2;46;232;152m", // #2ee898 emerald
                accent: "\x1b[38;2;56;189;248m",  // #38bdf8 sky cyan
                warn: "\x1b[38;2;255;178;62m",    // #ffb23e amber
                danger: "\x1b[38;2;255;82;64m",   // #ff5240 signal red
                muted: "\x1b[38;2;156;148;138m",  // warm slate
                border: "\x1b[38;2;74;70;65m",    // dim divider
                bright: "\x1b[38;2;243;239;230m", // salt ink
                soft: "\x1b[38;2;203;213;225m",   // soft foreground
            },
            Self::AmberCrt => ThemePalette {
                primary: "\x1b[38;2;255;176;0m",  // phosphor amber
                accent: "\x1b[38;2;255;215;64m",  // bright gold
                warn: "\x1b[38;2;255;238;88m",    // CRT yellow
                danger: "\x1b[38;2;255;82;82m",   // CRT crimson
                muted: "\x1b[38;2;168;124;50m",   // dim ochre
                border: "\x1b[38;2;110;76;24m",   // dark ochre border
                bright: "\x1b[38;2;255;243;196m", // warm phosphor white
                soft: "\x1b[38;2;245;208;122m",   // soft amber
            },
            Self::SynthwaveNeon => ThemePalette {
                primary: "\x1b[38;2;244;63;212m", // hot magenta
                accent: "\x1b[38;2;34;211;238m",  // electric cyan
                warn: "\x1b[38;2;250;204;21m",    // neon yellow
                danger: "\x1b[38;2;251;113;133m", // neon rose
                muted: "\x1b[38;2;167;139;250m",  // lavender slate
                border: "\x1b[38;2;109;40;217m",  // violet border
                bright: "\x1b[38;2;248;250;252m", // pure white
                soft: "\x1b[38;2;196;241;249m",   // icy cyan
            },
            Self::PaperProMono => ThemePalette {
                primary: "\x1b[38;2;248;250;252m", // crisp bright white
                accent: "\x1b[38;2;226;232;240m",  // light e-ink gray
                warn: "\x1b[38;2;203;213;225m",    // soft gray
                danger: "\x1b[38;2;255;255;255m",  // pure white contrast
                muted: "\x1b[38;2;148;163;184m",   // dim slate
                border: "\x1b[38;2;100;116;139m",  // slate border
                bright: "\x1b[38;2;255;255;255m",  // pure white
                soft: "\x1b[38;2;203;213;225m",    // soft gray
            },
        }
    }
}

// ---------------------------------------------------------------------------
// Interactive Hotkey State Machine & Overlays
// ---------------------------------------------------------------------------

/// Active full-screen or focused overlay in the light-node TUI.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum TuiOverlay {
    #[default]
    None,
    /// Built-in 4-game Node Arcade (`g`).
    Arcade,
    /// UNL Validators & quorum status overlay (`u`).
    Unl,
    /// Connected XRPL peers & mesh relay overlay (`n`).
    Peers,
    /// Expanded Uptime Leaderboard focus view (`l`).
    Leaderboard,
    /// Unified hotkey legend overlay (`h` / `?`).
    Help,
}

/// Action returned after applying a raw stdin key sequence in dashboard mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAction {
    None,
    Redraw,
    Refresh,
    ToggleRelay,
    Quit,
}

/// Interactive display state for `challenger-light`'s TUI.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TuiViewState {
    pub theme: TuiTheme,
    pub overlay: TuiOverlay,
    pub compact_stats: bool,
    pub paused: bool,
    pub toast: Option<String>,
}

impl TuiViewState {
    /// Applies raw stdin bytes while in dashboard / overlay mode (outside Arcade).
    pub fn apply_key(&mut self, bytes: &[u8]) -> KeyAction {
        if bytes.is_empty() {
            return KeyAction::None;
        }
        // Bare ESC closes the active overlay back to the main dashboard.
        if bytes == [0x1b] {
            if self.overlay != TuiOverlay::None {
                self.overlay = TuiOverlay::None;
                self.toast = None;
                return KeyAction::Redraw;
            }
            return KeyAction::None;
        }
        // Ignore multi-byte escape sequences (arrows, function keys) outside Arcade.
        if bytes[0] == 0x1b {
            return KeyAction::None;
        }

        let mut action = KeyAction::None;
        for &b in bytes {
            match b {
                b'q' | b'Q' | 0x03 => return KeyAction::Quit,
                b'g' | b'G' => {
                    self.overlay = if self.overlay == TuiOverlay::Arcade {
                        TuiOverlay::None
                    } else {
                        TuiOverlay::Arcade
                    };
                    self.toast = None;
                    action = KeyAction::Redraw;
                }
                b't' | b'T' => {
                    self.theme = self.theme.cycle();
                    self.toast = Some(format!("Theme: {}", self.theme.name()));
                    action = KeyAction::Redraw;
                }
                b's' | b'S' => {
                    self.compact_stats = !self.compact_stats;
                    self.toast = Some(if self.compact_stats {
                        "Stats: compact".to_owned()
                    } else {
                        "Stats: expanded".to_owned()
                    });
                    action = KeyAction::Redraw;
                }
                b'u' | b'U' => {
                    self.overlay = if self.overlay == TuiOverlay::Unl {
                        TuiOverlay::None
                    } else {
                        TuiOverlay::Unl
                    };
                    self.toast = None;
                    action = KeyAction::Redraw;
                }
                b'n' | b'N' => {
                    self.overlay = if self.overlay == TuiOverlay::Peers {
                        TuiOverlay::None
                    } else {
                        TuiOverlay::Peers
                    };
                    self.toast = None;
                    action = KeyAction::Redraw;
                }
                b'l' | b'L' => {
                    self.overlay = if self.overlay == TuiOverlay::Leaderboard {
                        TuiOverlay::None
                    } else {
                        TuiOverlay::Leaderboard
                    };
                    self.toast = None;
                    action = KeyAction::Redraw;
                }
                b'p' | b'P' => {
                    self.paused = !self.paused;
                    self.toast = Some(if self.paused {
                        "Paused (press p to resume)".to_owned()
                    } else {
                        "Resumed".to_owned()
                    });
                    action = if self.paused {
                        KeyAction::Redraw
                    } else {
                        KeyAction::Refresh
                    };
                }
                b'r' | b'R' => {
                    action = KeyAction::ToggleRelay;
                }
                b' ' | b'f' | b'F' => {
                    self.toast = Some("Refreshed".to_owned());
                    action = KeyAction::Refresh;
                }
                b'h' | b'H' | b'?' => {
                    self.overlay = if self.overlay == TuiOverlay::Help {
                        TuiOverlay::None
                    } else {
                        TuiOverlay::Help
                    };
                    self.toast = None;
                    action = KeyAction::Redraw;
                }
                _ => {}
            }
        }
        action
    }
}

// ---------------------------------------------------------------------------
// Terminal Size & RAII Raw-Mode / Alt-Screen Guard (zero-dependency `stty`)
// ---------------------------------------------------------------------------

/// Queries `(cols, rows)` via `stty size`, falling back to `COLUMNS`/`LINES` or `(100, 32)`.
#[must_use]
pub fn query_terminal_size() -> (usize, usize) {
    if let Some(output) = run_stty(&["size"]) {
        if let Ok(text) = std::str::from_utf8(&output.stdout) {
            let mut parts = text.split_whitespace();
            if let (Some(rows_s), Some(cols_s)) = (parts.next(), parts.next()) {
                if let (Ok(rows), Ok(cols)) = (rows_s.parse::<usize>(), cols_s.parse::<usize>()) {
                    if cols >= 40 && rows >= 10 {
                        return (cols, rows);
                    }
                }
            }
        }
    }

    let cols = std::env::var("COLUMNS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&c| c >= 40)
        .unwrap_or(100);
    let rows = std::env::var("LINES")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&r| r >= 10)
        .unwrap_or(32);
    (cols, rows)
}

fn run_stty(args: &[&str]) -> Option<std::process::Output> {
    #[cfg(target_os = "macos")]
    {
        let mut cmd = Command::new("stty");
        cmd.arg("-f")
            .arg("/dev/tty")
            .args(args)
            .stderr(Stdio::null());
        if let Ok(out) = cmd.output() {
            if out.status.success() {
                return Some(out);
            }
        }
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let mut cmd = Command::new("stty");
        cmd.arg("-F")
            .arg("/dev/tty")
            .args(args)
            .stderr(Stdio::null());
        if let Ok(out) = cmd.output() {
            if out.status.success() {
                return Some(out);
            }
        }
    }
    Command::new("stty")
        .args(args)
        .stdin(Stdio::inherit())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|o| o.status.success())
}

/// RAII guard that enters alternate screen + non-blocking cbreak mode and
/// unconditionally restores terminal mode, cursor, and primary screen on drop
/// (normal exit, Ctrl-C, or panic).
struct TerminalGuard {
    saved_stty: Option<String>,
    alt_screen_active: bool,
}

impl TerminalGuard {
    fn enter() -> Self {
        let saved_stty = run_stty(&["-g"])
            .and_then(|o| String::from_utf8(o.stdout).ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        // Keep `isig` enabled so Ctrl-C always delivers SIGINT immediately on both
        // macOS and Linux.
        let _ = run_stty(&["-icanon", "-echo", "min", "0", "time", "0"]);

        let mut out = io::stdout().lock();
        let _ = out.write_all(b"\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H");
        let _ = out.flush();

        Self {
            saved_stty,
            alt_screen_active: true,
        }
    }
}

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        if self.alt_screen_active {
            let mut out = io::stdout().lock();
            let _ = out.write_all(b"\x1b[0m\x1b[?25h\x1b[?1049l");
            let _ = out.flush();
            self.alt_screen_active = false;
        }
        if let Some(ref saved) = self.saved_stty {
            let _ = run_stty(&[saved.as_str()]);
        }
    }
}

pub async fn run_tui(
    state: Arc<ClientState>,
    identity: NodeIdentity,
    snap: Arc<RwLock<LeaderboardSnapshot>>,
    leaderboard_enabled: bool,
) {
    let _guard = TerminalGuard::enter();
    let pfp = render_pfp_rows(&identity.node_id);

    let mut view = TuiViewState::default();
    let mut arcade = ArcadeState::new();
    let mut hw_sampler = MachineMetricsSampler::new();
    let mut key_buf = [0u8; 32];

    let mut frame_tick = tokio::time::interval(Duration::from_millis(50));
    frame_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let mut last_dashboard_render = Instant::now() - Duration::from_secs(1);
    let mut last_hw_sample = Instant::now();
    let mut need_redraw = true;

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                break;
            }
            _ = frame_tick.tick() => {
                // 1. Poll non-blocking keyboard input (`stty min 0 time 0`).
                let mut quit = false;
                if let Ok(n) = io::stdin().read(&mut key_buf) {
                    if n > 0 {
                        let slice = &key_buf[..n];
                        if view.overlay == TuiOverlay::Arcade {
                            if slice.contains(&0x03) {
                                quit = true;
                            } else if let Some(key) = parse_key(slice) {
                                if arcade.handle_key(key) {
                                    view.overlay = TuiOverlay::None;
                                    view.toast = None;
                                }
                                need_redraw = true;
                            } else if slice.len() == 1 && matches!(slice[0], b't' | b'T') {
                                view.theme = view.theme.cycle();
                                need_redraw = true;
                            }
                        } else {
                            match view.apply_key(slice) {
                                KeyAction::Quit => quit = true,
                                KeyAction::Redraw => {
                                    need_redraw = true;
                                }
                                KeyAction::Refresh => {
                                    hw_sampler.sample_sync();
                                    last_hw_sample = Instant::now();
                                    need_redraw = true;
                                }
                                KeyAction::ToggleRelay => {
                                    match state.mesh_controller.toggle(Arc::clone(&state)).await {
                                        Ok(true) => {
                                            let addr = state.mesh_metrics.listen_addr();
                                            view.toast =
                                                Some(format!("Mesh Relay STARTED on {addr}"));
                                        }
                                        Ok(false) => {
                                            view.toast = Some("Mesh Relay STOPPED".to_owned());
                                        }
                                        Err(e) => {
                                            view.toast = Some(format!("Relay bind error: {e}"));
                                        }
                                    }
                                    need_redraw = true;
                                }
                                KeyAction::None => {}
                            }
                        }
                    }
                }
                if quit {
                    break;
                }

                // 2. Sample host hardware every 1s.
                if last_hw_sample.elapsed() >= Duration::from_secs(1) {
                    hw_sampler.sample_sync();
                    last_hw_sample = Instant::now();
                }

                // 3. Render either the 50ms Node Arcade or the 500ms dashboard/overlay.
                if view.overlay == TuiOverlay::Arcade {
                    arcade.tick(Instant::now());
                    render_arcade_frame(&state, &snap, &view, &arcade).await;
                    need_redraw = false;
                } else {
                    let due = !view.paused
                        && last_dashboard_render.elapsed() >= Duration::from_millis(500);
                    if need_redraw || due {
                        render_frame(
                            &state,
                            &identity,
                            &pfp,
                            &snap,
                            leaderboard_enabled,
                            &hw_sampler.metrics,
                            &view,
                        )
                        .await;
                        last_dashboard_render = Instant::now();
                        need_redraw = false;
                    }
                }
            }
        }
    }
}

async fn render_arcade_frame(
    state: &ClientState,
    snap: &RwLock<LeaderboardSnapshot>,
    view: &TuiViewState,
    arcade: &ArcadeState,
) {
    let peers = state.overlay.peers().await.len();
    let (unl_count, quorum_req, tip_seq) = {
        let v = state.verifier.read().await;
        (
            v.unl_count(),
            v.quorum_required(),
            v.latest_quorum_header().map(|h| u64::from(h.ledger_seq)),
        )
    };
    let rank = snap.read().await.rank;

    let quorum_text = if unl_count > 0 {
        format!("{quorum_req}/{unl_count} UNL")
    } else {
        "SYNCING UNL".to_owned()
    };
    let mut extra_parts = Vec::new();
    if let Some(r) = rank {
        extra_parts.push(format!("rank #{r}"));
    }
    if state.mesh_metrics.is_serving() {
        extra_parts.push(format!(
            "MESH: SERVING ({})",
            state.mesh_metrics.active_clients.load(Ordering::Relaxed)
        ));
    }
    extra_parts.push(view.theme.name().to_owned());

    let hud = NodeHud {
        label: "CHALLENGER LIGHT".to_owned(),
        ledger_seq: tip_seq,
        quorum_text,
        peers,
        extra: extra_parts.join(" | "),
    };
    let (cols, rows) = query_terminal_size();
    let arcade_theme = view.theme.palette().to_arcade_theme();
    let frame = arcade.render(&hud, &arcade_theme, cols, rows);

    let mut out = io::stdout().lock();
    let _ = out.write_all(frame.as_bytes());
    let _ = out.flush();
}

fn format_mesh_relay_card(
    pal: &ThemePalette,
    snap: &crate::mesh_relay::MeshRelaySnapshot,
) -> String {
    let c_ink = pal.bright;
    let c_mut = pal.muted;
    let c_ok = pal.primary;
    let c_warn = pal.warn;
    let c_acc = pal.accent;
    let r = RESET;

    if !snap.serving {
        return format!(
            " {c_ink}{BOLD}MESH RELAY{r}  {c_mut}○ OFF — press {c_acc}[r]{r}{c_mut} to run relay on {c_ink}{}{r}{c_mut} & share bandwidth{r}\n",
            snap.listen_addr
        );
    }

    let err_col = if snap.rpc_errors > 0 { c_warn } else { c_ink };
    let mut out = format!(
        " {c_ink}{BOLD}MESH RELAY{r}  {c_ok}{BOLD}● SERVING{r} {c_ink}{}{r}  {c_mut}clients{r} {c_ok}{}{r}/{} · {c_mut}rpcs{r} {c_ink}{}{r} · {c_mut}errs{r} {err_col}{}{r} · {c_mut}p50{r} {c_ink}{}ms{r} / {c_mut}p95{r} {c_ink}{}ms{r} · {c_mut}proofs{r} {c_ink}{}{r}  {c_acc}[r]{r} {c_mut}stop{r}\n",
        snap.listen_addr,
        snap.clients,
        snap.max_clients,
        fmt_num(snap.rpc_total),
        fmt_num(snap.rpc_errors),
        snap.p50_ms,
        snap.p95_ms,
        fmt_num(snap.proofs_served),
    );
    if let Some(ref url) = snap.public_url {
        let hb_badge = match (snap.last_reg_ok, snap.last_reg_secs_ago) {
            (Some(true), Some(secs)) => format!("{c_ok}● heartbeat ok {secs}s ago{r}"),
            (Some(false), Some(secs)) => format!("{c_warn}● heartbeat err {secs}s ago{r}"),
            _ => format!("{c_warn}○ heartbeat pending{r}"),
        };
        out.push_str(&format!(
            "             {c_mut}PUBLIC:{r} {c_ink}{url}{r}  {hb_badge}\n"
        ));
    }
    out
}

fn format_footer_line(
    pal: &ThemePalette,
    view: &TuiViewState,
    mesh_serving: bool,
    mesh_clients: usize,
) -> String {
    let mut footer = format!(
        " {}g{} Arcade · {}r{} Relay · {}t{} Theme · {}s{} Stats · {}u{} UNL · {}n{} Peers · {}l{} Board · {}p{} Pause · {}?{} Help · {}q{} Quit",
        pal.accent, pal.muted,
        pal.accent, pal.muted,
        pal.accent, pal.muted,
        pal.accent, pal.muted,
        pal.accent, pal.muted,
        pal.accent, pal.muted,
        pal.accent, pal.muted,
        pal.accent, pal.muted,
        pal.accent, pal.muted,
        pal.accent, pal.muted,
    );
    if mesh_serving {
        footer.push_str(&format!(
            "  {}│{} {}{BOLD}MESH: SERVING{RESET} {}({} ws){RESET}",
            pal.border, RESET, pal.primary, pal.muted, mesh_clients
        ));
    }
    if view.paused {
        footer.push_str(&format!(
            "  {}│{} {}{BOLD}PAUSED{RESET}",
            pal.border, RESET, pal.warn
        ));
    }
    if let Some(ref toast) = view.toast {
        footer.push_str(&format!(
            "  {}│{} {}{toast}{RESET}",
            pal.border, RESET, pal.accent
        ));
    }
    footer.push_str(RESET);
    footer
}

async fn render_frame(
    state: &ClientState,
    identity: &NodeIdentity,
    pfp: &[String],
    snap: &RwLock<LeaderboardSnapshot>,
    leaderboard_enabled: bool,
    hw: &MachineMetrics,
    view: &TuiViewState,
) {
    let pal = view.theme.palette();
    let peer_list = state.overlay.peers().await;
    let peers = peer_list.len();
    let (unl_count, quorum_req, sigs, props, round, tip_seq, tip_hash, acct_hash, recent_count) = {
        let v = state.verifier.read().await;
        let tip = v.latest_quorum_header().cloned();
        (
            v.unl_count(),
            v.quorum_required(),
            v.total_verified_sigs(),
            v.total_verified_proposals(),
            v.latest_proposal_round().map(|p| p.propose_seq),
            tip.as_ref().map(|h| h.ledger_seq).unwrap_or(0),
            tip.as_ref()
                .map(|h| hex::encode(h.hash)[..14].to_owned())
                .unwrap_or_else(|| "waiting…".to_owned()),
            tip.as_ref()
                .map(|h| hex::encode(h.account_hash)[..14].to_owned())
                .unwrap_or_else(|| "—".to_owned()),
            v.recent_quorum_headers(256).len(),
        )
    };
    let rpc_reqs = state.rpc_requests.load(Ordering::Relaxed);
    let session_up = state.started_at.elapsed().as_secs();
    let lb = snap.read().await.clone();
    let mesh_snap = state.mesh_metrics.snapshot();
    let mesh_serving = mesh_snap.serving;
    let mesh_clients = mesh_snap.clients;

    let (tier_name, tier_prog, next_tier) = next_tier_progress(lb.uptime_s.max(session_up));
    let rank_str = lb
        .rank
        .map(|r| format!("#{r}"))
        .unwrap_or_else(|| "—".to_owned());
    let live_dot = if tip_seq > 0 {
        format!("{}● LIVE{RESET}", pal.primary)
    } else {
        format!("{}● SYNCING{RESET}", pal.warn)
    };

    let c_ink = pal.bright;
    let c_mut = pal.muted;
    let c_ok = pal.primary;
    let c_warn = pal.warn;
    let c_acc = pal.accent;
    let c_dim = pal.border;
    let r = RESET;

    let mut f = String::with_capacity(4096);
    // Home only: each line overwrites the previous frame in place (no full-screen clear = no flicker).
    f.push_str("\x1b[H");

    // Header
    let mesh_hdr = if mesh_serving {
        format!(" {c_dim}│{r} {c_ok}{BOLD}MESH: SERVING{r}")
    } else {
        String::new()
    };
    f.push_str(&format!(
        "{c_ink}{BOLD} CHALLENGER LIGHT {r} {c_dim}│{r} {c_ok}ZERO-TRUST XRPL{r} {c_dim}│{r} {c_warn}{}{r} {c_dim}│{r} {live_dot}{mesh_hdr} {c_dim}│{r} {c_mut}RPC http://{}{r}\n",
        state.config.network.as_str().to_ascii_uppercase(),
        state.config.rpc_listen
    ));
    f.push_str(&format!("{c_dim}{}{r}\n", "─".repeat(94)));

    match view.overlay {
        TuiOverlay::Unl => {
            f.push_str(&format!(
                " {c_ink}{BOLD}UNL VALIDATORS & QUORUM OVERLAY{r}  {c_mut}(press Esc or u to return){r}\n\n"
            ));
            let quorum_bar = if unl_count > 0 {
                bar(if tip_seq > 0 { 1.0 } else { 0.25 }, 28)
            } else {
                bar(0.0, 28)
            };
            f.push_str(&format!(
                " {c_mut}UNL STATUS:{r}      {}\n",
                if unl_count > 0 {
                    format!("{c_ok}{BOLD}VERIFIED & CACHED{r} ({unl_count} trusted validators)")
                } else {
                    format!("{c_warn}FETCHING SIGNED UNL…{r}")
                }
            ));
            f.push_str(&format!(
                " {c_mut}QUORUM BAR:{r}      [{quorum_bar}] {c_ink}{quorum_req}/{unl_count}{r} required (80%)\n"
            ));
            f.push_str(&format!(
                " {c_mut}VERIFIED TIP:{r}    {c_ok}{BOLD}#{}{r}  {c_mut}hash:{r} {c_ink}{tip_hash}{r}  {c_mut}state:{r} {c_ink}{acct_hash}{r}\n",
                fmt_num(u64::from(tip_seq))
            ));
            f.push_str(&format!(
                " {c_mut}VERIFIED SIGS:{r}   {c_ink}{}{r} VAL\\0   {c_mut}PROPOSALS:{r} {c_ink}{}{r} PRP\\0\n",
                fmt_num(sigs),
                fmt_num(props)
            ));
            f.push_str(&format!(
                " {c_mut}CONSENSUS ROUND:{r} {c_acc}{}{r}   {c_mut}RECENT HEADERS CACHED:{r} {c_ink}{recent_count}{r}\n",
                round
                    .map(|seq| format!("#{}", fmt_num(u64::from(seq))))
                    .unwrap_or_else(|| "—".to_owned())
            ));
            f.push_str(&format!(
                " {c_mut}UNL SOURCE:{r}      {c_ink}{}{r}\n",
                state.config.unl_url
            ));
            f.push_str(&format!(
                " {c_mut}PUBLISHER KEY:{r}   {c_mut}{}{r}\n\n",
                &state.config.publisher_key[..state.config.publisher_key.len().min(48)]
            ));
        }
        TuiOverlay::Peers => {
            f.push_str(&format!(
                " {c_ink}{BOLD}PEERS & MESH NETWORK OVERLAY{r}  {c_mut}(press Esc or n to return){r}\n\n"
            ));
            f.push_str(&format!(
                " {c_mut}CONNECTED XRPL HUBS:{r} {c_ok}{BOLD}{peers}{r}/{}\n",
                state.config.max_peers
            ));
            if peer_list.is_empty() {
                f.push_str(&format!("   {c_warn}Dialing XRPL hubs…{r}\n"));
            } else {
                f.push_str(&format!(
                    "   {c_mut}{:<8} {:<24} {:<10} {:<30}{r}\n",
                    "PEER ID", "ADDRESS", "TLS", "USER-AGENT"
                ));
                for p in &peer_list {
                    let tls_label = if p.tls {
                        p.tls_version.as_deref().unwrap_or("TLS")
                    } else {
                        "PLAIN"
                    };
                    let ua = sanitize_terminal_text(p.user_agent.as_deref().unwrap_or("—"), 30);
                    f.push_str(&format!(
                        "   {c_acc}{:<8}{r} {c_ink}{:<24}{r} {c_ok}{:<10}{r} {c_mut}{:<30}{r}\n",
                        p.id,
                        p.addr.to_string(),
                        tls_label,
                        ua
                    ));
                }
            }
            f.push('\n');
            f.push_str(&format!(" {c_ink}{BOLD}MESH RELAY PERFORMANCE{r}\n"));
            if mesh_snap.serving {
                let hb_str = if mesh_snap.public_url.is_none() {
                    format!("{c_mut}disabled (local only){r}")
                } else {
                    match (mesh_snap.last_reg_ok, mesh_snap.last_reg_secs_ago) {
                        (Some(true), Some(secs)) => format!("{c_ok}registered ({secs}s ago){r}"),
                        (Some(false), Some(secs)) => format!("{c_warn}failed ({secs}s ago){r}"),
                        _ => format!("{c_warn}pending{r}"),
                    }
                };
                f.push_str(&format!(
                    "   {c_mut}STATE:{r}         {c_ok}{BOLD}● SERVING{r} on {c_ink}{}{r}  {c_acc}[r]{r} {c_mut}stop{r}\n",
                    mesh_snap.listen_addr
                ));
                f.push_str(&format!(
                    "   {c_mut}PUBLIC URL:{r}    {c_ink}{}{r}  {c_mut}REGION:{r} {c_acc}{}{r}\n",
                    mesh_snap
                        .public_url
                        .as_deref()
                        .unwrap_or("(local / unregistered)"),
                    mesh_snap.region.as_deref().unwrap_or("auto")
                ));
                f.push_str(&format!(
                    "   {c_mut}WS CLIENTS:{r}    {c_ok}{}{r}/{}  {c_mut}PROOFS SERVED:{r} {c_ink}{}{r}\n",
                    mesh_snap.clients,
                    mesh_snap.max_clients,
                    fmt_num(mesh_snap.proofs_served)
                ));
                f.push_str(&format!(
                    "   {c_mut}RPC TELEMETRY:{r} {c_ink}{}{r} total · {c_warn}{}{r} errors · {c_mut}p50{r} {c_ink}{}ms{r} / {c_mut}p95{r} {c_ink}{}ms{r}\n",
                    fmt_num(mesh_snap.rpc_total),
                    fmt_num(mesh_snap.rpc_errors),
                    mesh_snap.p50_ms,
                    mesh_snap.p95_ms
                ));
                f.push_str(&format!("   {c_mut}HEARTBEAT:{r}     {hb_str}\n\n"));
            } else {
                f.push_str(&format!(
                    "   {c_mut}○ OFF — press {c_acc}[r]{r}{c_mut} to start relay on {c_ink}{}{r}{c_mut} & share bandwidth (or pass {c_acc}--join-mesh{r}{c_mut}).{r}\n\n",
                    mesh_snap.listen_addr
                ));
            }
        }
        TuiOverlay::Leaderboard => {
            f.push_str(&format!(
                " {c_ink}{BOLD}UPTIME LEADERBOARD FOCUS{r}  {c_ok}{} live{r} {c_dim}·{r} {c_mut}{} nodes · {} ledgers verified · (Esc/l return){r}\n\n",
                fmt_num(lb.live_count),
                fmt_num(lb.total_count),
                fmt_num(lb.total_ledgers_verified)
            ));
            f.push_str(&format!(
                " {c_mut}YOUR NODE:{r} {c_ok}{BOLD}{}{r}  {c_mut}RANK:{r} {c_warn}{rank_str}{r}  {c_mut}TIER:{r} {c_acc}{tier_name}{r}  {c_mut}UPTIME:{r} {c_ink}{}{r}  {c_mut}STREAK:{r} {c_ink}{}{r}\n\n",
                identity.callsign,
                fmt_dur(lb.uptime_s.max(session_up)),
                fmt_dur(lb.streak_s.max(session_up))
            ));
            render_leaderboard_table(&mut f, &lb, identity, &pal);
            f.push('\n');
        }
        TuiOverlay::Help => {
            f.push_str(&format!(
                " {c_ink}{BOLD}UNIFIED HOTKEY LEGEND{r}  {c_mut}(press Esc, h, or ? to close){r}\n\n"
            ));
            let rows = [
                ("g / G", "Toggle Node Arcade (Snake, Tetris, Breakout, Sybil Invaders)"),
                ("r / R", "Start / Stop built-in Mesh Relay server"),
                ("t / T", "Cycle 4 truecolor themes (Pitwall Emerald, Amber CRT, Synthwave Neon, Paper Pro Mono)"),
                ("s / S", "Toggle compact / expanded node stats view"),
                ("u / U", "Toggle UNL Validators & 80% quorum overlay"),
                ("n / N", "Toggle Peers / Network & Mesh Relay overlay"),
                ("l / L", "Toggle Uptime Leaderboard focus view"),
                ("p / P", "Pause / Resume live UI refresh"),
                ("Space / f", "Force immediate UI refresh"),
                ("h / ?", "Toggle this Help overlay"),
                ("Esc", "Close active overlay and return to main dashboard"),
                ("q / Ctrl-C", "Clean quit (restores terminal state)"),
            ];
            for (k, desc) in rows {
                f.push_str(&format!("   {c_acc}{BOLD}{:<12}{r} {c_ink}{desc}{r}\n", k));
            }
            f.push_str(&format!(
                "\n {c_mut}Active theme: {c_ok}{}{r}  {c_dim}│{r}  {c_mut}Docs: https://light.lukejudges.com{r}\n\n",
                view.theme.name()
            ));
        }
        TuiOverlay::None | TuiOverlay::Arcade => {
            // Identity + Verification Grid (5 lines matching the 5x5 PFP!)
            let tip_display = if tip_seq > 0 {
                format!("{c_ok}{BOLD}#{}{r}", fmt_num(u64::from(tip_seq)))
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
                " {}   {c_ink}{BOLD}{:<22}{r} {c_warn}[{}]{r}   {c_dim}│{r} {c_mut}VERIFIED TIP:{r} {}\n",
                pfp[0], identity.callsign, tier_name, tip_display
            ));
            f.push_str(&format!(
                " {}   {c_mut}RANK:{r} {c_ok}{BOLD}{:<8}{r} {c_mut}UPTIME:{r} {c_ink}{:<10}{r}  {c_dim}│{r} {c_mut}HASH:{r} {c_ink}{tip_hash}{r}  {c_mut}STATE:{r} {c_ink}{acct_hash}{r}\n",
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
                " {}   {c_mut}ID:{r} {c_dim}{}{r}  {c_mut}BOARD:{r} {:<10}  {c_dim}│{r} {c_mut}HUBS:{r} {c_ok}{:<4}{r} {c_mut}RPC CALLS:{r} {c_ink}{:<8}{r} {c_mut}SESSION:{r} {c_ink}{}{r}\n",
                pfp[4],
                &identity.node_id[..8],
                if leaderboard_enabled { format!("{c_ok}ON{r}") } else { format!("{c_mut}OFF{r}") },
                peers,
                fmt_num(rpc_reqs),
                fmt_dur(session_up)
            ));

            // Machine & Node Hardware Utilization strip (compact vs expanded via `s`)
            f.push_str(&format!("{c_dim}{}{r}\n", "─".repeat(94)));
            let cpu_bar = util_bar(hw.host_cpu_pct / 100.0, 14);
            let cpu_spark = mini_sparkline(&hw.cpu_history_x10, 12);
            let mem_frac = if hw.mem_total_bytes > 0 {
                hw.mem_used_bytes as f64 / hw.mem_total_bytes as f64
            } else {
                0.0
            };
            let mem_bar = util_bar(mem_frac, 14);
            let node_mem_pct = if hw.mem_total_bytes > 0 {
                (hw.rss_bytes as f64 / hw.mem_total_bytes as f64) * 100.0
            } else {
                0.0
            };
            let disk_frac = if hw.disk_total_bytes > 0 {
                hw.disk_used_bytes as f64 / hw.disk_total_bytes as f64
            } else {
                0.0
            };
            let disk_bar = util_bar(disk_frac, 14);

            if view.compact_stats {
                f.push_str(&format!(
                    " {c_ink}{BOLD}STATS (COMPACT){r}  {c_mut}CPU:{r} {c_ink}{:>4.1}%{r} ({c_ok}{:>4.1}%{r} node)  {c_mut}RSS:{r} {c_ok}{}{r}  {c_mut}LOAD:{r} {c_ink}{:.2}{r}  {c_mut}THREADS:{r} {c_ink}{}{r}\n",
                    hw.host_cpu_pct,
                    hw.proc_cpu_pct,
                    fmt_bytes_iec(hw.rss_bytes),
                    hw.load_1m,
                    hw.threads.max(1)
                ));
            } else {
                f.push_str(&format!(
                    " {c_ink}{BOLD}MACHINE UTILIZATION{r}  {c_mut}{} cores · load {:.2} · node RSS {c_ok}{}{r} {c_mut}({:.2}% of RAM){r}\n",
                    hw.cpu_cores,
                    hw.load_1m,
                    fmt_bytes_iec(hw.rss_bytes),
                    node_mem_pct
                ));
                f.push_str(&format!(
                    " {c_mut}CPU {r} [{cpu_bar}] {c_ink}{:>5.1}%{r} {c_mut}host ·{r} {c_ok}{:>4.1}%{r} {c_mut}node{r}   {c_ok}{cpu_spark}{r}   {c_dim}│{r} {c_mut}THREADS:{r} {c_ink}{}{r}\n",
                    hw.host_cpu_pct,
                    hw.proc_cpu_pct,
                    hw.threads.max(1)
                ));
                if hw.mem_total_bytes > 0 {
                    let disk_summary = if hw.disk_total_bytes > 0 {
                        format!(
                            "[{disk_bar}] {c_ink}{:>4.0}%{r} {c_mut}({}/{}){r}",
                            disk_frac * 100.0,
                            fmt_bytes_iec(hw.disk_used_bytes),
                            fmt_bytes_iec(hw.disk_total_bytes)
                        )
                    } else {
                        format!("{c_ok}0 B chain DB (stateless){r}")
                    };
                    f.push_str(&format!(
                        " {c_mut}RAM {r} [{mem_bar}] {c_ink}{:>5.1}%{r} {c_mut}({}/{}){r} {c_dim}│{r} {c_mut}DISK:{r} {disk_summary}\n",
                        mem_frac * 100.0,
                        fmt_bytes_iec(hw.mem_used_bytes),
                        fmt_bytes_iec(hw.mem_total_bytes)
                    ));
                }
            }

            // Live Mesh Relay Performance card
            f.push_str(&format!("{c_dim}{}{r}\n", "─".repeat(94)));
            f.push_str(&format_mesh_relay_card(&pal, &mesh_snap));

            // Leaderboard section
            f.push_str(&format!("{c_dim}{}{r}\n", "─".repeat(94)));
            f.push_str(&format!(
                " {c_ink}{BOLD}UPTIME LEADERBOARD{r}  {c_ok}{} live{r} {c_dim}·{r} {c_mut}{} nodes · {} ledgers verified{r}\n",
                fmt_num(lb.live_count),
                fmt_num(lb.total_count),
                fmt_num(lb.total_ledgers_verified)
            ));
            render_leaderboard_table(&mut f, &lb, identity, &pal);
        }
    }

    f.push_str(&format!("{c_dim}{}{r}\n", "─".repeat(94)));
    f.push_str(&format!(
        "{}\n",
        format_footer_line(&pal, view, mesh_serving, mesh_clients)
    ));

    // Clear the tail of every line, then anything below the last line, and wrap the
    // whole frame in DEC synchronized output (mode 2026) so terminals paint it atomically.
    let f = format!(
        "\x1b[?2026h{}\x1b[J\x1b[?2026l",
        f.replace('\n', "\x1b[K\n")
    );
    let mut out = io::stdout().lock();
    let _ = out.write_all(f.as_bytes());
    let _ = out.flush();
}

fn render_leaderboard_table(
    f: &mut String,
    lb: &LeaderboardSnapshot,
    identity: &NodeIdentity,
    pal: &ThemePalette,
) {
    let c_ink = pal.bright;
    let c_mut = pal.muted;
    let c_ok = pal.primary;
    let c_warn = pal.warn;
    let c_dim = pal.border;
    let r = RESET;

    f.push_str(&format!(
        " {c_mut}{:<4} {:<24} {:<11} {:>9} {:>9} {:>10}  {:<10}{r}\n",
        "#", "NODE", "TIER", "UPTIME", "STREAK", "LEDGERS", "PLATFORM"
    ));

    if lb.entries.is_empty() {
        if let Some(err) = lb.last_error.as_deref() {
            let safe_err = sanitize_terminal_text(err, 120);
            f.push_str(&format!(
                " {c_warn}Leaderboard sync retrying ({safe_err})…{r}\n"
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
            let safe_callsign = {
                let s = sanitize_terminal_text(&e.callsign, 28);
                if s.is_empty() {
                    "?".to_owned()
                } else {
                    s
                }
            };
            let safe_tier = {
                let s = sanitize_terminal_text(&e.tier, 24);
                if s.is_empty() {
                    "Spark".to_owned()
                } else {
                    s
                }
            };
            let safe_platform = {
                let s = sanitize_terminal_text(&e.platform, 16);
                if s.is_empty() {
                    "web".to_owned()
                } else {
                    s
                }
            };
            let label = if is_me {
                format!("{safe_callsign} (YOU)")
            } else {
                safe_callsign
            };
            f.push_str(&format!(
                " {r_col}#{:<3}{r} {dot} {name_col}{:<22}{r} {c_warn}{:<11}{r} {c_ink}{:>9}{r} {c_mut}{:>9}{r} {c_ink}{:>10}{r}  {c_mut}{:<10}{r}\n",
                e.rank,
                label.chars().take(22).collect::<String>(),
                safe_tier,
                fmt_dur(e.uptime_s),
                fmt_dur(e.streak_s),
                fmt_num(e.ledgers_verified),
                safe_platform
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_proc_stat_and_meminfo_and_df() {
        let stat = "cpu  1200 40 360 8000 400 0 0 0 0 0\ncpu0 600 20 180 4000 200 0 0 0 0 0\n";
        let (busy, total) = parse_linux_proc_stat_cpu(stat).unwrap();
        assert_eq!(total, 10_000);
        assert_eq!(busy, 1_600);

        let self_stat = "4242 (challenger (lt)) S 1 4242 4242 0 -1 4194304 100 0 0 0 150 50 0 0 20 0 12 0 999 104857600 4096 18446744073709551615";
        let (pticks, threads, rss_pages) = parse_linux_self_stat(self_stat).unwrap();
        assert_eq!(pticks, 200);
        assert_eq!(threads, 12);
        assert_eq!(rss_pages, 4096);

        let meminfo = "MemTotal:       32768000 kB\nMemFree:         4096000 kB\nMemAvailable:   16384000 kB\n";
        let (used, tot) = parse_linux_meminfo_bytes(meminfo).unwrap();
        assert_eq!(tot, 32_768_000 * 1024);
        assert_eq!(used, 16_384_000 * 1024);

        let df = "Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 104857600 41943040 62914560 40% /\n";
        let (du, dt) = parse_df_pk_bytes(df).unwrap();
        assert_eq!(du, 41_943_040 * 1024);
        assert_eq!(dt, 104_857_600 * 1024);
    }

    #[test]
    fn theme_cycles_through_all_four_themes_and_maps_to_arcade() {
        let mut theme = TuiTheme::default();
        assert_eq!(theme, TuiTheme::PitwallEmerald);
        assert_eq!(theme.name(), "Pitwall Emerald");

        theme = theme.cycle();
        assert_eq!(theme, TuiTheme::AmberCrt);
        assert_eq!(theme.name(), "Amber CRT");

        theme = theme.cycle();
        assert_eq!(theme, TuiTheme::SynthwaveNeon);
        assert_eq!(theme.name(), "Synthwave Neon");

        theme = theme.cycle();
        assert_eq!(theme, TuiTheme::PaperProMono);
        assert_eq!(theme.name(), "Paper Pro Mono");

        theme = theme.cycle();
        assert_eq!(theme, TuiTheme::PitwallEmerald);

        for t in TuiTheme::ALL {
            let pal = t.palette();
            let arcade = pal.to_arcade_theme();
            assert_eq!(arcade.primary, pal.primary);
            assert_eq!(arcade.accent, pal.accent);
            assert_eq!(arcade.border, pal.border);
        }
    }

    #[test]
    fn hotkey_state_transitions_and_overlays() {
        let mut v = TuiViewState::default();
        assert_eq!(v.overlay, TuiOverlay::None);
        assert!(!v.compact_stats);
        assert!(!v.paused);

        // Toggle Arcade (`g` / `G`)
        assert_eq!(v.apply_key(b"g"), KeyAction::Redraw);
        assert_eq!(v.overlay, TuiOverlay::Arcade);
        assert_eq!(v.apply_key(&[0x1b]), KeyAction::Redraw);
        assert_eq!(v.overlay, TuiOverlay::None);

        // Cycle theme (`t`)
        assert_eq!(v.apply_key(b"t"), KeyAction::Redraw);
        assert_eq!(v.theme, TuiTheme::AmberCrt);
        assert_eq!(v.toast.as_deref(), Some("Theme: Amber CRT"));

        // Toggle compact stats (`s`)
        assert_eq!(v.apply_key(b"s"), KeyAction::Redraw);
        assert!(v.compact_stats);
        assert_eq!(v.apply_key(b"S"), KeyAction::Redraw);
        assert!(!v.compact_stats);

        // Overlays: UNL (`u`), Peers (`n`), Leaderboard (`l`), Help (`h` / `?`)
        assert_eq!(v.apply_key(b"u"), KeyAction::Redraw);
        assert_eq!(v.overlay, TuiOverlay::Unl);
        assert_eq!(v.apply_key(b"n"), KeyAction::Redraw);
        assert_eq!(v.overlay, TuiOverlay::Peers);
        assert_eq!(v.apply_key(b"l"), KeyAction::Redraw);
        assert_eq!(v.overlay, TuiOverlay::Leaderboard);
        assert_eq!(v.apply_key(b"?"), KeyAction::Redraw);
        assert_eq!(v.overlay, TuiOverlay::Help);
        assert_eq!(v.apply_key(b"h"), KeyAction::Redraw);
        assert_eq!(v.overlay, TuiOverlay::None);

        // Pause / resume (`p`), toggle relay (`r` / `R`), and force refresh (`Space` / `f`)
        assert_eq!(v.apply_key(b"p"), KeyAction::Redraw);
        assert!(v.paused);
        assert_eq!(v.apply_key(b"P"), KeyAction::Refresh);
        assert!(!v.paused);
        assert_eq!(v.apply_key(b"r"), KeyAction::ToggleRelay);
        assert_eq!(v.apply_key(b"R"), KeyAction::ToggleRelay);
        assert_eq!(v.apply_key(b" "), KeyAction::Refresh);
        assert_eq!(v.apply_key(b"f"), KeyAction::Refresh);
        assert_eq!(v.apply_key(b"F"), KeyAction::Refresh);

        // Quit (`q` and Ctrl-C)
        assert_eq!(v.apply_key(b"q"), KeyAction::Quit);
        assert_eq!(v.apply_key(&[0x03]), KeyAction::Quit);
    }

    #[test]
    fn footer_includes_unified_hotkeys_and_mesh_serving_badge() {
        let v = TuiViewState::default();
        let pal = v.theme.palette();

        let plain = format_footer_line(&pal, &v, false, 0);
        assert!(plain.contains("Arcade"));
        assert!(plain.contains("Relay"));
        assert!(plain.contains("Theme"));
        assert!(plain.contains("Stats"));
        assert!(plain.contains("UNL"));
        assert!(plain.contains("Peers"));
        assert!(plain.contains("Board"));
        assert!(plain.contains("Pause"));
        assert!(plain.contains("Help"));
        assert!(plain.contains("Quit"));
        assert!(!plain.contains("MESH: SERVING"));

        let mesh = format_footer_line(&pal, &v, true, 12);
        assert!(mesh.contains("MESH: SERVING"));
        assert!(mesh.contains("(12 ws)"));
    }

    #[test]
    fn mesh_relay_card_renders_off_and_serving_states() {
        let pal = TuiTheme::default().palette();
        let listen_addr: std::net::SocketAddr = "0.0.0.0:8080".parse().unwrap();

        let off_snap = crate::mesh_relay::MeshRelaySnapshot {
            serving: false,
            listen_addr,
            public_url: None,
            region: None,
            clients: 0,
            max_clients: 1000,
            rpc_total: 0,
            rpc_errors: 0,
            proofs_served: 0,
            p50_ms: 0,
            p95_ms: 0,
            last_reg_ok: None,
            last_reg_secs_ago: None,
        };
        let off_card = format_mesh_relay_card(&pal, &off_snap);
        assert!(off_card.contains("MESH RELAY"));
        assert!(off_card.contains("OFF"));
        assert!(off_card.contains("[r]"));
        assert!(off_card.contains("0.0.0.0:8080"));
        assert!(off_card.contains("share bandwidth"));

        let serving_snap = crate::mesh_relay::MeshRelaySnapshot {
            serving: true,
            listen_addr,
            public_url: Some("https://relay.example.com".to_owned()),
            region: Some("eu-central".to_owned()),
            clients: 12,
            max_clients: 1000,
            rpc_total: 482,
            rpc_errors: 0,
            proofs_served: 140,
            p50_ms: 1,
            p95_ms: 4,
            last_reg_ok: Some(true),
            last_reg_secs_ago: Some(7),
        };
        let serving_card = format_mesh_relay_card(&pal, &serving_snap);
        assert!(serving_card.contains("MESH RELAY"));
        assert!(serving_card.contains("SERVING"));
        assert!(serving_card.contains("0.0.0.0:8080"));
        assert!(serving_card.contains("12"));
        assert!(serving_card.contains("/1000"));
        assert!(serving_card.contains("482"));
        assert!(serving_card.contains("1ms"));
        assert!(serving_card.contains("4ms"));
        assert!(serving_card.contains("140"));
        assert!(serving_card.contains("stop"));
        assert!(serving_card.contains("https://relay.example.com"));
        assert!(serving_card.contains("heartbeat ok 7s ago"));
    }

    #[test]
    fn sanitize_terminal_text_strips_osc_csi_c0_and_c1_escapes() {
        let malicious = "\x1b]52;c;SGVsbG8=\x07Bad\x1b[2J\n\r\u{9b}31m\u{9d}0;title\x07\x7fName";
        let clean = sanitize_terminal_text(malicious, 28);
        assert_eq!(clean, "BadName");
        assert!(
            !clean.chars().any(|c| c.is_control()),
            "sanitized string still contains control chars: {clean:?}"
        );

        // Defense-in-depth: rendering a leaderboard entry with injected callsign/tier/platform
        // never leaks raw ESC/BEL/control payloads into the rendered frame.
        let pal = TuiTheme::default().palette();
        let identity = NodeIdentity {
            node_id: "0123456789abcdef".to_owned(),
            callsign: "clean-node".to_owned(),
            auth_token: String::new(),
        };
        let lb = LeaderboardSnapshot {
            entries: vec![LeaderboardEntry {
                rank: 1,
                node_id: "fedcba9876543210".to_owned(),
                is_me: false,
                callsign: "\x1b]52;c;SGVsbG8=\x07Bad\x1b[2J\nName".to_owned(),
                tier: "Gold\x1b[31m\r\n".to_owned(),
                uptime_s: 60,
                streak_s: 60,
                ledgers_verified: 10,
                platform: "linux\x07\u{9b}2J".to_owned(),
                live: true,
            }],
            ..LeaderboardSnapshot::default()
        };
        let mut frame = String::new();
        render_leaderboard_table(&mut frame, &lb, &identity, &pal);
        assert!(frame.contains("BadName"));
        assert!(!frame.contains("SGVsbG8="));
        assert!(!frame.contains("\x1b[2J"));
        assert!(!frame.contains('\x07'));
        assert!(!frame.contains('\u{9b}'));
    }

    #[test]
    fn pair_identity_validation_rejects_bad_lengths_and_round_trips() {
        let valid_token = "a".repeat(64);
        let valid_node_id = "0123456789abcdef";

        // Reject 12-hex node_id and >64-hex node_id
        assert!(parse_and_validate_pair_identity(&json!({
            "node_id": "0123456789ab",
            "auth_token": valid_token,
        }))
        .is_err());
        assert!(parse_and_validate_pair_identity(&json!({
            "node_id": "a".repeat(65),
            "auth_token": valid_token,
        }))
        .is_err());

        // Reject 32-hex and 128-hex auth_token
        assert!(parse_and_validate_pair_identity(&json!({
            "node_id": valid_node_id,
            "auth_token": "b".repeat(32),
        }))
        .is_err());
        assert!(parse_and_validate_pair_identity(&json!({
            "node_id": valid_node_id,
            "auth_token": "b".repeat(128),
        }))
        .is_err());

        // Valid paired credentials round-trip identically through load_or_create_identity_at
        // and load_or_create_auth_token_at.
        let paired = parse_and_validate_pair_identity(&json!({
            "node_id": valid_node_id.to_ascii_uppercase(),
            "auth_token": valid_token.to_ascii_uppercase(),
            "callsign": "Quorum-Falcon-01",
        }))
        .expect("valid pair payload");
        assert_eq!(paired.node_id, valid_node_id);
        assert_eq!(paired.auth_token, valid_token);

        let mut rand_bytes = [0u8; 8];
        openssl::rand::rand_bytes(&mut rand_bytes).unwrap();
        let tmp = std::env::temp_dir().join(format!(
            "challenger-pair-test-{}-{}",
            std::process::id(),
            hex::encode(rand_bytes)
        ));
        let share_dir = tmp.join("share");
        let ident_path = tmp.join("identity.json");
        save_paired_identity_to(&paired, Some(&share_dir), Some(&ident_path)).unwrap();

        let loaded = load_or_create_identity_at(Some(&ident_path), Some(&share_dir), None).unwrap();
        let loaded_tok = load_or_create_auth_token_at(&share_dir.join("auth_token")).unwrap();
        assert_eq!(loaded.node_id, paired.node_id);
        assert_eq!(loaded.callsign, paired.callsign);
        assert_eq!(loaded.auth_token, paired.auth_token);
        assert_eq!(loaded_tok, paired.auth_token);

        // write_secret_file propagates write errors (e.g., target path is a directory).
        assert!(write_secret_file(&share_dir, "x").is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn load_or_create_identity_handles_read_only_and_unwritable_share_dir() {
        let mut rand_bytes = [0u8; 8];
        openssl::rand::rand_bytes(&mut rand_bytes).unwrap();
        let tmp = std::env::temp_dir().join(format!(
            "challenger-ro-ident-test-{}-{}",
            std::process::id(),
            hex::encode(rand_bytes)
        ));
        let share_dir = tmp.join("share");
        let ident_path = tmp.join("identity.json");

        // 1. Create a valid identity.
        let created =
            load_or_create_identity_at(Some(&ident_path), Some(&share_dir), None).unwrap();
        assert!((16..=64).contains(&created.node_id.len()));
        assert_eq!(created.auth_token.len(), 64);

        // 2. Make share_dir and its files read-only; startup load must still succeed
        //    with the same node_id and auth_token.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(
                share_dir.join("node_id"),
                std::fs::Permissions::from_mode(0o400),
            )
            .unwrap();
            std::fs::set_permissions(
                share_dir.join("auth_token"),
                std::fs::Permissions::from_mode(0o400),
            )
            .unwrap();
            std::fs::set_permissions(&share_dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        }

        let reloaded =
            load_or_create_identity_at(Some(&ident_path), Some(&share_dir), None).unwrap();
        assert_eq!(reloaded.node_id, created.node_id);
        assert_eq!(reloaded.auth_token, created.auth_token);

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&share_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
            std::fs::set_permissions(
                share_dir.join("node_id"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            std::fs::set_permissions(
                share_dir.join("auth_token"),
                std::fs::Permissions::from_mode(0o600),
            )
            .unwrap();
        }

        // 3. Make share_dir a regular file: startup falls back to an ephemeral identity
        //    while explicit pairing persistence still returns Err.
        let file_as_share_dir = tmp.join("not-a-dir");
        std::fs::write(&file_as_share_dir, "blocker").unwrap();

        let ephemeral = load_or_create_identity_at(None, Some(&file_as_share_dir), None).unwrap();
        assert!((16..=64).contains(&ephemeral.node_id.len()));
        assert_eq!(ephemeral.auth_token.len(), 64);
        assert!(save_paired_identity_to(&created, Some(&file_as_share_dir), None).is_err());

        let _ = std::fs::remove_dir_all(&tmp);
    }
}
