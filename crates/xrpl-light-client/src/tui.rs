//! Zero-dependency ANSI truecolor TUI + Uptime Leaderboard heartbeat for `challenger-light`.
//!
//! Renders a Pitwall-style terminal dashboard (alternate screen, 24-bit Challenger palette,
//! deterministic 5x5 SHAMap block-art PFP, live UNL quorum bar, verified ledger tip, and
//! live Uptime Leaderboard shared with the Light Node PWA).

use std::collections::VecDeque;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};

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

pub(crate) async fn https_json_request(method: &str, path: &str, body: Option<&str>) -> Result<Value, String> {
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
    Some((used_kib.saturating_mul(1024), total_kib.saturating_mul(1024)))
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
    (proc_cpu, host_cpu, rss_bytes, used_mem, total_mem, load_1m, 1)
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

    let mut hw_sampler = MachineMetricsSampler::new();
    let mut tick = tokio::time::interval(Duration::from_millis(500));
    let mut tick_idx: u64 = 0;
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                break;
            }
            _ = tick.tick() => {
                if tick_idx % 2 == 0 {
                    hw_sampler.sample_sync();
                }
                tick_idx = tick_idx.wrapping_add(1);
                render_frame(&state, &identity, &pfp, &snap, leaderboard_enabled, &hw_sampler.metrics).await;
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
    hw: &MachineMetrics,
) {
    let peers = state.overlay.peers().await.len();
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
        " {}   {c_mut}ID:{r} {c_dim}{}{r}  {c_mut}BOARD:{r} {:<10}  {c_dim}│{r} {c_mut}HUBS:{r} {c_ok}{:<4}{r} {c_mut}RPC CALLS:{r} {c_ink}{:<8}{r} {c_mut}SESSION:{r} {c_ink}{}{r}\n",
        pfp[4],
        &identity.node_id[..8],
        if leaderboard_enabled { format!("{c_ok}ON{r}") } else { format!("{c_mut}OFF{r}") },
        peers,
        fmt_num(rpc_reqs),
        fmt_dur(session_up)
    ));

    // Machine & Node Hardware Utilization strip
    f.push_str(&format!("{c_dim}{}{r}\n", "─".repeat(86)));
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

    f.push_str(&format!(
        " {c_ink}\x1b[1mMACHINE UTILIZATION{r}  {c_mut}{} cores · load {:.2} · node RSS {c_ok}{}{r} {c_mut}({:.2}% of RAM){r}\n",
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
}
