//! Experimental opt-in Challenger Shield dVPN exit-node control plane (`--enable-vpn-exit`).
//!
//! Disabled by default so core XRPL relays/hubs/validators never expose VPN exit functionality.
//! On dedicated VPN-friendly exit hosts, operators enable `--enable-vpn-exit` to broker
//! zero-account WireGuard + NIST FIPS 203 ML-KEM-1024 sessions with transactional lifecycle control.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::process::Stdio;
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fips203::ml_kem_1024;
use fips203::traits::{Encaps, SerDes};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::Semaphore;
use zeroize::{Zeroize, Zeroizing};

/// Maximum concurrent sessions an exit node can allocate from the 10.66.0.0/16 pool.
pub const DEFAULT_VPN_MAX_SESSIONS: usize = 512;
/// Default session TTL (1 hour) before renewal or Payment Channel claim top-up.
pub const DEFAULT_VPN_SESSION_TTL_SECS: u64 = 3600;
/// Default price per GB in XRPL drops (10,000 drops = 0.01 XRP).
pub const DEFAULT_VPN_PRICE_DROPS_PER_GB: u64 = 10_000;
/// Maximum tracked per-IP rate-limiter buckets (strictly bounded).
const MAX_RATE_LIMIT_ENTRIES: usize = 4096;
/// Maximum timeout for any `wg` subprocess invocation.
const WG_CMD_TIMEOUT: Duration = Duration::from_secs(5);

/// Known Curve25519 low-order / small-subgroup points (RFC 7748 + order-8 torsion points).
/// Public keys matching any of these MUST be rejected.
const CURVE25519_LOW_ORDER_POINTS: &[[u8; 32]] = &[
    [0; 32],
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    [
        0xe0, 0xeb, 0x7a, 0x7c, 0x3b, 0x41, 0xb8, 0xae, 0x16, 0x56, 0xe3, 0xfa, 0xf1, 0x9f, 0xc4,
        0x6a, 0xda, 0x09, 0x8d, 0xeb, 0x9c, 0x32, 0xb1, 0xfd, 0x86, 0x62, 0x05, 0x16, 0x5f, 0x49,
        0xb8, 0x00,
    ],
    [
        0x5f, 0x9c, 0x95, 0xbc, 0xa3, 0x50, 0x8c, 0x24, 0xb1, 0xd0, 0xb1, 0x55, 0x9c, 0x83, 0xef,
        0x5b, 0x04, 0x44, 0x5c, 0xc4, 0x58, 0x1c, 0x8e, 0x86, 0xd8, 0x22, 0x4e, 0xdd, 0xd0, 0x9f,
        0x11, 0x57,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

#[derive(Clone)]
pub struct VpnExitConfig {
    pub enabled: bool,
    pub free_preview: bool,
    /// Precomputed SHA-256 digest of `--vpn-access-token`; plaintext is never retained in state.
    pub access_token_hash: Option<[u8; 32]>,
    pub region: String,
    pub endpoint: Option<String>,
    pub wg_pubkey: Option<String>,
    pub wg_interface: String,
    pub wg_bin: String,
    pub wg_manage: bool,
    pub xrpl_address: Option<String>,
    pub price_drops_per_gb: u64,
    pub dns: String,
    pub dns_clean: String,
    pub pq_psk: bool,
    pub multi_hop_entry: Option<String>,
    pub max_sessions: usize,
    pub session_ttl_secs: u64,
}

impl std::fmt::Debug for VpnExitConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VpnExitConfig")
            .field("enabled", &self.enabled)
            .field("free_preview", &self.free_preview)
            .field(
                "access_token_hash",
                &self.access_token_hash.as_ref().map(|_| "<redacted>"),
            )
            .field("region", &self.region)
            .field("endpoint", &self.endpoint)
            .field("wg_pubkey", &self.wg_pubkey)
            .field("wg_interface", &self.wg_interface)
            .field("wg_bin", &self.wg_bin)
            .field("wg_manage", &self.wg_manage)
            .field("xrpl_address", &self.xrpl_address)
            .field("price_drops_per_gb", &self.price_drops_per_gb)
            .field("dns", &self.dns)
            .field("pq_psk", &self.pq_psk)
            .field("multi_hop_entry", &self.multi_hop_entry)
            .field("max_sessions", &self.max_sessions)
            .field("session_ttl_secs", &self.session_ttl_secs)
            .finish()
    }
}

impl Default for VpnExitConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            free_preview: false,
            access_token_hash: None,
            region: "unknown".to_string(),
            endpoint: None,
            wg_pubkey: None,
            wg_interface: "wg0".to_string(),
            wg_bin: "/usr/bin/wg".to_string(),
            wg_manage: false,
            xrpl_address: None,
            price_drops_per_gb: DEFAULT_VPN_PRICE_DROPS_PER_GB,
            dns: "10.66.0.1".to_string(),
            dns_clean: "1.1.1.1".to_string(),
            pq_psk: true,
            multi_hop_entry: None,
            max_sessions: DEFAULT_VPN_MAX_SESSIONS,
            session_ttl_secs: DEFAULT_VPN_SESSION_TTL_SECS,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionStatus {
    Provisioning,
    Active,
    Revoking,
    RemovalFailed,
}

#[derive(Clone)]
pub struct VpnSession {
    pub session_id: String,
    pub client_wg_pubkey: String,
    pub assigned_ip: Ipv4Addr,
    /// SHA-256 digest of the 256-bit Bearer management capability (never store plaintext).
    pub mgmt_token_hash: [u8; 32],
    pub status: SessionStatus,
    #[allow(dead_code)]
    pub created_at: Instant,
    pub expires_at: Instant,
    pub expires_at_unix: u64,
}

impl std::fmt::Debug for VpnSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VpnSession")
            .field("session_id", &self.session_id)
            .field("assigned_ip", &self.assigned_ip)
            .field("status", &self.status)
            .field("expires_at_unix", &self.expires_at_unix)
            .finish()
    }
}

/// Combined single-lock session store (eliminates lock-order inversion deadlocks).
struct SessionStore {
    sessions: HashMap<String, VpnSession>,
    pubkey_index: HashMap<String, String>,
    next_host_offset: u16,
}

impl SessionStore {
    fn new() -> Self {
        Self {
            sessions: HashMap::new(),
            pubkey_index: HashMap::new(),
            next_host_offset: 2, // 10.66.0.1 reserved for exit gateway/DNS
        }
    }

    fn allocate_ip(&mut self) -> Result<Ipv4Addr, (u16, &'static str, String)> {
        for _ in 0..65000 {
            let offset = self.next_host_offset;
            self.next_host_offset = if offset >= 65530 { 2 } else { offset + 1 };
            let candidate = Ipv4Addr::new(10, 66, (offset >> 8) as u8, (offset & 0xff) as u8);
            if candidate.octets()[3] == 0 || candidate.octets()[3] == 255 {
                continue;
            }
            if !self.sessions.values().any(|s| s.assigned_ip == candidate) {
                return Ok(candidate);
            }
        }
        Err((
            503,
            "POOL_EXHAUSTED",
            "VPN IP address pool exhausted".to_string(),
        ))
    }
}

/// RAII guard that rolls back a `Provisioning` reservation on ANY early return, error,
/// semaphore failure, or task cancellation unless explicitly committed via `commit()`.
/// If `wg_add_peer` was already started and the future is cancelled or times out, the session
/// is transitioned to `SessionStatus::RemovalFailed` (instead of deleted) so `reap_expired()`
/// confirms `wg set ... remove` and never leaks an orphaned WireGuard peer.
struct ReservationGuard<'a> {
    store: &'a Mutex<SessionStore>,
    session_id: String,
    client_pubkey: String,
    replaced_session: Option<VpnSession>,
    committed: bool,
    wg_started: bool,
}

impl<'a> ReservationGuard<'a> {
    fn commit(mut self) {
        if let Ok(mut st) = self.store.lock() {
            if let Some(sess) = st.sessions.get_mut(&self.session_id) {
                sess.status = SessionStatus::Active;
            }
        }
        self.committed = true;
    }
}

impl Drop for ReservationGuard<'_> {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        if let Ok(mut st) = self.store.lock() {
            if self.wg_started {
                if let Some(sess) = st.sessions.get_mut(&self.session_id) {
                    sess.status = SessionStatus::RemovalFailed;
                }
                return;
            }
            st.sessions.remove(&self.session_id);
            if let Some(prev) = self.replaced_session.take() {
                st.pubkey_index
                    .insert(prev.client_wg_pubkey.clone(), prev.session_id.clone());
                st.sessions.insert(prev.session_id.clone(), prev);
            } else if st.pubkey_index.get(&self.client_pubkey).map(String::as_str)
                == Some(self.session_id.as_str())
            {
                st.pubkey_index.remove(&self.client_pubkey);
            }
        }
    }
}

#[derive(Default)]
struct VpnRateLimitTable {
    seq: u64,
    entries: HashMap<IpAddr, (Instant, u32, u64)>,
}

pub struct VpnExitState {
    pub config: VpnExitConfig,
    store: Mutex<SessionStore>,
    per_ip_recent: Mutex<VpnRateLimitTable>,
    wg_sem: Semaphore,
}

#[derive(Debug, Serialize)]
pub struct VpnInfoResponse {
    pub enabled: bool,
    pub mode: &'static str,
    pub admission_mode: &'static str,
    pub region: String,
    pub endpoint: Option<String>,
    pub wg_pubkey: Option<String>,
    pub xrpl_address: Option<String>,
    pub price_drops_per_gb: u64,
    pub dns: String,
    pub pq_psk: bool,
    pub multi_hop_entry: Option<String>,
    pub wg_managed: bool,
    pub active_sessions: usize,
    pub pending_removals: usize,
    pub max_sessions: usize,
    pub session_ttl_secs: u64,
    pub validated_ledger_seq: u64,
    pub features: Vec<&'static str>,
}

#[derive(Debug, Deserialize)]
pub struct CreateSessionRequest {
    pub client_wg_pubkey: String,
    /// Base64-encoded 1,568-byte NIST FIPS 203 ML-KEM-1024 encapsulation key.
    /// Required whenever `pq_psk` is true (fail-closed: no silent plaintext PSK downgrade).
    #[serde(default)]
    pub client_mlkem_ek: Option<String>,
    #[serde(default = "default_true")]
    pub dns_adblock: bool,
    #[serde(default = "default_true")]
    #[allow(dead_code)]
    pub full_tunnel_ipv6: bool,
    #[serde(default = "default_true")]
    pub pq_psk: bool,
    #[serde(default)]
    #[allow(dead_code)]
    pub split_lan: bool,
}

fn default_true() -> bool {
    true
}

/// Structured WireGuard session response. Never includes raw server-generated `.conf` text
/// or plaintext PSKs; when `pq_psk` is enabled, returns only `mlkem_ciphertext`.
#[derive(Serialize)]
pub struct CreateSessionResponse {
    pub session_id: String,
    /// 256-bit Bearer capability required for renewal or DELETE /vpn/session/:id.
    #[serde(serialize_with = "serialize_zeroizing_str")]
    pub management_token: Zeroizing<String>,
    pub assigned_ip: String,
    pub server_wg_pubkey: String,
    pub endpoint: String,
    pub dns: String,
    /// Always `None` when ML-KEM-1024 is used (plaintext PSKs are never sent on the wire).
    pub preshared_key: Option<String>,
    /// Base64-encoded 1,568-byte NIST FIPS 203 ML-KEM-1024 ciphertext encapsulating the WireGuard PSK.
    pub mlkem_ciphertext: Option<String>,
    /// Post-quantum KEM algorithm used (`"ML-KEM-1024"` when encapsulated).
    pub pq_kem_alg: Option<&'static str>,
    pub expires_at_unix: u64,
    pub wg_provisioned: bool,
}

impl std::fmt::Debug for CreateSessionResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CreateSessionResponse")
            .field("session_id", &self.session_id)
            .field("management_token", &"<redacted>")
            .field("assigned_ip", &self.assigned_ip)
            .field("endpoint", &self.endpoint)
            .field(
                "preshared_key",
                &self.preshared_key.as_ref().map(|_| "<redacted>"),
            )
            .field(
                "mlkem_ciphertext",
                &self.mlkem_ciphertext.as_ref().map(|_| "<present>"),
            )
            .field("pq_kem_alg", &self.pq_kem_alg)
            .field("wg_provisioned", &self.wg_provisioned)
            .finish()
    }
}

#[derive(Debug, Serialize)]
pub struct VpnErrorResponse {
    pub code: &'static str,
    pub error: String,
}

impl VpnExitState {
    pub fn new(config: VpnExitConfig) -> Self {
        Self {
            config,
            store: Mutex::new(SessionStore::new()),
            per_ip_recent: Mutex::new(VpnRateLimitTable::default()),
            wg_sem: Semaphore::new(4),
        }
    }

    /// Strictly read-only status summary (never mutates session state or triggers reaping).
    pub fn info(&self, validated_ledger_seq: u64) -> VpnInfoResponse {
        let (active, pending) = self
            .store
            .lock()
            .map(|st| {
                let a = st
                    .sessions
                    .values()
                    .filter(|s| s.status == SessionStatus::Active)
                    .count();
                let p = st
                    .sessions
                    .values()
                    .filter(|s| {
                        matches!(
                            s.status,
                            SessionStatus::Revoking | SessionStatus::RemovalFailed
                        )
                    })
                    .count();
                (a, p)
            })
            .unwrap_or((0, 0));

        if !self.config.enabled {
            return VpnInfoResponse {
                enabled: false,
                mode: "xrpl-relay-only",
                admission_mode: "disabled",
                region: self.config.region.clone(),
                endpoint: None,
                wg_pubkey: None,
                xrpl_address: None,
                price_drops_per_gb: self.config.price_drops_per_gb,
                dns: self.config.dns.clone(),
                pq_psk: self.config.pq_psk,
                multi_hop_entry: None,
                wg_managed: false,
                active_sessions: 0,
                pending_removals: 0,
                max_sessions: 0,
                session_ttl_secs: self.config.session_ttl_secs,
                validated_ledger_seq,
                features: vec!["xrpl-relay"],
            };
        }

        let admission_mode = if self.config.access_token_hash.is_some() {
            "bearer-token"
        } else if self.config.free_preview {
            "free-preview"
        } else {
            "closed-unconfigured"
        };

        let mut features = vec!["wireguard", "ram-only", "dns-adblock", "full-tunnel-ipv6"];
        if self.config.pq_psk {
            features.push("ml-kem-1024");
            features.push("pq-psk");
        }
        if self.config.multi_hop_entry.is_some() {
            features.push("multi-hop");
        }

        VpnInfoResponse {
            enabled: true,
            mode: "challenger-shield-exit",
            admission_mode,
            region: self.config.region.clone(),
            endpoint: self.config.endpoint.clone(),
            wg_pubkey: self.config.wg_pubkey.clone(),
            xrpl_address: self.config.xrpl_address.clone(),
            price_drops_per_gb: self.config.price_drops_per_gb,
            dns: self.config.dns.clone(),
            pq_psk: self.config.pq_psk,
            multi_hop_entry: self.config.multi_hop_entry.clone(),
            wg_managed: self.config.wg_manage,
            active_sessions: active,
            pending_removals: pending,
            max_sessions: self.config.max_sessions,
            session_ttl_secs: self.config.session_ttl_secs,
            validated_ledger_seq,
            features,
        }
    }

    /// Bounded per-IP rate limiter: max 10 requests per 60s with bounded LRU eviction
    /// so an IP-rotation flood can never globally lock out legitimate callers or evict
    /// actively saturated attackers.
    fn check_rate_limit(&self, peer_ip: IpAddr) -> Result<(), (u16, &'static str, String)> {
        const MAX_REQS_PER_WINDOW: u32 = 10;
        const WINDOW: Duration = Duration::from_secs(60);
        let now = Instant::now();
        let mut table = self.per_ip_recent.lock().map_err(|_| {
            (
                500,
                "INTERNAL_ERROR",
                "rate limiter unavailable".to_string(),
            )
        })?;
        table.seq = table.seq.wrapping_add(1);
        let seq = table.seq;

        if !table.entries.contains_key(&peer_ip) && table.entries.len() >= MAX_RATE_LIMIT_ENTRIES {
            table
                .entries
                .retain(|_, (ts, _, _)| now.duration_since(*ts) < WINDOW);
            if table.entries.len() >= MAX_RATE_LIMIT_ENTRIES {
                // Evict the oldest non-saturated bucket first so an IP-rotation flood
                // cannot lock out legitimate IPs or evict actively throttled attackers;
                // fall back to oldest overall if every bucket is saturated.
                let victim = table
                    .entries
                    .iter()
                    .filter(|(_, (_, count, _))| *count < MAX_REQS_PER_WINDOW)
                    .min_by_key(|(_, (_, _, last_seq))| *last_seq)
                    .or_else(|| {
                        table
                            .entries
                            .iter()
                            .min_by_key(|(_, (_, _, last_seq))| *last_seq)
                    })
                    .map(|(k, _)| *k);
                if let Some(k) = victim {
                    table.entries.remove(&k);
                }
            }
        }
        let entry = table.entries.entry(peer_ip).or_insert((now, 0, seq));
        if now.duration_since(entry.0) >= WINDOW {
            *entry = (now, 1, seq);
            return Ok(());
        }
        if entry.1 >= MAX_REQS_PER_WINDOW {
            entry.2 = seq;
            return Err((
                429,
                "RATE_LIMITED",
                "rate limit exceeded: max 10 VPN session requests per minute".to_string(),
            ));
        }
        entry.1 += 1;
        entry.2 = seq;
        Ok(())
    }

    /// Authoritative async lifecycle reaper: transitions expired Active sessions to Revoking,
    /// removes their WireGuard peer (if `wg_manage` is enabled), and releases IP/ownership
    /// records ONLY after confirmed removal. Failed removals stay in RemovalFailed for retry.
    pub async fn reap_expired(&self) -> (usize, usize) {
        let now = Instant::now();
        let candidates: Vec<(String, String)> = {
            let mut st = match self.store.lock() {
                Ok(g) => g,
                Err(_) => return (0, 0),
            };
            let mut list = Vec::new();
            for sess in st.sessions.values_mut() {
                let due = (sess.status == SessionStatus::Active && now >= sess.expires_at)
                    || sess.status == SessionStatus::RemovalFailed;
                if due {
                    sess.status = SessionStatus::Revoking;
                    list.push((sess.session_id.clone(), sess.client_wg_pubkey.clone()));
                }
            }
            list
        };

        struct ReapGuard<'a> {
            store: &'a Mutex<SessionStore>,
            remaining: Vec<String>,
        }
        impl Drop for ReapGuard<'_> {
            fn drop(&mut self) {
                if self.remaining.is_empty() {
                    return;
                }
                if let Ok(mut st) = self.store.lock() {
                    for sid in &self.remaining {
                        if let Some(sess) = st.sessions.get_mut(sid) {
                            if sess.status == SessionStatus::Revoking {
                                sess.status = SessionStatus::RemovalFailed;
                            }
                        }
                    }
                }
            }
        }

        let mut reap_guard = ReapGuard {
            store: &self.store,
            remaining: candidates.iter().map(|(sid, _)| sid.clone()).collect(),
        };

        let mut removed = 0usize;
        let mut failed = 0usize;
        for (sid, pubkey) in candidates {
            let wg_ok = if self.config.wg_manage {
                match self.wg_sem.acquire().await {
                    Ok(_permit) => self.wg_remove_peer(&pubkey).await.is_ok(),
                    Err(_) => false,
                }
            } else {
                true
            };

            if let Ok(mut st) = self.store.lock() {
                if wg_ok {
                    if let Some(sess) = st.sessions.remove(&sid) {
                        if st
                            .pubkey_index
                            .get(&sess.client_wg_pubkey)
                            .map(String::as_str)
                            == Some(sid.as_str())
                        {
                            st.pubkey_index.remove(&sess.client_wg_pubkey);
                        }
                        removed += 1;
                    }
                } else if let Some(sess) = st.sessions.get_mut(&sid) {
                    sess.status = SessionStatus::RemovalFailed;
                    failed += 1;
                }
            }
            if let Some(pos) = reap_guard.remaining.iter().position(|id| id == &sid) {
                reap_guard.remaining.swap_remove(pos);
            }
        }
        (removed, failed)
    }

    pub async fn create_session(
        &self,
        peer_ip: IpAddr,
        bearer_token: Option<&str>,
        req: CreateSessionRequest,
    ) -> Result<CreateSessionResponse, (u16, &'static str, String)> {
        if !self.config.enabled {
            return Err((
                404,
                "VPN_DISABLED",
                "VPN exit mode is disabled on this node".to_string(),
            ));
        }

        // Rate-limit BEFORE admission/renewal token checks so unauthenticated callers cannot
        // brute-force Bearer tokens or probe active WireGuard sessions without throttling.
        self.check_rate_limit(peer_ip)?;

        // Fail-closed admission control: require either --vpn-access-token or explicit --vpn-free-preview.
        let is_access_ok = if let Some(ref expected_hash) = self.config.access_token_hash {
            let supplied = bearer_token.unwrap_or("");
            // Compare fixed-length SHA-256 digests in constant time to avoid leaking token length.
            let ok = verify_token_hash(supplied, expected_hash);
            if !ok && !self.verify_renewal_token(req.client_wg_pubkey.trim(), supplied) {
                return Err((
                    401,
                    "UNAUTHORIZED",
                    "valid Bearer admission or session management token required".to_string(),
                ));
            }
            ok
        } else if !self.config.free_preview {
            return Err((
                503,
                "ADMISSION_UNCONFIGURED",
                "exit node requires --vpn-access-token or explicit --vpn-free-preview".to_string(),
            ));
        } else {
            true
        };

        let client_pubkey = req.client_wg_pubkey.trim().to_string();
        if !is_valid_wg_pubkey_b64(&client_pubkey) {
            return Err((
                400,
                "INVALID_WG_PUBKEY",
                "invalid client_wg_pubkey: expected canonical 44-char base64 non-low-order Curve25519 key"
                    .to_string(),
            ));
        }

        let server_pubkey = self.config.wg_pubkey.clone().ok_or_else(|| {
            (
                503,
                "EXIT_UNCONFIGURED",
                "exit node missing --vpn-wg-pubkey configuration".to_string(),
            )
        })?;
        let server_pubkey_trimmed = server_pubkey.trim();
        let same_as_server = if let (Some(c_bytes), Some(mut s_bytes)) = (
            b64_decode_32_canonical(&client_pubkey),
            b64_decode_32_canonical(server_pubkey_trimmed),
        ) {
            s_bytes[31] &= 0x7f;
            if is_non_canonical_curve25519_u(&s_bytes) {
                let reduced = s_bytes[0].wrapping_sub(0xed);
                s_bytes = [0u8; 32];
                s_bytes[0] = reduced;
            }
            ct_eq_bytes(&c_bytes, &s_bytes)
        } else {
            client_pubkey == server_pubkey_trimmed
        };
        if same_as_server {
            return Err((
                400,
                "INVALID_WG_PUBKEY",
                "client_wg_pubkey must not equal exit server_wg_pubkey".to_string(),
            ));
        }
        let endpoint = self.config.endpoint.clone().ok_or_else(|| {
            (
                503,
                "EXIT_UNCONFIGURED",
                "exit node missing --vpn-endpoint configuration".to_string(),
            )
        })?;

        // Fail-closed PQ negotiation (M-01): never silently downgrade or emit plaintext PSK.
        let (wg_psk_for_install, mlkem_ciphertext, pq_kem_alg): (
            Option<Zeroizing<String>>,
            Option<String>,
            Option<&'static str>,
        ) = if req.pq_psk {
            if !self.config.pq_psk {
                return Err((
                    400,
                    "PQ_UNAVAILABLE",
                    "post-quantum ML-KEM-1024 is disabled on this exit node".to_string(),
                ));
            }
            let ek_b64 = req.client_mlkem_ek.as_deref().ok_or_else(|| {
                (
                    400,
                    "MLKEM_EK_REQUIRED",
                    "client_mlkem_ek is required when pq_psk is true (plaintext PSK fallback is disabled)"
                        .to_string(),
                )
            })?;
            let ek_bytes = b64_decode_exact_canonical(ek_b64.trim(), ml_kem_1024::EK_LEN)
                .ok_or_else(|| {
                    (
                        400,
                        "INVALID_MLKEM_EK",
                        "invalid client_mlkem_ek: expected canonical base64 1568-byte ML-KEM-1024 encapsulation key"
                            .to_string(),
                    )
                })?;
            let ek_arr: [u8; ml_kem_1024::EK_LEN] = ek_bytes.try_into().map_err(|_| {
                (
                    400,
                    "INVALID_MLKEM_EK",
                    "invalid ML-KEM-1024 key length".to_string(),
                )
            })?;
            let ek = ml_kem_1024::EncapsKey::try_from_bytes(ek_arr).map_err(|_| {
                (
                    400,
                    "INVALID_MLKEM_EK",
                    "client_mlkem_ek failed FIPS 203 modulus validation".to_string(),
                )
            })?;
            // Encapsulate BEFORE reserving a session slot so failure cannot leak reservations.
            // Delegate to a synchronous helper that zeroizes the raw shared-secret bytes in-place
            // and encodes directly into `Zeroizing<String>` so no unzeroized stack copy or async
            // state-machine slot retains ML-KEM-1024 secret material.
            let (psk_b64, ct_b64) = encapsulate_mlkem_psk_b64(&ek).map_err(|_| {
                (
                    500,
                    "MLKEM_ENCAPS_FAILED",
                    "ML-KEM-1024 encapsulation failed".to_string(),
                )
            })?;
            (Some(psk_b64), Some(ct_b64), Some("ML-KEM-1024"))
        } else {
            (None, None, None)
        };

        let ttl = Duration::from_secs(self.config.session_ttl_secs.max(60));
        let now = Instant::now();
        let expires_at = now + ttl;
        let expires_at_unix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
            + ttl.as_secs();

        let (new_mgmt_token, new_mgmt_hash) = generate_management_token();
        let new_session_id = generate_session_id();

        // Phase 1: Reserve slot/IP atomically under a single lock, protected by RAII ReservationGuard.
        let (assigned_ip, replaced_session): (Ipv4Addr, Option<VpnSession>) = {
            let mut st = self.store.lock().map_err(|_| {
                (
                    500,
                    "INTERNAL_ERROR",
                    "session store lock error".to_string(),
                )
            })?;

            if let Some(existing_id) = st.pubkey_index.get(&client_pubkey).cloned() {
                let existing = st.sessions.get(&existing_id).cloned().ok_or_else(|| {
                    (
                        500,
                        "INTERNAL_ERROR",
                        "inconsistent session index".to_string(),
                    )
                })?;
                if existing.status != SessionStatus::Active {
                    return Err((
                        409,
                        "SESSION_BUSY",
                        "peer session is currently transitioning; retry shortly".to_string(),
                    ));
                }
                if !(Instant::now() < existing.expires_at) {
                    if !is_access_ok {
                        return Err((
                            401,
                            "UNAUTHORIZED",
                            "session expired; valid Bearer admission token required".to_string(),
                        ));
                    }
                } else {
                    let supplied = bearer_token.unwrap_or("");
                    if !verify_token_hash(supplied, &existing.mgmt_token_hash) {
                        return Err((
                            409,
                            "PUBKEY_ALREADY_ACTIVE",
                            "client_wg_pubkey already has an active session; supply its Bearer management_token to renew"
                                .to_string(),
                        ));
                    }
                }
                let ip = existing.assigned_ip;
                st.sessions.remove(&existing_id);
                st.sessions.insert(
                    new_session_id.clone(),
                    VpnSession {
                        session_id: new_session_id.clone(),
                        client_wg_pubkey: client_pubkey.clone(),
                        assigned_ip: ip,
                        mgmt_token_hash: new_mgmt_hash,
                        status: SessionStatus::Provisioning,
                        created_at: now,
                        expires_at,
                        expires_at_unix,
                    },
                );
                st.pubkey_index
                    .insert(client_pubkey.clone(), new_session_id.clone());
                (ip, Some(existing))
            } else {
                if self.config.access_token_hash.is_some() && !is_access_ok {
                    return Err((
                        401,
                        "UNAUTHORIZED",
                        "valid Bearer admission token required to create a new session".to_string(),
                    ));
                }
                if st.sessions.len() >= self.config.max_sessions {
                    return Err((
                        503,
                        "EXIT_AT_CAPACITY",
                        "exit node at max VPN session capacity; try another region".to_string(),
                    ));
                }
                let ip = st.allocate_ip()?;
                st.sessions.insert(
                    new_session_id.clone(),
                    VpnSession {
                        session_id: new_session_id.clone(),
                        client_wg_pubkey: client_pubkey.clone(),
                        assigned_ip: ip,
                        mgmt_token_hash: new_mgmt_hash,
                        status: SessionStatus::Provisioning,
                        created_at: now,
                        expires_at,
                        expires_at_unix,
                    },
                );
                st.pubkey_index
                    .insert(client_pubkey.clone(), new_session_id.clone());
                (ip, None)
            }
        };

        let mut guard = ReservationGuard {
            store: &self.store,
            session_id: new_session_id.clone(),
            client_pubkey: client_pubkey.clone(),
            replaced_session,
            committed: false,
            wg_started: false,
        };

        // Phase 2: Provision WireGuard peer (bounded concurrency + timeout).
        // Any error or cancellation here drops `guard`, rolling back the reservation atomically
        // (or marking RemovalFailed if `wg_add_peer` may have mutated kernel state).
        let mut wg_provisioned = false;
        if self.config.wg_manage {
            let _permit = self
                .wg_sem
                .acquire()
                .await
                .map_err(|_| (503, "WG_BUSY", "WireGuard semaphore closed".to_string()))?;
            let psk_ref = wg_psk_for_install.as_deref().map(String::as_str);
            guard.wg_started = true;
            match self.wg_add_peer(&client_pubkey, assigned_ip, psk_ref).await {
                Ok(()) => {
                    wg_provisioned = true;
                }
                Err((timed_out, err)) => {
                    if !timed_out {
                        guard.wg_started = false;
                    }
                    tracing::warn!(session_id = %new_session_id, timed_out, error = %err, "wg set peer failed; rolling back reservation");
                    return Err((
                        500,
                        "WG_PROVISION_FAILED",
                        "failed to provision WireGuard peer on exit interface".to_string(),
                    ));
                }
            }
        }
        drop(wg_psk_for_install); // Zeroizing<String> wipes heap buffer on drop

        // Phase 3: Commit Active state only after WireGuard confirms success.
        guard.commit();

        let dns = if req.dns_adblock {
            self.config.dns.clone()
        } else {
            self.config.dns_clean.clone()
        };

        Ok(CreateSessionResponse {
            session_id: new_session_id,
            management_token: new_mgmt_token,
            assigned_ip: format!("{assigned_ip}/32"),
            server_wg_pubkey: server_pubkey,
            endpoint,
            dns,
            preshared_key: None,
            mlkem_ciphertext,
            pq_kem_alg,
            expires_at_unix,
            wg_provisioned,
        })
    }

    pub async fn revoke_session(
        &self,
        peer_ip: IpAddr,
        session_id: &str,
        bearer_token: Option<&str>,
    ) -> Result<bool, (u16, &'static str, String)> {
        self.check_rate_limit(peer_ip)?;

        let supplied = bearer_token.unwrap_or("");
        if supplied.is_empty() {
            return Err((
                401,
                "UNAUTHORIZED",
                "Authorization: Bearer <management_token> required".to_string(),
            ));
        }

        let target_pubkey = {
            let mut st = self.store.lock().map_err(|_| {
                (
                    500,
                    "INTERNAL_ERROR",
                    "session store lock error".to_string(),
                )
            })?;
            let Some(sess) = st.sessions.get_mut(session_id) else {
                return Ok(false);
            };
            if !verify_token_hash(supplied, &sess.mgmt_token_hash) {
                return Err((
                    403,
                    "FORBIDDEN",
                    "invalid management_token for this session".to_string(),
                ));
            }
            if matches!(
                sess.status,
                SessionStatus::Provisioning | SessionStatus::Revoking
            ) {
                return Err((
                    409,
                    "SESSION_BUSY",
                    "session is currently transitioning; retry shortly".to_string(),
                ));
            }
            sess.status = SessionStatus::Revoking;
            sess.client_wg_pubkey.clone()
        };

        struct RevokeGuard<'a> {
            store: &'a Mutex<SessionStore>,
            session_id: String,
            armed: bool,
        }
        impl Drop for RevokeGuard<'_> {
            fn drop(&mut self) {
                if !self.armed {
                    return;
                }
                if let Ok(mut st) = self.store.lock() {
                    if let Some(sess) = st.sessions.get_mut(&self.session_id) {
                        if sess.status == SessionStatus::Revoking {
                            sess.status = SessionStatus::RemovalFailed;
                        }
                    }
                }
            }
        }
        let mut revoke_guard = RevokeGuard {
            store: &self.store,
            session_id: session_id.to_string(),
            armed: true,
        };

        if self.config.wg_manage {
            let _permit = self
                .wg_sem
                .acquire()
                .await
                .map_err(|_| (503, "WG_BUSY", "WireGuard semaphore closed".to_string()))?;
            if let Err(err) = self.wg_remove_peer(&target_pubkey).await {
                tracing::warn!(session_id = %session_id, error = %err, "wg remove peer failed; marking RemovalFailed for retry");
                if let Ok(mut st) = self.store.lock() {
                    if let Some(sess) = st.sessions.get_mut(session_id) {
                        sess.status = SessionStatus::RemovalFailed;
                    }
                }
                revoke_guard.armed = false;
                return Err((
                    500,
                    "WG_REVOKE_FAILED",
                    "failed to remove WireGuard peer; scheduled for background retry".to_string(),
                ));
            }
        }

        // Release IP and ownership only after confirmed removal.
        if let Ok(mut st) = self.store.lock() {
            if let Some(sess) = st.sessions.remove(session_id) {
                if st
                    .pubkey_index
                    .get(&sess.client_wg_pubkey)
                    .map(String::as_str)
                    == Some(session_id)
                {
                    st.pubkey_index.remove(&sess.client_wg_pubkey);
                }
            }
        }
        revoke_guard.armed = false;
        Ok(true)
    }

    fn verify_renewal_token(&self, client_pubkey: &str, supplied: &str) -> bool {
        if supplied.is_empty() {
            return false;
        }
        let Ok(st) = self.store.lock() else {
            return false;
        };
        let Some(sid) = st.pubkey_index.get(client_pubkey) else {
            return false;
        };
        let now = Instant::now();
        st.sessions
            .get(sid)
            .map(|s| {
                s.status == SessionStatus::Active
                    && now < s.expires_at
                    && verify_token_hash(supplied, &s.mgmt_token_hash)
            })
            .unwrap_or(false)
    }

    async fn wg_add_peer(
        &self,
        client_pubkey: &str,
        assigned_ip: Ipv4Addr,
        psk: Option<&str>,
    ) -> Result<(), (bool, String)> {
        let allowed = format!("{assigned_ip}/32");
        let fut = async {
            if let Some(psk_val) = psk {
                let mut child = Command::new(&self.config.wg_bin)
                    .kill_on_drop(true)
                    .args([
                        "set",
                        &self.config.wg_interface,
                        "peer",
                        client_pubkey,
                        "preshared-key",
                        "/dev/stdin",
                        "allowed-ips",
                        &allowed,
                    ])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .stderr(Stdio::piped())
                    .spawn()
                    .map_err(|e| (false, format!("spawn wg failed: {e}")))?;
                if let Some(mut stdin) = child.stdin.take() {
                    stdin
                        .write_all(psk_val.as_bytes())
                        .await
                        .map_err(|e| (false, format!("write psk failed: {e}")))?;
                    stdin
                        .write_all(b"\n")
                        .await
                        .map_err(|e| (false, format!("write psk newline failed: {e}")))?;
                }
                let out = child
                    .wait_with_output()
                    .await
                    .map_err(|e| (false, format!("wait wg failed: {e}")))?;
                if !out.status.success() {
                    return Err((
                        false,
                        String::from_utf8_lossy(&out.stderr).trim().to_string(),
                    ));
                }
            } else {
                // Explicitly clear any prior PSK using `/dev/null` per wg(8).
                let out = Command::new(&self.config.wg_bin)
                    .kill_on_drop(true)
                    .args([
                        "set",
                        &self.config.wg_interface,
                        "peer",
                        client_pubkey,
                        "preshared-key",
                        "/dev/null",
                        "allowed-ips",
                        &allowed,
                    ])
                    .output()
                    .await
                    .map_err(|e| (false, format!("exec wg failed: {e}")))?;
                if !out.status.success() {
                    return Err((
                        false,
                        String::from_utf8_lossy(&out.stderr).trim().to_string(),
                    ));
                }
            }
            Ok(())
        };

        tokio::time::timeout(WG_CMD_TIMEOUT, fut)
            .await
            .map_err(|_| (true, "wg set peer timed out".to_string()))?
    }

    async fn wg_remove_peer(&self, client_pubkey: &str) -> Result<(), String> {
        let fut = async {
            let out = Command::new(&self.config.wg_bin)
                .kill_on_drop(true)
                .args([
                    "set",
                    &self.config.wg_interface,
                    "peer",
                    client_pubkey,
                    "remove",
                ])
                .output()
                .await
                .map_err(|e| format!("exec wg remove failed: {e}"))?;
            if !out.status.success() {
                return Err(String::from_utf8_lossy(&out.stderr).trim().to_string());
            }
            Ok(())
        };

        tokio::time::timeout(WG_CMD_TIMEOUT, fut)
            .await
            .map_err(|_| "wg remove peer timed out".to_string())?
    }
}

/// Validates a Linux WireGuard interface name (1..=15 ASCII chars, starts with alphanumeric).
pub fn is_valid_wg_interface(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 15
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Returns true if the 32-byte little-endian Curve25519 u-coordinate is non-canonical
/// (bit 255 set, or value >= p = 2^255 - 19).
fn is_non_canonical_curve25519_u(bytes: &[u8; 32]) -> bool {
    if (bytes[31] & 0x80) != 0 {
        return true;
    }
    bytes[31] == 0x7f && bytes[1..31].iter().all(|&b| b == 0xff) && bytes[0] >= 0xed
}

/// Strictly validates a canonical 44-char Base64 WireGuard Curve25519 public key:
/// - Exact canonical Base64 decoding to 32 bytes (re-encode matches input byte-for-byte)
/// - Rejects non-canonical Curve25519 u-coordinates (bit 255 set or u >= 2^255 - 19)
/// - Rejects all-zero and known Curve25519 low-order / small-subgroup points.
pub fn is_valid_wg_pubkey_b64(s: &str) -> bool {
    let Some(decoded) = b64_decode_32_canonical(s) else {
        return false;
    };
    if is_non_canonical_curve25519_u(&decoded) {
        return false;
    }
    !CURVE25519_LOW_ORDER_POINTS
        .iter()
        .any(|bad| ct_eq_bytes(&decoded, bad))
}

fn serialize_zeroizing_str<S: serde::Serializer>(
    v: &Zeroizing<String>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(v.as_str())
}

fn generate_management_token() -> (Zeroizing<String>, [u8; 32]) {
    let mut raw = Zeroizing::new([0u8; 32]);
    rand::rngs::OsRng.fill_bytes(&mut raw[..]);
    let token = Zeroizing::new(hex::encode(&raw[..]));
    let digest = sha256_bytes(token.as_bytes());
    (token, digest)
}

fn verify_token_hash(supplied: &str, expected_hash: &[u8; 32]) -> bool {
    if supplied.is_empty() {
        return false;
    }
    let got = sha256_bytes(supplied.as_bytes());
    ct_eq_bytes(&got, expected_hash)
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    xrpl_crypto::secret_sha256(data)
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    xrpl_crypto::constant_time_eq(a, b)
}

fn generate_session_id() -> String {
    let mut raw = Zeroizing::new([0u8; 16]);
    rand::rngs::OsRng.fill_bytes(&mut raw[..]);
    hex::encode(&raw[..])
}

struct ZeroizeOnDropSlice<'a>(&'a mut [u8]);

impl Drop for ZeroizeOnDropSlice<'_> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

/// Encapsulates a fresh ML-KEM-1024 shared secret into a `Zeroizing<String>` WireGuard PSK
/// and Base64 ciphertext, zeroizing the `ssk.into_bytes()` stack buffer in-place via an
/// unwind-safe drop guard instead of moving the raw secret array by value.
fn encapsulate_mlkem_psk_b64(
    ek: &ml_kem_1024::EncapsKey,
) -> Result<(Zeroizing<String>, String), &'static str> {
    let (ssk, ct) = ek.try_encaps()?;
    let mut ssk_bytes = ssk.into_bytes();
    let ssk_guard = ZeroizeOnDropSlice(&mut ssk_bytes);
    let psk_b64 = b64_encode_zeroizing(ssk_guard.0);
    drop(ssk_guard);
    let ct_b64 = b64_encode(&ct.into_bytes());
    Ok((psk_b64, ct_b64))
}

fn b64_encode_into(input: &[u8], out: &mut String) {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut i = 0;
    while i < input.len() {
        let b0 = input[i] as u32;
        let b1 = if i + 1 < input.len() {
            input[i + 1] as u32
        } else {
            0
        };
        let b2 = if i + 2 < input.len() {
            input[i + 2] as u32
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if i + 1 < input.len() {
            out.push(TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if i + 2 < input.len() {
            out.push(TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        i += 3;
    }
}

fn b64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    b64_encode_into(input, &mut out);
    out
}

fn b64_encode_zeroizing(input: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(input.len().div_ceil(3) * 4));
    b64_encode_into(input, &mut out);
    out
}

fn b64_val(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some((c - b'A') as u32),
        b'a'..=b'z' => Some((c - b'a' + 26) as u32),
        b'0'..=b'9' => Some((c - b'0' + 52) as u32),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn b64_decode_exact_canonical(s: &str, expected_len: usize) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    let expected_b64_len = expected_len.div_ceil(3) * 4;
    if bytes.len() != expected_b64_len || expected_b64_len == 0 {
        return None;
    }
    let mut out = Vec::with_capacity(expected_len);
    let mut i = 0;
    while i < bytes.len() {
        let c0 = bytes[i];
        let c1 = bytes[i + 1];
        let c2 = bytes[i + 2];
        let c3 = bytes[i + 3];
        let v0 = b64_val(c0)?;
        let v1 = b64_val(c1)?;
        if c2 == b'=' && c3 == b'=' {
            if i + 4 != bytes.len() || (v1 & 0x0f) != 0 {
                return None;
            }
            let triple = (v0 << 18) | (v1 << 12);
            out.push(((triple >> 16) & 0xff) as u8);
        } else if c3 == b'=' {
            let v2 = b64_val(c2)?;
            if i + 4 != bytes.len() || (v2 & 0x03) != 0 {
                return None;
            }
            let triple = (v0 << 18) | (v1 << 12) | (v2 << 6);
            out.push(((triple >> 16) & 0xff) as u8);
            out.push(((triple >> 8) & 0xff) as u8);
        } else {
            let v2 = b64_val(c2)?;
            let v3 = b64_val(c3)?;
            let triple = (v0 << 18) | (v1 << 12) | (v2 << 6) | v3;
            out.push(((triple >> 16) & 0xff) as u8);
            out.push(((triple >> 8) & 0xff) as u8);
            out.push((triple & 0xff) as u8);
        }
        i += 4;
    }
    if out.len() != expected_len || b64_encode(&out) != s {
        return None;
    }
    Some(out)
}

fn b64_decode_32_canonical(s: &str) -> Option<[u8; 32]> {
    let vec = b64_decode_exact_canonical(s, 32)?;
    vec.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use fips203::traits::{Decaps, KeyGen};

    fn random_valid_pubkey() -> String {
        let mut raw = [0u8; 32];
        rand::rngs::OsRng.fill_bytes(&mut raw);
        raw[0] |= 2;
        raw[31] &= 0x7f;
        if raw[31] == 0x7f {
            raw[31] = 0x7e;
        }
        b64_encode(&raw)
    }

    fn random_mlkem_ek() -> (String, ml_kem_1024::DecapsKey) {
        let (ek, dk) = ml_kem_1024::KG::try_keygen().expect("mlkem1024 keygen");
        (b64_encode(&ek.into_bytes()), dk)
    }

    #[test]
    fn disabled_by_default_reports_xrpl_relay_only() {
        let state = VpnExitState::new(VpnExitConfig::default());
        let info = state.info(109_000_000);
        assert!(!info.enabled);
        assert_eq!(info.mode, "xrpl-relay-only");
        assert_eq!(info.admission_mode, "disabled");
    }

    #[test]
    fn wg_pubkey_validation_rejects_low_order_and_non_canonical_b64() {
        let valid = random_valid_pubkey();
        assert!(is_valid_wg_pubkey_b64(&valid));
        assert!(!is_valid_wg_pubkey_b64(&b64_encode(&[0u8; 32])));
        let mut one = [0u8; 32];
        one[0] = 1;
        assert!(!is_valid_wg_pubkey_b64(&b64_encode(&one)));

        // Setting bit 255 on a low-order point must still be rejected (RFC 7748 Section 5).
        let mut zero_msb = [0u8; 32];
        zero_msb[31] = 0x80;
        assert!(!is_valid_wg_pubkey_b64(&b64_encode(&zero_msb)));
        let mut one_msb = one;
        one_msb[31] = 0x80;
        assert!(!is_valid_wg_pubkey_b64(&b64_encode(&one_msb)));

        let mut non_canon = valid.into_bytes();
        non_canon[42] = b'B';
        assert!(!is_valid_wg_pubkey_b64(
            &String::from_utf8(non_canon).unwrap()
        ));
    }

    #[test]
    fn wg_interface_rejects_leading_hyphen() {
        assert!(is_valid_wg_interface("wg0"));
        assert!(is_valid_wg_interface("wg-shield_1"));
        assert!(!is_valid_wg_interface("-wg0"));
        assert!(!is_valid_wg_interface(""));
        assert!(!is_valid_wg_interface("waytoolonginterfacename"));
    }

    #[tokio::test]
    async fn session_ownership_renewal_and_revocation_enforced() {
        let cfg = VpnExitConfig {
            enabled: true,
            free_preview: true,
            region: "eu-ch".to_string(),
            endpoint: Some("vpn-ch.challenger.sh:51820".to_string()),
            wg_pubkey: Some(random_valid_pubkey()),
            xrpl_address: Some("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh".to_string()),
            ..VpnExitConfig::default()
        };
        let state = VpnExitState::new(cfg);
        let client_key = random_valid_pubkey();
        let (ek_b64, _dk) = random_mlkem_ek();
        let peer_ip: IpAddr = "203.0.113.10".parse().unwrap();

        let resp = state
            .create_session(
                peer_ip,
                None,
                CreateSessionRequest {
                    client_wg_pubkey: client_key.clone(),
                    client_mlkem_ek: Some(ek_b64.clone()),
                    dns_adblock: true,
                    full_tunnel_ipv6: true,
                    pq_psk: true,
                    split_lan: false,
                },
            )
            .await
            .expect("session created");

        assert!(resp.assigned_ip.starts_with("10.66."));
        assert!(resp.preshared_key.is_none());
        assert_eq!(resp.pq_kem_alg, Some("ML-KEM-1024"));
        assert!(resp.mlkem_ciphertext.is_some());
        assert_eq!(resp.management_token.len(), 64);
        assert_eq!(state.info(1).active_sessions, 1);

        // Unauthenticated hijack/renewal MUST fail with 409
        let hijack = state
            .create_session(
                peer_ip,
                None,
                CreateSessionRequest {
                    client_wg_pubkey: client_key.clone(),
                    client_mlkem_ek: Some(ek_b64.clone()),
                    dns_adblock: true,
                    full_tunnel_ipv6: true,
                    pq_psk: true,
                    split_lan: false,
                },
            )
            .await;
        assert_eq!(hijack.unwrap_err().0, 409);

        // Unauthenticated revocation MUST fail with 401; wrong token with 403
        assert_eq!(
            state
                .revoke_session(peer_ip, &resp.session_id, None)
                .await
                .unwrap_err()
                .0,
            401
        );
        assert_eq!(
            state
                .revoke_session(peer_ip, &resp.session_id, Some("deadbeef"))
                .await
                .unwrap_err()
                .0,
            403
        );

        // Valid Bearer renewal succeeds and rotates management_token
        let (ek_b64_2, _dk2) = random_mlkem_ek();
        let renewed = state
            .create_session(
                peer_ip,
                Some(&resp.management_token),
                CreateSessionRequest {
                    client_wg_pubkey: client_key,
                    client_mlkem_ek: Some(ek_b64_2),
                    dns_adblock: true,
                    full_tunnel_ipv6: true,
                    pq_psk: true,
                    split_lan: false,
                },
            )
            .await
            .expect("renewal succeeded");
        assert_eq!(renewed.assigned_ip, resp.assigned_ip);
        assert_ne!(renewed.management_token, resp.management_token);

        let revoked = state
            .revoke_session(
                peer_ip,
                &renewed.session_id,
                Some(&renewed.management_token),
            )
            .await
            .unwrap();
        assert!(revoked);
        assert_eq!(state.info(1).active_sessions, 0);
    }

    #[tokio::test]
    async fn pq_negotiation_fails_closed_without_plaintext_fallback() {
        let cfg = VpnExitConfig {
            enabled: true,
            free_preview: true,
            endpoint: Some("vpn-ch.challenger.sh:51820".to_string()),
            wg_pubkey: Some(random_valid_pubkey()),
            pq_psk: true,
            ..VpnExitConfig::default()
        };
        let state = VpnExitState::new(cfg);

        // pq_psk=true without client_mlkem_ek MUST fail with 400 MLKEM_EK_REQUIRED
        let err = state
            .create_session(
                "203.0.113.11".parse().unwrap(),
                None,
                CreateSessionRequest {
                    client_wg_pubkey: random_valid_pubkey(),
                    client_mlkem_ek: None,
                    dns_adblock: true,
                    full_tunnel_ipv6: true,
                    pq_psk: true,
                    split_lan: false,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.0, 400);
        assert_eq!(err.1, "MLKEM_EK_REQUIRED");
        assert_eq!(state.info(1).active_sessions, 0);
    }

    #[tokio::test]
    async fn mlkem1024_encaps_omits_plaintext_psk_and_decapsulates_cleanly() {
        let cfg = VpnExitConfig {
            enabled: true,
            free_preview: true,
            region: "eu-ch".to_string(),
            endpoint: Some("vpn-ch.challenger.sh:51820".to_string()),
            wg_pubkey: Some(random_valid_pubkey()),
            ..VpnExitConfig::default()
        };
        let state = VpnExitState::new(cfg);
        let (ek_b64, dk) = random_mlkem_ek();

        let resp = state
            .create_session(
                "203.0.113.42".parse().unwrap(),
                None,
                CreateSessionRequest {
                    client_wg_pubkey: random_valid_pubkey(),
                    client_mlkem_ek: Some(ek_b64),
                    dns_adblock: true,
                    full_tunnel_ipv6: true,
                    pq_psk: true,
                    split_lan: false,
                },
            )
            .await
            .expect("mlkem session created");

        assert!(resp.preshared_key.is_none());
        assert_eq!(resp.pq_kem_alg, Some("ML-KEM-1024"));
        let ct_b64 = resp.mlkem_ciphertext.expect("ciphertext present");
        let ct_bytes = b64_decode_exact_canonical(&ct_b64, ml_kem_1024::CT_LEN).unwrap();
        let ct_arr: [u8; ml_kem_1024::CT_LEN] = ct_bytes.try_into().unwrap();
        let ct = ml_kem_1024::CipherText::try_from_bytes(ct_arr).unwrap();
        let ssk = dk.try_decaps(&ct).expect("decapsulate");
        let derived_psk = b64_encode(&ssk.into_bytes());
        assert_eq!(derived_psk.len(), 44);
    }

    #[tokio::test]
    async fn failed_wg_provision_rolls_back_reservation_cleanly() {
        let cfg = VpnExitConfig {
            enabled: true,
            free_preview: true,
            wg_manage: true,
            wg_bin: "/nonexistent/wg-binary".to_string(),
            endpoint: Some("vpn-ch.challenger.sh:51820".to_string()),
            wg_pubkey: Some(random_valid_pubkey()),
            ..VpnExitConfig::default()
        };
        let state = VpnExitState::new(cfg);
        let (ek_b64, _dk) = random_mlkem_ek();
        let err = state
            .create_session(
                "203.0.113.55".parse().unwrap(),
                None,
                CreateSessionRequest {
                    client_wg_pubkey: random_valid_pubkey(),
                    client_mlkem_ek: Some(ek_b64),
                    dns_adblock: true,
                    full_tunnel_ipv6: true,
                    pq_psk: true,
                    split_lan: false,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.0, 500);
        assert_eq!(err.1, "WG_PROVISION_FAILED");
        // ReservationGuard MUST have rolled back both session and pubkey index
        assert_eq!(state.info(1).active_sessions, 0);
        assert!(state.store.lock().unwrap().sessions.is_empty());
        assert!(state.store.lock().unwrap().pubkey_index.is_empty());
    }

    #[tokio::test]
    async fn closed_admission_rejects_without_free_preview_or_token() {
        let cfg = VpnExitConfig {
            enabled: true,
            free_preview: false,
            access_token_hash: None,
            endpoint: Some("vpn-ch.challenger.sh:51820".to_string()),
            wg_pubkey: Some(random_valid_pubkey()),
            ..VpnExitConfig::default()
        };
        let state = VpnExitState::new(cfg);
        let res = state
            .create_session(
                "203.0.113.10".parse().unwrap(),
                None,
                CreateSessionRequest {
                    client_wg_pubkey: random_valid_pubkey(),
                    client_mlkem_ek: None,
                    dns_adblock: true,
                    full_tunnel_ipv6: true,
                    pq_psk: false,
                    split_lan: false,
                },
            )
            .await;
        assert_eq!(res.unwrap_err().0, 503);
    }

    #[tokio::test]
    async fn cancelled_revoke_transitions_to_removal_failed_and_reaps() {
        let cfg = VpnExitConfig {
            enabled: true,
            free_preview: true,
            wg_manage: true,
            wg_bin: "/bin/true".to_string(),
            endpoint: Some("vpn-ch.challenger.sh:51820".to_string()),
            wg_pubkey: Some(random_valid_pubkey()),
            ..VpnExitConfig::default()
        };
        let state = VpnExitState::new(cfg);
        let created = state
            .create_session(
                "203.0.113.77".parse().unwrap(),
                None,
                CreateSessionRequest {
                    client_wg_pubkey: random_valid_pubkey(),
                    client_mlkem_ek: None,
                    dns_adblock: true,
                    full_tunnel_ipv6: false,
                    pq_psk: false,
                    split_lan: false,
                },
            )
            .await
            .expect("session created");
        assert_eq!(state.info(1).active_sessions, 1);

        // Hold all wg_sem permits so revoke_session suspends awaiting wg_sem.
        let permits = state
            .wg_sem
            .acquire_many(4)
            .await
            .expect("acquire all wg_sem permits");
        let peer_ip: IpAddr = "203.0.113.78".parse().unwrap();
        {
            let fut = state.revoke_session(
                peer_ip,
                &created.session_id,
                Some(&created.management_token),
            );
            tokio::pin!(fut);
            let res = tokio::time::timeout(Duration::from_millis(20), &mut fut).await;
            assert!(res.is_err(), "revoke_session should be blocked on wg_sem");
            // Drop fut here -> RevokeGuard must transition session to RemovalFailed.
        }
        {
            let st = state.store.lock().unwrap();
            let sess = st
                .sessions
                .get(&created.session_id)
                .expect("session still tracked");
            assert_eq!(sess.status, SessionStatus::RemovalFailed);
        }

        // Release permits and run reaper -> session must be cleaned up.
        drop(permits);
        let (removed, failed) = state.reap_expired().await;
        assert_eq!(removed, 1);
        assert_eq!(failed, 0);
        assert_eq!(state.info(1).active_sessions, 0);
        assert!(state.store.lock().unwrap().sessions.is_empty());
    }

    #[tokio::test]
    async fn revoke_rejects_concurrent_revoking_and_enforces_rate_limit() {
        let cfg = VpnExitConfig {
            enabled: true,
            free_preview: true,
            wg_manage: true,
            wg_bin: "/bin/true".to_string(),
            endpoint: Some("vpn-ch.challenger.sh:51820".to_string()),
            wg_pubkey: Some(random_valid_pubkey()),
            ..VpnExitConfig::default()
        };
        let state = VpnExitState::new(cfg);
        let created = state
            .create_session(
                "203.0.113.80".parse().unwrap(),
                None,
                CreateSessionRequest {
                    client_wg_pubkey: random_valid_pubkey(),
                    client_mlkem_ek: None,
                    dns_adblock: true,
                    full_tunnel_ipv6: false,
                    pq_psk: false,
                    split_lan: false,
                },
            )
            .await
            .expect("session created");

        let permits = state.wg_sem.acquire_many(4).await.unwrap();
        let fut1 = state.revoke_session(
            "203.0.113.81".parse().unwrap(),
            &created.session_id,
            Some(&created.management_token),
        );
        tokio::pin!(fut1);
        assert!(tokio::time::timeout(Duration::from_millis(20), &mut fut1)
            .await
            .is_err());

        // Second concurrent revoke must return 409 SESSION_BUSY without clobbering status.
        let err = state
            .revoke_session(
                "203.0.113.82".parse().unwrap(),
                &created.session_id,
                Some(&created.management_token),
            )
            .await
            .unwrap_err();
        assert_eq!(err.0, 409);
        assert_eq!(err.1, "SESSION_BUSY");
        assert_eq!(
            state
                .store
                .lock()
                .unwrap()
                .sessions
                .get(&created.session_id)
                .unwrap()
                .status,
            SessionStatus::Revoking
        );
        drop(permits);
        assert!(fut1.await.unwrap());

        // Per-IP rate limit on revoke_session: 11th request from same IP returns 429.
        let spam_ip: IpAddr = "203.0.113.83".parse().unwrap();
        for _ in 0..10 {
            let _ = state
                .revoke_session(spam_ip, "nonexistent", Some("tok"))
                .await;
        }
        let rl = state
            .revoke_session(spam_ip, "nonexistent", Some("tok"))
            .await
            .unwrap_err();
        assert_eq!(rl.0, 429);
        assert_eq!(rl.1, "RATE_LIMITED");
    }

    #[tokio::test]
    async fn cancelled_reap_expired_transitions_remaining_to_removal_failed() {
        let cfg = VpnExitConfig {
            enabled: true,
            free_preview: true,
            wg_manage: true,
            wg_bin: "/bin/true".to_string(),
            endpoint: Some("vpn-ch.challenger.sh:51820".to_string()),
            wg_pubkey: Some(random_valid_pubkey()),
            ..VpnExitConfig::default()
        };
        let state = VpnExitState::new(cfg);
        let created = state
            .create_session(
                "203.0.113.84".parse().unwrap(),
                None,
                CreateSessionRequest {
                    client_wg_pubkey: random_valid_pubkey(),
                    client_mlkem_ek: None,
                    dns_adblock: true,
                    full_tunnel_ipv6: false,
                    pq_psk: false,
                    split_lan: false,
                },
            )
            .await
            .expect("session created");
        // Force expiry.
        state
            .store
            .lock()
            .unwrap()
            .sessions
            .get_mut(&created.session_id)
            .unwrap()
            .expires_at = Instant::now() - Duration::from_secs(1);

        let permits = state.wg_sem.acquire_many(4).await.unwrap();
        {
            let fut = state.reap_expired();
            tokio::pin!(fut);
            assert!(tokio::time::timeout(Duration::from_millis(20), &mut fut)
                .await
                .is_err());
        }
        assert_eq!(
            state
                .store
                .lock()
                .unwrap()
                .sessions
                .get(&created.session_id)
                .unwrap()
                .status,
            SessionStatus::RemovalFailed
        );

        drop(permits);
        let (removed, failed) = state.reap_expired().await;
        assert_eq!(removed, 1);
        assert_eq!(failed, 0);
        assert!(state.store.lock().unwrap().sessions.is_empty());
    }

    #[tokio::test]
    async fn create_session_rejects_client_pubkey_equal_to_server_pubkey() {
        let server_pk = random_valid_pubkey();
        let cfg = VpnExitConfig {
            enabled: true,
            free_preview: true,
            endpoint: Some("vpn-ch.challenger.sh:51820".to_string()),
            wg_pubkey: Some(server_pk.clone()),
            ..VpnExitConfig::default()
        };
        let state = VpnExitState::new(cfg);
        let err = state
            .create_session(
                "203.0.113.85".parse().unwrap(),
                None,
                CreateSessionRequest {
                    client_wg_pubkey: server_pk,
                    client_mlkem_ek: None,
                    dns_adblock: true,
                    full_tunnel_ipv6: false,
                    pq_psk: false,
                    split_lan: false,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.0, 400);
        assert_eq!(err.1, "INVALID_WG_PUBKEY");
        assert_eq!(state.info(1).active_sessions, 0);
    }

    #[tokio::test]
    async fn cancelled_create_session_during_wg_add_tracks_removal_failed_and_reaps() {
        use std::os::unix::fs::PermissionsExt;

        let dir =
            std::env::temp_dir().join(format!("xrpl-vpn-cancel-test-{}", generate_session_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let log_file = dir.join("wg.log");
        let wg_script = dir.join("mock-wg.sh");
        let script = format!(
            "#!/bin/sh\necho \"$*\" >> \"{}\"\nif echo \"$*\" | grep -q \" remove\"; then\n  exit 0\nfi\nsleep 0.2\nexit 0\n",
            log_file.display()
        );
        std::fs::write(&wg_script, script).unwrap();
        let mut perms = std::fs::metadata(&wg_script).unwrap().permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&wg_script, perms).unwrap();

        let cfg = VpnExitConfig {
            enabled: true,
            free_preview: true,
            wg_manage: true,
            wg_bin: wg_script.to_string_lossy().to_string(),
            endpoint: Some("vpn-ch.challenger.sh:51820".to_string()),
            wg_pubkey: Some(random_valid_pubkey()),
            ..VpnExitConfig::default()
        };
        let state = VpnExitState::new(cfg);
        let client_pk = random_valid_pubkey();
        {
            let fut = state.create_session(
                "203.0.113.86".parse().unwrap(),
                None,
                CreateSessionRequest {
                    client_wg_pubkey: client_pk.clone(),
                    client_mlkem_ek: None,
                    dns_adblock: true,
                    full_tunnel_ipv6: false,
                    pq_psk: false,
                    split_lan: false,
                },
            );
            tokio::pin!(fut);
            assert!(tokio::time::timeout(Duration::from_millis(50), &mut fut)
                .await
                .is_err());
        }
        {
            let st = state.store.lock().unwrap();
            assert_eq!(st.sessions.len(), 1);
            let sess = st.sessions.values().next().unwrap();
            assert_eq!(sess.status, SessionStatus::RemovalFailed);
            assert_eq!(sess.client_wg_pubkey, client_pk);
        }

        let (removed, failed) = state.reap_expired().await;
        assert_eq!(removed, 1);
        assert_eq!(failed, 0);
        assert!(state.store.lock().unwrap().sessions.is_empty());

        let log = std::fs::read_to_string(&log_file).unwrap_or_default();
        assert!(
            log.contains("remove"),
            "expected reap_expired to invoke wg remove, log was: {log}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn non_canonical_curve25519_pubkeys_rejected_for_self_peer_and_validation() {
        let server_pk = random_valid_pubkey();
        let mut alias_bytes = b64_decode_32_canonical(&server_pk).unwrap();
        assert_eq!(alias_bytes[31] & 0x80, 0);
        alias_bytes[31] |= 0x80;
        let alias_b64 = b64_encode(&alias_bytes);

        // Bit-255 set alias must be rejected by is_valid_wg_pubkey_b64 and create_session.
        assert!(!is_valid_wg_pubkey_b64(&alias_b64));

        // Non-canonical u = (2^255 - 19) + 5 = 2^255 - 14 must also be rejected.
        let mut ge_p = [0xffu8; 32];
        ge_p[0] = 0xed + 5;
        ge_p[31] = 0x7f;
        let ge_p_b64 = b64_encode(&ge_p);
        assert!(!is_valid_wg_pubkey_b64(&ge_p_b64));

        // Exact p = 2^255 - 19 must be rejected, while p - 1 = 2^255 - 20 is canonical.
        let mut eq_p = [0xffu8; 32];
        eq_p[0] = 0xed;
        eq_p[31] = 0x7f;
        assert!(!is_valid_wg_pubkey_b64(&b64_encode(&eq_p)));

        let cfg = VpnExitConfig {
            enabled: true,
            free_preview: true,
            wg_manage: false,
            endpoint: Some("vpn-ch.challenger.sh:51820".to_string()),
            wg_pubkey: Some(server_pk),
            ..VpnExitConfig::default()
        };
        let state = VpnExitState::new(cfg);
        let err = state
            .create_session(
                "203.0.113.88".parse().unwrap(),
                None,
                CreateSessionRequest {
                    client_wg_pubkey: alias_b64,
                    client_mlkem_ek: None,
                    dns_adblock: true,
                    full_tunnel_ipv6: false,
                    pq_psk: false,
                    split_lan: false,
                },
            )
            .await
            .unwrap_err();
        assert_eq!(err.0, 400);
        assert_eq!(err.1, "INVALID_WG_PUBKEY");
        assert_eq!(state.info(1).active_sessions, 0);
    }

    #[test]
    fn check_rate_limit_lru_eviction_prevents_global_lockout_and_keeps_saturated_attacker() {
        let state = VpnExitState::new(VpnExitConfig::default());
        let attacker: IpAddr = "198.51.100.1".parse().unwrap();
        for _ in 0..10 {
            assert!(state.check_rate_limit(attacker).is_ok());
        }
        let err = state.check_rate_limit(attacker).unwrap_err();
        assert_eq!(err.0, 429);

        // Fill the remaining MAX_RATE_LIMIT_ENTRIES - 1 slots with distinct 1-request IPs.
        for i in 1..MAX_RATE_LIMIT_ENTRIES {
            let ip = IpAddr::V4(std::net::Ipv4Addr::new(
                10,
                ((i >> 16) & 0xff) as u8,
                ((i >> 8) & 0xff) as u8,
                (i & 0xff) as u8,
            ));
            assert!(state.check_rate_limit(ip).is_ok());
        }

        // A 4,097th legitimate IP must still be admitted via LRU eviction of non-saturated buckets.
        let legit_ip: IpAddr = "203.0.113.200".parse().unwrap();
        assert!(
            state.check_rate_limit(legit_ip).is_ok(),
            "legitimate IP must not be globally locked out when table is full"
        );

        // The already-saturated attacker IP must remain rate-limited (429).
        let attacker_err = state.check_rate_limit(attacker).unwrap_err();
        assert_eq!(
            attacker_err.0, 429,
            "saturated attacker bucket must not be evicted by non-saturated IP flood"
        );
    }

    #[test]
    fn ct_eq_bytes_handles_equal_single_bit_and_length_mismatch() {
        let a = sha256_bytes(b"challenger-vpn-token");
        let mut b = a;
        assert!(ct_eq_bytes(&a, &b));
        for idx in [0usize, 15, 31] {
            b[idx] ^= 1;
            assert!(!ct_eq_bytes(&a, &b));
            b[idx] ^= 1;
        }
        assert!(!ct_eq_bytes(&a, &a[..31]));
    }

    #[tokio::test]
    async fn access_token_hash_admission_and_management_token_zeroizing_serialization() {
        let secret = "super-secret-admission-token-2026";
        let expected_hash = sha256_bytes(secret.as_bytes());
        assert!(verify_token_hash(secret, &expected_hash));
        assert!(!verify_token_hash("wrong-token", &expected_hash));
        assert!(!verify_token_hash("", &expected_hash));

        // End-to-end authenticated create_session admission via precomputed access_token_hash
        let cfg = VpnExitConfig {
            enabled: true,
            free_preview: false,
            access_token_hash: Some(expected_hash),
            endpoint: Some("1.2.3.4:51820".to_string()),
            wg_pubkey: Some(b64_encode(&[0x11; 32])),
            wg_manage: false,
            pq_psk: false,
            ..VpnExitConfig::default()
        };
        let state = VpnExitState::new(cfg);
        let client_ip: IpAddr = "203.0.113.55".parse().unwrap();
        let make_req = || CreateSessionRequest {
            client_wg_pubkey: b64_encode(&[0x22; 32]),
            client_mlkem_ek: None,
            pq_psk: false,
            dns_adblock: false,
            full_tunnel_ipv6: false,
            split_lan: false,
        };
        assert_eq!(
            state
                .create_session(client_ip, Some("wrong-token"), make_req())
                .await
                .unwrap_err()
                .0,
            401
        );
        let resp = state
            .create_session(client_ip, Some(secret), make_req())
            .await
            .expect("valid Bearer token must admit session");
        let _: &Zeroizing<String> = &resp.management_token;
        let json = serde_json::to_value(&resp).unwrap();
        assert_eq!(
            json["management_token"].as_str(),
            Some(resp.management_token.as_str())
        );
    }

    #[tokio::test]
    async fn expired_and_revoking_sessions_cannot_renew_or_bypass_admission_token() {
        let secret = "admission-secret-for-renewal-check";
        let cfg = VpnExitConfig {
            enabled: true,
            free_preview: false,
            access_token_hash: Some(sha256_bytes(secret.as_bytes())),
            endpoint: Some("1.2.3.4:51820".to_string()),
            wg_pubkey: Some(random_valid_pubkey()),
            wg_manage: false,
            pq_psk: false,
            ..VpnExitConfig::default()
        };
        let state = VpnExitState::new(cfg);
        let client_ip: IpAddr = "203.0.113.99".parse().unwrap();
        let client_pk = random_valid_pubkey();
        let make_req = || CreateSessionRequest {
            client_wg_pubkey: client_pk.clone(),
            client_mlkem_ek: None,
            pq_psk: false,
            dns_adblock: false,
            full_tunnel_ipv6: false,
            split_lan: false,
        };

        let created = state
            .create_session(client_ip, Some(secret), make_req())
            .await
            .expect("initial session created with admission token");
        let mgmt_token = created.management_token.as_str().to_string();

        // (1) Backdate expires_at into the past: renewal with only management_token must fail 401.
        let orig_expiry = {
            let mut st = state.store.lock().unwrap();
            let sess = st.sessions.get_mut(&created.session_id).unwrap();
            let orig = sess.expires_at;
            sess.expires_at = Instant::now() - Duration::from_secs(1);
            orig
        };
        assert!(!state.verify_renewal_token(&client_pk, &mgmt_token));
        let err = state
            .create_session(client_ip, Some(&mgmt_token), make_req())
            .await
            .unwrap_err();
        assert_eq!(err.0, 401);
        assert_eq!(err.1, "UNAUTHORIZED");

        // (2) Restore expiry, set status = Revoking: verify_renewal_token must return false.
        {
            let mut st = state.store.lock().unwrap();
            let sess = st.sessions.get_mut(&created.session_id).unwrap();
            sess.expires_at = orig_expiry;
            sess.status = SessionStatus::Revoking;
        }
        assert!(!state.verify_renewal_token(&client_pk, &mgmt_token));
        let revoking_err = state
            .create_session(client_ip, Some(&mgmt_token), make_req())
            .await
            .unwrap_err();
        assert_eq!(revoking_err.0, 401);
        assert_eq!(revoking_err.1, "UNAUTHORIZED");

        // Removing/revoking the session before renewal with only management_token must never
        // create a new session without --vpn-access-token.
        {
            let mut st = state.store.lock().unwrap();
            st.sessions.remove(&created.session_id);
            st.pubkey_index.remove(&client_pk);
        }
        let removed_err = state
            .create_session(client_ip, Some(&mgmt_token), make_req())
            .await
            .unwrap_err();
        assert_eq!(removed_err.0, 401);
        assert_eq!(removed_err.1, "UNAUTHORIZED");
        assert!(state.store.lock().unwrap().sessions.is_empty());
    }

    #[tokio::test]
    async fn expired_session_allows_reconnect_with_admission_token_and_free_preview() {
        let secret = "valid-admission-token-reconnect-01";
        let client_ip: IpAddr = "203.0.113.100".parse().unwrap();
        let client_pk = random_valid_pubkey();
        let make_req = || CreateSessionRequest {
            client_wg_pubkey: client_pk.clone(),
            client_mlkem_ek: None,
            pq_psk: false,
            dns_adblock: false,
            full_tunnel_ipv6: false,
            split_lan: false,
        };

        // (1) Access-token mode: expired active session can be replaced in-place with valid admission token.
        let state_auth = VpnExitState::new(VpnExitConfig {
            enabled: true,
            access_token_hash: Some(sha256_bytes(secret.as_bytes())),
            free_preview: false,
            endpoint: Some("1.2.3.4:51820".to_string()),
            wg_pubkey: Some(random_valid_pubkey()),
            wg_manage: false,
            pq_psk: false,
            ..VpnExitConfig::default()
        });
        let first = state_auth
            .create_session(client_ip, Some(secret), make_req())
            .await
            .unwrap();
        {
            let mut st = state_auth.store.lock().unwrap();
            st.sessions.get_mut(&first.session_id).unwrap().expires_at =
                Instant::now() - Duration::from_secs(1);
        }
        let reconnected = state_auth
            .create_session(client_ip, Some(secret), make_req())
            .await
            .expect("expired session must allow reconnect with valid admission token");
        assert_eq!(reconnected.assigned_ip, first.assigned_ip);
        assert_ne!(reconnected.session_id, first.session_id);

        // (2) Free-preview mode: expired active session can be replaced in-place without a token.
        let state_free = VpnExitState::new(VpnExitConfig {
            enabled: true,
            access_token_hash: None,
            free_preview: true,
            endpoint: Some("1.2.3.4:51820".to_string()),
            wg_pubkey: Some(random_valid_pubkey()),
            wg_manage: false,
            pq_psk: false,
            ..VpnExitConfig::default()
        });
        let first_free = state_free
            .create_session(client_ip, None, make_req())
            .await
            .unwrap();
        {
            let mut st = state_free.store.lock().unwrap();
            st.sessions
                .get_mut(&first_free.session_id)
                .unwrap()
                .expires_at = Instant::now() - Duration::from_secs(1);
        }
        let reconnected_free = state_free
            .create_session(client_ip, None, make_req())
            .await
            .expect("expired session must allow reconnect in free-preview mode");
        assert_eq!(reconnected_free.assigned_ip, first_free.assigned_ip);
        assert_ne!(reconnected_free.session_id, first_free.session_id);
    }

    #[test]
    fn mlkem_encaps_helper_matches_decaps_and_zeroizes_stack_buffer() {
        let (ek, dk) = ml_kem_1024::KG::try_keygen().unwrap();
        let (psk_b64, ct_b64) = encapsulate_mlkem_psk_b64(&ek).unwrap();
        assert_eq!(psk_b64.len(), 44);

        let ct_bytes: [u8; ml_kem_1024::CT_LEN] =
            b64_decode_exact_canonical(&ct_b64, ml_kem_1024::CT_LEN)
                .unwrap()
                .try_into()
                .unwrap();
        let ct = ml_kem_1024::CipherText::try_from_bytes(ct_bytes).unwrap();
        let decaps_ssk = dk.try_decaps(&ct).unwrap();
        let mut decaps_bytes = decaps_ssk.into_bytes();
        let expected_psk = b64_encode_zeroizing(&decaps_bytes);
        decaps_bytes.zeroize();
        assert_eq!(psk_b64.as_str(), expected_psk.as_str());

        // Verify ZeroizeOnDropSlice wipes the underlying stack buffer in-place on drop.
        let mut secret = [0xA5u8; 32];
        {
            let guard = ZeroizeOnDropSlice(&mut secret);
            assert_eq!(guard.0, &[0xA5u8; 32]);
        }
        assert_eq!(secret, [0u8; 32]);
    }
}
