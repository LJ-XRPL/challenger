//! HTTP/1.1 `Upgrade: XRPL/2.2` / `XRPL/2.3` peer handshake, strict RFC 4648 Base64,
//! and `Session-Signature` authentication.
//!
//! Reference: `rippled` `src/xrpld/overlay/detail/{Handshake.cpp,ProtocolVersion.cpp,PeerImp.cpp}`
//! and `specs/05-overlay.md`.

use core::fmt;
use core::str::FromStr;
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::BytesMut;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use xrpl_crypto::{sha512_half_chunks, Hash256, KeyType, NodePrivateKey, NodePublicKey};

use crate::error::OverlayError;

/// Ripple epoch offset from UNIX epoch (`2000-01-01T00:00:00Z` = `946_684_800`).
pub const RIPPLE_EPOCH_UNIX_OFFSET: u64 = 946_684_800;

/// Default maximum HTTP handshake header size in bytes (`16 KiB`).
pub const DEFAULT_MAX_HEADER_BYTES: usize = 16 * 1024;

/// Default maximum `Network-Time` clock skew tolerance (`20` seconds, matching `rippled`).
pub const DEFAULT_MAX_CLOCK_SKEW_SECS: u64 = 20;

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encodes `input` using standard RFC 4648 Base64 with `=` padding.
#[must_use]
pub fn encode_base64(input: &[u8]) -> String {
    if input.is_empty() {
        return String::new();
    }
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, remainder) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        out.push(BASE64_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
        out.push(BASE64_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
        out.push(BASE64_ALPHABET[((n >> 6) & 0x3F) as usize] as char);
        out.push(BASE64_ALPHABET[(n & 0x3F) as usize] as char);
    }
    match remainder {
        [a] => {
            let n = u32::from(*a) << 16;
            out.push(BASE64_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
            out.push(BASE64_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
            out.push('=');
            out.push('=');
        }
        [a, b] => {
            let n = (u32::from(*a) << 16) | (u32::from(*b) << 8);
            out.push(BASE64_ALPHABET[((n >> 18) & 0x3F) as usize] as char);
            out.push(BASE64_ALPHABET[((n >> 12) & 0x3F) as usize] as char);
            out.push(BASE64_ALPHABET[((n >> 6) & 0x3F) as usize] as char);
            out.push('=');
        }
        _ => {}
    }
    out
}

/// Decodes standard RFC 4648 Base64, rejecting invalid characters, bad padding,
/// and non-canonical non-zero trailing pad bits.
pub fn decode_base64(input: &str) -> Result<Vec<u8>, OverlayError> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(OverlayError::Base64(format!(
            "base64 length {} is not a multiple of 4",
            bytes.len()
        )));
    }

    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let num_quads = bytes.len() / 4;
    let (quads, _) = bytes.as_chunks::<4>();
    for (idx, quad) in quads.iter().enumerate() {
        let is_last = idx + 1 == num_quads;
        let pad_count = match quad {
            [_, _, b'=', b'='] if is_last => 2,
            [_, _, _, b'='] if is_last => 1,
            [a, b, c, d] if *a != b'=' && *b != b'=' && *c != b'=' && *d != b'=' => 0,
            _ => {
                return Err(OverlayError::Base64(
                    "invalid '=' padding placement in base64".to_owned(),
                ));
            }
        };

        let v0 = decode_b64_char(quad[0])?;
        let v1 = decode_b64_char(quad[1])?;
        match pad_count {
            0 => {
                let v2 = decode_b64_char(quad[2])?;
                let v3 = decode_b64_char(quad[3])?;
                let n = (u32::from(v0) << 18)
                    | (u32::from(v1) << 12)
                    | (u32::from(v2) << 6)
                    | u32::from(v3);
                out.push((n >> 16) as u8);
                out.push((n >> 8) as u8);
                out.push(n as u8);
            }
            1 => {
                let v2 = decode_b64_char(quad[2])?;
                if (v2 & 0x03) != 0 {
                    return Err(OverlayError::Base64(
                        "non-zero trailing bits in 1-pad base64 quantum".to_owned(),
                    ));
                }
                let n = (u32::from(v0) << 18) | (u32::from(v1) << 12) | (u32::from(v2) << 6);
                out.push((n >> 16) as u8);
                out.push((n >> 8) as u8);
            }
            2 => {
                if (v1 & 0x0F) != 0 {
                    return Err(OverlayError::Base64(
                        "non-zero trailing bits in 2-pad base64 quantum".to_owned(),
                    ));
                }
                let n = (u32::from(v0) << 18) | (u32::from(v1) << 12);
                out.push((n >> 16) as u8);
            }
            _ => unreachable!(),
        }
    }
    Ok(out)
}

fn decode_b64_char(c: u8) -> Result<u8, OverlayError> {
    match c {
        b'A'..=b'Z' => Ok(c - b'A'),
        b'a'..=b'z' => Ok(c - b'a' + 26),
        b'0'..=b'9' => Ok(c - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        other => Err(OverlayError::Base64(format!(
            "invalid base64 byte 0x{other:02x}"
        ))),
    }
}

/// XRPL overlay protocol version (`XRPL/<major>.<minor>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ProtocolVersion {
    /// Major protocol version (`>= 2`).
    pub major: u16,
    /// Minor protocol version (`2` or `3`).
    pub minor: u16,
}

impl ProtocolVersion {
    /// `XRPL/2.2`.
    pub const V2_2: Self = Self { major: 2, minor: 2 };
    /// `XRPL/2.3`.
    pub const V2_3: Self = Self { major: 2, minor: 3 };
}

impl fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "XRPL/{}.{}", self.major, self.minor)
    }
}

impl FromStr for ProtocolVersion {
    type Err = OverlayError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let rest = s
            .trim()
            .strip_prefix("XRPL/")
            .ok_or_else(|| OverlayError::Handshake(format!("invalid protocol version `{s}`")))?;
        let (maj_str, min_str) = rest
            .split_once('.')
            .ok_or_else(|| OverlayError::Handshake(format!("invalid protocol version `{s}`")))?;
        if maj_str.is_empty()
            || min_str.is_empty()
            || !maj_str.bytes().all(|b| b.is_ascii_digit())
            || !min_str.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(OverlayError::Handshake(format!(
                "invalid protocol version `{s}`"
            )));
        }
        if (maj_str.len() > 1 && maj_str.starts_with('0'))
            || (min_str.len() > 1 && min_str.starts_with('0'))
        {
            return Err(OverlayError::Handshake(format!(
                "leading zeros in protocol version `{s}`"
            )));
        }
        let major: u16 = maj_str
            .parse()
            .map_err(|_| OverlayError::Handshake(format!("invalid major version `{s}`")))?;
        let minor: u16 = min_str
            .parse()
            .map_err(|_| OverlayError::Handshake(format!("invalid minor version `{s}`")))?;
        if major < 2 {
            return Err(OverlayError::Handshake(format!(
                "unsupported XRPL protocol version `{s}`"
            )));
        }
        Ok(Self { major, minor })
    }
}

/// Parses a comma-separated `Upgrade:` header value into [`ProtocolVersion`] tokens.
pub fn parse_upgrade_versions(header: &str) -> Result<Vec<ProtocolVersion>, OverlayError> {
    let mut versions = Vec::new();
    for token in header.split(',') {
        let trimmed = token.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(v) = trimmed.parse::<ProtocolVersion>() {
            versions.push(v);
        }
    }
    if versions.is_empty() {
        return Err(OverlayError::Handshake(format!(
            "no valid XRPL protocol version in Upgrade header `{header}`"
        )));
    }
    Ok(versions)
}

/// Selects the highest protocol version common to both `peer_versions` and `supported`.
#[must_use]
pub fn negotiate_protocol_version(
    peer_versions: &[ProtocolVersion],
    supported: &[ProtocolVersion],
) -> Option<ProtocolVersion> {
    peer_versions
        .iter()
        .copied()
        .filter(|v| supported.contains(v))
        .max()
}

/// Returns the current Ripple epoch timestamp (seconds since `2000-01-01T00:00:00Z`).
#[must_use]
pub fn ripple_epoch_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs().saturating_sub(RIPPLE_EPOCH_UNIX_OFFSET))
        .unwrap_or(0)
}

/// Computes `rippled`'s TLS `sharedValue` from `SSL_get_finished` and `SSL_get_peer_finished`
/// messages (`Handshake.cpp:136-182`).
///
/// Requires both finished messages to be at least 12 bytes, computes `SHA-512` of each,
/// XORs the two 64-byte digests, rejects an all-zero XOR, and returns `sha512_half(xor)`.
pub fn make_shared_value_from_tls_finished(
    local_finished: &[u8],
    peer_finished: &[u8],
) -> Result<Hash256, OverlayError> {
    const MIN_FINISHED_LEN: usize = 12;
    if local_finished.len() < MIN_FINISHED_LEN || peer_finished.len() < MIN_FINISHED_LEN {
        return Err(OverlayError::Handshake(
            "TLS finished message shorter than 12 bytes".to_owned(),
        ));
    }
    let cookie1 = xrpl_crypto::keys::Zeroizing::new(sha512_full(local_finished));
    let cookie2 = xrpl_crypto::keys::Zeroizing::new(sha512_full(peer_finished));
    let mut xored = xrpl_crypto::keys::Zeroizing::new([0u8; 64]);
    let mut all_zero = true;
    for idx in 0..64 {
        let b = cookie1[idx] ^ cookie2[idx];
        if b != 0 {
            all_zero = false;
        }
        xored[idx] = b;
    }
    if all_zero {
        return Err(OverlayError::Handshake(
            "identical TLS finished messages produce zero shared cookie".to_owned(),
        ));
    }
    Ok(Hash256::sha512_half(&*xored))
}

/// Derives a deterministic 32-byte shared session cookie for a plaintext TCP connection
/// from the canonicalized `(addr_a, addr_b)` endpoint pair.
#[must_use]
pub fn derive_tcp_session_cookie(addr_a: SocketAddr, addr_b: SocketAddr) -> Hash256 {
    let enc_a = encode_socket_addr(addr_a);
    let enc_b = encode_socket_addr(addr_b);
    let (first, second) = if enc_a <= enc_b {
        (&enc_a, &enc_b)
    } else {
        (&enc_b, &enc_a)
    };
    Hash256(sha512_half_chunks(&[
        b"XRPL/TCP-SESSION",
        first.as_slice(),
        second.as_slice(),
    ]))
}

fn encode_socket_addr(addr: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(19);
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(4);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(6);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
    out
}

/// Signs the 32-byte `shared_cookie` using `sign_digest` (matching `rippled` `Handshake.cpp:207`)
/// and returns the Base64-encoded DER signature.
pub fn sign_session_cookie(
    private_key: &NodePrivateKey,
    shared_cookie: &Hash256,
) -> Result<String, OverlayError> {
    let sig = private_key.sign_digest(shared_cookie.as_bytes())?;
    Ok(encode_base64(sig.as_bytes()))
}

/// Verifies a Base64 (or hex) `Session-Signature` against a Secp256k1 or Ed25519
/// `NodePublicKey` and 32-byte `shared_cookie`.
pub fn verify_session_cookie(
    public_key: &NodePublicKey,
    shared_cookie: &Hash256,
    signature_header: &str,
) -> Result<bool, OverlayError> {
    let verify_raw = |raw: &[u8]| match public_key.key_type() {
        KeyType::Secp256k1 => public_key.verify_digest(shared_cookie.as_bytes(), raw, false),
        KeyType::Ed25519 => public_key.verify(shared_cookie.as_bytes(), raw),
    };
    let trimmed = signature_header.trim();
    if let Ok(raw) = decode_base64(trimmed) {
        if verify_raw(&raw) {
            return Ok(true);
        }
    }
    if trimmed.len() >= 128
        && trimmed.len().is_multiple_of(2)
        && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        if let Ok(raw) = hex::decode(trimmed) {
            return Ok(verify_raw(&raw));
        }
    }
    Ok(false)
}

/// Parses a `Closed-Ledger` or `Previous-Ledger` header accepting either 64-char hex or Base64.
pub fn parse_ledger_hash_header(value: &str) -> Result<Hash256, OverlayError> {
    let trimmed = value.trim();
    if trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        return trimmed
            .parse::<Hash256>()
            .map_err(|e| OverlayError::Handshake(format!("invalid hex ledger hash: {e}")));
    }
    let decoded = decode_base64(trimmed)
        .map_err(|_| OverlayError::Handshake(format!("invalid ledger hash header `{trimmed}`")))?;
    Hash256::from_slice(&decoded).map_err(|_| {
        OverlayError::Handshake(format!(
            "base64 ledger hash decoded to {} bytes (expected 32)",
            decoded.len()
        ))
    })
}

/// Configuration for performing inbound and outbound XRPL peer handshakes.
#[derive(Debug, Clone)]
pub struct HandshakeConfig {
    /// Local node Secp256k1 public key (`n9...`).
    pub local_public_key: NodePublicKey,
    /// Local node private key.
    pub local_private_key: NodePrivateKey,
    /// Optional XRPL network ID (`Network-ID` header).
    pub network_id: Option<u32>,
    /// Optional explicit 32-byte shared cookie (overrides TCP endpoint derivation).
    pub shared_cookie: Option<Hash256>,
    /// Local closed ledger hash (`Closed-Ledger` header).
    pub closed_ledger: Option<Hash256>,
    /// Local previous ledger hash (`Previous-Ledger` header).
    pub previous_ledger: Option<Hash256>,
    /// Supported protocol versions in preference order.
    pub supported_versions: Vec<ProtocolVersion>,
    /// `User-Agent` / `Server` string.
    pub user_agent: String,
    /// Optional explicit Ripple epoch seconds for `Network-Time` check/emission.
    /// When `None`, uses current system clock in Ripple epoch.
    pub local_network_time: Option<u64>,
    /// Maximum tolerated `Network-Time` skew in seconds (default `20`).
    pub max_clock_skew_secs: u64,
    /// Maximum allowed HTTP header block size in bytes (default `16 KiB`).
    pub max_header_bytes: usize,
    /// Optional instance cookie sent in `Instance-Cookie`.
    pub instance_cookie: u64,
    /// Whether to advertise and negotiate `txrr2=1` in `X-Protocol-Ctl` (default `true`).
    pub txrr2_enabled: bool,
}

impl HandshakeConfig {
    /// Creates a [`HandshakeConfig`] with `rippled`-compatible defaults.
    #[must_use]
    pub fn new(local_public_key: NodePublicKey, local_private_key: NodePrivateKey) -> Self {
        Self {
            local_public_key,
            local_private_key,
            network_id: None,
            shared_cookie: None,
            closed_ledger: None,
            previous_ledger: None,
            supported_versions: vec![ProtocolVersion::V2_3, ProtocolVersion::V2_2],
            user_agent: "challenger/0.1.0".to_owned(),
            local_network_time: None,
            max_clock_skew_secs: DEFAULT_MAX_CLOCK_SKEW_SECS,
            max_header_bytes: DEFAULT_MAX_HEADER_BYTES,
            instance_cookie: 1,
            txrr2_enabled: true,
        }
    }
}

/// Verified metadata extracted from a peer's HTTP/1.1 Upgrade handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerHandshakeInfo {
    /// Authenticated Secp256k1 node public key.
    pub public_key: NodePublicKey,
    /// Negotiated XRPL protocol version.
    pub protocol_version: ProtocolVersion,
    /// Peer `Network-ID` if provided.
    pub network_id: Option<u32>,
    /// Peer `Network-Time` (Ripple epoch seconds) if provided.
    pub network_time: Option<u64>,
    /// Peer `Closed-Ledger` hash if provided.
    pub closed_ledger: Option<Hash256>,
    /// Peer `Previous-Ledger` hash if provided.
    pub previous_ledger: Option<Hash256>,
    /// Peer `Instance-Cookie` if provided.
    pub instance_cookie: Option<u64>,
    /// Peer `User-Agent` or `Server` header if provided.
    pub user_agent: Option<String>,
    /// Shared 32-byte cookie used to authenticate `Session-Signature`.
    pub shared_cookie: Hash256,
    /// Whether both peers negotiated `txrr2=1` (Adaptive Push-Pull Compact Transaction Gossip).
    pub txrr2_enabled: bool,
    /// Whether both peers negotiated `txzstd=1` (zstd-compressed `TMTransactions` field 2).
    pub txzstd_enabled: bool,
}

/// Parses an `X-Protocol-Ctl` header value and returns `true` if `txrr2=1` is advertised.
#[must_use]
pub fn parse_protocol_ctl_txrr2(header: &str) -> bool {
    header
        .split([';', ','])
        .any(|tok| tok.trim().eq_ignore_ascii_case("txrr2=1"))
}

/// Parses an `X-Protocol-Ctl` header value and returns `true` if `txzstd=1` is advertised.
#[must_use]
pub fn parse_protocol_ctl_txzstd(header: &str) -> bool {
    header
        .split([';', ','])
        .any(|tok| tok.trim().eq_ignore_ascii_case("txzstd=1"))
}

/// Derives the per-link 128-bit SipHash-2-4 key for `txrr2=1` short transaction IDs
/// from the negotiated 32-byte session `shared_cookie`.
#[must_use]
pub fn derive_txrr2_key(shared_cookie: &Hash256) -> [u8; 16] {
    let digest = sha512_half_chunks(&[b"TXRR2_SHORTID\0", shared_cookie.as_bytes()]);
    let mut key = [0u8; 16];
    key.copy_from_slice(&digest[..16]);
    key
}

#[inline]
fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

/// Standard SipHash-2-4 (Aumasson & Bernstein) over an arbitrary byte slice with a 128-bit key.
#[must_use]
pub fn siphash_2_4(key: &[u8; 16], data: &[u8]) -> u64 {
    let k0 = u64::from_le_bytes(key[0..8].try_into().expect("8-byte k0"));
    let k1 = u64::from_le_bytes(key[8..16].try_into().expect("8-byte k1"));
    let mut v0 = 0x736f_6d65_7073_6575u64 ^ k0;
    let mut v1 = 0x646f_7261_6e64_6f6du64 ^ k1;
    let mut v2 = 0x6c79_6765_6e65_7261u64 ^ k0;
    let mut v3 = 0x7465_6462_7974_6573u64 ^ k1;

    let (chunks, rem) = data.as_chunks::<8>();
    for chunk in chunks {
        let m = u64::from_le_bytes(*chunk);
        v3 ^= m;
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }

    let mut b = ((data.len() as u64) & 0xff) << 56;
    for (i, &byte) in rem.iter().enumerate() {
        b |= u64::from(byte) << (i * 8);
    }
    v3 ^= b;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;

    v2 ^= 0xff;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);

    v0 ^ v1 ^ v2 ^ v3
}

/// Computes the salted per-link 64-bit short transaction ID for `tx_hash` using SipHash-2-4.
#[must_use]
pub fn short_tx_id(key: &[u8; 16], tx_hash: &Hash256) -> u64 {
    siphash_2_4(key, tx_hash.as_bytes())
}

/// Result of a completed HTTP/1.1 Upgrade handshake, including any trailing bytes
/// already buffered after `\r\n\r\n`.
#[derive(Debug)]
pub struct HandshakeOutcome {
    /// Authenticated peer information.
    pub peer: PeerHandshakeInfo,
    /// Any bytes read beyond the HTTP header terminator (`\r\n\r\n`).
    pub leftover: BytesMut,
}

/// Performs an outbound client HTTP/1.1 Upgrade handshake over `stream`.
pub async fn perform_outbound_handshake<S>(
    stream: &mut S,
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    config: &HandshakeConfig,
) -> Result<HandshakeOutcome, OverlayError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    validate_local_key(&config.local_public_key)?;
    let shared_cookie = config
        .shared_cookie
        .unwrap_or_else(|| derive_tcp_session_cookie(local_addr, peer_addr));

    let req = format_upgrade_request(config, &shared_cookie)?;
    stream.write_all(req.as_bytes()).await?;
    stream.flush().await?;

    let (head_bytes, leftover) = read_http_head(stream, config.max_header_bytes).await?;
    let (status_line, headers) = parse_http_head(&head_bytes)?;
    verify_response_status(&status_line)?;
    verify_common_upgrade_headers(&headers)?;

    let upgrade_hdr = get_header(&headers, "upgrade")
        .ok_or_else(|| OverlayError::Handshake("missing Upgrade header in response".to_owned()))?;
    let peer_versions = parse_upgrade_versions(upgrade_hdr)?;
    if peer_versions.len() != 1 {
        return Err(OverlayError::Handshake(format!(
            "server response must select exactly one protocol version, got `{upgrade_hdr}`"
        )));
    }
    let negotiated = negotiate_protocol_version(&peer_versions, &config.supported_versions)
        .ok_or_else(|| {
            OverlayError::Handshake(format!("unsupported server protocol `{upgrade_hdr}`"))
        })?;

    let peer = verify_peer_headers(&headers, negotiated, shared_cookie, config)?;
    Ok(HandshakeOutcome { peer, leftover })
}

pub(crate) async fn read_inbound_handshake_request<S>(
    stream: &mut S,
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    config: &HandshakeConfig,
) -> Result<(ProtocolVersion, HandshakeOutcome), OverlayError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    validate_local_key(&config.local_public_key)?;
    let (head_bytes, leftover) = read_http_head(stream, config.max_header_bytes).await?;

    let parsed = parse_http_head(&head_bytes);
    let (request_line, headers) = match parsed {
        Ok(v) => v,
        Err(e) => {
            let _ = write_error_response(stream, 400, "Bad Request", &e.to_string()).await;
            return Err(e);
        }
    };

    let result: Result<(ProtocolVersion, PeerHandshakeInfo), OverlayError> = (|| {
        verify_request_line(&request_line)?;
        verify_common_upgrade_headers(&headers)?;

        let upgrade_hdr = get_header(&headers, "upgrade").ok_or_else(|| {
            OverlayError::Handshake("missing Upgrade header in request".to_owned())
        })?;
        let peer_versions = parse_upgrade_versions(upgrade_hdr)?;
        let negotiated = negotiate_protocol_version(&peer_versions, &config.supported_versions)
            .ok_or_else(|| {
                OverlayError::Handshake(format!(
                    "no mutually supported XRPL protocol version in `{upgrade_hdr}`"
                ))
            })?;

        let shared_cookie = resolve_inbound_cookie(local_addr, peer_addr, config);
        let peer = verify_peer_headers(&headers, negotiated, shared_cookie, config)?;
        Ok((negotiated, peer))
    })();

    let (negotiated, peer) = match result {
        Ok(v) => v,
        Err(e) => {
            let _ = write_error_response(stream, 400, "Bad Request", &e.to_string()).await;
            return Err(e);
        }
    };

    Ok((negotiated, HandshakeOutcome { peer, leftover }))
}

pub(crate) async fn write_inbound_upgrade_response<S>(
    stream: &mut S,
    config: &HandshakeConfig,
    negotiated: ProtocolVersion,
    shared_cookie: &Hash256,
) -> Result<(), OverlayError>
where
    S: AsyncWrite + Unpin,
{
    let resp = format_upgrade_response(config, negotiated, shared_cookie)?;
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

/// Performs an inbound server HTTP/1.1 Upgrade handshake over `stream`.
///
/// Sends `HTTP/1.1 400 Bad Request` on invalid handshakes before returning `Err`.
pub async fn perform_inbound_handshake<S>(
    stream: &mut S,
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    config: &HandshakeConfig,
) -> Result<HandshakeOutcome, OverlayError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (negotiated, outcome) =
        read_inbound_handshake_request(stream, local_addr, peer_addr, config).await?;
    write_inbound_upgrade_response(stream, config, negotiated, &outcome.peer.shared_cookie).await?;
    Ok(outcome)
}

/// Sends an `HTTP/1.1 503 Service Unavailable` JSON redirect response when peer slots are full.
pub async fn write_service_unavailable<S>(
    stream: &mut S,
    peer_ips: &[SocketAddr],
) -> Result<(), OverlayError>
where
    S: AsyncWrite + Unpin,
{
    let ips_json: Vec<String> = peer_ips.iter().map(|a| format!("\"{a}\"")).collect();
    let body = format!("{{\"peer-ips\":[{}]}}", ips_json.join(","));
    let resp = format!(
        "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

async fn write_error_response<S>(
    stream: &mut S,
    code: u16,
    reason: &str,
    detail: &str,
) -> Result<(), OverlayError>
where
    S: AsyncWrite + Unpin,
{
    let safe_detail: String = detail
        .chars()
        .filter(|c| *c != '\r' && *c != '\n')
        .take(120)
        .collect();
    let resp = format!(
        "HTTP/1.1 {code} {reason} ({safe_detail})\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.flush().await?;
    Ok(())
}

fn validate_local_key(pk: &NodePublicKey) -> Result<(), OverlayError> {
    if pk.key_type() != KeyType::Secp256k1 {
        return Err(OverlayError::Handshake(
            "local node key must be Secp256k1 for XRPL overlay handshake".to_owned(),
        ));
    }
    Ok(())
}

fn resolve_inbound_cookie(
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
    config: &HandshakeConfig,
) -> Hash256 {
    config
        .shared_cookie
        .unwrap_or_else(|| derive_tcp_session_cookie(local_addr, peer_addr))
}

fn validate_header_value_no_breaks(value: &str, field: &str) -> Result<(), OverlayError> {
    if value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == b'\0')
    {
        return Err(OverlayError::Handshake(format!(
            "{field} contains forbidden CR, LF, or NUL character"
        )));
    }
    Ok(())
}

fn format_upgrade_request(
    config: &HandshakeConfig,
    shared_cookie: &Hash256,
) -> Result<String, OverlayError> {
    validate_header_value_no_breaks(&config.user_agent, "User-Agent")?;
    let upgrade_list = if config.supported_versions.is_empty() {
        "XRPL/2.2".to_owned()
    } else {
        config
            .supported_versions
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ")
    };
    let sig_b64 = sign_session_cookie(&config.local_private_key, shared_cookie)?;
    let net_time = config.local_network_time.unwrap_or_else(ripple_epoch_now);

    let mut out = String::with_capacity(512);
    out.push_str("GET / HTTP/1.1\r\n");
    out.push_str(&format!("User-Agent: {}\r\n", config.user_agent));
    out.push_str(&format!("Upgrade: {upgrade_list}\r\n"));
    out.push_str("Connection: Upgrade\r\n");
    out.push_str("Connect-As: Peer\r\n");
    out.push_str("Crawl: private\r\n");
    if config.txrr2_enabled {
        out.push_str("X-Protocol-Ctl: txrr2=1;txzstd=1\r\n");
    } else {
        out.push_str("X-Protocol-Ctl: txzstd=1\r\n");
    }
    if let Some(net_id) = config.network_id {
        out.push_str(&format!("Network-ID: {net_id}\r\n"));
    }
    out.push_str(&format!("Network-Time: {net_time}\r\n"));
    out.push_str(&format!("Public-Key: {}\r\n", config.local_public_key));
    out.push_str(&format!("Session-Signature: {sig_b64}\r\n"));
    out.push_str(&format!("Instance-Cookie: {}\r\n", config.instance_cookie));
    append_ledger_headers(&mut out, config);
    out.push_str("\r\n");
    Ok(out)
}

fn format_upgrade_response(
    config: &HandshakeConfig,
    negotiated: ProtocolVersion,
    shared_cookie: &Hash256,
) -> Result<String, OverlayError> {
    validate_header_value_no_breaks(&config.user_agent, "Server")?;
    let sig_b64 = sign_session_cookie(&config.local_private_key, shared_cookie)?;
    let net_time = config.local_network_time.unwrap_or_else(ripple_epoch_now);

    let mut out = String::with_capacity(512);
    out.push_str("HTTP/1.1 101 Switching Protocols\r\n");
    out.push_str("Connection: Upgrade\r\n");
    out.push_str(&format!("Upgrade: {negotiated}\r\n"));
    out.push_str("Connect-As: Peer\r\n");
    out.push_str(&format!("Server: {}\r\n", config.user_agent));
    out.push_str("Crawl: private\r\n");
    if config.txrr2_enabled {
        out.push_str("X-Protocol-Ctl: txrr2=1;txzstd=1\r\n");
    } else {
        out.push_str("X-Protocol-Ctl: txzstd=1\r\n");
    }
    if let Some(net_id) = config.network_id {
        out.push_str(&format!("Network-ID: {net_id}\r\n"));
    }
    out.push_str(&format!("Network-Time: {net_time}\r\n"));
    out.push_str(&format!("Public-Key: {}\r\n", config.local_public_key));
    out.push_str(&format!("Session-Signature: {sig_b64}\r\n"));
    out.push_str(&format!("Instance-Cookie: {}\r\n", config.instance_cookie));
    append_ledger_headers(&mut out, config);
    out.push_str("\r\n");
    Ok(out)
}

fn append_ledger_headers(out: &mut String, config: &HandshakeConfig) {
    if let Some(closed) = config.closed_ledger {
        out.push_str(&format!(
            "Closed-Ledger: {}\r\n",
            hex::encode_upper(closed.as_bytes())
        ));
        if let Some(prev) = config.previous_ledger {
            out.push_str(&format!(
                "Previous-Ledger: {}\r\n",
                hex::encode_upper(prev.as_bytes())
            ));
        }
    }
}

async fn read_http_head<S>(
    stream: &mut S,
    max_header_bytes: usize,
) -> Result<(Vec<u8>, BytesMut), OverlayError>
where
    S: AsyncRead + Unpin,
{
    let mut buf = BytesMut::with_capacity(1024);
    let mut chunk = [0u8; 1024];

    loop {
        if let Some(end) = find_header_end(&buf) {
            if end > max_header_bytes {
                return Err(OverlayError::Handshake(format!(
                    "HTTP handshake headers exceed {max_header_bytes} bytes"
                )));
            }
            let head = buf[..end].to_vec();
            let leftover = buf.split_off(end);
            return Ok((head, leftover));
        }
        if buf.len() >= max_header_bytes {
            return Err(OverlayError::Handshake(format!(
                "HTTP handshake headers exceed {max_header_bytes} bytes"
            )));
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            return Err(OverlayError::Handshake(
                "unexpected EOF during HTTP handshake".to_owned(),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.first() == Some(&0x16) {
            return Err(OverlayError::Handshake(
                "received TLS handshake on plaintext overlay port".to_owned(),
            ));
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| idx + 4)
}

fn parse_http_head(head_bytes: &[u8]) -> Result<(String, HashMap<String, String>), OverlayError> {
    let text = std::str::from_utf8(head_bytes).map_err(|_| {
        OverlayError::Handshake("HTTP handshake headers contain invalid UTF-8".to_owned())
    })?;
    let trimmed = text.trim_end_matches("\r\n");
    let mut lines = trimmed.split("\r\n");
    let start_line_raw = lines
        .next()
        .ok_or_else(|| OverlayError::Handshake("empty HTTP handshake".to_owned()))?;
    validate_header_value_no_breaks(start_line_raw, "HTTP start line")?;
    let start_line = start_line_raw.to_owned();

    let mut headers = HashMap::new();
    for line in lines {
        validate_header_value_no_breaks(line, "HTTP header line")?;
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or_else(|| {
            OverlayError::Handshake(format!("malformed HTTP header line `{line}`"))
        })?;
        let trimmed_name = name.trim();
        if trimmed_name.is_empty() || trimmed_name.bytes().any(|b| b <= 0x20 || b == 0x7F) {
            return Err(OverlayError::Handshake(format!(
                "invalid HTTP header name `{name}`"
            )));
        }
        let key = trimmed_name.to_ascii_lowercase();
        let val = value.trim().to_owned();
        headers
            .entry(key)
            .and_modify(|existing: &mut String| {
                existing.push_str(", ");
                existing.push_str(&val);
            })
            .or_insert(val);
    }

    Ok((start_line, headers))
}

fn get_header<'a>(headers: &'a HashMap<String, String>, name: &str) -> Option<&'a str> {
    headers.get(name).map(String::as_str)
}

fn verify_request_line(line: &str) -> Result<(), OverlayError> {
    let mut parts = line.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| OverlayError::Handshake("missing HTTP method".to_owned()))?;
    let _target = parts
        .next()
        .ok_or_else(|| OverlayError::Handshake("missing HTTP request target".to_owned()))?;
    let version = parts
        .next()
        .ok_or_else(|| OverlayError::Handshake("missing HTTP version".to_owned()))?;
    if parts.next().is_some() {
        return Err(OverlayError::Handshake(format!(
            "invalid HTTP request line `{line}`"
        )));
    }
    if method != "GET" {
        return Err(OverlayError::Handshake(format!(
            "expected GET request, got `{method}`"
        )));
    }
    verify_http_11_or_higher(version)
}

fn verify_response_status(line: &str) -> Result<(), OverlayError> {
    let mut parts = line.splitn(3, ' ');
    let version = parts
        .next()
        .ok_or_else(|| OverlayError::Handshake("missing HTTP version in response".to_owned()))?;
    let code = parts
        .next()
        .ok_or_else(|| OverlayError::Handshake("missing HTTP status code".to_owned()))?;
    verify_http_11_or_higher(version)?;
    if code != "101" {
        let rest = parts.next().unwrap_or("");
        return Err(OverlayError::Handshake(format!(
            "expected HTTP 101 Switching Protocols, got `{code} {rest}`"
        )));
    }
    Ok(())
}

fn verify_http_11_or_higher(version: &str) -> Result<(), OverlayError> {
    let rest = version
        .strip_prefix("HTTP/")
        .ok_or_else(|| OverlayError::Handshake(format!("invalid HTTP version `{version}`")))?;
    let (maj_str, min_str) = rest
        .split_once('.')
        .ok_or_else(|| OverlayError::Handshake(format!("invalid HTTP version `{version}`")))?;
    if maj_str.is_empty()
        || min_str.is_empty()
        || !maj_str.bytes().all(|b| b.is_ascii_digit())
        || !min_str.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(OverlayError::Handshake(format!(
            "invalid HTTP version `{version}`"
        )));
    }
    if (maj_str.len() > 1 && maj_str.starts_with('0'))
        || (min_str.len() > 1 && min_str.starts_with('0'))
    {
        return Err(OverlayError::Handshake(format!(
            "leading zeros in HTTP version `{version}`"
        )));
    }
    let maj: u16 = maj_str
        .parse()
        .map_err(|_| OverlayError::Handshake(format!("invalid HTTP version `{version}`")))?;
    let min: u16 = min_str
        .parse()
        .map_err(|_| OverlayError::Handshake(format!("invalid HTTP version `{version}`")))?;
    if maj < 1 || (maj == 1 && min < 1) {
        return Err(OverlayError::Handshake(format!(
            "HTTP/1.1 or higher required, got `{version}`"
        )));
    }
    Ok(())
}

fn verify_common_upgrade_headers(headers: &HashMap<String, String>) -> Result<(), OverlayError> {
    let conn = get_header(headers, "connection")
        .ok_or_else(|| OverlayError::Handshake("missing Connection header".to_owned()))?;
    if !header_contains_token_ci(conn, "upgrade") {
        return Err(OverlayError::Handshake(format!(
            "Connection header must contain `Upgrade`, got `{conn}`"
        )));
    }

    let connect_as = get_header(headers, "connect-as")
        .ok_or_else(|| OverlayError::Handshake("missing Connect-As header".to_owned()))?;
    if !header_contains_token_ci(connect_as, "peer") {
        return Err(OverlayError::Handshake(format!(
            "Connect-As header must contain `Peer`, got `{connect_as}`"
        )));
    }

    Ok(())
}

fn header_contains_token_ci(header: &str, expected: &str) -> bool {
    header
        .split(',')
        .any(|tok| tok.trim().eq_ignore_ascii_case(expected))
}

fn parse_ascii_u32(s: &str, header_name: &str) -> Result<u32, OverlayError> {
    let trimmed = s.trim();
    if trimmed.is_empty()
        || !trimmed.bytes().all(|b| b.is_ascii_digit())
        || (trimmed.len() > 1 && trimmed.starts_with('0'))
    {
        return Err(OverlayError::Handshake(format!(
            "invalid {header_name} `{s}`"
        )));
    }
    trimmed
        .parse::<u32>()
        .map_err(|_| OverlayError::Handshake(format!("invalid {header_name} `{s}`")))
}

fn parse_ascii_u64(s: &str, header_name: &str) -> Result<u64, OverlayError> {
    let trimmed = s.trim();
    if trimmed.is_empty()
        || !trimmed.bytes().all(|b| b.is_ascii_digit())
        || (trimmed.len() > 1 && trimmed.starts_with('0'))
    {
        return Err(OverlayError::Handshake(format!(
            "invalid {header_name} `{s}`"
        )));
    }
    trimmed
        .parse::<u64>()
        .map_err(|_| OverlayError::Handshake(format!("invalid {header_name} `{s}`")))
}

fn verify_peer_headers(
    headers: &HashMap<String, String>,
    negotiated: ProtocolVersion,
    shared_cookie: Hash256,
    config: &HandshakeConfig,
) -> Result<PeerHandshakeInfo, OverlayError> {
    let network_id = if let Some(nid_str) = get_header(headers, "network-id") {
        let nid = parse_ascii_u32(nid_str, "Network-ID")?;
        if let Some(expected_nid) = config.network_id {
            if nid != expected_nid {
                return Err(OverlayError::Handshake(format!(
                    "Network-ID mismatch: peer {nid} != local {expected_nid}"
                )));
            }
        }
        Some(nid)
    } else {
        if let Some(expected_nid) = config.network_id {
            if expected_nid > 1024 {
                return Err(OverlayError::Handshake(format!(
                    "missing required Network-ID header (expected {expected_nid})"
                )));
            }
        }
        None
    };

    let network_time = if let Some(nt_str) = get_header(headers, "network-time") {
        let peer_time = parse_ascii_u64(nt_str, "Network-Time")?;
        let local_time = config.local_network_time.unwrap_or_else(ripple_epoch_now);
        if peer_time.abs_diff(local_time) > config.max_clock_skew_secs {
            return Err(OverlayError::Handshake(format!(
                "peer Network-Time skew exceeds {}s (peer={peer_time}, local={local_time})",
                config.max_clock_skew_secs
            )));
        }
        Some(peer_time)
    } else {
        None
    };

    let pk_str = get_header(headers, "public-key")
        .ok_or_else(|| OverlayError::Handshake("missing Public-Key header".to_owned()))?;
    let public_key = NodePublicKey::from_base58(pk_str.trim())
        .map_err(|e| OverlayError::Handshake(format!("invalid Public-Key `{pk_str}`: {e}")))?;
    if public_key.key_type() != KeyType::Secp256k1 {
        return Err(OverlayError::Handshake(
            "peer Public-Key must be secp256k1".to_owned(),
        ));
    }

    let sig_str = get_header(headers, "session-signature")
        .ok_or_else(|| OverlayError::Handshake("missing Session-Signature header".to_owned()))?;
    if !verify_session_cookie(&public_key, &shared_cookie, sig_str)? {
        return Err(OverlayError::Handshake(
            "Session-Signature verification failed".to_owned(),
        ));
    }

    if public_key == config.local_public_key {
        return Err(OverlayError::SelfConnection);
    }

    let closed_ledger = get_header(headers, "closed-ledger")
        .map(parse_ledger_hash_header)
        .transpose()?;
    let previous_ledger = get_header(headers, "previous-ledger")
        .map(parse_ledger_hash_header)
        .transpose()?;
    if previous_ledger.is_some() && closed_ledger.is_none() {
        return Err(OverlayError::Handshake(
            "Previous-Ledger header provided without Closed-Ledger".to_owned(),
        ));
    }

    let instance_cookie = get_header(headers, "instance-cookie")
        .map(|s| parse_ascii_u64(s, "Instance-Cookie"))
        .transpose()?;

    let user_agent = get_header(headers, "user-agent")
        .or_else(|| get_header(headers, "server"))
        .map(str::to_owned);

    let txrr2_enabled = config.txrr2_enabled
        && get_header(headers, "x-protocol-ctl").is_some_and(parse_protocol_ctl_txrr2);
    let txzstd_enabled =
        get_header(headers, "x-protocol-ctl").is_some_and(parse_protocol_ctl_txzstd);

    Ok(PeerHandshakeInfo {
        public_key,
        protocol_version: negotiated,
        network_id,
        network_time,
        closed_ledger,
        previous_ledger,
        instance_cookie,
        user_agent,
        shared_cookie,
        txrr2_enabled,
        txzstd_enabled,
    })
}

/// Pure-Rust FIPS 180-4 SHA-512 (64-byte digest) used solely for `make_shared_value_from_tls_finished`
/// without adding external dependencies beyond `Cargo.toml`.
fn sha512_full(data: &[u8]) -> [u8; 64] {
    const H0: [u64; 8] = [
        0x6a09_e667_f3bc_c908,
        0xbb67_ae85_84ca_a73b,
        0x3c6e_f372_fe94_f82b,
        0xa54f_f53a_5f1d_36f1,
        0x510e_527f_ade6_82d1,
        0x9b05_688c_2b3e_6c1f,
        0x1f83_d9ab_fb41_bd6b,
        0x5be0_cd19_137e_2179,
    ];
    const K: [u64; 80] = [
        0x428a_2f98_d728_ae22,
        0x7137_4491_23ef_65cd,
        0xb5c0_fbcf_ec4d_3b2f,
        0xe9b5_dba5_8189_dbbc,
        0x3956_c25b_f348_b538,
        0x59f1_11f1_b605_d019,
        0x923f_82a4_af19_4f9b,
        0xab1c_5ed5_da6d_8118,
        0xd807_aa98_a303_0242,
        0x1283_5b01_4570_6fbe,
        0x2431_85be_4ee4_b28c,
        0x550c_7dc3_d5ff_b4e2,
        0x72be_5d74_f27b_896f,
        0x80de_b1fe_3b16_96b1,
        0x9bdc_06a7_25c7_1235,
        0xc19b_f174_cf69_2694,
        0xe49b_69c1_9ef1_4ad2,
        0xefbe_4786_384f_25e3,
        0x0fc1_9dc6_8b8c_d5b5,
        0x240c_a1cc_77ac_9c65,
        0x2de9_2c6f_592b_0275,
        0x4a74_84aa_6ea6_e483,
        0x5cb0_a9dc_bd41_fbd4,
        0x76f9_88da_8311_53b5,
        0x983e_5152_ee66_dfab,
        0xa831_c66d_2db4_3210,
        0xb003_27c8_98fb_213f,
        0xbf59_7fc7_beef_0ee4,
        0xc6e0_0bf3_3da8_8fc2,
        0xd5a7_9147_930a_a725,
        0x06ca_6351_e003_826f,
        0x1429_2967_0a0e_6e70,
        0x27b7_0a85_46d2_2ffc,
        0x2e1b_2138_5c26_c926,
        0x4d2c_6dfc_5ac4_2aed,
        0x5338_0d13_9d95_b3df,
        0x650a_7354_8baf_63de,
        0x766a_0abb_3c77_b2a8,
        0x81c2_c92e_47ed_aee6,
        0x9272_2c85_1482_353b,
        0xa2bf_e8a1_4cf1_0364,
        0xa81a_664b_bc42_3001,
        0xc24b_8b70_d0f8_9791,
        0xc76c_51a3_0654_be30,
        0xd192_e819_d6ef_5218,
        0xd699_0624_5565_a910,
        0xf40e_3585_5771_202a,
        0x106a_a070_32bb_d1b8,
        0x19a4_c116_b8d2_d0c8,
        0x1e37_6c08_5141_ab53,
        0x2748_774c_df8e_eb99,
        0x34b0_bcb5_e19b_48a8,
        0x391c_0cb3_c5c9_5a63,
        0x4ed8_aa4a_e341_8acb,
        0x5b9c_ca4f_7763_e373,
        0x682e_6ff3_d6b2_b8a3,
        0x748f_82ee_5def_b2fc,
        0x78a5_636f_4317_2f60,
        0x84c8_7814_a1f0_ab72,
        0x8cc7_0208_1a64_39ec,
        0x90be_fffa_2363_1e28,
        0xa450_6ceb_de82_bde9,
        0xbef9_a3f7_b2c6_7915,
        0xc671_78f2_e372_532b,
        0xca27_3ece_ea26_619c,
        0xd186_b8c7_21c0_c207,
        0xeada_7dd6_cde0_eb1e,
        0xf57d_4f7f_ee6e_d178,
        0x06f0_67aa_7217_6fba,
        0x0a63_7dc5_a2c8_98a6,
        0x113f_9804_bef9_0dae,
        0x1b71_0b35_131c_471b,
        0x28db_77f5_2304_7d84,
        0x32ca_ab7b_40c7_2493,
        0x3c9e_be0a_15c9_bebc,
        0x431d_67c4_9c10_0d4c,
        0x4cc5_d4be_cb3e_42b6,
        0x597f_299c_fc65_7e2a,
        0x5fcb_6fab_3ad6_faec,
        0x6c44_198c_4a47_5817,
    ];

    let bit_len = (data.len() as u128) * 8;
    let mut padded = Vec::with_capacity(data.len() + 17 + 128);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 128) != 112 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut state = H0;
    let (blocks, _) = padded.as_chunks::<128>();
    for block in blocks {
        let mut w = [0u64; 80];
        let (words, _) = block.as_chunks::<8>();
        for (i, chunk) in words.iter().enumerate() {
            w[i] = u64::from_be_bytes(*chunk);
        }
        for i in 16..80 {
            let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
            let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..80 {
            let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut out = [0u8; 64];
    for (idx, word) in state.iter().enumerate() {
        out[idx * 8..(idx + 1) * 8].copy_from_slice(&word.to_be_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_crypto::sha512_half;

    #[test]
    fn base64_rfc4648_vectors_and_strict_padding() {
        assert_eq!(encode_base64(b""), "");
        assert_eq!(encode_base64(b"f"), "Zg==");
        assert_eq!(encode_base64(b"fo"), "Zm8=");
        assert_eq!(encode_base64(b"foo"), "Zm9v");
        assert_eq!(encode_base64(b"foob"), "Zm9vYg==");
        assert_eq!(encode_base64(b"fooba"), "Zm9vYmE=");
        assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");

        assert_eq!(decode_base64("Zm9vYmFy").unwrap(), b"foobar");
        assert_eq!(decode_base64("Zg==").unwrap(), b"f");
        assert_eq!(decode_base64("Zm8=").unwrap(), b"fo");

        // Invalid length / characters / non-canonical trailing bits
        assert!(decode_base64("abc").is_err());
        assert!(decode_base64("ab=d").is_err());
        assert!(decode_base64("Zh==").is_err()); // non-zero trailing pad bits
        assert!(decode_base64("Zm9!").is_err());
    }

    #[test]
    fn sha512_full_matches_xrpl_crypto_half() {
        for msg in [
            b"".as_slice(),
            b"abc",
            b"XRPL/2.2 handshake TLS finished test payload exceeding 128 bytes to exercise multi-block padding!",
        ] {
            let full = sha512_full(msg);
            let half = sha512_half(msg);
            assert_eq!(&full[..32], &half);
        }
    }

    #[test]
    fn tls_shared_value_and_tcp_cookie_symmetry() {
        let f1 = b"finished-message-client-1234";
        let f2 = b"finished-message-server-5678";
        let sv_a = make_shared_value_from_tls_finished(f1, f2).unwrap();
        let sv_b = make_shared_value_from_tls_finished(f2, f1).unwrap();
        assert_eq!(sv_a, sv_b);

        // Identical finished messages -> error
        assert!(make_shared_value_from_tls_finished(f1, f1).is_err());
        // Too short -> error
        assert!(make_shared_value_from_tls_finished(b"short", f2).is_err());

        let a: SocketAddr = "127.0.0.1:51235".parse().unwrap();
        let b: SocketAddr = "127.0.0.1:41000".parse().unwrap();
        assert_eq!(
            derive_tcp_session_cookie(a, b),
            derive_tcp_session_cookie(b, a)
        );
    }

    #[test]
    fn protocol_version_and_numeric_header_strictness() {
        assert_eq!(
            "XRPL/2.2".parse::<ProtocolVersion>().unwrap(),
            ProtocolVersion::V2_2
        );
        assert_eq!(
            "XRPL/2.0".parse::<ProtocolVersion>().unwrap(),
            ProtocolVersion { major: 2, minor: 0 }
        );
        assert_eq!(
            "XRPL/10.3".parse::<ProtocolVersion>().unwrap(),
            ProtocolVersion {
                major: 10,
                minor: 3
            }
        );

        for invalid in [
            "XRPL/+2.2",
            "XRPL/-2.2",
            "XRPL/2.+2",
            "XRPL/02.2",
            "XRPL/2.02",
            "XRPL/2.00",
            "XRPL/1.9",
            "XRPL/ 2.2",
            "XRPL/2. 2",
        ] {
            assert!(
                invalid.parse::<ProtocolVersion>().is_err(),
                "expected `{invalid}` to be rejected"
            );
        }
        assert!(parse_upgrade_versions("XRPL/+2.2").is_err());
        assert!(parse_upgrade_versions("XRPL/02.2").is_err());

        assert_eq!(parse_ascii_u32("0", "Network-ID").unwrap(), 0);
        assert_eq!(parse_ascii_u32("42", "Network-ID").unwrap(), 42);
        assert!(parse_ascii_u32("00", "Network-ID").is_err());
        assert!(parse_ascii_u32("01", "Network-ID").is_err());
        assert!(parse_ascii_u32("+42", "Network-ID").is_err());
        assert!(parse_ascii_u32("-1", "Network-ID").is_err());

        assert_eq!(parse_ascii_u64("0", "Network-Time").unwrap(), 0);
        assert!(parse_ascii_u64("00", "Network-Time").is_err());
        assert!(parse_ascii_u64("01", "Network-Time").is_err());
        assert!(parse_ascii_u64("+100", "Network-Time").is_err());
        assert!(parse_ascii_u64("01", "Instance-Cookie").is_err());
        assert!(parse_ascii_u64("+1", "Instance-Cookie").is_err());

        assert!(verify_http_11_or_higher("HTTP/1.1").is_ok());
        assert!(verify_http_11_or_higher("HTTP/2.0").is_ok());
        assert!(verify_http_11_or_higher("HTTP/1.0").is_err());
        assert!(verify_http_11_or_higher("HTTP/01.1").is_err());
        assert!(verify_http_11_or_higher("HTTP/1.01").is_err());
        assert!(verify_http_11_or_higher("HTTP/02.0").is_err());
        assert!(verify_http_11_or_higher("HTTP/2.00").is_err());

        let (start_bad_http, _) = parse_http_head(b"GET / HTTP/01.1\r\nHost: x\r\n\r\n").unwrap();
        assert!(verify_request_line(&start_bad_http).is_err());

        let (start_bad_resp, _) =
            parse_http_head(b"HTTP/01.1 101 Switching Protocols\r\n\r\n").unwrap();
        assert!(verify_response_status(&start_bad_resp).is_err());
    }

    #[tokio::test]
    async fn inbound_handshake_rejects_leading_zeros_in_http_version_and_network_id() {
        use xrpl_crypto::Seed;
        let (pk_client, sk_client) = Seed::from_passphrase("lz-client")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_server, sk_server) = Seed::from_passphrase("lz-server")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let addr_a: SocketAddr = "127.0.0.1:51235".parse().unwrap();
        let addr_b: SocketAddr = "127.0.0.1:41234".parse().unwrap();
        let cookie = derive_tcp_session_cookie(addr_a, addr_b);
        let sig = sign_session_cookie(&sk_client, &cookie).unwrap();
        let now = ripple_epoch_now();
        let server_cfg = HandshakeConfig::new(pk_server, sk_server);

        let bad_http_req = format!(
            "GET / HTTP/01.1\r\n\
             Upgrade: XRPL/2.2\r\n\
             Connection: Upgrade\r\n\
             Connect-As: Peer\r\n\
             Public-Key: {pk_client}\r\n\
             Session-Signature: {sig}\r\n\
             Network-Time: {now}\r\n\r\n"
        );
        let (mut cs1, mut ss1) = tokio::io::duplex(4096);
        cs1.write_all(bad_http_req.as_bytes()).await.unwrap();
        cs1.flush().await.unwrap();
        assert!(matches!(
            perform_inbound_handshake(&mut ss1, addr_a, addr_b, &server_cfg).await,
            Err(OverlayError::Handshake(_))
        ));

        let bad_nid_req = format!(
            "GET / HTTP/1.1\r\n\
             Upgrade: XRPL/2.2\r\n\
             Connection: Upgrade\r\n\
             Connect-As: Peer\r\n\
             Public-Key: {pk_client}\r\n\
             Session-Signature: {sig}\r\n\
             Network-ID: 01\r\n\
             Network-Time: {now}\r\n\r\n"
        );
        let (mut cs2, mut ss2) = tokio::io::duplex(4096);
        cs2.write_all(bad_nid_req.as_bytes()).await.unwrap();
        cs2.flush().await.unwrap();
        assert!(matches!(
            perform_inbound_handshake(&mut ss2, addr_a, addr_b, &server_cfg).await,
            Err(OverlayError::Handshake(_))
        ));

        let valid_zero_nid_req = format!(
            "GET / HTTP/1.1\r\n\
             Upgrade: XRPL/2.2\r\n\
             Connection: Upgrade\r\n\
             Connect-As: Peer\r\n\
             Public-Key: {pk_client}\r\n\
             Session-Signature: {sig}\r\n\
             Network-ID: 0\r\n\
             Network-Time: {now}\r\n\r\n"
        );
        let (mut cs3, mut ss3) = tokio::io::duplex(4096);
        cs3.write_all(valid_zero_nid_req.as_bytes()).await.unwrap();
        cs3.flush().await.unwrap();
        let ok = perform_inbound_handshake(&mut ss3, addr_a, addr_b, &server_cfg)
            .await
            .unwrap();
        assert_eq!(ok.peer.network_id, Some(0));
    }

    #[test]
    fn http_head_rejects_bare_newlines_and_nul() {
        let bare_lf_val = b"GET / HTTP/1.1\r\nUser-Agent: evil\nSmuggled-Header: injected\r\n\r\n";
        assert!(parse_http_head(bare_lf_val).is_err());

        let bare_cr_val = b"GET / HTTP/1.1\r\nUser-Agent: evil\rSmuggled: x\r\n\r\n";
        assert!(parse_http_head(bare_cr_val).is_err());

        let bare_lf_start = b"GET / HTTP/1.1\nHost: x\r\n\r\n";
        assert!(parse_http_head(bare_lf_start).is_err());

        let nul_hdr = b"GET / HTTP/1.1\r\nUser-Agent: bad\0agent\r\n\r\n";
        assert!(parse_http_head(nul_hdr).is_err());

        let space_in_name = b"GET / HTTP/1.1\r\nBad Name: val\r\n\r\n";
        assert!(parse_http_head(space_in_name).is_err());
    }

    #[tokio::test]
    async fn user_agent_newline_rejected_in_handshake_formatting() {
        use xrpl_crypto::Seed;
        let (pk, sk) = Seed::from_passphrase("ua-test")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut cfg = HandshakeConfig::new(pk, sk);
        cfg.user_agent = "evil\r\nX-Injected: 1".to_owned();
        let cookie = Hash256([0x11; 32]);
        assert!(format_upgrade_request(&cfg, &cookie).is_err());
        assert!(format_upgrade_response(&cfg, ProtocolVersion::V2_2, &cookie).is_err());

        cfg.user_agent = "evil\nX-Injected: 1".to_owned();
        assert!(format_upgrade_request(&cfg, &cookie).is_err());
    }

    #[tokio::test]
    async fn forged_session_cookie_header_is_rejected() {
        use xrpl_crypto::Seed;
        let (pk_client, sk_client) = Seed::from_passphrase("forged-cookie-client")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_server, sk_server) = Seed::from_passphrase("forged-cookie-server")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();

        let forged_cookie = Hash256([0x77; 32]);
        let forged_sig = sign_session_cookie(&sk_client, &forged_cookie).unwrap();
        let now = ripple_epoch_now();

        let req = format!(
            "GET / HTTP/1.1\r\n\
             Upgrade: XRPL/2.2\r\n\
             Connection: Upgrade\r\n\
             Connect-As: Peer\r\n\
             Public-Key: {pk_client}\r\n\
             Session-Cookie: {}\r\n\
             Session-Signature: {forged_sig}\r\n\
             Network-Time: {now}\r\n\r\n",
            hex::encode_upper(forged_cookie.as_bytes())
        );

        let (mut cs, mut ss) = tokio::io::duplex(8192);
        cs.write_all(req.as_bytes()).await.unwrap();
        cs.flush().await.unwrap();

        let server_cfg = HandshakeConfig::new(pk_server, sk_server);
        let addr_a: SocketAddr = "127.0.0.1:51235".parse().unwrap();
        let addr_b: SocketAddr = "127.0.0.1:41234".parse().unwrap();
        let res = perform_inbound_handshake(&mut ss, addr_a, addr_b, &server_cfg).await;
        assert!(matches!(res, Err(OverlayError::Handshake(_))));
    }

    #[tokio::test]
    async fn read_http_head_preserves_coalesced_frame_near_max_header_bytes() {
        use crate::framing::{encode_frame, try_decode_frame, MessageType};
        use crate::messages::{PingType, ProtoMessage, TMPing};
        use xrpl_crypto::Seed;

        let (pk_client, sk_client) = Seed::from_passphrase("coalesced-client")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_server, sk_server) = Seed::from_passphrase("coalesced-server")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();

        let addr_server: SocketAddr = "127.0.0.1:51235".parse().unwrap();
        let addr_client: SocketAddr = "127.0.0.1:41234".parse().unwrap();
        let cookie = derive_tcp_session_cookie(addr_server, addr_client);
        let sig = sign_session_cookie(&sk_client, &cookie).unwrap();
        let now = ripple_epoch_now();

        let base_prefix = format!(
            "GET / HTTP/1.1\r\n\
             Upgrade: XRPL/2.2\r\n\
             Connection: Upgrade\r\n\
             Connect-As: Peer\r\n\
             Public-Key: {pk_client}\r\n\
             Session-Signature: {sig}\r\n\
             Network-Time: {now}\r\n\
             User-Agent: "
        );
        let suffix = "\r\n\r\n";
        let target_head_len = 16_350usize;
        let pad_len = target_head_len - base_prefix.len() - suffix.len();
        let mut raw_write = Vec::with_capacity(target_head_len + 103);
        raw_write.extend_from_slice(base_prefix.as_bytes());
        raw_write.resize(raw_write.len() + pad_len, b'A');
        raw_write.extend_from_slice(suffix.as_bytes());
        assert_eq!(raw_write.len(), 16_350);

        // Coalesce a 103-byte TMPing frame (6-byte header + 97-byte payload with unknown field).
        let ping_payload = {
            let mut w = crate::wire::ProtoWriter::new();
            w.write_varint_u32(1, 0);
            w.write_varint_u32(2, 777);
            w.write_bytes(99, &[0x5Au8; 89]); // 2 (tag 99) + 1 (len 89) + 89 = 92; total = 97 bytes
            assert_eq!(w.as_slice().len(), 97);
            w.into_bytes()
        };
        let mut frame_buf = BytesMut::new();
        encode_frame(MessageType::MtPing, &ping_payload, &mut frame_buf).unwrap();
        assert_eq!(frame_buf.len(), 103);
        raw_write.extend_from_slice(&frame_buf);
        assert_eq!(raw_write.len(), 16_453);

        let (mut cs, mut ss) = tokio::io::duplex(32 * 1024);
        // Split into 15,500B followed by 953B (850B header + 103B TMPing) so the single
        // 1024-byte read crosses `max_header_bytes` (16,384) with `n = 953 > remaining_cap = 884`.
        cs.write_all(&raw_write[..15_500]).await.unwrap();
        cs.flush().await.unwrap();
        let server_cfg = HandshakeConfig::new(pk_server, sk_server);
        let server_fut = perform_inbound_handshake(&mut ss, addr_server, addr_client, &server_cfg);
        let client_fut = async {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            cs.write_all(&raw_write[15_500..]).await.unwrap();
            cs.flush().await.unwrap();
        };
        let (outcome_res, ()) = tokio::join!(server_fut, client_fut);
        let mut outcome = outcome_res.unwrap();
        assert_eq!(outcome.leftover.len(), 103);

        let (ty, payload) = try_decode_frame(&mut outcome.leftover).unwrap().unwrap();
        assert_eq!(ty, MessageType::MtPing);
        let decoded = TMPing::decode_proto(&payload).unwrap();
        assert_eq!(decoded.ping_type, PingType::PtPing);
        assert_eq!(decoded.seq, Some(777));
        assert!(outcome.leftover.is_empty());

        // Also test single 16,453-byte write_all: leftover + remaining stream bytes == 103 bytes
        let (mut cs2, mut ss2) = tokio::io::duplex(32 * 1024);
        cs2.write_all(&raw_write).await.unwrap();
        cs2.flush().await.unwrap();
        let mut outcome2 =
            perform_inbound_handshake(&mut ss2, addr_server, addr_client, &server_cfg)
                .await
                .unwrap();
        while outcome2.leftover.len() < 103 {
            let mut tmp = [0u8; 256];
            let n = tokio::io::AsyncReadExt::read(&mut ss2, &mut tmp)
                .await
                .unwrap();
            assert!(n > 0, "lost coalesced bytes near max_header_bytes");
            outcome2.leftover.extend_from_slice(&tmp[..n]);
        }
        assert_eq!(outcome2.leftover.len(), 103);
        let (ty2, payload2) = try_decode_frame(&mut outcome2.leftover).unwrap().unwrap();
        assert_eq!(ty2, MessageType::MtPing);
        assert_eq!(TMPing::decode_proto(&payload2).unwrap().seq, Some(777));
    }

    #[tokio::test]
    async fn inbound_handshake_rejects_ed25519_peer_public_key() {
        use xrpl_crypto::Seed;

        let (pk_client, sk_client) = Seed::from_passphrase("ed25519-peer-client")
            .derive_node_keypair(KeyType::Ed25519)
            .unwrap();
        let (pk_server, sk_server) = Seed::from_passphrase("secp-server")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();

        let shared_cookie = Hash256(sha512_half(b"XRPL-PLAIN-TCP"));
        let mut server_cfg = HandshakeConfig::new(pk_server, sk_server);
        server_cfg.shared_cookie = Some(shared_cookie);

        let ed_sig = sk_client
            .as_secret_key()
            .sign_with_type(KeyType::Ed25519, shared_cookie.as_bytes())
            .unwrap();
        let sig_b64 = encode_base64(ed_sig.as_bytes());
        let sig_hex = hex::encode_upper(ed_sig.as_bytes());

        assert!(verify_session_cookie(&pk_client, &shared_cookie, &sig_b64).unwrap());
        assert!(verify_session_cookie(&pk_client, &shared_cookie, &sig_hex).unwrap());
        assert!(!verify_session_cookie(&pk_client, &Hash256([0x11; 32]), &sig_b64).unwrap());

        let now = ripple_epoch_now();
        let addr_a: SocketAddr = "127.0.0.1:51235".parse().unwrap();
        let addr_b: SocketAddr = "127.0.0.1:41234".parse().unwrap();

        let req = format!(
            "GET / HTTP/1.1\r\n\
             Upgrade: XRPL/2.2\r\n\
             Connection: Upgrade\r\n\
             Connect-As: Peer\r\n\
             Public-Key: {pk_client}\r\n\
             Session-Signature: {sig_b64}\r\n\
             Network-Time: {now}\r\n\r\n"
        );
        let (mut cs, mut ss) = tokio::io::duplex(4096);
        cs.write_all(req.as_bytes()).await.unwrap();
        cs.flush().await.unwrap();
        assert!(matches!(
            perform_inbound_handshake(&mut ss, addr_a, addr_b, &server_cfg).await,
            Err(OverlayError::Handshake(ref m)) if m.contains("secp256k1")
        ));
    }

    #[tokio::test]
    async fn omitted_network_id_rejected_above_1024_and_allowed_for_mainnet() {
        use xrpl_crypto::Seed;

        let (pk_client, sk_client) = Seed::from_passphrase("nid-omit-client")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let (pk_server, sk_server) = Seed::from_passphrase("nid-omit-server")
            .derive_node_keypair(KeyType::Secp256k1)
            .unwrap();
        let addr_a: SocketAddr = "127.0.0.1:51235".parse().unwrap();
        let addr_b: SocketAddr = "127.0.0.1:41234".parse().unwrap();
        let cookie = derive_tcp_session_cookie(addr_a, addr_b);
        let sig = sign_session_cookie(&sk_client, &cookie).unwrap();
        let now = ripple_epoch_now();

        let req_no_nid = format!(
            "GET / HTTP/1.1\r\n\
             Upgrade: XRPL/2.2\r\n\
             Connection: Upgrade\r\n\
             Connect-As: Peer\r\n\
             Public-Key: {pk_client}\r\n\
             Session-Signature: {sig}\r\n\
             Network-Time: {now}\r\n\r\n"
        );

        // Custom network (> 1024) must reject peer omitting Network-ID
        let mut custom_cfg = HandshakeConfig::new(pk_server, sk_server.clone());
        custom_cfg.network_id = Some(21337);
        let (mut cs1, mut ss1) = tokio::io::duplex(4096);
        cs1.write_all(req_no_nid.as_bytes()).await.unwrap();
        cs1.flush().await.unwrap();
        assert!(matches!(
            perform_inbound_handshake(&mut ss1, addr_a, addr_b, &custom_cfg).await,
            Err(OverlayError::Handshake(ref m)) if m.contains("missing required Network-ID")
        ));

        // Mainnet (0) allows omitting Network-ID for legacy compatibility
        let mut main_cfg = HandshakeConfig::new(pk_server, sk_server);
        main_cfg.network_id = Some(0);
        let (mut cs2, mut ss2) = tokio::io::duplex(4096);
        cs2.write_all(req_no_nid.as_bytes()).await.unwrap();
        cs2.flush().await.unwrap();
        let ok = perform_inbound_handshake(&mut ss2, addr_a, addr_b, &main_cfg)
            .await
            .unwrap();
        assert_eq!(ok.peer.network_id, None);
        assert!(!ok.peer.txrr2_enabled);
    }

    #[test]
    fn siphash_2_4_matches_reference_test_vectors() {
        // Official Aumasson & Bernstein SipHash-2-4 test vectors (Appendix A):
        // key = 00 01 02 ... 0f, msg = 00 01 ... (len - 1)
        let key: [u8; 16] = std::array::from_fn(|i| i as u8);
        let vectors: &[(usize, u64)] = &[
            (0, 0x726f_db47_dd0e_0e31),
            (1, 0x74f8_39c5_93dc_67fd),
            (2, 0x0d6c_8009_d9a9_4f5a),
            (3, 0x8567_6696_d7fb_7e2d),
            (4, 0xcf27_94e0_2771_87b7),
            (15, 0xa129_ca61_49be_45e5),
        ];
        for &(len, expected) in vectors {
            let msg: Vec<u8> = (0..len).map(|i| i as u8).collect();
            assert_eq!(
                siphash_2_4(&key, &msg),
                expected,
                "SipHash-2-4 mismatch for len={len}"
            );
        }

        // Verify short_tx_id is key-salted and deterministic.
        let tx_hash = Hash256([0xAB; 32]);
        let key_a = derive_txrr2_key(&Hash256([0x11; 32]));
        let key_b = derive_txrr2_key(&Hash256([0x22; 32]));
        assert_eq!(short_tx_id(&key_a, &tx_hash), short_tx_id(&key_a, &tx_hash));
        assert_ne!(short_tx_id(&key_a, &tx_hash), short_tx_id(&key_b, &tx_hash));
    }

    #[test]
    fn parse_protocol_ctl_txrr2_handles_semicolon_and_comma_tokens() {
        assert!(parse_protocol_ctl_txrr2("txrr2=1"));
        assert!(parse_protocol_ctl_txrr2("ledgerreplay=1;txrr=1;txrr2=1"));
        assert!(parse_protocol_ctl_txrr2("txrr=1, txrr2=1"));
        assert!(parse_protocol_ctl_txrr2("TXRR2=1"));
        assert!(!parse_protocol_ctl_txrr2("txrr=1;ledgerreplay=1"));
        assert!(!parse_protocol_ctl_txrr2("txrr2=0"));
        assert!(!parse_protocol_ctl_txrr2(""));
    }
}
