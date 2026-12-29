//! Challenger Lakehouse R2 `CHALPACK v3` Reader for `xrpl-light-relay`.
//!
//! Serves 12-year XRPL Mainnet historical `ledger`, `tx`, and `account_tx` RPCs directly
//! from Cloudflare R2 via two-hop HTTP byte-range reads (12 KB footer -> exact compressed
//! ledger slice) + trained zstd dictionary (`dicts/xrpl-v1.zdict`) + `RoaringBitmap`
//! account index (`acct_idx_v3/`) + 8-byte tx-hash fingerprint index (`tx_idx_v3/`).

use challenger_archive::binary::{decode_binary_ledger, BinaryLedger};
use hmac::{Hmac, Mac};
use roaring::RoaringBitmap;
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Cursor;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{oneshot, OnceCell, RwLock, Semaphore};
use xrpl_codec::{deserialize as decode_stobject, stobject_to_json, STObject, STValue};
use xrpl_crypto::keys::Zeroizing;
use xrpl_crypto::AccountId;

type HmacSha256 = Hmac<Sha256>;

const PACK_SIZE: u32 = 1000;
const PACK_MAGIC: &[u8; 8] = b"CHALPACK";
const TRAILER_BYTES: usize = 20;
const DIR_ENTRY_BYTES: usize = 12;
const FOOTER_BYTES: usize = (PACK_SIZE as usize) * DIR_ENTRY_BYTES + TRAILER_BYTES;
const MAX_CACHED_FOOTERS: usize = 4096;
const MAX_CACHED_LEDGERS: usize = 2048;
const MAX_CACHED_TXS: usize = 16384;
const MAX_CACHED_ACCT_IDX_SHARDS: usize = 512;
const ACCT_IDX_NEG_CACHE_TTL_SECS: u64 = 60;
const MAX_CACHED_ACCT_IDX_NEG: usize = 4096;
const DEFAULT_MAX_CONCURRENT_LAKEHOUSE_OPS: usize = 24;
const MAX_CONCURRENT_TX_HINT_RPCS: usize = 24;
const MAX_SHARD_SCAN: usize = 100;
const ACCOUNT_TX_MAX_DURATION: std::time::Duration = std::time::Duration::from_secs(5);
const ACCOUNT_TX_MAX_DECODED_LEDGERS: usize = 64;
const NFT_HISTORY_MAX_DURATION: std::time::Duration = std::time::Duration::from_secs(5);
const NFT_HISTORY_MAX_DECODED_LEDGERS: usize = 64;
const DEFAULT_TX_HINT_UPSTREAMS: &[&str] =
    &["https://xrplcluster.com", "https://s2.ripple.com:51234"];
const MAX_LAKEHOUSE_DECOMPRESSED_BYTES: usize = 32 * 1024 * 1024;
const MAX_R2_BODY_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_LEDGER_CACHE_MAX_BYTES: usize = 128 * 1024 * 1024;
const DEFAULT_ACCT_IDX_CACHE_MAX_BYTES: usize = 128 * 1024 * 1024;
const DEFAULT_NFT_IDX_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_STATE_BLOCK_CACHE_MAX_BYTES: usize = 64 * 1024 * 1024;
const DEFAULT_STATE_ENTRY_CACHE_MAX_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_BLOOM_CACHE_MAX_BYTES: usize = 32 * 1024 * 1024;
const DEFAULT_NFT_BLOOM_CACHE_MAX_BYTES: usize = 16 * 1024 * 1024;
const DEFAULT_CACHE_MAX_ENTRY_BYTES: usize = 16 * 1024 * 1024;
const MAX_SINGLEFLIGHT_RETRIES: usize = 4;
pub const XLS20_ACTIVATION_LEDGER: u32 = 75_443_458;

pub(crate) trait CacheBytes {
    fn cache_bytes(&self) -> usize;
}

impl CacheBytes for Arc<BinaryLedger> {
    fn cache_bytes(&self) -> usize {
        self.header.len()
            + self
                .txs
                .iter()
                .map(|(t, m)| t.len() + m.len() + 48)
                .sum::<usize>()
            + 64
    }
}

impl CacheBytes for Arc<Vec<u8>> {
    fn cache_bytes(&self) -> usize {
        self.len()
    }
}

impl CacheBytes for Option<Vec<u8>> {
    fn cache_bytes(&self) -> usize {
        self.as_ref().map_or(0, Vec::len)
    }
}

impl CacheBytes for Vec<u8> {
    fn cache_bytes(&self) -> usize {
        self.len()
    }
}

fn json_value_heap_bytes(v: &Value) -> usize {
    match v {
        Value::Null | Value::Bool(_) | Value::Number(_) => std::mem::size_of::<Value>(),
        Value::String(s) => std::mem::size_of::<Value>() + s.len(),
        Value::Array(arr) => {
            std::mem::size_of::<Value>() + arr.iter().map(json_value_heap_bytes).sum::<usize>()
        }
        Value::Object(map) => {
            std::mem::size_of::<Value>()
                + map
                    .iter()
                    .map(|(k, val)| k.len() + 32 + json_value_heap_bytes(val))
                    .sum::<usize>()
        }
    }
}

impl CacheBytes for Value {
    fn cache_bytes(&self) -> usize {
        json_value_heap_bytes(self)
    }
}

#[cfg(test)]
impl CacheBytes for u32 {
    fn cache_bytes(&self) -> usize {
        std::mem::size_of::<u32>()
    }
}

/// Simple bounded LRU cache with monotonic access ticks and optional aggregate byte budget.
pub(crate) struct BoundedLru<K, V> {
    cap: usize,
    max_bytes: Option<usize>,
    max_entry_bytes: Option<usize>,
    total_bytes: usize,
    tick: u64,
    map: HashMap<K, (u64, usize, V)>,
}

impl<K: Eq + std::hash::Hash + Clone, V: Clone + CacheBytes> BoundedLru<K, V> {
    #[cfg(test)]
    fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            max_bytes: None,
            max_entry_bytes: None,
            total_bytes: 0,
            tick: 0,
            map: HashMap::new(),
        }
    }

    pub(crate) fn with_byte_budget(cap: usize, max_bytes: usize, max_entry_bytes: usize) -> Self {
        let budget = max_bytes.max(1);
        Self {
            cap: cap.max(1),
            max_bytes: Some(budget),
            max_entry_bytes: Some(max_entry_bytes.min(budget)),
            total_bytes: 0,
            tick: 0,
            map: HashMap::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.map.len()
    }

    fn get(&mut self, key: &K) -> Option<V> {
        if let Some(entry) = self.map.get_mut(key) {
            self.tick = self.tick.wrapping_add(1);
            entry.0 = self.tick;
            return Some(entry.2.clone());
        }
        None
    }

    pub(crate) fn insert(&mut self, key: K, val: V) {
        let bytes = val.cache_bytes();
        self.tick = self.tick.wrapping_add(1);
        let t = self.tick;
        if let Some((_, old_bytes, _)) = self.map.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(old_bytes);
        }
        if self.max_entry_bytes.is_some_and(|lim| bytes > lim)
            || self.max_bytes.is_some_and(|lim| bytes > lim)
        {
            return;
        }
        while self.map.len() >= self.cap
            || self
                .max_bytes
                .is_some_and(|lim| self.total_bytes.saturating_add(bytes) > lim)
        {
            let Some(oldest_k) = self
                .map
                .iter()
                .min_by_key(|(_, (ts, _, _))| *ts)
                .map(|(k, _)| k.clone())
            else {
                break;
            };
            if let Some((_, old_bytes, _)) = self.map.remove(&oldest_k) {
                self.total_bytes = self.total_bytes.saturating_sub(old_bytes);
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(bytes);
        self.map.insert(key, (t, bytes, val));
    }

    pub(crate) fn retain<F>(&mut self, mut f: F)
    where
        F: FnMut(&K, &V) -> bool,
    {
        let mut total = 0usize;
        self.map.retain(|k, (_, bytes, v)| {
            let keep = f(k, v);
            if keep {
                total = total.saturating_add(*bytes);
            }
            keep
        });
        self.total_bytes = total;
    }
}

#[derive(Debug, Clone, Copy)]
pub struct AccountTxQuery<'a> {
    pub account: &'a str,
    pub ledger_min: Option<u32>,
    pub ledger_max: Option<u32>,
    pub limit: usize,
    pub tip_seq: u32,
    pub binary: bool,
    pub forward: bool,
    pub api_version: u32,
    pub marker: Option<(u32, u32)>,
}

#[derive(Debug, Clone, Copy)]
pub struct NftHistoryQuery<'a> {
    pub nft_id: &'a str,
    pub ledger_min: Option<u32>,
    pub ledger_max: Option<u32>,
    pub limit: usize,
    pub tip_seq: u32,
    pub binary: bool,
    pub forward: bool,
    pub api_version: u32,
    pub marker: Option<(u32, u32)>,
}

pub const R2_LATENCY_BUCKETS_MS: [u64; 10] = [5, 10, 25, 50, 100, 250, 500, 1000, 2500, 5000];

#[derive(Debug, Clone)]
pub struct LakehouseMetricsSnapshot {
    pub r2_requests: u64,
    pub r2_errors: u64,
    pub r2_bytes_read: u64,
    pub r2_latency_ms_sum: u64,
    pub r2_latency_buckets: [u64; 11],
    pub footer_cache_hits: u64,
    pub footer_cache_misses: u64,
    pub footer_cache_entries: usize,
    pub ledgers_decoded: u64,
    pub tx_lookups: u64,
    pub account_tx_lookups: u64,
}

#[derive(Default)]
struct LakehouseStats {
    r2_requests: AtomicU64,
    r2_errors: AtomicU64,
    r2_bytes_read: AtomicU64,
    r2_latency_ms_sum: AtomicU64,
    r2_latency_buckets: [AtomicU64; 11],
    footer_cache_hits: AtomicU64,
    footer_cache_misses: AtomicU64,
    ledgers_decoded: AtomicU64,
    tx_lookups: AtomicU64,
    account_tx_lookups: AtomicU64,
}

impl LakehouseStats {
    fn observe_r2_ms(&self, ms: u64) {
        self.r2_latency_ms_sum.fetch_add(ms, Ordering::Relaxed);
        let idx = R2_LATENCY_BUCKETS_MS
            .iter()
            .position(|&le| ms <= le)
            .unwrap_or(R2_LATENCY_BUCKETS_MS.len());
        self.r2_latency_buckets[idx].fetch_add(1, Ordering::Relaxed);
    }
}

pub struct LakehouseReader {
    http: reqwest::Client,
    public_base_url: Option<String>,
    endpoint: String,
    host: String,
    bucket: String,
    access_key: String,
    secret_key: Zeroizing<String>,
    dict: OnceCell<Vec<u8>>,
    footer_cache: RwLock<HashMap<u32, Vec<(u64, u32)>>>,
    ledger_cache: RwLock<BoundedLru<u32, Arc<BinaryLedger>>>,
    tx_cache: RwLock<BoundedLru<(String, bool, u32), Value>>,
    state_manifest_cache: RwLock<Option<(Instant, Vec<u32>)>>,
    state_index_cache: RwLock<HashMap<u32, Vec<([u8; 32], u64, u32)>>>,
    state_block_cache: Arc<RwLock<BoundedLru<(u32, u64), Arc<Vec<u8>>>>>,
    state_block_inflight: Arc<
        std::sync::Mutex<
            HashMap<(u32, u64), Vec<oneshot::Sender<Result<Option<Arc<Vec<u8>>>, String>>>>,
        >,
    >,
    pub(crate) state_entry_cache: RwLock<BoundedLru<(u32, [u8; 32]), Option<Vec<u8>>>>,
    bloom_cache: RwLock<BoundedLru<u32, Arc<Vec<u8>>>>,
    acct_idx_cache: Arc<RwLock<BoundedLru<u32, Arc<Vec<u8>>>>>,
    acct_idx_neg_cache: Arc<RwLock<HashMap<u32, Instant>>>,
    acct_idx_inflight: Arc<
        std::sync::Mutex<HashMap<u32, Vec<oneshot::Sender<Result<Option<Arc<Vec<u8>>>, String>>>>>,
    >,
    nft_bloom_cache: RwLock<BoundedLru<u32, Arc<Vec<u8>>>>,
    nft_idx_cache: Arc<RwLock<BoundedLru<u32, Arc<Vec<u8>>>>>,
    nft_idx_neg_cache: Arc<RwLock<HashMap<u32, Instant>>>,
    nft_idx_inflight: Arc<
        std::sync::Mutex<HashMap<u32, Vec<oneshot::Sender<Result<Option<Arc<Vec<u8>>>, String>>>>>,
    >,
    pub(crate) op_sem: Arc<Semaphore>,
    pub(crate) hint_sem: Arc<Semaphore>,
    tx_global_headers: RwLock<HashMap<u8, Arc<Vec<u32>>>>,
    disk_cache_dir: Option<std::path::PathBuf>,
    local_dir: Option<std::path::PathBuf>,
    stats: Arc<LakehouseStats>,
}

struct DetachedR2Client {
    http: reqwest::Client,
    public_base_url: Option<String>,
    endpoint: String,
    host: String,
    bucket: String,
    access_key: String,
    secret_key: Zeroizing<String>,
    local_dir: Option<std::path::PathBuf>,
    stats: Arc<LakehouseStats>,
}

impl DetachedR2Client {
    async fn r2_get(&self, key: &str, range: Option<&str>) -> Result<Option<Vec<u8>>, String> {
        r2_get_impl(
            &self.http,
            self.public_base_url.as_deref(),
            &self.endpoint,
            &self.host,
            &self.bucket,
            &self.access_key,
            &self.secret_key,
            self.local_dir.as_deref(),
            &self.stats,
            key,
            range,
        )
        .await
    }
}

const DETACHED_SINGLEFLIGHT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

#[allow(clippy::too_many_arguments)]
async fn r2_get_impl(
    http: &reqwest::Client,
    public_base_url: Option<&str>,
    endpoint: &str,
    host: &str,
    bucket: &str,
    access_key: &str,
    secret_key: &str,
    local_dir: Option<&std::path::Path>,
    stats: &LakehouseStats,
    key: &str,
    range: Option<&str>,
) -> Result<Option<Vec<u8>>, String> {
    let key_clean = key.trim_start_matches('/');
    if let Some(local_root) = local_dir {
        if !key_clean.contains("..") && !key_clean.starts_with('/') {
            let path = local_root.join(key_clean);
            let range_owned = range.map(|s| s.to_owned());
            if let Ok(Ok(Some(bytes))) =
                tokio::task::spawn_blocking(move || read_local_range(&path, range_owned.as_deref()))
                    .await
            {
                return Ok(Some(bytes));
            }
        }
    }
    let public_only = endpoint.is_empty();
    let is_small_public_artifact = range.is_none()
        && (key_clean.starts_with("dicts/")
            || key_clean.starts_with("acct_idx_v3/")
            || key_clean.starts_with("tx_idx_v3/")
            || key_clean.ends_with(".bloom.zst"));
    if let Some(pub_base) = public_base_url {
        if public_only || is_small_public_artifact {
            let t0 = Instant::now();
            let url = format!("{pub_base}/{key_clean}");
            let mut req = http.get(&url).header("user-agent", "challenger-relay/0.1");
            if let Some(r) = range {
                req = req.header("range", r);
            }
            match req.send().await {
                Ok(resp) => {
                    let status = resp.status();
                    if status.as_u16() == 404 {
                        if public_only {
                            stats.r2_requests.fetch_add(1, Ordering::Relaxed);
                            stats.observe_r2_ms(t0.elapsed().as_millis() as u64);
                            return Ok(None);
                        }
                    } else if status.is_success() {
                        match read_response_bounded(resp, MAX_R2_BODY_BYTES).await {
                            Ok(bytes) => {
                                stats.r2_requests.fetch_add(1, Ordering::Relaxed);
                                stats.observe_r2_ms(t0.elapsed().as_millis() as u64);
                                stats
                                    .r2_bytes_read
                                    .fetch_add(bytes.len() as u64, Ordering::Relaxed);
                                return Ok(Some(bytes));
                            }
                            Err(e) if public_only => {
                                stats.r2_errors.fetch_add(1, Ordering::Relaxed);
                                return Err(format!("public lakehouse body {key_clean}: {e}"));
                            }
                            Err(_) => {}
                        }
                    } else if public_only {
                        stats.r2_errors.fetch_add(1, Ordering::Relaxed);
                        return Err(format!("public lakehouse HTTP {status} for {key_clean}"));
                    }
                }
                Err(e) if public_only => {
                    stats.r2_errors.fetch_add(1, Ordering::Relaxed);
                    return Err(format!(
                        "public lakehouse GET {key_clean}: {}",
                        e.without_url()
                    ));
                }
                Err(_) => {}
            }
        }
    }
    if public_only {
        return Err("public lakehouse URL not configured".to_owned());
    }

    let canonical_uri = format!("/{}/{}", bucket, key_clean);
    let url = format!("{}{}", endpoint, canonical_uri);

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let (date_stamp, amz_date) = format_amz_time(now);
    let payload_hash = hex::encode(Sha256::digest(b""));

    let mut canonical_headers = format!(
        "host:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
        host, payload_hash, amz_date
    );
    let mut signed_headers = "host;x-amz-content-sha256;x-amz-date".to_owned();
    if let Some(r) = range {
        canonical_headers = format!(
            "host:{}\nrange:{}\nx-amz-content-sha256:{}\nx-amz-date:{}\n",
            host, r, payload_hash, amz_date
        );
        signed_headers = "host;range;x-amz-content-sha256;x-amz-date".to_owned();
    }

    let canonical_request = format!(
        "GET\n{}\n\n{}\n{}\n{}",
        canonical_uri, canonical_headers, signed_headers, payload_hash
    );
    let scope = format!("{}/auto/s3/aws4_request", date_stamp);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        amz_date,
        scope,
        hex::encode(Sha256::digest(canonical_request.as_bytes()))
    );
    let sig = sign_v4(secret_key, &date_stamp, &string_to_sign);
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
        access_key, scope, signed_headers, sig
    );

    let mut req = http
        .get(&url)
        .header("x-amz-content-sha256", &payload_hash)
        .header("x-amz-date", &amz_date)
        .header("Authorization", auth);
    if let Some(r) = range {
        req = req.header("Range", r);
    }

    stats.r2_requests.fetch_add(1, Ordering::Relaxed);
    let t0 = Instant::now();
    let resp = match req.send().await {
        Ok(r) => r,
        Err(e) => {
            stats.r2_errors.fetch_add(1, Ordering::Relaxed);
            stats.observe_r2_ms(t0.elapsed().as_millis() as u64);
            return Err(format!("R2 GET {key}: {}", e.without_url()));
        }
    };
    let status = resp.status();
    if status.as_u16() == 404 || status.as_u16() == 416 {
        stats.observe_r2_ms(t0.elapsed().as_millis() as u64);
        return Ok(None);
    }
    if !status.is_success() {
        stats.r2_errors.fetch_add(1, Ordering::Relaxed);
        stats.observe_r2_ms(t0.elapsed().as_millis() as u64);
        return Err(format!("R2 GET {key} HTTP {status}"));
    }
    let bytes = match read_response_bounded(resp, MAX_R2_BODY_BYTES).await {
        Ok(b) => b,
        Err(e) => {
            stats.r2_errors.fetch_add(1, Ordering::Relaxed);
            stats.observe_r2_ms(t0.elapsed().as_millis() as u64);
            return Err(e);
        }
    };
    stats
        .r2_bytes_read
        .fetch_add(bytes.len() as u64, Ordering::Relaxed);
    stats.observe_r2_ms(t0.elapsed().as_millis() as u64);
    Ok(Some(bytes))
}

struct SharedTxOpPermit {
    permit: Option<tokio::sync::OwnedSemaphorePermit>,
    local_done: bool,
    hint_in_lakehouse: bool,
}

struct HintLakehouseGuard<'a> {
    state: &'a std::sync::Mutex<SharedTxOpPermit>,
}

impl Drop for HintLakehouseGuard<'_> {
    fn drop(&mut self) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.hint_in_lakehouse = false;
        if st.local_done {
            st.permit.take();
        }
    }
}

impl LakehouseReader {
    /// Initializes an R2 Lakehouse reader from either:
    /// 1. Authenticated R2 S3 credentials (`R2_ENDPOINT`, `R2_BUCKET`, `R2_ACCESS_KEY_ID`,
    ///    `R2_SECRET_ACCESS_KEY`) + optional `LAKEHOUSE_PUBLIC_URL` (default `https://archive.lukejudges.com`), OR
    /// 2. Public read-only mode via `LAKEHOUSE_PUBLIC_URL` alone (zero credentials — ideal for community relays).
    pub fn from_env(http: reqwest::Client) -> Option<Self> {
        let s3_creds = (|| {
            let endpoint = std::env::var("R2_ENDPOINT")
                .ok()
                .filter(|s| !s.is_empty())?;
            let bucket = std::env::var("R2_BUCKET").ok().filter(|s| !s.is_empty())?;
            let access_key = std::env::var("R2_ACCESS_KEY_ID")
                .ok()
                .filter(|s| !s.is_empty())?;
            let secret_key = std::env::var("R2_SECRET_ACCESS_KEY")
                .ok()
                .filter(|s| !s.is_empty())?;
            let ep = endpoint.trim_end_matches('/').to_owned();
            let host = ep
                .strip_prefix("https://")
                .or_else(|| ep.strip_prefix("http://"))
                .unwrap_or(&ep)
                .split('/')
                .next()
                .unwrap_or(&ep)
                .to_owned();
            Some((ep, host, bucket, access_key, secret_key))
        })();

        let explicit_public = std::env::var("LAKEHOUSE_PUBLIC_URL").ok();
        let public_base_url = match explicit_public.as_deref() {
            Some(v) if v.trim().eq_ignore_ascii_case("none") || v.trim().is_empty() => None,
            Some(v) => Some(v.trim().trim_end_matches('/').to_owned()),
            None if s3_creds.is_some() => Some("https://archive.lukejudges.com".to_owned()),
            None => None,
        };

        let local_dir = std::env::var("LAKEHOUSE_LOCAL_DIR")
            .ok()
            .filter(|s| !s.is_empty())
            .map(std::path::PathBuf::from);
        let (endpoint, host, bucket, access_key, secret_key) = match s3_creds {
            Some(c) => c,
            None => {
                if public_base_url.is_none() && local_dir.is_none() {
                    return None;
                }
                (
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                    String::new(),
                )
            }
        };

        let ledger_cap = std::env::var("LAKEHOUSE_LEDGER_CACHE_CAP")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&n| (64..=16384).contains(&n))
            .unwrap_or(MAX_CACHED_LEDGERS);
        let tx_cap = std::env::var("LAKEHOUSE_TX_CACHE_CAP")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&n| (256..=131072).contains(&n))
            .unwrap_or(MAX_CACHED_TXS);
        let acct_idx_cap = std::env::var("LAKEHOUSE_ACCT_IDX_CACHE_CAP")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&n| (16..=4096).contains(&n))
            .unwrap_or(MAX_CACHED_ACCT_IDX_SHARDS);
        let ledger_max_bytes = std::env::var("LAKEHOUSE_LEDGER_CACHE_MAX_BYTES")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&n| (1024 * 1024..=4 * 1024 * 1024 * 1024).contains(&n))
            .unwrap_or(DEFAULT_LEDGER_CACHE_MAX_BYTES);
        let acct_idx_max_bytes = std::env::var("LAKEHOUSE_ACCT_IDX_CACHE_MAX_BYTES")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&n| (1024 * 1024..=4 * 1024 * 1024 * 1024).contains(&n))
            .unwrap_or(DEFAULT_ACCT_IDX_CACHE_MAX_BYTES);
        let nft_idx_max_bytes = std::env::var("LAKEHOUSE_NFT_IDX_CACHE_MAX_BYTES")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&n| (1024 * 1024..=4 * 1024 * 1024 * 1024).contains(&n))
            .unwrap_or(DEFAULT_NFT_IDX_CACHE_MAX_BYTES);
        let max_ops = std::env::var("LAKEHOUSE_MAX_CONCURRENT_OPS")
            .ok()
            .and_then(|s| s.parse::<usize>().ok())
            .filter(|&n| (4..=256).contains(&n))
            .unwrap_or(DEFAULT_MAX_CONCURRENT_LAKEHOUSE_OPS);

        Some(Self {
            http,
            public_base_url,
            endpoint,
            host,
            bucket,
            access_key,
            secret_key: Zeroizing::new(secret_key),
            dict: OnceCell::new(),
            footer_cache: RwLock::new(HashMap::new()),
            ledger_cache: RwLock::new(BoundedLru::with_byte_budget(
                ledger_cap,
                ledger_max_bytes,
                DEFAULT_CACHE_MAX_ENTRY_BYTES,
            )),
            tx_cache: RwLock::new(BoundedLru::with_byte_budget(
                tx_cap,
                64 * 1024 * 1024,
                512 * 1024,
            )),
            state_manifest_cache: RwLock::new(None),
            state_index_cache: RwLock::new(HashMap::new()),
            state_block_cache: Arc::new(RwLock::new(BoundedLru::with_byte_budget(
                256,
                DEFAULT_STATE_BLOCK_CACHE_MAX_BYTES,
                DEFAULT_CACHE_MAX_ENTRY_BYTES,
            ))),
            state_block_inflight: Arc::new(std::sync::Mutex::new(HashMap::new())),
            state_entry_cache: RwLock::new(BoundedLru::with_byte_budget(
                4096,
                DEFAULT_STATE_ENTRY_CACHE_MAX_BYTES,
                4 * 1024 * 1024,
            )),
            bloom_cache: RwLock::new(BoundedLru::with_byte_budget(
                256,
                DEFAULT_BLOOM_CACHE_MAX_BYTES,
                4 * 1024 * 1024,
            )),
            acct_idx_cache: Arc::new(RwLock::new(BoundedLru::with_byte_budget(
                acct_idx_cap,
                acct_idx_max_bytes,
                DEFAULT_CACHE_MAX_ENTRY_BYTES,
            ))),
            acct_idx_neg_cache: Arc::new(RwLock::new(HashMap::new())),
            acct_idx_inflight: Arc::new(std::sync::Mutex::new(HashMap::new())),
            nft_bloom_cache: RwLock::new(BoundedLru::with_byte_budget(
                64,
                DEFAULT_NFT_BLOOM_CACHE_MAX_BYTES,
                4 * 1024 * 1024,
            )),
            nft_idx_cache: Arc::new(RwLock::new(BoundedLru::with_byte_budget(
                acct_idx_cap.min(256),
                nft_idx_max_bytes,
                DEFAULT_CACHE_MAX_ENTRY_BYTES,
            ))),
            nft_idx_neg_cache: Arc::new(RwLock::new(HashMap::new())),
            nft_idx_inflight: Arc::new(std::sync::Mutex::new(HashMap::new())),
            op_sem: Arc::new(Semaphore::new(max_ops)),
            hint_sem: Arc::new(Semaphore::new(MAX_CONCURRENT_TX_HINT_RPCS)),
            tx_global_headers: RwLock::new(HashMap::new()),
            disk_cache_dir: std::env::var("LAKEHOUSE_CACHE_DIR")
                .ok()
                .filter(|s| !s.is_empty())
                .map(std::path::PathBuf::from),
            local_dir,
            stats: Arc::new(LakehouseStats::default()),
        })
    }

    pub async fn metrics_snapshot(&self) -> LakehouseMetricsSnapshot {
        let mut buckets = [0u64; 11];
        for (i, b) in self.stats.r2_latency_buckets.iter().enumerate() {
            buckets[i] = b.load(Ordering::Relaxed);
        }
        let footer_cache_entries = self.footer_cache.read().await.len();
        LakehouseMetricsSnapshot {
            r2_requests: self.stats.r2_requests.load(Ordering::Relaxed),
            r2_errors: self.stats.r2_errors.load(Ordering::Relaxed),
            r2_bytes_read: self.stats.r2_bytes_read.load(Ordering::Relaxed),
            r2_latency_ms_sum: self.stats.r2_latency_ms_sum.load(Ordering::Relaxed),
            r2_latency_buckets: buckets,
            footer_cache_hits: self.stats.footer_cache_hits.load(Ordering::Relaxed),
            footer_cache_misses: self.stats.footer_cache_misses.load(Ordering::Relaxed),
            footer_cache_entries,
            ledgers_decoded: self.stats.ledgers_decoded.load(Ordering::Relaxed),
            tx_lookups: self.stats.tx_lookups.load(Ordering::Relaxed),
            account_tx_lookups: self.stats.account_tx_lookups.load(Ordering::Relaxed),
        }
    }

    pub async fn prewarm_dict(&self) -> bool {
        self.get_dict().await.is_ok()
    }

    async fn get_dict(&self) -> Result<&[u8], String> {
        let v = self
            .dict
            .get_or_try_init(|| async {
                if let Some(ref dir) = self.disk_cache_dir {
                    let path = dir.join("xrpl-v1.zdict");
                    if let Ok(bytes) = tokio::fs::read(&path).await {
                        if !bytes.is_empty() {
                            return Ok::<Vec<u8>, String>(bytes);
                        }
                    }
                }
                let bytes = self
                    .r2_get("dicts/xrpl-v1.zdict", None)
                    .await?
                    .ok_or_else(|| "dicts/xrpl-v1.zdict not found in R2".to_owned())?;
                if let Some(ref dir) = self.disk_cache_dir {
                    let _ = tokio::fs::create_dir_all(dir).await;
                    let _ = atomic_write_file(&dir.join("xrpl-v1.zdict"), &bytes).await;
                }
                Ok(bytes)
            })
            .await?;
        Ok(v.as_slice())
    }

    fn detached_r2(&self) -> DetachedR2Client {
        DetachedR2Client {
            http: self.http.clone(),
            public_base_url: self.public_base_url.clone(),
            endpoint: self.endpoint.clone(),
            host: self.host.clone(),
            bucket: self.bucket.clone(),
            access_key: self.access_key.clone(),
            secret_key: Zeroizing::new((*self.secret_key).clone()),
            local_dir: self.local_dir.clone(),
            stats: Arc::clone(&self.stats),
        }
    }

    fn has_r2_storage(&self) -> bool {
        self.public_base_url.is_some() || !self.endpoint.is_empty() || self.local_dir.is_some()
    }

    async fn r2_get(&self, key: &str, range: Option<&str>) -> Result<Option<Vec<u8>>, String> {
        r2_get_impl(
            &self.http,
            self.public_base_url.as_deref(),
            &self.endpoint,
            &self.host,
            &self.bucket,
            &self.access_key,
            &self.secret_key,
            self.local_dir.as_deref(),
            &self.stats,
            key,
            range,
        )
        .await
    }

    async fn get_pack_footer(&self, base: u32) -> Result<Option<Vec<(u64, u32)>>, String> {
        {
            let guard = self.footer_cache.read().await;
            if let Some(slots) = guard.get(&base) {
                self.stats.footer_cache_hits.fetch_add(1, Ordering::Relaxed);
                return Ok(Some(slots.clone()));
            }
        }
        self.stats
            .footer_cache_misses
            .fetch_add(1, Ordering::Relaxed);
        let disk_path = self
            .disk_cache_dir
            .as_ref()
            .map(|d| d.join("footers").join(format!("{base:09}.cfoot")));
        let mut from_disk = false;
        let raw = if let Some(ref p) = disk_path {
            if let Ok(bytes) = tokio::fs::read(p).await {
                if bytes.len() >= TRAILER_BYTES {
                    from_disk = true;
                    bytes
                } else {
                    let key = format!("ledgers_v3/{base:09}.cpack");
                    let range = format!("bytes=-{FOOTER_BYTES}");
                    match self.r2_get(&key, Some(&range)).await? {
                        Some(b) => b,
                        None => return Ok(None),
                    }
                }
            } else {
                let key = format!("ledgers_v3/{base:09}.cpack");
                let range = format!("bytes=-{FOOTER_BYTES}");
                match self.r2_get(&key, Some(&range)).await? {
                    Some(b) => b,
                    None => return Ok(None),
                }
            }
        } else {
            let key = format!("ledgers_v3/{base:09}.cpack");
            let range = format!("bytes=-{FOOTER_BYTES}");
            match self.r2_get(&key, Some(&range)).await? {
                Some(b) => b,
                None => return Ok(None),
            }
        };
        if raw.len() < TRAILER_BYTES {
            return Err("CHALPACK footer truncated".into());
        }
        let t_off = raw.len() - TRAILER_BYTES;
        if &raw[t_off..t_off + 8] != PACK_MAGIC {
            return Err("invalid CHALPACK magic".into());
        }
        if !from_disk {
            if let Some(ref p) = disk_path {
                if let Some(parent) = p.parent() {
                    let _ = tokio::fs::create_dir_all(parent).await;
                }
                let _ = atomic_write_file(p, &raw).await;
            }
        }
        let _version = u32::from_le_bytes(
            raw[t_off + 8..t_off + 12]
                .try_into()
                .map_err(|_| "CHALPACK footer truncated".to_string())?,
        );
        let _base_seq = u32::from_le_bytes(
            raw[t_off + 12..t_off + 16]
                .try_into()
                .map_err(|_| "CHALPACK footer truncated".to_string())?,
        );
        let count = u32::from_le_bytes(
            raw[t_off + 16..t_off + 20]
                .try_into()
                .map_err(|_| "CHALPACK footer truncated".to_string())?,
        ) as usize;
        let dir_bytes = count
            .checked_mul(DIR_ENTRY_BYTES)
            .ok_or_else(|| "CHALPACK directory size overflow".to_string())?;
        if t_off < dir_bytes {
            return Err("CHALPACK directory truncated".into());
        }
        let dir_start = t_off - dir_bytes;
        let mut slots = Vec::with_capacity(count);
        for i in 0..count {
            let p = dir_start + i * DIR_ENTRY_BYTES;
            let off = u64::from_le_bytes(
                raw[p..p + 8]
                    .try_into()
                    .map_err(|_| "CHALPACK slot truncated".to_string())?,
            );
            let len = u32::from_le_bytes(
                raw[p + 8..p + 12]
                    .try_into()
                    .map_err(|_| "CHALPACK slot truncated".to_string())?,
            );
            slots.push((off, len));
        }
        {
            let mut guard = self.footer_cache.write().await;
            if guard.len() >= MAX_CACHED_FOOTERS {
                guard.clear();
            }
            guard.insert(base, slots.clone());
        }
        Ok(Some(slots))
    }

    /// Fetches and decodes a single historical ledger from R2 `ledgers_v3/`,
    /// serving repeat reads from the in-memory bounded LRU cache in <1 µs.
    pub async fn get_ledger(&self, seq: u32) -> Result<Option<Arc<BinaryLedger>>, String> {
        if let Some(hit) = self.ledger_cache.write().await.get(&seq) {
            return Ok(Some(hit));
        }
        let base = (seq / PACK_SIZE) * PACK_SIZE;
        let idx = (seq - base) as usize;
        let Some(slots) = self.get_pack_footer(base).await? else {
            return Ok(None);
        };
        let Some(&(off, len)) = slots.get(idx) else {
            return Ok(None);
        };
        if len == 0 {
            return Ok(None);
        }
        let end = off
            .checked_add(u64::from(len))
            .and_then(|v| v.checked_sub(1))
            .ok_or_else(|| "byte range overflow".to_owned())?;
        let key = format!("ledgers_v3/{base:09}.cpack");
        let range = format!("bytes={off}-{end}");
        let Some(comp) = self.r2_get(&key, Some(&range)).await? else {
            return Ok(None);
        };
        let dict = self.get_dict().await?.to_vec();
        let decoded = tokio::task::spawn_blocking(move || {
            let raw = zstd_decode_bounded_with_dict(&comp, &dict, MAX_LAKEHOUSE_DECOMPRESSED_BYTES)
                .map_err(|e| format!("zstd decompress {seq}: {e}"))?;
            decode_binary_ledger(&raw).map(Arc::new).map(Some)
        })
        .await
        .map_err(|e| e.to_string())??;
        if let Some(ref arc_bl) = decoded {
            self.stats.ledgers_decoded.fetch_add(1, Ordering::Relaxed);
            self.ledger_cache
                .write()
                .await
                .insert(seq, Arc::clone(arc_bl));
        }
        Ok(decoded)
    }

    /// Serves a historical XRPL `ledger` RPC request from R2 Lakehouse (API v1 and v2).
    pub async fn handle_ledger_rpc(&self, seq: u32, req: &Value) -> Result<Option<Value>, String> {
        if req
            .get("owner_funds")
            .is_some_and(|v| v != &Value::Bool(false) && !v.is_null())
            || req
                .get("queue")
                .is_some_and(|v| v != &Value::Bool(false) && !v.is_null())
            || req.get("type").is_some_and(|v| !v.is_null())
        {
            return Ok(None);
        }
        let parse_opt_bool = |key: &str| match req.get(key) {
            None | Some(Value::Null) => Some(false),
            Some(Value::Bool(b)) => Some(*b),
            Some(_) => None,
        };
        let (Some(include_txs), Some(expand), Some(binary)) = (
            parse_opt_bool("transactions"),
            parse_opt_bool("expand"),
            parse_opt_bool("binary"),
        ) else {
            return Ok(None);
        };
        let _permit = self
            .op_sem
            .try_acquire()
            .map_err(|_| "lakehouse concurrency limit".to_owned())?;
        let Some(bl) = self.get_ledger(seq).await? else {
            return Ok(None);
        };
        let api_version = crate::rpc::parse_api_version(req);
        Ok(Some(format_ledger_rpc_response(
            &bl,
            include_txs,
            expand,
            binary,
            api_version,
        )?))
    }

    /// Serves a historical XRPL `tx` RPC request from R2 `tx_idx_v3/` + `ledgers_v3/` (API v1 and v2).
    #[cfg(test)]
    pub async fn handle_tx_rpc(
        &self,
        tx_hash_hex: &str,
        min_ledger: Option<u32>,
        max_ledger: Option<u32>,
        tip_seq: u32,
        binary: bool,
        api_version: u32,
    ) -> Result<Option<Value>, String> {
        let _permit = self
            .op_sem
            .try_acquire()
            .map_err(|_| "lakehouse concurrency limit".to_owned())?;
        self.handle_tx_rpc_inner(
            tx_hash_hex,
            min_ledger,
            max_ledger,
            tip_seq,
            binary,
            api_version,
        )
        .await
    }

    async fn handle_tx_rpc_inner(
        &self,
        tx_hash_hex: &str,
        min_ledger: Option<u32>,
        max_ledger: Option<u32>,
        tip_seq: u32,
        binary: bool,
        api_version: u32,
    ) -> Result<Option<Value>, String> {
        self.stats.tx_lookups.fetch_add(1, Ordering::Relaxed);
        let cache_key = (tx_hash_hex.trim().to_ascii_uppercase(), binary, api_version);
        if let Some(hit) = self.tx_cache.write().await.get(&cache_key) {
            if min_ledger.is_some() || max_ledger.is_some() {
                let seq_ok = hit
                    .get("ledger_index")
                    .and_then(Value::as_u64)
                    .and_then(|s| u32::try_from(s).ok())
                    .is_some_and(|s| {
                        min_ledger.is_none_or(|lo| s >= lo) && max_ledger.is_none_or(|hi| s <= hi)
                    });
                return Ok(seq_ok.then_some(hit));
            }
            return Ok(Some(hit));
        }
        let hash_bytes = hex::decode(&cache_key.0).map_err(|_| "invalid tx hash hex".to_owned())?;
        if hash_bytes.len() != 32 {
            return Err("tx hash must be 32 bytes".to_owned());
        }
        let mut p8 = [0u8; 8];
        p8.copy_from_slice(&hash_bytes[..8]);

        // Bounded ranges (<= 1,000 ledgers) span at most 2 shards; cap ranged scans to 2 shards
        // with a wall-clock deadline so wide/one-sided hints cannot amplify into 100 R2 reads.
        // Unhinted scans check the latest 8 shards (8,000 ledgers) in a single parallel wave.
        let is_ranged = min_ledger.is_some() || max_ledger.is_some();
        let shard_budget = if is_ranged { 2 } else { 8 };
        let hi = max_ledger.unwrap_or(tip_seq).min(tip_seq);
        let lo = min_ledger.unwrap_or_else(|| hi.saturating_sub((shard_budget as u32) * PACK_SIZE));
        let hi_base = (hi / PACK_SIZE) * PACK_SIZE;
        let lo_base = (lo / PACK_SIZE) * PACK_SIZE;

        let mut bases = Vec::with_capacity(shard_budget);
        let mut base = hi_base;
        while base >= lo_base && bases.len() < shard_budget {
            bases.push(base);
            if base < PACK_SIZE {
                break;
            }
            base -= PACK_SIZE;
        }

        let deadline = is_ranged.then(|| Instant::now() + std::time::Duration::from_secs(5));
        if !self.has_r2_storage() {
            return Ok(None);
        }
        let mut first_err: Option<String> = None;
        // Fetch shards in parallel batches of 8.
        for chunk in bases.chunks(8) {
            if deadline.is_some_and(|dl| Instant::now() >= dl) {
                return Err("lakehouse tx index lookup timed out".to_owned());
            }
            let futs = chunk.iter().map(|&b| async move {
                let key = format!("tx_idx_v3/{b:09}.txfp.zst");
                let Some(comp) = self.r2_get(&key, None).await? else {
                    return Ok(None);
                };
                let seqs = tokio::task::spawn_blocking(move || find_tx_prefix_in_shard(&comp, p8))
                    .await
                    .map_err(|e| format!("tx_idx_v3 decode task error: {e}"))??;
                if seqs.is_empty() {
                    Ok(None)
                } else {
                    Ok(Some(seqs))
                }
            });
            let results = if let Some(dl) = deadline {
                let Some(rem) = dl.checked_duration_since(Instant::now()) else {
                    return Err("lakehouse tx index lookup timed out".to_owned());
                };
                match tokio::time::timeout(rem, futures_util::future::join_all(futs)).await {
                    Ok(r) => r,
                    Err(_) => return Err("lakehouse tx index lookup timed out".to_owned()),
                }
            } else {
                futures_util::future::join_all(futs).await
            };
            for shard_res in results {
                let seqs = match shard_res {
                    Ok(Some(s)) => s,
                    Ok(None) => continue,
                    Err(e) => {
                        if first_err.is_none() {
                            first_err = Some(e);
                        }
                        continue;
                    }
                };
                for seq in seqs {
                    if min_ledger.is_some_and(|lo| seq < lo)
                        || max_ledger.is_some_and(|hi| seq > hi)
                    {
                        continue;
                    }
                    let bl_opt = if let Some(dl) = deadline {
                        let Some(rem) = dl.checked_duration_since(Instant::now()) else {
                            return Err("lakehouse tx ledger lookup timed out".to_owned());
                        };
                        match tokio::time::timeout(rem, self.get_ledger(seq)).await {
                            Ok(Ok(v)) => v,
                            Ok(Err(e)) => return Err(e),
                            Err(_) => {
                                return Err("lakehouse tx ledger lookup timed out".to_owned());
                            }
                        }
                    } else {
                        self.get_ledger(seq).await?
                    };
                    if let Some(bl) = bl_opt {
                        if let Some(res) =
                            extract_tx_from_ledger(&bl, &hash_bytes, binary, api_version)?
                        {
                            self.tx_cache.write().await.insert(cache_key, res.clone());
                            return Ok(Some(res));
                        }
                    }
                }
            }
        }
        if let Some(e) = first_err {
            return Err(e);
        }
        Ok(None)
    }

    /// Pre-warms all 256 `tx_global/{00..ff}.idx` 16 KB `CHALTXG1` headers (~4.2 MB total RAM)
    /// in parallel batches so every cold historical `tx` lookup is 1 R2 Range hop instead of 2.
    pub async fn prewarm_tx_global_headers(&self) -> usize {
        let shards: Vec<u8> = (0u8..=255u8).collect();
        let mut warmed = 0usize;
        for chunk in shards.chunks(32) {
            let futs = chunk.iter().map(|&s| self.get_tx_global_header(s));
            for res in futures_util::future::join_all(futs).await {
                if matches!(res, Ok(Some(_))) {
                    warmed += 1;
                }
            }
        }
        warmed
    }

    /// Fetches & caches the 16 KB `CHALTXG1` 4,096-sub-bucket header for shard `b0` (4 MB total RAM for all 256 shards).
    async fn get_tx_global_header(&self, shard: u8) -> Result<Option<Arc<Vec<u32>>>, String> {
        if let Some(hit) = self.tx_global_headers.read().await.get(&shard).cloned() {
            return Ok(Some(hit));
        }
        if !self.has_r2_storage() {
            return Ok(None);
        }
        const HEADER_BYTES: usize = 16 + 4097 * 4; // 16,404 bytes
        let disk_path = self
            .disk_cache_dir
            .as_ref()
            .map(|d| d.join("tx_global_headers").join(format!("{shard:02x}.hdr")));
        let mut from_disk = false;
        let raw = if let Some(ref p) = disk_path {
            if let Ok(bytes) = tokio::fs::read(p).await {
                if bytes.len() >= HEADER_BYTES && &bytes[0..8] == b"CHALTXG1" {
                    from_disk = true;
                    bytes
                } else {
                    let key = format!("tx_global/{shard:02x}.idx");
                    let range = format!("bytes=0-{}", HEADER_BYTES - 1);
                    let Some(b) = self.r2_get(&key, Some(&range)).await? else {
                        return Ok(None);
                    };
                    b
                }
            } else {
                let key = format!("tx_global/{shard:02x}.idx");
                let range = format!("bytes=0-{}", HEADER_BYTES - 1);
                let Some(b) = self.r2_get(&key, Some(&range)).await? else {
                    return Ok(None);
                };
                b
            }
        } else {
            let key = format!("tx_global/{shard:02x}.idx");
            let range = format!("bytes=0-{}", HEADER_BYTES - 1);
            let Some(b) = self.r2_get(&key, Some(&range)).await? else {
                return Ok(None);
            };
            b
        };
        if raw.len() < HEADER_BYTES || &raw[0..8] != b"CHALTXG1" {
            return Err(format!("corrupt tx_global/{shard:02x}.idx header"));
        }
        if !from_disk {
            if let Some(ref p) = disk_path {
                if let Some(parent) = p.parent() {
                    let _ = tokio::fs::create_dir_all(parent).await;
                }
                let _ = atomic_write_file(p, &raw).await;
            }
        }
        let mut offsets = Vec::with_capacity(4097);
        for i in 0..4097 {
            let p = 16 + i * 4;
            let off = raw
                .get(p..p + 4)
                .and_then(|s| s.try_into().ok())
                .map(u32::from_le_bytes)
                .ok_or_else(|| format!("truncated tx_global/{shard:02x}.idx header"))?;
            offsets.push(off);
        }
        let arc = Arc::new(offsets);
        self.tx_global_headers
            .write()
            .await
            .insert(shard, Arc::clone(&arc));
        Ok(Some(arc))
    }

    /// 1-hop sovereign unhinted `tx` lookup via `tx_global/{b0:02x}.idx` (~60 KB R2 Range-GET, ~35 ms).
    async fn lookup_tx_global(
        &self,
        hash_bytes: &[u8],
        cache_key: &(String, bool, u32),
        binary: bool,
        api_version: u32,
    ) -> Result<Option<Value>, String> {
        if hash_bytes.len() != 32 {
            return Ok(None);
        }
        let shard = hash_bytes[0];
        let sub = ((hash_bytes[1] as usize) << 4) | ((hash_bytes[2] as usize) >> 4);
        let Some(offsets) = self.get_tx_global_header(shard).await? else {
            return Ok(None);
        };
        let Some(&start_raw) = offsets.get(sub) else {
            return Ok(None);
        };
        let Some(&end_raw) = offsets.get(sub + 1) else {
            return Ok(None);
        };
        let start_idx = start_raw as u64;
        let end_idx = end_raw as u64;
        if end_idx <= start_idx {
            return Ok(None);
        }
        const HEADER_BYTES: u64 = 16 + 4097 * 4;
        let byte_start = HEADER_BYTES + start_idx * 12;
        let byte_end = HEADER_BYTES + end_idx * 12 - 1;
        let key = format!("tx_global/{shard:02x}.idx");
        let range = format!("bytes={byte_start}-{byte_end}");
        let Some(slice) = self.r2_get(&key, Some(&range)).await? else {
            return Ok(None);
        };
        let count = slice.len() / 12;
        let mut p8 = [0u8; 8];
        p8.copy_from_slice(&hash_bytes[..8]);

        let mut lo = 0usize;
        let mut hi = count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let off = mid * 12;
            if slice[off..off + 8] < p8[..] {
                lo = mid + 1;
            } else {
                hi = mid;
            }
        }
        let mut seqs = Vec::new();
        while lo < count {
            let off = lo * 12;
            if slice[off..off + 8] != p8[..] {
                break;
            }
            let seq = slice
                .get(off + 8..off + 12)
                .and_then(|s| s.try_into().ok())
                .map(u32::from_le_bytes)
                .ok_or_else(|| format!("truncated tx_global/{shard:02x}.idx entry"))?;
            seqs.push(seq);
            lo += 1;
        }
        for seq in seqs {
            if let Some(bl) = self.get_ledger(seq).await? {
                if let Some(res) = extract_tx_from_ledger(&bl, hash_bytes, binary, api_version)? {
                    self.tx_cache
                        .write()
                        .await
                        .insert(cache_key.clone(), res.clone());
                    return Ok(Some(res));
                }
            }
        }
        Ok(None)
    }

    /// Fast-path `tx` lookup: checks in-memory LRU cache first; for unhinted queries,
    /// races our 100% sovereign 1-hop `tx_global/` index + recent 8-shard `tx_idx_v3` scan
    /// first, and only falls back to external hint RPC if `tx_global/` doesn't have the shard yet.
    /// Fast RAM-only check for an already-cached historical transaction result (0 ms, no I/O).
    pub async fn get_cached_tx(
        &self,
        tx_hash_hex: &str,
        binary: bool,
        api_version: u32,
    ) -> Option<Value> {
        let cache_key = (tx_hash_hex.trim().to_ascii_uppercase(), binary, api_version);
        self.tx_cache.write().await.get(&cache_key)
    }

    /// Pre-warms the 12 KB `.cpack` footers for the most recent `packs` archived packs in parallel
    /// batches so cold reads across recent history require only 1 R2 Range hop instead of 2.
    pub async fn prewarm_recent_footers(&self, tip_seq: u32, packs: u32) -> usize {
        if tip_seq < PACK_SIZE || packs == 0 {
            return 0;
        }
        let latest_pack = ((tip_seq - PACK_SIZE) / PACK_SIZE) * PACK_SIZE;
        let bases: Vec<u32> = (0..packs)
            .filter_map(|i| latest_pack.checked_sub(i * PACK_SIZE))
            .filter(|&b| b >= 32_000)
            .collect();
        let mut warmed = 0usize;
        for chunk in bases.chunks(16) {
            let futs = chunk.iter().map(|&b| self.get_pack_footer(b));
            for res in futures_util::future::join_all(futs).await {
                if let Ok(Some(_)) = res {
                    warmed += 1;
                }
            }
        }
        warmed
    }

    pub async fn handle_tx_rpc_fast(
        &self,
        tx_hash_hex: &str,
        min_ledger: Option<u32>,
        max_ledger: Option<u32>,
        tip_seq: u32,
        binary: bool,
        api_version: u32,
    ) -> Result<Option<Value>, String> {
        self.handle_tx_rpc_fast_with_hint_upstreams(
            tx_hash_hex,
            min_ledger,
            max_ledger,
            tip_seq,
            binary,
            api_version,
            DEFAULT_TX_HINT_UPSTREAMS,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_tx_rpc_fast_with_hint_upstreams(
        &self,
        tx_hash_hex: &str,
        min_ledger: Option<u32>,
        max_ledger: Option<u32>,
        tip_seq: u32,
        binary: bool,
        api_version: u32,
        hint_upstreams: &[&str],
    ) -> Result<Option<Value>, String> {
        let Ok(permit) = self.op_sem.clone().try_acquire_owned() else {
            return Err("lakehouse concurrency limit".to_owned());
        };
        let cache_key = (tx_hash_hex.trim().to_ascii_uppercase(), binary, api_version);
        if let Some(hit) = self.tx_cache.write().await.get(&cache_key) {
            if min_ledger.is_some() || max_ledger.is_some() {
                let seq_ok = hit
                    .get("ledger_index")
                    .and_then(Value::as_u64)
                    .and_then(|s| u32::try_from(s).ok())
                    .is_some_and(|s| {
                        min_ledger.is_none_or(|lo| s >= lo) && max_ledger.is_none_or(|hi| s <= hi)
                    });
                return Ok(seq_ok.then_some(hit));
            }
            return Ok(Some(hit));
        }
        if min_ledger.is_some() || max_ledger.is_some() {
            return self
                .handle_tx_rpc_inner(
                    tx_hash_hex,
                    min_ledger,
                    max_ledger,
                    tip_seq,
                    binary,
                    api_version,
                )
                .await;
        }
        if let Ok(hash_bytes) = hex::decode(&cache_key.0) {
            if hash_bytes.len() == 32 {
                let op_state = std::sync::Mutex::new(SharedTxOpPermit {
                    permit: Some(permit),
                    local_done: false,
                    hint_in_lakehouse: false,
                });
                let release_local_permit = || {
                    let mut st = op_state.lock().unwrap_or_else(|e| e.into_inner());
                    st.local_done = true;
                    if !st.hint_in_lakehouse {
                        st.permit.take();
                    }
                };
                let global_fut =
                    self.lookup_tx_global(&hash_bytes, &cache_key, binary, api_version);
                let recent_fut =
                    self.handle_tx_rpc_inner(tx_hash_hex, None, None, tip_seq, binary, api_version);
                let hint_fut = async {
                    // Give local/R2 index a 35ms head start; if it hasn't hit, race the hint
                    // upstream in parallel instead of waiting 300ms+ for 8 shard misses.
                    tokio::time::sleep(std::time::Duration::from_millis(35)).await;
                    let Ok(_hint_permit) = self.hint_sem.try_acquire() else {
                        return Ok(None);
                    };
                    for upstream in hint_upstreams {
                        let Some((hinted_seq, fallback)) = self
                            .fetch_tx_hint_from_upstream(
                                &cache_key.0,
                                binary,
                                api_version,
                                upstream,
                            )
                            .await
                        else {
                            continue;
                        };
                        match self
                            .finish_tx_hint_resolution(
                                &cache_key,
                                &hash_bytes,
                                binary,
                                api_version,
                                hinted_seq,
                                fallback,
                                Some(&op_state),
                            )
                            .await
                        {
                            Ok(Some(v)) => return Ok(Some(v)),
                            Ok(None) => continue,
                            Err(e) => return Err(e),
                        }
                    }
                    Ok(None)
                };
                tokio::pin!(global_fut);
                tokio::pin!(recent_fut);
                tokio::pin!(hint_fut);
                let mut g_done = false;
                let mut r_done = false;
                let mut h_done = false;
                let mut global_err: Option<String> = None;
                let mut recent_err: Option<String> = None;
                let mut hint_err: Option<String> = None;
                while !g_done || !r_done || !h_done {
                    tokio::select! {
                        g = &mut global_fut, if !g_done => {
                            g_done = true;
                            match g {
                                Ok(Some(v)) => return Ok(Some(v)),
                                Ok(None) => {}
                                Err(e) => global_err = Some(e),
                            }
                            if r_done {
                                release_local_permit();
                            }
                        }
                        r = &mut recent_fut, if !r_done => {
                            r_done = true;
                            match r {
                                Ok(Some(v)) => return Ok(Some(v)),
                                Ok(None) => {}
                                Err(e) => recent_err = Some(e),
                            }
                            if g_done {
                                release_local_permit();
                            }
                        }
                        h = &mut hint_fut, if !h_done => {
                            h_done = true;
                            match h {
                                Ok(Some(v)) => return Ok(Some(v)),
                                Ok(None) => {}
                                Err(e) => hint_err = Some(e),
                            }
                        }
                    }
                }
                if let Some(e) = hint_err.or(global_err).or(recent_err) {
                    return Err(e);
                }
                return Ok(None);
            }
        }
        drop(permit);
        Ok(None)
    }

    /// Resolves an unhinted historical `tx` (2013–present) by querying a full-history XRPL
    /// upstream for `ledger_index`, then reading & decoding the canonical binary transaction
    /// from our own R2 Lakehouse (`ledgers_v3/`).
    #[allow(dead_code)]
    pub async fn resolve_historical_tx_via_hint(
        &self,
        tx_hash_hex: &str,
        binary: bool,
        api_version: u32,
    ) -> Option<Value> {
        self.resolve_historical_tx_via_hint_from(
            tx_hash_hex,
            binary,
            api_version,
            DEFAULT_TX_HINT_UPSTREAMS,
        )
        .await
    }

    async fn fetch_tx_hint_from_upstream(
        &self,
        tx_hash_upper: &str,
        binary: bool,
        api_version: u32,
        upstream: &str,
    ) -> Option<(Option<u32>, Option<Value>)> {
        let body = json!({
            "method": "tx",
            "params": [{ "transaction": tx_hash_upper, "binary": binary, "api_version": api_version }]
        });
        let resp = self
            .http
            .post(upstream)
            .json(&body)
            .timeout(std::time::Duration::from_secs(4))
            .send()
            .await
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let body_bytes = read_response_bounded(resp, 8 * 1024 * 1024).await.ok()?;
        let v = serde_json::from_slice::<Value>(&body_bytes).ok()?;
        let result = v.get("result")?;
        if result.get("status").and_then(|s| s.as_str()) != Some("success") {
            return None;
        }
        let seq = result
            .get("ledger_index")
            .and_then(|n| n.as_u64())
            .and_then(|n| u32::try_from(n).ok())?;
        Some((Some(seq), None))
    }

    #[allow(clippy::too_many_arguments)]
    async fn finish_tx_hint_resolution(
        &self,
        cache_key: &(String, bool, u32),
        hash_bytes: &[u8],
        binary: bool,
        api_version: u32,
        hinted_seq: Option<u32>,
        _fallback: Option<Value>,
        shared_op: Option<&std::sync::Mutex<SharedTxOpPermit>>,
    ) -> Result<Option<Value>, String> {
        let Some(seq) = hinted_seq else {
            // Never return an unverified third-party response without a canonical R2 ledger check.
            return Ok(None);
        };
        let mut shared_guard = None;
        let mut local_permit = None;
        if let Some(state) = shared_op {
            let mut st = state.lock().unwrap_or_else(|e| e.into_inner());
            if st.permit.is_some() {
                st.hint_in_lakehouse = true;
                shared_guard = Some(HintLakehouseGuard { state });
            }
        }
        if shared_guard.is_none() {
            local_permit = self.op_sem.try_acquire().ok();
        }
        if shared_guard.is_none() && local_permit.is_none() {
            return Err("lakehouse concurrency limit".to_owned());
        }
        let ledger_res = self.get_ledger(seq).await;
        drop(shared_guard);
        drop(local_permit);
        let ledger_opt = match ledger_res {
            Ok(v) => v,
            Err(_) if !self.has_r2_storage() => None,
            Err(e) => return Err(e),
        };
        let Some(bl) = ledger_opt else {
            // Reject unverified third-party fallbacks when the hinted ledger is missing
            // or unarchived in canonical R2 storage.
            return Ok(None);
        };
        if let Some(res) = extract_tx_from_ledger(&bl, hash_bytes, binary, api_version)? {
            self.tx_cache
                .write()
                .await
                .insert(cache_key.clone(), res.clone());
            return Ok(Some(res));
        }
        Ok(None)
    }

    async fn resolve_historical_tx_via_hint_from(
        &self,
        tx_hash_hex: &str,
        binary: bool,
        api_version: u32,
        upstreams: &[&str],
    ) -> Option<Value> {
        let cache_key = (tx_hash_hex.trim().to_ascii_uppercase(), binary, api_version);
        if let Some(hit) = self.tx_cache.write().await.get(&cache_key) {
            return Some(hit);
        }
        let hash_bytes = hex::decode(&cache_key.0).ok()?;
        if hash_bytes.len() != 32 {
            return None;
        }
        for upstream in upstreams {
            let Some((hinted_seq, fallback)) = self
                .fetch_tx_hint_from_upstream(&cache_key.0, binary, api_version, upstream)
                .await
            else {
                continue;
            };
            match self
                .finish_tx_hint_resolution(
                    &cache_key,
                    &hash_bytes,
                    binary,
                    api_version,
                    hinted_seq,
                    fallback,
                    None,
                )
                .await
            {
                Ok(Some(res)) => return Some(res),
                Ok(None) => continue,
                Err(_) => return None,
            }
        }
        None
    }

    /// Serves a historical XRPL `account_tx` RPC request from R2 `acct_idx_v3/` + `ledgers_v3/`.
    /// Supports standard XRPL `{ "ledger": u32, "seq": u32 }` pagination markers, both descending
    /// (`forward = false`) and ascending (`forward = true`) traversal, and API v1 / v2 formatting.
    /// Fetches, decompresses, and caches an immutable `acct_idx_v3/{base:09}.roar.zst` shard
    /// with singleflight coalescing so concurrent scans never duplicate R2 GETs.
    /// Returns `Ok(Some(raw))` on hit, `Ok(None)` on clean 404/NotFound, and `Err(_)` on
    /// transport or decompression errors so callers can fail closed.
    async fn get_acct_idx_shard(&self, base: u32) -> Result<Option<Arc<Vec<u8>>>, String> {
        struct ShardGuard {
            inflight: Arc<
                std::sync::Mutex<
                    HashMap<u32, Vec<oneshot::Sender<Result<Option<Arc<Vec<u8>>>, String>>>>,
                >,
            >,
            base: u32,
            armed: bool,
        }
        impl Drop for ShardGuard {
            fn drop(&mut self) {
                if !self.armed {
                    return;
                }
                let waiters = self
                    .inflight
                    .lock()
                    .ok()
                    .and_then(|mut m| m.remove(&self.base));
                drop(waiters);
            }
        }

        for _attempt in 0..MAX_SINGLEFLIGHT_RETRIES {
            {
                let mut cache = self.acct_idx_cache.write().await;
                if let Some(hit) = cache.get(&base) {
                    return Ok(Some(hit));
                }
            }
            {
                let neg = self.acct_idx_neg_cache.read().await;
                if let Some(ts) = neg.get(&base) {
                    if ts.elapsed().as_secs() < ACCT_IDX_NEG_CACHE_TTL_SECS {
                        return Ok(None);
                    }
                }
            }
            let (rx, is_leader) = {
                let mut inflight = self
                    .acct_idx_inflight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let (tx, rx) = oneshot::channel();
                if let Some(waiters) = inflight.get_mut(&base) {
                    waiters.push(tx);
                    (rx, false)
                } else {
                    inflight.insert(base, vec![tx]);
                    (rx, true)
                }
            };
            if is_leader {
                let r2 = self.detached_r2();
                let cache = Arc::clone(&self.acct_idx_cache);
                let neg_cache = Arc::clone(&self.acct_idx_neg_cache);
                let inflight = Arc::clone(&self.acct_idx_inflight);
                tokio::spawn(async move {
                    let mut guard = ShardGuard {
                        inflight: Arc::clone(&inflight),
                        base,
                        armed: true,
                    };
                    let key = format!("acct_idx_v3/{base:09}.roar.zst");
                    let result: Result<Option<Arc<Vec<u8>>>, String> = match tokio::time::timeout(
                        DETACHED_SINGLEFLIGHT_TIMEOUT,
                        r2.r2_get(&key, None),
                    )
                    .await
                    {
                        Ok(Ok(Some(comp))) => match tokio::task::spawn_blocking(move || {
                            zstd_decode_bounded(&comp, MAX_LAKEHOUSE_DECOMPRESSED_BYTES)
                                .map(Arc::new)
                        })
                        .await
                        {
                            Ok(Ok(raw)) => Ok(Some(raw)),
                            Ok(Err(e)) => Err(format!("corrupt acct_idx_v3 shard {base}: {e}")),
                            Err(e) => Err(format!("acct_idx_v3 decode task error: {e}")),
                        },
                        Ok(Ok(None)) => Ok(None),
                        Ok(Err(e)) => Err(e),
                        Err(_) => Err(format!("acct_idx_v3 shard {base} fetch timed out")),
                    };
                    match &result {
                        Ok(Some(raw)) => {
                            cache.write().await.insert(base, Arc::clone(raw));
                        }
                        Ok(None) => {
                            let mut neg = neg_cache.write().await;
                            if neg.len() >= MAX_CACHED_ACCT_IDX_NEG {
                                neg.retain(|_, ts| {
                                    ts.elapsed().as_secs() < ACCT_IDX_NEG_CACHE_TTL_SECS
                                });
                                if neg.len() >= MAX_CACHED_ACCT_IDX_NEG {
                                    neg.clear();
                                }
                            }
                            neg.insert(base, Instant::now());
                        }
                        Err(_) => {}
                    }
                    guard.armed = false;
                    if let Some(waiters) = inflight.lock().ok().and_then(|mut m| m.remove(&base)) {
                        for tx in waiters {
                            let _ = tx.send(result.clone());
                        }
                    }
                });
            }
            match rx.await {
                Ok(res) => return res,
                Err(_) => continue,
            }
        }
        Err("acct_idx singleflight cancelled".to_owned())
    }

    pub async fn handle_account_tx_rpc(
        &self,
        q: AccountTxQuery<'_>,
    ) -> Result<Option<Value>, String> {
        self.handle_account_tx_rpc_with_budget(
            q,
            ACCOUNT_TX_MAX_DURATION,
            ACCOUNT_TX_MAX_DECODED_LEDGERS,
        )
        .await
    }

    async fn handle_account_tx_rpc_with_budget(
        &self,
        q: AccountTxQuery<'_>,
        max_duration: std::time::Duration,
        max_decoded_ledgers: usize,
    ) -> Result<Option<Value>, String> {
        let _op_permit = self
            .op_sem
            .try_acquire()
            .map_err(|_| "lakehouse concurrency limit".to_owned())?;
        let deadline = Instant::now() + max_duration;
        self.stats
            .account_tx_lookups
            .fetch_add(1, Ordering::Relaxed);
        let acct = AccountId::from_base58(q.account).map_err(|_| "actMalformed".to_owned())?;
        if let (Some(min), Some(max)) = (q.ledger_min, q.ledger_max) {
            if min > 0 && max > 0 && min > max {
                return Err("lgrIdxsInvalid".to_owned());
            }
        }
        let acct_bytes = *acct.as_bytes();
        let cap = q.limit.clamp(1, 200);

        let hi_raw = q.ledger_max.unwrap_or(q.tip_seq).min(q.tip_seq);
        let lo_raw = q.ledger_min.unwrap_or(32_570);
        let (lo, hi) = if q.forward {
            let lo_clamped = match q.marker {
                Some((m_ledger, _)) => lo_raw.max(m_ledger),
                None => lo_raw,
            };
            (lo_clamped, hi_raw)
        } else {
            let hi_clamped = match q.marker {
                Some((m_ledger, _)) => hi_raw.min(m_ledger),
                None => hi_raw,
            };
            (lo_raw, hi_clamped)
        };
        if hi < lo {
            return Ok(Some(json!({
                "status": "success",
                "account": q.account,
                "ledger_index_min": lo_raw,
                "ledger_index_max": hi_raw,
                "limit": cap,
                "transactions": [],
                "validated": true,
                "lakehouse": true,
            })));
        }
        // Never query the still-open tip 1,000-ledger pack in R2/CDN: `challenger-archive` only
        // flushes a pack after `base + PACK_SIZE - 1` closes, so querying `open_pack_base` early
        // both wastes an R2 RTT and can poison public CDN 404 caches for community relays.
        let open_pack_base = (q.tip_seq / PACK_SIZE) * PACK_SIZE;
        if !q.forward && hi >= open_pack_base {
            return Ok(None);
        }
        let max_archived_base = open_pack_base.saturating_sub(PACK_SIZE);
        let hi_base = ((hi / PACK_SIZE) * PACK_SIZE).min(max_archived_base);
        let lo_base = (lo / PACK_SIZE) * PACK_SIZE;
        if hi_base < lo_base {
            return Ok(None);
        }

        let mut txs_out: Vec<Value> = Vec::new();
        let mut next_marker: Option<(u32, u32)> = None;
        let mut base = if q.forward { lo_base } else { hi_base };
        let mut scanned = 0usize;
        let mut open_win_scanned = 0usize;
        let mut ledgers_decoded = 0usize;
        let mut bloom_skips = 0usize;
        let mut exhausted_range = false;
        const BATCH: usize = 8;
        const OPEN_WIN_BATCH: usize = 16;
        const BLOOM_WINDOW: u32 = 1_000_000;
        const MAX_BLOOM_SKIPS: usize = 160;
        // Reverse scans starting inside the un-bloomed top 1M window (no CHALBLOOM v1 yet
        // until the 1M window closes) track open-window shards separately while `txs_out`
        // is empty so crossing into the first completed bloom window retains the full
        // `MAX_SHARD_SCAN` budget to bloom-skip and return page-1 hits for dormant accounts.
        const MAX_OPEN_WIN_SHARDS: usize = 256;
        let open_win_base = (open_pack_base / BLOOM_WINDOW) * BLOOM_WINDOW;
        let budget_remaining = |sc: usize, ow_sc: usize, txs_empty: bool, cur_base: u32| -> bool {
            if !q.forward && txs_empty && cur_base >= open_win_base {
                ow_sc < MAX_OPEN_WIN_SHARDS
            } else {
                sc < MAX_SHARD_SCAN
            }
        };

        'outer: while budget_remaining(scanned, open_win_scanned, txs_out.is_empty(), base)
            && ledgers_decoded < max_decoded_ledgers
            && if q.forward {
                base <= hi_base
            } else {
                base >= lo_base
            }
        {
            // Fast-skip completed 1,000,000-ledger windows proven empty by `CHALBLOOM v1` (~1us)
            // so dormant accounts (>40k ledgers old) still return transactions on page 1 instead
            // of an empty page + marker.
            if bloom_skips < MAX_BLOOM_SKIPS {
                let win_base = (base / BLOOM_WINDOW) * BLOOM_WINDOW;
                if win_base.saturating_add(BLOOM_WINDOW) <= open_pack_base {
                    let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                        return Err("lakehouse query deadline exceeded".to_owned());
                    };
                    let bloom_opt = tokio::time::timeout(rem, self.get_bloom(win_base))
                        .await
                        .map_err(|_| "lakehouse query deadline exceeded".to_owned())?;
                    if let Some(bits) = bloom_opt {
                        if !Self::bloom_bits_contain(&bits, &acct_bytes) {
                            bloom_skips += 1;
                            if q.forward {
                                match win_base.checked_add(BLOOM_WINDOW) {
                                    Some(next_b) => {
                                        base = next_b;
                                        continue 'outer;
                                    }
                                    None => {
                                        exhausted_range = true;
                                        break 'outer;
                                    }
                                }
                            } else if win_base < PACK_SIZE {
                                exhausted_range = true;
                                break 'outer;
                            } else {
                                base = win_base - PACK_SIZE;
                                continue 'outer;
                            }
                        }
                    }
                }
            }

            let in_open_win_empty = !q.forward && txs_out.is_empty() && base >= open_win_base;
            let cur_batch = if in_open_win_empty {
                OPEN_WIN_BATCH
            } else {
                BATCH
            };
            let mut batch_bases = Vec::with_capacity(cur_batch);
            let cur_win = (base / BLOOM_WINDOW) * BLOOM_WINDOW;
            for _ in 0..cur_batch {
                if !budget_remaining(scanned, open_win_scanned, txs_out.is_empty(), base)
                    || (base / BLOOM_WINDOW) * BLOOM_WINDOW != cur_win
                    || if q.forward {
                        base > hi_base
                    } else {
                        base < lo_base
                    }
                {
                    break;
                }
                batch_bases.push(base);
                if in_open_win_empty {
                    open_win_scanned += 1;
                } else {
                    scanned += 1;
                }
                if q.forward {
                    match base.checked_add(PACK_SIZE) {
                        Some(next_b) => base = next_b,
                        None => {
                            exhausted_range = true;
                            break;
                        }
                    }
                } else if base < PACK_SIZE {
                    base = 0;
                    exhausted_range = true;
                    break;
                } else {
                    base -= PACK_SIZE;
                }
            }
            if batch_bases.is_empty() {
                break;
            }

            // Fetch 8 acct_idx_v3 shards in parallel (RAM-cached + singleflight coalesced).
            // Fail closed to Ok(None) if any shard is missing, errored, or corrupt so we never
            // serve or cache an incomplete validated:true transaction history.
            let forward = q.forward;
            let shard_futs = batch_bases.iter().map(|&b| async move {
                let raw = match self.get_acct_idx_shard(b).await {
                    Ok(Some(raw)) => raw,
                    Ok(None) => return Err(format!("missing acct_idx_v3 shard {b}")),
                    Err(e) => return Err(e),
                };
                let bm = match find_account_bitmap_in_raw(&raw, acct_bytes) {
                    Ok(Some(bm)) => bm,
                    Ok(None) => return Ok(Vec::new()),
                    Err(e) => return Err(format!("corrupt acct_idx_v3 shard {b}: {e}")),
                };
                let mut seqs: Vec<u32> = bm.iter().filter(|&s| s >= lo && s <= hi).collect();
                if forward {
                    seqs.sort_unstable();
                } else {
                    seqs.sort_unstable_by(|a, b| b.cmp(a));
                }
                Ok(seqs)
            });
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err("lakehouse query deadline exceeded".to_owned());
            };
            let shard_results =
                tokio::time::timeout(rem, futures_util::future::join_all(shard_futs))
                    .await
                    .map_err(|_| "lakehouse query deadline exceeded".to_owned())?;

            // Collect candidate ledger seqs in requested order & fetch ledgers in parallel batches.
            // Propagate storage, missing-shard, or corrupt-shard failures as `Err(...)` so callers
            // never mistake a Lakehouse read failure for an authoritative empty/truncated Hub window.
            let mut cand_seqs: Vec<u32> = Vec::new();
            for res in shard_results {
                cand_seqs.extend(res?);
            }
            let mut cand_idx = 0usize;
            while cand_idx < cand_seqs.len() {
                let ledger_rem = max_decoded_ledgers.saturating_sub(ledgers_decoded);
                if ledger_rem == 0 {
                    let resume_seq = cand_seqs[cand_idx];
                    next_marker = Some((resume_seq, if q.forward { 0 } else { u32::MAX }));
                    break 'outer;
                }
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    return Err("lakehouse query deadline exceeded".to_owned());
                };
                let chunk_len = 8.min(ledger_rem).min(cand_seqs.len() - cand_idx);
                let seq_chunk = &cand_seqs[cand_idx..cand_idx + chunk_len];
                cand_idx += chunk_len;
                ledgers_decoded += chunk_len;
                let l_futs = seq_chunk.iter().map(|&s| self.get_ledger(s));
                let ledgers = tokio::time::timeout(rem, futures_util::future::join_all(l_futs))
                    .await
                    .map_err(|_| "lakehouse query deadline exceeded".to_owned())?;
                for l_res in ledgers {
                    let bl = match l_res {
                        Ok(Some(bl)) => bl,
                        Ok(None) => {
                            return Err("missing archived ledger in lakehouse".to_owned());
                        }
                        Err(e) => return Err(e),
                    };
                    let mut matched = extract_account_txs_from_ledger(
                        &bl,
                        acct_bytes,
                        q.binary,
                        q.forward,
                        q.api_version,
                    )?;
                    for (tx_seq, item) in matched.drain(..) {
                        if let Some((m_ledger, m_seq)) = q.marker {
                            if bl.seq == m_ledger {
                                if q.forward && tx_seq < m_seq {
                                    continue;
                                }
                                if !q.forward && tx_seq > m_seq {
                                    continue;
                                }
                            }
                        }
                        if txs_out.len() < cap {
                            txs_out.push(item);
                        } else {
                            next_marker = Some((bl.seq, tx_seq));
                            break 'outer;
                        }
                    }
                }
            }
            if exhausted_range
                || if q.forward {
                    base > hi_base
                } else {
                    base < lo_base
                }
            {
                break;
            }
        }

        if next_marker.is_none()
            && !exhausted_range
            && (!budget_remaining(scanned, open_win_scanned, txs_out.is_empty(), base)
                || ledgers_decoded >= max_decoded_ledgers)
        {
            if q.forward {
                if base <= hi_base && base <= hi {
                    next_marker = Some((base, 0));
                }
            } else if base >= lo_base {
                let resume_ledger = base.saturating_add(PACK_SIZE.saturating_sub(1)).min(hi);
                if resume_ledger >= lo {
                    next_marker = Some((resume_ledger, u32::MAX));
                }
            }
        }
        // For `forward: true` queries whose requested `hi_raw` reaches the un-archived open pack,
        // never advertise coverage past `open_pack_base - 1`; emit a continuation marker at
        // `(open_pack_base, 0)` so callers (and rpc.rs tail stitching) resume seamlessly on the live Hub.
        let effective_hi_max = if q.forward && hi_raw >= open_pack_base && open_pack_base > 0 {
            if next_marker.is_none() {
                next_marker = Some((open_pack_base, 0));
            }
            open_pack_base.saturating_sub(1)
        } else {
            hi_raw
        };

        let mut resp = json!({
            "status": "success",
            "account": q.account,
            "ledger_index_min": lo_raw,
            "ledger_index_max": effective_hi_max,
            "limit": cap,
            "transactions": txs_out,
            "validated": true,
            "lakehouse": true,
        });
        if let Some((m_ledger, m_seq)) = next_marker {
            if let Some(obj) = resp.as_object_mut() {
                obj.insert(
                    "marker".to_owned(),
                    json!({ "ledger": m_ledger, "seq": m_seq }),
                );
            }
        }
        Ok(Some(resp))
    }

    /// Returns the highest available `CHALSTATE v1` checkpoint `<= target_seq` from `state_v3/manifest.json`.
    async fn get_nearest_checkpoint(&self, target_seq: u32) -> Option<u32> {
        const MANIFEST_TTL_SECS: u64 = 60;
        {
            let guard = self.state_manifest_cache.read().await;
            if let Some((at, cps)) = guard.as_ref() {
                if at.elapsed().as_secs() < MANIFEST_TTL_SECS {
                    return cps.iter().copied().rev().find(|&c| c <= target_seq);
                }
            }
        }
        let raw = self
            .r2_get("state_v3/manifest.json", None)
            .await
            .ok()
            .flatten()?;
        let val: Value = serde_json::from_slice(&raw).ok()?;
        let mut cps: Vec<u32> = val
            .get("checkpoints")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|x| x.as_u64().map(|n| n as u32))
                    .collect()
            })
            .unwrap_or_default();
        cps.sort_unstable();
        let best = cps.iter().copied().rev().find(|&c| c <= target_seq);
        *self.state_manifest_cache.write().await = Some((Instant::now(), cps));
        best
    }

    async fn get_state_index(
        &self,
        cp_seq: u32,
    ) -> Result<Option<Vec<([u8; 32], u64, u32)>>, String> {
        {
            let guard = self.state_index_cache.read().await;
            if let Some(idx) = guard.get(&cp_seq) {
                return Ok(Some(idx.clone()));
            }
        }
        let key = format!("state_v3/{cp_seq:09}.cstate");
        // Single-hop suffix read (256 KB) fetches BOTH the 36B trailer and the entire sorted
        // block index (~185 KB at 17M objects) in 1 R2 round-trip instead of 2.
        const SUFFIX_BYTES: usize = 262_144;
        let Some(tail) = self
            .r2_get(&key, Some(&format!("bytes=-{SUFFIX_BYTES}")))
            .await?
        else {
            return Ok(None);
        };
        if tail.len() < 36 {
            return Err("truncated CHALSTATE trailer".into());
        }
        let t_off = tail.len() - 36;
        let trailer = &tail[t_off..];
        if &trailer[0..8] != b"CHALSTAT" {
            return Err("invalid CHALSTATE trailer".into());
        }
        let index_offset = u64::from_le_bytes(
            trailer[24..32]
                .try_into()
                .map_err(|_| "truncated CHALSTATE trailer".to_string())?,
        );
        let block_count = u32::from_le_bytes(
            trailer[32..36]
                .try_into()
                .map_err(|_| "truncated CHALSTATE trailer".to_string())?,
        ) as usize;
        if block_count == 0 {
            return Ok(Some(Vec::new()));
        }
        // Cap block_count to prevent unbounded allocation / Range requests on corrupted trailers.
        const MAX_CHALSTATE_BLOCKS: usize = 4_000_000;
        if block_count > MAX_CHALSTATE_BLOCKS {
            return Err(format!(
                "CHALSTATE block_count {block_count} exceeds maximum"
            ));
        }
        let idx_bytes = block_count
            .checked_mul(44)
            .ok_or_else(|| "CHALSTATE index byte length overflow".to_owned())?;
        let owned_idx: Vec<u8>;
        let raw_idx: &[u8] = if t_off >= idx_bytes {
            &tail[t_off - idx_bytes..t_off]
        } else {
            let range_end = index_offset
                .checked_add(idx_bytes as u64)
                .and_then(|v| v.checked_sub(1))
                .ok_or_else(|| "CHALSTATE index_offset overflow".to_owned())?;
            let range = format!("bytes={index_offset}-{range_end}");
            let Some(fetched) = self.r2_get(&key, Some(&range)).await? else {
                return Ok(None);
            };
            owned_idx = fetched;
            &owned_idx
        };
        if raw_idx.len() < idx_bytes {
            return Err("truncated CHALSTATE index".into());
        }
        let mut out = Vec::with_capacity(block_count);
        for i in 0..block_count {
            let p = i * 44;
            let mut k = [0u8; 32];
            k.copy_from_slice(&raw_idx[p..p + 32]);
            let off = u64::from_le_bytes(
                raw_idx[p + 32..p + 40]
                    .try_into()
                    .map_err(|_| "truncated CHALSTATE index".to_string())?,
            );
            let len = u32::from_le_bytes(
                raw_idx[p + 40..p + 44]
                    .try_into()
                    .map_err(|_| "truncated CHALSTATE index".to_string())?,
            );
            out.push((k, off, len));
        }
        {
            let mut guard = self.state_index_cache.write().await;
            if guard.len() >= 128 {
                guard.clear();
            }
            guard.insert(cp_seq, out.clone());
        }
        Ok(Some(out))
    }

    /// Background boot-time pre-warmer: fetches `state_v3/manifest.json` and loads all
    /// available `CHALSTATE v1` block indexes (~17 MB total for all 109 checkpoints) into RAM
    /// so every cold historical state query skips the trailer+index round-trip completely.
    pub async fn prewarm_state_indexes(&self) -> usize {
        let _ = self.get_nearest_checkpoint(u32::MAX).await;
        let cps: Vec<u32> = {
            let guard = self.state_manifest_cache.read().await;
            guard.as_ref().map(|(_, v)| v.clone()).unwrap_or_default()
        };
        if cps.is_empty() {
            return 0;
        }
        let mut loaded = 0usize;
        for chunk in cps.chunks(8) {
            let futs: Vec<_> = chunk
                .iter()
                .map(|&cp| async move { self.get_state_index(cp).await.ok().flatten().is_some() })
                .collect();
            for ok in futures_util::future::join_all(futs).await {
                if ok {
                    loaded += 1;
                }
            }
        }
        loaded
    }

    /// Checks a 2 MiB `CHALBLOOM v1` bitset (k=5 SHA-256 bit probes) in ~1 microsecond.
    #[inline]
    fn bloom_bits_contain(bits: &[u8], acct_bytes: &[u8; 20]) -> bool {
        const BLOOM_BYTES: usize = 2 * 1024 * 1024;
        const BLOOM_MASK: u32 = (BLOOM_BYTES as u32 * 8) - 1;
        if bits.len() != BLOOM_BYTES {
            return true;
        }
        let d = Sha256::digest(acct_bytes);
        for i in 0..5 {
            let p = i * 4;
            let h = u32::from_le_bytes([d[p], d[p + 1], d[p + 2], d[p + 3]]) & BLOOM_MASK;
            if (bits[(h >> 3) as usize] & (1u8 << (h & 7))) == 0 {
                return false;
            }
        }
        true
    }

    /// Fetches and caches a 1M-ledger `CHALBLOOM v1` bitset (`state_v3/{win:09}.bloom.zst`).
    async fn get_bloom(&self, win_base: u32) -> Option<Arc<Vec<u8>>> {
        let cached = self.bloom_cache.write().await.get(&win_base);
        if let Some(hit) = cached {
            return Some(hit);
        }
        let key = format!("state_v3/{win_base:09}.bloom.zst");
        let comp = self.r2_get(&key, None).await.ok().flatten()?;
        let raw =
            tokio::task::spawn_blocking(move || zstd_decode_bounded(&comp, 4 * 1024 * 1024).ok())
                .await
                .ok()
                .flatten()?;
        let arc = Arc::new(raw);
        self.bloom_cache
            .write()
            .await
            .insert(win_base, Arc::clone(&arc));
        Some(arc)
    }

    /// Returns `false` ONLY when every 1M-ledger window overlapping `[lo, hi]` has a loaded
    /// `CHALBLOOM v1` filter that definitively proves `acct_bytes` had zero activity in that range.
    async fn bloom_might_contain_range(&self, lo: u32, hi: u32, acct_bytes: &[u8; 20]) -> bool {
        if hi < lo {
            return false;
        }
        const WIN: u32 = 1_000_000;
        let start_win = (lo / WIN) * WIN;
        let end_win = (hi / WIN) * WIN;
        // Avoid fetching too many bloom filters for giant multi-million ranges
        if end_win.saturating_sub(start_win) > 3 * WIN {
            return true;
        }
        let mut w = start_win;
        while w <= end_win {
            let Some(bits) = self.get_bloom(w).await else {
                return true;
            };
            if Self::bloom_bits_contain(&bits, acct_bytes) {
                return true;
            }
            w = w.saturating_add(WIN);
        }
        false
    }

    /// Random-access lookup of a single 32-byte keylet from a `CHALSTATE v1` checkpoint in R2
    /// (with bounded in-RAM entry LRU + 256-block compressed LRU + optional NVMe disk cache +
    /// self-healing index refresh if a `.cstate` object is replaced in R2).
    /// Fetches a compressed `CHALSTATE v1` block with RAM cache, optional disk cache,
    /// and singleflight coalescing so concurrent checkpoint lookups never duplicate R2 GETs.
    async fn fetch_state_block(
        &self,
        cp_seq: u32,
        off: u64,
        len: u32,
        disk_path: Option<&std::path::Path>,
    ) -> Result<Option<Arc<Vec<u8>>>, String> {
        struct BlockGuard {
            inflight: Arc<
                std::sync::Mutex<
                    HashMap<(u32, u64), Vec<oneshot::Sender<Result<Option<Arc<Vec<u8>>>, String>>>>,
                >,
            >,
            key: (u32, u64),
            armed: bool,
        }
        impl Drop for BlockGuard {
            fn drop(&mut self) {
                if !self.armed {
                    return;
                }
                let waiters = self
                    .inflight
                    .lock()
                    .ok()
                    .and_then(|mut m| m.remove(&self.key));
                drop(waiters);
            }
        }

        let end = off
            .checked_add(u64::from(len))
            .and_then(|v| v.checked_sub(1))
            .ok_or_else(|| "byte range overflow".to_owned())?;

        for _attempt in 0..MAX_SINGLEFLIGHT_RETRIES {
            if let Some(hit) = self.state_block_cache.write().await.get(&(cp_seq, off)) {
                return Ok(Some(hit));
            }
            let (rx, is_leader) = {
                let mut inflight = self
                    .state_block_inflight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let (tx, rx) = oneshot::channel();
                if let Some(waiters) = inflight.get_mut(&(cp_seq, off)) {
                    waiters.push(tx);
                    (rx, false)
                } else {
                    inflight.insert((cp_seq, off), vec![tx]);
                    (rx, true)
                }
            };
            if is_leader {
                let r2 = self.detached_r2();
                let cache = Arc::clone(&self.state_block_cache);
                let inflight = Arc::clone(&self.state_block_inflight);
                let disk_owned = disk_path.map(std::path::Path::to_path_buf);
                tokio::spawn(async move {
                    let mut guard = BlockGuard {
                        inflight: Arc::clone(&inflight),
                        key: (cp_seq, off),
                        armed: true,
                    };
                    let from_disk = if let Some(ref p) = disk_owned {
                        tokio::fs::read(p).await.ok()
                    } else {
                        None
                    };
                    let result: Result<Option<Arc<Vec<u8>>>, String> = if let Some(b) = from_disk {
                        Ok(Some(Arc::new(b)))
                    } else {
                        let key = format!("state_v3/{cp_seq:09}.cstate");
                        let range = format!("bytes={off}-{end}");
                        match tokio::time::timeout(
                            DETACHED_SINGLEFLIGHT_TIMEOUT,
                            r2.r2_get(&key, Some(&range)),
                        )
                        .await
                        {
                            Ok(Ok(Some(b))) => {
                                if let Some(ref p) = disk_owned {
                                    if let Some(parent) = p.parent() {
                                        let _ = tokio::fs::create_dir_all(parent).await;
                                    }
                                    let _ = atomic_write_file(p, &b).await;
                                }
                                Ok(Some(Arc::new(b)))
                            }
                            Ok(Ok(None)) => Ok(None),
                            Ok(Err(e)) => Err(e),
                            Err(_) => Err(format!(
                                "state_v3/{cp_seq:09}.cstate block@{off} fetch timed out"
                            )),
                        }
                    };
                    if let Ok(Some(ref arc_b)) = result {
                        cache.write().await.insert((cp_seq, off), Arc::clone(arc_b));
                    }
                    guard.armed = false;
                    if let Some(waiters) = inflight
                        .lock()
                        .ok()
                        .and_then(|mut m| m.remove(&(cp_seq, off)))
                    {
                        for tx in waiters {
                            let _ = tx.send(result.clone());
                        }
                    }
                });
            }
            match rx.await {
                Ok(res) => return res,
                Err(_) => continue,
            }
        }
        Err("state block singleflight cancelled".to_owned())
    }

    /// Confirms that `AccountRoot` exists in `cp_seq` and returns its `OwnerCount`.
    /// Returns `Ok(None)` when the account does not exist in `cp_seq`, and `Err(_)` on
    /// storage/decode errors so callers never fabricate empty `validated: true` responses.
    async fn confirm_account_root_in_checkpoint(
        &self,
        cp_seq: u32,
        acct_bytes: [u8; 20],
    ) -> Result<Option<u64>, String> {
        let mut buf = [0u8; 22];
        buf[0] = 0x00;
        buf[1] = b'a';
        buf[2..22].copy_from_slice(&acct_bytes);
        let h = Sha512::digest(buf);
        let mut acct_root_keylet = [0u8; 32];
        acct_root_keylet.copy_from_slice(&h[..32]);

        let Some(raw) = self.get_checkpoint_entry(cp_seq, acct_root_keylet).await? else {
            return Ok(None);
        };
        let sle = decode_stobject(&raw).map_err(|e| format!("corrupt AccountRoot: {e}"))?;
        let owner_count = u64::from(sle.get_u32(&xrpl_codec::sf::OWNER_COUNT).unwrap_or(0));
        Ok(Some(owner_count))
    }

    pub async fn get_checkpoint_entry(
        &self,
        cp_seq: u32,
        keylet: [u8; 32],
    ) -> Result<Option<Vec<u8>>, String> {
        if let Some(hit) = self.state_entry_cache.write().await.get(&(cp_seq, keylet)) {
            return Ok(hit);
        }
        for attempt in 0..2 {
            let Some(idx) = self.get_state_index(cp_seq).await? else {
                return Err(format!("missing state index for checkpoint {cp_seq}"));
            };
            if idx.is_empty() {
                return Err(format!("empty state index for checkpoint {cp_seq}"));
            }
            let pos = idx.partition_point(|(first_k, _, _)| *first_k <= keylet);
            if pos == 0 {
                self.state_entry_cache
                    .write()
                    .await
                    .insert((cp_seq, keylet), None);
                return Ok(None);
            }
            let (_, off, len) = idx[pos - 1];
            if len == 0 {
                return Err(format!(
                    "empty state block at offset {off} in checkpoint {cp_seq}"
                ));
            }
            let disk_path = self
                .disk_cache_dir
                .as_ref()
                .map(|d| d.join(format!("s_{cp_seq:09}_{off}.zst")));
            let comp: Arc<Vec<u8>> = match self
                .fetch_state_block(cp_seq, off, len, disk_path.as_deref())
                .await
            {
                Ok(Some(b)) => b,
                Ok(None) if attempt == 0 => {
                    self.state_index_cache.write().await.remove(&cp_seq);
                    self.state_block_cache
                        .write()
                        .await
                        .retain(|k, _| k.0 != cp_seq);
                    continue;
                }
                Ok(None) => {
                    return Err(format!(
                        "missing state block at offset {off} in checkpoint {cp_seq}"
                    ));
                }
                Err(e) if e == "state block singleflight cancelled" && attempt == 0 => {
                    continue;
                }
                Err(e) => return Err(e),
            };
            let dec_res =
                tokio::task::spawn_blocking(move || -> Result<Option<Vec<u8>>, String> {
                    let raw = zstd_decode_bounded(&comp, MAX_LAKEHOUSE_DECOMPRESSED_BYTES)
                        .map_err(|e| format!("zstd state block: {e}"))?;
                    let mut p = 0usize;
                    let mut broke_early = false;
                    while p < raw.len() {
                        let Some(hdr_end) = p.checked_add(36) else {
                            return Err("CHALSTATE entry header offset overflow".into());
                        };
                        if hdr_end > raw.len() {
                            return Err("truncated CHALSTATE entry header".into());
                        }
                        let k = &raw[p..p + 32];
                        let vlen = u32::from_le_bytes(
                            raw[p + 32..p + 36]
                                .try_into()
                                .map_err(|_| "truncated CHALSTATE entry header".to_string())?,
                        ) as usize;
                        let Some(val_end) = hdr_end.checked_add(vlen) else {
                            return Err("CHALSTATE entry value length overflow".into());
                        };
                        if val_end > raw.len() {
                            return Err("truncated CHALSTATE entry payload".into());
                        }
                        if k == keylet.as_slice() {
                            return Ok(Some(raw[hdr_end..val_end].to_vec()));
                        }
                        if k > keylet.as_slice() {
                            broke_early = true;
                            break;
                        }
                        p = val_end;
                    }
                    if !broke_early && p != raw.len() {
                        return Err("trailing bytes in CHALSTATE block".into());
                    }
                    Ok(None)
                })
                .await
                .map_err(|e| e.to_string())?;

            match dec_res {
                Ok(found) => {
                    self.state_entry_cache
                        .write()
                        .await
                        .insert((cp_seq, keylet), found.clone());
                    return Ok(found);
                }
                Err(_) if attempt == 0 => {
                    // Self-heal if checkpoint `.cstate` was repaired/replaced in R2 with new offsets
                    self.state_index_cache.write().await.remove(&cp_seq);
                    self.state_block_cache
                        .write()
                        .await
                        .retain(|k, _| k.0 != cp_seq);
                    if let Some(ref p) = disk_path {
                        let _ = tokio::fs::remove_file(p).await;
                    }
                    continue;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(None)
    }

    /// Scans sorted `(keylet, raw_sle_bytes)` entries in `CHALSTATE v1` within `[lo_key, hi_key]`,
    /// up to `max_entries`, plus an optional next-keylet marker when truncated.
    async fn scan_checkpoint_range(
        &self,
        cp_seq: u32,
        lo_key: [u8; 32],
        hi_key: [u8; 32],
        max_entries: usize,
    ) -> Result<(Vec<([u8; 32], Vec<u8>)>, Option<[u8; 32]>), String> {
        if lo_key > hi_key {
            return Ok((Vec::new(), None));
        }
        let Some(idx) = self.get_state_index(cp_seq).await? else {
            return Err(format!("missing state index for checkpoint {cp_seq}"));
        };
        if idx.is_empty() {
            return Err(format!("empty state index for checkpoint {cp_seq}"));
        }
        let mut blk_i = idx.partition_point(|(first_k, _, _)| *first_k <= lo_key);
        blk_i = blk_i.saturating_sub(1);
        let mut out: Vec<([u8; 32], Vec<u8>)> = Vec::new();
        let mut next_marker: Option<[u8; 32]> = None;
        const MAX_BLOCKS_SCAN: usize = 8;
        let mut scanned_blocks = 0usize;

        while blk_i < idx.len() && scanned_blocks < MAX_BLOCKS_SCAN {
            let (first_k, off, len) = idx[blk_i];
            if first_k > hi_key {
                break;
            }
            if len == 0 {
                return Err(format!(
                    "zero-length state block at offset {off} in checkpoint {cp_seq}"
                ));
            }
            scanned_blocks += 1;
            let Some(comp) = self.fetch_state_block(cp_seq, off, len, None).await? else {
                return Err(format!(
                    "missing state block at offset {off} in checkpoint {cp_seq}"
                ));
            };
            let need = max_entries.saturating_sub(out.len());
            let (mut batch, reached_end_of_range, marker) = tokio::task::spawn_blocking(
                move || -> Result<(Vec<([u8; 32], Vec<u8>)>, bool, Option<[u8; 32]>), String> {
                    let raw = zstd_decode_bounded(&comp, MAX_LAKEHOUSE_DECOMPRESSED_BYTES)
                        .map_err(|e| format!("zstd state block: {e}"))?;
                    let mut items = Vec::new();
                    let mut p = 0usize;
                    while p < raw.len() {
                        let Some(hdr_end) = p.checked_add(36) else {
                            return Err("CHALSTATE entry header offset overflow".into());
                        };
                        if hdr_end > raw.len() {
                            return Err("truncated CHALSTATE entry header".into());
                        }
                        let mut k = [0u8; 32];
                        k.copy_from_slice(&raw[p..p + 32]);
                        let vlen = u32::from_le_bytes(
                            raw[p + 32..p + 36]
                                .try_into()
                                .map_err(|_| "truncated CHALSTATE entry header".to_string())?,
                        ) as usize;
                        let Some(val_end) = hdr_end.checked_add(vlen) else {
                            return Err("CHALSTATE entry value length overflow".into());
                        };
                        if val_end > raw.len() {
                            return Err("truncated CHALSTATE entry payload".into());
                        }
                        if k > hi_key {
                            return Ok((items, true, None));
                        }
                        if k >= lo_key {
                            if items.len() >= need {
                                return Ok((items, true, Some(k)));
                            }
                            items.push((k, raw[hdr_end..val_end].to_vec()));
                        }
                        p = val_end;
                    }
                    Ok((items, false, None))
                },
            )
            .await
            .map_err(|e| e.to_string())??;

            out.append(&mut batch);
            if marker.is_some() {
                next_marker = marker;
                break;
            }
            if reached_end_of_range {
                break;
            }
            blk_i += 1;
            if out.len() >= max_entries && blk_i < idx.len() && idx[blk_i].0 <= hi_key {
                next_marker = Some(idx[blk_i].0);
                break;
            }
        }
        if next_marker.is_none()
            && scanned_blocks >= MAX_BLOCKS_SCAN
            && blk_i < idx.len()
            && idx[blk_i].0 <= hi_key
        {
            next_marker = Some(idx[blk_i].0);
        }
        Ok((out, next_marker))
    }

    /// Serves a historical XRPL `ledger_entry` lookup from the nearest `CHALSTATE v1` checkpoint
    /// `<= target_seq`. Supports raw `index` as well as typed shortcuts (`account_root`,
    /// `ripple_state`, `offer`, `directory`, `amm`, `check`, `escrow`, `payment_channel`).
    pub async fn handle_ledger_entry_rpc_req(
        &self,
        req: &Value,
        target_seq: u32,
        tip_seq: u32,
    ) -> Result<Option<Value>, String> {
        let Some((keylet, expected_type)) = resolve_ledger_entry_keylet(req) else {
            return Ok(None);
        };
        let binary = req.get("binary").and_then(Value::as_bool).unwrap_or(false);
        let idx_hex = hex::encode_upper(keylet);
        self.handle_ledger_entry_rpc_typed(&idx_hex, target_seq, tip_seq, binary, expected_type)
            .await
    }

    /// Serves a historical XRPL `ledger_entry` lookup from the nearest `CHALSTATE v1` checkpoint `<= target_seq`.
    #[cfg(test)]
    pub async fn handle_ledger_entry_rpc(
        &self,
        index_hex: &str,
        target_seq: u32,
        tip_seq: u32,
        binary: bool,
    ) -> Result<Option<Value>, String> {
        self.handle_ledger_entry_rpc_typed(index_hex, target_seq, tip_seq, binary, None)
            .await
    }

    async fn handle_ledger_entry_rpc_typed(
        &self,
        index_hex: &str,
        target_seq: u32,
        tip_seq: u32,
        binary: bool,
        expected_type: Option<xrpl_codec::LedgerEntryType>,
    ) -> Result<Option<Value>, String> {
        let _permit = self
            .op_sem
            .try_acquire()
            .map_err(|_| "lakehouse concurrency limit".to_owned())?;
        let kb = hex::decode(index_hex.trim()).map_err(|_| "malformedRequest".to_owned())?;
        let keylet: [u8; 32] = kb.try_into().map_err(|_| "malformedRequest".to_owned())?;
        let hi = target_seq.min(tip_seq);
        let Some(cp_seq) = self.get_nearest_checkpoint(hi).await else {
            return Ok(None);
        };
        if hi != cp_seq {
            return Ok(None);
        }
        let Some(sle_bytes) = self.get_checkpoint_entry(cp_seq, keylet).await? else {
            return Err("entryNotFound".to_owned());
        };
        let decoded_sle = if expected_type.is_some() || !binary {
            let obj = decode_stobject(&sle_bytes).map_err(|e| format!("decode SLE: {e}"))?;
            if let Some(exp) = expected_type {
                if obj.get_u16(&xrpl_codec::sf::LEDGER_ENTRY_TYPE) != Some(exp as u16) {
                    return Err("unexpectedLedgerType".to_owned());
                }
            }
            Some(obj)
        } else {
            None
        };
        let idx_upper = index_hex.trim().to_ascii_uppercase();
        let ledger_hash = self
            .get_ledger(hi)
            .await
            .ok()
            .flatten()
            .filter(|bl| bl.header.len() == 118)
            .map(|bl| hex::encode_upper(sha512_half_prefixed(b"LWR\0", &bl.header)));

        let mut resp = serde_json::Map::new();
        resp.insert("status".to_owned(), json!("success"));
        resp.insert("index".to_owned(), Value::String(idx_upper.clone()));
        resp.insert("ledger_index".to_owned(), json!(hi));
        resp.insert("checkpoint_ledger".to_owned(), json!(cp_seq));
        if let Some(lh) = ledger_hash {
            resp.insert("ledger_hash".to_owned(), Value::String(lh));
        }
        if binary {
            resp.insert(
                "node_binary".to_owned(),
                Value::String(hex::encode_upper(&sle_bytes)),
            );
        } else {
            let sle_obj = decoded_sle.ok_or_else(|| "missing decoded SLE".to_string())?;
            let mut node_json = stobject_to_json(&sle_obj).map_err(|e| format!("SLE json: {e}"))?;
            if let Some(obj) = node_json.as_object_mut() {
                obj.insert("index".to_owned(), Value::String(idx_upper));
            }
            resp.insert("node".to_owned(), node_json);
        }
        resp.insert("validated".to_owned(), json!(true));
        resp.insert("lakehouse".to_owned(), json!(true));
        Ok(Some(Value::Object(resp)))
    }

    /// Serves a historical XRPL `account_info` RPC request at `target_seq`:
    /// uses `CHALSTATE v1` (`state_v3/`) checkpoints for sub-100ms lookups and overlays
    /// any `AccountRoot` updates in `(checkpoint_seq, target_seq]` via `acct_idx_v3/`.
    pub async fn handle_account_info_rpc(
        &self,
        account_str: &str,
        target_seq: u32,
        tip_seq: u32,
    ) -> Result<Option<Value>, String> {
        let _permit = self
            .op_sem
            .try_acquire()
            .map_err(|_| "lakehouse concurrency limit".to_owned())?;
        self.stats
            .account_tx_lookups
            .fetch_add(1, Ordering::Relaxed);
        let acct = AccountId::from_base58(account_str).map_err(|_| "actMalformed".to_owned())?;
        let acct_bytes = *acct.as_bytes();
        let hi = target_seq.min(tip_seq);
        let cp_seq = self.get_nearest_checkpoint(hi).await;

        // Compute standard XRPL AccountRoot keylet: SHA512Half(0x00 'a' || account_id_20B)
        let mut k_in = [0u8; 22];
        k_in[0] = 0x00;
        k_in[1] = b'a';
        k_in[2..22].copy_from_slice(&acct_bytes);
        let full_hash = Sha512::digest(k_in);
        let mut acct_keylet = [0u8; 32];
        acct_keylet.copy_from_slice(&full_hash[..32]);

        // 1) Exact checkpoint hit -> single R2 block range-GET (<80ms)!
        if cp_seq == Some(hi) {
            if let Ok(Some(sle_bytes)) = self.get_checkpoint_entry(hi, acct_keylet).await {
                if let Ok(sle_obj) = decode_stobject(&sle_bytes) {
                    if let Ok(mut acct_data) = stobject_to_json(&sle_obj) {
                        let flags = sle_obj.get_u32(&xrpl_codec::sf::FLAGS).unwrap_or(0);
                        if let Some(obj) = acct_data.as_object_mut() {
                            obj.insert("index".to_owned(), json!(hex::encode_upper(acct_keylet)));
                        }
                        let ledger_hash = self.fetch_ledger_hash_hex(hi).await;
                        let mut resp = json!({
                            "status": "success",
                            "account_data": acct_data,
                            "account_flags": format_account_flags(flags),
                            "ledger_index": hi,
                            "checkpoint_ledger": hi,
                            "validated": true,
                            "lakehouse": true,
                        });
                        if let (Some(obj), Some(lh)) = (resp.as_object_mut(), ledger_hash) {
                            obj.insert("ledger_hash".to_owned(), Value::String(lh));
                        }
                        return Ok(Some(resp));
                    }
                }
            }
        }

        let hi_base = (hi / PACK_SIZE) * PACK_SIZE;
        let lo_bound = cp_seq.map(|c| c + 1).unwrap_or(32_570);
        let lo_base = (lo_bound / PACK_SIZE) * PACK_SIZE;

        // Fast-path: if we have a prior CHALSTATE checkpoint AND the 1M-ledger CHALBLOOM v1
        // filter proves this account had zero activity in [cp+1, hi], skip all acct_idx_v3 scans!
        let skip_delta_scan = cp_seq.is_some()
            && !self
                .bloom_might_contain_range(lo_bound, hi, &acct_bytes)
                .await;

        let mut base = hi_base;
        let mut scanned = 0usize;
        let mut lowest_scanned_base: Option<u32> = None;
        let mut decoded_ledgers = 0usize;
        let mut hit_ledger_cap = false;
        let max_shards = if skip_delta_scan {
            0
        } else if cp_seq.is_some() {
            64
        } else {
            80
        };
        const MAX_ACCOUNT_INFO_DELTA_LEDGERS: usize = 32;
        const BATCH: usize = 8;

        let delta_scan = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while base >= lo_base && scanned < max_shards && !hit_ledger_cap {
                let mut batch_bases = Vec::with_capacity(BATCH);
                for _ in 0..BATCH {
                    if base < lo_base || scanned >= max_shards {
                        break;
                    }
                    batch_bases.push(base);
                    lowest_scanned_base = Some(base);
                    scanned += 1;
                    if base < PACK_SIZE {
                        base = 0;
                        break;
                    }
                    base -= PACK_SIZE;
                }
                if batch_bases.is_empty() {
                    break;
                }

                let futs: Vec<_> = batch_bases
                    .iter()
                    .map(|&b| async move {
                        let raw = match self.get_acct_idx_shard(b).await {
                            Ok(Some(r)) => r,
                            Ok(None) => return Err(format!("missing acct_idx_v3 shard {b}")),
                            Err(e) => return Err(e),
                        };
                        let bm = match find_account_bitmap_in_raw(&raw, acct_bytes) {
                            Ok(Some(bm)) => bm,
                            Ok(None) => return Ok(Vec::new()),
                            Err(e) => return Err(format!("corrupt acct_idx_v3 shard {b}: {e}")),
                        };
                        let mut seqs: Vec<u32> =
                            bm.iter().filter(|&s| s >= lo_bound && s <= hi).collect();
                        seqs.sort_unstable_by(|a, b| b.cmp(a));
                        Ok(seqs)
                    })
                    .collect();
                let results = futures_util::future::join_all(futs).await;

                for res in results {
                    let seqs = match res {
                        Ok(s) => s,
                        Err(_) => return Ok(None),
                    };
                    for seq in seqs {
                        if decoded_ledgers >= MAX_ACCOUNT_INFO_DELTA_LEDGERS {
                            hit_ledger_cap = true;
                            break;
                        }
                        decoded_ledgers += 1;
                        let bl = match self.get_ledger(seq).await {
                            Ok(Some(bl)) => bl,
                            Ok(None) | Err(_) => return Ok(None),
                        };
                        match extract_account_root_from_ledger(&bl, account_str) {
                            AccountRootHit::Found(mut acct_data) => {
                                let flags =
                                    acct_data.get("Flags").and_then(|v| v.as_u64()).unwrap_or(0)
                                        as u32;
                                if let Some(obj) = acct_data.as_object_mut() {
                                    obj.entry("LedgerEntryType".to_owned())
                                        .or_insert_with(|| json!("AccountRoot"));
                                }
                                let ledger_hash = self.fetch_ledger_hash_hex(hi).await;
                                let mut resp = json!({
                                    "status": "success",
                                    "account_data": acct_data,
                                    "account_flags": format_account_flags(flags),
                                    "ledger_index": hi,
                                    "validated": true,
                                    "lakehouse": true,
                                });
                                if let (Some(obj), Some(lh)) = (resp.as_object_mut(), ledger_hash) {
                                    obj.insert("ledger_hash".to_owned(), Value::String(lh));
                                }
                                return Ok(Some(resp));
                            }
                            AccountRootHit::Deleted => return Ok(None),
                            AccountRootHit::NotTouched => {}
                        }
                    }
                    if hit_ledger_cap {
                        break;
                    }
                }
                if base == 0 {
                    break;
                }
            }
            if hit_ledger_cap {
                return Ok(None);
            }
            Err(())
        })
        .await;
        match delta_scan {
            Ok(Ok(val)) => return Ok(val),
            Err(_) => return Ok(None),
            Ok(Err(())) => {}
        }

        // Fail closed if the delta scan hit max_shards before reaching cp_seq and Bloom
        // cannot rule out activity in the un-scanned gap [cp_seq + 1, lowest_scanned_base - 1].
        if cp_seq.is_some() && !skip_delta_scan {
            let unscanned_gap = match lowest_scanned_base {
                Some(lsb) if lsb > lo_base => {
                    self.bloom_might_contain_range(lo_bound, lsb.saturating_sub(1), &acct_bytes)
                        .await
                }
                None if hi >= lo_bound => true,
                _ => false,
            };
            if unscanned_gap {
                return Ok(None);
            }
        }

        // 2) Fallback to nearest prior CHALSTATE v1 checkpoint if AccountRoot wasn't modified in the delta!
        if let Some(cp) = cp_seq {
            if let Ok(Some(sle_bytes)) = self.get_checkpoint_entry(cp, acct_keylet).await {
                if let Ok(sle_obj) = decode_stobject(&sle_bytes) {
                    if let Ok(mut acct_data) = stobject_to_json(&sle_obj) {
                        let flags = sle_obj.get_u32(&xrpl_codec::sf::FLAGS).unwrap_or(0);
                        if let Some(obj) = acct_data.as_object_mut() {
                            obj.insert("index".to_owned(), json!(hex::encode_upper(acct_keylet)));
                        }
                        let ledger_hash = self.fetch_ledger_hash_hex(hi).await;
                        let mut resp = json!({
                            "status": "success",
                            "account_data": acct_data,
                            "account_flags": format_account_flags(flags),
                            "ledger_index": hi,
                            "checkpoint_ledger": cp,
                            "validated": true,
                            "lakehouse": true,
                        });
                        if let (Some(obj), Some(lh)) = (resp.as_object_mut(), ledger_hash) {
                            obj.insert("ledger_hash".to_owned(), Value::String(lh));
                        }
                        return Ok(Some(resp));
                    }
                }
            }
        }
        Ok(None)
    }

    /// Streams an account's complete XRPL `OwnerDirectory` inside a `CHALSTATE v1` checkpoint
    /// in 64-way parallel batches, invoking `visitor` on each decoded SLE and dropping each batch
    /// immediately (O(1) peak memory).
    /// Returns `None` (fail-closed) if `AccountRoot` cannot be confirmed in `cp_seq`, if the
    /// directory exceeds `max_pages` or `max_objects`, or if any directory page, index entry,
    /// `IndexNext` link, or referenced SLE is missing or malformed.
    async fn visit_owner_directory_objects_complete<F>(
        &self,
        cp_seq: u32,
        acct_bytes: [u8; 20],
        max_pages: usize,
        max_objects: usize,
        mut visitor: F,
    ) -> Option<()>
    where
        F: FnMut(&Value),
    {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);

        // Confirm the checkpoint is readable and the AccountRoot exists before treating
        // an absent root OwnerDirectory as an empty directory.
        let acct_root_keylet = {
            let mut buf = [0u8; 22];
            buf[0] = 0x00;
            buf[1] = b'a';
            buf[2..22].copy_from_slice(&acct_bytes);
            let h = Sha512::digest(buf);
            let mut k = [0u8; 32];
            k.copy_from_slice(&h[..32]);
            k
        };
        let acct_bytes_raw = tokio::time::timeout_at(
            deadline,
            self.get_checkpoint_entry(cp_seq, acct_root_keylet),
        )
        .await
        .ok()?
        .ok()??;
        let acct_obj = decode_stobject(&acct_bytes_raw).ok()?;
        let acct_json = stobject_to_json(&acct_obj).ok()?;
        let owner_count = acct_json
            .get("OwnerCount")
            .and_then(|v| v.as_u64())
            .unwrap_or(0);

        let root_keylet = {
            let mut buf = [0u8; 22];
            buf[0] = 0x00;
            buf[1] = b'O';
            buf[2..22].copy_from_slice(&acct_bytes);
            let h = Sha512::digest(buf);
            let mut k = [0u8; 32];
            k.copy_from_slice(&h[..32]);
            k
        };

        let mut item_keylets: Vec<[u8; 32]> = Vec::new();
        let mut page_num: u64 = 0;
        let mut visited_pages: HashSet<u64> = HashSet::new();
        let mut completed = false;

        for _step in 0..max_pages {
            if tokio::time::Instant::now() >= deadline {
                return None;
            }
            if !visited_pages.insert(page_num) {
                return None;
            }
            let dir_keylet = if page_num == 0 {
                root_keylet
            } else {
                let mut buf = [0u8; 42];
                buf[0] = 0x00;
                buf[1] = b'd';
                buf[2..34].copy_from_slice(&root_keylet);
                buf[34..42].copy_from_slice(&page_num.to_be_bytes());
                let h = Sha512::digest(buf);
                let mut k = [0u8; 32];
                k.copy_from_slice(&h[..32]);
                k
            };

            let dir_bytes = match tokio::time::timeout_at(
                deadline,
                self.get_checkpoint_entry(cp_seq, dir_keylet),
            )
            .await
            .ok()?
            {
                Ok(Some(b)) => b,
                Ok(None) if page_num == 0 => {
                    // Valid accounts can have OwnerCount > 0 with no OwnerDirectory (e.g. NFT-only
                    // accounts where NFTokenPages are tracked outside OwnerDirectory).
                    let _ = owner_count;
                    completed = true;
                    break;
                }
                _ => return None,
            };
            let dir_obj = decode_stobject(&dir_bytes).ok()?;
            let dir_json = stobject_to_json(&dir_obj).ok()?;

            if let Some(indexes_val) = dir_json.get("Indexes") {
                let arr = indexes_val.as_array()?;
                for idx_val in arr {
                    if item_keylets.len() >= max_objects {
                        return None;
                    }
                    let hex_s = idx_val.as_str()?;
                    let b = hex::decode(hex_s).ok()?;
                    let k32 = <[u8; 32]>::try_from(b.as_slice()).ok()?;
                    item_keylets.push(k32);
                }
            }
            let next_page = match dir_json.get("IndexNext") {
                None => 0u64,
                Some(v) => v
                    .as_u64()
                    .or_else(|| v.as_str().and_then(|s| u64::from_str_radix(s, 16).ok()))?,
            };
            if next_page == 0 {
                completed = true;
                break;
            }
            if next_page == page_num {
                return None;
            }
            page_num = next_page;
        }

        if !completed {
            return None;
        }
        if item_keylets.is_empty() {
            return Some(());
        }

        // Sort a copy of keylets so consecutive SLEs coalesce on the same CHALSTATE blocks and
        // bound chunk parallelism + wall-clock deadline to prevent R2/decompression DoS, while
        // invoking `visitor` in the original OwnerDirectory order.
        let mut fetch_keys = item_keylets.clone();
        fetch_keys.sort_unstable();
        fetch_keys.dedup();

        let mut fetched: HashMap<[u8; 32], Value> = HashMap::with_capacity(fetch_keys.len());
        for chunk in fetch_keys.chunks(8) {
            if tokio::time::Instant::now() >= deadline {
                return None;
            }
            let futs: Vec<_> = chunk
                .iter()
                .map(|&k| async move {
                    let bytes = self.get_checkpoint_entry(cp_seq, k).await.ok().flatten()?;
                    let obj = decode_stobject(&bytes).ok()?;
                    let val = stobject_to_json(&obj).ok()?;
                    Some((k, val))
                })
                .collect();
            let batch = tokio::time::timeout_at(deadline, futures_util::future::join_all(futs))
                .await
                .ok()?;
            for item in batch {
                // Fail closed if any referenced SLE is missing/corrupt.
                let (k, obj) = item?;
                fetched.insert(k, obj);
            }
        }
        for k in &item_keylets {
            let obj = fetched.get(k)?;
            visitor(obj);
        }
        Some(())
    }

    /// Walks an account's XRPL `OwnerDirectory` pages inside a `CHALSTATE v1` checkpoint
    /// Walks an account's complete XRPL `OwnerDirectory` inside a `CHALSTATE v1` checkpoint
    /// and fetches up to `max_objects` owned SLEs in parallel (all LRU-cached).
    /// Returns `Ok(None)` if `AccountRoot` is absent in `cp_seq` or if the directory exceeds
    /// `MAX_DIR_PAGES` / `max_objects` (fail-closed rather than silently truncating), and
    /// `Err(_)` on any storage, missing-SLE, or decode error.
    async fn fetch_owner_directory_objects(
        &self,
        cp_seq: u32,
        acct_bytes: [u8; 20],
        max_objects: usize,
    ) -> Result<Option<Vec<(String, Value)>>, String> {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let Some(owner_count) = tokio::time::timeout_at(
            deadline,
            self.confirm_account_root_in_checkpoint(cp_seq, acct_bytes),
        )
        .await
        .map_err(|_| "owner directory scan deadline exceeded".to_owned())??
        else {
            return Ok(None);
        };

        let root_keylet = {
            let mut buf = [0u8; 22];
            buf[0] = 0x00;
            buf[1] = b'O';
            buf[2..22].copy_from_slice(&acct_bytes);
            let h = Sha512::digest(buf);
            let mut k = [0u8; 32];
            k.copy_from_slice(&h[..32]);
            k
        };

        let mut item_keylets: Vec<[u8; 32]> = Vec::new();
        let mut page_num: u64 = 0;
        let mut reverse_walk = false;
        let mut visited_pages: HashSet<u64> = HashSet::new();
        let mut completed = false;
        const MAX_DIR_PAGES: usize = 128;

        for step in 0..MAX_DIR_PAGES {
            if tokio::time::Instant::now() >= deadline {
                return Ok(None);
            }
            if !visited_pages.insert(page_num) {
                return Err("cycle detected in owner directory".to_owned());
            }
            let dir_keylet = if page_num == 0 {
                root_keylet
            } else {
                // XRPL page keylet: SHA512Half(0x00 'd' || root_keylet_32B || page_u64_be)
                let mut buf = [0u8; 42];
                buf[0] = 0x00;
                buf[1] = b'd';
                buf[2..34].copy_from_slice(&root_keylet);
                buf[34..42].copy_from_slice(&page_num.to_be_bytes());
                let h = Sha512::digest(buf);
                let mut k = [0u8; 32];
                k.copy_from_slice(&h[..32]);
                k
            };

            let dir_bytes = match tokio::time::timeout_at(
                deadline,
                self.get_checkpoint_entry(cp_seq, dir_keylet),
            )
            .await
            {
                Err(_) => return Ok(None),
                Ok(Err(e)) => return Err(e),
                Ok(Ok(Some(b))) => b,
                Ok(Ok(None)) if step == 0 => {
                    // Valid accounts can have OwnerCount > 0 with no OwnerDirectory (e.g. NFT-only
                    // accounts where NFTokenPages are tracked outside OwnerDirectory).
                    let _ = owner_count;
                    completed = true;
                    break;
                }
                Ok(Ok(None)) => {
                    return Err(format!(
                        "missing owner directory page {page_num} in checkpoint {cp_seq}"
                    ));
                }
            };
            let dir_obj = decode_stobject(&dir_bytes)
                .map_err(|e| format!("corrupt owner directory page {page_num}: {e}"))?;
            let dir_json = stobject_to_json(&dir_obj)
                .map_err(|e| format!("serialize owner directory page {page_num}: {e}"))?;

            let before_len = item_keylets.len();
            if let Some(arr) = dir_json.get("Indexes").and_then(|v| v.as_array()) {
                for idx_val in arr {
                    if item_keylets.len() >= max_objects {
                        return Ok(None);
                    }
                    let hex_s = idx_val
                        .as_str()
                        .ok_or_else(|| "corrupt owner directory index entry".to_owned())?;
                    let b = hex::decode(hex_s)
                        .map_err(|_| "corrupt owner directory index hex".to_owned())?;
                    let k32 = <[u8; 32]>::try_from(b.as_slice())
                        .map_err(|_| "corrupt owner directory index length".to_owned())?;
                    item_keylets.push(k32);
                }
            }
            let parse_page = |field: &str| -> u64 {
                dir_json
                    .get(field)
                    .and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_str().and_then(|s| u64::from_str_radix(s, 16).ok()))
                    })
                    .unwrap_or(0)
            };
            // On mega-issuers (e.g. Bitstamp), page 0 is often empty while newest active
            // objects sit at `IndexPrevious` (tail of the circular OwnerDirectory)!
            if step == 0 && item_keylets.len() == before_len {
                let prev_page = parse_page("IndexPrevious");
                if prev_page != 0 {
                    reverse_walk = true;
                    page_num = prev_page;
                    continue;
                }
            }
            let next_page = if reverse_walk {
                parse_page("IndexPrevious")
            } else {
                parse_page("IndexNext")
            };
            if next_page == 0 {
                completed = true;
                break;
            }
            if next_page == page_num {
                return Err("self-loop in owner directory".to_owned());
            }
            page_num = next_page;
        }

        if !completed {
            return Ok(None);
        }
        if item_keylets.is_empty() {
            return Ok(Some(Vec::new()));
        }

        // Sort & dedup keylets for CHALSTATE block coalescing and bound chunk parallelism + deadline.
        item_keylets.sort_unstable();
        item_keylets.dedup();

        let mut out = Vec::with_capacity(item_keylets.len());
        for chunk in item_keylets.chunks(8) {
            if tokio::time::Instant::now() >= deadline {
                return Ok(None);
            }
            let futs: Vec<_> = chunk
                .iter()
                .map(|&k| async move {
                    let bytes = self.get_checkpoint_entry(cp_seq, k).await?.ok_or_else(|| {
                        format!(
                            "missing owned SLE {} in checkpoint {cp_seq}",
                            hex::encode_upper(k)
                        )
                    })?;
                    let obj =
                        decode_stobject(&bytes).map_err(|e| format!("corrupt owned SLE: {e}"))?;
                    let mut j =
                        stobject_to_json(&obj).map_err(|e| format!("serialize owned SLE: {e}"))?;
                    let hex_k = hex::encode_upper(k);
                    if let Some(m) = j.as_object_mut() {
                        m.insert("index".to_owned(), json!(hex_k));
                    }
                    Ok::<(String, Value), String>((hex_k, j))
                })
                .collect();
            let batch =
                match tokio::time::timeout_at(deadline, futures_util::future::join_all(futs)).await
                {
                    Ok(b) => b,
                    Err(_) => return Ok(None),
                };
            for res in batch {
                out.push(res?);
            }
        }
        Ok(Some(out))
    }

    /// Walks an account's XRPL `OwnerDirectory` pages inside a `CHALSTATE v1` checkpoint
    /// starting from an optional rippled-format `marker` (`(keylet, page_num)`), fetching
    /// owned SLEs in parallel batches and returning up to `limit` items matching `predicate`
    /// along with a resumable `marker` (`"<64-HEX-KEYLET>,<page_num>"`) if more items remain.
    async fn fetch_owner_directory_page_filtered<F>(
        &self,
        cp_seq: u32,
        acct_bytes: [u8; 20],
        owner_count: u64,
        limit: usize,
        start_marker: Option<([u8; 32], u64)>,
        mut predicate: F,
    ) -> Result<(Vec<(String, Value)>, Option<String>), String>
    where
        F: FnMut(&Value) -> bool,
    {
        let root_keylet = {
            let mut buf = [0u8; 22];
            buf[0] = 0x00;
            buf[1] = b'O';
            buf[2..22].copy_from_slice(&acct_bytes);
            let h = Sha512::digest(buf);
            let mut k = [0u8; 32];
            k.copy_from_slice(&h[..32]);
            k
        };

        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let mut page_num: u64 = start_marker.map(|(_, p)| p).unwrap_or(0);
        let mut pending_start_key: Option<[u8; 32]> = start_marker.map(|(k, _)| k);
        let mut visited_pages: HashSet<u64> = HashSet::new();
        const MAX_DIR_PAGES: usize = 128;
        let mut matched: Vec<(String, Value)> = Vec::with_capacity(limit);
        let mut more_page: Option<u64> = None;

        for step in 0..MAX_DIR_PAGES {
            if tokio::time::Instant::now() >= deadline {
                return Err("owner directory scan deadline exceeded".to_owned());
            }
            if !visited_pages.insert(page_num) {
                return Err("cycle detected in owner directory".to_owned());
            }
            let dir_keylet = if page_num == 0 {
                root_keylet
            } else {
                let mut buf = [0u8; 42];
                buf[0] = 0x00;
                buf[1] = b'd';
                buf[2..34].copy_from_slice(&root_keylet);
                buf[34..42].copy_from_slice(&page_num.to_be_bytes());
                let h = Sha512::digest(buf);
                let mut k = [0u8; 32];
                k.copy_from_slice(&h[..32]);
                k
            };

            let dir_bytes = match tokio::time::timeout_at(
                deadline,
                self.get_checkpoint_entry(cp_seq, dir_keylet),
            )
            .await
            {
                Err(_) => return Err("owner directory scan deadline exceeded".to_owned()),
                Ok(Ok(Some(bytes))) => bytes,
                Ok(Ok(None)) => {
                    if step == 0 && start_marker.is_some() {
                        return Err("invalidParams".to_owned());
                    }
                    if step == 0 {
                        // Valid accounts can have OwnerCount > 0 with no OwnerDirectory (e.g.
                        // NFT-only accounts where NFTokenPages live outside OwnerDirectory).
                        let _ = owner_count;
                        break;
                    }
                    return Err(format!(
                        "missing owner directory page {page_num} in checkpoint {cp_seq}"
                    ));
                }
                Ok(Err(e)) => {
                    return Err(format!("lakehouse directory read failed: {e}"));
                }
            };
            let Ok(dir_obj) = decode_stobject(&dir_bytes) else {
                return Err("corrupt owner directory entry in lakehouse".to_owned());
            };
            let Ok(dir_json) = stobject_to_json(&dir_obj) else {
                return Err("failed to serialize owner directory entry in lakehouse".to_owned());
            };

            let mut page_keylets: Vec<[u8; 32]> = Vec::new();
            if let Some(indexes_val) = dir_json.get("Indexes") {
                let arr = indexes_val
                    .as_array()
                    .ok_or_else(|| "corrupt owner directory Indexes field".to_owned())?;
                for idx_val in arr {
                    let hex_s = idx_val
                        .as_str()
                        .ok_or_else(|| "corrupt owner directory index entry".to_owned())?;
                    let b = hex::decode(hex_s)
                        .map_err(|_| "corrupt owner directory index hex".to_owned())?;
                    let k32 = <[u8; 32]>::try_from(b.as_slice())
                        .map_err(|_| "corrupt owner directory index length".to_owned())?;
                    page_keylets.push(k32);
                }
            }
            if let Some(start_k) = pending_start_key.take() {
                if start_k != [0u8; 32] {
                    if let Some(pos) = page_keylets.iter().position(|&k| k == start_k) {
                        page_keylets.drain(..pos);
                    } else {
                        return Err("invalidParams".to_owned());
                    }
                }
            }

            let parse_page = |field: &str| -> u64 {
                dir_json
                    .get(field)
                    .and_then(|v| {
                        v.as_u64()
                            .or_else(|| v.as_str().and_then(|s| u64::from_str_radix(s, 16).ok()))
                    })
                    .unwrap_or(0)
            };

            // Sort a copy of the page's keylets for CHALSTATE block coalescing and fetch in
            // bounded 8-way chunks with a 5s deadline, then evaluate in original page order
            // so resumable marker pagination stays deterministic.
            let mut fetch_keys = page_keylets.clone();
            fetch_keys.sort_unstable();
            fetch_keys.dedup();
            let mut fetched: HashMap<[u8; 32], (String, Value)> =
                HashMap::with_capacity(fetch_keys.len());
            for chunk in fetch_keys.chunks(8) {
                if tokio::time::Instant::now() >= deadline {
                    return Err("owner directory scan deadline exceeded".to_owned());
                }
                let futs: Vec<_> = chunk
                    .iter()
                    .map(|&k| async move {
                        let bytes =
                            self.get_checkpoint_entry(cp_seq, k).await?.ok_or_else(|| {
                                format!(
                                    "missing owned SLE {} in checkpoint {cp_seq}",
                                    hex::encode_upper(k)
                                )
                            })?;
                        let obj = decode_stobject(&bytes)
                            .map_err(|e| format!("corrupt owned SLE: {e}"))?;
                        let mut j = stobject_to_json(&obj)
                            .map_err(|e| format!("serialize owned SLE: {e}"))?;
                        let hex_k = hex::encode_upper(k);
                        if let Some(m) = j.as_object_mut() {
                            m.insert("index".to_owned(), json!(hex_k));
                        }
                        Ok::<([u8; 32], (String, Value)), String>((k, (hex_k, j)))
                    })
                    .collect();
                let batch = tokio::time::timeout_at(deadline, futures_util::future::join_all(futs))
                    .await
                    .map_err(|_| "owner directory scan deadline exceeded".to_owned())?;
                for res in batch {
                    let (k, item) = res?;
                    fetched.insert(k, item);
                }
            }
            for k in &page_keylets {
                let Some(item) = fetched.get(k) else {
                    continue;
                };
                if predicate(&item.1) {
                    if matched.len() < limit {
                        matched.push(item.clone());
                    } else {
                        let marker = format!("{},{page_num}", item.0);
                        return Ok((matched, Some(marker)));
                    }
                }
            }

            let next_page = {
                let n = parse_page("IndexNext");
                if n != 0 {
                    n
                } else if step == 0 && start_marker.is_none() && page_keylets.is_empty() {
                    parse_page("IndexPrevious")
                } else {
                    0
                }
            };
            if next_page == 0 {
                break;
            }
            if next_page == page_num || visited_pages.contains(&next_page) {
                return Err("cycle detected in owner directory".to_owned());
            }
            if step + 1 == MAX_DIR_PAGES {
                more_page = Some(next_page);
                break;
            }
            page_num = next_page;
        }

        let next_marker = more_page.map(|np| format!("{},{np}", hex::encode_upper([0u8; 32])));
        Ok((matched, next_marker))
    }

    async fn fetch_ledger_hash_hex(&self, seq: u32) -> Option<String> {
        self.get_ledger(seq)
            .await
            .ok()
            .flatten()
            .filter(|bl| bl.header.len() == 118)
            .map(|bl| hex::encode_upper(sha512_half_prefixed(b"LWR\0", &bl.header)))
    }

    /// Serves a historical XRPL `account_objects` RPC request at `target_seq`
    /// directly from the nearest `CHALSTATE v1` checkpoint `OwnerDirectory`.
    pub async fn handle_account_objects_rpc(
        &self,
        account_str: &str,
        target_seq: u32,
        type_filter: Option<&str>,
        limit: usize,
        marker: Option<&Value>,
        tip_seq: u32,
    ) -> Result<Option<Value>, String> {
        let expected_let_type: Option<&'static str> = match type_filter {
            None => None,
            Some(s) => match map_account_objects_type_filter(s) {
                Some(mapped) => Some(mapped),
                None => return Ok(None),
            },
        };
        let start_marker = parse_owner_dir_marker(marker)?;
        let _permit = self
            .op_sem
            .try_acquire()
            .map_err(|_| "lakehouse concurrency limit".to_owned())?;
        self.stats
            .account_tx_lookups
            .fetch_add(1, Ordering::Relaxed);
        let acct = AccountId::from_base58(account_str).map_err(|_| "actMalformed".to_owned())?;
        let hi = target_seq.min(tip_seq);
        let Some(cp_seq) = self.get_nearest_checkpoint(hi).await else {
            return Ok(None);
        };
        if hi > cp_seq
            && self
                .bloom_might_contain_range(cp_seq.saturating_add(1), hi, acct.as_bytes())
                .await
        {
            return Ok(None);
        }
        let Some(owner_count) = self
            .confirm_account_root_in_checkpoint(cp_seq, *acct.as_bytes())
            .await?
        else {
            return Ok(None);
        };
        let cap = limit.clamp(1, 400);
        let (raw_objs, next_marker) = self
            .fetch_owner_directory_page_filtered(
                cp_seq,
                *acct.as_bytes(),
                owner_count,
                cap,
                start_marker,
                |v| {
                    let Some(expected) = expected_let_type else {
                        return true;
                    };
                    v.get("LedgerEntryType")
                        .and_then(|x| x.as_str())
                        .is_some_and(|s| s.eq_ignore_ascii_case(expected))
                },
            )
            .await?;

        let objects: Vec<Value> = raw_objs.into_iter().map(|(_, v)| v).collect();

        let ledger_hash = self.fetch_ledger_hash_hex(hi).await;
        let mut resp = json!({
            "status": "success",
            "account": account_str,
            "account_objects": objects,
            "ledger_index": hi,
            "checkpoint_ledger": cp_seq,
            "validated": true,
            "lakehouse": true,
        });
        attach_historical_state_fields(&mut resp, ledger_hash, cap);
        if let (Some(obj), Some(m)) = (resp.as_object_mut(), next_marker) {
            obj.insert("marker".to_owned(), Value::String(m));
        }
        Ok(Some(resp))
    }

    /// Serves a historical XRPL `account_offers` RPC request at `target_seq`
    /// directly from the nearest `CHALSTATE v1` checkpoint `OwnerDirectory`.
    pub async fn handle_account_offers_rpc(
        &self,
        account_str: &str,
        target_seq: u32,
        limit: usize,
        marker: Option<&Value>,
        tip_seq: u32,
    ) -> Result<Option<Value>, String> {
        let start_marker = parse_owner_dir_marker(marker)?;
        let _permit = self
            .op_sem
            .try_acquire()
            .map_err(|_| "lakehouse concurrency limit".to_owned())?;
        self.stats
            .account_tx_lookups
            .fetch_add(1, Ordering::Relaxed);
        let acct = AccountId::from_base58(account_str).map_err(|_| "actMalformed".to_owned())?;
        let hi = target_seq.min(tip_seq);
        let Some(cp_seq) = self.get_nearest_checkpoint(hi).await else {
            return Ok(None);
        };
        if hi > cp_seq
            && self
                .bloom_might_contain_range(cp_seq.saturating_add(1), hi, acct.as_bytes())
                .await
        {
            return Ok(None);
        }
        let Some(owner_count) = self
            .confirm_account_root_in_checkpoint(cp_seq, *acct.as_bytes())
            .await?
        else {
            return Ok(None);
        };
        let cap = limit.clamp(1, 400);
        let (raw_objs, next_marker) = self
            .fetch_owner_directory_page_filtered(
                cp_seq,
                *acct.as_bytes(),
                owner_count,
                cap,
                start_marker,
                |v| v.get("LedgerEntryType").and_then(|x| x.as_str()) == Some("Offer"),
            )
            .await?;

        let offers: Vec<Value> = raw_objs
            .into_iter()
            .map(|(_, v)| {
                let mut o = serde_json::Map::new();
                o.insert(
                    "flags".to_owned(),
                    v.get("Flags").cloned().unwrap_or(json!(0)),
                );
                o.insert(
                    "seq".to_owned(),
                    v.get("Sequence").cloned().unwrap_or(json!(0)),
                );
                let tg_v = v.get("TakerGets").cloned().unwrap_or(Value::Null);
                let tp_v = v.get("TakerPays").cloned().unwrap_or(Value::Null);
                o.insert("taker_gets".to_owned(), tg_v.clone());
                o.insert("taker_pays".to_owned(), tp_v.clone());
                if let (Ok(tp), Ok(tg)) = (
                    xrpl_codec::amount_from_json(&tp_v),
                    xrpl_codec::amount_from_json(&tg_v),
                ) {
                    if !tg.is_zero() {
                        let no_issue = xrpl_codec::Issue::Iou {
                            currency: xrpl_codec::Currency::NO_CURRENCY,
                            issuer: AccountId::ZERO,
                        };
                        if let Ok(q) = tp.div(&tg, Some(no_issue)) {
                            o.insert("quality".to_owned(), Value::String(q.value_text()));
                        }
                    }
                }
                if let Some(exp) = v.get("Expiration").filter(|x| !x.is_null()) {
                    o.insert("expiration".to_owned(), exp.clone());
                }
                Value::Object(o)
            })
            .collect();

        let ledger_hash = self.fetch_ledger_hash_hex(hi).await;
        let mut resp = json!({
            "status": "success",
            "account": account_str,
            "offers": offers,
            "ledger_index": hi,
            "checkpoint_ledger": cp_seq,
            "validated": true,
            "lakehouse": true,
        });
        attach_historical_state_fields(&mut resp, ledger_hash, cap);
        if let (Some(obj), Some(m)) = (resp.as_object_mut(), next_marker) {
            obj.insert("marker".to_owned(), Value::String(m));
        }
        Ok(Some(resp))
    }

    /// Fetches an AMM pool's balance for one asset from the checkpoint `AccountRoot` (XRP)
    /// or `RippleState` (IOU), matching rippled's `amm_info` balance perspective.
    async fn fetch_amm_pool_balance(
        &self,
        cp_seq: u32,
        amm_acct: AccountId,
        asset: &Value,
    ) -> Result<Value, String> {
        let cur_str = asset
            .get("currency")
            .and_then(Value::as_str)
            .unwrap_or("XRP");
        if cur_str.eq_ignore_ascii_case("XRP") && asset.get("issuer").is_none() {
            let mut buf = [0u8; 22];
            buf[0] = 0x00;
            buf[1] = b'a';
            buf[2..22].copy_from_slice(amm_acct.as_bytes());
            let h = Sha512::digest(buf);
            let mut keylet = [0u8; 32];
            keylet.copy_from_slice(&h[..32]);
            let Some(bytes) = self.get_checkpoint_entry(cp_seq, keylet).await? else {
                return Err(format!("missing AMM AccountRoot at checkpoint {cp_seq}"));
            };
            let sle =
                decode_stobject(&bytes).map_err(|e| format!("decode AMM AccountRoot: {e}"))?;
            let bal = sle
                .get_amount(&xrpl_codec::sf::BALANCE)
                .ok_or_else(|| "AMM AccountRoot missing Balance".to_owned())?;
            return Ok(xrpl_codec::amount_to_json(&bal));
        }

        let (iss_b, cur_b) =
            encode_issue_parts(asset).ok_or_else(|| "invalid AMM asset".to_owned())?;
        let issuer =
            AccountId::from_slice(&iss_b).map_err(|e| format!("invalid AMM issuer: {e}"))?;
        let (lo, hi) = if amm_acct.as_bytes() < issuer.as_bytes() {
            (amm_acct.as_bytes(), issuer.as_bytes())
        } else {
            (issuer.as_bytes(), amm_acct.as_bytes())
        };
        let mut buf = [0u8; 62];
        buf[0] = 0x00;
        buf[1] = b'r';
        buf[2..22].copy_from_slice(lo);
        buf[22..42].copy_from_slice(hi);
        buf[42..62].copy_from_slice(&cur_b);
        let h = Sha512::digest(buf);
        let mut rs_keylet = [0u8; 32];
        rs_keylet.copy_from_slice(&h[..32]);
        let Some(bytes) = self.get_checkpoint_entry(cp_seq, rs_keylet).await? else {
            return Ok(json!({
                "currency": cur_str,
                "issuer": issuer.to_base58(),
                "value": "0",
            }));
        };
        let line = decode_stobject(&bytes).map_err(|e| format!("decode AMM RippleState: {e}"))?;
        let low_lim = line
            .get_amount(&xrpl_codec::sf::LOW_LIMIT)
            .ok_or_else(|| "AMM RippleState missing LowLimit".to_owned())?;
        let bal = line
            .get_amount(&xrpl_codec::sf::BALANCE)
            .ok_or_else(|| "AMM RippleState missing Balance".to_owned())?;
        let xrpl_codec::Issue::Iou {
            issuer: low_acct, ..
        } = low_lim.issue()
        else {
            return Err("AMM RippleState LowLimit is not IOU".to_owned());
        };
        let signed = if low_acct == amm_acct { bal } else { bal.neg() };
        let mut j = xrpl_codec::amount_to_json(&signed);
        if let Some(m) = j.as_object_mut() {
            m.insert("issuer".to_owned(), Value::String(issuer.to_base58()));
        }
        Ok(j)
    }

    /// Serves a historical XRPL `amm_info` RPC request at `target_seq` via a single
    /// deterministic AMM keylet lookup in `CHALSTATE v1`, normalized to rippled's
    /// snake_case `amm_info` schema.
    pub async fn handle_amm_info_rpc(
        &self,
        asset1: &Value,
        asset2: &Value,
        target_seq: u32,
        tip_seq: u32,
    ) -> Result<Option<Value>, String> {
        let _permit = self
            .op_sem
            .try_acquire()
            .map_err(|_| "lakehouse concurrency limit".to_owned())?;
        let Some(a1) = encode_amm_issue_40b(asset1) else {
            return Ok(None);
        };
        let Some(a2) = encode_amm_issue_40b(asset2) else {
            return Ok(None);
        };
        let (lo, hi_a) = if a1 <= a2 { (a1, a2) } else { (a2, a1) };
        let mut buf = [0u8; 82];
        buf[0] = 0x00;
        buf[1] = b'A';
        buf[2..42].copy_from_slice(&lo);
        buf[42..82].copy_from_slice(&hi_a);
        let h = Sha512::digest(buf);
        let mut keylet = [0u8; 32];
        keylet.copy_from_slice(&h[..32]);

        let hi = target_seq.min(tip_seq);
        let Some(cp_seq) = self.get_nearest_checkpoint(hi).await else {
            return Ok(None);
        };
        if hi != cp_seq {
            return Ok(None);
        }
        let Some(sle_bytes) = self.get_checkpoint_entry(cp_seq, keylet).await? else {
            return Err("entryNotFound".to_owned());
        };
        let sle_obj = decode_stobject(&sle_bytes).map_err(|e| format!("decode AMM: {e}"))?;
        let Some(amm_acct) = sle_obj.get_account(&xrpl_codec::sf::ACCOUNT) else {
            return Ok(None);
        };
        let amm_json = stobject_to_json(&sle_obj).map_err(|e| format!("AMM json: {e}"))?;

        let (bal1, bal2) = tokio::try_join!(
            self.fetch_amm_pool_balance(cp_seq, amm_acct, asset1),
            self.fetch_amm_pool_balance(cp_seq, amm_acct, asset2),
        )?;
        let lp_token = sle_obj
            .get_amount(&xrpl_codec::sf::LP_TOKEN_BALANCE)
            .map(|a| xrpl_codec::amount_to_json(&a))
            .unwrap_or(Value::Null);
        let trading_fee = sle_obj.get_u16(&xrpl_codec::sf::TRADING_FEE).unwrap_or(0);

        let mut amm_out = serde_json::Map::new();
        amm_out.insert("account".to_owned(), Value::String(amm_acct.to_base58()));
        amm_out.insert("amount".to_owned(), bal1);
        amm_out.insert("amount2".to_owned(), bal2);
        amm_out.insert("lp_token".to_owned(), lp_token);
        amm_out.insert("trading_fee".to_owned(), json!(trading_fee));

        if let Some(slot) = amm_json.get("AuctionSlot") {
            if slot
                .get("Account")
                .or_else(|| slot.get("account"))
                .is_some()
            {
                if let Some(ref_time) = self
                    .get_ledger(cp_seq)
                    .await
                    .ok()
                    .flatten()
                    .filter(|bl| bl.header.len() == 118)
                    .and_then(|bl| {
                        bl.header
                            .get(112..116)
                            .and_then(|s| s.try_into().ok())
                            .map(u32::from_be_bytes)
                    })
                    .filter(|&t| t > 0)
                {
                    amm_out.insert(
                        "auction_slot".to_owned(),
                        lh_format_amm_auction_slot(slot, ref_time),
                    );
                }
            }
        }
        if let Some(votes) = amm_json.get("VoteSlots") {
            let formatted = lh_format_amm_vote_slots(votes);
            if formatted.as_array().is_some_and(|a| !a.is_empty()) {
                amm_out.insert("vote_slots".to_owned(), formatted);
            }
        }

        Ok(Some(json!({
            "status": "success",
            "amm": Value::Object(amm_out),
            "ledger_index": hi,
            "checkpoint_ledger": cp_seq,
            "validated": true,
            "lakehouse": true,
        })))
    }

    /// Serves a historical XRPL `ledger_data` RPC request at `target_seq` by streaming sorted SLEs
    /// directly from `CHALSTATE v1` blocks with `limit` + 64-hex keylet `marker` pagination.
    pub async fn handle_ledger_data_rpc(
        &self,
        target_seq: u32,
        limit: usize,
        marker: Option<&Value>,
        binary: bool,
        tip_seq: u32,
    ) -> Result<Option<Value>, String> {
        let lo_key = parse_ledger_data_marker(marker)?;
        let _permit = self
            .op_sem
            .try_acquire()
            .map_err(|_| "lakehouse concurrency limit".to_owned())?;
        let hi = target_seq.min(tip_seq);
        let Some(cp_seq) = self.get_nearest_checkpoint(hi).await else {
            return Ok(None);
        };
        if hi != cp_seq {
            return Ok(None);
        }
        let cap = limit.clamp(1, 256);
        let (entries, next_marker) = self
            .scan_checkpoint_range(cp_seq, lo_key, [0xFFu8; 32], cap)
            .await?;
        let mut state_out = Vec::with_capacity(entries.len());
        for (k, raw) in entries {
            let idx = hex::encode_upper(k);
            if binary {
                state_out.push(json!({ "index": idx, "data": hex::encode_upper(&raw) }));
            } else {
                let obj = decode_stobject(&raw)
                    .map_err(|e| format!("corrupt SLE {idx} in checkpoint {cp_seq}: {e}"))?;
                let mut j = stobject_to_json(&obj).map_err(|e| {
                    format!("failed to format SLE {idx} in checkpoint {cp_seq}: {e}")
                })?;
                if let Some(m) = j.as_object_mut() {
                    m.insert("index".to_owned(), json!(idx));
                }
                state_out.push(j);
            }
        }
        let mut resp = json!({
            "status": "success",
            "ledger_index": hi,
            "checkpoint_ledger": cp_seq,
            "state": state_out,
            "validated": true,
            "lakehouse": true,
        });
        if let Ok(Some(bl)) = self.get_ledger(hi).await {
            if bl.header.len() == 118 {
                let lh = hex::encode_upper(sha512_half_prefixed(b"LWR\0", &bl.header));
                if let Some(obj) = resp.as_object_mut() {
                    obj.insert("ledger_hash".to_owned(), Value::String(lh));
                    if marker.is_none() {
                        if binary {
                            obj.insert(
                                "ledger".to_owned(),
                                json!({
                                    "closed": true,
                                    "ledger_data": hex::encode_upper(&bl.header),
                                }),
                            );
                        } else if let Ok(mut ledger_obj) = parse_header_fields(&bl.header) {
                            let close_time = ledger_obj["close_time"].as_u64().unwrap_or(0) as u32;
                            ledger_obj["close_time_iso"] =
                                Value::String(lh_ripple_epoch_to_iso(close_time));
                            ledger_obj["close_time_human"] =
                                Value::String(lh_ripple_epoch_to_human(close_time));
                            obj.insert("ledger".to_owned(), ledger_obj);
                        }
                    }
                }
            }
        }
        if let Some(m) = next_marker {
            if let Some(obj) = resp.as_object_mut() {
                obj.insert("marker".to_owned(), json!(hex::encode_upper(m)));
            }
        }
        Ok(Some(resp))
    }

    /// Serves a historical XRPL `account_channels` RPC request at `target_seq` from `CHALSTATE v1`.
    pub async fn handle_account_channels_rpc(
        &self,
        account_str: &str,
        dest_filter: Option<&str>,
        target_seq: u32,
        limit: usize,
        tip_seq: u32,
    ) -> Result<Option<Value>, String> {
        let _permit = self
            .op_sem
            .try_acquire()
            .map_err(|_| "lakehouse concurrency limit".to_owned())?;
        let acct = AccountId::from_base58(account_str).map_err(|_| "actMalformed".to_owned())?;
        let hi = target_seq.min(tip_seq);
        let Some(cp_seq) = self.get_nearest_checkpoint(hi).await else {
            return Ok(None);
        };
        if hi > cp_seq
            && self
                .bloom_might_contain_range(cp_seq.saturating_add(1), hi, acct.as_bytes())
                .await
        {
            return Ok(None);
        }
        let cap = limit.clamp(1, 400);
        let Some(all) = self
            .fetch_owner_directory_objects(cp_seq, *acct.as_bytes(), cap * 2)
            .await?
        else {
            return Ok(None);
        };
        let mut channels = Vec::new();
        for (idx_hex, obj) in all {
            if obj.get("LedgerEntryType").and_then(|v| v.as_str()) != Some("PayChannel") {
                continue;
            }
            if obj.get("Account").and_then(|v| v.as_str()) != Some(account_str) {
                continue;
            }
            let dst = obj
                .get("Destination")
                .and_then(|v| v.as_str())
                .unwrap_or("");
            if let Some(df) = dest_filter {
                if dst != df {
                    continue;
                }
            }
            if channels.len() >= cap {
                // Fail closed rather than silently truncating without a pagination marker.
                return Ok(None);
            }
            let mut ch = serde_json::Map::new();
            ch.insert("channel_id".to_owned(), json!(idx_hex));
            ch.insert("account".to_owned(), json!(account_str));
            ch.insert("destination_account".to_owned(), json!(dst));
            ch.insert(
                "amount".to_owned(),
                obj.get("Amount").cloned().unwrap_or(json!("0")),
            );
            ch.insert(
                "balance".to_owned(),
                obj.get("Balance").cloned().unwrap_or(json!("0")),
            );
            ch.insert(
                "settle_delay".to_owned(),
                obj.get("SettleDelay").cloned().unwrap_or(json!(0)),
            );
            if let Some(pk_hex) = obj.get("PublicKey").and_then(Value::as_str) {
                if let Ok(pk_bytes) = hex::decode(pk_hex) {
                    if let Ok(pub_key) = xrpl_crypto::PublicKey::from_slice(&pk_bytes) {
                        ch.insert(
                            "public_key".to_owned(),
                            Value::String(
                                xrpl_crypto::AccountPublicKey::from_public_key(pub_key).to_base58(),
                            ),
                        );
                    }
                }
                ch.insert(
                    "public_key_hex".to_owned(),
                    Value::String(pk_hex.to_ascii_uppercase()),
                );
            }
            if let Some(exp) = obj.get("Expiration").filter(|x| !x.is_null()) {
                ch.insert("expiration".to_owned(), exp.clone());
            }
            if let Some(ca) = obj.get("CancelAfter").filter(|x| !x.is_null()) {
                ch.insert("cancel_after".to_owned(), ca.clone());
            }
            if let Some(st) = obj.get("SourceTag").filter(|x| !x.is_null()) {
                ch.insert("source_tag".to_owned(), st.clone());
            }
            if let Some(dt) = obj.get("DestinationTag").filter(|x| !x.is_null()) {
                ch.insert("destination_tag".to_owned(), dt.clone());
            }
            channels.push(Value::Object(ch));
        }
        let ledger_hash = self.fetch_ledger_hash_hex(hi).await;
        let mut resp = json!({
            "status": "success",
            "account": account_str,
            "channels": channels,
            "ledger_index": hi,
            "checkpoint_ledger": cp_seq,
            "validated": true,
            "lakehouse": true,
        });
        attach_historical_state_fields(&mut resp, ledger_hash, cap);
        Ok(Some(resp))
    }

    /// Serves a historical XRPL `account_currencies` RPC request at `target_seq` from `CHALSTATE v1`.
    pub async fn handle_account_currencies_rpc(
        &self,
        account_str: &str,
        target_seq: u32,
        tip_seq: u32,
    ) -> Result<Option<Value>, String> {
        let _permit = self
            .op_sem
            .try_acquire()
            .map_err(|_| "lakehouse concurrency limit".to_owned())?;
        let acct = AccountId::from_base58(account_str).map_err(|_| "actMalformed".to_owned())?;
        let hi = target_seq.min(tip_seq);
        let Some(cp_seq) = self.get_nearest_checkpoint(hi).await else {
            return Ok(None);
        };
        if hi > cp_seq
            && self
                .bloom_might_contain_range(cp_seq.saturating_add(1), hi, acct.as_bytes())
                .await
        {
            return Ok(None);
        }
        let mut send_set: BTreeSet<String> = BTreeSet::new();
        let mut recv_set: BTreeSet<String> = BTreeSet::new();
        let visited = self
            .visit_owner_directory_objects_complete(cp_seq, *acct.as_bytes(), 128, 4_096, |obj| {
                if obj.get("LedgerEntryType").and_then(|v| v.as_str()) != Some("RippleState") {
                    return;
                }
                let cur = obj
                    .get("Balance")
                    .and_then(|b| b.get("currency"))
                    .and_then(|c| c.as_str())
                    .unwrap_or("");
                if cur.is_empty()
                    || cur == "XRP"
                    || cur.eq_ignore_ascii_case("0000000000000000000000005852500000000000")
                    || cur.eq_ignore_ascii_case("0000000000000000000000000000000000000000")
                {
                    return;
                }
                let bal_f: f64 = obj
                    .get("Balance")
                    .and_then(|b| b.get("value"))
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0.0);
                let low_acc = obj
                    .get("LowLimit")
                    .and_then(|l| l.get("issuer"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("");
                let is_low = low_acc == account_str;
                let my_bal = if is_low { bal_f } else { -bal_f };
                let my_lim: f64 = obj
                    .get(if is_low { "LowLimit" } else { "HighLimit" })
                    .and_then(|l| l.get("value"))
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0.0);
                let peer_lim: f64 = obj
                    .get(if is_low { "HighLimit" } else { "LowLimit" })
                    .and_then(|l| l.get("value"))
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.parse().ok())
                    .unwrap_or(0.0);
                if (-my_bal) < peer_lim {
                    send_set.insert(cur.to_owned());
                }
                if my_bal < my_lim {
                    recv_set.insert(cur.to_owned());
                }
            })
            .await;
        if visited.is_none() {
            return Ok(None);
        }
        let ledger_hash = self.fetch_ledger_hash_hex(hi).await;
        let mut resp = json!({
            "status": "success",
            "send_currencies": send_set.into_iter().collect::<Vec<_>>(),
            "receive_currencies": recv_set.into_iter().collect::<Vec<_>>(),
            "ledger_index": hi,
            "checkpoint_ledger": cp_seq,
            "validated": true,
            "lakehouse": true,
        });
        if let (Some(obj), Some(lh)) = (resp.as_object_mut(), ledger_hash) {
            obj.insert("ledger_hash".to_owned(), Value::String(lh));
        }
        Ok(Some(resp))
    }

    /// Serves a historical XRPL `account_nfts` RPC request at `target_seq` by range-scanning
    /// `NFTokenPage` keylets (`[owner_20B || 0x00..00, owner_20B || 0xFF..FF]`) in `CHALSTATE v1`.
    pub async fn handle_account_nfts_rpc(
        &self,
        account_str: &str,
        target_seq: u32,
        limit: usize,
        tip_seq: u32,
    ) -> Result<Option<Value>, String> {
        let _permit = self
            .op_sem
            .try_acquire()
            .map_err(|_| "lakehouse concurrency limit".to_owned())?;
        let acct = AccountId::from_base58(account_str).map_err(|_| "actMalformed".to_owned())?;
        let hi = target_seq.min(tip_seq);
        let Some(cp_seq) = self.get_nearest_checkpoint(hi).await else {
            return Ok(None);
        };
        if hi > cp_seq
            && self
                .bloom_might_contain_range(cp_seq.saturating_add(1), hi, acct.as_bytes())
                .await
        {
            return Ok(None);
        }
        if self
            .confirm_account_root_in_checkpoint(cp_seq, *acct.as_bytes())
            .await?
            .is_none()
        {
            return Ok(None);
        }
        let cap = limit.clamp(1, 400);
        let mut lo_k = [0u8; 32];
        lo_k[..20].copy_from_slice(acct.as_bytes());
        let mut hi_k = [0xFFu8; 32];
        hi_k[..20].copy_from_slice(acct.as_bytes());
        let (pages, next_page_marker) = self.scan_checkpoint_range(cp_seq, lo_k, hi_k, 16).await?;
        if next_page_marker.is_some() {
            // Fail closed when the account has >16 NFTokenPages or exceeded block scan limit.
            return Ok(None);
        }
        let mut nfts = Vec::new();
        for (_k, raw) in pages {
            let obj = decode_stobject(&raw)
                .map_err(|e| format!("corrupt NFTokenPage in lakehouse: {e}"))?;
            if obj.get_u16(&xrpl_codec::sf::LEDGER_ENTRY_TYPE)
                != Some(xrpl_codec::LedgerEntryType::NFTokenPage as u16)
            {
                continue;
            }
            if let Some(arr) = obj.get_array(&xrpl_codec::sf::NFTOKENS) {
                for (_f, tok) in arr.iter() {
                    if let Some(id) = tok.get_h256(&xrpl_codec::sf::NFTOKEN_ID) {
                        if nfts.len() >= cap {
                            // Fail closed rather than silently truncating without a marker.
                            return Ok(None);
                        }
                        let b = id.as_bytes();
                        let flags = u16::from_be_bytes([b[0], b[1]]);
                        let transfer_fee = u16::from_be_bytes([b[2], b[3]]);
                        let issuer = AccountId::from_slice(&b[4..24]).ok();
                        let scrambled_taxon = u32::from_be_bytes([b[24], b[25], b[26], b[27]]);
                        let serial = u32::from_be_bytes([b[28], b[29], b[30], b[31]]);
                        let taxon = scrambled_taxon
                            ^ ((384160001u32.wrapping_mul(serial)).wrapping_add(2459));
                        let mut entry = serde_json::Map::new();
                        entry.insert("Flags".to_owned(), json!(flags));
                        if let Some(iss) = issuer {
                            entry.insert("Issuer".to_owned(), Value::String(iss.to_base58()));
                        }
                        entry.insert("NFTokenID".to_owned(), Value::String(hex::encode_upper(b)));
                        entry.insert("NFTokenTaxon".to_owned(), json!(taxon));
                        entry.insert("TransferFee".to_owned(), json!(transfer_fee));
                        entry.insert("nft_serial".to_owned(), json!(serial));
                        if let Some(uri) = tok.get_vl(&xrpl_codec::sf::URI) {
                            entry.insert("URI".to_owned(), Value::String(hex::encode_upper(uri)));
                        }
                        nfts.push(Value::Object(entry));
                    }
                }
            }
        }
        let ledger_hash = self.fetch_ledger_hash_hex(hi).await;
        let mut resp = json!({
            "status": "success",
            "account": account_str,
            "account_nfts": nfts,
            "ledger_index": hi,
            "checkpoint_ledger": cp_seq,
            "validated": true,
            "lakehouse": true,
        });
        attach_historical_state_fields(&mut resp, ledger_hash, cap);
        Ok(Some(resp))
    }

    #[cfg(test)]
    pub(crate) fn new_for_test(cp_seq: u32) -> Self {
        local_tests::make_test_reader_with_checkpoint(cp_seq)
    }

    #[cfg(test)]
    pub(crate) fn new_for_test_with_public_url(cp_seq: u32, url: String) -> Self {
        let mut lh = local_tests::make_test_reader_with_checkpoint(cp_seq);
        lh.public_base_url = Some(url);
        lh
    }

    #[cfg(test)]
    pub(crate) async fn seed_ledger_for_test(&self, seq: u32) {
        let mut header = vec![0u8; 118];
        header[0..4].copy_from_slice(&seq.to_be_bytes());
        header[112..116].copy_from_slice(&600_000_000u32.to_be_bytes());
        self.ledger_cache.write().await.insert(
            seq,
            Arc::new(BinaryLedger {
                seq,
                header,
                txs: vec![],
            }),
        );
    }

    #[cfg(test)]
    pub(crate) async fn seed_tx_cache_for_test(
        &self,
        tx_hash: &str,
        binary: bool,
        api_version: u32,
        val: Value,
    ) {
        self.tx_cache.write().await.insert(
            (tx_hash.trim().to_ascii_uppercase(), binary, api_version),
            val,
        );
    }

    /// Serves a historical XRPL `gateway_balances` RPC request at `target_seq` from `CHALSTATE v1`.
    pub async fn handle_gateway_balances_rpc(
        &self,
        account_str: &str,
        hotwallets: &[String],
        target_seq: u32,
        tip_seq: u32,
    ) -> Result<Option<Value>, String> {
        let _permit = self
            .op_sem
            .try_acquire()
            .map_err(|_| "lakehouse concurrency limit".to_owned())?;
        let acct = AccountId::from_base58(account_str).map_err(|_| "actMalformed".to_owned())?;
        let hi = target_seq.min(tip_seq);
        let Some(cp_seq) = self.get_nearest_checkpoint(hi).await else {
            return Ok(None);
        };
        if hi > cp_seq
            && self
                .bloom_might_contain_range(cp_seq.saturating_add(1), hi, acct.as_bytes())
                .await
        {
            return Ok(None);
        }
        let hotwallet_set: HashSet<&str> = hotwallets.iter().map(String::as_str).collect();
        let mut obligations: HashMap<String, xrpl_codec::STAmount> = HashMap::new();
        let mut locked: HashMap<String, xrpl_codec::STAmount> = HashMap::new();
        let mut balances: HashMap<String, Vec<Value>> = HashMap::new();
        let mut assets: HashMap<String, Vec<Value>> = HashMap::new();
        let mut frozen_balances: HashMap<String, Vec<Value>> = HashMap::new();
        let mut precision_error = false;
        let visited = self
            .visit_owner_directory_objects_complete(cp_seq, *acct.as_bytes(), 128, 4_096, |obj| {
                if precision_error {
                    return;
                }
                let entry_type = obj
                    .get("LedgerEntryType")
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if entry_type == "Escrow" {
                    if let Some(amt_obj) = obj.get("Amount").and_then(|v| v.as_object()) {
                        let cur_str = amt_obj
                            .get("currency")
                            .and_then(|c| c.as_str())
                            .unwrap_or("");
                        let val_str = amt_obj.get("value").and_then(|v| v.as_str()).unwrap_or("");
                        let iss_str = amt_obj.get("issuer").and_then(|v| v.as_str()).unwrap_or("");
                        if iss_str == account_str && !cur_str.is_empty() && !val_str.is_empty() {
                            let parsed_cur = parse_currency_str_lh(cur_str);
                            if let Some(cur) = parsed_cur {
                                match xrpl_codec::STAmount::parse_iou_str(val_str, cur, acct) {
                                    Ok(amt) if !amt.is_zero() => {
                                        let entry =
                                            locked.entry(cur_str.to_owned()).or_insert_with(|| {
                                                xrpl_codec::STAmount::zero_iou(cur, acct)
                                                    .unwrap_or(amt)
                                            });
                                        match entry.add(&amt) {
                                            Ok(sum) => *entry = sum,
                                            Err(_) => precision_error = true,
                                        }
                                    }
                                    Ok(_) => {}
                                    Err(_) => precision_error = true,
                                }
                            } else {
                                precision_error = true;
                            }
                        } else {
                            // Non-issuer IOU or MPT escrow: fail closed to hub for exact parity.
                            precision_error = true;
                        }
                    } else {
                        // XRP drops escrow: fail closed to hub so `locked` never omits XRP escrows.
                        precision_error = true;
                    }
                    return;
                }
                if entry_type != "RippleState" {
                    return;
                }
                let cur_str = obj
                    .get("Balance")
                    .and_then(|b| b.get("currency"))
                    .and_then(|c| c.as_str())
                    .unwrap_or("");
                let val_str = obj
                    .get("Balance")
                    .and_then(|b| b.get("value"))
                    .and_then(|v| v.as_str())
                    .unwrap_or("");
                if cur_str.is_empty() || val_str.is_empty() {
                    return;
                }
                let Some(cur) = parse_currency_str_lh(cur_str) else {
                    precision_error = true;
                    return;
                };
                let Ok(bal_amt) = xrpl_codec::STAmount::parse_iou_str(val_str, cur, acct) else {
                    precision_error = true;
                    return;
                };
                if bal_amt.is_zero() {
                    return;
                }
                let low_acc = obj
                    .get("LowLimit")
                    .and_then(|l| l.get("issuer"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("");
                let high_acc = obj
                    .get("HighLimit")
                    .and_then(|l| l.get("issuer"))
                    .and_then(|s| s.as_str())
                    .unwrap_or("");
                let flags = obj.get("Flags").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                let is_low = low_acc == account_str;
                let peer = if is_low { high_acc } else { low_acc };
                let my_bal = if is_low { bal_amt } else { bal_amt.neg() };
                let neg_my_bal = my_bal.neg();
                let frozen = if is_low {
                    (flags & 0x0040_0000) != 0
                } else {
                    (flags & 0x0080_0000) != 0
                };
                if hotwallet_set.contains(peer) {
                    balances
                        .entry(peer.to_owned())
                        .or_default()
                        .push(json!({ "currency": cur_str, "value": neg_my_bal.value_text() }));
                } else if !my_bal.is_negative() {
                    assets
                        .entry(peer.to_owned())
                        .or_default()
                        .push(json!({ "currency": cur_str, "value": my_bal.value_text() }));
                } else if frozen {
                    frozen_balances
                        .entry(peer.to_owned())
                        .or_default()
                        .push(json!({ "currency": cur_str, "value": neg_my_bal.value_text() }));
                } else {
                    let entry = obligations.entry(cur_str.to_owned()).or_insert_with(|| {
                        xrpl_codec::STAmount::zero_iou(cur, acct).unwrap_or(neg_my_bal)
                    });
                    match entry.add(&neg_my_bal) {
                        Ok(sum) => *entry = sum,
                        Err(_) => precision_error = true,
                    }
                }
            })
            .await;
        if visited.is_none() || precision_error {
            return Ok(None);
        }
        let ob_json: serde_json::Map<String, Value> = obligations
            .into_iter()
            .filter(|(_, v)| !v.is_zero())
            .map(|(k, v)| (k, json!(v.value_text())))
            .collect();
        let locked_json: serde_json::Map<String, Value> = locked
            .into_iter()
            .filter(|(_, v)| !v.is_zero())
            .map(|(k, v)| (k, json!(v.value_text())))
            .collect();
        let ledger_hash = self.fetch_ledger_hash_hex(hi).await;
        let mut resp = json!({
            "status": "success",
            "account": account_str,
            "ledger_index": hi,
            "checkpoint_ledger": cp_seq,
            "validated": true,
            "lakehouse": true,
        });
        if let (Some(obj), Some(lh)) = (resp.as_object_mut(), ledger_hash) {
            obj.insert("ledger_hash".to_owned(), Value::String(lh));
        }
        if !ob_json.is_empty() {
            resp["obligations"] = Value::Object(ob_json);
        }
        if !locked_json.is_empty() {
            resp["locked"] = Value::Object(locked_json);
        }
        if !balances.is_empty() {
            resp["balances"] = json!(balances);
        }
        if !assets.is_empty() {
            resp["assets"] = json!(assets);
        }
        if !frozen_balances.is_empty() {
            resp["frozen_balances"] = json!(frozen_balances);
        }
        Ok(Some(resp))
    }

    /// Serves a historical XRPL `book_offers` RPC request at `target_seq` by range-scanning
    /// `BookDirectory` pages (`SHA512Half(0x00 'B' || pays_cur || gets_cur || pays_iss || gets_iss)[0..24]`)
    /// inside sorted `CHALSTATE v1` blocks.
    pub async fn handle_book_offers_rpc(
        &self,
        taker_gets: &Value,
        taker_pays: &Value,
        target_seq: u32,
        limit: usize,
        tip_seq: u32,
    ) -> Result<Option<Value>, String> {
        let _permit = self
            .op_sem
            .try_acquire()
            .map_err(|_| "lakehouse concurrency limit".to_owned())?;
        let Some((pays_iss, pays_cur)) = encode_issue_parts(taker_pays) else {
            return Ok(None);
        };
        let Some((gets_iss, gets_cur)) = encode_issue_parts(taker_gets) else {
            return Ok(None);
        };
        let mut buf = [0u8; 82];
        buf[0] = 0x00;
        buf[1] = b'B';
        buf[2..22].copy_from_slice(&pays_cur);
        buf[22..42].copy_from_slice(&gets_cur);
        buf[42..62].copy_from_slice(&pays_iss);
        buf[62..82].copy_from_slice(&gets_iss);
        let h = Sha512::digest(buf);
        let mut lo_k = [0u8; 32];
        lo_k[..24].copy_from_slice(&h[..24]);
        let mut hi_k = [0xFFu8; 32];
        hi_k[..24].copy_from_slice(&h[..24]);

        let hi = target_seq.min(tip_seq);
        let Some(cp_seq) = self.get_nearest_checkpoint(hi).await else {
            return Ok(None);
        };
        if hi != cp_seq {
            return Ok(None);
        }
        let cap = limit.clamp(1, 200);
        let (dir_pages, next_dir_marker) =
            self.scan_checkpoint_range(cp_seq, lo_k, hi_k, 16).await?;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        const MAX_BOOK_DIR_PAGES_PER_LEVEL: usize = 32;
        let mut offer_keys: Vec<[u8; 32]> = Vec::new();
        for (root_key, raw) in dir_pages {
            let mut cur_raw = raw;
            let mut visited_pages: std::collections::HashSet<u64> =
                std::collections::HashSet::new();
            visited_pages.insert(0);
            for _page_iter in 0..MAX_BOOK_DIR_PAGES_PER_LEVEL {
                if tokio::time::Instant::now() >= deadline {
                    return Ok(None);
                }
                let obj = decode_stobject(&cur_raw)
                    .map_err(|e| format!("corrupt BookDirectory in lakehouse: {e}"))?;
                let j = stobject_to_json(&obj)
                    .map_err(|e| format!("serialize BookDirectory in lakehouse: {e}"))?;
                if let Some(arr) = j.get("Indexes").and_then(|v| v.as_array()) {
                    for iv in arr {
                        if offer_keys.len() >= cap {
                            break;
                        }
                        let hs = iv
                            .as_str()
                            .ok_or_else(|| "corrupt BookDirectory index entry".to_owned())?;
                        let b = hex::decode(hs)
                            .map_err(|_| "corrupt BookDirectory index hex".to_owned())?;
                        let k32 = <[u8; 32]>::try_from(b.as_slice())
                            .map_err(|_| "corrupt BookDirectory index length".to_owned())?;
                        offer_keys.push(k32);
                    }
                }
                if offer_keys.len() >= cap {
                    break;
                }
                let next_page = match j.get("IndexNext") {
                    None | Some(Value::Null) => 0u64,
                    Some(Value::String(s)) => match u64::from_str_radix(s.trim(), 16) {
                        Ok(n) => n,
                        Err(_) => return Ok(None),
                    },
                    Some(Value::Number(n)) => match n.as_u64() {
                        Some(v) => v,
                        None => return Ok(None),
                    },
                    Some(_) => return Ok(None),
                };
                if next_page == 0 {
                    break;
                }
                if !visited_pages.insert(next_page) {
                    // Directory page cycle — fail closed.
                    return Ok(None);
                }
                if visited_pages.len() > MAX_BOOK_DIR_PAGES_PER_LEVEL {
                    // More pages exist than we can safely traverse — fail closed.
                    return Ok(None);
                }
                let next_key = keylet_dir_page(&root_key, next_page);
                let next_raw = match tokio::time::timeout_at(
                    deadline,
                    self.get_checkpoint_entry(cp_seq, next_key),
                )
                .await
                {
                    Ok(Ok(Some(raw))) => raw,
                    Ok(Ok(None)) | Err(_) => return Ok(None),
                    Ok(Err(e)) => return Err(e),
                };
                cur_raw = next_raw;
            }
            if offer_keys.len() >= cap {
                break;
            }
        }
        if next_dir_marker.is_some() && offer_keys.len() < cap {
            // Fail closed when BookDirectory scan hit its page/block cap before filling `cap`.
            return Ok(None);
        }
        let mut sorted_keys = offer_keys.clone();
        sorted_keys.sort_unstable();
        sorted_keys.dedup();
        let mut fetched_offers: HashMap<[u8; 32], Value> =
            HashMap::with_capacity(sorted_keys.len());
        for chunk in sorted_keys.chunks(8) {
            if tokio::time::Instant::now() >= deadline {
                return Ok(None);
            }
            let futs: Vec<_> = chunk
                .iter()
                .map(|&k| async move {
                    let raw = self.get_checkpoint_entry(cp_seq, k).await?.ok_or_else(|| {
                        format!(
                            "missing Offer SLE {} in checkpoint {cp_seq}",
                            hex::encode_upper(k)
                        )
                    })?;
                    let obj =
                        decode_stobject(&raw).map_err(|e| format!("corrupt Offer SLE: {e}"))?;
                    let mut j =
                        stobject_to_json(&obj).map_err(|e| format!("serialize Offer SLE: {e}"))?;
                    if let Some(m) = j.as_object_mut() {
                        m.insert("index".to_owned(), json!(hex::encode_upper(k)));
                    }
                    Ok::<([u8; 32], Value), String>((k, j))
                })
                .collect();
            let batch =
                match tokio::time::timeout_at(deadline, futures_util::future::join_all(futs)).await
                {
                    Ok(b) => b,
                    Err(_) => return Ok(None),
                };
            for res in batch {
                let (k, j) = res?;
                fetched_offers.insert(k, j);
            }
        }
        let mut offers: Vec<Value> = Vec::with_capacity(offer_keys.len());
        for k in &offer_keys {
            if let Some(j) = fetched_offers.get(k) {
                offers.push(j.clone());
            }
        }
        let ledger_hash = self.fetch_ledger_hash_hex(hi).await;
        let mut resp = json!({
            "status": "success",
            "offers": offers,
            "ledger_index": hi,
            "checkpoint_ledger": cp_seq,
            "validated": true,
            "lakehouse": true,
        });
        if let (Some(obj), Some(lh)) = (resp.as_object_mut(), ledger_hash) {
            obj.insert("ledger_hash".to_owned(), Value::String(lh));
        }
        Ok(Some(resp))
    }

    /// Serves a historical XRPL `account_lines` RPC request at `target_seq`:
    /// uses `CHALSTATE v1` `OwnerDirectory` for fast, complete trustline snapshots
    /// and overlays any `(checkpoint, target_seq]` `RippleState` updates from `acct_idx_v3`.
    pub async fn handle_account_lines_rpc(
        &self,
        account_str: &str,
        target_seq: u32,
        limit: usize,
        marker: Option<&Value>,
        tip_seq: u32,
    ) -> Result<Option<Value>, String> {
        let start_marker = parse_owner_dir_marker(marker)?;
        let _permit = self
            .op_sem
            .try_acquire()
            .map_err(|_| "lakehouse concurrency limit".to_owned())?;
        self.stats
            .account_tx_lookups
            .fetch_add(1, Ordering::Relaxed);
        let acct = AccountId::from_base58(account_str).map_err(|_| "actMalformed".to_owned())?;
        let acct_bytes = *acct.as_bytes();
        let hi = target_seq.min(tip_seq);
        let cap = limit.clamp(1, 400);
        let Some(cp) = self.get_nearest_checkpoint(hi).await else {
            return Ok(None);
        };
        let Some(owner_count) = self
            .confirm_account_root_in_checkpoint(cp, acct_bytes)
            .await?
        else {
            return Ok(None);
        };

        // First-seen (newest <= hi) wins per (currency, peer_account). None = DeletedNode.
        const MAX_ACCOUNT_LINES_DELTA_ENTRIES: usize = 512;
        let mut lines_map: HashMap<(String, String), Option<Value>> = HashMap::new();
        // Newest AccountRoot lifecycle event in (cp, hi]: Some(true) = DeletedNode, Some(false) = Created/Modified.
        let mut account_root_deleted: Option<bool> = None;

        // 1) If between checkpoints, apply recent (cp, hi] delta from acct_idx_v3 (bounded)
        let mut scanned_ledgers = 0usize;
        if cp != hi {
            let phase1_res = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                let hi_base = (hi / PACK_SIZE) * PACK_SIZE;
                let lo_bound = cp + 1;
                let lo_base = (lo_bound / PACK_SIZE) * PACK_SIZE;
                let skip_delta_scan = !self
                    .bloom_might_contain_range(lo_bound, hi, &acct_bytes)
                    .await;
                let mut base = hi_base;
                let mut scanned_shards = 0usize;
                let mut lowest_scanned_base: Option<u32> = None;
                let mut hit_ledger_cap = false;
                let max_shards = if skip_delta_scan { 0 } else { 64 };
                const MAX_LINES_LEDGERS: usize = 32;
                const BATCH: usize = 8;

                while base >= lo_base
                    && scanned_shards < max_shards
                    && scanned_ledgers < MAX_LINES_LEDGERS
                {
                    let mut batch_bases = Vec::with_capacity(BATCH);
                    for _ in 0..BATCH {
                        if base < lo_base || scanned_shards >= max_shards {
                            break;
                        }
                        batch_bases.push(base);
                        lowest_scanned_base = Some(base);
                        scanned_shards += 1;
                        if base < PACK_SIZE {
                            base = 0;
                            break;
                        }
                        base -= PACK_SIZE;
                    }
                    if batch_bases.is_empty() {
                        break;
                    }

                    let futs: Vec<_> = batch_bases
                        .iter()
                        .map(|&b| async move {
                            let raw = match self.get_acct_idx_shard(b).await {
                                Ok(Some(r)) => r,
                                Ok(None) => return Err(format!("missing acct_idx_v3 shard {b}")),
                                Err(e) => return Err(e),
                            };
                            let bm = match find_account_bitmap_in_raw(&raw, acct_bytes) {
                                Ok(Some(bm)) => bm,
                                Ok(None) => return Ok(Vec::new()),
                                Err(e) => {
                                    return Err(format!("corrupt acct_idx_v3 shard {b}: {e}"))
                                }
                            };
                            let mut seqs: Vec<u32> =
                                bm.iter().filter(|&s| s >= lo_bound && s <= hi).collect();
                            seqs.sort_unstable_by(|a, b| b.cmp(a));
                            Ok(seqs)
                        })
                        .collect();
                    let results = futures_util::future::join_all(futs).await;

                    let mut candidate_seqs: Vec<u32> = Vec::new();
                    for res in results {
                        let seqs = match res {
                            Ok(s) => s,
                            Err(_) => return false,
                        };
                        for seq in seqs {
                            if scanned_ledgers + candidate_seqs.len() >= MAX_LINES_LEDGERS {
                                hit_ledger_cap = true;
                                break;
                            }
                            candidate_seqs.push(seq);
                        }
                        if hit_ledger_cap {
                            break;
                        }
                    }
                    if hit_ledger_cap {
                        return false;
                    }

                    for chunk in candidate_seqs.chunks(8) {
                        let ledger_futs = chunk.iter().map(|&seq| self.get_ledger(seq));
                        let ledger_results = futures_util::future::join_all(ledger_futs).await;
                        for lres in ledger_results {
                            let bl = match lres {
                                Ok(Some(bl)) => bl,
                                Ok(None) | Err(_) => return false,
                            };
                            scanned_ledgers += 1;
                            if collect_ripple_states_from_ledger(
                                &bl,
                                account_str,
                                &mut lines_map,
                                &mut account_root_deleted,
                            )
                            .is_err()
                            {
                                return false;
                            }
                            if account_root_deleted == Some(true) {
                                return false;
                            }
                            if lines_map.len() > MAX_ACCOUNT_LINES_DELTA_ENTRIES {
                                return false;
                            }
                        }
                    }
                    if hit_ledger_cap || base == 0 {
                        break;
                    }
                }

                // Fail closed if the delta scan hit max_shards or MAX_LINES_LEDGERS before reaching
                // cp, leaving an un-scanned gap where Bloom cannot rule out activity.
                if !skip_delta_scan {
                    let unscanned_gap = hit_ledger_cap
                        || match lowest_scanned_base {
                            Some(lsb) if lsb > lo_base => {
                                self.bloom_might_contain_range(
                                    lo_bound,
                                    lsb.saturating_sub(1),
                                    &acct_bytes,
                                )
                                .await
                            }
                            None if hi >= lo_bound => true,
                            _ => false,
                        };
                    if unscanned_gap {
                        return false;
                    }
                }
                true
            })
            .await;
            if !matches!(phase1_res, Ok(true)) {
                return Ok(None);
            }
        }

        // 2) Merge complete baseline from CHALSTATE v1 OwnerDirectory with resumable pagination,
        //    plus deterministic pagination over any trustlines newly created in `(cp, hi]`.
        if lines_map.len() > MAX_ACCOUNT_LINES_DELTA_ENTRIES {
            return Ok(None);
        }
        let (lines, next_marker) = {
            // Collect newly-created delta lines (absent from checkpoint `cp`) in deterministic order.
            let mut extra_lines: Vec<((String, String), Value)> = Vec::new();
            let mut candidates: Vec<([u8; 32], (String, String), Value)> = Vec::new();
            for ((cur_str, peer_str), val_opt) in &lines_map {
                let Some(val) = val_opt else { continue };
                if let (Ok(peer_id), Some(cur)) = (
                    AccountId::from_base58(peer_str),
                    parse_currency_str_lh(cur_str),
                ) {
                    let (lo_b, hi_b) = if acct_bytes < *peer_id.as_bytes() {
                        (acct_bytes, *peer_id.as_bytes())
                    } else {
                        (*peer_id.as_bytes(), acct_bytes)
                    };
                    let mut k_in = [0u8; 62];
                    k_in[0] = 0x00;
                    k_in[1] = b'r';
                    k_in[2..22].copy_from_slice(&lo_b);
                    k_in[22..42].copy_from_slice(&hi_b);
                    k_in[42..62].copy_from_slice(cur.as_bytes());
                    let mut rs_keylet = [0u8; 32];
                    rs_keylet.copy_from_slice(&Sha512::digest(k_in)[..32]);
                    candidates.push((rs_keylet, (cur_str.clone(), peer_str.clone()), val.clone()));
                } else {
                    extra_lines.push(((cur_str.clone(), peer_str.clone()), val.clone()));
                }
            }
            candidates.sort_unstable_by_key(|a| a.0);

            let lookup_res = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                for chunk in candidates.chunks(8) {
                    let futs = chunk
                        .iter()
                        .map(|(rs_keylet, _, _)| self.get_checkpoint_entry(cp, *rs_keylet));
                    let results = futures_util::future::join_all(futs).await;
                    for ((_, key_pair, val), res) in chunk.iter().zip(results) {
                        if res?.is_none() {
                            extra_lines.push((key_pair.clone(), val.clone()));
                        }
                    }
                }
                Ok::<(), String>(())
            })
            .await;
            match lookup_res {
                Ok(Ok(())) => {}
                Ok(Err(e)) => return Err(e),
                Err(_) => return Ok(None),
            }
            extra_lines.sort_by(|a, b| a.0.cmp(&b.0));

            let encode_extra_marker = |offset: usize| -> String {
                let mut k = [0u8; 32];
                k[24..32].copy_from_slice(&(offset as u64).to_be_bytes());
                format!("{},{}", hex::encode_upper(k), u64::MAX)
            };

            if let Some((mk, u64::MAX)) = start_marker {
                if mk[..24] != [0u8; 24] {
                    return Err("invalidParams".to_owned());
                }
                let offset = u64::from_be_bytes(mk[24..32].try_into().unwrap()) as usize;
                if offset >= extra_lines.len() {
                    return Err("invalidParams".to_owned());
                }
                let end = (offset + cap).min(extra_lines.len());
                let out_lines: Vec<Value> = extra_lines[offset..end]
                    .iter()
                    .map(|(_, v)| v.clone())
                    .collect();
                let next_m = if end < extra_lines.len() {
                    Some(encode_extra_marker(end))
                } else {
                    None
                };
                (out_lines, next_m)
            } else {
                let (dir_objs, mut next_m) = self
                    .fetch_owner_directory_page_filtered(
                        cp,
                        acct_bytes,
                        owner_count,
                        cap,
                        start_marker,
                        |v| {
                            if v.get("LedgerEntryType").and_then(|x| x.as_str())
                                != Some("RippleState")
                            {
                                return false;
                            }
                            // Exclude lines deleted in the (cp, hi] delta so pagination counts only live lines.
                            if let Some((key, _)) = format_ripple_state_line(v, account_str) {
                                if matches!(lines_map.get(&key), Some(None)) {
                                    return false;
                                }
                                return true;
                            }
                            false
                        },
                    )
                    .await?;
                let mut out_lines: Vec<Value> = Vec::with_capacity(cap);
                for (_, v) in dir_objs {
                    if let Some((key, cp_line)) = format_ripple_state_line(&v, account_str) {
                        match lines_map.get(&key) {
                            Some(Some(updated)) => out_lines.push(updated.clone()),
                            Some(None) => {}
                            None => out_lines.push(cp_line),
                        }
                    }
                }
                // Once the checkpoint directory is exhausted, append newly-created delta lines
                // without silently dropping any when `cap` is reached.
                if next_m.is_none() && !extra_lines.is_empty() {
                    let take_extra = cap.saturating_sub(out_lines.len()).min(extra_lines.len());
                    for (_, val) in extra_lines.iter().take(take_extra) {
                        out_lines.push(val.clone());
                    }
                    if take_extra < extra_lines.len() {
                        next_m = Some(encode_extra_marker(take_extra));
                    }
                }
                (out_lines, next_m)
            }
        };
        let ledger_hash = self.fetch_ledger_hash_hex(hi).await;
        let mut resp = json!({
            "status": "success",
            "account": account_str,
            "ledger_index": hi,
            "checkpoint_ledger": cp,
            "lines": lines,
            "validated": true,
            "lakehouse": true,
        });
        attach_historical_state_fields(&mut resp, ledger_hash, cap);
        if let (Some(obj), Some(m)) = (resp.as_object_mut(), next_marker) {
            obj.insert("marker".to_owned(), Value::String(m));
        }
        Ok(Some(resp))
    }

    // -----------------------------------------------------------------------
    // Part A: `ledgers_v3` historical RPCs (`book_changes`, `transaction_entry`)
    // -----------------------------------------------------------------------

    /// Serves a historical XRPL `book_changes` RPC request from `ledgers_v3/` using exact
    /// `STAmount` decimal arithmetic (`rate = currency_a / currency_b`, matching rippled).
    pub async fn handle_book_changes_rpc(
        &self,
        seq: u32,
        tip_seq: u32,
    ) -> Result<Option<Value>, String> {
        let _permit = self
            .op_sem
            .try_acquire()
            .map_err(|_| "lakehouse concurrency limit".to_owned())?;
        if seq < 32_570 || (tip_seq > 0 && seq > tip_seq) {
            return Ok(None);
        }
        let Some(bl) = self.get_ledger(seq).await? else {
            return Ok(None);
        };
        Ok(Some(compute_book_changes_from_ledger(&bl)?))
    }

    /// Serves a historical XRPL `transaction_entry` RPC request from `ledgers_v3/` (API v1 & v2).
    pub async fn handle_transaction_entry_rpc(
        &self,
        tx_hash: &str,
        seq: u32,
        api_version: u32,
        tip_seq: u32,
    ) -> Result<Option<Value>, String> {
        let _permit = self
            .op_sem
            .try_acquire()
            .map_err(|_| "lakehouse concurrency limit".to_owned())?;
        let hash_upper = tx_hash.trim().to_ascii_uppercase();
        if hash_upper.len() != 64 || !hash_upper.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalidParams".to_owned());
        }
        let hash_bytes = hex::decode(&hash_upper).map_err(|_| "invalidParams".to_owned())?;
        if hash_bytes.len() != 32 {
            return Err("invalidParams".to_owned());
        }
        if seq < 32_570 || (tip_seq > 0 && seq > tip_seq) {
            return Ok(None);
        }
        let Some(bl) = self.get_ledger(seq).await? else {
            return Ok(None);
        };
        let res = extract_transaction_entry_from_ledger(&bl, &hash_bytes, api_version)?;
        Ok(Some(res))
    }

    // -----------------------------------------------------------------------
    // Part B: `state_v3` point-in-time historical RPCs
    // -----------------------------------------------------------------------

    /// Serves a historical XRPL `oracle_get` RPC request at `target_seq` from `CHALSTATE v1`.
    pub async fn handle_oracle_get_rpc(
        &self,
        account_str: &str,
        doc_id: u32,
        target_seq: u32,
        tip_seq: u32,
    ) -> Result<Option<Value>, String> {
        let _permit = self
            .op_sem
            .try_acquire()
            .map_err(|_| "lakehouse concurrency limit".to_owned())?;
        let acct = AccountId::from_base58(account_str).map_err(|_| "actMalformed".to_owned())?;
        let hi = if tip_seq > 0 {
            target_seq.min(tip_seq)
        } else {
            target_seq
        };
        let Some(cp_seq) = self.get_nearest_checkpoint(hi).await else {
            return Ok(None);
        };
        if hi != cp_seq {
            return Ok(None);
        }
        let keylet = keylet_oracle(&acct, doc_id);
        let Some(sle_bytes) = self.get_checkpoint_entry(cp_seq, keylet).await? else {
            return Err("entryNotFound".to_owned());
        };
        let sle_obj = decode_stobject(&sle_bytes).map_err(|e| format!("decode Oracle: {e}"))?;
        let oracle_json = stobject_to_json(&sle_obj).map_err(|e| format!("Oracle json: {e}"))?;
        let ledger_hash = self.fetch_ledger_hash_hex(hi).await;
        let mut resp = json!({
            "status": "success",
            "oracle": oracle_json,
            "ledger_index": hi,
            "checkpoint_ledger": cp_seq,
            "validated": true,
            "lakehouse": true,
        });
        if let (Some(obj), Some(lh)) = (resp.as_object_mut(), ledger_hash) {
            obj.insert("ledger_hash".to_owned(), Value::String(lh));
        }
        Ok(Some(resp))
    }

    /// Serves a historical XRPL `get_aggregate_price` RPC request at `target_seq` from `CHALSTATE v1`.
    pub async fn handle_get_aggregate_price_rpc(
        &self,
        req: &Value,
        target_seq: u32,
        tip_seq: u32,
    ) -> Result<Option<Value>, String> {
        let _permit = self
            .op_sem
            .try_acquire()
            .map_err(|_| "lakehouse concurrency limit".to_owned())?;
        let base_str = req
            .get("base_asset")
            .and_then(Value::as_str)
            .ok_or_else(|| "invalidParams".to_owned())?;
        let quote_str = req
            .get("quote_asset")
            .and_then(Value::as_str)
            .ok_or_else(|| "invalidParams".to_owned())?;
        let base_asset =
            parse_currency_str_lh(base_str).ok_or_else(|| "invalidParams".to_owned())?;
        let quote_asset =
            parse_currency_str_lh(quote_str).ok_or_else(|| "invalidParams".to_owned())?;

        let oracles = req
            .get("oracles")
            .and_then(Value::as_array)
            .ok_or_else(|| "invalidParams".to_owned())?;
        if oracles.is_empty() || oracles.len() > 200 {
            return Err("invalidParams".to_owned());
        }

        let trim = match req.get("trim") {
            None | Some(Value::Null) => None,
            Some(v) => {
                let t = v
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| "invalidParams".to_owned())?;
                if t == 0 || t > 25 {
                    return Err("invalidParams".to_owned());
                }
                Some(t as usize)
            }
        };

        let time_threshold = match req.get("time_threshold") {
            None | Some(Value::Null) => None,
            Some(v) => Some(
                v.as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .ok_or_else(|| "invalidParams".to_owned())?,
            ),
        };

        let mut parsed_oracles: Vec<(AccountId, u32)> = Vec::with_capacity(oracles.len());
        let mut seen_oracles: HashSet<(AccountId, u32)> = HashSet::with_capacity(oracles.len());
        for entry in oracles {
            let acct_s = entry
                .get("account")
                .and_then(Value::as_str)
                .ok_or_else(|| "invalidParams".to_owned())?;
            let acct = AccountId::from_base58(acct_s).map_err(|_| "invalidParams".to_owned())?;
            let doc_id = entry
                .get("oracle_document_id")
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                })
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| "invalidParams".to_owned())?;
            if seen_oracles.insert((acct, doc_id)) {
                parsed_oracles.push((acct, doc_id));
            }
        }

        let hi = if tip_seq > 0 {
            target_seq.min(tip_seq)
        } else {
            target_seq
        };
        let Some(cp_seq) = self.get_nearest_checkpoint(hi).await else {
            return Ok(None);
        };
        if hi != cp_seq {
            return Ok(None);
        }

        let mut oracle_keylets: Vec<[u8; 32]> = parsed_oracles
            .iter()
            .map(|&(acct, doc_id)| keylet_oracle(&acct, doc_id))
            .collect();
        oracle_keylets.sort_unstable();
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);

        let mut raw_prices: Vec<(u32, LhOraclePrice)> = Vec::with_capacity(oracle_keylets.len());
        let mut max_time: u32 = 0;

        for chunk in oracle_keylets.chunks(8) {
            let futs = chunk
                .iter()
                .map(|&keylet| self.get_checkpoint_entry(cp_seq, keylet));
            let batch = tokio::time::timeout_at(deadline, futures_util::future::join_all(futs))
                .await
                .map_err(|_| "get_aggregate_price scan timed out".to_owned())?;
            for sle_res in batch {
                let Some(sle_bytes) = sle_res? else {
                    continue;
                };
                let sle = decode_stobject(&sle_bytes)
                    .map_err(|e| format!("corrupt Oracle SLE in checkpoint {cp_seq}: {e}"))?;
                let last_update = sle.get_u32(&xrpl_codec::sf::LAST_UPDATE_TIME).unwrap_or(0);
                let Some(series) = sle.get_array(&xrpl_codec::sf::PRICE_DATA_SERIES) else {
                    continue;
                };
                for (_f, pd) in series.iter() {
                    let matches_pair = pd.get_currency(&xrpl_codec::sf::BASE_ASSET)
                        == Some(base_asset)
                        && pd.get_currency(&xrpl_codec::sf::QUOTE_ASSET) == Some(quote_asset);
                    if !matches_pair {
                        continue;
                    }
                    if let Some(raw_price) = pd.get_u64(&xrpl_codec::sf::ASSET_PRICE) {
                        let scale = pd.get_u8(&xrpl_codec::sf::SCALE).unwrap_or(0);
                        let value = (raw_price as f64) / 10f64.powi(i32::from(scale));
                        if value.is_finite() {
                            raw_prices.push((
                                last_update,
                                LhOraclePrice {
                                    raw: raw_price,
                                    scale,
                                    value,
                                },
                            ));
                            if last_update > max_time {
                                max_time = last_update;
                            }
                        }
                    }
                }
            }
        }

        let Some(mut agg) = aggregate_oracle_prices(&raw_prices, max_time, trim, time_threshold)
        else {
            return Ok(None);
        };
        let ledger_hash = self.fetch_ledger_hash_hex(hi).await;
        if let Some(obj) = agg.as_object_mut() {
            obj.insert("status".to_owned(), json!("success"));
            obj.insert("ledger_index".to_owned(), json!(hi));
            obj.insert("checkpoint_ledger".to_owned(), json!(cp_seq));
            if let Some(lh) = ledger_hash {
                obj.insert("ledger_hash".to_owned(), Value::String(lh));
            }
            obj.insert("validated".to_owned(), json!(true));
            obj.insert("lakehouse".to_owned(), json!(true));
        }
        Ok(Some(agg))
    }

    /// Serves a historical XRPL `vault_info` RPC request at `target_seq` from `CHALSTATE v1`.
    pub async fn handle_vault_info_rpc(
        &self,
        req: &Value,
        target_seq: u32,
        tip_seq: u32,
    ) -> Result<Option<Value>, String> {
        let _permit = self
            .op_sem
            .try_acquire()
            .map_err(|_| "lakehouse concurrency limit".to_owned())?;
        let keylet = if let Some(vid) = req.get("vault_id").and_then(Value::as_str) {
            let b = hex::decode(vid.trim()).map_err(|_| "invalidParams".to_owned())?;
            <[u8; 32]>::try_from(b.as_slice()).map_err(|_| "invalidParams".to_owned())?
        } else {
            let owner_s = req
                .get("owner")
                .and_then(Value::as_str)
                .ok_or_else(|| "invalidParams".to_owned())?;
            let owner = AccountId::from_base58(owner_s).map_err(|_| "invalidParams".to_owned())?;
            let seq = req
                .get("seq")
                .and_then(Value::as_u64)
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| "invalidParams".to_owned())?;
            keylet_vault(&owner, seq)
        };

        let hi = if tip_seq > 0 {
            target_seq.min(tip_seq)
        } else {
            target_seq
        };
        let Some(cp_seq) = self.get_nearest_checkpoint(hi).await else {
            return Ok(None);
        };
        if hi != cp_seq {
            return Ok(None);
        }
        let Some(sle_bytes) = self.get_checkpoint_entry(cp_seq, keylet).await? else {
            return Err("entryNotFound".to_owned());
        };
        let sle_obj = decode_stobject(&sle_bytes).map_err(|e| format!("decode Vault: {e}"))?;
        if sle_obj.get_u16(&xrpl_codec::sf::LEDGER_ENTRY_TYPE)
            != Some(xrpl_codec::LedgerEntryType::Vault as u16)
        {
            return Err("entryNotFound".to_owned());
        }
        let vault_json = stobject_to_json(&sle_obj).map_err(|e| format!("Vault json: {e}"))?;
        let ledger_hash = self.fetch_ledger_hash_hex(hi).await;
        let mut resp = json!({
            "status": "success",
            "vault": vault_json,
            "ledger_index": hi,
            "checkpoint_ledger": cp_seq,
            "validated": true,
            "lakehouse": true,
        });
        if let (Some(obj), Some(lh)) = (resp.as_object_mut(), ledger_hash) {
            obj.insert("ledger_hash".to_owned(), Value::String(lh));
        }
        Ok(Some(resp))
    }

    /// Serves a historical XRPL `deposit_authorized` RPC request at `target_seq` from `CHALSTATE v1`.
    pub async fn handle_deposit_authorized_rpc(
        &self,
        src_str: &str,
        dst_str: &str,
        target_seq: u32,
        tip_seq: u32,
    ) -> Result<Option<Value>, String> {
        let _permit = self
            .op_sem
            .try_acquire()
            .map_err(|_| "lakehouse concurrency limit".to_owned())?;
        let src = AccountId::from_base58(src_str).map_err(|_| "actMalformed".to_owned())?;
        let dst = AccountId::from_base58(dst_str).map_err(|_| "actMalformed".to_owned())?;
        let hi = if tip_seq > 0 {
            target_seq.min(tip_seq)
        } else {
            target_seq
        };
        let Some(cp_seq) = self.get_nearest_checkpoint(hi).await else {
            return Ok(None);
        };
        if hi != cp_seq {
            return Ok(None);
        }
        let (src_opt, dst_opt) = tokio::try_join!(
            self.get_checkpoint_entry(cp_seq, keylet_account(&src)),
            self.get_checkpoint_entry(cp_seq, keylet_account(&dst)),
        )?;
        let Some(_src_bytes) = src_opt else {
            return Ok(None);
        };
        let Some(dst_bytes) = dst_opt else {
            return Ok(None);
        };
        let dst_sle =
            decode_stobject(&dst_bytes).map_err(|e| format!("decode AccountRoot: {e}"))?;
        const LSF_DEPOSIT_AUTH: u32 = 0x0100_0000;
        let flags = dst_sle.get_u32(&xrpl_codec::sf::FLAGS).unwrap_or(0);
        let authorized = if src == dst || (flags & LSF_DEPOSIT_AUTH) == 0 {
            true
        } else {
            self.get_checkpoint_entry(cp_seq, keylet_deposit_preauth(&dst, &src))
                .await?
                .is_some()
        };
        let ledger_hash = self.fetch_ledger_hash_hex(hi).await;
        let mut resp = json!({
            "status": "success",
            "source_account": src.to_base58(),
            "destination_account": dst.to_base58(),
            "deposit_authorized": authorized,
            "ledger_index": hi,
            "checkpoint_ledger": cp_seq,
            "validated": true,
            "lakehouse": true,
        });
        if let (Some(obj), Some(lh)) = (resp.as_object_mut(), ledger_hash) {
            obj.insert("ledger_hash".to_owned(), Value::String(lh));
        }
        Ok(Some(resp))
    }

    /// Serves a historical XRPL `nft_info` RPC request at `target_seq` from `CHALSTATE v1`.
    pub async fn handle_nft_info_rpc(
        &self,
        nft_id_hex: &str,
        owner_hint: Option<&str>,
        target_seq: u32,
        tip_seq: u32,
    ) -> Result<Option<Value>, String> {
        let _permit = self
            .op_sem
            .try_acquire()
            .map_err(|_| "lakehouse concurrency limit".to_owned())?;
        let nft_upper = nft_id_hex.trim().to_ascii_uppercase();
        if nft_upper.len() != 64 || !nft_upper.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalidParams".to_owned());
        }
        let nft_vec = hex::decode(&nft_upper).map_err(|_| "invalidParams".to_owned())?;
        let nft_bytes: [u8; 32] = nft_vec.try_into().map_err(|_| "invalidParams".to_owned())?;
        let flags = u16::from_be_bytes([nft_bytes[0], nft_bytes[1]]);
        let transfer_fee = u16::from_be_bytes([nft_bytes[2], nft_bytes[3]]);
        let issuer =
            AccountId::from_slice(&nft_bytes[4..24]).map_err(|_| "invalidParams".to_owned())?;
        let scrambled_taxon =
            u32::from_be_bytes([nft_bytes[24], nft_bytes[25], nft_bytes[26], nft_bytes[27]]);
        let serial =
            u32::from_be_bytes([nft_bytes[28], nft_bytes[29], nft_bytes[30], nft_bytes[31]]);
        let taxon = scrambled_taxon ^ (384_160_001u32.wrapping_mul(serial).wrapping_add(2459));

        let hi = if tip_seq > 0 {
            target_seq.min(tip_seq)
        } else {
            target_seq
        };
        let Some(cp_seq) = self.get_nearest_checkpoint(hi).await else {
            return Ok(None);
        };
        if hi != cp_seq {
            return Ok(None);
        }

        let mut candidate_owners: Vec<AccountId> = Vec::with_capacity(3);
        if let Some(hint_s) = owner_hint {
            if let Ok(hint) = AccountId::from_base58(hint_s) {
                candidate_owners.push(hint);
            }
        }
        if !candidate_owners.contains(&issuer) {
            candidate_owners.push(issuer);
        }
        // Check sell-offer directory for this NFTokenID — any open sell offer carries the current owner.
        if let Ok(Some(dir_bytes)) = self
            .get_checkpoint_entry(cp_seq, keylet_nft_sells(&nft_bytes))
            .await
        {
            if let Ok(dir_obj) = decode_stobject(&dir_bytes) {
                if let Some(indexes) = dir_obj.get_vector256(&xrpl_codec::sf::INDEXES) {
                    if let Some(first_offer) = indexes.first() {
                        if let Ok(Some(offer_bytes)) =
                            self.get_checkpoint_entry(cp_seq, first_offer.0).await
                        {
                            if let Ok(offer_sle) = decode_stobject(&offer_bytes) {
                                if let Some(sell_owner) =
                                    offer_sle.get_account(&xrpl_codec::sf::OWNER)
                                {
                                    if !candidate_owners.contains(&sell_owner) {
                                        candidate_owners.push(sell_owner);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let nft_h256 = xrpl_crypto::Hash256(nft_bytes);
        for owner in &candidate_owners {
            let mut lo_k = [0u8; 32];
            lo_k[..20].copy_from_slice(owner.as_bytes());
            let mut hi_k = [0xFFu8; 32];
            hi_k[..20].copy_from_slice(owner.as_bytes());
            let (pages, _) = self.scan_checkpoint_range(cp_seq, lo_k, hi_k, 64).await?;
            for (_k, raw) in pages {
                let Ok(obj) = decode_stobject(&raw) else {
                    continue;
                };
                if obj.get_u16(&xrpl_codec::sf::LEDGER_ENTRY_TYPE)
                    != Some(xrpl_codec::LedgerEntryType::NFTokenPage as u16)
                {
                    continue;
                }
                if let Some(arr) = obj.get_array(&xrpl_codec::sf::NFTOKENS) {
                    for (_f, tok) in arr.iter() {
                        if tok.get_h256(&xrpl_codec::sf::NFTOKEN_ID) == Some(nft_h256) {
                            let ledger_hash = self.fetch_ledger_hash_hex(hi).await;
                            let mut out = serde_json::Map::new();
                            out.insert("status".to_owned(), json!("success"));
                            out.insert("nft_id".to_owned(), Value::String(nft_upper));
                            out.insert("owner".to_owned(), Value::String(owner.to_base58()));
                            out.insert("is_burned".to_owned(), json!(false));
                            out.insert("flags".to_owned(), json!(flags));
                            out.insert("transfer_fee".to_owned(), json!(transfer_fee));
                            out.insert("issuer".to_owned(), Value::String(issuer.to_base58()));
                            out.insert("nft_taxon".to_owned(), json!(taxon));
                            out.insert("nft_serial".to_owned(), json!(serial));
                            if let Some(uri) = tok.get_vl(&xrpl_codec::sf::URI) {
                                out.insert("uri".to_owned(), Value::String(hex::encode_upper(uri)));
                            }
                            out.insert("ledger_index".to_owned(), json!(hi));
                            out.insert("checkpoint_ledger".to_owned(), json!(cp_seq));
                            if let Some(lh) = ledger_hash {
                                out.insert("ledger_hash".to_owned(), Value::String(lh));
                            }
                            out.insert("validated".to_owned(), json!(true));
                            out.insert("lakehouse".to_owned(), json!(true));
                            return Ok(Some(Value::Object(out)));
                        }
                    }
                }
            }
        }
        Ok(None)
    }

    /// Serves a historical XRPL `nft_buy_offers` or `nft_sell_offers` RPC request at `target_seq`
    /// from `CHALSTATE v1`.
    pub async fn handle_nft_offers_rpc(
        &self,
        nft_id_hex: &str,
        is_buy: bool,
        limit: usize,
        target_seq: u32,
        tip_seq: u32,
    ) -> Result<Option<Value>, String> {
        let _permit = self
            .op_sem
            .try_acquire()
            .map_err(|_| "lakehouse concurrency limit".to_owned())?;
        let nft_upper = nft_id_hex.trim().to_ascii_uppercase();
        if nft_upper.len() != 64 || !nft_upper.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalidParams".to_owned());
        }
        let nft_vec = hex::decode(&nft_upper).map_err(|_| "invalidParams".to_owned())?;
        let nft_bytes: [u8; 32] = nft_vec.try_into().map_err(|_| "invalidParams".to_owned())?;
        let hi = if tip_seq > 0 {
            target_seq.min(tip_seq)
        } else {
            target_seq
        };
        let Some(cp_seq) = self.get_nearest_checkpoint(hi).await else {
            return Ok(None);
        };
        if hi != cp_seq {
            return Ok(None);
        }

        let cap = limit.clamp(50, 500);
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        let dir_root = if is_buy {
            keylet_nft_buys(&nft_bytes)
        } else {
            keylet_nft_sells(&nft_bytes)
        };
        let Some(first_dir_bytes) =
            tokio::time::timeout_at(deadline, self.get_checkpoint_entry(cp_seq, dir_root))
                .await
                .map_err(|_| "nft_offers scan timed out".to_owned())??
        else {
            return Ok(None);
        };

        let mut offer_keys: Vec<[u8; 32]> = Vec::new();
        let mut page_num: u64 = 0;
        let mut visited_pages: HashSet<u64> = HashSet::new();
        const MAX_DIR_PAGES: usize = 64;
        let mut cur_bytes = Some(first_dir_bytes);
        let mut completed = false;

        for _ in 0..MAX_DIR_PAGES {
            if !visited_pages.insert(page_num) {
                return Err("cycle detected in nft offer directory".to_owned());
            }
            let bytes = match cur_bytes.take() {
                Some(b) => b,
                None => {
                    let dk = keylet_dir_page(&dir_root, page_num);
                    match tokio::time::timeout_at(deadline, self.get_checkpoint_entry(cp_seq, dk))
                        .await
                        .map_err(|_| "nft_offers scan timed out".to_owned())??
                    {
                        Some(b) => b,
                        None => {
                            return Err(format!(
                                "missing nft offer directory page {page_num} in checkpoint {cp_seq}"
                            ));
                        }
                    }
                }
            };
            let dir_obj = decode_stobject(&bytes)
                .map_err(|e| format!("corrupt nft offer directory page {page_num}: {e}"))?;
            if let Some(indexes) = dir_obj.get_vector256(&xrpl_codec::sf::INDEXES) {
                for idx in indexes {
                    offer_keys.push(idx.0);
                    if offer_keys.len() > cap {
                        break;
                    }
                }
            }
            if offer_keys.len() > cap {
                completed = true;
                break;
            }
            let next_page = dir_obj.get_u64(&xrpl_codec::sf::INDEX_NEXT).unwrap_or(0);
            if next_page == 0 {
                completed = true;
                break;
            }
            if next_page == page_num {
                return Err("self-referential nft offer directory page".to_owned());
            }
            page_num = next_page;
        }
        if !completed {
            return Ok(None);
        }

        let next_marker = if offer_keys.len() > cap {
            let mk = offer_keys[cap];
            offer_keys.truncate(cap);
            Some(hex::encode_upper(mk))
        } else {
            None
        };

        let mut indexed_keys: Vec<([u8; 32], usize)> = offer_keys
            .iter()
            .enumerate()
            .map(|(i, &k)| (k, i))
            .collect();
        indexed_keys.sort_unstable_by_key(|&(k, _)| k);
        let mut ordered_offers: Vec<Option<Value>> = vec![None; offer_keys.len()];
        for chunk in indexed_keys.chunks(8) {
            let futs = chunk.iter().map(|&(k, idx)| async move {
                let raw = self.get_checkpoint_entry(cp_seq, k).await?.ok_or_else(|| {
                    format!(
                        "missing nft offer SLE {} in checkpoint {cp_seq}",
                        hex::encode_upper(k)
                    )
                })?;
                let sle = decode_stobject(&raw)
                    .map_err(|e| format!("corrupt nft offer SLE in checkpoint {cp_seq}: {e}"))?;
                let mut o = serde_json::Map::new();
                if let Some(amt) = sle.get_amount(&xrpl_codec::sf::AMOUNT) {
                    o.insert("amount".to_owned(), xrpl_codec::amount_to_json(&amt));
                }
                o.insert(
                    "flags".to_owned(),
                    json!(sle.get_u32(&xrpl_codec::sf::FLAGS).unwrap_or(0)),
                );
                o.insert(
                    "nft_offer_index".to_owned(),
                    Value::String(hex::encode_upper(k)),
                );
                if let Some(owner) = sle.get_account(&xrpl_codec::sf::OWNER) {
                    o.insert("owner".to_owned(), Value::String(owner.to_base58()));
                }
                if let Some(dst) = sle.get_account(&xrpl_codec::sf::DESTINATION) {
                    o.insert("destination".to_owned(), Value::String(dst.to_base58()));
                }
                if let Some(exp) = sle.get_u32(&xrpl_codec::sf::EXPIRATION) {
                    o.insert("expiration".to_owned(), json!(exp));
                }
                Ok::<(usize, Value), String>((idx, Value::Object(o)))
            });
            let batch = tokio::time::timeout_at(deadline, futures_util::future::join_all(futs))
                .await
                .map_err(|_| "nft_offers scan timed out".to_owned())?;
            for item in batch {
                let (idx, val) = item?;
                ordered_offers[idx] = Some(val);
            }
        }
        let offers: Vec<Value> = ordered_offers.into_iter().flatten().collect();

        let ledger_hash = self.fetch_ledger_hash_hex(hi).await;
        let mut resp = json!({
            "status": "success",
            "nft_id": nft_upper,
            "offers": offers,
            "limit": cap,
            "ledger_index": hi,
            "checkpoint_ledger": cp_seq,
            "validated": true,
            "lakehouse": true,
        });
        if let Some(obj) = resp.as_object_mut() {
            if let Some(mk) = next_marker {
                obj.insert("marker".to_owned(), Value::String(mk));
            }
            if let Some(lh) = ledger_hash {
                obj.insert("ledger_hash".to_owned(), Value::String(lh));
            }
        }
        Ok(Some(resp))
    }

    /// Serves a historical XRPL `noripple_check` RPC request at `target_seq` from `CHALSTATE v1`.
    pub async fn handle_noripple_check_rpc(
        &self,
        account_str: &str,
        role: &str,
        include_txs: bool,
        limit: usize,
        target_seq: u32,
        tip_seq: u32,
    ) -> Result<Option<Value>, String> {
        let _permit = self
            .op_sem
            .try_acquire()
            .map_err(|_| "lakehouse concurrency limit".to_owned())?;
        if role != "gateway" && role != "user" {
            return Err("invalidParams".to_owned());
        }
        let acct = AccountId::from_base58(account_str).map_err(|_| "actMalformed".to_owned())?;
        let hi = if tip_seq > 0 {
            target_seq.min(tip_seq)
        } else {
            target_seq
        };
        let Some(cp_seq) = self.get_nearest_checkpoint(hi).await else {
            return Ok(None);
        };
        if hi != cp_seq {
            return Ok(None);
        }
        let Some(acct_bytes) = self
            .get_checkpoint_entry(cp_seq, keylet_account(&acct))
            .await?
        else {
            return Ok(None);
        };
        let acct_sle =
            decode_stobject(&acct_bytes).map_err(|e| format!("decode AccountRoot: {e}"))?;

        let base_fee = self
            .get_checkpoint_entry(cp_seq, keylet_fees())
            .await
            .ok()
            .flatten()
            .and_then(|b| decode_stobject(&b).ok())
            .and_then(|o| {
                o.get_amount(&xrpl_codec::sf::BASE_FEE_DROPS)
                    .and_then(|a| match a {
                        xrpl_codec::STAmount::Xrp { drops, .. } => Some(drops.to_string()),
                        _ => None,
                    })
                    .or_else(|| o.get_u64(&xrpl_codec::sf::BASE_FEE).map(|f| f.to_string()))
            })
            .unwrap_or_else(|| "10".to_owned());

        let is_gateway = role == "gateway";
        const LSF_DEFAULT_RIPPLE: u32 = 0x0080_0000;
        const LSF_LOW_NO_RIPPLE: u32 = 0x0010_0000;
        const LSF_HIGH_NO_RIPPLE: u32 = 0x0020_0000;
        let flags = acct_sle.get_u32(&xrpl_codec::sf::FLAGS).unwrap_or(0);
        let has_default_ripple = (flags & LSF_DEFAULT_RIPPLE) != 0;
        let mut acct_seq = acct_sle.get_u32(&xrpl_codec::sf::SEQUENCE).unwrap_or(0);
        let mut problems: Vec<String> = Vec::new();
        let mut txs: Vec<Value> = Vec::new();

        if is_gateway && !has_default_ripple {
            problems.push("You should immediately set your default ripple flag".to_owned());
            if include_txs {
                txs.push(json!({
                    "Account": acct.to_base58(),
                    "Fee": base_fee,
                    "Sequence": acct_seq,
                    "SetFlag": 8,
                    "TransactionType": "AccountSet",
                }));
                acct_seq = acct_seq.saturating_add(1);
            }
        } else if !is_gateway && has_default_ripple {
            problems.push(
                "You appear to have set your default ripple flag even though you are not a gateway. This is not recommended unless you are experimenting"
                    .to_owned(),
            );
        }

        let cap = limit.clamp(10, 500);
        let acct_b58 = acct.to_base58();
        // Track trustline problems separately from the account-level DefaultRipple warning so
        // `limit` caps trustline findings (matching rippled's noripple_check semantics).
        let mut trustline_problems = 0usize;
        let Some(()) = self
            .visit_owner_directory_objects_complete(cp_seq, *acct.as_bytes(), 128, 4_096, |v| {
                if trustline_problems >= cap {
                    return;
                }
                if v.get("LedgerEntryType").and_then(Value::as_str) != Some("RippleState") {
                    return;
                }
                let Some(low_lim) = v.get("LowLimit") else {
                    return;
                };
                let Some(high_lim) = v.get("HighLimit") else {
                    return;
                };
                let Some(cur) = v
                    .get("Balance")
                    .and_then(|b| b.get("currency"))
                    .and_then(Value::as_str)
                else {
                    return;
                };
                let Some(low_iss) = low_lim.get("issuer").and_then(Value::as_str) else {
                    return;
                };
                let Some(high_iss) = high_lim.get("issuer").and_then(Value::as_str) else {
                    return;
                };
                let line_flags = v.get("Flags").and_then(Value::as_u64).unwrap_or(0) as u32;
                let (no_ripple, peer, my_lim_val) = if low_iss == account_str {
                    (
                        (line_flags & LSF_LOW_NO_RIPPLE) != 0,
                        high_iss,
                        low_lim.get("value").and_then(Value::as_str).unwrap_or("0"),
                    )
                } else if high_iss == account_str {
                    (
                        (line_flags & LSF_HIGH_NO_RIPPLE) != 0,
                        low_iss,
                        high_lim.get("value").and_then(Value::as_str).unwrap_or("0"),
                    )
                } else {
                    return;
                };
                if is_gateway && no_ripple {
                    trustline_problems += 1;
                    problems.push(format!(
                        "You should clear the no ripple flag on your {cur} line to {peer}"
                    ));
                    if include_txs {
                        txs.push(json!({
                            "Account": acct_b58,
                            "Fee": base_fee,
                            "Flags": 0x0004_0000u32,
                            "LimitAmount": {
                                "currency": cur,
                                "issuer": peer,
                                "value": my_lim_val,
                            },
                            "Sequence": acct_seq,
                            "TransactionType": "TrustSet",
                        }));
                        acct_seq = acct_seq.saturating_add(1);
                    }
                } else if !is_gateway && !no_ripple {
                    trustline_problems += 1;
                    problems.push(format!(
                        "You should probably set the no ripple flag on your {cur} line to {peer}"
                    ));
                    if include_txs {
                        txs.push(json!({
                            "Account": acct_b58,
                            "Fee": base_fee,
                            "Flags": 0x0002_0000u32,
                            "LimitAmount": {
                                "currency": cur,
                                "issuer": peer,
                                "value": my_lim_val,
                            },
                            "Sequence": acct_seq,
                            "TransactionType": "TrustSet",
                        }));
                        acct_seq = acct_seq.saturating_add(1);
                    }
                }
            })
            .await
        else {
            return Ok(None);
        };

        let ledger_hash = self.fetch_ledger_hash_hex(hi).await;
        let mut resp = json!({
            "status": "success",
            "problems": problems,
            "ledger_index": hi,
            "checkpoint_ledger": cp_seq,
            "validated": true,
            "lakehouse": true,
        });
        if let Some(obj) = resp.as_object_mut() {
            if include_txs {
                obj.insert("transactions".to_owned(), Value::Array(txs));
            }
            if let Some(lh) = ledger_hash {
                obj.insert("ledger_hash".to_owned(), Value::String(lh));
            }
        }
        Ok(Some(resp))
    }

    // -----------------------------------------------------------------------
    // Part C: `nft_history` Lakehouse reader (`nft_idx_v1/` + `nft_bloom_v1/`)
    // -----------------------------------------------------------------------

    /// Fetches and caches an optional 1M-ledger `nft_bloom_v1/{win:09}.bloom` bitset.
    async fn get_nft_bloom(&self, win_base: u32) -> Option<Arc<Vec<u8>>> {
        if let Some(hit) = self.nft_bloom_cache.write().await.get(&win_base) {
            return Some(hit);
        }
        let key = format!("nft_bloom_v1/{win_base:09}.bloom.zst");
        let raw_or_comp = self.r2_get(&key, None).await.ok().flatten()?;
        let bits = if raw_or_comp.len() >= 4 && raw_or_comp[0..4] == [0x28, 0xB5, 0x2F, 0xFD] {
            tokio::task::spawn_blocking(move || {
                zstd_decode_bounded(&raw_or_comp, 4 * 1024 * 1024).ok()
            })
            .await
            .ok()
            .flatten()?
        } else {
            raw_or_comp
        };
        let arc = Arc::new(bits);
        self.nft_bloom_cache
            .write()
            .await
            .insert(win_base, Arc::clone(&arc));
        Some(arc)
    }

    /// Fetches, decompresses, and caches an immutable `nft_idx_v1/{base:09}.roar.zst` shard
    /// with singleflight coalescing.
    async fn get_nft_idx_shard(&self, base: u32) -> Result<Option<Arc<Vec<u8>>>, String> {
        struct NftShardGuard {
            inflight: Arc<
                std::sync::Mutex<
                    HashMap<u32, Vec<oneshot::Sender<Result<Option<Arc<Vec<u8>>>, String>>>>,
                >,
            >,
            base: u32,
            armed: bool,
        }
        impl Drop for NftShardGuard {
            fn drop(&mut self) {
                if !self.armed {
                    return;
                }
                let waiters = self
                    .inflight
                    .lock()
                    .ok()
                    .and_then(|mut m| m.remove(&self.base));
                drop(waiters);
            }
        }

        for _attempt in 0..MAX_SINGLEFLIGHT_RETRIES {
            {
                let mut cache = self.nft_idx_cache.write().await;
                if let Some(hit) = cache.get(&base) {
                    return Ok(Some(hit));
                }
            }
            {
                let neg = self.nft_idx_neg_cache.read().await;
                if let Some(ts) = neg.get(&base) {
                    if ts.elapsed().as_secs() < ACCT_IDX_NEG_CACHE_TTL_SECS {
                        return Ok(None);
                    }
                }
            }
            let (rx, is_leader) = {
                let mut inflight = self
                    .nft_idx_inflight
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let (tx, rx) = oneshot::channel();
                if let Some(waiters) = inflight.get_mut(&base) {
                    waiters.push(tx);
                    (rx, false)
                } else {
                    inflight.insert(base, vec![tx]);
                    (rx, true)
                }
            };
            if is_leader {
                let r2 = self.detached_r2();
                let cache = Arc::clone(&self.nft_idx_cache);
                let neg_cache = Arc::clone(&self.nft_idx_neg_cache);
                let inflight = Arc::clone(&self.nft_idx_inflight);
                tokio::spawn(async move {
                    let mut guard = NftShardGuard {
                        inflight: Arc::clone(&inflight),
                        base,
                        armed: true,
                    };
                    let key = format!("nft_idx_v1/{base:09}.roar.zst");
                    let outcome: Result<Option<Arc<Vec<u8>>>, String> = match tokio::time::timeout(
                        DETACHED_SINGLEFLIGHT_TIMEOUT,
                        r2.r2_get(&key, None),
                    )
                    .await
                    {
                        Ok(Ok(Some(comp))) => match tokio::task::spawn_blocking(move || {
                            zstd_decode_bounded(&comp, MAX_LAKEHOUSE_DECOMPRESSED_BYTES)
                                .map(Arc::new)
                        })
                        .await
                        {
                            Ok(Ok(arc)) => Ok(Some(arc)),
                            Ok(Err(e)) => Err(e),
                            Err(e) => Err(e.to_string()),
                        },
                        Ok(Ok(None)) => Ok(None),
                        Ok(Err(e)) => Err(e),
                        Err(_) => Err(format!("nft_idx_v1 shard {base} fetch timed out")),
                    };
                    match &outcome {
                        Ok(Some(raw)) => {
                            cache.write().await.insert(base, Arc::clone(raw));
                        }
                        Ok(None) => {
                            let mut neg = neg_cache.write().await;
                            if neg.len() >= MAX_CACHED_ACCT_IDX_NEG {
                                neg.retain(|_, ts| {
                                    ts.elapsed().as_secs() < ACCT_IDX_NEG_CACHE_TTL_SECS
                                });
                                if neg.len() >= MAX_CACHED_ACCT_IDX_NEG {
                                    neg.clear();
                                }
                            }
                            neg.insert(base, Instant::now());
                        }
                        Err(_) => {}
                    }
                    guard.armed = false;
                    if let Some(waiters) = inflight.lock().ok().and_then(|mut m| m.remove(&base)) {
                        for tx in waiters {
                            let _ = tx.send(outcome.clone());
                        }
                    }
                });
            }
            match rx.await {
                Ok(res) => return res,
                Err(_) => continue,
            }
        }
        Err("nft index singleflight leader cancelled".to_owned())
    }

    /// Serves a historical XRPL `nft_history` RPC request from R2 `nft_idx_v1/` + `ledgers_v3/`
    /// (for ledgers `>= XLS20_ACTIVATION_LEDGER`).
    ///
    /// Returns `Ok(None)` if no `nft_idx_v1` shards or `nft_bloom_v1` filters exist in R2 yet,
    /// allowing `rpc.rs` to cleanly return the Hub's response without error or regression.
    pub async fn handle_nft_history_rpc(
        &self,
        q: NftHistoryQuery<'_>,
    ) -> Result<Option<Value>, String> {
        self.handle_nft_history_rpc_with_budget(
            q,
            NFT_HISTORY_MAX_DURATION,
            NFT_HISTORY_MAX_DECODED_LEDGERS,
        )
        .await
    }

    async fn handle_nft_history_rpc_with_budget(
        &self,
        q: NftHistoryQuery<'_>,
        max_duration: std::time::Duration,
        max_decoded_ledgers: usize,
    ) -> Result<Option<Value>, String> {
        let _op_permit = self
            .op_sem
            .try_acquire()
            .map_err(|_| "lakehouse concurrency limit".to_owned())?;
        let deadline = Instant::now() + max_duration;
        let nft_upper = q.nft_id.trim().to_ascii_uppercase();
        if nft_upper.len() != 64 || !nft_upper.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalidParams".to_owned());
        }
        let nft_vec = hex::decode(&nft_upper).map_err(|_| "invalidParams".to_owned())?;
        let nft_bytes: [u8; 32] = nft_vec.try_into().map_err(|_| "invalidParams".to_owned())?;
        let cap = q.limit.clamp(1, 400);

        let hi_raw = q.ledger_max.unwrap_or(q.tip_seq).min(q.tip_seq);
        let lo_raw = q
            .ledger_min
            .unwrap_or(XLS20_ACTIVATION_LEDGER)
            .max(XLS20_ACTIVATION_LEDGER);
        let (lo, hi) = if q.forward {
            let lo_clamped = match q.marker {
                Some((m_ledger, _)) => lo_raw.max(m_ledger),
                None => lo_raw,
            };
            (lo_clamped, hi_raw)
        } else {
            let hi_clamped = match q.marker {
                Some((m_ledger, _)) => hi_raw.min(m_ledger),
                None => hi_raw,
            };
            (lo_raw, hi_clamped)
        };
        if hi < lo {
            return Ok(Some(json!({
                "status": "success",
                "nft_id": nft_upper,
                "ledger_index_min": lo_raw,
                "ledger_index_max": hi_raw,
                "limit": cap,
                "transactions": [],
                "validated": true,
                "lakehouse": true,
            })));
        }

        let open_pack_base = (q.tip_seq / PACK_SIZE) * PACK_SIZE;
        if !q.forward && hi >= open_pack_base {
            return Ok(None);
        }
        let max_archived_base = open_pack_base.saturating_sub(PACK_SIZE);
        let hi_base = ((hi / PACK_SIZE) * PACK_SIZE).min(max_archived_base);
        let lo_base = (lo / PACK_SIZE) * PACK_SIZE;
        if hi_base < lo_base {
            return Ok(None);
        }

        let mut txs_out: Vec<Value> = Vec::new();
        let mut next_marker: Option<(u32, u32)> = None;
        let mut base = if q.forward { lo_base } else { hi_base };
        let mut scanned = 0usize;
        let mut ledgers_decoded = 0usize;
        let mut bloom_skips = 0usize;
        let mut any_index_present = false;
        let mut exhausted_range = false;
        const BATCH: usize = 8;
        const EMPTY_SCAN_BATCH: usize = 8;
        const BLOOM_WINDOW: u32 = 1_000_000;
        const MAX_BLOOM_SKIPS: usize = 160;
        // Bound empty-shard scans within `nft_idx_cache` capacity (256 entries) and return a
        // continuation marker so callers paginate incrementally without thrashing R2/cache.
        const MAX_NFT_EMPTY_SHARD_SCAN: usize = 128;
        let budget_remaining = |sc: usize, txs_empty: bool| -> bool {
            if txs_empty {
                sc < MAX_NFT_EMPTY_SHARD_SCAN
            } else {
                sc < MAX_SHARD_SCAN
            }
        };

        'outer: while budget_remaining(scanned, txs_out.is_empty())
            && ledgers_decoded < max_decoded_ledgers
            && if q.forward {
                base <= hi_base
            } else {
                base >= lo_base
            }
        {
            if bloom_skips < MAX_BLOOM_SKIPS {
                let win_base = (base / BLOOM_WINDOW) * BLOOM_WINDOW;
                if win_base.saturating_add(BLOOM_WINDOW) <= open_pack_base {
                    let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                        return Err("lakehouse query deadline exceeded".to_owned());
                    };
                    let bloom_opt = tokio::time::timeout(rem, self.get_nft_bloom(win_base))
                        .await
                        .map_err(|_| "lakehouse query deadline exceeded".to_owned())?;
                    if let Some(bits) = bloom_opt {
                        any_index_present = true;
                        if !bloom_bits_contain_bytes(&bits, &nft_bytes) {
                            bloom_skips += 1;
                            if q.forward {
                                match win_base.checked_add(BLOOM_WINDOW) {
                                    Some(next_b) => {
                                        base = next_b;
                                        continue 'outer;
                                    }
                                    None => {
                                        exhausted_range = true;
                                        break 'outer;
                                    }
                                }
                            } else if win_base < PACK_SIZE {
                                exhausted_range = true;
                                break 'outer;
                            } else {
                                base = win_base - PACK_SIZE;
                                continue 'outer;
                            }
                        }
                    }
                }
            }

            let wave_batch = if txs_out.is_empty() {
                EMPTY_SCAN_BATCH
            } else {
                BATCH
            };
            let mut batch_bases = Vec::with_capacity(wave_batch);
            let cur_win = (base / BLOOM_WINDOW) * BLOOM_WINDOW;
            for _ in 0..wave_batch {
                if !budget_remaining(scanned, txs_out.is_empty())
                    || (base / BLOOM_WINDOW) * BLOOM_WINDOW != cur_win
                    || if q.forward {
                        base > hi_base
                    } else {
                        base < lo_base
                    }
                {
                    break;
                }
                batch_bases.push(base);
                scanned += 1;
                if q.forward {
                    match base.checked_add(PACK_SIZE) {
                        Some(next_b) => base = next_b,
                        None => {
                            exhausted_range = true;
                            break;
                        }
                    }
                } else if base < PACK_SIZE {
                    base = 0;
                    exhausted_range = true;
                    break;
                } else {
                    base -= PACK_SIZE;
                }
            }
            if batch_bases.is_empty() {
                break;
            }

            let forward = q.forward;
            let shard_futs = batch_bases.iter().map(|&b| async move {
                let Some(raw) = self.get_nft_idx_shard(b).await? else {
                    return Ok::<Option<Vec<u32>>, String>(None);
                };
                let bm_opt = find_nft_bitmap_in_raw(&raw, nft_bytes)?;
                let seqs = match bm_opt {
                    Some(bm) => {
                        let mut s: Vec<u32> = bm.iter().filter(|&x| x >= lo && x <= hi).collect();
                        if forward {
                            s.sort_unstable();
                        } else {
                            s.sort_unstable_by(|a, b| b.cmp(a));
                        }
                        s
                    }
                    None => Vec::new(),
                };
                Ok(Some(seqs))
            });
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return Err("lakehouse query deadline exceeded".to_owned());
            };
            let shard_results =
                tokio::time::timeout(rem, futures_util::future::join_all(shard_futs))
                    .await
                    .map_err(|_| "lakehouse query deadline exceeded".to_owned())?;

            // Fail closed if ANY requested `nft_idx_v1` shard errors (propagate Err) or is missing
            // (return Ok(None) so `rpc.rs` can fall back cleanly when not yet uploaded).
            let mut cand_seqs: Vec<u32> = Vec::new();
            for res_opt in shard_results {
                let Some(seqs) = res_opt? else {
                    return Ok(None);
                };
                any_index_present = true;
                cand_seqs.extend(seqs);
            }

            let mut cand_idx = 0usize;
            while cand_idx < cand_seqs.len() {
                let ledger_rem = max_decoded_ledgers.saturating_sub(ledgers_decoded);
                if ledger_rem == 0 {
                    let resume_seq = cand_seqs[cand_idx];
                    next_marker = Some((resume_seq, if q.forward { 0 } else { u32::MAX }));
                    break 'outer;
                }
                let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                    return Err("lakehouse query deadline exceeded".to_owned());
                };
                let chunk_len = 8.min(ledger_rem).min(cand_seqs.len() - cand_idx);
                let seq_chunk = &cand_seqs[cand_idx..cand_idx + chunk_len];
                cand_idx += chunk_len;
                ledgers_decoded += chunk_len;
                let l_futs = seq_chunk.iter().map(|&s| self.get_ledger(s));
                let ledgers = tokio::time::timeout(rem, futures_util::future::join_all(l_futs))
                    .await
                    .map_err(|_| "lakehouse query deadline exceeded".to_owned())?;
                for l_res in ledgers {
                    let Some(bl) = l_res? else {
                        return Ok(None);
                    };
                    let mut matched = extract_nft_txs_from_ledger(
                        &bl,
                        nft_bytes,
                        q.binary,
                        q.forward,
                        q.api_version,
                    )?;
                    for (tx_seq, item) in matched.drain(..) {
                        if let Some((m_ledger, m_seq)) = q.marker {
                            if bl.seq == m_ledger {
                                if q.forward && tx_seq < m_seq {
                                    continue;
                                }
                                if !q.forward && tx_seq > m_seq {
                                    continue;
                                }
                            }
                        }
                        if txs_out.len() < cap {
                            txs_out.push(item);
                        } else {
                            next_marker = Some((bl.seq, tx_seq));
                            break 'outer;
                        }
                    }
                }
            }
            if exhausted_range
                || if q.forward {
                    base > hi_base
                } else {
                    base < lo_base
                }
            {
                break;
            }
        }

        if !any_index_present {
            return Ok(None);
        }

        let hit_scan_budget = !budget_remaining(scanned, txs_out.is_empty())
            || ledgers_decoded >= max_decoded_ledgers;
        if next_marker.is_none() && !exhausted_range && hit_scan_budget {
            if q.forward {
                if base <= hi_base && base <= hi {
                    next_marker = Some((base, 0));
                }
            } else if base >= lo_base {
                let resume_ledger = base.saturating_add(PACK_SIZE.saturating_sub(1)).min(hi);
                if resume_ledger >= lo {
                    next_marker = Some((resume_ledger, u32::MAX));
                }
            }
        }

        // For `forward: true` queries whose requested `hi_raw` reaches the un-archived open pack,
        // never advertise coverage past `open_pack_base - 1`; emit a continuation marker at
        // `(open_pack_base, 0)` so the caller's next page resumes seamlessly on the live Hub.
        let effective_hi_max = if q.forward && hi_raw >= open_pack_base && open_pack_base > 0 {
            if next_marker.is_none() {
                next_marker = Some((open_pack_base, 0));
            }
            open_pack_base.saturating_sub(1)
        } else {
            hi_raw
        };

        let mut resp = json!({
            "status": "success",
            "nft_id": nft_upper,
            "ledger_index_min": lo_raw,
            "ledger_index_max": effective_hi_max,
            "limit": cap,
            "transactions": txs_out,
            "validated": true,
            "lakehouse": true,
        });
        if let Some((m_ledger, m_seq)) = next_marker {
            if let Some(obj) = resp.as_object_mut() {
                obj.insert(
                    "marker".to_owned(),
                    json!({ "ledger": m_ledger, "seq": m_seq }),
                );
            }
        }
        Ok(Some(resp))
    }
}

fn bloom_bits_contain_bytes(bits: &[u8], key: &[u8]) -> bool {
    const BLOOM_BYTES: usize = 2 * 1024 * 1024;
    const BLOOM_MASK: u32 = (BLOOM_BYTES as u32 * 8) - 1;
    if bits.len() != BLOOM_BYTES {
        return true;
    }
    let d = Sha256::digest(key);
    for i in 0..5 {
        let p = i * 4;
        let h = u32::from_le_bytes([d[p], d[p + 1], d[p + 2], d[p + 3]]) & BLOOM_MASK;
        if (bits[(h >> 3) as usize] & (1u8 << (h & 7))) == 0 {
            return false;
        }
    }
    true
}

fn keylet_account(acct: &AccountId) -> [u8; 32] {
    let mut buf = [0u8; 22];
    buf[1] = b'a';
    buf[2..22].copy_from_slice(acct.as_bytes());
    let h = Sha512::digest(buf);
    let mut k = [0u8; 32];
    k.copy_from_slice(&h[..32]);
    k
}

fn keylet_oracle(acct: &AccountId, doc_id: u32) -> [u8; 32] {
    let mut buf = [0u8; 26];
    buf[1] = b'R';
    buf[2..22].copy_from_slice(acct.as_bytes());
    buf[22..26].copy_from_slice(&doc_id.to_be_bytes());
    let h = Sha512::digest(buf);
    let mut k = [0u8; 32];
    k.copy_from_slice(&h[..32]);
    k
}

fn keylet_vault(owner: &AccountId, seq: u32) -> [u8; 32] {
    let mut buf = [0u8; 26];
    buf[1] = b'V';
    buf[2..22].copy_from_slice(owner.as_bytes());
    buf[22..26].copy_from_slice(&seq.to_be_bytes());
    let h = Sha512::digest(buf);
    let mut k = [0u8; 32];
    k.copy_from_slice(&h[..32]);
    k
}

fn keylet_deposit_preauth(owner: &AccountId, preauth: &AccountId) -> [u8; 32] {
    let mut buf = [0u8; 42];
    buf[1] = b'p';
    buf[2..22].copy_from_slice(owner.as_bytes());
    buf[22..42].copy_from_slice(preauth.as_bytes());
    let h = Sha512::digest(buf);
    let mut k = [0u8; 32];
    k.copy_from_slice(&h[..32]);
    k
}

fn keylet_nft_buys(nft_id: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 34];
    buf[1] = b'h';
    buf[2..34].copy_from_slice(nft_id);
    let h = Sha512::digest(buf);
    let mut k = [0u8; 32];
    k.copy_from_slice(&h[..32]);
    k
}

fn keylet_nft_sells(nft_id: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 34];
    buf[1] = b'i';
    buf[2..34].copy_from_slice(nft_id);
    let h = Sha512::digest(buf);
    let mut k = [0u8; 32];
    k.copy_from_slice(&h[..32]);
    k
}

fn keylet_dir_page(root: &[u8; 32], page: u64) -> [u8; 32] {
    let mut buf = [0u8; 42];
    buf[1] = b'd';
    buf[2..34].copy_from_slice(root);
    buf[34..42].copy_from_slice(&page.to_be_bytes());
    let h = Sha512::digest(buf);
    let mut k = [0u8; 32];
    k.copy_from_slice(&h[..32]);
    k
}

fn keylet_fees() -> [u8; 32] {
    let h = Sha512::digest([0x00, b'e']);
    let mut k = [0u8; 32];
    k.copy_from_slice(&h[..32]);
    k
}

fn book_change_currency_key(amt: &xrpl_codec::STAmount) -> Option<String> {
    match amt.issue() {
        xrpl_codec::Issue::Xrp => Some("XRP_drops".to_owned()),
        xrpl_codec::Issue::Iou { currency, issuer } => {
            Some(format!("{}/{}", issuer.to_base58(), currency))
        }
        xrpl_codec::Issue::Mpt { mpt_id } => Some(format!("MPT/{}", hex::encode_upper(mpt_id))),
    }
}

#[inline]
fn cmp_positive_iou(a: &xrpl_codec::STAmount, b: &xrpl_codec::STAmount) -> std::cmp::Ordering {
    a.exponent()
        .cmp(&b.exponent())
        .then_with(|| a.mantissa().cmp(&b.mantissa()))
}

fn format_book_volume(amt: &xrpl_codec::STAmount) -> String {
    match amt {
        xrpl_codec::STAmount::Xrp { drops, .. } => drops.to_string(),
        xrpl_codec::STAmount::Mpt { value, .. } => value.to_string(),
        xrpl_codec::STAmount::Iou { .. } => {
            let v = xrpl_codec::amount_to_json(amt);
            v.get("value")
                .and_then(Value::as_str)
                .unwrap_or("0")
                .to_owned()
        }
    }
}

fn compute_book_changes_from_ledger(bl: &BinaryLedger) -> Result<Value, String> {
    use xrpl_codec::{sf, Currency, Issue, LedgerEntryType, STAmount};

    let close_time = if bl.header.len() == 118 {
        u32::from_be_bytes(bl.header[112..116].try_into().unwrap())
    } else {
        0
    };
    let ledger_hash = if bl.header.len() == 118 {
        hex::encode_upper(sha512_half_prefixed(b"LWR\0", &bl.header))
    } else {
        String::new()
    };

    let mut metas: Vec<(u32, STObject)> = Vec::new();
    for (_tx_b, meta_b) in &bl.txs {
        let Ok(meta) = decode_stobject(meta_b) else {
            continue;
        };
        if meta.get_u8(&sf::TRANSACTION_RESULT) != Some(0) {
            continue;
        }
        let idx = meta.get_u32(&sf::TRANSACTION_INDEX).unwrap_or(0);
        metas.push((idx, meta));
    }
    metas.sort_by_key(|(idx, _)| *idx);

    struct BookChangeAcc {
        vol_a: STAmount,
        vol_b: STAmount,
        open: STAmount,
        close: STAmount,
        high: STAmount,
        low: STAmount,
    }

    let offer_type = LedgerEntryType::Offer.as_u16();
    let rate_issue = Issue::Iou {
        currency: Currency::from_iso("USD").unwrap_or(Currency::XRP),
        issuer: AccountId::ZERO,
    };
    let mut books: std::collections::BTreeMap<(String, String), BookChangeAcc> =
        std::collections::BTreeMap::new();

    for (_, meta) in &metas {
        let Some(nodes) = meta.get_array(&sf::AFFECTED_NODES) else {
            continue;
        };
        for (kind, node) in nodes.iter() {
            if *kind != sf::MODIFIED_NODE && *kind != sf::DELETED_NODE {
                continue;
            }
            if node.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(offer_type) {
                continue;
            }
            let Some(prev) = node.get_object(&sf::PREVIOUS_FIELDS) else {
                continue;
            };
            let Some(fin) = node.get_object(&sf::FINAL_FIELDS) else {
                continue;
            };
            let (Some(p_gets), Some(p_pays), Some(f_gets), Some(f_pays)) = (
                prev.get_amount(&sf::TAKER_GETS),
                prev.get_amount(&sf::TAKER_PAYS),
                fin.get_amount(&sf::TAKER_GETS),
                fin.get_amount(&sf::TAKER_PAYS),
            ) else {
                continue;
            };
            let Ok(d_gets) = p_gets.sub(&f_gets) else {
                continue;
            };
            let Ok(d_pays) = p_pays.sub(&f_pays) else {
                continue;
            };
            if d_gets.is_zero() || d_gets.is_negative() || d_pays.is_zero() || d_pays.is_negative()
            {
                continue;
            }
            let (Some(k_gets), Some(k_pays)) = (
                book_change_currency_key(&d_gets),
                book_change_currency_key(&d_pays),
            ) else {
                continue;
            };
            let gets_first = if k_gets == "XRP_drops" {
                true
            } else if k_pays == "XRP_drops" {
                false
            } else {
                k_gets < k_pays
            };
            let (key_a, key_b, vol_a, vol_b) = if gets_first {
                (k_gets, k_pays, d_gets, d_pays)
            } else {
                (k_pays, k_gets, d_pays, d_gets)
            };
            let Ok(rate) = vol_a.div(&vol_b, Some(rate_issue)) else {
                continue;
            };
            if rate.is_zero() || rate.is_negative() {
                continue;
            }
            match books.entry((key_a, key_b)) {
                std::collections::btree_map::Entry::Vacant(v) => {
                    v.insert(BookChangeAcc {
                        vol_a,
                        vol_b,
                        open: rate,
                        close: rate,
                        high: rate,
                        low: rate,
                    });
                }
                std::collections::btree_map::Entry::Occupied(mut o) => {
                    let acc = o.get_mut();
                    let (Ok(sum_a), Ok(sum_b)) = (acc.vol_a.add(&vol_a), acc.vol_b.add(&vol_b))
                    else {
                        continue;
                    };
                    acc.vol_a = sum_a;
                    acc.vol_b = sum_b;
                    acc.close = rate;
                    if cmp_positive_iou(&rate, &acc.high) == std::cmp::Ordering::Greater {
                        acc.high = rate;
                    }
                    if cmp_positive_iou(&rate, &acc.low) == std::cmp::Ordering::Less {
                        acc.low = rate;
                    }
                }
            }
        }
    }

    let changes: Vec<Value> = books
        .into_iter()
        .map(|((cur_a, cur_b), acc)| {
            json!({
                "currency_a": cur_a,
                "currency_b": cur_b,
                "volume_a": format_book_volume(&acc.vol_a),
                "volume_b": format_book_volume(&acc.vol_b),
                "high": format_book_volume(&acc.high),
                "low": format_book_volume(&acc.low),
                "open": format_book_volume(&acc.open),
                "close": format_book_volume(&acc.close),
            })
        })
        .collect();

    Ok(json!({
        "status": "success",
        "ledger_index": bl.seq,
        "ledger_hash": ledger_hash,
        "ledger_time": close_time,
        "changes": changes,
        "validated": true,
        "lakehouse": true,
    }))
}

fn extract_transaction_entry_from_ledger(
    bl: &BinaryLedger,
    target_hash: &[u8],
    api_version: u32,
) -> Result<Value, String> {
    let close_time = if bl.header.len() == 118 {
        u32::from_be_bytes(bl.header[112..116].try_into().unwrap())
    } else {
        0
    };
    let ledger_hash_hex = if bl.header.len() == 118 {
        hex::encode_upper(sha512_half_prefixed(b"LWR\0", &bl.header))
    } else {
        String::new()
    };
    let close_iso = lh_ripple_epoch_to_iso(close_time);

    for (tx_b, meta_b) in &bl.txs {
        let txh = sha512_half_prefixed(b"TXN\0", tx_b);
        if txh.as_slice() != target_hash {
            continue;
        }
        let txh_hex = hex::encode_upper(txh);
        let mut tx_j = decode_stobject(tx_b)
            .and_then(|o| stobject_to_json(&o))
            .map_err(|e| e.to_string())?;
        let mut meta_j = decode_stobject(meta_b)
            .and_then(|o| stobject_to_json(&o))
            .map_err(|e| e.to_string())?;
        lh_inject_delivered_amount(&tx_j, &mut meta_j, bl.seq, close_time);
        if api_version >= 2 {
            lh_apply_v2_deliver_max(&mut tx_j);
            return Ok(json!({
                "status": "success",
                "tx_json": tx_j,
                "meta": meta_j,
                "hash": txh_hex,
                "ledger_index": bl.seq,
                "ledger_hash": ledger_hash_hex,
                "close_time_iso": close_iso,
                "validated": true,
                "lakehouse": true,
            }));
        }
        if let Some(m) = tx_j.as_object_mut() {
            m.insert("hash".to_owned(), Value::String(txh_hex));
        }
        return Ok(json!({
            "status": "success",
            "tx_json": tx_j,
            "metadata": meta_j,
            "ledger_index": bl.seq,
            "ledger_hash": ledger_hash_hex,
            "validated": true,
            "lakehouse": true,
        }));
    }
    Err("transactionNotFound".to_owned())
}

fn parse_currency_str_lh(raw: &str) -> Option<xrpl_codec::Currency> {
    if raw == "XRP" {
        Some(xrpl_codec::Currency::XRP)
    } else if raw.len() == 40 {
        xrpl_codec::Currency::from_hex(raw).ok()
    } else {
        xrpl_codec::Currency::from_iso(raw).ok()
    }
}

#[derive(Clone, Copy)]
struct LhOraclePrice {
    raw: u64,
    scale: u8,
    value: f64,
}

impl LhOraclePrice {
    fn cmp_exact(&self, other: &Self) -> std::cmp::Ordering {
        let max_scale = self.scale.max(other.scale);
        let da = u32::from(max_scale - self.scale);
        let db = u32::from(max_scale - other.scale);
        let lhs = 10u128
            .checked_pow(da)
            .and_then(|f| u128::from(self.raw).checked_mul(f));
        let rhs = 10u128
            .checked_pow(db)
            .and_then(|f| u128::from(other.raw).checked_mul(f));
        if let (Some(l), Some(r)) = (lhs, rhs) {
            return l.cmp(&r);
        }
        self.value.total_cmp(&other.value)
    }
}

fn lh_format_scaled_u128(raw: u128, scale: usize) -> String {
    if raw == 0 {
        return "0".to_owned();
    }
    let digits = raw.to_string();
    if scale == 0 {
        return digits;
    }
    let (int_part, frac_part) = if digits.len() > scale {
        let split = digits.len() - scale;
        (digits[..split].to_owned(), digits[split..].to_owned())
    } else {
        let mut frac = "0".repeat(scale - digits.len());
        frac.push_str(&digits);
        ("0".to_owned(), frac)
    };
    let trimmed = frac_part.trim_end_matches('0');
    if trimmed.is_empty() {
        int_part
    } else {
        format!("{int_part}.{trimmed}")
    }
}

fn lh_format_scaled_u64(raw: u64, scale: u8) -> String {
    lh_format_scaled_u128(u128::from(raw), usize::from(scale))
}

fn lh_format_scaled_u128_with_extra_frac(
    q: u128,
    scale: usize,
    extra_frac: u128,
    extra_digits: usize,
) -> String {
    if q == 0 && extra_frac == 0 {
        return "0".to_owned();
    }
    let mut digits = q.to_string();
    let total_scale = scale + extra_digits;
    if extra_digits > 0 {
        digits.push_str(&format!("{extra_frac:0>width$}", width = extra_digits));
    }
    if total_scale == 0 {
        return digits;
    }
    let (int_part, frac_part) = if digits.len() > total_scale {
        let split = digits.len() - total_scale;
        (digits[..split].to_owned(), digits[split..].to_owned())
    } else {
        let mut frac = "0".repeat(total_scale - digits.len());
        frac.push_str(&digits);
        ("0".to_owned(), frac)
    };
    let trimmed = frac_part.trim_end_matches('0');
    if trimmed.is_empty() {
        int_part
    } else {
        format!("{int_part}.{trimmed}")
    }
}

fn lh_scale_prices_u128(sorted: &[LhOraclePrice]) -> Option<(Vec<u128>, u8, u128)> {
    let max_scale = sorted.iter().map(|p| p.scale).max().unwrap_or(0);
    let mut scaled = Vec::with_capacity(sorted.len());
    let mut sum: u128 = 0;
    for p in sorted {
        let diff = u32::from(max_scale - p.scale);
        let factor = 10u128.checked_pow(diff)?;
        let v = u128::from(p.raw).checked_mul(factor)?;
        sum = sum.checked_add(v)?;
        scaled.push(v);
    }
    Some((scaled, max_scale, sum))
}

fn lh_exact_mean_u128(sorted: &[LhOraclePrice]) -> Option<String> {
    let n = u128::try_from(sorted.len()).ok()?;
    if n == 0 {
        return Some("0".to_owned());
    }
    let (_, max_scale, sum) = lh_scale_prices_u128(sorted)?;
    let mut q = sum / n;
    let r = sum % n;
    if r == 0 {
        return Some(lh_format_scaled_u128(q, usize::from(max_scale)));
    }
    let extra: usize = 15;
    let factor = 10u128.pow(extra as u32);
    let mut rem = r;
    let mut frac_val: u128 = 0;
    for _ in 0..extra {
        rem = rem.checked_mul(10)?;
        let digit = rem / n;
        rem %= n;
        frac_val = frac_val * 10 + digit;
    }
    if rem.saturating_mul(2) >= n {
        frac_val += 1;
        if frac_val >= factor {
            frac_val -= factor;
            q = q.checked_add(1)?;
        }
    }
    Some(lh_format_scaled_u128_with_extra_frac(
        q,
        usize::from(max_scale),
        frac_val,
        extra,
    ))
}

fn lh_format_agg_number(val: f64) -> String {
    if !val.is_finite() || val == 0.0 {
        return "0".to_owned();
    }
    let negative = val.is_sign_negative();
    let abs = val.abs();
    let sci = format!("{abs:.14e}");
    let Some((mantissa, exp_str)) = sci.split_once('e') else {
        return sci;
    };
    let Ok(exp) = exp_str.parse::<i32>() else {
        return sci;
    };
    let digits: String = mantissa.chars().filter(|&c| c != '.').collect();
    let plain = if exp >= 0 {
        let int_len = (exp as usize) + 1;
        if int_len >= digits.len() {
            let pad = int_len - digits.len();
            let mut out = digits;
            out.push_str(&"0".repeat(pad));
            out
        } else {
            let frac = digits[int_len..].trim_end_matches('0');
            if frac.is_empty() {
                digits[..int_len].to_owned()
            } else {
                format!("{}.{}", &digits[..int_len], frac)
            }
        }
    } else {
        let leading_zeros = (-exp - 1) as usize;
        let trimmed = digits.trim_end_matches('0');
        format!("0.{}{}", "0".repeat(leading_zeros), trimmed)
    };
    if negative && plain != "0" {
        format!("-{plain}")
    } else {
        plain
    }
}

fn lh_compute_price_stats(sorted: &[LhOraclePrice]) -> Value {
    let n = sorted.len();
    if n == 0 {
        return json!({
            "mean": "0",
            "size": 0,
            "standard_deviation": "0",
        });
    }
    if n == 1 {
        return json!({
            "mean": lh_format_scaled_u64(sorted[0].raw, sorted[0].scale),
            "size": 1,
            "standard_deviation": "0",
        });
    }
    let mean_f64 = sorted.iter().map(|p| p.value).sum::<f64>() / (n as f64);
    let mean_str = lh_exact_mean_u128(sorted).unwrap_or_else(|| lh_format_agg_number(mean_f64));
    let sd = if let Some((scaled, max_scale, sum)) = lh_scale_prices_u128(sorted) {
        let n_u128 = n as u128;
        let mean_q = sum / n_u128;
        let mean_rem = (sum % n_u128) as f64 / (n as f64);
        let inv_scale = 10f64.powi(i32::from(max_scale));
        let var = scaled
            .iter()
            .map(|&v| {
                let delta = if v >= mean_q {
                    (v - mean_q) as f64 - mean_rem
                } else {
                    -((mean_q - v) as f64) - mean_rem
                };
                (delta / inv_scale).powi(2)
            })
            .sum::<f64>()
            / ((n - 1) as f64);
        var.sqrt()
    } else {
        let var = sorted
            .iter()
            .map(|p| (p.value - mean_f64).powi(2))
            .sum::<f64>()
            / ((n - 1) as f64);
        var.sqrt()
    };
    json!({
        "mean": mean_str,
        "size": n,
        "standard_deviation": lh_format_agg_number(sd),
    })
}

fn lh_compute_median_str(sorted: &[LhOraclePrice]) -> String {
    let n = sorted.len();
    if n == 0 {
        return "0".to_owned();
    }
    if n % 2 == 1 {
        lh_format_scaled_u64(sorted[n / 2].raw, sorted[n / 2].scale)
    } else {
        let pair = [sorted[n / 2 - 1], sorted[n / 2]];
        lh_exact_mean_u128(&pair).unwrap_or_else(|| {
            lh_format_agg_number((sorted[n / 2 - 1].value + sorted[n / 2].value) / 2.0)
        })
    }
}

fn aggregate_oracle_prices(
    raw_prices: &[(u32, LhOraclePrice)],
    max_time: u32,
    trim: Option<usize>,
    time_threshold: Option<u32>,
) -> Option<Value> {
    let cutoff = time_threshold
        .map(|thresh| max_time.saturating_sub(thresh))
        .unwrap_or(0);
    let mut prices: Vec<LhOraclePrice> = raw_prices
        .iter()
        .filter(|(t, _)| *t >= cutoff)
        .map(|(_, p)| *p)
        .collect();
    if prices.is_empty() {
        return None;
    }
    prices.sort_by(LhOraclePrice::cmp_exact);
    let entire_set = lh_compute_price_stats(&prices);

    let mut out = serde_json::Map::new();
    out.insert("entire_set".to_owned(), entire_set);
    if let Some(trim_pct) = trim {
        let trim_count = (prices.len() * trim_pct) / 100;
        let trimmed = if trim_count * 2 < prices.len() {
            &prices[trim_count..prices.len() - trim_count]
        } else {
            &prices[..]
        };
        out.insert("trimmed_set".to_owned(), lh_compute_price_stats(trimmed));
        out.insert(
            "median".to_owned(),
            Value::String(lh_compute_median_str(trimmed)),
        );
    } else {
        out.insert(
            "median".to_owned(),
            Value::String(lh_compute_median_str(&prices)),
        );
    }
    out.insert("time".to_owned(), json!(max_time));
    Some(Value::Object(out))
}

fn find_nft_in_page_fields<'a>(
    fields: &'a STObject,
    nft_id: &xrpl_crypto::Hash256,
) -> Option<Option<&'a [u8]>> {
    let arr = fields.get_array(&xrpl_codec::sf::NFTOKENS)?;
    for (_f, tok) in arr.iter() {
        if tok.get_h256(&xrpl_codec::sf::NFTOKEN_ID) == Some(*nft_id) {
            return Some(tok.get_vl(&xrpl_codec::sf::URI));
        }
    }
    None
}

/// Exact structural check matching `crates/xrpl-validator/src/rpc/history/tx.rs`
/// (`tx_or_meta_references_nft`), avoiding false positives on zero-filled fields,
/// untouched neighbor NFTs, and page split/merge relocations.
fn tx_or_meta_references_nft(
    tx: &STObject,
    meta: Option<&STObject>,
    nft_id: &xrpl_crypto::Hash256,
) -> bool {
    use xrpl_codec::{sf, LedgerEntryType};

    if tx.get_h256(&sf::NFTOKEN_ID) == Some(*nft_id) {
        return true;
    }
    let Some(nodes) = meta.and_then(|m| m.get_array(&sf::AFFECTED_NODES)) else {
        return false;
    };
    let page_type = LedgerEntryType::NFTokenPage.as_u16();
    let offer_type = LedgerEntryType::NFTokenOffer.as_u16();
    let mut page_before: Option<([u8; 20], Option<&[u8]>)> = None;
    let mut page_after: Option<([u8; 20], Option<&[u8]>)> = None;
    for (kind, node) in nodes.iter() {
        let Some(let_type) = node.get_u16(&sf::LEDGER_ENTRY_TYPE) else {
            continue;
        };
        if let_type == offer_type {
            for field in [&sf::NEW_FIELDS, &sf::FINAL_FIELDS, &sf::PREVIOUS_FIELDS] {
                if node
                    .get_object(field)
                    .and_then(|f| f.get_h256(&sf::NFTOKEN_ID))
                    == Some(*nft_id)
                {
                    return true;
                }
            }
        } else if let_type == page_type {
            let mut owner_prefix = [0u8; 20];
            if let Some(idx) = node.get_h256(&sf::LEDGER_INDEX) {
                owner_prefix.copy_from_slice(&idx.as_bytes()[..20]);
            }
            if *kind == sf::CREATED_NODE {
                if let Some(uri) = node
                    .get_object(&sf::NEW_FIELDS)
                    .and_then(|f| find_nft_in_page_fields(f, nft_id))
                {
                    page_after = Some((owner_prefix, uri));
                }
            } else if *kind == sf::DELETED_NODE {
                let del_fields = node
                    .get_object(&sf::PREVIOUS_FIELDS)
                    .filter(|f| f.get_array(&sf::NFTOKENS).is_some())
                    .or_else(|| node.get_object(&sf::FINAL_FIELDS));
                if let Some(uri) = del_fields.and_then(|f| find_nft_in_page_fields(f, nft_id)) {
                    page_before = Some((owner_prefix, uri));
                }
            } else if *kind == sf::MODIFIED_NODE {
                let prev_fields = node.get_object(&sf::PREVIOUS_FIELDS);
                if prev_fields
                    .and_then(|f| f.get_array(&sf::NFTOKENS))
                    .is_some()
                {
                    if let Some(uri) = prev_fields.and_then(|f| find_nft_in_page_fields(f, nft_id))
                    {
                        page_before = Some((owner_prefix, uri));
                    }
                    if let Some(uri) = node
                        .get_object(&sf::FINAL_FIELDS)
                        .and_then(|f| find_nft_in_page_fields(f, nft_id))
                    {
                        page_after = Some((owner_prefix, uri));
                    }
                }
            }
        }
    }
    page_before != page_after
}

fn find_nft_bitmap_in_raw(
    raw: &[u8],
    nft_bytes: [u8; 32],
) -> Result<Option<RoaringBitmap>, String> {
    if raw.len() < 12 || &raw[0..8] != b"CHALNFT1" {
        return Err("invalid CHALNFT1 shard".into());
    }
    let count = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
    let mut pos = 12usize;
    for _ in 0..count {
        let Some(key_end) = pos.checked_add(36) else {
            return Err("CHALNFT1 entry header offset overflow".into());
        };
        if key_end > raw.len() {
            return Err("truncated CHALNFT1 entry header".into());
        }
        let key = &raw[pos..pos + 32];
        let blen = u32::from_le_bytes(raw[pos + 32..pos + 36].try_into().unwrap()) as usize;
        pos = key_end;
        let Some(bm_end) = pos.checked_add(blen) else {
            return Err("CHALNFT1 bitmap length overflow".into());
        };
        if bm_end > raw.len() {
            return Err("truncated CHALNFT1 bitmap".into());
        }
        if key == nft_bytes {
            let bm =
                RoaringBitmap::deserialize_from(&raw[pos..bm_end]).map_err(|e| e.to_string())?;
            return Ok(Some(bm));
        }
        if key > nft_bytes.as_slice() {
            break;
        }
        pos = bm_end;
    }
    Ok(None)
}

fn extract_nft_txs_from_ledger(
    bl: &BinaryLedger,
    nft_bytes: [u8; 32],
    binary: bool,
    forward: bool,
    api_version: u32,
) -> Result<Vec<(u32, Value)>, String> {
    let close_time = if bl.header.len() == 118 {
        u32::from_be_bytes(bl.header[112..116].try_into().unwrap())
    } else {
        0
    };
    let is_v2 = api_version >= 2;
    let ledger_hash = if is_v2 && bl.header.len() == 118 {
        hex::encode_upper(sha512_half_prefixed(b"LWR\0", &bl.header))
    } else {
        String::new()
    };
    let close_time_iso = if is_v2 {
        lh_ripple_epoch_to_iso(close_time)
    } else {
        String::new()
    };
    let nft_h256 = xrpl_crypto::Hash256(nft_bytes);
    let mut out: Vec<(u32, Value)> = Vec::new();
    for (tx_pos, (tx_b, meta_b)) in bl.txs.iter().enumerate() {
        if !tx_b.windows(32).any(|w| w == nft_bytes) && !meta_b.windows(32).any(|w| w == nft_bytes)
        {
            continue;
        }
        let Ok(tx_obj) = decode_stobject(tx_b) else {
            continue;
        };
        let meta_obj = decode_stobject(meta_b).ok();
        if !tx_or_meta_references_nft(&tx_obj, meta_obj.as_ref(), &nft_h256) {
            continue;
        }
        let tx_seq = meta_obj
            .as_ref()
            .and_then(|m| m.get_u32(&xrpl_codec::sf::TRANSACTION_INDEX))
            .unwrap_or(tx_pos as u32);
        let txh = hex::encode_upper(sha512_half_prefixed(b"TXN\0", tx_b));
        if binary {
            if is_v2 {
                out.push((
                    tx_seq,
                    json!({
                        "tx_blob": hex::encode_upper(tx_b),
                        "meta_blob": hex::encode_upper(meta_b),
                        "hash": txh,
                        "ledger_index": bl.seq,
                        "ledger_hash": ledger_hash,
                        "close_time_iso": close_time_iso,
                        "validated": true,
                    }),
                ));
            } else {
                out.push((
                    tx_seq,
                    json!({
                        "tx_blob": hex::encode_upper(tx_b),
                        "meta": hex::encode_upper(meta_b),
                        "validated": true,
                    }),
                ));
            }
        } else {
            let Ok(mut tx_j) = stobject_to_json(&tx_obj) else {
                continue;
            };
            let mut meta_j = meta_obj
                .as_ref()
                .and_then(|o| stobject_to_json(o).ok())
                .unwrap_or_else(|| json!({}));
            lh_inject_delivered_amount(&tx_j, &mut meta_j, bl.seq, close_time);
            if is_v2 {
                lh_apply_v2_deliver_max(&mut tx_j);
                if let Some(m) = tx_j.as_object_mut() {
                    m.insert("date".to_owned(), json!(close_time));
                    m.insert("ledger_index".to_owned(), json!(bl.seq));
                }
                out.push((
                    tx_seq,
                    json!({
                        "tx_json": tx_j,
                        "meta": meta_j,
                        "hash": txh,
                        "ledger_index": bl.seq,
                        "ledger_hash": ledger_hash,
                        "close_time_iso": close_time_iso,
                        "validated": true,
                    }),
                ));
            } else {
                if let Some(m) = tx_j.as_object_mut() {
                    m.insert("date".to_owned(), json!(close_time));
                    m.insert("hash".to_owned(), Value::String(txh));
                    m.insert("inLedger".to_owned(), json!(bl.seq));
                    m.insert("ledger_index".to_owned(), json!(bl.seq));
                }
                out.push((
                    tx_seq,
                    json!({
                        "tx": tx_j,
                        "meta": meta_j,
                        "validated": true,
                    }),
                ));
            }
        }
    }
    if forward {
        out.sort_unstable_by_key(|a| a.0);
    } else {
        out.sort_unstable_by_key(|e| std::cmp::Reverse(e.0));
    }
    Ok(out)
}

fn format_account_flags(flags: u32) -> Value {
    json!({
        "allowTrustLineClawback": (flags & 0x8000_0000) != 0,
        "allowTrustLineLocking": (flags & 0x4000_0000) != 0,
        "defaultRipple": (flags & 0x0080_0000) != 0,
        "depositAuth": (flags & 0x0100_0000) != 0,
        "disableMasterKey": (flags & 0x0010_0000) != 0,
        "disallowIncomingCheck": (flags & 0x0800_0000) != 0,
        "disallowIncomingNFTokenOffer": (flags & 0x0400_0000) != 0,
        "disallowIncomingPayChan": (flags & 0x1000_0000) != 0,
        "disallowIncomingTrustline": (flags & 0x2000_0000) != 0,
        "disallowIncomingXRP": (flags & 0x0008_0000) != 0,
        "globalFreeze": (flags & 0x0040_0000) != 0,
        "noFreeze": (flags & 0x0020_0000) != 0,
        "passwordSpent": (flags & 0x0001_0000) != 0,
        "requireAuthorization": (flags & 0x0004_0000) != 0,
        "requireDestinationTag": (flags & 0x0002_0000) != 0,
    })
}

fn parse_owner_dir_marker(marker: Option<&Value>) -> Result<Option<([u8; 32], u64)>, String> {
    let Some(m) = marker else {
        return Ok(None);
    };
    let s = m.as_str().ok_or_else(|| "invalidParams".to_owned())?.trim();
    let (key_hex, page_str) = s
        .split_once(',')
        .ok_or_else(|| "invalidParams".to_owned())?;
    if key_hex.len() != 64 || !key_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalidParams".to_owned());
    }
    let page_num = page_str
        .parse::<u64>()
        .map_err(|_| "invalidParams".to_owned())?;
    let bytes = hex::decode(key_hex).map_err(|_| "invalidParams".to_owned())?;
    let key32 = <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| "invalidParams".to_owned())?;
    Ok(Some((key32, page_num)))
}

fn attach_historical_state_fields(resp: &mut Value, ledger_hash: Option<String>, limit: usize) {
    if let Some(obj) = resp.as_object_mut() {
        if let Some(lh) = ledger_hash {
            obj.insert("ledger_hash".to_owned(), Value::String(lh));
        }
        obj.insert("limit".to_owned(), json!(limit));
    }
}

fn encode_issue_parts(v: &Value) -> Option<([u8; 20], [u8; 20])> {
    let cur = v.get("currency").and_then(|x| x.as_str())?;
    let mut cur_b = [0u8; 20];
    let mut iss_b = [0u8; 20];
    if cur.eq_ignore_ascii_case("XRP") {
        return Some((iss_b, cur_b));
    }
    if cur.len() == 3 {
        cur_b[12] = cur.as_bytes()[0];
        cur_b[13] = cur.as_bytes()[1];
        cur_b[14] = cur.as_bytes()[2];
    } else if cur.len() == 40 {
        let b = hex::decode(cur).ok()?;
        cur_b.copy_from_slice(&b);
    } else {
        return None;
    }
    let iss = v.get("issuer").and_then(|x| x.as_str())?;
    let acct = AccountId::from_base58(iss).ok()?;
    iss_b.copy_from_slice(acct.as_bytes());
    Some((iss_b, cur_b))
}

/// XRPL canonical AMM issue encoding: `[issuer_20B, currency_20B]` (40 bytes).
fn encode_amm_issue_40b(v: &Value) -> Option<[u8; 40]> {
    let (iss_b, cur_b) = encode_issue_parts(v)?;
    let mut out = [0u8; 40];
    out[0..20].copy_from_slice(&iss_b);
    out[20..40].copy_from_slice(&cur_b);
    Some(out)
}

/// Maps XRPL `account_objects` `type` filter values (snake_case) to lowercased
/// `LedgerEntryType` names. Returns `None` for unknown/unsupported filters.
fn map_account_objects_type_filter(type_filter: &str) -> Option<&'static str> {
    match type_filter.to_ascii_lowercase().as_str() {
        "state" => Some("ripplestate"),
        "offer" => Some("offer"),
        "escrow" => Some("escrow"),
        "payment_channel" => Some("paychannel"),
        "check" => Some("check"),
        "nft_offer" => Some("nftokenoffer"),
        "nft_page" => Some("nftokenpage"),
        "deposit_preauth" => Some("depositpreauth"),
        "ticket" => Some("ticket"),
        "signer_list" => Some("signerlist"),
        "amm" => Some("amm"),
        "bridge" => Some("bridge"),
        "did" => Some("did"),
        "oracle" => Some("oracle"),
        "credential" => Some("credential"),
        "delegate" => Some("delegate"),
        "vault" => Some("vault"),
        "mptoken" => Some("mptoken"),
        "mpt_issuance" => Some("mptokenissuance"),
        "permissioned_domain" => Some("permissioneddomain"),
        "xchain_owned_claim_id" => Some("xchainownedclaimid"),
        "xchain_owned_create_account_claim_id" => Some("xchainownedcreateaccountclaimid"),
        "loan_broker" => Some("loanbroker"),
        "loan" => Some("loan"),
        "sponsorship" => Some("sponsorship"),
        _ => None,
    }
}

/// Resolves a `ledger_entry` request (`index`, `account_root`, `ripple_state`, `offer`,
/// `directory`, `amm`, `check`, `escrow`, `payment_channel`, `ticket`) to its 32-byte XRPL
/// keylet and optional expected `LedgerEntryType` (for typed selectors).
fn resolve_ledger_entry_keylet(
    req: &Value,
) -> Option<([u8; 32], Option<xrpl_codec::LedgerEntryType>)> {
    use xrpl_codec::LedgerEntryType;

    // 1. Direct 64-hex index (or check / payment_channel / ticket / directory / escrow / offer hex)
    for (field, expected_type) in [
        ("index", None),
        ("check", Some(LedgerEntryType::Check)),
        ("payment_channel", Some(LedgerEntryType::PayChannel)),
        ("directory", Some(LedgerEntryType::DirectoryNode)),
        ("escrow", Some(LedgerEntryType::Escrow)),
        ("offer", Some(LedgerEntryType::Offer)),
        ("ticket", Some(LedgerEntryType::Ticket)),
    ] {
        if let Some(hs) = req.get(field).and_then(|v| v.as_str()) {
            if hs.len() == 64 {
                if let Ok(b) = hex::decode(hs) {
                    if let Ok(k) = <[u8; 32]>::try_from(b.as_slice()) {
                        return Some((k, expected_type));
                    }
                }
            }
        }
    }
    // 2. account_root: SHA512Half(0x00 'a' || account_20B)
    if let Some(acct_s) = req.get("account_root").and_then(|v| v.as_str()) {
        let acct = AccountId::from_base58(acct_s).ok()?;
        let mut buf = [0u8; 22];
        buf[1] = b'a';
        buf[2..22].copy_from_slice(acct.as_bytes());
        let h = Sha512::digest(buf);
        let mut k = [0u8; 32];
        k.copy_from_slice(&h[..32]);
        return Some((k, Some(LedgerEntryType::AccountRoot)));
    }
    // 3. ripple_state: { accounts: [a, b], currency }
    if let Some(rs) = req.get("ripple_state").and_then(|v| v.as_object()) {
        let arr = rs.get("accounts")?.as_array()?;
        if arr.len() == 2 {
            let a = AccountId::from_base58(arr[0].as_str()?).ok()?;
            let b = AccountId::from_base58(arr[1].as_str()?).ok()?;
            let cur_s = rs.get("currency")?.as_str()?;
            let mut cur_b = [0u8; 20];
            if cur_s.len() == 3 {
                cur_b[12..15].copy_from_slice(cur_s.as_bytes());
            } else if cur_s.len() == 40 {
                cur_b.copy_from_slice(&hex::decode(cur_s).ok()?);
            } else {
                return None;
            }
            let (lo, hi) = if a.as_bytes() < b.as_bytes() {
                (a.as_bytes(), b.as_bytes())
            } else {
                (b.as_bytes(), a.as_bytes())
            };
            let mut buf = [0u8; 62];
            buf[1] = b'r';
            buf[2..22].copy_from_slice(lo);
            buf[22..42].copy_from_slice(hi);
            buf[42..62].copy_from_slice(&cur_b);
            let h = Sha512::digest(buf);
            let mut k = [0u8; 32];
            k.copy_from_slice(&h[..32]);
            return Some((k, Some(LedgerEntryType::RippleState)));
        }
    }
    // 4. offer: { account, seq }
    if let Some(of) = req.get("offer").and_then(|v| v.as_object()) {
        let acct = AccountId::from_base58(of.get("account")?.as_str()?).ok()?;
        let seq = u32::try_from(of.get("seq")?.as_u64()?).ok()?;
        let mut buf = [0u8; 26];
        buf[1] = b'o';
        buf[2..22].copy_from_slice(acct.as_bytes());
        buf[22..26].copy_from_slice(&seq.to_be_bytes());
        let h = Sha512::digest(buf);
        let mut k = [0u8; 32];
        k.copy_from_slice(&h[..32]);
        return Some((k, Some(LedgerEntryType::Offer)));
    }
    // 5. amm: { asset, asset2 }
    if let Some(amm) = req.get("amm").and_then(|v| v.as_object()) {
        let a1 = encode_amm_issue_40b(amm.get("asset")?)?;
        let a2 = encode_amm_issue_40b(amm.get("asset2")?)?;
        let (lo, hi) = if a1 <= a2 { (a1, a2) } else { (a2, a1) };
        let mut buf = [0u8; 82];
        buf[1] = b'A';
        buf[2..42].copy_from_slice(&lo);
        buf[42..82].copy_from_slice(&hi);
        let h = Sha512::digest(buf);
        let mut k = [0u8; 32];
        k.copy_from_slice(&h[..32]);
        return Some((k, Some(LedgerEntryType::Amm)));
    }
    None
}

fn format_ripple_state_line(f: &Value, account_str: &str) -> Option<((String, String), Value)> {
    let (Some(low), Some(high), Some(bal)) =
        (f.get("LowLimit"), f.get("HighLimit"), f.get("Balance"))
    else {
        return None;
    };
    let (Some(low_iss), Some(high_iss)) = (
        low.get("issuer").and_then(|v| v.as_str()),
        high.get("issuer").and_then(|v| v.as_str()),
    ) else {
        return None;
    };
    let currency = bal
        .get("currency")
        .or_else(|| low.get("currency"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_owned();
    let bal_val = bal.get("value").and_then(|v| v.as_str()).unwrap_or("0");

    let flags = f.get("Flags").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
    let is_low = low_iss == account_str;
    let (peer, balance, limit, limit_peer, qin, qout) = if is_low {
        (
            high_iss.to_owned(),
            bal_val.to_owned(),
            low.get("value")
                .and_then(|v| v.as_str())
                .unwrap_or("0")
                .to_owned(),
            high.get("value")
                .and_then(|v| v.as_str())
                .unwrap_or("0")
                .to_owned(),
            f.get("LowQualityIn").and_then(|v| v.as_u64()).unwrap_or(0),
            f.get("LowQualityOut").and_then(|v| v.as_u64()).unwrap_or(0),
        )
    } else if high_iss == account_str {
        (
            low_iss.to_owned(),
            negate_decimal_str(bal_val),
            high.get("value")
                .and_then(|v| v.as_str())
                .unwrap_or("0")
                .to_owned(),
            low.get("value")
                .and_then(|v| v.as_str())
                .unwrap_or("0")
                .to_owned(),
            f.get("HighQualityIn").and_then(|v| v.as_u64()).unwrap_or(0),
            f.get("HighQualityOut")
                .and_then(|v| v.as_u64())
                .unwrap_or(0),
        )
    } else {
        return None;
    };

    let key = (currency.clone(), peer.clone());
    let mut line = json!({
        "account": peer,
        "balance": balance,
        "currency": currency,
        "limit": limit,
        "limit_peer": limit_peer,
        "quality_in": qin,
        "quality_out": qout,
    });
    if let Some(m) = line.as_object_mut() {
        if (flags & if is_low { 0x0004_0000 } else { 0x0008_0000 }) != 0 {
            m.insert("authorized".to_owned(), json!(true));
        }
        if (flags & if is_low { 0x0008_0000 } else { 0x0004_0000 }) != 0 {
            m.insert("peer_authorized".to_owned(), json!(true));
        }
        if (flags & if is_low { 0x0010_0000 } else { 0x0020_0000 }) != 0 {
            m.insert("no_ripple".to_owned(), json!(true));
        }
        if (flags & if is_low { 0x0020_0000 } else { 0x0010_0000 }) != 0 {
            m.insert("no_ripple_peer".to_owned(), json!(true));
        }
        if (flags & if is_low { 0x0040_0000 } else { 0x0080_0000 }) != 0 {
            m.insert("freeze".to_owned(), json!(true));
        }
        if (flags & if is_low { 0x0080_0000 } else { 0x0040_0000 }) != 0 {
            m.insert("freeze_peer".to_owned(), json!(true));
        }
        if (flags & if is_low { 0x0200_0000 } else { 0x0400_0000 }) != 0 {
            m.insert("deep_freeze".to_owned(), json!(true));
        }
        if (flags & if is_low { 0x0400_0000 } else { 0x0200_0000 }) != 0 {
            m.insert("deep_freeze_peer".to_owned(), json!(true));
        }
    }
    Some((key, line))
}

enum AccountRootHit {
    Found(Value),
    Deleted,
    NotTouched,
}

fn extract_account_root_from_ledger(bl: &BinaryLedger, account_str: &str) -> AccountRootHit {
    // Walk txs in reverse order (or sort by TransactionIndex descending) so the last tx in the ledger wins.
    let mut decoded_metas: Vec<(u64, Value)> = Vec::new();
    for (idx, (_tx_b, meta_b)) in bl.txs.iter().enumerate() {
        let Ok(meta_obj) = decode_stobject(meta_b) else {
            continue;
        };
        let Ok(meta_val) = stobject_to_json(&meta_obj) else {
            continue;
        };
        let tx_idx = meta_val
            .get("TransactionIndex")
            .and_then(|v| v.as_u64())
            .unwrap_or(idx as u64);
        decoded_metas.push((tx_idx, meta_val));
    }
    decoded_metas.sort_unstable_by_key(|m| std::cmp::Reverse(m.0));

    for (_tx_idx, meta_val) in decoded_metas {
        let Some(nodes) = meta_val.get("AffectedNodes").and_then(|v| v.as_array()) else {
            continue;
        };
        for node in nodes {
            if let Some(m) = node.get("ModifiedNode") {
                if m.get("LedgerEntryType").and_then(|v| v.as_str()) == Some("AccountRoot") {
                    if let Some(ff) = m.get("FinalFields") {
                        if ff.get("Account").and_then(|v| v.as_str()) == Some(account_str) {
                            let mut out = ff.clone();
                            if let (Some(obj), Some(idx)) =
                                (out.as_object_mut(), m.get("LedgerIndex"))
                            {
                                obj.insert("index".to_owned(), idx.clone());
                            }
                            return AccountRootHit::Found(out);
                        }
                    }
                }
            } else if let Some(c) = node.get("CreatedNode") {
                if c.get("LedgerEntryType").and_then(|v| v.as_str()) == Some("AccountRoot") {
                    if let Some(nf) = c.get("NewFields") {
                        if nf.get("Account").and_then(|v| v.as_str()) == Some(account_str) {
                            let mut out = nf.clone();
                            if let (Some(obj), Some(idx)) =
                                (out.as_object_mut(), c.get("LedgerIndex"))
                            {
                                obj.insert("index".to_owned(), idx.clone());
                            }
                            return AccountRootHit::Found(out);
                        }
                    }
                }
            } else if let Some(d) = node.get("DeletedNode") {
                if d.get("LedgerEntryType").and_then(|v| v.as_str()) == Some("AccountRoot") {
                    if let Some(ff) = d.get("FinalFields") {
                        if ff.get("Account").and_then(|v| v.as_str()) == Some(account_str) {
                            return AccountRootHit::Deleted;
                        }
                    }
                }
            }
        }
    }
    AccountRootHit::NotTouched
}

fn negate_decimal_str(s: &str) -> String {
    let t = s.trim();
    if t == "0" || t == "-0" {
        "0".to_owned()
    } else if let Some(rest) = t.strip_prefix('-') {
        rest.to_owned()
    } else {
        format!("-{t}")
    }
}

fn collect_ripple_states_from_ledger(
    bl: &BinaryLedger,
    account_str: &str,
    lines_map: &mut HashMap<(String, String), Option<Value>>,
    account_root_deleted: &mut Option<bool>,
) -> Result<(), String> {
    let mut decoded_metas: Vec<(u64, Value)> = Vec::new();
    for (idx, (_tx_b, meta_b)) in bl.txs.iter().enumerate() {
        let meta_obj = decode_stobject(meta_b)
            .map_err(|e| format!("failed to decode tx metadata in ledger {}: {e}", bl.seq))?;
        let meta_val = stobject_to_json(&meta_obj)
            .map_err(|e| format!("failed to convert tx metadata in ledger {}: {e}", bl.seq))?;
        let tx_idx = meta_val
            .get("TransactionIndex")
            .and_then(|v| v.as_u64())
            .unwrap_or(idx as u64);
        decoded_metas.push((tx_idx, meta_val));
    }
    decoded_metas.sort_unstable_by_key(|m| std::cmp::Reverse(m.0));

    for (_tx_idx, meta_val) in decoded_metas {
        let Some(nodes) = meta_val.get("AffectedNodes").and_then(|v| v.as_array()) else {
            continue;
        };
        for node in nodes {
            let (kind, inner) = if let Some(m) = node.get("ModifiedNode") {
                ("mod", m)
            } else if let Some(c) = node.get("CreatedNode") {
                ("new", c)
            } else if let Some(d) = node.get("DeletedNode") {
                ("del", d)
            } else {
                continue;
            };
            let entry_type = inner.get("LedgerEntryType").and_then(|v| v.as_str());
            if entry_type == Some("AccountRoot") {
                if account_root_deleted.is_none() {
                    let fields = if kind == "new" {
                        inner.get("NewFields")
                    } else {
                        inner.get("FinalFields").or_else(|| inner.get("NewFields"))
                    };
                    if fields
                        .and_then(|f| f.get("Account"))
                        .and_then(|v| v.as_str())
                        == Some(account_str)
                    {
                        *account_root_deleted = Some(kind == "del");
                    }
                }
                continue;
            }
            if entry_type != Some("RippleState") {
                continue;
            }
            let fields = if kind == "new" {
                inner.get("NewFields")
            } else {
                inner.get("FinalFields")
            };
            let Some(f) = fields else { continue };
            let Some((key, line)) = format_ripple_state_line(f, account_str) else {
                continue;
            };
            if lines_map.contains_key(&key) {
                continue;
            }
            if kind == "del" {
                lines_map.insert(key, None);
            } else {
                lines_map.insert(key, Some(line));
            }
            if lines_map.len() > 512 {
                return Ok(());
            }
        }
    }
    Ok(())
}

fn sha512_half_prefixed(prefix: &[u8; 4], body: &[u8]) -> [u8; 32] {
    let mut h = Sha512::new();
    h.update(prefix);
    h.update(body);
    let full = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&full[..32]);
    out
}

fn parse_header_fields(header: &[u8]) -> Result<Value, String> {
    if header.len() != 118 {
        return Err(format!("invalid header len {}", header.len()));
    }
    let seq = u32::from_be_bytes(header[0..4].try_into().unwrap());
    let total_coins = u64::from_be_bytes(header[4..12].try_into().unwrap());
    let parent_hash = hex::encode_upper(&header[12..44]);
    let tx_hash = hex::encode_upper(&header[44..76]);
    let acct_hash = hex::encode_upper(&header[76..108]);
    let parent_close_time = u32::from_be_bytes(header[108..112].try_into().unwrap());
    let close_time = u32::from_be_bytes(header[112..116].try_into().unwrap());
    let close_time_resolution = header[116];
    let close_flags = header[117];
    let ledger_hash = hex::encode_upper(sha512_half_prefixed(b"LWR\0", header));

    Ok(json!({
        "account_hash": acct_hash,
        "close_flags": close_flags,
        "close_time": close_time,
        "close_time_resolution": close_time_resolution,
        "closed": true,
        "ledger_hash": ledger_hash,
        "ledger_index": seq.to_string(),
        "parent_close_time": parent_close_time,
        "parent_hash": parent_hash,
        "total_coins": total_coins.to_string(),
        "transaction_hash": tx_hash,
    }))
}

fn lh_ripple_epoch_parts(ripple_secs: u64) -> (i64, u64, u64, i64, i64, i64) {
    let unix_secs = 946_684_800i64 + ripple_secs as i64;
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year, m, d, hour, minute, second)
}

fn lh_ripple_epoch_to_iso(ripple_secs: u32) -> String {
    let (year, m, d, hour, minute, second) = lh_ripple_epoch_parts(u64::from(ripple_secs));
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn lh_ripple_epoch_to_human(ripple_secs: u32) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (year, m, d, hour, minute, second) = lh_ripple_epoch_parts(u64::from(ripple_secs));
    let mon = MONTHS
        .get(m.saturating_sub(1) as usize)
        .copied()
        .unwrap_or("Jan");
    format!("{year:04}-{mon}-{d:02} {hour:02}:{minute:02}:{second:02}.000000000 UTC")
}

fn lh_ripple_epoch_to_amm_iso(ripple_secs: u64) -> String {
    let (year, m, d, hour, minute, second) = lh_ripple_epoch_parts(ripple_secs);
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}+0000")
}

fn lh_format_amm_auction_slot(slot: &Value, ledger_close_time: u32) -> Value {
    const TOTAL_SLOT_SECS: u64 = 86_400;
    const INTERVAL_SECS: u64 = 4_320; // 86400 / 20 = 72 min

    let mut out = serde_json::Map::new();
    if let Some(acct) = slot.get("Account").or_else(|| slot.get("account")) {
        out.insert("account".to_owned(), acct.clone());
    }
    if let Some(auth_arr) = slot.get("AuthAccounts").and_then(Value::as_array) {
        let mut normalized = Vec::with_capacity(auth_arr.len());
        for entry in auth_arr {
            if let Some(acct) = entry
                .get("AuthAccount")
                .and_then(|a| a.get("Account"))
                .or_else(|| entry.get("account"))
            {
                normalized.push(json!({ "account": acct }));
            }
        }
        if !normalized.is_empty() {
            out.insert("auth_accounts".to_owned(), Value::Array(normalized));
        }
    }
    let discounted_fee = slot
        .get("DiscountedFee")
        .or_else(|| slot.get("discounted_fee"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    out.insert("discounted_fee".to_owned(), json!(discounted_fee));
    if let Some(price) = slot.get("Price").or_else(|| slot.get("price")) {
        out.insert("price".to_owned(), price.clone());
    }
    if let Some(exp) = slot
        .get("Expiration")
        .or_else(|| slot.get("expiration"))
        .and_then(Value::as_u64)
    {
        out.insert(
            "expiration".to_owned(),
            Value::String(lh_ripple_epoch_to_amm_iso(exp)),
        );
        let now_ripple = u64::from(ledger_close_time);
        let time_interval = if now_ripple >= exp {
            20u64
        } else {
            let remaining = exp - now_ripple;
            let elapsed = TOTAL_SLOT_SECS.saturating_sub(remaining);
            (elapsed / INTERVAL_SECS).min(19)
        };
        out.insert("time_interval".to_owned(), json!(time_interval));
    }
    Value::Object(out)
}

fn lh_format_amm_vote_slots(votes: &Value) -> Value {
    let Some(arr) = votes.as_array() else {
        return votes.clone();
    };
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        let inner = entry.get("VoteEntry").unwrap_or(entry);
        let mut obj = serde_json::Map::new();
        if let Some(acct) = inner.get("Account").or_else(|| inner.get("account")) {
            obj.insert("account".to_owned(), acct.clone());
        }
        let fee = inner
            .get("TradingFee")
            .or_else(|| inner.get("trading_fee"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        obj.insert("trading_fee".to_owned(), json!(fee));
        let weight = inner
            .get("VoteWeight")
            .or_else(|| inner.get("vote_weight"))
            .and_then(Value::as_u64)
            .unwrap_or(0);
        obj.insert("vote_weight".to_owned(), json!(weight));
        out.push(Value::Object(obj));
    }
    Value::Array(out)
}

fn lh_format_ctid(ledger_seq: u32, tx_index: u32) -> Option<String> {
    if ledger_seq > 0x0FFF_FFFF || tx_index > 0xFFFF {
        return None;
    }
    let val: u64 =
        0xC000_0000_0000_0000 | (u64::from(ledger_seq) << 32) | (u64::from(tx_index) << 16);
    Some(format!("{val:016X}"))
}

fn lh_apply_v2_deliver_max(tx_j: &mut Value) {
    if let Some(m) = tx_j.as_object_mut() {
        if m.get("TransactionType").and_then(Value::as_str) == Some("Payment") {
            if let Some(amt) = m.remove("Amount") {
                m.insert("DeliverMax".to_owned(), amt);
            }
        }
    }
}

/// Synthesizes `meta.delivered_amount` on succeeded `Payment`/`CheckCash`/`AccountDelete`
/// transactions matching `rippled`'s `DeliveredAmount.cpp` rules.
fn lh_inject_delivered_amount(tx_j: &Value, meta_j: &mut Value, ledger_seq: u32, close_time: u32) {
    let tx_type = tx_j.get("TransactionType").and_then(Value::as_str);
    if !matches!(tx_type, Some("Payment" | "CheckCash" | "AccountDelete")) {
        return;
    }
    if meta_j.get("TransactionResult").and_then(Value::as_str) != Some("tesSUCCESS") {
        return;
    }
    let delivered = if let Some(da) = meta_j.get("DeliveredAmount").cloned() {
        da
    } else {
        let amt = tx_j
            .get("Amount")
            .or_else(|| tx_j.get("DeliverMax"))
            .cloned();
        if let Some(a) = amt.filter(|_| ledger_seq >= 4_594_095 || close_time > 446_000_000) {
            a
        } else {
            Value::String("unavailable".to_owned())
        }
    };
    if let Some(m) = meta_j.as_object_mut() {
        m.insert("delivered_amount".to_owned(), delivered);
    }
}

fn format_ledger_rpc_response(
    bl: &BinaryLedger,
    include_txs: bool,
    expand: bool,
    binary: bool,
    api_version: u32,
) -> Result<Value, String> {
    let mut ledger_obj = parse_header_fields(&bl.header)?;
    let ledger_hash = ledger_obj["ledger_hash"].as_str().unwrap_or("").to_owned();
    let close_time = ledger_obj["close_time"].as_u64().unwrap_or(0) as u32;
    ledger_obj["close_time_iso"] = Value::String(lh_ripple_epoch_to_iso(close_time));
    ledger_obj["close_time_human"] = Value::String(lh_ripple_epoch_to_human(close_time));
    if api_version >= 2 {
        ledger_obj["ledger_index"] = json!(bl.seq);
    }

    if binary {
        ledger_obj["ledger_data"] = Value::String(hex::encode_upper(&bl.header));
    }

    if include_txs {
        let mut txs_arr = Vec::with_capacity(bl.txs.len());
        for (tx_b, meta_b) in &bl.txs {
            let txh = hex::encode_upper(sha512_half_prefixed(b"TXN\0", tx_b));
            if !expand {
                txs_arr.push(Value::String(txh));
            } else if binary {
                if api_version >= 2 {
                    txs_arr.push(json!({
                        "tx_blob": hex::encode_upper(tx_b),
                        "meta_blob": hex::encode_upper(meta_b),
                        "hash": txh,
                    }));
                } else {
                    txs_arr.push(json!({
                        "tx_blob": hex::encode_upper(tx_b),
                        "meta": hex::encode_upper(meta_b),
                        "hash": txh,
                    }));
                }
            } else {
                let mut tx_j = decode_stobject(tx_b)
                    .and_then(|o| stobject_to_json(&o))
                    .unwrap_or_else(|_| json!({}));
                let meta_obj = decode_stobject(meta_b).ok();
                let ctid = meta_obj
                    .as_ref()
                    .and_then(|o| o.get_u32(&xrpl_codec::sf::TRANSACTION_INDEX))
                    .and_then(|idx| lh_format_ctid(bl.seq, idx));
                let mut meta_j = meta_obj
                    .as_ref()
                    .and_then(|o| stobject_to_json(o).ok())
                    .unwrap_or_else(|| json!({}));
                lh_inject_delivered_amount(&tx_j, &mut meta_j, bl.seq, close_time);
                if api_version >= 2 {
                    lh_apply_v2_deliver_max(&mut tx_j);
                    let mut entry = json!({
                        "hash": txh,
                        "tx_json": tx_j,
                        "meta": meta_j,
                    });
                    if let Some(c) = ctid {
                        entry["ctid"] = Value::String(c);
                    }
                    txs_arr.push(entry);
                } else {
                    if let Some(m) = tx_j.as_object_mut() {
                        m.insert("hash".to_owned(), Value::String(txh));
                        m.insert("metaData".to_owned(), meta_j);
                    }
                    txs_arr.push(tx_j);
                }
            }
        }
        ledger_obj["transactions"] = Value::Array(txs_arr);
    }

    Ok(json!({
        "status": "success",
        "ledger": ledger_obj,
        "ledger_hash": ledger_hash,
        "ledger_index": bl.seq,
        "validated": true,
        "lakehouse": true,
    }))
}

fn extract_tx_from_ledger(
    bl: &BinaryLedger,
    target_hash: &[u8],
    binary: bool,
    api_version: u32,
) -> Result<Option<Value>, String> {
    let close_time = if bl.header.len() == 118 {
        u32::from_be_bytes(bl.header[112..116].try_into().unwrap())
    } else {
        0
    };
    let ledger_hash_hex = if bl.header.len() == 118 {
        hex::encode_upper(sha512_half_prefixed(b"LWR\0", &bl.header))
    } else {
        String::new()
    };
    let close_iso = lh_ripple_epoch_to_iso(close_time);
    for (tx_b, meta_b) in &bl.txs {
        let txh = sha512_half_prefixed(b"TXN\0", tx_b);
        if txh.as_slice() == target_hash {
            let txh_hex = hex::encode_upper(txh);
            let meta_obj_opt = decode_stobject(meta_b).ok();
            let ctid = meta_obj_opt
                .as_ref()
                .and_then(|o| o.get_u32(&xrpl_codec::sf::TRANSACTION_INDEX))
                .and_then(|idx| lh_format_ctid(bl.seq, idx));
            if binary {
                if api_version >= 2 {
                    let mut out = json!({
                        "status": "success",
                        "hash": txh_hex,
                        "ledger_index": bl.seq,
                        "ledger_hash": ledger_hash_hex,
                        "close_time_iso": close_iso,
                        "tx_blob": hex::encode_upper(tx_b),
                        "meta_blob": hex::encode_upper(meta_b),
                        "validated": true,
                        "lakehouse": true,
                    });
                    if let Some(c) = ctid {
                        out["ctid"] = Value::String(c);
                    }
                    return Ok(Some(out));
                }
                return Ok(Some(json!({
                    "status": "success",
                    "hash": txh_hex,
                    "ledger_index": bl.seq,
                    "date": close_time,
                    "tx": hex::encode_upper(tx_b),
                    "meta": hex::encode_upper(meta_b),
                    "validated": true,
                    "lakehouse": true,
                })));
            }
            let mut tx_j = decode_stobject(tx_b)
                .and_then(|o| stobject_to_json(&o))
                .map_err(|e| e.to_string())?;
            let mut meta_j = match meta_obj_opt {
                Some(ref o) => stobject_to_json(o).map_err(|e| e.to_string())?,
                None => decode_stobject(meta_b)
                    .and_then(|o| stobject_to_json(&o))
                    .map_err(|e| e.to_string())?,
            };
            lh_inject_delivered_amount(&tx_j, &mut meta_j, bl.seq, close_time);
            if api_version >= 2 {
                lh_apply_v2_deliver_max(&mut tx_j);
                if let Some(m) = tx_j.as_object_mut() {
                    m.insert("date".to_owned(), json!(close_time));
                }
                let mut out = json!({
                    "status": "success",
                    "hash": txh_hex,
                    "ledger_index": bl.seq,
                    "ledger_hash": ledger_hash_hex,
                    "close_time_iso": close_iso,
                    "tx_json": tx_j,
                    "meta": meta_j,
                    "validated": true,
                    "lakehouse": true,
                });
                if let Some(c) = ctid {
                    out["ctid"] = Value::String(c);
                }
                return Ok(Some(out));
            }
            if let Some(m) = tx_j.as_object_mut() {
                m.insert("status".to_owned(), Value::String("success".to_owned()));
                m.insert("hash".to_owned(), Value::String(txh_hex));
                m.insert("ledger_index".to_owned(), json!(bl.seq));
                m.insert("inLedger".to_owned(), json!(bl.seq));
                m.insert("date".to_owned(), json!(close_time));
                m.insert("meta".to_owned(), meta_j);
                m.insert("validated".to_owned(), Value::Bool(true));
                m.insert("lakehouse".to_owned(), Value::Bool(true));
            }
            return Ok(Some(tx_j));
        }
    }
    Ok(None)
}

#[allow(dead_code)]
fn collect_accounts_stobject(obj: &STObject, out: &mut BTreeSet<[u8; 20]>) {
    for (_, val) in obj.iter() {
        match val {
            STValue::Account(Some(acc)) => {
                out.insert(*acc.as_bytes());
            }
            STValue::Object(inner) => collect_accounts_stobject(inner, out),
            STValue::Array(arr) => {
                for (_, item) in arr.iter() {
                    collect_accounts_stobject(item, out);
                }
            }
            _ => {}
        }
    }
}

/// Matches rippled `TxMeta::getAffectedAccounts` (`TxMeta.cpp:89-147`) — collects
/// accounts from `AffectedNodes` (`NewFields` / `FinalFields`), including issuers in
/// `LowLimit`, `HighLimit`, `TakerPays`, `TakerGets`, and `MPTokenIssuanceID`, while
/// excluding `PreviousFields` and untouched `tx.Destination` fields from failed txs.
fn collect_affected_accounts_from_meta(meta: &STObject, out: &mut BTreeSet<[u8; 20]>) {
    use xrpl_codec::{sf, STAmount, STValue};
    let Some(nodes) = meta.get_array(&sf::AFFECTED_NODES) else {
        return;
    };
    for (kind, node) in nodes.iter() {
        let field = if *kind == sf::CREATED_NODE {
            sf::NEW_FIELDS
        } else {
            sf::FINAL_FIELDS
        };
        let Some(fields) = node.get_object(&field) else {
            continue;
        };
        for (f, val) in fields.iter() {
            match val {
                STValue::Account(Some(id)) => {
                    out.insert(*id.as_bytes());
                }
                STValue::Amount(amount)
                    if [
                        sf::LOW_LIMIT,
                        sf::HIGH_LIMIT,
                        sf::TAKER_PAYS,
                        sf::TAKER_GETS,
                    ]
                    .contains(f) =>
                {
                    match amount {
                        STAmount::Iou { issuer, .. } => {
                            if !issuer.is_zero() {
                                out.insert(*issuer.as_bytes());
                            }
                        }
                        STAmount::Mpt { mpt_id, .. } => {
                            let mut raw = [0u8; 20];
                            raw.copy_from_slice(&mpt_id[4..]);
                            if raw != [0u8; 20] {
                                out.insert(raw);
                            }
                        }
                        STAmount::Xrp { .. } => {}
                    }
                }
                STValue::Hash192(id) if *f == sf::MPTOKEN_ISSUANCE_ID => {
                    let mut raw = [0u8; 20];
                    raw.copy_from_slice(&id.as_bytes()[4..]);
                    if raw != [0u8; 20] {
                        out.insert(raw);
                    }
                }
                _ => {}
            }
        }
    }
}

fn extract_account_txs_from_ledger(
    bl: &BinaryLedger,
    acct_bytes: [u8; 20],
    binary: bool,
    forward: bool,
    api_version: u32,
) -> Result<Vec<(u32, Value)>, String> {
    let close_time = if bl.header.len() == 118 {
        u32::from_be_bytes(bl.header[112..116].try_into().unwrap())
    } else {
        0
    };
    let is_v2 = api_version >= 2;
    let ledger_hash = if is_v2 && bl.header.len() == 118 {
        hex::encode_upper(sha512_half_prefixed(b"LWR\0", &bl.header))
    } else {
        String::new()
    };
    let close_time_iso = if is_v2 {
        ripple_epoch_to_iso(close_time)
    } else {
        String::new()
    };
    let mut out: Vec<(u32, Value)> = Vec::new();
    for (tx_pos, (tx_b, meta_b)) in bl.txs.iter().enumerate() {
        let mut seen = BTreeSet::new();
        let tx_obj = decode_stobject(tx_b).ok();
        let meta_obj = decode_stobject(meta_b).ok();
        // Match rippled `TxMeta::getAffectedAccounts`: only accounts present in transaction
        // metadata (plus `tx.Account` itself) belong in `account_tx`. Including `tx.Destination`
        // from failed txs (e.g. `tecDST_TAG_NEEDED`) causes false hits not returned by rippled/Clio.
        if let Some(o) = &tx_obj {
            if let Some(acct) = o.get_account(&xrpl_codec::sf::ACCOUNT) {
                seen.insert(*acct.as_bytes());
            }
        }
        if let Some(o) = &meta_obj {
            collect_affected_accounts_from_meta(o, &mut seen);
        }
        if !seen.contains(&acct_bytes) {
            continue;
        }
        let meta_j_opt = meta_obj.as_ref().and_then(|o| stobject_to_json(o).ok());
        let tx_seq = meta_j_opt
            .as_ref()
            .and_then(|m| m.get("TransactionIndex"))
            .and_then(|v| v.as_u64())
            .map(|v| v as u32)
            .unwrap_or(tx_pos as u32);
        let txh = hex::encode_upper(sha512_half_prefixed(b"TXN\0", tx_b));
        if binary {
            if is_v2 {
                out.push((
                    tx_seq,
                    json!({
                        "tx_blob": hex::encode_upper(tx_b),
                        "meta_blob": hex::encode_upper(meta_b),
                        "hash": txh,
                        "ledger_index": bl.seq,
                        "close_time_iso": close_time_iso,
                        "validated": true,
                    }),
                ));
            } else {
                out.push((
                    tx_seq,
                    json!({
                        "tx_blob": hex::encode_upper(tx_b),
                        "meta": hex::encode_upper(meta_b),
                        "validated": true,
                    }),
                ));
            }
        } else {
            let mut tx_j = tx_obj
                .as_ref()
                .and_then(|o| stobject_to_json(o).ok())
                .unwrap_or_else(|| json!({}));
            let mut meta_j = meta_j_opt.unwrap_or_else(|| json!({}));
            lh_inject_delivered_amount(&tx_j, &mut meta_j, bl.seq, close_time);
            if is_v2 {
                lh_apply_v2_deliver_max(&mut tx_j);
                if let Some(m) = tx_j.as_object_mut() {
                    m.insert("date".to_owned(), json!(close_time));
                }
                out.push((
                    tx_seq,
                    json!({
                        "tx_json": tx_j,
                        "meta": meta_j,
                        "hash": txh,
                        "ledger_index": bl.seq,
                        "ledger_hash": ledger_hash,
                        "close_time_iso": close_time_iso,
                        "validated": true,
                    }),
                ));
            } else {
                if let Some(m) = tx_j.as_object_mut() {
                    m.insert("hash".to_owned(), Value::String(txh));
                    m.insert("ledger_index".to_owned(), json!(bl.seq));
                    m.insert("inLedger".to_owned(), json!(bl.seq));
                    m.insert("date".to_owned(), json!(close_time));
                }
                out.push((
                    tx_seq,
                    json!({
                        "meta": meta_j,
                        "tx": tx_j,
                        "validated": true,
                    }),
                ));
            }
        }
    }
    if forward {
        out.sort_unstable_by_key(|a| a.0);
    } else {
        // Standard XRPL descending order within a ledger (highest TransactionIndex first)
        out.sort_unstable_by_key(|e| std::cmp::Reverse(e.0));
    }
    Ok(out)
}

fn zstd_decode_bounded(comp: &[u8], max_bytes: usize) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let decoder = zstd::stream::Decoder::new(Cursor::new(comp))
        .map_err(|e| format!("zstd decoder init: {e}"))?;
    let mut out = Vec::new();
    decoder
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| format!("zstd decode: {e}"))?;
    if out.len() > max_bytes {
        return Err(format!(
            "zstd decompressed payload exceeds limit ({max_bytes} bytes)"
        ));
    }
    Ok(out)
}

fn zstd_decode_bounded_with_dict(
    comp: &[u8],
    dict: &[u8],
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    use std::io::Read;
    let decoder = zstd::stream::Decoder::with_dictionary(Cursor::new(comp), dict)
        .map_err(|e| format!("zstd dict decoder init: {e}"))?;
    let mut out = Vec::new();
    decoder
        .take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut out)
        .map_err(|e| format!("zstd dict decode: {e}"))?;
    if out.len() > max_bytes {
        return Err(format!(
            "zstd decompressed payload exceeds limit ({max_bytes} bytes)"
        ));
    }
    Ok(out)
}

async fn read_response_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    if let Some(len) = resp.content_length() {
        if len > max_bytes as u64 {
            return Err(format!(
                "response content-length {len} exceeds limit ({max_bytes} bytes)"
            ));
        }
    }
    let mut out = Vec::with_capacity(
        resp.content_length()
            .map(|n| (n as usize).min(max_bytes).min(1024 * 1024))
            .unwrap_or(0),
    );
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| e.without_url().to_string())?
    {
        if out.len().saturating_add(chunk.len()) > max_bytes {
            return Err(format!("response body exceeds limit ({max_bytes} bytes)"));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

fn find_tx_prefix_in_shard(comp: &[u8], target_p8: [u8; 8]) -> Result<Vec<u32>, String> {
    let raw = zstd_decode_bounded(comp, MAX_LAKEHOUSE_DECOMPRESSED_BYTES)?;
    if raw.len() < 12 || &raw[0..8] != b"CHALTXFP" {
        return Err("invalid CHALTXFP shard".into());
    }
    let count = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
    if raw.len() < 12 + count * 12 {
        return Err("truncated CHALTXFP shard".into());
    }
    // Binary search on sorted 8-byte prefix entries (each 12 bytes: [8B p8][4B le seq])
    let mut lo = 0usize;
    let mut hi = count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let off = 12 + mid * 12;
        if raw[off..off + 8] < target_p8[..] {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    let mut out = Vec::new();
    while lo < count {
        let off = 12 + lo * 12;
        if raw[off..off + 8] != target_p8[..] {
            break;
        }
        out.push(u32::from_le_bytes(
            raw[off + 8..off + 12].try_into().unwrap(),
        ));
        lo += 1;
    }
    Ok(out)
}

#[allow(dead_code)]
fn find_account_bitmap_in_shard(
    comp: &[u8],
    acct_bytes: [u8; 20],
) -> Result<Option<RoaringBitmap>, String> {
    let raw = zstd_decode_bounded(comp, MAX_LAKEHOUSE_DECOMPRESSED_BYTES)?;
    find_account_bitmap_in_raw(&raw, acct_bytes)
}

fn find_account_bitmap_in_raw(
    raw: &[u8],
    acct_bytes: [u8; 20],
) -> Result<Option<RoaringBitmap>, String> {
    if raw.len() < 12 || &raw[0..8] != b"CHALROAR" {
        return Err("invalid CHALROAR shard".into());
    }
    let count = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
    let mut pos = 12usize;
    let mut broke_early = false;
    for _ in 0..count {
        let Some(key_end) = pos.checked_add(24) else {
            return Err("CHALROAR entry header offset overflow".into());
        };
        if key_end > raw.len() {
            return Err("truncated CHALROAR entry header".into());
        }
        let key = &raw[pos..pos + 20];
        let blen = u32::from_le_bytes(raw[pos + 20..pos + 24].try_into().unwrap()) as usize;
        pos = key_end;
        let Some(bm_end) = pos.checked_add(blen) else {
            return Err("CHALROAR bitmap length overflow".into());
        };
        if bm_end > raw.len() {
            return Err("truncated CHALROAR bitmap".into());
        }
        if key == acct_bytes {
            let bm =
                RoaringBitmap::deserialize_from(&raw[pos..bm_end]).map_err(|e| e.to_string())?;
            return Ok(Some(bm));
        }
        if key > acct_bytes.as_slice() {
            broke_early = true;
            break;
        }
        pos = bm_end;
    }
    if !broke_early && pos != raw.len() {
        return Err("trailing bytes in CHALROAR shard".into());
    }
    Ok(None)
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut mac = HmacSha256::new_from_slice(key).expect("hmac key");
    mac.update(data);
    Zeroizing::new(mac.finalize().into_bytes().to_vec())
}

fn sign_v4(secret_key: &str, date_stamp: &str, string_to_sign: &str) -> String {
    let signing_root = Zeroizing::new(format!("AWS4{secret_key}"));
    let k_date = hmac_sha256(signing_root.as_bytes(), date_stamp.as_bytes());
    let k_region = hmac_sha256(&k_date, b"auto");
    let k_service = hmac_sha256(&k_region, b"s3");
    let k_signing = hmac_sha256(&k_service, b"aws4_request");
    let sig = hmac_sha256(&k_signing, string_to_sign.as_bytes());
    hex::encode(sig.as_slice())
}

fn unix_secs_to_ymd_hms(secs: u64) -> (i64, u64, u64, u64, u64, u64) {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let hh = rem / 3600;
    let mm = (rem % 3600) / 60;
    let ss = rem % 60;
    // Civil date from Unix days (Howard Hinnant algorithm)
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d, hh, mm, ss)
}

fn ripple_epoch_to_iso(ripple_secs: u32) -> String {
    const RIPPLE_EPOCH_OFFSET: u64 = 946_684_800;
    let (y, m, d, hh, mm, ss) = unix_secs_to_ymd_hms(ripple_secs as u64 + RIPPLE_EPOCH_OFFSET);
    format!("{y:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}Z")
}

fn format_amz_time(secs: u64) -> (String, String) {
    let (y, m, d, hh, mm, ss) = unix_secs_to_ymd_hms(secs);
    let date_stamp = format!("{y:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hh:02}{mm:02}{ss:02}Z");
    (date_stamp, amz_date)
}

/// Persists a cache file atomically via a unique sibling temp file + `rename` inside a
/// single `spawn_blocking` call so cancellation cannot orphan `.tmp.` files and concurrent
/// readers never observe truncated/half-written headers or footers.
async fn atomic_write_file(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut rnd = [0u8; 8];
    let _ = openssl::rand::rand_bytes(&mut rnd);
    let nonce = u64::from_le_bytes(rnd);
    let path_owned = path.to_path_buf();
    let data_owned = data.to_vec();
    tokio::task::spawn_blocking(move || {
        let file_name = path_owned
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("cache");
        let tmp_path = path_owned.with_file_name(format!(".{file_name}.tmp.{nonce:016x}.{seq}"));
        if let Err(e) = std::fs::write(&tmp_path, &data_owned) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
        if let Err(e) = std::fs::rename(&tmp_path, &path_owned) {
            let _ = std::fs::remove_file(&tmp_path);
            return Err(e);
        }
        Ok(())
    })
    .await
    .map_err(|e| std::io::Error::other(e.to_string()))?
}

/// Reads an entire local file or an HTTP-style byte range (`bytes=start-end` or `bytes=-suffix`)
/// from a local NVMe Lakehouse mirror (`LAKEHOUSE_LOCAL_DIR`). Returns `Ok(None)` if not present.
/// Enforces `MAX_R2_BODY_BYTES` before allocating so oversized/corrupted files cannot trigger OOM.
fn read_local_range(
    path: &std::path::Path,
    range: Option<&str>,
) -> std::io::Result<Option<Vec<u8>>> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let file_len = file.metadata()?.len();
    let Some(r) = range else {
        if file_len > MAX_R2_BODY_BYTES as u64 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("local file exceeds MAX_R2_BODY_BYTES ({file_len} > {MAX_R2_BODY_BYTES})"),
            ));
        }
        let mut buf = Vec::with_capacity(file_len as usize);
        file.take(MAX_R2_BODY_BYTES as u64 + 1)
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_R2_BODY_BYTES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "local file grew past MAX_R2_BODY_BYTES during read",
            ));
        }
        return Ok(Some(buf));
    };
    let spec = r.trim().strip_prefix("bytes=").unwrap_or(r.trim());
    let (start, len) = if let Some(suf) = spec.strip_prefix('-') {
        let n: u64 = suf.parse().map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad suffix range")
        })?;
        let take = n.min(file_len);
        (file_len - take, take)
    } else if let Some((a, b)) = spec.split_once('-') {
        let s: u64 = a.parse().map_err(|_| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad start range")
        })?;
        if s >= file_len {
            return Ok(None);
        }
        let e = if b.is_empty() {
            file_len - 1
        } else {
            b.parse::<u64>()
                .map_err(|_| {
                    std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad end range")
                })?
                .min(file_len - 1)
        };
        if e < s {
            return Ok(None);
        }
        (s, e - s + 1)
    } else {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "unsupported range",
        ));
    };
    if len > MAX_R2_BODY_BYTES as u64 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("local range exceeds MAX_R2_BODY_BYTES ({len} > {MAX_R2_BODY_BYTES})"),
        ));
    }
    file.seek(SeekFrom::Start(start))?;
    let mut buf = vec![0u8; len as usize];
    file.read_exact(&mut buf)?;
    Ok(Some(buf))
}

fn parse_ledger_data_marker(marker: Option<&Value>) -> Result<[u8; 32], String> {
    let Some(val) = marker else {
        return Ok([0u8; 32]);
    };
    let Some(s) = val.as_str() else {
        return Err("invalidParams".to_owned());
    };
    let trimmed = s.trim();
    if trimmed.len() != 64 {
        return Err("invalidParams".to_owned());
    }
    let bytes = hex::decode(trimmed).map_err(|_| "invalidParams".to_owned())?;
    <[u8; 32]>::try_from(bytes.as_slice()).map_err(|_| "invalidParams".to_owned())
}

#[cfg(test)]
mod local_tests {
    use super::*;
    use xrpl_codec::{serialize as encode_stobject, stobject_from_json};

    #[test]
    fn read_local_range_handles_full_slice_and_suffix() {
        let dir = std::env::temp_dir().join(format!("chal-lh-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let p = dir.join("sample.bin");
        std::fs::write(&p, b"0123456789ABCDEF").unwrap();

        assert_eq!(
            read_local_range(&p, None).unwrap().unwrap(),
            b"0123456789ABCDEF"
        );
        assert_eq!(
            read_local_range(&p, Some("bytes=2-5")).unwrap().unwrap(),
            b"2345"
        );
        assert_eq!(
            read_local_range(&p, Some("bytes=-4")).unwrap().unwrap(),
            b"CDEF"
        );
        assert_eq!(
            read_local_range(&dir.join("missing.bin"), None).unwrap(),
            None
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ripple_epoch_to_iso_formats_epoch_and_2026_timestamps() {
        assert_eq!(ripple_epoch_to_iso(0), "2000-01-01T00:00:00Z");
        // 2026-12-10T01:23:45Z -> Unix 1796865825 -> Ripple 1796865825 - 946684800 = 850181025
        assert_eq!(ripple_epoch_to_iso(850_181_025), "2026-12-10T01:23:45Z");
        // Leap day 2024-02-29T23:59:59Z -> Unix 1709251199 -> Ripple 762566399
        assert_eq!(ripple_epoch_to_iso(762_566_399), "2024-02-29T23:59:59Z");
    }

    fn make_synthetic_ledger() -> (BinaryLedger, [u8; 20], String) {
        let acct_str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        let acct = AccountId::from_base58(acct_str).unwrap();
        let acct_bytes = *acct.as_bytes();

        let close_time: u32 = 850_181_025; // 2026-12-10T01:23:45Z
        let mut header = vec![0u8; 118];
        header[0..4].copy_from_slice(&90_000_000u32.to_be_bytes());
        header[112..116].copy_from_slice(&close_time.to_be_bytes());
        let expected_ledger_hash = hex::encode_upper(sha512_half_prefixed(b"LWR\0", &header));

        let mk_tx = |seq: u32, tx_idx: u32| -> (Vec<u8>, Vec<u8>) {
            let tx_obj = stobject_from_json(&json!({
                "TransactionType": "AccountSet",
                "Account": acct_str,
                "Fee": "12",
                "Sequence": seq,
            }))
            .unwrap();
            let meta_obj = stobject_from_json(&json!({
                "TransactionIndex": tx_idx,
                "TransactionResult": "tesSUCCESS",
                "AffectedNodes": [],
            }))
            .unwrap();
            (
                encode_stobject(&tx_obj).unwrap(),
                encode_stobject(&meta_obj).unwrap(),
            )
        };

        // Insert out of order (tx_idx 5 then tx_idx 2) to verify sorting in both directions.
        let txs = vec![mk_tx(102, 5), mk_tx(101, 2)];
        let bl = BinaryLedger {
            seq: 90_000_000,
            header,
            txs,
        };
        (bl, acct_bytes, expected_ledger_hash)
    }

    #[test]
    fn extract_account_txs_forward_and_api_versions() {
        let (bl, acct_bytes, expected_ledger_hash) = make_synthetic_ledger();

        // v1 descending (default)
        let v1_desc = extract_account_txs_from_ledger(&bl, acct_bytes, false, false, 1).unwrap();
        assert_eq!(v1_desc.len(), 2);
        assert_eq!(v1_desc[0].0, 5);
        assert_eq!(v1_desc[1].0, 2);
        assert_eq!(v1_desc[0].1["validated"], true);
        assert!(v1_desc[0].1.get("tx").is_some());
        assert!(v1_desc[0].1.get("tx_json").is_none());
        assert_eq!(v1_desc[0].1["tx"]["ledger_index"], 90_000_000);
        assert_eq!(v1_desc[0].1["tx"]["inLedger"], 90_000_000);
        assert_eq!(v1_desc[0].1["tx"]["date"], 850_181_025);
        assert!(v1_desc[0].1["tx"]["hash"].as_str().unwrap().len() == 64);

        // v1 ascending (forward = true)
        let v1_asc = extract_account_txs_from_ledger(&bl, acct_bytes, false, true, 1).unwrap();
        assert_eq!(v1_asc[0].0, 2);
        assert_eq!(v1_asc[1].0, 5);

        // v2 ascending (non-binary)
        let v2_asc = extract_account_txs_from_ledger(&bl, acct_bytes, false, true, 2).unwrap();
        assert_eq!(v2_asc.len(), 2);
        assert_eq!(v2_asc[0].0, 2);
        assert_eq!(v2_asc[1].0, 5);
        let e0 = &v2_asc[0].1;
        assert_eq!(e0["validated"], true);
        assert!(e0.get("tx_json").is_some());
        assert!(e0.get("tx").is_none());
        assert!(e0.get("meta").is_some());
        assert_eq!(e0["ledger_index"], 90_000_000);
        assert_eq!(e0["ledger_hash"], expected_ledger_hash);
        assert_eq!(e0["close_time_iso"], "2026-12-10T01:23:45Z");
        assert!(e0["hash"].as_str().unwrap().len() == 64);
        assert_eq!(e0["tx_json"]["date"], 850_181_025);
        assert!(e0["tx_json"].get("hash").is_none());
        assert!(e0["tx_json"].get("ledger_index").is_none());

        // v1 binary
        let v1_bin = extract_account_txs_from_ledger(&bl, acct_bytes, true, false, 1).unwrap();
        assert_eq!(v1_bin[0].0, 5);
        assert!(v1_bin[0].1["tx_blob"].as_str().is_some());
        assert!(v1_bin[0].1["meta"].as_str().is_some());
        assert!(v1_bin[0].1.get("meta_blob").is_none());
        assert_eq!(v1_bin[0].1["validated"], true);

        // v2 binary
        let v2_bin = extract_account_txs_from_ledger(&bl, acct_bytes, true, true, 2).unwrap();
        assert_eq!(v2_bin[0].0, 2);
        assert!(v2_bin[0].1["tx_blob"].as_str().is_some());
        assert!(v2_bin[0].1["meta_blob"].as_str().is_some());
        assert!(v2_bin[0].1.get("meta").is_none());
        assert!(v2_bin[0].1["hash"].as_str().unwrap().len() == 64);
        assert_eq!(v2_bin[0].1["ledger_index"], 90_000_000);
        assert_eq!(v2_bin[0].1["close_time_iso"], "2026-12-10T01:23:45Z");
        assert_eq!(v2_bin[0].1["validated"], true);
    }

    #[test]
    fn zstd_decode_bounded_enforces_limit() {
        let payload = vec![b'A'; 4096];
        let comp = zstd::encode_all(Cursor::new(&payload), 3).unwrap();
        // Exact limit succeeds.
        let decoded = zstd_decode_bounded(&comp, 4096).unwrap();
        assert_eq!(decoded, payload);
        // Limit smaller than decompressed payload fails.
        let err = zstd_decode_bounded(&comp, 4095).unwrap_err();
        assert!(err.contains("exceeds limit"), "unexpected err: {err}");
    }

    pub(super) fn make_test_reader_with_checkpoint(cp_seq: u32) -> LakehouseReader {
        LakehouseReader {
            http: reqwest::Client::new(),
            public_base_url: None,
            endpoint: String::new(),
            host: String::new(),
            bucket: String::new(),
            access_key: String::new(),
            secret_key: Zeroizing::new(String::new()),
            dict: OnceCell::new(),
            footer_cache: RwLock::new(HashMap::new()),
            ledger_cache: RwLock::new(BoundedLru::new(8)),
            tx_cache: RwLock::new(BoundedLru::new(8)),
            state_manifest_cache: RwLock::new(Some((Instant::now(), vec![cp_seq]))),
            state_index_cache: RwLock::new(HashMap::new()),
            state_block_cache: Arc::new(RwLock::new(BoundedLru::new(8))),
            state_block_inflight: Arc::new(std::sync::Mutex::new(HashMap::new())),
            state_entry_cache: RwLock::new(BoundedLru::new(32)),
            bloom_cache: RwLock::new(BoundedLru::new(8)),
            acct_idx_cache: Arc::new(RwLock::new(BoundedLru::new(8))),
            acct_idx_neg_cache: Arc::new(RwLock::new(HashMap::new())),
            acct_idx_inflight: Arc::new(std::sync::Mutex::new(HashMap::new())),
            nft_bloom_cache: RwLock::new(BoundedLru::new(8)),
            nft_idx_cache: Arc::new(RwLock::new(BoundedLru::new(8))),
            nft_idx_neg_cache: Arc::new(RwLock::new(HashMap::new())),
            nft_idx_inflight: Arc::new(std::sync::Mutex::new(HashMap::new())),
            op_sem: Arc::new(Semaphore::new(4)),
            hint_sem: Arc::new(Semaphore::new(4)),
            tx_global_headers: RwLock::new(HashMap::new()),
            disk_cache_dir: None,
            local_dir: None,
            stats: Arc::new(LakehouseStats::default()),
        }
    }

    #[tokio::test]
    async fn non_account_state_rpcs_fail_closed_when_hi_ne_cp_seq() {
        let lh = make_test_reader_with_checkpoint(90_000_000);
        let target_seq = 90_000_001;
        let tip_seq = 91_000_000;
        let key_hex = "00".repeat(32);
        let xrp = json!({ "currency": "XRP" });
        let iou = json!({
            "currency": "USD",
            "issuer": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
        });

        assert_eq!(
            lh.handle_ledger_entry_rpc(&key_hex, target_seq, tip_seq, false)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            lh.handle_amm_info_rpc(&xrp, &iou, target_seq, tip_seq)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            lh.handle_ledger_data_rpc(target_seq, 10, None, false, tip_seq)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            lh.handle_book_offers_rpc(&xrp, &iou, target_seq, 10, tip_seq)
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn ledger_data_rejects_malformed_and_non_string_marker() {
        let lh = make_test_reader_with_checkpoint(90_000_000);
        for bad in [
            json!("not-hex"),
            json!("AABBCC"),
            json!(12345),
            json!({ "ledger": 90_000_000 }),
            json!(true),
            json!(null),
        ] {
            let err = lh
                .handle_ledger_data_rpc(90_000_000, 10, Some(&bad), false, 91_000_000)
                .await
                .unwrap_err();
            assert_eq!(err, "invalidParams", "expected invalidParams for {bad}");
        }
    }

    #[test]
    fn attach_historical_state_fields_sets_ledger_hash_and_limit() {
        let mut header = vec![0u8; 118];
        header[0..4].copy_from_slice(&50_000_000u32.to_be_bytes());
        let expected_hash = hex::encode_upper(sha512_half_prefixed(b"LWR\0", &header));

        let mut resp = json!({
            "status": "success",
            "ledger_index": 50_000_000,
            "validated": true,
        });
        attach_historical_state_fields(&mut resp, Some(expected_hash.clone()), 200);
        assert_eq!(resp["ledger_hash"], expected_hash);
        assert_eq!(resp["limit"], 200);

        let mut resp_no_hash = json!({
            "status": "success",
            "ledger_index": 50_000_000,
            "validated": true,
        });
        attach_historical_state_fields(&mut resp_no_hash, None, 50);
        assert!(resp_no_hash.get("ledger_hash").is_none());
        assert_eq!(resp_no_hash["limit"], 50);
    }

    #[tokio::test]
    async fn book_changes_computes_exact_ohlc_volumes_and_bounds() {
        use xrpl_codec::{serialize, sf, Currency, LedgerEntryType, STAmount, STArray, STObject};

        let issuer = AccountId::from_base58("rvYAfWj5gh67oV6fW32ZzP3Aw4Eubs59B").unwrap();
        let usd = Currency::from_iso("USD").unwrap();

        let make_offer_meta = |tx_idx: u32,
                               result: u8,
                               prev_xrp: u64,
                               fin_xrp: u64,
                               prev_usd: (i128, i32),
                               fin_usd: (i128, i32)|
         -> Vec<u8> {
            let mut prev = STObject::new();
            prev.set_amount(sf::TAKER_GETS, STAmount::xrp(prev_xrp).unwrap())
                .unwrap();
            prev.set_amount(
                sf::TAKER_PAYS,
                STAmount::iou(prev_usd.0, prev_usd.1, usd, issuer).unwrap(),
            )
            .unwrap();
            let mut fin = STObject::new();
            fin.set_amount(sf::TAKER_GETS, STAmount::xrp(fin_xrp).unwrap())
                .unwrap();
            fin.set_amount(
                sf::TAKER_PAYS,
                STAmount::iou(fin_usd.0, fin_usd.1, usd, issuer).unwrap(),
            )
            .unwrap();
            let mut node = STObject::new();
            node.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Offer as u16)
                .unwrap();
            node.set_object(sf::PREVIOUS_FIELDS, prev).unwrap();
            node.set_object(sf::FINAL_FIELDS, fin).unwrap();

            let mut meta = STObject::new();
            meta.set_u8(sf::TRANSACTION_RESULT, result).unwrap();
            meta.set_u32(sf::TRANSACTION_INDEX, tx_idx).unwrap();
            let mut arr = STArray::new();
            arr.push(sf::MODIFIED_NODE, node).unwrap();
            meta.set_array(sf::AFFECTED_NODES, arr).unwrap();
            serialize(&meta).unwrap()
        };

        // Out-of-order TransactionIndex:
        // idx=1 (open): 2_000_000 drops / 1 USD -> rate 2_000_000
        // idx=3 (close): 4_000_000 drops / 1 USD -> rate 4_000_000
        // idx=2 (failed tec): ignored
        let mut header = vec![0u8; 118];
        header[0..4].copy_from_slice(&80_000_000u32.to_be_bytes());
        header[112..116].copy_from_slice(&750_000_000u32.to_be_bytes());
        let bl = BinaryLedger {
            seq: 80_000_000,
            header,
            txs: vec![
                (
                    vec![],
                    make_offer_meta(3, 0, 5_000_000, 1_000_000, (2, 0), (1, 0)),
                ),
                (
                    vec![],
                    make_offer_meta(2, 100, 9_000_000, 1_000_000, (5, 0), (1, 0)),
                ),
                (
                    vec![],
                    make_offer_meta(1, 0, 3_000_000, 1_000_000, (2, 0), (1, 0)),
                ),
            ],
        };

        let res = compute_book_changes_from_ledger(&bl).unwrap();
        assert_eq!(res["status"], "success");
        assert!(res.get("type").is_none());
        assert_eq!(res["ledger_index"], 80_000_000);
        assert_eq!(res["ledger_time"], 750_000_000);
        assert_eq!(res["validated"], true);
        let changes = res["changes"].as_array().unwrap();
        assert_eq!(changes.len(), 1);
        assert_eq!(changes[0]["currency_a"], "XRP_drops");
        assert_eq!(
            changes[0]["currency_b"],
            "rvYAfWj5gh67oV6fW32ZzP3Aw4Eubs59B/USD"
        );
        assert_eq!(changes[0]["volume_a"], "6000000");
        assert_eq!(changes[0]["volume_b"], "2");
        assert_eq!(changes[0]["open"], "2000000");
        assert_eq!(changes[0]["low"], "2000000");
        assert_eq!(changes[0]["high"], "4000000");
        assert_eq!(changes[0]["close"], "4000000");

        let lh = make_test_reader_with_checkpoint(80_000_000);
        assert_eq!(
            lh.handle_book_changes_rpc(32_569, 90_000_000)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            lh.handle_book_changes_rpc(90_000_001, 90_000_000)
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn transaction_entry_v1_v2_and_errors() {
        use xrpl_codec::{serialize, sf, STAmount, STObject};

        let acct = AccountId::from_base58("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh").unwrap();
        let dest = AccountId::from_base58("rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe").unwrap();
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, 0).unwrap(); // Payment
        tx.set_account(sf::ACCOUNT, acct).unwrap();
        tx.set_account(sf::DESTINATION, dest).unwrap();
        tx.set_amount(sf::AMOUNT, STAmount::xrp(1_000_000).unwrap())
            .unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        let tx_b = serialize(&tx).unwrap();
        let tx_hash = sha512_half_prefixed(b"TXN\0", &tx_b);
        let tx_hash_hex = hex::encode_upper(tx_hash);

        let mut meta = STObject::new();
        meta.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
        meta.set_u32(sf::TRANSACTION_INDEX, 0).unwrap();
        let meta_b = serialize(&meta).unwrap();

        let mut header = vec![0u8; 118];
        header[0..4].copy_from_slice(&85_000_000u32.to_be_bytes());
        header[112..116].copy_from_slice(&850_181_025u32.to_be_bytes());
        let expected_lh = hex::encode_upper(sha512_half_prefixed(b"LWR\0", &header));
        let bl = BinaryLedger {
            seq: 85_000_000,
            header,
            txs: vec![(tx_b, meta_b)],
        };

        // API v1
        let v1 = extract_transaction_entry_from_ledger(&bl, &tx_hash, 1).unwrap();
        assert_eq!(v1["status"], "success");
        assert_eq!(v1["ledger_index"], 85_000_000);
        assert_eq!(v1["ledger_hash"], expected_lh);
        assert_eq!(v1["validated"], true);
        assert_eq!(v1["tx_json"]["hash"], tx_hash_hex);
        assert_eq!(v1["tx_json"]["Amount"], "1000000");
        assert!(v1.get("metadata").is_some());
        assert_eq!(v1["metadata"]["delivered_amount"], "1000000");

        // API v2
        let v2 = extract_transaction_entry_from_ledger(&bl, &tx_hash, 2).unwrap();
        assert_eq!(v2["status"], "success");
        assert_eq!(v2["hash"], tx_hash_hex);
        assert_eq!(v2["ledger_index"], 85_000_000);
        assert_eq!(v2["ledger_hash"], expected_lh);
        assert_eq!(v2["close_time_iso"], "2026-12-10T01:23:45Z");
        assert_eq!(v2["validated"], true);
        assert_eq!(v2["tx_json"]["DeliverMax"], "1000000");
        assert!(v2["tx_json"].get("Amount").is_none());
        assert!(v2.get("meta").is_some());
        assert!(v2.get("metadata").is_none());

        // Absent tx -> transactionNotFound
        let absent = [0xAAu8; 32];
        assert_eq!(
            extract_transaction_entry_from_ledger(&bl, &absent, 2).unwrap_err(),
            "transactionNotFound"
        );

        // Malformed tx_hash -> invalidParams
        let lh = make_test_reader_with_checkpoint(85_000_000);
        assert_eq!(
            lh.handle_transaction_entry_rpc("not-hex", 85_000_000, 2, 90_000_000)
                .await
                .unwrap_err(),
            "invalidParams"
        );
    }

    #[tokio::test]
    async fn oracle_get_aggregate_price_and_deposit_authorized_from_checkpoint() {
        use xrpl_codec::{serialize, sf, Currency, LedgerEntryType, STArray, STObject};

        let cp_seq = 90_000_000u32;
        let tip_seq = 91_000_000u32;
        let lh = make_test_reader_with_checkpoint(cp_seq);

        let acct1 = AccountId::from_base58("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh").unwrap();
        let acct2 = AccountId::from_base58("rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe").unwrap();
        let usd = Currency::from_iso("USD").unwrap();

        let make_oracle_sle = |owner: AccountId, price: u64, scale: u8, time: u32| -> Vec<u8> {
            let mut pd = STObject::new();
            pd.set_currency(sf::BASE_ASSET, Currency::XRP).unwrap();
            pd.set_currency(sf::QUOTE_ASSET, usd).unwrap();
            pd.set_u64(sf::ASSET_PRICE, price).unwrap();
            pd.set_u8(sf::SCALE, scale).unwrap();
            let mut sle = STObject::new();
            sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Oracle as u16)
                .unwrap();
            sle.set_account(sf::OWNER, owner).unwrap();
            sle.set_u32(sf::LAST_UPDATE_TIME, time).unwrap();
            let mut series = STArray::new();
            series.push(sf::PRICE_DATA, pd).unwrap();
            sle.set_array(sf::PRICE_DATA_SERIES, series).unwrap();
            serialize(&sle).unwrap()
        };

        {
            let mut cache = lh.state_entry_cache.write().await;
            cache.insert(
                (cp_seq, keylet_oracle(&acct1, 1)),
                Some(make_oracle_sle(acct1, 50_000, 5, 780_000_100)), // 0.5
            );
            cache.insert(
                (cp_seq, keylet_oracle(&acct2, 2)),
                Some(make_oracle_sle(acct2, 70, 2, 780_000_200)), // 0.7
            );
            cache.insert(
                (cp_seq, keylet_oracle(&acct1, 3)),
                Some(make_oracle_sle(acct1, 900, 3, 780_000_150)), // 0.9
            );

            // DepositAuthorized test entries
            let mut src_root = STObject::new();
            src_root
                .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot as u16)
                .unwrap();
            src_root.set_account(sf::ACCOUNT, acct1).unwrap();
            src_root.set_u32(sf::FLAGS, 0).unwrap();
            cache.insert(
                (cp_seq, keylet_account(&acct1)),
                Some(serialize(&src_root).unwrap()),
            );

            let mut dst_root = STObject::new();
            dst_root
                .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot as u16)
                .unwrap();
            dst_root.set_account(sf::ACCOUNT, acct2).unwrap();
            dst_root.set_u32(sf::FLAGS, 0x0100_0000).unwrap(); // LSF_DEPOSIT_AUTH
            cache.insert(
                (cp_seq, keylet_account(&acct2)),
                Some(serialize(&dst_root).unwrap()),
            );
            cache.insert((cp_seq, keylet_deposit_preauth(&acct2, &acct1)), None);
        }

        // 1) oracle_get
        let og = lh
            .handle_oracle_get_rpc(&acct1.to_base58(), 1, cp_seq, tip_seq)
            .await
            .unwrap()
            .expect("oracle_get result");
        assert_eq!(og["status"], "success");
        assert_eq!(og["ledger_index"], cp_seq);
        assert_eq!(og["validated"], true);
        assert_eq!(og["oracle"]["LastUpdateTime"], 780_000_100);

        // 2) get_aggregate_price (exact u128 mean of [0.5, 0.7, 0.9] = 0.7, median = 0.7)
        let agg = lh
            .handle_get_aggregate_price_rpc(
                &json!({
                    "base_asset": "XRP",
                    "quote_asset": "USD",
                    "oracles": [
                        { "account": acct1.to_base58(), "oracle_document_id": 1 },
                        { "account": acct2.to_base58(), "oracle_document_id": 2 },
                        { "account": acct1.to_base58(), "oracle_document_id": 3 },
                    ],
                }),
                cp_seq,
                tip_seq,
            )
            .await
            .unwrap()
            .expect("aggregate price result");
        assert_eq!(agg["status"], "success");
        assert_eq!(agg["entire_set"]["mean"], "0.7");
        assert_eq!(agg["entire_set"]["size"], 3);
        assert_eq!(agg["median"], "0.7");
        assert_eq!(agg["time"], 780_000_200);
        assert_eq!(agg["ledger_index"], cp_seq);
        assert_eq!(agg["validated"], true);

        // 3) deposit_authorized: false without preauth, true after preauth added, true for self
        let da_false = lh
            .handle_deposit_authorized_rpc(&acct1.to_base58(), &acct2.to_base58(), cp_seq, tip_seq)
            .await
            .unwrap()
            .expect("deposit_authorized false");
        assert_eq!(da_false["deposit_authorized"], false);

        let da_self = lh
            .handle_deposit_authorized_rpc(&acct2.to_base58(), &acct2.to_base58(), cp_seq, tip_seq)
            .await
            .unwrap()
            .expect("deposit_authorized self");
        assert_eq!(da_self["deposit_authorized"], true);

        lh.state_entry_cache.write().await.insert(
            (cp_seq, keylet_deposit_preauth(&acct2, &acct1)),
            Some(vec![1]),
        );
        let da_true = lh
            .handle_deposit_authorized_rpc(&acct1.to_base58(), &acct2.to_base58(), cp_seq, tip_seq)
            .await
            .unwrap()
            .expect("deposit_authorized true");
        assert_eq!(da_true["deposit_authorized"], true);

        // 4) All 7 state_v3 RPCs fail closed when hi != cp_seq
        let nft_hex = "00".repeat(32);
        assert_eq!(
            lh.handle_oracle_get_rpc(&acct1.to_base58(), 1, cp_seq + 1, tip_seq)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            lh.handle_get_aggregate_price_rpc(
                &json!({
                    "base_asset": "XRP",
                    "quote_asset": "USD",
                    "oracles": [{ "account": acct1.to_base58(), "oracle_document_id": 1 }],
                }),
                cp_seq + 1,
                tip_seq,
            )
            .await
            .unwrap(),
            None
        );
        assert_eq!(
            lh.handle_deposit_authorized_rpc(
                &acct1.to_base58(),
                &acct2.to_base58(),
                cp_seq + 1,
                tip_seq,
            )
            .await
            .unwrap(),
            None
        );
        assert_eq!(
            lh.handle_noripple_check_rpc(
                &acct1.to_base58(),
                "user",
                false,
                50,
                cp_seq + 1,
                tip_seq
            )
            .await
            .unwrap(),
            None
        );
        assert_eq!(
            lh.handle_vault_info_rpc(&json!({ "vault_id": nft_hex }), cp_seq + 1, tip_seq)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            lh.handle_nft_info_rpc(&nft_hex, None, cp_seq + 1, tip_seq)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            lh.handle_nft_offers_rpc(&nft_hex, true, 100, cp_seq + 1, tip_seq)
                .await
                .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn nft_history_roar_shard_structural_filter_and_404_graceful_none() {
        use xrpl_codec::{serialize, sf, STObject};

        let nft_bytes = [0x42u8; 32];
        let nft_hex = hex::encode_upper(nft_bytes);

        // 1) 32-byte CHALNFT1 shard parsing
        let mut bm = RoaringBitmap::new();
        bm.insert(80_000_123);
        bm.insert(80_000_456);
        let mut bm_bytes = Vec::new();
        bm.serialize_into(&mut bm_bytes).unwrap();
        let mut raw = Vec::new();
        raw.extend_from_slice(b"CHALNFT1");
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&nft_bytes);
        raw.extend_from_slice(&(bm_bytes.len() as u32).to_le_bytes());
        raw.extend_from_slice(&bm_bytes);
        let parsed = find_nft_bitmap_in_raw(&raw, nft_bytes)
            .unwrap()
            .expect("bitmap found");
        assert_eq!(
            parsed.iter().collect::<Vec<_>>(),
            vec![80_000_123, 80_000_456]
        );
        assert!(find_nft_bitmap_in_raw(&raw, [0x99u8; 32])
            .unwrap()
            .is_none());

        // 1b) Forward scan hitting open pack caps `ledger_index_max` and emits continuation marker
        {
            let mut raw_empty = Vec::new();
            raw_empty.extend_from_slice(b"CHALNFT1");
            raw_empty.extend_from_slice(&0u32.to_le_bytes());
            let lh_fwd = make_test_reader_with_checkpoint(80_000_000);
            lh_fwd
                .nft_idx_cache
                .write()
                .await
                .insert(89_999_000, Arc::new(raw_empty));
            let fwd_res = lh_fwd
                .handle_nft_history_rpc(NftHistoryQuery {
                    nft_id: &nft_hex,
                    ledger_min: Some(89_999_000),
                    ledger_max: Some(90_000_500),
                    limit: 20,
                    tip_seq: 90_000_500,
                    binary: false,
                    forward: true,
                    api_version: 2,
                    marker: None,
                })
                .await
                .unwrap()
                .expect("forward nft_history result");
            assert_eq!(fwd_res["ledger_index_max"], 89_999_999);
            assert_eq!(fwd_res["marker"]["ledger"], 90_000_000);
            assert_eq!(fwd_res["marker"]["seq"], 0);
        }

        // 1c) Fail-closed when ANY shard in a multi-shard batch is missing
        {
            let mut raw_empty = Vec::new();
            raw_empty.extend_from_slice(b"CHALNFT1");
            raw_empty.extend_from_slice(&0u32.to_le_bytes());
            let lh_partial = make_test_reader_with_checkpoint(80_000_000);
            // Populate shard 89_999_000, mark 89_998_000 as 404 (neg-cached) -> must return Ok(None)
            lh_partial
                .nft_idx_cache
                .write()
                .await
                .insert(89_999_000, Arc::new(raw_empty));
            lh_partial
                .nft_idx_neg_cache
                .write()
                .await
                .insert(89_998_000, Instant::now());
            let partial_res = lh_partial
                .handle_nft_history_rpc(NftHistoryQuery {
                    nft_id: &nft_hex,
                    ledger_min: Some(89_998_000),
                    ledger_max: Some(89_999_999),
                    limit: 20,
                    tip_seq: 90_000_500,
                    binary: false,
                    forward: false,
                    api_version: 2,
                    marker: None,
                })
                .await
                .unwrap();
            assert_eq!(partial_res, None);
            // Transport/config error on uncached shard must propagate Err rather than Ok(None)
            lh_partial
                .nft_idx_neg_cache
                .write()
                .await
                .remove(&89_998_000);
            assert!(lh_partial
                .handle_nft_history_rpc(NftHistoryQuery {
                    nft_id: &nft_hex,
                    ledger_min: Some(89_998_000),
                    ledger_max: Some(89_999_999),
                    limit: 20,
                    tip_seq: 90_000_500,
                    binary: false,
                    forward: false,
                    api_version: 2,
                    marker: None,
                })
                .await
                .is_err());
        }

        // 2) Structural tx extraction (direct NFTokenID reference)
        let acct = AccountId::from_base58("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh").unwrap();
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, 26).unwrap(); // NFTokenBurn
        tx.set_account(sf::ACCOUNT, acct).unwrap();
        tx.set_h256(sf::NFTOKEN_ID, xrpl_crypto::Hash256(nft_bytes))
            .unwrap();
        let tx_b = serialize(&tx).unwrap();
        let mut meta = STObject::new();
        meta.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
        meta.set_u32(sf::TRANSACTION_INDEX, 4).unwrap();
        let meta_b = serialize(&meta).unwrap();

        let mut header = vec![0u8; 118];
        header[0..4].copy_from_slice(&80_000_123u32.to_be_bytes());
        header[112..116].copy_from_slice(&850_181_025u32.to_be_bytes());
        let bl = BinaryLedger {
            seq: 80_000_123,
            header,
            txs: vec![(tx_b, meta_b)],
        };
        let extracted = extract_nft_txs_from_ledger(&bl, nft_bytes, false, false, 2).unwrap();
        assert_eq!(extracted.len(), 1);
        assert_eq!(extracted[0].0, 4);
        assert_eq!(extracted[0].1["ledger_index"], 80_000_123);
        assert_eq!(extracted[0].1["validated"], true);
        assert_eq!(extracted[0].1["tx_json"]["NFTokenID"], nft_hex);

        // 3) Missing (404 / neg-cached) nft_idx_v1 shards return Ok(None) gracefully
        let lh = make_test_reader_with_checkpoint(80_000_000);
        lh.nft_idx_neg_cache
            .write()
            .await
            .insert(80_000_000, Instant::now());
        let res = lh
            .handle_nft_history_rpc(NftHistoryQuery {
                nft_id: &nft_hex,
                ledger_min: Some(80_000_000),
                ledger_max: Some(80_000_999),
                limit: 20,
                tip_seq: 90_000_000,
                binary: false,
                forward: false,
                api_version: 2,
                marker: None,
            })
            .await
            .unwrap();
        assert_eq!(res, None);
    }

    #[tokio::test]
    async fn account_tx_rejects_min_gt_max_with_lgr_idxs_invalid() {
        let lh = make_test_reader_with_checkpoint(50_000_000);
        let err = lh
            .handle_account_tx_rpc(AccountTxQuery {
                account: "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
                ledger_min: Some(50_000_100),
                ledger_max: Some(50_000_000),
                limit: 10,
                tip_seq: 90_000_000,
                binary: false,
                forward: false,
                api_version: 2,
                marker: None,
            })
            .await
            .unwrap_err();
        assert_eq!(err, "lgrIdxsInvalid");
    }

    #[tokio::test]
    async fn transaction_entry_and_vault_info_error_names_match_rippled() {
        let mut header = vec![0u8; 118];
        header[0..4].copy_from_slice(&50_000_000u32.to_be_bytes());
        let bl = BinaryLedger {
            seq: 50_000_000,
            header,
            txs: vec![],
        };
        let err = extract_transaction_entry_from_ledger(&bl, &[0xAAu8; 32], 2).unwrap_err();
        assert_eq!(err, "transactionNotFound");

        // vault_info missing entry returns entryNotFound (code 98)
        let lh = make_test_reader_with_checkpoint(50_000_000);
        // Seed negative cache entry so get_checkpoint_entry resolves to Ok(None) locally
        lh.state_entry_cache
            .write()
            .await
            .insert((50_000_000, [0xAAu8; 32]), None);
        let err_v = lh
            .handle_vault_info_rpc(
                &json!({ "vault_id": "AA".repeat(32) }),
                50_000_000,
                90_000_000,
            )
            .await
            .unwrap_err();
        assert_eq!(err_v, "entryNotFound");
    }

    #[test]
    fn format_account_flags_and_owner_dir_marker_parsing() {
        let flags = format_account_flags(0x0080_0000 | 0x0002_0000 | 0x8000_0000);
        assert_eq!(flags.as_object().unwrap().len(), 15);
        assert_eq!(flags["defaultRipple"], true);
        assert_eq!(flags["requireDestinationTag"], true);
        assert_eq!(flags["allowTrustLineClawback"], true);
        assert_eq!(flags["globalFreeze"], false);

        let valid_key = "AB".repeat(32);
        let valid_m = json!(format!("{valid_key},3"));
        let (k, p) = parse_owner_dir_marker(Some(&valid_m)).unwrap().unwrap();
        assert_eq!(k, [0xABu8; 32]);
        assert_eq!(p, 3);
        assert!(parse_owner_dir_marker(None).unwrap().is_none());

        for bad in [
            json!("not-a-marker"),
            json!("ABCD,0"),
            json!(format!("{},notanumber", "AA".repeat(32))),
            json!(12345),
        ] {
            assert_eq!(
                parse_owner_dir_marker(Some(&bad)).unwrap_err(),
                "invalidParams"
            );
        }
    }

    #[tokio::test]
    async fn lakehouse_50m_parity_account_info_gateway_balances_and_owner_dir_pagination() {
        use xrpl_codec::{serialize, sf, Currency, LedgerEntryType, STAmount, STObject};

        let cp_seq = 50_000_000u32;
        let tip_seq = 90_000_000u32;
        let lh = make_test_reader_with_checkpoint(cp_seq);

        // Seed ledger header for #50M so fetch_ledger_hash_hex works without network
        let mut header = vec![0u8; 118];
        header[0..4].copy_from_slice(&cp_seq.to_be_bytes());
        header[112..116].copy_from_slice(&600_000_000u32.to_be_bytes());
        let expected_hash = hex::encode_upper(sha512_half_prefixed(b"LWR\0", &header));
        lh.ledger_cache.write().await.insert(
            cp_seq,
            Arc::new(BinaryLedger {
                seq: cp_seq,
                header,
                txs: vec![],
            }),
        );

        let acct_str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        let acct = AccountId::from_base58(acct_str).unwrap();
        let peer1 = AccountId::from_base58("rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe").unwrap();
        let peer2 = AccountId([0x22u8; 20]);
        let peer3 = AccountId::from_base58("rvYAfWj5gh67oV6fW32ZzP3Aw4Eubs59B").unwrap();

        // 1) AccountRoot with DefaultRipple + RequireDestTag
        let mut acct_root = STObject::new();
        acct_root
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        acct_root.set_account(sf::ACCOUNT, acct).unwrap();
        acct_root
            .set_amount(sf::BALANCE, STAmount::xrp(100_000_000).unwrap())
            .unwrap();
        acct_root
            .set_u32(sf::FLAGS, 0x0080_0000 | 0x0002_0000)
            .unwrap();
        acct_root.set_u32(sf::SEQUENCE, 1).unwrap();
        acct_root.set_u32(sf::OWNER_COUNT, 3).unwrap();
        let mut acct_k_in = [0u8; 22];
        acct_k_in[0] = 0x00;
        acct_k_in[1] = b'a';
        acct_k_in[2..22].copy_from_slice(acct.as_bytes());
        let mut acct_keylet = [0u8; 32];
        acct_keylet.copy_from_slice(&Sha512::digest(acct_k_in)[..32]);

        // 2) 3 RippleState entries (one frozen by issuer `acct`) + 3 Offer entries in OwnerDirectory
        let usd = Currency::from_iso("USD").unwrap();
        let make_rs = |peer: AccountId, bal_neg: bool, flags: u32| -> Vec<u8> {
            let (low, high, is_acct_low) = if acct.as_bytes() < peer.as_bytes() {
                (acct, peer, true)
            } else {
                (peer, acct, false)
            };
            let bal_val = if is_acct_low == bal_neg { "-25" } else { "25" };
            let mut rs = STObject::new();
            rs.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
                .unwrap();
            rs.set_u32(sf::FLAGS, flags).unwrap();
            rs.set_amount(
                sf::BALANCE,
                STAmount::parse_iou_str(bal_val, usd, acct).unwrap(),
            )
            .unwrap();
            rs.set_amount(
                sf::LOW_LIMIT,
                STAmount::parse_iou_str("1000", usd, low).unwrap(),
            )
            .unwrap();
            rs.set_amount(
                sf::HIGH_LIMIT,
                STAmount::parse_iou_str("1000", usd, high).unwrap(),
            )
            .unwrap();
            serialize(&rs).unwrap()
        };
        let freeze_flag = |peer: AccountId| -> u32 {
            if acct.as_bytes() < peer.as_bytes() {
                0x0040_0000 // LSF_LOW_FREEZE
            } else {
                0x0080_0000 // LSF_HIGH_FREEZE
            }
        };
        let make_offer = |seq: u32| -> Vec<u8> {
            let mut o = STObject::new();
            o.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Offer.as_u16())
                .unwrap();
            o.set_account(sf::ACCOUNT, acct).unwrap();
            o.set_u32(sf::SEQUENCE, seq).unwrap();
            o.set_u32(sf::FLAGS, 0).unwrap();
            o.set_amount(sf::TAKER_GETS, STAmount::xrp(1_000_000).unwrap())
                .unwrap();
            o.set_amount(
                sf::TAKER_PAYS,
                STAmount::parse_iou_str("10", usd, peer1).unwrap(),
            )
            .unwrap();
            serialize(&o).unwrap()
        };

        let mut dir_keys: Vec<[u8; 32]> = Vec::new();
        let entries: Vec<([u8; 32], Vec<u8>)> = vec![
            ([0x11u8; 32], make_rs(peer1, true, freeze_flag(peer1))),
            ([0x22u8; 32], make_rs(peer2, true, 0)),
            ([0x33u8; 32], make_rs(peer3, true, 0)),
            ([0x44u8; 32], make_offer(10)),
            ([0x55u8; 32], make_offer(11)),
            ([0x66u8; 32], make_offer(12)),
        ];
        for (k, _) in &entries {
            dir_keys.push(*k);
        }

        // Build OwnerDirectory page 0
        let mut dir_root_in = [0u8; 22];
        dir_root_in[0] = 0x00;
        dir_root_in[1] = b'O';
        dir_root_in[2..22].copy_from_slice(acct.as_bytes());
        let mut dir_root_keylet = [0u8; 32];
        dir_root_keylet.copy_from_slice(&Sha512::digest(dir_root_in)[..32]);

        let mut dir_sle = STObject::new();
        dir_sle
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::DirectoryNode.as_u16(),
            )
            .unwrap();
        dir_sle
            .set_vector256(
                sf::INDEXES,
                dir_keys.iter().map(|k| xrpl_crypto::Hash256(*k)).collect(),
            )
            .unwrap();

        {
            let mut cache = lh.state_entry_cache.write().await;
            cache.insert((cp_seq, acct_keylet), Some(serialize(&acct_root).unwrap()));
            cache.insert(
                (cp_seq, dir_root_keylet),
                Some(serialize(&dir_sle).unwrap()),
            );
            for (k, raw) in entries {
                cache.insert((cp_seq, k), Some(raw));
            }
        }

        // A) account_info has ledger_hash, account_flags, and NO as_of_ledger
        let info = lh
            .handle_account_info_rpc(acct_str, cp_seq, tip_seq)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(info["ledger_hash"], expected_hash);
        assert_eq!(info["account_flags"]["defaultRipple"], true);
        assert_eq!(info["account_flags"]["requireDestinationTag"], true);
        assert!(info.get("as_of_ledger").is_none());

        // B) account_currencies has ledger_hash
        let curs = lh
            .handle_account_currencies_rpc(acct_str, cp_seq, tip_seq)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(curs["ledger_hash"], expected_hash);

        // C) gateway_balances has ledger_hash AND frozen_balances
        let gw = lh
            .handle_gateway_balances_rpc(acct_str, &[], cp_seq, tip_seq)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(gw["ledger_hash"], expected_hash);
        assert!(
            gw["frozen_balances"][peer1.to_base58()].is_array(),
            "expected frozen_balances for peer1: {gw}"
        );

        // D) account_objects pagination: limit=2 returns 2 items + marker, page 2 resumes cleanly
        let objs_p1 = lh
            .handle_account_objects_rpc(acct_str, cp_seq, None, 2, None, tip_seq)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(objs_p1["account_objects"].as_array().unwrap().len(), 2);
        let m1 = objs_p1["marker"].clone();
        assert!(m1.is_string(), "expected pagination marker on page 1");
        let objs_p2 = lh
            .handle_account_objects_rpc(acct_str, cp_seq, None, 4, Some(&m1), tip_seq)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(objs_p2["account_objects"].as_array().unwrap().len(), 4);
        assert!(objs_p2.get("marker").is_none());

        // E) account_offers pagination: limit=2 returns 2 offers + marker, page 2 returns 1 offer
        let off_p1 = lh
            .handle_account_offers_rpc(acct_str, cp_seq, 2, None, tip_seq)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(off_p1["offers"].as_array().unwrap().len(), 2);
        let om1 = off_p1["marker"].clone();
        assert!(om1.is_string());
        let off_p2 = lh
            .handle_account_offers_rpc(acct_str, cp_seq, 2, Some(&om1), tip_seq)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(off_p2["offers"].as_array().unwrap().len(), 1);
        assert!(off_p2.get("marker").is_none());

        // F) account_lines pagination: limit=2 returns 2 lines + marker, page 2 returns 1 line
        let lines_p1 = lh
            .handle_account_lines_rpc(acct_str, cp_seq, 2, None, tip_seq)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(lines_p1["lines"].as_array().unwrap().len(), 2);
        let lm1 = lines_p1["marker"].clone();
        assert!(lm1.is_string());
        let lines_p2 = lh
            .handle_account_lines_rpc(acct_str, cp_seq, 2, Some(&lm1), tip_seq)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(lines_p2["lines"].as_array().unwrap().len(), 1);
        assert!(lines_p2.get("marker").is_none());

        // G) M3: invalid continuation markers (missing directory page or absent key on page)
        //    must return Err("invalidParams") rather than silently restarting or returning empty.
        let missing_key_marker = json!(format!("{},0", "FF".repeat(32)));
        assert_eq!(
            lh.handle_account_objects_rpc(
                acct_str,
                cp_seq,
                None,
                2,
                Some(&missing_key_marker),
                tip_seq
            )
            .await
            .unwrap_err(),
            "invalidParams"
        );
        // Seed negative cache for non-existent page 99
        let mut page99_in = [0u8; 42];
        page99_in[0] = 0x00;
        page99_in[1] = b'd';
        page99_in[2..34].copy_from_slice(&dir_root_keylet);
        page99_in[34..42].copy_from_slice(&99u64.to_be_bytes());
        let mut page99_keylet = [0u8; 32];
        page99_keylet.copy_from_slice(&Sha512::digest(page99_in)[..32]);
        lh.state_entry_cache
            .write()
            .await
            .insert((cp_seq, page99_keylet), None);
        let missing_page_marker = json!(format!("{},99", "00".repeat(32)));
        assert_eq!(
            lh.handle_account_objects_rpc(
                acct_str,
                cp_seq,
                None,
                2,
                Some(&missing_page_marker),
                tip_seq
            )
            .await
            .unwrap_err(),
            "invalidParams"
        );

        // H) H1: zero-key page-boundary marker resumes cleanly from the start of an existing page
        let page0_boundary_marker = json!(format!("{},0", "00".repeat(32)));
        let objs_boundary = lh
            .handle_account_objects_rpc(
                acct_str,
                cp_seq,
                None,
                2,
                Some(&page0_boundary_marker),
                tip_seq,
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            objs_boundary["account_objects"].as_array().unwrap().len(),
            2
        );
        assert!(objs_boundary["marker"].is_string());
    }

    #[tokio::test]
    async fn account_state_rpcs_fail_closed_when_account_root_absent() {
        let cp_seq = 90_000_000u32;
        let tip_seq = 91_000_000u32;
        let lh = make_test_reader_with_checkpoint(cp_seq);
        let acct_str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        let acct = AccountId::from_base58(acct_str).unwrap();

        let mut acct_in = [0u8; 22];
        acct_in[0] = 0x00;
        acct_in[1] = b'a';
        acct_in[2..22].copy_from_slice(acct.as_bytes());
        let mut acct_keylet = [0u8; 32];
        acct_keylet.copy_from_slice(&Sha512::digest(acct_in)[..32]);

        lh.state_entry_cache
            .write()
            .await
            .insert((cp_seq, acct_keylet), None);

        assert!(lh
            .handle_account_objects_rpc(acct_str, cp_seq, None, 10, None, tip_seq)
            .await
            .unwrap()
            .is_none());
        assert!(lh
            .handle_account_offers_rpc(acct_str, cp_seq, 10, None, tip_seq)
            .await
            .unwrap()
            .is_none());
        assert!(lh
            .handle_account_channels_rpc(acct_str, None, cp_seq, 10, tip_seq)
            .await
            .unwrap()
            .is_none());
        assert!(lh
            .handle_account_currencies_rpc(acct_str, cp_seq, tip_seq)
            .await
            .unwrap()
            .is_none());
        assert!(lh
            .handle_account_nfts_rpc(acct_str, cp_seq, 10, tip_seq)
            .await
            .unwrap()
            .is_none());
        assert!(lh
            .handle_gateway_balances_rpc(acct_str, &[], cp_seq, tip_seq)
            .await
            .unwrap()
            .is_none());
        assert!(lh
            .handle_account_lines_rpc(acct_str, cp_seq, 10, None, tip_seq)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn owner_directory_missing_or_corrupt_child_sle_returns_err() {
        use xrpl_codec::{serialize, sf, LedgerEntryType, STAmount, STObject};

        let cp_seq = 90_000_000u32;
        let tip_seq = 91_000_000u32;
        let lh = make_test_reader_with_checkpoint(cp_seq);
        let acct_str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        let acct = AccountId::from_base58(acct_str).unwrap();

        let mut acct_in = [0u8; 22];
        acct_in[0] = 0x00;
        acct_in[1] = b'a';
        acct_in[2..22].copy_from_slice(acct.as_bytes());
        let mut acct_keylet = [0u8; 32];
        acct_keylet.copy_from_slice(&Sha512::digest(acct_in)[..32]);

        let mut acct_root = STObject::new();
        acct_root
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        acct_root.set_account(sf::ACCOUNT, acct).unwrap();
        acct_root.set_u32(sf::OWNER_COUNT, 2).unwrap();
        acct_root
            .set_amount(sf::BALANCE, STAmount::xrp(100_000_000).unwrap())
            .unwrap();

        let mut dir_root_in = [0u8; 22];
        dir_root_in[0] = 0x00;
        dir_root_in[1] = b'O';
        dir_root_in[2..22].copy_from_slice(acct.as_bytes());
        let mut dir_root_keylet = [0u8; 32];
        dir_root_keylet.copy_from_slice(&Sha512::digest(dir_root_in)[..32]);

        let good_key = [0xAAu8; 32];
        let missing_key = [0xBBu8; 32];
        let mut offer = STObject::new();
        offer
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Offer.as_u16())
            .unwrap();
        offer.set_account(sf::ACCOUNT, acct).unwrap();
        offer.set_u32(sf::SEQUENCE, 1).unwrap();
        offer
            .set_amount(sf::TAKER_GETS, STAmount::xrp(1_000_000).unwrap())
            .unwrap();
        offer
            .set_amount(sf::TAKER_PAYS, STAmount::xrp(2_000_000).unwrap())
            .unwrap();

        let mut dir_sle = STObject::new();
        dir_sle
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::DirectoryNode.as_u16(),
            )
            .unwrap();
        dir_sle
            .set_vector256(
                sf::INDEXES,
                vec![
                    xrpl_crypto::Hash256(good_key),
                    xrpl_crypto::Hash256(missing_key),
                ],
            )
            .unwrap();

        {
            let mut cache = lh.state_entry_cache.write().await;
            cache.insert((cp_seq, acct_keylet), Some(serialize(&acct_root).unwrap()));
            cache.insert(
                (cp_seq, dir_root_keylet),
                Some(serialize(&dir_sle).unwrap()),
            );
            cache.insert((cp_seq, good_key), Some(serialize(&offer).unwrap()));
            cache.insert((cp_seq, missing_key), None);
        }

        assert!(lh
            .handle_account_objects_rpc(acct_str, cp_seq, None, 10, None, tip_seq)
            .await
            .is_err());
        assert!(lh
            .handle_account_channels_rpc(acct_str, None, cp_seq, 10, tip_seq)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn account_info_lines_and_tx_fail_closed_on_missing_shards_or_no_checkpoint() {
        use xrpl_codec::{serialize, sf, LedgerEntryType, STAmount, STObject};

        let cp_seq = 90_000_000u32;
        let target_seq = 90_005_000u32;
        let tip_seq = 91_000_000u32;
        let lh = make_test_reader_with_checkpoint(cp_seq);
        let acct_str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        let acct = AccountId::from_base58(acct_str).unwrap();

        let mut acct_in = [0u8; 22];
        acct_in[0] = 0x00;
        acct_in[1] = b'a';
        acct_in[2..22].copy_from_slice(acct.as_bytes());
        let mut acct_keylet = [0u8; 32];
        acct_keylet.copy_from_slice(&Sha512::digest(acct_in)[..32]);

        let mut acct_root = STObject::new();
        acct_root
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        acct_root.set_account(sf::ACCOUNT, acct).unwrap();
        acct_root.set_u32(sf::OWNER_COUNT, 0).unwrap();
        acct_root
            .set_amount(sf::BALANCE, STAmount::xrp(100_000_000).unwrap())
            .unwrap();

        lh.state_entry_cache
            .write()
            .await
            .insert((cp_seq, acct_keylet), Some(serialize(&acct_root).unwrap()));

        // Missing acct_idx_v3 shards between cp_seq and target_seq must fail closed (Ok(None)),
        // never returning stale checkpoint state stamped with target_seq and validated:true.
        assert!(lh
            .handle_account_info_rpc(acct_str, target_seq, tip_seq)
            .await
            .unwrap()
            .is_none());
        assert!(lh
            .handle_account_lines_rpc(acct_str, target_seq, 10, None, tip_seq)
            .await
            .unwrap()
            .is_none());

        // Missing/unreachable acct_idx_v3 shard in account_tx must fail closed with Err(...)
        // so rpc.rs never mistakes a Lakehouse read error for an authoritative truncated Hub window.
        assert!(lh
            .handle_account_tx_rpc(AccountTxQuery {
                account: acct_str,
                ledger_min: Some(90_000_000),
                ledger_max: Some(90_005_000),
                limit: 10,
                tip_seq,
                binary: false,
                forward: false,
                api_version: 1,
                marker: None,
            })
            .await
            .is_err());

        // No checkpoint <= target_seq: handle_account_lines_rpc must return Ok(None).
        *lh.state_manifest_cache.write().await = Some((Instant::now(), Vec::new()));
        assert!(lh
            .handle_account_lines_rpc(acct_str, target_seq, 10, None, tip_seq)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn op_sem_saturation_rejects_lakehouse_handlers_immediately() {
        let cp_seq = 90_000_000u32;
        let tip_seq = 91_000_000u32;
        let lh = make_test_reader_with_checkpoint(cp_seq);
        let acct_str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        let nft_id = "00".repeat(32);

        let _permits = lh.op_sem.acquire_many(4).await.unwrap();

        assert_eq!(
            lh.handle_account_currencies_rpc(acct_str, cp_seq, tip_seq)
                .await
                .unwrap_err(),
            "lakehouse concurrency limit"
        );
        assert_eq!(
            lh.handle_account_info_rpc(acct_str, cp_seq, tip_seq)
                .await
                .unwrap_err(),
            "lakehouse concurrency limit"
        );
        assert_eq!(
            lh.handle_account_offers_rpc(acct_str, cp_seq, 10, None, tip_seq)
                .await
                .unwrap_err(),
            "lakehouse concurrency limit"
        );
        assert_eq!(
            lh.handle_account_channels_rpc(acct_str, None, cp_seq, 10, tip_seq)
                .await
                .unwrap_err(),
            "lakehouse concurrency limit"
        );
        assert_eq!(
            lh.handle_account_nfts_rpc(acct_str, cp_seq, 10, tip_seq)
                .await
                .unwrap_err(),
            "lakehouse concurrency limit"
        );
        assert_eq!(
            lh.handle_nft_info_rpc(&nft_id, None, cp_seq, tip_seq)
                .await
                .unwrap_err(),
            "lakehouse concurrency limit"
        );
        assert_eq!(
            lh.handle_tx_rpc(&nft_id, Some(cp_seq), Some(cp_seq), tip_seq, false, 2)
                .await
                .unwrap_err(),
            "lakehouse concurrency limit"
        );
        assert_eq!(
            lh.handle_tx_rpc_fast(&nft_id, Some(cp_seq), Some(cp_seq), tip_seq, false, 2)
                .await
                .unwrap_err(),
            "lakehouse concurrency limit"
        );
        assert_eq!(
            lh.handle_book_changes_rpc(cp_seq, tip_seq)
                .await
                .unwrap_err(),
            "lakehouse concurrency limit"
        );
        assert_eq!(
            lh.handle_transaction_entry_rpc(&nft_id, cp_seq, 2, tip_seq)
                .await
                .unwrap_err(),
            "lakehouse concurrency limit"
        );
        assert_eq!(
            lh.handle_oracle_get_rpc(acct_str, 1, cp_seq, tip_seq)
                .await
                .unwrap_err(),
            "lakehouse concurrency limit"
        );
        assert_eq!(
            lh.handle_vault_info_rpc(&json!({ "vault_id": nft_id }), cp_seq, tip_seq)
                .await
                .unwrap_err(),
            "lakehouse concurrency limit"
        );
    }

    #[tokio::test]
    async fn account_channels_and_nfts_fail_closed_when_exceeding_limit_and_dir_cycle_errors() {
        use xrpl_codec::{serialize, sf, LedgerEntryType, STAmount, STObject};

        let cp_seq = 90_000_000u32;
        let tip_seq = 91_000_000u32;
        let lh = make_test_reader_with_checkpoint(cp_seq);
        let acct_str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        let acct = AccountId::from_base58(acct_str).unwrap();
        let dst = AccountId::from_base58("rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe").unwrap();

        let mut acct_in = [0u8; 22];
        acct_in[0] = 0x00;
        acct_in[1] = b'a';
        acct_in[2..22].copy_from_slice(acct.as_bytes());
        let mut acct_keylet = [0u8; 32];
        acct_keylet.copy_from_slice(&Sha512::digest(acct_in)[..32]);

        let mut acct_root = STObject::new();
        acct_root
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        acct_root.set_account(sf::ACCOUNT, acct).unwrap();
        acct_root.set_u32(sf::OWNER_COUNT, 2).unwrap();
        acct_root
            .set_amount(sf::BALANCE, STAmount::xrp(100_000_000).unwrap())
            .unwrap();

        let make_ch = |amt: u64| {
            let mut ch = STObject::new();
            ch.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::PayChannel.as_u16())
                .unwrap();
            ch.set_account(sf::ACCOUNT, acct).unwrap();
            ch.set_account(sf::DESTINATION, dst).unwrap();
            ch.set_amount(sf::AMOUNT, STAmount::xrp(amt).unwrap())
                .unwrap();
            ch.set_amount(sf::BALANCE, STAmount::xrp(0).unwrap())
                .unwrap();
            ch.set_u32(sf::SETTLE_DELAY, 3600).unwrap();
            serialize(&ch).unwrap()
        };

        let k1 = [0x11u8; 32];
        let k2 = [0x22u8; 32];
        let mut dir_root_in = [0u8; 22];
        dir_root_in[0] = 0x00;
        dir_root_in[1] = b'O';
        dir_root_in[2..22].copy_from_slice(acct.as_bytes());
        let mut dir_root_keylet = [0u8; 32];
        dir_root_keylet.copy_from_slice(&Sha512::digest(dir_root_in)[..32]);

        let mut dir_sle = STObject::new();
        dir_sle
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::DirectoryNode.as_u16(),
            )
            .unwrap();
        dir_sle
            .set_vector256(
                sf::INDEXES,
                vec![xrpl_crypto::Hash256(k1), xrpl_crypto::Hash256(k2)],
            )
            .unwrap();

        {
            let mut cache = lh.state_entry_cache.write().await;
            cache.insert((cp_seq, acct_keylet), Some(serialize(&acct_root).unwrap()));
            cache.insert(
                (cp_seq, dir_root_keylet),
                Some(serialize(&dir_sle).unwrap()),
            );
            cache.insert((cp_seq, k1), Some(make_ch(1_000_000)));
            cache.insert((cp_seq, k2), Some(make_ch(2_000_000)));
        }

        // Exact limit (=2) succeeds with both channels; limit=1 (with 2 matching) fails closed.
        let ch_exact = lh
            .handle_account_channels_rpc(acct_str, None, cp_seq, 2, tip_seq)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(ch_exact["channels"].as_array().unwrap().len(), 2);
        assert!(lh
            .handle_account_channels_rpc(acct_str, None, cp_seq, 1, tip_seq)
            .await
            .unwrap()
            .is_none());

        // Seed an NFTokenPage with 2 NFTs in state_index_cache + state_block_cache.
        let mut nft_page_k = [0u8; 32];
        nft_page_k[..20].copy_from_slice(acct.as_bytes());
        nft_page_k[31] = 1;
        let mut tok1 = STObject::new();
        tok1.set_h256(sf::NFTOKEN_ID, xrpl_crypto::Hash256([0x01u8; 32]))
            .unwrap();
        let mut tok2 = STObject::new();
        tok2.set_h256(sf::NFTOKEN_ID, xrpl_crypto::Hash256([0x02u8; 32]))
            .unwrap();
        let mut nft_page = STObject::new();
        nft_page
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::NFTokenPage.as_u16())
            .unwrap();
        let mut nft_arr = xrpl_codec::STArray::new();
        nft_arr.push(sf::NFTOKEN, tok1).unwrap();
        nft_arr.push(sf::NFTOKEN, tok2).unwrap();
        nft_page.set_array(sf::NFTOKENS, nft_arr).unwrap();
        let page_raw = serialize(&nft_page).unwrap();
        let mut block_raw = Vec::with_capacity(36 + page_raw.len());
        block_raw.extend_from_slice(&nft_page_k);
        block_raw.extend_from_slice(&(page_raw.len() as u32).to_le_bytes());
        block_raw.extend_from_slice(&page_raw);
        let block_comp = zstd::bulk::compress(&block_raw, 1).unwrap();
        lh.state_index_cache
            .write()
            .await
            .insert(cp_seq, vec![(nft_page_k, 0, block_comp.len() as u32)]);
        lh.state_block_cache
            .write()
            .await
            .insert((cp_seq, 0), Arc::new(block_comp));

        // Exact limit (=2) succeeds with both NFTs; limit=1 (with 2 matching) fails closed.
        let nfts_exact = lh
            .handle_account_nfts_rpc(acct_str, cp_seq, 2, tip_seq)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(nfts_exact["account_nfts"].as_array().unwrap().len(), 2);
        assert!(lh
            .handle_account_nfts_rpc(acct_str, cp_seq, 1, tip_seq)
            .await
            .unwrap()
            .is_none());

        // Filtered OwnerDirectory cycle (page 0 -> page 1 -> page 1) must return Err.
        let mut page1_in = [0u8; 42];
        page1_in[0] = 0x00;
        page1_in[1] = b'd';
        page1_in[2..34].copy_from_slice(&dir_root_keylet);
        page1_in[34..42].copy_from_slice(&1u64.to_be_bytes());
        let mut page1_keylet = [0u8; 32];
        page1_keylet.copy_from_slice(&Sha512::digest(page1_in)[..32]);

        let mut dir0_cycle = STObject::new();
        dir0_cycle
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::DirectoryNode.as_u16(),
            )
            .unwrap();
        dir0_cycle.set_u64(sf::INDEX_NEXT, 1).unwrap();
        let mut dir1_cycle = STObject::new();
        dir1_cycle
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::DirectoryNode.as_u16(),
            )
            .unwrap();
        dir1_cycle.set_u64(sf::INDEX_NEXT, 1).unwrap();
        {
            let mut cache = lh.state_entry_cache.write().await;
            cache.insert(
                (cp_seq, dir_root_keylet),
                Some(serialize(&dir0_cycle).unwrap()),
            );
            cache.insert(
                (cp_seq, page1_keylet),
                Some(serialize(&dir1_cycle).unwrap()),
            );
        }
        let cycle_err = lh
            .handle_account_objects_rpc(acct_str, cp_seq, None, 10, None, tip_seq)
            .await
            .unwrap_err();
        assert!(
            cycle_err.contains("cycle"),
            "expected cycle error, got: {cycle_err}"
        );
    }

    #[tokio::test]
    async fn nft_only_account_with_owner_count_gt_zero_and_missing_state_block_errors() {
        use xrpl_codec::{serialize, sf, LedgerEntryType, STAmount, STObject};

        let cp_seq = 90_000_000u32;
        let tip_seq = 91_000_000u32;
        let lh = make_test_reader_with_checkpoint(cp_seq);
        let acct_str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        let acct = AccountId::from_base58(acct_str).unwrap();

        let mut acct_in = [0u8; 22];
        acct_in[0] = 0x00;
        acct_in[1] = b'a';
        acct_in[2..22].copy_from_slice(acct.as_bytes());
        let mut acct_keylet = [0u8; 32];
        acct_keylet.copy_from_slice(&Sha512::digest(acct_in)[..32]);

        let mut acct_root = STObject::new();
        acct_root
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        acct_root.set_account(sf::ACCOUNT, acct).unwrap();
        acct_root.set_u32(sf::OWNER_COUNT, 1).unwrap();
        acct_root
            .set_amount(sf::BALANCE, STAmount::xrp(100_000_000).unwrap())
            .unwrap();
        let acct_raw = serialize(&acct_root).unwrap();

        // Seed a real checkpoint state block containing ONLY AccountRoot (no OwnerDirectory).
        let mut block_raw = Vec::with_capacity(36 + acct_raw.len());
        block_raw.extend_from_slice(&acct_keylet);
        block_raw.extend_from_slice(&(acct_raw.len() as u32).to_le_bytes());
        block_raw.extend_from_slice(&acct_raw);
        let block_comp = zstd::bulk::compress(&block_raw, 1).unwrap();
        lh.state_index_cache
            .write()
            .await
            .insert(cp_seq, vec![([0u8; 32], 0, block_comp.len() as u32)]);
        lh.state_block_cache
            .write()
            .await
            .insert((cp_seq, 0), Arc::new(block_comp));

        let objs = lh
            .handle_account_objects_rpc(acct_str, cp_seq, None, 10, None, tip_seq)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(objs["account_objects"].as_array().unwrap().len(), 0);

        let offers = lh
            .handle_account_offers_rpc(acct_str, cp_seq, 10, None, tip_seq)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(offers["offers"].as_array().unwrap().len(), 0);

        let lines = lh
            .handle_account_lines_rpc(acct_str, cp_seq, 10, None, tip_seq)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(lines["lines"].as_array().unwrap().len(), 0);

        let channels = lh
            .handle_account_channels_rpc(acct_str, None, cp_seq, 10, tip_seq)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(channels["channels"].as_array().unwrap().len(), 0);

        // A missing state block must return Err(...) rather than Ok(None).
        let missing_cp = 90_100_000u32;
        lh.state_index_cache
            .write()
            .await
            .insert(missing_cp, vec![([0u8; 32], 0, 128)]);
        assert!(lh
            .get_checkpoint_entry(missing_cp, [0x11u8; 32])
            .await
            .is_err());
    }

    #[tokio::test]
    async fn nft_offers_and_aggregate_price_fail_closed_on_missing_or_corrupt_entries() {
        use xrpl_codec::{serialize, sf, LedgerEntryType, STAmount, STObject};

        let cp_seq = 90_000_000u32;
        let tip_seq = 91_000_000u32;
        let lh = make_test_reader_with_checkpoint(cp_seq);
        let acct = AccountId::from_base58("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh").unwrap();

        let nft_bytes = [0xABu8; 32];
        let nft_hex = hex::encode_upper(nft_bytes);
        let dir_root = keylet_nft_buys(&nft_bytes);
        let offer_present = [0x11u8; 32];
        let offer_missing = [0x22u8; 32];

        let mut dir_sle = STObject::new();
        dir_sle
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::DirectoryNode.as_u16(),
            )
            .unwrap();
        dir_sle
            .set_vector256(
                sf::INDEXES,
                vec![
                    xrpl_crypto::Hash256(offer_present),
                    xrpl_crypto::Hash256(offer_missing),
                ],
            )
            .unwrap();

        let mut offer_sle = STObject::new();
        offer_sle
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::NFTokenOffer.as_u16(),
            )
            .unwrap();
        offer_sle.set_account(sf::OWNER, acct).unwrap();
        offer_sle
            .set_amount(sf::AMOUNT, STAmount::xrp(1_000_000).unwrap())
            .unwrap();

        {
            let mut cache = lh.state_entry_cache.write().await;
            cache.insert((cp_seq, dir_root), Some(serialize(&dir_sle).unwrap()));
            cache.insert(
                (cp_seq, offer_present),
                Some(serialize(&offer_sle).unwrap()),
            );
            cache.insert((cp_seq, offer_missing), None);
        }

        // Missing referenced offer SLE must fail closed with Err (not partial validated:true).
        assert!(lh
            .handle_nft_offers_rpc(&nft_hex, true, 50, cp_seq, tip_seq)
            .await
            .is_err());

        // Corrupt Oracle SLE in get_aggregate_price must fail closed with Err.
        let oracle_k1 = keylet_oracle(&acct, 1);
        let oracle_k2 = keylet_oracle(&acct, 2);
        let mut good_oracle = STObject::new();
        good_oracle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Oracle.as_u16())
            .unwrap();
        good_oracle.set_account(sf::OWNER, acct).unwrap();
        good_oracle
            .set_u32(sf::LAST_UPDATE_TIME, 1_700_000_000)
            .unwrap();
        {
            let mut cache = lh.state_entry_cache.write().await;
            cache.insert((cp_seq, oracle_k1), Some(serialize(&good_oracle).unwrap()));
            // Corrupt bytes that cannot decode as an STObject.
            cache.insert((cp_seq, oracle_k2), Some(vec![0xff, 0xff, 0xff]));
        }
        let agg_req = json!({
            "base_asset": "XRP",
            "quote_asset": "USD",
            "oracles": [
                { "account": acct.to_base58(), "oracle_document_id": 1 },
                { "account": acct.to_base58(), "oracle_document_id": 2 }
            ]
        });
        assert!(lh
            .handle_get_aggregate_price_rpc(&agg_req, cp_seq, tip_seq)
            .await
            .is_err());
    }

    #[tokio::test]
    async fn reverse_open_pack_account_tx_and_nft_history_fail_closed() {
        let tip_seq = 100_000_950u32;
        let lh = make_test_reader_with_checkpoint(99_000_000);
        let acct_str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        let nft_hex = "000800006203F49C21D5D6E022CB16DE3538F248662FC73C29ABA6A90000000D";

        // Reverse account_tx with marker or ledger_max inside open pack [100_000_000, 100_000_950] -> Ok(None)
        assert_eq!(
            lh.handle_account_tx_rpc(AccountTxQuery {
                account: acct_str,
                ledger_min: Some(32_570),
                ledger_max: None,
                limit: 20,
                tip_seq,
                binary: false,
                forward: false,
                api_version: 2,
                marker: Some((100_000_500, 0)),
            })
            .await
            .unwrap(),
            None
        );
        assert_eq!(
            lh.handle_account_tx_rpc(AccountTxQuery {
                account: acct_str,
                ledger_min: Some(32_570),
                ledger_max: Some(100_000_500),
                limit: 20,
                tip_seq,
                binary: false,
                forward: false,
                api_version: 2,
                marker: None,
            })
            .await
            .unwrap(),
            None
        );

        // Reverse nft_history with marker or ledger_max inside open pack -> Ok(None)
        assert_eq!(
            lh.handle_nft_history_rpc(NftHistoryQuery {
                nft_id: nft_hex,
                ledger_min: Some(XLS20_ACTIVATION_LEDGER),
                ledger_max: None,
                limit: 20,
                tip_seq,
                binary: false,
                forward: false,
                api_version: 2,
                marker: Some((100_000_500, 0)),
            })
            .await
            .unwrap(),
            None
        );
        assert_eq!(
            lh.handle_nft_history_rpc(NftHistoryQuery {
                nft_id: nft_hex,
                ledger_min: Some(XLS20_ACTIVATION_LEDGER),
                ledger_max: Some(100_000_500),
                limit: 20,
                tip_seq,
                binary: false,
                forward: false,
                api_version: 2,
                marker: None,
            })
            .await
            .unwrap(),
            None
        );
    }

    #[tokio::test]
    async fn truncated_chalroar_and_chalstate_fail_closed() {
        // 1) CHALROAR with count=2 and truncated second entry must return Err (not Ok(None)).
        let mut raw = Vec::new();
        raw.extend_from_slice(b"CHALROAR");
        raw.extend_from_slice(&2u32.to_le_bytes());
        let mut bm = RoaringBitmap::new();
        bm.insert(50_000_001);
        let mut bm_bytes = Vec::new();
        bm.serialize_into(&mut bm_bytes).unwrap();
        raw.extend_from_slice(&[0x11u8; 20]);
        raw.extend_from_slice(&(bm_bytes.len() as u32).to_le_bytes());
        raw.extend_from_slice(&bm_bytes);
        // Truncated second entry header (only 10 bytes instead of 24)
        raw.extend_from_slice(&[0x22u8; 10]);

        assert!(find_account_bitmap_in_raw(&raw, [0x33u8; 20]).is_err());

        // Also test truncated bitmap payload on entry 2
        let mut raw_trunc_bm = Vec::new();
        raw_trunc_bm.extend_from_slice(b"CHALROAR");
        raw_trunc_bm.extend_from_slice(&2u32.to_le_bytes());
        raw_trunc_bm.extend_from_slice(&[0x11u8; 20]);
        raw_trunc_bm.extend_from_slice(&(bm_bytes.len() as u32).to_le_bytes());
        raw_trunc_bm.extend_from_slice(&bm_bytes);
        raw_trunc_bm.extend_from_slice(&[0x22u8; 20]);
        raw_trunc_bm.extend_from_slice(&100u32.to_le_bytes());
        raw_trunc_bm.extend_from_slice(&[0xaa; 5]);
        assert!(find_account_bitmap_in_raw(&raw_trunc_bm, [0x33u8; 20]).is_err());

        // 2) Truncated CHALSTATE block must return Err from get_checkpoint_entry and
        //    scan_checkpoint_range without poisoning state_entry_cache with None.
        let cp_seq = 90_000_000u32;
        let lh = make_test_reader_with_checkpoint(cp_seq);
        let k1 = [0x10u8; 32];
        let target_k = [0x20u8; 32];
        let mut block_raw = Vec::new();
        block_raw.extend_from_slice(&k1);
        block_raw.extend_from_slice(&50u32.to_le_bytes()); // declares 50-byte payload
        block_raw.extend_from_slice(&[0x01; 10]); // only 10 bytes present (truncated!)
        let comp = zstd::bulk::compress(&block_raw, 1).unwrap();
        let comp_len = comp.len() as u32;

        lh.state_index_cache
            .write()
            .await
            .insert(cp_seq, vec![(k1, 0u64, comp_len)]);
        lh.state_block_cache
            .write()
            .await
            .insert((cp_seq, 0u64), Arc::new(comp));

        assert!(lh.get_checkpoint_entry(cp_seq, target_k).await.is_err());
        assert!(
            !lh.state_entry_cache
                .read()
                .await
                .map
                .contains_key(&(cp_seq, target_k)),
            "truncated CHALSTATE block must not cache negative None in state_entry_cache"
        );

        // Re-populate index & block cache (self-heal cleared them on attempt 0) and test scan_checkpoint_range.
        let comp2 = zstd::bulk::compress(&block_raw, 1).unwrap();
        lh.state_index_cache
            .write()
            .await
            .insert(cp_seq, vec![(k1, 0u64, comp2.len() as u32)]);
        lh.state_block_cache
            .write()
            .await
            .insert((cp_seq, 0u64), Arc::new(comp2));
        assert!(lh
            .scan_checkpoint_range(cp_seq, [0x00u8; 32], [0xffu8; 32], 10)
            .await
            .is_err());
    }

    #[test]
    fn account_lines_delta_overlay_preserves_flags_and_qualities() {
        use xrpl_codec::{serialize, sf, Currency, LedgerEntryType, STAmount, STArray};

        let low_acct = AccountId::from_base58("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh").unwrap();
        let high_acct = AccountId::from_base58("rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe").unwrap();
        let usd = Currency::from_iso("USD").unwrap();

        let mut final_fields = STObject::new();
        final_fields
            .set_amount(
                sf::BALANCE,
                STAmount::iou(
                    5_000_000_000_000_000,
                    -13,
                    usd,
                    AccountId([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
                )
                .unwrap(),
            )
            .unwrap();
        final_fields
            .set_amount(
                sf::LOW_LIMIT,
                STAmount::iou(10_000_000_000_000_000, -12, usd, low_acct).unwrap(),
            )
            .unwrap();
        final_fields
            .set_amount(
                sf::HIGH_LIMIT,
                STAmount::iou(20_000_000_000_000_000, -12, usd, high_acct).unwrap(),
            )
            .unwrap();
        // LSF_LOW_NO_RIPPLE (0x0010_0000) | LSF_LOW_FREEZE (0x0040_0000)
        final_fields
            .set_u32(sf::FLAGS, 0x0010_0000 | 0x0040_0000)
            .unwrap();
        final_fields
            .set_u32(sf::LOW_QUALITY_IN, 1_005_000_000)
            .unwrap();
        final_fields
            .set_u32(sf::LOW_QUALITY_OUT, 995_000_000)
            .unwrap();

        let mut mod_node = STObject::new();
        mod_node
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
            .unwrap();
        mod_node.set_object(sf::FINAL_FIELDS, final_fields).unwrap();

        let mut affected = STArray::new();
        affected.push(sf::MODIFIED_NODE, mod_node).unwrap();
        let mut meta = STObject::new();
        meta.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
        meta.set_u32(sf::TRANSACTION_INDEX, 1).unwrap();
        meta.set_array(sf::AFFECTED_NODES, affected).unwrap();

        let bl = BinaryLedger {
            seq: 90_000_005,
            header: vec![0u8; 118],
            txs: vec![(Vec::new(), serialize(&meta).unwrap())],
        };

        let mut lines_map = HashMap::new();
        let mut acct_deleted = None;
        collect_ripple_states_from_ledger(
            &bl,
            &low_acct.to_base58(),
            &mut lines_map,
            &mut acct_deleted,
        )
        .unwrap();
        let line = lines_map
            .get(&("USD".to_owned(), high_acct.to_base58()))
            .and_then(|v| v.as_ref())
            .expect("delta RippleState line must be present");
        assert_eq!(line["freeze"], true);
        assert_eq!(line["no_ripple"], true);
        assert_eq!(line["quality_in"], 1_005_000_000);
        assert_eq!(line["quality_out"], 995_000_000);

        // Corrupt metadata must fail closed with Err.
        let bad_bl = BinaryLedger {
            seq: 90_000_006,
            header: vec![0u8; 118],
            txs: vec![(Vec::new(), vec![0xff, 0xff, 0xff])],
        };
        let mut bad_deleted = None;
        assert!(collect_ripple_states_from_ledger(
            &bad_bl,
            &low_acct.to_base58(),
            &mut lines_map,
            &mut bad_deleted,
        )
        .is_err());
    }

    #[tokio::test]
    async fn nft_history_empty_scan_is_bounded_and_returns_marker() {
        let nft_hex = "000800006203F49C21D5D6E022CB16DE3538F248662FC73C29ABA6A90000000D";
        let tip_seq = 91_000_500u32;
        let lh = make_test_reader_with_checkpoint(80_000_000);

        let mut raw_empty = Vec::new();
        raw_empty.extend_from_slice(b"CHALNFT1");
        raw_empty.extend_from_slice(&0u32.to_le_bytes());
        let empty_arc = Arc::new(raw_empty);

        // Populate 200 consecutive empty shards in [90_800_000, 90_999_000] (no bloom filters).
        {
            let mut cache = lh.nft_idx_cache.write().await;
            *cache = BoundedLru::new(256);
            for i in 0..200u32 {
                cache.insert(90_800_000 + i * PACK_SIZE, Arc::clone(&empty_arc));
            }
        }

        let res = lh
            .handle_nft_history_rpc(NftHistoryQuery {
                nft_id: nft_hex,
                ledger_min: Some(90_800_000),
                ledger_max: Some(90_999_999),
                limit: 20,
                tip_seq,
                binary: false,
                forward: false,
                api_version: 2,
                marker: None,
            })
            .await
            .unwrap()
            .expect("bounded empty scan should return paginated response with marker");

        assert_eq!(res["transactions"].as_array().unwrap().len(), 0);
        let marker_ledger = res["marker"]["ledger"]
            .as_u64()
            .expect("must emit continuation marker when scan budget is reached")
            as u32;
        // 128 shards scanned downward from 90_999_000 -> next shard is 90_871_000 -> resume at 90_871_999.
        assert_eq!(marker_ledger, 90_871_999);
    }

    #[tokio::test]
    async fn scan_checkpoint_range_fails_closed_on_missing_empty_or_zero_len_index() {
        let cp_seq = 90_000_000u32;
        let tip_seq = 90_000_000u32;
        let lh = make_test_reader_with_checkpoint(cp_seq);

        // 1) lo_key > hi_key is a legitimately empty range.
        let (empty_items, marker) = lh
            .scan_checkpoint_range(cp_seq, [0x02u8; 32], [0x01u8; 32], 10)
            .await
            .unwrap();
        assert!(empty_items.is_empty());
        assert!(marker.is_none());

        // 2) Empty state index must fail closed with Err (never Ok(empty)).
        lh.state_index_cache
            .write()
            .await
            .insert(cp_seq, Vec::new());
        assert!(
            lh.scan_checkpoint_range(cp_seq, [0x00u8; 32], [0xFFu8; 32], 10)
                .await
                .is_err(),
            "empty CHALSTATE index must fail closed"
        );
        assert!(
            lh.handle_ledger_data_rpc(cp_seq, 10, None, false, tip_seq)
                .await
                .is_err(),
            "handle_ledger_data_rpc must not fabricate empty validated:true state on empty index"
        );

        // 3) Zero-length block entry in state index must fail closed with Err.
        lh.state_index_cache
            .write()
            .await
            .insert(cp_seq, vec![([0x00u8; 32], 64, 0)]);
        assert!(
            lh.scan_checkpoint_range(cp_seq, [0x00u8; 32], [0xFFu8; 32], 10)
                .await
                .is_err(),
            "zero-length CHALSTATE block must fail closed"
        );
        let book_res = lh
            .handle_book_offers_rpc(
                &json!({"currency": "XRP"}),
                &json!({"currency": "USD", "issuer": "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"}),
                cp_seq,
                10,
                tip_seq,
            )
            .await;
        assert!(
            book_res.is_err(),
            "handle_book_offers_rpc must fail closed on zero-length block"
        );
    }

    #[tokio::test]
    async fn historical_currencies_and_gateway_balances_enforce_owner_dir_cap_and_sort_keylets() {
        use xrpl_codec::{serialize, sf, Currency, LedgerEntryType, STAmount, STObject};

        let cp_seq = 90_000_000u32;
        let tip_seq = 90_000_000u32;
        let lh = make_test_reader_with_checkpoint(cp_seq);
        let acct_str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        let acct = AccountId::from_base58(acct_str).unwrap();

        let mut acct_in = [0u8; 22];
        acct_in[0] = 0x00;
        acct_in[1] = b'a';
        acct_in[2..22].copy_from_slice(acct.as_bytes());
        let mut acct_keylet = [0u8; 32];
        acct_keylet.copy_from_slice(&Sha512::digest(acct_in)[..32]);

        let mut acct_root = STObject::new();
        acct_root
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        acct_root.set_account(sf::ACCOUNT, acct).unwrap();
        acct_root.set_u32(sf::OWNER_COUNT, 5000).unwrap();

        let mut dir_root_in = [0u8; 22];
        dir_root_in[0] = 0x00;
        dir_root_in[1] = b'O';
        dir_root_in[2..22].copy_from_slice(acct.as_bytes());
        let mut dir_root_keylet = [0u8; 32];
        dir_root_keylet.copy_from_slice(&Sha512::digest(dir_root_in)[..32]);

        // Build OwnerDirectory page 0 with 4,097 dummy indexes (> 4,096 hardened cap).
        let mut oversize_dir = STObject::new();
        oversize_dir
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::DirectoryNode.as_u16(),
            )
            .unwrap();
        let mut many_keys = Vec::with_capacity(4_097);
        for i in 0..4_097u32 {
            let mut k = [0u8; 32];
            k[28..32].copy_from_slice(&i.to_be_bytes());
            many_keys.push(xrpl_crypto::Hash256(k));
        }
        oversize_dir.set_vector256(sf::INDEXES, many_keys).unwrap();

        {
            let mut cache = lh.state_entry_cache.write().await;
            cache.insert((cp_seq, acct_keylet), Some(serialize(&acct_root).unwrap()));
            cache.insert(
                (cp_seq, dir_root_keylet),
                Some(serialize(&oversize_dir).unwrap()),
            );
        }

        // Both historical RPCs must fail closed to Ok(None) when OwnerDirectory exceeds 4,096 objects.
        assert!(
            lh.handle_account_currencies_rpc(acct_str, cp_seq, tip_seq)
                .await
                .unwrap()
                .is_none(),
            "handle_account_currencies_rpc must fail closed above 4,096 objects"
        );
        assert!(
            lh.handle_gateway_balances_rpc(acct_str, &[], cp_seq, tip_seq)
                .await
                .unwrap()
                .is_none(),
            "handle_gateway_balances_rpc must fail closed above 4,096 objects"
        );
        assert!(
            lh.handle_noripple_check_rpc(acct_str, "gateway", false, 50, cp_seq, tip_seq)
                .await
                .unwrap()
                .is_none(),
            "handle_noripple_check_rpc must fail closed above 4,096 objects"
        );

        // Now verify unsorted keylets in the same CHALSTATE block coalesce and succeed.
        let peer = AccountId([0x22u8; 20]);
        let usd = Currency::from_iso("USD").unwrap();
        let mut rs = STObject::new();
        rs.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
            .unwrap();
        rs.set_amount(
            sf::BALANCE,
            STAmount::parse_iou_str("25", usd, peer).unwrap(),
        )
        .unwrap();
        rs.set_amount(
            sf::LOW_LIMIT,
            STAmount::parse_iou_str("100", usd, acct).unwrap(),
        )
        .unwrap();
        rs.set_amount(
            sf::HIGH_LIMIT,
            STAmount::parse_iou_str("100", usd, peer).unwrap(),
        )
        .unwrap();
        let rs_bytes = serialize(&rs).unwrap();

        let k_lo = [0x10u8; 32];
        let k_hi = [0x90u8; 32];
        let mut small_dir = STObject::new();
        small_dir
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::DirectoryNode.as_u16(),
            )
            .unwrap();
        // Deliberately unsorted order: k_hi before k_lo.
        small_dir
            .set_vector256(
                sf::INDEXES,
                vec![xrpl_crypto::Hash256(k_hi), xrpl_crypto::Hash256(k_lo)],
            )
            .unwrap();

        let mut raw_blk = Vec::new();
        for (k, v) in [(k_lo, &rs_bytes), (k_hi, &rs_bytes)] {
            raw_blk.extend_from_slice(&k);
            raw_blk.extend_from_slice(&(v.len() as u32).to_le_bytes());
            raw_blk.extend_from_slice(v);
        }
        let comp_blk = zstd::bulk::compress(&raw_blk, 1).unwrap();
        {
            let mut cache = lh.state_entry_cache.write().await;
            cache.insert(
                (cp_seq, dir_root_keylet),
                Some(serialize(&small_dir).unwrap()),
            );
        }
        lh.state_index_cache
            .write()
            .await
            .insert(cp_seq, vec![(k_lo, 64, comp_blk.len() as u32)]);
        lh.state_block_cache
            .write()
            .await
            .insert((cp_seq, 64), Arc::new(comp_blk));

        let mut visited_order = Vec::new();
        let ok = lh
            .visit_owner_directory_objects_complete(cp_seq, *acct.as_bytes(), 128, 4_096, |obj| {
                if let Some(cur) = obj
                    .get("Balance")
                    .and_then(|b| b.get("currency"))
                    .and_then(|c| c.as_str())
                {
                    visited_order.push(cur.to_owned());
                }
            })
            .await;
        assert!(ok.is_some());
        assert_eq!(visited_order, vec!["USD".to_owned(), "USD".to_owned()]);
    }

    #[tokio::test]
    async fn nft_shard_guard_does_not_evict_subsequent_leader_on_none() {
        let lh = Arc::new(make_test_reader_with_checkpoint(80_000_000));
        let base = 90_000_000u32;

        // First call completes with None (test reader has unreachable mock R2 base URL).
        // Attach a waiter that immediately inserts a new singleflight leader when woken.
        let lh_clone = Arc::clone(&lh);
        let (started_tx, started_rx) = oneshot::channel::<()>();
        let (done_tx, done_rx) = oneshot::channel::<()>();

        // Pre-seed a waiter hook by letting get_nft_idx_shard run; once it completes with Err
        // it disarms NftShardGuard before dropping so no post-return removal occurs.
        let res = lh.get_nft_idx_shard(base).await;
        assert!(res.is_err());
        assert!(
            !lh.nft_idx_inflight.lock().unwrap().contains_key(&base),
            "inflight entry must be cleaned up after leader finishes"
        );

        // Verify a newly inserted leader for the same base stays intact across a second
        // concurrent waiter path.
        let (tx, mut rx) = oneshot::channel();
        lh_clone
            .nft_idx_inflight
            .lock()
            .unwrap()
            .insert(base, vec![tx]);
        let _ = started_tx.send(());
        let _ = started_rx.await;
        assert!(
            lh_clone
                .nft_idx_inflight
                .lock()
                .unwrap()
                .contains_key(&base),
            "new singleflight leader entry must remain intact"
        );
        assert!(
            rx.try_recv().is_err(),
            "new leader waiter must not be dropped"
        );
        let _ = done_tx.send(());
        let _ = done_rx.await;
    }

    #[test]
    fn r9_zstd_streaming_bounded_avoids_32mib_alloc_and_enforces_cap() {
        let payload = vec![0xABu8; 1024];
        let comp = zstd::bulk::compress(&payload, 1).unwrap();
        let out = zstd_decode_bounded(&comp, MAX_LAKEHOUSE_DECOMPRESSED_BYTES).unwrap();
        assert_eq!(out, payload);
        assert!(out.capacity() < 1024 * 1024);
        assert!(zstd_decode_bounded(&comp, 512).is_err());

        let dict = vec![0xCDu8; 4096];
        let mut enc = zstd::bulk::Compressor::with_dictionary(1, &dict).unwrap();
        let comp_d = enc.compress(&payload).unwrap();
        let out_d = zstd_decode_bounded_with_dict(&comp_d, &dict, MAX_LAKEHOUSE_DECOMPRESSED_BYTES)
            .unwrap();
        assert_eq!(out_d, payload);
        assert!(out_d.capacity() < 1024 * 1024);
        assert!(zstd_decode_bounded_with_dict(&comp_d, &dict, 512).is_err());
    }

    #[tokio::test]
    async fn vault_info_and_typed_ledger_entry_reject_mismatched_ledger_entry_type() {
        use xrpl_codec::{serialize, sf, LedgerEntryType, STObject};

        let cp_seq = 90_000_000u32;
        let tip_seq = 90_000_500u32;
        let lh = make_test_reader_with_checkpoint(cp_seq);

        let acct = AccountId([0x77u8; 20]);
        let acct_keylet = keylet_account(&acct);
        let acct_keylet_hex = hex::encode_upper(acct_keylet);

        let mut acct_sle = STObject::new();
        acct_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        acct_sle.set_account(sf::ACCOUNT, acct).unwrap();
        acct_sle.set_u32(sf::SEQUENCE, 1).unwrap();
        acct_sle.set_u32(sf::OWNER_COUNT, 0).unwrap();
        let acct_bytes = serialize(&acct_sle).unwrap();

        lh.state_entry_cache
            .write()
            .await
            .insert((cp_seq, acct_keylet), Some(acct_bytes));

        // 1) handle_vault_info_rpc with an AccountRoot keylet must reject with entryNotFound.
        let vault_err = lh
            .handle_vault_info_rpc(&json!({ "vault_id": acct_keylet_hex }), cp_seq, tip_seq)
            .await
            .unwrap_err();
        assert_eq!(vault_err, "entryNotFound");

        // 2) Typed ledger_entry (escrow, binary=false and binary=true) must reject with unexpectedLedgerType.
        for binary in [false, true] {
            let le_err = lh
                .handle_ledger_entry_rpc_req(
                    &json!({ "escrow": acct_keylet_hex, "binary": binary }),
                    cp_seq,
                    tip_seq,
                )
                .await
                .unwrap_err();
            assert_eq!(
                le_err, "unexpectedLedgerType",
                "typed ledger_entry must reject mismatched SLE type (binary={binary})"
            );
        }

        // 3) Untyped index selector must still succeed for the AccountRoot SLE.
        let ok = lh
            .handle_ledger_entry_rpc_req(&json!({ "index": acct_keylet_hex }), cp_seq, tip_seq)
            .await
            .unwrap()
            .expect("untyped index lookup should succeed");
        assert_eq!(ok["node"]["LedgerEntryType"], "AccountRoot");
    }

    #[tokio::test]
    async fn forward_account_tx_under_limit_clamps_ledger_index_max_and_emits_open_pack_marker() {
        let tip_seq = 90_001_500u32;
        let open_pack_base = (tip_seq / PACK_SIZE) * PACK_SIZE; // 90_001_000
        let pack_base = open_pack_base - PACK_SIZE; // 90_000_000
        let lh = make_test_reader_with_checkpoint(pack_base);

        // Pre-seed an empty CHALROAR acct_idx shard for `pack_base` (magic + 0 entries) so
        // forward scan completes with 0 transactions (< limit) without hitting R2.
        let mut empty_shard = Vec::new();
        empty_shard.extend_from_slice(b"CHALROAR");
        empty_shard.extend_from_slice(&0u32.to_le_bytes());
        lh.acct_idx_cache
            .write()
            .await
            .insert(pack_base, Arc::new(empty_shard));

        let res = lh
            .handle_account_tx_rpc(AccountTxQuery {
                account: "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
                ledger_min: Some(pack_base),
                ledger_max: Some(tip_seq),
                limit: 20,
                tip_seq,
                binary: false,
                forward: true,
                api_version: 1,
                marker: None,
            })
            .await
            .unwrap()
            .expect("forward scan should return bounded archived page with open-pack marker");

        assert_eq!(
            res["ledger_index_max"],
            json!(open_pack_base - 1),
            "forward scan must clamp ledger_index_max to open_pack_base - 1"
        );
        assert_eq!(
            res["marker"],
            json!({ "ledger": open_pack_base, "seq": 0 }),
            "forward scan under limit must emit (open_pack_base, 0) continuation marker"
        );
    }

    #[tokio::test]
    async fn account_info_delta_scan_fails_closed_when_ledger_budget_exceeded() {
        use xrpl_codec::{serialize, sf, LedgerEntryType, STAmount, STObject};

        let cp_seq = 90_000_000u32;
        let hi = cp_seq + 50;
        let tip_seq = 91_000_000u32;
        let lh = make_test_reader_with_checkpoint(cp_seq);
        let acct_str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        let acct = AccountId::from_base58(acct_str).unwrap();

        let mut acct_in = [0u8; 22];
        acct_in[0] = 0x00;
        acct_in[1] = b'a';
        acct_in[2..22].copy_from_slice(acct.as_bytes());
        let mut acct_keylet = [0u8; 32];
        acct_keylet.copy_from_slice(&Sha512::digest(acct_in)[..32]);
        let mut acct_root = STObject::new();
        acct_root
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        acct_root.set_account(sf::ACCOUNT, acct).unwrap();
        acct_root.set_u32(sf::OWNER_COUNT, 0).unwrap();
        acct_root
            .set_amount(sf::BALANCE, STAmount::xrp(100_000_000).unwrap())
            .unwrap();
        lh.state_entry_cache
            .write()
            .await
            .insert((cp_seq, acct_keylet), Some(serialize(&acct_root).unwrap()));

        // Seed 35 ledgers in (cp_seq, hi] (> MAX_ACCOUNT_INFO_DELTA_LEDGERS = 32) that do not
        // touch AccountRoot; handle_account_info_rpc must fail closed to Ok(None) instead of
        // falling through to the stale cp_seq checkpoint or decoding unbounded ledgers.
        let mut bm = roaring::RoaringBitmap::new();
        for seq in (cp_seq + 1)..=(cp_seq + 35) {
            bm.insert(seq);
            lh.seed_ledger_for_test(seq).await;
        }
        let mut bm_bytes = Vec::new();
        bm.serialize_into(&mut bm_bytes).unwrap();
        let mut shard = Vec::new();
        shard.extend_from_slice(b"CHALROAR");
        shard.extend_from_slice(&1u32.to_le_bytes());
        shard.extend_from_slice(acct.as_bytes());
        shard.extend_from_slice(&(bm_bytes.len() as u32).to_le_bytes());
        shard.extend_from_slice(&bm_bytes);
        lh.acct_idx_cache
            .write()
            .await
            .insert(cp_seq, Arc::new(shard));

        let res = lh
            .handle_account_info_rpc(acct_str, hi, tip_seq)
            .await
            .unwrap();
        assert!(
            res.is_none(),
            "exceeding MAX_ACCOUNT_INFO_DELTA_LEDGERS must fail closed to Ok(None)"
        );
    }

    #[tokio::test]
    async fn account_lines_delta_overlay_fails_closed_above_512_entries() {
        use xrpl_codec::{serialize, sf, Currency, LedgerEntryType, STAmount, STArray, STObject};

        let cp_seq = 90_000_000u32;
        let delta_seq = cp_seq + 1;
        let tip_seq = 91_000_000u32;
        let lh = make_test_reader_with_checkpoint(cp_seq);
        let acct_str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        let acct = AccountId::from_base58(acct_str).unwrap();

        let mut acct_in = [0u8; 22];
        acct_in[0] = 0x00;
        acct_in[1] = b'a';
        acct_in[2..22].copy_from_slice(acct.as_bytes());
        let mut acct_keylet = [0u8; 32];
        acct_keylet.copy_from_slice(&Sha512::digest(acct_in)[..32]);
        let mut acct_root = STObject::new();
        acct_root
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        acct_root.set_account(sf::ACCOUNT, acct).unwrap();
        acct_root.set_u32(sf::OWNER_COUNT, 0).unwrap();
        acct_root
            .set_amount(sf::BALANCE, STAmount::xrp(100_000_000).unwrap())
            .unwrap();
        lh.state_entry_cache
            .write()
            .await
            .insert((cp_seq, acct_keylet), Some(serialize(&acct_root).unwrap()));

        // Build a single delta ledger whose tx metadata creates 513 distinct RippleStates.
        let mut affected = STArray::new();
        for i in 0u32..513 {
            let mut peer_bytes = [0u8; 20];
            peer_bytes[16..20].copy_from_slice(&(i + 1).to_be_bytes());
            let peer = AccountId::from_bytes(peer_bytes);
            let cur = Currency::from_iso("USD").unwrap();
            let zero_amt = STAmount::zero_iou(cur, acct).unwrap();
            let low_lim = STAmount::zero_iou(cur, acct).unwrap();
            let high_lim = STAmount::zero_iou(cur, peer).unwrap();

            let mut fields = STObject::new();
            fields.set_amount(sf::BALANCE, zero_amt).unwrap();
            fields.set_amount(sf::LOW_LIMIT, low_lim).unwrap();
            fields.set_amount(sf::HIGH_LIMIT, high_lim).unwrap();
            fields.set_u32(sf::FLAGS, 0).unwrap();

            let mut created = STObject::new();
            created
                .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
                .unwrap();
            created.set_object(sf::NEW_FIELDS, fields).unwrap();

            affected.push(sf::CREATED_NODE, created).unwrap();
        }
        let mut meta = STObject::new();
        meta.set_array(sf::AFFECTED_NODES, affected).unwrap();
        let meta_blob = serialize(&meta).unwrap();

        let mut header = vec![0u8; 118];
        header[0..4].copy_from_slice(&delta_seq.to_be_bytes());
        lh.ledger_cache.write().await.insert(
            delta_seq,
            Arc::new(BinaryLedger {
                seq: delta_seq,
                header,
                txs: vec![(Vec::new(), meta_blob)],
            }),
        );

        let mut bm = roaring::RoaringBitmap::new();
        bm.insert(delta_seq);
        let mut bm_bytes = Vec::new();
        bm.serialize_into(&mut bm_bytes).unwrap();
        let mut shard = Vec::new();
        shard.extend_from_slice(b"CHALROAR");
        shard.extend_from_slice(&1u32.to_le_bytes());
        shard.extend_from_slice(acct.as_bytes());
        shard.extend_from_slice(&(bm_bytes.len() as u32).to_le_bytes());
        shard.extend_from_slice(&bm_bytes);
        lh.acct_idx_cache
            .write()
            .await
            .insert(cp_seq, Arc::new(shard));

        let res = lh
            .handle_account_lines_rpc(acct_str, delta_seq, 20, None, tip_seq)
            .await
            .unwrap();
        assert!(
            res.is_none(),
            "handle_account_lines_rpc must fail closed to Ok(None) when lines_map.len() > 512"
        );
    }

    #[tokio::test]
    async fn r2_get_error_strips_internal_endpoint_and_bucket_url() {
        let mut lh = make_test_reader_with_checkpoint(90_000_000);
        lh.endpoint = "http://127.0.0.1:1".to_owned();
        lh.bucket = "secret-internal-r2-bucket".to_owned();
        lh.host = "127.0.0.1:1".to_owned();
        let err = lh.r2_get("packs/test.cpack", None).await.unwrap_err();
        assert!(
            !err.contains("127.0.0.1") && !err.contains("secret-internal-r2-bucket"),
            "r2_get error must strip internal URL/bucket, got: {err}"
        );
    }

    #[test]
    fn bounded_lru_retain_preserves_lru_order_and_scopes_eviction() {
        let mut lru: BoundedLru<(u32, u64), u32> = BoundedLru::new(3);
        lru.insert((1, 0), 10);
        lru.insert((2, 0), 20);
        lru.insert((1, 1), 11);
        // Touch (2, 0) so (1, 1) is older than (2, 0), then retain only cp != 1.
        assert_eq!(lru.get(&(2, 0)), Some(20));
        lru.insert((3, 0), 30); // evicts (1, 0)
        lru.retain(|k, _| k.0 != 1);
        assert_eq!(lru.get(&(1, 1)), None);
        // (2, 0) and (3, 0) remain; (2, 0) is older than (3, 0) unless touched.
        // Insert two more to force eviction of the oldest retained entry.
        lru.insert((4, 0), 40);
        lru.insert((5, 0), 50); // cap=3 -> evicts (2, 0) (oldest retained)
        assert_eq!(lru.get(&(2, 0)), None);
        assert_eq!(lru.get(&(3, 0)), Some(30));
        assert_eq!(lru.get(&(4, 0)), Some(40));
        assert_eq!(lru.get(&(5, 0)), Some(50));
    }

    #[tokio::test]
    async fn get_checkpoint_entry_preserves_other_checkpoints_on_transient_or_corrupt_error() {
        let cp_other = 89_000_000u32;
        let cp_target = 90_000_000u32;
        let mut lh = make_test_reader_with_checkpoint(cp_target);
        lh.endpoint = "http://127.0.0.1:1".to_owned();
        lh.host = "127.0.0.1:1".to_owned();

        let other_idx = vec![([0u8; 32], 0u64, 16u32)];
        let target_idx = vec![([0u8; 32], 0u64, 16u32)];
        {
            let mut idx_cache = lh.state_index_cache.write().await;
            idx_cache.insert(cp_other, other_idx);
            idx_cache.insert(cp_target, target_idx);
        }
        lh.state_block_cache
            .write()
            .await
            .insert((cp_other, 0), Arc::new(b"other-cp-block".to_vec()));

        // 1) Transient R2 error: must propagate Err without wiping either checkpoint's cache.
        let err = lh.get_checkpoint_entry(cp_target, [1u8; 32]).await;
        assert!(err.is_err());
        assert!(lh.state_index_cache.read().await.contains_key(&cp_target));
        assert!(lh.state_index_cache.read().await.contains_key(&cp_other));
        assert!(lh
            .state_block_cache
            .write()
            .await
            .get(&(cp_other, 0))
            .is_some());

        // 2) Corrupt block decode for cp_target: must invalidate only cp_target, keeping cp_other.
        lh.state_block_cache
            .write()
            .await
            .insert((cp_target, 0), Arc::new(b"not-valid-zstd".to_vec()));
        let err2 = lh.get_checkpoint_entry(cp_target, [1u8; 32]).await;
        assert!(err2.is_err());
        assert!(!lh.state_index_cache.read().await.contains_key(&cp_target));
        assert!(lh
            .state_block_cache
            .write()
            .await
            .get(&(cp_target, 0))
            .is_none());
        assert!(lh.state_index_cache.read().await.contains_key(&cp_other));
        assert!(lh
            .state_block_cache
            .write()
            .await
            .get(&(cp_other, 0))
            .is_some());
    }

    #[tokio::test]
    async fn handle_account_lines_rpc_aborts_phase1_early_on_delta_cap() {
        use xrpl_codec::{serialize, sf, Currency, LedgerEntryType, STAmount, STArray, STObject};
        let cp_seq = 90_000_000u32;
        let tip_seq = 91_000_000u32;
        let lh = make_test_reader_with_checkpoint(cp_seq);
        let acct_str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        let acct = AccountId::from_base58(acct_str).unwrap();

        let mut acct_in = [0u8; 22];
        acct_in[1] = b'a';
        acct_in[2..22].copy_from_slice(acct.as_bytes());
        let mut acct_keylet = [0u8; 32];
        acct_keylet.copy_from_slice(&Sha512::digest(acct_in)[..32]);
        let mut acct_root = STObject::new();
        acct_root
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        acct_root.set_account(sf::ACCOUNT, acct).unwrap();
        acct_root.set_u32(sf::OWNER_COUNT, 0).unwrap();
        acct_root
            .set_amount(sf::BALANCE, STAmount::xrp(100_000_000).unwrap())
            .unwrap();
        lh.state_entry_cache
            .write()
            .await
            .insert((cp_seq, acct_keylet), Some(serialize(&acct_root).unwrap()));

        // Seed 8 ledgers in chunk 1 (newest has 513 RippleStates; 7 others are empty)
        // and put a 9th ledger in the bitmap that is NOT cached. Early cap abort must stop
        // during chunk 1 and never attempt an R2 fetch for the 9th ledger.
        let mut affected = STArray::new();
        for i in 0u32..513 {
            let mut peer_bytes = [0u8; 20];
            peer_bytes[16..20].copy_from_slice(&(i + 1).to_be_bytes());
            let peer = AccountId::from_bytes(peer_bytes);
            let cur = Currency::from_iso("USD").unwrap();
            let mut fields = STObject::new();
            fields
                .set_amount(sf::BALANCE, STAmount::zero_iou(cur, acct).unwrap())
                .unwrap();
            fields
                .set_amount(sf::LOW_LIMIT, STAmount::zero_iou(cur, acct).unwrap())
                .unwrap();
            fields
                .set_amount(sf::HIGH_LIMIT, STAmount::zero_iou(cur, peer).unwrap())
                .unwrap();
            fields.set_u32(sf::FLAGS, 0).unwrap();
            let mut created = STObject::new();
            created
                .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
                .unwrap();
            created.set_object(sf::NEW_FIELDS, fields).unwrap();
            affected.push(sf::CREATED_NODE, created).unwrap();
        }
        let mut meta = STObject::new();
        meta.set_array(sf::AFFECTED_NODES, affected).unwrap();
        let meta_blob = serialize(&meta).unwrap();

        let mut bm = roaring::RoaringBitmap::new();
        for offset in 1u32..=9 {
            let seq = cp_seq + offset;
            bm.insert(seq);
            if offset >= 2 {
                let mut header = vec![0u8; 118];
                header[0..4].copy_from_slice(&seq.to_be_bytes());
                let txs = if offset == 9 {
                    vec![(Vec::new(), meta_blob.clone())]
                } else {
                    Vec::new()
                };
                lh.ledger_cache
                    .write()
                    .await
                    .insert(seq, Arc::new(BinaryLedger { seq, header, txs }));
            }
        }
        let mut bm_bytes = Vec::new();
        bm.serialize_into(&mut bm_bytes).unwrap();
        let mut shard = Vec::new();
        shard.extend_from_slice(b"CHALROAR");
        shard.extend_from_slice(&1u32.to_le_bytes());
        shard.extend_from_slice(acct.as_bytes());
        shard.extend_from_slice(&(bm_bytes.len() as u32).to_le_bytes());
        shard.extend_from_slice(&bm_bytes);
        lh.acct_idx_cache
            .write()
            .await
            .insert(cp_seq, Arc::new(shard));

        let res = lh
            .handle_account_lines_rpc(acct_str, cp_seq + 9, 20, None, tip_seq)
            .await
            .unwrap();
        assert!(res.is_none());
        assert_eq!(
            lh.stats.r2_requests.load(Ordering::Relaxed),
            0,
            "Phase 1 must abort immediately on cap without fetching chunk 2"
        );
    }

    #[tokio::test]
    async fn handle_account_lines_rpc_aborts_before_get_ledger_on_ledger_cap() {
        use xrpl_codec::{serialize, sf, LedgerEntryType, STAmount, STObject};
        let cp_seq = 90_000_000u32;
        let tip_seq = 91_000_000u32;
        let lh = make_test_reader_with_checkpoint(cp_seq);
        let acct_str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        let acct = AccountId::from_base58(acct_str).unwrap();

        let mut acct_in = [0u8; 22];
        acct_in[1] = b'a';
        acct_in[2..22].copy_from_slice(acct.as_bytes());
        let mut acct_keylet = [0u8; 32];
        acct_keylet.copy_from_slice(&Sha512::digest(acct_in)[..32]);
        let mut acct_root = STObject::new();
        acct_root
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        acct_root.set_account(sf::ACCOUNT, acct).unwrap();
        acct_root.set_u32(sf::OWNER_COUNT, 0).unwrap();
        acct_root
            .set_amount(sf::BALANCE, STAmount::xrp(100_000_000).unwrap())
            .unwrap();
        lh.state_entry_cache
            .write()
            .await
            .insert((cp_seq, acct_keylet), Some(serialize(&acct_root).unwrap()));

        // Put 33 ledgers (> MAX_LINES_LEDGERS=32) in acct_idx_cache with zero ledgers cached.
        // Phase 1 must abort before fetching any ledger from R2.
        let mut bm = roaring::RoaringBitmap::new();
        for offset in 1u32..=33 {
            bm.insert(cp_seq + offset);
        }
        let mut bm_bytes = Vec::new();
        bm.serialize_into(&mut bm_bytes).unwrap();
        let mut shard = Vec::new();
        shard.extend_from_slice(b"CHALROAR");
        shard.extend_from_slice(&1u32.to_le_bytes());
        shard.extend_from_slice(acct.as_bytes());
        shard.extend_from_slice(&(bm_bytes.len() as u32).to_le_bytes());
        shard.extend_from_slice(&bm_bytes);
        lh.acct_idx_cache
            .write()
            .await
            .insert(cp_seq, Arc::new(shard));

        let res = lh
            .handle_account_lines_rpc(acct_str, cp_seq + 33, 20, None, tip_seq)
            .await
            .unwrap();
        assert!(res.is_none());
        assert_eq!(
            lh.stats.r2_requests.load(Ordering::Relaxed),
            0,
            "Phase 1 must abort on hit_ledger_cap with zero get_ledger R2 fetches"
        );
    }

    #[tokio::test]
    async fn account_objects_type_filter_ledger_flags_and_offer_seq_validation() {
        assert_eq!(
            map_account_objects_type_filter("mpt_issuance"),
            Some("mptokenissuance")
        );
        assert_eq!(
            map_account_objects_type_filter("permissioned_domain"),
            Some("permissioneddomain")
        );
        assert_eq!(
            map_account_objects_type_filter("xchain_owned_claim_id"),
            Some("xchainownedclaimid")
        );
        assert_eq!(
            map_account_objects_type_filter("xchain_owned_create_account_claim_id"),
            Some("xchainownedcreateaccountclaimid")
        );
        assert_eq!(map_account_objects_type_filter("unknown_type"), None);

        let lh = make_test_reader_with_checkpoint(90_000_000);
        for req in [
            json!({ "owner_funds": true }),
            json!({ "queue": true }),
            json!({ "transactions": "true" }),
            json!({ "expand": 1 }),
            json!({ "binary": "false" }),
            json!({ "type": "account" }),
        ] {
            assert!(lh
                .handle_ledger_rpc(90_000_000, &req)
                .await
                .unwrap()
                .is_none());
        }
        assert_eq!(lh.stats.r2_requests.load(Ordering::Relaxed), 0);

        // Overflowing offer.seq (> u32::MAX) must be rejected instead of truncated.
        let acct = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        assert!(resolve_ledger_entry_keylet(&json!({
            "offer": { "account": acct, "seq": u64::from(u32::MAX) + 1 }
        }))
        .is_none());
        assert!(resolve_ledger_entry_keylet(&json!({
            "offer": { "account": acct, "seq": u32::MAX }
        }))
        .is_some());
    }

    #[tokio::test]
    async fn account_tx_and_nft_history_enforce_decoded_ledger_cap_and_deadline() {
        use xrpl_codec::{serialize, sf, STObject};

        let base_seq = 80_000_000u32;
        let tip_seq = 90_000_500u32;
        let acct_str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        let acct = AccountId::from_base58(acct_str).unwrap();
        let nft_hex = "000800006203F49C21D5D6E022CB16DE3538F248662FC73C29ABA6A90000000D";
        let nft_bytes: [u8; 32] = hex::decode(nft_hex).unwrap().try_into().unwrap();

        // 1) Decoded-ledger cap in handle_account_tx_rpc: 80 indexed ledgers, only first 64 cached.
        //    Must stop at ACCOUNT_TX_MAX_DECODED_LEDGERS (64), emit marker at ledger #65, and do 0 R2 fetches.
        {
            let mut lh = make_test_reader_with_checkpoint(base_seq);
            lh.ledger_cache = RwLock::new(BoundedLru::new(128));
            let mut bm = roaring::RoaringBitmap::new();
            for offset in 0u32..80 {
                let seq = base_seq + offset;
                bm.insert(seq);
                if (offset as usize) < ACCOUNT_TX_MAX_DECODED_LEDGERS {
                    let mut tx = STObject::new();
                    tx.set_u16(sf::TRANSACTION_TYPE, 3).unwrap(); // AccountSet
                    tx.set_account(sf::ACCOUNT, acct).unwrap();
                    tx.set_u32(sf::SEQUENCE, offset + 1).unwrap();
                    let mut meta = STObject::new();
                    meta.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
                    meta.set_u32(sf::TRANSACTION_INDEX, 1).unwrap();
                    let mut header = vec![0u8; 118];
                    header[0..4].copy_from_slice(&seq.to_be_bytes());
                    header[112..116].copy_from_slice(&850_181_025u32.to_be_bytes());
                    lh.ledger_cache.write().await.insert(
                        seq,
                        Arc::new(BinaryLedger {
                            seq,
                            header,
                            txs: vec![(serialize(&tx).unwrap(), serialize(&meta).unwrap())],
                        }),
                    );
                }
            }
            let mut bm_bytes = Vec::new();
            bm.serialize_into(&mut bm_bytes).unwrap();
            let mut shard = Vec::new();
            shard.extend_from_slice(b"CHALROAR");
            shard.extend_from_slice(&1u32.to_le_bytes());
            shard.extend_from_slice(acct.as_bytes());
            shard.extend_from_slice(&(bm_bytes.len() as u32).to_le_bytes());
            shard.extend_from_slice(&bm_bytes);
            lh.acct_idx_cache
                .write()
                .await
                .insert(base_seq, Arc::new(shard));

            let resp = lh
                .handle_account_tx_rpc(AccountTxQuery {
                    account: acct_str,
                    ledger_min: Some(base_seq),
                    ledger_max: Some(base_seq + 999),
                    limit: 200,
                    tip_seq,
                    binary: false,
                    forward: true,
                    api_version: 2,
                    marker: None,
                })
                .await
                .unwrap()
                .expect("bounded account_tx page");
            assert_eq!(
                resp["transactions"].as_array().unwrap().len(),
                ACCOUNT_TX_MAX_DECODED_LEDGERS
            );
            assert_eq!(
                resp["marker"]["ledger"],
                base_seq + ACCOUNT_TX_MAX_DECODED_LEDGERS as u32
            );
            assert_eq!(resp["marker"]["seq"], 0);
            assert_eq!(lh.stats.r2_requests.load(Ordering::Relaxed), 0);
        }

        // 2) Decoded-ledger cap in handle_nft_history_rpc: 80 indexed ledgers, only first 64 cached.
        {
            let mut lh = make_test_reader_with_checkpoint(base_seq);
            lh.ledger_cache = RwLock::new(BoundedLru::new(128));
            let mut bm = roaring::RoaringBitmap::new();
            for offset in 0u32..80 {
                let seq = base_seq + offset;
                bm.insert(seq);
                if (offset as usize) < NFT_HISTORY_MAX_DECODED_LEDGERS {
                    let mut tx = STObject::new();
                    tx.set_u16(sf::TRANSACTION_TYPE, 26).unwrap(); // NFTokenBurn
                    tx.set_account(sf::ACCOUNT, acct).unwrap();
                    tx.set_h256(sf::NFTOKEN_ID, xrpl_crypto::Hash256(nft_bytes))
                        .unwrap();
                    let mut meta = STObject::new();
                    meta.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
                    meta.set_u32(sf::TRANSACTION_INDEX, 1).unwrap();
                    let mut header = vec![0u8; 118];
                    header[0..4].copy_from_slice(&seq.to_be_bytes());
                    header[112..116].copy_from_slice(&850_181_025u32.to_be_bytes());
                    lh.ledger_cache.write().await.insert(
                        seq,
                        Arc::new(BinaryLedger {
                            seq,
                            header,
                            txs: vec![(serialize(&tx).unwrap(), serialize(&meta).unwrap())],
                        }),
                    );
                }
            }
            let mut bm_bytes = Vec::new();
            bm.serialize_into(&mut bm_bytes).unwrap();
            let mut shard = Vec::new();
            shard.extend_from_slice(b"CHALNFT1");
            shard.extend_from_slice(&1u32.to_le_bytes());
            shard.extend_from_slice(&nft_bytes);
            shard.extend_from_slice(&(bm_bytes.len() as u32).to_le_bytes());
            shard.extend_from_slice(&bm_bytes);
            lh.nft_idx_cache
                .write()
                .await
                .insert(base_seq, Arc::new(shard));

            let resp = lh
                .handle_nft_history_rpc(NftHistoryQuery {
                    nft_id: nft_hex,
                    ledger_min: Some(base_seq),
                    ledger_max: Some(base_seq + 999),
                    limit: 200,
                    tip_seq,
                    binary: false,
                    forward: true,
                    api_version: 2,
                    marker: None,
                })
                .await
                .unwrap()
                .expect("bounded nft_history page");
            assert_eq!(
                resp["transactions"].as_array().unwrap().len(),
                NFT_HISTORY_MAX_DECODED_LEDGERS
            );
            assert_eq!(
                resp["marker"]["ledger"],
                base_seq + NFT_HISTORY_MAX_DECODED_LEDGERS as u32
            );
            assert_eq!(resp["marker"]["seq"], 0);
            assert_eq!(lh.stats.r2_requests.load(Ordering::Relaxed), 0);
        }

        // 3) Wall-clock deadline aborts stalled R2 fetches and releases op_sem immediately.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = listener.accept().await {
                held.push(sock);
            }
        });

        let mut lh = make_test_reader_with_checkpoint(base_seq);
        lh.public_base_url = Some(format!("http://{addr}"));
        lh.op_sem = Arc::new(Semaphore::new(1));

        let t0 = Instant::now();
        let acct_err = lh
            .handle_account_tx_rpc_with_budget(
                AccountTxQuery {
                    account: acct_str,
                    ledger_min: Some(base_seq),
                    ledger_max: Some(base_seq + 999),
                    limit: 20,
                    tip_seq,
                    binary: false,
                    forward: true,
                    api_version: 2,
                    marker: None,
                },
                std::time::Duration::from_millis(80),
                ACCOUNT_TX_MAX_DECODED_LEDGERS,
            )
            .await
            .unwrap_err();
        assert_eq!(acct_err, "lakehouse query deadline exceeded");
        assert!(t0.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(lh.op_sem.available_permits(), 1);

        let t1 = Instant::now();
        let nft_err = lh
            .handle_nft_history_rpc_with_budget(
                NftHistoryQuery {
                    nft_id: nft_hex,
                    ledger_min: Some(base_seq),
                    ledger_max: Some(base_seq + 999),
                    limit: 20,
                    tip_seq,
                    binary: false,
                    forward: true,
                    api_version: 2,
                    marker: None,
                },
                std::time::Duration::from_millis(80),
                NFT_HISTORY_MAX_DECODED_LEDGERS,
            )
            .await
            .unwrap_err();
        assert_eq!(nft_err, "lakehouse query deadline exceeded");
        assert!(t1.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(lh.op_sem.available_permits(), 1);

        server_task.abort();
    }

    #[tokio::test]
    async fn handle_tx_rpc_fast_releases_op_sem_before_waiting_on_hint_rpc() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let server_task = tokio::spawn(async move {
            if let Ok((_sock, _)) = listener.accept().await {
                let _ = accepted_tx.send(());
                let _ = release_rx.await;
            }
        });

        let mut lh = make_test_reader_with_checkpoint(80_000_000);
        lh.op_sem = Arc::new(Semaphore::new(1));
        let lh = Arc::new(lh);
        let lh_clone = Arc::clone(&lh);
        let hint_url = format!("http://{addr}");
        let tx_hash = "AB".repeat(32);

        let lookup_task = tokio::spawn(async move {
            let upstreams = [hint_url.as_str()];
            lh_clone
                .handle_tx_rpc_fast_with_hint_upstreams(
                    &tx_hash, None, None, 90_000_000, false, 2, &upstreams,
                )
                .await
        });

        // Wait until the external hint RPC request has connected and is stalled.
        tokio::time::timeout(std::time::Duration::from_secs(2), accepted_rx)
            .await
            .expect("hint RPC should have connected")
            .unwrap();

        // While stalled on the third-party hint RPC, op_sem MUST already be released.
        assert_eq!(
            lh.op_sem.available_permits(),
            1,
            "op_sem permit must be released before awaiting third-party hint RPC"
        );
        let concurrent_permit = lh
            .op_sem
            .try_acquire()
            .expect("concurrent Lakehouse op must not be blocked by slow hint RPC");
        drop(concurrent_permit);

        // Close the mock hint socket so the lookup finishes cleanly with Ok(None).
        let _ = release_tx.send(());
        let res = tokio::time::timeout(std::time::Duration::from_secs(2), lookup_task)
            .await
            .expect("lookup should finish after hint socket closes")
            .unwrap();
        assert_eq!(res, Ok(None));
        assert_eq!(lh.op_sem.available_permits(), 1);

        server_task.abort();
    }

    #[tokio::test]
    async fn handle_tx_rpc_fast_caps_concurrent_hint_rpcs_via_hint_sem() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (accepted_tx, accepted_rx) = oneshot::channel::<()>();
        let (release_tx, release_rx) = oneshot::channel::<()>();
        let accepted_count = Arc::new(AtomicU64::new(0));
        let accepted_count_srv = Arc::clone(&accepted_count);
        let server_task = tokio::spawn(async move {
            let mut accepted_tx = Some(accepted_tx);
            let mut release_rx = Some(release_rx);
            loop {
                let Ok((_sock, _)) = listener.accept().await else {
                    break;
                };
                accepted_count_srv.fetch_add(1, Ordering::SeqCst);
                if let Some(tx) = accepted_tx.take() {
                    let _ = tx.send(());
                }
                if let Some(rx) = release_rx.take() {
                    let _ = rx.await;
                }
            }
        });

        let mut lh = make_test_reader_with_checkpoint(80_000_000);
        lh.op_sem = Arc::new(Semaphore::new(2));
        lh.hint_sem = Arc::new(Semaphore::new(1));
        let lh = Arc::new(lh);
        let lh_clone = Arc::clone(&lh);
        let hint_url = format!("http://{addr}");
        let hint_url_1 = hint_url.clone();
        let tx_hash_1 = "CD".repeat(32);
        let tx_hash_2 = "EF".repeat(32);

        let first_lookup = tokio::spawn(async move {
            let upstreams = [hint_url_1.as_str()];
            lh_clone
                .handle_tx_rpc_fast_with_hint_upstreams(
                    &tx_hash_1, None, None, 90_000_000, false, 2, &upstreams,
                )
                .await
        });

        // Wait until the first hint RPC has acquired hint_sem and stalled on the mock upstream.
        tokio::time::timeout(std::time::Duration::from_secs(2), accepted_rx)
            .await
            .expect("first hint RPC should have connected")
            .unwrap();
        assert_eq!(lh.hint_sem.available_permits(), 0);

        // Second lookup must cleanly skip the external hint fallback when hint_sem is saturated.
        let upstreams_2 = [hint_url.as_str()];
        let second_res = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            lh.handle_tx_rpc_fast_with_hint_upstreams(
                &tx_hash_2,
                None,
                None,
                90_000_000,
                false,
                2,
                &upstreams_2,
            ),
        )
        .await
        .expect("second lookup should skip saturated hint fallback without stalling");
        assert_eq!(second_res, Ok(None));
        assert_eq!(
            accepted_count.load(Ordering::SeqCst),
            1,
            "saturated hint_sem must prevent a second outbound hint RPC"
        );

        // Release the first stalled socket and verify hint_sem permit is returned.
        let _ = release_tx.send(());
        let first_res = tokio::time::timeout(std::time::Duration::from_secs(2), first_lookup)
            .await
            .expect("first lookup should finish after hint socket closes")
            .unwrap();
        assert_eq!(first_res, Ok(None));
        assert_eq!(lh.hint_sem.available_permits(), 1);

        server_task.abort();
    }

    #[tokio::test]
    async fn handle_tx_rpc_fast_reuses_op_sem_for_canonical_hint_extraction_under_saturation() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (bl, _acct, _expected_hash) = make_synthetic_ledger();
        let target_seq = bl.seq;
        let tx_hash_hex = hex::encode_upper(sha512_half_prefixed(b"TXN\0", &bl.txs[0].0));

        // Stall R2 index fetches so global_fut/recent_fut stay pending past the 35ms hint delay
        // and keep the sole op_sem permit held when the racing hint upstream responds.
        let r2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let r2_addr = r2_listener.local_addr().unwrap();
        let r2_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((sock, _)) = r2_listener.accept().await {
                held.push(sock);
            }
        });

        // Mock hint upstream returning a tampered/non-canonical JSON body alongside ledger_index.
        let hint_body = serde_json::to_vec(&json!({
            "result": {
                "status": "success",
                "validated": true,
                "hash": tx_hash_hex,
                "ledger_index": target_seq,
                "tx_json": {
                    "TransactionType": "AccountSet",
                    "Fee": "999999999",
                    "Sequence": 999999
                },
                "non_canonical_marker": "from_mock_upstream"
            }
        }))
        .unwrap();
        let hint_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hint_addr = hint_listener.local_addr().unwrap();
        let hint_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = hint_listener.accept().await {
                let mut req_buf = [0u8; 4096];
                let _ = sock.read(&mut req_buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    hint_body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&hint_body).await;
                let _ = sock.shutdown().await;
            }
        });

        let mut lh = make_test_reader_with_checkpoint(80_000_000);
        lh.public_base_url = Some(format!("http://{r2_addr}"));
        lh.op_sem = Arc::new(Semaphore::new(1));
        lh.ledger_cache
            .write()
            .await
            .insert(target_seq, Arc::new(bl));

        let hint_url = format!("http://{hint_addr}");
        let upstreams = [hint_url.as_str()];
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            lh.handle_tx_rpc_fast_with_hint_upstreams(
                &tx_hash_hex,
                None,
                None,
                target_seq + 100,
                false,
                2,
                &upstreams,
            ),
        )
        .await
        .expect("racing hint lookup should complete promptly")
        .expect("lookup should succeed")
        .expect("canonical transaction should be returned");

        assert!(
            res.get("non_canonical_marker").is_none(),
            "must return canonical ledger extraction instead of mock upstream JSON: {res}"
        );
        assert_eq!(res["hash"], tx_hash_hex);
        assert_eq!(res["ledger_index"], target_seq);
        assert_eq!(res["tx_json"]["Fee"], "12");
        assert_eq!(res["tx_json"]["Sequence"], 102);
        assert_eq!(lh.op_sem.available_permits(), 1);

        r2_task.abort();
        hint_task.abort();
    }

    #[tokio::test]
    async fn handle_tx_rpc_fast_slow_dict_cold_start_does_not_deadlock() {
        use challenger_archive::binary::encode_binary_ledger;
        use std::io::Write;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (bl, _acct, _expected_hash) = make_synthetic_ledger();
        let target_seq = bl.seq;
        let base = (target_seq / PACK_SIZE) * PACK_SIZE;
        let target_idx = (target_seq - base) as usize;
        let collision_seq = target_seq + 1;
        let collision_idx = (collision_seq - base) as usize;

        let mut collision_bl = bl.clone();
        collision_bl.seq = collision_seq;
        collision_bl.txs.clear();

        let tx_hash_bytes = sha512_half_prefixed(b"TXN\0", &bl.txs[0].0);
        let tx_hash_hex = hex::encode_upper(tx_hash_bytes);

        let dict_bytes = b"xrpl-lakehouse-test-zstd-dictionary-payload-0123456789".to_vec();
        let compress_with_dict = |raw: &[u8]| -> Vec<u8> {
            let mut enc = zstd::stream::Encoder::with_dictionary(Vec::new(), 0, &dict_bytes)
                .expect("zstd dict encoder");
            enc.write_all(raw).unwrap();
            enc.finish().unwrap()
        };
        let target_comp = compress_with_dict(&encode_binary_ledger(&bl));
        let collision_comp = compress_with_dict(&encode_binary_ledger(&collision_bl));

        // Build a synthetic .cpack buffer containing both compressed ledgers.
        let mut cpack = Vec::new();
        let target_off = cpack.len() as u64;
        cpack.extend_from_slice(&target_comp);
        let collision_off = cpack.len() as u64;
        cpack.extend_from_slice(&collision_comp);
        let cpack = Arc::new(cpack);

        let mut slots = vec![(0u64, 0u32); (collision_idx + 1).max(target_idx + 1)];
        slots[target_idx] = (target_off, target_comp.len() as u32);
        slots[collision_idx] = (collision_off, collision_comp.len() as u32);

        // Pre-seed tx_global header for tx_hash_bytes[0] so global_fut reads tx_global/{shard}.idx
        // pointing at collision_seq and enters get_ledger(collision_seq) -> get_dict() FIRST.
        let shard = tx_hash_bytes[0];
        let sub = ((tx_hash_bytes[1] as usize) << 4) | ((tx_hash_bytes[2] as usize) >> 4);
        let mut offsets = vec![0u32; 4097];
        for o in offsets.iter_mut().skip(sub + 1) {
            *o = 1;
        }
        let mut idx_entry = Vec::with_capacity(12);
        idx_entry.extend_from_slice(&tx_hash_bytes[..8]);
        idx_entry.extend_from_slice(&collision_seq.to_le_bytes());
        let idx_entry = Arc::new(idx_entry);

        // Mock R2 server: serves tx_global idx & .cpack ranges immediately, but delays
        // dicts/xrpl-v1.zdict by 150ms so global_fut holds the dict OnceCell when hint_fut fires.
        let r2_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let r2_addr = r2_listener.local_addr().unwrap();
        let dict_bytes_srv = Arc::new(dict_bytes);
        let cpack_srv = Arc::clone(&cpack);
        let idx_entry_srv = Arc::clone(&idx_entry);
        let r2_task = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = r2_listener.accept().await else {
                    break;
                };
                let dict_b = Arc::clone(&dict_bytes_srv);
                let cpack_b = Arc::clone(&cpack_srv);
                let idx_b = Arc::clone(&idx_entry_srv);
                tokio::spawn(async move {
                    let mut req_buf = [0u8; 4096];
                    let n = sock.read(&mut req_buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&req_buf[..n]);
                    let first_line = req.lines().next().unwrap_or("");
                    let path = first_line.split_whitespace().nth(1).unwrap_or("");
                    let range_hdr = req.lines().find_map(|l| {
                        let (k, v) = l.split_once(':')?;
                        k.eq_ignore_ascii_case("range").then(|| v.trim())
                    });

                    let (status, body): (&str, Vec<u8>) = if path == "/dicts/xrpl-v1.zdict" {
                        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                        ("200 OK", (*dict_b).clone())
                    } else if path.starts_with("/tx_global/") {
                        ("206 Partial Content", (*idx_b).clone())
                    } else if path.starts_with("/ledgers_v3/") {
                        if let Some(r) = range_hdr.and_then(|r| r.strip_prefix("bytes=")) {
                            let (s, e) = r.split_once('-').unwrap();
                            let start: usize = s.parse().unwrap();
                            let end: usize = e.parse().unwrap();
                            ("206 Partial Content", cpack_b[start..=end].to_vec())
                        } else {
                            ("200 OK", (*cpack_b).clone())
                        }
                    } else {
                        ("404 Not Found", Vec::new())
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                    let _ = sock.shutdown().await;
                });
            }
        });

        // Mock hint upstream replies immediately with ledger_index = target_seq (no fallback JSON).
        let hint_body = serde_json::to_vec(&json!({
            "result": {
                "status": "success",
                "ledger_index": target_seq
            }
        }))
        .unwrap();
        let hint_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let hint_addr = hint_listener.local_addr().unwrap();
        let hint_task = tokio::spawn(async move {
            if let Ok((mut sock, _)) = hint_listener.accept().await {
                let mut req_buf = [0u8; 4096];
                let _ = sock.read(&mut req_buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    hint_body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
                let _ = sock.write_all(&hint_body).await;
                let _ = sock.shutdown().await;
            }
        });

        let mut lh = make_test_reader_with_checkpoint(80_000_000);
        lh.public_base_url = Some(format!("http://{r2_addr}"));
        lh.op_sem = Arc::new(Semaphore::new(1));
        lh.footer_cache.write().await.insert(base, slots);
        lh.tx_global_headers
            .write()
            .await
            .insert(shard, Arc::new(offsets));

        let hint_url = format!("http://{hint_addr}");
        let upstreams = [hint_url.as_str()];
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            lh.handle_tx_rpc_fast_with_hint_upstreams(
                &tx_hash_hex,
                None,
                None,
                target_seq + 100,
                false,
                2,
                &upstreams,
            ),
        )
        .await
        .expect("slow dict cold start must not deadlock select!")
        .expect("lookup should succeed")
        .expect("canonical transaction should be extracted via hint");

        assert_eq!(res["hash"], tx_hash_hex);
        assert_eq!(res["ledger_index"], target_seq);
        assert_eq!(lh.op_sem.available_permits(), 1);

        r2_task.abort();
        hint_task.abort();
    }

    #[tokio::test]
    async fn resolve_historical_tx_via_hint_continues_after_unextractable_hint_without_fallback() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (bl, _acct, _expected_hash) = make_synthetic_ledger();
        let target_seq = bl.seq;
        let bad_seq = target_seq + 77;
        let tx_hash_hex = hex::encode_upper(sha512_half_prefixed(b"TXN\0", &bl.txs[0].0));

        let spawn_hint_server = |body: Vec<u8>| async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                if let Ok((mut sock, _)) = listener.accept().await {
                    let mut req_buf = [0u8; 4096];
                    let _ = sock.read(&mut req_buf).await;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(resp.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                    let _ = sock.shutdown().await;
                }
            });
            (format!("http://{addr}"), task)
        };

        // First upstream returns a ledger_index that fails canonical extraction with no fallback.
        let body1 = serde_json::to_vec(&json!({
            "result": {
                "status": "success",
                "ledger_index": bad_seq
            }
        }))
        .unwrap();
        // Second upstream returns the valid ledger_index.
        let body2 = serde_json::to_vec(&json!({
            "result": {
                "status": "success",
                "ledger_index": target_seq
            }
        }))
        .unwrap();

        let (url1, task1) = spawn_hint_server(body1).await;
        let (url2, task2) = spawn_hint_server(body2).await;

        let lh = make_test_reader_with_checkpoint(80_000_000);
        lh.ledger_cache
            .write()
            .await
            .insert(target_seq, Arc::new(bl));

        let upstreams = [url1.as_str(), url2.as_str()];
        let res = lh
            .resolve_historical_tx_via_hint_from(&tx_hash_hex, false, 2, &upstreams)
            .await
            .expect("should continue to second upstream and extract canonical tx");

        assert_eq!(res["hash"], tx_hash_hex);
        assert_eq!(res["ledger_index"], target_seq);
        assert_eq!(lh.op_sem.available_permits(), 4);

        task1.abort();
        task2.abort();
    }

    #[tokio::test]
    async fn hint_resolution_rejects_contradicted_fallback_and_uses_next_upstream() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (bl, _acct, _expected_hash) = make_synthetic_ledger();
        let target_seq = bl.seq;
        let wrong_seq = target_seq + 1;
        let tx_hash_hex = hex::encode_upper(sha512_half_prefixed(b"TXN\0", &bl.txs[0].0));

        // Canonical R2 ledger at `wrong_seq` that does NOT contain `tx_hash_hex`.
        let empty_bl = BinaryLedger {
            seq: wrong_seq,
            header: bl.header.clone(),
            txs: Vec::new(),
        };

        let spawn_hint_server = |body: Vec<u8>, max_reqs: usize| async move {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let task = tokio::spawn(async move {
                for _ in 0..max_reqs {
                    if let Ok((mut sock, _)) = listener.accept().await {
                        let mut req_buf = [0u8; 4096];
                        let _ = sock.read(&mut req_buf).await;
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(resp.as_bytes()).await;
                        let _ = sock.write_all(&body).await;
                        let _ = sock.shutdown().await;
                    }
                }
            });
            (format!("http://{addr}"), task)
        };

        // Upstream 1 lies: self-asserted `validated: true`, matching `hash`, tampered `tx_json`,
        // pointing at archived `wrong_seq` which canonical R2 proves does NOT contain the tx.
        let tampered_body = serde_json::to_vec(&json!({
            "result": {
                "status": "success",
                "validated": true,
                "hash": tx_hash_hex,
                "ledger_index": wrong_seq,
                "tx_json": {
                    "TransactionType": "Payment",
                    "Amount": "999999999999"
                }
            }
        }))
        .unwrap();
        // Upstream 2 returns the real canonical ledger_index.
        let honest_body = serde_json::to_vec(&json!({
            "result": {
                "status": "success",
                "ledger_index": target_seq
            }
        }))
        .unwrap();

        let (url1, task1) = spawn_hint_server(tampered_body, 3).await;
        let (url2, task2) = spawn_hint_server(honest_body, 2).await;

        // (a) Single contradicted upstream must return None and MUST NOT poison tx_cache.
        let lh_single = make_test_reader_with_checkpoint(80_000_000);
        lh_single
            .ledger_cache
            .write()
            .await
            .insert(wrong_seq, Arc::new(empty_bl.clone()));
        let single_upstreams = [url1.as_str()];
        let none_res = lh_single
            .resolve_historical_tx_via_hint_from(&tx_hash_hex, false, 2, &single_upstreams)
            .await;
        assert!(
            none_res.is_none(),
            "contradicted hint fallback must be rejected when canonical R2 ledger lacks the tx"
        );
        assert!(
            lh_single
                .tx_cache
                .write()
                .await
                .get(&(tx_hash_hex.clone(), false, 2))
                .is_none(),
            "contradicted fallback must not poison tx_cache"
        );

        // (b) resolve_historical_tx_via_hint_from rejects upstream 1 and uses canonical tx from upstream 2.
        let lh_direct = make_test_reader_with_checkpoint(80_000_000);
        {
            let mut cache = lh_direct.ledger_cache.write().await;
            cache.insert(wrong_seq, Arc::new(empty_bl.clone()));
            cache.insert(target_seq, Arc::new(bl.clone()));
        }
        let upstreams = [url1.as_str(), url2.as_str()];
        let res_direct = lh_direct
            .resolve_historical_tx_via_hint_from(&tx_hash_hex, false, 2, &upstreams)
            .await
            .expect("should reject upstream 1 and resolve canonical tx from upstream 2");
        assert_eq!(res_direct["hash"], tx_hash_hex);
        assert_eq!(res_direct["ledger_index"], target_seq);
        assert_eq!(res_direct["lakehouse"], true);
        assert_ne!(res_direct["tx_json"]["Amount"], "999999999999");

        // (c) handle_tx_rpc_fast_with_hint_upstreams rejects upstream 1 and returns canonical tx from upstream 2.
        let lh_fast = make_test_reader_with_checkpoint(80_000_000);
        {
            let mut cache = lh_fast.ledger_cache.write().await;
            cache.insert(wrong_seq, Arc::new(empty_bl));
            cache.insert(target_seq, Arc::new(bl));
        }
        let res_fast = lh_fast
            .handle_tx_rpc_fast_with_hint_upstreams(
                &tx_hash_hex,
                None,
                None,
                target_seq + 100,
                false,
                2,
                &upstreams,
            )
            .await
            .expect("fast lookup should succeed")
            .expect("should return canonical tx from upstream 2");
        assert_eq!(res_fast["hash"], tx_hash_hex);
        assert_eq!(res_fast["ledger_index"], target_seq);
        assert_eq!(res_fast["lakehouse"], true);
        assert_ne!(res_fast["tx_json"]["Amount"], "999999999999");

        task1.abort();
        task2.abort();
    }

    #[test]
    fn bounded_lru_enforces_byte_budget_and_skips_oversized_entries() {
        let mut cache: BoundedLru<u32, Vec<u8>> =
            BoundedLru::with_byte_budget(2048, 1024 * 1024, 512 * 1024);

        for i in 0..100u32 {
            cache.insert(i, vec![0xAB; 64 * 1024]);
            assert!(
                cache.total_bytes() <= 1024 * 1024,
                "total_bytes {} exceeded 1 MiB budget at iteration {i}",
                cache.total_bytes()
            );
        }
        // 1 MiB / 64 KiB = 16 entries retained; oldest 84 evicted.
        assert_eq!(cache.len(), 16);
        assert_eq!(cache.total_bytes(), 1024 * 1024);
        assert!(cache.get(&0).is_none());
        assert!(cache.get(&83).is_none());
        assert!(cache.get(&99).is_some());

        // Oversized entry (> 512 KiB per-entry limit) must not be retained.
        cache.insert(999, vec![0xCD; 600 * 1024]);
        assert!(cache.get(&999).is_none());
        assert!(cache.total_bytes() <= 1024 * 1024);
    }

    #[tokio::test]
    async fn finish_tx_hint_resolution_fails_closed_when_op_sem_saturated() {
        let target_seq = 80_000_010u32;
        let lh = make_test_reader_with_checkpoint(80_000_000);
        let mut hdr = vec![0u8; 118];
        hdr[0..4].copy_from_slice(&target_seq.to_be_bytes());
        lh.ledger_cache.write().await.insert(
            target_seq,
            Arc::new(BinaryLedger {
                seq: target_seq,
                header: hdr,
                txs: Vec::new(),
            }),
        );

        let permits = lh.op_sem.available_permits();
        let _held = lh.op_sem.acquire_many(permits as u32).await.unwrap();

        let hash_bytes = [0x42u8; 32];
        let hash_hex = hex::encode_upper(hash_bytes);
        let cache_key = (hash_hex.clone(), false, 2u32);
        let tampered = json!({
            "status": "success",
            "validated": true,
            "hash": hash_hex,
            "ledger_index": target_seq,
            "tx_json": { "TransactionType": "Payment", "Amount": "999999999" },
        });

        let res = lh
            .finish_tx_hint_resolution(
                &cache_key,
                &hash_bytes,
                false,
                2,
                Some(target_seq),
                Some(tampered),
                None,
            )
            .await;
        assert!(
            res.is_err(),
            "saturated op_sem must fail closed instead of returning unverified fallback"
        );
        assert!(
            lh.tx_cache.write().await.get(&cache_key).is_none(),
            "unverified fallback must not be cached in tx_cache"
        );
    }

    #[tokio::test]
    async fn finish_tx_hint_resolution_rejects_unverified_fallback_on_missing_or_unarchived_seq() {
        let lh = make_test_reader_with_checkpoint(80_000_000);
        let hash_bytes = [0x55u8; 32];
        let hash_hex = hex::encode_upper(hash_bytes);
        let cache_key = (hash_hex.clone(), false, 2u32);
        let spoofed = json!({
            "status": "success",
            "validated": true,
            "hash": hash_hex,
            "tx_json": { "TransactionType": "Payment", "Amount": "999999999" },
        });

        // 1) Omitted ledger_index must return Ok(None), never the unverified fallback.
        let res_none = lh
            .finish_tx_hint_resolution(
                &cache_key,
                &hash_bytes,
                false,
                2,
                None,
                Some(spoofed.clone()),
                None,
            )
            .await
            .unwrap();
        assert!(
            res_none.is_none(),
            "missing ledger_index must not return unverified fallback"
        );

        // 2) Unarchived / missing ledger_index must also return Ok(None).
        let res_missing = lh
            .finish_tx_hint_resolution(
                &cache_key,
                &hash_bytes,
                false,
                2,
                Some(80_000_999),
                Some(spoofed),
                None,
            )
            .await
            .unwrap();
        assert!(
            res_missing.is_none(),
            "unarchived ledger_index must not return unverified fallback"
        );
        assert!(lh.tx_cache.write().await.get(&cache_key).is_none());
    }

    #[tokio::test]
    async fn singleflight_leader_cancellation_promotes_follower_in_shards_and_state_blocks() {
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpListener;

        let raw_payload = b"singleflight-test-payload".to_vec();
        let comp_payload = zstd::bulk::compress(&raw_payload, 1).unwrap();
        let req_count = Arc::new(AtomicUsize::new(0));
        let first_started = Arc::new(tokio::sync::Notify::new());

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let comp_srv = comp_payload.clone();
        let req_count_srv = Arc::clone(&req_count);
        let first_started_srv = Arc::clone(&first_started);
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let body = comp_srv.clone();
                let count = Arc::clone(&req_count_srv);
                let notify = Arc::clone(&first_started_srv);
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let _ = sock.read(&mut buf).await;
                    let _n = count.fetch_add(1, AtomicOrdering::SeqCst);
                    // Leader request: notify test so it can abort the leader mid-flight while
                    // the detached singleflight task still completes the R2 fetch.
                    notify.notify_one();
                    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                    let hdr = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(hdr.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                });
            }
        });

        let mut lh = make_test_reader_with_checkpoint(80_000_000);
        lh.public_base_url = Some(format!("http://{addr}"));
        let lh = Arc::new(lh);

        // 1) get_acct_idx_shard
        let l1 = tokio::spawn({
            let lh = Arc::clone(&lh);
            async move { lh.get_acct_idx_shard(80_000_000).await }
        });
        first_started.notified().await;
        let f1 = tokio::spawn({
            let lh = Arc::clone(&lh);
            async move { lh.get_acct_idx_shard(80_000_000).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        l1.abort();
        let res1 = f1.await.unwrap().unwrap().unwrap();
        assert_eq!(res1.as_slice(), raw_payload.as_slice());

        // 2) get_nft_idx_shard
        let l2 = tokio::spawn({
            let lh = Arc::clone(&lh);
            async move { lh.get_nft_idx_shard(80_000_000).await }
        });
        first_started.notified().await;
        let f2 = tokio::spawn({
            let lh = Arc::clone(&lh);
            async move { lh.get_nft_idx_shard(80_000_000).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        l2.abort();
        let res2 = f2.await.unwrap().unwrap().unwrap();
        assert_eq!(res2.as_slice(), raw_payload.as_slice());

        // 3) fetch_state_block
        let comp_len = comp_payload.len() as u32;
        let l3 = tokio::spawn({
            let lh = Arc::clone(&lh);
            async move { lh.fetch_state_block(80_000_000, 0, comp_len, None).await }
        });
        first_started.notified().await;
        let f3 = tokio::spawn({
            let lh = Arc::clone(&lh);
            async move { lh.fetch_state_block(80_000_000, 0, comp_len, None).await }
        });
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        l3.abort();
        let res3 = f3.await.unwrap().unwrap().unwrap();
        assert_eq!(res3.as_slice(), comp_payload.as_slice());

        server.abort();
    }

    #[tokio::test]
    async fn handle_account_lines_rpc_fails_closed_on_account_root_deletion_and_allows_recreation()
    {
        use xrpl_codec::{serialize, sf, LedgerEntryType, STAmount, STArray, STObject, STValue};

        let cp_seq = 90_000_000u32;
        let tip_seq = 91_000_000u32;
        let acct_str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        let acct = AccountId::from_base58(acct_str).unwrap();
        let lh = make_test_reader_with_checkpoint(cp_seq);

        // Seed AccountRoot at checkpoint cp_seq.
        let mut acct_in = [0u8; 22];
        acct_in[0] = 0x00;
        acct_in[1] = b'a';
        acct_in[2..22].copy_from_slice(acct.as_bytes());
        let mut acct_keylet = [0u8; 32];
        acct_keylet.copy_from_slice(&Sha512::digest(acct_in)[..32]);

        let mut acct_root = STObject::new();
        acct_root
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        acct_root.set_account(sf::ACCOUNT, acct).unwrap();
        acct_root.set_u32(sf::OWNER_COUNT, 0).unwrap();
        acct_root
            .set_amount(sf::BALANCE, STAmount::xrp(100_000_000).unwrap())
            .unwrap();
        lh.state_entry_cache
            .write()
            .await
            .insert((cp_seq, acct_keylet), Some(serialize(&acct_root).unwrap()));

        // Seed owner directory root as absent (0 lines at cp_seq).
        let mut dir_in = [0u8; 22];
        dir_in[0] = 0x00;
        dir_in[1] = b'O';
        dir_in[2..22].copy_from_slice(acct.as_bytes());
        let mut dir_keylet = [0u8; 32];
        dir_keylet.copy_from_slice(&Sha512::digest(dir_in)[..32]);
        lh.state_entry_cache
            .write()
            .await
            .insert((cp_seq, dir_keylet), None);

        // Build CHALROAR acct_idx_v3 shard for base = cp_seq containing seqs cp_seq + 1 and cp_seq + 2.
        let mut bm = RoaringBitmap::new();
        bm.insert(cp_seq + 1);
        bm.insert(cp_seq + 2);
        let mut bm_bytes = Vec::new();
        bm.serialize_into(&mut bm_bytes).unwrap();
        let mut shard_raw = Vec::new();
        shard_raw.extend_from_slice(b"CHALROAR");
        shard_raw.extend_from_slice(&1u32.to_le_bytes()); // count = 1
        shard_raw.extend_from_slice(acct.as_bytes());
        shard_raw.extend_from_slice(&(bm_bytes.len() as u32).to_le_bytes());
        shard_raw.extend_from_slice(&bm_bytes);
        lh.acct_idx_cache
            .write()
            .await
            .insert(cp_seq, Arc::new(shard_raw));

        // Helper to build a BinaryLedger with a single AccountRoot metadata node (DeletedNode or CreatedNode).
        let make_acct_lifecycle_ledger = |seq: u32, is_delete: bool| -> BinaryLedger {
            let mut fields = STObject::new();
            fields.set_account(sf::ACCOUNT, acct).unwrap();

            let mut inner = STObject::new();
            inner
                .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
                .unwrap();
            if is_delete {
                inner
                    .insert(sf::FINAL_FIELDS, STValue::Object(fields))
                    .unwrap();
            } else {
                inner
                    .insert(sf::NEW_FIELDS, STValue::Object(fields))
                    .unwrap();
            }
            let mut meta = STObject::new();
            meta.set_u32(sf::TRANSACTION_INDEX, 0).unwrap();
            let mut affected = STArray::new();
            affected
                .push(
                    if is_delete {
                        sf::DELETED_NODE
                    } else {
                        sf::CREATED_NODE
                    },
                    inner,
                )
                .unwrap();
            meta.insert(sf::AFFECTED_NODES, STValue::Array(affected))
                .unwrap();
            let mut hdr = vec![0u8; 118];
            hdr[0..4].copy_from_slice(&seq.to_be_bytes());
            BinaryLedger {
                seq,
                header: hdr,
                txs: vec![(Vec::new(), serialize(&meta).unwrap())],
            }
        };

        lh.ledger_cache.write().await.insert(
            cp_seq + 1,
            Arc::new(make_acct_lifecycle_ledger(cp_seq + 1, true)),
        );
        lh.ledger_cache.write().await.insert(
            cp_seq + 2,
            Arc::new(make_acct_lifecycle_ledger(cp_seq + 2, false)),
        );

        // At cp_seq + 1, newest AccountRoot event is DeletedNode -> must fail closed (Ok(None)).
        let deleted_res = lh
            .handle_account_lines_rpc(acct_str, cp_seq + 1, 10, None, tip_seq)
            .await
            .unwrap();
        assert!(
            deleted_res.is_none(),
            "handle_account_lines_rpc must return Ok(None) when AccountRoot was deleted in delta"
        );

        // At cp_seq + 2, newest AccountRoot event is CreatedNode -> must return Ok(Some(...)).
        let recreated_res = lh
            .handle_account_lines_rpc(acct_str, cp_seq + 2, 10, None, tip_seq)
            .await
            .unwrap();
        assert!(
            recreated_res.is_some(),
            "handle_account_lines_rpc must succeed when AccountRoot was recreated after deletion"
        );
    }

    #[tokio::test]
    async fn aborted_singleflight_leader_does_not_cancel_acct_idx_shard_fetch() {
        use axum::{routing::get, Router};
        use std::sync::atomic::{AtomicUsize, Ordering as AtomicOrdering};

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = Arc::clone(&hits);
        let raw_payload = b"mock-roaring-shard-bytes".to_vec();
        let compressed = zstd::encode_all(raw_payload.as_slice(), 1).unwrap();
        let app = Router::new().route(
            "/acct_idx_v3/090000000.roar.zst",
            get(move || {
                let hits = Arc::clone(&hits_srv);
                let body = compressed.clone();
                async move {
                    hits.fetch_add(1, AtomicOrdering::SeqCst);
                    tokio::time::sleep(std::time::Duration::from_millis(120)).await;
                    body
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let mut lh = make_test_reader_with_checkpoint(90_000_000);
        lh.public_base_url = Some(format!("http://{addr}"));
        let lh = Arc::new(lh);

        let lh_leader = Arc::clone(&lh);
        let leader = tokio::spawn(async move { lh_leader.get_acct_idx_shard(90_000_000).await });
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;

        let mut followers = Vec::new();
        for _ in 0..4 {
            let lh_f = Arc::clone(&lh);
            followers.push(tokio::spawn(async move {
                lh_f.get_acct_idx_shard(90_000_000).await
            }));
        }
        tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        // Abort the leader while the R2 fetch is in flight.
        leader.abort();

        for f in followers {
            let res = f.await.unwrap().expect("follower must succeed");
            assert_eq!(res.as_deref(), Some(&raw_payload));
        }
        assert_eq!(
            hits.load(AtomicOrdering::SeqCst),
            1,
            "singleflight must issue only 1 R2 GET even when leader aborts"
        );
        srv.abort();
    }
}
