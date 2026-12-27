//! In-process XRPL transaction simulation, ephemeral Mainnet-fork sandboxes, and key-free signing handoff.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use rand::RngCore;
use serde_json::{json, Value};
use xrpl_codec::{deserialize, serialize, serialize_for_signing, sf, STObject};
use xrpl_crypto::{sha512_half, AccountId, Hash256, HashPrefix};
use xrpl_shamap::LedgerHeader;
use xrpl_tx_engine::{
    create_account_root, ApplyFlags, FeeSettings, Keylet, OpenView, ReadView, Rules, StateBacking,
    TransactionEngine, TxEngineError,
};

use crate::rpc_client::{RpcClient, RpcClientError};

const MAX_SANDBOXES: usize = 32;
const SANDBOX_TTL: Duration = Duration::from_secs(30 * 60);
/// Maximum number of accounts that may be funded in a single sandbox `create` call.
pub const MAX_FUND_ACCOUNTS: usize = 16;
/// Maximum number of transactions that may be executed in a single sandbox `exec` call.
pub const MAX_EXEC_TXS: usize = 32;
/// Maximum cumulative transactions permitted over the lifetime of a single sandbox.
pub const MAX_CUMULATIVE_SANDBOX_TXS: u64 = 256;
/// Maximum number of entries cached in [`RpcLazyBacking`].
pub const MAX_BACKING_CACHE_ENTRIES: usize = 4_096;
/// Default safety cap on transaction `Fee` (`1 XRP` = `1,000,000` drops) unless `allow_high_fee: true`.
pub const MAX_SAFE_FEE_DROPS: u64 = 1_000_000;
/// Default `LastLedgerSequence` horizon added above the validated ledger sequence (`+20`).
pub const DEFAULT_LAST_LEDGER_OFFSET: u32 = 20;

/// Lazy read-through [`StateBacking`] that fetches live SLEs from a Challenger/`xrpld` RPC
/// node at a pinned ledger sequence/hash and caches them in RAM.
#[derive(Debug)]
pub struct RpcLazyBacking {
    rpc: Option<RpcClient>,
    ledger_seq: u32,
    root_hash: [u8; 32],
    cache: RwLock<HashMap<[u8; 32], Option<Vec<u8>>>>,
    sticky_error: Arc<Mutex<Option<String>>>,
}

impl RpcLazyBacking {
    /// Creates a lazy backing pinned to `ledger_seq` on `rpc`.
    #[must_use]
    pub fn new(rpc: Option<RpcClient>, ledger_seq: u32, root_hash: [u8; 32]) -> Self {
        Self {
            rpc,
            ledger_seq,
            root_hash,
            cache: RwLock::new(HashMap::new()),
            sticky_error: Arc::new(Mutex::new(None)),
        }
    }

    /// Pre-populates a raw SLE into the backing cache (useful for offline tests).
    pub fn seed_raw(&self, key: [u8; 32], bytes: Vec<u8>) {
        if let Ok(mut g) = self.cache.write() {
            if g.len() < MAX_BACKING_CACHE_ENTRIES || g.contains_key(&key) {
                g.insert(key, Some(bytes));
            }
        }
    }

    /// Returns any sticky upstream RPC failure recorded during lazy `get()` or `succ()` calls.
    #[must_use]
    pub fn sticky_error(&self) -> Option<String> {
        self.sticky_error.lock().ok().and_then(|g| g.clone())
    }

    /// Clears and returns any previously recorded sticky RPC error.
    pub fn take_sticky_error(&self) -> Option<String> {
        self.sticky_error.lock().ok().and_then(|mut g| g.take())
    }

    fn record_error(&self, msg: impl Into<String>) {
        if let Ok(mut g) = self.sticky_error.lock() {
            if g.is_none() {
                *g = Some(msg.into());
            }
        }
    }

    /// Returns whether `key` is currently cached in RAM (for diagnostics and tests).
    #[must_use]
    pub fn is_cached(&self, key: &[u8; 32]) -> bool {
        self.cache.read().ok().is_some_and(|g| g.contains_key(key))
    }
}

impl StateBacking for RpcLazyBacking {
    fn get(&self, key: &[u8; 32]) -> Result<Option<Vec<u8>>, TxEngineError> {
        if let Ok(g) = self.cache.read() {
            if let Some(cached) = g.get(key) {
                return Ok(cached.clone());
            }
        }
        let Some(rpc) = &self.rpc else {
            return Ok(None);
        };
        let index_hex = hex::encode_upper(key);
        let fetched = match rpc.call_blocking(
            "ledger_entry",
            json!({
                "index": index_hex,
                "ledger_index": self.ledger_seq,
                "binary": true,
            }),
        ) {
            Ok(res) => {
                if let Some(hex_str) = res.get("node_binary").and_then(Value::as_str) {
                    let bytes = hex::decode(hex_str).map_err(|_| {
                        self.record_error(
                            "upstream ledger_entry returned invalid hex in node_binary",
                        );
                        TxEngineError::InvalidViewOperation(
                            "upstream ledger_entry invalid node_binary",
                        )
                    })?;
                    Some(bytes)
                } else if let Some(node_json) = res.get("node") {
                    let sle = STObject::from_json(node_json).map_err(|_| {
                        self.record_error("upstream ledger_entry returned unparseable node JSON");
                        TxEngineError::InvalidViewOperation(
                            "upstream ledger_entry invalid node JSON",
                        )
                    })?;
                    let bytes = serialize(&sle).map_err(|_| {
                        self.record_error("upstream ledger_entry node serialization failed");
                        TxEngineError::InvalidViewOperation(
                            "upstream ledger_entry node serialize failed",
                        )
                    })?;
                    Some(bytes)
                } else {
                    self.record_error("upstream ledger_entry missing node_binary");
                    return Err(TxEngineError::InvalidViewOperation(
                        "upstream ledger_entry missing node_binary",
                    ));
                }
            }
            Err(RpcClientError::Rpc { code, .. }) if code == "entryNotFound" => None,
            Err(err) => {
                self.record_error(format!("upstream ledger_entry RPC error: {err}"));
                return Err(TxEngineError::InvalidViewOperation(
                    "upstream ledger_entry RPC error",
                ));
            }
        };
        if let Ok(mut g) = self.cache.write() {
            if g.len() < MAX_BACKING_CACHE_ENTRIES || g.contains_key(key) {
                g.insert(*key, fetched.clone());
            }
        }
        Ok(fetched)
    }

    fn succ(&self, key: &[u8; 32], limit: Option<&[u8; 32]>) -> Option<[u8; 32]> {
        if self.sticky_error().is_some() {
            return None;
        }
        let cached_best = self.cache.read().ok().and_then(|g| {
            g.iter()
                .filter_map(|(k, v)| v.as_ref().map(|_| *k))
                .filter(|k| k > key && limit.is_none_or(|lim| k < lim))
                .min()
        });
        let Some(rpc) = &self.rpc else {
            return cached_best;
        };

        let mut params = json!({
            "ledger_index": self.ledger_seq,
            "binary": true,
            "limit": 64,
        });
        if *key != [0u8; 32] {
            params["marker"] = Value::String(hex::encode_upper(key));
        }

        match rpc.call_blocking("ledger_data", params) {
            Ok(res) => {
                let Some(state_arr) = res.get("state").and_then(Value::as_array) else {
                    self.record_error("upstream ledger_data missing state array");
                    return None;
                };
                let mut rpc_best: Option<[u8; 32]> = None;
                let mut parsed_items: Vec<([u8; 32], Vec<u8>)> =
                    Vec::with_capacity(state_arr.len());
                for item in state_arr {
                    let Some(idx_str) = item.get("index").and_then(Value::as_str) else {
                        self.record_error("upstream ledger_data entry missing index");
                        return None;
                    };
                    let Ok(idx_bytes) = hex::decode(idx_str) else {
                        self.record_error("upstream ledger_data entry has invalid hex index");
                        return None;
                    };
                    let Ok(entry_key): Result<[u8; 32], _> = idx_bytes.try_into() else {
                        self.record_error("upstream ledger_data entry index is not 32 bytes");
                        return None;
                    };
                    let Some(data_str) = item.get("data").and_then(Value::as_str) else {
                        self.record_error("upstream ledger_data entry missing binary data");
                        return None;
                    };
                    let Ok(data_bytes) = hex::decode(data_str) else {
                        self.record_error("upstream ledger_data entry has invalid binary data");
                        return None;
                    };
                    if entry_key > *key
                        && limit.is_none_or(|lim| entry_key < *lim)
                        && rpc_best.is_none_or(|cur| entry_key < cur)
                    {
                        rpc_best = Some(entry_key);
                    }
                    parsed_items.push((entry_key, data_bytes));
                }
                if let Ok(mut g) = self.cache.write() {
                    for (k, v) in parsed_items {
                        if g.len() < MAX_BACKING_CACHE_ENTRIES || g.contains_key(&k) {
                            g.insert(k, Some(v));
                        }
                    }
                }
                match (cached_best, rpc_best) {
                    (Some(a), Some(b)) => Some(a.min(b)),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                }
            }
            Err(err) => {
                self.record_error(format!("upstream ledger_data RPC error: {err}"));
                None
            }
        }
    }

    fn root_hash(&self) -> [u8; 32] {
        self.root_hash
    }
}

/// Snapshot metadata fetched from the live node when initializing a simulation or fork.
#[derive(Debug, Clone)]
pub struct LiveTip {
    /// Validated ledger sequence number.
    pub seq: u32,
    /// Validated ledger hash.
    pub hash: Hash256,
    /// Close time (Ripple epoch seconds).
    pub close_time: u32,
    /// Base fee in drops.
    pub base_fee_drops: u64,
    /// Live escalated open-ledger fee in drops (from `fee` RPC or `base_fee_xrp * load_factor`).
    pub open_ledger_fee_drops: u64,
    /// Base reserve in drops.
    pub reserve_base_drops: u64,
    /// Owner reserve increment in drops.
    pub reserve_inc_drops: u64,
    /// Optional XRPL `NetworkID` reported by `server_info`.
    pub network_id: Option<u32>,
}

impl Default for LiveTip {
    fn default() -> Self {
        Self {
            seq: 1,
            hash: Hash256([0u8; 32]),
            close_time: 800_000_000,
            base_fee_drops: 10,
            open_ledger_fee_drops: 10,
            reserve_base_drops: 1_000_000,
            reserve_inc_drops: 200_000,
            network_id: None,
        }
    }
}

fn amount_xrp_drops(amount: xrpl_codec::STAmount) -> Option<i64> {
    match amount {
        xrpl_codec::STAmount::Xrp { drops, negative } => {
            let signed = i64::try_from(drops).ok()?;
            Some(if negative { -signed } else { signed })
        }
        _ => None,
    }
}

impl LiveTip {
    /// Builds a [`LedgerHeader`] representing this live tip.
    #[must_use]
    pub fn to_header(&self) -> LedgerHeader {
        LedgerHeader {
            ledger_seq: self.seq,
            drops: 99_985_000_000_000_000,
            parent_hash: [0u8; 32],
            tx_hash: [0u8; 32],
            account_hash: [0u8; 32],
            parent_close_time: self.close_time.saturating_sub(4),
            close_time: self.close_time,
            close_time_resolution: 10,
            close_flags: 0,
            hash: self.hash.0,
            accepted: true,
            validated: true,
        }
    }

    /// Builds [`FeeSettings`] matching this live tip.
    #[must_use]
    pub fn to_fees(&self) -> FeeSettings {
        FeeSettings {
            base_drops: self.base_fee_drops,
            reserve_base_drops: self.reserve_base_drops,
            reserve_increment_drops: self.reserve_inc_drops,
            reference_fee_units: 256,
        }
    }
}

/// Fetches the current validated ledger tip metadata from the backing RPC node.
pub async fn fetch_live_tip(rpc: &RpcClient) -> Result<LiveTip, String> {
    let info = rpc
        .call("server_info", json!({}))
        .await
        .map_err(|e| format!("failed to fetch live tip: {e}"))?;
    let node_info = info
        .get("info")
        .ok_or_else(|| "server_info missing `info` object".to_owned())?;
    let vl = node_info
        .get("validated_ledger")
        .and_then(Value::as_object)
        .ok_or_else(|| "node has no validated_ledger object yet".to_owned())?;
    let seq = vl
        .get("seq")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .filter(|&s| s > 0)
        .ok_or_else(|| "validated_ledger missing valid non-zero `seq`".to_owned())?;
    let hash = vl
        .get("hash")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<Hash256>().ok())
        .filter(|h| *h != Hash256([0u8; 32]))
        .ok_or_else(|| "validated_ledger missing valid 32-byte `hash`".to_owned())?;
    let close_time = match vl.get("close_time").and_then(Value::as_u64) {
        Some(n) => Some(n),
        None => rpc
            .call(
                "ledger",
                json!({ "ledger_hash": hex::encode_upper(hash.as_bytes()) }),
            )
            .await
            .map_err(|e| format!("failed to fetch validated ledger close_time: {e}"))?
            .pointer("/ledger/close_time")
            .and_then(Value::as_u64),
    }
    .and_then(|n| u32::try_from(n).ok())
    .filter(|&n| n > 0)
    .ok_or_else(|| "validated ledger missing valid `close_time`".to_owned())?;
    let base_fee_xrp = vl
        .get("base_fee_xrp")
        .and_then(Value::as_f64)
        .unwrap_or(0.00001);
    let load_factor = node_info
        .get("load_factor")
        .and_then(Value::as_f64)
        .unwrap_or(1.0)
        .max(1.0);
    let reserve_base_xrp = vl
        .get("reserve_base_xrp")
        .and_then(Value::as_f64)
        .unwrap_or(1.0);
    let reserve_inc_xrp = vl
        .get("reserve_inc_xrp")
        .and_then(Value::as_f64)
        .unwrap_or(0.2);
    let network_id = node_info
        .get("network_id")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok());

    let base_fee_drops = ((base_fee_xrp * 1_000_000.0).round() as u64).max(1);
    let mut open_ledger_fee_drops =
        ((base_fee_xrp * load_factor * 1_000_000.0).round() as u64).max(base_fee_drops);
    if let Ok(fee_res) = rpc.call("fee", json!({})).await {
        if let Some(open_fee) = fee_res
            .get("drops")
            .and_then(|d| d.get("open_ledger_fee").or_else(|| d.get("minimum_fee")))
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<u64>().ok())
        {
            open_ledger_fee_drops = open_fee.max(base_fee_drops);
        }
    }

    Ok(LiveTip {
        seq,
        hash,
        close_time,
        base_fee_drops,
        open_ledger_fee_drops,
        reserve_base_drops: (reserve_base_xrp * 1_000_000.0).round() as u64,
        reserve_inc_drops: (reserve_inc_xrp * 1_000_000.0).round() as u64,
        network_id,
    })
}

/// Normalizes a user/LLM transaction JSON object: fills `Fee`, `Sequence` (from view),
/// `LastLedgerSequence` (`view.seq() + 20`), and placeholder `SigningPubKey` if missing so
/// `STObject::from_json` and `DRY_RUN` succeed, and rejects `Fee > 1_000_000` drops unless
/// `allow_high_fee: true` is passed.
pub fn normalize_tx_json(
    tx_json: &Value,
    view: &OpenView,
    default_fee_drops: u64,
) -> Result<Value, String> {
    let validated_seq = view.seq().saturating_sub(1).max(1);
    normalize_tx_json_with_network(tx_json, view, default_fee_drops, validated_seq, None)
}

fn normalize_tx_json_with_network(
    tx_json: &Value,
    view: &OpenView,
    default_fee_drops: u64,
    validated_seq: u32,
    network_id: Option<u32>,
) -> Result<Value, String> {
    let mut obj = tx_json
        .as_object()
        .cloned()
        .ok_or_else(|| "tx_json must be a JSON object".to_owned())?;

    // Normalize RPC v2 `DeliverMax` alias -> `Amount`, rejecting conflicting values.
    if let Some(deliver_max) = obj.remove("DeliverMax") {
        match obj.get("Amount") {
            Some(amount) if amount != &deliver_max => {
                return Err(
                    "tx_json specifies both `Amount` and `DeliverMax` with different values"
                        .to_owned(),
                );
            }
            Some(_) => {}
            None => {
                obj.insert("Amount".to_owned(), deliver_max);
            }
        }
    }

    let allow_high_fee = obj
        .remove("allow_high_fee")
        .and_then(|v| v.as_bool())
        .unwrap_or(false);

    if !obj.contains_key("TransactionType") {
        return Err("missing required field `TransactionType`".to_owned());
    }
    let acct_str = obj
        .get("Account")
        .and_then(Value::as_str)
        .ok_or_else(|| "missing required field `Account`".to_owned())?
        .to_owned();
    let acct_id = AccountId::from_base58(&acct_str)
        .map_err(|_| format!("invalid `Account` address `{acct_str}`"))?;

    if !obj.contains_key("Fee") {
        let capped_default = if allow_high_fee {
            default_fee_drops
        } else {
            default_fee_drops.min(MAX_SAFE_FEE_DROPS)
        };
        obj.insert("Fee".to_owned(), Value::String(capped_default.to_string()));
    }

    let fee_drops: u64 = match obj.get("Fee") {
        Some(Value::String(s)) => s
            .parse::<u64>()
            .map_err(|_| format!("invalid `Fee` drops string `{s}`"))?,
        Some(Value::Number(n)) => {
            let d = n
                .as_u64()
                .ok_or_else(|| "invalid `Fee` drops integer".to_owned())?;
            obj.insert("Fee".to_owned(), Value::String(d.to_string()));
            d
        }
        _ => return Err("`Fee` must be a drops string or non-negative integer".to_owned()),
    };
    if !allow_high_fee && fee_drops > MAX_SAFE_FEE_DROPS {
        return Err(format!(
            "Fee {fee_drops} drops exceeds 1 XRP ({MAX_SAFE_FEE_DROPS} drops) safety cap; pass `allow_high_fee: true` to override"
        ));
    }

    if !obj.contains_key("Sequence") && !obj.contains_key("TicketSequence") {
        let key = Keylet::account(&acct_id);
        let seq = view
            .read(&key)
            .map_err(|e| format!("failed to read account state: {e}"))?
            .and_then(|sle| sle.get_u32(&sf::SEQUENCE))
            .unwrap_or(1);
        obj.insert("Sequence".to_owned(), Value::from(seq));
    }
    if obj.get("LastLedgerSequence") == Some(&Value::Null) {
        obj.remove("LastLedgerSequence");
    } else if !obj.contains_key("LastLedgerSequence") {
        obj.insert(
            "LastLedgerSequence".to_owned(),
            Value::from(validated_seq.saturating_add(DEFAULT_LAST_LEDGER_OFFSET)),
        );
    }
    if let Some(nid) = network_id {
        if nid > 1024 && !obj.contains_key("NetworkID") {
            obj.insert("NetworkID".to_owned(), Value::from(nid));
        }
    }
    if !obj.contains_key("SigningPubKey") {
        obj.insert("SigningPubKey".to_owned(), Value::String(String::new()));
    }
    Ok(Value::Object(obj))
}

/// Summarizes before/after account XRP balance diffs from dirty mutations in `view`.
fn summarize_account_diffs(backing: &RpcLazyBacking, view: &OpenView) -> Vec<Value> {
    let Ok(mutations) = view.dirty_mutations() else {
        return Vec::new();
    };
    let mut diffs = Vec::new();
    for (key, after_bytes) in mutations {
        let before_sle = backing
            .get(&key.0)
            .ok()
            .flatten()
            .and_then(|b| deserialize(&b).ok());
        let after_sle = after_bytes.as_deref().and_then(|b| deserialize(b).ok());

        let ledger_entry_type = after_sle
            .as_ref()
            .or(before_sle.as_ref())
            .and_then(|s| s.get_u16(&sf::LEDGER_ENTRY_TYPE));

        // AccountRoot = 0x0061 (97)
        if ledger_entry_type == Some(0x0061) {
            let acct = after_sle
                .as_ref()
                .or(before_sle.as_ref())
                .and_then(|s| s.get_account(&sf::ACCOUNT))
                .map(|a| a.to_base58())
                .unwrap_or_else(|| key.to_string());
            let before_drops = before_sle
                .as_ref()
                .and_then(|s| s.get_amount(&sf::BALANCE))
                .and_then(amount_xrp_drops);
            let after_drops = after_sle
                .as_ref()
                .and_then(|s| s.get_amount(&sf::BALANCE))
                .and_then(amount_xrp_drops);
            let delta_drops = match (before_drops, after_drops) {
                (Some(b), Some(a)) => Some(a - b),
                (None, Some(a)) => Some(a),
                (Some(b), None) => Some(-b),
                (None, None) => None,
            };
            diffs.push(json!({
                "type": "AccountRoot",
                "account": acct,
                "before_xrp": before_drops.map(|d| d as f64 / 1_000_000.0),
                "after_xrp": after_drops.map(|d| d as f64 / 1_000_000.0),
                "delta_xrp": delta_drops.map(|d| d as f64 / 1_000_000.0),
                "before_drops": before_drops,
                "after_drops": after_drops,
                "delta_drops": delta_drops,
            }));
        } else {
            diffs.push(json!({
                "type": format!("SLE(0x{:04X})", ledger_entry_type.unwrap_or(0)),
                "index": key.to_string(),
                "action": match (before_sle.is_some(), after_sle.is_some()) {
                    (false, true) => "created",
                    (true, true) => "modified",
                    (true, false) => "deleted",
                    (false, false) => "unchanged",
                },
            }));
        }
    }
    diffs
}

/// Synthetic 33-byte Ed25519 public key used to authorize unsigned transactions inside
/// isolated ephemeral sandboxes via `RegularKey` + `ApplyFlags::PREVERIFIED_SIG`.
const SANDBOX_SIGNER_PUBKEY: [u8; 33] = [
    0xED, 0x04, 0xEE, 0xC3, 0x18, 0xD6, 0xB1, 0x5C, 0x51, 0x2E, 0xF2, 0x6C, 0x8D, 0x12, 0x71, 0xE2,
    0x2F, 0x3F, 0x55, 0x2F, 0x54, 0x2C, 0x2F, 0x67, 0xB1, 0xB0, 0x36, 0xCD, 0x24, 0xDC, 0x2D, 0x1D,
    0xAE,
];

fn sandbox_signer_account_id() -> AccountId {
    AccountId::from_public_key(&SANDBOX_SIGNER_PUBKEY)
}

/// Extracts human-readable account/object diffs from canonical `TransactionMetaData`.
fn extract_diffs_from_meta(meta: Option<&xrpl_tx_engine::TransactionMetaData>) -> Vec<Value> {
    let Some(m) = meta else {
        return Vec::new();
    };
    let Ok(bytes) = m.to_bytes() else {
        return Vec::new();
    };
    let Ok(obj) = deserialize(&bytes) else {
        return Vec::new();
    };
    let Ok(meta_json) = obj.to_json() else {
        return Vec::new();
    };
    let Some(nodes) = meta_json.get("AffectedNodes").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut diffs = Vec::new();
    for node in nodes {
        let (action, inner) = if let Some(v) = node.get("CreatedNode") {
            ("created", v)
        } else if let Some(v) = node.get("ModifiedNode") {
            ("modified", v)
        } else if let Some(v) = node.get("DeletedNode") {
            ("deleted", v)
        } else {
            continue;
        };
        let entry_type = inner
            .get("LedgerEntryType")
            .and_then(Value::as_str)
            .unwrap_or("Unknown");
        if entry_type == "AccountRoot" {
            let fields = inner.get("NewFields").or_else(|| inner.get("FinalFields"));
            let prev = inner.get("PreviousFields");
            let acct = fields
                .and_then(|f| f.get("Account"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let after_drops: Option<i64> = fields
                .and_then(|f| f.get("Balance"))
                .and_then(Value::as_str)
                .and_then(|s| s.parse().ok());
            let before_drops: Option<i64> = prev
                .and_then(|f| f.get("Balance"))
                .and_then(Value::as_str)
                .and_then(|s| s.parse().ok());
            let delta_drops = match (before_drops, after_drops) {
                (Some(b), Some(a)) => Some(a - b),
                (None, Some(a)) if action == "created" => Some(a),
                _ => None,
            };
            diffs.push(json!({
                "type": "AccountRoot",
                "action": action,
                "account": acct,
                "before_drops": before_drops,
                "after_drops": after_drops,
                "delta_drops": delta_drops,
                "before_xrp": before_drops.map(|d| d as f64 / 1_000_000.0),
                "after_xrp": after_drops.map(|d| d as f64 / 1_000_000.0),
                "delta_xrp": delta_drops.map(|d| d as f64 / 1_000_000.0),
            }));
        } else {
            diffs.push(json!({
                "type": entry_type,
                "action": action,
                "index": inner.get("LedgerIndex"),
            }));
        }
    }
    diffs
}

/// Simulates a single transaction in-process against a lazy snapshot of `tip` using `xrpl-tx-engine`.
pub fn simulate_tx_sync(
    rpc: Option<RpcClient>,
    tip: &LiveTip,
    tx_json: &Value,
    pre_seed: Option<&[(AccountId, u64)]>,
) -> Result<Value, String> {
    crate::policy::reject_forbidden_secrets(tx_json)?;
    let backing = Arc::new(RpcLazyBacking::new(rpc, tip.seq, [0u8; 32]));
    let header = tip.to_header();
    let mut view = OpenView::new_open_backed(
        &header,
        Arc::clone(&backing) as Arc<dyn StateBacking>,
        Rules::mainnet_defaults(),
        tip.to_fees(),
    );
    if let Some(accounts) = pre_seed {
        for (acct_id, drops) in accounts {
            let sle = create_account_root(*acct_id, *drops, 1)
                .map_err(|e| format!("failed to seed account: {e}"))?;
            let _ = view.raw_insert(Keylet::account(acct_id).key, &sle);
        }
    }
    let default_fee = tip.open_ledger_fee_drops.max(tip.base_fee_drops);
    let normalized =
        normalize_tx_json_with_network(tx_json, &view, default_fee, tip.seq, tip.network_id)?;
    if let Some(err) = backing.sticky_error() {
        return Err(format!(
            "simulation aborted due to upstream RPC failure: {err}"
        ));
    }
    let tx_obj = STObject::from_json(&normalized)
        .map_err(|e| format!("failed to parse transaction JSON: {e}"))?;

    let flags = ApplyFlags::DRY_RUN | ApplyFlags::PREVERIFIED_SIG;
    let outcome = TransactionEngine::new()
        .with_network_id(tip.network_id.unwrap_or(0))
        .apply(&mut view, &tx_obj, flags)
        .map_err(|e| format!("tx engine error: {e}"))?;
    if let Some(err) = backing.sticky_error() {
        return Err(format!(
            "simulation aborted due to upstream RPC failure: {err}"
        ));
    }

    let diffs = extract_diffs_from_meta(outcome.meta.as_ref());
    Ok(json!({
        "simulated": true,
        "ledger_seq": tip.seq,
        "ledger_hash": tip.hash.to_string(),
        "engine_result": outcome.ter.to_string(),
        "engine_result_code": outcome.ter.code(),
        "success": outcome.ter.is_tes_success(),
        "applied": outcome.applied,
        "fee_drops": normalized.get("Fee").and_then(Value::as_str).unwrap_or("10"),
        "normalized_tx": normalized,
        "state_diffs": diffs,
    }))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SigningKeyType {
    Secp256k1,
    Ed25519,
}

/// Validates and classifies a caller-supplied 33-byte `SigningPubKey` (including curve-point check).
fn classify_signing_pub_key(tx_json: &Value) -> Option<SigningKeyType> {
    let pk_hex = tx_json.get("SigningPubKey").and_then(Value::as_str)?;
    if pk_hex.len() != 66 {
        return None;
    }
    let bytes = hex::decode(pk_hex).ok()?;
    let pk = xrpl_crypto::PublicKey::from_slice(&bytes).ok()?;
    match pk.key_type() {
        xrpl_crypto::KeyType::Ed25519 => Some(SigningKeyType::Ed25519),
        xrpl_crypto::KeyType::Secp256k1 => Some(SigningKeyType::Secp256k1),
    }
}

/// Validates, simulates, and builds a key-free signing handoff package for a human wallet.
pub fn prepare_tx_sync(
    rpc: Option<RpcClient>,
    tip: &LiveTip,
    tx_json: &Value,
    pre_seed: Option<&[(AccountId, u64)]>,
) -> Result<Value, String> {
    // Reject if caller accidentally passed a secret/seed field anywhere in tx_json.
    crate::policy::reject_forbidden_secrets(tx_json)?;

    let sim = simulate_tx_sync(rpc, tip, tx_json, pre_seed)?;
    let normalized = sim["normalized_tx"].clone();
    let key_type = classify_signing_pub_key(tx_json);

    let mut xaman_tx = normalized;
    if let Some(m) = xaman_tx.as_object_mut() {
        if key_type.is_none() {
            m.remove("SigningPubKey");
        }
        m.remove("TxnSignature");
    }

    let tx_obj = STObject::from_json(&xaman_tx).map_err(|e| format!("encode tx failed: {e}"))?;
    let unsigned_blob =
        serialize(&tx_obj).map_err(|e| format!("binary serialization failed: {e}"))?;

    let signing_info = match key_type {
        Some(kt) => {
            let signing_bytes = serialize_for_signing(&tx_obj)
                .map_err(|e| format!("signing serialization failed: {e}"))?;
            let mut prefixed = Vec::with_capacity(4 + signing_bytes.len());
            prefixed.extend_from_slice(&HashPrefix::TxSign.as_bytes());
            prefixed.extend_from_slice(&signing_bytes);
            let (alg, digest_hex) = match kt {
                SigningKeyType::Secp256k1 => {
                    ("secp256k1", hex::encode_upper(sha512_half(&prefixed)))
                }
                SigningKeyType::Ed25519 => ("ed25519", hex::encode_upper(&prefixed)),
            };
            Some((alg, digest_hex))
        }
        None => None,
    };

    let mut resp = json!({
        "ready_to_sign": sim["success"].as_bool().unwrap_or(false),
        "simulation": sim,
        "unsigned_tx_json": xaman_tx,
        "unsigned_tx_blob_hex": hex::encode_upper(&unsigned_blob),
        "handoff": {
            "xaman_payload": { "txjson": xaman_tx },
            "warning": "Review the simulation state_diffs carefully and sign only in your own wallet (Xaman, Crossmark, Ledger, or offline signer). Never share seeds with an LLM."
        }
    });
    if let (Some(obj), Some((alg, digest_hex))) = (resp.as_object_mut(), signing_info) {
        obj.insert(
            "signing_algorithm".to_owned(),
            Value::String(alg.to_owned()),
        );
        obj.insert("signing_digest_hex".to_owned(), Value::String(digest_hex));
    }
    Ok(resp)
}

struct ForkSandbox {
    id: String,
    tip: LiveTip,
    backing: Arc<RpcLazyBacking>,
    view: OpenView,
    tx_count: u64,
    closed_ledgers: u32,
    created_at: Instant,
    last_used: Instant,
}

/// Manages ephemeral Mainnet-fork sandboxes for multi-step LLM code & strategy execution.
#[derive(Debug, Default)]
pub struct SandboxManager {
    inner: Mutex<HashMap<String, Arc<Mutex<ForkSandbox>>>>,
}

impl std::fmt::Debug for ForkSandbox {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForkSandbox")
            .field("id", &self.id)
            .field("tip_seq", &self.tip.seq)
            .field("tx_count", &self.tx_count)
            .finish()
    }
}

impl SandboxManager {
    /// Creates a new empty [`SandboxManager`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a new ephemeral Mainnet-fork sandbox, optionally funding test accounts
    /// and optionally enabling the post-quantum `Quantum` amendment (`quantum = true`).
    pub fn create(
        &self,
        rpc: Option<RpcClient>,
        tip: LiveTip,
        fund_accounts: &[(Option<String>, u64)],
        quantum: bool,
    ) -> Result<Value, String> {
        if fund_accounts.len() > MAX_FUND_ACCOUNTS {
            return Err(format!(
                "fund_accounts exceeds maximum of {MAX_FUND_ACCOUNTS} entries per create call"
            ));
        }

        let mut id_bytes = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut id_bytes);
        let id = format!("sbx_{}", hex::encode(id_bytes));

        let backing = Arc::new(RpcLazyBacking::new(rpc, tip.seq, [0u8; 32]));
        let header = tip.to_header();
        let mut rules = Rules::mainnet_defaults();
        if quantum {
            rules.enable(xrpl_tx_engine::amendments::feature_ids::QUANTUM);
        }
        let mut view = OpenView::new_open_backed(
            &header,
            Arc::clone(&backing) as Arc<dyn StateBacking>,
            rules,
            tip.to_fees(),
        );

        let mut funded_summary = Vec::with_capacity(fund_accounts.len());
        for (maybe_addr, xrp_amount) in fund_accounts {
            let acct_id = match maybe_addr {
                Some(addr) => AccountId::from_base58(addr)
                    .map_err(|_| format!("invalid fund_accounts address `{addr}`"))?,
                None => {
                    let mut raw = [0u8; 20];
                    rand::thread_rng().fill_bytes(&mut raw);
                    AccountId(raw)
                }
            };
            let drops = xrp_amount
                .checked_mul(1_000_000)
                .ok_or_else(|| format!("XRP amount {xrp_amount} overflows drops"))?;
            let drops_i64 = i64::try_from(drops)
                .map_err(|_| format!("XRP amount {xrp_amount} exceeds maximum drops"))?;
            let key = Keylet::account(&acct_id);
            let sle = if let Some(mut existing) = view
                .read(&key)
                .map_err(|e| format!("failed to read account in sandbox: {e}"))?
            {
                let cur: i64 = existing
                    .get_amount(&sf::BALANCE)
                    .and_then(amount_xrp_drops)
                    .unwrap_or(0);
                let cur_u64 = u64::try_from(cur.max(0)).unwrap_or(0);
                let new_bal = cur_u64
                    .checked_add(drops)
                    .ok_or_else(|| format!("account balance overflow funding {xrp_amount} XRP"))?;
                let amt = xrpl_codec::STAmount::xrp(new_bal)
                    .map_err(|e| format!("invalid XRP amount: {e}"))?;
                let _ = existing.insert(sf::BALANCE, xrpl_codec::STValue::Amount(amt));
                existing
            } else {
                create_account_root(acct_id, drops, 1)
                    .map_err(|e| format!("failed to create account root: {e}"))?
            };
            if let Some(err) = backing.sticky_error() {
                return Err(format!(
                    "sandbox create aborted due to upstream RPC failure: {err}"
                ));
            }
            view.raw_insert(key.key, &sle)
                .map_err(|e| format!("failed to fund account in sandbox: {e}"))?;
            funded_summary.push(json!({
                "account": acct_id.to_base58(),
                "funded_xrp": xrp_amount,
                "balance_drops": sle
                    .get_amount(&sf::BALANCE)
                    .and_then(amount_xrp_drops)
                    .unwrap_or(drops_i64),
            }));
        }

        let resp = json!({
            "sandbox_id": id,
            "forked_ledger_seq": tip.seq,
            "forked_ledger_hash": tip.hash.to_string(),
            "quantum_amendment": quantum,
            "ttl_seconds": SANDBOX_TTL.as_secs(),
            "funded_accounts": funded_summary,
        });

        let now = Instant::now();
        let sandbox = Arc::new(Mutex::new(ForkSandbox {
            id: id.clone(),
            tip,
            backing,
            view,
            tx_count: 0,
            closed_ledgers: 0,
            created_at: now,
            last_used: now,
        }));

        let evicted = {
            let mut guard = self.inner.lock().map_err(|_| "sandbox lock poisoned")?;
            // Evict expired sandboxes first (skip any actively locked sandbox).
            guard.retain(|_, sb| {
                sb.try_lock()
                    .map(|g| now.duration_since(g.last_used) < SANDBOX_TTL)
                    .unwrap_or(true)
            });
            let evicted = if guard.len() >= MAX_SANDBOXES {
                // Evict oldest unused sandbox.
                let oldest = guard
                    .iter()
                    .filter_map(|(k, sb)| sb.try_lock().ok().map(|g| (k.clone(), g.last_used)))
                    .min_by_key(|(_, last_used)| *last_used)
                    .map(|(k, _)| k)
                    .or_else(|| guard.keys().next().cloned());
                oldest.and_then(|k| guard.remove(&k))
            } else {
                None
            };
            guard.insert(id, sandbox);
            evicted
        };
        drop(evicted);

        Ok(resp)
    }

    /// Executes one or more transactions sequentially inside an existing sandbox.
    pub fn exec(
        &self,
        sandbox_id: &str,
        txs: &[Value],
        advance_ledger: bool,
    ) -> Result<Value, String> {
        if txs.len() > MAX_EXEC_TXS {
            return Err(format!(
                "txs exceeds maximum of {MAX_EXEC_TXS} entries per exec call"
            ));
        }
        for tx in txs {
            crate::policy::reject_forbidden_secrets(tx)?;
        }
        let sb_arc = {
            let guard = self.inner.lock().map_err(|_| "sandbox lock poisoned")?;
            guard
                .get(sandbox_id)
                .cloned()
                .ok_or_else(|| format!("sandbox `{sandbox_id}` not found or expired"))?
        };
        let mut sb = sb_arc.lock().map_err(|_| "sandbox lock poisoned")?;
        let requested = u64::try_from(txs.len()).unwrap_or(u64::MAX);
        if sb.tx_count.saturating_add(requested) > MAX_CUMULATIVE_SANDBOX_TXS {
            return Err(format!(
                "sandbox `{sandbox_id}` would exceed cumulative limit of {MAX_CUMULATIVE_SANDBOX_TXS} transactions (executed: {}, requested: {})",
                sb.tx_count,
                txs.len()
            ));
        }
        sb.last_used = Instant::now();

        let _ = sb.backing.take_sticky_error();
        let engine = TransactionEngine::new().with_network_id(sb.tip.network_id.unwrap_or(0));
        let flags = ApplyFlags::PREVERIFIED_SIG;
        let signer_acct = sandbox_signer_account_id();
        let signer_pk_hex = hex::encode_upper(SANDBOX_SIGNER_PUBKEY);
        let mut staged_view = sb.view.clone();
        let mut staged_tx_count = sb.tx_count;
        let mut results = Vec::with_capacity(txs.len());

        for (idx, raw_tx) in txs.iter().enumerate() {
            let default_fee = sb.tip.open_ledger_fee_drops.max(sb.tip.base_fee_drops);
            let cur_validated_seq = sb.tip.seq.saturating_add(sb.closed_ledgers);
            let mut normalized = normalize_tx_json_with_network(
                raw_tx,
                &staged_view,
                default_fee,
                cur_validated_seq,
                sb.tip.network_id,
            )?;
            if let Some(err) = sb.backing.sticky_error() {
                return Err(format!(
                    "tx[{idx}] aborted due to upstream RPC failure: {err}"
                ));
            }
            // If unsigned, authorize via synthetic sandbox RegularKey so `ApplyFlags::PREVERIFIED_SIG`
            // commits real state mutations into the isolated fork without needing private keys.
            let is_unsigned = normalized
                .get("SigningPubKey")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty();
            if is_unsigned {
                if let Some(acct_str) = normalized.get("Account").and_then(Value::as_str) {
                    if let Ok(acct_id) = AccountId::from_base58(acct_str) {
                        let key = Keylet::account(&acct_id);
                        if let Some(mut sle) = staged_view
                            .read(&key)
                            .map_err(|e| format!("tx[{idx}] account read error: {e}"))?
                        {
                            let _ = sle.insert(
                                sf::REGULAR_KEY,
                                xrpl_codec::STValue::Account(Some(signer_acct)),
                            );
                            let _ = staged_view.raw_insert(key.key, &sle);
                        }
                    }
                }
                if let Some(m) = normalized.as_object_mut() {
                    m.insert(
                        "SigningPubKey".to_owned(),
                        Value::String(signer_pk_hex.clone()),
                    );
                }
            }
            let tx_obj = STObject::from_json(&normalized)
                .map_err(|e| format!("tx[{idx}] parse failed: {e}"))?;
            let outcome = engine
                .apply(&mut staged_view, &tx_obj, flags)
                .map_err(|e| format!("tx[{idx}] engine error: {e}"))?;
            if let Some(err) = sb.backing.sticky_error() {
                return Err(format!(
                    "tx[{idx}] aborted due to upstream RPC failure: {err}"
                ));
            }
            staged_tx_count += 1;
            results.push(json!({
                "index": idx,
                "engine_result": outcome.ter.to_string(),
                "engine_result_code": outcome.ter.code(),
                "success": outcome.ter.is_tes_success(),
                "applied": outcome.applied,
                "sequence": normalized["Sequence"],
            }));
        }

        if advance_ledger {
            sb.closed_ledgers += 1;
            let hdr = staged_view.header_mut();
            hdr.ledger_seq = hdr.ledger_seq.saturating_add(1);
            hdr.close_time = hdr.close_time.saturating_add(4);
        }

        sb.view = staged_view;
        sb.tx_count = staged_tx_count;

        let diffs = summarize_account_diffs(&sb.backing, &sb.view);
        Ok(json!({
            "sandbox_id": sb.id,
            "current_ledger_seq": sb.tip.seq.saturating_add(sb.closed_ledgers),
            "total_txs_executed": sb.tx_count,
            "results": results,
            "cumulative_state_diffs": diffs,
        }))
    }

    /// Inspects an account inside the sandbox, comparing forked state vs live Mainnet baseline.
    pub fn inspect(&self, sandbox_id: &str, account: &str) -> Result<Value, String> {
        let sb_arc = {
            let guard = self.inner.lock().map_err(|_| "sandbox lock poisoned")?;
            guard
                .get(sandbox_id)
                .cloned()
                .ok_or_else(|| format!("sandbox `{sandbox_id}` not found or expired"))?
        };
        let mut sb = sb_arc.lock().map_err(|_| "sandbox lock poisoned")?;
        sb.last_used = Instant::now();

        let acct_id = AccountId::from_base58(account)
            .map_err(|_| format!("invalid account address `{account}`"))?;
        let key = Keylet::account(&acct_id);

        let forked_sle = sb
            .view
            .read(&key)
            .map_err(|e| format!("sandbox inspect failed: {e}"))?;
        let baseline_sle = sb
            .backing
            .get(&key.key.0)
            .map_err(|e| format!("sandbox baseline read failed: {e}"))?
            .and_then(|b| deserialize(&b).ok());

        let fmt = |sle: Option<&STObject>| -> Value {
            match sle {
                None => Value::Null,
                Some(s) => {
                    let drops = s
                        .get_amount(&sf::BALANCE)
                        .and_then(amount_xrp_drops)
                        .unwrap_or(0);
                    json!({
                        "balance_drops": drops,
                        "balance_xrp": drops as f64 / 1_000_000.0,
                        "sequence": s.get_u32(&sf::SEQUENCE).unwrap_or(0),
                        "owner_count": s.get_u32(&sf::OWNER_COUNT).unwrap_or(0),
                        "flags": s.get_u32(&sf::FLAGS).unwrap_or(0),
                    })
                }
            }
        };

        Ok(json!({
            "sandbox_id": sb.id,
            "account": account,
            "forked_ledger_seq": sb.tip.seq,
            "current_ledger_seq": sb.tip.seq.saturating_add(sb.closed_ledgers),
            "uptime_seconds": sb.created_at.elapsed().as_secs(),
            "mainnet_baseline": fmt(baseline_sle.as_ref()),
            "sandbox_state": fmt(forked_sle.as_ref()),
        }))
    }

    /// Drops a sandbox immediately, freeing its in-memory state.
    pub fn drop_sandbox(&self, sandbox_id: &str) -> Result<Value, String> {
        let removed = {
            let mut guard = self.inner.lock().map_err(|_| "sandbox lock poisoned")?;
            guard.remove(sandbox_id)
        };
        let existed = removed.is_some();
        drop(removed);
        Ok(json!({
            "sandbox_id": sandbox_id,
            "dropped": existed,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sandbox_signer_pubkey_is_valid_ed25519_point() {
        assert!(xrpl_crypto::PublicKey::from_slice(&SANDBOX_SIGNER_PUBKEY).is_ok());
    }

    #[test]
    fn sandbox_enforces_cumulative_tx_cap() {
        let mgr = SandboxManager::new();
        let alice = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        let bob = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe";
        let created = mgr
            .create(
                None,
                LiveTip::default(),
                &[(Some(alice.to_owned()), 10_000)],
                false,
            )
            .unwrap();
        let id = created["sandbox_id"].as_str().unwrap().to_owned();

        let batch: Vec<Value> = (0..MAX_EXEC_TXS)
            .map(|_| {
                json!({
                    "TransactionType": "Payment",
                    "Account": alice,
                    "Destination": bob,
                    "Amount": "1000000"
                })
            })
            .collect();

        // Execute 8 full batches of 32 = 256 txs (exact cap).
        let batches = MAX_CUMULATIVE_SANDBOX_TXS / (MAX_EXEC_TXS as u64);
        for _ in 0..batches {
            let res = mgr.exec(&id, &batch, false).unwrap();
            assert_eq!(res["results"][0]["engine_result"], "tesSUCCESS");
        }

        // Next exec exceeding 256 cumulative txs must fail cleanly.
        let err = mgr.exec(&id, &batch[..1], false).unwrap_err();
        assert!(err.contains("cumulative limit"), "got: {err}");
    }

    #[test]
    fn prepare_tx_omits_signing_digest_without_valid_signing_pub_key() {
        let alice_str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        let bob_str = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe";
        let alice = AccountId::from_base58(alice_str).unwrap();
        let tip = LiveTip::default();

        for pk in [
            None,
            Some(""),
            Some("0404EEC318D6B15C512EF26C8D1271E22F3F552F542C2F67B1B036CD24DC2D1DAE"),
        ] {
            let mut tx = json!({
                "TransactionType": "Payment",
                "Account": alice_str,
                "Destination": bob_str,
                "Amount": "1000000"
            });
            if let Some(k) = pk {
                tx["SigningPubKey"] = Value::String(k.to_owned());
            }
            let res = prepare_tx_sync(None, &tip, &tx, Some(&[(alice, 1_000_000_000)])).unwrap();
            assert!(res.get("signing_digest_hex").is_none());
            assert!(res.get("signing_algorithm").is_none());
            assert!(res["unsigned_tx_json"].get("SigningPubKey").is_none());
        }
    }

    #[test]
    fn prepare_tx_computes_secp256k1_signing_digest_with_pubkey() {
        let alice_str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        let bob_str = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe";
        let alice = AccountId::from_base58(alice_str).unwrap();
        let tip = LiveTip::default();
        let secp_pk = "0204EEC318D6B15C512EF26C8D1271E22F3F552F542C2F67B1B036CD24DC2D1DAE";

        let res = prepare_tx_sync(
            None,
            &tip,
            &json!({
                "TransactionType": "Payment",
                "Account": alice_str,
                "Destination": bob_str,
                "Amount": "1000000",
                "SigningPubKey": secp_pk
            }),
            Some(&[(alice, 1_000_000_000)]),
        )
        .unwrap();

        assert_eq!(res["signing_algorithm"], "secp256k1");
        assert_eq!(res["unsigned_tx_json"]["SigningPubKey"], secp_pk);
        let digest = res["signing_digest_hex"].as_str().unwrap();
        assert_eq!(digest.len(), 64);

        let tx_obj = STObject::from_json(&res["unsigned_tx_json"]).unwrap();
        let mut expected_preimage = Vec::from(HashPrefix::TxSign.as_bytes());
        expected_preimage.extend_from_slice(&serialize_for_signing(&tx_obj).unwrap());
        assert_eq!(digest, hex::encode_upper(sha512_half(&expected_preimage)));
    }

    #[test]
    fn prepare_tx_computes_ed25519_raw_signing_payload_with_pubkey() {
        let alice_str = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        let bob_str = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe";
        let alice = AccountId::from_base58(alice_str).unwrap();
        let tip = LiveTip::default();
        let ed_pk = hex::encode_upper(SANDBOX_SIGNER_PUBKEY);

        let res = prepare_tx_sync(
            None,
            &tip,
            &json!({
                "TransactionType": "Payment",
                "Account": alice_str,
                "Destination": bob_str,
                "Amount": "1000000",
                "SigningPubKey": ed_pk
            }),
            Some(&[(alice, 1_000_000_000)]),
        )
        .unwrap();

        assert_eq!(res["signing_algorithm"], "ed25519");
        assert_eq!(res["unsigned_tx_json"]["SigningPubKey"], ed_pk);
        let payload = res["signing_digest_hex"].as_str().unwrap();
        assert!(payload.starts_with("53545800"), "got: {payload}");

        let tx_obj = STObject::from_json(&res["unsigned_tx_json"]).unwrap();
        let mut expected = Vec::from(HashPrefix::TxSign.as_bytes());
        expected.extend_from_slice(&serialize_for_signing(&tx_obj).unwrap());
        assert_eq!(payload, hex::encode_upper(&expected));
    }

    #[test]
    fn sandbox_exec_rolls_back_earlier_txs_when_later_tx_fails() {
        let mgr = SandboxManager::new();
        let alice = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        let bob = "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe";
        let created = mgr
            .create(
                None,
                LiveTip::default(),
                &[(Some(alice.to_owned()), 1_000), (Some(bob.to_owned()), 100)],
                false,
            )
            .unwrap();
        let id = created["sandbox_id"].as_str().unwrap().to_owned();

        let before_alice = mgr.inspect(&id, alice).unwrap();
        let before_bob = mgr.inspect(&id, bob).unwrap();

        let err = mgr
            .exec(
                &id,
                &[
                    json!({
                        "TransactionType": "Payment",
                        "Account": alice,
                        "Destination": bob,
                        "Amount": "50000000"
                    }),
                    json!({
                        "TransactionType": "NotARealTxType",
                        "Account": alice,
                        "Fee": "12"
                    }),
                ],
                true,
            )
            .unwrap_err();
        assert!(
            err.contains("tx[1] parse failed"),
            "unexpected error: {err}"
        );

        let after_alice = mgr.inspect(&id, alice).unwrap();
        let after_bob = mgr.inspect(&id, bob).unwrap();
        assert_eq!(after_alice["sandbox_state"], before_alice["sandbox_state"]);
        assert_eq!(after_bob["sandbox_state"], before_bob["sandbox_state"]);
        assert_eq!(
            after_alice["current_ledger_seq"],
            before_alice["current_ledger_seq"]
        );

        // Retrying just the valid payment succeeds once with total_txs_executed == 1.
        let ok = mgr
            .exec(
                &id,
                &[json!({
                    "TransactionType": "Payment",
                    "Account": alice,
                    "Destination": bob,
                    "Amount": "50000000"
                })],
                false,
            )
            .unwrap();
        assert_eq!(ok["total_txs_executed"], 1);
        assert_eq!(ok["results"][0]["success"], true);
    }
}
