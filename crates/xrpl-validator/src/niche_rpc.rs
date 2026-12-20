//! Native lock-free XRPL read-only RPC handlers (`amm_info`, `account_channels`,
//! `account_currencies`, `account_offers`, `account_nfts`, `gateway_balances`,
//! `deposit_authorized`, `noripple_check`, `nft_buy_offers`, `nft_sell_offers`,
//! `vault_info`, `oracle_get`, `channel_verify`, `version`, `server_definitions`).
//!
//! All state-backed methods run directly against an immutable Bonneville [`StateSnapshot`]
//! (or resolved [`OpenView`]) with zero consensus event-loop hop.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, RwLock};

use rayon::prelude::*;
use serde_json::{json, Value};
use xrpl_bonneville::StateSnapshot;
use xrpl_codec::{
    amount_to_json, deserialize, read_vl, sf, stobject_to_json, ter_code_to_name, Currency, Issue,
    LedgerEntryType, STAmount, STObject, STType, TransactionType, ALL_FIELDS,
};
use xrpl_crypto::{sha512_half, AccountId, AccountPublicKey, Hash256, HashPrefix, PublicKey};
use xrpl_shamap::LedgerHeader;
use xrpl_tx_engine::flags::{
    LSF_DEFAULT_RIPPLE, LSF_DEPOSIT_AUTH, LSF_HIGH_NO_RIPPLE, LSF_LOW_NO_RIPPLE,
};
use xrpl_tx_engine::{dir_for_each, FeeSettings, Keylet, OpenView, ReadView, Rules};

use crate::error::RpcError;
use crate::ledger_store::open_view_from_bonneville;

const MAX_SCAN_ENTRIES: usize = 400;
/// Full-account aggregate RPCs (`gateway_balances`, `account_currencies`) must scan
/// large issuer owner directories (e.g. Bitstamp has >100k trustlines) to match rippled.
const MAX_AGGREGATE_SCAN_ENTRIES: usize = 500_000;

/// Returns true if `method` is served by this module's lock-free state-snapshot dispatcher.
pub(crate) fn is_niche_state_method(method: &str) -> bool {
    matches!(
        method,
        "amm_info"
            | "account_channels"
            | "account_currencies"
            | "account_offers"
            | "account_nfts"
            | "gateway_balances"
            | "deposit_authorized"
            | "noripple_check"
            | "nft_buy_offers"
            | "nft_sell_offers"
            | "nft_info"
            | "vault_info"
            | "oracle_get"
            | "get_aggregate_price"
    )
}

/// Runs any state-backed niche RPC against an immutable Bonneville [`StateSnapshot`].
pub(crate) fn run_niche_from_snapshot(
    method: &str,
    header: &LedgerHeader,
    snap: Arc<StateSnapshot>,
    rules: Rules,
    fees: FeeSettings,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    if method == "gateway_balances" {
        let mut res = gateway_balances_from_snapshot(header, &snap, validated, params)?;
        attach_ledger_meta(&mut res, header, false, validated);
        return Ok(res);
    }
    let view = open_view_from_bonneville(header, snap, rules, fees);
    run_niche_on_view(method, &view, header, false, validated, params)
}

/// Runs any state-backed niche RPC against an [`OpenView`].
pub(crate) fn run_niche_on_view(
    method: &str,
    view: &OpenView,
    header: &LedgerHeader,
    is_open: bool,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    let mut res = match method {
        "amm_info" => amm_info(view, params)?,
        "account_channels" => account_channels(view, params)?,
        "account_currencies" => account_currencies(view, params)?,
        "account_offers" => account_offers(view, params)?,
        "account_nfts" => account_nfts(view, params)?,
        "gateway_balances" => gateway_balances(view, params)?,
        "deposit_authorized" => deposit_authorized(view, params)?,
        "noripple_check" => noripple_check(view, params)?,
        "nft_buy_offers" => nft_offers(view, params, true)?,
        "nft_sell_offers" => nft_offers(view, params, false)?,
        "nft_info" => nft_info(view, params)?,
        "vault_info" => vault_info(view, params)?,
        "oracle_get" => oracle_get(view, params)?,
        "get_aggregate_price" => get_aggregate_price(view, params)?,
        _ => return Err(RpcError::unknown_cmd(format!("Unknown method `{method}`."))),
    };
    attach_ledger_meta(&mut res, header, is_open, validated);
    Ok(res)
}

/// Pure cryptographic `channel_verify` (no ledger state required).
pub(crate) fn channel_verify(params: &Value) -> Result<Value, RpcError> {
    let channel_id = parse_hash256_field(params, "channel_id")?;
    let amount_str = params
        .get("amount")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("Missing field 'amount'."))?;
    let amount: u64 = amount_str
        .parse()
        .map_err(|_| RpcError::invalid_params("Field 'amount' must be a drops integer string."))?;
    let sig_hex = params
        .get("signature")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("Missing field 'signature'."))?;
    let sig = hex::decode(sig_hex)
        .map_err(|_| RpcError::invalid_params("Invalid hex in 'signature'."))?;
    let pk_str = params
        .get("public_key")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("Missing field 'public_key'."))?;

    let pk = if let Ok(bytes) = hex::decode(pk_str) {
        PublicKey::from_slice(&bytes)
            .map_err(|_| RpcError::invalid_params("Malformed hex 'public_key'."))?
    } else {
        AccountPublicKey::from_base58(pk_str)
            .map(|k| k.0)
            .map_err(|_| RpcError::invalid_params("Malformed 'public_key'."))?
    };

    let amount_be = amount.to_be_bytes();
    let verified = pk.verify_prefixed(
        HashPrefix::PaymentChannelClaim,
        &[channel_id.as_bytes().as_slice(), amount_be.as_slice()],
        &sig,
    );

    Ok(json!({
        "status": "success",
        "signature_verified": verified,
    }))
}

/// Static `version` RPC.
pub(crate) fn version_rpc() -> Value {
    json!({
        "status": "success",
        "version": {
            "first": 1,
            "good": 2,
            "last": 2,
        }
    })
}

fn st_type_definition_name(ty: STType) -> &'static str {
    match ty {
        STType::UInt16 => "UInt16",
        STType::UInt32 => "UInt32",
        STType::UInt64 => "UInt64",
        STType::Hash128 => "Hash128",
        STType::Hash256 => "Hash256",
        STType::Amount => "Amount",
        STType::Vl => "Blob",
        STType::Account => "AccountID",
        STType::Number => "Number",
        STType::Int32 => "Int32",
        STType::Object => "STObject",
        STType::Array => "STArray",
        STType::UInt8 => "UInt8",
        STType::Hash160 => "Hash160",
        STType::PathSet => "PathSet",
        STType::Vector256 => "Vector256",
        STType::UInt192 => "UInt192",
        STType::Issue => "Issue",
        STType::Currency => "Currency",
    }
}

struct CachedServerDefinitions {
    hash: String,
    full_response: Value,
}

fn cached_server_definitions() -> &'static CachedServerDefinitions {
    static DEFS: OnceLock<CachedServerDefinitions> = OnceLock::new();
    DEFS.get_or_init(|| {
        let mut fields: Vec<Value> = Vec::with_capacity(ALL_FIELDS.len());
        for f in ALL_FIELDS {
            fields.push(json!([
                f.name,
                {
                    "nth": f.field_code,
                    "isVLEncoded": f.st_type.is_vl_encoded(),
                    "isSerialized": f.is_serialized(),
                    "isSigningField": f.is_signing,
                    "type": st_type_definition_name(f.st_type),
                }
            ]));
        }

        let mut ledger_entry_types = serde_json::Map::new();
        for code in 0u16..=0x0100 {
            if let Some(le) = LedgerEntryType::from_u16(code) {
                ledger_entry_types.insert(le.name().to_owned(), json!(code));
            }
        }
        ledger_entry_types.insert(
            LedgerEntryType::Child.name().to_owned(),
            json!(LedgerEntryType::Child.as_u16()),
        );

        let mut tx_types = serde_json::Map::new();
        for code in 0u16..=256 {
            if let Some(tt) = TransactionType::from_u16(code) {
                tx_types.insert(tt.name().to_owned(), json!(code));
            }
        }

        let mut tx_results = serde_json::Map::new();
        for code in 0u8..=255 {
            if let Some(name) = ter_code_to_name(code) {
                tx_results.insert(name.to_owned(), json!(code));
            }
        }

        let types: serde_json::Map<String, Value> = [
            ("UInt16", 1),
            ("UInt32", 2),
            ("UInt64", 3),
            ("Hash128", 4),
            ("Hash256", 5),
            ("Amount", 6),
            ("Blob", 7),
            ("AccountID", 8),
            ("Number", 9),
            ("Int32", 10),
            ("STObject", 14),
            ("STArray", 15),
            ("UInt8", 16),
            ("Hash160", 17),
            ("PathSet", 18),
            ("Vector256", 19),
            ("UInt96", 20),
            ("UInt192", 21),
            ("UInt384", 22),
            ("UInt512", 23),
            ("Issue", 24),
            ("XChainBridge", 25),
            ("Currency", 26),
            ("Transaction", 10001),
            ("LedgerEntry", 10002),
            ("Validation", 10003),
            ("Metadata", 10004),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), json!(v)))
        .collect();

        let account_set_flags = json!({
            "asfRequireDest": 1,
            "asfRequireAuth": 2,
            "asfDisallowXRP": 3,
            "asfDisableMaster": 4,
            "asfAccountTxnID": 5,
            "asfNoFreeze": 6,
            "asfGlobalFreeze": 7,
            "asfDefaultRipple": 8,
            "asfDepositAuth": 9,
            "asfAuthorizedNFTokenMinter": 10,
            "asfDisallowIncomingNFTokenOffer": 12,
            "asfDisallowIncomingCheck": 13,
            "asfDisallowIncomingPayChan": 14,
            "asfDisallowIncomingTrustline": 15,
            "asfAllowTrustLineClawback": 16,
            "asfAllowTrustLineLocking": 17,
        });

        let payload = json!({
            "ACCOUNT_SET_FLAGS": account_set_flags,
            "FIELDS": fields,
            "LEDGER_ENTRY_TYPES": Value::Object(ledger_entry_types),
            "TRANSACTION_RESULTS": Value::Object(tx_results),
            "TRANSACTION_TYPES": Value::Object(tx_types),
            "TYPES": Value::Object(types),
        });
        let canonical = serde_json::to_vec(&payload).unwrap_or_default();
        let digest = sha512_half(&canonical);
        let hash = hex::encode_upper(digest);

        let mut full_response = payload;
        if let Some(m) = full_response.as_object_mut() {
            m.insert("hash".to_owned(), Value::String(hash.clone()));
            m.insert("status".to_owned(), Value::String("success".to_owned()));
        }

        CachedServerDefinitions {
            hash,
            full_response,
        }
    })
}

/// Static `server_definitions` RPC with full XRPL codec tables, deterministic `hash`,
/// and `hash` request parameter deduplication.
pub(crate) fn server_definitions_rpc(params: &Value) -> Value {
    let defs = cached_server_definitions();
    if let Some(client_hash) = params.get("hash").and_then(Value::as_str) {
        if client_hash.eq_ignore_ascii_case(&defs.hash) {
            return json!({
                "hash": defs.hash,
                "status": "success",
            });
        }
    }
    defs.full_response.clone()
}

fn attach_ledger_meta(val: &mut Value, header: &LedgerHeader, is_open: bool, validated: bool) {
    if let Some(m) = val.as_object_mut() {
        m.insert("status".to_owned(), Value::String("success".to_owned()));
        if is_open {
            m.insert("ledger_current_index".to_owned(), json!(header.ledger_seq));
        } else {
            m.insert("ledger_index".to_owned(), json!(header.ledger_seq));
            m.insert(
                "ledger_hash".to_owned(),
                Value::String(hex::encode_upper(header.hash)),
            );
            m.insert("validated".to_owned(), Value::Bool(validated));
        }
    }
}

fn parse_account_field(params: &Value, field: &str) -> Result<AccountId, RpcError> {
    let s = params
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params(format!("Missing field '{field}'.")))?;
    AccountId::from_base58(s).map_err(|_| RpcError::act_malformed(format!("Malformed '{field}'.")))
}

fn parse_hash256_field(params: &Value, field: &str) -> Result<Hash256, RpcError> {
    let s = params
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params(format!("Missing field '{field}'.")))?;
    s.parse::<Hash256>()
        .map_err(|_| RpcError::invalid_params(format!("Malformed 64-hex '{field}'.")))
}

fn parse_issue_obj(val: &Value) -> Result<Issue, RpcError> {
    let cur_str = val
        .get("currency")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("Issue requires 'currency'."))?;
    let cur = if cur_str == "XRP" {
        Currency::XRP
    } else if cur_str.len() == 40 {
        Currency::from_hex(cur_str)
            .map_err(|_| RpcError::invalid_params(format!("Invalid currency: {cur_str}")))?
    } else {
        Currency::from_iso(cur_str)
            .map_err(|_| RpcError::invalid_params(format!("Invalid currency: {cur_str}")))?
    };
    if cur.is_xrp() {
        if val.get("issuer").is_some() {
            return Err(RpcError::invalid_params(
                "XRP issue must not specify 'issuer'.",
            ));
        }
        return Ok(Issue::Xrp);
    }
    let iss_str = val
        .get("issuer")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("Non-XRP issue requires 'issuer'."))?;
    let iss = AccountId::from_base58(iss_str)
        .map_err(|_| RpcError::invalid_params(format!("Invalid issuer: {iss_str}")))?;
    Issue::iou(cur, iss).map_err(|e| RpcError::invalid_params(e.to_string()))
}

fn amm_asset_is_frozen(view: &OpenView, amm_acct: AccountId, issue: Issue) -> Option<bool> {
    let Issue::Iou { currency, issuer } = issue else {
        return None;
    };
    // Global freeze on issuer or individual freeze on the AMM trustline.
    if let Ok(Some(iss_sle)) = view.read(&Keylet::account(&issuer)) {
        if (iss_sle.get_u32(&sf::FLAGS).unwrap_or(0) & 0x0040_0000) != 0 {
            return Some(true);
        }
    }
    if let Ok(Some(line)) = view.read(&Keylet::ripple_state(&amm_acct, &issuer, &currency)) {
        let flags = line.get_u32(&sf::FLAGS).unwrap_or(0);
        if let Some(low_lim) = line.get_amount(&sf::LOW_LIMIT) {
            if let Issue::Iou {
                issuer: low_acct, ..
            } = low_lim.issue()
            {
                let iss_is_low = low_acct == issuer;
                let frozen = (flags & if iss_is_low { LSF_LOW_FREEZE } else { LSF_HIGH_FREEZE }) != 0;
                return Some(frozen);
            }
        }
    }
    Some(false)
}

fn amm_info(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
    let has_amm_acct = params.get("amm_account").is_some();
    let has_assets = params.get("asset").is_some() || params.get("asset2").is_some();
    if has_amm_acct && has_assets {
        return Err(RpcError::invalid_params(
            "Cannot specify both 'amm_account' and 'asset'/'asset2'.",
        ));
    }

    let holder_acct = match params.get("account") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| RpcError::act_malformed("Malformed 'account'."))?;
            let acct = AccountId::from_base58(s)
                .map_err(|_| RpcError::act_malformed("Malformed 'account'."))?;
            if view
                .read(&Keylet::account(&acct))
                .ok()
                .flatten()
                .is_none()
            {
                return Err(RpcError::act_not_found("Account not found."));
            }
            Some(acct)
        }
    };

    let (amm_sle, req_issues) = if has_amm_acct {
        let acct_str = params
            .get("amm_account")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::act_malformed("Malformed 'amm_account'."))?;
        let acct = AccountId::from_base58(acct_str)
            .map_err(|_| RpcError::act_malformed("Malformed 'amm_account'."))?;
        let acct_sle = view
            .read(&Keylet::account(&acct))
            .ok()
            .flatten()
            .ok_or_else(|| RpcError::act_not_found("AMM account not found."))?;
        let amm_id = acct_sle
            .get_h256(&sf::AMMID)
            .ok_or_else(|| RpcError::act_not_found("Account is not an AMM."))?;
        let sle = view
            .read(&Keylet::unchecked(amm_id))
            .ok()
            .flatten()
            .ok_or_else(|| RpcError::act_not_found("AMM entry not found."))?;
        (sle, None)
    } else {
        let a1 = params.get("asset").ok_or_else(|| {
            RpcError::invalid_params("Specify 'amm_account' or 'asset' and 'asset2'.")
        })?;
        let a2 = params
            .get("asset2")
            .ok_or_else(|| RpcError::invalid_params("Missing field 'asset2'."))?;
        let i1 = parse_issue_obj(a1)?;
        let i2 = parse_issue_obj(a2)?;
        let sle = view
            .read(&Keylet::amm(&i1, &i2))
            .ok()
            .flatten()
            .ok_or_else(|| RpcError::act_not_found("AMM not found."))?;
        (sle, Some((i1, i2)))
    };

    let amm_acct = amm_sle
        .get_account(&sf::ACCOUNT)
        .ok_or_else(|| RpcError::act_not_found("AMM missing Account."))?;
    let (issue1, issue2) = match req_issues {
        Some((i1, i2)) => (i1, i2),
        None => (
            amm_sle
                .get_issue(&sf::ASSET)
                .ok_or_else(|| RpcError::act_not_found("AMM missing Asset."))?,
            amm_sle
                .get_issue(&sf::ASSET2)
                .ok_or_else(|| RpcError::act_not_found("AMM missing Asset2."))?,
        ),
    };

    let bal1 = amm_pool_balance(view, amm_acct, issue1);
    let bal2 = amm_pool_balance(view, amm_acct, issue2);
    let total_lp = amm_sle.get_amount(&sf::LP_TOKEN_BALANCE);
    let lp_token = if let (Some(holder), Some(lp_amt)) = (holder_acct, total_lp.as_ref()) {
        if let Issue::Iou { currency, issuer } = lp_amt.issue() {
            amm_pool_balance(view, holder, Issue::Iou { currency, issuer })
        } else {
            amount_to_json(lp_amt)
        }
    } else {
        total_lp.as_ref().map(amount_to_json).unwrap_or(Value::Null)
    };
    let trading_fee = amm_sle.get_u16(&sf::TRADING_FEE).unwrap_or(0);

    let mut amm_obj = serde_json::Map::new();
    amm_obj.insert("account".to_owned(), Value::String(amm_acct.to_base58()));
    amm_obj.insert("amount".to_owned(), bal1);
    amm_obj.insert("amount2".to_owned(), bal2);
    if let Some(f1) = amm_asset_is_frozen(view, amm_acct, issue1) {
        amm_obj.insert("asset_frozen".to_owned(), json!(f1));
    }
    if let Some(f2) = amm_asset_is_frozen(view, amm_acct, issue2) {
        amm_obj.insert("asset2_frozen".to_owned(), json!(f2));
    }
    amm_obj.insert("lp_token".to_owned(), lp_token);
    amm_obj.insert("trading_fee".to_owned(), json!(trading_fee));
    if let Ok(full_json) = stobject_to_json(&amm_sle) {
        if let Some(slot) = full_json.get("AuctionSlot") {
            if slot.get("Account").or_else(|| slot.get("account")).is_some() {
                let ref_time = view.parent_close_time();
                amm_obj.insert(
                    "auction_slot".to_owned(),
                    format_amm_auction_slot(slot, ref_time),
                );
            }
        }
        if let Some(votes) = full_json.get("VoteSlots") {
            let formatted = format_amm_vote_slots(votes);
            if formatted.as_array().is_some_and(|a| !a.is_empty()) {
                amm_obj.insert("vote_slots".to_owned(), formatted);
            }
        }
    }

    Ok(json!({ "amm": Value::Object(amm_obj) }))
}

/// Converts a Ripple-epoch timestamp (seconds since 2000-01-01T00:00:00Z) to
/// rippled's `amm_info` ISO-8601 UTC format: `YYYY-MM-DDTHH:MM:SS+0000`.
fn format_ripple_time_iso(ripple_secs: u64) -> String {
    const RIPPLE_EPOCH_OFFSET: i64 = 946_684_800;
    let unix = ripple_secs as i64 + RIPPLE_EPOCH_OFFSET;
    let days = unix.div_euclid(86_400);
    let secs_of_day = unix.rem_euclid(86_400);
    let hh = secs_of_day / 3600;
    let mm = (secs_of_day % 3600) / 60;
    let ss = secs_of_day % 60;
    // Howard Hinnant's civil_from_days algorithm (exact proleptic Gregorian).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hh:02}:{mm:02}:{ss:02}+0000")
}

/// Normalizes a raw XRPL `AuctionSlot` ledger object into rippled's `amm_info`
/// snake_case schema (`account`, `auth_accounts`, `discounted_fee`, `expiration`,
/// `price`, `time_interval`).
fn format_amm_auction_slot(slot: &Value, ledger_close_time: u32) -> Value {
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
            Value::String(format_ripple_time_iso(exp)),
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

/// Normalizes a raw XRPL `VoteSlots` array (`[{"VoteEntry": {...}}]`) into
/// rippled's `amm_info` snake_case schema (`[{"account", "trading_fee", "vote_weight"}]`).
fn format_amm_vote_slots(votes: &Value) -> Value {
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

fn amm_pool_balance(view: &OpenView, amm_acct: AccountId, issue: Issue) -> Value {
    match issue {
        Issue::Xrp => {
            let amt = view
                .read(&Keylet::account(&amm_acct))
                .ok()
                .flatten()
                .and_then(|s| s.get_amount(&sf::BALANCE))
                .unwrap_or_else(STAmount::zero_xrp);
            amount_to_json(&amt)
        }
        Issue::Iou { currency, issuer } => {
            if let Ok(Some(line)) = view.read(&Keylet::ripple_state(&amm_acct, &issuer, &currency))
            {
                if let (Some(low_lim), Some(bal)) = (
                    line.get_amount(&sf::LOW_LIMIT),
                    line.get_amount(&sf::BALANCE),
                ) {
                    if let Issue::Iou {
                        issuer: low_acct, ..
                    } = low_lim.issue()
                    {
                        let signed = if low_acct == amm_acct { bal } else { bal.neg() };
                        let mut j = amount_to_json(&signed);
                        if let Some(m) = j.as_object_mut() {
                            m.insert("issuer".to_owned(), Value::String(issuer.to_base58()));
                        }
                        return j;
                    }
                }
            }
            amount_to_json(&STAmount::zero_for_issue(issue))
        }
        Issue::Mpt { .. } => amount_to_json(&STAmount::zero_for_issue(issue)),
    }
}

fn account_channels(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
    let account = parse_account_field(params, "account")?;
    let dest_filter = match params.get("destination_account").and_then(Value::as_str) {
        Some(s) => Some(
            AccountId::from_base58(s)
                .map_err(|_| RpcError::act_malformed("Malformed 'destination_account'."))?,
        ),
        None => None,
    };
    let limit = params
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(200)
        .clamp(10, MAX_SCAN_ENTRIES as u64) as usize;
    let marker = parse_dir_page_marker(params)?;

    if view
        .read(&Keylet::account(&account))
        .ok()
        .flatten()
        .is_none()
    {
        return Err(RpcError::act_not_found("Account not found."));
    }

    let mut channels = Vec::new();
    let next_marker = owner_dir_for_each_paginated(view, &account, marker, limit, |key, sle| {
        if sle.get_u16(&sf::LEDGER_ENTRY_TYPE) == Some(LedgerEntryType::PayChannel as u16) {
            let src = sle.get_account(&sf::ACCOUNT);
            let dst = sle.get_account(&sf::DESTINATION);
            if src == Some(account) && (dest_filter.is_none() || dst == dest_filter) {
                let mut ch = serde_json::Map::new();
                ch.insert("channel_id".to_owned(), Value::String(key.to_string()));
                ch.insert("account".to_owned(), Value::String(account.to_base58()));
                if let Some(d) = dst {
                    ch.insert(
                        "destination_account".to_owned(),
                        Value::String(d.to_base58()),
                    );
                }
                if let Some(amt) = sle.get_amount(&sf::AMOUNT) {
                    ch.insert("amount".to_owned(), amount_to_json(&amt));
                }
                if let Some(bal) = sle.get_amount(&sf::BALANCE) {
                    ch.insert("balance".to_owned(), amount_to_json(&bal));
                }
                if let Some(pk) = sle.get_vl(&sf::PUBLIC_KEY) {
                    if let Ok(pub_key) = PublicKey::from_slice(pk) {
                        ch.insert(
                            "public_key".to_owned(),
                            Value::String(AccountPublicKey::from_public_key(pub_key).to_base58()),
                        );
                    }
                    ch.insert(
                        "public_key_hex".to_owned(),
                        Value::String(hex::encode_upper(pk)),
                    );
                }
                if let Some(sd) = sle.get_u32(&sf::SETTLE_DELAY) {
                    ch.insert("settle_delay".to_owned(), json!(sd));
                }
                if let Some(exp) = sle.get_u32(&sf::EXPIRATION) {
                    ch.insert("expiration".to_owned(), json!(exp));
                }
                if let Some(ca) = sle.get_u32(&sf::CANCEL_AFTER) {
                    ch.insert("cancel_after".to_owned(), json!(ca));
                }
                if let Some(st) = sle.get_u32(&sf::SOURCE_TAG) {
                    ch.insert("source_tag".to_owned(), json!(st));
                }
                if let Some(dt) = sle.get_u32(&sf::DESTINATION_TAG) {
                    ch.insert("destination_tag".to_owned(), json!(dt));
                }
                channels.push(Value::Object(ch));
            }
        }
    })?;

    let mut out = serde_json::Map::new();
    out.insert("account".to_owned(), Value::String(account.to_base58()));
    out.insert("channels".to_owned(), Value::Array(channels));
    if let Some((m_key, m_page)) = next_marker {
        out.insert(
            "marker".to_owned(),
            Value::String(format!("{m_key},{m_page}")),
        );
    }
    Ok(Value::Object(out))
}

/// Compares the numeric values of two IOU [`STAmount`]s ignoring issuer (for trustline
/// `Balance` vs `LowLimit`/`HighLimit` comparisons matching rippled `AccountCurrencies.cpp`).
fn cmp_iou_magnitude(a: &STAmount, b: &STAmount) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    if a.is_zero() && b.is_zero() {
        return Ordering::Equal;
    }
    if a.is_negative() != b.is_negative() {
        return if a.is_negative() {
            Ordering::Less
        } else {
            Ordering::Greater
        };
    }
    if a.is_zero() {
        return if b.is_negative() {
            Ordering::Greater
        } else {
            Ordering::Less
        };
    }
    if b.is_zero() {
        return if a.is_negative() {
            Ordering::Less
        } else {
            Ordering::Greater
        };
    }
    let mag = a
        .exponent()
        .cmp(&b.exponent())
        .then_with(|| a.mantissa().cmp(&b.mantissa()));
    if a.is_negative() {
        mag.reverse()
    } else {
        mag
    }
}

fn account_currencies(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
    let account = parse_account_field(params, "account")?;
    if view
        .read(&Keylet::account(&account))
        .ok()
        .flatten()
        .is_none()
    {
        return Err(RpcError::act_not_found("Account not found."));
    }

    let mut recv = BTreeSet::new();
    let mut send = BTreeSet::new();
    let mut scanned = 0usize;
    dir_for_each(view, &Keylet::owner_dir(&account), |_key, sle| {
        scanned += 1;
        if scanned > MAX_AGGREGATE_SCAN_ENTRIES {
            return Ok(false);
        }
        if sle.get_u16(&sf::LEDGER_ENTRY_TYPE) == Some(LedgerEntryType::RippleState as u16) {
            if let (Some(low_lim), Some(high_lim), Some(bal)) = (
                sle.get_amount(&sf::LOW_LIMIT),
                sle.get_amount(&sf::HIGH_LIMIT),
                sle.get_amount(&sf::BALANCE),
            ) {
                if let (
                    Issue::Iou {
                        issuer: low_acct, ..
                    },
                    Issue::Iou {
                        issuer: high_acct, ..
                    },
                    Some(cur),
                ) = (low_lim.issue(), high_lim.issue(), bal.currency())
                {
                    if cur != Currency::XRP {
                        let (my_bal, my_lim, peer_lim) = if low_acct == account {
                            (bal, low_lim, high_lim)
                        } else if high_acct == account {
                            (bal.neg(), high_lim, low_lim)
                        } else {
                            return Ok(true);
                        };
                        let cur_s = cur.to_string();
                        if cmp_iou_magnitude(&my_bal, &my_lim) == std::cmp::Ordering::Less {
                            recv.insert(cur_s.clone());
                        }
                        if cmp_iou_magnitude(&my_bal.neg(), &peer_lim) == std::cmp::Ordering::Less {
                            send.insert(cur_s);
                        }
                    }
                }
            }
        }
        Ok(true)
    })
    .map_err(|e| RpcError::internal(format!("directory scan failed: {e}")))?;

    let mut out = serde_json::Map::new();
    out.insert(
        "receive_currencies".to_owned(),
        json!(recv.into_iter().collect::<Vec<_>>()),
    );
    out.insert(
        "send_currencies".to_owned(),
        json!(send.into_iter().collect::<Vec<_>>()),
    );
    Ok(Value::Object(out))
}

fn owner_dir_for_each_paginated<F>(
    view: &OpenView,
    account: &AccountId,
    marker: Option<(Hash256, u64)>,
    limit: usize,
    mut f: F,
) -> Result<Option<(Hash256, u64)>, RpcError>
where
    F: FnMut(Hash256, &STObject),
{
    let root_key = Keylet::owner_dir(account).key;
    let (mut page_idx, mut resume_obj) = match marker {
        Some((obj_key, pg)) => (pg, Some(obj_key)),
        None => (0u64, None),
    };
    let mut visited = HashSet::new();
    let mut scanned = 0usize;
    let mut next_marker: Option<(Hash256, u64)> = None;
    let mut first_page = true;

    for _ in 0..256 {
        if !visited.insert(page_idx) {
            break;
        }
        let page_kl = if page_idx == 0 {
            Keylet::unchecked(root_key)
        } else {
            Keylet::page(root_key, page_idx)
        };
        let Some(dir) = view
            .read(&page_kl)
            .map_err(|e| RpcError::internal(format!("directory scan failed: {e}")))?
        else {
            if first_page && resume_obj.is_some() {
                return Err(RpcError::invalid_params("Invalid marker."));
            }
            break;
        };
        if dir.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::DirectoryNode.as_u16()) {
            if first_page && resume_obj.is_some() {
                return Err(RpcError::invalid_params("Invalid marker."));
            }
            break;
        }
        first_page = false;
        if let Some(indexes) = dir.get_vector256(&sf::INDEXES) {
            let start_idx = match resume_obj.take() {
                Some(target) => indexes
                    .iter()
                    .position(|k| *k == target)
                    .ok_or_else(|| RpcError::invalid_params("Invalid marker."))?,
                None => 0,
            };
            let mut stopped = false;
            for &key in &indexes[start_idx..] {
                if scanned >= limit {
                    next_marker = Some((key, page_idx));
                    stopped = true;
                    break;
                }
                scanned += 1;
                if let Some(sle) = view
                    .read(&Keylet::unchecked(key))
                    .map_err(|e| RpcError::internal(format!("directory scan failed: {e}")))?
                {
                    f(key, &sle);
                }
            }
            if stopped {
                break;
            }
        } else {
            resume_obj = None;
        }
        match dir.get_u64(&sf::INDEX_NEXT) {
            Some(next) if next != 0 => {
                if scanned >= limit {
                    next_marker = peek_next_view_dir_entry(view, root_key, next, &mut visited)?;
                    break;
                }
                page_idx = next;
            }
            _ => break,
        }
    }
    Ok(next_marker)
}

fn parse_dir_page_marker(params: &Value) -> Result<Option<(Hash256, u64)>, RpcError> {
    let Some(val) = params.get("marker") else {
        return Ok(None);
    };
    let s = val
        .as_str()
        .ok_or_else(|| RpcError::invalid_params("Invalid marker."))?;
    let (key_str, page_str) = s
        .split_once(',')
        .ok_or_else(|| RpcError::invalid_params("Invalid marker."))?;
    if key_str.len() != 64 {
        return Err(RpcError::invalid_params("Invalid marker."));
    }
    let obj_key = key_str
        .parse::<Hash256>()
        .map_err(|_| RpcError::invalid_params("Invalid marker."))?;
    let page_idx = page_str
        .parse::<u64>()
        .map_err(|_| RpcError::invalid_params("Invalid marker."))?;
    Ok(Some((obj_key, page_idx)))
}

fn peek_next_view_dir_entry(
    view: &OpenView,
    root_key: Hash256,
    start_page: u64,
    visited: &mut HashSet<u64>,
) -> Result<Option<(Hash256, u64)>, RpcError> {
    let mut page_idx = start_page;
    for _ in 0..32 {
        if !visited.insert(page_idx) {
            return Ok(None);
        }
        let page_kl = if page_idx == 0 {
            Keylet::unchecked(root_key)
        } else {
            Keylet::page(root_key, page_idx)
        };
        let Some(dir) = view
            .read(&page_kl)
            .map_err(|e| RpcError::internal(format!("directory scan failed: {e}")))?
        else {
            return Ok(None);
        };
        if dir.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::DirectoryNode.as_u16()) {
            return Ok(None);
        }
        if let Some(first) = dir.get_vector256(&sf::INDEXES).and_then(|v| v.first()) {
            return Ok(Some((*first, page_idx)));
        }
        match dir.get_u64(&sf::INDEX_NEXT) {
            Some(next) if next != 0 => page_idx = next,
            _ => return Ok(None),
        }
    }
    Ok(None)
}

fn account_offers(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
    let account = parse_account_field(params, "account")?;
    let limit = match params.get("limit") {
        None => 200usize,
        Some(v) => v
            .as_u64()
            .filter(|&n| n != 0)
            .map(|n| n.min(MAX_SCAN_ENTRIES as u64) as usize)
            .ok_or_else(|| RpcError::invalid_params("limit must be a positive integer"))?,
    };
    let marker = parse_dir_page_marker(params)?;
    if view
        .read(&Keylet::account(&account))
        .ok()
        .flatten()
        .is_none()
    {
        return Err(RpcError::act_not_found("Account not found."));
    }

    let root_key = Keylet::owner_dir(&account).key;
    let (mut page_idx, mut resume_obj) = match marker {
        Some((obj_key, pg)) => (pg, Some(obj_key)),
        None => (0u64, None),
    };
    let max_scan = limit.clamp(200, MAX_SCAN_ENTRIES);
    let mut visited = HashSet::new();
    let mut offers = Vec::new();
    let mut scanned = 0usize;
    let mut next_marker: Option<(Hash256, u64)> = None;

    let mut first_page = true;
    for _ in 0..256 {
        if !visited.insert(page_idx) {
            break;
        }
        let page_kl = if page_idx == 0 {
            Keylet::unchecked(root_key)
        } else {
            Keylet::page(root_key, page_idx)
        };
        let Some(dir) = view
            .read(&page_kl)
            .map_err(|e| RpcError::internal(format!("directory scan failed: {e}")))?
        else {
            if first_page && resume_obj.is_some() {
                return Err(RpcError::invalid_params("Invalid marker."));
            }
            break;
        };
        if dir.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::DirectoryNode.as_u16()) {
            if first_page && resume_obj.is_some() {
                return Err(RpcError::invalid_params("Invalid marker."));
            }
            break;
        }
        first_page = false;
        if let Some(indexes) = dir.get_vector256(&sf::INDEXES) {
            let start_idx = match resume_obj.take() {
                Some(target) => indexes
                    .iter()
                    .position(|k| *k == target)
                    .ok_or_else(|| RpcError::invalid_params("Invalid marker."))?,
                None => 0,
            };
            let mut stopped = false;
            for &key in &indexes[start_idx..] {
                if offers.len() >= limit || scanned >= max_scan {
                    next_marker = Some((key, page_idx));
                    stopped = true;
                    break;
                }
                scanned += 1;
                if let Some(sle) = view
                    .read(&Keylet::unchecked(key))
                    .map_err(|e| RpcError::internal(format!("directory scan failed: {e}")))?
                {
                    if sle.get_u16(&sf::LEDGER_ENTRY_TYPE) == Some(LedgerEntryType::Offer as u16) {
                        let mut o = serde_json::Map::new();
                        o.insert(
                            "flags".to_owned(),
                            json!(sle.get_u32(&sf::FLAGS).unwrap_or(0)),
                        );
                        o.insert(
                            "seq".to_owned(),
                            json!(sle.get_u32(&sf::SEQUENCE).unwrap_or(0)),
                        );
                        let tg_opt = sle.get_amount(&sf::TAKER_GETS);
                        let tp_opt = sle.get_amount(&sf::TAKER_PAYS);
                        if let Some(ref tg) = tg_opt {
                            o.insert("taker_gets".to_owned(), amount_to_json(tg));
                        }
                        if let Some(ref tp) = tp_opt {
                            o.insert("taker_pays".to_owned(), amount_to_json(tp));
                        }
                        if let (Some(tp), Some(tg)) = (tp_opt.as_ref(), tg_opt.as_ref()) {
                            if !tg.is_zero() {
                                let no_issue = Issue::Iou {
                                    currency: Currency::NO_CURRENCY,
                                    issuer: AccountId::ZERO,
                                };
                                if let Ok(q) = tp.div(tg, Some(no_issue)) {
                                    o.insert("quality".to_owned(), Value::String(q.value_text()));
                                }
                            }
                        }
                        if let Some(exp) = sle.get_u32(&sf::EXPIRATION) {
                            o.insert("expiration".to_owned(), json!(exp));
                        }
                        offers.push(Value::Object(o));
                    }
                }
            }
            if stopped {
                break;
            }
        } else {
            resume_obj = None;
        }
        match dir.get_u64(&sf::INDEX_NEXT) {
            Some(next) if next != 0 => {
                if offers.len() >= limit || scanned >= max_scan {
                    next_marker = peek_next_view_dir_entry(view, root_key, next, &mut visited)?;
                    break;
                }
                page_idx = next;
            }
            _ => break,
        }
    }

    let mut res = json!({
        "account": account.to_base58(),
        "limit": limit,
        "offers": offers,
    });
    if let Some((obj_key, pg)) = next_marker {
        res["marker"] = json!(format!("{},{}", hex::encode_upper(obj_key.as_bytes()), pg));
    }
    Ok(res)
}

fn account_nfts(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
    let account = parse_account_field(params, "account")?;
    let limit = match params.get("limit") {
        None => 100usize,
        Some(v) => v
            .as_u64()
            .filter(|&n| n != 0)
            .map(|n| n.min(MAX_SCAN_ENTRIES as u64) as usize)
            .ok_or_else(|| RpcError::invalid_params("limit must be a positive integer"))?,
    };
    let marker_page: Option<Hash256> = match params.get("marker") {
        None => None,
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| RpcError::invalid_params("Invalid marker."))?;
            if s.len() != 64 {
                return Err(RpcError::invalid_params("Invalid marker."));
            }
            Some(
                s.parse::<Hash256>()
                    .map_err(|_| RpcError::invalid_params("Invalid marker."))?,
            )
        }
    };
    if view
        .read(&Keylet::account(&account))
        .ok()
        .flatten()
        .is_none()
    {
        return Err(RpcError::act_not_found("Account not found."));
    }

    let min_key = Keylet::nftoken_page_min(&account).key;
    let max_key = Keylet::nftoken_page_max(&account).key;
    if let Some(mk) = marker_page {
        if mk < min_key || mk > max_key {
            return Err(RpcError::invalid_params("Invalid marker."));
        }
    }

    const MAX_NFT_PAGES: usize = 64;
    let mut nfts = Vec::new();
    let mut cur = marker_page.unwrap_or(min_key);
    let mut first = true;
    let mut pages_scanned = 0usize;
    let mut next_marker: Option<Hash256> = None;

    loop {
        // Use an unbounded successor query and check `k > max_key` so the terminal
        // `max_key` NFTokenPage is included (view.succ upper bound is exclusive).
        let next_key = if first {
            first = false;
            if view.read(&Keylet::unchecked(cur)).ok().flatten().is_some() {
                Some(cur)
            } else {
                view.succ(&cur, None)
            }
        } else {
            view.succ(&cur, None)
        };
        let Some(k) = next_key else {
            break;
        };
        if k > max_key {
            break;
        }
        if nfts.len() >= limit || pages_scanned >= MAX_NFT_PAGES {
            next_marker = Some(k);
            break;
        }
        pages_scanned += 1;
        cur = k;
        if let Ok(Some(page)) = view.read(&Keylet::unchecked(k)) {
            if let Some(arr) = page.get_array(&sf::NFTOKENS) {
                for (_f, tok) in arr.iter() {
                    if let Some(id) = tok.get_h256(&sf::NFTOKEN_ID) {
                        let b = id.as_bytes();
                        let flags = u16::from_be_bytes([b[0], b[1]]);
                        let transfer_fee = u16::from_be_bytes([b[2], b[3]]);
                        let issuer = AccountId::from_slice(&b[4..24]).ok();
                        let scrambled_taxon = u32::from_be_bytes([b[24], b[25], b[26], b[27]]);
                        let serial = u32::from_be_bytes([b[28], b[29], b[30], b[31]]);
                        let taxon = scrambled_taxon
                            ^ ((384160001u32.wrapping_mul(serial)).wrapping_add(2459));
                        let mut obj = serde_json::Map::new();
                        obj.insert("NFTokenID".to_owned(), Value::String(id.to_string()));
                        obj.insert("Flags".to_owned(), json!(flags));
                        obj.insert("TransferFee".to_owned(), json!(transfer_fee));
                        if let Some(iss) = issuer {
                            obj.insert("Issuer".to_owned(), Value::String(iss.to_base58()));
                        }
                        obj.insert("NFTokenTaxon".to_owned(), json!(taxon));
                        obj.insert("nft_serial".to_owned(), json!(serial));
                        if let Some(uri) = tok.get_vl(&sf::URI) {
                            obj.insert("URI".to_owned(), Value::String(hex::encode_upper(uri)));
                        }
                        nfts.push(Value::Object(obj));
                    }
                }
            }
        }
    }

    let mut res = json!({
        "account": account.to_base58(),
        "account_nfts": nfts,
        "limit": limit,
    });
    if let Some(mk) = next_marker {
        res["marker"] = json!(hex::encode_upper(mk.as_bytes()));
    }
    Ok(res)
}

const LSF_LOW_FREEZE: u32 = 0x0040_0000;
const LSF_HIGH_FREEZE: u32 = 0x0080_0000;

#[derive(Default)]
struct GatewayBalancesAcc {
    obligations: BTreeMap<String, f64>,
    balances: BTreeMap<String, Vec<Value>>,
    assets: BTreeMap<String, Vec<Value>>,
    frozen_balances: BTreeMap<String, Vec<Value>>,
}

struct GatewayLineContribution {
    peer: AccountId,
    currency: String,
    acct_bal_val: f64,
    frozen: bool,
}

fn extract_gateway_line_contribution(
    sle: &STObject,
    account: AccountId,
) -> Option<GatewayLineContribution> {
    if sle.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::RippleState as u16) {
        return None;
    }
    let (low_lim, high_lim, bal) = (
        sle.get_amount(&sf::LOW_LIMIT)?,
        sle.get_amount(&sf::HIGH_LIMIT)?,
        sle.get_amount(&sf::BALANCE)?,
    );
    let (
        Issue::Iou {
            issuer: low_acct, ..
        },
        Issue::Iou {
            issuer: high_acct, ..
        },
        Some(cur),
    ) = (low_lim.issue(), high_lim.issue(), bal.currency())
    else {
        return None;
    };
    let flags = sle.get_u32(&sf::FLAGS).unwrap_or(0);
    let (peer, acct_bal_val, frozen) = if low_acct == account {
        (high_acct, amount_to_f64(&bal), (flags & LSF_LOW_FREEZE) != 0)
    } else if high_acct == account {
        (
            low_acct,
            -amount_to_f64(&bal),
            (flags & LSF_HIGH_FREEZE) != 0,
        )
    } else {
        return None;
    };
    if acct_bal_val == 0.0 {
        return None;
    }
    Some(GatewayLineContribution {
        peer,
        currency: cur.to_string(),
        acct_bal_val,
        frozen,
    })
}

fn apply_gateway_contribution(
    c: GatewayLineContribution,
    hotwallets: &HashSet<AccountId>,
    acc: &mut GatewayBalancesAcc,
) {
    if hotwallets.contains(&c.peer) {
        acc.balances
            .entry(c.peer.to_base58())
            .or_default()
            .push(json!({
                "currency": c.currency,
                "value": format!("{}", -c.acct_bal_val),
            }));
    } else if c.acct_bal_val > 0.0 {
        acc.assets
            .entry(c.peer.to_base58())
            .or_default()
            .push(json!({
                "currency": c.currency,
                "value": format!("{}", c.acct_bal_val),
            }));
    } else if c.frozen {
        acc.frozen_balances
            .entry(c.peer.to_base58())
            .or_default()
            .push(json!({
                "currency": c.currency,
                "value": format!("{}", -c.acct_bal_val),
            }));
    } else if c.acct_bal_val < 0.0 {
        *acc.obligations.entry(c.currency).or_insert(0.0) += -c.acct_bal_val;
    }
}

fn parse_hotwallets(params: &Value) -> HashSet<AccountId> {
    let mut hotwallets: HashSet<AccountId> = HashSet::new();
    if let Some(hw) = params.get("hotwallet") {
        if let Some(s) = hw.as_str() {
            if let Ok(a) = AccountId::from_base58(s) {
                hotwallets.insert(a);
            }
        } else if let Some(arr) = hw.as_array() {
            for item in arr {
                if let Some(s) = item.as_str() {
                    if let Ok(a) = AccountId::from_base58(s) {
                        hotwallets.insert(a);
                    }
                }
            }
        }
    }
    hotwallets
}

fn accumulate_gateway_ripple_state(
    sle: &STObject,
    account: AccountId,
    hotwallets: &HashSet<AccountId>,
    acc: &mut GatewayBalancesAcc,
) {
    if let Some(c) = extract_gateway_line_contribution(sle, account) {
        apply_gateway_contribution(c, hotwallets, acc);
    }
}

fn finish_gateway_balances(account: AccountId, acc: GatewayBalancesAcc) -> Value {
    let mut res = serde_json::Map::new();
    res.insert("account".to_owned(), Value::String(account.to_base58()));
    if !acc.obligations.is_empty() {
        let mut obs = serde_json::Map::new();
        for (k, v) in acc.obligations {
            obs.insert(k, Value::String(format!("{v}")));
        }
        res.insert("obligations".to_owned(), Value::Object(obs));
    }
    if !acc.balances.is_empty() {
        res.insert("balances".to_owned(), json!(acc.balances));
    }
    if !acc.assets.is_empty() {
        res.insert("assets".to_owned(), json!(acc.assets));
    }
    if !acc.frozen_balances.is_empty() {
        res.insert("frozen_balances".to_owned(), json!(acc.frozen_balances));
    }
    Value::Object(res)
}

pub(crate) fn gateway_scan_pool() -> Result<&'static rayon::ThreadPool, RpcError> {
    static POOL: OnceLock<Result<rayon::ThreadPool, String>> = OnceLock::new();
    match POOL.get_or_init(|| {
        rayon::ThreadPoolBuilder::new()
            .num_threads(48)
            .thread_name(|i| format!("gw-bal-{i}"))
            .build()
            .map_err(|e| format!("failed to initialize gateway_balances thread pool: {e}"))
    }) {
        Ok(pool) => Ok(pool),
        Err(msg) => Err(RpcError::internal(msg.clone())),
    }
}

const MAX_CONCURRENT_GATEWAY_SCANS: usize = 4;
const MAX_AGGREGATE_DIR_PAGES: usize = 262_144;
const GATEWAY_BALANCES_CACHE_CAP: usize = 16;
const MAX_CACHED_HOTWALLETS: usize = 64;
const MAX_CACHED_GATEWAY_JSON_BYTES: usize = 262_144;
const MAX_GATEWAY_DELTA_RING: usize = 256;
const MAX_CHANGES_PER_DELTA: usize = 16_384;
const MAX_DELTA_RING_TOTAL_CHANGES: usize = 131_072;
const MAX_INCREMENTAL_GATEWAYS: usize = 8;
const MAX_INCREMENTAL_TOTAL_LINES: usize = 400_000;

type GatewayCacheKey = ([u8; 32], AccountId, Vec<AccountId>);
type GatewayCache = RwLock<VecDeque<(GatewayCacheKey, Arc<Value>)>>;
type DeltaChangeList = Arc<Vec<(Hash256, Option<ParsedRippleLine>)>>;

#[derive(Clone, Debug)]
struct ParsedRippleLine {
    low_issuer: AccountId,
    high_issuer: AccountId,
    currency: String,
    balance_val: f64,
    flags: u32,
}

impl ParsedRippleLine {
    fn contribution_for(&self, account: AccountId) -> Option<GatewayLineContribution> {
        let (peer, acct_bal_val, frozen) = if self.low_issuer == account {
            (
                self.high_issuer,
                self.balance_val,
                (self.flags & LSF_LOW_FREEZE) != 0,
            )
        } else if self.high_issuer == account {
            (
                self.low_issuer,
                -self.balance_val,
                (self.flags & LSF_HIGH_FREEZE) != 0,
            )
        } else {
            return None;
        };
        if acct_bal_val == 0.0 {
            return None;
        }
        Some(GatewayLineContribution {
            peer,
            currency: self.currency.clone(),
            acct_bal_val,
            frozen,
        })
    }
}

struct GatewayLedgerDelta {
    parent_hash: [u8; 32],
    ledger_hash: [u8; 32],
    /// `Some(line)` for created/modified RippleState entries; `None` for deleted state keys.
    changes: DeltaChangeList,
}

struct IncrementalGatewayEntry {
    account: AccountId,
    ledger_hash: [u8; 32],
    lines: BTreeMap<Hash256, GatewayLineContribution>,
}

struct IncrementalGatewayCache {
    entries: VecDeque<IncrementalGatewayEntry>,
    total_lines: usize,
}

impl IncrementalGatewayCache {
    fn new() -> Self {
        Self {
            entries: VecDeque::with_capacity(MAX_INCREMENTAL_GATEWAYS),
            total_lines: 0,
        }
    }

    fn upsert(&mut self, entry: IncrementalGatewayEntry) {
        if entry.lines.len() > MAX_INCREMENTAL_TOTAL_LINES {
            return;
        }
        if let Some(pos) = self.entries.iter().position(|e| e.account == entry.account) {
            if let Some(old) = self.entries.remove(pos) {
                self.total_lines = self.total_lines.saturating_sub(old.lines.len());
            }
        }
        while self.entries.len() >= MAX_INCREMENTAL_GATEWAYS
            || self.total_lines.saturating_add(entry.lines.len()) > MAX_INCREMENTAL_TOTAL_LINES
        {
            let Some(evicted) = self.entries.pop_front() else {
                break;
            };
            self.total_lines = self.total_lines.saturating_sub(evicted.lines.len());
        }
        self.total_lines += entry.lines.len();
        self.entries.push_back(entry);
    }
}

fn gateway_delta_ring() -> &'static RwLock<VecDeque<GatewayLedgerDelta>> {
    static RING: OnceLock<RwLock<VecDeque<GatewayLedgerDelta>>> = OnceLock::new();
    RING.get_or_init(|| RwLock::new(VecDeque::with_capacity(MAX_GATEWAY_DELTA_RING)))
}

fn gateway_incremental_cache() -> &'static RwLock<IncrementalGatewayCache> {
    static INC: OnceLock<RwLock<IncrementalGatewayCache>> = OnceLock::new();
    INC.get_or_init(|| RwLock::new(IncrementalGatewayCache::new()))
}

fn gateway_balances_cache() -> &'static GatewayCache {
    static CACHE: OnceLock<GatewayCache> = OnceLock::new();
    CACHE.get_or_init(|| RwLock::new(VecDeque::with_capacity(GATEWAY_BALANCES_CACHE_CAP)))
}

/// Zero-allocation canonical binary fast-scanner for `DirectoryNode` entries.
///
/// Extracts `(index_next, indexes_raw_bytes)` without allocating an `STObject`.
/// Returns `None` to signal the caller to fall back to full `xrpl_codec::deserialize`.
pub(crate) fn fast_parse_directory_node(raw: &[u8]) -> Option<(Option<u64>, &[u8])> {
    if raw.len() < 3 || raw[0] != 0x11 {
        return None;
    }
    if u16::from_be_bytes([raw[1], raw[2]]) != LedgerEntryType::DirectoryNode as u16 {
        return None;
    }
    let mut rest = &raw[3..];
    let mut prev_key: (u16, u16) = (1, 1); // LedgerEntryType (type=1, field=1)
    let mut index_next: Option<u64> = None;
    let mut indexes_raw: &[u8] = &[];

    while !rest.is_empty() {
        let (type_code, field_code) = xrpl_codec::decode_header(&mut rest).ok()?;
        let cur_key = (type_code, field_code);
        if cur_key <= prev_key {
            return None;
        }
        prev_key = cur_key;
        match type_code {
            1 => {
                if rest.len() < 2 {
                    return None;
                }
                rest = &rest[2..];
            }
            2 => {
                if rest.len() < 4 {
                    return None;
                }
                rest = &rest[4..];
            }
            3 => {
                if rest.len() < 8 {
                    return None;
                }
                if field_code == sf::INDEX_NEXT.field_code {
                    let v = u64::from_be_bytes([
                        rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6], rest[7],
                    ]);
                    index_next = Some(v);
                }
                rest = &rest[8..];
            }
            4 => {
                if rest.len() < 16 {
                    return None;
                }
                rest = &rest[16..];
            }
            5 => {
                if rest.len() < 32 {
                    return None;
                }
                rest = &rest[32..];
            }
            7 | 8 => {
                let _vl = read_vl(&mut rest).ok()?;
            }
            16 => {
                if rest.is_empty() {
                    return None;
                }
                rest = &rest[1..];
            }
            17 => {
                if rest.len() < 20 {
                    return None;
                }
                rest = &rest[20..];
            }
            19 => {
                let vl = read_vl(&mut rest).ok()?;
                if field_code == sf::INDEXES.field_code {
                    if vl.len() % 32 != 0 {
                        return None;
                    }
                    indexes_raw = vl;
                }
            }
            _ => return None,
        }
    }
    Some((index_next, indexes_raw))
}

/// Strictly decodes a `RippleState` SLE via full `xrpl_codec::deserialize` for delta
/// recording, returning `Ok(None)` for non-`RippleState` entries and `Err` if a recognized
/// `RippleState` blob is malformed or missing required IOU fields (fails closed).
fn parse_ripple_line_raw_strict(raw: &[u8]) -> Result<Option<ParsedRippleLine>, RpcError> {
    if raw.len() >= 3
        && raw[0] == 0x11
        && u16::from_be_bytes([raw[1], raw[2]]) != LedgerEntryType::RippleState as u16
    {
        return Ok(None);
    }
    let sle =
        deserialize(raw).map_err(|e| RpcError::internal(format!("state decode failed: {e}")))?;
    if sle.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::RippleState as u16) {
        return Ok(None);
    }
    let (Some(low_lim), Some(high_lim), Some(bal)) = (
        sle.get_amount(&sf::LOW_LIMIT),
        sle.get_amount(&sf::HIGH_LIMIT),
        sle.get_amount(&sf::BALANCE),
    ) else {
        return Err(RpcError::internal(
            "RippleState missing required amount fields",
        ));
    };
    let (
        Issue::Iou {
            issuer: low_issuer, ..
        },
        Issue::Iou {
            issuer: high_issuer,
            ..
        },
        Some(cur),
    ) = (low_lim.issue(), high_lim.issue(), bal.currency())
    else {
        return Err(RpcError::internal("RippleState contains non-IOU amount"));
    };
    Ok(Some(ParsedRippleLine {
        low_issuer,
        high_issuer,
        currency: cur.to_string(),
        balance_val: amount_to_f64(&bal),
        flags: sle.get_u32(&sf::FLAGS).unwrap_or(0),
    }))
}

/// Records a committed ledger's `RippleState` & deletion delta into the 32-ledger ring buffer
/// using a non-blocking `try_write()` so consensus is never stalled. Fails closed (skips
/// recording) if the delta exceeds `MAX_CHANGES_PER_DELTA`, any `RippleState` fails strict
/// decoding, or the ring lock is contended.
pub(crate) fn record_gateway_ledger_delta(
    parent_hash: [u8; 32],
    ledger_hash: [u8; 32],
    changes: &[([u8; 32], Option<Vec<u8>>)],
) {
    if changes.len() > MAX_CHANGES_PER_DELTA {
        return;
    }
    let mut parsed_changes = Vec::new();
    for (key_bytes, val_opt) in changes {
        let key = Hash256::from_bytes(*key_bytes);
        match val_opt {
            None => parsed_changes.push((key, None)),
            Some(raw) => match parse_ripple_line_raw_strict(raw) {
                Ok(Some(line)) => parsed_changes.push((key, Some(line))),
                Ok(None) => {}
                Err(_) => return,
            },
        }
    }
    if let Ok(mut ring) = gateway_delta_ring().try_write() {
        if ring
            .iter()
            .any(|d| d.ledger_hash == ledger_hash && d.parent_hash == parent_hash)
        {
            return;
        }
        let mut total_changes: usize = ring.iter().map(|d| d.changes.len()).sum();
        while ring.len() >= MAX_GATEWAY_DELTA_RING
            || (total_changes.saturating_add(parsed_changes.len()) > MAX_DELTA_RING_TOTAL_CHANGES
                && !ring.is_empty())
        {
            if let Some(evicted) = ring.pop_front() {
                total_changes = total_changes.saturating_sub(evicted.changes.len());
            } else {
                break;
            }
        }
        ring.push_back(GatewayLedgerDelta {
            parent_hash,
            ledger_hash,
            changes: Arc::new(parsed_changes),
        });
    }
}

/// Attempts to answer `gateway_balances` for `account` at `target_hash` from the incremental
/// per-issuer cache, advancing it across any contiguous `Arc`-shared deltas in
/// `gateway_delta_ring()` while enforcing the aggregate `MAX_INCREMENTAL_TOTAL_LINES` cap.
fn try_incremental_gateway_balances(
    account: AccountId,
    target_hash: [u8; 32],
    hotwallets: &HashSet<AccountId>,
) -> Option<Value> {
    let cached_hash = {
        let guard = gateway_incremental_cache().read().ok()?;
        guard
            .entries
            .iter()
            .find(|e| e.account == account)
            .map(|e| e.ledger_hash)?
    };

    let pending_deltas: Vec<DeltaChangeList> = if cached_hash == target_hash {
        Vec::new()
    } else {
        let ring = gateway_delta_ring().read().ok()?;
        let mut chain_rev: Vec<DeltaChangeList> = Vec::new();
        let mut cur = target_hash;
        let mut found = false;
        for _ in 0..MAX_GATEWAY_DELTA_RING {
            let Some(delta) = ring.iter().rev().find(|d| d.ledger_hash == cur) else {
                break;
            };
            chain_rev.push(Arc::clone(&delta.changes));
            if delta.parent_hash == cached_hash {
                found = true;
                break;
            }
            cur = delta.parent_hash;
        }
        if !found {
            return None;
        }
        chain_rev.reverse();
        chain_rev
    };

    let mut acc = GatewayBalancesAcc::default();
    if pending_deltas.is_empty() {
        let guard = gateway_incremental_cache().read().ok()?;
        let entry = guard.entries.iter().find(|e| e.account == account)?;
        if entry.ledger_hash != target_hash {
            return None;
        }
        for c in entry.lines.values() {
            apply_gateway_contribution(
                GatewayLineContribution {
                    peer: c.peer,
                    currency: c.currency.clone(),
                    acct_bal_val: c.acct_bal_val,
                    frozen: c.frozen,
                },
                hotwallets,
                &mut acc,
            );
        }
    } else {
        let mut guard = gateway_incremental_cache().write().ok()?;
        let pos = guard.entries.iter().position(|e| e.account == account)?;
        if guard.entries[pos].ledger_hash != cached_hash {
            return None;
        }
        let old_len = guard.entries[pos].lines.len();
        let new_len = {
            let entry = &mut guard.entries[pos];
            for delta_changes in &pending_deltas {
                for (key, line_opt) in delta_changes.iter() {
                    match line_opt {
                        None => {
                            entry.lines.remove(key);
                        }
                        Some(line) => {
                            if line.low_issuer == account || line.high_issuer == account {
                                match line.contribution_for(account) {
                                    Some(c) => {
                                        entry.lines.insert(*key, c);
                                        if entry.lines.len() > MAX_INCREMENTAL_TOTAL_LINES {
                                            break;
                                        }
                                    }
                                    None => {
                                        entry.lines.remove(key);
                                    }
                                }
                            }
                        }
                    }
                }
                if entry.lines.len() > MAX_INCREMENTAL_TOTAL_LINES {
                    break;
                }
            }
            entry.ledger_hash = target_hash;
            entry.lines.len()
        };
        guard.total_lines = guard.total_lines.saturating_sub(old_len) + new_len;
        if new_len > MAX_INCREMENTAL_TOTAL_LINES {
            if let Some(evicted) = guard.entries.remove(pos) {
                guard.total_lines = guard.total_lines.saturating_sub(evicted.lines.len());
            }
            return None;
        }
        if let Some(updated) = guard.entries.remove(pos) {
            guard.entries.push_back(updated);
        }
        while guard.total_lines > MAX_INCREMENTAL_TOTAL_LINES && guard.entries.len() > 1 {
            if let Some(evicted) = guard.entries.pop_front() {
                guard.total_lines = guard.total_lines.saturating_sub(evicted.lines.len());
            } else {
                break;
            }
        }
        let entry = guard.entries.back()?;
        for c in entry.lines.values() {
            apply_gateway_contribution(
                GatewayLineContribution {
                    peer: c.peer,
                    currency: c.currency.clone(),
                    acct_bal_val: c.acct_bal_val,
                    frozen: c.frozen,
                },
                hotwallets,
                &mut acc,
            );
        }
    }

    Some(finish_gateway_balances(account, acc))
}

/// Converts a canonical XRPL IOU `(mantissa, exp, is_positive)` to `f64` using exact
/// IEEE-754 decimal parsing on a stack buffer so results match `amount_to_f64` bit-for-bit.
#[inline]
fn iou_parts_to_f64_exact(mantissa: u64, exp: i32, is_positive: bool) -> Option<f64> {
    if mantissa == 0 {
        return Some(0.0);
    }
    use std::io::Write;
    let mut stack = [0u8; 40];
    let mut cursor = std::io::Cursor::new(&mut stack[..]);
    if !is_positive {
        cursor.write_all(b"-").ok()?;
    }
    write!(cursor, "{mantissa}e{exp}").ok()?;
    let len = cursor.position() as usize;
    let s = std::str::from_utf8(&stack[..len]).ok()?;
    s.parse::<f64>().ok()
}

/// Decodes a canonical 48-byte XRPL IOU amount slice into `(value_f64, currency, issuer)`,
/// enforcing the same canonical mantissa/exponent/zero-encoding invariants as `STAmount::decode`.
#[inline]
fn decode_iou_amount_48(buf: &[u8]) -> Option<(f64, Currency, AccountId)> {
    if buf.len() != 48 {
        return None;
    }
    let bits = u64::from_be_bytes([
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
    ]);
    // Bit 63 must be 1 for IOU (0 is XRP/MPT).
    if (bits & (1u64 << 63)) == 0 {
        return None;
    }
    let is_positive = (bits & (1u64 << 62)) != 0;
    let mantissa = bits & 0x003F_FFFF_FFFF_FFFF;
    let val = if mantissa == 0 {
        // Canonical zero IOU has exact header 0x8000_0000_0000_0000.
        if bits != 0x8000_0000_0000_0000 {
            return None;
        }
        0.0
    } else {
        if !(1_000_000_000_000_000..10_000_000_000_000_000).contains(&mantissa) {
            return None;
        }
        let exp = (((bits >> 54) & 0xFF) as i32) - 97;
        if !(-96..=80).contains(&exp) {
            return None;
        }
        iou_parts_to_f64_exact(mantissa, exp, is_positive)?
    };
    let mut cur_bytes = [0u8; 20];
    cur_bytes.copy_from_slice(&buf[8..28]);
    let cur = Currency(cur_bytes);
    if cur == Currency::XRP {
        return None;
    }
    let mut iss_bytes = [0u8; 20];
    iss_bytes.copy_from_slice(&buf[28..48]);
    Some((val, cur, AccountId(iss_bytes)))
}

/// Zero-allocation canonical binary fast-scanner for `RippleState` entries.
///
/// Returns `Some(Some(line))` for a valid `RippleState`, `Some(None)` when the entry is
/// definitely not a `RippleState`, or `None` to fall back to full `xrpl_codec::deserialize`.
fn fast_parse_ripple_line(raw: &[u8]) -> Option<Option<ParsedRippleLine>> {
    // Canonical XRPL SLEs start with LedgerEntryType: UInt16 (type=1, field=1) => 0x11, hi, lo.
    if raw.len() < 3 || raw[0] != 0x11 {
        return None;
    }
    if u16::from_be_bytes([raw[1], raw[2]]) != LedgerEntryType::RippleState as u16 {
        return Some(None);
    }
    let mut pos = 3usize;
    let mut flags: u32 = 0;
    let mut balance: Option<(f64, Currency)> = None;
    let mut low_issuer: Option<AccountId> = None;
    let mut high_issuer: Option<AccountId> = None;

    while pos < raw.len() {
        let b0 = raw[pos];
        pos += 1;
        let mut type_code = (b0 >> 4) as u16;
        let mut field_code = (b0 & 0x0F) as u16;
        if type_code == 0 {
            if pos >= raw.len() {
                return None;
            }
            type_code = u16::from(raw[pos]);
            pos += 1;
        }
        if field_code == 0 {
            if pos >= raw.len() {
                return None;
            }
            field_code = u16::from(raw[pos]);
            pos += 1;
        }
        // Canonical order: once we pass STType::Amount (6), we have seen all Amount fields.
        if type_code > 6 {
            break;
        }
        match type_code {
            1 => pos = pos.checked_add(2)?,
            2 => {
                let end = pos.checked_add(4)?;
                if end > raw.len() {
                    return None;
                }
                if field_code == sf::FLAGS.field_code {
                    flags = u32::from_be_bytes([
                        raw[pos],
                        raw[pos + 1],
                        raw[pos + 2],
                        raw[pos + 3],
                    ]);
                }
                pos = end;
            }
            3 => pos = pos.checked_add(8)?,
            4 => pos = pos.checked_add(16)?,
            5 => pos = pos.checked_add(32)?,
            6 => {
                if pos >= raw.len() {
                    return None;
                }
                let first = raw[pos];
                let is_iou = (first & 0x80) != 0;
                if is_iou {
                    let end = pos.checked_add(48)?;
                    if end > raw.len() {
                        return None;
                    }
                    let slice = &raw[pos..end];
                    pos = end;
                    match field_code {
                        c if c == sf::BALANCE.field_code => {
                            let (val, cur, _) = decode_iou_amount_48(slice)?;
                            balance = Some((val, cur));
                        }
                        c if c == sf::LOW_LIMIT.field_code => {
                            let (_, _, iss) = decode_iou_amount_48(slice)?;
                            low_issuer = Some(iss);
                        }
                        c if c == sf::HIGH_LIMIT.field_code => {
                            let (_, _, iss) = decode_iou_amount_48(slice)?;
                            high_issuer = Some(iss);
                        }
                        _ => {}
                    }
                    if balance.is_some() && low_issuer.is_some() && high_issuer.is_some() {
                        break;
                    }
                } else {
                    // Non-IOU amount (XRP or MPT): fall back to full codec for exact decoding.
                    return None;
                }
            }
            _ => return None,
        }
        if pos > raw.len() {
            return None;
        }
    }

    let (balance_val, cur) = balance?;
    let low_issuer = low_issuer?;
    let high_issuer = high_issuer?;
    Some(Some(ParsedRippleLine {
        low_issuer,
        high_issuer,
        currency: cur.to_string(),
        balance_val,
        flags,
    }))
}

fn fast_extract_gateway_line_contribution(
    raw: &[u8],
    account: AccountId,
) -> Option<Option<GatewayLineContribution>> {
    match fast_parse_ripple_line(raw)? {
        Some(line) => Some(line.contribution_for(account)),
        None => Some(None),
    }
}

struct GatewayScanPermit(&'static AtomicUsize);

impl Drop for GatewayScanPermit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn try_acquire_gateway_scan_permit() -> Result<GatewayScanPermit, RpcError> {
    static IN_FLIGHT: AtomicUsize = AtomicUsize::new(0);
    let mut cur = IN_FLIGHT.load(Ordering::Acquire);
    loop {
        if cur >= MAX_CONCURRENT_GATEWAY_SCANS {
            return Err(RpcError::internal(
                "gateway_balances concurrency limit reached; retry shortly.",
            ));
        }
        match IN_FLIGHT.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => return Ok(GatewayScanPermit(&IN_FLIGHT)),
            Err(observed) => cur = observed,
        }
    }
}

/// High-throughput parallel `gateway_balances` directly over a lock-free Bonneville
/// [`StateSnapshot`]:
/// 1. Serves repeat validated-ledger queries in <1 ms from a 16-entry per-ledger cache.
/// 2. Sorts all owner-directory keys by physical Bonneville `Loc` (file offset) before
///    issuing parallel QD=32 `pread`s across an isolated thread pool.
/// 3. Extracts `RippleState` balances with a zero-allocation binary fast-scanner (falling
///    back to full codec on any non-standard layout) and accumulates in exact serial
///    directory order for bit-for-bit parity.
fn gateway_balances_from_snapshot(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    let account = parse_account_field(params, "account")?;
    let hotwallets = parse_hotwallets(params);
    let mut sorted_hw: Vec<AccountId> = hotwallets.iter().copied().collect();
    sorted_hw.sort_unstable();
    let cache_key: Option<GatewayCacheKey> =
        if validated && sorted_hw.len() <= MAX_CACHED_HOTWALLETS {
            Some((header.hash, account, sorted_hw))
        } else {
            None
        };

    if snap
        .get(&Keylet::account(&account).key.0)
        .map_err(|e| RpcError::internal(format!("account lookup failed: {e}")))?
        .is_none()
    {
        return Err(RpcError::act_not_found("Account not found."));
    }

    if let Some(ref ck) = cache_key {
        let hit = gateway_balances_cache().read().ok().and_then(|guard| {
            guard
                .iter()
                .find(|(k, _)| k == ck)
                .map(|(_, v)| Arc::clone(v))
        });
        if let Some(cached) = hit {
            return Ok((*cached).clone());
        }
    }

    if validated {
        if let Some(result) = try_incremental_gateway_balances(account, header.hash, &hotwallets) {
            if let Some(ck) = cache_key {
                let approx_bytes = serde_json::to_vec(&result).map_or(usize::MAX, |v| v.len());
                if approx_bytes <= MAX_CACHED_GATEWAY_JSON_BYTES {
                    let arc_res = Arc::new(result.clone());
                    if let Ok(mut guard) = gateway_balances_cache().write() {
                        if !guard.iter().any(|(k, _)| k == &ck) {
                            if guard.len() >= GATEWAY_BALANCES_CACHE_CAP {
                                guard.pop_front();
                            }
                            guard.push_back((ck, arc_res));
                        }
                    }
                }
            }
            return Ok(result);
        }
    }

    let _permit = try_acquire_gateway_scan_permit()?;
    let pool = gateway_scan_pool()?;

    // Phase 1: Collect item keys across owner-directory pages using speculative 128-page
    // parallel Loc-sorted batch prefetching + zero-alloc DirectoryNode fast-scanner.
    // Strictly follows `INDEX_NEXT` so sparse/fragmented directories remain 100% exact.
    const DIR_PREFETCH_BATCH: u64 = 128;
    let root_key = Keylet::owner_dir(&account).key;
    let mut page_idx = 0u64;
    let mut visited = HashSet::new();
    let mut keys: Vec<Hash256> = Vec::new();
    type PrefetchedDirMap = std::collections::HashMap<u64, Result<Option<Arc<[u8]>>, RpcError>>;
    let mut prefetched: PrefetchedDirMap = std::collections::HashMap::new();
    let mut completed = false;
    for _ in 0..MAX_AGGREGATE_DIR_PAGES {
        if !visited.insert(page_idx) {
            completed = true;
            break;
        }
        let raw_dir = if let Some(hit) = prefetched.remove(&page_idx) {
            let Some(raw) = hit? else {
                completed = true;
                break;
            };
            raw
        } else {
            prefetched.clear();
            let mut batch: Vec<(u64, Hash256, u64)> =
                Vec::with_capacity(DIR_PREFETCH_BATCH as usize);
            for offset in 0..DIR_PREFETCH_BATCH {
                let Some(p) = page_idx.checked_add(offset) else {
                    break;
                };
                if visited.contains(&p) && p != page_idx {
                    continue;
                }
                let dk = if p == 0 {
                    root_key
                } else {
                    Keylet::page(root_key, p).key
                };
                if let Some(loc) = snap.find_loc(&dk.0) {
                    batch.push((p, dk, loc));
                } else if offset == 0 {
                    break;
                }
            }
            if batch.is_empty() {
                completed = true;
                break;
            }
            batch.sort_unstable_by_key(|&(_, _, loc)| loc);
            type PrefetchedPage = (u64, Result<Option<Arc<[u8]>>, RpcError>);
            let fetched: Vec<PrefetchedPage> = pool.install(|| {
                batch
                    .par_iter()
                    .map(|&(p, dk, loc)| {
                        let res = snap
                            .get_arc_by_loc(&dk.0, loc)
                            .map_err(|e| RpcError::internal(format!("directory read failed: {e}")));
                        (p, res)
                    })
                    .collect()
            });
            for (p, res) in fetched {
                prefetched.insert(p, res);
            }
            let Some(hit) = prefetched.remove(&page_idx) else {
                completed = true;
                break;
            };
            let Some(raw) = hit? else {
                completed = true;
                break;
            };
            raw
        };
        if let Some((next_opt, indexes_raw)) = fast_parse_directory_node(&raw_dir) {
            let count = indexes_raw.len() / 32;
            if keys.len().saturating_add(count) > MAX_AGGREGATE_SCAN_ENTRIES {
                return Err(RpcError::internal(
                    "gateway_balances exceeded maximum owner directory entry limit.",
                ));
            }
            for &chunk in indexes_raw.as_chunks::<32>().0 {
                keys.push(Hash256::from_bytes(chunk));
            }
            match next_opt {
                Some(next) if next != 0 => page_idx = next,
                _ => {
                    completed = true;
                    break;
                }
            }
        } else {
            let dir = deserialize(&raw_dir)
                .map_err(|e| RpcError::internal(format!("directory decode failed: {e}")))?;
            if let Some(indexes) = dir.get_vector256(&sf::INDEXES) {
                if keys.len().saturating_add(indexes.len()) > MAX_AGGREGATE_SCAN_ENTRIES {
                    return Err(RpcError::internal(
                        "gateway_balances exceeded maximum owner directory entry limit.",
                    ));
                }
                keys.extend_from_slice(indexes);
            }
            match dir.get_u64(&sf::INDEX_NEXT) {
                Some(next) if next != 0 => page_idx = next,
                _ => {
                    completed = true;
                    break;
                }
            }
        }
    }
    if !completed {
        return Err(RpcError::internal(
            "gateway_balances exceeded maximum owner directory page limit.",
        ));
    }

    // Phase 2: Pure-RAM Loc resolution + sort by physical disk offset (Loc) for
    // coalesced 256 KiB sequential NVMe reads across 48 threads with zero-copy scanning.
    let mut located: Vec<(usize, [u8; 32], u64)> = Vec::with_capacity(keys.len());
    for (orig_idx, key) in keys.into_iter().enumerate() {
        if let Some(loc) = snap.find_loc(&key.0) {
            located.push((orig_idx, key.0, loc));
        }
    }
    located.sort_unstable_by_key(|&(_, _, loc)| loc);

    type IndexedContribution = (usize, Hash256, GatewayLineContribution);
    let chunk_results: Result<Vec<Vec<IndexedContribution>>, RpcError> = pool.install(|| {
        located
            .par_chunks(256)
            .map(|chunk| {
                let mut local = Vec::new();
                let mut decode_err: Option<RpcError> = None;
                snap.visit_sorted_locs(chunk, |orig_idx, key_bytes, raw| {
                    if decode_err.is_some() {
                        return Ok(());
                    }
                    let contrib = match fast_extract_gateway_line_contribution(raw, account) {
                        Some(opt) => opt,
                        None => match deserialize(raw) {
                            Ok(sle) => extract_gateway_line_contribution(&sle, account),
                            Err(e) => {
                                decode_err =
                                    Some(RpcError::internal(format!("state decode failed: {e}")));
                                return Ok(());
                            }
                        },
                    };
                    if let Some(c) = contrib {
                        local.push((orig_idx, Hash256::from_bytes(key_bytes), c));
                    }
                    Ok(())
                })
                .map_err(|e| RpcError::internal(format!("state read failed: {e}")))?;
                if let Some(err) = decode_err {
                    return Err(err);
                }
                Ok(local)
            })
            .collect()
    });

    // Sort by canonical Hash256 key order so cold scans and incremental BTreeMap folds
    // accumulate floating-point sums and per-peer arrays in identical deterministic order.
    let mut ordered: Vec<(usize, Hash256, GatewayLineContribution)> = Vec::new();
    for mut chunk in chunk_results? {
        ordered.append(&mut chunk);
    }
    ordered.sort_unstable_by_key(|(_, key, _)| *key);

    let mut total = GatewayBalancesAcc::default();
    let mut cached_lines: Option<BTreeMap<Hash256, GatewayLineContribution>> =
        if validated && ordered.len() <= MAX_INCREMENTAL_TOTAL_LINES {
            Some(BTreeMap::new())
        } else {
            None
        };
    for (_, key, c) in ordered {
        if let Some(ref mut map) = cached_lines {
            map.insert(
                key,
                GatewayLineContribution {
                    peer: c.peer,
                    currency: c.currency.clone(),
                    acct_bal_val: c.acct_bal_val,
                    frozen: c.frozen,
                },
            );
        }
        apply_gateway_contribution(c, &hotwallets, &mut total);
    }
    if let Some(lines) = cached_lines {
        if let Ok(mut guard) = gateway_incremental_cache().write() {
            guard.upsert(IncrementalGatewayEntry {
                account,
                ledger_hash: header.hash,
                lines,
            });
        }
    }
    let result = finish_gateway_balances(account, total);

    if let Some(ck) = cache_key {
        let approx_bytes = serde_json::to_vec(&result).map_or(usize::MAX, |v| v.len());
        if approx_bytes <= MAX_CACHED_GATEWAY_JSON_BYTES {
            let arc_res = Arc::new(result.clone());
            if let Ok(mut guard) = gateway_balances_cache().write() {
                if !guard.iter().any(|(k, _)| k == &ck) {
                    if guard.len() >= GATEWAY_BALANCES_CACHE_CAP {
                        guard.pop_front();
                    }
                    guard.push_back((ck, arc_res));
                }
            }
        }
    }
    Ok(result)
}

fn gateway_balances(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
    let account = parse_account_field(params, "account")?;
    if view
        .read(&Keylet::account(&account))
        .ok()
        .flatten()
        .is_none()
    {
        return Err(RpcError::act_not_found("Account not found."));
    }

    let hotwallets = parse_hotwallets(params);
    let mut acc = GatewayBalancesAcc::default();
    let mut scanned = 0usize;

    dir_for_each(view, &Keylet::owner_dir(&account), |_key, sle| {
        scanned += 1;
        if scanned > MAX_AGGREGATE_SCAN_ENTRIES {
            return Ok(false);
        }
        accumulate_gateway_ripple_state(sle, account, &hotwallets, &mut acc);
        Ok(true)
    })
    .map_err(|e| RpcError::internal(format!("directory scan failed: {e}")))?;

    Ok(finish_gateway_balances(account, acc))
}

fn amount_to_f64(amt: &STAmount) -> f64 {
    let j = amount_to_json(amt);
    j.get("value")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(0.0)
}

fn deposit_authorized(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
    let src = parse_account_field(params, "source_account")?;
    let dst = parse_account_field(params, "destination_account")?;

    if view
        .read(&Keylet::account(&src))
        .ok()
        .flatten()
        .is_none()
    {
        return Err(RpcError::src_act_not_found("Source account not found."));
    }

    let dst_sle = view
        .read(&Keylet::account(&dst))
        .ok()
        .flatten()
        .ok_or_else(|| RpcError::act_not_found("Destination account not found."))?;

    let flags = dst_sle.get_u32(&sf::FLAGS).unwrap_or(0);
    let authorized = if src == dst || (flags & LSF_DEPOSIT_AUTH) == 0 {
        true
    } else {
        view.read(&Keylet::deposit_preauth(&dst, &src))
            .ok()
            .flatten()
            .is_some()
    };

    Ok(json!({
        "deposit_authorized": authorized,
        "source_account": src.to_base58(),
        "destination_account": dst.to_base58(),
    }))
}

fn noripple_check(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
    let account = parse_account_field(params, "account")?;
    let role = params
        .get("role")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("Missing field 'role' ('gateway' or 'user')."))?;
    if role != "gateway" && role != "user" {
        return Err(RpcError::invalid_params(
            "Field 'role' must be 'gateway' or 'user'.",
        ));
    }
    let acct_sle = view
        .read(&Keylet::account(&account))
        .ok()
        .flatten()
        .ok_or_else(|| RpcError::act_not_found("Account not found."))?;

    let is_gateway = role == "gateway";
    let flags = acct_sle.get_u32(&sf::FLAGS).unwrap_or(0);
    let has_default_ripple = (flags & LSF_DEFAULT_RIPPLE) != 0;

    let include_txs = params
        .get("transactions")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut seq = acct_sle.get_u32(&sf::SEQUENCE).unwrap_or(0);
    let base_fee = view.fees().base_drops.to_string();
    let mut txs: Vec<Value> = Vec::new();

    let mut problems = Vec::new();
    if is_gateway && !has_default_ripple {
        problems.push("You should immediately set your default ripple flag".to_owned());
        if include_txs {
            txs.push(json!({
                "Account": account.to_base58(),
                "Fee": base_fee,
                "Sequence": seq,
                "SetFlag": 8,
                "TransactionType": "AccountSet",
            }));
            seq = seq.saturating_add(1);
        }
    } else if !is_gateway && has_default_ripple {
        problems.push(
            "You appear to have set your default ripple flag even though you are not a gateway. This is not recommended unless you are experimenting"
                .to_owned(),
        );
    }

    let limit = params
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(300)
        .clamp(10, MAX_SCAN_ENTRIES as u64) as usize;
    let mut scanned = 0usize;
    dir_for_each(view, &Keylet::owner_dir(&account), |_key, sle| {
        scanned += 1;
        if problems.len() >= limit || scanned > MAX_AGGREGATE_SCAN_ENTRIES {
            return Ok(false);
        }
        if sle.get_u16(&sf::LEDGER_ENTRY_TYPE) == Some(LedgerEntryType::RippleState as u16) {
            if let (Some(low_lim), Some(high_lim), Some(bal)) = (
                sle.get_amount(&sf::LOW_LIMIT),
                sle.get_amount(&sf::HIGH_LIMIT),
                sle.get_amount(&sf::BALANCE),
            ) {
                if let (
                    Issue::Iou {
                        issuer: low_acct, ..
                    },
                    Issue::Iou {
                        issuer: high_acct, ..
                    },
                    Some(cur),
                ) = (low_lim.issue(), high_lim.issue(), bal.currency())
                {
                    let line_flags = sle.get_u32(&sf::FLAGS).unwrap_or(0);
                    let (no_ripple, peer, my_lim) = if low_acct == account {
                        ((line_flags & LSF_LOW_NO_RIPPLE) != 0, high_acct, low_lim)
                    } else {
                        ((line_flags & LSF_HIGH_NO_RIPPLE) != 0, low_acct, high_lim)
                    };
                    if is_gateway && no_ripple {
                        problems.push(format!(
                            "You should clear the no ripple flag on your {cur} line to {}",
                            peer.to_base58()
                        ));
                        if include_txs {
                            txs.push(json!({
                                "Account": account.to_base58(),
                                "Fee": base_fee,
                                "Flags": 0x0004_0000u32,
                                "LimitAmount": {
                                    "currency": cur.to_string(),
                                    "issuer": peer.to_base58(),
                                    "value": my_lim.value_text(),
                                },
                                "Sequence": seq,
                                "TransactionType": "TrustSet",
                            }));
                            seq = seq.saturating_add(1);
                        }
                    } else if !is_gateway && !no_ripple {
                        problems.push(format!(
                            "You should probably set the no ripple flag on your {cur} line to {}",
                            peer.to_base58()
                        ));
                        if include_txs {
                            txs.push(json!({
                                "Account": account.to_base58(),
                                "Fee": base_fee,
                                "Flags": 0x0002_0000u32,
                                "LimitAmount": {
                                    "currency": cur.to_string(),
                                    "issuer": peer.to_base58(),
                                    "value": my_lim.value_text(),
                                },
                                "Sequence": seq,
                                "TransactionType": "TrustSet",
                            }));
                            seq = seq.saturating_add(1);
                        }
                    }
                }
            }
        }
        Ok(true)
    })
    .map_err(|e| RpcError::internal(format!("directory scan failed: {e}")))?;

    let mut out = serde_json::Map::new();
    out.insert("problems".to_owned(), json!(problems));
    if include_txs {
        out.insert("transactions".to_owned(), json!(txs));
    }
    Ok(Value::Object(out))
}

fn nft_offers(view: &OpenView, params: &Value, is_buy: bool) -> Result<Value, RpcError> {
    let nft_id = parse_hash256_field(params, "nft_id")?;
    let limit = params
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(250)
        .clamp(50, 500) as usize;
    let marker_key: Option<Hash256> = match params.get("marker") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| RpcError::invalid_params("Malformed 'marker'."))?;
            let h = s
                .parse::<Hash256>()
                .map_err(|_| RpcError::invalid_params("Malformed 'marker'."))?;
            let offer_sle = view
                .read(&Keylet::unchecked(h))
                .ok()
                .flatten()
                .ok_or_else(|| RpcError::invalid_params("Marker offer not found."))?;
            if offer_sle.get_u16(&sf::LEDGER_ENTRY_TYPE)
                != Some(LedgerEntryType::NFTokenOffer as u16)
                || offer_sle.get_h256(&sf::NFTOKEN_ID) != Some(nft_id)
            {
                return Err(RpcError::invalid_params("Invalid 'marker' for nft_id."));
            }
            Some(h)
        }
    };

    let dir_keylet = if is_buy {
        Keylet::nft_buys(&nft_id)
    } else {
        Keylet::nft_sells(&nft_id)
    };
    if view.read(&dir_keylet).ok().flatten().is_none() {
        return Err(RpcError::object_not_found(
            "The requested object was not found.",
        ));
    }

    let mut offers = Vec::new();
    let mut past_marker = marker_key.is_none();
    let mut next_marker: Option<Hash256> = None;
    dir_for_each(view, &dir_keylet, |key, sle| {
        if !past_marker {
            if Some(key) == marker_key.as_ref() {
                past_marker = true;
            } else {
                return Ok(true);
            }
        }
        if offers.len() >= limit {
            next_marker = Some(*key);
            return Ok(false);
        }
        let mut o = serde_json::Map::new();
        if let Some(amt) = sle.get_amount(&sf::AMOUNT) {
            o.insert("amount".to_owned(), amount_to_json(&amt));
        }
        o.insert(
            "flags".to_owned(),
            json!(sle.get_u32(&sf::FLAGS).unwrap_or(0)),
        );
        o.insert("nft_offer_index".to_owned(), Value::String(key.to_string()));
        if let Some(owner) = sle.get_account(&sf::OWNER) {
            o.insert("owner".to_owned(), Value::String(owner.to_base58()));
        }
        if let Some(dst) = sle.get_account(&sf::DESTINATION) {
            o.insert("destination".to_owned(), Value::String(dst.to_base58()));
        }
        if let Some(exp) = sle.get_u32(&sf::EXPIRATION) {
            o.insert("expiration".to_owned(), json!(exp));
        }
        offers.push(Value::Object(o));
        Ok(true)
    })
    .map_err(|e| RpcError::internal(format!("directory scan failed: {e}")))?;

    let mut res = json!({
        "nft_id": nft_id.to_string(),
        "offers": offers,
    });
    if let Some(mk) = next_marker {
        res["limit"] = json!(limit);
        res["marker"] = Value::String(mk.to_string());
    }
    Ok(res)
}

fn vault_info(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
    let keylet = if let Some(vid) = params.get("vault_id").and_then(Value::as_str) {
        let h = vid
            .parse::<Hash256>()
            .map_err(|_| RpcError::invalid_params("Malformed 'vault_id'."))?;
        Keylet::unchecked(h)
    } else {
        let owner = parse_account_field(params, "owner")?;
        let seq = params
            .get("seq")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| {
                RpcError::invalid_params("Missing 'vault_id' or ('owner' and 'seq').")
            })?;
        Keylet::vault(&owner, seq)
    };

    let sle = view
        .read(&keylet)
        .ok()
        .flatten()
        .ok_or_else(|| RpcError::act_not_found("Vault not found."))?;
    let vault_json = stobject_to_json(&sle).map_err(|e| RpcError::bad_syntax(e.to_string()))?;
    Ok(json!({ "vault": vault_json }))
}

fn oracle_get(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
    let account = parse_account_field(params, "account")?;
    let doc_id = params
        .get("oracle_document_id")
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| RpcError::invalid_params("Missing field 'oracle_document_id'."))?;

    let sle = view
        .read(&Keylet::oracle(&account, doc_id))
        .ok()
        .flatten()
        .ok_or_else(|| RpcError::act_not_found("Oracle not found."))?;
    let oracle_json = stobject_to_json(&sle).map_err(|e| RpcError::bad_syntax(e.to_string()))?;
    Ok(json!({ "oracle": oracle_json }))
}

fn parse_currency_str(raw: &str) -> Result<Currency, RpcError> {
    if raw == "XRP" {
        Ok(Currency::XRP)
    } else if raw.len() == 40 {
        Currency::from_hex(raw)
            .map_err(|_| RpcError::invalid_params(format!("Invalid hex currency '{raw}'.")))
    } else {
        Currency::from_iso(raw)
            .map_err(|_| RpcError::invalid_params(format!("Invalid currency '{raw}'.")))
    }
}

fn format_agg_number(val: f64) -> String {
    if !val.is_finite() || val == 0.0 {
        return "0".to_owned();
    }
    let s = format!("{val:.15}");
    if let Some((int_part, frac_part)) = s.split_once('.') {
        let trimmed = frac_part.trim_end_matches('0');
        if trimmed.is_empty() {
            int_part.to_owned()
        } else {
            format!("{int_part}.{trimmed}")
        }
    } else {
        s
    }
}

fn compute_price_stats(sorted: &[f64]) -> Value {
    let n = sorted.len();
    if n == 0 {
        return json!({
            "mean": "0",
            "size": 0,
            "standard_deviation": "0",
        });
    }
    let mean = sorted.iter().sum::<f64>() / (n as f64);
    let sd = if n > 1 {
        let var = sorted.iter().map(|&x| (x - mean).powi(2)).sum::<f64>() / ((n - 1) as f64);
        var.sqrt()
    } else {
        0.0
    };
    json!({
        "mean": format_agg_number(mean),
        "size": n,
        "standard_deviation": format_agg_number(sd),
    })
}

fn compute_median(sorted: &[f64]) -> f64 {
    let n = sorted.len();
    if n == 0 {
        return 0.0;
    }
    if n % 2 == 1 {
        sorted[n / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    }
}

/// XLS-47 `get_aggregate_price` — aggregates price data across up to 200 on-ledger `Oracle` objects.
fn get_aggregate_price(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
    let base_str = params
        .get("base_asset")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("Missing field 'base_asset'."))?;
    let quote_str = params
        .get("quote_asset")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("Missing field 'quote_asset'."))?;
    let base_asset = parse_currency_str(base_str)?;
    let quote_asset = parse_currency_str(quote_str)?;

    let oracles = params
        .get("oracles")
        .and_then(Value::as_array)
        .ok_or_else(|| RpcError::invalid_params("Missing field 'oracles'."))?;
    if oracles.is_empty() || oracles.len() > 200 {
        return Err(RpcError::invalid_params(
            "Field 'oracles' must contain between 1 and 200 entries.",
        ));
    }

    let trim = match params.get("trim") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let t = v
                .as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| RpcError::invalid_params("Invalid field 'trim'."))?;
            if t == 0 || t > 25 {
                return Err(RpcError::invalid_params(
                    "Field 'trim' must be between 1 and 25.",
                ));
            }
            Some(t as usize)
        }
    };

    let time_threshold = match params.get("time_threshold") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or_else(|| RpcError::invalid_params("Invalid field 'time_threshold'."))?,
        ),
    };

    let mut raw_prices: Vec<(u32, f64)> = Vec::with_capacity(oracles.len());
    let mut seen_oracles: HashSet<(AccountId, u32)> = HashSet::with_capacity(oracles.len());
    let mut max_time: u32 = 0;

    for entry in oracles {
        let account = parse_account_field(entry, "account")?;
        let doc_id = entry
            .get("oracle_document_id")
            .and_then(|v| {
                v.as_u64()
                    .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
            })
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| {
                RpcError::invalid_params("Oracle entry missing 'oracle_document_id'.")
            })?;
        if !seen_oracles.insert((account, doc_id)) {
            continue;
        }
        let Ok(Some(sle)) = view.read(&Keylet::oracle(&account, doc_id)) else {
            continue;
        };
        let last_update = sle.get_u32(&sf::LAST_UPDATE_TIME).unwrap_or(0);
        let Some(series) = sle.get_array(&sf::PRICE_DATA_SERIES) else {
            continue;
        };
        for (_f, pd) in series.iter() {
            let matches_pair = pd.get_currency(&sf::BASE_ASSET) == Some(base_asset)
                && pd.get_currency(&sf::QUOTE_ASSET) == Some(quote_asset);
            if !matches_pair {
                continue;
            }
            if let Some(raw_price) = pd.get_u64(&sf::ASSET_PRICE) {
                let scale = pd.get_u8(&sf::SCALE).unwrap_or(0) as i32;
                let price = (raw_price as f64) * 10f64.powi(-scale);
                if price.is_finite() {
                    raw_prices.push((last_update, price));
                    if last_update > max_time {
                        max_time = last_update;
                    }
                }
            }
        }
    }

    let cutoff = time_threshold
        .map(|thresh| max_time.saturating_sub(thresh))
        .unwrap_or(0);
    let mut prices: Vec<f64> = raw_prices
        .into_iter()
        .filter(|(t, _)| *t >= cutoff)
        .map(|(_, p)| p)
        .collect();

    if prices.is_empty() {
        return Err(RpcError::object_not_found(
            "The requested object was not found.",
        ));
    }

    prices.sort_by(|a, b| a.total_cmp(b));
    let entire_set = compute_price_stats(&prices);

    let mut out = serde_json::Map::new();
    out.insert("entire_set".to_owned(), entire_set);
    if let Some(trim_pct) = trim {
        let trim_count = (prices.len() * trim_pct) / 100;
        let trimmed = if trim_count * 2 < prices.len() {
            &prices[trim_count..prices.len() - trim_count]
        } else {
            &prices[..]
        };
        out.insert("trimmed_set".to_owned(), compute_price_stats(trimmed));
        out.insert(
            "median".to_owned(),
            Value::String(format_agg_number(compute_median(trimmed))),
        );
    } else {
        out.insert(
            "median".to_owned(),
            Value::String(format_agg_number(compute_median(&prices))),
        );
    }
    out.insert("time".to_owned(), json!(max_time));
    Ok(Value::Object(out))
}

fn find_nft_in_account_pages(
    view: &OpenView,
    owner: &AccountId,
    nft_id: &Hash256,
) -> Option<Option<Vec<u8>>> {
    let min_key = Keylet::nftoken_page_min(owner).key;
    let max_key = Keylet::nftoken_page_max(owner).key;

    // Fast path: check the tail page (`nftoken_page_max`) first and walk `PreviousPageMin`.
    let mut page_key = Some(max_key);
    for _ in 0..64 {
        let Some(k) = page_key else {
            break;
        };
        if let Ok(Some(page)) = view.read(&Keylet::unchecked(k)) {
            if let Some(arr) = page.get_array(&sf::NFTOKENS) {
                for (_f, tok) in arr.iter() {
                    if tok.get_h256(&sf::NFTOKEN_ID) == Some(*nft_id) {
                        return Some(tok.get_vl(&sf::URI).map(ToOwned::to_owned));
                    }
                }
            }
            page_key = page.get_h256(&sf::PREVIOUS_PAGE_MIN);
        } else {
            break;
        }
    }

    // Fallback scan across `[min_key, max_key]` in case pages aren't linked from `max_key`.
    let mut cur = min_key;
    let mut first = true;
    for _ in 0..64 {
        let next_key = if first {
            first = false;
            if view.read(&Keylet::unchecked(cur)).ok().flatten().is_some() {
                Some(cur)
            } else {
                view.succ(&cur, None)
            }
        } else {
            view.succ(&cur, None)
        };
        let k = next_key?;
        if k > max_key {
            return None;
        }
        cur = k;
        if let Ok(Some(page)) = view.read(&Keylet::unchecked(k)) {
            if let Some(arr) = page.get_array(&sf::NFTOKENS) {
                for (_f, tok) in arr.iter() {
                    if tok.get_h256(&sf::NFTOKEN_ID) == Some(*nft_id) {
                        return Some(tok.get_vl(&sf::URI).map(ToOwned::to_owned));
                    }
                }
            }
        }
    }
    None
}

/// Clio-compatible `nft_info` — decodes the 256-bit `nft_id` and resolves current owner & URI
/// from on-ledger `NFTokenPage` (via issuer, optional `owner` hint, or active sell-offer directory).
fn nft_info(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
    let nft_id = parse_hash256_field(params, "nft_id")?;
    let b = nft_id.as_bytes();
    let flags = u16::from_be_bytes([b[0], b[1]]);
    let transfer_fee = u16::from_be_bytes([b[2], b[3]]);
    let issuer = AccountId::from_slice(&b[4..24])
        .map_err(|_| RpcError::invalid_params("Invalid issuer embedded in 'nft_id'."))?;
    let scrambled_taxon = u32::from_be_bytes([b[24], b[25], b[26], b[27]]);
    let serial = u32::from_be_bytes([b[28], b[29], b[30], b[31]]);
    let taxon = scrambled_taxon ^ (384_160_001u32.wrapping_mul(serial).wrapping_add(2459));

    let mut candidate_owners: Vec<AccountId> = Vec::with_capacity(3);
    if let Ok(hint) = parse_account_field(params, "owner") {
        candidate_owners.push(hint);
    }
    if !candidate_owners.contains(&issuer) {
        candidate_owners.push(issuer);
    }
    // Check sell-offer directory for this NFTokenID — any open sell offer carries the current owner.
    if let Ok(Some(dir)) = view.read(&Keylet::nft_sells(&nft_id)) {
        if let Some(indexes) = dir.get_vector256(&sf::INDEXES) {
            if let Some(offer_key) = indexes.first() {
                if let Ok(Some(offer_sle)) = view.read(&Keylet::unchecked(*offer_key)) {
                    if let Some(sell_owner) = offer_sle.get_account(&sf::OWNER) {
                        if !candidate_owners.contains(&sell_owner) {
                            candidate_owners.push(sell_owner);
                        }
                    }
                }
            }
        }
    }

    for owner in &candidate_owners {
        if let Some(uri_opt) = find_nft_in_account_pages(view, owner, &nft_id) {
            let mut out = serde_json::Map::new();
            out.insert("nft_id".to_owned(), Value::String(nft_id.to_string()));
            out.insert("owner".to_owned(), Value::String(owner.to_base58()));
            out.insert("is_burned".to_owned(), Value::Bool(false));
            out.insert("flags".to_owned(), json!(flags));
            out.insert("transfer_fee".to_owned(), json!(transfer_fee));
            out.insert("issuer".to_owned(), Value::String(issuer.to_base58()));
            out.insert("nft_taxon".to_owned(), json!(taxon));
            out.insert("nft_serial".to_owned(), json!(serial));
            if let Some(uri) = uri_opt {
                out.insert("uri".to_owned(), Value::String(hex::encode_upper(uri)));
            }
            return Ok(Value::Object(out));
        }
    }

    Err(RpcError::object_not_found("NFT not found"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_codec::serialize;
    use xrpl_crypto::{KeyType, Seed};
    use xrpl_shamap::{SHAMap, SHAMapKind};
    use xrpl_tx_engine::create_account_root;

    #[test]
    fn channel_verify_valid_and_invalid() {
        let (pk, sk) = Seed::from_bytes([0x55; 16])
            .derive_node_keypair(KeyType::Ed25519)
            .unwrap();
        let ch_id = Hash256::from_bytes([0xAB; 32]);
        let amt: u64 = 123_456;
        let amt_be = amt.to_be_bytes();
        let sig = sk
            .sign_prefixed(
                KeyType::Ed25519,
                HashPrefix::PaymentChannelClaim,
                &[ch_id.as_bytes().as_slice(), amt_be.as_slice()],
            )
            .unwrap();

        let ok = channel_verify(&json!({
            "channel_id": ch_id.to_string(),
            "amount": amt.to_string(),
            "public_key": hex::encode_upper(pk.0.as_bytes()),
            "signature": hex::encode_upper(&sig),
        }))
        .unwrap();
        assert_eq!(ok["signature_verified"], true);

        let bad = channel_verify(&json!({
            "channel_id": ch_id.to_string(),
            "amount": "999999",
            "public_key": hex::encode_upper(pk.0.as_bytes()),
            "signature": hex::encode_upper(&sig),
        }))
        .unwrap();
        assert_eq!(bad["signature_verified"], false);
    }

    #[test]
    fn deposit_authorized_and_noripple_check_work() {
        let alice = AccountId::from_bytes([0x11; 20]);
        let bob = AccountId::from_bytes([0x22; 20]);
        let mut state_map = SHAMap::new(SHAMapKind::State);
        for acct in [alice, bob] {
            let sle = create_account_root(acct, 100_000_000, 1).unwrap();
            state_map
                .put(
                    *Keylet::account(&acct).key.as_bytes(),
                    serialize(&sle).unwrap(),
                )
                .unwrap();
        }
        let header = LedgerHeader {
            ledger_seq: 42,
            ..LedgerHeader::default()
        };
        let view = OpenView::from_maps(
            header.clone(),
            state_map,
            SHAMap::new(SHAMapKind::TransactionWithMeta),
            Rules::default(),
            FeeSettings::default(),
            true,
        );

        let dep = run_niche_on_view(
            "deposit_authorized",
            &view,
            &header,
            false,
            true,
            &json!({
                "source_account": alice.to_base58(),
                "destination_account": bob.to_base58(),
            }),
        )
        .unwrap();
        assert_eq!(dep["deposit_authorized"], true);

        let nr = run_niche_on_view(
            "noripple_check",
            &view,
            &header,
            false,
            true,
            &json!({
                "account": alice.to_base58(),
                "role": "gateway",
            }),
        )
        .unwrap();
        assert!(!nr["problems"].as_array().unwrap().is_empty());
    }

    #[test]
    fn amm_info_auction_slot_and_vote_slots_match_rippled() {
        assert_eq!(
            format_ripple_time_iso(825_786_300),
            "2026-03-02T17:05:00+0000"
        );
        assert_eq!(
            format_ripple_time_iso(850_469_862),
            "2026-12-13T09:37:42+0000"
        );

        let raw_active = json!({
            "Account": "rwr8aKSd942vZJv8csg1sKdYs33Zco42CD",
            "DiscountedFee": 9,
            "Expiration": 850_469_862u64,
            "Price": {"currency": "03B20F", "issuer": "rM7cHV", "value": "4669.08"},
            "AuthAccounts": [{"AuthAccount": {"Account": "rNy92d5CrBQ1eC5HUokq1LDfcuLPvTfh4X"}}]
        });
        // 13,938s elapsed -> interval 3
        let active = format_amm_auction_slot(&raw_active, 850_469_862 - 72_462);
        assert_eq!(active["account"], "rwr8aKSd942vZJv8csg1sKdYs33Zco42CD");
        assert_eq!(active["discounted_fee"], 9);
        assert_eq!(active["time_interval"], 3);
        assert_eq!(active["expiration"], "2026-12-13T09:37:42+0000");
        assert_eq!(
            active["auth_accounts"][0]["account"],
            "rNy92d5CrBQ1eC5HUokq1LDfcuLPvTfh4X"
        );

        // Expired -> time_interval 20
        let expired = format_amm_auction_slot(&raw_active, 850_469_862 + 10);
        assert_eq!(expired["time_interval"], 20);

        let raw_votes = json!([
            {"VoteEntry": {"Account": "rTest", "TradingFee": 100, "VoteWeight": 16162}}
        ]);
        let votes = format_amm_vote_slots(&raw_votes);
        assert_eq!(votes[0]["account"], "rTest");
        assert_eq!(votes[0]["trading_fee"], 100);
        assert_eq!(votes[0]["vote_weight"], 16162);
    }

    #[test]
    fn get_aggregate_price_computes_entire_trimmed_and_median() {
        let mut state_map = SHAMap::new(SHAMapKind::State);
        let usd = Currency::from_iso("USD").unwrap();
        let make_oracle = |acct: AccountId, doc_id: u32, raw_price: u64, scale: u8, ts: u32| {
            let mut pd = xrpl_codec::STObject::new();
            pd.set_currency(sf::BASE_ASSET, Currency::XRP).unwrap();
            pd.set_currency(sf::QUOTE_ASSET, usd).unwrap();
            pd.set_u64(sf::ASSET_PRICE, raw_price).unwrap();
            pd.set_u8(sf::SCALE, scale).unwrap();
            let mut sle = xrpl_codec::STObject::new();
            sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Oracle as u16)
                .unwrap();
            sle.set_account(sf::OWNER, acct).unwrap();
            sle.set_u32(sf::LAST_UPDATE_TIME, ts).unwrap();
            sle.set_array(
                sf::PRICE_DATA_SERIES,
                xrpl_codec::STArray(vec![(sf::PRICE_DATA, pd)]),
            )
            .unwrap();
            (Keylet::oracle(&acct, doc_id), serialize(&sle).unwrap())
        };

        let a1 = AccountId::from_bytes([0x01; 20]);
        let a2 = AccountId::from_bytes([0x02; 20]);
        let a3 = AccountId::from_bytes([0x03; 20]);
        let a4 = AccountId::from_bytes([0x04; 20]);
        for (acct, price, ts) in [
            (a1, 100u64, 800_000_000u32),  // 1.00
            (a2, 200u64, 800_000_010u32),  // 2.00
            (a3, 300u64, 800_000_020u32),  // 3.00
            (a4, 1000u64, 800_000_030u32), // 10.00 (outlier)
        ] {
            let (k, bytes) = make_oracle(acct, 1, price, 2, ts);
            state_map.put(*k.key.as_bytes(), bytes).unwrap();
        }

        let header = LedgerHeader {
            ledger_seq: 100,
            ..LedgerHeader::default()
        };
        let view = OpenView::from_maps(
            header.clone(),
            state_map,
            SHAMap::new(SHAMapKind::TransactionWithMeta),
            Rules::default(),
            FeeSettings::default(),
            true,
        );

        let res = run_niche_on_view(
            "get_aggregate_price",
            &view,
            &header,
            false,
            true,
            &json!({
                "base_asset": "XRP",
                "quote_asset": "USD",
                "trim": 25,
                "oracles": [
                    {"account": a1.to_base58(), "oracle_document_id": 1},
                    {"account": a2.to_base58(), "oracle_document_id": 1},
                    {"account": a3.to_base58(), "oracle_document_id": 1},
                    {"account": a4.to_base58(), "oracle_document_id": 1},
                ]
            }),
        )
        .unwrap();
        assert_eq!(res["entire_set"]["size"], 4);
        assert_eq!(res["entire_set"]["mean"], "4");
        assert_eq!(res["trimmed_set"]["size"], 2);
        assert_eq!(res["trimmed_set"]["mean"], "2.5");
        assert_eq!(res["median"], "2.5");
        assert_eq!(res["time"], 800_000_030);

        let missing = run_niche_on_view(
            "get_aggregate_price",
            &view,
            &header,
            false,
            true,
            &json!({
                "base_asset": "XRP",
                "quote_asset": "EUR",
                "oracles": [{"account": a1.to_base58(), "oracle_document_id": 1}]
            }),
        )
        .unwrap_err();
        assert_eq!(missing.error, "objectNotFound");
    }

    #[test]
    fn nft_info_resolves_owned_nft_and_returns_object_not_found_when_missing() {
        let issuer = AccountId::from_bytes([0x22; 20]);
        let serial = 7u32;
        let taxon = 42u32;
        let scrambled = taxon ^ (384_160_001u32.wrapping_mul(serial).wrapping_add(2459));
        let mut id_bytes = [0u8; 32];
        id_bytes[0..2].copy_from_slice(&8u16.to_be_bytes()); // tfTransferable
        id_bytes[2..4].copy_from_slice(&500u16.to_be_bytes());
        id_bytes[4..24].copy_from_slice(issuer.as_bytes());
        id_bytes[24..28].copy_from_slice(&scrambled.to_be_bytes());
        id_bytes[28..32].copy_from_slice(&serial.to_be_bytes());
        let nft_id = Hash256::from_bytes(id_bytes);

        let mut tok = xrpl_codec::STObject::new();
        tok.set_h256(sf::NFTOKEN_ID, nft_id).unwrap();
        tok.set_vl(sf::URI, b"ipfs://test".to_vec()).unwrap();
        let mut page = xrpl_codec::STObject::new();
        page.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::NFTokenPage as u16)
            .unwrap();
        page.set_array(sf::NFTOKENS, xrpl_codec::STArray(vec![(sf::NFTOKEN, tok)]))
            .unwrap();

        let mut state_map = SHAMap::new(SHAMapKind::State);
        state_map
            .put(
                *Keylet::nftoken_page_max(&issuer).key.as_bytes(),
                serialize(&page).unwrap(),
            )
            .unwrap();
        let header = LedgerHeader {
            ledger_seq: 101,
            ..LedgerHeader::default()
        };
        let view = OpenView::from_maps(
            header.clone(),
            state_map,
            SHAMap::new(SHAMapKind::TransactionWithMeta),
            Rules::default(),
            FeeSettings::default(),
            true,
        );

        let info = run_niche_on_view(
            "nft_info",
            &view,
            &header,
            false,
            true,
            &json!({"nft_id": nft_id.to_string()}),
        )
        .unwrap();
        assert_eq!(info["nft_id"], nft_id.to_string());
        assert_eq!(info["owner"], issuer.to_base58());
        assert_eq!(info["issuer"], issuer.to_base58());
        assert_eq!(info["flags"], 8);
        assert_eq!(info["transfer_fee"], 500);
        assert_eq!(info["nft_taxon"], 42);
        assert_eq!(info["nft_serial"], 7);
        assert_eq!(info["is_burned"], false);
        assert_eq!(info["uri"], hex::encode_upper(b"ipfs://test"));

        let missing = run_niche_on_view(
            "nft_info",
            &view,
            &header,
            false,
            true,
            &json!({"nft_id": Hash256::from_bytes([0x99; 32]).to_string()}),
        )
        .unwrap_err();
        assert_eq!(missing.error, "objectNotFound");
    }

    #[test]
    fn server_definitions_includes_fields_hash_and_deduplicates_matching_hash() {
        let full = server_definitions_rpc(&json!({}));
        assert_eq!(full["status"], "success");
        let hash = full["hash"].as_str().unwrap();
        assert_eq!(hash.len(), 64);
        assert!(full["FIELDS"].as_array().unwrap().len() >= 300);
        assert!(full["TRANSACTION_TYPES"].as_object().unwrap().len() >= 50);
        assert_eq!(full["TRANSACTION_RESULTS"]["tesSUCCESS"], 0);
        assert_eq!(full["ACCOUNT_SET_FLAGS"]["asfDefaultRipple"], 8);

        let unchanged = server_definitions_rpc(&json!({ "hash": hash }));
        assert_eq!(unchanged["status"], "success");
        assert_eq!(unchanged["hash"], hash);
        assert!(unchanged.get("FIELDS").is_none());
    }

    #[test]
    fn account_offers_bounds_scan_and_pages_with_marker() {
        let acct = AccountId::from_bytes([0x33; 20]);
        let mut state_map = SHAMap::new(SHAMapKind::State);

        let mut acct_sle = xrpl_codec::STObject::new();
        acct_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        acct_sle.set_account(sf::ACCOUNT, acct).unwrap();
        acct_sle
            .set_amount(sf::BALANCE, STAmount::xrp(10_000_000).unwrap())
            .unwrap();
        acct_sle.set_u32(sf::SEQUENCE, 1).unwrap();
        state_map
            .put(
                *Keylet::account(&acct).key.as_bytes(),
                serialize(&acct_sle).unwrap(),
            )
            .unwrap();

        // Populate 8 directory pages (240 dummy keys) followed by 1 real Offer on page 8.
        let root_dir = Keylet::owner_dir(&acct).key;
        for pg in 0u64..8 {
            let mut keys = Vec::with_capacity(30);
            for j in 0u32..30 {
                let mut b = [0u8; 32];
                b[0..8].copy_from_slice(&pg.to_be_bytes());
                b[8..12].copy_from_slice(&j.to_be_bytes());
                keys.push(Hash256::from_bytes(b));
            }
            let mut dir = xrpl_codec::STObject::new();
            dir.set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::DirectoryNode.as_u16(),
            )
            .unwrap();
            dir.set_account(sf::OWNER, acct).unwrap();
            dir.set_u64(sf::INDEX_NEXT, pg + 1).unwrap();
            dir.set_vector256(sf::INDEXES, keys).unwrap();
            let dir_key = if pg == 0 {
                root_dir
            } else {
                Keylet::page(root_dir, pg).key
            };
            state_map
                .put(*dir_key.as_bytes(), serialize(&dir).unwrap())
                .unwrap();
        }

        let offer_kl = Keylet::offer(&acct, 42);
        let mut offer = xrpl_codec::STObject::new();
        offer
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Offer.as_u16())
            .unwrap();
        offer.set_account(sf::ACCOUNT, acct).unwrap();
        offer.set_u32(sf::SEQUENCE, 42).unwrap();
        offer
            .set_amount(sf::TAKER_GETS, STAmount::xrp(1_000_000).unwrap())
            .unwrap();
        offer
            .set_amount(sf::TAKER_PAYS, STAmount::xrp(2_000_000).unwrap())
            .unwrap();
        state_map
            .put(*offer_kl.key.as_bytes(), serialize(&offer).unwrap())
            .unwrap();

        let mut dir8 = xrpl_codec::STObject::new();
        dir8.set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::DirectoryNode.as_u16(),
        )
        .unwrap();
        dir8.set_account(sf::OWNER, acct).unwrap();
        dir8.set_vector256(sf::INDEXES, vec![offer_kl.key]).unwrap();
        state_map
            .put(
                *Keylet::page(root_dir, 8).key.as_bytes(),
                serialize(&dir8).unwrap(),
            )
            .unwrap();

        let header = LedgerHeader {
            ledger_seq: 102,
            ..LedgerHeader::default()
        };
        let view = OpenView::from_maps(
            header.clone(),
            state_map,
            SHAMap::new(SHAMapKind::TransactionWithMeta),
            Rules::default(),
            FeeSettings::default(),
            true,
        );

        // First call stops after max_scan=200 entries and returns a marker (fast, no full scan).
        let p1 = run_niche_on_view(
            "account_offers",
            &view,
            &header,
            false,
            true,
            &json!({ "account": acct.to_base58(), "limit": 10 }),
        )
        .unwrap();
        assert_eq!(p1["offers"].as_array().unwrap().len(), 0);
        assert_eq!(p1["limit"], 10);
        let marker = p1["marker"].as_str().unwrap().to_owned();

        // Second call resumes from marker and finds the offer on page 8 with no remaining marker.
        let p2 = run_niche_on_view(
            "account_offers",
            &view,
            &header,
            false,
            true,
            &json!({ "account": acct.to_base58(), "limit": 10, "marker": marker }),
        )
        .unwrap();
        assert_eq!(p2["offers"].as_array().unwrap().len(), 1);
        assert_eq!(p2["offers"][0]["seq"], 42);
        assert!(p2.get("marker").is_none());
    }

    #[test]
    fn fast_ripple_state_scanner_matches_full_codec_exactly() {
        let issuer = AccountId::from_bytes([0x11; 20]);
        let holder = AccountId::from_bytes([0x22; 20]);
        let usd = Currency::from_iso("USD").unwrap();

        for (mantissa, exp, neg) in [
            (123_456u64, -3i32, false),
            (500_000u64, -2i32, true),
            (1_000_000_000_000_000u64, -10i32, false),
            (1_000_000_000_000_001u64, -1i32, false),
            (1_000_000_000_000_001u64, -1i32, true),
        ] {
            let mut rs = STObject::new();
            rs.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
                .unwrap();
            rs.set_u32(sf::FLAGS, 0x0010_0000).unwrap();
            rs.set_u64(sf::LOW_NODE, 7).unwrap();
            rs.set_h256(sf::PREVIOUS_TXN_ID, Hash256::from_bytes([0xAA; 32]))
                .unwrap();
            rs.set_amount(
                sf::BALANCE,
                STAmount::iou_from_u64(mantissa, exp, neg, usd, issuer).unwrap(),
            )
            .unwrap();
            rs.set_amount(
                sf::LOW_LIMIT,
                STAmount::iou_from_u64(1000, 0, false, usd, issuer).unwrap(),
            )
            .unwrap();
            rs.set_amount(sf::HIGH_LIMIT, STAmount::zero_iou(usd, holder).unwrap())
                .unwrap();

            let raw = serialize(&rs).unwrap();
            let fast = fast_extract_gateway_line_contribution(&raw, issuer)
                .expect("fast scanner should handle standard RippleState")
                .expect("non-zero balance should produce contribution");
            let slow = extract_gateway_line_contribution(&rs, issuer)
                .expect("slow extractor should produce contribution");
            assert_eq!(fast.peer, slow.peer);
            assert_eq!(fast.currency, slow.currency);
            assert_eq!(fast.acct_bal_val.to_bits(), slow.acct_bal_val.to_bits());
        }

        // Non-RippleState (Offer) is skipped cleanly by fast scanner with Some(None).
        let mut offer = STObject::new();
        offer
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Offer.as_u16())
            .unwrap();
        offer.set_account(sf::ACCOUNT, issuer).unwrap();
        let raw_offer = serialize(&offer).unwrap();
        assert!(fast_extract_gateway_line_contribution(&raw_offer, issuer)
            .expect("Offer should return Some(None)")
            .is_none());
    }

    #[test]
    fn fast_directory_node_scanner_and_incremental_gateway_cache_work() {
        let issuer = AccountId::from_bytes([0x44; 20]);
        let holder1 = AccountId::from_bytes([0x55; 20]);
        let holder2 = AccountId::from_bytes([0x66; 20]);
        let usd = Currency::from_iso("USD").unwrap();

        // 1. Verify fast_parse_directory_node matches full codec.
        let k1 = Hash256::from_bytes([0xA1; 32]);
        let k2 = Hash256::from_bytes([0xA2; 32]);
        let mut dir = STObject::new();
        dir.set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::DirectoryNode.as_u16(),
        )
        .unwrap();
        dir.set_u64(sf::INDEX_NEXT, 9).unwrap();
        dir.set_h256(sf::ROOT_INDEX, Hash256::from_bytes([0x01; 32]))
            .unwrap();
        dir.set_account(sf::OWNER, issuer).unwrap();
        dir.set_vector256(sf::INDEXES, vec![k1, k2]).unwrap();
        let raw_dir = serialize(&dir).unwrap();
        let (next_opt, indexes_raw) =
            fast_parse_directory_node(&raw_dir).expect("fast directory scanner should succeed");
        assert_eq!(next_opt, Some(9));
        assert_eq!(indexes_raw.len(), 64);
        assert_eq!(&indexes_raw[0..32], k1.as_bytes());
        assert_eq!(&indexes_raw[32..64], k2.as_bytes());

        // 2. Seed incremental cache at h0 with k1 (issuer owes holder1 100 USD).
        let h0 = [0x10; 32];
        let h1 = [0x11; 32];
        let h_gap = [0x99; 32];
        let mut initial = BTreeMap::new();
        initial.insert(
            k1,
            GatewayLineContribution {
                peer: holder1,
                currency: "USD".to_owned(),
                acct_bal_val: -100.0,
                frozen: false,
            },
        );
        gateway_incremental_cache()
            .write()
            .unwrap()
            .upsert(IncrementalGatewayEntry {
                account: issuer,
                ledger_hash: h0,
                lines: initial,
            });

        // Build ledger delta h0 -> h1: delete k1, create k2 (issuer owes holder2 250 USD).
        let mut rs2 = STObject::new();
        rs2.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
            .unwrap();
        rs2.set_amount(
            sf::BALANCE,
            STAmount::iou_from_u64(250, 0, true, usd, issuer).unwrap(),
        )
        .unwrap();
        rs2.set_amount(
            sf::LOW_LIMIT,
            STAmount::iou_from_u64(1000, 0, false, usd, issuer).unwrap(),
        )
        .unwrap();
        rs2.set_amount(sf::HIGH_LIMIT, STAmount::zero_iou(usd, holder2).unwrap())
            .unwrap();
        record_gateway_ledger_delta(
            h0,
            h1,
            &[
                (*k1.as_bytes(), None),
                (*k2.as_bytes(), Some(serialize(&rs2).unwrap())),
            ],
        );

        let hw = HashSet::new();
        let res = try_incremental_gateway_balances(issuer, h1, &hw)
            .expect("incremental cache should advance h0 -> h1");
        assert_eq!(res["obligations"]["USD"], "250");

        // With holder2 as hotwallet, obligations disappears and moves to balances without rescan.
        let mut hw2 = HashSet::new();
        hw2.insert(holder2);
        let res_hw = try_incremental_gateway_balances(issuer, h1, &hw2)
            .expect("hotwallet query should reuse same cached entry");
        assert!(res_hw.get("obligations").is_none());
        assert_eq!(res_hw["balances"][holder2.to_base58()][0]["value"], "250");

        // Discontinuous ledger hash returns None (forces full rescan).
        assert!(try_incremental_gateway_balances(issuer, h_gap, &hw).is_none());
    }

    #[test]
    fn gateway_balances_separates_issuer_frozen_balances() {
        let issuer = AccountId([0x21; 20]);
        let holder_frozen_low = AccountId([0x22; 20]);
        let holder_frozen_high = AccountId([0x10; 20]);
        let holder_peer_froze = AccountId([0x23; 20]);
        let btc = Currency::from_iso("BTC").unwrap();

        // 1. Issuer is low account, issuer sets lsfLowFreeze -> goes to frozen_balances.
        let mut rs_low = STObject::new();
        rs_low
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
            .unwrap();
        rs_low.set_u32(sf::FLAGS, LSF_LOW_FREEZE).unwrap();
        rs_low
            .set_amount(
                sf::BALANCE,
                STAmount::iou_from_u64(125, -1, true, btc, issuer).unwrap(),
            )
            .unwrap();
        rs_low
            .set_amount(sf::LOW_LIMIT, STAmount::zero_iou(btc, issuer).unwrap())
            .unwrap();
        rs_low
            .set_amount(
                sf::HIGH_LIMIT,
                STAmount::iou_from_u64(100, 0, false, btc, holder_frozen_low).unwrap(),
            )
            .unwrap();
        let raw_low = serialize(&rs_low).unwrap();
        let fast_low = fast_extract_gateway_line_contribution(&raw_low, issuer)
            .unwrap()
            .unwrap();
        let slow_low = extract_gateway_line_contribution(&rs_low, issuer).unwrap();
        assert!(fast_low.frozen && slow_low.frozen);
        assert_eq!(fast_low.acct_bal_val, slow_low.acct_bal_val);

        // 2. Issuer is high account, issuer sets lsfHighFreeze -> goes to frozen_balances.
        let mut rs_high = STObject::new();
        rs_high
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
            .unwrap();
        rs_high.set_u32(sf::FLAGS, LSF_HIGH_FREEZE).unwrap();
        rs_high
            .set_amount(
                sf::BALANCE,
                STAmount::iou_from_u64(50, -1, false, btc, issuer).unwrap(),
            )
            .unwrap();
        rs_high
            .set_amount(
                sf::LOW_LIMIT,
                STAmount::iou_from_u64(100, 0, false, btc, holder_frozen_high).unwrap(),
            )
            .unwrap();
        rs_high
            .set_amount(sf::HIGH_LIMIT, STAmount::zero_iou(btc, issuer).unwrap())
            .unwrap();
        let raw_high = serialize(&rs_high).unwrap();
        let fast_high = fast_extract_gateway_line_contribution(&raw_high, issuer)
            .unwrap()
            .unwrap();
        assert!(fast_high.frozen);

        // 3. Issuer is low account, counterparty sets lsfHighFreeze -> stays in obligations.
        let mut rs_peer = STObject::new();
        rs_peer
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
            .unwrap();
        rs_peer.set_u32(sf::FLAGS, LSF_HIGH_FREEZE).unwrap();
        rs_peer
            .set_amount(
                sf::BALANCE,
                STAmount::iou_from_u64(300, 0, true, btc, issuer).unwrap(),
            )
            .unwrap();
        rs_peer
            .set_amount(sf::LOW_LIMIT, STAmount::zero_iou(btc, issuer).unwrap())
            .unwrap();
        rs_peer
            .set_amount(
                sf::HIGH_LIMIT,
                STAmount::iou_from_u64(1000, 0, false, btc, holder_peer_froze).unwrap(),
            )
            .unwrap();
        let raw_peer = serialize(&rs_peer).unwrap();
        let fast_peer = fast_extract_gateway_line_contribution(&raw_peer, issuer)
            .unwrap()
            .unwrap();
        assert!(!fast_peer.frozen);

        let mut acc = GatewayBalancesAcc::default();
        let empty_hw = HashSet::new();
        apply_gateway_contribution(fast_low, &empty_hw, &mut acc);
        apply_gateway_contribution(fast_high, &empty_hw, &mut acc);
        apply_gateway_contribution(fast_peer, &empty_hw, &mut acc);
        let res = finish_gateway_balances(issuer, acc);
        assert_eq!(res["obligations"]["BTC"], "300");
        assert_eq!(
            res["frozen_balances"][holder_frozen_low.to_base58()][0]["value"],
            "12.5"
        );
        assert_eq!(
            res["frozen_balances"][holder_frozen_high.to_base58()][0]["value"],
            "5"
        );

        // 4. Hotwallet takes precedence over frozen_balances (matches rippled GatewayBalances.cpp).
        let mut hw = HashSet::new();
        hw.insert(holder_frozen_low);
        let mut acc_hw = GatewayBalancesAcc::default();
        apply_gateway_contribution(slow_low, &hw, &mut acc_hw);
        let res_hw = finish_gateway_balances(issuer, acc_hw);
        assert!(res_hw.get("frozen_balances").is_none());
        assert_eq!(
            res_hw["balances"][holder_frozen_low.to_base58()][0]["value"],
            "12.5"
        );
    }
}
