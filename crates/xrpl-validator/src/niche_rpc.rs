//! Native lock-free XRPL read-only RPC handlers (`amm_info`, `account_channels`,
//! `account_currencies`, `account_offers`, `account_nfts`, `gateway_balances`,
//! `deposit_authorized`, `noripple_check`, `nft_buy_offers`, `nft_sell_offers`,
//! `vault_info`, `oracle_get`, `channel_verify`, `version`, `server_definitions`).
//!
//! All state-backed methods run directly against an immutable Bonneville [`StateSnapshot`]
//! (or resolved [`OpenView`]) with zero consensus event-loop hop.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::sync::Arc;

use serde_json::{json, Value};
use xrpl_bonneville::StateSnapshot;
use xrpl_codec::{
    amount_to_json, sf, stobject_to_json, Currency, Issue, LedgerEntryType, STAmount,
};
use xrpl_crypto::{AccountId, AccountPublicKey, Hash256, HashPrefix, PublicKey};
use xrpl_shamap::LedgerHeader;
use xrpl_tx_engine::flags::{LSF_DEFAULT_RIPPLE, LSF_DEPOSIT_AUTH, LSF_HIGH_NO_RIPPLE, LSF_LOW_NO_RIPPLE};
use xrpl_tx_engine::{
    dir_for_each, FeeSettings, Keylet, OpenView, ReadView, Rules,
};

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
            | "vault_info"
            | "oracle_get"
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
        "vault_info" => vault_info(view, params)?,
        "oracle_get" => oracle_get(view, params)?,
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

/// Static `server_definitions` RPC (minimal XRPL-compatible codec tables).
pub(crate) fn server_definitions_rpc() -> Value {
    let ledger_entry_types: serde_json::Map<String, Value> = [
        ("AccountRoot", 97), ("Amendments", 102), ("AMM", 121), ("Check", 67),
        ("DepositPreauth", 112), ("DID", 73), ("DirectoryNode", 100), ("Escrow", 117),
        ("FeeSettings", 115), ("LedgerHashes", 104), ("MPToken", 127), ("MPTokenIssuance", 126),
        ("NegativeUNL", 78), ("NFTokenOffer", 55), ("NFTokenPage", 80), ("Offer", 111),
        ("Oracle", 128), ("PayChannel", 120), ("PermissionedDomain", 130), ("RippleState", 114),
        ("SignerList", 83), ("Ticket", 84), ("Vault", 132),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), json!(v)))
    .collect();

    let tx_types: serde_json::Map<String, Value> = [
        ("Payment", 0), ("EscrowCreate", 1), ("EscrowFinish", 2), ("AccountSet", 3),
        ("EscrowCancel", 4), ("SetRegularKey", 5), ("OfferCreate", 7), ("OfferCancel", 8),
        ("TicketCreate", 10), ("SignerListSet", 12), ("PaymentChannelCreate", 13),
        ("PaymentChannelFund", 14), ("PaymentChannelClaim", 15), ("CheckCreate", 16),
        ("CheckCash", 17), ("CheckCancel", 18), ("DepositPreauth", 19), ("TrustSet", 20),
        ("AccountDelete", 21), ("NFTokenMint", 25), ("NFTokenBurn", 26),
        ("NFTokenCreateOffer", 27), ("NFTokenCancelOffer", 28), ("NFTokenAcceptOffer", 29),
        ("Clawback", 30), ("AMMClawback", 31), ("AMMCreate", 35), ("AMMDeposit", 36),
        ("AMMWithdraw", 37), ("AMMVote", 38), ("AMMBid", 39), ("AMMDelete", 40),
        ("DIDSet", 49), ("DIDDelete", 50), ("OracleSet", 51), ("OracleDelete", 52),
        ("MPTokenIssuanceCreate", 54), ("MPTokenIssuanceDestroy", 55),
        ("MPTokenIssuanceSet", 56), ("MPTokenAuthorize", 57), ("CredentialCreate", 58),
        ("CredentialAccept", 59), ("CredentialDelete", 60), ("PermissionedDomainSet", 62),
        ("PermissionedDomainDelete", 63), ("VaultCreate", 65), ("VaultSet", 66),
        ("VaultDelete", 67), ("VaultDeposit", 68), ("VaultWithdraw", 69),
        ("VaultClawback", 70), ("Batch", 71),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), json!(v)))
    .collect();

    let types: serde_json::Map<String, Value> = [
        ("Int16", 1), ("Int32", 2), ("Int64", 3), ("Hash128", 4), ("Hash256", 5),
        ("Amount", 6), ("Blob", 7), ("AccountID", 8), ("STObject", 14), ("STArray", 15),
        ("UInt8", 16), ("Hash160", 17), ("PathSet", 18), ("Vector256", 19), ("UInt96", 20),
        ("UInt192", 21), ("UInt384", 22), ("UInt512", 23), ("Issue", 24),
        ("XChainBridge", 25), ("Currency", 26),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), json!(v)))
    .collect();

    json!({
        "status": "success",
        "FIELDS": [],
        "LEDGER_ENTRY_TYPES": Value::Object(ledger_entry_types),
        "TRANSACTION_TYPES": Value::Object(tx_types),
        "TYPES": Value::Object(types),
    })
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
    AccountId::from_base58(s)
        .map_err(|_| RpcError::act_malformed(format!("Malformed '{field}'.")))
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

fn amm_info(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
    let amm_sle = if let Some(acct_str) = params.get("amm_account").and_then(Value::as_str) {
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
        view.read(&Keylet::unchecked(amm_id))
            .ok()
            .flatten()
            .ok_or_else(|| RpcError::act_not_found("AMM entry not found."))?
    } else {
        let a1 = params
            .get("asset")
            .ok_or_else(|| RpcError::invalid_params("Specify 'amm_account' or 'asset' and 'asset2'."))?;
        let a2 = params
            .get("asset2")
            .ok_or_else(|| RpcError::invalid_params("Missing field 'asset2'."))?;
        let i1 = parse_issue_obj(a1)?;
        let i2 = parse_issue_obj(a2)?;
        view.read(&Keylet::amm(&i1, &i2))
            .ok()
            .flatten()
            .ok_or_else(|| RpcError::act_not_found("AMM not found."))?
    };

    let amm_acct = amm_sle
        .get_account(&sf::ACCOUNT)
        .ok_or_else(|| RpcError::act_not_found("AMM missing Account."))?;
    let issue1 = amm_sle
        .get_issue(&sf::ASSET)
        .ok_or_else(|| RpcError::act_not_found("AMM missing Asset."))?;
    let issue2 = amm_sle
        .get_issue(&sf::ASSET2)
        .ok_or_else(|| RpcError::act_not_found("AMM missing Asset2."))?;

    let bal1 = amm_pool_balance(view, amm_acct, issue1);
    let bal2 = amm_pool_balance(view, amm_acct, issue2);
    let lp_token = amm_sle
        .get_amount(&sf::LP_TOKEN_BALANCE)
        .map(|a| amount_to_json(&a))
        .unwrap_or(Value::Null);
    let trading_fee = amm_sle.get_u16(&sf::TRADING_FEE).unwrap_or(0);

    let mut amm_obj = serde_json::Map::new();
    amm_obj.insert("account".to_owned(), Value::String(amm_acct.to_base58()));
    amm_obj.insert("amount".to_owned(), bal1);
    amm_obj.insert("amount2".to_owned(), bal2);
    amm_obj.insert("lp_token".to_owned(), lp_token);
    amm_obj.insert("trading_fee".to_owned(), json!(trading_fee));
    if let Ok(full_json) = stobject_to_json(&amm_sle) {
        if let Some(slot) = full_json.get("AuctionSlot") {
            let ref_time = view.parent_close_time();
            amm_obj.insert(
                "auction_slot".to_owned(),
                format_amm_auction_slot(slot, ref_time),
            );
        }
        if let Some(votes) = full_json.get("VoteSlots") {
            amm_obj.insert("vote_slots".to_owned(), format_amm_vote_slots(votes));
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
            if let Ok(Some(line)) = view.read(&Keylet::ripple_state(&amm_acct, &issuer, &currency)) {
                if let (Some(low_lim), Some(bal)) = (
                    line.get_amount(&sf::LOW_LIMIT),
                    line.get_amount(&sf::BALANCE),
                ) {
                    if let Issue::Iou { issuer: low_acct, .. } = low_lim.issue() {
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
        .min(MAX_SCAN_ENTRIES as u64) as usize;

    if view.read(&Keylet::account(&account)).ok().flatten().is_none() {
        return Err(RpcError::act_not_found("Account not found."));
    }

    let mut channels = Vec::new();
    let _ = dir_for_each(view, &Keylet::owner_dir(&account), |key, sle| {
        if channels.len() >= limit {
            return Ok(false);
        }
        if sle.get_u16(&sf::LEDGER_ENTRY_TYPE) == Some(LedgerEntryType::PayChannel as u16) {
            let src = sle.get_account(&sf::ACCOUNT);
            let dst = sle.get_account(&sf::DESTINATION);
            if src == Some(account) && (dest_filter.is_none() || dst == dest_filter) {
                let mut ch = serde_json::Map::new();
                ch.insert("channel_id".to_owned(), Value::String(key.to_string()));
                ch.insert("account".to_owned(), Value::String(account.to_base58()));
                if let Some(d) = dst {
                    ch.insert("destination_account".to_owned(), Value::String(d.to_base58()));
                }
                if let Some(amt) = sle.get_amount(&sf::AMOUNT) {
                    ch.insert("amount".to_owned(), amount_to_json(&amt));
                }
                if let Some(bal) = sle.get_amount(&sf::BALANCE) {
                    ch.insert("balance".to_owned(), amount_to_json(&bal));
                }
                if let Some(pk) = sle.get_vl(&sf::PUBLIC_KEY) {
                    ch.insert("public_key_hex".to_owned(), Value::String(hex::encode_upper(pk)));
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
        Ok(true)
    });

    Ok(json!({
        "account": account.to_base58(),
        "channels": channels,
    }))
}

fn account_currencies(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
    let account = parse_account_field(params, "account")?;
    if view.read(&Keylet::account(&account)).ok().flatten().is_none() {
        return Err(RpcError::act_not_found("Account not found."));
    }

    let mut recv = BTreeSet::new();
    let mut send = BTreeSet::new();
    let mut scanned = 0usize;
    let _ = dir_for_each(view, &Keylet::owner_dir(&account), |_key, sle| {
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
                    Issue::Iou { issuer: low_acct, .. },
                    Issue::Iou { issuer: high_acct, .. },
                    Some(cur),
                ) = (low_lim.issue(), high_lim.issue(), bal.currency())
                {
                    let cur_s = cur.to_string();
                    if low_acct == account {
                        if !low_lim.is_zero() {
                            recv.insert(cur_s.clone());
                        }
                        if (!bal.is_zero() && !bal.is_negative()) || !high_lim.is_zero() {
                            send.insert(cur_s);
                        }
                    } else if high_acct == account {
                        if !high_lim.is_zero() {
                            recv.insert(cur_s.clone());
                        }
                        if bal.is_negative() || !low_lim.is_zero() {
                            send.insert(cur_s);
                        }
                    }
                }
            }
        }
        Ok(true)
    });

    Ok(json!({
        "receive_currencies": recv.into_iter().collect::<Vec<_>>(),
        "send_currencies": send.into_iter().collect::<Vec<_>>(),
    }))
}

fn account_offers(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
    let account = parse_account_field(params, "account")?;
    let limit = params
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(200)
        .min(MAX_SCAN_ENTRIES as u64) as usize;
    if view.read(&Keylet::account(&account)).ok().flatten().is_none() {
        return Err(RpcError::act_not_found("Account not found."));
    }

    let mut offers = Vec::new();
    let _ = dir_for_each(view, &Keylet::owner_dir(&account), |_key, sle| {
        if offers.len() >= limit {
            return Ok(false);
        }
        if sle.get_u16(&sf::LEDGER_ENTRY_TYPE) == Some(LedgerEntryType::Offer as u16) {
            let mut o = serde_json::Map::new();
            o.insert("flags".to_owned(), json!(sle.get_u32(&sf::FLAGS).unwrap_or(0)));
            o.insert("seq".to_owned(), json!(sle.get_u32(&sf::SEQUENCE).unwrap_or(0)));
            if let Some(tg) = sle.get_amount(&sf::TAKER_GETS) {
                o.insert("taker_gets".to_owned(), amount_to_json(&tg));
            }
            if let Some(tp) = sle.get_amount(&sf::TAKER_PAYS) {
                o.insert("taker_pays".to_owned(), amount_to_json(&tp));
            }
            if let Some(exp) = sle.get_u32(&sf::EXPIRATION) {
                o.insert("expiration".to_owned(), json!(exp));
            }
            offers.push(Value::Object(o));
        }
        Ok(true)
    });

    Ok(json!({
        "account": account.to_base58(),
        "offers": offers,
    }))
}

fn account_nfts(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
    let account = parse_account_field(params, "account")?;
    let limit = params
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(100)
        .min(MAX_SCAN_ENTRIES as u64) as usize;
    if view.read(&Keylet::account(&account)).ok().flatten().is_none() {
        return Err(RpcError::act_not_found("Account not found."));
    }

    let min_key = Keylet::nftoken_page_min(&account).key;
    let max_key = Keylet::nftoken_page_max(&account).key;

    let mut nfts = Vec::new();
    let mut cur = min_key;
    // Check exact min_key first, then walk succ up to max_key.
    let mut first = true;
    while nfts.len() < limit {
        let next_key = if first {
            first = false;
            if view.read(&Keylet::unchecked(cur)).ok().flatten().is_some() {
                Some(cur)
            } else {
                view.succ(&cur, Some(&max_key))
            }
        } else {
            view.succ(&cur, Some(&max_key))
        };
        let Some(k) = next_key else {
            break;
        };
        if k > max_key {
            break;
        }
        cur = k;
        if let Ok(Some(page)) = view.read(&Keylet::unchecked(k)) {
            if let Some(arr) = page.get_array(&sf::NFTOKENS) {
                for (_f, tok) in arr.iter() {
                    if nfts.len() >= limit {
                        break;
                    }
                    if let Some(id) = tok.get_h256(&sf::NFTOKEN_ID) {
                        let b = id.as_bytes();
                        let flags = u16::from_be_bytes([b[0], b[1]]);
                        let transfer_fee = u16::from_be_bytes([b[2], b[3]]);
                        let issuer = AccountId::from_slice(&b[4..24]).ok();
                        let scrambled_taxon = u32::from_be_bytes([b[24], b[25], b[26], b[27]]);
                        let serial = u32::from_be_bytes([b[28], b[29], b[30], b[31]]);
                        let taxon = scrambled_taxon ^ ((384160001u32.wrapping_mul(serial)).wrapping_add(2459));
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

    Ok(json!({
        "account": account.to_base58(),
        "account_nfts": nfts,
    }))
}

fn gateway_balances(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
    let account = parse_account_field(params, "account")?;
    if view.read(&Keylet::account(&account)).ok().flatten().is_none() {
        return Err(RpcError::act_not_found("Account not found."));
    }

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

    let mut obligations: BTreeMap<String, f64> = BTreeMap::new();
    let mut balances: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut assets: BTreeMap<String, Vec<Value>> = BTreeMap::new();
    let mut scanned = 0usize;

    let _ = dir_for_each(view, &Keylet::owner_dir(&account), |_key, sle| {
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
                    Issue::Iou { issuer: low_acct, .. },
                    Issue::Iou { issuer: high_acct, .. },
                    Some(cur),
                ) = (low_lim.issue(), high_lim.issue(), bal.currency())
                {
                    let (peer, acct_bal_val) = if low_acct == account {
                        (high_acct, amount_to_f64(&bal))
                    } else if high_acct == account {
                        (low_acct, -amount_to_f64(&bal))
                    } else {
                        return Ok(true);
                    };
                    let cur_s = cur.to_string();
                    if acct_bal_val < 0.0 {
                        let owed = -acct_bal_val;
                        if hotwallets.contains(&peer) {
                            balances.entry(peer.to_base58()).or_default().push(json!({
                                "currency": cur_s,
                                "value": format!("{owed}"),
                            }));
                        } else {
                            *obligations.entry(cur_s).or_insert(0.0) += owed;
                        }
                    } else if acct_bal_val > 0.0 {
                        assets.entry(peer.to_base58()).or_default().push(json!({
                            "currency": cur_s,
                            "value": format!("{acct_bal_val}"),
                        }));
                    }
                }
            }
        }
        Ok(true)
    });

    let mut res = serde_json::Map::new();
    res.insert("account".to_owned(), Value::String(account.to_base58()));
    if !obligations.is_empty() {
        let mut obs = serde_json::Map::new();
        for (k, v) in obligations {
            obs.insert(k, Value::String(format!("{v}")));
        }
        res.insert("obligations".to_owned(), Value::Object(obs));
    }
    if !balances.is_empty() {
        res.insert("balances".to_owned(), json!(balances));
    }
    if !assets.is_empty() {
        res.insert("assets".to_owned(), json!(assets));
    }
    Ok(Value::Object(res))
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

    let mut problems = Vec::new();
    if is_gateway && !has_default_ripple {
        problems.push("You should immediately set your default ripple flag".to_owned());
    } else if !is_gateway && has_default_ripple {
        problems.push("You should clear the default ripple flag on your account".to_owned());
    }

    let limit = params
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(300)
        .min(MAX_SCAN_ENTRIES as u64) as usize;
    let mut scanned = 0usize;
    let _ = dir_for_each(view, &Keylet::owner_dir(&account), |_key, sle| {
        scanned += 1;
        if scanned > limit {
            return Ok(false);
        }
        if sle.get_u16(&sf::LEDGER_ENTRY_TYPE) == Some(LedgerEntryType::RippleState as u16) {
            if let (Some(low_lim), Some(high_lim), Some(bal)) = (
                sle.get_amount(&sf::LOW_LIMIT),
                sle.get_amount(&sf::HIGH_LIMIT),
                sle.get_amount(&sf::BALANCE),
            ) {
                if let (
                    Issue::Iou { issuer: low_acct, .. },
                    Issue::Iou { issuer: high_acct, .. },
                    Some(cur),
                ) = (low_lim.issue(), high_lim.issue(), bal.currency())
                {
                    let line_flags = sle.get_u32(&sf::FLAGS).unwrap_or(0);
                    let (no_ripple, peer) = if low_acct == account {
                        ((line_flags & LSF_LOW_NO_RIPPLE) != 0, high_acct)
                    } else {
                        ((line_flags & LSF_HIGH_NO_RIPPLE) != 0, low_acct)
                    };
                    if is_gateway && no_ripple {
                        problems.push(format!(
                            "You should clear the no ripple flag on your {cur} line to {}",
                            peer.to_base58()
                        ));
                    } else if !is_gateway && !no_ripple {
                        problems.push(format!(
                            "You should probably set the no ripple flag on your {cur} line to {}",
                            peer.to_base58()
                        ));
                    }
                }
            }
        }
        Ok(true)
    });

    Ok(json!({
        "problems": problems,
    }))
}

fn nft_offers(view: &OpenView, params: &Value, is_buy: bool) -> Result<Value, RpcError> {
    let nft_id = parse_hash256_field(params, "nft_id")?;
    let limit = params
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(200)
        .min(MAX_SCAN_ENTRIES as u64) as usize;

    let dir_keylet = if is_buy {
        Keylet::nft_buys(&nft_id)
    } else {
        Keylet::nft_sells(&nft_id)
    };

    let mut offers = Vec::new();
    let _ = dir_for_each(view, &dir_keylet, |key, sle| {
        if offers.len() >= limit {
            return Ok(false);
        }
        let mut o = serde_json::Map::new();
        if let Some(amt) = sle.get_amount(&sf::AMOUNT) {
            o.insert("amount".to_owned(), amount_to_json(&amt));
        }
        o.insert("flags".to_owned(), json!(sle.get_u32(&sf::FLAGS).unwrap_or(0)));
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
    });

    Ok(json!({
        "nft_id": nft_id.to_string(),
        "offers": offers,
    }))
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
            .ok_or_else(|| RpcError::invalid_params("Missing 'vault_id' or ('owner' and 'seq')."))?;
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
                .put(*Keylet::account(&acct).key.as_bytes(), serialize(&sle).unwrap())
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
}
