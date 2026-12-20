//! Bounded history RPCs over complete local snapshots and lock-free read views.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ops::Deref;
use std::sync::{Arc, RwLock};

use rayon::prelude::*;
use serde_json::{json, Value};
use xrpl_bonneville::StateSnapshot;
use xrpl_codec::{
    decode_header, decode_vl_len, deserialize, read_vl, sf, stobject_to_json, Currency, Issue,
    LedgerEntryType, STAmount, STObject, STValue,
};
use xrpl_crypto::{AccountId, Hash256};
use xrpl_nodestore::{load_ledger_header_and_tx_map, LedgerSnapshot, NodeStore};
use xrpl_shamap::{LedgerHeader, SHAMap, SHAMapKind};
use xrpl_tx_engine::flags::{
    LSF_ALLOW_TRUST_LINE_CLAWBACK, LSF_ALLOW_TRUST_LINE_LOCKING, LSF_DEFAULT_RIPPLE,
    LSF_DEPOSIT_AUTH, LSF_DISABLE_MASTER, LSF_DISALLOW_INCOMING_CHECK,
    LSF_DISALLOW_INCOMING_NFTOKEN_OFFER, LSF_DISALLOW_INCOMING_PAY_CHAN,
    LSF_DISALLOW_INCOMING_TRUSTLINE, LSF_DISALLOW_XRP, LSF_GLOBAL_FREEZE, LSF_NO_FREEZE,
    LSF_PASSWORD_SPENT, LSF_REQUIRE_AUTH, LSF_REQUIRE_DEST_TAG,
};
use xrpl_tx_engine::Keylet;

use crate::{LedgerManager, RpcError};

const MAX_BOOK_DIRS: usize = 256;

fn syntax(e: impl std::fmt::Display) -> RpcError {
    RpcError::bad_syntax(e.to_string())
}

// ---------------------------------------------------------------------------
// Unified state read abstraction across LedgerSnapshot & Bonneville snapshots
// ---------------------------------------------------------------------------

enum ReadErr {
    CacheMiss,
    Rpc(RpcError),
}

impl From<RpcError> for ReadErr {
    fn from(e: RpcError) -> Self {
        Self::Rpc(e)
    }
}

fn unwrap_no_miss<T>(res: Result<T, ReadErr>) -> Result<T, RpcError> {
    match res {
        Ok(v) => Ok(v),
        Err(ReadErr::Rpc(e)) => Err(e),
        Err(ReadErr::CacheMiss) => unreachable!("non-cached StateRead returned CacheMiss"),
    }
}

fn into_cached<T>(res: Result<T, ReadErr>) -> Option<Result<T, RpcError>> {
    match res {
        Ok(v) => Some(Ok(v)),
        Err(ReadErr::Rpc(e)) => Some(Err(e)),
        Err(ReadErr::CacheMiss) => None,
    }
}

enum RawBytes<'a> {
    Borrowed(&'a [u8]),
    Owned(Vec<u8>),
    Shared(Arc<[u8]>),
}

impl Deref for RawBytes<'_> {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Borrowed(b) => b,
            Self::Owned(v) => v,
            Self::Shared(a) => a,
        }
    }
}

impl AsRef<[u8]> for RawBytes<'_> {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

type LeafPage<'a> = (Vec<([u8; 32], RawBytes<'a>)>, bool);

trait StateRead {
    fn header(&self) -> &LedgerHeader;
    fn validated(&self) -> bool;
    fn get_raw(&self, key: &[u8; 32]) -> Result<Option<RawBytes<'_>>, ReadErr>;
    fn succ(&self, key: &[u8; 32], limit: Option<&[u8; 32]>) -> Result<Option<[u8; 32]>, ReadErr>;
    fn iter_leaves_after(
        &self,
        after: Option<&[u8; 32]>,
        limit: usize,
    ) -> Result<LeafPage<'_>, ReadErr>;

    fn get_sle(&self, key: &[u8; 32]) -> Result<Option<STObject>, ReadErr> {
        self.get_raw(key)?
            .map(|raw| deserialize(&raw).map_err(|e| ReadErr::Rpc(syntax(e))))
            .transpose()
    }
}

impl StateRead for LedgerSnapshot {
    fn header(&self) -> &LedgerHeader {
        &self.header
    }

    fn validated(&self) -> bool {
        self.header.validated
    }

    fn get_raw(&self, key: &[u8; 32]) -> Result<Option<RawBytes<'_>>, ReadErr> {
        Ok(self.state_map.get(key).map(RawBytes::Borrowed))
    }

    fn succ(&self, key: &[u8; 32], limit: Option<&[u8; 32]>) -> Result<Option<[u8; 32]>, ReadErr> {
        Ok(self.state_map.succ(key, limit))
    }

    fn iter_leaves_after(
        &self,
        after: Option<&[u8; 32]>,
        limit: usize,
    ) -> Result<(Vec<([u8; 32], RawBytes<'_>)>, bool), ReadErr> {
        let mut iter = self
            .state_map
            .iter()
            .skip_while(|(k, _)| after.is_some_and(|m| *k <= m));
        let items: Vec<([u8; 32], RawBytes<'_>)> = iter
            .by_ref()
            .take(limit)
            .map(|(k, v)| (*k, RawBytes::Borrowed(v)))
            .collect();
        let has_more = iter.next().is_some();
        Ok((items, has_more))
    }
}

struct SnapshotView<'a>(&'a LedgerHeader, &'a StateSnapshot, bool);

impl StateRead for SnapshotView<'_> {
    fn header(&self) -> &LedgerHeader {
        self.0
    }

    fn validated(&self) -> bool {
        self.2
    }

    fn get_raw(&self, key: &[u8; 32]) -> Result<Option<RawBytes<'_>>, ReadErr> {
        self.1
            .get(key)
            .map(|o| o.map(RawBytes::Owned))
            .map_err(|e| ReadErr::Rpc(syntax(e)))
    }

    fn succ(&self, key: &[u8; 32], limit: Option<&[u8; 32]>) -> Result<Option<[u8; 32]>, ReadErr> {
        self.1.succ(key, limit).map_err(|e| ReadErr::Rpc(syntax(e)))
    }

    fn iter_leaves_after(
        &self,
        after: Option<&[u8; 32]>,
        limit: usize,
    ) -> Result<(Vec<([u8; 32], RawBytes<'_>)>, bool), ReadErr> {
        let (items, has_more) = self
            .1
            .iter_leaves_after(after, limit)
            .map_err(|e| ReadErr::Rpc(syntax(e)))?;
        Ok((
            items
                .into_iter()
                .map(|(k, v)| (k, RawBytes::Owned(v)))
                .collect(),
            has_more,
        ))
    }
}

struct CachedSnapshotView<'a>(&'a LedgerHeader, &'a StateSnapshot, bool);

impl StateRead for CachedSnapshotView<'_> {
    fn header(&self) -> &LedgerHeader {
        self.0
    }

    fn validated(&self) -> bool {
        self.2
    }

    fn get_raw(&self, key: &[u8; 32]) -> Result<Option<RawBytes<'_>>, ReadErr> {
        match self.1.get_cached(key) {
            None => Err(ReadErr::CacheMiss),
            Some(Ok(opt)) => Ok(opt.map(RawBytes::Shared)),
            Some(Err(e)) => Err(ReadErr::Rpc(syntax(e))),
        }
    }

    fn succ(&self, key: &[u8; 32], limit: Option<&[u8; 32]>) -> Result<Option<[u8; 32]>, ReadErr> {
        match self.1.succ_cached(key, limit) {
            None => Err(ReadErr::CacheMiss),
            Some(Ok(k)) => Ok(k),
            Some(Err(e)) => Err(ReadErr::Rpc(syntax(e))),
        }
    }

    fn iter_leaves_after(
        &self,
        after: Option<&[u8; 32]>,
        limit: usize,
    ) -> Result<(Vec<([u8; 32], RawBytes<'_>)>, bool), ReadErr> {
        match self.1.iter_leaves_after_cached(after, limit) {
            None => Err(ReadErr::CacheMiss),
            Some(Ok((items, has_more))) => Ok((
                items
                    .into_iter()
                    .map(|(k, v)| (k, RawBytes::Shared(v)))
                    .collect(),
                has_more,
            )),
            Some(Err(e)) => Err(ReadErr::Rpc(syntax(e))),
        }
    }
}

// ---------------------------------------------------------------------------
// Shared parameter parsers
// ---------------------------------------------------------------------------

fn limit(params: &Value, max: u64) -> Result<usize, RpcError> {
    match params.get("limit") {
        None => Ok(max as usize),
        Some(value) => value
            .as_u64()
            .filter(|&n| n != 0)
            .map(|n| n.min(max) as usize)
            .ok_or_else(|| RpcError::invalid_params("limit must be a positive integer")),
    }
}

fn flag(params: &Value, name: &str) -> Result<bool, RpcError> {
    match params.get(name) {
        None => Ok(false),
        Some(value) => value
            .as_bool()
            .ok_or_else(|| RpcError::invalid_params(format!("{name} must be boolean"))),
    }
}

fn parse_account(val: Option<&Value>, field: &str) -> Result<AccountId, RpcError> {
    let s = val
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::act_malformed(format!("Missing `{field}`")))?;
    AccountId::from_base58(s).map_err(|_| RpcError::act_malformed(format!("Malformed `{field}`")))
}

fn parse_account_info_key(params: &Value) -> Result<Keylet, RpcError> {
    let acct_str = params
        .get("account")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::act_malformed("Missing field 'account'."))?;
    if acct_str.is_empty() {
        return Err(RpcError::act_malformed("Malformed account."));
    }
    let account_id = AccountId::from_base58(acct_str)
        .map_err(|_| RpcError::act_malformed("Account malformed."))?;
    Ok(Keylet::account(&account_id))
}

fn parse_currency(s: &str) -> Result<Currency, RpcError> {
    if s.eq_ignore_ascii_case("XRP") {
        return Ok(Currency::XRP);
    }
    if s.len() == 3 && s.is_ascii() {
        let mut bytes = [0u8; 20];
        bytes[12..15].copy_from_slice(s.as_bytes());
        return Ok(Currency(bytes));
    }
    if s.len() == 40 {
        let decoded =
            hex::decode(s).map_err(|_| RpcError::invalid_params("invalid 160-bit hex currency"))?;
        let mut bytes = [0u8; 20];
        bytes.copy_from_slice(&decoded);
        return Ok(Currency(bytes));
    }
    Err(RpcError::invalid_params(format!(
        "invalid currency code `{s}`"
    )))
}

fn parse_issue(val: &Value, field: &str) -> Result<Issue, RpcError> {
    let obj = val
        .as_object()
        .ok_or_else(|| RpcError::invalid_params(format!("`{field}` must be an object")))?;
    let cur_str = obj
        .get("currency")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params(format!("`{field}.currency` is required")))?;
    let currency = parse_currency(cur_str)?;
    if currency == Currency::XRP {
        return Ok(Issue::Xrp);
    }
    let issuer = parse_account(obj.get("issuer"), &format!("{field}.issuer"))?;
    Ok(Issue::Iou { currency, issuer })
}

fn parse_type_filter(params: &Value) -> Result<Option<LedgerEntryType>, RpcError> {
    match params.get("type") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| RpcError::invalid_params("`type` must be a string"))?;
            entry_type_filter(s).map(Some)
        }
    }
}

fn parse_domain(params: &Value) -> Result<Option<Hash256>, RpcError> {
    match params.get("domain") {
        None | Some(Value::Null) => Ok(None),
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| RpcError::invalid_params("domain must be a 256-bit hex hash"))?;
            s.parse::<Hash256>()
                .map(Some)
                .map_err(|_| RpcError::invalid_params("domain must be a 256-bit hex hash"))
        }
    }
}

fn parse_ledger_data_params(params: &Value) -> Result<(bool, usize, Option<Hash256>), RpcError> {
    if params.get("type").is_some() {
        return Err(RpcError::invalid_params(
            "ledger_data type filters are not supported",
        ));
    }
    let binary = flag(params, "binary")?;
    let lim = limit(params, if binary { 256 } else { 128 })?;
    let marker = params
        .get("marker")
        .map(|v| {
            v.as_str()
                .and_then(|s| s.parse::<Hash256>().ok())
                .ok_or_else(|| RpcError::invalid_params("marker must be a 256-bit hex key"))
        })
        .transpose()?;
    Ok((binary, lim, marker))
}

type BookOffersQuery = (Keylet, Keylet, Issue, Issue, Option<AccountId>, usize);

fn parse_book_offers_params(params: &Value) -> Result<BookOffersQuery, RpcError> {
    let taker_gets = parse_issue(
        params
            .get("taker_gets")
            .ok_or_else(|| RpcError::invalid_params("`taker_gets` is required"))?,
        "taker_gets",
    )?;
    let taker_pays = parse_issue(
        params
            .get("taker_pays")
            .ok_or_else(|| RpcError::invalid_params("`taker_pays` is required"))?,
        "taker_pays",
    )?;
    if taker_gets == taker_pays {
        return Err(RpcError::bad_market("No such market."));
    }
    let taker = params
        .get("taker")
        .filter(|v| !v.is_null())
        .map(|v| parse_account(Some(v), "taker"))
        .transpose()?;
    let domain = parse_domain(params)?;
    let lim = match params.get("limit") {
        None => 60usize,
        Some(_) => limit(params, 400)?,
    };
    let book_base = Keylet::book(&taker_pays, &taker_gets, domain);
    let book_end = Keylet::next(&book_base);
    Ok((book_base, book_end, taker_gets, taker_pays, taker, lim))
}

fn parse_tx_lookup_params(params: &Value) -> Result<(Hash256, bool), RpcError> {
    let tx_hex = params
        .get("transaction")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("Missing `transaction` hash"))?;
    let tx_hash = tx_hex
        .parse::<Hash256>()
        .map_err(|_| RpcError::invalid_params("Malformed `transaction` hash"))?;
    let binary = flag(params, "binary")?;
    Ok((tx_hash, binary))
}

fn parse_hash_or_acct_seq(
    val: &Value,
    name: &str,
    acct_field: &str,
    seq_field: &str,
    keylet: fn(&AccountId, u32) -> Keylet,
) -> Result<Hash256, RpcError> {
    if let Some(s) = val.as_str() {
        return s
            .parse::<Hash256>()
            .map_err(|_| RpcError::invalid_params(format!("{name} must be a 256-bit hex hash")));
    }
    let acct = parse_account(val.get(acct_field), &format!("{name}.{acct_field}"))?;
    let seq = val
        .get(seq_field)
        .and_then(Value::as_u64)
        .and_then(|n| u32::try_from(n).ok())
        .ok_or_else(|| RpcError::invalid_params(format!("{name}.{seq_field} must be a u32")))?;
    Ok(keylet(&acct, seq).key)
}

fn resolve_ledger_entry_key(params: &Value) -> Result<Hash256, RpcError> {
    if let Some(idx) = params.get("index").and_then(Value::as_str) {
        return idx
            .parse::<Hash256>()
            .map_err(|_| RpcError::invalid_params("index must be a 256-bit hex hash"));
    }
    if let Some(acct_val) = params.get("account_root") {
        let acct = parse_account(Some(acct_val), "account_root")?;
        return Ok(Keylet::account(&acct).key);
    }
    if let Some(offer) = params.get("offer") {
        return parse_hash_or_acct_seq(offer, "offer", "account", "seq", Keylet::offer);
    }
    if let Some(rs) = params.get("ripple_state") {
        let accts = rs
            .get("accounts")
            .and_then(Value::as_array)
            .filter(|a| a.len() == 2)
            .ok_or_else(|| {
                RpcError::invalid_params("ripple_state.accounts must be a 2-element array")
            })?;
        let a = parse_account(accts.first(), "ripple_state.accounts[0]")?;
        let b = parse_account(accts.get(1), "ripple_state.accounts[1]")?;
        let cur_str = rs
            .get("currency")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("ripple_state.currency is required"))?;
        let cur = parse_currency(cur_str)?;
        return Ok(Keylet::ripple_state(&a, &b, &cur).key);
    }
    if let Some(ticket) = params.get("ticket") {
        return parse_hash_or_acct_seq(ticket, "ticket", "account", "ticket_seq", Keylet::ticket);
    }
    if let Some(escrow) = params.get("escrow") {
        return parse_hash_or_acct_seq(escrow, "escrow", "owner", "seq", Keylet::escrow);
    }
    if let Some(amm) = params.get("amm") {
        if let Some(s) = amm.as_str() {
            return s
                .parse::<Hash256>()
                .map_err(|_| RpcError::invalid_params("amm must be a 256-bit hex hash"));
        }
        let asset = parse_issue(
            amm.get("asset")
                .ok_or_else(|| RpcError::invalid_params("amm.asset is required"))?,
            "amm.asset",
        )?;
        let asset2 = parse_issue(
            amm.get("asset2")
                .ok_or_else(|| RpcError::invalid_params("amm.asset2 is required"))?,
            "amm.asset2",
        )?;
        return Ok(Keylet::amm(&asset, &asset2).key);
    }
    Err(RpcError::invalid_params(
        "ledger_entry requires one of: index, account_root, offer, ripple_state, ticket, escrow, amm",
    ))
}

fn entry_type_filter(type_str: &str) -> Result<LedgerEntryType, RpcError> {
    match type_str {
        "check" => Ok(LedgerEntryType::Check),
        "deposit_preauth" => Ok(LedgerEntryType::DepositPreauth),
        "escrow" => Ok(LedgerEntryType::Escrow),
        "nft_offer" => Ok(LedgerEntryType::NFTokenOffer),
        "nft_page" => Ok(LedgerEntryType::NFTokenPage),
        "offer" => Ok(LedgerEntryType::Offer),
        "payment_channel" => Ok(LedgerEntryType::PayChannel),
        "signer_list" => Ok(LedgerEntryType::SignerList),
        "state" => Ok(LedgerEntryType::RippleState),
        "ticket" => Ok(LedgerEntryType::Ticket),
        "amm" => Ok(LedgerEntryType::Amm),
        "did" => Ok(LedgerEntryType::DID),
        "oracle" => Ok(LedgerEntryType::Oracle),
        "credential" => Ok(LedgerEntryType::Credential),
        "mptoken" => Ok(LedgerEntryType::MPToken),
        "mpt_issuance" => Ok(LedgerEntryType::MPTokenIssuance),
        "bridge" => Ok(LedgerEntryType::Bridge),
        "permissioned_domain" => Ok(LedgerEntryType::PermissionedDomain),
        "delegate" => Ok(LedgerEntryType::Delegate),
        "vault" => Ok(LedgerEntryType::Vault),
        other => Err(RpcError::invalid_params(format!(
            "unsupported account_objects type filter `{other}`"
        ))),
    }
}

fn format_currency(c: &Currency) -> String {
    if *c == Currency::XRP {
        return "XRP".to_owned();
    }
    let b = &c.0;
    let is_std = b[0..12].iter().all(|&x| x == 0)
        && b[15..20].iter().all(|&x| x == 0)
        && b[12..15].iter().all(|&x| x.is_ascii_graphic());
    if is_std {
        String::from_utf8_lossy(&b[12..15]).into_owned()
    } else {
        hex::encode_upper(b)
    }
}

pub(crate) fn format_account_flags(flags: u32) -> Value {
    json!({
        "allowTrustLineClawback": (flags & LSF_ALLOW_TRUST_LINE_CLAWBACK) != 0,
        "allowTrustLineLocking": (flags & LSF_ALLOW_TRUST_LINE_LOCKING) != 0,
        "defaultRipple": (flags & LSF_DEFAULT_RIPPLE) != 0,
        "depositAuth": (flags & LSF_DEPOSIT_AUTH) != 0,
        "disableMasterKey": (flags & LSF_DISABLE_MASTER) != 0,
        "disallowIncomingCheck": (flags & LSF_DISALLOW_INCOMING_CHECK) != 0,
        "disallowIncomingNFTokenOffer": (flags & LSF_DISALLOW_INCOMING_NFTOKEN_OFFER) != 0,
        "disallowIncomingPayChan": (flags & LSF_DISALLOW_INCOMING_PAY_CHAN) != 0,
        "disallowIncomingTrustline": (flags & LSF_DISALLOW_INCOMING_TRUSTLINE) != 0,
        "disallowIncomingXRP": (flags & LSF_DISALLOW_XRP) != 0,
        "globalFreeze": (flags & LSF_GLOBAL_FREEZE) != 0,
        "noFreeze": (flags & LSF_NO_FREEZE) != 0,
        "passwordSpent": (flags & LSF_PASSWORD_SPENT) != 0,
        "requireAuthorization": (flags & LSF_REQUIRE_AUTH) != 0,
        "requireDestinationTag": (flags & LSF_REQUIRE_DEST_TAG) != 0,
    })
}

fn format_account_info(sle: &STObject, key: &Hash256) -> Result<(Value, Value), RpcError> {
    let flags = sle.get_u32(&sf::FLAGS).unwrap_or(0);
    let mut acct_data = stobject_to_json(sle).map_err(syntax)?;
    if let Some(m) = acct_data.as_object_mut() {
        m.insert("index".to_owned(), Value::String(key.to_string()));
    }
    let account_flags = format_account_flags(flags);
    Ok((acct_data, account_flags))
}

fn format_trustline_balance(amt: Option<STAmount>, is_low: bool) -> String {
    match amt {
        Some(a) if is_low => a.value_text(),
        Some(a) => a.neg().value_text(),
        None => "0".to_owned(),
    }
}

fn format_ripple_state(
    sle: &STObject,
    account: AccountId,
    peer_filter: Option<AccountId>,
) -> Option<Value> {
    if sle.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::RippleState.as_u16()) {
        return None;
    }
    let STAmount::Iou {
        issuer: low_acct,
        currency,
        ..
    } = sle.get_amount(&sf::LOW_LIMIT)?
    else {
        return None;
    };
    let STAmount::Iou {
        issuer: high_acct, ..
    } = sle.get_amount(&sf::HIGH_LIMIT)?
    else {
        return None;
    };
    let is_low = low_acct == account;
    let peer = if is_low { high_acct } else { low_acct };
    if peer_filter.is_some_and(|p| p != peer) {
        return None;
    }
    let flags = sle.get_u32(&sf::FLAGS).unwrap_or(0);
    let balance_str = format_trustline_balance(sle.get_amount(&sf::BALANCE), is_low);
    let (limit_field, peer_limit_field, qin_field, qout_field) = if is_low {
        (
            &sf::LOW_LIMIT,
            &sf::HIGH_LIMIT,
            &sf::LOW_QUALITY_IN,
            &sf::LOW_QUALITY_OUT,
        )
    } else {
        (
            &sf::HIGH_LIMIT,
            &sf::LOW_LIMIT,
            &sf::HIGH_QUALITY_IN,
            &sf::HIGH_QUALITY_OUT,
        )
    };
    let limit_str = sle
        .get_amount(limit_field)
        .map_or_else(|| "0".to_owned(), |a| a.value_text());
    let limit_peer_str = sle
        .get_amount(peer_limit_field)
        .map_or_else(|| "0".to_owned(), |a| a.value_text());
    let authorized = (flags & if is_low { 0x0004_0000 } else { 0x0008_0000 }) != 0;
    let peer_authorized = (flags & if is_low { 0x0008_0000 } else { 0x0004_0000 }) != 0;
    let no_ripple = (flags & if is_low { 0x0010_0000 } else { 0x0020_0000 }) != 0;
    let no_ripple_peer = (flags & if is_low { 0x0020_0000 } else { 0x0010_0000 }) != 0;
    let freeze = (flags & if is_low { 0x0040_0000 } else { 0x0080_0000 }) != 0;
    let freeze_peer = (flags & if is_low { 0x0080_0000 } else { 0x0040_0000 }) != 0;
    let deep_freeze = (flags & if is_low { 0x0200_0000 } else { 0x0400_0000 }) != 0;
    let deep_freeze_peer = (flags & if is_low { 0x0400_0000 } else { 0x0200_0000 }) != 0;
    let mut entry = json!({
        "account": peer.to_base58(),
        "balance": balance_str,
        "currency": format_currency(&currency),
        "limit": limit_str,
        "limit_peer": limit_peer_str,
        "quality_in": sle.get_u32(qin_field).unwrap_or(0),
        "quality_out": sle.get_u32(qout_field).unwrap_or(0),
    });
    if authorized {
        entry["authorized"] = json!(true);
    }
    if peer_authorized {
        entry["peer_authorized"] = json!(true);
    }
    if no_ripple {
        entry["no_ripple"] = json!(true);
    }
    if no_ripple_peer {
        entry["no_ripple_peer"] = json!(true);
    }
    if freeze {
        entry["freeze"] = json!(true);
    }
    if freeze_peer {
        entry["freeze_peer"] = json!(true);
    }
    if deep_freeze {
        entry["deep_freeze"] = json!(true);
    }
    if deep_freeze_peer {
        entry["deep_freeze_peer"] = json!(true);
    }
    Some(entry)
}

/// Zero-allocation binary fast-scanner for `RippleState` entries in `account_lines`.
///
/// Returns:
/// - `Some(Some(val))` when a matching `RippleState` was decoded and formatted.
/// - `Some(None)` when the entry is definitely not a matching `RippleState` (different type or
///   filtered out by `peer_filter`).
/// - `None` when the binary layout is non-standard and the caller should fall back to full
///   `xrpl_codec::deserialize` + `format_ripple_state`.
fn fast_format_ripple_state(
    raw: &[u8],
    account: AccountId,
    peer_filter: Option<AccountId>,
) -> Option<Option<Value>> {
    if raw.len() < 3 || raw[0] != 0x11 {
        return None;
    }
    if u16::from_be_bytes([raw[1], raw[2]]) != LedgerEntryType::RippleState as u16 {
        return Some(None);
    }
    let mut rest = &raw[3..];
    let mut prev_key: (u16, u16) = (1, 1); // LedgerEntryType (type=1, field=1)
    let mut flags = 0u32;
    let mut low_qin = 0u32;
    let mut low_qout = 0u32;
    let mut high_qin = 0u32;
    let mut high_qout = 0u32;
    let mut balance: Option<STAmount> = None;
    let mut low_limit: Option<STAmount> = None;
    let mut high_limit: Option<STAmount> = None;

    while !rest.is_empty() {
        let (type_code, field_code) = decode_header(&mut rest).ok()?;
        let cur_key = (type_code, field_code);
        // Enforce strict canonical ascending order (rejects duplicates and out-of-order fields).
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
                let v = u32::from_be_bytes([rest[0], rest[1], rest[2], rest[3]]);
                rest = &rest[4..];
                match field_code {
                    c if c == sf::FLAGS.field_code => flags = v,
                    c if c == sf::LOW_QUALITY_IN.field_code => low_qin = v,
                    c if c == sf::LOW_QUALITY_OUT.field_code => low_qout = v,
                    c if c == sf::HIGH_QUALITY_IN.field_code => high_qin = v,
                    c if c == sf::HIGH_QUALITY_OUT.field_code => high_qout = v,
                    _ => {}
                }
            }
            3 => {
                if rest.len() < 8 {
                    return None;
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
            6 => {
                if rest.is_empty() || (rest[0] & 0x80) == 0 || rest.len() < 48 {
                    // Non-IOU amount or truncated: fall back to full codec.
                    return None;
                }
                let mut slice = &rest[..48];
                rest = &rest[48..];
                match field_code {
                    c if c == sf::BALANCE.field_code => {
                        balance = Some(STAmount::decode(&mut slice).ok()?);
                    }
                    c if c == sf::LOW_LIMIT.field_code => {
                        low_limit = Some(STAmount::decode(&mut slice).ok()?);
                    }
                    c if c == sf::HIGH_LIMIT.field_code => {
                        high_limit = Some(STAmount::decode(&mut slice).ok()?);
                    }
                    _ => {}
                }
            }
            7 | 8 => {
                let vl_len = decode_vl_len(&mut rest).ok()?;
                if rest.len() < vl_len {
                    return None;
                }
                rest = &rest[vl_len..];
            }
            _ => return None,
        }
    }

    let low_lim = low_limit?;
    let high_lim = high_limit?;
    let STAmount::Iou {
        issuer: low_acct,
        currency,
        ..
    } = low_lim
    else {
        return Some(None);
    };
    let STAmount::Iou {
        issuer: high_acct, ..
    } = high_lim
    else {
        return Some(None);
    };
    let is_low = low_acct == account;
    let peer = if is_low { high_acct } else { low_acct };
    if peer_filter.is_some_and(|p| p != peer) {
        return Some(None);
    }
    let balance_str = format_trustline_balance(balance, is_low);
    let (limit_str, limit_peer_str, qin, qout) = if is_low {
        (
            low_lim.value_text(),
            high_lim.value_text(),
            low_qin,
            low_qout,
        )
    } else {
        (
            high_lim.value_text(),
            low_lim.value_text(),
            high_qin,
            high_qout,
        )
    };
    let authorized = (flags & if is_low { 0x0004_0000 } else { 0x0008_0000 }) != 0;
    let peer_authorized = (flags & if is_low { 0x0008_0000 } else { 0x0004_0000 }) != 0;
    let no_ripple = (flags & if is_low { 0x0010_0000 } else { 0x0020_0000 }) != 0;
    let no_ripple_peer = (flags & if is_low { 0x0020_0000 } else { 0x0010_0000 }) != 0;
    let freeze = (flags & if is_low { 0x0040_0000 } else { 0x0080_0000 }) != 0;
    let freeze_peer = (flags & if is_low { 0x0080_0000 } else { 0x0040_0000 }) != 0;
    let deep_freeze = (flags & if is_low { 0x0200_0000 } else { 0x0400_0000 }) != 0;
    let deep_freeze_peer = (flags & if is_low { 0x0400_0000 } else { 0x0200_0000 }) != 0;
    let mut entry = json!({
        "account": peer.to_base58(),
        "balance": balance_str,
        "currency": format_currency(&currency),
        "limit": limit_str,
        "limit_peer": limit_peer_str,
        "quality_in": qin,
        "quality_out": qout,
    });
    if authorized {
        entry["authorized"] = json!(true);
    }
    if peer_authorized {
        entry["peer_authorized"] = json!(true);
    }
    if no_ripple {
        entry["no_ripple"] = json!(true);
    }
    if no_ripple_peer {
        entry["no_ripple_peer"] = json!(true);
    }
    if freeze {
        entry["freeze"] = json!(true);
    }
    if freeze_peer {
        entry["freeze_peer"] = json!(true);
    }
    if deep_freeze {
        entry["deep_freeze"] = json!(true);
    }
    if deep_freeze_peer {
        entry["deep_freeze_peer"] = json!(true);
    }
    Some(Some(entry))
}

// ---------------------------------------------------------------------------
// Generic StateRead RPC implementations
// ---------------------------------------------------------------------------

struct DirPageCursor {
    dir_key: Hash256,
    page_idx: u64,
    obj_key: Hash256,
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

fn parse_dir_node_marker(params: &Value) -> Result<Option<(Hash256, Hash256)>, RpcError> {
    let Some(val) = params.get("marker") else {
        return Ok(None);
    };
    let s = val
        .as_str()
        .ok_or_else(|| RpcError::invalid_params("Invalid marker."))?;
    let (dir_str, obj_str) = s
        .split_once(',')
        .ok_or_else(|| RpcError::invalid_params("Invalid marker."))?;
    if dir_str.len() != 64 || obj_str.len() != 64 {
        return Err(RpcError::invalid_params("Invalid marker."));
    }
    let dir_key = dir_str
        .parse::<Hash256>()
        .map_err(|_| RpcError::invalid_params("Invalid marker."))?;
    let obj_key = obj_str
        .parse::<Hash256>()
        .map_err(|_| RpcError::invalid_params("Invalid marker."))?;
    Ok(Some((dir_key, obj_key)))
}

fn peek_next_dir_entry<S: StateRead>(
    state: &S,
    root_key: Hash256,
    start_page: u64,
    visited: &mut HashSet<Hash256>,
) -> Result<Option<DirPageCursor>, ReadErr> {
    let mut page_idx = start_page;
    for _ in 0..32 {
        let dir_key = if page_idx == 0 {
            root_key
        } else {
            Keylet::page(root_key, page_idx).key
        };
        if !visited.insert(dir_key) {
            return Ok(None);
        }
        let Some(dir) = state.get_sle(&dir_key.0)? else {
            return Ok(None);
        };
        if dir.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::DirectoryNode.as_u16()) {
            return Ok(None);
        }
        if let Some(first) = dir.get_vector256(&sf::INDEXES).and_then(|v| v.first()) {
            return Ok(Some(DirPageCursor {
                dir_key,
                page_idx,
                obj_key: *first,
            }));
        }
        match dir.get_u64(&sf::INDEX_NEXT) {
            Some(next) if next != 0 => page_idx = next,
            _ => return Ok(None),
        }
    }
    Ok(None)
}

struct DirWalkStart {
    dir_key: Hash256,
    page_idx: u64,
    resume_obj: Option<Hash256>,
    validate_owner: bool,
}

fn walk_owner_directory_paged<S: StateRead, T, F>(
    state: &S,
    account: AccountId,
    start: DirWalkStart,
    max_matches: usize,
    max_scan: usize,
    mut f: F,
) -> Result<(Vec<T>, Option<DirPageCursor>), ReadErr>
where
    F: FnMut(Hash256, STObject) -> Result<Option<T>, ReadErr>,
{
    let root_key = Keylet::owner_dir(&account).key;
    let mut cur_dir_key = start.dir_key;
    let mut cur_page_idx = start.page_idx;
    let mut resume_obj = start.resume_obj;
    let validate_owner = start.validate_owner;
    let mut visited = HashSet::new();
    let mut out = Vec::with_capacity(max_matches.min(400));
    let mut scanned = 0usize;
    let mut first_page = true;

    for _ in 0..256 {
        if !visited.insert(cur_dir_key) {
            break;
        }
        let Some(dir) = state.get_sle(&cur_dir_key.0)? else {
            if first_page && resume_obj.is_some() {
                return Err(RpcError::invalid_params("Invalid marker.").into());
            }
            break;
        };
        if dir.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::DirectoryNode.as_u16()) {
            if first_page && (validate_owner || resume_obj.is_some()) {
                return Err(RpcError::invalid_params("Invalid marker.").into());
            }
            break;
        }
        if first_page && validate_owner {
            let owns_dir = dir.get_account(&sf::OWNER) == Some(account)
                || cur_dir_key == root_key
                || dir.get_h256(&sf::ROOT_INDEX) == Some(root_key);
            if !owns_dir {
                return Err(RpcError::invalid_params("Invalid marker.").into());
            }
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
            for &key in &indexes[start_idx..] {
                if out.len() >= max_matches || scanned >= max_scan {
                    return Ok((
                        out,
                        Some(DirPageCursor {
                            dir_key: cur_dir_key,
                            page_idx: cur_page_idx,
                            obj_key: key,
                        }),
                    ));
                }
                scanned += 1;
                if let Some(sle) = state.get_sle(&key.0)? {
                    if let Some(item) = f(key, sle)? {
                        out.push(item);
                    }
                }
            }
        } else {
            resume_obj = None;
        }

        match dir.get_u64(&sf::INDEX_NEXT) {
            Some(next) if next != 0 => {
                if out.len() >= max_matches || scanned >= max_scan {
                    let next_cursor = peek_next_dir_entry(state, root_key, next, &mut visited)?;
                    return Ok((out, next_cursor));
                }
                cur_page_idx = next;
                cur_dir_key = Keylet::page(root_key, next).key;
            }
            _ => return Ok((out, None)),
        }
    }
    Ok((out, None))
}

fn account_info_read<S: StateRead>(state: &S, params: &Value) -> Result<Value, ReadErr> {
    let account = parse_account(params.get("account"), "account")?;
    let keylet = Keylet::account(&account);
    let sle = state
        .get_sle(&keylet.key.0)?
        .ok_or_else(|| RpcError::act_not_found("Account not found."))?;
    let (mut acct_data, account_flags) = format_account_info(&sle, &keylet.key)?;
    let include_signer_lists = flag(params, "signer_lists")?;
    let api_version = params
        .get("api_version")
        .and_then(Value::as_u64)
        .unwrap_or(1);
    let mut top_signer_lists: Option<Vec<Value>> = None;
    if include_signer_lists {
        let sl_key = Keylet::signers(&account).key;
        let mut list = Vec::new();
        if let Some(sl_sle) = state.get_sle(&sl_key.0)? {
            let mut sl_json = stobject_to_json(&sl_sle).map_err(syntax)?;
            if let Some(m) = sl_json.as_object_mut() {
                m.insert("index".to_owned(), Value::String(sl_key.to_string()));
            }
            list.push(sl_json);
        }
        if api_version >= 2 {
            top_signer_lists = Some(list);
        } else if let Some(m) = acct_data.as_object_mut() {
            m.insert("signer_lists".to_owned(), Value::Array(list));
        }
    }
    let header = state.header();
    let mut res = json!({
        "status": "success",
        "account_data": acct_data,
        "account_flags": account_flags,
        "validated": state.validated(),
        "ledger_index": header.ledger_seq,
        "ledger_hash": hex::encode_upper(header.hash),
    });
    if let Some(list) = top_signer_lists {
        res["signer_lists"] = Value::Array(list);
    }
    Ok(res)
}

fn ledger_data_read<S: StateRead>(state: &S, params: &Value) -> Result<Value, ReadErr> {
    let (binary, lim, marker) = parse_ledger_data_params(params)?;
    let (items, has_more) = state.iter_leaves_after(marker.as_ref().map(|m| &m.0), lim)?;
    let mut result_state = Vec::with_capacity(items.len());
    let mut last = None;
    for (key, raw) in items {
        let index = hex::encode_upper(key);
        let entry = if binary {
            json!({"index": index, "data": hex::encode_upper(&raw)})
        } else {
            let sle = deserialize(&raw).map_err(syntax)?;
            let mut entry = stobject_to_json(&sle).map_err(syntax)?;
            entry["index"] = json!(index);
            entry
        };
        last = Some(index);
        result_state.push(entry);
    }
    let header = state.header();
    let mut result = json!({
        "status": "success",
        "ledger_hash": header.hash256().to_string(),
        "ledger_index": header.ledger_seq,
        "validated": state.validated(),
        "state": result_state,
    });
    if marker.is_none() {
        result["ledger"] = if binary {
            json!({"ledger_data": hex::encode_upper(header.encode_raw(false))})
        } else {
            json!({
                "ledger_hash": header.hash256().to_string(),
                "ledger_index": header.ledger_seq,
                "account_hash": hex::encode_upper(header.account_hash),
                "parent_hash": hex::encode_upper(header.parent_hash),
                "transaction_hash": hex::encode_upper(header.tx_hash),
                "close_time": header.close_time,
                "closed": true,
            })
        };
    }
    if has_more {
        result["marker"] = json!(last);
    }
    Ok(result)
}

fn ledger_entry_read<S: StateRead>(state: &S, params: &Value) -> Result<Value, ReadErr> {
    let key = resolve_ledger_entry_key(params)?;
    let binary = flag(params, "binary")?;
    let raw = state
        .get_raw(&key.0)?
        .ok_or_else(|| RpcError::entry_not_found("Entry not found."))?;
    let index_hex = hex::encode_upper(key.as_bytes());
    let header = state.header();
    let mut result = json!({
        "status": "success",
        "index": index_hex,
        "ledger_hash": header.hash256().to_string(),
        "ledger_index": header.ledger_seq,
        "validated": state.validated(),
    });
    if binary {
        result["node_binary"] = json!(hex::encode_upper(&raw));
    } else {
        let sle = deserialize(&raw).map_err(syntax)?;
        let mut node = stobject_to_json(&sle).map_err(syntax)?;
        node["index"] = json!(index_hex);
        result["node"] = node;
    }
    Ok(result)
}

fn is_deletion_blocker_type(lt: u16) -> bool {
    matches!(
        lt,
        x if x == LedgerEntryType::Check.as_u16()
            || x == LedgerEntryType::Escrow.as_u16()
            || x == LedgerEntryType::NFTokenPage.as_u16()
            || x == LedgerEntryType::PayChannel.as_u16()
            || x == LedgerEntryType::RippleState.as_u16()
            || x == LedgerEntryType::MPTokenIssuance.as_u16()
            || x == LedgerEntryType::MPToken.as_u16()
            || x == LedgerEntryType::PermissionedDomain.as_u16()
            || x == LedgerEntryType::Vault.as_u16()
    )
}

fn account_objects_read<S: StateRead>(state: &S, params: &Value) -> Result<Value, ReadErr> {
    let account = parse_account(params.get("account"), "account")?;
    if state.get_raw(&Keylet::account(&account).key.0)?.is_none() {
        return Err(RpcError::act_not_found("Account not found.").into());
    }
    let filter = parse_type_filter(params)?;
    let deletion_blockers_only = flag(params, "deletion_blockers_only")?;
    let lim = match params.get("limit") {
        None => 200usize,
        Some(_) => limit(params, 400)?.clamp(1, 400),
    };
    let root_key = Keylet::owner_dir(&account).key;
    let parsed_marker = parse_dir_node_marker(params)?;
    let nft_resume_key: Option<Hash256> = match parsed_marker {
        Some((dir_key, obj_key)) if dir_key == Hash256::ZERO => Some(obj_key),
        _ => None,
    };

    // NFTokenPages live outside OwnerDirectory in [nftoken_page_min, nftoken_page_max].
    let mut objects = Vec::new();
    let mut nft_next_marker: Option<(Hash256, Hash256)> = None;
    let wants_nft_pages = (parsed_marker.is_none() || nft_resume_key.is_some())
        && (filter.is_none() || filter == Some(LedgerEntryType::NFTokenPage));
    if wants_nft_pages {
        let min_key = Keylet::nftoken_page_min(&account).key;
        let max_key = Keylet::nftoken_page_max(&account).key;
        let mut cur = nft_resume_key.unwrap_or(min_key);
        let mut first = true;
        let mut pages_seen = 0usize;
        loop {
            let next = if first {
                first = false;
                if state.get_raw(&cur.0)?.is_some() {
                    Some(cur.0)
                } else {
                    state.succ(&cur.0, None)?
                }
            } else {
                state.succ(&cur.0, None)?
            };
            let Some(k_bytes) = next else { break };
            let k = Hash256::from_bytes(k_bytes);
            if k > max_key {
                break;
            }
            if objects.len() >= lim || pages_seen >= 64 {
                nft_next_marker = Some((Hash256::ZERO, k));
                break;
            }
            cur = k;
            pages_seen += 1;
            if let Some(sle) = state.get_sle(&k_bytes)? {
                if sle.get_u16(&sf::LEDGER_ENTRY_TYPE) == Some(LedgerEntryType::NFTokenPage.as_u16())
                {
                    let mut obj = stobject_to_json(&sle).map_err(syntax)?;
                    obj["index"] = json!(hex::encode_upper(k.as_bytes()));
                    objects.push(obj);
                }
            }
        }
    }

    let (start_dir_key, resume_obj, validate_owner) = match parsed_marker {
        Some((dir_key, obj_key)) if dir_key != Hash256::ZERO => (dir_key, Some(obj_key), true),
        _ => (root_key, None, false),
    };
    let remaining = lim.saturating_sub(objects.len());
    let next_cursor: Option<(Hash256, Hash256)> = if nft_next_marker.is_some() {
        nft_next_marker
    } else if remaining == 0 && filter != Some(LedgerEntryType::NFTokenPage) {
        // Limit filled by NFTokenPages; traverse past any empty root pages to find the first OwnerDirectory entry.
        peek_next_dir_entry(state, root_key, 0, &mut HashSet::new())?
            .map(|c| (c.dir_key, c.obj_key))
    } else if remaining > 0 && filter != Some(LedgerEntryType::NFTokenPage) {
        let max_scan = remaining.clamp(200, 400);
        let (dir_objs, cursor) = walk_owner_directory_paged(
            state,
            account,
            DirWalkStart {
                dir_key: start_dir_key,
                page_idx: 0,
                resume_obj,
                validate_owner,
            },
            remaining,
            max_scan,
            |key, sle| {
                let lt = sle.get_u16(&sf::LEDGER_ENTRY_TYPE).unwrap_or(0);
                if let Some(expected_type) = filter {
                    if lt != expected_type.as_u16() {
                        return Ok(None);
                    }
                }
                if deletion_blockers_only && !is_deletion_blocker_type(lt) {
                    return Ok(None);
                }
                let mut obj = stobject_to_json(&sle).map_err(syntax)?;
                obj["index"] = json!(hex::encode_upper(key.as_bytes()));
                Ok(Some(obj))
            },
        )?;
        objects.extend(dir_objs);
        cursor.map(|c| (c.dir_key, c.obj_key))
    } else {
        None
    };
    let header = state.header();
    let mut res = json!({
        "status": "success",
        "account": account.to_base58(),
        "account_objects": objects,
        "ledger_hash": header.hash256().to_string(),
        "ledger_index": header.ledger_seq,
        "limit": lim,
        "validated": state.validated(),
    });
    if let Some((dir_key, obj_key)) = next_cursor {
        res["marker"] = json!(format!(
            "{},{}",
            hex::encode_upper(dir_key.as_bytes()),
            hex::encode_upper(obj_key.as_bytes()),
        ));
    }
    Ok(res)
}

fn account_lines_read<S: StateRead>(state: &S, params: &Value) -> Result<Value, ReadErr> {
    let account = parse_account(params.get("account"), "account")?;
    if state.get_raw(&Keylet::account(&account).key.0)?.is_none() {
        return Err(RpcError::act_not_found("Account not found.").into());
    }
    let peer_filter = params
        .get("peer")
        .map(|v| parse_account(Some(v), "peer"))
        .transpose()?;
    let lim = match params.get("limit") {
        None => 200usize,
        Some(_) => limit(params, 400)?.clamp(1, 400),
    };
    let root_key = Keylet::owner_dir(&account).key;
    let (start_dir_key, start_page_idx, resume_obj) = match parse_dir_page_marker(params)? {
        Some((obj_key, page_idx)) => {
            let dir_key = if page_idx == 0 {
                root_key
            } else {
                Keylet::page(root_key, page_idx).key
            };
            (dir_key, page_idx, Some(obj_key))
        }
        None => (root_key, 0, None),
    };
    let max_scan = lim.clamp(200, 400);
    let (lines, next_cursor) = walk_owner_directory_paged(
        state,
        account,
        DirWalkStart {
            dir_key: start_dir_key,
            page_idx: start_page_idx,
            resume_obj,
            validate_owner: false,
        },
        lim,
        max_scan,
        |_key, sle| Ok(format_ripple_state(&sle, account, peer_filter)),
    )?;
    let header = state.header();
    let mut res = json!({
        "status": "success",
        "account": account.to_base58(),
        "lines": lines,
        "ledger_hash": header.hash256().to_string(),
        "ledger_index": header.ledger_seq,
        "limit": lim,
        "validated": state.validated(),
    });
    if let Some(cursor) = next_cursor {
        res["marker"] = json!(format!(
            "{},{}",
            hex::encode_upper(cursor.obj_key.as_bytes()),
            cursor.page_idx,
        ));
    }
    Ok(res)
}

fn book_owner_funds<S: StateRead>(
    state: &S,
    owner: AccountId,
    issue: &Issue,
) -> Result<STAmount, ReadErr> {
    match issue {
        Issue::Xrp => {
            let Some(acct) = state.get_sle(&Keylet::account(&owner).key.0)? else {
                return Ok(STAmount::zero_xrp());
            };
            let bal_drops = match acct.get_amount(&sf::BALANCE) {
                Some(STAmount::Xrp {
                    drops,
                    negative: false,
                }) => drops,
                _ => 0,
            };
            let owner_count = u64::from(acct.get_u32(&sf::OWNER_COUNT).unwrap_or(0));
            // Standard mainnet/default reserve (1 XRP base + 0.2 XRP per owner object)
            // unless overridden by FeeSettings SLE.
            let (base_res, inc_res) = if let Some(fee_sle) = state.get_sle(&Keylet::fees().key.0)? {
                let b = fee_sle
                    .get_amount(&sf::RESERVE_BASE_DROPS)
                    .and_then(|a| match a {
                        STAmount::Xrp {
                            drops,
                            negative: false,
                        } => Some(drops),
                        _ => None,
                    })
                    .or_else(|| fee_sle.get_u32(&sf::RESERVE_BASE).map(u64::from))
                    .unwrap_or(1_000_000);
                let i = fee_sle
                    .get_amount(&sf::RESERVE_INCREMENT_DROPS)
                    .and_then(|a| match a {
                        STAmount::Xrp {
                            drops,
                            negative: false,
                        } => Some(drops),
                        _ => None,
                    })
                    .or_else(|| fee_sle.get_u32(&sf::RESERVE_INCREMENT).map(u64::from))
                    .unwrap_or(200_000);
                (b, i)
            } else {
                (1_000_000u64, 200_000u64)
            };
            let reserve = base_res.saturating_add(owner_count.saturating_mul(inc_res));
            let avail = bal_drops.saturating_sub(reserve);
            Ok(STAmount::xrp(avail).unwrap_or_else(|_| STAmount::zero_xrp()))
        }
        Issue::Iou { currency, issuer } => {
            if owner == *issuer {
                return Ok(STAmount::iou_from_u64(
                    9_999_999_999_999_999,
                    80,
                    false,
                    *currency,
                    *issuer,
                )
                .unwrap_or_else(|_| STAmount::zero_for_issue(*issue)));
            }
            if let Some(iss_sle) = state.get_sle(&Keylet::account(issuer).key.0)? {
                if (iss_sle.get_u32(&sf::FLAGS).unwrap_or(0) & 0x0040_0000) != 0 {
                    return Ok(STAmount::zero_for_issue(*issue));
                }
            }
            let Some(line) = state.get_sle(&Keylet::ripple_state(&owner, issuer, currency).key.0)?
            else {
                return Ok(STAmount::zero_for_issue(*issue));
            };
            let flags = line.get_u32(&sf::FLAGS).unwrap_or(0);
            let Some(low_lim) = line.get_amount(&sf::LOW_LIMIT) else {
                return Ok(STAmount::zero_for_issue(*issue));
            };
            let Issue::Iou {
                issuer: low_acct, ..
            } = low_lim.issue()
            else {
                return Ok(STAmount::zero_for_issue(*issue));
            };
            let owner_is_low = low_acct == owner;
            // Frozen by issuer or owner -> zero funds.
            if (flags & (0x0040_0000 | 0x0080_0000)) != 0 {
                return Ok(STAmount::zero_for_issue(*issue));
            }
            let Some(bal) = line.get_amount(&sf::BALANCE) else {
                return Ok(STAmount::zero_for_issue(*issue));
            };
            let signed = if owner_is_low { bal } else { bal.neg() };
            if signed.is_negative() || signed.is_zero() {
                Ok(STAmount::zero_for_issue(*issue))
            } else {
                Ok(match signed {
                    STAmount::Iou {
                        value,
                        currency: c,
                        ..
                    } => STAmount::Iou {
                        value,
                        currency: c,
                        issuer: *issuer,
                    },
                    other => other,
                })
            }
        }
        Issue::Mpt { .. } => Ok(STAmount::zero_for_issue(*issue)),
    }
}

fn book_offers_read<S: StateRead>(state: &S, params: &Value) -> Result<Value, ReadErr> {
    let (book_base, book_end, taker_gets_issue, taker_pays_issue, taker, lim) =
        parse_book_offers_params(params)?;
    let transfer_rate: u32 = match &taker_gets_issue {
        Issue::Iou { issuer, .. } => state
            .get_sle(&Keylet::account(issuer).key.0)?
            .and_then(|s| s.get_u32(&sf::TRANSFER_RATE))
            .filter(|&r| r >= 1_000_000_000)
            .unwrap_or(1_000_000_000),
        _ => 1_000_000_000,
    };
    let pays_globally_frozen = match &taker_pays_issue {
        Issue::Iou { issuer, .. } => state
            .get_sle(&Keylet::account(issuer).key.0)?
            .is_some_and(|s| (s.get_u32(&sf::FLAGS).unwrap_or(0) & 0x0040_0000) != 0),
        _ => false,
    };

    let mut offers = Vec::new();
    let mut owner_balances: HashMap<AccountId, STAmount> = HashMap::new();
    let mut next_key = if state.get_raw(&book_base.key.0)?.is_some() {
        Some(book_base.key.0)
    } else {
        state.succ(&book_base.key.0, Some(&book_end.key.0))?
    };
    let mut dirs_scanned = 0usize;
    while let Some(root_dir_key) = next_key {
        if root_dir_key >= book_end.key.0 || offers.len() >= lim || dirs_scanned >= MAX_BOOK_DIRS {
            break;
        }
        dirs_scanned += 1;

        // Follow INDEX_NEXT overflow pages within this quality tier so offers 33+ are never dropped.
        let mut cur_dir_key = root_dir_key;
        let mut visited_pages: HashSet<u64> = HashSet::new();
        visited_pages.insert(0);
        for _ in 0..64 {
            if offers.len() >= lim {
                break;
            }
            let Some(dir) = state.get_sle(&cur_dir_key)? else {
                break;
            };
            if dir.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::DirectoryNode.as_u16())
            {
                break;
            }
            if let Some(indexes) = dir.get_vector256(&sf::INDEXES) {
                for offer_key in indexes {
                    if offers.len() >= lim {
                        break;
                    }
                    if let Some(offer) = state.get_sle(&offer_key.0)? {
                        let mut obj = stobject_to_json(&offer).map_err(syntax)?;
                        obj["index"] = json!(hex::encode_upper(offer_key.as_bytes()));
                        let tg_opt = offer.get_amount(&sf::TAKER_GETS);
                        let tp_opt = offer.get_amount(&sf::TAKER_PAYS);
                        if let (Some(tp), Some(tg)) = (tp_opt.as_ref(), tg_opt.as_ref()) {
                            if !tg.is_zero() {
                                let no_issue = Issue::Iou {
                                    currency: Currency::NO_CURRENCY,
                                    issuer: AccountId::ZERO,
                                };
                                if let Ok(q) = tp.div(tg, Some(no_issue)) {
                                    obj["quality"] = json!(q.value_text());
                                }
                            }
                            if let Some(owner) = offer.get_account(&sf::ACCOUNT) {
                                let owner_is_gets_issuer = matches!(
                                    taker_gets_issue,
                                    Issue::Iou { issuer, .. } if owner == issuer
                                );
                                let first_for_owner = !owner_balances.contains_key(&owner);
                                let avail = if pays_globally_frozen {
                                    owner_balances
                                        .entry(owner)
                                        .or_insert_with(|| STAmount::zero_for_issue(tg.issue()));
                                    STAmount::zero_for_issue(tg.issue())
                                } else if owner_is_gets_issuer {
                                    // Issuer can self-issue TakerGets directly (rippled emits TakerGets as owner_funds).
                                    owner_balances.entry(owner).or_insert(*tg);
                                    *tg
                                } else if let Some(b) = owner_balances.get(&owner) {
                                    *b
                                } else {
                                    let f = book_owner_funds(state, owner, &taker_gets_issue)?;
                                    owner_balances.insert(owner, f);
                                    f
                                };
                                if first_for_owner {
                                    obj["owner_funds"] = json!(avail.value_text());
                                }
                                let is_issuer_exempt = matches!(
                                    taker_gets_issue,
                                    Issue::Iou { issuer, .. } if owner == issuer || taker == Some(issuer)
                                );
                                let needed_from_owner = if transfer_rate > 1_000_000_000
                                    && !is_issuer_exempt
                                    && !tg.is_native()
                                {
                                    let rate_amt = STAmount::iou_from_u64(
                                        u64::from(transfer_rate),
                                        -9,
                                        false,
                                        Currency::NO_CURRENCY,
                                        AccountId::ZERO,
                                    )
                                    .ok();
                                    rate_amt
                                        .and_then(|r| tg.mul(&r, Some(tg.issue())).ok())
                                        .unwrap_or(*tg)
                                } else {
                                    *tg
                                };
                                let fully_funded = avail
                                    .partial_cmp(&needed_from_owner)
                                    .is_some_and(|o| o != std::cmp::Ordering::Less);
                                if fully_funded {
                                    let rem = avail
                                        .sub(&needed_from_owner)
                                        .unwrap_or_else(|_| STAmount::zero_for_issue(tg.issue()));
                                    owner_balances.insert(owner, rem);
                                } else {
                                    let funded_gets = if avail.is_zero() || avail.is_negative() {
                                        STAmount::zero_for_issue(tg.issue())
                                    } else if transfer_rate > 1_000_000_000
                                        && !is_issuer_exempt
                                        && !tg.is_native()
                                    {
                                        let rate_amt = STAmount::iou_from_u64(
                                            u64::from(transfer_rate),
                                            -9,
                                            false,
                                            Currency::NO_CURRENCY,
                                            AccountId::ZERO,
                                        )
                                        .ok();
                                        rate_amt
                                            .and_then(|r| avail.div(&r, Some(tg.issue())).ok())
                                            .unwrap_or(avail)
                                    } else {
                                        avail
                                    };
                                    let funded_pays = if funded_gets.is_zero() || tg.is_zero() {
                                        STAmount::zero_for_issue(tp.issue())
                                    } else {
                                        let no_issue = Issue::Iou {
                                            currency: Currency::NO_CURRENCY,
                                            issuer: AccountId::ZERO,
                                        };
                                        // Since 0 < funded_gets < tg, ratio = funded_gets / tg is in (0, 1)
                                        // and tp * ratio <= tp, preventing both XRP drop and IOU exponent overflow.
                                        funded_gets
                                            .div(tg, Some(no_issue))
                                            .and_then(|ratio| tp.mul(&ratio, Some(tp.issue())))
                                            .unwrap_or_else(|_| STAmount::zero_for_issue(tp.issue()))
                                    };
                                    obj["taker_gets_funded"] =
                                        xrpl_codec::amount_to_json(&funded_gets);
                                    obj["taker_pays_funded"] =
                                        xrpl_codec::amount_to_json(&funded_pays);
                                    owner_balances
                                        .insert(owner, STAmount::zero_for_issue(tg.issue()));
                                }
                            }
                        }
                        offers.push(obj);
                    }
                }
            }
            match dir.get_u64(&sf::INDEX_NEXT) {
                Some(next_pg) if next_pg != 0 && visited_pages.insert(next_pg) => {
                    cur_dir_key =
                        Keylet::page(Hash256::from_bytes(root_dir_key), next_pg).key.0;
                }
                _ => break,
            }
        }
        if offers.len() >= lim {
            break;
        }
        next_key = state.succ(&root_dir_key, Some(&book_end.key.0))?;
    }
    let header = state.header();
    Ok(json!({
        "status": "success",
        "ledger_hash": header.hash256().to_string(),
        "ledger_index": header.ledger_seq,
        "offers": offers,
        "validated": state.validated(),
    }))
}

// ---------------------------------------------------------------------------
// Public entry points (LedgerSnapshot, StateSnapshot, and pure-RAM cached)
// ---------------------------------------------------------------------------

pub(crate) fn ledger_data(snapshot: &LedgerSnapshot, params: &Value) -> Result<Value, RpcError> {
    unwrap_no_miss(ledger_data_read(snapshot, params))
}

/// Implements `ledger_entry` against a resolved ledger snapshot.
pub(crate) fn ledger_entry(snapshot: &LedgerSnapshot, params: &Value) -> Result<Value, RpcError> {
    unwrap_no_miss(ledger_entry_read(snapshot, params))
}

/// Implements `account_objects` by walking the account's `OwnerDir` pages.
pub(crate) fn account_objects(
    snapshot: &LedgerSnapshot,
    params: &Value,
) -> Result<Value, RpcError> {
    unwrap_no_miss(account_objects_read(snapshot, params))
}

/// Implements `account_lines` by walking the account's `OwnerDir` for `RippleState` trustlines.
pub(crate) fn account_lines(snapshot: &LedgerSnapshot, params: &Value) -> Result<Value, RpcError> {
    unwrap_no_miss(account_lines_read(snapshot, params))
}

/// Implements `book_offers` by scanning `BookDirectory` pages in quality order.
pub(crate) fn book_offers(snapshot: &LedgerSnapshot, params: &Value) -> Result<Value, RpcError> {
    unwrap_no_miss(book_offers_read(snapshot, params))
}

/// Lock-free `account_info` served directly from an immutable Bonneville [`StateSnapshot`].
pub(crate) fn account_info_from_snapshot(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    unwrap_no_miss(account_info_read(
        &SnapshotView(header, snap, validated),
        params,
    ))
}

/// Lock-free `ledger_data` served directly from an immutable Bonneville [`StateSnapshot`].
pub(crate) fn ledger_data_from_snapshot(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    unwrap_no_miss(ledger_data_read(
        &SnapshotView(header, snap, validated),
        params,
    ))
}

/// Lock-free `ledger_entry` served directly from an immutable Bonneville [`StateSnapshot`].
pub(crate) fn ledger_entry_from_snapshot(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    unwrap_no_miss(ledger_entry_read(
        &SnapshotView(header, snap, validated),
        params,
    ))
}

/// Lock-free `account_objects` served directly from an immutable Bonneville [`StateSnapshot`].
pub(crate) fn account_objects_from_snapshot(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    unwrap_no_miss(account_objects_read(
        &SnapshotView(header, snap, validated),
        params,
    ))
}

/// Lock-free `account_lines` served directly from an immutable Bonneville [`StateSnapshot`]
/// with speculative parallel `DirectoryNode` prefetching, `Loc`-sorted coalesced 256 KiB
/// sequential `pread` windows, and zero-alloc `RippleState` binary scanning.
pub(crate) fn account_lines_from_snapshot(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    let account = parse_account(params.get("account"), "account")?;
    let acct_key = Keylet::account(&account).key.0;
    let Some(acct_loc) = snap.find_loc(&acct_key) else {
        return Err(RpcError::act_not_found("Account not found."));
    };
    if snap
        .get_arc_by_loc(&acct_key, acct_loc)
        .map_err(syntax)?
        .is_none()
    {
        return Err(RpcError::act_not_found("Account not found."));
    }
    let peer_filter = params
        .get("peer")
        .map(|v| parse_account(Some(v), "peer"))
        .transpose()?;
    let lim = match params.get("limit") {
        None => 200usize,
        Some(_) => limit(params, 400)?.clamp(1, 400),
    };
    // For small limits, use the serial path so we stop immediately on the first `lim` matches
    // without over-reading 200 candidates.
    if lim < 32 {
        return unwrap_no_miss(account_lines_read(
            &SnapshotView(header, snap, validated),
            params,
        ));
    }
    let root_key = Keylet::owner_dir(&account).key;
    let (mut cur_page_idx, mut resume_obj) = match parse_dir_page_marker(params)? {
        Some((obj_key, page_idx)) => (page_idx, Some(obj_key)),
        None => (0u64, None),
    };
    let max_scan = lim.clamp(200, 400);
    let pool = crate::niche_rpc::gateway_scan_pool()?;

    // Phase 1: Collect up to `max_scan` candidate keys from owner-directory pages using
    // speculative 16-page parallel Loc-sorted prefetch + zero-alloc DirectoryNode scanning.
    // Strictly follows `INDEX_NEXT` so sparse/fragmented directories remain 100% exact.
    const DIR_PREFETCH_BATCH: u64 = 16;
    let mut visited = HashSet::new();
    let mut candidates: Vec<(usize, Hash256, u64)> = Vec::with_capacity(max_scan);
    let mut overflow_cursor: Option<(Hash256, u64)> = None;
    let mut first_page = true;
    type PrefetchedDirMap = HashMap<u64, Result<Option<Arc<[u8]>>, RpcError>>;
    let mut prefetched: PrefetchedDirMap = HashMap::new();

    for _ in 0..256 {
        let dir_key = if cur_page_idx == 0 {
            root_key
        } else {
            Keylet::page(root_key, cur_page_idx).key
        };
        if !visited.insert(dir_key) {
            break;
        }
        let raw_dir = if let Some(hit) = prefetched.remove(&cur_page_idx) {
            match hit? {
                Some(raw) => raw,
                None => {
                    if first_page && resume_obj.is_some() {
                        return Err(RpcError::invalid_params("Invalid marker."));
                    }
                    break;
                }
            }
        } else {
            prefetched.clear();
            // Validate an explicit marker's first page before issuing speculative parallel reads
            // so forged/nonexistent markers cannot amplify disk I/O (L-1).
            let batch_limit = if first_page && resume_obj.is_some() {
                1u64
            } else {
                DIR_PREFETCH_BATCH
            };
            let mut batch: Vec<(u64, Hash256, u64)> = Vec::with_capacity(batch_limit as usize);
            for offset in 0..batch_limit {
                let Some(p) = cur_page_idx.checked_add(offset) else {
                    break;
                };
                let dk = if p == 0 {
                    root_key
                } else {
                    Keylet::page(root_key, p).key
                };
                if offset > 0 && visited.contains(&dk) {
                    continue;
                }
                if let Some(loc) = snap.find_loc(&dk.0) {
                    batch.push((p, dk, loc));
                } else if offset == 0 {
                    break;
                }
            }
            if batch.is_empty() {
                if first_page && resume_obj.is_some() {
                    return Err(RpcError::invalid_params("Invalid marker."));
                }
                break;
            }
            batch.sort_unstable_by_key(|&(_, _, loc)| loc);
            type PrefetchedPage = (u64, Result<Option<Arc<[u8]>>, RpcError>);
            let fetched: Vec<PrefetchedPage> = pool.install(|| {
                batch
                    .par_iter()
                    .map(|&(p, dk, loc)| (p, snap.get_arc_by_loc(&dk.0, loc).map_err(syntax)))
                    .collect()
            });
            for (p, res) in fetched {
                prefetched.insert(p, res);
            }
            match prefetched.remove(&cur_page_idx) {
                Some(Ok(Some(raw))) => raw,
                Some(Ok(None)) | None => {
                    if first_page && resume_obj.is_some() {
                        return Err(RpcError::invalid_params("Invalid marker."));
                    }
                    break;
                }
                Some(Err(e)) => return Err(e),
            }
        };

        let next_page: Option<u64>;
        if let Some((next_opt, indexes_raw)) = crate::niche_rpc::fast_parse_directory_node(&raw_dir)
        {
            first_page = false;
            let chunks = indexes_raw.as_chunks::<32>().0;
            let start_idx = match resume_obj.take() {
                Some(target) => chunks
                    .iter()
                    .position(|k| *k == target.0)
                    .ok_or_else(|| RpcError::invalid_params("Invalid marker."))?,
                None => 0,
            };
            let mut hit_cap = false;
            for &key_bytes in &chunks[start_idx..] {
                let key = Hash256::from_bytes(key_bytes);
                if candidates.len() >= max_scan {
                    overflow_cursor = Some((key, cur_page_idx));
                    hit_cap = true;
                    break;
                }
                let idx = candidates.len();
                candidates.push((idx, key, cur_page_idx));
            }
            if hit_cap {
                break;
            }
            next_page = next_opt;
        } else {
            let dir = deserialize(&raw_dir).map_err(syntax)?;
            if dir.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::DirectoryNode.as_u16())
            {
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
                let mut hit_cap = false;
                for &key in &indexes[start_idx..] {
                    if candidates.len() >= max_scan {
                        overflow_cursor = Some((key, cur_page_idx));
                        hit_cap = true;
                        break;
                    }
                    let idx = candidates.len();
                    candidates.push((idx, key, cur_page_idx));
                }
                if hit_cap {
                    break;
                }
            } else if resume_obj.is_some() {
                return Err(RpcError::invalid_params("Invalid marker."));
            }
            next_page = dir.get_u64(&sf::INDEX_NEXT);
        }

        match next_page {
            Some(next) if next != 0 => {
                if candidates.len() >= max_scan {
                    let mut peeked_from_prefetch = false;
                    let next_dir_key = Keylet::page(root_key, next).key;
                    if !visited.contains(&next_dir_key) {
                        if let Some(Ok(Some(next_raw))) = prefetched.remove(&next) {
                            if let Some((_, next_indexes)) =
                                crate::niche_rpc::fast_parse_directory_node(&next_raw)
                            {
                                if let Some(&first_bytes) = next_indexes.as_chunks::<32>().0.first()
                                {
                                    overflow_cursor =
                                        Some((Hash256::from_bytes(first_bytes), next));
                                    peeked_from_prefetch = true;
                                }
                            }
                        }
                    }
                    if !peeked_from_prefetch {
                        let view = SnapshotView(header, snap, validated);
                        if let Some(cur) = unwrap_no_miss(peek_next_dir_entry(
                            &view,
                            root_key,
                            next,
                            &mut visited,
                        ))? {
                            overflow_cursor = Some((cur.obj_key, cur.page_idx));
                        }
                    }
                    break;
                }
                cur_page_idx = next;
            }
            _ => break,
        }
    }

    // Phase 2: Resolve Locs in RAM, sort by physical disk offset, and issue coalesced
    // 256 KiB sequential `pread` windows in parallel with zero-alloc RippleState parsing.
    let mut located: Vec<(usize, [u8; 32], u64)> = Vec::with_capacity(candidates.len());
    for &(orig_idx, key, _) in &candidates {
        if let Some(loc) = snap.find_loc(&key.0) {
            located.push((orig_idx, key.0, loc));
        }
    }
    located.sort_unstable_by_key(|&(_, _, loc)| loc);

    let chunk_results: Result<Vec<Vec<(usize, Value)>>, RpcError> = pool.install(|| {
        located
            .par_chunks(8)
            .map(|chunk| {
                let mut local = Vec::with_capacity(chunk.len());
                let mut decode_err: Option<RpcError> = None;
                snap.visit_sorted_locs(chunk, |orig_idx, _key_bytes, raw| {
                    if decode_err.is_some() {
                        return Ok(());
                    }
                    let formatted = match fast_format_ripple_state(raw, account, peer_filter) {
                        Some(opt) => opt,
                        None => match deserialize(raw) {
                            Ok(sle) => format_ripple_state(&sle, account, peer_filter),
                            Err(e) => {
                                decode_err = Some(syntax(e));
                                return Ok(());
                            }
                        },
                    };
                    if let Some(val) = formatted {
                        local.push((orig_idx, val));
                    }
                    Ok(())
                })
                .map_err(syntax)?;
                if let Some(err) = decode_err {
                    return Err(err);
                }
                Ok(local)
            })
            .collect()
    });
    let mut formatted_by_idx: Vec<Option<Value>> = vec![None; candidates.len()];
    for chunk in chunk_results? {
        for (orig_idx, val) in chunk {
            formatted_by_idx[orig_idx] = Some(val);
        }
    }

    let mut lines = Vec::with_capacity(lim.min(candidates.len()));
    let mut next_marker: Option<(Hash256, u64)> = None;
    for (idx, opt_val) in formatted_by_idx.into_iter().enumerate() {
        if lines.len() >= lim {
            let (_, key, pg) = candidates[idx];
            next_marker = Some((key, pg));
            break;
        }
        if let Some(entry) = opt_val {
            lines.push(entry);
        }
    }
    if next_marker.is_none() {
        next_marker = overflow_cursor;
    }

    let mut res = json!({
        "status": "success",
        "account": account.to_base58(),
        "lines": lines,
        "ledger_hash": header.hash256().to_string(),
        "ledger_index": header.ledger_seq,
        "limit": lim,
        "validated": validated,
    });
    if let Some((obj_key, pg)) = next_marker {
        res["marker"] = json!(format!("{},{}", hex::encode_upper(obj_key.as_bytes()), pg));
    }
    Ok(res)
}

/// Lock-free `book_offers` served directly from an immutable Bonneville [`StateSnapshot`].
pub(crate) fn book_offers_from_snapshot(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    unwrap_no_miss(book_offers_read(
        &SnapshotView(header, snap, validated),
        params,
    ))
}

/// Pure-RAM cache-only `account_info`. Returns `None` on a cold-disk cache miss.
pub(crate) fn try_account_info_cached(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Option<Result<Value, RpcError>> {
    into_cached(account_info_read(
        &CachedSnapshotView(header, snap, validated),
        params,
    ))
}

/// Pure-RAM cache-only `ledger_data`. Returns `None` on a cold-disk cache miss.
pub(crate) fn try_ledger_data_cached(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Option<Result<Value, RpcError>> {
    into_cached(ledger_data_read(
        &CachedSnapshotView(header, snap, validated),
        params,
    ))
}

/// Pure-RAM cache-only `ledger_entry`. Returns `None` on a cold-disk cache miss.
pub(crate) fn try_ledger_entry_cached(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Option<Result<Value, RpcError>> {
    into_cached(ledger_entry_read(
        &CachedSnapshotView(header, snap, validated),
        params,
    ))
}

/// Pure-RAM cache-only `book_offers`. Returns `None` on a cold-disk cache miss.
pub(crate) fn try_book_offers_cached(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Option<Result<Value, RpcError>> {
    into_cached(book_offers_read(
        &CachedSnapshotView(header, snap, validated),
        params,
    ))
}

// ---------------------------------------------------------------------------
// Zero-DOM pure-RAM fast paths + AccountJsonCache
// ---------------------------------------------------------------------------

const JSON_CACHE_SHARDS: usize = 64;
const JSON_CACHE_SHARD_CAP: usize = 256;

struct JsonCacheShard {
    map: HashMap<u64, Arc<str>>,
    ring: Vec<u64>,
    cursor: usize,
}

impl JsonCacheShard {
    fn new() -> Self {
        Self {
            map: HashMap::new(),
            ring: Vec::new(),
            cursor: 0,
        }
    }

    fn insert(&mut self, loc: u64, val: Arc<str>) {
        if self.map.contains_key(&loc) {
            return;
        }
        if self.ring.len() < JSON_CACHE_SHARD_CAP {
            self.ring.push(loc);
            self.map.insert(loc, val);
        } else {
            let victim = self.ring[self.cursor];
            self.map.remove(&victim);
            self.ring[self.cursor] = loc;
            self.cursor = (self.cursor + 1) % JSON_CACHE_SHARD_CAP;
            self.map.insert(loc, val);
        }
    }
}

/// 64-shard cache of pre-serialized `"account_data":{...},"account_flags":{...}` JSON
/// fragments keyed by immutable Bonneville record `Loc(u64)`.
pub(crate) struct AccountJsonCache {
    shards: [RwLock<JsonCacheShard>; JSON_CACHE_SHARDS],
}

impl std::fmt::Debug for AccountJsonCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AccountJsonCache").finish_non_exhaustive()
    }
}

impl Default for AccountJsonCache {
    fn default() -> Self {
        Self {
            shards: std::array::from_fn(|_| RwLock::new(JsonCacheShard::new())),
        }
    }
}

impl AccountJsonCache {
    #[inline]
    fn shard_idx(loc: u64) -> usize {
        (loc.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 58) as usize
    }

    #[inline]
    pub(crate) fn get(&self, loc: u64) -> Option<Arc<str>> {
        self.shards[Self::shard_idx(loc)]
            .read()
            .ok()?
            .map
            .get(&loc)
            .cloned()
    }

    pub(crate) fn put(&self, loc: u64, val: Arc<str>) {
        if let Ok(mut shard) = self.shards[Self::shard_idx(loc)].write() {
            shard.insert(loc, val);
        }
    }
}

fn push_hex_upper(out: &mut Vec<u8>, bytes: &[u8]) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    out.reserve(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize]);
        out.push(HEX[(b & 0x0F) as usize]);
    }
}

/// Zero-DOM `account_info` writing the full `{"result":{...}}` JSON envelope directly into `out`.
/// Returns `None` on a Bonneville `RecordCache` miss so the caller falls back to `spawn_blocking`.
pub(crate) fn try_account_info_raw_cached(
    header_meta_json: &str,
    snap: &StateSnapshot,
    json_cache: &AccountJsonCache,
    params: &Value,
    out: &mut Vec<u8>,
) -> Option<Result<(), RpcError>> {
    // Fall back to full account_info_read when signer_lists is present.
    if params.get("signer_lists").is_some() {
        return None;
    }
    let keylet = match parse_account_info_key(params) {
        Ok(k) => k,
        Err(e) => return Some(Err(e)),
    };
    let (loc, raw) = match snap.get_cached_with_loc(&keylet.key.0)? {
        Ok(Some(pair)) => pair,
        Ok(None) => return Some(Err(RpcError::act_not_found("Account not found."))),
        Err(e) => return Some(Err(syntax(e))),
    };

    let fragment = if let Some(cached) = json_cache.get(loc) {
        cached
    } else {
        let sle = match deserialize(&raw) {
            Ok(s) => s,
            Err(e) => return Some(Err(syntax(e))),
        };
        let (acct_data, account_flags) = match format_account_info(&sle, &keylet.key) {
            Ok(v) => v,
            Err(e) => return Some(Err(e)),
        };
        let acct_json = match serde_json::to_string(&acct_data) {
            Ok(s) => s,
            Err(e) => return Some(Err(syntax(e))),
        };
        let flags_json = match serde_json::to_string(&account_flags) {
            Ok(s) => s,
            Err(e) => return Some(Err(syntax(e))),
        };
        let combined: Arc<str> = Arc::from(format!(
            "\"account_data\":{acct_json},\"account_flags\":{flags_json}"
        ));
        json_cache.put(loc, Arc::clone(&combined));
        combined
    };

    out.clear();
    out.extend_from_slice(b"{\"result\":{");
    out.extend_from_slice(fragment.as_bytes());
    out.extend_from_slice(header_meta_json.as_bytes());
    out.extend_from_slice(b"}}");
    Some(Ok(()))
}

/// Zero-DOM `ledger_data` (`binary: true`) writing directly into `out`.
pub(crate) fn try_ledger_data_raw_cached(
    header_raw_hex: &str,
    header_meta_json: &str,
    snap: &StateSnapshot,
    params: &Value,
    out: &mut Vec<u8>,
) -> Option<Result<(), RpcError>> {
    let (binary, lim, marker) = match parse_ledger_data_params(params) {
        Ok(v) => v,
        Err(e) => return Some(Err(e)),
    };
    if !binary {
        return None;
    }
    let (items, has_more) =
        match snap.iter_leaves_after_cached(marker.as_ref().map(|m| &m.0), lim)? {
            Ok(res) => res,
            Err(e) => return Some(Err(syntax(e))),
        };

    out.clear();
    out.extend_from_slice(b"{\"result\":{\"state\":[");
    let mut last_key: Option<[u8; 32]> = None;
    for (i, (key, raw)) in items.iter().enumerate() {
        if i > 0 {
            out.push(b',');
        }
        out.extend_from_slice(b"{\"data\":\"");
        push_hex_upper(out, raw);
        out.extend_from_slice(b"\",\"index\":\"");
        push_hex_upper(out, key);
        out.extend_from_slice(b"\"}");
        last_key = Some(*key);
    }
    out.push(b']');
    if marker.is_none() {
        out.extend_from_slice(b",\"ledger\":{\"ledger_data\":\"");
        out.extend_from_slice(header_raw_hex.as_bytes());
        out.extend_from_slice(b"\"}");
    }
    if has_more {
        if let Some(k) = last_key {
            out.extend_from_slice(b",\"marker\":\"");
            push_hex_upper(out, &k);
            out.push(b'"');
        }
    }
    out.extend_from_slice(header_meta_json.as_bytes());
    out.extend_from_slice(b"}}");
    Some(Ok(()))
}

/// Zero-DOM `book_offers` fast path for empty books (verified purely in RAM).
pub(crate) fn try_book_offers_raw_cached(
    header_meta_json: &str,
    snap: &StateSnapshot,
    params: &Value,
    out: &mut Vec<u8>,
) -> Option<Result<(), RpcError>> {
    let (book_base, book_end, _, _, _, _lim) = match parse_book_offers_params(params) {
        Ok(v) => v,
        Err(e) => return Some(Err(e)),
    };
    let has_entry = match snap.get_cached(&book_base.key.0)? {
        Ok(Some(_)) => true,
        Ok(None) => match snap.succ_cached(&book_base.key.0, Some(&book_end.key.0))? {
            Ok(Some(k)) => k < book_end.key.0,
            Ok(None) => false,
            Err(e) => return Some(Err(syntax(e))),
        },
        Err(e) => return Some(Err(syntax(e))),
    };
    if has_entry {
        return None;
    }
    out.clear();
    out.extend_from_slice(b"{\"result\":{\"offers\":[]");
    out.extend_from_slice(header_meta_json.as_bytes());
    out.extend_from_slice(b"}}");
    Some(Ok(()))
}

// ---------------------------------------------------------------------------
// Transaction history: account_tx, tx_lookup, ledger(transactions: true)
// ---------------------------------------------------------------------------

/// Matches TxMeta::getAffectedAccounts for both the cache and the query filter.
fn affected_accounts(meta: &STObject) -> impl Iterator<Item = AccountId> + '_ {
    meta.get_array(&sf::AFFECTED_NODES)
        .into_iter()
        .flat_map(|arr| arr.iter())
        .filter_map(|(kind, node)| {
            let field = if *kind == sf::CREATED_NODE {
                sf::NEW_FIELDS
            } else {
                sf::FINAL_FIELDS
            };
            node.get_object(&field)
        })
        .flat_map(|fields| fields.iter())
        .filter_map(|(field, value)| {
            let mpt_issuer = |id: &[u8; 24]| {
                let mut raw = [0; 20];
                raw.copy_from_slice(&id[4..]);
                AccountId(raw)
            };
            let account = match value {
                STValue::Account(Some(id)) => return Some(*id),
                STValue::Amount(amount)
                    if [
                        sf::LOW_LIMIT,
                        sf::HIGH_LIMIT,
                        sf::TAKER_PAYS,
                        sf::TAKER_GETS,
                    ]
                    .contains(field) =>
                {
                    match amount {
                        STAmount::Iou { issuer, .. } => *issuer,
                        STAmount::Mpt { mpt_id, .. } => mpt_issuer(mpt_id),
                        STAmount::Xrp { .. } => return None,
                    }
                }
                STValue::Hash192(id) if *field == sf::MPTOKEN_ISSUANCE_ID => {
                    mpt_issuer(id.as_bytes())
                }
                _ => return None,
            };
            (!account.is_zero()).then_some(account)
        })
}

struct AccountTxParams<'a> {
    api_version: u32,
    address: &'a str,
    account: AccountId,
    binary: bool,
    forward: bool,
    lim: usize,
    start: u32,
    end: u32,
    marker: Option<(u32, u32)>,
}

fn parse_account_tx_params(
    bounds: (u32, u32),
    params: &Value,
) -> Result<AccountTxParams<'_>, RpcError> {
    let address = params
        .get("account")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::act_malformed("Missing account"))?;
    let account = AccountId::from_base58(address)
        .map_err(|_| RpcError::act_malformed("Malformed account"))?;
    let binary = flag(params, "binary")?;
    let forward = flag(params, "forward")?;
    // rippled defaults to 200. Preserve explicit small pages for local callers.
    let lim = match params.get("limit") {
        None | Some(Value::Null) => 200,
        Some(_) => limit(params, if binary { 400 } else { 200 })?,
    };
    let (oldest, latest) = bounds;
    if oldest == 0 {
        return Err(RpcError::lgr_not_found("No validated ledger history"));
    }
    let bound = |name, fallback| -> Result<u32, RpcError> {
        match params.get(name).map(Value::as_i64) {
            None | Some(Some(-1)) => Ok(fallback),
            Some(Some(n)) if n > 0 && n <= i64::from(u32::MAX) => Ok(n as u32),
            _ => Err(RpcError::invalid_params("invalid ledger range")),
        }
    };
    let end = bound("ledger_index_max", latest)?;
    let start = bound("ledger_index_min", oldest.max(end.saturating_sub(1023)))?;
    if start > end || end - start >= 1024 {
        return Err(RpcError::invalid_params(
            "account_tx requires a range of at most 1024 ledgers",
        ));
    }
    let marker = if let Some(m) = params.get("marker") {
        let seq = m
            .get("ledger")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .filter(|n| (start..=end).contains(n));
        let index = m
            .get("seq")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok());
        Some(
            seq.zip(index)
                .ok_or_else(|| RpcError::invalid_params("invalid account_tx marker"))?,
        )
    } else {
        None
    };
    Ok(AccountTxParams {
        api_version: parse_api_version(params)?,
        address,
        account,
        binary,
        forward,
        lim,
        start,
        end,
        marker,
    })
}

type AccountTxVisitor<'a> =
    dyn FnMut(&LedgerHeader, &SHAMap, Option<&mut HashSet<AccountId>>) -> Result<(), RpcError> + 'a;

fn account_tx_scan<FLoad>(
    network_id: u32,
    p: &AccountTxParams<'_>,
    mut load_tx_map: FLoad,
) -> Result<Value, RpcError>
where
    FLoad: FnMut(u32, &mut AccountTxVisitor<'_>) -> Result<(), RpcError>,
{
    let mut result = json!({"status": "success", "account": p.address, "ledger_index_min": p.start,
        "ledger_index_max": p.end, "validated": true, "limit": p.lim});
    let mut txs = Vec::new();
    let mut seeking_marker = p.marker.is_some();
    let mut hit_limit = false;
    for step in 0..=p.end - p.start {
        if hit_limit {
            break;
        }
        let seq = if p.forward {
            p.start + step
        } else {
            p.end - step
        };
        if p.marker
            .is_some_and(|(s, _)| if p.forward { seq < s } else { seq > s })
        {
            continue;
        }
        load_tx_map(seq, &mut |header, tx_map, mut index_accounts| {
            let mut matches = Vec::new();
            for (key, mut bytes) in tx_map.iter() {
                let tx = read_vl(&mut bytes).map_err(syntax)?;
                let raw = read_vl(&mut bytes).map_err(syntax)?;
                let meta = deserialize(raw).map_err(syntax)?;
                let index = meta
                    .get_u32(&sf::TRANSACTION_INDEX)
                    .ok_or_else(|| syntax("missing transaction index"))?;
                let touches = if let Some(set) = index_accounts.as_deref_mut() {
                    let mut found = false;
                    for account in affected_accounts(&meta) {
                        set.insert(account);
                        found |= account == p.account;
                    }
                    found
                } else {
                    affected_accounts(&meta).any(|account| account == p.account)
                };
                if !touches {
                    continue;
                }
                matches.push((index, key, tx, raw, meta));
            }
            matches.sort_unstable_by_key(|item| if p.forward { item.0 } else { !item.0 });
            for (index, key, tx, raw, meta) in matches {
                // rippled accountTxPage uses the first unreturned row as the marker.
                if seeking_marker {
                    if p.marker != Some((seq, index)) {
                        continue;
                    }
                    seeking_marker = false;
                }
                if txs.len() == p.lim {
                    result["marker"] = json!({"ledger": seq, "seq": index});
                    hit_limit = true;
                    break;
                }
                let v2 = p.api_version >= 2;
                let mut entry = json!({"validated": true});
                if p.binary {
                    entry["ledger_index"] = seq.into();
                    entry["tx_blob"] = hex::encode_upper(tx).into();
                    entry[if v2 { "meta_blob" } else { "meta" }] = hex::encode_upper(raw).into();
                } else {
                    let tx_obj = deserialize(tx).map_err(syntax)?;
                    let mut tx_json = stobject_to_json(&tx_obj).map_err(syntax)?;
                    let mut meta_json = stobject_to_json(&meta).map_err(syntax)?;
                    inject_delivered_amount(
                        &tx_obj,
                        &meta,
                        &mut tx_json,
                        &mut meta_json,
                        header.ledger_seq,
                        header.close_time,
                    );
                    if let Some(fields) = tx_json.as_object_mut() {
                        fields.remove("delivered_amount");
                    }
                    tx_json["ledger_index"] = seq.into();
                    tx_json["date"] = header.close_time.into();
                    let net = tx_obj.get_u32(&sf::NETWORK_ID).unwrap_or(network_id);
                    if let Some(ctid) = format_ctid(seq, index, net) {
                        tx_json["ctid"] = ctid.into();
                    }
                    let hash = hex::encode_upper(key);
                    if v2 {
                        apply_v2_payment_deliver_max(&mut tx_json);
                        entry["hash"] = hash.into();
                        entry["ledger_index"] = seq.into();
                        entry["ledger_hash"] = hex::encode_upper(header.hash).into();
                        entry["close_time_iso"] = ripple_epoch_to_iso(header.close_time).into();
                        entry["tx_json"] = tx_json;
                    } else {
                        if tx_json["TransactionType"] == "Payment"
                            && tx_json.get("Amount").is_some()
                        {
                            tx_json["DeliverMax"] = tx_json["Amount"].clone();
                        }
                        tx_json["hash"] = hash.into();
                        tx_json["inLedger"] = seq.into();
                        entry["tx"] = tx_json;
                    }
                    entry["meta"] = meta_json;
                }
                txs.push(entry);
            }
            Ok(())
        })?;
    }
    result["transactions"] = Value::Array(txs);
    Ok(result)
}

pub(crate) fn account_tx(manager: &mut LedgerManager, params: &Value) -> Result<Value, RpcError> {
    let p = parse_account_tx_params(manager.validated_seq_bounds(), params)?;
    if (p.start..=p.end).any(|seq| !manager.is_seq_validated(seq)) {
        return Err(RpcError::lgr_not_found(
            "requested validated history is not complete locally",
        ));
    }
    account_tx_scan(manager.network_id().unwrap_or(0), &p, |seq, visit| {
        let (header, tx_map) = manager
            .get_header_and_tx_map_by_seq(seq)
            .map_err(syntax)?
            .ok_or_else(|| RpcError::lgr_not_found("validated ledger is not available"))?;
        visit(&header, &tx_map, None)
    })
}

/// Off-loop `account_tx` served directly from `TxLedgerStore` (`&dyn NodeStore`) and
/// [`RecentTxCache`] without touching the consensus loop or hydrating `state_map`.
pub(crate) fn account_tx_from_store(
    network_id: u32,
    store: &dyn NodeStore,
    cache: &RecentTxCache,
    recent_validated: &[(u32, Hash256)],
    params: &Value,
) -> Result<Value, RpcError> {
    let seq_to_hash: HashMap<u32, Hash256> = recent_validated.iter().copied().collect();
    let bounds = recent_validated
        .iter()
        .fold((0u32, 0u32), |(min, max), &(seq, _)| {
            if min == 0 {
                (seq, seq)
            } else {
                (min.min(seq), max.max(seq))
            }
        });
    let p = parse_account_tx_params(bounds, params)?;
    if (p.start..=p.end).any(|seq| !seq_to_hash.contains_key(&seq)) {
        return Err(RpcError::lgr_not_found(
            "requested validated history is not complete locally",
        ));
    }
    account_tx_scan(network_id, &p, |seq, visit| {
        let ledger_hash = *seq_to_hash
            .get(&seq)
            .ok_or_else(|| RpcError::lgr_not_found("validated ledger is not available"))?;
        // O(1) in-RAM skip for any ledger in the 1,024-ledger inverted account index that
        // did not affect `p.account` (0 disk reads, 0 SHAMap / tx deserializations).
        let mut accounts = match cache.ledger_may_touch_account(&ledger_hash, &p.account) {
            Some(false) => return Ok(()),
            Some(true) => None,
            None => Some(HashSet::new()),
        };
        // Build the index while filtering, and publish only after a complete scan.
        if let Some(entry) = cache.get_ledger(&ledger_hash) {
            visit(&entry.header, &entry.tx_map, accounts.as_mut())?;
        } else {
            let (header, tx_map) = load_ledger_header_and_tx_map(store, &ledger_hash.0)
                .map_err(syntax)?
                .ok_or_else(|| RpcError::lgr_not_found("validated ledger is not available"))?;
            visit(&header, &tx_map, accounts.as_mut())?;
            if p.end.saturating_sub(seq) < RECENT_TX_CACHE_CAP as u32 {
                cache.insert(ledger_hash, header, tx_map);
            }
        }
        if let Some(set) = accounts {
            cache.insert_account_index(ledger_hash, set.into_iter().collect());
        }
        Ok(())
    })
}

/// Clio-compatible `nft_history` — scans locally validated ledgers for transactions referencing
/// `nft_id` (in transaction fields or metadata `AffectedNodes`), supporting `limit`, `forward`,
/// `binary`, `ledger_index_min`, `ledger_index_max`, and `api_version` (1 or 2).
pub(crate) fn nft_history_from_store(
    store: &dyn NodeStore,
    cache: &RecentTxCache,
    recent_validated: &[(u32, Hash256)],
    params: &Value,
) -> Result<Value, RpcError> {
    let nft_hex = params
        .get("nft_id")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("Missing field 'nft_id'."))?;
    let nft_bytes = hex::decode(nft_hex)
        .map_err(|_| RpcError::invalid_params("Invalid 'nft_id' (expected 64 hex chars)."))?;
    let nft_id = Hash256::from_slice(&nft_bytes)
        .map_err(|_| RpcError::invalid_params("Invalid 'nft_id' (expected 64 hex chars)."))?;
    let api_version = parse_api_version(params)?;
    let binary = params
        .get("binary")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let forward = params
        .get("forward")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let limit = params
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(200)
        .clamp(1, 400) as usize;

    let seq_to_hash: HashMap<u32, Hash256> = recent_validated.iter().copied().collect();
    let (oldest, latest) = recent_validated
        .iter()
        .fold((0u32, 0u32), |(min, max), &(seq, _)| {
            if min == 0 {
                (seq, seq)
            } else {
                (min.min(seq), max.max(seq))
            }
        });

    if oldest == 0 || latest == 0 {
        return Ok(json!({
            "status": "success",
            "nft_id": nft_id.to_string(),
            "ledger_index_min": 0,
            "ledger_index_max": 0,
            "limit": limit,
            "transactions": [],
            "validated": true,
        }));
    }

    let bound = |field: &str, default_val: u32| -> Result<u32, RpcError> {
        match params.get(field) {
            None | Some(Value::Null) => Ok(default_val),
            Some(v) => {
                let n = v
                    .as_i64()
                    .ok_or_else(|| RpcError::invalid_params(format!("invalid `{field}`")))?;
                if n < 0 {
                    Ok(default_val)
                } else {
                    u32::try_from(n)
                        .map_err(|_| RpcError::invalid_params(format!("invalid `{field}`")))
                }
            }
        }
    };
    let end = bound("ledger_index_max", latest)?.min(latest);
    let start = bound("ledger_index_min", oldest.max(end.saturating_sub(1023)))?.max(oldest);
    if start > end {
        return Ok(json!({
            "status": "success",
            "nft_id": nft_id.to_string(),
            "ledger_index_min": start,
            "ledger_index_max": end,
            "limit": limit,
            "transactions": [],
            "validated": true,
        }));
    }

    let needle = nft_id.as_bytes();
    let mut txs = Vec::new();
    let mut matching_seqs: Vec<u32> = seq_to_hash
        .keys()
        .copied()
        .filter(|&seq| seq >= start && seq <= end)
        .collect();
    matching_seqs.sort_unstable();
    if !forward {
        matching_seqs.reverse();
    }
    for seq in matching_seqs {
        if txs.len() >= limit {
            break;
        }
        let Some(&ledger_hash) = seq_to_hash.get(&seq) else {
            continue;
        };
        let cached = cache.get_ledger(&ledger_hash);
        let loaded;
        let (header, tx_map) = if let Some(entry) = &cached {
            (&entry.header, &entry.tx_map)
        } else {
            let Some(data) =
                load_ledger_header_and_tx_map(store, &ledger_hash.0).map_err(syntax)?
            else {
                continue;
            };
            loaded = data;
            (&loaded.0, &loaded.1)
        };

        // Borrow the wire slices until this ledger has been emitted. Only JSON
        // responses need to retain the decoded metadata after reading its index.
        let mut matching = Vec::new();
        for (tx_key, payload) in tx_map.iter() {
            if !payload.windows(32).any(|w| w == needle) {
                continue;
            }
            let mut cursor = payload;
            let Ok(tx_bytes) = read_vl(&mut cursor) else {
                continue;
            };
            let Ok(meta_bytes) = read_vl(&mut cursor) else {
                continue;
            };
            let meta = deserialize(meta_bytes).ok();
            let idx = meta
                .as_ref()
                .and_then(|m| m.get_u32(&sf::TRANSACTION_INDEX))
                .unwrap_or(0);
            matching.push((
                idx,
                Hash256(*tx_key),
                tx_bytes,
                meta_bytes,
                if binary { None } else { meta },
            ));
        }
        matching.sort_by_key(|row| if forward { row.0 } else { !row.0 });

        for (_, tx_hash, tx_bytes, meta_bytes, meta) in matching {
            if txs.len() >= limit {
                break;
            }
            let entry = if binary {
                if api_version >= 2 {
                    json!({
                        "tx_blob": hex::encode_upper(tx_bytes),
                        "meta_blob": hex::encode_upper(meta_bytes),
                        "hash": tx_hash.to_string(),
                        "ledger_index": seq,
                        "ledger_hash": hex::encode_upper(header.hash),
                        "close_time_iso": ripple_epoch_to_iso(header.close_time),
                        "validated": true,
                    })
                } else {
                    json!({
                        "tx_blob": hex::encode_upper(tx_bytes),
                        "meta": hex::encode_upper(meta_bytes),
                        "validated": true,
                    })
                }
            } else {
                let Ok(tx_obj) = deserialize(tx_bytes) else {
                    continue;
                };
                let Some(meta_obj) = meta else {
                    continue;
                };
                let Ok(mut tx_json) = stobject_to_json(&tx_obj) else {
                    continue;
                };
                let Ok(mut meta_json) = stobject_to_json(&meta_obj) else {
                    continue;
                };
                inject_delivered_amount(
                    &tx_obj,
                    &meta_obj,
                    &mut tx_json,
                    &mut meta_json,
                    seq,
                    header.close_time,
                );
                if api_version >= 2 {
                    apply_v2_payment_deliver_max(&mut tx_json);
                    if let Some(m) = tx_json.as_object_mut() {
                        m.insert("date".to_owned(), json!(header.close_time));
                        m.insert("ledger_index".to_owned(), json!(seq));
                    }
                    json!({
                        "tx_json": tx_json,
                        "meta": meta_json,
                        "hash": tx_hash.to_string(),
                        "ledger_index": seq,
                        "ledger_hash": hex::encode_upper(header.hash),
                        "close_time_iso": ripple_epoch_to_iso(header.close_time),
                        "validated": true,
                    })
                } else {
                    if let Some(m) = tx_json.as_object_mut() {
                        m.insert("date".to_owned(), json!(header.close_time));
                        m.insert("hash".to_owned(), Value::String(tx_hash.to_string()));
                        m.insert("inLedger".to_owned(), json!(seq));
                        m.insert("ledger_index".to_owned(), json!(seq));
                    }
                    json!({
                        "tx": tx_json,
                        "meta": meta_json,
                        "validated": true,
                    })
                }
            };
            txs.push(entry);
        }
    }

    Ok(json!({
        "status": "success",
        "nft_id": nft_id.to_string(),
        "ledger_index_min": start,
        "ledger_index_max": end,
        "limit": limit,
        "transactions": txs,
        "validated": true,
    }))
}

/// `tfPartialPayment` transaction flag (`0x0002_0000`).
const TF_PARTIAL_PAYMENT: u32 = 0x0002_0000;
/// `rippled` `DeliveredAmount.cpp` ledger sequence cutoff (`4_594_095`).
const DELIVERED_AMOUNT_LEDGER_SEQ_CUTOFF: u32 = 4_594_095;
/// `rippled` `DeliveredAmount.cpp` close time cutoff (`446_000_000` Ripple epoch seconds).
const DELIVERED_AMOUNT_CLOSE_TIME_CUTOFF: u32 = 446_000_000;

/// Synthesizes `delivered_amount` on `meta_json` and `tx_json` following `rippled`'s
/// `DeliveredAmount.cpp` (`insertDeliveredAmount`) rules:
/// 1. Only populated when `TransactionResult == tesSUCCESS` (`0`) and
///    `TransactionType` is `Payment`, `CheckCash`, or `AccountDelete`.
/// 2. If `meta.DeliveredAmount` is present, return it.
/// 3. Else if `tx.Amount` (or `DeliverMax`) is present and
///    `(ledger_seq >= 4_594_095 || close_time > 446_000_000 || (flags & TF_PARTIAL_PAYMENT) == 0)`,
///    return `tx.Amount`.
/// 4. Else return `"unavailable"`.
pub(crate) fn inject_delivered_amount(
    tx_obj: &STObject,
    meta_obj: &STObject,
    tx_json: &mut Value,
    meta_json: &mut Value,
    ledger_seq: u32,
    close_time: u32,
) {
    // 1. Require tesSUCCESS (0) and Payment | CheckCash | AccountDelete.
    if meta_obj.get_u8(&sf::TRANSACTION_RESULT) != Some(0) {
        return;
    }
    let tx_type = tx_json.get("TransactionType").and_then(Value::as_str);
    if !matches!(tx_type, Some("Payment" | "CheckCash" | "AccountDelete")) {
        return;
    }

    // 2. If meta.DeliveredAmount is present, return it.
    let delivered = if let Some(da) = meta_json.get("DeliveredAmount").cloned() {
        da
    } else {
        // 3. Else if tx.Amount is present and past cutoff or not partial payment, return tx.Amount.
        let flags = tx_obj.get_u32(&sf::FLAGS).unwrap_or(0);
        let amount = tx_json
            .get("Amount")
            .or_else(|| tx_json.get("DeliverMax"))
            .cloned();
        if let Some(amt) = amount.filter(|_| {
            ledger_seq >= DELIVERED_AMOUNT_LEDGER_SEQ_CUTOFF
                || close_time > DELIVERED_AMOUNT_CLOSE_TIME_CUTOFF
                || (flags & TF_PARTIAL_PAYMENT) == 0
        }) {
            amt
        } else {
            // 4. Otherwise "unavailable".
            Value::String("unavailable".to_owned())
        }
    };

    if let Some(m) = meta_json.as_object_mut() {
        m.insert("delivered_amount".to_owned(), delivered.clone());
    }
    if let Some(t) = tx_json.as_object_mut() {
        t.insert("delivered_amount".to_owned(), delivered);
    }
}

/// Parses optional `api_version` RPC parameter (`1` or `2`; defaults to `1` per `rippled`).
pub(crate) fn parse_api_version(params: &Value) -> Result<u32, RpcError> {
    match params.get("api_version") {
        None | Some(Value::Null) => Ok(1),
        Some(v) => {
            let ver = v
                .as_u64()
                .ok_or_else(|| RpcError::invalid_params("Invalid `api_version` parameter."))?;
            if ver == 1 || ver == 2 {
                Ok(ver as u32)
            } else {
                Err(RpcError::invalid_params(
                    "Unsupported `api_version` (supported: 1, 2).",
                ))
            }
        }
    }
}

/// Converts a Ripple-epoch timestamp (seconds since `2000-01-01T00:00:00Z`) to UTC ISO-8601
/// (`YYYY-MM-DDTHH:MM:SSZ`) for RPC `close_time_iso` and `server_info.time`.
pub(crate) fn ripple_epoch_to_iso(ripple_secs: u32) -> String {
    const RIPPLE_EPOCH_OFFSET: i64 = 946_684_800;
    unix_secs_to_iso(RIPPLE_EPOCH_OFFSET + i64::from(ripple_secs))
}

/// Converts Unix epoch seconds to UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`).
pub(crate) fn unix_secs_to_iso(unix_secs: i64) -> String {
    let days = unix_secs.div_euclid(86_400);
    let secs_of_day = unix_secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z")
}

/// Encodes an XLS-37 Compact Transaction Identifier (`ctid`) as 16 uppercase hex chars.
pub(crate) fn format_ctid(ledger_seq: u32, tx_index: u32, network_id: u32) -> Option<String> {
    if ledger_seq > 0x0FFF_FFFF || tx_index > 0xFFFF || network_id > 0xFFFF {
        return None;
    }
    let val: u64 = 0xC000_0000_0000_0000
        | (u64::from(ledger_seq) << 32)
        | (u64::from(tx_index) << 16)
        | u64::from(network_id);
    Some(format!("{val:016X}"))
}

/// Under RPC API v2, `Payment` transactions expose `DeliverMax` instead of `Amount`.
pub(crate) fn apply_v2_payment_deliver_max(tx_json: &mut Value) {
    if let Some(m) = tx_json.as_object_mut() {
        if m.get("TransactionType").and_then(Value::as_str) == Some("Payment") {
            if let Some(amt) = m.remove("Amount") {
                m.insert("DeliverMax".to_owned(), amt);
            }
        }
    }
}

#[cfg(test)]
fn format_tx_entry(
    header: &LedgerHeader,
    tx_hash: &Hash256,
    bytes: &[u8],
    binary: bool,
) -> Result<Value, RpcError> {
    format_tx_entry_versioned(header, tx_hash, bytes, binary, 1, 0)
}

fn format_tx_entry_versioned(
    header: &LedgerHeader,
    tx_hash: &Hash256,
    mut bytes: &[u8],
    binary: bool,
    api_version: u32,
    network_id: u32,
) -> Result<Value, RpcError> {
    let raw_tx = read_vl(&mut bytes).map_err(syntax)?;
    let raw_meta = read_vl(&mut bytes).map_err(syntax)?;
    let hash_str = hex::encode_upper(tx_hash.as_bytes());
    let ledger_hash_str = hex::encode_upper(header.hash);
    let seq = header.ledger_seq;
    let close_iso = ripple_epoch_to_iso(header.close_time);
    let meta_obj_for_idx = deserialize(raw_meta).ok();
    let tx_idx = meta_obj_for_idx
        .as_ref()
        .and_then(|m| m.get_u32(&sf::TRANSACTION_INDEX));
    let ctid = tx_idx.and_then(|idx| format_ctid(seq, idx, network_id));

    if binary {
        if api_version >= 2 {
            let mut out = json!({
                "status": "success",
                "hash": hash_str,
                "ledger_index": seq,
                "ledger_hash": ledger_hash_str,
                "close_time_iso": close_iso,
                "tx_blob": hex::encode_upper(raw_tx),
                "meta_blob": hex::encode_upper(raw_meta),
                "validated": true,
            });
            if let Some(c) = ctid {
                out["ctid"] = Value::String(c);
            }
            return Ok(out);
        }
        return Ok(json!({
            "status": "success",
            "hash": hash_str,
            "ledger_index": seq,
            "date": header.close_time,
            "tx": hex::encode_upper(raw_tx),
            "meta": hex::encode_upper(raw_meta),
            "validated": true,
        }));
    }
    let tx_obj = deserialize(raw_tx).map_err(syntax)?;
    let meta_obj = match meta_obj_for_idx {
        Some(m) => m,
        None => deserialize(raw_meta).map_err(syntax)?,
    };
    let mut tx_json = stobject_to_json(&tx_obj).map_err(syntax)?;
    let mut meta_json = stobject_to_json(&meta_obj).map_err(syntax)?;
    inject_delivered_amount(
        &tx_obj,
        &meta_obj,
        &mut tx_json,
        &mut meta_json,
        header.ledger_seq,
        header.close_time,
    );
    if api_version >= 2 {
        if let Some(m) = tx_json.as_object_mut() {
            m.remove("delivered_amount");
            m.insert("date".to_owned(), json!(header.close_time));
            m.insert("ledger_index".to_owned(), json!(seq));
        }
        apply_v2_payment_deliver_max(&mut tx_json);
        let mut out = json!({
            "status": "success",
            "hash": hash_str,
            "ledger_index": seq,
            "ledger_hash": ledger_hash_str,
            "close_time_iso": close_iso,
            "tx_json": tx_json,
            "meta": meta_json,
            "validated": true,
        });
        if let Some(c) = ctid {
            out["ctid"] = Value::String(c);
        }
        return Ok(out);
    }
    tx_json["status"] = json!("success");
    tx_json["hash"] = json!(hash_str);
    tx_json["ledger_index"] = json!(seq);
    tx_json["date"] = json!(header.close_time);
    tx_json["meta"] = meta_json;
    tx_json["validated"] = json!(true);
    Ok(tx_json)
}

/// Implements `tx` lookup by transaction hash across local validated ledger snapshots.
pub(crate) fn tx_lookup(manager: &mut LedgerManager, params: &Value) -> Result<Value, RpcError> {
    let api_version = parse_api_version(params)?;
    let (tx_hash, binary) = parse_tx_lookup_params(params)?;
    let (oldest, latest) = manager.validated_seq_bounds();
    if oldest == 0 {
        return Err(RpcError::txn_not_found("Transaction not found."));
    }
    let scan_min = oldest.max(latest.saturating_sub(1023));
    for seq in (scan_min..=latest).rev() {
        let Some((header, tx_map)) = manager.get_header_and_tx_map_by_seq(seq).map_err(syntax)?
        else {
            continue;
        };
        if let Some(bytes) = tx_map.get(&tx_hash.0) {
            return format_tx_entry_versioned(&header, &tx_hash, bytes, binary, api_version, 0);
        }
    }
    Err(RpcError::txn_not_found("Transaction not found."))
}

/// Lock-free header-only `ledger` response served directly from a published tip header.
/// Returns `None` when the request asks for `transactions`, `accounts`, or `expand` so
/// the caller falls back to full ledger resolution.
pub(crate) fn try_ledger_header_from_tip(
    header: &LedgerHeader,
    validated: bool,
    params: &Value,
) -> Option<Result<Value, RpcError>> {
    let want_txs = params
        .get("transactions")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let want_expand = params
        .get("expand")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let want_accounts = params
        .get("accounts")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let want_full = params.get("full").and_then(Value::as_bool).unwrap_or(false);
    if want_txs || want_expand || want_accounts || want_full {
        return None;
    }
    let api_version = match parse_api_version(params) {
        Ok(v) => v,
        Err(e) => return Some(Err(e)),
    };
    let hash_hex = hex::encode_upper(header.hash);
    let close_iso = ripple_epoch_to_iso(header.close_time);
    let ledger_index_val = if api_version >= 2 {
        json!(header.ledger_seq)
    } else {
        Value::String(header.ledger_seq.to_string())
    };
    Some(Ok(json!({
        "status": "success",
        "ledger": {
            "accepted": header.accepted,
            "account_hash": hex::encode_upper(header.account_hash),
            "close_flags": header.close_flags,
            "close_time": header.close_time,
            "close_time_iso": close_iso,
            "close_time_resolution": header.close_time_resolution,
            "closed": true,
            "hash": hash_hex,
            "ledger_hash": hash_hex,
            "ledger_index": ledger_index_val,
            "parent_close_time": header.parent_close_time,
            "parent_hash": hex::encode_upper(header.parent_hash),
            "seqNum": header.ledger_seq.to_string(),
            "totalCoins": header.drops.to_string(),
            "total_coins": header.drops.to_string(),
            "transaction_hash": hex::encode_upper(header.tx_hash),
        },
        "ledger_hash": hash_hex,
        "ledger_index": header.ledger_seq,
        "validated": validated,
    })))
}

const RECENT_TX_CACHE_CAP: usize = 128;
const RECENT_ACCOUNT_INDEX_CAP: usize = 1024;

struct CachedTxLedger {
    header: LedgerHeader,
    tx_map: SHAMap,
    tx_hashes: Vec<[u8; 32]>,
}

struct RecentTxCacheInner {
    ledgers: HashMap<Hash256, Arc<CachedTxLedger>>,
    order: VecDeque<Hash256>,
    tx_index: HashMap<[u8; 32], Hash256>,
    /// Lightweight 1,024-ledger inverted index (`AccountId -> set of ledger_hashes`)
    /// so `account_tx_from_store` skips untouched ledgers in O(1) RAM without disk I/O.
    indexed_ledgers: HashSet<Hash256>,
    indexed_order: VecDeque<(Hash256, Vec<AccountId>)>,
    account_ledgers: HashMap<AccountId, HashSet<Hash256>>,
}

/// Bounded read-through cache of recent validated `(LedgerHeader, tx_map)` pairs, an
/// O(1) `tx_hash -> ledger_hash` index, and a 1,024-ledger `AccountId -> ledger_hashes`
/// inverted index so `tx`, `account_tx`, and `ledger(transactions: true)` serve
/// concurrently in RAM without scanning `txs.log` on hits.
pub(crate) struct RecentTxCache {
    inner: RwLock<RecentTxCacheInner>,
}

impl std::fmt::Debug for RecentTxCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecentTxCache").finish_non_exhaustive()
    }
}

impl Default for RecentTxCache {
    fn default() -> Self {
        Self {
            inner: RwLock::new(RecentTxCacheInner {
                ledgers: HashMap::new(),
                order: VecDeque::new(),
                tx_index: HashMap::new(),
                indexed_ledgers: HashSet::new(),
                indexed_order: VecDeque::new(),
                account_ledgers: HashMap::new(),
            }),
        }
    }
}

impl RecentTxCache {
    fn get_ledger(&self, ledger_hash: &Hash256) -> Option<Arc<CachedTxLedger>> {
        self.inner.read().ok()?.ledgers.get(ledger_hash).cloned()
    }

    fn get_ledger_for_tx(&self, tx_hash: &[u8; 32]) -> Option<Arc<CachedTxLedger>> {
        let guard = self.inner.read().ok()?;
        let lgr_hash = guard.tx_index.get(tx_hash)?;
        guard.ledgers.get(lgr_hash).cloned()
    }

    /// Returns `Some(true)` if `ledger_hash` is indexed and touched `account`,
    /// `Some(false)` if indexed and definitely did NOT touch `account`, or `None` if unindexed.
    fn ledger_may_touch_account(&self, ledger_hash: &Hash256, account: &AccountId) -> Option<bool> {
        let guard = self.inner.read().ok()?;
        if !guard.indexed_ledgers.contains(ledger_hash) {
            return None;
        }
        Some(
            guard
                .account_ledgers
                .get(account)
                .is_some_and(|set| set.contains(ledger_hash)),
        )
    }

    fn insert_account_index(&self, ledger_hash: Hash256, accounts: Vec<AccountId>) {
        let Ok(mut guard) = self.inner.write() else {
            return;
        };
        if !guard.indexed_ledgers.insert(ledger_hash) {
            return;
        }
        while guard.indexed_order.len() >= RECENT_ACCOUNT_INDEX_CAP {
            if let Some((old_hash, old_accts)) = guard.indexed_order.pop_front() {
                guard.indexed_ledgers.remove(&old_hash);
                for acct in old_accts {
                    if let Some(set) = guard.account_ledgers.get_mut(&acct) {
                        set.remove(&old_hash);
                        if set.is_empty() {
                            guard.account_ledgers.remove(&acct);
                        }
                    }
                }
            }
        }
        for &acct in &accounts {
            guard
                .account_ledgers
                .entry(acct)
                .or_default()
                .insert(ledger_hash);
        }
        guard.indexed_order.push_back((ledger_hash, accounts));
    }

    fn insert(
        &self,
        ledger_hash: Hash256,
        header: LedgerHeader,
        tx_map: SHAMap,
    ) -> Arc<CachedTxLedger> {
        let tx_hashes: Vec<[u8; 32]> = tx_map.iter().map(|(k, _)| *k).collect();
        let entry = Arc::new(CachedTxLedger {
            header,
            tx_map,
            tx_hashes,
        });
        if let Ok(mut guard) = self.inner.write() {
            if let Some(existing) = guard.ledgers.get(&ledger_hash) {
                return Arc::clone(existing);
            }
            if guard.order.len() >= RECENT_TX_CACHE_CAP {
                if let Some(old_hash) = guard.order.pop_front() {
                    if let Some(old_entry) = guard.ledgers.remove(&old_hash) {
                        for h in &old_entry.tx_hashes {
                            if guard.tx_index.get(h) == Some(&old_hash) {
                                guard.tx_index.remove(h);
                            }
                        }
                    }
                }
            }
            for &h in &entry.tx_hashes {
                guard.tx_index.insert(h, ledger_hash);
            }
            guard.order.push_back(ledger_hash);
            guard.ledgers.insert(ledger_hash, Arc::clone(&entry));
        }
        entry
    }
}

fn format_tx_from_cached(
    cached: &CachedTxLedger,
    tx_hash: &Hash256,
    binary: bool,
    api_version: u32,
) -> Result<Option<Value>, RpcError> {
    let Some(bytes) = cached.tx_map.get(&tx_hash.0) else {
        return Ok(None);
    };
    format_tx_entry_versioned(&cached.header, tx_hash, bytes, binary, api_version, 0).map(Some)
}

/// Pure-RAM O(1) `tx` lookup from [`RecentTxCache`]. Returns `None` on cache miss.
pub(crate) fn try_tx_lookup_cached(
    cache: &RecentTxCache,
    params: &Value,
) -> Option<Result<Value, RpcError>> {
    let api_version = match parse_api_version(params) {
        Ok(v) => v,
        Err(e) => return Some(Err(e)),
    };
    let (tx_hash, binary) = match parse_tx_lookup_params(params) {
        Ok(v) => v,
        Err(e) => return Some(Err(e)),
    };
    let cached = cache.get_ledger_for_tx(&tx_hash.0)?;
    match format_tx_from_cached(&cached, &tx_hash, binary, api_version) {
        Ok(Some(v)) => Some(Ok(v)),
        Ok(None) => None,
        Err(e) => Some(Err(e)),
    }
}

/// Off-loop `tx` lookup directly against `TxLedgerStore` (`Arc<dyn NodeStore>`),
/// populating [`RecentTxCache`] on miss so subsequent lookups hit RAM in O(1).
pub(crate) fn tx_lookup_from_store(
    store: &dyn NodeStore,
    recent_validated: &[(u32, Hash256)],
    cache: &RecentTxCache,
    params: &Value,
) -> Result<Value, RpcError> {
    let api_version = parse_api_version(params)?;
    let (tx_hash, binary) = parse_tx_lookup_params(params)?;
    if let Some(cached) = cache.get_ledger_for_tx(&tx_hash.0) {
        if let Some(val) = format_tx_from_cached(&cached, &tx_hash, binary, api_version)? {
            return Ok(val);
        }
    }
    for (offset, &(_seq, ledger_hash)) in recent_validated.iter().rev().enumerate() {
        if let Some(entry) = cache.get_ledger(&ledger_hash) {
            if let Some(val) = format_tx_from_cached(&entry, &tx_hash, binary, api_version)? {
                return Ok(val);
            }
            continue;
        }
        let Some((header, tx_map)) =
            load_ledger_header_and_tx_map(store, &ledger_hash.0).map_err(syntax)?
        else {
            continue;
        };
        if offset < RECENT_TX_CACHE_CAP {
            let cached = cache.insert(ledger_hash, header, tx_map);
            if let Some(val) = format_tx_from_cached(&cached, &tx_hash, binary, api_version)? {
                return Ok(val);
            }
        } else {
            let tmp = CachedTxLedger {
                header,
                tx_map,
                tx_hashes: Vec::new(),
            };
            if let Some(val) = format_tx_from_cached(&tmp, &tx_hash, binary, api_version)? {
                return Ok(val);
            }
        }
    }
    Err(RpcError::txn_not_found("Transaction not found."))
}

/// Formats a single transaction entry for `ledger(transactions: true)` using `rippled`'s
/// API v1 flat tx + `"metaData"` JSON schema (or hex hash / binary blob when requested).
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn format_ledger_tx_entry(
    key: &[u8; 32],
    payload: &[u8],
    tx_map_kind: SHAMapKind,
    ledger_seq: u32,
    close_time: u32,
    validated: bool,
    expand: bool,
    binary: bool,
) -> Result<Value, RpcError> {
    format_ledger_tx_entry_versioned(
        key,
        payload,
        tx_map_kind,
        ledger_seq,
        close_time,
        validated,
        expand,
        binary,
        1,
        0,
    )
}

/// Version-aware `ledger(transactions: true, expand: true)` transaction formatter
/// supporting both `rippled` API v1 (`flat + metaData`) and API v2 (`tx_json`/`meta`/`tx_blob`/`meta_blob`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn format_ledger_tx_entry_versioned(
    key: &[u8; 32],
    payload: &[u8],
    tx_map_kind: SHAMapKind,
    ledger_seq: u32,
    close_time: u32,
    validated: bool,
    expand: bool,
    binary: bool,
    api_version: u32,
    network_id: u32,
) -> Result<Value, RpcError> {
    let tx_hash_hex = hex::encode_upper(key);
    if !expand {
        return Ok(Value::String(tx_hash_hex));
    }
    let (tx_bytes, meta_bytes_opt) = if tx_map_kind == SHAMapKind::TransactionWithMeta {
        let mut slice = payload;
        let txb = read_vl(&mut slice).map_err(syntax)?;
        let metab = read_vl(&mut slice).map_err(syntax)?;
        (txb, Some(metab))
    } else {
        (payload, None)
    };
    if binary {
        let mut item = serde_json::Map::new();
        item.insert("hash".to_owned(), Value::String(tx_hash_hex));
        item.insert(
            "tx_blob".to_owned(),
            Value::String(hex::encode_upper(tx_bytes)),
        );
        if api_version >= 2 {
            if let Some(mb) = meta_bytes_opt {
                item.insert("meta_blob".to_owned(), Value::String(hex::encode_upper(mb)));
            }
        } else {
            item.insert("ledger_index".to_owned(), json!(ledger_seq));
            item.insert("validated".to_owned(), Value::Bool(validated));
            if let Some(mb) = meta_bytes_opt {
                item.insert("meta".to_owned(), Value::String(hex::encode_upper(mb)));
            }
        }
        Ok(Value::Object(item))
    } else {
        let tx_obj = deserialize(tx_bytes).map_err(syntax)?;
        let mut tx_json = stobject_to_json(&tx_obj).map_err(syntax)?;
        let mut meta_out: Option<Value> = None;
        let mut ctid_out: Option<String> = None;
        if let Some(mb) = meta_bytes_opt {
            let meta_obj = deserialize(mb).map_err(syntax)?;
            if let Some(tx_idx) = meta_obj.get_u32(&sf::TRANSACTION_INDEX) {
                ctid_out = format_ctid(ledger_seq, tx_idx, network_id);
            }
            let mut meta_json = stobject_to_json(&meta_obj).map_err(syntax)?;
            inject_delivered_amount(
                &tx_obj,
                &meta_obj,
                &mut tx_json,
                &mut meta_json,
                ledger_seq,
                close_time,
            );
            meta_out = Some(meta_json);
        }
        if api_version >= 2 {
            if let Some(m) = tx_json.as_object_mut() {
                m.remove("delivered_amount");
            }
            apply_v2_payment_deliver_max(&mut tx_json);
            let mut item = serde_json::Map::new();
            item.insert("hash".to_owned(), Value::String(tx_hash_hex));
            item.insert("tx_json".to_owned(), tx_json);
            if let Some(mj) = meta_out {
                item.insert("meta".to_owned(), mj);
            }
            if let Some(c) = ctid_out {
                item.insert("ctid".to_owned(), Value::String(c));
            }
            return Ok(Value::Object(item));
        }
        if let Some(mj) = meta_out {
            if let Some(m) = tx_json.as_object_mut() {
                m.insert("metaData".to_owned(), mj);
            }
        }
        if let Some(m) = tx_json.as_object_mut() {
            m.insert("hash".to_owned(), Value::String(tx_hash_hex));
            m.insert("ledger_index".to_owned(), json!(ledger_seq));
            m.insert("validated".to_owned(), Value::Bool(validated));
        }
        Ok(tx_json)
    }
}

fn format_ledger_with_txs(
    header: &LedgerHeader,
    tx_map: &SHAMap,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    let api_version = parse_api_version(params)?;
    let transactions = params
        .get("transactions")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let expand = params
        .get("expand")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let binary = params
        .get("binary")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let seq = header.ledger_seq;
    let hash_hex = hex::encode_upper(header.hash);
    let mut ledger_map = serde_json::Map::new();
    ledger_map.insert(
        "account_hash".to_owned(),
        Value::String(hex::encode_upper(header.account_hash)),
    );
    ledger_map.insert("close_flags".to_owned(), json!(header.close_flags));
    ledger_map.insert("close_time".to_owned(), json!(header.close_time));
    ledger_map.insert(
        "close_time_iso".to_owned(),
        Value::String(ripple_epoch_to_iso(header.close_time)),
    );
    ledger_map.insert(
        "close_time_resolution".to_owned(),
        json!(header.close_time_resolution),
    );
    ledger_map.insert("closed".to_owned(), Value::Bool(true));
    ledger_map.insert("ledger_hash".to_owned(), Value::String(hash_hex.clone()));
    ledger_map.insert(
        "ledger_index".to_owned(),
        if api_version >= 2 {
            json!(seq)
        } else {
            Value::String(seq.to_string())
        },
    );
    ledger_map.insert(
        "parent_close_time".to_owned(),
        json!(header.parent_close_time),
    );
    ledger_map.insert(
        "parent_hash".to_owned(),
        Value::String(hex::encode_upper(header.parent_hash)),
    );
    ledger_map.insert(
        "total_coins".to_owned(),
        Value::String(header.drops.to_string()),
    );
    ledger_map.insert(
        "transaction_hash".to_owned(),
        Value::String(hex::encode_upper(header.tx_hash)),
    );

    if transactions {
        let mut txs_json = Vec::new();
        for (key, payload) in tx_map.iter() {
            txs_json.push(format_ledger_tx_entry_versioned(
                key,
                payload,
                tx_map.kind(),
                seq,
                header.close_time,
                validated,
                expand,
                binary,
                api_version,
                0,
            )?);
        }
        ledger_map.insert("transactions".to_owned(), Value::Array(txs_json));
    }

    Ok(json!({
        "status": "success",
        "ledger": Value::Object(ledger_map),
        "ledger_hash": hash_hex,
        "ledger_index": seq,
        "validated": validated,
    }))
}

/// Pure-RAM `ledger(transactions: true)` served from [`RecentTxCache`]. Returns `None` on miss.
pub(crate) fn try_ledger_with_txs_cached(
    cache: &RecentTxCache,
    ledger_hash: &Hash256,
    validated: bool,
    params: &Value,
) -> Option<Result<Value, RpcError>> {
    let cached = cache.get_ledger(ledger_hash)?;
    Some(format_ledger_with_txs(
        &cached.header,
        &cached.tx_map,
        validated,
        params,
    ))
}

/// Off-loop `ledger` RPC (header + optional `transactions`/`expand`/`binary`) served directly
/// from `TxLedgerStore` (`load_ledger_header_and_tx_map`) without ever hydrating `state_map`.
pub(crate) fn ledger_with_txs_from_store(
    store: &dyn NodeStore,
    ledger_hash: Hash256,
    cache: &RecentTxCache,
    validated: bool,
    params: &Value,
) -> Result<Option<Value>, RpcError> {
    let cached = if let Some(entry) = cache.get_ledger(&ledger_hash) {
        entry
    } else {
        let Some((header, tx_map)) =
            load_ledger_header_and_tx_map(store, &ledger_hash.0).map_err(syntax)?
        else {
            return Ok(None);
        };
        cache.insert(ledger_hash, header, tx_map)
    };
    format_ledger_with_txs(&cached.header, &cached.tx_map, validated, params).map(Some)
}

const DEFAULT_SIGN_MAX_FEE_DROPS: u64 = 1_000_000;
const ED25519_SEED_PREFIX: [u8; 3] = [0x01, 0xE1, 0x4B];

/// Decodes a Base58Check XRPL seed (`0x21` family seed `s...` or `0x01E14B` Ed25519 seed `sEd...`).
/// Returns `(Seed, is_ed25519_scoped_seed)`.
fn decode_xrpl_base58_seed(encoded: &str) -> Result<(xrpl_crypto::Seed, bool), RpcError> {
    if let Ok(seed) = xrpl_crypto::Seed::from_base58(encoded) {
        return Ok((seed, false));
    }
    if encoded.is_empty() || encoded.len() > 64 {
        return Err(RpcError::invalid_params("badSeed: invalid base58 seed"));
    }
    let alpha = xrpl_crypto::XRPL_ALPHABET;
    let bytes = encoded.as_bytes();
    let leading_zeros = bytes.iter().take_while(|&&b| b == alpha[0]).count();
    let cap = bytes.len() * 733 / 1000 + 1;
    let mut tail_buf = vec![0u8; cap];
    let mut active_len = 0usize;
    for &ch in &bytes[leading_zeros..] {
        let Some(pos) = alpha.iter().position(|&a| a == ch) else {
            return Err(RpcError::invalid_params("badSeed: invalid base58 seed"));
        };
        let mut carry = pos as u32;
        let mut i = 0usize;
        while i < active_len || carry != 0 {
            let idx = cap - 1 - i;
            carry += 58 * u32::from(tail_buf[idx]);
            tail_buf[idx] = (carry & 0xFF) as u8;
            carry >>= 8;
            i += 1;
        }
        active_len = i;
    }
    let first_non_zero = tail_buf
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(tail_buf.len());
    let tail = &tail_buf[first_non_zero..];
    let mut raw = Vec::with_capacity(leading_zeros + tail.len());
    raw.resize(leading_zeros, 0u8);
    raw.extend_from_slice(tail);

    if raw.len() == 23 && raw[..3] == ED25519_SEED_PREFIX {
        let h1 = xrpl_crypto::sha256(&raw[..19]);
        let h2 = xrpl_crypto::sha256(&h1);
        if raw[19..23] == h2[..4] {
            let mut entropy = [0u8; 16];
            entropy.copy_from_slice(&raw[3..19]);
            let seed = xrpl_crypto::Seed::from_bytes(entropy);
            entropy.fill(0);
            return Ok((seed, true));
        }
    }
    Err(RpcError::invalid_params("badSeed: invalid base58 seed"))
}

/// Admin-gated offline/autofill transaction signing (`sign` RPC, matching `rippled`).
///
/// Separates `seed` (strict Base58), `passphrase`, `secret` (Base58 if `'s'`-prefixed without
/// passphrase fallback; passphrase otherwise), and `seed_hex`. Caps `Fee` at 1 XRP (`1,000,000`
/// drops) unless overridden via `max_fee_drops` or `fee_mult_max`, and injects `NetworkID` when
/// `network_id > 1024`.
pub fn sign_rpc(
    params: &Value,
    state_snap: Option<(&LedgerHeader, &StateSnapshot)>,
    network_id: Option<u32>,
) -> Result<Value, RpcError> {
    let mut tx_json = params
        .get("tx_json")
        .and_then(Value::as_object)
        .cloned()
        .ok_or_else(|| RpcError::invalid_params("Missing `tx_json` object"))?;

    // Normalize RPC v2 `DeliverMax` alias -> `Amount`, rejecting conflicting values.
    if let Some(deliver_max) = tx_json.remove("DeliverMax") {
        match tx_json.get("Amount") {
            Some(amount) if amount != &deliver_max => {
                return Err(RpcError::invalid_params(
                    "tx_json specifies both `Amount` and `DeliverMax` with different values",
                ));
            }
            Some(_) => {}
            None => {
                tx_json.insert("Amount".to_owned(), deliver_max);
            }
        }
    }

    let explicit_key_type = match params.get("key_type").and_then(Value::as_str) {
        None => None,
        Some("secp256k1") => Some(xrpl_crypto::KeyType::Secp256k1),
        Some("ed25519") => Some(xrpl_crypto::KeyType::Ed25519),
        Some(other) => {
            return Err(RpcError::invalid_params(format!(
                "Unsupported `key_type`: {other}"
            )));
        }
    };

    let provided_count = ["seed_hex", "seed", "passphrase", "secret"]
        .iter()
        .filter(|k| params.get(**k).is_some())
        .count();
    if provided_count > 1 {
        return Err(RpcError::invalid_params(
            "Specify only one of `seed`, `seed_hex`, `passphrase`, or `secret`",
        ));
    }

    let (seed, is_ed25519_seed) = if let Some(v) = params.get("seed_hex") {
        let hex_str = v
            .as_str()
            .ok_or_else(|| RpcError::invalid_params("`seed_hex` must be a string"))?;
        let bytes = hex::decode(hex_str.trim())
            .map_err(|_| RpcError::invalid_params("Invalid `seed_hex`"))?;
        let arr: [u8; 16] = bytes
            .try_into()
            .map_err(|_| RpcError::invalid_params("`seed_hex` must be 16 bytes (32 hex chars)"))?;
        (xrpl_crypto::Seed::from_bytes(arr), false)
    } else if let Some(v) = params.get("seed") {
        let s = v
            .as_str()
            .ok_or_else(|| RpcError::invalid_params("`seed` must be a string"))?
            .trim();
        decode_xrpl_base58_seed(s)?
    } else if let Some(v) = params.get("passphrase") {
        let s = v
            .as_str()
            .ok_or_else(|| RpcError::invalid_params("`passphrase` must be a string"))?;
        if s.is_empty() {
            return Err(RpcError::invalid_params("badSeed: empty passphrase"));
        }
        (xrpl_crypto::Seed::from_passphrase(s), false)
    } else if let Some(v) = params.get("secret") {
        let s = v
            .as_str()
            .ok_or_else(|| RpcError::invalid_params("`secret` must be a string"))?
            .trim();
        if s.is_empty() {
            return Err(RpcError::invalid_params("badSeed: empty secret"));
        }
        if s.starts_with('s') {
            decode_xrpl_base58_seed(s)?
        } else {
            (xrpl_crypto::Seed::from_passphrase(s), false)
        }
    } else {
        return Err(RpcError::invalid_params(
            "Missing `secret`, `seed`, `passphrase`, or `seed_hex`",
        ));
    };

    let key_type = if is_ed25519_seed {
        if explicit_key_type == Some(xrpl_crypto::KeyType::Secp256k1) {
            return Err(RpcError::invalid_params(
                "badSeed: Ed25519 seed (`sEd...`) cannot be used with `key_type: secp256k1`",
            ));
        }
        xrpl_crypto::KeyType::Ed25519
    } else {
        explicit_key_type.unwrap_or(xrpl_crypto::KeyType::Secp256k1)
    };

    let (pk, sk) = seed
        .derive_account_keypair(key_type)
        .map_err(|e| RpcError::invalid_params(format!("Key derivation failed: {e}")))?;
    let derived_account = pk.account_id();

    if !tx_json.contains_key("Account") {
        tx_json.insert("Account".to_owned(), json!(derived_account.to_base58()));
    }
    if !tx_json.contains_key("Fee") {
        tx_json.insert("Fee".to_owned(), json!("12"));
    }

    let fee_drops: u64 = match tx_json.get("Fee") {
        Some(Value::String(s)) => s
            .parse::<u64>()
            .map_err(|_| RpcError::invalid_params("Invalid `Fee` drops string"))?,
        Some(Value::Number(n)) => {
            let d = n
                .as_u64()
                .ok_or_else(|| RpcError::invalid_params("Invalid `Fee` drops integer"))?;
            tx_json.insert("Fee".to_owned(), json!(d.to_string()));
            d
        }
        _ => return Err(RpcError::invalid_params("Invalid `Fee` in `tx_json`")),
    };

    let max_fee_drops: u64 = if let Some(v) = params.get("max_fee_drops") {
        v.as_u64()
            .or_else(|| v.as_str().and_then(|s| s.parse().ok()))
            .ok_or_else(|| RpcError::invalid_params("Invalid `max_fee_drops`"))?
    } else if let Some(mult) = params.get("fee_mult_max").and_then(Value::as_u64) {
        let div = params
            .get("fee_div_max")
            .and_then(Value::as_u64)
            .unwrap_or(1)
            .max(1);
        12u64.saturating_mul(mult) / div
    } else {
        DEFAULT_SIGN_MAX_FEE_DROPS
    };

    if fee_drops > max_fee_drops {
        return Err(RpcError::invalid_params(format!(
            "Fee {fee_drops} drops exceeds safety cap of {max_fee_drops} drops (pass `max_fee_drops` to override)"
        )));
    }

    if let Some(nid) = network_id {
        if nid > 1024 && !tx_json.contains_key("NetworkID") {
            tx_json.insert("NetworkID".to_owned(), json!(nid));
        }
    }

    if !tx_json.contains_key("Sequence") && !tx_json.contains_key("TicketSequence") {
        let acct_str = tx_json
            .get("Account")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("Invalid `Account` in `tx_json`"))?;
        let acct = AccountId::from_base58(acct_str)
            .map_err(|_| RpcError::invalid_params("Malformed `Account` in `tx_json`"))?;
        let seq = state_snap
            .and_then(|(_, snap)| snap.get(&Keylet::account(&acct).key.0).ok().flatten())
            .and_then(|raw| deserialize(&raw).ok())
            .and_then(|obj| obj.get_u32(&sf::SEQUENCE))
            .ok_or_else(|| {
                RpcError::invalid_params(
                    "Missing `Sequence` in `tx_json` (account not found in validated state)",
                )
            })?;
        tx_json.insert("Sequence".to_owned(), json!(seq));
    }

    let mut tx = xrpl_codec::stobject_from_json(&Value::Object(tx_json))
        .map_err(|e| RpcError::invalid_params(format!("Invalid `tx_json`: {e}")))?;
    xrpl_codec::sign_transaction(&mut tx, pk.as_public_key(), sk.as_secret_key())
        .map_err(|e| RpcError::invalid_params(format!("Signing failed: {e}")))?;
    let blob = xrpl_codec::serialize(&tx)
        .map_err(|e| RpcError::invalid_params(format!("Serialization failed: {e}")))?;
    let tx_id = xrpl_codec::transaction_id(&tx)
        .map_err(|e| RpcError::invalid_params(format!("Hash failed: {e}")))?;
    let mut signed_json = stobject_to_json(&tx).map_err(syntax)?;
    if let Some(obj) = signed_json.as_object_mut() {
        obj.insert("hash".to_owned(), json!(tx_id.to_string()));
    }

    Ok(json!({
        "status": "success",
        "tx_blob": hex::encode_upper(blob),
        "tx_json": signed_json,
    }))
}

#[allow(dead_code)]
fn amount_to_f64(amt: &STAmount) -> f64 {
    match amt {
        STAmount::Xrp { drops, negative } => {
            let v = (*drops as f64) / 1_000_000.0;
            if *negative {
                -v
            } else {
                v
            }
        }
        STAmount::Iou { value, .. } => {
            let v = (value.mantissa as f64) * 10f64.powi(i32::from(value.exponent));
            if value.negative {
                -v
            } else {
                v
            }
        }
        STAmount::Mpt { value, .. } => *value as f64,
    }
}

#[allow(dead_code)]
fn f64_to_amount(val: f64, issue: &Issue) -> Option<STAmount> {
    if !val.is_finite() || val <= 0.0 {
        return None;
    }
    match issue {
        Issue::Xrp => {
            let drops = (val * 1_000_000.0).ceil() as u64;
            STAmount::xrp(drops.max(1)).ok()
        }
        Issue::Iou { currency, issuer } => {
            let s = format!("{val:.15}");
            let trimmed = s.trim_end_matches('0').trim_end_matches('.');
            xrpl_codec::amount_from_json(&json!({
                "value": trimmed,
                "currency": currency.to_string(),
                "issuer": issuer.to_base58(),
            }))
            .ok()
        }
        Issue::Mpt { .. } => None,
    }
}

#[allow(dead_code)]
fn account_trustline_issues<S: StateRead>(
    state: &S,
    acct: &AccountId,
    max_lines: usize,
) -> Result<Vec<Issue>, ReadErr> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    let owner_dir = Keylet::owner_dir(acct);
    let mut page: u64 = 0;
    let mut pages_scanned = 0usize;
    while pages_scanned < 16 && out.len() < max_lines {
        pages_scanned += 1;
        let page_key = if page == 0 {
            owner_dir.key.0
        } else {
            Keylet::page(owner_dir.key, page).key.0
        };
        let Some(dir) = state.get_sle(&page_key)? else {
            break;
        };
        if let Some(indexes) = dir.get_vector256(&sf::INDEXES) {
            for item_key in indexes {
                if out.len() >= max_lines {
                    break;
                }
                let Some(sle) = state.get_sle(&item_key.0)? else {
                    continue;
                };
                if sle.get_u16(&sf::LEDGER_ENTRY_TYPE)
                    != Some(LedgerEntryType::RippleState.as_u16())
                {
                    continue;
                }
                if let Some(STAmount::Iou { currency, .. }) = sle.get_amount(&sf::BALANCE) {
                    let low = match sle.get_amount(&sf::LOW_LIMIT) {
                        Some(STAmount::Iou { issuer, .. }) => Some(issuer),
                        _ => None,
                    };
                    let high = match sle.get_amount(&sf::HIGH_LIMIT) {
                        Some(STAmount::Iou { issuer, .. }) => Some(issuer),
                        _ => None,
                    };
                    let peer = match (low, high) {
                        (Some(l), Some(h)) if l == *acct => h,
                        (Some(l), Some(h)) if h == *acct => l,
                        _ => continue,
                    };
                    if let Ok(issue) = Issue::iou(currency, peer) {
                        if seen.insert(issue) {
                            out.push(issue);
                        }
                    }
                }
            }
        }
        match dir.get_u64(&sf::INDEX_NEXT) {
            Some(next) if next > 0 => page = next,
            _ => break,
        }
    }
    Ok(out)
}

#[allow(dead_code)]
fn quote_book_one_hop<S: StateRead>(
    state: &S,
    src_issue: &Issue,
    dest_issue: &Issue,
    dest_needed: f64,
) -> Result<Option<f64>, ReadErr> {
    let book_base = Keylet::book(src_issue, dest_issue, None);
    let book_end = Keylet::next(&book_base);
    let mut next_key = if state.get_raw(&book_base.key.0)?.is_some() {
        Some(book_base.key.0)
    } else {
        state.succ(&book_base.key.0, Some(&book_end.key.0))?
    };
    let mut rem_dest = dest_needed;
    let mut total_src = 0.0_f64;
    let mut dirs_scanned = 0usize;
    while let Some(dir_key) = next_key {
        if dir_key >= book_end.key.0 || rem_dest <= 0.0 || dirs_scanned >= 32 {
            break;
        }
        dirs_scanned += 1;
        if let Some(dir) = state.get_sle(&dir_key)? {
            if dir.get_u16(&sf::LEDGER_ENTRY_TYPE) == Some(LedgerEntryType::DirectoryNode.as_u16())
            {
                if let Some(indexes) = dir.get_vector256(&sf::INDEXES) {
                    for offer_key in indexes {
                        if rem_dest <= 0.0 {
                            break;
                        }
                        let Some(offer) = state.get_sle(&offer_key.0)? else {
                            continue;
                        };
                        let (Some(gets), Some(pays)) = (
                            offer.get_amount(&sf::TAKER_GETS),
                            offer.get_amount(&sf::TAKER_PAYS),
                        ) else {
                            continue;
                        };
                        let g = amount_to_f64(&gets);
                        let p = amount_to_f64(&pays);
                        if g <= 0.0 || p <= 0.0 {
                            continue;
                        }
                        if g >= rem_dest {
                            total_src += p * (rem_dest / g);
                            rem_dest = 0.0;
                        } else {
                            total_src += p;
                            rem_dest -= g;
                        }
                    }
                }
            }
        }
        next_key = state.succ(&dir_key, Some(&book_end.key.0))?;
    }
    Ok((rem_dest <= 1e-12 && total_src > 0.0).then_some(total_src))
}

#[allow(dead_code)]
fn ripple_path_find_impl<S: StateRead>(state: &S, params: &Value) -> Result<Value, ReadErr> {
    let src_str = params
        .get("source_account")
        .and_then(Value::as_str)
        .ok_or_else(|| ReadErr::Rpc(RpcError::invalid_params("Missing `source_account`")))?;
    let dst_str = params
        .get("destination_account")
        .and_then(Value::as_str)
        .ok_or_else(|| ReadErr::Rpc(RpcError::invalid_params("Missing `destination_account`")))?;
    let src_acct = AccountId::from_base58(src_str)
        .map_err(|_| ReadErr::Rpc(RpcError::invalid_params("Malformed `source_account`")))?;
    let dst_acct = AccountId::from_base58(dst_str)
        .map_err(|_| ReadErr::Rpc(RpcError::invalid_params("Malformed `destination_account`")))?;
    let dst_amt_val = params
        .get("destination_amount")
        .ok_or_else(|| ReadErr::Rpc(RpcError::invalid_params("Missing `destination_amount`")))?;
    let dst_amt = xrpl_codec::amount_from_json(dst_amt_val).map_err(|e| {
        ReadErr::Rpc(RpcError::invalid_params(format!(
            "Invalid `destination_amount`: {e}"
        )))
    })?;

    let src_root = state
        .get_sle(&Keylet::account(&src_acct).key.0)?
        .ok_or_else(|| ReadErr::Rpc(RpcError::act_not_found("Source account not found.")))?;
    let src_xrp_drops = src_root
        .get_amount(&sf::BALANCE)
        .and_then(|a| match a {
            STAmount::Xrp { drops, .. } => Some(drops),
            _ => None,
        })
        .unwrap_or(0);

    let dst_lines = account_trustline_issues(state, &dst_acct, 32)?;
    let mut dst_currencies: Vec<String> = vec!["XRP".to_owned()];
    let mut dst_cur_set: HashSet<String> = HashSet::from(["XRP".to_owned()]);
    for issue in &dst_lines {
        if let Issue::Iou { currency, .. } = issue {
            let code = currency.to_string();
            if dst_cur_set.insert(code.clone()) {
                dst_currencies.push(code);
            }
        }
    }

    let mut candidate_sources: Vec<Issue> = Vec::new();
    if let Some(arr) = params.get("source_currencies").and_then(Value::as_array) {
        for item in arr.iter().take(16) {
            candidate_sources.push(parse_issue(item, "source_currencies").map_err(ReadErr::Rpc)?);
        }
    } else {
        candidate_sources.push(Issue::Xrp);
        candidate_sources.extend(account_trustline_issues(state, &src_acct, 15)?);
    }

    let dst_issue = match &dst_amt {
        STAmount::Xrp { .. } => Issue::Xrp,
        STAmount::Iou {
            currency, issuer, ..
        } => Issue::iou(*currency, *issuer)
            .map_err(|e| ReadErr::Rpc(RpcError::invalid_params(e.to_string())))?,
        STAmount::Mpt { .. } => {
            return Err(ReadErr::Rpc(RpcError::invalid_params(
                "MPT `destination_amount` is not supported by ripple_path_find",
            )));
        }
    };
    let dst_needed = amount_to_f64(&dst_amt);
    let mut alternatives = Vec::new();

    for src_issue in candidate_sources {
        if src_issue == dst_issue {
            if matches!(src_issue, Issue::Xrp) {
                if let STAmount::Xrp { drops, .. } = dst_amt {
                    if src_xrp_drops >= drops {
                        alternatives.push(json!({
                            "paths_computed": [],
                            "source_amount": xrpl_codec::amount_to_json(&dst_amt),
                        }));
                    }
                }
            } else {
                alternatives.push(json!({
                    "paths_computed": [],
                    "source_amount": xrpl_codec::amount_to_json(&dst_amt),
                }));
            }
            continue;
        }
        if let Some(src_needed) = quote_book_one_hop(state, &src_issue, &dst_issue, dst_needed)? {
            if let Some(src_amt) = f64_to_amount(src_needed, &src_issue) {
                let step = match dst_issue {
                    Issue::Xrp => json!({ "currency": "XRP" }),
                    Issue::Iou { currency, issuer } => json!({
                        "currency": currency.to_string(),
                        "issuer": issuer.to_base58(),
                    }),
                    Issue::Mpt { .. } => continue,
                };
                alternatives.push(json!({
                    "paths_computed": [[step]],
                    "source_amount": xrpl_codec::amount_to_json(&src_amt),
                }));
            }
        }
    }

    let hdr = state.header();
    Ok(json!({
        "status": "success",
        "alternatives": alternatives,
        "destination_account": dst_acct.to_base58(),
        "destination_currencies": dst_currencies,
        "source_account": src_acct.to_base58(),
        "ledger_index": hdr.ledger_seq,
        "ledger_hash": hdr.hash256().to_string(),
        "validated": state.validated(),
    }))
}

#[allow(dead_code)]
pub fn ripple_path_find(snap: &LedgerSnapshot, params: &Value) -> Result<Value, RpcError> {
    unwrap_no_miss(ripple_path_find_impl(snap, params))
}

#[allow(dead_code)]
pub fn ripple_path_find_from_snapshot(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    let reader = SnapshotView(header, snap, validated);
    unwrap_no_miss(ripple_path_find_impl(&reader, params))
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_codec::{serialize, write_vl, STArray, TransactionType};
    use xrpl_nodestore::{save_ledger_header_and_tx_map, MemoryNodeStore};
    use xrpl_shamap::compute_ledger_header_hash;

    #[test]
    fn nft_history_orders_borrowed_entries_on_cold_and_cached_reads() {
        let store = MemoryNodeStore::new();
        let cache = RecentTxCache::default();
        let id = Hash256([0x42; 32]);
        let mut map = SHAMap::new(SHAMapKind::TransactionWithMeta);
        for index in 0..2 {
            let (key, payload) = make_tx_with_meta(AccountId([1; 20]), index, index + 1);
            let mut cursor = payload.as_slice();
            let mut tx = deserialize(read_vl(&mut cursor).unwrap()).unwrap();
            tx.set_h256(sf::NFTOKEN_ID, id).unwrap();
            let mut data = Vec::new();
            write_vl(&serialize(&tx).unwrap(), &mut data).unwrap();
            data.extend_from_slice(cursor);
            map.put(key, data).unwrap();
        }
        let mut header = LedgerHeader {
            ledger_seq: 10,
            tx_hash: map.root_hash(),
            validated: true,
            ..Default::default()
        };
        header.hash = compute_ledger_header_hash(&header);
        let hash = Hash256(header.hash);
        save_ledger_header_and_tx_map(&store, &header, &map).unwrap();
        let read = |forward, binary| {
            nft_history_from_store(
                &store,
                &cache,
                &[(10, hash)],
                &json!({
                    "nft_id": id.to_string(), "api_version": 2, "limit": 1,
                    "forward": forward, "binary": binary
                }),
            )
            .unwrap()["transactions"]
                .clone()
        };
        let newest = read(false, false);
        assert_eq!(newest.as_array().unwrap().len(), 1);
        assert_eq!(newest[0]["meta"]["TransactionIndex"], 1);
        cache.insert(hash, header, map);
        assert_eq!(read(false, false), newest);
        let oldest = read(true, true);
        let blob = hex::decode(oldest[0]["meta_blob"].as_str().unwrap()).unwrap();
        assert_eq!(
            deserialize(&blob).unwrap().get_u32(&sf::TRANSACTION_INDEX),
            Some(0)
        );
    }

    fn make_tx_with_meta(account: AccountId, tx_index: u32, seq: u32) -> ([u8; 32], Vec<u8>) {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, account).unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx.set_amount(
            sf::FEE,
            STAmount::Xrp {
                drops: 10,
                negative: false,
            },
        )
        .unwrap();
        let tx_bytes = serialize(&tx).unwrap();

        let mut fields = STObject::new();
        fields.set_account(sf::ACCOUNT, account).unwrap();
        let mut node = STObject::new();
        node.set_object(sf::FINAL_FIELDS, fields).unwrap();
        let mut meta = STObject::new();
        meta.set_u32(sf::TRANSACTION_INDEX, tx_index).unwrap();
        meta.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
        meta.set_array(sf::AFFECTED_NODES, STArray(vec![(sf::MODIFIED_NODE, node)]))
            .unwrap();
        let meta_bytes = serialize(&meta).unwrap();

        let mut payload = Vec::new();
        write_vl(&tx_bytes, &mut payload).unwrap();
        write_vl(&meta_bytes, &mut payload).unwrap();
        let mut key = [0u8; 32];
        key[0] = tx_index as u8;
        key[31] = seq as u8;
        (key, payload)
    }

    #[test]
    fn format_ledger_tx_entry_schemas() {
        let acct = AccountId([0x11; 20]);
        let (key, payload) = make_tx_with_meta(acct, 0, 1);

        let hash_only = format_ledger_tx_entry(
            &key,
            &payload,
            SHAMapKind::TransactionWithMeta,
            42,
            500,
            true,
            false,
            false,
        )
        .unwrap();
        assert_eq!(hash_only, Value::String(hex::encode_upper(key)));

        let expanded = format_ledger_tx_entry(
            &key,
            &payload,
            SHAMapKind::TransactionWithMeta,
            42,
            500,
            true,
            true,
            false,
        )
        .unwrap();
        assert_eq!(expanded["TransactionType"], "AccountSet");
        assert_eq!(expanded["ledger_index"], 42);
        assert_eq!(expanded["validated"], true);
        assert!(expanded["metaData"].is_object());

        let binary = format_ledger_tx_entry(
            &key,
            &payload,
            SHAMapKind::TransactionWithMeta,
            42,
            500,
            true,
            true,
            true,
        )
        .unwrap();
        assert!(binary["tx_blob"].is_string());
        assert!(binary["meta"].is_string());
        assert_eq!(binary["ledger_index"], 42);
    }

    #[test]
    fn account_tx_mpt_issuer_and_incomplete_index() {
        let issuer = AccountId([0x5a; 20]);
        let mut id = [1; 24];
        id[4..].copy_from_slice(issuer.as_bytes());
        for (kind, fields_key, field) in [
            (sf::CREATED_NODE, sf::NEW_FIELDS, sf::TAKER_GETS),
            (sf::MODIFIED_NODE, sf::FINAL_FIELDS, sf::TAKER_PAYS),
        ] {
            let mut fields = STObject::new();
            fields
                .set_amount(field, STAmount::mpt(1, false, id).unwrap())
                .unwrap();
            let mut node = STObject::new();
            node.set_object(fields_key, fields).unwrap();
            let mut meta = STObject::new();
            meta.set_array(sf::AFFECTED_NODES, STArray(vec![(kind, node)]))
                .unwrap();
            assert_eq!(affected_accounts(&meta).collect::<Vec<_>>(), vec![issuer]);
        }

        let store = MemoryNodeStore::new();
        let cache = RecentTxCache::default();
        let hash = Hash256([4; 32]);
        let mut map = SHAMap::new(SHAMapKind::TransactionWithMeta);
        map.put([2; 32], vec![1, 0, 3]).unwrap();
        cache.insert(hash, LedgerHeader::default(), map);
        let params = json!({"account": issuer.to_base58()});
        assert!(account_tx_from_store(0, &store, &cache, &[(10, hash)], &params).is_err());
        assert_eq!(cache.ledger_may_touch_account(&hash, &issuer), None);
    }

    #[test]
    fn account_tx_from_store_roundtrip_and_pagination() {
        let store = MemoryNodeStore::new();
        let cache = RecentTxCache::default();
        let acct = AccountId([0x22; 20]);

        let mut tx_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
        let (k0, p0) = make_tx_with_meta(acct, 0, 1);
        let (k1, p1) = make_tx_with_meta(acct, 1, 2);
        tx_map.put(k0, p0).unwrap();
        tx_map.put(k1, p1).unwrap();
        let tx_hash = tx_map.root_hash();

        let mut header = LedgerHeader {
            ledger_seq: 10,
            drops: 100_000_000_000,
            parent_hash: [0u8; 32],
            tx_hash,
            account_hash: [0u8; 32],
            parent_close_time: 100,
            close_time: 104,
            close_time_resolution: 10,
            close_flags: 0,
            hash: [0u8; 32],
            accepted: true,
            validated: true,
        };
        header.hash = compute_ledger_header_hash(&header);
        save_ledger_header_and_tx_map(&store, &header, &tx_map).unwrap();

        let recent = vec![(10u32, Hash256(header.hash))];
        let p1_res = account_tx_from_store(
            0,
            &store,
            &cache,
            &recent,
            &json!({"account": acct.to_base58(), "limit": 1, "forward": true}),
        )
        .unwrap();
        assert_eq!(p1_res["transactions"].as_array().unwrap().len(), 1);
        assert_eq!(p1_res["transactions"][0]["tx"]["Sequence"], 1);
        assert_eq!(p1_res["marker"], json!({"ledger": 10, "seq": 1}));

        let first = &p1_res["transactions"][0];
        assert_eq!(first["tx"]["inLedger"], 10);
        assert_eq!(first["tx"]["hash"], hex::encode_upper(k0));
        assert!(first.get("hash").is_none());
        assert_eq!(
            cache.ledger_may_touch_account(&Hash256(header.hash), &acct),
            Some(true)
        );
        for binary in [true, false] {
            let params = json!({
                "account": acct.to_base58(), "api_version": 2, "binary": binary, "limit": 1
            });
            let page = account_tx_from_store(99, &store, &cache, &recent, &params).unwrap();
            assert_eq!(page["marker"], json!({"ledger": 10, "seq": 0}));
            let entry = &page["transactions"][0];
            assert_eq!(entry["ledger_index"], 10);
            assert!(entry.get("tx").is_none());
            if binary {
                assert!(entry["meta_blob"].is_string());
                assert!(entry["tx_blob"].is_string());
                assert!(entry.get("meta").is_none());
                assert!(entry.get("hash").is_none());
            } else {
                assert_eq!(entry["tx_json"]["Sequence"], 2);
                assert_eq!(entry["tx_json"]["date"], 104);
                assert_eq!(entry["tx_json"]["ctid"], "C000000A00010063");
                assert_eq!(entry["hash"], hex::encode_upper(k1));
                assert_eq!(entry["ledger_hash"], hex::encode_upper(header.hash));
                assert_eq!(entry["close_time_iso"], "2000-01-01T00:01:44Z");
            }
        }

        let p2_res = account_tx_from_store(
            0,
            &store,
            &cache,
            &recent,
            &json!({
                "account": acct.to_base58(),
                "limit": 5,
                "forward": true,
                "marker": p1_res["marker"],
            }),
        )
        .unwrap();
        assert_eq!(p2_res["transactions"].as_array().unwrap().len(), 1);
        assert_eq!(p2_res["transactions"][0]["tx"]["Sequence"], 2);
        assert!(p2_res.get("marker").is_none());
    }

    #[test]
    fn sign_rpc_produces_verifiable_tx_blob_and_ripple_path_find_quotes_direct_xrp() {
        // 1. Test `sign_rpc` with both secp256k1 and ed25519 keys
        for key_type in ["secp256k1", "ed25519"] {
            let res = sign_rpc(
                &json!({
                    "secret": "masterpassphrase",
                    "key_type": key_type,
                    "tx_json": {
                        "TransactionType": "Payment",
                        "Destination": "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
                        "Amount": "1000000",
                        "Sequence": 1
                    }
                }),
                None,
                None,
            )
            .unwrap();
            assert_eq!(res["status"], "success");
            let blob_hex = res["tx_blob"].as_str().unwrap();
            let raw = hex::decode(blob_hex).unwrap();
            let decoded = deserialize(&raw).unwrap();
            assert!(xrpl_codec::verify_transaction_signature(&decoded).unwrap());
            assert_eq!(
                res["tx_json"]["hash"].as_str().unwrap(),
                xrpl_codec::transaction_id(&decoded).unwrap().to_string()
            );
        }

        // 2. Test `ripple_path_find` over a LedgerSnapshot with a funded AccountRoot
        let src = AccountId([0x11; 20]);
        let dst = AccountId([0x22; 20]);
        let mut root_sle = STObject::new();
        root_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        root_sle.set_account(sf::ACCOUNT, src).unwrap();
        root_sle
            .set_amount(sf::BALANCE, STAmount::xrp(50_000_000).unwrap())
            .unwrap();
        root_sle.set_u32(sf::SEQUENCE, 1).unwrap();
        let mut state_map = SHAMap::new(SHAMapKind::State);
        state_map
            .put(
                Keylet::account(&src).key.0,
                xrpl_codec::serialize(&root_sle).unwrap(),
            )
            .unwrap();
        let snap = LedgerSnapshot {
            header: LedgerHeader {
                ledger_seq: 42,
                account_hash: state_map.root_hash(),
                validated: true,
                ..Default::default()
            },
            state_map,
            tx_map: SHAMap::new(SHAMapKind::TransactionWithMeta),
        };
        let pf = ripple_path_find(
            &snap,
            &json!({
                "source_account": src.to_base58(),
                "destination_account": dst.to_base58(),
                "destination_amount": "10000000"
            }),
        )
        .unwrap();
        assert_eq!(pf["status"], "success");
        assert_eq!(pf["validated"], true);
        let alts = pf["alternatives"].as_array().unwrap();
        assert_eq!(alts.len(), 1);
        assert_eq!(alts[0]["source_amount"], "10000000");
        assert_eq!(alts[0]["paths_computed"], json!([]));
    }

    #[test]
    fn delivered_amount_follows_rippled_insert_delivered_amount_rules() {
        let src = AccountId([0x33; 20]);
        let dst = AccountId([0x44; 20]);
        let header = LedgerHeader {
            ledger_seq: 77,
            close_time: 500,
            validated: true,
            ..Default::default()
        };

        let encode_pair = |tx: &STObject, meta: &STObject| -> Vec<u8> {
            let tx_b = serialize(tx).unwrap();
            let meta_b = serialize(meta).unwrap();
            let mut buf = Vec::new();
            write_vl(&tx_b, &mut buf).unwrap();
            write_vl(&meta_b, &mut buf).unwrap();
            buf
        };

        let mut base_payment = STObject::new();
        base_payment
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        base_payment.set_account(sf::ACCOUNT, src).unwrap();
        base_payment.set_account(sf::DESTINATION, dst).unwrap();
        base_payment.set_u32(sf::SEQUENCE, 1).unwrap();
        base_payment
            .set_amount(sf::FEE, STAmount::xrp(12).unwrap())
            .unwrap();
        base_payment
            .set_amount(sf::AMOUNT, STAmount::xrp(50_000_000).unwrap())
            .unwrap();

        // 1. Full Payment + tesSUCCESS (0) -> delivered_amount == Amount
        let mut meta_ok = STObject::new();
        meta_ok.set_u32(sf::TRANSACTION_INDEX, 0).unwrap();
        meta_ok.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
        meta_ok
            .set_array(sf::AFFECTED_NODES, STArray(vec![]))
            .unwrap();
        let p_full = encode_pair(&base_payment, &meta_ok);
        let out_full = format_tx_entry(&header, &Hash256([1u8; 32]), &p_full, false).unwrap();
        assert_eq!(out_full["delivered_amount"], "50000000");
        assert_eq!(out_full["meta"]["delivered_amount"], "50000000");

        let lgr_full = format_ledger_tx_entry(
            &[1u8; 32],
            &p_full,
            SHAMapKind::TransactionWithMeta,
            77,
            500,
            true,
            true,
            false,
        )
        .unwrap();
        assert_eq!(lgr_full["delivered_amount"], "50000000");
        assert_eq!(lgr_full["metaData"]["delivered_amount"], "50000000");

        // 2. Partial Payment WITH DeliveredAmount -> delivered_amount == DeliveredAmount (not Amount!)
        let mut partial_tx = base_payment.clone();
        partial_tx.set_u32(sf::FLAGS, 0x0002_0000).unwrap();
        let mut meta_partial = meta_ok.clone();
        meta_partial
            .set_amount(sf::DELIVERED_AMOUNT, STAmount::xrp(12_345).unwrap())
            .unwrap();
        let p_partial = encode_pair(&partial_tx, &meta_partial);
        let out_partial = format_tx_entry(&header, &Hash256([2u8; 32]), &p_partial, false).unwrap();
        assert_eq!(out_partial["delivered_amount"], "12345");
        assert_eq!(out_partial["meta"]["delivered_amount"], "12345");

        // 3. Partial Payment WITHOUT DeliveredAmount pre-cutoff -> "unavailable"
        let p_unavail = encode_pair(&partial_tx, &meta_ok);
        let out_unavail = format_tx_entry(&header, &Hash256([3u8; 32]), &p_unavail, false).unwrap();
        assert_eq!(out_unavail["delivered_amount"], "unavailable");
        assert_eq!(out_unavail["meta"]["delivered_amount"], "unavailable");

        // 3b. Partial Payment WITHOUT DeliveredAmount at ledger_seq >= 4_594_095 -> tx.Amount
        let post_seq_header = LedgerHeader {
            ledger_seq: 4_594_095,
            close_time: 500,
            validated: true,
            ..Default::default()
        };
        let out_post_seq =
            format_tx_entry(&post_seq_header, &Hash256([4u8; 32]), &p_unavail, false).unwrap();
        assert_eq!(out_post_seq["delivered_amount"], "50000000");

        // 3c. Partial Payment WITHOUT DeliveredAmount at close_time > 446_000_000 -> tx.Amount
        let post_time_header = LedgerHeader {
            ledger_seq: 100,
            close_time: 446_000_001,
            validated: true,
            ..Default::default()
        };
        let out_post_time =
            format_tx_entry(&post_time_header, &Hash256([5u8; 32]), &p_unavail, false).unwrap();
        assert_eq!(out_post_time["delivered_amount"], "50000000");

        // 3d. AccountDelete without DeliveredAmount -> "unavailable"
        let mut acct_del = STObject::new();
        acct_del
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountDelete as u16)
            .unwrap();
        acct_del.set_account(sf::ACCOUNT, src).unwrap();
        acct_del.set_account(sf::DESTINATION, dst).unwrap();
        acct_del.set_u32(sf::SEQUENCE, 1).unwrap();
        acct_del
            .set_amount(sf::FEE, STAmount::xrp(2_000_000).unwrap())
            .unwrap();
        let p_del = encode_pair(&acct_del, &meta_ok);
        let out_del =
            format_tx_entry(&post_seq_header, &Hash256([6u8; 32]), &p_del, false).unwrap();
        assert_eq!(out_del["delivered_amount"], "unavailable");

        // 4. Failed Payment (tecPATH_PARTIAL = 101 != 0) -> delivered_amount MUST be absent!
        let mut meta_tec = meta_ok.clone();
        meta_tec.set_u8(sf::TRANSACTION_RESULT, 101).unwrap();
        let p_tec = encode_pair(&base_payment, &meta_tec);
        let out_tec = format_tx_entry(&header, &Hash256([4u8; 32]), &p_tec, false).unwrap();
        assert!(out_tec.get("delivered_amount").is_none());
        assert!(out_tec["meta"].get("delivered_amount").is_none());
    }

    #[test]
    fn sign_rpc_enforces_strict_seed_s_ed_fee_cap_and_network_id() {
        let tx_template = json!({
            "TransactionType": "Payment",
            "Destination": "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
            "Amount": "1000000",
            "Sequence": 1
        });

        // 1. `seed` parameter MUST reject non-base58 strings (never fall back to brainwallet)
        let err = sign_rpc(
            &json!({ "seed": "not-a-valid-base58-seed", "tx_json": tx_template }),
            None,
            None,
        )
        .unwrap_err();
        assert!(err.message.contains("badSeed"), "unexpected err: {err:?}");

        // 2. `secret` starting with 's' MUST reject typoed seed (never fall back to brainwallet)
        let valid_seed = xrpl_crypto::Seed::from_bytes([0x42; 16]).to_base58();
        assert!(valid_seed.starts_with('s'));
        let mut typo_seed = valid_seed.clone();
        typo_seed.pop();
        typo_seed.push('r');
        let err_typo = sign_rpc(
            &json!({ "secret": typo_seed, "tx_json": tx_template }),
            None,
            None,
        )
        .unwrap_err();
        assert!(err_typo.message.contains("badSeed"));

        // 3. Encode an Ed25519 `sEd...` seed ([0x01, 0xE1, 0x4B] + 16-byte entropy + 4-byte checksum)
        let entropy = [0x77u8; 16];
        let mut raw = Vec::from(ED25519_SEED_PREFIX);
        raw.extend_from_slice(&entropy);
        let chk = xrpl_crypto::sha256(&xrpl_crypto::sha256(&raw));
        raw.extend_from_slice(&chk[..4]);
        let alpha = xrpl_crypto::XRPL_ALPHABET;
        let mut digits = [0u8; 40];
        let mut dlen = 0usize;
        for &b in &raw {
            let mut carry = u32::from(b);
            let mut i = 0usize;
            while i < dlen || carry != 0 {
                let idx = digits.len() - 1 - i;
                carry += 256 * u32::from(digits[idx]);
                digits[idx] = (carry % 58) as u8;
                carry /= 58;
                i += 1;
            }
            dlen = i;
        }
        let s_ed: String = digits[digits.len() - dlen..]
            .iter()
            .map(|&d| alpha[usize::from(d)] as char)
            .collect();
        assert!(s_ed.starts_with("sEd"), "encoded={s_ed}");

        // Rejects explicit secp256k1 on sEd...
        let err_kt = sign_rpc(
            &json!({ "seed": s_ed, "key_type": "secp256k1", "tx_json": tx_template }),
            None,
            None,
        )
        .unwrap_err();
        assert!(err_kt.message.contains("Ed25519"));

        // Defaults to Ed25519 when key_type omitted on sEd... and matches exact entropy derivation
        let ok_sed = sign_rpc(
            &json!({ "seed": s_ed, "tx_json": tx_template }),
            None,
            Some(21337),
        )
        .unwrap();
        let expected_acct = xrpl_crypto::Seed::from_bytes(entropy)
            .derive_account_keypair(xrpl_crypto::KeyType::Ed25519)
            .unwrap()
            .0
            .account_id()
            .to_base58();
        assert_eq!(ok_sed["tx_json"]["Account"], expected_acct);
        assert_eq!(ok_sed["tx_json"]["NetworkID"], 21337);

        // 4. Rejects Fee > 1_000_000 drops unless max_fee_drops overrides
        let mut high_fee_tx = tx_template;
        high_fee_tx["Fee"] = json!("2000000");
        let err_fee = sign_rpc(
            &json!({ "seed": valid_seed, "tx_json": high_fee_tx }),
            None,
            None,
        )
        .unwrap_err();
        assert!(err_fee.message.contains("exceeds safety cap"));

        let ok_override = sign_rpc(
            &json!({ "seed": valid_seed, "max_fee_drops": 2_500_000, "tx_json": high_fee_tx }),
            None,
            Some(0),
        )
        .unwrap();
        assert_eq!(ok_override["status"], "success");
        assert!(ok_override["tx_json"].get("NetworkID").is_none());

        // 5. DeliverMax alias normalization & conflict rejection
        let deliver_max_only = json!({
            "TransactionType": "Payment",
            "Destination": "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
            "DeliverMax": "123456",
            "Sequence": 1,
            "Fee": "12",
        });
        let ok_dm = sign_rpc(
            &json!({ "seed": valid_seed, "tx_json": deliver_max_only }),
            None,
            None,
        )
        .unwrap();
        assert_eq!(ok_dm["tx_json"]["Amount"], "123456");
        assert!(ok_dm["tx_json"].get("DeliverMax").is_none());

        let conflicting_dm = json!({
            "TransactionType": "Payment",
            "Destination": "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe",
            "Amount": "123456",
            "DeliverMax": "654321",
            "Sequence": 1,
            "Fee": "12",
        });
        let err_dm = sign_rpc(
            &json!({ "seed": valid_seed, "tx_json": conflicting_dm }),
            None,
            None,
        )
        .unwrap_err();
        assert!(err_dm.message.contains("DeliverMax"));
    }

    #[test]
    fn rpc_api_v2_envelopes_ctid_iso_and_deliver_max() {
        assert_eq!(ripple_epoch_to_iso(0), "2000-01-01T00:00:00Z");
        assert_eq!(ripple_epoch_to_iso(86_400), "2000-01-02T00:00:00Z");
        assert_eq!(
            format_ctid(0x03B9_ACA0, 0x0007, 0x0000).as_deref(),
            Some("C3B9ACA000070000")
        );
        assert_eq!(parse_api_version(&json!({})).unwrap(), 1);
        assert_eq!(parse_api_version(&json!({"api_version": 2})).unwrap(), 2);
        assert!(parse_api_version(&json!({"api_version": 3})).is_err());

        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        tx.set_account(sf::ACCOUNT, AccountId([0x11; 20])).unwrap();
        tx.set_account(sf::DESTINATION, AccountId([0x22; 20]))
            .unwrap();
        tx.set_amount(sf::AMOUNT, STAmount::xrp(500_000).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();

        let mut meta = STObject::new();
        meta.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
        meta.set_u32(sf::TRANSACTION_INDEX, 7).unwrap();
        meta.set_array(sf::AFFECTED_NODES, STArray::new()).unwrap();

        let mut payload = Vec::new();
        xrpl_codec::write_vl(&serialize(&tx).unwrap(), &mut payload).unwrap();
        xrpl_codec::write_vl(&serialize(&meta).unwrap(), &mut payload).unwrap();

        let header = LedgerHeader {
            ledger_seq: 100_000_000,
            close_time: 86_400,
            hash: [0xAA; 32],
            ..LedgerHeader::default()
        };

        // API v2 JSON `tx` response
        let v2_json =
            format_tx_entry_versioned(&header, &Hash256([0x55; 32]), &payload, false, 2, 0)
                .unwrap();
        assert_eq!(v2_json["status"], "success");
        assert_eq!(v2_json["close_time_iso"], "2000-01-02T00:00:00Z");
        assert_eq!(v2_json["ledger_hash"], hex::encode_upper([0xAA; 32]));
        assert!(v2_json["ctid"].as_str().unwrap().starts_with('C'));
        assert_eq!(v2_json["tx_json"]["DeliverMax"], "500000");
        assert!(v2_json["tx_json"].get("Amount").is_none());
        assert!(v2_json["tx_json"].get("delivered_amount").is_none());
        assert_eq!(v2_json["meta"]["delivered_amount"], "500000");

        // API v2 binary `tx` response
        let v2_bin =
            format_tx_entry_versioned(&header, &Hash256([0x55; 32]), &payload, true, 2, 0).unwrap();
        assert!(v2_bin.get("tx_blob").is_some());
        assert!(v2_bin.get("meta_blob").is_some());
        assert!(v2_bin.get("tx").is_none());
        assert_eq!(v2_bin["close_time_iso"], "2000-01-02T00:00:00Z");

        // API v2 `ledger(expand: true)` entry
        let lgr_v2 = format_ledger_tx_entry_versioned(
            &[0x55; 32],
            &payload,
            SHAMapKind::TransactionWithMeta,
            100_000_000,
            86_400,
            true,
            true,
            false,
            2,
            0,
        )
        .unwrap();
        assert_eq!(lgr_v2["tx_json"]["DeliverMax"], "500000");
        assert_eq!(lgr_v2["meta"]["delivered_amount"], "500000");
        assert!(lgr_v2.get("metaData").is_none());
    }

    #[test]
    fn account_lines_objects_pagination_and_account_info_signer_lists() {
        let acct = AccountId([0x11; 20]);
        let mut state_map = SHAMap::new(SHAMapKind::State);

        let mut acct_sle = STObject::new();
        acct_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        acct_sle.set_account(sf::ACCOUNT, acct).unwrap();
        acct_sle
            .set_amount(sf::BALANCE, STAmount::xrp(10_000_000).unwrap())
            .unwrap();
        acct_sle
            .set_u32(
                sf::FLAGS,
                LSF_DEFAULT_RIPPLE | LSF_ALLOW_TRUST_LINE_CLAWBACK | LSF_DISALLOW_INCOMING_CHECK,
            )
            .unwrap();
        acct_sle.set_u32(sf::SEQUENCE, 1).unwrap();
        acct_sle.set_u32(sf::OWNER_COUNT, 7).unwrap();
        state_map
            .put(
                *Keylet::account(&acct).key.as_bytes(),
                serialize(&acct_sle).unwrap(),
            )
            .unwrap();

        let mut sl_sle = STObject::new();
        sl_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::SignerList.as_u16())
            .unwrap();
        sl_sle.set_u32(sf::SIGNER_QUORUM, 2).unwrap();
        sl_sle.set_u32(sf::SIGNER_LIST_ID, 0).unwrap();
        state_map
            .put(
                *Keylet::signers(&acct).key.as_bytes(),
                serialize(&sl_sle).unwrap(),
            )
            .unwrap();

        // Create 7 RippleState trustlines split across 2 owner-directory pages (4 + 3).
        let usd = Currency::from_iso("USD").unwrap();
        let mut page0_keys = Vec::new();
        let mut page1_keys = Vec::new();
        for i in 0u8..7 {
            let peer = AccountId([0x20 + i; 20]);
            let line_key = Hash256([0xA0 + i; 32]);
            let mut rs = STObject::new();
            rs.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
                .unwrap();
            rs.set_amount(
                sf::LOW_LIMIT,
                STAmount::iou_from_u64(1000, 0, false, usd, acct).unwrap(),
            )
            .unwrap();
            rs.set_amount(sf::HIGH_LIMIT, STAmount::zero_iou(usd, peer).unwrap())
                .unwrap();
            rs.set_amount(
                sf::BALANCE,
                STAmount::iou_from_u64(u64::from(i + 1), 0, false, usd, acct).unwrap(),
            )
            .unwrap();
            state_map
                .put(*line_key.as_bytes(), serialize(&rs).unwrap())
                .unwrap();
            if i < 4 {
                page0_keys.push(line_key);
            } else {
                page1_keys.push(line_key);
            }
        }

        let root_dir_key = Keylet::owner_dir(&acct).key;
        let page1_dir_key = Keylet::page(root_dir_key, 1).key;

        let mut dir0 = STObject::new();
        dir0.set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::DirectoryNode.as_u16(),
        )
        .unwrap();
        dir0.set_account(sf::OWNER, acct).unwrap();
        dir0.set_h256(sf::ROOT_INDEX, root_dir_key).unwrap();
        dir0.set_u64(sf::INDEX_NEXT, 1).unwrap();
        dir0.set_vector256(sf::INDEXES, page0_keys).unwrap();
        state_map
            .put(*root_dir_key.as_bytes(), serialize(&dir0).unwrap())
            .unwrap();

        let mut dir1 = STObject::new();
        dir1.set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::DirectoryNode.as_u16(),
        )
        .unwrap();
        dir1.set_account(sf::OWNER, acct).unwrap();
        dir1.set_h256(sf::ROOT_INDEX, root_dir_key).unwrap();
        dir1.set_u64(sf::INDEX_PREVIOUS, 0).unwrap();
        dir1.set_vector256(sf::INDEXES, page1_keys).unwrap();
        state_map
            .put(*page1_dir_key.as_bytes(), serialize(&dir1).unwrap())
            .unwrap();

        let snap = LedgerSnapshot {
            header: LedgerHeader {
                ledger_seq: 42,
                validated: true,
                ..LedgerHeader::default()
            },
            state_map,
            tx_map: SHAMap::new(SHAMapKind::TransactionWithMeta),
        };

        // 1. account_lines pagination (limit 3 across 7 lines -> 3 + 3 + 1)
        let mut collected_peers = Vec::new();
        let mut marker: Option<Value> = None;
        let mut pages = 0usize;
        loop {
            let mut req = json!({ "account": acct.to_base58(), "limit": 3 });
            if let Some(m) = marker.take() {
                req["marker"] = m;
            }
            let res = account_lines(&snap, &req).unwrap();
            assert_eq!(res["limit"], 3);
            let lines = res["lines"].as_array().unwrap();
            for l in lines {
                collected_peers.push(l["account"].as_str().unwrap().to_owned());
            }
            pages += 1;
            if let Some(m) = res.get("marker") {
                marker = Some(m.clone());
            } else {
                break;
            }
        }
        assert_eq!(pages, 3);
        assert_eq!(collected_peers.len(), 7);
        assert_eq!(
            collected_peers.iter().collect::<HashSet<_>>().len(),
            7,
            "no duplicate lines across pages"
        );

        // 2. account_objects exact limit (limit 5 -> 5 + 2)
        let obj_p1 =
            account_objects(&snap, &json!({ "account": acct.to_base58(), "limit": 5 })).unwrap();
        assert_eq!(obj_p1["limit"], 5);
        assert_eq!(obj_p1["account_objects"].as_array().unwrap().len(), 5);
        let obj_marker = obj_p1["marker"].as_str().unwrap().to_owned();
        let obj_p2 = account_objects(
            &snap,
            &json!({ "account": acct.to_base58(), "limit": 5, "marker": obj_marker }),
        )
        .unwrap();
        assert_eq!(obj_p2["account_objects"].as_array().unwrap().len(), 2);
        assert!(obj_p2.get("marker").is_none());

        // Malformed marker is rejected
        assert!(account_lines(
            &snap,
            &json!({ "account": acct.to_base58(), "marker": "bad" })
        )
        .is_err());
        assert!(account_objects(
            &snap,
            &json!({ "account": acct.to_base58(), "marker": "bad" })
        )
        .is_err());

        // 3. account_info flags (all 15) + signer_lists in API v1 and v2
        let info_v1 = unwrap_no_miss(account_info_read(
            &snap,
            &json!({ "account": acct.to_base58(), "signer_lists": true }),
        ))
        .unwrap();
        assert_eq!(info_v1["account_flags"].as_object().unwrap().len(), 15);
        assert_eq!(info_v1["account_flags"]["defaultRipple"], true);
        assert_eq!(info_v1["account_flags"]["allowTrustLineClawback"], true);
        assert_eq!(info_v1["account_flags"]["disallowIncomingCheck"], true);
        assert_eq!(info_v1["account_flags"]["noFreeze"], false);
        assert_eq!(
            info_v1["account_data"]["signer_lists"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert!(info_v1.get("signer_lists").is_none());

        let info_v2 = unwrap_no_miss(account_info_read(
            &snap,
            &json!({ "account": acct.to_base58(), "signer_lists": true, "api_version": 2 }),
        ))
        .unwrap();
        assert_eq!(info_v2["signer_lists"].as_array().unwrap().len(), 1);
        assert!(info_v2["account_data"].get("signer_lists").is_none());
    }

    #[test]
    fn fast_format_ripple_state_matches_full_codec() {
        let low = AccountId([0x11; 20]);
        let high = AccountId([0x22; 20]);
        let other = AccountId([0x33; 20]);
        let usd = Currency::from_iso("USD").unwrap();

        let mut rs = STObject::new();
        rs.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
            .unwrap();
        rs.set_u32(
            sf::FLAGS,
            0x0010_0000 | 0x0080_0000, // low no_ripple + high freeze
        )
        .unwrap();
        rs.set_u32(sf::LOW_QUALITY_IN, 100).unwrap();
        rs.set_u32(sf::LOW_QUALITY_OUT, 200).unwrap();
        rs.set_u32(sf::HIGH_QUALITY_IN, 300).unwrap();
        rs.set_u32(sf::HIGH_QUALITY_OUT, 400).unwrap();
        rs.set_amount(
            sf::LOW_LIMIT,
            STAmount::iou_from_u64(5000, 0, false, usd, low).unwrap(),
        )
        .unwrap();
        rs.set_amount(
            sf::HIGH_LIMIT,
            STAmount::iou_from_u64(2500, 0, false, usd, high).unwrap(),
        )
        .unwrap();
        let mut acct_one = [0u8; 20];
        acct_one[19] = 1;
        rs.set_amount(
            sf::BALANCE,
            STAmount::iou_from_u64(12345, -2, false, usd, AccountId(acct_one)).unwrap(),
        )
        .unwrap();

        let raw = serialize(&rs).unwrap();
        let decoded = deserialize(&raw).unwrap();

        let low_line = format_ripple_state(&decoded, low, None).unwrap();
        let high_line = format_ripple_state(&decoded, high, None).unwrap();
        assert_eq!(low_line["balance"], "123.45");
        assert_eq!(low_line["limit"], "5000");
        assert_eq!(low_line["limit_peer"], "2500");
        assert_eq!(high_line["balance"], "-123.45");
        assert_eq!(high_line["limit"], "2500");
        assert_eq!(high_line["limit_peer"], "5000");

        assert_eq!(
            fast_format_ripple_state(&raw, low, None),
            Some(Some(low_line))
        );
        assert_eq!(
            fast_format_ripple_state(&raw, high, None),
            Some(Some(high_line))
        );
        assert_eq!(
            fast_format_ripple_state(&raw, low, Some(high)),
            Some(format_ripple_state(&decoded, low, Some(high)))
        );
        assert_eq!(fast_format_ripple_state(&raw, low, Some(other)), Some(None));

        // Zero balance must format as "0" (never "-0" or "0/USD/...") from both perspectives.
        let mut rs_zero = rs.clone();
        rs_zero
            .set_amount(
                sf::BALANCE,
                STAmount::iou_from_u64(0, 0, false, usd, AccountId(acct_one)).unwrap(),
            )
            .unwrap();
        let raw_zero = serialize(&rs_zero).unwrap();
        let decoded_zero = deserialize(&raw_zero).unwrap();
        let zero_low = format_ripple_state(&decoded_zero, low, None).unwrap();
        let zero_high = format_ripple_state(&decoded_zero, high, None).unwrap();
        assert_eq!(zero_low["balance"], "0");
        assert_eq!(zero_high["balance"], "0");
        assert_eq!(
            fast_format_ripple_state(&raw_zero, low, None),
            Some(Some(zero_low))
        );
        assert_eq!(
            fast_format_ripple_state(&raw_zero, high, None),
            Some(Some(zero_high))
        );

        // Negative stored balance flips sign cleanly for the high account.
        let mut rs_neg = rs.clone();
        rs_neg
            .set_amount(
                sf::BALANCE,
                STAmount::iou_from_u64(12345, -2, true, usd, AccountId(acct_one)).unwrap(),
            )
            .unwrap();
        let raw_neg = serialize(&rs_neg).unwrap();
        let decoded_neg = deserialize(&raw_neg).unwrap();
        let neg_low = format_ripple_state(&decoded_neg, low, None).unwrap();
        let neg_high = format_ripple_state(&decoded_neg, high, None).unwrap();
        assert_eq!(neg_low["balance"], "-123.45");
        assert_eq!(neg_high["balance"], "123.45");
        assert_eq!(
            fast_format_ripple_state(&raw_neg, low, None),
            Some(Some(neg_low))
        );
        assert_eq!(
            fast_format_ripple_state(&raw_neg, high, None),
            Some(Some(neg_high))
        );

        // Extreme scientific-notation exponents and zero limits must format numerically.
        let mut rs_sci = rs.clone();
        rs_sci
            .set_amount(
                sf::LOW_LIMIT,
                STAmount::iou_from_u64(0, 0, false, usd, low).unwrap(),
            )
            .unwrap();
        rs_sci
            .set_amount(
                sf::BALANCE,
                STAmount::iou_from_u64(1_000_000_000_000_000, -96, false, usd, AccountId(acct_one))
                    .unwrap(),
            )
            .unwrap();
        let raw_sci = serialize(&rs_sci).unwrap();
        let decoded_sci = deserialize(&raw_sci).unwrap();
        let sci_low = format_ripple_state(&decoded_sci, low, None).unwrap();
        let sci_high = format_ripple_state(&decoded_sci, high, None).unwrap();
        assert_eq!(sci_low["limit"], "0");
        assert_eq!(sci_low["balance"], "1000000000000000e-96");
        assert_eq!(sci_high["balance"], "-1000000000000000e-96");
        assert_eq!(
            fast_format_ripple_state(&raw_sci, low, None),
            Some(Some(sci_low))
        );
        assert_eq!(
            fast_format_ripple_state(&raw_sci, high, None),
            Some(Some(sci_high))
        );

        // Non-RippleState entry must return Some(None) without fallback.
        let mut acct_root = STObject::new();
        acct_root
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        let raw_acct = serialize(&acct_root).unwrap();
        assert_eq!(fast_format_ripple_state(&raw_acct, low, None), Some(None));

        // Malformed / truncated / trailing garbage must return None (triggering full codec).
        let mut truncated = raw.clone();
        truncated.pop();
        assert_eq!(fast_format_ripple_state(&truncated, low, None), None);

        let mut trailing = raw.clone();
        trailing.extend_from_slice(&[0x71, 0x05, 0xAA]); // truncated VL field
        assert_eq!(fast_format_ripple_state(&trailing, low, None), None);

        // Duplicate / out-of-order field must return None (triggering full codec rejection).
        let mut dup = raw.clone();
        dup.extend_from_slice(&[0x22, 0x00, 0x00, 0x00, 0x00]); // duplicate FLAGS (type 2, field 2)
        assert_eq!(fast_format_ripple_state(&dup, low, None), None);
    }
}
