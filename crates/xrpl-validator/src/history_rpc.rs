//! Bounded history RPCs over complete local snapshots and lock-free read views.

use std::collections::{HashMap, HashSet, VecDeque};
use std::ops::Deref;
use std::sync::{Arc, RwLock};

use serde_json::{json, Value};
use xrpl_bonneville::StateSnapshot;
use xrpl_codec::{
    deserialize, read_vl, sf, stobject_to_json, Currency, Issue, LedgerEntryType, STAmount,
    STObject, STValue,
};
use xrpl_crypto::{AccountId, Hash256};
use xrpl_nodestore::{load_ledger_header_and_tx_map, LedgerSnapshot, NodeStore};
use xrpl_shamap::{LedgerHeader, SHAMap, SHAMapKind};
use xrpl_tx_engine::flags::{
    LSF_DEFAULT_RIPPLE, LSF_DEPOSIT_AUTH, LSF_DISABLE_MASTER, LSF_DISALLOW_XRP, LSF_GLOBAL_FREEZE,
    LSF_NO_FREEZE, LSF_PASSWORD_SPENT, LSF_REQUIRE_AUTH, LSF_REQUIRE_DEST_TAG,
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

fn parse_book_offers_params(params: &Value) -> Result<(Keylet, Keylet, usize), RpcError> {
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
    let domain = parse_domain(params)?;
    let lim = limit(params, 400)?;
    let book_base = Keylet::book(&taker_pays, &taker_gets, domain);
    let book_end = Keylet::next(&book_base);
    Ok((book_base, book_end, lim))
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

fn format_account_info(sle: &STObject, key: &Hash256) -> Result<(Value, Value), RpcError> {
    let flags = sle.get_u32(&sf::FLAGS).unwrap_or(0);
    let mut acct_data = stobject_to_json(sle).map_err(syntax)?;
    if let Some(m) = acct_data.as_object_mut() {
        m.insert("index".to_owned(), Value::String(key.to_string()));
    }
    let account_flags = json!({
        "defaultRipple": (flags & LSF_DEFAULT_RIPPLE) != 0,
        "depositAuth": (flags & LSF_DEPOSIT_AUTH) != 0,
        "disableMasterKey": (flags & LSF_DISABLE_MASTER) != 0,
        "disallowIncomingXRP": (flags & LSF_DISALLOW_XRP) != 0,
        "globalFreeze": (flags & LSF_GLOBAL_FREEZE) != 0,
        "noFreeze": (flags & LSF_NO_FREEZE) != 0,
        "passwordSpent": (flags & LSF_PASSWORD_SPENT) != 0,
        "requireAuthorization": (flags & LSF_REQUIRE_AUTH) != 0,
        "requireDestinationTag": (flags & LSF_REQUIRE_DEST_TAG) != 0,
    });
    Ok((acct_data, account_flags))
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
    let balance_str = match sle.get_amount(&sf::BALANCE) {
        Some(amt) => {
            let raw = amt.to_string();
            if is_low || raw == "0" {
                raw
            } else if let Some(stripped) = raw.strip_prefix('-') {
                stripped.to_owned()
            } else {
                format!("-{raw}")
            }
        }
        None => "0".to_owned(),
    };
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
        .map_or_else(|| "0".to_owned(), |a| a.to_string());
    let limit_peer_str = sle
        .get_amount(peer_limit_field)
        .map_or_else(|| "0".to_owned(), |a| a.to_string());
    let no_ripple = (flags & if is_low { 0x0010_0000 } else { 0x0020_0000 }) != 0;
    let no_ripple_peer = (flags & if is_low { 0x0020_0000 } else { 0x0010_0000 }) != 0;
    let freeze = (flags & if is_low { 0x0040_0000 } else { 0x0080_0000 }) != 0;
    let freeze_peer = (flags & if is_low { 0x0080_0000 } else { 0x0040_0000 }) != 0;
    let mut entry = json!({
        "account": peer.to_base58(),
        "balance": balance_str,
        "currency": format_currency(&currency),
        "limit": limit_str,
        "limit_peer": limit_peer_str,
        "quality_in": sle.get_u32(qin_field).unwrap_or(0),
        "quality_out": sle.get_u32(qout_field).unwrap_or(0),
    });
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
    Some(entry)
}

// ---------------------------------------------------------------------------
// Generic StateRead RPC implementations
// ---------------------------------------------------------------------------

fn walk_owner_directory_read<S: StateRead>(
    state: &S,
    account: AccountId,
    max_items: usize,
) -> Result<Vec<(Hash256, STObject)>, ReadErr> {
    let root_key = Keylet::owner_dir(&account).key;
    let mut page_idx = 0u64;
    let mut visited = HashSet::new();
    let mut out = Vec::new();
    for _ in 0..256 {
        if !visited.insert(page_idx) {
            break;
        }
        let page_key = if page_idx == 0 {
            root_key
        } else {
            Keylet::page(root_key, page_idx).key
        };
        let Some(dir) = state.get_sle(&page_key.0)? else {
            break;
        };
        if let Some(indexes) = dir.get_vector256(&sf::INDEXES) {
            for key in indexes {
                if out.len() >= max_items {
                    return Ok(out);
                }
                if let Some(sle) = state.get_sle(&key.0)? {
                    out.push((*key, sle));
                }
            }
        }
        match dir.get_u64(&sf::INDEX_NEXT) {
            Some(next) if next != 0 => page_idx = next,
            _ => break,
        }
    }
    Ok(out)
}

fn account_info_read<S: StateRead>(state: &S, params: &Value) -> Result<Value, ReadErr> {
    let keylet = parse_account_info_key(params)?;
    let sle = state
        .get_sle(&keylet.key.0)?
        .ok_or_else(|| RpcError::act_not_found("Account not found."))?;
    let (acct_data, account_flags) = format_account_info(&sle, &keylet.key)?;
    let header = state.header();
    Ok(json!({
        "status": "success",
        "account_data": acct_data,
        "account_flags": account_flags,
        "validated": state.validated(),
        "ledger_index": header.ledger_seq,
        "ledger_hash": hex::encode_upper(header.hash),
    }))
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

fn account_objects_read<S: StateRead>(state: &S, params: &Value) -> Result<Value, ReadErr> {
    let account = parse_account(params.get("account"), "account")?;
    if state.get_raw(&Keylet::account(&account).key.0)?.is_none() {
        return Err(RpcError::act_not_found("Account not found.").into());
    }
    let filter = parse_type_filter(params)?;
    let lim = limit(params, 400)?;
    let owned = walk_owner_directory_read(state, account, lim.saturating_mul(2).max(400))?;
    let mut objects = Vec::new();
    for (key, sle) in owned {
        if let Some(expected_type) = filter {
            if sle.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(expected_type.as_u16()) {
                continue;
            }
        }
        let mut obj = stobject_to_json(&sle).map_err(syntax)?;
        obj["index"] = json!(hex::encode_upper(key.as_bytes()));
        objects.push(obj);
        if objects.len() >= lim {
            break;
        }
    }
    let header = state.header();
    Ok(json!({
        "status": "success",
        "account": account.to_base58(),
        "account_objects": objects,
        "ledger_hash": header.hash256().to_string(),
        "ledger_index": header.ledger_seq,
        "validated": state.validated(),
    }))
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
    let lim = limit(params, 400)?;
    let owned = walk_owner_directory_read(state, account, 2048)?;
    let mut lines = Vec::new();
    for (_key, sle) in owned {
        if let Some(entry) = format_ripple_state(&sle, account, peer_filter) {
            lines.push(entry);
            if lines.len() >= lim {
                break;
            }
        }
    }
    let header = state.header();
    Ok(json!({
        "status": "success",
        "account": account.to_base58(),
        "lines": lines,
        "ledger_hash": header.hash256().to_string(),
        "ledger_index": header.ledger_seq,
        "validated": state.validated(),
    }))
}

fn book_offers_read<S: StateRead>(state: &S, params: &Value) -> Result<Value, ReadErr> {
    let (book_base, book_end, lim) = parse_book_offers_params(params)?;
    let mut offers = Vec::new();
    let mut next_key = if state.get_raw(&book_base.key.0)?.is_some() {
        Some(book_base.key.0)
    } else {
        state.succ(&book_base.key.0, Some(&book_end.key.0))?
    };
    let mut dirs_scanned = 0usize;
    while let Some(dir_key) = next_key {
        if dir_key >= book_end.key.0 || offers.len() >= lim || dirs_scanned >= MAX_BOOK_DIRS {
            break;
        }
        dirs_scanned += 1;
        if let Some(dir) = state.get_sle(&dir_key)? {
            if dir.get_u16(&sf::LEDGER_ENTRY_TYPE) == Some(LedgerEntryType::DirectoryNode.as_u16())
            {
                if let Some(indexes) = dir.get_vector256(&sf::INDEXES) {
                    for offer_key in indexes {
                        if offers.len() >= lim {
                            break;
                        }
                        if let Some(offer) = state.get_sle(&offer_key.0)? {
                            let mut obj = stobject_to_json(&offer).map_err(syntax)?;
                            obj["index"] = json!(hex::encode_upper(offer_key.as_bytes()));
                            offers.push(obj);
                        }
                    }
                }
            }
        }
        if offers.len() >= lim {
            break;
        }
        next_key = state.succ(&dir_key, Some(&book_end.key.0))?;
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

/// Lock-free `account_lines` served directly from an immutable Bonneville [`StateSnapshot`].
pub(crate) fn account_lines_from_snapshot(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    unwrap_no_miss(account_lines_read(
        &SnapshotView(header, snap, validated),
        params,
    ))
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
    let (book_base, book_end, _lim) = match parse_book_offers_params(params) {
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

fn affects(meta: &STObject, account: AccountId) -> bool {
    meta.get_array(&sf::AFFECTED_NODES)
        .into_iter()
        .flat_map(|arr| arr.iter())
        .any(|(kind, node)| {
            let field = if *kind == sf::CREATED_NODE {
                sf::NEW_FIELDS
            } else {
                sf::FINAL_FIELDS
            };
            node.get_object(&field).is_some_and(|fields| {
                fields.iter().any(|(field, value)| match value {
                    STValue::Account(Some(id)) => *id == account,
                    STValue::Amount(STAmount::Iou { issuer, .. })
                        if [
                            sf::LOW_LIMIT,
                            sf::HIGH_LIMIT,
                            sf::TAKER_PAYS,
                            sf::TAKER_GETS,
                        ]
                        .contains(field) =>
                    {
                        *issuer == account
                    }
                    STValue::Hash192(id) if *field == sf::MPTOKEN_ISSUANCE_ID => {
                        id.as_bytes()[4..] == account.as_bytes()[..]
                    }
                    _ => false,
                })
            })
        })
}

struct AccountTxParams<'a> {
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
    let lim = limit(params, 100)?;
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
    let start = bound("ledger_index_min", oldest.max(end.saturating_sub(255)))?;
    if start > end || end - start >= 256 {
        return Err(RpcError::invalid_params(
            "account_tx requires a range of at most 256 ledgers",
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

fn account_tx_scan<FLoad>(
    p: &AccountTxParams<'_>,
    mut load_tx_map: FLoad,
) -> Result<Value, RpcError>
where
    FLoad: FnMut(u32, &mut dyn FnMut(&SHAMap) -> Result<(), RpcError>) -> Result<(), RpcError>,
{
    let mut result = json!({"status": "success", "account": p.address, "ledger_index_min": p.start,
        "ledger_index_max": p.end, "validated": true, "limit": p.lim});
    let mut txs = Vec::new();
    let mut last = None;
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
        load_tx_map(seq, &mut |tx_map| {
            let mut matches = Vec::new();
            for (key, mut bytes) in tx_map.iter() {
                let tx = read_vl(&mut bytes).map_err(syntax)?;
                let raw = read_vl(&mut bytes).map_err(syntax)?;
                let meta = deserialize(raw).map_err(syntax)?;
                let index = meta
                    .get_u32(&sf::TRANSACTION_INDEX)
                    .ok_or_else(|| syntax("missing transaction index"))?;
                if p.marker.is_some_and(|(s, i)| {
                    s == seq && if p.forward { index <= i } else { index >= i }
                }) || !affects(&meta, p.account)
                {
                    continue;
                }
                matches.push((index, key, tx, raw, meta));
            }
            matches.sort_unstable_by_key(|item| if p.forward { item.0 } else { !item.0 });
            for (index, key, tx, raw, meta) in matches {
                if txs.len() == p.lim {
                    result["marker"] = last.take().expect("at least one result");
                    hit_limit = true;
                    break;
                }
                let hash = hex::encode_upper(key);
                let mut entry = json!({"hash": hash, "ledger_index": seq, "validated": true});
                if p.binary {
                    entry["tx_blob"] = json!(hex::encode_upper(tx));
                    entry["meta"] = json!(hex::encode_upper(raw));
                } else {
                    let mut tx =
                        stobject_to_json(&deserialize(tx).map_err(syntax)?).map_err(syntax)?;
                    tx["hash"] = json!(hash);
                    tx["ledger_index"] = json!(seq);
                    entry["tx"] = tx;
                    entry["meta"] = stobject_to_json(&meta).map_err(syntax)?;
                }
                txs.push(entry);
                last = Some(json!({"ledger": seq, "seq": index}));
            }
            Ok(())
        })?;
    }
    result["transactions"] = json!(txs);
    Ok(result)
}

pub(crate) fn account_tx(manager: &mut LedgerManager, params: &Value) -> Result<Value, RpcError> {
    let p = parse_account_tx_params(manager.validated_seq_bounds(), params)?;
    if (p.start..=p.end).any(|seq| !manager.is_seq_validated(seq)) {
        return Err(RpcError::lgr_not_found(
            "requested validated history is not complete locally",
        ));
    }
    account_tx_scan(&p, |seq, visit| {
        let snap = manager
            .get_snapshot_by_seq(seq)
            .map_err(syntax)?
            .ok_or_else(|| RpcError::lgr_not_found("validated ledger is not available"))?;
        visit(&snap.tx_map)
    })
}

/// Off-loop `account_tx` served directly from `TxLedgerStore` (`&dyn NodeStore`) and
/// [`RecentTxCache`] without touching the consensus loop or hydrating `state_map`.
pub(crate) fn account_tx_from_store(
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
    account_tx_scan(&p, |seq, visit| {
        let ledger_hash = *seq_to_hash
            .get(&seq)
            .ok_or_else(|| RpcError::lgr_not_found("validated ledger is not available"))?;
        let cached = if let Some(entry) = cache.get_ledger(&ledger_hash) {
            entry
        } else {
            let (header, tx_map) = load_ledger_header_and_tx_map(store, &ledger_hash.0)
                .map_err(syntax)?
                .ok_or_else(|| RpcError::lgr_not_found("validated ledger is not available"))?;
            cache.insert(ledger_hash, header, tx_map)
        };
        visit(&cached.tx_map)
    })
}

fn format_tx_entry(
    header: &LedgerHeader,
    tx_hash: &Hash256,
    mut bytes: &[u8],
    binary: bool,
) -> Result<Value, RpcError> {
    let raw_tx = read_vl(&mut bytes).map_err(syntax)?;
    let raw_meta = read_vl(&mut bytes).map_err(syntax)?;
    let hash_str = hex::encode_upper(tx_hash.as_bytes());
    let seq = header.ledger_seq;
    if binary {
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
    let meta_obj = deserialize(raw_meta).map_err(syntax)?;
    let mut out = stobject_to_json(&tx_obj).map_err(syntax)?;
    out["status"] = json!("success");
    out["hash"] = json!(hash_str);
    out["ledger_index"] = json!(seq);
    out["date"] = json!(header.close_time);
    out["meta"] = stobject_to_json(&meta_obj).map_err(syntax)?;
    out["validated"] = json!(true);
    Ok(out)
}

/// Implements `tx` lookup by transaction hash across local validated ledger snapshots.
pub(crate) fn tx_lookup(manager: &mut LedgerManager, params: &Value) -> Result<Value, RpcError> {
    let (tx_hash, binary) = parse_tx_lookup_params(params)?;
    let (oldest, latest) = manager.validated_seq_bounds();
    if oldest == 0 {
        return Err(RpcError::txn_not_found("Transaction not found."));
    }
    let scan_min = oldest.max(latest.saturating_sub(511));
    for seq in (scan_min..=latest).rev() {
        let Some(snap) = manager.get_snapshot_by_seq(seq).map_err(syntax)? else {
            continue;
        };
        if let Some(bytes) = snap.tx_map.get(&tx_hash.0) {
            return format_tx_entry(&snap.header, &tx_hash, bytes, binary);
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
    let hash_hex = hex::encode_upper(header.hash);
    Some(Ok(json!({
        "status": "success",
        "ledger": {
            "accepted": header.accepted,
            "account_hash": hex::encode_upper(header.account_hash),
            "close_flags": header.close_flags,
            "close_time": header.close_time,
            "close_time_resolution": header.close_time_resolution,
            "closed": true,
            "hash": hash_hex,
            "ledger_hash": hash_hex,
            "ledger_index": header.ledger_seq.to_string(),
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

struct CachedTxLedger {
    header: LedgerHeader,
    tx_map: SHAMap,
    tx_hashes: Vec<[u8; 32]>,
}

struct RecentTxCacheInner {
    ledgers: HashMap<Hash256, Arc<CachedTxLedger>>,
    order: VecDeque<Hash256>,
    tx_index: HashMap<[u8; 32], Hash256>,
}

/// Bounded read-through cache of recent validated `(LedgerHeader, tx_map)` pairs and an
/// O(1) `tx_hash -> ledger_hash` index so `tx` and `ledger(transactions: true)` serve
/// concurrently in RAM without scanning `txs.log` or hopping to `spawn_blocking` on hits.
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
) -> Result<Option<Value>, RpcError> {
    let Some(bytes) = cached.tx_map.get(&tx_hash.0) else {
        return Ok(None);
    };
    format_tx_entry(&cached.header, tx_hash, bytes, binary).map(Some)
}

/// Pure-RAM O(1) `tx` lookup from [`RecentTxCache`]. Returns `None` on cache miss.
pub(crate) fn try_tx_lookup_cached(
    cache: &RecentTxCache,
    params: &Value,
) -> Option<Result<Value, RpcError>> {
    let (tx_hash, binary) = match parse_tx_lookup_params(params) {
        Ok(v) => v,
        Err(e) => return Some(Err(e)),
    };
    let cached = cache.get_ledger_for_tx(&tx_hash.0)?;
    match format_tx_from_cached(&cached, &tx_hash, binary) {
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
    let (tx_hash, binary) = parse_tx_lookup_params(params)?;
    if let Some(cached) = cache.get_ledger_for_tx(&tx_hash.0) {
        if let Some(val) = format_tx_from_cached(&cached, &tx_hash, binary)? {
            return Ok(val);
        }
    }
    for (offset, &(_seq, ledger_hash)) in recent_validated.iter().rev().enumerate() {
        if let Some(entry) = cache.get_ledger(&ledger_hash) {
            if let Some(val) = format_tx_from_cached(&entry, &tx_hash, binary)? {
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
            if let Some(val) = format_tx_from_cached(&cached, &tx_hash, binary)? {
                return Ok(val);
            }
        } else {
            let tmp = CachedTxLedger {
                header,
                tx_map,
                tx_hashes: Vec::new(),
            };
            if let Some(val) = format_tx_from_cached(&tmp, &tx_hash, binary)? {
                return Ok(val);
            }
        }
    }
    Err(RpcError::txn_not_found("Transaction not found."))
}

/// Formats a single transaction entry for `ledger(transactions: true)` using `rippled`'s
/// flat tx + `"metaData"` JSON schema (or hex hash / binary blob when requested).
pub(crate) fn format_ledger_tx_entry(
    key: &[u8; 32],
    payload: &[u8],
    tx_map_kind: SHAMapKind,
    ledger_seq: u32,
    validated: bool,
    expand: bool,
    binary: bool,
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
        item.insert("ledger_index".to_owned(), json!(ledger_seq));
        item.insert("validated".to_owned(), Value::Bool(validated));
        item.insert(
            "tx_blob".to_owned(),
            Value::String(hex::encode_upper(tx_bytes)),
        );
        if let Some(mb) = meta_bytes_opt {
            item.insert("meta".to_owned(), Value::String(hex::encode_upper(mb)));
        }
        Ok(Value::Object(item))
    } else {
        let tx_obj = deserialize(tx_bytes).map_err(syntax)?;
        let mut tx_json = stobject_to_json(&tx_obj).map_err(syntax)?;
        if let Some(m) = tx_json.as_object_mut() {
            m.insert("hash".to_owned(), Value::String(tx_hash_hex));
            m.insert("ledger_index".to_owned(), json!(ledger_seq));
            m.insert("validated".to_owned(), Value::Bool(validated));
            if let Some(mb) = meta_bytes_opt {
                let meta_obj = deserialize(mb).map_err(syntax)?;
                m.insert(
                    "metaData".to_owned(),
                    stobject_to_json(&meta_obj).map_err(syntax)?,
                );
            }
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
        "close_time_resolution".to_owned(),
        json!(header.close_time_resolution),
    );
    ledger_map.insert("closed".to_owned(), Value::Bool(true));
    ledger_map.insert("ledger_hash".to_owned(), Value::String(hash_hex.clone()));
    ledger_map.insert("ledger_index".to_owned(), json!(seq));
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
            txs_json.push(format_ledger_tx_entry(
                key,
                payload,
                tx_map.kind(),
                seq,
                validated,
                expand,
                binary,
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

/// Admin-gated offline/autofill transaction signing (`sign` RPC, matching `rippled`).
///
/// Supports `secret` (base58 family seed or passphrase), `seed`, or `seed_hex` plus optional
/// `key_type` (`secp256k1` default or `ed25519`). Autofills `Account`, `Fee` (12 drops), and
/// `Sequence` (from `state_snap` `AccountRoot` when omitted).
pub fn sign_rpc(
    params: &Value,
    state_snap: Option<(&LedgerHeader, &StateSnapshot)>,
) -> Result<Value, RpcError> {
    let mut tx_json = params
        .get("tx_json")
        .and_then(Value::as_object)
        .cloned()
        .ok_or_else(|| RpcError::invalid_params("Missing `tx_json` object"))?;

    let key_type = match params.get("key_type").and_then(Value::as_str) {
        None | Some("secp256k1") => xrpl_crypto::KeyType::Secp256k1,
        Some("ed25519") => xrpl_crypto::KeyType::Ed25519,
        Some(other) => {
            return Err(RpcError::invalid_params(format!(
                "Unsupported `key_type`: {other}"
            )));
        }
    };

    let seed = if let Some(hex_str) = params.get("seed_hex").and_then(Value::as_str) {
        let bytes = hex::decode(hex_str.trim())
            .map_err(|_| RpcError::invalid_params("Invalid `seed_hex`"))?;
        let arr: [u8; 16] = bytes
            .try_into()
            .map_err(|_| RpcError::invalid_params("`seed_hex` must be 16 bytes (32 hex chars)"))?;
        xrpl_crypto::Seed::from_bytes(arr)
    } else if let Some(s) = params
        .get("secret")
        .or_else(|| params.get("seed"))
        .and_then(Value::as_str)
    {
        let s = s.trim();
        xrpl_crypto::Seed::from_base58(s).unwrap_or_else(|_| xrpl_crypto::Seed::from_passphrase(s))
    } else {
        return Err(RpcError::invalid_params(
            "Missing `secret`, `seed`, or `seed_hex`",
        ));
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

fn amount_to_f64(amt: &STAmount) -> f64 {
    match amt {
        STAmount::Xrp { drops, negative } => {
            let v = (*drops as f64) / 1_000_000.0;
            if *negative { -v } else { v }
        }
        STAmount::Iou { value, .. } => {
            let v = (value.mantissa as f64) * 10f64.powi(i32::from(value.exponent));
            if value.negative { -v } else { v }
        }
        STAmount::Mpt { value, .. } => *value as f64,
    }
}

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
    let dst_amt = xrpl_codec::amount_from_json(dst_amt_val)
        .map_err(|e| ReadErr::Rpc(RpcError::invalid_params(format!("Invalid `destination_amount`: {e}"))))?;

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

pub fn ripple_path_find(snap: &LedgerSnapshot, params: &Value) -> Result<Value, RpcError> {
    unwrap_no_miss(ripple_path_find_impl(snap, params))
}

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
            &store,
            &cache,
            &recent,
            &json!({"account": acct.to_base58(), "limit": 1, "forward": true}),
        )
        .unwrap();
        assert_eq!(p1_res["transactions"].as_array().unwrap().len(), 1);
        assert_eq!(p1_res["transactions"][0]["tx"]["Sequence"], 1);
        assert_eq!(p1_res["marker"], json!({"ledger": 10, "seq": 0}));

        let p2_res = account_tx_from_store(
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
}
