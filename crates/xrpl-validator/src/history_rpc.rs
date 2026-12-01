//! Bounded history RPCs over complete local snapshots.

use std::collections::{HashMap, HashSet, VecDeque};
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

fn syntax(e: impl std::fmt::Display) -> RpcError {
    RpcError::bad_syntax(e.to_string())
}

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

pub(crate) fn ledger_data(snapshot: &LedgerSnapshot, params: &Value) -> Result<Value, RpcError> {
    if params.get("type").is_some() {
        return Err(RpcError::invalid_params(
            "ledger_data type filters are not supported",
        ));
    }
    let binary = flag(params, "binary")?;
    let limit = limit(params, if binary { 256 } else { 128 })?;
    let marker = params
        .get("marker")
        .map(|v| {
            v.as_str()
                .and_then(|s| s.parse::<Hash256>().ok())
                .ok_or_else(|| RpcError::invalid_params("marker must be a 256-bit hex key"))
        })
        .transpose()?;
    let mut entries = snapshot
        .state_map
        .iter()
        .skip_while(|(k, _)| marker.is_some_and(|m| **k <= m.0));
    let mut state = Vec::new();
    let mut last = None;
    for (key, raw) in entries.by_ref().take(limit) {
        let index = hex::encode_upper(key);
        let entry = if binary {
            json!({"index": index, "data": hex::encode_upper(raw)})
        } else {
            let mut entry = stobject_to_json(&deserialize(raw).map_err(syntax)?).map_err(syntax)?;
            entry["index"] = json!(index);
            entry
        };
        last = Some(index);
        state.push(entry);
    }
    let header = &snapshot.header;
    let mut result = json!({"status": "success", "ledger_hash": header.hash256().to_string(),
        "ledger_index": header.ledger_seq, "validated": header.validated, "state": state});
    if marker.is_none() {
        result["ledger"] = if binary {
            json!({"ledger_data": hex::encode_upper(header.encode_raw(false))})
        } else {
            json!({"ledger_hash": header.hash256().to_string(), "ledger_index": header.ledger_seq,
                "account_hash": hex::encode_upper(header.account_hash), "parent_hash": hex::encode_upper(header.parent_hash),
                "transaction_hash": hex::encode_upper(header.tx_hash), "close_time": header.close_time, "closed": true})
        };
    }
    if entries.next().is_some() {
        result["marker"] = json!(last);
    }
    Ok(result)
}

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

pub(crate) fn account_tx(manager: &mut LedgerManager, params: &Value) -> Result<Value, RpcError> {
    let address = params
        .get("account")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::act_malformed("Missing account"))?;
    let account = AccountId::from_base58(address)
        .map_err(|_| RpcError::act_malformed("Malformed account"))?;
    let binary = flag(params, "binary")?;
    let forward = flag(params, "forward")?;
    let limit = limit(params, 100)?;
    let (oldest, latest) = manager.validated_seq_bounds();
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
    if (start..=end).any(|seq| !manager.is_seq_validated(seq)) {
        return Err(RpcError::lgr_not_found(
            "requested validated history is not complete locally",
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
    let mut result = json!({"status": "success", "account": address, "ledger_index_min": start,
        "ledger_index_max": end, "validated": true, "limit": limit});
    let mut txs = Vec::new();
    let mut last = None;
    'ledgers: for step in 0..=end - start {
        let seq = if forward { start + step } else { end - step };
        if marker.is_some_and(|(s, _)| if forward { seq < s } else { seq > s }) {
            continue;
        }
        let snap = manager
            .get_snapshot_by_seq(seq)
            .map_err(syntax)?
            .ok_or_else(|| RpcError::lgr_not_found("validated ledger is not available"))?;
        let mut matches = Vec::new();
        for (key, mut bytes) in snap.tx_map.iter() {
            let tx = read_vl(&mut bytes).map_err(syntax)?;
            let raw = read_vl(&mut bytes).map_err(syntax)?;
            let meta = deserialize(raw).map_err(syntax)?;
            let index = meta
                .get_u32(&sf::TRANSACTION_INDEX)
                .ok_or_else(|| syntax("missing transaction index"))?;
            if marker
                .is_some_and(|(s, i)| s == seq && if forward { index <= i } else { index >= i })
                || !affects(&meta, account)
            {
                continue;
            }
            matches.push((index, key, tx, raw, meta));
        }
        matches.sort_unstable_by_key(|item| if forward { item.0 } else { !item.0 });
        for (index, key, tx, raw, meta) in matches {
            if txs.len() == limit {
                result["marker"] = last.take().expect("at least one result");
                break 'ledgers;
            }
            let hash = hex::encode_upper(key);
            let mut entry = json!({"hash": hash, "ledger_index": seq, "validated": true});
            if binary {
                entry["tx_blob"] = json!(hex::encode_upper(tx));
                entry["meta"] = json!(hex::encode_upper(raw));
            } else {
                let mut tx = stobject_to_json(&deserialize(tx).map_err(syntax)?).map_err(syntax)?;
                tx["hash"] = json!(hash);
                tx["ledger_index"] = json!(seq);
                entry["tx"] = tx;
                entry["meta"] = stobject_to_json(&meta).map_err(syntax)?;
            }
            txs.push(entry);
            last = Some(json!({"ledger": seq, "seq": index}));
        }
    }
    result["transactions"] = json!(txs);
    Ok(result)
}

fn parse_account(val: Option<&Value>, field: &str) -> Result<AccountId, RpcError> {
    let s = val
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::act_malformed(format!("Missing `{field}`")))?;
    AccountId::from_base58(s).map_err(|_| RpcError::act_malformed(format!("Malformed `{field}`")))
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
        if let Some(s) = offer.as_str() {
            return s
                .parse::<Hash256>()
                .map_err(|_| RpcError::invalid_params("offer must be a 256-bit hex hash"));
        }
        let acct = parse_account(offer.get("account"), "offer.account")?;
        let seq = offer
            .get("seq")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| RpcError::invalid_params("offer.seq must be a u32"))?;
        return Ok(Keylet::offer(&acct, seq).key);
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
        if let Some(s) = ticket.as_str() {
            return s
                .parse::<Hash256>()
                .map_err(|_| RpcError::invalid_params("ticket must be a 256-bit hex hash"));
        }
        let acct = parse_account(ticket.get("account"), "ticket.account")?;
        let seq = ticket
            .get("ticket_seq")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| RpcError::invalid_params("ticket.ticket_seq must be a u32"))?;
        return Ok(Keylet::ticket(&acct, seq).key);
    }
    if let Some(escrow) = params.get("escrow") {
        if let Some(s) = escrow.as_str() {
            return s
                .parse::<Hash256>()
                .map_err(|_| RpcError::invalid_params("escrow must be a 256-bit hex hash"));
        }
        let owner = parse_account(escrow.get("owner"), "escrow.owner")?;
        let seq = escrow
            .get("seq")
            .and_then(Value::as_u64)
            .and_then(|n| u32::try_from(n).ok())
            .ok_or_else(|| RpcError::invalid_params("escrow.seq must be a u32"))?;
        return Ok(Keylet::escrow(&owner, seq).key);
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

/// Implements `ledger_entry` against a resolved ledger snapshot.
pub(crate) fn ledger_entry(snapshot: &LedgerSnapshot, params: &Value) -> Result<Value, RpcError> {
    let key = resolve_ledger_entry_key(params)?;
    let binary = flag(params, "binary")?;
    let raw = snapshot
        .state_map
        .get(&key.0)
        .ok_or_else(|| RpcError::entry_not_found("Entry not found."))?;
    let index_hex = hex::encode_upper(key.as_bytes());
    let header = &snapshot.header;
    let mut result = json!({
        "status": "success",
        "index": index_hex,
        "ledger_hash": header.hash256().to_string(),
        "ledger_index": header.ledger_seq,
        "validated": header.validated,
    });
    if binary {
        result["node_binary"] = json!(hex::encode_upper(raw));
    } else {
        let sle = deserialize(raw).map_err(syntax)?;
        let mut node = stobject_to_json(&sle).map_err(syntax)?;
        node["index"] = json!(index_hex);
        result["node"] = node;
    }
    Ok(result)
}

/// Implements `tx` lookup by transaction hash across local validated ledger snapshots.
pub(crate) fn tx_lookup(manager: &mut LedgerManager, params: &Value) -> Result<Value, RpcError> {
    let tx_hex = params
        .get("transaction")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("Missing `transaction` hash"))?;
    let tx_hash = tx_hex
        .parse::<Hash256>()
        .map_err(|_| RpcError::invalid_params("Malformed `transaction` hash"))?;
    let binary = flag(params, "binary")?;
    let (oldest, latest) = manager.validated_seq_bounds();
    if oldest == 0 {
        return Err(RpcError::txn_not_found("Transaction not found."));
    }
    let scan_min = oldest.max(latest.saturating_sub(511));
    for seq in (scan_min..=latest).rev() {
        let Some(snap) = manager.get_snapshot_by_seq(seq).map_err(syntax)? else {
            continue;
        };
        let Some(mut bytes) = snap.tx_map.get(&tx_hash.0) else {
            continue;
        };
        let raw_tx = read_vl(&mut bytes).map_err(syntax)?;
        let raw_meta = read_vl(&mut bytes).map_err(syntax)?;
        let hash_str = hex::encode_upper(tx_hash.as_bytes());
        if binary {
            return Ok(json!({
                "status": "success",
                "hash": hash_str,
                "ledger_index": seq,
                "date": snap.header.close_time,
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
        out["date"] = json!(snap.header.close_time);
        out["meta"] = stobject_to_json(&meta_obj).map_err(syntax)?;
        out["validated"] = json!(true);
        return Ok(out);
    }
    Err(RpcError::txn_not_found("Transaction not found."))
}

const MAX_BOOK_DIRS: usize = 256;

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

fn walk_owner_directory(
    snapshot: &LedgerSnapshot,
    account: AccountId,
    max_items: usize,
) -> Result<Vec<(Hash256, STObject)>, RpcError> {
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
        let Some(raw_dir) = snapshot.state_map.get(&page_key.0) else {
            break;
        };
        let dir = deserialize(raw_dir).map_err(syntax)?;
        if let Some(indexes) = dir.get_vector256(&sf::INDEXES) {
            for key in indexes {
                if out.len() >= max_items {
                    return Ok(out);
                }
                if let Some(raw_sle) = snapshot.state_map.get(&key.0) {
                    let sle = deserialize(raw_sle).map_err(syntax)?;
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

/// Implements `account_objects` by walking the account's `OwnerDir` pages.
pub(crate) fn account_objects(
    snapshot: &LedgerSnapshot,
    params: &Value,
) -> Result<Value, RpcError> {
    let account = parse_account(params.get("account"), "account")?;
    if snapshot
        .state_map
        .get(&Keylet::account(&account).key.0)
        .is_none()
    {
        return Err(RpcError::act_not_found("Account not found."));
    }
    let filter = parse_type_filter(params)?;
    let lim = limit(params, 400)?;
    let owned = walk_owner_directory(snapshot, account, lim.saturating_mul(2).max(400))?;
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
    let header = &snapshot.header;
    Ok(json!({
        "status": "success",
        "account": account.to_base58(),
        "account_objects": objects,
        "ledger_hash": header.hash256().to_string(),
        "ledger_index": header.ledger_seq,
        "validated": header.validated,
    }))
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

/// Implements `account_lines` by walking the account's `OwnerDir` for `RippleState` trustlines.
pub(crate) fn account_lines(snapshot: &LedgerSnapshot, params: &Value) -> Result<Value, RpcError> {
    let account = parse_account(params.get("account"), "account")?;
    if snapshot
        .state_map
        .get(&Keylet::account(&account).key.0)
        .is_none()
    {
        return Err(RpcError::act_not_found("Account not found."));
    }
    let peer_filter = params
        .get("peer")
        .map(|v| parse_account(Some(v), "peer"))
        .transpose()?;
    let lim = limit(params, 400)?;
    let owned = walk_owner_directory(snapshot, account, 2048)?;
    let mut lines = Vec::new();
    for (_key, sle) in owned {
        if sle.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::RippleState.as_u16()) {
            continue;
        }
        let Some(STAmount::Iou {
            issuer: low_acct,
            currency,
            ..
        }) = sle.get_amount(&sf::LOW_LIMIT)
        else {
            continue;
        };
        let Some(STAmount::Iou {
            issuer: high_acct, ..
        }) = sle.get_amount(&sf::HIGH_LIMIT)
        else {
            continue;
        };
        let is_low = low_acct == account;
        let peer = if is_low { high_acct } else { low_acct };
        if peer_filter.is_some_and(|p| p != peer) {
            continue;
        }
        let flags = sle.get_u32(&sf::FLAGS).unwrap_or(0);
        let balance_amt = sle.get_amount(&sf::BALANCE);
        let balance_str = match balance_amt {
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
        let limit_str = if is_low {
            sle.get_amount(&sf::LOW_LIMIT)
        } else {
            sle.get_amount(&sf::HIGH_LIMIT)
        }
        .map_or_else(|| "0".to_owned(), |a| a.to_string());
        let limit_peer_str = if is_low {
            sle.get_amount(&sf::HIGH_LIMIT)
        } else {
            sle.get_amount(&sf::LOW_LIMIT)
        }
        .map_or_else(|| "0".to_owned(), |a| a.to_string());
        let quality_in = sle
            .get_u32(if is_low {
                &sf::LOW_QUALITY_IN
            } else {
                &sf::HIGH_QUALITY_IN
            })
            .unwrap_or(0);
        let quality_out = sle
            .get_u32(if is_low {
                &sf::LOW_QUALITY_OUT
            } else {
                &sf::HIGH_QUALITY_OUT
            })
            .unwrap_or(0);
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
            "quality_in": quality_in,
            "quality_out": quality_out,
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
        lines.push(entry);
        if lines.len() >= lim {
            break;
        }
    }
    let header = &snapshot.header;
    Ok(json!({
        "status": "success",
        "account": account.to_base58(),
        "lines": lines,
        "ledger_hash": header.hash256().to_string(),
        "ledger_index": header.ledger_seq,
        "validated": header.validated,
    }))
}

/// Implements `book_offers` by scanning `BookDirectory` pages in quality order.
pub(crate) fn book_offers(snapshot: &LedgerSnapshot, params: &Value) -> Result<Value, RpcError> {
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

    let mut offers = Vec::new();
    let mut dirs_scanned = 0usize;
    for (dir_key, raw_dir) in snapshot.state_map.iter() {
        if *dir_key < book_base.key.0 {
            continue;
        }
        if *dir_key >= book_end.key.0 || dirs_scanned >= MAX_BOOK_DIRS {
            break;
        }
        dirs_scanned += 1;
        let dir = deserialize(raw_dir).map_err(syntax)?;
        if dir.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::DirectoryNode.as_u16()) {
            continue;
        }
        if let Some(indexes) = dir.get_vector256(&sf::INDEXES) {
            for offer_key in indexes {
                if offers.len() >= lim {
                    break;
                }
                if let Some(raw_offer) = snapshot.state_map.get(&offer_key.0) {
                    let offer = deserialize(raw_offer).map_err(syntax)?;
                    let mut obj = stobject_to_json(&offer).map_err(syntax)?;
                    obj["index"] = json!(hex::encode_upper(offer_key.as_bytes()));
                    offers.push(obj);
                }
            }
        }
        if offers.len() >= lim {
            break;
        }
    }
    let header = &snapshot.header;
    Ok(json!({
        "status": "success",
        "ledger_hash": header.hash256().to_string(),
        "ledger_index": header.ledger_seq,
        "offers": offers,
        "validated": header.validated,
    }))
}

/// Lock-free `account_info` served directly from an immutable Bonneville [`StateSnapshot`].
pub(crate) fn account_info_from_snapshot(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    let acct_str = params
        .get("account")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::act_malformed("Missing field 'account'."))?;
    if acct_str.is_empty() {
        return Err(RpcError::act_malformed("Malformed account."));
    }
    let account_id = AccountId::from_base58(acct_str)
        .map_err(|_| RpcError::act_malformed("Account malformed."))?;
    let keylet = Keylet::account(&account_id);
    let raw = snap
        .get(&keylet.key.0)
        .map_err(syntax)?
        .ok_or_else(|| RpcError::act_not_found("Account not found."))?;
    let sle = deserialize(&raw).map_err(syntax)?;
    let flags = sle.get_u32(&sf::FLAGS).unwrap_or(0);
    let mut acct_data = stobject_to_json(&sle).map_err(syntax)?;
    if let Some(m) = acct_data.as_object_mut() {
        m.insert("index".to_owned(), Value::String(keylet.key.to_string()));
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
    Ok(json!({
        "status": "success",
        "account_data": acct_data,
        "account_flags": account_flags,
        "validated": validated,
        "ledger_index": header.ledger_seq,
        "ledger_hash": hex::encode_upper(header.hash),
    }))
}

/// Lock-free `ledger_data` served directly from an immutable Bonneville [`StateSnapshot`].
pub(crate) fn ledger_data_from_snapshot(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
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
    let (items, has_more) = snap
        .iter_leaves_after(marker.as_ref().map(|m| &m.0), lim)
        .map_err(syntax)?;
    let mut state = Vec::with_capacity(items.len());
    let mut last = None;
    for (key, raw) in items {
        let index = hex::encode_upper(key);
        let entry = if binary {
            json!({"index": index, "data": hex::encode_upper(raw)})
        } else {
            let mut entry =
                stobject_to_json(&deserialize(&raw).map_err(syntax)?).map_err(syntax)?;
            entry["index"] = json!(index);
            entry
        };
        last = Some(index);
        state.push(entry);
    }
    let mut result = json!({
        "status": "success",
        "ledger_hash": header.hash256().to_string(),
        "ledger_index": header.ledger_seq,
        "validated": validated,
        "state": state,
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

/// Lock-free `ledger_entry` served directly from an immutable Bonneville [`StateSnapshot`].
pub(crate) fn ledger_entry_from_snapshot(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    let key = resolve_ledger_entry_key(params)?;
    let binary = flag(params, "binary")?;
    let raw = snap
        .get(&key.0)
        .map_err(syntax)?
        .ok_or_else(|| RpcError::entry_not_found("Entry not found."))?;
    let index_hex = hex::encode_upper(key.as_bytes());
    let mut result = json!({
        "status": "success",
        "index": index_hex,
        "ledger_hash": header.hash256().to_string(),
        "ledger_index": header.ledger_seq,
        "validated": validated,
    });
    if binary {
        result["node_binary"] = json!(hex::encode_upper(raw));
    } else {
        let sle = deserialize(&raw).map_err(syntax)?;
        let mut node = stobject_to_json(&sle).map_err(syntax)?;
        node["index"] = json!(index_hex);
        result["node"] = node;
    }
    Ok(result)
}

fn walk_owner_directory_snapshot(
    snap: &StateSnapshot,
    account: AccountId,
    max_items: usize,
) -> Result<Vec<(Hash256, STObject)>, RpcError> {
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
        let Some(raw_dir) = snap.get(&page_key.0).map_err(syntax)? else {
            break;
        };
        let dir = deserialize(&raw_dir).map_err(syntax)?;
        if let Some(indexes) = dir.get_vector256(&sf::INDEXES) {
            for key in indexes {
                if out.len() >= max_items {
                    return Ok(out);
                }
                if let Some(raw_sle) = snap.get(&key.0).map_err(syntax)? {
                    let sle = deserialize(&raw_sle).map_err(syntax)?;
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

/// Lock-free `account_objects` served directly from an immutable Bonneville [`StateSnapshot`].
pub(crate) fn account_objects_from_snapshot(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    let account = parse_account(params.get("account"), "account")?;
    if snap
        .get(&Keylet::account(&account).key.0)
        .map_err(syntax)?
        .is_none()
    {
        return Err(RpcError::act_not_found("Account not found."));
    }
    let filter = parse_type_filter(params)?;
    let lim = limit(params, 400)?;
    let owned = walk_owner_directory_snapshot(snap, account, lim.saturating_mul(2).max(400))?;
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
    Ok(json!({
        "status": "success",
        "account": account.to_base58(),
        "account_objects": objects,
        "ledger_hash": header.hash256().to_string(),
        "ledger_index": header.ledger_seq,
        "validated": validated,
    }))
}

/// Lock-free `account_lines` served directly from an immutable Bonneville [`StateSnapshot`].
pub(crate) fn account_lines_from_snapshot(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    let account = parse_account(params.get("account"), "account")?;
    if snap
        .get(&Keylet::account(&account).key.0)
        .map_err(syntax)?
        .is_none()
    {
        return Err(RpcError::act_not_found("Account not found."));
    }
    let peer_filter = params
        .get("peer")
        .map(|v| parse_account(Some(v), "peer"))
        .transpose()?;
    let lim = limit(params, 400)?;
    let owned = walk_owner_directory_snapshot(snap, account, 2048)?;
    let mut lines = Vec::new();
    for (_key, sle) in owned {
        if sle.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::RippleState.as_u16()) {
            continue;
        }
        let Some(STAmount::Iou {
            issuer: low_acct,
            currency,
            ..
        }) = sle.get_amount(&sf::LOW_LIMIT)
        else {
            continue;
        };
        let Some(STAmount::Iou {
            issuer: high_acct, ..
        }) = sle.get_amount(&sf::HIGH_LIMIT)
        else {
            continue;
        };
        let is_low = low_acct == account;
        let peer = if is_low { high_acct } else { low_acct };
        if peer_filter.is_some_and(|p| p != peer) {
            continue;
        }
        let flags = sle.get_u32(&sf::FLAGS).unwrap_or(0);
        let balance_amt = sle.get_amount(&sf::BALANCE);
        let balance_str = match balance_amt {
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
        let limit_str = if is_low {
            sle.get_amount(&sf::LOW_LIMIT)
        } else {
            sle.get_amount(&sf::HIGH_LIMIT)
        }
        .map_or_else(|| "0".to_owned(), |a| a.to_string());
        let limit_peer_str = if is_low {
            sle.get_amount(&sf::HIGH_LIMIT)
        } else {
            sle.get_amount(&sf::LOW_LIMIT)
        }
        .map_or_else(|| "0".to_owned(), |a| a.to_string());
        let quality_in = sle
            .get_u32(if is_low {
                &sf::LOW_QUALITY_IN
            } else {
                &sf::HIGH_QUALITY_IN
            })
            .unwrap_or(0);
        let quality_out = sle
            .get_u32(if is_low {
                &sf::LOW_QUALITY_OUT
            } else {
                &sf::HIGH_QUALITY_OUT
            })
            .unwrap_or(0);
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
            "quality_in": quality_in,
            "quality_out": quality_out,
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
        lines.push(entry);
        if lines.len() >= lim {
            break;
        }
    }
    Ok(json!({
        "status": "success",
        "account": account.to_base58(),
        "lines": lines,
        "ledger_hash": header.hash256().to_string(),
        "ledger_index": header.ledger_seq,
        "validated": validated,
    }))
}

/// Lock-free `book_offers` served directly from an immutable Bonneville [`StateSnapshot`].
pub(crate) fn book_offers_from_snapshot(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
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

    let mut offers = Vec::new();
    let mut next_key = if snap.get(&book_base.key.0).map_err(syntax)?.is_some() {
        Some(book_base.key.0)
    } else {
        snap.succ(&book_base.key.0, Some(&book_end.key.0))
            .map_err(syntax)?
    };
    let mut dirs_scanned = 0usize;
    while let Some(dir_key) = next_key {
        if dir_key >= book_end.key.0 || offers.len() >= lim || dirs_scanned >= MAX_BOOK_DIRS {
            break;
        }
        dirs_scanned += 1;
        if let Some(raw_dir) = snap.get(&dir_key).map_err(syntax)? {
            let dir = deserialize(&raw_dir).map_err(syntax)?;
            if dir.get_u16(&sf::LEDGER_ENTRY_TYPE) == Some(LedgerEntryType::DirectoryNode.as_u16())
            {
                if let Some(indexes) = dir.get_vector256(&sf::INDEXES) {
                    for offer_key in indexes {
                        if offers.len() >= lim {
                            break;
                        }
                        if let Some(raw_offer) = snap.get(&offer_key.0).map_err(syntax)? {
                            let offer = deserialize(&raw_offer).map_err(syntax)?;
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
        next_key = snap.succ(&dir_key, Some(&book_end.key.0)).map_err(syntax)?;
    }
    Ok(json!({
        "status": "success",
        "ledger_hash": header.hash256().to_string(),
        "ledger_index": header.ledger_seq,
        "offers": offers,
        "validated": validated,
    }))
}

/// Pure-RAM cache-only `account_info`. Returns `None` on a cold-disk cache miss.
pub(crate) fn try_account_info_cached(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Option<Result<Value, RpcError>> {
    let acct_str = match params.get("account").and_then(Value::as_str) {
        Some(s) if !s.is_empty() => s,
        Some(_) => return Some(Err(RpcError::act_malformed("Malformed account."))),
        None => return Some(Err(RpcError::act_malformed("Missing field 'account'."))),
    };
    let account_id = match AccountId::from_base58(acct_str) {
        Ok(id) => id,
        Err(_) => return Some(Err(RpcError::act_malformed("Account malformed."))),
    };
    let keylet = Keylet::account(&account_id);
    let raw = match snap.get_cached(&keylet.key.0)? {
        Ok(Some(b)) => b,
        Ok(None) => return Some(Err(RpcError::act_not_found("Account not found."))),
        Err(e) => return Some(Err(syntax(e))),
    };
    let sle = match deserialize(&raw) {
        Ok(s) => s,
        Err(e) => return Some(Err(syntax(e))),
    };
    let flags = sle.get_u32(&sf::FLAGS).unwrap_or(0);
    let mut acct_data = match stobject_to_json(&sle) {
        Ok(v) => v,
        Err(e) => return Some(Err(syntax(e))),
    };
    if let Some(m) = acct_data.as_object_mut() {
        m.insert("index".to_owned(), Value::String(keylet.key.to_string()));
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
    Some(Ok(json!({
        "status": "success",
        "account_data": acct_data,
        "account_flags": account_flags,
        "validated": validated,
        "ledger_index": header.ledger_seq,
        "ledger_hash": hex::encode_upper(header.hash),
    })))
}

/// Pure-RAM cache-only `ledger_data`. Returns `None` on a cold-disk cache miss.
pub(crate) fn try_ledger_data_cached(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Option<Result<Value, RpcError>> {
    if params.get("type").is_some() {
        return Some(Err(RpcError::invalid_params(
            "ledger_data type filters are not supported",
        )));
    }
    let binary = match flag(params, "binary") {
        Ok(b) => b,
        Err(e) => return Some(Err(e)),
    };
    let lim = match limit(params, if binary { 256 } else { 128 }) {
        Ok(l) => l,
        Err(e) => return Some(Err(e)),
    };
    let marker = match params
        .get("marker")
        .map(|v| {
            v.as_str()
                .and_then(|s| s.parse::<Hash256>().ok())
                .ok_or_else(|| RpcError::invalid_params("marker must be a 256-bit hex key"))
        })
        .transpose()
    {
        Ok(m) => m,
        Err(e) => return Some(Err(e)),
    };
    let (items, has_more) =
        match snap.iter_leaves_after_cached(marker.as_ref().map(|m| &m.0), lim)? {
            Ok(res) => res,
            Err(e) => return Some(Err(syntax(e))),
        };
    let mut state = Vec::with_capacity(items.len());
    let mut last = None;
    for (key, raw) in items {
        let index = hex::encode_upper(key);
        let entry = if binary {
            json!({"index": index, "data": hex::encode_upper(&raw)})
        } else {
            let sle = match deserialize(&raw) {
                Ok(s) => s,
                Err(e) => return Some(Err(syntax(e))),
            };
            let mut entry = match stobject_to_json(&sle) {
                Ok(v) => v,
                Err(e) => return Some(Err(syntax(e))),
            };
            entry["index"] = json!(index);
            entry
        };
        last = Some(index);
        state.push(entry);
    }
    let mut result = json!({
        "status": "success",
        "ledger_hash": header.hash256().to_string(),
        "ledger_index": header.ledger_seq,
        "validated": validated,
        "state": state,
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
    Some(Ok(result))
}

/// Pure-RAM cache-only `ledger_entry`. Returns `None` on a cold-disk cache miss.
pub(crate) fn try_ledger_entry_cached(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Option<Result<Value, RpcError>> {
    let key = match resolve_ledger_entry_key(params) {
        Ok(k) => k,
        Err(e) => return Some(Err(e)),
    };
    let binary = match flag(params, "binary") {
        Ok(b) => b,
        Err(e) => return Some(Err(e)),
    };
    let raw = match snap.get_cached(&key.0)? {
        Ok(Some(b)) => b,
        Ok(None) => return Some(Err(RpcError::entry_not_found("Entry not found."))),
        Err(e) => return Some(Err(syntax(e))),
    };
    let index_hex = hex::encode_upper(key.as_bytes());
    let mut result = json!({
        "status": "success",
        "index": index_hex,
        "ledger_hash": header.hash256().to_string(),
        "ledger_index": header.ledger_seq,
        "validated": validated,
    });
    if binary {
        result["node_binary"] = json!(hex::encode_upper(&raw));
    } else {
        let sle = match deserialize(&raw) {
            Ok(s) => s,
            Err(e) => return Some(Err(syntax(e))),
        };
        let mut node = match stobject_to_json(&sle) {
            Ok(v) => v,
            Err(e) => return Some(Err(syntax(e))),
        };
        node["index"] = json!(index_hex);
        result["node"] = node;
    }
    Some(Ok(result))
}

/// Pure-RAM cache-only `book_offers`. Returns `None` on a cold-disk cache miss.
pub(crate) fn try_book_offers_cached(
    header: &LedgerHeader,
    snap: &StateSnapshot,
    validated: bool,
    params: &Value,
) -> Option<Result<Value, RpcError>> {
    let taker_gets = match params
        .get("taker_gets")
        .ok_or_else(|| RpcError::invalid_params("`taker_gets` is required"))
        .and_then(|v| parse_issue(v, "taker_gets"))
    {
        Ok(i) => i,
        Err(e) => return Some(Err(e)),
    };
    let taker_pays = match params
        .get("taker_pays")
        .ok_or_else(|| RpcError::invalid_params("`taker_pays` is required"))
        .and_then(|v| parse_issue(v, "taker_pays"))
    {
        Ok(i) => i,
        Err(e) => return Some(Err(e)),
    };
    let domain = match parse_domain(params) {
        Ok(d) => d,
        Err(e) => return Some(Err(e)),
    };
    let lim = match limit(params, 400) {
        Ok(l) => l,
        Err(e) => return Some(Err(e)),
    };
    let book_base = Keylet::book(&taker_pays, &taker_gets, domain);
    let book_end = Keylet::next(&book_base);

    let mut offers = Vec::new();
    let mut next_key = match snap.get_cached(&book_base.key.0)? {
        Ok(Some(_)) => Some(book_base.key.0),
        Ok(None) => match snap.succ_cached(&book_base.key.0, Some(&book_end.key.0))? {
            Ok(k) => k,
            Err(e) => return Some(Err(syntax(e))),
        },
        Err(e) => return Some(Err(syntax(e))),
    };
    let mut dirs_scanned = 0usize;
    while let Some(dir_key) = next_key {
        if dir_key >= book_end.key.0 || offers.len() >= lim || dirs_scanned >= MAX_BOOK_DIRS {
            break;
        }
        dirs_scanned += 1;
        let raw_dir = match snap.get_cached(&dir_key)? {
            Ok(opt) => opt,
            Err(e) => return Some(Err(syntax(e))),
        };
        if let Some(raw_dir) = raw_dir {
            let dir = match deserialize(&raw_dir) {
                Ok(d) => d,
                Err(e) => return Some(Err(syntax(e))),
            };
            if dir.get_u16(&sf::LEDGER_ENTRY_TYPE) == Some(LedgerEntryType::DirectoryNode.as_u16())
            {
                if let Some(indexes) = dir.get_vector256(&sf::INDEXES) {
                    for offer_key in indexes {
                        if offers.len() >= lim {
                            break;
                        }
                        let raw_offer = match snap.get_cached(&offer_key.0)? {
                            Ok(opt) => opt,
                            Err(e) => return Some(Err(syntax(e))),
                        };
                        if let Some(raw_offer) = raw_offer {
                            let offer = match deserialize(&raw_offer) {
                                Ok(o) => o,
                                Err(e) => return Some(Err(syntax(e))),
                            };
                            let mut obj = match stobject_to_json(&offer) {
                                Ok(v) => v,
                                Err(e) => return Some(Err(syntax(e))),
                            };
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
        next_key = match snap.succ_cached(&dir_key, Some(&book_end.key.0))? {
            Ok(k) => k,
            Err(e) => return Some(Err(syntax(e))),
        };
    }
    Some(Ok(json!({
        "status": "success",
        "ledger_hash": header.hash256().to_string(),
        "ledger_index": header.ledger_seq,
        "offers": offers,
        "validated": validated,
    })))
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
    let acct_str = match params.get("account").and_then(Value::as_str) {
        Some(s) if !s.is_empty() => s,
        Some(_) => return Some(Err(RpcError::act_malformed("Malformed account."))),
        None => return Some(Err(RpcError::act_malformed("Missing field 'account'."))),
    };
    let account_id = match AccountId::from_base58(acct_str) {
        Ok(id) => id,
        Err(_) => return Some(Err(RpcError::act_malformed("Account malformed."))),
    };
    let keylet = Keylet::account(&account_id);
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
        let flags = sle.get_u32(&sf::FLAGS).unwrap_or(0);
        let mut acct_data = match stobject_to_json(&sle) {
            Ok(v) => v,
            Err(e) => return Some(Err(syntax(e))),
        };
        if let Some(m) = acct_data.as_object_mut() {
            m.insert("index".to_owned(), Value::String(keylet.key.to_string()));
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
    if params.get("type").is_some() {
        return Some(Err(RpcError::invalid_params(
            "ledger_data type filters are not supported",
        )));
    }
    let binary = match flag(params, "binary") {
        Ok(b) => b,
        Err(e) => return Some(Err(e)),
    };
    if !binary {
        return None;
    }
    let lim = match limit(params, 256) {
        Ok(l) => l,
        Err(e) => return Some(Err(e)),
    };
    let marker = match params
        .get("marker")
        .map(|v| {
            v.as_str()
                .and_then(|s| s.parse::<Hash256>().ok())
                .ok_or_else(|| RpcError::invalid_params("marker must be a 256-bit hex key"))
        })
        .transpose()
    {
        Ok(m) => m,
        Err(e) => return Some(Err(e)),
    };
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
    let taker_gets = match params
        .get("taker_gets")
        .ok_or_else(|| RpcError::invalid_params("`taker_gets` is required"))
        .and_then(|v| parse_issue(v, "taker_gets"))
    {
        Ok(i) => i,
        Err(e) => return Some(Err(e)),
    };
    let taker_pays = match params
        .get("taker_pays")
        .ok_or_else(|| RpcError::invalid_params("`taker_pays` is required"))
        .and_then(|v| parse_issue(v, "taker_pays"))
    {
        Ok(i) => i,
        Err(e) => return Some(Err(e)),
    };
    let domain = match parse_domain(params) {
        Ok(d) => d,
        Err(e) => return Some(Err(e)),
    };
    if let Err(e) = limit(params, 400) {
        return Some(Err(e));
    }
    let book_base = Keylet::book(&taker_pays, &taker_gets, domain);
    let book_end = Keylet::next(&book_base);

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
    let Some(mut bytes) = cached.tx_map.get(&tx_hash.0) else {
        return Ok(None);
    };
    let raw_tx = read_vl(&mut bytes).map_err(syntax)?;
    let raw_meta = read_vl(&mut bytes).map_err(syntax)?;
    let hash_str = hex::encode_upper(tx_hash.as_bytes());
    let seq = cached.header.ledger_seq;
    if binary {
        return Ok(Some(json!({
            "status": "success",
            "hash": hash_str,
            "ledger_index": seq,
            "date": cached.header.close_time,
            "tx": hex::encode_upper(raw_tx),
            "meta": hex::encode_upper(raw_meta),
            "validated": true,
        })));
    }
    let tx_obj = deserialize(raw_tx).map_err(syntax)?;
    let meta_obj = deserialize(raw_meta).map_err(syntax)?;
    let mut out = stobject_to_json(&tx_obj).map_err(syntax)?;
    out["status"] = json!("success");
    out["hash"] = json!(hash_str);
    out["ledger_index"] = json!(seq);
    out["date"] = json!(cached.header.close_time);
    out["meta"] = stobject_to_json(&meta_obj).map_err(syntax)?;
    out["validated"] = json!(true);
    Ok(Some(out))
}

/// Pure-RAM O(1) `tx` lookup from [`RecentTxCache`]. Returns `None` on cache miss.
pub(crate) fn try_tx_lookup_cached(
    cache: &RecentTxCache,
    params: &Value,
) -> Option<Result<Value, RpcError>> {
    let tx_hex = match params.get("transaction").and_then(Value::as_str) {
        Some(s) => s,
        None => return Some(Err(RpcError::invalid_params("Missing `transaction` hash"))),
    };
    let tx_hash = match tx_hex.parse::<Hash256>() {
        Ok(h) => h,
        Err(_) => {
            return Some(Err(RpcError::invalid_params(
                "Malformed `transaction` hash",
            )))
        }
    };
    let binary = match flag(params, "binary") {
        Ok(b) => b,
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
    let tx_hex = params
        .get("transaction")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("Missing `transaction` hash"))?;
    let tx_hash = tx_hex
        .parse::<Hash256>()
        .map_err(|_| RpcError::invalid_params("Malformed `transaction` hash"))?;
    let binary = flag(params, "binary")?;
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
            let tx_hash_hex = hex::encode_upper(key);
            if !expand {
                txs_json.push(Value::String(tx_hash_hex));
                continue;
            }
            let (tx_bytes, meta_bytes_opt) = if tx_map.kind() == SHAMapKind::TransactionWithMeta {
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
                item.insert("ledger_index".to_owned(), json!(seq));
                item.insert("validated".to_owned(), Value::Bool(validated));
                item.insert(
                    "tx_blob".to_owned(),
                    Value::String(hex::encode_upper(tx_bytes)),
                );
                if let Some(mb) = meta_bytes_opt {
                    item.insert("meta".to_owned(), Value::String(hex::encode_upper(mb)));
                }
                txs_json.push(Value::Object(item));
            } else {
                let tx_obj = deserialize(tx_bytes).map_err(syntax)?;
                let mut tx_json = stobject_to_json(&tx_obj).map_err(syntax)?;
                if let Some(m) = tx_json.as_object_mut() {
                    m.insert("hash".to_owned(), Value::String(tx_hash_hex));
                    m.insert("ledger_index".to_owned(), json!(seq));
                    m.insert("validated".to_owned(), Value::Bool(validated));
                    if let Some(mb) = meta_bytes_opt {
                        let meta_obj = deserialize(mb).map_err(syntax)?;
                        m.insert(
                            "metaData".to_owned(),
                            stobject_to_json(&meta_obj).map_err(syntax)?,
                        );
                    }
                }
                txs_json.push(tx_json);
            }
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
