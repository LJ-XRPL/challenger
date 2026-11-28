//! Bounded history RPCs over complete local snapshots.

use serde_json::{json, Value};
use xrpl_codec::{deserialize, read_vl, sf, stobject_to_json, STAmount, STObject, STValue};
use xrpl_crypto::{AccountId, Hash256};
use xrpl_nodestore::LedgerSnapshot;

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
