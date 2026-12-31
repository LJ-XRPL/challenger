//! Transaction history RPCs (`account_tx`, `tx`, `ledger` with txs, `delivered_amount`, `RecentTxCache`).

use super::*;

// ---------------------------------------------------------------------------
// Transaction history: account_tx, tx_lookup, ledger(transactions: true)
// ---------------------------------------------------------------------------

/// Matches TxMeta::getAffectedAccounts for both the cache and the query filter.
pub(crate) fn affected_accounts(meta: &STObject) -> impl Iterator<Item = AccountId> + '_ {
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
    let api_version = parse_api_version(params)?;
    let end = bound("ledger_index_max", latest)?;
    let start = bound("ledger_index_min", oldest.max(end.saturating_sub(1023)))?;
    if start > end {
        return Err(if api_version >= 2 {
            RpcError::invalid_lgr_range("Ledger indexes invalid.")
        } else {
            RpcError::lgr_idxs_invalid("Ledger indexes invalid.")
        });
    }
    if end - start >= 1024 {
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
        api_version,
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
                // rippled accountTxPage uses the first unreturned row as the marker:
                // forward resumes at (seq > m_ledger) || (seq == m_ledger && index >= m_index);
                // reverse resumes at (seq < m_ledger) || (seq == m_ledger && index <= m_index).
                if let Some((m_ledger, m_index)) = p.marker {
                    if seq == m_ledger
                        && if p.forward {
                            index < m_index
                        } else {
                            index > m_index
                        }
                    {
                        continue;
                    }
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

#[cfg(test)]
#[allow(dead_code)]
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

/// Parses and validates the requested `[start, end]` ledger range for `account_tx`
/// without doing any I/O so the event loop can snapshot only the requested window.
pub(crate) fn parse_account_tx_range(
    bounds: (u32, u32),
    params: &Value,
) -> Result<(u32, u32), RpcError> {
    let p = parse_account_tx_params(bounds, params)?;
    Ok((p.start, p.end))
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
    let bounds = recent_validated
        .iter()
        .fold((0u32, 0u32), |(min, max), &(seq, _)| {
            if min == 0 {
                (seq, seq)
            } else {
                (min.min(seq), max.max(seq))
            }
        });
    account_tx_from_store_with_bounds(network_id, store, cache, bounds, recent_validated, params)
}

/// Off-loop `account_tx` with explicit global validated `bounds` and a pre-sliced
/// `validated_in_range` map covering only the requested `[start, end]` window.
pub(crate) fn account_tx_from_store_with_bounds(
    network_id: u32,
    store: &dyn NodeStore,
    cache: &RecentTxCache,
    bounds: (u32, u32),
    validated_in_range: &[(u32, Hash256)],
    params: &Value,
) -> Result<Value, RpcError> {
    account_tx_from_store_with_bounds_and_gate(
        network_id,
        store,
        cache,
        bounds,
        validated_in_range,
        params,
        cache.scan_gate(),
    )
}

pub(super) fn account_tx_from_store_with_bounds_and_gate(
    network_id: u32,
    store: &dyn NodeStore,
    cache: &RecentTxCache,
    bounds: (u32, u32),
    validated_in_range: &[(u32, Hash256)],
    params: &Value,
    gate: &TxStoreScanGate,
) -> Result<Value, RpcError> {
    let seq_to_hash: HashMap<u32, Hash256> = validated_in_range.iter().copied().collect();
    let p = parse_account_tx_params(bounds, params)?;
    if (p.start..=p.end).any(|seq| !seq_to_hash.contains_key(&seq)) {
        return Err(RpcError::lgr_not_found(
            "requested validated history is not complete locally",
        ));
    }
    let mut scan_permit: Option<TxStoreScanPermit<'_>> = None;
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
        // Gate both cached and uncached full-ledger scans so concurrent public requests
        // cannot fan out unbounded full-ledger deserializations on warm RecentTxCache hits.
        if scan_permit.is_none() {
            scan_permit = Some(gate.try_acquire(MAX_CONCURRENT_UNINDEXED_TX_SCANS)?);
        }
        // Build the index while filtering, and publish only after a complete scan.
        if let Some(entry) = cache.get_ledger(&ledger_hash) {
            visit(&entry.header, &entry.tx_map, accounts.as_mut())?;
        } else {
            let (header, tx_map) = load_tx_map_if_available(store, &ledger_hash.0)?
                .ok_or_else(|| RpcError::lgr_not_found("validated ledger is not available"))?;
            visit(&header, &tx_map, accounts.as_mut())?;
            let _ = cache.insert_if_recent_validated(ledger_hash, header, tx_map);
        }
        if let Some(set) = accounts {
            cache.insert_account_index(ledger_hash, set.into_iter().collect());
        }
        Ok(())
    })
}

/// Returns `Some(uri_opt)` if `nft_id` appears in `fields.NFTokens`.
fn find_nft_in_page_fields<'a>(fields: &'a STObject, nft_id: &Hash256) -> Option<Option<&'a [u8]>> {
    let arr = fields.get_array(&sf::NFTOKENS)?;
    for (_f, tok) in arr.iter() {
        if tok.get_h256(&sf::NFTOKEN_ID) == Some(*nft_id) {
            return Some(tok.get_vl(&sf::URI));
        }
    }
    None
}

/// Returns true iff `tx` or its `meta` structurally references `nft_id` (matching Clio's
/// `nft_history` semantics rather than raw 32-byte substring matching, which false-positives
/// on zero-filled fields, untouched neighbor NFTs, and page split/merge relocations).
fn tx_or_meta_references_nft(tx: &STObject, meta: Option<&STObject>, nft_id: &Hash256) -> bool {
    if tx.get_h256(&sf::NFTOKEN_ID) == Some(*nft_id) {
        return true;
    }
    let Some(nodes) = meta.and_then(|m| m.get_array(&sf::AFFECTED_NODES)) else {
        return false;
    };
    let page_type = LedgerEntryType::NFTokenPage.as_u16();
    let offer_type = LedgerEntryType::NFTokenOffer.as_u16();
    // Track transaction-wide (owner_prefix, uri) across all affected NFTokenPage nodes so
    // page splits and merges that merely relocate an unchanged NFT within the same owner's
    // pages cancel out (`before == after`).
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
            // In XRPL, an NFTokenPage's LedgerIndex is `owner_account_id[0..20] || page_min[20..32]`.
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
                // Only inspect ModifiedNode when NFTokens itself changed on this page.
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
    if nft_hex.len() != 64 {
        return Err(RpcError::invalid_params(
            "Invalid 'nft_id' (expected 64 hex chars).",
        ));
    }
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

    let marker = if let Some(m) = params.get("marker").filter(|v| !v.is_null()) {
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
                .ok_or_else(|| RpcError::invalid_params("invalid nft_history marker"))?,
        )
    } else {
        None
    };

    let needle = nft_id.as_bytes();
    let mut txs = Vec::new();
    let mut next_marker: Option<(u32, u32)> = None;
    let mut hit_limit = false;
    let mut scan_permit: Option<TxStoreScanPermit> = None;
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
        if hit_limit {
            break;
        }
        if marker.is_some_and(|(m_seq, _)| if forward { seq < m_seq } else { seq > m_seq }) {
            continue;
        }
        let Some(&ledger_hash) = seq_to_hash.get(&seq) else {
            continue;
        };
        let needs_nft_index = match cache.ledger_may_touch_nft(&ledger_hash, &nft_id) {
            Some(false) => continue,
            Some(true) => false,
            None => true,
        };
        if scan_permit.is_none() {
            scan_permit = Some(
                cache
                    .scan_gate()
                    .try_acquire(MAX_CONCURRENT_UNINDEXED_TX_SCANS)?,
            );
        }
        let cached = cache.get_ledger(&ledger_hash);
        let loaded;
        let (header, tx_map) = if let Some(entry) = &cached {
            (&entry.header, &entry.tx_map)
        } else {
            let Some(data) = load_tx_map_if_available(store, &ledger_hash.0)? else {
                return Err(RpcError::lgr_not_found("Ledger not found."));
            };
            loaded = data;
            if !cache.is_tx_indexed(&ledger_hash) {
                let hashes: Vec<[u8; 32]> = loaded.1.iter().map(|(k, _)| *k).collect();
                cache.insert_tx_index(ledger_hash, hashes);
            }
            (&loaded.0, &loaded.1)
        };
        if needs_nft_index {
            let nft_ids = extract_ledger_nft_ids(tx_map);
            let touches_target = nft_ids.contains(&nft_id);
            cache.insert_nft_index(ledger_hash, nft_ids);
            if !touches_target {
                continue;
            }
        }

        // Borrow the wire slices until this ledger has been emitted. Keep the fast
        // 32-byte window pre-filter for non-zero IDs (all-zero needles match unrelated
        // zero-filled fields in almost every tx), then verify the decoded tx/meta
        // structurally references `nft_id`.
        let use_window_prefilter = nft_id != Hash256::ZERO;
        let mut matching = Vec::new();
        for (tx_key, payload) in tx_map.iter() {
            if use_window_prefilter && !payload.windows(32).any(|w| w == needle) {
                continue;
            }
            let mut cursor = payload;
            let Ok(tx_bytes) = read_vl(&mut cursor) else {
                continue;
            };
            let Ok(meta_bytes) = read_vl(&mut cursor) else {
                continue;
            };
            let Ok(tx_obj) = deserialize(tx_bytes) else {
                continue;
            };
            let meta = deserialize(meta_bytes).ok();
            if !tx_or_meta_references_nft(&tx_obj, meta.as_ref(), &nft_id) {
                continue;
            }
            let idx = meta
                .as_ref()
                .and_then(|m| m.get_u32(&sf::TRANSACTION_INDEX))
                .unwrap_or(0);
            matching.push((
                idx,
                Hash256(*tx_key),
                tx_bytes,
                meta_bytes,
                if binary { None } else { Some(tx_obj) },
                if binary { None } else { meta },
            ));
        }
        matching.sort_by_key(|row| if forward { row.0 } else { !row.0 });

        for (idx, tx_hash, tx_bytes, meta_bytes, tx_obj, meta) in matching {
            if let Some((m_ledger, m_index)) = marker {
                if seq == m_ledger
                    && if forward {
                        idx < m_index
                    } else {
                        idx > m_index
                    }
                {
                    continue;
                }
            }
            if txs.len() >= limit {
                next_marker = Some((seq, idx));
                hit_limit = true;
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
                let Some(tx_obj) = tx_obj else {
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

    let mut result = json!({
        "status": "success",
        "nft_id": nft_id.to_string(),
        "ledger_index_min": start,
        "ledger_index_max": end,
        "limit": limit,
        "transactions": txs,
        "validated": true,
    });
    if let Some((m_ledger, m_seq)) = next_marker {
        result["marker"] = json!({"ledger": m_ledger, "seq": m_seq});
    }
    Ok(result)
}

fn book_change_currency_key(amt: &STAmount) -> Option<String> {
    match amt.issue() {
        xrpl_codec::Issue::Xrp => Some("XRP_drops".to_owned()),
        xrpl_codec::Issue::Iou { currency, issuer } => {
            Some(format!("{}/{}", issuer.to_base58(), currency))
        }
        xrpl_codec::Issue::Mpt { mpt_id } => Some(format!("MPT/{}", hex::encode_upper(mpt_id))),
    }
}

/// Positive IOU magnitude ordering for exact `STAmount` rates (`currency_a / currency_b`).
#[inline]
fn cmp_positive_iou(a: &STAmount, b: &STAmount) -> std::cmp::Ordering {
    a.exponent()
        .cmp(&b.exponent())
        .then_with(|| a.mantissa().cmp(&b.mantissa()))
}

fn format_book_volume(amt: &STAmount) -> String {
    match amt {
        STAmount::Xrp { drops, .. } => drops.to_string(),
        STAmount::Mpt { value, .. } => value.to_string(),
        STAmount::Iou { .. } => {
            let v = xrpl_codec::amount_to_json(amt);
            v.get("value")
                .and_then(Value::as_str)
                .unwrap_or("0")
                .to_owned()
        }
    }
}

/// Rippled-compatible `book_changes` — computes per-orderbook OHLC and volume deltas
/// across all `tesSUCCESS` offer executions in a single ledger, using exact `STAmount`
/// decimal arithmetic (`rate = currency_a / currency_b`, matching rippled `BookChanges.h`).
pub(crate) fn book_changes_from_store(
    store: &dyn NodeStore,
    cache: &RecentTxCache,
    ledger_hash: Hash256,
    validated: bool,
) -> Result<Option<Value>, RpcError> {
    book_changes_from_store_with_gate(store, cache, ledger_hash, validated, cache.scan_gate())
}

pub(super) fn book_changes_from_store_with_gate(
    store: &dyn NodeStore,
    cache: &RecentTxCache,
    ledger_hash: Hash256,
    validated: bool,
    gate: &TxStoreScanGate,
) -> Result<Option<Value>, RpcError> {
    let _scan_permit = gate.try_acquire(MAX_CONCURRENT_UNINDEXED_TX_SCANS)?;
    let cached = cache.get_ledger(&ledger_hash);
    let loaded;
    let inserted;
    let (header, tx_map) = if let Some(entry) = &cached {
        (&entry.header, &entry.tx_map)
    } else {
        let Some((hdr, map)) = load_tx_map_if_available(store, &ledger_hash.0)? else {
            return Ok(None);
        };
        if validated {
            match cache.insert_if_recent_validated(ledger_hash, hdr, map) {
                Ok(entry) => {
                    inserted = entry;
                    (&inserted.header, &inserted.tx_map)
                }
                Err(pair) => {
                    loaded = pair;
                    (&loaded.0, &loaded.1)
                }
            }
        } else {
            loaded = (hdr, map);
            (&loaded.0, &loaded.1)
        }
    };

    // Extract only compact Offer deltas per transaction (dropping full metadata DOMs immediately)
    // and sort by TransactionIndex so `open` and `close` match rippled order.
    let offer_type = LedgerEntryType::Offer.as_u16();
    let rate_issue = xrpl_codec::Issue::Iou {
        currency: xrpl_codec::Currency::from_iso("USD").unwrap_or(xrpl_codec::Currency::XRP),
        issuer: AccountId::ZERO,
    };
    struct BookChangeDelta {
        key_a: String,
        key_b: String,
        vol_a: STAmount,
        vol_b: STAmount,
        rate: STAmount,
    }
    let mut tx_deltas: Vec<(u32, Vec<BookChangeDelta>)> = Vec::new();
    for (_tx_key, payload) in tx_map.iter() {
        let mut cursor = payload;
        let Ok(_tx_bytes) = read_vl(&mut cursor) else {
            continue;
        };
        let Ok(meta_bytes) = read_vl(&mut cursor) else {
            continue;
        };
        let Ok(meta) = deserialize(meta_bytes) else {
            continue;
        };
        if meta.get_u8(&sf::TRANSACTION_RESULT) != Some(0) {
            continue;
        }
        let Some(nodes) = meta.get_array(&sf::AFFECTED_NODES) else {
            continue;
        };
        let mut deltas = Vec::new();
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
            // Canonical pair order: "XRP_drops" always first, else lexicographical.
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
            // XRPL `book_changes` spec: rate = currency_a / currency_b (XRP in drops).
            let Ok(rate) = vol_a.div(&vol_b, Some(rate_issue)) else {
                continue;
            };
            if rate.is_zero() || rate.is_negative() {
                continue;
            }
            deltas.push(BookChangeDelta {
                key_a,
                key_b,
                vol_a,
                vol_b,
                rate,
            });
        }
        if !deltas.is_empty() {
            let idx = meta.get_u32(&sf::TRANSACTION_INDEX).unwrap_or(0);
            tx_deltas.push((idx, deltas));
        }
    }
    tx_deltas.sort_by_key(|(idx, _)| *idx);

    struct BookChangeAcc {
        vol_a: STAmount,
        vol_b: STAmount,
        open: STAmount,
        close: STAmount,
        high: STAmount,
        low: STAmount,
    }

    let mut books: std::collections::BTreeMap<(String, String), BookChangeAcc> =
        std::collections::BTreeMap::new();

    for (_, deltas) in tx_deltas {
        for BookChangeDelta {
            key_a,
            key_b,
            vol_a,
            vol_b,
            rate,
        } in deltas
        {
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

    Ok(Some(json!({
        "status": "success",
        "ledger_index": header.ledger_seq,
        "ledger_hash": hex::encode_upper(header.hash),
        "ledger_time": header.close_time,
        "changes": changes,
        "validated": validated,
    })))
}

/// `tfPartialPayment` transaction flag (`0x0002_0000`).
const TF_PARTIAL_PAYMENT: u32 = 0x0002_0000;
/// `rippled` `DeliveredAmount.cpp` ledger sequence cutoff (`4_594_095`).
const DELIVERED_AMOUNT_LEDGER_SEQ_CUTOFF: u32 = 4_594_095;
/// `rippled` `DeliveredAmount.cpp` close time cutoff (`446_000_000` Ripple epoch seconds).
const DELIVERED_AMOUNT_CLOSE_TIME_CUTOFF: u32 = 446_000_000;

fn get_nftoken_id_from_page(meta: &STObject) -> Option<Hash256> {
    let mut prev_ids: Vec<Hash256> = Vec::new();
    let mut final_ids: Vec<Hash256> = Vec::new();
    let nodes = meta.get_array(&sf::AFFECTED_NODES)?;
    for (kind, node) in nodes.iter() {
        if node.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::NFTokenPage.as_u16()) {
            continue;
        }
        if *kind == sf::CREATED_NODE {
            if let Some(nf) = node.get_object(&sf::NEW_FIELDS) {
                if let Some(arr) = nf.get_array(&sf::NFTOKENS) {
                    for (_, nft) in arr.iter() {
                        if let Some(id) = nft.get_h256(&sf::NFTOKEN_ID) {
                            final_ids.push(id);
                        }
                    }
                }
            }
        } else if *kind == sf::MODIFIED_NODE {
            let Some(pf) = node.get_object(&sf::PREVIOUS_FIELDS) else {
                continue;
            };
            let Some(prev_arr) = pf.get_array(&sf::NFTOKENS) else {
                continue;
            };
            for (_, nft) in prev_arr.iter() {
                if let Some(id) = nft.get_h256(&sf::NFTOKEN_ID) {
                    prev_ids.push(id);
                }
            }
            if let Some(ff) = node.get_object(&sf::FINAL_FIELDS) {
                if let Some(final_arr) = ff.get_array(&sf::NFTOKENS) {
                    for (_, nft) in final_arr.iter() {
                        if let Some(id) = nft.get_h256(&sf::NFTOKEN_ID) {
                            final_ids.push(id);
                        }
                    }
                }
            }
        }
    }
    if final_ids.len() != prev_ids.len() + 1 {
        return None;
    }
    final_ids
        .iter()
        .enumerate()
        .find(|&(i, id)| prev_ids.get(i) != Some(id))
        .map(|(_, id)| *id)
}

fn get_nftoken_ids_from_deleted_offers(meta: &STObject) -> Vec<Hash256> {
    let mut ids: Vec<Hash256> = Vec::new();
    let Some(nodes) = meta.get_array(&sf::AFFECTED_NODES) else {
        return ids;
    };
    for (kind, node) in nodes.iter() {
        if *kind != sf::DELETED_NODE
            || node.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::NFTokenOffer.as_u16())
        {
            continue;
        }
        if let Some(ff) = node.get_object(&sf::FINAL_FIELDS) {
            if let Some(id) = ff.get_h256(&sf::NFTOKEN_ID) {
                ids.push(id);
            }
        }
    }
    ids.sort_unstable();
    ids.dedup();
    ids
}

fn get_offer_id_from_created_offer(meta: &STObject) -> Option<Hash256> {
    let nodes = meta.get_array(&sf::AFFECTED_NODES)?;
    for (kind, node) in nodes.iter() {
        if *kind == sf::CREATED_NODE
            && node.get_u16(&sf::LEDGER_ENTRY_TYPE) == Some(LedgerEntryType::NFTokenOffer.as_u16())
        {
            return node.get_h256(&sf::LEDGER_INDEX);
        }
    }
    None
}

fn get_mpt_issuance_id_from_created(meta: &STObject) -> Option<[u8; 24]> {
    let nodes = meta.get_array(&sf::AFFECTED_NODES)?;
    for (kind, node) in nodes.iter() {
        if *kind == sf::CREATED_NODE
            && node.get_u16(&sf::LEDGER_ENTRY_TYPE)
                == Some(LedgerEntryType::MPTokenIssuance.as_u16())
        {
            let nf = node.get_object(&sf::NEW_FIELDS)?;
            let seq = nf.get_u32(&sf::SEQUENCE)?;
            let issuer = nf.get_account(&sf::ISSUER)?;
            return Some(Keylet::make_mpt_id(seq, &issuer));
        }
    }
    None
}

/// Injects `rippled` `SyntheticFields.cpp` metadata fields (`nftoken_id`, `nftoken_ids`,
/// `offer_id`, `mpt_issuance_id`) when `TransactionResult == tesSUCCESS`.
fn inject_synthetic_meta_fields(
    tx_obj: &STObject,
    meta_obj: &STObject,
    tx_json: &Value,
    meta_json: &mut Value,
) {
    let Some(m) = meta_json.as_object_mut() else {
        return;
    };
    let tx_type = tx_json.get("TransactionType").and_then(Value::as_str);
    match tx_type {
        Some("NFTokenMint") => {
            if let Some(nft_id) = get_nftoken_id_from_page(meta_obj) {
                m.insert(
                    "nftoken_id".to_owned(),
                    Value::String(hex::encode_upper(nft_id.as_bytes())),
                );
            }
            if tx_obj.get_amount(&sf::AMOUNT).is_some() {
                if let Some(offer_id) = get_offer_id_from_created_offer(meta_obj) {
                    m.insert(
                        "offer_id".to_owned(),
                        Value::String(hex::encode_upper(offer_id.as_bytes())),
                    );
                }
            }
        }
        Some("NFTokenAcceptOffer") => {
            let ids = get_nftoken_ids_from_deleted_offers(meta_obj);
            if let Some(first) = ids.first() {
                m.insert(
                    "nftoken_id".to_owned(),
                    Value::String(hex::encode_upper(first.as_bytes())),
                );
            }
        }
        Some("NFTokenCancelOffer") => {
            let ids = get_nftoken_ids_from_deleted_offers(meta_obj);
            m.insert(
                "nftoken_ids".to_owned(),
                Value::Array(
                    ids.into_iter()
                        .map(|id| Value::String(hex::encode_upper(id.as_bytes())))
                        .collect(),
                ),
            );
        }
        Some("NFTokenCreateOffer") => {
            if let Some(offer_id) = get_offer_id_from_created_offer(meta_obj) {
                m.insert(
                    "offer_id".to_owned(),
                    Value::String(hex::encode_upper(offer_id.as_bytes())),
                );
            }
        }
        Some("MPTokenIssuanceCreate") => {
            if let Some(mpt_id) = get_mpt_issuance_id_from_created(meta_obj) {
                m.insert(
                    "mpt_issuance_id".to_owned(),
                    Value::String(hex::encode_upper(mpt_id)),
                );
            }
        }
        _ => {}
    }
}

/// Synthesizes `delivered_amount` and `rippled` `SyntheticFields.cpp` metadata fields
/// (`nftoken_id`, `nftoken_ids`, `offer_id`, `mpt_issuance_id`) on `meta_json` / `tx_json`.
pub(crate) fn inject_delivered_amount(
    tx_obj: &STObject,
    meta_obj: &STObject,
    tx_json: &mut Value,
    meta_json: &mut Value,
    ledger_seq: u32,
    close_time: u32,
) {
    // 1. Require tesSUCCESS (0) for all synthetic fields.
    if meta_obj.get_u8(&sf::TRANSACTION_RESULT) != Some(0) {
        return;
    }
    inject_synthetic_meta_fields(tx_obj, meta_obj, tx_json, meta_json);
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
        m.insert("delivered_amount".to_owned(), delivered);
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

const RIPPLE_EPOCH_OFFSET: i64 = 946_684_800;

/// Converts Unix epoch seconds into `(year, month 1..=12, day 1..=31, hour, minute, second)`.
fn unix_secs_to_utc_parts(unix_secs: i64) -> (i64, u64, u64, i64, i64, i64) {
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
    (year, m, d, hour, minute, second)
}

/// Converts a Ripple-epoch timestamp (seconds since `2000-01-01T00:00:00Z`) to UTC ISO-8601
/// (`YYYY-MM-DDTHH:MM:SSZ`) for RPC `close_time_iso` and `server_info.time`.
pub(crate) fn ripple_epoch_to_iso(ripple_secs: u32) -> String {
    unix_secs_to_iso(RIPPLE_EPOCH_OFFSET + i64::from(ripple_secs))
}

/// Converts a Ripple-epoch timestamp to `rippled`'s `close_time_human` UTC format
/// (`YYYY-Mon-DD HH:MM:SS.000000000 UTC`).
pub(crate) fn ripple_epoch_to_human(ripple_secs: u32) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let (year, m, d, hour, minute, second) =
        unix_secs_to_utc_parts(RIPPLE_EPOCH_OFFSET + i64::from(ripple_secs));
    let mon = MONTHS[(m as usize).saturating_sub(1).min(11)];
    format!("{year:04}-{mon}-{d:02} {hour:02}:{minute:02}:{second:02}.000000000 UTC")
}

/// Converts Unix epoch seconds to UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`).
pub(crate) fn unix_secs_to_iso(unix_secs: i64) -> String {
    let (year, m, d, hour, minute, second) = unix_secs_to_utc_parts(unix_secs);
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
pub(super) fn format_tx_entry(
    header: &LedgerHeader,
    tx_hash: &Hash256,
    bytes: &[u8],
    binary: bool,
) -> Result<Value, RpcError> {
    format_tx_entry_versioned(header, tx_hash, bytes, binary, 1, 0)
}

pub(super) fn format_tx_entry_versioned(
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
        let mut out = json!({
            "status": "success",
            "hash": hash_str,
            "inLedger": seq,
            "ledger_index": seq,
            "date": header.close_time,
            "tx": hex::encode_upper(raw_tx),
            "meta": hex::encode_upper(raw_meta),
            "validated": true,
        });
        if let Some(c) = ctid {
            out["ctid"] = Value::String(c);
        }
        return Ok(out);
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
    if tx_json.get("TransactionType").and_then(Value::as_str) == Some("Payment")
        && tx_json.get("Amount").is_some()
    {
        tx_json["DeliverMax"] = tx_json["Amount"].clone();
    }
    tx_json["status"] = json!("success");
    tx_json["hash"] = json!(hash_str);
    tx_json["inLedger"] = json!(seq);
    tx_json["ledger_index"] = json!(seq);
    tx_json["date"] = json!(header.close_time);
    tx_json["meta"] = meta_json;
    tx_json["validated"] = json!(true);
    if let Some(c) = ctid {
        tx_json["ctid"] = Value::String(c);
    }
    Ok(tx_json)
}

fn find_tx_by_index_in_map(
    tx_map: &SHAMap,
    target_index: u16,
) -> Result<Option<(Hash256, &[u8])>, RpcError> {
    let target = u32::from(target_index);
    for (key, payload) in tx_map.iter() {
        let mut cursor = payload;
        let _raw_tx = read_vl(&mut cursor).map_err(syntax)?;
        let raw_meta = read_vl(&mut cursor).map_err(syntax)?;
        let meta = deserialize(raw_meta).map_err(syntax)?;
        if meta.get_u32(&sf::TRANSACTION_INDEX) == Some(target) {
            return Ok(Some((Hash256(*key), payload)));
        }
    }
    Ok(None)
}

fn txn_not_found_with_searched_all(searched_all: bool) -> Value {
    json!({
        "status": "error",
        "error": "txnNotFound",
        "error_code": 29,
        "error_message": "Transaction not found.",
        "searched_all": searched_all,
    })
}

/// Implements `tx` lookup by transaction hash or CTID across local validated ledger snapshots.
#[cfg(test)]
pub(crate) fn tx_lookup(manager: &mut LedgerManager, params: &Value) -> Result<Value, RpcError> {
    let api_version = parse_api_version(params)?;
    let parsed = parse_tx_lookup_params(params)?;
    let node_net_id = manager.network_id().unwrap_or(0);

    match parsed.query {
        TxQuery::Ctid {
            ledger_seq,
            tx_index,
            network_id,
        } => {
            if u32::from(network_id) != node_net_id {
                return Err(RpcError {
                    error: "wrongNetwork",
                    code: Some(4),
                    message: format!(
                        "Wrong network. You should submit this request to a node running on NetworkID: {network_id}"
                    ),
                });
            }
            let mut target_tx_map_loaded = false;
            if manager.is_seq_validated(ledger_seq) {
                if let Some((header, tx_map)) = manager
                    .get_header_and_tx_map_by_seq(ledger_seq)
                    .map_err(syntax)?
                {
                    target_tx_map_loaded = true;
                    if let Some((tx_hash, bytes)) = find_tx_by_index_in_map(&tx_map, tx_index)? {
                        return format_tx_entry_versioned(
                            &header,
                            &tx_hash,
                            bytes,
                            parsed.binary,
                            api_version,
                            node_net_id,
                        );
                    }
                }
            }
            if let Some((min_l, max_l)) = parsed.ledger_range {
                let searched_all = target_tx_map_loaded
                    && (min_l..=max_l).all(|seq| manager.is_seq_validated(seq));
                return Ok(txn_not_found_with_searched_all(searched_all));
            }
            Err(RpcError::txn_not_found("Transaction not found."))
        }
        TxQuery::Hash(tx_hash) => {
            if let Some((min_l, max_l)) = parsed.ledger_range {
                let mut searched_all = true;
                for seq in (min_l..=max_l).rev() {
                    if !manager.is_seq_validated(seq) {
                        searched_all = false;
                        continue;
                    }
                    let Some((header, tx_map)) =
                        manager.get_header_and_tx_map_by_seq(seq).map_err(syntax)?
                    else {
                        searched_all = false;
                        continue;
                    };
                    if let Some(bytes) = tx_map.get(&tx_hash.0) {
                        return format_tx_entry_versioned(
                            &header,
                            &tx_hash,
                            bytes,
                            parsed.binary,
                            api_version,
                            node_net_id,
                        );
                    }
                }
                return Ok(txn_not_found_with_searched_all(searched_all));
            }
            let (oldest, latest) = manager.validated_seq_bounds();
            if oldest == 0 {
                return Err(RpcError::txn_not_found("Transaction not found."));
            }
            let scan_min = oldest.max(latest.saturating_sub(1023));
            for seq in (scan_min..=latest).rev() {
                let Some((header, tx_map)) =
                    manager.get_header_and_tx_map_by_seq(seq).map_err(syntax)?
                else {
                    continue;
                };
                if let Some(bytes) = tx_map.get(&tx_hash.0) {
                    return format_tx_entry_versioned(
                        &header,
                        &tx_hash,
                        bytes,
                        parsed.binary,
                        api_version,
                        node_net_id,
                    );
                }
            }
            Err(RpcError::txn_not_found("Transaction not found."))
        }
    }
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
    let binary = params
        .get("binary")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let api_version = match parse_api_version(params) {
        Ok(v) => v,
        Err(e) => return Some(Err(e)),
    };
    let hash_hex = hex::encode_upper(header.hash);
    let ledger = if binary {
        json!({
            "closed": true,
            "ledger_data": hex::encode_upper(header.encode_raw(false)),
        })
    } else {
        let close_iso = ripple_epoch_to_iso(header.close_time);
        let close_human = ripple_epoch_to_human(header.close_time);
        let ledger_index_val = if api_version >= 2 {
            json!(header.ledger_seq)
        } else {
            Value::String(header.ledger_seq.to_string())
        };
        json!({
            "accepted": header.accepted,
            "account_hash": hex::encode_upper(header.account_hash),
            "close_flags": header.close_flags,
            "close_time": header.close_time,
            "close_time_human": close_human,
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
        })
    };
    Some(Ok(json!({
        "status": "success",
        "ledger": ledger,
        "ledger_hash": hash_hex,
        "ledger_index": header.ledger_seq,
        "validated": validated,
    })))
}

const RECENT_TX_CACHE_CAP: usize = 128;
const RECENT_TX_CACHE_MAX_BYTES: usize = 128 * 1024 * 1024;
const RECENT_ACCOUNT_INDEX_CAP: usize = 1024;
const RECENT_ACCOUNT_INDEX_MAX_ENTRIES: usize = 524_288;
const RECENT_TX_INDEX_CAP: usize = 1024;
const RECENT_TX_INDEX_MAX_ENTRIES: usize = 262_144;
const RECENT_NFT_INDEX_CAP: usize = 1024;
const RECENT_NFT_INDEX_MAX_ENTRIES: usize = 262_144;
pub(super) const MAX_CONCURRENT_UNINDEXED_TX_SCANS: usize = 8;

pub(super) struct TxStoreScanGate {
    in_flight: std::sync::atomic::AtomicUsize,
}

impl TxStoreScanGate {
    pub(super) const fn new() -> Self {
        Self {
            in_flight: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    pub(super) fn try_acquire(
        &self,
        max_concurrent: usize,
    ) -> Result<TxStoreScanPermit<'_>, RpcError> {
        use std::sync::atomic::Ordering;
        let mut current = self.in_flight.load(Ordering::Acquire);
        loop {
            if current >= max_concurrent {
                return Err(RpcError::too_busy(
                    "Transaction history scan concurrency limit reached; try again shortly.",
                ));
            }
            match self.in_flight.compare_exchange_weak(
                current,
                current + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(TxStoreScanPermit(self)),
                Err(actual) => current = actual,
            }
        }
    }
}

pub(super) struct TxStoreScanPermit<'a>(&'a TxStoreScanGate);

impl Drop for TxStoreScanPermit<'_> {
    fn drop(&mut self) {
        self.0
            .in_flight
            .fetch_sub(1, std::sync::atomic::Ordering::Release);
    }
}

fn collect_nft_ids_from_page_fields(fields: &STObject, out: &mut HashSet<Hash256>) {
    if let Some(arr) = fields.get_array(&sf::NFTOKENS) {
        for (_f, tok) in arr.iter() {
            if let Some(id) = tok.get_h256(&sf::NFTOKEN_ID) {
                out.insert(id);
            }
        }
    }
}

/// Extracts a sound superset of all `NFTokenID`s structurally referenced by any transaction
/// or its metadata in `tx_map`, for the 1,024-ledger [`RecentTxCache`] NFT inverted index.
fn extract_ledger_nft_ids(tx_map: &SHAMap) -> Vec<Hash256> {
    let page_type = LedgerEntryType::NFTokenPage.as_u16();
    let offer_type = LedgerEntryType::NFTokenOffer.as_u16();
    let mut ids = HashSet::new();
    for (_tx_key, payload) in tx_map.iter() {
        let mut cursor = payload;
        let Ok(tx_bytes) = read_vl(&mut cursor) else {
            continue;
        };
        let Ok(meta_bytes) = read_vl(&mut cursor) else {
            continue;
        };
        if let Ok(tx_obj) = deserialize(tx_bytes) {
            if let Some(id) = tx_obj.get_h256(&sf::NFTOKEN_ID) {
                ids.insert(id);
            }
        }
        if let Ok(meta_obj) = deserialize(meta_bytes) {
            if let Some(nodes) = meta_obj.get_array(&sf::AFFECTED_NODES) {
                for (kind, node) in nodes.iter() {
                    let Some(let_type) = node.get_u16(&sf::LEDGER_ENTRY_TYPE) else {
                        continue;
                    };
                    if let_type == offer_type {
                        for field in [&sf::NEW_FIELDS, &sf::FINAL_FIELDS, &sf::PREVIOUS_FIELDS] {
                            if let Some(id) = node
                                .get_object(field)
                                .and_then(|f| f.get_h256(&sf::NFTOKEN_ID))
                            {
                                ids.insert(id);
                            }
                        }
                    } else if let_type == page_type {
                        if *kind == sf::CREATED_NODE {
                            if let Some(f) = node.get_object(&sf::NEW_FIELDS) {
                                collect_nft_ids_from_page_fields(f, &mut ids);
                            }
                        } else if *kind == sf::DELETED_NODE {
                            let del_fields = node
                                .get_object(&sf::PREVIOUS_FIELDS)
                                .filter(|f| f.get_array(&sf::NFTOKENS).is_some())
                                .or_else(|| node.get_object(&sf::FINAL_FIELDS));
                            if let Some(f) = del_fields {
                                collect_nft_ids_from_page_fields(f, &mut ids);
                            }
                        } else if *kind == sf::MODIFIED_NODE {
                            let prev_fields = node.get_object(&sf::PREVIOUS_FIELDS);
                            if prev_fields
                                .and_then(|f| f.get_array(&sf::NFTOKENS))
                                .is_some()
                            {
                                if let Some(f) = prev_fields {
                                    collect_nft_ids_from_page_fields(f, &mut ids);
                                }
                                if let Some(f) = node.get_object(&sf::FINAL_FIELDS) {
                                    collect_nft_ids_from_page_fields(f, &mut ids);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    ids.into_iter().collect()
}

pub(super) struct CachedTxLedger {
    header: LedgerHeader,
    tx_map: SHAMap,
}

struct RecentTxCacheInner {
    ledgers: HashMap<Hash256, Arc<CachedTxLedger>>,
    order: VecDeque<(Hash256, usize)>,
    cached_bytes: usize,
    /// Lightweight 1,024-ledger `tx_hash -> ledger_hash` index so `tx` lookups
    /// skip misses in O(1) RAM and load at most one ledger on hits beyond the 128-ledger SHAMap cache.
    tx_indexed_ledgers: HashSet<Hash256>,
    tx_indexed_order: VecDeque<(Hash256, Vec<[u8; 32]>)>,
    tx_index: HashMap<[u8; 32], Hash256>,
    tx_index_entries: usize,
    /// Lightweight 1,024-ledger inverted index (`AccountId -> set of ledger_hashes`)
    /// so `account_tx_from_store` skips untouched ledgers in O(1) RAM without disk I/O.
    indexed_ledgers: HashSet<Hash256>,
    indexed_order: VecDeque<(Hash256, Vec<AccountId>)>,
    account_ledgers: HashMap<AccountId, HashSet<Hash256>>,
    account_index_entries: usize,
    /// Lightweight 1,024-ledger inverted index (`nft_id -> set of ledger_hashes`)
    /// so `nft_history_from_store` skips untouched ledgers in O(1) RAM without disk I/O.
    nft_indexed_ledgers: HashSet<Hash256>,
    nft_indexed_order: VecDeque<(Hash256, Vec<Hash256>)>,
    nft_ledgers: HashMap<Hash256, HashSet<Hash256>>,
    nft_index_entries: usize,
    max_validated_seq: u32,
}

/// Bounded read-through cache of recent validated `(LedgerHeader, tx_map)` pairs, an
/// O(1) 1,024-ledger `tx_hash -> ledger_hash` index, a 1,024-ledger `AccountId -> ledger_hashes`
/// inverted index, and a 1,024-ledger `nft_id -> ledger_hashes` inverted index so `tx`,
/// `account_tx`, `nft_history`, and `ledger(transactions: true)` avoid repeated disk scans.
pub(crate) struct RecentTxCache {
    inner: RwLock<RecentTxCacheInner>,
    scan_gate: TxStoreScanGate,
}

impl std::fmt::Debug for RecentTxCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RecentTxCache").finish_non_exhaustive()
    }
}

impl Default for RecentTxCache {
    fn default() -> Self {
        Self::new()
    }
}

impl RecentTxCache {
    pub(crate) fn new() -> Self {
        Self {
            inner: RwLock::new(RecentTxCacheInner {
                ledgers: HashMap::new(),
                order: VecDeque::new(),
                cached_bytes: 0,
                tx_indexed_ledgers: HashSet::new(),
                tx_indexed_order: VecDeque::new(),
                tx_index: HashMap::new(),
                tx_index_entries: 0,
                indexed_ledgers: HashSet::new(),
                indexed_order: VecDeque::new(),
                account_ledgers: HashMap::new(),
                account_index_entries: 0,
                nft_indexed_ledgers: HashSet::new(),
                nft_indexed_order: VecDeque::new(),
                nft_ledgers: HashMap::new(),
                nft_index_entries: 0,
                max_validated_seq: 0,
            }),
            scan_gate: TxStoreScanGate::new(),
        }
    }

    pub(super) fn scan_gate(&self) -> &TxStoreScanGate {
        &self.scan_gate
    }

    fn get_ledger(&self, ledger_hash: &Hash256) -> Option<Arc<CachedTxLedger>> {
        self.inner.read().ok()?.ledgers.get(ledger_hash).cloned()
    }

    fn get_ledger_for_tx(&self, tx_hash: &[u8; 32]) -> Option<Arc<CachedTxLedger>> {
        let guard = self.inner.read().ok()?;
        let lgr_hash = guard.tx_index.get(tx_hash)?;
        guard.ledgers.get(lgr_hash).cloned()
    }

    fn get_ledger_hash_for_tx(&self, tx_hash: &[u8; 32]) -> Option<Hash256> {
        self.inner.read().ok()?.tx_index.get(tx_hash).copied()
    }

    fn is_tx_indexed(&self, ledger_hash: &Hash256) -> bool {
        self.inner
            .read()
            .ok()
            .is_some_and(|g| g.tx_indexed_ledgers.contains(ledger_hash))
    }

    /// Returns `Some(true)` if `ledger_hash` is tx-indexed and contains `tx_hash`,
    /// `Some(false)` if tx-indexed and definitely does NOT contain `tx_hash`, or `None` if unindexed.
    fn ledger_has_tx(&self, ledger_hash: &Hash256, tx_hash: &[u8; 32]) -> Option<bool> {
        let guard = self.inner.read().ok()?;
        if !guard.tx_indexed_ledgers.contains(ledger_hash) {
            return None;
        }
        Some(guard.tx_index.get(tx_hash) == Some(ledger_hash))
    }

    fn insert_tx_index_locked(
        guard: &mut RecentTxCacheInner,
        ledger_hash: Hash256,
        tx_hashes: Vec<[u8; 32]>,
    ) -> Vec<Vec<[u8; 32]>> {
        let mut evicted = Vec::new();
        let add_len = tx_hashes.len();
        if add_len > RECENT_TX_INDEX_MAX_ENTRIES {
            return evicted;
        }
        if !guard.tx_indexed_ledgers.insert(ledger_hash) {
            return evicted;
        }
        while !guard.tx_indexed_order.is_empty()
            && (guard.tx_indexed_order.len() >= RECENT_TX_INDEX_CAP
                || guard.tx_index_entries.saturating_add(add_len) > RECENT_TX_INDEX_MAX_ENTRIES)
        {
            if let Some((old_hash, old_txs)) = guard.tx_indexed_order.pop_front() {
                guard.tx_indexed_ledgers.remove(&old_hash);
                guard.tx_index_entries = guard.tx_index_entries.saturating_sub(old_txs.len());
                for h in &old_txs {
                    if guard.tx_index.get(h) == Some(&old_hash) {
                        guard.tx_index.remove(h);
                    }
                }
                evicted.push(old_txs);
            }
        }
        for &h in &tx_hashes {
            guard.tx_index.insert(h, ledger_hash);
        }
        guard.tx_index_entries = guard.tx_index_entries.saturating_add(add_len);
        guard.tx_indexed_order.push_back((ledger_hash, tx_hashes));
        evicted
    }

    pub(super) fn insert_tx_index(&self, ledger_hash: Hash256, tx_hashes: Vec<[u8; 32]>) {
        let evicted = if let Ok(mut guard) = self.inner.write() {
            Self::insert_tx_index_locked(&mut guard, ledger_hash, tx_hashes)
        } else {
            Vec::new()
        };
        drop(evicted);
    }

    /// Returns `Some(true)` if `ledger_hash` is NFT-indexed and may touch `nft_id`,
    /// `Some(false)` if NFT-indexed and definitely did NOT touch `nft_id`, or `None` if unindexed.
    fn ledger_may_touch_nft(&self, ledger_hash: &Hash256, nft_id: &Hash256) -> Option<bool> {
        let guard = self.inner.read().ok()?;
        if !guard.nft_indexed_ledgers.contains(ledger_hash) {
            return None;
        }
        Some(
            guard
                .nft_ledgers
                .get(nft_id)
                .is_some_and(|set| set.contains(ledger_hash)),
        )
    }

    fn insert_nft_index(&self, ledger_hash: Hash256, nft_ids: Vec<Hash256>) {
        let add_len = nft_ids.len();
        if add_len > RECENT_NFT_INDEX_MAX_ENTRIES {
            return;
        }
        let Ok(mut guard) = self.inner.write() else {
            return;
        };
        if !guard.nft_indexed_ledgers.insert(ledger_hash) {
            return;
        }
        while !guard.nft_indexed_order.is_empty()
            && (guard.nft_indexed_order.len() >= RECENT_NFT_INDEX_CAP
                || guard.nft_index_entries.saturating_add(add_len) > RECENT_NFT_INDEX_MAX_ENTRIES)
        {
            if let Some((old_hash, old_nfts)) = guard.nft_indexed_order.pop_front() {
                guard.nft_indexed_ledgers.remove(&old_hash);
                guard.nft_index_entries = guard.nft_index_entries.saturating_sub(old_nfts.len());
                for id in old_nfts {
                    if let Some(set) = guard.nft_ledgers.get_mut(&id) {
                        set.remove(&old_hash);
                        if set.is_empty() {
                            guard.nft_ledgers.remove(&id);
                        }
                    }
                }
            }
        }
        for &id in &nft_ids {
            guard.nft_ledgers.entry(id).or_default().insert(ledger_hash);
        }
        guard.nft_index_entries = guard.nft_index_entries.saturating_add(add_len);
        guard.nft_indexed_order.push_back((ledger_hash, nft_ids));
    }

    /// Returns `Some(true)` if `ledger_hash` is indexed and touched `account`,
    /// `Some(false)` if indexed and definitely did NOT touch `account`, or `None` if unindexed.
    pub(super) fn ledger_may_touch_account(
        &self,
        ledger_hash: &Hash256,
        account: &AccountId,
    ) -> Option<bool> {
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

    pub(super) fn insert_account_index(&self, ledger_hash: Hash256, accounts: Vec<AccountId>) {
        let add_len = accounts.len();
        if add_len > RECENT_ACCOUNT_INDEX_MAX_ENTRIES {
            return;
        }
        let Ok(mut guard) = self.inner.write() else {
            return;
        };
        if !guard.indexed_ledgers.insert(ledger_hash) {
            return;
        }
        while !guard.indexed_order.is_empty()
            && (guard.indexed_order.len() >= RECENT_ACCOUNT_INDEX_CAP
                || guard.account_index_entries.saturating_add(add_len)
                    > RECENT_ACCOUNT_INDEX_MAX_ENTRIES)
        {
            if let Some((old_hash, old_accts)) = guard.indexed_order.pop_front() {
                guard.indexed_ledgers.remove(&old_hash);
                guard.account_index_entries =
                    guard.account_index_entries.saturating_sub(old_accts.len());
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
        guard.account_index_entries = guard.account_index_entries.saturating_add(add_len);
        guard.indexed_order.push_back((ledger_hash, accounts));
    }

    pub(crate) fn insert_if_absent(
        &self,
        ledger_hash: Hash256,
        header: LedgerHeader,
        tx_map: SHAMap,
    ) {
        if self.get_ledger(&ledger_hash).is_none() {
            let _ = self.insert(ledger_hash, header, tx_map);
        }
    }

    #[cfg(test)]
    pub(crate) fn lock_write_for_test(&self) -> impl Drop + '_ {
        self.inner.write().expect("RecentTxCache write lock")
    }

    #[cfg(test)]
    pub(crate) fn contains_ledger_for_test(&self, ledger_hash: &Hash256) -> bool {
        self.get_ledger(ledger_hash).is_some()
    }

    fn collect_tx_hashes_and_bytes(tx_map: &SHAMap) -> (Vec<[u8; 32]>, usize) {
        let mut tx_hashes = Vec::new();
        let mut approx_bytes: usize = 0;
        for (k, payload) in tx_map.iter() {
            tx_hashes.push(*k);
            // Leaf payload + SHAMap node/key structural overhead (~128 B/leaf).
            approx_bytes = approx_bytes.saturating_add(payload.len().saturating_add(128));
        }
        (tx_hashes, approx_bytes)
    }

    fn evict_ledgers_for_budget(
        guard: &mut RecentTxCacheInner,
        incoming_bytes: usize,
    ) -> Vec<Arc<CachedTxLedger>> {
        let mut evicted = Vec::new();
        while !guard.order.is_empty()
            && (guard.order.len() >= RECENT_TX_CACHE_CAP
                || guard.cached_bytes.saturating_add(incoming_bytes) > RECENT_TX_CACHE_MAX_BYTES)
        {
            if let Some((old_hash, old_bytes)) = guard.order.pop_front() {
                if let Some(old_entry) = guard.ledgers.remove(&old_hash) {
                    guard.cached_bytes = guard.cached_bytes.saturating_sub(old_bytes);
                    evicted.push(old_entry);
                }
            }
        }
        evicted
    }

    /// Inserts a validated ledger into the cache only if its sequence is within
    /// `RECENT_TX_CACHE_CAP` of `max_validated_seq` under the write lock, avoiding
    /// TOCTOU eviction when the validated tip advances concurrently.
    #[allow(clippy::result_large_err)]
    pub(super) fn insert_if_recent_validated(
        &self,
        ledger_hash: Hash256,
        header: LedgerHeader,
        tx_map: SHAMap,
    ) -> Result<Arc<CachedTxLedger>, (LedgerHeader, SHAMap)> {
        let seq = header.ledger_seq;
        // Fast read-lock pre-check so we don't traverse tx_map unnecessarily.
        if let Ok(guard) = self.inner.read() {
            if let Some(existing) = guard.ledgers.get(&ledger_hash) {
                return Ok(Arc::clone(existing));
            }
            if guard.max_validated_seq != 0
                && guard.max_validated_seq.saturating_sub(seq) >= RECENT_TX_CACHE_CAP as u32
            {
                return Err((header, tx_map));
            }
        }
        // Traverse tx_map outside the write lock.
        let (tx_hashes, approx_bytes) = Self::collect_tx_hashes_and_bytes(&tx_map);
        if approx_bytes > RECENT_TX_CACHE_MAX_BYTES {
            return Err((header, tx_map));
        }
        let (res, evicted_ledgers, evicted_tx_vecs) = {
            let Ok(mut guard) = self.inner.write() else {
                return Err((header, tx_map));
            };
            if let Some(existing) = guard.ledgers.get(&ledger_hash) {
                (Ok(Arc::clone(existing)), Vec::new(), Vec::new())
            } else if guard.max_validated_seq != 0
                && guard.max_validated_seq.saturating_sub(seq) >= RECENT_TX_CACHE_CAP as u32
            {
                (Err((header, tx_map)), Vec::new(), Vec::new())
            } else {
                guard.max_validated_seq = guard.max_validated_seq.max(seq);
                let entry = Arc::new(CachedTxLedger { header, tx_map });
                let evicted_ledgers = Self::evict_ledgers_for_budget(&mut guard, approx_bytes);
                let evicted_tx_vecs =
                    Self::insert_tx_index_locked(&mut guard, ledger_hash, tx_hashes);
                guard.cached_bytes = guard.cached_bytes.saturating_add(approx_bytes);
                guard.order.push_back((ledger_hash, approx_bytes));
                guard.ledgers.insert(ledger_hash, Arc::clone(&entry));
                (Ok(entry), evicted_ledgers, evicted_tx_vecs)
            }
        };
        // Drop evicted SHAMap trees and index allocations outside the write lock.
        drop(evicted_ledgers);
        drop(evicted_tx_vecs);
        res
    }

    pub(super) fn insert(
        &self,
        ledger_hash: Hash256,
        header: LedgerHeader,
        tx_map: SHAMap,
    ) -> Arc<CachedTxLedger> {
        let (tx_hashes, approx_bytes) = Self::collect_tx_hashes_and_bytes(&tx_map);
        let seq = header.ledger_seq;
        let entry = Arc::new(CachedTxLedger { header, tx_map });
        let (out, evicted_ledgers, evicted_tx_vecs) = if let Ok(mut guard) = self.inner.write() {
            guard.max_validated_seq = guard.max_validated_seq.max(seq);
            if let Some(existing) = guard.ledgers.get(&ledger_hash) {
                (Arc::clone(existing), Vec::new(), Vec::new())
            } else if approx_bytes > RECENT_TX_CACHE_MAX_BYTES {
                (entry, Vec::new(), Vec::new())
            } else {
                let evicted_ledgers = Self::evict_ledgers_for_budget(&mut guard, approx_bytes);
                let evicted_tx_vecs =
                    Self::insert_tx_index_locked(&mut guard, ledger_hash, tx_hashes);
                guard.cached_bytes = guard.cached_bytes.saturating_add(approx_bytes);
                guard.order.push_back((ledger_hash, approx_bytes));
                guard.ledgers.insert(ledger_hash, Arc::clone(&entry));
                (entry, evicted_ledgers, evicted_tx_vecs)
            }
        } else {
            (entry, Vec::new(), Vec::new())
        };
        // Drop evicted SHAMap trees and index allocations outside the write lock.
        drop(evicted_ledgers);
        drop(evicted_tx_vecs);
        out
    }
}

fn format_tx_from_cached(
    cached: &CachedTxLedger,
    tx_hash: &Hash256,
    binary: bool,
    api_version: u32,
    node_net_id: u32,
) -> Result<Option<Value>, RpcError> {
    let Some(bytes) = cached.tx_map.get(&tx_hash.0) else {
        return Ok(None);
    };
    format_tx_entry_versioned(
        &cached.header,
        tx_hash,
        bytes,
        binary,
        api_version,
        node_net_id,
    )
    .map(Some)
}

/// Pure-RAM O(1) `tx` lookup from [`RecentTxCache`]. Returns `None` on cache miss.
pub(crate) fn try_tx_lookup_cached(
    node_net_id: u32,
    cache: &RecentTxCache,
    params: &Value,
) -> Option<Result<Value, RpcError>> {
    let api_version = match parse_api_version(params) {
        Ok(v) => v,
        Err(e) => return Some(Err(e)),
    };
    let parsed = match parse_tx_lookup_params(params) {
        Ok(v) => v,
        Err(e) => return Some(Err(e)),
    };
    if parsed.ledger_range.is_some() {
        return None;
    }
    let TxQuery::Hash(tx_hash) = parsed.query else {
        return None;
    };
    let cached = cache.get_ledger_for_tx(&tx_hash.0)?;
    match format_tx_from_cached(&cached, &tx_hash, parsed.binary, api_version, node_net_id) {
        Ok(Some(v)) => Some(Ok(v)),
        Ok(None) => None,
        Err(e) => Some(Err(e)),
    }
}

/// Snapshots the validated `(seq, hash)` pairs needed for an off-loop `tx` lookup
/// without touching unvalidated `seq_to_hash` entries or doing disk I/O.
pub(crate) fn tx_lookup_validated_hashes(
    manager: &LedgerManager,
    params: &Value,
) -> Result<Vec<(u32, Hash256)>, RpcError> {
    let _ = parse_api_version(params)?;
    let parsed = parse_tx_lookup_params(params)?;
    let (oldest, latest) = manager.validated_seq_bounds();
    if oldest == 0 {
        return Ok(Vec::new());
    }
    match parsed.query {
        TxQuery::Ctid { ledger_seq, .. } => {
            if let Some((min_l, max_l)) = parsed.ledger_range {
                let mut hashes = manager.validated_hashes_in_range(min_l, max_l);
                if !(min_l..=max_l).contains(&ledger_seq) {
                    hashes.extend(manager.validated_hashes_in_range(ledger_seq, ledger_seq));
                }
                Ok(hashes)
            } else {
                Ok(manager.validated_hashes_in_range(ledger_seq, ledger_seq))
            }
        }
        TxQuery::Hash(_) => {
            let (start, end) = parsed
                .ledger_range
                .unwrap_or_else(|| (oldest.max(latest.saturating_sub(1023)), latest));
            Ok(manager.validated_hashes_in_range(start, end))
        }
    }
}

/// Off-loop `tx` lookup directly against `TxLedgerStore` (`Arc<dyn NodeStore>`),
/// populating [`RecentTxCache`] on miss so subsequent lookups hit RAM in O(1).
pub(crate) fn tx_lookup_from_store(
    node_net_id: u32,
    store: &dyn NodeStore,
    recent_validated: &[(u32, Hash256)],
    cache: &RecentTxCache,
    params: &Value,
) -> Result<Value, RpcError> {
    tx_lookup_from_store_with_gate(
        node_net_id,
        store,
        recent_validated,
        cache,
        params,
        cache.scan_gate(),
    )
}

pub(super) fn tx_lookup_from_store_with_gate(
    node_net_id: u32,
    store: &dyn NodeStore,
    recent_validated: &[(u32, Hash256)],
    cache: &RecentTxCache,
    params: &Value,
    gate: &TxStoreScanGate,
) -> Result<Value, RpcError> {
    let api_version = parse_api_version(params)?;
    let parsed = parse_tx_lookup_params(params)?;
    match parsed.query {
        TxQuery::Ctid {
            ledger_seq,
            tx_index,
            network_id,
        } => {
            if u32::from(network_id) != node_net_id {
                return Err(RpcError {
                    error: "wrongNetwork",
                    code: Some(4),
                    message: format!(
                        "Wrong network. You should submit this request to a node running on NetworkID: {network_id}"
                    ),
                });
            }
            let mut target_tx_map_loaded = false;
            if let Some(&(_, ledger_hash)) =
                recent_validated.iter().find(|&&(seq, _)| seq == ledger_seq)
            {
                let _scan_permit = gate.try_acquire(MAX_CONCURRENT_UNINDEXED_TX_SCANS)?;
                let cached = if let Some(entry) = cache.get_ledger(&ledger_hash) {
                    Some(entry)
                } else {
                    load_tx_map_if_available(store, &ledger_hash.0)?.map(|(header, tx_map)| {
                        match cache.insert_if_recent_validated(ledger_hash, header, tx_map) {
                            Ok(entry) => entry,
                            Err((header, tx_map)) => Arc::new(CachedTxLedger { header, tx_map }),
                        }
                    })
                };
                if let Some(entry) = cached {
                    target_tx_map_loaded = true;
                    if let Some((tx_hash, bytes)) =
                        find_tx_by_index_in_map(&entry.tx_map, tx_index)?
                    {
                        return format_tx_entry_versioned(
                            &entry.header,
                            &tx_hash,
                            bytes,
                            parsed.binary,
                            api_version,
                            node_net_id,
                        );
                    }
                }
            }
            if let Some((min_l, max_l)) = parsed.ledger_range {
                let seqs: HashSet<u32> = recent_validated.iter().map(|&(s, _)| s).collect();
                let searched_all =
                    target_tx_map_loaded && (min_l..=max_l).all(|s| seqs.contains(&s));
                return Ok(txn_not_found_with_searched_all(searched_all));
            }
            Err(RpcError::txn_not_found("Transaction not found."))
        }
        TxQuery::Hash(tx_hash) => {
            if let Some((min_l, max_l)) = parsed.ledger_range {
                let seq_to_hash: HashMap<u32, Hash256> = recent_validated.iter().copied().collect();
                if seq_to_hash.is_empty() {
                    return Ok(txn_not_found_with_searched_all(false));
                }
                let mut searched_all = true;
                let mut scan_permit: Option<TxStoreScanPermit> = None;
                for seq in (min_l..=max_l).rev() {
                    let Some(&ledger_hash) = seq_to_hash.get(&seq) else {
                        searched_all = false;
                        continue;
                    };
                    match cache.ledger_has_tx(&ledger_hash, &tx_hash.0) {
                        Some(false) => continue,
                        Some(true) => {
                            if let Some(entry) = cache.get_ledger(&ledger_hash) {
                                if let Some(val) = format_tx_from_cached(
                                    &entry,
                                    &tx_hash,
                                    parsed.binary,
                                    api_version,
                                    node_net_id,
                                )? {
                                    return Ok(val);
                                }
                                continue;
                            }
                            if scan_permit.is_none() {
                                scan_permit =
                                    Some(gate.try_acquire(MAX_CONCURRENT_UNINDEXED_TX_SCANS)?);
                            }
                            let Some((header, tx_map)) =
                                load_tx_map_if_available(store, &ledger_hash.0)?
                            else {
                                searched_all = false;
                                continue;
                            };
                            let tmp = CachedTxLedger { header, tx_map };
                            if let Some(val) = format_tx_from_cached(
                                &tmp,
                                &tx_hash,
                                parsed.binary,
                                api_version,
                                node_net_id,
                            )? {
                                return Ok(val);
                            }
                            continue;
                        }
                        None => {}
                    }
                    if let Some(entry) = cache.get_ledger(&ledger_hash) {
                        if let Some(val) = format_tx_from_cached(
                            &entry,
                            &tx_hash,
                            parsed.binary,
                            api_version,
                            node_net_id,
                        )? {
                            return Ok(val);
                        }
                        continue;
                    }
                    if scan_permit.is_none() {
                        scan_permit = Some(gate.try_acquire(MAX_CONCURRENT_UNINDEXED_TX_SCANS)?);
                    }
                    let Some((header, tx_map)) = load_tx_map_if_available(store, &ledger_hash.0)?
                    else {
                        searched_all = false;
                        continue;
                    };
                    let hashes: Vec<[u8; 32]> = tx_map.iter().map(|(k, _)| *k).collect();
                    cache.insert_tx_index(ledger_hash, hashes);
                    let tmp = CachedTxLedger { header, tx_map };
                    if let Some(val) = format_tx_from_cached(
                        &tmp,
                        &tx_hash,
                        parsed.binary,
                        api_version,
                        node_net_id,
                    )? {
                        return Ok(val);
                    }
                }
                return Ok(txn_not_found_with_searched_all(searched_all));
            }
            if let Some(cached) = cache.get_ledger_for_tx(&tx_hash.0) {
                if recent_validated
                    .iter()
                    .any(|&(_, h)| h.0 == cached.header.hash)
                {
                    if let Some(val) = format_tx_from_cached(
                        &cached,
                        &tx_hash,
                        parsed.binary,
                        api_version,
                        node_net_id,
                    )? {
                        return Ok(val);
                    }
                }
            }
            // O(1) hit in the 1,024-ledger tx index when the ledger was evicted from the 128-ledger SHAMap cache.
            if let Some(lgr_hash) = cache.get_ledger_hash_for_tx(&tx_hash.0) {
                if recent_validated.iter().any(|&(_, h)| h == lgr_hash) {
                    let _scan_permit = gate.try_acquire(MAX_CONCURRENT_UNINDEXED_TX_SCANS)?;
                    if let Some((header, tx_map)) = load_tx_map_if_available(store, &lgr_hash.0)? {
                        let tmp = CachedTxLedger { header, tx_map };
                        if let Some(val) = format_tx_from_cached(
                            &tmp,
                            &tx_hash,
                            parsed.binary,
                            api_version,
                            node_net_id,
                        )? {
                            return Ok(val);
                        }
                    }
                }
            }
            let mut scan_permit: Option<TxStoreScanPermit> = None;
            for (offset, &(_seq, ledger_hash)) in recent_validated.iter().rev().enumerate() {
                match cache.ledger_has_tx(&ledger_hash, &tx_hash.0) {
                    Some(false) => continue,
                    Some(true) => {
                        if let Some(entry) = cache.get_ledger(&ledger_hash) {
                            if let Some(val) = format_tx_from_cached(
                                &entry,
                                &tx_hash,
                                parsed.binary,
                                api_version,
                                node_net_id,
                            )? {
                                return Ok(val);
                            }
                            continue;
                        }
                        if scan_permit.is_none() {
                            scan_permit =
                                Some(gate.try_acquire(MAX_CONCURRENT_UNINDEXED_TX_SCANS)?);
                        }
                        if let Some((header, tx_map)) =
                            load_tx_map_if_available(store, &ledger_hash.0)?
                        {
                            let tmp = CachedTxLedger { header, tx_map };
                            if let Some(val) = format_tx_from_cached(
                                &tmp,
                                &tx_hash,
                                parsed.binary,
                                api_version,
                                node_net_id,
                            )? {
                                return Ok(val);
                            }
                        }
                        continue;
                    }
                    None => {}
                }
                if let Some(entry) = cache.get_ledger(&ledger_hash) {
                    if let Some(val) = format_tx_from_cached(
                        &entry,
                        &tx_hash,
                        parsed.binary,
                        api_version,
                        node_net_id,
                    )? {
                        return Ok(val);
                    }
                    continue;
                }
                if scan_permit.is_none() {
                    scan_permit = Some(gate.try_acquire(MAX_CONCURRENT_UNINDEXED_TX_SCANS)?);
                }
                let Some((header, tx_map)) = load_tx_map_if_available(store, &ledger_hash.0)?
                else {
                    continue;
                };
                if offset < RECENT_TX_CACHE_CAP {
                    let cached = cache.insert(ledger_hash, header, tx_map);
                    if let Some(val) = format_tx_from_cached(
                        &cached,
                        &tx_hash,
                        parsed.binary,
                        api_version,
                        node_net_id,
                    )? {
                        return Ok(val);
                    }
                } else {
                    let hashes: Vec<[u8; 32]> = tx_map.iter().map(|(k, _)| *k).collect();
                    cache.insert_tx_index(ledger_hash, hashes);
                    let tmp = CachedTxLedger { header, tx_map };
                    if let Some(val) = format_tx_from_cached(
                        &tmp,
                        &tx_hash,
                        parsed.binary,
                        api_version,
                        node_net_id,
                    )? {
                        return Ok(val);
                    }
                }
            }
            Err(RpcError::txn_not_found("Transaction not found."))
        }
    }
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
        if let Some(mb) = meta_bytes_opt {
            if let Ok(meta_obj) = deserialize(mb) {
                if let Some(tx_idx) = meta_obj.get_u32(&sf::TRANSACTION_INDEX) {
                    if let Some(c) = format_ctid(ledger_seq, tx_idx, network_id) {
                        item.insert("ctid".to_owned(), Value::String(c));
                    }
                }
            }
        }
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

/// Maximum serialized JSON byte size for an expanded `ledger` RPC response (16 MiB).
pub(crate) const MAX_LEDGER_EXPAND_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

/// Computes the exact UTF-8 JSON serialized byte length of `val` without allocating a buffer.
pub(crate) fn json_value_byte_len(val: &Value) -> usize {
    struct ByteCounter(usize);
    impl std::io::Write for ByteCounter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0 = self.0.saturating_add(buf.len());
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut counter = ByteCounter(0);
    let _ = serde_json::to_writer(&mut counter, val);
    counter.0
}

pub(crate) fn format_ledger_with_txs(
    header: &LedgerHeader,
    tx_map: &SHAMap,
    validated: bool,
    network_id: u32,
    params: &Value,
) -> Result<Value, RpcError> {
    format_ledger_with_txs_inner(header, Some(tx_map), false, validated, network_id, params)
}

/// Off-loop `ledger(ledger_index: "current")` formatter for the open ledger
/// (omitting closed-only header fields and returning `ledger_current_index`).
pub(crate) fn format_open_ledger_with_txs(
    header: &LedgerHeader,
    tx_map: &SHAMap,
    network_id: u32,
    params: &Value,
) -> Result<Value, RpcError> {
    format_ledger_with_txs_inner(header, Some(tx_map), true, false, network_id, params)
}

fn format_ledger_with_txs_inner(
    header: &LedgerHeader,
    tx_map: Option<&SHAMap>,
    is_open: bool,
    validated: bool,
    network_id: u32,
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
    if binary {
        ledger_map.insert("closed".to_owned(), Value::Bool(!is_open));
        if !is_open {
            ledger_map.insert(
                "ledger_data".to_owned(),
                Value::String(hex::encode_upper(header.encode_raw(false))),
            );
        }
    } else {
        ledger_map.insert("closed".to_owned(), Value::Bool(!is_open));
        ledger_map.insert(
            "ledger_index".to_owned(),
            if api_version >= 2 {
                json!(seq)
            } else {
                Value::String(seq.to_string())
            },
        );
        ledger_map.insert(
            "parent_hash".to_owned(),
            Value::String(hex::encode_upper(header.parent_hash)),
        );
        if !is_open {
            ledger_map.insert(
                "account_hash".to_owned(),
                Value::String(hex::encode_upper(header.account_hash)),
            );
            ledger_map.insert("close_flags".to_owned(), json!(header.close_flags));
            ledger_map.insert("close_time".to_owned(), json!(header.close_time));
            ledger_map.insert(
                "close_time_human".to_owned(),
                Value::String(ripple_epoch_to_human(header.close_time)),
            );
            ledger_map.insert(
                "close_time_iso".to_owned(),
                Value::String(ripple_epoch_to_iso(header.close_time)),
            );
            ledger_map.insert(
                "close_time_resolution".to_owned(),
                json!(header.close_time_resolution),
            );
            ledger_map.insert("ledger_hash".to_owned(), Value::String(hash_hex.clone()));
            ledger_map.insert(
                "parent_close_time".to_owned(),
                json!(header.parent_close_time),
            );
            ledger_map.insert(
                "total_coins".to_owned(),
                Value::String(header.drops.to_string()),
            );
            ledger_map.insert(
                "transaction_hash".to_owned(),
                Value::String(hex::encode_upper(header.tx_hash)),
            );
        }
    }

    const MAX_LEDGER_INLINE_TXS: usize = 4096;
    if transactions {
        let Some(tx_map) = tx_map else {
            return Err(RpcError::lgr_not_found("ledgerNotFound"));
        };
        let mut txs_json = Vec::new();
        let mut approx_bytes: usize = 2048;
        for (key, payload) in tx_map.iter() {
            if txs_json.len() >= MAX_LEDGER_INLINE_TXS {
                return Err(RpcError::invalid_params(
                    "ledger has too many transactions for inline expansion; query by tx hash or ledger_data",
                ));
            }
            let entry = format_ledger_tx_entry_versioned(
                key,
                payload,
                tx_map.kind(),
                seq,
                header.close_time,
                validated,
                expand,
                binary,
                api_version,
                network_id,
            )?;
            approx_bytes = approx_bytes
                .saturating_add(json_value_byte_len(&entry))
                .saturating_add(1);
            if approx_bytes > MAX_LEDGER_EXPAND_RESPONSE_BYTES {
                return Err(RpcError::invalid_params(
                    "ledger response exceeds maximum inline byte limit; query by tx hash or ledger_data",
                ));
            }
            txs_json.push(entry);
        }
        ledger_map.insert("transactions".to_owned(), Value::Array(txs_json));
    }

    let mut res = serde_json::Map::new();
    res.insert("status".to_owned(), Value::String("success".to_owned()));
    res.insert("validated".to_owned(), Value::Bool(validated));
    if is_open {
        res.insert("ledger_current_index".to_owned(), json!(seq));
    } else {
        res.insert("ledger_index".to_owned(), json!(seq));
        res.insert("ledger_hash".to_owned(), Value::String(hash_hex));
    }
    res.insert("ledger".to_owned(), Value::Object(ledger_map));
    let out = Value::Object(res);
    if (transactions || expand) && json_value_byte_len(&out) > MAX_LEDGER_EXPAND_RESPONSE_BYTES {
        return Err(RpcError::invalid_params(
            "ledger response exceeds maximum inline byte limit; query by tx hash or ledger_data",
        ));
    }
    Ok(out)
}

/// Pure-RAM `ledger(transactions: true)` served from [`RecentTxCache`]. Returns `None` on miss.
pub(crate) fn try_ledger_with_txs_cached(
    cache: &RecentTxCache,
    ledger_hash: &Hash256,
    validated: bool,
    network_id: u32,
    params: &Value,
) -> Option<Result<Value, RpcError>> {
    let cached = cache.get_ledger(ledger_hash)?;
    Some(format_ledger_with_txs(
        &cached.header,
        &cached.tx_map,
        validated,
        network_id,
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
    network_id: u32,
    params: &Value,
) -> Result<Option<Value>, RpcError> {
    ledger_with_txs_from_store_with_gate(
        store,
        ledger_hash,
        cache,
        validated,
        network_id,
        params,
        cache.scan_gate(),
    )
}

fn load_ledger_header_only(
    store: &dyn NodeStore,
    ledger_hash: &[u8; 32],
) -> Result<Option<LedgerHeader>, RpcError> {
    let Some(obj) = store.fetch(ledger_hash).map_err(syntax)? else {
        return Ok(None);
    };
    if obj.object_type != xrpl_nodestore::NodeObjectType::HotLedger {
        return Err(syntax(
            xrpl_nodestore::NodeStoreError::UnexpectedObjectType {
                expected: "HotLedger",
                actual: obj.object_type,
            },
        ));
    }
    let header = LedgerHeader::decode_prefixed(&obj.data, false).map_err(syntax)?;
    if header.hash != *ledger_hash {
        return Err(syntax(format!(
            "ledger header hash mismatch: expected {}, got {}",
            hex::encode_upper(ledger_hash),
            hex::encode_upper(header.hash),
        )));
    }
    Ok(Some(header))
}

pub(super) fn ledger_with_txs_from_store_with_gate(
    store: &dyn NodeStore,
    ledger_hash: Hash256,
    cache: &RecentTxCache,
    validated: bool,
    network_id: u32,
    params: &Value,
    gate: &TxStoreScanGate,
) -> Result<Option<Value>, RpcError> {
    if let Some(cached) = cache.get_ledger(&ledger_hash) {
        return format_ledger_with_txs(
            &cached.header,
            &cached.tx_map,
            validated,
            network_id,
            params,
        )
        .map(Some);
    }
    let want_txs = params
        .get("transactions")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !want_txs {
        let Some(header) = load_ledger_header_only(store, &ledger_hash.0)? else {
            return Ok(None);
        };
        return format_ledger_with_txs_inner(&header, None, false, validated, network_id, params)
            .map(Some);
    }
    let _scan_permit = gate.try_acquire(MAX_CONCURRENT_UNINDEXED_TX_SCANS)?;
    let Some((header, tx_map)) = load_tx_map_if_available(store, &ledger_hash.0)? else {
        return Ok(None);
    };
    if validated {
        match cache.insert_if_recent_validated(ledger_hash, header, tx_map) {
            Ok(cached) => {
                format_ledger_with_txs(&cached.header, &cached.tx_map, true, network_id, params)
                    .map(Some)
            }
            Err((header, tx_map)) => {
                format_ledger_with_txs(&header, &tx_map, true, network_id, params).map(Some)
            }
        }
    } else {
        format_ledger_with_txs(&header, &tx_map, false, network_id, params).map(Some)
    }
}

/// Parses and validates the required 64-hex `tx_hash` parameter for `transaction_entry`.
pub(crate) fn parse_transaction_entry_tx_hash(params: &Value) -> Result<Hash256, RpcError> {
    let tx_str = params
        .get("tx_hash")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("Missing or invalid field 'tx_hash'."))?;
    if tx_str.len() != 64 {
        return Err(RpcError::invalid_params(
            "Field 'tx_hash' must be a 64-character hex string.",
        ));
    }
    tx_str
        .parse::<Hash256>()
        .map_err(|_| RpcError::invalid_params("Malformed field 'tx_hash'."))
}

/// Formats `rippled`'s exact `transaction_entry` response for a transaction inside a specific ledger
/// (supporting both API v1 and API v2 envelopes).
pub(crate) fn format_transaction_entry(
    header: &LedgerHeader,
    tx_map: &SHAMap,
    tx_hash: &Hash256,
    validated: bool,
    api_version: u32,
) -> Result<Value, RpcError> {
    let Some(bytes) = tx_map.try_get(tx_hash.as_bytes()).map_err(syntax)? else {
        return Err(RpcError::transaction_not_found("Transaction not found."));
    };
    let hash_str = hex::encode_upper(tx_hash.as_bytes());
    let (mut tx_json, meta_json) = if tx_map.kind() == SHAMapKind::TransactionWithMeta {
        let mut cursor = bytes;
        let raw_tx = read_vl(&mut cursor).map_err(syntax)?;
        let raw_meta = read_vl(&mut cursor).map_err(syntax)?;
        let tx_obj = deserialize(raw_tx).map_err(syntax)?;
        let meta_obj = deserialize(raw_meta).map_err(syntax)?;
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
        (tx_json, meta_json)
    } else {
        let tx_obj = deserialize(bytes).map_err(syntax)?;
        let tx_json = stobject_to_json(&tx_obj).map_err(syntax)?;
        (tx_json, Value::Null)
    };

    if api_version >= 2 {
        apply_v2_payment_deliver_max(&mut tx_json);
        return Ok(json!({
            "status": "success",
            "hash": hash_str,
            "tx_json": tx_json,
            "meta": meta_json,
            "ledger_index": header.ledger_seq,
            "ledger_hash": hex::encode_upper(header.hash),
            "close_time_iso": ripple_epoch_to_iso(header.close_time),
            "validated": validated,
        }));
    }

    if let Some(m) = tx_json.as_object_mut() {
        m.insert("hash".to_owned(), Value::String(hash_str));
    }
    Ok(json!({
        "status": "success",
        "tx_json": tx_json,
        "metadata": meta_json,
        "ledger_index": header.ledger_seq,
        "ledger_hash": hex::encode_upper(header.hash),
        "validated": validated,
    }))
}

/// Off-loop `transaction_entry` served directly from [`RecentTxCache`] and `TxLedgerStore`.
pub(crate) fn transaction_entry_from_store(
    store: &dyn NodeStore,
    cache: &RecentTxCache,
    ledger_hash: Hash256,
    tx_hash: Hash256,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    transaction_entry_from_store_with_gate(
        store,
        cache,
        ledger_hash,
        tx_hash,
        validated,
        params,
        cache.scan_gate(),
    )
}

pub(super) fn transaction_entry_from_store_with_gate(
    store: &dyn NodeStore,
    cache: &RecentTxCache,
    ledger_hash: Hash256,
    tx_hash: Hash256,
    validated: bool,
    params: &Value,
    gate: &TxStoreScanGate,
) -> Result<Value, RpcError> {
    let api_version = parse_api_version(params)?;
    if let Some(cached) = cache.get_ledger(&ledger_hash) {
        return format_transaction_entry(
            &cached.header,
            &cached.tx_map,
            &tx_hash,
            validated,
            api_version,
        );
    }
    let _scan_permit = gate.try_acquire(MAX_CONCURRENT_UNINDEXED_TX_SCANS)?;
    let Some((header, tx_map)) = load_tx_map_if_available(store, &ledger_hash.0)? else {
        return Err(RpcError::lgr_not_found("Ledger not found."));
    };
    if validated {
        match cache.insert_if_recent_validated(ledger_hash, header, tx_map) {
            Ok(cached) => format_transaction_entry(
                &cached.header,
                &cached.tx_map,
                &tx_hash,
                true,
                api_version,
            ),
            Err((header, tx_map)) => {
                format_transaction_entry(&header, &tx_map, &tx_hash, true, api_version)
            }
        }
    } else {
        format_transaction_entry(&header, &tx_map, &tx_hash, false, api_version)
    }
}

#[cfg(test)]
mod recent_tx_cache_budget_tests {
    use super::*;

    #[test]
    fn recent_tx_cache_bounds_bytes_and_index_entries() {
        let cache = RecentTxCache::new();
        let mut first_hash = Hash256::ZERO;
        let mut last_hash = Hash256::ZERO;
        let mut first_tx_hash = [0u8; 32];
        let mut last_tx_hash = [0u8; 32];

        // 128 ledgers x 4,000 txs (512,000 txs total, ~320+ MiB raw payload) exceeds both
        // RECENT_TX_CACHE_MAX_BYTES (128 MiB) and RECENT_TX_INDEX_MAX_ENTRIES (262,144).
        let payload = vec![0xAAu8; 512];
        for lgr_idx in 0u32..128 {
            let mut lgr_bytes = [0u8; 32];
            lgr_bytes[..4].copy_from_slice(&lgr_idx.to_be_bytes());
            let lgr_hash = Hash256(lgr_bytes);
            if lgr_idx == 0 {
                first_hash = lgr_hash;
            }
            last_hash = lgr_hash;

            let mut tx_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
            for tx_idx in 0u32..4_000 {
                let mut key = [0u8; 32];
                key[..4].copy_from_slice(&lgr_idx.to_be_bytes());
                key[4..8].copy_from_slice(&tx_idx.to_be_bytes());
                if lgr_idx == 0 && tx_idx == 0 {
                    first_tx_hash = key;
                }
                if lgr_idx == 127 && tx_idx == 0 {
                    last_tx_hash = key;
                }
                tx_map.put(key, payload.clone()).unwrap();
            }
            let header = LedgerHeader {
                ledger_seq: 100 + lgr_idx,
                hash: lgr_bytes,
                validated: true,
                ..LedgerHeader::default()
            };
            cache.insert(lgr_hash, header, tx_map);

            // Also stress account & NFT inverted indexes past their entry caps.
            let accts: Vec<AccountId> = (0u32..5_000)
                .map(|i| {
                    let mut b = [0u8; 20];
                    b[..4].copy_from_slice(&lgr_idx.to_be_bytes());
                    b[4..8].copy_from_slice(&i.to_be_bytes());
                    AccountId::from_bytes(b)
                })
                .collect();
            cache.insert_account_index(lgr_hash, accts);

            let nfts: Vec<Hash256> = (0u32..3_000)
                .map(|i| {
                    let mut b = [0u8; 32];
                    b[..4].copy_from_slice(&lgr_idx.to_be_bytes());
                    b[4..8].copy_from_slice(&i.to_be_bytes());
                    Hash256(b)
                })
                .collect();
            cache.insert_nft_index(lgr_hash, nfts);
        }

        let guard = cache.inner.read().unwrap();
        assert!(
            guard.cached_bytes <= RECENT_TX_CACHE_MAX_BYTES,
            "cached_bytes {} exceeded budget {}",
            guard.cached_bytes,
            RECENT_TX_CACHE_MAX_BYTES
        );
        assert!(
            guard.tx_index.len() <= RECENT_TX_INDEX_MAX_ENTRIES,
            "tx_index len {} exceeded budget {}",
            guard.tx_index.len(),
            RECENT_TX_INDEX_MAX_ENTRIES
        );
        assert!(
            guard.account_index_entries <= RECENT_ACCOUNT_INDEX_MAX_ENTRIES,
            "account_index_entries {} exceeded budget {}",
            guard.account_index_entries,
            RECENT_ACCOUNT_INDEX_MAX_ENTRIES
        );
        assert!(
            guard.nft_index_entries <= RECENT_NFT_INDEX_MAX_ENTRIES,
            "nft_index_entries {} exceeded budget {}",
            guard.nft_index_entries,
            RECENT_NFT_INDEX_MAX_ENTRIES
        );
        // Newest ledger must remain cached and indexed.
        assert!(guard.ledgers.contains_key(&last_hash));
        assert_eq!(guard.tx_index.get(&last_tx_hash), Some(&last_hash));
        assert!(guard.indexed_ledgers.contains(&last_hash));
        assert!(guard.nft_indexed_ledgers.contains(&last_hash));
        // Oldest evicted ledger must be purged from every structure.
        assert!(!guard.ledgers.contains_key(&first_hash));
        assert!(!guard.tx_index.contains_key(&first_tx_hash));
        assert!(!guard.tx_indexed_ledgers.contains(&first_hash));
        assert!(!guard.indexed_ledgers.contains(&first_hash));
        assert!(!guard.nft_indexed_ledgers.contains(&first_hash));

        // Snapshot counts before attempting oversized single-entry insertions.
        let ledgers_before = guard.ledgers.len();
        let cached_bytes_before = guard.cached_bytes;
        let tx_index_entries_before = guard.tx_index_entries;
        let account_index_entries_before = guard.account_index_entries;
        let nft_index_entries_before = guard.nft_index_entries;
        drop(guard);

        // Oversized single ledger (> RECENT_TX_CACHE_MAX_BYTES) and oversized index batches
        // must be skipped without evicting existing entries or exceeding any budget.
        let oversized_hash = Hash256([0xFFu8; 32]);
        let mut oversized_tx_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
        oversized_tx_map
            .put([0xEEu8; 32], vec![0xBBu8; RECENT_TX_CACHE_MAX_BYTES])
            .unwrap();
        let oversized_header = LedgerHeader {
            ledger_seq: 100 + 128,
            hash: [0xFFu8; 32],
            validated: true,
            ..LedgerHeader::default()
        };
        let (oversized_header, oversized_tx_map) = cache
            .insert_if_recent_validated(oversized_hash, oversized_header, oversized_tx_map)
            .err()
            .expect("oversized ledger must not be cached by insert_if_recent_validated");
        let _ = cache.insert(oversized_hash, oversized_header, oversized_tx_map);
        cache.insert_tx_index(
            oversized_hash,
            vec![[0xEEu8; 32]; RECENT_TX_INDEX_MAX_ENTRIES + 1],
        );
        cache.insert_account_index(
            oversized_hash,
            vec![AccountId::from_bytes([0xEEu8; 20]); RECENT_ACCOUNT_INDEX_MAX_ENTRIES + 1],
        );
        cache.insert_nft_index(
            oversized_hash,
            vec![Hash256([0xEEu8; 32]); RECENT_NFT_INDEX_MAX_ENTRIES + 1],
        );

        let guard = cache.inner.read().unwrap();
        assert_eq!(guard.ledgers.len(), ledgers_before);
        assert_eq!(guard.cached_bytes, cached_bytes_before);
        assert!(guard.cached_bytes <= RECENT_TX_CACHE_MAX_BYTES);
        assert_eq!(guard.tx_index_entries, tx_index_entries_before);
        assert!(guard.tx_index.len() <= RECENT_TX_INDEX_MAX_ENTRIES);
        assert_eq!(guard.account_index_entries, account_index_entries_before);
        assert!(guard.account_index_entries <= RECENT_ACCOUNT_INDEX_MAX_ENTRIES);
        assert_eq!(guard.nft_index_entries, nft_index_entries_before);
        assert!(guard.nft_index_entries <= RECENT_NFT_INDEX_MAX_ENTRIES);
        // Existing cached/indexed entries must remain intact, and the oversized ledger
        // must remain uncached/unindexed so unindexed lookup fallback is preserved.
        assert!(guard.ledgers.contains_key(&last_hash));
        assert_eq!(guard.tx_index.get(&last_tx_hash), Some(&last_hash));
        assert!(guard.indexed_ledgers.contains(&last_hash));
        assert!(guard.nft_indexed_ledgers.contains(&last_hash));
        assert!(!guard.ledgers.contains_key(&oversized_hash));
        assert!(!guard.tx_indexed_ledgers.contains(&oversized_hash));
        assert!(!guard.indexed_ledgers.contains(&oversized_hash));
        assert!(!guard.nft_indexed_ledgers.contains(&oversized_hash));
    }

    #[test]
    fn book_changes_gates_warm_recent_tx_cache_hits() {
        let store = xrpl_nodestore::MemoryNodeStore::new();
        let cache = RecentTxCache::default();
        let gate = TxStoreScanGate::new();
        let hash = Hash256([0x44u8; 32]);
        let header = LedgerHeader {
            ledger_seq: 100,
            hash: hash.0,
            validated: true,
            ..LedgerHeader::default()
        };
        assert!(cache
            .insert_if_recent_validated(hash, header, SHAMap::new(SHAMapKind::TransactionWithMeta),)
            .is_ok());

        let mut held = Vec::new();
        for _ in 0..MAX_CONCURRENT_UNINDEXED_TX_SCANS {
            held.push(gate.try_acquire(MAX_CONCURRENT_UNINDEXED_TX_SCANS).unwrap());
        }

        let err = book_changes_from_store_with_gate(&store, &cache, hash, true, &gate)
            .expect_err("saturated scan gate must reject warm-cache book_changes with tooBusy");
        assert_eq!(err.error, "tooBusy");

        held.pop();
        let ok = book_changes_from_store_with_gate(&store, &cache, hash, true, &gate)
            .expect("releasing one permit must allow warm-cache book_changes");
        assert!(ok.is_some());
    }

    #[test]
    fn nft_history_paginates_multiple_txs_in_same_ledger_without_skips() {
        let store = xrpl_nodestore::MemoryNodeStore::new();
        let cache = RecentTxCache::default();
        let nft_id = Hash256([0xABu8; 32]);

        let make_nft_tx_entry = |tx_index: u32, tag: u8| -> ([u8; 32], Vec<u8>) {
            let mut tx = STObject::new();
            tx.set_u16(sf::TRANSACTION_TYPE, 26).unwrap(); // NFTokenBurn
            tx.set_account(sf::ACCOUNT, AccountId::from_bytes([tag; 20]))
                .unwrap();
            tx.set_u32(sf::SEQUENCE, tx_index + 1).unwrap();
            tx.set_h256(sf::NFTOKEN_ID, nft_id).unwrap();
            let tx_bytes = xrpl_codec::serialize(&tx).unwrap();

            let mut meta = STObject::new();
            meta.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
            meta.set_u32(sf::TRANSACTION_INDEX, tx_index).unwrap();
            meta.set_array(sf::AFFECTED_NODES, xrpl_codec::STArray::new())
                .unwrap();
            let meta_bytes = xrpl_codec::serialize(&meta).unwrap();

            let mut leaf = Vec::new();
            xrpl_codec::write_vl(&tx_bytes, &mut leaf).unwrap();
            xrpl_codec::write_vl(&meta_bytes, &mut leaf).unwrap();
            ([tag; 32], leaf)
        };

        // Ledger 100: 3 NFT txs at indices 0, 2, 5.
        let l100_hash = Hash256([0x10u8; 32]);
        let mut l100_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
        for (idx, tag) in [(0u32, 0x01u8), (2, 0x02), (5, 0x03)] {
            let (k, v) = make_nft_tx_entry(idx, tag);
            l100_map.put(k, v).unwrap();
        }
        cache
            .insert_if_recent_validated(
                l100_hash,
                LedgerHeader {
                    ledger_seq: 100,
                    hash: l100_hash.0,
                    validated: true,
                    ..LedgerHeader::default()
                },
                l100_map,
            )
            .unwrap();

        // Ledger 101: 2 NFT txs at indices 1, 4.
        let l101_hash = Hash256([0x11u8; 32]);
        let mut l101_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
        for (idx, tag) in [(1u32, 0x04u8), (4, 0x05)] {
            let (k, v) = make_nft_tx_entry(idx, tag);
            l101_map.put(k, v).unwrap();
        }
        cache
            .insert_if_recent_validated(
                l101_hash,
                LedgerHeader {
                    ledger_seq: 101,
                    hash: l101_hash.0,
                    validated: true,
                    ..LedgerHeader::default()
                },
                l101_map,
            )
            .unwrap();

        let recent_validated = vec![(100, l100_hash), (101, l101_hash)];

        // Test both reverse (default) and forward pagination with limit=2 (splits mid-ledger)
        // and limit=1 (every single tx requires a continuation marker).
        for (forward, expected_tags) in [
            (false, vec![0x05u8, 0x04, 0x03, 0x02, 0x01]),
            (true, vec![0x01u8, 0x02, 0x03, 0x04, 0x05]),
        ] {
            for page_limit in [1usize, 2] {
                let mut collected = Vec::new();
                let mut marker: Option<Value> = None;
                let mut pages = 0usize;
                loop {
                    let mut req = json!({
                        "nft_id": nft_id.to_string(),
                        "ledger_index_min": 100,
                        "ledger_index_max": 101,
                        "limit": page_limit,
                        "forward": forward,
                        "api_version": 2,
                    });
                    if let Some(m) = marker.take() {
                        req["marker"] = m;
                    }
                    let resp =
                        nft_history_from_store(&store, &cache, &recent_validated, &req).unwrap();
                    let txs = resp["transactions"].as_array().unwrap();
                    assert!(txs.len() <= page_limit);
                    for entry in txs {
                        let hash_hex = entry["hash"].as_str().unwrap();
                        let tag = u8::from_str_radix(&hash_hex[..2], 16).unwrap();
                        collected.push(tag);
                    }
                    pages += 1;
                    marker = resp.get("marker").cloned();
                    if marker.is_none() {
                        break;
                    }
                    assert!(pages < 10, "pagination loop must terminate");
                }
                assert_eq!(
                    collected, expected_tags,
                    "multi-page nft_history (forward={forward}, limit={page_limit}) must return every tx without skips or duplicates"
                );
            }
        }
    }
}
