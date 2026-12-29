//! Account-scoped read-only RPC handlers (`account_channels`, `account_currencies`,
//! `account_offers`, `account_nfts`, `deposit_authorized`, `noripple_check`).

use super::*;

pub(super) fn account_channels(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
    let account = parse_account_field(params, "account")?;
    let dest_filter = match params.get("destination_account").and_then(Value::as_str) {
        Some(s) => Some(
            AccountId::from_base58(s)
                .map_err(|_| RpcError::act_malformed("Malformed 'destination_account'."))?,
        ),
        None => None,
    };
    let limit = match params.get("limit") {
        None | Some(Value::Null) => 200usize,
        Some(v) => v
            .as_u64()
            .filter(|&n| n != 0)
            .map(|n| n.min(MAX_SCAN_ENTRIES as u64) as usize)
            .ok_or_else(|| RpcError::invalid_params("limit must be a positive integer"))?,
    };
    let marker = parse_dir_page_marker(params)?;

    if view
        .read_uncached(&Keylet::account(&account))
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
    let mut channels = Vec::new();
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
            .read_uncached(&page_kl)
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
                if channels.len() >= limit || scanned >= max_scan {
                    next_marker = Some((key, page_idx));
                    stopped = true;
                    break;
                }
                scanned += 1;
                if let Some(sle) = view
                    .read_uncached(&Keylet::unchecked(key))
                    .map_err(|e| RpcError::internal(format!("directory scan failed: {e}")))?
                {
                    if sle.get_u16(&sf::LEDGER_ENTRY_TYPE)
                        == Some(LedgerEntryType::PayChannel as u16)
                    {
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
                                        Value::String(
                                            AccountPublicKey::from_public_key(pub_key).to_base58(),
                                        ),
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
                }
            }
            if stopped {
                break;
            }
        } else if resume_obj.is_some() {
            return Err(RpcError::invalid_params("Invalid marker."));
        }
        match dir.get_u64(&sf::INDEX_NEXT) {
            Some(next) if next != 0 => {
                if channels.len() >= limit || scanned >= max_scan {
                    next_marker = peek_next_view_dir_entry(view, root_key, next, &mut visited)?;
                    break;
                }
                page_idx = next;
            }
            _ => break,
        }
    }

    let mut out = serde_json::Map::new();
    out.insert("account".to_owned(), Value::String(account.to_base58()));
    out.insert("channels".to_owned(), Value::Array(channels));
    out.insert("limit".to_owned(), json!(limit));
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
pub(super) fn cmp_iou_magnitude(a: &STAmount, b: &STAmount) -> std::cmp::Ordering {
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

pub(super) fn account_currencies(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
    account_currencies_with_limit(
        view,
        params,
        super::gateway_balances::MAX_OPEN_VIEW_AGGREGATE_SCAN_ENTRIES,
    )
}

pub(super) fn account_currencies_with_limit(
    view: &OpenView,
    params: &Value,
    max_scan_entries: usize,
) -> Result<Value, RpcError> {
    let account = parse_account_field(params, "account")?;
    let _permit = acquire_gateway_scan_permit()?;
    if view
        .read_uncached(&Keylet::account(&account))
        .ok()
        .flatten()
        .is_none()
    {
        return Err(RpcError::act_not_found("Account not found."));
    }

    let mut recv = BTreeSet::new();
    let mut send = BTreeSet::new();
    let mut scanned = 0usize;
    super::gateway_balances::dir_for_each_uncached(
        view,
        &Keylet::owner_dir(&account),
        |_key, sle| {
            scanned += 1;
            if scanned > max_scan_entries {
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
                            if cmp_iou_magnitude(&my_bal.neg(), &peer_lim)
                                == std::cmp::Ordering::Less
                            {
                                send.insert(cur_s);
                            }
                        }
                    }
                }
            }
            Ok(true)
        },
    )
    .map_err(|e| RpcError::internal(format!("directory scan failed: {e}")))?;

    if scanned > max_scan_entries {
        return Err(RpcError::internal(
            "account_currencies exceeded maximum owner directory entry limit.",
        ));
    }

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

pub(super) fn peek_next_view_dir_entry(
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
            .read_uncached(&page_kl)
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

pub(super) fn account_offers(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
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
        .read_uncached(&Keylet::account(&account))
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
            .read_uncached(&page_kl)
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
                    .read_uncached(&Keylet::unchecked(key))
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
        } else if resume_obj.is_some() {
            return Err(RpcError::invalid_params("Invalid marker."));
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

pub(super) fn account_nfts(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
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
        .read_uncached(&Keylet::account(&account))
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
            if view
                .read_uncached(&Keylet::unchecked(cur))
                .ok()
                .flatten()
                .is_some()
            {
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
        if let Ok(Some(page)) = view.read_uncached(&Keylet::unchecked(k)) {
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

pub(super) fn deposit_authorized(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
    let src = parse_account_field(params, "source_account")?;
    let dst = parse_account_field(params, "destination_account")?;

    if view
        .read_uncached(&Keylet::account(&src))
        .ok()
        .flatten()
        .is_none()
    {
        return Err(RpcError::src_act_not_found("Source account not found."));
    }

    let dst_sle = view
        .read_uncached(&Keylet::account(&dst))
        .ok()
        .flatten()
        .ok_or_else(|| RpcError::act_not_found("Destination account not found."))?;

    let flags = dst_sle.get_u32(&sf::FLAGS).unwrap_or(0);
    let authorized = if src == dst || (flags & LSF_DEPOSIT_AUTH) == 0 {
        true
    } else {
        view.read_uncached(&Keylet::deposit_preauth(&dst, &src))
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

pub(super) fn noripple_check(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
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
        .read_uncached(&Keylet::account(&account))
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
    let max_scan = MAX_SCAN_ENTRIES;
    let _scan_permit = acquire_gateway_scan_permit()?;
    let mut scanned = 0usize;
    let mut truncated = false;
    super::gateway_balances::dir_for_each_uncached(
        view,
        &Keylet::owner_dir(&account),
        |_key, sle| {
            if problems.len() >= limit {
                return Ok(false);
            }
            if scanned >= max_scan {
                truncated = true;
                return Ok(false);
            }
            scanned += 1;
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
            Ok(problems.len() < limit)
        },
    )
    .map_err(|e| RpcError::internal(format!("directory scan failed: {e}")))?;

    if truncated && problems.len() < limit {
        return Err(RpcError::internal(format!(
            "noripple_check scan limit ({max_scan} entries) exceeded before completing directory scan"
        )));
    }

    let mut out = serde_json::Map::new();
    out.insert("problems".to_owned(), json!(problems));
    if include_txs {
        out.insert("transactions".to_owned(), json!(txs));
        if params.get("limit").and_then(Value::as_u64).is_some() {
            out.insert("limit".to_owned(), json!(limit));
        }
    }
    Ok(Value::Object(out))
}
