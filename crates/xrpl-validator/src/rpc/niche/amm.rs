//! `amm_info` RPC handler and AMM auction/vote/balance formatters.

use super::*;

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
    if let Ok(Some(iss_sle)) = view.read_uncached(&Keylet::account(&issuer)) {
        if (iss_sle.get_u32(&sf::FLAGS).unwrap_or(0) & 0x0040_0000) != 0 {
            return Some(true);
        }
    }
    if let Ok(Some(line)) = view.read_uncached(&Keylet::ripple_state(&amm_acct, &issuer, &currency))
    {
        let flags = line.get_u32(&sf::FLAGS).unwrap_or(0);
        if let Some(low_lim) = line.get_amount(&sf::LOW_LIMIT) {
            if let Issue::Iou {
                issuer: low_acct, ..
            } = low_lim.issue()
            {
                let iss_is_low = low_acct == issuer;
                let frozen = (flags
                    & if iss_is_low {
                        LSF_LOW_FREEZE
                    } else {
                        LSF_HIGH_FREEZE
                    })
                    != 0;
                return Some(frozen);
            }
        }
    }
    Some(false)
}

pub(super) fn amm_info(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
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
                .read_uncached(&Keylet::account(&acct))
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
            .read_uncached(&Keylet::account(&acct))
            .ok()
            .flatten()
            .ok_or_else(|| RpcError::act_not_found("AMM account not found."))?;
        let amm_id = acct_sle
            .get_h256(&sf::AMMID)
            .ok_or_else(|| RpcError::act_not_found("Account is not an AMM."))?;
        let sle = view
            .read_uncached(&Keylet::unchecked(amm_id))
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
            .read_uncached(&Keylet::amm(&i1, &i2))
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
            if slot
                .get("Account")
                .or_else(|| slot.get("account"))
                .is_some()
            {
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
pub(super) fn format_ripple_time_iso(ripple_secs: u64) -> String {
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
pub(super) fn format_amm_auction_slot(slot: &Value, ledger_close_time: u32) -> Value {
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
pub(super) fn format_amm_vote_slots(votes: &Value) -> Value {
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
                .read_uncached(&Keylet::account(&amm_acct))
                .ok()
                .flatten()
                .and_then(|s| s.get_amount(&sf::BALANCE))
                .unwrap_or_else(STAmount::zero_xrp);
            amount_to_json(&amt)
        }
        Issue::Iou { currency, issuer } => {
            if let Ok(Some(line)) =
                view.read_uncached(&Keylet::ripple_state(&amm_acct, &issuer, &currency))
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
