//! `nft_buy_offers`, `nft_sell_offers`, `nft_info`, `vault_info`, `oracle_get`, and `get_aggregate_price`.

use super::*;

pub(super) fn nft_offers(view: &OpenView, params: &Value, is_buy: bool) -> Result<Value, RpcError> {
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

pub(super) fn vault_info(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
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

pub(super) fn oracle_get(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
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
pub(super) fn get_aggregate_price(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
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
pub(super) fn nft_info(view: &OpenView, params: &Value) -> Result<Value, RpcError> {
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

