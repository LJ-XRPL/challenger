//! `nft_buy_offers`, `nft_sell_offers`, `nft_info`, `vault_info`, `oracle_get`, and `get_aggregate_price`.

use super::*;

pub(super) fn nft_offers(view: &OpenView, params: &Value, is_buy: bool) -> Result<Value, RpcError> {
    let nft_id = parse_hash256_field(params, "nft_id")?;
    let limit = params
        .get("limit")
        .and_then(Value::as_u64)
        .unwrap_or(250)
        .clamp(50, 500) as usize;
    let marker_resume: Option<(Hash256, u64)> = match params.get("marker") {
        None | Some(Value::Null) => None,
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| RpcError::invalid_params("Malformed 'marker'."))?;
            let h = s
                .parse::<Hash256>()
                .map_err(|_| RpcError::invalid_params("Malformed 'marker'."))?;
            let offer_sle = view
                .read_uncached(&Keylet::unchecked(h))
                .ok()
                .flatten()
                .ok_or_else(|| RpcError::invalid_params("Marker offer not found."))?;
            let is_sell = (offer_sle.get_u32(&sf::FLAGS).unwrap_or(0) & LSF_SELL_NFTOKEN) != 0;
            if offer_sle.get_u16(&sf::LEDGER_ENTRY_TYPE)
                != Some(LedgerEntryType::NFTokenOffer as u16)
                || offer_sle.get_h256(&sf::NFTOKEN_ID) != Some(nft_id)
                || is_sell == is_buy
            {
                return Err(RpcError::invalid_params("Invalid 'marker' for nft_id."));
            }
            let offer_node = offer_sle.get_u64(&sf::NFTOKEN_OFFER_NODE).unwrap_or(0);
            Some((h, offer_node))
        }
    };

    let dir_keylet = if is_buy {
        Keylet::nft_buys(&nft_id)
    } else {
        Keylet::nft_sells(&nft_id)
    };
    if view.read_uncached(&dir_keylet).ok().flatten().is_none() {
        return Err(RpcError::object_not_found(
            "The requested object was not found.",
        ));
    }

    let root_key = dir_keylet.key;
    let (mut page_idx, mut resume_obj) = match marker_resume {
        Some((obj_key, pg)) => (pg, Some(obj_key)),
        None => (0u64, None),
    };
    let max_scan = limit.clamp(250, 500);
    let mut visited = HashSet::new();
    let mut offers = Vec::new();
    let mut scanned = 0usize;
    let mut next_marker: Option<Hash256> = None;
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
                return Err(RpcError::invalid_params("Invalid 'marker' for nft_id."));
            }
            break;
        };
        if dir.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::DirectoryNode.as_u16()) {
            if first_page && resume_obj.is_some() {
                return Err(RpcError::invalid_params("Invalid 'marker' for nft_id."));
            }
            break;
        }
        first_page = false;
        if let Some(indexes) = dir.get_vector256(&sf::INDEXES) {
            let start_idx = match resume_obj.take() {
                Some(target) => indexes
                    .iter()
                    .position(|k| *k == target)
                    .ok_or_else(|| RpcError::invalid_params("Invalid 'marker' for nft_id."))?,
                None => 0,
            };
            let mut stopped = false;
            for &key in &indexes[start_idx..] {
                if offers.len() >= limit || scanned >= max_scan {
                    next_marker = Some(key);
                    stopped = true;
                    break;
                }
                scanned += 1;
                if let Some(sle) = view
                    .read_uncached(&Keylet::unchecked(key))
                    .map_err(|e| RpcError::internal(format!("directory scan failed: {e}")))?
                {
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
                }
            }
            if stopped {
                break;
            }
        } else if resume_obj.is_some() {
            return Err(RpcError::invalid_params("Invalid 'marker' for nft_id."));
        }
        match dir.get_u64(&sf::INDEX_NEXT) {
            Some(next) if next != 0 => {
                if offers.len() >= limit || scanned >= max_scan {
                    if let Some((next_key, _)) =
                        peek_next_view_dir_entry(view, root_key, next, &mut visited)?
                    {
                        next_marker = Some(next_key);
                    }
                    break;
                }
                page_idx = next;
            }
            _ => break,
        }
    }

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
        .read_uncached(&keylet)
        .ok()
        .flatten()
        .ok_or_else(|| RpcError::entry_not_found("Entry not found."))?;
    if sle.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(LedgerEntryType::Vault as u16) {
        return Err(RpcError::entry_not_found("Entry not found."));
    }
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
        .read_uncached(&Keylet::oracle(&account, doc_id))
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

#[derive(Clone, Copy)]
pub(super) struct OraclePrice {
    pub(super) raw: u64,
    pub(super) scale: u8,
    pub(super) value: f64,
}

impl OraclePrice {
    /// Exact total ordering on `raw * 10^(-scale)` without `f64` precision loss.
    pub(super) fn cmp_exact(&self, other: &Self) -> std::cmp::Ordering {
        let max_scale = self.scale.max(other.scale);
        let da = u32::from(max_scale - self.scale);
        let db = u32::from(max_scale - other.scale);
        let lhs = 10u128
            .checked_pow(da)
            .and_then(|f| u128::from(self.raw).checked_mul(f));
        let rhs = 10u128
            .checked_pow(db)
            .and_then(|f| u128::from(other.raw).checked_mul(f));
        if let (Some(l), Some(r)) = (lhs, rhs) {
            return l.cmp(&r);
        }
        self.value.total_cmp(&other.value)
    }
}

/// Formats `raw * 10^(-scale)` as an exact plain decimal string without floating-point rounding.
pub(super) fn format_scaled_u128(raw: u128, scale: usize) -> String {
    if raw == 0 {
        return "0".to_owned();
    }
    let digits = raw.to_string();
    if scale == 0 {
        return digits;
    }
    let (int_part, frac_part) = if digits.len() > scale {
        let split = digits.len() - scale;
        (digits[..split].to_owned(), digits[split..].to_owned())
    } else {
        let mut frac = "0".repeat(scale - digits.len());
        frac.push_str(&digits);
        ("0".to_owned(), frac)
    };
    let trimmed = frac_part.trim_end_matches('0');
    if trimmed.is_empty() {
        int_part
    } else {
        format!("{int_part}.{trimmed}")
    }
}

pub(super) fn format_scaled_u64(raw: u64, scale: u8) -> String {
    format_scaled_u128(u128::from(raw), usize::from(scale))
}

/// Formats `(q * 10^(-scale)) + (frac_digits * 10^(-(scale + extra)))` without rescaling `q`
/// into a larger integer, avoiding `u128` overflow for large quotients.
fn format_scaled_u128_with_extra_frac(
    q: u128,
    scale: usize,
    extra_frac: u128,
    extra_digits: usize,
) -> String {
    if q == 0 && extra_frac == 0 {
        return "0".to_owned();
    }
    let mut digits = q.to_string();
    let total_scale = scale + extra_digits;
    if extra_digits > 0 {
        digits.push_str(&format!("{extra_frac:0>width$}", width = extra_digits));
    }
    if total_scale == 0 {
        return digits;
    }
    let (int_part, frac_part) = if digits.len() > total_scale {
        let split = digits.len() - total_scale;
        (digits[..split].to_owned(), digits[split..].to_owned())
    } else {
        let mut frac = "0".repeat(total_scale - digits.len());
        frac.push_str(&digits);
        ("0".to_owned(), frac)
    };
    let trimmed = frac_part.trim_end_matches('0');
    if trimmed.is_empty() {
        int_part
    } else {
        format!("{int_part}.{trimmed}")
    }
}

/// Scales all prices to `max_scale` in `u128` if possible, returning `(scaled_values, max_scale, sum)`.
fn scale_prices_u128(sorted: &[OraclePrice]) -> Option<(Vec<u128>, u8, u128)> {
    let max_scale = sorted.iter().map(|p| p.scale).max().unwrap_or(0);
    let mut scaled = Vec::with_capacity(sorted.len());
    let mut sum: u128 = 0;
    for p in sorted {
        let diff = u32::from(max_scale - p.scale);
        let factor = 10u128.checked_pow(diff)?;
        let v = u128::from(p.raw).checked_mul(factor)?;
        sum = sum.checked_add(v)?;
        scaled.push(v);
    }
    Some((scaled, max_scale, sum))
}

/// Exact integer/decimal division of `sum * 10^(-scale) / n` in `u128` without rescaling `q`.
fn exact_mean_u128(sorted: &[OraclePrice]) -> Option<String> {
    let n = u128::try_from(sorted.len()).ok()?;
    if n == 0 {
        return Some("0".to_owned());
    }
    let (_, max_scale, sum) = scale_prices_u128(sorted)?;
    let mut q = sum / n;
    let r = sum % n;
    if r == 0 {
        return Some(format_scaled_u128(q, usize::from(max_scale)));
    }
    let extra: usize = 15;
    let factor = 10u128.pow(extra as u32);
    let mut rem = r;
    let mut frac_val: u128 = 0;
    for _ in 0..extra {
        rem = rem.checked_mul(10)?;
        let digit = rem / n;
        rem %= n;
        frac_val = frac_val * 10 + digit;
    }
    if rem.saturating_mul(2) >= n {
        frac_val += 1;
        if frac_val >= factor {
            frac_val -= factor;
            q = q.checked_add(1)?;
        }
    }
    Some(format_scaled_u128_with_extra_frac(
        q,
        usize::from(max_scale),
        frac_val,
        extra,
    ))
}

/// Formats an aggregated `f64` to 15 significant digits in plain decimal form (no trailing
/// IEEE-754 binary noise such as `...0004403` or `0.30000000000000004`).
pub(super) fn format_agg_number(val: f64) -> String {
    if !val.is_finite() || val == 0.0 {
        return "0".to_owned();
    }
    let negative = val.is_sign_negative();
    let abs = val.abs();
    let sci = format!("{abs:.14e}");
    let Some((mantissa, exp_str)) = sci.split_once('e') else {
        return sci;
    };
    let Ok(exp) = exp_str.parse::<i32>() else {
        return sci;
    };
    let digits: String = mantissa.chars().filter(|&c| c != '.').collect();
    let plain = if exp >= 0 {
        let int_len = (exp as usize) + 1;
        if int_len >= digits.len() {
            let pad = int_len - digits.len();
            let mut out = digits;
            out.push_str(&"0".repeat(pad));
            out
        } else {
            let frac = digits[int_len..].trim_end_matches('0');
            if frac.is_empty() {
                digits[..int_len].to_owned()
            } else {
                format!("{}.{}", &digits[..int_len], frac)
            }
        }
    } else {
        let leading_zeros = (-exp - 1) as usize;
        let trimmed = digits.trim_end_matches('0');
        format!("0.{}{}", "0".repeat(leading_zeros), trimmed)
    };
    if negative && plain != "0" {
        format!("-{plain}")
    } else {
        plain
    }
}

pub(super) fn compute_price_stats(sorted: &[OraclePrice]) -> Value {
    let n = sorted.len();
    if n == 0 {
        return json!({
            "mean": "0",
            "size": 0,
            "standard_deviation": "0",
        });
    }
    if n == 1 {
        return json!({
            "mean": format_scaled_u64(sorted[0].raw, sorted[0].scale),
            "size": 1,
            "standard_deviation": "0",
        });
    }
    let mean_f64 = sorted.iter().map(|p| p.value).sum::<f64>() / (n as f64);
    let mean_str = exact_mean_u128(sorted).unwrap_or_else(|| format_agg_number(mean_f64));
    // Compute exact centered differences in scaled u128 before converting to f64 so closely
    // spaced prices above 2^53 (e.g. 9007199254740992 vs 9007199254740993) keep non-zero SD.
    let sd = if let Some((scaled, max_scale, sum)) = scale_prices_u128(sorted) {
        let n_u128 = n as u128;
        let mean_q = sum / n_u128;
        let mean_rem = (sum % n_u128) as f64 / (n as f64);
        let inv_scale = 10f64.powi(i32::from(max_scale));
        let var = scaled
            .iter()
            .map(|&v| {
                let delta = if v >= mean_q {
                    (v - mean_q) as f64 - mean_rem
                } else {
                    -((mean_q - v) as f64) - mean_rem
                };
                (delta / inv_scale).powi(2)
            })
            .sum::<f64>()
            / ((n - 1) as f64);
        var.sqrt()
    } else {
        let var = sorted
            .iter()
            .map(|p| (p.value - mean_f64).powi(2))
            .sum::<f64>()
            / ((n - 1) as f64);
        var.sqrt()
    };
    json!({
        "mean": mean_str,
        "size": n,
        "standard_deviation": format_agg_number(sd),
    })
}

pub(super) fn compute_median_str(sorted: &[OraclePrice]) -> String {
    let n = sorted.len();
    if n == 0 {
        return "0".to_owned();
    }
    if n % 2 == 1 {
        format_scaled_u64(sorted[n / 2].raw, sorted[n / 2].scale)
    } else {
        let pair = [sorted[n / 2 - 1], sorted[n / 2]];
        exact_mean_u128(&pair).unwrap_or_else(|| {
            format_agg_number((sorted[n / 2 - 1].value + sorted[n / 2].value) / 2.0)
        })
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

    let mut raw_prices: Vec<(u32, OraclePrice)> = Vec::with_capacity(oracles.len());
    let mut seen_oracles: HashSet<(AccountId, u32)> = HashSet::with_capacity(oracles.len());
    let mut max_time: u32 = 0;

    for entry in oracles {
        let account = parse_account_field(entry, "account")
            .map_err(|_| RpcError::invalid_params("Invalid field 'oracles'."))?;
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
        let Ok(Some(sle)) = view.read_uncached(&Keylet::oracle(&account, doc_id)) else {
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
                let scale = pd.get_u8(&sf::SCALE).unwrap_or(0);
                let value = (raw_price as f64) / 10f64.powi(scale as i32);
                if value.is_finite() {
                    raw_prices.push((
                        last_update,
                        OraclePrice {
                            raw: raw_price,
                            scale,
                            value,
                        },
                    ));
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
    let mut prices: Vec<OraclePrice> = raw_prices
        .into_iter()
        .filter(|(t, _)| *t >= cutoff)
        .map(|(_, p)| p)
        .collect();

    if prices.is_empty() {
        return Err(RpcError::object_not_found(
            "The requested object was not found.",
        ));
    }

    prices.sort_by(OraclePrice::cmp_exact);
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
            Value::String(compute_median_str(trimmed)),
        );
    } else {
        out.insert(
            "median".to_owned(),
            Value::String(compute_median_str(&prices)),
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
        if let Ok(Some(page)) = view.read_uncached(&Keylet::unchecked(k)) {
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
        let k = next_key?;
        if k > max_key {
            return None;
        }
        cur = k;
        if let Ok(Some(page)) = view.read_uncached(&Keylet::unchecked(k)) {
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
    if let Ok(Some(dir)) = view.read_uncached(&Keylet::nft_sells(&nft_id)) {
        if let Some(indexes) = dir.get_vector256(&sf::INDEXES) {
            if let Some(offer_key) = indexes.first() {
                if let Ok(Some(offer_sle)) = view.read_uncached(&Keylet::unchecked(*offer_key)) {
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
