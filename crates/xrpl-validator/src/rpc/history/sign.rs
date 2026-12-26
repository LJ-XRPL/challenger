//! Local `sign` RPC and single-hop pathfind helpers.

use super::*;

const DEFAULT_SIGN_MAX_FEE_DROPS: u64 = 1_000_000;
pub(super) const ED25519_SEED_PREFIX: [u8; 3] = [0x01, 0xE1, 0x4B];

/// Decodes a Base58Check XRPL seed (`0x21` family seed `s...` or `0x01E14B` Ed25519 seed `sEd...`).
/// Returns `(Seed, is_ed25519_scoped_seed)`.
pub(crate) fn decode_xrpl_base58_seed(
    encoded: &str,
) -> Result<(xrpl_crypto::Seed, bool), RpcError> {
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
            wipe_bytes(&mut tail_buf);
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
    wipe_bytes(&mut tail_buf);

    let res = if raw.len() == 23 && raw[..3] == ED25519_SEED_PREFIX {
        let h1 = xrpl_crypto::sha256(&raw[..19]);
        let h2 = xrpl_crypto::sha256(&h1);
        if raw[19..23] == h2[..4] {
            let mut entropy = [0u8; 16];
            entropy.copy_from_slice(&raw[3..19]);
            let seed = xrpl_crypto::Seed::from_bytes(entropy);
            wipe_bytes(&mut entropy);
            Ok((seed, true))
        } else {
            Err(RpcError::invalid_params("badSeed: invalid base58 seed"))
        }
    } else {
        Err(RpcError::invalid_params("badSeed: invalid base58 seed"))
    };
    wipe_bytes(&mut raw);
    res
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

    let (seed, key_type) = resolve_seed_and_key_type(params, false)?;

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

fn wipe_bytes(buf: &mut [u8]) {
    buf.fill(0);
    std::hint::black_box(buf);
}

fn resolve_seed_and_key_type(
    params: &Value,
    allow_random: bool,
) -> Result<(xrpl_crypto::Seed, xrpl_crypto::KeyType), RpcError> {
    let explicit_key_type = match params.get("key_type") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => match s.as_str() {
            "secp256k1" => Some(xrpl_crypto::KeyType::Secp256k1),
            "ed25519" => Some(xrpl_crypto::KeyType::Ed25519),
            other => {
                return Err(RpcError::invalid_params(format!(
                    "Unsupported `key_type`: {other}"
                )));
            }
        },
        Some(_) => {
            return Err(RpcError::invalid_params("`key_type` must be a string"));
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
        let mut bytes = hex::decode(hex_str.trim())
            .map_err(|_| RpcError::invalid_params("Invalid `seed_hex`"))?;
        let arr_res: Result<[u8; 16], _> = bytes.as_slice().try_into();
        wipe_bytes(&mut bytes);
        let mut arr = arr_res
            .map_err(|_| RpcError::invalid_params("`seed_hex` must be 16 bytes (32 hex chars)"))?;
        let seed = xrpl_crypto::Seed::from_bytes(arr);
        wipe_bytes(&mut arr);
        (seed, false)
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
    } else if allow_random {
        (xrpl_crypto::Seed::random(), false)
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
    Ok((seed, key_type))
}

fn encode_ed25519_base58_seed(entropy: &[u8; 16]) -> String {
    let mut payload = [0u8; 23];
    payload[..3].copy_from_slice(&ED25519_SEED_PREFIX);
    payload[3..19].copy_from_slice(entropy);
    let h1 = xrpl_crypto::sha256(&payload[..19]);
    let h2 = xrpl_crypto::sha256(&h1);
    payload[19..23].copy_from_slice(&h2[..4]);

    let alpha = xrpl_crypto::XRPL_ALPHABET;
    let leading_zeros = payload.iter().take_while(|&&b| b == 0).count();
    let mut digits = vec![0u8; payload.len() * 138 / 100 + 1];
    let mut len = 0usize;
    for &b in &payload[leading_zeros..] {
        let mut carry = u32::from(b);
        let mut i = 0usize;
        while i < len || carry != 0 {
            let idx = digits.len() - 1 - i;
            carry += 256 * u32::from(digits[idx]);
            digits[idx] = (carry % 58) as u8;
            carry /= 58;
            i += 1;
        }
        len = i;
    }
    wipe_bytes(&mut payload);
    let start = digits.len() - len;
    let mut out = String::with_capacity(leading_zeros + len);
    for _ in 0..leading_zeros {
        out.push(alpha[0] as char);
    }
    for &d in &digits[start..] {
        out.push(alpha[d as usize] as char);
    }
    wipe_bytes(&mut digits);
    out
}

/// Admin-gated keypair generator (`wallet_propose` RPC, matching `rippled`).
pub fn wallet_propose_rpc(params: &Value) -> Result<Value, RpcError> {
    let (seed, key_type) = resolve_seed_and_key_type(params, true)?;
    let (pk, _sk) = seed
        .derive_account_keypair(key_type)
        .map_err(|e| RpcError::invalid_params(format!("Key derivation failed: {e}")))?;
    let account_id = pk.account_id().to_base58();
    let pk_bytes = pk.as_bytes();
    let public_key_hex = hex::encode_upper(pk_bytes);
    let public_key = xrpl_crypto::AccountPublicKey::from_slice(pk_bytes)
        .map_or_else(|_| public_key_hex.clone(), |apk| apk.to_base58());
    let master_seed_hex = hex::encode_upper(seed.as_bytes());
    let master_seed = match key_type {
        xrpl_crypto::KeyType::Ed25519 => encode_ed25519_base58_seed(seed.as_bytes()),
        xrpl_crypto::KeyType::Secp256k1 => seed.to_base58().to_string(),
    };
    let key_type_str = match key_type {
        xrpl_crypto::KeyType::Ed25519 => "ed25519",
        xrpl_crypto::KeyType::Secp256k1 => "secp256k1",
    };
    Ok(json!({
        "status": "success",
        "account_id": account_id,
        "key_type": key_type_str,
        "master_seed": master_seed,
        "master_seed_hex": master_seed_hex,
        "public_key": public_key,
        "public_key_hex": public_key_hex,
    }))
}

/// Admin-gated offline multi-signing (`sign_for` RPC, matching `rippled`).
pub fn sign_for_rpc(params: &Value, network_id: Option<u32>) -> Result<Value, RpcError> {
    let account_str = params
        .get("account")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("Missing `account` string"))?;
    let signing_account = xrpl_crypto::AccountId::from_base58(account_str)
        .map_err(|_| RpcError::invalid_params("Malformed `account` address"))?;

    let mut tx_json = params
        .get("tx_json")
        .and_then(Value::as_object)
        .cloned()
        .ok_or_else(|| RpcError::invalid_params("Missing `tx_json` object"))?;

    let (seed, key_type) = resolve_seed_and_key_type(params, false)?;
    let (pk, sk) = seed
        .derive_account_keypair(key_type)
        .map_err(|e| RpcError::invalid_params(format!("Key derivation failed: {e}")))?;

    // XRPL multi-signing requires an empty `SigningPubKey`.
    match tx_json.get("SigningPubKey") {
        None => {
            tx_json.insert("SigningPubKey".to_owned(), json!(""));
        }
        Some(Value::String(s)) if s.is_empty() => {}
        Some(_) => {
            return Err(RpcError::invalid_params(
                "Multi-signing requires empty `SigningPubKey`",
            ));
        }
    }
    if tx_json.contains_key("TxnSignature") {
        return Err(RpcError::invalid_params(
            "Multi-signing transaction must not contain `TxnSignature`",
        ));
    }
    let fee_val = tx_json
        .get("Fee")
        .ok_or_else(|| RpcError::invalid_params("Missing `Fee` in `tx_json`"))?;
    let fee_drops: u64 = match fee_val {
        Value::String(s) => s
            .parse::<u64>()
            .map_err(|_| RpcError::invalid_params("Invalid `Fee` drops string"))?,
        Value::Number(n) => {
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
    let Some(seq) = tx_json
        .get("Sequence")
        .and_then(Value::as_u64)
        .and_then(|v| u32::try_from(v).ok())
    else {
        return Err(RpcError::invalid_params(
            "Missing or invalid `Sequence` in `tx_json`",
        ));
    };
    if tx_json.contains_key("TicketSequence") && seq != 0 {
        return Err(RpcError::invalid_params(
            "`Sequence` must be 0 when `TicketSequence` is present in `tx_json`",
        ));
    }
    if let Some(nid) = network_id.filter(|&n| n > 1024) {
        tx_json
            .entry("NetworkID".to_owned())
            .or_insert_with(|| json!(nid));
    }

    // Strip response-only `hash` field so chained `sign_for` calls work directly on prior output.
    tx_json.remove("hash");

    let existing_signers = match tx_json.remove("Signers") {
        None => Vec::new(),
        Some(Value::Array(arr)) => arr,
        Some(_) => {
            return Err(RpcError::invalid_params("`Signers` must be an array"));
        }
    };

    let tx_obj = xrpl_codec::stobject_from_json(&Value::Object(tx_json.clone()))
        .map_err(|e| RpcError::invalid_params(format!("Invalid `tx_json`: {e}")))?;
    let Some(tx_account) = tx_obj.get_account(&sf::ACCOUNT) else {
        return Err(RpcError::invalid_params("Missing `Account` in `tx_json`"));
    };
    if tx_account == signing_account {
        return Err(RpcError::invalid_params(
            "Multi-signing `account` must not equal `tx_json.Account`",
        ));
    }
    let sig = xrpl_codec::multisign_transaction(
        &tx_obj,
        &signing_account,
        pk.as_public_key(),
        sk.as_secret_key(),
    )
    .map_err(|e| RpcError::invalid_params(format!("Multi-signing failed: {e}")))?;

    let new_signer = json!({
        "Signer": {
            "Account": signing_account.to_base58(),
            "SigningPubKey": hex::encode_upper(pk.as_bytes()),
            "TxnSignature": hex::encode_upper(sig.as_bytes()),
        }
    });

    // Merge with any existing Signers (replacing duplicate Account), sorted ascending by raw AccountId bytes.
    let mut signer_map: std::collections::BTreeMap<[u8; 20], Value> =
        std::collections::BTreeMap::new();
    for entry in existing_signers {
        let Some(signer_obj) = entry.get("Signer").and_then(Value::as_object) else {
            return Err(RpcError::invalid_params(
                "Malformed existing Signer entry (missing Signer object)",
            ));
        };
        let Some(acct_s) = signer_obj.get("Account").and_then(Value::as_str) else {
            return Err(RpcError::invalid_params(
                "Malformed existing Signer entry (missing Signer.Account)",
            ));
        };
        if !signer_obj
            .get("SigningPubKey")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
            || !signer_obj
                .get("TxnSignature")
                .and_then(Value::as_str)
                .is_some_and(|s| !s.is_empty())
        {
            return Err(RpcError::invalid_params(
                "Malformed existing Signer entry (missing SigningPubKey or TxnSignature)",
            ));
        }
        let acct_id = xrpl_crypto::AccountId::from_base58(acct_s)
            .map_err(|_| RpcError::invalid_params("Malformed existing Signer `Account`"))?;
        if acct_id == tx_account {
            return Err(RpcError::invalid_params(
                "Existing Signer `Account` must not equal `tx_json.Account`",
            ));
        }
        signer_map.insert(*acct_id.as_bytes(), entry);
    }
    signer_map.insert(*signing_account.as_bytes(), new_signer);
    if signer_map.len() > 32 {
        return Err(RpcError::invalid_params(
            "Multi-signing supports at most 32 signers",
        ));
    }
    tx_json.insert(
        "Signers".to_owned(),
        Value::Array(signer_map.into_values().collect()),
    );

    let signed_obj = xrpl_codec::stobject_from_json(&Value::Object(tx_json.clone()))
        .map_err(|e| RpcError::invalid_params(format!("Invalid signed `tx_json`: {e}")))?;
    let raw = xrpl_codec::serialize(&signed_obj)
        .map_err(|e| RpcError::invalid_params(format!("Serialization failed: {e}")))?;
    let tx_id = xrpl_codec::transaction_id(&signed_obj)
        .map_err(|e| RpcError::invalid_params(format!("Hash calculation failed: {e}")))?;
    tx_json.insert("hash".to_owned(), json!(hex::encode_upper(tx_id.0)));

    Ok(json!({
        "status": "success",
        "tx_blob": hex::encode_upper(raw),
        "tx_json": Value::Object(tx_json),
    }))
}

#[cfg(test)]
mod sign_for_regression_tests {
    use super::*;

    #[test]
    fn sign_for_rpc_rejects_missing_fee_sequence_nonstring_fields_and_self_signer() {
        let tx_acct = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        let signer_seed = xrpl_crypto::Seed::from_passphrase("multisig-signer-1");
        let (signer_pk, _) = signer_seed
            .derive_account_keypair(xrpl_crypto::KeyType::Secp256k1)
            .unwrap();
        let signer_acct = signer_pk.account_id().to_base58();

        // (a) Missing Fee
        let err = sign_for_rpc(
            &json!({
                "account": signer_acct,
                "passphrase": "multisig-signer-1",
                "tx_json": {
                    "TransactionType": "AccountSet",
                    "Account": tx_acct,
                    "Sequence": 1
                }
            }),
            None,
        )
        .unwrap_err();
        assert_eq!(err.error, "invalidParams");

        // (b) Missing both Sequence and TicketSequence
        let err = sign_for_rpc(
            &json!({
                "account": signer_acct,
                "passphrase": "multisig-signer-1",
                "tx_json": {
                    "TransactionType": "AccountSet",
                    "Account": tx_acct,
                    "Fee": "24"
                }
            }),
            None,
        )
        .unwrap_err();
        assert_eq!(err.error, "invalidParams");

        // (c) Non-string SigningPubKey
        let err = sign_for_rpc(
            &json!({
                "account": signer_acct,
                "passphrase": "multisig-signer-1",
                "tx_json": {
                    "TransactionType": "AccountSet",
                    "Account": tx_acct,
                    "Fee": "24",
                    "Sequence": 1,
                    "SigningPubKey": 123
                }
            }),
            None,
        )
        .unwrap_err();
        assert_eq!(err.error, "invalidParams");

        // (d) Non-string key_type
        let err = sign_for_rpc(
            &json!({
                "account": signer_acct,
                "passphrase": "multisig-signer-1",
                "key_type": 123,
                "tx_json": {
                    "TransactionType": "AccountSet",
                    "Account": tx_acct,
                    "Fee": "24",
                    "Sequence": 1
                }
            }),
            None,
        )
        .unwrap_err();
        assert_eq!(err.error, "invalidParams");

        // (e) Existing Signers containing tx_json.Account
        let err = sign_for_rpc(
            &json!({
                "account": signer_acct,
                "passphrase": "multisig-signer-1",
                "tx_json": {
                    "TransactionType": "AccountSet",
                    "Account": tx_acct,
                    "Fee": "24",
                    "Sequence": 1,
                    "Signers": [{
                        "Signer": {
                            "Account": tx_acct,
                            "SigningPubKey": "03AABB",
                            "TxnSignature": "30440220CCDD"
                        }
                    }]
                }
            }),
            None,
        )
        .unwrap_err();
        assert_eq!(err.error, "invalidParams");

        // (f) TicketSequence without explicit Sequence: 0 is rejected
        let err = sign_for_rpc(
            &json!({
                "account": signer_acct,
                "passphrase": "multisig-signer-1",
                "tx_json": {
                    "TransactionType": "AccountSet",
                    "Account": tx_acct,
                    "Fee": "24",
                    "TicketSequence": 7
                }
            }),
            None,
        )
        .unwrap_err();
        assert_eq!(err.error, "invalidParams");

        // (g) Nonzero Sequence combined with TicketSequence is rejected
        let err = sign_for_rpc(
            &json!({
                "account": signer_acct,
                "passphrase": "multisig-signer-1",
                "tx_json": {
                    "TransactionType": "AccountSet",
                    "Account": tx_acct,
                    "Fee": "24",
                    "Sequence": 1,
                    "TicketSequence": 7
                }
            }),
            None,
        )
        .unwrap_err();
        assert_eq!(err.error, "invalidParams");

        // (h) Valid sign_for with Fee, Sequence: 0, and TicketSequence succeeds
        let ok = sign_for_rpc(
            &json!({
                "account": signer_acct,
                "passphrase": "multisig-signer-1",
                "tx_json": {
                    "TransactionType": "AccountSet",
                    "Account": tx_acct,
                    "Fee": "24",
                    "Sequence": 0,
                    "TicketSequence": 7
                }
            }),
            None,
        )
        .unwrap();
        assert_eq!(ok["status"], "success");
    }
}
