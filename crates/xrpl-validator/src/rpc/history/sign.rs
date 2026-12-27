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
fn validate_and_normalize_sign_fee(
    params: &Value,
    tx_json: &mut serde_json::Map<String, Value>,
    allow_default: bool,
) -> Result<(), RpcError> {
    if allow_default && !tx_json.contains_key("Fee") {
        tx_json.insert("Fee".to_owned(), json!("12"));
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
    Ok(())
}

fn inject_network_id(tx_json: &mut serde_json::Map<String, Value>, network_id: Option<u32>) {
    if let Some(nid) = network_id.filter(|&n| n > 1024) {
        tx_json
            .entry("NetworkID".to_owned())
            .or_insert_with(|| json!(nid));
    }
}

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
    validate_and_normalize_sign_fee(params, &mut tx_json, true)?;
    inject_network_id(&mut tx_json, network_id);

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
    validate_and_normalize_sign_fee(params, &mut tx_json, false)?;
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
    inject_network_id(&mut tx_json, network_id);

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
