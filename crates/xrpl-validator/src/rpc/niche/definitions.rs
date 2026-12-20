//! `channel_authorize`, `channel_verify`, `version`, and `server_definitions` RPC handlers.

use super::*;

pub(crate) fn channel_authorize(params: &Value) -> Result<Value, RpcError> {
    let channel_id = parse_hash256_field(params, "channel_id")?;
    let amount_str = params
        .get("amount")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("Missing field 'amount'."))?;
    let amount: u64 = amount_str
        .parse()
        .map_err(|_| RpcError::invalid_params("Field 'amount' must be a drops integer string."))?;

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
            return Err(RpcError::invalid_params(
                "Field 'key_type' must be a string.",
            ));
        }
    };

    let provided_count = ["seed_hex", "seed", "passphrase", "secret"]
        .iter()
        .filter(|k| params.get(**k).is_some_and(|v| !v.is_null()))
        .count();
    if provided_count == 0 {
        return Err(RpcError::invalid_params(
            "Missing `secret`, `seed`, `passphrase`, or `seed_hex`.",
        ));
    }
    if provided_count > 1 {
        return Err(RpcError::invalid_params(
            "Specify only one of `secret`, `seed`, `passphrase`, or `seed_hex`.",
        ));
    }

    let (seed, is_ed25519_seed) = if let Some(v) = params.get("seed_hex").filter(|v| !v.is_null()) {
        let hex_str = v
            .as_str()
            .ok_or_else(|| RpcError::invalid_params("`seed_hex` must be a string."))?;
        let bytes = hex::decode(hex_str.trim())
            .map_err(|_| RpcError::invalid_params("Invalid `seed_hex`."))?;
        let mut arr: [u8; 16] = bytes
            .try_into()
            .map_err(|_| RpcError::invalid_params("`seed_hex` must be 16 bytes (32 hex chars)."))?;
        let seed = xrpl_crypto::Seed::from_bytes(arr);
        arr.fill(0);
        (seed, false)
    } else if let Some(v) = params.get("seed").filter(|v| !v.is_null()) {
        let s = v
            .as_str()
            .ok_or_else(|| RpcError::invalid_params("`seed` must be a string."))?
            .trim();
        crate::rpc::history::decode_xrpl_base58_seed(s)?
    } else if let Some(v) = params.get("passphrase").filter(|v| !v.is_null()) {
        let s = v
            .as_str()
            .ok_or_else(|| RpcError::invalid_params("`passphrase` must be a string."))?;
        if s.is_empty() {
            return Err(RpcError::invalid_params("badSeed: empty passphrase"));
        }
        (xrpl_crypto::Seed::from_passphrase(s), false)
    } else if let Some(v) = params.get("secret").filter(|v| !v.is_null()) {
        let s = v
            .as_str()
            .ok_or_else(|| RpcError::invalid_params("`secret` must be a string."))?
            .trim();
        if s.is_empty() {
            return Err(RpcError::invalid_params("badSeed: empty secret"));
        }
        if s.starts_with('s') {
            crate::rpc::history::decode_xrpl_base58_seed(s)?
        } else {
            (xrpl_crypto::Seed::from_passphrase(s), false)
        }
    } else {
        return Err(RpcError::invalid_params(
            "Missing `secret`, `seed`, `passphrase`, or `seed_hex`.",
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

    let (_pk, sk) = seed
        .derive_account_keypair(key_type)
        .map_err(|e| RpcError::invalid_params(format!("Key derivation failed: {e}")))?;

    let amount_be = amount.to_be_bytes();
    let sig = sk
        .sign_prefixed(
            key_type,
            HashPrefix::PaymentChannelClaim,
            &[channel_id.as_bytes().as_slice(), amount_be.as_slice()],
        )
        .map_err(|e| RpcError::internal(format!("Signing failed: {e}")))?;

    Ok(json!({
        "signature": hex::encode_upper(&sig),
        "status": "success",
    }))
}

pub(crate) fn channel_verify(params: &Value) -> Result<Value, RpcError> {
    let channel_id = parse_hash256_field(params, "channel_id")?;
    let amount_str = params
        .get("amount")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("Missing field 'amount'."))?;
    let amount: u64 = amount_str
        .parse()
        .map_err(|_| RpcError::invalid_params("Field 'amount' must be a drops integer string."))?;
    let sig_hex = params
        .get("signature")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| RpcError::invalid_params("Missing or empty field 'signature'."))?;
    let sig = hex::decode(sig_hex)
        .map_err(|_| RpcError::invalid_params("Invalid hex in 'signature'."))?;
    let pk_str = params
        .get("public_key")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("Missing field 'public_key'."))?;

    let pk = if let Ok(bytes) = hex::decode(pk_str) {
        PublicKey::from_slice(&bytes)
            .map_err(|_| RpcError::invalid_params("Malformed hex 'public_key'."))?
    } else {
        AccountPublicKey::from_base58(pk_str)
            .map(|k| k.0)
            .map_err(|_| RpcError::invalid_params("Malformed 'public_key'."))?
    };

    let amount_be = amount.to_be_bytes();
    let verified = pk.verify_prefixed(
        HashPrefix::PaymentChannelClaim,
        &[channel_id.as_bytes().as_slice(), amount_be.as_slice()],
        &sig,
    );

    Ok(json!({
        "status": "success",
        "signature_verified": verified,
    }))
}

/// Static `version` RPC.
pub(crate) fn version_rpc() -> Value {
    json!({
        "status": "success",
        "version": {
            "first": 1,
            "good": 2,
            "last": 2,
        }
    })
}

fn st_type_definition_name(ty: STType) -> &'static str {
    match ty {
        STType::UInt16 => "UInt16",
        STType::UInt32 => "UInt32",
        STType::UInt64 => "UInt64",
        STType::Hash128 => "Hash128",
        STType::Hash256 => "Hash256",
        STType::Amount => "Amount",
        STType::Vl => "Blob",
        STType::Account => "AccountID",
        STType::Number => "Number",
        STType::Int32 => "Int32",
        STType::Object => "STObject",
        STType::Array => "STArray",
        STType::UInt8 => "UInt8",
        STType::Hash160 => "Hash160",
        STType::PathSet => "PathSet",
        STType::Vector256 => "Vector256",
        STType::UInt192 => "Hash192",
        STType::Issue => "Issue",
        STType::Currency => "Currency",
    }
}

struct CachedServerDefinitions {
    hash: String,
    full_response: Value,
}

fn cached_server_definitions() -> &'static CachedServerDefinitions {
    static DEFS: OnceLock<CachedServerDefinitions> = OnceLock::new();
    DEFS.get_or_init(|| {
        let mut fields: Vec<Value> = Vec::with_capacity(ALL_FIELDS.len());
        for f in ALL_FIELDS {
            fields.push(json!([
                f.name,
                {
                    "nth": f.field_code,
                    "isVLEncoded": f.st_type.is_vl_encoded(),
                    "isSerialized": f.is_serialized(),
                    "isSigningField": f.is_signing,
                    "type": st_type_definition_name(f.st_type),
                }
            ]));
        }

        let mut ledger_entry_types = serde_json::Map::new();
        ledger_entry_types.insert("Invalid".to_owned(), json!(-1));
        for code in 0u16..=0x0100 {
            if let Some(le) = LedgerEntryType::from_u16(code) {
                ledger_entry_types.insert(le.name().to_owned(), json!(code));
            }
        }
        ledger_entry_types.insert(
            LedgerEntryType::Child.name().to_owned(),
            json!(LedgerEntryType::Child.as_u16()),
        );

        let mut tx_types = serde_json::Map::new();
        tx_types.insert("Invalid".to_owned(), json!(-1));
        for code in 0u16..=256 {
            if let Some(tt) = TransactionType::from_u16(code) {
                tx_types.insert(tt.name().to_owned(), json!(code));
            }
        }

        let mut tx_results = serde_json::Map::new();
        for &ter in xrpl_tx_engine::ter::TER::ALL {
            tx_results.insert(ter.token().to_owned(), json!(ter as i32));
        }

        let types: serde_json::Map<String, Value> = [
            ("Done", -1),
            ("Unknown", -2),
            ("NotPresent", 0),
            ("UInt16", 1),
            ("UInt32", 2),
            ("UInt64", 3),
            ("Hash128", 4),
            ("Hash256", 5),
            ("Amount", 6),
            ("Blob", 7),
            ("AccountID", 8),
            ("Number", 9),
            ("Int32", 10),
            ("STObject", 14),
            ("STArray", 15),
            ("UInt8", 16),
            ("Hash160", 17),
            ("PathSet", 18),
            ("Vector256", 19),
            ("UInt96", 20),
            ("Hash192", 21),
            ("Hash384", 22),
            ("Hash512", 23),
            ("Issue", 24),
            ("XChainBridge", 25),
            ("Currency", 26),
            ("Transaction", 10001),
            ("LedgerEntry", 10002),
            ("Validation", 10003),
            ("Metadata", 10004),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), json!(v)))
        .collect();

        let account_set_flags = json!({
            "asfRequireDest": 1,
            "asfRequireAuth": 2,
            "asfDisallowXRP": 3,
            "asfDisableMaster": 4,
            "asfAccountTxnID": 5,
            "asfNoFreeze": 6,
            "asfGlobalFreeze": 7,
            "asfDefaultRipple": 8,
            "asfDepositAuth": 9,
            "asfAuthorizedNFTokenMinter": 10,
            "asfDisallowIncomingNFTokenOffer": 12,
            "asfDisallowIncomingCheck": 13,
            "asfDisallowIncomingPayChan": 14,
            "asfDisallowIncomingTrustline": 15,
            "asfAllowTrustLineClawback": 16,
            "asfAllowTrustLineLocking": 17,
        });

        let payload = json!({
            "ACCOUNT_SET_FLAGS": account_set_flags,
            "FIELDS": fields,
            "LEDGER_ENTRY_TYPES": Value::Object(ledger_entry_types),
            "TRANSACTION_RESULTS": Value::Object(tx_results),
            "TRANSACTION_TYPES": Value::Object(tx_types),
            "TYPES": Value::Object(types),
        });
        let canonical = serde_json::to_vec(&payload).unwrap_or_default();
        let digest = sha512_half(&canonical);
        let hash = hex::encode_upper(digest);

        let mut full_response = payload;
        if let Some(m) = full_response.as_object_mut() {
            m.insert("hash".to_owned(), Value::String(hash.clone()));
            m.insert("status".to_owned(), Value::String("success".to_owned()));
        }

        CachedServerDefinitions {
            hash,
            full_response,
        }
    })
}

/// Static `server_definitions` RPC with full XRPL codec tables, deterministic `hash`,
/// and `hash` request parameter deduplication.
pub(crate) fn server_definitions_rpc(params: &Value) -> Value {
    let defs = cached_server_definitions();
    if let Some(client_hash) = params.get("hash").and_then(Value::as_str) {
        if client_hash.eq_ignore_ascii_case(&defs.hash) {
            return json!({
                "hash": defs.hash,
                "status": "success",
            });
        }
    }
    defs.full_response.clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_crypto::{KeyType, Seed};

    #[test]
    fn channel_authorize_round_trips_with_channel_verify_secp256k1_and_ed25519() {
        let ch_id = Hash256::from_bytes([0xCD; 32]);
        let amount = "1000000";
        let seed_bytes = [0x42u8; 16];
        let seed = Seed::from_bytes(seed_bytes);
        let seed_b58 = seed.to_base58();
        let seed_hex = hex::encode_upper(seed_bytes);

        // 1) secp256k1 via base58 `secret` (default key_type)
        let (secp_pk, _) = seed.derive_account_keypair(KeyType::Secp256k1).unwrap();
        let auth_secp = channel_authorize(&json!({
            "channel_id": ch_id.to_string(),
            "amount": amount,
            "secret": seed_b58,
        }))
        .unwrap();
        assert_eq!(auth_secp["status"], "success");
        let sig_secp = auth_secp["signature"].as_str().unwrap();
        assert!(!sig_secp.is_empty());

        let ver_secp = channel_verify(&json!({
            "channel_id": ch_id.to_string(),
            "amount": amount,
            "public_key": hex::encode_upper(secp_pk.0.as_bytes()),
            "signature": sig_secp,
        }))
        .unwrap();
        assert_eq!(ver_secp["signature_verified"], true);

        // 2) ed25519 via `seed_hex` + `key_type: "ed25519"`
        let (ed_pk, _) = seed.derive_account_keypair(KeyType::Ed25519).unwrap();
        let auth_ed = channel_authorize(&json!({
            "channel_id": ch_id.to_string(),
            "amount": amount,
            "seed_hex": seed_hex,
            "key_type": "ed25519",
        }))
        .unwrap();
        assert_eq!(auth_ed["status"], "success");
        let sig_ed = auth_ed["signature"].as_str().unwrap();

        let ver_ed = channel_verify(&json!({
            "channel_id": ch_id.to_string(),
            "amount": amount,
            "public_key": hex::encode_upper(ed_pk.0.as_bytes()),
            "signature": sig_ed,
        }))
        .unwrap();
        assert_eq!(ver_ed["signature_verified"], true);

        // 3) Reject missing and conflicting key parameters
        assert!(channel_authorize(&json!({
            "channel_id": ch_id.to_string(),
            "amount": amount,
        }))
        .is_err());
        assert!(channel_authorize(&json!({
            "channel_id": ch_id.to_string(),
            "amount": amount,
            "secret": seed_b58,
            "seed_hex": seed_hex,
        }))
        .is_err());
    }
}

