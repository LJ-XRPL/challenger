//! `channel_verify`, `version`, and `server_definitions` RPC handlers.

use super::*;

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

