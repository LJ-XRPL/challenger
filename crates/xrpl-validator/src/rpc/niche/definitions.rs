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
    if sig_hex.len() > 256 || sig_hex.len() % 2 != 0 {
        return Err(RpcError::invalid_params("Invalid hex in 'signature'."));
    }
    let sig = hex::decode(sig_hex)
        .map_err(|_| RpcError::invalid_params("Invalid hex in 'signature'."))?;
    let pk_str = params
        .get("public_key")
        .and_then(Value::as_str)
        .ok_or_else(|| RpcError::invalid_params("Missing field 'public_key'."))?;

    let pk = if pk_str.len() == 66 {
        let bytes = hex::decode(pk_str)
            .map_err(|_| RpcError::public_malformed("Malformed 'public_key'."))?;
        if PublicKey::public_key_type(&bytes).is_none() {
            return Err(RpcError::public_malformed("Malformed 'public_key'."));
        }
        PublicKey::from_slice(&bytes).ok()
    } else {
        if pk_str.len() > 128 {
            return Err(RpcError::public_malformed("Malformed 'public_key'."));
        }
        Some(
            AccountPublicKey::from_base58(pk_str)
                .map(|k| k.0)
                .map_err(|_| RpcError::public_malformed("Malformed 'public_key'."))?,
        )
    };

    let amount_be = amount.to_be_bytes();
    let verified = pk.is_some_and(|key| {
        key.verify_prefixed(
            HashPrefix::PaymentChannelClaim,
            &[channel_id.as_bytes().as_slice(), amount_be.as_slice()],
            &sig,
        )
    });

    Ok(json!({
        "status": "success",
        "signature_verified": verified,
    }))
}

/// Standard `rippled` `random` RPC returning 32 CSPRNG bytes as 64-character uppercase hex.
pub(crate) fn random_rpc() -> Result<Value, RpcError> {
    let mut bytes = [0u8; 32];
    openssl::rand::rand_bytes(&mut bytes)
        .map_err(|e| RpcError::internal(format!("CSPRNG failed: {e}")))?;
    Ok(json!({
        "random": hex::encode_upper(bytes),
        "status": "success",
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

        let ledger_entry_flags = {
            use xrpl_tx_engine::flags as f;
            json!({
                "AccountRoot": {
                    "lsfPasswordSpent": f::LSF_PASSWORD_SPENT,
                    "lsfRequireDestTag": f::LSF_REQUIRE_DEST_TAG,
                    "lsfRequireAuth": f::LSF_REQUIRE_AUTH,
                    "lsfDisallowXRP": f::LSF_DISALLOW_XRP,
                    "lsfDisableMaster": f::LSF_DISABLE_MASTER,
                    "lsfNoFreeze": f::LSF_NO_FREEZE,
                    "lsfGlobalFreeze": f::LSF_GLOBAL_FREEZE,
                    "lsfDefaultRipple": f::LSF_DEFAULT_RIPPLE,
                    "lsfDepositAuth": f::LSF_DEPOSIT_AUTH,
                    "lsfDisallowIncomingNFTokenOffer": f::LSF_DISALLOW_INCOMING_NFTOKEN_OFFER,
                    "lsfDisallowIncomingCheck": f::LSF_DISALLOW_INCOMING_CHECK,
                    "lsfDisallowIncomingPayChan": f::LSF_DISALLOW_INCOMING_PAY_CHAN,
                    "lsfDisallowIncomingTrustline": f::LSF_DISALLOW_INCOMING_TRUSTLINE,
                    "lsfAllowTrustLineLocking": f::LSF_ALLOW_TRUST_LINE_LOCKING,
                    "lsfAllowTrustLineClawback": f::LSF_ALLOW_TRUST_LINE_CLAWBACK,
                },
                "Credential": {
                    "lsfAccepted": f::LSF_ACCEPTED,
                },
                "DirectoryNode": {
                    "lsfNFTokenBuyOffers": f::LSF_NFTOKEN_BUY_OFFERS,
                    "lsfNFTokenSellOffers": f::LSF_NFTOKEN_SELL_OFFERS,
                },
                "MPToken": {
                    "lsfMPTLocked": f::lsf_mptoken::LSF_MPT_LOCKED,
                    "lsfMPTAuthorized": f::LSF_MPT_AUTHORIZED,
                    "lsfMPTAMM": f::LSF_MPT_AMM,
                },
                "MPTokenIssuance": {
                    "lsfMPTLocked": f::lsf_mptoken_issuance::LSF_MPT_LOCKED,
                    "lsfMPTCanLock": f::LSF_MPT_CAN_LOCK,
                    "lsfMPTRequireAuth": f::LSF_MPT_REQUIRE_AUTH,
                    "lsfMPTCanEscrow": f::LSF_MPT_CAN_ESCROW,
                    "lsfMPTCanTrade": f::LSF_MPT_CAN_TRADE,
                    "lsfMPTCanTransfer": f::LSF_MPT_CAN_TRANSFER,
                    "lsfMPTCanClawback": f::LSF_MPT_CAN_CLAWBACK,
                },
                "NFTokenOffer": {
                    "lsfSellNFToken": f::LSF_SELL_NFTOKEN,
                },
                "Offer": {
                    "lsfPassive": f::LSF_PASSIVE,
                    "lsfSell": f::LSF_SELL,
                    "lsfHybrid": f::LSF_HYBRID,
                },
                "RippleState": {
                    "lsfLowReserve": f::LSF_LOW_RESERVE,
                    "lsfHighReserve": f::LSF_HIGH_RESERVE,
                    "lsfLowAuth": f::LSF_LOW_AUTH,
                    "lsfHighAuth": f::LSF_HIGH_AUTH,
                    "lsfLowNoRipple": f::LSF_LOW_NO_RIPPLE,
                    "lsfHighNoRipple": f::LSF_HIGH_NO_RIPPLE,
                    "lsfLowFreeze": f::LSF_LOW_FREEZE,
                    "lsfHighFreeze": f::LSF_HIGH_FREEZE,
                    "lsfAMMNode": f::LSF_AMM_NODE,
                    "lsfLowDeepFreeze": f::LSF_LOW_DEEP_FREEZE,
                    "lsfHighDeepFreeze": f::LSF_HIGH_DEEP_FREEZE,
                },
                "SignerList": {
                    "lsfOneOwnerCount": f::LSF_ONE_OWNER_COUNT,
                },
                "Vault": {
                    "lsfVaultPrivate": 0x0001_0000u32,
                },
            })
        };

        fn build_format_map(entries: &[(&str, &[(&str, &str)])]) -> Value {
            let mut root = serde_json::Map::with_capacity(entries.len());
            for &(name, fields) in entries {
                let arr: Vec<Value> = fields
                    .iter()
                    .map(|&(field_name, req)| {
                        json!({
                            "name": field_name,
                            "optionality": req,
                        })
                    })
                    .collect();
                root.insert(name.to_owned(), Value::Array(arr));
            }
            Value::Object(root)
        }

        let ledger_entry_formats = build_format_map(&[
            (
                "common",
                &[
                    ("LedgerEntryType", "REQUIRED"),
                    ("Flags", "REQUIRED"),
                    ("LedgerIndex", "OPTIONAL"),
                ],
            ),
            (
                "AccountRoot",
                &[
                    ("Account", "REQUIRED"),
                    ("Sequence", "REQUIRED"),
                    ("Balance", "REQUIRED"),
                    ("OwnerCount", "REQUIRED"),
                    ("PreviousTxnID", "REQUIRED"),
                    ("PreviousTxnLgrSeq", "REQUIRED"),
                    ("AccountTxnID", "OPTIONAL"),
                    ("RegularKey", "OPTIONAL"),
                    ("EmailHash", "OPTIONAL"),
                    ("MessageKey", "OPTIONAL"),
                    ("TickSize", "OPTIONAL"),
                    ("TransferRate", "OPTIONAL"),
                    ("Domain", "OPTIONAL"),
                    ("BurnedNFTokens", "OPTIONAL"),
                    ("MintedNFTokens", "OPTIONAL"),
                    ("NFTokenMinter", "OPTIONAL"),
                    ("AMMID", "OPTIONAL"),
                    ("TicketCount", "OPTIONAL"),
                    ("FirstNFTokenSequence", "OPTIONAL"),
                ],
            ),
            (
                "AMM",
                &[
                    ("Account", "REQUIRED"),
                    ("TradingFee", "DEFAULT"),
                    ("VoteSlots", "OPTIONAL"),
                    ("AuctionSlot", "OPTIONAL"),
                    ("LPTokenBalance", "REQUIRED"),
                    ("Asset", "REQUIRED"),
                    ("Asset2", "REQUIRED"),
                    ("OwnerNode", "REQUIRED"),
                    ("PreviousTxnID", "OPTIONAL"),
                    ("PreviousTxnLgrSeq", "OPTIONAL"),
                ],
            ),
            (
                "Amendments",
                &[
                    ("Amendments", "OPTIONAL"),
                    ("Majorities", "OPTIONAL"),
                    ("PreviousTxnID", "OPTIONAL"),
                    ("PreviousTxnLgrSeq", "OPTIONAL"),
                ],
            ),
            (
                "Check",
                &[
                    ("Account", "REQUIRED"),
                    ("Destination", "REQUIRED"),
                    ("SendMax", "REQUIRED"),
                    ("Sequence", "REQUIRED"),
                    ("OwnerNode", "REQUIRED"),
                    ("DestinationNode", "REQUIRED"),
                    ("Expiration", "OPTIONAL"),
                    ("InvoiceID", "OPTIONAL"),
                    ("SourceTag", "OPTIONAL"),
                    ("DestinationTag", "OPTIONAL"),
                    ("PreviousTxnID", "REQUIRED"),
                    ("PreviousTxnLgrSeq", "REQUIRED"),
                ],
            ),
            (
                "Credential",
                &[
                    ("Subject", "REQUIRED"),
                    ("Issuer", "REQUIRED"),
                    ("CredentialType", "REQUIRED"),
                    ("Expiration", "OPTIONAL"),
                    ("URI", "OPTIONAL"),
                    ("IssuerNode", "REQUIRED"),
                    ("SubjectNode", "REQUIRED"),
                    ("PreviousTxnID", "REQUIRED"),
                    ("PreviousTxnLgrSeq", "REQUIRED"),
                ],
            ),
            (
                "DID",
                &[
                    ("Account", "REQUIRED"),
                    ("OwnerNode", "REQUIRED"),
                    ("PreviousTxnID", "REQUIRED"),
                    ("PreviousTxnLgrSeq", "REQUIRED"),
                    ("DIDDocument", "OPTIONAL"),
                    ("URI", "OPTIONAL"),
                    ("Data", "OPTIONAL"),
                ],
            ),
            (
                "Delegate",
                &[
                    ("Account", "REQUIRED"),
                    ("Authorize", "REQUIRED"),
                    ("Permissions", "REQUIRED"),
                    ("OwnerNode", "REQUIRED"),
                    ("PreviousTxnID", "REQUIRED"),
                    ("PreviousTxnLgrSeq", "REQUIRED"),
                ],
            ),
            (
                "DepositPreauth",
                &[
                    ("Account", "REQUIRED"),
                    ("Authorize", "OPTIONAL"),
                    ("AuthorizeCredentials", "OPTIONAL"),
                    ("OwnerNode", "REQUIRED"),
                    ("PreviousTxnID", "REQUIRED"),
                    ("PreviousTxnLgrSeq", "REQUIRED"),
                ],
            ),
            (
                "DirectoryNode",
                &[
                    ("Owner", "OPTIONAL"),
                    ("TakerPaysCurrency", "OPTIONAL"),
                    ("TakerPaysIssuer", "OPTIONAL"),
                    ("TakerGetsCurrency", "OPTIONAL"),
                    ("TakerGetsIssuer", "OPTIONAL"),
                    ("ExchangeRate", "OPTIONAL"),
                    ("Indexes", "REQUIRED"),
                    ("RootIndex", "REQUIRED"),
                    ("IndexNext", "OPTIONAL"),
                    ("IndexPrevious", "OPTIONAL"),
                    ("NFTokenID", "OPTIONAL"),
                    ("DomainID", "OPTIONAL"),
                    ("PreviousTxnID", "OPTIONAL"),
                    ("PreviousTxnLgrSeq", "OPTIONAL"),
                ],
            ),
            (
                "Escrow",
                &[
                    ("Account", "REQUIRED"),
                    ("Destination", "REQUIRED"),
                    ("Amount", "REQUIRED"),
                    ("Condition", "OPTIONAL"),
                    ("CancelAfter", "OPTIONAL"),
                    ("FinishAfter", "OPTIONAL"),
                    ("SourceTag", "OPTIONAL"),
                    ("DestinationTag", "OPTIONAL"),
                    ("OwnerNode", "REQUIRED"),
                    ("DestinationNode", "OPTIONAL"),
                    ("PreviousTxnID", "REQUIRED"),
                    ("PreviousTxnLgrSeq", "REQUIRED"),
                ],
            ),
            (
                "FeeSettings",
                &[
                    ("BaseFee", "OPTIONAL"),
                    ("ReferenceFeeUnits", "OPTIONAL"),
                    ("ReserveBase", "OPTIONAL"),
                    ("ReserveIncrement", "OPTIONAL"),
                    ("BaseFeeDrops", "OPTIONAL"),
                    ("ReserveBaseDrops", "OPTIONAL"),
                    ("ReserveIncrementDrops", "OPTIONAL"),
                    ("PreviousTxnID", "OPTIONAL"),
                    ("PreviousTxnLgrSeq", "OPTIONAL"),
                ],
            ),
            (
                "LedgerHashes",
                &[
                    ("FirstLedgerSequence", "OPTIONAL"),
                    ("LastLedgerSequence", "OPTIONAL"),
                    ("Hashes", "REQUIRED"),
                ],
            ),
            (
                "MPToken",
                &[
                    ("Account", "REQUIRED"),
                    ("MPTokenIssuanceID", "REQUIRED"),
                    ("MPTAmount", "DEFAULT"),
                    ("LockedAmount", "OPTIONAL"),
                    ("OwnerNode", "REQUIRED"),
                    ("PreviousTxnID", "REQUIRED"),
                    ("PreviousTxnLgrSeq", "REQUIRED"),
                ],
            ),
            (
                "MPTokenIssuance",
                &[
                    ("Issuer", "REQUIRED"),
                    ("Sequence", "REQUIRED"),
                    ("TransferFee", "DEFAULT"),
                    ("AssetScale", "DEFAULT"),
                    ("MaximumAmount", "OPTIONAL"),
                    ("OutstandingAmount", "REQUIRED"),
                    ("LockedAmount", "OPTIONAL"),
                    ("MPTokenMetadata", "OPTIONAL"),
                    ("OwnerNode", "REQUIRED"),
                    ("PreviousTxnID", "REQUIRED"),
                    ("PreviousTxnLgrSeq", "REQUIRED"),
                ],
            ),
            (
                "NFTokenOffer",
                &[
                    ("Owner", "REQUIRED"),
                    ("NFTokenID", "REQUIRED"),
                    ("Amount", "REQUIRED"),
                    ("OwnerNode", "REQUIRED"),
                    ("NFTokenOfferNode", "REQUIRED"),
                    ("Destination", "OPTIONAL"),
                    ("Expiration", "OPTIONAL"),
                    ("PreviousTxnID", "REQUIRED"),
                    ("PreviousTxnLgrSeq", "REQUIRED"),
                ],
            ),
            (
                "NFTokenPage",
                &[
                    ("PreviousPageMin", "OPTIONAL"),
                    ("NextPageMin", "OPTIONAL"),
                    ("NFTokens", "REQUIRED"),
                    ("PreviousTxnID", "REQUIRED"),
                    ("PreviousTxnLgrSeq", "REQUIRED"),
                ],
            ),
            (
                "NegativeUNL",
                &[
                    ("DisabledValidators", "OPTIONAL"),
                    ("ValidatorToDisable", "OPTIONAL"),
                    ("ValidatorToReEnable", "OPTIONAL"),
                    ("PreviousTxnID", "OPTIONAL"),
                    ("PreviousTxnLgrSeq", "OPTIONAL"),
                ],
            ),
            (
                "Offer",
                &[
                    ("Account", "REQUIRED"),
                    ("Sequence", "REQUIRED"),
                    ("TakerPays", "REQUIRED"),
                    ("TakerGets", "REQUIRED"),
                    ("BookDirectory", "REQUIRED"),
                    ("BookNode", "REQUIRED"),
                    ("OwnerNode", "REQUIRED"),
                    ("Expiration", "OPTIONAL"),
                    ("DomainID", "OPTIONAL"),
                    ("PreviousTxnID", "REQUIRED"),
                    ("PreviousTxnLgrSeq", "REQUIRED"),
                ],
            ),
            (
                "Oracle",
                &[
                    ("Owner", "REQUIRED"),
                    ("Provider", "REQUIRED"),
                    ("PriceDataSeries", "REQUIRED"),
                    ("AssetClass", "REQUIRED"),
                    ("LastUpdateTime", "REQUIRED"),
                    ("URI", "OPTIONAL"),
                    ("OwnerNode", "REQUIRED"),
                    ("PreviousTxnID", "REQUIRED"),
                    ("PreviousTxnLgrSeq", "REQUIRED"),
                ],
            ),
            (
                "PayChannel",
                &[
                    ("Account", "REQUIRED"),
                    ("Destination", "REQUIRED"),
                    ("Amount", "REQUIRED"),
                    ("Balance", "REQUIRED"),
                    ("PublicKey", "REQUIRED"),
                    ("SettleDelay", "REQUIRED"),
                    ("OwnerNode", "REQUIRED"),
                    ("DestinationNode", "OPTIONAL"),
                    ("Expiration", "OPTIONAL"),
                    ("CancelAfter", "OPTIONAL"),
                    ("SourceTag", "OPTIONAL"),
                    ("DestinationTag", "OPTIONAL"),
                    ("PreviousTxnID", "REQUIRED"),
                    ("PreviousTxnLgrSeq", "REQUIRED"),
                ],
            ),
            (
                "PermissionedDomain",
                &[
                    ("Owner", "REQUIRED"),
                    ("Sequence", "REQUIRED"),
                    ("AcceptedCredentials", "REQUIRED"),
                    ("OwnerNode", "REQUIRED"),
                    ("PreviousTxnID", "REQUIRED"),
                    ("PreviousTxnLgrSeq", "REQUIRED"),
                ],
            ),
            (
                "RippleState",
                &[
                    ("Balance", "REQUIRED"),
                    ("LowLimit", "REQUIRED"),
                    ("HighLimit", "REQUIRED"),
                    ("LowNode", "REQUIRED"),
                    ("HighNode", "REQUIRED"),
                    ("LowQualityIn", "OPTIONAL"),
                    ("LowQualityOut", "OPTIONAL"),
                    ("HighQualityIn", "OPTIONAL"),
                    ("HighQualityOut", "OPTIONAL"),
                    ("PreviousTxnID", "REQUIRED"),
                    ("PreviousTxnLgrSeq", "REQUIRED"),
                ],
            ),
            (
                "SignerList",
                &[
                    ("OwnerNode", "REQUIRED"),
                    ("SignerQuorum", "REQUIRED"),
                    ("SignerEntries", "REQUIRED"),
                    ("SignerListID", "REQUIRED"),
                    ("PreviousTxnID", "REQUIRED"),
                    ("PreviousTxnLgrSeq", "REQUIRED"),
                ],
            ),
            (
                "Ticket",
                &[
                    ("Account", "REQUIRED"),
                    ("OwnerNode", "REQUIRED"),
                    ("TicketSequence", "REQUIRED"),
                    ("PreviousTxnID", "REQUIRED"),
                    ("PreviousTxnLgrSeq", "REQUIRED"),
                ],
            ),
            (
                "Vault",
                &[
                    ("Owner", "REQUIRED"),
                    ("Sequence", "REQUIRED"),
                    ("Account", "REQUIRED"),
                    ("Asset", "REQUIRED"),
                    ("AssetsTotal", "DEFAULT"),
                    ("AssetsAvailable", "DEFAULT"),
                    ("AssetsMaximum", "DEFAULT"),
                    ("LossUnrealized", "DEFAULT"),
                    ("ShareMPTID", "REQUIRED"),
                    ("WithdrawalPolicy", "REQUIRED"),
                    ("Data", "OPTIONAL"),
                    ("Scale", "OPTIONAL"),
                    ("OwnerNode", "REQUIRED"),
                    ("PreviousTxnID", "REQUIRED"),
                    ("PreviousTxnLgrSeq", "REQUIRED"),
                ],
            ),
        ]);

        let transaction_flags = {
            use xrpl_tx_engine::flags as f;
            json!({
                "Universal": {
                    "tfFullyCanonicalSig": f::TF_FULLY_CANONICAL_SIG,
                    "tfInnerBatchTxn": f::TF_INNER_BATCH_TXN,
                },
                "AMMClawback": {
                    "tfClawTwoAssets": f::TF_CLAW_TWO_ASSETS,
                },
                "AMMDeposit": {
                    "tfLPToken": f::TF_LP_TOKEN,
                    "tfSingleAsset": f::TF_SINGLE_ASSET,
                    "tfTwoAsset": f::TF_TWO_ASSET,
                    "tfOneAssetLPToken": f::TF_ONE_ASSET_LP_TOKEN,
                    "tfLimitLPToken": f::TF_LIMIT_LP_TOKEN,
                    "tfTwoAssetIfEmpty": f::TF_TWO_ASSET_IF_EMPTY,
                },
                "AMMWithdraw": {
                    "tfLPToken": f::TF_LP_TOKEN,
                    "tfWithdrawAll": f::TF_WITHDRAW_ALL,
                    "tfOneAssetWithdrawAll": f::TF_ONE_ASSET_WITHDRAW_ALL,
                    "tfSingleAsset": f::TF_SINGLE_ASSET,
                    "tfTwoAsset": f::TF_TWO_ASSET,
                    "tfOneAssetLPToken": f::TF_ONE_ASSET_LP_TOKEN,
                    "tfLimitLPToken": f::TF_LIMIT_LP_TOKEN,
                },
                "AccountSet": {
                    "tfRequireDestTag": f::TF_REQUIRE_DEST_TAG,
                    "tfOptionalDestTag": f::TF_OPTIONAL_DEST_TAG,
                    "tfRequireAuth": f::TF_REQUIRE_AUTH,
                    "tfOptionalAuth": f::TF_OPTIONAL_AUTH,
                    "tfDisallowXRP": f::TF_DISALLOW_XRP,
                    "tfAllowXRP": f::TF_ALLOW_XRP,
                },
                "Batch": {
                    "tfAllOrNothing": f::TF_ALL_OR_NOTHING,
                    "tfOnlyOne": f::TF_ONLY_ONE,
                    "tfUntilFailure": f::TF_UNTIL_FAILURE,
                    "tfIndependent": f::TF_INDEPENDENT,
                },
                "EnableAmendment": {
                    "tfGotMajority": f::TF_GOT_MAJORITY,
                    "tfLostMajority": f::TF_LOST_MAJORITY,
                },
                "MPTokenAuthorize": {
                    "tfMPTUnauthorize": f::TF_MPT_UNAUTHORIZE,
                },
                "MPTokenIssuanceCreate": {
                    "tfMPTCanLock": f::TF_MPT_CAN_LOCK,
                    "tfMPTRequireAuth": f::TF_MPT_REQUIRE_AUTH,
                    "tfMPTCanEscrow": f::TF_MPT_CAN_ESCROW,
                    "tfMPTCanTrade": f::TF_MPT_CAN_TRADE,
                    "tfMPTCanTransfer": f::TF_MPT_CAN_TRANSFER,
                    "tfMPTCanClawback": f::TF_MPT_CAN_CLAWBACK,
                },
                "MPTokenIssuanceSet": {
                    "tfMPTLock": f::TF_MPT_LOCK,
                    "tfMPTUnlock": f::TF_MPT_UNLOCK,
                },
                "NFTokenCreateOffer": {
                    "tfSellNFToken": f::TF_SELL_NFTOKEN,
                },
                "NFTokenMint": {
                    "tfBurnable": f::TF_BURNABLE,
                    "tfOnlyXRP": f::TF_ONLY_XRP,
                    "tfTrustLine": f::TF_TRUST_LINE,
                    "tfTransferable": f::TF_TRANSFERABLE,
                    "tfMutable": f::TF_MUTABLE,
                },
                "OfferCreate": {
                    "tfPassive": f::TF_PASSIVE,
                    "tfImmediateOrCancel": f::TF_IMMEDIATE_OR_CANCEL,
                    "tfFillOrKill": f::TF_FILL_OR_KILL,
                    "tfSell": f::TF_SELL,
                    "tfHybrid": f::TF_HYBRID,
                },
                "Payment": {
                    "tfNoRippleDirect": f::TF_NO_RIPPLE_DIRECT,
                    "tfPartialPayment": f::TF_PARTIAL_PAYMENT,
                    "tfLimitQuality": f::TF_LIMIT_QUALITY,
                },
                "PaymentChannelClaim": {
                    "tfRenew": f::TF_RENEW,
                    "tfClose": f::TF_CLOSE,
                },
                "TrustSet": {
                    "tfSetfAuth": f::TF_SET_F_AUTH,
                    "tfSetNoRipple": f::TF_SET_NO_RIPPLE,
                    "tfClearNoRipple": f::TF_CLEAR_NO_RIPPLE,
                    "tfSetFreeze": f::TF_SET_FREEZE,
                    "tfClearFreeze": f::TF_CLEAR_FREEZE,
                    "tfSetDeepFreeze": f::TF_SET_DEEP_FREEZE,
                    "tfClearDeepFreeze": f::TF_CLEAR_DEEP_FREEZE,
                },
                "VaultCreate": {
                    "tfVaultPrivate": 0x0001_0000u32,
                    "tfVaultShareNonTransferable": 0x0002_0000u32,
                },
            })
        };

        let transaction_formats = build_format_map(&[
            (
                "common",
                &[
                    ("TransactionType", "REQUIRED"),
                    ("Account", "REQUIRED"),
                    ("Fee", "REQUIRED"),
                    ("Sequence", "REQUIRED"),
                    ("Flags", "OPTIONAL"),
                    ("SourceTag", "OPTIONAL"),
                    ("PreviousTxnID", "OPTIONAL"),
                    ("LastLedgerSequence", "OPTIONAL"),
                    ("AccountTxnID", "OPTIONAL"),
                    ("TicketSequence", "OPTIONAL"),
                    ("NetworkID", "OPTIONAL"),
                    ("SigningPubKey", "OPTIONAL"),
                    ("TxnSignature", "OPTIONAL"),
                    ("Signers", "OPTIONAL"),
                    ("Memos", "OPTIONAL"),
                    ("Delegate", "OPTIONAL"),
                ],
            ),
            (
                "AMMBid",
                &[
                    ("Asset", "REQUIRED"),
                    ("Asset2", "REQUIRED"),
                    ("BidMin", "OPTIONAL"),
                    ("BidMax", "OPTIONAL"),
                    ("AuthAccounts", "OPTIONAL"),
                ],
            ),
            (
                "AMMClawback",
                &[
                    ("Holder", "REQUIRED"),
                    ("Asset", "REQUIRED"),
                    ("Asset2", "REQUIRED"),
                    ("Amount", "OPTIONAL"),
                ],
            ),
            (
                "AMMCreate",
                &[
                    ("Amount", "REQUIRED"),
                    ("Amount2", "REQUIRED"),
                    ("TradingFee", "REQUIRED"),
                ],
            ),
            (
                "AMMDelete",
                &[("Asset", "REQUIRED"), ("Asset2", "REQUIRED")],
            ),
            (
                "AMMDeposit",
                &[
                    ("Asset", "REQUIRED"),
                    ("Asset2", "REQUIRED"),
                    ("Amount", "OPTIONAL"),
                    ("Amount2", "OPTIONAL"),
                    ("EPrice", "OPTIONAL"),
                    ("LPTokenOut", "OPTIONAL"),
                    ("TradingFee", "OPTIONAL"),
                ],
            ),
            (
                "AMMVote",
                &[
                    ("Asset", "REQUIRED"),
                    ("Asset2", "REQUIRED"),
                    ("TradingFee", "REQUIRED"),
                ],
            ),
            (
                "AMMWithdraw",
                &[
                    ("Asset", "REQUIRED"),
                    ("Asset2", "REQUIRED"),
                    ("Amount", "OPTIONAL"),
                    ("Amount2", "OPTIONAL"),
                    ("EPrice", "OPTIONAL"),
                    ("LPTokenIn", "OPTIONAL"),
                ],
            ),
            (
                "AccountDelete",
                &[
                    ("Destination", "REQUIRED"),
                    ("DestinationTag", "OPTIONAL"),
                    ("CredentialIDs", "OPTIONAL"),
                ],
            ),
            (
                "AccountSet",
                &[
                    ("EmailHash", "OPTIONAL"),
                    ("WalletLocator", "OPTIONAL"),
                    ("WalletSize", "OPTIONAL"),
                    ("MessageKey", "OPTIONAL"),
                    ("Domain", "OPTIONAL"),
                    ("TransferRate", "OPTIONAL"),
                    ("SetFlag", "OPTIONAL"),
                    ("ClearFlag", "OPTIONAL"),
                    ("TickSize", "OPTIONAL"),
                    ("NFTokenMinter", "OPTIONAL"),
                ],
            ),
            (
                "Batch",
                &[
                    ("RawTransactions", "REQUIRED"),
                    ("BatchSigners", "OPTIONAL"),
                ],
            ),
            ("CheckCancel", &[("CheckID", "REQUIRED")]),
            (
                "CheckCash",
                &[
                    ("CheckID", "REQUIRED"),
                    ("Amount", "OPTIONAL"),
                    ("DeliverMin", "OPTIONAL"),
                ],
            ),
            (
                "CheckCreate",
                &[
                    ("Destination", "REQUIRED"),
                    ("SendMax", "REQUIRED"),
                    ("DestinationTag", "OPTIONAL"),
                    ("Expiration", "OPTIONAL"),
                    ("InvoiceID", "OPTIONAL"),
                ],
            ),
            (
                "Clawback",
                &[("Amount", "REQUIRED"), ("Holder", "OPTIONAL")],
            ),
            (
                "CredentialAccept",
                &[("Issuer", "REQUIRED"), ("CredentialType", "REQUIRED")],
            ),
            (
                "CredentialCreate",
                &[
                    ("Subject", "REQUIRED"),
                    ("CredentialType", "REQUIRED"),
                    ("Expiration", "OPTIONAL"),
                    ("URI", "OPTIONAL"),
                ],
            ),
            (
                "CredentialDelete",
                &[
                    ("Subject", "OPTIONAL"),
                    ("Issuer", "OPTIONAL"),
                    ("CredentialType", "REQUIRED"),
                ],
            ),
            ("DIDDelete", &[]),
            (
                "DIDSet",
                &[
                    ("DIDDocument", "OPTIONAL"),
                    ("URI", "OPTIONAL"),
                    ("Data", "OPTIONAL"),
                ],
            ),
            (
                "DelegateSet",
                &[("Authorize", "REQUIRED"), ("Permissions", "REQUIRED")],
            ),
            (
                "DepositPreauth",
                &[
                    ("Authorize", "OPTIONAL"),
                    ("Unauthorize", "OPTIONAL"),
                    ("AuthorizeCredentials", "OPTIONAL"),
                    ("UnauthorizeCredentials", "OPTIONAL"),
                ],
            ),
            (
                "EnableAmendment",
                &[("LedgerSequence", "REQUIRED"), ("Amendment", "REQUIRED")],
            ),
            (
                "EscrowCancel",
                &[("Owner", "REQUIRED"), ("OfferSequence", "REQUIRED")],
            ),
            (
                "EscrowCreate",
                &[
                    ("Destination", "REQUIRED"),
                    ("Amount", "REQUIRED"),
                    ("Condition", "OPTIONAL"),
                    ("CancelAfter", "OPTIONAL"),
                    ("FinishAfter", "OPTIONAL"),
                    ("DestinationTag", "OPTIONAL"),
                ],
            ),
            (
                "EscrowFinish",
                &[
                    ("Owner", "REQUIRED"),
                    ("OfferSequence", "REQUIRED"),
                    ("Fulfillment", "OPTIONAL"),
                    ("Condition", "OPTIONAL"),
                    ("CredentialIDs", "OPTIONAL"),
                ],
            ),
            (
                "LedgerStateFix",
                &[("LedgerFixType", "REQUIRED"), ("Owner", "OPTIONAL")],
            ),
            (
                "MPTokenAuthorize",
                &[("MPTokenIssuanceID", "REQUIRED"), ("Holder", "OPTIONAL")],
            ),
            (
                "MPTokenIssuanceCreate",
                &[
                    ("AssetScale", "OPTIONAL"),
                    ("TransferFee", "OPTIONAL"),
                    ("MaximumAmount", "OPTIONAL"),
                    ("MPTokenMetadata", "OPTIONAL"),
                ],
            ),
            (
                "MPTokenIssuanceDestroy",
                &[("MPTokenIssuanceID", "REQUIRED")],
            ),
            (
                "MPTokenIssuanceSet",
                &[("MPTokenIssuanceID", "REQUIRED"), ("Holder", "OPTIONAL")],
            ),
            (
                "NFTokenAcceptOffer",
                &[
                    ("NFTokenSellOffer", "OPTIONAL"),
                    ("NFTokenBuyOffer", "OPTIONAL"),
                    ("NFTokenBrokerFee", "OPTIONAL"),
                ],
            ),
            (
                "NFTokenBurn",
                &[("NFTokenID", "REQUIRED"), ("Owner", "OPTIONAL")],
            ),
            ("NFTokenCancelOffer", &[("NFTokenOffers", "REQUIRED")]),
            (
                "NFTokenCreateOffer",
                &[
                    ("NFTokenID", "REQUIRED"),
                    ("Amount", "REQUIRED"),
                    ("Owner", "OPTIONAL"),
                    ("Expiration", "OPTIONAL"),
                    ("Destination", "OPTIONAL"),
                ],
            ),
            (
                "NFTokenMint",
                &[
                    ("NFTokenTaxon", "REQUIRED"),
                    ("Issuer", "OPTIONAL"),
                    ("TransferFee", "OPTIONAL"),
                    ("URI", "OPTIONAL"),
                    ("Amount", "OPTIONAL"),
                    ("Expiration", "OPTIONAL"),
                    ("Destination", "OPTIONAL"),
                ],
            ),
            (
                "NFTokenModify",
                &[
                    ("NFTokenID", "REQUIRED"),
                    ("Owner", "OPTIONAL"),
                    ("URI", "OPTIONAL"),
                ],
            ),
            ("OfferCancel", &[("OfferSequence", "REQUIRED")]),
            (
                "OfferCreate",
                &[
                    ("TakerPays", "REQUIRED"),
                    ("TakerGets", "REQUIRED"),
                    ("Expiration", "OPTIONAL"),
                    ("OfferSequence", "OPTIONAL"),
                    ("DomainID", "OPTIONAL"),
                ],
            ),
            ("OracleDelete", &[("OracleDocumentID", "REQUIRED")]),
            (
                "OracleSet",
                &[
                    ("OracleDocumentID", "REQUIRED"),
                    ("LastUpdateTime", "REQUIRED"),
                    ("Provider", "OPTIONAL"),
                    ("URI", "OPTIONAL"),
                    ("AssetClass", "OPTIONAL"),
                    ("PriceDataSeries", "REQUIRED"),
                ],
            ),
            (
                "Payment",
                &[
                    ("Destination", "REQUIRED"),
                    ("Amount", "REQUIRED"),
                    ("SendMax", "OPTIONAL"),
                    ("Paths", "DEFAULT"),
                    ("InvoiceID", "OPTIONAL"),
                    ("DestinationTag", "OPTIONAL"),
                    ("DeliverMin", "OPTIONAL"),
                    ("CredentialIDs", "OPTIONAL"),
                    ("DomainID", "OPTIONAL"),
                ],
            ),
            (
                "PaymentChannelClaim",
                &[
                    ("Channel", "REQUIRED"),
                    ("Amount", "OPTIONAL"),
                    ("Balance", "OPTIONAL"),
                    ("Signature", "OPTIONAL"),
                    ("PublicKey", "OPTIONAL"),
                    ("CredentialIDs", "OPTIONAL"),
                ],
            ),
            (
                "PaymentChannelCreate",
                &[
                    ("Destination", "REQUIRED"),
                    ("Amount", "REQUIRED"),
                    ("SettleDelay", "REQUIRED"),
                    ("PublicKey", "REQUIRED"),
                    ("CancelAfter", "OPTIONAL"),
                    ("DestinationTag", "OPTIONAL"),
                ],
            ),
            (
                "PaymentChannelFund",
                &[
                    ("Channel", "REQUIRED"),
                    ("Amount", "REQUIRED"),
                    ("Expiration", "OPTIONAL"),
                ],
            ),
            ("PermissionedDomainDelete", &[("DomainID", "REQUIRED")]),
            (
                "PermissionedDomainSet",
                &[
                    ("DomainID", "OPTIONAL"),
                    ("AcceptedCredentials", "REQUIRED"),
                ],
            ),
            (
                "SetFee",
                &[
                    ("LedgerSequence", "OPTIONAL"),
                    ("BaseFee", "OPTIONAL"),
                    ("ReferenceFeeUnits", "OPTIONAL"),
                    ("ReserveBase", "OPTIONAL"),
                    ("ReserveIncrement", "OPTIONAL"),
                    ("BaseFeeDrops", "OPTIONAL"),
                    ("ReserveBaseDrops", "OPTIONAL"),
                    ("ReserveIncrementDrops", "OPTIONAL"),
                ],
            ),
            ("SetRegularKey", &[("RegularKey", "OPTIONAL")]),
            (
                "SignerListSet",
                &[("SignerQuorum", "REQUIRED"), ("SignerEntries", "OPTIONAL")],
            ),
            ("TicketCreate", &[("TicketCount", "REQUIRED")]),
            (
                "TrustSet",
                &[
                    ("LimitAmount", "OPTIONAL"),
                    ("QualityIn", "OPTIONAL"),
                    ("QualityOut", "OPTIONAL"),
                ],
            ),
            (
                "UNLModify",
                &[
                    ("UNLModifyDisabling", "REQUIRED"),
                    ("LedgerSequence", "REQUIRED"),
                    ("UNLModifyValidator", "REQUIRED"),
                ],
            ),
            (
                "VaultClawback",
                &[
                    ("VaultID", "REQUIRED"),
                    ("Holder", "REQUIRED"),
                    ("Amount", "OPTIONAL"),
                ],
            ),
            (
                "VaultCreate",
                &[
                    ("Asset", "REQUIRED"),
                    ("AssetsMaximum", "OPTIONAL"),
                    ("MPTokenMetadata", "OPTIONAL"),
                    ("DomainID", "OPTIONAL"),
                    ("WithdrawalPolicy", "OPTIONAL"),
                    ("Data", "OPTIONAL"),
                    ("Scale", "OPTIONAL"),
                ],
            ),
            ("VaultDelete", &[("VaultID", "REQUIRED")]),
            (
                "VaultDeposit",
                &[("VaultID", "REQUIRED"), ("Amount", "REQUIRED")],
            ),
            (
                "VaultSet",
                &[
                    ("VaultID", "REQUIRED"),
                    ("AssetsMaximum", "OPTIONAL"),
                    ("DomainID", "OPTIONAL"),
                    ("Data", "OPTIONAL"),
                ],
            ),
            (
                "VaultWithdraw",
                &[
                    ("VaultID", "REQUIRED"),
                    ("Amount", "REQUIRED"),
                    ("Destination", "OPTIONAL"),
                    ("DestinationTag", "OPTIONAL"),
                ],
            ),
        ]);

        let payload = json!({
            "ACCOUNT_SET_FLAGS": account_set_flags,
            "FIELDS": fields,
            "LEDGER_ENTRY_FLAGS": ledger_entry_flags,
            "LEDGER_ENTRY_FORMATS": ledger_entry_formats,
            "LEDGER_ENTRY_TYPES": Value::Object(ledger_entry_types),
            "TRANSACTION_FLAGS": transaction_flags,
            "TRANSACTION_FORMATS": transaction_formats,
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
            "secret": *seed_b58,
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
            "secret": *seed_b58,
            "seed_hex": seed_hex,
        }))
        .is_err());
    }

    #[test]
    fn channel_verify_rejects_oversized_hex_before_decode() {
        let ch_id = Hash256([0x33; 32]).to_string();
        let big_hex = "AA".repeat(128 * 1024); // 256 KiB valid hex

        let err_sig = channel_verify(&json!({
            "channel_id": ch_id,
            "amount": "100",
            "signature": big_hex,
            "public_key": "02".to_owned() + &"11".repeat(32),
        }))
        .expect_err("oversized signature must be rejected");
        assert_eq!(err_sig.error, "invalidParams");

        let err_pk = channel_verify(&json!({
            "channel_id": ch_id,
            "amount": "100",
            "signature": "AA".repeat(64),
            "public_key": big_hex,
        }))
        .expect_err("oversized public_key must be rejected");
        assert_eq!(err_pk.error, "publicMalformed");
    }
}
