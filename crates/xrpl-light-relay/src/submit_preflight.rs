//! Edge pre-flight validation and optional local-hub RPC forwarding for `submit`.
//!
//! Runs fast, deterministic XRPL transaction checks locally before relaying a
//! `TMTransaction` across the P2P overlay (or forwarding to a configured local
//! `--submit-rpc` hub), returning structured XRPL-compatible `engine_result`
//! codes on rejection.

use std::collections::HashSet;
use std::time::Duration;

use serde_json::Value;
use xrpl_codec::field::sf;
use xrpl_codec::sign::{verify_multisigner, verify_transaction_signature};
use xrpl_codec::{STAmount, STObject, TransactionType};
use xrpl_crypto::{AccountId, Hash256, PublicKey};
use xrpl_overlay::messages::{TMTransaction, TransactionStatus};

/// Maximum accepted raw `tx_blob` size in bytes (matches relay limit).
pub const MAX_TX_BLOB_BYTES: usize = 7 * 1024;

/// Default minimum transaction fee in drops when no higher open/base fee is known.
pub const DEFAULT_MIN_FEE_DROPS: u64 = 10;

/// Maximum forward sequence gap allowed ahead of validated `AccountRoot.Sequence`.
pub const MAX_PRE_SEQ_GAP: u32 = 8;

/// Timeout for forwarding `submit` to an optional local `--submit-rpc` hub.
pub const DEFAULT_SUBMIT_RPC_TIMEOUT: Duration = Duration::from_secs(3);

/// Maximum response body size accepted from `--submit-rpc`.
const MAX_SUBMIT_RPC_RESPONSE_BYTES: usize = 64 * 1024;

/// Structured XRPL-compatible pre-flight rejection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreflightRejection {
    pub engine_result: &'static str,
    pub engine_result_code: i32,
    pub engine_result_message: String,
    pub tx_hash: Option<String>,
}

impl PreflightRejection {
    pub fn tem_malformed(msg: impl Into<String>, tx_hash: Option<String>) -> Self {
        Self {
            engine_result: "temMALFORMED",
            engine_result_code: -299,
            engine_result_message: msg.into(),
            tx_hash,
        }
    }

    pub fn tem_bad_fee(msg: impl Into<String>, tx_hash: Option<String>) -> Self {
        Self {
            engine_result: "temBAD_FEE",
            engine_result_code: -295,
            engine_result_message: msg.into(),
            tx_hash,
        }
    }

    pub fn tem_bad_signature(msg: impl Into<String>, tx_hash: Option<String>) -> Self {
        Self {
            engine_result: "temBAD_SIGNATURE",
            engine_result_code: -282,
            engine_result_message: msg.into(),
            tx_hash,
        }
    }

    pub fn tel_insuf_fee_p(msg: impl Into<String>, tx_hash: Option<String>) -> Self {
        Self {
            engine_result: "telINSUF_FEE_P",
            engine_result_code: -394,
            engine_result_message: msg.into(),
            tx_hash,
        }
    }

    pub fn tef_max_ledger(msg: impl Into<String>, tx_hash: Option<String>) -> Self {
        Self {
            engine_result: "tefMAX_LEDGER",
            engine_result_code: -187,
            engine_result_message: msg.into(),
            tx_hash,
        }
    }

    pub fn tef_past_seq(msg: impl Into<String>, tx_hash: Option<String>) -> Self {
        Self {
            engine_result: "tefPAST_SEQ",
            engine_result_code: -190,
            engine_result_message: msg.into(),
            tx_hash,
        }
    }

    pub fn ter_pre_seq(msg: impl Into<String>, tx_hash: Option<String>) -> Self {
        Self {
            engine_result: "terPRE_SEQ",
            engine_result_code: -92,
            engine_result_message: msg.into(),
            tx_hash,
        }
    }

    pub fn tec_unfunded_payment(msg: impl Into<String>, tx_hash: Option<String>) -> Self {
        Self {
            engine_result: "tecUNFUNDED_PAYMENT",
            engine_result_code: 104,
            engine_result_message: msg.into(),
            tx_hash,
        }
    }
}

/// Verified `AccountRoot` fields used for proof-assisted pre-flight checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AccountPreflightState {
    pub sequence: u32,
    pub balance_drops: u64,
}

/// Live relay context supplied to contextual pre-flight checks.
#[derive(Debug, Clone, Copy, Default)]
pub struct PreflightContext {
    /// Current minimum/open fee in drops (clamped to at least `DEFAULT_MIN_FEE_DROPS`).
    pub min_fee_drops: u64,
    /// Latest quorum-validated ledger sequence (`0` if not yet synced).
    pub latest_ledger_seq: u64,
    /// Optional proof-verified `AccountRoot` state for the sender `Account`.
    pub account: Option<AccountPreflightState>,
}

/// Canonical decoded transaction produced by static pre-flight validation.
#[derive(Debug, Clone)]
pub struct DecodedTx {
    pub tm_tx: TMTransaction,
    pub tx_obj: STObject,
    pub tx_id: Hash256,
    pub tx_hash: String,
    pub account: AccountId,
    pub fee_drops: u64,
}

/// Structured response returned by forwarding `submit` to a local `--submit-rpc` hub.
#[derive(Debug, Clone, PartialEq)]
pub struct HubSubmitResult {
    pub accepted: bool,
    pub engine_result: String,
    pub engine_result_code: i32,
    pub engine_result_message: String,
    pub tx_hash: Option<String>,
    pub tx_json: Option<Value>,
}

/// Stage 1: Hex decode, canonical `STObject` decode, required fields (`Account`, `Fee`,
/// `TxnSignature`/`Signers`), and cryptographic single-signature verification.
pub fn decode_and_validate_static(tx_blob_hex: &str) -> Result<DecodedTx, PreflightRejection> {
    let trimmed = tx_blob_hex.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_TX_BLOB_BYTES * 2 {
        return Err(PreflightRejection::tem_malformed(
            "tx_blob is empty or exceeds size limit.",
            None,
        ));
    }
    let raw_tx = hex::decode(trimmed)
        .map_err(|_| PreflightRejection::tem_malformed("Malformed hex tx_blob.", None))?;

    let tm_tx = TMTransaction {
        raw_transaction: raw_tx,
        status: TransactionStatus::TsNew,
        receive_timestamp: None,
        deferred: None,
    };

    let tx_obj = tm_tx.decode_stobject().map_err(|e| {
        PreflightRejection::tem_malformed(
            format!("Invalid canonical XRPL transaction: {e}"),
            None,
        )
    })?;

    let tx_id = tm_tx.transaction_id();
    let tx_hash = hex::encode(tx_id.as_bytes()).to_uppercase();

    let Some(account) = tx_obj.get_account(&sf::ACCOUNT) else {
        return Err(PreflightRejection::tem_malformed(
            "Transaction missing required Account field.",
            Some(tx_hash),
        ));
    };

    let Some(fee_amt) = tx_obj.get_amount(&sf::FEE) else {
        return Err(PreflightRejection::tem_malformed(
            "Transaction missing required Fee field.",
            Some(tx_hash),
        ));
    };

    let fee_drops = match fee_amt {
        STAmount::Xrp {
            drops,
            negative: false,
        } => drops,
        _ => {
            return Err(PreflightRejection::tem_bad_fee(
                "Invalid fee, negative or not XRP.",
                Some(tx_hash),
            ));
        }
    };

    // Signature presence + cryptographic verification for single-sig transactions.
    // For multi-sig (`Signers`), validate that the `Signers` array is non-empty.
    if let Some(sig) = tx_obj.get_vl(&sf::TXN_SIGNATURE) {
        if sig.is_empty() || sig.len() > 72 {
            return Err(PreflightRejection::tem_bad_signature(
                "Malformed: Invalid TxnSignature length.",
                Some(tx_hash),
            ));
        }
        let Some(pk) = tx_obj.get_vl(&sf::SIGNING_PUB_KEY) else {
            return Err(PreflightRejection::tem_bad_signature(
                "Malformed: Missing SigningPubKey for single-signed transaction.",
                Some(tx_hash),
            ));
        };
        if pk.len() != 33 {
            return Err(PreflightRejection::tem_bad_signature(
                "Malformed: Invalid SigningPubKey length (expected 33 bytes).",
                Some(tx_hash),
            ));
        }
        match verify_transaction_signature(&tx_obj) {
            Ok(true) => {}
            Ok(false) | Err(_) => {
                return Err(PreflightRejection::tem_bad_signature(
                    "Malformed: Bad signature.",
                    Some(tx_hash),
                ));
            }
        }
    } else if let Some(signers) = tx_obj.get_array(&sf::SIGNERS) {
        const MAX_MULTI_SIGNERS: usize = 32;
        match tx_obj.get_vl(&sf::SIGNING_PUB_KEY) {
            Some([]) => {}
            Some(_) => {
                return Err(PreflightRejection::tem_bad_signature(
                    "Malformed: Multi-sign transaction must have empty SigningPubKey.",
                    Some(tx_hash),
                ));
            }
            None => {
                return Err(PreflightRejection::tem_bad_signature(
                    "Malformed: Multi-sign transaction missing SigningPubKey.",
                    Some(tx_hash),
                ));
            }
        }
        if signers.is_empty() {
            return Err(PreflightRejection::tem_bad_signature(
                "Malformed: Multi-sign transaction has empty Signers array.",
                Some(tx_hash),
            ));
        }
        if signers.len() > MAX_MULTI_SIGNERS {
            return Err(PreflightRejection::tem_bad_signature(
                format!("Malformed: Multi-sign transaction exceeds maximum of {MAX_MULTI_SIGNERS} signers."),
                Some(tx_hash),
            ));
        }
        let mut seen_signers = HashSet::with_capacity(signers.len());
        for (idx, (wrapper, signer)) in signers.iter().enumerate() {
            if *wrapper != sf::SIGNER {
                return Err(PreflightRejection::tem_bad_signature(
                    format!("Malformed: Signers[{idx}] is not a Signer object."),
                    Some(tx_hash),
                ));
            }
            let Some(signer_acct) = signer.get_account(&sf::ACCOUNT) else {
                return Err(PreflightRejection::tem_bad_signature(
                    format!("Malformed: Signers[{idx}] missing Account."),
                    Some(tx_hash),
                ));
            };
            if !seen_signers.insert(signer_acct) {
                return Err(PreflightRejection::tem_bad_signature(
                    format!(
                        "Malformed: Duplicate signer account {} in Signers array.",
                        signer_acct.to_base58()
                    ),
                    Some(tx_hash),
                ));
            }
            let Some(pk_bytes) = signer.get_vl(&sf::SIGNING_PUB_KEY) else {
                return Err(PreflightRejection::tem_bad_signature(
                    format!("Malformed: Signers[{idx}] missing SigningPubKey."),
                    Some(tx_hash),
                ));
            };
            if pk_bytes.len() != 33 {
                return Err(PreflightRejection::tem_bad_signature(
                    format!("Malformed: Signers[{idx}] has invalid SigningPubKey length."),
                    Some(tx_hash),
                ));
            }
            let Ok(pk) = PublicKey::from_slice(pk_bytes) else {
                return Err(PreflightRejection::tem_bad_signature(
                    format!("Malformed: Signers[{idx}] has invalid SigningPubKey."),
                    Some(tx_hash),
                ));
            };
            let Some(sig_bytes) = signer.get_vl(&sf::TXN_SIGNATURE) else {
                return Err(PreflightRejection::tem_bad_signature(
                    format!("Malformed: Signers[{idx}] missing TxnSignature."),
                    Some(tx_hash),
                ));
            };
            if sig_bytes.is_empty() || sig_bytes.len() > 72 {
                return Err(PreflightRejection::tem_bad_signature(
                    format!("Malformed: Signers[{idx}] has invalid TxnSignature length."),
                    Some(tx_hash),
                ));
            }
            match verify_multisigner(&tx_obj, &signer_acct, &pk, sig_bytes) {
                Ok(true) => {}
                Ok(false) | Err(_) => {
                    return Err(PreflightRejection::tem_bad_signature(
                        format!("Malformed: Signers[{idx}] has bad multi-signature."),
                        Some(tx_hash),
                    ));
                }
            }
        }
    } else {
        return Err(PreflightRejection::tem_bad_signature(
            "Unsigned transaction rejected (sign locally in your wallet).",
            Some(tx_hash),
        ));
    }

    Ok(DecodedTx {
        tm_tx,
        tx_obj,
        tx_id,
        tx_hash,
        account,
        fee_drops,
    })
}

/// Stage 2: Contextual edge pre-flight checks against relay fee, validated ledger
/// sequence, and (when available) proof-verified `AccountRoot` state.
pub fn validate_against_context(
    decoded: &DecodedTx,
    ctx: &PreflightContext,
) -> Result<(), PreflightRejection> {
    let min_fee = ctx.min_fee_drops.max(DEFAULT_MIN_FEE_DROPS);
    if decoded.fee_drops < min_fee {
        return Err(PreflightRejection::tel_insuf_fee_p(
            format!(
                "Fee of {} drops is below minimum required {} drops.",
                decoded.fee_drops, min_fee
            ),
            Some(decoded.tx_hash.clone()),
        ));
    }

    if ctx.latest_ledger_seq > 0 {
        if let Some(last_ledger) = decoded.tx_obj.get_u32(&sf::LAST_LEDGER_SEQUENCE) {
            if u64::from(last_ledger) < ctx.latest_ledger_seq {
                return Err(PreflightRejection::tef_max_ledger(
                    format!(
                        "LastLedgerSequence {} is less than latest validated ledger {}.",
                        last_ledger, ctx.latest_ledger_seq
                    ),
                    Some(decoded.tx_hash.clone()),
                ));
            }
        }
    }

    if let Some(acct) = ctx.account {
        // Sequence check (only when Sequence > 0 and not using TicketSequence).
        if decoded.tx_obj.get_u32(&sf::TICKET_SEQUENCE).is_none() {
            if let Some(seq) = decoded.tx_obj.get_u32(&sf::SEQUENCE) {
                if seq > 0 {
                    if seq < acct.sequence {
                        return Err(PreflightRejection::tef_past_seq(
                            format!(
                                "Sequence {} has already passed (account sequence is {}).",
                                seq, acct.sequence
                            ),
                            Some(decoded.tx_hash.clone()),
                        ));
                    }
                    if seq > acct.sequence.saturating_add(MAX_PRE_SEQ_GAP) {
                        return Err(PreflightRejection::ter_pre_seq(
                            format!(
                                "Sequence {} is too far ahead of account sequence {}.",
                                seq, acct.sequence
                            ),
                            Some(decoded.tx_hash.clone()),
                        ));
                    }
                }
            }
        }

        // XRP Payment balance check (when TransactionType == Payment and Amount is XRP drops).
        if decoded.tx_obj.get_u16(&sf::TRANSACTION_TYPE)
            == Some(TransactionType::Payment as u16)
        {
            if let Some(STAmount::Xrp {
                drops: amt_drops,
                negative: false,
            }) = decoded.tx_obj.get_amount(&sf::AMOUNT)
            {
                let needed = decoded.fee_drops.saturating_add(amt_drops);
                if acct.balance_drops < needed {
                    return Err(PreflightRejection::tec_unfunded_payment(
                        format!(
                            "Insufficient XRP balance ({} drops) for payment of {} drops plus {} drops fee.",
                            acct.balance_drops, amt_drops, decoded.fee_drops
                        ),
                        Some(decoded.tx_hash.clone()),
                    ));
                }
            }
        }
    }

    Ok(())
}

/// Runs both static and contextual edge pre-flight checks.
#[cfg(test)]
pub fn validate_preflight(
    tx_blob_hex: &str,
    ctx: &PreflightContext,
) -> Result<DecodedTx, PreflightRejection> {
    let decoded = decode_and_validate_static(tx_blob_hex)?;
    validate_against_context(&decoded, ctx)?;
    Ok(decoded)
}

/// Forwards a signed `tx_blob` to a configured local XRPL hub JSON-RPC endpoint
/// (`--submit-rpc`) with a short bounded timeout.
pub async fn forward_submit_to_hub(
    url: &str,
    tx_blob_hex: &str,
    timeout: Duration,
) -> Result<HubSubmitResult, String> {
    let payload = serde_json::json!({
        "method": "submit",
        "params": [{ "tx_blob": tx_blob_hex.trim() }]
    })
    .to_string();

    let (status, body) = xrpl_overlay::http::http_request(
        "POST",
        url,
        Some(&payload),
        &[
            ("Content-Type", "application/json"),
            ("Accept", "application/json"),
        ],
        timeout,
        MAX_SUBMIT_RPC_RESPONSE_BYTES,
    )
    .await?;

    if !(200..300).contains(&status) {
        return Err(format!("hub submit RPC returned HTTP {status}"));
    }

    let val: Value = serde_json::from_str(&body)
        .map_err(|e| format!("invalid JSON from hub submit RPC: {e}"))?;

    let result = val.get("result").unwrap_or(&val);

    let Some(engine_result) = result.get("engine_result").and_then(Value::as_str) else {
        let rpc_err = result
            .get("error_message")
            .or_else(|| result.get("error"))
            .and_then(Value::as_str)
            .unwrap_or("missing engine_result");
        return Err(format!("hub submit RPC error: {rpc_err}"));
    };

    let engine_result_code = result
        .get("engine_result_code")
        .and_then(Value::as_i64)
        .unwrap_or(0) as i32;

    let engine_result_message = result
        .get("engine_result_message")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();

    let accepted = result
        .get("accepted")
        .and_then(Value::as_bool)
        .unwrap_or(engine_result == "tesSUCCESS" || engine_result == "terQUEUED");

    let tx_json = result.get("tx_json").cloned();
    let tx_hash = result
        .get("tx_hash")
        .and_then(Value::as_str)
        .or_else(|| {
            tx_json
                .as_ref()
                .and_then(|j| j.get("hash"))
                .and_then(Value::as_str)
        })
        .map(ToOwned::to_owned);

    Ok(HubSubmitResult {
        accepted,
        engine_result: engine_result.to_owned(),
        engine_result_code,
        engine_result_message,
        tx_hash,
        tx_json,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;
    use xrpl_codec::ser::serialize;
    use xrpl_codec::sign::sign_transaction;
    use xrpl_codec::STArray;
    use xrpl_crypto::{KeyType, Seed};

    fn derive_test_keypair(passphrase: &str, key_type: KeyType) -> (xrpl_crypto::PublicKey, xrpl_crypto::SecretKey) {
        let seed = Seed::from_passphrase(passphrase);
        let sk = seed.derive_secret_key(key_type).unwrap();
        let pk = sk.derive_public_key(key_type).unwrap();
        (pk, sk)
    }

    fn make_signed_payment(
        key_type: KeyType,
        fee_drops: u64,
        amount_drops: u64,
        sequence: u32,
        last_ledger_seq: Option<u32>,
        ticket_seq: Option<u32>,
    ) -> String {
        let (pk, sk) = derive_test_keypair("preflight-test-sender", key_type);
        let src = AccountId::from_public_key(pk.as_bytes());
        let (dst_pk, _) = derive_test_keypair("preflight-test-dest", KeyType::Ed25519);
        let dst = AccountId::from_public_key(dst_pk.as_bytes());

        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, src).unwrap();
        tx.set_account(sf::DESTINATION, dst).unwrap();
        tx.set_amount(sf::AMOUNT, STAmount::xrp(amount_drops).unwrap())
            .unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(fee_drops).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, sequence).unwrap();
        if let Some(lls) = last_ledger_seq {
            tx.set_u32(sf::LAST_LEDGER_SEQUENCE, lls).unwrap();
        }
        if let Some(tseq) = ticket_seq {
            tx.set_u32(sf::TICKET_SEQUENCE, tseq).unwrap();
        }
        sign_transaction(&mut tx, &pk, &sk).unwrap();
        hex::encode_upper(serialize(&tx).unwrap())
    }

    #[test]
    fn valid_ed25519_and_secp256k1_payments_pass_preflight() {
        let ctx = PreflightContext {
            min_fee_drops: 12,
            latest_ledger_seq: 100,
            account: Some(AccountPreflightState {
                sequence: 5,
                balance_drops: 5_000_000,
            }),
        };

        for kt in [KeyType::Ed25519, KeyType::Secp256k1] {
            let blob = make_signed_payment(kt, 12, 1_000_000, 5, Some(100), None);
            let decoded = validate_preflight(&blob, &ctx).expect("valid tx should pass");
            assert_eq!(decoded.fee_drops, 12);
            assert_eq!(decoded.tx_hash.len(), 64);
        }
    }

    #[test]
    fn rejects_expired_last_ledger_sequence_with_tef_max_ledger() {
        let blob = make_signed_payment(KeyType::Ed25519, 12, 1_000_000, 5, Some(99), None);
        let ctx = PreflightContext {
            min_fee_drops: 10,
            latest_ledger_seq: 100,
            account: Some(AccountPreflightState {
                sequence: 5,
                balance_drops: 5_000_000,
            }),
        };
        let err = validate_preflight(&blob, &ctx).unwrap_err();
        assert_eq!(err.engine_result, "tefMAX_LEDGER");
        assert_eq!(err.engine_result_code, -187);
        assert!(err.tx_hash.is_some());
    }

    #[test]
    fn rejects_low_fee_with_tel_insuf_fee_p() {
        // Below default 10 drops
        let blob_low = make_signed_payment(KeyType::Ed25519, 5, 1_000_000, 5, Some(150), None);
        let ctx_default = PreflightContext {
            min_fee_drops: 0,
            latest_ledger_seq: 100,
            account: None,
        };
        let err = validate_preflight(&blob_low, &ctx_default).unwrap_err();
        assert_eq!(err.engine_result, "telINSUF_FEE_P");
        assert_eq!(err.engine_result_code, -394);

        // Below elevated relay fee (e.g. 50 drops)
        let blob_mid = make_signed_payment(KeyType::Ed25519, 12, 1_000_000, 5, Some(150), None);
        let ctx_high = PreflightContext {
            min_fee_drops: 50,
            latest_ledger_seq: 100,
            account: None,
        };
        let err2 = validate_preflight(&blob_mid, &ctx_high).unwrap_err();
        assert_eq!(err2.engine_result, "telINSUF_FEE_P");
        assert_eq!(err2.engine_result_code, -394);
    }

    #[test]
    fn rejects_past_sequence_with_tef_past_seq() {
        let blob = make_signed_payment(KeyType::Ed25519, 12, 1_000_000, 4, Some(150), None);
        let ctx = PreflightContext {
            min_fee_drops: 10,
            latest_ledger_seq: 100,
            account: Some(AccountPreflightState {
                sequence: 5,
                balance_drops: 5_000_000,
            }),
        };
        let err = validate_preflight(&blob, &ctx).unwrap_err();
        assert_eq!(err.engine_result, "tefPAST_SEQ");
        assert_eq!(err.engine_result_code, -190);
    }

    #[test]
    fn rejects_far_future_sequence_with_ter_pre_seq_and_allows_within_window() {
        let ctx = PreflightContext {
            min_fee_drops: 10,
            latest_ledger_seq: 100,
            account: Some(AccountPreflightState {
                sequence: 5,
                balance_drops: 5_000_000,
            }),
        };

        // Sequence = acct.sequence + 8 (13) is allowed.
        let blob_ok = make_signed_payment(KeyType::Ed25519, 12, 1_000_000, 13, Some(150), None);
        assert!(validate_preflight(&blob_ok, &ctx).is_ok());

        // Sequence = acct.sequence + 9 (14) triggers terPRE_SEQ.
        let blob_far = make_signed_payment(KeyType::Ed25519, 12, 1_000_000, 14, Some(150), None);
        let err = validate_preflight(&blob_far, &ctx).unwrap_err();
        assert_eq!(err.engine_result, "terPRE_SEQ");
        assert_eq!(err.engine_result_code, -92);
    }

    #[test]
    fn ticket_sequence_bypasses_sequence_window_checks() {
        let blob = make_signed_payment(KeyType::Ed25519, 12, 1_000_000, 0, Some(150), Some(99));
        let ctx = PreflightContext {
            min_fee_drops: 10,
            latest_ledger_seq: 100,
            account: Some(AccountPreflightState {
                sequence: 5,
                balance_drops: 5_000_000,
            }),
        };
        assert!(validate_preflight(&blob, &ctx).is_ok());
    }

    #[test]
    fn rejects_unfunded_xrp_payment_with_tec_unfunded_payment() {
        let blob = make_signed_payment(KeyType::Ed25519, 12, 5_000_000, 5, Some(150), None);
        let ctx = PreflightContext {
            min_fee_drops: 10,
            latest_ledger_seq: 100,
            account: Some(AccountPreflightState {
                sequence: 5,
                // 1 drop short of 5_000_000 + 12
                balance_drops: 5_000_011,
            }),
        };
        let err = validate_preflight(&blob, &ctx).unwrap_err();
        assert_eq!(err.engine_result, "tecUNFUNDED_PAYMENT");
        assert_eq!(err.engine_result_code, 104);

        // Exact balance (5_000_012) passes preflight.
        let ctx_exact = PreflightContext {
            account: Some(AccountPreflightState {
                sequence: 5,
                balance_drops: 5_000_012,
            }),
            ..ctx
        };
        assert!(validate_preflight(&blob, &ctx_exact).is_ok());
    }

    #[test]
    fn rejects_bad_cryptographic_signature_with_tem_bad_signature() {
        let (pk, sk) = derive_test_keypair("preflight-bad-sig", KeyType::Ed25519);
        let src = AccountId::from_public_key(pk.as_bytes());

        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, src).unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        sign_transaction(&mut tx, &pk, &sk).unwrap();

        // Corrupt a byte in TxnSignature.
        let mut sig = tx.get_vl(&sf::TXN_SIGNATURE).unwrap().to_vec();
        sig[0] ^= 0xFF;
        tx.set_vl(sf::TXN_SIGNATURE, sig).unwrap();

        let blob = hex::encode_upper(serialize(&tx).unwrap());
        let err = decode_and_validate_static(&blob).unwrap_err();
        assert_eq!(err.engine_result, "temBAD_SIGNATURE");
        assert_eq!(err.engine_result_code, -282);
    }

    #[test]
    fn multisig_verifies_signatures_and_rejects_forged_or_empty_signers() {
        let (pk, sk) = derive_test_keypair("preflight-multisig", KeyType::Ed25519);
        let src = AccountId::from_public_key(pk.as_bytes());

        // Empty Signers -> rejected
        let mut tx_empty = STObject::new();
        tx_empty
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet as u16)
            .unwrap();
        tx_empty.set_account(sf::ACCOUNT, src).unwrap();
        tx_empty
            .set_amount(sf::FEE, STAmount::xrp(24).unwrap())
            .unwrap();
        tx_empty.set_vl(sf::SIGNING_PUB_KEY, Vec::new()).unwrap();
        tx_empty
            .set_array(sf::SIGNERS, STArray::new())
            .unwrap();
        let blob_empty = hex::encode_upper(serialize(&tx_empty).unwrap());
        let err = decode_and_validate_static(&blob_empty).unwrap_err();
        assert_eq!(err.engine_result, "temBAD_SIGNATURE");

        // Dummy/forged Signers -> rejected
        let mut forged_signer = STObject::new();
        forged_signer.set_account(sf::ACCOUNT, src).unwrap();
        forged_signer
            .set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
            .unwrap();
        forged_signer
            .set_vl(sf::TXN_SIGNATURE, vec![0xAA; 64])
            .unwrap();
        let mut forged_signers = STArray::new();
        forged_signers.push(sf::SIGNER, forged_signer).unwrap();

        let mut tx_forged = STObject::new();
        tx_forged
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet as u16)
            .unwrap();
        tx_forged.set_account(sf::ACCOUNT, src).unwrap();
        tx_forged
            .set_amount(sf::FEE, STAmount::xrp(24).unwrap())
            .unwrap();
        tx_forged.set_vl(sf::SIGNING_PUB_KEY, Vec::new()).unwrap();
        tx_forged.set_array(sf::SIGNERS, forged_signers).unwrap();
        let blob_forged = hex::encode_upper(serialize(&tx_forged).unwrap());
        let err = decode_and_validate_static(&blob_forged).unwrap_err();
        assert_eq!(err.engine_result, "temBAD_SIGNATURE");

        // Valid cryptographically signed multi-sig -> accepted
        let mut tx_multi = STObject::new();
        tx_multi
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet as u16)
            .unwrap();
        tx_multi.set_account(sf::ACCOUNT, src).unwrap();
        tx_multi
            .set_amount(sf::FEE, STAmount::xrp(24).unwrap())
            .unwrap();
        tx_multi.set_vl(sf::SIGNING_PUB_KEY, Vec::new()).unwrap();
        let sig = xrpl_codec::sign::multisign_transaction(&tx_multi, &src, &pk, &sk).unwrap();
        let mut signer_inner = STObject::new();
        signer_inner.set_account(sf::ACCOUNT, src).unwrap();
        signer_inner
            .set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
            .unwrap();
        signer_inner
            .set_vl(sf::TXN_SIGNATURE, sig.into_bytes())
            .unwrap();
        let mut signers = STArray::new();
        signers.push(sf::SIGNER, signer_inner).unwrap();
        tx_multi.set_array(sf::SIGNERS, signers).unwrap();
        let blob_multi = hex::encode_upper(serialize(&tx_multi).unwrap());
        assert!(decode_and_validate_static(&blob_multi).is_ok());
    }

    #[tokio::test]
    async fn forward_submit_to_hub_returns_hub_engine_result_and_handles_unreachable() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]);
            assert!(req.contains("\"method\":\"submit\""));
            let body = serde_json::json!({
                "result": {
                    "accepted": true,
                    "engine_result": "terQUEUED",
                    "engine_result_code": -89,
                    "engine_result_message": "Held until escalated fee drops.",
                    "tx_json": {
                        "hash": "AABBCCDD",
                        "TransactionType": "Payment"
                    }
                }
            })
            .to_string();
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let url = format!("http://{addr}/");
        let res = forward_submit_to_hub(&url, "DEADBEEF", Duration::from_secs(2))
            .await
            .expect("hub forward should succeed");
        server.await.unwrap();

        assert!(res.accepted);
        assert_eq!(res.engine_result, "terQUEUED");
        assert_eq!(res.engine_result_code, -89);
        assert_eq!(res.tx_hash.as_deref(), Some("AABBCCDD"));
        assert!(res.tx_json.is_some());

        // Unreachable port returns Err so caller can fall back to P2P broadcast.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);
        let fallback_err = forward_submit_to_hub(
            &format!("http://{closed_addr}/"),
            "DEADBEEF",
            Duration::from_millis(500),
        )
        .await;
        assert!(fallback_err.is_err());
    }
}
