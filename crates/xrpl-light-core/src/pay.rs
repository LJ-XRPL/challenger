//! Strictly locked peer-to-peer pure-XRP payment primitives for Challenger Light.
//!
//! Security invariants enforced at the Rust/WASM boundary:
//! - Only `TransactionType::Payment` (`0`) with `Flags = 0` and native XRP drops (`STAmount::Xrp`)
//!   can ever be constructed or signed. No IOUs, MPTs, partial payments, DEX, NFTs, or arbitrary
//!   blobs are reachable.
//! - Self-payments (`destination == sender`) are rejected.
//! - Fees are hard-capped at [`MAX_PAY_FEE_DROPS`] (2 XRP = 2,000,000 drops).
//! - `@handle -> rAddress` directory claims are domain-separated (`CHALLENGER_PAY_HANDLE_V1\0`)
//!   and Ed25519-signed by the account's key so even a compromised directory server cannot redirect
//!   a payment to an attacker's address.

use serde::{Deserialize, Serialize};
use xrpl_codec::{
    serialize, sf, sign_transaction, transaction_id, STAmount, STArray, STObject, STValue,
    TransactionType,
};
use xrpl_crypto::{AccountId, KeyType, PublicKey, SecretKey};

/// Domain separator for signed `@handle -> rAddress` directory claims.
pub const HANDLE_CLAIM_DOMAIN: &[u8] = b"CHALLENGER_PAY_HANDLE_V1\0";

/// Hard upper bound on transaction fee drops (2 XRP).
pub const MAX_PAY_FEE_DROPS: u64 = 2_000_000;

/// Maximum native XRP supply in drops (100B XRP).
pub const MAX_XRP_DROPS: u64 = 100_000_000_000_000_000;

/// Maximum UTF-8 memo length in bytes.
pub const MAX_PAY_MEMO_BYTES: usize = 256;

/// Derived Ed25519 wallet identity (never includes secret key unless explicitly returned by keygen).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PayWalletIdentity {
    pub pub_key_hex: String,
    pub address: String,
}

/// Newly generated wallet including 32-byte hex seed (kept strictly local on device).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GeneratedPayWallet {
    pub seed_hex: String,
    pub pub_key_hex: String,
    pub address: String,
}

/// Cryptographically signed `@handle -> rAddress` directory claim.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedHandleClaim {
    pub handle: String,
    pub address: String,
    pub pub_key_hex: String,
    pub timestamp: u64,
    pub sig_hex: String,
}

/// Signed pure-XRP `Payment` transaction ready for fan-out broadcast.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedXrpPayment {
    pub tx_blob: String,
    pub tx_hash: String,
    pub account: String,
    pub destination: String,
    pub amount_drops: String,
    pub fee_drops: String,
    pub sequence: u32,
    pub last_ledger_seq: u32,
}

/// Normalizes and validates a P2P `@handle`: lowercase ASCII `a-z`, `0-9`, `_`, length 3..=24,
/// starting with a letter or digit.
pub fn normalize_handle(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim().strip_prefix('@').unwrap_or(raw.trim());
    let lower = trimmed.to_ascii_lowercase();
    if lower.len() < 3 || lower.len() > 24 {
        return Err("handle must be 3 to 24 characters".to_owned());
    }
    let bytes = lower.as_bytes();
    if !bytes[0].is_ascii_lowercase() && !bytes[0].is_ascii_digit() {
        return Err("handle must start with a letter or digit".to_owned());
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
    {
        return Err("handle may contain only a-z, 0-9, and _".to_owned());
    }
    Ok(lower)
}

fn parse_seed_ed25519(seed_hex: &str) -> Result<(SecretKey, PublicKey, AccountId), String> {
    let raw = hex::decode(seed_hex.trim()).map_err(|e| format!("invalid seed hex: {e}"))?;
    let seed: [u8; 32] = raw
        .try_into()
        .map_err(|_| "seed must be exactly 32 bytes (64 hex chars)".to_owned())?;
    let sk = SecretKey::from_bytes(seed);
    let pk = sk
        .derive_public_key(KeyType::Ed25519)
        .map_err(|e| format!("ed25519 key derivation failed: {e}"))?;
    let acct = AccountId::from_public_key(pk.as_bytes());
    Ok((sk, pk, acct))
}

/// Builds the canonical message bytes for a `@handle -> rAddress` claim.
#[must_use]
pub fn handle_claim_message(handle: &str, address: &str, timestamp: u64) -> Vec<u8> {
    let ts_str = timestamp.to_string();
    let mut out = Vec::with_capacity(
        HANDLE_CLAIM_DOMAIN.len() + handle.len() + address.len() + ts_str.len() + 2,
    );
    out.extend_from_slice(HANDLE_CLAIM_DOMAIN);
    out.extend_from_slice(handle.as_bytes());
    out.push(0);
    out.extend_from_slice(address.as_bytes());
    out.push(0);
    out.extend_from_slice(ts_str.as_bytes());
    out
}

/// Derives `{ pub_key_hex, address }` from a 32-byte Ed25519 seed hex string.
pub fn wallet_from_seed(seed_hex: &str) -> Result<PayWalletIdentity, String> {
    let (_sk, pk, acct) = parse_seed_ed25519(seed_hex)?;
    Ok(PayWalletIdentity {
        pub_key_hex: hex::encode_upper(pk.as_bytes()),
        address: acct.to_base58(),
    })
}

/// Constructs a [`GeneratedPayWallet`] from caller-supplied 32 random bytes.
pub fn wallet_from_random_bytes(seed: [u8; 32]) -> Result<GeneratedPayWallet, String> {
    let seed_hex = hex::encode(seed);
    let id = wallet_from_seed(&seed_hex)?;
    Ok(GeneratedPayWallet {
        seed_hex,
        pub_key_hex: id.pub_key_hex,
        address: id.address,
    })
}

/// Signs a `@handle -> rAddress` claim using the wallet's Ed25519 key.
pub fn sign_handle_claim(
    seed_hex: &str,
    raw_handle: &str,
    timestamp: u64,
) -> Result<SignedHandleClaim, String> {
    if timestamp == 0 {
        return Err("timestamp must be > 0".to_owned());
    }
    let handle = normalize_handle(raw_handle)?;
    let (sk, pk, acct) = parse_seed_ed25519(seed_hex)?;
    let address = acct.to_base58();
    let msg = handle_claim_message(&handle, &address, timestamp);
    let sig = sk
        .sign(&pk, &msg)
        .map_err(|e| format!("ed25519 sign failed: {e}"))?;
    Ok(SignedHandleClaim {
        handle,
        address,
        pub_key_hex: hex::encode_upper(pk.as_bytes()),
        timestamp,
        sig_hex: hex::encode_upper(sig.as_bytes()),
    })
}

/// Cryptographically verifies a `@handle -> rAddress` claim:
/// 1. Validates handle format.
/// 2. Verifies `pub_key_hex` is a 33-byte `0xED` Ed25519 public key whose `AccountId` matches `address`.
/// 3. Verifies `sig_hex` is a valid Ed25519 signature over the domain-separated claim message.
pub fn verify_handle_claim(
    pub_key_hex: &str,
    address: &str,
    raw_handle: &str,
    timestamp: u64,
    sig_hex: &str,
) -> Result<bool, String> {
    if timestamp == 0 {
        return Ok(false);
    }
    let handle = match normalize_handle(raw_handle) {
        Ok(h) => h,
        Err(_) => return Ok(false),
    };
    let pk_raw =
        hex::decode(pub_key_hex.trim()).map_err(|e| format!("invalid pub_key hex: {e}"))?;
    let pk_arr: [u8; 33] = pk_raw
        .try_into()
        .map_err(|_| "pub_key must be 33 bytes".to_owned())?;
    let pk = PublicKey::from_bytes(pk_arr).map_err(|e| format!("invalid public key: {e}"))?;
    if pk.key_type() != KeyType::Ed25519 {
        return Ok(false);
    }
    let derived_addr = AccountId::from_public_key(pk.as_bytes()).to_base58();
    if derived_addr != address.trim() {
        return Ok(false);
    }
    let sig = hex::decode(sig_hex.trim()).map_err(|e| format!("invalid sig hex: {e}"))?;
    if sig.len() != 64 {
        return Ok(false);
    }
    let msg = handle_claim_message(&handle, &derived_addr, timestamp);
    Ok(pk.verify(&msg, &sig))
}

/// Hard-locked pure native XRP `Payment` builder and signer.
///
/// Refuses self-payments, zero/excessive amounts, fees above [`MAX_PAY_FEE_DROPS`],
/// zero sequences, and memos over [`MAX_PAY_MEMO_BYTES`].
pub fn build_and_sign_xrp_payment(
    seed_hex: &str,
    destination: &str,
    amount_drops_str: &str,
    sequence: u32,
    fee_drops_str: &str,
    last_ledger_seq: u32,
    memo_opt: Option<&str>,
) -> Result<SignedXrpPayment, String> {
    let (sk, pk, sender_acct) = parse_seed_ed25519(seed_hex)?;
    let dest_acct = AccountId::from_base58(destination.trim())
        .map_err(|e| format!("invalid destination XRPL address: {e}"))?;
    if dest_acct == sender_acct {
        return Err("self-payments are not allowed".to_owned());
    }
    let amount_drops: u64 = amount_drops_str
        .trim()
        .parse()
        .map_err(|_| "amount_drops must be a positive integer".to_owned())?;
    if amount_drops == 0 || amount_drops > MAX_XRP_DROPS {
        return Err("amount_drops out of valid XRP range".to_owned());
    }
    let fee_drops: u64 = fee_drops_str
        .trim()
        .parse()
        .map_err(|_| "fee_drops must be a positive integer".to_owned())?;
    if fee_drops == 0 || fee_drops > MAX_PAY_FEE_DROPS {
        return Err(format!(
            "fee_drops ({fee_drops}) exceeds hard safety cap ({MAX_PAY_FEE_DROPS} drops)"
        ));
    }
    if sequence == 0 {
        return Err("sequence must be >= 1".to_owned());
    }
    if last_ledger_seq == 0 {
        return Err("last_ledger_seq must be >= 1".to_owned());
    }

    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
        .map_err(|e| e.to_string())?;
    tx.set_u32(sf::FLAGS, 0).map_err(|e| e.to_string())?;
    tx.set_account(sf::ACCOUNT, sender_acct)
        .map_err(|e| e.to_string())?;
    tx.set_account(sf::DESTINATION, dest_acct)
        .map_err(|e| e.to_string())?;
    tx.set_amount(
        sf::AMOUNT,
        STAmount::xrp(amount_drops).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    tx.set_amount(
        sf::FEE,
        STAmount::xrp(fee_drops).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    tx.set_u32(sf::SEQUENCE, sequence)
        .map_err(|e| e.to_string())?;
    tx.set_u32(sf::LAST_LEDGER_SEQUENCE, last_ledger_seq)
        .map_err(|e| e.to_string())?;

    if let Some(raw_memo) = memo_opt {
        let trimmed = raw_memo.trim();
        if !trimmed.is_empty() {
            if trimmed.len() > MAX_PAY_MEMO_BYTES {
                return Err(format!("memo exceeds {MAX_PAY_MEMO_BYTES} bytes"));
            }
            let mut inner = STObject::new();
            inner
                .set_vl(sf::MEMO_TYPE, b"text/plain".to_vec())
                .map_err(|e| e.to_string())?;
            inner
                .set_vl(sf::MEMO_DATA, trimmed.as_bytes().to_vec())
                .map_err(|e| e.to_string())?;
            tx.insert(sf::MEMOS, STValue::Array(STArray(vec![(sf::MEMO, inner)])))
                .map_err(|e| e.to_string())?;
        }
    }

    sign_transaction(&mut tx, &pk, &sk).map_err(|e| format!("sign_transaction failed: {e}"))?;
    let blob = serialize(&tx).map_err(|e| format!("serialize tx failed: {e}"))?;
    let hash = transaction_id(&tx).map_err(|e| format!("transaction_id failed: {e}"))?;

    Ok(SignedXrpPayment {
        tx_blob: hex::encode_upper(blob),
        tx_hash: hex::encode_upper(hash.0),
        account: sender_acct.to_base58(),
        destination: dest_acct.to_base58(),
        amount_drops: amount_drops.to_string(),
        fee_drops: fee_drops.to_string(),
        sequence,
        last_ledger_seq,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_codec::{deserialize, verify_transaction_signature};

    #[test]
    fn handle_claim_sign_verify_and_tamper_rejection() {
        let w = wallet_from_random_bytes([0x11; 32]).unwrap();
        let claim = sign_handle_claim(&w.seed_hex, "@Luke_01", 1_700_000_000).unwrap();
        assert_eq!(claim.handle, "luke_01");
        assert!(verify_handle_claim(
            &claim.pub_key_hex,
            &claim.address,
            &claim.handle,
            claim.timestamp,
            &claim.sig_hex
        )
        .unwrap());

        // Tampered handle fails verification.
        assert!(!verify_handle_claim(
            &claim.pub_key_hex,
            &claim.address,
            "alice",
            claim.timestamp,
            &claim.sig_hex
        )
        .unwrap());

        // Mismatched address fails verification.
        let other = wallet_from_random_bytes([0x22; 32]).unwrap();
        assert!(!verify_handle_claim(
            &claim.pub_key_hex,
            &other.address,
            &claim.handle,
            claim.timestamp,
            &claim.sig_hex
        )
        .unwrap());
    }

    #[test]
    fn locked_xrp_payment_roundtrips_verifies_and_enforces_guards() {
        let alice = wallet_from_random_bytes([0x33; 32]).unwrap();
        let bob = wallet_from_random_bytes([0x44; 32]).unwrap();

        // Rejects self-payment.
        assert!(build_and_sign_xrp_payment(
            &alice.seed_hex,
            &alice.address,
            "1000000",
            1,
            "12",
            100_000_020,
            None,
        )
        .is_err());

        // Rejects fee above hard cap.
        assert!(build_and_sign_xrp_payment(
            &alice.seed_hex,
            &bob.address,
            "1000000",
            1,
            "2000001",
            100_000_020,
            None,
        )
        .is_err());

        // Valid pure-XRP payment with memo round-trips and verifies canonically.
        let signed = build_and_sign_xrp_payment(
            &alice.seed_hex,
            &bob.address,
            "5000000",
            7,
            "15",
            100_000_050,
            Some("coffee"),
        )
        .unwrap();
        let bytes = hex::decode(&signed.tx_blob).unwrap();
        let decoded = deserialize(&bytes).unwrap();
        assert_eq!(
            decoded.get_u16(&sf::TRANSACTION_TYPE),
            Some(TransactionType::Payment.as_u16())
        );
        assert_eq!(decoded.get_u32(&sf::FLAGS), Some(0));
        assert_eq!(decoded.get_u32(&sf::SEQUENCE), Some(7));
        assert!(verify_transaction_signature(&decoded).unwrap());
    }
}
