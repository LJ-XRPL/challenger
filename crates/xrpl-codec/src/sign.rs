//! XRPL signing serialization, digest computation, and cryptographic sign/verify helpers.
//!
//! Delegates all hashing and Ed25519/secp256k1 signing/verification to `xrpl-crypto`.

use xrpl_crypto::{
    sha512_half, sha512_half_prefixed, AccountId, Hash256, HashPrefix, PublicKey, SecretKey,
    Signature,
};

use crate::error::CodecError;
use crate::field::sf;
use crate::ser::{serialize, serialize_for_signing};
use crate::value::STObject;

/// Validation flag: full validation (`kVfFullValidation = 0x0000_0001`).
pub const VF_FULL_VALIDATION: u32 = 0x0000_0001;

/// Validation flag: signature is fully canonical low-S (`kVfFullyCanonicalSig = 0x8000_0000`).
pub const VF_FULLY_CANONICAL_SIG: u32 = 0x8000_0000;

/// Computes the canonical XRPL transaction ID: `sha512_half(TXN\0 || serialize(tx))`.
pub fn transaction_id(tx: &STObject) -> Result<Hash256, CodecError> {
    let serialized = serialize(tx)?;
    Ok(Hash256(sha512_half_prefixed(
        HashPrefix::TransactionId,
        &[&serialized],
    )))
}

/// Builds `prefix || serialize_for_signing(obj)` (omitting non-signing fields).
pub fn signing_bytes(obj: &STObject, prefix: HashPrefix) -> Result<Vec<u8>, CodecError> {
    let body = serialize_for_signing(obj)?;
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&prefix.as_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Computes `sha512_half(prefix || serialize_for_signing(obj))`.
pub fn signing_digest(obj: &STObject, prefix: HashPrefix) -> Result<Hash256, CodecError> {
    let body = serialize_for_signing(obj)?;
    Ok(Hash256(sha512_half_prefixed(prefix, &[&body])))
}

/// Builds multi-signing payload `SMT\0 || serialize_for_signing(tx) || signing_account_20B`.
pub fn multisign_bytes(tx: &STObject, signing_account: &AccountId) -> Result<Vec<u8>, CodecError> {
    let body = serialize_for_signing(tx)?;
    let mut out = Vec::with_capacity(4 + body.len() + 20);
    out.extend_from_slice(&HashPrefix::TxMultiSign.as_bytes());
    out.extend_from_slice(&body);
    out.extend_from_slice(signing_account.as_bytes());
    Ok(out)
}

/// Computes multi-signing digest `sha512_half(SMT\0 || serialize_for_signing(tx) || signing_account_20B)`.
pub fn multisign_digest(tx: &STObject, signing_account: &AccountId) -> Result<Hash256, CodecError> {
    let body = serialize_for_signing(tx)?;
    Ok(Hash256(sha512_half_prefixed(
        HashPrefix::TxMultiSign,
        &[&body, signing_account.as_bytes()],
    )))
}

/// Signs `tx` in place with `(pk, sk)`: sets `SigningPubKey`, computes `serialize_for_signing`,
/// signs with `HashPrefix::TxSign` (`STX\0`), and sets `TxnSignature`.
pub fn sign_transaction(
    tx: &mut STObject,
    pk: &PublicKey,
    sk: &SecretKey,
) -> Result<(), CodecError> {
    tx.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())?;
    let payload = serialize_for_signing(tx)?;
    let sig: Signature = sk.sign_prefixed(pk.key_type(), HashPrefix::TxSign, &[&payload])?;
    tx.set_vl(sf::TXN_SIGNATURE, sig.into_bytes())?;
    Ok(())
}

/// Verifies `tx`'s single signature (`SigningPubKey` + `TxnSignature`) against `HashPrefix::TxSign` (`STX\0`).
pub fn verify_transaction_signature(tx: &STObject) -> Result<bool, CodecError> {
    let pk_bytes = tx
        .get_vl(&sf::SIGNING_PUB_KEY)
        .ok_or(CodecError::MissingField("SigningPubKey"))?;
    let sig_bytes = tx
        .get_vl(&sf::TXN_SIGNATURE)
        .ok_or(CodecError::MissingField("TxnSignature"))?;
    let pk = PublicKey::from_slice(pk_bytes)?;
    let payload = serialize_for_signing(tx)?;
    Ok(pk.verify_prefixed(HashPrefix::TxSign, &[&payload], sig_bytes))
}

/// Signs `tx` for multi-signing under `signing_account`, returning the raw signature bytes.
///
/// Caller must ensure `tx` has `SigningPubKey = []` (empty) before calling if standard
/// XRPL multi-signing rules apply.
pub fn multisign_transaction(
    tx: &STObject,
    signing_account: &AccountId,
    pk: &PublicKey,
    sk: &SecretKey,
) -> Result<Signature, CodecError> {
    let payload = serialize_for_signing(tx)?;
    let sig = sk.sign_prefixed(
        pk.key_type(),
        HashPrefix::TxMultiSign,
        &[&payload, signing_account.as_bytes()],
    )?;
    Ok(sig)
}

/// Verifies a multi-signer's signature over `SMT\0 || serialize_for_signing(tx) || signing_account_20B`.
pub fn verify_multisigner(
    tx: &STObject,
    signing_account: &AccountId,
    pk: &PublicKey,
    sig: &[u8],
) -> Result<bool, CodecError> {
    let payload = serialize_for_signing(tx)?;
    Ok(pk.verify_prefixed(
        HashPrefix::TxMultiSign,
        &[&payload, signing_account.as_bytes()],
        sig,
    ))
}

/// Builds the 76-byte canonical consensus proposal signing preimage:
/// `PRP\0 || propose_seq_be || close_time_be || prev_ledger_32B || position_hash_32B`.
#[must_use]
pub fn proposal_signing_bytes(
    propose_seq: u32,
    close_time: u32,
    prev_ledger: &Hash256,
    position_hash: &Hash256,
) -> [u8; 76] {
    let mut out = [0u8; 76];
    out[0..4].copy_from_slice(&HashPrefix::Proposal.as_bytes());
    out[4..8].copy_from_slice(&propose_seq.to_be_bytes());
    out[8..12].copy_from_slice(&close_time.to_be_bytes());
    out[12..44].copy_from_slice(prev_ledger.as_bytes());
    out[44..76].copy_from_slice(position_hash.as_bytes());
    out
}

/// Computes the consensus proposal signing digest `sha512_half(proposal_signing_bytes(...))`.
#[must_use]
pub fn proposal_signing_digest(
    propose_seq: u32,
    close_time: u32,
    prev_ledger: &Hash256,
    position_hash: &Hash256,
) -> Hash256 {
    let bytes = proposal_signing_bytes(propose_seq, close_time, prev_ledger, position_hash);
    Hash256(sha512_half(&bytes))
}

/// Signs an `STValidation` `STObject` in place using `HashPrefix::Validation` (`VAL\0`).
///
/// Sets `VF_FULLY_CANONICAL_SIG` in `Flags` for secp256k1 keys, sets `SigningPubKey`,
/// signs the signing fields, and sets `Signature`.
pub fn sign_validation(
    val: &mut STObject,
    pk: &PublicKey,
    sk: &SecretKey,
) -> Result<(), CodecError> {
    if pk.key_type() == xrpl_crypto::KeyType::Secp256k1 {
        val.set_flag(VF_FULLY_CANONICAL_SIG);
    }
    val.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())?;
    let payload = serialize_for_signing(val)?;
    let sig = sk.sign_prefixed(pk.key_type(), HashPrefix::Validation, &[&payload])?;
    val.set_vl(sf::SIGNATURE, sig.into_bytes())?;
    Ok(())
}

/// Verifies an `STValidation` `STObject`'s `Signature` against `SigningPubKey` using `HashPrefix::Validation` (`VAL\0`).
pub fn verify_validation_signature(val: &STObject) -> Result<bool, CodecError> {
    let pk_bytes = val
        .get_vl(&sf::SIGNING_PUB_KEY)
        .ok_or(CodecError::MissingField("SigningPubKey"))?;
    let sig_bytes = val
        .get_vl(&sf::SIGNATURE)
        .ok_or(CodecError::MissingField("Signature"))?;
    let pk = PublicKey::from_slice(pk_bytes)?;
    let payload = serialize_for_signing(val)?;
    Ok(pk.verify_prefixed(HashPrefix::Validation, &[&payload], sig_bytes))
}
