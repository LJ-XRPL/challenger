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

/// Canonical 4-byte domain separation prefix for `Batch` inner-transaction signing (`BCH\0`).
pub const BATCH_HASH_PREFIX: [u8; 4] = [0x42, 0x43, 0x48, 0x00];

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

/// Signs `tx` in place with a post-quantum `ML-DSA-44` keypair (`--features pq`).
#[cfg(feature = "pq")]
pub fn sign_transaction_pq(
    tx: &mut STObject,
    kp: &xrpl_crypto::pq::PqKeyPair,
) -> Result<(), CodecError> {
    tx.set_vl(sf::SIGNING_PUB_KEY, kp.public.as_bytes().to_vec())?;
    let payload = serialize_for_signing(tx)?;
    let sig = kp.secret.sign_prefixed(HashPrefix::TxSign, &[&payload])?;
    tx.set_vl(sf::TXN_SIGNATURE, sig.into_bytes())?;
    Ok(())
}

/// Verifies `tx`'s single signature supporting both classical and `ML-DSA-44` (`0xD1`) keys (`--features pq`).
#[cfg(feature = "pq")]
pub fn verify_transaction_signature_pq(tx: &STObject) -> Result<bool, CodecError> {
    let pk_bytes = tx
        .get_vl(&sf::SIGNING_PUB_KEY)
        .ok_or(CodecError::MissingField("SigningPubKey"))?;
    let sig_bytes = tx
        .get_vl(&sf::TXN_SIGNATURE)
        .ok_or(CodecError::MissingField("TxnSignature"))?;
    let pk = xrpl_crypto::pq::AnyPublicKey::from_slice(pk_bytes)?;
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

/// Builds the canonical `Batch` signing message matching `rippled`'s `serializeBatch` (`Batch.h:13-28`):
/// `BCH\0 || outer_account[20] || outer_seq_value_be_u32 || flags_be_u32 || (tx_ids.len() as u32)_be || tx_id_0[32]...`.
#[must_use]
pub fn batch_signing_bytes(
    outer_account: &AccountId,
    outer_seq_value: u32,
    flags: u32,
    tx_ids: &[Hash256],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + 20 + 4 + 4 + 4 + tx_ids.len() * 32);
    out.extend_from_slice(&BATCH_HASH_PREFIX);
    out.extend_from_slice(outer_account.as_bytes());
    out.extend_from_slice(&outer_seq_value.to_be_bytes());
    out.extend_from_slice(&flags.to_be_bytes());
    out.extend_from_slice(&(tx_ids.len() as u32).to_be_bytes());
    for tx_id in tx_ids {
        out.extend_from_slice(tx_id.as_bytes());
    }
    out
}

/// Verifies a single-signed `BatchSigner` signature (`STTx.cpp:470-477`):
/// appends `signer_account[20]` (`finishMultiSigningData`) to `batch_msg` and verifies
/// (`Ed25519` over raw bytes, `secp256k1` over `sha512_half(msg)` with low-S canonicality).
pub fn verify_batch_single_sign(
    batch_msg: &[u8],
    signer_account: &AccountId,
    pubkey: &[u8],
    sig: &[u8],
) -> Result<(), CodecError> {
    let pk = PublicKey::from_slice(pubkey)?;
    let mut msg = Vec::with_capacity(batch_msg.len() + 20);
    msg.extend_from_slice(batch_msg);
    msg.extend_from_slice(signer_account.as_bytes());
    if pk.verify(&msg, sig) {
        Ok(())
    } else {
        Err(CodecError::Crypto(
            xrpl_crypto::CryptoError::InvalidSignature,
        ))
    }
}

/// Verifies a multi-signed `BatchSigner` member signature (`STTx.cpp:556-572`):
/// appends `batch_signer_account[20] || signer_account[20]` to `batch_msg` and verifies
/// (`Ed25519` over raw bytes, `secp256k1` over `sha512_half(msg)` with low-S canonicality).
pub fn verify_batch_multisign(
    batch_msg: &[u8],
    batch_signer_account: &AccountId,
    signer_account: &AccountId,
    pubkey: &[u8],
    sig: &[u8],
) -> Result<(), CodecError> {
    let pk = PublicKey::from_slice(pubkey)?;
    let mut msg = Vec::with_capacity(batch_msg.len() + 40);
    msg.extend_from_slice(batch_msg);
    msg.extend_from_slice(batch_signer_account.as_bytes());
    msg.extend_from_slice(signer_account.as_bytes());
    if pk.verify(&msg, sig) {
        Ok(())
    } else {
        Err(CodecError::Crypto(
            xrpl_crypto::CryptoError::InvalidSignature,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_crypto::{KeyType, Seed};

    #[test]
    fn batch_signing_bytes_layout() {
        let acct = AccountId([0x11; 20]);
        let tx1 = Hash256([0xAA; 32]);
        let tx2 = Hash256([0xBB; 32]);
        let msg = batch_signing_bytes(&acct, 42, 0x0001_0000, &[tx1, tx2]);
        assert_eq!(msg.len(), 4 + 20 + 4 + 4 + 4 + 64);
        assert_eq!(&msg[0..4], b"BCH\0");
        assert_eq!(&msg[4..24], &[0x11; 20]);
        assert_eq!(&msg[24..28], &42u32.to_be_bytes());
        assert_eq!(&msg[28..32], &0x0001_0000u32.to_be_bytes());
        assert_eq!(&msg[32..36], &2u32.to_be_bytes());
        assert_eq!(&msg[36..68], &[0xAA; 32]);
        assert_eq!(&msg[68..100], &[0xBB; 32]);
    }

    #[test]
    fn verify_batch_single_and_multi_sign_secp256k1_and_ed25519() {
        let outer = AccountId([0x01; 20]);
        let batch_msg = batch_signing_bytes(&outer, 7, 0x0001_0000, &[Hash256([0x22; 32])]);

        for kt in [KeyType::Secp256k1, KeyType::Ed25519] {
            let seed = Seed::from_bytes([9u8; 16]);
            let (apk, ask) = seed.derive_account_keypair(kt).unwrap();
            let signer_acct = apk.account_id();

            let mut single_payload = batch_msg.clone();
            single_payload.extend_from_slice(signer_acct.as_bytes());
            let sig = ask.as_secret_key().sign(&apk.0, &single_payload).unwrap();

            assert!(verify_batch_single_sign(
                &batch_msg,
                &signer_acct,
                apk.0.as_bytes(),
                sig.as_bytes()
            )
            .is_ok());

            // Wrong signer account fails.
            let wrong_acct = AccountId([0x99; 20]);
            assert!(verify_batch_single_sign(
                &batch_msg,
                &wrong_acct,
                apk.0.as_bytes(),
                sig.as_bytes()
            )
            .is_err());

            // Multisign appends batch_signer_account || signer_account.
            let batch_signer_acct = AccountId([0x55; 20]);
            let mut multi_payload = batch_msg.clone();
            multi_payload.extend_from_slice(batch_signer_acct.as_bytes());
            multi_payload.extend_from_slice(signer_acct.as_bytes());
            let msig = ask.as_secret_key().sign(&apk.0, &multi_payload).unwrap();

            assert!(verify_batch_multisign(
                &batch_msg,
                &batch_signer_acct,
                &signer_acct,
                apk.0.as_bytes(),
                msig.as_bytes()
            )
            .is_ok());

            assert!(verify_batch_multisign(
                &batch_msg,
                &wrong_acct,
                &signer_acct,
                apk.0.as_bytes(),
                msig.as_bytes()
            )
            .is_err());
        }
    }
}
