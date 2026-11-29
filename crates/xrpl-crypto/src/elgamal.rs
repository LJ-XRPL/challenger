//! EC-ElGamal ciphertext operations for confidential MPT balances (XLS-0096).
//!
//! Matches the deterministic, proof-free primitives that rippled's
//! `src/libxrpl/protocol/ConfidentialTransfer.cpp` takes from mpt-crypto 1.0.2
//! (`src/elgamal.c`): `homomorphicAdd` (`secp256k1_elgamal_add`) and
//! `encryptCanonicalZeroAmount` (`generate_canonical_encrypted_zero`).
//!
//! A ciphertext is `C1 || C2`, two 33-byte compressed secp256k1 points.

use k256::elliptic_curve::bigint::U256;
use k256::elliptic_curve::group::Group;
use k256::elliptic_curve::ops::Reduce;
use k256::elliptic_curve::point::DecompressPoint;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::elliptic_curve::subtle::Choice;
use k256::elliptic_curve::PrimeField;
use k256::{AffinePoint, FieldBytes, ProjectivePoint, Scalar};
use sha2::{Digest, Sha256};

mod range_proof;
mod send_proof;
pub use send_proof::{send_context_hash, verify_send_proof, SEND_PROOF_LEN};

/// `rerandomizeCiphertext`: add the zero ciphertext under `key` with the
/// verified Send challenge as randomness. Infinity is invalid before the
/// result is added to the destination balance.
#[must_use]
pub fn rerandomize_ciphertext(
    ciphertext: &[u8],
    key: &[u8],
    challenge: &[u8],
) -> Option<[u8; CIPHERTEXT_LEN]> {
    let q = parse_point(key)?;
    let r = nonzero_scalar(challenge)?;
    let (c1, c2) = parse_pair(ciphertext)?;
    serialize_pair(&(c1 + G * r), &(c2 + q * r))
}

const G: ProjectivePoint = ProjectivePoint::GENERATOR;

/// Length of one compressed point: an ElGamal public key or one ciphertext component
/// (`kEcPubKeyLength`, `kEcCiphertextComponentLength`).
pub const EC_POINT_LEN: usize = 33;
/// Length of a full ElGamal ciphertext `C1 || C2` (`kEcGamalEncryptedTotalLength`).
pub const CIPHERTEXT_LEN: usize = 2 * EC_POINT_LEN;

/// Domain tag hashed into the canonical zero's blinding factor (`elgamal.c`).
const ENC_ZERO_DOMAIN: &[u8; 7] = b"EncZero";

/// Parses a 33-byte compressed point the way `secp256k1_ec_pubkey_parse` does:
/// prefix `0x02`/`0x03`, `x < p`, and `x` on the curve.
///
/// The explicit prefix check matters: k256's SEC1 decoder also accepts the
/// 33-byte "compact" tag `0x05`, which libsecp256k1 rejects.
fn parse_point(bytes: &[u8]) -> Option<ProjectivePoint> {
    if bytes.len() != EC_POINT_LEN || !matches!(bytes[0], 0x02 | 0x03) {
        return None;
    }
    let mut x = FieldBytes::default();
    x.copy_from_slice(&bytes[1..]);
    let point: Option<AffinePoint> = AffinePoint::decompress(&x, Choice::from(bytes[0] & 1)).into();
    point.map(ProjectivePoint::from)
}

/// Serializes a non-identity point compressed (`secp256k1_ec_pubkey_serialize`).
fn serialize_point(point: &ProjectivePoint, out: &mut [u8]) -> Option<()> {
    if bool::from(point.is_identity()) {
        return None;
    }
    let enc = point.to_affine().to_encoded_point(true);
    let bytes = enc.as_bytes();
    if bytes.len() != EC_POINT_LEN {
        return None;
    }
    out.copy_from_slice(bytes);
    Some(())
}

fn serialize_pair(c1: &ProjectivePoint, c2: &ProjectivePoint) -> Option<[u8; CIPHERTEXT_LEN]> {
    let mut out = [0u8; CIPHERTEXT_LEN];
    serialize_point(c1, &mut out[..EC_POINT_LEN])?;
    serialize_point(c2, &mut out[EC_POINT_LEN..])?;
    Some(out)
}

fn parse_pair(ciphertext: &[u8]) -> Option<(ProjectivePoint, ProjectivePoint)> {
    if ciphertext.len() != CIPHERTEXT_LEN {
        return None;
    }
    Some((
        parse_point(&ciphertext[..EC_POINT_LEN])?,
        parse_point(&ciphertext[EC_POINT_LEN..])?,
    ))
}

/// Returns `true` if `bytes` is a 33-byte compressed point on secp256k1
/// (`isValidCompressedECPoint`).
#[must_use]
pub fn is_valid_compressed_point(bytes: &[u8]) -> bool {
    parse_point(bytes).is_some()
}

/// Returns `true` if `ciphertext` is 66 bytes of two valid compressed points
/// (`isValidCiphertext`).
#[must_use]
pub fn is_valid_ciphertext(ciphertext: &[u8]) -> bool {
    parse_pair(ciphertext).is_some()
}

/// Homomorphic sum of two ciphertexts under the same key (`homomorphicAdd`).
///
/// Returns `None` if either input is malformed, or if either component sum is the
/// point at infinity (`secp256k1_ec_pubkey_combine` fails on that).
#[must_use]
pub fn homomorphic_add(a: &[u8], b: &[u8]) -> Option<[u8; CIPHERTEXT_LEN]> {
    let (a1, a2) = parse_pair(a)?;
    let (b1, b2) = parse_pair(b)?;
    serialize_pair(&(a1 + b1), &(a2 + b2))
}

/// An ElGamal public key and the corresponding ciphertext from a transaction.
pub type ConfidentialRecipient<'a> = (&'a [u8], &'a [u8]);

/// `mpt_verify_revealed_amount`: check every recipient's encryption of `amount`
/// against the same revealed blinding scalar (including the auditor if present).
#[must_use]
pub fn verify_revealed_amount(
    amount: u64,
    blinding: &[u8; 32],
    holder: ConfidentialRecipient<'_>,
    issuer: ConfidentialRecipient<'_>,
    auditor: Option<ConfidentialRecipient<'_>>,
) -> bool {
    let Some(r) = nonzero_scalar(blinding) else {
        return false;
    };
    let expected_c1 = ProjectivePoint::GENERATOR * r;
    let message = ProjectivePoint::GENERATOR * Scalar::from(amount);
    let verify = |(key, ciphertext): ConfidentialRecipient<'_>| {
        let (Some(q), Some((c1, c2))) = (parse_point(key), parse_pair(ciphertext)) else {
            return false;
        };
        c1 == expected_c1 && c2 == q * r + message
    };
    verify(holder) & verify(issuer) & auditor.is_none_or(verify)
}

fn nonzero_scalar(bytes: &[u8]) -> Option<Scalar> {
    let bytes = <[u8; 32]>::try_from(bytes).ok()?;
    Option::<Scalar>::from(Scalar::from_repr(bytes.into())).filter(|s| !bool::from(s.is_zero()))
}

fn reduce_challenge(hash: Sha256) -> Scalar {
    <Scalar as Reduce<U256>>::reduce_bytes(&hash.finalize())
}

fn context_hash(
    tx_type: u16,
    account: &[u8; 20],
    issuance: &[u8; 24],
    sequence: u32,
    target: &[u8; 20],
    version: u32,
) -> [u8; 32] {
    crate::hash::sha512_half_chunks(&[
        &tx_type.to_be_bytes(),
        account,
        issuance,
        &sequence.to_be_bytes(),
        target,
        &version.to_be_bytes(),
    ])
}

/// Wire length of the compact Schnorr key registration proof (`e || s`).
pub const SCHNORR_PROOF_LEN: usize = 64;

/// Context used by `mpt_get_convert_context_hash`, including the holder a second
/// time in the destination slot and zero in the version slot.
#[must_use]
pub fn convert_context_hash(account: &[u8; 20], issuance: &[u8; 24], sequence: u32) -> [u8; 32] {
    context_hash(85, account, issuance, sequence, account, 0)
}

/// The ConvertBack context binds the current spending balance version.
#[must_use]
pub fn convert_back_context_hash(
    account: &[u8; 20],
    issuance: &[u8; 24],
    sequence: u32,
    version: u32,
) -> [u8; 32] {
    context_hash(87, account, issuance, sequence, account, version)
}

/// The Clawback context binds the issuer, target holder and sequence proxy.
#[must_use]
pub fn clawback_context_hash(
    issuer: &[u8; 20],
    issuance: &[u8; 24],
    sequence: u32,
    holder: &[u8; 20],
) -> [u8; 32] {
    context_hash(89, issuer, issuance, sequence, holder, 0)
}

/// Wire length of the compact clawback proof (`e || z_sk`).
pub const CLAWBACK_PROOF_LEN: usize = 64;

/// `secp256k1_compact_clawback_verify`: verify the issuer's decryption of the
/// holder's mirror to the exact revealed balance.
#[must_use]
pub fn verify_clawback_proof(
    amount: u64,
    proof: &[u8],
    issuer_key: &[u8],
    ciphertext: &[u8],
    context: &[u8; 32],
) -> bool {
    fn inner(amount: u64, proof: &[u8], key: &[u8], ct: &[u8], context: &[u8; 32]) -> Option<bool> {
        let proof = <&[u8; CLAWBACK_PROOF_LEN]>::try_from(proof).ok()?;
        let (e_bytes, z_bytes) = proof.split_at(32);
        let e = nonzero_scalar(e_bytes)?;
        let z = nonzero_scalar(z_bytes)?;
        let q = parse_point(key)?;
        let (c1, c2) = parse_pair(ct)?;
        let message = G * Scalar::from(amount);
        let target = range_proof::nonidentity(c2 - message)?;
        let t1 = G * z - q * e;
        let t2 = c1 * z - target * e;
        let mut hash = Sha256::new()
            .chain_update(b"CMPT_CLAWBACK_SIGMA")
            .chain_update(key)
            .chain_update(ct);
        if amount == 0 {
            hash.update([0; EC_POINT_LEN]);
        } else {
            range_proof::hash_point(&mut hash, message)?;
        }
        range_proof::hash_point(&mut hash, t1)?;
        range_proof::hash_point(&mut hash, t2)?;
        Some(reduce_challenge(hash.chain_update(context)) == e)
    }
    inner(amount, proof, issuer_key, ciphertext, context).unwrap_or(false)
}

const CONVERT_BACK_SIGMA_LEN: usize = 128;
/// Wire length of the compact linkage proof plus a single-value Bulletproof.
pub const CONVERT_BACK_PROOF_LEN: usize =
    CONVERT_BACK_SIGMA_LEN + range_proof::SINGLE_RANGE_PROOF_LEN;

/// `mpt_verify_convert_back_proof`: link the commitment to the holder's encrypted
/// spending balance and range-check the remaining commitment after withdrawal.
#[must_use]
pub fn verify_convert_back_proof(
    proof: &[u8],
    key: &[u8],
    spending: &[u8],
    commitment: &[u8],
    amount: u64,
    context: &[u8; 32],
) -> bool {
    if proof.len() != CONVERT_BACK_PROOF_LEN {
        return false;
    }
    let (Some(q), Some((b1, b2)), Some(balance)) = (
        parse_point(key),
        parse_pair(spending),
        parse_point(commitment),
    ) else {
        return false;
    };
    let (sigma, range) = proof.split_at(CONVERT_BACK_SIGMA_LEN);
    let valid_sigma =
        verify_convert_back_sigma(sigma, q, b1, b2, balance, context).unwrap_or(false);
    let remaining = balance - G * Scalar::from(amount);
    let valid_range = range_proof::verify(range, &[remaining], context);
    valid_sigma & valid_range
}

fn verify_convert_back_sigma(
    proof: &[u8],
    q: ProjectivePoint,
    b1: ProjectivePoint,
    b2: ProjectivePoint,
    balance: ProjectivePoint,
    context: &[u8; 32],
) -> Option<bool> {
    let mut scalars = proof.as_chunks::<32>().0.iter().map(|s| nonzero_scalar(s));
    let e = scalars.next()??;
    let z_b = scalars.next()??;
    let z_rho = scalars.next()??;
    let z_sk = scalars.next()??;
    let h = range_proof::pedersen_h()?;
    let t_sk1 = G * z_sk - q * e;
    let t_sk2 = G * z_b + b1 * z_sk - b2 * e;
    let t_b = G * z_b + h * z_rho - balance * e;
    let mut hash = Sha256::new().chain_update(b"CMPT_CONVERTBACK_SIGMA");
    for point in [q, b1, b2, balance, t_sk1, t_sk2, t_b] {
        range_proof::hash_point(&mut hash, point)?;
    }
    Some(reduce_challenge(hash.chain_update(context)) == e)
}

/// Homomorphic difference (`homomorphicSubtract`).
#[must_use]
pub fn homomorphic_subtract(a: &[u8], b: &[u8]) -> Option<[u8; CIPHERTEXT_LEN]> {
    let (a1, a2) = parse_pair(a)?;
    let (b1, b2) = parse_pair(b)?;
    serialize_pair(&(a1 - b1), &(a2 - b2))
}

/// Key registration proof (`secp256k1_mpt_pok_sk_verify` in mpt-crypto 1.0.2).
/// This is the compact MPT Schnorr proof of knowledge, not a BIP340 signature.
#[must_use]
pub fn verify_schnorr_proof(public_key: &[u8], proof: &[u8], context: &[u8; 32]) -> bool {
    let Some(q) = parse_point(public_key) else {
        return false;
    };
    let Ok(proof) = <&[u8; SCHNORR_PROOF_LEN]>::try_from(proof) else {
        return false;
    };
    let (e_bytes, s_bytes) = proof.split_at(32);
    let (Some(e), Some(s)) = (nonzero_scalar(e_bytes), nonzero_scalar(s_bytes)) else {
        return false;
    };
    let t = ProjectivePoint::GENERATOR * s - q * e;
    let mut t_bytes = [0; EC_POINT_LEN];
    if serialize_point(&t, &mut t_bytes).is_none() {
        return false;
    }
    let digest = Sha256::new()
        .chain_update(b"CMPT_POK_SK_REGISTER")
        .chain_update(public_key)
        .chain_update(t_bytes)
        .chain_update(context)
        .finalize();
    <Scalar as Reduce<U256>>::reduce_bytes(&digest) == e
}

/// Deterministic blinding factor of the canonical zero: `SHA256("EncZero" ||
/// account || mpt_issuance_id)`, re-hashed (32 bytes) until it is a valid
/// non-zero scalar below the group order.
fn canonical_zero_scalar(account: &[u8; 20], mpt_issuance_id: &[u8; 24]) -> Scalar {
    let mut digest: [u8; 32] = Sha256::new()
        .chain_update(ENC_ZERO_DOMAIN)
        .chain_update(account)
        .chain_update(mpt_issuance_id)
        .finalize()
        .into();
    loop {
        let scalar: Option<Scalar> = Scalar::from_repr(digest.into()).into();
        if let Some(s) = scalar.filter(|s| !bool::from(s.is_zero())) {
            return s;
        }
        digest = Sha256::digest(digest).into();
    }
}

/// Canonical encryption of zero for one holder's MPToken (`encryptCanonicalZeroAmount`):
/// `(r*G, r*Q)` with `r` from [`canonical_zero_scalar`] and `Q` the holder's key.
///
/// Returns `None` if `pubkey` is not a valid 33-byte compressed point.
#[must_use]
pub fn encrypt_canonical_zero(
    pubkey: &[u8],
    account: &[u8; 20],
    mpt_issuance_id: &[u8; 24],
) -> Option<[u8; CIPHERTEXT_LEN]> {
    let q = parse_point(pubkey)?;
    let r = canonical_zero_scalar(account, mpt_issuance_id);
    serialize_pair(&(ProjectivePoint::GENERATOR * r), &(q * r))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Generated with XRPLF mpt-crypto 1.0.2 (native release), not this verifier.
    const HOLDER: &str = "034F355BDCB7CC0AF728EF3CCEB9615D90684BB5B2CA5F859AB0F0B704075871AA";
    const ISSUER: &str = "0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798";
    const HOLDER_25: &str = "023C72ADDB4FDF09AF94F0C94D7FE92A386A7E70CF8A1D85916386BB2535C7B1B1\
                             021937DF6722C6601E626E645BF9676600FAA41EF282D2FD8C4D34C5EE339716C9";
    const ISSUER_25: &str = "023C72ADDB4FDF09AF94F0C94D7FE92A386A7E70CF8A1D85916386BB2535C7B1B1\
                             036F1BC73EB4940A6A6340CD19DBF43FE4FD06853F03DAFBCDF479D2009AB740BC";

    #[test]
    fn convert_schnorr_matches_reference_and_binds_context() {
        let holder = hex::decode("37F54033B764CC193BE7779B733472DB948BC3C1")
            .unwrap()
            .try_into()
            .unwrap();
        let issuance = hex::decode("00000001DF8C200AA60B4A5831E5BDF9612BED7C75A861D1")
            .unwrap()
            .try_into()
            .unwrap();
        let key = hex::decode(HOLDER).unwrap();
        let mut proof = hex::decode("1ED42710C298E5FEFD58FD4E3E1D44F41237A066222C12DE18952476B7B6F4AE6\
                                     719E9DFBF9A0ACE17899938FF3857C17393640C380BCD3B5D111C21B799D890").unwrap();
        let context = convert_context_hash(&holder, &issuance, 1);
        assert_eq!(
            hex::encode_upper(context),
            "8E9BE20EFDBA62EB1C471DD8F0043679B42947FEAD56E1A66E7097F462CDA836"
        );
        assert!(verify_schnorr_proof(&key, &proof, &context));
        assert!(!verify_schnorr_proof(
            &key,
            &proof,
            &convert_context_hash(&holder, &issuance, 7)
        ));
        assert!(!verify_schnorr_proof(&key, &proof[..63], &context));
        proof[63] ^= 1;
        assert!(!verify_schnorr_proof(&key, &proof, &context));
    }

    #[test]
    fn clawback_matches_reference_and_binds_amount_and_holder() {
        let account = hex::decode("37F54033B764CC193BE7779B733472DB948BC3C1")
            .unwrap()
            .try_into()
            .unwrap();
        let issuance: [u8; 24] = hex::decode("00000001DF8C200AA60B4A5831E5BDF9612BED7C75A861D1")
            .unwrap()
            .try_into()
            .unwrap();
        let issuer = issuance[4..].try_into().unwrap();
        let context = clawback_context_hash(issuer, &issuance, 1, &account);
        assert_eq!(
            hex::encode_upper(context),
            "612CB47F0A8E6A56E47C49D2231B7ACE23870ADBA1455A381BF78B78063D3E05"
        );
        let key = hex::decode(ISSUER).unwrap();
        let ct = hex::decode(
            "02466D7FCAE563E5CB09A0D1870BB580344804617879A14949CF22285F1BAE3F27\
                              03B57A5D5C279E39948307CEF82F5EC62A57983837C6C3191629D517E3B5206F4E",
        )
        .unwrap();
        let mut proof = hex::decode("746949850E2DA7779B3154EBBCFD2C17A04F4426790EABB67EFBC68136FEC184A\
                                     DC2958CD3AE5B98145102FB32D1CFA4BA2FBB64E8DB9E70D77CA0DD0204A2C9").unwrap();
        assert!(verify_clawback_proof(100, &proof, &key, &ct, &context));
        assert!(!verify_clawback_proof(99, &proof, &key, &ct, &context));
        let other_holder = clawback_context_hash(issuer, &issuance, 1, &[7; 20]);
        assert!(!verify_clawback_proof(
            100,
            &proof,
            &key,
            &ct,
            &other_holder
        ));
        proof[63] ^= 1;
        assert!(!verify_clawback_proof(100, &proof, &key, &ct, &context));
    }

    #[test]
    fn convert_back_matches_reference_and_rejects_either_bad_component() {
        // Holder balance 100, withdraw 25, version 0, sequence 1 (native reference 1.0.2).
        let account = hex::decode("37F54033B764CC193BE7779B733472DB948BC3C1")
            .unwrap()
            .try_into()
            .unwrap();
        let issuance = hex::decode("00000001DF8C200AA60B4A5831E5BDF9612BED7C75A861D1")
            .unwrap()
            .try_into()
            .unwrap();
        let context = convert_back_context_hash(&account, &issuance, 1, 0);
        assert_eq!(
            hex::encode_upper(context),
            "A52C0EE9342B3E883BAD7E444E3A217C27F71096BA7ABB30EB98BD1321153508"
        );
        let proof = hex::decode(
            include_str!("../../../fixtures/confidential/convert-back-proof.hex").trim(),
        )
        .unwrap();
        let key = hex::decode(HOLDER).unwrap();
        let spending = hex::decode("02466D7FCAE563E5CB09A0D1870BB580344804617879A14949CF22285F1BAE3F27\
                                    02B291BD1C648825344321B3025B3A97E0035B1A3B50F9916323036D427319E949").unwrap();
        let commitment =
            hex::decode("0208BEAAFFE1B43BD43821F627328266FC1BFCCB89EA51E7BC247D55C9BD99AD3A")
                .unwrap();
        let check = |p: &[u8], amount, ctx: &[u8; 32]| {
            verify_convert_back_proof(p, &key, &spending, &commitment, amount, ctx)
        };
        assert!(check(&proof, 25, &context));
        assert!(!check(&proof, 26, &context));
        let next_version = convert_back_context_hash(&account, &issuance, 1, 1);
        assert!(!check(&proof, 25, &next_version));
        let mut bad_sigma = proof.clone();
        bad_sigma[127] ^= 1;
        // Alter the final response a, which is checked only in the inner product
        // equation, not the polynomial equation.
        let mut bad_ipa = proof.clone();
        bad_ipa[CONVERT_BACK_SIGMA_LEN + 16 * EC_POINT_LEN + 31] ^= 1;
        assert!(!check(&bad_sigma, 25, &context));
        assert!(!check(&bad_ipa, 25, &context));
    }

    #[test]
    fn send_matches_reference_with_three_and_four_recipients() {
        let account = hex::decode("37F54033B764CC193BE7779B733472DB948BC3C1")
            .unwrap()
            .try_into()
            .unwrap();
        let issuance = hex::decode("00000001DF8C200AA60B4A5831E5BDF9612BED7C75A861D1")
            .unwrap()
            .try_into()
            .unwrap();
        let context = send_context_hash(&account, &issuance, 1, &[3; 20], 0);
        assert_eq!(
            hex::encode_upper(context),
            "4B697F01700B491CBE9F551C734EE0386DB4423E8A9619C419C8ECF865BB88CB"
        );
        let keys = [
            HOLDER,
            "02C6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5",
            ISSUER,
            "02F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
        ]
        .map(|s| hex::decode(s).unwrap());
        let cts = [
            HOLDER_25,
            "023C72ADDB4FDF09AF94F0C94D7FE92A386A7E70CF8A1D85916386BB2535C7B1B1\
             0281DB2D2C92B24B3B280CDEC2F9C044F86AEEB202CB78BCD6F808E4D9CE124DEC",
            ISSUER_25,
            "023C72ADDB4FDF09AF94F0C94D7FE92A386A7E70CF8A1D85916386BB2535C7B1B1\
             02789567BD1F4605229073BF01C6CF1E6BEE073C03A1C42FEE9271B34A1C457840",
        ]
        .map(|s| hex::decode(s).unwrap());
        let recipients: [_; 4] = std::array::from_fn(|i| (keys[i].as_slice(), cts[i].as_slice()));
        let spending = hex::decode("02466D7FCAE563E5CB09A0D1870BB580344804617879A14949CF22285F1BAE3F27\
                                    02B291BD1C648825344321B3025B3A97E0035B1A3B50F9916323036D427319E949").unwrap();
        let amount =
            hex::decode("020D6DD48F9E2AE84FB6C7702646FA3A75A5773D07D4350DCD7A7FEC655119B9E0")
                .unwrap();
        let balance =
            hex::decode("0208BEAAFFE1B43BD43821F627328266FC1BFCCB89EA51E7BC247D55C9BD99AD3A")
                .unwrap();
        let check = |proof: &[u8], recipients: &[ConfidentialRecipient<'_>], ctx: &[u8; 32]| {
            verify_send_proof(proof, recipients, &spending, &amount, &balance, ctx)
        };
        for (n, encoded) in [
            (
                3,
                include_str!("../../../fixtures/confidential/send-proof-3.hex"),
            ),
            (
                4,
                include_str!("../../../fixtures/confidential/send-proof-4.hex"),
            ),
        ] {
            let proof = hex::decode(encoded.trim()).unwrap();
            assert!(check(&proof, &recipients[..n], &context));
            let mut wrong_recipient = recipients;
            wrong_recipient.swap(1, n - 1);
            assert!(!check(&proof, &wrong_recipient[..n], &context));
            let mut different_c1 = recipients;
            different_c1[1].1 = &spending;
            assert!(!check(&proof, &different_c1[..n], &context));
            let mut bad_context = context;
            bad_context[0] ^= 1;
            assert!(!check(&proof, &recipients[..n], &bad_context));
        }
    }

    #[test]
    fn convert_revealed_amount_checks_all_recipients_and_blinding() {
        let holder_pk = hex::decode(HOLDER).unwrap();
        let holder_ct = hex::decode(HOLDER_25).unwrap();
        let issuer_pk = hex::decode(ISSUER).unwrap();
        let issuer_ct = hex::decode(ISSUER_25).unwrap();
        let holder = (holder_pk.as_slice(), holder_ct.as_slice());
        let issuer = (issuer_pk.as_slice(), issuer_ct.as_slice());
        assert!(verify_revealed_amount(
            25,
            &[0x33; 32],
            holder,
            issuer,
            Some(issuer)
        ));
        assert!(!verify_revealed_amount(
            24,
            &[0x33; 32],
            holder,
            issuer,
            None
        ));
        assert!(!verify_revealed_amount(
            25,
            &[0x34; 32],
            holder,
            issuer,
            None
        ));
        assert!(!verify_revealed_amount(25, &[0; 32], holder, issuer, None));
        for (h, i, a) in [
            ((holder.0, issuer.1), issuer, None),
            (holder, (issuer.0, holder.1), None),
            (holder, issuer, Some((issuer.0, holder.1))),
        ] {
            assert!(!verify_revealed_amount(25, &[0x33; 32], h, i, a));
        }
    }
}
