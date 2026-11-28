//! EC-ElGamal ciphertext operations for confidential MPT balances (XLS-0096).
//!
//! Matches the deterministic, proof-free primitives that rippled's
//! `src/libxrpl/protocol/ConfidentialTransfer.cpp` takes from mpt-crypto 1.0.2
//! (`src/elgamal.c`): `homomorphicAdd` (`secp256k1_elgamal_add`) and
//! `encryptCanonicalZeroAmount` (`generate_canonical_encrypted_zero`).
//!
//! A ciphertext is `C1 || C2`, two 33-byte compressed secp256k1 points. No proof
//! verification lives here.

use k256::elliptic_curve::group::Group;
use k256::elliptic_curve::point::DecompressPoint;
use k256::elliptic_curve::sec1::ToEncodedPoint;
use k256::elliptic_curve::subtle::Choice;
use k256::elliptic_curve::PrimeField;
use k256::{AffinePoint, FieldBytes, ProjectivePoint, Scalar};
use sha2::{Digest, Sha256};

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
