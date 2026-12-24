//! Key types, key derivation, signing, and canonical verification for XRPL.

use core::fmt;
use core::str::FromStr;

use ed25519_dalek::{
    Signer as _, SigningKey as EdSigningKey, Verifier as _, VerifyingKey as EdVerifyingKey,
};
use k256::ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use k256::ecdsa::{
    Signature as K256Signature, SigningKey as K256SigningKey, VerifyingKey as K256VerifyingKey,
};
pub use k256::elliptic_curve::zeroize::Zeroizing;
use k256::{Scalar, SecretKey as K256SecretKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha512};

use crate::account::AccountId;
use crate::base58::{decode_base58_token, encode_base58_fixed, TokenType};
use crate::error::CryptoError;
use crate::hash::{sha512_half, sha512_half_prefixed, HashPrefix};

const MAX_DERIVATION_ATTEMPTS: u32 = 128;

/// secp256k1 curve order `n` (big-endian).
const SECP256K1_ORDER: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
    0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41,
];

/// Half of secp256k1 curve order `floor(n / 2)` (big-endian), threshold for low-S canonicality.
const SECP256K1_HALF_ORDER: [u8; 32] = [
    0x7F, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0x5D, 0x57, 0x6E, 0x73, 0x57, 0xA4, 0x50, 0x1D, 0xDF, 0xE9, 0x2F, 0x46, 0x68, 0x1B, 0x20, 0xA0,
];

/// Ed25519 subgroup order `L` (big-endian).
const ED25519_ORDER: [u8; 32] = [
    0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x14, 0xDE, 0xF9, 0xDE, 0xA2, 0xF7, 0x9C, 0xD6, 0x58, 0x12, 0x63, 0x1A, 0x5C, 0xF5, 0xD3, 0xED,
];

pub(crate) fn zeroize_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` is a valid, aligned, exclusively borrowed mutable reference to `u8`.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

struct ZeroizeSha512(Sha512);

impl Drop for ZeroizeSha512 {
    fn drop(&mut self) {
        // SAFETY: `Sha512` (`CoreWrapper<CtVariableCoreWrapper<Sha512VarCore, U64>>`) is a flat
        // POD struct of integer state, byte block buffer, cursor, and `PhantomData` where
        // all-zero bytes are valid and no destructor invariants exist.
        unsafe { k256::elliptic_curve::zeroize::zeroize_flat_type(&mut self.0) };
    }
}

pub(crate) fn secret_sha512_half(chunks: &[&[u8]]) -> Zeroizing<[u8; 32]> {
    let mut hasher = ZeroizeSha512(Sha512::new());
    for chunk in chunks {
        hasher.0.update(chunk);
    }
    let mut digest = hasher.0.finalize_reset();
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(&digest[..32]);
    zeroize_bytes(&mut digest);
    out
}

/// Compares two byte slices in constant time using `subtle::ConstantTimeEq`.
#[must_use]
pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    use k256::elliptic_curve::subtle::ConstantTimeEq;
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    constant_time_eq(a, b)
}

/// Cryptographic signature algorithms supported by XRPL.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum KeyType {
    /// secp256k1 ECDSA (`0x02` / `0x03` compressed public key).
    Secp256k1,
    /// Ed25519 (`0xED` prefixed public key).
    Ed25519,
}

impl fmt::Display for KeyType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Secp256k1 => f.write_str("secp256k1"),
            Self::Ed25519 => f.write_str("ed25519"),
        }
    }
}

impl FromStr for KeyType {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "secp256k1" => Ok(Self::Secp256k1),
            "ed25519" => Ok(Self::Ed25519),
            _ => Err(CryptoError::InvalidKeyType),
        }
    }
}

/// Variable-length cryptographic signature bytes (DER for secp256k1, 64 bytes for Ed25519).
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct Signature(pub Vec<u8>);

impl Signature {
    /// Wraps raw signature bytes.
    #[must_use]
    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Self {
        Self(bytes.into())
    }

    /// Returns the signature bytes as a slice.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Consumes the `Signature` and returns the inner byte vector.
    #[must_use]
    pub fn into_bytes(self) -> Vec<u8> {
        self.0
    }

    /// Returns the byte length of the signature.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the signature byte vector is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl AsRef<[u8]> for Signature {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for Signature {
    fn from(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl From<Signature> for Vec<u8> {
    fn from(sig: Signature) -> Self {
        sig.0
    }
}

impl fmt::Display for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode_upper(&self.0))
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Signature({self})")
    }
}

impl Serialize for Signature {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_string())
        } else {
            self.0.serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for Signature {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            let bytes = hex::decode(&s).map_err(de::Error::custom)?;
            Ok(Self(bytes))
        } else {
            let bytes = Vec::<u8>::deserialize(deserializer)?;
            Ok(Self(bytes))
        }
    }
}

/// Canonicality classification for a DER-encoded ECDSA signature (`PublicKey.cpp`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EcdsaCanonicality {
    /// Strict minimal DER with `0 < r < n` and `0 < s < n`, but high-S (`s > n / 2`).
    Canonical,
    /// Strict minimal DER with `0 < r < n` and low-S (`0 < s <= n / 2`).
    FullyCanonical,
}

fn parse_der_int<'a>(buf: &mut &'a [u8]) -> Option<&'a [u8]> {
    if buf.len() < 3 || buf[0] != 0x02 {
        return None;
    }
    let len = usize::from(buf[1]);
    *buf = &buf[2..];
    if len > buf.len() || !(1..=33).contains(&len) {
        return None;
    }
    // Must be positive (MSB clear).
    if (buf[0] & 0x80) != 0 {
        return None;
    }
    // Zero and unnecessary leading 0x00 padding are forbidden.
    if buf[0] == 0 && (len == 1 || (buf[1] & 0x80) == 0) {
        return None;
    }
    let number = &buf[..len];
    *buf = &buf[len..];
    Some(number)
}

fn der_int_to_be32(bytes: &[u8]) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    if bytes.len() == 33 {
        if bytes[0] != 0x00 {
            return None;
        }
        out.copy_from_slice(&bytes[1..]);
    } else if bytes.len() <= 32 {
        out[32 - bytes.len()..].copy_from_slice(bytes);
    } else {
        return None;
    }
    Some(out)
}

fn parse_der_ecdsa_canonical(sig: &[u8]) -> Option<(EcdsaCanonicality, [u8; 32], [u8; 32])> {
    if !(8..=72).contains(&sig.len()) {
        return None;
    }
    if sig[0] != 0x30 || usize::from(sig[1]) != sig.len() - 2 {
        return None;
    }
    let mut rest = &sig[2..];
    let r_slice = parse_der_int(&mut rest)?;
    let s_slice = parse_der_int(&mut rest)?;
    if !rest.is_empty() {
        return None;
    }

    let r_be = der_int_to_be32(r_slice)?;
    let s_be = der_int_to_be32(s_slice)?;

    // `parse_der_int` guarantees r > 0 and s > 0; enforce r < n and s < n.
    if r_be >= SECP256K1_ORDER || s_be >= SECP256K1_ORDER {
        return None;
    }

    let canonicality = if s_be > SECP256K1_HALF_ORDER {
        EcdsaCanonicality::Canonical
    } else {
        EcdsaCanonicality::FullyCanonical
    };
    Some((canonicality, r_be, s_be))
}

/// Checks whether `sig` is a strict minimal DER secp256k1 signature and classifies its S canonicality.
#[must_use]
pub fn ecdsa_canonicality(sig: &[u8]) -> Option<EcdsaCanonicality> {
    parse_der_ecdsa_canonical(sig).map(|(c, _, _)| c)
}

/// Normalizes a strict minimal DER secp256k1 signature to canonical low-S DER.
///
/// Returns `None` if `sig` is not a valid strict minimal DER secp256k1 signature.
#[must_use]
pub fn normalize_ecdsa_der(sig: &[u8]) -> Option<Vec<u8>> {
    let (canonicality, r_be, s_be) = parse_der_ecdsa_canonical(sig)?;
    if canonicality == EcdsaCanonicality::FullyCanonical {
        return Some(sig.to_vec());
    }
    let parsed = K256Signature::from_scalars(r_be, s_be).ok()?;
    let normalized = parsed.normalize_s();
    Some(normalized.to_der().as_bytes().to_vec())
}

/// Checks `ed25519Canonical` (`PublicKey.cpp:153-172`): 64 bytes with little-endian `S < L`.
fn ed25519_canonical(sig: &[u8]) -> bool {
    if sig.len() != 64 {
        return false;
    }
    let mut s_be = [0u8; 32];
    for (dst, &src) in s_be.iter_mut().zip(sig[32..64].iter().rev()) {
        *dst = src;
    }
    s_be < ED25519_ORDER
}

/// A 33-byte XRPL public key (`0xED || 32B` for Ed25519, or `0x02`/`0x03 || 32B` SEC1 for secp256k1).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PublicKey([u8; 33]);

impl PublicKey {
    /// Checks only length (`33`) and prefix byte (`0xED`, `0x02`, `0x03`) without curve point
    /// decompression, matching `rippled::publicKeyType(Slice)`.
    #[must_use]
    pub const fn public_key_type(slice: &[u8]) -> Option<KeyType> {
        if slice.len() != 33 {
            return None;
        }
        match slice[0] {
            0xED => Some(KeyType::Ed25519),
            0x02 | 0x03 => Some(KeyType::Secp256k1),
            _ => None,
        }
    }

    /// Validates and wraps a 33-byte public key (enforcing strict Ed25519 curve-point encoding
    /// and SEC1 secp256k1 point decompression, matching `rippled 3.5.0`).
    pub fn from_bytes(bytes: [u8; 33]) -> Result<Self, CryptoError> {
        match bytes[0] {
            0xED => {
                let raw: [u8; 32] = bytes[1..]
                    .try_into()
                    .map_err(|_| CryptoError::InvalidPublicKey)?;
                EdVerifyingKey::from_bytes(&raw).map_err(|_| CryptoError::InvalidPublicKey)?;
                Ok(Self(bytes))
            }
            0x02 | 0x03 => {
                K256VerifyingKey::from_sec1_bytes(&bytes)
                    .map_err(|_| CryptoError::InvalidPublicKey)?;
                Ok(Self(bytes))
            }
            _ => Err(CryptoError::InvalidPublicKey),
        }
    }

    /// Validates and parses a 33-byte public key from a slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        if slice.len() != 33 {
            return Err(CryptoError::InvalidLength {
                expected: 33,
                actual: slice.len(),
            });
        }
        let mut bytes = [0u8; 33];
        bytes.copy_from_slice(slice);
        Self::from_bytes(bytes)
    }

    /// Returns the underlying 33-byte representation.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 33] {
        &self.0
    }

    /// Returns the `KeyType` indicated by this key's prefix byte.
    #[must_use]
    pub const fn key_type(&self) -> KeyType {
        if self.0[0] == 0xED {
            KeyType::Ed25519
        } else {
            KeyType::Secp256k1
        }
    }

    /// Derives the 20-byte `AccountId` (`RIPEMD160(SHA256(pk))`).
    #[must_use]
    pub fn account_id(&self) -> AccountId {
        AccountId::from_public_key(&self.0)
    }

    /// Derives the 20-byte `NodeID` (`RIPEMD160(SHA256(pk))`).
    #[must_use]
    pub fn node_id(&self) -> [u8; 20] {
        AccountId::from_public_key(&self.0).0
    }

    /// Verifies a signature over an unprefixed `message` (requiring fully canonical low-S for secp256k1).
    #[must_use]
    pub fn verify(&self, message: &[u8], sig: &[u8]) -> bool {
        match self.key_type() {
            KeyType::Secp256k1 => {
                let digest = sha512_half(message);
                self.verify_digest(&digest, sig, true)
            }
            KeyType::Ed25519 => verify_ed25519_raw(&self.0, message, sig),
        }
    }

    /// Verifies a signature over `prefix || chunks`.
    ///
    /// Ed25519 verifies the raw concatenated `prefix || chunks`; secp256k1 hashes
    /// `prefix || chunks` with `sha512_half` and enforces low-S canonical DER.
    #[must_use]
    pub fn verify_prefixed(&self, prefix: HashPrefix, chunks: &[&[u8]], sig: &[u8]) -> bool {
        match self.key_type() {
            KeyType::Secp256k1 => {
                let digest = sha512_half_prefixed(prefix, chunks);
                self.verify_digest(&digest, sig, true)
            }
            KeyType::Ed25519 => {
                let total_len = 4 + chunks.iter().map(|c| c.len()).sum::<usize>();
                let mut msg = Vec::with_capacity(total_len);
                msg.extend_from_slice(&prefix.as_bytes());
                for chunk in chunks {
                    msg.extend_from_slice(chunk);
                }
                verify_ed25519_raw(&self.0, &msg, sig)
            }
        }
    }

    /// Verifies a secp256k1 ECDSA signature against a 32-byte `digest`.
    ///
    /// Returns `false` if called on an Ed25519 key (zero-panic), if DER is malformed,
    /// or if `must_be_fully_canonical` is `true` and the signature uses high-S.
    #[must_use]
    pub fn verify_digest(
        &self,
        digest: &[u8; 32],
        sig: &[u8],
        must_be_fully_canonical: bool,
    ) -> bool {
        if self.key_type() != KeyType::Secp256k1 {
            return false;
        }
        let Some((canonicality, r_be, s_be)) = parse_der_ecdsa_canonical(sig) else {
            return false;
        };
        if must_be_fully_canonical && canonicality != EcdsaCanonicality::FullyCanonical {
            return false;
        }
        #[cfg(all(
            feature = "libsecp256k1",
            not(target_arch = "wasm32"),
            not(kani),
            not(miri)
        ))]
        {
            verify_secp256k1_raw_libsecp256k1(&self.0, digest, r_be, s_be)
        }
        #[cfg(not(all(
            feature = "libsecp256k1",
            not(target_arch = "wasm32"),
            not(kani),
            not(miri)
        )))]
        {
            verify_secp256k1_raw_k256(&self.0, digest, r_be, s_be)
        }
    }
}

#[cfg(all(
    feature = "libsecp256k1",
    not(target_arch = "wasm32"),
    not(kani),
    not(miri)
))]
fn verify_secp256k1_raw_libsecp256k1(
    pubkey_33: &[u8; 33],
    digest: &[u8; 32],
    r_be: [u8; 32],
    s_be: [u8; 32],
) -> bool {
    let Ok(pk) = secp256k1::PublicKey::from_slice(pubkey_33) else {
        return false;
    };
    let mut compact = [0u8; 64];
    compact[..32].copy_from_slice(&r_be);
    compact[32..].copy_from_slice(&s_be);
    let Ok(mut sig) = secp256k1::ecdsa::Signature::from_compact(&compact) else {
        return false;
    };
    sig.normalize_s();
    let msg = secp256k1::Message::from_digest(*digest);
    secp256k1::SECP256K1.verify_ecdsa(&msg, &sig, &pk).is_ok()
}

#[allow(dead_code)]
fn verify_secp256k1_raw_k256(
    pubkey_33: &[u8; 33],
    digest: &[u8; 32],
    r_be: [u8; 32],
    s_be: [u8; 32],
) -> bool {
    let Ok(vk) = K256VerifyingKey::from_sec1_bytes(pubkey_33) else {
        return false;
    };
    let Ok(parsed_sig) = K256Signature::from_scalars(r_be, s_be) else {
        return false;
    };
    let normalized = parsed_sig.normalize_s();
    vk.verify_prehash(digest, &normalized).is_ok()
}

fn verify_ed25519_raw(pubkey_33: &[u8; 33], message: &[u8], sig: &[u8]) -> bool {
    if !ed25519_canonical(sig) {
        return false;
    }
    let mut pk_bytes = [0u8; 32];
    pk_bytes.copy_from_slice(&pubkey_33[1..33]);
    let Ok(vk) = EdVerifyingKey::from_bytes(&pk_bytes) else {
        return false;
    };
    let Ok(ed_sig) = ed25519_dalek::Signature::from_slice(sig) else {
        return false;
    };
    // rippled calls ed25519_sign_open, which does not reject small-order R or A.
    // verify_strict does, so a rippled-valid signature would fork the ledger.
    vk.verify(message, &ed_sig).is_ok()
}

impl AsRef<[u8]> for PublicKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8; 33]> for PublicKey {
    fn as_ref(&self) -> &[u8; 33] {
        &self.0
    }
}

impl TryFrom<&[u8]> for PublicKey {
    type Error = CryptoError;

    fn try_from(slice: &[u8]) -> Result<Self, Self::Error> {
        Self::from_slice(slice)
    }
}

impl TryFrom<[u8; 33]> for PublicKey {
    type Error = CryptoError;

    fn try_from(bytes: [u8; 33]) -> Result<Self, Self::Error> {
        Self::from_bytes(bytes)
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&hex::encode_upper(self.0))
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PublicKey({self})")
    }
}

impl Serialize for PublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_string())
        } else {
            serializer.serialize_bytes(&self.0)
        }
    }
}

impl<'de> Deserialize<'de> for PublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            if s.len() != 66 {
                return Err(de::Error::custom("expected 66 hex characters"));
            }
            let mut bytes = [0u8; 33];
            hex::decode_to_slice(&s, &mut bytes).map_err(de::Error::custom)?;
            Self::from_bytes(bytes).map_err(de::Error::custom)
        } else {
            struct BytesVisitor;
            impl<'de> de::Visitor<'de> for BytesVisitor {
                type Value = PublicKey;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("33 public key bytes")
                }

                fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                    PublicKey::from_slice(v).map_err(de::Error::custom)
                }

                fn visit_seq<A: de::SeqAccess<'de>>(
                    self,
                    mut seq: A,
                ) -> Result<Self::Value, A::Error> {
                    let mut bytes = [0u8; 33];
                    for (i, slot) in bytes.iter_mut().enumerate() {
                        *slot = seq
                            .next_element()?
                            .ok_or_else(|| de::Error::invalid_length(i, &self))?;
                    }
                    if seq.next_element::<u8>()?.is_some() {
                        return Err(de::Error::invalid_length(34, &self));
                    }
                    PublicKey::from_bytes(bytes).map_err(de::Error::custom)
                }
            }
            deserializer.deserialize_bytes(BytesVisitor)
        }
    }
}

/// A 32-byte secret key (zeroized on drop, redacted in `Debug`).
#[repr(transparent)]
#[derive(Clone)]
pub struct SecretKey([u8; 32]);

impl Drop for SecretKey {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

impl fmt::Debug for SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey([REDACTED])")
    }
}

impl SecretKey {
    /// Wraps a 32-byte secret key.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Parses a 32-byte secret key from a slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        if slice.len() != 32 {
            return Err(CryptoError::InvalidLength {
                expected: 32,
                actual: slice.len(),
            });
        }
        let mut sk = Self([0u8; 32]);
        sk.0.copy_from_slice(slice);
        Ok(sk)
    }

    /// Generates a cryptographically random 32-byte secret key.
    #[must_use]
    pub fn random() -> Self {
        let mut sk = Self([0u8; 32]);
        OsRng.fill_bytes(&mut sk.0);
        sk
    }

    /// Returns the raw 32-byte secret scalar / seed.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Derives the 33-byte `PublicKey` for the specified `KeyType`.
    pub fn derive_public_key(&self, key_type: KeyType) -> Result<PublicKey, CryptoError> {
        match key_type {
            KeyType::Secp256k1 => {
                let sk = K256SigningKey::from_slice(&self.0)
                    .map_err(|_| CryptoError::InvalidSecretKey)?;
                let vk = sk.verifying_key();
                let point = vk.to_sec1_point(true);
                PublicKey::from_slice(point.as_bytes())
            }
            KeyType::Ed25519 => {
                let sk = EdSigningKey::from_bytes(&self.0);
                let vk = sk.verifying_key();
                let mut out = [0u8; 33];
                out[0] = 0xED;
                out[1..].copy_from_slice(vk.as_bytes());
                Ok(PublicKey(out))
            }
        }
    }

    /// Signs `message` using the key type of `pk` (verifying `pk` matches `self`).
    pub fn sign(&self, pk: &PublicKey, message: &[u8]) -> Result<Signature, CryptoError> {
        let derived = self.derive_public_key(pk.key_type())?;
        if derived != *pk {
            return Err(CryptoError::InvalidPublicKey);
        }
        self.sign_with_type(pk.key_type(), message)
    }

    /// Signs `message` directly with the given `key_type`.
    pub fn sign_with_type(
        &self,
        key_type: KeyType,
        message: &[u8],
    ) -> Result<Signature, CryptoError> {
        match key_type {
            KeyType::Secp256k1 => {
                let digest = sha512_half(message);
                self.sign_digest(&digest)
            }
            KeyType::Ed25519 => {
                let sk = EdSigningKey::from_bytes(&self.0);
                let sig = sk.sign(message);
                Ok(Signature(sig.to_bytes().to_vec()))
            }
        }
    }

    /// Signs `prefix || chunks` for the given `key_type`.
    ///
    /// Ed25519 signs the raw concatenated `prefix || chunks`; secp256k1 signs
    /// `sha512_half_prefixed(prefix, chunks)`.
    pub fn sign_prefixed(
        &self,
        key_type: KeyType,
        prefix: HashPrefix,
        chunks: &[&[u8]],
    ) -> Result<Signature, CryptoError> {
        match key_type {
            KeyType::Secp256k1 => {
                let digest = sha512_half_prefixed(prefix, chunks);
                self.sign_digest(&digest)
            }
            KeyType::Ed25519 => {
                let total_len = 4 + chunks.iter().map(|c| c.len()).sum::<usize>();
                let mut msg = Vec::with_capacity(total_len);
                msg.extend_from_slice(&prefix.as_bytes());
                for chunk in chunks {
                    msg.extend_from_slice(chunk);
                }
                let sk = EdSigningKey::from_bytes(&self.0);
                let sig = sk.sign(&msg);
                Ok(Signature(sig.to_bytes().to_vec()))
            }
        }
    }

    /// Signs a pre-computed 32-byte `digest` with secp256k1 RFC 6979 low-S canonical DER.
    pub fn sign_digest(&self, digest: &[u8; 32]) -> Result<Signature, CryptoError> {
        let sk = K256SigningKey::from_slice(&self.0).map_err(|_| CryptoError::InvalidSecretKey)?;
        let sig: K256Signature = sk
            .sign_prehash(digest)
            .map_err(|_| CryptoError::InvalidSecretKey)?;
        let low_s = sig.normalize_s();
        Ok(Signature(low_s.to_der().as_bytes().to_vec()))
    }
}

macro_rules! define_public_key_wrapper {
    ($name:ident, $token:expr, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub PublicKey);

        impl $name {
            /// Wraps a validated `PublicKey`.
            #[must_use]
            pub const fn from_public_key(pk: PublicKey) -> Self {
                Self(pk)
            }

            /// Validates and wraps a 33-byte public key.
            pub fn from_bytes(bytes: [u8; 33]) -> Result<Self, CryptoError> {
                PublicKey::from_bytes(bytes).map(Self)
            }

            /// Validates and parses a 33-byte public key from a slice.
            pub fn from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
                PublicKey::from_slice(slice).map(Self)
            }

            /// Decodes a Base58Check public key token.
            pub fn from_base58(encoded: &str) -> Result<Self, CryptoError> {
                let bytes = decode_base58_token(encoded, $token)?;
                Self::from_slice(&bytes)
            }

            /// Encodes this key as a Base58Check string.
            #[must_use]
            pub fn to_base58(&self) -> String {
                encode_base58_fixed($token, self.0.as_bytes())
            }

            /// Returns the inner `PublicKey`.
            #[must_use]
            pub const fn as_public_key(&self) -> &PublicKey {
                &self.0
            }

            /// Returns the 33-byte compressed public key.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; 33] {
                self.0.as_bytes()
            }

            /// Returns the `KeyType` (`Secp256k1` or `Ed25519`).
            #[must_use]
            pub const fn key_type(&self) -> KeyType {
                self.0.key_type()
            }

            /// Returns the 20-byte `AccountId` (`RIPEMD160(SHA256(pk))`).
            #[must_use]
            pub fn account_id(&self) -> AccountId {
                self.0.account_id()
            }

            /// Verifies a signature over an unprefixed message.
            #[must_use]
            pub fn verify(&self, message: &[u8], sig: &[u8]) -> bool {
                self.0.verify(message, sig)
            }

            /// Verifies a signature over `prefix || chunks`.
            #[must_use]
            pub fn verify_prefixed(
                &self,
                prefix: HashPrefix,
                chunks: &[&[u8]],
                sig: &[u8],
            ) -> bool {
                self.0.verify_prefixed(prefix, chunks, sig)
            }

            /// Verifies a secp256k1 signature over a 32-byte digest.
            #[must_use]
            pub fn verify_digest(
                &self,
                digest: &[u8; 32],
                sig: &[u8],
                must_be_fully_canonical: bool,
            ) -> bool {
                self.0.verify_digest(digest, sig, must_be_fully_canonical)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.to_base58())
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}({})", stringify!($name), self.to_base58())
            }
        }

        impl FromStr for $name {
            type Err = CryptoError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::from_base58(s)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                if serializer.is_human_readable() {
                    serializer.serialize_str(&self.to_base58())
                } else {
                    self.0.serialize(serializer)
                }
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                if deserializer.is_human_readable() {
                    let s = String::deserialize(deserializer)?;
                    Self::from_base58(&s).map_err(de::Error::custom)
                } else {
                    PublicKey::deserialize(deserializer).map(Self)
                }
            }
        }
    };
}

macro_rules! define_private_key_wrapper {
    ($name:ident, $pub_ty:ident, $token:expr, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone)]
        pub struct $name(SecretKey);

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "{}([REDACTED])", stringify!($name))
            }
        }

        impl $name {
            /// Wraps a `SecretKey`.
            #[must_use]
            pub const fn from_secret_key(sk: SecretKey) -> Self {
                Self(sk)
            }

            /// Wraps a 32-byte array.
            #[must_use]
            pub const fn from_bytes(bytes: [u8; 32]) -> Self {
                Self(SecretKey::from_bytes(bytes))
            }

            /// Parses a 32-byte slice.
            pub fn from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
                SecretKey::from_slice(slice).map(Self)
            }

            /// Decodes a Base58Check private key token.
            pub fn from_base58(encoded: &str) -> Result<Self, CryptoError> {
                let bytes = Zeroizing::new(decode_base58_token(encoded, $token)?);
                Self::from_slice(&bytes)
            }

            /// Encodes this private key as a Base58Check token wrapped in `Zeroizing`.
            #[must_use]
            pub fn to_base58(&self) -> Zeroizing<String> {
                Zeroizing::new(encode_base58_fixed($token, self.0.as_bytes()))
            }

            /// Returns a reference to the underlying `SecretKey`.
            #[must_use]
            pub const fn as_secret_key(&self) -> &SecretKey {
                &self.0
            }

            /// Derives the corresponding public key for `key_type`.
            pub fn derive_public_key(&self, key_type: KeyType) -> Result<$pub_ty, CryptoError> {
                self.0.derive_public_key(key_type).map($pub_ty)
            }

            /// Signs `message` with `key_type`.
            pub fn sign(
                &self,
                key_type: KeyType,
                message: &[u8],
            ) -> Result<Signature, CryptoError> {
                self.0.sign_with_type(key_type, message)
            }

            /// Signs `prefix || chunks` with `key_type`.
            pub fn sign_prefixed(
                &self,
                key_type: KeyType,
                prefix: HashPrefix,
                chunks: &[&[u8]],
            ) -> Result<Signature, CryptoError> {
                self.0.sign_prefixed(key_type, prefix, chunks)
            }

            /// Signs a 32-byte digest using secp256k1 RFC 6979 low-S DER.
            pub fn sign_digest(&self, digest: &[u8; 32]) -> Result<Signature, CryptoError> {
                self.0.sign_digest(digest)
            }
        }

        impl FromStr for $name {
            type Err = CryptoError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::from_base58(s)
            }
        }
    };
}

define_public_key_wrapper!(
    NodePublicKey,
    TokenType::NodePublic,
    "Base58Check `TokenType::NodePublic` (`n9...` / `nH...`) wrapper around `PublicKey`."
);

impl NodePublicKey {
    /// Returns the 20-byte `NodeID` (`RIPEMD160(SHA256(pk))`).
    #[must_use]
    pub fn node_id(&self) -> [u8; 20] {
        self.0.node_id()
    }
}

define_private_key_wrapper!(
    NodePrivateKey,
    NodePublicKey,
    TokenType::NodePrivate,
    "Base58Check `TokenType::NodePrivate` (`p...`) wrapper around `SecretKey`."
);

define_public_key_wrapper!(
    AccountPublicKey,
    TokenType::AccountPublic,
    "Base58Check `TokenType::AccountPublic` (`a...`) wrapper around `PublicKey`."
);

define_private_key_wrapper!(
    AccountPrivateKey,
    AccountPublicKey,
    TokenType::AccountSecret,
    "Base58Check `TokenType::AccountSecret` (`p...`) wrapper around `SecretKey`."
);

/// A 128-bit (16-byte) XRPL `FamilySeed` (`s...`), zeroized on drop and redacted in `Debug`.
#[repr(transparent)]
#[derive(Clone)]
pub struct Seed([u8; 16]);

impl Drop for Seed {
    fn drop(&mut self) {
        zeroize_bytes(&mut self.0);
    }
}

impl PartialEq for Seed {
    fn eq(&self, other: &Self) -> bool {
        ct_eq(&self.0, &other.0)
    }
}

impl Eq for Seed {}

impl fmt::Debug for Seed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Seed([REDACTED])")
    }
}

impl Seed {
    /// Wraps a 16-byte seed.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 16]) -> Self {
        Self(bytes)
    }

    /// Parses a 16-byte seed from a slice.
    pub fn from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        if slice.len() != 16 {
            return Err(CryptoError::InvalidLength {
                expected: 16,
                actual: slice.len(),
            });
        }
        let mut seed = Self([0u8; 16]);
        seed.0.copy_from_slice(slice);
        Ok(seed)
    }

    /// Generates a cryptographically random 16-byte seed.
    #[must_use]
    pub fn random() -> Self {
        let mut seed = Self([0u8; 16]);
        OsRng.fill_bytes(&mut seed.0);
        seed
    }

    /// Derives a 16-byte seed from a passphrase (`sha512_half(passphrase)[..16]`).
    #[must_use]
    pub fn from_passphrase(passphrase: &str) -> Self {
        let hash = secret_sha512_half(&[passphrase.as_bytes()]);
        let mut seed = Self([0u8; 16]);
        seed.0.copy_from_slice(&hash[..16]);
        seed
    }

    /// Decodes a Base58Check `FamilySeed` (`s...`) string.
    pub fn from_base58(encoded: &str) -> Result<Self, CryptoError> {
        let bytes = Zeroizing::new(decode_base58_token(encoded, TokenType::FamilySeed)?);
        Self::from_slice(&bytes)
    }

    /// Encodes this seed as a Base58Check `FamilySeed` (`s...`) string wrapped in `Zeroizing`.
    #[must_use]
    pub fn to_base58(&self) -> Zeroizing<String> {
        Zeroizing::new(encode_base58_fixed(TokenType::FamilySeed, &self.0))
    }

    /// Returns the raw 16-byte seed array reference.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 16] {
        &self.0
    }

    /// Derives the root `SecretKey` for `key_type` (`generateSecretKey` in `rippled`).
    ///
    /// - `Ed25519`: `sha512_half(seed)`.
    /// - `Secp256k1`: `deriveDeterministicRootKey(seed)` (used for node/validator keys
    ///   and as the generator root for secp256k1 account key derivation).
    pub fn derive_secret_key(&self, key_type: KeyType) -> Result<SecretKey, CryptoError> {
        match key_type {
            KeyType::Ed25519 => {
                let raw = secret_sha512_half(&[&self.0]);
                let mut sk = SecretKey([0u8; 32]);
                sk.0.copy_from_slice(&*raw);
                Ok(sk)
            }
            KeyType::Secp256k1 => derive_deterministic_root_key(&self.0),
        }
    }

    /// Derives a node/validator `(NodePublicKey, NodePrivateKey)` pair for `key_type`.
    pub fn derive_node_keypair(
        &self,
        key_type: KeyType,
    ) -> Result<(NodePublicKey, NodePrivateKey), CryptoError> {
        let sk = self.derive_secret_key(key_type)?;
        let pk = sk.derive_public_key(key_type)?;
        Ok((NodePublicKey(pk), NodePrivateKey(sk)))
    }

    /// Derives the primary (ordinal `0`) `(AccountPublicKey, AccountPrivateKey)` pair.
    pub fn derive_account_keypair(
        &self,
        key_type: KeyType,
    ) -> Result<(AccountPublicKey, AccountPrivateKey), CryptoError> {
        self.derive_account_keypair_at(key_type, 0)
    }

    /// Derives the `ordinal`-th `(AccountPublicKey, AccountPrivateKey)` pair.
    ///
    /// For `Secp256k1`, applies XRPL's `Generator(seed)(ordinal)` tweak addition.
    /// For `Ed25519`, only `ordinal == 0` is supported (`generateKeyPair(Ed25519, seed)`).
    pub fn derive_account_keypair_at(
        &self,
        key_type: KeyType,
        ordinal: u32,
    ) -> Result<(AccountPublicKey, AccountPrivateKey), CryptoError> {
        match key_type {
            KeyType::Ed25519 => {
                if ordinal != 0 {
                    return Err(CryptoError::UnsupportedOperation(
                        "Ed25519 does not support ordinal > 0 account derivation",
                    ));
                }
                let sk = self.derive_secret_key(KeyType::Ed25519)?;
                let pk = sk.derive_public_key(KeyType::Ed25519)?;
                Ok((AccountPublicKey(pk), AccountPrivateKey(sk)))
            }
            KeyType::Secp256k1 => {
                let root_sk = derive_deterministic_root_key(&self.0)?;
                let generator = root_sk.derive_public_key(KeyType::Secp256k1)?;
                let tweak_bytes = calculate_tweak(generator.as_bytes(), ordinal)?;

                let root_k256 = K256SecretKey::from_slice(root_sk.as_bytes())
                    .map_err(|_| CryptoError::KeyDerivationFailed)?;
                let tweak_k256 = K256SecretKey::from_slice(&*tweak_bytes)
                    .map_err(|_| CryptoError::KeyDerivationFailed)?;
                drop(tweak_bytes);

                let root_scalar = Zeroizing::new(root_k256.to_nonzero_scalar());
                let tweak_scalar = Zeroizing::new(tweak_k256.to_nonzero_scalar());
                let sum_scalar: Zeroizing<Scalar> =
                    Zeroizing::new(root_scalar.as_ref().add(tweak_scalar.as_ref()));
                if bool::from(sum_scalar.is_zero()) {
                    return Err(CryptoError::KeyDerivationFailed);
                }

                let field_bytes = Zeroizing::new(sum_scalar.to_bytes());
                let mut sk = SecretKey([0u8; 32]);
                sk.0.copy_from_slice(&field_bytes);
                drop(field_bytes);

                let pk = sk.derive_public_key(KeyType::Secp256k1)?;
                Ok((AccountPublicKey(pk), AccountPrivateKey(sk)))
            }
        }
    }
}

impl FromStr for Seed {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_base58(s)
    }
}

fn derive_deterministic_root_key(seed: &[u8; 16]) -> Result<SecretKey, CryptoError> {
    let mut buf = Zeroizing::new([0u8; 20]);
    buf[..16].copy_from_slice(seed);

    for seq in 0..MAX_DERIVATION_ATTEMPTS {
        buf[16..20].copy_from_slice(&seq.to_be_bytes());
        let candidate = secret_sha512_half(&[&buf[..]]);
        if K256SigningKey::from_slice(&*candidate).is_ok() {
            let mut sk = SecretKey([0u8; 32]);
            sk.0.copy_from_slice(&*candidate);
            return Ok(sk);
        }
    }

    Err(CryptoError::KeyDerivationFailed)
}

fn calculate_tweak(generator: &[u8; 33], ordinal: u32) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let ordinal_be = ordinal.to_be_bytes();
    for subseq in 0..MAX_DERIVATION_ATTEMPTS {
        let subseq_be = subseq.to_be_bytes();
        let candidate = secret_sha512_half(&[generator, &ordinal_be, &subseq_be]);
        if K256SigningKey::from_slice(&*candidate).is_ok() {
            return Ok(candidate);
        }
    }
    Err(CryptoError::KeyDerivationFailed)
}

#[cfg(all(
    test,
    feature = "libsecp256k1",
    not(target_arch = "wasm32"),
    not(kani),
    not(miri)
))]
mod libsecp256k1_differential_tests {
    use super::*;

    #[test]
    fn libsecp256k1_matches_k256_on_valid_high_s_and_invalid_inputs() {
        for i in 0..32u32 {
            let (pk, sk) = Seed::from_passphrase(&format!("diff_secp_{i}"))
                .derive_account_keypair(KeyType::Secp256k1)
                .unwrap();
            let msg = format!("xrpl-challenger-diff-msg-{i}");
            let digest = sha512_half(msg.as_bytes());
            let sig = sk.as_secret_key().sign_digest(&digest).unwrap();
            let (canon, r_be, s_be) = parse_der_ecdsa_canonical(sig.as_bytes()).expect("valid DER");
            assert_eq!(canon, EcdsaCanonicality::FullyCanonical);

            let lib_ok =
                verify_secp256k1_raw_libsecp256k1(&pk.as_public_key().0, &digest, r_be, s_be);
            let k256_ok = verify_secp256k1_raw_k256(&pk.as_public_key().0, &digest, r_be, s_be);
            assert!(lib_ok && k256_ok, "valid sig mismatch at {i}");

            let s_scalar = K256Signature::from_scalars(r_be, s_be).unwrap();
            let s_neg = (-*s_scalar.s()).to_bytes();
            let mut high_s_be = [0u8; 32];
            high_s_be.copy_from_slice(&s_neg);
            assert_eq!(
                verify_secp256k1_raw_libsecp256k1(&pk.as_public_key().0, &digest, r_be, high_s_be),
                verify_secp256k1_raw_k256(&pk.as_public_key().0, &digest, r_be, high_s_be),
                "high-S raw mismatch at {i}"
            );
            assert!(verify_secp256k1_raw_libsecp256k1(
                &pk.as_public_key().0,
                &digest,
                r_be,
                high_s_be
            ));

            let mut bad_digest = digest;
            bad_digest[0] ^= 0x01;
            assert!(!verify_secp256k1_raw_libsecp256k1(
                &pk.as_public_key().0,
                &bad_digest,
                r_be,
                s_be
            ));
            assert!(!verify_secp256k1_raw_k256(
                &pk.as_public_key().0,
                &bad_digest,
                r_be,
                s_be
            ));

            let mut bad_r = r_be;
            bad_r[31] ^= 0x01;
            assert_eq!(
                verify_secp256k1_raw_libsecp256k1(&pk.as_public_key().0, &digest, bad_r, s_be),
                verify_secp256k1_raw_k256(&pk.as_public_key().0, &digest, bad_r, s_be),
            );
        }

        let (valid_pk, valid_sk) = Seed::from_passphrase("diff_secp_invalid_pk_fixture")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let valid_digest = sha512_half(b"xrpl-invalid-pk-fixture");
        let valid_sig = valid_sk.as_secret_key().sign_digest(&valid_digest).unwrap();
        let (_, valid_r, valid_s) =
            parse_der_ecdsa_canonical(valid_sig.as_bytes()).expect("valid DER");
        assert!(verify_secp256k1_raw_k256(
            &valid_pk.as_public_key().0,
            &valid_digest,
            valid_r,
            valid_s
        ));

        let bad_prefix_pk = [0x04u8; 33];
        let mut x_ge_p_pk = [0xFFu8; 33];
        x_ge_p_pk[0] = 0x02;
        for bad_pk in [bad_prefix_pk, x_ge_p_pk] {
            assert!(K256VerifyingKey::from_sec1_bytes(&bad_pk).is_err());
            assert!(secp256k1::PublicKey::from_slice(&bad_pk).is_err());
            assert!(!verify_secp256k1_raw_libsecp256k1(
                &bad_pk,
                &valid_digest,
                valid_r,
                valid_s
            ));
            assert!(!verify_secp256k1_raw_k256(
                &bad_pk,
                &valid_digest,
                valid_r,
                valid_s
            ));
        }

        let zero = [0u8; 32];
        assert!(!verify_secp256k1_raw_libsecp256k1(
            &valid_pk.as_public_key().0,
            &valid_digest,
            zero,
            zero
        ));
        assert!(!verify_secp256k1_raw_k256(
            &valid_pk.as_public_key().0,
            &valid_digest,
            zero,
            zero
        ));
    }
}

#[cfg(test)]
mod zeroize_ct_tests {
    use super::*;

    #[test]
    fn secret_to_base58_returns_zeroizing_and_ct_helpers_match() {
        let seed = Seed::from_passphrase("masterpassphrase");
        let seed_b58: Zeroizing<String> = seed.to_base58();
        assert_eq!(Seed::from_base58(&seed_b58).unwrap(), seed);

        let node_sk = NodePrivateKey::from_slice(&[0x11; 32]).unwrap();
        let node_b58: Zeroizing<String> = node_sk.to_base58();
        assert_eq!(
            NodePrivateKey::from_base58(&node_b58)
                .unwrap()
                .as_secret_key()
                .as_bytes(),
            node_sk.as_secret_key().as_bytes()
        );

        let acct_sk = AccountPrivateKey::from_slice(&[0x22; 32]).unwrap();
        let acct_b58: Zeroizing<String> = acct_sk.to_base58();
        assert_eq!(
            AccountPrivateKey::from_base58(&acct_b58)
                .unwrap()
                .as_secret_key()
                .as_bytes(),
            acct_sk.as_secret_key().as_bytes()
        );

        let digest = crate::secret_sha256(b"secret-bearer-token");
        assert_eq!(digest, crate::sha256(b"secret-bearer-token"));
        assert!(constant_time_eq(&digest, &digest));
        let mut flipped = digest;
        flipped[15] ^= 1;
        assert!(!constant_time_eq(&digest, &flipped));
        assert!(!constant_time_eq(&digest, &digest[..31]));
    }
}
