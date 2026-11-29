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
use k256::{NonZeroScalar, Scalar, SecretKey as K256SecretKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};

use crate::account::AccountId;
use crate::base58::{decode_base58_token, encode_base58_fixed, TokenType};
use crate::error::CryptoError;
use crate::hash::{sha512_half, sha512_half_chunks, sha512_half_prefixed, HashPrefix};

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

fn zeroize_bytes(bytes: &mut [u8]) {
    for b in bytes.iter_mut() {
        // SAFETY: `b` is a valid, aligned, exclusively borrowed mutable reference to `u8`.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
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

    /// Validates and wraps a 33-byte public key.
    pub fn from_bytes(bytes: [u8; 33]) -> Result<Self, CryptoError> {
        match bytes[0] {
            0xED => Ok(Self(bytes)),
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
        let Ok(vk) = K256VerifyingKey::from_sec1_bytes(&self.0) else {
            return false;
        };
        let Ok(parsed_sig) = K256Signature::from_scalars(r_be, s_be) else {
            return false;
        };
        let normalized = parsed_sig.normalize_s().unwrap_or(parsed_sig);
        vk.verify_prehash(digest, &normalized).is_ok()
    }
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
                    PublicKey::from_bytes(bytes).map_err(de::Error::custom)
                }
            }
            deserializer.deserialize_bytes(BytesVisitor)
        }
    }
}

/// A 32-byte secret key (zeroized on drop, redacted in `Debug`).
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
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(slice);
        Ok(Self(bytes))
    }

    /// Generates a cryptographically random 32-byte secret key.
    #[must_use]
    pub fn random() -> Self {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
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
                let point = vk.to_encoded_point(true);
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
        let low_s = sig.normalize_s().unwrap_or(sig);
        Ok(Signature(low_s.to_der().as_bytes().to_vec()))
    }
}

/// Base58Check `TokenType::NodePublic` (`n9...` / `nH...`) wrapper around `PublicKey`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct NodePublicKey(pub PublicKey);

impl NodePublicKey {
    /// Wraps a validated `PublicKey` as a `NodePublicKey`.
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

    /// Decodes a Base58Check `n...` node public key token.
    pub fn from_base58(encoded: &str) -> Result<Self, CryptoError> {
        let bytes = decode_base58_token(encoded, TokenType::NodePublic)?;
        Self::from_slice(&bytes)
    }

    /// Encodes this key as a Base58Check `n...` string.
    #[must_use]
    pub fn to_base58(&self) -> String {
        encode_base58_fixed(TokenType::NodePublic, self.0.as_bytes())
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

    /// Returns the 20-byte `NodeID` (`RIPEMD160(SHA256(pk))`).
    #[must_use]
    pub fn node_id(&self) -> [u8; 20] {
        self.0.node_id()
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
    pub fn verify_prefixed(&self, prefix: HashPrefix, chunks: &[&[u8]], sig: &[u8]) -> bool {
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

impl fmt::Display for NodePublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base58())
    }
}

impl fmt::Debug for NodePublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NodePublicKey({})", self.to_base58())
    }
}

impl FromStr for NodePublicKey {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_base58(s)
    }
}

impl Serialize for NodePublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_base58())
        } else {
            self.0.serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for NodePublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            Self::from_base58(&s).map_err(de::Error::custom)
        } else {
            PublicKey::deserialize(deserializer).map(Self)
        }
    }
}

/// Base58Check `TokenType::NodePrivate` (`p...`) wrapper around `SecretKey`.
#[derive(Clone)]
pub struct NodePrivateKey(SecretKey);

impl fmt::Debug for NodePrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NodePrivateKey([REDACTED])")
    }
}

impl NodePrivateKey {
    /// Wraps a `SecretKey` as a `NodePrivateKey`.
    #[must_use]
    pub const fn from_secret_key(sk: SecretKey) -> Self {
        Self(sk)
    }

    /// Wraps a 32-byte array as a `NodePrivateKey`.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SecretKey::from_bytes(bytes))
    }

    /// Parses a 32-byte slice as a `NodePrivateKey`.
    pub fn from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        SecretKey::from_slice(slice).map(Self)
    }

    /// Decodes a Base58Check `p...` node private key token.
    pub fn from_base58(encoded: &str) -> Result<Self, CryptoError> {
        let bytes = decode_base58_token(encoded, TokenType::NodePrivate)?;
        Self::from_slice(&bytes)
    }

    /// Encodes this private key as a Base58Check `NodePrivate` (`p...`) token.
    #[must_use]
    pub fn to_base58(&self) -> String {
        encode_base58_fixed(TokenType::NodePrivate, self.0.as_bytes())
    }

    /// Returns a reference to the underlying `SecretKey`.
    #[must_use]
    pub const fn as_secret_key(&self) -> &SecretKey {
        &self.0
    }

    /// Derives the corresponding `NodePublicKey` for `key_type`.
    pub fn derive_public_key(&self, key_type: KeyType) -> Result<NodePublicKey, CryptoError> {
        self.0.derive_public_key(key_type).map(NodePublicKey)
    }

    /// Signs `message` with `key_type`.
    pub fn sign(&self, key_type: KeyType, message: &[u8]) -> Result<Signature, CryptoError> {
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

impl FromStr for NodePrivateKey {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_base58(s)
    }
}

/// Base58Check `TokenType::AccountPublic` (`a...`) wrapper around `PublicKey`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AccountPublicKey(pub PublicKey);

impl AccountPublicKey {
    /// Wraps a validated `PublicKey` as an `AccountPublicKey`.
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

    /// Decodes a Base58Check `a...` account public key token.
    pub fn from_base58(encoded: &str) -> Result<Self, CryptoError> {
        let bytes = decode_base58_token(encoded, TokenType::AccountPublic)?;
        Self::from_slice(&bytes)
    }

    /// Encodes this key as a Base58Check `a...` string.
    #[must_use]
    pub fn to_base58(&self) -> String {
        encode_base58_fixed(TokenType::AccountPublic, self.0.as_bytes())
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
    pub fn verify_prefixed(&self, prefix: HashPrefix, chunks: &[&[u8]], sig: &[u8]) -> bool {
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

impl fmt::Display for AccountPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base58())
    }
}

impl fmt::Debug for AccountPublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AccountPublicKey({})", self.to_base58())
    }
}

impl FromStr for AccountPublicKey {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_base58(s)
    }
}

impl Serialize for AccountPublicKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_base58())
        } else {
            self.0.serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for AccountPublicKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            Self::from_base58(&s).map_err(de::Error::custom)
        } else {
            PublicKey::deserialize(deserializer).map(Self)
        }
    }
}

/// Base58Check `TokenType::AccountSecret` (`p...`) wrapper around `SecretKey`.
#[derive(Clone)]
pub struct AccountPrivateKey(SecretKey);

impl fmt::Debug for AccountPrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AccountPrivateKey([REDACTED])")
    }
}

impl AccountPrivateKey {
    /// Wraps a `SecretKey` as an `AccountPrivateKey`.
    #[must_use]
    pub const fn from_secret_key(sk: SecretKey) -> Self {
        Self(sk)
    }

    /// Wraps a 32-byte array as an `AccountPrivateKey`.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(SecretKey::from_bytes(bytes))
    }

    /// Parses a 32-byte slice as an `AccountPrivateKey`.
    pub fn from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        SecretKey::from_slice(slice).map(Self)
    }

    /// Decodes a Base58Check `p...` account secret key token.
    pub fn from_base58(encoded: &str) -> Result<Self, CryptoError> {
        let bytes = decode_base58_token(encoded, TokenType::AccountSecret)?;
        Self::from_slice(&bytes)
    }

    /// Encodes this private key as a Base58Check `AccountSecret` (`p...`) token.
    #[must_use]
    pub fn to_base58(&self) -> String {
        encode_base58_fixed(TokenType::AccountSecret, self.0.as_bytes())
    }

    /// Returns a reference to the underlying `SecretKey`.
    #[must_use]
    pub const fn as_secret_key(&self) -> &SecretKey {
        &self.0
    }

    /// Derives the corresponding `AccountPublicKey` for `key_type`.
    pub fn derive_public_key(&self, key_type: KeyType) -> Result<AccountPublicKey, CryptoError> {
        self.0.derive_public_key(key_type).map(AccountPublicKey)
    }

    /// Signs `message` with `key_type`.
    pub fn sign(&self, key_type: KeyType, message: &[u8]) -> Result<Signature, CryptoError> {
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

impl FromStr for AccountPrivateKey {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_base58(s)
    }
}

/// A 128-bit (16-byte) XRPL `FamilySeed` (`s...`), zeroized on drop and redacted in `Debug`.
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
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(slice);
        Ok(Self(bytes))
    }

    /// Generates a cryptographically random 16-byte seed.
    #[must_use]
    pub fn random() -> Self {
        let mut bytes = [0u8; 16];
        OsRng.fill_bytes(&mut bytes);
        Self(bytes)
    }

    /// Derives a 16-byte seed from a passphrase (`sha512_half(passphrase)[..16]`).
    #[must_use]
    pub fn from_passphrase(passphrase: &str) -> Self {
        let hash = sha512_half(passphrase.as_bytes());
        let mut bytes = [0u8; 16];
        bytes.copy_from_slice(&hash[..16]);
        Self(bytes)
    }

    /// Decodes a Base58Check `FamilySeed` (`s...`) string.
    pub fn from_base58(encoded: &str) -> Result<Self, CryptoError> {
        let bytes = decode_base58_token(encoded, TokenType::FamilySeed)?;
        Self::from_slice(&bytes)
    }

    /// Encodes this seed as a Base58Check `FamilySeed` (`s...`) string.
    #[must_use]
    pub fn to_base58(&self) -> String {
        encode_base58_fixed(TokenType::FamilySeed, &self.0)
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
            KeyType::Ed25519 => Ok(SecretKey::from_bytes(sha512_half(&self.0))),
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
                let mut tweak_bytes = calculate_tweak(generator.as_bytes(), ordinal)?;

                let root_k256 = K256SecretKey::from_slice(root_sk.as_bytes())
                    .map_err(|_| CryptoError::KeyDerivationFailed)?;
                let tweak_k256_res = K256SecretKey::from_slice(&tweak_bytes);
                zeroize_bytes(&mut tweak_bytes);
                let tweak_k256 = tweak_k256_res.map_err(|_| CryptoError::KeyDerivationFailed)?;

                let root_scalar = root_k256.to_nonzero_scalar();
                let tweak_scalar = tweak_k256.to_nonzero_scalar();
                let sum_scalar: Scalar = *root_scalar.as_ref() + *tweak_scalar.as_ref();
                let sum_nz = Option::<NonZeroScalar>::from(NonZeroScalar::new(sum_scalar))
                    .ok_or(CryptoError::KeyDerivationFailed)?;

                let mut raw_sk: [u8; 32] = sum_nz.to_bytes().into();
                let sk = SecretKey::from_bytes(raw_sk);
                zeroize_bytes(&mut raw_sk);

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
    let mut buf = [0u8; 20];
    buf[..16].copy_from_slice(seed);

    for seq in 0..MAX_DERIVATION_ATTEMPTS {
        buf[16..20].copy_from_slice(&seq.to_be_bytes());
        let mut candidate = sha512_half(&buf);
        if K256SigningKey::from_slice(&candidate).is_ok() {
            zeroize_bytes(&mut buf);
            let sk = SecretKey::from_bytes(candidate);
            zeroize_bytes(&mut candidate);
            return Ok(sk);
        }
        zeroize_bytes(&mut candidate);
    }

    zeroize_bytes(&mut buf);
    Err(CryptoError::KeyDerivationFailed)
}

fn calculate_tweak(generator: &[u8; 33], ordinal: u32) -> Result<[u8; 32], CryptoError> {
    let ordinal_be = ordinal.to_be_bytes();
    for subseq in 0..MAX_DERIVATION_ATTEMPTS {
        let subseq_be = subseq.to_be_bytes();
        let mut candidate = sha512_half_chunks(&[generator, &ordinal_be, &subseq_be]);
        if K256SigningKey::from_slice(&candidate).is_ok() {
            return Ok(candidate);
        }
        zeroize_bytes(&mut candidate);
    }
    Err(CryptoError::KeyDerivationFailed)
}
