//! Post-quantum cryptography for Challenger (`--features pq`): NIST FIPS 204 `ML-DSA-44`
//! (CRYSTALS-Dilithium2, matching XRPL AlphaNet's `Quantum` amendment) with boxed key storage
//! (zero classical struct bloat), zeroized secret keys, and a bounded verification key cache.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use fips204::ml_dsa_44::{PrivateKey as FipsPrivateKey, PublicKey as FipsPublicKey};
use fips204::traits::{KeyGen, SerDes, Signer as _, Verifier as _};
use rand::rngs::OsRng;
use rand::RngCore;

use crate::account::AccountId;
use crate::error::CryptoError;
use crate::hash::{ripesha, sha512_half, HashPrefix};
use crate::keys::{zeroize_bytes, PublicKey, Signature, Zeroizing};

/// 1-byte XRPL wire prefix identifying a NIST FIPS 204 `ML-DSA-44` public key (`0xD1`).
pub const ML_DSA_44_PREFIX: u8 = 0xD1;
/// Raw FIPS 204 `ML-DSA-44` public key byte length (`1,312` bytes).
pub const ML_DSA_44_PK_RAW_LEN: usize = 1312;
/// Wire-encoded `ML-DSA-44` public key length (`0xD1 || 1,312B = 1,313` bytes).
pub const ML_DSA_44_PK_WIRE_LEN: usize = 1 + ML_DSA_44_PK_RAW_LEN;
/// Raw FIPS 204 `ML-DSA-44` secret key byte length (`2,560` bytes).
pub const ML_DSA_44_SK_LEN: usize = 2560;
/// Raw FIPS 204 `ML-DSA-44` signature byte length (`2,420` bytes).
pub const ML_DSA_44_SIG_LEN: usize = 2420;
/// Domain separation context string passed to FIPS 204 `ML-DSA-44` (`XRPL-PQ-v1`).
const ML_DSA_CTX: &[u8] = b"XRPL-PQ-v1";

/// Supported post-quantum signature algorithms (crypto-agile prefix dispatch).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PqAlgorithm {
    /// NIST FIPS 204 `ML-DSA-44` (prefix `0xD1`, 1,313 B wire pubkey, 2,420 B signature).
    MlDsa44,
}

/// Heap-boxed NIST FIPS 204 `ML-DSA-44` public key (`0xD1 || 1,312B`).
///
/// Boxed so `size_of::<PqPublicKey>() == 8` bytes and `AnyPublicKey` never bloats classical
/// L1/L2 cache lines.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct PqPublicKey(Box<[u8; ML_DSA_44_PK_WIRE_LEN]>);

impl std::fmt::Debug for PqPublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "PqPublicKey(ML-DSA-44, {}..)",
            hex::encode_upper(&self.0[..8])
        )
    }
}

impl PqPublicKey {
    /// Fast prefix + length check without full lattice decoding.
    #[must_use]
    pub const fn is_pq_wire_key(slice: &[u8]) -> bool {
        slice.len() == ML_DSA_44_PK_WIRE_LEN && slice[0] == ML_DSA_44_PREFIX
    }

    /// Parses and validates a `1,313`-byte wire-encoded `ML-DSA-44` public key (`0xD1 || 1,312B`).
    pub fn from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        if slice.len() != ML_DSA_44_PK_WIRE_LEN {
            return Err(CryptoError::InvalidLength {
                expected: ML_DSA_44_PK_WIRE_LEN,
                actual: slice.len(),
            });
        }
        if slice[0] != ML_DSA_44_PREFIX {
            return Err(CryptoError::InvalidPublicKey);
        }
        let mut raw = [0u8; ML_DSA_44_PK_RAW_LEN];
        raw.copy_from_slice(&slice[1..]);
        // Validate canonical FIPS 204 public key encoding.
        FipsPublicKey::try_from_bytes(raw).map_err(|_| CryptoError::InvalidPublicKey)?;
        let mut wire = Box::new([0u8; ML_DSA_44_PK_WIRE_LEN]);
        wire.copy_from_slice(slice);
        Ok(Self(wire))
    }

    /// Returns the `1,313`-byte wire encoding (`0xD1 || raw_pk`).
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0[..]
    }

    /// Returns the algorithm tag for this public key.
    #[must_use]
    pub const fn algorithm(&self) -> PqAlgorithm {
        PqAlgorithm::MlDsa44
    }

    /// Derives the standard 20-byte XRPL `AccountId` (`RIPEMD160(SHA256(wire_pk))`).
    ///
    /// Produces a normal XRPL `r...` address, enabling seamless `SetRegularKey` migration.
    #[must_use]
    pub fn account_id(&self) -> AccountId {
        AccountId(ripesha(&self.0[..]))
    }

    fn to_fips_pk(&self) -> Option<FipsPublicKey> {
        let mut raw = [0u8; ML_DSA_44_PK_RAW_LEN];
        raw.copy_from_slice(&self.0[1..]);
        FipsPublicKey::try_from_bytes(raw).ok()
    }

    /// Verifies a `2,420`-byte FIPS 204 `ML-DSA-44` signature over `prefix || chunks`.
    #[must_use]
    pub fn verify_prefixed(&self, prefix: HashPrefix, chunks: &[&[u8]], sig: &[u8]) -> bool {
        let Ok(sig_arr): Result<[u8; ML_DSA_44_SIG_LEN], _> = sig.try_into() else {
            return false;
        };
        let Some(pk) = self.to_fips_pk() else {
            return false;
        };
        let msg = concat_prefixed(prefix, chunks);
        pk.verify(&msg, &sig_arr, ML_DSA_CTX)
    }
}

/// Heap-boxed NIST FIPS 204 `ML-DSA-44` secret key (`2,560` bytes), zeroized on drop via `fips204`'s `ZeroizeOnDrop`.
pub struct PqSecretKey(Box<FipsPrivateKey>);

impl std::fmt::Debug for PqSecretKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PqSecretKey([REDACTED])")
    }
}

impl PqSecretKey {
    /// Signs `prefix || chunks` deterministically with FIPS 204 `ML-DSA-44`.
    pub fn sign_prefixed(
        &self,
        prefix: HashPrefix,
        chunks: &[&[u8]],
    ) -> Result<Signature, CryptoError> {
        let msg = concat_prefixed(prefix, chunks);
        let sig = self
            .0
            .try_sign_with_seed(&[0u8; 32], &msg, ML_DSA_CTX)
            .map_err(|_| CryptoError::InvalidSecretKey)?;
        Ok(Signature::from_bytes(sig.to_vec()))
    }
}

/// A NIST FIPS 204 `ML-DSA-44` keypair.
pub struct PqKeyPair {
    /// Public key (`0xD1 || 1,312B`).
    pub public: PqPublicKey,
    /// Secret key (`2,560B`, zeroized on drop).
    pub secret: PqSecretKey,
}

impl PqKeyPair {
    /// Generates a fresh `ML-DSA-44` keypair using OS cryptographic randomness.
    pub fn generate() -> Result<Self, CryptoError> {
        let mut seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *seed);
        Ok(Self::from_seed_ref(&seed))
    }

    /// Deterministically derives an `ML-DSA-44` keypair from a 32-byte seed (`FIPS 204 KeyGen_internal`).
    pub fn from_seed(mut seed: [u8; 32]) -> Result<Self, CryptoError> {
        struct WipeOnDrop<'a>(&'a mut [u8; 32]);
        impl Drop for WipeOnDrop<'_> {
            fn drop(&mut self) {
                zeroize_bytes(self.0);
            }
        }
        let seed_guard = WipeOnDrop(&mut seed);
        Ok(Self::from_seed_ref(seed_guard.0))
    }

    fn from_seed_ref(seed: &[u8; 32]) -> Self {
        let (pk, sk) = fips204::ml_dsa_44::KG::keygen_from_seed(seed);
        let pk_raw = pk.into_bytes();
        let mut wire = Box::new([0u8; ML_DSA_44_PK_WIRE_LEN]);
        wire[0] = ML_DSA_44_PREFIX;
        wire[1..].copy_from_slice(&pk_raw);
        Self {
            public: PqPublicKey(wire),
            secret: PqSecretKey(Box::new(sk)),
        }
    }
}

/// Unified crypto-agile public key (`Classical` 33B or boxed `Pq` 8B pointer).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum AnyPublicKey {
    /// Classical 33-byte secp256k1 or Ed25519 public key.
    Classical(PublicKey),
    /// Post-quantum `ML-DSA-44` public key (`Box`ed to prevent classical struct bloat).
    Pq(PqPublicKey),
}

impl AnyPublicKey {
    /// Parses either a 33-byte classical key or a `1,313`-byte `0xD1` `ML-DSA-44` key.
    pub fn from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        if PqPublicKey::is_pq_wire_key(slice) {
            Ok(Self::Pq(PqPublicKey::from_slice(slice)?))
        } else {
            Ok(Self::Classical(PublicKey::from_slice(slice)?))
        }
    }

    /// Returns `true` if this key is post-quantum.
    #[must_use]
    pub const fn is_pq(&self) -> bool {
        matches!(self, Self::Pq(_))
    }

    /// Derives the standard 20-byte XRPL `AccountId`.
    #[must_use]
    pub fn account_id(&self) -> AccountId {
        match self {
            Self::Classical(pk) => pk.account_id(),
            Self::Pq(pk) => pk.account_id(),
        }
    }

    /// Verifies `sig` over `prefix || chunks`.
    #[must_use]
    pub fn verify_prefixed(&self, prefix: HashPrefix, chunks: &[&[u8]], sig: &[u8]) -> bool {
        match self {
            Self::Classical(pk) => pk.verify_prefixed(prefix, chunks, sig),
            Self::Pq(pk) => pk.verify_prefixed(prefix, chunks, sig),
        }
    }
}

/// Bounded thread-safe cache of parsed `ML-DSA-44` verifying keys keyed by `sha512_half(wire_pk)`.
#[derive(Clone)]
pub struct PqVerifyCache {
    max_entries: usize,
    inner: Arc<RwLock<HashMap<[u8; 32], Arc<FipsPublicKey>>>>,
}

impl std::fmt::Debug for PqVerifyCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqVerifyCache")
            .field("max_entries", &self.max_entries)
            .finish()
    }
}

impl PqVerifyCache {
    /// Creates a new cache holding up to `max_entries` parsed `ML-DSA-44` keys.
    #[must_use]
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(16),
            inner: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Verifies a prefixed `ML-DSA-44` signature using the cached parsed key.
    #[must_use]
    pub fn verify_prefixed(
        &self,
        wire_pk: &[u8],
        prefix: HashPrefix,
        chunks: &[&[u8]],
        sig: &[u8],
    ) -> bool {
        if !PqPublicKey::is_pq_wire_key(wire_pk) {
            return false;
        }
        let Ok(sig_arr): Result<[u8; ML_DSA_44_SIG_LEN], _> = sig.try_into() else {
            return false;
        };
        let key_hash = sha512_half(wire_pk);
        let cached = self
            .inner
            .read()
            .ok()
            .and_then(|g| g.get(&key_hash).cloned());
        let was_cached = cached.is_some();
        let pk = match cached {
            Some(pk) => pk,
            None => {
                let mut raw = [0u8; ML_DSA_44_PK_RAW_LEN];
                raw.copy_from_slice(&wire_pk[1..]);
                let Ok(parsed) = FipsPublicKey::try_from_bytes(raw) else {
                    return false;
                };
                Arc::new(parsed)
            }
        };
        let msg = concat_prefixed(prefix, chunks);
        let valid = pk.verify(&msg, &sig_arr, ML_DSA_CTX);
        if valid && !was_cached {
            if let Ok(mut g) = self.inner.write() {
                if g.len() >= self.max_entries {
                    g.clear();
                }
                g.insert(key_hash, pk);
            }
        }
        valid
    }

    /// Verifies a batch of `(wire_pk, prefix, payload, sig)` items in parallel across `threads` OS threads.
    #[must_use]
    pub fn verify_batch_parallel(
        &self,
        items: &[(&[u8], HashPrefix, &[u8], &[u8])],
        threads: usize,
    ) -> Vec<bool> {
        let n = items.len();
        if n == 0 {
            return Vec::new();
        }
        let workers = threads.clamp(1, n);
        let chunk_size = n.div_ceil(workers);
        let mut results = vec![false; n];
        std::thread::scope(|s| {
            for (chunk_items, chunk_out) in
                items.chunks(chunk_size).zip(results.chunks_mut(chunk_size))
            {
                s.spawn(move || {
                    for ((pk, prefix, payload, sig), out) in
                        chunk_items.iter().zip(chunk_out.iter_mut())
                    {
                        *out = self.verify_prefixed(pk, *prefix, &[payload], sig);
                    }
                });
            }
        });
        results
    }
}

fn concat_prefixed(prefix: HashPrefix, chunks: &[&[u8]]) -> Vec<u8> {
    let total: usize = 4 + chunks.iter().map(|c| c.len()).sum::<usize>();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(&prefix.as_bytes());
    for c in chunks {
        out.extend_from_slice(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verify_cache_does_not_insert_unverified_keys() {
        let cache = PqVerifyCache::new(16);
        let kp = PqKeyPair::from_seed([0x42; 32]).expect("keygen");
        let msg = b"legitimate-tx";
        let sig = kp
            .secret
            .sign_prefixed(HashPrefix::TxSign, &[msg])
            .expect("sign");
        assert!(cache.verify_prefixed(
            kp.public.as_bytes(),
            HashPrefix::TxSign,
            &[msg],
            sig.as_bytes()
        ));

        let legit_hash = sha512_half(kp.public.as_bytes());
        let zero_sig = [0u8; ML_DSA_44_SIG_LEN];
        let mut fake_pk = [0u8; ML_DSA_44_PK_WIRE_LEN];
        for i in 0u8..32 {
            OsRng.fill_bytes(&mut fake_pk[1..]);
            fake_pk[0] = ML_DSA_44_PREFIX;
            fake_pk[1] = i;
            assert!(!cache.verify_prefixed(&fake_pk, HashPrefix::TxSign, &[msg], &zero_sig));
        }

        let guard = cache.inner.read().expect("cache lock");
        assert_eq!(guard.len(), 1);
        assert!(guard.contains_key(&legit_hash));
    }
}
