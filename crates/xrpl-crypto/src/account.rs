//! XRPL 20-byte `AccountId` (`RIPEMD160(SHA256(pubkey))`) and Base58Check encoding.

use core::fmt;
use core::ops::Deref;
use core::str::FromStr;

use ripemd::Ripemd160;
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::base58::{decode_base58_token, encode_base58_fixed, TokenType};
use crate::error::CryptoError;

/// A 20-byte XRPL account identifier (`UInt160` / `AccountID`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct AccountId(pub [u8; 20]);

impl AccountId {
    /// The zero account (`0x00..00`, Base58 `"rrrrrrrrrrrrrrrrrrrrrhoLvTp"`), used as the XRP issuer sentinel.
    pub const ZERO: Self = Self([0u8; 20]);

    /// The `noAccount` sentinel (`0x00..01`, Base58 `"rrrrrrrrrrrrrrrrrrrrBZbvji"`).
    pub const NO_ACCOUNT: Self = Self([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);

    /// Wraps a 20-byte array as an `AccountId`.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 20]) -> Self {
        Self(bytes)
    }

    /// Parses an `AccountId` from a byte slice of exact length 20.
    pub fn from_slice(slice: &[u8]) -> Result<Self, CryptoError> {
        if slice.len() != 20 {
            return Err(CryptoError::InvalidLength {
                expected: 20,
                actual: slice.len(),
            });
        }
        let mut bytes = [0u8; 20];
        bytes.copy_from_slice(slice);
        Ok(Self(bytes))
    }

    /// Derives an `AccountId` from a 33-byte public key via `RIPEMD160(SHA256(pk))`.
    #[must_use]
    pub fn from_public_key(public_key: &[u8; 33]) -> Self {
        let sha = Sha256::digest(public_key);
        let ripe = Ripemd160::digest(sha);
        let mut bytes = [0u8; 20];
        bytes.copy_from_slice(&ripe);
        Self(bytes)
    }

    /// Decodes a classic `r...` XRPL Base58Check address into an `AccountId`.
    pub fn from_base58(encoded: &str) -> Result<Self, CryptoError> {
        let bytes = decode_base58_token(encoded, TokenType::AccountId)?;
        Self::from_slice(&bytes)
    }

    /// Encodes this `AccountId` as a classic `r...` XRPL Base58Check address.
    #[must_use]
    pub fn to_base58(&self) -> String {
        encode_base58_fixed(TokenType::AccountId, &self.0)
    }

    /// Returns the underlying 20-byte array reference.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 20] {
        &self.0
    }

    /// Returns `true` if all 20 bytes are zero.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.0 == [0u8; 20]
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base58())
    }
}

impl fmt::Debug for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AccountId({})", self.to_base58())
    }
}

impl FromStr for AccountId {
    type Err = CryptoError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_base58(s)
    }
}

impl AsRef<[u8]> for AccountId {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl AsRef<[u8; 20]> for AccountId {
    fn as_ref(&self) -> &[u8; 20] {
        &self.0
    }
}

impl Deref for AccountId {
    type Target = [u8; 20];

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl From<[u8; 20]> for AccountId {
    fn from(bytes: [u8; 20]) -> Self {
        Self(bytes)
    }
}

impl From<AccountId> for [u8; 20] {
    fn from(id: AccountId) -> Self {
        id.0
    }
}

impl TryFrom<&[u8]> for AccountId {
    type Error = CryptoError;

    fn try_from(slice: &[u8]) -> Result<Self, Self::Error> {
        Self::from_slice(slice)
    }
}

impl Serialize for AccountId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.serialize_str(&self.to_base58())
        } else {
            self.0.serialize(serializer)
        }
    }
}

impl<'de> Deserialize<'de> for AccountId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        if deserializer.is_human_readable() {
            let s = String::deserialize(deserializer)?;
            Self::from_base58(&s).map_err(de::Error::custom)
        } else {
            let bytes = <[u8; 20]>::deserialize(deserializer)?;
            Ok(Self(bytes))
        }
    }
}
