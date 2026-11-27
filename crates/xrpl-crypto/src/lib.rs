//! XRPL cryptographic primitives compatible with `rippled`.
//!
//! Provides SHA-512Half hashing, canonical `HashPrefix` domain separation tags,
//! XRPL Base58Check encoding/decoding, `AccountId` derivation, and secp256k1 + Ed25519
//! key derivation, signing, and canonical signature verification.

#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod account;
pub mod base58;
pub mod error;
pub mod hash;
pub mod keys;

pub use account::AccountId;
pub use base58::{decode_base58_token, encode_base58_token, TokenType, XRPL_ALPHABET};
pub use error::CryptoError;
pub use hash::{sha512_half, sha512_half_chunks, sha512_half_prefixed, Hash256, HashPrefix};
pub use keys::{
    ecdsa_canonicality, AccountPrivateKey, AccountPublicKey, EcdsaCanonicality, KeyType,
    NodePrivateKey, NodePublicKey, PublicKey, SecretKey, Seed, Signature,
};
