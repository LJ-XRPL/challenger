#![doc = include_str!("../README.md")]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod account;
pub mod base58;
pub mod elgamal;
pub mod error;
pub mod hash;
pub mod keys;
#[cfg(feature = "pq")]
pub mod pq;

pub use account::AccountId;
pub use base58::{
    decode_base58_token, encode_base58_token, secret_sha256, TokenType, XRPL_ALPHABET,
};
pub use error::CryptoError;
pub use hash::{
    ripemd160, ripesha, sha256, sha512_backend, sha512_half, sha512_half_chunks,
    sha512_half_prefixed, Hash256, HashPrefix,
};
pub use keys::{
    constant_time_eq, ecdsa_canonicality, AccountPrivateKey, AccountPublicKey, EcdsaCanonicality,
    KeyType, NodePrivateKey, NodePublicKey, PublicKey, SecretKey, Seed, Signature,
};
