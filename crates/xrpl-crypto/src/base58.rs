//! XRPL Base58Check encoding and decoding.

use core::ops::{Deref, DerefMut};

use sha2::{Digest, Sha256};

use crate::error::CryptoError;
use crate::keys::{ct_eq, zeroize_bytes, Zeroizing};

/// Heap byte buffer zeroized on drop (including early error returns) so intermediate
/// Base58Check buffers never retain secret key or seed material after free.
struct ZeroizeVec(Vec<u8>);

impl Deref for ZeroizeVec {
    type Target = Vec<u8>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for ZeroizeVec {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for ZeroizeVec {
    fn drop(&mut self) {
        k256::elliptic_curve::zeroize::Zeroize::zeroize(&mut self.0);
    }
}

/// Canonical XRPL Base58 alphabet (`'r'` represents digit `0`).
pub const XRPL_ALPHABET: &[u8; 58] = b"rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";

const MAX_PAYLOAD_LEN: usize = 64;
const MAX_ENCODED_LEN: usize = 128;

const REVERSE_LUT: [i8; 256] = {
    let mut table = [-1i8; 256];
    let mut i = 0usize;
    while i < 58 {
        table[XRPL_ALPHABET[i] as usize] = i as i8;
        i += 1;
    }
    table
};

/// XRPL Base58Check token version prefixes (`tokens.h`).
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TokenType {
    /// `0x00` — Classic XRPL account address (`r...`, 20-byte payload).
    AccountId = 0x00,
    /// `0x1C` — Node / validator public key (`n9...` / `nH...`, 33-byte payload).
    NodePublic = 0x1C,
    /// `0x20` — Node / validator private key (`p...`, 32-byte payload).
    NodePrivate = 0x20,
    /// `0x21` — Family seed (`s...`, 16-byte payload).
    FamilySeed = 0x21,
    /// `0x22` — Account secret key (`p...`, 32-byte payload).
    AccountSecret = 0x22,
    /// `0x23` — Account public key (`a...`, 33-byte payload).
    AccountPublic = 0x23,
}

impl TokenType {
    /// Returns the raw 1-byte version prefix.
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

struct ZeroizeSha256(Sha256);

impl Drop for ZeroizeSha256 {
    fn drop(&mut self) {
        // SAFETY: `Sha256` (`CoreWrapper<CtVariableCoreWrapper<Sha256VarCore, U32>>`) is a flat
        // POD struct of integer state, byte block buffer, cursor, and `PhantomData` where
        // all-zero bytes are valid and no destructor invariants exist.
        unsafe { k256::elliptic_curve::zeroize::zeroize_flat_type(&mut self.0) };
    }
}

/// Computes the SHA-256 digest of `data` while zeroizing the directly controlled
/// `Sha256` hasher state and temporary digest buffer before returning.
#[must_use]
pub fn secret_sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = ZeroizeSha256(Sha256::new());
    hasher.0.update(data);
    let mut digest = hasher.0.finalize_reset();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    zeroize_bytes(&mut digest);
    out
}

fn double_sha256_checksum(data: &[u8]) -> Zeroizing<[u8; 4]> {
    let mut hasher = ZeroizeSha256(Sha256::new());
    hasher.0.update(data);
    let mut first = hasher.0.finalize_reset();
    hasher.0.update(first);
    zeroize_bytes(&mut first);
    let mut second = hasher.0.finalize_reset();
    let mut checksum = Zeroizing::new([0u8; 4]);
    checksum.copy_from_slice(&second[..4]);
    zeroize_bytes(&mut second);
    checksum
}

/// Encodes `payload` with `token_type` prefix and a 4-byte double-SHA256 checksum
/// using the XRPL Base58 alphabet.
pub fn encode_base58_token(token_type: TokenType, payload: &[u8]) -> Result<String, CryptoError> {
    if payload.is_empty() {
        return Err(CryptoError::InputTooSmall);
    }
    if payload.len() > MAX_PAYLOAD_LEN {
        return Err(CryptoError::InputTooLarge);
    }
    Ok(encode_base58_unchecked_bounds(token_type, payload))
}

/// Encodes a fixed-size payload whose length is known at compile time (`1 <= N <= 64`).
pub(crate) fn encode_base58_fixed<const N: usize>(
    token_type: TokenType,
    payload: &[u8; N],
) -> String {
    const {
        assert!(N >= 1 && N <= MAX_PAYLOAD_LEN);
    }
    encode_base58_unchecked_bounds(token_type, payload)
}

fn encode_base58_unchecked_bounds(token_type: TokenType, payload: &[u8]) -> String {
    let mut raw = ZeroizeVec(Vec::with_capacity(1 + payload.len() + 4));
    raw.push(token_type.as_u8());
    raw.extend_from_slice(payload);
    let checksum = double_sha256_checksum(&raw);
    raw.extend_from_slice(&*checksum);

    #[cfg(feature = "rattle-native")]
    if token_type == TokenType::AccountId {
        if let Ok(raw25) = <[u8; 25]>::try_from(raw.as_slice()) {
            let (buf, count) = xrpl_ffi_rattle_bridge::base58_encode_address(&raw25);
            // `base58_encode_address` is proved to emit only ASCII bytes in `XRPL_ALPHABET`.
            return String::from_utf8(buf[..count].to_vec())
                .expect("XRPL Base58 alphabet is pure ASCII");
        }
    }

    let leading_zeros = raw.iter().take_while(|&&b| b == 0).count();

    // ceil(len * log(256) / log(58)) <= len * 138 / 100 + 1
    let capacity = (raw.len() - leading_zeros) * 138 / 100 + 1;
    let mut digits = ZeroizeVec(vec![0u8; capacity]);
    let mut active_len = 0usize;

    for &byte in &raw[leading_zeros..] {
        let mut carry = u32::from(byte);
        let mut i = 0usize;
        while i < active_len || carry != 0 {
            let idx = capacity - 1 - i;
            carry += 256 * u32::from(digits[idx]);
            digits[idx] = (carry % 58) as u8;
            carry /= 58;
            i += 1;
        }
        active_len = i;
    }

    let first_non_zero = digits.iter().position(|&d| d != 0).unwrap_or(digits.len());

    let mut out = String::with_capacity(leading_zeros + (digits.len() - first_non_zero));
    for _ in 0..leading_zeros {
        out.push(XRPL_ALPHABET[0] as char);
    }
    for &d in &digits[first_non_zero..] {
        out.push(XRPL_ALPHABET[usize::from(d)] as char);
    }
    out
}

/// Decodes an XRPL Base58Check string, verifying its checksum and expected `TokenType` prefix.
pub fn decode_base58_token(
    encoded: &str,
    expected_type: TokenType,
) -> Result<Vec<u8>, CryptoError> {
    if encoded.is_empty() {
        return Err(CryptoError::InputTooSmall);
    }
    if encoded.len() > MAX_ENCODED_LEN {
        return Err(CryptoError::InputTooLarge);
    }

    #[cfg(feature = "rattle-native")]
    if expected_type == TokenType::AccountId {
        if let Some(raw25) = xrpl_ffi_rattle_bridge::base58_decode_address(encoded.as_bytes()) {
            let expected_checksum = double_sha256_checksum(&raw25[..21]);
            if !ct_eq(&raw25[21..25], &*expected_checksum) {
                return Err(CryptoError::InvalidBase58Checksum);
            }
            if raw25[0] != expected_type.as_u8() {
                return Err(CryptoError::InvalidTokenPrefix {
                    expected: expected_type.as_u8(),
                    actual: raw25[0],
                });
            }
            return Ok(raw25[1..21].to_vec());
        }
    }

    let bytes = encoded.as_bytes();
    let leading_zeros = bytes.iter().take_while(|&&b| b == XRPL_ALPHABET[0]).count();

    // floor(len * log(58) / log(256)) + 1 <= len * 733 / 1000 + 1
    let capacity = bytes.len() * 733 / 1000 + 1;
    let mut decoded_tail = ZeroizeVec(vec![0u8; capacity]);
    let mut active_len = 0usize;

    for &ch in &bytes[leading_zeros..] {
        let digit = REVERSE_LUT[usize::from(ch)];
        if digit < 0 {
            return Err(CryptoError::InvalidBase58Char);
        }
        let mut carry = digit as u32;
        let mut i = 0usize;
        while i < active_len || carry != 0 {
            let idx = capacity - 1 - i;
            carry += 58 * u32::from(decoded_tail[idx]);
            decoded_tail[idx] = (carry & 0xFF) as u8;
            carry >>= 8;
            i += 1;
        }
        active_len = i;
    }

    let first_non_zero = decoded_tail
        .iter()
        .position(|&b| b != 0)
        .unwrap_or(decoded_tail.len());

    let tail = &decoded_tail[first_non_zero..];
    let total_len = leading_zeros + tail.len();
    if total_len < 6 {
        return Err(CryptoError::InputTooSmall);
    }

    let mut raw = ZeroizeVec(Vec::with_capacity(total_len));
    raw.resize(leading_zeros, 0u8);
    raw.extend_from_slice(tail);

    let (body, checksum) = raw.split_at(raw.len() - 4);
    let expected_checksum = double_sha256_checksum(body);
    if !ct_eq(checksum, &*expected_checksum) {
        return Err(CryptoError::InvalidBase58Checksum);
    }

    if body[0] != expected_type.as_u8() {
        return Err(CryptoError::InvalidTokenPrefix {
            expected: expected_type.as_u8(),
            actual: body[0],
        });
    }

    let payload = &body[1..];
    if payload.len() > MAX_PAYLOAD_LEN {
        return Err(CryptoError::InputTooLarge);
    }

    Ok(payload.to_vec())
}
