//! XRPL Base58Check encoding and decoding.

use sha2::{Digest, Sha256};

use crate::error::CryptoError;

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

fn double_sha256_checksum(data: &[u8]) -> [u8; 4] {
    let first = Sha256::digest(data);
    let second = Sha256::digest(first);
    let mut checksum = [0u8; 4];
    checksum.copy_from_slice(&second[..4]);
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
    let mut raw = Vec::with_capacity(1 + payload.len() + 4);
    raw.push(token_type.as_u8());
    raw.extend_from_slice(payload);
    let checksum = double_sha256_checksum(&raw);
    raw.extend_from_slice(&checksum);

    let leading_zeros = raw.iter().take_while(|&&b| b == 0).count();

    // ceil(len * log(256) / log(58)) <= len * 138 / 100 + 1
    let capacity = (raw.len() - leading_zeros) * 138 / 100 + 1;
    let mut digits = vec![0u8; capacity];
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

    let bytes = encoded.as_bytes();
    let leading_zeros = bytes.iter().take_while(|&&b| b == XRPL_ALPHABET[0]).count();

    // floor(len * log(58) / log(256)) + 1 <= len * 733 / 1000 + 1
    let capacity = bytes.len() * 733 / 1000 + 1;
    let mut decoded_tail = vec![0u8; capacity];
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

    let mut raw = Vec::with_capacity(total_len);
    raw.resize(leading_zeros, 0u8);
    raw.extend_from_slice(tail);

    let (body, checksum) = raw.split_at(raw.len() - 4);
    let expected_checksum = double_sha256_checksum(body);
    if checksum != expected_checksum {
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
