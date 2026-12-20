//! A fixed-size Bloom filter over 20-byte keys, five probes a key.
//!
//! Plain Rust: `rustc` compiles this file as it is. Its contracts are the clauses of `BloomSpec`
//! in `lib.rt`, which Rattle proves of these bodies.
//!
//! The filter is a caller-owned byte slice whose length never changes. Probe `i` of a key is the
//! little-endian 32-bit word at bytes `4 * i ..`; a probe `h` is bit `h % 8` of byte
//! `(h / 8) % len`. With the 2 MiB filter of `challenger-archive` (`BLOOM_BYTES`), that is bit
//! `h & BLOOM_MASK`, the same bit that `blooms.rs` sets, when the key is the first 20 bytes of the
//! SHA-256 digest of an account ID. Hashing is the caller's.

use crate::BloomSpec;

/// Probes per key.
pub const PROBES: usize = 5;

/// Bytes per key: `PROBES` 32-bit words.
pub const KEY_BYTES: usize = 20;

/// The filter size that `challenger-archive` uses: 2^24 bits.
pub const BLOOM_BYTES: usize = 2 * 1024 * 1024;

/// The verified Bloom kernel. Its functions are `BloomSpec`'s.
pub struct Bloom;

impl BloomSpec for Bloom {
    fn probe(key: &[u8; 20], i: usize) -> u32 {
        if i >= PROBES {
            return 0;
        }
        let p = i * 4;
        (key[p] as u32) + (key[p + 1] as u32) * 256 + (key[p + 2] as u32) * 65536 + (key[p + 3] as u32) * 16777216
    }

    fn slot(len: usize, hash: u32) -> usize {
        if len == 0 {
            return 0;
        }
        ((hash / 8) as usize) % len
    }

    fn mask(hash: u32) -> u8 {
        1u8 << (hash % 8)
    }

    fn set_bit(bits: &mut [u8], hash: u32) {
        let len = bits.len();
        if len == 0 {
            return;
        }
        let at = Self::slot(len, hash);
        let byte = bits[at];
        bits[at] = byte | Self::mask(hash);
    }

    fn test_bit(bits: &[u8], hash: u32) -> bool {
        let len = bits.len();
        if len == 0 {
            return true;
        }
        let at = Self::slot(len, hash);
        bits[at] & Self::mask(hash) != 0
    }

    fn insert(bits: &mut [u8], key: &[u8; 20]) {
        let mut i: usize = 0;
        while i < PROBES {
            Self::set_bit(bits, Self::probe(key, i));
            i += 1;
        }
    }

    fn contains(bits: &[u8], key: &[u8; 20]) -> bool {
        let mut i: usize = 0;
        while i < PROBES {
            if !Self::test_bit(bits, Self::probe(key, i)) {
                return false;
            }
            i += 1;
        }
        true
    }

    fn union(dst: &mut [u8], src: &[u8]) -> bool {
        let len = dst.len();
        if len != src.len() {
            return false;
        }
        let mut i: usize = 0;
        while i < len {
            let byte = dst[i];
            dst[i] = byte | src[i];
            i += 1;
        }
        true
    }
}
