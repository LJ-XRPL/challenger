//! Small shared helpers: types, PRNG, nibble math, CLI argument parsing.

use std::collections::BTreeMap;

pub type Key = [u8; 32];
pub type Hash = [u8; 32];
pub const ZERO: Hash = [0u8; 32];

/// SplitMix64: tiny deterministic PRNG so every engine sees the same workload.
#[derive(Clone)]
pub struct Rng(pub u64);

impl Rng {
    pub fn new(seed: u64) -> Self {
        Self(seed)
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    /// Uniform in 0..n (n > 0).
    pub fn below(&mut self, n: u64) -> u64 {
        ((self.next_u64() as u128 * n as u128) >> 64) as u64
    }
    pub fn key(&mut self) -> Key {
        let mut k = [0u8; 32];
        for c in k.chunks_mut(8) {
            c.copy_from_slice(&self.next_u64().to_be_bytes());
        }
        k
    }
    pub fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            let j = self.below(i as u64 + 1) as usize;
            v.swap(i, j);
        }
    }
}

/// Branch (nibble) of `key` at tree depth `depth` (0..64).
#[inline]
pub fn nibble(key: &Key, depth: usize) -> usize {
    let b = key[depth / 2];
    if depth.is_multiple_of(2) {
        (b >> 4) as usize
    } else {
        (b & 0x0F) as usize
    }
}

/// Number of leading nibbles two keys share (0..=64).
#[inline]
pub fn common_nibbles(a: &Key, b: &Key) -> usize {
    for i in 0..32 {
        let x = a[i] ^ b[i];
        if x != 0 {
            return i * 2 + if x & 0xF0 == 0 { 1 } else { 0 };
        }
    }
    64
}

pub fn hex_upper(b: &[u8]) -> String {
    hex::encode_upper(b)
}

/// `--name value` / `--flag` command-line options.
pub struct Args {
    pub map: BTreeMap<String, String>,
}

impl Args {
    pub fn parse(args: &[String]) -> Result<Self, String> {
        let mut map = BTreeMap::new();
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            let Some(name) = a.strip_prefix("--") else {
                return Err(format!("unexpected argument `{a}`"));
            };
            if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                map.insert(name.to_owned(), args[i + 1].clone());
                i += 2;
            } else {
                map.insert(name.to_owned(), "true".to_owned());
                i += 1;
            }
        }
        Ok(Self { map })
    }
    pub fn opt(&self, name: &str) -> Option<&str> {
        self.map.get(name).map(String::as_str)
    }
    pub fn req(&self, name: &str) -> Result<&str, String> {
        self.opt(name)
            .ok_or_else(|| format!("missing required option --{name}"))
    }
    pub fn flag(&self, name: &str) -> bool {
        self.map.contains_key(name)
    }
    pub fn num<T: std::str::FromStr>(&self, name: &str, default: T) -> Result<T, String> {
        match self.opt(name) {
            None => Ok(default),
            Some(v) => v
                .replace('_', "")
                .parse::<T>()
                .map_err(|_| format!("bad value for --{name}: `{v}`")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nibbles_and_common_prefix() {
        let mut a = [0u8; 32];
        a[0] = 0xAB;
        a[1] = 0xCD;
        assert_eq!(nibble(&a, 0), 0xA);
        assert_eq!(nibble(&a, 1), 0xB);
        assert_eq!(nibble(&a, 3), 0xD);
        let mut b = a;
        assert_eq!(common_nibbles(&a, &b), 64);
        b[1] = 0xCE;
        assert_eq!(common_nibbles(&a, &b), 3);
        b[1] = 0xDD;
        assert_eq!(common_nibbles(&a, &b), 2);
        b[31] ^= 1;
        b[1] = 0xCD;
        assert_eq!(common_nibbles(&a, &b), 63);
    }

    #[test]
    fn rng_is_deterministic() {
        let mut a = Rng::new(7);
        let mut b = Rng::new(7);
        for _ in 0..100 {
            assert_eq!(a.next_u64(), b.next_u64());
            assert!(a.below(10) < 10);
            b.below(10);
        }
    }
}
