//! Small shared helpers: nibble math, hex, little-endian encode/decode.

use std::io;
use std::path::Path;

use crate::Key;

/// Removes `path` if it exists; ignores `NotFound`.
pub(crate) fn remove_if_exists(path: &Path) -> io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Upper-case hex of a byte slice (used in error messages only).
pub(crate) fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0F) as usize] as char);
    }
    out
}

/// The 4-bit branch of `key` at nibble position `depth` (`0..64`).
#[inline]
pub(crate) fn nibble(key: &Key, depth: usize) -> usize {
    let b = key[depth >> 1];
    if depth & 1 == 0 {
        (b >> 4) as usize
    } else {
        (b & 0x0F) as usize
    }
}

/// Number of leading nibbles `a` and `b` have in common (`64` if equal).
#[inline]
pub(crate) fn common_nibbles(a: &Key, b: &Key) -> usize {
    for i in 0..32 {
        let x = a[i] ^ b[i];
        if x != 0 {
            return i * 2 + usize::from(x & 0xF0 == 0);
        }
    }
    64
}

/// `key` with every nibble at position `>= depth` cleared.
#[inline]
pub(crate) fn mask_key(depth: usize, key: &Key) -> Key {
    let depth = depth.min(64);
    let mut out = [0u8; 32];
    let full = depth / 2;
    out[..full].copy_from_slice(&key[..full]);
    if depth % 2 == 1 {
        out[full] = key[full] & 0xF0;
    }
    out
}

/// Sets nibble `depth` of `key` to `value`.
#[inline]
pub(crate) fn set_nibble(key: &mut Key, depth: usize, value: usize) {
    let i = depth >> 1;
    if depth & 1 == 0 {
        key[i] = (key[i] & 0x0F) | ((value as u8) << 4);
    } else {
        key[i] = (key[i] & 0xF0) | (value as u8);
    }
}

#[inline]
pub(crate) fn le_u16(b: &[u8]) -> u16 {
    u16::from_le_bytes([b[0], b[1]])
}

#[inline]
pub(crate) fn le_u32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

#[inline]
pub(crate) fn le_u64(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// Append-only little-endian encoder.
#[derive(Default)]
pub(crate) struct Enc(pub Vec<u8>);

impl Enc {
    pub(crate) fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    pub(crate) fn u32(&mut self, v: u32) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub(crate) fn u64(&mut self, v: u64) {
        self.0.extend_from_slice(&v.to_le_bytes());
    }
    pub(crate) fn bytes(&mut self, v: &[u8]) {
        self.0.extend_from_slice(v);
    }
    pub(crate) fn var_bytes(&mut self, v: &[u8]) {
        self.u32(v.len() as u32);
        self.bytes(v);
    }
    pub(crate) fn u32s(&mut self, v: &[u32]) {
        self.u32(v.len() as u32);
        for x in v {
            self.u32(*x);
        }
    }
}

/// Bounds-checked little-endian decoder; every getter returns `None` past the end.
pub(crate) struct Dec<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Dec<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }
    pub(crate) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        if end > self.buf.len() {
            return None;
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Some(s)
    }
    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.take(1).map(|b| b[0])
    }
    pub(crate) fn u32(&mut self) -> Option<u32> {
        self.take(4).map(le_u32)
    }
    pub(crate) fn u64(&mut self) -> Option<u64> {
        self.take(8).map(le_u64)
    }
    pub(crate) fn key(&mut self) -> Option<Key> {
        self.take(32).map(|b| b.try_into().expect("32 bytes"))
    }
    pub(crate) fn var_bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    pub(crate) fn u32s(&mut self) -> Option<Vec<u32>> {
        let n = self.u32()? as usize;
        let raw = self.take(n.checked_mul(4)?)?;
        Some(
            raw.as_chunks::<4>()
                .0
                .iter()
                .map(|c| u32::from_le_bytes(*c))
                .collect(),
        )
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.pos == self.buf.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nibble_helpers() {
        let mut k = [0u8; 32];
        k[0] = 0xAB;
        k[31] = 0xCD;
        assert_eq!(nibble(&k, 0), 0xA);
        assert_eq!(nibble(&k, 1), 0xB);
        assert_eq!(nibble(&k, 62), 0xC);
        assert_eq!(nibble(&k, 63), 0xD);
        let mut j = k;
        assert_eq!(common_nibbles(&k, &j), 64);
        j[31] = 0xCE;
        assert_eq!(common_nibbles(&k, &j), 63);
        j[31] = 0xDD;
        assert_eq!(common_nibbles(&k, &j), 62);
        j[0] = 0xAC;
        assert_eq!(common_nibbles(&k, &j), 1);
        j[0] = 0x1B;
        assert_eq!(common_nibbles(&k, &j), 0);
        assert_eq!(mask_key(1, &k)[0], 0xA0);
        assert_eq!(mask_key(2, &k)[0], 0xAB);
        assert_eq!(mask_key(63, &k)[31], 0xC0);
        assert_eq!(mask_key(64, &k), k);
        let mut m = [0u8; 32];
        set_nibble(&mut m, 0, 0xA);
        set_nibble(&mut m, 1, 0xB);
        set_nibble(&mut m, 63, 0xD);
        assert_eq!(m[0], 0xAB);
        assert_eq!(m[31], 0x0D);
        assert_eq!(hex(&[0x0A, 0xFF]), "0AFF");
    }

    #[test]
    fn enc_dec_roundtrip() {
        let mut e = Enc::default();
        e.u8(7);
        e.u32(0xDEAD_BEEF);
        e.u64(u64::MAX - 1);
        e.var_bytes(b"hello");
        e.u32s(&[1, 2, 3]);
        let mut d = Dec::new(&e.0);
        assert_eq!(d.u8(), Some(7));
        assert_eq!(d.u32(), Some(0xDEAD_BEEF));
        assert_eq!(d.u64(), Some(u64::MAX - 1));
        assert_eq!(d.var_bytes(), Some(&b"hello"[..]));
        assert_eq!(d.u32s(), Some(vec![1, 2, 3]));
        assert!(d.is_empty());
        assert_eq!(d.u8(), None);
    }
}
