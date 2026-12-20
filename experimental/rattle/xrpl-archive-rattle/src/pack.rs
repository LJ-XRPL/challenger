//! Header framing and segment ranges of a Lakehouse pack (`XRPP` container).
//!
//! Plain Rust: `rustc` compiles this file as it is. Its contracts are the clauses of `PackSpec`
//! in `lib.rt`, which Rattle proves of these bodies.
//!
//! The header is the first 20 bytes of the container that `challenger-archive`'s
//! `parse_xrpp_directory` reads: `XRPP`, a little-endian `u16` version (1), two reserved bytes
//! (0), then the first ledger sequence, the last ledger sequence and the segment count, each a
//! little-endian `u32`. A pack's segment table is given as two slices of equal length: each
//! segment's first sequence and its ledger count.

use crate::PackSpec;

/// Bytes of a pack header.
pub const PACK_HEADER_LEN: usize = 20;

/// The container version that is understood.
pub const PACK_VERSION: u8 = 1;

/// The fields of a pack header.
#[derive(Clone, Copy)]
pub struct PackHeader {
    /// First ledger sequence of the pack.
    pub first: u32,
    /// Last ledger sequence of the pack, inclusive.
    pub last: u32,
    /// Number of segments.
    pub segments: u32,
}

/// The verified pack kernel. Its functions are `PackSpec`'s.
pub struct Packs;

impl PackSpec for Packs {
    fn le_byte(value: u32, k: u8) -> u8 {
        if k == 0 {
            (value % 256) as u8
        } else if k == 1 {
            (value / 256 % 256) as u8
        } else if k == 2 {
            (value / 65536 % 256) as u8
        } else {
            (value / 16777216 % 256) as u8
        }
    }

    fn le32_at(bytes: &[u8], at: usize) -> u32 {
        let len = bytes.len();
        if len < 4 || at > len - 4 {
            return 0;
        }
        (bytes[at] as u32)
            + (bytes[at + 1] as u32) * 256
            + (bytes[at + 2] as u32) * 65536
            + (bytes[at + 3] as u32) * 16777216
    }

    fn header_valid(first: u32, last: u32, segments: u32) -> bool {
        first <= last && segments >= 1 && segments - 1 <= last - first
    }

    fn encode_pack_header(header: &PackHeader) -> [u8; 20] {
        let first = header.first;
        let last = header.last;
        let segments = header.segments;
        [
            88,
            82,
            80,
            80,
            PACK_VERSION,
            0,
            0,
            0,
            Self::le_byte(first, 0),
            Self::le_byte(first, 1),
            Self::le_byte(first, 2),
            Self::le_byte(first, 3),
            Self::le_byte(last, 0),
            Self::le_byte(last, 1),
            Self::le_byte(last, 2),
            Self::le_byte(last, 3),
            Self::le_byte(segments, 0),
            Self::le_byte(segments, 1),
            Self::le_byte(segments, 2),
            Self::le_byte(segments, 3),
        ]
    }

    fn decode_pack_header(bytes: &[u8]) -> Option<PackHeader> {
        if bytes.len() != PACK_HEADER_LEN {
            return None;
        }
        if bytes[0] != 88 || bytes[1] != 82 || bytes[2] != 80 || bytes[3] != 80 {
            return None;
        }
        if bytes[4] != PACK_VERSION || bytes[5] != 0 || bytes[6] != 0 || bytes[7] != 0 {
            return None;
        }
        let first = Self::le32_at(bytes, 8);
        let last = Self::le32_at(bytes, 12);
        let segments = Self::le32_at(bytes, 16);
        if !Self::header_valid(first, last, segments) {
            return None;
        }
        Some(PackHeader { first, last, segments })
    }

    fn ranges_contiguous(first: u32, last: u32, firsts: &[u32], counts: &[u32]) -> bool {
        let len = firsts.len();
        if len != counts.len() {
            return false;
        }
        let end = last as u64 + 1;
        let mut next = first as u64;
        if next > end {
            return false;
        }
        let mut i: usize = 0;
        while i < len {
            let count = counts[i];
            if firsts[i] as u64 != next || count == 0 {
                return false;
            }
            next += count as u64;
            if next > end {
                return false;
            }
            i += 1;
        }
        next == end
    }

    fn segment_of(firsts: &[u32], counts: &[u32], seq: u32) -> Option<usize> {
        let len = firsts.len();
        if len != counts.len() {
            return None;
        }
        let mut i: usize = 0;
        while i < len {
            let start = firsts[i];
            if start <= seq && seq - start < counts[i] {
                return Some(i);
            }
            i += 1;
        }
        None
    }
}
