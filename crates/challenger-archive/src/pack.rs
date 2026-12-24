//! Immutable `CHALPACK` v1 ledger-pack format for Cloudflare R2 byte-range reads.
//!
//! Layout:
//!   [zstd blob 0][zstd blob 1]...[zstd blob N-1]
//!   [directory: N entries of (u64 le offset, u32 le len)]
//!   [trailer: 8B magic "CHALPACK", u32 le version=1, u32 le base_seq, u32 le count]
//!
//! Any reader (Cloudflare Worker or relay) can fetch a single ledger with:
//!   1. Range-read the fixed footer (count * 12 + 20 bytes) — or cache it per pack.
//!   2. Range-read `[offset .. offset + len]` and zstd-decompress.

use rayon::prelude::*;
use std::io::{Read, Write};

pub const PACK_MAGIC: &[u8; 8] = b"CHALPACK";
pub const PACK_VERSION_ZSTD: u32 = 1;
pub const PACK_VERSION_GZIP: u32 = 2;
pub const PACK_VERSION_ZSTD_DICT: u32 = 3;
pub const TRAILER_BYTES: usize = 20;
pub const DIR_ENTRY_BYTES: usize = 12;

#[derive(Debug, Clone)]
pub enum PackCodec {
    Zstd(i32),
    Gzip,
    ZstdDict(i32, Vec<u8>),
}

#[derive(Debug, Clone)]
pub struct PackEntry {
    pub seq: u32,
    pub json_bytes: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DirSlot {
    pub offset: u64,
    pub len: u32,
}

#[derive(Debug, Clone)]
pub struct PackFooter {
    pub version: u32,
    pub base_seq: u32,
    pub count: u32,
    pub slots: Vec<DirSlot>,
}

/// Encodes up to `count` sequential ledgers starting at `base_seq` into a single `CHALPACK` blob.
/// Missing slots (if any) are encoded as `(offset=0, len=0)`.
pub fn encode_pack(
    base_seq: u32,
    count: u32,
    entries: &[PackEntry],
    zstd_level: i32,
) -> Result<Vec<u8>, String> {
    encode_pack_with_codec(base_seq, count, entries, &PackCodec::Zstd(zstd_level))
}

pub fn encode_pack_with_codec(
    base_seq: u32,
    count: u32,
    entries: &[PackEntry],
    codec: &PackCodec,
) -> Result<Vec<u8>, String> {
    let mut slots = vec![DirSlot { offset: 0, len: 0 }; count as usize];

    // Compress all ledgers in the pack in parallel across CPU cores!
    let compressed: Result<Vec<(usize, Vec<u8>)>, String> = entries
        .par_iter()
        .map(|e| {
            if e.seq.checked_sub(base_seq).is_none_or(|d| d >= count) {
                return Err(format!(
                    "ledger seq {} outside pack range [{}..+{})",
                    e.seq, base_seq, count
                ));
            }
            let idx = (e.seq - base_seq) as usize;
            let buf = match codec {
                PackCodec::Zstd(level) => {
                    let mut b = Vec::with_capacity(e.json_bytes.len() / 2 + 64);
                    let mut enc = zstd::stream::Encoder::new(&mut b, *level)
                        .map_err(|err| err.to_string())?;
                    enc.write_all(&e.json_bytes)
                        .map_err(|err| err.to_string())?;
                    enc.finish().map_err(|err| err.to_string())?;
                    b
                }
                PackCodec::Gzip => {
                    let mut b = Vec::with_capacity(e.json_bytes.len() / 2 + 64);
                    let mut enc =
                        flate2::write::GzEncoder::new(&mut b, flate2::Compression::fast());
                    enc.write_all(&e.json_bytes)
                        .map_err(|err| err.to_string())?;
                    enc.finish().map_err(|err| err.to_string())?;
                    b
                }
                PackCodec::ZstdDict(level, dict) => {
                    let mut comp = zstd::bulk::Compressor::with_dictionary(*level, dict)
                        .map_err(|err| err.to_string())?;
                    comp.compress(&e.json_bytes)
                        .map_err(|err| err.to_string())?
                }
            };
            Ok((idx, buf))
        })
        .collect();
    let compressed = compressed?;

    let total_body: usize = compressed.iter().map(|(_, b)| b.len()).sum();
    let mut out =
        Vec::with_capacity(total_body + (count as usize) * DIR_ENTRY_BYTES + TRAILER_BYTES);
    for (idx, buf) in compressed {
        let offset = out.len() as u64;
        let len =
            u32::try_from(buf.len()).map_err(|_| "compressed ledger exceeds 4 GiB".to_string())?;
        out.extend_from_slice(&buf);
        slots[idx] = DirSlot { offset, len };
    }

    let version = match codec {
        PackCodec::Zstd(_) => PACK_VERSION_ZSTD,
        PackCodec::Gzip => PACK_VERSION_GZIP,
        PackCodec::ZstdDict(_, _) => PACK_VERSION_ZSTD_DICT,
    };
    for s in &slots {
        out.extend_from_slice(&s.offset.to_le_bytes());
        out.extend_from_slice(&s.len.to_le_bytes());
    }
    out.extend_from_slice(PACK_MAGIC);
    out.extend_from_slice(&version.to_le_bytes());
    out.extend_from_slice(&base_seq.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    Ok(out)
}

pub fn decode_footer(pack_bytes: &[u8]) -> Result<PackFooter, String> {
    if pack_bytes.len() < TRAILER_BYTES {
        return Err("pack too small for trailer".into());
    }
    let t = &pack_bytes[pack_bytes.len() - TRAILER_BYTES..];
    if &t[0..8] != PACK_MAGIC {
        return Err("invalid CHALPACK magic".into());
    }
    let version = u32::from_le_bytes(
        t[8..12]
            .try_into()
            .map_err(|_| "CHALPACK trailer truncated".to_string())?,
    );
    if version != PACK_VERSION_ZSTD
        && version != PACK_VERSION_GZIP
        && version != PACK_VERSION_ZSTD_DICT
    {
        return Err(format!("unsupported CHALPACK version {version}"));
    }
    let base_seq = u32::from_le_bytes(
        t[12..16]
            .try_into()
            .map_err(|_| "CHALPACK trailer truncated".to_string())?,
    );
    let count = u32::from_le_bytes(
        t[16..20]
            .try_into()
            .map_err(|_| "CHALPACK trailer truncated".to_string())?,
    );
    let dir_bytes = (count as usize)
        .checked_mul(DIR_ENTRY_BYTES)
        .ok_or_else(|| "CHALPACK directory size overflow".to_string())?;
    let total_meta = dir_bytes
        .checked_add(TRAILER_BYTES)
        .ok_or_else(|| "CHALPACK metadata size overflow".to_string())?;
    if pack_bytes.len() < total_meta {
        return Err("pack truncated before directory".into());
    }
    let dir_start = pack_bytes.len() - total_meta;
    let mut slots = Vec::with_capacity((count as usize).min(65_536));
    for i in 0..(count as usize) {
        let p = dir_start + i * DIR_ENTRY_BYTES;
        let offset = u64::from_le_bytes(
            pack_bytes[p..p + 8]
                .try_into()
                .map_err(|_| "CHALPACK directory truncated".to_string())?,
        );
        let len = u32::from_le_bytes(
            pack_bytes[p + 8..p + 12]
                .try_into()
                .map_err(|_| "CHALPACK directory truncated".to_string())?,
        );
        slots.push(DirSlot { offset, len });
    }
    Ok(PackFooter {
        version,
        base_seq,
        count,
        slots,
    })
}

/// Hard cap on a single decompressed ledger blob (128 MiB) to prevent decompression bombs.
const MAX_DECOMPRESSED_LEDGER_BYTES: u64 = 128 * 1024 * 1024;

fn read_bounded<R: Read>(mut dec: R) -> Result<Vec<u8>, String> {
    let mut plain = Vec::new();
    let limit = MAX_DECOMPRESSED_LEDGER_BYTES;
    dec.by_ref()
        .take(limit + 1)
        .read_to_end(&mut plain)
        .map_err(|e| e.to_string())?;
    if plain.len() as u64 > limit {
        return Err(format!(
            "decompressed CHALPACK ledger exceeds {limit}-byte safety limit"
        ));
    }
    Ok(plain)
}

pub fn read_ledger_from_pack(pack_bytes: &[u8], seq: u32) -> Result<Option<Vec<u8>>, String> {
    read_ledger_from_pack_with_dict(pack_bytes, seq, None)
}

pub fn read_ledger_from_pack_with_dict(
    pack_bytes: &[u8],
    seq: u32,
    dict: Option<&[u8]>,
) -> Result<Option<Vec<u8>>, String> {
    let footer = decode_footer(pack_bytes)?;
    read_ledger_from_pack_with_footer(pack_bytes, &footer, seq, dict)
}

pub fn read_ledger_from_pack_with_footer(
    pack_bytes: &[u8],
    footer: &PackFooter,
    seq: u32,
    dict: Option<&[u8]>,
) -> Result<Option<Vec<u8>>, String> {
    let Some(rel) = seq.checked_sub(footer.base_seq) else {
        return Ok(None);
    };
    if rel >= footer.count {
        return Ok(None);
    }
    let slot = *footer
        .slots
        .get(rel as usize)
        .ok_or_else(|| "slot index out of bounds".to_string())?;
    if slot.len == 0 {
        return Ok(None);
    }
    let start = usize::try_from(slot.offset).map_err(|_| "slot offset overflow".to_string())?;
    let end = start
        .checked_add(slot.len as usize)
        .ok_or_else(|| "slot range overflow".to_string())?;
    let dir_bytes = (footer.count as usize)
        .checked_mul(DIR_ENTRY_BYTES)
        .and_then(|n| n.checked_add(TRAILER_BYTES))
        .ok_or_else(|| "pack directory size overflow".to_string())?;
    let dir_start = pack_bytes
        .len()
        .checked_sub(dir_bytes)
        .ok_or_else(|| "pack directory out of bounds".to_string())?;
    if end > dir_start {
        return Err("slot range out of bounds".into());
    }
    let plain = if footer.version == PACK_VERSION_GZIP {
        let dec = flate2::read::GzDecoder::new(&pack_bytes[start..end]);
        read_bounded(dec)?
    } else if footer.version == PACK_VERSION_ZSTD_DICT {
        let d = dict.ok_or("CHALPACK v3 requires --dict to decompress")?;
        let dec = zstd::stream::Decoder::with_dictionary(&pack_bytes[start..end], d)
            .map_err(|e| e.to_string())?;
        read_bounded(dec)?
    } else {
        let dec = zstd::stream::Decoder::new(&pack_bytes[start..end]).map_err(|e| e.to_string())?;
        read_bounded(dec)?
    };
    Ok(Some(plain))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_pack_encode_decode() {
        let entries = vec![
            PackEntry {
                seq: 1000,
                json_bytes: br#"{"ledger_index":1000,"txs":[1,2,3]}"#.to_vec(),
            },
            PackEntry {
                seq: 1002,
                json_bytes: br#"{"ledger_index":1002,"txs":[]}"#.to_vec(),
            },
        ];
        let blob = encode_pack(1000, 4, &entries, 3).unwrap();
        let footer = decode_footer(&blob).unwrap();
        assert_eq!(footer.base_seq, 1000);
        assert_eq!(footer.count, 4);
        assert!(footer.slots[0].len > 0);
        assert_eq!(footer.slots[1].len, 0);
        assert!(footer.slots[2].len > 0);

        let l0 = read_ledger_from_pack(&blob, 1000).unwrap().unwrap();
        assert_eq!(l0, entries[0].json_bytes);
        assert!(read_ledger_from_pack(&blob, 1001).unwrap().is_none());
        let l2 = read_ledger_from_pack(&blob, 1002).unwrap().unwrap();
        assert_eq!(l2, entries[1].json_bytes);
    }
}
