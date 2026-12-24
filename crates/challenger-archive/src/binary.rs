//! Binary `CHALPACK` v2 ledger encoding + `RoaringBitmap` account index.
//!
//! Each ledger inside a v2 pack is compact binary (not JSON):
//!   [u32 le seq][u32 le header_len][header bytes (118B)]
//!   [u32 le tx_count]
//!   for each tx:
//!     [u32 le tx_blob_len][tx_blob bytes]
//!     [u32 le meta_blob_len][meta_blob bytes]
//!
//! Each ledger is zstd-compressed independently inside the pack so a Cloudflare Worker
//! can range-read & decode a single ledger in <2 ms CPU and <50 KB RAM (no 28 MB dictionary).

use roaring::RoaringBitmap;
use std::collections::BTreeMap;
use std::io::{Cursor, Read};

/// 8-byte magic header for `nft_idx_v1/{base:09}.roar.zst` uncompressed payloads.
///
/// Wire layout (sorted lexicographically by 32-byte `NFTokenID`):
///   `[8B magic "CHALNFT1"][u32 le count]`
///   for each entry:
///     `[32B nft_id][u32 le bitmap_len][serialized RoaringBitmap<u32>]`
pub const NFT_INDEX_MAGIC: &[u8; 8] = b"CHALNFT1";

/// Hard cap on a decompressed roaring index shard (32 MiB).
const MAX_ROAR_DECOMPRESSED_BYTES: u64 = 32 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct BinaryLedger {
    pub seq: u32,
    pub header: Vec<u8>,
    pub txs: Vec<(Vec<u8>, Vec<u8>)>, // (tx_blob, meta_blob)
}

pub fn encode_binary_ledger(l: &BinaryLedger) -> Vec<u8> {
    let mut cap = 12 + l.header.len();
    for (tx, meta) in &l.txs {
        cap += 8 + tx.len() + meta.len();
    }
    let mut out = Vec::with_capacity(cap);
    out.extend_from_slice(&l.seq.to_le_bytes());
    out.extend_from_slice(&(l.header.len() as u32).to_le_bytes());
    out.extend_from_slice(&l.header);
    out.extend_from_slice(&(l.txs.len() as u32).to_le_bytes());
    for (tx, meta) in &l.txs {
        out.extend_from_slice(&(tx.len() as u32).to_le_bytes());
        out.extend_from_slice(tx);
        out.extend_from_slice(&(meta.len() as u32).to_le_bytes());
        out.extend_from_slice(meta);
    }
    out
}

pub fn decode_binary_ledger(buf: &[u8]) -> Result<BinaryLedger, String> {
    let mut pos = 0usize;
    let take_u32 = |p: &mut usize| -> Result<u32, String> {
        let end = p
            .checked_add(4)
            .ok_or_else(|| "binary ledger offset overflow".to_string())?;
        if end > buf.len() {
            return Err("truncated binary ledger u32".into());
        }
        let v = u32::from_le_bytes(
            buf[*p..end]
                .try_into()
                .map_err(|_| "truncated binary ledger u32".to_string())?,
        );
        *p = end;
        Ok(v)
    };
    let take_slice = |p: &mut usize, n: usize| -> Result<Vec<u8>, String> {
        let end = p
            .checked_add(n)
            .ok_or_else(|| "binary ledger slice offset overflow".to_string())?;
        if end > buf.len() {
            return Err("truncated binary ledger slice".into());
        }
        let v = buf[*p..end].to_vec();
        *p = end;
        Ok(v)
    };

    let seq = take_u32(&mut pos)?;
    let hlen = take_u32(&mut pos)? as usize;
    let header = take_slice(&mut pos, hlen)?;
    let tx_count = take_u32(&mut pos)? as usize;
    let remaining = buf.len().saturating_sub(pos);
    if tx_count > remaining / 8 {
        return Err(format!(
            "binary ledger tx_count {tx_count} exceeds remaining payload ({remaining} bytes)"
        ));
    }
    let mut txs = Vec::with_capacity(tx_count.min(4096));
    for _ in 0..tx_count {
        let tlen = take_u32(&mut pos)? as usize;
        let tx = take_slice(&mut pos, tlen)?;
        let mlen = take_u32(&mut pos)? as usize;
        let meta = take_slice(&mut pos, mlen)?;
        txs.push((tx, meta));
    }
    Ok(BinaryLedger { seq, header, txs })
}

/// Encodes an account -> RoaringBitmap<u32> map into a compact sorted binary table:
///   [8B magic "CHALROAR"][u32 le count]
///   for each account (sorted by 20-byte AccountID):
///     [20B account_id][u32 le bitmap_len][serialized RoaringBitmap]
pub fn encode_roaring_account_index(
    map: &BTreeMap<[u8; 20], RoaringBitmap>,
) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(12 + map.len() * 40);
    out.extend_from_slice(b"CHALROAR");
    out.extend_from_slice(&(map.len() as u32).to_le_bytes());
    let mut bm_buf = Vec::new();
    for (acct, bm) in map {
        bm_buf.clear();
        bm.serialize_into(&mut bm_buf).map_err(|e| e.to_string())?;
        out.extend_from_slice(acct);
        out.extend_from_slice(&(bm_buf.len() as u32).to_le_bytes());
        out.extend_from_slice(&bm_buf);
    }
    Ok(out)
}

/// Encodes an `NFTokenID` (32-byte) -> `RoaringBitmap<u32>` map into a compact sorted binary table:
///   `[8B magic "CHALNFT1"][u32 le count]`
///   for each NFTokenID (sorted lexicographically by 32-byte key):
///     `[32B nft_id][u32 le bitmap_len][serialized RoaringBitmap<u32>]`
pub fn encode_roaring_nft_index(
    map: &BTreeMap<[u8; 32], RoaringBitmap>,
) -> Result<Vec<u8>, String> {
    let count = u32::try_from(map.len())
        .map_err(|_| "CHALNFT1 entry count exceeds u32::MAX".to_string())?;
    let mut out = Vec::with_capacity(12 + map.len() * 52);
    out.extend_from_slice(NFT_INDEX_MAGIC);
    out.extend_from_slice(&count.to_le_bytes());
    let mut bm_buf = Vec::new();
    for (nft_id, bm) in map {
        bm_buf.clear();
        bm.serialize_into(&mut bm_buf).map_err(|e| e.to_string())?;
        let blen = u32::try_from(bm_buf.len())
            .map_err(|_| "CHALNFT1 bitmap length exceeds u32::MAX".to_string())?;
        out.extend_from_slice(nft_id);
        out.extend_from_slice(&blen.to_le_bytes());
        out.extend_from_slice(&bm_buf);
    }
    Ok(out)
}

/// Looks up a single 32-byte `NFTokenID` in an uncompressed `CHALNFT1` shard.
pub fn lookup_nft_bitmap_in_raw(
    raw: &[u8],
    nft_id: &[u8; 32],
) -> Result<Option<RoaringBitmap>, String> {
    if raw.len() < 12 || &raw[0..8] != NFT_INDEX_MAGIC {
        return Err("invalid CHALNFT1 shard".into());
    }
    let count = u32::from_le_bytes(
        raw[8..12]
            .try_into()
            .map_err(|_| "invalid CHALNFT1 shard".to_string())?,
    ) as usize;
    let mut pos = 12usize;
    for _ in 0..count {
        if raw.len().saturating_sub(pos) < 36 {
            return Err("truncated CHALNFT1 entry header".into());
        }
        let key = &raw[pos..pos + 32];
        let blen = u32::from_le_bytes(
            raw[pos + 32..pos + 36]
                .try_into()
                .map_err(|_| "truncated CHALNFT1 entry header".to_string())?,
        ) as usize;
        pos += 36;
        if raw.len().saturating_sub(pos) < blen {
            return Err("truncated CHALNFT1 bitmap payload".into());
        }
        if key == nft_id.as_slice() {
            let bm = RoaringBitmap::deserialize_from(&raw[pos..pos + blen])
                .map_err(|e| e.to_string())?;
            return Ok(Some(bm));
        }
        if key > nft_id.as_slice() {
            return Ok(None);
        }
        pos += blen;
    }
    Ok(None)
}

fn decompress_roar_bounded(comp: &[u8], label: &str) -> Result<Vec<u8>, String> {
    let mut dec = zstd::stream::Decoder::new(Cursor::new(comp)).map_err(|e| e.to_string())?;
    let mut raw = Vec::new();
    dec.by_ref()
        .take(MAX_ROAR_DECOMPRESSED_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|e| e.to_string())?;
    if raw.len() as u64 > MAX_ROAR_DECOMPRESSED_BYTES {
        return Err(format!("{label} exceeds 32 MiB decompressed limit"));
    }
    Ok(raw)
}

/// Looks up a single 32-byte `NFTokenID` in a zstd-compressed `nft_idx_v1/{base:09}.roar.zst` shard.
pub fn lookup_nft_bitmap_in_zst(
    comp: &[u8],
    nft_id: &[u8; 32],
) -> Result<Option<RoaringBitmap>, String> {
    let raw = decompress_roar_bounded(comp, "CHALNFT1")?;
    lookup_nft_bitmap_in_raw(&raw, nft_id)
}

/// Extracts all 32-byte `NFTokenID` keys from a zstd-compressed `CHALNFT1` shard (used by bloom builder).
pub fn extract_nfts_from_roar(comp: &[u8]) -> Result<Vec<[u8; 32]>, String> {
    let raw = decompress_roar_bounded(comp, "CHALNFT1")?;
    if raw.len() < 12 || &raw[0..8] != NFT_INDEX_MAGIC {
        return Err("invalid CHALNFT1".into());
    }
    let count = u32::from_le_bytes(
        raw[8..12]
            .try_into()
            .map_err(|_| "invalid CHALNFT1".to_string())?,
    ) as usize;
    let mut out = Vec::with_capacity(count.min(raw.len().saturating_sub(12) / 36));
    let mut pos = 12usize;
    for _ in 0..count {
        if raw.len().saturating_sub(pos) < 36 {
            return Err("truncated CHALNFT1 entry header".into());
        }
        let mut nft_id = [0u8; 32];
        nft_id.copy_from_slice(&raw[pos..pos + 32]);
        let blen = u32::from_le_bytes(
            raw[pos + 32..pos + 36]
                .try_into()
                .map_err(|_| "truncated CHALNFT1 entry header".to_string())?,
        ) as usize;
        pos += 36;
        if raw.len().saturating_sub(pos) < blen {
            return Err("truncated CHALNFT1 bitmap payload".into());
        }
        out.push(nft_id);
        pos += blen;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ledger_decoder_preserves_wire_format_and_rejects_truncation() {
        let wire = [
            1, 0, 0, 0, // seq
            1, 0, 0, 0, 0xaa, // header
            1, 0, 0, 0, // transaction count
            2, 0, 0, 0, 0xbb, 0xcc, // transaction
            1, 0, 0, 0, 0xdd, // metadata
        ];
        let ledger = decode_binary_ledger(&wire).unwrap();
        assert_eq!(ledger.seq, 1);
        assert_eq!(ledger.header, [0xaa]);
        assert_eq!(ledger.txs, [(vec![0xbb, 0xcc], vec![0xdd])]);
        assert_eq!(encode_binary_ledger(&ledger), wire);
        for end in 0..wire.len() {
            assert!(decode_binary_ledger(&wire[..end]).is_err());
        }
        let mut oversized = wire;
        oversized[9..13].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(decode_binary_ledger(&oversized).is_err());
    }

    #[test]
    fn binary_ledger_and_roaring_index_roundtrip() {
        let l = BinaryLedger {
            seq: 108_782_010,
            header: vec![0xAA; 118],
            txs: vec![(vec![1, 2, 3], vec![4, 5, 6, 7])],
        };
        let enc = encode_binary_ledger(&l);
        let dec = decode_binary_ledger(&enc).unwrap();
        assert_eq!(dec.seq, l.seq);
        assert_eq!(dec.header.len(), 118);
        assert_eq!(dec.txs.len(), 1);
        assert_eq!(dec.txs[0].0, vec![1, 2, 3]);

        let mut m = BTreeMap::new();
        let mut bm = RoaringBitmap::new();
        bm.insert(108_782_000);
        bm.insert(108_782_010);
        m.insert([0x11; 20], bm);
        let idx = encode_roaring_account_index(&m).unwrap();
        assert_eq!(&idx[0..8], b"CHALROAR");
    }

    #[test]
    fn nft_roaring_index_encode_lookup_and_extract_roundtrip() {
        let id_a = [0x10; 32];
        let id_b = [0x50; 32];
        let id_c = [0x90; 32];

        let mut bm_a = RoaringBitmap::new();
        bm_a.insert(75_443_458);
        bm_a.insert(75_443_999);

        let mut bm_b = RoaringBitmap::new();
        bm_b.insert(75_443_500);

        let mut bm_c = RoaringBitmap::new();
        bm_c.insert(75_443_600);
        bm_c.insert(75_443_700);

        let mut map = BTreeMap::new();
        map.insert(id_c, bm_c.clone());
        map.insert(id_a, bm_a.clone());
        map.insert(id_b, bm_b.clone());

        let raw = encode_roaring_nft_index(&map).unwrap();
        assert_eq!(&raw[0..8], NFT_INDEX_MAGIC);
        assert_eq!(u32::from_le_bytes(raw[8..12].try_into().unwrap()), 3);

        // Present keys return exact ledger sequences.
        assert_eq!(
            lookup_nft_bitmap_in_raw(&raw, &id_a)
                .unwrap()
                .unwrap()
                .iter()
                .collect::<Vec<_>>(),
            vec![75_443_458, 75_443_999]
        );
        assert_eq!(
            lookup_nft_bitmap_in_raw(&raw, &id_b)
                .unwrap()
                .unwrap()
                .iter()
                .collect::<Vec<_>>(),
            vec![75_443_500]
        );
        assert_eq!(
            lookup_nft_bitmap_in_raw(&raw, &id_c)
                .unwrap()
                .unwrap()
                .iter()
                .collect::<Vec<_>>(),
            vec![75_443_600, 75_443_700]
        );

        // Absent keys (before first, between keys, after last) return None.
        assert!(lookup_nft_bitmap_in_raw(&raw, &[0x01; 32])
            .unwrap()
            .is_none());
        assert!(lookup_nft_bitmap_in_raw(&raw, &[0x30; 32])
            .unwrap()
            .is_none());
        assert!(lookup_nft_bitmap_in_raw(&raw, &[0xFF; 32])
            .unwrap()
            .is_none());

        // Zstd round-trip + key extraction for bloom builder.
        let zst = zstd::encode_all(raw.as_slice(), 3).unwrap();
        assert_eq!(lookup_nft_bitmap_in_zst(&zst, &id_b).unwrap(), Some(bm_b));
        assert!(lookup_nft_bitmap_in_zst(&zst, &[0x42; 32])
            .unwrap()
            .is_none());
        assert_eq!(
            extract_nfts_from_roar(&zst).unwrap(),
            vec![id_a, id_b, id_c]
        );

        // Bad magic and truncated payload are rejected.
        let mut bad_magic = raw.clone();
        bad_magic[0..8].copy_from_slice(b"CHALROAR");
        assert!(lookup_nft_bitmap_in_raw(&bad_magic, &id_a).is_err());
        assert!(lookup_nft_bitmap_in_raw(&raw[..10], &id_a).is_err());
        assert!(lookup_nft_bitmap_in_raw(&raw[..raw.len() - 1], &id_c).is_err());
    }

    #[test]
    fn nft_roaring_index_empty_shard_roundtrip() {
        let empty: BTreeMap<[u8; 32], RoaringBitmap> = BTreeMap::new();
        let raw = encode_roaring_nft_index(&empty).unwrap();
        assert_eq!(raw.len(), 12);
        assert_eq!(&raw[0..8], NFT_INDEX_MAGIC);
        assert_eq!(u32::from_le_bytes(raw[8..12].try_into().unwrap()), 0);
        assert!(lookup_nft_bitmap_in_raw(&raw, &[0x11; 32])
            .unwrap()
            .is_none());

        let zst = zstd::encode_all(raw.as_slice(), 3).unwrap();
        assert!(lookup_nft_bitmap_in_zst(&zst, &[0x11; 32])
            .unwrap()
            .is_none());
        assert!(extract_nfts_from_roar(&zst).unwrap().is_empty());
    }
}
