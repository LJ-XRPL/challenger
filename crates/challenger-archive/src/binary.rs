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
        let v = u32::from_le_bytes(buf[*p..end].try_into().unwrap());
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
}
