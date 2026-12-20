//! Pure-Rust zero-trust streaming reader for `first-ledger/xrpla` `.xrpp` / `XRPH` archives.
//!
//! Fetches `.xrpp` containers segment-by-segment via HTTP Range requests from any HTTPS mirror
//! (e.g. `https://xrpla-data.firstledger.net/mainnet`), verifies every directory, segment, and
//! section SHA-256 digest, and emits canonical `BinaryLedger` records (`header` + `(tx, meta)`).

use challenger_archive::binary::BinaryLedger;
use serde::Deserialize;
use sha2::{Digest, Sha256, Sha512};
use std::collections::HashMap;
use std::io::Read;

pub const DEFAULT_XRPLA_MIRROR: &str = "https://xrpla-data.firstledger.net/mainnet";

const RECORD_MAX: usize = 16 << 20;
const SECTION_MAX: usize = 128 << 20;
const SEGMENT_MAX: usize = 512 << 20;
const ITEMS_MAX: usize = 4_000_000;
const RECIPE_ARGS: [usize; 11] = [0, 1, 1, 2, 3, 2, 2, 1, 5, 1, 1];

#[derive(Debug, Deserialize)]
struct CurrentPointer {
    object: String,
    sha256: String,
}

#[derive(Debug, Deserialize)]
pub struct Catalog {
    pub generation: u64,
    pub first: u32,
    pub ranges: Vec<CatalogRange>,
}

// Mirrors the on-disk catalog schema; not every field is read yet.
#[allow(dead_code)]
#[derive(Debug, Clone, Deserialize)]
pub struct CatalogRange {
    pub kind: String,
    pub first: u32,
    pub last: u32,
    pub object: String,
    pub sha256: String,
    pub size: u64,
    pub directory_sha256: String,
    pub parent_hash: String,
    pub last_hash: String,
    pub transactions: u64,
    pub segments: u32,
}

#[derive(Debug, Clone)]
pub struct XrppSegment {
    pub first: u32,
    pub count: u32,
    pub offset: u64,
    pub length: u64,
    pub digest: [u8; 32],
}

#[allow(dead_code)] // `first`/`last` mirror the directory header; not read yet.
#[derive(Debug, Clone)]
pub struct XrppDirectory {
    pub first: u32,
    pub last: u32,
    pub segments: Vec<XrppSegment>,
}

fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().into()
}

fn sha512_half(data: &[u8]) -> [u8; 32] {
    let mut h = Sha512::new();
    h.update(data);
    let full = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&full[..32]);
    out
}

pub async fn fetch_catalog(http: &reqwest::Client, mirror: &str) -> Result<Catalog, String> {
    let base = mirror.trim_end_matches('/');
    let cur_url = format!("{base}/catalog/current.json");
    let cur: CurrentPointer = http
        .get(&cur_url)
        .send()
        .await
        .map_err(|e| format!("fetch {cur_url}: {e}"))?
        .error_for_status()
        .map_err(|e| format!("status {cur_url}: {e}"))?
        .json()
        .await
        .map_err(|e| format!("json {cur_url}: {e}"))?;

    let cat_url = format!("{base}/{}", cur.object.trim_start_matches('/'));
    let raw = http
        .get(&cat_url)
        .send()
        .await
        .map_err(|e| format!("fetch {cat_url}: {e}"))?
        .error_for_status()
        .map_err(|e| format!("status {cat_url}: {e}"))?
        .bytes()
        .await
        .map_err(|e| format!("bytes {cat_url}: {e}"))?;

    if hex::encode(sha256(&raw)) != cur.sha256 {
        return Err(format!("catalog sha256 mismatch for {}", cur.object));
    }
    serde_json::from_slice(&raw).map_err(|e| format!("parse catalog: {e}"))
}

pub async fn fetch_xrpp_directory(
    http: &reqwest::Client,
    mirror: &str,
    range: &CatalogRange,
) -> Result<XrppDirectory, String> {
    let url = format!(
        "{}/{}",
        mirror.trim_end_matches('/'),
        range.object.trim_start_matches('/')
    );
    // First 92 bytes tell us how many segments (n) are in the directory.
    let dir_bytes_len = 92u64 + 56u64 * (range.segments as u64) + 48u64;
    let resp = http
        .get(&url)
        .header("Range", format!("bytes=0-{}", dir_bytes_len - 1))
        .send()
        .await
        .map_err(|e| format!("range dir {url}: {e}"))?
        .error_for_status()
        .map_err(|e| format!("range dir status {url}: {e}"))?;
    let data = resp.bytes().await.map_err(|e| e.to_string())?;
    parse_xrpp_directory(&data, &range.directory_sha256, range.size)
}

pub async fn fetch_xrpp_segment(
    http: &reqwest::Client,
    mirror: &str,
    range: &CatalogRange,
    seg: &XrppSegment,
) -> Result<Vec<u8>, String> {
    let url = format!(
        "{}/{}",
        mirror.trim_end_matches('/'),
        range.object.trim_start_matches('/')
    );
    let end = seg.offset + seg.length - 1;
    let mut last_err = String::new();
    for attempt in 0..5usize {
        match http
            .get(&url)
            .header("Range", format!("bytes={}-{end}", seg.offset))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => match resp.bytes().await {
                Ok(b) if b.len() as u64 == seg.length => return Ok(b.to_vec()),
                Ok(b) => last_err = format!("short segment read: {} vs {}", b.len(), seg.length),
                Err(e) => last_err = e.to_string(),
            },
            Ok(resp) => last_err = format!("HTTP {}", resp.status()),
            Err(e) => last_err = e.to_string(),
        }
        tokio::time::sleep(std::time::Duration::from_millis(300 * (attempt as u64 + 1))).await;
    }
    Err(format!(
        "fetch segment {}..{}: {last_err}",
        seg.first,
        seg.first + seg.count - 1
    ))
}

fn le_u16(d: &[u8], at: usize) -> Result<u16, String> {
    if at + 2 > d.len() {
        return Err("truncated u16".into());
    }
    Ok(u16::from_le_bytes(d[at..at + 2].try_into().unwrap()))
}
fn le_u32(d: &[u8], at: usize) -> Result<u32, String> {
    if at + 4 > d.len() {
        return Err("truncated u32".into());
    }
    Ok(u32::from_le_bytes(d[at..at + 4].try_into().unwrap()))
}
fn le_u64(d: &[u8], at: usize) -> Result<u64, String> {
    if at + 8 > d.len() {
        return Err("truncated u64".into());
    }
    Ok(u64::from_le_bytes(d[at..at + 8].try_into().unwrap()))
}

fn parse_xrpp_directory(
    data: &[u8],
    expected_sha256: &str,
    file_size: u64,
) -> Result<XrppDirectory, String> {
    if data.len() < 92 + 48 || &data[0..4] != b"XRPP" || le_u16(data, 4)? != 1 {
        return Err("invalid XRPP container header".into());
    }
    let first = le_u32(data, 8)?;
    let last = le_u32(data, 12)?;
    let n = le_u32(data, 16)? as usize;
    let table_bytes = 56usize
        .checked_mul(n)
        .ok_or("XRPP directory size overflow")?;
    let dir_size = 92usize
        .checked_add(table_bytes)
        .and_then(|v| v.checked_add(48))
        .ok_or("XRPP directory size overflow")?;
    if data.len() < dir_size {
        return Err("truncated XRPP directory".into());
    }
    if hex::encode(sha256(&data[..dir_size])) != expected_sha256 {
        return Err("XRPP directory sha256 mismatch".into());
    }
    let mut segments = Vec::with_capacity(n.min(4096));
    let mut expected_seq = first;
    let mut offset = dir_size as u64;
    for i in 0..n {
        let at = 92 + 56 * i;
        let s_first = le_u32(data, at)?;
        let s_count = le_u32(data, at + 4)?;
        let s_off = le_u64(data, at + 8)?;
        let s_len = le_u64(data, at + 16)?;
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&data[at + 24..at + 56]);
        if s_first != expected_seq || s_count == 0 || s_off != offset {
            return Err("invalid XRPP segment table".into());
        }
        expected_seq = expected_seq
            .checked_add(s_count)
            .ok_or("XRPP segment sequence overflow")?;
        offset = offset
            .checked_add(s_len)
            .ok_or("XRPP segment offset overflow")?;
        segments.push(XrppSegment {
            first: s_first,
            count: s_count,
            offset: s_off,
            length: s_len,
            digest,
        });
    }
    let idx_at = 92usize
        .checked_add(table_bytes)
        .ok_or("XRPP index offset overflow")?;
    let idx_off = le_u64(data, idx_at)?;
    let idx_len = le_u64(data, idx_at + 8)?;
    let expected_end_seq = last.checked_add(1).ok_or("XRPP last sequence overflow")?;
    let expected_file_size = offset
        .checked_add(idx_len)
        .and_then(|v| v.checked_add(32))
        .ok_or("XRPP file size overflow")?;
    if expected_seq != expected_end_seq || idx_off != offset || expected_file_size != file_size {
        return Err("XRPP directory size mismatch".into());
    }
    Ok(XrppDirectory {
        first,
        last,
        segments,
    })
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }
    fn at(data: &'a [u8], pos: usize) -> Self {
        Self { data, pos }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if n > self.data.len().saturating_sub(self.pos) {
            return Err("truncated XRPH data".into());
        }
        let s = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }
    fn byte(&mut self) -> Result<u8, String> {
        Ok(self.take(1)?[0])
    }
    fn little(&mut self, width: usize) -> Result<u64, String> {
        let mut v = 0u64;
        for i in 0..width {
            v |= (self.byte()? as u64) << (8 * i);
        }
        Ok(v)
    }
    fn wide(&mut self, limit: u128) -> Result<u128, String> {
        let mut v = 0u128;
        for i in 0..19 {
            let b = self.byte()? as u128;
            if i == 18 && (b & 127) > 3 {
                return Err("varint overflow".into());
            }
            v |= (b & 127) << (7 * i);
            if (b & 128) == 0 {
                if v > limit || (i > 0 && b == 0) {
                    return Err("invalid varint".into());
                }
                return Ok(v);
            }
        }
        Err("oversized varint".into())
    }
    fn var(&mut self, limit: usize) -> Result<usize, String> {
        Ok(self.wide(limit as u128)? as usize)
    }
    fn bytes(&mut self) -> Result<&'a [u8], String> {
        let n = self.var(SEGMENT_MAX)?;
        self.take(n)
    }
    fn skip(&mut self, mut n: usize) -> Result<(), String> {
        while n > 0 {
            let b = self.byte()?;
            if (b & 128) == 0 {
                n -= 1;
            }
        }
        Ok(())
    }
    fn end(&self) -> Result<(), String> {
        if self.pos != self.data.len() {
            return Err(format!(
                "trailing XRPH bytes: {} left",
                self.data.len() - self.pos
            ));
        }
        Ok(())
    }
}

fn push_var(out: &mut Vec<u8>, mut n: u64) {
    while n >= 128 {
        out.push(((n & 127) | 128) as u8);
        n >>= 7;
    }
    out.push(n as u8);
}

fn push_blob(out: &mut Vec<u8>, b: &[u8]) {
    push_var(out, b.len() as u64);
    out.extend_from_slice(b);
}

/// Decodes `XTC1` columnar transaction page into canonical flat tx-page bytes.
fn decode_transaction_columns(data: &[u8]) -> Result<Vec<u8>, String> {
    let mut r = Reader::new(data);
    if r.take(4)? != b"XTC1" {
        return Err("bad XTC1 magic".into());
    }
    let header_bytes = r.bytes()?;
    let ns = r.var(1_000_000.min(data.len()))?;
    let mut shapes: Vec<Vec<(&[u8], usize)>> = Vec::with_capacity(ns);
    for _ in 0..ns {
        let n = r.var(65536)?;
        let mut s = Vec::with_capacity(n);
        for _ in 0..n {
            let lit = r.bytes()?;
            let c = r.var(65536)?;
            s.push((lit, c));
        }
        shapes.push(s);
    }
    let mut layout = Reader::new(r.bytes()?);
    let nc = r.var(65536)?;
    let mut columns: Vec<Vec<Vec<u8>>> = Vec::with_capacity(nc);
    for _ in 0..nc {
        let width = r.var(64)?;
        let mut c = Reader::new(r.bytes()?);
        let mode = c.byte()?;
        let count = c.var(SECTION_MAX)?;
        let mut q = Reader::new(c.bytes()?);
        c.end()?;
        let mut vals: Vec<Vec<u8>> = Vec::with_capacity(count.min(4096));
        let take_val = |qr: &mut Reader<'_>| -> Result<Vec<u8>, String> {
            let s = if width > 0 {
                qr.take(width)?
            } else {
                qr.bytes()?
            };
            Ok(s.to_vec())
        };
        match mode {
            0 => {
                for _ in 0..count {
                    vals.push(take_val(&mut q)?);
                }
            }
            1 => {
                let dn = q.var(count)?;
                let mut dict = Vec::with_capacity(dn.min(4096));
                for _ in 0..dn {
                    dict.push(take_val(&mut q)?);
                }
                for _ in 0..count {
                    let idx = q.var(dn)?;
                    vals.push(dict.get(idx).ok_or("col dict oob")?.clone());
                }
            }
            2 => {
                if width == 0 || width > 8 {
                    return Err("bad numeric col width".into());
                }
                let mut last: i128 = 0;
                let bound: u128 = 1u128 << (width * 8);
                for _ in 0..count {
                    let n = q.wide(bound * 2)?;
                    let delta: i128 = if (n & 1) != 0 {
                        -((n >> 1) as i128 + 1)
                    } else {
                        (n >> 1) as i128
                    };
                    last += delta;
                    if last < 0 || (last as u128) >= bound {
                        return Err("numeric col overflow".into());
                    }
                    let mut x = last as u64;
                    let mut v = vec![0u8; width];
                    for j in (0..width).rev() {
                        v[j] = (x & 255) as u8;
                        x >>= 8;
                    }
                    vals.push(v);
                }
            }
            _ => return Err("unknown XTC1 col mode".into()),
        }
        q.end()?;
        columns.push(vals);
    }
    r.end()?;

    let mut h = Reader::new(header_bytes);
    let n = h.var(256)?;
    let mut out = Vec::new();
    push_var(&mut out, n as u64);
    let mut positions = vec![0usize; columns.len()];
    for _ in 0..n {
        let seq = h.little(4)? as u32;
        let hdr = h.bytes()?;
        let count = h.var(1_000_000)?;
        out.extend_from_slice(&seq.to_le_bytes());
        push_blob(&mut out, hdr);
        push_var(&mut out, count as u64);
        for _ in 0..count {
            let size = layout.var(RECORD_MAX)?;
            let sid = layout.var(shapes.len())?;
            let mut tx = Vec::with_capacity(size);
            if sid == 0 {
                tx.extend_from_slice(layout.bytes()?);
            } else {
                let shape = shapes.get(sid - 1).ok_or("shape id oob")?;
                for &(lit, cid) in shape {
                    tx.extend_from_slice(lit);
                    if cid > 0 {
                        let pos_slot = positions.get_mut(cid - 1).ok_or("col id oob")?;
                        let p = *pos_slot;
                        *pos_slot += 1;
                        let col = columns.get(cid - 1).ok_or("col id oob")?;
                        tx.extend_from_slice(col.get(p).ok_or("col pos oob")?);
                    }
                }
            }
            if tx.len() != size {
                return Err("XTC1 tx size mismatch".into());
            }
            push_blob(&mut out, &tx);
        }
    }
    h.end()?;
    layout.end()?;
    Ok(out)
}

struct PageMeta {
    first: u32,
    count: u32,
    tx_first: u32,
    tx_count: u32,
}

struct SectionMeta {
    offset: usize,
    length: usize,
    size: usize,
    digest: [u8; 32],
}

struct TxRowOwned {
    seq: u32,
    header: Vec<u8>,
    txs: Vec<Vec<u8>>,
}

struct TxPageOwned {
    rows: Vec<TxRowOwned>,
    flat: Vec<Vec<u8>>,
}

/// Decodes an entire `XRPH` v2/v3 segment into verified `BinaryLedger` records (`header` + `(tx, meta)`).
pub fn decode_xrph_segment(
    data: &[u8],
    expected_digest: &[u8; 32],
) -> Result<Vec<BinaryLedger>, String> {
    if data.len() < 82 || data.len() > SEGMENT_MAX {
        return Err("XRPH segment size out of bounds".into());
    }
    if &sha256(data) != expected_digest {
        return Err("XRPH segment sha256 mismatch vs XRPP directory".into());
    }
    if sha256(&data[..data.len() - 32]) != data[data.len() - 32..] {
        return Err("XRPH internal trailer checksum mismatch".into());
    }

    let mut r = Reader::new(data);
    if r.take(4)? != b"XRPH" {
        return Err("invalid XRPH magic".into());
    }
    let version = r.little(2)? as u16;
    let first = r.little(4)? as u32;
    let count = r.little(4)? as u32;
    let block = r.little(2)? as u32;
    let n = r.little(2)? as usize;
    let _digest = r.take(32)?;
    if (version != 2 && version != 3) || count == 0 || block == 0 {
        return Err(format!("unsupported XRPH header v={version} count={count}"));
    }

    let mut pages = Vec::with_capacity(n);
    for _ in 0..n {
        let p_first = r.little(4)? as u32;
        let p_count = r.little(4)? as u32;
        let tx_first = r.little(4)? as u32;
        let tx_count = r.little(4)? as u32;
        let _p_dig = r.take(32)?;
        pages.push(PageMeta {
            first: p_first,
            count: p_count,
            tx_first,
            tx_count,
        });
    }

    let section_count = 2usize
        .checked_mul(n)
        .and_then(|v| v.checked_add(1))
        .ok_or_else(|| "XRPH section count overflow".to_string())?;
    let dir_bytes = section_count
        .checked_mul(40)
        .ok_or_else(|| "XRPH section directory overflow".to_string())?;
    let mut start = r
        .pos
        .checked_add(dir_bytes)
        .ok_or_else(|| "XRPH section start overflow".to_string())?;
    let mut sections = Vec::with_capacity(section_count.min(4096));
    for _ in 0..section_count {
        let size = r.little(4)? as usize;
        let length = r.little(4)? as usize;
        if size > SECTION_MAX {
            return Err(format!("XRPH section size {size} exceeds SECTION_MAX"));
        }
        let end = start
            .checked_add(length)
            .ok_or_else(|| "XRPH section range overflow".to_string())?;
        if end > data.len() {
            return Err("XRPH section range out of bounds".into());
        }
        let mut digest = [0u8; 32];
        digest.copy_from_slice(r.take(32)?);
        sections.push(SectionMeta {
            offset: start,
            length,
            size,
            digest,
        });
        start = end;
    }

    let decompress_section = |idx: usize| -> Result<Vec<u8>, String> {
        let s = sections
            .get(idx)
            .ok_or_else(|| format!("XRPH section {idx} out of bounds"))?;
        let end = s
            .offset
            .checked_add(s.length)
            .ok_or_else(|| format!("XRPH section {idx} range overflow"))?;
        let frame = data
            .get(s.offset..end)
            .ok_or_else(|| format!("XRPH section {idx} slice out of bounds"))?;
        if sha256(frame) != s.digest {
            return Err(format!("XRPH section {idx} sha256 mismatch"));
        }
        let dec = zstd::stream::Decoder::new(frame).map_err(|e| e.to_string())?;
        let mut raw = Vec::with_capacity(s.size.min(65_536));
        dec.take((s.size as u64).saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|e| e.to_string())?;
        if raw.len() != s.size {
            return Err(format!("XRPH section {idx} size mismatch"));
        }
        Ok(raw)
    };

    // 1. Decode all tx pages upfront (needed for hash recipes 1 & 10).
    let mut tx_pages: Vec<TxPageOwned> = Vec::with_capacity(n);
    #[allow(clippy::needless_range_loop)]
    // `i` also indexes sections; must panic if pages.len() < n.
    for i in 0..n {
        let mut raw = decompress_section(1 + 2 * i)?;
        if version == 3 {
            if raw.is_empty() {
                return Err("empty v3 tx page".into());
            }
            let mode = raw[0];
            raw = match mode {
                0 => raw[1..].to_vec(),
                1 => decode_transaction_columns(&raw[1..])?,
                _ => return Err(format!("unknown v3 tx page mode {mode}")),
            };
        }
        let mut tr = Reader::new(&raw);
        let p = &pages[i];
        if tr.var(256)? != p.count as usize {
            return Err("tx page ledger count mismatch".into());
        }
        let mut rows = Vec::with_capacity((p.count as usize).min(256));
        let mut flat = Vec::with_capacity((p.tx_count as usize).min(4096));
        let end_seq = p
            .first
            .checked_add(p.count)
            .ok_or_else(|| "tx page seq range overflow".to_string())?;
        for seq in p.first..end_seq {
            if tr.little(4)? as u32 != seq {
                return Err("tx page seq mismatch".into());
            }
            let hdr = tr.bytes()?.to_vec();
            let tc = tr.var(1_000_000)?;
            let mut txs = Vec::with_capacity(tc.min(4096));
            for _ in 0..tc {
                let tx = tr.bytes()?.to_vec();
                flat.push(tx.clone());
                txs.push(tx);
            }
            rows.push(TxRowOwned {
                seq,
                header: hdr,
                txs,
            });
        }
        tr.end()?;
        tx_pages.push(TxPageOwned { rows, flat });
    }

    // 2. Decode XHD2 segment dictionary.
    let dict_raw = decompress_section(0)?;
    let mut dr = Reader::new(&dict_raw);
    if dr.take(4)? != b"XHD2" {
        return Err("invalid XHD2 dictionary magic".into());
    }
    let hc = dr.var(65536)?;
    let mut headers: Vec<Vec<u8>> = Vec::with_capacity(hc.min(4096));
    for _ in 0..hc {
        headers.push(dr.bytes()?.to_vec());
    }
    let vc = dr.var(ITEMS_MAX)?;
    let mut values: Vec<usize> = Vec::with_capacity(vc.min(4096));
    for _ in 0..vc {
        values.push(dr.pos);
        dr.bytes()?;
    }
    let idc = dr.var(ITEMS_MAX)?;
    let mut hash_modes: Vec<u8> = Vec::with_capacity(idc.min(4096));
    let mut hash_offs: Vec<usize> = Vec::with_capacity(idc.min(4096));
    for _ in 0..idc {
        let mode = dr.byte()?;
        if mode > 10 {
            return Err("bad hash recipe".into());
        }
        hash_modes.push(mode);
        if mode == 0 {
            hash_offs.push(dr.pos);
            dr.take(32)?;
        } else {
            hash_offs.push(dr.pos);
            dr.skip(RECIPE_ARGS[mode as usize] + usize::from(mode == 9))?;
        }
    }
    let ac = dr.var(ITEMS_MAX)?;
    let mut atom_offs: Vec<usize> = Vec::with_capacity(ac.min(4096));
    for _ in 0..ac {
        atom_offs.push(dr.pos);
        let _hdr = dr.var(headers.len())?;
        let kind = dr.var(4)?;
        if kind == 4 {
            dr.skip(1)?;
            let cnt = dr.var(RECORD_MAX / 32)?;
            dr.skip(cnt)?;
        } else {
            dr.skip(if kind == 3 { 3 } else { 1 })?;
        }
    }
    let sc = dr.var(ITEMS_MAX)?;
    let mut shapes: Vec<Vec<usize>> = Vec::with_capacity(sc.min(4096));
    for _ in 0..sc {
        let sz = dr.var(65536)?;
        let mut sh = Vec::with_capacity(sz.min(4096));
        for _ in 0..sz {
            let hid = dr.var(headers.len())?;
            if hid >= headers.len() {
                return Err("shape header index oob".into());
            }
            sh.push(hid);
        }
        shapes.push(sh);
    }
    dr.end()?;

    struct DictCtx<'a> {
        dict_raw: &'a [u8],
        headers: Vec<Vec<u8>>,
        values: Vec<usize>,
        hash_modes: Vec<u8>,
        hash_offs: Vec<usize>,
        hash_memo: Vec<Option<[u8; 32]>>,
        atom_offs: Vec<usize>,
        atom_memo: Vec<Option<Vec<u8>>>,
        shapes: Vec<Vec<usize>>,
        pages: &'a [PageMeta],
        tx_pages: &'a [TxPageOwned],
        first: u32,
        count: u32,
    }

    impl<'a> DictCtx<'a> {
        fn val(&self, i: usize) -> Result<&'a [u8], String> {
            let &off = self.values.get(i).ok_or("dict value index oob")?;
            let mut r = Reader::at(self.dict_raw, off);
            r.bytes()
        }
        fn identity(&mut self, i: usize, depth: u8) -> Result<[u8; 32], String> {
            if depth > 2 {
                return Err("hash recipe depth".into());
            }
            if let Some(&Some(m)) = self.hash_memo.get(i) {
                return Ok(m);
            }
            if i >= self.hash_memo.len() {
                return Err("hash recipe index oob".into());
            }
            let &mode = self.hash_modes.get(i).ok_or("hash mode index oob")?;
            let &off = self.hash_offs.get(i).ok_or("hash offset index oob")?;
            if mode == 0 {
                let end = off.checked_add(32).ok_or("hash raw offset overflow")?;
                let slice = self.dict_raw.get(off..end).ok_or("hash raw slice oob")?;
                let mut out = [0u8; 32];
                out.copy_from_slice(slice);
                self.hash_memo[i] = Some(out);
                return Ok(out);
            }
            let mut ar = Reader::at(self.dict_raw, off);
            let &nargs = RECIPE_ARGS.get(mode as usize).ok_or("bad recipe mode")?;
            if nargs > 6 {
                return Err("recipe nargs overflow".into());
            }
            let mut args = [0usize; 6];
            for slot in &mut args[..nargs] {
                *slot = ar.var(ITEMS_MAX)?;
            }
            let mut page_num: u64 = 0;
            if mode == 9 {
                page_num = ar.wide(u64::MAX as u128)? as u64;
            }
            let res = match mode {
                8 => {
                    let mut input = Vec::with_capacity(82);
                    input.extend_from_slice(b"\0B");
                    for &a in &args[..4] {
                        input.extend_from_slice(self.val(a)?);
                    }
                    let mut out = sha512_half(&input);
                    let tail = self.val(args[4])?;
                    if tail.len() != 8 {
                        return Err("hash recipe 8 tail len != 8".into());
                    }
                    out[24..32].copy_from_slice(tail);
                    out
                }
                9 => {
                    let base = self.identity(args[0], depth + 1)?;
                    let mut input = Vec::with_capacity(42);
                    input.extend_from_slice(b"\0d");
                    input.extend_from_slice(&base);
                    input.extend_from_slice(&page_num.to_be_bytes());
                    sha512_half(&input)
                }
                10 => {
                    let idx_in_seg = u32::try_from(args[0])
                        .map_err(|_| "ledger hash recipe idx overflow".to_string())?;
                    if idx_in_seg >= self.count {
                        return Err("ledger hash recipe oob".into());
                    }
                    let first_page_count = self
                        .pages
                        .first()
                        .map(|p| p.count)
                        .filter(|&c| c > 0)
                        .ok_or("XRPH page count is zero")?;
                    let seq = self
                        .first
                        .checked_add(idx_in_seg)
                        .ok_or("ledger hash recipe seq overflow")?;
                    let pi = (idx_in_seg / first_page_count) as usize;
                    let page = self.pages.get(pi).ok_or("ledger hash recipe page oob")?;
                    let tx_page = self
                        .tx_pages
                        .get(pi)
                        .ok_or("ledger hash recipe tx_page oob")?;
                    let row_idx = seq
                        .checked_sub(page.first)
                        .ok_or("ledger hash recipe row underflow")?
                        as usize;
                    let row = tx_page
                        .rows
                        .get(row_idx)
                        .ok_or("ledger hash recipe row oob")?;
                    let mut input = Vec::with_capacity(4 + row.header.len());
                    input.extend_from_slice(b"LWR\0");
                    input.extend_from_slice(&row.header);
                    sha512_half(&input)
                }
                1 => {
                    let t = u32::try_from(args[0])
                        .map_err(|_| "tx hash recipe idx overflow".to_string())?;
                    let pi = self
                        .pages
                        .partition_point(|p| p.tx_first <= t)
                        .saturating_sub(1);
                    let page = self.pages.get(pi).ok_or("tx hash recipe page oob")?;
                    let tx_page = self.tx_pages.get(pi).ok_or("tx hash recipe tx_page oob")?;
                    let flat_idx = t
                        .checked_sub(page.tx_first)
                        .ok_or("tx hash recipe flat underflow")?
                        as usize;
                    let tx_bytes = tx_page
                        .flat
                        .get(flat_idx)
                        .ok_or("tx hash recipe flat oob")?;
                    let mut input = Vec::with_capacity(4 + tx_bytes.len());
                    input.extend_from_slice(b"TXN\0");
                    input.extend_from_slice(tx_bytes);
                    sha512_half(&input)
                }
                2..=7 => {
                    let ns = b"aorTCO"[(mode - 2) as usize];
                    let mut input = Vec::with_capacity(64);
                    input.push(0);
                    input.push(ns);
                    for &a in &args[..nargs] {
                        input.extend_from_slice(self.val(a)?);
                    }
                    sha512_half(&input)
                }
                _ => return Err("bad recipe mode".into()),
            };
            self.hash_memo[i] = Some(res);
            Ok(res)
        }
        fn atom(&mut self, i: usize) -> Result<Vec<u8>, String> {
            if let Some(Some(m)) = self.atom_memo.get(i) {
                return Ok(m.clone());
            }
            let &off = self.atom_offs.get(i).ok_or("atom index oob")?;
            let mut ar = Reader::at(self.dict_raw, off);
            let hdr_idx = ar.var(self.headers.len())?;
            let kind = ar.var(4)?;
            let mut out = self
                .headers
                .get(hdr_idx)
                .ok_or("atom header index oob")?
                .clone();
            match kind {
                0 => out.extend_from_slice(self.val(ar.var(ITEMS_MAX)?)?),
                1 => {
                    let id = self.identity(ar.var(ITEMS_MAX)?, 0)?;
                    out.extend_from_slice(&id);
                }
                2 => {
                    out.push(0x14);
                    out.extend_from_slice(self.val(ar.var(ITEMS_MAX)?)?);
                }
                3 => {
                    for _ in 0..3 {
                        out.extend_from_slice(self.val(ar.var(ITEMS_MAX)?)?);
                    }
                }
                4 => {
                    let prefix = self.val(ar.var(ITEMS_MAX)?)?;
                    let entries = ar.var(RECORD_MAX / 32)?;
                    out.extend_from_slice(prefix);
                    for _ in 0..entries {
                        let id = self.identity(ar.var(ITEMS_MAX)?, 0)?;
                        out.extend_from_slice(&id);
                    }
                }
                _ => return Err("bad atom kind".into()),
            }
            self.atom_memo[i] = Some(out.clone());
            Ok(out)
        }
        fn view_into(
            &mut self,
            r: &mut Reader<'_>,
            key: usize,
            cache: &mut HashMap<usize, Vec<usize>>,
            out: &mut Vec<u8>,
        ) -> Result<(), String> {
            let sh_idx = r.var(self.shapes.len())?;
            let shape = self.shapes.get(sh_idx).ok_or("shape index oob")?.clone();
            let mask = r.take(shape.len().div_ceil(8))?;
            let hlen = self.headers.len();
            let entry = cache.entry(key).or_insert_with(|| vec![usize::MAX; hlen]);
            let mut aids = Vec::with_capacity(shape.len());
            for (j, &hid) in shape.iter().enumerate() {
                let slot = entry.get_mut(hid).ok_or("shape header index oob")?;
                if (mask[j / 8] & (1 << (j % 8))) != 0 {
                    *slot = r.var(self.atom_offs.len())?;
                }
                let aid = *slot;
                if aid == usize::MAX {
                    return Err("missing page anchor".into());
                }
                aids.push(aid);
            }
            for aid in aids {
                out.extend_from_slice(&self.atom(aid)?);
            }
            Ok(())
        }
        fn node_into(
            &mut self,
            r: &mut Reader<'_>,
            cache: &mut HashMap<usize, Vec<usize>>,
            out: &mut Vec<u8>,
            depth: u8,
        ) -> Result<(), String> {
            if depth > 64 {
                return Err("node depth".into());
            }
            let tag = r.byte()?;
            if tag == 0 {
                let aid = r.var(self.atom_offs.len())?;
                out.extend_from_slice(&self.atom(aid)?);
                return Ok(());
            }
            let hid = r.var(self.headers.len())?;
            let end = r.bytes()?;
            out.extend_from_slice(self.headers.get(hid).ok_or("node header index oob")?);
            if tag == 2 {
                let key = r.var(self.hash_modes.len())?;
                let reset = r.byte()?;
                if reset != 0 {
                    cache.remove(&key);
                }
                self.view_into(r, key, cache, out)?;
            } else if tag == 1 {
                let cnt = r.var(1_000_000)?;
                for _ in 0..cnt {
                    self.node_into(r, cache, out, depth + 1)?;
                }
            } else {
                return Err("bad node tag".into());
            }
            out.extend_from_slice(end);
            Ok(())
        }
        fn skip_view(
            &self,
            r: &mut Reader<'_>,
            key: usize,
            cache: &mut HashMap<usize, Vec<usize>>,
        ) -> Result<(), String> {
            let sh_idx = r.var(self.shapes.len())?;
            let shape = self.shapes.get(sh_idx).ok_or("shape index oob")?;
            let mask = r.take(shape.len().div_ceil(8))?;
            let hlen = self.headers.len();
            let entry = cache.entry(key).or_insert_with(|| vec![usize::MAX; hlen]);
            for (j, &hid) in shape.iter().enumerate() {
                if (mask[j / 8] & (1 << (j % 8))) != 0 {
                    let slot = entry.get_mut(hid).ok_or("shape header index oob")?;
                    *slot = r.var(self.atom_offs.len())?;
                }
            }
            Ok(())
        }
    }

    let mut ctx = DictCtx {
        dict_raw: &dict_raw,
        headers,
        values,
        hash_modes,
        hash_offs,
        hash_memo: vec![None; idc],
        atom_offs,
        atom_memo: vec![None; ac],
        shapes,
        pages: &pages,
        tx_pages: &tx_pages,
        first,
        count,
    };

    // 3. Decode each history page into BinaryLedger (header + (tx_blob, meta_blob)).
    let mut out_ledgers = Vec::with_capacity((count as usize).min(4096));
    for i in 0..n {
        let hist_raw = decompress_section(2 + 2 * i)?;
        let mut hr = Reader::new(&hist_raw);
        let p = &pages[i];
        if hr.var(256)? != p.count as usize {
            return Err("history page count mismatch".into());
        }
        let mut cache: HashMap<usize, Vec<usize>> = HashMap::with_capacity(4096);
        for row in &tx_pages[i].rows {
            let mc = hr.var(1_000_000)?;
            if mc != row.txs.len() {
                return Err("metadata count mismatch".into());
            }
            let mut metas: Vec<Vec<u8>> = vec![Vec::new(); mc];
            for _ in 0..mc {
                let at = hr.var(mc)?;
                let len = hr.var(RECORD_MAX)?;
                let tag = hr.byte()?;
                let mut m = Vec::with_capacity(len);
                if tag == 0 {
                    m.extend_from_slice(hr.bytes()?);
                } else if tag == 1 {
                    let cnt = hr.var(65536)?;
                    for _ in 0..cnt {
                        ctx.node_into(&mut hr, &mut cache, &mut m, 0)?;
                    }
                } else {
                    return Err("bad metadata tag".into());
                }
                if m.len() != len {
                    return Err(format!("metadata size mismatch: {} vs {len}", m.len()));
                }
                let slot = metas.get_mut(at).ok_or("metadata index oob")?;
                *slot = m;
            }
            // Skip object patches while keeping the page view cache in sync!
            let pc = hr.var(1_000_000)?;
            for _ in 0..pc {
                let kid = hr.var(ctx.hash_modes.len())?;
                let len = hr.var(RECORD_MAX)?;
                if len == 0 {
                    cache.remove(&kid);
                } else {
                    let tag = hr.byte()?;
                    if tag == 0 {
                        hr.bytes()?;
                    } else if tag == 1 {
                        ctx.skip_view(&mut hr, kid, &mut cache)?;
                    } else {
                        return Err("bad patch tag".into());
                    }
                }
            }
            let txs = row.txs.iter().cloned().zip(metas).collect();
            out_ledgers.push(BinaryLedger {
                seq: row.seq,
                header: row.header.clone(),
                txs,
            });
        }
        hr.end()?;
    }

    Ok(out_ledgers)
}
