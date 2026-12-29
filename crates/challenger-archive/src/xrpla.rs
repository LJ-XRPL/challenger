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
const SEGMENT_DECOMPRESSED_MAX: usize = 512 << 20;
const ATOM_MEMO_MAX: usize = 128 << 20;
const SEGMENT_OUTPUT_MAX: usize = 512 << 20;
const MAX_HIST_STEPS: usize = 32_000_000;
const VIEW_CACHE_MAX: usize = 64 << 20;
const VIEW_CACHE_ENTRY_OVERHEAD: usize = std::mem::size_of::<(usize, Vec<usize>)>() + 16;
const PAGE_OUTPUT_OVERHEAD: usize = std::mem::size_of::<TxPageOwned>();
const LEDGER_OUTPUT_OVERHEAD: usize =
    std::mem::size_of::<TxRowOwned>() + std::mem::size_of::<Vec<Vec<u8>>>();
const TX_OUTPUT_OVERHEAD: usize =
    2 * std::mem::size_of::<Vec<u8>>() + std::mem::size_of::<(usize, usize)>();
const CATALOG_POINTER_MAX: usize = 64 << 10;
const CATALOG_MAX: usize = 64 << 20;
const DIRECTORY_MAX: usize = 64 << 20;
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

async fn read_response_bounded(
    mut resp: reqwest::Response,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, String> {
    if let Some(cl) = resp.content_length() {
        if cl > max_bytes as u64 {
            return Err(format!(
                "{label}: content-length {cl} exceeds limit {max_bytes}"
            ));
        }
    }
    let initial_cap = resp
        .content_length()
        .and_then(|cl| usize::try_from(cl).ok())
        .unwrap_or(0)
        .min(max_bytes)
        .min(64 * 1024);
    let mut buf = Vec::with_capacity(initial_cap);
    while let Some(chunk) = resp.chunk().await.map_err(|e| format!("{label}: {e}"))? {
        let new_len = buf
            .len()
            .checked_add(chunk.len())
            .ok_or_else(|| format!("{label}: response size overflow"))?;
        if new_len > max_bytes {
            return Err(format!("{label}: response body exceeds limit {max_bytes}"));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

pub async fn fetch_catalog(http: &reqwest::Client, mirror: &str) -> Result<Catalog, String> {
    let base = mirror.trim_end_matches('/');
    let cur_url = format!("{base}/catalog/current.json");
    let cur_resp = http
        .get(&cur_url)
        .send()
        .await
        .map_err(|e| format!("fetch {cur_url}: {e}"))?
        .error_for_status()
        .map_err(|e| format!("status {cur_url}: {e}"))?;
    let cur_raw =
        read_response_bounded(cur_resp, CATALOG_POINTER_MAX, &format!("read {cur_url}")).await?;
    let cur: CurrentPointer =
        serde_json::from_slice(&cur_raw).map_err(|e| format!("json {cur_url}: {e}"))?;

    let cat_url = format!("{base}/{}", cur.object.trim_start_matches('/'));
    let cat_resp = http
        .get(&cat_url)
        .send()
        .await
        .map_err(|e| format!("fetch {cat_url}: {e}"))?
        .error_for_status()
        .map_err(|e| format!("status {cat_url}: {e}"))?;
    let raw = read_response_bounded(cat_resp, CATALOG_MAX, &format!("bytes {cat_url}")).await?;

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
    let dir_bytes_len = 56u64
        .checked_mul(u64::from(range.segments))
        .and_then(|v| v.checked_add(92 + 48))
        .ok_or_else(|| "XRPP directory length overflow".to_string())?;
    if dir_bytes_len > DIRECTORY_MAX as u64 {
        return Err(format!(
            "XRPP directory length {dir_bytes_len} exceeds DIRECTORY_MAX ({DIRECTORY_MAX})"
        ));
    }
    let range_end = dir_bytes_len
        .checked_sub(1)
        .ok_or_else(|| "XRPP directory range underflow".to_string())?;
    let resp = http
        .get(&url)
        .header("Range", format!("bytes=0-{range_end}"))
        .send()
        .await
        .map_err(|e| format!("range dir {url}: {e}"))?
        .error_for_status()
        .map_err(|e| format!("range dir status {url}: {e}"))?;
    let data =
        read_response_bounded(resp, dir_bytes_len as usize, &format!("range dir {url}")).await?;
    parse_xrpp_directory(&data, &range.directory_sha256, range.size)
}

pub async fn fetch_xrpp_segment(
    http: &reqwest::Client,
    mirror: &str,
    range: &CatalogRange,
    seg: &XrppSegment,
) -> Result<Vec<u8>, String> {
    if seg.length == 0 || seg.length > SEGMENT_MAX as u64 {
        return Err(format!(
            "invalid XRPP segment length {} (must be in 1..={SEGMENT_MAX})",
            seg.length
        ));
    }
    let url = format!(
        "{}/{}",
        mirror.trim_end_matches('/'),
        range.object.trim_start_matches('/')
    );
    let end = seg
        .offset
        .checked_add(seg.length)
        .and_then(|v| v.checked_sub(1))
        .ok_or_else(|| "XRPP segment range overflow".to_string())?;
    let seg_len = seg.length as usize;
    let mut last_err = String::new();
    for attempt in 0..5usize {
        match http
            .get(&url)
            .header("Range", format!("bytes={}-{end}", seg.offset))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => {
                match read_response_bounded(resp, seg_len, "segment").await {
                    Ok(b) if b.len() == seg_len => return Ok(b),
                    Ok(b) => last_err = format!("short segment read: {} vs {seg_len}", b.len()),
                    Err(e) => last_err = e,
                }
            }
            Ok(resp) => last_err = format!("HTTP {}", resp.status()),
            Err(e) => last_err = e.to_string(),
        }
        tokio::time::sleep(std::time::Duration::from_millis(300 * (attempt as u64 + 1))).await;
    }
    Err(format!(
        "fetch segment {}..{}: {last_err}",
        seg.first,
        seg.first.saturating_add(seg.count.saturating_sub(1))
    ))
}

fn le_u16(d: &[u8], at: usize) -> Result<u16, String> {
    let end = at
        .checked_add(2)
        .ok_or_else(|| "truncated u16".to_string())?;
    d.get(at..end)
        .and_then(|s| s.try_into().ok())
        .map(u16::from_le_bytes)
        .ok_or_else(|| "truncated u16".into())
}
fn le_u32(d: &[u8], at: usize) -> Result<u32, String> {
    let end = at
        .checked_add(4)
        .ok_or_else(|| "truncated u32".to_string())?;
    d.get(at..end)
        .and_then(|s| s.try_into().ok())
        .map(u32::from_le_bytes)
        .ok_or_else(|| "truncated u32".into())
}
fn le_u64(d: &[u8], at: usize) -> Result<u64, String> {
    let end = at
        .checked_add(8)
        .ok_or_else(|| "truncated u64".to_string())?;
    d.get(at..end)
        .and_then(|s| s.try_into().ok())
        .map(u64::from_le_bytes)
        .ok_or_else(|| "truncated u64".into())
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
    if dir_size > DIRECTORY_MAX {
        return Err(format!(
            "XRPP directory size {dir_size} exceeds DIRECTORY_MAX ({DIRECTORY_MAX})"
        ));
    }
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
        if s_first != expected_seq
            || s_count == 0
            || s_off != offset
            || s_len == 0
            || s_len > SEGMENT_MAX as u64
        {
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

fn var_encoded_len(mut n: u64) -> usize {
    let mut len = 1usize;
    while n >= 128 {
        len += 1;
        n >>= 7;
    }
    len
}

fn push_var_bounded(out: &mut Vec<u8>, n: u64, limit: usize) -> Result<(), String> {
    let need = var_encoded_len(n);
    if out.len().checked_add(need).is_none_or(|t| t > limit) {
        return Err("XTC1 decoded output exceeds SECTION_MAX".into());
    }
    push_var(out, n);
    Ok(())
}

fn push_slice_bounded(out: &mut Vec<u8>, b: &[u8], limit: usize) -> Result<(), String> {
    if out.len().checked_add(b.len()).is_none_or(|t| t > limit) {
        return Err("XTC1 decoded output exceeds SECTION_MAX".into());
    }
    out.extend_from_slice(b);
    Ok(())
}

fn push_blob_bounded(out: &mut Vec<u8>, b: &[u8], limit: usize) -> Result<(), String> {
    let need = var_encoded_len(b.len() as u64)
        .checked_add(b.len())
        .ok_or_else(|| "XTC1 decoded output size overflow".to_string())?;
    if out.len().checked_add(need).is_none_or(|t| t > limit) {
        return Err("XTC1 decoded output exceeds SECTION_MAX".into());
    }
    push_blob(out, b);
    Ok(())
}

enum XtcColumn<'a> {
    Slices(Vec<&'a [u8]>),
    Dict {
        dict: Vec<&'a [u8]>,
        indices: Vec<usize>,
    },
    Numeric {
        width: usize,
        bytes: Vec<u8>,
    },
}

impl<'a> XtcColumn<'a> {
    fn get(&self, idx: usize) -> Option<&[u8]> {
        match self {
            Self::Slices(vals) => vals.get(idx).copied(),
            Self::Dict { dict, indices } => indices.get(idx).and_then(|&d| dict.get(d).copied()),
            Self::Numeric { width, bytes } => {
                let start = idx.checked_mul(*width)?;
                let end = start.checked_add(*width)?;
                bytes.get(start..end)
            }
        }
    }
}

/// Decodes `XTC1` columnar transaction page into canonical flat tx-page bytes.
#[cfg(test)]
fn decode_transaction_columns(data: &[u8]) -> Result<Vec<u8>, String> {
    decode_transaction_columns_with_limit(data, SECTION_MAX)
}

fn decode_transaction_columns_with_limit(data: &[u8], limit: usize) -> Result<Vec<u8>, String> {
    let mut r = Reader::new(data);
    if r.take(4)? != b"XTC1" {
        return Err("bad XTC1 magic".into());
    }
    let header_bytes = r.bytes()?;
    let ns = r.var(1_000_000.min(data.len()))?;
    let mut mem_bytes: usize = 0;
    let mut charge = |n: usize| -> Result<(), String> {
        mem_bytes = mem_bytes
            .checked_add(n)
            .filter(|&t| t <= limit)
            .ok_or_else(|| "XTC1 decoded column data exceeds SECTION_MAX".to_string())?;
        Ok(())
    };
    let mut shapes: Vec<Vec<(&[u8], usize)>> = Vec::with_capacity(ns.min(4096));
    for _ in 0..ns {
        charge(std::mem::size_of::<Vec<(&[u8], usize)>>())?;
        let n = r.var(65536)?;
        let mut s = Vec::with_capacity(n.min(4096));
        for _ in 0..n {
            let lit = r.bytes()?;
            let c = r.var(65536)?;
            charge(std::mem::size_of::<(&[u8], usize)>())?;
            s.push((lit, c));
        }
        shapes.push(s);
    }
    let mut layout = Reader::new(r.bytes()?);
    let nc = r.var(65536)?;
    let mut columns: Vec<XtcColumn<'_>> = Vec::with_capacity(nc.min(4096));
    for _ in 0..nc {
        charge(std::mem::size_of::<XtcColumn<'_>>())?;
        let width = r.var(64)?;
        let mut c = Reader::new(r.bytes()?);
        let mode = c.byte()?;
        let count = c.var(SECTION_MAX)?;
        let mut q = Reader::new(c.bytes()?);
        c.end()?;
        fn take_col_slice<'a>(qr: &mut Reader<'a>, width: usize) -> Result<&'a [u8], String> {
            if width > 0 {
                qr.take(width)
            } else {
                qr.bytes()
            }
        }
        let col = match mode {
            0 => {
                let mut vals = Vec::with_capacity(count.min(4096));
                for _ in 0..count {
                    let s = take_col_slice(&mut q, width)?;
                    let elem_bytes = std::mem::size_of::<&[u8]>()
                        .checked_add(s.len())
                        .ok_or("XTC1 decoded column data exceeds SECTION_MAX")?;
                    charge(elem_bytes)?;
                    vals.push(s);
                }
                XtcColumn::Slices(vals)
            }
            1 => {
                let dn = q.var(count)?;
                let mut dict = Vec::with_capacity(dn.min(4096));
                for _ in 0..dn {
                    charge(std::mem::size_of::<&[u8]>())?;
                    dict.push(take_col_slice(&mut q, width)?);
                }
                let mut indices = Vec::with_capacity(count.min(4096));
                for _ in 0..count {
                    let idx = q.var(dn)?;
                    let entry = dict.get(idx).ok_or("col dict oob")?;
                    let elem_bytes = std::mem::size_of::<usize>()
                        .checked_add(entry.len())
                        .ok_or("XTC1 decoded column data exceeds SECTION_MAX")?;
                    charge(elem_bytes)?;
                    indices.push(idx);
                }
                XtcColumn::Dict { dict, indices }
            }
            2 => {
                if width == 0 || width > 8 {
                    return Err("bad numeric col width".into());
                }
                let col_bytes = count
                    .checked_mul(width)
                    .ok_or("numeric col size overflow")?;
                charge(col_bytes)?;
                let mut last: i128 = 0;
                let bound: u128 = 1u128 << (width * 8);
                let mut bytes = Vec::with_capacity(col_bytes.min(65_536));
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
                    let mut v = [0u8; 8];
                    for j in (0..width).rev() {
                        v[j] = (x & 255) as u8;
                        x >>= 8;
                    }
                    bytes.extend_from_slice(&v[..width]);
                }
                XtcColumn::Numeric { width, bytes }
            }
            _ => return Err("unknown XTC1 col mode".into()),
        };
        q.end()?;
        columns.push(col);
    }
    r.end()?;

    let mut h = Reader::new(header_bytes);
    let n = h.var(256)?;
    let mut out = Vec::new();
    push_var_bounded(&mut out, n as u64, limit)?;
    let mut positions = vec![0usize; columns.len()];
    for _ in 0..n {
        let seq = h.little(4)? as u32;
        let hdr = h.bytes()?;
        let count = h.var(1_000_000)?;
        push_slice_bounded(&mut out, &seq.to_le_bytes(), limit)?;
        push_blob_bounded(&mut out, hdr, limit)?;
        push_var_bounded(&mut out, count as u64, limit)?;
        for _ in 0..count {
            let size = layout.var(RECORD_MAX)?;
            let sid = layout.var(shapes.len())?;
            let tx_wire_len = var_encoded_len(size as u64)
                .checked_add(size)
                .ok_or("XTC1 decoded output size overflow")?;
            if out.len().checked_add(tx_wire_len).is_none_or(|t| t > limit) {
                return Err("XTC1 decoded output exceeds SECTION_MAX".into());
            }
            let mut tx = Vec::with_capacity(size.min(65_536));
            if sid == 0 {
                let raw_tx = layout.bytes()?;
                if raw_tx.len() != size {
                    return Err("XTC1 tx size mismatch".into());
                }
                tx.extend_from_slice(raw_tx);
            } else {
                let shape = shapes.get(sid - 1).ok_or("shape id oob")?;
                for &(lit, cid) in shape {
                    if tx.len().checked_add(lit.len()).is_none_or(|t| t > size) {
                        return Err("XTC1 tx size limit exceeded".into());
                    }
                    tx.extend_from_slice(lit);
                    if cid > 0 {
                        let pos_slot = positions.get_mut(cid - 1).ok_or("col id oob")?;
                        let p = *pos_slot;
                        *pos_slot += 1;
                        let col = columns.get(cid - 1).ok_or("col id oob")?;
                        let val = col.get(p).ok_or("col pos oob")?;
                        if tx.len().checked_add(val.len()).is_none_or(|t| t > size) {
                            return Err("XTC1 tx size limit exceeded".into());
                        }
                        tx.extend_from_slice(val);
                    }
                }
            }
            if tx.len() != size {
                return Err("XTC1 tx size mismatch".into());
            }
            push_blob_bounded(&mut out, &tx, limit)?;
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
    flat_refs: Vec<(usize, usize)>,
}

struct ViewCache {
    entries: HashMap<usize, Vec<usize>>,
    bytes: usize,
    max_bytes: usize,
}

impl ViewCache {
    fn new(max_bytes: usize) -> Self {
        Self {
            entries: HashMap::new(),
            bytes: 0,
            max_bytes,
        }
    }

    fn remove(&mut self, key: &usize) {
        if let Some(v) = self.entries.remove(key) {
            let sz = v
                .len()
                .saturating_mul(std::mem::size_of::<usize>())
                .saturating_add(VIEW_CACHE_ENTRY_OVERHEAD);
            self.bytes = self.bytes.saturating_sub(sz);
        }
    }

    fn get_or_insert(&mut self, key: usize, hlen: usize) -> Result<&mut Vec<usize>, String> {
        if !self.entries.contains_key(&key) {
            let entry_bytes = hlen
                .checked_mul(std::mem::size_of::<usize>())
                .and_then(|v| v.checked_add(VIEW_CACHE_ENTRY_OVERHEAD))
                .ok_or_else(|| "XRPH view cache size overflow".to_string())?;
            let next_bytes = self
                .bytes
                .checked_add(entry_bytes)
                .ok_or_else(|| "XRPH view cache size overflow".to_string())?;
            if next_bytes > self.max_bytes {
                return Err("XRPH view cache exceeds VIEW_CACHE_MAX".into());
            }
            self.bytes = next_bytes;
            self.entries.insert(key, vec![usize::MAX; hlen]);
        }
        self.entries
            .get_mut(&key)
            .ok_or_else(|| "XRPH view cache missing entry".to_string())
    }
}

/// Decodes an entire `XRPH` v2/v3 segment into verified `BinaryLedger` records (`header` + `(tx, meta)`).
pub fn decode_xrph_segment(
    data: &[u8],
    expected_digest: &[u8; 32],
) -> Result<Vec<BinaryLedger>, String> {
    decode_xrph_segment_with_limits(data, expected_digest, SEGMENT_OUTPUT_MAX, VIEW_CACHE_MAX)
}

fn decode_xrph_segment_with_limits(
    data: &[u8],
    expected_digest: &[u8; 32],
    output_max: usize,
    view_cache_max: usize,
) -> Result<Vec<BinaryLedger>, String> {
    decode_xrph_segment_with_budgets(
        data,
        expected_digest,
        output_max,
        view_cache_max,
        SECTION_MAX,
    )
}

fn decode_xrph_segment_with_budgets(
    data: &[u8],
    expected_digest: &[u8; 32],
    output_max: usize,
    view_cache_max: usize,
    section_mem_max: usize,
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
    let mut total_decompressed: usize = 0;
    for _ in 0..section_count {
        let size = r.little(4)? as usize;
        let length = r.little(4)? as usize;
        if size > SECTION_MAX {
            return Err(format!("XRPH section size {size} exceeds SECTION_MAX"));
        }
        total_decompressed = total_decompressed
            .checked_add(size)
            .ok_or_else(|| "XRPH cumulative decompressed size overflow".to_string())?;
        if total_decompressed > SEGMENT_DECOMPRESSED_MAX {
            return Err(format!(
                "XRPH cumulative decompressed size {total_decompressed} exceeds SEGMENT_DECOMPRESSED_MAX"
            ));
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
    let mut remaining_output = output_max;
    let charge_output = |remaining: &mut usize, n: usize| -> Result<(), String> {
        if n > *remaining {
            return Err("XRPH segment decoded output exceeds SEGMENT_OUTPUT_MAX".into());
        }
        *remaining -= n;
        Ok(())
    };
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
            let orig_len = raw.len();
            raw = match mode {
                0 => raw[1..].to_vec(),
                1 => decode_transaction_columns_with_limit(&raw[1..], section_mem_max)?,
                _ => return Err(format!("unknown v3 tx page mode {mode}")),
            };
            if raw.len() > orig_len {
                total_decompressed = total_decompressed
                    .checked_add(raw.len() - orig_len)
                    .ok_or_else(|| "XRPH cumulative decompressed size overflow".to_string())?;
                if total_decompressed > SEGMENT_DECOMPRESSED_MAX {
                    return Err(format!(
                        "XRPH cumulative decompressed size {total_decompressed} exceeds SEGMENT_DECOMPRESSED_MAX"
                    ));
                }
            }
        }
        let mut tr = Reader::new(&raw);
        let p = &pages[i];
        if tr.var(256)? != p.count as usize {
            return Err("tx page ledger count mismatch".into());
        }
        let mut rows = Vec::with_capacity((p.count as usize).min(256));
        let mut flat_refs = Vec::new();
        charge_output(&mut remaining_output, PAGE_OUTPUT_OVERHEAD)?;
        let end_seq = p
            .first
            .checked_add(p.count)
            .ok_or_else(|| "tx page seq range overflow".to_string())?;
        for (row_idx, seq) in (p.first..end_seq).enumerate() {
            if tr.little(4)? as u32 != seq {
                return Err("tx page seq mismatch".into());
            }
            let hdr_slice = tr.bytes()?;
            charge_output(
                &mut remaining_output,
                hdr_slice.len().saturating_add(LEDGER_OUTPUT_OVERHEAD),
            )?;
            let hdr = hdr_slice.to_vec();
            let tc = tr.var(1_000_000)?;
            let mut txs = Vec::with_capacity(tc.min(4096));
            for tx_idx in 0..tc {
                let tx_slice = tr.bytes()?;
                charge_output(
                    &mut remaining_output,
                    tx_slice.len().saturating_add(TX_OUTPUT_OVERHEAD),
                )?;
                txs.push(tx_slice.to_vec());
                flat_refs.push((row_idx, tx_idx));
            }
            rows.push(TxRowOwned {
                seq,
                header: hdr,
                txs,
            });
        }
        tr.end()?;
        if flat_refs.len() != p.tx_count as usize {
            return Err("tx page tx_count mismatch".into());
        }
        tx_pages.push(TxPageOwned { rows, flat_refs });
    }

    // 2. Decode XHD2 segment dictionary.
    let dict_raw = decompress_section(0)?;
    let mut dr = Reader::new(&dict_raw);
    if dr.take(4)? != b"XHD2" {
        return Err("invalid XHD2 dictionary magic".into());
    }
    let mut xhd2_mem_bytes: usize = 0;
    let mut charge_xhd2 = |bytes: usize| -> Result<(), String> {
        xhd2_mem_bytes = xhd2_mem_bytes
            .checked_add(bytes)
            .filter(|&t| t <= section_mem_max)
            .ok_or("XHD2 dictionary exceeds SECTION_MAX")?;
        Ok(())
    };
    let hc = dr.var(65536)?;
    let mut headers: Vec<Vec<u8>> = Vec::with_capacity(hc.min(4096));
    for _ in 0..hc {
        let hb = dr.bytes()?;
        charge_xhd2(std::mem::size_of::<Vec<u8>>().saturating_add(hb.len()))?;
        headers.push(hb.to_vec());
    }
    let vc = dr.var(ITEMS_MAX)?;
    let mut values: Vec<usize> = Vec::with_capacity(vc.min(4096));
    for _ in 0..vc {
        charge_xhd2(std::mem::size_of::<usize>())?;
        values.push(dr.pos);
        dr.bytes()?;
    }
    let idc = dr.var(ITEMS_MAX)?;
    let mut hash_modes: Vec<u8> = Vec::with_capacity(idc.min(4096));
    let mut hash_offs: Vec<usize> = Vec::with_capacity(idc.min(4096));
    let id_entry_bytes = std::mem::size_of::<u8>()
        + std::mem::size_of::<usize>()
        + std::mem::size_of::<Option<[u8; 32]>>();
    for _ in 0..idc {
        charge_xhd2(id_entry_bytes)?;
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
    let atom_entry_bytes = std::mem::size_of::<usize>() + std::mem::size_of::<Option<Vec<u8>>>();
    for _ in 0..ac {
        charge_xhd2(atom_entry_bytes)?;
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
        charge_xhd2(std::mem::size_of::<Vec<usize>>())?;
        let sz = dr.var(65536)?;
        let mut sh = Vec::with_capacity(sz.min(4096));
        for _ in 0..sz {
            let hid = dr.var(headers.len())?;
            if hid >= headers.len() {
                return Err("shape header index oob".into());
            }
            charge_xhd2(std::mem::size_of::<usize>())?;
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
        atom_memo_bytes: usize,
        shapes: &'a [Vec<usize>],
        pages: &'a [PageMeta],
        tx_pages: &'a [TxPageOwned],
        first: u32,
        count: u32,
        remaining_steps: usize,
    }

    impl<'a> DictCtx<'a> {
        fn charge_steps(&mut self, steps: usize) -> Result<(), String> {
            self.remaining_steps = self
                .remaining_steps
                .checked_sub(steps)
                .ok_or_else(|| "XRPH history decode exceeds MAX_HIST_STEPS".to_string())?;
            Ok(())
        }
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
                    let &(row_idx, tx_idx) = tx_page
                        .flat_refs
                        .get(flat_idx)
                        .ok_or("tx hash recipe flat oob")?;
                    let tx_bytes = tx_page
                        .rows
                        .get(row_idx)
                        .and_then(|r| r.txs.get(tx_idx))
                        .ok_or("tx hash recipe row/tx oob")?;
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
        fn append_bounded(
            out: &mut Vec<u8>,
            bytes: &[u8],
            max_len: usize,
            remaining_output: &mut usize,
        ) -> Result<(), String> {
            let new_len = out
                .len()
                .checked_add(bytes.len())
                .ok_or_else(|| "XRPH metadata length overflow".to_string())?;
            if new_len > max_len {
                return Err(format!(
                    "XRPH metadata length {new_len} exceeds declared length {max_len}"
                ));
            }
            if bytes.len() > *remaining_output {
                return Err("XRPH segment decoded output exceeds SEGMENT_OUTPUT_MAX".into());
            }
            *remaining_output -= bytes.len();
            out.extend_from_slice(bytes);
            Ok(())
        }
        fn atom_into(
            &mut self,
            i: usize,
            out: &mut Vec<u8>,
            max_len: usize,
            remaining_output: &mut usize,
        ) -> Result<(), String> {
            self.charge_steps(1)?;
            if let Some(Some(m)) = self.atom_memo.get(i) {
                return Self::append_bounded(out, m, max_len, remaining_output);
            }
            if i >= self.atom_memo.len() {
                return Err("atom index oob".into());
            }
            let &off = self.atom_offs.get(i).ok_or("atom index oob")?;
            let mut ar = Reader::at(self.dict_raw, off);
            let hdr_idx = ar.var(self.headers.len())?;
            let kind = ar.var(4)?;
            let hdr = self.headers.get(hdr_idx).ok_or("atom header index oob")?;
            let mut built = Vec::with_capacity(hdr.len().min(65_536));
            let push_part =
                |dst: &mut Vec<u8>, part: &[u8], memo_used: usize| -> Result<(), String> {
                    let next = dst
                        .len()
                        .checked_add(part.len())
                        .ok_or_else(|| "XRPH atom size overflow".to_string())?;
                    if next > RECORD_MAX {
                        return Err("XRPH atom size exceeds RECORD_MAX".into());
                    }
                    let next_memo = memo_used
                        .checked_add(next)
                        .ok_or_else(|| "XRPH atom memo size overflow".to_string())?;
                    if next_memo > ATOM_MEMO_MAX {
                        return Err("XRPH atom memo exceeds ATOM_MEMO_MAX".into());
                    }
                    dst.extend_from_slice(part);
                    Ok(())
                };
            push_part(&mut built, hdr, self.atom_memo_bytes)?;
            match kind {
                0 => {
                    let v = self.val(ar.var(ITEMS_MAX)?)?;
                    push_part(&mut built, v, self.atom_memo_bytes)?;
                }
                1 => {
                    let id = self.identity(ar.var(ITEMS_MAX)?, 0)?;
                    push_part(&mut built, &id, self.atom_memo_bytes)?;
                }
                2 => {
                    push_part(&mut built, &[0x14], self.atom_memo_bytes)?;
                    let v = self.val(ar.var(ITEMS_MAX)?)?;
                    push_part(&mut built, v, self.atom_memo_bytes)?;
                }
                3 => {
                    for _ in 0..3 {
                        let v = self.val(ar.var(ITEMS_MAX)?)?;
                        push_part(&mut built, v, self.atom_memo_bytes)?;
                    }
                }
                4 => {
                    let prefix = self.val(ar.var(ITEMS_MAX)?)?;
                    let entries = ar.var(RECORD_MAX / 32)?;
                    self.charge_steps(entries)?;
                    push_part(&mut built, prefix, self.atom_memo_bytes)?;
                    for _ in 0..entries {
                        let id = self.identity(ar.var(ITEMS_MAX)?, 0)?;
                        push_part(&mut built, &id, self.atom_memo_bytes)?;
                    }
                }
                _ => return Err("bad atom kind".into()),
            }
            Self::append_bounded(out, &built, max_len, remaining_output)?;
            self.atom_memo_bytes += built.len();
            self.atom_memo[i] = Some(built);
            Ok(())
        }
        fn view_into(
            &mut self,
            r: &mut Reader<'_>,
            key: usize,
            cache: &mut ViewCache,
            out: &mut Vec<u8>,
            max_len: usize,
            remaining_output: &mut usize,
        ) -> Result<(), String> {
            let sh_idx = r.var(self.shapes.len())?;
            let shape: &'a [usize] = self.shapes.get(sh_idx).ok_or("shape index oob")?;
            self.charge_steps(shape.len().saturating_add(1))?;
            let mask = r.take(shape.len().div_ceil(8))?;
            let hlen = self.headers.len();
            let entry = cache.get_or_insert(key, hlen)?;
            for (j, &hid) in shape.iter().enumerate() {
                let slot = entry.get_mut(hid).ok_or("shape header index oob")?;
                if (mask[j / 8] & (1 << (j % 8))) != 0 {
                    *slot = r.var(self.atom_offs.len())?;
                }
                let aid = *slot;
                if aid == usize::MAX {
                    return Err("missing page anchor".into());
                }
                self.atom_into(aid, out, max_len, remaining_output)?;
            }
            Ok(())
        }
        fn node_into(
            &mut self,
            r: &mut Reader<'_>,
            cache: &mut ViewCache,
            out: &mut Vec<u8>,
            depth: u8,
            max_len: usize,
            remaining_output: &mut usize,
        ) -> Result<(), String> {
            self.charge_steps(1)?;
            if depth > 64 {
                return Err("node depth".into());
            }
            let tag = r.byte()?;
            if tag == 0 {
                let aid = r.var(self.atom_offs.len())?;
                self.atom_into(aid, out, max_len, remaining_output)?;
                return Ok(());
            }
            let hid = r.var(self.headers.len())?;
            let end = r.bytes()?;
            let hdr = self.headers.get(hid).ok_or("node header index oob")?;
            Self::append_bounded(out, hdr, max_len, remaining_output)?;
            if tag == 2 {
                let key = r.var(self.hash_modes.len())?;
                let reset = r.byte()?;
                if reset != 0 {
                    cache.remove(&key);
                }
                self.view_into(r, key, cache, out, max_len, remaining_output)?;
            } else if tag == 1 {
                let cnt = r.var(1_000_000)?;
                for _ in 0..cnt {
                    self.node_into(r, cache, out, depth + 1, max_len, remaining_output)?;
                }
            } else {
                return Err("bad node tag".into());
            }
            Self::append_bounded(out, end, max_len, remaining_output)?;
            Ok(())
        }
        fn skip_view(
            &mut self,
            r: &mut Reader<'_>,
            key: usize,
            cache: &mut ViewCache,
        ) -> Result<(), String> {
            let sh_idx = r.var(self.shapes.len())?;
            let shape: &'a [usize] = self.shapes.get(sh_idx).ok_or("shape index oob")?;
            self.charge_steps(shape.len().saturating_add(1))?;
            let mask = r.take(shape.len().div_ceil(8))?;
            let hlen = self.headers.len();
            let entry = cache.get_or_insert(key, hlen)?;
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
        atom_memo_bytes: 0,
        shapes: &shapes,
        pages: &pages,
        tx_pages: &tx_pages,
        first,
        count,
        remaining_steps: MAX_HIST_STEPS,
    };

    // 3. Decode each history page into per-ledger metadata, then move tx_pages into BinaryLedger.
    let mut all_metas: Vec<Vec<Vec<u8>>> = Vec::with_capacity((count as usize).min(4096));
    for i in 0..n {
        let hist_raw = decompress_section(2 + 2 * i)?;
        let mut hr = Reader::new(&hist_raw);
        let p = &pages[i];
        if hr.var(256)? != p.count as usize {
            return Err("history page count mismatch".into());
        }
        let mut cache = ViewCache::new(view_cache_max);
        for row in &tx_pages[i].rows {
            let mc = hr.var(1_000_000)?;
            if mc != row.txs.len() {
                return Err("metadata count mismatch".into());
            }
            let mut metas: Vec<Vec<u8>> = vec![Vec::new(); mc];
            for _ in 0..mc {
                ctx.charge_steps(1)?;
                let at = hr.var(mc)?;
                let len = hr.var(RECORD_MAX)?;
                let tag = hr.byte()?;
                let mut m = Vec::with_capacity(len.min(65_536));
                if tag == 0 {
                    DictCtx::append_bounded(&mut m, hr.bytes()?, len, &mut remaining_output)?;
                } else if tag == 1 {
                    let cnt = hr.var(65536)?;
                    for _ in 0..cnt {
                        ctx.node_into(&mut hr, &mut cache, &mut m, 0, len, &mut remaining_output)?;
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
                ctx.charge_steps(1)?;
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
            all_metas.push(metas);
        }
        hr.end()?;
    }

    drop(ctx);
    let mut out_ledgers = Vec::with_capacity(all_metas.len());
    let mut metas_iter = all_metas.into_iter();
    for page in tx_pages {
        for row in page.rows {
            let metas = metas_iter
                .next()
                .ok_or_else(|| "XRPH metadata ledger count underflow".to_string())?;
            let txs = row.txs.into_iter().zip(metas).collect();
            out_ledgers.push(BinaryLedger {
                seq: row.seq,
                header: row.header,
                txs,
            });
        }
    }

    Ok(out_ledgers)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_synthetic_xrpp_dir(s_len: u64) -> (Vec<u8>, String, u64) {
        let mut buf = vec![0u8; 92 + 56 + 48];
        buf[0..4].copy_from_slice(b"XRPP");
        buf[4..6].copy_from_slice(&1u16.to_le_bytes());
        buf[8..12].copy_from_slice(&100u32.to_le_bytes()); // first
        buf[12..16].copy_from_slice(&100u32.to_le_bytes()); // last
        buf[16..20].copy_from_slice(&1u32.to_le_bytes()); // n = 1 segment

        let dir_size = buf.len() as u64;
        let at = 92;
        buf[at..at + 4].copy_from_slice(&100u32.to_le_bytes()); // s_first
        buf[at + 4..at + 8].copy_from_slice(&1u32.to_le_bytes()); // s_count
        buf[at + 8..at + 16].copy_from_slice(&dir_size.to_le_bytes()); // s_off
        buf[at + 16..at + 24].copy_from_slice(&s_len.to_le_bytes()); // s_len

        let idx_off = dir_size + s_len;
        let idx_len = 16u64;
        let idx_at = 92 + 56;
        buf[idx_at..idx_at + 8].copy_from_slice(&idx_off.to_le_bytes());
        buf[idx_at + 8..idx_at + 16].copy_from_slice(&idx_len.to_le_bytes());

        let expected_sha256 = hex::encode(sha256(&buf));
        let file_size = idx_off + idx_len + 32;
        (buf, expected_sha256, file_size)
    }

    #[test]
    fn parse_xrpp_directory_rejects_zero_and_oversized_segment_length() {
        // Valid baseline passes
        let (ok_buf, ok_sha, ok_size) = build_synthetic_xrpp_dir(128);
        let dir = parse_xrpp_directory(&ok_buf, &ok_sha, ok_size).unwrap();
        assert_eq!(dir.segments.len(), 1);
        assert_eq!(dir.segments[0].length, 128);

        // (a) s_len == 0 must fail
        let (zero_buf, zero_sha, zero_size) = build_synthetic_xrpp_dir(0);
        let err_zero = parse_xrpp_directory(&zero_buf, &zero_sha, zero_size).unwrap_err();
        assert!(
            err_zero.contains("invalid XRPP segment table"),
            "unexpected error for s_len=0: {err_zero}"
        );

        // (b) s_len == SEGMENT_MAX + 1 must fail
        let (big_buf, big_sha, big_size) = build_synthetic_xrpp_dir(SEGMENT_MAX as u64 + 1);
        let err_big = parse_xrpp_directory(&big_buf, &big_sha, big_size).unwrap_err();
        assert!(
            err_big.contains("invalid XRPP segment table"),
            "unexpected error for oversized s_len: {err_big}"
        );
    }

    #[test]
    fn decode_transaction_columns_rejects_mode1_dict_and_shape_literal_oom_bombs() {
        const ENTRY_SIZE: usize = 64 * 1024;
        const REFS: usize = 10_000;

        // (a) Mode-1 width-0 column containing one 64 KiB dictionary entry referenced 10,000 times
        //     (640 MiB > SECTION_MAX = 128 MiB).
        {
            let mut hdr = Vec::new();
            push_var(&mut hdr, 1); // 1 ledger
            hdr.extend_from_slice(&1u32.to_le_bytes()); // seq
            push_blob(&mut hdr, b"hdr"); // header
            push_var(&mut hdr, REFS as u64); // 10,000 txs

            let mut layout = Vec::new();
            for _ in 0..REFS {
                push_var(&mut layout, ENTRY_SIZE as u64);
                push_var(&mut layout, 1); // shape 1
            }

            let mut q = Vec::new();
            push_var(&mut q, 1); // dn = 1
            push_blob(&mut q, &vec![0xABu8; ENTRY_SIZE]); // 64 KiB dict entry
            for _ in 0..REFS {
                push_var(&mut q, 0); // index 0 repeated 10,000 times
            }

            let mut col_body = Vec::new();
            col_body.push(1); // mode 1 (dict)
            push_var(&mut col_body, REFS as u64); // count
            push_blob(&mut col_body, &q);

            let mut xtc = Vec::new();
            xtc.extend_from_slice(b"XTC1");
            push_blob(&mut xtc, &hdr);
            push_var(&mut xtc, 1); // ns = 1
            push_var(&mut xtc, 1); // shape len = 1
            push_blob(&mut xtc, b""); // empty literal
            push_var(&mut xtc, 1); // cid = 1
            push_blob(&mut xtc, &layout);
            push_var(&mut xtc, 1); // nc = 1
            push_var(&mut xtc, 0); // width = 0 (variable-width)
            push_blob(&mut xtc, &col_body);

            let err = decode_transaction_columns(&xtc).unwrap_err();
            assert!(
                err.contains("SECTION_MAX"),
                "expected SECTION_MAX error for mode-1 dict bomb, got: {err}"
            );
        }

        // (b) Shape with a 64 KiB literal and cid = 0 referenced 10,000 times
        //     (640 MiB > SECTION_MAX = 128 MiB).
        {
            let mut hdr = Vec::new();
            push_var(&mut hdr, 1); // 1 ledger
            hdr.extend_from_slice(&1u32.to_le_bytes());
            push_blob(&mut hdr, b"hdr");
            push_var(&mut hdr, REFS as u64);

            let mut layout = Vec::new();
            for _ in 0..REFS {
                push_var(&mut layout, ENTRY_SIZE as u64);
                push_var(&mut layout, 1); // shape 1
            }

            let mut xtc = Vec::new();
            xtc.extend_from_slice(b"XTC1");
            push_blob(&mut xtc, &hdr);
            push_var(&mut xtc, 1); // ns = 1
            push_var(&mut xtc, 1); // shape len = 1
            push_blob(&mut xtc, &vec![0xCDu8; ENTRY_SIZE]); // 64 KiB literal
            push_var(&mut xtc, 0); // cid = 0
            push_blob(&mut xtc, &layout);
            push_var(&mut xtc, 0); // nc = 0

            let err = decode_transaction_columns(&xtc).unwrap_err();
            assert!(
                err.contains("SECTION_MAX"),
                "expected SECTION_MAX error for shape literal bomb, got: {err}"
            );
        }
    }

    #[test]
    fn decode_transaction_columns_valid_roundtrip() {
        // 1 ledger with 2 txs: shape = [(b"TX:", cid=1), (b"#", cid=2)]
        // col 1 (mode 1 dict, width 0): ["ALICE", "ALICE"]
        // col 2 (mode 2 numeric, width 2): [10, 12] -> big-endian [0,10], [0,12]
        let mut hdr = Vec::new();
        push_var(&mut hdr, 1);
        hdr.extend_from_slice(&42u32.to_le_bytes());
        push_blob(&mut hdr, b"HDR");
        push_var(&mut hdr, 2);

        let mut layout = Vec::new();
        for _ in 0..2 {
            push_var(&mut layout, (3 + 5 + 1 + 2) as u64);
            push_var(&mut layout, 1);
        }

        // col 1: mode 1 dict
        let mut q1 = Vec::new();
        push_var(&mut q1, 1);
        push_blob(&mut q1, b"ALICE");
        push_var(&mut q1, 0);
        push_var(&mut q1, 0);
        let mut col1 = Vec::new();
        col1.push(1);
        push_var(&mut col1, 2);
        push_blob(&mut col1, &q1);

        // col 2: mode 2 numeric width 2: delta +10 (zigzag 20), delta +2 (zigzag 4)
        let mut q2 = Vec::new();
        push_var(&mut q2, 20);
        push_var(&mut q2, 4);
        let mut col2 = Vec::new();
        col2.push(2);
        push_var(&mut col2, 2);
        push_blob(&mut col2, &q2);

        let mut xtc = Vec::new();
        xtc.extend_from_slice(b"XTC1");
        push_blob(&mut xtc, &hdr);
        push_var(&mut xtc, 1); // ns = 1
        push_var(&mut xtc, 2); // 2 parts
        push_blob(&mut xtc, b"TX:");
        push_var(&mut xtc, 1);
        push_blob(&mut xtc, b"#");
        push_var(&mut xtc, 2);
        push_blob(&mut xtc, &layout);
        push_var(&mut xtc, 2); // nc = 2
        push_var(&mut xtc, 0); // col 1 width = 0
        push_blob(&mut xtc, &col1);
        push_var(&mut xtc, 2); // col 2 width = 2
        push_blob(&mut xtc, &col2);

        let flat = decode_transaction_columns(&xtc).unwrap();
        let mut r = Reader::new(&flat);
        assert_eq!(r.var(256).unwrap(), 1);
        assert_eq!(r.little(4).unwrap(), 42);
        assert_eq!(r.bytes().unwrap(), b"HDR");
        assert_eq!(r.var(1_000_000).unwrap(), 2);
        assert_eq!(r.bytes().unwrap(), b"TX:ALICE#\x00\x0a");
        assert_eq!(r.bytes().unwrap(), b"TX:ALICE#\x00\x0c");
        r.end().unwrap();
    }

    fn zstd_compress(raw: &[u8]) -> Vec<u8> {
        zstd::stream::encode_all(raw, 1).expect("zstd encode")
    }

    fn build_synthetic_xrph_segment(
        version: u16,
        first: u32,
        count: u32,
        block: u32,
        pages: &[(u32, u32, u32, u32)],
        sections: &[(u32, Vec<u8>)],
    ) -> (Vec<u8>, [u8; 32]) {
        assert_eq!(sections.len(), 2 * pages.len() + 1);
        let mut buf = Vec::new();
        buf.extend_from_slice(b"XRPH");
        buf.extend_from_slice(&version.to_le_bytes());
        buf.extend_from_slice(&first.to_le_bytes());
        buf.extend_from_slice(&count.to_le_bytes());
        buf.extend_from_slice(&(block as u16).to_le_bytes());
        buf.extend_from_slice(&(pages.len() as u16).to_le_bytes());
        buf.extend_from_slice(&[0u8; 32]); // segment digest placeholder
        for &(p_first, p_count, tx_first, tx_count) in pages {
            buf.extend_from_slice(&p_first.to_le_bytes());
            buf.extend_from_slice(&p_count.to_le_bytes());
            buf.extend_from_slice(&tx_first.to_le_bytes());
            buf.extend_from_slice(&tx_count.to_le_bytes());
            buf.extend_from_slice(&[0u8; 32]); // page digest
        }
        for (decl_size, compressed) in sections {
            buf.extend_from_slice(&decl_size.to_le_bytes());
            buf.extend_from_slice(&(compressed.len() as u32).to_le_bytes());
            buf.extend_from_slice(&sha256(compressed));
        }
        for (_, compressed) in sections {
            buf.extend_from_slice(compressed);
        }
        let trailer = sha256(&buf);
        buf.extend_from_slice(&trailer);
        let seg_digest = sha256(&buf);
        (buf, seg_digest)
    }

    #[test]
    fn decode_xrph_segment_rejects_cumulative_decompression_atom_memo_and_node_into_oom_bombs() {
        // (a) Many sections whose individual sizes are <= SECTION_MAX (128 MiB), but whose
        //     cumulative decompressed size exceeds SEGMENT_DECOMPRESSED_MAX (512 MiB).
        {
            let pages = vec![(1, 1, 0, 0), (2, 1, 0, 0)]; // 2 pages -> 5 sections
            let empty_zstd = zstd_compress(b"");
            let sections: Vec<(u32, Vec<u8>)> = (0..5)
                .map(|_| (SECTION_MAX as u32, empty_zstd.clone()))
                .collect();
            let (seg, digest) = build_synthetic_xrph_segment(2, 1, 2, 1, &pages, &sections);
            let err = decode_xrph_segment(&seg, &digest).unwrap_err();
            assert!(
                err.contains("SEGMENT_DECOMPRESSED_MAX"),
                "expected SEGMENT_DECOMPRESSED_MAX error, got: {err}"
            );
        }

        // (b) XHD2 dictionary with one 64 KiB value referenced by 3,000 kind-0 atoms (~192 MiB > ATOM_MEMO_MAX).
        {
            const VAL_SIZE: usize = 64 * 1024;
            const ATOMS: usize = 3_000;
            const TX_COUNT: usize = 20;
            const ATOMS_PER_TX: usize = ATOMS / TX_COUNT; // 150 * 64 KiB = 9.6 MiB < RECORD_MAX

            // Build tx page: 1 ledger with TX_COUNT dummy txs.
            let mut tx_raw = Vec::new();
            push_var(&mut tx_raw, 1); // count = 1
            tx_raw.extend_from_slice(&1u32.to_le_bytes()); // seq = 1
            push_blob(&mut tx_raw, b"HDR");
            push_var(&mut tx_raw, TX_COUNT as u64);
            for _ in 0..TX_COUNT {
                push_blob(&mut tx_raw, b"TX");
            }

            // Build XHD2 dictionary: 1 empty header, 1 64 KiB value, 0 hash recipes, ATOMS kind-0 atoms, 0 shapes.
            let mut dict_raw = Vec::new();
            dict_raw.extend_from_slice(b"XHD2");
            push_var(&mut dict_raw, 1); // hc = 1
            push_blob(&mut dict_raw, b""); // header 0
            push_var(&mut dict_raw, 1); // vc = 1
            push_blob(&mut dict_raw, &vec![0xAAu8; VAL_SIZE]); // value 0
            push_var(&mut dict_raw, 0); // idc = 0
            push_var(&mut dict_raw, ATOMS as u64); // ac = 3,000
            for _ in 0..ATOMS {
                push_var(&mut dict_raw, 0); // hdr 0
                push_var(&mut dict_raw, 0); // kind 0
                push_var(&mut dict_raw, 0); // value 0
            }
            push_var(&mut dict_raw, 0); // sc = 0

            // Build history page referencing all 3,000 distinct atoms across TX_COUNT metadata records.
            let mut hist_raw = Vec::new();
            push_var(&mut hist_raw, 1); // count = 1
            push_var(&mut hist_raw, TX_COUNT as u64); // mc = TX_COUNT
            for t in 0..TX_COUNT {
                push_var(&mut hist_raw, t as u64); // at
                push_var(&mut hist_raw, (ATOMS_PER_TX * VAL_SIZE) as u64); // len
                hist_raw.push(1); // tag 1 (node tree)
                push_var(&mut hist_raw, ATOMS_PER_TX as u64); // cnt
                for k in 0..ATOMS_PER_TX {
                    hist_raw.push(0); // node tag 0 (atom)
                    push_var(&mut hist_raw, (t * ATOMS_PER_TX + k) as u64); // distinct aid
                }
            }
            push_var(&mut hist_raw, 0); // pc = 0

            let sections = vec![
                (dict_raw.len() as u32, zstd_compress(&dict_raw)),
                (tx_raw.len() as u32, zstd_compress(&tx_raw)),
                (hist_raw.len() as u32, zstd_compress(&hist_raw)),
            ];
            let (seg, digest) =
                build_synthetic_xrph_segment(2, 1, 1, 1, &[(1, 1, 0, TX_COUNT as u32)], &sections);
            let err = decode_xrph_segment(&seg, &digest).unwrap_err();
            assert!(
                err.contains("ATOM_MEMO_MAX"),
                "expected ATOM_MEMO_MAX error, got: {err}"
            );
        }

        // (c) Tag-1 metadata node_into expanding past declared `len` fails immediately.
        {
            let mut tx_raw = Vec::new();
            push_var(&mut tx_raw, 1);
            tx_raw.extend_from_slice(&1u32.to_le_bytes());
            push_blob(&mut tx_raw, b"HDR");
            push_var(&mut tx_raw, 1);
            push_blob(&mut tx_raw, b"TX");

            let mut dict_raw = Vec::new();
            dict_raw.extend_from_slice(b"XHD2");
            push_var(&mut dict_raw, 1);
            push_blob(&mut dict_raw, b"");
            push_var(&mut dict_raw, 1);
            push_blob(&mut dict_raw, &[0xBBu8; 64]); // 64-byte value
            push_var(&mut dict_raw, 0);
            push_var(&mut dict_raw, 1); // 1 atom of 64 bytes
            push_var(&mut dict_raw, 0); // hdr 0
            push_var(&mut dict_raw, 0); // kind 0
            push_var(&mut dict_raw, 0); // value 0
            push_var(&mut dict_raw, 0);

            // Declare metadata len = 16, but emit 100 x 64-byte atom = 6,400 bytes.
            let mut hist_raw = Vec::new();
            push_var(&mut hist_raw, 1);
            push_var(&mut hist_raw, 1); // mc = 1
            push_var(&mut hist_raw, 0); // at = 0
            push_var(&mut hist_raw, 16); // len = 16
            hist_raw.push(1); // tag 1
            push_var(&mut hist_raw, 100); // cnt = 100
            for _ in 0..100 {
                hist_raw.push(0); // atom node
                push_var(&mut hist_raw, 0); // aid = 0 (64 bytes > 16)
            }
            push_var(&mut hist_raw, 0);

            let sections = vec![
                (dict_raw.len() as u32, zstd_compress(&dict_raw)),
                (tx_raw.len() as u32, zstd_compress(&tx_raw)),
                (hist_raw.len() as u32, zstd_compress(&hist_raw)),
            ];
            let (seg, digest) =
                build_synthetic_xrph_segment(2, 1, 1, 1, &[(1, 1, 0, 1)], &sections);
            let err = decode_xrph_segment(&seg, &digest).unwrap_err();
            assert!(
                err.contains("exceeds declared length"),
                "expected declared length bound error, got: {err}"
            );
        }

        // (d) Valid minimal XRPH v2 segment decodes cleanly.
        {
            let mut tx_raw = Vec::new();
            push_var(&mut tx_raw, 1);
            tx_raw.extend_from_slice(&7u32.to_le_bytes());
            push_blob(&mut tx_raw, b"HDR7");
            push_var(&mut tx_raw, 1);
            push_blob(&mut tx_raw, b"TX7");

            let mut dict_raw = Vec::new();
            dict_raw.extend_from_slice(b"XHD2");
            push_var(&mut dict_raw, 1);
            push_blob(&mut dict_raw, b"M:");
            push_var(&mut dict_raw, 1);
            push_blob(&mut dict_raw, b"OK");
            push_var(&mut dict_raw, 0);
            push_var(&mut dict_raw, 1);
            push_var(&mut dict_raw, 0); // hdr 0 ("M:")
            push_var(&mut dict_raw, 0); // kind 0
            push_var(&mut dict_raw, 0); // value 0 ("OK")
            push_var(&mut dict_raw, 0);

            let mut hist_raw = Vec::new();
            push_var(&mut hist_raw, 1);
            push_var(&mut hist_raw, 1);
            push_var(&mut hist_raw, 0);
            push_var(&mut hist_raw, 4); // "M:OK"
            hist_raw.push(1);
            push_var(&mut hist_raw, 1);
            hist_raw.push(0);
            push_var(&mut hist_raw, 0);
            push_var(&mut hist_raw, 0);

            let sections = vec![
                (dict_raw.len() as u32, zstd_compress(&dict_raw)),
                (tx_raw.len() as u32, zstd_compress(&tx_raw)),
                (hist_raw.len() as u32, zstd_compress(&hist_raw)),
            ];
            let (seg, digest) =
                build_synthetic_xrph_segment(2, 7, 1, 1, &[(7, 1, 0, 1)], &sections);
            let ledgers = decode_xrph_segment(&seg, &digest).unwrap();
            assert_eq!(ledgers.len(), 1);
            assert_eq!(ledgers[0].seq, 7);
            assert_eq!(ledgers[0].header, b"HDR7");
            assert_eq!(ledgers[0].txs, vec![(b"TX7".to_vec(), b"M:OK".to_vec())]);
        }
    }

    #[test]
    fn decode_xrph_segment_enforces_unified_output_and_view_cache_budgets() {
        // Build a valid XRPH v2 segment with:
        // - header = 10 bytes, tx = 10 bytes, metadata = 10 bytes -> total output = 30 bytes
        // - 2 patch entries inserting keys 0 and 1 into ViewCache with hlen = 16 headers
        //   (2 * 16 * size_of::<usize>() bytes retained in view cache).
        let mut tx_raw = Vec::new();
        push_var(&mut tx_raw, 1);
        tx_raw.extend_from_slice(&1u32.to_le_bytes());
        push_blob(&mut tx_raw, &[0x11u8; 10]); // 10-byte header
        push_var(&mut tx_raw, 1);
        push_blob(&mut tx_raw, &[0x22u8; 10]); // 10-byte tx

        let mut dict_raw = Vec::new();
        dict_raw.extend_from_slice(b"XHD2");
        push_var(&mut dict_raw, 16); // hc = 16 headers
        for _ in 0..16 {
            push_blob(&mut dict_raw, b"");
        }
        push_var(&mut dict_raw, 1); // vc = 1
        push_blob(&mut dict_raw, &[0x33u8; 10]); // 10-byte value
        push_var(&mut dict_raw, 2); // idc = 2 hash recipes (for patch keys 0, 1)
        for _ in 0..2 {
            dict_raw.push(0); // mode 0 raw 32-byte hash
            dict_raw.extend_from_slice(&[0x44u8; 32]);
        }
        push_var(&mut dict_raw, 1); // ac = 1 atom
        push_var(&mut dict_raw, 0); // hdr 0
        push_var(&mut dict_raw, 0); // kind 0
        push_var(&mut dict_raw, 0); // value 0
        push_var(&mut dict_raw, 1); // sc = 1 shape
        push_var(&mut dict_raw, 1); // shape len = 1
        push_var(&mut dict_raw, 0); // hid 0

        let mut hist_raw = Vec::new();
        push_var(&mut hist_raw, 1);
        push_var(&mut hist_raw, 1); // mc = 1
        push_var(&mut hist_raw, 0); // at = 0
        push_var(&mut hist_raw, 10); // len = 10
        hist_raw.push(0); // tag 0 raw metadata
        push_blob(&mut hist_raw, &[0x55u8; 10]);
        push_var(&mut hist_raw, 2); // pc = 2 patches populating ViewCache for keys 0 and 1
        for kid in 0..2u64 {
            push_var(&mut hist_raw, kid);
            push_var(&mut hist_raw, 10); // len > 0
            hist_raw.push(1); // tag 1 skip_view
            push_var(&mut hist_raw, 0); // sh_idx = 0
            hist_raw.push(1); // mask bit 0 set
            push_var(&mut hist_raw, 0); // aid = 0
        }

        let sections = vec![
            (dict_raw.len() as u32, zstd_compress(&dict_raw)),
            (tx_raw.len() as u32, zstd_compress(&tx_raw)),
            (hist_raw.len() as u32, zstd_compress(&hist_raw)),
        ];
        let (seg, digest) = build_synthetic_xrph_segment(2, 1, 1, 1, &[(1, 1, 0, 1)], &sections);

        let one_entry_bytes = 16 * std::mem::size_of::<usize>() + VIEW_CACHE_ENTRY_OVERHEAD;
        let two_entry_bytes = 2 * one_entry_bytes;
        let total_output = 30 + PAGE_OUTPUT_OVERHEAD + LEDGER_OUTPUT_OVERHEAD + TX_OUTPUT_OVERHEAD;
        let tx_stage_output =
            20 + PAGE_OUTPUT_OVERHEAD + LEDGER_OUTPUT_OVERHEAD + TX_OUTPUT_OVERHEAD;

        // Exact unified budget and exact view cache budget (2 entries) succeeds.
        let ok =
            decode_xrph_segment_with_limits(&seg, &digest, total_output, two_entry_bytes).unwrap();
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].header.len(), 10);
        assert_eq!(ok[0].txs[0].0.len(), 10);
        assert_eq!(ok[0].txs[0].1.len(), 10);

        // Unified budget 1 byte short fails on metadata output.
        let err_out =
            decode_xrph_segment_with_limits(&seg, &digest, total_output - 1, two_entry_bytes)
                .unwrap_err();
        assert!(
            err_out.contains("SEGMENT_OUTPUT_MAX"),
            "expected unified output cap error, got: {err_out}"
        );

        // Unified budget below tx-stage cost fails during tx page decoding.
        let err_tx =
            decode_xrph_segment_with_limits(&seg, &digest, tx_stage_output - 1, two_entry_bytes)
                .unwrap_err();
        assert!(
            err_tx.contains("SEGMENT_OUTPUT_MAX"),
            "expected tx-stage unified output cap error, got: {err_tx}"
        );

        // View cache budget allowing only 1 entry fails on the 2nd cached key.
        let err_vc = decode_xrph_segment_with_limits(&seg, &digest, total_output, one_entry_bytes)
            .unwrap_err();
        assert!(
            err_vc.contains("VIEW_CACHE_MAX"),
            "expected VIEW_CACHE_MAX error, got: {err_vc}"
        );
    }

    #[test]
    fn decode_xrph_segment_charges_zero_header_view_cache_and_zero_byte_tx_overhead() {
        // (1) hc = 0, empty shape, 256 distinct patch keys must trip VIEW_CACHE_MAX (1024).
        {
            let mut tx_raw = Vec::new();
            push_var(&mut tx_raw, 1);
            tx_raw.extend_from_slice(&1u32.to_le_bytes());
            push_blob(&mut tx_raw, b"");
            push_var(&mut tx_raw, 0);

            let mut dict_raw = Vec::new();
            dict_raw.extend_from_slice(b"XHD2");
            push_var(&mut dict_raw, 0); // hc = 0
            push_var(&mut dict_raw, 0); // vc = 0
            push_var(&mut dict_raw, 256); // idc = 256
            for _ in 0..256 {
                dict_raw.push(0);
                dict_raw.extend_from_slice(&[0u8; 32]);
            }
            push_var(&mut dict_raw, 0); // ac = 0
            push_var(&mut dict_raw, 1); // sc = 1
            push_var(&mut dict_raw, 0); // empty shape

            let mut hist_raw = Vec::new();
            push_var(&mut hist_raw, 1);
            push_var(&mut hist_raw, 0); // mc = 0
            push_var(&mut hist_raw, 256); // pc = 256
            for kid in 0..256u64 {
                push_var(&mut hist_raw, kid);
                push_var(&mut hist_raw, 1); // len > 0
                hist_raw.push(1); // skip_view
                push_var(&mut hist_raw, 0); // sh_idx = 0 (empty shape, 0 mask bytes)
            }

            let sections = vec![
                (dict_raw.len() as u32, zstd_compress(&dict_raw)),
                (tx_raw.len() as u32, zstd_compress(&tx_raw)),
                (hist_raw.len() as u32, zstd_compress(&hist_raw)),
            ];
            let (seg, digest) =
                build_synthetic_xrph_segment(2, 1, 1, 1, &[(1, 1, 0, 0)], &sections);
            let err = decode_xrph_segment_with_limits(&seg, &digest, 65_536, 1024).unwrap_err();
            assert!(err.contains("VIEW_CACHE_MAX"), "unexpected error: {err}");
        }

        // (2) 1 ledger with 1,000 empty 0-byte txs and 0-byte metadata must trip SEGMENT_OUTPUT_MAX (4096).
        {
            const TXS: usize = 1_000;
            let mut tx_raw = Vec::new();
            push_var(&mut tx_raw, 1);
            tx_raw.extend_from_slice(&1u32.to_le_bytes());
            push_blob(&mut tx_raw, b"");
            push_var(&mut tx_raw, TXS as u64);
            for _ in 0..TXS {
                push_blob(&mut tx_raw, b"");
            }

            let mut dict_raw = Vec::new();
            dict_raw.extend_from_slice(b"XHD2");
            for _ in 0..5 {
                push_var(&mut dict_raw, 0);
            }

            let mut hist_raw = Vec::new();
            push_var(&mut hist_raw, 1);
            push_var(&mut hist_raw, TXS as u64);
            for i in 0..TXS {
                push_var(&mut hist_raw, i as u64);
                push_var(&mut hist_raw, 0); // len = 0
                hist_raw.push(0); // tag 0 raw
                push_blob(&mut hist_raw, b"");
            }
            push_var(&mut hist_raw, 0); // pc = 0

            let sections = vec![
                (dict_raw.len() as u32, zstd_compress(&dict_raw)),
                (tx_raw.len() as u32, zstd_compress(&tx_raw)),
                (hist_raw.len() as u32, zstd_compress(&hist_raw)),
            ];
            let (seg, digest) =
                build_synthetic_xrph_segment(2, 1, 1, 1, &[(1, 1, 0, TXS as u32)], &sections);
            let err = decode_xrph_segment_with_limits(&seg, &digest, 4096, 65_536).unwrap_err();
            assert!(
                err.contains("SEGMENT_OUTPUT_MAX"),
                "unexpected error: {err}"
            );
        }
    }

    #[test]
    fn decode_xrph_segment_rejects_tx_count_mismatch() {
        let mut tx_raw = Vec::new();
        push_var(&mut tx_raw, 1);
        tx_raw.extend_from_slice(&1u32.to_le_bytes());
        push_blob(&mut tx_raw, b"H");
        push_var(&mut tx_raw, 0); // decoded 0 txs

        let mut dict_raw = Vec::new();
        dict_raw.extend_from_slice(b"XHD2");
        for _ in 0..5 {
            push_var(&mut dict_raw, 0);
        }

        let mut hist_raw = Vec::new();
        push_var(&mut hist_raw, 1);
        push_var(&mut hist_raw, 0);
        push_var(&mut hist_raw, 0);

        let sections = vec![
            (dict_raw.len() as u32, zstd_compress(&dict_raw)),
            (tx_raw.len() as u32, zstd_compress(&tx_raw)),
            (hist_raw.len() as u32, zstd_compress(&hist_raw)),
        ];
        // Declare p.tx_count = 4096 while actual decoded tx count is 0.
        let (seg, digest) = build_synthetic_xrph_segment(2, 1, 1, 1, &[(1, 1, 0, 4096)], &sections);
        let err = decode_xrph_segment(&seg, &digest).unwrap_err();
        assert!(err.contains("tx_count mismatch"), "unexpected error: {err}");
    }

    #[test]
    fn decode_rejects_zero_byte_struct_overhead_amplification_in_xtc1_and_xhd2() {
        const BUDGET: usize = 4096;
        let empty_hdr = || {
            let mut hdr = Vec::new();
            push_var(&mut hdr, 0); // 0 ledgers
            hdr
        };

        // (a) XTC1 width=0, mode=0 empty slices exceed BUDGET via Vec<&[u8]> element overhead.
        {
            const COUNT: usize = 512; // 512 * size_of::<&[u8]>() = 8192 > 4096
            let mut q = Vec::new();
            for _ in 0..COUNT {
                push_blob(&mut q, b"");
            }
            let mut col_body = Vec::new();
            col_body.push(0); // mode 0
            push_var(&mut col_body, COUNT as u64);
            push_blob(&mut col_body, &q);

            let mut xtc = Vec::new();
            xtc.extend_from_slice(b"XTC1");
            push_blob(&mut xtc, &empty_hdr());
            push_var(&mut xtc, 0); // ns = 0
            push_blob(&mut xtc, b""); // empty layout
            push_var(&mut xtc, 1); // nc = 1
            push_var(&mut xtc, 0); // width = 0
            push_blob(&mut xtc, &col_body);

            let err = decode_transaction_columns_with_limit(&xtc, BUDGET).unwrap_err();
            assert!(
                err.contains("SECTION_MAX"),
                "expected SECTION_MAX budget error for mode-0 empty slices, got: {err}"
            );
        }

        // (b) XTC1 width=0, mode=1 empty dict entry repeated many times exceeds BUDGET.
        {
            const COUNT: usize = 1024; // 1024 * size_of::<usize>() = 8192 > 4096
            let mut q = Vec::new();
            push_var(&mut q, 1); // dn = 1
            push_blob(&mut q, b""); // empty dict entry
            for _ in 0..COUNT {
                push_var(&mut q, 0);
            }
            let mut col_body = Vec::new();
            col_body.push(1); // mode 1
            push_var(&mut col_body, COUNT as u64);
            push_blob(&mut col_body, &q);

            let mut xtc = Vec::new();
            xtc.extend_from_slice(b"XTC1");
            push_blob(&mut xtc, &empty_hdr());
            push_var(&mut xtc, 0); // ns = 0
            push_blob(&mut xtc, b""); // empty layout
            push_var(&mut xtc, 1); // nc = 1
            push_var(&mut xtc, 0); // width = 0
            push_blob(&mut xtc, &col_body);

            let err = decode_transaction_columns_with_limit(&xtc, BUDGET).unwrap_err();
            assert!(
                err.contains("SECTION_MAX"),
                "expected SECTION_MAX budget error for mode-1 empty dict refs, got: {err}"
            );
        }

        // (c) XTC1 many (b"", 0) shape pairs exceed BUDGET via Vec<(&[u8], usize)> overhead.
        {
            const PAIRS: usize = 256; // 256 * size_of::<(&[u8], usize)>() = 6144 > 4096
            let mut xtc = Vec::new();
            xtc.extend_from_slice(b"XTC1");
            push_blob(&mut xtc, &empty_hdr());
            push_var(&mut xtc, 1); // ns = 1
            push_var(&mut xtc, PAIRS as u64);
            for _ in 0..PAIRS {
                push_blob(&mut xtc, b"");
                push_var(&mut xtc, 0);
            }
            push_blob(&mut xtc, b""); // empty layout
            push_var(&mut xtc, 0); // nc = 0

            let err = decode_transaction_columns_with_limit(&xtc, BUDGET).unwrap_err();
            assert!(
                err.contains("SECTION_MAX"),
                "expected SECTION_MAX budget error for shape pairs, got: {err}"
            );
        }

        // (d) XHD2 dictionary with many hid=0 shape entries exceeds BUDGET.
        {
            const ENTRIES: usize = 1024; // 1024 * size_of::<usize>() = 8192 > 4096
            let mut tx_raw = Vec::new();
            push_var(&mut tx_raw, 1);
            tx_raw.extend_from_slice(&1u32.to_le_bytes());
            push_blob(&mut tx_raw, b"");
            push_var(&mut tx_raw, 0);

            let mut dict_raw = Vec::new();
            dict_raw.extend_from_slice(b"XHD2");
            push_var(&mut dict_raw, 1); // hc = 1
            push_blob(&mut dict_raw, b""); // header 0
            push_var(&mut dict_raw, 0); // vc = 0
            push_var(&mut dict_raw, 0); // idc = 0
            push_var(&mut dict_raw, 0); // ac = 0
            push_var(&mut dict_raw, 1); // sc = 1
            push_var(&mut dict_raw, ENTRIES as u64);
            for _ in 0..ENTRIES {
                push_var(&mut dict_raw, 0); // hid = 0
            }

            let mut hist_raw = Vec::new();
            push_var(&mut hist_raw, 1);
            push_var(&mut hist_raw, 0);
            push_var(&mut hist_raw, 0);

            let sections = vec![
                (dict_raw.len() as u32, zstd_compress(&dict_raw)),
                (tx_raw.len() as u32, zstd_compress(&tx_raw)),
                (hist_raw.len() as u32, zstd_compress(&hist_raw)),
            ];
            let (seg, digest) =
                build_synthetic_xrph_segment(2, 1, 1, 1, &[(1, 1, 0, 0)], &sections);
            let err = decode_xrph_segment_with_budgets(&seg, &digest, 65_536, 65_536, BUDGET)
                .unwrap_err();
            assert!(
                err.contains("SECTION_MAX"),
                "expected SECTION_MAX budget error for XHD2 shapes, got: {err}"
            );
        }
    }

    #[test]
    fn decode_xrph_segment_rejects_zero_byte_view_and_skip_view_step_amplification() {
        const SHAPE_LEN: usize = 65_536;
        const MASK_LEN: usize = SHAPE_LEN / 8;
        // 600 calls * (65_536 + 1) > MAX_HIST_STEPS (32_000_000)
        const REPEATS: usize = 600;

        // Build XHD2 with 1 empty header, 1 empty value, 1 raw identity, 1 zero-byte atom,
        // and 1 shape of 65,536 entries referencing header 0.
        let mut dict_raw = Vec::new();
        dict_raw.extend_from_slice(b"XHD2");
        push_var(&mut dict_raw, 1); // hc = 1
        push_blob(&mut dict_raw, b""); // header 0 = empty
        push_var(&mut dict_raw, 1); // vc = 1
        push_blob(&mut dict_raw, b""); // val 0 = empty
        push_var(&mut dict_raw, 1); // idc = 1
        dict_raw.push(0); // mode 0 (raw 32-byte identity)
        dict_raw.extend_from_slice(&[0u8; 32]);
        push_var(&mut dict_raw, 1); // ac = 1
        push_var(&mut dict_raw, 0); // hdr_idx = 0
        push_var(&mut dict_raw, 0); // kind = 0 (header + val)
        push_var(&mut dict_raw, 0); // val_idx = 0 -> atom 0 is 0 bytes!
        push_var(&mut dict_raw, 1); // sc = 1
        push_var(&mut dict_raw, SHAPE_LEN as u64);
        for _ in 0..SHAPE_LEN {
            push_var(&mut dict_raw, 0);
        }
        let dict_zstd = zstd_compress(&dict_raw);

        // (a) tag == 2 (view_into) amplification in metadata decoding
        {
            let mut tx_raw = Vec::new();
            push_var(&mut tx_raw, 1); // 1 ledger
            tx_raw.extend_from_slice(&1u32.to_le_bytes()); // seq
            push_blob(&mut tx_raw, b""); // header
            push_var(&mut tx_raw, 1); // 1 tx
            push_blob(&mut tx_raw, b"tx");

            let mut hist_raw = Vec::new();
            push_var(&mut hist_raw, 1); // 1 ledger
            push_var(&mut hist_raw, 1); // mc = 1
            push_var(&mut hist_raw, 0); // at = 0
            push_var(&mut hist_raw, 0); // len = 0 (zero-byte output!)
            hist_raw.push(1); // tag = 1 (node list)
            push_var(&mut hist_raw, REPEATS as u64); // cnt = 600 tag==2 nodes
            for idx in 0..REPEATS {
                hist_raw.push(2); // tag = 2 (view_into)
                push_var(&mut hist_raw, 0); // hid = 0
                push_blob(&mut hist_raw, b""); // end = empty
                push_var(&mut hist_raw, 0); // key = 0
                hist_raw.push(0); // reset = 0
                push_var(&mut hist_raw, 0); // sh_idx = 0
                if idx == 0 {
                    // Populate cache slot 0 with atom 0 on first entry
                    let mut mask = vec![0u8; MASK_LEN];
                    mask[0] = 1;
                    hist_raw.extend_from_slice(&mask);
                    push_var(&mut hist_raw, 0); // aid = 0
                } else {
                    // All-zero mask: reuses cached slot 0 for all 65,536 entries
                    hist_raw.extend_from_slice(&vec![0u8; MASK_LEN]);
                }
            }
            push_var(&mut hist_raw, 0); // pc = 0

            let sections = vec![
                (dict_raw.len() as u32, dict_zstd.clone()),
                (tx_raw.len() as u32, zstd_compress(&tx_raw)),
                (hist_raw.len() as u32, zstd_compress(&hist_raw)),
            ];
            let (seg, digest) =
                build_synthetic_xrph_segment(2, 1, 1, 1, &[(1, 1, 0, 1)], &sections);
            let err = decode_xrph_segment(&seg, &digest).unwrap_err();
            assert!(
                err.contains("MAX_HIST_STEPS"),
                "expected MAX_HIST_STEPS error for view_into bomb, got: {err}"
            );
        }

        // (b) skip_view amplification in object patches
        {
            let mut tx_raw = Vec::new();
            push_var(&mut tx_raw, 1); // 1 ledger
            tx_raw.extend_from_slice(&1u32.to_le_bytes()); // seq
            push_blob(&mut tx_raw, b""); // header
            push_var(&mut tx_raw, 0); // 0 txs

            let mut hist_raw = Vec::new();
            push_var(&mut hist_raw, 1); // 1 ledger
            push_var(&mut hist_raw, 0); // mc = 0
            push_var(&mut hist_raw, REPEATS as u64); // pc = 600 skip_view patches
            for _ in 0..REPEATS {
                push_var(&mut hist_raw, 0); // kid = 0
                push_var(&mut hist_raw, 1); // len = 1 (non-zero triggers patch tag)
                hist_raw.push(1); // tag = 1 (skip_view)
                push_var(&mut hist_raw, 0); // sh_idx = 0
                hist_raw.extend_from_slice(&vec![0u8; MASK_LEN]); // all-zero mask
            }

            let sections = vec![
                (dict_raw.len() as u32, dict_zstd),
                (tx_raw.len() as u32, zstd_compress(&tx_raw)),
                (hist_raw.len() as u32, zstd_compress(&hist_raw)),
            ];
            let (seg, digest) =
                build_synthetic_xrph_segment(2, 1, 1, 1, &[(1, 1, 0, 0)], &sections);
            let err = decode_xrph_segment(&seg, &digest).unwrap_err();
            assert!(
                err.contains("MAX_HIST_STEPS"),
                "expected MAX_HIST_STEPS error for skip_view bomb, got: {err}"
            );
        }
    }
}
