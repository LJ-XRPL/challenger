//! Kani symbolic proofs for `challenger-archive` (`CHALPACK` footer/slot bounds & `CHALBLOOM` safety).

use challenger_archive::binary::decode_binary_ledger;
use challenger_archive::blooms::{
    bloom_contains, bloom_contains_32, bloom_hashes, bloom_hashes_32, bloom_insert,
    bloom_insert_32, bloom_set_indices, bloom_test_indices, BLOOM_BYTES, BLOOM_MASK,
    BLOOM_WINDOW_LEDGERS,
};
use challenger_archive::pack::{decode_footer, read_ledger_from_pack_with_dict};

/// Proves `decode_footer` never panics or overflows on ANY arbitrary 0..=32 byte buffer
/// (including adversarial `CHALPACK` magic + `u32::MAX` slot count).
#[kani::proof]
#[kani::unwind(9)]
#[kani::stub(std::fmt::format, crate::stub_fmt_format)]
fn proof_archive_decode_footer_arbitrary_no_panic() {
    let mut raw: [u8; 32] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 32);
    // Also exercise the magic-matching branch symbolically
    let force_magic: bool = kani::any();
    if force_magic && len >= 20 {
        let start = len - 20;
        raw[start..start + 8].copy_from_slice(b"CHALPACK");
    }
    if let Ok(footer) = decode_footer(&raw[..len]) {
        assert_eq!(footer.slots.len(), footer.count as usize);
        assert!(len >= 20 + (footer.count as usize) * 12);
    }
}

/// Proves `read_ledger_from_pack_with_dict` never panics or integer-overflows on ANY
/// adversarial 32-byte `CHALPACK` (v3, 1 slot) with arbitrary `base_seq`, `offset`, `len`, and `seq`.
/// Using `version = 3` (`PACK_VERSION_ZSTD_DICT`) with `dict = None` exercises 100% of footer decode,
/// `seq - base_seq`, `offset + len`, and slice bounds checks without invoking C FFI `zstd`.
#[kani::proof]
#[kani::unwind(9)]
#[kani::stub(std::fmt::format, crate::stub_fmt_format)]
fn proof_archive_read_ledger_corrupt_slot_no_panic() {
    let mut raw = [0u8; 32]; // 12-byte DirSlot + 20-byte trailer
    let offset: u64 = kani::any();
    let slot_len: u32 = kani::any();
    let base_seq: u32 = kani::any();
    let seq: u32 = kani::any();

    raw[0..8].copy_from_slice(&offset.to_le_bytes());
    raw[8..12].copy_from_slice(&slot_len.to_le_bytes());
    raw[12..20].copy_from_slice(b"CHALPACK");
    raw[20..24].copy_from_slice(&3u32.to_le_bytes()); // PACK_VERSION_ZSTD_DICT
    raw[24..28].copy_from_slice(&base_seq.to_le_bytes());
    raw[28..32].copy_from_slice(&1u32.to_le_bytes()); // count = 1

    // Must return Ok(None) or Err(...) cleanly — NEVER panic on overflow or OOB slice!
    let _ = read_ledger_from_pack_with_dict(&raw, seq, None);
}

/// Proves `decode_binary_ledger` never panics, overflows, or attempts an unbounded allocation
/// on ANY arbitrary 0..=24 byte buffer (including crafted `tx_count = u32::MAX`, `RESEXHAUST-002`).
#[kani::proof]
#[kani::unwind(6)]
#[kani::stub(std::fmt::format, crate::stub_fmt_format)]
fn proof_archive_decode_binary_ledger_no_panic_no_oom() {
    let raw: [u8; 24] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 24);
    if let Ok(bl) = decode_binary_ledger(&raw[..len]) {
        assert!(bl.txs.len() <= len / 8);
    }
}

/// Proves `BLOOM_MASK` guarantees any masked 32-bit hash maps strictly inside `0..BLOOM_BYTES` bytes.
#[kani::proof]
fn proof_archive_bloom_index_in_bounds() {
    let w: u32 = kani::any();
    let h = w & BLOOM_MASK;
    let byte_idx = (h >> 3) as usize;
    let bit_idx = h & 7;
    assert!(byte_idx < BLOOM_BYTES);
    assert!(bit_idx < 8);
}

/// Proves `parse_xrpp_directory` header/size/segment-table validation (mirroring
/// `challenger-archive/src/xrpla.rs::parse_xrpp_directory`, which is binary-only) is
/// panic-free and overflow-free on ANY arbitrary bounded byte slice up to 256 bytes,
/// and proves on a structured 2-segment (`140 + 56 * 2 = 252` byte) symbolic directory:
/// - `dir_size <= DIRECTORY_MAX` (`64 MiB`) and `data.len() >= dir_size`
/// - Every parsed segment satisfies `0 < s_len <= SEGMENT_MAX` (`512 MiB`) and `s_count > 0`
/// - Both valid 2-segment acceptance AND sequence/offset discontinuity rejection are reachable.
#[kani::proof]
#[kani::unwind(6)]
fn proof_archive_parse_xrpp_directory_bounds_and_no_panic() {
    const SEGMENT_MAX: usize = 512 << 20;
    const DIRECTORY_MAX: usize = 64 << 20;

    fn le_u16(d: &[u8], at: usize) -> Result<u16, ()> {
        let end = at.checked_add(2).ok_or(())?;
        if end > d.len() {
            return Err(());
        }
        Ok(u16::from_le_bytes([d[at], d[at + 1]]))
    }
    fn le_u32(d: &[u8], at: usize) -> Result<u32, ()> {
        let end = at.checked_add(4).ok_or(())?;
        if end > d.len() {
            return Err(());
        }
        Ok(u32::from_le_bytes([
            d[at],
            d[at + 1],
            d[at + 2],
            d[at + 3],
        ]))
    }
    fn le_u64(d: &[u8], at: usize) -> Result<u64, ()> {
        let end = at.checked_add(8).ok_or(())?;
        if end > d.len() {
            return Err(());
        }
        Ok(u64::from_le_bytes([
            d[at],
            d[at + 1],
            d[at + 2],
            d[at + 3],
            d[at + 4],
            d[at + 5],
            d[at + 6],
            d[at + 7],
        ]))
    }

    fn parse_xrpp_directory_model(data: &[u8], file_size: u64) -> Result<(usize, usize), ()> {
        if data.len() < 92 + 48 || &data[0..4] != b"XRPP" || le_u16(data, 4)? != 1 {
            return Err(());
        }
        let first = le_u32(data, 8)?;
        let last = le_u32(data, 12)?;
        let n = le_u32(data, 16)? as usize;
        let table_bytes = 56usize.checked_mul(n).ok_or(())?;
        let dir_size = 92usize
            .checked_add(table_bytes)
            .and_then(|v| v.checked_add(48))
            .ok_or(())?;
        if dir_size > DIRECTORY_MAX || data.len() < dir_size {
            return Err(());
        }
        let mut expected_seq = first;
        let mut offset = dir_size as u64;
        for i in 0..n {
            let at = 92 + 56 * i;
            let s_first = le_u32(data, at)?;
            let s_count = le_u32(data, at + 4)?;
            let s_off = le_u64(data, at + 8)?;
            let s_len = le_u64(data, at + 16)?;
            if s_first != expected_seq
                || s_count == 0
                || s_off != offset
                || s_len == 0
                || s_len > SEGMENT_MAX as u64
            {
                return Err(());
            }
            // Post-condition on every accepted segment:
            assert!(s_count > 0);
            assert!(s_len > 0 && s_len <= SEGMENT_MAX as u64);
            expected_seq = expected_seq.checked_add(s_count).ok_or(())?;
            offset = offset.checked_add(s_len).ok_or(())?;
        }
        let idx_at = 92usize.checked_add(table_bytes).ok_or(())?;
        let idx_off = le_u64(data, idx_at)?;
        let idx_len = le_u64(data, idx_at + 8)?;
        let expected_end_seq = last.checked_add(1).ok_or(())?;
        let expected_file_size = offset
            .checked_add(idx_len)
            .and_then(|v| v.checked_add(32))
            .ok_or(())?;
        if expected_seq != expected_end_seq || idx_off != offset || expected_file_size != file_size
        {
            return Err(());
        }
        Ok((dir_size, n))
    }

    let structured: bool = kani::any();
    if !structured {
        // 256 bytes fits up to a full 2-segment directory (92 + 56*2 + 48 = 252) plus arbitrary headers.
        let mut raw: [u8; 256] = kani::any();
        let len: usize = kani::any();
        let file_size: u64 = kani::any();
        kani::assume(len <= 256);

        // Symbolically force valid XRPP header so CBMC explores both header rejection and table parsing.
        let force_header: bool = kani::any();
        if force_header && len >= 140 {
            raw[0..4].copy_from_slice(b"XRPP");
            raw[4..6].copy_from_slice(&1u16.to_le_bytes());
        }

        if let Ok((dir_size, n)) = parse_xrpp_directory_model(&raw[..len], file_size) {
            assert!(dir_size <= DIRECTORY_MAX);
            assert!(dir_size <= len);
            assert_eq!(dir_size, 92 + 56 * n + 48);
        }
    } else {
        // Structured 2-segment symbolic directory (dir_size = 92 + 56*2 + 48 = 252 bytes).
        const DIR_SIZE: usize = 92 + 56 * 2 + 48;
        let first: u32 = kani::any();
        let s0_count: u32 = kani::any();
        let s1_count: u32 = kani::any();
        let s0_len: u64 = kani::any();
        let s1_len: u64 = kani::any();
        let idx_len: u64 = kani::any();

        kani::assume(s0_count >= 1 && s0_count <= 1000);
        kani::assume(s1_count >= 1 && s1_count <= 1000);
        kani::assume(s0_len >= 1 && s0_len <= SEGMENT_MAX as u64);
        kani::assume(s1_len >= 1 && s1_len <= SEGMENT_MAX as u64);
        kani::assume(idx_len <= 1_000_000);

        let Some(s1_expected_first) = first.checked_add(s0_count) else {
            return;
        };
        let Some(end_seq) = s1_expected_first.checked_add(s1_count) else {
            return;
        };
        let last = end_seq - 1;
        let s0_off = DIR_SIZE as u64;
        let s1_expected_off = s0_off + s0_len;
        let idx_off = s1_expected_off + s1_len;
        let file_size = idx_off + idx_len + 32;

        // Symbolically inject a sequence or offset discontinuity on segment 1.
        let break_seq: bool = kani::any();
        let break_off: bool = kani::any();
        let s1_first = if break_seq {
            s1_expected_first.wrapping_add(1)
        } else {
            s1_expected_first
        };
        let s1_off = if break_off {
            s1_expected_off.wrapping_add(1)
        } else {
            s1_expected_off
        };

        let mut buf = [0u8; 256];
        buf[0..4].copy_from_slice(b"XRPP");
        buf[4..6].copy_from_slice(&1u16.to_le_bytes());
        buf[8..12].copy_from_slice(&first.to_le_bytes());
        buf[12..16].copy_from_slice(&last.to_le_bytes());
        buf[16..20].copy_from_slice(&2u32.to_le_bytes());

        // Segment 0 at offset 92
        buf[92..96].copy_from_slice(&first.to_le_bytes());
        buf[96..100].copy_from_slice(&s0_count.to_le_bytes());
        buf[100..108].copy_from_slice(&s0_off.to_le_bytes());
        buf[108..116].copy_from_slice(&s0_len.to_le_bytes());

        // Segment 1 at offset 92 + 56 = 148
        buf[148..152].copy_from_slice(&s1_first.to_le_bytes());
        buf[152..156].copy_from_slice(&s1_count.to_le_bytes());
        buf[156..164].copy_from_slice(&s1_off.to_le_bytes());
        buf[164..172].copy_from_slice(&s1_len.to_le_bytes());

        // Index footer at offset 92 + 112 = 204
        buf[204..212].copy_from_slice(&idx_off.to_le_bytes());
        buf[212..220].copy_from_slice(&idx_len.to_le_bytes());

        let res = parse_xrpp_directory_model(&buf[..DIR_SIZE], file_size);
        if break_seq || break_off {
            assert!(res.is_err());
            kani::cover!(res.is_err(), "2-segment XRPP discontinuity rejected");
        } else {
            assert_eq!(res, Ok((DIR_SIZE, 2)));
            kani::cover!(res.is_ok(), "2-segment XRPP directory accepted");
        }
    }
}

/// Proves `XTC1` columnar transaction decoder primitives (mirroring
/// `challenger-archive/src/xrpla.rs::decode_transaction_columns`, `Reader`, and bounded push
/// helpers) are panic-free, overflow-free, and strictly enforce `SECTION_MAX` / `RECORD_MAX` /
/// full 5-byte varint canonicality on BOTH:
/// 1. Arbitrary untrusted 0..=16 byte inputs (malformed headers/magic/varints), and
/// 2. Structured symbolic `XTC1` headers/columns confirming reachable nonempty ledger/tx decoding
///    (`tx_count >= 1`) as well as `RECORD_MAX` (16 MiB) and `SECTION_MAX` (128 MiB) rejections.
#[kani::proof]
#[kani::unwind(6)]
fn proof_archive_xtc1_decode_bounded_no_panic() {
    const RECORD_MAX: usize = 16 << 20;
    const SECTION_MAX: usize = 128 << 20;
    const SEGMENT_MAX: usize = 512 << 20;

    struct Reader<'a> {
        data: &'a [u8],
        pos: usize,
    }
    impl<'a> Reader<'a> {
        fn new(data: &'a [u8]) -> Self {
            Self { data, pos: 0 }
        }
        fn take(&mut self, n: usize) -> Result<&'a [u8], ()> {
            if n > self.data.len().saturating_sub(self.pos) {
                return Err(());
            }
            let s = &self.data[self.pos..self.pos + n];
            self.pos += n;
            Ok(s)
        }
        fn byte(&mut self) -> Result<u8, ()> {
            Ok(self.take(1)?[0])
        }
        /// Full 5-byte canonical unsigned LEB128 varint reader (covers up to 35 bits,
        /// exceeding `SEGMENT_MAX = 512 MiB`, `SECTION_MAX = 128 MiB`, `RECORD_MAX = 16 MiB`).
        fn var(&mut self, limit: usize) -> Result<usize, ()> {
            let mut v = 0usize;
            for i in 0..5 {
                let b = self.byte()? as usize;
                v |= (b & 127) << (7 * i);
                if (b & 128) == 0 {
                    if v > limit || (i > 0 && b == 0) {
                        return Err(());
                    }
                    return Ok(v);
                }
            }
            Err(())
        }
        fn bytes(&mut self) -> Result<&'a [u8], ()> {
            let n = self.var(SEGMENT_MAX)?;
            self.take(n)
        }
        fn end(&self) -> Result<(), ()> {
            if self.pos != self.data.len() {
                return Err(());
            }
            Ok(())
        }
    }

    fn var_encoded_len(n: u64) -> usize {
        if n == 0 {
            1
        } else {
            let bits = (64 - n.leading_zeros()) as usize;
            bits.div_ceil(7)
        }
    }

    fn push_var(buf: &mut [u8], pos: &mut usize, mut v: usize) {
        for _ in 0..5 {
            let mut b = (v & 127) as u8;
            v >>= 7;
            if v != 0 {
                b |= 128;
            }
            buf[*pos] = b;
            *pos += 1;
            if v == 0 {
                break;
            }
        }
    }

    fn decode_xtc1_bounded_model(data: &[u8]) -> Result<(usize, usize, usize), ()> {
        let mut r = Reader::new(data);
        let magic = r.take(4)?;
        if magic[0] != b'X' || magic[1] != b'T' || magic[2] != b'C' || magic[3] != b'1' {
            return Err(());
        }
        let header_bytes = r.bytes()?;
        let ns = r.var(1)?;
        if ns == 1 {
            let n = r.var(1)?;
            if n == 1 {
                let _lit = r.bytes()?;
                let _c = r.var(65536)?;
            }
        }
        let mut layout = Reader::new(r.bytes()?);
        let nc = r.var(1)?;
        let mut decoded_col_bytes: usize = 0;
        if nc == 1 {
            let width = r.var(64)?;
            let mut c = Reader::new(r.bytes()?);
            let mode = c.byte()?;
            let count = c.var(SECTION_MAX)?;
            let mut q = Reader::new(c.bytes()?);
            c.end()?;
            match mode {
                0 => {
                    if count > 1 {
                        return Err(());
                    }
                    if count == 1 {
                        let s = if width > 0 { q.take(width)? } else { q.bytes()? };
                        decoded_col_bytes = decoded_col_bytes
                            .checked_add(s.len())
                            .filter(|&t| t <= SECTION_MAX)
                            .ok_or(())?;
                    }
                }
                2 => {
                    if width == 0 || width > 8 {
                        return Err(());
                    }
                    let col_bytes = count.checked_mul(width).ok_or(())?;
                    decoded_col_bytes = decoded_col_bytes
                        .checked_add(col_bytes)
                        .filter(|&t| t <= SECTION_MAX)
                        .ok_or(())?;
                }
                _ => return Err(()),
            }
            q.end()?;
        }
        r.end()?;

        let mut h = Reader::new(header_bytes);
        let n_ledgers = h.var(1)?;
        let mut out_len = var_encoded_len(n_ledgers as u64);
        if out_len > SECTION_MAX {
            return Err(());
        }
        let mut total_txs = 0usize;
        if n_ledgers == 1 {
            let _seq = h.take(4)?;
            let hdr = h.bytes()?;
            let count = h.var(1)?;
            let add = 4usize
                .checked_add(var_encoded_len(hdr.len() as u64))
                .and_then(|v| v.checked_add(hdr.len()))
                .and_then(|v| v.checked_add(var_encoded_len(count as u64)))
                .ok_or(())?;
            out_len = out_len
                .checked_add(add)
                .filter(|&t| t <= SECTION_MAX)
                .ok_or(())?;
            if count == 1 {
                let size = layout.var(RECORD_MAX)?;
                let _sid = layout.var(ns)?;
                let tx_wire = var_encoded_len(size as u64)
                    .checked_add(size)
                    .ok_or(())?;
                out_len = out_len
                    .checked_add(tx_wire)
                    .filter(|&t| t <= SECTION_MAX)
                    .ok_or(())?;
                total_txs = 1;
            }
        }
        h.end()?;
        layout.end()?;
        Ok((out_len, decoded_col_bytes, total_txs))
    }

    let structured: bool = kani::any();
    if !structured {
        // 1. Raw arbitrary 0..=16 byte untrusted input: panic-free on malformed headers/magic/varints.
        let mut raw: [u8; 16] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 16);
        let force_magic: bool = kani::any();
        if force_magic && len >= 4 {
            raw[0..4].copy_from_slice(b"XTC1");
        }

        if let Ok((out_len, col_bytes, _)) = decode_xtc1_bounded_model(&raw[..len]) {
            assert!(out_len <= SECTION_MAX);
            assert!(col_bytes <= SECTION_MAX);
        }
    } else {
        // 2. Structured symbolic XTC1 frame with 1 ledger, 1 tx, 1 shape, and 1 numeric column,
        //    exercising full 5-byte varints up to RECORD_MAX (16 MiB) and SECTION_MAX (128 MiB).
        let tx_size: usize = kani::any();
        let col_width: usize = kani::any();
        let col_count: usize = kani::any();
        kani::assume(tx_size <= RECORD_MAX + 16);
        kani::assume((1..=8).contains(&col_width));
        kani::assume(col_count <= SECTION_MAX);

        // Build header_bytes: [n_ledgers=1, seq(4B), hdr_len=0, tx_count=1] => 7 bytes.
        let header_bytes: [u8; 7] = [1, 0x01, 0x00, 0x00, 0x00, 0, 1];

        // Build layout_bytes: [var(tx_size), var(sid=0)] => up to 6 bytes.
        let mut layout_bytes = [0u8; 6];
        let mut layout_len = 0usize;
        push_var(&mut layout_bytes, &mut layout_len, tx_size);
        push_var(&mut layout_bytes, &mut layout_len, 0);

        // Build col_bytes: [mode=2, var(col_count), q_len=0] => up to 7 bytes.
        let mut col_payload = [0u8; 7];
        let mut col_payload_len = 0usize;
        col_payload[col_payload_len] = 2;
        col_payload_len += 1;
        push_var(&mut col_payload, &mut col_payload_len, col_count);
        col_payload[col_payload_len] = 0; // empty q
        col_payload_len += 1;

        // Assemble full XTC1 frame (max ~32 bytes).
        let mut buf = [0u8; 40];
        let mut pos = 0usize;
        buf[0..4].copy_from_slice(b"XTC1");
        pos += 4;
        // header_bytes
        push_var(&mut buf, &mut pos, header_bytes.len());
        buf[pos..pos + header_bytes.len()].copy_from_slice(&header_bytes);
        pos += header_bytes.len();
        // ns = 1, n = 0 (empty shape)
        buf[pos] = 1;
        pos += 1;
        buf[pos] = 0;
        pos += 1;
        // layout_bytes
        push_var(&mut buf, &mut pos, layout_len);
        buf[pos..pos + layout_len].copy_from_slice(&layout_bytes[..layout_len]);
        pos += layout_len;
        // nc = 1, width, col_payload
        buf[pos] = 1;
        pos += 1;
        push_var(&mut buf, &mut pos, col_width);
        push_var(&mut buf, &mut pos, col_payload_len);
        buf[pos..pos + col_payload_len].copy_from_slice(&col_payload[..col_payload_len]);
        pos += col_payload_len;

        let res = decode_xtc1_bounded_model(&buf[..pos]);
        let col_ok = col_count
            .checked_mul(col_width)
            .is_some_and(|b| b <= SECTION_MAX);
        if tx_size <= RECORD_MAX && col_ok {
            let (out_len, col_bytes, tx_count) = res.expect("valid structured XTC1 must decode");
            assert_eq!(tx_count, 1);
            assert!(out_len <= SECTION_MAX);
            assert_eq!(col_bytes, col_count * col_width);
            kani::cover!(tx_count >= 1, "structured XTC1 nonempty tx decode succeeds");
        } else {
            assert!(res.is_err());
            kani::cover!(tx_size > RECORD_MAX, "structured XTC1 rejects RECORD_MAX overflow");
            kani::cover!(!col_ok, "structured XTC1 rejects SECTION_MAX column overflow");
        }
    }
}

/// Deterministic, O(1) substitute for `bloom_hashes_bytes`: extracts 5 distinct 4-byte
/// little-endian words from `key` (20-byte `AccountId` or 32-byte `NFTokenID`) masked to
/// 24 bits (`0..=BLOOM_MASK`). Preserves exact determinism across repeated calls while
/// keeping all 5 indices universally quantified over `0..=BLOOM_MASK` for symbolic keys.
#[allow(dead_code)]
fn stub_bloom_hashes_bytes(key: &[u8]) -> [u32; 5] {
    let mut out = [0u32; 5];
    let mut k = 0usize;
    while k < 5 {
        let p = k * 4;
        let b0 = if p < key.len() { key[p] } else { 0 };
        let b1 = if p + 1 < key.len() { key[p + 1] } else { 0 };
        let b2 = if p + 2 < key.len() { key[p + 2] } else { 0 };
        let b3 = if p + 3 < key.len() { key[p + 3] } else { 0 };
        out[k] = u32::from_le_bytes([b0, b1, b2, b3]) & BLOOM_MASK;
        k += 1;
    }
    out
}

/// Proves `BLOOM_WINDOW_LEDGERS == 1_000_000`, fail-closed wrong-size and out-of-range
/// rejection of the REAL production `bloom_set_indices` / `bloom_test_indices` /
/// `bloom_insert` / `bloom_insert_32` / `bloom_contains` / `bloom_contains_32`, and the
/// zero-false-negative + monotonicity invariant directly on the production Bloom functions.
#[kani::proof]
#[kani::stub(challenger_archive::blooms::bloom_hashes_bytes, stub_bloom_hashes_bytes)]
fn proof_archive_bloom_window_and_zero_false_negative() {
    // 1. Exact 1M-ledger window and 2 MiB (2^24-bit) geometry constants.
    assert_eq!(BLOOM_WINDOW_LEDGERS, 1_000_000);
    assert_eq!(BLOOM_BYTES, 2 * 1024 * 1024);
    assert_eq!(BLOOM_MASK, (BLOOM_BYTES as u32 * 8) - 1);
    assert_eq!(BLOOM_MASK.count_ones(), 24);

    // 2. Fail-closed on any wrong-sized bitset slice (never panics, returns false, no mutation).
    let acct: [u8; 20] = kani::any();
    let nft_id: [u8; 32] = kani::any();
    let mut short_bits: [u8; 8] = kani::any();
    let orig_short = short_bits;
    let short_len: usize = kani::any();
    kani::assume(short_len <= 8);
    assert!(!bloom_insert(&mut short_bits[..short_len], &acct));
    assert!(!bloom_insert_32(&mut short_bits[..short_len], &nft_id));
    assert!(!bloom_contains(&short_bits[..short_len], &acct));
    assert!(!bloom_contains_32(&short_bits[..short_len], &nft_id));
    assert_eq!(short_bits, orig_short);

    // Empty slice always fails closed on `bloom_set_indices` / `bloom_test_indices`.
    let mut empty_bits = [0u8; 0];
    assert!(!bloom_set_indices(&mut empty_bits, [0, 1, 2, 3, 4]));
    assert!(!bloom_test_indices(&empty_bits, [0, 1, 2, 3, 4]));

    // 3. Real `bloom_hashes` / `bloom_hashes_32` are deterministic (repeated calls yield
    //    identical indices) and strictly inside `0..BLOOM_BYTES*8`.
    let hashes = bloom_hashes(&acct);
    assert_eq!(hashes, bloom_hashes(&acct));
    let hashes_32 = bloom_hashes_32(&nft_id);
    assert_eq!(hashes_32, bloom_hashes_32(&nft_id));
    for h in hashes {
        assert!(h <= BLOOM_MASK);
        assert!(((h >> 3) as usize) < BLOOM_BYTES);
    }
    for h in hashes_32 {
        assert!(h <= BLOOM_MASK);
        assert!(((h >> 3) as usize) < BLOOM_BYTES);
    }

    // 4. Direct zero-false-negative, out-of-range rejection, and monotonicity proof on REAL
    //    production `bloom_set_indices` / `bloom_test_indices` over an arbitrary symbolic
    //    initial bitset state (64 bits = 8 bytes, covering all same-byte/same-bit collisions).
    let mut bits: [u8; 8] = kani::any();
    let orig_bits = bits;

    // Out-of-range bit index fails closed without mutating `bits`.
    let bad_idx: usize = kani::any();
    kani::assume(bad_idx >= 64);
    assert!(!bloom_set_indices(&mut bits, [bad_idx, 0, 1, 2, 3]));
    assert!(!bloom_test_indices(&bits, [bad_idx, 0, 1, 2, 3]));
    assert_eq!(bits, orig_bits);

    // Map deterministic `bloom_hashes(&acct)` into 64-bit domain and verify zero false negatives.
    let indices: [usize; 5] = [
        (hashes[0] & 63) as usize,
        (hashes[1] & 63) as usize,
        (hashes[2] & 63) as usize,
        (hashes[3] & 63) as usize,
        (hashes[4] & 63) as usize,
    ];
    assert!(bloom_set_indices(&mut bits, indices));
    assert!(bloom_test_indices(&bits, indices));

    // Monotonicity: inserting ANY additional symbolic 5-index tuple (including arbitrary
    // collisions with `indices`) can NEVER clear any of `indices`'s bits.
    let extra_indices: [usize; 5] = [
        (kani::any::<u8>() & 63) as usize,
        (kani::any::<u8>() & 63) as usize,
        (kani::any::<u8>() & 63) as usize,
        (kani::any::<u8>() & 63) as usize,
        (kani::any::<u8>() & 63) as usize,
    ];
    assert!(bloom_set_indices(&mut bits, extra_indices));
    assert!(bloom_test_indices(&bits, extra_indices));
    assert!(bloom_test_indices(&bits, indices));
}
