//! Variable-length (VL) prefix encoding and decoding (`0..=918_744` bytes).
//!
//! Matches `rippled`'s `Serializer::addEncoded` / `SerialIter::getVLDataLength`.

use crate::error::CodecError;

/// Maximum byte length representable by a 3-byte XRPL VL prefix.
pub const MAX_VL_LEN: usize = 918_744;

/// Encodes a VL length prefix (`0..=918_744`) into `out`.
///
/// - `0..=192`: 1 byte `[len]`
/// - `193..=12_480`: 2 bytes `[193 + ((len - 193) >> 8), (len - 193) & 0xFF]`
/// - `12_481..=918_744`: 3 bytes `[241 + ((len - 12481) >> 16), ((len - 12481) >> 8) & 0xFF, (len - 12481) & 0xFF]`
pub fn encode_vl_len(len: usize, out: &mut Vec<u8>) -> Result<(), CodecError> {
    if len <= 192 {
        out.push(len as u8);
    } else if len <= 12_480 {
        let adjusted = len - 193;
        out.push(193 + (adjusted >> 8) as u8);
        out.push((adjusted & 0xFF) as u8);
    } else if len <= MAX_VL_LEN {
        let adjusted = len - 12_481;
        out.push(241 + (adjusted >> 16) as u8);
        out.push(((adjusted >> 8) & 0xFF) as u8);
        out.push((adjusted & 0xFF) as u8);
    } else {
        return Err(CodecError::VlLengthTooLarge(len));
    }
    Ok(())
}

/// Decodes a VL length prefix from `input`, advancing the slice past the prefix bytes.
///
/// Rejects `0xFF` as an invalid prefix byte, decoded lengths exceeding `918_744`,
/// and truncated inputs.
pub fn decode_vl_len(input: &mut &[u8]) -> Result<usize, CodecError> {
    let b0 = *input.first().ok_or(CodecError::UnexpectedEof)?;
    if b0 <= 192 {
        *input = &input[1..];
        Ok(usize::from(b0))
    } else if b0 <= 240 {
        if input.len() < 2 {
            return Err(CodecError::UnexpectedEof);
        }
        let b1 = input[1];
        *input = &input[2..];
        Ok(193 + (usize::from(b0) - 193) * 256 + usize::from(b1))
    } else if b0 <= 254 {
        if input.len() < 3 {
            return Err(CodecError::UnexpectedEof);
        }
        let b1 = input[1];
        let b2 = input[2];
        *input = &input[3..];
        let len =
            12_481 + (usize::from(b0) - 241) * 65_536 + usize::from(b1) * 256 + usize::from(b2);
        if len > MAX_VL_LEN {
            return Err(CodecError::VlLengthTooLarge(len));
        }
        Ok(len)
    } else {
        Err(CodecError::InvalidVlLength)
    }
}

/// Writes a VL-prefixed byte slice (`encode_vl_len(bytes.len()) || bytes`) to `out`.
pub fn write_vl(bytes: &[u8], out: &mut Vec<u8>) -> Result<(), CodecError> {
    encode_vl_len(bytes.len(), out)?;
    out.extend_from_slice(bytes);
    Ok(())
}

/// Reads a VL-prefixed byte slice from `input`, advancing `input` past the payload.
pub fn read_vl<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], CodecError> {
    let len = decode_vl_len(input)?;
    if input.len() < len {
        return Err(CodecError::UnexpectedEof);
    }
    let (data, rest) = input.split_at(len);
    *input = rest;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vl_prefix_boundaries_roundtrip() {
        let cases = [
            (0usize, vec![0x00]),
            (1, vec![0x01]),
            (192, vec![192]),
            (193, vec![193, 0]),
            (194, vec![193, 1]),
            (12_480, vec![240, 255]),
            (12_481, vec![241, 0, 0]),
            (918_744, vec![254, 212, 23]),
        ];

        for (len, expected_bytes) in cases {
            let mut buf = Vec::new();
            encode_vl_len(len, &mut buf).unwrap();
            assert_eq!(buf, expected_bytes, "mismatch for len={len}");
            let mut slice = buf.as_slice();
            let decoded = decode_vl_len(&mut slice).unwrap();
            assert_eq!(decoded, len);
            assert!(slice.is_empty());
        }
    }

    #[test]
    fn vl_rejects_overflow_and_illegal_bytes() {
        let mut buf = Vec::new();
        assert_eq!(
            encode_vl_len(MAX_VL_LEN + 1, &mut buf),
            Err(CodecError::VlLengthTooLarge(MAX_VL_LEN + 1))
        );

        let mut ff = [0xFFu8].as_slice();
        assert_eq!(decode_vl_len(&mut ff), Err(CodecError::InvalidVlLength));

        // [254, 255, 255] -> 12481 + 13*65536 + 255*256 + 255 = 929984 > 918744
        let mut too_big = [0xFEu8, 0xFF, 0xFF].as_slice();
        assert_eq!(
            decode_vl_len(&mut too_big),
            Err(CodecError::VlLengthTooLarge(929_984))
        );

        let mut empty = [].as_slice();
        assert_eq!(decode_vl_len(&mut empty), Err(CodecError::UnexpectedEof));

        let mut trunc2 = [193u8].as_slice();
        assert_eq!(decode_vl_len(&mut trunc2), Err(CodecError::UnexpectedEof));

        let mut trunc3 = [241u8, 0].as_slice();
        assert_eq!(decode_vl_len(&mut trunc3), Err(CodecError::UnexpectedEof));

        let mut trunc_payload = [0x05u8, 1, 2, 3].as_slice();
        assert_eq!(read_vl(&mut trunc_payload), Err(CodecError::UnexpectedEof));
    }
}
