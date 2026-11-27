//! Pure-Rust Protobuf wire codec (proto2 varint, fixed, and length-delimited primitives).
//!
//! Zero external `protoc` or `prost` dependency.

use bytes::{BufMut, Bytes, BytesMut};

use crate::error::OverlayError;
use crate::framing::MAX_MESSAGE_SIZE;

/// Maximum number of bytes in a canonical 64-bit LEB128 varint.
const MAX_VARINT_LEN: usize = 10;

/// Protobuf wire format types.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireType {
    /// Varint (`int32`, `int64`, `uint32`, `uint64`, `bool`, `enum`).
    Varint = 0,
    /// 64-bit fixed-width (`fixed64`, `sfixed64`, `double`).
    Fixed64 = 1,
    /// Length-delimited (`bytes`, `string`, embedded `message`).
    LengthDelimited = 2,
    /// Deprecated proto2 start group.
    StartGroup = 3,
    /// Deprecated proto2 end group.
    EndGroup = 4,
    /// 32-bit fixed-width (`fixed32`, `sfixed32`, `float`).
    Fixed32 = 5,
}

impl TryFrom<u8> for WireType {
    type Error = OverlayError;

    fn try_from(value: u8) -> Result<Self, Self::Error> {
        match value {
            0 => Ok(Self::Varint),
            1 => Ok(Self::Fixed64),
            2 => Ok(Self::LengthDelimited),
            3 => Ok(Self::StartGroup),
            4 => Ok(Self::EndGroup),
            5 => Ok(Self::Fixed32),
            other => Err(OverlayError::Protobuf(format!(
                "invalid protobuf wire type {other}"
            ))),
        }
    }
}

/// Pure-Rust Protobuf wire encoder backed by [`BytesMut`].
#[derive(Debug, Clone, Default)]
pub struct ProtoWriter {
    buf: BytesMut,
}

impl ProtoWriter {
    /// Creates an empty [`ProtoWriter`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            buf: BytesMut::new(),
        }
    }

    /// Creates a [`ProtoWriter`] pre-allocated for `capacity` bytes.
    #[must_use]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buf: BytesMut::with_capacity(capacity),
        }
    }

    /// Consumes the writer and returns immutable [`Bytes`].
    #[must_use]
    pub fn into_bytes(self) -> Bytes {
        self.buf.freeze()
    }

    /// Consumes the writer and returns a `Vec<u8>`.
    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        self.buf.to_vec()
    }

    /// Returns the currently encoded wire bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    /// Writes a raw unsigned LEB128 varint.
    pub fn write_raw_varint(&mut self, mut value: u64) {
        while value >= 0x80 {
            self.buf.put_u8(((value as u8) & 0x7F) | 0x80);
            value >>= 7;
        }
        self.buf.put_u8(value as u8);
    }

    /// Writes a field tag `(field_number << 3) | wire_type`.
    pub fn write_tag(&mut self, field_number: u32, wire_type: WireType) {
        let tag = ((field_number as u64) << 3) | (wire_type as u64);
        self.write_raw_varint(tag);
    }

    /// Writes a `uint64` varint field.
    pub fn write_varint_u64(&mut self, field_number: u32, value: u64) {
        self.write_tag(field_number, WireType::Varint);
        self.write_raw_varint(value);
    }

    /// Writes a `uint32` or `enum` varint field.
    pub fn write_varint_u32(&mut self, field_number: u32, value: u32) {
        self.write_tag(field_number, WireType::Varint);
        self.write_raw_varint(u64::from(value));
    }

    /// Writes a signed `int32` / `enum` varint field (sign-extended to 64 bits per Protobuf spec).
    pub fn write_varint_i32(&mut self, field_number: u32, value: i32) {
        self.write_tag(field_number, WireType::Varint);
        self.write_raw_varint(value as i64 as u64);
    }

    /// Writes a `bool` varint field.
    pub fn write_bool(&mut self, field_number: u32, value: bool) {
        self.write_tag(field_number, WireType::Varint);
        self.buf.put_u8(u8::from(value));
    }

    /// Writes a length-delimited `bytes` field.
    pub fn write_bytes(&mut self, field_number: u32, data: &[u8]) {
        self.write_tag(field_number, WireType::LengthDelimited);
        self.write_raw_varint(data.len() as u64);
        self.buf.extend_from_slice(data);
    }

    /// Writes a length-delimited UTF-8 `string` field.
    pub fn write_string(&mut self, field_number: u32, s: &str) {
        self.write_bytes(field_number, s.as_bytes());
    }

    /// Writes an embedded submessage encoded by `encode`.
    pub fn write_message<F>(&mut self, field_number: u32, encode: F)
    where
        F: FnOnce(&mut ProtoWriter),
    {
        let mut sub = ProtoWriter::new();
        encode(&mut sub);
        self.write_bytes(field_number, sub.as_slice());
    }

    /// Writes a 32-bit little-endian `fixed32` field.
    pub fn write_fixed32(&mut self, field_number: u32, value: u32) {
        self.write_tag(field_number, WireType::Fixed32);
        self.buf.put_u32_le(value);
    }

    /// Writes a 64-bit little-endian `fixed64` field.
    pub fn write_fixed64(&mut self, field_number: u32, value: u64) {
        self.write_tag(field_number, WireType::Fixed64);
        self.buf.put_u64_le(value);
    }
}

/// Pure-Rust zero-copy Protobuf wire reader over a byte slice.
#[derive(Debug, Clone)]
pub struct ProtoReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ProtoReader<'a> {
    /// Creates a [`ProtoReader`] positioned at byte 0 of `buf`.
    #[must_use]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Returns `true` when all input bytes have been consumed.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.pos >= self.buf.len()
    }

    /// Returns the number of unread bytes remaining.
    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Reads an unsigned LEB128 varint (up to 10 bytes, rejecting overlong or overflowing varints).
    pub fn read_raw_varint(&mut self) -> Result<u64, OverlayError> {
        let mut result = 0u64;
        for idx in 0..MAX_VARINT_LEN {
            if self.pos >= self.buf.len() {
                return Err(OverlayError::Protobuf(
                    "unexpected EOF while reading varint".to_owned(),
                ));
            }
            let byte = self.buf[self.pos];
            self.pos += 1;

            if idx == MAX_VARINT_LEN - 1 {
                if (byte & 0x80) != 0 {
                    return Err(OverlayError::Protobuf(
                        "overlong varint (> 10 bytes)".to_owned(),
                    ));
                }
                if byte > 1 {
                    return Err(OverlayError::Protobuf(
                        "varint overflows 64-bit integer".to_owned(),
                    ));
                }
            }

            result |= u64::from(byte & 0x7F) << (idx * 7);
            if (byte & 0x80) == 0 {
                return Ok(result);
            }
        }
        Err(OverlayError::Protobuf(
            "overlong varint (> 10 bytes)".to_owned(),
        ))
    }

    /// Reads the next `(field_number, WireType)` tag, or `Ok(None)` at EOF.
    pub fn read_tag(&mut self) -> Result<Option<(u32, WireType)>, OverlayError> {
        if self.is_empty() {
            return Ok(None);
        }
        let raw = self.read_raw_varint()?;
        if raw > u64::from(u32::MAX) {
            return Err(OverlayError::Protobuf(format!(
                "protobuf tag exceeds u32 range: {raw}"
            )));
        }
        let tag = raw as u32;
        let field_number = tag >> 3;
        if field_number == 0 {
            return Err(OverlayError::Protobuf(
                "invalid protobuf field number 0".to_owned(),
            ));
        }
        let wire_type = WireType::try_from((tag & 0x07) as u8)?;
        Ok(Some((field_number, wire_type)))
    }

    /// Reads a varint as `u64`, validating `wire_type == WireType::Varint`.
    pub fn read_varint_u64(&mut self, wire_type: WireType) -> Result<u64, OverlayError> {
        expect_wire_type(wire_type, WireType::Varint)?;
        self.read_raw_varint()
    }

    /// Reads a varint as `u32`, rejecting values that exceed `u32::MAX`.
    pub fn read_varint_u32(&mut self, wire_type: WireType) -> Result<u32, OverlayError> {
        let v = self.read_varint_u64(wire_type)?;
        u32::try_from(v).map_err(|_| {
            OverlayError::Protobuf(format!("varint {v} exceeds u32::MAX without truncation"))
        })
    }

    /// Reads a varint as `i32` (supports 64-bit sign-extended negative proto2 enums/ints).
    pub fn read_varint_i32(&mut self, wire_type: WireType) -> Result<i32, OverlayError> {
        let v = self.read_varint_u64(wire_type)? as i64;
        i32::try_from(v).map_err(|_| OverlayError::Protobuf(format!("varint {v} out of i32 range")))
    }

    /// Reads a `bool` varint field.
    pub fn read_bool(&mut self, wire_type: WireType) -> Result<bool, OverlayError> {
        Ok(self.read_varint_u64(wire_type)? != 0)
    }

    /// Reads a length-delimited byte slice, enforcing bounds against the remaining buffer.
    pub fn read_bytes(&mut self, wire_type: WireType) -> Result<&'a [u8], OverlayError> {
        expect_wire_type(wire_type, WireType::LengthDelimited)?;
        let len_u64 = self.read_raw_varint()?;
        let len = usize::try_from(len_u64).map_err(|_| {
            OverlayError::Protobuf(format!("length-delimited size {len_u64} overflows usize"))
        })?;
        if len > MAX_MESSAGE_SIZE {
            return Err(OverlayError::PayloadTooLarge {
                size: len,
                max: MAX_MESSAGE_SIZE,
            });
        }
        if len > self.remaining() {
            return Err(OverlayError::Protobuf(format!(
                "truncated length-delimited field: declared {len} bytes, {} remaining",
                self.remaining()
            )));
        }
        let slice = &self.buf[self.pos..self.pos + len];
        self.pos += len;
        Ok(slice)
    }

    /// Reads a length-delimited UTF-8 string slice.
    pub fn read_string(&mut self, wire_type: WireType) -> Result<&'a str, OverlayError> {
        let bytes = self.read_bytes(wire_type)?;
        std::str::from_utf8(bytes)
            .map_err(|e| OverlayError::Protobuf(format!("invalid UTF-8 string field: {e}")))
    }

    /// Reads a 64-bit little-endian `fixed64` value.
    pub fn read_fixed64(&mut self, wire_type: WireType) -> Result<u64, OverlayError> {
        expect_wire_type(wire_type, WireType::Fixed64)?;
        if self.remaining() < 8 {
            return Err(OverlayError::Protobuf("truncated fixed64 field".to_owned()));
        }
        let bytes: [u8; 8] = self.buf[self.pos..self.pos + 8]
            .try_into()
            .expect("8-byte slice");
        self.pos += 8;
        Ok(u64::from_le_bytes(bytes))
    }

    /// Reads a 32-bit little-endian `fixed32` value.
    pub fn read_fixed32(&mut self, wire_type: WireType) -> Result<u32, OverlayError> {
        expect_wire_type(wire_type, WireType::Fixed32)?;
        if self.remaining() < 4 {
            return Err(OverlayError::Protobuf("truncated fixed32 field".to_owned()));
        }
        let bytes: [u8; 4] = self.buf[self.pos..self.pos + 4]
            .try_into()
            .expect("4-byte slice");
        self.pos += 4;
        Ok(u32::from_le_bytes(bytes))
    }

    /// Skips an unknown field according to its [`WireType`].
    pub fn skip_field(&mut self, wire_type: WireType) -> Result<(), OverlayError> {
        match wire_type {
            WireType::Varint => {
                let _ = self.read_raw_varint()?;
                Ok(())
            }
            WireType::Fixed64 => {
                let _ = self.read_fixed64(WireType::Fixed64)?;
                Ok(())
            }
            WireType::LengthDelimited => {
                let _ = self.read_bytes(WireType::LengthDelimited)?;
                Ok(())
            }
            WireType::Fixed32 => {
                let _ = self.read_fixed32(WireType::Fixed32)?;
                Ok(())
            }
            WireType::StartGroup | WireType::EndGroup => Err(OverlayError::Protobuf(
                "deprecated protobuf group wire types are not supported".to_owned(),
            )),
        }
    }
}

fn expect_wire_type(actual: WireType, expected: WireType) -> Result<(), OverlayError> {
    if actual != expected {
        return Err(OverlayError::Protobuf(format!(
            "wire type mismatch: expected {expected:?}, got {actual:?}"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_boundaries_roundtrip() {
        let values = [0u64, 1, 127, 128, 16_384, u64::from(u32::MAX), u64::MAX];
        let mut writer = ProtoWriter::new();
        for (idx, &v) in values.iter().enumerate() {
            writer.write_varint_u64((idx as u32) + 1, v);
        }
        let bytes = writer.into_bytes();
        let mut reader = ProtoReader::new(&bytes);
        for (idx, &expected) in values.iter().enumerate() {
            let (field, wt) = reader.read_tag().unwrap().unwrap();
            assert_eq!(field, (idx as u32) + 1);
            assert_eq!(reader.read_varint_u64(wt).unwrap(), expected);
        }
        assert!(reader.read_tag().unwrap().is_none());
    }

    #[test]
    fn overlong_varint_and_u32_truncation_rejected() {
        // 11-byte varint
        let overlong = [
            0x80u8, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01,
        ];
        let mut reader = ProtoReader::new(&overlong);
        assert!(matches!(
            reader.read_raw_varint().unwrap_err(),
            OverlayError::Protobuf(_)
        ));

        // 10th byte > 1 overflows u64
        let overflow_u64 = [0x80u8, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
        let mut reader = ProtoReader::new(&overflow_u64);
        assert!(matches!(
            reader.read_raw_varint().unwrap_err(),
            OverlayError::Protobuf(_)
        ));

        // Value > u32::MAX rejected by read_varint_u32
        let mut writer = ProtoWriter::new();
        writer.write_varint_u64(1, u64::from(u32::MAX) + 1);
        let bytes = writer.into_bytes();
        let mut reader = ProtoReader::new(&bytes);
        let (_, wt) = reader.read_tag().unwrap().unwrap();
        assert!(matches!(
            reader.read_varint_u32(wt).unwrap_err(),
            OverlayError::Protobuf(_)
        ));
    }

    #[test]
    fn skip_unknown_fields_and_reject_truncated() {
        let mut writer = ProtoWriter::new();
        writer.write_varint_u64(1, 42);
        writer.write_fixed64(2, 0xDEAD_BEEF_CAFE_BABEu64);
        writer.write_bytes(3, b"skip-me");
        writer.write_fixed32(4, 0x1234_5678);
        writer.write_string(5, "keep-me");
        let bytes = writer.into_bytes();

        let mut reader = ProtoReader::new(&bytes);
        let mut kept = None;
        while let Some((field, wt)) = reader.read_tag().unwrap() {
            if field == 5 {
                kept = Some(reader.read_string(wt).unwrap().to_owned());
            } else {
                reader.skip_field(wt).unwrap();
            }
        }
        assert_eq!(kept.as_deref(), Some("keep-me"));

        // Truncated length-delimited field
        let truncated = [0x0A, 0x05, b'a', b'b'];
        let mut reader = ProtoReader::new(&truncated);
        let (_, wt) = reader.read_tag().unwrap().unwrap();
        assert!(matches!(
            reader.read_bytes(wt).unwrap_err(),
            OverlayError::Protobuf(_)
        ));
    }
}
