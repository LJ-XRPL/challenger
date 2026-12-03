//! Canonical XRPL binary serialization and deserialization (`Serializer` / `STObject` / `STArray`).

use xrpl_crypto::{AccountId, Hash256};

use crate::amount::{Currency, Issue, STAmount};
use crate::error::CodecError;
use crate::field::{decode_header, encode_raw_header, SField, ARRAY_END_MARKER, OBJECT_END_MARKER};
use crate::path::PathSet;
use crate::types::{Hash128, Hash160, Hash192, STNumber, STType};
use crate::value::{STArray, STObject, STValue, MAX_DEPTH};
use crate::vl::{encode_vl_len, read_vl, write_vl};

/// Serializes a top-level `STObject` (all serialized fields, no trailing `0xE1`).
pub fn serialize(obj: &STObject) -> Result<Vec<u8>, CodecError> {
    let mut out = Vec::with_capacity(256);
    serialize_object_body(obj, true, 0, &mut out)?;
    Ok(out)
}

/// Serializes only signing fields of a top-level `STObject` (omitting all 7 `kNotSigning` fields).
pub fn serialize_for_signing(obj: &STObject) -> Result<Vec<u8>, CodecError> {
    let mut out = Vec::with_capacity(256);
    serialize_object_body(obj, false, 0, &mut out)?;
    Ok(out)
}

/// Deserializes a top-level `STObject` from canonical wire bytes (strictly canonical field order,
/// no duplicates, max depth `10`, no stray top-level `0xE1`/`0xF1`, no trailing bytes).
pub fn deserialize(bytes: &[u8]) -> Result<STObject, CodecError> {
    deserialize_with_options(bytes, true)
}

/// Deserializes a top-level `STObject` with configurable canonical-field-order enforcement.
///
/// Duplicate fields, depth `> 10`, malformed headers/VL/amounts, stray terminators, and trailing
/// bytes are always rejected regardless of `require_canonical_order`.
pub fn deserialize_with_options(
    bytes: &[u8],
    require_canonical_order: bool,
) -> Result<STObject, CodecError> {
    let mut input = bytes;
    let (obj, reached_end) =
        deserialize_object_body(&mut input, false, 0, require_canonical_order)?;
    if reached_end {
        return Err(CodecError::UnexpectedTerminator);
    }
    if !input.is_empty() {
        return Err(CodecError::TrailingBytes(input.len()));
    }
    Ok(obj)
}

fn serialize_object_body(
    obj: &STObject,
    with_signing_fields: bool,
    depth: usize,
    out: &mut Vec<u8>,
) -> Result<(), CodecError> {
    if depth > MAX_DEPTH {
        return Err(CodecError::MaxDepthExceeded);
    }
    for (field, val) in obj.iter() {
        if !field.should_include(with_signing_fields) {
            continue;
        }
        field.encode_header(out)?;
        serialize_value(field, val, depth + 1, out)?;
        if matches!(field.st_type, STType::Object) {
            out.push(OBJECT_END_MARKER);
        } else if matches!(field.st_type, STType::Array) {
            out.push(ARRAY_END_MARKER);
        }
    }
    Ok(())
}

fn serialize_value(
    field: &SField,
    val: &STValue,
    depth: usize,
    out: &mut Vec<u8>,
) -> Result<(), CodecError> {
    if depth > MAX_DEPTH {
        return Err(CodecError::MaxDepthExceeded);
    }
    if val.st_type() != field.st_type {
        return Err(CodecError::TypeMismatch {
            field: field.name,
            expected: field.st_type,
        });
    }
    match val {
        STValue::UInt8(v) => out.push(*v),
        STValue::UInt16(v) => out.extend_from_slice(&v.to_be_bytes()),
        STValue::UInt32(v) => out.extend_from_slice(&v.to_be_bytes()),
        STValue::UInt64(v) => out.extend_from_slice(&v.to_be_bytes()),
        STValue::Int32(v) => out.extend_from_slice(&v.to_be_bytes()),
        STValue::Hash128(v) => out.extend_from_slice(v.as_bytes()),
        STValue::Hash160(v) => out.extend_from_slice(v.as_bytes()),
        STValue::Hash192(v) => out.extend_from_slice(v.as_bytes()),
        STValue::Hash256(v) => out.extend_from_slice(v.as_bytes()),
        STValue::Amount(amt) => amt.encode(out)?,
        STValue::Vl(bytes) => write_vl(bytes, out)?,
        STValue::Account(opt_id) => match opt_id {
            Some(id) => write_vl(id.as_bytes(), out)?,
            None => write_vl(&[], out)?,
        },
        STValue::Number(num) => {
            out.extend_from_slice(&num.mantissa.to_be_bytes());
            out.extend_from_slice(&num.exponent.to_be_bytes());
        }
        STValue::Object(inner) => serialize_object_body(inner, true, depth, out)?,
        STValue::Array(arr) => {
            for (elem_field, elem_obj) in arr.iter() {
                if elem_field.st_type != STType::Object {
                    return Err(CodecError::TypeMismatch {
                        field: elem_field.name,
                        expected: STType::Object,
                    });
                }
                elem_field.encode_header(out)?;
                serialize_object_body(elem_obj, true, depth + 1, out)?;
                out.push(OBJECT_END_MARKER);
            }
        }
        STValue::PathSet(ps) => ps.encode(out)?,
        STValue::Vector256(hashes) => {
            let byte_len = hashes
                .len()
                .checked_mul(32)
                .ok_or(CodecError::VlLengthTooLarge(usize::MAX))?;
            encode_vl_len(byte_len, out)?;
            out.reserve(byte_len);
            for h in hashes {
                out.extend_from_slice(h.as_bytes());
            }
        }
        STValue::Issue(issue) => issue.encode(out)?,
        STValue::Currency(curr) => out.extend_from_slice(curr.as_bytes()),
    }
    Ok(())
}

/// Maximum elements permitted in a single binary `STArray` to prevent heap amplification.
const MAX_ARRAY_ELEMENTS: usize = 4_096;

fn deserialize_object_body(
    input: &mut &[u8],
    expect_terminator: bool,
    depth: usize,
    require_canonical_order: bool,
) -> Result<(STObject, bool), CodecError> {
    let mut obj = if depth == 0 {
        STObject::with_capacity(16)
    } else {
        STObject::new()
    };
    let mut prev_sort_key: Option<u32> = None;

    while !input.is_empty() {
        let (type_code, field_code) = decode_header(input)?;

        if type_code == STType::Object.code() && field_code == 1 {
            return Ok((obj, true));
        }
        if type_code == STType::Array.code() && field_code == 1 {
            return Err(CodecError::UnexpectedTerminator);
        }

        let field = SField::from_id(type_code, field_code).ok_or(CodecError::UnknownFieldId {
            type_code,
            field_code,
        })?;

        let sort_key = field.sort_key();
        if require_canonical_order {
            if let Some(prev) = prev_sort_key {
                if sort_key <= prev {
                    return Err(CodecError::NonCanonicalFieldOrder);
                }
            }
        }
        prev_sort_key = Some(sort_key);

        let val = deserialize_value(field, input, depth + 1, require_canonical_order)?;
        obj.insert_unique(*field, val)?;
    }

    if expect_terminator {
        return Err(CodecError::MissingTerminator);
    }

    Ok((obj, false))
}

fn deserialize_value(
    field: &SField,
    input: &mut &[u8],
    depth: usize,
    require_canonical_order: bool,
) -> Result<STValue, CodecError> {
    if depth > MAX_DEPTH {
        return Err(CodecError::MaxDepthExceeded);
    }

    match field.st_type {
        STType::UInt8 => Ok(STValue::UInt8(read_u8(input)?)),
        STType::UInt16 => Ok(STValue::UInt16(u16::from_be_bytes(read_fixed::<2>(input)?))),
        STType::UInt32 => Ok(STValue::UInt32(u32::from_be_bytes(read_fixed::<4>(input)?))),
        STType::UInt64 => Ok(STValue::UInt64(u64::from_be_bytes(read_fixed::<8>(input)?))),
        STType::Int32 => Ok(STValue::Int32(i32::from_be_bytes(read_fixed::<4>(input)?))),
        STType::Hash128 => Ok(STValue::Hash128(Hash128(read_fixed::<16>(input)?))),
        STType::Hash160 => Ok(STValue::Hash160(Hash160(read_fixed::<20>(input)?))),
        STType::UInt192 => Ok(STValue::Hash192(Hash192(read_fixed::<24>(input)?))),
        STType::Hash256 => Ok(STValue::Hash256(Hash256(read_fixed::<32>(input)?))),
        STType::Amount => Ok(STValue::Amount(STAmount::decode(input)?)),
        STType::Vl => Ok(STValue::Vl(read_vl(input)?.to_vec())),
        STType::Account => {
            let slice = read_vl(input)?;
            match slice.len() {
                0 => Ok(STValue::Account(None)),
                20 => Ok(STValue::Account(Some(AccountId::from_slice(slice)?))),
                actual => Err(CodecError::InvalidValueLength {
                    field: field.name,
                    expected: 20,
                    actual,
                }),
            }
        }
        STType::Number => {
            let mantissa = i64::from_be_bytes(read_fixed::<8>(input)?);
            let exponent = i32::from_be_bytes(read_fixed::<4>(input)?);
            Ok(STValue::Number(STNumber::new(mantissa, exponent)))
        }
        STType::Object => {
            let (inner, reached_end) =
                deserialize_object_body(input, true, depth, require_canonical_order)?;
            if !reached_end {
                return Err(CodecError::MissingTerminator);
            }
            Ok(STValue::Object(inner))
        }
        STType::Array => {
            let arr = deserialize_array(input, depth, require_canonical_order)?;
            Ok(STValue::Array(arr))
        }
        STType::PathSet => Ok(STValue::PathSet(PathSet::decode(input)?)),
        STType::Vector256 => {
            let slice = read_vl(input)?;
            let (chunks, rem) = slice.as_chunks::<32>();
            if !rem.is_empty() {
                return Err(CodecError::InvalidValueLength {
                    field: field.name,
                    expected: (slice.len() / 32 + 1) * 32,
                    actual: slice.len(),
                });
            }
            let hashes = chunks.iter().copied().map(Hash256::from_bytes).collect();
            Ok(STValue::Vector256(hashes))
        }
        STType::Issue => Ok(STValue::Issue(Issue::decode(input)?)),
        STType::Currency => Ok(STValue::Currency(Currency(read_fixed::<20>(input)?))),
    }
}

fn deserialize_array(
    input: &mut &[u8],
    depth: usize,
    require_canonical_order: bool,
) -> Result<STArray, CodecError> {
    let mut arr = STArray::new();
    while !input.is_empty() {
        let (type_code, field_code) = decode_header(input)?;
        if type_code == STType::Array.code() && field_code == 1 {
            return Ok(arr);
        }
        if type_code == STType::Object.code() && field_code == 1 {
            return Err(CodecError::UnexpectedTerminator);
        }

        let elem_field =
            SField::from_id(type_code, field_code).ok_or(CodecError::UnknownFieldId {
                type_code,
                field_code,
            })?;
        if elem_field.st_type != STType::Object {
            return Err(CodecError::TypeMismatch {
                field: elem_field.name,
                expected: STType::Object,
            });
        }

        if depth + 1 > MAX_DEPTH {
            return Err(CodecError::MaxDepthExceeded);
        }
        let (elem_obj, reached_end) =
            deserialize_object_body(input, true, depth + 1, require_canonical_order)?;
        if !reached_end {
            return Err(CodecError::MissingTerminator);
        }
        if arr.len() >= MAX_ARRAY_ELEMENTS {
            return Err(CodecError::MaxDepthExceeded);
        }
        arr.push(*elem_field, elem_obj)?;
    }

    Err(CodecError::MissingTerminator)
}

fn read_u8(input: &mut &[u8]) -> Result<u8, CodecError> {
    let (&b, rest) = input.split_first().ok_or(CodecError::UnexpectedEof)?;
    *input = rest;
    Ok(b)
}

fn read_fixed<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], CodecError> {
    if input.len() < N {
        return Err(CodecError::UnexpectedEof);
    }
    let (head, rest) = input.split_at(N);
    *input = rest;
    let mut out = [0u8; N];
    out.copy_from_slice(head);
    Ok(out)
}

/// Encodes a `(type_code, field_code)` header directly (convenience re-export for low-level tests).
pub fn encode_field_header(
    type_code: u8,
    field_code: u8,
    out: &mut Vec<u8>,
) -> Result<(), CodecError> {
    encode_raw_header(type_code, field_code, out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::sf;

    #[test]
    fn reject_top_level_object_terminator_and_non_canonical_order() {
        // Valid tx field followed by stray 0xE1
        let bad = [0x12, 0x00, 0x03, 0xE1];
        assert_eq!(deserialize(&bad), Err(CodecError::UnexpectedTerminator));

        // Non-canonical order: Sequence (2,4) before TransactionType (1,2)
        let unordered = [0x24, 0, 0, 0, 1, 0x12, 0, 3];
        assert_eq!(
            deserialize(&unordered),
            Err(CodecError::NonCanonicalFieldOrder)
        );
        // Allowed only when require_canonical_order == false
        assert!(deserialize_with_options(&unordered, false).is_ok());

        // Duplicate field even with require_canonical_order == false
        let dup = [0x12, 0, 3, 0x12, 0, 3];
        assert_eq!(
            deserialize_with_options(&dup, false),
            Err(CodecError::DuplicateField("TransactionType"))
        );
    }

    #[test]
    fn enforce_max_depth_10() {
        // 10 levels deep (valid) vs 11 levels deep (rejected)
        // Level 10: inner object has TransactionHash (depth 10 at leaf) -> Wait:
        // top-level obj is depth 0; field inside it gets depth 1.
        // Nesting 9 inner STObjects inside top-level STObject -> innermost leaf is at depth 10 (allowed).
        let mut inner = STObject::new();
        inner.set_h256(sf::TRANSACTION_HASH, Hash256::ZERO).unwrap();

        for _ in 0..9 {
            let mut outer = STObject::new();
            outer.set_object(sf::TRANSACTION_META_DATA, inner).unwrap();
            inner = outer;
        }
        let wire_ok = serialize(&inner).unwrap();
        assert!(deserialize(&wire_ok).is_ok());

        // Add 1 more level -> innermost leaf is at depth 11 > MAX_DEPTH (10)
        let mut too_deep = STObject::new();
        too_deep
            .set_object(sf::TRANSACTION_META_DATA, inner)
            .unwrap();
        assert_eq!(serialize(&too_deep), Err(CodecError::MaxDepthExceeded));
    }

    #[test]
    fn serialize_for_signing_strips_only_top_level_not_signing_fields() {
        let mut inner = STObject::new();
        inner.set_u32(sf::SEQUENCE, 7).unwrap();
        inner
            .set_vl(sf::TXN_SIGNATURE, vec![0xAA, 0xBB, 0xCC])
            .unwrap();

        let mut arr = STArray::new();
        arr.push(sf::RAW_TRANSACTION, inner.clone()).unwrap();

        let mut outer = STObject::new();
        outer.set_u32(sf::SEQUENCE, 1).unwrap();
        outer.set_object(sf::NEW_FIELDS, inner).unwrap();
        outer.set_array(sf::RAW_TRANSACTIONS, arr).unwrap();
        outer
            .set_vl(sf::TXN_SIGNATURE, vec![0x11, 0x22, 0x33])
            .unwrap();

        let signing_bytes = serialize_for_signing(&outer).unwrap();
        let decoded = deserialize(&signing_bytes).unwrap();
        // Top-level TxnSignature is omitted, but nested TxnSignature fields remain intact.
        assert!(decoded.get_vl(&sf::TXN_SIGNATURE).is_none());
        assert_eq!(
            decoded
                .get_object(&sf::NEW_FIELDS)
                .unwrap()
                .get_vl(&sf::TXN_SIGNATURE),
            Some(&[0xAA, 0xBB, 0xCC][..])
        );
        assert_eq!(
            decoded
                .get_array(&sf::RAW_TRANSACTIONS)
                .unwrap()
                .iter()
                .next()
                .unwrap()
                .1
                .get_vl(&sf::TXN_SIGNATURE),
            Some(&[0xAA, 0xBB, 0xCC][..])
        );
    }
}
