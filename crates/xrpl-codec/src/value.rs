//! Typed XRPL `STValue`, `STObject`, and `STArray` data model.

use serde::{Deserialize, Serialize};
use xrpl_crypto::{AccountId, Hash256};

use crate::amount::{Currency, Issue, STAmount};
use crate::error::CodecError;
use crate::field::{sf, SField};
use crate::path::PathSet;
use crate::types::{Hash128, Hash160, Hash192, STNumber, STType};

/// Maximum container nesting depth permitted by `rippled` (`STObject.cpp` / `STVar.cpp`).
pub const MAX_DEPTH: usize = 10;

/// Dynamically typed value corresponding to an XRPL `STType`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum STValue {
    /// `STI_UINT8` (16).
    UInt8(u8),
    /// `STI_UINT16` (1).
    UInt16(u16),
    /// `STI_UINT32` (2).
    UInt32(u32),
    /// `STI_UINT64` (3).
    UInt64(u64),
    /// `STI_INT32` (10).
    Int32(i32),
    /// `STI_UINT128` (4).
    Hash128(Hash128),
    /// `STI_UINT160` (17).
    Hash160(Hash160),
    /// `STI_UINT192` (21).
    Hash192(Hash192),
    /// `STI_UINT256` (5).
    Hash256(Hash256),
    /// `STI_AMOUNT` (6).
    Amount(STAmount),
    /// `STI_VL` (7).
    Vl(Vec<u8>),
    /// `STI_ACCOUNT` (8): `Some(id)` encodes `0x14 || 20B`, `None` encodes `0x00`.
    Account(Option<AccountId>),
    /// `STI_NUMBER` (9).
    Number(STNumber),
    /// `STI_OBJECT` (14).
    Object(STObject),
    /// `STI_ARRAY` (15).
    Array(STArray),
    /// `STI_PATHSET` (18).
    PathSet(PathSet),
    /// `STI_VECTOR256` (19).
    Vector256(Vec<Hash256>),
    /// `STI_ISSUE` (24).
    Issue(Issue),
    /// `STI_CURRENCY` (26).
    Currency(Currency),
}

impl STValue {
    /// Returns the `STType` tag of this value.
    #[must_use]
    pub const fn st_type(&self) -> STType {
        match self {
            Self::UInt8(_) => STType::UInt8,
            Self::UInt16(_) => STType::UInt16,
            Self::UInt32(_) => STType::UInt32,
            Self::UInt64(_) => STType::UInt64,
            Self::Int32(_) => STType::Int32,
            Self::Hash128(_) => STType::Hash128,
            Self::Hash160(_) => STType::Hash160,
            Self::Hash192(_) => STType::UInt192,
            Self::Hash256(_) => STType::Hash256,
            Self::Amount(_) => STType::Amount,
            Self::Vl(_) => STType::Vl,
            Self::Account(_) => STType::Account,
            Self::Number(_) => STType::Number,
            Self::Object(_) => STType::Object,
            Self::Array(_) => STType::Array,
            Self::PathSet(_) => STType::PathSet,
            Self::Vector256(_) => STType::Vector256,
            Self::Issue(_) => STType::Issue,
            Self::Currency(_) => STType::Currency,
        }
    }
}

/// Ordered array of named `STObject` elements (`STI_ARRAY`), terminated by `0xF1` on the wire.
///
/// Each element carries its wrapper `SField` (`STType::Object`), e.g. `sf::SIGNER`,
/// `sf::MEMO`, `sf::SIGNER_ENTRY`, `sf::CREATED_NODE`, `sf::MODIFIED_NODE`, `sf::DELETED_NODE`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct STArray(pub Vec<(SField, STObject)>);

impl STArray {
    /// Creates an empty `STArray`.
    #[must_use]
    pub const fn new() -> Self {
        Self(Vec::new())
    }

    /// Pushes a named `STObject` element into the array, verifying `field.st_type == STType::Object`.
    pub fn push(&mut self, field: SField, obj: STObject) -> Result<(), CodecError> {
        if field.st_type != STType::Object {
            return Err(CodecError::TypeMismatch {
                field: field.name,
                expected: STType::Object,
            });
        }
        self.0.push((field, obj));
        Ok(())
    }

    /// Returns the number of elements in the array.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Returns `true` if the array has no elements.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Iterates over `(SField, STObject)` elements.
    pub fn iter(&self) -> core::slice::Iter<'_, (SField, STObject)> {
        self.0.iter()
    }

    /// Mutably iterates over `(SField, STObject)` elements.
    pub fn iter_mut(&mut self) -> core::slice::IterMut<'_, (SField, STObject)> {
        self.0.iter_mut()
    }
}

macro_rules! impl_st_copy_accessors {
    ($($set:ident, $get:ident, $variant:ident, $ty:ty;)*) => {
        $(
            #[doc = concat!("Sets a `", stringify!($variant), "` field.")]
            pub fn $set(&mut self, field: SField, v: $ty) -> Result<(), CodecError> {
                self.insert(field, STValue::$variant(v))
            }

            #[doc = concat!("Gets a `", stringify!($variant), "` field value.")]
            #[must_use]
            pub fn $get(&self, field: &SField) -> Option<$ty> {
                match self.get(field) {
                    Some(STValue::$variant(v)) => Some(*v),
                    _ => None,
                }
            }
        )*
    };
}

macro_rules! impl_st_ref_accessors {
    ($($set:ident, $get:ident $(, $get_mut:ident)? => $variant:ident, $ty:ty, $ret:ty;)*) => {
        $(
            #[doc = concat!("Sets a `", stringify!($variant), "` field.")]
            pub fn $set(&mut self, field: SField, v: $ty) -> Result<(), CodecError> {
                self.insert(field, STValue::$variant(v))
            }

            #[doc = concat!("Gets a `", stringify!($variant), "` field reference.")]
            #[must_use]
            pub fn $get(&self, field: &SField) -> Option<&$ret> {
                match self.get(field) {
                    Some(STValue::$variant(v)) => Some(v),
                    _ => None,
                }
            }

            $(
                #[doc = concat!("Gets a mutable reference to a `", stringify!($variant), "` field.")]
                #[must_use]
                pub fn $get_mut(&mut self, field: &SField) -> Option<&mut $ty> {
                    match self.get_mut(field) {
                        Some(STValue::$variant(v)) => Some(v),
                        _ => None,
                    }
                }
            )?
        )*
    };
}

/// Iterator over `(&SField, &STValue)` pairs in canonical `SField::sort_key()` order.
#[derive(Debug, Clone)]
pub struct STObjectIter<'a> {
    inner: std::slice::Iter<'a, (SField, STValue)>,
}

impl<'a> Iterator for STObjectIter<'a> {
    type Item = (&'a SField, &'a STValue);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        self.inner.next().map(|(f, v)| (f, v))
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        self.inner.size_hint()
    }
}

impl ExactSizeIterator for STObjectIter<'_> {
    #[inline]
    fn len(&self) -> usize {
        self.inner.len()
    }
}

impl DoubleEndedIterator for STObjectIter<'_> {
    #[inline]
    fn next_back(&mut self) -> Option<Self::Item> {
        self.inner.next_back().map(|(f, v)| (f, v))
    }
}

/// Canonical XRPL `STObject` storing fields in a contiguous `Vec` sorted by `SField::sort_key()`.
///
/// XRPL transactions and ledger entries typically hold 8–20 fields; a contiguous sorted `Vec`
/// avoids per-node `BTreeMap` heap allocations, keeps binary search inside a single cache line,
/// and enables O(1) append when deserializing canonical wire bytes.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct STObject {
    fields: Vec<(SField, STValue)>,
}

impl STObject {
    /// Creates an empty `STObject`.
    #[must_use]
    pub const fn new() -> Self {
        Self { fields: Vec::new() }
    }

    /// Creates an empty `STObject` with pre-allocated capacity for `cap` fields.
    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            fields: Vec::with_capacity(cap),
        }
    }

    /// Inserts or replaces `field` with `value`, verifying `value.st_type() == field.st_type`.
    #[inline]
    pub fn insert(&mut self, field: SField, value: STValue) -> Result<(), CodecError> {
        if value.st_type() != field.st_type {
            return Err(CodecError::TypeMismatch {
                field: field.name,
                expected: field.st_type,
            });
        }
        let key = field.sort_key();
        if self.fields.last().is_none_or(|(f, _)| f.sort_key() < key) {
            self.fields.push((field, value));
        } else {
            match self
                .fields
                .binary_search_by_key(&key, |(f, _)| f.sort_key())
            {
                Ok(idx) => self.fields[idx].1 = value,
                Err(idx) => self.fields.insert(idx, (field, value)),
            }
        }
        Ok(())
    }

    /// Inserts `field` only if not already present; returns `Err(CodecError::DuplicateField)` otherwise.
    #[inline]
    pub(crate) fn insert_unique(
        &mut self,
        field: SField,
        value: STValue,
    ) -> Result<(), CodecError> {
        if value.st_type() != field.st_type {
            return Err(CodecError::TypeMismatch {
                field: field.name,
                expected: field.st_type,
            });
        }
        let key = field.sort_key();
        if self.fields.last().is_none_or(|(f, _)| f.sort_key() < key) {
            self.fields.push((field, value));
            return Ok(());
        }
        match self
            .fields
            .binary_search_by_key(&key, |(f, _)| f.sort_key())
        {
            Ok(_) => Err(CodecError::DuplicateField(field.name)),
            Err(idx) => {
                self.fields.insert(idx, (field, value));
                Ok(())
            }
        }
    }

    /// Removes `field` and returns its previous value, if present.
    #[inline]
    pub fn remove(&mut self, field: &SField) -> Option<STValue> {
        let key = field.sort_key();
        self.fields
            .binary_search_by_key(&key, |(f, _)| f.sort_key())
            .ok()
            .map(|idx| self.fields.remove(idx).1)
    }

    /// Returns `true` if `field` is present in this `STObject`.
    #[inline]
    #[must_use]
    pub fn contains(&self, field: &SField) -> bool {
        let key = field.sort_key();
        self.fields
            .binary_search_by_key(&key, |(f, _)| f.sort_key())
            .is_ok()
    }

    /// Returns a reference to the `STValue` for `field`, if present.
    #[inline]
    #[must_use]
    pub fn get(&self, field: &SField) -> Option<&STValue> {
        let key = field.sort_key();
        self.fields
            .binary_search_by_key(&key, |(f, _)| f.sort_key())
            .ok()
            .map(|idx| &self.fields[idx].1)
    }

    /// Returns a mutable reference to the `STValue` for `field`, if present.
    #[inline]
    #[must_use]
    pub fn get_mut(&mut self, field: &SField) -> Option<&mut STValue> {
        let key = field.sort_key();
        self.fields
            .binary_search_by_key(&key, |(f, _)| f.sort_key())
            .ok()
            .map(|idx| &mut self.fields[idx].1)
    }

    /// Iterates over `(&SField, &STValue)` pairs in canonical `SField::sort_key()` order.
    #[inline]
    pub fn iter(&self) -> STObjectIter<'_> {
        STObjectIter {
            inner: self.fields.iter(),
        }
    }

    /// Returns the number of fields in this `STObject`.
    #[must_use]
    pub fn len(&self) -> usize {
        self.fields.len()
    }

    /// Returns `true` if this `STObject` has no fields.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
    }

    // ---- Typed setters & getters ----

    impl_st_copy_accessors! {
        set_u8, get_u8, UInt8, u8;
        set_u16, get_u16, UInt16, u16;
        set_u32, get_u32, UInt32, u32;
        set_u64, get_u64, UInt64, u64;
        set_i32, get_i32, Int32, i32;
        set_h128, get_h128, Hash128, Hash128;
        set_h160, get_h160, Hash160, Hash160;
        set_h192, get_h192, Hash192, Hash192;
        set_h256, get_h256, Hash256, Hash256;
        set_amount, get_amount, Amount, STAmount;
        set_number, get_number, Number, STNumber;
        set_issue, get_issue, Issue, Issue;
        set_currency, get_currency, Currency, Currency;
    }

    impl_st_ref_accessors! {
        set_vl, get_vl => Vl, Vec<u8>, [u8];
        set_vector256, get_vector256 => Vector256, Vec<Hash256>, [Hash256];
        set_pathset, get_pathset => PathSet, PathSet, PathSet;
        set_object, get_object, get_object_mut => Object, STObject, STObject;
        set_array, get_array, get_array_mut => Array, STArray, STArray;
    }

    /// Sets a present `Account` field (`Some(id)`).
    pub fn set_account(&mut self, field: SField, v: AccountId) -> Result<(), CodecError> {
        self.insert(field, STValue::Account(Some(v)))
    }

    /// Sets an optional/defaultable `Account` field.
    pub fn set_account_opt(
        &mut self,
        field: SField,
        v: Option<AccountId>,
    ) -> Result<(), CodecError> {
        self.insert(field, STValue::Account(v))
    }

    /// Gets a present `AccountId` field value (returns `None` if absent or default `0x00` account).
    #[must_use]
    pub fn get_account(&self, field: &SField) -> Option<AccountId> {
        match self.get(field) {
            Some(STValue::Account(v)) => *v,
            _ => None,
        }
    }

    // ---- Flag helpers ----

    /// Returns the `sf::FLAGS` value, or `0` if absent.
    #[must_use]
    pub fn flags(&self) -> u32 {
        self.get_u32(&sf::FLAGS).unwrap_or(0)
    }

    /// Returns `true` if all bits in `mask` are set in `sf::FLAGS`.
    #[must_use]
    pub fn is_flag(&self, mask: u32) -> bool {
        (self.flags() & mask) == mask
    }

    /// Sets bits in `sf::FLAGS` (creating the field if absent).
    pub fn set_flag(&mut self, mask: u32) {
        let next = self.flags() | mask;
        let _ = self.set_u32(sf::FLAGS, next);
    }

    /// Clears bits in `sf::FLAGS` if present.
    pub fn clear_flag(&mut self, mask: u32) {
        if let Some(cur) = self.get_u32(&sf::FLAGS) {
            let _ = self.set_u32(sf::FLAGS, cur & !mask);
        }
    }

    // ---- Convenience serialization / JSON methods ----

    /// Serializes this `STObject` including all fields (no trailing `0xE1`).
    pub fn to_bytes(&self) -> Result<Vec<u8>, CodecError> {
        crate::ser::serialize(self)
    }

    /// Serializes only signing fields of this `STObject` (omitting non-signing fields).
    pub fn to_signing_bytes(&self) -> Result<Vec<u8>, CodecError> {
        crate::ser::serialize_for_signing(self)
    }

    /// Deserializes a top-level `STObject` from canonical wire bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, CodecError> {
        crate::ser::deserialize(bytes)
    }

    /// Converts this `STObject` to its canonical `rippled` JSON representation.
    pub fn to_json(&self) -> Result<serde_json::Value, CodecError> {
        crate::json::stobject_to_json(self)
    }

    /// Parses an `STObject` from a canonical `rippled` JSON object.
    pub fn from_json(val: &serde_json::Value) -> Result<Self, CodecError> {
        crate::json::stobject_from_json(val)
    }
}
