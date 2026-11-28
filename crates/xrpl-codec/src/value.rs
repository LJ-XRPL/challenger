//! Typed XRPL `STValue`, `STObject`, and `STArray` data model.

use alloc_or_std::BTreeMap;

mod alloc_or_std {
    pub use std::collections::BTreeMap;
}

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

/// Canonical XRPL `STObject` storing fields sorted by `SField::sort_key()`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct STObject {
    fields: BTreeMap<SField, STValue>,
}

impl STObject {
    /// Creates an empty `STObject`.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            fields: BTreeMap::new(),
        }
    }

    /// Inserts or replaces `field` with `value`, verifying `value.st_type() == field.st_type`.
    pub fn insert(&mut self, field: SField, value: STValue) -> Result<(), CodecError> {
        if value.st_type() != field.st_type {
            return Err(CodecError::TypeMismatch {
                field: field.name,
                expected: field.st_type,
            });
        }
        self.fields.insert(field, value);
        Ok(())
    }

    /// Inserts `field` only if not already present; returns `Err(CodecError::DuplicateField)` otherwise.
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
        if self.fields.contains_key(&field) {
            return Err(CodecError::DuplicateField(field.name));
        }
        self.fields.insert(field, value);
        Ok(())
    }

    /// Removes `field` and returns its previous value, if present.
    pub fn remove(&mut self, field: &SField) -> Option<STValue> {
        self.fields.remove(field)
    }

    /// Returns `true` if `field` is present in this `STObject`.
    #[must_use]
    pub fn contains(&self, field: &SField) -> bool {
        self.fields.contains_key(field)
    }

    /// Returns a reference to the `STValue` for `field`, if present.
    #[must_use]
    pub fn get(&self, field: &SField) -> Option<&STValue> {
        self.fields.get(field)
    }

    /// Returns a mutable reference to the `STValue` for `field`, if present.
    #[must_use]
    pub fn get_mut(&mut self, field: &SField) -> Option<&mut STValue> {
        self.fields.get_mut(field)
    }

    /// Iterates over `(&SField, &STValue)` pairs in canonical `SField::sort_key()` order.
    pub fn iter(&self) -> std::collections::btree_map::Iter<'_, SField, STValue> {
        self.fields.iter()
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

    // ---- Typed setters ----

    /// Sets a `UInt8` field.
    pub fn set_u8(&mut self, field: SField, v: u8) -> Result<(), CodecError> {
        self.insert(field, STValue::UInt8(v))
    }

    /// Sets a `UInt16` field.
    pub fn set_u16(&mut self, field: SField, v: u16) -> Result<(), CodecError> {
        self.insert(field, STValue::UInt16(v))
    }

    /// Sets a `UInt32` field.
    pub fn set_u32(&mut self, field: SField, v: u32) -> Result<(), CodecError> {
        self.insert(field, STValue::UInt32(v))
    }

    /// Sets a `UInt64` field.
    pub fn set_u64(&mut self, field: SField, v: u64) -> Result<(), CodecError> {
        self.insert(field, STValue::UInt64(v))
    }

    /// Sets an `Int32` field.
    pub fn set_i32(&mut self, field: SField, v: i32) -> Result<(), CodecError> {
        self.insert(field, STValue::Int32(v))
    }

    /// Sets a `Hash128` field.
    pub fn set_h128(&mut self, field: SField, v: Hash128) -> Result<(), CodecError> {
        self.insert(field, STValue::Hash128(v))
    }

    /// Sets a `Hash160` field.
    pub fn set_h160(&mut self, field: SField, v: Hash160) -> Result<(), CodecError> {
        self.insert(field, STValue::Hash160(v))
    }

    /// Sets a `Hash192` field.
    pub fn set_h192(&mut self, field: SField, v: Hash192) -> Result<(), CodecError> {
        self.insert(field, STValue::Hash192(v))
    }

    /// Sets a `Hash256` field.
    pub fn set_h256(&mut self, field: SField, v: Hash256) -> Result<(), CodecError> {
        self.insert(field, STValue::Hash256(v))
    }

    /// Sets an `Amount` field.
    pub fn set_amount(&mut self, field: SField, v: STAmount) -> Result<(), CodecError> {
        self.insert(field, STValue::Amount(v))
    }

    /// Sets a `Vl` blob field.
    pub fn set_vl(&mut self, field: SField, v: Vec<u8>) -> Result<(), CodecError> {
        self.insert(field, STValue::Vl(v))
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

    /// Sets a `Number` field.
    pub fn set_number(&mut self, field: SField, v: STNumber) -> Result<(), CodecError> {
        self.insert(field, STValue::Number(v))
    }

    /// Sets a nested `Object` field.
    pub fn set_object(&mut self, field: SField, v: STObject) -> Result<(), CodecError> {
        self.insert(field, STValue::Object(v))
    }

    /// Sets an `Array` field.
    pub fn set_array(&mut self, field: SField, v: STArray) -> Result<(), CodecError> {
        self.insert(field, STValue::Array(v))
    }

    /// Sets a `PathSet` field.
    pub fn set_pathset(&mut self, field: SField, v: PathSet) -> Result<(), CodecError> {
        self.insert(field, STValue::PathSet(v))
    }

    /// Sets a `Vector256` field.
    pub fn set_vector256(&mut self, field: SField, v: Vec<Hash256>) -> Result<(), CodecError> {
        self.insert(field, STValue::Vector256(v))
    }

    /// Sets an `Issue` field.
    pub fn set_issue(&mut self, field: SField, v: Issue) -> Result<(), CodecError> {
        self.insert(field, STValue::Issue(v))
    }

    /// Sets a `Currency` field.
    pub fn set_currency(&mut self, field: SField, v: Currency) -> Result<(), CodecError> {
        self.insert(field, STValue::Currency(v))
    }

    // ---- Typed getters ----

    /// Gets a `UInt8` field value.
    #[must_use]
    pub fn get_u8(&self, field: &SField) -> Option<u8> {
        match self.get(field) {
            Some(STValue::UInt8(v)) => Some(*v),
            _ => None,
        }
    }

    /// Gets a `UInt16` field value.
    #[must_use]
    pub fn get_u16(&self, field: &SField) -> Option<u16> {
        match self.get(field) {
            Some(STValue::UInt16(v)) => Some(*v),
            _ => None,
        }
    }

    /// Gets a `UInt32` field value.
    #[must_use]
    pub fn get_u32(&self, field: &SField) -> Option<u32> {
        match self.get(field) {
            Some(STValue::UInt32(v)) => Some(*v),
            _ => None,
        }
    }

    /// Gets a `UInt64` field value.
    #[must_use]
    pub fn get_u64(&self, field: &SField) -> Option<u64> {
        match self.get(field) {
            Some(STValue::UInt64(v)) => Some(*v),
            _ => None,
        }
    }

    /// Gets an `Int32` field value.
    #[must_use]
    pub fn get_i32(&self, field: &SField) -> Option<i32> {
        match self.get(field) {
            Some(STValue::Int32(v)) => Some(*v),
            _ => None,
        }
    }

    /// Gets a `Hash128` field value.
    #[must_use]
    pub fn get_h128(&self, field: &SField) -> Option<Hash128> {
        match self.get(field) {
            Some(STValue::Hash128(v)) => Some(*v),
            _ => None,
        }
    }

    /// Gets a `Hash160` field value.
    #[must_use]
    pub fn get_h160(&self, field: &SField) -> Option<Hash160> {
        match self.get(field) {
            Some(STValue::Hash160(v)) => Some(*v),
            _ => None,
        }
    }

    /// Gets a `Hash192` field value.
    #[must_use]
    pub fn get_h192(&self, field: &SField) -> Option<Hash192> {
        match self.get(field) {
            Some(STValue::Hash192(v)) => Some(*v),
            _ => None,
        }
    }

    /// Gets a `Hash256` field value.
    #[must_use]
    pub fn get_h256(&self, field: &SField) -> Option<Hash256> {
        match self.get(field) {
            Some(STValue::Hash256(v)) => Some(*v),
            _ => None,
        }
    }

    /// Gets an `Amount` field value.
    #[must_use]
    pub fn get_amount(&self, field: &SField) -> Option<STAmount> {
        match self.get(field) {
            Some(STValue::Amount(v)) => Some(*v),
            _ => None,
        }
    }

    /// Gets a `Vl` byte slice.
    #[must_use]
    pub fn get_vl(&self, field: &SField) -> Option<&[u8]> {
        match self.get(field) {
            Some(STValue::Vl(v)) => Some(v.as_slice()),
            _ => None,
        }
    }

    /// Gets a present `AccountId` field value (returns `None` if absent or default `0x00` account).
    #[must_use]
    pub fn get_account(&self, field: &SField) -> Option<AccountId> {
        match self.get(field) {
            Some(STValue::Account(v)) => *v,
            _ => None,
        }
    }

    /// Gets a `Number` field value.
    #[must_use]
    pub fn get_number(&self, field: &SField) -> Option<STNumber> {
        match self.get(field) {
            Some(STValue::Number(v)) => Some(*v),
            _ => None,
        }
    }

    /// Gets a nested `STObject` reference.
    #[must_use]
    pub fn get_object(&self, field: &SField) -> Option<&STObject> {
        match self.get(field) {
            Some(STValue::Object(v)) => Some(v),
            _ => None,
        }
    }

    /// Gets a mutable reference to a nested `STObject`.
    #[must_use]
    pub fn get_object_mut(&mut self, field: &SField) -> Option<&mut STObject> {
        match self.get_mut(field) {
            Some(STValue::Object(v)) => Some(v),
            _ => None,
        }
    }

    /// Gets an `STArray` reference.
    #[must_use]
    pub fn get_array(&self, field: &SField) -> Option<&STArray> {
        match self.get(field) {
            Some(STValue::Array(v)) => Some(v),
            _ => None,
        }
    }

    /// Gets a mutable reference to an `STArray`.
    #[must_use]
    pub fn get_array_mut(&mut self, field: &SField) -> Option<&mut STArray> {
        match self.get_mut(field) {
            Some(STValue::Array(v)) => Some(v),
            _ => None,
        }
    }

    /// Gets a `PathSet` reference.
    #[must_use]
    pub fn get_pathset(&self, field: &SField) -> Option<&PathSet> {
        match self.get(field) {
            Some(STValue::PathSet(v)) => Some(v),
            _ => None,
        }
    }

    /// Gets a `Vector256` slice.
    #[must_use]
    pub fn get_vector256(&self, field: &SField) -> Option<&[Hash256]> {
        match self.get(field) {
            Some(STValue::Vector256(v)) => Some(v.as_slice()),
            _ => None,
        }
    }

    /// Gets an `Issue` field value.
    #[must_use]
    pub fn get_issue(&self, field: &SField) -> Option<Issue> {
        match self.get(field) {
            Some(STValue::Issue(v)) => Some(*v),
            _ => None,
        }
    }

    /// Gets a `Currency` field value.
    #[must_use]
    pub fn get_currency(&self, field: &SField) -> Option<Currency> {
        match self.get(field) {
            Some(STValue::Currency(v)) => Some(*v),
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
