#![doc = include_str!("../README.md")]
#![deny(unsafe_op_in_unsafe_fn)]
#![warn(missing_docs)]

pub mod amount;
pub mod error;
pub mod field;
pub mod json;
pub mod path;
pub mod ser;
pub mod sign;
pub mod types;
pub mod value;
pub mod vl;

pub use amount::{
    canonicalize_iou, set_number_mantissa_scale, set_small_number_mantissa, Currency, IouValue,
    Issue, NumberMantissaScale, RoundingMode, STAmount, K_ISSUED_CURRENCY, K_MAX_MP_TOKEN_AMOUNT,
    K_MAX_NATIVE, K_MAX_NATIVE_N, K_MP_TOKEN, K_POSITIVE, K_VALUE_MASK, MAX_IOU_EXP,
    MAX_IOU_MANTISSA, MIN_IOU_EXP, MIN_IOU_MANTISSA,
};
pub use error::CodecError;
pub use field::{
    decode_header, encode_raw_header, sf, SField, ALL_FIELDS, ARRAY_END_MARKER, OBJECT_END_MARKER,
};
pub use json::{amount_from_json, amount_to_json, stobject_from_json, stobject_to_json};
pub use path::{Path, PathSet, PathStep};
pub use ser::{deserialize, deserialize_with_options, serialize, serialize_for_signing};
pub use sign::{
    batch_signing_bytes, multisign_bytes, multisign_digest, multisign_transaction,
    proposal_signing_bytes, proposal_signing_digest, sign_transaction, sign_validation,
    signing_bytes, signing_digest, transaction_id, verify_batch_multisign,
    verify_batch_single_sign, verify_multisigner, verify_transaction_signature,
    verify_validation_signature, BATCH_HASH_PREFIX, VF_FULLY_CANONICAL_SIG, VF_FULL_VALIDATION,
};
#[cfg(feature = "pq")]
pub use sign::{sign_transaction_pq, verify_transaction_signature_pq};
pub use types::{
    ter_code_to_name, ter_name_to_code, Hash128, Hash160, Hash192, LedgerEntryType, STNumber,
    STType, TransactionType,
};
pub use value::{STArray, STObject, STObjectIter, STValue, MAX_DEPTH};
pub use vl::{
    decode_vl_len, decode_vl_len_extended, encode_vl_len, encode_vl_len_extended, read_vl,
    write_vl, MAX_VL_LEN, MAX_VL_LEN_EXTENDED,
};
