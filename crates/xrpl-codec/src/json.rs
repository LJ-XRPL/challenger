//! Canonical `rippled` JSON <-> `STObject` conversion helpers.

use core::str::FromStr;

use serde_json::{Map, Value};
use xrpl_crypto::{AccountId, Hash256};

use crate::amount::{
    parse_decimal_parts, Currency, Issue, STAmount, K_MAX_MP_TOKEN_AMOUNT, K_MP_TOKEN,
};
use crate::error::CodecError;
use crate::field::{sf, SField};
use crate::path::{Path, PathSet, PathStep};
use crate::types::{
    ter_code_to_name, ter_name_to_code, Hash128, Hash160, Hash192, LedgerEntryType, STNumber,
    STType, TransactionType,
};
use crate::value::{STArray, STObject, STValue, MAX_DEPTH};

/// Maps a Delegate `PermissionValue` to the name rippled renders it as. A transaction-level
/// permission is `(TransactionType as u32) + 1` and renders as that transaction type's name; the
/// granular permissions (rippled `Permissions.h`) render as their own names. Anything outside these
/// ranges renders as the raw integer (returns `None`).
fn permission_value_name(v: u32) -> Option<&'static str> {
    match v {
        65537 => Some("TrustlineAuthorize"),
        65538 => Some("TrustlineFreeze"),
        65539 => Some("TrustlineUnfreeze"),
        65540 => Some("AccountDomainSet"),
        65541 => Some("AccountEmailHashSet"),
        65542 => Some("AccountMessageKeySet"),
        65543 => Some("AccountTransferRateSet"),
        65544 => Some("AccountTickSizeSet"),
        65545 => Some("PaymentMint"),
        65546 => Some("PaymentBurn"),
        65547 => Some("MPTokenIssuanceLock"),
        65548 => Some("MPTokenIssuanceUnlock"),
        // transaction-level permission: value - 1 is the transaction type code.
        1..=0x1_0000 => u16::try_from(v - 1)
            .ok()
            .and_then(TransactionType::from_u16)
            .map(TransactionType::name),
        _ => None,
    }
}

/// Inverse of `permission_value_name`: maps a permission name back to its numeric value, so
/// the name that `stvalue_to_json` emits parses back, and a client may supply the name on
/// input as xrpld accepts. Granular names first, then transaction-level names (value = type
/// code + 1). Returns `None` for an unknown name (numeric input is handled by the caller).
fn permission_value_from_name(name: &str) -> Option<u32> {
    let granular = match name {
        "TrustlineAuthorize" => 65537,
        "TrustlineFreeze" => 65538,
        "TrustlineUnfreeze" => 65539,
        "AccountDomainSet" => 65540,
        "AccountEmailHashSet" => 65541,
        "AccountMessageKeySet" => 65542,
        "AccountTransferRateSet" => 65543,
        "AccountTickSizeSet" => 65544,
        "PaymentMint" => 65545,
        "PaymentBurn" => 65546,
        "MPTokenIssuanceLock" => 65547,
        "MPTokenIssuanceUnlock" => 65548,
        _ => 0,
    };
    if granular != 0 {
        return Some(granular);
    }
    // Transaction-level: the name is a transaction type; its value is the type code + 1.
    TransactionType::from_name(name).map(|t| u32::from(t.as_u16()) + 1)
}

/// Converts an `STObject` into its canonical `rippled` `serde_json::Value` object.
pub fn stobject_to_json(obj: &STObject) -> Result<Value, CodecError> {
    stobject_to_json_inner(obj, 0)
}

fn stobject_to_json_inner(obj: &STObject, depth: usize) -> Result<Value, CodecError> {
    if depth > MAX_DEPTH {
        return Err(CodecError::MaxDepthExceeded);
    }
    let mut map = Map::new();
    for (field, val) in obj.iter() {
        map.insert(
            field.name.to_string(),
            stvalue_to_json(field, val, depth + 1)?,
        );
    }
    Ok(Value::Object(map))
}

/// Parses a `serde_json::Value` object into an `STObject`.
pub fn stobject_from_json(val: &Value) -> Result<STObject, CodecError> {
    stobject_from_json_inner(val, 0)
}

fn stobject_from_json_inner(val: &Value, depth: usize) -> Result<STObject, CodecError> {
    if depth > MAX_DEPTH {
        return Err(CodecError::MaxDepthExceeded);
    }
    let map = val
        .as_object()
        .ok_or_else(|| CodecError::InvalidJson("expected JSON object".to_string()))?;
    let mut obj = STObject::new();
    for (name, field_val) in map {
        let field =
            SField::from_name(name).ok_or_else(|| CodecError::UnknownFieldName(name.clone()))?;
        let parsed = stvalue_from_json(field, field_val, depth + 1)?;
        obj.insert_unique(*field, parsed)?;
    }
    Ok(obj)
}

fn stvalue_to_json(field: &SField, val: &STValue, depth: usize) -> Result<Value, CodecError> {
    if depth > MAX_DEPTH {
        return Err(CodecError::MaxDepthExceeded);
    }
    match val {
        STValue::UInt8(v) => {
            if *field == sf::TRANSACTION_RESULT {
                if let Some(tok) = ter_code_to_name(*v) {
                    return Ok(Value::String(tok.to_string()));
                }
            }
            Ok(Value::Number((*v).into()))
        }
        STValue::UInt16(v) => {
            if *field == sf::LEDGER_ENTRY_TYPE {
                if let Some(let_ty) = LedgerEntryType::from_u16(*v) {
                    return Ok(Value::String(let_ty.name().to_string()));
                }
            } else if *field == sf::TRANSACTION_TYPE {
                if let Some(tx_ty) = TransactionType::from_u16(*v) {
                    return Ok(Value::String(tx_ty.name().to_string()));
                }
            }
            Ok(Value::Number((*v).into()))
        }
        STValue::UInt32(v) => {
            if *field == sf::PERMISSION_VALUE {
                if let Some(name) = permission_value_name(*v) {
                    return Ok(Value::String(name.to_string()));
                }
            }
            Ok(Value::Number((*v).into()))
        }
        STValue::UInt64(v) => {
            if field.base10_json {
                Ok(Value::String(v.to_string()))
            } else {
                Ok(Value::String(format!("{v:x}")))
            }
        }
        STValue::Int32(v) => Ok(Value::Number((*v).into())),
        STValue::Hash128(h) => Ok(Value::String(h.to_string())),
        STValue::Hash160(h) => Ok(Value::String(h.to_string())),
        STValue::Hash192(h) => Ok(Value::String(h.to_string())),
        STValue::Hash256(h) => Ok(Value::String(h.to_string())),
        STValue::Amount(amt) => Ok(amount_to_json(amt)),
        STValue::Vl(bytes) => Ok(Value::String(hex::encode_upper(bytes))),
        STValue::Account(opt) => match opt {
            Some(acc) => Ok(Value::String(acc.to_base58())),
            None => Ok(Value::String(String::new())),
        },
        STValue::Number(num) => {
            if num.mantissa == 0 {
                Ok(Value::String("0".to_string()))
            } else if num.exponent == 0 {
                Ok(Value::String(num.mantissa.to_string()))
            } else {
                Ok(Value::String(format!("{}e{}", num.mantissa, num.exponent)))
            }
        }
        STValue::Object(inner) => stobject_to_json_inner(inner, depth),
        STValue::Array(arr) => {
            let mut items = Vec::with_capacity(arr.len());
            for (elem_field, elem_obj) in arr.iter() {
                let mut wrapper = Map::new();
                wrapper.insert(
                    elem_field.name.to_string(),
                    stobject_to_json_inner(elem_obj, depth + 1)?,
                );
                items.push(Value::Object(wrapper));
            }
            Ok(Value::Array(items))
        }
        STValue::PathSet(ps) => {
            let mut paths_json = Vec::with_capacity(ps.0.len());
            for path in &ps.0 {
                let mut steps_json = Vec::with_capacity(path.len());
                for step in path {
                    let mut m = Map::new();
                    m.insert("type".to_string(), Value::Number(step.node_type().into()));
                    if let Some(acc) = step.account {
                        m.insert("account".to_string(), Value::String(acc.to_base58()));
                    }
                    if let Some(curr) = step.currency {
                        m.insert("currency".to_string(), Value::String(curr.to_string()));
                    }
                    if let Some(mpt) = step.mpt_id {
                        m.insert(
                            "mpt_issuance_id".to_string(),
                            Value::String(hex::encode_upper(mpt)),
                        );
                    }
                    if let Some(iss) = step.issuer {
                        m.insert("issuer".to_string(), Value::String(iss.to_base58()));
                    }
                    steps_json.push(Value::Object(m));
                }
                paths_json.push(Value::Array(steps_json));
            }
            Ok(Value::Array(paths_json))
        }
        STValue::Vector256(hashes) => Ok(Value::Array(
            hashes
                .iter()
                .map(|h| Value::String(h.to_string()))
                .collect(),
        )),
        STValue::Issue(issue) => Ok(issue_to_json(issue)),
        STValue::Currency(curr) => Ok(Value::String(curr.to_string())),
    }
}

fn stvalue_from_json(field: &SField, val: &Value, depth: usize) -> Result<STValue, CodecError> {
    if depth > MAX_DEPTH {
        return Err(CodecError::MaxDepthExceeded);
    }
    match field.st_type {
        STType::UInt8 => {
            if *field == sf::TRANSACTION_RESULT {
                if let Some(s) = val.as_str() {
                    let code = ter_name_to_code(s).ok_or_else(|| {
                        CodecError::InvalidJson(format!("unknown TransactionResult '{s}'"))
                    })?;
                    return Ok(STValue::UInt8(code));
                }
            }
            let n = json_to_u64(val)?;
            let v =
                u8::try_from(n).map_err(|_| CodecError::InvalidJson("UInt8 overflow".into()))?;
            Ok(STValue::UInt8(v))
        }
        STType::UInt16 => {
            if *field == sf::LEDGER_ENTRY_TYPE {
                if let Some(s) = val.as_str() {
                    let ty = LedgerEntryType::from_name(s).ok_or_else(|| {
                        CodecError::InvalidJson(format!("unknown LedgerEntryType '{s}'"))
                    })?;
                    return Ok(STValue::UInt16(ty.as_u16()));
                }
            } else if *field == sf::TRANSACTION_TYPE {
                if let Some(s) = val.as_str() {
                    let ty = TransactionType::from_name(s).ok_or_else(|| {
                        CodecError::InvalidJson(format!("unknown TransactionType '{s}'"))
                    })?;
                    return Ok(STValue::UInt16(ty.as_u16()));
                }
            }
            let n = json_to_u64(val)?;
            let v =
                u16::try_from(n).map_err(|_| CodecError::InvalidJson("UInt16 overflow".into()))?;
            Ok(STValue::UInt16(v))
        }
        STType::UInt32 => {
            if *field == sf::PERMISSION_VALUE {
                if let Some(s) = val.as_str() {
                    let v = permission_value_from_name(s).ok_or_else(|| {
                        CodecError::InvalidJson(format!("unknown permission name '{s}'"))
                    })?;
                    return Ok(STValue::UInt32(v));
                }
            }
            let n = json_to_u64(val)?;
            let v =
                u32::try_from(n).map_err(|_| CodecError::InvalidJson("UInt32 overflow".into()))?;
            Ok(STValue::UInt32(v))
        }
        STType::UInt64 => {
            let v = match val {
                Value::String(s) => {
                    if field.base10_json {
                        s.parse::<u64>().map_err(|e| {
                            CodecError::InvalidJson(format!("invalid base-10 UInt64: {e}"))
                        })?
                    } else {
                        let stripped = s
                            .strip_prefix("0x")
                            .or_else(|| s.strip_prefix("0X"))
                            .unwrap_or(s);
                        u64::from_str_radix(stripped, 16).map_err(|e| {
                            CodecError::InvalidJson(format!("invalid hex UInt64: {e}"))
                        })?
                    }
                }
                Value::Number(n) => n
                    .as_u64()
                    .ok_or_else(|| CodecError::InvalidJson("invalid UInt64 number".into()))?,
                _ => {
                    return Err(CodecError::InvalidJson(
                        "expected string or number for UInt64".into(),
                    ))
                }
            };
            Ok(STValue::UInt64(v))
        }
        STType::Int32 => {
            let n = val
                .as_i64()
                .ok_or_else(|| CodecError::InvalidJson("expected integer for Int32".into()))?;
            let v =
                i32::try_from(n).map_err(|_| CodecError::InvalidJson("Int32 overflow".into()))?;
            Ok(STValue::Int32(v))
        }
        STType::Hash128 => {
            let s = json_str(val, field.name)?;
            Ok(STValue::Hash128(Hash128::from_str(s)?))
        }
        STType::Hash160 => {
            let s = json_str(val, field.name)?;
            Ok(STValue::Hash160(Hash160::from_str(s)?))
        }
        STType::UInt192 => {
            let s = json_str(val, field.name)?;
            Ok(STValue::Hash192(Hash192::from_str(s)?))
        }
        STType::Hash256 => {
            let s = json_str(val, field.name)?;
            let h = Hash256::from_str(s)?;
            Ok(STValue::Hash256(h))
        }
        STType::Amount => Ok(STValue::Amount(amount_from_json(val)?)),
        STType::Vl => {
            let s = json_str(val, field.name)?;
            let bytes = hex::decode(s).map_err(|e| {
                CodecError::InvalidJson(format!("invalid hex for {}: {e}", field.name))
            })?;
            Ok(STValue::Vl(bytes))
        }
        STType::Account => {
            let s = json_str(val, field.name)?;
            if s.is_empty() {
                Ok(STValue::Account(None))
            } else {
                let acc = if s.len() == 40 && s.bytes().all(|b| b.is_ascii_hexdigit()) {
                    let mut raw = [0u8; 20];
                    hex::decode_to_slice(s, &mut raw)
                        .map_err(|e| CodecError::InvalidJson(e.to_string()))?;
                    AccountId::from_bytes(raw)
                } else {
                    AccountId::from_base58(s)?
                };
                Ok(STValue::Account(Some(acc)))
            }
        }
        STType::Number => {
            let s = json_str(val, field.name)?;
            let parsed = parse_decimal_parts(s)?;
            if parsed.last_dropped != 0 || parsed.sticky {
                return Err(CodecError::AmountOverflow);
            }
            if parsed.mantissa == 0 {
                return Ok(STValue::Number(STNumber::new(0, 0)));
            }
            let signed_m = if parsed.negative {
                if parsed.mantissa == u128::from(i64::MIN.unsigned_abs()) {
                    i64::MIN
                } else if parsed.mantissa <= i64::MAX as u128 {
                    -(parsed.mantissa as i64)
                } else {
                    return Err(CodecError::AmountOverflow);
                }
            } else if parsed.mantissa <= i64::MAX as u128 {
                parsed.mantissa as i64
            } else {
                return Err(CodecError::AmountOverflow);
            };
            let exp = i32::try_from(parsed.exponent).map_err(|_| CodecError::AmountOverflow)?;
            Ok(STValue::Number(STNumber::new(signed_m, exp)))
        }
        STType::Object => Ok(STValue::Object(stobject_from_json_inner(val, depth)?)),
        STType::Array => {
            let items = val.as_array().ok_or_else(|| {
                CodecError::InvalidJson(format!("{} must be JSON array", field.name))
            })?;
            let mut arr = STArray::new();
            for item in items {
                let obj_map = item.as_object().ok_or_else(|| {
                    CodecError::InvalidJson(format!("{} element must be JSON object", field.name))
                })?;
                if obj_map.len() != 1 {
                    return Err(CodecError::InvalidJson(format!(
                        "{} element must have exactly 1 wrapper key",
                        field.name
                    )));
                }
                let (wrapper_name, inner_val) = obj_map.iter().next().unwrap();
                let wrapper_field = SField::from_name(wrapper_name)
                    .ok_or_else(|| CodecError::UnknownFieldName(wrapper_name.clone()))?;
                let inner_obj = stobject_from_json_inner(inner_val, depth + 1)?;
                arr.push(*wrapper_field, inner_obj)?;
            }
            Ok(STValue::Array(arr))
        }
        STType::PathSet => {
            let outer = val
                .as_array()
                .ok_or_else(|| CodecError::InvalidJson("Paths must be JSON array".into()))?;
            let mut paths = Vec::with_capacity(outer.len());
            for path_val in outer {
                let steps_arr = path_val
                    .as_array()
                    .ok_or_else(|| CodecError::InvalidJson("path must be JSON array".into()))?;
                if steps_arr.is_empty() {
                    return Err(CodecError::InvalidPathSet("empty path in PathSet"));
                }
                let mut path: Path = Vec::with_capacity(steps_arr.len());
                for step_val in steps_arr {
                    let step_obj = step_val.as_object().ok_or_else(|| {
                        CodecError::InvalidJson("path step must be JSON object".into())
                    })?;
                    let account = match step_obj.get("account") {
                        Some(v) => Some(AccountId::from_base58(json_str(v, "account")?)?),
                        None => None,
                    };
                    let currency = match step_obj.get("currency") {
                        Some(v) => Some(Currency::from_str(json_str(v, "currency")?)?),
                        None => None,
                    };
                    let issuer = match step_obj.get("issuer") {
                        Some(v) => Some(AccountId::from_base58(json_str(v, "issuer")?)?),
                        None => None,
                    };
                    let mpt_id = match step_obj.get("mpt_issuance_id") {
                        Some(v) => {
                            let h = Hash192::from_str(json_str(v, "mpt_issuance_id")?)?;
                            Some(h.0)
                        }
                        None => None,
                    };
                    if currency.is_some() && mpt_id.is_some() {
                        return Err(CodecError::InvalidPathSet(
                            "step cannot contain both currency and mpt_issuance_id",
                        ));
                    }
                    if account.is_none()
                        && currency.is_none()
                        && issuer.is_none()
                        && mpt_id.is_none()
                    {
                        return Err(CodecError::InvalidPathSet("empty path step in PathSet"));
                    }
                    path.push(PathStep {
                        account,
                        currency,
                        issuer,
                        mpt_id,
                    });
                }
                paths.push(path);
            }
            Ok(STValue::PathSet(PathSet(paths)))
        }
        STType::Vector256 => {
            let items = val.as_array().ok_or_else(|| {
                CodecError::InvalidJson(format!("{} must be JSON array", field.name))
            })?;
            let mut hashes = Vec::with_capacity(items.len());
            for item in items {
                hashes.push(Hash256::from_str(json_str(item, field.name)?)?);
            }
            Ok(STValue::Vector256(hashes))
        }
        STType::Issue => Ok(STValue::Issue(issue_from_json(val)?)),
        STType::Currency => {
            let s = json_str(val, field.name)?;
            Ok(STValue::Currency(Currency::from_str(s)?))
        }
    }
}

/// Converts an `STAmount` to its canonical `rippled` JSON value (string drops for XRP, object for IOU/MPT).
#[must_use]
pub fn amount_to_json(amt: &STAmount) -> Value {
    match amt {
        STAmount::Xrp { .. } => Value::String(amt.value_text()),
        STAmount::Iou {
            currency, issuer, ..
        } => {
            let mut m = Map::new();
            m.insert("value".to_string(), Value::String(amt.value_text()));
            m.insert("currency".to_string(), Value::String(currency.to_string()));
            m.insert("issuer".to_string(), Value::String(issuer.to_base58()));
            Value::Object(m)
        }
        STAmount::Mpt { mpt_id, .. } => {
            let mut m = Map::new();
            m.insert("value".to_string(), Value::String(amt.value_text()));
            m.insert(
                "mpt_issuance_id".to_string(),
                Value::String(hex::encode_upper(mpt_id)),
            );
            Value::Object(m)
        }
    }
}

/// Parses an `STAmount` from canonical `rippled` JSON.
pub fn amount_from_json(val: &Value) -> Result<STAmount, CodecError> {
    match val {
        Value::String(s) => {
            let (drops, negative) = parse_integral_json_amount(s, K_MP_TOKEN - 1)?;
            STAmount::xrp_from_parts(drops, negative)
        }
        Value::Number(n) => {
            let drops = n
                .as_i64()
                .ok_or(CodecError::InvalidAmount("invalid XRP drops number"))?;
            STAmount::xrp_signed(drops)
        }
        Value::Object(map) => {
            if map.contains_key("mpt_issuance_id")
                && (map.contains_key("currency") || map.contains_key("issuer"))
            {
                return Err(CodecError::InvalidJson(
                    "amount object cannot contain both mpt_issuance_id and currency/issuer".into(),
                ));
            }
            let val_str = map
                .get("value")
                .and_then(Value::as_str)
                .ok_or_else(|| CodecError::InvalidJson("amount object missing 'value'".into()))?;
            if let Some(mpt_val) = map.get("mpt_issuance_id") {
                let mpt_str = json_str(mpt_val, "mpt_issuance_id")?;
                let mpt_id = Hash192::from_str(mpt_str)?.0;
                let (abs, negative) = parse_integral_json_amount(val_str, K_MAX_MP_TOKEN_AMOUNT)?;
                return STAmount::mpt(abs, negative, mpt_id);
            }
            let curr_str = map
                .get("currency")
                .and_then(Value::as_str)
                .ok_or_else(|| CodecError::InvalidJson("IOU object missing 'currency'".into()))?;
            let iss_str = map
                .get("issuer")
                .and_then(Value::as_str)
                .ok_or_else(|| CodecError::InvalidJson("IOU object missing 'issuer'".into()))?;
            let currency = Currency::from_str(curr_str)?;
            let issuer = AccountId::from_base58(iss_str)?;
            if issuer.is_zero() {
                return Err(CodecError::InvalidAmount(
                    "IOU issuer cannot be zero account",
                ));
            }
            STAmount::parse_iou_str(val_str, currency, issuer)
        }
        _ => Err(CodecError::InvalidJson(
            "invalid STAmount JSON value".into(),
        )),
    }
}

fn parse_integral_json_amount(s: &str, max_abs: u64) -> Result<(u64, bool), CodecError> {
    let parsed = parse_decimal_parts(s)?;
    if parsed.raw_exponent < 0 {
        return Err(CodecError::InvalidAmount(
            "XRP and MPT must be specified as integral amount",
        ));
    }
    if parsed.mantissa == 0 {
        return Ok((0, false));
    }
    if parsed.last_dropped != 0 || parsed.sticky || parsed.exponent > 20 {
        return Err(CodecError::AmountOverflow);
    }
    let mut val = parsed.mantissa;
    for _ in 0..parsed.exponent {
        val = val.checked_mul(10).ok_or(CodecError::AmountOverflow)?;
        if val > u128::from(max_abs) {
            return Err(CodecError::AmountOverflow);
        }
    }
    if val > u128::from(max_abs) {
        return Err(CodecError::AmountOverflow);
    }
    Ok((val as u64, parsed.negative))
}

fn issue_to_json(issue: &Issue) -> Value {
    let mut m = Map::new();
    match issue {
        Issue::Xrp => {
            m.insert("currency".to_string(), Value::String("XRP".to_string()));
        }
        Issue::Iou { currency, issuer } => {
            m.insert("currency".to_string(), Value::String(currency.to_string()));
            m.insert("issuer".to_string(), Value::String(issuer.to_base58()));
        }
        Issue::Mpt { mpt_id } => {
            m.insert(
                "mpt_issuance_id".to_string(),
                Value::String(hex::encode_upper(mpt_id)),
            );
        }
    }
    Value::Object(m)
}

fn issue_from_json(val: &Value) -> Result<Issue, CodecError> {
    let map = val
        .as_object()
        .ok_or_else(|| CodecError::InvalidJson("Issue must be JSON object".into()))?;
    if let Some(mpt_val) = map.get("mpt_issuance_id") {
        if map.contains_key("currency") || map.contains_key("issuer") {
            return Err(CodecError::InvalidIssue(
                "MPT issue cannot contain currency or issuer",
            ));
        }
        let mpt_id = Hash192::from_str(json_str(mpt_val, "mpt_issuance_id")?)?.0;
        if mpt_id[4..24] == [0u8; 20] {
            return Err(CodecError::InvalidIssue(
                "MPT issuer cannot be zero account",
            ));
        }
        return Ok(Issue::Mpt { mpt_id });
    }
    let curr_str = map
        .get("currency")
        .and_then(Value::as_str)
        .ok_or_else(|| CodecError::InvalidJson("Issue missing 'currency'".into()))?;
    let currency = Currency::from_str(curr_str)?;
    if currency.is_bad_currency() || currency == Currency::NO_CURRENCY {
        return Err(CodecError::InvalidIssue("invalid currency for Issue"));
    }
    if currency.is_xrp() {
        if map.contains_key("issuer") {
            return Err(CodecError::InvalidIssue("XRP issue cannot have issuer"));
        }
        return Ok(Issue::Xrp);
    }
    let iss_str = map
        .get("issuer")
        .and_then(Value::as_str)
        .ok_or_else(|| CodecError::InvalidJson("IOU Issue missing 'issuer'".into()))?;
    let issuer = AccountId::from_base58(iss_str)?;
    Issue::iou(currency, issuer)
}

fn json_str<'a>(val: &'a Value, field: &str) -> Result<&'a str, CodecError> {
    val.as_str()
        .ok_or_else(|| CodecError::InvalidJson(format!("expected string for '{field}'")))
}

fn json_to_u64(val: &Value) -> Result<u64, CodecError> {
    match val {
        Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| CodecError::InvalidJson("expected unsigned integer".into())),
        Value::String(s) => s
            .parse::<u64>()
            .map_err(|e| CodecError::InvalidJson(format!("invalid integer string: {e}"))),
        _ => Err(CodecError::InvalidJson("expected integer".into())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn stnumber_json_i64_min_roundtrip() {
        let j = json!({ "Number": "-9223372036854775808" });
        let obj = stobject_from_json(&j).unwrap();
        assert_eq!(
            obj.get_number(&sf::NUMBER),
            Some(STNumber::new(i64::MIN, 0))
        );
        assert_eq!(stobject_to_json(&obj).unwrap(), j);
    }

    #[test]
    fn stobject_to_json_enforces_max_depth() {
        let mut obj = STObject::new();
        for _ in 0..=MAX_DEPTH {
            let mut outer = STObject::new();
            outer.insert_unique(sf::MEMO, STValue::Object(obj)).unwrap();
            obj = outer;
        }
        assert_eq!(stobject_to_json(&obj), Err(CodecError::MaxDepthExceeded));
    }

    // rippled renders a Delegate PermissionValue by name (Permissions.h / permissions.macro):
    // the granular permissions 65537..=65548 by their own names, transaction-level permissions
    // (value = transaction type code + 1) by the transaction type name, and anything outside
    // those ranges as the raw integer. Fails on a tree that renders the raw integer for all.
    #[test]
    fn permission_value_renders_by_name() {
        let render = |v: u32| {
            let mut obj = STObject::new();
            obj.set_u32(sf::PERMISSION_VALUE, v).unwrap();
            stobject_to_json(&obj).unwrap()["PermissionValue"].clone()
        };
        // Granular (first and last of the 12 in rippled Permissions.h).
        assert_eq!(render(65537), json!("TrustlineAuthorize"));
        assert_eq!(render(65548), json!("MPTokenIssuanceUnlock"));
        // Transaction-level: value = tx type code + 1 (ttPAYMENT=0, ttACCOUNT_SET=3, ttTRUST_SET=20).
        assert_eq!(render(1), json!("Payment"));
        assert_eq!(render(4), json!("AccountSet"));
        assert_eq!(render(21), json!("TrustSet"));
        // Outside both ranges: rendered as the raw integer (rippled getPermissionName returns none).
        assert_eq!(render(0), json!(0));
        assert_eq!(render(70000), json!(70000));
    }

    // Our own JSON output for sfPermissionValue must parse back to the same value, so a
    // Delegate / DelegateSet that survived JSON and back before still does, and so a client
    // may supply the name on input as xrpld accepts. Covers a granular and a transaction-level
    // value. Fails if the parser does not accept the name we now emit.
    #[test]
    fn permission_value_name_round_trips_through_json() {
        for v in [65537u32, 65548, 1, 4, 21] {
            let mut obj = STObject::new();
            obj.set_u32(sf::PERMISSION_VALUE, v).unwrap();
            let j = stobject_to_json(&obj).unwrap();
            let back = stobject_from_json(&j)
                .unwrap_or_else(|e| panic!("emitted {j:?} did not parse back: {e:?}"));
            assert_eq!(
                back.get_u32(&sf::PERMISSION_VALUE),
                Some(v),
                "round-trip for {v}"
            );
        }
        // A numeric PermissionValue must still parse (backward compatible).
        let j = json!({ "PermissionValue": 65537 });
        assert_eq!(
            stobject_from_json(&j)
                .unwrap()
                .get_u32(&sf::PERMISSION_VALUE),
            Some(65537)
        );
    }
}
