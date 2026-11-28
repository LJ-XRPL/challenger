# xrpl-codec

`xrpl-codec` is the binary and JSON codec for XRPL objects: field IDs, variable-length prefixes, `STAmount`, paths, and the bytes that get signed. It is compatible with `rippled` field order and amount canonicalization. It does not apply transactions or check ledger state.

It sits on layer 1. Its only in-workspace dependency is `xrpl-crypto`. `xrpl-shamap`, `xrpl-overlay`, `xrpl-consensus`, `xrpl-tx-engine`, and `xrpl-validator` depend on it. `xrpl-nodestore` does not name it directly; it reaches serialized nodes through SHAMap.

## Modules

| File | Responsibility |
| --- | --- |
| `src/field.rs` | 343-entry `SField` registry, 1/2/3-byte field headers, `sf::` constants |
| `src/ser.rs` | `serialize`, `serialize_for_signing`, `deserialize` |
| `src/value.rs` | `STObject`, `STArray`, `STValue`; depth cap |
| `src/vl.rs` | VL length prefixes, `0..=918_744` |
| `src/amount.rs` | `Currency`, `Issue`, `STAmount`, IOU canonicalization |
| `src/path.rs` | `PathStep`, `Path`, `PathSet` |
| `src/types.rs` | `STType`, `LedgerEntryType`, `TransactionType`, `STNumber`, TER name tables |
| `src/sign.rs` | Transaction ID, single-sign, multi-sign, proposal, validation, batch |
| `src/json.rs` | `STObject` and `STAmount` JSON conversion |
| `src/error.rs` | `CodecError` |
| `src/lib.rs` | Re-exports |

## Public API

Objects keep fields in canonical sort order (`(type_code << 16) | field_code`). `serialize` emits every serialized field and does not append a top-level end marker. `deserialize` rejects duplicates, depth above 10, stray `0xE1` / `0xF1`, and trailing bytes. `deserialize_with_options(bytes, false)` still rejects those errors; it only relaxes field-order checks.

```rust,ignore
use xrpl_codec::{
    deserialize, serialize, sf, sign_transaction, transaction_id, STAmount, STObject,
    TransactionType,
};
use xrpl_crypto::{KeyType, Seed};

let seed = Seed::from_passphrase("masterpassphrase");
let (apk, ask) = seed.derive_account_keypair(KeyType::Secp256k1)?;

let mut tx = STObject::new();
tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())?;
tx.set_account(sf::ACCOUNT, apk.account_id())?;
tx.set_u32(sf::SEQUENCE, 1)?;
tx.set_amount(sf::FEE, STAmount::xrp(10)?)?;

sign_transaction(&mut tx, apk.as_public_key(), ask.as_secret_key())?;
let bytes = serialize(&tx)?;
let parsed = deserialize(&bytes)?;
let id = transaction_id(&parsed)?;
assert_eq!(id, transaction_id(&tx)?);
```

`sign_transaction` writes `sfSigningPubKey`, signs `STX\0 || serialize_for_signing(tx)` via `xrpl-crypto`, and writes `sfTxnSignature`. `serialize_for_signing` omits the seven non-signing fields. `transaction_id` hashes `TXN\0 || serialize(tx)` (all serialized fields, including the signature).

`STObject::to_bytes` / `from_bytes` are the same serialize and deserialize pair (`src/value.rs`). JSON helpers are `stobject_to_json`, `stobject_from_json`, `amount_to_json`, and `amount_from_json`.

Other signing entry points in `src/sign.rs`: `multisign_bytes` / `multisign_transaction` (`SMT\0` plus the 20-byte signing account), `proposal_signing_bytes` (76 bytes: `PRP\0` layout of sequence, close time, previous ledger, position), `sign_validation` / `verify_validation_signature`, and `batch_signing_bytes` (`BCH\0`).

## XRPL rules encoded here

**Field headers** (`encode_raw_header` in `src/field.rs`). Type and field codes are each `1..=255`. Both below 16: one byte `(type << 4) | field`. Type `>= 16` and field `< 16`: two bytes `[field, type]`. Type `< 16` and field `>= 16`: two bytes `[type << 4, field]`. Both `>= 16`: three bytes `[0x00, type, field]`. Decoding rejects a code below 16 stored in the uncommon slot. Nested objects end with `OBJECT_END_MARKER` (`0xE1`). Arrays end with `ARRAY_END_MARKER` (`0xF1`).

**Non-signing fields** (omitted by `serialize_for_signing`): `TxnSignature`, `Signature`, `MasterSignature`, `CounterpartySignature`, `SponsorSignature`, `Signers`, `BatchSigners`. **Base-10 JSON UInt64 fields**: `MaximumAmount`, `OutstandingAmount`, `MPTAmount`, `LockedAmount`, `ConfidentialOutstandingAmount`. The registry length is 343 (`ALL_FIELDS`).

**VL lengths** (`src/vl.rs`). `0..=192` is one byte. `193..=12_480` is two bytes. `12_481..=918_744` is three bytes. `0xFF` is not a valid prefix. `MAX_VL_LEN` is 918_744.

**Amounts** (`src/amount.rs`). Wire sizes are 8 bytes (XRP), 48 bytes (IOU), or 33 bytes (MPT).

- XRP: bit 63 clear. Positive or zero sets bit 62 (`K_POSITIVE`). The value is masked with `K_VALUE_MASK`. Negative zero (`0x0000_0000_0000_0000`) is rejected. Wire drops must be strictly below `K_MP_TOKEN` (61-bit range). `K_MAX_NATIVE_N` (`10^17`) is the circulation bound used by constructors; `K_MAX_NATIVE` (`9 * 10^18`) is the legacy internal bound.
- IOU: bit 63 set (`K_ISSUED_CURRENCY`). Zero is `0x8000_0000_0000_0000` plus 20-byte currency and 20-byte issuer. Non-zero uses a 10-bit biased exponent (`exponent + 97`, range `-96..=80`) and a 54-bit mantissa in `[10^15, 10^16 - 1]`. `canonicalize_iou` scales into that range in one rounding step (`RoundingMode::ToNearest` by default) and returns `AmountOverflow` if the exponent would exceed 80. Currency `XRP` (`Currency::XRP`) and the zero issuer are rejected on the wire. ISO `"XRP"` is `Currency::BAD_CURRENCY` and `from_iso` rejects it.
- MPT: header byte `0x60` (positive or zero) or `0x20` (negative), then 8-byte magnitude and 24-byte MPT ID. Magnitude must be `<= i64::MAX` (`K_MAX_MP_TOKEN_AMOUNT`). Negative zero is rejected.

`STAmount::xrp`, `xrp_signed`, `iou`, `iou_from_u64`, `mpt`, and the `zero_*` constructors are the safe builders. `Issue` is XRP, IOU `(currency, issuer)`, or MPT.

**Path steps** (`src/path.rs`) use the type bits `TYPE_ACCOUNT` (`0x01`), `TYPE_CURRENCY` (`0x10`), `TYPE_ISSUER` (`0x20`), `TYPE_MPT` (`0x40`), plus `TYPE_BOUNDARY` (`0xFF`).

**Depth.** `MAX_DEPTH` is 10 (`src/value.rs`). An 11th nesting level is `CodecError::MaxDepthExceeded`.

## Tests

`tests/rippled_vectors.rs` is a differential suite against `rippled` vectors. It covers single-sign and Ed25519 `AccountSet` signing (`vector_1_*`), an `STValidation` payload (`vector_2_*`), account sentinels, amount rate and underflow, `STIssue` XRP/IOU/MPT, malformed payloads, all 19 `STType`s, nesting depth 10 versus 11, JSON round-trips, extreme exponents, the 61-bit XRP wire bound, directed rounding, and MPT header rejection. `src/field.rs` unit-tests the 343-field registry, the seven non-signing names, and header bytes such as `sfTransactionType` to `0x12`.

## Limits

- Unknown field IDs and unknown JSON names are errors. This crate does not skip unrecognized fields.
- `deserialize` is strict. Non-canonical field order needs `deserialize_with_options(bytes, false)` and is still rejected if anything else is wrong.
- Batch signing uses `BATCH_HASH_PREFIX` (`BCH\0`) in this crate. It is not a `HashPrefix` variant in `xrpl-crypto`.
- TER *codes* as names are tables in `src/types.rs` (`ter_code_to_name`, `ter_name_to_code`). The engine's `TER` behaviour lives in `xrpl-tx-engine`.
- No ledger view, fee scaling, or signature-against-account-root check. `verify_transaction_signature` checks the cryptographic signature on the signing bytes, not that the key is authorized for the account.
