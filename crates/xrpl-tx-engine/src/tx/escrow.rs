//! `EscrowCreate` (`1`), `EscrowFinish` (`2`), `EscrowCancel` (`4`), and
//! `PREIMAGE-SHA-256` ASN.1 DER cryptocondition validation.
//!
//! Matches `rippled`'s `EscrowCreate.cpp`, `EscrowFinish.cpp`, `EscrowCancel.cpp`,
//! `Condition.cpp`, `Fulfillment.cpp`, `PreimageSha256.h`, and `utils.h`.

use xrpl_codec::{
    sf, Currency, Issue, LedgerEntryType, STAmount, STObject, K_MAX_MP_TOKEN_AMOUNT, K_MAX_NATIVE_N,
};
use xrpl_crypto::AccountId;

use crate::amendments::feature_ids;
use crate::directory::{owner_dir_add, owner_dir_remove};
use crate::error::TxEngineError;
use crate::flags::{LSF_ALLOW_TRUST_LINE_LOCKING, LSF_DEFAULT_RIPPLE, LSF_MPT_CAN_ESCROW};
use crate::helpers::{
    check_destination_and_tag, direct_send_no_fee, divide_rate, is_deep_frozen, is_frozen,
    is_mpt_frozen, is_pseudo_account, mpt_transfer_rate, mul_ratio, read_account, ripple_credit,
    transfer_rate, trust_create_sponsored, TrustCreateParams, QUALITY_ONE,
};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{
    default_base_fee, ApplyContext, PreclaimContext, PreflightContext, Transactor,
};
use crate::tx::lending_assets::{
    self, can_transfer, mptoken_holder_create_sponsored, require_auth, AuthType,
};
use crate::tx::sponsor::{
    adjust_owner_count_sponsored, check_new_object_reserve_with_delta, effective_tx_reserve_sponsor,
};
use crate::view::{ApplyView, ReadView};

/// Maximum serialized DER length for an XRPL cryptocondition (`Condition.h::kMaxSerializedCondition`).
pub const K_MAX_SERIALIZED_CONDITION: usize = 128;

/// Maximum serialized DER length for an XRPL cryptocondition fulfillment (`Fulfillment.h::kMaxSerializedFulfillment`).
pub const K_MAX_SERIALIZED_FULFILLMENT: usize = 256;

/// Maximum preimage byte length for `PREIMAGE-SHA-256` (`PreimageSha256.h::kMaxPreimageLength`).
pub const K_MAX_PREIMAGE_LENGTH: usize = 128;

/// SHA-256 fingerprint size in bytes.
pub const K_FINGERPRINT_SIZE: usize = 32;

// ============================================================================
// Pure-Rust FIPS 180-4 SHA-256
// ============================================================================

const SHA256_H0: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const SHA256_K: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Computes the standard FIPS 180-4 32-byte SHA-256 digest of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut state = SHA256_H0;

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity((data.len() + 9).div_ceil(64) * 64);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 64) != 56 {
        padded.push(0x00);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    for block in padded.as_chunks::<64>().0 {
        let mut w = [0u32; 64];
        for (i, chunk) in block.as_chunks::<4>().0.iter().enumerate() {
            w[i] = u32::from_be_bytes(*chunk);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = state;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        state[0] = state[0].wrapping_add(a);
        state[1] = state[1].wrapping_add(b);
        state[2] = state[2].wrapping_add(c);
        state[3] = state[3].wrapping_add(d);
        state[4] = state[4].wrapping_add(e);
        state[5] = state[5].wrapping_add(f);
        state[6] = state[6].wrapping_add(g);
        state[7] = state[7].wrapping_add(h);
    }

    let mut out = [0u8; 32];
    for (i, word) in state.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

// ============================================================================
// PREIMAGE-SHA-256 ASN.1 DER Cryptoconditions
// ============================================================================

/// Error returned when parsing a DER-encoded cryptocondition or fulfillment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DerError {
    /// Input buffer is empty.
    BufferEmpty,
    /// Preamble is shorter than required.
    ShortPreamble,
    /// Multi-byte DER tag (`tag == 0x1F`) is unsupported.
    LongTag,
    /// Encoded length exceeds supported bounds.
    LargeSize,
    /// Malformed DER length, integer, or outer tag encoding.
    MalformedEncoding,
    /// Unexpected ASN.1 class/constructed encoding.
    IncorrectEncoding,
    /// Unexpected context-specific field tag.
    UnexpectedTag,
    /// Fingerprint length is not 32 bytes.
    FingerprintSize,
    /// Buffer ended before declared DER length.
    BufferUnderfull,
    /// Buffer has excess bytes beyond declared fulfillment length.
    BufferOverfull,
    /// Unexpected trailing bytes after object body.
    TrailingGarbage,
    /// Cryptocondition type `1..=4` is unsupported on XRPL.
    UnsupportedType,
    /// Unknown cryptocondition type tag.
    UnknownType,
    /// Preimage or cost exceeds `K_MAX_PREIMAGE_LENGTH` (128).
    PreimageTooLong,
}

/// Parsed `PREIMAGE-SHA-256` Condition (`type 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PreimageCondition {
    /// Expected `SHA-256(preimage)` fingerprint.
    pub fingerprint: [u8; K_FINGERPRINT_SIZE],
    /// Declared preimage byte length (`0..=128`).
    pub cost: u32,
}

/// Parsed `PREIMAGE-SHA-256` Fulfillment (`type 0`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreimageFulfillment {
    /// Raw preimage bytes (`0..=128` bytes).
    pub preimage: Vec<u8>,
}

#[derive(Debug, Clone, Copy)]
struct Preamble {
    type_bits: u8,
    tag: u8,
    length: usize,
}

impl Preamble {
    const fn is_constructed(self) -> bool {
        (self.type_bits & 0x20) != 0
    }

    const fn is_primitive(self) -> bool {
        !self.is_constructed()
    }

    const fn is_context_specific(self) -> bool {
        (self.type_bits & 0xC0) == 0x80
    }
}

fn parse_preamble(input: &mut &[u8]) -> Result<Preamble, DerError> {
    if input.len() < 2 {
        return Err(DerError::ShortPreamble);
    }

    let b0 = input[0];
    let type_bits = b0 & 0xE0;
    let tag = b0 & 0x1F;
    let len0 = input[1];
    *input = &input[2..];

    if tag == 0x1F {
        return Err(DerError::LongTag);
    }

    let length = if (len0 & 0x80) == 0 {
        len0 as usize
    } else {
        let cnt = (len0 & 0x7F) as usize;
        if cnt == 0 {
            return Err(DerError::MalformedEncoding);
        }
        if cnt > core::mem::size_of::<usize>() {
            return Err(DerError::LargeSize);
        }
        if cnt > input.len() {
            return Err(DerError::ShortPreamble);
        }

        let mut len = 0usize;
        for &byte in &input[..cnt] {
            len = (len << 8) | (byte as usize);
        }
        *input = &input[cnt..];

        if len == 0 {
            return Err(DerError::MalformedEncoding);
        }
        len
    };

    Ok(Preamble {
        type_bits,
        tag,
        length,
    })
}

fn parse_unsigned_u32(input: &mut &[u8], count: usize) -> Result<u32, DerError> {
    if input.is_empty() || count == 0 {
        return Err(DerError::MalformedEncoding);
    }
    if count > input.len() {
        return Err(DerError::BufferUnderfull);
    }
    if count > 5 {
        return Err(DerError::LargeSize);
    }
    if (input[0] & 0x80) != 0 {
        return Err(DerError::MalformedEncoding);
    }
    if count == 5 && input[0] != 0 {
        return Err(DerError::MalformedEncoding);
    }

    let mut val = 0u32;
    for &b in &input[..count] {
        val = (val << 8) | u32::from(b);
    }
    *input = &input[count..];
    Ok(val)
}

/// Parses and validates a DER-encoded `PREIMAGE-SHA-256` cryptocondition (`Condition.cpp`).
pub fn parse_condition(bytes: &[u8]) -> Result<PreimageCondition, DerError> {
    if bytes.is_empty() {
        return Err(DerError::BufferEmpty);
    }

    let mut s = bytes;
    let outer = parse_preamble(&mut s)?;
    if !outer.is_constructed() || !outer.is_context_specific() {
        return Err(DerError::MalformedEncoding);
    }
    if outer.length > s.len() {
        return Err(DerError::BufferUnderfull);
    }
    if s.len() > K_MAX_SERIALIZED_CONDITION {
        return Err(DerError::LargeSize);
    }

    match outer.tag {
        0 => {}
        1..=4 => return Err(DerError::UnsupportedType),
        _ => return Err(DerError::UnknownType),
    }

    let (mut inner, rest) = s.split_at(outer.length);
    if !rest.is_empty() {
        return Err(DerError::TrailingGarbage);
    }

    let fp_preamble = parse_preamble(&mut inner)?;
    if !fp_preamble.is_primitive() || !fp_preamble.is_context_specific() {
        return Err(DerError::IncorrectEncoding);
    }
    if fp_preamble.tag != 0 {
        return Err(DerError::UnexpectedTag);
    }
    if fp_preamble.length != K_FINGERPRINT_SIZE {
        return Err(DerError::FingerprintSize);
    }
    if inner.len() < K_FINGERPRINT_SIZE {
        return Err(DerError::BufferUnderfull);
    }
    let mut fingerprint = [0u8; K_FINGERPRINT_SIZE];
    fingerprint.copy_from_slice(&inner[..K_FINGERPRINT_SIZE]);
    inner = &inner[K_FINGERPRINT_SIZE..];

    let cost_preamble = parse_preamble(&mut inner)?;
    if !cost_preamble.is_primitive() || !cost_preamble.is_context_specific() {
        return Err(DerError::MalformedEncoding);
    }
    if cost_preamble.tag != 1 {
        return Err(DerError::UnexpectedTag);
    }
    let cost = parse_unsigned_u32(&mut inner, cost_preamble.length)?;
    if !inner.is_empty() {
        return Err(DerError::TrailingGarbage);
    }
    if (cost as usize) > K_MAX_PREIMAGE_LENGTH {
        return Err(DerError::PreimageTooLong);
    }

    Ok(PreimageCondition { fingerprint, cost })
}

/// Parses and validates a DER-encoded `PREIMAGE-SHA-256` fulfillment (`Fulfillment.cpp`).
pub fn parse_fulfillment(bytes: &[u8]) -> Result<PreimageFulfillment, DerError> {
    if bytes.is_empty() {
        return Err(DerError::BufferEmpty);
    }

    let mut s = bytes;
    let outer = parse_preamble(&mut s)?;
    if !outer.is_constructed() || !outer.is_context_specific() {
        return Err(DerError::MalformedEncoding);
    }
    if outer.length > s.len() {
        return Err(DerError::BufferUnderfull);
    }
    if outer.length < s.len() {
        return Err(DerError::BufferOverfull);
    }
    if outer.length > K_MAX_SERIALIZED_FULFILLMENT {
        return Err(DerError::LargeSize);
    }

    match outer.tag {
        0 => {}
        1..=4 => return Err(DerError::UnsupportedType),
        _ => return Err(DerError::UnknownType),
    }

    let mut inner = &s[..outer.length];
    let p = parse_preamble(&mut inner)?;
    if !p.is_primitive() || !p.is_context_specific() {
        return Err(DerError::IncorrectEncoding);
    }
    if p.tag != 0 {
        return Err(DerError::UnexpectedTag);
    }
    if inner.len() != p.length {
        return Err(DerError::TrailingGarbage);
    }
    if inner.len() > K_MAX_PREIMAGE_LENGTH {
        return Err(DerError::PreimageTooLong);
    }

    Ok(PreimageFulfillment {
        preimage: inner.to_vec(),
    })
}

/// Returns `true` iff `fulfillment` and `condition` both deserialize as valid
/// `PREIMAGE-SHA-256` DER values and `SHA-256(preimage) == fingerprint` with matching `cost`.
#[must_use]
pub fn check_condition(fulfillment: &[u8], condition: &[u8]) -> bool {
    let Ok(cond) = parse_condition(condition) else {
        return false;
    };
    let Ok(fulf) = parse_fulfillment(fulfillment) else {
        return false;
    };
    (fulf.preimage.len() as u32) == cond.cost && sha256(&fulf.preimage) == cond.fingerprint
}

// ============================================================================
// Helpers
// ============================================================================

/// Strictly greater time boundary (`rippled::after(now, mark)` in `View.cpp:668-671`).
#[inline]
const fn is_after(now: u32, mark: u32) -> bool {
    now > mark
}

/// Owner count an escrow costs. One increment per started 500 bytes of bytecode,
/// and one if it carries none. Empty bytecode is refused at create.
fn escrow_owner_count(bytecode: Option<&[u8]>) -> i32 {
    let Some(code) = bytecode.filter(|c| !c.is_empty()) else {
        return 1;
    };
    code.len().div_ceil(500).max(1) as i32
}

/// Precision check matching `rippled::canAdd` for IOU amounts (`STAmount.cpp:483-508`).
fn can_add_iou(a: &STAmount, b: &STAmount) -> bool {
    if a.is_zero() || b.is_zero() {
        return true;
    }
    let no_issue = Issue::Iou {
        currency: Currency::NO_CURRENCY,
        issuer: AccountId::NO_ACCOUNT,
    };
    let check = || -> Result<bool, xrpl_codec::CodecError> {
        let one =
            STAmount::iou_from_u64(1, 0, false, Currency::NO_CURRENCY, AccountId::NO_ACCOUNT)?;
        let max_loss =
            STAmount::iou_from_u64(1, -4, false, Currency::NO_CURRENCY, AccountId::NO_ACCOUNT)?;
        let lhs = a.sub(b)?.add(b)?.div(a, Some(no_issue))?.sub(&one)?;
        let rhs = b.sub(a)?.add(a)?.div(b, Some(no_issue))?.sub(&one)?;
        let lhs_abs = if lhs.is_negative() { lhs.neg() } else { lhs };
        let rhs_abs = if rhs.is_negative() { rhs.neg() } else { rhs };
        Ok(rhs_abs.add(&lhs_abs)? <= max_loss)
    };
    check().unwrap_or(false)
}

/// TokenEscrow lock preclaim checks (`EscrowHelpers.h::escrowLockPreclaimHelper`).
fn escrow_lock_preclaim(
    view: &dyn ReadView,
    account: &AccountId,
    dest: &AccountId,
    amount: &STAmount,
) -> Result<TER, TxEngineError> {
    match *amount {
        STAmount::Xrp { .. } => Ok(TER::TesSuccess),
        STAmount::Iou {
            currency, issuer, ..
        } => {
            if issuer == *account {
                return Ok(TER::TecNoPermission);
            }
            let Some(issuer_sle) = read_account(view, &issuer)? else {
                return Ok(TER::TecNoIssuer);
            };
            if !issuer_sle.is_flag(LSF_ALLOW_TRUST_LINE_LOCKING) {
                return Ok(TER::TecNoPermission);
            }
            let Some(line) = view.read(&Keylet::ripple_state(account, &issuer, &currency))? else {
                return Ok(TER::TecNoLine);
            };
            let balance = line
                .get_amount(&sf::BALANCE)
                .unwrap_or(STAmount::zero_iou(currency, AccountId::NO_ACCOUNT)?);
            if (!balance.is_zero() && !balance.is_negative() && issuer < *account)
                || (balance.is_negative() && issuer > *account)
            {
                return Ok(TER::TecNoPermission);
            }
            let issue = amount.issue();
            for party in [account, dest] {
                let ter = require_auth(view, &issue, party, AuthType::WeakAuth)?;
                if !ter.is_tes_success() {
                    return Ok(ter);
                }
            }
            if is_frozen(view, account, &currency, &issuer)?
                || is_frozen(view, dest, &currency, &issuer)?
            {
                return Ok(TER::TecFrozen);
            }
            let spendable =
                lending_assets::account_holds(view, account, &issue, false, false, false)?;
            if spendable.is_zero() || spendable.is_negative() || spendable < *amount {
                return Ok(TER::TecInsufficientFunds);
            }
            if !can_add_iou(&spendable, amount) {
                return Ok(TER::TecPrecisionLoss);
            }
            Ok(TER::TesSuccess)
        }
        STAmount::Mpt { mpt_id, .. } => {
            let issuer = AccountId::from_slice(&mpt_id[4..24])?;
            if issuer == *account {
                return Ok(TER::TecNoPermission);
            }
            let iss_k = Keylet::mptoken_issuance(&mpt_id);
            let Some(iss_sle) = view.read(&iss_k)? else {
                return Ok(TER::TecObjectNotFound);
            };
            if !iss_sle.is_flag(LSF_MPT_CAN_ESCROW)
                || iss_sle.get_account(&sf::ISSUER) != Some(issuer)
            {
                return Ok(TER::TecNoPermission);
            }
            if !view.exists(&Keylet::mptoken(&iss_k.key, account))? {
                return Ok(TER::TecObjectNotFound);
            }
            let issue = amount.issue();
            for party in [account, dest] {
                let ter = require_auth(view, &issue, party, AuthType::WeakAuth)?;
                if !ter.is_tes_success() {
                    return Ok(ter);
                }
            }
            if is_mpt_frozen(view, account, &mpt_id)? || is_mpt_frozen(view, dest, &mpt_id)? {
                return Ok(TER::TecLocked);
            }
            let ter = can_transfer(view, &issue, account, dest)?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
            let spendable =
                lending_assets::account_holds(view, account, &issue, false, false, false)?;
            if spendable.is_zero() || spendable.is_negative() || spendable < *amount {
                return Ok(TER::TecInsufficientFunds);
            }
            Ok(TER::TesSuccess)
        }
    }
}

/// TokenEscrow unlock preclaim checks (`EscrowHelpers.h::escrowUnlockPreclaimHelper`).
fn escrow_unlock_preclaim(
    view: &dyn ReadView,
    account: &AccountId,
    amount: &STAmount,
    check_freeze: bool,
) -> Result<TER, TxEngineError> {
    match *amount {
        STAmount::Xrp { .. } => Ok(TER::TesSuccess),
        STAmount::Iou {
            currency, issuer, ..
        } => {
            if issuer == *account {
                return Ok(TER::TesSuccess);
            }
            let ter = require_auth(view, &amount.issue(), account, AuthType::WeakAuth)?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
            if check_freeze && is_deep_frozen(view, account, &currency, &issuer)? {
                return Ok(TER::TecFrozen);
            }
            Ok(TER::TesSuccess)
        }
        STAmount::Mpt { mpt_id, .. } => {
            let issuer = AccountId::from_slice(&mpt_id[4..24])?;
            if issuer == *account {
                return Ok(TER::TesSuccess);
            }
            if !view.exists(&Keylet::mptoken_issuance(&mpt_id))? {
                return Ok(TER::TecObjectNotFound);
            }
            let ter = require_auth(view, &amount.issue(), account, AuthType::WeakAuth)?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
            if check_freeze && is_mpt_frozen(view, account, &mpt_id)? {
                return Ok(TER::TecLocked);
            }
            Ok(TER::TesSuccess)
        }
    }
}

/// TokenEscrow IOU unlock apply (`EscrowHelpers.h::escrowUnlockApplyHelper<Issue>`).
#[allow(clippy::too_many_arguments)]
fn escrow_unlock_apply_iou(
    ctx: &mut ApplyContext<'_, '_>,
    locked_rate: u32,
    amount: &STAmount,
    currency: Currency,
    issuer: AccountId,
    sender: &AccountId,
    receiver: &AccountId,
    create_asset: bool,
) -> Result<TER, TxEngineError> {
    if issuer == *sender {
        return Ok(TER::TecInternal);
    }
    if issuer == *receiver {
        return Ok(TER::TesSuccess);
    }
    let tl_k = Keylet::ripple_state(receiver, &issuer, &currency);
    let recv_low = issuer > *receiver;

    if !ctx.view.exists(&tl_k)? && create_asset {
        let Some(sle_recv) = ctx.view.read(&Keylet::account(receiver))? else {
            return Ok(TER::TecInternal);
        };
        let sponsor = effective_tx_reserve_sponsor(ctx.tx, &sle_recv);
        let reserve_ter = check_new_object_reserve_with_delta(ctx, &sle_recv, sponsor.as_ref(), 1)?;
        if !reserve_ter.is_tes_success() {
            return Ok(if reserve_ter == TER::TecInsufficientReserve {
                TER::TecNoLineInsufReserve
            } else {
                reserve_ter
            });
        }
        let ter = trust_create_sponsored(
            ctx.view,
            &TrustCreateParams {
                src: issuer,
                dst: *receiver,
                currency,
                balance: STAmount::zero_iou(currency, AccountId::NO_ACCOUNT)?,
                limit: STAmount::zero_iou(currency, *receiver)?,
                auth: false,
                no_ripple: !sle_recv.is_flag(LSF_DEFAULT_RIPPLE),
                freeze: false,
                deep_freeze: false,
                quality_in: 0,
                quality_out: 0,
            },
            sponsor.as_ref(),
        )?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
    }
    if !ctx.view.exists(&tl_k)? {
        return Ok(TER::TecNoLine);
    }

    let xfer_rate = transfer_rate(ctx.view, &issuer)?;
    let eff_rate = locked_rate.min(xfer_rate);
    let final_amt = if eff_rate != QUALITY_ONE {
        let q = divide_rate(amount, eff_rate, true)?;
        let xfer_fee = amount.sub(&q)?;
        amount.sub(&xfer_fee)?
    } else {
        *amount
    };

    if !create_asset {
        let Some(sle_tl) = ctx.view.read(&tl_k)? else {
            return Ok(TER::TecInternal);
        };
        let line_limit = sle_tl
            .get_amount(if recv_low {
                &sf::LOW_LIMIT
            } else {
                &sf::HIGH_LIMIT
            })
            .unwrap_or(STAmount::zero_iou(currency, *receiver)?);
        let mut line_balance = sle_tl
            .get_amount(&sf::BALANCE)
            .unwrap_or(STAmount::zero_iou(currency, AccountId::NO_ACCOUNT)?);
        if !recv_low {
            line_balance = line_balance.neg();
        }
        line_balance = line_balance.add(&final_amt)?;
        if line_limit < line_balance {
            return Ok(TER::TecLimitExceeded);
        }
    }

    direct_send_no_fee(ctx.view, &issuer, receiver, &final_amt)
}

/// TokenEscrow MPT unlock apply (`EscrowHelpers.h::escrowUnlockApplyHelper<MPTIssue>`).
#[allow(clippy::too_many_arguments)]
fn escrow_unlock_apply_mpt(
    ctx: &mut ApplyContext<'_, '_>,
    locked_rate: u32,
    value: u64,
    mpt_id: [u8; 24],
    amount: &STAmount,
    sender: &AccountId,
    receiver: &AccountId,
    create_asset: bool,
) -> Result<TER, TxEngineError> {
    let issuer = AccountId::from_slice(&mpt_id[4..24])?;
    let sender_issuer = issuer == *sender;
    let receiver_issuer = issuer == *receiver;
    let iss_k = Keylet::mptoken_issuance(&mpt_id);
    let dst_tok_k = Keylet::mptoken(&iss_k.key, receiver);

    if !ctx.view.exists(&dst_tok_k)? && create_asset && !receiver_issuer {
        let Some(sle_recv) = ctx.view.read(&Keylet::account(receiver))? else {
            return Ok(TER::TecInternal);
        };
        let sponsor = effective_tx_reserve_sponsor(ctx.tx, &sle_recv);
        let reserve_ter = check_new_object_reserve_with_delta(ctx, &sle_recv, sponsor.as_ref(), 1)?;
        if !reserve_ter.is_tes_success() {
            return Ok(reserve_ter);
        }
        let ter = mptoken_holder_create_sponsored(
            ctx.view,
            ctx.pre_fee_balance,
            &mpt_id,
            receiver,
            sponsor.as_ref(),
        )?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
    }
    if !ctx.view.exists(&dst_tok_k)? && !receiver_issuer {
        return Ok(TER::TecNoPermission);
    }

    let xfer_rate = mpt_transfer_rate(ctx.view, &mpt_id)? as u32;
    let eff_rate = locked_rate.min(xfer_rate);
    let net = if !sender_issuer && !receiver_issuer && eff_rate != QUALITY_ONE {
        let final_amt = if ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0) {
            mul_ratio(amount, QUALITY_ONE, eff_rate, false)?
        } else {
            let q = divide_rate(amount, eff_rate, true)?;
            let xfer_fee = amount.sub(&q)?;
            amount.sub(&xfer_fee)?
        };
        match final_amt {
            STAmount::Mpt { value: v, .. } => v,
            _ => return Ok(TER::TecInternal),
        }
    } else {
        value
    };
    let gross = if ctx.view.rules().enabled(&feature_ids::FIX_TOKEN_ESCROW_V1) {
        value
    } else {
        net
    };

    let Some(mut iss_sle) = ctx.view.peek(&iss_k)? else {
        return Ok(TER::TecObjectNotFound);
    };
    let Some(iss_locked) = iss_sle.get_u64(&sf::LOCKED_AMOUNT) else {
        return Ok(TER::TecInternal);
    };
    if iss_locked < gross {
        return Ok(TER::TecInternal);
    }
    let next_iss_locked = iss_locked - gross;
    if next_iss_locked == 0 {
        iss_sle.remove(&sf::LOCKED_AMOUNT);
    } else {
        iss_sle.set_u64(sf::LOCKED_AMOUNT, next_iss_locked)?;
    }

    if receiver_issuer {
        let out = iss_sle.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0);
        if out < net {
            return Ok(TER::TecInternal);
        }
        iss_sle.set_u64(sf::OUTSTANDING_AMOUNT, out - net)?;
    } else {
        let Some(mut dst_tok) = ctx.view.peek(&dst_tok_k)? else {
            return Ok(TER::TecObjectNotFound);
        };
        let bal = dst_tok.get_u64(&sf::MPT_AMOUNT).unwrap_or(0);
        let Some(next_bal) = bal.checked_add(net).filter(|&v| v <= K_MAX_MP_TOKEN_AMOUNT) else {
            return Ok(TER::TecInternal);
        };
        if next_bal == 0 {
            dst_tok.remove(&sf::MPT_AMOUNT);
        } else {
            dst_tok.set_u64(sf::MPT_AMOUNT, next_bal)?;
        }
        ctx.view.update(dst_tok_k.key, dst_tok)?;
    }

    if sender_issuer {
        return Ok(TER::TecInternal);
    }
    let src_tok_k = Keylet::mptoken(&iss_k.key, sender);
    let Some(mut src_tok) = ctx.view.peek(&src_tok_k)? else {
        return Ok(TER::TecObjectNotFound);
    };
    let Some(tok_locked) = src_tok.get_u64(&sf::LOCKED_AMOUNT) else {
        return Ok(TER::TecInternal);
    };
    if tok_locked < gross {
        return Ok(TER::TecInternal);
    }
    let next_tok_locked = tok_locked - gross;
    if next_tok_locked == 0 {
        src_tok.remove(&sf::LOCKED_AMOUNT);
    } else {
        src_tok.set_u64(sf::LOCKED_AMOUNT, next_tok_locked)?;
    }
    ctx.view.update(src_tok_k.key, src_tok)?;

    let diff = gross.saturating_sub(net);
    if diff != 0 {
        let out = iss_sle.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0);
        if out < diff {
            return Ok(TER::TecInternal);
        }
        iss_sle.set_u64(sf::OUTSTANDING_AMOUNT, out - diff)?;
    }
    ctx.view.update(iss_k.key, iss_sle)?;
    Ok(TER::TesSuccess)
}

// ============================================================================
// EscrowCreate (ttESCROW_CREATE = 1)
// ============================================================================

/// Default SmartEscrow fee parameters when absent from `FeeSettings` SLE (`Fees.h`).
const K_DEFAULT_GAS_LIMIT: u32 = 1_000_000;
const K_DEFAULT_BYTECODE_SIZE_LIMIT: u32 = 100_000;
const K_DEFAULT_GAS_PRICE: u32 = 1_000_000;
const MICRO_DROPS_PER_DROP: u64 = 1_000_000;
const K_MAX_WASM_DATA_LENGTH: usize = 1024;

/// Read voted SmartEscrow fee parameters (`gas_limit`, `bytecode_size_limit`, `gas_price`)
/// from the ledger's `FeeSettings` SLE, falling back to rippled defaults when absent.
fn read_wasm_fees(view: &dyn ReadView) -> Result<(u32, u32, u32), TER> {
    match view.read(&Keylet::fees()) {
        Ok(Some(fee_sle)) => Ok((
            fee_sle
                .get_u32(&sf::GAS_LIMIT)
                .unwrap_or(K_DEFAULT_GAS_LIMIT),
            fee_sle
                .get_u32(&sf::BYTECODE_SIZE_LIMIT)
                .unwrap_or(K_DEFAULT_BYTECODE_SIZE_LIMIT),
            fee_sle
                .get_u32(&sf::GAS_PRICE)
                .unwrap_or(K_DEFAULT_GAS_PRICE),
        )),
        Ok(None) => Ok((
            K_DEFAULT_GAS_LIMIT,
            K_DEFAULT_BYTECODE_SIZE_LIMIT,
            K_DEFAULT_GAS_PRICE,
        )),
        Err(_) => Err(TER::TecInternal),
    }
}

/// `EscrowCreate` (`ttESCROW_CREATE = 1`) transactor (native XRP + `PREIMAGE-SHA-256`).
#[derive(Debug, Clone, Copy, Default)]
pub struct EscrowCreate;

impl Transactor for EscrowCreate {
    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let tx = ctx.tx;
        if tx.get_account(&sf::DESTINATION).is_none() {
            return TER::TemDstNeeded;
        }
        match tx.get_amount(&sf::AMOUNT) {
            Some(STAmount::Xrp { drops, negative }) if !negative && drops > 0 => {
                // Before fixCleanup3_2_0, rippled does not reject XRP above
                // 1e17 drops in preflight. It applies the tx and returns
                // tecUNFUNDED. Rejecting here as temBAD_AMOUNT forks the ledger.
                if drops > K_MAX_NATIVE_N && ctx.rules.enabled(&feature_ids::FIX_CLEANUP3_2_0) {
                    return TER::TemBadAmount;
                }
            }
            Some(amt @ (STAmount::Iou { .. } | STAmount::Mpt { .. })) => {
                if !ctx.rules.enabled(&feature_ids::TOKEN_ESCROW)
                    || amt.is_negative()
                    || amt.is_zero()
                {
                    return TER::TemBadAmount;
                }
                if let STAmount::Iou { currency, .. } = amt {
                    if currency.is_bad_currency() {
                        return TER::TemBadCurrency;
                    }
                }
            }
            _ => return TER::TemBadAmount,
        }

        let cancel_after = tx.get_u32(&sf::CANCEL_AFTER);
        let finish_after = tx.get_u32(&sf::FINISH_AFTER);

        if cancel_after.is_none() && finish_after.is_none() {
            return TER::TemBadExpiration;
        }
        if let (Some(ca), Some(fa)) = (cancel_after, finish_after) {
            if ca <= fa {
                return TER::TemBadExpiration;
            }
        }

        if tx.contains(&sf::BYTECODE) && cancel_after.is_none() {
            return TER::TemBadExpiration;
        }

        if finish_after.is_none() && !tx.contains(&sf::CONDITION) && !tx.contains(&sf::BYTECODE) {
            return TER::TemMalformed;
        }

        if let Some(cond_bytes) = tx.get_vl(&sf::CONDITION) {
            if parse_condition(cond_bytes).is_err() {
                return TER::TemMalformed;
            }
        }
        if (tx.contains(&sf::BYTECODE) || tx.contains(&sf::DATA))
            && !ctx.rules.enabled(&feature_ids::SMART_ESCROW)
        {
            return TER::TemDisabled;
        }
        if let Some(data) = tx.get_vl(&sf::DATA) {
            if !tx.contains(&sf::BYTECODE) || data.len() > K_MAX_WASM_DATA_LENGTH {
                return TER::TemMalformed;
            }
        }
        if let Some(code) = tx.get_vl(&sf::BYTECODE) {
            if code.is_empty() || code.len() > crate::tx::pseudo::K_MAX_BYTECODE_SIZE_LIMIT as usize
            {
                return TER::TemMalformed;
            }
        }

        TER::TesSuccess
    }

    fn calculate_base_fee(&self, ctx: &PreclaimContext<'_>) -> u64 {
        let base = default_base_fee(ctx.view, ctx.tx);
        let extra = ctx.tx.get_vl(&sf::BYTECODE).map_or(0u64, |code| {
            ctx.view
                .fees()
                .base_drops
                .saturating_mul(9)
                .saturating_add((code.len() as u64).saturating_mul(5))
        });
        base.saturating_add(extra)
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(acct) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemMalformed;
        };
        let Some(dest) = ctx.tx.get_account(&sf::DESTINATION) else {
            return TER::TemDstNeeded;
        };
        let Ok(Some(dest_sle)) = read_account(ctx.view, &dest) else {
            return TER::TecNoDst;
        };
        if is_pseudo_account(&dest_sle) {
            return TER::TecNoPermission;
        }
        if let Some(amount) = ctx.tx.get_amount(&sf::AMOUNT) {
            if !matches!(amount, STAmount::Xrp { .. }) {
                if !ctx.view.rules().enabled(&feature_ids::TOKEN_ESCROW) {
                    return TER::TemDisabled;
                }
                match escrow_lock_preclaim(ctx.view, &acct, &dest, &amount) {
                    Ok(ter) if !ter.is_tes_success() => return ter,
                    Err(_) => return TER::TecInternal,
                    _ => {}
                }
            }
        }
        if let Some(code) = ctx.tx.get_vl(&sf::BYTECODE) {
            let (gas_limit, bytecode_size_limit, _) = match read_wasm_fees(ctx.view) {
                Ok(v) => v,
                Err(ter) => return ter,
            };
            if bytecode_size_limit == 0 || gas_limit == 0 {
                return TER::TefTempDisabled;
            }
            if code.len() > bytecode_size_limit as usize {
                return TER::TefExceedsLimit;
            }
        }
        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let close_time = ctx.view.parent_close_time();
        if let Some(cancel_after) = ctx.tx.get_u32(&sf::CANCEL_AFTER) {
            if is_after(close_time, cancel_after) {
                return Ok(TER::TecNoPermission);
            }
        }
        if let Some(finish_after) = ctx.tx.get_u32(&sf::FINISH_AFTER) {
            if is_after(close_time, finish_after) {
                return Ok(TER::TecNoPermission);
            }
        }

        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let acct_k = Keylet::account(&acct);
        let Some(mut sle) = ctx.view.peek(&acct_k)? else {
            return Ok(TER::TefInternal);
        };

        let amount = match ctx.tx.get_amount(&sf::AMOUNT) {
            Some(a) if !a.is_negative() && !a.is_zero() => a,
            _ => return Ok(TER::TemBadAmount),
        };
        let is_xrp = matches!(amount, STAmount::Xrp { .. });
        if !is_xrp && !ctx.view.rules().enabled(&feature_ids::TOKEN_ESCROW) {
            return Ok(TER::TemBadAmount);
        }

        // EscrowCreate checks post-fee Balance (`sle.Balance`) against reserve(+1) and
        // (for XRP) balance - amount >= reserve(+1).
        let balance = match sle.get_amount(&sf::BALANCE) {
            Some(STAmount::Xrp { drops, negative }) if !negative => drops,
            _ => 0,
        };
        let reserve_n = escrow_owner_count(ctx.tx.get_vl(&sf::BYTECODE));
        let sponsor = effective_tx_reserve_sponsor(ctx.tx, &sle);
        if sponsor.is_some() {
            let ter = check_new_object_reserve_with_delta(ctx, &sle, sponsor.as_ref(), reserve_n)?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
        } else {
            let reserve = crate::helpers::account_reserve_apply(ctx.view, &sle, reserve_n);
            if balance < reserve {
                return Ok(TER::TecInsufficientReserve);
            }
        }
        let source_reserve = crate::helpers::account_reserve_apply(
            ctx.view,
            &sle,
            if sponsor.is_some() { 0 } else { reserve_n },
        );
        if let STAmount::Xrp { drops, .. } = amount {
            if balance < drops || balance - drops < source_reserve {
                return Ok(TER::TecUnfunded);
            }
        }

        let dest = ctx
            .tx
            .get_account(&sf::DESTINATION)
            .ok_or(TxEngineError::MissingField("Destination"))?;
        let Some(dest_sle) = ctx.view.read(&Keylet::account(&dest))? else {
            return Ok(TER::TecNoDst);
        };
        let dst_tag_ter =
            check_destination_and_tag(&dest_sle, ctx.tx.contains(&sf::DESTINATION_TAG));
        if !dst_tag_ter.is_tes_success() {
            return Ok(dst_tag_ter);
        }

        // TokenEscrow (XLS-85d): lock IOU or MPT funds (preclaim already validated lock rules).
        let mut escrow_issuer: Option<AccountId> = None;
        let mut escrow_transfer_rate: Option<u32> = None;
        match amount {
            STAmount::Xrp { .. } => {}
            STAmount::Iou { issuer, .. } => {
                if acct == issuer {
                    return Ok(TER::TecInternal);
                }
                let rate = transfer_rate(ctx.view, &issuer)?;
                if rate != QUALITY_ONE {
                    escrow_transfer_rate = Some(rate);
                }
                let ter = ripple_credit(ctx.view, &acct, &issuer, &amount)?;
                if !ter.is_tes_success() {
                    return Ok(ter);
                }
                escrow_issuer = Some(issuer);
            }
            STAmount::Mpt { value, mpt_id, .. } => {
                let issuer = AccountId::from_slice(&mpt_id[4..24])?;
                if acct == issuer {
                    return Ok(TER::TecInternal);
                }
                let iss_k = Keylet::mptoken_issuance(&mpt_id);
                let Some(mut iss_sle) = ctx.view.peek(&iss_k)? else {
                    return Ok(TER::TecObjectNotFound);
                };
                let tok_k = Keylet::mptoken(&iss_k.key, &acct);
                let Some(mut tok_sle) = ctx.view.peek(&tok_k)? else {
                    return Ok(TER::TecObjectNotFound);
                };
                let bal = tok_sle.get_u64(&sf::MPT_AMOUNT).unwrap_or(0);
                if bal < value {
                    return Ok(TER::TecInternal);
                }
                let tok_locked = tok_sle.get_u64(&sf::LOCKED_AMOUNT).unwrap_or(0);
                let Some(new_tok_locked) = tok_locked
                    .checked_add(value)
                    .filter(|&v| v <= K_MAX_MP_TOKEN_AMOUNT)
                else {
                    return Ok(TER::TecInternal);
                };
                let locked_iss = iss_sle.get_u64(&sf::LOCKED_AMOUNT).unwrap_or(0);
                let Some(new_locked_iss) = locked_iss
                    .checked_add(value)
                    .filter(|&v| v <= K_MAX_MP_TOKEN_AMOUNT)
                else {
                    return Ok(TER::TecInternal);
                };
                let next_bal = bal - value;
                if next_bal == 0 {
                    tok_sle.remove(&sf::MPT_AMOUNT);
                } else {
                    tok_sle.set_u64(sf::MPT_AMOUNT, next_bal)?;
                }
                tok_sle.set_u64(sf::LOCKED_AMOUNT, new_tok_locked)?;
                ctx.view.update(tok_k.key, tok_sle)?;
                iss_sle.set_u64(sf::LOCKED_AMOUNT, new_locked_iss)?;
                ctx.view.update(iss_k.key, iss_sle)?;
                let rate = mpt_transfer_rate(ctx.view, &mpt_id)?;
                if rate != u64::from(QUALITY_ONE) {
                    escrow_transfer_rate = Some(rate as u32);
                }
                escrow_issuer = Some(issuer);
            }
        }

        let escrow_seq = match ctx.tx.get_u32(&sf::SEQUENCE) {
            Some(s) if s != 0 => s,
            _ => ctx.tx.get_u32(&sf::TICKET_SEQUENCE).unwrap_or(0),
        };
        let escrow_k = Keylet::escrow(&acct, escrow_seq);

        let Some(owner_node) = owner_dir_add(ctx.view, &acct, escrow_k.key)? else {
            return Ok(TER::TecDirFull);
        };
        let dest_node = if dest != acct {
            let Some(page) = owner_dir_add(ctx.view, &dest, escrow_k.key)? else {
                return Ok(TER::TecDirFull);
            };
            Some(page)
        } else {
            None
        };
        let issuer_node = if let Some(issuer) = escrow_issuer {
            if issuer != acct && issuer != dest && !matches!(amount, STAmount::Mpt { .. }) {
                let Some(page) = owner_dir_add(ctx.view, &issuer, escrow_k.key)? else {
                    return Ok(TER::TecDirFull);
                };
                Some(page)
            } else {
                None
            }
        } else {
            None
        };

        let mut escrow_sle = STObject::new();
        escrow_sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Escrow.as_u16())?;
        escrow_sle.set_u32(sf::FLAGS, 0)?;
        escrow_sle.set_account(sf::ACCOUNT, acct)?;
        escrow_sle.set_account(sf::DESTINATION, dest)?;
        escrow_sle.set_amount(sf::AMOUNT, amount)?;
        escrow_sle.set_u64(sf::OWNER_NODE, owner_node)?;
        if let Some(dn) = dest_node {
            escrow_sle.set_u64(sf::DESTINATION_NODE, dn)?;
        }
        if let Some(inode) = issuer_node {
            escrow_sle.set_u64(sf::ISSUER_NODE, inode)?;
        }
        if let Some(tr) = escrow_transfer_rate {
            escrow_sle.set_u32(sf::TRANSFER_RATE, tr)?;
        }
        if let Some(code) = ctx.tx.get_vl(&sf::BYTECODE) {
            escrow_sle.set_vl(sf::BYTECODE, code.to_vec())?;
        }
        if let Some(data) = ctx.tx.get_vl(&sf::DATA) {
            escrow_sle.set_vl(sf::DATA, data.to_vec())?;
        }
        if let Some(cond) = ctx.tx.get_vl(&sf::CONDITION) {
            escrow_sle.set_vl(sf::CONDITION, cond.to_vec())?;
        }
        if let Some(src_tag) = ctx.tx.get_u32(&sf::SOURCE_TAG) {
            escrow_sle.set_u32(sf::SOURCE_TAG, src_tag)?;
        }
        if let Some(ca) = ctx.tx.get_u32(&sf::CANCEL_AFTER) {
            escrow_sle.set_u32(sf::CANCEL_AFTER, ca)?;
        }
        if let Some(fa) = ctx.tx.get_u32(&sf::FINISH_AFTER) {
            escrow_sle.set_u32(sf::FINISH_AFTER, fa)?;
        }
        if let Some(dst_tag) = ctx.tx.get_u32(&sf::DESTINATION_TAG) {
            escrow_sle.set_u32(sf::DESTINATION_TAG, dst_tag)?;
        }
        if ctx
            .view
            .rules()
            .enabled(&feature_ids::FIX_INCLUDE_KEYLET_FIELDS)
        {
            escrow_sle.set_u32(sf::SEQUENCE, escrow_seq)?;
        }

        if let Some(s) = sponsor {
            escrow_sle.set_account(sf::SPONSOR, s)?;
        }

        ctx.view.insert(escrow_k.key, escrow_sle)?;

        if let STAmount::Xrp { drops, .. } = amount {
            sle.set_amount(sf::BALANCE, STAmount::xrp(balance - drops)?)?;
            ctx.view.update(acct_k.key, sle)?;
        }
        adjust_owner_count_sponsored(ctx.view, &acct, sponsor.as_ref(), reserve_n)?;

        Ok(TER::TesSuccess)
    }
}

// ============================================================================
// EscrowFinish (ttESCROW_FINISH = 2)
// ============================================================================

/// `EscrowFinish` (`ttESCROW_FINISH = 2`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct EscrowFinish;

impl Transactor for EscrowFinish {
    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.tx.contains(&sf::CREDENTIAL_IDS) && !ctx.rules.enabled(&feature_ids::CREDENTIALS) {
            return TER::TemDisabled;
        }
        if ctx.tx.contains(&sf::GAS) && !ctx.rules.enabled(&feature_ids::SMART_ESCROW) {
            return TER::TemDisabled;
        }
        if ctx.tx.get_account(&sf::OWNER).is_none() || ctx.tx.get_u32(&sf::OFFER_SEQUENCE).is_none()
        {
            return TER::TemMalformed;
        }
        if ctx.tx.contains(&sf::CONDITION) != ctx.tx.contains(&sf::FULFILLMENT) {
            return TER::TemMalformed;
        }
        if let Some(allowance) = ctx.tx.get_u32(&sf::GAS) {
            if allowance == 0 || allowance > crate::tx::pseudo::K_MAX_GAS_LIMIT {
                return TER::TemBadLimit;
            }
        }
        TER::TesSuccess
    }

    fn preflight_sig_validated(&self, ctx: &PreflightContext<'_>) -> TER {
        if let (Some(cb), Some(fb)) = (
            ctx.tx.get_vl(&sf::CONDITION),
            ctx.tx.get_vl(&sf::FULFILLMENT),
        ) {
            if !check_condition(fb, cb)
                && ctx.rules.enabled(&feature_ids::FIX_CLEANUP3_5_0)
                && parse_condition(cb).is_err()
            {
                return TER::TemMalformed;
            }
        }
        let cred_ter = crate::helpers::credentials_check_fields(ctx.tx, ctx.rules);
        if !cred_ter.is_tes_success() {
            return cred_ter;
        }
        TER::TesSuccess
    }

    fn calculate_base_fee(&self, ctx: &PreclaimContext<'_>) -> u64 {
        let base = default_base_fee(ctx.view, ctx.tx);
        let fulf_extra = ctx.tx.get_vl(&sf::FULFILLMENT).map_or(0u64, |fb| {
            ctx.view
                .fees()
                .base_drops
                .saturating_mul(32u64.saturating_add((fb.len() as u64) / 16))
        });
        let gas_extra = ctx.tx.get_u32(&sf::GAS).map_or(0u64, |allowance| {
            let (_, _, gas_price) = read_wasm_fees(ctx.view).unwrap_or((
                K_DEFAULT_GAS_LIMIT,
                K_DEFAULT_BYTECODE_SIZE_LIMIT,
                K_DEFAULT_GAS_PRICE,
            ));
            (u64::from(allowance)
                .saturating_mul(u64::from(gas_price))
                .saturating_add(MICRO_DROPS_PER_DROP - 1))
                / MICRO_DROPS_PER_DROP
        });
        base.saturating_add(fulf_extra).saturating_add(gas_extra)
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(tx_acct) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemMalformed;
        };
        if ctx.view.rules().enabled(&feature_ids::CREDENTIALS) {
            match crate::helpers::credentials_valid(ctx.view, ctx.tx, &tx_acct) {
                Ok(ter) if !ter.is_tes_success() => return ter,
                Err(_) => return TER::TecInternal,
                _ => {}
            }
        }
        let Some(owner) = ctx.tx.get_account(&sf::OWNER) else {
            return TER::TemMalformed;
        };
        let Some(offer_seq) = ctx.tx.get_u32(&sf::OFFER_SEQUENCE) else {
            return TER::TemMalformed;
        };
        let token_escrow = ctx.view.rules().enabled(&feature_ids::TOKEN_ESCROW);
        let smart_escrow = ctx.view.rules().enabled(&feature_ids::SMART_ESCROW);
        match ctx.view.read(&Keylet::escrow(&owner, offer_seq)) {
            Ok(Some(escrow)) => {
                if smart_escrow {
                    if escrow.contains(&sf::BYTECODE) {
                        let Some(gas) = ctx.tx.get_u32(&sf::GAS) else {
                            return TER::TefBytecodeNotIncluded;
                        };
                        let (gas_limit, _, _) = match read_wasm_fees(ctx.view) {
                            Ok(v) => v,
                            Err(ter) => return ter,
                        };
                        if gas_limit == 0 {
                            return TER::TefTempDisabled;
                        }
                        if gas > gas_limit {
                            return TER::TefExceedsLimit;
                        }
                    } else if ctx.tx.contains(&sf::GAS) {
                        return TER::TefNoBytecode;
                    }
                } else if escrow.contains(&sf::BYTECODE) {
                    // Fail closed if stored bytecode somehow exists without SmartEscrow.
                    return TER::TefInternal;
                }
                if token_escrow {
                    if let (Some(dest), Some(amount)) = (
                        escrow.get_account(&sf::DESTINATION),
                        escrow.get_amount(&sf::AMOUNT),
                    ) {
                        if !matches!(amount, STAmount::Xrp { .. }) {
                            match escrow_unlock_preclaim(ctx.view, &dest, &amount, true) {
                                Ok(ter) if !ter.is_tes_success() => return ter,
                                Err(_) => return TER::TecInternal,
                                _ => {}
                            }
                        }
                    }
                }
            }
            Ok(None) => {
                if token_escrow || smart_escrow {
                    return TER::TecNoTarget;
                }
            }
            Err(_) => return TER::TecInternal,
        }
        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let owner = ctx
            .tx
            .get_account(&sf::OWNER)
            .ok_or(TxEngineError::MissingField("Owner"))?;
        let offer_seq = ctx
            .tx
            .get_u32(&sf::OFFER_SEQUENCE)
            .ok_or(TxEngineError::MissingField("OfferSequence"))?;

        let escrow_k = Keylet::escrow(&owner, offer_seq);
        let Some(escrow) = ctx.view.peek(&escrow_k)? else {
            return Ok(TER::TecNoTarget);
        };

        let now = ctx.view.parent_close_time();
        if let Some(finish_after) = escrow.get_u32(&sf::FINISH_AFTER) {
            if !is_after(now, finish_after) {
                return Ok(TER::TecNoPermission);
            }
        }
        if let Some(cancel_after) = escrow.get_u32(&sf::CANCEL_AFTER) {
            if is_after(now, cancel_after) {
                return Ok(TER::TecNoPermission);
            }
        }

        let smart_escrow = ctx.view.rules().enabled(&feature_ids::SMART_ESCROW);
        let dest_id = escrow
            .get_account(&sf::DESTINATION)
            .ok_or(TxEngineError::MissingField("Destination"))?;
        let dest_k = Keylet::account(&dest_id);
        let tx_acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;

        // Under SmartEscrow, destination existence and DepositAuth run BEFORE
        // cryptocondition checks (`EscrowFinish.cpp:286`). Without SmartEscrow,
        // cryptocondition checks run first.
        let mut dest_sle_opt = if smart_escrow {
            let Some(dest_sle) = ctx.view.peek(&dest_k)? else {
                return Ok(TER::TecNoDst);
            };
            let auth_ter = crate::helpers::verify_deposit_preauth(
                ctx.tx, ctx.view, &tx_acct, &dest_id, &dest_sle,
            )?;
            if !auth_ter.is_tes_success() {
                return Ok(auth_ter);
            }
            Some(dest_sle)
        } else {
            None
        };

        let tx_cond = ctx.tx.get_vl(&sf::CONDITION);
        let tx_fulf = ctx.tx.get_vl(&sf::FULFILLMENT);
        if let (Some(cb), Some(fb)) = (tx_cond, tx_fulf) {
            if !check_condition(fb, cb) {
                return Ok(TER::TecCryptoconditionError);
            }
        }
        let escrow_cond = escrow.get_vl(&sf::CONDITION);
        if escrow_cond.is_none() && tx_cond.is_some() {
            return Ok(TER::TecCryptoconditionError);
        }
        if escrow_cond.is_some() && escrow_cond != tx_cond {
            return Ok(TER::TecCryptoconditionError);
        }

        let dest_sle = if let Some(sle) = dest_sle_opt.take() {
            sle
        } else {
            let Some(dest_sle) = ctx.view.peek(&dest_k)? else {
                return Ok(TER::TecNoDst);
            };
            let auth_ter = crate::helpers::verify_deposit_preauth(
                ctx.tx, ctx.view, &tx_acct, &dest_id, &dest_sle,
            )?;
            if !auth_ter.is_tes_success() {
                return Ok(auth_ter);
            }
            dest_sle
        };

        // Fail closed: no SmartEscrow WASM VM is implemented yet, so never
        // release funds without evaluating stored bytecode (`EscrowFinish.cpp:364-377`).
        if escrow.contains(&sf::BYTECODE) {
            return Ok(TER::TecFailedProcessing);
        }

        let escrow_owner = escrow
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let owner_node = escrow.get_u64(&sf::OWNER_NODE).unwrap_or(0);
        if !owner_dir_remove(ctx.view, &escrow_owner, owner_node, &escrow_k.key, true)? {
            return Ok(TER::TefBadLedger);
        }
        if let Some(dest_node) = escrow.get_u64(&sf::DESTINATION_NODE) {
            if !owner_dir_remove(ctx.view, &dest_id, dest_node, &escrow_k.key, true)? {
                return Ok(TER::TefBadLedger);
            }
        }

        let Some(amount) = escrow.get_amount(&sf::AMOUNT) else {
            return Err(TxEngineError::CorruptLedgerState(
                "missing escrow amount".to_string(),
            ));
        };
        if let Some(issuer_node) = escrow.get_u64(&sf::ISSUER_NODE) {
            let issuer = match amount {
                STAmount::Iou { issuer, .. } => Some(issuer),
                STAmount::Mpt { mpt_id, .. } => Some(AccountId::from_slice(&mpt_id[4..24])?),
                STAmount::Xrp { .. } => None,
            };
            if let Some(issuer) = issuer {
                if !owner_dir_remove(ctx.view, &issuer, issuer_node, &escrow_k.key, true)? {
                    return Ok(TER::TefBadLedger);
                }
            }
        }

        let reserve_n = escrow_owner_count(escrow.get_vl(&sf::BYTECODE));
        let recycle_reserve = ctx.view.rules().enabled(&feature_ids::SPONSOR)
            || ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0);
        if recycle_reserve {
            crate::tx::sponsor::decrease_owner_count_for_object(
                ctx.view,
                &escrow_owner,
                &escrow,
                reserve_n,
            )?;
        }

        match amount {
            STAmount::Xrp {
                drops: amount_drops,
                negative: false,
            } => {
                // Re-peek dest_sle when reserve was recycled so self-escrows preserve OwnerCount.
                let mut dest_sle = if recycle_reserve {
                    ctx.view.peek(&dest_k)?.unwrap_or(dest_sle)
                } else {
                    dest_sle
                };
                let cur_bal = match dest_sle.get_amount(&sf::BALANCE) {
                    Some(STAmount::Xrp { drops, negative }) if !negative => drops,
                    _ => 0,
                };
                dest_sle.set_amount(
                    sf::BALANCE,
                    STAmount::xrp(cur_bal.saturating_add(amount_drops))?,
                )?;
                ctx.view.update(dest_k.key, dest_sle)?;
            }
            STAmount::Iou {
                currency, issuer, ..
            } => {
                if !ctx.view.rules().enabled(&feature_ids::TOKEN_ESCROW) {
                    return Ok(TER::TemDisabled);
                }
                let locked_rate = match escrow.get_u32(&sf::TRANSFER_RATE) {
                    Some(r) if r != 0 => r,
                    _ => QUALITY_ONE,
                };
                let ter = escrow_unlock_apply_iou(
                    ctx,
                    locked_rate,
                    &amount,
                    currency,
                    issuer,
                    &escrow_owner,
                    &dest_id,
                    dest_id == tx_acct,
                )?;
                if !ter.is_tes_success() {
                    return Ok(ter);
                }
            }
            STAmount::Mpt {
                value,
                mpt_id,
                negative: false,
            } => {
                if !ctx.view.rules().enabled(&feature_ids::TOKEN_ESCROW) {
                    return Ok(TER::TemDisabled);
                }
                let locked_rate = match escrow.get_u32(&sf::TRANSFER_RATE) {
                    Some(r) if r != 0 => r,
                    _ => QUALITY_ONE,
                };
                let ter = escrow_unlock_apply_mpt(
                    ctx,
                    locked_rate,
                    value,
                    mpt_id,
                    &amount,
                    &escrow_owner,
                    &dest_id,
                    dest_id == tx_acct,
                )?;
                if !ter.is_tes_success() {
                    return Ok(ter);
                }
            }
            _ => {
                return Err(TxEngineError::CorruptLedgerState(
                    "invalid negative escrow amount".to_string(),
                ));
            }
        }
        if let Some(latest_dest) = ctx.view.peek(&dest_k)? {
            ctx.view.update(dest_k.key, latest_dest)?;
        }

        // Update destination Balance BEFORE adjusting owner count so self-escrows do not clobber Balance.
        if !recycle_reserve {
            crate::tx::sponsor::decrease_owner_count_for_object(
                ctx.view,
                &escrow_owner,
                &escrow,
                reserve_n,
            )?;
        }
        ctx.view.erase(escrow_k.key, escrow)?;

        Ok(TER::TesSuccess)
    }
}

// ============================================================================
// EscrowCancel (ttESCROW_CANCEL = 4)
// ============================================================================

/// `EscrowCancel` (`ttESCROW_CANCEL = 4`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct EscrowCancel;

impl Transactor for EscrowCancel {
    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.tx.get_account(&sf::OWNER).is_none() || ctx.tx.get_u32(&sf::OFFER_SEQUENCE).is_none()
        {
            return TER::TemMalformed;
        }
        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        if ctx.view.rules().enabled(&feature_ids::TOKEN_ESCROW) {
            let Some(owner) = ctx.tx.get_account(&sf::OWNER) else {
                return TER::TemMalformed;
            };
            let Some(offer_seq) = ctx.tx.get_u32(&sf::OFFER_SEQUENCE) else {
                return TER::TemMalformed;
            };
            let Ok(Some(escrow)) = ctx.view.read(&Keylet::escrow(&owner, offer_seq)) else {
                return TER::TecNoTarget;
            };
            if let (Some(account), Some(amount)) = (
                escrow.get_account(&sf::ACCOUNT),
                escrow.get_amount(&sf::AMOUNT),
            ) {
                if !matches!(amount, STAmount::Xrp { .. }) {
                    match escrow_unlock_preclaim(ctx.view, &account, &amount, false) {
                        Ok(ter) if !ter.is_tes_success() => return ter,
                        Err(_) => return TER::TecInternal,
                        _ => {}
                    }
                }
            }
        }
        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let owner = ctx
            .tx
            .get_account(&sf::OWNER)
            .ok_or(TxEngineError::MissingField("Owner"))?;
        let offer_seq = ctx
            .tx
            .get_u32(&sf::OFFER_SEQUENCE)
            .ok_or(TxEngineError::MissingField("OfferSequence"))?;

        let escrow_k = Keylet::escrow(&owner, offer_seq);
        let Some(escrow) = ctx.view.peek(&escrow_k)? else {
            return Ok(TER::TecNoTarget);
        };

        let Some(cancel_after) = escrow.get_u32(&sf::CANCEL_AFTER) else {
            return Ok(TER::TecNoPermission);
        };
        if !is_after(ctx.view.parent_close_time(), cancel_after) {
            return Ok(TER::TecNoPermission);
        }

        let escrow_owner = escrow
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let owner_node = escrow.get_u64(&sf::OWNER_NODE).unwrap_or(0);
        if !owner_dir_remove(ctx.view, &escrow_owner, owner_node, &escrow_k.key, true)? {
            return Ok(TER::TefBadLedger);
        }
        if let Some(dest_node) = escrow.get_u64(&sf::DESTINATION_NODE) {
            let dest_id = escrow
                .get_account(&sf::DESTINATION)
                .ok_or(TxEngineError::MissingField("Destination"))?;
            if !owner_dir_remove(ctx.view, &dest_id, dest_node, &escrow_k.key, true)? {
                return Ok(TER::TefBadLedger);
            }
        }

        let Some(amount) = escrow.get_amount(&sf::AMOUNT) else {
            return Err(TxEngineError::CorruptLedgerState(
                "missing escrow amount".to_string(),
            ));
        };
        if let Some(issuer_node) = escrow.get_u64(&sf::ISSUER_NODE) {
            let issuer = match amount {
                STAmount::Iou { issuer, .. } => Some(issuer),
                STAmount::Mpt { mpt_id, .. } => Some(AccountId::from_slice(&mpt_id[4..24])?),
                STAmount::Xrp { .. } => None,
            };
            if let Some(issuer) = issuer {
                if !owner_dir_remove(ctx.view, &issuer, issuer_node, &escrow_k.key, true)? {
                    return Ok(TER::TefBadLedger);
                }
            }
        }

        let reserve_n = escrow_owner_count(escrow.get_vl(&sf::BYTECODE));
        let recycle_reserve = ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0);
        if recycle_reserve {
            crate::tx::sponsor::decrease_owner_count_for_object(
                ctx.view,
                &escrow_owner,
                &escrow,
                reserve_n,
            )?;
        }

        match amount {
            STAmount::Xrp {
                drops: amount_drops,
                negative: false,
            } => {
                let owner_k = Keylet::account(&escrow_owner);
                let Some(mut owner_sle) = ctx.view.peek(&owner_k)? else {
                    return Ok(TER::TefBadLedger);
                };
                let cur_bal = match owner_sle.get_amount(&sf::BALANCE) {
                    Some(STAmount::Xrp { drops, negative }) if !negative => drops,
                    _ => 0,
                };
                owner_sle.set_amount(
                    sf::BALANCE,
                    STAmount::xrp(cur_bal.saturating_add(amount_drops))?,
                )?;
                ctx.view.update(owner_k.key, owner_sle)?;
            }
            STAmount::Iou {
                currency, issuer, ..
            } => {
                if !ctx.view.rules().enabled(&feature_ids::TOKEN_ESCROW) {
                    return Ok(TER::TemDisabled);
                }
                let tx_acct = ctx
                    .tx
                    .get_account(&sf::ACCOUNT)
                    .ok_or(TxEngineError::MissingField("Account"))?;
                let ter = escrow_unlock_apply_iou(
                    ctx,
                    QUALITY_ONE,
                    &amount,
                    currency,
                    issuer,
                    &escrow_owner,
                    &escrow_owner,
                    escrow_owner == tx_acct,
                )?;
                if !ter.is_tes_success() {
                    return Ok(ter);
                }
            }
            STAmount::Mpt {
                value,
                mpt_id,
                negative: false,
            } => {
                if !ctx.view.rules().enabled(&feature_ids::TOKEN_ESCROW) {
                    return Ok(TER::TemDisabled);
                }
                let tx_acct = ctx
                    .tx
                    .get_account(&sf::ACCOUNT)
                    .ok_or(TxEngineError::MissingField("Account"))?;
                let ter = escrow_unlock_apply_mpt(
                    ctx,
                    QUALITY_ONE,
                    value,
                    mpt_id,
                    &amount,
                    &escrow_owner,
                    &escrow_owner,
                    escrow_owner == tx_acct,
                )?;
                if !ter.is_tes_success() {
                    return Ok(ter);
                }
            }
            _ => {
                return Err(TxEngineError::CorruptLedgerState(
                    "invalid negative escrow amount".to_string(),
                ));
            }
        }

        if !recycle_reserve {
            crate::tx::sponsor::decrease_owner_count_for_object(
                ctx.view,
                &escrow_owner,
                &escrow,
                reserve_n,
            )?;
        }
        ctx.view.erase(escrow_k.key, escrow)?;

        Ok(TER::TesSuccess)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_matches_nist_and_rippled_vectors() {
        assert_eq!(
            hex::encode_upper(sha256(b"")),
            "E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"
        );
        assert_eq!(
            hex::encode_upper(sha256(b"abc")),
            "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"
        );
        assert_eq!(
            hex::encode_upper(sha256(b"aaa")),
            "9834876DCFB05CB167A5C24953EBA58C4AC89B1ADF57F28F2F9D09AF107EE8F0"
        );
        assert_eq!(
            hex::encode_upper(sha256(b"nikb")),
            "6E4C714530C0A4268B3FA63B1B606F2D264A2D857BE8A09C1DFD570D15858BD4"
        );
        // 55, 56, 64 byte block-padding boundary checks against known SHA-256 outputs.
        assert_eq!(
            hex::encode_upper(sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248D6A61D20638B8E5C026930C3E6039A33CE45964FF2167F6ECEDD419DB06C1"
        );
    }

    #[test]
    fn preimage_sha256_rippled_test_vectors() {
        let fb1 = hex::decode("A0028000").unwrap();
        let cb1 = hex::decode(
            "A0258020E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855810100",
        )
        .unwrap();

        let fb2 = hex::decode("A0058003616161").unwrap();
        let cb2 = hex::decode(
            "A02580209834876DCFB05CB167A5C24953EBA58C4AC89B1ADF57F28F2F9D09AF107EE8F0810103",
        )
        .unwrap();

        let fb3 = hex::decode("A00680046E696B62").unwrap();
        let cb3 = hex::decode(
            "A02580206E4C714530C0A4268B3FA63B1B606F2D264A2D857BE8A09C1DFD570D15858BD4810104",
        )
        .unwrap();

        assert!(check_condition(&fb1, &cb1));
        assert!(check_condition(&fb2, &cb2));
        assert!(check_condition(&fb3, &cb3));

        assert!(!check_condition(&fb1, &cb2));
        assert!(!check_condition(&fb2, &cb1));
        assert!(!check_condition(&fb3, &cb2));
    }

    #[test]
    fn der_condition_and_fulfillment_boundary_and_malformed_cases() {
        // Max 128-byte preimage succeeds.
        let max_preimage = vec![0x42u8; K_MAX_PREIMAGE_LENGTH];
        let digest = sha256(&max_preimage);
        let mut cond_128 = vec![0xA0, 0x25, 0x80, 0x20];
        cond_128.extend_from_slice(&digest);
        cond_128.extend_from_slice(&[0x81, 0x01, 0x80]); // wait: 0x80 has high bit set in DER unsigned int!
                                                         // In DER, 128 requires 2 bytes: [0x00, 0x80] (because bit 7 of 0x80 would look negative!).
        assert_eq!(parse_condition(&cond_128), Err(DerError::MalformedEncoding));

        let mut cond_128_valid = vec![0xA0, 0x26, 0x80, 0x20];
        cond_128_valid.extend_from_slice(&digest);
        cond_128_valid.extend_from_slice(&[0x81, 0x02, 0x00, 0x80]);

        let mut fulf_128 = vec![0xA0, 0x81, 0x83, 0x80, 0x81, 0x80];
        fulf_128.extend_from_slice(&max_preimage);
        assert!(check_condition(&fulf_128, &cond_128_valid));

        // 129-byte cost exceeds kMaxPreimageLength.
        let mut cond_129 = vec![0xA0, 0x26, 0x80, 0x20];
        cond_129.extend_from_slice(&digest);
        cond_129.extend_from_slice(&[0x81, 0x02, 0x00, 0x81]);
        assert_eq!(parse_condition(&cond_129), Err(DerError::PreimageTooLong));

        // 129-byte preimage fulfillment exceeds kMaxPreimageLength.
        let mut fulf_129 = vec![0xA0, 0x81, 0x84, 0x80, 0x81, 0x81];
        fulf_129.extend_from_slice(&[0x42u8; 129]);
        assert_eq!(parse_fulfillment(&fulf_129), Err(DerError::PreimageTooLong));

        // Empty buffers & unsupported type 2 (ThresholdSha256).
        assert_eq!(parse_condition(&[]), Err(DerError::BufferEmpty));
        assert_eq!(parse_fulfillment(&[]), Err(DerError::BufferEmpty));
        assert_eq!(
            parse_condition(&[0xA2, 0x02, 0x80, 0x00]),
            Err(DerError::UnsupportedType)
        );
        assert_eq!(
            parse_fulfillment(&[0xA2, 0x02, 0x80, 0x00]),
            Err(DerError::UnsupportedType)
        );
        // Unknown type 5.
        assert_eq!(
            parse_condition(&[0xA5, 0x02, 0x80, 0x00]),
            Err(DerError::UnknownType)
        );
        // Trailing garbage in condition & overfull fulfillment.
        let mut cb3_garb = hex::decode(
            "A02580206E4C714530C0A4268B3FA63B1B606F2D264A2D857BE8A09C1DFD570D15858BD4810104",
        )
        .unwrap();
        cb3_garb.push(0x00);
        assert_eq!(parse_condition(&cb3_garb), Err(DerError::TrailingGarbage));

        let mut fb3_over = hex::decode("A00680046E696B62").unwrap();
        fb3_over.push(0x00);
        assert_eq!(parse_fulfillment(&fb3_over), Err(DerError::BufferOverfull));
    }

    #[test]
    fn escrow_bytecode_reserve_matches_rippled() {
        assert_eq!(escrow_owner_count(None), 1);
        assert_eq!(escrow_owner_count(Some(&[])), 1);
        assert_eq!(escrow_owner_count(Some(&[0; 500])), 1);
        assert_eq!(escrow_owner_count(Some(&[0; 501])), 2);
        assert_eq!(escrow_owner_count(Some(&[0; 1000])), 2);
    }

    mod token_escrow_parity {
        use super::*;
        use crate::amendments::Rules;
        use crate::apply_transaction;
        use crate::fees::FeeSettings;
        use crate::flags::{
            ApplyFlags, LSF_MPT_AUTHORIZED, LSF_MPT_CAN_LOCK, LSF_MPT_CAN_TRANSFER, LSF_MPT_LOCKED,
            LSF_MPT_REQUIRE_AUTH, LSF_REQUIRE_AUTH,
        };
        use crate::helpers::create_account_root;
        use crate::view::{OpenView, Sandbox};
        use xrpl_codec::{sign_transaction, TransactionType};
        use xrpl_crypto::{KeyType, PublicKey, SecretKey, Seed};

        const XRP: u64 = 1_000_000;

        fn kp(b: u8) -> (PublicKey, SecretKey, AccountId) {
            let (apk, ask) = Seed::from_bytes([b; 16])
                .derive_account_keypair(KeyType::Secp256k1)
                .unwrap();
            let id = apk.account_id();
            (apk.0, ask.as_secret_key().clone(), id)
        }

        fn make_rules() -> Rules {
            Rules::from_ids([
                feature_ids::TOKEN_ESCROW,
                feature_ids::FIX_TOKEN_ESCROW_V1,
                feature_ids::MP_TOKENS_V1,
            ])
        }

        fn make_view(accts: &[(AccountId, u64)], close_time: u32) -> OpenView {
            let mut v = OpenView::genesis(make_rules(), FeeSettings::default(), false);
            for &(id, bal) in accts {
                let sle = create_account_root(id, bal, 1).unwrap();
                v.raw_insert(Keylet::account(&id).key, &sle).unwrap();
            }
            v.header_mut().parent_close_time = close_time;
            v.header_mut().ledger_seq = 2;
            v
        }

        fn modify_sle(v: &mut OpenView, k: &Keylet, f: impl FnOnce(&mut STObject)) {
            let mut sle = v.read(k).unwrap().unwrap();
            f(&mut sle);
            v.raw_replace(k.key, &sle).unwrap();
        }

        fn run(v: &mut OpenView, mut tx: STObject, pk: &PublicKey, sk: &SecretKey) -> TER {
            sign_transaction(&mut tx, pk, sk).unwrap();
            apply_transaction(v, tx, ApplyFlags::NONE).unwrap().ter
        }

        fn tx_base(tt: TransactionType, sender: AccountId, seq: u32) -> STObject {
            let mut tx = STObject::new();
            tx.set_u16(sf::TRANSACTION_TYPE, tt.as_u16()).unwrap();
            tx.set_account(sf::ACCOUNT, sender).unwrap();
            tx.set_u32(sf::SEQUENCE, seq).unwrap();
            tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
            tx
        }

        fn setup_iou_line(
            v: &mut OpenView,
            issuer: AccountId,
            holder: AccountId,
            currency: Currency,
            limit: u64,
            balance: u64,
            auth: bool,
        ) {
            let lim = STAmount::iou_from_u64(limit, 0, false, currency, holder).unwrap();
            let zero = STAmount::zero_iou(currency, AccountId::NO_ACCOUNT).unwrap();
            let mut sb = Sandbox::new(v, ApplyFlags::NONE);
            let ter = trust_create_sponsored(
                &mut sb,
                &TrustCreateParams {
                    src: issuer,
                    dst: holder,
                    currency,
                    balance: zero,
                    limit: lim,
                    auth: false,
                    no_ripple: false,
                    freeze: false,
                    deep_freeze: false,
                    quality_in: 0,
                    quality_out: 0,
                },
                None,
            )
            .unwrap();
            assert_eq!(ter, TER::TesSuccess);
            if auth {
                let k = Keylet::ripple_state(&holder, &issuer, &currency);
                let mut sle = sb.peek(&k).unwrap().unwrap();
                let flag = if holder > issuer {
                    crate::flags::LSF_LOW_AUTH
                } else {
                    crate::flags::LSF_HIGH_AUTH
                };
                sle.set_u32(sf::FLAGS, sle.get_u32(&sf::FLAGS).unwrap_or(0) | flag)
                    .unwrap();
                sb.update(k.key, sle).unwrap();
            }
            if balance > 0 {
                let amt = STAmount::iou_from_u64(balance, 0, false, currency, issuer).unwrap();
                assert_eq!(
                    ripple_credit(&mut sb, &issuer, &holder, &amt).unwrap(),
                    TER::TesSuccess
                );
            }
            let commit = sb.into_commit();
            let mut tx_id = [0u8; 32];
            tx_id[..20].copy_from_slice(holder.as_bytes());
            commit
                .apply_to_open_view(
                    v,
                    &STObject::new(),
                    xrpl_crypto::Hash256(tx_id),
                    TER::TesSuccess,
                    None,
                )
                .unwrap();
        }

        #[test]
        fn iou_create_stores_rate_for_issuer_dest_and_preclaim_checks() {
            let (_, _, issuer) = kp(1);
            let (alice_pk, alice_sk, alice) = kp(2);
            let (_, _, bob) = kp(3);
            let usd = Currency::from_iso("USD").unwrap();
            let mut v = make_view(
                &[(issuer, 100 * XRP), (alice, 100 * XRP), (bob, 100 * XRP)],
                10,
            );

            // Set lsfAllowTrustLineLocking + TransferRate = 1.1 on issuer.
            modify_sle(&mut v, &Keylet::account(&issuer), |iss| {
                iss.set_u32(sf::FLAGS, LSF_ALLOW_TRUST_LINE_LOCKING)
                    .unwrap();
                iss.set_u32(sf::TRANSFER_RATE, 1_100_000_000).unwrap();
            });

            setup_iou_line(&mut v, issuer, alice, usd, 1000, 100, false);

            // EscrowCreate with Destination == issuer still stores sfTransferRate.
            let mut tx = tx_base(TransactionType::EscrowCreate, alice, 1);
            tx.set_account(sf::DESTINATION, issuer).unwrap();
            tx.set_amount(
                sf::AMOUNT,
                STAmount::iou_from_u64(10, 0, false, usd, issuer).unwrap(),
            )
            .unwrap();
            tx.set_u32(sf::FINISH_AFTER, 20).unwrap();
            assert_eq!(run(&mut v, tx, &alice_pk, &alice_sk), TER::TesSuccess);
            let esc = v.read(&Keylet::escrow(&alice, 1)).unwrap().unwrap();
            assert_eq!(esc.get_u32(&sf::TRANSFER_RATE), Some(1_100_000_000));

            // Precision loss in preclaim (balance 1e17, lock 1 -> tecPRECISION_LOSS).
            modify_sle(&mut v, &Keylet::ripple_state(&alice, &issuer, &usd), |tl| {
                let big = STAmount::iou_from_u64(
                    1_000_000_000_000_000,
                    2,
                    false,
                    usd,
                    AccountId::NO_ACCOUNT,
                )
                .unwrap();
                let signed = if issuer > alice { big } else { big.neg() };
                tl.set_amount(sf::BALANCE, signed).unwrap();
            });

            let mut tx_prec = tx_base(TransactionType::EscrowCreate, alice, 2);
            tx_prec.set_account(sf::DESTINATION, bob).unwrap();
            tx_prec
                .set_amount(
                    sf::AMOUNT,
                    STAmount::iou_from_u64(1, 0, false, usd, issuer).unwrap(),
                )
                .unwrap();
            tx_prec.set_u32(sf::FINISH_AFTER, 5).unwrap(); // expired, but preclaim runs first!
            assert_eq!(
                run(&mut v, tx_prec, &alice_pk, &alice_sk),
                TER::TecPrecisionLoss
            );

            // RequireAuth on issuer: unauthorized source fails in preclaim before time check.
            modify_sle(&mut v, &Keylet::account(&issuer), |iss| {
                iss.set_u32(sf::FLAGS, LSF_ALLOW_TRUST_LINE_LOCKING | LSF_REQUIRE_AUTH)
                    .unwrap();
            });

            let mut tx_auth = tx_base(TransactionType::EscrowCreate, alice, 3);
            tx_auth.set_account(sf::DESTINATION, bob).unwrap();
            tx_auth
                .set_amount(
                    sf::AMOUNT,
                    STAmount::iou_from_u64(10, 0, false, usd, issuer).unwrap(),
                )
                .unwrap();
            tx_auth.set_u32(sf::FINISH_AFTER, 5).unwrap(); // expired, but preclaim wins
            assert_eq!(run(&mut v, tx_auth, &alice_pk, &alice_sk), TER::TecNoAuth);
        }

        #[test]
        fn iou_unlock_line_limit_submitter_min_rate_and_cancel_auth() {
            let (_, _, issuer) = kp(1);
            let (alice_pk, alice_sk, alice) = kp(2);
            let (bob_pk, bob_sk, bob) = kp(3);
            let (carol_pk, carol_sk, carol) = kp(4);
            let usd = Currency::from_iso("USD").unwrap();
            let mut v = make_view(
                &[
                    (issuer, 100 * XRP),
                    (alice, 100 * XRP),
                    (bob, 100 * XRP),
                    (carol, 100 * XRP),
                ],
                10,
            );
            modify_sle(&mut v, &Keylet::account(&issuer), |iss| {
                iss.set_u32(sf::FLAGS, LSF_ALLOW_TRUST_LINE_LOCKING)
                    .unwrap();
                iss.set_u32(sf::TRANSFER_RATE, 1_200_000_000).unwrap(); // 20% at create
            });

            setup_iou_line(&mut v, issuer, alice, usd, 1000, 500, false);

            // Create escrow of 100 USD to bob (who has no trustline yet).
            let mut create = tx_base(TransactionType::EscrowCreate, alice, 1);
            create.set_account(sf::DESTINATION, bob).unwrap();
            create
                .set_amount(
                    sf::AMOUNT,
                    STAmount::iou_from_u64(100, 0, false, usd, issuer).unwrap(),
                )
                .unwrap();
            create.set_u32(sf::FINISH_AFTER, 20).unwrap();
            create.set_u32(sf::CANCEL_AFTER, 40).unwrap();
            assert_eq!(run(&mut v, create, &alice_pk, &alice_sk), TER::TesSuccess);

            v.header_mut().parent_close_time = 25;

            // Lower issuer TransferRate to 1.10 before finish; min(1.20, 1.10) = 1.10 must apply.
            modify_sle(&mut v, &Keylet::account(&issuer), |iss| {
                iss.set_u32(sf::TRANSFER_RATE, 1_100_000_000).unwrap();
            });

            // Third party (carol) cannot auto-create bob's trustline -> TecNoLine.
            let mut fin_carol = tx_base(TransactionType::EscrowFinish, carol, 1);
            fin_carol.set_account(sf::OWNER, alice).unwrap();
            fin_carol.set_u32(sf::OFFER_SEQUENCE, 1).unwrap();
            assert_eq!(run(&mut v, fin_carol, &carol_pk, &carol_sk), TER::TecNoLine);

            // Give bob a trustline with limit 50 (< delivered ~90.909) -> third party gets TecLimitExceeded.
            setup_iou_line(&mut v, issuer, bob, usd, 50, 0, false);
            let mut fin_carol2 = tx_base(TransactionType::EscrowFinish, carol, 2);
            fin_carol2.set_account(sf::OWNER, alice).unwrap();
            fin_carol2.set_u32(sf::OFFER_SEQUENCE, 1).unwrap();
            assert_eq!(
                run(&mut v, fin_carol2, &carol_pk, &carol_sk),
                TER::TecLimitExceeded
            );

            // Bob self-submitting bypasses line limit (createAsset == true) and receives 100 / 1.10 (rounded up).
            let mut fin_bob = tx_base(TransactionType::EscrowFinish, bob, 1);
            fin_bob.set_account(sf::OWNER, alice).unwrap();
            fin_bob.set_u32(sf::OFFER_SEQUENCE, 1).unwrap();
            assert_eq!(run(&mut v, fin_bob, &bob_pk, &bob_sk), TER::TesSuccess);

            let amt100 = STAmount::iou_from_u64(100, 0, false, usd, issuer).unwrap();
            let q = divide_rate(&amt100, 1_100_000_000, true).unwrap();
            let expected = amt100.sub(&amt100.sub(&q).unwrap()).unwrap();
            let bob_bal =
                lending_assets::account_holds(&v, &bob, &amt100.issue(), false, false, false)
                    .unwrap();
            assert_eq!(bob_bal, expected);

            // Create a second escrow and revoke owner auth via lsfRequireAuth -> EscrowCancel returns TecNoAuth.
            let mut create2 = tx_base(TransactionType::EscrowCreate, alice, 2);
            create2.set_account(sf::DESTINATION, bob).unwrap();
            create2
                .set_amount(
                    sf::AMOUNT,
                    STAmount::iou_from_u64(10, 0, false, usd, issuer).unwrap(),
                )
                .unwrap();
            create2.set_u32(sf::FINISH_AFTER, 30).unwrap();
            create2.set_u32(sf::CANCEL_AFTER, 50).unwrap();
            assert_eq!(run(&mut v, create2, &alice_pk, &alice_sk), TER::TesSuccess);

            modify_sle(&mut v, &Keylet::account(&issuer), |iss| {
                iss.set_u32(sf::FLAGS, LSF_ALLOW_TRUST_LINE_LOCKING | LSF_REQUIRE_AUTH)
                    .unwrap();
            });

            v.header_mut().parent_close_time = 60;
            let mut cancel = tx_base(TransactionType::EscrowCancel, alice, 3);
            cancel.set_account(sf::OWNER, alice).unwrap();
            cancel.set_u32(sf::OFFER_SEQUENCE, 2).unwrap();
            assert_eq!(run(&mut v, cancel, &alice_pk, &alice_sk), TER::TecNoAuth);
        }

        #[test]
        fn mpt_create_can_transfer_finish_rate_and_owner_lock() {
            let (_, _, issuer) = kp(1);
            let (alice_pk, alice_sk, alice) = kp(2);
            let (bob_pk, bob_sk, bob) = kp(3);
            let mut v = make_view(
                &[(issuer, 100 * XRP), (alice, 100 * XRP), (bob, 100 * XRP)],
                10,
            );

            let mut mpt_id = [0u8; 24];
            mpt_id[0..4].copy_from_slice(&1u32.to_be_bytes());
            mpt_id[4..24].copy_from_slice(issuer.as_bytes());
            let iss_k = Keylet::mptoken_issuance(&mpt_id);
            let mut iss_sle = STObject::new();
            iss_sle
                .set_u16(
                    sf::LEDGER_ENTRY_TYPE,
                    LedgerEntryType::MPTokenIssuance.as_u16(),
                )
                .unwrap();
            iss_sle.set_account(sf::ISSUER, issuer).unwrap();
            iss_sle.set_u32(sf::SEQUENCE, 1).unwrap();
            iss_sle.set_u16(sf::TRANSFER_FEE, 10_000).unwrap(); // 10% -> rate 1.10
            iss_sle.set_u64(sf::OUTSTANDING_AMOUNT, 1000).unwrap();
            iss_sle
                .set_u32(sf::FLAGS, LSF_MPT_CAN_ESCROW | LSF_MPT_CAN_LOCK)
                .unwrap(); // no CAN_TRANSFER yet
            v.raw_insert(iss_k.key, &iss_sle).unwrap();

            for (holder, bal, flags) in [(alice, 1000u64, 0u32), (bob, 0u64, 0u32)] {
                let tok_k = Keylet::mptoken(&iss_k.key, &holder);
                let mut tok = STObject::new();
                tok.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::MPToken.as_u16())
                    .unwrap();
                tok.set_account(sf::ACCOUNT, holder).unwrap();
                tok.set_h192(sf::MPTOKEN_ISSUANCE_ID, xrpl_codec::Hash192(mpt_id))
                    .unwrap();
                tok.set_u32(sf::FLAGS, flags).unwrap();
                if bal > 0 {
                    tok.set_u64(sf::MPT_AMOUNT, bal).unwrap();
                }
                v.raw_insert(tok_k.key, &tok).unwrap();
            }

            // Without LSF_MPT_CAN_TRANSFER, alice -> bob fails in preclaim with TecNoAuth.
            let mut tx = tx_base(TransactionType::EscrowCreate, alice, 1);
            tx.set_account(sf::DESTINATION, bob).unwrap();
            tx.set_amount(sf::AMOUNT, STAmount::mpt(110, false, mpt_id).unwrap())
                .unwrap();
            tx.set_u32(sf::FINISH_AFTER, 20).unwrap();
            assert_eq!(
                run(&mut v, tx.clone(), &alice_pk, &alice_sk),
                TER::TecNoAuth
            );

            // Enable LSF_MPT_CAN_TRANSFER and create escrow of 110 MPT.
            modify_sle(&mut v, &iss_k, |iss_sle| {
                iss_sle
                    .set_u32(
                        sf::FLAGS,
                        LSF_MPT_CAN_ESCROW | LSF_MPT_CAN_LOCK | LSF_MPT_CAN_TRANSFER,
                    )
                    .unwrap();
            });
            tx.set_u32(sf::SEQUENCE, 2).unwrap();
            assert_eq!(run(&mut v, tx, &alice_pk, &alice_sk), TER::TesSuccess);

            // Enable RequireAuth on issuance -> finish fails in preclaim with TecNoAuth even BEFORE FinishAfter!
            modify_sle(&mut v, &iss_k, |iss_sle| {
                iss_sle
                    .set_u32(
                        sf::FLAGS,
                        LSF_MPT_CAN_ESCROW
                            | LSF_MPT_CAN_LOCK
                            | LSF_MPT_CAN_TRANSFER
                            | LSF_MPT_REQUIRE_AUTH,
                    )
                    .unwrap();
            });

            let mut fin_early = tx_base(TransactionType::EscrowFinish, bob, 1);
            fin_early.set_account(sf::OWNER, alice).unwrap();
            fin_early.set_u32(sf::OFFER_SEQUENCE, 2).unwrap();
            assert_eq!(run(&mut v, fin_early, &bob_pk, &bob_sk), TER::TecNoAuth);

            // Authorize bob AND individually lock alice's MPToken (owner lock must NOT block finish!).
            let bob_tok_k = Keylet::mptoken(&iss_k.key, &bob);
            modify_sle(&mut v, &bob_tok_k, |tok| {
                tok.set_u32(sf::FLAGS, LSF_MPT_AUTHORIZED).unwrap();
            });
            let alice_tok_k = Keylet::mptoken(&iss_k.key, &alice);
            modify_sle(&mut v, &alice_tok_k, |tok| {
                tok.set_u32(sf::FLAGS, LSF_MPT_LOCKED).unwrap();
            });

            v.header_mut().parent_close_time = 25;
            let mut fin = tx_base(TransactionType::EscrowFinish, bob, 2);
            fin.set_account(sf::OWNER, alice).unwrap();
            fin.set_u32(sf::OFFER_SEQUENCE, 2).unwrap();
            assert_eq!(run(&mut v, fin, &bob_pk, &bob_sk), TER::TesSuccess);

            // 110 / 1.10 = 100 delivered to bob; 10 fee burned from OutstandingAmount (1000 -> 990).
            let bob_tok = v.read(&bob_tok_k).unwrap().unwrap();
            assert_eq!(bob_tok.get_u64(&sf::MPT_AMOUNT), Some(100));
            let iss_sle = v.read(&iss_k).unwrap().unwrap();
            assert_eq!(iss_sle.get_u64(&sf::OUTSTANDING_AMOUNT), Some(990));
            assert_eq!(iss_sle.get_u64(&sf::LOCKED_AMOUNT), None);
        }

        #[test]
        fn smart_escrow_finish_fails_closed_without_releasing_funds() {
            let (alice_pk, alice_sk, alice) = kp(0x51);
            let (bob_pk, bob_sk, bob) = kp(0x52);

            let mut rules = make_rules();
            rules.enable(feature_ids::SMART_ESCROW);
            let mut v = OpenView::genesis(rules, FeeSettings::default(), false);
            v.header_mut().parent_close_time = 10;
            v.raw_insert(
                Keylet::account(&alice).key,
                &create_account_root(alice, 500_000_000, 1).unwrap(),
            )
            .unwrap();
            v.raw_insert(
                Keylet::account(&bob).key,
                &create_account_root(bob, 50_000_000, 1).unwrap(),
            )
            .unwrap();

            // Bytecode without CancelAfter must fail preflight with TemBadExpiration.
            let mut no_cancel = tx_base(TransactionType::EscrowCreate, alice, 1);
            no_cancel.set_account(sf::DESTINATION, bob).unwrap();
            no_cancel
                .set_amount(sf::AMOUNT, STAmount::xrp(10_000_000).unwrap())
                .unwrap();
            no_cancel.set_u32(sf::FINISH_AFTER, 20).unwrap();
            no_cancel
                .set_vl(sf::BYTECODE, vec![0x00, 0x61, 0x73, 0x6d])
                .unwrap();
            assert_eq!(
                run(&mut v, no_cancel, &alice_pk, &alice_sk),
                TER::TemBadExpiration
            );

            // Create a SmartEscrow with stored bytecode, CancelAfter, and Data.
            let mut create = tx_base(TransactionType::EscrowCreate, alice, 1);
            create.set_account(sf::DESTINATION, bob).unwrap();
            create
                .set_amount(sf::AMOUNT, STAmount::xrp(10_000_000).unwrap())
                .unwrap();
            create.set_u32(sf::FINISH_AFTER, 20).unwrap();
            create.set_u32(sf::CANCEL_AFTER, 100).unwrap();
            create
                .set_vl(sf::BYTECODE, vec![0x00, 0x61, 0x73, 0x6d])
                .unwrap();
            create.set_vl(sf::DATA, vec![0x01, 0x02]).unwrap();
            assert_eq!(run(&mut v, create, &alice_pk, &alice_sk), TER::TesSuccess);

            let escrow_k = Keylet::escrow(&alice, 1);
            let created = v.read(&escrow_k).unwrap().unwrap();
            assert_eq!(created.get_vl(&sf::DATA), Some(&[0x01, 0x02][..]));

            // Advance past FinishAfter and attempt EscrowFinish:
            // Without Gas -> TefBytecodeNotIncluded.
            v.header_mut().parent_close_time = 25;
            let mut fin_no_gas = tx_base(TransactionType::EscrowFinish, bob, 1);
            fin_no_gas.set_account(sf::OWNER, alice).unwrap();
            fin_no_gas.set_u32(sf::OFFER_SEQUENCE, 1).unwrap();
            assert_eq!(
                run(&mut v, fin_no_gas, &bob_pk, &bob_sk),
                TER::TefBytecodeNotIncluded
            );

            // With Gas -> fails closed with TecFailedProcessing without releasing funds.
            let mut fin = tx_base(TransactionType::EscrowFinish, bob, 1);
            fin.set_account(sf::OWNER, alice).unwrap();
            fin.set_u32(sf::OFFER_SEQUENCE, 1).unwrap();
            fin.set_u32(sf::GAS, 10_000).unwrap();
            fin.set_amount(sf::FEE, STAmount::xrp(20_000).unwrap())
                .unwrap();
            assert_eq!(run(&mut v, fin, &bob_pk, &bob_sk), TER::TecFailedProcessing);

            // Escrow must still exist and bob's balance must only have decreased by the fee.
            assert!(v.read(&escrow_k).unwrap().is_some());
            assert_eq!(
                read_account(&v, &bob)
                    .unwrap()
                    .unwrap()
                    .get_amount(&sf::BALANCE),
                Some(STAmount::xrp(50_000_000 - 20_000).unwrap())
            );
        }

        #[test]
        fn escrow_create_enforces_ledger_bytecode_size_limit_in_preclaim() {
            let (alice_pk, alice_sk, alice) = kp(0x53);
            let (_bob_pk, _bob_sk, bob) = kp(0x54);

            let mut rules = make_rules();
            rules.enable(feature_ids::SMART_ESCROW);
            let mut v = OpenView::genesis(rules, FeeSettings::default(), false);
            v.header_mut().parent_close_time = 10;
            v.raw_insert(
                Keylet::account(&alice).key,
                &create_account_root(alice, 500_000_000, 1).unwrap(),
            )
            .unwrap();
            v.raw_insert(
                Keylet::account(&bob).key,
                &create_account_root(bob, 50_000_000, 1).unwrap(),
            )
            .unwrap();

            // Without FeeSettings SLE, default limit is 100,000 bytes (rippled Fees.h).
            let mut over_default = tx_base(TransactionType::EscrowCreate, alice, 1);
            over_default.set_account(sf::DESTINATION, bob).unwrap();
            over_default
                .set_amount(sf::AMOUNT, STAmount::xrp(10_000_000).unwrap())
                .unwrap();
            over_default.set_u32(sf::FINISH_AFTER, 20).unwrap();
            over_default.set_u32(sf::CANCEL_AFTER, 100).unwrap();
            over_default
                .set_vl(sf::BYTECODE, vec![0xAB; 100_001])
                .unwrap();
            assert_eq!(
                run(&mut v, over_default, &alice_pk, &alice_sk),
                TER::TefExceedsLimit
            );

            // Configure FeeSettings SLE with BytecodeSizeLimit = 512.
            let mut fee_sle = FeeSettings::default().to_sle(true).unwrap();
            fee_sle.set_u32(sf::BYTECODE_SIZE_LIMIT, 512).unwrap();
            v.raw_insert(Keylet::fees().key, &fee_sle).unwrap();

            // > 200,000 bytes still fails preflight with TemMalformed.
            let mut too_big_preflight = tx_base(TransactionType::EscrowCreate, alice, 1);
            too_big_preflight.set_account(sf::DESTINATION, bob).unwrap();
            too_big_preflight
                .set_amount(sf::AMOUNT, STAmount::xrp(10_000_000).unwrap())
                .unwrap();
            too_big_preflight.set_u32(sf::FINISH_AFTER, 20).unwrap();
            too_big_preflight.set_u32(sf::CANCEL_AFTER, 100).unwrap();
            too_big_preflight
                .set_vl(sf::BYTECODE, vec![0xAB; 200_001])
                .unwrap();
            assert_eq!(
                run(&mut v, too_big_preflight, &alice_pk, &alice_sk),
                TER::TemMalformed
            );

            // 513 bytes passes preflight (<= 200,000) but fails preclaim against ledger's 512-byte limit.
            let mut over_limit = tx_base(TransactionType::EscrowCreate, alice, 1);
            over_limit.set_account(sf::DESTINATION, bob).unwrap();
            over_limit
                .set_amount(sf::AMOUNT, STAmount::xrp(10_000_000).unwrap())
                .unwrap();
            over_limit.set_u32(sf::FINISH_AFTER, 20).unwrap();
            over_limit.set_u32(sf::CANCEL_AFTER, 100).unwrap();
            over_limit.set_vl(sf::BYTECODE, vec![0xAB; 513]).unwrap();
            assert_eq!(
                run(&mut v, over_limit, &alice_pk, &alice_sk),
                TER::TefExceedsLimit
            );

            // 512 bytes (exact limit) succeeds.
            let mut at_limit = tx_base(TransactionType::EscrowCreate, alice, 1);
            at_limit.set_account(sf::DESTINATION, bob).unwrap();
            at_limit
                .set_amount(sf::AMOUNT, STAmount::xrp(10_000_000).unwrap())
                .unwrap();
            at_limit.set_u32(sf::FINISH_AFTER, 20).unwrap();
            at_limit.set_u32(sf::CANCEL_AFTER, 100).unwrap();
            at_limit.set_vl(sf::BYTECODE, vec![0xAB; 512]).unwrap();
            assert_eq!(run(&mut v, at_limit, &alice_pk, &alice_sk), TER::TesSuccess);
        }

        #[test]
        fn escrow_finish_rejects_unowned_or_unaccepted_credentials() {
            let (alice_pk, alice_sk, alice) = kp(0x55);
            let (_bob_pk, _bob_sk, bob) = kp(0x56);
            let (carol_pk, carol_sk, carol) = kp(0x57);
            let (_issuer_pk, _issuer_sk, issuer) = kp(0x58);

            let mut rules = make_rules();
            rules.enable(feature_ids::CREDENTIALS);
            let mut v = OpenView::genesis(rules, FeeSettings::default(), false);
            v.header_mut().parent_close_time = 10;
            for acct in [alice, bob, carol, issuer] {
                v.raw_insert(
                    Keylet::account(&acct).key,
                    &create_account_root(acct, 500_000_000, 1).unwrap(),
                )
                .unwrap();
            }

            // Create an ordinary escrow from alice -> bob.
            let mut create = tx_base(TransactionType::EscrowCreate, alice, 1);
            create.set_account(sf::DESTINATION, bob).unwrap();
            create
                .set_amount(sf::AMOUNT, STAmount::xrp(10_000_000).unwrap())
                .unwrap();
            create.set_u32(sf::FINISH_AFTER, 20).unwrap();
            assert_eq!(run(&mut v, create, &alice_pk, &alice_sk), TER::TesSuccess);

            // Insert a credential issued to alice (not carol) and accepted.
            let cred_type = b"KYC".to_vec();
            let cred_k = Keylet::credential(&alice, &issuer, &cred_type);
            let mut cred_sle = STObject::new();
            cred_sle
                .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Credential.as_u16())
                .unwrap();
            cred_sle
                .set_u32(sf::FLAGS, crate::flags::LSF_ACCEPTED)
                .unwrap();
            cred_sle.set_account(sf::SUBJECT, alice).unwrap();
            cred_sle.set_account(sf::ISSUER, issuer).unwrap();
            cred_sle.set_vl(sf::CREDENTIAL_TYPE, cred_type).unwrap();
            v.raw_insert(cred_k.key, &cred_sle).unwrap();

            // Carol attempts EscrowFinish passing Alice's credential -> must fail preclaim with TecBadCredentials.
            v.header_mut().parent_close_time = 25;
            let mut fin = tx_base(TransactionType::EscrowFinish, carol, 1);
            fin.set_account(sf::OWNER, alice).unwrap();
            fin.set_u32(sf::OFFER_SEQUENCE, 1).unwrap();
            fin.set_vector256(sf::CREDENTIAL_IDS, vec![cred_k.key])
                .unwrap();
            assert_eq!(
                run(&mut v, fin, &carol_pk, &carol_sk),
                TER::TecBadCredentials
            );
        }

        fn grant_reserve_sponsorship(
            v: &mut OpenView,
            sponsor: AccountId,
            sponsor_pk: &PublicKey,
            sponsor_sk: &SecretKey,
            sponsee: AccountId,
            count: i32,
        ) {
            let seq = v
                .read(&Keylet::account(&sponsor))
                .unwrap()
                .unwrap()
                .get_u32(&sf::SEQUENCE)
                .unwrap();
            let mut tx = tx_base(TransactionType::SponsorshipSet, sponsor, seq);
            tx.set_account(sf::SPONSEE, sponsee).unwrap();
            tx.set_i32(sf::REMAINING_OWNER_COUNT_DELTA, count).unwrap();
            assert_eq!(run(v, tx, sponsor_pk, sponsor_sk), TER::TesSuccess);
        }

        #[test]
        fn sponsored_escrow_finish_iou_sets_side_sponsor_and_adjusts_counts() {
            let (_issuer_pk, _issuer_sk, issuer) = kp(0x61);
            let (alice_pk, alice_sk, alice) = kp(0x62);
            let (bob_pk, bob_sk, bob) = kp(0x63);
            let (sponsor_pk, sponsor_sk, sponsor) = kp(0x64);

            let mut rules = make_rules();
            rules.enable(feature_ids::SPONSOR);
            let mut v = OpenView::genesis(rules, FeeSettings::default(), false);
            v.header_mut().parent_close_time = 10;
            v.header_mut().ledger_seq = 2;
            let base_res = v.fees().reserve_base_drops;
            let start = 200_000_000u64;
            for acct in [issuer, alice, bob, sponsor] {
                v.raw_insert(
                    Keylet::account(&acct).key,
                    &create_account_root(acct, start, 1).unwrap(),
                )
                .unwrap();
            }

            // Issuer enables TrustLine locking + DefaultRipple, funds Alice with 100 USD.
            modify_sle(&mut v, &Keylet::account(&issuer), |sle| {
                let f = sle.get_u32(&sf::FLAGS).unwrap_or(0);
                sle.set_u32(
                    sf::FLAGS,
                    f | crate::flags::LSF_ALLOW_TRUST_LINE_LOCKING | LSF_DEFAULT_RIPPLE,
                )
                .unwrap();
            });
            let usd = Currency::from_iso("USD").unwrap();
            setup_iou_line(&mut v, issuer, alice, usd, 1_000, 100, false);

            // Alice locks 25 USD in escrow for Bob (`finish_after = 20`).
            let mut create = tx_base(TransactionType::EscrowCreate, alice, 1);
            create.set_account(sf::DESTINATION, bob).unwrap();
            create
                .set_amount(
                    sf::AMOUNT,
                    STAmount::iou_from_u64(25, 0, false, usd, issuer).unwrap(),
                )
                .unwrap();
            create.set_u32(sf::FINISH_AFTER, 20).unwrap();
            assert_eq!(run(&mut v, create, &alice_pk, &alice_sk), TER::TesSuccess);

            // Clamp Bob to exact base reserve + 10 drops fee (cannot pay 1-object owner reserve himself).
            modify_sle(&mut v, &Keylet::account(&bob), |sle| {
                sle.set_amount(sf::BALANCE, STAmount::xrp(base_res + 10).unwrap())
                    .unwrap();
            });
            grant_reserve_sponsorship(&mut v, sponsor, &sponsor_pk, &sponsor_sk, bob, 1);

            v.header_mut().parent_close_time = 25;
            // Unsponsored EscrowFinish fails with TecNoLineInsufReserve.
            let mut fin_unspon = tx_base(TransactionType::EscrowFinish, bob, 1);
            fin_unspon.set_account(sf::OWNER, alice).unwrap();
            fin_unspon.set_u32(sf::OFFER_SEQUENCE, 1).unwrap();
            assert_eq!(
                run(&mut v, fin_unspon, &bob_pk, &bob_sk),
                TER::TecNoLineInsufReserve
            );

            // Sponsored EscrowFinish succeeds and records LOW_SPONSOR / HIGH_SPONSOR + counts.
            modify_sle(&mut v, &Keylet::account(&bob), |sle| {
                sle.set_amount(sf::BALANCE, STAmount::xrp(base_res + 10).unwrap())
                    .unwrap();
                sle.set_u32(sf::SEQUENCE, 1).unwrap();
            });
            let mut fin_spon = tx_base(TransactionType::EscrowFinish, bob, 1);
            fin_spon.set_account(sf::OWNER, alice).unwrap();
            fin_spon.set_u32(sf::OFFER_SEQUENCE, 1).unwrap();
            fin_spon.set_account(sf::SPONSOR, sponsor).unwrap();
            fin_spon
                .set_u32(sf::SPONSOR_FLAGS, crate::transactor::SPF_SPONSOR_RESERVE)
                .unwrap();
            assert_eq!(run(&mut v, fin_spon, &bob_pk, &bob_sk), TER::TesSuccess);

            let tl = v
                .read(&Keylet::ripple_state(&bob, &issuer, &usd))
                .unwrap()
                .unwrap();
            let sponsor_field = if bob < issuer {
                sf::LOW_SPONSOR
            } else {
                sf::HIGH_SPONSOR
            };
            assert_eq!(tl.get_account(&sponsor_field), Some(sponsor));
            let bob_sle = v.read(&Keylet::account(&bob)).unwrap().unwrap();
            assert_eq!(bob_sle.get_u32(&sf::OWNER_COUNT), Some(1));
            assert_eq!(bob_sle.get_u32(&sf::SPONSORED_OWNER_COUNT), Some(1));
            let spon_sle = v.read(&Keylet::account(&sponsor)).unwrap().unwrap();
            assert_eq!(spon_sle.get_u32(&sf::SPONSORING_OWNER_COUNT), Some(1));
            let sp_agree = v
                .read(&Keylet::sponsorship(&sponsor, &bob))
                .unwrap()
                .unwrap();
            assert!(!sp_agree.contains(&sf::REMAINING_OWNER_COUNT));
        }

        #[test]
        fn sponsored_escrow_finish_mpt_sets_sponsor_and_adjusts_counts() {
            let (issuer_pk, issuer_sk, issuer) = kp(0x71);
            let (alice_pk, alice_sk, alice) = kp(0x72);
            let (bob_pk, bob_sk, bob) = kp(0x73);
            let (sponsor_pk, sponsor_sk, sponsor) = kp(0x74);

            let mut rules = make_rules();
            rules.enable(feature_ids::SPONSOR);
            rules.enable(feature_ids::MP_TOKENS_V2);
            let mut v = OpenView::genesis(rules, FeeSettings::default(), false);
            v.header_mut().parent_close_time = 10;
            v.header_mut().ledger_seq = 2;
            let start = 200_000_000u64;
            for acct in [issuer, alice, bob, sponsor] {
                v.raw_insert(
                    Keylet::account(&acct).key,
                    &create_account_root(acct, start, 1).unwrap(),
                )
                .unwrap();
            }

            // Issuer creates transferable + escrowable MPTokenIssuance at seq 1.
            let mpt_id = Keylet::make_mpt_id(1, &issuer);
            let mut iss_tx = tx_base(TransactionType::MPTokenIssuanceCreate, issuer, 1);
            iss_tx
                .set_u32(
                    sf::FLAGS,
                    crate::flags::TF_MPT_CAN_ESCROW | crate::flags::TF_MPT_CAN_TRANSFER,
                )
                .unwrap();
            assert_eq!(run(&mut v, iss_tx, &issuer_pk, &issuer_sk), TER::TesSuccess);

            // Alice opts in and receives 500 MPT.
            let mut auth = tx_base(TransactionType::MPTokenAuthorize, alice, 1);
            auth.set_h192(sf::MPTOKEN_ISSUANCE_ID, xrpl_codec::Hash192(mpt_id))
                .unwrap();
            assert_eq!(run(&mut v, auth, &alice_pk, &alice_sk), TER::TesSuccess);
            let mut pay = tx_base(TransactionType::Payment, issuer, 2);
            pay.set_account(sf::DESTINATION, alice).unwrap();
            pay.set_amount(sf::AMOUNT, STAmount::mpt(500, false, mpt_id).unwrap())
                .unwrap();
            assert_eq!(run(&mut v, pay, &issuer_pk, &issuer_sk), TER::TesSuccess);

            // Alice locks 100 MPT in escrow for Bob.
            let mut create = tx_base(TransactionType::EscrowCreate, alice, 2);
            create.set_account(sf::DESTINATION, bob).unwrap();
            create
                .set_amount(sf::AMOUNT, STAmount::mpt(100, false, mpt_id).unwrap())
                .unwrap();
            create.set_u32(sf::FINISH_AFTER, 20).unwrap();
            assert_eq!(run(&mut v, create, &alice_pk, &alice_sk), TER::TesSuccess);

            // Give Bob 2 existing objects (effective_owner_count >= 2) and clamp Bob to just
            // enough for those 2 objects + 10 drops fee (NOT enough for a 3rd object).
            let bob_two_obj_res = v.fees().account_reserve(2, 1);
            modify_sle(&mut v, &Keylet::account(&bob), |sle| {
                sle.set_u32(sf::OWNER_COUNT, 2).unwrap();
                sle.set_amount(sf::BALANCE, STAmount::xrp(bob_two_obj_res + 10).unwrap())
                    .unwrap();
            });
            grant_reserve_sponsorship(&mut v, sponsor, &sponsor_pk, &sponsor_sk, bob, 1);

            v.header_mut().parent_close_time = 25;
            // Unsponsored EscrowFinish fails with TecInsufficientReserve.
            let mut fin_unspon = tx_base(TransactionType::EscrowFinish, bob, 1);
            fin_unspon.set_account(sf::OWNER, alice).unwrap();
            fin_unspon.set_u32(sf::OFFER_SEQUENCE, 2).unwrap();
            assert_eq!(
                run(&mut v, fin_unspon, &bob_pk, &bob_sk),
                TER::TecInsufficientReserve
            );

            // Sponsored EscrowFinish succeeds even with effective_owner_count >= 2 and
            // insufficient self-reserve, setting sfSponsor and sponsored owner counts!
            modify_sle(&mut v, &Keylet::account(&bob), |sle| {
                sle.set_amount(sf::BALANCE, STAmount::xrp(bob_two_obj_res + 10).unwrap())
                    .unwrap();
                sle.set_u32(sf::SEQUENCE, 1).unwrap();
            });
            let mut fin_spon = tx_base(TransactionType::EscrowFinish, bob, 1);
            fin_spon.set_account(sf::OWNER, alice).unwrap();
            fin_spon.set_u32(sf::OFFER_SEQUENCE, 2).unwrap();
            fin_spon.set_account(sf::SPONSOR, sponsor).unwrap();
            fin_spon
                .set_u32(sf::SPONSOR_FLAGS, crate::transactor::SPF_SPONSOR_RESERVE)
                .unwrap();
            assert_eq!(run(&mut v, fin_spon, &bob_pk, &bob_sk), TER::TesSuccess);

            let iss_k = Keylet::mptoken_issuance(&mpt_id);
            let tok = v.read(&Keylet::mptoken(&iss_k.key, &bob)).unwrap().unwrap();
            assert_eq!(tok.get_account(&sf::SPONSOR), Some(sponsor));
            assert_eq!(tok.get_u64(&sf::MPT_AMOUNT), Some(100));
            let bob_sle = v.read(&Keylet::account(&bob)).unwrap().unwrap();
            assert_eq!(bob_sle.get_u32(&sf::OWNER_COUNT), Some(3));
            assert_eq!(bob_sle.get_u32(&sf::SPONSORED_OWNER_COUNT), Some(1));
            let spon_sle = v.read(&Keylet::account(&sponsor)).unwrap().unwrap();
            assert_eq!(spon_sle.get_u32(&sf::SPONSORING_OWNER_COUNT), Some(1));
            let sp_agree = v
                .read(&Keylet::sponsorship(&sponsor, &bob))
                .unwrap()
                .unwrap();
            assert!(!sp_agree.contains(&sf::REMAINING_OWNER_COUNT));
        }
    }

    /// MEDIUM #12: `EscrowCreate` with `Currency::BAD_CURRENCY` returns `TemBadCurrency`.
    #[test]
    fn escrow_create_bad_currency_returns_tem_bad_currency() {
        use crate::amendments::Rules;
        use crate::flags::ApplyFlags;
        use xrpl_codec::{Currency, TransactionType};
        use xrpl_crypto::{Hash256, KeyType, Seed};

        let alice = Seed::from_bytes([71u8; 16])
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap()
            .0
            .account_id();
        let bob = Seed::from_bytes([72u8; 16])
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap()
            .0
            .account_id();
        let issuer = Seed::from_bytes([73u8; 16])
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap()
            .0
            .account_id();
        let rules = Rules::from_ids([feature_ids::TOKEN_ESCROW]);

        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::EscrowCreate.as_u16())
            .unwrap();
        tx.set_account(sf::ACCOUNT, alice).unwrap();
        tx.set_account(sf::DESTINATION, bob).unwrap();
        let bad_cur_amt =
            match STAmount::iou(10, 0, Currency::from_iso("USD").unwrap(), issuer).unwrap() {
                STAmount::Iou { value, .. } => STAmount::Iou {
                    value,
                    currency: Currency::BAD_CURRENCY,
                    issuer,
                },
                _ => unreachable!(),
            };
        tx.set_amount(sf::AMOUNT, bad_cur_amt).unwrap();
        tx.set_u32(sf::FINISH_AFTER, 100).unwrap();

        let ctx = PreflightContext {
            tx: &tx,
            tx_id: Hash256::ZERO,
            rules: &rules,
            flags: ApplyFlags::NONE,
            network_id: None,
            parent_batch_id: None,
        };
        assert_eq!(EscrowCreate.preflight(&ctx), TER::TemBadCurrency);
    }

    /// Parity with `xrpld 3.5.0` (`EscrowHelpers.h:502`, `EscrowToken_test.cpp:2843-2877`):
    /// `EscrowFinish` MPT auto-creation checks reserve unconditionally even when `owner_count == 0`.
    #[test]
    fn escrow_finish_mpt_auto_create_enforces_reserve_at_zero_owner_count() {
        use crate::flags::LSF_MPT_CAN_TRANSFER;
        use crate::{ApplyFlags, FeeSettings, OpenView, Rules, TransactionEngine};
        use xrpl_codec::{Hash192, TransactionType};
        use xrpl_crypto::{KeyType, Seed};

        let mut rules = Rules::empty();
        rules.enable(feature_ids::MP_TOKENS_V1);
        rules.enable(feature_ids::TOKEN_ESCROW);
        let fees = FeeSettings::default();
        let mut view = OpenView::genesis(rules, fees, false);
        let engine = TransactionEngine::new();

        let (issuer_pk, _) = Seed::from_bytes([81u8; 16])
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap();
        let issuer = issuer_pk.account_id();
        let (alice_pk, _) = Seed::from_bytes([82u8; 16])
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap();
        let alice = alice_pk.account_id();
        let (bob_pk, _) = Seed::from_bytes([83u8; 16])
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap();
        let bob = bob_pk.account_id();

        let add_acct = |v: &mut OpenView, id: AccountId, bal: u64| {
            let mut sle = STObject::new();
            sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
                .unwrap();
            sle.set_u32(sf::FLAGS, 0).unwrap();
            sle.set_account(sf::ACCOUNT, id).unwrap();
            sle.set_amount(sf::BALANCE, STAmount::xrp(bal).unwrap())
                .unwrap();
            sle.set_u32(sf::SEQUENCE, 1).unwrap();
            sle.set_u32(sf::OWNER_COUNT, 0).unwrap();
            v.raw_insert(Keylet::account(&id).key, &sle).unwrap();
        };
        add_acct(&mut view, issuer, 100_000_000);
        add_acct(&mut view, alice, 100_000_000);
        // Bob has owner_count == 0 and 1 drop less than base + 1 increment reserve.
        add_acct(
            &mut view,
            bob,
            fees.reserve_base_drops + fees.reserve_increment_drops - 1,
        );

        let mut iss_tx = STObject::new();
        iss_tx
            .set_u16(
                sf::TRANSACTION_TYPE,
                TransactionType::MPTokenIssuanceCreate.as_u16(),
            )
            .unwrap();
        iss_tx.set_account(sf::ACCOUNT, issuer).unwrap();
        iss_tx.set_u32(sf::SEQUENCE, 1).unwrap();
        iss_tx
            .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
            .unwrap();
        iss_tx
            .set_vl(sf::SIGNING_PUB_KEY, issuer_pk.as_bytes().to_vec())
            .unwrap();
        iss_tx
            .set_u32(sf::FLAGS, LSF_MPT_CAN_ESCROW | LSF_MPT_CAN_TRANSFER)
            .unwrap();
        assert_eq!(
            engine
                .apply(&mut view, &iss_tx, ApplyFlags::PREVERIFIED_SIG)
                .unwrap()
                .ter,
            TER::TesSuccess
        );

        let mut mpt_id = [0u8; 24];
        mpt_id[0..4].copy_from_slice(&1u32.to_be_bytes());
        mpt_id[4..24].copy_from_slice(issuer.as_bytes());
        let iss_k = Keylet::mptoken_issuance(&mpt_id);
        let mut tok = STObject::new();
        tok.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::MPToken.as_u16())
            .unwrap();
        tok.set_u32(sf::FLAGS, 0).unwrap();
        tok.set_account(sf::ACCOUNT, alice).unwrap();
        tok.set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
            .unwrap();
        tok.set_u64(sf::MPT_AMOUNT, 100).unwrap();
        tok.set_u64(sf::OWNER_NODE, 0).unwrap();
        view.raw_insert(Keylet::mptoken(&iss_k.key, &alice).key, &tok)
            .unwrap();
        let mut iss_sle = view.read(&iss_k).unwrap().unwrap();
        iss_sle.set_u64(sf::OUTSTANDING_AMOUNT, 100).unwrap();
        view.raw_replace(iss_k.key, &iss_sle).unwrap();

        let mut create = STObject::new();
        create
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::EscrowCreate.as_u16())
            .unwrap();
        create.set_account(sf::ACCOUNT, alice).unwrap();
        create.set_account(sf::DESTINATION, bob).unwrap();
        create.set_u32(sf::SEQUENCE, 1).unwrap();
        create
            .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
            .unwrap();
        create
            .set_vl(sf::SIGNING_PUB_KEY, alice_pk.as_bytes().to_vec())
            .unwrap();
        create
            .set_amount(sf::AMOUNT, STAmount::mpt(10, false, mpt_id).unwrap())
            .unwrap();
        create.set_u32(sf::FINISH_AFTER, 10).unwrap();
        assert_eq!(
            engine
                .apply(&mut view, &create, ApplyFlags::PREVERIFIED_SIG)
                .unwrap()
                .ter,
            TER::TesSuccess
        );

        view.header_mut().parent_close_time = 20;
        let mut finish = STObject::new();
        finish
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::EscrowFinish.as_u16())
            .unwrap();
        finish.set_account(sf::ACCOUNT, bob).unwrap();
        finish.set_account(sf::OWNER, alice).unwrap();
        finish.set_u32(sf::OFFER_SEQUENCE, 1).unwrap();
        finish.set_u32(sf::SEQUENCE, 1).unwrap();
        finish
            .set_vl(sf::SIGNING_PUB_KEY, bob_pk.as_bytes().to_vec())
            .unwrap();
        finish
            .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
            .unwrap();
        let res = engine
            .apply(&mut view, &finish, ApplyFlags::PREVERIFIED_SIG)
            .unwrap();
        assert_eq!(res.ter, TER::TecInsufficientReserve);
    }
}
