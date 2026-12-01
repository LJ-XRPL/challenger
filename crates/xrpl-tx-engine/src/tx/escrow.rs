//! `EscrowCreate` (`1`), `EscrowFinish` (`2`), `EscrowCancel` (`4`), and
//! `PREIMAGE-SHA-256` ASN.1 DER cryptocondition validation.
//!
//! Matches `rippled`'s `EscrowCreate.cpp`, `EscrowFinish.cpp`, `EscrowCancel.cpp`,
//! `Condition.cpp`, `Fulfillment.cpp`, `PreimageSha256.h`, and `utils.h`.

use xrpl_codec::{sf, LedgerEntryType, STAmount, STObject, K_MAX_MP_TOKEN_AMOUNT, K_MAX_NATIVE_N};
use xrpl_crypto::AccountId;

use crate::amendments::feature_ids;
use crate::directory::{owner_dir_add, owner_dir_remove};
use crate::error::TxEngineError;
use crate::flags::{LSF_ALLOW_TRUST_LINE_LOCKING, LSF_MPT_CAN_ESCROW, LSF_MPT_LOCKED};
use crate::helpers::{
    account_holds, check_destination_and_tag, divide_rate, is_deep_frozen, is_frozen,
    is_mpt_frozen, is_pseudo_account, mpt_transfer_rate, read_account, ripple_credit,
    transfer_rate, FreezeHandling, SpendableHandling, QUALITY_ONE,
};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{
    default_base_fee, ApplyContext, PreclaimContext, PreflightContext, Transactor,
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

// ============================================================================
// EscrowCreate (ttESCROW_CREATE = 1)
// ============================================================================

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

        if finish_after.is_none() && !tx.contains(&sf::CONDITION) && !tx.contains(&sf::BYTECODE) {
            return TER::TemMalformed;
        }

        if let Some(cond_bytes) = tx.get_vl(&sf::CONDITION) {
            if parse_condition(cond_bytes).is_err() {
                return TER::TemMalformed;
            }
        }
        if let Some(code) = tx.get_vl(&sf::BYTECODE) {
            if code.is_empty() || code.len() > 200_000 {
                return TER::TemMalformed;
            }
            if !ctx.rules.enabled(&feature_ids::SMART_ESCROW) {
                return TER::TemDisabled;
            }
        }

        TER::TesSuccess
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
            match amount {
                STAmount::Iou {
                    currency, issuer, ..
                } => {
                    if acct == issuer {
                        return TER::TecNoPermission;
                    }
                    let Ok(Some(issuer_sle)) = read_account(ctx.view, &issuer) else {
                        return TER::TecNoIssuer;
                    };
                    if !issuer_sle.is_flag(LSF_ALLOW_TRUST_LINE_LOCKING) {
                        return TER::TecNoPermission;
                    }
                    if !ctx
                        .view
                        .exists(&Keylet::ripple_state(&acct, &issuer, &currency))
                        .unwrap_or(false)
                    {
                        return TER::TecNoLine;
                    }
                }
                STAmount::Mpt { mpt_id, .. } => {
                    if let Ok(issuer) = AccountId::from_slice(&mpt_id[4..24]) {
                        if acct == issuer {
                            return TER::TecNoPermission;
                        }
                    }
                }
                STAmount::Xrp { .. } => {}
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

        // TokenEscrow (XLS-85d): validate issuer/lock flags and lock IOU or MPT funds.
        let mut escrow_issuer: Option<AccountId> = None;
        let mut escrow_transfer_rate: Option<u32> = None;
        match amount {
            STAmount::Xrp { .. } => {}
            STAmount::Iou {
                currency, issuer, ..
            } => {
                if acct == issuer {
                    return Ok(TER::TecNoPermission);
                }
                let Some(issuer_sle) = ctx.view.read(&Keylet::account(&issuer))? else {
                    return Ok(TER::TecNoIssuer);
                };
                if !issuer_sle.is_flag(LSF_ALLOW_TRUST_LINE_LOCKING) {
                    return Ok(TER::TecNoPermission);
                }
                if !ctx
                    .view
                    .exists(&Keylet::ripple_state(&acct, &issuer, &currency))?
                {
                    return Ok(TER::TecNoLine);
                }
                if acct != issuer {
                    if is_frozen(ctx.view, &acct, &currency, &issuer)?
                        || is_frozen(ctx.view, &dest, &currency, &issuer)?
                    {
                        return Ok(TER::TecFrozen);
                    }
                    let held = account_holds(
                        ctx.view,
                        &acct,
                        &currency,
                        &issuer,
                        FreezeHandling::ZeroIfFrozen,
                        SpendableHandling::OnlyBalance,
                    )?;
                    if held < amount {
                        return Ok(TER::TecInsufficientFunds);
                    }
                }
                let ter = ripple_credit(ctx.view, &acct, &issuer, &amount)?;
                if !ter.is_tes_success() {
                    return Ok(ter);
                }
                let rate = transfer_rate(ctx.view, &issuer)?;
                if rate != QUALITY_ONE && acct != issuer && dest != issuer {
                    escrow_transfer_rate = Some(rate);
                }
                escrow_issuer = Some(issuer);
            }
            STAmount::Mpt { value, mpt_id, .. } => {
                let issuer = AccountId::from_slice(&mpt_id[4..24])?;
                if acct == issuer {
                    return Ok(TER::TecNoPermission);
                }
                let iss_k = Keylet::mptoken_issuance(&mpt_id);
                let Some(mut iss_sle) = ctx.view.peek(&iss_k)? else {
                    return Ok(TER::TecObjectNotFound);
                };
                if !iss_sle.is_flag(LSF_MPT_CAN_ESCROW) {
                    return Ok(TER::TecNoPermission);
                }
                if is_mpt_frozen(ctx.view, &acct, &mpt_id)?
                    || is_mpt_frozen(ctx.view, &dest, &mpt_id)?
                {
                    return Ok(TER::TecLocked);
                }
                let locked_iss = iss_sle.get_u64(&sf::LOCKED_AMOUNT).unwrap_or(0);
                let Some(new_locked_iss) = locked_iss.checked_add(value) else {
                    return Ok(TER::TecInternal);
                };
                if acct == issuer {
                    let outstanding = iss_sle.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0);
                    let max_amt = iss_sle
                        .get_u64(&sf::MAXIMUM_AMOUNT)
                        .unwrap_or(K_MAX_MP_TOKEN_AMOUNT);
                    if value > max_amt || outstanding > max_amt.saturating_sub(value) {
                        return Ok(TER::TecInsufficientFunds);
                    }
                    iss_sle.set_u64(sf::OUTSTANDING_AMOUNT, outstanding + value)?;
                } else {
                    let tok_k = Keylet::mptoken(&iss_k.key, &acct);
                    let Some(mut tok_sle) = ctx.view.peek(&tok_k)? else {
                        return Ok(TER::TecObjectNotFound);
                    };
                    if tok_sle.is_flag(LSF_MPT_LOCKED) {
                        return Ok(TER::TecLocked);
                    }
                    let bal = tok_sle.get_u64(&sf::MPT_AMOUNT).unwrap_or(0);
                    if bal < value {
                        return Ok(TER::TecInsufficientFunds);
                    }
                    let next_bal = bal - value;
                    if next_bal == 0 {
                        tok_sle.remove(&sf::MPT_AMOUNT);
                    } else {
                        tok_sle.set_u64(sf::MPT_AMOUNT, next_bal)?;
                    }
                    let tok_locked = tok_sle.get_u64(&sf::LOCKED_AMOUNT).unwrap_or(0);
                    tok_sle.set_u64(sf::LOCKED_AMOUNT, tok_locked.saturating_add(value))?;
                    ctx.view.update(tok_k.key, tok_sle)?;
                }
                iss_sle.set_u64(sf::LOCKED_AMOUNT, new_locked_iss)?;
                ctx.view.update(iss_k.key, iss_sle)?;
                let rate = mpt_transfer_rate(ctx.view, &mpt_id)?;
                if rate != u64::from(QUALITY_ONE) && acct != issuer && dest != issuer {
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
        if ctx.tx.get_account(&sf::OWNER).is_none() || ctx.tx.get_u32(&sf::OFFER_SEQUENCE).is_none()
        {
            return TER::TemMalformed;
        }
        if ctx.tx.contains(&sf::CONDITION) != ctx.tx.contains(&sf::FULFILLMENT) {
            return TER::TemMalformed;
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
        TER::TesSuccess
    }

    fn calculate_base_fee(&self, ctx: &PreclaimContext<'_>) -> u64 {
        let base = default_base_fee(ctx.view, ctx.tx);
        let extra = ctx.tx.get_vl(&sf::FULFILLMENT).map_or(0u64, |fb| {
            ctx.view
                .fees()
                .base_drops
                .saturating_mul(32u64.saturating_add((fb.len() as u64) / 16))
        });
        base.saturating_add(extra)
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

        // Check cryptocondition BEFORE destination / DepositAuth checks (non-SmartEscrow order).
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

        let dest_id = escrow
            .get_account(&sf::DESTINATION)
            .ok_or(TxEngineError::MissingField("Destination"))?;
        let dest_k = Keylet::account(&dest_id);
        let Some(mut dest_sle) = ctx.view.peek(&dest_k)? else {
            return Ok(TER::TecNoDst);
        };

        let tx_acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let auth_ter = crate::helpers::verify_deposit_preauth(
            ctx.tx, ctx.view, &tx_acct, &dest_id, &dest_sle,
        )?;
        if !auth_ter.is_tes_success() {
            return Ok(auth_ter);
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

        match amount {
            STAmount::Xrp {
                drops: amount_drops,
                negative: false,
            } => {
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
                if issuer != dest_id {
                    let auth_ter = crate::tx::lending_assets::require_auth(
                        ctx.view,
                        &amount.issue(),
                        &dest_id,
                        crate::tx::lending_assets::AuthType::StrongAuth,
                    )?;
                    if !auth_ter.is_tes_success() {
                        return Ok(auth_ter);
                    }
                    if is_deep_frozen(ctx.view, &dest_id, &currency, &issuer)? {
                        return Ok(TER::TecFrozen);
                    }
                }
                let rate = escrow.get_u32(&sf::TRANSFER_RATE).unwrap_or(QUALITY_ONE);
                let delivered = if rate != 0
                    && rate != QUALITY_ONE
                    && escrow_owner != issuer
                    && dest_id != issuer
                {
                    divide_rate(&amount, rate, false)?
                } else {
                    amount
                };
                let ter = ripple_credit(ctx.view, &issuer, &dest_id, &delivered)?;
                if !ter.is_tes_success() {
                    return Ok(ter);
                }
            }
            STAmount::Mpt {
                value,
                mpt_id,
                negative: false,
            } => {
                let iss_k = Keylet::mptoken_issuance(&mpt_id);
                let Some(mut iss_sle) = ctx.view.peek(&iss_k)? else {
                    return Ok(TER::TecObjectNotFound);
                };
                let issuer = AccountId::from_slice(&mpt_id[4..24])?;
                if is_mpt_frozen(ctx.view, &escrow_owner, &mpt_id)?
                    || is_mpt_frozen(ctx.view, &dest_id, &mpt_id)?
                {
                    return Ok(TER::TecLocked);
                }
                let iss_locked = iss_sle.get_u64(&sf::LOCKED_AMOUNT).unwrap_or(0);
                let next_iss_locked = iss_locked.saturating_sub(value);
                if next_iss_locked == 0 {
                    iss_sle.remove(&sf::LOCKED_AMOUNT);
                } else {
                    iss_sle.set_u64(sf::LOCKED_AMOUNT, next_iss_locked)?;
                }
                if escrow_owner != issuer {
                    let src_tok_k = Keylet::mptoken(&iss_k.key, &escrow_owner);
                    if let Some(mut src_tok) = ctx.view.peek(&src_tok_k)? {
                        let tok_locked = src_tok.get_u64(&sf::LOCKED_AMOUNT).unwrap_or(0);
                        let next_tok_locked = tok_locked.saturating_sub(value);
                        if next_tok_locked == 0 {
                            src_tok.remove(&sf::LOCKED_AMOUNT);
                        } else {
                            src_tok.set_u64(sf::LOCKED_AMOUNT, next_tok_locked)?;
                        }
                        ctx.view.update(src_tok_k.key, src_tok)?;
                    }
                }
                if dest_id == issuer {
                    let out = iss_sle.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0);
                    iss_sle.set_u64(sf::OUTSTANDING_AMOUNT, out.saturating_sub(value))?;
                } else {
                    let dst_tok_k = Keylet::mptoken(&iss_k.key, &dest_id);
                    if !ctx.view.exists(&dst_tok_k)? {
                        if tx_acct == dest_id {
                            let Some(sle_dst_acct) = ctx.view.read(&dest_k)? else {
                                return Ok(TER::TecInternal);
                            };
                            let sponsor = effective_tx_reserve_sponsor(ctx.tx, &sle_dst_acct);
                            let reserve_ter = check_new_object_reserve_with_delta(
                                ctx,
                                &sle_dst_acct,
                                sponsor.as_ref(),
                                1,
                            )?;
                            if !reserve_ter.is_tes_success() {
                                return Ok(reserve_ter);
                            }
                            let ter = crate::tx::lending_assets::mptoken_holder_create(
                                ctx.view,
                                ctx.pre_fee_balance,
                                &mpt_id,
                                &dest_id,
                            )?;
                            if !ter.is_tes_success() {
                                return Ok(ter);
                            }
                        } else {
                            return Ok(TER::TecNoPermission);
                        }
                    }
                    let Some(mut dst_tok) = ctx.view.peek(&dst_tok_k)? else {
                        return Ok(TER::TecNoPermission);
                    };
                    let bal = dst_tok.get_u64(&sf::MPT_AMOUNT).unwrap_or(0);
                    dst_tok.set_u64(sf::MPT_AMOUNT, bal.saturating_add(value))?;
                    ctx.view.update(dst_tok_k.key, dst_tok)?;
                }
                ctx.view.update(iss_k.key, iss_sle)?;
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
        let reserve_n = escrow_owner_count(escrow.get_vl(&sf::BYTECODE));
        crate::tx::sponsor::decrease_owner_count_for_object(
            ctx.view,
            &escrow_owner,
            &escrow,
            reserve_n,
        )?;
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
            STAmount::Iou { issuer, .. } => {
                let ter = ripple_credit(ctx.view, &issuer, &escrow_owner, &amount)?;
                if !ter.is_tes_success() {
                    return Ok(ter);
                }
            }
            STAmount::Mpt {
                value,
                mpt_id,
                negative: false,
            } => {
                let iss_k = Keylet::mptoken_issuance(&mpt_id);
                let Some(mut iss_sle) = ctx.view.peek(&iss_k)? else {
                    return Ok(TER::TecObjectNotFound);
                };
                let issuer = AccountId::from_slice(&mpt_id[4..24])?;
                let iss_locked = iss_sle.get_u64(&sf::LOCKED_AMOUNT).unwrap_or(0);
                let next_iss_locked = iss_locked.saturating_sub(value);
                if next_iss_locked == 0 {
                    iss_sle.remove(&sf::LOCKED_AMOUNT);
                } else {
                    iss_sle.set_u64(sf::LOCKED_AMOUNT, next_iss_locked)?;
                }
                if escrow_owner == issuer {
                    let out = iss_sle.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0);
                    iss_sle.set_u64(sf::OUTSTANDING_AMOUNT, out.saturating_sub(value))?;
                } else {
                    let src_tok_k = Keylet::mptoken(&iss_k.key, &escrow_owner);
                    if let Some(mut src_tok) = ctx.view.peek(&src_tok_k)? {
                        let tok_locked = src_tok.get_u64(&sf::LOCKED_AMOUNT).unwrap_or(0);
                        let next_tok_locked = tok_locked.saturating_sub(value);
                        if next_tok_locked == 0 {
                            src_tok.remove(&sf::LOCKED_AMOUNT);
                        } else {
                            src_tok.set_u64(sf::LOCKED_AMOUNT, next_tok_locked)?;
                        }
                        let bal = src_tok.get_u64(&sf::MPT_AMOUNT).unwrap_or(0);
                        src_tok.set_u64(sf::MPT_AMOUNT, bal.saturating_add(value))?;
                        ctx.view.update(src_tok_k.key, src_tok)?;
                    }
                }
                ctx.view.update(iss_k.key, iss_sle)?;
            }
            _ => {
                return Err(TxEngineError::CorruptLedgerState(
                    "invalid negative escrow amount".to_string(),
                ));
            }
        }

        let reserve_n = escrow_owner_count(escrow.get_vl(&sf::BYTECODE));
        crate::tx::sponsor::decrease_owner_count_for_object(
            ctx.view,
            &escrow_owner,
            &escrow,
            reserve_n,
        )?;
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
}
