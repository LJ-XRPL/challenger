//! System pseudo-transaction transactors (`SetFee` = 101, `UNLModify` = 102) and
//! flag-ledger `update_negative_unl` helper, matching `rippled`'s `Change.cpp` and
//! `Ledger.cpp:754-799`.

use xrpl_codec::{sf, LedgerEntryType, STAmount, STArray, STObject, STValue};
use xrpl_crypto::PublicKey;

use crate::amendments::feature_ids;
use crate::error::TxEngineError;
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::tx::change::TF_ENABLE_AMENDMENT_MASK;
use crate::view::{ApplyView, OpenView, ReadView};

/// Maximum `sfGasLimit` under `featureSmartEscrow` (`Fees.h::kMaxGasLimit`).
pub const K_MAX_GAS_LIMIT: u32 = 2_000_000;
/// Maximum `sfBytecodeSizeLimit` under `featureSmartEscrow` (`Fees.h::kMaxBytecodeSizeLimit`).
pub const K_MAX_BYTECODE_SIZE_LIMIT: u32 = 200_000;
/// Minimum `sfGasPrice` under `featureSmartEscrow` (`Fees.h::kMinGasPrice`).
pub const K_MIN_GAS_PRICE: u32 = 1;

/// Common pseudo-transaction preflight matching `Transactor::invokePreflight<Change>`.
fn pseudo_common_preflight(ctx: &PreflightContext<'_>) -> TER {
    match ctx.tx.get(&sf::ACCOUNT) {
        Some(STValue::Account(None)) => {}
        Some(STValue::Account(Some(a))) if a.is_zero() => {}
        _ => return TER::TemBadSrcAccount,
    }

    match ctx.tx.get_amount(&sf::FEE) {
        Some(STAmount::Xrp {
            drops: 0,
            negative: false,
        }) => {}
        _ => return TER::TemBadFee,
    }

    if !ctx
        .tx
        .get_vl(&sf::SIGNING_PUB_KEY)
        .unwrap_or(&[])
        .is_empty()
        || !ctx.tx.get_vl(&sf::TXN_SIGNATURE).unwrap_or(&[]).is_empty()
        || ctx.tx.contains(&sf::SIGNERS)
    {
        return TER::TemBadSignature;
    }

    if ctx.tx.get_u32(&sf::SEQUENCE).unwrap_or(0) != 0
        || ctx.tx.contains(&sf::PREVIOUS_TXN_ID)
        || ctx.tx.contains(&sf::TICKET_SEQUENCE)
    {
        return TER::TemBadSequence;
    }

    TER::TesSuccess
}

/// Returns `true` if `seq` is a flag ledger sequence (`seq % 256 == 0`).
#[must_use]
pub const fn is_flag_ledger(seq: u32) -> bool {
    seq.is_multiple_of(256)
}

/// Processes pending `sfValidatorToDisable` / `sfValidatorToReEnable` on `ltNEGATIVE_UNL`
/// at the start of a flag ledger (`Ledger::updateNegativeUNL`, `Ledger.cpp:754-799`).
pub fn update_negative_unl(view: &mut OpenView) -> Result<(), TxEngineError> {
    let key = Keylet::negative_unl();
    let Some(mut sle) = view.read(&key)? else {
        return Ok(());
    };

    let to_disable = sle.get_vl(&sf::VALIDATOR_TO_DISABLE).map(|s| s.to_vec());
    let to_re_enable = sle.get_vl(&sf::VALIDATOR_TO_RE_ENABLE).map(|s| s.to_vec());
    if to_disable.is_none() && to_re_enable.is_none() {
        return Ok(());
    }

    let mut new_nunl = STArray::new();
    if let Some(old_nunl) = sle.get_array(&sf::DISABLED_VALIDATORS) {
        for (wrapper, entry) in old_nunl.iter() {
            if let Some(ref re_key) = to_re_enable {
                if entry.get_vl(&sf::PUBLIC_KEY) == Some(re_key.as_slice()) {
                    continue;
                }
            }
            new_nunl.push(*wrapper, entry.clone())?;
        }
    }

    if let Some(ref dis_key) = to_disable {
        let mut entry = STObject::new();
        entry.set_vl(sf::PUBLIC_KEY, dis_key.clone())?;
        entry.set_u32(sf::FIRST_LEDGER_SEQUENCE, view.seq())?;
        new_nunl.push(sf::DISABLED_VALIDATOR, entry)?;
    }

    if !new_nunl.is_empty() {
        sle.set_array(sf::DISABLED_VALIDATORS, new_nunl)?;
        sle.remove(&sf::VALIDATOR_TO_RE_ENABLE);
        sle.remove(&sf::VALIDATOR_TO_DISABLE);
        view.raw_replace(key.key, &sle)?;
    } else {
        let _ = view.raw_erase(&key.key)?;
    }

    Ok(())
}

/// `SetFee` (`ttFEE = 101`) pseudo-transaction transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct SetFee;

impl Transactor for SetFee {
    fn flags_mask(&self, ctx: &PreflightContext<'_>) -> u32 {
        if ctx.rules.enabled(&feature_ids::LENDING_PROTOCOL) {
            TF_ENABLE_AMENDMENT_MASK
        } else {
            0
        }
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        pseudo_common_preflight(ctx)
    }

    fn calculate_base_fee(&self, _ctx: &PreclaimContext<'_>) -> u64 {
        0
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        if ctx.view.is_open() {
            return TER::TemInvalid;
        }

        if !ctx.tx.contains(&sf::BASE_FEE_DROPS)
            || !ctx.tx.contains(&sf::RESERVE_BASE_DROPS)
            || !ctx.tx.contains(&sf::RESERVE_INCREMENT_DROPS)
        {
            return TER::TemMalformed;
        }

        for f in [
            &sf::BASE_FEE_DROPS,
            &sf::RESERVE_BASE_DROPS,
            &sf::RESERVE_INCREMENT_DROPS,
        ] {
            match ctx.tx.get_amount(f) {
                Some(STAmount::Xrp {
                    negative: false, ..
                }) => {}
                _ => return TER::TemBadFee,
            }
        }

        if ctx.tx.contains(&sf::BASE_FEE)
            || ctx.tx.contains(&sf::REFERENCE_FEE_UNITS)
            || ctx.tx.contains(&sf::RESERVE_BASE)
            || ctx.tx.contains(&sf::RESERVE_INCREMENT)
        {
            return TER::TemMalformed;
        }

        if ctx.view.rules().enabled(&feature_ids::SMART_ESCROW) {
            let (Some(gas_limit), Some(bytecode_limit), Some(gas_price)) = (
                ctx.tx.get_u32(&sf::GAS_LIMIT),
                ctx.tx.get_u32(&sf::BYTECODE_SIZE_LIMIT),
                ctx.tx.get_u32(&sf::GAS_PRICE),
            ) else {
                return TER::TemMalformed;
            };
            if gas_limit > K_MAX_GAS_LIMIT
                || bytecode_limit > K_MAX_BYTECODE_SIZE_LIMIT
                || gas_price < K_MIN_GAS_PRICE
            {
                return TER::TemBadFee;
            }
        } else if ctx.tx.contains(&sf::GAS_LIMIT)
            || ctx.tx.contains(&sf::BYTECODE_SIZE_LIMIT)
            || ctx.tx.contains(&sf::GAS_PRICE)
        {
            return TER::TemDisabled;
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let base_fee_drops = ctx
            .tx
            .get_amount(&sf::BASE_FEE_DROPS)
            .ok_or(TxEngineError::MissingField("BaseFeeDrops"))?;
        let reserve_base_drops = ctx
            .tx
            .get_amount(&sf::RESERVE_BASE_DROPS)
            .ok_or(TxEngineError::MissingField("ReserveBaseDrops"))?;
        let reserve_increment_drops = ctx
            .tx
            .get_amount(&sf::RESERVE_INCREMENT_DROPS)
            .ok_or(TxEngineError::MissingField("ReserveIncrementDrops"))?;

        let fee_k = Keylet::fees();
        let existed;
        let mut sle = if let Some(existing) = ctx.view.peek(&fee_k)? {
            existed = true;
            existing
        } else {
            existed = false;
            let mut new_sle = STObject::new();
            new_sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::FeeSettings.as_u16())?;
            new_sle.set_u32(sf::FLAGS, 0)?;
            new_sle
        };

        sle.set_amount(sf::BASE_FEE_DROPS, base_fee_drops)?;
        sle.set_amount(sf::RESERVE_BASE_DROPS, reserve_base_drops)?;
        sle.set_amount(sf::RESERVE_INCREMENT_DROPS, reserve_increment_drops)?;

        sle.remove(&sf::BASE_FEE);
        sle.remove(&sf::REFERENCE_FEE_UNITS);
        sle.remove(&sf::RESERVE_BASE);
        sle.remove(&sf::RESERVE_INCREMENT);

        if ctx.view.rules().enabled(&feature_ids::SMART_ESCROW) {
            if let Some(gas_limit) = ctx.tx.get_u32(&sf::GAS_LIMIT) {
                sle.set_u32(sf::GAS_LIMIT, gas_limit)?;
            }
            if let Some(bytecode_limit) = ctx.tx.get_u32(&sf::BYTECODE_SIZE_LIMIT) {
                sle.set_u32(sf::BYTECODE_SIZE_LIMIT, bytecode_limit)?;
            }
            if let Some(gas_price) = ctx.tx.get_u32(&sf::GAS_PRICE) {
                sle.set_u32(sf::GAS_PRICE, gas_price)?;
            }
        }

        if existed {
            ctx.view.update(fee_k.key, sle)?;
        } else {
            ctx.view.insert(fee_k.key, sle)?;
        }

        Ok(TER::TesSuccess)
    }
}

/// `UNLModify` (`ttUNL_MODIFY = 102`) pseudo-transaction transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct UNLModify;

impl Transactor for UNLModify {
    fn flags_mask(&self, ctx: &PreflightContext<'_>) -> u32 {
        if ctx.rules.enabled(&feature_ids::LENDING_PROTOCOL) {
            TF_ENABLE_AMENDMENT_MASK
        } else {
            0
        }
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        pseudo_common_preflight(ctx)
    }

    fn calculate_base_fee(&self, _ctx: &PreclaimContext<'_>) -> u64 {
        0
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        if ctx.view.is_open() {
            return TER::TemInvalid;
        }
        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        if !is_flag_ledger(ctx.view.seq()) {
            return Ok(TER::TefFailure);
        }

        let Some(disabling_raw) = ctx.tx.get_u8(&sf::UNL_MODIFY_DISABLING) else {
            return Ok(TER::TefFailure);
        };
        if disabling_raw > 1 {
            return Ok(TER::TefFailure);
        }
        let Some(ledger_seq) = ctx.tx.get_u32(&sf::LEDGER_SEQUENCE) else {
            return Ok(TER::TefFailure);
        };
        if ledger_seq != ctx.view.seq() {
            return Ok(TER::TefFailure);
        }
        let Some(validator) = ctx.tx.get_vl(&sf::UNL_MODIFY_VALIDATOR) else {
            return Ok(TER::TefFailure);
        };
        if PublicKey::from_slice(validator).is_err() {
            return Ok(TER::TefFailure);
        }

        let disabling = disabling_raw != 0;
        let nunl_k = Keylet::negative_unl();
        let existed;
        let mut sle = if let Some(existing) = ctx.view.peek(&nunl_k)? {
            existed = true;
            existing
        } else {
            existed = false;
            let mut new_sle = STObject::new();
            new_sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::NegativeUnl.as_u16())?;
            new_sle.set_u32(sf::FLAGS, 0)?;
            new_sle
        };

        let found_in_disabled = sle.get_array(&sf::DISABLED_VALIDATORS).is_some_and(|arr| {
            arr.iter()
                .any(|(_w, v)| v.get_vl(&sf::PUBLIC_KEY) == Some(validator))
        });

        if disabling {
            if sle.contains(&sf::VALIDATOR_TO_DISABLE) {
                return Ok(TER::TefFailure);
            }
            if sle.get_vl(&sf::VALIDATOR_TO_RE_ENABLE) == Some(validator) {
                return Ok(TER::TefFailure);
            }
            if found_in_disabled {
                return Ok(TER::TefFailure);
            }
            sle.set_vl(sf::VALIDATOR_TO_DISABLE, validator.to_vec())?;
        } else {
            if sle.contains(&sf::VALIDATOR_TO_RE_ENABLE) {
                return Ok(TER::TefFailure);
            }
            if sle.get_vl(&sf::VALIDATOR_TO_DISABLE) == Some(validator) {
                return Ok(TER::TefFailure);
            }
            if !found_in_disabled {
                return Ok(TER::TefFailure);
            }
            sle.set_vl(sf::VALIDATOR_TO_RE_ENABLE, validator.to_vec())?;
        }

        if existed {
            ctx.view.update(nunl_k.key, sle)?;
        } else {
            ctx.view.insert(nunl_k.key, sle)?;
        }

        Ok(TER::TesSuccess)
    }
}
