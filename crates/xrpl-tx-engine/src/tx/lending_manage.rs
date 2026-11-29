//! `LoanManage` (`ttLOAN_MANAGE = 82`), ported from rippled's
//! `src/libxrpl/tx/transactors/lending/LoanManage.cpp`: default, impair and unimpair a Loan
//! and move the matching First-Loss Capital and Vault accounting.

use xrpl_codec::{sf, Issue, RoundingMode, STAmount, STObject};

use crate::amendments::feature_ids;
use crate::error::TxEngineError;
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::tx::amm_math::Number;
use crate::tx::lending::lending_features;
use crate::tx::lending_assets::{
    account_send, adjust_imprecise_number, adjust_vault_balances, asset_integral,
    associate_asset_fields, associate_broker_asset, credit_to_posterior_available_scale,
    has_expired, is_payment_late, loan_keylet, loan_vault_exposure, number_field,
    round_to_asset_scale, set_number_field, tenth_bips_of_value, vault_asset, vault_scale,
    vault_version, VaultBalanceChange, LOAN_NUMBER_FIELDS, LSF_LOAN_DEFAULT, LSF_LOAN_IMPAIRED,
    TF_LOAN_DEFAULT, TF_LOAN_IMPAIR, TF_LOAN_UNIMPAIR, VAULT_NUMBER_FIELDS,
};
use crate::tx::vault::VaultVersion;
use crate::view::{ApplyView, ReadView};

const TF_UNIVERSAL: u32 = crate::flags::TF_UNIVERSAL;
/// `tfLoanManageMask`.
const TF_LOAN_MANAGE_MASK: u32 =
    !(TF_UNIVERSAL | TF_LOAN_DEFAULT | TF_LOAN_IMPAIR | TF_LOAN_UNIMPAIR);

fn broker_keylet(id: xrpl_crypto::Hash256) -> Keylet {
    Keylet::new(id, xrpl_codec::LedgerEntryType::LoanBroker)
}

fn vault_keylet(id: xrpl_crypto::Hash256) -> Keylet {
    Keylet::new(id, xrpl_codec::LedgerEntryType::Vault)
}

fn min_number(a: Number, b: Number) -> Number {
    if b < a {
        b
    } else {
        a
    }
}

fn account_of(obj: &STObject) -> Result<xrpl_crypto::AccountId, TxEngineError> {
    obj.get_account(&sf::ACCOUNT)
        .ok_or(TxEngineError::MissingField("Account"))
}

pub(super) fn set_u32_default(
    obj: &mut STObject,
    field: xrpl_codec::SField,
    v: u32,
) -> Result<(), TxEngineError> {
    if v == 0 {
        obj.remove(&field);
    } else {
        obj.set_u32(field, v)?;
    }
    Ok(())
}

/// Zeroes the Loan's outstanding balances and marks it defaulted.
fn mark_defaulted(loan: &mut STObject) -> Result<(), TxEngineError> {
    loan.set_flag(LSF_LOAN_DEFAULT);
    set_number_field(loan, sf::TOTAL_VALUE_OUTSTANDING, Number::ZERO)?;
    set_u32_default(loan, sf::PAYMENT_REMAINING, 0)?;
    set_number_field(loan, sf::PRINCIPAL_OUTSTANDING, Number::ZERO)?;
    set_number_field(loan, sf::MANAGEMENT_FEE_OUTSTANDING, Number::ZERO)?;
    set_u32_default(loan, sf::NEXT_PAYMENT_DUE_DATE, 0)
}

/// `LoanManage::calculateDefaultCover` (FixedPrecision vaults).
fn calculate_default_cover(
    loan: &STObject,
    broker: &STObject,
    vault: &STObject,
) -> Result<STAmount, TxEngineError> {
    let asset = vault_asset(vault)?;
    let principal = number_field(loan, &sf::PRINCIPAL_OUTSTANDING)?;
    let rate_min = broker.get_u32(&sf::COVER_RATE_MINIMUM).unwrap_or(0);
    let rate_liq = broker.get_u32(&sf::COVER_RATE_LIQUIDATION).unwrap_or(0);
    let up = RoundingMode::Upward;
    let minimum = tenth_bips_of_value(number_field(broker, &sf::DEBT_TOTAL)?, rate_min, up)?;
    let raw = min_number(tenth_bips_of_value(minimum, rate_liq, up)?, principal);
    let capped = min_number(raw, number_field(broker, &sf::COVER_AVAILABLE)?);
    if asset_integral(&asset) {
        return capped.to_stamount(asset, RoundingMode::TowardsZero);
    }
    credit_to_posterior_available_scale(vault, capped, RoundingMode::Downward)
}

/// `defaultLoanFixedPrecision`.
fn default_loan_fixed_precision(
    view: &mut dyn ApplyView,
    loan: &mut STObject,
    broker: &mut STObject,
    vault: &mut STObject,
) -> Result<TER, TxEngineError> {
    let near = RoundingMode::ToNearest;
    let principal = number_field(loan, &sf::PRINCIPAL_OUTSTANDING)?;
    let scheduled_interest = number_field(loan, &sf::TOTAL_VALUE_OUTSTANDING)?
        .sub_round(principal, near)?
        .sub_round(number_field(loan, &sf::MANAGEMENT_FEE_OUTSTANDING)?, near)?;
    let cover = calculate_default_cover(loan, broker, vault)?;
    let loss = if loan.is_flag(LSF_LOAN_IMPAIRED) {
        -principal
    } else {
        Number::ZERO
    };
    let ter = adjust_vault_balances(
        vault,
        &VaultBalanceChange {
            cash: Some(cover),
            deployed: -principal,
            yield_: -scheduled_interest,
            loss,
        },
    )?;
    if !ter.is_tes_success() {
        return Ok(ter);
    }
    let debt = number_field(broker, &sf::DEBT_TOTAL)?.sub_round(principal, near)?;
    set_number_field(broker, sf::DEBT_TOTAL, debt)?;
    let cover_left =
        number_field(broker, &sf::COVER_AVAILABLE)?.sub_round(Number::from_amount(&cover), near)?;
    set_number_field(broker, sf::COVER_AVAILABLE, cover_left)?;
    mark_defaulted(loan)?;
    if cover.is_zero() {
        return Ok(TER::TesSuccess);
    }
    account_send(
        view,
        &account_of(broker)?,
        &account_of(vault)?,
        &cover,
        true,
    )
}

/// `LoanManage::defaultLoan`.
fn default_loan(
    view: &mut dyn ApplyView,
    loan: &mut STObject,
    broker: &mut STObject,
    vault: &mut STObject,
) -> Result<TER, TxEngineError> {
    if vault_version(vault) == VaultVersion::FixedPrecision {
        return default_loan_fixed_precision(view, loan, broker, vault);
    }
    let asset = vault_asset(vault)?;
    let near = RoundingMode::ToNearest;
    let loan_scale = loan.get_i32(&sf::LOAN_SCALE).unwrap_or(0);
    let total_default = loan_vault_exposure(vault, loan)?;

    // First-Loss Capital applied to the default amount, all under Upward.
    let up = RoundingMode::Upward;
    let rate_min = broker.get_u32(&sf::COVER_RATE_MINIMUM).unwrap_or(0);
    let rate_liq = broker.get_u32(&sf::COVER_RATE_LIQUIDATION).unwrap_or(0);
    let minimum = tenth_bips_of_value(number_field(broker, &sf::DEBT_TOTAL)?, rate_min, up)?;
    let covered = round_to_asset_scale(
        asset,
        min_number(tenth_bips_of_value(minimum, rate_liq, up)?, total_default),
        loan_scale,
        up,
    )?;
    let default_covered = min_number(covered, number_field(broker, &sf::COVER_AVAILABLE)?);
    let vault_default = total_default.sub_round(default_covered, near)?;
    let v_scale = vault_scale(vault)?;

    let total = number_field(vault, &sf::ASSETS_TOTAL)?;
    if total < vault_default {
        return Ok(TER::TefBadLedger);
    }
    let rounded = round_to_asset_scale(asset, vault_default, v_scale, RoundingMode::Downward)?;
    let mut total = total.sub_round(rounded, near)?;
    set_number_field(vault, sf::ASSETS_TOTAL, total)?;
    let available = number_field(vault, &sf::ASSETS_AVAILABLE)?.add_round(default_covered, near)?;
    set_number_field(vault, sf::ASSETS_AVAILABLE, available)?;
    if available > total && !asset_integral(&asset) {
        let difference = available.sub_round(total, near)?;
        if available.exponent() - difference.exponent() > 13 {
            // Dust: bring the total up to the available.
            total = available;
            set_number_field(vault, sf::ASSETS_TOTAL, total)?;
        }
    }
    if available > total {
        return Ok(TER::TecInternal);
    }
    if loan.is_flag(LSF_LOAN_IMPAIRED) {
        if number_field(vault, &sf::LOSS_UNREALIZED)? < total_default {
            return Ok(TER::TefBadLedger);
        }
        adjust_imprecise_number(
            vault,
            sf::LOSS_UNREALIZED,
            -total_default,
            asset,
            v_scale,
            near,
        )?;
    }

    adjust_imprecise_number(broker, sf::DEBT_TOTAL, -total_default, asset, v_scale, near)?;
    let cover_available = number_field(broker, &sf::COVER_AVAILABLE)?;
    if cover_available < default_covered {
        return Ok(TER::TefBadLedger);
    }
    set_number_field(
        broker,
        sf::COVER_AVAILABLE,
        cover_available.sub_round(default_covered, near)?,
    )?;

    mark_defaulted(loan)?;
    let amount = default_covered.to_stamount(asset, near)?;
    account_send(
        view,
        &account_of(broker)?,
        &account_of(vault)?,
        &amount,
        true,
    )
}

/// `LoanManage::impairLoan`.
fn impair_loan(
    view: &dyn ReadView,
    loan: &mut STObject,
    vault: &mut STObject,
    asset: Issue,
) -> Result<TER, TxEngineError> {
    let fix340 = view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0);
    if fix340 && !is_payment_late(view, loan) {
        return Ok(TER::TecTooSoon);
    }
    let loss = loan_vault_exposure(vault, loan)?;
    if vault_version(vault) == VaultVersion::FixedPrecision {
        let ter = adjust_vault_balances(
            vault,
            &VaultBalanceChange {
                loss,
                ..Default::default()
            },
        )?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
    } else {
        let near = RoundingMode::ToNearest;
        let v_scale = vault_scale(vault)?;
        adjust_imprecise_number(vault, sf::LOSS_UNREALIZED, loss, asset, v_scale, near)?;
        let unavailable = number_field(vault, &sf::ASSETS_TOTAL)?
            .sub_round(number_field(vault, &sf::ASSETS_AVAILABLE)?, near)?;
        if number_field(vault, &sf::LOSS_UNREALIZED)? > unavailable {
            return Ok(TER::TecLimitExceeded);
        }
    }
    loan.set_flag(LSF_LOAN_IMPAIRED);
    if !fix340 && !is_payment_late(view, loan) {
        set_u32_default(loan, sf::NEXT_PAYMENT_DUE_DATE, view.parent_close_time())?;
    }
    Ok(TER::TesSuccess)
}

/// `LoanManage::unimpairLoan`.
pub(super) fn unimpair_loan(
    view: &dyn ReadView,
    loan: &mut STObject,
    vault: &mut STObject,
    asset: Issue,
) -> Result<TER, TxEngineError> {
    let reversed = loan_vault_exposure(vault, loan)?;
    if vault_version(vault) == VaultVersion::FixedPrecision {
        let ter = adjust_vault_balances(
            vault,
            &VaultBalanceChange {
                loss: -reversed,
                ..Default::default()
            },
        )?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
    } else {
        if number_field(vault, &sf::LOSS_UNREALIZED)? < reversed {
            return Ok(TER::TefBadLedger);
        }
        let v_scale = vault_scale(vault)?;
        adjust_imprecise_number(
            vault,
            sf::LOSS_UNREALIZED,
            -reversed,
            asset,
            v_scale,
            RoundingMode::ToNearest,
        )?;
    }
    loan.clear_flag(LSF_LOAN_IMPAIRED);
    if !view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0) {
        let interval = loan.get_u32(&sf::PAYMENT_INTERVAL).unwrap_or(0);
        let normal_due = loan
            .get_u32(&sf::PREVIOUS_PAYMENT_DUE_DATE)
            .unwrap_or(0)
            .max(loan.get_u32(&sf::START_DATE).unwrap_or(0))
            .wrapping_add(interval);
        let next = if has_expired(view, Some(normal_due), false) {
            view.parent_close_time().wrapping_add(interval)
        } else {
            normal_due
        };
        set_u32_default(loan, sf::NEXT_PAYMENT_DUE_DATE, next)?;
    }
    Ok(TER::TesSuccess)
}

/// `LoanManage` (`ttLOAN_MANAGE = 82`).
#[derive(Debug, Clone, Copy, Default)]
pub struct LoanManage;

impl Transactor for LoanManage {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        lending_features(ctx)
    }

    fn flags_mask(&self, _ctx: &PreflightContext<'_>) -> u32 {
        TF_LOAN_MANAGE_MASK
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.tx.get_h256(&sf::LOAN_ID).is_none_or(|id| id.is_zero()) {
            return TER::TemInvalid;
        }
        if let Some(f) = ctx.tx.get_u32(&sf::FLAGS).filter(|f| *f != 0) {
            let flags = f & crate::flags::TF_UNIVERSAL_MASK;
            if flags & flags.wrapping_sub(1) != 0 {
                return TER::TemInvalidFlag;
            }
        }
        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        manage_preclaim(ctx).unwrap_or(TER::TefException)
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let tx = ctx.tx;
        let tx_flags = tx.get_u32(&sf::FLAGS).unwrap_or(0);
        let loan_id = tx
            .get_h256(&sf::LOAN_ID)
            .ok_or(TxEngineError::MissingField("LoanID"))?;
        let loan_k = loan_keylet(loan_id);
        let Some(mut loan) = ctx.view.peek(&loan_k)? else {
            return Ok(TER::TefBadLedger);
        };
        let Some(broker_id) = loan.get_h256(&sf::LOAN_BROKER_ID) else {
            return Ok(TER::TefBadLedger);
        };
        let broker_k = broker_keylet(broker_id);
        let Some(mut broker) = ctx.view.peek(&broker_k)? else {
            return Ok(TER::TefBadLedger);
        };
        let Some(vault_id) = broker.get_h256(&sf::VAULT_ID) else {
            return Ok(TER::TefBadLedger);
        };
        let vault_k = vault_keylet(vault_id);
        let Some(mut vault) = ctx.view.peek(&vault_k)? else {
            return Ok(TER::TefBadLedger);
        };
        let asset = vault_asset(&vault)?;

        // rippled updates the three entries in the view before the default's accountSend;
        // the send never touches them, so writing them back afterwards is equivalent.
        let result = if tx_flags & TF_LOAN_DEFAULT != 0 {
            default_loan(ctx.view, &mut loan, &mut broker, &mut vault)?
        } else if tx_flags & TF_LOAN_IMPAIR != 0 {
            impair_loan(ctx.view, &mut loan, &mut vault, asset)?
        } else if tx_flags & TF_LOAN_UNIMPAIR != 0 {
            unimpair_loan(ctx.view, &mut loan, &mut vault, asset)?
        } else {
            TER::TesSuccess
        };

        if ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_1_3) && result.is_tes_success() {
            for (obj, fields) in [
                (&mut loan, &LOAN_NUMBER_FIELDS[..]),
                (&mut vault, &VAULT_NUMBER_FIELDS[..]),
            ] {
                let ter = associate_asset_fields(obj, asset, fields)?;
                if !ter.is_tes_success() {
                    return Ok(ter);
                }
            }
            let ter = associate_broker_asset(&mut broker, asset)?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
        }
        if result.is_tes_success() {
            ctx.view.update(loan_k.key, loan)?;
            ctx.view.update(broker_k.key, broker)?;
            ctx.view.update(vault_k.key, vault)?;
        }
        Ok(result)
    }
}

fn manage_preclaim(ctx: &PreclaimContext<'_>) -> Result<TER, TxEngineError> {
    let view: &dyn ReadView = ctx.view;
    let tx = ctx.tx;
    let tx_flags = tx.get_u32(&sf::FLAGS).unwrap_or(0);
    let account = tx
        .get_account(&sf::ACCOUNT)
        .ok_or(TxEngineError::MissingField("Account"))?;
    let loan_id = tx
        .get_h256(&sf::LOAN_ID)
        .ok_or(TxEngineError::MissingField("LoanID"))?;
    let Some(loan) = view.read(&loan_keylet(loan_id))? else {
        return Ok(TER::TecNoEntry);
    };
    let impaired = loan.is_flag(LSF_LOAN_IMPAIRED);
    let defaulted = loan.is_flag(LSF_LOAN_DEFAULT);
    if defaulted {
        return Ok(TER::TecNoPermission);
    }
    if impaired && tx_flags & TF_LOAN_IMPAIR != 0 {
        return Ok(TER::TecNoPermission);
    }
    if !(impaired || defaulted) && tx_flags & TF_LOAN_UNIMPAIR != 0 {
        return Ok(TER::TecNoPermission);
    }
    if loan.get_u32(&sf::PAYMENT_REMAINING).unwrap_or(0) == 0 {
        return Ok(TER::TecNoPermission);
    }
    if tx_flags & TF_LOAN_DEFAULT != 0 {
        let due = loan
            .get_u32(&sf::NEXT_PAYMENT_DUE_DATE)
            .unwrap_or(0)
            .wrapping_add(loan.get_u32(&sf::GRACE_PERIOD).unwrap_or(0));
        let exclusive = view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0);
        if !has_expired(view, Some(due), exclusive) {
            return Ok(TER::TecTooSoon);
        }
    }
    let Some(broker_id) = loan.get_h256(&sf::LOAN_BROKER_ID) else {
        return Ok(TER::TecInternal);
    };
    let Some(broker) = view.read(&broker_keylet(broker_id))? else {
        return Ok(TER::TecInternal);
    };
    if broker.get_account(&sf::OWNER) != Some(account) {
        return Ok(TER::TecNoPermission);
    }
    Ok(TER::TesSuccess)
}
