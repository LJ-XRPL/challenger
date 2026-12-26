//! `LoanPay` (`ttLOAN_PAY = 84`).
//!
//! Repay a loan. fixCleanup3_1_3 and fixCleanup3_2_0 are honoured: with either off,
//! the legacy rippled behaviour (payment factor, rounding, overpayment, fee cap) applies.
use xrpl_codec::{sf, Issue, RoundingMode, STAmount, STObject};
use xrpl_crypto::{AccountId, Hash256};

use crate::amendments::feature_ids;
use crate::error::TxEngineError;
use crate::flags::TF_UNIVERSAL_MASK;
use crate::helpers::ripple_credit;
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{
    default_base_fee, ApplyContext, PreclaimContext, PreflightContext, Transactor,
};
use crate::view::{ApplyView, ReadView};

use super::amm_math::Number;
use super::lending::lending_features;
use super::lending_assets::{
    account_holds, account_send, add_empty_holding_unsponsored, adjust_imprecise_number,
    adjust_vault_balances, asset_issuer, associate_asset_fields, associate_broker_asset,
    broker_keylet, check_deep_frozen, check_frozen_asset, credit_to_posterior_available_scale,
    credit_to_posterior_broker_cover_scale, direct_send_no_fee_mpt, is_payment_late, loan_keylet,
    max_mpt_amount, minimum_broker_cover, number_field, require_auth, round_to_asset_scale,
    scale_of, set_number_field, tenth_bips_of_value, vault_asset, vault_keylet, vault_scale,
    vault_version, AuthType, VaultBalanceChange, LOAN_NUMBER_FIELDS, LSF_LOAN_IMPAIRED,
    VAULT_NUMBER_FIELDS,
};
use super::lending_manage::{set_u32_default, unimpair_loan};
use super::lending_set::payment_factor;
use super::vault::VaultVersion;

const OVERPAYMENT: u32 = 0x0001_0000;
const FULL_PAYMENT: u32 = 0x0002_0000;
const LATE_PAYMENT: u32 = 0x0004_0000;
const PAYMENT_FLAGS: u32 = OVERPAYMENT | FULL_PAYMENT | LATE_PAYMENT;
const ALLOW_OVERPAYMENT: u32 = 0x0004_0000;
const PAYMENTS_PER_FEE: u64 = 5;
const MAX_PAYMENTS: u64 = 100;
const NEAR: RoundingMode = RoundingMode::ToNearest;
const DOWN: RoundingMode = RoundingMode::Downward;
const UP: RoundingMode = RoundingMode::Upward;

macro_rules! require_success {
    ($result:expr) => {
        match $result {
            TER::TesSuccess => (),
            ter => return Ok(ter),
        }
    };
}

fn n(value: i64) -> Number {
    Number::from_i64(value)
}

fn payment_scale(loan: &STObject) -> i32 {
    loan.get_i32(&sf::LOAN_SCALE).unwrap_or_default()
}

fn broker_vault(view: &dyn ReadView, loan: &STObject) -> Option<[(Hash256, STObject); 2]> {
    let broker_id = loan.get_h256(&sf::LOAN_BROKER_ID)?;
    let broker = view.read(&broker_keylet(broker_id)).ok()??;
    let vault_id = broker.get_h256(&sf::VAULT_ID)?;
    Some([
        (broker_id, broker),
        (vault_id, view.read(&vault_keylet(vault_id)).ok()??),
    ])
}

fn payment_input(tx: &STObject) -> Result<(Hash256, AccountId, STAmount), TxEngineError> {
    let (Some(id), Some(borrower), Some(amount)) = (
        tx.get_h256(&sf::LOAN_ID),
        tx.get_account(&sf::ACCOUNT),
        tx.get_amount(&sf::AMOUNT),
    ) else {
        return Err(TxEngineError::MissingField("LoanID, Account or Amount"));
    };
    Ok((id, borrower, amount))
}

/// `LoanPay` (`ttLOAN_PAY = 84`).
#[derive(Debug, Clone, Copy, Default)]
pub struct LoanPay;

impl Transactor for LoanPay {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        lending_features(ctx)
    }

    fn flags_mask(&self, _: &PreflightContext<'_>) -> u32 {
        TF_UNIVERSAL_MASK & !PAYMENT_FLAGS
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.tx.get_h256(&sf::LOAN_ID).is_none_or(|id| id.is_zero()) {
            return TER::TemInvalid;
        }
        if ctx
            .tx
            .get_amount(&sf::AMOUNT)
            .is_none_or(|amount| amount.signum() <= 0)
        {
            return TER::TemBadAmount;
        }
        if (ctx.tx.get_u32(&sf::FLAGS).unwrap_or_default() & PAYMENT_FLAGS).count_ones() > 1 {
            return TER::TemInvalidFlag;
        }
        TER::TesSuccess
    }

    fn calculate_base_fee(&self, ctx: &PreclaimContext<'_>) -> u64 {
        let base = default_base_fee(ctx.view, ctx.tx);
        let flags = ctx.tx.get_u32(&sf::FLAGS).unwrap_or_default();
        if flags & (LATE_PAYMENT | FULL_PAYMENT) != 0 {
            return base;
        }
        let estimate = || -> Option<u64> {
            let (id, _, amount) = payment_input(ctx.tx).ok()?;
            let loan = ctx.view.read(&loan_keylet(id)).ok()??;
            if payments_remaining(&loan) <= PAYMENTS_PER_FEE as u32
                || is_payment_late(ctx.view, &loan)
            {
                return None;
            }
            let [_, (_, vault)] = broker_vault(ctx.view, &loan)?;
            if vault_asset(&vault).ok()? != amount.issue() {
                return None;
            }
            let periodic = round_to_asset_scale(
                amount.issue(),
                number_field(&loan, &sf::PERIODIC_PAYMENT).ok()?,
                payment_scale(&loan),
                UP,
            )
            .ok()?
            .add_round(number_field(&loan, &sf::LOAN_SERVICE_FEE).ok()?, NEAR)
            .ok()?;
            if periodic <= Number::ZERO || amount.signum() <= 0 {
                return None;
            }
            let amount = Number::from_amount(&amount);
            let mode = if flags & OVERPAYMENT != 0 { UP } else { DOWN };
            if ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_1_3)
                && amount >= periodic.mul_round(n(MAX_PAYMENTS as i64), mode).ok()?
            {
                return Some(MAX_PAYMENTS / PAYMENTS_PER_FEE);
            }
            let payments = amount
                .div_round(periodic, mode)
                .ok()?
                .to_int128(mode)
                .ok()?
                .max(1);
            Some(u64::try_from(payments).ok()?.div_ceil(PAYMENTS_PER_FEE))
        };
        base.saturating_mul(estimate().unwrap_or(1))
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let check = || -> Result<TER, TxEngineError> {
            let (id, borrower, amount) = payment_input(ctx.tx)?;
            let Some(loan) = ctx.view.read(&loan_keylet(id))? else {
                return Ok(TER::TecNoEntry);
            };
            if loan.get_account(&sf::BORROWER) != Some(borrower) {
                return Ok(TER::TecNoPermission);
            }
            if ctx.tx.is_flag(OVERPAYMENT) && !loan.is_flag(ALLOW_OVERPAYMENT) {
                return Ok(
                    if ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_1_3) {
                        TER::TecNoPermission
                    } else {
                        TER::TemInvalidFlag
                    },
                );
            }
            if payments_remaining(&loan) == 0
                || number_field(&loan, &sf::PRINCIPAL_OUTSTANDING)?.is_zero()
            {
                return Ok(TER::TecKilled);
            }
            let Some([_, (_, vault)]) = broker_vault(ctx.view, &loan) else {
                return Ok(TER::TefBadLedger);
            };
            let asset = vault_asset(&vault)?;
            if asset != amount.issue() {
                return Ok(TER::TecWrongAsset);
            }
            let Some(vault_account) = vault.get_account(&sf::ACCOUNT) else {
                return Ok(TER::TefBadLedger);
            };
            require_success!(check_frozen_asset(ctx.view, &borrower, &asset)?);
            require_success!(check_deep_frozen(ctx.view, &vault_account, &asset)?);
            // Legacy requireAuth is strong for MPTs and weak for trust lines.
            let auth = if matches!(asset, Issue::Mpt { .. }) {
                AuthType::StrongAuth
            } else {
                AuthType::WeakAuth
            };
            require_success!(require_auth(ctx.view, &asset, &borrower, auth)?);
            if account_holds(ctx.view, &borrower, &asset, true, true, true)? < amount {
                return Ok(TER::TecInsufficientFunds);
            }
            Ok(TER::TesSuccess)
        };
        check().unwrap_or(TER::TefException)
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let (id, borrower, amount) = payment_input(ctx.tx)?;
        let Some(mut loan) = ctx.view.peek(&loan_keylet(id))? else {
            return Ok(TER::TefBadLedger);
        };
        let Some([(broker_id, mut broker), (vault_id, mut vault)]) = broker_vault(ctx.view, &loan)
        else {
            return Ok(TER::TefBadLedger);
        };
        let (Some(vault_account), Some(owner), Some(broker_account)) = (
            vault.get_account(&sf::ACCOUNT),
            broker.get_account(&sf::OWNER),
            broker.get_account(&sf::ACCOUNT),
        ) else {
            return Ok(TER::TefBadLedger);
        };
        let view = &mut *ctx.view;
        let asset = vault_asset(&vault)?;
        let version = vault_version(&vault);
        let fixed = version == VaultVersion::FixedPrecision;
        let vault_scale = vault_scale(&vault)?;
        let debt = number_field(&broker, &sf::DEBT_TOTAL)?;
        let cover = number_field(&broker, &sf::COVER_AVAILABLE)?;
        let cover_rate = broker.get_u32(&sf::COVER_RATE_MINIMUM).unwrap_or_default();
        let min_cover = if view.rules().enabled(&feature_ids::FIX_CLEANUP3_2_0) {
            minimum_broker_cover(debt, cover_rate, &vault)?
        } else {
            round_to_asset_scale(
                asset,
                tenth_bips_of_value(debt, cover_rate, UP)?,
                payment_scale(&loan),
                UP,
            )?
        };
        let pay_owner = cover >= min_cover
            && check_deep_frozen(view, &owner, &asset)?.is_tes_success()
            && require_auth(view, &asset, &owner, AuthType::StrongAuth)?.is_tes_success();
        let payee = if pay_owner { owner } else { broker_account };
        if !pay_owner {
            require_success!(check_deep_frozen(view, &payee, &asset)?);
        }
        if loan.is_flag(LSF_LOAN_IMPAIRED) {
            require_success!(unimpair_loan(view, &mut loan, &mut vault, asset)?);
        }
        let before_interest = if fixed {
            LoanState::read(&loan)?.interest()?
        } else {
            Number::ZERO
        };
        let flags = ctx.tx.get_u32(&sf::FLAGS).unwrap_or_default() & PAYMENT_FLAGS;
        let amount = Number::from_amount(&amount);
        let parts = match loan_make_payment(asset, view, &mut loan, &broker, amount, flags)? {
            Ok(parts) => parts,
            Err(ter) => return Ok(ter),
        };
        let paid_parts = [parts.principal, parts.interest, parts.fee];
        if paid_parts.into_iter().any(Number::is_negative) {
            return Ok(TER::TecLimitExceeded);
        }
        let available = number_field(&vault, &sf::ASSETS_AVAILABLE)?;
        let total = number_field(&vault, &sf::ASSETS_TOTAL)?;
        let paid = parts.principal.add_round(parts.interest, NEAR)?;
        let (total_delta, debt_delta) = if version == VaultVersion::Legacy {
            let change = parts.value_change;
            (change, paid.sub_round(change, NEAR)?)
        } else {
            (parts.interest, parts.principal)
        };
        let vault_payment = if fixed {
            credit_to_posterior_available_scale(&vault, paid, DOWN)?
        } else {
            round_to_asset_scale(asset, paid, vault_scale, DOWN)?.to_stamount(asset, DOWN)?
        };
        let broker_payment = if fixed && !pay_owner {
            credit_to_posterior_broker_cover_scale(&vault, &broker, parts.fee, DOWN)?
        } else {
            parts.fee.to_stamount(asset, NEAR)?
        };
        if fixed {
            let debt = debt.sub_round(debt_delta, NEAR)?;
            set_number_field(&mut broker, sf::DEBT_TOTAL, debt)?;
            let yield_delta = LoanState::read(&loan)?
                .interest()?
                .sub_round(before_interest, NEAR)?;
            require_success!(adjust_vault_balances(
                &mut vault,
                &VaultBalanceChange {
                    cash: Some(vault_payment),
                    deployed: -parts.principal,
                    yield_: yield_delta,
                    ..Default::default()
                },
            )?);
        } else {
            adjust_imprecise_number(
                &mut broker,
                sf::DEBT_TOTAL,
                -debt_delta,
                asset,
                vault_scale,
                NEAR,
            )?;
            let cash = available.add_round(Number::from_amount(&vault_payment), NEAR)?;
            set_number_field(&mut vault, sf::ASSETS_AVAILABLE, cash)?;
            let new_total = total.add_round(total_delta, NEAR)?;
            set_number_field(&mut vault, sf::ASSETS_TOTAL, new_total)?;
        }
        if !pay_owner {
            let fee = if fixed {
                Number::from_amount(&broker_payment)
            } else {
                parts.fee
            };
            let new_cover = cover.add_round(fee, NEAR)?;
            set_number_field(&mut broker, sf::COVER_AVAILABLE, new_cover)?;
        }
        require_success!(associate_asset_fields(
            &mut loan,
            asset,
            &LOAN_NUMBER_FIELDS
        )?);
        require_success!(associate_broker_asset(&mut broker, asset)?);
        require_success!(associate_asset_fields(
            &mut vault,
            asset,
            &VAULT_NUMBER_FIELDS
        )?);
        let available_after = number_field(&vault, &sf::ASSETS_AVAILABLE)?;
        let total_after = number_field(&vault, &sf::ASSETS_TOTAL)?;
        let terminal = fixed && payments_remaining(&loan) == 0;
        if available_after == available && !terminal {
            return Ok(TER::TecPrecisionLoss);
        }
        if !fixed && (total_after == total) != total_delta.is_zero() {
            return Ok(if total_delta.is_zero() {
                TER::TecInternal
            } else {
                TER::TecPrecisionLoss
            });
        }
        if available_after > total_after {
            return Ok(TER::TecInternal);
        }
        view.update(id, loan)?;
        view.update(broker_id, broker)?;
        view.update(vault_id, vault)?;
        if terminal
            && available_after == available
            && vault_payment.is_zero()
            && (broker_payment.is_zero() || payee == borrower)
        {
            return Ok(TER::TesSuccess);
        }
        let skip_payee_auth = view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0);
        if !skip_payee_auth && !vault_payment.is_zero() {
            require_success!(require_auth(
                view,
                &asset,
                &vault_account,
                AuthType::StrongAuth
            )?);
        }
        if !broker_payment.is_zero() {
            if payee == borrower {
                let Some(balance) = view
                    .read(&Keylet::account(&payee))?
                    .and_then(|sle| sle.get_amount(&sf::BALANCE))
                else {
                    return Ok(TER::TefBadLedger);
                };
                let ter = add_empty_holding_unsponsored(view, &payee, balance.mantissa(), &asset)?;
                if !ter.is_tes_success() && ter != TER::TecDuplicate {
                    return Ok(ter);
                }
            }
            if !skip_payee_auth {
                require_success!(require_auth(view, &asset, &payee, AuthType::StrongAuth)?);
            }
        }
        let receivers = [(vault_account, vault_payment), (payee, broker_payment)];
        send_payments(view, &borrower, asset, receivers)
    }
}

/// Fee-waived `accountSendMulti`: credit transit receivers before one sender debit.
fn send_payments(
    view: &mut dyn ApplyView,
    from: &AccountId,
    asset: Issue,
    payments: [(AccountId, STAmount); 2],
) -> Result<TER, TxEngineError> {
    let issuer = asset_issuer(&asset)?;
    let mut mpt_room = if let Issue::Mpt { mpt_id } = asset {
        let Some(iss) = view.read(&Keylet::mptoken_issuance(&mpt_id))? else {
            return Ok(TER::TecObjectNotFound);
        };
        Some(if *from == issuer {
            max_mpt_amount(&iss).saturating_sub(iss.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0))
        } else {
            i64::MAX as u64
        })
    } else {
        None
    };
    let post =
        |view: &mut dyn ApplyView, from: &AccountId, to: &AccountId, amount: &STAmount| match asset
        {
            Issue::Xrp => account_send(view, from, to, amount, true),
            Issue::Iou { .. } => ripple_credit(view, from, to, amount),
            Issue::Mpt { mpt_id } => {
                direct_send_no_fee_mpt(view, from, to, &mpt_id, amount.mantissa())
            }
        };
    let mut debit = STAmount::zero_for_issue(asset);
    for (to, amount) in payments {
        if amount.is_negative() {
            return Ok(TER::TecInternal);
        }
        if &to == from || amount.is_zero() {
            continue;
        }
        if let Some(room) = &mut mpt_room {
            let value = amount.mantissa();
            if *room < value {
                return Ok(if *from == issuer {
                    TER::TecPathDry
                } else {
                    TER::TecInternal
                });
            }
            *room -= value;
        }
        if asset == Issue::Xrp && (to.is_zero() || !view.exists(&Keylet::account(&to))?) {
            continue;
        }
        let sender = if *from == issuer || to == issuer || issuer == AccountId::NO_ACCOUNT {
            from
        } else {
            debit = match debit {
                // Both XRP legs fit in i64 even when the sender can't pay.
                STAmount::Xrp { drops, .. } => {
                    let Some(new_drops) = drops.checked_add(amount.mantissa()) else {
                        return Ok(TER::TecInternal);
                    };
                    STAmount::Xrp {
                        drops: new_drops,
                        negative: false,
                    }
                }
                _ => debit.add(&amount)?,
            };
            &issuer
        };
        require_success!(post(view, sender, &to, &amount)?);
    }
    if debit.is_zero() {
        return Ok(TER::TesSuccess);
    }
    match post(view, from, &issuer, &debit)? {
        TER::TelFailedProcessing => Ok(TER::TecFailedProcessing),
        ter => Ok(ter),
    }
}

#[derive(Clone, Copy)]
struct LoanPaymentParts {
    principal: Number,
    interest: Number,
    fee: Number,
    value_change: Number,
}

impl LoanPaymentParts {
    fn accumulate(&mut self, other: Self) -> Result<(), TxEngineError> {
        self.principal = self.principal.add_round(other.principal, NEAR)?;
        self.interest = self.interest.add_round(other.interest, NEAR)?;
        self.fee = self.fee.add_round(other.fee, NEAR)?;
        self.value_change = self.value_change.add_round(other.value_change, NEAR)?;
        Ok(())
    }
}

#[derive(Clone, Copy, Default)]
struct LoanState {
    value: Number,
    principal: Number,
    fee: Number,
}

impl LoanState {
    fn read(loan: &STObject) -> Result<Self, TxEngineError> {
        Ok(Self {
            value: number_field(loan, &sf::TOTAL_VALUE_OUTSTANDING)?,
            principal: number_field(loan, &sf::PRINCIPAL_OUTSTANDING)?,
            fee: number_field(loan, &sf::MANAGEMENT_FEE_OUTSTANDING)?,
        })
    }

    fn interest(self) -> Result<Number, TxEngineError> {
        self.value
            .sub_round(self.principal, NEAR)?
            .sub_round(self.fee, NEAR)
    }

    fn write(self, loan: &mut STObject) -> Result<(), TxEngineError> {
        set_number_field(loan, sf::TOTAL_VALUE_OUTSTANDING, self.value)?;
        set_number_field(loan, sf::PRINCIPAL_OUTSTANDING, self.principal)?;
        set_number_field(loan, sf::MANAGEMENT_FEE_OUTSTANDING, self.fee)
    }
}

/// Tracked reductions and the interest and fees not included in the schedule.
#[derive(Clone, Copy)]
struct Installment {
    tracked: LoanState,
    extra_interest: Number,
    extra_fee: Number,
    final_payment: bool,
}

impl Installment {
    fn due(self) -> Result<Number, TxEngineError> {
        self.tracked
            .value
            .add_round(self.extra_interest, NEAR)?
            .add_round(self.extra_fee, NEAR)
    }

    fn apply(self, loan: &mut STObject) -> Result<LoanPaymentParts, TxEngineError> {
        let due = loan.get_u32(&sf::NEXT_PAYMENT_DUE_DATE).unwrap_or_default();
        set_u32_default(loan, sf::PREVIOUS_PAYMENT_DUE_DATE, due)?;
        if self.final_payment {
            loan.remove(&sf::PAYMENT_REMAINING);
            loan.remove(&sf::NEXT_PAYMENT_DUE_DATE);
            LoanState::default().write(loan)?;
        } else {
            let state = LoanState::read(loan)?;
            let remaining = payments_remaining(loan);
            let interval = loan.get_u32(&sf::PAYMENT_INTERVAL).unwrap_or_default();
            loan.set_u32(sf::PAYMENT_REMAINING, remaining - 1)?;
            set_u32_default(loan, sf::NEXT_PAYMENT_DUE_DATE, due.wrapping_add(interval))?;
            LoanState {
                value: state.value.sub_round(self.tracked.value, NEAR)?,
                principal: state.principal.sub_round(self.tracked.principal, NEAR)?,
                fee: state.fee.sub_round(self.tracked.fee, NEAR)?,
            }
            .write(loan)?;
        }
        let LoanState {
            value,
            principal,
            fee,
        } = self.tracked;
        Ok(LoanPaymentParts {
            principal,
            interest: value
                .sub_round(principal.add_round(fee, NEAR)?, NEAR)?
                .add_round(self.extra_interest, NEAR)?,
            fee: fee.add_round(self.extra_fee, NEAR)?,
            value_change: self.extra_interest,
        })
    }
}

fn payments_remaining(loan: &STObject) -> u32 {
    loan.get_u32(&sf::PAYMENT_REMAINING).unwrap_or_default()
}

fn last_due(loan: &STObject) -> u32 {
    loan.get_u32(&sf::PREVIOUS_PAYMENT_DUE_DATE)
        .unwrap_or_default()
        .max(loan.get_u32(&sf::START_DATE).unwrap_or_default())
}

fn periodic_rate(rate: u32, seconds: u32) -> Result<Number, TxEngineError> {
    tenth_bips_of_value(n(i64::from(seconds)), rate, NEAR)?.div_round(n(365 * 24 * 60 * 60), NEAR)
}

/// Shared terms of the amortization schedule. The loan's current periodic
/// payment can change after a successful overpayment; the rates and scale do not.
struct Schedule {
    asset: Issue,
    scale: i32,
    rate: Number,
    management_rate: u32,
    /// fixCleanup3_2_0: stabilized payment factor, up/down target rounding and
    /// the exact-principal pin on overpayment. Off = rippled's legacy behaviour.
    fix_3_2_0: bool,
}

impl Schedule {
    fn round(&self, value: Number, mode: RoundingMode) -> Result<Number, TxEngineError> {
        round_to_asset_scale(self.asset, value, self.scale, mode)
    }

    fn factor(&self, count: u32) -> Result<Number, TxEngineError> {
        // Same formula LoanSet uses (rippled computePaymentFactor), including the
        // pre-fixCleanup3_2_0 direct `(1 + r)^n - 1` form.
        payment_factor(self.rate, count, self.fix_3_2_0)
    }

    fn principal(&self, payment: Number, count: u32) -> Result<Number, TxEngineError> {
        if count == 0 || self.rate.is_zero() {
            payment.mul_round(n(i64::from(count)), NEAR)
        } else {
            payment.div_round(self.factor(count)?, NEAR)
        }
    }

    fn theoretical(&self, payment: Number, count: u32) -> Result<LoanState, TxEngineError> {
        let value = payment.mul_round(n(i64::from(count)), NEAR)?;
        let principal = if self.rate.is_zero() {
            value
        } else {
            self.principal(payment, count)?
        };
        let fee = tenth_bips_of_value(
            value.sub_round(principal, NEAR)?,
            self.management_rate,
            NEAR,
        )?;
        Ok(LoanState {
            value,
            principal,
            fee,
        })
    }

    fn split_interest(
        &self,
        raw: Number,
        mode: RoundingMode,
    ) -> Result<(Number, Number), TxEngineError> {
        let gross = self.round(raw, mode)?;
        let fee = tenth_bips_of_value(gross, self.management_rate, NEAR)?;
        let fee = self.round(fee, DOWN)?;
        Ok((gross.sub_round(fee, NEAR)?, fee))
    }

    fn installment(&self, loan: &STObject) -> Result<Installment, TxEngineError> {
        let old = LoanState::read(loan)?;
        let count = payments_remaining(loan);
        let payment = number_field(loan, &sf::PERIODIC_PAYMENT)?;
        let cap = self.round(payment, UP)?;
        let mut installment = Installment {
            tracked: old,
            extra_fee: number_field(loan, &sf::LOAN_SERVICE_FEE)?,
            extra_interest: Number::ZERO,
            final_payment: count == 1 || old.value <= cap,
        };
        if installment.final_payment {
            return Ok(installment);
        }
        let target = self.theoretical(payment, count - 1)?;
        let zero = Number::ZERO;
        let old_interest = old.interest()?;
        // fixCleanup3_2_0 rounds the target principal up and interest down;
        // before it, both use the ambient (to-nearest) mode.
        let (principal_mode, interest_mode) = if self.fix_3_2_0 {
            (UP, DOWN)
        } else {
            (NEAR, NEAR)
        };
        let mut principal = old
            .principal
            .sub_round(self.round(target.principal, principal_mode)?, NEAR)?
            .max(zero)
            .min(old.principal);
        let mut interest = old_interest
            .sub_round(self.round(target.interest()?, interest_mode)?, NEAR)?
            .max(zero)
            .min(cap.sub_round(principal, NEAR)?.max(zero))
            .min(old_interest);
        let mut fee = old
            .fee
            .sub_round(self.round(target.fee, NEAR)?, NEAR)?
            .max(zero)
            .min(cap.sub_round(principal.add_round(interest, NEAR)?, NEAR)?)
            .min(old.fee);
        let sum = |p: Number, i: Number, f: Number| p.add_round(i, NEAR)?.add_round(f, NEAR);
        // When the parts exceed the installment, reduce interest first, then
        // management fees, and finally principal.
        let mut excess = sum(principal, interest, fee)?.sub_round(old.value.min(cap), NEAR)?;
        for part in [&mut interest, &mut fee, &mut principal] {
            if excess <= zero {
                break;
            }
            let take = (*part).min(excess);
            *part = part.sub_round(take, NEAR)?;
            excess = excess.sub_round(take, NEAR)?;
        }
        installment.tracked = LoanState {
            value: sum(principal, interest, fee)?.max(zero).min(old.value),
            principal: principal.max(zero).min(old.principal),
            fee: fee.max(zero).min(old.fee),
        };
        Ok(installment)
    }

    fn overpay(
        &self,
        loan: &mut STObject,
        extra: Number,
    ) -> Result<Option<LoanPaymentParts>, TxEngineError> {
        let zero = Number::ZERO;
        if extra <= zero {
            return Ok(None);
        }
        let charge =
            |field| tenth_bips_of_value(extra, loan.get_u32(&field).unwrap_or_default(), NEAR);
        let (interest, management) =
            self.split_interest(charge(sf::OVERPAYMENT_INTEREST_RATE)?, NEAR)?;
        let fee = self.round(charge(sf::OVERPAYMENT_FEE)?, NEAR)?;
        let reduction = extra
            .sub_round(interest, NEAR)?
            .sub_round(management, NEAR)?
            .sub_round(fee, NEAR)?;
        if reduction <= zero {
            return Ok(None);
        }

        let count = payments_remaining(loan);
        let old = LoanState::read(loan)?;
        let payment = number_field(loan, &sf::PERIODIC_PAYMENT)?;
        let theoretical_old = self.theoretical(payment, count)?;
        let principal = theoretical_old
            .principal
            .sub_round(reduction, NEAR)?
            .max(zero);
        let new_payment = if self.rate.is_zero() {
            principal.div_round(n(i64::from(count)), NEAR)?
        } else {
            principal.mul_round(self.factor(count)?, NEAR)?
        };
        if new_payment <= zero {
            return Ok(None);
        }
        let new_value = new_payment.mul_round(n(i64::from(count)), NEAR)?;
        // Preserve accumulated rounding discrepancies when recalculating the schedule.
        let p_error = old.principal.sub_round(theoretical_old.principal, NEAR)?;
        let i_error = old
            .interest()?
            .sub_round(theoretical_old.interest()?, NEAR)?;
        let f_error = old.fee.sub_round(theoretical_old.fee, NEAR)?;
        let errors = p_error.add_round(i_error, NEAR)?.add_round(f_error, NEAR)?;
        let theoretical_value = new_value.add_round(errors, NEAR)?;
        let (theoretical_principal, gross, theoretical_fee) = if self.fix_3_2_0 {
            // Pin the principal to the exact reduction and re-derive the fee.
            let principal = old.principal.sub_round(reduction, NEAR)?;
            let gross = theoretical_value.sub_round(principal, NEAR)?;
            (
                principal,
                gross,
                tenth_bips_of_value(gross, self.management_rate, NEAR)?,
            )
        } else {
            // Legacy: the new theoretical state plus each component's preserved
            // error; gross interest is interest + management fee (rippled
            // LoanState::interestOutstanding).
            let state = self.theoretical(new_payment, count)?;
            let interest = state.interest()?.add_round(i_error, NEAR)?;
            let fee = state.fee.add_round(f_error, NEAR)?;
            (
                state.principal.add_round(p_error, NEAR)?,
                interest.add_round(fee, NEAR)?,
                fee,
            )
        };
        let rounded_principal = self
            .round(theoretical_principal, UP)?
            .max(zero)
            .min(old.principal);
        let rounded = LoanState {
            value: self
                .round(rounded_principal.add_round(gross, NEAR)?, UP)?
                .max(zero)
                .min(old.value),
            principal: rounded_principal,
            fee: self.round(theoretical_fee, NEAR)?.max(zero).min(old.fee),
        };
        let first_principal = self
            .principal(new_payment, count)?
            .sub_round(self.principal(new_payment, count - 1)?, NEAR)?;
        let value_mode = if self.rate.is_zero() { NEAR } else { UP };
        let value = new_payment.mul_round(n(i64::from(count)), value_mode)?;
        let scale = self.scale.max(scale_of(value, self.asset, value_mode)?);
        let rounded_payment = round_to_asset_scale(self.asset, new_payment, scale, UP)?;
        let value_change = rounded.interest()?.sub_round(old.interest()?, NEAR)?;
        if rounded.principal >= old.principal
            || rounded.value <= zero
            || first_principal <= zero
            || rounded_payment.is_zero()
            || value_change > zero
            || rounded
                .value
                .div_round(rounded_payment, UP)?
                .to_int128(UP)?
                != i128::from(count)
        {
            // An overpayment that would break the existing schedule is ignored,
            // not a failure of the regular installment(s) already made.
            return Ok(None);
        }
        rounded.write(loan)?;
        set_number_field(loan, sf::PERIODIC_PAYMENT, new_payment)?;
        Ok(Some(LoanPaymentParts {
            principal: old.principal.sub_round(rounded.principal, NEAR)?,
            interest,
            fee: fee.add_round(management, NEAR)?,
            value_change: value_change.add_round(interest, NEAR)?,
        }))
    }
}

fn loan_make_payment(
    asset: Issue,
    view: &dyn ReadView,
    loan: &mut STObject,
    broker: &STObject,
    amount: Number,
    flags: u32,
) -> Result<Result<LoanPaymentParts, TER>, TxEngineError> {
    let count = payments_remaining(loan);
    let due = loan.get_u32(&sf::NEXT_PAYMENT_DUE_DATE).unwrap_or_default();
    if due == 0 {
        return Ok(Err(TER::TecInternal));
    }
    match (is_payment_late(view, loan), flags == LATE_PAYMENT) {
        (true, false) => return Ok(Err(TER::TecExpired)),
        (false, true) => return Ok(Err(TER::TecTooSoon)),
        _ => (),
    }
    let interval = loan.get_u32(&sf::PAYMENT_INTERVAL).unwrap_or_default();
    let rate = loan.get_u32(&sf::INTEREST_RATE).unwrap_or_default();
    let schedule = Schedule {
        asset,
        scale: payment_scale(loan),
        rate: periodic_rate(rate, interval)?,
        management_rate: u32::from(broker.get_u16(&sf::MANAGEMENT_FEE_RATE).unwrap_or_default()),
        fix_3_2_0: view.rules().enabled(&feature_ids::FIX_CLEANUP3_2_0),
    };
    let first = match flags {
        FULL_PAYMENT => {
            let state = LoanState::read(loan)?;
            if count <= 1 {
                return Ok(Err(TER::TecKilled));
            }
            let principal =
                schedule.principal(number_field(loan, &sf::PERIODIC_PAYMENT)?, count)?;
            let elapsed = view.parent_close_time().saturating_sub(last_due(loan));
            let accrued = if elapsed == 0 || interval == 0 {
                Number::ZERO
            } else {
                principal
                    .mul_round(schedule.rate, NEAR)?
                    .mul_round(n(i64::from(elapsed)), NEAR)?
                    .div_round(n(i64::from(interval)), NEAR)?
            };
            let close_rate = loan.get_u32(&sf::CLOSE_INTEREST_RATE).unwrap_or_default();
            let penalty = tenth_bips_of_value(principal, close_rate, NEAR)?;
            let (interest, fee) =
                schedule.split_interest(accrued.add_round(penalty, NEAR)?, DOWN)?;
            let scheduled = state.interest()?;
            // The derived interest is rounded before rebuilding tracked value.
            let value = state.principal.add_round(scheduled, NEAR)?;
            let value = value.add_round(state.fee, NEAR)?;
            let close_fee = schedule.round(number_field(loan, &sf::CLOSE_PAYMENT_FEE)?, NEAR)?;
            Installment {
                tracked: LoanState { value, ..state },
                extra_interest: interest.sub_round(scheduled, NEAR)?,
                extra_fee: close_fee.add_round(fee, NEAR)?.sub_round(state.fee, NEAR)?,
                final_payment: true,
            }
        }
        LATE_PAYMENT => {
            let principal = number_field(loan, &sf::PRINCIPAL_OUTSTANDING)?;
            let mut payment = schedule.installment(loan)?;
            let elapsed = view.parent_close_time().saturating_sub(due);
            let late_rate = loan.get_u32(&sf::LATE_INTEREST_RATE).unwrap_or_default();
            let rate = periodic_rate(late_rate, elapsed)?;
            let (interest, fee) =
                schedule.split_interest(principal.mul_round(rate, NEAR)?, NEAR)?;
            payment.extra_interest = interest;
            payment.extra_fee = payment
                .extra_fee
                .add_round(number_field(loan, &sf::LATE_PAYMENT_FEE)?, NEAR)?
                .add_round(fee, NEAR)?;
            payment
        }
        _ if count == 0 => return Ok(Err(TER::TecInsufficientPayment)),
        _ => schedule.installment(loan)?,
    };
    let mut paid = first.due()?;
    if paid > amount {
        return Ok(Err(TER::TecInsufficientPayment));
    }
    let mut parts = first.apply(loan)?;
    if matches!(flags, FULL_PAYMENT | LATE_PAYMENT) {
        return Ok(Ok(parts));
    }
    let mut installments = 1;
    while installments < MAX_PAYMENTS && payments_remaining(loan) != 0 {
        let payment = schedule.installment(loan)?;
        let next = paid.add_round(payment.due()?, NEAR)?;
        if next > amount {
            break;
        }
        paid = next;
        parts.accumulate(payment.apply(loan)?)?;
        installments += 1;
    }
    if flags == OVERPAYMENT
        && loan.is_flag(ALLOW_OVERPAYMENT)
        && installments < MAX_PAYMENTS
        && payments_remaining(loan) != 0
    {
        let limit = if view.rules().enabled(&feature_ids::FIX_CLEANUP3_1_3) {
            schedule.round(amount, RoundingMode::TowardsZero)?
        } else {
            amount
        };
        if limit > paid {
            let raw = limit
                .sub_round(paid, NEAR)?
                .min(number_field(loan, &sf::TOTAL_VALUE_OUTSTANDING)?);
            let extra = if schedule.fix_3_2_0 {
                schedule.round(raw, DOWN)?
            } else {
                raw
            };
            if let Some(tail) = schedule.overpay(loan, extra)? {
                parts.accumulate(tail)?;
            }
        }
    }
    Ok(Ok(parts))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flags::TF_FULLY_CANONICAL_SIG;
    use crate::tx::lending_tests::{
        apply, create_broker, devnet_rules, env_with, seed, tx, xrp_balance, Env,
    };
    use xrpl_codec::{LedgerEntryType, TransactionType};

    const LOAN: Hash256 = Hash256([0x84; 32]);

    fn fixture(version: u8) -> (Env, Keylet, AccountId) {
        let mut e = env_with(devnet_rules(&[]), Issue::Xrp, Some(version), None);
        let (broker, _) = create_broker(&mut e);
        let vault = Keylet::new(e.vault_id, LedgerEntryType::Vault);
        let borrower = e.evan.2;
        let pseudo = e
            .view
            .read(&vault)
            .unwrap()
            .unwrap()
            .get_account(&sf::ACCOUNT)
            .unwrap();
        seed(&mut e.view, |view| {
            let mut loan = STObject::new();
            loan.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Loan.as_u16())
                .unwrap();
            loan.set_u32(sf::FLAGS, 0).unwrap();
            loan.set_u64(sf::OWNER_NODE, 0).unwrap();
            loan.set_u64(sf::LOAN_BROKER_NODE, 0).unwrap();
            loan.set_h256(sf::LOAN_BROKER_ID, broker.key).unwrap();
            loan.set_u32(sf::LOAN_SEQUENCE, 1).unwrap();
            loan.set_account(sf::BORROWER, borrower).unwrap();
            loan.set_u32(sf::START_DATE, 500).unwrap();
            loan.set_u32(sf::PAYMENT_INTERVAL, 1000).unwrap();
            loan.set_u32(sf::GRACE_PERIOD, 50).unwrap();
            loan.set_u32(sf::NEXT_PAYMENT_DUE_DATE, 1500).unwrap();
            loan.set_u32(sf::PAYMENT_REMAINING, 10).unwrap();
            loan.set_i32(sf::LOAN_SCALE, 0).unwrap();
            for (field, value) in [
                (sf::PERIODIC_PAYMENT, 100),
                (sf::TOTAL_VALUE_OUTSTANDING, 1000),
                (sf::PRINCIPAL_OUTSTANDING, 1000),
                (sf::LOAN_SERVICE_FEE, 2),
            ] {
                set_number_field(&mut loan, field, n(value)).unwrap();
            }
            view.insert(LOAN, loan).unwrap();
            let mut b = view.peek(&broker).unwrap().unwrap();
            b.set_u32(sf::OWNER_COUNT, 1).unwrap();
            set_number_field(&mut b, sf::DEBT_TOTAL, n(1000)).unwrap();
            view.update(broker.key, b).unwrap();
            let mut v = view.peek(&vault).unwrap().unwrap();
            set_number_field(&mut v, sf::ASSETS_TOTAL, n(10_000)).unwrap();
            set_number_field(&mut v, sf::ASSETS_AVAILABLE, n(9000)).unwrap();
            if version == 2 {
                set_number_field(&mut v, sf::ASSETS_DEPLOYED, n(1000)).unwrap();
            }
            view.update(vault.key, v).unwrap();
            assert_eq!(
                account_send(
                    view,
                    &borrower,
                    &pseudo,
                    &STAmount::xrp(9000).unwrap(),
                    true
                )
                .unwrap(),
                TER::TesSuccess
            );
        });
        (e, broker, pseudo)
    }

    fn loan(view: &dyn ReadView) -> STObject {
        view.read(&Keylet::new(LOAN, LedgerEntryType::Loan))
            .unwrap()
            .unwrap()
    }

    fn edit_loan(e: &mut Env, edit: impl FnOnce(&mut STObject)) {
        seed(&mut e.view, |view| {
            let mut l = loan(view);
            edit(&mut l);
            view.update(LOAN, l).unwrap();
        });
    }

    fn pay_tx(e: &Env, seq: u32, amount: u64, flags: u32) -> STObject {
        tx(&e.evan, seq, TransactionType::LoanPay, |tx| {
            tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | flags)
                .unwrap();
            tx.set_h256(sf::LOAN_ID, LOAN).unwrap();
            tx.set_amount(sf::AMOUNT, STAmount::xrp(amount).unwrap())
                .unwrap();
        })
    }

    #[test]
    fn loan_pay_xrp_settlement_debits_only_existing_receivers() {
        let (mut e, _, pseudo) = fixture(2);
        let borrower = e.evan.2;
        let before = xrp_balance(&e.view, &borrower);
        let missing = AccountId::from_slice(&[0x84; 20]).unwrap();
        seed(&mut e.view, |view| {
            // TokenHelpers.cpp::accountSendMultiIOU skips a missing XRP receiver
            // before accumulating the debit. Only the 15 drops delivered count.
            assert_eq!(
                send_payments(
                    view,
                    &borrower,
                    Issue::Xrp,
                    [
                        (missing, STAmount::xrp(before).unwrap()),
                        (pseudo, STAmount::xrp(15).unwrap()),
                    ],
                )
                .unwrap(),
                TER::TesSuccess
            );
        });
        assert_eq!(xrp_balance(&e.view, &borrower), before - 15);
        assert_eq!(xrp_balance(&e.view, &pseudo), 9015);
    }

    #[test]
    fn loan_pay_mpt_missing_receiver_takes_precedence_over_debit_failure() {
        use crate::tx::lending_tests::seed_mpt;
        use crate::view::Sandbox;

        let (mut e, _, pseudo) = fixture(2);
        let mpt_id = Keylet::make_mpt_id(1, &e.issuer.2);
        let borrower = e.evan.2;
        let missing = e.alice.2;
        seed_mpt(
            &mut e.view,
            e.issuer.2,
            0,
            Some(100),
            None,
            &[(borrower, 10, false), (pseudo, 90, false)],
        );
        let mut view = Sandbox::new(&e.view, crate::flags::ApplyFlags::NONE);
        // TokenHelpers.cpp::directSendNoLimitMultiMPT: the transit credit ignores
        // the aggregate issuance cap, and a missing holding fails before the debit.
        assert_eq!(
            send_payments(
                &mut view,
                &borrower,
                Issue::Mpt { mpt_id },
                [
                    (pseudo, STAmount::mpt(11, false, mpt_id).unwrap()),
                    (missing, STAmount::mpt(1, false, mpt_id).unwrap()),
                ],
            )
            .unwrap(),
            TER::TecNoAuth
        );
        let issuance = Keylet::mptoken_issuance(&mpt_id);
        let balance = |holder| {
            view.read(&Keylet::mptoken(&issuance.key, holder))
                .unwrap()
                .unwrap()
                .get_u64(&sf::MPT_AMOUNT)
        };
        assert_eq!(balance(&pseudo), Some(101));
        assert_eq!(balance(&borrower), Some(10));
    }

    #[test]
    fn loan_pay_mpt_settlement_at_issuance_cap_is_atomic() {
        use crate::tx::lending_tests::{mpt_balance, seed_mpt};

        let (mut e, broker, pseudo) = fixture(2);
        let mpt_id = Keylet::make_mpt_id(1, &e.issuer.2);
        let asset = Issue::Mpt { mpt_id };
        let issuance = Keylet::mptoken_issuance(&mpt_id);
        let vault_key = Keylet::new(e.vault_id, LedgerEntryType::Vault);
        let borrower = e.evan.2;
        let outstanding = |view: &dyn ReadView| {
            view.read(&issuance)
                .unwrap()
                .unwrap()
                .get_u64(&sf::OUTSTANDING_AMOUNT)
        };
        seed_mpt(
            &mut e.view,
            e.issuer.2,
            0,
            Some(10_000),
            None,
            &[(borrower, 1000, false), (pseudo, 9000, false)],
        );
        // Put the fee into broker cover. The broker's missing MPToken will
        // reject the second leg, after the vault's credit was attempted.
        seed(&mut e.view, |view| {
            let mut v = view.peek(&vault_key).unwrap().unwrap();
            v.set_issue(sf::ASSET, asset).unwrap();
            view.update(vault_key.key, v).unwrap();
            let mut b = view.peek(&broker).unwrap().unwrap();
            b.set_u32(sf::COVER_RATE_MINIMUM, 10_000).unwrap();
            view.update(broker.key, b).unwrap();
        });
        let l = loan(&e.view);
        let v = e.view.read(&vault_key).unwrap().unwrap();
        let b = e.view.read(&broker).unwrap().unwrap();
        let payee = b.get_account(&sf::ACCOUNT).unwrap();
        let payment = |seq| {
            tx(&e.evan, seq, TransactionType::LoanPay, |t| {
                t.set_h256(sf::LOAN_ID, LOAN).unwrap();
                t.set_amount(sf::AMOUNT, STAmount::mpt(102, false, mpt_id).unwrap())
                    .unwrap();
            })
        };
        let (first, retry) = (payment(1), payment(2));
        assert_eq!(apply(&mut e.view, first), TER::TecNoAuth);
        assert_eq!(loan(&e.view), l);
        assert_eq!(e.view.read(&vault_key).unwrap().unwrap(), v);
        assert_eq!(e.view.read(&broker).unwrap().unwrap(), b);
        assert_eq!(mpt_balance(&e.view, &mpt_id, &borrower), 1000);
        assert_eq!(mpt_balance(&e.view, &mpt_id, &pseudo), 9000);
        assert_eq!(outstanding(&e.view), Some(10_000));

        seed(&mut e.view, |view| {
            assert_eq!(
                add_empty_holding_unsponsored(view, &payee, 0, &asset).unwrap(),
                TER::TesSuccess
            );
        });
        assert_eq!(apply(&mut e.view, retry), TER::TesSuccess);
        assert_eq!(mpt_balance(&e.view, &mpt_id, &borrower), 898);
        assert_eq!(mpt_balance(&e.view, &mpt_id, &pseudo), 9100);
        assert_eq!(mpt_balance(&e.view, &mpt_id, &payee), 2);
        assert_eq!(outstanding(&e.view), Some(10_000));
    }

    #[test]
    fn loan_pay_assets_deployed_1000_300_150() {
        use crate::tx::lending_tests::{fund_iou, iou, line_balance};
        use xrpl_codec::Currency;

        // LoanPayFixedPrecision_test.cpp::testLendingAssetsDeployedPayments.
        // Seed the post-origination ledger because this tree's LoanSet is a stub.
        let (_, _, issuer) = env_with(devnet_rules(&[]), Issue::Xrp, None, None).issuer;
        let asset = Issue::Iou {
            currency: Currency::from_iso("IOU").unwrap(),
            issuer,
        };
        let mut e = env_with(devnet_rules(&[]), asset, Some(2), Some(6));
        let (broker, _) = create_broker(&mut e);
        let vault = Keylet::new(e.vault_id, LedgerEntryType::Vault);
        let pseudo = e
            .view
            .read(&vault)
            .unwrap()
            .unwrap()
            .get_account(&sf::ACCOUNT)
            .unwrap();
        for (holder, balance) in [(pseudo, 700), (e.evan.2, 300)] {
            let amount = iou(&e, balance, 0);
            fund_iou(&mut e, holder, amount);
        }
        seed(&mut e.view, |view| {
            let mut l = STObject::new();
            l.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Loan.as_u16())
                .unwrap();
            l.set_account(sf::BORROWER, e.evan.2).unwrap();
            l.set_h256(sf::LOAN_BROKER_ID, broker.key).unwrap();
            l.set_u32(sf::START_DATE, 500).unwrap();
            l.set_u32(sf::NEXT_PAYMENT_DUE_DATE, 1500).unwrap();
            l.set_u32(sf::PAYMENT_INTERVAL, 1000).unwrap();
            l.set_u32(sf::PAYMENT_REMAINING, 2).unwrap();
            l.set_i32(sf::LOAN_SCALE, -13).unwrap();
            for (field, value) in [
                (sf::PERIODIC_PAYMENT, 150),
                (sf::PRINCIPAL_OUTSTANDING, 300),
                (sf::TOTAL_VALUE_OUTSTANDING, 300),
            ] {
                set_number_field(&mut l, field, n(value)).unwrap();
            }
            view.insert(LOAN, l).unwrap();
            let mut b = view.peek(&broker).unwrap().unwrap();
            b.set_u32(sf::OWNER_COUNT, 1).unwrap();
            set_number_field(&mut b, sf::DEBT_TOTAL, n(300)).unwrap();
            view.update(broker.key, b).unwrap();
            let mut v = view.peek(&vault).unwrap().unwrap();
            for (field, value) in [
                (sf::ASSETS_AVAILABLE, 700),
                (sf::ASSETS_DEPLOYED, 300),
                (sf::ASSETS_TOTAL, 1000),
            ] {
                set_number_field(&mut v, field, n(value)).unwrap();
            }
            view.update(vault.key, v).unwrap();
        });
        for (seq, deployed, available) in [(1, 150, 850), (2, 0, 1000)] {
            let t = tx(&e.evan, seq, TransactionType::LoanPay, |t| {
                t.set_h256(sf::LOAN_ID, LOAN).unwrap();
                t.set_amount(sf::AMOUNT, iou(&e, 150, 0)).unwrap();
            });
            assert_eq!(apply(&mut e.view, t), TER::TesSuccess, "payment {seq}");
            let v = e.view.read(&vault).unwrap().unwrap();
            assert_eq!(number_field(&v, &sf::ASSETS_DEPLOYED).unwrap(), n(deployed));
            assert_eq!(
                number_field(&v, &sf::ASSETS_AVAILABLE).unwrap(),
                n(available)
            );
            assert_eq!(number_field(&v, &sf::ASSETS_TOTAL).unwrap(), n(1000));
            assert_eq!(
                number_field(&loan(&e.view), &sf::PRINCIPAL_OUTSTANDING).unwrap(),
                n(deployed)
            );
            assert_eq!(line_balance(&e.view, &pseudo, &e), n(available));
        }
    }

    #[test]
    fn loan_pay_regular_posts_only_the_installment() {
        let (mut e, broker, pseudo) = fixture(2);
        let borrower_before = xrp_balance(&e.view, &e.evan.2);
        let owner_before = xrp_balance(&e.view, &e.alice.2);
        let payment = pay_tx(&e, 1, 109, 0);
        assert_eq!(apply(&mut e.view, payment), TER::TesSuccess);
        let l = loan(&e.view);
        assert_eq!(
            number_field(&l, &sf::PRINCIPAL_OUTSTANDING).unwrap(),
            n(900)
        );
        assert_eq!(payments_remaining(&l), 9);
        assert_eq!(l.get_u32(&sf::PREVIOUS_PAYMENT_DUE_DATE), Some(1500));
        assert_eq!(l.get_u32(&sf::NEXT_PAYMENT_DUE_DATE), Some(2500));
        let b = e.view.read(&broker).unwrap().unwrap();
        assert_eq!(number_field(&b, &sf::DEBT_TOTAL).unwrap(), n(900));
        let v = e
            .view
            .read(&Keylet::new(e.vault_id, LedgerEntryType::Vault))
            .unwrap()
            .unwrap();
        assert_eq!(number_field(&v, &sf::ASSETS_AVAILABLE).unwrap(), n(9100));
        assert_eq!(number_field(&v, &sf::ASSETS_DEPLOYED).unwrap(), n(900));
        assert_eq!(number_field(&v, &sf::ASSETS_TOTAL).unwrap(), n(10_000));
        assert_eq!(xrp_balance(&e.view, &pseudo), 9100);
        assert_eq!(xrp_balance(&e.view, &e.alice.2), owner_before + 2);
        assert_eq!(xrp_balance(&e.view, &e.evan.2), borrower_before - 102 - 10);
    }

    #[test]
    fn loan_pay_overpayment_disallowed_preserves_loan() {
        let (mut e, broker, pseudo) = fixture(1);
        let before = loan(&e.view);
        let payment = pay_tx(&e, 1, 111, OVERPAYMENT);
        assert_eq!(apply(&mut e.view, payment), TER::TecNoPermission);
        assert_eq!(loan(&e.view), before);
        let b = e.view.read(&broker).unwrap().unwrap();
        assert_eq!(number_field(&b, &sf::DEBT_TOTAL).unwrap(), n(1000));
        assert_eq!(xrp_balance(&e.view, &pseudo), 9000);
    }

    #[test]
    fn loan_pay_overpayment_recalculates_future_installments() {
        let (mut e, broker, pseudo) = fixture(1);
        edit_loan(&mut e, |l| l.set_flag(ALLOW_OVERPAYMENT));
        let payment = pay_tx(&e, 1, 111, OVERPAYMENT);
        assert_eq!(apply(&mut e.view, payment), TER::TesSuccess);
        let l = loan(&e.view);
        assert_eq!(
            number_field(&l, &sf::PRINCIPAL_OUTSTANDING).unwrap(),
            n(891)
        );
        assert_eq!(number_field(&l, &sf::PERIODIC_PAYMENT).unwrap(), n(99));
        assert_eq!(payments_remaining(&l), 9);
        let b = e.view.read(&broker).unwrap().unwrap();
        assert_eq!(number_field(&b, &sf::DEBT_TOTAL).unwrap(), n(891));
        assert_eq!(xrp_balance(&e.view, &pseudo), 9109);
    }

    #[test]
    fn loan_pay_combined_base_fee() {
        use crate::{flags::ApplyFlags, tx::calculate_base_fee_tx};
        let (e, _, _) = fixture(1);
        let fee = |amount, flags| {
            calculate_base_fee_tx(
                &e.view,
                &pay_tx(&e, 1, amount, flags),
                ApplyFlags::NONE,
                None,
            )
        };
        assert_eq!(fee(510, 0), 10);
        assert_eq!(fee(511, 0), 10);
        assert_eq!(fee(511, OVERPAYMENT), 20);
        assert_eq!(fee(612, 0), 20);
        assert_eq!(fee(50_000, 0), 200);
        assert_eq!(fee(50_000, FULL_PAYMENT), 10);
        assert_eq!(fee(50_000, LATE_PAYMENT), 10);
    }

    #[test]
    fn loan_pay_unimpairs_only_on_success() {
        let (mut e, _, _) = fixture(2);
        let vault_key = Keylet::new(e.vault_id, LedgerEntryType::Vault);
        edit_loan(&mut e, |l| l.set_flag(LSF_LOAN_IMPAIRED));
        seed(&mut e.view, |view| {
            let mut v = view.peek(&vault_key).unwrap().unwrap();
            set_number_field(&mut v, sf::LOSS_UNREALIZED, n(1000)).unwrap();
            view.update(vault_key.key, v).unwrap();
        });
        let before = e.view.read(&vault_key).unwrap().unwrap();
        let loan_before = loan(&e.view);
        let insufficient = pay_tx(&e, 1, 101, 0);
        assert_eq!(
            apply(&mut e.view, insufficient),
            TER::TecInsufficientPayment
        );
        assert_eq!(loan(&e.view), loan_before);
        assert_eq!(e.view.read(&vault_key).unwrap().unwrap(), before);
        let payment = pay_tx(&e, 2, 102, 0);
        assert_eq!(apply(&mut e.view, payment), TER::TesSuccess);
        assert!(!loan(&e.view).is_flag(LSF_LOAN_IMPAIRED));
        assert!(!e
            .view
            .read(&vault_key)
            .unwrap()
            .unwrap()
            .contains(&sf::LOSS_UNREALIZED));
    }

    #[test]
    fn loan_pay_legacy_late_interest_and_redirected_fee() {
        let (mut e, broker, vault_pseudo) = fixture(0);
        const YEAR: u32 = 365 * 24 * 60 * 60;
        e.view.header_mut().parent_close_time = 1500 + YEAR;
        edit_loan(&mut e, |l| {
            l.set_u32(sf::LATE_INTEREST_RATE, 1000).unwrap();
            set_number_field(l, sf::LATE_PAYMENT_FEE, n(3)).unwrap();
        });
        seed(&mut e.view, |view| {
            let mut b = view.peek(&broker).unwrap().unwrap();
            b.set_u32(sf::COVER_RATE_MINIMUM, 10_000).unwrap();
            b.set_u16(sf::MANAGEMENT_FEE_RATE, 20_000).unwrap();
            view.update(broker.key, b).unwrap();
        });
        let payment = pay_tx(&e, 1, 115, LATE_PAYMENT);
        assert_eq!(apply(&mut e.view, payment), TER::TesSuccess);
        let b = e.view.read(&broker).unwrap().unwrap();
        let v = e
            .view
            .read(&Keylet::new(e.vault_id, LedgerEntryType::Vault))
            .unwrap()
            .unwrap();
        assert_eq!(number_field(&b, &sf::DEBT_TOTAL).unwrap(), n(900));
        assert_eq!(number_field(&b, &sf::COVER_AVAILABLE).unwrap(), n(7));
        assert_eq!(number_field(&v, &sf::ASSETS_TOTAL).unwrap(), n(10_008));
        assert_eq!(number_field(&v, &sf::ASSETS_AVAILABLE).unwrap(), n(9108));
        assert_eq!(xrp_balance(&e.view, &vault_pseudo), 9108);
        assert_eq!(
            xrp_balance(&e.view, &b.get_account(&sf::ACCOUNT).unwrap()),
            7
        );
    }

    #[test]
    fn loan_pay_full_payment_uses_reconstructed_value_at_rounding_boundary() {
        let (e, broker, _) = fixture(2);
        let broker = e.view.read(&broker).unwrap().unwrap();
        let mut loan = loan(&e.view);
        // LendingHelpers.cpp::computeFullPayment: (principal + derived interest)
        // + management fee rounds to 2_000_000_000_000_000_001, not the stored
        // value 2_000_000_000_000_000_000. After subtracting the untracked parts,
        // the resulting amount due is 100_000_000_000_000_001.4, not ...000.4.
        let principal = Number::new(1_000_000_000_000_000_005, -1).unwrap();
        set_number_field(&mut loan, sf::PRINCIPAL_OUTSTANDING, principal).unwrap();
        set_number_field(
            &mut loan,
            sf::TOTAL_VALUE_OUTSTANDING,
            n(2_000_000_000_000_000_000),
        )
        .unwrap();
        set_number_field(
            &mut loan,
            sf::MANAGEMENT_FEE_OUTSTANDING,
            Number::new(6, -1).unwrap(),
        )
        .unwrap();
        let before = loan.clone();
        let result = loan_make_payment(
            Issue::Xrp,
            &e.view,
            &mut loan,
            &broker,
            principal,
            FULL_PAYMENT,
        )
        .unwrap();
        assert_eq!(result.err(), Some(TER::TecInsufficientPayment));
        assert_eq!(loan, before);
    }

    #[test]
    fn loan_pay_late_boundary_and_full_payoff() {
        let (mut e, _, pseudo) = fixture(0);
        e.view.header_mut().parent_close_time = 1500;
        let too_soon = pay_tx(&e, 1, 102, LATE_PAYMENT);
        assert_eq!(apply(&mut e.view, too_soon), TER::TecTooSoon);
        e.view.header_mut().parent_close_time += 1;
        let expired = pay_tx(&e, 2, 102, FULL_PAYMENT);
        assert_eq!(apply(&mut e.view, expired), TER::TecExpired);
        edit_loan(&mut e, |l| {
            set_number_field(l, sf::LATE_PAYMENT_FEE, n(3)).unwrap()
        });
        let underpaid = pay_tx(&e, 3, 104, LATE_PAYMENT);
        assert_eq!(apply(&mut e.view, underpaid), TER::TecInsufficientPayment);
        assert_eq!(payments_remaining(&loan(&e.view)), 10);
        let late = pay_tx(&e, 4, 105, LATE_PAYMENT);
        assert_eq!(apply(&mut e.view, late), TER::TesSuccess);
        assert_eq!(xrp_balance(&e.view, &pseudo), 9100);
        edit_loan(&mut e, |l| {
            set_number_field(l, sf::CLOSE_PAYMENT_FEE, n(4)).unwrap()
        });
        let full = pay_tx(&e, 5, 904, FULL_PAYMENT);
        assert_eq!(apply(&mut e.view, full), TER::TesSuccess);
        let l = loan(&e.view);
        assert_eq!(payments_remaining(&l), 0);
        assert!(!l.contains(&sf::NEXT_PAYMENT_DUE_DATE));
        assert!(!l.contains(&sf::PRINCIPAL_OUTSTANDING));
        assert_eq!(xrp_balance(&e.view, &pseudo), 10_000);
    }
    // ---- amendment gating: fixCleanup3_1_3 / fixCleanup3_2_0 off ----------

    /// devnet_rules with some amendments removed.
    fn rules_without(off: &[Hash256]) -> crate::amendments::Rules {
        let ids: Vec<Hash256> = [
            feature_ids::ENFORCE_INVARIANTS,
            feature_ids::DEEP_FREEZE,
            feature_ids::LENDING_PROTOCOL_V1_1,
            feature_ids::CREDENTIALS,
            feature_ids::PERMISSIONED_DOMAINS,
            feature_ids::FIX_CLEANUP3_1_3,
            feature_ids::FIX_CLEANUP3_2_0,
            feature_ids::FIX_CLEANUP3_3_0,
            feature_ids::FIX_CLEANUP3_4_0,
            feature_ids::FIX_CLEANUP3_5_0,
        ]
        .into_iter()
        .filter(|id| !off.contains(id))
        .collect();
        crate::tx::lending_tests::rules(&ids)
    }

    #[test]
    fn loan_pay_base_fee_is_uncapped_before_fix_cleanup3_1_3() {
        use crate::{flags::ApplyFlags, tx::calculate_base_fee_tx};
        let (mut e, _, _) = fixture(1);
        e.view
            .set_rules(rules_without(&[feature_ids::FIX_CLEANUP3_1_3]));
        let fee = calculate_base_fee_tx(&e.view, &pay_tx(&e, 1, 50_000, 0), ApplyFlags::NONE, None);
        // rippled LoanPay::calculateBaseFee without the cap: 50_000 / 102 = 490 payments,
        // ceil(490 / 5) = 98 increments of the 10-drop base fee (200 with the fix).
        assert_eq!(fee, 980);
    }

    #[test]
    fn loan_pay_zero_rate_overpayment_unchanged_without_fix_cleanup3_2_0() {
        // With no interest the payment factor is never used and the legacy
        // re-amortization lands on the same state as the fixed path.
        let (mut e, broker, pseudo) = fixture(1);
        e.view
            .set_rules(rules_without(&[feature_ids::FIX_CLEANUP3_2_0]));
        edit_loan(&mut e, |l| l.set_flag(ALLOW_OVERPAYMENT));
        let payment = pay_tx(&e, 1, 111, OVERPAYMENT);
        assert_eq!(apply(&mut e.view, payment), TER::TesSuccess);
        let l = loan(&e.view);
        assert_eq!(
            number_field(&l, &sf::PRINCIPAL_OUTSTANDING).unwrap(),
            n(891)
        );
        assert_eq!(number_field(&l, &sf::PERIODIC_PAYMENT).unwrap(), n(99));
        let b = e.view.read(&broker).unwrap().unwrap();
        assert_eq!(number_field(&b, &sf::DEBT_TOTAL).unwrap(), n(891));
        assert_eq!(xrp_balance(&e.view, &pseudo), 9109);
    }

    /// Port of rippled LoanRounding_test testBugOverpaymentPrincipalChange,
    /// scenario 2 ("feeCase"): a 10% / 10%-management-fee IOU loan, one regular
    /// payment plus a 0.0214367363 overpayment. With fixCleanup3_2_0 the new
    /// principal is exactly old - regular principal - overpayment principal;
    /// without it the legacy (P * factor) / factor round trip leaves it one
    /// scale unit high.
    fn overpayment_principal_case(rules: crate::amendments::Rules) -> (Number, Number, Number) {
        use crate::tx::lending_tests::{
            create_broker, edit_entry, env_with, fund_iou, num, tx as fixture_tx,
        };
        use xrpl_codec::{serialize_for_signing, STNumber};

        let fix_3_2_0 = rules.enabled(&feature_ids::FIX_CLEANUP3_2_0);
        let mut e = env_with(rules, Issue::Xrp, None, None);
        let vault = Keylet::new(e.vault_id, LedgerEntryType::Vault);
        let asset = Issue::Iou {
            currency: e.currency,
            issuer: e.issuer.2,
        };
        let mut entry = e.view.read(&vault).unwrap().unwrap();
        entry.set_issue(sf::ASSET, asset).unwrap();
        entry.set_u32(sf::SUBSCRIPTION_DATE, 900).unwrap();
        entry.set_u32(sf::REDEMPTION_DATE, 100_000_000).unwrap();
        let deposit = n(900_000);
        set_number_field(&mut entry, sf::ASSETS_AVAILABLE, deposit).unwrap();
        set_number_field(&mut entry, sf::ASSETS_TOTAL, deposit).unwrap();
        e.view.raw_replace(vault.key, &entry).unwrap();
        e.view.header_mut().close_time = 1_000;
        let pseudo = entry.get_account(&sf::ACCOUNT).unwrap();
        let (borrower, owner) = (e.evan.2, e.alice.2);
        for (holder, amount) in [(pseudo, deposit), (borrower, n(500)), (owner, n(10))] {
            fund_iou(&mut e, holder, amount.to_stamount(asset, NEAR).unwrap());
        }
        let (broker, _) = create_broker(&mut e);
        edit_entry(&mut e.view, &broker, |b| {
            b.set_u16(sf::MANAGEMENT_FEE_RATE, 10_000).unwrap()
        });

        let interval = 30 * 24 * 60 * 60;
        let mut set = fixture_tx(&e.evan, 1, TransactionType::LoanSet, |t| {
            t.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | 0x0001_0000)
                .unwrap(); // tfLoanOverpayment
            t.set_h256(sf::LOAN_BROKER_ID, broker.key).unwrap();
            t.set_number(sf::PRINCIPAL_REQUESTED, STNumber::new(1000, 0))
                .unwrap();
            t.set_u32(sf::INTEREST_RATE, 10_000).unwrap();
            t.set_u32(sf::PAYMENT_TOTAL, 6).unwrap();
            t.set_u32(sf::PAYMENT_INTERVAL, interval).unwrap();
            t.set_u32(sf::GRACE_PERIOD, interval).unwrap();
            t.set_amount(sf::FEE, STAmount::xrp(20).unwrap()).unwrap();
        });
        let mut bytes = b"CPT\0".to_vec();
        bytes.extend_from_slice(&serialize_for_signing(&set).unwrap());
        let signature = e.alice.1.sign(&e.alice.0, &bytes).unwrap();
        let mut sig = STObject::new();
        sig.set_vl(sf::SIGNING_PUB_KEY, e.alice.0.as_bytes().to_vec())
            .unwrap();
        sig.set_vl(sf::TXN_SIGNATURE, signature.into_bytes())
            .unwrap();
        set.set_object(sf::COUNTERPARTY_SIGNATURE, sig).unwrap();
        assert_eq!(apply(&mut e.view, set), TER::TesSuccess);

        let loan_key = Keylet::loan(&broker.key, 1);
        let before = e.view.read(&loan_key).unwrap().unwrap();
        let schedule = Schedule {
            asset,
            scale: payment_scale(&before),
            rate: periodic_rate(10_000, interval).unwrap(),
            management_rate: 10_000,
            fix_3_2_0,
        };
        // The regular installment, computed under the same rules (as rippled's
        // test does with computePaymentComponents).
        let installment = schedule.installment(&before).unwrap();
        let due = installment.due().unwrap();
        let regular_principal = installment.apply(&mut before.clone()).unwrap().principal;
        // Zero overpayment interest and fee: all of it reduces principal.
        let overpayment = num(214_367_363, -10);
        let old_principal = number_field(&before, &sf::PRINCIPAL_OUTSTANDING).unwrap();
        let expected = old_principal
            .sub_round(regular_principal, NEAR)
            .unwrap()
            .sub_round(overpayment, NEAR)
            .unwrap();

        let pay = fixture_tx(&e.evan, 2, TransactionType::LoanPay, |t| {
            t.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | OVERPAYMENT)
                .unwrap();
            t.set_h256(sf::LOAN_ID, loan_key.key).unwrap();
            let amount = due.add_round(overpayment, NEAR).unwrap();
            t.set_amount(sf::AMOUNT, amount.to_stamount(asset, NEAR).unwrap())
                .unwrap();
        });
        assert_eq!(apply(&mut e.view, pay), TER::TesSuccess);
        let after = e.view.read(&loan_key).unwrap().unwrap();
        let unit = Number::new(1, payment_scale(&after)).unwrap();
        (
            number_field(&after, &sf::PRINCIPAL_OUTSTANDING).unwrap(),
            expected,
            unit,
        )
    }

    #[test]
    fn loan_pay_overpayment_pins_principal_with_fix_cleanup3_2_0() {
        let (principal, expected, _) = overpayment_principal_case(rules_without(&[]));
        assert_eq!(principal, expected);
    }

    #[test]
    fn loan_pay_overpayment_legacy_principal_one_unit_high_without_fix_cleanup3_2_0() {
        let (principal, expected, unit) =
            overpayment_principal_case(rules_without(&[feature_ids::FIX_CLEANUP3_2_0]));
        assert_eq!(principal, expected.add_round(unit, NEAR).unwrap());
    }

    #[test]
    fn loan_pay_preflight_rejects_xrp_exceeding_legal_net() {
        use crate::transactor::run_preflight;

        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::LoanPay.as_u16())
            .unwrap();
        tx.set_account(sf::ACCOUNT, AccountId([0x11u8; 20]))
            .unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
        tx.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
        tx.set_h256(sf::LOAN_ID, xrpl_crypto::Hash256([0x22u8; 32]))
            .unwrap();
        tx.set_amount(
            sf::AMOUNT,
            STAmount::Xrp {
                drops: 100_000_000_000_000_001,
                negative: false,
            },
        )
        .unwrap();
        let rules_with_fix = rules_without(&[]);
        let rules_without_fix = rules_without(&[feature_ids::FIX_CLEANUP3_2_0]);
        let ctx_with = PreflightContext {
            tx: &tx,
            tx_id: xrpl_crypto::Hash256([0x99u8; 32]),
            rules: &rules_with_fix,
            flags: crate::flags::ApplyFlags::PREVERIFIED_SIG,
            network_id: None,
            parent_batch_id: None,
        };
        assert_eq!(run_preflight(&LoanPay, &ctx_with), TER::TemBadAmount);
        let ctx_without = PreflightContext {
            tx: &tx,
            tx_id: xrpl_crypto::Hash256([0x99u8; 32]),
            rules: &rules_without_fix,
            flags: crate::flags::ApplyFlags::PREVERIFIED_SIG,
            network_id: None,
            parent_batch_id: None,
        };
        assert_eq!(run_preflight(&LoanPay, &ctx_without), TER::TesSuccess);
    }
}
