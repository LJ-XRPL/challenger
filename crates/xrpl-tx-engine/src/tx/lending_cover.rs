//! LoanBroker first-loss-capital transactors, ported from `rippled`'s
//! `src/libxrpl/tx/transactors/lending/LoanBrokerCover*.cpp`.

use xrpl_codec::{sf, LedgerEntryType, RoundingMode, STAmount, STObject};
use xrpl_crypto::AccountId;

use crate::amendments::feature_ids;
use crate::error::TxEngineError;
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::tx::amm_math::Number;
use crate::tx::lending::{can_add_holding, lending_features};
use crate::tx::lending_assets::add_empty_holding_unsponsored;
use crate::tx::lending_assets::{
    account_holds, account_send, amount_lt, asset_issuer, associate_broker_asset, can_transfer,
    can_transfer_waive, can_withdraw, check_deep_frozen, check_deposit_freeze, check_frozen_asset,
    check_optional_broker_cover_inflow, check_withdraw_freeze,
    credit_to_posterior_broker_cover_scale, debit_to_posterior_broker_cover_scale, do_withdraw,
    holding_exists, is_pseudo_account_id, minimum_broker_cover, number_field, remove_empty_holding,
    require_auth, round_to_asset_scale, scale_of, set_number_field, tenth_bips_of_value,
    vault_asset, vault_scale, vault_version, AuthType,
};
use crate::tx::sponsor::decrease_owner_count_for_object;
use crate::tx::vault::VaultVersion;
use crate::view::{ApplyView, ReadView};

fn broker_keylet(id: xrpl_crypto::Hash256) -> Keylet {
    Keylet::new(id, LedgerEntryType::LoanBroker)
}

fn vault_keylet(id: xrpl_crypto::Hash256) -> Keylet {
    Keylet::new(id, LedgerEntryType::Vault)
}

fn required_account(
    obj: &STObject,
    field: &xrpl_codec::SField,
) -> Result<AccountId, TxEngineError> {
    obj.get_account(field)
        .ok_or(TxEngineError::MissingField("AccountID field"))
}

fn tx_amount(tx: &STObject) -> Result<STAmount, TxEngineError> {
    tx.get_amount(&sf::AMOUNT)
        .ok_or(TxEngineError::MissingField("Amount"))
}

/// The deposit amount rounded for the broker's cover (`LoanBrokerCoverDeposit.cpp`, the
/// lambda shared by preclaim and doApply).
fn cover_deposit_amount(
    rules_fix320: bool,
    vault: &STObject,
    broker: &STObject,
    amount: &STAmount,
) -> Result<STAmount, TxEngineError> {
    if vault_version(vault) == VaultVersion::FixedPrecision {
        return credit_to_posterior_broker_cover_scale(
            vault,
            broker,
            Number::from_amount(amount),
            RoundingMode::Downward,
        );
    }
    if !rules_fix320 {
        return Ok(*amount);
    }
    let asset = vault_asset(vault)?;
    let cover_scale = scale_of(
        number_field(broker, &sf::COVER_AVAILABLE)?,
        asset,
        RoundingMode::ToNearest,
    )?;
    Ok(amount.round_to_scale(cover_scale, RoundingMode::Downward)?)
}

fn is_positive(amt: &STAmount) -> bool {
    !amt.is_zero() && !amt.is_negative()
}

// ---------------------------------------------------------------------------
// LoanBrokerCoverDeposit (76)
// ---------------------------------------------------------------------------

/// `LoanBrokerCoverDeposit` (`ttLOAN_BROKER_COVER_DEPOSIT = 76`).
#[derive(Debug, Clone, Copy, Default)]
pub struct LoanBrokerCoverDeposit;

impl Transactor for LoanBrokerCoverDeposit {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        lending_features(ctx)
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx
            .tx
            .get_h256(&sf::LOAN_BROKER_ID)
            .is_none_or(|id| id.is_zero())
        {
            return TER::TemInvalid;
        }
        let Some(amount) = ctx.tx.get_amount(&sf::AMOUNT) else {
            return TER::TemBadAmount;
        };
        if !is_positive(&amount) || !amount.is_legal_net() {
            return TER::TemBadAmount;
        }
        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        cover_deposit_preclaim(ctx).unwrap_or(TER::TefException)
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let tx = ctx.tx;
        let account = required_account(tx, &sf::ACCOUNT)?;
        let broker_id = tx
            .get_h256(&sf::LOAN_BROKER_ID)
            .ok_or(TxEngineError::MissingField("LoanBrokerID"))?;
        let broker_k = broker_keylet(broker_id);
        let Some(mut broker) = ctx.view.peek(&broker_k)? else {
            return Ok(TER::TecInternal);
        };
        let vault_id = broker
            .get_h256(&sf::VAULT_ID)
            .ok_or(TxEngineError::MissingField("VaultID"))?;
        let Some(vault) = ctx.view.read(&vault_keylet(vault_id))? else {
            return Ok(TER::TecInternal);
        };
        let asset = vault_asset(&vault)?;
        let pseudo = required_account(&broker, &sf::ACCOUNT)?;
        let fix320 = ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_2_0);
        let amount = cover_deposit_amount(fix320, &vault, &broker, &tx_amount(tx)?)?;
        if !is_positive(&amount) {
            return Ok(TER::TecInternal);
        }

        let ter = account_send(ctx.view, &account, &pseudo, &amount, true)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }

        let cover = number_field(&broker, &sf::COVER_AVAILABLE)?
            .add_round(Number::from_amount(&amount), RoundingMode::ToNearest)?;
        set_number_field(&mut broker, sf::COVER_AVAILABLE, cover)?;
        let ter = associate_broker_asset(&mut broker, asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
        ctx.view.update(broker_k.key, broker)?;
        Ok(TER::TesSuccess)
    }
}

fn cover_deposit_preclaim(ctx: &PreclaimContext<'_>) -> Result<TER, TxEngineError> {
    let view: &dyn ReadView = ctx.view;
    let rules = view.rules();
    let fix320 = rules.enabled(&feature_ids::FIX_CLEANUP3_2_0);
    let fix330 = rules.enabled(&feature_ids::FIX_CLEANUP3_3_0);
    let tx = ctx.tx;
    let account = required_account(tx, &sf::ACCOUNT)?;
    let broker_id = tx
        .get_h256(&sf::LOAN_BROKER_ID)
        .ok_or(TxEngineError::MissingField("LoanBrokerID"))?;
    let amount = tx_amount(tx)?;

    let Some(broker) = view.read(&broker_keylet(broker_id))? else {
        return Ok(TER::TecNoEntry);
    };
    if broker.get_account(&sf::OWNER) != Some(account) {
        return Ok(TER::TecNoPermission);
    }
    let vault_id = broker
        .get_h256(&sf::VAULT_ID)
        .ok_or(TxEngineError::MissingField("VaultID"))?;
    let Some(vault) = view.read(&vault_keylet(vault_id))? else {
        return Ok(TER::TefBadLedger);
    };
    let asset = vault_asset(&vault)?;
    if amount.issue() != asset {
        return Ok(TER::TecWrongAsset);
    }
    let pseudo = required_account(&broker, &sf::ACCOUNT)?;

    let ter = can_transfer(view, &asset, &account, &pseudo)?;
    if !ter.is_tes_success() {
        return Ok(ter);
    }
    if fix330 {
        let ter = check_deposit_freeze(view, &account, &pseudo, &asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
    } else {
        let ter = check_frozen_asset(view, &account, &asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
        let ter = check_deep_frozen(view, &pseudo, &asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
    }
    let ter = require_auth(view, &asset, &account, AuthType::StrongAuth)?;
    if !ter.is_tes_success() {
        return Ok(ter);
    }

    let rounded = cover_deposit_amount(fix320, &vault, &broker, &amount)?;
    if fix320 && !is_positive(&rounded) {
        return Ok(TER::TecPrecisionLoss);
    }
    let ter = check_optional_broker_cover_inflow(&vault, &broker, &rounded)?;
    if !ter.is_tes_success() {
        return Ok(ter);
    }
    let holds = account_holds(view, &account, &asset, true, true, true)?;
    if amount_lt(&holds, &rounded) {
        return Ok(TER::TecInsufficientFunds);
    }
    Ok(TER::TesSuccess)
}

// ---------------------------------------------------------------------------
// LoanBrokerCoverWithdraw (77)
// ---------------------------------------------------------------------------

/// `canApplyToBrokerCover(view, broker, asset, amount)` (`LendingHelpers.cpp`).
fn can_apply_to_broker_cover(
    view: &dyn ReadView,
    broker: &STObject,
    asset: xrpl_codec::Issue,
    amount: &STAmount,
) -> Result<TER, TxEngineError> {
    if !view.rules().enabled(&feature_ids::FIX_CLEANUP3_2_0) {
        return Ok(TER::TesSuccess);
    }
    if amount.is_zero() {
        return Ok(TER::TecPrecisionLoss);
    }
    let cover_scale = scale_of(
        number_field(broker, &sf::COVER_AVAILABLE)?,
        asset,
        RoundingMode::ToNearest,
    )?;
    if amount.is_zero_at_scale(cover_scale) {
        return Ok(TER::TecPrecisionLoss);
    }
    Ok(TER::TesSuccess)
}

/// The minimum cover the broker must keep after an outflow
/// (`LoanBrokerCoverWithdraw.cpp` / `LoanBrokerCoverClawback.cpp`).
fn required_minimum_cover(
    fix320: bool,
    vault: &STObject,
    broker: &STObject,
) -> Result<Number, TxEngineError> {
    let debt_total = number_field(broker, &sf::DEBT_TOTAL)?;
    let rate = broker.get_u32(&sf::COVER_RATE_MINIMUM).unwrap_or(0);
    if fix320 {
        return minimum_broker_cover(debt_total, rate, vault);
    }
    // Pre-fix: ambient Upward for tenthBipsOfValue, scale() and roundToAsset.
    let up = RoundingMode::Upward;
    let asset = vault_asset(vault)?;
    round_to_asset_scale(
        asset,
        tenth_bips_of_value(debt_total, rate, up)?,
        scale_of(debt_total, asset, up)?,
        up,
    )
}

/// `LoanBrokerCoverWithdraw` (`ttLOAN_BROKER_COVER_WITHDRAW = 77`).
#[derive(Debug, Clone, Copy, Default)]
pub struct LoanBrokerCoverWithdraw;

impl Transactor for LoanBrokerCoverWithdraw {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        let ter = lending_features(ctx);
        if !ter.is_tes_success() {
            return ter;
        }
        if ctx.tx.contains(&sf::CREDENTIAL_IDS)
            && !(ctx.rules.enabled(&feature_ids::CREDENTIALS)
                && ctx.rules.enabled(&feature_ids::FIX_CLEANUP3_4_0))
        {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let tx = ctx.tx;
        if tx
            .get_h256(&sf::LOAN_BROKER_ID)
            .is_none_or(|id| id.is_zero())
        {
            return TER::TemInvalid;
        }
        let Some(amount) = tx.get_amount(&sf::AMOUNT) else {
            return TER::TemBadAmount;
        };
        if !is_positive(&amount) || !amount.is_legal_net() {
            return TER::TemBadAmount;
        }
        if tx
            .get_account(&sf::DESTINATION)
            .is_some_and(|d| d.is_zero())
        {
            return TER::TemMalformed;
        }
        crate::helpers::credentials_check_fields(tx, ctx.rules)
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        cover_withdraw_preclaim(ctx).unwrap_or(TER::TefException)
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let tx = ctx.tx;
        let account = required_account(tx, &sf::ACCOUNT)?;
        let dst = tx.get_account(&sf::DESTINATION).unwrap_or(account);
        let broker_id = tx
            .get_h256(&sf::LOAN_BROKER_ID)
            .ok_or(TxEngineError::MissingField("LoanBrokerID"))?;
        let broker_k = broker_keylet(broker_id);
        let Some(mut broker) = ctx.view.peek(&broker_k)? else {
            return Ok(TER::TecInternal);
        };
        let vault_id = broker
            .get_h256(&sf::VAULT_ID)
            .ok_or(TxEngineError::MissingField("VaultID"))?;
        let Some(vault) = ctx.view.read(&vault_keylet(vault_id))? else {
            return Ok(TER::TecInternal);
        };
        let asset = vault_asset(&vault)?;
        let requested = tx_amount(tx)?;
        let amount = if vault_version(&vault) == VaultVersion::FixedPrecision {
            debit_to_posterior_broker_cover_scale(
                &vault,
                &broker,
                &requested,
                RoundingMode::TowardsZero,
            )?
        } else {
            requested
        };
        let pseudo = required_account(&broker, &sf::ACCOUNT)?;

        let cover = number_field(&broker, &sf::COVER_AVAILABLE)?
            .sub_round(Number::from_amount(&amount), RoundingMode::ToNearest)?;
        set_number_field(&mut broker, sf::COVER_AVAILABLE, cover)?;
        let ter = associate_broker_asset(&mut broker, asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
        ctx.view.update(broker_k.key, broker)?;

        do_withdraw(ctx, &account, &dst, &pseudo, &amount, &amount)
    }
}

fn cover_withdraw_preclaim(ctx: &PreclaimContext<'_>) -> Result<TER, TxEngineError> {
    let view: &dyn ReadView = ctx.view;
    let rules = view.rules();
    let fix320 = rules.enabled(&feature_ids::FIX_CLEANUP3_2_0);
    let fix330 = rules.enabled(&feature_ids::FIX_CLEANUP3_3_0);
    let fix340 = rules.enabled(&feature_ids::FIX_CLEANUP3_4_0);
    let tx = ctx.tx;
    let account = required_account(tx, &sf::ACCOUNT)?;
    let broker_id = tx
        .get_h256(&sf::LOAN_BROKER_ID)
        .ok_or(TxEngineError::MissingField("LoanBrokerID"))?;
    let amount = tx_amount(tx)?;
    let dst = tx.get_account(&sf::DESTINATION).unwrap_or(account);

    if is_pseudo_account_id(view, &dst)? {
        return Ok(TER::TecPseudoAccount);
    }
    let Some(broker) = view.read(&broker_keylet(broker_id))? else {
        return Ok(TER::TecNoEntry);
    };
    if broker.get_account(&sf::OWNER) != Some(account) {
        return Ok(TER::TecNoPermission);
    }
    let vault_id = broker
        .get_h256(&sf::VAULT_ID)
        .ok_or(TxEngineError::MissingField("VaultID"))?;
    let Some(vault) = view.read(&vault_keylet(vault_id))? else {
        return Ok(TER::TefBadLedger);
    };
    let asset = vault_asset(&vault)?;
    if amount.issue() != asset {
        return Ok(TER::TecWrongAsset);
    }

    let rounded = if vault_version(&vault) == VaultVersion::FixedPrecision {
        let r = debit_to_posterior_broker_cover_scale(
            &vault,
            &broker,
            &amount,
            RoundingMode::TowardsZero,
        )?;
        if r.is_zero() {
            return Ok(TER::TecPrecisionLoss);
        }
        r
    } else {
        let ter = can_apply_to_broker_cover(view, &broker, asset, &amount)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
        amount
    };

    let pseudo = required_account(&broker, &sf::ACCOUNT)?;
    let ter = can_transfer_waive(view, &asset, &pseudo, &dst, fix320)?;
    if !ter.is_tes_success() {
        return Ok(ter);
    }
    let ter = crate::helpers::credentials_valid(view, tx, &account)?;
    if !ter.is_tes_success() {
        return Ok(ter);
    }

    let mut auth = AuthType::WeakAuth;
    if account != dst {
        let ter = can_withdraw(
            view,
            &account,
            &dst,
            &rounded,
            tx.contains(&sf::DESTINATION_TAG),
            tx.get_vector256(&sf::CREDENTIAL_IDS),
        )?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
        auth = AuthType::StrongAuth;
    }
    let ter = require_auth(view, &asset, &dst, auth)?;
    if !ter.is_tes_success() {
        return Ok(ter);
    }
    if fix340 && account == dst && !holding_exists(view, &dst, &asset)? {
        let ter = can_add_holding(view, &asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
    }
    let issuer = asset_issuer(&asset)?;
    if fix330 {
        let ter = check_withdraw_freeze(view, &pseudo, &account, &dst, &asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
    } else if dst != issuer {
        let ter = check_frozen_asset(view, &pseudo, &asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
        let ter = check_deep_frozen(view, &dst, &asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
    }

    let cover_avail = number_field(&broker, &sf::COVER_AVAILABLE)?;
    let minimum = required_minimum_cover(fix320, &vault, &broker)?;
    let rounded_n = Number::from_amount(&rounded);
    if cover_avail < rounded_n {
        return Ok(TER::TecInsufficientFunds);
    }
    if cover_avail.sub_round(rounded_n, RoundingMode::ToNearest)? < minimum {
        return Ok(TER::TecInsufficientFunds);
    }
    let zero_if_frozen = !(fix330 && dst == issuer);
    let held = account_holds(view, &pseudo, &asset, zero_if_frozen, true, false)?;
    if amount_lt(&held, &rounded) {
        return Ok(TER::TecInsufficientFunds);
    }
    Ok(TER::TesSuccess)
}

// ---------------------------------------------------------------------------
// LoanBrokerCoverClawback (78)
// ---------------------------------------------------------------------------

/// `determineBrokerID(view, tx)`.
fn determine_broker_id(
    view: &dyn ReadView,
    tx: &STObject,
) -> Result<Result<xrpl_crypto::Hash256, TER>, TxEngineError> {
    if let Some(id) = tx.get_h256(&sf::LOAN_BROKER_ID) {
        return Ok(Ok(id));
    }
    let Some(STAmount::Iou { issuer, .. }) = tx.get_amount(&sf::AMOUNT) else {
        return Ok(Err(TER::TecInternal));
    };
    let Some(sle) = view.read(&Keylet::account(&issuer))? else {
        return Ok(Err(TER::TecNoEntry));
    };
    Ok(match sle.get_h256(&sf::LOAN_BROKER_ID) {
        Some(id) => Ok(id),
        None => Err(TER::TecObjectNotFound),
    })
}

/// `determineAsset(view, account, brokerPseudo, amount)`.
fn determine_asset(
    account: &AccountId,
    pseudo: &AccountId,
    amount: &STAmount,
) -> Result<xrpl_codec::Issue, TER> {
    match amount.issue() {
        xrpl_codec::Issue::Iou { currency, issuer } => {
            if issuer == *account {
                Ok(amount.issue())
            } else if issuer == *pseudo {
                Ok(xrpl_codec::Issue::Iou {
                    currency,
                    issuer: *account,
                })
            } else {
                Err(TER::TecWrongAsset)
            }
        }
        other => Ok(other),
    }
}

/// `determineClawAmount(broker, vaultAsset, amount, vault, rules)`.
fn determine_claw_amount(
    broker: &STObject,
    asset: xrpl_codec::Issue,
    amount: Option<&STAmount>,
    vault: &STObject,
    fix320: bool,
) -> Result<Result<STAmount, TER>, TxEngineError> {
    let min_required = if fix320 {
        minimum_broker_cover(
            number_field(broker, &sf::DEBT_TOTAL)?,
            broker.get_u32(&sf::COVER_RATE_MINIMUM).unwrap_or(0),
            vault,
        )?
    } else {
        tenth_bips_of_value(
            number_field(broker, &sf::DEBT_TOTAL)?,
            broker.get_u32(&sf::COVER_RATE_MINIMUM).unwrap_or(0),
            RoundingMode::Upward,
        )?
    };
    // "The subtraction probably won't round, but round down if it does."
    let max_claw = number_field(broker, &sf::COVER_AVAILABLE)?
        .sub_round(min_required, RoundingMode::Downward)?;
    if max_claw.is_zero() || max_claw.is_negative() {
        return Ok(Err(TER::TecInsufficientFunds));
    }
    // The STAmount constructions run under the ambient ToNearest mode.
    let requested = match amount {
        Some(a) if !a.is_zero() => {
            let magnitude = Number::from_amount(a);
            if magnitude > max_claw {
                max_claw.to_stamount(asset, RoundingMode::ToNearest)?
            } else {
                magnitude.to_stamount(asset, RoundingMode::ToNearest)?
            }
        }
        _ => max_claw.to_stamount(asset, RoundingMode::ToNearest)?,
    };
    if vault_version(vault) != VaultVersion::FixedPrecision {
        return Ok(Ok(requested));
    }
    let rounded = debit_to_posterior_broker_cover_scale(
        vault,
        broker,
        &requested,
        RoundingMode::TowardsZero,
    )?;
    if rounded.is_zero() {
        return Ok(Err(TER::TecPrecisionLoss));
    }
    Ok(Ok(rounded))
}

/// `LoanBrokerCoverClawback` (`ttLOAN_BROKER_COVER_CLAWBACK = 78`).
#[derive(Debug, Clone, Copy, Default)]
pub struct LoanBrokerCoverClawback;

impl Transactor for LoanBrokerCoverClawback {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        lending_features(ctx)
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let tx = ctx.tx;
        let broker_id = tx.get_h256(&sf::LOAN_BROKER_ID);
        let amount = tx.get_amount(&sf::AMOUNT);
        if broker_id.is_none() && amount.is_none() {
            return TER::TemInvalid;
        }
        if broker_id.is_some_and(|id| id.is_zero()) {
            return TER::TemInvalid;
        }
        if let Some(amount) = amount {
            if amount.is_native() || amount.is_negative() || !amount.is_legal_net() {
                return TER::TemBadAmount;
            }
            if broker_id.is_none() {
                let STAmount::Iou { issuer, .. } = amount else {
                    return TER::TemInvalid;
                };
                if tx.get_account(&sf::ACCOUNT) == Some(issuer) || issuer.is_zero() {
                    return TER::TemInvalid;
                }
            }
        }
        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        cover_clawback_preclaim(ctx).unwrap_or(TER::TefException)
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let tx = ctx.tx;
        let account = required_account(tx, &sf::ACCOUNT)?;
        let Ok(broker_id) = determine_broker_id(ctx.view, tx)? else {
            return Ok(TER::TecInternal);
        };
        let broker_k = broker_keylet(broker_id);
        let Some(mut broker) = ctx.view.peek(&broker_k)? else {
            return Ok(TER::TecInternal);
        };
        let pseudo = required_account(&broker, &sf::ACCOUNT)?;
        let vault_id = broker
            .get_h256(&sf::VAULT_ID)
            .ok_or(TxEngineError::MissingField("VaultID"))?;
        let Some(vault) = ctx.view.read(&vault_keylet(vault_id))? else {
            return Ok(TER::TecInternal);
        };
        let asset = vault_asset(&vault)?;
        let fix320 = ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_2_0);
        let amount = tx.get_amount(&sf::AMOUNT);
        let Ok(claw) = determine_claw_amount(&broker, asset, amount.as_ref(), &vault, fix320)?
        else {
            return Ok(TER::TecInternal);
        };
        if claw.is_native() {
            return Ok(TER::TecInternal);
        }
        let cover = number_field(&broker, &sf::COVER_AVAILABLE)?
            .sub_round(Number::from_amount(&claw), RoundingMode::ToNearest)?;
        set_number_field(&mut broker, sf::COVER_AVAILABLE, cover)?;
        let ter = associate_broker_asset(&mut broker, asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
        ctx.view.update(broker_k.key, broker)?;
        account_send(ctx.view, &pseudo, &account, &claw, true)
    }
}

fn cover_clawback_preclaim(ctx: &PreclaimContext<'_>) -> Result<TER, TxEngineError> {
    let view: &dyn ReadView = ctx.view;
    let tx = ctx.tx;
    let account = required_account(tx, &sf::ACCOUNT)?;
    let broker_id = match determine_broker_id(view, tx)? {
        Ok(id) => id,
        Err(ter) => return Ok(ter),
    };
    let amount = tx.get_amount(&sf::AMOUNT);
    let Some(broker) = view.read(&broker_keylet(broker_id))? else {
        return Ok(TER::TecNoEntry);
    };
    let pseudo = required_account(&broker, &sf::ACCOUNT)?;
    let vault_id = broker
        .get_h256(&sf::VAULT_ID)
        .ok_or(TxEngineError::MissingField("VaultID"))?;
    let Some(vault) = view.read(&vault_keylet(vault_id))? else {
        return Ok(TER::TefBadLedger);
    };
    let asset = vault_asset(&vault)?;
    if asset == xrpl_codec::Issue::Xrp {
        return Ok(TER::TecNoPermission);
    }
    let issuer = asset_issuer(&asset)?;
    if issuer != account {
        return Ok(TER::TecNoPermission);
    }
    if let Some(a) = &amount {
        match determine_asset(&account, &pseudo, a) {
            Err(ter) => return Ok(ter),
            Ok(tx_asset) if tx_asset != asset => return Ok(TER::TecWrongAsset),
            Ok(_) => {}
        }
    }
    let fix320 = view.rules().enabled(&feature_ids::FIX_CLEANUP3_2_0);
    let claw = match determine_claw_amount(&broker, asset, amount.as_ref(), &vault, fix320)? {
        Ok(c) => c,
        Err(ter) => return Ok(ter),
    };
    if vault_version(&vault) != VaultVersion::FixedPrecision {
        let ter = can_apply_to_broker_cover(view, &broker, asset, &claw)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
    }
    let held = account_holds(view, &pseudo, &asset, false, false, false)?;
    if amount_lt(&held, &claw) {
        return Ok(TER::TecInternal);
    }
    let Some(sle_issuer) = view.read(&Keylet::account(&issuer))? else {
        return Ok(TER::TefBadLedger);
    };
    match asset {
        xrpl_codec::Issue::Iou { .. } => {
            if !sle_issuer.is_flag(crate::flags::LSF_ALLOW_TRUST_LINE_CLAWBACK)
                || sle_issuer.is_flag(crate::flags::LSF_NO_FREEZE)
            {
                return Ok(TER::TecNoPermission);
            }
        }
        xrpl_codec::Issue::Mpt { mpt_id } => {
            let Some(iss) = view.read(&Keylet::mptoken_issuance(&mpt_id))? else {
                return Ok(TER::TecObjectNotFound);
            };
            if !iss.is_flag(crate::flags::LSF_MPT_CAN_CLAWBACK) {
                return Ok(TER::TecNoPermission);
            }
            if iss.get_account(&sf::ISSUER) != sle_issuer.get_account(&sf::ACCOUNT) {
                return Ok(TER::TecInternal);
            }
        }
        xrpl_codec::Issue::Xrp => {}
    }
    Ok(TER::TesSuccess)
}

// ---------------------------------------------------------------------------
// LoanBrokerDelete (75)
// ---------------------------------------------------------------------------

/// `LoanBrokerDelete` (`ttLOAN_BROKER_DELETE = 75`).
#[derive(Debug, Clone, Copy, Default)]
pub struct LoanBrokerDelete;

impl Transactor for LoanBrokerDelete {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        lending_features(ctx)
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx
            .tx
            .get_h256(&sf::LOAN_BROKER_ID)
            .is_none_or(|id| id.is_zero())
        {
            return TER::TemInvalid;
        }
        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        broker_delete_preclaim(ctx).unwrap_or(TER::TefException)
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let account = required_account(ctx.tx, &sf::ACCOUNT)?;
        let broker_id = ctx
            .tx
            .get_h256(&sf::LOAN_BROKER_ID)
            .ok_or(TxEngineError::MissingField("LoanBrokerID"))?;
        let broker_k = broker_keylet(broker_id);
        let Some(broker) = ctx.view.peek(&broker_k)? else {
            return Ok(TER::TefBadLedger);
        };
        let Some(vault_id) = broker.get_h256(&sf::VAULT_ID) else {
            return Ok(TER::TefBadLedger);
        };
        let Some(vault) = ctx.view.read(&vault_keylet(vault_id))? else {
            return Ok(TER::TefBadLedger);
        };
        let vault_pseudo = required_account(&vault, &sf::ACCOUNT)?;
        let asset = vault_asset(&vault)?;
        let broker_pseudo = required_account(&broker, &sf::ACCOUNT)?;

        let owner_node = broker.get_u64(&sf::OWNER_NODE).unwrap_or(0);
        if !crate::directory::owner_dir_remove(
            ctx.view,
            &account,
            owner_node,
            &broker_k.key,
            false,
        )? {
            return Ok(TER::TefBadLedger);
        }
        let vault_node = broker.get_u64(&sf::VAULT_NODE).unwrap_or(0);
        if !crate::directory::owner_dir_remove(
            ctx.view,
            &vault_pseudo,
            vault_node,
            &broker_k.key,
            false,
        )? {
            return Ok(TER::TefBadLedger);
        }
        if !ctx.view.exists(&Keylet::account(&account))? {
            return Ok(TER::TefBadLedger);
        }

        // fixCleanup3_5_0 releases the broker's two owner-count units before the payout so
        // the owner's new holding can use that reserve.
        let fix350 = ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_5_0);
        if fix350 {
            decrease_owner_count_for_object(ctx.view, &account, &broker, 2)?;
        }

        let cover = Number::to_stamount(
            number_field(&broker, &sf::COVER_AVAILABLE)?,
            asset,
            RoundingMode::ToNearest,
        )?;
        let positive = !cover.is_zero() && !cover.is_negative();
        if fix350 && positive && !holding_exists(ctx.view, &account, &asset)? {
            let ter =
                add_empty_holding_unsponsored(ctx.view, &account, ctx.pre_fee_balance, &asset)?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
        }
        let ter = account_send(ctx.view, &broker_pseudo, &account, &cover, true)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }

        let ter = remove_empty_holding(ctx.view, &broker_pseudo, &asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }

        let pseudo_k = Keylet::account(&broker_pseudo);
        let Some(pseudo_sle) = ctx.view.peek(&pseudo_k)? else {
            return Ok(TER::TefBadLedger);
        };
        let balance = pseudo_sle
            .get_amount(&sf::BALANCE)
            .is_some_and(|b| !b.is_zero());
        if balance
            || pseudo_sle.get_u32(&sf::OWNER_COUNT).unwrap_or(0) != 0
            || ctx.view.exists(&Keylet::owner_dir(&broker_pseudo))?
        {
            return Ok(TER::TecHasObligations);
        }
        ctx.view.erase(pseudo_k.key, pseudo_sle)?;

        if !fix350 {
            decrease_owner_count_for_object(ctx.view, &account, &broker, 2)?;
        }
        ctx.view.erase(broker_k.key, broker)?;
        Ok(TER::TesSuccess)
    }
}

fn broker_delete_preclaim(ctx: &PreclaimContext<'_>) -> Result<TER, TxEngineError> {
    let view: &dyn ReadView = ctx.view;
    let rules = view.rules();
    let account = required_account(ctx.tx, &sf::ACCOUNT)?;
    let broker_id = ctx
        .tx
        .get_h256(&sf::LOAN_BROKER_ID)
        .ok_or(TxEngineError::MissingField("LoanBrokerID"))?;
    let Some(broker) = view.read(&broker_keylet(broker_id))? else {
        return Ok(TER::TecNoEntry);
    };
    let owner = required_account(&broker, &sf::OWNER)?;
    if account != owner {
        return Ok(TER::TecNoPermission);
    }
    if broker.get_u32(&sf::OWNER_COUNT).unwrap_or(0) != 0 {
        return Ok(TER::TecHasObligations);
    }
    let vault_id = broker
        .get_h256(&sf::VAULT_ID)
        .ok_or(TxEngineError::MissingField("VaultID"))?;
    let Some(vault) = view.read(&vault_keylet(vault_id))? else {
        return Ok(TER::TefBadLedger);
    };
    let asset = vault_asset(&vault)?;

    let debt_total = number_field(&broker, &sf::DEBT_TOTAL)?;
    if !debt_total.is_zero() {
        let rounded = round_to_asset_scale(
            asset,
            debt_total,
            vault_scale(&vault)?,
            RoundingMode::TowardsZero,
        )?;
        if !rounded.is_zero() {
            return Ok(TER::TecHasObligations);
        }
    }

    let cover =
        number_field(&broker, &sf::COVER_AVAILABLE)?.to_stamount(asset, RoundingMode::ToNearest)?;
    if !cover.is_zero() && !cover.is_negative() {
        let pseudo = required_account(&broker, &sf::ACCOUNT)?;
        if rules.enabled(&feature_ids::FIX_CLEANUP3_5_0) {
            let ter = can_transfer_waive(view, &asset, &pseudo, &owner, true)?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
            let ter = require_auth(view, &asset, &owner, AuthType::WeakAuth)?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
            if !holding_exists(view, &owner, &asset)? {
                let ter = can_add_holding(view, &asset)?;
                if !ter.is_tes_success() {
                    return Ok(ter);
                }
            }
        }
        let ter = check_deep_frozen(view, &owner, &asset)?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
        if rules.enabled(&feature_ids::FIX_CLEANUP3_2_0) {
            let ter = check_frozen_asset(view, &pseudo, &asset)?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
        }
    }
    Ok(TER::TesSuccess)
}
