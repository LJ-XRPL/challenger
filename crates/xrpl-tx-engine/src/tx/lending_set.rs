//! `LoanSet` (`ttLOAN_SET = 80`).

use super::lending::{
    can_add_holding, check_lending_protocol_dependencies, LSF_LOAN_BROKER_PRIVATE,
};
use super::lending_assets::{
    account_send, add_empty_holding_unsponsored, adjust_imprecise_number, adjust_vault_balances,
    asset_issuer, associate_asset_fields, associate_broker_asset, check_deep_frozen,
    check_frozen_asset, direct_send_no_fee_mpt, has_expired, holding_exists, max_mpt_amount,
    minimum_broker_cover, number_field, require_auth, round_to_asset_scale, set_number_field,
    tenth_bips_of_value, vault_asset, vault_base_scale, vault_open_limit, vault_scale,
    vault_version, xrp_drops, AuthType, VaultBalanceChange, LOAN_NUMBER_FIELDS,
    VAULT_NUMBER_FIELDS,
};
use super::vault::VaultVersion;
use crate::amendments::feature_ids;
use crate::directory::{adjust_owner_count, owner_dir_add};
use crate::error::TxEngineError;
use crate::flags::{ApplyFlags, LSF_ACCEPTED, TF_INNER_BATCH_TXN, TF_UNIVERSAL};
use crate::helpers::{account_reserve_apply, is_pseudo_account, remove_expired_credentials_list};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{
    ApplyContext, PreclaimContext, PreflightContext, Transactor, SPF_SPONSOR_RESERVE,
};
use crate::tx::amm_math::Number;
use crate::view::ApplyView;
use xrpl_codec::{sf, Issue, LedgerEntryType, RoundingMode, SField, STAmount, STObject};
use xrpl_crypto::{AccountId, Hash256, HashPrefix};

const TF_LOAN_OVERPAYMENT: u32 = 0x0001_0000;
const LSF_LOAN_OVERPAYMENT: u32 = 0x0004_0000;
const MIN_PAYMENT_INTERVAL: u32 = 60; // Also the default interval.
const DEFAULT_GRACE_PERIOD: u32 = 60;
const MAX_RATE: u32 = 100_000;
const LOAN_REDEMPTION_BUFFER: u64 = 60;
const SECONDS_IN_YEAR: u64 = 365 * 24 * 60 * 60;
const NEAR: RoundingMode = RoundingMode::ToNearest;
const UP: RoundingMode = RoundingMode::Upward;
const DOWN: RoundingMode = RoundingMode::Downward;

// Apply/preclaim distinguish protocol failures (TER) from ledger/codec errors.
macro_rules! ensure {
    ($condition:expr, $ter:ident) => {
        if !$condition {
            return Ok(TER::$ter);
        }
    };
}
macro_rules! or_ter {
    ($option:expr, $ter:ident) => {
        match $option {
            Some(value) => value,
            None => return Ok(TER::$ter),
        }
    };
}
macro_rules! check {
    ($result:expr) => {{
        let ter = $result?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
    }};
}

const FEES: [SField; 4] = [
    sf::LOAN_ORIGINATION_FEE,
    sf::LOAN_SERVICE_FEE,
    sf::LATE_PAYMENT_FEE,
    sf::CLOSE_PAYMENT_FEE,
];
const RATES: [SField; 5] = [
    sf::INTEREST_RATE,
    sf::OVERPAYMENT_FEE,
    sf::LATE_INTEREST_RATE,
    sf::CLOSE_INTEREST_RATE,
    sf::OVERPAYMENT_INTEREST_RATE,
];

fn value_fields(tx: &STObject) -> impl Iterator<Item = SField> + '_ {
    [sf::PRINCIPAL_REQUESTED]
        .into_iter()
        .chain(FEES)
        .filter(|f| tx.contains(f))
}

fn schedule(tx: &STObject) -> (u32, u32, u32) {
    let get = |field, default| tx.get_u32(&field).unwrap_or(default);
    (
        get(sf::PAYMENT_INTERVAL, MIN_PAYMENT_INTERVAL),
        get(sf::PAYMENT_TOTAL, 1),
        get(sf::GRACE_PERIOD, DEFAULT_GRACE_PERIOD),
    )
}

fn account_id(obj: &STObject, field: SField) -> Result<AccountId, TxEngineError> {
    obj.get_account(&field)
        .ok_or(TxEngineError::MissingField(field.name))
}

fn hash_id(obj: &STObject, field: SField) -> Result<Hash256, TxEngineError> {
    obj.get_h256(&field)
        .ok_or(TxEngineError::MissingField(field.name))
}

fn borrower(tx: &STObject, account: AccountId, owner: AccountId) -> AccountId {
    tx.get_account(&sf::COUNTERPARTY)
        .filter(|id| *id != owner)
        .unwrap_or(account)
}

// LoanSet's TxFormats fields plus the common transaction envelope. DomainID
// belongs to LoanBrokerSet; LoanSet obtains the domain from the broker SLE.
fn valid_loan_fields(tx: &STObject) -> bool {
    let allowed = [
        sf::TRANSACTION_TYPE,
        sf::FLAGS,
        sf::SOURCE_TAG,
        sf::ACCOUNT,
        sf::SEQUENCE,
        sf::PREVIOUS_TXN_ID,
        sf::LAST_LEDGER_SEQUENCE,
        sf::ACCOUNT_TXN_ID,
        sf::FEE,
        sf::OPERATION_LIMIT,
        sf::MEMOS,
        sf::SIGNING_PUB_KEY,
        sf::TICKET_SEQUENCE,
        sf::TXN_SIGNATURE,
        sf::SIGNERS,
        sf::NETWORK_ID,
        sf::DELEGATE,
        sf::SPONSOR,
        sf::SPONSOR_FLAGS,
        sf::SPONSOR_SIGNATURE,
        sf::LOAN_BROKER_ID,
        sf::DATA,
        sf::COUNTERPARTY,
        sf::COUNTERPARTY_SIGNATURE,
        sf::PRINCIPAL_REQUESTED,
        sf::PAYMENT_TOTAL,
        sf::PAYMENT_INTERVAL,
        sf::GRACE_PERIOD,
    ];
    tx.iter()
        .all(|(f, _)| allowed.contains(f) || FEES.contains(f) || RATES.contains(f))
}

// STTx::checkSign uses the transaction's signing fields, not the fields of
// CounterpartySignature; only the verification key and signature come from it.
fn check_counterparty(ctx: &PreclaimContext<'_>) -> Result<TER, TxEngineError> {
    let (tx, view) = (ctx.tx, ctx.view);
    let sig = tx.get_object(&sf::COUNTERPARTY_SIGNATURE);
    let inner = ctx.parent_batch_id.is_some() && view.rules().enabled(&feature_ids::BATCH_V1_1);
    let dry_run = ctx.flags.contains(ApplyFlags::DRY_RUN);
    let counterparty = if let Some(id) = tx.get_account(&sf::COUNTERPARTY) {
        id
    } else {
        let id = or_ter!(tx.get_h256(&sf::LOAN_BROKER_ID), TemBadSigner);
        let broker_k = Keylet::new(id, LedgerEntryType::LoanBroker);
        let broker = or_ter!(view.read(&broker_k)?, TemBadSigner);
        or_ter!(broker.get_account(&sf::OWNER), TemBadSigner)
    };
    let Some(sig) = sig else {
        return Ok(TER::TesSuccess);
    };
    if inner || dry_run {
        let root = view.read(&Keylet::account(&counterparty))?;
        ensure!(!root.as_ref().is_some_and(is_pseudo_account), TefBadAuth);
        let unsigned = signing_key(sig).is_empty() && !sig.contains(&sf::SIGNERS);
        if inner {
            ensure!(
                unsigned && !sig.contains(&sf::TXN_SIGNATURE),
                TemInvalidFlag
            );
            return Ok(TER::TesSuccess);
        }
        if unsigned {
            return Ok(TER::TesSuccess);
        }
    }
    let mut auth = sig.clone();
    auth.set_account(sf::ACCOUNT, counterparty)?;
    crate::transactor::check_sign(view, &auth, ctx.flags)
}

fn signing_key(sig: &STObject) -> &[u8] {
    sig.get_vl(&sf::SIGNING_PUB_KEY).unwrap_or_default()
}

fn preclaim_loan(ctx: &PreclaimContext<'_>) -> Result<TER, TxEngineError> {
    check!(check_counterparty(ctx));
    let (tx, view) = (ctx.tx, ctx.view);
    let (interval, total, grace) = schedule(tx);
    let final_payment = u64::from(view.close_time()) + u64::from(interval) * u64::from(total);
    ensure!(final_payment <= u64::from(u32::MAX - grace), TecKilled);
    let broker_id = or_ter!(tx.get_h256(&sf::LOAN_BROKER_ID), TemInvalid);
    let broker_k = Keylet::new(broker_id, LedgerEntryType::LoanBroker);
    let broker = or_ter!(view.read(&broker_k)?, TecNoEntry);
    let owner = account_id(&broker, sf::OWNER)?;
    let account = account_id(tx, sf::ACCOUNT)?;
    let counterparty = tx.get_account(&sf::COUNTERPARTY).unwrap_or(owner);
    ensure!(account == owner || counterparty == owner, TecNoPermission);
    let borrower = borrower(tx, account, owner);
    ensure!(view.exists(&Keylet::account(&borrower))?, TerNoAccount);
    let vault_id = or_ter!(broker.get_h256(&sf::VAULT_ID), TefBadLedger);
    let vault_k = Keylet::new(vault_id, LedgerEntryType::Vault);
    let vault = or_ter!(view.read(&vault_k)?, TefBadLedger);
    if view.rules().enabled(&feature_ids::LENDING_PROTOCOL_V1_1)
        && vault.get_u8(&sf::VAULT_KIND) == Some(1)
    {
        let redemption = vault.get_u32(&sf::REDEMPTION_DATE);
        ensure!(
            has_expired(view, vault.get_u32(&sf::SUBSCRIPTION_DATE), true),
            TecTooSoon
        );
        ensure!(!has_expired(view, redemption, false), TecExpired);
        ensure!(
            final_payment + LOAN_REDEMPTION_BUFFER <= u64::from(redemption.unwrap_or(0)),
            TecNoPermission
        );
    }
    match vault_version(&vault) {
        VaultVersion::Legacy => {
            let maximum = number_field(&vault, &sf::ASSETS_MAXIMUM)?;
            ensure!(
                maximum.is_zero() || number_field(&vault, &sf::ASSETS_TOTAL)? < maximum,
                TecLimitExceeded
            );
        }
        VaultVersion::FixedPrecision => ensure!(
            vault_scale(&vault)? == vault_base_scale(&vault)?,
            TecLimitExceeded
        ),
        VaultVersion::CashBasis => {}
    }
    let asset = vault_asset(&vault)?;
    for field in value_fields(tx) {
        let value = number_field(tx, &field)?;
        let amount = value.to_stamount(asset, NEAR);
        if view.rules().enabled(&feature_ids::FIX_CLEANUP3_5_0) {
            ensure!(amount.is_ok(), TecPrecisionLoss);
        }
        ensure!(Number::from_amount(&amount?) == value, TecPrecisionLoss);
    }
    let fee = number_field(tx, &sf::LOAN_ORIGINATION_FEE)?;
    if !view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0)
        || !holding_exists(view, &borrower, &asset)?
        || (!fee.is_zero() && !holding_exists(view, &owner, &asset)?)
    {
        check!(can_add_holding(view, &asset));
    }
    let vault_pseudo = account_id(&vault, sf::ACCOUNT)?;
    let broker_pseudo = account_id(&broker, sf::ACCOUNT)?;
    check!(check_frozen_asset(view, &vault_pseudo, &asset));
    check!(check_deep_frozen(view, &broker_pseudo, &asset));
    check!(check_frozen_asset(view, &borrower, &asset));
    check!(check_deep_frozen(view, &owner, &asset));
    Ok(TER::TesSuccess)
}

/// `LoanSet` (`ttLOAN_SET = 80`).
#[derive(Debug, Clone, Copy, Default)]
pub struct LoanSet;

impl Transactor for LoanSet {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.rules.enabled(&feature_ids::LENDING_PROTOCOL)
            && check_lending_protocol_dependencies(ctx.rules, ctx.tx)
        {
            TER::TesSuccess
        } else {
            TER::TemDisabled
        }
    }

    fn flags_mask(&self, _ctx: &PreflightContext<'_>) -> u32 {
        !(TF_UNIVERSAL | TF_LOAN_OVERPAYMENT)
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let tx = ctx.tx;
        if tx.get_u32(&sf::SPONSOR_FLAGS).unwrap_or(0) & SPF_SPONSOR_RESERVE != 0 {
            return TER::TemInvalidFlag;
        }
        let inner = tx.flags() & TF_INNER_BATCH_TXN != 0;
        if inner && !ctx.rules.enabled(&feature_ids::LENDING_PROTOCOL_V1_2) {
            return TER::TemInvalidInnerBatch;
        }
        if inner && ctx.rules.enabled(&feature_ids::BATCH_V1_1) && !tx.contains(&sf::COUNTERPARTY) {
            return TER::TemBadSigner;
        }
        let counter_sig = tx.get_object(&sf::COUNTERPARTY_SIGNATURE);
        let key = counter_sig.map_or(&[][..], signing_key);
        if !valid_loan_fields(tx)
            || counter_sig.is_some_and(|signature| {
                !signature.iter().all(|(field, _)| {
                    [sf::SIGNING_PUB_KEY, sf::TXN_SIGNATURE, sf::SIGNERS].contains(field)
                })
            })
        {
            return TER::TemMalformed;
        }
        if !inner && counter_sig.is_none() {
            return TER::TemBadSigner;
        }
        if !key.is_empty() && !(key.len() == 33 && matches!(key[0], 2 | 3 | 0xed)) {
            return TER::TemBadSignature;
        }
        let (interval, total, grace) = schedule(tx);
        let valid_fee = number_field(tx, &sf::LOAN_ORIGINATION_FEE).and_then(|fee| {
            number_field(tx, &sf::PRINCIPAL_REQUESTED).map(|p| p > Number::ZERO && fee <= p)
        });
        if tx.get_vl(&sf::DATA).is_some_and(|data| data.len() > 256)
            || !valid_fee.is_ok_and(|valid| valid)
            || FEES
                .iter()
                .any(|f| tx.get_number(f).is_some_and(|n| n.mantissa < 0))
            || RATES.iter().any(|f| tx.get_u32(f).unwrap_or(0) > MAX_RATE)
            || total == 0
            || interval < MIN_PAYMENT_INTERVAL
            || !(DEFAULT_GRACE_PERIOD..=interval).contains(&grace)
        {
            return TER::TemInvalid;
        }
        if let Some(sig) = counter_sig.filter(|_| ctx.flags.contains(ApplyFlags::DRY_RUN)) {
            let ter = crate::transactor::check_simulate_keys(sig);
            if !ter.is_tes_success() {
                return ter;
            }
        }
        let Some(id) = tx.get_h256(&sf::LOAN_BROKER_ID) else {
            return TER::TemInvalid;
        };
        if id.is_zero() {
            return TER::TemInvalid;
        }
        // Like rippled's preflight2, verify detached signatures before checking fee
        // sufficiency. Ledger-dependent counterparty authorization stays in preclaim.
        if let Some(sig) =
            counter_sig.filter(|_| !inner && !ctx.flags.contains(ApplyFlags::DRY_RUN))
        {
            use HashPrefix::*;
            let prefixes = if ctx.rules.enabled(&feature_ids::FIX_CLEANUP3_4_0) {
                (CounterpartyTxSign, CounterpartyTxMultiSign)
            } else {
                (TxSign, TxMultiSign)
            };
            if !crate::transactor::verify_cosigner(tx, sig, prefixes).unwrap_or(false) {
                return TER::TemInvalid;
            }
        }
        TER::TesSuccess
    }

    fn calculate_base_fee(&self, ctx: &PreclaimContext<'_>) -> u64 {
        let (tx, view) = (ctx.tx, ctx.view);
        let mut fee = crate::transactor::default_base_fee(view, tx);
        if let Some(sig) = tx.get_object(&sf::COUNTERPARTY_SIGNATURE) {
            let count = sig.get_array(&sf::SIGNERS).map_or_else(
                || u64::from(sig.contains(&sf::TXN_SIGNATURE)),
                |signers| signers.len() as u64,
            );
            fee = fee.saturating_add(view.fees().base_drops.saturating_mul(count));
        }
        fee
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        // Engine fee validation runs before this counterparty authorization.
        preclaim_loan(ctx).unwrap_or(TER::TefException)
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        originate(ctx.view, ctx.tx, ctx.pre_fee_balance)
    }
}

// Match Number::power's multiplication order: decimal rounding is not associative.
fn power(base: Number, exponent: u32) -> Result<Number, TxEngineError> {
    if exponent <= 1 {
        return Ok(if exponent == 0 { Number::ONE } else { base });
    }
    let half = power(base, exponent / 2)?;
    let square = half.mul_round(half, NEAR)?;
    if exponent.is_multiple_of(2) {
        Ok(square)
    } else {
        square.mul_round(base, NEAR)
    }
}

fn n(value: u32) -> Number {
    Number::from_u64(u64::from(value))
}

fn payment_factor(rate: Number, remaining: u32, stabilized: bool) -> Result<Number, TxEngineError> {
    let one = Number::ONE;
    let mut term = n(remaining).mul_round(rate, NEAR)?;
    let (mut raised, difference) = if stabilized && term < Number::new(1, -9)? {
        // The binomial expansion avoids cancellation when n * rate is tiny.
        let mut sum = term;
        for k in 1..remaining {
            term = term
                .mul_round(rate, NEAR)?
                .mul_round(n(remaining - k), NEAR)?
                .div_round(n(k + 1), NEAR)?;
            let next = sum.add_round(term, NEAR)?;
            if next == sum {
                break;
            }
            sum = next;
        }
        (one, sum)
    } else {
        let raised = power(one.add_round(rate, NEAR)?, remaining)?;
        (raised, raised.sub_round(one, NEAR)?)
    };
    if stabilized {
        raised = one.add_round(difference, NEAR)?;
    }
    rate.mul_round(raised, NEAR)?.div_round(difference, NEAR)
}

fn xrp_balance(account: &STObject) -> Result<u64, TxEngineError> {
    account
        .get_amount(&sf::BALANCE)
        .as_ref()
        .and_then(xrp_drops)
        .ok_or(TxEngineError::MissingField("Balance"))
}

fn originate(
    view: &mut dyn ApplyView,
    tx: &STObject,
    pre_fee_balance: u64,
) -> Result<TER, TxEngineError> {
    let broker_id = hash_id(tx, sf::LOAN_BROKER_ID)?;
    let broker_k = Keylet::new(broker_id, LedgerEntryType::LoanBroker);
    let mut broker = or_ter!(view.peek(&broker_k)?, TefBadLedger);
    let owner = account_id(&broker, sf::OWNER)?;
    let owner_sle = or_ter!(view.read(&Keylet::account(&owner))?, TefBadLedger);
    let vault_k = Keylet::new(hash_id(&broker, sf::VAULT_ID)?, LedgerEntryType::Vault);
    let mut vault = or_ter!(view.peek(&vault_k)?, TefBadLedger);
    let vault_pseudo = account_id(&vault, sf::ACCOUNT)?;
    let account = account_id(tx, sf::ACCOUNT)?;
    let borrower = borrower(tx, account, owner);
    let borrower_k = Keylet::account(&borrower);
    let borrower_sle = or_ter!(view.read(&borrower_k)?, TefBadLedger);
    let broker_pseudo = account_id(&broker, sf::ACCOUNT)?;
    ensure!(view.exists(&Keylet::account(&broker_pseudo))?, TefBadLedger);
    if broker.is_flag(LSF_LOAN_BROKER_PRIVATE) {
        let domain_id = or_ter!(broker.get_h256(&sf::DOMAIN_ID), TecNoAuth);
        check!(verify_broker_domain(view, &borrower, domain_id));
    }

    let asset = vault_asset(&vault)?;
    let version = vault_version(&vault);
    let principal = number_field(tx, &sf::PRINCIPAL_REQUESTED)?;
    let available = number_field(&vault, &sf::ASSETS_AVAILABLE)?;
    let vault_total = number_field(&vault, &sf::ASSETS_TOTAL)?;
    let base_scale = vault_base_scale(&vault)?;
    ensure!(available >= principal, TecInsufficientFunds);
    // Amortize at full precision, then determine the ledger scale and fees.
    let annual_rate = tx.get_u32(&sf::INTEREST_RATE).unwrap_or(0);
    let (interval, total, grace) = schedule(tx);
    let rate = tenth_bips_of_value(n(interval), annual_rate, NEAR)?
        .div_round(Number::from_u64(SECONDS_IN_YEAR), NEAR)?;
    let stabilized = view.rules().enabled(&feature_ids::FIX_CLEANUP3_2_0);
    let factor = (!rate.is_zero())
        .then(|| payment_factor(rate, total, stabilized))
        .transpose()?;
    let payment = match factor {
        Some(factor) => principal.mul_round(factor, NEAR)?,
        None => principal.div_round(n(total), NEAR)?,
    };
    let rounding = if rate.is_zero() { NEAR } else { UP };
    let amount = payment
        .mul_round(n(total), rounding)?
        .to_stamount(asset, rounding)?;
    let scale = base_scale.max(i32::from(amount.exponent()));
    let outstanding = round_to_asset_scale(asset, Number::from_amount(&amount), scale, rounding)?;
    let rounded_principal = round_to_asset_scale(asset, principal, scale, NEAR)?;
    let gross_interest = outstanding.sub_round(rounded_principal, NEAR)?;
    let management_rate = u32::from(broker.get_u16(&sf::MANAGEMENT_FEE_RATE).unwrap_or(0));
    let full_fee = tenth_bips_of_value(gross_interest, management_rate, NEAR)?;
    let management_fee = round_to_asset_scale(asset, full_fee, scale, DOWN)?;
    let (initial, after_one) = if let Some(factor) = factor {
        let next = if total == 1 {
            Number::ZERO
        } else {
            payment.div_round(payment_factor(rate, total - 1, stabilized)?, NEAR)?
        };
        (payment.div_round(factor, NEAR)?, next)
    } else {
        (
            payment.mul_round(n(total), NEAR)?,
            payment.mul_round(n(total - 1), NEAR)?,
        )
    };
    let first_principal = initial.sub_round(after_one, NEAR)?;
    let gross_interest = outstanding.sub_round(principal, NEAR)?;
    let interest = gross_interest.sub_round(management_fee, NEAR)?;
    if version == VaultVersion::Legacy {
        let maximum = number_field(&vault, &sf::ASSETS_MAXIMUM)?;
        ensure!(
            maximum.is_zero() || interest <= maximum.sub_round(vault_total, NEAR)?,
            TecLimitExceeded
        );
    }
    for field in value_fields(tx) {
        let value = number_field(tx, &field)?;
        ensure!(
            round_to_asset_scale(asset, value, scale, DOWN)?
                == round_to_asset_scale(asset, value, scale, UP)?,
            TecPrecisionLoss
        );
    }
    if annual_rate == 0 {
        ensure!(gross_interest <= Number::ZERO, TecInternal);
    } else {
        ensure!(gross_interest > Number::ZERO, TecPrecisionLoss);
    }
    ensure!(first_principal > Number::ZERO, TecPrecisionLoss);
    let rounded = round_to_asset_scale(asset, payment, scale, UP)?;
    ensure!(
        !rounded.is_zero()
            && outstanding.div_round(rounded, UP)?.to_int128(UP)? == i128::from(total),
        TecPrecisionLoss
    );
    ensure!(
        management_fee >= Number::ZERO && outstanding > Number::ZERO && payment > Number::ZERO,
        TecInternal
    );
    if version == VaultVersion::FixedPrecision {
        let tz = RoundingMode::TowardsZero;
        let capacity = available
            .add_round(number_field(&vault, &sf::ASSETS_DEPLOYED)?, DOWN)?
            .add_round(number_field(&vault, &sf::YIELD_UNREALIZED)?, tz)?
            .add_round(interest, tz)?;
        ensure!(capacity <= vault_open_limit(&vault)?, TecLimitExceeded);
    }
    let fee = number_field(tx, &sf::LOAN_ORIGINATION_FEE)?;
    let total_delta = if version == VaultVersion::Legacy {
        interest
    } else {
        Number::ZERO
    };
    let debt_delta = principal.add_round(total_delta, NEAR)?;
    let debt = number_field(&broker, &sf::DEBT_TOTAL)?.add_round(debt_delta, NEAR)?;
    let debt_max = number_field(&broker, &sf::DEBT_MAXIMUM)?;
    ensure!(debt_max.is_zero() || debt <= debt_max, TecLimitExceeded);
    let cover_rate = broker.get_u32(&sf::COVER_RATE_MINIMUM).unwrap_or(0);
    let min_cover = if view.rules().enabled(&feature_ids::FIX_CLEANUP3_2_0) {
        minimum_broker_cover(debt, cover_rate, &vault)?
    } else {
        tenth_bips_of_value(debt, cover_rate, UP)?
    };
    ensure!(
        number_field(&broker, &sf::COVER_AVAILABLE)? >= min_cover,
        TecInsufficientFunds
    );

    let borrower_balance = xrp_balance(&borrower_sle)?;
    adjust_owner_count(view, &borrower, 1)?;
    let reserve_balance = if account == borrower {
        pre_fee_balance
    } else {
        borrower_balance
    };
    let borrower_sle = or_ter!(view.read(&borrower_k)?, TefBadLedger);
    ensure!(
        reserve_balance >= account_reserve_apply(view, &borrower_sle, 0),
        TecInsufficientReserve
    );
    for (recipient, balance) in [(borrower, Some(borrower_balance)), (owner, None)] {
        if balance.is_some() || !fee.is_zero() {
            let balance = match balance {
                Some(balance) => balance,
                None => xrp_balance(&owner_sle)?,
            };
            let ter = add_empty_holding_unsponsored(view, &recipient, balance, &asset)?;
            if !matches!(ter, TER::TesSuccess | TER::TecDuplicate) {
                return Ok(ter);
            }
        }
        check!(require_auth(view, &asset, &recipient, AuthType::StrongAuth));
    }
    check!(send_loan_proceeds(
        view,
        vault_pseudo,
        asset,
        [
            (
                borrower,
                principal.sub_round(fee, NEAR)?.to_stamount(asset, NEAR)?
            ),
            (owner, fee.to_stamount(asset, NEAR)?),
        ]
    ));

    let start = view.close_time();
    let seq = or_ter!(broker.get_u32(&sf::LOAN_SEQUENCE), TefBadLedger);
    let loan_k = Keylet::loan(&broker_id, seq);
    let mut loan = STObject::new();
    loan.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Loan.as_u16())?;
    let flags = if tx.is_flag(TF_LOAN_OVERPAYMENT) {
        LSF_LOAN_OVERPAYMENT
    } else {
        0
    };
    loan.set_u32(sf::FLAGS, flags)?;
    loan.set_account(sf::BORROWER, borrower)?;
    loan.set_h256(sf::LOAN_BROKER_ID, broker_id)?;
    if scale != 0 {
        loan.set_i32(sf::LOAN_SCALE, scale)?;
    }
    for (field, value) in [
        (sf::LOAN_SEQUENCE, seq),
        (sf::START_DATE, start),
        (sf::PAYMENT_INTERVAL, interval),
        (sf::GRACE_PERIOD, grace),
        (sf::NEXT_PAYMENT_DUE_DATE, start + interval), // Schedule checked in preclaim.
        (sf::PAYMENT_REMAINING, total),
    ] {
        loan.set_u32(field, value)?;
    }
    for field in RATES {
        if let Some(value) = tx.get_u32(&field).filter(|&value| value != 0) {
            loan.set_u32(field, value)?;
        }
    }
    for (field, value) in [
        (sf::PRINCIPAL_OUTSTANDING, principal),
        (sf::PERIODIC_PAYMENT, payment),
        (sf::TOTAL_VALUE_OUTSTANDING, outstanding),
        (sf::MANAGEMENT_FEE_OUTSTANDING, management_fee),
    ] {
        set_number_field(&mut loan, field, value)?;
    }
    for field in FEES {
        set_number_field(&mut loan, field, number_field(tx, &field)?)?;
    }

    if version == VaultVersion::FixedPrecision {
        check!(adjust_vault_balances(
            &mut vault,
            &VaultBalanceChange {
                cash: Some(principal.to_stamount(asset, NEAR)?.neg()),
                deployed: debt_delta,
                yield_: interest,
                ..Default::default()
            }
        ));
        set_number_field(&mut broker, sf::DEBT_TOTAL, debt)?;
    } else {
        let cash = available.sub_round(principal, NEAR)?;
        let total = vault_total.add_round(total_delta, NEAR)?;
        set_number_field(&mut vault, sf::ASSETS_AVAILABLE, cash)?;
        set_number_field(&mut vault, sf::ASSETS_TOTAL, total)?;
        adjust_imprecise_number(
            &mut broker,
            sf::DEBT_TOTAL,
            debt_delta,
            asset,
            base_scale,
            NEAR,
        )?;
    }
    let count = broker.get_u32(&sf::OWNER_COUNT).unwrap_or(0);
    let next_count = count.saturating_add(1);
    broker.set_u32(sf::OWNER_COUNT, next_count)?;
    view.adjust_owner_count_hook(&broker_pseudo, count, next_count);
    let next_seq = or_ter!(seq.checked_add(1), TecMaxSequenceReached);
    broker.set_u32(sf::LOAN_SEQUENCE, next_seq)?;
    for (recipient, field) in [
        (broker_pseudo, sf::LOAN_BROKER_NODE),
        (borrower, sf::OWNER_NODE),
    ] {
        let node = or_ter!(owner_dir_add(view, &recipient, loan_k.key)?, TecDirFull);
        loan.set_u64(field, node)?;
    }
    let (vault_fields, loan_fields) = (&VAULT_NUMBER_FIELDS, &LOAN_NUMBER_FIELDS);
    check!(associate_asset_fields(&mut vault, asset, vault_fields));
    check!(associate_broker_asset(&mut broker, asset));
    check!(associate_asset_fields(&mut loan, asset, loan_fields));
    // Use the engine sandbox so tecEXPIRED can preserve credential cleanup.
    view.update(vault_k.key, vault)?;
    view.update(broker_k.key, broker)?;
    view.insert(loan_k.key, loan)?;
    Ok(TER::TesSuccess)
}

// Fee-waived accountSendMulti: redeem direct legs in order, but debit the
// sender's transit in aggregate. Sequential IOU debits can round differently.
fn send_loan_proceeds(
    view: &mut dyn ApplyView,
    sender: AccountId,
    asset: Issue,
    legs: [(AccountId, STAmount); 2],
) -> Result<TER, TxEngineError> {
    let issuer = asset_issuer(&asset)?;
    let mpt_cap = if let Issue::Mpt { mpt_id } = asset {
        let key = Keylet::mptoken_issuance(&mpt_id);
        let issuance = or_ter!(view.read(&key)?, TecObjectNotFound);
        let outstanding = issuance.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0);
        max_mpt_amount(&issuance).checked_sub(outstanding)
    } else {
        None
    };
    let send = |view: &mut dyn ApplyView, from: &AccountId, to: &AccountId, amount: &STAmount| {
        match *amount {
            STAmount::Mpt { value, mpt_id, .. } => {
                direct_send_no_fee_mpt(view, from, to, &mpt_id, value)
            }
            _ => account_send(view, from, to, amount, true),
        }
    };
    let aggregate_cap = view.rules().enabled(&feature_ids::FIX_CLEANUP3_1_3);
    let mut sent = 0u64;
    let mut debit = Number::ZERO.to_stamount(asset, NEAR)?;
    for (recipient, amount) in legs {
        ensure!(!amount.is_negative(), TecInternal);
        if amount.is_zero() || sender == recipient {
            continue;
        }
        if let STAmount::Mpt { value, .. } = amount {
            if sender == issuer {
                let prior = if aggregate_cap { sent } else { 0 };
                let cap = mpt_cap.and_then(|cap| cap.checked_sub(prior));
                ensure!(cap.is_some_and(|cap| value <= cap), TecPathDry);
            }
            sent = or_ter!(sent.checked_add(value), TecInternal);
        }
        if sender == issuer || recipient == issuer || issuer == AccountId::NO_ACCOUNT {
            check!(send(view, &sender, &recipient, &amount));
        } else {
            debit = debit.add(&amount)?;
            check!(send(view, &issuer, &recipient, &amount));
        }
    }
    if debit.is_zero() {
        return Ok(TER::TesSuccess);
    }
    match send(view, &sender, &issuer, &debit)? {
        TER::TelFailedProcessing => Ok(TER::TecFailedProcessing),
        ter => Ok(ter),
    }
}

fn verify_broker_domain(
    view: &mut dyn ApplyView,
    borrower: &AccountId,
    domain_id: Hash256,
) -> Result<TER, TxEngineError> {
    let domain = or_ter!(
        view.read(&Keylet::new(domain_id, LedgerEntryType::PermissionedDomain))?,
        TecObjectNotFound
    );
    let mut credentials = Vec::new();
    if let Some(entries) = domain.get_array(&sf::ACCEPTED_CREDENTIALS) {
        for (_, entry) in entries.iter() {
            if let (Some(issuer), Some(kind)) = (
                entry.get_account(&sf::ISSUER),
                entry.get_vl(&sf::CREDENTIAL_TYPE),
            ) {
                let key = Keylet::credential(borrower, &issuer, kind);
                if view.exists(&key)? {
                    credentials.push(key.key);
                }
            }
        }
    }
    let expired = match remove_expired_credentials_list(view, &credentials)? {
        Ok(expired) => expired,
        Err(ter) => return Ok(ter),
    };
    for id in credentials {
        if view
            .read(&Keylet::new(id, LedgerEntryType::Credential))?
            .is_some_and(|cred| cred.is_flag(LSF_ACCEPTED))
        {
            return Ok(TER::TesSuccess);
        }
    }
    Ok(if expired {
        TER::TecExpired
    } else {
        TER::TecNoAuth
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tx::{lending_tests as fixtures, preflight_tx};
    use crate::view::ReadView;
    use xrpl_codec::{serialize_for_signing, STNumber, TransactionType};

    const CASH: u64 = 50_000_000;
    const PRINCIPAL: u64 = 10_000_000;
    const FEE: u64 = 20;

    fn loan_env(version: Option<u8>) -> (fixtures::Env, Keylet, Keylet) {
        let rules = fixtures::devnet_rules(&[feature_ids::LENDING_PROTOCOL_V1_2]);
        let mut env = fixtures::env_with(rules, Issue::Xrp, version, None);
        let (broker, _) = fixtures::create_broker(&mut env);
        let vault = Keylet::new(env.vault_id, LedgerEntryType::Vault);
        env.view.header_mut().close_time = 1_000;
        let mut entry = env.view.read(&vault).unwrap().unwrap();
        entry.set_u32(sf::SUBSCRIPTION_DATE, 900).unwrap();
        entry.set_u32(sf::REDEMPTION_DATE, 100_000_000).unwrap();
        set_number_field(&mut entry, sf::ASSETS_AVAILABLE, Number::from_u64(CASH)).unwrap();
        set_number_field(&mut entry, sf::ASSETS_TOTAL, Number::from_u64(CASH)).unwrap();
        let pseudo = Keylet::account(&entry.get_account(&sf::ACCOUNT).unwrap());
        env.view.raw_replace(vault.key, &entry).unwrap();
        let mut root = env.view.read(&pseudo).unwrap().unwrap();
        root.set_amount(sf::BALANCE, STAmount::xrp(CASH).unwrap())
            .unwrap();
        env.view.raw_replace(pseudo.key, &root).unwrap();
        env.view.header_mut().drops += CASH;
        (env, broker, vault)
    }

    fn loan_tx(env: &fixtures::Env, id: Hash256, edit: impl FnOnce(&mut STObject)) -> STObject {
        let mut tx = fixtures::tx(&env.evan, 1, TransactionType::LoanSet, |tx| {
            tx.set_h256(sf::LOAN_BROKER_ID, id).unwrap();
            tx.set_number(sf::PRINCIPAL_REQUESTED, STNumber::new(PRINCIPAL as i64, 0))
                .unwrap();
            tx.set_amount(sf::FEE, STAmount::xrp(FEE).unwrap()).unwrap();
            edit(tx);
        });
        let mut bytes = b"CPT\0".to_vec();
        bytes.extend_from_slice(&serialize_for_signing(&tx).unwrap());
        let signature = env.alice.1.sign(&env.alice.0, &bytes).unwrap();
        let mut sig = STObject::new();
        sig.set_vl(sf::SIGNING_PUB_KEY, env.alice.0.as_bytes().to_vec())
            .unwrap();
        sig.set_vl(sf::TXN_SIGNATURE, signature.into_bytes())
            .unwrap();
        tx.set_object(sf::COUNTERPARTY_SIGNATURE, sig).unwrap();
        tx
    }

    #[test]
    fn loan_set_dispatch_originates_and_posts_accounting() {
        for version in [None, Some(1), Some(2)] {
            let (mut env, broker_k, vault_k) = loan_env(version);
            let mut broker = env.view.read(&broker_k).unwrap().unwrap();
            broker.set_u16(sf::MANAGEMENT_FEE_RATE, 25_000).unwrap();
            env.view.raw_replace(broker_k.key, &broker).unwrap();
            let net_interest = PRINCIPAL - PRINCIPAL / 4;
            let borrower_k = Keylet::account(&env.evan.2);
            let before = env.view.read(&borrower_k).unwrap().unwrap();
            let tx = loan_tx(&env, broker_k.key, |tx| {
                tx.set_u32(sf::PAYMENT_INTERVAL, SECONDS_IN_YEAR as u32)
                    .unwrap();
                tx.set_u32(sf::INTEREST_RATE, MAX_RATE).unwrap();
                tx.set_number(sf::LOAN_ORIGINATION_FEE, STNumber::new(1000, 0))
                    .unwrap();
            });
            assert_eq!(
                fixtures::apply(&mut env.view, tx),
                TER::TesSuccess,
                "{version:?}"
            );
            let loan_k = Keylet::loan(&broker_k.key, 1);
            let loan = env.view.read(&loan_k).unwrap().unwrap();
            let vault = env.view.read(&vault_k).unwrap().unwrap();
            let broker = env.view.read(&broker_k).unwrap().unwrap();
            let borrower = env.view.read(&borrower_k).unwrap().unwrap();
            let principal = Number::from_u64(PRINCIPAL);
            let debt = if version.is_none() {
                PRINCIPAL + net_interest
            } else {
                PRINCIPAL
            };
            assert_eq!(
                number_field(&loan, &sf::MANAGEMENT_FEE_OUTSTANDING).unwrap(),
                Number::from_u64(PRINCIPAL / 4)
            );
            assert_eq!(loan.get_account(&sf::BORROWER), Some(env.evan.2));
            assert_eq!(loan.get_u32(&sf::LOAN_SEQUENCE), Some(1));
            assert_eq!(loan.get_u32(&sf::PAYMENT_REMAINING), Some(1));
            assert_eq!(
                loan.get_u32(&sf::NEXT_PAYMENT_DUE_DATE),
                Some(1_000 + SECONDS_IN_YEAR as u32)
            );
            assert_eq!(
                number_field(&loan, &sf::PRINCIPAL_OUTSTANDING).unwrap(),
                principal
            );
            assert_eq!(
                number_field(&loan, &sf::PERIODIC_PAYMENT).unwrap(),
                Number::from_u64(PRINCIPAL * 2)
            );
            assert_eq!(
                number_field(&vault, &sf::ASSETS_AVAILABLE).unwrap(),
                Number::from_u64(CASH - PRINCIPAL)
            );
            assert_eq!(
                number_field(&vault, &sf::ASSETS_TOTAL).unwrap(),
                Number::from_u64(CASH + debt - PRINCIPAL)
            );
            if version == Some(2) {
                assert_eq!(
                    number_field(&vault, &sf::ASSETS_DEPLOYED).unwrap(),
                    principal
                );
                assert_eq!(
                    number_field(&vault, &sf::YIELD_UNREALIZED).unwrap(),
                    Number::from_u64(net_interest)
                );
            }
            assert_eq!(
                number_field(&broker, &sf::DEBT_TOTAL).unwrap(),
                Number::from_u64(debt)
            );
            assert_eq!(broker.get_u32(&sf::LOAN_SEQUENCE), Some(2));
            assert_eq!(broker.get_u32(&sf::OWNER_COUNT), Some(1));
            assert_eq!(
                borrower.get_u32(&sf::OWNER_COUNT),
                Some(before.get_u32(&sf::OWNER_COUNT).unwrap() + 1)
            );
            assert_eq!(
                xrp_balance(&borrower).unwrap(),
                xrp_balance(&before).unwrap() + PRINCIPAL - 1000 - FEE
            );
            for (account, field) in [
                (env.evan.2, sf::OWNER_NODE),
                (
                    broker.get_account(&sf::ACCOUNT).unwrap(),
                    sf::LOAN_BROKER_NODE,
                ),
            ] {
                let directory = Keylet::owner_dir(&account);
                let page = Keylet::page(directory.key, loan.get_u64(&field).unwrap());
                let dir = env.view.read(&page).unwrap().unwrap();
                assert!(dir
                    .get_vector256(&sf::INDEXES)
                    .unwrap()
                    .contains(&loan_k.key));
            }
        }
    }

    #[test]
    fn loan_set_rejects_bad_counterparty_signature_before_unpayable_fee() {
        let (mut env, broker, _) = loan_env(Some(1));
        let good = loan_tx(&env, broker.key, |_| {});
        let fee = fixtures::xrp_balance(&env.view, &env.evan.2) + 1;
        let bad_fee = loan_tx(&env, broker.key, |tx| {
            tx.set_amount(sf::FEE, STAmount::xrp(fee).unwrap()).unwrap();
        });
        let mut bad_both = bad_fee.clone();
        // Keep the submitter signature valid; only the counterparty signed a different fee.
        bad_both
            .set_object(
                sf::COUNTERPARTY_SIGNATURE,
                good.get_object(&sf::COUNTERPARTY_SIGNATURE)
                    .unwrap()
                    .clone(),
            )
            .unwrap();
        // rippled's preflight2 rejects a bad detached signature with temINVALID.
        assert_eq!(fixtures::apply(&mut env.view, bad_both), TER::TemInvalid);
        assert_eq!(fixtures::apply(&mut env.view, bad_fee), TER::TecInsuffFee);
    }

    #[test]
    fn loan_set_iou_origination_matches_rippled_deltas() {
        // Legacy IOU scale crossing from rippled's
        // testLegacyDebtTotalRoundsAtPreUpdateVaultScale, with a fractional fee.
        let rules = fixtures::devnet_rules(&[feature_ids::LENDING_PROTOCOL_V1_2]);
        let mut env = fixtures::env_with(rules, Issue::Xrp, None, None);
        let vault = Keylet::new(env.vault_id, LedgerEntryType::Vault);
        let mut entry = env.view.read(&vault).unwrap().unwrap();
        let asset = Issue::Iou {
            currency: env.currency,
            issuer: env.issuer.2,
        };
        entry.set_issue(sf::ASSET, asset).unwrap();
        entry.set_u32(sf::SUBSCRIPTION_DATE, 900).unwrap();
        entry.set_u32(sf::REDEMPTION_DATE, 100_000_000).unwrap();
        let deposit = fixtures::num(9_999_999_999, -4);
        set_number_field(&mut entry, sf::ASSETS_AVAILABLE, deposit).unwrap();
        set_number_field(&mut entry, sf::ASSETS_TOTAL, deposit).unwrap();
        env.view.raw_replace(vault.key, &entry).unwrap();
        env.view.header_mut().close_time = 1_000;
        let pseudo = entry.get_account(&sf::ACCOUNT).unwrap();
        let (borrower, owner) = (env.evan.2, env.alice.2);
        for (holder, amount) in [(pseudo, deposit), (borrower, n(50)), (owner, n(10))] {
            fixtures::fund_iou(&mut env, holder, amount.to_stamount(asset, NEAR).unwrap());
        }
        let (broker, _) = fixtures::create_broker(&mut env);
        let read_number = |env: &fixtures::Env, key, field| {
            number_field(&env.view.read(key).unwrap().unwrap(), &field).unwrap()
        };
        let before_cash = read_number(&env, &vault, sf::ASSETS_AVAILABLE);
        let before_debt = read_number(&env, &broker, sf::DEBT_TOTAL);
        let before_line = fixtures::line_balance(&env.view, &borrower, &env);
        let tx = loan_tx(&env, broker.key, |tx| {
            tx.set_number(sf::PRINCIPAL_REQUESTED, STNumber::new(1000, 0))
                .unwrap();
            tx.set_number(sf::LOAN_ORIGINATION_FEE, STNumber::new(125, -3))
                .unwrap();
            tx.set_u32(sf::INTEREST_RATE, 10_000).unwrap(); // 10% annual
            tx.set_u32(sf::PAYMENT_INTERVAL, 30 * 24 * 60 * 60).unwrap();
        });
        assert_eq!(fixtures::apply(&mut env.view, tx), TER::TesSuccess);
        assert_eq!(
            read_number(&env, &vault, sf::ASSETS_AVAILABLE),
            before_cash
                .add_round(fixtures::num(-1000, 0), NEAR)
                .unwrap(),
            "vault cash"
        );
        assert_eq!(
            read_number(&env, &vault, sf::ASSETS_TOTAL),
            fixtures::num(1_000_008_219_078_082, -9),
            "vault total"
        );
        assert_eq!(
            read_number(&env, &broker, sf::DEBT_TOTAL),
            before_debt
                .add_round(fixtures::num(10_082_191_780_822, -10), NEAR)
                .unwrap(),
            "broker debt"
        );
        assert_eq!(
            fixtures::line_balance(&env.view, &borrower, &env),
            before_line
                .add_round(fixtures::num(999_875, -3), NEAR)
                .unwrap(),
            "borrower IOU line"
        );
    }

    #[test]
    fn loan_set_preflight_rejects_bad_schedule_and_missing_broker() {
        let (env, broker, _) = loan_env(Some(1));
        let preflight = |tx| preflight_tx(env.view.rules(), tx, ApplyFlags::NONE, None, None);
        let mut unsigned = loan_tx(&env, broker.key, |_| {});
        unsigned.remove(&sf::COUNTERPARTY_SIGNATURE);
        assert_eq!(preflight(&unsigned), TER::TemBadSigner);
        let bad_interval = loan_tx(&env, broker.key, |tx| {
            tx.set_u32(sf::PAYMENT_INTERVAL, 59).unwrap()
        });
        assert_eq!(preflight(&bad_interval), TER::TemInvalid);
        let zero_broker = loan_tx(&env, Hash256::ZERO, |_| {});
        assert_eq!(preflight(&zero_broker), TER::TemInvalid);
        let mut missing_broker = loan_tx(&env, broker.key, |_| {});
        missing_broker.remove(&sf::LOAN_BROKER_ID);
        assert_eq!(preflight(&missing_broker), TER::TemInvalid);
    }
}
