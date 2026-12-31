//! XRPL post-apply transaction invariant checks (`EnforceInvariants`).
//!
//! Matches `rippled`'s `InvariantCheck.h/.cpp` and `InvariantRunner.h/.cpp`.

use std::collections::{BTreeMap, BTreeSet};

use tracing::error;
use xrpl_codec::{
    sf, Issue, LedgerEntryType, RoundingMode, STAmount, STObject, STValue, TransactionType,
    K_MAX_MP_TOKEN_AMOUNT, K_MAX_NATIVE_N,
};
use xrpl_crypto::{AccountId, Hash256};

use crate::amendments::feature_ids;
use crate::flags::{
    LSF_AMM_NODE, LSF_DEFAULT_RIPPLE, LSF_DEPOSIT_AUTH, LSF_DISABLE_MASTER, LSF_GLOBAL_FREEZE,
    LSF_HIGH_DEEP_FREEZE, LSF_HIGH_FREEZE, LSF_HYBRID, LSF_LOW_DEEP_FREEZE, LSF_LOW_FREEZE,
    LSF_MPT_AMM, LSF_MPT_AUTHORIZED, LSF_MPT_CAN_TRADE, LSF_MPT_CAN_TRANSFER, LSF_MPT_LOCKED,
    LSF_MPT_REQUIRE_AUTH, TF_HYBRID,
};
use crate::helpers::{is_mpt_frozen, is_pseudo_account};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::tx::amm::amm_pool_holds;
use crate::tx::amm_math::Number;
use crate::view::{ReadView, Sandbox};

/// Invariant checking scope for the 2-pass runner in `Transactor` (`Transactor.cpp:1675-1703`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvariantScope {
    /// Pass 1: run all 11 protocol invariants plus any transaction-specific check.
    Full,
    /// Pass 2 (after `tecINVARIANT_FAILED` -> `reset(fee)`): run only protocol invariants.
    ProtocolOnly,
}

/// Runtime interface for a transaction-specific invariant check (`rippled::TxInvariantCheck`).
pub trait TxInvariantCheck {
    /// Phase 1: accumulate state from each modified/inserted/deleted SLE.
    fn visit_entry(&mut self, is_delete: bool, before: Option<&STObject>, after: Option<&STObject>);
    /// Phase 2: evaluate post-conditions after visiting all entries.
    fn finalize(&mut self, tx: &STObject, result: TER, fee_drops: u64, view: &dyn ReadView)
        -> bool;
}

/// Common two-phase protocol invariant check interface (`InvariantCheck.h`).
pub trait InvariantCheck {
    /// Phase 1: accumulate state from one visited entry `(is_delete, before, after)`.
    fn visit_entry(&mut self, is_delete: bool, before: Option<&STObject>, after: Option<&STObject>);
    /// Phase 1 (keyed): accumulate state including the 32-byte ledger entry key.
    fn visit_entry_keyed(
        &mut self,
        _key: Hash256,
        is_delete: bool,
        before: Option<&STObject>,
        after: Option<&STObject>,
    ) {
        self.visit_entry(is_delete, before, after);
    }
    /// Phase 2: verify invariant holds after all entries are visited.
    fn finalize(&mut self, tx: &STObject, result: TER, fee_drops: u64, view: &dyn ReadView)
        -> bool;
}

fn sle_type(sle: &STObject) -> Option<LedgerEntryType> {
    sle.get_u16(&sf::LEDGER_ENTRY_TYPE)
        .and_then(LedgerEntryType::from_u16)
}

fn tx_type(tx: &STObject) -> Option<TransactionType> {
    tx.get_u16(&sf::TRANSACTION_TYPE)
        .and_then(TransactionType::from_u16)
}

fn is_concrete_ledger_entry_type(t: LedgerEntryType) -> bool {
    !matches!(t, LedgerEntryType::Any | LedgerEntryType::Child)
}

fn live_after(is_delete: bool, after: Option<&STObject>) -> Option<&STObject> {
    (!is_delete).then_some(after).flatten()
}

fn u256_plus_one(h: Hash256) -> Option<Hash256> {
    let mut bytes = h.0;
    for i in (0..32).rev() {
        let (next, overflow) = bytes[i].overflowing_add(1);
        bytes[i] = next;
        if !overflow {
            return Some(Hash256(bytes));
        }
    }
    None
}

// ----------------------------------------------------------------------------
// 1. TransactionFeeCheck
// ----------------------------------------------------------------------------

/// Pure decision predicate for [`TransactionFeeCheck`]: verifies `fee_amt` is a
/// non-negative native XRP amount and `paid_fee <= fee_drops && paid_fee < K_MAX_NATIVE_N`.
#[must_use]
pub fn check_transaction_fee_predicate(fee_amt: Option<&STAmount>, paid_fee: u64) -> bool {
    if paid_fee >= K_MAX_NATIVE_N {
        return false;
    }
    match fee_amt {
        Some(STAmount::Xrp { drops, negative }) => !(*negative || paid_fee > *drops),
        _ => false,
    }
}

/// Verifies `0 <= fee_drops < kInitialXrp` and `fee_drops <= tx.sfFee`.
#[derive(Default)]
pub struct TransactionFeeCheck;

impl InvariantCheck for TransactionFeeCheck {
    fn visit_entry(&mut self, _: bool, _: Option<&STObject>, _: Option<&STObject>) {}

    fn finalize(&mut self, tx: &STObject, _: TER, fee_drops: u64, _: &dyn ReadView) -> bool {
        let fee_amt = tx.get_amount(&sf::FEE);
        if !check_transaction_fee_predicate(fee_amt.as_ref(), fee_drops) {
            error!(
                "Invariant failed: fee_drops {fee_drops} invalid for tx Fee {:?}",
                fee_amt
            );
            return false;
        }
        true
    }
}

// ----------------------------------------------------------------------------
// 2. XRPNotCreated
// ----------------------------------------------------------------------------

/// Pure helper returning the signed drop value of a native XRP [`STAmount`],
/// or `None` for non-XRP amounts.
#[must_use]
pub fn xrp_amount_signed_drops(amt: &STAmount) -> Option<i128> {
    match *amt {
        STAmount::Xrp { drops, negative } => {
            Some(i128::from(drops) * if negative { -1 } else { 1 })
        }
        _ => None,
    }
}

/// Pure decision predicate for [`XRPNotCreated`]: verifies net XRP drop change
/// `after_drops - before_drops` is non-positive and equals `-i128::from(fee_drops)`.
#[must_use]
pub fn check_xrp_not_created_delta(before_drops: i128, after_drops: i128, fee_drops: u64) -> bool {
    let Some(drops_delta) = after_drops.checked_sub(before_drops) else {
        return false;
    };
    if drops_delta > 0 {
        return false;
    }
    drops_delta
        .checked_neg()
        .is_some_and(|neg| neg == i128::from(fee_drops))
}

/// Verifies net XRP drops across `AccountRoot`, `PayChannel`, `Escrow`, and `Sponsorship`
/// equals `-fee_drops` (`XRPNotCreated` in `InvariantCheck.cpp`).
#[derive(Default)]
pub struct XRPNotCreated {
    before_drops: i128,
    after_drops: i128,
}

impl InvariantCheck for XRPNotCreated {
    fn visit_entry(
        &mut self,
        is_delete: bool,
        before: Option<&STObject>,
        after: Option<&STObject>,
    ) {
        if let Some(b) = before {
            match sle_type(b) {
                Some(LedgerEntryType::AccountRoot) => {
                    if let Some(v) = b
                        .get_amount(&sf::BALANCE)
                        .as_ref()
                        .and_then(xrp_amount_signed_drops)
                    {
                        self.before_drops += v;
                    }
                }
                Some(LedgerEntryType::PayChannel) => {
                    if let (Some(amt), Some(bal)) =
                        (b.get_amount(&sf::AMOUNT), b.get_amount(&sf::BALANCE))
                    {
                        if let Ok(rem) = amt.sub(&bal) {
                            if let Some(v) = xrp_amount_signed_drops(&rem) {
                                self.before_drops += v;
                            }
                        }
                    }
                }
                Some(LedgerEntryType::Escrow) => {
                    if let Some(v) = b
                        .get_amount(&sf::AMOUNT)
                        .as_ref()
                        .and_then(xrp_amount_signed_drops)
                    {
                        self.before_drops += v;
                    }
                }
                Some(LedgerEntryType::Sponsorship) => {
                    if let Some(v) = b
                        .get_amount(&sf::FEE_AMOUNT)
                        .as_ref()
                        .and_then(xrp_amount_signed_drops)
                    {
                        self.before_drops += v;
                    }
                }
                _ => {}
            }
        }

        if let Some(a) = live_after(is_delete, after) {
            match sle_type(a) {
                Some(LedgerEntryType::AccountRoot) => {
                    if let Some(v) = a
                        .get_amount(&sf::BALANCE)
                        .as_ref()
                        .and_then(xrp_amount_signed_drops)
                    {
                        self.after_drops += v;
                    }
                }
                Some(LedgerEntryType::PayChannel) => {
                    if let (Some(amt), Some(bal)) =
                        (a.get_amount(&sf::AMOUNT), a.get_amount(&sf::BALANCE))
                    {
                        if let Ok(rem) = amt.sub(&bal) {
                            if let Some(v) = xrp_amount_signed_drops(&rem) {
                                self.after_drops += v;
                            }
                        }
                    }
                }
                Some(LedgerEntryType::Escrow) => {
                    if let Some(v) = a
                        .get_amount(&sf::AMOUNT)
                        .as_ref()
                        .and_then(xrp_amount_signed_drops)
                    {
                        self.after_drops += v;
                    }
                }
                Some(LedgerEntryType::Sponsorship) => {
                    if let Some(v) = a
                        .get_amount(&sf::FEE_AMOUNT)
                        .as_ref()
                        .and_then(xrp_amount_signed_drops)
                    {
                        self.after_drops += v;
                    }
                }
                _ => {}
            }
        }
    }

    fn finalize(&mut self, _: &STObject, _: TER, fee_drops: u64, _: &dyn ReadView) -> bool {
        if !check_xrp_not_created_delta(self.before_drops, self.after_drops, fee_drops) {
            error!(
                "Invariant failed: XRP net change {} doesn't match fee {}",
                self.after_drops.saturating_sub(self.before_drops),
                fee_drops
            );
            return false;
        }
        true
    }
}

// ----------------------------------------------------------------------------
// 3. XRPBalanceChecks
// ----------------------------------------------------------------------------

/// Verifies every touched `AccountRoot` has native XRP balance in `[0, K_MAX_NATIVE_N]`.
#[derive(Default)]
pub struct XRPBalanceChecks {
    bad: bool,
}

impl XRPBalanceChecks {
    fn is_bad(sle: &STObject) -> bool {
        match sle.get_amount(&sf::BALANCE) {
            Some(STAmount::Xrp { drops, negative }) => {
                if drops == 0 {
                    false
                } else {
                    negative || drops > K_MAX_NATIVE_N
                }
            }
            _ => true,
        }
    }
}

impl InvariantCheck for XRPBalanceChecks {
    fn visit_entry(&mut self, _: bool, before: Option<&STObject>, after: Option<&STObject>) {
        if let Some(b) = before {
            if sle_type(b) == Some(LedgerEntryType::AccountRoot) {
                self.bad |= Self::is_bad(b);
            }
        }
        if let Some(a) = after {
            if sle_type(a) == Some(LedgerEntryType::AccountRoot) {
                self.bad |= Self::is_bad(a);
            }
        }
    }

    fn finalize(&mut self, _: &STObject, _: TER, _: u64, _: &dyn ReadView) -> bool {
        if self.bad {
            error!("Invariant failed: incorrect account XRP balance");
            return false;
        }
        true
    }
}

// ----------------------------------------------------------------------------
// 4. LedgerEntryTypesMatch
// ----------------------------------------------------------------------------

/// Verifies SLE types do not mutate across updates and added entries use concrete types.
#[derive(Default)]
pub struct LedgerEntryTypesMatch {
    type_mismatch: bool,
    invalid_type_added: bool,
}

impl InvariantCheck for LedgerEntryTypesMatch {
    fn visit_entry(&mut self, _: bool, before: Option<&STObject>, after: Option<&STObject>) {
        if let (Some(b), Some(a)) = (before, after) {
            if b.get_u16(&sf::LEDGER_ENTRY_TYPE) != a.get_u16(&sf::LEDGER_ENTRY_TYPE) {
                self.type_mismatch = true;
            }
        }
        if let Some(a) = after {
            match sle_type(a) {
                Some(t) if is_concrete_ledger_entry_type(t) => {}
                _ => self.invalid_type_added = true,
            }
        }
    }

    fn finalize(&mut self, _: &STObject, _: TER, _: u64, _: &dyn ReadView) -> bool {
        if self.type_mismatch || self.invalid_type_added {
            error!(
                "Invariant failed: ledger entry type mismatch ({}) or invalid type ({})",
                self.type_mismatch, self.invalid_type_added
            );
            return false;
        }
        true
    }
}

// ----------------------------------------------------------------------------
// 5. NoXRPTrustLines
// ----------------------------------------------------------------------------

/// Verifies no `RippleState` has a native XRP `LowLimit` or `HighLimit`.
#[derive(Default)]
pub struct NoXRPTrustLines {
    xrp_trust_line: bool,
}

impl InvariantCheck for NoXRPTrustLines {
    fn visit_entry(&mut self, is_delete: bool, _: Option<&STObject>, after: Option<&STObject>) {
        let Some(a) = live_after(is_delete, after) else {
            return;
        };
        if sle_type(a) != Some(LedgerEntryType::RippleState) {
            return;
        }
        let low_xrp = a
            .get_amount(&sf::LOW_LIMIT)
            .is_none_or(|amt| amt.is_native());
        let high_xrp = a
            .get_amount(&sf::HIGH_LIMIT)
            .is_none_or(|amt| amt.is_native());
        if low_xrp || high_xrp {
            self.xrp_trust_line = true;
        }
    }

    fn finalize(&mut self, _: &STObject, _: TER, _: u64, _: &dyn ReadView) -> bool {
        if self.xrp_trust_line {
            error!("Invariant failed: XRP trust line detected");
            return false;
        }
        true
    }
}

// ----------------------------------------------------------------------------
// 6. NoDeepFreezeTrustLinesWithoutFreeze
// ----------------------------------------------------------------------------

/// Verifies no `RippleState` sets `lsfLowDeepFreeze` without `lsfLowFreeze`
/// or `lsfHighDeepFreeze` without `lsfHighFreeze`.
#[derive(Default)]
pub struct NoDeepFreezeTrustLinesWithoutFreeze {
    bad: bool,
}

impl InvariantCheck for NoDeepFreezeTrustLinesWithoutFreeze {
    fn visit_entry(&mut self, is_delete: bool, _: Option<&STObject>, after: Option<&STObject>) {
        let Some(a) = live_after(is_delete, after) else {
            return;
        };
        if sle_type(a) != Some(LedgerEntryType::RippleState) {
            return;
        }
        if (a.is_flag(LSF_LOW_DEEP_FREEZE) && !a.is_flag(LSF_LOW_FREEZE))
            || (a.is_flag(LSF_HIGH_DEEP_FREEZE) && !a.is_flag(LSF_HIGH_FREEZE))
        {
            self.bad = true;
        }
    }

    fn finalize(&mut self, _: &STObject, _: TER, _: u64, _: &dyn ReadView) -> bool {
        if self.bad {
            error!("Invariant failed: deep freeze flag without normal freeze");
            return false;
        }
        true
    }
}

// ----------------------------------------------------------------------------
// 7. NoBadOffers
// ----------------------------------------------------------------------------

/// Pure decision predicate for [`NoBadOffers`]: returns `true` iff both `taker_pays`
/// and `taker_gets` are present, non-negative, and not both native XRP.
#[must_use]
pub fn check_offer_amounts_valid(
    taker_pays: Option<&STAmount>,
    taker_gets: Option<&STAmount>,
) -> bool {
    let (Some(pays), Some(gets)) = (taker_pays, taker_gets) else {
        return false;
    };
    !(pays.is_negative() || gets.is_negative() || (pays.is_native() && gets.is_native()))
}

/// Verifies no `Offer` has negative `TakerPays`/`TakerGets` or both native XRP.
#[derive(Default)]
pub struct NoBadOffers {
    bad: bool,
}

impl NoBadOffers {
    fn is_bad(sle: &STObject) -> bool {
        let pays = sle.get_amount(&sf::TAKER_PAYS);
        let gets = sle.get_amount(&sf::TAKER_GETS);
        !check_offer_amounts_valid(pays.as_ref(), gets.as_ref())
    }
}

impl InvariantCheck for NoBadOffers {
    fn visit_entry(&mut self, _: bool, before: Option<&STObject>, after: Option<&STObject>) {
        if let Some(b) = before {
            if sle_type(b) == Some(LedgerEntryType::Offer) {
                self.bad |= Self::is_bad(b);
            }
        }
        if let Some(a) = after {
            if sle_type(a) == Some(LedgerEntryType::Offer) {
                self.bad |= Self::is_bad(a);
            }
        }
    }

    fn finalize(&mut self, _: &STObject, _: TER, _: u64, _: &dyn ReadView) -> bool {
        if self.bad {
            error!("Invariant failed: offer with bad amount");
            return false;
        }
        true
    }
}

// ----------------------------------------------------------------------------
// 8. NoZeroEscrow
// ----------------------------------------------------------------------------

/// Pure decision predicate for [`NoZeroEscrow`]: returns `true` iff `amount` is
/// strictly positive and within valid bounds (`< K_MAX_NATIVE_N` for XRP,
/// `!currency.is_bad_currency()` for IOU, `<= K_MAX_MP_TOKEN_AMOUNT` for MPT).
#[must_use]
pub fn check_escrow_amount_valid(amount: &STAmount) -> bool {
    match *amount {
        STAmount::Xrp { drops, negative } => !negative && drops > 0 && drops < K_MAX_NATIVE_N,
        STAmount::Iou {
            value, currency, ..
        } => !value.is_zero() && !value.negative && !currency.is_bad_currency(),
        STAmount::Mpt {
            value, negative, ..
        } => !negative && value > 0 && value <= K_MAX_MP_TOKEN_AMOUNT,
    }
}

/// Verifies every `Escrow` has strictly positive valid `Amount` (`< K_MAX_NATIVE_N` for XRP,
/// `!is_bad_currency` for IOU, `<= K_MAX_MP_TOKEN_AMOUNT` for MPT).
#[derive(Default)]
pub struct NoZeroEscrow {
    bad: bool,
}

impl NoZeroEscrow {
    fn is_bad(sle: &STObject) -> bool {
        let Some(amt) = sle.get_amount(&sf::AMOUNT) else {
            return true;
        };
        !check_escrow_amount_valid(&amt)
    }
}

impl InvariantCheck for NoZeroEscrow {
    fn visit_entry(&mut self, _: bool, before: Option<&STObject>, after: Option<&STObject>) {
        if let Some(b) = before {
            if sle_type(b) == Some(LedgerEntryType::Escrow) {
                self.bad |= Self::is_bad(b);
            }
        }
        if let Some(a) = after {
            if sle_type(a) == Some(LedgerEntryType::Escrow) {
                self.bad |= Self::is_bad(a);
            }
        }
    }

    fn finalize(&mut self, _: &STObject, _: TER, _: u64, _: &dyn ReadView) -> bool {
        if self.bad {
            error!("Invariant failed: escrow specifies invalid amount");
            return false;
        }
        true
    }
}

// ----------------------------------------------------------------------------
// 9. AccountRootsNotDeleted
// ----------------------------------------------------------------------------

/// Pure decision predicate for [`AccountRootsNotDeleted`]: returns `true` iff
/// deleting `accounts_deleted` `AccountRoot` entries is legal for `(tx_type, result)`.
#[must_use]
pub fn check_account_roots_not_deleted_rule(
    tx_type: Option<TransactionType>,
    result: TER,
    accounts_deleted: u32,
) -> bool {
    let must_delete = matches!(
        tx_type,
        Some(TransactionType::AccountDelete)
            | Some(TransactionType::AMMDelete)
            | Some(TransactionType::VaultDelete)
            | Some(TransactionType::LoanBrokerDelete)
    );
    let may_delete = matches!(
        tx_type,
        Some(TransactionType::AMMWithdraw) | Some(TransactionType::AMMClawback)
    );

    if must_delete && result.is_tes_success() {
        return accounts_deleted == 1;
    }
    if may_delete && result.is_tes_success() && accounts_deleted == 1 {
        return true;
    }
    accounts_deleted == 0
}

/// Verifies `AccountRoot`s are not deleted unless an account-deleting tx succeeded.
#[derive(Default)]
pub struct AccountRootsNotDeleted {
    accounts_deleted: u32,
}

impl InvariantCheck for AccountRootsNotDeleted {
    fn visit_entry(&mut self, is_delete: bool, before: Option<&STObject>, _: Option<&STObject>) {
        if is_delete && before.is_some_and(|b| sle_type(b) == Some(LedgerEntryType::AccountRoot)) {
            self.accounts_deleted = self.accounts_deleted.saturating_add(1);
        }
    }

    fn finalize(&mut self, tx: &STObject, result: TER, _: u64, _: &dyn ReadView) -> bool {
        if !check_account_roots_not_deleted_rule(tx_type(tx), result, self.accounts_deleted) {
            error!(
                "Invariant failed: {} account root(s) deleted illegally",
                self.accounts_deleted
            );
            return false;
        }
        true
    }
}

// ----------------------------------------------------------------------------
// 10. AccountRootsDeletedClean
// ----------------------------------------------------------------------------

/// Verifies any deleted `AccountRoot` leaves zero balance, zero owner count, no sponsorship
/// fields, and no lingering direct account keylets or NFToken pages.
#[derive(Default)]
pub struct AccountRootsDeletedClean {
    deleted: Vec<(STObject, STObject)>,
}

impl InvariantCheck for AccountRootsDeletedClean {
    fn visit_entry(
        &mut self,
        is_delete: bool,
        before: Option<&STObject>,
        after: Option<&STObject>,
    ) {
        if is_delete {
            if let (Some(b), Some(a)) = (before, after) {
                if sle_type(b) == Some(LedgerEntryType::AccountRoot) {
                    self.deleted.push((b.clone(), a.clone()));
                }
            }
        }
    }

    fn finalize(&mut self, _: &STObject, _: TER, _: u64, view: &dyn ReadView) -> bool {
        let enforce = view.rules().enabled(&feature_ids::FIX_CLEANUP3_2_0)
            || view.rules().enabled(&feature_ids::SPONSOR)
            || view.rules().enabled(&feature_ids::SINGLE_ASSET_VAULT)
            || view.rules().enabled(&feature_ids::LENDING_PROTOCOL);
        if !enforce {
            return true;
        }

        for (before, after) in &self.deleted {
            let Some(acct) = before.get_account(&sf::ACCOUNT) else {
                return false;
            };
            if !after.get_amount(&sf::BALANCE).is_some_and(|a| a.is_zero()) {
                error!("Invariant failed: deleted account has non-zero balance");
                return false;
            }
            if after.get_u32(&sf::OWNER_COUNT).unwrap_or(0) != 0 {
                error!("Invariant failed: deleted account has non-zero owner count");
                return false;
            }
            if after.contains(&sf::SPONSORED_OWNER_COUNT)
                || after.contains(&sf::SPONSORING_OWNER_COUNT)
                || after.contains(&sf::SPONSORING_ACCOUNT_COUNT)
                || after.contains(&sf::SPONSOR)
            {
                error!("Invariant failed: deleted account has sponsorship fields");
                return false;
            }

            let direct = [
                Keylet::owner_dir(&acct),
                Keylet::signers(&acct),
                Keylet::nftoken_page_min(&acct),
                Keylet::nftoken_page_max(&acct),
                Keylet::did(&acct),
            ];
            for k in &direct {
                if view.read(k).ok().flatten().is_some() {
                    error!(
                        "Invariant failed: deleted account left behind {:?}",
                        k.entry_type
                    );
                    return false;
                }
            }

            let first = Keylet::nftoken_page_min(&acct);
            let last = Keylet::nftoken_page_max(&acct);
            let limit = u256_plus_one(last.key);
            if let Some(found) = view.succ(&first.key, limit.as_ref()) {
                if view
                    .read(&Keylet::new(found, LedgerEntryType::NFTokenPage))
                    .ok()
                    .flatten()
                    .is_some()
                {
                    error!("Invariant failed: deleted account left behind NFTokenPage");
                    return false;
                }
            }

            for field in [&sf::AMMID, &sf::VAULT_ID, &sf::LOAN_BROKER_ID] {
                if let Some(target_key) = before.get_h256(field) {
                    if view
                        .read(&Keylet::unchecked(target_key))
                        .ok()
                        .flatten()
                        .is_some()
                    {
                        error!("Invariant failed: deleted pseudo-account target still exists");
                        return false;
                    }
                }
            }
        }
        true
    }
}

// ----------------------------------------------------------------------------
// 11. ValidNewAccountRoot
// ----------------------------------------------------------------------------

/// Verifies at most one `AccountRoot` is created per tx, only on `tesSUCCESS` for an
/// account-creating tx type, and with canonical starting `Sequence` and flags.
#[derive(Default)]
pub struct ValidNewAccountRoot {
    accounts_created: u32,
    account_seq: u32,
    pseudo_account: bool,
    flags: u32,
}

impl InvariantCheck for ValidNewAccountRoot {
    fn visit_entry(
        &mut self,
        is_delete: bool,
        before: Option<&STObject>,
        after: Option<&STObject>,
    ) {
        if before.is_none() {
            if let Some(a) = live_after(is_delete, after) {
                if sle_type(a) == Some(LedgerEntryType::AccountRoot) {
                    self.accounts_created = self.accounts_created.saturating_add(1);
                    self.account_seq = a.get_u32(&sf::SEQUENCE).unwrap_or(0);
                    self.pseudo_account = is_pseudo_account(a);
                    self.flags = a.flags();
                }
            }
        }
    }

    fn finalize(&mut self, tx: &STObject, result: TER, _: u64, view: &dyn ReadView) -> bool {
        if self.accounts_created == 0 {
            return true;
        }
        if self.accounts_created > 1 {
            error!("Invariant failed: multiple accounts created in single tx");
            return false;
        }

        let tt = tx_type(tx);
        let can_create_acct = matches!(
            tt,
            Some(TransactionType::Payment) | Some(TransactionType::XChainAccountCreateCommit)
        );
        let can_create_pseudo = matches!(
            tt,
            Some(TransactionType::AMMCreate)
                | Some(TransactionType::VaultCreate)
                | Some(TransactionType::LoanBrokerSet)
        );

        if !(can_create_acct || can_create_pseudo) || !result.is_tes_success() {
            error!("Invariant failed: account root created illegally");
            return false;
        }

        let is_pseudo = self.pseudo_account
            && (view.rules().enabled(&feature_ids::SINGLE_ASSET_VAULT)
                || view.rules().enabled(&feature_ids::LENDING_PROTOCOL));

        if is_pseudo && !can_create_pseudo {
            error!("Invariant failed: pseudo-account created by wrong tx type");
            return false;
        }

        let expected_seq = if is_pseudo { 0 } else { view.seq() };
        if self.account_seq != expected_seq {
            error!(
                "Invariant failed: account created with seq {} != expected {}",
                self.account_seq, expected_seq
            );
            return false;
        }

        if is_pseudo {
            let expected_flags = LSF_DISABLE_MASTER | LSF_DEFAULT_RIPPLE | LSF_DEPOSIT_AUTH;
            if self.flags != expected_flags {
                error!("Invariant failed: pseudo-account created with wrong flags");
                return false;
            }
        }

        true
    }
}

// ----------------------------------------------------------------------------
// 12. ValidNFTokenPage
// ----------------------------------------------------------------------------

fn nft_compare_tokens(a: &Hash256, b: &Hash256) -> bool {
    match a.0[20..32].cmp(&b.0[20..32]) {
        std::cmp::Ordering::Less => true,
        std::cmp::Ordering::Greater => false,
        std::cmp::Ordering::Equal => a.0 < b.0,
    }
}

/// Verifies `NFTokenPage` structure, page links, sorting, token placement, and URI bounds
/// (`NFTInvariant.cpp::ValidNFTokenPage`).
#[derive(Default)]
pub struct ValidNFTokenPage {
    bad_link: bool,
    bad_entry: bool,
    bad_sort: bool,
    bad_uri: bool,
    invalid_size: bool,
    deleted_final_page: bool,
    deleted_link: bool,
}

impl ValidNFTokenPage {
    fn check_page(&mut self, key: Hash256, sle: &STObject, is_delete: bool) {
        let account_bits = &key.0[..20];
        let hi_limit = &key.0[20..32];

        let prev = sle.get_h256(&sf::PREVIOUS_PAGE_MIN);
        if let Some(p) = prev {
            if &p.0[..20] != account_bits || hi_limit <= &p.0[20..32] {
                self.bad_link = true;
            }
        }
        if let Some(n) = sle.get_h256(&sf::NEXT_PAGE_MIN) {
            if &n.0[..20] != account_bits || hi_limit >= &n.0[20..32] {
                self.bad_link = true;
            }
        }

        let Some(nftokens) = sle.get_array(&sf::NFTOKENS) else {
            self.invalid_size = true;
            return;
        };
        if (!is_delete && nftokens.is_empty()) || nftokens.len() > 32 {
            self.invalid_size = true;
        }

        let mut lo_limit_bytes = [0u8; 32];
        if let Some(p) = prev {
            lo_limit_bytes[20..32].copy_from_slice(&p.0[20..32]);
        }
        let mut lo_cmp = Hash256(lo_limit_bytes);

        for (_w, obj) in nftokens.iter() {
            let Some(token_id) = obj.get_h256(&sf::NFTOKEN_ID) else {
                self.bad_entry = true;
                continue;
            };
            if !nft_compare_tokens(&lo_cmp, &token_id) {
                self.bad_sort = true;
            }
            lo_cmp = token_id;

            let tok_bits = &token_id.0[20..32];
            if tok_bits < &lo_limit_bytes[20..32] || tok_bits >= hi_limit {
                self.bad_entry = true;
            }
            if obj.get_vl(&sf::URI).is_some_and(|u| u.is_empty()) {
                self.bad_uri = true;
            }
        }
    }
}

impl InvariantCheck for ValidNFTokenPage {
    fn visit_entry(&mut self, _: bool, _: Option<&STObject>, _: Option<&STObject>) {}

    fn visit_entry_keyed(
        &mut self,
        key: Hash256,
        is_delete: bool,
        before: Option<&STObject>,
        after: Option<&STObject>,
    ) {
        if before.is_some_and(|b| sle_type(b) != Some(LedgerEntryType::NFTokenPage))
            || after.is_some_and(|a| sle_type(a) != Some(LedgerEntryType::NFTokenPage))
        {
            return;
        }
        if before.is_none() && after.is_none() {
            return;
        }

        if let Some(b) = before {
            self.check_page(key, b, is_delete);
            if is_delete && key.0[20..32] == [0xFF; 12] && b.contains(&sf::PREVIOUS_PAGE_MIN) {
                self.deleted_final_page = true;
            }
        }
        if let Some(a) = after {
            self.check_page(key, a, is_delete);
        }
        if let (Some(b), Some(a)) = (before, live_after(is_delete, after)) {
            if key.0[20..32] != [0xFF; 12]
                && b.contains(&sf::NEXT_PAGE_MIN)
                && !a.contains(&sf::NEXT_PAGE_MIN)
            {
                self.deleted_link = true;
            }
        }
    }

    fn finalize(&mut self, _: &STObject, _: TER, _: u64, view: &dyn ReadView) -> bool {
        if self.bad_link || self.bad_entry || self.bad_sort || self.bad_uri || self.invalid_size {
            error!(
                "Invariant failed: NFTokenPage link={} entry={} sort={} uri={} size={}",
                self.bad_link, self.bad_entry, self.bad_sort, self.bad_uri, self.invalid_size
            );
            return false;
        }
        if view.rules().enabled(&feature_ids::FIX_NF_TOKEN_PAGE_LINKS)
            && (self.deleted_final_page || self.deleted_link)
        {
            error!(
                "Invariant failed: NFTokenPage links deleted_final={} deleted_link={}",
                self.deleted_final_page, self.deleted_link
            );
            return false;
        }
        true
    }
}

// ----------------------------------------------------------------------------
// 13. NFTokenCountTracking
// ----------------------------------------------------------------------------

/// Verifies `MintedNFTokens` and `BurnedNFTokens` only change in `NFTokenMint`/`NFTokenBurn`
/// (`NFTInvariant.cpp::NFTokenCountTracking`).
#[derive(Default)]
pub struct NFTokenCountTracking {
    before_minted: u64,
    before_burned: u64,
    after_minted: u64,
    after_burned: u64,
}

impl InvariantCheck for NFTokenCountTracking {
    fn visit_entry(&mut self, _: bool, before: Option<&STObject>, after: Option<&STObject>) {
        if let Some(b) = before {
            if sle_type(b) == Some(LedgerEntryType::AccountRoot) {
                self.before_minted += u64::from(b.get_u32(&sf::MINTED_NFTOKENS).unwrap_or(0));
                self.before_burned += u64::from(b.get_u32(&sf::BURNED_NFTOKENS).unwrap_or(0));
            }
        }
        if let Some(a) = after {
            if sle_type(a) == Some(LedgerEntryType::AccountRoot) {
                self.after_minted += u64::from(a.get_u32(&sf::MINTED_NFTOKENS).unwrap_or(0));
                self.after_burned += u64::from(a.get_u32(&sf::BURNED_NFTOKENS).unwrap_or(0));
            }
        }
    }

    fn finalize(&mut self, tx: &STObject, result: TER, _: u64, _: &dyn ReadView) -> bool {
        match tx_type(tx) {
            Some(TransactionType::NFTokenMint) => {
                if result.is_tes_success() && self.before_minted >= self.after_minted {
                    error!(
                        "Invariant failed: NFTokenMint succeeded without increasing MintedNFTokens"
                    );
                    return false;
                }
                if !result.is_tes_success() && self.before_minted != self.after_minted {
                    error!("Invariant failed: failed NFTokenMint changed MintedNFTokens");
                    return false;
                }
                if self.before_burned != self.after_burned {
                    error!("Invariant failed: NFTokenMint changed BurnedNFTokens");
                    return false;
                }
            }
            Some(TransactionType::NFTokenBurn) => {
                if result.is_tes_success() && self.before_burned >= self.after_burned {
                    error!(
                        "Invariant failed: NFTokenBurn succeeded without increasing BurnedNFTokens"
                    );
                    return false;
                }
                if !result.is_tes_success() && self.before_burned != self.after_burned {
                    error!("Invariant failed: failed NFTokenBurn changed BurnedNFTokens");
                    return false;
                }
                if self.before_minted != self.after_minted {
                    error!("Invariant failed: NFTokenBurn changed MintedNFTokens");
                    return false;
                }
            }
            _ => {
                if self.before_minted != self.after_minted
                    || self.before_burned != self.after_burned
                {
                    error!("Invariant failed: NFToken counts changed by non-mint/burn tx");
                    return false;
                }
            }
        }
        true
    }
}

// ----------------------------------------------------------------------------
// 14. ValidClawback
// ----------------------------------------------------------------------------

/// Verifies `Clawback` (`ttCLAWBACK`) balance invariants (`InvariantCheck.cpp::ValidClawback`).
#[derive(Default)]
pub struct ValidClawback {
    trustlines_changed: u32,
    mptokens_changed: u32,
    iou_before: Option<(Hash256, STObject)>,
    iou_after: Option<STObject>,
    mpt_before: Option<STObject>,
    mpt_after: Option<STObject>,
}

impl InvariantCheck for ValidClawback {
    fn visit_entry(&mut self, _: bool, _: Option<&STObject>, _: Option<&STObject>) {}

    fn visit_entry_keyed(
        &mut self,
        key: Hash256,
        is_delete: bool,
        before: Option<&STObject>,
        after: Option<&STObject>,
    ) {
        if let Some(b) = before {
            match sle_type(b) {
                Some(LedgerEntryType::RippleState) => {
                    self.trustlines_changed += 1;
                    self.iou_before = Some((key, b.clone()));
                }
                Some(LedgerEntryType::MPToken) => {
                    self.mptokens_changed += 1;
                    self.mpt_before = Some(b.clone());
                }
                _ => {}
            }
        }
        if let Some(a) = live_after(is_delete, after) {
            match sle_type(a) {
                Some(LedgerEntryType::RippleState) => self.iou_after = Some(a.clone()),
                Some(LedgerEntryType::MPToken) => self.mpt_after = Some(a.clone()),
                _ => {}
            }
        }
    }

    fn finalize(&mut self, tx: &STObject, result: TER, _: u64, view: &dyn ReadView) -> bool {
        if tx_type(tx) != Some(TransactionType::Clawback) {
            return true;
        }
        if !result.is_tes_success() {
            if self.trustlines_changed != 0 || self.mptokens_changed != 0 {
                error!("Invariant failed: Clawback changed trustline/MPToken on failure");
                return false;
            }
            return true;
        }

        if self.trustlines_changed > 1 || self.mptokens_changed > 1 {
            error!("Invariant failed: Clawback touched multiple trustlines or MPTokens");
            return false;
        }
        let mpt_v2 = view.rules().enabled(&feature_ids::MP_TOKENS_V2);
        if self.trustlines_changed != 0 && self.mptokens_changed != 0 && mpt_v2 {
            error!("Invariant failed: Clawback touched both trustline and MPToken");
            return false;
        }

        if self.trustlines_changed == 1 || (mpt_v2 && self.mptokens_changed == 1) {
            let Some(amt) = tx.get_amount(&sf::AMOUNT) else {
                return false;
            };
            match amt.issue() {
                Issue::Iou {
                    currency,
                    issuer: holder,
                } => {
                    let Some(issuer) = tx.get_account(&sf::ACCOUNT) else {
                        return false;
                    };
                    let expected_key = Keylet::ripple_state(&holder, &issuer, &currency).key;
                    let Some((b_key, ref b_sle)) = self.iou_before else {
                        return !mpt_v2;
                    };
                    if b_key != expected_key {
                        return !mpt_v2;
                    }
                    let bal_in_holder = |sle_opt: Option<&STObject>| -> Option<STAmount> {
                        let Some(sle) = sle_opt else {
                            return STAmount::zero_iou(currency, issuer).ok();
                        };
                        let mut b = sle.get_amount(&sf::BALANCE)?;
                        if holder > issuer {
                            b = b.neg();
                        }
                        match b {
                            STAmount::Iou {
                                value, currency, ..
                            } => Some(STAmount::Iou {
                                value,
                                currency,
                                issuer,
                            }),
                            _ => None,
                        }
                    };
                    let (Some(before_bal), Some(after_bal)) = (
                        bal_in_holder(Some(b_sle)),
                        bal_in_holder(self.iou_after.as_ref()),
                    ) else {
                        return !mpt_v2;
                    };
                    if after_bal.is_negative() {
                        error!("Invariant failed: Clawback left negative holder balance");
                        return false;
                    }
                    let claw_amt = match amt {
                        STAmount::Iou {
                            value, currency, ..
                        } => STAmount::Iou {
                            value,
                            currency,
                            issuer,
                        },
                        _ => return !mpt_v2,
                    };
                    if claw_amt.is_zero() || claw_amt.is_negative() {
                        return !mpt_v2;
                    }
                    let min_claw = if before_bal < claw_amt {
                        before_bal
                    } else {
                        claw_amt
                    };
                    let Ok(expected_after) = before_bal.sub(&min_claw) else {
                        return !mpt_v2;
                    };
                    if after_bal > before_bal || after_bal != expected_after {
                        error!("Invariant failed: IOU Clawback balance delta mismatch");
                        return !mpt_v2;
                    }
                }
                Issue::Mpt { mpt_id } => {
                    let Some(holder) = tx.get_account(&sf::HOLDER) else {
                        return !mpt_v2;
                    };
                    let (Some(b), Some(a)) = (&self.mpt_before, &self.mpt_after) else {
                        return !mpt_v2;
                    };
                    if b.get_account(&sf::ACCOUNT) != Some(holder)
                        || a.get_account(&sf::ACCOUNT) != Some(holder)
                        || b.get_h192(&sf::MPTOKEN_ISSUANCE_ID).map(|h| h.0) != Some(mpt_id)
                        || a.get_h192(&sf::MPTOKEN_ISSUANCE_ID).map(|h| h.0) != Some(mpt_id)
                    {
                        return !mpt_v2;
                    }
                    let before_val = b.get_u64(&sf::MPT_AMOUNT).unwrap_or(0);
                    let after_val = a.get_u64(&sf::MPT_AMOUNT).unwrap_or(0);
                    let claw_val = amt.mantissa();
                    if amt.is_negative() || claw_val == 0 {
                        return !mpt_v2;
                    }
                    if after_val > before_val
                        || (before_val - after_val) != before_val.min(claw_val)
                    {
                        error!("Invariant failed: MPT Clawback balance delta mismatch");
                        return !mpt_v2;
                    }
                }
                Issue::Xrp => return !mpt_v2,
            }
        }
        true
    }
}

// ----------------------------------------------------------------------------
// 15. ValidMPTIssuance
// ----------------------------------------------------------------------------

/// Verifies `MPTokenIssuance` & `MPToken` creation/deletion privileges and immutable flags
/// (`MPTInvariant.cpp::ValidMPTIssuance`).
#[derive(Default)]
pub struct ValidMPTIssuance {
    issuances_created: u32,
    issuances_deleted: u32,
    mptokens_created: u32,
    mptokens_deleted: u32,
    mpt_created_by_issuer: bool,
    issuance_flags_cleared: u32,
    deleted_mptokens: Vec<STObject>,
}

impl InvariantCheck for ValidMPTIssuance {
    fn visit_entry(
        &mut self,
        is_delete: bool,
        before: Option<&STObject>,
        after: Option<&STObject>,
    ) {
        if let Some(a) = after {
            match sle_type(a) {
                Some(LedgerEntryType::MPTokenIssuance) => {
                    if is_delete {
                        self.issuances_deleted += 1;
                    } else if before.is_none() {
                        self.issuances_created += 1;
                    } else if let Some(b) = before {
                        self.issuance_flags_cleared |= b.flags() & !a.flags() & !LSF_MPT_LOCKED;
                    }
                }
                Some(LedgerEntryType::MPToken) => {
                    if is_delete {
                        self.mptokens_deleted += 1;
                        self.deleted_mptokens.push(a.clone());
                    } else if before.is_none() {
                        self.mptokens_created += 1;
                        if let (Some(id), Some(acct)) = (
                            a.get_h192(&sf::MPTOKEN_ISSUANCE_ID),
                            a.get_account(&sf::ACCOUNT),
                        ) {
                            if id.0[4..24] == acct.0 {
                                self.mpt_created_by_issuer = true;
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn finalize(&mut self, tx: &STObject, result: TER, _: u64, view: &dyn ReadView) -> bool {
        let rules = view.rules();
        if rules.enabled(&feature_ids::FIX_CLEANUP3_5_0) {
            if self.issuance_flags_cleared != 0 {
                error!(
                    "Invariant failed: immutable MPTokenIssuance flag cleared: {}",
                    self.issuance_flags_cleared
                );
                return false;
            }
            for sle in &self.deleted_mptokens {
                if sle.get_u64(&sf::MPT_AMOUNT).unwrap_or(0) > 0 {
                    error!("Invariant failed: MPToken deleted with non-zero balance");
                    return false;
                }
            }
        }

        let mpt_v2 = rules.enabled(&feature_ids::MP_TOKENS_V2);
        if result.is_tes_success() || (mpt_v2 && result == TER::TecIncomplete) {
            let enforce_no_issuer_tok = rules.enabled(&feature_ids::SINGLE_ASSET_VAULT)
                || rules.enabled(&feature_ids::LENDING_PROTOCOL);
            if self.mpt_created_by_issuer && enforce_no_issuer_tok {
                error!("Invariant failed: MPToken created for issuer");
                return false;
            }

            let tt = tx_type(tx);
            if matches!(
                tt,
                Some(TransactionType::MPTokenIssuanceCreate) | Some(TransactionType::VaultCreate)
            ) {
                return self.issuances_created == 1 && self.issuances_deleted == 0;
            }
            if matches!(
                tt,
                Some(TransactionType::MPTokenIssuanceDestroy) | Some(TransactionType::VaultDelete)
            ) {
                return self.issuances_created == 0 && self.issuances_deleted == 1;
            }
            if matches!(
                tt,
                Some(TransactionType::LoanBrokerSet)
                    | Some(TransactionType::LoanBrokerDelete)
                    | Some(TransactionType::LoanBrokerCoverDeposit)
                    | Some(TransactionType::LoanBrokerCoverWithdraw)
                    | Some(TransactionType::LoanSet)
                    | Some(TransactionType::LoanPay)
                    | Some(TransactionType::VaultDeposit)
                    | Some(TransactionType::VaultWithdraw)
            ) {
                // `Privilege::MayAuthorizeMpt` (MPTInvariant.cpp:297-385), non-AMM branch.
                if self.issuances_created > 0 || self.issuances_deleted > 0 {
                    return false;
                }
                let (created, deleted) = (self.mptokens_created, self.mptokens_deleted);
                let exceeds_cap = if !rules.enabled(&feature_ids::LENDING_PROTOCOL) {
                    false
                } else if rules.enabled(&feature_ids::FIX_CLEANUP3_4_0)
                    && tt == Some(TransactionType::LoanSet)
                {
                    deleted != 0 || created > 2
                } else if (rules.enabled(&feature_ids::FIX_CLEANUP3_4_0)
                    && tt == Some(TransactionType::VaultWithdraw))
                    || (rules.enabled(&feature_ids::FIX_CLEANUP3_5_0)
                        && tt == Some(TransactionType::LoanBrokerDelete))
                {
                    created > 1 || deleted > 1
                } else {
                    created + deleted > 1
                };
                if exceeds_cap {
                    return false;
                }
                if tx.contains(&sf::HOLDER)
                    && (self.mptokens_created > 0 || self.mptokens_deleted > 0)
                {
                    return false;
                }
                return true;
            }
            if matches!(
                tt,
                Some(TransactionType::MPTokenAuthorize)
                    | Some(TransactionType::AMMWithdraw)
                    | Some(TransactionType::AMMClawback)
            ) {
                if self.issuances_created > 0 || self.issuances_deleted > 0 {
                    return false;
                }
                if mpt_v2
                    && matches!(
                        tt,
                        Some(TransactionType::AMMWithdraw) | Some(TransactionType::AMMClawback)
                    )
                {
                    if tx.contains(&sf::HOLDER)
                        && tt == Some(TransactionType::AMMWithdraw)
                        && self.mptokens_created > 0
                    {
                        return false;
                    }
                    return self.mptokens_created <= 2 && self.mptokens_deleted <= 2;
                }
                let by_issuer = tx.contains(&sf::HOLDER);
                if by_issuer && (self.mptokens_created > 0 || self.mptokens_deleted > 0) {
                    return false;
                }
                if !by_issuer
                    && tt == Some(TransactionType::MPTokenAuthorize)
                    && (self.mptokens_created + self.mptokens_deleted != 1)
                {
                    return false;
                }
                return true;
            }
            if matches!(
                tt,
                Some(TransactionType::Payment)
                    | Some(TransactionType::OfferCreate)
                    | Some(TransactionType::CheckCash)
                    | Some(TransactionType::AMMCreate)
            ) {
                if self.issuances_created > 0
                    || self.issuances_deleted > 0
                    || self.mptokens_deleted > 0
                    || tx.contains(&sf::HOLDER)
                {
                    return false;
                }
                if tt == Some(TransactionType::AMMCreate) && self.mptokens_created > 2 {
                    return false;
                }
                if tt == Some(TransactionType::CheckCash) && self.mptokens_created > 1 {
                    return false;
                }
                return true;
            }
            if matches!(
                tt,
                Some(TransactionType::AMMDelete | TransactionType::VaultClawback)
            ) {
                // `Privilege::MayDeleteMpt`.
                let max_deleted = if tt == Some(TransactionType::AMMDelete) {
                    2
                } else {
                    1
                };
                return self.mptokens_deleted <= max_deleted
                    && self.mptokens_created == 0
                    && self.issuances_created == 0
                    && self.issuances_deleted == 0;
            }
            if tt == Some(TransactionType::EscrowFinish) {
                return true;
            }
        }

        if self.issuances_created != 0
            || self.issuances_deleted != 0
            || self.mptokens_created != 0
            || self.mptokens_deleted != 0
        {
            error!(
                "Invariant failed: illegal MPT change ic={} id={} tc={} td={}",
                self.issuances_created,
                self.issuances_deleted,
                self.mptokens_created,
                self.mptokens_deleted
            );
            return false;
        }
        true
    }
}

// ----------------------------------------------------------------------------
// 16. ValidMPTBalanceChanges
// ----------------------------------------------------------------------------

#[derive(Default)]
struct MptBalData {
    outstanding_before: u64,
    outstanding_after: u64,
    mpt_delta: i128,
}

/// Verifies `MPTokenIssuance.OutstandingAmount` conservation against all `MPToken` balance/locked
/// deltas (`MPTInvariant.cpp::ValidMPTBalanceChanges`).
#[derive(Default)]
pub struct ValidMPTBalanceChanges {
    data: BTreeMap<[u8; 24], MptBalData>,
    overflow: bool,
}

impl ValidMPTBalanceChanges {
    fn make_mpt_id(sle: &STObject) -> Option<[u8; 24]> {
        match sle_type(sle) {
            Some(LedgerEntryType::MPTokenIssuance) => {
                let seq = sle.get_u32(&sf::SEQUENCE)?;
                let iss = sle.get_account(&sf::ISSUER)?;
                Some(Keylet::make_mpt_id(seq, &iss))
            }
            Some(LedgerEntryType::MPToken) => sle.get_h192(&sf::MPTOKEN_ISSUANCE_ID).map(|h| h.0),
            _ => None,
        }
    }

    fn record(&mut self, sle: &STObject, is_before: bool) {
        let Some(id) = Self::make_mpt_id(sle) else {
            return;
        };
        match sle_type(sle) {
            Some(LedgerEntryType::MPTokenIssuance) => {
                let outstanding = sle.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0);
                if outstanding > K_MAX_MP_TOKEN_AMOUNT {
                    self.overflow = true;
                    return;
                }
                if !is_before {
                    let max_amt = sle
                        .get_u64(&sf::MAXIMUM_AMOUNT)
                        .unwrap_or(K_MAX_MP_TOKEN_AMOUNT);
                    if outstanding > max_amt {
                        self.overflow = true;
                    }
                }
                let entry = self.data.entry(id).or_default();
                if is_before {
                    entry.outstanding_before = outstanding;
                } else {
                    entry.outstanding_after = outstanding;
                }
            }
            Some(LedgerEntryType::MPToken) => {
                let mpt_amt = sle.get_u64(&sf::MPT_AMOUNT).unwrap_or(0);
                let locked_amt = sle.get_u64(&sf::LOCKED_AMOUNT).unwrap_or(0);
                if mpt_amt > K_MAX_MP_TOKEN_AMOUNT
                    || locked_amt > K_MAX_MP_TOKEN_AMOUNT
                    || locked_amt > K_MAX_MP_TOKEN_AMOUNT - mpt_amt
                {
                    self.overflow = true;
                    return;
                }
                let total = i128::from(mpt_amt + locked_amt);
                let entry = self.data.entry(id).or_default();
                if is_before {
                    entry.mpt_delta -= total;
                } else {
                    entry.mpt_delta += total;
                }
            }
            _ => {}
        }
    }
}

impl InvariantCheck for ValidMPTBalanceChanges {
    fn visit_entry(
        &mut self,
        is_delete: bool,
        before: Option<&STObject>,
        after: Option<&STObject>,
    ) {
        if self.overflow {
            return;
        }
        if let Some(b) = before {
            self.record(b, true);
        }
        if !self.overflow {
            if let Some(a) = live_after(is_delete, after) {
                self.record(a, false);
            }
        }
    }

    fn finalize(&mut self, tx: &STObject, result: TER, _: u64, view: &dyn ReadView) -> bool {
        let fix340 = view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0);
        if !(result.is_tes_success() || fix340) {
            return true;
        }
        if matches!(
            tx_type(tx),
            Some(TransactionType::ConfidentialMPTConvert)
                | Some(TransactionType::ConfidentialMPTConvertBack)
                | Some(TransactionType::ConfidentialMPTClawback)
                | Some(TransactionType::ConfidentialMPTSend)
                | Some(TransactionType::ConfidentialMPTMergeInbox)
                | Some(TransactionType::ConfidentialMPTMirrorUpdate)
                | Some(TransactionType::ConfidentialMPTHolderKeyUpdate)
        ) {
            return true;
        }
        let enforce = view.rules().enabled(&feature_ids::MP_TOKENS_V2) || fix340;
        if self.overflow {
            error!("Invariant failed: MPT OutstandingAmount overflow");
            return !enforce;
        }
        for data in self.data.values() {
            let expected = i128::from(data.outstanding_before) + data.mpt_delta;
            if expected < 0
                || expected > i128::from(K_MAX_MP_TOKEN_AMOUNT)
                || i128::from(data.outstanding_after) != expected
            {
                error!("Invariant failed: invalid MPT OutstandingAmount balance");
                return !enforce;
            }
            if !result.is_tes_success() && data.mpt_delta != 0 {
                error!("Invariant failed: MPT balance changed on failure");
                return !enforce;
            }
        }
        true
    }
}

// ----------------------------------------------------------------------------
// 17. ValidMPTTransfer
// ----------------------------------------------------------------------------

#[derive(Default)]
struct MptAmtChange {
    before: Option<u64>,
    after: Option<u64>,
}

/// Verifies `MPToken` transfers obey `lsfMPTCanTransfer`, `lsfMPTCanTrade` (DEX), freeze, and
/// authorization (`MPTInvariant.cpp::ValidMPTTransfer`).
#[derive(Default)]
pub struct ValidMPTTransfer {
    amounts: BTreeMap<[u8; 24], BTreeMap<AccountId, MptAmtChange>>,
    deleted_auth: BTreeMap<Hash256, bool>,
    pseudo_before: BTreeMap<AccountId, bool>,
}

impl InvariantCheck for ValidMPTTransfer {
    fn visit_entry(&mut self, _: bool, _: Option<&STObject>, _: Option<&STObject>) {}

    fn visit_entry_keyed(
        &mut self,
        key: Hash256,
        is_delete: bool,
        before: Option<&STObject>,
        after: Option<&STObject>,
    ) {
        if let Some(b) = before {
            if sle_type(b) == Some(LedgerEntryType::MPToken) {
                if let (Some(id), Some(acct)) = (
                    b.get_h192(&sf::MPTOKEN_ISSUANCE_ID).map(|h| h.0),
                    b.get_account(&sf::ACCOUNT),
                ) {
                    let entry = self.amounts.entry(id).or_default().entry(acct).or_default();
                    entry.before = Some(b.get_u64(&sf::MPT_AMOUNT).unwrap_or(0));
                    if is_delete {
                        entry.after = Some(0);
                        self.deleted_auth.insert(key, b.is_flag(LSF_MPT_AUTHORIZED));
                    }
                }
            } else if sle_type(b) == Some(LedgerEntryType::AccountRoot) {
                if let Some(acct) = b.get_account(&sf::ACCOUNT) {
                    self.pseudo_before.insert(acct, is_pseudo_account(b));
                }
            }
        }
        if let Some(a) = live_after(is_delete, after) {
            if sle_type(a) == Some(LedgerEntryType::MPToken) {
                if let (Some(id), Some(acct)) = (
                    a.get_h192(&sf::MPTOKEN_ISSUANCE_ID).map(|h| h.0),
                    a.get_account(&sf::ACCOUNT),
                ) {
                    self.amounts
                        .entry(id)
                        .or_default()
                        .entry(acct)
                        .or_default()
                        .after = Some(a.get_u64(&sf::MPT_AMOUNT).unwrap_or(0));
                }
            }
        }
    }

    fn finalize(&mut self, tx: &STObject, result: TER, _: u64, view: &dyn ReadView) -> bool {
        let tt = tx_type(tx);
        if matches!(
            tt,
            Some(TransactionType::AMMClawback) | Some(TransactionType::VaultClawback)
        ) {
            return true;
        }

        let fix340 = view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0);
        let enforce = view.rules().enabled(&feature_ids::MP_TOKENS_V2) || fix340;

        if fix340 && !result.is_tes_success() && !self.deleted_auth.is_empty() {
            error!("Invariant failed: MPToken deleted on failure");
            return !enforce;
        }

        let is_dex = match tt {
            Some(TransactionType::Payment) => {
                if let Some(amt) = tx.get_amount(&sf::AMOUNT) {
                    let sm = tx.get_amount(&sf::SEND_MAX).unwrap_or(amt);
                    sm.issue() != amt.issue()
                } else {
                    false
                }
            }
            Some(TransactionType::AMMCreate)
            | Some(TransactionType::AMMDeposit)
            | Some(TransactionType::OfferCreate) => true,
            _ => false,
        };

        for (mpt_id, holders) in &self.amounts {
            let issuance_k = Keylet::mptoken_issuance(mpt_id);
            let Ok(Some(sle_iss)) = view.read(&issuance_k) else {
                for ch in holders.values() {
                    if let Some(after) = ch.after {
                        if ch.before.unwrap_or(0) != after {
                            error!("Invariant failed: orphaned MPToken balance changed");
                            return !enforce;
                        }
                    }
                }
                continue;
            };

            // `waivesCanTransfer`: these settle an existing MPT position out of a protocol
            // account, including the LoanManage default's own vault asset.
            let rules = view.rules();
            let loan_default =
                crate::tx::lending_assets::loan_default_freeze_exempt_accounts(view, tx)
                    .filter(|ex| ex.asset == Issue::Mpt { mpt_id: *mpt_id });
            let waives_can_transfer = tt == Some(TransactionType::AMMWithdraw)
                || (rules.enabled(&feature_ids::FIX_CLEANUP3_2_0)
                    && matches!(
                        tt,
                        Some(TransactionType::VaultWithdraw)
                            | Some(TransactionType::LoanBrokerCoverWithdraw)
                            | Some(TransactionType::LoanPay)
                    ))
                || (rules.enabled(&feature_ids::FIX_CLEANUP3_5_0)
                    && (loan_default.is_some() || tt == Some(TransactionType::LoanBrokerDelete)));
            let can_transfer = sle_iss.is_flag(LSF_MPT_CAN_TRANSFER) || waives_can_transfer;
            let can_trade = sle_iss.is_flag(LSF_MPT_CAN_TRADE);
            let req_auth = sle_iss.is_flag(LSF_MPT_REQUIRE_AUTH);

            let mut sender_accts = Vec::new();
            let mut receiver_accts = Vec::new();
            let mut invalid_transfer = false;

            for (acct, ch) in holders {
                if let Some(after) = ch.after {
                    let before = ch.before.unwrap_or(0);
                    if before != after {
                        if ch.before.is_none() || after > before {
                            receiver_accts.push(*acct);
                        } else {
                            sender_accts.push(*acct);
                        }
                        if !invalid_transfer {
                            let exempt_from_freeze = loan_default
                                .as_ref()
                                .is_some_and(|ex| *acct == ex.broker || *acct == ex.vault);
                            let frozen = !exempt_from_freeze
                                && is_mpt_frozen(view, acct, mpt_id).unwrap_or(true);
                            let is_pseudo =
                                self.pseudo_before.get(acct).copied().unwrap_or_else(|| {
                                    view.read(&Keylet::account(acct))
                                        .ok()
                                        .flatten()
                                        .is_some_and(|s| is_pseudo_account(&s))
                                });
                            let auth_ok = if is_pseudo {
                                true
                            } else {
                                let tok_k = Keylet::mptoken(&issuance_k.key, acct).key;
                                if let Some(&was_auth) = self.deleted_auth.get(&tok_k) {
                                    !req_auth || was_auth
                                } else {
                                    // `requireAuth(view, MPTIssue{mptid}, holder)`, including
                                    // the permissioned-domain credential path.
                                    crate::tx::lending_assets::require_auth(
                                        view,
                                        &Issue::Mpt { mpt_id: *mpt_id },
                                        acct,
                                        crate::tx::lending_assets::AuthType::StrongAuth,
                                    )
                                    .is_ok_and(|t| t.is_tes_success())
                                }
                            };
                            if frozen || !auth_ok {
                                invalid_transfer = true;
                            }
                        }
                    }
                }
            }

            if !invalid_transfer
                && !waives_can_transfer
                && !sender_accts.is_empty()
                && !receiver_accts.is_empty()
                && (sender_accts.len() == 1 || receiver_accts.len() == 1)
                && rules.enabled(&feature_ids::FIX_CLEANUP3_2_0)
                && sle_iss.contains(&sf::REFERENCE_HOLDING)
            {
                let mpt_issue = Issue::Mpt { mpt_id: *mpt_id };
                'check_underlying_transfer: for sender in &sender_accts {
                    for receiver in &receiver_accts {
                        if !crate::tx::lending_assets::can_transfer(
                            view, &mpt_issue, sender, receiver,
                        )
                        .is_ok_and(|t| t.is_tes_success())
                        {
                            invalid_transfer = true;
                            break 'check_underlying_transfer;
                        }
                    }
                }
            }

            if (invalid_transfer || !can_transfer || (is_dex && !can_trade))
                && !sender_accts.is_empty()
                && !receiver_accts.is_empty()
            {
                error!("Invariant failed: invalid MPToken transfer between holders");
                return !enforce;
            }
            if fix340
                && !result.is_tes_success()
                && (!sender_accts.is_empty() || !receiver_accts.is_empty())
            {
                error!("Invariant failed: MPToken balance changed on failure");
                return !enforce;
            }
        }
        true
    }
}

// ----------------------------------------------------------------------------
// 18. ValidPermissionedDomain
// ----------------------------------------------------------------------------

#[derive(Clone, Copy)]
struct DomainStatus {
    cred_len: usize,
    is_sorted: bool,
    is_unique: bool,
    is_delete: bool,
}

/// Verifies `PermissionedDomain` `AcceptedCredentials` are `1..=10`, unique, sorted, and only
/// mutated by `PermissionedDomainSet`/`Delete` (`PermissionedDomainInvariant.cpp`).
#[derive(Default)]
pub struct ValidPermissionedDomain {
    statuses: Vec<DomainStatus>,
}

impl ValidPermissionedDomain {
    fn inspect(sle: &STObject, is_delete: bool) -> DomainStatus {
        let Some(arr) = sle.get_array(&sf::ACCEPTED_CREDENTIALS) else {
            return DomainStatus {
                cred_len: 0,
                is_sorted: false,
                is_unique: false,
                is_delete,
            };
        };
        let mut set = BTreeSet::new();
        let mut list = Vec::with_capacity(arr.len());
        let mut is_unique = true;
        for (_w, obj) in arr.iter() {
            let Some(iss) = obj.get_account(&sf::ISSUER) else {
                is_unique = false;
                break;
            };
            let Some(ctype) = obj.get_vl(&sf::CREDENTIAL_TYPE) else {
                is_unique = false;
                break;
            };
            let pair = (iss, ctype.to_vec());
            if !set.insert(pair.clone()) {
                is_unique = false;
            }
            list.push(pair);
        }
        let is_sorted = is_unique && list.windows(2).all(|w| w[0] < w[1]);
        DomainStatus {
            cred_len: arr.len(),
            is_sorted,
            is_unique,
            is_delete,
        }
    }

    fn check_status(st: &DomainStatus) -> bool {
        if st.cred_len == 0 || st.cred_len > 10 || !st.is_unique || !st.is_sorted {
            error!(
                "Invariant failed: PermissionedDomain len={} unique={} sorted={}",
                st.cred_len, st.is_unique, st.is_sorted
            );
            return false;
        }
        true
    }
}

impl InvariantCheck for ValidPermissionedDomain {
    fn visit_entry(
        &mut self,
        is_delete: bool,
        before: Option<&STObject>,
        after: Option<&STObject>,
    ) {
        if before.is_some_and(|b| sle_type(b) != Some(LedgerEntryType::PermissionedDomain))
            || after.is_some_and(|a| sle_type(a) != Some(LedgerEntryType::PermissionedDomain))
        {
            return;
        }
        if let Some(a) = after {
            self.statuses.push(Self::inspect(a, is_delete));
        }
    }

    fn finalize(&mut self, tx: &STObject, result: TER, _: u64, view: &dyn ReadView) -> bool {
        if view.rules().enabled(&feature_ids::FIX_CLEANUP3_1_3) {
            if !result.is_tes_success() {
                return self.statuses.is_empty();
            }
            if self.statuses.len() > 1 {
                error!("Invariant failed: tx touched >1 PermissionedDomain");
                return false;
            }
            match tx_type(tx) {
                Some(TransactionType::PermissionedDomainSet) => {
                    let Some(st) = self.statuses.first() else {
                        return false;
                    };
                    !st.is_delete && Self::check_status(st)
                }
                Some(TransactionType::PermissionedDomainDelete) => {
                    self.statuses.first().is_some_and(|st| st.is_delete)
                }
                _ => self.statuses.is_empty(),
            }
        } else {
            if tx_type(tx) != Some(TransactionType::PermissionedDomainSet)
                || !result.is_tes_success()
                || self.statuses.is_empty()
            {
                return true;
            }
            Self::check_status(&self.statuses[0])
        }
    }
}

// ----------------------------------------------------------------------------
// 19. ValidBookDirectory
// ----------------------------------------------------------------------------

/// Verifies new root book directories match their quality `ExchangeRate` and child/re-rooted
/// directory nodes point to an existing root (`DirectoryInvariant.cpp::ValidBookDirectory`).
#[derive(Default)]
pub struct ValidBookDirectory {
    bad_book_dir: bool,
    root_indexes: BTreeSet<Hash256>,
}

impl ValidBookDirectory {
    fn is_root_book_directory(sle: &STObject) -> bool {
        sle.contains(&sf::EXCHANGE_RATE)
            || sle.contains(&sf::TAKER_PAYS_CURRENCY)
            || sle.contains(&sf::TAKER_PAYS_ISSUER)
            || sle.contains(&sf::TAKER_PAYS_MPT)
            || sle.contains(&sf::TAKER_GETS_CURRENCY)
            || sle.contains(&sf::TAKER_GETS_ISSUER)
            || sle.contains(&sf::TAKER_GETS_MPT)
            || sle.contains(&sf::DOMAIN_ID)
    }
}

impl InvariantCheck for ValidBookDirectory {
    fn visit_entry(&mut self, _: bool, _: Option<&STObject>, _: Option<&STObject>) {}

    fn visit_entry_keyed(
        &mut self,
        key: Hash256,
        is_delete: bool,
        before: Option<&STObject>,
        after: Option<&STObject>,
    ) {
        if self.bad_book_dir {
            return;
        }
        let Some(a) = live_after(is_delete, after) else {
            return;
        };
        if sle_type(a) != Some(LedgerEntryType::DirectoryNode) {
            return;
        }
        let Some(root_index) = a.get_h256(&sf::ROOT_INDEX) else {
            return;
        };
        if before.and_then(|b| b.get_h256(&sf::ROOT_INDEX)) == Some(root_index) {
            return;
        }
        if key == root_index {
            if Self::is_root_book_directory(a)
                && a.get_u64(&sf::EXCHANGE_RATE) != Some(Keylet::get_quality(&key))
            {
                self.bad_book_dir = true;
            }
            return;
        }
        self.root_indexes.insert(root_index);
    }

    fn finalize(&mut self, _: &STObject, _: TER, _: u64, view: &dyn ReadView) -> bool {
        if !view.rules().enabled(&feature_ids::FIX_CLEANUP3_2_0) {
            return true;
        }
        if self.bad_book_dir {
            error!("Invariant failed: book directory ExchangeRate mismatch");
            return false;
        }
        for &root_idx in &self.root_indexes {
            if !view
                .read(&Keylet::new(root_idx, LedgerEntryType::DirectoryNode))
                .ok()
                .flatten()
                .is_some()
            {
                error!("Invariant failed: directory root missing");
                return false;
            }
        }
        true
    }
}

// ----------------------------------------------------------------------------
// 20. ValidAMM
// ----------------------------------------------------------------------------

/// Verifies AMM pool conservation, LP token precision bounds, and authorized AMM mutations
/// (`AMMInvariant.cpp::ValidAMM`).
#[derive(Default)]
pub struct ValidAMM {
    amm_account: Option<AccountId>,
    amm_sle_after: Option<STObject>,
    lpt_before: Option<STAmount>,
    lpt_after: Option<STAmount>,
    amm_deleted: bool,
    lpt_before_delete: Option<STAmount>,
    deleted_amm_sle: Option<STObject>,
    deleted_pool_nonzero: bool,
    amm_pool_changed: bool,
}

impl ValidAMM {
    fn deleted_amm_is_empty(&self, view: &dyn ReadView) -> bool {
        if self.deleted_pool_nonzero {
            return false;
        }
        if let Some(amm_sle) = self.deleted_amm_sle.as_ref() {
            if let (Some(amm_acct), Some(asset1), Some(asset2)) = (
                amm_sle.get_account(&sf::ACCOUNT),
                amm_sle.get_issue(&sf::ASSET),
                amm_sle.get_issue(&sf::ASSET2),
            ) {
                let Ok(h1) = amm_pool_holds(view, &amm_acct, &asset1) else {
                    return false;
                };
                let Ok(h2) = amm_pool_holds(view, &amm_acct, &asset2) else {
                    return false;
                };
                if !h1.is_zero() || !h2.is_zero() {
                    return false;
                }
            }
        }
        true
    }
    fn check_pool_invariant(&self, tx: &STObject, view: &dyn ReadView, zero_allowed: bool) -> bool {
        let (Some(amm_acct), Some(lpt_after)) = (self.amm_account, self.lpt_after) else {
            return false;
        };
        let (asset1, asset2) = match (tx.get_issue(&sf::ASSET), tx.get_issue(&sf::ASSET2)) {
            (Some(a1), Some(a2)) => (a1, a2),
            _ => match self
                .amm_sle_after
                .as_ref()
                .and_then(|s| Some((s.get_issue(&sf::ASSET)?, s.get_issue(&sf::ASSET2)?)))
            {
                Some(pair) => pair,
                None => return false,
            },
        };
        let (Ok(a1), Ok(a2)) = (
            amm_pool_holds(view, &amm_acct, &asset1),
            amm_pool_holds(view, &amm_acct, &asset2),
        ) else {
            return false;
        };
        let pos = !a1.is_zero()
            && !a1.is_negative()
            && !a2.is_zero()
            && !a2.is_negative()
            && !lpt_after.is_zero()
            && !lpt_after.is_negative();
        let valid_bals = if zero_allowed {
            pos || (a1.is_zero() && a2.is_zero() && lpt_after.is_zero())
        } else {
            pos
        };
        if !valid_bals {
            return false;
        }
        if lpt_after.is_zero() {
            return true;
        }
        let n1 = Number::from_amount(&a1);
        let n2 = Number::from_amount(&a2);
        let Ok(prod) = n1.mul_round(n2, RoundingMode::ToNearest) else {
            return false;
        };
        let Ok(pool_mean) = prod.sqrt() else {
            return false;
        };
        if pool_mean <= Number::ZERO {
            return false;
        }
        let lpt_num = Number::from_amount(&lpt_after);
        // sqrt(a1 * a2) >= LPTokenBalance within 1e-11 relative tolerance.
        let Ok(diff) = lpt_num.sub_round(pool_mean, RoundingMode::ToNearest) else {
            return false;
        };
        let Ok(rel_diff) = diff.div_round(pool_mean, RoundingMode::ToNearest) else {
            return false;
        };
        let Ok(tol) = Number::new(1, -11) else {
            return false;
        };
        rel_diff <= tol
    }
}

impl InvariantCheck for ValidAMM {
    fn visit_entry(
        &mut self,
        is_delete: bool,
        before: Option<&STObject>,
        after: Option<&STObject>,
    ) {
        if is_delete {
            let final_sle = after.or(before);
            if let Some(b) = before {
                match sle_type(b) {
                    Some(LedgerEntryType::Amm) => {
                        self.amm_deleted = true;
                        self.lpt_before_delete = b.get_amount(&sf::LP_TOKEN_BALANCE);
                        self.deleted_amm_sle = Some(b.clone());
                    }
                    Some(LedgerEntryType::RippleState) if b.is_flag(LSF_AMM_NODE) => {
                        self.amm_pool_changed = true;
                        if let Some(s) = final_sle {
                            if !s.get_amount(&sf::BALANCE).is_none_or(|bal| bal.is_zero()) {
                                self.deleted_pool_nonzero = true;
                            }
                        }
                    }
                    Some(LedgerEntryType::AccountRoot) if b.contains(&sf::AMMID) => {
                        self.amm_pool_changed = true;
                        if let Some(s) = final_sle {
                            if !s.get_amount(&sf::BALANCE).is_none_or(|bal| bal.is_zero()) {
                                self.deleted_pool_nonzero = true;
                            }
                        }
                    }
                    Some(LedgerEntryType::MPToken) if b.is_flag(LSF_MPT_AMM) => {
                        self.amm_pool_changed = true;
                        if let Some(s) = final_sle {
                            if s.get_u64(&sf::MPT_AMOUNT).unwrap_or(0) != 0 {
                                self.deleted_pool_nonzero = true;
                            }
                        }
                    }
                    _ => {}
                }
            }
            return;
        }
        if let Some(a) = after {
            match sle_type(a) {
                Some(LedgerEntryType::Amm) => {
                    self.amm_account = a.get_account(&sf::ACCOUNT);
                    self.lpt_after = a.get_amount(&sf::LP_TOKEN_BALANCE);
                    self.amm_sle_after = Some(a.clone());
                }
                Some(LedgerEntryType::RippleState) if a.is_flag(LSF_AMM_NODE) => {
                    self.amm_pool_changed = true;
                }
                Some(LedgerEntryType::AccountRoot) if a.contains(&sf::AMMID) => {
                    self.amm_pool_changed = true;
                }
                Some(LedgerEntryType::MPToken) if a.is_flag(LSF_MPT_AMM) => {
                    self.amm_pool_changed = true;
                }
                _ => {}
            }
        }
        if let Some(b) = before {
            if sle_type(b) == Some(LedgerEntryType::Amm) {
                self.lpt_before = b.get_amount(&sf::LP_TOKEN_BALANCE);
            }
        }
    }

    fn finalize(&mut self, tx: &STObject, result: TER, _: u64, view: &dyn ReadView) -> bool {
        if !result.is_tes_success() && result != TER::TecIncomplete {
            return true;
        }
        let enforce = view.rules().enabled(&feature_ids::FIX_AM_MV1_3);
        let enforce_del = view.rules().enabled(&feature_ids::FIX_CLEANUP3_3_0);
        let tt = tx_type(tx);

        if enforce_del
            && self.amm_deleted
            && !matches!(
                tt,
                Some(TransactionType::AMMWithdraw)
                    | Some(TransactionType::AMMClawback)
                    | Some(TransactionType::AMMDelete)
            )
        {
            error!("Invariant failed: unexpected AMM deletion by {:?}", tt);
            return false;
        }

        match tt {
            Some(TransactionType::AMMCreate) => {
                let (Some(amm_acct), Some(lpt_after)) = (self.amm_account, self.lpt_after) else {
                    return !enforce;
                };
                let (Some(amt1), Some(amt2)) =
                    (tx.get_amount(&sf::AMOUNT), tx.get_amount(&sf::AMOUNT2))
                else {
                    return !enforce;
                };
                let (Ok(h1), Ok(h2)) = (
                    amm_pool_holds(view, &amm_acct, &amt1.issue()),
                    amm_pool_holds(view, &amm_acct, &amt2.issue()),
                ) else {
                    return !enforce;
                };
                if h1.is_zero()
                    || h1.is_negative()
                    || h2.is_zero()
                    || h2.is_negative()
                    || lpt_after.is_zero()
                    || lpt_after.is_negative()
                {
                    return !enforce;
                }
                let ok =
                    crate::tx::amm_math::amm_lp_tokens(&h1, &h2, lpt_after.issue(), view.rules())
                        .ok()
                        == Some(lpt_after);
                if !ok && enforce {
                    error!("Invariant failed: AMMCreate LP balance mismatch");
                    return false;
                }
            }
            Some(TransactionType::AMMDeposit) => {
                if (self.amm_account.is_none() || !self.check_pool_invariant(tx, view, false))
                    && enforce
                {
                    error!("Invariant failed: AMMDeposit pool invariant");
                    return false;
                }
            }
            Some(TransactionType::AMMWithdraw) | Some(TransactionType::AMMClawback) => {
                if self.amm_deleted {
                    if !self.deleted_amm_is_empty(view) && (enforce || enforce_del) {
                        error!("Invariant failed: AMM deleted with non-zero pool balance");
                        return false;
                    }
                    if enforce_del {
                        return true;
                    }
                }
                if self.amm_account.is_some()
                    && !self.check_pool_invariant(tx, view, true)
                    && enforce
                {
                    error!("Invariant failed: AMMWithdraw/Clawback pool invariant");
                    return false;
                }
            }
            Some(TransactionType::AMMVote) => {
                if (self.lpt_after != self.lpt_before || self.amm_pool_changed) && enforce {
                    error!("Invariant failed: AMMVote changed LP balance or pool");
                    return false;
                }
            }
            Some(TransactionType::AMMBid) => {
                if self.amm_pool_changed && enforce {
                    error!("Invariant failed: AMMBid changed pool");
                    return false;
                }
                if let (Some(b), Some(a)) = (self.lpt_before, self.lpt_after) {
                    if (a > b || a.is_zero() || a.is_negative()) && enforce {
                        error!("Invariant failed: AMMBid invalid LP change");
                        return false;
                    }
                }
            }
            Some(TransactionType::AMMDelete) => {
                if self.amm_account.is_some() && enforce {
                    error!("Invariant failed: AMMDelete modified/left AMM");
                    return false;
                }
                if enforce_del {
                    if result.is_tes_success() {
                        if !self.amm_deleted
                            || !self.lpt_before_delete.is_some_and(|b| b.is_zero())
                            || !self.deleted_amm_is_empty(view)
                        {
                            error!("Invariant failed: AMMDelete did not cleanly delete empty AMM");
                            return false;
                        }
                    } else if self.amm_deleted {
                        error!("Invariant failed: AMMDelete deleted AMM on tecINCOMPLETE");
                        return false;
                    }
                }
            }
            Some(TransactionType::CheckCash)
            | Some(TransactionType::OfferCreate)
            | Some(TransactionType::Payment)
                if self.amm_account.is_some() && enforce =>
            {
                error!("Invariant failed: DEX tx modified ltAMM directly");
                return false;
            }
            _ => {}
        }
        true
    }
}

// ----------------------------------------------------------------------------
// 21. ValidPseudoAccounts
// ----------------------------------------------------------------------------

/// Verifies pseudo-account invariants and owner directory ownership
/// (`InvariantCheck.cpp::ValidPseudoAccounts`).
#[derive(Default)]
pub struct ValidPseudoAccounts {
    errors: Vec<&'static str>,
    owner_dir_additions: BTreeMap<AccountId, Vec<Hash256>>,
}

impl ValidPseudoAccounts {
    fn is_owned_by_pseudo(
        view: &dyn ReadView,
        pseudo: &STObject,
        entry_key: Hash256,
        entry: &STObject,
    ) -> bool {
        let Some(pseudo_acct) = pseudo.get_account(&sf::ACCOUNT) else {
            return false;
        };
        if let Some(amm_id) = pseudo.get_h256(&sf::AMMID) {
            if sle_type(entry) == Some(LedgerEntryType::Amm) {
                return entry_key == amm_id;
            }
            let Ok(Some(amm)) = view.read(&Keylet::new(amm_id, LedgerEntryType::Amm)) else {
                return false;
            };
            let matches_asset = |asset: Issue| -> bool {
                match asset {
                    Issue::Xrp => false,
                    Issue::Iou { currency, issuer } => {
                        Keylet::ripple_state(&pseudo_acct, &issuer, &currency).key == entry_key
                    }
                    Issue::Mpt { mpt_id } => {
                        let ik = Keylet::mptoken_issuance(&mpt_id).key;
                        Keylet::mptoken(&ik, &pseudo_acct).key == entry_key
                    }
                }
            };
            if amm.get_issue(&sf::ASSET).is_some_and(matches_asset)
                || amm.get_issue(&sf::ASSET2).is_some_and(matches_asset)
            {
                return true;
            }
            if sle_type(entry) == Some(LedgerEntryType::RippleState) {
                if let (Some(low_iss), Some(high_iss), Some(lp_cur)) = (
                    entry
                        .get_amount(&sf::LOW_LIMIT)
                        .and_then(|a| match a.issue() {
                            Issue::Iou { issuer, .. } => Some(issuer),
                            _ => None,
                        }),
                    entry
                        .get_amount(&sf::HIGH_LIMIT)
                        .and_then(|a| match a.issue() {
                            Issue::Iou { issuer, .. } => Some(issuer),
                            _ => None,
                        }),
                    amm.get_amount(&sf::LP_TOKEN_BALANCE)
                        .and_then(|a| a.currency()),
                ) {
                    return (low_iss == pseudo_acct || high_iss == pseudo_acct)
                        && entry_key == Keylet::ripple_state(&low_iss, &high_iss, &lp_cur).key;
                }
            }
            return false;
        }
        // `isHolding(entry, asset, pseudo)`: the pseudo-account's trust line or MPToken.
        let is_holding = |asset: Issue| -> bool {
            match asset {
                Issue::Xrp => false,
                Issue::Iou { currency, issuer } => {
                    sle_type(entry) == Some(LedgerEntryType::RippleState)
                        && Keylet::ripple_state(&pseudo_acct, &issuer, &currency).key == entry_key
                }
                Issue::Mpt { mpt_id } => {
                    let ik = Keylet::mptoken_issuance(&mpt_id).key;
                    sle_type(entry) == Some(LedgerEntryType::MPToken)
                        && Keylet::mptoken(&ik, &pseudo_acct).key == entry_key
                }
            }
        };
        if let Some(vault_id) = pseudo.get_h256(&sf::VAULT_ID) {
            if sle_type(entry) == Some(LedgerEntryType::LoanBroker) {
                return entry.get_h256(&sf::VAULT_ID) == Some(vault_id);
            }
            let Ok(Some(vault)) = view.read(&Keylet::new(vault_id, LedgerEntryType::Vault)) else {
                return false;
            };
            let is_share = vault.get_h192(&sf::SHARE_MPT_ID).is_some_and(|share| {
                sle_type(entry) == Some(LedgerEntryType::MPTokenIssuance)
                    && Keylet::mptoken_issuance(&share.0).key == entry_key
            });
            return is_share || vault.get_issue(&sf::ASSET).is_some_and(is_holding);
        }
        if let Some(broker_id) = pseudo.get_h256(&sf::LOAN_BROKER_ID) {
            if sle_type(entry) == Some(LedgerEntryType::Loan) {
                return entry.get_h256(&sf::LOAN_BROKER_ID) == Some(broker_id);
            }
            let Ok(Some(broker)) = view.read(&Keylet::new(broker_id, LedgerEntryType::LoanBroker))
            else {
                return false;
            };
            let Some(vault_id) = broker.get_h256(&sf::VAULT_ID) else {
                return false;
            };
            let Ok(Some(vault)) = view.read(&Keylet::new(vault_id, LedgerEntryType::Vault)) else {
                return false;
            };
            return vault.get_issue(&sf::ASSET).is_some_and(is_holding);
        }
        false
    }
}

impl InvariantCheck for ValidPseudoAccounts {
    fn visit_entry(
        &mut self,
        is_delete: bool,
        before: Option<&STObject>,
        after: Option<&STObject>,
    ) {
        let Some(a) = live_after(is_delete, after) else {
            return;
        };
        if sle_type(a) == Some(LedgerEntryType::DirectoryNode) {
            if let Some(owner) = a.get_account(&sf::OWNER) {
                let after_idx = a.get_vector256(&sf::INDEXES).unwrap_or(&[]);
                let before_idx = before
                    .and_then(|b| b.get_vector256(&sf::INDEXES))
                    .unwrap_or(&[]);
                let added: Vec<Hash256> = after_idx
                    .iter()
                    .copied()
                    .filter(|k| !before_idx.contains(k))
                    .collect();
                if !added.is_empty() {
                    self.owner_dir_additions
                        .entry(owner)
                        .or_default()
                        .extend(added);
                }
            }
            return;
        }
        if sle_type(a) == Some(LedgerEntryType::AccountRoot) {
            let is_pseudo = is_pseudo_account(a) || a.get_u32(&sf::SEQUENCE) == Some(0);
            if is_pseudo {
                let count = [&sf::AMMID, &sf::VAULT_ID, &sf::LOAN_BROKER_ID]
                    .iter()
                    .filter(|f| a.contains(f))
                    .count();
                if count != 1 {
                    self.errors.push("pseudo-account field count != 1");
                }
                if before.is_some_and(|b| b.get_u32(&sf::SEQUENCE) != a.get_u32(&sf::SEQUENCE)) {
                    self.errors.push("pseudo-account sequence changed");
                }
                if !a.is_flag(LSF_DISABLE_MASTER | LSF_DEFAULT_RIPPLE | LSF_DEPOSIT_AUTH) {
                    self.errors.push("pseudo-account flags missing");
                }
                if a.contains(&sf::REGULAR_KEY) {
                    self.errors.push("pseudo-account has RegularKey");
                }
                if a.contains(&sf::SPONSORED_OWNER_COUNT)
                    || a.contains(&sf::SPONSORING_OWNER_COUNT)
                    || a.contains(&sf::SPONSOR)
                    || a.contains(&sf::SPONSORING_ACCOUNT_COUNT)
                {
                    self.errors.push("pseudo-account has sponsorship fields");
                }
            }
        }
    }

    fn finalize(&mut self, _: &STObject, _: TER, _: u64, view: &dyn ReadView) -> bool {
        let enforce = view.rules().enabled(&feature_ids::SINGLE_ASSET_VAULT);
        if !self.errors.is_empty() {
            for e in &self.errors {
                error!("Invariant failed: {e}");
            }
            if enforce {
                return false;
            }
        }
        if !view.rules().enabled(&feature_ids::FIX_CLEANUP3_5_0) {
            return true;
        }
        for (owner, keys) in &self.owner_dir_additions {
            let Ok(Some(root)) = view.read(&Keylet::account(owner)) else {
                continue;
            };
            if !is_pseudo_account(&root) {
                continue;
            }
            for &k in keys {
                let Ok(Some(sle)) = view.read(&Keylet::unchecked(k)) else {
                    error!("Invariant failed: pseudo-account dir links missing object");
                    return false;
                };
                if !Self::is_owned_by_pseudo(view, &root, k, &sle) {
                    error!("Invariant failed: pseudo-account owns invalid object");
                    return false;
                }
            }
        }
        true
    }
}

// ----------------------------------------------------------------------------
// 22. ObjectHasPseudoAccount
// ----------------------------------------------------------------------------

/// Verifies deleting an `Amm`, `Vault`, or `LoanBroker` also deletes its pseudo-account
/// (`InvariantCheck.cpp::ObjectHasPseudoAccount`).
#[derive(Default)]
pub struct ObjectHasPseudoAccount {
    deleted_accts: Vec<Option<AccountId>>,
}

impl InvariantCheck for ObjectHasPseudoAccount {
    fn visit_entry(&mut self, is_delete: bool, before: Option<&STObject>, _: Option<&STObject>) {
        if !is_delete {
            return;
        }
        let Some(b) = before else {
            return;
        };
        if matches!(
            sle_type(b),
            Some(LedgerEntryType::Amm)
                | Some(LedgerEntryType::Vault)
                | Some(LedgerEntryType::LoanBroker)
        ) {
            self.deleted_accts.push(b.get_account(&sf::ACCOUNT));
        }
    }

    fn finalize(&mut self, _: &STObject, _: TER, _: u64, view: &dyn ReadView) -> bool {
        if !view.rules().enabled(&feature_ids::FIX_CLEANUP3_3_0) {
            return true;
        }
        for opt_acct in &self.deleted_accts {
            let Some(acct) = opt_acct else {
                error!("Invariant failed: deleted pseudo-account object missing sfAccount");
                return false;
            };
            if view.exists(&Keylet::account(acct)).unwrap_or(true) {
                error!("Invariant failed: deleted pseudo-account object without deleting account");
                return false;
            }
        }
        true
    }
}

// ----------------------------------------------------------------------------
// 23. TransfersNotFrozen
// ----------------------------------------------------------------------------

#[derive(Clone)]
struct TrustBalanceChange {
    line: STObject,
    sign: i8,
}

#[derive(Default)]
struct IssuerChanges {
    senders: Vec<TrustBalanceChange>,
    receivers: Vec<TrustBalanceChange>,
}

/// Verifies IOU `RippleState` transfers obey global, individual, and deep freeze flags
/// (`FreezeInvariant.cpp::TransfersNotFrozen`).
#[derive(Default)]
pub struct TransfersNotFrozen {
    changes: BTreeMap<(xrpl_codec::Currency, AccountId), IssuerChanges>,
    possible_issuers: BTreeMap<AccountId, STObject>,
}

impl InvariantCheck for TransfersNotFrozen {
    fn visit_entry(
        &mut self,
        is_delete: bool,
        before: Option<&STObject>,
        after: Option<&STObject>,
    ) {
        if let Some(live_a) = live_after(is_delete, after) {
            if sle_type(live_a) == Some(LedgerEntryType::AccountRoot) {
                if let Some(acct) = live_a.get_account(&sf::ACCOUNT) {
                    self.possible_issuers.insert(acct, live_a.clone());
                }
                return;
            }
        }
        let Some(a) = after else {
            return;
        };
        if sle_type(a) != Some(LedgerEntryType::RippleState)
            || before.is_some_and(|b| sle_type(b) != Some(LedgerEntryType::RippleState))
        {
            return;
        }
        let get_bal =
            |sle_opt: Option<&STObject>, other: &STObject, zero: bool| -> Option<STAmount> {
                let amt = sle_opt.unwrap_or(other).get_amount(&sf::BALANCE)?;
                if zero {
                    Some(STAmount::zero_for_issue(amt.issue()))
                } else {
                    Some(amt)
                }
            };
        let (Some(b_bal), Some(a_bal)) = (
            get_bal(before, a, before.is_none()),
            get_bal(Some(a), before.unwrap_or(a), is_delete),
        ) else {
            return;
        };
        let Ok(delta) = a_bal.sub(&b_bal) else {
            return;
        };
        let sign = delta.signum();
        if sign == 0 {
            return;
        }
        let Some(currency) = a_bal.currency() else {
            return;
        };
        let (Some(low_iss), Some(high_iss)) = (
            a.get_amount(&sf::LOW_LIMIT).and_then(|x| match x.issue() {
                Issue::Iou { issuer, .. } => Some(issuer),
                _ => None,
            }),
            a.get_amount(&sf::HIGH_LIMIT).and_then(|x| match x.issue() {
                Issue::Iou { issuer, .. } => Some(issuer),
                _ => None,
            }),
        ) else {
            return;
        };
        let push_side = |map: &mut BTreeMap<(xrpl_codec::Currency, AccountId), IssuerChanges>,
                         iss: AccountId,
                         s: i8| {
            let entry = map.entry((currency, iss)).or_default();
            let ch = TrustBalanceChange {
                line: a.clone(),
                sign: s,
            };
            if s < 0 {
                entry.senders.push(ch);
            } else {
                entry.receivers.push(ch);
            }
        };
        push_side(&mut self.changes, high_iss, sign);
        push_side(&mut self.changes, low_iss, -sign);
    }

    fn finalize(&mut self, tx: &STObject, _: TER, _: u64, view: &dyn ReadView) -> bool {
        let enforce = view.rules().enabled(&feature_ids::DEEP_FREEZE);
        let fix_override = view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0);
        let override_freeze = matches!(
            tx_type(tx),
            Some(TransactionType::AMMClawback)
                | Some(TransactionType::VaultClawback)
                | Some(TransactionType::LoanBrokerCoverClawback)
        );
        let loan_default = crate::tx::lending_assets::loan_default_freeze_exempt_accounts(view, tx);

        for ((_cur, issuer_id), ic) in &self.changes {
            if ic.senders.is_empty() || ic.receivers.is_empty() {
                continue;
            }
            let issuer_sle = if let Some(s) = self.possible_issuers.get(issuer_id) {
                Some(s.clone())
            } else {
                view.read(&Keylet::account(issuer_id)).ok().flatten()
            };
            let Some(iss_sle) = issuer_sle else {
                if enforce {
                    error!("Invariant failed: missing issuer for TransfersNotFrozen");
                    return false;
                }
                continue;
            };
            let global_freeze = iss_sle.is_flag(LSF_GLOBAL_FREEZE);
            for ch in ic.senders.iter().chain(ic.receivers.iter()) {
                let high = ch
                    .line
                    .get_amount(&sf::LOW_LIMIT)
                    .and_then(|x| match x.issue() {
                        Issue::Iou { issuer, .. } => Some(issuer == *issuer_id),
                        _ => None,
                    })
                    .unwrap_or(false);
                let indiv_freeze = ch.sign < 0
                    && ch.line.is_flag(if high {
                        LSF_LOW_FREEZE
                    } else {
                        LSF_HIGH_FREEZE
                    });
                let deep_freeze = ch.line.is_flag(if high {
                    LSF_LOW_DEEP_FREEZE
                } else {
                    LSF_HIGH_DEEP_FREEZE
                });
                let frozen = global_freeze || deep_freeze || indiv_freeze;
                if !frozen {
                    continue;
                }
                let is_amm_line = ch.line.is_flag(LSF_AMM_NODE);
                if (fix_override || !is_amm_line || global_freeze) && override_freeze {
                    continue;
                }
                // XLS-66 LoanManage default: the broker -> issuer -> vault cover hops of the
                // vault's own currency are exempt (FreezeInvariant.cpp::validateFrozenState).
                if let Some(ex) = &loan_default {
                    let limit_acct = |f: &xrpl_codec::SField| {
                        ch.line.get_amount(f).and_then(|x| match x.issue() {
                            Issue::Iou { issuer, .. } => Some(issuer),
                            _ => None,
                        })
                    };
                    let same_currency = matches!(
                        (&ex.asset, ch.line.get_amount(&sf::BALANCE).map(|b| b.issue())),
                        (Issue::Iou { currency: c1, .. }, Some(Issue::Iou { currency: c2, .. }))
                            if *c1 == c2
                    );
                    if let (true, Some(lo), Some(hi)) = (
                        same_currency,
                        limit_acct(&sf::LOW_LIMIT),
                        limit_acct(&sf::HIGH_LIMIT),
                    ) {
                        let is_pair = |a: &AccountId, b: &AccountId| {
                            (lo == *a && hi == *b) || (lo == *b && hi == *a)
                        };
                        if is_pair(&ex.issuer, &ex.broker) || is_pair(&ex.issuer, &ex.vault) {
                            continue;
                        }
                    }
                }
                error!("Invariant failed: Attempting to move frozen IOU funds");
                if enforce {
                    return false;
                }
            }
        }
        true
    }
}

// ----------------------------------------------------------------------------
// 24. NoModifiedUnmodifiableFields
// ----------------------------------------------------------------------------

/// Verifies immutable fields (`LedgerEntryType`, `LedgerIndex`, and Lending/Vault immutables) do
/// not change across updates (`InvariantCheck.cpp::NoModifiedUnmodifiableFields`).
#[derive(Default)]
pub struct NoModifiedUnmodifiableFields {
    changed: Vec<(STObject, STObject)>,
}

impl InvariantCheck for NoModifiedUnmodifiableFields {
    fn visit_entry(
        &mut self,
        is_delete: bool,
        before: Option<&STObject>,
        after: Option<&STObject>,
    ) {
        if let (Some(b), Some(a)) = (before, live_after(is_delete, after)) {
            self.changed.push((b.clone(), a.clone()));
        }
    }

    fn finalize(&mut self, _: &STObject, _: TER, _: u64, view: &dyn ReadView) -> bool {
        let enforce = view.rules().enabled(&feature_ids::LENDING_PROTOCOL);
        if !enforce {
            return true;
        }
        let field_changed =
            |b: &STObject, a: &STObject, f: &xrpl_codec::SField| -> bool { b.get(f) != a.get(f) };
        for (b, a) in &self.changed {
            if field_changed(b, a, &sf::LEDGER_ENTRY_TYPE) || field_changed(b, a, &sf::LEDGER_INDEX)
            {
                error!("Invariant failed: modified immutable ledger entry type/index");
                return false;
            }
        }
        true
    }
}

// ----------------------------------------------------------------------------
// 25. ValidAmounts
// ----------------------------------------------------------------------------

fn has_invalid_stvalue(val: &STValue, depth: usize, skip_tx_fields: bool) -> bool {
    if depth > 10 {
        return true;
    }
    match val {
        STValue::Amount(amt) => !amt.is_legal_mpt() || !amt.is_legal_net(),
        STValue::Object(obj) => has_invalid_amount_obj_inner(obj, depth + 1, skip_tx_fields),
        STValue::Array(arr) => arr
            .iter()
            .any(|(_w, obj)| has_invalid_amount_obj_inner(obj, depth + 1, skip_tx_fields)),
        _ => false,
    }
}

fn has_invalid_amount_obj_inner(obj: &STObject, depth: usize, skip_tx_fields: bool) -> bool {
    if depth > 10 {
        return true;
    }
    obj.iter().any(|(f, v)| {
        if skip_tx_fields
            && (*f == sf::RAW_TRANSACTIONS
                || *f == sf::PROPOSED_TRANSACTION
                || (depth == 0 && *f == sf::FEE))
        {
            return false;
        }
        has_invalid_stvalue(v, depth, skip_tx_fields)
    })
}

pub(crate) fn has_invalid_amount_obj(obj: &STObject, depth: usize) -> bool {
    has_invalid_amount_obj_inner(obj, depth, false)
}

pub(crate) fn has_invalid_amount_tx(tx: &STObject) -> bool {
    has_invalid_amount_obj_inner(tx, 0, true)
}

/// Verifies modified/created SLEs contain only canonical, in-bounds XRP and MPT `STAmount`s
/// (`InvariantCheck.cpp::ValidAmounts`).
#[derive(Default)]
pub struct ValidAmounts {
    after_entries: Vec<STObject>,
}

impl InvariantCheck for ValidAmounts {
    fn visit_entry(&mut self, is_delete: bool, _: Option<&STObject>, after: Option<&STObject>) {
        if let Some(a) = live_after(is_delete, after) {
            self.after_entries.push(a.clone());
        }
    }

    fn finalize(&mut self, _: &STObject, _: TER, _: u64, view: &dyn ReadView) -> bool {
        if !view.rules().enabled(&feature_ids::FIX_CLEANUP3_2_0) {
            return true;
        }
        if self
            .after_entries
            .iter()
            .any(|sle| has_invalid_amount_obj(sle, 0))
        {
            error!("Invariant failed: ledger entry contains non-canonical MPT or XRP amount");
            return false;
        }
        true
    }
}

type OldOfferRecord = (Option<AccountId>, Option<u32>, Option<Hash256>, bool, bool);

/// Verifies Permissioned DEX domain/hybrid offer isolation (`PermissionedDEXInvariant.cpp`).
#[derive(Default)]
pub struct ValidPermissionedDEX {
    old_offers: Vec<OldOfferRecord>,
    new_offers: Vec<(Option<Hash256>, bool)>,
    bad_hybrid: bool,
}

impl InvariantCheck for ValidPermissionedDEX {
    fn visit_entry(
        &mut self,
        is_delete: bool,
        before: Option<&STObject>,
        after: Option<&STObject>,
    ) {
        let is_offer = before
            .or(after)
            .and_then(sle_type)
            .is_some_and(|t| t == LedgerEntryType::Offer);
        if !is_offer {
            return;
        }
        if let Some(b) = before {
            self.old_offers.push((
                b.get_account(&sf::ACCOUNT),
                b.get_u32(&sf::SEQUENCE),
                b.get_h256(&sf::DOMAIN_ID),
                b.is_flag(LSF_HYBRID),
                is_delete,
            ));
        }
        if let Some(a) = live_after(is_delete, after) {
            let has_hybrid = a.is_flag(LSF_HYBRID);
            let has_domain = a.contains(&sf::DOMAIN_ID);
            let has_add_books = a
                .get_array(&sf::ADDITIONAL_BOOKS)
                .is_some_and(|arr| !arr.is_empty());
            if (has_hybrid && (!has_domain || !has_add_books)) || (!has_hybrid && has_add_books) {
                self.bad_hybrid = true;
            }
            if before.is_none() {
                self.new_offers
                    .push((a.get_h256(&sf::DOMAIN_ID), has_hybrid));
            }
        }
    }

    fn finalize(&mut self, tx: &STObject, _: TER, _: u64, view: &dyn ReadView) -> bool {
        if !view.rules().enabled(&feature_ids::PERMISSIONED_DEX) {
            return true;
        }
        if self.bad_hybrid {
            error!("Invariant failed: malformed hybrid offer");
            return false;
        }
        let tt = tx_type(tx);
        if !matches!(
            tt,
            Some(TransactionType::OfferCreate | TransactionType::Payment)
        ) {
            return true;
        }
        let tx_domain = tx.get_h256(&sf::DOMAIN_ID);
        let tx_is_hybrid = tt == Some(TransactionType::OfferCreate) && tx.is_flag(TF_HYBRID);
        let tx_acct = tx.get_account(&sf::ACCOUNT);
        let tx_cancel_seq = if tt == Some(TransactionType::OfferCreate) {
            tx.get_u32(&sf::OFFER_SEQUENCE)
        } else {
            None
        };
        for &(dom, is_hyb) in &self.new_offers {
            if dom != tx_domain || is_hyb != tx_is_hybrid {
                error!("Invariant failed: offer created with mismatched domain or hybrid flag");
                return false;
            }
        }
        let fix_3_2_0 = view.rules().enabled(&feature_ids::FIX_CLEANUP3_2_0);
        let fix_3_4_0 = view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0);
        for &(acct, seq, dom, is_hyb, is_del) in &self.old_offers {
            let is_cancelled_own =
                is_del && tx_cancel_seq.is_some() && acct == tx_acct && seq == tx_cancel_seq;
            match (tx_domain, dom) {
                (Some(_), None) => {
                    if !tx_is_hybrid && !(fix_3_2_0 && is_cancelled_own) {
                        error!("Invariant failed: permissioned DEX tx affected regular offer");
                        return false;
                    }
                }
                (Some(tx_dom), Some(offer_dom)) if offer_dom != tx_dom => {
                    if !(tx_is_hybrid && is_hyb) && !(fix_3_4_0 && is_cancelled_own) {
                        error!("Invariant failed: permissioned DEX tx affected wrong-domain offer");
                        return false;
                    }
                }
                (None, Some(_)) if !is_hyb && !(fix_3_4_0 && is_cancelled_own) => {
                    error!("Invariant failed: regular tx affected non-hybrid domain offer");
                    return false;
                }
                _ => {}
            }
        }
        true
    }
}

// ----------------------------------------------------------------------------
// 27. ValidVault & 28. ValidLoan
// ----------------------------------------------------------------------------

fn sle_number(sle: &STObject, field: &xrpl_codec::SField) -> Number {
    match sle.get_number(field) {
        Some(n) => Number::new(n.mantissa, n.exponent).unwrap_or(Number::ZERO),
        None => Number::ZERO,
    }
}

/// Tracks per-account balance deltas across visited SLEs for XRP, IOU, and MPT.
#[derive(Default)]
struct AssetMovementTracker {
    xrp: BTreeMap<AccountId, (i128, i128)>,
    mpt: BTreeMap<(AccountId, [u8; 24]), (i128, i128)>,
    iou: BTreeMap<(AccountId, xrpl_codec::Currency, AccountId), (STAmount, STAmount)>,
}

impl AssetMovementTracker {
    fn visit_entry(
        &mut self,
        is_delete: bool,
        before: Option<&STObject>,
        after: Option<&STObject>,
    ) {
        let entry_type = before.or(after).and_then(sle_type);
        match entry_type {
            Some(LedgerEntryType::AccountRoot) => {
                let acct = before.or(after).and_then(|s| s.get_account(&sf::ACCOUNT));
                let Some(acct) = acct else { return };
                let xrp_drops = |sle: Option<&STObject>| -> i128 {
                    match sle.and_then(|s| s.get_amount(&sf::BALANCE)) {
                        Some(STAmount::Xrp { drops, negative }) => {
                            if negative {
                                -(drops as i128)
                            } else {
                                drops as i128
                            }
                        }
                        _ => 0,
                    }
                };
                let b = xrp_drops(before);
                let a = xrp_drops(live_after(is_delete, after));
                if b != a {
                    self.xrp.insert(acct, (b, a));
                }
            }
            Some(LedgerEntryType::MPToken) => {
                let src = before.or(after);
                let Some(acct) = src.and_then(|s| s.get_account(&sf::ACCOUNT)) else {
                    return;
                };
                let Some(iss_id) = src
                    .and_then(|s| s.get_h192(&sf::MPTOKEN_ISSUANCE_ID))
                    .map(|h| h.0)
                else {
                    return;
                };
                let b = before.and_then(|s| s.get_u64(&sf::MPT_AMOUNT)).unwrap_or(0) as i128;
                let a = live_after(is_delete, after)
                    .and_then(|s| s.get_u64(&sf::MPT_AMOUNT))
                    .unwrap_or(0) as i128;
                if b != a {
                    self.mpt.insert((acct, iss_id), (b, a));
                }
            }
            Some(LedgerEntryType::RippleState) => {
                let src = before.or(after);
                let low = src
                    .and_then(|s| s.get_amount(&sf::LOW_LIMIT))
                    .and_then(|a| match a.issue() {
                        Issue::Iou { issuer, .. } => Some(issuer),
                        _ => None,
                    });
                let high = src
                    .and_then(|s| s.get_amount(&sf::HIGH_LIMIT))
                    .and_then(|a| match a.issue() {
                        Issue::Iou { issuer, .. } => Some(issuer),
                        _ => None,
                    });
                let (Some(low), Some(high)) = (low, high) else {
                    return;
                };
                let bal = |sle: Option<&STObject>| -> Option<STAmount> {
                    sle.and_then(|s| s.get_amount(&sf::BALANCE))
                };
                let sample = bal(before).or_else(|| bal(after));
                let Some(STAmount::Iou { currency, .. }) = sample else {
                    return;
                };
                let zero_low = STAmount::zero_for_issue(Issue::Iou {
                    currency,
                    issuer: high,
                });
                let b_raw = bal(before).unwrap_or(zero_low);
                let a_raw = bal(live_after(is_delete, after)).unwrap_or(zero_low);
                if b_raw != a_raw {
                    self.iou.insert((low, currency, high), (b_raw, a_raw));
                    self.iou
                        .insert((high, currency, low), (b_raw.neg(), a_raw.neg()));
                }
            }
            _ => {}
        }
    }

    /// Reconciles an accounting field's `(before, after)` delta against `account`'s on-ledger
    /// balance movement for `asset`.
    fn matches_delta(
        &self,
        account: &AccountId,
        asset: &Issue,
        field_before: Number,
        field_after: Number,
    ) -> bool {
        match *asset {
            Issue::Xrp => {
                let (bal_b, bal_a) = self.xrp.get(account).copied().unwrap_or((0, 0));
                let bal_delta = bal_a - bal_b;
                let to_drops = |n: Number| -> Option<i128> {
                    let amt = n.to_stamount(Issue::Xrp, RoundingMode::ToNearest).ok()?;
                    if Number::from_amount(&amt) != n {
                        return None;
                    }
                    match amt {
                        STAmount::Xrp { drops, negative } => Some(if negative {
                            -(drops as i128)
                        } else {
                            drops as i128
                        }),
                        _ => None,
                    }
                };
                let (Some(fb), Some(fa)) = (to_drops(field_before), to_drops(field_after)) else {
                    return false;
                };
                (fa - fb) == bal_delta
            }
            Issue::Mpt { mpt_id } => {
                let (bal_b, bal_a) = self.mpt.get(&(*account, mpt_id)).copied().unwrap_or((0, 0));
                let bal_delta = bal_a - bal_b;
                let to_u64 = |n: Number| -> Option<i128> {
                    let amt = n
                        .to_stamount(Issue::Mpt { mpt_id }, RoundingMode::ToNearest)
                        .ok()?;
                    if Number::from_amount(&amt) != n {
                        return None;
                    }
                    let mag = i128::from(amt.mantissa());
                    Some(if amt.is_negative() { -mag } else { mag })
                };
                let (Some(fb), Some(fa)) = (to_u64(field_before), to_u64(field_after)) else {
                    return false;
                };
                (fa - fb) == bal_delta
            }
            Issue::Iou { currency, issuer } => {
                let Ok(field_delta) = field_after.sub_round(field_before, RoundingMode::ToNearest)
                else {
                    return false;
                };
                let Some((bal_b, bal_a)) = self.iou.get(&(*account, currency, issuer)) else {
                    return field_delta.is_zero();
                };
                let Ok(bal_delta) = Number::from_amount(bal_a)
                    .sub_round(Number::from_amount(bal_b), RoundingMode::ToNearest)
                else {
                    return false;
                };
                if field_delta.is_zero() && bal_delta.is_zero() {
                    return true;
                }
                if field_delta.is_zero() || bal_delta.is_zero() {
                    return false;
                }
                if field_delta.is_negative() != bal_delta.is_negative() {
                    return false;
                }
                let Ok(diff) = field_delta.sub_round(bal_delta, RoundingMode::ToNearest) else {
                    return false;
                };
                let abs_diff = diff.abs();
                let scale = [
                    field_before.abs(),
                    field_after.abs(),
                    Number::from_amount(bal_b).abs(),
                    Number::from_amount(bal_a).abs(),
                ]
                .into_iter()
                .max()
                .unwrap_or(Number::ZERO);
                let Ok(tol_factor) = Number::new(1, -13) else {
                    return false;
                };
                let Ok(tol) = scale.mul_round(tol_factor, RoundingMode::Upward) else {
                    return false;
                };
                abs_diff <= tol
            }
        }
    }
}

/// Reconciles `Vault` accounting fields (`AssetsAvailable`, `AssetsTotal`, `AssetsDeployed`,
/// `LossUnrealized`, `YieldUnrealized`) with pseudo-account asset movements and share issuance.
#[derive(Default)]
pub struct ValidVault {
    vaults: BTreeMap<Hash256, (bool, Option<STObject>, Option<STObject>)>,
    share_issuances: BTreeMap<[u8; 24], (i128, i128)>,
    movements: AssetMovementTracker,
}

impl ValidVault {
    fn record_share_issuance(
        &mut self,
        is_delete: bool,
        before: Option<&STObject>,
        after: Option<&STObject>,
    ) {
        let Some(ref_sle) = before.or(after) else {
            return;
        };
        if sle_type(ref_sle) != Some(LedgerEntryType::MPTokenIssuance) {
            return;
        }
        let (Some(seq), Some(issuer)) = (
            ref_sle.get_u32(&sf::SEQUENCE),
            ref_sle.get_account(&sf::ISSUER),
        ) else {
            return;
        };
        let mut mpt_id = [0u8; 24];
        mpt_id[..4].copy_from_slice(&seq.to_be_bytes());
        mpt_id[4..24].copy_from_slice(issuer.as_bytes());
        let b = before
            .and_then(|s| s.get_u64(&sf::OUTSTANDING_AMOUNT))
            .map_or(0i128, i128::from);
        let a = if is_delete {
            0i128
        } else {
            after
                .and_then(|s| s.get_u64(&sf::OUTSTANDING_AMOUNT))
                .map_or(0i128, i128::from)
        };
        self.share_issuances
            .entry(mpt_id)
            .and_modify(|e| e.1 = a)
            .or_insert((b, a));
    }
}

impl InvariantCheck for ValidVault {
    fn visit_entry(
        &mut self,
        is_delete: bool,
        before: Option<&STObject>,
        after: Option<&STObject>,
    ) {
        self.movements.visit_entry(is_delete, before, after);
        self.record_share_issuance(is_delete, before, after);
    }

    fn visit_entry_keyed(
        &mut self,
        key: Hash256,
        is_delete: bool,
        before: Option<&STObject>,
        after: Option<&STObject>,
    ) {
        self.movements.visit_entry(is_delete, before, after);
        self.record_share_issuance(is_delete, before, after);
        if before
            .or(after)
            .and_then(sle_type)
            .is_some_and(|t| t == LedgerEntryType::Vault)
        {
            self.vaults
                .insert(key, (is_delete, before.cloned(), after.cloned()));
        }
    }

    fn finalize(&mut self, tx: &STObject, _: TER, _: u64, view: &dyn ReadView) -> bool {
        if !view.rules().enabled(&feature_ids::SINGLE_ASSET_VAULT) {
            return true;
        }
        let tt = tx_type(tx);
        for (is_delete, before, after) in self.vaults.values() {
            if *is_delete {
                if let Some(b) = before {
                    let avail = sle_number(b, &sf::ASSETS_AVAILABLE);
                    let total = sle_number(b, &sf::ASSETS_TOTAL);
                    let deployed = sle_number(b, &sf::ASSETS_DEPLOYED);
                    let loss = sle_number(b, &sf::LOSS_UNREALIZED);
                    if !avail.is_zero()
                        || !total.is_zero()
                        || !deployed.is_zero()
                        || !loss.is_zero()
                    {
                        error!("Invariant failed: deleted Vault had non-zero balances");
                        return false;
                    }
                }
                continue;
            }
            let Some(a) = after else {
                continue;
            };
            let avail_a = sle_number(a, &sf::ASSETS_AVAILABLE);
            let total_a = sle_number(a, &sf::ASSETS_TOTAL);
            let max_a = sle_number(a, &sf::ASSETS_MAXIMUM);
            let loss_a = sle_number(a, &sf::LOSS_UNREALIZED);
            let yield_a = sle_number(a, &sf::YIELD_UNREALIZED);
            let deployed_a = sle_number(a, &sf::ASSETS_DEPLOYED);

            if avail_a.is_negative()
                || total_a.is_negative()
                || max_a.is_negative()
                || loss_a.is_negative()
                || yield_a.is_negative()
                || deployed_a.is_negative()
            {
                error!("Invariant failed: Vault has negative accounting field");
                return false;
            }
            if avail_a > total_a {
                error!("Invariant failed: Vault AssetsAvailable exceeds AssetsTotal");
                return false;
            }
            if loss_a > total_a {
                error!("Invariant failed: Vault LossUnrealized exceeds AssetsTotal");
                return false;
            }
            let is_fixed_precision = a.get_u8(&sf::LE_VERSION) == Some(2);
            if is_fixed_precision {
                if loss_a > deployed_a {
                    error!(
                        "Invariant failed: FixedPrecision Vault LossUnrealized exceeds AssetsDeployed"
                    );
                    return false;
                }
                if let Some(asset) = a.get_issue(&sf::ASSET) {
                    let expected_total = avail_a
                        .add_round(deployed_a, RoundingMode::Downward)
                        .and_then(|s| s.to_stamount(asset, RoundingMode::Downward))
                        .map(|amt| Number::from_amount(&amt));
                    if expected_total.ok() != Some(total_a) {
                        error!(
                            "Invariant failed: FixedPrecision Vault AssetsTotal != AssetsAvailable + AssetsDeployed"
                        );
                        return false;
                    }
                }
            }

            if before.is_none() {
                if !avail_a.is_zero()
                    || !total_a.is_zero()
                    || !deployed_a.is_zero()
                    || !loss_a.is_zero()
                    || !yield_a.is_zero()
                {
                    error!("Invariant failed: newly created Vault has non-zero initial balances");
                    return false;
                }
                continue;
            }

            let b = before.as_ref().expect("checked");
            let avail_b = sle_number(b, &sf::ASSETS_AVAILABLE);
            let total_b = sle_number(b, &sf::ASSETS_TOTAL);

            if let (Some(pseudo), Some(asset)) =
                (a.get_account(&sf::ACCOUNT), a.get_issue(&sf::ASSET))
            {
                if !self
                    .movements
                    .matches_delta(&pseudo, &asset, avail_b, avail_a)
                {
                    error!(
                        "Invariant failed: Vault AssetsAvailable delta does not match pseudo-account asset movement"
                    );
                    return false;
                }
            }

            if matches!(
                tt,
                Some(
                    TransactionType::VaultDeposit
                        | TransactionType::VaultWithdraw
                        | TransactionType::VaultClawback
                )
            ) {
                if !is_fixed_precision {
                    if let (Some(pseudo), Some(asset)) =
                        (a.get_account(&sf::ACCOUNT), a.get_issue(&sf::ASSET))
                    {
                        if matches!(asset, Issue::Xrp | Issue::Mpt { .. }) {
                            if !self
                                .movements
                                .matches_delta(&pseudo, &asset, total_b, total_a)
                            {
                                error!(
                                    "Invariant failed: legacy integral Vault AssetsTotal delta does not match pseudo-account movement"
                                );
                                return false;
                            }
                        } else {
                            let Ok(d_avail) = avail_a.sub_round(avail_b, RoundingMode::ToNearest)
                            else {
                                return false;
                            };
                            let Ok(d_total) = total_a.sub_round(total_b, RoundingMode::ToNearest)
                            else {
                                return false;
                            };
                            // Legacy IOU vaults can have AssetsTotal >> AssetsAvailable (e.g. 1e20
                            // deployed), so a small deposit/withdrawal changes AssetsAvailable while
                            // AssetsTotal rounds back to total_b in 16-digit IOU arithmetic.
                            let absorbed_by_total_precision = d_total.is_zero()
                                && !d_avail.is_zero()
                                && Number::new(1, -13)
                                    .and_then(|f| total_b.abs().mul_round(f, RoundingMode::Upward))
                                    .is_ok_and(|tol| d_avail.abs() <= tol);
                            if !absorbed_by_total_precision {
                                if d_avail.is_zero() != d_total.is_zero()
                                    || (!d_avail.is_zero()
                                        && d_avail.is_negative() != d_total.is_negative())
                                {
                                    error!(
                                        "Invariant failed: Vault AssetsTotal and AssetsAvailable moved inconsistently"
                                    );
                                    return false;
                                }
                                if !self
                                    .movements
                                    .matches_delta(&pseudo, &asset, total_b, total_a)
                                {
                                    error!(
                                        "Invariant failed: legacy IOU Vault AssetsTotal delta outside rounding tolerance of pseudo-account movement"
                                    );
                                    return false;
                                }
                            }
                        }
                    }
                }

                // Reconcile vault share MPTokenIssuance OutstandingAmount delta with sum of
                // holder MPToken balance deltas for this vault's ShareMPTID.
                if let Some(share_id) = a.get_h192(&sf::SHARE_MPT_ID) {
                    let share_bytes: [u8; 24] = *share_id.as_bytes();
                    let issuance_delta = self
                        .share_issuances
                        .get(&share_bytes)
                        .map_or(0i128, |(ib, ia)| ia - ib);
                    let holder_delta: i128 = self
                        .movements
                        .mpt
                        .iter()
                        .filter(|((_, mpt_id), _)| *mpt_id == share_bytes)
                        .map(|(_, (hb, ha))| ha - hb)
                        .sum();
                    if issuance_delta != holder_delta {
                        error!(
                            "Invariant failed: Vault share issuance OutstandingAmount delta ({issuance_delta}) != holder MPToken delta ({holder_delta})"
                        );
                        return false;
                    }
                }
            }
        }
        true
    }
}

/// Reconciles `Loan` and `LoanBroker` accounting fields (`PrincipalOutstanding`,
/// `TotalValueOutstanding`, `ManagementFeeOutstanding`, `DebtTotal`, `CoverAvailable`)
/// with broker cover movements and corresponding broker/vault updates.
#[derive(Default)]
pub struct ValidLoan {
    loans: BTreeMap<Hash256, (bool, Option<STObject>, Option<STObject>)>,
    brokers: BTreeMap<Hash256, (bool, Option<STObject>, Option<STObject>)>,
    vaults: BTreeMap<Hash256, (bool, Option<STObject>, Option<STObject>)>,
    movements: AssetMovementTracker,
}

impl InvariantCheck for ValidLoan {
    fn visit_entry(
        &mut self,
        is_delete: bool,
        before: Option<&STObject>,
        after: Option<&STObject>,
    ) {
        self.movements.visit_entry(is_delete, before, after);
    }

    fn visit_entry_keyed(
        &mut self,
        key: Hash256,
        is_delete: bool,
        before: Option<&STObject>,
        after: Option<&STObject>,
    ) {
        self.movements.visit_entry(is_delete, before, after);
        match before.or(after).and_then(sle_type) {
            Some(LedgerEntryType::Loan) => {
                self.loans
                    .insert(key, (is_delete, before.cloned(), after.cloned()));
            }
            Some(LedgerEntryType::LoanBroker) => {
                self.brokers
                    .insert(key, (is_delete, before.cloned(), after.cloned()));
            }
            Some(LedgerEntryType::Vault) => {
                self.vaults
                    .insert(key, (is_delete, before.cloned(), after.cloned()));
            }
            _ => {}
        }
    }

    fn finalize(&mut self, _: &STObject, _: TER, _: u64, view: &dyn ReadView) -> bool {
        if !view.rules().enabled(&feature_ids::LENDING_PROTOCOL) {
            return true;
        }

        // 1. Validate LoanBroker accounting and cover asset reconciliation.
        for (is_delete, before, after) in self.brokers.values() {
            if *is_delete {
                if let Some(b) = before {
                    let debt = sle_number(b, &sf::DEBT_TOTAL);
                    let cover_b = sle_number(b, &sf::COVER_AVAILABLE);
                    let count = b.get_u32(&sf::OWNER_COUNT).unwrap_or(0);
                    let vault_asset = b.get_h256(&sf::VAULT_ID).and_then(|vault_id| {
                        self.vaults
                            .get(&vault_id)
                            .and_then(|(_, vb, va)| va.as_ref().or(vb.as_ref()))
                            .and_then(|v| v.get_issue(&sf::ASSET))
                            .or_else(|| {
                                view.read(&Keylet::new(vault_id, LedgerEntryType::Vault))
                                    .ok()
                                    .flatten()
                                    .and_then(|v| v.get_issue(&sf::ASSET))
                            })
                    });
                    let integral_asset =
                        matches!(vault_asset, Some(Issue::Xrp | Issue::Mpt { .. }));
                    if count != 0 || debt.is_negative() || (integral_asset && !debt.is_zero()) {
                        error!(
                            "Invariant failed: deleted LoanBroker had non-zero debt or owner count"
                        );
                        return false;
                    }
                    if !cover_b.is_zero() {
                        if let (Some(pseudo), Some(asset)) =
                            (b.get_account(&sf::ACCOUNT), vault_asset)
                        {
                            if !self
                                .movements
                                .matches_delta(&pseudo, &asset, cover_b, Number::ZERO)
                            {
                                error!(
                                    "Invariant failed: deleted LoanBroker CoverAvailable payout did not match pseudo-account movement"
                                );
                                return false;
                            }
                        }
                    }
                }
                continue;
            }
            let Some(a) = after else {
                continue;
            };
            let debt_a = sle_number(a, &sf::DEBT_TOTAL);
            let max_a = sle_number(a, &sf::DEBT_MAXIMUM);
            let cover_a = sle_number(a, &sf::COVER_AVAILABLE);
            if debt_a.is_negative() || max_a.is_negative() || cover_a.is_negative() {
                error!("Invariant failed: LoanBroker has negative accounting field");
                return false;
            }
            let cover_b = before
                .as_ref()
                .map_or(Number::ZERO, |b| sle_number(b, &sf::COVER_AVAILABLE));
            if let (Some(pseudo), Some(vault_id)) =
                (a.get_account(&sf::ACCOUNT), a.get_h256(&sf::VAULT_ID))
            {
                let vault_asset = self
                    .vaults
                    .get(&vault_id)
                    .and_then(|(_, b, a)| a.as_ref().or(b.as_ref()))
                    .and_then(|v| v.get_issue(&sf::ASSET))
                    .or_else(|| {
                        view.read(&Keylet::new(vault_id, LedgerEntryType::Vault))
                            .ok()
                            .flatten()
                            .and_then(|v| v.get_issue(&sf::ASSET))
                    });
                if let Some(asset) = vault_asset {
                    if !self
                        .movements
                        .matches_delta(&pseudo, &asset, cover_b, cover_a)
                    {
                        error!(
                            "Invariant failed: LoanBroker CoverAvailable delta does not match pseudo-account asset movement"
                        );
                        return false;
                    }
                }
            }
        }

        // 2. Validate Loan accounting and reconcile with LoanBroker + Vault.
        for (is_delete, before, after) in self.loans.values() {
            if *is_delete {
                if let Some(b) = before {
                    let principal = sle_number(b, &sf::PRINCIPAL_OUTSTANDING);
                    if !principal.is_zero() {
                        error!("Invariant failed: deleted Loan had non-zero PrincipalOutstanding");
                        return false;
                    }
                }
                continue;
            }
            let Some(a) = after else {
                continue;
            };
            let p_a = sle_number(a, &sf::PRINCIPAL_OUTSTANDING);
            let tv_a = sle_number(a, &sf::TOTAL_VALUE_OUTSTANDING);
            let mf_a = sle_number(a, &sf::MANAGEMENT_FEE_OUTSTANDING);
            if p_a.is_negative() || tv_a.is_negative() || mf_a.is_negative() {
                error!("Invariant failed: Loan has negative accounting field");
                return false;
            }
            let payment_remaining = a.get_u32(&sf::PAYMENT_REMAINING).unwrap_or(0);
            let is_paid_off = p_a.is_zero() && tv_a.is_zero() && mf_a.is_zero();
            if payment_remaining == 0 && !is_paid_off {
                error!(
                    "Invariant failed: Loan with zero PaymentRemaining has non-zero outstanding balance"
                );
                return false;
            }
            if payment_remaining != 0 && is_paid_off {
                error!("Invariant failed: fully paid-off Loan still has PaymentRemaining > 0");
                return false;
            }
            let Some(broker_id) = a.get_h256(&sf::LOAN_BROKER_ID) else {
                error!("Invariant failed: Loan missing LoanBrokerID");
                return false;
            };

            let p_b = before
                .as_ref()
                .map_or(Number::ZERO, |b| sle_number(b, &sf::PRINCIPAL_OUTSTANDING));

            let broker_is_integral = |broker: &STObject| -> bool {
                broker
                    .get_h256(&sf::VAULT_ID)
                    .and_then(|vid| {
                        self.vaults
                            .get(&vid)
                            .and_then(|(_, b, a)| a.as_ref().or(b.as_ref()))
                            .and_then(|v| v.get_issue(&sf::ASSET))
                            .or_else(|| {
                                view.read(&Keylet::new(vid, LedgerEntryType::Vault))
                                    .ok()
                                    .flatten()
                                    .and_then(|v| v.get_issue(&sf::ASSET))
                            })
                    })
                    .is_none_or(|asset| matches!(asset, Issue::Xrp | Issue::Mpt { .. }))
            };

            if before.is_none() {
                if p_a.is_zero() {
                    error!("Invariant failed: newly created Loan has zero PrincipalOutstanding");
                    return false;
                }
                let Some((false, Some(broker_b), Some(broker_a))) = self.brokers.get(&broker_id)
                else {
                    error!("Invariant failed: new Loan did not update its LoanBroker");
                    return false;
                };
                let is_integral = broker_is_integral(broker_a);
                let debt_b = sle_number(broker_b, &sf::DEBT_TOTAL);
                let debt_a = sle_number(broker_a, &sf::DEBT_TOTAL);
                let debt_bad = if is_integral {
                    debt_a <= debt_b
                } else {
                    debt_a < debt_b
                };
                if debt_bad {
                    error!("Invariant failed: new Loan did not increase LoanBroker DebtTotal");
                    return false;
                }
                if let Some(vault_id) = broker_a.get_h256(&sf::VAULT_ID) {
                    let Some((false, Some(vault_b), Some(vault_a))) = self.vaults.get(&vault_id)
                    else {
                        error!("Invariant failed: new Loan did not update its Vault");
                        return false;
                    };
                    let avail_b = sle_number(vault_b, &sf::ASSETS_AVAILABLE);
                    let avail_a = sle_number(vault_a, &sf::ASSETS_AVAILABLE);
                    let avail_bad = if is_integral {
                        avail_a >= avail_b
                    } else {
                        avail_a > avail_b
                    };
                    if avail_bad {
                        error!("Invariant failed: new Loan did not decrease Vault AssetsAvailable");
                        return false;
                    }
                }
            } else if p_a != p_b {
                let Some((false, Some(broker_b), Some(broker_a))) = self.brokers.get(&broker_id)
                else {
                    error!("Invariant failed: Loan principal change did not update its LoanBroker");
                    return false;
                };
                let is_integral = broker_is_integral(broker_a);
                let debt_b = sle_number(broker_b, &sf::DEBT_TOTAL);
                let debt_a = sle_number(broker_a, &sf::DEBT_TOTAL);
                let debt_bad = if is_integral {
                    (p_a < p_b && debt_a >= debt_b) || (p_a > p_b && debt_a <= debt_b)
                } else {
                    (p_a < p_b && debt_a > debt_b) || (p_a > p_b && debt_a < debt_b)
                };
                if debt_bad {
                    error!(
                        "Invariant failed: LoanBroker DebtTotal did not move monotonically with Loan PrincipalOutstanding"
                    );
                    return false;
                }
                if let Some(vault_id) = broker_a.get_h256(&sf::VAULT_ID) {
                    let Some((false, Some(vault_b), Some(vault_a))) = self.vaults.get(&vault_id)
                    else {
                        error!("Invariant failed: Loan principal change did not update its Vault");
                        return false;
                    };
                    let vault_changed = sle_number(vault_a, &sf::ASSETS_AVAILABLE)
                        != sle_number(vault_b, &sf::ASSETS_AVAILABLE)
                        || sle_number(vault_a, &sf::ASSETS_TOTAL)
                            != sle_number(vault_b, &sf::ASSETS_TOTAL)
                        || sle_number(vault_a, &sf::ASSETS_DEPLOYED)
                            != sle_number(vault_b, &sf::ASSETS_DEPLOYED);
                    if is_integral && !vault_changed {
                        error!(
                            "Invariant failed: Loan principal change left Vault accounting unchanged"
                        );
                        return false;
                    }
                }
            }
        }
        true
    }
}

/// Returns the failure `TER` (`TecInvariantFailed` on first pass, `TefInvariantFailed` on second).
#[must_use]
pub const fn fail_invariant_check(result: TER) -> TER {
    match result {
        TER::TecInvariantFailed | TER::TefInvariantFailed => TER::TefInvariantFailed,
        _ => TER::TecInvariantFailed,
    }
}

/// Runs all protocol invariants (and optional `tx_check` when `scope == InvariantScope::Full`)
/// against `sandbox`.
pub fn enforce_invariants<'a, 'b>(
    sandbox: &Sandbox<'_>,
    tx: &STObject,
    ter: TER,
    fee_drops: u64,
    scope: InvariantScope,
    mut tx_check: Option<&'a mut (dyn TxInvariantCheck + 'b)>,
) -> TER {
    if !sandbox.rules().enabled(&feature_ids::ENFORCE_INVARIANTS) {
        return ter;
    }

    let mut c1 = TransactionFeeCheck;
    let mut c2 = XRPNotCreated::default();
    let mut c3 = XRPBalanceChecks::default();
    let mut c4 = LedgerEntryTypesMatch::default();
    let mut c5 = NoXRPTrustLines::default();
    let mut c6 = NoDeepFreezeTrustLinesWithoutFreeze::default();
    let mut c7 = NoBadOffers::default();
    let mut c8 = NoZeroEscrow::default();
    let mut c9 = AccountRootsNotDeleted::default();
    let mut c10 = AccountRootsDeletedClean::default();
    let mut c11 = ValidNewAccountRoot::default();
    let mut c12 = ValidNFTokenPage::default();
    let mut c13 = NFTokenCountTracking::default();
    let mut c14 = ValidClawback::default();
    let mut c15 = ValidMPTIssuance::default();
    let mut c16 = ValidMPTBalanceChanges::default();
    let mut c17 = ValidMPTTransfer::default();
    let mut c18 = ValidPermissionedDomain::default();
    let mut c19 = ValidBookDirectory::default();
    let mut c20 = ValidAMM::default();
    let mut c21 = ValidPseudoAccounts::default();
    let mut c22 = ObjectHasPseudoAccount::default();
    let mut c23 = TransfersNotFrozen::default();
    let mut c24 = NoModifiedUnmodifiableFields::default();
    let mut c25 = ValidAmounts::default();
    let mut c26 = ValidPermissionedDEX::default();
    let mut c27 = ValidVault::default();
    let mut c28 = ValidLoan::default();

    let mut checks: [&mut dyn InvariantCheck; 28] = [
        &mut c1, &mut c2, &mut c3, &mut c4, &mut c5, &mut c6, &mut c7, &mut c8, &mut c9, &mut c10,
        &mut c11, &mut c12, &mut c13, &mut c14, &mut c15, &mut c16, &mut c17, &mut c18, &mut c19,
        &mut c20, &mut c21, &mut c22, &mut c23, &mut c24, &mut c25, &mut c26, &mut c27, &mut c28,
    ];

    sandbox.visit_changes(|key, is_delete, before, after| {
        if scope == InvariantScope::Full {
            if let Some(ref mut tc) = tx_check {
                tc.visit_entry(is_delete, before, after);
            }
        }
        for check in &mut checks {
            check.visit_entry_keyed(*key, is_delete, before, after);
        }
    });

    let mut all_ok = true;
    if scope == InvariantScope::Full {
        if let Some(tc) = tx_check {
            if !tc.finalize(tx, ter, fee_drops, sandbox) {
                all_ok = false;
            }
        }
    }

    // Evaluate every check without short-circuiting so all violations are logged.
    for check in &mut checks {
        if !check.finalize(tx, ter, fee_drops, sandbox) {
            all_ok = false;
        }
    }

    if all_ok {
        ter
    } else if scope == InvariantScope::ProtocolOnly {
        TER::TefInvariantFailed
    } else {
        fail_invariant_check(ter)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::amendments::Rules;
    use crate::fees::FeeSettings;
    use crate::flags::ApplyFlags;
    use crate::helpers::create_account_root;
    use crate::view::{ApplyView, OpenView};

    #[test]
    fn m7_invariants_reject_invalid_amounts_mpt_issuance_and_permissioned_domain() {
        let issuer = AccountId([1u8; 20]);
        let mut view = OpenView::genesis(
            Rules::from_ids([
                feature_ids::ENFORCE_INVARIANTS,
                feature_ids::MP_TOKENS_V1,
                feature_ids::PERMISSIONED_DOMAINS,
            ]),
            FeeSettings::default(),
            true,
        );
        view.raw_insert(
            Keylet::account(&issuer).key,
            &create_account_root(issuer, 100_000_000, 1).unwrap(),
        )
        .unwrap();
        view.header_mut().drops = 100_000_000;

        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
            .unwrap();
        tx.set_account(sf::ACCOUNT, issuer).unwrap();

        // 1. ValidAmounts catches negative native XRP amount in an Escrow SLE.
        let mut sb = Sandbox::new(&view, ApplyFlags::NONE);
        let mut bad_escrow = STObject::new();
        bad_escrow
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Escrow.as_u16())
            .unwrap();
        bad_escrow
            .set_amount(
                sf::AMOUNT,
                STAmount::Xrp {
                    drops: 10,
                    negative: true,
                },
            )
            .unwrap();
        sb.insert(Hash256([0x10; 32]), bad_escrow).unwrap();
        assert_eq!(
            enforce_invariants(&sb, &tx, TER::TesSuccess, 0, InvariantScope::Full, None,),
            TER::TecInvariantFailed
        );

        // 2. ValidMPTIssuance catches OutstandingAmount > MaximumAmount.
        let mut sb2 = Sandbox::new(&view, ApplyFlags::NONE);
        let mut bad_iss = STObject::new();
        bad_iss
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::MPTokenIssuance.as_u16(),
            )
            .unwrap();
        bad_iss.set_account(sf::ISSUER, issuer).unwrap();
        bad_iss.set_u32(sf::SEQUENCE, 1).unwrap();
        bad_iss.set_u64(sf::MAXIMUM_AMOUNT, 100).unwrap();
        bad_iss.set_u64(sf::OUTSTANDING_AMOUNT, 101).unwrap();
        sb2.insert(Hash256([0x11; 32]), bad_iss).unwrap();
        assert_eq!(
            enforce_invariants(&sb2, &tx, TER::TesSuccess, 0, InvariantScope::Full, None,),
            TER::TecInvariantFailed
        );

        // 3. ValidPermissionedDomain catches empty AcceptedCredentials.
        let mut sb3 = Sandbox::new(&view, ApplyFlags::NONE);
        let mut bad_dom = STObject::new();
        bad_dom
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::PermissionedDomain.as_u16(),
            )
            .unwrap();
        bad_dom.set_account(sf::OWNER, issuer).unwrap();
        bad_dom.set_u32(sf::SEQUENCE, 1).unwrap();
        bad_dom
            .set_array(sf::ACCEPTED_CREDENTIALS, xrpl_codec::STArray::new())
            .unwrap();
        sb3.insert(Hash256([0x12; 32]), bad_dom).unwrap();
        assert_eq!(
            enforce_invariants(&sb3, &tx, TER::TesSuccess, 0, InvariantScope::Full, None,),
            TER::TecInvariantFailed
        );
    }

    #[test]
    fn transfers_not_frozen_catches_new_trustline_transfer() {
        let issuer = AccountId([1u8; 20]);
        let alice = AccountId([2u8; 20]);
        let bob = AccountId([3u8; 20]);
        let usd = xrpl_codec::Currency::from_iso("USD").unwrap();
        let mut view = OpenView::genesis(
            Rules::from_ids([feature_ids::ENFORCE_INVARIANTS, feature_ids::DEEP_FREEZE]),
            FeeSettings::default(),
            true,
        );
        let mut iss_sle = create_account_root(issuer, 100_000_000, 1).unwrap();
        iss_sle.set_u32(sf::FLAGS, LSF_GLOBAL_FREEZE).unwrap();
        view.raw_insert(Keylet::account(&issuer).key, &iss_sle)
            .unwrap();

        let make_line = |low: AccountId, high: AccountId, bal: i64| {
            let mut s = STObject::new();
            s.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
                .unwrap();
            s.set_amount(
                sf::LOW_LIMIT,
                STAmount::iou_from_u64(1000, 0, false, usd, low).unwrap(),
            )
            .unwrap();
            s.set_amount(
                sf::HIGH_LIMIT,
                STAmount::iou_from_u64(1000, 0, false, usd, high).unwrap(),
            )
            .unwrap();
            s.set_amount(
                sf::BALANCE,
                STAmount::iou_from_u64(bal.unsigned_abs(), 0, bal < 0, usd, AccountId::NO_ACCOUNT)
                    .unwrap(),
            )
            .unwrap();
            s
        };

        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        tx.set_account(sf::ACCOUNT, alice).unwrap();

        // Alice (high) sends 10 USD to Bob (high) on a newly created trustline (`before = None`).
        let mut inv = TransfersNotFrozen::default();
        let alice_before = make_line(issuer, alice, -50);
        let alice_after = make_line(issuer, alice, -40);
        let bob_after = make_line(issuer, bob, -10);
        inv.visit_entry(false, Some(&alice_before), Some(&alice_after));
        inv.visit_entry(false, None, Some(&bob_after));
        assert!(
            !inv.finalize(&tx, TER::TesSuccess, 0, &view),
            "TransfersNotFrozen must catch transfer into a newly created trustline"
        );
    }

    #[test]
    fn valid_mpt_balance_changes_respects_is_delete() {
        let issuer = AccountId([1u8; 20]);
        let holder = AccountId([2u8; 20]);
        let mut mpt_id = [0u8; 24];
        mpt_id[4..24].copy_from_slice(&issuer.0);

        let view = OpenView::genesis(
            Rules::from_ids([feature_ids::ENFORCE_INVARIANTS, feature_ids::MP_TOKENS_V2]),
            FeeSettings::default(),
            true,
        );
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        tx.set_account(sf::ACCOUNT, holder).unwrap();

        let mut tok = STObject::new();
        tok.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::MPToken.as_u16())
            .unwrap();
        tok.set_account(sf::ACCOUNT, holder).unwrap();
        tok.set_h192(sf::MPTOKEN_ISSUANCE_ID, xrpl_codec::Hash192(mpt_id))
            .unwrap();
        tok.set_u64(sf::MPT_AMOUNT, 50).unwrap();

        // Deleting an MPToken with non-zero balance without updating OutstandingAmount must fail.
        let mut inv = ValidMPTBalanceChanges::default();
        inv.visit_entry(true, Some(&tok), Some(&tok));
        assert!(
            !inv.finalize(&tx, TER::TesSuccess, 0, &view),
            "ValidMPTBalanceChanges must ignore `after` when `is_delete` is true"
        );
    }

    #[test]
    fn valid_vault_and_valid_loan_invariants_reconcile_balances() {
        let owner = AccountId([1u8; 20]);
        let vault_pseudo = AccountId([2u8; 20]);
        let broker_pseudo = AccountId([3u8; 20]);
        let vault_id = Hash256([0xA1; 32]);
        let broker_id = Hash256([0xB2; 32]);
        let loan_id = Hash256([0xC3; 32]);

        let view_enabled = OpenView::genesis(
            Rules::from_ids([
                feature_ids::ENFORCE_INVARIANTS,
                feature_ids::SINGLE_ASSET_VAULT,
                feature_ids::LENDING_PROTOCOL,
            ]),
            FeeSettings::default(),
            true,
        );
        let view_disabled = OpenView::genesis(
            Rules::from_ids([feature_ids::ENFORCE_INVARIANTS]),
            FeeSettings::default(),
            true,
        );

        let make_vault = |avail: i64, total: i64| {
            let mut s = STObject::new();
            s.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Vault.as_u16())
                .unwrap();
            s.set_account(sf::ACCOUNT, vault_pseudo).unwrap();
            s.set_account(sf::OWNER, owner).unwrap();
            s.set_issue(sf::ASSET, Issue::Xrp).unwrap();
            s.set_number(sf::ASSETS_AVAILABLE, xrpl_codec::STNumber::new(avail, 0))
                .unwrap();
            s.set_number(sf::ASSETS_TOTAL, xrpl_codec::STNumber::new(total, 0))
                .unwrap();
            s
        };

        let make_broker = |debt: i64, cover: i64| {
            let mut s = STObject::new();
            s.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::LoanBroker.as_u16())
                .unwrap();
            s.set_account(sf::ACCOUNT, broker_pseudo).unwrap();
            s.set_h256(sf::VAULT_ID, vault_id).unwrap();
            s.set_number(sf::DEBT_TOTAL, xrpl_codec::STNumber::new(debt, 0))
                .unwrap();
            s.set_number(sf::COVER_AVAILABLE, xrpl_codec::STNumber::new(cover, 0))
                .unwrap();
            s
        };

        let make_loan = |principal: i64| {
            let mut s = STObject::new();
            s.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Loan.as_u16())
                .unwrap();
            s.set_h256(sf::LOAN_BROKER_ID, broker_id).unwrap();
            s.set_u32(sf::PAYMENT_REMAINING, if principal > 0 { 1 } else { 0 })
                .unwrap();
            s.set_number(
                sf::PRINCIPAL_OUTSTANDING,
                xrpl_codec::STNumber::new(principal, 0),
            )
            .unwrap();
            s
        };

        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::VaultDeposit.as_u16())
            .unwrap();
        tx.set_account(sf::ACCOUNT, owner).unwrap();

        // 1. ValidVault: changing AssetsAvailable without moving pseudo-account XRP fails.
        let v_before = make_vault(100, 100);
        let v_after = make_vault(200, 200);
        let mut vv_bad = ValidVault::default();
        vv_bad.visit_entry_keyed(vault_id, false, Some(&v_before), Some(&v_after));
        assert!(!vv_bad.finalize(&tx, TER::TesSuccess, 0, &view_enabled));
        // Amendment-aware: passes when SINGLE_ASSET_VAULT is disabled.
        assert!(vv_bad.finalize(&tx, TER::TesSuccess, 0, &view_disabled));

        // 2. ValidVault: matching pseudo-account XRP delta passes.
        let p_before = create_account_root(vault_pseudo, 100, 1).unwrap();
        let p_after = create_account_root(vault_pseudo, 200, 1).unwrap();
        let mut vv_ok = ValidVault::default();
        vv_ok.visit_entry_keyed(vault_id, false, Some(&v_before), Some(&v_after));
        vv_ok.visit_entry_keyed(
            Keylet::account(&vault_pseudo).key,
            false,
            Some(&p_before),
            Some(&p_after),
        );
        assert!(vv_ok.finalize(&tx, TER::TesSuccess, 0, &view_enabled));

        // 2b. ValidVault: unequal legacy XRP AssetsTotal (+200) vs AssetsAvailable (+100) fails.
        let v_unequal = make_vault(200, 300);
        let mut vv_unequal = ValidVault::default();
        vv_unequal.visit_entry_keyed(vault_id, false, Some(&v_before), Some(&v_unequal));
        vv_unequal.visit_entry_keyed(
            Keylet::account(&vault_pseudo).key,
            false,
            Some(&p_before),
            Some(&p_after),
        );
        assert!(!vv_unequal.finalize(&tx, TER::TesSuccess, 0, &view_enabled));

        // 3. ValidLoan: changing Loan.PrincipalOutstanding without updating LoanBroker/Vault fails.
        let l_before = make_loan(500);
        let l_after = make_loan(300);
        let mut vl_bad = ValidLoan::default();
        vl_bad.visit_entry_keyed(loan_id, false, Some(&l_before), Some(&l_after));
        assert!(!vl_bad.finalize(&tx, TER::TesSuccess, 0, &view_enabled));
        // Amendment-aware: passes when LENDING_PROTOCOL is disabled.
        assert!(vl_bad.finalize(&tx, TER::TesSuccess, 0, &view_disabled));

        // 4. ValidLoan: changing LoanBroker.CoverAvailable without moving broker XRP fails.
        let b_before = make_broker(500, 100);
        let b_after = make_broker(500, 200);
        let mut vl_bad_cover = ValidLoan::default();
        vl_bad_cover.visit_entry_keyed(vault_id, false, Some(&v_before), Some(&v_before));
        vl_bad_cover.visit_entry_keyed(broker_id, false, Some(&b_before), Some(&b_after));
        assert!(!vl_bad_cover.finalize(&tx, TER::TesSuccess, 0, &view_enabled));

        // 5. ValidLoan: consistent Loan + LoanBroker + Vault update passes.
        let b_repay = make_broker(300, 100);
        let mut vl_ok = ValidLoan::default();
        vl_ok.visit_entry_keyed(loan_id, false, Some(&l_before), Some(&l_after));
        vl_ok.visit_entry_keyed(broker_id, false, Some(&b_before), Some(&b_repay));
        vl_ok.visit_entry_keyed(vault_id, false, Some(&v_before), Some(&v_after));
        assert!(vl_ok.finalize(&tx, TER::TesSuccess, 0, &view_enabled));

        // 6. ValidLoan: PaymentRemaining == 0 with non-zero PrincipalOutstanding fails.
        let mut l_bad_sched = make_loan(300);
        l_bad_sched.set_u32(sf::PAYMENT_REMAINING, 0).unwrap();
        let mut vl_bad_sched = ValidLoan::default();
        vl_bad_sched.visit_entry_keyed(loan_id, false, Some(&l_before), Some(&l_bad_sched));
        vl_bad_sched.visit_entry_keyed(broker_id, false, Some(&b_before), Some(&b_repay));
        vl_bad_sched.visit_entry_keyed(vault_id, false, Some(&v_before), Some(&v_after));
        assert!(!vl_bad_sched.finalize(&tx, TER::TesSuccess, 0, &view_enabled));
    }

    #[test]
    fn valid_mpt_transfer_checks_underlying_reference_holding_transferability() {
        use crate::flags::lsf_ripple_state::{LSF_HIGH_NO_RIPPLE, LSF_LOW_NO_RIPPLE};

        let mut rules_enforced = Rules::mainnet_defaults();
        rules_enforced.enable(feature_ids::SINGLE_ASSET_VAULT);
        rules_enforced.enable(feature_ids::MP_TOKENS_V1);
        rules_enforced.enable(feature_ids::FIX_CLEANUP3_2_0);
        rules_enforced.enable(feature_ids::FIX_CLEANUP3_4_0);

        let mut view = OpenView::genesis(rules_enforced, FeeSettings::default(), false);
        let iou_issuer = AccountId([1u8; 20]);
        let vault_pseudo = AccountId([2u8; 20]);
        let alice = AccountId([3u8; 20]);
        let bob = AccountId([4u8; 20]);
        let vault_id = Hash256([0xAA; 32]);
        let currency = xrpl_codec::Currency::from_iso("USD").unwrap();

        // IOU issuer WITHOUT LSF_DEFAULT_RIPPLE (so missing/NoRipple trustlines block transfer).
        let issuer_root = create_account_root(iou_issuer, 100_000_000, 1).unwrap();
        let mut pseudo_root = create_account_root(vault_pseudo, 0, 1).unwrap();
        pseudo_root.set_h256(sf::VAULT_ID, vault_id).unwrap();
        let alice_root = create_account_root(alice, 100_000_000, 1).unwrap();
        let bob_root = create_account_root(bob, 100_000_000, 1).unwrap();
        for (id, sle) in [
            (iou_issuer, issuer_root),
            (vault_pseudo, pseudo_root),
            (alice, alice_root),
            (bob, bob_root),
        ] {
            view.raw_insert(Keylet::account(&id).key, &sle).unwrap();
        }

        // Vault object pointing to USD(iou_issuer).
        let mut vault = STObject::new();
        vault
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Vault.as_u16())
            .unwrap();
        vault.set_account(sf::ACCOUNT, vault_pseudo).unwrap();
        vault
            .set_issue(
                sf::ASSET,
                Issue::Iou {
                    currency,
                    issuer: iou_issuer,
                },
            )
            .unwrap();
        view.raw_insert(vault_id, &vault).unwrap();

        let make_line = |holder: AccountId, issuer_no_ripple: bool| {
            let (low, high) = if holder < iou_issuer {
                (holder, iou_issuer)
            } else {
                (iou_issuer, holder)
            };
            let mut line = STObject::new();
            line.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
                .unwrap();
            let flag = if issuer_no_ripple {
                if iou_issuer > holder {
                    LSF_HIGH_NO_RIPPLE
                } else {
                    LSF_LOW_NO_RIPPLE
                }
            } else {
                0
            };
            line.set_u32(sf::FLAGS, flag).unwrap();
            line.set_amount(
                sf::LOW_LIMIT,
                STAmount::iou_from_u64(1000, 0, false, currency, low).unwrap(),
            )
            .unwrap();
            line.set_amount(
                sf::HIGH_LIMIT,
                STAmount::iou_from_u64(1000, 0, false, currency, high).unwrap(),
            )
            .unwrap();
            line.set_amount(
                sf::BALANCE,
                STAmount::iou_from_u64(0, 0, false, currency, iou_issuer).unwrap(),
            )
            .unwrap();
            line
        };

        let ref_holding_k = Keylet::ripple_state(&vault_pseudo, &iou_issuer, &currency).key;
        view.raw_insert(ref_holding_k, &make_line(vault_pseudo, true))
            .unwrap();
        let alice_line_k = Keylet::ripple_state(&alice, &iou_issuer, &currency).key;
        let bob_line_k = Keylet::ripple_state(&bob, &iou_issuer, &currency).key;
        view.raw_insert(alice_line_k, &make_line(alice, true))
            .unwrap();
        view.raw_insert(bob_line_k, &make_line(bob, true)).unwrap();

        let share_id = Keylet::make_mpt_id(1, &vault_pseudo);
        let iss_k = Keylet::mptoken_issuance(&share_id);
        let mut iss = STObject::new();
        iss.set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::MPTokenIssuance.as_u16(),
        )
        .unwrap();
        iss.set_account(sf::ISSUER, vault_pseudo).unwrap();
        iss.set_u32(sf::FLAGS, LSF_MPT_CAN_TRANSFER).unwrap();
        iss.set_h256(sf::REFERENCE_HOLDING, ref_holding_k).unwrap();
        view.raw_insert(iss_k.key, &iss).unwrap();

        let make_mpt = |holder: AccountId, amt: u64| {
            let mut t = STObject::new();
            t.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::MPToken.as_u16())
                .unwrap();
            t.set_account(sf::ACCOUNT, holder).unwrap();
            t.set_h192(sf::MPTOKEN_ISSUANCE_ID, xrpl_codec::Hash192(share_id))
                .unwrap();
            t.set_u64(sf::MPT_AMOUNT, amt).unwrap();
            t
        };

        let alice_before = make_mpt(alice, 100);
        let alice_after = make_mpt(alice, 60);
        let bob_before = make_mpt(bob, 0);
        let bob_after = make_mpt(bob, 40);
        let alice_mpt_k = Keylet::mptoken(&iss_k.key, &alice).key;
        let bob_mpt_k = Keylet::mptoken(&iss_k.key, &bob).key;
        view.raw_insert(alice_mpt_k, &alice_after).unwrap();
        view.raw_insert(bob_mpt_k, &bob_after).unwrap();

        let mut pay_tx = STObject::new();
        pay_tx
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        pay_tx.set_account(sf::ACCOUNT, alice).unwrap();

        let mut inv = ValidMPTTransfer::default();
        inv.visit_entry_keyed(alice_mpt_k, false, Some(&alice_before), Some(&alice_after));
        inv.visit_entry_keyed(bob_mpt_k, false, Some(&bob_before), Some(&bob_after));
        // Underlying IOU has NoRipple on both alice and bob -> invariant must FAIL.
        assert!(!inv.finalize(&pay_tx, TER::TesSuccess, 0, &view));

        // Once rippling is enabled on bob's trust line, underlying can_transfer succeeds -> PASS.
        view.raw_replace(bob_line_k, &make_line(bob, false))
            .unwrap();
        assert!(inv.finalize(&pay_tx, TER::TesSuccess, 0, &view));

        // Finding #8c: Multi-hop / multi-offer DEX with 2 senders x 2 receivers where real edges
        // (alice[NoRipple] -> bob[Ripple], carol[Ripple] -> dave[NoRipple]) are valid, while the
        // non-existent cross-edge (alice[NoRipple] -> dave[NoRipple]) would fail can_transfer.
        let carol = AccountId([5u8; 20]);
        let dave = AccountId([6u8; 20]);
        for id in [carol, dave] {
            view.raw_insert(
                Keylet::account(&id).key,
                &create_account_root(id, 100_000_000, 1).unwrap(),
            )
            .unwrap();
        }
        view.raw_insert(
            Keylet::ripple_state(&carol, &iou_issuer, &currency).key,
            &make_line(carol, false),
        )
        .unwrap();
        view.raw_insert(
            Keylet::ripple_state(&dave, &iou_issuer, &currency).key,
            &make_line(dave, true),
        )
        .unwrap();
        let carol_mpt_k = Keylet::mptoken(&iss_k.key, &carol).key;
        let dave_mpt_k = Keylet::mptoken(&iss_k.key, &dave).key;
        let carol_before = make_mpt(carol, 100);
        let carol_after = make_mpt(carol, 60);
        let dave_before = make_mpt(dave, 0);
        let dave_after = make_mpt(dave, 40);
        view.raw_insert(carol_mpt_k, &carol_after).unwrap();
        view.raw_insert(dave_mpt_k, &dave_after).unwrap();

        let mut multi_inv = ValidMPTTransfer::default();
        multi_inv.visit_entry_keyed(alice_mpt_k, false, Some(&alice_before), Some(&alice_after));
        multi_inv.visit_entry_keyed(bob_mpt_k, false, Some(&bob_before), Some(&bob_after));
        multi_inv.visit_entry_keyed(carol_mpt_k, false, Some(&carol_before), Some(&carol_after));
        multi_inv.visit_entry_keyed(dave_mpt_k, false, Some(&dave_before), Some(&dave_after));
        assert!(
            multi_inv.finalize(&pay_tx, TER::TesSuccess, 0, &view),
            "2x2 multi-hop transfer must not false-positive on non-existent cross-edges"
        );
    }
}
