//! XRPL post-apply transaction invariant checks (`EnforceInvariants`).
//!
//! Matches `rippled`'s `InvariantCheck.h/.cpp` and `InvariantRunner.h/.cpp`.

use tracing::error;
use xrpl_codec::{
    sf, LedgerEntryType, STAmount, STObject, TransactionType, K_MAX_MP_TOKEN_AMOUNT, K_MAX_NATIVE_N,
};
use xrpl_crypto::Hash256;

use crate::amendments::feature_ids;
use crate::flags::{
    LSF_DEFAULT_RIPPLE, LSF_DEPOSIT_AUTH, LSF_DISABLE_MASTER, LSF_HIGH_DEEP_FREEZE,
    LSF_HIGH_FREEZE, LSF_LOW_DEEP_FREEZE, LSF_LOW_FREEZE,
};
use crate::helpers::is_pseudo_account;
use crate::keylet::Keylet;
use crate::ter::TER;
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

/// Verifies `0 <= fee_drops < kInitialXrp` and `fee_drops <= tx.sfFee`.
#[derive(Default)]
pub struct TransactionFeeCheck;

impl InvariantCheck for TransactionFeeCheck {
    fn visit_entry(&mut self, _: bool, _: Option<&STObject>, _: Option<&STObject>) {}

    fn finalize(&mut self, tx: &STObject, _: TER, fee_drops: u64, _: &dyn ReadView) -> bool {
        if fee_drops >= K_MAX_NATIVE_N {
            error!("Invariant failed: fee_drops {fee_drops} >= K_MAX_NATIVE_N");
            return false;
        }
        let Some(STAmount::Xrp { drops, negative }) = tx.get_amount(&sf::FEE) else {
            error!("Invariant failed: tx Fee is missing or non-XRP");
            return false;
        };
        if negative || fee_drops > drops {
            error!("Invariant failed: fee_drops {fee_drops} exceeds tx Fee {drops}");
            return false;
        }
        true
    }
}

// ----------------------------------------------------------------------------
// 2. XRPNotCreated
// ----------------------------------------------------------------------------

/// Verifies net XRP drops across `AccountRoot`, `PayChannel`, `Escrow`, and `Sponsorship`
/// equals `-fee_drops` (`XRPNotCreated` in `InvariantCheck.cpp`).
#[derive(Default)]
pub struct XRPNotCreated {
    drops_delta: i128,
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
                    if let Some(STAmount::Xrp { drops, negative }) = b.get_amount(&sf::BALANCE) {
                        let v = i128::from(drops) * if negative { -1 } else { 1 };
                        self.drops_delta -= v;
                    }
                }
                Some(LedgerEntryType::PayChannel) => {
                    if let (Some(amt), Some(bal)) =
                        (b.get_amount(&sf::AMOUNT), b.get_amount(&sf::BALANCE))
                    {
                        if let Ok(STAmount::Xrp { drops, negative }) = amt.sub(&bal) {
                            let v = i128::from(drops) * if negative { -1 } else { 1 };
                            self.drops_delta -= v;
                        }
                    }
                }
                Some(LedgerEntryType::Escrow) => {
                    if let Some(STAmount::Xrp { drops, negative }) = b.get_amount(&sf::AMOUNT) {
                        let v = i128::from(drops) * if negative { -1 } else { 1 };
                        self.drops_delta -= v;
                    }
                }
                Some(LedgerEntryType::Sponsorship) => {
                    if let Some(STAmount::Xrp { drops, negative }) = b.get_amount(&sf::FEE_AMOUNT) {
                        let v = i128::from(drops) * if negative { -1 } else { 1 };
                        self.drops_delta -= v;
                    }
                }
                _ => {}
            }
        }

        if let Some(a) = after {
            match sle_type(a) {
                Some(LedgerEntryType::AccountRoot) => {
                    if let Some(STAmount::Xrp { drops, negative }) = a.get_amount(&sf::BALANCE) {
                        let v = i128::from(drops) * if negative { -1 } else { 1 };
                        self.drops_delta += v;
                    }
                }
                Some(LedgerEntryType::PayChannel) if !is_delete => {
                    if let (Some(amt), Some(bal)) =
                        (a.get_amount(&sf::AMOUNT), a.get_amount(&sf::BALANCE))
                    {
                        if let Ok(STAmount::Xrp { drops, negative }) = amt.sub(&bal) {
                            let v = i128::from(drops) * if negative { -1 } else { 1 };
                            self.drops_delta += v;
                        }
                    }
                }
                Some(LedgerEntryType::Escrow) if !is_delete => {
                    if let Some(STAmount::Xrp { drops, negative }) = a.get_amount(&sf::AMOUNT) {
                        let v = i128::from(drops) * if negative { -1 } else { 1 };
                        self.drops_delta += v;
                    }
                }
                Some(LedgerEntryType::Sponsorship) if !is_delete => {
                    if let Some(STAmount::Xrp { drops, negative }) = a.get_amount(&sf::FEE_AMOUNT) {
                        let v = i128::from(drops) * if negative { -1 } else { 1 };
                        self.drops_delta += v;
                    }
                }
                _ => {}
            }
        }
    }

    fn finalize(&mut self, _: &STObject, _: TER, fee_drops: u64, _: &dyn ReadView) -> bool {
        if self.drops_delta > 0 {
            error!(
                "Invariant failed: XRP net change was positive: {}",
                self.drops_delta
            );
            return false;
        }
        if -self.drops_delta != i128::from(fee_drops) {
            error!(
                "Invariant failed: XRP net change {} doesn't match fee {}",
                self.drops_delta, fee_drops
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
    fn visit_entry(&mut self, _: bool, _: Option<&STObject>, after: Option<&STObject>) {
        let Some(a) = after else {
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
    fn visit_entry(&mut self, _: bool, _: Option<&STObject>, after: Option<&STObject>) {
        let Some(a) = after else {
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

/// Verifies no `Offer` has negative `TakerPays`/`TakerGets` or both native XRP.
#[derive(Default)]
pub struct NoBadOffers {
    bad: bool,
}

impl NoBadOffers {
    fn is_bad(sle: &STObject) -> bool {
        let (Some(pays), Some(gets)) = (
            sle.get_amount(&sf::TAKER_PAYS),
            sle.get_amount(&sf::TAKER_GETS),
        ) else {
            return true;
        };
        pays.is_negative() || gets.is_negative() || (pays.is_native() && gets.is_native())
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
        match amt {
            STAmount::Xrp { drops, negative } => negative || drops == 0 || drops >= K_MAX_NATIVE_N,
            STAmount::Iou {
                value, currency, ..
            } => value.is_zero() || value.negative || currency.is_bad_currency(),
            STAmount::Mpt {
                value, negative, ..
            } => negative || value == 0 || value > K_MAX_MP_TOKEN_AMOUNT,
        }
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
        let tt = tx_type(tx);
        let must_delete = matches!(
            tt,
            Some(TransactionType::AccountDelete) | Some(TransactionType::AMMDelete)
        );
        let may_delete = matches!(
            tt,
            Some(TransactionType::AMMWithdraw) | Some(TransactionType::AMMClawback)
        );

        if must_delete && result.is_tes_success() {
            return self.accounts_deleted == 1;
        }
        if may_delete && result.is_tes_success() && self.accounts_deleted == 1 {
            return true;
        }
        if self.accounts_deleted == 0 {
            return true;
        }
        error!(
            "Invariant failed: {} account root(s) deleted illegally",
            self.accounts_deleted
        );
        false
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
    fn visit_entry(&mut self, _: bool, before: Option<&STObject>, after: Option<&STObject>) {
        if before.is_none() {
            if let Some(a) = after {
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

/// Returns the failure `TER` (`TecInvariantFailed` on first pass, `TefInvariantFailed` on second).
#[must_use]
pub const fn fail_invariant_check(result: TER) -> TER {
    match result {
        TER::TecInvariantFailed | TER::TefInvariantFailed => TER::TefInvariantFailed,
        _ => TER::TecInvariantFailed,
    }
}

/// Runs all 11 protocol invariants (and optional `tx_check` when `scope == InvariantScope::Full`)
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

    sandbox.visit_changes(|_key, is_delete, before, after| {
        if scope == InvariantScope::Full {
            if let Some(ref mut tc) = tx_check {
                tc.visit_entry(is_delete, before, after);
            }
        }
        c1.visit_entry(is_delete, before, after);
        c2.visit_entry(is_delete, before, after);
        c3.visit_entry(is_delete, before, after);
        c4.visit_entry(is_delete, before, after);
        c5.visit_entry(is_delete, before, after);
        c6.visit_entry(is_delete, before, after);
        c7.visit_entry(is_delete, before, after);
        c8.visit_entry(is_delete, before, after);
        c9.visit_entry(is_delete, before, after);
        c10.visit_entry(is_delete, before, after);
        c11.visit_entry(is_delete, before, after);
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
    let results = [
        c1.finalize(tx, ter, fee_drops, sandbox),
        c2.finalize(tx, ter, fee_drops, sandbox),
        c3.finalize(tx, ter, fee_drops, sandbox),
        c4.finalize(tx, ter, fee_drops, sandbox),
        c5.finalize(tx, ter, fee_drops, sandbox),
        c6.finalize(tx, ter, fee_drops, sandbox),
        c7.finalize(tx, ter, fee_drops, sandbox),
        c8.finalize(tx, ter, fee_drops, sandbox),
        c9.finalize(tx, ter, fee_drops, sandbox),
        c10.finalize(tx, ter, fee_drops, sandbox),
        c11.finalize(tx, ter, fee_drops, sandbox),
    ];

    if results.iter().any(|&ok| !ok) {
        all_ok = false;
    }

    if all_ok {
        ter
    } else if scope == InvariantScope::ProtocolOnly {
        TER::TefInvariantFailed
    } else {
        fail_invariant_check(ter)
    }
}
