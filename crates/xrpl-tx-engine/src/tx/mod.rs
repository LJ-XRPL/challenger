//! XRPL transaction transactors and unified dispatch engine.
//!
//! Declares 62 wired XRPL transaction types and exposes [`TransactionEngine`],
//! [`apply_transaction`], and batch/delegation dispatch helpers.

pub mod account_delete;
pub mod account_set;
pub mod amm;
pub mod amm_math;
pub mod batch;
pub mod change;
pub mod check;
pub mod clawback;
pub mod confidential;
pub mod credential;
pub mod delegate;
pub mod deposit_preauth;
pub mod did;
pub mod escrow;
pub mod flow;
pub mod ledger_state_fix;
pub mod lending;
pub mod lending_assets;
pub mod lending_cover;
pub mod lending_manage;
pub mod lending_pay;
pub mod lending_set;
#[cfg(test)]
mod lending_tests;
pub mod mptoken;
pub mod nftoken;
pub mod offer;
pub mod oracle;
pub mod paychan;
pub mod payment;
pub mod permissioned_domain;
pub mod pseudo;
pub mod set_regular_key;
pub mod signer_list_set;
pub mod sponsor;
pub mod ticket_create;
pub mod transaction_proposal;
pub mod trust_set;
pub mod vault;

pub use account_delete::AccountDelete;
pub use account_set::AccountSet;
pub use amm::{AMMBid, AMMClawback, AMMCreate, AMMDelete, AMMDeposit, AMMVote, AMMWithdraw};
pub use batch::Batch;
pub use change::{build_enable_amendment_pseudo_tx, is_pseudo_tx, Change};
pub use check::{CheckCancel, CheckCash, CheckCreate};
pub use clawback::Clawback;
pub use confidential::{
    ConfidentialMPTClawback, ConfidentialMPTConvert, ConfidentialMPTConvertBack,
    ConfidentialMPTHolderKeyUpdate, ConfidentialMPTMergeInbox, ConfidentialMPTMirrorUpdate,
    ConfidentialMPTSend,
};
pub use credential::{CredentialAccept, CredentialCreate, CredentialDelete};
pub use delegate::DelegateSet;
pub use deposit_preauth::DepositPreauth;
pub use did::{DIDDelete, DIDSet};
pub use escrow::{EscrowCancel, EscrowCreate, EscrowFinish};
pub use ledger_state_fix::LedgerStateFix;
pub use lending::LoanBrokerSet;
pub use lending_pay::LoanPay;
pub use lending_set::LoanSet;
pub use mptoken::{
    next_mptoken_key_epoch, MPTokenAuthorize, MPTokenIssuanceCreate, MPTokenIssuanceDestroy,
    MPTokenIssuanceSet,
};
pub use nftoken::{
    NFTokenAcceptOffer, NFTokenBurn, NFTokenCancelOffer, NFTokenCreateOffer, NFTokenMint,
    NFTokenModify,
};
pub use offer::{OfferCancel, OfferCreate};
pub use oracle::{OracleDelete, OracleSet};
pub use paychan::{PaymentChannelClaim, PaymentChannelCreate, PaymentChannelFund};
pub use payment::Payment;
pub use permissioned_domain::{PermissionedDomainDelete, PermissionedDomainSet};
pub use pseudo::{is_flag_ledger, update_negative_unl, SetFee, UNLModify};
pub use set_regular_key::SetRegularKey;
pub use signer_list_set::SignerListSet;
pub use sponsor::{SponsorshipSet, SponsorshipTransfer};
pub use ticket_create::TicketCreate;
pub use transaction_proposal::{
    proposal_owner_count, proposal_owner_count_for_tx_type, TransactionProposalCancel,
    TransactionProposalCreate,
};
pub use trust_set::TrustSet;
pub use vault::{VaultClawback, VaultCreate, VaultDelete, VaultDeposit, VaultSet, VaultWithdraw};

use xrpl_codec::{sf, transaction_id, STObject, TransactionType};
use xrpl_crypto::Hash256;

use crate::amendments::{feature_ids, Rules};
use crate::error::TxEngineError;
use crate::fees::LoadFeeTrack;
use crate::flags::{ApplyFlags, TF_ALL_OR_NOTHING, TF_ONLY_ONE, TF_UNTIL_FAILURE};
use crate::ter::TER;
use crate::transactor::{
    default_base_fee, run_preflight, PreclaimContext, PreflightContext, Transactor,
};
pub use crate::transactor::{get_initiator, is_delegable_tx, permission_for_tx};
use crate::view::{ApplyResult, OpenView, ReadView};

/// Resolves a `TransactionType` to its concrete [`Transactor`] implementation.
#[must_use]
pub fn transactor_for(tt: TransactionType) -> Option<&'static dyn Transactor> {
    match tt {
        TransactionType::Payment => Some(&Payment),
        TransactionType::EscrowCreate => Some(&EscrowCreate),
        TransactionType::EscrowFinish => Some(&EscrowFinish),
        TransactionType::AccountSet => Some(&AccountSet),
        TransactionType::EscrowCancel => Some(&EscrowCancel),
        TransactionType::SetRegularKey => Some(&SetRegularKey),
        TransactionType::OfferCreate => Some(&OfferCreate),
        TransactionType::OfferCancel => Some(&OfferCancel),
        TransactionType::TicketCreate => Some(&TicketCreate),
        TransactionType::SignerListSet => Some(&SignerListSet),
        TransactionType::PaymentChannelCreate => Some(&PaymentChannelCreate),
        TransactionType::PaymentChannelFund => Some(&PaymentChannelFund),
        TransactionType::PaymentChannelClaim => Some(&PaymentChannelClaim),
        TransactionType::CheckCreate => Some(&CheckCreate),
        TransactionType::CheckCash => Some(&CheckCash),
        TransactionType::CheckCancel => Some(&CheckCancel),
        TransactionType::DepositPreauth => Some(&DepositPreauth),
        TransactionType::TrustSet => Some(&TrustSet),
        TransactionType::AccountDelete => Some(&AccountDelete),
        TransactionType::NFTokenMint => Some(&NFTokenMint),
        TransactionType::NFTokenBurn => Some(&NFTokenBurn),
        TransactionType::NFTokenCreateOffer => Some(&NFTokenCreateOffer),
        TransactionType::NFTokenCancelOffer => Some(&NFTokenCancelOffer),
        TransactionType::NFTokenAcceptOffer => Some(&NFTokenAcceptOffer),
        TransactionType::Clawback => Some(&Clawback),
        TransactionType::AMMClawback => Some(&AMMClawback),
        TransactionType::AMMCreate => Some(&AMMCreate),
        TransactionType::AMMDeposit => Some(&AMMDeposit),
        TransactionType::AMMWithdraw => Some(&AMMWithdraw),
        TransactionType::AMMVote => Some(&AMMVote),
        TransactionType::AMMBid => Some(&AMMBid),
        TransactionType::AMMDelete => Some(&AMMDelete),
        TransactionType::DIDSet => Some(&DIDSet),
        TransactionType::DIDDelete => Some(&DIDDelete),
        TransactionType::OracleSet => Some(&OracleSet),
        TransactionType::OracleDelete => Some(&OracleDelete),
        TransactionType::MPTokenIssuanceCreate => Some(&MPTokenIssuanceCreate),
        TransactionType::MPTokenIssuanceDestroy => Some(&MPTokenIssuanceDestroy),
        TransactionType::MPTokenIssuanceSet => Some(&MPTokenIssuanceSet),
        TransactionType::MPTokenAuthorize => Some(&MPTokenAuthorize),
        TransactionType::CredentialCreate => Some(&CredentialCreate),
        TransactionType::CredentialAccept => Some(&CredentialAccept),
        TransactionType::CredentialDelete => Some(&CredentialDelete),
        TransactionType::NFTokenModify => Some(&NFTokenModify),
        TransactionType::PermissionedDomainSet => Some(&PermissionedDomainSet),
        TransactionType::PermissionedDomainDelete => Some(&PermissionedDomainDelete),
        TransactionType::DelegateSet => Some(&DelegateSet),
        TransactionType::LedgerStateFix => Some(&LedgerStateFix),
        TransactionType::VaultCreate => Some(&VaultCreate),
        TransactionType::VaultSet => Some(&VaultSet),
        TransactionType::VaultDelete => Some(&VaultDelete),
        TransactionType::VaultDeposit => Some(&VaultDeposit),
        TransactionType::VaultWithdraw => Some(&VaultWithdraw),
        TransactionType::VaultClawback => Some(&VaultClawback),
        TransactionType::LoanBrokerSet => Some(&LoanBrokerSet),
        TransactionType::LoanDelete => Some(&lending::LoanDelete),
        TransactionType::LoanBrokerCoverDeposit => Some(&lending_cover::LoanBrokerCoverDeposit),
        TransactionType::LoanBrokerCoverWithdraw => Some(&lending_cover::LoanBrokerCoverWithdraw),
        TransactionType::LoanBrokerCoverClawback => Some(&lending_cover::LoanBrokerCoverClawback),
        TransactionType::LoanBrokerDelete => Some(&lending_cover::LoanBrokerDelete),
        TransactionType::LoanManage => Some(&lending_manage::LoanManage),
        TransactionType::LoanSet => Some(&LoanSet),
        TransactionType::LoanPay => Some(&LoanPay),
        TransactionType::SponsorshipSet => Some(&SponsorshipSet),
        TransactionType::SponsorshipTransfer => Some(&SponsorshipTransfer),
        TransactionType::TransactionProposalCancel => Some(&TransactionProposalCancel),
        TransactionType::TransactionProposalCreate => Some(&TransactionProposalCreate),
        TransactionType::Batch => Some(&Batch),
        TransactionType::EnableAmendment => Some(&Change),
        TransactionType::SetFee => Some(&SetFee),
        TransactionType::UNLModify => Some(&UNLModify),
        TransactionType::ConfidentialMPTConvert => Some(&ConfidentialMPTConvert),
        TransactionType::ConfidentialMPTConvertBack => Some(&ConfidentialMPTConvertBack),
        TransactionType::ConfidentialMPTClawback => Some(&ConfidentialMPTClawback),
        TransactionType::ConfidentialMPTSend => Some(&ConfidentialMPTSend),
        TransactionType::ConfidentialMPTMergeInbox => Some(&ConfidentialMPTMergeInbox),
        TransactionType::ConfidentialMPTMirrorUpdate => Some(&ConfidentialMPTMirrorUpdate),
        TransactionType::ConfidentialMPTHolderKeyUpdate => Some(&ConfidentialMPTHolderKeyUpdate),
        _ => None,
    }
}

fn resolve_transactor(tx: &STObject) -> Result<&'static dyn Transactor, TER> {
    let raw_tt = tx.get_u16(&sf::TRANSACTION_TYPE).ok_or(TER::TemMalformed)?;
    let tt = TransactionType::from_u16(raw_tt).ok_or(TER::TemUnknown)?;
    transactor_for(tt).ok_or(TER::TemDisabled)
}

/// Runs stateless preflight for any wired transaction (used e.g. by `Batch` inner validation).
#[must_use]
pub fn preflight_tx(
    rules: &Rules,
    tx: &STObject,
    flags: ApplyFlags,
    network_id: Option<u32>,
    parent_batch_id: Option<Hash256>,
) -> TER {
    let Ok(tx_id) = transaction_id(tx) else {
        return TER::TemMalformed;
    };
    let transactor = match resolve_transactor(tx) {
        Ok(t) => t,
        Err(ter) => return ter,
    };
    let ctx = PreflightContext {
        tx,
        tx_id,
        rules,
        flags,
        network_id,
        parent_batch_id,
    };
    run_preflight(transactor, &ctx)
}

/// Computes the unscaled base fee for any wired transaction (used e.g. by `Batch::calculate_base_fee`).
#[must_use]
pub fn calculate_base_fee_tx(
    view: &dyn ReadView,
    tx: &STObject,
    flags: ApplyFlags,
    parent_batch_id: Option<Hash256>,
) -> u64 {
    let tx_id = transaction_id(tx).unwrap_or_default();
    let Ok(transactor) = resolve_transactor(tx) else {
        return default_base_fee(view, tx);
    };
    let ctx = PreclaimContext {
        view,
        tx,
        tx_id,
        flags,
        parent_batch_id,
    };
    transactor.calculate_base_fee(&ctx)
}

/// Applies a single inner `Batch` transaction against `view` with `ApplyFlags::BATCH` and `parent_batch_id`.
pub fn apply_inner_batch_tx(
    view: &mut OpenView,
    tx: &STObject,
    flags: ApplyFlags,
    load_fee_track: Option<&LoadFeeTrack>,
    network_id: Option<u32>,
    parent_batch_id: Hash256,
) -> Result<ApplyResult, TxEngineError> {
    let tx_id = transaction_id(tx)?;
    let transactor = match resolve_transactor(tx) {
        Ok(t) => t,
        Err(ter) => {
            return Ok(ApplyResult {
                ter,
                applied: false,
                meta: None,
                tx_id,
            });
        }
    };
    crate::transactor::apply_with_transactor_precomputed(
        transactor,
        view,
        tx,
        tx_id,
        None,
        flags | ApplyFlags::BATCH,
        load_fee_track,
        network_id,
        Some(parent_batch_id),
    )
}

/// Executes all inner transactions of a committed outer `Batch` transaction (`applyBatchTransactions`).
///
/// Isolates inner mutations in a `wholeBatchView` and per-transaction `perTxBatchView`, committing
/// only according to the batch mode flags (`tfAllOrNothing`, `tfOnlyOne`, `tfUntilFailure`, `tfIndependent`).
pub fn apply_batch_transactions(
    view: &mut OpenView,
    batch_tx: &STObject,
    load_fee_track: Option<&LoadFeeTrack>,
    network_id: Option<u32>,
) -> Result<bool, TxEngineError> {
    let parent_batch_id = transaction_id(batch_tx)?;
    apply_batch_transactions_with_flags(
        view,
        batch_tx,
        parent_batch_id,
        ApplyFlags::NONE,
        load_fee_track,
        network_id,
    )
}

fn apply_batch_transactions_with_flags(
    view: &mut OpenView,
    batch_tx: &STObject,
    parent_batch_id: Hash256,
    outer_flags: ApplyFlags,
    load_fee_track: Option<&LoadFeeTrack>,
    network_id: Option<u32>,
) -> Result<bool, TxEngineError> {
    let Some(raw_txs) = batch_tx.get_array(&sf::RAW_TRANSACTIONS) else {
        return Ok(false);
    };
    if raw_txs.is_empty() {
        return Ok(false);
    }
    let mode = batch_tx.get_u32(&sf::FLAGS).unwrap_or(0);
    // Match `rippled::applyBatchTransactions` (`apply.cpp:218`): inner batch transactions
    // receive ONLY `ApplyFlags::BATCH` (never outer `RETRY`, `FAIL_HARD`, or `UNLIMITED`).
    let _ = outer_flags;
    let inner_flags = ApplyFlags::BATCH;

    // Mirror `rippled`'s `OpenView(kBatchView, view)` layered views via O(1) move-based
    // layers instead of `view.clone()`, eliminating O(N^2) full-ledger cloning on Batch-heavy
    // ledgers while keeping rollback 100% atomic (parent layers are never mutated).
    view.push_layer();

    let mut applied: usize = 0;
    for (wrapper, inner_tx) in raw_txs.iter() {
        if view.rules().enabled(&feature_ids::FIX_BATCH_V1_2) && *wrapper != sf::RAW_TRANSACTION {
            view.discard_layer();
            return Ok(false);
        }
        view.push_layer();
        let result = match apply_inner_batch_tx(
            view,
            inner_tx,
            inner_flags,
            load_fee_track,
            network_id,
            parent_batch_id,
        ) {
            Ok(r) => r,
            Err(e) => {
                view.discard_layer();
                view.discard_layer();
                return Err(e);
            }
        };
        if result.applied && (result.ter.is_tes_success() || result.ter.is_tec_claim()) {
            if let Err(e) = view.commit_layer() {
                view.discard_layer();
                return Err(e);
            }
            applied += 1;
        } else {
            view.discard_layer();
        }

        if !result.ter.is_tes_success() {
            if (mode & TF_ALL_OR_NOTHING) != 0 {
                view.discard_layer();
                return Ok(false);
            }
            if (mode & TF_UNTIL_FAILURE) != 0 {
                break;
            }
        } else if (mode & TF_ONLY_ONE) != 0 {
            break;
        }
    }

    if applied != 0 {
        view.commit_layer()?;
        Ok(true)
    } else {
        view.discard_layer();
        Ok(false)
    }
}

/// Configurable XRPL transaction execution engine (`TransactionEngine`).
#[derive(Debug, Clone, Default)]
pub struct TransactionEngine {
    load_fee_track: Option<LoadFeeTrack>,
    network_id: Option<u32>,
}

impl TransactionEngine {
    /// Creates a new `TransactionEngine` with default fee tracking and Mainnet (`NetworkID = 0`) replay protection.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            load_fee_track: None,
            network_id: None,
        }
    }

    /// Configures a [`LoadFeeTrack`] for open-ledger load-scaled fee enforcement.
    #[must_use]
    pub fn with_load_fee_track(mut self, track: LoadFeeTrack) -> Self {
        self.load_fee_track = Some(track);
        self
    }

    /// Configures a local `NetworkID` for replay-protection checks (`preflight0`).
    #[must_use]
    pub const fn with_network_id(mut self, network_id: u32) -> Self {
        self.network_id = Some(network_id);
        self
    }

    /// Dispatches and executes `tx` against `view` using this engine's configuration.
    pub fn apply(
        &self,
        view: &mut OpenView,
        tx: &STObject,
        flags: ApplyFlags,
    ) -> Result<ApplyResult, TxEngineError> {
        let tx_id = transaction_id(tx)?;
        self.apply_precomputed(view, tx, tx_id, None, flags)
    }

    /// Execute admission checks and application, then discard all ledger writes.
    pub fn probe(
        &self,
        view: &mut OpenView,
        tx: &STObject,
        flags: ApplyFlags,
    ) -> Result<ApplyResult, TxEngineError> {
        view.stage_transaction(true, |v| self.apply(v, tx, flags))
    }

    /// Applies `tx` using a precomputed `tx_id` and optional canonical wire bytes `raw_tx`,
    /// avoiding redundant serialization and SHA-512Half hashing during ledger close.
    pub fn apply_precomputed(
        &self,
        view: &mut OpenView,
        tx: &STObject,
        tx_id: Hash256,
        raw_tx: Option<&[u8]>,
        flags: ApplyFlags,
    ) -> Result<ApplyResult, TxEngineError> {
        let transactor = match resolve_transactor(tx) {
            Ok(t) => t,
            Err(ter) => {
                return Ok(ApplyResult {
                    ter,
                    applied: false,
                    meta: None,
                    tx_id,
                });
            }
        };

        let track = self.load_fee_track.as_ref();
        let is_batch = tx.get_u16(&sf::TRANSACTION_TYPE) == Some(TransactionType::Batch as u16);
        let apply_outer = |target: &mut OpenView| {
            crate::transactor::apply_with_transactor_precomputed(
                transactor,
                target,
                tx,
                tx_id,
                raw_tx,
                flags,
                track,
                self.network_id,
                None,
            )
        };
        if !is_batch {
            return apply_outer(view);
        }
        view.stage_transaction(false, |target| {
            let outcome = apply_outer(target)?;
            if outcome.applied && outcome.ter.is_tes_success() {
                // A failed Batch mode still charges the outer fee. Only engine
                // errors roll back the outer transaction along with its children.
                apply_batch_transactions_with_flags(
                    target,
                    tx,
                    tx_id,
                    flags,
                    track,
                    self.network_id,
                )?;
            }
            Ok(outcome)
        })
    }
}

/// Unified entry point applying `tx` against `view` with default [`TransactionEngine`] settings.
pub fn apply_transaction(
    view: &mut OpenView,
    tx: STObject,
    flags: ApplyFlags,
) -> Result<ApplyResult, TxEngineError> {
    TransactionEngine::new().apply(view, &tx, flags)
}
