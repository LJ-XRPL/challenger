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
    MPTokenAuthorize, MPTokenIssuanceCreate, MPTokenIssuanceDestroy, MPTokenIssuanceSet,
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
pub use transaction_proposal::{TransactionProposalCancel, TransactionProposalCreate};
pub use trust_set::TrustSet;
pub use vault::{VaultClawback, VaultCreate, VaultDelete, VaultDeposit, VaultSet, VaultWithdraw};

use xrpl_codec::{sf, transaction_id, CodecError, STObject, TransactionType};
use xrpl_crypto::Hash256;

use crate::amendments::Rules;
use crate::error::TxEngineError;
use crate::fees::LoadFeeTrack;
use crate::flags::{ApplyFlags, TF_ALL_OR_NOTHING, TF_ONLY_ONE, TF_UNTIL_FAILURE};
use crate::ter::TER;
use crate::transactor::{
    apply_with_transactor_with_batch, default_base_fee, run_preflight, PreclaimContext,
    PreflightContext, Transactor,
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
    let Some(raw_tt) = tx.get_u16(&sf::TRANSACTION_TYPE) else {
        return TER::TemMalformed;
    };
    let Some(tt) = TransactionType::from_u16(raw_tt) else {
        return TER::TemUnknown;
    };
    let Some(transactor) = transactor_for(tt) else {
        return TER::TemDisabled;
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
    let Some(transactor) = tx
        .get_u16(&sf::TRANSACTION_TYPE)
        .and_then(TransactionType::from_u16)
        .and_then(transactor_for)
    else {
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
    let Some(raw_tt) = tx.get_u16(&sf::TRANSACTION_TYPE) else {
        return Ok(ApplyResult {
            ter: TER::TemMalformed,
            applied: false,
            meta: None,
            tx_id,
        });
    };
    let Some(tt) = TransactionType::from_u16(raw_tt) else {
        return Ok(ApplyResult {
            ter: TER::TemUnknown,
            applied: false,
            meta: None,
            tx_id,
        });
    };
    let Some(transactor) = transactor_for(tt) else {
        return Ok(ApplyResult {
            ter: TER::TemDisabled,
            applied: false,
            meta: None,
            tx_id,
        });
    };
    apply_with_transactor_with_batch(
        transactor,
        view,
        tx,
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
    apply_batch_transactions_with_flags(
        view,
        batch_tx,
        ApplyFlags::NONE,
        load_fee_track,
        network_id,
    )
}

fn apply_batch_transactions_with_flags(
    view: &mut OpenView,
    batch_tx: &STObject,
    _outer_flags: ApplyFlags,
    load_fee_track: Option<&LoadFeeTrack>,
    network_id: Option<u32>,
) -> Result<bool, TxEngineError> {
    let Some(raw_txs) = batch_tx.get_array(&sf::RAW_TRANSACTIONS) else {
        return Ok(false);
    };
    if raw_txs.is_empty() {
        return Ok(false);
    }
    let parent_batch_id = transaction_id(batch_tx)?;
    let mode = batch_tx.get_u32(&sf::FLAGS).unwrap_or(0);

    let read_tracker = view.read_tracker();
    view.flush_state()?;
    let mut whole_batch_view = OpenView::from_maps(
        view.header().clone(),
        view.state_map().snapshot(),
        view.tx_map().snapshot(),
        view.rules().clone(),
        *view.fees(),
        view.is_open(),
    );
    whole_batch_view.set_read_tracker(read_tracker.clone());

    let mut applied: usize = 0;
    for (wrapper, inner_tx) in raw_txs.iter() {
        if *wrapper != sf::RAW_TRANSACTION {
            continue;
        }
        let mut per_tx_view = OpenView::from_maps(
            whole_batch_view.header().clone(),
            whole_batch_view.state_map().snapshot(),
            whole_batch_view.tx_map().snapshot(),
            whole_batch_view.rules().clone(),
            *whole_batch_view.fees(),
            whole_batch_view.is_open(),
        );
        per_tx_view.set_read_tracker(read_tracker.clone());
        let result = apply_inner_batch_tx(
            &mut per_tx_view,
            inner_tx,
            ApplyFlags::BATCH,
            load_fee_track,
            network_id,
            parent_batch_id,
        )?;
        if result.applied && (result.ter.is_tes_success() || result.ter.is_tec_claim()) {
            whole_batch_view = per_tx_view;
            applied += 1;
        }

        if !result.ter.is_tes_success() {
            if (mode & TF_ALL_OR_NOTHING) != 0 {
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
        *view = whole_batch_view;
        Ok(true)
    } else {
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
    /// Creates a new `TransactionEngine` with default fee tracking and no `NetworkID` enforcement.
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
        let Some(raw_tt) = tx.get_u16(&sf::TRANSACTION_TYPE) else {
            return Ok(ApplyResult {
                ter: TER::TemMalformed,
                applied: false,
                meta: None,
                tx_id,
            });
        };

        let track = self.load_fee_track.as_ref();

        let Some(tt) = TransactionType::from_u16(raw_tt) else {
            return Ok(ApplyResult {
                ter: TER::TemUnknown,
                applied: false,
                meta: None,
                tx_id,
            });
        };

        let Some(transactor) = transactor_for(tt) else {
            return Ok(ApplyResult {
                ter: TER::TemDisabled,
                applied: false,
                meta: None,
                tx_id,
            });
        };

        let res = crate::transactor::apply_with_transactor_precomputed(
            transactor,
            view,
            tx,
            tx_id,
            raw_tx,
            flags,
            track,
            self.network_id,
            None,
        );
        match res {
            Ok(outcome) => {
                if outcome.applied && outcome.ter.is_tes_success() && tt == TransactionType::Batch {
                    let _ = apply_batch_transactions_with_flags(
                        view,
                        tx,
                        flags,
                        track,
                        self.network_id,
                    )?;
                }
                Ok(outcome)
            }
            Err(TxEngineError::Codec(CodecError::AmountOverflow | CodecError::DivisionByZero)) => {
                Ok(ApplyResult {
                    ter: TER::TefException,
                    applied: false,
                    meta: None,
                    tx_id,
                })
            }
            Err(err) => Err(err),
        }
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
