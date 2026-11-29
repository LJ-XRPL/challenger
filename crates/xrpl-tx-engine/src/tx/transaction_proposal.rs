//! On-Chain Cosigner (`featureCosign`) proposal transactors.
//!
//! `TransactionProposalCancel` (`ttTRANSACTION_PROPOSAL_CANCEL = 94`) matches `rippled`'s
//! `src/libxrpl/tx/transactors/proposal/TransactionProposalCancel.cpp` and the
//! `isTerminal` / `deleteProposal` helpers in `src/libxrpl/ledger/helpers/ProposalHelpers.cpp`.
//!
//! `TransactionProposalCreate` uses the engine's stateless preflight for the unsigned payload;
//! it does not reproduce rippled's transaction-format template checks.

use xrpl_codec::{sf, LedgerEntryType, STObject, TransactionType};
use xrpl_crypto::Hash256;

use crate::amendments::feature_ids;
use crate::directory::{owner_dir_add, owner_dir_remove};
use crate::error::TxEngineError;
use crate::flags::{ApplyFlags, TF_INNER_BATCH_TXN};
use crate::helpers::{has_expired, is_pseudo_account, parse_signer_entries};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{
    check_permission, ApplyContext, PreclaimContext, PreflightContext, Transactor,
};
use crate::view::{ApplyView, ReadView};

use super::sponsor::{
    adjust_owner_count_sponsored, check_new_object_reserve_with_delta,
    decrease_owner_count_for_object, effective_tx_reserve_sponsor,
};
use super::{preflight_tx, transactor_for};

/// Owner-reserve increments held by a proposal of an ordinary transaction (`kProposalOwnerCount`).
pub const K_PROPOSAL_OWNER_COUNT: u32 = 5;
/// Owner-reserve increments held by a proposal of a `Batch` (`kBatchProposalOwnerCount`).
pub const K_BATCH_PROPOSAL_OWNER_COUNT: u32 = 10;

/// Owner-reserve increments held by a proposal of `proposed_tx` (`proposal::proposalOwnerCount`).
#[must_use]
pub fn proposal_owner_count(proposed_tx: &STObject) -> u32 {
    if proposed_tx.get_u16(&sf::TRANSACTION_TYPE) == Some(TransactionType::Batch.as_u16()) {
        K_BATCH_PROPOSAL_OWNER_COUNT
    } else {
        K_PROPOSAL_OWNER_COUNT
    }
}

/// Whether a proposal is terminal (`proposal::isTerminal`): its `Expiration` has passed, or the
/// proposed transaction's `LastLedgerSequence` is strictly below the current ledger sequence.
#[must_use]
pub fn proposal_is_terminal(
    view: &dyn ReadView,
    expiration: Option<u32>,
    proposed_tx: &STObject,
) -> bool {
    if has_expired(view, expiration) {
        return true;
    }
    proposed_tx
        .get_u32(&sf::LAST_LEDGER_SEQUENCE)
        .is_some_and(|lls| view.seq() > lls)
}

fn proposal_keylet(id: Hash256) -> Keylet {
    Keylet::new(id, LedgerEntryType::TransactionProposal)
}

/// Deletes a `TransactionProposal` (`proposal::deleteProposal`): removes it from its Owner's
/// directory, releases its reserve (to its `sfSponsor` when it carries one), and erases it.
pub fn delete_proposal(
    view: &mut dyn ApplyView,
    key: Hash256,
    sle: STObject,
) -> Result<TER, TxEngineError> {
    let is_proposal = sle
        .get_u16(&sf::LEDGER_ENTRY_TYPE)
        .and_then(LedgerEntryType::from_u16)
        == Some(LedgerEntryType::TransactionProposal);
    if !is_proposal || !matches!(view.exists(&proposal_keylet(key)), Ok(true)) {
        return Ok(TER::TecInternal);
    }

    let owner = sle
        .get_account(&sf::OWNER)
        .ok_or(TxEngineError::MissingField("Owner"))?;
    let page = sle.get_u64(&sf::OWNER_NODE).unwrap_or(0);
    if !owner_dir_remove(view, &owner, page, &key, true)? {
        return Ok(TER::TefBadLedger);
    }

    if !view.exists(&Keylet::account(&owner))? {
        return Ok(TER::TefBadLedger);
    }

    let count = sle
        .get_object(&sf::PROPOSED_TRANSACTION)
        .map_or(K_PROPOSAL_OWNER_COUNT, proposal_owner_count);
    let count = i32::try_from(count)
        .map_err(|_| TxEngineError::CorruptLedgerState("proposal owner count".to_string()))?;
    decrease_owner_count_for_object(view, &owner, &sle, count)?;

    view.erase(key, sle)?;
    Ok(TER::TesSuccess)
}

/// Reads a `TransactionProposal`, treating a key that holds another entry type as absent
/// (`rippled`'s `ReadView::read` returns `nullptr` when the keylet type check fails).
fn read_proposal(view: &dyn ReadView, id: Hash256) -> Option<STObject> {
    view.read(&proposal_keylet(id)).ok().flatten()
}

/// `TransactionProposalCancel` (`ttTRANSACTION_PROPOSAL_CANCEL = 94`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct TransactionProposalCancel;

impl Transactor for TransactionProposalCancel {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        // Transaction-level amendment from `transactions.macro`.
        if !ctx.rules.enabled(&feature_ids::COSIGN) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        match ctx.tx.get_h256(&sf::PROPOSAL_ID) {
            Some(id) if !id.is_zero() => TER::TesSuccess,
            _ => TER::TemMalformed,
        }
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(id) = ctx.tx.get_h256(&sf::PROPOSAL_ID) else {
            return TER::TefInternal;
        };
        // Never read the zero keylet; preflight already rejected it.
        if id.is_zero() {
            return TER::TefInternal;
        }

        let Some(sle) = read_proposal(ctx.view, id) else {
            return TER::TecNoEntry;
        };
        let Some(proposed_tx) = sle.get_object(&sf::PROPOSED_TRANSACTION) else {
            return TER::TefInternal;
        };

        // A terminal proposal is closed to new signatures, so anyone may delete it.
        let terminal = proposal_is_terminal(ctx.view, sle.get_u32(&sf::EXPIRATION), proposed_tx);

        // A live proposal may only be cancelled by its Owner or by its target: the proposed
        // transaction's Account, or the Delegate named in it.
        let Some(account) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let owner_or_target = Some(account) == sle.get_account(&sf::OWNER)
            || Some(account) == proposed_tx.get_account(&sf::ACCOUNT)
            || Some(account) == proposed_tx.get_account(&sf::DELEGATE);

        if !terminal && !owner_or_target {
            return TER::TecNoPermission;
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let id = ctx
            .tx
            .get_h256(&sf::PROPOSAL_ID)
            .ok_or(TxEngineError::MissingField("ProposalID"))?;
        if id.is_zero() {
            return Ok(TER::TefInternal);
        }

        let peeked = match ctx.view.peek(&proposal_keylet(id)) {
            Err(TxEngineError::LedgerEntryTypeMismatch { .. }) => None,
            other => other?,
        };
        let Some(sle) = peeked else {
            return Ok(TER::TefInternal);
        };

        delete_proposal(ctx.view, id, sle)
    }
}

/// `TransactionProposalCreate` (`ttTRANSACTION_PROPOSAL_CREATE = 95`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct TransactionProposalCreate;

impl Transactor for TransactionProposalCreate {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        TransactionProposalCancel.check_extra_features(ctx)
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        match ctx.tx.get_u32(&sf::EXPIRATION) {
            None => return TER::TemMalformed,
            Some(0) => return TER::TemBadExpiration,
            Some(_) => {}
        }
        let Some(proposed) = ctx.tx.get_object(&sf::PROPOSED_TRANSACTION) else {
            return TER::TemMalformed;
        };
        let Some(tx_type) = proposed
            .get_u16(&sf::TRANSACTION_TYPE)
            .and_then(TransactionType::from_u16)
        else {
            return TER::TemMalformed;
        };
        let disallowed = |ty| {
            matches!(
                ty,
                TransactionType::TransactionProposalCreate
                    | TransactionType::TransactionProposalCancel
                    | TransactionType::EnableAmendment
                    | TransactionType::SetFee
                    | TransactionType::UNLModify
            )
        };
        // Reject nested proposal types before dispatching the payload's preflight.
        if disallowed(tx_type) || proposed.flags() & TF_INNER_BATCH_TXN != 0 {
            return TER::TemInvalid;
        }
        if transactor_for(tx_type).is_none() {
            return TER::TemMalformed;
        }
        if tx_type == TransactionType::Batch {
            if let Some(raw) = proposed.get_array(&sf::RAW_TRANSACTIONS) {
                for (_, inner) in raw.iter() {
                    let Some(ty) = inner
                        .get_u16(&sf::TRANSACTION_TYPE)
                        .and_then(TransactionType::from_u16)
                    else {
                        return TER::TemMalformed;
                    };
                    if disallowed(ty) || ty == TransactionType::Batch {
                        return TER::TemInvalid;
                    }
                    if transactor_for(ty).is_none() {
                        return TER::TemMalformed;
                    }
                }
            }
        }

        if [
            sf::TXN_SIGNATURE,
            sf::SIGNERS,
            sf::BATCH_SIGNERS,
            sf::COUNTERPARTY_SIGNATURE,
            sf::SPONSOR_SIGNATURE,
        ]
        .iter()
        .any(|field| proposed.contains(field))
            || !proposed
                .get_vl(&sf::SIGNING_PUB_KEY)
                .is_some_and(<[u8]>::is_empty)
        {
            return TER::TemBadSigner;
        }
        // Reuse stateless validation without asking for the signatures that have yet to arrive.
        let inner_ter = preflight_tx(
            ctx.rules,
            proposed,
            ApplyFlags::DRY_RUN | ApplyFlags::PROPOSAL,
            ctx.network_id,
            None,
        );
        if !inner_ter.is_tes_success() {
            return inner_ter;
        }
        let Some(ticket) = proposed.get_u32(&sf::TICKET_SEQUENCE) else {
            return TER::TemSeqAndTicket;
        };
        match proposed.get_u32(&sf::SEQUENCE) {
            None => return TER::TemMalformed,
            Some(0) => {}
            Some(_) => return TER::TemSeqAndTicket,
        }
        if ctx.tx.get_u32(&sf::SEQUENCE) == Some(0)
            && ctx.tx.get_u32(&sf::TICKET_SEQUENCE) == Some(ticket)
            && proposed.get_account(&sf::ACCOUNT) == ctx.tx.get_account(&sf::ACCOUNT)
        {
            return TER::TemMalformed;
        }
        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        if has_expired(ctx.view, ctx.tx.get_u32(&sf::EXPIRATION)) {
            return TER::TecExpired;
        }
        let Some(proposed) = ctx.tx.get_object(&sf::PROPOSED_TRANSACTION) else {
            return TER::TefInternal;
        };
        if proposed
            .get_u32(&sf::LAST_LEDGER_SEQUENCE)
            .is_some_and(|lls| lls <= ctx.view.seq())
        {
            return TER::TecExpired;
        }
        let Some(target) = proposed.get_account(&sf::ACCOUNT) else {
            return TER::TefInternal;
        };
        let target_sle = match ctx.view.read(&Keylet::account(&target)) {
            Ok(Some(sle)) => sle,
            Ok(None) => return TER::TecNoTarget,
            Err(_) => return TER::TefException,
        };
        if is_pseudo_account(&target_sle) {
            return TER::TecNoPermission;
        }

        let Some(owner) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TefInternal;
        };
        if owner != target {
            let is_authorized_for = |account| -> Result<bool, TER> {
                if owner == account {
                    return Ok(true);
                }
                let Some(sle) = ctx
                    .view
                    .read(&Keylet::signers(&account))
                    .map_err(|_| TER::TefBadLedger)?
                else {
                    return Ok(false);
                };
                let signers = parse_signer_entries(&sle).map_err(|_| TER::TefBadLedger)?;
                Ok(signers.iter().any(|signer| signer.account == owner))
            };
            let mut authorized = match is_authorized_for(target) {
                Ok(value) => value,
                Err(ter) => return ter,
            };
            if !authorized {
                if let Some(delegate) = proposed.get_account(&sf::DELEGATE) {
                    match check_permission(ctx.view, proposed) {
                        Ok(TER::TesSuccess) => {
                            match ctx.view.exists(&Keylet::account(&delegate)) {
                                Ok(true) => {}
                                Ok(false) => return TER::TefInternal,
                                Err(_) => return TER::TefException,
                            }
                            authorized = match is_authorized_for(delegate) {
                                Ok(value) => value,
                                Err(ter) => return ter,
                            };
                        }
                        Ok(_) => {}
                        Err(_) => return TER::TefException,
                    }
                }
            }
            if !authorized {
                return TER::TecNoPermission;
            }
        }

        let Some(ticket) = proposed.get_u32(&sf::TICKET_SEQUENCE) else {
            return TER::TefInternal;
        };
        match ctx.view.exists(&Keylet::ticket(&target, ticket)) {
            Ok(true) => {}
            Ok(false) => return TER::TefNoTicket,
            Err(_) => return TER::TefException,
        }
        match ctx.view.exists(&Keylet::tx_proposal(&target, ticket)) {
            Ok(true) => TER::TecDuplicate,
            Ok(false) => TER::TesSuccess,
            Err(_) => TER::TefException,
        }
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let owner = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let Some(owner_sle) = ctx.view.peek(&Keylet::account(&owner))? else {
            return Ok(TER::TefInternal);
        };
        let proposed = ctx
            .tx
            .get_object(&sf::PROPOSED_TRANSACTION)
            .ok_or(TxEngineError::MissingField("ProposedTransaction"))?;
        let owner_delta = proposal_owner_count(proposed) as i32;
        let sponsor = effective_tx_reserve_sponsor(ctx.tx, &owner_sle);
        let reserve =
            check_new_object_reserve_with_delta(ctx, &owner_sle, sponsor.as_ref(), owner_delta)?;
        if !reserve.is_tes_success() {
            return Ok(reserve);
        }

        let target = proposed
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("ProposedTransaction.Account"))?;
        let ticket = proposed
            .get_u32(&sf::TICKET_SEQUENCE)
            .ok_or(TxEngineError::MissingField(
                "ProposedTransaction.TicketSequence",
            ))?;
        let expires = ctx
            .tx
            .get_u32(&sf::EXPIRATION)
            .ok_or(TxEngineError::MissingField("Expiration"))?;
        let key = Keylet::tx_proposal(&target, ticket).key;
        let Some(page) = owner_dir_add(ctx.view, &owner, key)? else {
            return Ok(TER::TecDirFull);
        };

        let mut sle = STObject::new();
        sle.set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::TransactionProposal.as_u16(),
        )?;
        sle.set_u32(sf::FLAGS, 0)?;
        sle.set_account(sf::OWNER, owner)?;
        sle.set_object(sf::PROPOSED_TRANSACTION, proposed.clone())?;
        sle.set_u32(sf::EXPIRATION, expires)?;
        sle.set_u64(sf::OWNER_NODE, page)?;
        if let Some(sponsor) = sponsor {
            sle.set_account(sf::SPONSOR, sponsor)?;
        }
        adjust_owner_count_sponsored(ctx.view, &owner, sponsor.as_ref(), owner_delta)?;
        ctx.view.insert(key, sle)?;
        Ok(TER::TesSuccess)
    }
}
