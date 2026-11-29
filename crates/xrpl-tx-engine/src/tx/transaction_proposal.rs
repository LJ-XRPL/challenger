//! On-Chain Cosigner (`featureCosign`) proposal transactors.
//!
//! `TransactionProposalCancel` (`ttTRANSACTION_PROPOSAL_CANCEL = 94`) matches `rippled`'s
//! `src/libxrpl/tx/transactors/proposal/TransactionProposalCancel.cpp` and the
//! `isTerminal` / `deleteProposal` helpers in `src/libxrpl/ledger/helpers/ProposalHelpers.cpp`.
//!
//! `TransactionProposalCancel` matches rippled. `TransactionProposalCreate` is a
//! first cut: it stores the proposed transaction. Template checks are not here yet.

use xrpl_codec::{sf, LedgerEntryType, STObject, TransactionType};
use xrpl_crypto::Hash256;

use crate::amendments::feature_ids;
use crate::directory::{adjust_owner_count, owner_dir_remove};
use crate::error::TxEngineError;
use crate::helpers::has_expired;
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::tx::sponsor::decrease_owner_count_for_object;
use crate::view::{ApplyView, ReadView};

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

/// `TransactionProposalCreate` (`ttTRANSACTION_PROPOSAL_CREATE = 95`). First cut:
/// stores the proposed transaction under a key derived from the owner and sequence.
#[derive(Debug, Clone, Copy, Default)]
pub struct TransactionProposalCreate;

impl Transactor for TransactionProposalCreate {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.rules.enabled(&feature_ids::COSIGN) {
            TER::TesSuccess
        } else {
            TER::TemDisabled
        }
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.tx.get_object(&sf::PROPOSED_TRANSACTION).is_none() {
            TER::TemMalformed
        } else {
            TER::TesSuccess
        }
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(owner) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemMalformed;
        };
        match ctx.view.exists(&Keylet::account(&owner)) {
            Ok(true) => TER::TesSuccess,
            Ok(false) => TER::TerNoAccount,
            Err(_) => TER::TefException,
        }
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let owner = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let seq = ctx.tx.get_u32(&sf::SEQUENCE).unwrap_or(0);
        let proposed = ctx
            .tx
            .get_object(&sf::PROPOSED_TRANSACTION)
            .ok_or(TxEngineError::MissingField("ProposedTransaction"))?;
        let ticket = proposed
            .get_u32(&sf::TICKET_SEQUENCE)
            .or_else(|| ctx.tx.get_u32(&sf::TICKET_SEQUENCE))
            .unwrap_or(seq);
        let key = Keylet::tx_proposal(&owner, ticket).key;
        let mut sle = STObject::new();
        sle.set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::TransactionProposal.as_u16(),
        )?;
        sle.set_account(sf::OWNER, owner)?;
        sle.set_object(sf::PROPOSED_TRANSACTION, proposed.clone())?;
        sle.set_u32(sf::SEQUENCE, seq)?;
        adjust_owner_count(ctx.view, &owner, 5)?;
        ctx.view.insert(key, sle)?;
        Ok(TER::TesSuccess)
    }
}
