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

/// Pure owner-reserve helper for [`proposal_owner_count`]: returns `10`
/// (`K_BATCH_PROPOSAL_OWNER_COUNT`) for `TransactionType::Batch`, and `5`
/// (`K_PROPOSAL_OWNER_COUNT`) for all other transaction types.
#[must_use]
pub const fn proposal_owner_count_for_tx_type(tx_type_u16: Option<u16>) -> u32 {
    match tx_type_u16 {
        Some(v) if v == TransactionType::Batch.as_u16() => K_BATCH_PROPOSAL_OWNER_COUNT,
        _ => K_PROPOSAL_OWNER_COUNT,
    }
}

/// Owner-reserve increments held by a proposal of `proposed_tx` (`proposal::proposalOwnerCount`).
#[must_use]
pub fn proposal_owner_count(proposed_tx: &STObject) -> u32 {
    proposal_owner_count_for_tx_type(proposed_tx.get_u16(&sf::TRANSACTION_TYPE))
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
            // If this cancel consumed the ticket reserved by this exact proposal,
            // `ticket_delete` in `consume_seq_proxy_and_pay_fee` already deleted it.
            let self_ticket_cancelled = ctx
                .tx
                .get_account(&sf::ACCOUNT)
                .zip(ctx.tx.get_u32(&sf::TICKET_SEQUENCE))
                .is_some_and(|(acct, t_seq)| Keylet::tx_proposal(&acct, t_seq).key == id);
            if self_ticket_cancelled {
                return Ok(TER::TesSuccess);
            }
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::amendments::Rules;
    use crate::fees::FeeSettings;
    use crate::flags::{TF_ALL_OR_NOTHING, TF_FULLY_CANONICAL_SIG};
    use crate::helpers::create_account_root;
    use crate::transactor::check_seq_proxy;
    use crate::tx::TransactionEngine;
    use crate::view::OpenView;
    use xrpl_codec::{sign_transaction, STAmount, STArray};
    use xrpl_crypto::{AccountId, KeyType, PublicKey, SecretKey, Seed};

    #[allow(clippy::type_complexity)]
    fn cosign_view() -> (
        OpenView,
        (AccountId, PublicKey, SecretKey),
        (AccountId, PublicKey, SecretKey),
        AccountId,
    ) {
        let (target_pk, target_sk) = Seed::from_bytes([10u8; 16])
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let (cosigner_pk, cosigner_sk) = Seed::from_bytes([11u8; 16])
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let (dest_pk, _) = Seed::from_bytes([12u8; 16])
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let target = target_pk.account_id();
        let cosigner = cosigner_pk.account_id();
        let dest = dest_pk.account_id();

        let rules = Rules::from_ids([
            feature_ids::ENFORCE_INVARIANTS,
            feature_ids::DELETABLE_ACCOUNTS,
            feature_ids::TICKET_BATCH,
            feature_ids::BATCH_V1_1,
            feature_ids::COSIGN,
        ]);
        let mut view = OpenView::genesis(rules, FeeSettings::default(), true);
        for acct in [target, cosigner, dest] {
            let sle = create_account_root(acct, 500_000_000, 1).unwrap();
            view.raw_insert(Keylet::account(&acct).key, &sle).unwrap();
        }
        view.header_mut().drops = 1_500_000_000;
        view.header_mut().ledger_seq = 500;
        view.header_mut().parent_close_time = 1_000;

        let engine = TransactionEngine::new();
        // Add cosigner to target's SignerList so cosigner is authorized to propose for target.
        let mut signer_entry = STObject::new();
        signer_entry.set_account(sf::ACCOUNT, cosigner).unwrap();
        signer_entry.set_u16(sf::SIGNER_WEIGHT, 1).unwrap();
        let mut entries = STArray::new();
        entries.push(sf::SIGNER_ENTRY, signer_entry).unwrap();

        let mut sl_tx = STObject::new();
        sl_tx
            .set_u16(
                sf::TRANSACTION_TYPE,
                TransactionType::SignerListSet.as_u16(),
            )
            .unwrap();
        sl_tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
        sl_tx.set_account(sf::ACCOUNT, target).unwrap();
        sl_tx.set_u32(sf::SEQUENCE, 1).unwrap();
        sl_tx.set_u32(sf::SIGNER_QUORUM, 1).unwrap();
        sl_tx.set_array(sf::SIGNER_ENTRIES, entries).unwrap();
        sl_tx
            .set_amount(sf::FEE, STAmount::xrp(1_000).unwrap())
            .unwrap();
        sign_transaction(&mut sl_tx, &target_pk.0, target_sk.as_secret_key()).unwrap();
        assert_eq!(
            engine
                .apply(&mut view, &sl_tx, ApplyFlags::NONE)
                .unwrap()
                .ter,
            TER::TesSuccess
        );

        // Target creates 1 ticket (TicketSequence = 2).
        let mut tc_tx = STObject::new();
        tc_tx
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::TicketCreate.as_u16())
            .unwrap();
        tc_tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
        tc_tx.set_account(sf::ACCOUNT, target).unwrap();
        tc_tx.set_u32(sf::SEQUENCE, 2).unwrap();
        tc_tx.set_u32(sf::TICKET_COUNT, 1).unwrap();
        tc_tx
            .set_amount(sf::FEE, STAmount::xrp(1_000).unwrap())
            .unwrap();
        sign_transaction(&mut tc_tx, &target_pk.0, target_sk.as_secret_key()).unwrap();
        assert_eq!(
            engine
                .apply(&mut view, &tc_tx, ApplyFlags::NONE)
                .unwrap()
                .ter,
            TER::TesSuccess
        );

        (
            view,
            (target, target_pk.0, target_sk.as_secret_key().clone()),
            (cosigner, cosigner_pk.0, cosigner_sk.as_secret_key().clone()),
            dest,
        )
    }

    fn make_proposed_account_set(target: AccountId, ticket_seq: u32) -> STObject {
        let mut proposed = STObject::new();
        proposed
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
            .unwrap();
        proposed.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
        proposed.set_account(sf::ACCOUNT, target).unwrap();
        proposed.set_u32(sf::SEQUENCE, 0).unwrap();
        proposed.set_u32(sf::TICKET_SEQUENCE, ticket_seq).unwrap();
        proposed.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
        proposed
            .set_amount(sf::FEE, STAmount::xrp(1_000).unwrap())
            .unwrap();
        proposed
    }

    fn make_proposed_batch(target: AccountId, ticket_seq: u32) -> STObject {
        let mut inner1 = STObject::new();
        inner1
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
            .unwrap();
        inner1.set_u32(sf::FLAGS, TF_INNER_BATCH_TXN).unwrap();
        inner1.set_account(sf::ACCOUNT, target).unwrap();
        inner1.set_u32(sf::SEQUENCE, 10).unwrap();
        inner1.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
        inner1
            .set_amount(sf::FEE, STAmount::xrp(0).unwrap())
            .unwrap();

        let mut inner2 = inner1.clone();
        inner2.set_u32(sf::SEQUENCE, 11).unwrap();

        let mut raw = STArray::new();
        raw.push(sf::RAW_TRANSACTION, inner1).unwrap();
        raw.push(sf::RAW_TRANSACTION, inner2).unwrap();

        let mut proposed = STObject::new();
        proposed
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::Batch.as_u16())
            .unwrap();
        proposed
            .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_ALL_OR_NOTHING)
            .unwrap();
        proposed.set_account(sf::ACCOUNT, target).unwrap();
        proposed.set_u32(sf::SEQUENCE, 0).unwrap();
        proposed.set_u32(sf::TICKET_SEQUENCE, ticket_seq).unwrap();
        proposed.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
        proposed
            .set_amount(sf::FEE, STAmount::xrp(10_000).unwrap())
            .unwrap();
        proposed.set_array(sf::RAW_TRANSACTIONS, raw).unwrap();
        proposed
    }

    fn create_proposal(
        view: &mut OpenView,
        cosigner: &(AccountId, PublicKey, SecretKey),
        seq: u32,
        proposed: STObject,
    ) {
        let mut tx = STObject::new();
        tx.set_u16(
            sf::TRANSACTION_TYPE,
            TransactionType::TransactionProposalCreate.as_u16(),
        )
        .unwrap();
        tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
        tx.set_account(sf::ACCOUNT, cosigner.0).unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx.set_u32(sf::EXPIRATION, 2_000).unwrap();
        tx.set_object(sf::PROPOSED_TRANSACTION, proposed).unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(1_000).unwrap())
            .unwrap();
        sign_transaction(&mut tx, &cosigner.1, &cosigner.2).unwrap();
        let res = TransactionEngine::new()
            .apply(view, &tx, ApplyFlags::NONE)
            .unwrap();
        assert_eq!(res.ter, TER::TesSuccess);
    }

    #[test]
    fn account_delete_releases_full_proposal_owner_count_normal_and_batch() {
        for (is_batch, expected_owner_count) in [
            (false, K_PROPOSAL_OWNER_COUNT),
            (true, K_BATCH_PROPOSAL_OWNER_COUNT),
        ] {
            let (mut view, target, cosigner, dest) = cosign_view();
            let proposed = if is_batch {
                make_proposed_batch(target.0, 3)
            } else {
                make_proposed_account_set(target.0, 3)
            };
            create_proposal(&mut view, &cosigner, 1, proposed);

            let cosigner_sle = view.read(&Keylet::account(&cosigner.0)).unwrap().unwrap();
            assert_eq!(
                cosigner_sle.get_u32(&sf::OWNER_COUNT),
                Some(expected_owner_count)
            );
            assert!(view.exists(&Keylet::tx_proposal(&target.0, 3)).unwrap());

            // AccountDelete on target removes target's ticket and its associated proposal,
            // releasing the full proposal reserve (5 or 10) back to cosigner.
            let mut del_tx = STObject::new();
            del_tx
                .set_u16(
                    sf::TRANSACTION_TYPE,
                    TransactionType::AccountDelete.as_u16(),
                )
                .unwrap();
            del_tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
            del_tx.set_account(sf::ACCOUNT, target.0).unwrap();
            del_tx.set_account(sf::DESTINATION, dest).unwrap();
            del_tx.set_u32(sf::SEQUENCE, 4).unwrap();
            del_tx
                .set_amount(sf::FEE, STAmount::xrp(2_000_000).unwrap())
                .unwrap();
            sign_transaction(&mut del_tx, &target.1, &target.2).unwrap();

            let res = TransactionEngine::new()
                .apply(&mut view, &del_tx, ApplyFlags::NONE)
                .unwrap();
            assert_eq!(res.ter, TER::TesSuccess, "is_batch={is_batch}");
            assert!(!view.exists(&Keylet::tx_proposal(&target.0, 3)).unwrap());

            let cosigner_sle = view.read(&Keylet::account(&cosigner.0)).unwrap().unwrap();
            assert_eq!(
                cosigner_sle.get_u32(&sf::OWNER_COUNT).unwrap_or(0),
                0,
                "is_batch={is_batch}"
            );
        }
    }

    #[test]
    fn arbitrary_proposal_id_cannot_bypass_ticket_reserved() {
        let (mut view, target, cosigner, _) = cosign_view();
        create_proposal(
            &mut view,
            &cosigner,
            1,
            make_proposed_account_set(target.0, 3),
        );
        let prop_k = Keylet::tx_proposal(&target.0, 3);
        assert!(view.exists(&prop_k).unwrap());

        // AccountSet attaching an arbitrary ProposalID must be rejected in preflight
        // AND rejected by check_seq_proxy, leaving the proposal intact.
        let mut spoof_tx = STObject::new();
        spoof_tx
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
            .unwrap();
        spoof_tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
        spoof_tx.set_account(sf::ACCOUNT, target.0).unwrap();
        spoof_tx.set_u32(sf::SEQUENCE, 0).unwrap();
        spoof_tx.set_u32(sf::TICKET_SEQUENCE, 3).unwrap();
        spoof_tx.set_h256(sf::PROPOSAL_ID, Hash256::ZERO).unwrap();
        spoof_tx
            .set_amount(sf::FEE, STAmount::xrp(1_000).unwrap())
            .unwrap();
        sign_transaction(&mut spoof_tx, &target.1, &target.2).unwrap();

        assert_eq!(
            check_seq_proxy(&view, &spoof_tx).unwrap(),
            TER::TerTicketReserved
        );
        let res = TransactionEngine::new()
            .apply(&mut view, &spoof_tx, ApplyFlags::NONE)
            .unwrap();
        assert_eq!(res.ter, TER::TemMalformed);
        assert!(view.exists(&prop_k).unwrap());

        // Even a TransactionProposalCancel with a mismatched ProposalID must hit TerTicketReserved.
        let mut wrong_cancel = STObject::new();
        wrong_cancel
            .set_u16(
                sf::TRANSACTION_TYPE,
                TransactionType::TransactionProposalCancel.as_u16(),
            )
            .unwrap();
        wrong_cancel
            .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG)
            .unwrap();
        wrong_cancel.set_account(sf::ACCOUNT, target.0).unwrap();
        wrong_cancel.set_u32(sf::SEQUENCE, 0).unwrap();
        wrong_cancel.set_u32(sf::TICKET_SEQUENCE, 3).unwrap();
        wrong_cancel
            .set_h256(sf::PROPOSAL_ID, Hash256([0xAA; 32]))
            .unwrap();
        wrong_cancel
            .set_amount(sf::FEE, STAmount::xrp(1_000).unwrap())
            .unwrap();
        sign_transaction(&mut wrong_cancel, &target.1, &target.2).unwrap();

        let res = TransactionEngine::new()
            .apply(&mut view, &wrong_cancel, ApplyFlags::NONE)
            .unwrap();
        assert_eq!(res.ter, TER::TerTicketReserved);
        assert!(view.exists(&prop_k).unwrap());
    }

    #[test]
    fn self_cancelling_proposal_using_reserved_ticket_succeeds() {
        let (mut view, target, cosigner, _) = cosign_view();
        create_proposal(
            &mut view,
            &cosigner,
            1,
            make_proposed_account_set(target.0, 3),
        );
        let prop_k = Keylet::tx_proposal(&target.0, 3);

        let mut cancel_tx = STObject::new();
        cancel_tx
            .set_u16(
                sf::TRANSACTION_TYPE,
                TransactionType::TransactionProposalCancel.as_u16(),
            )
            .unwrap();
        cancel_tx
            .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG)
            .unwrap();
        cancel_tx.set_account(sf::ACCOUNT, target.0).unwrap();
        cancel_tx.set_u32(sf::SEQUENCE, 0).unwrap();
        cancel_tx.set_u32(sf::TICKET_SEQUENCE, 3).unwrap();
        cancel_tx.set_h256(sf::PROPOSAL_ID, prop_k.key).unwrap();
        cancel_tx
            .set_amount(sf::FEE, STAmount::xrp(1_000).unwrap())
            .unwrap();
        sign_transaction(&mut cancel_tx, &target.1, &target.2).unwrap();

        let res = TransactionEngine::new()
            .apply(&mut view, &cancel_tx, ApplyFlags::NONE)
            .unwrap();
        assert_eq!(res.ter, TER::TesSuccess);
        assert!(!view.exists(&prop_k).unwrap());
        assert!(!view.exists(&Keylet::ticket(&target.0, 3)).unwrap());
        let cosigner_sle = view.read(&Keylet::account(&cosigner.0)).unwrap().unwrap();
        assert_eq!(cosigner_sle.get_u32(&sf::OWNER_COUNT).unwrap_or(0), 0);
    }

    #[test]
    fn multi_account_batch_proposal_succeeds_without_batch_signers_and_rejects_with_them() {
        let (mut view, alice, bob, dest) = cosign_view();

        let make_inner_payment = |src: AccountId, seq: u32| {
            let mut inner = STObject::new();
            inner
                .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
                .unwrap();
            inner.set_u32(sf::FLAGS, TF_INNER_BATCH_TXN).unwrap();
            inner.set_account(sf::ACCOUNT, src).unwrap();
            inner.set_account(sf::DESTINATION, dest).unwrap();
            inner
                .set_amount(sf::AMOUNT, STAmount::xrp(1_000_000).unwrap())
                .unwrap();
            inner.set_u32(sf::SEQUENCE, seq).unwrap();
            inner.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
            inner
                .set_amount(sf::FEE, STAmount::xrp(0).unwrap())
                .unwrap();
            inner
        };

        let mut raw = STArray::new();
        raw.push(sf::RAW_TRANSACTION, make_inner_payment(alice.0, 10))
            .unwrap();
        raw.push(sf::RAW_TRANSACTION, make_inner_payment(bob.0, 2))
            .unwrap();

        let mut proposed = STObject::new();
        proposed
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::Batch.as_u16())
            .unwrap();
        proposed
            .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_ALL_OR_NOTHING)
            .unwrap();
        proposed.set_account(sf::ACCOUNT, alice.0).unwrap();
        proposed.set_u32(sf::SEQUENCE, 0).unwrap();
        proposed.set_u32(sf::TICKET_SEQUENCE, 3).unwrap();
        proposed.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
        proposed
            .set_amount(sf::FEE, STAmount::xrp(10_000).unwrap())
            .unwrap();
        proposed.set_array(sf::RAW_TRANSACTIONS, raw).unwrap();

        // Reject if BatchSigners is present on a proposed Batch (both direct proposal preflight and TransactionProposalCreate).
        let mut with_signers = proposed.clone();
        let mut bs = STArray::new();
        let mut signer = STObject::new();
        signer.set_account(sf::ACCOUNT, bob.0).unwrap();
        signer.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
        bs.push(sf::BATCH_SIGNER, signer).unwrap();
        with_signers.set_array(sf::BATCH_SIGNERS, bs).unwrap();
        assert_eq!(
            preflight_tx(
                view.rules(),
                &with_signers,
                ApplyFlags::DRY_RUN | ApplyFlags::PROPOSAL,
                None,
                None,
            ),
            TER::TemBadSigner
        );
        let mut bad_create = STObject::new();
        bad_create
            .set_u16(
                sf::TRANSACTION_TYPE,
                TransactionType::TransactionProposalCreate.as_u16(),
            )
            .unwrap();
        bad_create
            .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG)
            .unwrap();
        bad_create.set_account(sf::ACCOUNT, bob.0).unwrap();
        bad_create.set_u32(sf::SEQUENCE, 1).unwrap();
        bad_create.set_u32(sf::EXPIRATION, 2_000).unwrap();
        bad_create
            .set_object(sf::PROPOSED_TRANSACTION, with_signers)
            .unwrap();
        bad_create
            .set_amount(sf::FEE, STAmount::xrp(1_000).unwrap())
            .unwrap();
        sign_transaction(&mut bad_create, &bob.1, &bob.2).unwrap();
        assert_eq!(
            TransactionEngine::new()
                .apply(&mut view, &bad_create, ApplyFlags::NONE)
                .unwrap()
                .ter,
            TER::TemBadSigner
        );

        // Unsigned multi-account Batch proposal without BatchSigners succeeds.
        create_proposal(&mut view, &bob, 1, proposed);
        assert!(view.exists(&Keylet::tx_proposal(&alice.0, 3)).unwrap());
    }
}
