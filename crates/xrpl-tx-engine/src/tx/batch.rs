//! `Batch` (`ttBATCH = 71`) transactor (XLS-56), matching `rippled`'s `Batch.cpp`
//! and `STTx::checkBatchSign` (`STTx.cpp:299-348, 470-572`).

use std::collections::{BTreeMap, BTreeSet};

use xrpl_codec::{
    batch_signing_bytes, sf, transaction_id, verify_batch_multisign, verify_batch_single_sign,
    STAmount, STObject, TransactionType,
};
use xrpl_crypto::{AccountId, Hash256, PublicKey};

use crate::amendments::feature_ids;
use crate::error::TxEngineError;
use crate::flags::{
    ApplyFlags, TF_ALL_OR_NOTHING, TF_BATCH_MASK, TF_BATCH_SUB_TX, TF_INNER_BATCH_TXN,
    TF_UNTIL_FAILURE,
};
use crate::helpers::{is_master_disabled, is_pseudo_account, read_account, K_MAX_MULTI_SIGNERS};
use crate::ter::TER;
use crate::transactor::{
    check_multi_sign, default_base_fee, get_initiator, is_fee_sponsored, ApplyContext,
    PreclaimContext, PreflightContext, Transactor,
};
use crate::tx::{calculate_base_fee_tx, preflight_tx};
use crate::view::ReadView;

/// Maximum inner transactions in a `Batch` (`Protocol.h::kMaxBatchTxCount`).
pub const K_MAX_BATCH_TX_COUNT: usize = 8;
/// Maximum signers in `sfBatchSigners` (`Protocol.h::kMaxBatchSigners`).
pub const K_MAX_BATCH_SIGNERS: usize = 24;

fn check_inner_sig_fields(obj: &STObject) -> TER {
    if obj.contains(&sf::TXN_SIGNATURE) {
        return TER::TemBadSignature;
    }
    if obj.contains(&sf::SIGNERS) {
        return TER::TemBadSigner;
    }
    if !obj.get_vl(&sf::SIGNING_PUB_KEY).unwrap_or(&[]).is_empty() {
        return TER::TemBadRegKey;
    }
    TER::TesSuccess
}

fn calculate_base_fee_impl(view: &dyn ReadView, tx: &STObject, flags: ApplyFlags) -> Option<u64> {
    if flags.contains(ApplyFlags::BATCH) {
        return None;
    }
    let max_amount = i64::MAX as u64;
    let base = view.fees().base_drops;
    let base_fee = default_base_fee(view, tx);
    if base_fee > max_amount.checked_sub(base)? {
        return None;
    }
    let batch_base = base.checked_add(base_fee)?;

    let batch_id = transaction_id(tx).unwrap_or_default();
    let mut txn_fees: u64 = 0;
    if let Some(raw_txns) = tx.get_array(&sf::RAW_TRANSACTIONS) {
        if raw_txns.len() > K_MAX_BATCH_TX_COUNT {
            return None;
        }
        for (_wrapper, inner_tx) in raw_txns.iter() {
            let inner_tt = inner_tx
                .get_u16(&sf::TRANSACTION_TYPE)
                .and_then(TransactionType::from_u16);
            if inner_tt == Some(TransactionType::Batch) {
                return None;
            }
            let inner_fee =
                calculate_base_fee_tx(view, inner_tx, ApplyFlags::BATCH, Some(batch_id));
            if txn_fees > max_amount.checked_sub(inner_fee)? {
                return None;
            }
            txn_fees = txn_fees.checked_add(inner_fee)?;
        }
    }

    let mut signer_count: u64 = 0;
    if let Some(signers) = tx.get_array(&sf::BATCH_SIGNERS) {
        if signers.len() > K_MAX_BATCH_SIGNERS {
            return None;
        }
        for (_w, signer) in signers.iter() {
            if signer.contains(&sf::TXN_SIGNATURE) {
                signer_count = signer_count.checked_add(1)?;
            } else if let Some(nested) = signer.get_array(&sf::SIGNERS) {
                if nested.len() > K_MAX_MULTI_SIGNERS {
                    return None;
                }
                signer_count = signer_count.checked_add(nested.len() as u64)?;
            }
        }
    }

    if signer_count > 0 && base > max_amount / signer_count {
        return None;
    }
    let signer_fees = signer_count.checked_mul(base)?;
    if signer_fees > max_amount.checked_sub(txn_fees)? {
        return None;
    }
    let inner_fees = txn_fees.checked_add(signer_fees)?;
    if inner_fees > max_amount.checked_sub(batch_base)? {
        return None;
    }
    Some(inner_fees + batch_base)
}

fn check_batch_sign(ctx: &PreclaimContext<'_>) -> Result<TER, TxEngineError> {
    let Some(signers) = ctx.tx.get_array(&sf::BATCH_SIGNERS) else {
        return Ok(TER::TesSuccess);
    };

    for (_w, signer) in signers.iter() {
        let Some(id_account) = signer.get_account(&sf::ACCOUNT) else {
            return Ok(TER::TemBadSigner);
        };
        let sle_account = read_account(ctx.view, &id_account)?;
        if sle_account.as_ref().is_some_and(is_pseudo_account) {
            return Ok(TER::TefBadAuth);
        }

        let pk_bytes = signer.get_vl(&sf::SIGNING_PUB_KEY).unwrap_or(&[]);
        if ctx.flags.contains(ApplyFlags::DRY_RUN)
            && pk_bytes.is_empty()
            && !signer.contains(&sf::SIGNERS)
        {
            continue;
        }

        if let Some(nested_signers) = signer.get_array(&sf::SIGNERS) {
            let ter = check_multi_sign(ctx.view, ctx.flags, &id_account, nested_signers)?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
            continue;
        }

        if pk_bytes.is_empty() {
            return Ok(TER::TefBadAuth);
        }
        let Ok(pk) = PublicKey::from_slice(pk_bytes) else {
            return Ok(TER::TefBadAuth);
        };
        let id_signer = pk.account_id();

        let Some(sle) = sle_account else {
            // `permitUncreatedAccount = true`: an earlier inner tx may create this account,
            // which must be authorized by its own master key.
            if id_account != id_signer {
                return Ok(TER::TefBadAuth);
            }
            continue;
        };

        if sle.get_account(&sf::REGULAR_KEY) == Some(id_signer) {
            continue;
        }
        if id_account == id_signer {
            if is_master_disabled(&sle) {
                return Ok(TER::TefMasterDisabled);
            }
            continue;
        }
        return Ok(TER::TefBadAuth);
    }

    Ok(TER::TesSuccess)
}

/// `Batch` (`ttBATCH = 71`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct Batch;

impl Transactor for Batch {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::BATCH_V1_1) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn flags_mask(&self, _ctx: &PreflightContext<'_>) -> u32 {
        TF_BATCH_MASK
    }

    fn calculate_base_fee(&self, ctx: &PreclaimContext<'_>) -> u64 {
        calculate_base_fee_impl(ctx.view, ctx.tx, ctx.flags).unwrap_or(u64::MAX)
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let flags = ctx.tx.flags();
        if (flags & TF_BATCH_SUB_TX).count_ones() != 1 {
            return TER::TemInvalidFlag;
        }

        let Some(raw_txns) = ctx.tx.get_array(&sf::RAW_TRANSACTIONS) else {
            return TER::TemMalformed;
        };
        if raw_txns.len() <= 1 {
            return TER::TemArrayEmpty;
        }
        if raw_txns.len() > K_MAX_BATCH_TX_COUNT {
            return TER::TemArrayTooLarge;
        }

        if let Some(signers) = ctx.tx.get_array(&sf::BATCH_SIGNERS) {
            if signers.len() > K_MAX_BATCH_SIGNERS {
                return TER::TemArrayTooLarge;
            }
        }

        let mut unique_hashes: BTreeSet<Hash256> = BTreeSet::new();
        let mut account_seq_ticket: BTreeMap<AccountId, BTreeSet<u32>> = BTreeMap::new();
        let check_dupes = (flags & (TF_ALL_OR_NOTHING | TF_UNTIL_FAILURE)) != 0;

        for (wrapper, inner_tx) in raw_txns.iter() {
            if ctx.rules.enabled(&feature_ids::FIX_BATCH_V1_2) && *wrapper != sf::RAW_TRANSACTION {
                return TER::TemMalformed;
            }
            let inner_tt = inner_tx
                .get_u16(&sf::TRANSACTION_TYPE)
                .and_then(TransactionType::from_u16);
            if inner_tt == Some(TransactionType::Batch) {
                return TER::TemInvalidInnerBatch;
            }
            if !ctx.rules.enabled(&feature_ids::LENDING_PROTOCOL_V1_2)
                && matches!(
                    inner_tt,
                    Some(
                        TransactionType::VaultCreate
                            | TransactionType::VaultSet
                            | TransactionType::VaultDelete
                            | TransactionType::VaultDeposit
                            | TransactionType::VaultWithdraw
                            | TransactionType::VaultClawback
                            | TransactionType::LoanBrokerSet
                            | TransactionType::LoanBrokerDelete
                            | TransactionType::LoanBrokerCoverDeposit
                            | TransactionType::LoanBrokerCoverWithdraw
                            | TransactionType::LoanBrokerCoverClawback
                            | TransactionType::LoanSet
                            | TransactionType::LoanDelete
                            | TransactionType::LoanManage
                            | TransactionType::LoanPay
                    )
                )
            {
                return TER::TemInvalidInnerBatch;
            }
            let Ok(inner_id) = transaction_id(inner_tx) else {
                return TER::TemMalformed;
            };
            if !unique_hashes.insert(inner_id) {
                return TER::TemRedundant;
            }
            if !inner_tx.is_flag(TF_INNER_BATCH_TXN) {
                return TER::TemInvalidFlag;
            }
            if inner_tx.get_vl(&sf::SIGNING_PUB_KEY).is_none()
                || inner_tx.get_u32(&sf::SEQUENCE).is_none()
            {
                return TER::TemMalformed;
            }

            let sig_ter = check_inner_sig_fields(inner_tx);
            if !sig_ter.is_tes_success() {
                return sig_ter;
            }
            if let Some(cp_sig) = inner_tx.get_object(&sf::COUNTERPARTY_SIGNATURE) {
                let ter = check_inner_sig_fields(cp_sig);
                if !ter.is_tes_success() {
                    return ter;
                }
            }
            if let Some(sp_sig) = inner_tx.get_object(&sf::SPONSOR_SIGNATURE) {
                let ter = check_inner_sig_fields(sp_sig);
                if !ter.is_tes_success() {
                    return ter;
                }
            }

            match inner_tx.get_amount(&sf::FEE) {
                Some(STAmount::Xrp {
                    drops: 0,
                    negative: false,
                }) => {}
                _ => return TER::TemBadFee,
            }

            if is_fee_sponsored(inner_tx) {
                return TER::TemInvalidFlag;
            }

            let inner_flags =
                ApplyFlags::BATCH | (ctx.flags & (ApplyFlags::DRY_RUN | ApplyFlags::PROPOSAL));
            let inner_ter = preflight_tx(
                ctx.rules,
                inner_tx,
                inner_flags,
                ctx.network_id,
                Some(ctx.tx_id),
            );
            if !inner_ter.is_tes_success() {
                return TER::TemInvalidInnerBatch;
            }

            let seq = inner_tx.get_u32(&sf::SEQUENCE).unwrap_or(0);
            let ticket_seq = inner_tx.get_u32(&sf::TICKET_SEQUENCE);
            if (ticket_seq.is_some() && seq != 0) || (ticket_seq.is_none() && seq == 0) {
                return TER::TemSeqAndTicket;
            }

            if check_dupes {
                let Some(inner_acct) = inner_tx.get_account(&sf::ACCOUNT) else {
                    return TER::TemBadSrcAccount;
                };
                let proxy_val = ticket_seq.unwrap_or(seq);
                if !account_seq_ticket
                    .entry(inner_acct)
                    .or_default()
                    .insert(proxy_val)
                {
                    return TER::TemRedundant;
                }
            }
        }

        TER::TesSuccess
    }

    fn preflight_sig_validated(&self, ctx: &PreflightContext<'_>) -> TER {
        // A proposed Batch is stored unsigned; BatchSigners are collected on-ledger
        // afterward (`Batch.cpp::preflightSigValidated`).
        if ctx.flags.contains(ApplyFlags::PROPOSAL) {
            return if ctx.tx.contains(&sf::BATCH_SIGNERS) {
                TER::TemBadSigner
            } else {
                TER::TesSuccess
            };
        }

        let Some(outer_account) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let Some(raw_txns) = ctx.tx.get_array(&sf::RAW_TRANSACTIONS) else {
            return TER::TemMalformed;
        };

        let mut required_set: BTreeSet<AccountId> = BTreeSet::new();
        let mut tx_ids: Vec<Hash256> = Vec::with_capacity(raw_txns.len());
        for (_w, inner_tx) in raw_txns.iter() {
            let Ok(id) = transaction_id(inner_tx) else {
                return TER::TemMalformed;
            };
            tx_ids.push(id);

            if let Some(authorizer) = get_initiator(inner_tx) {
                if authorizer != outer_account {
                    required_set.insert(authorizer);
                }
            }
            if let Some(counterparty) = inner_tx.get_account(&sf::COUNTERPARTY) {
                if counterparty != outer_account {
                    required_set.insert(counterparty);
                }
            }
            if let Some(sponsor) = inner_tx.get_account(&sf::SPONSOR) {
                if inner_tx.contains(&sf::SPONSOR_SIGNATURE) && sponsor != outer_account {
                    required_set.insert(sponsor);
                }
            }
        }
        let required_signers: Vec<AccountId> = required_set.into_iter().collect();

        let mut matched: usize = 0;
        if let Some(signers) = ctx.tx.get_array(&sf::BATCH_SIGNERS) {
            let mut last_signer: Option<AccountId> = None;
            for (wrapper, signer) in signers.iter() {
                if *wrapper != sf::BATCH_SIGNER {
                    return TER::TemBadSigner;
                }
                let Some(signer_acct) = signer.get_account(&sf::ACCOUNT) else {
                    return TER::TemBadSigner;
                };
                if signer_acct == outer_account {
                    return TER::TemBadSigner;
                }
                if last_signer.is_some_and(|prev| prev >= signer_acct) {
                    return TER::TemBadSigner;
                }
                last_signer = Some(signer_acct);
                if matched >= required_signers.len() || required_signers[matched] != signer_acct {
                    return TER::TemBadSigner;
                }
                matched += 1;
            }
        }

        if matched != required_signers.len() {
            return TER::TemBadSigner;
        }

        // Verify cryptographic BatchSigner signatures (`STTx::checkBatchSign`).
        if let Some(signers) = ctx.tx.get_array(&sf::BATCH_SIGNERS) {
            let outer_seq = ctx
                .tx
                .get_u32(&sf::TICKET_SEQUENCE)
                .unwrap_or_else(|| ctx.tx.get_u32(&sf::SEQUENCE).unwrap_or(0));
            let batch_msg = batch_signing_bytes(&outer_account, outer_seq, ctx.tx.flags(), &tx_ids);

            for (_w, signer) in signers.iter() {
                let Some(signer_acct) = signer.get_account(&sf::ACCOUNT) else {
                    return TER::TemInvalid;
                };
                let spk = signer.get_vl(&sf::SIGNING_PUB_KEY).unwrap_or(&[]);
                if ctx.flags.contains(ApplyFlags::DRY_RUN)
                    && spk.is_empty()
                    && !signer.contains(&sf::SIGNERS)
                    && !signer.contains(&sf::TXN_SIGNATURE)
                {
                    continue;
                }

                if !spk.is_empty() {
                    if signer.contains(&sf::SIGNERS) {
                        return TER::TemInvalid;
                    }
                    let Some(sig) = signer.get_vl(&sf::TXN_SIGNATURE) else {
                        return TER::TemInvalid;
                    };
                    if verify_batch_single_sign(&batch_msg, &signer_acct, spk, sig).is_err() {
                        return TER::TemInvalid;
                    }
                } else {
                    if signer.contains(&sf::TXN_SIGNATURE) {
                        return TER::TemInvalid;
                    }
                    let Some(nested_signers) = signer.get_array(&sf::SIGNERS) else {
                        return TER::TemInvalid;
                    };
                    if nested_signers.is_empty() || nested_signers.len() > K_MAX_MULTI_SIGNERS {
                        return TER::TemInvalid;
                    }
                    let mut prev_m: Option<AccountId> = None;
                    for (mw, m_signer) in nested_signers.iter() {
                        if *mw != sf::SIGNER {
                            return TER::TemInvalid;
                        }
                        let Some(m_acct) = m_signer.get_account(&sf::ACCOUNT) else {
                            return TER::TemInvalid;
                        };
                        if m_acct == signer_acct {
                            return TER::TemInvalid;
                        }
                        if prev_m.is_some_and(|p| p >= m_acct) {
                            return TER::TemInvalid;
                        }
                        prev_m = Some(m_acct);
                        let Some(m_pk) = m_signer.get_vl(&sf::SIGNING_PUB_KEY) else {
                            return TER::TemInvalid;
                        };
                        let Some(m_sig) = m_signer.get_vl(&sf::TXN_SIGNATURE) else {
                            return TER::TemInvalid;
                        };
                        if verify_batch_multisign(&batch_msg, &signer_acct, &m_acct, m_pk, m_sig)
                            .is_err()
                        {
                            return TER::TemInvalid;
                        }
                    }
                }
            }
        }

        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        if calculate_base_fee_impl(ctx.view, ctx.tx, ctx.flags).is_none() {
            return TER::TelInsufFeeP;
        }
        match check_batch_sign(ctx) {
            Ok(ter) => ter,
            Err(_) => TER::TefInternal,
        }
    }

    fn do_apply(&self, _ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        // Inner batch transactions are executed by `tx::apply_batch_transactions`
        // immediately after the outer `Batch` commits `tesSUCCESS`.
        Ok(TER::TesSuccess)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::amendments::Rules;
    use crate::fees::FeeSettings;
    use crate::view::OpenView;

    fn make_batch_tx(raw_txns: Vec<(xrpl_codec::SField, STObject)>) -> STObject {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Batch as u16)
            .unwrap();
        tx.set_array(sf::RAW_TRANSACTIONS, xrpl_codec::STArray(raw_txns))
            .unwrap();
        tx
    }

    #[test]
    fn calculate_base_fee_rejects_oversized_and_nested_batch() {
        let view = OpenView::genesis(Rules::empty(), FeeSettings::default(), true);

        // 1. Oversized RAW_TRANSACTIONS (> K_MAX_BATCH_TX_COUNT) returns None
        let mut inner_pay = STObject::new();
        inner_pay
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        let oversized = vec![(sf::RAW_TRANSACTION, inner_pay.clone()); K_MAX_BATCH_TX_COUNT + 1];
        let oversized_batch = make_batch_tx(oversized);
        assert_eq!(
            calculate_base_fee_impl(&view, &oversized_batch, ApplyFlags::NONE),
            None
        );

        // 2. Nested Batch (deeply nested) returns None without stack overflow
        let mut nested = make_batch_tx(vec![(sf::RAW_TRANSACTION, inner_pay)]);
        for _ in 0..32 {
            nested = make_batch_tx(vec![(sf::RAW_TRANSACTION, nested)]);
        }
        assert_eq!(
            calculate_base_fee_impl(&view, &nested, ApplyFlags::NONE),
            None
        );

        // 3. Direct call with ApplyFlags::BATCH returns None
        let valid_batch = make_batch_tx(vec![]);
        assert_eq!(
            calculate_base_fee_impl(&view, &valid_batch, ApplyFlags::BATCH),
            None
        );
        assert!(calculate_base_fee_impl(&view, &valid_batch, ApplyFlags::NONE).is_some());
    }

    #[test]
    fn batch_v1_1_wrapper_parity_and_inner_error_rolls_back_outer_commit() {
        use xrpl_codec::{sign_transaction, LedgerEntryType, STArray};
        use xrpl_crypto::{KeyType, Seed};

        use crate::flags::TF_FULLY_CANONICAL_SIG;
        use crate::helpers::create_account_root;
        use crate::keylet::Keylet;
        use crate::tx::TransactionEngine;

        let (apk, ask) = Seed::from_passphrase("batch_lof08_alice")
            .derive_node_keypair(KeyType::Ed25519)
            .unwrap();
        let (bpk, _bsk) = Seed::from_passphrase("batch_lof08_bob")
            .derive_node_keypair(KeyType::Ed25519)
            .unwrap();
        let alice = apk.0.account_id();
        let bob = bpk.0.account_id();

        let make_inner_acct_set = |seq: u32, tkt: Option<u32>| {
            let mut inner = STObject::new();
            inner
                .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
                .unwrap();
            inner.set_u32(sf::FLAGS, TF_INNER_BATCH_TXN).unwrap();
            inner.set_account(sf::ACCOUNT, alice).unwrap();
            inner.set_u32(sf::SEQUENCE, seq).unwrap();
            if let Some(t) = tkt {
                inner.set_u32(sf::TICKET_SEQUENCE, t).unwrap();
            }
            inner
                .set_amount(sf::FEE, STAmount::xrp(0).unwrap())
                .unwrap();
            inner.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
            inner
        };

        // 1. BatchV1_1 active, fixBatchV1_2 inactive: non-RAW_TRANSACTION wrapper approved by
        //    preflight MUST execute (not be silently skipped!).
        let mut rules_v1_1 = Rules::empty();
        rules_v1_1.enable(feature_ids::BATCH_V1_1);
        let mut view_v1_1 = OpenView::genesis(rules_v1_1, FeeSettings::default(), false);
        view_v1_1
            .raw_insert(
                Keylet::account(&alice).key,
                &create_account_root(alice, 100_000_000, 1).unwrap(),
            )
            .unwrap();
        view_v1_1
            .raw_insert(
                Keylet::account(&bob).key,
                &create_account_root(bob, 50_000_000, 1).unwrap(),
            )
            .unwrap();

        let mut inner_pay = STObject::new();
        inner_pay
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        inner_pay.set_u32(sf::FLAGS, TF_INNER_BATCH_TXN).unwrap();
        inner_pay.set_account(sf::ACCOUNT, alice).unwrap();
        inner_pay.set_account(sf::DESTINATION, bob).unwrap();
        inner_pay.set_u32(sf::SEQUENCE, 2).unwrap();
        inner_pay
            .set_amount(sf::AMOUNT, STAmount::xrp(2_000_000).unwrap())
            .unwrap();
        inner_pay
            .set_amount(sf::FEE, STAmount::xrp(0).unwrap())
            .unwrap();
        inner_pay.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();

        let mut raw_arr = STArray::new();
        raw_arr.push(sf::SIGNER, inner_pay).unwrap();
        raw_arr
            .push(sf::RAW_TRANSACTION, make_inner_acct_set(3, None))
            .unwrap();

        let mut batch_alt_wrapper = STObject::new();
        batch_alt_wrapper
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::Batch.as_u16())
            .unwrap();
        batch_alt_wrapper
            .set_u32(sf::FLAGS, TF_ALL_OR_NOTHING | TF_FULLY_CANONICAL_SIG)
            .unwrap();
        batch_alt_wrapper.set_account(sf::ACCOUNT, alice).unwrap();
        batch_alt_wrapper.set_u32(sf::SEQUENCE, 1).unwrap();
        batch_alt_wrapper
            .set_amount(sf::FEE, STAmount::xrp(50).unwrap())
            .unwrap();
        batch_alt_wrapper
            .set_array(sf::RAW_TRANSACTIONS, raw_arr)
            .unwrap();
        sign_transaction(&mut batch_alt_wrapper, &apk.0, ask.as_secret_key()).unwrap();

        let engine = TransactionEngine::new();
        let state = view_v1_1.state_map().root_hash();
        let txs = view_v1_1.tx_map().root_hash();
        let drops = view_v1_1.header().drops;
        let probe = engine
            .probe(&mut view_v1_1, &batch_alt_wrapper, ApplyFlags::NONE)
            .unwrap();
        assert_eq!(view_v1_1.state_map().root_hash(), state);
        assert_eq!(view_v1_1.tx_map().root_hash(), txs);
        assert_eq!(view_v1_1.header().drops, drops);
        let mut deferred = view_v1_1.clone();
        deferred.set_deferred_flush(true).unwrap();
        let delayed = engine
            .apply(&mut deferred, &batch_alt_wrapper, ApplyFlags::NONE)
            .unwrap();
        deferred.flush_state().unwrap();
        let res_v1_1 = engine
            .apply(&mut view_v1_1, &batch_alt_wrapper, ApplyFlags::NONE)
            .unwrap();
        assert_eq!(probe, res_v1_1);
        assert_eq!(delayed, res_v1_1);
        assert_eq!(
            view_v1_1.state_map().root_hash(),
            deferred.state_map().root_hash()
        );
        assert_eq!(
            view_v1_1.tx_map().root_hash(),
            deferred.tx_map().root_hash()
        );
        assert_eq!(res_v1_1.ter, TER::TesSuccess);
        // Both inner txs executed (alice sequence 1 -> 2 -> 3 -> 4; bob received 2 XRP)!
        assert_eq!(
            read_account(&view_v1_1, &alice)
                .unwrap()
                .unwrap()
                .get_u32(&sf::SEQUENCE),
            Some(4)
        );
        assert_eq!(
            read_account(&view_v1_1, &bob)
                .unwrap()
                .unwrap()
                .get_amount(&sf::BALANCE),
            Some(STAmount::xrp(52_000_000).unwrap())
        );

        // With fixBatchV1_2 enabled, the exact same non-RAW_TRANSACTION wrapper is TemMalformed.
        let mut rules_v1_2 = Rules::empty();
        rules_v1_2.enable(feature_ids::BATCH_V1_1);
        rules_v1_2.enable(feature_ids::FIX_BATCH_V1_2);
        let mut view_v1_2 = OpenView::genesis(rules_v1_2.clone(), FeeSettings::default(), false);
        view_v1_2
            .raw_insert(
                Keylet::account(&alice).key,
                &create_account_root(alice, 100_000_000, 1).unwrap(),
            )
            .unwrap();
        assert_eq!(
            engine
                .apply(&mut view_v1_2, &batch_alt_wrapper, ApplyFlags::NONE)
                .unwrap()
                .ter,
            TER::TemMalformed
        );

        // 2. Inner Err(TxEngineError) rolls back the outer Batch's sequence & fee from caller's view!
        let mut view_err = OpenView::genesis(rules_v1_2, FeeSettings::default(), false);
        view_err
            .raw_insert(
                Keylet::account(&alice).key,
                &create_account_root(alice, 100_000_000, 2).unwrap(),
            )
            .unwrap();
        // Insert a corrupt Ticket(alice, 1) with no backing OwnerDir so inner ticket_delete errors.
        let mut corrupt_tkt = STObject::new();
        corrupt_tkt
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Ticket.as_u16())
            .unwrap();
        corrupt_tkt.set_u32(sf::FLAGS, 0).unwrap();
        corrupt_tkt.set_account(sf::ACCOUNT, alice).unwrap();
        corrupt_tkt.set_u32(sf::TICKET_SEQUENCE, 1).unwrap();
        corrupt_tkt.set_u64(sf::OWNER_NODE, 99).unwrap();
        view_err
            .raw_insert(Keylet::ticket(&alice, 1).key, &corrupt_tkt)
            .unwrap();

        let pre_drops = view_err.header().drops;
        let mut err_raw = STArray::new();
        err_raw
            .push(sf::RAW_TRANSACTION, make_inner_acct_set(0, Some(1)))
            .unwrap();
        err_raw
            .push(sf::RAW_TRANSACTION, make_inner_acct_set(3, None))
            .unwrap();
        let mut err_batch = STObject::new();
        err_batch
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::Batch.as_u16())
            .unwrap();
        err_batch
            .set_u32(sf::FLAGS, TF_ALL_OR_NOTHING | TF_FULLY_CANONICAL_SIG)
            .unwrap();
        err_batch.set_account(sf::ACCOUNT, alice).unwrap();
        err_batch.set_u32(sf::SEQUENCE, 2).unwrap();
        err_batch
            .set_amount(sf::FEE, STAmount::xrp(50).unwrap())
            .unwrap();
        err_batch.set_array(sf::RAW_TRANSACTIONS, err_raw).unwrap();
        sign_transaction(&mut err_batch, &apk.0, ask.as_secret_key()).unwrap();

        assert!(engine
            .apply(&mut view_err, &err_batch, ApplyFlags::NONE)
            .is_err());
        let alice_after = read_account(&view_err, &alice).unwrap().unwrap();
        assert_eq!(alice_after.get_u32(&sf::SEQUENCE), Some(2));
        assert_eq!(
            alice_after.get_amount(&sf::BALANCE),
            Some(STAmount::xrp(100_000_000).unwrap())
        );
        assert_eq!(view_err.header().drops, pre_drops);
    }
}
