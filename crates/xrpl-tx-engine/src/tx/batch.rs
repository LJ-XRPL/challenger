//! `Batch` (`ttBATCH = 71`) transactor (XLS-56), matching `rippled`'s `Batch.cpp`
//! and `STTx::checkBatchSign` (`STTx.cpp:299-348, 470-572`).

use std::collections::{BTreeMap, BTreeSet};

use xrpl_codec::{
    batch_signing_bytes, sf, transaction_id, verify_batch_multisign, verify_batch_single_sign,
    STAmount, STArray, STObject, TransactionType,
};
use xrpl_crypto::{AccountId, Hash256, PublicKey};

use crate::amendments::feature_ids;
use crate::error::TxEngineError;
use crate::flags::{
    ApplyFlags, TF_ALL_OR_NOTHING, TF_BATCH_MASK, TF_BATCH_SUB_TX, TF_INNER_BATCH_TXN,
    TF_UNTIL_FAILURE,
};
use crate::helpers::{
    is_master_disabled, is_pseudo_account, parse_signer_entries, read_account, K_MAX_MULTI_SIGNERS,
};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{
    default_base_fee, get_initiator, is_fee_sponsored, ApplyContext, PreclaimContext,
    PreflightContext, Transactor,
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

fn calculate_base_fee_impl(view: &dyn ReadView, tx: &STObject) -> Option<u64> {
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
        for (_wrapper, inner_tx) in raw_txns.iter() {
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

fn check_batch_multisign_auth(
    view: &dyn ReadView,
    flags: ApplyFlags,
    id_account: &AccountId,
    tx_signers: &STArray,
) -> Result<TER, TxEngineError> {
    if tx_signers.is_empty() || tx_signers.len() > K_MAX_MULTI_SIGNERS {
        return Ok(TER::TefBadSignature);
    }
    let Some(signer_list_sle) = view.read(&Keylet::signers(id_account))? else {
        return Ok(TER::TefNotMultiSigning);
    };
    let quorum = signer_list_sle.get_u32(&sf::SIGNER_QUORUM).unwrap_or(0);
    let Ok(mut entries) = parse_signer_entries(&signer_list_sle) else {
        return Ok(TER::TefNotMultiSigning);
    };
    entries.sort_by_key(|e| e.account);

    let mut weight_sum: u32 = 0;
    let mut prev_acct: Option<AccountId> = None;
    let mut entry_idx: usize = 0;
    for (wrapper, signer) in tx_signers.iter() {
        if *wrapper != sf::SIGNER {
            return Ok(TER::TefBadSignature);
        }
        let Some(signer_acct) = signer.get_account(&sf::ACCOUNT) else {
            return Ok(TER::TefBadSignature);
        };
        if signer_acct == *id_account {
            return Ok(TER::TefBadSignature);
        }
        if let Some(prev) = prev_acct {
            if signer_acct <= prev {
                return Ok(TER::TefBadSignature);
            }
        }
        prev_acct = Some(signer_acct);

        while entry_idx < entries.len() && entries[entry_idx].account < signer_acct {
            entry_idx += 1;
        }
        if entry_idx >= entries.len() || entries[entry_idx].account != signer_acct {
            return Ok(TER::TefBadSignature);
        }
        let entry = &entries[entry_idx];

        let pk_bytes = signer.get_vl(&sf::SIGNING_PUB_KEY).unwrap_or(&[]);
        let pk_acct = if pk_bytes.is_empty() && flags.contains(ApplyFlags::DRY_RUN) {
            signer_acct
        } else {
            let Ok(pk) = PublicKey::from_slice(pk_bytes) else {
                return Ok(TER::TefBadSignature);
            };
            pk.account_id()
        };

        let signer_sle = view.read(&Keylet::account(&signer_acct))?;
        if pk_acct == signer_acct {
            if signer_sle.as_ref().is_some_and(is_master_disabled) {
                return Ok(TER::TefMasterDisabled);
            }
        } else {
            let valid_reg = signer_sle
                .as_ref()
                .and_then(|s| s.get_account(&sf::REGULAR_KEY))
                == Some(pk_acct);
            if !valid_reg {
                return Ok(TER::TefBadSignature);
            }
        }

        weight_sum = weight_sum.saturating_add(u32::from(entry.weight));
    }

    if weight_sum < quorum {
        return Ok(TER::TefBadQuorum);
    }
    Ok(TER::TesSuccess)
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
            let ter = check_batch_multisign_auth(ctx.view, ctx.flags, &id_account, nested_signers)?;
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
        calculate_base_fee_impl(ctx.view, ctx.tx).unwrap_or(ctx.view.fees().base_drops)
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
            if inner_tx.get_u16(&sf::TRANSACTION_TYPE) == Some(TransactionType::Batch.as_u16()) {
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

            let inner_flags = ApplyFlags::BATCH | (ctx.flags & ApplyFlags::DRY_RUN);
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
        if calculate_base_fee_impl(ctx.view, ctx.tx).is_none() {
            return TER::TecInsuffFee;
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
