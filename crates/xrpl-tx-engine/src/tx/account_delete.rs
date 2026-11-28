//! `AccountDelete` (`ttACCOUNT_DELETE = 21`) transactor.
//!
//! Matches `rippled`'s `AccountDelete.cpp`.

use xrpl_codec::{sf, LedgerEntryType, STAmount, STObject};
use xrpl_crypto::Hash256;

use crate::amendments::feature_ids;
use crate::directory::{dir_for_each, dir_for_each_key, dir_is_empty};
use crate::error::TxEngineError;
use crate::flags::{LSF_DEPOSIT_AUTH, LSF_PASSWORD_SPENT};
use crate::helpers::{
    check_destination_and_tag, credentials_check_fields, credentials_valid, delegate_delete_sle,
    delete_credential_sle, deposit_preauth_delete, did_delete_sle, empty_dir_delete,
    nftoken_offer_delete, offer_delete, oracle_delete_sle, read_account, signer_list_delete,
    ticket_delete, verify_deposit_preauth,
};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::view::{ApplyView, ReadView};

/// Minimum ledger sequence distance after `AccountRoot.Sequence` or NFToken sequence (`kSeqDelta`).
const K_SEQ_DELTA: u32 = 255;

/// Maximum non-obligation entries in `ownerDir` that `AccountDelete` will delete (`kMaxDeletableDirEntries`).
const K_MAX_DELETABLE_DIR_ENTRIES: usize = 1000;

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

fn is_non_obligation_type(entry_type: LedgerEntryType) -> bool {
    matches!(
        entry_type,
        LedgerEntryType::Offer
            | LedgerEntryType::SignerList
            | LedgerEntryType::Ticket
            | LedgerEntryType::DepositPreauth
            | LedgerEntryType::NFTokenOffer
            | LedgerEntryType::DID
            | LedgerEntryType::Oracle
            | LedgerEntryType::Credential
            | LedgerEntryType::Delegate
    )
}

/// `AccountDelete` (`ttACCOUNT_DELETE = 21`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct AccountDelete;

impl Transactor for AccountDelete {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.tx.contains(&sf::CREDENTIAL_IDS) && !ctx.rules.enabled(&feature_ids::CREDENTIALS) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(dst) = ctx.tx.get_account(&sf::DESTINATION) else {
            return TER::TemDstNeeded;
        };
        if ctx.tx.get_account(&sf::ACCOUNT) == Some(dst) {
            return TER::TemDstIsSrc;
        }
        credentials_check_fields(ctx.tx, ctx.rules)
    }

    fn calculate_base_fee(&self, ctx: &PreclaimContext<'_>) -> u64 {
        ctx.view.fees().reserve_increment_drops
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(acct) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let Some(dst) = ctx.tx.get_account(&sf::DESTINATION) else {
            return TER::TemDstNeeded;
        };

        let Ok(Some(sle_dst)) = read_account(ctx.view, &dst) else {
            return TER::TecNoDst;
        };
        let tag_ter = check_destination_and_tag(&sle_dst, ctx.tx.contains(&sf::DESTINATION_TAG));
        if !tag_ter.is_tes_success() {
            return tag_ter;
        }

        match credentials_valid(ctx.view, ctx.tx, &acct) {
            Ok(ter) if !ter.is_tes_success() => return ter,
            Ok(_) => {}
            Err(_) => return TER::TefInternal,
        }

        if !ctx.tx.contains(&sf::CREDENTIAL_IDS) && sle_dst.is_flag(LSF_DEPOSIT_AUTH) {
            match ctx.view.exists(&Keylet::deposit_preauth(&dst, &acct)) {
                Ok(true) => {}
                Ok(false) => return TER::TecNoPermission,
                Err(_) => return TER::TefInternal,
            }
        }

        let Ok(Some(sle_account)) = read_account(ctx.view, &acct) else {
            return TER::TerNoAccount;
        };

        if sle_account.get_u32(&sf::MINTED_NFTOKENS).unwrap_or(0)
            != sle_account.get_u32(&sf::BURNED_NFTOKENS).unwrap_or(0)
        {
            return TER::TecHasObligations;
        }

        let first = Keylet::nftoken_page_min(&acct);
        let last = Keylet::nftoken_page_max(&acct);
        let limit = u256_plus_one(last.key);
        let page_candidate = ctx
            .view
            .succ(&first.key, limit.as_ref())
            .unwrap_or(last.key);
        if matches!(
            ctx.view
                .read(&Keylet::new(page_candidate, LedgerEntryType::NFTokenPage)),
            Ok(Some(_))
        ) {
            return TER::TecHasObligations;
        }

        if let Some(sponsor) = sle_account.get_account(&sf::SPONSOR) {
            if dst != sponsor {
                return TER::TecNoSponsorPermission;
            }
        }
        if sle_account.contains(&sf::SPONSORING_OWNER_COUNT)
            || sle_account.contains(&sf::SPONSORING_ACCOUNT_COUNT)
        {
            return TER::TecHasObligations;
        }

        let acct_seq = sle_account.get_u32(&sf::SEQUENCE).unwrap_or(0);
        if acct_seq.saturating_add(K_SEQ_DELTA) > ctx.view.seq() {
            return TER::TecTooSoon;
        }

        let nft_seq = sle_account
            .get_u32(&sf::FIRST_NFTOKEN_SEQUENCE)
            .unwrap_or(0)
            .saturating_add(sle_account.get_u32(&sf::MINTED_NFTOKENS).unwrap_or(0));
        if nft_seq.saturating_add(K_SEQ_DELTA) > ctx.view.seq() {
            return TER::TecTooSoon;
        }

        let owner_dir_k = Keylet::owner_dir(&acct);
        match dir_is_empty(ctx.view, &owner_dir_k) {
            Ok(true) => return TER::TesSuccess,
            Ok(false) => {}
            Err(_) => return TER::TefInternal,
        }

        let mut count = 0usize;
        let mut scan_err = TER::TesSuccess;
        if dir_for_each_key(ctx.view, &owner_dir_k, |entry_key| {
            let Some(sle_item) = ctx.view.read(&Keylet::child(*entry_key))? else {
                scan_err = TER::TefBadLedger;
                return Ok(false);
            };
            let Some(entry_type) = sle_item
                .get_u16(&sf::LEDGER_ENTRY_TYPE)
                .and_then(LedgerEntryType::from_u16)
            else {
                scan_err = TER::TefBadLedger;
                return Ok(false);
            };
            if !is_non_obligation_type(entry_type) {
                scan_err = TER::TecHasObligations;
                return Ok(false);
            }
            count += 1;
            if count > K_MAX_DELETABLE_DIR_ENTRIES {
                scan_err = TER::TefTooBig;
                return Ok(false);
            }
            Ok(true)
        })
        .is_err()
        {
            return TER::TefInternal;
        }

        scan_err
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let dst_id = ctx
            .tx
            .get_account(&sf::DESTINATION)
            .ok_or(TxEngineError::MissingField("Destination"))?;

        let src_k = Keylet::account(&acct);
        let dst_k = Keylet::account(&dst_id);

        let Some(_src_chk) = ctx.view.peek(&src_k)? else {
            return Ok(TER::TefBadLedger);
        };
        let Some(dst_chk) = ctx.view.peek(&dst_k)? else {
            return Ok(TER::TefBadLedger);
        };

        if ctx.tx.contains(&sf::CREDENTIAL_IDS) {
            let auth_ter = verify_deposit_preauth(ctx.tx, ctx.view, &acct, &dst_id, &dst_chk)?;
            if !auth_ter.is_tes_success() {
                return Ok(auth_ter);
            }
        }

        let owner_dir_k = Keylet::owner_dir(&acct);
        let mut to_delete: Vec<(Hash256, LedgerEntryType, STObject)> = Vec::new();
        dir_for_each(ctx.view, &owner_dir_k, |key, sle| {
            if let Some(et) = sle
                .get_u16(&sf::LEDGER_ENTRY_TYPE)
                .and_then(LedgerEntryType::from_u16)
            {
                to_delete.push((*key, et, sle.clone()));
            }
            Ok(true)
        })?;

        for (key, et, sle) in to_delete {
            let ter = match et {
                LedgerEntryType::Offer => offer_delete(ctx.view, key, sle)?,
                LedgerEntryType::SignerList => signer_list_delete(ctx.view, &acct)?,
                LedgerEntryType::Ticket => ticket_delete(ctx.view, &acct, key)?,
                LedgerEntryType::DepositPreauth => deposit_preauth_delete(ctx.view, key, sle)?,
                LedgerEntryType::NFTokenOffer => nftoken_offer_delete(ctx.view, key, sle)?,
                LedgerEntryType::DID => did_delete_sle(ctx.view, key, sle, &acct)?,
                LedgerEntryType::Oracle => oracle_delete_sle(ctx.view, key, sle, &acct)?,
                LedgerEntryType::Credential => delete_credential_sle(ctx.view, key, sle)?,
                LedgerEntryType::Delegate => delegate_delete_sle(ctx.view, key, sle)?,
                _ => TER::TecHasObligations,
            };
            if !ter.is_tes_success() {
                return Ok(ter);
            }
        }

        // Re-peek src and dst after deleters (e.g., ticket_delete/adjust_owner_count updated src).
        let Some(mut src) = ctx.view.peek(&src_k)? else {
            return Ok(TER::TefBadLedger);
        };
        let Some(mut dst) = ctx.view.peek(&dst_k)? else {
            return Ok(TER::TefBadLedger);
        };

        let remaining_drops = match src.get_amount(&sf::BALANCE) {
            Some(STAmount::Xrp { drops, negative }) if !negative => drops,
            _ => 0,
        };
        let dst_drops = match dst.get_amount(&sf::BALANCE) {
            Some(STAmount::Xrp { drops, negative }) if !negative => drops,
            _ => 0,
        };
        dst.set_amount(
            sf::BALANCE,
            STAmount::xrp(dst_drops.saturating_add(remaining_drops))?,
        )?;
        src.set_amount(sf::BALANCE, STAmount::zero_xrp())?;
        ctx.view
            .set_delivered_amount(Some(STAmount::xrp(remaining_drops)?));

        if let Some(sponsor_id) = src.get_account(&sf::SPONSOR) {
            if sponsor_id == dst_id {
                let cnt = dst.get_u32(&sf::SPONSORING_ACCOUNT_COUNT).unwrap_or(0);
                if cnt == 0 {
                    return Ok(TER::TefInternal);
                }
                if cnt == 1 {
                    dst.remove(&sf::SPONSORING_ACCOUNT_COUNT);
                } else {
                    dst.set_u32(sf::SPONSORING_ACCOUNT_COUNT, cnt - 1)?;
                }
            } else {
                let sponsor_k = Keylet::account(&sponsor_id);
                let Some(mut sponsor_sle) = ctx.view.peek(&sponsor_k)? else {
                    return Ok(TER::TefInternal);
                };
                let cnt = sponsor_sle
                    .get_u32(&sf::SPONSORING_ACCOUNT_COUNT)
                    .unwrap_or(0);
                if cnt == 0 {
                    return Ok(TER::TefInternal);
                }
                if cnt == 1 {
                    sponsor_sle.remove(&sf::SPONSORING_ACCOUNT_COUNT);
                } else {
                    sponsor_sle.set_u32(sf::SPONSORING_ACCOUNT_COUNT, cnt - 1)?;
                }
                ctx.view.update(sponsor_k.key, sponsor_sle)?;
            }
            src.remove(&sf::SPONSOR);
        }

        if ctx.view.exists(&owner_dir_k)? && !empty_dir_delete(ctx.view, &owner_dir_k)? {
            return Ok(TER::TecHasObligations);
        }

        if remaining_drops > 0 && dst.is_flag(LSF_PASSWORD_SPENT) {
            dst.clear_flag(LSF_PASSWORD_SPENT);
        }

        ctx.view.update(dst_k.key, dst)?;
        ctx.view.erase(src_k.key, src)?;

        Ok(TER::TesSuccess)
    }
}
