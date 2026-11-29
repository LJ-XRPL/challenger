//! `DepositPreauth` (`ttDEPOSIT_PREAUTH = 19`) transactor.
//!
//! Matches `rippled`'s `DepositPreauth.cpp` and `CredentialHelpers.cpp`.

use std::collections::BTreeSet;

use xrpl_codec::{sf, LedgerEntryType, STArray, STObject};
use xrpl_crypto::{sha512_half_chunks, AccountId, Hash256};

use crate::amendments::feature_ids;
use crate::directory::owner_dir_add;
use crate::error::TxEngineError;
use crate::helpers::{
    deposit_preauth_delete, is_pseudo_account, read_account, K_MAX_CREDENTIALS_ARRAY_SIZE,
};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::tx::sponsor::{
    adjust_owner_count_sponsored, check_new_object_reserve, effective_tx_reserve_sponsor,
};
use crate::view::ApplyView;

/// Maximum byte length of `sfCredentialType` (`Protocol.h::kMaxCredentialTypeLength`).
const K_MAX_CREDENTIAL_TYPE_LENGTH: usize = 64;

fn check_credentials_array(arr: &STArray) -> TER {
    if arr.is_empty() {
        return TER::TemArrayEmpty;
    }
    if arr.len() > K_MAX_CREDENTIALS_ARRAY_SIZE {
        return TER::TemArrayTooLarge;
    }

    let mut seen = BTreeSet::new();
    for (wrapper, obj) in arr.iter() {
        if *wrapper != sf::CREDENTIAL {
            return TER::TemMalformed;
        }
        let Some(issuer) = obj.get_account(&sf::ISSUER) else {
            return TER::TemInvalidAccountId;
        };
        if issuer.is_zero() {
            return TER::TemInvalidAccountId;
        }
        let Some(ctype) = obj.get_vl(&sf::CREDENTIAL_TYPE) else {
            return TER::TemMalformed;
        };
        if ctype.is_empty() || ctype.len() > K_MAX_CREDENTIAL_TYPE_LENGTH {
            return TER::TemMalformed;
        }
        let hash = Hash256(sha512_half_chunks(&[issuer.as_bytes(), ctype]));
        if !seen.insert(hash) {
            return TER::TemMalformed;
        }
    }
    TER::TesSuccess
}

type SortedCredPairsAndHashes = (Vec<(AccountId, Vec<u8>)>, Vec<Hash256>);

fn sorted_cred_pairs_and_hashes(arr: &STArray) -> Result<SortedCredPairsAndHashes, TER> {
    let mut sorted = BTreeSet::new();
    for (_wrapper, obj) in arr.iter() {
        let Some(issuer) = obj.get_account(&sf::ISSUER) else {
            return Err(TER::TemInvalidAccountId);
        };
        let Some(ctype) = obj.get_vl(&sf::CREDENTIAL_TYPE) else {
            return Err(TER::TemMalformed);
        };
        if !sorted.insert((issuer, ctype.to_vec())) {
            return Err(TER::TefInternal);
        }
    }
    let pairs: Vec<(AccountId, Vec<u8>)> = sorted.into_iter().collect();
    let hashes: Vec<Hash256> = pairs
        .iter()
        .map(|(iss, ctype)| Hash256(sha512_half_chunks(&[iss.as_bytes(), ctype.as_slice()])))
        .collect();
    Ok((pairs, hashes))
}

/// `DepositPreauth` (`ttDEPOSIT_PREAUTH = 19`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct DepositPreauth;

impl Transactor for DepositPreauth {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        let cred_present = ctx.tx.contains(&sf::AUTHORIZE_CREDENTIALS)
            || ctx.tx.contains(&sf::UNAUTHORIZE_CREDENTIALS);
        if cred_present && !ctx.rules.enabled(&feature_ids::CREDENTIALS) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let opt_auth = ctx.tx.get_account(&sf::AUTHORIZE);
        let opt_unauth = ctx.tx.get_account(&sf::UNAUTHORIZE);
        let auth_arr = ctx.tx.get_array(&sf::AUTHORIZE_CREDENTIALS);
        let unauth_arr = ctx.tx.get_array(&sf::UNAUTHORIZE_CREDENTIALS);

        let present_count = usize::from(opt_auth.is_some())
            + usize::from(opt_unauth.is_some())
            + usize::from(auth_arr.is_some())
            + usize::from(unauth_arr.is_some());
        if present_count != 1 {
            return TER::TemMalformed;
        }

        if let Some(target) = opt_auth.or(opt_unauth) {
            if target.is_zero() {
                return TER::TemInvalidAccountId;
            }
            if opt_auth.is_some() && ctx.tx.get_account(&sf::ACCOUNT) == Some(target) {
                return TER::TemCannotPreauthSelf;
            }
            return TER::TesSuccess;
        }

        let Some(arr) = auth_arr.or(unauth_arr) else {
            return TER::TemMalformed;
        };
        check_credentials_array(arr)
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(account) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };

        if let Some(auth) = ctx.tx.get_account(&sf::AUTHORIZE) {
            let Ok(Some(sle_auth)) = read_account(ctx.view, &auth) else {
                return TER::TecNoTarget;
            };
            if ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_3_0)
                && is_pseudo_account(&sle_auth)
            {
                return TER::TecPseudoAccount;
            }
            match ctx.view.exists(&Keylet::deposit_preauth(&account, &auth)) {
                Ok(true) => return TER::TecDuplicate,
                Ok(false) => return TER::TesSuccess,
                Err(_) => return TER::TefInternal,
            }
        }

        if let Some(unauth) = ctx.tx.get_account(&sf::UNAUTHORIZE) {
            return match ctx.view.exists(&Keylet::deposit_preauth(&account, &unauth)) {
                Ok(true) => TER::TesSuccess,
                Ok(false) => TER::TecNoEntry,
                Err(_) => TER::TefInternal,
            };
        }

        if let Some(auth_creds) = ctx.tx.get_array(&sf::AUTHORIZE_CREDENTIALS) {
            for (_w, obj) in auth_creds.iter() {
                let Some(issuer) = obj.get_account(&sf::ISSUER) else {
                    return TER::TemInvalidAccountId;
                };
                match ctx.view.exists(&Keylet::account(&issuer)) {
                    Ok(true) => {}
                    Ok(false) => return TER::TecNoIssuer,
                    Err(_) => return TER::TefInternal,
                }
            }
            let Ok((_pairs, hashes)) = sorted_cred_pairs_and_hashes(auth_creds) else {
                return TER::TefInternal;
            };
            return match ctx
                .view
                .exists(&Keylet::deposit_preauth_creds(&account, &hashes))
            {
                Ok(true) => TER::TecDuplicate,
                Ok(false) => TER::TesSuccess,
                Err(_) => TER::TefInternal,
            };
        }

        if let Some(unauth_creds) = ctx.tx.get_array(&sf::UNAUTHORIZE_CREDENTIALS) {
            let Ok((_pairs, hashes)) = sorted_cred_pairs_and_hashes(unauth_creds) else {
                return TER::TefInternal;
            };
            return match ctx
                .view
                .exists(&Keylet::deposit_preauth_creds(&account, &hashes))
            {
                Ok(true) => TER::TesSuccess,
                Ok(false) => TER::TecNoEntry,
                Err(_) => TER::TefInternal,
            };
        }

        TER::TemMalformed
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;

        if let Some(auth) = ctx.tx.get_account(&sf::AUTHORIZE) {
            let Some(sle_owner) = ctx.view.peek(&Keylet::account(&acct))? else {
                return Ok(TER::TefInternal);
            };
            let sponsor = effective_tx_reserve_sponsor(ctx.tx, &sle_owner);
            let ter = check_new_object_reserve(ctx, &sle_owner, sponsor.as_ref())?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }

            let preauth_k = Keylet::deposit_preauth(&acct, &auth);
            let mut sle = STObject::new();
            sle.set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::DepositPreauth.as_u16(),
            )?;
            sle.set_u32(sf::FLAGS, 0)?;
            sle.set_account(sf::ACCOUNT, acct)?;
            sle.set_account(sf::AUTHORIZE, auth)?;

            let Some(page) = owner_dir_add(ctx.view, &acct, preauth_k.key)? else {
                return Ok(TER::TecDirFull);
            };
            sle.set_u64(sf::OWNER_NODE, page)?;

            if let Some(sponsor) = sponsor {
                sle.set_account(sf::SPONSOR, sponsor)?;
            }
            ctx.view.insert(preauth_k.key, sle)?;
            adjust_owner_count_sponsored(ctx.view, &acct, sponsor.as_ref(), 1)?;
            return Ok(TER::TesSuccess);
        }

        if let Some(unauth) = ctx.tx.get_account(&sf::UNAUTHORIZE) {
            let preauth_k = Keylet::deposit_preauth(&acct, &unauth);
            let Some(sle_preauth) = ctx.view.peek(&preauth_k)? else {
                return Ok(TER::TecNoEntry);
            };
            return deposit_preauth_delete(ctx.view, preauth_k.key, sle_preauth);
        }

        if let Some(auth_creds) = ctx.tx.get_array(&sf::AUTHORIZE_CREDENTIALS) {
            let Some(sle_owner) = ctx.view.peek(&Keylet::account(&acct))? else {
                return Ok(TER::TefInternal);
            };
            let sponsor = effective_tx_reserve_sponsor(ctx.tx, &sle_owner);
            let ter = check_new_object_reserve(ctx, &sle_owner, sponsor.as_ref())?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }

            let Ok((pairs, hashes)) = sorted_cred_pairs_and_hashes(auth_creds) else {
                return Ok(TER::TefInternal);
            };

            let mut sorted_le = STArray::new();
            for (issuer, ctype) in pairs {
                let mut cred = STObject::new();
                cred.set_account(sf::ISSUER, issuer)?;
                cred.set_vl(sf::CREDENTIAL_TYPE, ctype)?;
                sorted_le.push(sf::CREDENTIAL, cred)?;
            }

            let preauth_k = Keylet::deposit_preauth_creds(&acct, &hashes);
            let mut sle = STObject::new();
            sle.set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::DepositPreauth.as_u16(),
            )?;
            sle.set_u32(sf::FLAGS, 0)?;
            sle.set_account(sf::ACCOUNT, acct)?;
            sle.set_array(sf::AUTHORIZE_CREDENTIALS, sorted_le)?;

            let Some(page) = owner_dir_add(ctx.view, &acct, preauth_k.key)? else {
                return Ok(TER::TecDirFull);
            };
            sle.set_u64(sf::OWNER_NODE, page)?;

            if let Some(sponsor) = sponsor {
                sle.set_account(sf::SPONSOR, sponsor)?;
            }
            ctx.view.insert(preauth_k.key, sle)?;
            adjust_owner_count_sponsored(ctx.view, &acct, sponsor.as_ref(), 1)?;
            return Ok(TER::TesSuccess);
        }

        if let Some(unauth_creds) = ctx.tx.get_array(&sf::UNAUTHORIZE_CREDENTIALS) {
            let Ok((_pairs, hashes)) = sorted_cred_pairs_and_hashes(unauth_creds) else {
                return Ok(TER::TefInternal);
            };
            let preauth_k = Keylet::deposit_preauth_creds(&acct, &hashes);
            let Some(sle_preauth) = ctx.view.peek(&preauth_k)? else {
                return Ok(TER::TecNoEntry);
            };
            return deposit_preauth_delete(ctx.view, preauth_k.key, sle_preauth);
        }

        Ok(TER::TemMalformed)
    }
}
