//! `DelegateSet` (`ttDELEGATE_SET = 64`) transactor, matching `rippled`'s `DelegateSet.cpp`.

use std::collections::BTreeSet;

use xrpl_codec::{sf, LedgerEntryType, STObject};

use crate::amendments::feature_ids;
use crate::directory::owner_dir_add;
use crate::error::TxEngineError;
use crate::helpers::{delegate_delete_sle, is_pseudo_account, read_account};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{
    is_delegable_tx, ApplyContext, PreclaimContext, PreflightContext, Transactor,
};
use crate::tx::sponsor::{
    adjust_owner_count_sponsored, check_new_object_reserve, effective_tx_reserve_sponsor,
};
use crate::view::ApplyView;

/// Maximum entries in `sfPermissions` (`Protocol.h::kPermissionMaxSize`).
pub const K_PERMISSION_MAX_SIZE: usize = 10;

/// `DelegateSet` (`ttDELEGATE_SET = 64`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct DelegateSet;

impl Transactor for DelegateSet {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::PERMISSION_DELEGATION_V1_1) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(perms) = ctx.tx.get_array(&sf::PERMISSIONS) else {
            return TER::TemMalformed;
        };
        if perms.len() > K_PERMISSION_MAX_SIZE {
            return TER::TemArrayTooLarge;
        }

        let Some(acct) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let Some(auth) = ctx.tx.get_account(&sf::AUTHORIZE) else {
            return TER::TemMalformed;
        };
        if auth.is_zero() || acct == auth {
            return TER::TemMalformed;
        }

        let mut seen = BTreeSet::new();
        for (wrapper, perm) in perms.iter() {
            if *wrapper != sf::PERMISSION {
                return TER::TemMalformed;
            }
            let Some(val) = perm.get_u32(&sf::PERMISSION_VALUE) else {
                return TER::TemMalformed;
            };
            if !seen.insert(val) {
                return TER::TemMalformed;
            }
            if !is_delegable_tx(val, ctx.rules) {
                return TER::TemMalformed;
            }
        }

        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(acct) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let Ok(true) = ctx.view.exists(&Keylet::account(&acct)) else {
            return TER::TerNoAccount;
        };

        let Some(auth) = ctx.tx.get_account(&sf::AUTHORIZE) else {
            return TER::TemMalformed;
        };
        let Ok(Some(sle_auth)) = read_account(ctx.view, &auth) else {
            return TER::TecNoTarget;
        };
        if is_pseudo_account(&sle_auth) {
            return TER::TecPseudoAccount;
        }

        let Some(perms) = ctx.tx.get_array(&sf::PERMISSIONS) else {
            return TER::TemMalformed;
        };
        if perms.is_empty() {
            let Ok(true) = ctx.view.exists(&Keylet::delegate(&acct, &auth)) else {
                return TER::TecNoEntry;
            };
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let auth = ctx
            .tx
            .get_account(&sf::AUTHORIZE)
            .ok_or(TxEngineError::MissingField("Authorize"))?;
        let perms = ctx
            .tx
            .get_array(&sf::PERMISSIONS)
            .ok_or(TxEngineError::MissingField("Permissions"))?;

        let Some(sle_owner) = ctx.view.peek(&Keylet::account(&acct))? else {
            return Ok(TER::TefInternal);
        };

        let delegate_k = Keylet::delegate(&acct, &auth);
        if let Some(mut sle) = ctx.view.peek(&delegate_k)? {
            if perms.is_empty() {
                return delegate_delete_sle(ctx.view, delegate_k.key, sle);
            }
            sle.set_array(sf::PERMISSIONS, perms.clone())?;
            ctx.view.update(delegate_k.key, sle)?;
            return Ok(TER::TesSuccess);
        }

        if perms.is_empty() {
            return Ok(TER::TecInternal);
        }

        let sponsor = effective_tx_reserve_sponsor(ctx.tx, &sle_owner);
        let ter = check_new_object_reserve(ctx, &sle_owner, sponsor.as_ref())?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }

        let Some(owner_page) = owner_dir_add(ctx.view, &acct, delegate_k.key)? else {
            return Ok(TER::TecDirFull);
        };
        let Some(dest_page) = owner_dir_add(ctx.view, &auth, delegate_k.key)? else {
            return Ok(TER::TecDirFull);
        };

        let mut sle = STObject::new();
        sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Delegate.as_u16())?;
        sle.set_u32(sf::FLAGS, 0)?;
        sle.set_account(sf::ACCOUNT, acct)?;
        sle.set_account(sf::AUTHORIZE, auth)?;
        sle.set_array(sf::PERMISSIONS, perms.clone())?;
        sle.set_u64(sf::OWNER_NODE, owner_page)?;
        sle.set_u64(sf::DESTINATION_NODE, dest_page)?;
        if let Some(s) = sponsor {
            sle.set_account(sf::SPONSOR, s)?;
        }

        ctx.view.insert(delegate_k.key, sle)?;
        adjust_owner_count_sponsored(ctx.view, &acct, sponsor.as_ref(), 1)?;
        Ok(TER::TesSuccess)
    }
}
