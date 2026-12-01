//! PermissionedDomain transactors (`PermissionedDomainSet` = 62, `PermissionedDomainDelete` = 63),
//! matching `rippled`'s `PermissionedDomainSet.cpp` and `PermissionedDomainDelete.cpp`.

use std::collections::BTreeSet;

use xrpl_codec::{sf, LedgerEntryType, STAmount, STArray, STObject};
use xrpl_crypto::AccountId;

use crate::amendments::feature_ids;
use crate::directory::{adjust_owner_count, owner_dir_add, owner_dir_remove};
use crate::error::TxEngineError;
use crate::helpers::account_reserve_apply;
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::tx::credential::K_MAX_CREDENTIAL_TYPE_LENGTH;
use crate::view::{ApplyView, ReadView};

/// Maximum accepted credentials in a `PermissionedDomain` (`Protocol.h::kMaxPermissionedDomainCredentialsArraySize`).
pub const K_MAX_PERMISSIONED_DOMAIN_CREDENTIALS_ARRAY_SIZE: usize = 10;

/// `PermissionedDomainSet` (`ttPERMISSIONED_DOMAIN_SET = 62`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct PermissionedDomainSet;

impl Transactor for PermissionedDomainSet {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::PERMISSIONED_DOMAINS)
            || !ctx.rules.enabled(&feature_ids::CREDENTIALS)
        {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(creds) = ctx.tx.get_array(&sf::ACCEPTED_CREDENTIALS) else {
            return TER::TemMalformed;
        };
        if creds.is_empty() {
            return TER::TemArrayEmpty;
        }
        if creds.len() > K_MAX_PERMISSIONED_DOMAIN_CREDENTIALS_ARRAY_SIZE {
            return TER::TemArrayTooLarge;
        }

        let mut seen: BTreeSet<(AccountId, Vec<u8>)> = BTreeSet::new();
        for (wrapper, entry) in creds.iter() {
            if *wrapper != sf::CREDENTIAL {
                return TER::TemMalformed;
            }
            if !entry.contains(&sf::ISSUER) {
                return TER::TemMalformed;
            }
            let Some(issuer) = entry.get_account(&sf::ISSUER) else {
                return TER::TemInvalidAccountId;
            };
            if issuer.is_zero() {
                return TER::TemInvalidAccountId;
            }
            let Some(ctype) = entry.get_vl(&sf::CREDENTIAL_TYPE) else {
                return TER::TemMalformed;
            };
            if ctype.is_empty() || ctype.len() > K_MAX_CREDENTIAL_TYPE_LENGTH {
                return TER::TemMalformed;
            }
            if !seen.insert((issuer, ctype.to_vec())) {
                return TER::TemMalformed;
            }
        }

        if ctx.tx.contains(&sf::DOMAIN_ID)
            && ctx.tx.get_h256(&sf::DOMAIN_ID).is_none_or(|d| d.is_zero())
        {
            return TER::TemMalformed;
        }

        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(acct) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let Ok(true) = ctx.view.exists(&Keylet::account(&acct)) else {
            return TER::TefInternal;
        };

        let Some(creds) = ctx.tx.get_array(&sf::ACCEPTED_CREDENTIALS) else {
            return TER::TemMalformed;
        };
        for (_w, entry) in creds.iter() {
            let Some(issuer) = entry.get_account(&sf::ISSUER) else {
                return TER::TemMalformed;
            };
            match ctx.view.exists(&Keylet::account(&issuer)) {
                Ok(true) => {}
                Ok(false) => return TER::TecNoIssuer,
                Err(_) => return TER::TefInternal,
            }
        }

        if let Some(domain_id) = ctx.tx.get_h256(&sf::DOMAIN_ID) {
            let Ok(Some(sle_domain)) = ctx
                .view
                .read(&Keylet::new(domain_id, LedgerEntryType::PermissionedDomain))
            else {
                return TER::TecNoEntry;
            };
            if sle_domain.get_account(&sf::OWNER) != Some(acct) {
                return TER::TecNoPermission;
            }
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let owner_keylet = Keylet::account(&acct);
        let Some(owner_sle) = ctx.view.peek(&owner_keylet)? else {
            return Ok(TER::TefInternal);
        };

        let creds = ctx
            .tx
            .get_array(&sf::ACCEPTED_CREDENTIALS)
            .ok_or(TxEngineError::MissingField("AcceptedCredentials"))?;
        let mut sorted: BTreeSet<(AccountId, Vec<u8>)> = BTreeSet::new();
        for (_w, entry) in creds.iter() {
            let issuer = entry
                .get_account(&sf::ISSUER)
                .ok_or(TxEngineError::MissingField("Issuer"))?;
            let ctype = entry
                .get_vl(&sf::CREDENTIAL_TYPE)
                .ok_or(TxEngineError::MissingField("CredentialType"))?;
            sorted.insert((issuer, ctype.to_vec()));
        }

        let mut sorted_le = STArray::new();
        for (issuer, ctype) in sorted {
            let mut obj = STObject::new();
            obj.set_account(sf::ISSUER, issuer)?;
            obj.set_vl(sf::CREDENTIAL_TYPE, ctype)?;
            sorted_le.push(sf::CREDENTIAL, obj)?;
        }

        if let Some(domain_id) = ctx.tx.get_h256(&sf::DOMAIN_ID) {
            let dom_k = Keylet::new(domain_id, LedgerEntryType::PermissionedDomain);
            let Some(mut sle_pd) = ctx.view.peek(&dom_k)? else {
                return Ok(TER::TefInternal);
            };
            sle_pd.set_array(sf::ACCEPTED_CREDENTIALS, sorted_le)?;
            ctx.view.update(dom_k.key, sle_pd)?;
            return Ok(TER::TesSuccess);
        }

        let reserve = account_reserve_apply(ctx.view, &owner_sle, 1);
        let post_fee_balance = match owner_sle.get_amount(&sf::BALANCE) {
            Some(STAmount::Xrp {
                drops,
                negative: false,
            }) => drops,
            _ => 0,
        };
        if post_fee_balance < reserve {
            return Ok(TER::TecInsufficientReserve);
        }

        let seq = if ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_1_3) {
            ctx.tx
                .get_u32(&sf::TICKET_SEQUENCE)
                .unwrap_or_else(|| ctx.tx.get_u32(&sf::SEQUENCE).unwrap_or(0))
        } else {
            ctx.tx.get_u32(&sf::SEQUENCE).unwrap_or(0)
        };

        let pd_keylet = Keylet::permissioned_domain(&acct, seq);
        let Some(page) = owner_dir_add(ctx.view, &acct, pd_keylet.key)? else {
            return Ok(TER::TecDirFull);
        };

        let mut sle_pd = STObject::new();
        sle_pd.set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::PermissionedDomain.as_u16(),
        )?;
        sle_pd.set_u32(sf::FLAGS, 0)?;
        sle_pd.set_account(sf::OWNER, acct)?;
        sle_pd.set_u32(sf::SEQUENCE, seq)?;
        sle_pd.set_array(sf::ACCEPTED_CREDENTIALS, sorted_le)?;
        sle_pd.set_u64(sf::OWNER_NODE, page)?;

        let _ = adjust_owner_count(ctx.view, &acct, 1)?;
        ctx.view.insert(pd_keylet.key, sle_pd)?;

        Ok(TER::TesSuccess)
    }
}

/// `PermissionedDomainDelete` (`ttPERMISSIONED_DOMAIN_DELETE = 63`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct PermissionedDomainDelete;

impl Transactor for PermissionedDomainDelete {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::PERMISSIONED_DOMAINS) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.tx.get_h256(&sf::DOMAIN_ID).is_none_or(|d| d.is_zero()) {
            return TER::TemMalformed;
        }
        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(acct) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let Some(domain_id) = ctx.tx.get_h256(&sf::DOMAIN_ID) else {
            return TER::TemMalformed;
        };
        let Ok(Some(sle_domain)) = ctx
            .view
            .read(&Keylet::new(domain_id, LedgerEntryType::PermissionedDomain))
        else {
            return TER::TecNoEntry;
        };
        if sle_domain.get_account(&sf::OWNER) != Some(acct) {
            return TER::TecNoPermission;
        }
        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let domain_id = ctx
            .tx
            .get_h256(&sf::DOMAIN_ID)
            .ok_or(TxEngineError::MissingField("DomainID"))?;
        let dom_k = Keylet::new(domain_id, LedgerEntryType::PermissionedDomain);
        let Some(sle_pd) = ctx.view.peek(&dom_k)? else {
            return Ok(TER::TefInternal);
        };
        let page = sle_pd.get_u64(&sf::OWNER_NODE).unwrap_or(0);
        if !owner_dir_remove(ctx.view, &acct, page, &domain_id, true)? {
            return Ok(TER::TefBadLedger);
        }
        let _ = adjust_owner_count(ctx.view, &acct, -1)?;
        ctx.view.erase(dom_k.key, sle_pd)?;
        Ok(TER::TesSuccess)
    }
}
