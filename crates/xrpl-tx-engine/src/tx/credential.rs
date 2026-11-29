//! Credential transactors (`CredentialCreate` = 58, `CredentialAccept` = 59,
//! `CredentialDelete` = 60), matching `rippled`'s `CredentialCreate.cpp`,
//! `CredentialAccept.cpp`, `CredentialDelete.cpp`, and `CredentialHelpers.cpp`.

use xrpl_codec::{sf, LedgerEntryType, STObject};

use crate::amendments::feature_ids;
use crate::directory::owner_dir_add;
use crate::error::TxEngineError;
use crate::flags::{LSF_ACCEPTED, TF_UNIVERSAL_MASK};
use crate::helpers::{after_time, delete_credential_sle, is_pseudo_account, read_account};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::tx::sponsor::{
    adjust_owner_count_sponsored, check_new_object_reserve, decrease_owner_count_for_object,
    effective_tx_reserve_sponsor,
};
use crate::view::{ApplyView, ReadView};

/// Maximum byte length of `sfURI` on a credential (`Protocol.h::kMaxCredentialUriLength`).
pub const K_MAX_CREDENTIAL_URI_LENGTH: usize = 256;
/// Maximum byte length of `sfCredentialType` (`Protocol.h::kMaxCredentialTypeLength`).
pub const K_MAX_CREDENTIAL_TYPE_LENGTH: usize = 64;

/// `CredentialCreate` (`ttCREDENTIAL_CREATE = 58`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct CredentialCreate;

impl Transactor for CredentialCreate {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::CREDENTIALS) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn flags_mask(&self, ctx: &PreflightContext<'_>) -> u32 {
        if ctx.rules.enabled(&feature_ids::FIX_INVALID_TX_FLAGS) {
            TF_UNIVERSAL_MASK
        } else {
            0
        }
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(subject) = ctx.tx.get_account(&sf::SUBJECT) else {
            return TER::TemMalformed;
        };
        if subject.is_zero() {
            return TER::TemMalformed;
        }

        if ctx.tx.contains(&sf::URI) {
            let Some(uri) = ctx.tx.get_vl(&sf::URI) else {
                return TER::TemMalformed;
            };
            if uri.is_empty() || uri.len() > K_MAX_CREDENTIAL_URI_LENGTH {
                return TER::TemMalformed;
            }
        }

        let Some(cred_type) = ctx.tx.get_vl(&sf::CREDENTIAL_TYPE) else {
            return TER::TemMalformed;
        };
        if cred_type.is_empty() || cred_type.len() > K_MAX_CREDENTIAL_TYPE_LENGTH {
            return TER::TemMalformed;
        }

        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(acct) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let Some(subject) = ctx.tx.get_account(&sf::SUBJECT) else {
            return TER::TemMalformed;
        };
        let Some(cred_type) = ctx.tx.get_vl(&sf::CREDENTIAL_TYPE) else {
            return TER::TemMalformed;
        };

        let Ok(Some(sle_subject)) = read_account(ctx.view, &subject) else {
            return TER::TecNoTarget;
        };

        let Ok(exists) = ctx
            .view
            .exists(&Keylet::credential(&subject, &acct, cred_type))
        else {
            return TER::TefInternal;
        };
        if exists {
            return TER::TecDuplicate;
        }

        if ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_3_0)
            && is_pseudo_account(&sle_subject)
        {
            return TER::TecPseudoAccount;
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let subject = ctx
            .tx
            .get_account(&sf::SUBJECT)
            .ok_or(TxEngineError::MissingField("Subject"))?;
        let cred_type = ctx
            .tx
            .get_vl(&sf::CREDENTIAL_TYPE)
            .ok_or(TxEngineError::MissingField("CredentialType"))?;

        let cred_k = Keylet::credential(&subject, &acct, cred_type);
        let mut sle_cred = STObject::new();
        sle_cred.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Credential.as_u16())?;
        sle_cred.set_u32(sf::FLAGS, 0)?;

        if let Some(exp) = ctx.tx.get_u32(&sf::EXPIRATION) {
            if after_time(ctx.view.parent_close_time(), exp) {
                return Ok(TER::TecExpired);
            }
            sle_cred.set_u32(sf::EXPIRATION, exp)?;
        }

        let Some(sle_issuer) = ctx.view.peek(&Keylet::account(&acct))? else {
            return Ok(TER::TefInternal);
        };
        let sponsor = effective_tx_reserve_sponsor(ctx.tx, &sle_issuer);
        let ter = check_new_object_reserve(ctx, &sle_issuer, sponsor.as_ref())?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }

        sle_cred.set_account(sf::SUBJECT, subject)?;
        sle_cred.set_account(sf::ISSUER, acct)?;
        sle_cred.set_vl(sf::CREDENTIAL_TYPE, cred_type.to_vec())?;
        if let Some(uri) = ctx.tx.get_vl(&sf::URI) {
            sle_cred.set_vl(sf::URI, uri.to_vec())?;
        }
        if let Some(s) = sponsor {
            sle_cred.set_account(sf::SPONSOR, s)?;
        }

        let Some(issuer_page) = owner_dir_add(ctx.view, &acct, cred_k.key)? else {
            return Ok(TER::TecDirFull);
        };
        sle_cred.set_u64(sf::ISSUER_NODE, issuer_page)?;
        adjust_owner_count_sponsored(ctx.view, &acct, sponsor.as_ref(), 1)?;

        if subject == acct {
            sle_cred.set_u32(sf::FLAGS, LSF_ACCEPTED)?;
        } else {
            let Some(subject_page) = owner_dir_add(ctx.view, &subject, cred_k.key)? else {
                return Ok(TER::TecDirFull);
            };
            sle_cred.set_u64(sf::SUBJECT_NODE, subject_page)?;
        }

        ctx.view.insert(cred_k.key, sle_cred)?;
        Ok(TER::TesSuccess)
    }
}

/// `CredentialAccept` (`ttCREDENTIAL_ACCEPT = 59`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct CredentialAccept;

impl Transactor for CredentialAccept {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::CREDENTIALS) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn flags_mask(&self, ctx: &PreflightContext<'_>) -> u32 {
        if ctx.rules.enabled(&feature_ids::FIX_INVALID_TX_FLAGS) {
            TF_UNIVERSAL_MASK
        } else {
            0
        }
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.tx.contains(&sf::ISSUER) {
            return TER::TemMalformed;
        }
        if ctx.tx.get_account(&sf::ISSUER).is_none_or(|a| a.is_zero()) {
            return TER::TemInvalidAccountId;
        }

        let Some(cred_type) = ctx.tx.get_vl(&sf::CREDENTIAL_TYPE) else {
            return TER::TemMalformed;
        };
        if cred_type.is_empty() || cred_type.len() > K_MAX_CREDENTIAL_TYPE_LENGTH {
            return TER::TemMalformed;
        }

        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(subject) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let Some(issuer) = ctx.tx.get_account(&sf::ISSUER) else {
            return TER::TemInvalidAccountId;
        };
        let Some(cred_type) = ctx.tx.get_vl(&sf::CREDENTIAL_TYPE) else {
            return TER::TemMalformed;
        };

        let Ok(true) = ctx.view.exists(&Keylet::account(&issuer)) else {
            return TER::TecNoIssuer;
        };

        let Ok(Some(sle_cred)) = ctx
            .view
            .read(&Keylet::credential(&subject, &issuer, cred_type))
        else {
            return TER::TecNoEntry;
        };

        if sle_cred.is_flag(LSF_ACCEPTED) {
            return TER::TecDuplicate;
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let issuer = ctx
            .tx
            .get_account(&sf::ISSUER)
            .ok_or(TxEngineError::MissingField("Issuer"))?;
        let cred_type = ctx
            .tx
            .get_vl(&sf::CREDENTIAL_TYPE)
            .ok_or(TxEngineError::MissingField("CredentialType"))?;

        let Some(sle_subject) = ctx.view.peek(&Keylet::account(&acct))? else {
            return Ok(TER::TefInternal);
        };
        if ctx.view.peek(&Keylet::account(&issuer))?.is_none() {
            return Ok(TER::TefInternal);
        }

        let sponsor = effective_tx_reserve_sponsor(ctx.tx, &sle_subject);
        let ter = check_new_object_reserve(ctx, &sle_subject, sponsor.as_ref())?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }

        let cred_k = Keylet::credential(&acct, &issuer, cred_type);
        let Some(mut sle_cred) = ctx.view.peek(&cred_k)? else {
            return Ok(TER::TefInternal);
        };

        if let Some(exp) = sle_cred.get_u32(&sf::EXPIRATION) {
            if after_time(ctx.view.parent_close_time(), exp) {
                let err = delete_credential_sle(ctx.view, cred_k.key, sle_cred)?;
                return Ok(if err.is_tes_success() {
                    TER::TecExpired
                } else {
                    err
                });
            }
        }

        sle_cred.set_u32(sf::FLAGS, LSF_ACCEPTED)?;
        decrease_owner_count_for_object(ctx.view, &issuer, &sle_cred, 1)?;
        sle_cred.remove(&sf::SPONSOR);
        if let Some(s) = sponsor {
            sle_cred.set_account(sf::SPONSOR, s)?;
        }
        adjust_owner_count_sponsored(ctx.view, &acct, sponsor.as_ref(), 1)?;
        ctx.view.update(cred_k.key, sle_cred)?;
        Ok(TER::TesSuccess)
    }
}

/// `CredentialDelete` (`ttCREDENTIAL_DELETE = 60`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct CredentialDelete;

impl Transactor for CredentialDelete {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::CREDENTIALS) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn flags_mask(&self, ctx: &PreflightContext<'_>) -> u32 {
        if ctx.rules.enabled(&feature_ids::FIX_INVALID_TX_FLAGS) {
            TF_UNIVERSAL_MASK
        } else {
            0
        }
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let has_subject = ctx.tx.contains(&sf::SUBJECT);
        let has_issuer = ctx.tx.contains(&sf::ISSUER);

        if !has_subject && !has_issuer {
            return TER::TemMalformed;
        }

        if (has_subject && ctx.tx.get_account(&sf::SUBJECT).is_none_or(|a| a.is_zero()))
            || (has_issuer && ctx.tx.get_account(&sf::ISSUER).is_none_or(|a| a.is_zero()))
        {
            return TER::TemInvalidAccountId;
        }

        let Some(cred_type) = ctx.tx.get_vl(&sf::CREDENTIAL_TYPE) else {
            return TER::TemMalformed;
        };
        if cred_type.is_empty() || cred_type.len() > K_MAX_CREDENTIAL_TYPE_LENGTH {
            return TER::TemMalformed;
        }

        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(acct) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let subject = ctx.tx.get_account(&sf::SUBJECT).unwrap_or(acct);
        let issuer = ctx.tx.get_account(&sf::ISSUER).unwrap_or(acct);
        let Some(cred_type) = ctx.tx.get_vl(&sf::CREDENTIAL_TYPE) else {
            return TER::TemMalformed;
        };

        let Ok(true) = ctx
            .view
            .exists(&Keylet::credential(&subject, &issuer, cred_type))
        else {
            return TER::TecNoEntry;
        };

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let subject = ctx.tx.get_account(&sf::SUBJECT).unwrap_or(acct);
        let issuer = ctx.tx.get_account(&sf::ISSUER).unwrap_or(acct);
        let cred_type = ctx
            .tx
            .get_vl(&sf::CREDENTIAL_TYPE)
            .ok_or(TxEngineError::MissingField("CredentialType"))?;

        let cred_k = Keylet::credential(&subject, &issuer, cred_type);
        let Some(sle_cred) = ctx.view.peek(&cred_k)? else {
            return Ok(TER::TefInternal);
        };

        let is_expired = sle_cred
            .get_u32(&sf::EXPIRATION)
            .is_some_and(|exp| after_time(ctx.view.parent_close_time(), exp));
        if subject != acct && issuer != acct && !is_expired {
            return Ok(TER::TecNoPermission);
        }

        delete_credential_sle(ctx.view, cred_k.key, sle_cred)
    }
}
