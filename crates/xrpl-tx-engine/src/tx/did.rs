//! DID transactors (`DIDSet` = 49, `DIDDelete` = 50), matching `rippled`'s `DIDSet.cpp` and `DIDDelete.cpp`.

use xrpl_codec::{sf, LedgerEntryType, SField, STObject};

use crate::amendments::feature_ids;
use crate::directory::{adjust_owner_count, owner_dir_add};
use crate::error::TxEngineError;
use crate::flags::TF_UNIVERSAL_MASK;
use crate::helpers::{account_reserve_apply, did_delete_sle};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreflightContext, Transactor};
use crate::view::{ApplyView, ReadView};

/// Maximum byte length of `sfDIDDocument` (`Protocol.h::kMaxDidDocumentLength`).
pub const K_MAX_DID_DOCUMENT_LENGTH: usize = 256;
/// Maximum byte length of `sfURI` (`Protocol.h::kMaxDidUriLength`).
pub const K_MAX_DID_URI_LENGTH: usize = 256;
/// Maximum byte length of `sfData` (`Protocol.h::kMaxDidDataLength`).
pub const K_MAX_DID_DATA_LENGTH: usize = 256;

/// `DIDSet` (`ttDID_SET = 49`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct DIDSet;

impl Transactor for DIDSet {
    fn flags_mask(&self, ctx: &PreflightContext<'_>) -> u32 {
        if ctx.rules.enabled(&feature_ids::FIX_INVALID_TX_FLAGS) {
            TF_UNIVERSAL_MASK
        } else {
            0
        }
    }

    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::DID) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let has_uri = ctx.tx.contains(&sf::URI);
        let has_doc = ctx.tx.contains(&sf::DID_DOCUMENT);
        let has_data = ctx.tx.contains(&sf::DATA);

        if !has_uri && !has_doc && !has_data {
            return TER::TemEmptyDid;
        }

        let uri = ctx.tx.get_vl(&sf::URI);
        let doc = ctx.tx.get_vl(&sf::DID_DOCUMENT);
        let data = ctx.tx.get_vl(&sf::DATA);

        if has_uri
            && uri.is_some_and(<[u8]>::is_empty)
            && has_doc
            && doc.is_some_and(<[u8]>::is_empty)
            && has_data
            && data.is_some_and(<[u8]>::is_empty)
        {
            return TER::TemEmptyDid;
        }

        if uri.is_some_and(|v| v.len() > K_MAX_DID_URI_LENGTH)
            || doc.is_some_and(|v| v.len() > K_MAX_DID_DOCUMENT_LENGTH)
            || data.is_some_and(|v| v.len() > K_MAX_DID_DATA_LENGTH)
        {
            return TER::TemMalformed;
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let did_keylet = Keylet::did(&acct);

        if let Some(mut sle_did) = ctx.view.peek(&did_keylet)? {
            let update_field = |sle: &mut STObject, field: &SField| -> Result<(), TxEngineError> {
                if let Some(val) = ctx.tx.get_vl(field) {
                    if val.is_empty() {
                        sle.remove(field);
                    } else {
                        sle.set_vl(*field, val.to_vec())?;
                    }
                }
                Ok(())
            };
            update_field(&mut sle_did, &sf::URI)?;
            update_field(&mut sle_did, &sf::DID_DOCUMENT)?;
            update_field(&mut sle_did, &sf::DATA)?;

            if !sle_did.contains(&sf::URI)
                && !sle_did.contains(&sf::DID_DOCUMENT)
                && !sle_did.contains(&sf::DATA)
            {
                return Ok(TER::TecEmptyDid);
            }

            ctx.view.update(did_keylet.key, sle_did)?;
            return Ok(TER::TesSuccess);
        }

        let mut sle_did = STObject::new();
        sle_did.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::DID.as_u16())?;
        sle_did.set_u32(sf::FLAGS, 0)?;
        sle_did.set_account(sf::ACCOUNT, acct)?;

        for field in [&sf::URI, &sf::DID_DOCUMENT, &sf::DATA] {
            if let Some(val) = ctx.tx.get_vl(field) {
                if !val.is_empty() {
                    sle_did.set_vl(*field, val.to_vec())?;
                }
            }
        }

        if ctx.view.rules().enabled(&feature_ids::FIX_EMPTY_DID)
            && !sle_did.contains(&sf::URI)
            && !sle_did.contains(&sf::DID_DOCUMENT)
            && !sle_did.contains(&sf::DATA)
        {
            return Ok(TER::TecEmptyDid);
        }

        let acct_keylet = Keylet::account(&acct);
        let Some(sle_acct) = ctx.view.peek(&acct_keylet)? else {
            return Ok(TER::TefInternal);
        };
        let balance = match sle_acct.get_amount(&sf::BALANCE) {
            Some(xrpl_codec::STAmount::Xrp { drops, negative }) if !negative => drops,
            _ => 0,
        };
        let reserve = account_reserve_apply(ctx.view, &sle_acct, 1);
        if balance < reserve {
            return Ok(TER::TecInsufficientReserve);
        }

        let Some(page) = owner_dir_add(ctx.view, &acct, did_keylet.key)? else {
            return Ok(TER::TecDirFull);
        };
        sle_did.set_u64(sf::OWNER_NODE, page)?;
        ctx.view.insert(did_keylet.key, sle_did)?;
        let _ = adjust_owner_count(ctx.view, &acct, 1)?;
        Ok(TER::TesSuccess)
    }
}

/// `DIDDelete` (`ttDID_DELETE = 50`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct DIDDelete;

impl Transactor for DIDDelete {
    fn flags_mask(&self, ctx: &PreflightContext<'_>) -> u32 {
        if ctx.rules.enabled(&feature_ids::FIX_INVALID_TX_FLAGS) {
            TF_UNIVERSAL_MASK
        } else {
            0
        }
    }

    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::DID) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn preflight(&self, _ctx: &PreflightContext<'_>) -> TER {
        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let did_keylet = Keylet::did(&acct);
        let Some(sle_did) = ctx.view.peek(&did_keylet)? else {
            return Ok(TER::TecNoEntry);
        };
        did_delete_sle(ctx.view, did_keylet.key, sle_did, &acct)
    }
}
