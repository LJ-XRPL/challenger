//! `LedgerStateFix` (`ttLEDGER_STATE_FIX = 53`) transactor, matching `rippled`'s
//! `src/libxrpl/tx/transactors/system/LedgerStateFix.cpp`.
//!
//! Two fix types exist: `NfTokenPageLink` (1) rebuilds an owner's `NFTokenPage` links, and
//! `BookExchangeRate` (2, gated by `fixCleanup3_2_0`) resets a book directory root's
//! `sfExchangeRate` to the quality encoded in its key.

use xrpl_codec::{sf, LedgerEntryType, SField, STObject};

use crate::amendments::feature_ids;
use crate::error::TxEngineError;
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::tx::nftoken::repair_nftoken_directory_links;
use crate::view::{ApplyView, ReadView};

/// `LedgerFixType` value that repairs `NFTokenPage` directory links (`FixType::NfTokenPageLink`).
pub const FIX_TYPE_NFTOKEN_PAGE_LINK: u16 = 1;
/// `LedgerFixType` value that repairs a book directory `ExchangeRate` (`FixType::BookExchangeRate`).
pub const FIX_TYPE_BOOK_EXCHANGE_RATE: u16 = 2;

/// Fix-specific field for each fix type (`kLedgerFixFields`).
const LEDGER_FIX_FIELDS: [(u16, SField); 2] = [
    (FIX_TYPE_NFTOKEN_PAGE_LINK, sf::OWNER),
    (FIX_TYPE_BOOK_EXCHANGE_RATE, sf::BOOK_DIRECTORY),
];

fn fix_field(fix_type: u16) -> Option<SField> {
    LEDGER_FIX_FIELDS
        .iter()
        .find(|(t, _)| *t == fix_type)
        .map(|(_, f)| *f)
}

fn has_unexpected_fix_field(tx: &STObject, expected: &SField) -> bool {
    LEDGER_FIX_FIELDS
        .iter()
        .any(|(_, f)| f != expected && tx.contains(f))
}

/// Reads a directory node, treating a key that holds another entry type as absent (`rippled`'s
/// `ReadView::read` returns `nullptr` when the keylet type check fails).
fn read_dir_node(view: &dyn ReadView, key: xrpl_crypto::Hash256) -> Option<STObject> {
    view.read(&Keylet::new(key, LedgerEntryType::DirectoryNode))
        .ok()
        .flatten()
}

/// `LedgerStateFix` (`ttLEDGER_STATE_FIX = 53`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct LedgerStateFix;

impl Transactor for LedgerStateFix {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        // Transaction-level amendment from `transactions.macro`.
        if !ctx.rules.enabled(&feature_ids::FIX_NF_TOKEN_PAGE_LINKS) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(fix_type) = ctx.tx.get_u16(&sf::LEDGER_FIX_TYPE) else {
            return TER::TemMalformed;
        };

        match fix_type {
            FIX_TYPE_NFTOKEN_PAGE_LINK => {}
            FIX_TYPE_BOOK_EXCHANGE_RATE => {
                if !ctx.rules.enabled(&feature_ids::FIX_CLEANUP3_2_0) {
                    return TER::TemDisabled;
                }
            }
            _ => return TER::TefInvalidLedgerFixType,
        }

        let Some(expected) = fix_field(fix_type) else {
            return TER::TefInvalidLedgerFixType;
        };

        // Each fix type allows exactly one fix-specific field.
        if !ctx.tx.contains(&expected) || has_unexpected_fix_field(ctx.tx, &expected) {
            return TER::TemInvalid;
        }

        TER::TesSuccess
    }

    fn calculate_base_fee(&self, ctx: &PreclaimContext<'_>) -> u64 {
        // One owner reserve, like AccountDelete (`calculateOwnerReserveFee`).
        ctx.view.fees().reserve_increment_drops
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        match ctx.tx.get_u16(&sf::LEDGER_FIX_TYPE) {
            Some(FIX_TYPE_NFTOKEN_PAGE_LINK) => {
                let Some(owner) = ctx.tx.get_account(&sf::OWNER) else {
                    return TER::TecInternal;
                };
                match ctx.view.read(&Keylet::account(&owner)) {
                    Ok(Some(_)) => TER::TesSuccess,
                    _ => TER::TecObjectNotFound,
                }
            }
            Some(FIX_TYPE_BOOK_EXCHANGE_RATE) => {
                let Some(dir_key) = ctx.tx.get_h256(&sf::BOOK_DIRECTORY) else {
                    return TER::TecInternal;
                };
                let Some(sle) = read_dir_node(ctx.view, dir_key) else {
                    return TER::TecObjectNotFound;
                };

                // Must be the first page of a book directory (has sfExchangeRate).
                let Some(rate) = sle.get_u64(&sf::EXCHANGE_RATE) else {
                    return TER::TecNoPermission;
                };

                // ExchangeRate is already correct, nothing to fix.
                if Keylet::get_quality(&dir_key) == rate {
                    return TER::TecNoPermission;
                }

                TER::TesSuccess
            }
            // preflight only lets valid fix types through.
            _ => TER::TecInternal,
        }
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        match ctx.tx.get_u16(&sf::LEDGER_FIX_TYPE) {
            Some(FIX_TYPE_NFTOKEN_PAGE_LINK) => {
                let owner = ctx
                    .tx
                    .get_account(&sf::OWNER)
                    .ok_or(TxEngineError::MissingField("Owner"))?;
                if !repair_nftoken_directory_links(ctx.view, &owner)? {
                    return Ok(TER::TecFailedProcessing);
                }
                Ok(TER::TesSuccess)
            }
            Some(FIX_TYPE_BOOK_EXCHANGE_RATE) => {
                let dir_key = ctx
                    .tx
                    .get_h256(&sf::BOOK_DIRECTORY)
                    .ok_or(TxEngineError::MissingField("BookDirectory"))?;
                let peeked = match ctx
                    .view
                    .peek(&Keylet::new(dir_key, LedgerEntryType::DirectoryNode))
                {
                    Err(TxEngineError::LedgerEntryTypeMismatch { .. }) => None,
                    other => other?,
                };
                let Some(mut sle) = peeked else {
                    return Ok(TER::TecInternal);
                };
                sle.set_u64(sf::EXCHANGE_RATE, Keylet::get_quality(&dir_key))?;
                ctx.view.update(dir_key, sle)?;
                Ok(TER::TesSuccess)
            }
            // preflight only lets valid fix types through.
            _ => Ok(TER::TecInternal),
        }
    }
}
