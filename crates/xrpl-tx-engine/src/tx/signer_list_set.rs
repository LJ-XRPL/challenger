//! `SignerListSet` (`ttSIGNER_LIST_SET = 12`) transactor implementation.
//!
//! Matches `rippled`'s `SignerListSet.h/.cpp` and `SignerEntries.cpp`.

use xrpl_codec::{sf, LedgerEntryType, STArray, STObject};
use xrpl_crypto::AccountId;

use crate::amendments::feature_ids;
use crate::directory::{adjust_owner_count, owner_dir_add, owner_dir_remove};
use crate::error::TxEngineError;
use crate::flags::{LSF_DISABLE_MASTER, LSF_ONE_OWNER_COUNT, TF_UNIVERSAL_MASK};
use crate::helpers::{account_reserve_apply, SignerEntry, K_MAX_MULTI_SIGNERS};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreflightContext, Transactor};
use crate::view::{ApplyView, ReadView};

#[derive(Debug, Clone, PartialEq, Eq)]
enum SignerListOp {
    Set {
        quorum: u32,
        entries: Vec<SignerEntry>,
    },
    Destroy,
}

/// Deserializes `sfSignerEntries` without rejecting `weight == 0` so `preflight`
/// preserves `rippled`'s exact error precedence (`TemMalformed` count -> `TemBadSigner`
/// duplicate -> `TemBadWeight` zero weight -> `TemBadSigner` self-signer -> `TemBadQuorum`).
fn deserialize_raw_signer_entries(tx: &STObject) -> Result<Vec<SignerEntry>, TER> {
    let Some(arr) = tx.get_array(&sf::SIGNER_ENTRIES) else {
        return Err(TER::TemMalformed);
    };
    let mut out = Vec::with_capacity(arr.len());
    for (wrapper, entry) in arr.iter() {
        if *wrapper != sf::SIGNER_ENTRY {
            return Err(TER::TemMalformed);
        }
        let Some(account) = entry.get_account(&sf::ACCOUNT) else {
            return Err(TER::TemMalformed);
        };
        let Some(weight) = entry.get_u16(&sf::SIGNER_WEIGHT) else {
            return Err(TER::TemMalformed);
        };
        let wallet_locator = entry.get_h256(&sf::WALLET_LOCATOR);
        out.push(SignerEntry {
            account,
            weight,
            wallet_locator,
        });
    }
    Ok(out)
}

fn determine_operation(tx: &STObject) -> Result<SignerListOp, TER> {
    let Some(quorum) = tx.get_u32(&sf::SIGNER_QUORUM) else {
        return Err(TER::TemMalformed);
    };
    let has_entries = tx.contains(&sf::SIGNER_ENTRIES);

    if quorum != 0 && has_entries {
        let mut entries = deserialize_raw_signer_entries(tx)?;
        entries.sort_by_key(|e| e.account);
        Ok(SignerListOp::Set { quorum, entries })
    } else if quorum == 0 && !has_entries {
        Ok(SignerListOp::Destroy)
    } else {
        Err(TER::TemMalformed)
    }
}

fn remove_signers_from_ledger(
    view: &mut dyn ApplyView,
    acct: &AccountId,
) -> Result<TER, TxEngineError> {
    let signers_k = Keylet::signers(acct);
    let Some(signers_sle) = view.peek(&signers_k)? else {
        return Ok(TER::TesSuccess);
    };

    let remove_count: i32 = if signers_sle.is_flag(LSF_ONE_OWNER_COUNT) {
        1
    } else {
        let entry_count = signers_sle
            .get_array(&sf::SIGNER_ENTRIES)
            .map_or(0, |a| a.len());
        2 + entry_count as i32
    };

    let hint = signers_sle.get_u64(&sf::OWNER_NODE).unwrap_or(0);
    if !owner_dir_remove(view, acct, hint, &signers_k.key, false)? {
        return Ok(TER::TefBadLedger);
    }

    let _ = adjust_owner_count(view, acct, -remove_count)?;
    view.erase(signers_k.key, signers_sle)?;
    Ok(TER::TesSuccess)
}

/// `SignerListSet` (`ttSIGNER_LIST_SET = 12`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct SignerListSet;

impl Transactor for SignerListSet {
    fn flags_mask(&self, ctx: &PreflightContext<'_>) -> u32 {
        if ctx.rules.enabled(&feature_ids::FIX_INVALID_TX_FLAGS) {
            TF_UNIVERSAL_MASK
        } else {
            0
        }
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let op = match determine_operation(ctx.tx) {
            Ok(op) => op,
            Err(ter) => return ter,
        };

        let SignerListOp::Set { quorum, entries } = op else {
            return TER::TesSuccess;
        };

        let Some(acct) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };

        if entries.is_empty() || entries.len() > K_MAX_MULTI_SIGNERS {
            return TER::TemMalformed;
        }

        if entries.windows(2).any(|w| w[0].account == w[1].account) {
            return TER::TemBadSigner;
        }

        let mut total_weight: u64 = 0;
        for entry in &entries {
            if entry.weight == 0 {
                return TER::TemBadWeight;
            }
            total_weight = total_weight.saturating_add(u64::from(entry.weight));
            if entry.account == acct {
                return TER::TemBadSigner;
            }
        }

        if quorum == 0 || total_weight < u64::from(quorum) {
            return TER::TemBadQuorum;
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;

        let op = match determine_operation(ctx.tx) {
            Ok(op) => op,
            Err(_) => return Ok(TER::TefInternal),
        };

        match op {
            SignerListOp::Destroy => {
                let Some(sle_acct) = ctx.view.peek(&Keylet::account(&acct))? else {
                    return Ok(TER::TefInternal);
                };
                if sle_acct.is_flag(LSF_DISABLE_MASTER) && !sle_acct.contains(&sf::REGULAR_KEY) {
                    return Ok(TER::TecNoAlternativeKey);
                }
                remove_signers_from_ledger(ctx.view, &acct)
            }
            SignerListOp::Set { quorum, entries } => {
                let rem_ter = remove_signers_from_ledger(ctx.view, &acct)?;
                if !rem_ter.is_tes_success() {
                    return Ok(rem_ter);
                }

                let Some(sle_acct) = ctx.view.peek(&Keylet::account(&acct))? else {
                    return Ok(TER::TefInternal);
                };
                if ctx.pre_fee_balance < account_reserve_apply(ctx.view, &sle_acct, 1) {
                    return Ok(TER::TecInsufficientReserve);
                }

                let signers_k = Keylet::signers(&acct);
                let Some(page) = owner_dir_add(ctx.view, &acct, signers_k.key)? else {
                    return Ok(TER::TecDirFull);
                };

                let mut arr = STArray::new();
                for entry in &entries {
                    let mut entry_obj = STObject::new();
                    entry_obj.set_account(sf::ACCOUNT, entry.account)?;
                    entry_obj.set_u16(sf::SIGNER_WEIGHT, entry.weight)?;
                    if let Some(locator) = entry.wallet_locator {
                        entry_obj.set_h256(sf::WALLET_LOCATOR, locator)?;
                    }
                    arr.push(sf::SIGNER_ENTRY, entry_obj)?;
                }

                let mut sl_sle = STObject::new();
                sl_sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::SignerList.as_u16())?;
                sl_sle.set_u32(sf::FLAGS, LSF_ONE_OWNER_COUNT)?;
                sl_sle.set_u64(sf::OWNER_NODE, page)?;
                sl_sle.set_u32(sf::SIGNER_QUORUM, quorum)?;
                sl_sle.set_u32(sf::SIGNER_LIST_ID, 0)?;
                if ctx
                    .view
                    .rules()
                    .enabled(&feature_ids::FIX_INCLUDE_KEYLET_FIELDS)
                {
                    sl_sle.set_account(sf::OWNER, acct)?;
                }
                sl_sle.set_array(sf::SIGNER_ENTRIES, arr)?;

                ctx.view.insert(signers_k.key, sl_sle)?;
                let _ = adjust_owner_count(ctx.view, &acct, 1)?;
                Ok(TER::TesSuccess)
            }
        }
    }
}
