//! Confidential MPT transactors (XLS-0096, `featureConfidentialTransfer`), matching rippled's
//! `src/libxrpl/tx/transactors/token/ConfidentialMPT*.cpp`.
//!
use xrpl_codec::{sf, SField, STObject, K_MAX_MP_TOKEN_AMOUNT};
use xrpl_crypto::elgamal::{
    convert_context_hash, encrypt_canonical_zero, homomorphic_add, is_valid_ciphertext,
    is_valid_compressed_point, verify_revealed_amount, verify_schnorr_proof, CIPHERTEXT_LEN,
    SCHNORR_PROOF_LEN,
};
use xrpl_crypto::AccountId;

use crate::amendments::feature_ids;
use crate::error::TxEngineError;
use crate::flags::{
    LSF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE, TF_CANCEL_RECOVERY,
    TF_CONFIDENTIAL_MPT_HOLDER_KEY_UPDATE_MASK, TF_HOLDER_KEY_RECOVERY, TF_HOLDER_KEY_ROTATION,
};
use crate::helpers::{is_mpt_authorized, is_mpt_frozen};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{
    default_base_fee, ApplyContext, PreclaimContext, PreflightContext, Transactor,
};
use crate::view::{ApplyView, ReadView};

mod clawback;
mod convert_back;
mod send;
pub use clawback::ConfidentialMPTClawback;
pub use convert_back::ConfidentialMPTConvertBack;
pub use send::ConfidentialMPTSend;

/// Extra base fees charged on every confidential transaction (`kConfidentialFeeMultiplier`).
const CONFIDENTIAL_FEE_MULTIPLIER: u64 = 9;

/// `Transactor::calculateBaseFee(view, tx, kConfidentialFeeMultiplier)`.
fn confidential_base_fee(ctx: &PreclaimContext<'_>) -> u64 {
    default_base_fee(ctx.view, ctx.tx).saturating_add(
        ctx.view
            .fees()
            .base_drops
            .saturating_mul(CONFIDENTIAL_FEE_MULTIPLIER),
    )
}

fn confidential_transfer_enabled(ctx: &PreflightContext<'_>) -> TER {
    if ctx.rules.enabled(&feature_ids::CONFIDENTIAL_TRANSFER) {
        TER::TesSuccess
    } else {
        TER::TemDisabled
    }
}

fn key_rotation_enabled(ctx: &PreflightContext<'_>) -> TER {
    if !ctx
        .rules
        .enabled(&feature_ids::CONFIDENTIAL_MPT_KEY_ROTATION)
    {
        return TER::TemDisabled;
    }
    confidential_transfer_enabled(ctx)
}

fn read_entry_or(view: &dyn ReadView, k: &Keylet, missing: TER) -> Result<STObject, TER> {
    match view.read(k) {
        Ok(Some(sle)) => Ok(sle),
        Ok(None) => Err(missing),
        Err(_) => Err(TER::TefInternal),
    }
}

fn check_account_exists(view: &dyn ReadView, acct: &AccountId, missing: TER) -> Result<(), TER> {
    match view.exists(&Keylet::account(acct)) {
        Ok(true) => Ok(()),
        Ok(false) => Err(missing),
        Err(_) => Err(TER::TefInternal),
    }
}

fn read_confidential_issuance(
    view: &dyn ReadView,
    id: &[u8; 24],
    require_issuer_key: bool,
) -> Result<(Keylet, STObject), TER> {
    let iss_k = Keylet::mptoken_issuance(id);
    let iss = read_entry_or(view, &iss_k, TER::TecObjectNotFound)?;
    if !iss.is_flag(LSF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE)
        || (require_issuer_key && !iss.contains(&sf::ISSUER_ENCRYPTION_KEY))
    {
        return Err(TER::TecNoPermission);
    }
    Ok((iss_k, iss))
}

fn mirrors_current_if_enabled(view: &dyn ReadView, iss: &STObject, tok: &STObject) -> bool {
    !view
        .rules()
        .enabled(&feature_ids::CONFIDENTIAL_MPT_KEY_ROTATION)
        || (is_issuer_mirror_current(iss, tok) && is_auditor_mirror_current(iss, tok))
}

fn stamp_mirror_epochs_if_enabled(
    view: &dyn ReadView,
    iss: &STObject,
    tok: &mut STObject,
) -> Result<(), TxEngineError> {
    if view
        .rules()
        .enabled(&feature_ids::CONFIDENTIAL_MPT_KEY_ROTATION)
    {
        set_issuer_mirror_current(iss, tok)?;
        set_auditor_mirror_epoch(iss, tok)?;
    }
    Ok(())
}

fn homomorphic_update_fields(
    sle: &mut STObject,
    tx: &STObject,
    pairs: [(SField, SField); 3],
    op: fn(&[u8], &[u8]) -> Option<[u8; CIPHERTEXT_LEN]>,
) -> Result<TER, TxEngineError> {
    for (balance, encrypted) in pairs {
        let Some(delta) = tx.get_vl(&encrypted) else {
            if encrypted == sf::AUDITOR_ENCRYPTED_AMOUNT {
                continue;
            }
            return Ok(TER::TecInternal);
        };
        let Some(next) = sle.get_vl(&balance).and_then(|old| op(old, delta)) else {
            return Ok(TER::TecInternal);
        };
        sle.set_vl(balance, next.to_vec())?;
    }
    Ok(TER::TesSuccess)
}

/// Issuer encoded in an `MPTokenIssuanceID` (`MPTIssue::getIssuer`): bytes 4..24.
fn mpt_id_issuer(mpt_id: &[u8; 24]) -> Option<AccountId> {
    AccountId::from_slice(&mpt_id[4..24]).ok()
}

/// `incrementConfidentialVersion`: `+1`, wrapping to 0 at `u32::MAX`. The field is
/// `soeDEFAULT` on `ltMPTOKEN`, so a wrapped 0 makes it absent, as rippled's proxy assign does.
fn increment_confidential_version(sle: &mut STObject) -> Result<(), xrpl_codec::CodecError> {
    let current = sle.get_u32(&sf::CONFIDENTIAL_BALANCE_VERSION).unwrap_or(0);
    if let Some(next) = current.checked_add(1) {
        sle.set_u32(sf::CONFIDENTIAL_BALANCE_VERSION, next)
    } else {
        sle.remove(&sf::CONFIDENTIAL_BALANCE_VERSION);
        Ok(())
    }
}

/// Length of the `ConfidentialMPTMirrorUpdate` equality proof (`kEcEqualityProofLength`).
const EC_EQUALITY_PROOF_LEN: usize = 128;

/// `isIssuerMirrorCurrent`: the issuer mirror exists and was encrypted under the current
/// issuer key epoch.
fn is_issuer_mirror_current(issuance: &STObject, mptoken: &STObject) -> bool {
    mptoken.contains(&sf::ISSUER_ENCRYPTED_BALANCE)
        && mptoken.get_u32(&sf::ISSUER_KEY_MIRROR_EPOCH).unwrap_or(0)
            == issuance.get_u32(&sf::ISSUER_KEY_EPOCH).unwrap_or(0)
}

/// `isAuditorMirrorCurrent`: trivially current without an auditor key; otherwise the auditor
/// mirror exists under the current auditor key epoch.
fn is_auditor_mirror_current(issuance: &STObject, mptoken: &STObject) -> bool {
    if !issuance.contains(&sf::AUDITOR_ENCRYPTION_KEY) {
        return true;
    }
    mptoken.contains(&sf::AUDITOR_ENCRYPTED_BALANCE)
        && mptoken.get_u32(&sf::AUDITOR_KEY_MIRROR_EPOCH).unwrap_or(0)
            == issuance.get_u32(&sf::AUDITOR_KEY_EPOCH).unwrap_or(0)
}

/// `setIssuerMirrorCurrent`: stamp the issuer key epoch and key; both stay absent at epoch 0.
fn set_issuer_mirror_current(
    issuance: &STObject,
    mptoken: &mut STObject,
) -> Result<(), TxEngineError> {
    let epoch = issuance.get_u32(&sf::ISSUER_KEY_EPOCH).unwrap_or(0);
    if epoch != 0 {
        let key = issuance
            .get_vl(&sf::ISSUER_ENCRYPTION_KEY)
            .ok_or(TxEngineError::MissingField("IssuerEncryptionKey"))?;
        mptoken.set_u32(sf::ISSUER_KEY_MIRROR_EPOCH, epoch)?;
        mptoken.set_vl(sf::ISSUER_MIRROR_ENCRYPTION_KEY, key.to_vec())?;
    }
    Ok(())
}

/// `setAuditorMirrorEpoch`: stamp the auditor key epoch on an existing auditor mirror.
fn set_auditor_mirror_epoch(
    issuance: &STObject,
    mptoken: &mut STObject,
) -> Result<(), TxEngineError> {
    if !mptoken.contains(&sf::AUDITOR_ENCRYPTED_BALANCE) {
        return Ok(());
    }
    let epoch = issuance.get_u32(&sf::AUDITOR_KEY_EPOCH).unwrap_or(0);
    if epoch != 0 {
        mptoken.set_u32(sf::AUDITOR_KEY_MIRROR_EPOCH, epoch)?;
    }
    Ok(())
}

fn check_encrypted_amount_format(tx: &STObject) -> TER {
    let (Some(holder), Some(issuer)) = (
        tx.get_vl(&sf::HOLDER_ENCRYPTED_AMOUNT),
        tx.get_vl(&sf::ISSUER_ENCRYPTED_AMOUNT),
    ) else {
        return TER::TemMalformed;
    };
    if !is_valid_ciphertext(holder)
        || !is_valid_ciphertext(issuer)
        || tx
            .get_vl(&sf::AUDITOR_ENCRYPTED_AMOUNT)
            .is_some_and(|a| !is_valid_ciphertext(a))
    {
        return TER::TemBadCiphertext;
    }
    TER::TesSuccess
}

fn check_holder_access(
    view: &dyn ReadView,
    holder: &AccountId,
    id: &[u8; 24],
    iss: &STObject,
) -> TER {
    match is_mpt_frozen(view, holder, id) {
        Ok(true) => TER::TecLocked,
        Ok(false) => require_holder_auth(view, holder, id, iss).unwrap_or(TER::TefInternal),
        Err(_) => TER::TefInternal,
    }
}

/// These callers already verified that the holder has an MPToken. In that case
/// `requireAuth` allows either explicit authorization or a current domain credential.
fn require_holder_auth(
    view: &dyn ReadView,
    holder: &AccountId,
    id: &[u8; 24],
    issuance: &STObject,
) -> Result<TER, TxEngineError> {
    let ter = is_mpt_authorized(view, holder, id, false)?;
    if ter == TER::TecNoAuth {
        if let Some(domain) = issuance.get_h256(&sf::DOMAIN_ID) {
            if crate::helpers::has_domain_credential(view, holder, domain)? {
                return Ok(TER::TesSuccess);
            }
        }
    }
    Ok(ter)
}

fn sequence_proxy(tx: &STObject) -> u32 {
    match tx.get_u32(&sf::SEQUENCE).unwrap_or(0) {
        0 => tx.get_u32(&sf::TICKET_SEQUENCE).unwrap_or(0),
        sequence => sequence,
    }
}

fn check_revealed_amount(tx: &STObject, amount: u64, holder_key: &[u8], iss: &STObject) -> bool {
    let (Some(blinding), Some(holder_ct), Some(issuer_ct), Some(issuer_key)) = (
        tx.get_h256(&sf::BLINDING_FACTOR),
        tx.get_vl(&sf::HOLDER_ENCRYPTED_AMOUNT),
        tx.get_vl(&sf::ISSUER_ENCRYPTED_AMOUNT),
        iss.get_vl(&sf::ISSUER_ENCRYPTION_KEY),
    ) else {
        return false;
    };
    let auditor = match tx.get_vl(&sf::AUDITOR_ENCRYPTED_AMOUNT) {
        Some(ct) => {
            let Some(key) = iss.get_vl(&sf::AUDITOR_ENCRYPTION_KEY) else {
                return false;
            };
            Some((key, ct))
        }
        None => None,
    };
    verify_revealed_amount(
        amount,
        &blinding.0,
        (holder_key, holder_ct),
        (issuer_key, issuer_ct),
        auditor,
    )
}

/// Assign a `SoeDefault` UInt64 (rippled omits the field when the value is zero).
fn set_default_u64(sle: &mut STObject, field: SField, amount: u64) -> Result<(), TxEngineError> {
    if amount == 0 {
        sle.remove(&field);
    } else {
        sle.set_u64(field, amount)?;
    }
    Ok(())
}

/// Convert public MPTs into the holder's confidential inbox; optionally register a key.
pub struct ConfidentialMPTConvert;

impl Transactor for ConfidentialMPTConvert {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        confidential_transfer_enabled(ctx)
    }

    fn calculate_base_fee(&self, ctx: &PreclaimContext<'_>) -> u64 {
        confidential_base_fee(ctx)
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let tx = ctx.tx;
        let (Some(id), Some(amount), Some(_)) = (
            tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID),
            tx.get_u64(&sf::MPT_AMOUNT),
            tx.get_h256(&sf::BLINDING_FACTOR),
        ) else {
            return TER::TemMalformed;
        };
        if mpt_id_issuer(&id.0) == tx.get_account(&sf::ACCOUNT) {
            return TER::TemMalformed;
        }
        if amount > K_MAX_MP_TOKEN_AMOUNT {
            return TER::TemBadAmount;
        }
        match (
            tx.get_vl(&sf::HOLDER_ENCRYPTION_KEY),
            tx.get_vl(&sf::ZK_PROOF),
        ) {
            (Some(key), Some(proof))
                if is_valid_compressed_point(key) && proof.len() == SCHNORR_PROOF_LEN => {}
            (None, None) => {}
            _ => return TER::TemMalformed,
        }
        check_encrypted_amount_format(tx)
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let tx = ctx.tx;
        let Some(account) = tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let (Some(id), Some(amount)) = (
            tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID),
            tx.get_u64(&sf::MPT_AMOUNT),
        ) else {
            return TER::TemMalformed;
        };
        let (iss_k, iss) = match read_confidential_issuance(ctx.view, &id.0, true) {
            Ok(v) => v,
            Err(ter) => return ter,
        };
        if iss.get_account(&sf::ISSUER) == Some(account) {
            return TER::TefInternal;
        }
        if iss.contains(&sf::AUDITOR_ENCRYPTION_KEY) != tx.contains(&sf::AUDITOR_ENCRYPTED_AMOUNT) {
            return TER::TecNoPermission;
        }
        let tok = match read_entry_or(
            ctx.view,
            &Keylet::mptoken(&iss_k.key, &account),
            TER::TecObjectNotFound,
        ) {
            Ok(tok) => tok,
            Err(ter) => return ter,
        };
        if tok.contains(&sf::ISSUER_ENCRYPTED_BALANCE)
            && !mirrors_current_if_enabled(ctx.view, &iss, &tok)
        {
            return TER::TecNoPermission;
        }
        let access = check_holder_access(ctx.view, &account, &id.0, &iss);
        if !access.is_tes_success() {
            return access;
        }
        if tok.get_u64(&sf::MPT_AMOUNT).unwrap_or(0) < amount {
            return TER::TecInsufficientFunds;
        }
        let (key, valid_key_proof) = match (
            tok.get_vl(&sf::HOLDER_ENCRYPTION_KEY),
            tx.get_vl(&sf::HOLDER_ENCRYPTION_KEY),
        ) {
            (None, None) => return TER::TecNoPermission,
            (Some(_), Some(_)) => return TER::TecDuplicate,
            (Some(key), None) => (key, true),
            (None, Some(key)) => {
                let context = convert_context_hash(&account.0, &id.0, sequence_proxy(tx));
                let proof = tx.get_vl(&sf::ZK_PROOF).unwrap_or_default();
                (key, verify_schnorr_proof(key, proof, &context))
            }
        };
        // Run both checks even if key registration failed, as rippled does.
        let valid_amount = check_revealed_amount(tx, amount, key, &iss);
        if !valid_key_proof || !valid_amount {
            return TER::TecBadProof;
        }
        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let tx = ctx.tx;
        let (Some(account), Some(id), Some(amount), Some(holder_ct), Some(issuer_ct)) = (
            tx.get_account(&sf::ACCOUNT),
            tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID),
            tx.get_u64(&sf::MPT_AMOUNT),
            tx.get_vl(&sf::HOLDER_ENCRYPTED_AMOUNT),
            tx.get_vl(&sf::ISSUER_ENCRYPTED_AMOUNT),
        ) else {
            return Ok(TER::TecInternal);
        };
        let iss_k = Keylet::mptoken_issuance(&id.0);
        let tok_k = Keylet::mptoken(&iss_k.key, &account);
        let (Some(mut iss), Some(mut tok)) = (ctx.view.peek(&iss_k)?, ctx.view.peek(&tok_k)?)
        else {
            return Ok(TER::TecInternal);
        };
        if let Some(key) = tx.get_vl(&sf::HOLDER_ENCRYPTION_KEY) {
            tok.set_vl(sf::HOLDER_ENCRYPTION_KEY, key.to_vec())?;
        }
        let Some(public) = tok
            .get_u64(&sf::MPT_AMOUNT)
            .unwrap_or(0)
            .checked_sub(amount)
        else {
            return Ok(TER::TecInternal);
        };
        let Some(confidential) = iss
            .get_u64(&sf::CONFIDENTIAL_OUTSTANDING_AMOUNT)
            .unwrap_or(0)
            .checked_add(amount)
            .filter(|&a| a <= K_MAX_MP_TOKEN_AMOUNT)
        else {
            return Ok(TER::TecInternal);
        };
        set_default_u64(&mut tok, sf::MPT_AMOUNT, public)?;
        set_default_u64(&mut iss, sf::CONFIDENTIAL_OUTSTANDING_AMOUNT, confidential)?;

        match (
            tok.contains(&sf::CONFIDENTIAL_BALANCE_INBOX),
            tok.contains(&sf::ISSUER_ENCRYPTED_BALANCE),
            tok.contains(&sf::CONFIDENTIAL_BALANCE_SPENDING),
        ) {
            (true, true, true) => {
                let ter = homomorphic_update_fields(
                    &mut tok,
                    tx,
                    [
                        (sf::CONFIDENTIAL_BALANCE_INBOX, sf::HOLDER_ENCRYPTED_AMOUNT),
                        (sf::ISSUER_ENCRYPTED_BALANCE, sf::ISSUER_ENCRYPTED_AMOUNT),
                        (sf::AUDITOR_ENCRYPTED_BALANCE, sf::AUDITOR_ENCRYPTED_AMOUNT),
                    ],
                    homomorphic_add,
                )?;
                if !ter.is_tes_success() {
                    return Ok(ter);
                }
            }
            (false, false, false) if !tok.contains(&sf::AUDITOR_ENCRYPTED_BALANCE) => {
                let Some(zero) = tok
                    .get_vl(&sf::HOLDER_ENCRYPTION_KEY)
                    .and_then(|key| encrypt_canonical_zero(key, &account.0, &id.0))
                else {
                    return Ok(TER::TecInternal);
                };
                tok.set_vl(sf::CONFIDENTIAL_BALANCE_INBOX, holder_ct.to_vec())?;
                tok.set_vl(sf::ISSUER_ENCRYPTED_BALANCE, issuer_ct.to_vec())?;
                tok.set_vl(sf::CONFIDENTIAL_BALANCE_SPENDING, zero.to_vec())?;
                tok.remove(&sf::CONFIDENTIAL_BALANCE_VERSION);
                if let Some(ct) = tx.get_vl(&sf::AUDITOR_ENCRYPTED_AMOUNT) {
                    tok.set_vl(sf::AUDITOR_ENCRYPTED_BALANCE, ct.to_vec())?;
                }
                stamp_mirror_epochs_if_enabled(ctx.view, &iss, &mut tok)?;
            }
            _ => return Ok(TER::TecInternal),
        }
        ctx.view.update(iss_k.key, iss)?;
        ctx.view.update(tok_k.key, tok)?;
        Ok(TER::TesSuccess)
    }
}

/// `ConfidentialMPTMergeInbox` (86): folds `ConfidentialBalanceInbox` into
/// `ConfidentialBalanceSpending` and resets the inbox to the canonical encrypted zero.
pub struct ConfidentialMPTMergeInbox;

impl Transactor for ConfidentialMPTMergeInbox {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        confidential_transfer_enabled(ctx)
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let Some(mpt_id) = ctx.tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID) else {
            return TER::TemMalformed;
        };
        // Issuer cannot merge.
        if mpt_id_issuer(&mpt_id.0) == ctx.tx.get_account(&sf::ACCOUNT) {
            return TER::TemMalformed;
        }
        TER::TesSuccess
    }

    fn calculate_base_fee(&self, ctx: &PreclaimContext<'_>) -> u64 {
        confidential_base_fee(ctx)
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(account) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let Some(mpt_id) = ctx.tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID) else {
            return TER::TemMalformed;
        };
        let (iss_k, sle_issuance) = match read_confidential_issuance(ctx.view, &mpt_id.0, false) {
            Ok(v) => v,
            Err(ter) => return ter,
        };
        // Preflight already rejected the ID-derived issuer; the stored issuer must agree.
        if sle_issuance.get_account(&sf::ISSUER) == Some(account) {
            return TER::TefInternal;
        }
        let sle_mptoken = match read_entry_or(
            ctx.view,
            &Keylet::mptoken(&iss_k.key, &account),
            TER::TecObjectNotFound,
        ) {
            Ok(tok) => tok,
            Err(ter) => return ter,
        };
        if !sle_mptoken.contains(&sf::CONFIDENTIAL_BALANCE_INBOX)
            || !sle_mptoken.contains(&sf::CONFIDENTIAL_BALANCE_SPENDING)
            || !sle_mptoken.contains(&sf::HOLDER_ENCRYPTION_KEY)
        {
            return TER::TecNoPermission;
        }

        // checkFrozen(view, account, mptIssue)
        match is_mpt_frozen(ctx.view, &account, &mpt_id.0) {
            Ok(true) => return TER::TecLocked,
            Ok(false) => {}
            Err(_) => return TER::TefInternal,
        }
        // requireAuth(view, mptIssue, account), AuthType::Legacy
        match is_mpt_authorized(ctx.view, &account, &mpt_id.0, false) {
            Ok(ter) => ter,
            Err(_) => TER::TefInternal,
        }
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let account = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let mpt_id = ctx
            .tx
            .get_h192(&sf::MPTOKEN_ISSUANCE_ID)
            .ok_or(TxEngineError::MissingField("MPTokenIssuanceID"))?;
        let iss_k = Keylet::mptoken_issuance(&mpt_id.0);
        let tok_k = Keylet::mptoken(&iss_k.key, &account);
        let Some(mut sle) = ctx.view.peek(&tok_k)? else {
            return Ok(TER::TecInternal);
        };

        let (Some(spending), Some(inbox), Some(holder_key)) = (
            sle.get_vl(&sf::CONFIDENTIAL_BALANCE_SPENDING),
            sle.get_vl(&sf::CONFIDENTIAL_BALANCE_INBOX),
            sle.get_vl(&sf::HOLDER_ENCRYPTION_KEY),
        ) else {
            return Ok(TER::TecInternal);
        };

        // spending = spending + inbox
        let Some(sum) = homomorphic_add(spending, inbox) else {
            return Ok(TER::TecInternal);
        };
        // inbox = canonical (deterministic) encryption of zero
        let Some(zero) = encrypt_canonical_zero(holder_key, &account.0, &mpt_id.0) else {
            return Ok(TER::TecInternal);
        };

        sle.set_vl(sf::CONFIDENTIAL_BALANCE_SPENDING, sum.to_vec())?;
        sle.set_vl(sf::CONFIDENTIAL_BALANCE_INBOX, zero.to_vec())?;
        increment_confidential_version(&mut sle)?;
        ctx.view.update(tok_k.key, sle)?;
        Ok(TER::TesSuccess)
    }
}

/// `ConfidentialMPTMirrorUpdate` (92): re-encrypts a holder's issuer and/or auditor mirror
/// balance under the current issuance key epoch. `sfHolder` present = issuer mode, absent =
/// holder self-migration.
pub struct ConfidentialMPTMirrorUpdate;

impl Transactor for ConfidentialMPTMirrorUpdate {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        key_rotation_enabled(ctx)
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let tx = ctx.tx;
        let Some(mpt_id) = tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID) else {
            return TER::TemMalformed;
        };
        let account = tx.get_account(&sf::ACCOUNT);
        let issuer = mpt_id_issuer(&mpt_id.0);
        match tx.get_account(&sf::HOLDER) {
            // Issuer mode: the submitter is the issuer, not the holder.
            Some(holder) => {
                if account != issuer || account == Some(holder) {
                    return TER::TemMalformed;
                }
            }
            // Holder self-migration: the submitter must not be the issuer.
            None => {
                if account == issuer {
                    return TER::TemMalformed;
                }
            }
        }

        let issuer_amount = tx.get_vl(&sf::ISSUER_ENCRYPTED_AMOUNT);
        let auditor_amount = tx.get_vl(&sf::AUDITOR_ENCRYPTED_AMOUNT);
        if issuer_amount.is_none() && auditor_amount.is_none() {
            return TER::TemMalformed;
        }
        if issuer_amount.is_some_and(|a| a.len() != CIPHERTEXT_LEN)
            || auditor_amount.is_some_and(|a| a.len() != CIPHERTEXT_LEN)
        {
            return TER::TemBadCiphertext;
        }
        if tx.get_vl(&sf::ZK_PROOF).map(<[u8]>::len) != Some(EC_EQUALITY_PROOF_LEN) {
            return TER::TemMalformed;
        }
        if issuer_amount.is_some_and(|a| !is_valid_ciphertext(a))
            || auditor_amount.is_some_and(|a| !is_valid_ciphertext(a))
        {
            return TER::TemBadCiphertext;
        }
        TER::TesSuccess
    }

    fn calculate_base_fee(&self, ctx: &PreclaimContext<'_>) -> u64 {
        confidential_base_fee(ctx)
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(account) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        if let Err(ter) = check_account_exists(ctx.view, &account, TER::TerNoAccount) {
            return ter;
        }
        let Some(mpt_id) = ctx.tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID) else {
            return TER::TemMalformed;
        };
        let (iss_k, sle_issuance) = match read_confidential_issuance(ctx.view, &mpt_id.0, true) {
            Ok(v) => v,
            Err(ter) => return ter,
        };

        let holder = ctx.tx.get_account(&sf::HOLDER);
        let is_issuer = sle_issuance.get_account(&sf::ISSUER) == Some(account);
        if holder.is_some() != is_issuer {
            // Preflight already enforced the issuer/holder combination per mode.
            return TER::TefInternal;
        }
        let holder_id = holder.unwrap_or(account);
        if holder.is_some() {
            if let Err(ter) = check_account_exists(ctx.view, &holder_id, TER::TecNoTarget) {
                return ter;
            }
        }

        let sle_mptoken = match read_entry_or(
            ctx.view,
            &Keylet::mptoken(&iss_k.key, &holder_id),
            TER::TecObjectNotFound,
        ) {
            Ok(tok) => tok,
            Err(ter) => return ter,
        };
        if !sle_mptoken.contains(&sf::ISSUER_ENCRYPTED_BALANCE) {
            return TER::TecNoPermission;
        }

        let has_issuer_amount = ctx.tx.contains(&sf::ISSUER_ENCRYPTED_AMOUNT);
        let has_auditor_amount = ctx.tx.contains(&sf::AUDITOR_ENCRYPTED_AMOUNT);
        if has_auditor_amount && !sle_issuance.contains(&sf::AUDITOR_ENCRYPTION_KEY) {
            return TER::TecNoPermission;
        }
        // A mirror may only be re-encrypted while it is stale.
        if has_issuer_amount && is_issuer_mirror_current(&sle_issuance, &sle_mptoken) {
            return TER::TecNoPermission;
        }
        if has_auditor_amount {
            // Issuer-mode auditor-only migration needs a current issuer mirror.
            if holder.is_some()
                && !has_issuer_amount
                && !is_issuer_mirror_current(&sle_issuance, &sle_mptoken)
            {
                return TER::TecNoPermission;
            }
            if is_auditor_mirror_current(&sle_issuance, &sle_mptoken) {
                return TER::TecNoPermission;
            }
        }

        // Holder self-migration re-encrypts from the spending balance, so the inbox must
        // already be merged (canonical zero).
        if holder.is_none() {
            let (Some(holder_key), true) = (
                sle_mptoken.get_vl(&sf::HOLDER_ENCRYPTION_KEY),
                sle_mptoken.contains(&sf::CONFIDENTIAL_BALANCE_SPENDING),
            ) else {
                return TER::TefInternal;
            };
            let Some(expected_zero) = encrypt_canonical_zero(holder_key, &holder_id.0, &mpt_id.0)
            else {
                return TER::TefInternal;
            };
            if sle_mptoken.get_vl(&sf::CONFIDENTIAL_BALANCE_INBOX) != Some(&expected_zero[..]) {
                return TER::TecNoPermission;
            }
        }

        // rippled 3.x: `TODO: Verify sfZKProof` — no proof check is performed here.
        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let account = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let mpt_id = ctx
            .tx
            .get_h192(&sf::MPTOKEN_ISSUANCE_ID)
            .ok_or(TxEngineError::MissingField("MPTokenIssuanceID"))?;
        let iss_k = Keylet::mptoken_issuance(&mpt_id.0);
        let Some(sle_issuance) = ctx.view.read(&iss_k)? else {
            return Ok(TER::TecInternal);
        };
        let holder_id = ctx.tx.get_account(&sf::HOLDER).unwrap_or(account);
        let tok_k = Keylet::mptoken(&iss_k.key, &holder_id);
        let Some(mut sle) = ctx.view.peek(&tok_k)? else {
            return Ok(TER::TecInternal);
        };

        if let Some(amount) = ctx.tx.get_vl(&sf::ISSUER_ENCRYPTED_AMOUNT) {
            sle.set_vl(sf::ISSUER_ENCRYPTED_BALANCE, amount.to_vec())?;
            set_issuer_mirror_current(&sle_issuance, &mut sle)?;
        }
        if let Some(amount) = ctx.tx.get_vl(&sf::AUDITOR_ENCRYPTED_AMOUNT) {
            sle.set_vl(sf::AUDITOR_ENCRYPTED_BALANCE, amount.to_vec())?;
            set_auditor_mirror_epoch(&sle_issuance, &mut sle)?;
        }

        ctx.view.update(tok_k.key, sle)?;
        Ok(TER::TesSuccess)
    }
}

/// `ConfidentialMPTHolderKeyUpdate` (93): rotates the holder's ElGamal key with re-encrypted
/// balances, records a pending recovery key, or cancels that recovery.
pub struct ConfidentialMPTHolderKeyUpdate;

impl Transactor for ConfidentialMPTHolderKeyUpdate {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        key_rotation_enabled(ctx)
    }

    fn flags_mask(&self, _ctx: &PreflightContext<'_>) -> u32 {
        TF_CONFIDENTIAL_MPT_HOLDER_KEY_UPDATE_MASK
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let tx = ctx.tx;
        let mode =
            tx.flags() & (TF_HOLDER_KEY_ROTATION | TF_HOLDER_KEY_RECOVERY | TF_CANCEL_RECOVERY);
        if mode.count_ones() != 1 {
            return TER::TemInvalidFlag;
        }
        let Some(mpt_id) = tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID) else {
            return TER::TemMalformed;
        };
        // The issuer cannot hold confidential balances.
        if tx.get_account(&sf::ACCOUNT) == mpt_id_issuer(&mpt_id.0) {
            return TER::TemMalformed;
        }

        let holder_key = tx.get_vl(&sf::HOLDER_ENCRYPTION_KEY);
        let spending = tx.get_vl(&sf::CONFIDENTIAL_BALANCE_SPENDING);
        let inbox = tx.get_vl(&sf::CONFIDENTIAL_BALANCE_INBOX);
        let has_proof = tx.contains(&sf::ZK_PROOF);

        if mode == TF_CANCEL_RECOVERY {
            // Cancel carries no key material, balances, or proof.
            if holder_key.is_some() || spending.is_some() || inbox.is_some() || has_proof {
                return TER::TemMalformed;
            }
            return TER::TesSuccess;
        }

        // Rotation and Recovery both require a holder key and a proof.
        let Some(holder_key) = holder_key else {
            return TER::TemMalformed;
        };
        if !has_proof {
            return TER::TemMalformed;
        }
        if mode == TF_HOLDER_KEY_ROTATION && (spending.is_none() || inbox.is_none()) {
            return TER::TemMalformed;
        }
        if mode == TF_HOLDER_KEY_RECOVERY && (spending.is_some() || inbox.is_some()) {
            return TER::TemMalformed;
        }
        if spending.is_some_and(|s| s.len() != CIPHERTEXT_LEN)
            || inbox.is_some_and(|s| s.len() != CIPHERTEXT_LEN)
        {
            return TER::TemBadCiphertext;
        }
        if !is_valid_compressed_point(holder_key) {
            return TER::TemMalformed;
        }
        if spending.is_some_and(|s| !is_valid_ciphertext(s))
            || inbox.is_some_and(|s| !is_valid_ciphertext(s))
        {
            return TER::TemBadCiphertext;
        }
        TER::TesSuccess
    }

    fn calculate_base_fee(&self, ctx: &PreclaimContext<'_>) -> u64 {
        confidential_base_fee(ctx)
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(account) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let Some(mpt_id) = ctx.tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID) else {
            return TER::TemMalformed;
        };
        let (iss_k, _sle_issuance) = match read_confidential_issuance(ctx.view, &mpt_id.0, false) {
            Ok(v) => v,
            Err(ter) => return ter,
        };
        let sle_mptoken = match read_entry_or(
            ctx.view,
            &Keylet::mptoken(&iss_k.key, &account),
            TER::TecObjectNotFound,
        ) {
            Ok(tok) => tok,
            Err(ter) => return ter,
        };
        let Some(current_key) = sle_mptoken.get_vl(&sf::HOLDER_ENCRYPTION_KEY) else {
            return TER::TecNoPermission;
        };
        if !sle_mptoken.contains(&sf::CONFIDENTIAL_BALANCE_SPENDING)
            || !sle_mptoken.contains(&sf::CONFIDENTIAL_BALANCE_INBOX)
        {
            return TER::TecNoPermission;
        }

        let recovery_pending = sle_mptoken.contains(&sf::RECOVERY_KEY);
        if ctx.tx.is_flag(TF_CANCEL_RECOVERY) {
            // Nothing to cancel if no recovery is pending.
            if !recovery_pending {
                return TER::TecNoPermission;
            }
            return TER::TesSuccess;
        }

        if ctx.tx.get_vl(&sf::HOLDER_ENCRYPTION_KEY) == Some(current_key) {
            return TER::TecDuplicate;
        }
        // Recovery mode: reject if a recovery is already pending.
        if ctx.tx.is_flag(TF_HOLDER_KEY_RECOVERY) && recovery_pending {
            return TER::TecNoPermission;
        }
        // rippled 3.x: `TODO: Verify sfZKProof` — no proof check is performed here.
        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let account = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let mpt_id = ctx
            .tx
            .get_h192(&sf::MPTOKEN_ISSUANCE_ID)
            .ok_or(TxEngineError::MissingField("MPTokenIssuanceID"))?;
        let iss_k = Keylet::mptoken_issuance(&mpt_id.0);
        let tok_k = Keylet::mptoken(&iss_k.key, &account);
        let Some(mut sle) = ctx.view.peek(&tok_k)? else {
            return Ok(TER::TecInternal);
        };

        if ctx.tx.is_flag(TF_CANCEL_RECOVERY) {
            // Current key and balances stay untouched.
            sle.remove(&sf::RECOVERY_KEY);
            ctx.view.update(tok_k.key, sle)?;
            return Ok(TER::TesSuccess);
        }

        let Some(new_key) = ctx.tx.get_vl(&sf::HOLDER_ENCRYPTION_KEY) else {
            return Ok(TER::TecInternal);
        };

        if ctx.tx.is_flag(TF_HOLDER_KEY_ROTATION) {
            let (Some(spending), Some(inbox)) = (
                ctx.tx.get_vl(&sf::CONFIDENTIAL_BALANCE_SPENDING),
                ctx.tx.get_vl(&sf::CONFIDENTIAL_BALANCE_INBOX),
            ) else {
                return Ok(TER::TecInternal);
            };
            // Rotation proves the holder still has the old key, so a pending recovery ends.
            sle.set_vl(sf::HOLDER_ENCRYPTION_KEY, new_key.to_vec())?;
            sle.set_vl(sf::CONFIDENTIAL_BALANCE_SPENDING, spending.to_vec())?;
            sle.set_vl(sf::CONFIDENTIAL_BALANCE_INBOX, inbox.to_vec())?;
            sle.remove(&sf::RECOVERY_KEY);
            increment_confidential_version(&mut sle)?;
        } else if ctx.tx.is_flag(TF_HOLDER_KEY_RECOVERY) {
            // Only the pending recovery key is recorded; balances are rewritten elsewhere.
            sle.set_vl(sf::RECOVERY_KEY, new_key.to_vec())?;
        } else {
            return Ok(TER::TecInternal);
        }

        ctx.view.update(tok_k.key, sle)?;
        Ok(TER::TesSuccess)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::amendments::Rules;
    use crate::fees::FeeSettings;
    use crate::flags::{ApplyFlags, TF_FULLY_CANONICAL_SIG};
    use crate::helpers::create_account_root;
    use crate::tx::{preflight_tx, TransactionEngine};
    use crate::view::{OpenView, ReadView};
    use xrpl_codec::{
        sign_transaction, Hash192, LedgerEntryType, STAmount, STObject, TransactionType,
    };
    use xrpl_crypto::{Hash256, KeyType, Seed};

    // Vectors from the reference mpt-crypto C library (WASM build, @xrplf/mpt-crypto),
    // independent of the Rust port. Holder ElGamal key sk = 0x11 * 32;
    // SPENDING = Enc(100, r = 0x22 * 32), INBOX = Enc(25, r = 0x33 * 32).
    // MERGED decrypts to 125 and ZERO to 0 under sk.
    const HOLDER_ID: &str = "37F54033B764CC193BE7779B733472DB948BC3C1";
    const MPT_ID: &str = "00000001DF8C200AA60B4A5831E5BDF9612BED7C75A861D1";
    const PK: &str = "034F355BDCB7CC0AF728EF3CCEB9615D90684BB5B2CA5F859AB0F0B704075871AA";
    const SPENDING: &str = "02466D7FCAE563E5CB09A0D1870BB580344804617879A14949CF22285F1BAE3F27\
                            02B291BD1C648825344321B3025B3A97E0035B1A3B50F9916323036D427319E949";
    const INBOX: &str = "023C72ADDB4FDF09AF94F0C94D7FE92A386A7E70CF8A1D85916386BB2535C7B1B1\
                         021937DF6722C6601E626E645BF9676600FAA41EF282D2FD8C4D34C5EE339716C9";
    const MERGED: &str = "029AC20335EB38768D2052BE1DBBC3C8F6178407458E51E6B4AD22F1D91758895B\
                          03D950ACD380E41F6D21D6DA969D9A7F189B0FB4726CE075C64C1482D24A3A8774";
    const ZERO: &str = "038E0717E69679E7126C603D358A7B70FACB176AA439D24A4457BEBA59DB49E005\
                        03D80E30EC977B8CA9CFE396B3200B0C614F99F9C88E0B4C3E4C573B7EA1F52EAC";
    /// secp256k1 generator, used as the rotated-to holder key.
    const NEW_PK: &str = "0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798";

    const CT: Hash256 = feature_ids::CONFIDENTIAL_TRANSFER;
    const KR: Hash256 = feature_ids::CONFIDENTIAL_MPT_KEY_ROTATION;

    fn unhex(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    fn rules(ids: &[Hash256]) -> Rules {
        Rules::from_ids(std::iter::once(feature_ids::ENFORCE_INVARIANTS).chain(ids.iter().copied()))
    }

    /// Builds a signed holder tx: (type, extra flags, field setter).
    type MakeTx = Box<dyn Fn(TransactionType, u32, &dyn Fn(&mut STObject)) -> STObject>;

    /// Issuer and holder accounts, a confidential-capable issuance, and the holder's
    /// `MPToken` carrying key + spending + inbox; `tweak` edits (issuance, `MPToken`) before
    /// insertion. Returns the view, the `MPToken` keylet and a builder for signed holder txs.
    fn setup(
        ids: &[Hash256],
        tweak: &dyn Fn(&mut STObject, &mut STObject),
    ) -> (OpenView, Keylet, MakeTx) {
        let (issuer_pk, _) = Seed::from_bytes([1u8; 16])
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let (holder_pk, holder_sk) = Seed::from_bytes([2u8; 16])
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let issuer = issuer_pk.account_id();
        let holder = holder_pk.account_id();
        assert_eq!(hex::encode_upper(holder.0), HOLDER_ID);
        let mpt_id = Keylet::make_mpt_id(1, &issuer);
        assert_eq!(hex::encode_upper(mpt_id), MPT_ID);

        let mut view = OpenView::genesis(rules(ids), FeeSettings::default(), true);
        for acct in [issuer, holder] {
            let sle = create_account_root(acct, 100_000_000, 1).unwrap();
            view.raw_insert(Keylet::account(&acct).key, &sle).unwrap();
        }
        view.header_mut().drops = 200_000_000;
        view.header_mut().ledger_seq = 2;

        let iss_k = Keylet::mptoken_issuance(&mpt_id);
        let mut iss = STObject::new();
        iss.set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::MPTokenIssuance.as_u16(),
        )
        .unwrap();
        iss.set_u32(sf::FLAGS, LSF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE)
            .unwrap();
        iss.set_account(sf::ISSUER, issuer).unwrap();
        iss.set_u32(sf::SEQUENCE, 1).unwrap();
        iss.set_u64(sf::OUTSTANDING_AMOUNT, 0).unwrap();
        iss.set_u64(sf::OWNER_NODE, 0).unwrap();

        let tok_k = Keylet::mptoken(&iss_k.key, &holder);
        let mut tok = STObject::new();
        tok.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::MPToken.as_u16())
            .unwrap();
        tok.set_u32(sf::FLAGS, 0).unwrap();
        tok.set_account(sf::ACCOUNT, holder).unwrap();
        tok.set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
            .unwrap();
        tok.set_u64(sf::OWNER_NODE, 0).unwrap();
        tok.set_vl(sf::HOLDER_ENCRYPTION_KEY, unhex(PK)).unwrap();
        tok.set_vl(sf::CONFIDENTIAL_BALANCE_SPENDING, unhex(SPENDING))
            .unwrap();
        tok.set_vl(sf::CONFIDENTIAL_BALANCE_INBOX, unhex(INBOX))
            .unwrap();
        tweak(&mut iss, &mut tok);
        view.raw_insert(iss_k.key, &iss).unwrap();
        view.raw_insert(tok_k.key, &tok).unwrap();

        let make_tx = move |tt: TransactionType, flags: u32, extra: &dyn Fn(&mut STObject)| {
            let mut tx = STObject::new();
            tx.set_u16(sf::TRANSACTION_TYPE, tt.as_u16()).unwrap();
            tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | flags)
                .unwrap();
            tx.set_account(sf::ACCOUNT, holder).unwrap();
            tx.set_u32(sf::SEQUENCE, 1).unwrap();
            tx.set_amount(sf::FEE, STAmount::xrp(1_000).unwrap())
                .unwrap();
            tx.set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
                .unwrap();
            extra(&mut tx);
            sign_transaction(&mut tx, &holder_pk.0, holder_sk.as_secret_key()).unwrap();
            tx
        };
        (view, tok_k, Box::new(make_tx))
    }

    // 1.0.2 reference native library; proof bound to HOLDER_ID, MPT_ID and sequence 1.
    const CONVERT_PROOF: &str = "1ED42710C298E5FEFD58FD4E3E1D44F41237A066222C12DE18952476B7B6F4AE6\
                                 719E9DFBF9A0ACE17899938FF3857C17393640C380BCD3B5D111C21B799D890";
    const ISSUER_CT_25: &str = "023C72ADDB4FDF09AF94F0C94D7FE92A386A7E70CF8A1D85916386BB2535C7B1B1\
                                036F1BC73EB4940A6A6340CD19DBF43FE4FD06853F03DAFBCDF479D2009AB740BC";

    fn convert_tx(
        ids: &[Hash256],
        proof: Vec<u8>,
        issuer_ct: Vec<u8>,
    ) -> (OpenView, Keylet, STObject) {
        let (view, tok_k, make_tx) = setup(ids, &|iss, tok| {
            iss.set_vl(sf::ISSUER_ENCRYPTION_KEY, unhex(NEW_PK))
                .unwrap();
            iss.set_u32(sf::ISSUER_KEY_EPOCH, 1).unwrap();
            iss.set_u64(sf::OUTSTANDING_AMOUNT, 25).unwrap();
            tok.set_u64(sf::MPT_AMOUNT, 25).unwrap();
            for field in [
                sf::HOLDER_ENCRYPTION_KEY,
                sf::CONFIDENTIAL_BALANCE_SPENDING,
                sf::CONFIDENTIAL_BALANCE_INBOX,
            ] {
                tok.remove(&field);
            }
        });
        let tx = make_tx(TransactionType::ConfidentialMPTConvert, 0, &|tx| {
            tx.set_u64(sf::MPT_AMOUNT, 25).unwrap();
            tx.set_vl(sf::HOLDER_ENCRYPTION_KEY, unhex(PK)).unwrap();
            tx.set_vl(sf::HOLDER_ENCRYPTED_AMOUNT, unhex(INBOX))
                .unwrap();
            tx.set_vl(sf::ISSUER_ENCRYPTED_AMOUNT, issuer_ct.clone())
                .unwrap();
            tx.set_h256(sf::BLINDING_FACTOR, Hash256([0x33; 32]))
                .unwrap();
            tx.set_vl(sf::ZK_PROOF, proof.clone()).unwrap();
        });
        (view, tok_k, tx)
    }

    #[test]
    fn convert_dispatch_and_apply_registers_key() {
        let (mut view, tok_k, tx) =
            convert_tx(&[CT, KR], unhex(CONVERT_PROOF), unhex(ISSUER_CT_25));
        assert_eq!(preflight(&tx, &[]), TER::TemDisabled);
        let res = TransactionEngine::new()
            .apply(&mut view, &tx, ApplyFlags::NONE)
            .unwrap();
        assert_eq!(res.ter, TER::TesSuccess);
        let tok = view.read(&tok_k).unwrap().unwrap();
        assert_eq!(tok.get_u64(&sf::MPT_AMOUNT), None);
        assert_eq!(tok.get_u32(&sf::CONFIDENTIAL_BALANCE_VERSION), None);
        assert_eq!(
            tok.get_vl(&sf::HOLDER_ENCRYPTION_KEY),
            Some(unhex(PK).as_slice())
        );
        assert_eq!(
            tok.get_vl(&sf::CONFIDENTIAL_BALANCE_SPENDING),
            Some(unhex(ZERO).as_slice())
        );
        assert_eq!(
            tok.get_vl(&sf::CONFIDENTIAL_BALANCE_INBOX),
            Some(unhex(INBOX).as_slice())
        );
        assert_eq!(
            tok.get_vl(&sf::ISSUER_ENCRYPTED_BALANCE),
            Some(unhex(ISSUER_CT_25).as_slice())
        );
        assert_eq!(tok.get_u32(&sf::ISSUER_KEY_MIRROR_EPOCH), Some(1));
        let id = tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID).unwrap();
        let iss = view
            .read(&Keylet::mptoken_issuance(&id.0))
            .unwrap()
            .unwrap();
        assert_eq!(iss.get_u64(&sf::OUTSTANDING_AMOUNT), Some(25));
        assert_eq!(iss.get_u64(&sf::CONFIDENTIAL_OUTSTANDING_AMOUNT), Some(25));
    }

    #[test]
    fn convert_checks_domain_credentials_without_owner_shortcut() {
        let (view, _, tx) = convert_tx(&[CT], unhex(CONVERT_PROOF), unhex(ISSUER_CT_25));
        let holder = tx.get_account(&sf::ACCOUNT).unwrap();
        let id = tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID).unwrap();
        let issuer = mpt_id_issuer(&id.0).unwrap();
        let iss_k = Keylet::mptoken_issuance(&id.0);
        let domain = Hash256([5; 32]);
        let mut view = view;
        let mut iss = view.read(&iss_k).unwrap().unwrap();
        iss.set_u32(
            sf::FLAGS,
            LSF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE | crate::flags::LSF_MPT_REQUIRE_AUTH,
        )
        .unwrap();
        iss.set_h256(sf::DOMAIN_ID, domain).unwrap();
        view.raw_replace(iss_k.key, &iss).unwrap();
        let mut entry = STObject::new();
        entry.set_account(sf::ISSUER, issuer).unwrap();
        entry
            .set_vl(sf::CREDENTIAL_TYPE, b"member".to_vec())
            .unwrap();
        let mut accepted = xrpl_codec::STArray::new();
        accepted.push(sf::CREDENTIAL, entry.clone()).unwrap();
        let mut domain_sle = STObject::new();
        domain_sle
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::PermissionedDomain.as_u16(),
            )
            .unwrap();
        domain_sle.set_account(sf::OWNER, holder).unwrap();
        domain_sle
            .set_array(sf::ACCEPTED_CREDENTIALS, accepted)
            .unwrap();
        view.raw_insert(domain, &domain_sle).unwrap();
        let engine = TransactionEngine::new();
        let denied = engine
            .apply(&mut view.clone(), &tx, ApplyFlags::NONE)
            .unwrap();
        assert_eq!(denied.ter, TER::TecNoAuth);
        entry
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Credential.as_u16())
            .unwrap();
        entry.set_account(sf::SUBJECT, holder).unwrap();
        entry
            .set_u32(sf::FLAGS, crate::flags::LSF_ACCEPTED)
            .unwrap();
        view.raw_insert(Keylet::credential(&holder, &issuer, b"member").key, &entry)
            .unwrap();
        let permitted = engine.apply(&mut view, &tx, ApplyFlags::NONE).unwrap();
        assert_eq!(permitted.ter, TER::TesSuccess);
    }

    #[test]
    fn convert_rejects_bad_schnorr_length_and_valid_length_bad_proof() {
        let mut proof = unhex(CONVERT_PROOF);
        let (_, _, short_tx) = convert_tx(&[CT], proof[..63].to_vec(), unhex(ISSUER_CT_25));
        assert_eq!(preflight(&short_tx, &[CT]), TER::TemMalformed);
        proof[63] ^= 1;
        let (mut view, tok_k, tx) = convert_tx(&[CT], proof, unhex(ISSUER_CT_25));
        assert_eq!(preflight(&tx, &[CT]), TER::TesSuccess);
        let res = TransactionEngine::new()
            .apply(&mut view, &tx, ApplyFlags::NONE)
            .unwrap();
        assert_eq!(res.ter, TER::TecBadProof);
        assert!(!view
            .read(&tok_k)
            .unwrap()
            .unwrap()
            .contains(&sf::HOLDER_ENCRYPTION_KEY));
    }

    #[test]
    fn convert_rejects_wrong_issuer_ciphertext_with_valid_schnorr() {
        let (mut view, _, tx) = convert_tx(&[CT], unhex(CONVERT_PROOF), unhex(INBOX));
        assert_eq!(preflight(&tx, &[CT]), TER::TesSuccess);
        let res = TransactionEngine::new()
            .apply(&mut view, &tx, ApplyFlags::NONE)
            .unwrap();
        assert_eq!(res.ter, TER::TecBadProof);
    }

    const BACK_COMMITMENT: &str =
        "0208BEAAFFE1B43BD43821F627328266FC1BFCCB89EA51E7BC247D55C9BD99AD3A";
    const ISSUER_CT_100: &str = "02466D7FCAE563E5CB09A0D1870BB580344804617879A14949CF22285F1BAE3F27\
                                 03B57A5D5C279E39948307CEF82F5EC62A57983837C6C3191629D517E3B5206F4E";

    fn convert_back_proof() -> Vec<u8> {
        unhex(include_str!("../../../../fixtures/confidential/convert-back-proof.hex").trim())
    }

    fn convert_back_tx(proof: &[u8], issuer_ct: &str) -> (OpenView, Keylet, STObject) {
        let (view, tok_k, make_tx) = setup(&[CT], &|iss, tok| {
            iss.set_vl(sf::ISSUER_ENCRYPTION_KEY, unhex(NEW_PK))
                .unwrap();
            iss.set_u64(sf::OUTSTANDING_AMOUNT, 125).unwrap();
            iss.set_u64(sf::CONFIDENTIAL_OUTSTANDING_AMOUNT, 125)
                .unwrap();
            tok.set_vl(sf::ISSUER_ENCRYPTED_BALANCE, unhex(ISSUER_CT_100))
                .unwrap();
            tok.set_vl(sf::CONFIDENTIAL_BALANCE_INBOX, unhex(ZERO))
                .unwrap();
        });
        let tx = make_tx(TransactionType::ConfidentialMPTConvertBack, 0, &|tx| {
            tx.set_u64(sf::MPT_AMOUNT, 25).unwrap();
            tx.set_vl(sf::HOLDER_ENCRYPTED_AMOUNT, unhex(INBOX))
                .unwrap();
            tx.set_vl(sf::ISSUER_ENCRYPTED_AMOUNT, unhex(issuer_ct))
                .unwrap();
            tx.set_h256(sf::BLINDING_FACTOR, Hash256([0x33; 32]))
                .unwrap();
            tx.set_vl(sf::BALANCE_COMMITMENT, unhex(BACK_COMMITMENT))
                .unwrap();
            tx.set_vl(sf::ZK_PROOF, proof.to_vec()).unwrap();
        });
        (view, tok_k, tx)
    }

    #[test]
    fn convert_back_dispatch_and_apply_withdraws_from_spending() {
        let (mut view, tok_k, tx) = convert_back_tx(&convert_back_proof(), ISSUER_CT_25);
        assert_eq!(preflight(&tx, &[]), TER::TemDisabled);
        let res = TransactionEngine::new()
            .apply(&mut view, &tx, ApplyFlags::NONE)
            .unwrap();
        assert_eq!(res.ter, TER::TesSuccess);
        let tok = view.read(&tok_k).unwrap().unwrap();
        assert_eq!(tok.get_u64(&sf::MPT_AMOUNT), Some(25));
        assert_eq!(tok.get_u32(&sf::CONFIDENTIAL_BALANCE_VERSION), Some(1));
        assert_eq!(
            hex::encode_upper(tok.get_vl(&sf::CONFIDENTIAL_BALANCE_SPENDING).unwrap()),
            "024F355BDCB7CC0AF728EF3CCEB9615D90684BB5B2CA5F859AB0F0B704075871AA\
             03491F6CBBCD8079D57C6CD212CD1D92EF137EF947D9630424B044C7F4A209BCD4"
        );
        assert_eq!(
            hex::encode_upper(tok.get_vl(&sf::ISSUER_ENCRYPTED_BALANCE).unwrap()),
            "024F355BDCB7CC0AF728EF3CCEB9615D90684BB5B2CA5F859AB0F0B704075871AA\
             03C74A2CE11F8FC4E26E11FF38862B465F82B99FDA38976335B7FE2D52B1B4835D"
        );
        let id = tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID).unwrap();
        let iss = view
            .read(&Keylet::mptoken_issuance(&id.0))
            .unwrap()
            .unwrap();
        assert_eq!(iss.get_u64(&sf::CONFIDENTIAL_OUTSTANDING_AMOUNT), Some(100));
        assert_eq!(iss.get_u64(&sf::OUTSTANDING_AMOUNT), Some(125));
    }

    #[test]
    fn convert_back_rejects_bad_length_and_invalid_proof_components() {
        let proof = convert_back_proof();
        let (_, _, short) = convert_back_tx(&proof[..proof.len() - 1], ISSUER_CT_25);
        assert_eq!(preflight(&short, &[CT]), TER::TemMalformed);
        for offset in [127, 128 + 16 * 33 + 31] {
            let mut bad = proof.clone();
            bad[offset] ^= 1;
            let (mut view, _, tx) = convert_back_tx(&bad, ISSUER_CT_25);
            assert_eq!(preflight(&tx, &[CT]), TER::TesSuccess);
            let res = TransactionEngine::new()
                .apply(&mut view, &tx, ApplyFlags::NONE)
                .unwrap();
            assert_eq!(res.ter, TER::TecBadProof, "proof byte {offset}");
        }
    }

    #[test]
    fn convert_back_rejects_wrong_issuer_ciphertext_with_valid_proof() {
        let (mut view, _, tx) = convert_back_tx(&convert_back_proof(), INBOX);
        let res = TransactionEngine::new()
            .apply(&mut view, &tx, ApplyFlags::NONE)
            .unwrap();
        assert_eq!(res.ter, TER::TecBadProof);
    }

    const CLAWBACK_PROOF: &str =
        "746949850E2DA7779B3154EBBCFD2C17A04F4426790EABB67EFBC68136FEC184A\
                                  DC2958CD3AE5B98145102FB32D1CFA4BA2FBB64E8DB9E70D77CA0DD0204A2C9";

    fn clawback_tx(amount: u64, proof: &[u8]) -> (OpenView, Keylet, STObject) {
        let (view, tok_k, make_tx) = setup(&[CT, KR], &|iss, tok| {
            iss.set_u32(
                sf::FLAGS,
                LSF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE | crate::flags::LSF_MPT_CAN_CLAWBACK,
            )
            .unwrap();
            iss.set_vl(sf::ISSUER_ENCRYPTION_KEY, unhex(NEW_PK))
                .unwrap();
            iss.set_u32(sf::ISSUER_KEY_EPOCH, 1).unwrap();
            iss.set_u64(sf::OUTSTANDING_AMOUNT, 100).unwrap();
            iss.set_u64(sf::CONFIDENTIAL_OUTSTANDING_AMOUNT, 100)
                .unwrap();
            tok.set_vl(sf::ISSUER_ENCRYPTED_BALANCE, unhex(ISSUER_CT_100))
                .unwrap();
            tok.set_vl(sf::CONFIDENTIAL_BALANCE_INBOX, unhex(ZERO))
                .unwrap();
        });
        let (pk, sk) = Seed::from_bytes([1; 16])
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let mut tx = make_tx(TransactionType::ConfidentialMPTClawback, 0, &|tx| {
            let holder = tx.get_account(&sf::ACCOUNT).unwrap();
            tx.set_account(sf::HOLDER, holder).unwrap();
            tx.set_u64(sf::MPT_AMOUNT, amount).unwrap();
            tx.set_vl(sf::ZK_PROOF, proof.to_vec()).unwrap();
        });
        tx.set_account(sf::ACCOUNT, pk.account_id()).unwrap();
        sign_transaction(&mut tx, &pk.0, sk.as_secret_key()).unwrap();
        (view, tok_k, tx)
    }

    #[test]
    fn clawback_dispatch_and_apply_resets_balances_and_burns_supply() {
        let (mut view, tok_k, tx) = clawback_tx(100, &unhex(CLAWBACK_PROOF));
        assert_eq!(preflight(&tx, &[KR]), TER::TemDisabled);
        let res = TransactionEngine::new()
            .apply(&mut view, &tx, ApplyFlags::NONE)
            .unwrap();
        assert_eq!(res.ter, TER::TesSuccess);
        let tok = view.read(&tok_k).unwrap().unwrap();
        for field in [
            sf::CONFIDENTIAL_BALANCE_SPENDING,
            sf::CONFIDENTIAL_BALANCE_INBOX,
        ] {
            assert_eq!(tok.get_vl(&field), Some(unhex(ZERO).as_slice()));
        }
        assert_eq!(tok.get_u32(&sf::CONFIDENTIAL_BALANCE_VERSION), Some(1));
        assert_eq!(tok.get_u32(&sf::ISSUER_KEY_MIRROR_EPOCH), Some(1));
        assert_eq!(
            hex::encode_upper(tok.get_vl(&sf::ISSUER_ENCRYPTED_BALANCE).unwrap()),
            "038E0717E69679E7126C603D358A7B70FACB176AA439D24A4457BEBA59DB49E005\
             038E0717E69679E7126C603D358A7B70FACB176AA439D24A4457BEBA59DB49E005"
        );
        let id = tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID).unwrap();
        let iss = view
            .read(&Keylet::mptoken_issuance(&id.0))
            .unwrap()
            .unwrap();
        assert_eq!(iss.get_u64(&sf::CONFIDENTIAL_OUTSTANDING_AMOUNT), None);
        assert_eq!(iss.get_u64(&sf::OUTSTANDING_AMOUNT), Some(0));
    }

    #[test]
    fn clawback_rejects_bad_length_and_wrong_revealed_amount() {
        let proof = unhex(CLAWBACK_PROOF);
        let (_, _, short) = clawback_tx(100, &proof[..63]);
        assert_eq!(preflight(&short, &[CT]), TER::TemMalformed);
        let (mut view, tok_k, tx) = clawback_tx(99, &proof);
        assert_eq!(preflight(&tx, &[CT]), TER::TesSuccess);
        let res = TransactionEngine::new()
            .apply(&mut view, &tx, ApplyFlags::NONE)
            .unwrap();
        assert_eq!(res.ter, TER::TecBadProof);
        let tok = view.read(&tok_k).unwrap().unwrap();
        assert_eq!(
            tok.get_vl(&sf::ISSUER_ENCRYPTED_BALANCE),
            Some(unhex(ISSUER_CT_100).as_slice())
        );
    }

    const DEST_KEY: &str = "02C6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5";
    const DEST_CT_25: &str = "023C72ADDB4FDF09AF94F0C94D7FE92A386A7E70CF8A1D85916386BB2535C7B1B1\
                              0281DB2D2C92B24B3B280CDEC2F9C044F86AEEB202CB78BCD6F808E4D9CE124DEC";
    const SEND_AMOUNT_COM: &str =
        "020D6DD48F9E2AE84FB6C7702646FA3A75A5773D07D4350DCD7A7FEC655119B9E0";

    fn send_proof() -> Vec<u8> {
        unhex(include_str!("../../../../fixtures/confidential/send-proof-3.hex").trim())
    }

    fn send_tx(proof: &[u8]) -> (OpenView, Keylet, Keylet, STObject) {
        let (mut view, tok_k, make_tx) = setup(&[CT], &|iss, tok| {
            iss.set_u32(
                sf::FLAGS,
                LSF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE | crate::flags::LSF_MPT_CAN_TRANSFER,
            )
            .unwrap();
            iss.set_vl(sf::ISSUER_ENCRYPTION_KEY, unhex(NEW_PK))
                .unwrap();
            iss.set_u64(sf::OUTSTANDING_AMOUNT, 100).unwrap();
            iss.set_u64(sf::CONFIDENTIAL_OUTSTANDING_AMOUNT, 100)
                .unwrap();
            tok.set_vl(sf::ISSUER_ENCRYPTED_BALANCE, unhex(ISSUER_CT_100))
                .unwrap();
            tok.set_vl(sf::CONFIDENTIAL_BALANCE_INBOX, unhex(ZERO))
                .unwrap();
        });
        let dst = AccountId([3; 20]);
        let tx = make_tx(TransactionType::ConfidentialMPTSend, 0, &|tx| {
            tx.set_account(sf::DESTINATION, dst).unwrap();
            for (field, value) in [
                (sf::SENDER_ENCRYPTED_AMOUNT, INBOX),
                (sf::DESTINATION_ENCRYPTED_AMOUNT, DEST_CT_25),
                (sf::ISSUER_ENCRYPTED_AMOUNT, ISSUER_CT_25),
                (sf::AMOUNT_COMMITMENT, SEND_AMOUNT_COM),
                (sf::BALANCE_COMMITMENT, BACK_COMMITMENT),
            ] {
                tx.set_vl(field, unhex(value)).unwrap();
            }
            tx.set_vl(sf::ZK_PROOF, proof.to_vec()).unwrap();
        });
        let id = tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID).unwrap();
        let dst_k = Keylet::mptoken(&Keylet::mptoken_issuance(&id.0).key, &dst);
        view.raw_insert(
            Keylet::account(&dst).key,
            &create_account_root(dst, 100_000_000, 1).unwrap(),
        )
        .unwrap();
        view.header_mut().drops = 300_000_000;
        let mut token = view.read(&tok_k).unwrap().unwrap();
        token.set_account(sf::ACCOUNT, dst).unwrap();
        let dest_key = unhex(DEST_KEY);
        let zero = encrypt_canonical_zero(&dest_key, &dst.0, &id.0).unwrap();
        token.set_vl(sf::HOLDER_ENCRYPTION_KEY, dest_key).unwrap();
        token
            .set_vl(sf::CONFIDENTIAL_BALANCE_SPENDING, zero.to_vec())
            .unwrap();
        token
            .set_vl(sf::CONFIDENTIAL_BALANCE_INBOX, zero.to_vec())
            .unwrap();
        token
            .set_vl(
                sf::ISSUER_ENCRYPTED_BALANCE,
                encrypt_canonical_zero(&unhex(NEW_PK), &dst.0, &id.0)
                    .unwrap()
                    .to_vec(),
            )
            .unwrap();
        view.raw_insert(dst_k.key, &token).unwrap();
        (view, tok_k, dst_k, tx)
    }

    #[test]
    fn send_dispatch_and_apply_rerandomizes_destination() {
        let (mut view, src_k, dst_k, tx) = send_tx(&send_proof());
        assert_eq!(preflight(&tx, &[]), TER::TemDisabled);
        let res = TransactionEngine::new()
            .apply(&mut view, &tx, ApplyFlags::NONE)
            .unwrap();
        assert_eq!(res.ter, TER::TesSuccess);
        let src = view.read(&src_k).unwrap().unwrap();
        let dest = view.read(&dst_k).unwrap().unwrap();
        assert_eq!(src.get_u32(&sf::CONFIDENTIAL_BALANCE_VERSION), Some(1));
        assert_eq!(dest.get_u32(&sf::CONFIDENTIAL_BALANCE_VERSION), None);
        assert_eq!(
            hex::encode_upper(src.get_vl(&sf::CONFIDENTIAL_BALANCE_SPENDING).unwrap()),
            "024F355BDCB7CC0AF728EF3CCEB9615D90684BB5B2CA5F859AB0F0B704075871AA\
             03491F6CBBCD8079D57C6CD212CD1D92EF137EF947D9630424B044C7F4A209BCD4"
        );
        assert_eq!(
            hex::encode_upper(dest.get_vl(&sf::CONFIDENTIAL_BALANCE_INBOX).unwrap()),
            "03054F732FDA846C09FBA640AD08B6F61EA073FB2FF0AEAA28C757FDFD9D33CCE9\
             03D5942781109FC21EC31AE21259563452C677276C11A323A7F4CFB0D12C8B3169"
        );
        assert_eq!(
            hex::encode_upper(dest.get_vl(&sf::ISSUER_ENCRYPTED_BALANCE).unwrap()),
            "03054F732FDA846C09FBA640AD08B6F61EA073FB2FF0AEAA28C757FDFD9D33CCE9\
             035DC1367D16132187A52BD00AE0414EB8F84511D3D5CC0667D927EA0D8F256F32"
        );
    }

    #[test]
    fn send_rejects_bad_length_and_invalid_proof_components() {
        let good = send_proof();
        let (_, _, _, short) = send_tx(&good[..good.len() - 1]);
        assert_eq!(preflight(&short, &[CT]), TER::TemMalformed);
        for offset in [191, 192 + 18 * 33 + 31] {
            let mut bad = good.clone();
            bad[offset] ^= 1;
            let (mut view, _, _, tx) = send_tx(&bad);
            assert_eq!(preflight(&tx, &[CT]), TER::TesSuccess);
            let res = TransactionEngine::new()
                .apply(&mut view, &tx, ApplyFlags::NONE)
                .unwrap();
            assert_eq!(res.ter, TER::TecBadProof, "proof byte {offset}");
        }
    }

    fn merge_tx(ids: &[Hash256]) -> (OpenView, Keylet, STObject) {
        let (view, tok_k, make_tx) = setup(ids, &|_, _| {});
        let tx = make_tx(TransactionType::ConfidentialMPTMergeInbox, 0, &|_| {});
        (view, tok_k, tx)
    }

    /// Rotation to `NEW_PK` with re-encrypted balances. rippled does not verify the proof
    /// (`TODO: Verify sfZKProof`), only requires its presence, so any bytes stand in.
    fn rotate_tx(ids: &[Hash256]) -> (OpenView, Keylet, STObject) {
        let (view, tok_k, make_tx) = setup(ids, &|_, _| {});
        let tx = make_tx(
            TransactionType::ConfidentialMPTHolderKeyUpdate,
            TF_HOLDER_KEY_ROTATION,
            &|tx| {
                tx.set_vl(sf::HOLDER_ENCRYPTION_KEY, unhex(NEW_PK)).unwrap();
                tx.set_vl(sf::CONFIDENTIAL_BALANCE_SPENDING, unhex(MERGED))
                    .unwrap();
                tx.set_vl(sf::CONFIDENTIAL_BALANCE_INBOX, unhex(ZERO))
                    .unwrap();
                tx.set_vl(sf::ZK_PROOF, vec![0xAB; 64]).unwrap();
            },
        );
        (view, tok_k, tx)
    }

    /// Holder self-migration of a stale issuer mirror: issuance key epoch 1, mirror at epoch 0,
    /// inbox already canonical zero. rippled does not verify the proof (`TODO: Verify
    /// sfZKProof`), only its 128-byte length, so any bytes stand in.
    fn mirror_tx(ids: &[Hash256]) -> (OpenView, Keylet, STObject) {
        let (view, tok_k, make_tx) = setup(ids, &|iss, tok| {
            iss.set_vl(sf::ISSUER_ENCRYPTION_KEY, unhex(NEW_PK))
                .unwrap();
            iss.set_u32(sf::ISSUER_KEY_EPOCH, 1).unwrap();
            tok.set_vl(sf::CONFIDENTIAL_BALANCE_INBOX, unhex(ZERO))
                .unwrap();
            tok.set_vl(sf::ISSUER_ENCRYPTED_BALANCE, unhex(SPENDING))
                .unwrap();
        });
        let tx = make_tx(TransactionType::ConfidentialMPTMirrorUpdate, 0, &|tx| {
            tx.set_vl(sf::ISSUER_ENCRYPTED_AMOUNT, unhex(MERGED))
                .unwrap();
            tx.set_vl(sf::ZK_PROOF, vec![0xCD; EC_EQUALITY_PROOF_LEN])
                .unwrap();
        });
        (view, tok_k, tx)
    }

    fn preflight(tx: &STObject, ids: &[Hash256]) -> TER {
        preflight_tx(&rules(ids), tx, ApplyFlags::NONE, None, None)
    }

    #[test]
    fn merge_inbox_is_tem_disabled_when_amendment_off() {
        let (_, _, tx) = merge_tx(&[]);
        assert_eq!(preflight(&tx, &[]), TER::TemDisabled);
    }

    #[test]
    fn merge_inbox_is_not_tem_disabled_when_amendment_on() {
        let (_, _, tx) = merge_tx(&[CT]);
        let ter = preflight(&tx, &[CT]);
        assert_ne!(ter, TER::TemDisabled);
        assert_eq!(ter, TER::TesSuccess);
    }

    /// Fails if the `check_extra_features` gate is removed: with the amendment off the same
    /// ledger and tx would merge the inbox instead of being rejected.
    #[test]
    fn merge_inbox_gate_blocks_apply_and_enabled_apply_matches_reference() {
        let (mut off, tok_k, tx) = merge_tx(&[]);
        let res = TransactionEngine::new()
            .apply(&mut off, &tx, ApplyFlags::NONE)
            .unwrap();
        assert_eq!(res.ter, TER::TemDisabled);
        assert!(!res.applied);
        let tok = off.read(&tok_k).unwrap().unwrap();
        assert_eq!(
            tok.get_vl(&sf::CONFIDENTIAL_BALANCE_INBOX),
            Some(unhex(INBOX).as_slice())
        );
        assert_eq!(tok.get_u32(&sf::CONFIDENTIAL_BALANCE_VERSION), None);

        let (mut on, tok_k, tx) = merge_tx(&[CT]);
        let res = TransactionEngine::new()
            .apply(&mut on, &tx, ApplyFlags::NONE)
            .unwrap();
        assert_eq!(res.ter, TER::TesSuccess);
        assert!(res.applied);
        let tok = on.read(&tok_k).unwrap().unwrap();
        assert_eq!(
            tok.get_vl(&sf::CONFIDENTIAL_BALANCE_SPENDING),
            Some(unhex(MERGED).as_slice())
        );
        assert_eq!(
            tok.get_vl(&sf::CONFIDENTIAL_BALANCE_INBOX),
            Some(unhex(ZERO).as_slice())
        );
        assert_eq!(tok.get_u32(&sf::CONFIDENTIAL_BALANCE_VERSION), Some(1));
    }

    #[test]
    fn holder_key_update_is_tem_disabled_when_amendment_off() {
        // ConfidentialTransfer off (checkExtraFeatures), key rotation on.
        let (_, _, tx) = rotate_tx(&[KR]);
        assert_eq!(preflight(&tx, &[KR]), TER::TemDisabled);
        // Tx-level amendment ConfidentialMPTKeyRotation off.
        let (_, _, tx) = rotate_tx(&[CT]);
        assert_eq!(preflight(&tx, &[CT]), TER::TemDisabled);
    }

    #[test]
    fn holder_key_update_is_not_tem_disabled_when_amendment_on() {
        let (_, _, tx) = rotate_tx(&[CT, KR]);
        let ter = preflight(&tx, &[CT, KR]);
        assert_ne!(ter, TER::TemDisabled);
        assert_eq!(ter, TER::TesSuccess);
    }

    /// Fails if the `ConfidentialTransfer` gate is removed: with only key rotation enabled the
    /// same ledger and tx would rotate the key instead of being rejected.
    #[test]
    fn holder_key_update_gate_blocks_apply_and_enabled_apply_rotates() {
        let (mut off, tok_k, tx) = rotate_tx(&[KR]);
        let res = TransactionEngine::new()
            .apply(&mut off, &tx, ApplyFlags::NONE)
            .unwrap();
        assert_eq!(res.ter, TER::TemDisabled);
        assert!(!res.applied);
        let tok = off.read(&tok_k).unwrap().unwrap();
        assert_eq!(
            tok.get_vl(&sf::HOLDER_ENCRYPTION_KEY),
            Some(unhex(PK).as_slice())
        );

        let (mut on, tok_k, tx) = rotate_tx(&[CT, KR]);
        let res = TransactionEngine::new()
            .apply(&mut on, &tx, ApplyFlags::NONE)
            .unwrap();
        assert_eq!(res.ter, TER::TesSuccess);
        assert!(res.applied);
        let tok = on.read(&tok_k).unwrap().unwrap();
        assert_eq!(
            tok.get_vl(&sf::HOLDER_ENCRYPTION_KEY),
            Some(unhex(NEW_PK).as_slice())
        );
        assert_eq!(
            tok.get_vl(&sf::CONFIDENTIAL_BALANCE_SPENDING),
            Some(unhex(MERGED).as_slice())
        );
        assert_eq!(
            tok.get_vl(&sf::CONFIDENTIAL_BALANCE_INBOX),
            Some(unhex(ZERO).as_slice())
        );
        assert_eq!(tok.get_u32(&sf::CONFIDENTIAL_BALANCE_VERSION), Some(1));
    }

    #[test]
    fn mirror_update_is_tem_disabled_when_amendment_off() {
        // ConfidentialTransfer off (checkExtraFeatures), key rotation on.
        let (_, _, tx) = mirror_tx(&[KR]);
        assert_eq!(preflight(&tx, &[KR]), TER::TemDisabled);
        // Tx-level amendment ConfidentialMPTKeyRotation off.
        let (_, _, tx) = mirror_tx(&[CT]);
        assert_eq!(preflight(&tx, &[CT]), TER::TemDisabled);
    }

    #[test]
    fn mirror_update_is_not_tem_disabled_when_amendment_on() {
        let (_, _, tx) = mirror_tx(&[CT, KR]);
        let ter = preflight(&tx, &[CT, KR]);
        assert_ne!(ter, TER::TemDisabled);
        assert_eq!(ter, TER::TesSuccess);
    }

    /// Fails if the `ConfidentialTransfer` gate is removed: with only key rotation enabled the
    /// same ledger and tx would re-encrypt the mirror instead of being rejected.
    #[test]
    fn mirror_update_gate_blocks_apply_and_enabled_apply_stamps_epoch() {
        let (mut off, tok_k, tx) = mirror_tx(&[KR]);
        let res = TransactionEngine::new()
            .apply(&mut off, &tx, ApplyFlags::NONE)
            .unwrap();
        assert_eq!(res.ter, TER::TemDisabled);
        assert!(!res.applied);
        let tok = off.read(&tok_k).unwrap().unwrap();
        assert_eq!(
            tok.get_vl(&sf::ISSUER_ENCRYPTED_BALANCE),
            Some(unhex(SPENDING).as_slice())
        );
        assert_eq!(tok.get_u32(&sf::ISSUER_KEY_MIRROR_EPOCH), None);

        let (mut on, tok_k, tx) = mirror_tx(&[CT, KR]);
        let res = TransactionEngine::new()
            .apply(&mut on, &tx, ApplyFlags::NONE)
            .unwrap();
        assert_eq!(res.ter, TER::TesSuccess);
        assert!(res.applied);
        let tok = on.read(&tok_k).unwrap().unwrap();
        assert_eq!(
            tok.get_vl(&sf::ISSUER_ENCRYPTED_BALANCE),
            Some(unhex(MERGED).as_slice())
        );
        assert_eq!(tok.get_u32(&sf::ISSUER_KEY_MIRROR_EPOCH), Some(1));
        assert_eq!(
            tok.get_vl(&sf::ISSUER_MIRROR_ENCRYPTION_KEY),
            Some(unhex(NEW_PK).as_slice())
        );
    }
}
