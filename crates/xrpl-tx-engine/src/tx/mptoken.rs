//! MPTokensV1 transactors (`MPTokenIssuanceCreate` = 54, `MPTokenIssuanceDestroy` = 55,
//! `MPTokenIssuanceSet` = 56, `MPTokenAuthorize` = 57), matching `rippled`'s
//! `MPTokenIssuanceCreate.cpp`, `MPTokenIssuanceDestroy.cpp`, `MPTokenIssuanceSet.cpp`,
//! `MPTokenAuthorize.cpp`, and `MPTokenHelpers.cpp`.

use xrpl_codec::{sf, LedgerEntryType, STObject, K_MAX_MP_TOKEN_AMOUNT};
use xrpl_crypto::elgamal::is_valid_compressed_point;

use crate::amendments::feature_ids;
use crate::directory::{owner_dir_add, owner_dir_remove};
use crate::error::TxEngineError;
use crate::flags::{
    lsf_mptoken, lsf_mptoken_issuance, LSF_MPT_AUTHORIZED, LSF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE,
    LSF_MPT_CAN_LOCK, LSF_MPT_CAN_TRANSFER, LSF_MPT_LOCKED, LSF_MPT_REQUIRE_AUTH,
    TF_MPTOKEN_AUTHORIZE_MASK, TF_MPTOKEN_ISSUANCE_CREATE_MASK,
    TF_MPTOKEN_ISSUANCE_SET_ENABLE_FLAG_MASK, TF_MPTOKEN_ISSUANCE_SET_MASK, TF_MPT_CAN_CLAWBACK,
    TF_MPT_CAN_ESCROW, TF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE, TF_MPT_CAN_LOCK, TF_MPT_CAN_TRADE,
    TF_MPT_CAN_TRANSFER, TF_MPT_LOCK, TF_MPT_REQUIRE_AUTH, TF_MPT_SET_CAN_CLAWBACK,
    TF_MPT_SET_CAN_ESCROW, TF_MPT_SET_CAN_HOLD_CONFIDENTIAL_BALANCE, TF_MPT_SET_CAN_LOCK,
    TF_MPT_SET_CAN_TRADE, TF_MPT_SET_CAN_TRANSFER, TF_MPT_SET_REQUIRE_AUTH, TF_MPT_UNAUTHORIZE,
    TF_MPT_UNLOCK, TF_UNIVERSAL,
};
use crate::helpers::{is_pseudo_account, read_account};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::transactor::{ApplyContext, PreclaimContext, PreflightContext, Transactor};
use crate::tx::sponsor::{
    adjust_owner_count_sponsored, check_new_object_reserve, decrease_owner_count_for_object,
    effective_owner_count, effective_tx_reserve_sponsor,
};
use crate::view::{ApplyView, ReadView};

/// Maximum `TransferFee` in 1/10 bps (`50.000%`, `Protocol.h::kMaxTransferFee`).
pub const K_MAX_TRANSFER_FEE: u16 = 50_000;
/// Maximum byte length of `sfMPTokenMetadata` (`Protocol.h::kMaxMpTokenMetadataLength`).
pub const K_MAX_MP_TOKEN_METADATA_LENGTH: usize = 1024;

// Immutable flag bits (`sfImmutableFlags`).
const TIF_MPT_CAN_LOCK: u32 = TF_MPT_CAN_LOCK;
const TIF_MPT_REQUIRE_AUTH: u32 = TF_MPT_REQUIRE_AUTH;
const TIF_MPT_CAN_ESCROW: u32 = TF_MPT_CAN_ESCROW;
const TIF_MPT_CAN_TRADE: u32 = TF_MPT_CAN_TRADE;
const TIF_MPT_CAN_TRANSFER: u32 = TF_MPT_CAN_TRANSFER;
const TIF_MPT_CAN_CLAWBACK: u32 = TF_MPT_CAN_CLAWBACK;
const TIF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE: u32 = TF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE;
const LSIF_MPT_METADATA: u32 = 0x0001_0000;
const LSIF_MPT_TRANSFER_FEE: u32 = 0x0002_0000;

const TIF_MPTOKEN_ISSUANCE_IMMUTABLE_MASK: u32 = !(TIF_MPT_CAN_LOCK
    | TIF_MPT_REQUIRE_AUTH
    | TIF_MPT_CAN_ESCROW
    | TIF_MPT_CAN_TRADE
    | TIF_MPT_CAN_TRANSFER
    | TIF_MPT_CAN_CLAWBACK
    | TIF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE
    | LSIF_MPT_METADATA
    | LSIF_MPT_TRANSFER_FEE);

const FLAG_MAPPING: [(u32, u32, u32); 7] = [
    (
        TF_MPT_SET_CAN_LOCK,
        lsf_mptoken_issuance::LSF_MPT_CAN_LOCK,
        TIF_MPT_CAN_LOCK,
    ),
    (
        TF_MPT_SET_REQUIRE_AUTH,
        lsf_mptoken_issuance::LSF_MPT_REQUIRE_AUTH,
        TIF_MPT_REQUIRE_AUTH,
    ),
    (
        TF_MPT_SET_CAN_ESCROW,
        lsf_mptoken_issuance::LSF_MPT_CAN_ESCROW,
        TIF_MPT_CAN_ESCROW,
    ),
    (
        TF_MPT_SET_CAN_TRADE,
        lsf_mptoken_issuance::LSF_MPT_CAN_TRADE,
        TIF_MPT_CAN_TRADE,
    ),
    (
        TF_MPT_SET_CAN_TRANSFER,
        lsf_mptoken_issuance::LSF_MPT_CAN_TRANSFER,
        TIF_MPT_CAN_TRANSFER,
    ),
    (
        TF_MPT_SET_CAN_CLAWBACK,
        lsf_mptoken_issuance::LSF_MPT_CAN_CLAWBACK,
        TIF_MPT_CAN_CLAWBACK,
    ),
    (
        TF_MPT_SET_CAN_HOLD_CONFIDENTIAL_BALANCE,
        LSF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE,
        TIF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE,
    ),
];

/// `MPTokenIssuanceCreate` (`ttMPTOKEN_ISSUANCE_CREATE = 54`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct MPTokenIssuanceCreate;

impl Transactor for MPTokenIssuanceCreate {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::MP_TOKENS_V1) {
            return TER::TemDisabled;
        }
        if ctx.tx.contains(&sf::DOMAIN_ID)
            && !(ctx.rules.enabled(&feature_ids::PERMISSIONED_DOMAINS)
                && ctx.rules.enabled(&feature_ids::SINGLE_ASSET_VAULT))
        {
            return TER::TemDisabled;
        }
        if ctx.tx.contains(&sf::IMMUTABLE_FLAGS) && !ctx.rules.enabled(&feature_ids::DYNAMIC_MPT) {
            return TER::TemDisabled;
        }
        if ctx.tx.is_flag(TF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE)
            && !ctx.rules.enabled(&feature_ids::CONFIDENTIAL_TRANSFER)
        {
            return TER::TemDisabled;
        }
        if let Some(imm) = ctx.tx.get_u32(&sf::IMMUTABLE_FLAGS) {
            if (imm & TIF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE) != 0
                && !ctx.rules.enabled(&feature_ids::CONFIDENTIAL_TRANSFER)
            {
                return TER::TemDisabled;
            }
        }
        TER::TesSuccess
    }

    fn flags_mask(&self, _ctx: &PreflightContext<'_>) -> u32 {
        TF_MPTOKEN_ISSUANCE_CREATE_MASK
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.rules.enabled(&feature_ids::FIX_CLEANUP3_2_0)
            && ctx.tx.contains(&sf::REFERENCE_HOLDING)
        {
            return TER::TemMalformed;
        }

        if let Some(imm) = ctx.tx.get_u32(&sf::IMMUTABLE_FLAGS) {
            if imm == 0 || (imm & TIF_MPTOKEN_ISSUANCE_IMMUTABLE_MASK) != 0 {
                return TER::TemInvalidFlag;
            }
        }

        if let Some(fee) = ctx.tx.get_u16(&sf::TRANSFER_FEE) {
            if fee > K_MAX_TRANSFER_FEE {
                return TER::TemBadTransferFee;
            }
            if fee > 0 && !ctx.tx.is_flag(TF_MPT_CAN_TRANSFER) {
                return TER::TemMalformed;
            }
            if fee > 0 && ctx.tx.is_flag(TF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE) {
                return TER::TemBadTransferFee;
            }
        }

        if ctx.tx.contains(&sf::DOMAIN_ID) {
            let Some(domain) = ctx.tx.get_h256(&sf::DOMAIN_ID) else {
                return TER::TemMalformed;
            };
            if domain.is_zero() || !ctx.tx.is_flag(TF_MPT_REQUIRE_AUTH) {
                return TER::TemMalformed;
            }
        }

        if ctx.tx.contains(&sf::MPTOKEN_METADATA) {
            let Some(meta) = ctx.tx.get_vl(&sf::MPTOKEN_METADATA) else {
                return TER::TemMalformed;
            };
            if meta.is_empty() || meta.len() > K_MAX_MP_TOKEN_METADATA_LENGTH {
                return TER::TemMalformed;
            }
        }

        if ctx.tx.contains(&sf::MAXIMUM_AMOUNT) {
            let Some(max_amt) = ctx.tx.get_u64(&sf::MAXIMUM_AMOUNT) else {
                return TER::TemMalformed;
            };
            if max_amt == 0 || max_amt > K_MAX_MP_TOKEN_AMOUNT {
                return TER::TemMalformed;
            }
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let Some(sle_acct) = ctx.view.peek(&Keylet::account(&acct))? else {
            return Ok(TER::TecInternal);
        };

        let sponsor = effective_tx_reserve_sponsor(ctx.tx, &sle_acct);
        let ter = check_new_object_reserve(ctx, &sle_acct, sponsor.as_ref())?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }

        let seq = ctx
            .tx
            .get_u32(&sf::TICKET_SEQUENCE)
            .unwrap_or_else(|| ctx.tx.get_u32(&sf::SEQUENCE).unwrap_or(0));
        let mpt_id = Keylet::make_mpt_id(seq, &acct);
        let iss_k = Keylet::mptoken_issuance(&mpt_id);

        let Some(page) = owner_dir_add(ctx.view, &acct, iss_k.key)? else {
            return Ok(TER::TecDirFull);
        };

        let mut sle = STObject::new();
        sle.set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::MPTokenIssuance.as_u16(),
        )?;
        sle.set_u32(sf::FLAGS, ctx.tx.flags() & !TF_UNIVERSAL)?;
        sle.set_account(sf::ISSUER, acct)?;
        sle.set_u64(sf::OUTSTANDING_AMOUNT, 0)?;
        sle.set_u64(sf::OWNER_NODE, page)?;
        sle.set_u32(sf::SEQUENCE, seq)?;

        if let Some(max_amt) = ctx.tx.get_u64(&sf::MAXIMUM_AMOUNT) {
            sle.set_u64(sf::MAXIMUM_AMOUNT, max_amt)?;
        }
        if let Some(scale) = ctx.tx.get_u8(&sf::ASSET_SCALE) {
            if scale != 0 {
                sle.set_u8(sf::ASSET_SCALE, scale)?;
            }
        }
        if let Some(fee) = ctx.tx.get_u16(&sf::TRANSFER_FEE) {
            if fee != 0 {
                sle.set_u16(sf::TRANSFER_FEE, fee)?;
            }
        }
        if let Some(meta) = ctx.tx.get_vl(&sf::MPTOKEN_METADATA) {
            sle.set_vl(sf::MPTOKEN_METADATA, meta.to_vec())?;
        }
        if let Some(domain_id) = ctx.tx.get_h256(&sf::DOMAIN_ID) {
            sle.set_h256(sf::DOMAIN_ID, domain_id)?;
        }
        if let Some(imm) = ctx.tx.get_u32(&sf::IMMUTABLE_FLAGS) {
            sle.set_u32(sf::IMMUTABLE_FLAGS, imm)?;
        }

        if let Some(s) = sponsor {
            sle.set_account(sf::SPONSOR, s)?;
        }

        ctx.view.insert(iss_k.key, sle)?;
        adjust_owner_count_sponsored(ctx.view, &acct, sponsor.as_ref(), 1)?;
        Ok(TER::TesSuccess)
    }
}

/// `MPTokenIssuanceDestroy` (`ttMPTOKEN_ISSUANCE_DESTROY = 55`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct MPTokenIssuanceDestroy;

impl Transactor for MPTokenIssuanceDestroy {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::MP_TOKENS_V1) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID).is_none() {
            return TER::TemMalformed;
        }
        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(acct) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let Some(mpt_id) = ctx.tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID) else {
            return TER::TemMalformed;
        };
        let Ok(Some(sle_mpt)) = ctx.view.read(&Keylet::mptoken_issuance(&mpt_id.0)) else {
            return TER::TecObjectNotFound;
        };
        if sle_mpt.get_account(&sf::ISSUER) != Some(acct) {
            return TER::TecNoPermission;
        }
        if sle_mpt.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0) != 0 {
            return TER::TecHasObligations;
        }
        if sle_mpt.get_u64(&sf::LOCKED_AMOUNT).unwrap_or(0) != 0 {
            return TER::TecHasObligations;
        }
        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let mpt_id = ctx
            .tx
            .get_h192(&sf::MPTOKEN_ISSUANCE_ID)
            .ok_or(TxEngineError::MissingField("MPTokenIssuanceID"))?;
        let iss_k = Keylet::mptoken_issuance(&mpt_id.0);
        let Some(sle_mpt) = ctx.view.peek(&iss_k)? else {
            return Ok(TER::TecInternal);
        };
        if sle_mpt.get_account(&sf::ISSUER) != Some(acct) {
            return Ok(TER::TecInternal);
        }
        let page = sle_mpt.get_u64(&sf::OWNER_NODE).unwrap_or(0);
        if !owner_dir_remove(ctx.view, &acct, page, &iss_k.key, false)? {
            return Ok(TER::TefBadLedger);
        }
        crate::tx::sponsor::decrease_owner_count_for_object(ctx.view, &acct, &sle_mpt, 1)?;
        ctx.view.erase(iss_k.key, sle_mpt)?;
        Ok(TER::TesSuccess)
    }
}

/// Pure key-epoch transition helper for [`MPTokenIssuanceSet::do_apply`]:
/// - When `can_rotate && rotating`, increments `current.unwrap_or(0)` via `checked_add(1)`,
///   returning `Ok(Some(next))` or `Err(TER::TecInternal)` on `u32::MAX` overflow.
/// - Otherwise leaves `current` unchanged and returns `Ok(current)`.
pub fn next_mptoken_key_epoch(
    current: Option<u32>,
    can_rotate: bool,
    rotating: bool,
) -> Result<Option<u32>, TER> {
    if can_rotate && rotating {
        current
            .unwrap_or(0)
            .checked_add(1)
            .map(Some)
            .ok_or(TER::TecInternal)
    } else {
        Ok(current)
    }
}

/// `MPTokenIssuanceSet` (`ttMPTOKEN_ISSUANCE_SET = 56`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct MPTokenIssuanceSet;

impl Transactor for MPTokenIssuanceSet {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::MP_TOKENS_V1) {
            return TER::TemDisabled;
        }
        if ctx.tx.contains(&sf::DOMAIN_ID)
            && !(ctx.rules.enabled(&feature_ids::PERMISSIONED_DOMAINS)
                && ctx.rules.enabled(&feature_ids::SINGLE_ASSET_VAULT))
        {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn flags_mask(&self, _ctx: &PreflightContext<'_>) -> u32 {
        TF_MPTOKEN_ISSUANCE_SET_MASK
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID).is_none() {
            return TER::TemMalformed;
        }

        let tx_flags = ctx.tx.flags();
        let enable_flags = tx_flags & TF_MPTOKEN_ISSUANCE_SET_ENABLE_FLAG_MASK;
        let has_metadata = ctx.tx.contains(&sf::MPTOKEN_METADATA);
        let has_transfer_fee = ctx.tx.contains(&sf::TRANSFER_FEE);
        let immutable_flags = ctx.tx.get_u32(&sf::IMMUTABLE_FLAGS);
        let is_mutate =
            enable_flags != 0 || has_metadata || has_transfer_fee || immutable_flags.is_some();

        let has_issuer_key = ctx.tx.contains(&sf::ISSUER_ENCRYPTION_KEY);
        let has_auditor_key = ctx.tx.contains(&sf::AUDITOR_ENCRYPTION_KEY);
        let enable_privacy = (enable_flags & TF_MPT_SET_CAN_HOLD_CONFIDENTIAL_BALANCE) != 0;
        let has_domain = ctx.tx.contains(&sf::DOMAIN_ID);
        let has_holder = ctx.tx.contains(&sf::HOLDER);

        if is_mutate && !ctx.rules.enabled(&feature_ids::DYNAMIC_MPT) {
            return TER::TemDisabled;
        }

        let set_conf_imm =
            immutable_flags.is_some_and(|f| (f & TIF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE) != 0);
        if (has_issuer_key || has_auditor_key || enable_privacy || set_conf_imm)
            && !ctx.rules.enabled(&feature_ids::CONFIDENTIAL_TRANSFER)
        {
            return TER::TemDisabled;
        }

        if has_domain && has_holder {
            return TER::TemMalformed;
        }
        if enable_privacy && has_holder {
            return TER::TemMalformed;
        }
        if ctx.tx.is_flag(TF_MPT_LOCK) && ctx.tx.is_flag(TF_MPT_UNLOCK) {
            return TER::TemInvalidFlag;
        }

        let acct = ctx.tx.get_account(&sf::ACCOUNT);
        let holder = ctx.tx.get_account(&sf::HOLDER);
        if has_holder && (holder.is_none() || holder == acct) {
            return TER::TemMalformed;
        }

        if (ctx.rules.enabled(&feature_ids::SINGLE_ASSET_VAULT)
            || ctx.rules.enabled(&feature_ids::DYNAMIC_MPT)
            || ctx.rules.enabled(&feature_ids::CONFIDENTIAL_TRANSFER))
            && tx_flags == 0
            && !has_domain
            && !has_issuer_key
            && !has_auditor_key
            && !is_mutate
        {
            return TER::TemMalformed;
        }

        if ctx.rules.enabled(&feature_ids::DYNAMIC_MPT) {
            if is_mutate && has_holder {
                return TER::TemMalformed;
            }
            if is_mutate && (ctx.tx.is_flag(TF_MPT_LOCK) || ctx.tx.is_flag(TF_MPT_UNLOCK)) {
                return TER::TemMalformed;
            }
            if let Some(fee) = ctx.tx.get_u16(&sf::TRANSFER_FEE) {
                if fee > K_MAX_TRANSFER_FEE || (fee > 0 && enable_privacy) {
                    return TER::TemBadTransferFee;
                }
            }
            if let Some(meta) = ctx.tx.get_vl(&sf::MPTOKEN_METADATA) {
                if meta.len() > K_MAX_MP_TOKEN_METADATA_LENGTH {
                    return TER::TemMalformed;
                }
            }
            if let Some(imm) = immutable_flags {
                if imm == 0 || (imm & TIF_MPTOKEN_ISSUANCE_IMMUTABLE_MASK) != 0 {
                    return TER::TemInvalidFlag;
                }
            }
        }

        if has_holder && (has_issuer_key || has_auditor_key) {
            return TER::TemMalformed;
        }
        if has_issuer_key
            && !ctx
                .tx
                .get_vl(&sf::ISSUER_ENCRYPTION_KEY)
                .is_some_and(is_valid_compressed_point)
        {
            return TER::TemMalformed;
        }
        if has_auditor_key
            && !ctx
                .tx
                .get_vl(&sf::AUDITOR_ENCRYPTION_KEY)
                .is_some_and(is_valid_compressed_point)
        {
            return TER::TemMalformed;
        }

        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(acct) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let Some(mpt_id) = ctx.tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID) else {
            return TER::TemMalformed;
        };
        let iss_k = Keylet::mptoken_issuance(&mpt_id.0);
        let Ok(Some(sle_iss)) = ctx.view.read(&iss_k) else {
            return TER::TecObjectNotFound;
        };

        if !sle_iss.is_flag(LSF_MPT_CAN_LOCK) {
            if !ctx.view.rules().enabled(&feature_ids::SINGLE_ASSET_VAULT)
                && !ctx.view.rules().enabled(&feature_ids::DYNAMIC_MPT)
            {
                return TER::TecNoPermission;
            }
            if ctx.tx.is_flag(TF_MPT_LOCK) || ctx.tx.is_flag(TF_MPT_UNLOCK) {
                return TER::TecNoPermission;
            }
        }

        if sle_iss.get_account(&sf::ISSUER) != Some(acct) {
            return TER::TecNoPermission;
        }

        if let Some(holder) = ctx.tx.get_account(&sf::HOLDER) {
            let Ok(true) = ctx.view.exists(&Keylet::account(&holder)) else {
                return TER::TecNoDst;
            };
            let Ok(true) = ctx.view.exists(&Keylet::mptoken(&iss_k.key, &holder)) else {
                return TER::TecObjectNotFound;
            };
        }

        if let Some(domain_id) = ctx.tx.get_h256(&sf::DOMAIN_ID) {
            if !sle_iss.is_flag(LSF_MPT_REQUIRE_AUTH) {
                return TER::TecNoPermission;
            }
            if !domain_id.is_zero() {
                let Ok(true) = ctx
                    .view
                    .exists(&Keylet::new(domain_id, LedgerEntryType::PermissionedDomain))
                else {
                    return TER::TecObjectNotFound;
                };
            }
        }

        let current_imm = sle_iss.get_u32(&sf::IMMUTABLE_FLAGS).unwrap_or(0);
        let enable_flags = ctx.tx.flags() & TF_MPTOKEN_ISSUANCE_SET_ENABLE_FLAG_MASK;
        if enable_flags != 0 {
            for (set_flag, _ledger_flag, imm_flag) in FLAG_MAPPING {
                if ctx.tx.is_flag(set_flag) && (current_imm & imm_flag) != 0 {
                    return TER::TecNoPermission;
                }
            }
        }

        if (current_imm & LSIF_MPT_METADATA) != 0 && ctx.tx.contains(&sf::MPTOKEN_METADATA) {
            return TER::TecNoPermission;
        }

        if let Some(fee) = ctx.tx.get_u16(&sf::TRANSFER_FEE) {
            if fee > 0
                && !sle_iss.is_flag(LSF_MPT_CAN_TRANSFER)
                && (enable_flags & TF_MPT_SET_CAN_TRANSFER) == 0
            {
                return TER::TecNoPermission;
            }
            if fee > 0 && sle_iss.is_flag(LSF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE) {
                return TER::TecNoPermission;
            }
            if (current_imm & LSIF_MPT_TRANSFER_FEE) != 0 {
                return TER::TecNoPermission;
            }
        }

        // Confidential transfer encryption key & capability checks (`MPTokenIssuanceSet.cpp`).
        let can_rotate_key = ctx
            .view
            .rules()
            .enabled(&feature_ids::CONFIDENTIAL_MPT_KEY_ROTATION);
        let tx_has_issuer_key = ctx.tx.contains(&sf::ISSUER_ENCRYPTION_KEY);
        let tx_has_auditor_key = ctx.tx.contains(&sf::AUDITOR_ENCRYPTION_KEY);
        let sle_has_issuer_key = sle_iss.contains(&sf::ISSUER_ENCRYPTION_KEY);
        let sle_has_auditor_key = sle_iss.contains(&sf::AUDITOR_ENCRYPTION_KEY);

        if can_rotate_key {
            let registers_auditor_key = tx_has_auditor_key && !sle_has_auditor_key;
            let issuer_key_exists = sle_has_issuer_key || tx_has_issuer_key;
            if registers_auditor_key && !issuer_key_exists {
                return TER::TecNoPermission;
            }
            if tx_has_issuer_key
                && sle_has_issuer_key
                && ctx.tx.get_vl(&sf::ISSUER_ENCRYPTION_KEY)
                    == sle_iss.get_vl(&sf::ISSUER_ENCRYPTION_KEY)
            {
                return TER::TecDuplicate;
            }
            if tx_has_auditor_key
                && sle_has_auditor_key
                && ctx.tx.get_vl(&sf::AUDITOR_ENCRYPTION_KEY)
                    == sle_iss.get_vl(&sf::AUDITOR_ENCRYPTION_KEY)
            {
                return TER::TecDuplicate;
            }
            if tx_has_issuer_key
                && sle_has_issuer_key
                && sle_iss.get_u32(&sf::ISSUER_KEY_EPOCH).unwrap_or(0) == u32::MAX
            {
                return TER::TecNoPermission;
            }
            if tx_has_auditor_key
                && sle_has_auditor_key
                && sle_iss.get_u32(&sf::AUDITOR_KEY_EPOCH).unwrap_or(0) == u32::MAX
            {
                return TER::TecNoPermission;
            }
        } else {
            if tx_has_issuer_key && sle_has_issuer_key {
                return TER::TecNoPermission;
            }
            if tx_has_auditor_key && sle_has_auditor_key {
                return TER::TecNoPermission;
            }
        }

        let enables_confidential_balance =
            (enable_flags & TF_MPT_SET_CAN_HOLD_CONFIDENTIAL_BALANCE) != 0;
        if enables_confidential_balance && sle_iss.get_u16(&sf::TRANSFER_FEE).unwrap_or(0) > 0 {
            return TER::TecNoPermission;
        }
        if (tx_has_issuer_key || tx_has_auditor_key)
            && !sle_iss.is_flag(LSF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE)
            && !enables_confidential_balance
        {
            return TER::TecNoPermission;
        }

        let has_confidential_oa = sle_iss
            .get_u64(&sf::CONFIDENTIAL_OUTSTANDING_AMOUNT)
            .unwrap_or(0)
            > 0;
        if !can_rotate_key && (tx_has_issuer_key || tx_has_auditor_key) && has_confidential_oa {
            return TER::TecNoPermission;
        }
        if enables_confidential_balance && has_confidential_oa {
            return TER::TecNoPermission;
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let mpt_id = ctx
            .tx
            .get_h192(&sf::MPTOKEN_ISSUANCE_ID)
            .ok_or(TxEngineError::MissingField("MPTokenIssuanceID"))?;
        let iss_k = Keylet::mptoken_issuance(&mpt_id.0);
        let holder = ctx.tx.get_account(&sf::HOLDER);

        let target_k = if let Some(h) = holder {
            Keylet::mptoken(&iss_k.key, &h)
        } else {
            iss_k
        };
        let Some(mut sle) = ctx.view.peek(&target_k)? else {
            return Ok(TER::TecInternal);
        };

        let flags_in = sle.flags();
        let mut flags_out = flags_in;

        // `lsfMPTLocked` is `0x0000_0001` on both `ltMPTOKEN` and `ltMPTOKEN_ISSUANCE`.
        if ctx.tx.is_flag(TF_MPT_LOCK) {
            flags_out |= LSF_MPT_LOCKED;
        } else if ctx.tx.is_flag(TF_MPT_UNLOCK) {
            flags_out &= !LSF_MPT_LOCKED;
        }

        let enable_flags = ctx.tx.flags() & TF_MPTOKEN_ISSUANCE_SET_ENABLE_FLAG_MASK;
        if enable_flags != 0 {
            for (set_flag, ledger_flag, _imm_flag) in FLAG_MAPPING {
                if ctx.tx.is_flag(set_flag) {
                    flags_out |= ledger_flag;
                }
            }
        }

        if flags_in != flags_out {
            sle.set_u32(sf::FLAGS, flags_out)?;
        }

        if let Some(imm) = ctx.tx.get_u32(&sf::IMMUTABLE_FLAGS) {
            if sle.get_u16(&sf::LEDGER_ENTRY_TYPE)
                != Some(LedgerEntryType::MPTokenIssuance.as_u16())
            {
                return Ok(TER::TecInternal);
            }
            let prev = sle.get_u32(&sf::IMMUTABLE_FLAGS).unwrap_or(0);
            sle.set_u32(sf::IMMUTABLE_FLAGS, prev | imm)?;
        }

        if let Some(fee) = ctx.tx.get_u16(&sf::TRANSFER_FEE) {
            if fee == 0 {
                sle.remove(&sf::TRANSFER_FEE);
            } else {
                sle.set_u16(sf::TRANSFER_FEE, fee)?;
            }
        }

        if let Some(meta) = ctx.tx.get_vl(&sf::MPTOKEN_METADATA) {
            if meta.is_empty() {
                sle.remove(&sf::MPTOKEN_METADATA);
            } else {
                sle.set_vl(sf::MPTOKEN_METADATA, meta.to_vec())?;
            }
        }

        if let Some(domain_id) = ctx.tx.get_h256(&sf::DOMAIN_ID) {
            if domain_id.is_zero() {
                sle.remove(&sf::DOMAIN_ID);
            } else {
                sle.set_h256(sf::DOMAIN_ID, domain_id)?;
            }
        }

        let can_rotate_key = ctx
            .view
            .rules()
            .enabled(&feature_ids::CONFIDENTIAL_MPT_KEY_ROTATION);

        if let Some(issuer_key) = ctx.tx.get_vl(&sf::ISSUER_ENCRYPTION_KEY) {
            if issuer_key.is_empty() {
                return Ok(TER::TecInternal);
            }
            let rotating = sle.contains(&sf::ISSUER_ENCRYPTION_KEY);
            sle.set_vl(sf::ISSUER_ENCRYPTION_KEY, issuer_key.to_vec())?;
            let cur_epoch = sle.get_u32(&sf::ISSUER_KEY_EPOCH);
            match next_mptoken_key_epoch(cur_epoch, can_rotate_key, rotating) {
                Ok(next) if next != cur_epoch => {
                    if let Some(next_epoch) = next {
                        sle.set_u32(sf::ISSUER_KEY_EPOCH, next_epoch)?;
                    }
                }
                Ok(_) => {}
                Err(ter) => return Ok(ter),
            }
        }

        if let Some(auditor_key) = ctx.tx.get_vl(&sf::AUDITOR_ENCRYPTION_KEY) {
            if auditor_key.is_empty() {
                return Ok(TER::TecInternal);
            }
            let rotating = sle.contains(&sf::AUDITOR_ENCRYPTION_KEY);
            sle.set_vl(sf::AUDITOR_ENCRYPTION_KEY, auditor_key.to_vec())?;
            let cur_epoch = sle.get_u32(&sf::AUDITOR_KEY_EPOCH);
            match next_mptoken_key_epoch(cur_epoch, can_rotate_key, rotating) {
                Ok(next) if next != cur_epoch => {
                    if let Some(next_epoch) = next {
                        sle.set_u32(sf::AUDITOR_KEY_EPOCH, next_epoch)?;
                    }
                }
                Ok(_) => {}
                Err(ter) => return Ok(ter),
            }
        }

        ctx.view.update(target_k.key, sle)?;
        Ok(TER::TesSuccess)
    }
}

/// `MPTokenAuthorize` (`ttMPTOKEN_AUTHORIZE = 57`) transactor.
#[derive(Debug, Clone, Copy, Default)]
pub struct MPTokenAuthorize;

impl Transactor for MPTokenAuthorize {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if !ctx.rules.enabled(&feature_ids::MP_TOKENS_V1) {
            return TER::TemDisabled;
        }
        TER::TesSuccess
    }

    fn flags_mask(&self, _ctx: &PreflightContext<'_>) -> u32 {
        TF_MPTOKEN_AUTHORIZE_MASK
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID).is_none() {
            return TER::TemMalformed;
        }
        if ctx.tx.contains(&sf::HOLDER)
            && ctx.tx.get_account(&sf::HOLDER) == ctx.tx.get_account(&sf::ACCOUNT)
        {
            return TER::TemMalformed;
        }
        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let Some(acct) = ctx.tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let Some(mpt_id) = ctx.tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID) else {
            return TER::TemMalformed;
        };
        let iss_k = Keylet::mptoken_issuance(&mpt_id.0);
        let Ok(sle_iss) = ctx.view.read(&iss_k) else {
            return TER::TefInternal;
        };

        let Some(holder) = ctx.tx.get_account(&sf::HOLDER) else {
            // Holder path (opt-in or unauthorize).
            let Ok(sle_mpt) = ctx.view.read(&Keylet::mptoken(&iss_k.key, &acct)) else {
                return TER::TefInternal;
            };

            if ctx.tx.is_flag(TF_MPT_UNAUTHORIZE) {
                let Some(sle_mpt) = sle_mpt else {
                    return TER::TecObjectNotFound;
                };
                if sle_mpt.get_u64(&sf::MPT_AMOUNT).unwrap_or(0) != 0
                    || sle_mpt.get_u64(&sf::LOCKED_AMOUNT).unwrap_or(0) != 0
                {
                    if sle_iss.is_none() {
                        return TER::TefInternal;
                    }
                    return TER::TecHasObligations;
                }
                if ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_4_0) {
                    if sle_iss.is_some() && sle_mpt.is_flag(lsf_mptoken::LSF_MPT_LOCKED) {
                        return TER::TecNoPermission;
                    }
                } else if ctx.view.rules().enabled(&feature_ids::SINGLE_ASSET_VAULT)
                    && sle_mpt.is_flag(lsf_mptoken::LSF_MPT_LOCKED)
                {
                    return TER::TecNoPermission;
                }
                if ctx
                    .view
                    .rules()
                    .enabled(&feature_ids::CONFIDENTIAL_TRANSFER)
                    && sle_iss.as_ref().is_some_and(|iss| {
                        iss.get_u64(&sf::CONFIDENTIAL_OUTSTANDING_AMOUNT)
                            .unwrap_or(0)
                            != 0
                    })
                    && (sle_mpt.contains(&sf::CONFIDENTIAL_BALANCE_INBOX)
                        || sle_mpt.contains(&sf::CONFIDENTIAL_BALANCE_SPENDING))
                {
                    return TER::TecHasObligations;
                }
                return TER::TesSuccess;
            }

            let Some(sle_iss) = sle_iss else {
                return TER::TecObjectNotFound;
            };
            if sle_iss.get_account(&sf::ISSUER) == Some(acct) {
                return TER::TecNoPermission;
            }
            if sle_mpt.is_some() {
                return TER::TecDuplicate;
            }
            return TER::TesSuccess;
        };

        // Issuer path (authorize or unauthorize a holder).
        let Ok(Some(sle_holder)) = read_account(ctx.view, &holder) else {
            return TER::TecNoDst;
        };
        let Some(sle_iss) = sle_iss else {
            return TER::TecObjectNotFound;
        };
        if sle_iss.get_account(&sf::ISSUER) != Some(acct) {
            return TER::TecNoPermission;
        }
        if !sle_iss.is_flag(LSF_MPT_REQUIRE_AUTH) {
            return TER::TecNoAuth;
        }
        let Ok(true) = ctx.view.exists(&Keylet::mptoken(&iss_k.key, &holder)) else {
            return TER::TecObjectNotFound;
        };
        if is_pseudo_account(&sle_holder) {
            return TER::TecNoPermission;
        }

        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let acct = ctx
            .tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let mpt_id = ctx
            .tx
            .get_h192(&sf::MPTOKEN_ISSUANCE_ID)
            .ok_or(TxEngineError::MissingField("MPTokenIssuanceID"))?;
        let iss_k = Keylet::mptoken_issuance(&mpt_id.0);

        let Some(sle_acct) = ctx.view.peek(&Keylet::account(&acct))? else {
            return Ok(TER::TecInternal);
        };

        let Some(holder) = ctx.tx.get_account(&sf::HOLDER) else {
            let tok_k = Keylet::mptoken(&iss_k.key, &acct);

            if ctx.tx.is_flag(TF_MPT_UNAUTHORIZE) {
                let Some(sle_mpt) = ctx.view.peek(&tok_k)? else {
                    return Ok(TER::TecInternal);
                };
                if sle_mpt.get_u64(&sf::MPT_AMOUNT).unwrap_or(0) != 0
                    || (ctx.view.rules().enabled(&feature_ids::FIX_CLEANUP3_1_3)
                        && sle_mpt.get_u64(&sf::LOCKED_AMOUNT).unwrap_or(0) != 0)
                {
                    return Ok(TER::TecInternal);
                }
                let page = sle_mpt.get_u64(&sf::OWNER_NODE).unwrap_or(0);
                if !owner_dir_remove(ctx.view, &acct, page, &tok_k.key, false)? {
                    return Ok(TER::TecInternal);
                }
                decrease_owner_count_for_object(ctx.view, &acct, &sle_mpt, 1)?;
                ctx.view.erase(tok_k.key, sle_mpt)?;
                return Ok(TER::TesSuccess);
            }

            let sponsor = effective_tx_reserve_sponsor(ctx.tx, &sle_acct);
            // Free-tier shortcut for first two owned objects (`MPTokenHelpers.cpp:258`);
            // bypassed when a reserve sponsor is present on the transaction.
            let owner_count = effective_owner_count(&sle_acct);
            if sponsor.is_some() || owner_count >= 2 {
                let ter = check_new_object_reserve(ctx, &sle_acct, sponsor.as_ref())?;
                if !ter.is_tes_success() {
                    return Ok(ter);
                }
            }

            let Some(page) = owner_dir_add(ctx.view, &acct, tok_k.key)? else {
                return Ok(TER::TecDirFull);
            };

            let mut sle_tok = STObject::new();
            sle_tok.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::MPToken.as_u16())?;
            sle_tok.set_u32(sf::FLAGS, 0)?;
            sle_tok.set_account(sf::ACCOUNT, acct)?;
            sle_tok.set_h192(sf::MPTOKEN_ISSUANCE_ID, mpt_id)?;
            sle_tok.set_u64(sf::OWNER_NODE, page)?;
            if let Some(s) = sponsor {
                sle_tok.set_account(sf::SPONSOR, s)?;
            }

            ctx.view.insert(tok_k.key, sle_tok)?;
            adjust_owner_count_sponsored(ctx.view, &acct, sponsor.as_ref(), 1)?;
            return Ok(TER::TesSuccess);
        };

        // Issuer path: set or clear `lsfMPTAuthorized` on holder's `ltMPTOKEN`.
        let tok_k = Keylet::mptoken(&iss_k.key, &holder);
        let Some(mut sle_mpt) = ctx.view.peek(&tok_k)? else {
            return Ok(TER::TecInternal);
        };
        if ctx.tx.is_flag(TF_MPT_UNAUTHORIZE) {
            sle_mpt.clear_flag(LSF_MPT_AUTHORIZED);
        } else {
            sle_mpt.set_flag(LSF_MPT_AUTHORIZED);
        }
        ctx.view.update(tok_k.key, sle_mpt)?;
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
    use crate::view::OpenView;
    use xrpl_codec::{sign_transaction, Hash192, STAmount, TransactionType};
    use xrpl_crypto::elgamal::encrypt_canonical_zero;
    use xrpl_crypto::{KeyType, Seed};

    const KEY_1: &str = "0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798";
    const KEY_2: &str = "02C6047F9441ED7D6D3045406E95C07CD85C778E4B8CEF3CA7ABAC09B95C709EE5";
    const KEY_3: &str = "034F355BDCB7CC0AF728EF3CCEB9615D90684BB5B2CA5F859AB0F0B704075871AA";

    fn unhex(s: &str) -> Vec<u8> {
        hex::decode(s).unwrap()
    }

    #[test]
    fn mptoken_issuance_set_validates_encryption_keys_and_increments_epochs() {
        let (issuer_pk, issuer_sk) = Seed::from_bytes([21u8; 16])
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let (holder_pk, holder_sk) = Seed::from_bytes([22u8; 16])
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let (dest_pk, _) = Seed::from_bytes([23u8; 16])
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let issuer = issuer_pk.account_id();
        let holder = holder_pk.account_id();
        let dest = dest_pk.account_id();
        let mpt_id = Keylet::make_mpt_id(1, &issuer);
        let iss_k = Keylet::mptoken_issuance(&mpt_id);

        let rules = Rules::from_ids([
            feature_ids::ENFORCE_INVARIANTS,
            feature_ids::MP_TOKENS_V1,
            feature_ids::DYNAMIC_MPT,
            feature_ids::CONFIDENTIAL_TRANSFER,
            feature_ids::CONFIDENTIAL_MPT_KEY_ROTATION,
        ]);
        let mut view = OpenView::genesis(rules.clone(), FeeSettings::default(), true);
        for acct in [issuer, holder, dest] {
            let sle = create_account_root(acct, 100_000_000, 1).unwrap();
            view.raw_insert(Keylet::account(&acct).key, &sle).unwrap();
        }
        view.header_mut().drops = 300_000_000;
        view.header_mut().ledger_seq = 2;

        let mut iss = STObject::new();
        iss.set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::MPTokenIssuance.as_u16(),
        )
        .unwrap();
        iss.set_u32(
            sf::FLAGS,
            LSF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE | LSF_MPT_CAN_TRANSFER,
        )
        .unwrap();
        iss.set_account(sf::ISSUER, issuer).unwrap();
        iss.set_u32(sf::SEQUENCE, 1).unwrap();
        iss.set_u64(sf::OUTSTANDING_AMOUNT, 100).unwrap();
        iss.set_u64(sf::CONFIDENTIAL_OUTSTANDING_AMOUNT, 100)
            .unwrap();
        iss.set_u64(sf::OWNER_NODE, 0).unwrap();
        view.raw_insert(iss_k.key, &iss).unwrap();

        let make_set = |seq: u32, extra: &dyn Fn(&mut STObject)| {
            let mut tx = STObject::new();
            tx.set_u16(
                sf::TRANSACTION_TYPE,
                TransactionType::MPTokenIssuanceSet.as_u16(),
            )
            .unwrap();
            tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
            tx.set_account(sf::ACCOUNT, issuer).unwrap();
            tx.set_u32(sf::SEQUENCE, seq).unwrap();
            tx.set_amount(sf::FEE, STAmount::xrp(1_000).unwrap())
                .unwrap();
            tx.set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
                .unwrap();
            extra(&mut tx);
            sign_transaction(&mut tx, &issuer_pk.0, issuer_sk.as_secret_key()).unwrap();
            tx
        };

        // 1. Empty and malformed encryption keys must be rejected in preflight.
        for bad_key in [vec![], vec![0x02; 32], vec![0x04; 33], vec![0x02; 34]] {
            let bad_issuer = make_set(1, &|tx| {
                tx.set_vl(sf::ISSUER_ENCRYPTION_KEY, bad_key.clone())
                    .unwrap();
            });
            assert_eq!(
                preflight_tx(&rules, &bad_issuer, ApplyFlags::NONE, None, None),
                TER::TemMalformed
            );
            let bad_auditor = make_set(1, &|tx| {
                tx.set_vl(sf::AUDITOR_ENCRYPTION_KEY, bad_key.clone())
                    .unwrap();
            });
            assert_eq!(
                preflight_tx(&rules, &bad_auditor, ApplyFlags::NONE, None, None),
                TER::TemMalformed
            );
        }

        let engine = TransactionEngine::new();

        // 2. Register initial IssuerEncryptionKey and AuditorEncryptionKey (epochs stay absent/0).
        let reg_tx = make_set(1, &|tx| {
            tx.set_vl(sf::ISSUER_ENCRYPTION_KEY, unhex(KEY_1)).unwrap();
            tx.set_vl(sf::AUDITOR_ENCRYPTION_KEY, unhex(KEY_2)).unwrap();
        });
        assert_eq!(
            engine
                .apply(&mut view, &reg_tx, ApplyFlags::NONE)
                .unwrap()
                .ter,
            TER::TesSuccess
        );
        let iss_sle = view.read(&iss_k).unwrap().unwrap();
        assert_eq!(
            iss_sle.get_vl(&sf::ISSUER_ENCRYPTION_KEY),
            Some(unhex(KEY_1).as_slice())
        );
        assert_eq!(iss_sle.get_u32(&sf::ISSUER_KEY_EPOCH), None);
        assert_eq!(iss_sle.get_u32(&sf::AUDITOR_KEY_EPOCH), None);

        // Insert a holder MPToken whose mirrors are at epoch 0 (current before rotation).
        let zero_holder = encrypt_canonical_zero(&unhex(KEY_3), &holder.0, &mpt_id).unwrap();
        let zero_issuer = encrypt_canonical_zero(&unhex(KEY_1), &holder.0, &mpt_id).unwrap();
        let zero_auditor = encrypt_canonical_zero(&unhex(KEY_2), &holder.0, &mpt_id).unwrap();
        let tok_k = Keylet::mptoken(&iss_k.key, &holder);
        let mut tok = STObject::new();
        tok.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::MPToken.as_u16())
            .unwrap();
        tok.set_u32(sf::FLAGS, 0).unwrap();
        tok.set_account(sf::ACCOUNT, holder).unwrap();
        tok.set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
            .unwrap();
        tok.set_u64(sf::OWNER_NODE, 0).unwrap();
        tok.set_vl(sf::HOLDER_ENCRYPTION_KEY, unhex(KEY_3)).unwrap();
        tok.set_vl(sf::CONFIDENTIAL_BALANCE_SPENDING, zero_holder.to_vec())
            .unwrap();
        tok.set_vl(sf::CONFIDENTIAL_BALANCE_INBOX, zero_holder.to_vec())
            .unwrap();
        tok.set_vl(sf::ISSUER_ENCRYPTED_BALANCE, zero_issuer.to_vec())
            .unwrap();
        tok.set_vl(sf::AUDITOR_ENCRYPTED_BALANCE, zero_auditor.to_vec())
            .unwrap();
        view.raw_insert(tok_k.key, &tok).unwrap();

        let dst_k = Keylet::mptoken(&iss_k.key, &dest);
        let mut dst_tok = tok.clone();
        dst_tok.set_account(sf::ACCOUNT, dest).unwrap();
        view.raw_insert(dst_k.key, &dst_tok).unwrap();

        // 3. Rotate IssuerEncryptionKey and AuditorEncryptionKey; both epochs must increment to 1.
        let rot_tx = make_set(2, &|tx| {
            tx.set_vl(sf::ISSUER_ENCRYPTION_KEY, unhex(KEY_2)).unwrap();
            tx.set_vl(sf::AUDITOR_ENCRYPTION_KEY, unhex(KEY_3)).unwrap();
        });
        assert_eq!(
            engine
                .apply(&mut view, &rot_tx, ApplyFlags::NONE)
                .unwrap()
                .ter,
            TER::TesSuccess
        );
        let iss_sle = view.read(&iss_k).unwrap().unwrap();
        assert_eq!(
            iss_sle.get_vl(&sf::ISSUER_ENCRYPTION_KEY),
            Some(unhex(KEY_2).as_slice())
        );
        assert_eq!(
            iss_sle.get_vl(&sf::AUDITOR_ENCRYPTION_KEY),
            Some(unhex(KEY_3).as_slice())
        );
        assert_eq!(iss_sle.get_u32(&sf::ISSUER_KEY_EPOCH), Some(1));
        assert_eq!(iss_sle.get_u32(&sf::AUDITOR_KEY_EPOCH), Some(1));

        // 4. Holder's mirror is now stale (epoch 0 != 1), so ConfidentialMPTSend must return TecNoPermission.
        let mut send_tx = STObject::new();
        send_tx
            .set_u16(
                sf::TRANSACTION_TYPE,
                TransactionType::ConfidentialMPTSend.as_u16(),
            )
            .unwrap();
        send_tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
        send_tx.set_account(sf::ACCOUNT, holder).unwrap();
        send_tx.set_account(sf::DESTINATION, dest).unwrap();
        send_tx.set_u32(sf::SEQUENCE, 1).unwrap();
        send_tx
            .set_amount(sf::FEE, STAmount::xrp(1_000).unwrap())
            .unwrap();
        send_tx
            .set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
            .unwrap();
        send_tx
            .set_vl(sf::SENDER_ENCRYPTED_AMOUNT, zero_holder.to_vec())
            .unwrap();
        send_tx
            .set_vl(sf::DESTINATION_ENCRYPTED_AMOUNT, zero_holder.to_vec())
            .unwrap();
        send_tx
            .set_vl(sf::ISSUER_ENCRYPTED_AMOUNT, zero_issuer.to_vec())
            .unwrap();
        send_tx
            .set_vl(sf::AUDITOR_ENCRYPTED_AMOUNT, zero_auditor.to_vec())
            .unwrap();
        send_tx.set_vl(sf::AMOUNT_COMMITMENT, unhex(KEY_1)).unwrap();
        send_tx
            .set_vl(sf::BALANCE_COMMITMENT, unhex(KEY_1))
            .unwrap();
        send_tx.set_vl(sf::ZK_PROOF, vec![0u8; 946]).unwrap();
        sign_transaction(&mut send_tx, &holder_pk.0, holder_sk.as_secret_key()).unwrap();

        let send_ctx = PreclaimContext {
            view: &view,
            tx: &send_tx,
            tx_id: xrpl_crypto::Hash256::ZERO,
            flags: ApplyFlags::NONE,
            parent_batch_id: None,
        };
        assert_eq!(
            crate::tx::ConfidentialMPTSend.preclaim(&send_ctx),
            TER::TecNoPermission
        );
    }

    #[test]
    fn mptoken_authorize_uses_effective_owner_count_for_free_tier_reserve() {
        let (issuer_pk, issuer_sk) = Seed::from_bytes([31u8; 16])
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let (sponsored_pk, sponsored_sk) = Seed::from_bytes([32u8; 16])
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let (sponsoring_pk, sponsoring_sk) = Seed::from_bytes([33u8; 16])
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let issuer = issuer_pk.account_id();
        let sponsored = sponsored_pk.account_id();
        let sponsoring = sponsoring_pk.account_id();
        let mpt_id = Keylet::make_mpt_id(1, &issuer);

        let rules = Rules::from_ids([feature_ids::MP_TOKENS_V1]);
        let mut view = OpenView::genesis(rules, FeeSettings::default(), true);
        let sle_issuer = create_account_root(issuer, 100_000_000, 1).unwrap();
        view.raw_insert(Keylet::account(&issuer).key, &sle_issuer)
            .unwrap();

        // OwnerCount = 2, SponsoredOwnerCount = 1 -> effective_owner_count = 1 < 2 (waived).
        let mut sle_sponsored = create_account_root(sponsored, 1_000_000, 1).unwrap();
        sle_sponsored.set_u32(sf::OWNER_COUNT, 2).unwrap();
        sle_sponsored.set_u32(sf::SPONSORED_OWNER_COUNT, 1).unwrap();
        view.raw_insert(Keylet::account(&sponsored).key, &sle_sponsored)
            .unwrap();

        // OwnerCount = 1, SponsoringOwnerCount = 1 -> effective_owner_count = 2 >= 2 (enforced).
        let mut sle_sponsoring = create_account_root(sponsoring, 1_000_000, 1).unwrap();
        sle_sponsoring.set_u32(sf::OWNER_COUNT, 1).unwrap();
        sle_sponsoring
            .set_u32(sf::SPONSORING_OWNER_COUNT, 1)
            .unwrap();
        view.raw_insert(Keylet::account(&sponsoring).key, &sle_sponsoring)
            .unwrap();

        let mut create_tx = STObject::new();
        create_tx
            .set_u16(
                sf::TRANSACTION_TYPE,
                TransactionType::MPTokenIssuanceCreate.as_u16(),
            )
            .unwrap();
        create_tx
            .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG)
            .unwrap();
        create_tx.set_account(sf::ACCOUNT, issuer).unwrap();
        create_tx.set_u32(sf::SEQUENCE, 1).unwrap();
        create_tx
            .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
            .unwrap();
        sign_transaction(&mut create_tx, &issuer_pk.0, issuer_sk.as_secret_key()).unwrap();

        let engine = TransactionEngine::new();
        assert_eq!(
            engine
                .apply(&mut view, &create_tx, ApplyFlags::NONE)
                .unwrap()
                .ter,
            TER::TesSuccess
        );

        let build_auth = |acct, pk, sk| {
            let mut tx = STObject::new();
            tx.set_u16(
                sf::TRANSACTION_TYPE,
                TransactionType::MPTokenAuthorize.as_u16(),
            )
            .unwrap();
            tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
            tx.set_account(sf::ACCOUNT, acct).unwrap();
            tx.set_u32(sf::SEQUENCE, 1).unwrap();
            tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
            tx.set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
                .unwrap();
            sign_transaction(&mut tx, pk, sk).unwrap();
            tx
        };

        let tx_sponsored = build_auth(sponsored, &sponsored_pk.0, sponsored_sk.as_secret_key());
        assert_eq!(
            engine
                .apply(&mut view, &tx_sponsored, ApplyFlags::NONE)
                .unwrap()
                .ter,
            TER::TesSuccess
        );

        let tx_sponsoring = build_auth(sponsoring, &sponsoring_pk.0, sponsoring_sk.as_secret_key());
        assert_eq!(
            engine
                .apply(&mut view, &tx_sponsoring, ApplyFlags::NONE)
                .unwrap()
                .ter,
            TER::TecInsufficientReserve
        );
    }
}
