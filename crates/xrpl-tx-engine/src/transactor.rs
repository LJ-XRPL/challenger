//! XRPL 4-stage `Transactor` execution pipeline (`preflight -> preclaim -> apply -> invariants`).
//!
//! Matches `rippled`'s `Transactor.h/.cpp` and `applySteps.cpp`.

use xrpl_codec::{
    serialize_for_signing, sf, transaction_id, verify_transaction_signature, CodecError,
    LedgerEntryType, SField, STAmount, STObject, TransactionType, K_MAX_NATIVE_N,
};
use xrpl_crypto::{AccountId, Hash256, HashPrefix, PublicKey};

use crate::amendments::{feature_ids, Rules};
use crate::error::TxEngineError;
use crate::fees::LoadFeeTrack;
use crate::flags::{
    ApplyFlags, TF_CLEAR_FREEZE, TF_INNER_BATCH_TXN, TF_MPT_LOCK, TF_MPT_UNLOCK, TF_SET_FREEZE,
    TF_SET_F_AUTH, TF_UNIVERSAL, TF_UNIVERSAL_MASK,
};
use crate::helpers::{
    delete_amm_trust_line, delete_credential_sle, is_master_disabled, is_pseudo_account,
    nftoken_offer_delete, offer_delete, parse_signer_entries, ticket_delete,
    K_EXPIRED_OFFER_REMOVE_LIMIT, K_MAX_MULTI_SIGNERS, K_OVERSIZE_META_DATA_CAP,
    K_UNFUNDED_OFFER_REMOVE_LIMIT,
};
use crate::invariants::{enforce_invariants, InvariantScope, TxInvariantCheck};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::tx::is_pseudo_tx;
use crate::tx_formats::{check_tx_format, is_common_tx_field};
use crate::view::{ApplyResult, ApplyView, OpenView, ReadView, Sandbox};

/// Stateless validation context (`rippled::PreflightContext`).
pub struct PreflightContext<'a> {
    /// Transaction being validated.
    pub tx: &'a STObject,
    /// Canonical `TXN\0` transaction hash.
    pub tx_id: Hash256,
    /// Active amendment rules.
    pub rules: &'a Rules,
    /// Apply flags.
    pub flags: ApplyFlags,
    /// Optional local node `NetworkID` for replay protection checks.
    pub network_id: Option<u32>,
    /// Parent `Batch` transaction ID when executing as an inner batch transaction.
    pub parent_batch_id: Option<Hash256>,
}

/// Read-only ledger preclaim context (`rippled::PreclaimContext`).
pub struct PreclaimContext<'a> {
    /// Read-only view of the target ledger.
    pub view: &'a dyn ReadView,
    /// Transaction being validated.
    pub tx: &'a STObject,
    /// Canonical `TXN\0` transaction hash.
    pub tx_id: Hash256,
    /// Apply flags.
    pub flags: ApplyFlags,
    /// Parent `Batch` transaction ID when executing as an inner batch transaction.
    pub parent_batch_id: Option<Hash256>,
}

/// Mutable execution context inside a [`Sandbox`] (`rippled::ApplyContext`).
pub struct ApplyContext<'a, 'b> {
    /// Transactional sandbox overlay.
    pub view: &'a mut Sandbox<'b>,
    /// Transaction being executed.
    pub tx: &'a STObject,
    /// Canonical `TXN\0` transaction hash.
    pub tx_id: Hash256,
    /// Result produced by `preclaim`.
    pub preclaim_result: TER,
    /// Base fee computed for this transaction in drops.
    pub base_fee: u64,
    /// Sender's XRP balance in drops prior to fee deduction.
    pub pre_fee_balance: u64,
    /// Apply flags.
    pub flags: ApplyFlags,
}

/// Trait implemented by every XRPL transaction type (`rippled::Transactor`).
pub trait Transactor {
    /// Checks transaction-level amendment requirements (`checkExtraFeatures`).
    fn check_extra_features(&self, _ctx: &PreflightContext<'_>) -> TER {
        TER::TesSuccess
    }

    /// Returns the bitmask of disallowed `sfFlags` bits (`getFlagsMask`).
    fn flags_mask(&self, _ctx: &PreflightContext<'_>) -> u32 {
        TF_UNIVERSAL_MASK
    }

    /// Transaction-specific stateless preflight checks (`preflight`).
    fn preflight(&self, _ctx: &PreflightContext<'_>) -> TER {
        TER::TesSuccess
    }

    /// Stateless checks that run after cryptographic signature validation (`preflightSigValidated`).
    fn preflight_sig_validated(&self, _ctx: &PreflightContext<'_>) -> TER {
        TER::TesSuccess
    }

    /// Computes the minimum unscaled base fee in drops (`calculateBaseFee`).
    fn calculate_base_fee(&self, ctx: &PreclaimContext<'_>) -> u64 {
        default_base_fee(ctx.view, ctx.tx)
    }

    /// Additional account-state signature authorization check executed right after
    /// `check_sign_with_sle` and BEFORE `check_fee_with_sle` (matching `rippled::Transactor::checkSign`,
    /// e.g. `Batch::checkSign` -> `checkBatchSign`).
    fn check_extra_sign(&self, _ctx: &PreclaimContext<'_>) -> Result<TER, TxEngineError> {
        Ok(TER::TesSuccess)
    }

    /// Read-only ledger preclaim checks (`preclaim`).
    fn preclaim(&self, _ctx: &PreclaimContext<'_>) -> TER {
        TER::TesSuccess
    }

    /// Executes the transaction inside `ctx.view` (`doApply`).
    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError>;

    /// Optional transaction-specific invariant check run during `InvariantScope::Full`.
    fn invariant_check(&self) -> Option<Box<dyn TxInvariantCheck>> {
        None
    }
}

/// Default base fee: one base fee, plus one per initiator or sponsor multisigner.
#[must_use]
pub fn default_base_fee(view: &dyn ReadView, tx: &STObject) -> u64 {
    let signer_count = |obj: &STObject| {
        obj.get_array(&sf::SIGNERS)
            .map_or(0, |arr| arr.len() as u64)
    };
    let sponsor_signers = tx
        .get_object(&sf::SPONSOR_SIGNATURE)
        .map_or(0, signer_count);
    view.fees().base_drops.saturating_mul(
        1u64.saturating_add(signer_count(tx))
            .saturating_add(sponsor_signers),
    )
}

/// Returns the transaction's signing initiator (`sfDelegate` if present, else `sfAccount`),
/// matching `STTx::getInitiator()` (`STTx.cpp:659-670`).
#[must_use]
pub fn get_initiator(tx: &STObject) -> Option<AccountId> {
    tx.get_account(&sf::DELEGATE)
        .or_else(|| tx.get_account(&sf::ACCOUNT))
}

/// Converts a `TransactionType` into its transaction-level `PermissionValue` (`(tt as u32) + 1`).
#[must_use]
pub const fn permission_for_tx(tt: TransactionType) -> u32 {
    (tt as u32) + 1
}

/// Returns `true` if `tt` supports any granular permissions (`Permissions.h`).
#[must_use]
pub const fn has_granular_permissions(tt: TransactionType) -> bool {
    matches!(
        tt,
        TransactionType::TrustSet
            | TransactionType::AccountSet
            | TransactionType::Payment
            | TransactionType::MPTokenIssuanceSet
    )
}

/// Returns `true` if `permission_value` (tx-level or granular) is delegable under `rules`
/// (`Permission::isDelegable`).
#[must_use]
pub fn is_delegable_tx(permission_value: u32, rules: &Rules) -> bool {
    if permission_value == 0 {
        return false;
    }
    match permission_value {
        // TrustlineAuthorize, TrustlineFreeze, TrustlineUnfreeze (TrustSet)
        65537..=65539 => true,
        // AccountDomainSet, EmailHashSet, MessageKeySet, TransferRateSet, TickSizeSet (AccountSet)
        65540..=65544 => true,
        // PaymentMint, PaymentBurn (Payment)
        65545..=65546 => true,
        // MPTokenIssuanceLock, MPTokenIssuanceUnlock (MPTokenIssuanceSet)
        65547..=65548 => rules.enabled(&feature_ids::MP_TOKENS_V1),
        _ => {
            if permission_value > u32::from(u16::MAX) + 1 {
                return false;
            }
            let Some(tt) = TransactionType::from_u16((permission_value - 1) as u16) else {
                return false;
            };
            match tt {
                TransactionType::Payment
                | TransactionType::EscrowCreate
                | TransactionType::EscrowFinish
                | TransactionType::EscrowCancel
                | TransactionType::OfferCreate
                | TransactionType::OfferCancel
                | TransactionType::TicketCreate
                | TransactionType::PaymentChannelCreate
                | TransactionType::PaymentChannelFund
                | TransactionType::PaymentChannelClaim
                | TransactionType::CheckCreate
                | TransactionType::CheckCash
                | TransactionType::CheckCancel
                | TransactionType::DepositPreauth
                | TransactionType::TrustSet
                | TransactionType::NFTokenMint
                | TransactionType::NFTokenBurn
                | TransactionType::NFTokenCreateOffer
                | TransactionType::NFTokenCancelOffer
                | TransactionType::NFTokenAcceptOffer
                | TransactionType::Clawback
                | TransactionType::AMMCreate
                | TransactionType::AMMDeposit
                | TransactionType::AMMWithdraw
                | TransactionType::AMMVote
                | TransactionType::AMMBid
                | TransactionType::AMMDelete => true,
                TransactionType::AMMClawback => rules.enabled(&feature_ids::AMM_CLAWBACK),
                TransactionType::DIDSet | TransactionType::DIDDelete => {
                    rules.enabled(&feature_ids::DID)
                }
                TransactionType::OracleSet | TransactionType::OracleDelete => {
                    rules.enabled(&feature_ids::PRICE_ORACLE)
                }
                TransactionType::LedgerStateFix => {
                    rules.enabled(&feature_ids::FIX_NF_TOKEN_PAGE_LINKS)
                }
                TransactionType::MPTokenIssuanceCreate
                | TransactionType::MPTokenIssuanceDestroy
                | TransactionType::MPTokenIssuanceSet
                | TransactionType::MPTokenAuthorize => rules.enabled(&feature_ids::MP_TOKENS_V1),
                TransactionType::CredentialCreate
                | TransactionType::CredentialAccept
                | TransactionType::CredentialDelete => rules.enabled(&feature_ids::CREDENTIALS),
                TransactionType::NFTokenModify => rules.enabled(&feature_ids::DYNAMIC_NFT),
                TransactionType::PermissionedDomainSet
                | TransactionType::PermissionedDomainDelete => {
                    rules.enabled(&feature_ids::PERMISSIONED_DOMAINS)
                }
                TransactionType::SponsorshipSet => rules.enabled(&feature_ids::SPONSOR),
                TransactionType::ConfidentialMPTMergeInbox
                | TransactionType::ConfidentialMPTConvertBack
                | TransactionType::ConfidentialMPTClawback
                | TransactionType::ConfidentialMPTSend => {
                    rules.enabled(&feature_ids::CONFIDENTIAL_TRANSFER)
                }
                TransactionType::ConfidentialMPTMirrorUpdate => {
                    rules.enabled(&feature_ids::CONFIDENTIAL_MPT_KEY_ROTATION)
                }
                _ => false,
            }
        }
    }
}

fn granular_tx_type(perm: u32) -> Option<TransactionType> {
    match perm {
        65537..=65539 => Some(TransactionType::TrustSet),
        65540..=65544 => Some(TransactionType::AccountSet),
        65545..=65546 => Some(TransactionType::Payment),
        65547..=65548 => Some(TransactionType::MPTokenIssuanceSet),
        _ => None,
    }
}

fn granular_permitted_flags(perm: u32) -> u32 {
    match perm {
        65537 => TF_UNIVERSAL | TF_SET_F_AUTH,
        65538 => TF_UNIVERSAL | TF_SET_FREEZE,
        65539 => TF_UNIVERSAL | TF_CLEAR_FREEZE,
        65540..=65546 => TF_UNIVERSAL,
        65547 => TF_UNIVERSAL | TF_MPT_LOCK,
        65548 => TF_UNIVERSAL | TF_MPT_UNLOCK,
        _ => 0,
    }
}

fn granular_allows_field(perm: u32, f: &SField) -> bool {
    match perm {
        65537..=65539 => *f == sf::LIMIT_AMOUNT,
        65540 => *f == sf::DOMAIN,
        65541 => *f == sf::EMAIL_HASH,
        65542 => *f == sf::MESSAGE_KEY,
        65543 => *f == sf::TRANSFER_RATE,
        65544 => *f == sf::TICK_SIZE,
        65545..=65546 => {
            *f == sf::DESTINATION
                || *f == sf::AMOUNT
                || *f == sf::SEND_MAX
                || *f == sf::INVOICE_ID
                || *f == sf::DESTINATION_TAG
                || *f == sf::CREDENTIAL_IDS
        }
        65547..=65548 => *f == sf::MPTOKEN_ISSUANCE_ID || *f == sf::HOLDER,
        _ => false,
    }
}

/// Verifies a delegated transaction against its held granular permissions (`Permission::checkGranularSandbox`).
#[must_use]
pub fn check_granular_sandbox(tx: &STObject, held_permissions: &[u32]) -> bool {
    let mut union_flags = 0u32;
    for &gp in held_permissions {
        union_flags |= granular_permitted_flags(gp);
    }
    if (tx.flags() & !union_flags) != 0 {
        return false;
    }
    for (field, _) in tx.iter() {
        if is_common_tx_field(field) {
            continue;
        }
        if !held_permissions
            .iter()
            .any(|&gp| granular_allows_field(gp, field))
        {
            return false;
        }
    }
    true
}

/// Checks `sfDelegate` permission against the `Delegate` SLE (`Transactor::checkPermission`).
pub fn check_permission(view: &dyn ReadView, tx: &STObject) -> Result<TER, TxEngineError> {
    let Some(delegate) = tx.get_account(&sf::DELEGATE) else {
        return Ok(TER::TesSuccess);
    };
    let Some(acct) = tx.get_account(&sf::ACCOUNT) else {
        return Ok(TER::TemBadSrcAccount);
    };
    let Some(sle) = view.read(&Keylet::delegate(&acct, &delegate))? else {
        return Ok(TER::TerNoDelegatePermission);
    };
    let Some(tt) = tx
        .get_u16(&sf::TRANSACTION_TYPE)
        .and_then(TransactionType::from_u16)
    else {
        return Ok(TER::TemMalformed);
    };
    let tx_perm = permission_for_tx(tt);
    let Some(perms) = sle.get_array(&sf::PERMISSIONS) else {
        return Ok(TER::TerNoDelegatePermission);
    };

    let mut held_granular = Vec::new();
    for (_w, entry) in perms.iter() {
        let Some(val) = entry.get_u32(&sf::PERMISSION_VALUE) else {
            continue;
        };
        if val == tx_perm {
            return Ok(TER::TesSuccess);
        }
        if granular_tx_type(val) == Some(tt) {
            held_granular.push(val);
        }
    }

    if !has_granular_permissions(tt) || held_granular.is_empty() {
        return Ok(TER::TerNoDelegatePermission);
    }
    if check_granular_sandbox(tx, &held_granular) {
        Ok(TER::TesSuccess)
    } else {
        Ok(TER::TerNoDelegatePermission)
    }
}

/// Returns `true` if `tx` carries a non-empty valid `SigningPubKey` whose derived
/// `AccountId` equals `tx.Account`.
///
/// Returns `false` for multisigned transactions (empty `SigningPubKey`), regular-key
/// signed transactions, or missing/malformed `Account`/`SigningPubKey`.
#[must_use]
pub fn is_master_key_used(tx: &STObject) -> bool {
    is_master_key_used_with_rules(tx, &Rules::empty())
}

/// Rules-aware variant of [`is_master_key_used`] that also recognizes post-quantum wire
/// public keys when `feature = "pq"` and the `Quantum` amendment are enabled.
#[must_use]
pub fn is_master_key_used_with_rules(tx: &STObject, rules: &Rules) -> bool {
    let Some(acct) = tx.get_account(&sf::ACCOUNT) else {
        return false;
    };
    let spk = tx.get_vl(&sf::SIGNING_PUB_KEY).unwrap_or(&[]);
    if spk.is_empty() {
        return false;
    }
    signing_pubkey_account_id(spk, rules) == Some(acct)
}

pub(crate) fn check_simulate_keys(tx: &STObject) -> TER {
    if tx
        .get_vl(&sf::TXN_SIGNATURE)
        .is_some_and(|sig| !sig.is_empty())
    {
        return TER::TemInvalid;
    }
    if !tx.contains(&sf::SIGNERS) {
        return TER::TesSuccess;
    }
    if !tx.get_vl(&sf::SIGNING_PUB_KEY).unwrap_or(&[]).is_empty() {
        return TER::TemInvalid;
    }
    let Some(signers) = tx.get_array(&sf::SIGNERS) else {
        return TER::TemInvalid;
    };
    for (wrapper, signer) in signers.iter() {
        if *wrapper != sf::SIGNER {
            return TER::TemInvalid;
        }
        if signer
            .get_vl(&sf::TXN_SIGNATURE)
            .is_some_and(|sig| !sig.is_empty())
        {
            return TER::TemInvalid;
        }
    }
    TER::TesSuccess
}

/// Verifies stateless preflight cryptographic signatures (`TxnSignature` / `Signers`).
///
/// Safe to invoke concurrently across independent transactions before serial ledger close;
/// transactions returning [`TER::TesSuccess`] may be applied with [`ApplyFlags::PREVERIFIED_SIG`].
fn signing_pubkey_account_id(spk: &[u8], rules: &Rules) -> Option<AccountId> {
    #[cfg(feature = "pq")]
    if rules.enabled(&feature_ids::QUANTUM) && xrpl_crypto::pq::PqPublicKey::is_pq_wire_key(spk) {
        return xrpl_crypto::pq::PqPublicKey::from_slice(spk)
            .ok()
            .map(|pk| pk.account_id());
    }
    let _ = rules;
    PublicKey::from_slice(spk).ok().map(|pk| pk.account_id())
}

fn verify_single_tx_sig(tx: &STObject, rules: &Rules) -> Result<bool, CodecError> {
    #[cfg(feature = "pq")]
    if rules.enabled(&feature_ids::QUANTUM)
        && tx
            .get_vl(&sf::SIGNING_PUB_KEY)
            .is_some_and(xrpl_crypto::pq::PqPublicKey::is_pq_wire_key)
    {
        return xrpl_codec::verify_transaction_signature_pq(tx);
    }
    let _ = rules;
    verify_transaction_signature(tx)
}

/// Verifies `sfBatchSigners` cryptographic signatures for a non-proposal, non-dry-run `Batch`
/// transaction (`STTx::checkBatchSign`). Only `Batch` transactions returning [`TER::TesSuccess`]
/// may be applied with [`ApplyFlags::PREVERIFIED_BATCH_SIG`].
pub fn check_preflight_batch_signatures(tx: &STObject, flags: ApplyFlags, rules: &Rules) -> TER {
    if tx.get_u16(&sf::TRANSACTION_TYPE) != Some(TransactionType::Batch as u16) {
        return TER::TemMalformed;
    }
    if flags.contains(ApplyFlags::BATCH)
        || flags.contains(ApplyFlags::PROPOSAL)
        || flags.contains(ApplyFlags::DRY_RUN)
    {
        return TER::TemInvalid;
    }
    if !rules.enabled(&feature_ids::BATCH_V1_1) {
        return TER::TemDisabled;
    }
    crate::tx::batch::verify_batch_signers_preflight(tx, flags)
}

/// Verifies outer transaction signatures in preflight (supports PQ `ML-DSA-44` when `Quantum` is enabled).
pub fn check_preflight_signatures(tx: &STObject, flags: ApplyFlags, rules: &Rules) -> TER {
    let Some(spk) = tx.get_vl(&sf::SIGNING_PUB_KEY) else {
        return TER::TemMalformed;
    };
    if (tx.flags() & TF_INNER_BATCH_TXN) != 0 {
        if !rules.enabled(&feature_ids::BATCH_V1_1) {
            return TER::TemInvalidFlag;
        }
        if !flags.contains(ApplyFlags::BATCH) {
            return TER::TemInvalidInnerBatch;
        }
        if tx.contains(&sf::TXN_SIGNATURE) || !spk.is_empty() || tx.contains(&sf::SIGNERS) {
            return TER::TemInvalidFlag;
        }
        return TER::TesSuccess;
    }

    if flags.contains(ApplyFlags::DRY_RUN) {
        return check_simulate_keys(tx);
    }

    if !spk.is_empty() {
        if tx.contains(&sf::SIGNERS) {
            return TER::TemInvalid;
        }
        match verify_single_tx_sig(tx, rules) {
            Ok(true) => TER::TesSuccess,
            _ => TER::TemInvalid,
        }
    } else {
        // Multi-signing: empty SigningPubKey, no TxnSignature, valid sorted Signers array.
        if tx.contains(&sf::TXN_SIGNATURE) {
            return TER::TemInvalid;
        }
        let Some(signers) = tx.get_array(&sf::SIGNERS) else {
            return TER::TemInvalid;
        };
        if signers.is_empty() || signers.len() > K_MAX_MULTI_SIGNERS {
            return TER::TemInvalid;
        }
        let Some(tx_acct) = get_initiator(tx) else {
            return TER::TemBadSrcAccount;
        };
        let Ok(body) = serialize_for_signing(tx) else {
            return TER::TemInvalid;
        };
        let mut prev_acct: Option<AccountId> = None;
        for (wrapper, signer) in signers.iter() {
            if *wrapper != sf::SIGNER {
                return TER::TemInvalid;
            }
            let Some(acct) = signer.get_account(&sf::ACCOUNT) else {
                return TER::TemInvalid;
            };
            if acct == tx_acct {
                return TER::TemInvalid;
            }
            if let Some(prev) = prev_acct {
                if acct <= prev {
                    return TER::TemInvalid;
                }
            }
            prev_acct = Some(acct);

            let Some(pk_bytes) = signer.get_vl(&sf::SIGNING_PUB_KEY) else {
                return TER::TemInvalid;
            };
            let Some(sig_bytes) = signer.get_vl(&sf::TXN_SIGNATURE) else {
                return TER::TemInvalid;
            };
            let Ok(pk) = PublicKey::from_slice(pk_bytes) else {
                return TER::TemInvalid;
            };
            if !pk.verify_prefixed(
                HashPrefix::TxMultiSign,
                &[&body, acct.as_bytes()],
                sig_bytes,
            ) {
                return TER::TemInvalid;
            }
        }
        TER::TesSuccess
    }
}

fn check_sponsor_crypto(tx: &STObject, rules: &Rules) -> bool {
    let Some(sig) = tx.get_object(&sf::SPONSOR_SIGNATURE) else {
        return !tx.contains(&sf::SPONSOR_SIGNATURE);
    };
    let prefixes = if rules.enabled(&feature_ids::FIX_CLEANUP3_4_0) {
        (HashPrefix::SponsorTxSign, HashPrefix::SponsorTxMultiSign)
    } else {
        (HashPrefix::TxSign, HashPrefix::TxMultiSign)
    };
    verify_cosigner(tx, sig, tx.get_account(&sf::SPONSOR), prefixes).unwrap_or(false)
}

/// Verifies a detached signature over the transaction, not the signature object.
pub(crate) fn verify_cosigner(
    tx: &STObject,
    sig: &STObject,
    cosigner: Option<AccountId>,
    (single, multi): (HashPrefix, HashPrefix),
) -> Result<bool, CodecError> {
    let body = serialize_for_signing(tx)?;
    let verify = |obj: &STObject, prefix, chunks: &[&[u8]]| {
        let key = obj
            .get_vl(&sf::SIGNING_PUB_KEY)
            .and_then(|pk| PublicKey::from_slice(pk).ok());
        key.zip(obj.get_vl(&sf::TXN_SIGNATURE))
            .is_some_and(|(pk, bytes)| pk.verify_prefixed(prefix, chunks, bytes))
    };
    if !sig.get_vl(&sf::SIGNING_PUB_KEY).unwrap_or(&[]).is_empty() {
        return Ok(!sig.contains(&sf::SIGNERS) && verify(sig, single, &[&body]));
    }
    if sig.contains(&sf::TXN_SIGNATURE) {
        return Ok(false);
    }
    let Some(signers) = sig.get_array(&sf::SIGNERS) else {
        return Ok(false);
    };
    if signers.is_empty() || signers.len() > K_MAX_MULTI_SIGNERS {
        return Ok(false);
    }
    let mut prev = AccountId::ZERO;
    for (wrapper, signer) in signers.iter() {
        let Some(acct) = signer.get_account(&sf::ACCOUNT) else {
            return Ok(false);
        };
        if *wrapper != sf::SIGNER
            || Some(acct) == cosigner
            || acct <= prev
            || !verify(signer, multi, &[&body, acct.as_bytes()])
        {
            return Ok(false);
        }
        prev = acct;
    }
    Ok(true)
}

pub(crate) fn is_fee_sponsored(tx: &STObject) -> bool {
    tx.contains(&sf::SPONSOR) && tx.get_u32(&sf::SPONSOR_FLAGS).unwrap_or(0) & SPF_SPONSOR_FEE != 0
}

const SPF_SPONSOR_FEE: u32 = 1;
pub(crate) const SPF_SPONSOR_RESERVE: u32 = 2;

/// The v1 reserve-sponsorship allow-list from rippled's SponsorHelpers.cpp.
fn is_reserve_sponsor_allowed(tx_type: Option<TransactionType>) -> bool {
    use TransactionType::*;
    matches!(
        tx_type,
        Some(
            DelegateSet
                | DepositPreauth
                | Payment
                | SignerListSet
                | CheckCancel
                | CheckCash
                | CheckCreate
                | EscrowCancel
                | EscrowCreate
                | EscrowFinish
                | PaymentChannelClaim
                | PaymentChannelCreate
                | PaymentChannelFund
                | Clawback
                | MPTokenAuthorize
                | MPTokenIssuanceCreate
                | MPTokenIssuanceDestroy
                | MPTokenIssuanceSet
                | TrustSet
                | CredentialAccept
                | CredentialCreate
                | CredentialDelete
                | AccountSet
                | SetRegularKey
                | SponsorshipTransfer
                | TransactionProposalCreate
        )
    )
}

fn preflight_sponsor(tx: &STObject, rules: &Rules) -> TER {
    let sponsor = tx.contains(&sf::SPONSOR);
    let sponsor_flags = tx.contains(&sf::SPONSOR_FLAGS);
    let sponsor_sig = tx.contains(&sf::SPONSOR_SIGNATURE);
    if (sponsor || sponsor_flags || sponsor_sig) && !rules.enabled(&feature_ids::SPONSOR) {
        return TER::TemDisabled;
    }
    if sponsor != sponsor_flags {
        return TER::TemInvalidFlag;
    }
    if sponsor_sig && !sponsor {
        return TER::TemMalformed;
    }
    if sponsor_flags {
        let flags = tx.get_u32(&sf::SPONSOR_FLAGS).unwrap_or(0);
        if flags == 0 || flags & !(SPF_SPONSOR_FEE | SPF_SPONSOR_RESERVE) != 0 {
            return TER::TemInvalidFlag;
        }
        if flags & SPF_SPONSOR_RESERVE != 0
            && !is_reserve_sponsor_allowed(
                tx.get_u16(&sf::TRANSACTION_TYPE)
                    .and_then(TransactionType::from_u16),
            )
        {
            return TER::TemInvalidFlag;
        }
    }
    if sponsor && tx.get_account(&sf::SPONSOR) == tx.get_account(&sf::ACCOUNT) {
        return TER::TemMalformed;
    }
    TER::TesSuccess
}

/// Runs stage 1 (`preflight`) for `transactor` over `tx`.
pub fn run_preflight<T: Transactor + ?Sized>(transactor: &T, ctx: &PreflightContext<'_>) -> TER {
    let feat_ter = transactor.check_extra_features(ctx);
    if !feat_ter.is_tes_success() {
        return feat_ter;
    }

    let fmt_ter = check_tx_format(ctx.tx);
    if !fmt_ter.is_tes_success() {
        return fmt_ter;
    }

    let pseudo = is_pseudo_tx(ctx.tx);
    if pseudo && (ctx.tx.flags() & TF_INNER_BATCH_TXN) != 0 {
        return TER::TemInvalidFlag;
    }

    // preflight0
    if ctx.tx_id.is_zero() {
        return TER::TemInvalid;
    }
    if !pseudo || ctx.tx.contains(&sf::NETWORK_ID) {
        let node_nid = ctx.network_id.unwrap_or(0);
        let tx_nid = ctx.tx.get_u32(&sf::NETWORK_ID);
        if node_nid <= 1024 {
            if tx_nid.is_some() || ctx.tx.contains(&sf::NETWORK_ID) {
                return TER::TelNetworkIdMakesTxNonCanonical;
            }
        } else {
            match tx_nid {
                None => return TER::TelRequiresNetworkId,
                Some(n) if n != node_nid => return TER::TelWrongNetwork,
                Some(_) => {}
            }
        }
    }
    if (ctx.tx.flags() & transactor.flags_mask(ctx)) != 0 {
        return TER::TemInvalidFlag;
    }

    let is_inner_flag = (ctx.tx.flags() & TF_INNER_BATCH_TXN) != 0;
    if is_inner_flag {
        if !ctx.rules.enabled(&feature_ids::BATCH_V1_1) {
            return TER::TemInvalidFlag;
        }
        if !ctx.flags.contains(ApplyFlags::BATCH) || ctx.parent_batch_id.is_none() {
            return TER::TemInvalidInnerBatch;
        }
    } else if ctx.flags.contains(ApplyFlags::BATCH) || ctx.parent_batch_id.is_some() {
        return TER::TemInvalidInnerBatch;
    }

    // preflight1
    if !pseudo {
        match ctx.tx.get_account(&sf::ACCOUNT) {
            Some(a) if !a.is_zero() => {}
            _ => return TER::TemBadSrcAccount,
        }
        if ctx.tx.contains(&sf::DELEGATE) {
            if !ctx.rules.enabled(&feature_ids::PERMISSION_DELEGATION_V1_1) {
                return TER::TemDisabled;
            }
            if ctx.tx.get_account(&sf::DELEGATE) == ctx.tx.get_account(&sf::ACCOUNT) {
                return TER::TemBadSigner;
            }
            let delegable_ok = ctx
                .tx
                .get_u16(&sf::TRANSACTION_TYPE)
                .and_then(TransactionType::from_u16)
                .is_some_and(|tt| {
                    is_delegable_tx(permission_for_tx(tt), ctx.rules)
                        || has_granular_permissions(tt)
                });
            if !delegable_ok {
                return TER::TemInvalid;
            }
        }
        match ctx.tx.get_amount(&sf::FEE) {
            Some(STAmount::Xrp {
                drops: 0,
                negative: false,
            }) if ctx.flags.contains(ApplyFlags::BATCH) => {}
            Some(STAmount::Xrp { .. }) if ctx.flags.contains(ApplyFlags::BATCH) => {
                return TER::TemBadFee;
            }
            Some(STAmount::Xrp { drops, negative }) if !negative && drops <= K_MAX_NATIVE_N => {}
            _ => return TER::TemBadFee,
        }
        let Some(pk) = ctx.tx.get_vl(&sf::SIGNING_PUB_KEY) else {
            return TER::TemMalformed;
        };
        if !pk.is_empty() && signing_pubkey_account_id(pk, ctx.rules).is_none() {
            return TER::TemBadSignature;
        }
        let Some(seq) = ctx.tx.get_u32(&sf::SEQUENCE) else {
            return TER::TemMalformed;
        };
        let is_ticket = seq == 0 && ctx.tx.contains(&sf::TICKET_SEQUENCE);
        if is_ticket && ctx.tx.contains(&sf::ACCOUNT_TXN_ID) {
            return TER::TemInvalid;
        }
        if ctx.tx.contains(&sf::PROPOSAL_ID)
            && ctx
                .tx
                .get_u16(&sf::TRANSACTION_TYPE)
                .and_then(TransactionType::from_u16)
                != Some(TransactionType::TransactionProposalCancel)
        {
            return TER::TemMalformed;
        }
        let sponsor_ter = preflight_sponsor(ctx.tx, ctx.rules);
        if !sponsor_ter.is_tes_success() {
            return sponsor_ter;
        }
    }

    if ctx.rules.enabled(&feature_ids::FIX_CLEANUP3_2_0)
        && crate::invariants::has_invalid_amount_tx(ctx.tx)
    {
        return TER::TemBadAmount;
    }

    let tx_pf = transactor.preflight(ctx);
    if !tx_pf.is_tes_success() {
        return tx_pf;
    }

    if matches!(
        ctx.tx
            .get_u16(&sf::TRANSACTION_TYPE)
            .and_then(TransactionType::from_u16),
        Some(
            TransactionType::NFTokenCreateOffer
                | TransactionType::NFTokenMint
                | TransactionType::NFTokenAcceptOffer
        )
    ) {
        if let Some(amt) = ctx.tx.get_amount(&sf::AMOUNT) {
            if !amt.is_legal_net() {
                return TER::TemBadAmount;
            }
        }
        if let Some(bf) = ctx.tx.get_amount(&sf::NFTOKEN_BROKER_FEE) {
            if !bf.is_legal_net() {
                return TER::TemBadAmount;
            }
        }
    }

    // preflight2
    if !pseudo {
        if !ctx.flags.contains(ApplyFlags::PREVERIFIED_SIG) {
            let sig_ter = check_preflight_signatures(ctx.tx, ctx.flags, ctx.rules);
            if !sig_ter.is_tes_success() {
                return sig_ter;
            }
        }
        if !ctx.flags.contains(ApplyFlags::BATCH)
            && !ctx.flags.contains(ApplyFlags::DRY_RUN)
            && !check_sponsor_crypto(ctx.tx, ctx.rules)
        {
            return TER::TemInvalid;
        }
    }

    transactor.preflight_sig_validated(ctx)
}

/// Verifies `Sequence` or `TicketSequence` against the sender's `AccountRoot` (`checkSeqProxy`).
pub fn check_seq_proxy(view: &dyn ReadView, tx: &STObject) -> Result<TER, TxEngineError> {
    check_seq_proxy_with_sle(view, tx, None)
}

fn check_seq_proxy_with_sle(
    view: &dyn ReadView,
    tx: &STObject,
    cached_sender: Option<(AccountId, &STObject)>,
) -> Result<TER, TxEngineError> {
    let Some(acct) = tx.get_account(&sf::ACCOUNT) else {
        return Ok(TER::TemBadSrcAccount);
    };
    let owned_sle;
    let sle = match cached_sender {
        Some((cached_acct, cached_sle)) if cached_acct == acct => cached_sle,
        _ => match view.read(&Keylet::account(&acct))? {
            Some(s) => {
                owned_sle = s;
                &owned_sle
            }
            None => return Ok(TER::TerNoAccount),
        },
    };
    let a_seq = sle.get_u32(&sf::SEQUENCE).unwrap_or(0);
    let Some(t_seq) = tx.get_u32(&sf::SEQUENCE) else {
        return Ok(TER::TemMalformed);
    };

    if let Some(ticket_seq) = tx.get_u32(&sf::TICKET_SEQUENCE) {
        if t_seq != 0 {
            return Ok(TER::TemSeqAndTicket);
        }
        if a_seq <= ticket_seq {
            return Ok(TER::TerPreTicket);
        }
        if !view.exists(&Keylet::ticket(&acct, ticket_seq))? {
            return Ok(TER::TefNoTicket);
        }
        if view.rules().enabled(&feature_ids::COSIGN) {
            let prop_k = Keylet::tx_proposal(&acct, ticket_seq);
            let cancels_this_proposal = tx
                .get_u16(&sf::TRANSACTION_TYPE)
                .and_then(TransactionType::from_u16)
                == Some(TransactionType::TransactionProposalCancel)
                && tx.get_h256(&sf::PROPOSAL_ID) == Some(prop_k.key);
            if !cancels_this_proposal && view.exists(&prop_k)? {
                return Ok(TER::TerTicketReserved);
            }
        }
    } else if a_seq < t_seq {
        return Ok(TER::TerPreSeq);
    } else if a_seq > t_seq {
        return Ok(TER::TefPastSeq);
    } else if a_seq.checked_add(1).is_none() {
        return Ok(TER::TefMaxLedger);
    }

    Ok(TER::TesSuccess)
}

/// Verifies `AccountTxnID`, `LastLedgerSequence`, and duplicate transaction ID (`checkPriorTxAndLastLedger`).
pub fn check_prior_tx_and_last_ledger(
    view: &dyn ReadView,
    tx: &STObject,
    tx_id: &Hash256,
) -> Result<TER, TxEngineError> {
    check_prior_tx_and_last_ledger_with_sle(view, tx, tx_id, None)
}

fn check_prior_tx_and_last_ledger_with_sle(
    view: &dyn ReadView,
    tx: &STObject,
    tx_id: &Hash256,
    cached_sender: Option<(AccountId, &STObject)>,
) -> Result<TER, TxEngineError> {
    let Some(acct) = tx.get_account(&sf::ACCOUNT) else {
        return Ok(TER::TemBadSrcAccount);
    };
    let owned_sle;
    let sle = match cached_sender {
        Some((cached_acct, cached_sle)) if cached_acct == acct => cached_sle,
        _ => match view.read(&Keylet::account(&acct))? {
            Some(s) => {
                owned_sle = s;
                &owned_sle
            }
            None => return Ok(TER::TerNoAccount),
        },
    };

    if let Some(tx_prior) = tx.get_h256(&sf::ACCOUNT_TXN_ID) {
        let acct_prior = sle.get_h256(&sf::ACCOUNT_TXN_ID).unwrap_or(Hash256::ZERO);
        if acct_prior != tx_prior {
            return Ok(TER::TefWrongPrior);
        }
    }
    if let Some(last_lgr) = tx.get_u32(&sf::LAST_LEDGER_SEQUENCE) {
        if view.seq() > last_lgr {
            return Ok(TER::TefMaxLedger);
        }
    }
    if view.tx_exists(tx_id) {
        return Ok(TER::TefAlready);
    }
    Ok(TER::TesSuccess)
}

/// Verifies single-key, regular-key, or multi-signature authorization (`checkSign`).
pub fn check_sign(
    view: &dyn ReadView,
    tx: &STObject,
    flags: ApplyFlags,
) -> Result<TER, TxEngineError> {
    check_sign_with_sle(view, tx, flags, None)
}

fn check_sign_with_sle(
    view: &dyn ReadView,
    tx: &STObject,
    flags: ApplyFlags,
    cached_sender: Option<(AccountId, &STObject)>,
) -> Result<TER, TxEngineError> {
    let spk = tx.get_vl(&sf::SIGNING_PUB_KEY).unwrap_or(&[]);
    if flags.contains(ApplyFlags::BATCH)
        && (tx.flags() & TF_INNER_BATCH_TXN) != 0
        && view.rules().enabled(&feature_ids::BATCH_V1_1)
    {
        if tx.contains(&sf::TXN_SIGNATURE) || !spk.is_empty() || tx.contains(&sf::SIGNERS) {
            return Ok(TER::TemInvalidFlag);
        }
        return Ok(TER::TesSuccess);
    }

    let Some(acct) = get_initiator(tx) else {
        return Ok(TER::TemBadSrcAccount);
    };
    let owned_sle;
    let sle = match cached_sender {
        Some((cached_acct, cached_sle)) if cached_acct == acct => cached_sle,
        _ => match view.read(&Keylet::account(&acct))? {
            Some(s) => {
                owned_sle = s;
                &owned_sle
            }
            None => return Ok(TER::TerNoAccount),
        },
    };
    if is_pseudo_account(sle) {
        return Ok(TER::TefBadAuth);
    }

    if let Some(sig) = tx.get_object(&sf::SPONSOR_SIGNATURE) {
        let sponsor_unsigned = sig.get_vl(&sf::SIGNING_PUB_KEY).unwrap_or(&[]).is_empty()
            && !sig.contains(&sf::SIGNERS);
        if !(flags.contains(ApplyFlags::DRY_RUN) && sponsor_unsigned) {
            let Some(sponsor) = tx.get_account(&sf::SPONSOR) else {
                return Ok(TER::TefInternal);
            };
            let Some(sponsor_sle) = view.read(&Keylet::account(&sponsor))? else {
                return Ok(TER::TerNoAccount);
            };
            if is_pseudo_account(&sponsor_sle) {
                return Ok(TER::TefBadAuth);
            }
            let ter = check_signing_key(view, sig, flags, sponsor, &sponsor_sle)?;
            if !ter.is_tes_success() {
                return Ok(ter);
            }
        }
    }
    check_signing_key(view, tx, flags, acct, sle)
}

fn check_signing_key(
    view: &dyn ReadView,
    tx: &STObject,
    flags: ApplyFlags,
    acct: AccountId,
    sle: &STObject,
) -> Result<TER, TxEngineError> {
    let spk = tx.get_vl(&sf::SIGNING_PUB_KEY).unwrap_or(&[]);
    if spk.is_empty() {
        if let Some(signers) = tx.get_array(&sf::SIGNERS) {
            return check_multi_sign(view, flags, &acct, signers);
        }
        if flags.contains(ApplyFlags::DRY_RUN) {
            return Ok(TER::TesSuccess);
        }
        return Ok(TER::TefBadAuth);
    }
    if tx.contains(&sf::SIGNERS) {
        return Ok(TER::TemInvalid);
    }

    let Some(signer_id) = signing_pubkey_account_id(spk, view.rules()) else {
        return Ok(TER::TemBadSignature);
    };
    if sle.get_account(&sf::REGULAR_KEY) == Some(signer_id) {
        return Ok(TER::TesSuccess);
    }
    if signer_id == acct {
        if is_master_disabled(sle) {
            return Ok(TER::TefMasterDisabled);
        }
        return Ok(TER::TesSuccess);
    }
    Ok(TER::TefBadAuth)
}

pub(crate) fn check_multi_sign(
    view: &dyn ReadView,
    flags: ApplyFlags,
    acct: &AccountId,
    tx_signers: &xrpl_codec::STArray,
) -> Result<TER, TxEngineError> {
    if tx_signers.is_empty() || tx_signers.len() > K_MAX_MULTI_SIGNERS {
        return Ok(TER::TefBadSignature);
    }
    let Some(signer_list_sle) = view.read(&Keylet::signers(acct))? else {
        return Ok(TER::TefNotMultiSigning);
    };
    let quorum = signer_list_sle.get_u32(&sf::SIGNER_QUORUM).unwrap_or(0);
    let Ok(mut entries) = parse_signer_entries(&signer_list_sle) else {
        return Ok(TER::TefNotMultiSigning);
    };
    entries.sort_by_key(|e| e.account);

    let mut weight_sum: u32 = 0;
    let mut prev_acct: Option<AccountId> = None;
    let mut entry_idx: usize = 0;
    for (wrapper, signer) in tx_signers.iter() {
        if *wrapper != sf::SIGNER {
            return Ok(TER::TefBadSignature);
        }
        let Some(signer_acct) = signer.get_account(&sf::ACCOUNT) else {
            return Ok(TER::TefBadSignature);
        };
        if signer_acct == *acct {
            return Ok(TER::TefBadSignature);
        }
        if let Some(prev) = prev_acct {
            if signer_acct <= prev {
                return Ok(TER::TefBadSignature);
            }
        }
        prev_acct = Some(signer_acct);

        while entry_idx < entries.len() && entries[entry_idx].account < signer_acct {
            entry_idx += 1;
        }
        if entry_idx >= entries.len() || entries[entry_idx].account != signer_acct {
            return Ok(TER::TefBadSignature);
        }
        let entry = &entries[entry_idx];

        let pk_bytes = signer.get_vl(&sf::SIGNING_PUB_KEY).unwrap_or(&[]);
        let pk_acct = if pk_bytes.is_empty() && flags.contains(ApplyFlags::DRY_RUN) {
            signer_acct
        } else {
            let Ok(pk) = PublicKey::from_slice(pk_bytes) else {
                return Ok(TER::TefBadSignature);
            };
            pk.account_id()
        };

        let signer_sle = view.read(&Keylet::account(&signer_acct))?;
        if pk_acct == signer_acct {
            if signer_sle.as_ref().is_some_and(is_master_disabled) {
                return Ok(TER::TefMasterDisabled);
            }
        } else {
            let valid_reg = signer_sle
                .as_ref()
                .and_then(|s| s.get_account(&sf::REGULAR_KEY))
                == Some(pk_acct);
            if !valid_reg {
                return Ok(TER::TefBadSignature);
            }
        }

        weight_sum = weight_sum.saturating_add(u32::from(entry.weight));
    }

    if weight_sum < quorum {
        return Ok(TER::TefBadQuorum);
    }
    Ok(TER::TesSuccess)
}

/// `checkSponsor`: without a co-signature the initiator needs a prefunded agreement.
fn check_sponsor(view: &dyn ReadView, tx: &STObject) -> Result<TER, TxEngineError> {
    use crate::tx::sponsor::{
        LSF_SPONSORSHIP_REQUIRE_SIGN_FOR_FEE, LSF_SPONSORSHIP_REQUIRE_SIGN_FOR_RESERVE,
    };

    let Some(sponsor) = tx.get_account(&sf::SPONSOR) else {
        return Ok(TER::TesSuccess);
    };
    let reserve = tx.get_u32(&sf::SPONSOR_FLAGS).unwrap_or(0) & SPF_SPONSOR_RESERVE != 0;
    if reserve && tx.contains(&sf::DELEGATE) {
        return Ok(TER::TemInvalid);
    }
    if !view.exists(&Keylet::account(&sponsor))? {
        return Ok(TER::TerNoAccount);
    }
    if tx.contains(&sf::SPONSOR_SIGNATURE) {
        return Ok(TER::TesSuccess);
    }
    let Some(initiator) = get_initiator(tx) else {
        return Ok(TER::TemBadSrcAccount);
    };
    let Some(agreement) = view.read(&Keylet::sponsorship(&sponsor, &initiator))? else {
        return Ok(TER::TerNoPermission);
    };
    if (is_fee_sponsored(tx) && agreement.is_flag(LSF_SPONSORSHIP_REQUIRE_SIGN_FOR_FEE))
        || (reserve && agreement.is_flag(LSF_SPONSORSHIP_REQUIRE_SIGN_FOR_RESERVE))
    {
        return Ok(TER::TerNoPermission);
    }
    Ok(TER::TesSuccess)
}

#[derive(Clone, Copy)]
enum FeePayer {
    Initiator(Keylet),
    SponsorPrefunded(Keylet),
    SponsorCosigned(Keylet),
}

impl FeePayer {
    fn keylet(self) -> Keylet {
        match self {
            Self::Initiator(key) | Self::SponsorPrefunded(key) | Self::SponsorCosigned(key) => key,
        }
    }

    fn balance_field(self) -> SField {
        match self {
            Self::SponsorPrefunded(_) => sf::FEE_AMOUNT,
            _ => sf::BALANCE,
        }
    }

    fn balance(self, sle: &STObject) -> u64 {
        match sle.get_amount(&self.balance_field()) {
            Some(STAmount::Xrp {
                drops,
                negative: false,
            }) => drops,
            _ => 0,
        }
    }

    fn spendable(self, view: &dyn ReadView, sle: &STObject) -> u64 {
        let balance = self.balance(sle);
        match self {
            Self::SponsorPrefunded(_) => match sle.get_amount(&sf::MAX_FEE) {
                Some(STAmount::Xrp {
                    drops,
                    negative: false,
                }) => balance.min(drops),
                _ => balance,
            },
            Self::SponsorCosigned(_) => {
                balance.saturating_sub(crate::tx::sponsor::sponsor_account_reserve(view, sle, 0))
            }
            Self::Initiator(_) => balance,
        }
    }
}

/// `getFeePayer` prefers the prefunded entry even when the sponsor co-signed.
fn get_fee_payer(
    view: &dyn ReadView,
    tx: &STObject,
    initiator: &AccountId,
) -> Result<FeePayer, TxEngineError> {
    if let Some(sponsor) = tx
        .get_account(&sf::SPONSOR)
        .filter(|_| is_fee_sponsored(tx))
    {
        let agreement = Keylet::sponsorship(&sponsor, initiator);
        if view.exists(&agreement)? {
            return Ok(FeePayer::SponsorPrefunded(agreement));
        }
        return Ok(FeePayer::SponsorCosigned(Keylet::account(&sponsor)));
    }
    Ok(FeePayer::Initiator(Keylet::account(initiator)))
}

/// Checks fee sufficiency against load scaling and the selected fee payer (`checkFee`).
pub fn check_fee(
    view: &dyn ReadView,
    tx: &STObject,
    base_fee: u64,
    flags: ApplyFlags,
    load_fee_track: Option<&LoadFeeTrack>,
) -> Result<TER, TxEngineError> {
    check_fee_with_sle(view, tx, base_fee, flags, load_fee_track, None)
}

fn check_fee_with_sle(
    view: &dyn ReadView,
    tx: &STObject,
    base_fee: u64,
    flags: ApplyFlags,
    load_fee_track: Option<&LoadFeeTrack>,
    cached_sender: Option<(AccountId, &STObject)>,
) -> Result<TER, TxEngineError> {
    let fee_paid = match tx.get_amount(&sf::FEE) {
        Some(STAmount::Xrp { drops, negative }) if !negative => drops,
        _ => return Ok(TER::TemBadFee),
    };

    if flags.contains(ApplyFlags::BATCH) {
        return Ok(if fee_paid == 0 {
            TER::TesSuccess
        } else {
            TER::TemBadFee
        });
    }

    if view.is_open() {
        let target_fee = if let Some(track) = load_fee_track {
            track.scale_fee_load(base_fee, flags.contains(ApplyFlags::UNLIMITED))
        } else {
            base_fee
        };
        if fee_paid < target_fee {
            return Ok(TER::TelInsufFeeP);
        }
    }

    if fee_paid == 0 {
        return Ok(TER::TesSuccess);
    }

    let Some(initiator) = get_initiator(tx) else {
        return Ok(TER::TemBadSrcAccount);
    };
    let payer = get_fee_payer(view, tx, &initiator)?;
    let owned_sle;
    let sle = match (payer, cached_sender) {
        (FeePayer::Initiator(_), Some((cached_acct, cached_sle))) if cached_acct == initiator => {
            cached_sle
        }
        _ => match view.read(&payer.keylet())? {
            Some(s) => {
                owned_sle = s;
                &owned_sle
            }
            None => {
                return Ok(if matches!(payer, FeePayer::SponsorPrefunded(_)) {
                    TER::TefInternal
                } else {
                    TER::TerNoAccount
                });
            }
        },
    };
    let spendable = payer.spendable(view, sle);

    if spendable < fee_paid {
        if spendable > 0 && !view.is_open() {
            return Ok(TER::TecInsuffFee);
        }
        return Ok(TER::TerInsufFeeB);
    }

    Ok(TER::TesSuccess)
}

fn consume_seq_proxy_and_pay_fee(
    view: &mut dyn ApplyView,
    acct: &AccountId,
    tx: &STObject,
    tx_id: Hash256,
    requested_fee: u64,
    update_account_txn_id: bool,
) -> Result<(u64, u64), TxEngineError> {
    if let Some(ticket_seq) = tx.get_u32(&sf::TICKET_SEQUENCE) {
        let ticket_key = Keylet::ticket(acct, ticket_seq).key;
        let ter = ticket_delete(view, acct, ticket_key)?;
        if !ter.is_tes_success() {
            return Err(TxEngineError::CorruptLedgerState(format!(
                "ticket_delete failed during sequence consumption: {ter}"
            )));
        }
    }

    let acct_keylet = Keylet::account(acct);
    let mut sle = view
        .peek(&acct_keylet)?
        .ok_or(TxEngineError::MissingField("AccountRoot"))?;

    if !tx.contains(&sf::TICKET_SEQUENCE) {
        let cur_seq = sle.get_u32(&sf::SEQUENCE).unwrap_or(0);
        let next_seq = cur_seq.checked_add(1).ok_or_else(|| {
            TxEngineError::CorruptLedgerState("AccountRoot.Sequence exhausted at u32::MAX".into())
        })?;
        sle.set_u32(sf::SEQUENCE, next_seq)?;
    }

    let pre_fee_balance = match sle.get_amount(&sf::BALANCE) {
        Some(STAmount::Xrp { drops, negative }) if !negative => drops,
        _ => 0,
    };

    if update_account_txn_id && sle.contains(&sf::ACCOUNT_TXN_ID) {
        sle.set_h256(sf::ACCOUNT_TXN_ID, tx_id)?;
    }

    if requested_fee == 0 {
        view.update(acct_keylet.key, sle)?;
        return Ok((pre_fee_balance, 0));
    }
    let payer = get_fee_payer(view, tx, &get_initiator(tx).unwrap_or(*acct))?;
    let keylet = payer.keylet();
    let fee_paid = if keylet.key == acct_keylet.key {
        let fee_paid = requested_fee.min(payer.spendable(view, &sle));
        let remaining = payer.balance(&sle) - fee_paid;
        let field = payer.balance_field();
        if remaining == 0 && field == sf::FEE_AMOUNT {
            sle.remove(&field);
        } else {
            sle.set_amount(field, STAmount::xrp(remaining)?)?;
        }
        view.update(acct_keylet.key, sle)?;
        fee_paid
    } else {
        view.update(acct_keylet.key, sle)?;
        let mut payer_sle = view
            .peek(&keylet)?
            .ok_or(TxEngineError::MissingField("fee payer"))?;
        let fee_paid = requested_fee.min(payer.spendable(view, &payer_sle));
        let remaining = payer.balance(&payer_sle) - fee_paid;
        let field = payer.balance_field();
        if remaining == 0 && field == sf::FEE_AMOUNT {
            payer_sle.remove(&field);
        } else {
            payer_sle.set_amount(field, STAmount::xrp(remaining)?)?;
        }
        view.update(keylet.key, payer_sle)?;
        fee_paid
    };

    Ok((pre_fee_balance, fee_paid))
}

fn collect_unfunded_offers(sandbox: &Sandbox<'_>) -> Vec<(Hash256, STObject)> {
    let mut offers = Vec::new();
    sandbox.visit_changes(|key, is_delete, before, after| {
        if !is_delete || offers.len() >= K_UNFUNDED_OFFER_REMOVE_LIMIT {
            return;
        }
        if let (Some(b), Some(a)) = (before, after) {
            if b.get_u16(&sf::LEDGER_ENTRY_TYPE) == Some(LedgerEntryType::Offer.as_u16())
                && b.get_amount(&sf::TAKER_PAYS) == a.get_amount(&sf::TAKER_PAYS)
            {
                offers.push((*key, b.clone()));
            }
        }
    });
    offers
}

fn delete_persistent_offer(
    view: &mut dyn ApplyView,
    offer_key: Hash256,
    offer_sle: STObject,
) -> Result<TER, TxEngineError> {
    offer_delete(view, offer_key, offer_sle)
}

fn collect_deleted_credentials(sandbox: &Sandbox<'_>) -> Vec<Hash256> {
    let mut creds = Vec::new();
    sandbox.visit_changes(|key, is_delete, before, after| {
        if !is_delete {
            return;
        }
        if let (Some(b), Some(_a)) = (before, after) {
            if b.get_u16(&sf::LEDGER_ENTRY_TYPE) == Some(LedgerEntryType::Credential.as_u16()) {
                creds.push(*key);
            }
        }
    });
    creds
}

fn remove_expired_credentials(
    view: &mut dyn ApplyView,
    cred_keys: &[Hash256],
) -> Result<(), TxEngineError> {
    for &key in cred_keys {
        if let Some(sle) = view.peek(&Keylet::new(key, LedgerEntryType::Credential))? {
            let ter = delete_credential_sle(view, key, sle)?;
            if !ter.is_tes_success() {
                tracing::error!(
                    ?ter,
                    ?key,
                    "remove_expired_credentials: failed to delete expired credential"
                );
            }
        }
    }
    Ok(())
}

fn collect_deleted_nftoken_offers(sandbox: &Sandbox<'_>) -> Vec<Hash256> {
    let mut offers = Vec::new();
    sandbox.visit_changes(|key, is_delete, before, _after| {
        if !is_delete || offers.len() >= K_EXPIRED_OFFER_REMOVE_LIMIT {
            return;
        }
        if let Some(b) = before {
            if b.get_u16(&sf::LEDGER_ENTRY_TYPE) == Some(LedgerEntryType::NFTokenOffer.as_u16()) {
                offers.push(*key);
            }
        }
    });
    offers
}

fn remove_expired_nftoken_offers(
    view: &mut dyn ApplyView,
    offer_keys: &[Hash256],
) -> Result<(), TxEngineError> {
    let mut removed = 0usize;
    for &key in offer_keys {
        if let Some(sle) = view.peek(&Keylet::new(key, LedgerEntryType::NFTokenOffer))? {
            let _ = nftoken_offer_delete(view, key, sle)?;
            removed += 1;
            if removed >= K_EXPIRED_OFFER_REMOVE_LIMIT {
                break;
            }
        }
    }
    Ok(())
}

fn collect_deleted_amm_trustlines(sandbox: &Sandbox<'_>) -> Vec<Hash256> {
    let mut lines = Vec::new();
    sandbox.visit_changes(|key, is_delete, before, _after| {
        if !is_delete {
            return;
        }
        if let Some(b) = before {
            if b.get_u16(&sf::LEDGER_ENTRY_TYPE) == Some(LedgerEntryType::RippleState.as_u16()) {
                lines.push(*key);
            }
        }
    });
    lines
}

fn remove_deleted_amm_trustlines(
    view: &mut dyn ApplyView,
    line_keys: &[Hash256],
) -> Result<(), TxEngineError> {
    // Match `rippled::Transactor::removeDeletedTrustLines` (`Transactor.cpp:1385-1405`):
    // if more than `kMaxDeletableAmmTrustLines` (512) were deleted, abort and delete NONE.
    if line_keys.len() > crate::tx::amm_math::MAX_DELETABLE_AMM_TRUSTLINES {
        return Ok(());
    }
    for &key in line_keys {
        if let Some(sle) = view.peek(&Keylet::new(key, LedgerEntryType::RippleState))? {
            let _ = delete_amm_trust_line(view, sle, None)?;
        }
    }
    Ok(())
}

/// Runs the complete 4-stage `Transactor` pipeline against `open_view`.
pub fn apply_with_transactor<T: Transactor + ?Sized>(
    transactor: &T,
    open_view: &mut OpenView,
    tx: &STObject,
    flags: ApplyFlags,
    load_fee_track: Option<&LoadFeeTrack>,
    network_id: Option<u32>,
) -> Result<ApplyResult, TxEngineError> {
    apply_with_transactor_with_batch(
        transactor,
        open_view,
        tx,
        flags,
        load_fee_track,
        network_id,
        None,
    )
}

/// Runs the complete 4-stage `Transactor` pipeline against `open_view` with an optional
/// `parent_batch_id` (set when executing an inner `Batch` transaction).
pub fn apply_with_transactor_with_batch<T: Transactor + ?Sized>(
    transactor: &T,
    open_view: &mut OpenView,
    tx: &STObject,
    flags: ApplyFlags,
    load_fee_track: Option<&LoadFeeTrack>,
    network_id: Option<u32>,
    parent_batch_id: Option<Hash256>,
) -> Result<ApplyResult, TxEngineError> {
    let tx_id = transaction_id(tx)?;
    apply_with_transactor_precomputed(
        transactor,
        open_view,
        tx,
        tx_id,
        None,
        flags,
        load_fee_track,
        network_id,
        parent_batch_id,
    )
}

/// Like [`apply_with_transactor_with_batch`], accepting a precomputed `tx_id` and optional
/// canonical wire bytes `raw_tx` to avoid redundant serialization and SHA-512Half hashing.
#[allow(clippy::too_many_arguments)]
pub fn apply_with_transactor_precomputed<T: Transactor + ?Sized>(
    transactor: &T,
    open_view: &mut OpenView,
    tx: &STObject,
    tx_id: Hash256,
    raw_tx: Option<&[u8]>,
    flags: ApplyFlags,
    load_fee_track: Option<&LoadFeeTrack>,
    network_id: Option<u32>,
    parent_batch_id: Option<Hash256>,
) -> Result<ApplyResult, TxEngineError> {
    match apply_with_transactor_inner(
        transactor,
        open_view,
        tx,
        tx_id,
        raw_tx,
        flags,
        load_fee_track,
        network_id,
        parent_batch_id,
    ) {
        Ok(res) => Ok(res),
        Err(TxEngineError::Codec(CodecError::AmountOverflow | CodecError::DivisionByZero)) => {
            Ok(ApplyResult {
                ter: TER::TefException,
                applied: false,
                meta: None,
                tx_id,
            })
        }
        Err(e) => Err(e),
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_with_transactor_inner<T: Transactor + ?Sized>(
    transactor: &T,
    open_view: &mut OpenView,
    tx: &STObject,
    tx_id: Hash256,
    raw_tx: Option<&[u8]>,
    flags: ApplyFlags,
    load_fee_track: Option<&LoadFeeTrack>,
    network_id: Option<u32>,
    parent_batch_id: Option<Hash256>,
) -> Result<ApplyResult, TxEngineError> {
    let pseudo = is_pseudo_tx(tx);
    // `createGuards` (Rules.cpp): the Number mantissa scale follows the ledger rules for the
    // whole pipeline.
    let _number_scale = crate::tx::amm_math::NumberScaleGuard::for_rules(open_view.rules());

    // ---- Stage 1: Preflight ----
    let pf_ctx = PreflightContext {
        tx,
        tx_id,
        rules: open_view.rules(),
        flags,
        network_id,
        parent_batch_id,
    };
    let pf_ter = run_preflight(transactor, &pf_ctx);
    if !pf_ter.is_tes_success() {
        return Ok(ApplyResult {
            ter: pf_ter,
            applied: false,
            meta: None,
            tx_id,
        });
    }

    // ---- Stage 2: Preclaim ----
    let pc_ctx = PreclaimContext {
        view: open_view,
        tx,
        tx_id,
        flags,
        parent_batch_id,
    };

    // Read sender AccountRoot once for Stage 2 preclaim checks and Stage 3 Sandbox seeding.
    let cached_sender_owned: Option<(AccountId, STObject)> = if pseudo {
        None
    } else if let Some(acct) = tx.get_account(&sf::ACCOUNT) {
        open_view
            .read(&Keylet::account(&acct))?
            .map(|sle| (acct, sle))
    } else {
        None
    };
    let cached_sender = cached_sender_owned.as_ref().map(|(acct, sle)| (*acct, sle));

    let mut preclaim_ter = if pseudo {
        if open_view.tx_exists(&tx_id) {
            TER::TefAlready
        } else {
            TER::TesSuccess
        }
    } else {
        let mut ter = check_seq_proxy_with_sle(open_view, tx, cached_sender)?;
        if ter.is_tes_success() {
            ter = check_prior_tx_and_last_ledger_with_sle(open_view, tx, &tx_id, cached_sender)?;
        }
        if ter.is_tes_success() {
            ter = check_sponsor(open_view, tx)?;
        }
        if ter.is_tes_success() {
            ter = check_permission(open_view, tx)?;
        }
        if ter.is_tes_success() {
            ter = check_sign_with_sle(open_view, tx, flags, cached_sender)?;
        }
        if ter.is_tes_success() {
            ter = transactor.check_extra_sign(&pc_ctx)?;
        }
        ter
    };

    let base_fee = transactor.calculate_base_fee(&pc_ctx);
    if !pseudo && preclaim_ter.is_tes_success() {
        preclaim_ter = check_fee_with_sle(
            open_view,
            tx,
            base_fee,
            flags,
            load_fee_track,
            cached_sender,
        )?;
    }
    if preclaim_ter.is_tes_success() {
        preclaim_ter = transactor.preclaim(&pc_ctx);
    }

    let likely_to_claim_fee = preclaim_ter.is_tes_success()
        || (preclaim_ter.is_tec_claim() && !flags.contains(ApplyFlags::RETRY));
    if !likely_to_claim_fee {
        return Ok(ApplyResult {
            ter: preclaim_ter,
            applied: false,
            meta: None,
            tx_id,
        });
    }

    // ---- Stage 3: Apply inside Sandbox ----
    let (acct, requested_fee) = if pseudo {
        (AccountId::ZERO, 0)
    } else {
        let acct = tx
            .get_account(&sf::ACCOUNT)
            .ok_or(TxEngineError::MissingField("Account"))?;
        let requested_fee = match tx.get_amount(&sf::FEE) {
            Some(STAmount::Xrp { drops, negative }) if !negative => drops,
            _ => return Err(TxEngineError::MissingField("Fee")),
        };
        (acct, requested_fee)
    };

    let mut sandbox = Sandbox::new(open_view, flags);
    if let Some((cached_acct, cached_sle)) = cached_sender_owned {
        sandbox.seed_cached(Keylet::account(&cached_acct).key, cached_sle);
    }
    let (pre_fee_balance, mut fee_charged) = if pseudo {
        (0, 0)
    } else {
        consume_seq_proxy_and_pay_fee(
            &mut sandbox,
            &acct,
            tx,
            tx_id,
            requested_fee,
            preclaim_ter.is_tes_success(),
        )?
    };

    let mut result = if preclaim_ter.is_tes_success() {
        let mut apply_ctx = ApplyContext {
            view: &mut sandbox,
            tx,
            tx_id,
            preclaim_result: preclaim_ter,
            base_fee,
            pre_fee_balance,
            flags,
        };
        match transactor.do_apply(&mut apply_ctx) {
            Ok(ter) => ter,
            Err(TxEngineError::Codec(
                xrpl_codec::CodecError::AmountOverflow
                | xrpl_codec::CodecError::InvalidAmount(_)
                | xrpl_codec::CodecError::VlLengthTooLarge(_),
            )) => TER::TefException,
            Err(e) => return Err(e),
        }
    } else {
        preclaim_ter
    };

    if sandbox.modified_count() > K_OVERSIZE_META_DATA_CAP {
        result = TER::TecOversize;
    }

    if result.is_tec_claim() && flags.contains(ApplyFlags::FAIL_HARD) {
        sandbox.discard();
        return Ok(ApplyResult {
            ter: result,
            applied: false,
            meta: None,
            tx_id,
        });
    }

    if !result.is_tes_success() {
        let is_persistent_tec = matches!(
            result,
            TER::TecOversize | TER::TecKilled | TER::TecIncomplete | TER::TecExpired
        );
        if !result.is_tec_claim() || (flags.contains(ApplyFlags::RETRY) && !is_persistent_tec) {
            sandbox.discard();
            return Ok(ApplyResult {
                ter: result,
                applied: false,
                meta: None,
                tx_id,
            });
        }

        // `tec*` rollback: preserve eligible deletions (e.g. unfunded offers, expired credentials,
        // expired NFTokenOffers, deleted AMM trustlines) and re-claim fee/seq.
        let persistent_offers = if result == TER::TecOversize || result == TER::TecKilled {
            collect_unfunded_offers(&sandbox)
        } else {
            Vec::new()
        };
        let persistent_credentials = if result == TER::TecExpired {
            collect_deleted_credentials(&sandbox)
        } else {
            Vec::new()
        };
        let persistent_nft_offers = if result == TER::TecExpired {
            collect_deleted_nftoken_offers(&sandbox)
        } else {
            Vec::new()
        };
        let persistent_amm_lines = if result == TER::TecIncomplete {
            collect_deleted_amm_trustlines(&sandbox)
        } else {
            Vec::new()
        };

        sandbox.discard();
        if pseudo {
            // Match `rippled::Transactor::reset` (`Transactor.cpp:1414-1423`): pseudo-txs have
            // no `AccountRoot`, so fee-claim reset returns `tefINTERNAL` (`applied = false`).
            return Ok(ApplyResult {
                ter: TER::TefInternal,
                applied: false,
                meta: None,
                tx_id,
            });
        }
        let (_, reset_fee) =
            consume_seq_proxy_and_pay_fee(&mut sandbox, &acct, tx, tx_id, requested_fee, false)?;
        fee_charged = reset_fee;

        // Match `rippled::Transactor::removeUnfundedOffers` (`Transactor.cpp:1332-1346`):
        // re-peek each offer in the reset sandbox and ignore `offerDelete` TER errors.
        for (offer_key, _stale_sle) in persistent_offers {
            if let Some(fresh_sle) =
                sandbox.peek(&Keylet::new(offer_key, LedgerEntryType::Offer))?
            {
                let _ = delete_persistent_offer(&mut sandbox, offer_key, fresh_sle)?;
            }
        }
        if !persistent_credentials.is_empty() {
            remove_expired_credentials(&mut sandbox, &persistent_credentials)?;
        }
        if !persistent_nft_offers.is_empty() {
            remove_expired_nftoken_offers(&mut sandbox, &persistent_nft_offers)?;
        }
        if !persistent_amm_lines.is_empty() {
            remove_deleted_amm_trustlines(&mut sandbox, &persistent_amm_lines)?;
        }
    }

    // ---- Stage 4: EnforceInvariants (2-pass) + destroyXRP + commit ----
    let mut tx_inv = transactor.invariant_check();
    result = enforce_invariants(
        &sandbox,
        tx,
        result,
        fee_charged,
        InvariantScope::Full,
        tx_inv.as_deref_mut(),
    );

    if result == TER::TecInvariantFailed {
        if flags.contains(ApplyFlags::FAIL_HARD) {
            sandbox.discard();
            return Ok(ApplyResult {
                ter: result,
                applied: false,
                meta: None,
                tx_id,
            });
        }
        sandbox.discard();
        if pseudo {
            return Ok(ApplyResult {
                ter: TER::TefInternal,
                applied: false,
                meta: None,
                tx_id,
            });
        }
        let (_, reset_fee) =
            consume_seq_proxy_and_pay_fee(&mut sandbox, &acct, tx, tx_id, requested_fee, false)?;
        fee_charged = reset_fee;
        result = enforce_invariants(
            &sandbox,
            tx,
            result,
            fee_charged,
            InvariantScope::ProtocolOnly,
            None,
        );
    }

    if !result.is_applied() {
        sandbox.discard();
        return Ok(ApplyResult {
            ter: result,
            applied: false,
            meta: None,
            tx_id,
        });
    }

    if !open_view.is_open() && fee_charged > 0 {
        sandbox.destroy_xrp(fee_charged);
    }

    let commit = sandbox.into_commit();
    match commit.apply_to_open_view_with_bytes(
        open_view,
        tx,
        tx_id,
        raw_tx,
        result,
        parent_batch_id,
    ) {
        Ok(apply_result) => Ok(apply_result),
        // Match `rippled::Transactor::operator()` (`Transactor.cpp:1872-1897`):
        // When serialized metadata exceeds `MAX_VL_LEN` (918,744 bytes), `open_view` was left
        // untouched. Reset to a plain `tecOVERSIZE` fee claim; if even that metadata cannot fit,
        // reject without charging or applying anything (`tefTOO_BIG`).
        Err(TxEngineError::Codec(xrpl_codec::CodecError::VlLengthTooLarge(_))) => {
            if pseudo {
                return Ok(ApplyResult {
                    ter: TER::TefInternal,
                    applied: false,
                    meta: None,
                    tx_id,
                });
            }
            let mut reset_sandbox = Sandbox::new(open_view, flags);
            let (_, reset_fee) = consume_seq_proxy_and_pay_fee(
                &mut reset_sandbox,
                &acct,
                tx,
                tx_id,
                requested_fee,
                false,
            )?;
            let reset_result = enforce_invariants(
                &reset_sandbox,
                tx,
                TER::TecOversize,
                reset_fee,
                InvariantScope::ProtocolOnly,
                None,
            );
            if reset_result != TER::TecOversize {
                reset_sandbox.discard();
                return Ok(ApplyResult {
                    ter: reset_result,
                    applied: false,
                    meta: None,
                    tx_id,
                });
            }
            if !open_view.is_open() && reset_fee > 0 {
                reset_sandbox.destroy_xrp(reset_fee);
            }
            match reset_sandbox.into_commit().apply_to_open_view_with_bytes(
                open_view,
                tx,
                tx_id,
                raw_tx,
                TER::TecOversize,
                parent_batch_id,
            ) {
                Ok(res) => Ok(res),
                Err(TxEngineError::Codec(xrpl_codec::CodecError::VlLengthTooLarge(_))) => {
                    Ok(ApplyResult {
                        ter: TER::TefTooBig,
                        applied: false,
                        meta: None,
                        tx_id,
                    })
                }
                Err(e) => Err(e),
            }
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::amendments::Rules;
    use crate::fees::FeeSettings;
    use crate::helpers::{create_account_root, read_account};
    use xrpl_codec::{sign_transaction, TransactionType};
    use xrpl_crypto::{KeyType, Seed};

    struct MintXrpViolationTx;

    impl Transactor for MintXrpViolationTx {
        fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
            let acct = ctx.tx.get_account(&sf::ACCOUNT).unwrap();
            let key = Keylet::account(&acct);
            let mut sle = ctx.view.peek(&key)?.unwrap();
            let bal = match sle.get_amount(&sf::BALANCE) {
                Some(STAmount::Xrp { drops, .. }) => drops,
                _ => 0,
            };
            sle.set_amount(sf::BALANCE, STAmount::xrp(bal + 1_000_000)?)?;
            ctx.view.update(key.key, sle)?;
            Ok(TER::TesSuccess)
        }
    }

    struct OversizeMetaTx;

    impl Transactor for OversizeMetaTx {
        fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
            // Insert 200 synthetic objects each carrying a 5,000-byte VL field (> 1,000,000 bytes
            // total metadata, exceeding `MAX_VL_LEN = 918_744` while staying far below
            // `K_OVERSIZE_META_DATA_CAP = 5_200` entries).
            let blob = vec![0xABu8; 5_000];
            for i in 0u32..200 {
                let mut key_bytes = [0u8; 32];
                key_bytes[..4].copy_from_slice(&i.to_be_bytes());
                key_bytes[31] = 0xEE;
                let key = Hash256::from_bytes(key_bytes);
                let mut sle = STObject::new();
                sle.set_u16(
                    sf::LEDGER_ENTRY_TYPE,
                    xrpl_codec::LedgerEntryType::AccountRoot.as_u16(),
                )?;
                sle.set_vl(sf::DOMAIN, blob.clone())?;
                ctx.view.insert(key, sle)?;
            }
            Ok(TER::TesSuccess)
        }
    }

    #[test]
    fn oversized_metadata_resets_to_tec_oversize_fee_claim_matching_rippled() {
        let (open_view, tx, acct) = make_setup();
        // Closed-ledger view (without ENFORCE_INVARIANTS so synthetic objects reach metadata VL
        // encoding directly) so `build_metadata` -> `write_vl` hits `VlLengthTooLarge`.
        let mut view = OpenView::genesis(Rules::default(), *open_view.fees(), false);
        let sle = create_account_root(acct, 100_000_000, 1).unwrap();
        view.raw_insert(Keylet::account(&acct).key, &sle).unwrap();
        view.header_mut().drops = 100_000_000;
        view.header_mut().ledger_seq = 2;

        let drops_before = view.header().drops;

        let res = apply_with_transactor(
            &OversizeMetaTx,
            &mut view,
            &tx,
            ApplyFlags::NONE,
            None,
            None,
        )
        .expect("oversized metadata must reset to tecOVERSIZE, not Err");
        assert_eq!(res.ter, TER::TecOversize);
        assert!(res.applied);
        assert!(res.meta.is_some());

        // Plain fee-claim reset: 10 drops destroyed, sequence advanced 1 -> 2, and none of the
        // 200 synthetic oversized objects were committed to `OpenView`.
        assert_eq!(view.header().drops, drops_before - 10);
        let after = read_account(&view, &acct).unwrap().unwrap();
        assert_eq!(after.get_u32(&sf::SEQUENCE), Some(2));
        let mut synthetic_key = [0u8; 32];
        synthetic_key[31] = 0xEE;
        assert!(view
            .read(&Keylet::unchecked(Hash256::from_bytes(synthetic_key)))
            .unwrap()
            .is_none());
    }

    #[test]
    fn compact_metadata_omits_unchanged_fields_and_emits_previous_object_hash() {
        let (open_view, tx, acct) = make_setup();
        let make_view = |compact: bool| {
            let rules = if compact {
                Rules::from_ids([feature_ids::COMPACT_METADATA])
            } else {
                Rules::default()
            };
            let mut v = OpenView::genesis(rules, *open_view.fees(), false);
            let mut sle = create_account_root(acct, 100_000_000, 1).unwrap();
            sle.set_vl(sf::DOMAIN, vec![0x61u8; 256]).unwrap();
            sle.set_h128(sf::EMAIL_HASH, xrpl_codec::Hash128([0x42u8; 16]))
                .unwrap();
            v.raw_insert(Keylet::account(&acct).key, &sle).unwrap();
            v.header_mut().drops = 100_000_000;
            v.header_mut().ledger_seq = 2;
            v
        };

        struct NoopTx;
        impl Transactor for NoopTx {
            fn do_apply(&self, _ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
                Ok(TER::TesSuccess)
            }
        }

        let mut legacy_view = make_view(false);
        let legacy_res =
            apply_with_transactor(&NoopTx, &mut legacy_view, &tx, ApplyFlags::NONE, None, None)
                .unwrap();
        let legacy_bytes = legacy_res.meta.as_ref().unwrap().to_bytes().unwrap();

        let mut compact_view = make_view(true);
        let compact_res = apply_with_transactor(
            &NoopTx,
            &mut compact_view,
            &tx,
            ApplyFlags::NONE,
            None,
            None,
        )
        .unwrap();
        let compact_meta = compact_res.meta.as_ref().unwrap();
        let compact_bytes = compact_meta.to_bytes().unwrap();

        // Compact metadata must be dramatically smaller (omits 256-byte unchanged Domain + EmailHash).
        assert!(
            compact_bytes.len() + 200 < legacy_bytes.len(),
            "expected compact ({}) << legacy ({})",
            compact_bytes.len(),
            legacy_bytes.len()
        );

        // Verify ModifiedNode has identity fields (Account, Sequence), changed Balance,
        // PreviousObjectHash, and omits unchanged Domain/EmailHash.
        let affected = compact_meta.object.get_array(&sf::AFFECTED_NODES).unwrap();
        let (_, node) = &affected.0[0];
        assert!(node.get_h256(&sf::PREVIOUS_OBJECT_HASH).is_some());
        let finals = node.get_object(&sf::FINAL_FIELDS).unwrap();
        assert_eq!(finals.get_account(&sf::ACCOUNT), Some(acct));
        assert_eq!(finals.get_u32(&sf::SEQUENCE), Some(2));
        assert!(finals.get_amount(&sf::BALANCE).is_some());
        assert!(finals.get(&sf::DOMAIN).is_none());
        assert!(finals.get(&sf::EMAIL_HASH).is_none());
    }

    #[test]
    fn compact_metadata_enforces_768kib_byte_cap_below_vl_limit() {
        struct MediumOversizeTx;
        impl Transactor for MediumOversizeTx {
            fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
                // 165 * 5,000 = ~825 KB (> 768 KiB byte cap, but < 918,744 legacy VL limit!)
                let blob = vec![0xCDu8; 5_000];
                for i in 0u32..165 {
                    let mut key_bytes = [0u8; 32];
                    key_bytes[..4].copy_from_slice(&i.to_be_bytes());
                    key_bytes[31] = 0xDD;
                    let mut sle = STObject::new();
                    sle.set_u16(
                        sf::LEDGER_ENTRY_TYPE,
                        xrpl_codec::LedgerEntryType::AccountRoot.as_u16(),
                    )?;
                    sle.set_vl(sf::DOMAIN, blob.clone())?;
                    ctx.view.insert(Hash256::from_bytes(key_bytes), sle)?;
                }
                Ok(TER::TesSuccess)
            }
        }

        let (open_view, tx, acct) = make_setup();
        let mut view = OpenView::genesis(
            Rules::from_ids([feature_ids::COMPACT_METADATA]),
            *open_view.fees(),
            false,
        );
        let sle = create_account_root(acct, 100_000_000, 1).unwrap();
        view.raw_insert(Keylet::account(&acct).key, &sle).unwrap();
        view.header_mut().drops = 100_000_000;
        view.header_mut().ledger_seq = 2;

        let res = apply_with_transactor(
            &MediumOversizeTx,
            &mut view,
            &tx,
            ApplyFlags::NONE,
            None,
            None,
        )
        .unwrap();
        assert_eq!(res.ter, TER::TecOversize);
        assert!(res.applied);
    }

    fn make_setup() -> (OpenView, STObject, AccountId) {
        let seed = Seed::from_bytes([7u8; 16]);
        let (apk, ask) = seed.derive_account_keypair(KeyType::Secp256k1).unwrap();
        let acct = apk.account_id();

        let mut view = OpenView::genesis(
            Rules::from_ids([feature_ids::ENFORCE_INVARIANTS]),
            FeeSettings::default(),
            true,
        );
        let sle = create_account_root(acct, 100_000_000, 1).unwrap();
        view.raw_insert(Keylet::account(&acct).key, &sle).unwrap();
        view.header_mut().drops = 100_000_000;
        view.header_mut().ledger_seq = 2;

        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
            .unwrap();
        tx.set_u32(sf::FLAGS, crate::flags::TF_FULLY_CANONICAL_SIG)
            .unwrap();
        tx.set_account(sf::ACCOUNT, acct).unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
        sign_transaction(&mut tx, &apk.0, ask.as_secret_key()).unwrap();

        (view, tx, acct)
    }

    #[test]
    fn fail_hard_discards_tec_invariant_failed_without_claiming_fee() {
        let (mut view_hard, tx, acct) = make_setup();
        let res_hard = apply_with_transactor(
            &MintXrpViolationTx,
            &mut view_hard,
            &tx,
            ApplyFlags::FAIL_HARD,
            None,
            None,
        )
        .unwrap();
        assert_eq!(res_hard.ter, TER::TecInvariantFailed);
        assert!(!res_hard.applied);
        assert!(res_hard.meta.is_none());

        let sle_hard = read_account(&view_hard, &acct).unwrap().unwrap();
        assert_eq!(sle_hard.get_u32(&sf::SEQUENCE), Some(1));
        assert_eq!(
            sle_hard.get_amount(&sf::BALANCE),
            Some(STAmount::xrp(100_000_000).unwrap())
        );

        // Contrast with ApplyFlags::NONE, which charges the fee and applies tecINVARIANT_FAILED.
        let (mut view_soft, tx_soft, acct_soft) = make_setup();
        let res_soft = apply_with_transactor(
            &MintXrpViolationTx,
            &mut view_soft,
            &tx_soft,
            ApplyFlags::NONE,
            None,
            None,
        )
        .unwrap();
        assert_eq!(res_soft.ter, TER::TecInvariantFailed);
        assert!(res_soft.applied);

        let sle_soft = read_account(&view_soft, &acct_soft).unwrap().unwrap();
        assert_eq!(sle_soft.get_u32(&sf::SEQUENCE), Some(2));
        assert_eq!(
            sle_soft.get_amount(&sf::BALANCE),
            Some(STAmount::xrp(100_000_000 - 10).unwrap())
        );
    }

    struct NoopTx;
    impl Transactor for NoopTx {
        fn do_apply(&self, _ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
            Ok(TER::TesSuccess)
        }
    }

    struct ExpireOfferTx(Hash256);
    impl Transactor for ExpireOfferTx {
        fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
            if let Some(sle) = ctx
                .view
                .peek(&Keylet::new(self.0, LedgerEntryType::NFTokenOffer))?
            {
                let _ = nftoken_offer_delete(ctx.view, self.0, sle)?;
            }
            Ok(TER::TecExpired)
        }
    }

    #[test]
    fn batch_inner_rules_and_signature_skip() {
        let seed = Seed::from_bytes([11u8; 16]);
        let (apk, _ask) = seed.derive_account_keypair(KeyType::Secp256k1).unwrap();
        let acct = apk.account_id();

        let mut rules = Rules::empty();
        rules.enable(feature_ids::BATCH_V1_1);
        let mut view = OpenView::genesis(rules, FeeSettings::default(), true);
        view.raw_insert(
            Keylet::account(&acct).key,
            &create_account_root(acct, 100_000_000, 1).unwrap(),
        )
        .unwrap();
        view.header_mut().drops = 100_000_000;
        view.header_mut().ledger_seq = 2;

        // 1. Standalone tx with TF_INNER_BATCH_TXN -> TemInvalidInnerBatch.
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
            .unwrap();
        tx.set_u32(
            sf::FLAGS,
            crate::flags::TF_FULLY_CANONICAL_SIG | TF_INNER_BATCH_TXN,
        )
        .unwrap();
        tx.set_account(sf::ACCOUNT, acct).unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(0).unwrap()).unwrap();
        tx.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();

        let res = apply_with_transactor_with_batch(
            &NoopTx,
            &mut view,
            &tx,
            ApplyFlags::NONE,
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(res.ter, TER::TemInvalidInnerBatch);

        // 2. Inner batch without TF_INNER_BATCH_TXN -> TemInvalidInnerBatch.
        let batch_id = Hash256([0xAA; 32]);
        let mut tx_no_flag = tx.clone();
        tx_no_flag
            .set_u32(sf::FLAGS, crate::flags::TF_FULLY_CANONICAL_SIG)
            .unwrap();
        let res = apply_with_transactor_with_batch(
            &NoopTx,
            &mut view,
            &tx_no_flag,
            ApplyFlags::BATCH,
            None,
            None,
            Some(batch_id),
        )
        .unwrap();
        assert_eq!(res.ter, TER::TemInvalidInnerBatch);

        // 3. Inner batch with non-zero fee -> TemBadFee.
        let mut tx_bad_fee = tx.clone();
        tx_bad_fee
            .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
            .unwrap();
        let res = apply_with_transactor_with_batch(
            &NoopTx,
            &mut view,
            &tx_bad_fee,
            ApplyFlags::BATCH,
            None,
            None,
            Some(batch_id),
        )
        .unwrap();
        assert_eq!(res.ter, TER::TemBadFee);

        // 4. Valid inner batch tx (fee == 0, TF_INNER_BATCH_TXN, ApplyFlags::BATCH, empty sig) -> TesSuccess.
        let res = apply_with_transactor_with_batch(
            &NoopTx,
            &mut view,
            &tx,
            ApplyFlags::BATCH,
            None,
            None,
            Some(batch_id),
        )
        .unwrap();
        assert_eq!(res.ter, TER::TesSuccess);
        assert!(res.applied);
        assert_eq!(
            read_account(&view, &acct)
                .unwrap()
                .unwrap()
                .get_u32(&sf::SEQUENCE),
            Some(2)
        );
    }

    #[test]
    fn delegate_permission_fee_seq_and_granular_sandbox() {
        let acct_seed = Seed::from_bytes([12u8; 16]);
        let (acct_pk, _) = acct_seed
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let acct = acct_pk.account_id();

        let del_seed = Seed::from_bytes([13u8; 16]);
        let (del_pk, del_sk) = del_seed.derive_account_keypair(KeyType::Secp256k1).unwrap();
        let delegate = del_pk.account_id();

        let mut rules = Rules::empty();
        rules.enable(feature_ids::PERMISSION_DELEGATION_V1_1);
        let mut view = OpenView::genesis(rules, FeeSettings::default(), true);
        view.raw_insert(
            Keylet::account(&acct).key,
            &create_account_root(acct, 50_000_000, 1).unwrap(),
        )
        .unwrap();
        view.raw_insert(
            Keylet::account(&delegate).key,
            &create_account_root(delegate, 20_000_000, 10).unwrap(),
        )
        .unwrap();
        view.header_mut().drops = 70_000_000;
        view.header_mut().ledger_seq = 2;

        // Build AccountSet tx with Delegate == acct -> TemBadSigner.
        let mut bad_self = STObject::new();
        bad_self
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
            .unwrap();
        bad_self
            .set_u32(sf::FLAGS, crate::flags::TF_FULLY_CANONICAL_SIG)
            .unwrap();
        bad_self.set_account(sf::ACCOUNT, acct).unwrap();
        bad_self.set_account(sf::DELEGATE, acct).unwrap();
        bad_self.set_u32(sf::SEQUENCE, 1).unwrap();
        bad_self
            .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
            .unwrap();
        sign_transaction(&mut bad_self, &del_pk.0, del_sk.as_secret_key()).unwrap();
        let r = apply_with_transactor(&NoopTx, &mut view, &bad_self, ApplyFlags::NONE, None, None)
            .unwrap();
        assert_eq!(r.ter, TER::TemBadSigner);

        // Missing Delegate SLE -> TerNoDelegatePermission.
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
            .unwrap();
        tx.set_u32(sf::FLAGS, crate::flags::TF_FULLY_CANONICAL_SIG)
            .unwrap();
        tx.set_account(sf::ACCOUNT, acct).unwrap();
        tx.set_account(sf::DELEGATE, delegate).unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
        tx.set_vl(sf::DOMAIN, b"example.com".to_vec()).unwrap();
        sign_transaction(&mut tx, &del_pk.0, del_sk.as_secret_key()).unwrap();
        let r =
            apply_with_transactor(&NoopTx, &mut view, &tx, ApplyFlags::NONE, None, None).unwrap();
        assert_eq!(r.ter, TER::TerNoDelegatePermission);

        // Insert Delegate SLE granting only granular AccountDomainSet (65540).
        let mut perm_entry = STObject::new();
        perm_entry.set_u32(sf::PERMISSION_VALUE, 65540).unwrap();
        let mut perms = xrpl_codec::STArray::new();
        perms.push(sf::PERMISSION, perm_entry).unwrap();
        let mut del_sle = STObject::new();
        del_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Delegate.as_u16())
            .unwrap();
        del_sle.set_account(sf::ACCOUNT, acct).unwrap();
        del_sle.set_account(sf::AUTHORIZE, delegate).unwrap();
        del_sle.set_array(sf::PERMISSIONS, perms).unwrap();
        view.raw_insert(Keylet::delegate(&acct, &delegate).key, &del_sle)
            .unwrap();

        // Now AccountSet with only Domain succeeds: Delegate pays 10 drops, Account sequence advances to 2!
        let r =
            apply_with_transactor(&NoopTx, &mut view, &tx, ApplyFlags::NONE, None, None).unwrap();
        assert_eq!(r.ter, TER::TesSuccess);
        assert!(r.applied);
        let acct_after = read_account(&view, &acct).unwrap().unwrap();
        let del_after = read_account(&view, &delegate).unwrap().unwrap();
        assert_eq!(acct_after.get_u32(&sf::SEQUENCE), Some(2));
        assert_eq!(
            acct_after.get_amount(&sf::BALANCE),
            Some(STAmount::xrp(50_000_000).unwrap())
        );
        assert_eq!(del_after.get_u32(&sf::SEQUENCE), Some(10));
        assert_eq!(
            del_after.get_amount(&sf::BALANCE),
            Some(STAmount::xrp(20_000_000 - 10).unwrap())
        );

        // Adding EmailHash violates granular sandbox (65540 allows only Domain) -> TerNoDelegatePermission.
        let mut tx2 = tx.clone();
        tx2.set_u32(sf::SEQUENCE, 2).unwrap();
        tx2.set_h128(sf::EMAIL_HASH, xrpl_codec::Hash128([1u8; 16]))
            .unwrap();
        sign_transaction(&mut tx2, &del_pk.0, del_sk.as_secret_key()).unwrap();
        let r2 =
            apply_with_transactor(&NoopTx, &mut view, &tx2, ApplyFlags::NONE, None, None).unwrap();
        assert_eq!(r2.ter, TER::TerNoDelegatePermission);
    }

    #[test]
    fn tec_expired_persists_deleted_nftoken_offer() {
        let seed = Seed::from_bytes([14u8; 16]);
        let (apk, ask) = seed.derive_account_keypair(KeyType::Secp256k1).unwrap();
        let acct = apk.account_id();

        let mut view = OpenView::genesis(Rules::empty(), FeeSettings::default(), true);
        let mut root = create_account_root(acct, 100_000_000, 1).unwrap();
        root.set_u32(sf::OWNER_COUNT, 1).unwrap();
        view.raw_insert(Keylet::account(&acct).key, &root).unwrap();
        view.header_mut().drops = 100_000_000;
        view.header_mut().ledger_seq = 2;

        let offer_k = Keylet::nftoken_offer(&acct, 1);
        let nft_id = Hash256([0x55; 32]);
        let mut offer_sle = STObject::new();
        offer_sle
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::NFTokenOffer.as_u16(),
            )
            .unwrap();
        offer_sle.set_account(sf::OWNER, acct).unwrap();
        offer_sle.set_h256(sf::NFTOKEN_ID, nft_id).unwrap();
        offer_sle
            .set_amount(sf::AMOUNT, STAmount::xrp(1000).unwrap())
            .unwrap();
        offer_sle.set_u64(sf::OWNER_NODE, 0).unwrap();
        offer_sle.set_u64(sf::NFTOKEN_OFFER_NODE, 0).unwrap();
        // Insert into owner_dir and nft_buys dir and raw state.
        let mut owner_dir = STObject::new();
        owner_dir
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::DirectoryNode.as_u16(),
            )
            .unwrap();
        owner_dir
            .set_vector256(sf::INDEXES, vec![offer_k.key])
            .unwrap();
        view.raw_insert(Keylet::owner_dir(&acct).key, &owner_dir)
            .unwrap();
        let mut nft_dir = STObject::new();
        nft_dir
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::DirectoryNode.as_u16(),
            )
            .unwrap();
        nft_dir
            .set_vector256(sf::INDEXES, vec![offer_k.key])
            .unwrap();
        view.raw_insert(Keylet::nft_buys(&nft_id).key, &nft_dir)
            .unwrap();
        view.raw_insert(offer_k.key, &offer_sle).unwrap();

        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
            .unwrap();
        tx.set_u32(sf::FLAGS, crate::flags::TF_FULLY_CANONICAL_SIG)
            .unwrap();
        tx.set_account(sf::ACCOUNT, acct).unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
        sign_transaction(&mut tx, &apk.0, ask.as_secret_key()).unwrap();

        let res = apply_with_transactor(
            &ExpireOfferTx(offer_k.key),
            &mut view,
            &tx,
            ApplyFlags::NONE,
            None,
            None,
        )
        .unwrap();
        assert_eq!(res.ter, TER::TecExpired);
        assert!(res.applied);
        assert!(!view.exists(&offer_k).unwrap());
        assert_eq!(
            read_account(&view, &acct)
                .unwrap()
                .unwrap()
                .get_u32(&sf::OWNER_COUNT),
            Some(0)
        );
    }

    #[test]
    fn dry_run_sponsor_auth_checks_sponsor_signature_not_initiator() {
        let mut view = OpenView::genesis(Rules::empty(), FeeSettings::default(), false);
        let (init_pk, _) = Seed::from_passphrase("dry_run_init")
            .derive_node_keypair(KeyType::Ed25519)
            .unwrap();
        let (spon_pk, _) = Seed::from_passphrase("dry_run_spon")
            .derive_node_keypair(KeyType::Ed25519)
            .unwrap();
        let (bad_pk, _) = Seed::from_passphrase("dry_run_bad")
            .derive_node_keypair(KeyType::Ed25519)
            .unwrap();
        let init = init_pk.0.account_id();
        let spon = spon_pk.0.account_id();

        view.raw_insert(
            Keylet::account(&init).key,
            &create_account_root(init, 100_000_000, 1).unwrap(),
        )
        .unwrap();
        view.raw_insert(
            Keylet::account(&spon).key,
            &create_account_root(spon, 100_000_000, 1).unwrap(),
        )
        .unwrap();

        // Case 1: Initiator unsigned, SponsorSignature has unauthorized key -> must fail in DRY_RUN.
        let mut bad_sig = STObject::new();
        bad_sig
            .set_vl(sf::SIGNING_PUB_KEY, bad_pk.0.as_bytes().to_vec())
            .unwrap();
        let mut tx1 = STObject::new();
        tx1.set_account(sf::ACCOUNT, init).unwrap();
        tx1.set_account(sf::SPONSOR, spon).unwrap();
        tx1.set_object(sf::SPONSOR_SIGNATURE, bad_sig).unwrap();
        assert_eq!(
            check_sign(&view, &tx1, ApplyFlags::DRY_RUN).unwrap(),
            TER::TefBadAuth
        );

        // Case 2: Initiator signed, SponsorSignature empty (unsigned) -> allowed in DRY_RUN.
        let mut tx2 = STObject::new();
        tx2.set_account(sf::ACCOUNT, init).unwrap();
        tx2.set_vl(sf::SIGNING_PUB_KEY, init_pk.0.as_bytes().to_vec())
            .unwrap();
        tx2.set_account(sf::SPONSOR, spon).unwrap();
        tx2.set_object(sf::SPONSOR_SIGNATURE, STObject::new())
            .unwrap();
        assert_eq!(
            check_sign(&view, &tx2, ApplyFlags::DRY_RUN).unwrap(),
            TER::TesSuccess
        );
    }

    #[test]
    fn default_engine_enforces_mainnet_network_id_zero() {
        use crate::tx::TransactionEngine;

        let (apk, ask) = Seed::from_passphrase("mainnet_nid_alice")
            .derive_node_keypair(KeyType::Ed25519)
            .unwrap();
        let alice = apk.0.account_id();
        let mut view = OpenView::genesis(Rules::mainnet_defaults(), FeeSettings::default(), false);
        view.raw_insert(
            Keylet::account(&alice).key,
            &create_account_root(alice, 100_000_000, 1).unwrap(),
        )
        .unwrap();

        let engine = TransactionEngine::new();

        // 1. Tx carrying sf::NETWORK_ID = 21337 is rejected by default engine (NetworkID = 0).
        let mut bad_tx = STObject::new();
        bad_tx
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
            .unwrap();
        bad_tx.set_account(sf::ACCOUNT, alice).unwrap();
        bad_tx.set_u32(sf::SEQUENCE, 1).unwrap();
        bad_tx.set_u32(sf::NETWORK_ID, 21337).unwrap();
        bad_tx
            .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
            .unwrap();
        sign_transaction(&mut bad_tx, &apk.0, ask.as_secret_key()).unwrap();

        let res_bad = engine.apply(&mut view, &bad_tx, ApplyFlags::NONE).unwrap();
        assert_eq!(res_bad.ter, TER::TelNetworkIdMakesTxNonCanonical);
        assert!(!res_bad.applied);

        // 2. Standard Mainnet tx without sf::NETWORK_ID succeeds.
        let mut ok_tx = STObject::new();
        ok_tx
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
            .unwrap();
        ok_tx.set_account(sf::ACCOUNT, alice).unwrap();
        ok_tx.set_u32(sf::SEQUENCE, 1).unwrap();
        ok_tx
            .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
            .unwrap();
        sign_transaction(&mut ok_tx, &apk.0, ask.as_secret_key()).unwrap();

        let res_ok = engine.apply(&mut view, &ok_tx, ApplyFlags::NONE).unwrap();
        assert_eq!(res_ok.ter, TER::TesSuccess);
        assert!(res_ok.applied);
    }

    #[test]
    fn required_signing_pub_key_and_sequence_fields_and_u32_max_seq_guard() {
        use crate::tx::{preflight_tx, TransactionEngine};

        let (apk, ask) = Seed::from_passphrase("lof09_alice")
            .derive_node_keypair(KeyType::Ed25519)
            .unwrap();
        let (bpk, _bsk) = Seed::from_passphrase("lof09_bob")
            .derive_node_keypair(KeyType::Ed25519)
            .unwrap();
        let alice = apk.0.account_id();
        let bob = bpk.0.account_id();
        let rules = Rules::mainnet_defaults();

        // 1. Missing SigningPubKey -> TemMalformed (even in DRY_RUN or multisign).
        let mut no_spk = STObject::new();
        no_spk
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
            .unwrap();
        no_spk.set_account(sf::ACCOUNT, alice).unwrap();
        no_spk.set_u32(sf::SEQUENCE, 1).unwrap();
        no_spk
            .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
            .unwrap();
        assert_eq!(
            preflight_tx(&rules, &no_spk, ApplyFlags::DRY_RUN, None, None),
            TER::TemMalformed
        );
        assert_eq!(
            check_preflight_signatures(&no_spk, ApplyFlags::NONE, &rules),
            TER::TemMalformed
        );

        // 2. Missing Sequence -> TemMalformed (even with TicketSequence present).
        let mut no_seq = STObject::new();
        no_seq
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
            .unwrap();
        no_seq.set_account(sf::ACCOUNT, alice).unwrap();
        no_seq.set_u32(sf::TICKET_SEQUENCE, 1).unwrap();
        no_seq
            .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
            .unwrap();
        no_seq.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
        assert_eq!(
            preflight_tx(&rules, &no_seq, ApplyFlags::DRY_RUN, None, None),
            TER::TemMalformed
        );

        // 3. Sequence == u32::MAX without TicketSequence rejected with TefMaxLedger (no replay!);
        //    with a valid Ticket (Sequence: 0, TicketSequence: u32::MAX - 1), succeeds!
        let mut view = OpenView::genesis(rules, FeeSettings::default(), false);
        let mut alice_sle = create_account_root(alice, 100_000_000, u32::MAX).unwrap();
        alice_sle.set_u32(sf::OWNER_COUNT, 1).unwrap();
        alice_sle.set_u32(sf::TICKET_COUNT, 1).unwrap();
        view.raw_insert(Keylet::account(&alice).key, &alice_sle)
            .unwrap();
        view.raw_insert(
            Keylet::account(&bob).key,
            &create_account_root(bob, 50_000_000, 1).unwrap(),
        )
        .unwrap();

        let tkt_k = Keylet::ticket(&alice, u32::MAX - 1);
        // Insert owner dir + ticket via a committed Sandbox.
        {
            let mut sb = Sandbox::new(&view, ApplyFlags::NONE);
            let page = crate::directory::owner_dir_add(&mut sb, &alice, tkt_k.key)
                .unwrap()
                .unwrap();
            let mut tkt_sle = STObject::new();
            tkt_sle
                .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Ticket.as_u16())
                .unwrap();
            tkt_sle.set_u32(sf::FLAGS, 0).unwrap();
            tkt_sle.set_account(sf::ACCOUNT, alice).unwrap();
            tkt_sle.set_u32(sf::TICKET_SEQUENCE, u32::MAX - 1).unwrap();
            tkt_sle.set_u64(sf::OWNER_NODE, page).unwrap();
            sb.insert(tkt_k.key, tkt_sle).unwrap();
            sb.into_commit()
                .apply_to_open_view(&mut view, &no_seq, Hash256::ZERO, TER::TesSuccess, None)
                .unwrap();
        }

        let engine = TransactionEngine::new();
        let mut pay_seq_max = STObject::new();
        pay_seq_max
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        pay_seq_max.set_account(sf::ACCOUNT, alice).unwrap();
        pay_seq_max.set_account(sf::DESTINATION, bob).unwrap();
        pay_seq_max.set_u32(sf::SEQUENCE, u32::MAX).unwrap();
        pay_seq_max
            .set_amount(sf::AMOUNT, STAmount::xrp(1_000_000).unwrap())
            .unwrap();
        pay_seq_max
            .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
            .unwrap();
        sign_transaction(&mut pay_seq_max, &apk.0, ask.as_secret_key()).unwrap();

        let res_max = engine
            .apply(&mut view, &pay_seq_max, ApplyFlags::NONE)
            .unwrap();
        assert_eq!(res_max.ter, TER::TefMaxLedger);
        assert!(!res_max.applied);
        assert_eq!(
            read_account(&view, &bob)
                .unwrap()
                .unwrap()
                .get_amount(&sf::BALANCE),
            Some(STAmount::xrp(50_000_000).unwrap())
        );

        let mut pay_ticket = STObject::new();
        pay_ticket
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        pay_ticket.set_account(sf::ACCOUNT, alice).unwrap();
        pay_ticket.set_account(sf::DESTINATION, bob).unwrap();
        pay_ticket.set_u32(sf::SEQUENCE, 0).unwrap();
        pay_ticket
            .set_u32(sf::TICKET_SEQUENCE, u32::MAX - 1)
            .unwrap();
        pay_ticket
            .set_amount(sf::AMOUNT, STAmount::xrp(1_000_000).unwrap())
            .unwrap();
        pay_ticket
            .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
            .unwrap();
        sign_transaction(&mut pay_ticket, &apk.0, ask.as_secret_key()).unwrap();

        let res_tkt = engine
            .apply(&mut view, &pay_ticket, ApplyFlags::NONE)
            .unwrap();
        assert_eq!(res_tkt.ter, TER::TesSuccess);
        assert!(res_tkt.applied);
        assert_eq!(
            read_account(&view, &bob)
                .unwrap()
                .unwrap()
                .get_amount(&sf::BALANCE),
            Some(STAmount::xrp(51_000_000).unwrap())
        );
    }

    #[test]
    fn dex_offer_delete_tef_bad_ledger_propagates_and_discards_sandbox() {
        use crate::directory::{dir_add, owner_dir_add};
        use crate::flags::{LSF_DEFAULT_RIPPLE, TF_FILL_OR_KILL};
        use crate::tx::flow::Quality;

        let make_kp = |b: u8| {
            let (pk, sk) = Seed::from_bytes([b; 16])
                .derive_account_keypair(KeyType::Secp256k1)
                .unwrap();
            let id = pk.account_id();
            (pk, sk, id)
        };
        let (_iss_pk, _iss_sk, issuer) = make_kp(110);
        let (_mkr_pk, _mkr_sk, maker) = make_kp(111);
        let (tkr_pk, tkr_sk, taker) = make_kp(112);

        let rules = Rules::from_ids([feature_ids::ENFORCE_INVARIANTS, feature_ids::FLOW_CROSS]);
        let mut view = OpenView::genesis(rules, FeeSettings::default(), false);
        let mut iss_sle = create_account_root(issuer, 100_000_000, 1).unwrap();
        iss_sle.set_u32(sf::FLAGS, LSF_DEFAULT_RIPPLE).unwrap();
        view.raw_insert(Keylet::account(&issuer).key, &iss_sle)
            .unwrap();
        view.raw_insert(
            Keylet::account(&maker).key,
            &create_account_root(maker, 100_000_000, 2).unwrap(),
        )
        .unwrap();
        view.raw_insert(
            Keylet::account(&taker).key,
            &create_account_root(taker, 100_000_000, 1).unwrap(),
        )
        .unwrap();

        // Create an unfunded maker offer (maker has 0 USD, selling 10 USD for 10 XRP)
        // whose owner dir entry exists, AND whose book dir points to a bogus BookNode so
        // `offer_delete` unlinks owner dir first and then fails with `TefBadLedger`.
        let usd = xrpl_codec::Currency::from_iso("USD").unwrap();
        let taker_pays = STAmount::xrp(10_000_000).unwrap();
        let taker_gets = STAmount::iou_from_u64(10, 0, false, usd, issuer).unwrap();
        let offer_k = Keylet::offer(&maker, 1);
        let q = Quality::from_amounts(&taker_gets, &taker_pays).0;
        let book_dir = Keylet::quality(
            &Keylet::book(&taker_pays.issue(), &taker_gets.issue(), None),
            q,
        );

        let mut sb = Sandbox::new(&view, ApplyFlags::NONE);
        let owner_node = owner_dir_add(&mut sb, &maker, offer_k.key)
            .unwrap()
            .unwrap();
        let _book_node = dir_add(&mut sb, true, &book_dir, offer_k.key, |root| {
            root.set_u64(sf::EXCHANGE_RATE, q)?;
            root.set_h160(
                sf::TAKER_PAYS_CURRENCY,
                xrpl_codec::Hash160(xrpl_codec::Currency::XRP.0),
            )?;
            root.set_h160(
                sf::TAKER_PAYS_ISSUER,
                xrpl_codec::Hash160(AccountId::ZERO.0),
            )?;
            root.set_h160(sf::TAKER_GETS_CURRENCY, xrpl_codec::Hash160(usd.0))?;
            root.set_h160(sf::TAKER_GETS_ISSUER, xrpl_codec::Hash160(issuer.0))?;
            Ok(())
        })
        .unwrap()
        .unwrap();

        let mut offer_sle = STObject::new();
        offer_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Offer.as_u16())
            .unwrap();
        offer_sle.set_account(sf::ACCOUNT, maker).unwrap();
        offer_sle.set_u32(sf::SEQUENCE, 1).unwrap();
        offer_sle.set_amount(sf::TAKER_PAYS, taker_pays).unwrap();
        offer_sle.set_amount(sf::TAKER_GETS, taker_gets).unwrap();
        offer_sle.set_u64(sf::OWNER_NODE, owner_node).unwrap();
        offer_sle
            .set_h256(sf::BOOK_DIRECTORY, book_dir.key)
            .unwrap();
        // Corrupt BookNode to page 99 so `offer_delete` unlinks owner dir then returns TefBadLedger!
        offer_sle.set_u64(sf::BOOK_NODE, 99).unwrap();
        sb.insert(offer_k.key, offer_sle).unwrap();

        let dummy_tx = STObject::new();
        sb.into_commit()
            .apply_to_open_view(&mut view, &dummy_tx, Hash256::ZERO, TER::TesSuccess, None)
            .unwrap();

        // Taker submits a crossing FoK OfferCreate (selling 10 XRP for 10 USD).
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCreate.as_u16())
            .unwrap();
        tx.set_account(sf::ACCOUNT, taker).unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        tx.set_u32(sf::FLAGS, TF_FILL_OR_KILL).unwrap();
        tx.set_amount(sf::TAKER_PAYS, taker_gets).unwrap();
        tx.set_amount(sf::TAKER_GETS, taker_pays).unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
        sign_transaction(&mut tx, &tkr_pk.0, tkr_sk.as_secret_key()).unwrap();

        let res = crate::apply_transaction(&mut view, tx, ApplyFlags::NONE).unwrap();
        assert_eq!(res.ter, TER::TefBadLedger);
        assert!(!res.applied);

        // Sandbox must have been discarded: offer and its owner-dir link must remain intact.
        assert!(view.read(&offer_k).unwrap().is_some());
        let owner_dir = view
            .read(&Keylet::owner_dir(&maker))
            .unwrap()
            .expect("maker owner dir must not be partially unlinked");
        assert!(owner_dir
            .get_vector256(&sf::INDEXES)
            .unwrap()
            .contains(&offer_k.key));
    }

    #[test]
    fn tx_format_rejects_unexpected_field_on_account_set() {
        let (pk, sk) = Seed::from_bytes([0x41; 16])
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let acct = pk.account_id();

        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
            .unwrap();
        tx.set_account(sf::ACCOUNT, acct).unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
        // NFTokenTaxon is not a valid AccountSet field.
        tx.set_u32(sf::NFTOKEN_TAXON, 42).unwrap();
        sign_transaction(&mut tx, &pk.0, sk.as_secret_key()).unwrap();

        let rules = Rules::mainnet_defaults();
        let ter = crate::preflight_tx(&rules, &tx, ApplyFlags::NONE, None, None);
        assert_eq!(ter, TER::TemMalformed);

        // Removing the unexpected field makes the AccountSet pass preflight.
        tx.remove(&sf::NFTOKEN_TAXON);
        tx.remove(&sf::TXN_SIGNATURE);
        sign_transaction(&mut tx, &pk.0, sk.as_secret_key()).unwrap();
        let ter_ok = crate::preflight_tx(&rules, &tx, ApplyFlags::NONE, None, None);
        assert_eq!(ter_ok, TER::TesSuccess);
    }

    #[test]
    fn nftoken_create_offer_oversized_xrp_amount_returns_tem_bad_amount() {
        let (pk, sk) = Seed::from_bytes([0x42; 16])
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let acct = pk.account_id();

        let mut tx = STObject::new();
        tx.set_u16(
            sf::TRANSACTION_TYPE,
            TransactionType::NFTokenCreateOffer.as_u16(),
        )
        .unwrap();
        tx.set_account(sf::ACCOUNT, acct).unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        tx.set_u32(sf::FLAGS, 1).unwrap(); // tfSellNFToken
        tx.set_h256(sf::NFTOKEN_ID, Hash256([0x11; 32])).unwrap();
        tx.set_amount(sf::AMOUNT, STAmount::xrp(K_MAX_NATIVE_N + 1).unwrap())
            .unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
        sign_transaction(&mut tx, &pk.0, sk.as_secret_key()).unwrap();

        let rules = Rules::mainnet_defaults();
        let ter = crate::preflight_tx(&rules, &tx, ApplyFlags::NONE, None, None);
        assert_eq!(ter, TER::TemBadAmount);

        // Also verify apply_transaction returns TemBadAmount (not TecInvariantFailed).
        let mut view = OpenView::genesis(rules, FeeSettings::default(), false);
        view.raw_insert(
            Keylet::account(&acct).key,
            &create_account_root(acct, 100_000_000, 1).unwrap(),
        )
        .unwrap();

        let res = crate::apply_transaction(&mut view, tx, ApplyFlags::NONE).unwrap();
        assert_eq!(res.ter, TER::TemBadAmount);
        assert!(!res.applied);
    }

    #[test]
    fn fix_cleanup3_2_0_preflight_ordering_and_batch_regression() {
        use crate::flags::{TF_ALL_OR_NOTHING, TF_INNER_BATCH_TXN};

        let oversized = STAmount::Xrp {
            drops: K_MAX_NATIVE_N + 1,
            negative: false,
        };
        let acct = AccountId([0x51; 20]);
        let dst = AccountId([0x52; 20]);

        let mut rules_with_fix = Rules::mainnet_defaults();
        rules_with_fix.enable(feature_ids::FIX_CLEANUP3_2_0);
        rules_with_fix.enable(feature_ids::BATCH_V1_1);
        rules_with_fix.enable(feature_ids::SINGLE_ASSET_VAULT);
        rules_with_fix.enable(feature_ids::SPONSOR);

        let mut rules_without_fix = rules_with_fix.clone();
        rules_without_fix.disable(&feature_ids::FIX_CLEANUP3_2_0);

        // 1. Payment with Fee > K_MAX_NATIVE_N returns TemBadFee (not TemBadAmount).
        let mut bad_fee_pmt = STObject::new();
        bad_fee_pmt
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        bad_fee_pmt.set_account(sf::ACCOUNT, acct).unwrap();
        bad_fee_pmt.set_account(sf::DESTINATION, dst).unwrap();
        bad_fee_pmt.set_u32(sf::SEQUENCE, 1).unwrap();
        bad_fee_pmt
            .set_amount(sf::AMOUNT, STAmount::xrp(100).unwrap())
            .unwrap();
        bad_fee_pmt.set_amount(sf::FEE, oversized).unwrap();
        bad_fee_pmt.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
        assert_eq!(
            crate::preflight_tx(
                &rules_with_fix,
                &bad_fee_pmt,
                ApplyFlags::PREVERIFIED_SIG,
                None,
                None
            ),
            TER::TemBadFee
        );

        // 2. Batch with inner Payment having Amount > K_MAX_NATIVE_N returns TemInvalidInnerBatch.
        let make_inner_pmt = |seq: u32, amt: STAmount, fee: STAmount| {
            let mut inner = STObject::new();
            inner
                .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
                .unwrap();
            inner.set_account(sf::ACCOUNT, acct).unwrap();
            inner.set_account(sf::DESTINATION, dst).unwrap();
            inner.set_u32(sf::SEQUENCE, seq).unwrap();
            inner.set_u32(sf::FLAGS, TF_INNER_BATCH_TXN).unwrap();
            inner.set_amount(sf::AMOUNT, amt).unwrap();
            inner.set_amount(sf::FEE, fee).unwrap();
            inner.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
            inner
        };

        let mut batch_tx = STObject::new();
        batch_tx
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::Batch.as_u16())
            .unwrap();
        batch_tx.set_account(sf::ACCOUNT, acct).unwrap();
        batch_tx.set_u32(sf::SEQUENCE, 1).unwrap();
        batch_tx.set_u32(sf::FLAGS, TF_ALL_OR_NOTHING).unwrap();
        batch_tx
            .set_amount(sf::FEE, STAmount::xrp(50).unwrap())
            .unwrap();
        batch_tx.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
        batch_tx
            .set_array(
                sf::RAW_TRANSACTIONS,
                xrpl_codec::STArray(vec![
                    (
                        sf::RAW_TRANSACTION,
                        make_inner_pmt(2, oversized, STAmount::xrp(0).unwrap()),
                    ),
                    (
                        sf::RAW_TRANSACTION,
                        make_inner_pmt(3, STAmount::xrp(100).unwrap(), STAmount::xrp(0).unwrap()),
                    ),
                ]),
            )
            .unwrap();
        assert_eq!(
            crate::preflight_tx(
                &rules_with_fix,
                &batch_tx,
                ApplyFlags::PREVERIFIED_SIG,
                None,
                None
            ),
            TER::TemInvalidInnerBatch
        );

        // 2b. Batch with inner Payment having Fee > K_MAX_NATIVE_N returns TemBadFee.
        let mut batch_bad_fee = batch_tx.clone();
        batch_bad_fee
            .set_array(
                sf::RAW_TRANSACTIONS,
                xrpl_codec::STArray(vec![
                    (
                        sf::RAW_TRANSACTION,
                        make_inner_pmt(2, STAmount::xrp(100).unwrap(), oversized),
                    ),
                    (
                        sf::RAW_TRANSACTION,
                        make_inner_pmt(3, STAmount::xrp(100).unwrap(), STAmount::xrp(0).unwrap()),
                    ),
                ]),
            )
            .unwrap();
        assert_eq!(
            crate::preflight_tx(
                &rules_with_fix,
                &batch_bad_fee,
                ApplyFlags::PREVERIFIED_SIG,
                None,
                None
            ),
            TER::TemBadFee
        );

        // 3. VaultDeposit and SponsorshipSet with valid Fee and oversized Amount still return
        // TemBadAmount when FIX_CLEANUP3_2_0 is enabled, and TesSuccess when disabled.
        let mut vault_dep = STObject::new();
        vault_dep
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::VaultDeposit.as_u16())
            .unwrap();
        vault_dep.set_account(sf::ACCOUNT, acct).unwrap();
        vault_dep.set_u32(sf::SEQUENCE, 1).unwrap();
        vault_dep
            .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
            .unwrap();
        vault_dep.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
        vault_dep
            .set_h256(sf::VAULT_ID, Hash256([0x11; 32]))
            .unwrap();
        vault_dep.set_amount(sf::AMOUNT, oversized).unwrap();
        assert_eq!(
            crate::preflight_tx(
                &rules_with_fix,
                &vault_dep,
                ApplyFlags::PREVERIFIED_SIG,
                None,
                None
            ),
            TER::TemBadAmount
        );
        assert_eq!(
            crate::preflight_tx(
                &rules_without_fix,
                &vault_dep,
                ApplyFlags::PREVERIFIED_SIG,
                None,
                None
            ),
            TER::TesSuccess
        );

        let mut sponsor_set = STObject::new();
        sponsor_set
            .set_u16(
                sf::TRANSACTION_TYPE,
                TransactionType::SponsorshipSet.as_u16(),
            )
            .unwrap();
        sponsor_set.set_account(sf::ACCOUNT, acct).unwrap();
        sponsor_set.set_account(sf::SPONSEE, dst).unwrap();
        sponsor_set.set_u32(sf::SEQUENCE, 1).unwrap();
        sponsor_set
            .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
            .unwrap();
        sponsor_set.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
        sponsor_set.set_amount(sf::MAX_FEE, oversized).unwrap();
        assert_eq!(
            crate::preflight_tx(
                &rules_with_fix,
                &sponsor_set,
                ApplyFlags::PREVERIFIED_SIG,
                None,
                None
            ),
            TER::TemBadAmount
        );
        assert_eq!(
            crate::preflight_tx(
                &rules_without_fix,
                &sponsor_set,
                ApplyFlags::PREVERIFIED_SIG,
                None,
                None
            ),
            TER::TesSuccess
        );
    }

    #[test]
    fn fix_cleanup3_2_0_skips_proposed_transaction_preserving_ter_precedence() {
        let oversized = STAmount::Xrp {
            drops: K_MAX_NATIVE_N + 1,
            negative: false,
        };
        let acct = AccountId([0x61; 20]);
        let dst = AccountId([0x62; 20]);

        let mut rules = Rules::mainnet_defaults();
        rules.enable(feature_ids::COSIGN);
        rules.enable(feature_ids::FIX_CLEANUP3_2_0);

        let make_proposed_pmt = |amount: STAmount, fee: STAmount| {
            let mut inner = STObject::new();
            inner
                .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
                .unwrap();
            inner.set_account(sf::ACCOUNT, acct).unwrap();
            inner.set_account(sf::DESTINATION, dst).unwrap();
            inner.set_u32(sf::SEQUENCE, 1).unwrap();
            inner.set_amount(sf::AMOUNT, amount).unwrap();
            inner.set_amount(sf::FEE, fee).unwrap();
            inner.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
            inner
        };

        let make_proposal_create = |expiration: u32, proposed: STObject| {
            let mut tx = STObject::new();
            tx.set_u16(
                sf::TRANSACTION_TYPE,
                TransactionType::TransactionProposalCreate.as_u16(),
            )
            .unwrap();
            tx.set_account(sf::ACCOUNT, acct).unwrap();
            tx.set_u32(sf::SEQUENCE, 1).unwrap();
            tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
            tx.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
            tx.set_u32(sf::EXPIRATION, expiration).unwrap();
            tx.set_object(sf::PROPOSED_TRANSACTION, proposed).unwrap();
            tx
        };

        // 1. Proposed Payment with Fee > K_MAX_NATIVE_N returns TemBadFee (not TemBadAmount).
        let bad_inner_fee = make_proposal_create(
            1_000,
            make_proposed_pmt(STAmount::xrp(100).unwrap(), oversized),
        );
        assert_eq!(
            crate::preflight_tx(
                &rules,
                &bad_inner_fee,
                ApplyFlags::PREVERIFIED_SIG,
                None,
                None
            ),
            TER::TemBadFee
        );

        // 2. Valid inner Fee with oversized inner Amount returns TemBadAmount.
        let bad_inner_amt = make_proposal_create(
            1_000,
            make_proposed_pmt(oversized, STAmount::xrp(10).unwrap()),
        );
        assert_eq!(
            crate::preflight_tx(
                &rules,
                &bad_inner_amt,
                ApplyFlags::PREVERIFIED_SIG,
                None,
                None
            ),
            TER::TemBadAmount
        );

        // 3. Outer Expiration == 0 takes precedence over oversized inner Amount (TemBadExpiration).
        let bad_outer_exp =
            make_proposal_create(0, make_proposed_pmt(oversized, STAmount::xrp(10).unwrap()));
        assert_eq!(
            crate::preflight_tx(
                &rules,
                &bad_outer_exp,
                ApplyFlags::PREVERIFIED_SIG,
                None,
                None
            ),
            TER::TemBadExpiration
        );
    }
}
