//! XRPL 4-stage `Transactor` execution pipeline (`preflight -> preclaim -> apply -> invariants`).
//!
//! Matches `rippled`'s `Transactor.h/.cpp` and `applySteps.cpp`.

use xrpl_codec::{
    multisign_digest, serialize_for_signing, sf, transaction_id, verify_multisigner,
    verify_transaction_signature, CodecError, LedgerEntryType, STAmount, STObject, K_MAX_NATIVE_N,
};
use xrpl_crypto::{AccountId, Hash256, PublicKey};

use crate::amendments::{feature_ids, Rules};
use crate::error::TxEngineError;
use crate::fees::LoadFeeTrack;
use crate::flags::{ApplyFlags, TF_INNER_BATCH_TXN, TF_UNIVERSAL_MASK};
use crate::helpers::{
    delete_credential_sle, is_master_disabled, is_pseudo_account, offer_delete,
    parse_signer_entries, ticket_delete, K_MAX_MULTI_SIGNERS, K_OVERSIZE_META_DATA_CAP,
    K_UNFUNDED_OFFER_REMOVE_LIMIT,
};
use crate::invariants::{enforce_invariants, InvariantScope, TxInvariantCheck};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::tx::is_pseudo_tx;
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

/// Default base fee calculation: `fees.base_drops * (1 + signer_count)`.
#[must_use]
pub fn default_base_fee(view: &dyn ReadView, tx: &STObject) -> u64 {
    let signer_count = tx
        .get_array(&sf::SIGNERS)
        .map_or(0u64, |arr| arr.len() as u64);
    view.fees()
        .base_drops
        .saturating_mul(1u64.saturating_add(signer_count))
}

/// Returns `true` if `tx` carries a non-empty valid `SigningPubKey` whose derived
/// `AccountId` equals `tx.Account`.
///
/// Returns `false` for multisigned transactions (empty `SigningPubKey`), regular-key
/// signed transactions, or missing/malformed `Account`/`SigningPubKey`.
#[must_use]
pub fn is_master_key_used(tx: &STObject) -> bool {
    let Some(acct) = tx.get_account(&sf::ACCOUNT) else {
        return false;
    };
    let spk = tx.get_vl(&sf::SIGNING_PUB_KEY).unwrap_or(&[]);
    if spk.is_empty() {
        return false;
    }
    PublicKey::from_slice(spk).is_ok_and(|pk| pk.account_id() == acct)
}

fn check_preflight_signatures(tx: &STObject, flags: ApplyFlags, rules: &Rules) -> TER {
    if (tx.flags() & TF_INNER_BATCH_TXN) != 0 {
        if !rules.enabled(&feature_ids::BATCH_V1_1) {
            return TER::TemInvalidFlag;
        }
        if !flags.contains(ApplyFlags::BATCH) {
            return TER::TemInvalidInnerBatch;
        }
        if tx.contains(&sf::TXN_SIGNATURE)
            || !tx.get_vl(&sf::SIGNING_PUB_KEY).unwrap_or(&[]).is_empty()
            || tx.contains(&sf::SIGNERS)
        {
            return TER::TemInvalidFlag;
        }
        return TER::TesSuccess;
    }

    if flags.contains(ApplyFlags::DRY_RUN) {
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
        return TER::TesSuccess;
    }

    let spk = tx.get_vl(&sf::SIGNING_PUB_KEY).unwrap_or(&[]);
    if !spk.is_empty() {
        if tx.contains(&sf::SIGNERS) {
            return TER::TemInvalid;
        }
        match verify_transaction_signature(tx) {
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
        let Some(tx_acct) = tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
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
            if serialize_for_signing(tx).is_err() || multisign_digest(tx, &acct).is_err() {
                return TER::TemInvalid;
            }
            match verify_multisigner(tx, &acct, &pk, sig_bytes) {
                Ok(true) => {}
                _ => return TER::TemInvalid,
            }
        }
        TER::TesSuccess
    }
}

/// Runs stage 1 (`preflight`) for `transactor` over `tx`.
pub fn run_preflight<T: Transactor + ?Sized>(transactor: &T, ctx: &PreflightContext<'_>) -> TER {
    let feat_ter = transactor.check_extra_features(ctx);
    if !feat_ter.is_tes_success() {
        return feat_ter;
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
        if let Some(node_nid) = ctx.network_id {
            let tx_nid = ctx.tx.get_u32(&sf::NETWORK_ID);
            if node_nid <= 1024 {
                if tx_nid.is_some() {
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
    }
    if (ctx.tx.flags() & transactor.flags_mask(ctx)) != 0 {
        return TER::TemInvalidFlag;
    }

    // preflight1
    if !pseudo {
        match ctx.tx.get_account(&sf::ACCOUNT) {
            Some(a) if !a.is_zero() => {}
            _ => return TER::TemBadSrcAccount,
        }
        match ctx.tx.get_amount(&sf::FEE) {
            Some(STAmount::Xrp { drops, negative }) if !negative && drops <= K_MAX_NATIVE_N => {}
            _ => return TER::TemBadFee,
        }
        if let Some(pk) = ctx.tx.get_vl(&sf::SIGNING_PUB_KEY) {
            if !pk.is_empty() && PublicKey::from_slice(pk).is_err() {
                return TER::TemBadSignature;
            }
        }
        let is_ticket = ctx.tx.get_u32(&sf::SEQUENCE).unwrap_or(0) == 0
            && ctx.tx.contains(&sf::TICKET_SEQUENCE);
        if is_ticket && ctx.tx.contains(&sf::ACCOUNT_TXN_ID) {
            return TER::TemInvalid;
        }
    }

    let tx_pf = transactor.preflight(ctx);
    if !tx_pf.is_tes_success() {
        return tx_pf;
    }

    // preflight2
    if !pseudo {
        let sig_ter = check_preflight_signatures(ctx.tx, ctx.flags, ctx.rules);
        if !sig_ter.is_tes_success() {
            return sig_ter;
        }
    }

    transactor.preflight_sig_validated(ctx)
}

/// Verifies `Sequence` or `TicketSequence` against the sender's `AccountRoot` (`checkSeqProxy`).
pub fn check_seq_proxy(view: &dyn ReadView, tx: &STObject) -> Result<TER, TxEngineError> {
    let Some(acct) = tx.get_account(&sf::ACCOUNT) else {
        return Ok(TER::TemBadSrcAccount);
    };
    let Some(sle) = view.read(&Keylet::account(&acct))? else {
        return Ok(TER::TerNoAccount);
    };
    let a_seq = sle.get_u32(&sf::SEQUENCE).unwrap_or(0);
    let t_seq = tx.get_u32(&sf::SEQUENCE).unwrap_or(0);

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
    } else if a_seq < t_seq {
        return Ok(TER::TerPreSeq);
    } else if a_seq > t_seq {
        return Ok(TER::TefPastSeq);
    }

    Ok(TER::TesSuccess)
}

/// Verifies `AccountTxnID`, `LastLedgerSequence`, and duplicate transaction ID (`checkPriorTxAndLastLedger`).
pub fn check_prior_tx_and_last_ledger(
    view: &dyn ReadView,
    tx: &STObject,
    tx_id: &Hash256,
) -> Result<TER, TxEngineError> {
    let Some(acct) = tx.get_account(&sf::ACCOUNT) else {
        return Ok(TER::TemBadSrcAccount);
    };
    let Some(sle) = view.read(&Keylet::account(&acct))? else {
        return Ok(TER::TerNoAccount);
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
    let Some(acct) = tx.get_account(&sf::ACCOUNT) else {
        return Ok(TER::TemBadSrcAccount);
    };
    let Some(sle) = view.read(&Keylet::account(&acct))? else {
        return Ok(TER::TerNoAccount);
    };
    if is_pseudo_account(&sle) {
        return Ok(TER::TefBadAuth);
    }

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

    let Ok(pk) = PublicKey::from_slice(spk) else {
        return Ok(TER::TemBadSignature);
    };
    let signer_id = pk.account_id();
    if sle.get_account(&sf::REGULAR_KEY) == Some(signer_id) {
        return Ok(TER::TesSuccess);
    }
    if signer_id == acct {
        if is_master_disabled(&sle) {
            return Ok(TER::TefMasterDisabled);
        }
        return Ok(TER::TesSuccess);
    }
    Ok(TER::TefBadAuth)
}

fn check_multi_sign(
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

/// Checks fee sufficiency against load scaling and sender balance (`checkFee`).
pub fn check_fee(
    view: &dyn ReadView,
    tx: &STObject,
    base_fee: u64,
    flags: ApplyFlags,
    load_fee_track: Option<&LoadFeeTrack>,
) -> Result<TER, TxEngineError> {
    let fee_paid = match tx.get_amount(&sf::FEE) {
        Some(STAmount::Xrp { drops, negative }) if !negative => drops,
        _ => return Ok(TER::TemBadFee),
    };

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

    let Some(acct) = tx.get_account(&sf::ACCOUNT) else {
        return Ok(TER::TemBadSrcAccount);
    };
    let Some(sle) = view.read(&Keylet::account(&acct))? else {
        return Ok(TER::TerNoAccount);
    };
    let spendable = match sle.get_amount(&sf::BALANCE) {
        Some(STAmount::Xrp { drops, negative }) if !negative => drops,
        _ => 0,
    };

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
        sle.set_u32(sf::SEQUENCE, cur_seq.saturating_add(1))?;
    }

    let pre_fee_balance = match sle.get_amount(&sf::BALANCE) {
        Some(STAmount::Xrp { drops, negative }) if !negative => drops,
        _ => 0,
    };

    let fee_paid = requested_fee.min(pre_fee_balance);
    let post_balance = pre_fee_balance.saturating_sub(fee_paid);
    sle.set_amount(sf::BALANCE, STAmount::xrp(post_balance)?)?;

    if sle.contains(&sf::ACCOUNT_TXN_ID) {
        sle.set_h256(sf::ACCOUNT_TXN_ID, tx_id)?;
    }

    view.update(acct_keylet.key, sle)?;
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
) -> Result<(), TxEngineError> {
    let _ = offer_delete(view, offer_key, offer_sle)?;
    Ok(())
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

/// Runs the complete 4-stage `Transactor` pipeline against `open_view`.
pub fn apply_with_transactor<T: Transactor + ?Sized>(
    transactor: &T,
    open_view: &mut OpenView,
    tx: &STObject,
    flags: ApplyFlags,
    load_fee_track: Option<&LoadFeeTrack>,
    network_id: Option<u32>,
) -> Result<ApplyResult, TxEngineError> {
    let tx_id = transaction_id(tx)?;
    match apply_with_transactor_inner(
        transactor,
        open_view,
        tx,
        tx_id,
        flags,
        load_fee_track,
        network_id,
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

fn apply_with_transactor_inner<T: Transactor + ?Sized>(
    transactor: &T,
    open_view: &mut OpenView,
    tx: &STObject,
    tx_id: Hash256,
    flags: ApplyFlags,
    load_fee_track: Option<&LoadFeeTrack>,
    network_id: Option<u32>,
) -> Result<ApplyResult, TxEngineError> {
    let pseudo = is_pseudo_tx(tx);

    // ---- Stage 1: Preflight ----
    let pf_ctx = PreflightContext {
        tx,
        tx_id,
        rules: open_view.rules(),
        flags,
        network_id,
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
    };

    let mut preclaim_ter = if pseudo {
        if open_view.tx_exists(&tx_id) {
            TER::TefAlready
        } else {
            TER::TesSuccess
        }
    } else {
        let mut ter = check_seq_proxy(open_view, tx)?;
        if ter.is_tes_success() {
            ter = check_prior_tx_and_last_ledger(open_view, tx, &tx_id)?;
        }
        if ter.is_tes_success() {
            ter = check_sign(open_view, tx, flags)?;
        }
        ter
    };

    let base_fee = transactor.calculate_base_fee(&pc_ctx);
    if !pseudo && preclaim_ter.is_tes_success() {
        preclaim_ter = check_fee(open_view, tx, base_fee, flags, load_fee_track)?;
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
    let acct = tx
        .get_account(&sf::ACCOUNT)
        .ok_or(TxEngineError::MissingField("Account"))?;
    let requested_fee = match tx.get_amount(&sf::FEE) {
        Some(STAmount::Xrp { drops, negative }) if !negative => drops,
        _ => return Err(TxEngineError::MissingField("Fee")),
    };

    let mut sandbox = Sandbox::new(open_view, flags);
    let (pre_fee_balance, mut fee_charged) = if pseudo {
        (0, 0)
    } else {
        consume_seq_proxy_and_pay_fee(&mut sandbox, &acct, tx, tx_id, requested_fee)?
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
        transactor.do_apply(&mut apply_ctx)?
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

        // `tec*` rollback: preserve eligible deletions (e.g. unfunded offers, expired credentials)
        // and re-claim fee/seq.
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

        sandbox.discard();
        let (_, reset_fee) =
            consume_seq_proxy_and_pay_fee(&mut sandbox, &acct, tx, tx_id, requested_fee)?;
        fee_charged = reset_fee;

        for (offer_key, offer_sle) in persistent_offers {
            delete_persistent_offer(&mut sandbox, offer_key, offer_sle)?;
        }
        if !persistent_credentials.is_empty() {
            remove_expired_credentials(&mut sandbox, &persistent_credentials)?;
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
        let (_, reset_fee) =
            consume_seq_proxy_and_pay_fee(&mut sandbox, &acct, tx, tx_id, requested_fee)?;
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
    commit.apply_to_open_view(open_view, tx, tx_id, result, None)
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
}
