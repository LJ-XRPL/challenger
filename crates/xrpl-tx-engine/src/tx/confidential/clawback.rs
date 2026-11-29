use super::*;
use crate::flags::LSF_MPT_CAN_CLAWBACK;
use xrpl_crypto::elgamal::{
    clawback_context_hash, verify_clawback_proof, CLAWBACK_PROOF_LEN, EC_POINT_LEN,
};

/// Burn the holder's entire confidential balance with an issuer decryption proof.
pub struct ConfidentialMPTClawback;

impl Transactor for ConfidentialMPTClawback {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        confidential_transfer_enabled(ctx)
    }

    fn calculate_base_fee(&self, ctx: &PreclaimContext<'_>) -> u64 {
        confidential_base_fee(ctx)
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let tx = ctx.tx;
        let (Some(account), Some(holder), Some(id), Some(amount), Some(proof)) = (
            tx.get_account(&sf::ACCOUNT),
            tx.get_account(&sf::HOLDER),
            tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID),
            tx.get_u64(&sf::MPT_AMOUNT),
            tx.get_vl(&sf::ZK_PROOF),
        ) else {
            return TER::TemMalformed;
        };
        if mpt_id_issuer(&id.0) != Some(account) || holder == account {
            return TER::TemMalformed;
        }
        if amount == 0 || amount > K_MAX_MP_TOKEN_AMOUNT {
            return TER::TemBadAmount;
        }
        if proof.len() != CLAWBACK_PROOF_LEN {
            return TER::TemMalformed;
        }
        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let tx = ctx.tx;
        let (Some(account), Some(holder), Some(id), Some(amount), Some(proof)) = (
            tx.get_account(&sf::ACCOUNT),
            tx.get_account(&sf::HOLDER),
            tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID),
            tx.get_u64(&sf::MPT_AMOUNT),
            tx.get_vl(&sf::ZK_PROOF),
        ) else {
            return TER::TemMalformed;
        };
        for (acct, no_account) in [(account, TER::TerNoAccount), (holder, TER::TecNoTarget)] {
            match ctx.view.exists(&Keylet::account(&acct)) {
                Ok(true) => {}
                Ok(false) => return no_account,
                Err(_) => return TER::TefInternal,
            }
        }
        let iss_k = Keylet::mptoken_issuance(&id.0);
        let iss = match ctx.view.read(&iss_k) {
            Ok(Some(iss)) => iss,
            Ok(None) => return TER::TecObjectNotFound,
            Err(_) => return TER::TefInternal,
        };
        if iss.get_account(&sf::ISSUER) != Some(account) {
            return TER::TefInternal;
        }
        let Some(issuer_key) = iss.get_vl(&sf::ISSUER_ENCRYPTION_KEY) else {
            return TER::TecNoPermission;
        };
        if !iss.is_flag(LSF_MPT_CAN_CLAWBACK) || !iss.is_flag(LSF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE)
        {
            return TER::TecNoPermission;
        }
        let tok = match ctx.view.read(&Keylet::mptoken(&iss_k.key, &holder)) {
            Ok(Some(tok)) => tok,
            Ok(None) => return TER::TecObjectNotFound,
            Err(_) => return TER::TefInternal,
        };
        let (Some(issuer_balance), true) = (
            tok.get_vl(&sf::ISSUER_ENCRYPTED_BALANCE),
            tok.contains(&sf::HOLDER_ENCRYPTION_KEY),
        ) else {
            return TER::TecNoPermission;
        };
        if amount
            > iss
                .get_u64(&sf::CONFIDENTIAL_OUTSTANDING_AMOUNT)
                .unwrap_or(0)
            || amount > iss.get_u64(&sf::OUTSTANDING_AMOUNT).unwrap_or(0)
        {
            return TER::TecInsufficientFunds;
        }
        if issuer_key.len() != EC_POINT_LEN || issuer_balance.len() != CIPHERTEXT_LEN {
            return TER::TecInternal;
        }
        // The C++ call uses the current issuance key, even for a stale mirror.
        let context = clawback_context_hash(&account.0, &id.0, sequence_proxy(tx), &holder.0);
        if !verify_clawback_proof(amount, proof, issuer_key, issuer_balance, &context) {
            return TER::TecBadProof;
        }
        TER::TesSuccess
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let (Some(holder), Some(id), Some(amount)) = (
            ctx.tx.get_account(&sf::HOLDER),
            ctx.tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID),
            ctx.tx.get_u64(&sf::MPT_AMOUNT),
        ) else {
            return Ok(TER::TecInternal);
        };
        let iss_k = Keylet::mptoken_issuance(&id.0);
        let tok_k = Keylet::mptoken(&iss_k.key, &holder);
        let (Some(mut iss), Some(mut tok)) = (ctx.view.peek(&iss_k)?, ctx.view.peek(&tok_k)?)
        else {
            return Ok(TER::TecInternal);
        };
        let zero = |sle: &STObject, field: &SField| {
            sle.get_vl(field)
                .and_then(|key| encrypt_canonical_zero(key, &holder.0, &id.0))
        };
        let (Some(holder_zero), Some(issuer_zero)) = (
            zero(&tok, &sf::HOLDER_ENCRYPTION_KEY),
            zero(&iss, &sf::ISSUER_ENCRYPTION_KEY),
        ) else {
            return Ok(TER::TecInternal);
        };
        tok.set_vl(sf::CONFIDENTIAL_BALANCE_INBOX, holder_zero.to_vec())?;
        tok.set_vl(sf::CONFIDENTIAL_BALANCE_SPENDING, holder_zero.to_vec())?;
        tok.set_vl(sf::ISSUER_ENCRYPTED_BALANCE, issuer_zero.to_vec())?;
        increment_confidential_version(&mut tok)?;
        if tok.contains(&sf::AUDITOR_ENCRYPTED_BALANCE) {
            let Some(auditor_zero) = zero(&iss, &sf::AUDITOR_ENCRYPTION_KEY) else {
                return Ok(TER::TecInternal);
            };
            tok.set_vl(sf::AUDITOR_ENCRYPTED_BALANCE, auditor_zero.to_vec())?;
        }
        if ctx
            .view
            .rules()
            .enabled(&feature_ids::CONFIDENTIAL_MPT_KEY_ROTATION)
        {
            set_issuer_mirror_current(&iss, &mut tok)?;
            set_auditor_mirror_epoch(&iss, &mut tok)?;
        }
        let (Some(confidential), Some(total)) = (
            iss.get_u64(&sf::CONFIDENTIAL_OUTSTANDING_AMOUNT)
                .unwrap_or(0)
                .checked_sub(amount),
            iss.get_u64(&sf::OUTSTANDING_AMOUNT)
                .unwrap_or(0)
                .checked_sub(amount),
        ) else {
            return Ok(TER::TecInternal);
        };
        set_default_u64(&mut iss, sf::CONFIDENTIAL_OUTSTANDING_AMOUNT, confidential)?;
        iss.set_u64(sf::OUTSTANDING_AMOUNT, total)?;
        ctx.view.update(tok_k.key, tok)?;
        ctx.view.update(iss_k.key, iss)?;
        Ok(TER::TesSuccess)
    }
}
