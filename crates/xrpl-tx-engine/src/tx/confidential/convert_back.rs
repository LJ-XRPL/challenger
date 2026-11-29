use super::*;
use xrpl_crypto::elgamal::{
    convert_back_context_hash, homomorphic_subtract, verify_convert_back_proof,
    CONVERT_BACK_PROOF_LEN,
};

/// Convert confidential spending balance back into public MPTs.
pub struct ConfidentialMPTConvertBack;

impl Transactor for ConfidentialMPTConvertBack {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        confidential_transfer_enabled(ctx)
    }

    fn calculate_base_fee(&self, ctx: &PreclaimContext<'_>) -> u64 {
        confidential_base_fee(ctx)
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let tx = ctx.tx;
        let (Some(id), Some(amount), Some(commitment), Some(_)) = (
            tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID),
            tx.get_u64(&sf::MPT_AMOUNT),
            tx.get_vl(&sf::BALANCE_COMMITMENT),
            tx.get_h256(&sf::BLINDING_FACTOR),
        ) else {
            return TER::TemMalformed;
        };
        if mpt_id_issuer(&id.0) == tx.get_account(&sf::ACCOUNT) {
            return TER::TemMalformed;
        }
        if amount == 0 || amount > K_MAX_MP_TOKEN_AMOUNT {
            return TER::TemBadAmount;
        }
        if !is_valid_compressed_point(commitment) {
            return TER::TemMalformed;
        }
        let format = check_encrypted_amount_format(tx);
        if !format.is_tes_success() {
            return format;
        }
        if tx.get_vl(&sf::ZK_PROOF).map(<[u8]>::len) != Some(CONVERT_BACK_PROOF_LEN) {
            return TER::TemMalformed;
        }
        TER::TesSuccess
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        let tx = ctx.tx;
        let Some(holder) = tx.get_account(&sf::ACCOUNT) else {
            return TER::TemBadSrcAccount;
        };
        let (Some(id), Some(amount), Some(proof), Some(commitment)) = (
            tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID),
            tx.get_u64(&sf::MPT_AMOUNT),
            tx.get_vl(&sf::ZK_PROOF),
            tx.get_vl(&sf::BALANCE_COMMITMENT),
        ) else {
            return TER::TemMalformed;
        };
        let (iss_k, iss) = match read_confidential_issuance(ctx.view, &id.0, true) {
            Ok(v) => v,
            Err(ter) => return ter,
        };
        let requires_auditor = iss.contains(&sf::AUDITOR_ENCRYPTION_KEY);
        if requires_auditor != tx.contains(&sf::AUDITOR_ENCRYPTED_AMOUNT) {
            return TER::TecNoPermission;
        }
        if iss.get_account(&sf::ISSUER) == Some(holder) {
            return TER::TefInternal;
        }
        let tok = match read_entry_or(
            ctx.view,
            &Keylet::mptoken(&iss_k.key, &holder),
            TER::TecObjectNotFound,
        ) {
            Ok(tok) => tok,
            Err(ter) => return ter,
        };
        let (Some(holder_key), Some(spending), true) = (
            tok.get_vl(&sf::HOLDER_ENCRYPTION_KEY),
            tok.get_vl(&sf::CONFIDENTIAL_BALANCE_SPENDING),
            tok.contains(&sf::ISSUER_ENCRYPTED_BALANCE),
        ) else {
            return TER::TecNoPermission;
        };
        if !mirrors_current_if_enabled(ctx.view, &iss, &tok) {
            return TER::TecNoPermission;
        }
        if requires_auditor && !tok.contains(&sf::AUDITOR_ENCRYPTED_BALANCE) {
            return TER::TefInternal;
        }
        if iss
            .get_u64(&sf::CONFIDENTIAL_OUTSTANDING_AMOUNT)
            .unwrap_or(0)
            < amount
        {
            return TER::TecInsufficientFunds;
        }
        let access = check_holder_access(ctx.view, &holder, &id.0, &iss);
        if !access.is_tes_success() {
            return access;
        }
        let context = convert_back_context_hash(
            &holder.0,
            &id.0,
            sequence_proxy(tx),
            tok.get_u32(&sf::CONFIDENTIAL_BALANCE_VERSION).unwrap_or(0),
        );
        if check_revealed_amount(tx, amount, holder_key, &iss)
            && verify_convert_back_proof(proof, holder_key, spending, commitment, amount, &context)
        {
            TER::TesSuccess
        } else {
            TER::TecBadProof
        }
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let tx = ctx.tx;
        let (Some(holder), Some(id), Some(amount)) = (
            tx.get_account(&sf::ACCOUNT),
            tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID),
            tx.get_u64(&sf::MPT_AMOUNT),
        ) else {
            return Ok(TER::TecInternal);
        };
        let iss_k = Keylet::mptoken_issuance(&id.0);
        let tok_k = Keylet::mptoken(&iss_k.key, &holder);
        let (Some(mut iss), Some(mut tok)) = (ctx.view.peek(&iss_k)?, ctx.view.peek(&tok_k)?)
        else {
            return Ok(TER::TecInternal);
        };
        let Some(public) = tok
            .get_u64(&sf::MPT_AMOUNT)
            .unwrap_or(0)
            .checked_add(amount)
            .filter(|&a| a <= K_MAX_MP_TOKEN_AMOUNT)
        else {
            return Ok(TER::TecInternal);
        };
        let Some(confidential) = iss
            .get_u64(&sf::CONFIDENTIAL_OUTSTANDING_AMOUNT)
            .unwrap_or(0)
            .checked_sub(amount)
        else {
            return Ok(TER::TecInternal);
        };
        set_default_u64(&mut tok, sf::MPT_AMOUNT, public)?;
        set_default_u64(&mut iss, sf::CONFIDENTIAL_OUTSTANDING_AMOUNT, confidential)?;
        let ter = homomorphic_update_fields(
            &mut tok,
            tx,
            [
                (
                    sf::CONFIDENTIAL_BALANCE_SPENDING,
                    sf::HOLDER_ENCRYPTED_AMOUNT,
                ),
                (sf::ISSUER_ENCRYPTED_BALANCE, sf::ISSUER_ENCRYPTED_AMOUNT),
                (sf::AUDITOR_ENCRYPTED_BALANCE, sf::AUDITOR_ENCRYPTED_AMOUNT),
            ],
            homomorphic_subtract,
        )?;
        if !ter.is_tes_success() {
            return Ok(ter);
        }
        increment_confidential_version(&mut tok)?;
        ctx.view.update(iss_k.key, iss)?;
        ctx.view.update(tok_k.key, tok)?;
        Ok(TER::TesSuccess)
    }
}
