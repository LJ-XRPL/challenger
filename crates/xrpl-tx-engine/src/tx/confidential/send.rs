use super::*;
use crate::flags::{LSF_MPT_CAN_TRANSFER, LSF_REQUIRE_DEST_TAG};
use crate::helpers::{
    check_deposit_preauth, cleanup_expired_credentials, credentials_check_fields, credentials_valid,
};
use xrpl_crypto::elgamal::{
    homomorphic_subtract, rerandomize_ciphertext, send_context_hash, verify_send_proof,
    EC_POINT_LEN, SEND_PROOF_LEN,
};

const REQUIRED_CIPHERTEXTS: [SField; 3] = [
    sf::SENDER_ENCRYPTED_AMOUNT,
    sf::DESTINATION_ENCRYPTED_AMOUNT,
    sf::ISSUER_ENCRYPTED_AMOUNT,
];

/// Transfer confidential MPTs from a holder's spending balance to another holder's inbox.
pub struct ConfidentialMPTSend;

impl Transactor for ConfidentialMPTSend {
    fn check_extra_features(&self, ctx: &PreflightContext<'_>) -> TER {
        if ctx.tx.contains(&sf::CREDENTIAL_IDS) && !ctx.rules.enabled(&feature_ids::CREDENTIALS) {
            return TER::TemDisabled;
        }
        confidential_transfer_enabled(ctx)
    }

    fn calculate_base_fee(&self, ctx: &PreclaimContext<'_>) -> u64 {
        confidential_base_fee(ctx)
    }

    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let tx = ctx.tx;
        let (Some(src), Some(dst), Some(id)) = (
            tx.get_account(&sf::ACCOUNT),
            tx.get_account(&sf::DESTINATION),
            tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID),
        ) else {
            return TER::TemMalformed;
        };
        let issuer = mpt_id_issuer(&id.0);
        if src == dst || issuer == Some(src) || issuer == Some(dst) {
            return TER::TemMalformed;
        }
        let [Some(sender), Some(dest), Some(issuer)] =
            REQUIRED_CIPHERTEXTS.map(|field| tx.get_vl(&field))
        else {
            return TER::TemMalformed;
        };
        let auditor = tx.get_vl(&sf::AUDITOR_ENCRYPTED_AMOUNT);
        let mut ciphertexts = [sender, dest, issuer].into_iter().chain(auditor);
        if ciphertexts.clone().any(|ct| ct.len() != CIPHERTEXT_LEN) {
            return TER::TemBadCiphertext;
        }
        if tx.get_vl(&sf::ZK_PROOF).map(<[u8]>::len) != Some(SEND_PROOF_LEN)
            || ![sf::BALANCE_COMMITMENT, sf::AMOUNT_COMMITMENT]
                .iter()
                .all(|field| tx.get_vl(field).is_some_and(is_valid_compressed_point))
        {
            return TER::TemMalformed;
        }
        if !ciphertexts.all(is_valid_ciphertext) {
            return TER::TemBadCiphertext;
        }
        credentials_check_fields(tx, ctx.rules)
    }

    fn preclaim(&self, ctx: &PreclaimContext<'_>) -> TER {
        check_send(ctx).unwrap_or(TER::TefInternal)
    }

    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        let tx = ctx.tx;
        let (Some(src), Some(dst), Some(id), Some(challenge)) = (
            tx.get_account(&sf::ACCOUNT),
            tx.get_account(&sf::DESTINATION),
            tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID),
            tx.get_vl(&sf::ZK_PROOF).and_then(|proof| proof.get(..32)),
        ) else {
            return Ok(TER::TecInternal);
        };
        let iss_k = Keylet::mptoken_issuance(&id.0);
        let src_k = Keylet::mptoken(&iss_k.key, &src);
        let dst_k = Keylet::mptoken(&iss_k.key, &dst);
        let (Some(mut sender), Some(mut dest), Some(iss), true) = (
            ctx.view.peek(&src_k)?,
            ctx.view.peek(&dst_k)?,
            ctx.view.read(&iss_k)?,
            ctx.view.exists(&Keylet::account(&dst))?,
        ) else {
            return Ok(TER::TecInternal);
        };
        let cleanup = cleanup_expired_credentials(tx, ctx.view)?;
        if !cleanup.is_tes_success() {
            return Ok(cleanup);
        }

        for (balance, delta) in [
            (
                sf::CONFIDENTIAL_BALANCE_SPENDING,
                sf::SENDER_ENCRYPTED_AMOUNT,
            ),
            (sf::ISSUER_ENCRYPTED_BALANCE, sf::ISSUER_ENCRYPTED_AMOUNT),
            (sf::AUDITOR_ENCRYPTED_BALANCE, sf::AUDITOR_ENCRYPTED_AMOUNT),
        ] {
            let Some(ct) = tx.get_vl(&delta) else {
                if delta == sf::AUDITOR_ENCRYPTED_AMOUNT {
                    continue;
                }
                return Ok(TER::TecInternal);
            };
            let Some(next) = sender
                .get_vl(&balance)
                .and_then(|old| homomorphic_subtract(old, ct))
            else {
                return Ok(TER::TecInternal);
            };
            sender.set_vl(balance, next.to_vec())?;
        }
        for (balance, delta, key_field) in [
            (
                sf::CONFIDENTIAL_BALANCE_INBOX,
                sf::DESTINATION_ENCRYPTED_AMOUNT,
                sf::HOLDER_ENCRYPTION_KEY,
            ),
            (
                sf::ISSUER_ENCRYPTED_BALANCE,
                sf::ISSUER_ENCRYPTED_AMOUNT,
                sf::ISSUER_ENCRYPTION_KEY,
            ),
            (
                sf::AUDITOR_ENCRYPTED_BALANCE,
                sf::AUDITOR_ENCRYPTED_AMOUNT,
                sf::AUDITOR_ENCRYPTION_KEY,
            ),
        ] {
            let Some(ct) = tx.get_vl(&delta) else {
                if delta == sf::AUDITOR_ENCRYPTED_AMOUNT {
                    continue;
                }
                return Ok(TER::TecInternal);
            };
            let key = if key_field == sf::HOLDER_ENCRYPTION_KEY {
                dest.get_vl(&key_field)
            } else {
                iss.get_vl(&key_field)
            };
            let Some(next) = key
                .and_then(|key| rerandomize_ciphertext(ct, key, challenge))
                .and_then(|rerandomized| homomorphic_add(dest.get_vl(&balance)?, &rerandomized))
            else {
                return Ok(TER::TecInternal);
            };
            dest.set_vl(balance, next.to_vec())?;
        }
        increment_confidential_version(&mut sender)?;
        ctx.view.update(src_k.key, sender)?;
        ctx.view.update(dst_k.key, dest)?;
        Ok(TER::TesSuccess)
    }
}

fn check_send(ctx: &PreclaimContext<'_>) -> Result<TER, TxEngineError> {
    let tx = ctx.tx;
    let view = ctx.view;
    let (Some(src), Some(dst), Some(id)) = (
        tx.get_account(&sf::ACCOUNT),
        tx.get_account(&sf::DESTINATION),
        tx.get_h192(&sf::MPTOKEN_ISSUANCE_ID),
    ) else {
        return Ok(TER::TemMalformed);
    };
    if !view.exists(&Keylet::account(&src))? {
        return Ok(TER::TerNoAccount);
    }
    let Some(dst_account) = view.read(&Keylet::account(&dst))? else {
        return Ok(TER::TecNoTarget);
    };
    if dst_account.is_flag(LSF_REQUIRE_DEST_TAG) && !tx.contains(&sf::DESTINATION_TAG) {
        return Ok(TER::TecDstTagNeeded);
    }
    let iss_k = Keylet::mptoken_issuance(&id.0);
    let Some(iss) = view.read(&iss_k)? else {
        return Ok(TER::TecObjectNotFound);
    };
    if !iss.is_flag(LSF_MPT_CAN_TRANSFER) {
        return Ok(TER::TecNoAuth);
    }
    if !iss.is_flag(LSF_MPT_CAN_HOLD_CONFIDENTIAL_BALANCE)
        || iss.get_u16(&sf::TRANSFER_FEE).unwrap_or(0) > 0
    {
        return Ok(TER::TecNoPermission);
    }
    let Some(issuer_key) = iss.get_vl(&sf::ISSUER_ENCRYPTION_KEY) else {
        return Ok(TER::TecNoPermission);
    };
    let auditor_key = iss.get_vl(&sf::AUDITOR_ENCRYPTION_KEY);
    let auditor_ct = tx.get_vl(&sf::AUDITOR_ENCRYPTED_AMOUNT);
    if auditor_key.is_some() != auditor_ct.is_some() {
        return Ok(TER::TecNoPermission);
    }
    if iss.get_account(&sf::ISSUER) == Some(src) {
        return Ok(TER::TefInternal);
    }
    let Some(sender) = view.read(&Keylet::mptoken(&iss_k.key, &src))? else {
        return Ok(TER::TecObjectNotFound);
    };
    let (Some(sender_key), Some(spending), true) = (
        sender.get_vl(&sf::HOLDER_ENCRYPTION_KEY),
        sender.get_vl(&sf::CONFIDENTIAL_BALANCE_SPENDING),
        sender.contains(&sf::ISSUER_ENCRYPTED_BALANCE),
    ) else {
        return Ok(TER::TecNoPermission);
    };
    let Some(dest) = view.read(&Keylet::mptoken(&iss_k.key, &dst))? else {
        return Ok(TER::TecObjectNotFound);
    };
    let (Some(dest_key), true, true) = (
        dest.get_vl(&sf::HOLDER_ENCRYPTION_KEY),
        dest.contains(&sf::CONFIDENTIAL_BALANCE_INBOX),
        dest.contains(&sf::ISSUER_ENCRYPTED_BALANCE),
    ) else {
        return Ok(TER::TecNoPermission);
    };
    if view
        .rules()
        .enabled(&feature_ids::CONFIDENTIAL_MPT_KEY_ROTATION)
        && [&sender, &dest].into_iter().any(|tok| {
            !is_issuer_mirror_current(&iss, tok) || !is_auditor_mirror_current(&iss, tok)
        })
    {
        return Ok(TER::TecNoPermission);
    }
    if auditor_key.is_some()
        && [&sender, &dest]
            .into_iter()
            .any(|tok| !tok.contains(&sf::AUDITOR_ENCRYPTED_BALANCE))
    {
        return Ok(TER::TefInternal);
    }
    for account in [&src, &dst] {
        if is_mpt_frozen(view, account, &id.0)? {
            return Ok(TER::TecLocked);
        }
    }
    for account in [&src, &dst] {
        let auth = require_holder_auth(view, account, &id.0, &iss)?;
        if !auth.is_tes_success() {
            return Ok(auth);
        }
    }
    let creds = credentials_valid(view, tx, &src)?;
    if !creds.is_tes_success() {
        return Ok(creds);
    }
    let auth = check_deposit_preauth(tx, view, &src, &dst, &dst_account)?;
    if !auth.is_tes_success() {
        return Ok(auth);
    }

    let [Some(sender_ct), Some(dest_ct), Some(issuer_ct)] =
        REQUIRED_CIPHERTEXTS.map(|field| tx.get_vl(&field))
    else {
        return Ok(TER::TecInternal);
    };
    let (Some(proof), Some(amount_commitment), Some(balance_commitment)) = (
        tx.get_vl(&sf::ZK_PROOF),
        tx.get_vl(&sf::AMOUNT_COMMITMENT),
        tx.get_vl(&sf::BALANCE_COMMITMENT),
    ) else {
        return Ok(TER::TecInternal);
    };
    let mut participants = vec![
        (sender_key, sender_ct),
        (dest_key, dest_ct),
        (issuer_key, issuer_ct),
    ];
    participants.extend(auditor_key.zip(auditor_ct));
    if spending.len() != CIPHERTEXT_LEN
        || participants
            .iter()
            .any(|(key, ct)| key.len() != EC_POINT_LEN || ct.len() != CIPHERTEXT_LEN)
    {
        return Ok(TER::TecInternal);
    }
    let context = send_context_hash(
        &src.0,
        &id.0,
        sequence_proxy(tx),
        &dst.0,
        sender
            .get_u32(&sf::CONFIDENTIAL_BALANCE_VERSION)
            .unwrap_or(0),
    );
    let valid = verify_send_proof(
        proof,
        &participants,
        spending,
        amount_commitment,
        balance_commitment,
        &context,
    );
    Ok(if valid {
        TER::TesSuccess
    } else {
        TER::TecBadProof
    })
}
