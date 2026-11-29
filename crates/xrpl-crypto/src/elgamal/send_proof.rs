//! `mpt_verify_send_proof` and `proof_compact_standard.c` from mpt-crypto 1.0.2.

use super::{
    context_hash, nonzero_scalar, parse_pair, parse_point, range_proof, reduce_challenge,
    ConfidentialRecipient, G,
};
use k256::ProjectivePoint as Point;
use sha2::{Digest, Sha256};

const SIGMA_LEN: usize = 192;
/// Wire length of the Send sigma proof and two-value range proof.
pub const SEND_PROOF_LEN: usize = SIGMA_LEN + 754;

/// Bind a Send proof to the sender, recipient, transaction sequence proxy and balance version.
#[must_use]
pub fn send_context_hash(
    account: &[u8; 20],
    issuance: &[u8; 24],
    sequence: u32,
    destination: &[u8; 20],
    version: u32,
) -> [u8; 32] {
    context_hash(88, account, issuance, sequence, destination, version)
}

/// Verify the shared amount statement and two ranges (amount and post-send balance).
/// Participants must be in ledger order: sender, destination, issuer, optional auditor.
#[must_use]
pub fn verify_send_proof(
    proof: &[u8],
    participants: &[ConfidentialRecipient<'_>],
    spending: &[u8],
    amount_commitment: &[u8],
    balance_commitment: &[u8],
    context: &[u8; 32],
) -> bool {
    verify_inner(
        proof,
        participants,
        spending,
        amount_commitment,
        balance_commitment,
        context,
    )
    .unwrap_or(false)
}

fn verify_inner(
    proof: &[u8],
    participants: &[ConfidentialRecipient<'_>],
    spending: &[u8],
    amount_commitment: &[u8],
    balance_commitment: &[u8],
    context: &[u8; 32],
) -> Option<bool> {
    if proof.len() != SEND_PROOF_LEN || !matches!(participants.len(), 3 | 4) {
        return None;
    }
    let (c1, _) = parse_pair(participants[0].1)?;
    let recipients = participants
        .iter()
        .map(|&(key, ct)| {
            let (first, c2) = parse_pair(ct)?;
            (first == c1).then_some((parse_point(key)?, c2))
        })
        .collect::<Option<Vec<_>>>()?;
    let statement = SendStatement {
        recipients: &recipients,
        c1,
        amount: parse_point(amount_commitment)?,
        balance: parse_point(balance_commitment)?,
        spending: parse_pair(spending)?,
    };
    let (sigma, range) = proof.split_at(SIGMA_LEN);
    let valid_sigma = statement.verify_sigma(sigma, context).unwrap_or(false);
    let valid_range = range_proof::verify(
        range,
        &[statement.amount, statement.balance - statement.amount],
        context,
    );
    Some(valid_sigma & valid_range)
}

struct SendStatement<'a> {
    recipients: &'a [(Point, Point)], // public key, C2
    c1: Point,
    amount: Point,
    balance: Point,
    spending: (Point, Point),
}

impl SendStatement<'_> {
    fn verify_sigma(&self, proof: &[u8], context: &[u8; 32]) -> Option<bool> {
        let mut scalars = proof.as_chunks::<32>().0.iter().map(|s| nonzero_scalar(s));
        let e = scalars.next()??;
        let z_m = scalars.next()??;
        let z_r = scalars.next()??;
        let z_b = scalars.next()??;
        let z_rb = scalars.next()??;
        let z_sk = scalars.next()??;
        let h = range_proof::pedersen_h()?;
        let sender = self.recipients[0].0;
        let (b1, b2) = self.spending;
        let mut hash = Sha256::new().chain_update(b"CMPT_SEND_SIGMA");
        for &(key, _) in self.recipients {
            range_proof::hash_point(&mut hash, key)?;
        }
        for point in [sender, self.c1] {
            range_proof::hash_point(&mut hash, point)?;
        }
        for &(_, c2) in self.recipients {
            range_proof::hash_point(&mut hash, c2)?;
        }
        for point in [self.amount, self.balance, b1, b2] {
            range_proof::hash_point(&mut hash, point)?;
        }
        range_proof::hash_point(&mut hash, G * z_r - self.c1 * e)?;
        let zm_g = G * z_m;
        let zb_g = G * z_b;
        for &(key, c2) in self.recipients {
            range_proof::hash_point(&mut hash, key * z_r + zm_g - c2 * e)?;
        }
        for point in [
            zm_g + h * z_r - self.amount * e,
            zb_g + h * z_rb - self.balance * e,
            G * z_sk - sender * e,
            b1 * z_sk + zb_g - b2 * e,
        ] {
            range_proof::hash_point(&mut hash, point)?;
        }
        Some(reduce_challenge(hash.chain_update(context)) == e)
    }
}
