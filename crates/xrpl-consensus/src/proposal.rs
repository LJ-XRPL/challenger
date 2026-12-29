//! Canonical XRPL consensus proposals (`PRP\0`) and peer position tracking.

use serde::{Deserialize, Serialize};
use xrpl_codec::{proposal_signing_bytes, proposal_signing_digest, write_vl};
use xrpl_crypto::{sha512_half, Hash256, HashPrefix, NodePrivateKey, NodePublicKey};

use crate::error::ConsensusError;

/// Initial proposal sequence number for a round (`kSeqJoin = 0`).
pub const SEQ_JOIN: u32 = 0;

/// Proposal sequence sentinel indicating a validator is bowing out of the round (`kSeqLeave`).
pub const SEQ_LEAVE: u32 = u32::MAX;

/// Alias for [`SEQ_LEAVE`] (`u32::MAX`).
pub const SEQ_FINAL: u32 = u32::MAX;

/// Canonical 76-byte `PRP\0` consensus proposal state (`rippled::ConsensusProposal`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    /// 20-byte node identifier (`RIPEMD160(SHA256(node_pub_key))`).
    pub node_id: [u8; 20],
    /// Hash of the prior ledger this proposal builds upon.
    pub prev_ledger: Hash256,
    /// Root hash of the proposed transaction set (`SHAMap(TransactionNoMeta)`).
    pub position: Hash256,
    /// Proposal sequence (`0` initially, incremented on updates, `u32::MAX` to bow out).
    pub propose_seq: u32,
    /// Proposed close time (Ripple epoch seconds, `0` if close-time consensus failed).
    pub close_time: u32,
    /// Network time (Ripple seconds) when this proposal was created or last seen.
    pub time_seen: u32,
}

impl Proposal {
    /// Creates a new initial proposal (`propose_seq = SEQ_JOIN = 0`).
    #[must_use]
    pub const fn new_initial(
        node_id: [u8; 20],
        prev_ledger: Hash256,
        position: Hash256,
        close_time: u32,
        now_s: u32,
    ) -> Self {
        Self {
            node_id,
            prev_ledger,
            position,
            propose_seq: SEQ_JOIN,
            close_time,
            time_seen: now_s,
        }
    }

    /// Returns `true` if this is the validator's initial proposal (`propose_seq == SEQ_JOIN`).
    #[must_use]
    pub const fn is_initial(&self) -> bool {
        self.propose_seq == SEQ_JOIN
    }

    /// Returns `true` if this proposal signals bowing out (`propose_seq == SEQ_LEAVE`).
    #[must_use]
    pub const fn is_bow_out(&self) -> bool {
        self.propose_seq == SEQ_LEAVE
    }

    /// Returns `true` if `time_seen <= cutoff_s` (`rippled::ConsensusProposal::isStale`).
    #[must_use]
    pub const fn is_stale(&self, cutoff_s: u32) -> bool {
        self.time_seen <= cutoff_s
    }

    /// Updates our position, close time, and `time_seen`, incrementing `propose_seq`
    /// unless already bowed out (`SEQ_LEAVE`).
    pub fn change_position(&mut self, new_position: Hash256, new_close_time: u32, now_s: u32) {
        self.position = new_position;
        self.close_time = new_close_time;
        self.time_seen = now_s;
        if self.propose_seq != SEQ_LEAVE {
            self.propose_seq = self.propose_seq.saturating_add(1);
        }
    }

    /// Marks this proposal as bowed out (`propose_seq = SEQ_LEAVE`) at `now_s`.
    pub fn bow_out(&mut self, now_s: u32) {
        self.time_seen = now_s;
        self.propose_seq = SEQ_LEAVE;
    }

    /// Returns the 76-byte canonical `PRP\0` signing preimage:
    /// `PRP\0 || propose_seq_be || close_time_be || prev_ledger || position`.
    #[must_use]
    pub fn signing_bytes(&self) -> [u8; 76] {
        proposal_signing_bytes(
            self.propose_seq,
            self.close_time,
            &self.prev_ledger,
            &self.position,
        )
    }

    /// Computes `sha512_half(signing_bytes())`.
    #[must_use]
    pub fn signing_digest(&self) -> Hash256 {
        proposal_signing_digest(
            self.propose_seq,
            self.close_time,
            &self.prev_ledger,
            &self.position,
        )
    }
}

/// Signed consensus proposal received from or broadcast to peers (`rippled::RCLCxPeerPos`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerProposal {
    /// Core proposal fields.
    pub proposal: Proposal,
    /// 33-byte node public key of the proposing validator.
    pub public_key: NodePublicKey,
    /// Canonical signature over the 76-byte `PRP\0` preimage.
    pub signature: Vec<u8>,
}

impl PeerProposal {
    /// Signs `proposal` with `(public_key, private_key)` using `HashPrefix::Proposal` (`PRP\0`).
    ///
    /// Supports both `Secp256k1` (SHA-512Half + low-S DER) and `Ed25519` (raw 76B preimage).
    pub fn sign_new(
        mut proposal: Proposal,
        public_key: &NodePublicKey,
        private_key: &NodePrivateKey,
    ) -> Result<Self, ConsensusError> {
        let derived = private_key.derive_public_key(public_key.key_type())?;
        if derived != *public_key {
            return Err(ConsensusError::InvalidProposal(
                "private key does not match public key".to_owned(),
            ));
        }
        proposal.node_id = public_key.node_id();
        let full = proposal.signing_bytes();
        let sig = private_key.sign_prefixed(
            public_key.key_type(),
            HashPrefix::Proposal,
            &[&full[4..]],
        )?;
        Ok(Self {
            proposal,
            public_key: *public_key,
            signature: sig.into_bytes(),
        })
    }

    /// Verifies that `public_key.node_id() == proposal.node_id` and that `signature`
    /// is valid over the `PRP\0` signing preimage.
    ///
    /// For `Secp256k1`, verifies `sha512_half(PRP\0 || ...)` (accepting valid DER signatures,
    /// matching `rippled::RCLCxPeerPos::checkSign` which checks `mustBeFullyCanonical = false`
    /// unless strict canonicality is requested). For `Ed25519`, verifies strict Ed25519 over
    /// the raw 76-byte `PRP\0` preimage.
    pub fn verify(&self) -> Result<(), ConsensusError> {
        if self.public_key.node_id() != self.proposal.node_id {
            return Err(ConsensusError::InvalidProposal(
                "proposal node_id does not match signing public key".to_owned(),
            ));
        }
        let ok = match self.public_key.key_type() {
            xrpl_crypto::KeyType::Secp256k1 => {
                let digest = self.proposal.signing_digest();
                self.public_key
                    .verify_digest(&digest.0, &self.signature, false)
            }
            xrpl_crypto::KeyType::Ed25519 => {
                let full = self.proposal.signing_bytes();
                self.public_key.verify_prefixed(
                    HashPrefix::Proposal,
                    &[&full[4..]],
                    &self.signature,
                )
            }
        };
        if !ok {
            return Err(ConsensusError::InvalidProposal(
                "proposal signature verification failed".to_owned(),
            ));
        }
        Ok(())
    }

    /// Returns `true` if [`Self::verify`] succeeds.
    #[must_use]
    pub fn is_valid_signature(&self) -> bool {
        self.verify().is_ok()
    }

    /// Computes the canonical relay suppression ID (`rippled::RCLCxPeerPos::suppressionID`):
    /// `sha512_half(position || prev_ledger || propose_seq_be || close_time_be || VL(pk) || VL(sig))`,
    /// normalizing Secp256k1 signatures to canonical low-S DER so high-S malleable twins
    /// map to the same suppression ID.
    #[must_use]
    pub fn suppression_id(&self) -> Hash256 {
        let normalized_sig;
        let sig_bytes = if self.public_key.key_type() == xrpl_crypto::KeyType::Secp256k1 {
            if let Some(norm) = xrpl_crypto::keys::normalize_ecdsa_der(&self.signature) {
                normalized_sig = norm;
                normalized_sig.as_slice()
            } else {
                &self.signature
            }
        } else {
            &self.signature
        };
        let mut buf = Vec::with_capacity(32 + 32 + 4 + 4 + 34 + sig_bytes.len() + 2);
        buf.extend_from_slice(self.proposal.position.as_bytes());
        buf.extend_from_slice(self.proposal.prev_ledger.as_bytes());
        buf.extend_from_slice(&self.proposal.propose_seq.to_be_bytes());
        buf.extend_from_slice(&self.proposal.close_time.to_be_bytes());
        let _ = write_vl(self.public_key.as_bytes(), &mut buf);
        let _ = write_vl(sig_bytes, &mut buf);
        Hash256(sha512_half(&buf))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_crypto::{KeyType, Seed};

    #[test]
    fn proposal_signing_bytes_layout_and_roundtrip_both_key_types() {
        for (idx, kt) in [KeyType::Secp256k1, KeyType::Ed25519]
            .into_iter()
            .enumerate()
        {
            let seed = Seed::from_passphrase(&format!("proposal-key-{idx}"));
            let (pk, sk) = seed.derive_node_keypair(kt).expect("derive keypair");

            let prev = Hash256([0x11; 32]);
            let pos = Hash256([0x22; 32]);
            let mut prop = Proposal::new_initial(pk.node_id(), prev, pos, 800_000_010, 800_000_012);
            let raw = prop.signing_bytes();
            assert_eq!(&raw[0..4], b"PRP\0");
            assert_eq!(&raw[4..8], &0u32.to_be_bytes());
            assert_eq!(&raw[8..12], &800_000_010u32.to_be_bytes());
            assert_eq!(&raw[12..44], prev.as_bytes());
            assert_eq!(&raw[44..76], pos.as_bytes());

            let signed = PeerProposal::sign_new(prop.clone(), &pk, &sk).expect("sign proposal");
            assert!(signed.verify().is_ok());

            // Tampering invalidates verification
            let mut tampered = signed.clone();
            tampered.proposal.close_time += 10;
            assert!(tampered.verify().is_err());

            // Node ID mismatch fails verification
            let mut bad_id = signed.clone();
            bad_id.proposal.node_id[0] ^= 0xFF;
            assert!(bad_id.verify().is_err());

            // Bow out sets SEQ_LEAVE
            prop.bow_out(800_000_020);
            assert!(prop.is_bow_out());
            assert_eq!(prop.propose_seq, SEQ_FINAL);
            prop.change_position(Hash256([0x33; 32]), 800_000_020, 800_000_021);
            assert_eq!(prop.propose_seq, SEQ_LEAVE);
        }
    }

    #[test]
    fn suppression_id_differs_when_signature_or_seq_changes() {
        let seed = Seed::from_passphrase("suppress-test");
        let (pk, sk) = seed
            .derive_node_keypair(KeyType::Secp256k1)
            .expect("keypair");
        let mut p = Proposal::new_initial(
            pk.node_id(),
            Hash256([0xAA; 32]),
            Hash256([0xBB; 32]),
            100,
            100,
        );
        let s0 = PeerProposal::sign_new(p.clone(), &pk, &sk).expect("s0");
        p.change_position(Hash256([0xBB; 32]), 100, 112);
        let s1 = PeerProposal::sign_new(p, &pk, &sk).expect("s1");
        assert_ne!(s0.suppression_id(), s1.suppression_id());
    }
}
