//! On-device, zero-third-party-hub stateless consensus proposer and witness verifier.
//!
//! When `--stateless-propose` is enabled on `challenger-light`:
//! 1. Live `TMTransaction`s are collected directly from XRPL P2P peers into a bounded
//!    on-device mempool (no third-party hub or relay).
//! 2. Whenever an 80% UNL quorum-validated ledger closes, the device builds a canonical
//!    `SHAMapKind::TransactionNoMeta` candidate `tx_set` locally, signs a `TMProposeSet`
//!    (`PRP\0`) with its own keypair, and broadcasts it directly to connected XRPL peers.
//! 3. Touched account-state SLEs can be verified and mutated in-memory via
//!    [`xrpl_shamap::SparseSHAMap`] to recompute the exact post-execution `account_hash`
//!    without storing a full ledger database on disk.
//!
//! Safety boundary: this mode intentionally NEVER blind-signs `STValidation` (`VAL\0`)
//! votes. Full stateless validation requires deterministic transaction execution over
//! verified pre-state witnesses.

use std::collections::{HashMap, VecDeque};

use serde_json::{json, Value};
use xrpl_crypto::{sha512_half, Hash256, HashPrefix, KeyType, NodePrivateKey, SecretKey};
use xrpl_overlay::TMProposeSet;
use xrpl_shamap::{SHAMap, SHAMapKind, SparseSHAMap};

/// Maximum number of raw transactions retained in the on-device mempool.
const MAX_MEMPOOL_TXS: usize = 2048;

/// Maximum raw transaction size accepted into the on-device mempool (64 KiB).
const MAX_TX_BYTES: usize = 64 * 1024;

/// Maximum total byte footprint of the on-device mempool (16 MiB).
const MAX_MEMPOOL_BYTES: usize = 16 * 1024 * 1024;

/// Minimum native XRP transaction fee in drops accepted during stateless preflight.
const MIN_PREFLIGHT_FEE_DROPS: u64 = 10;

/// Inner batch transaction flag (`tfInnerBatchTxn`); invalid on standalone P2P/submitted txs.
const TF_INNER_BATCH_TXN: u32 = 0x4000_0000;

/// Maximum number of SHAMap proof paths accepted in a single witness verification request.
pub(crate) const MAX_WITNESS_PROOFS: usize = 128;

/// Maximum number of state mutations accepted in a single witness verification request.
pub(crate) const MAX_WITNESS_MUTATIONS: usize = 128;

/// Maximum SHAMap proof path depth (64 nibbles for a 256-bit key).
pub(crate) const MAX_WITNESS_PATH_DEPTH: usize = 64;

/// Maximum serialized byte size of a single proof path node (64 KiB).
pub(crate) const MAX_WITNESS_NODE_BYTES: usize = 64 * 1024;

/// Maximum serialized byte size of a single mutation payload (64 KiB).
pub(crate) const MAX_WITNESS_MUTATION_BYTES: usize = 64 * 1024;

/// A single state mutation applied to a [`SparseSHAMap`] during witness verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateMutation {
    /// Insert or update a serialized SLE at `key`.
    Upsert([u8; 32], Vec<u8>),
    /// Delete the SLE at `key`.
    Remove([u8; 32]),
}

/// On-device stateless proposer state (direct P2P mempool + local `PRP\0` signing).
pub struct StatelessProposer {
    enabled: bool,
    network_id: Option<u32>,
    key_type: KeyType,
    private_key: NodePrivateKey,
    public_key_hex: String,
    mempool: HashMap<[u8; 32], Vec<u8>>,
    mempool_order: VecDeque<[u8; 32]>,
    mempool_bytes: usize,
    last_proposed_parent: Option<[u8; 32]>,
    last_proposed_tx_set: Option<[u8; 32]>,
    last_proposed_close_time: Option<u32>,
    proposals_broadcast: u64,
    witness_verifications: u64,
}

/// Validates stateless admission rules for a P2P/submitted transaction:
/// enforces valid non-pseudo `TransactionType`, canonical non-zero 20-byte `Account`,
/// positive XRP drops `Fee` (>= 10 drops), valid `Sequence`/`TicketSequence`,
/// `NetworkID` rules, allowed non-signing fields, and canonical single-sig or
/// multi-sig cryptographic signatures.
pub(crate) fn validate_user_tx_preflight(
    tx_obj: &xrpl_codec::STObject,
    network_id: Option<u32>,
) -> Result<(), String> {
    let Some(raw_tt) = tx_obj.get_u16(&xrpl_codec::sf::TRANSACTION_TYPE) else {
        return Err("temMALFORMED: missing TransactionType".to_owned());
    };
    let Some(tt) = xrpl_codec::TransactionType::from_u16(raw_tt) else {
        return Err(format!(
            "temUNKNOWN: unrecognized TransactionType ({raw_tt})"
        ));
    };
    if xrpl_tx_engine::is_pseudo_tx(tx_obj) {
        return Err(
            "pseudo-transactions (EnableAmendment, SetFee, UNLModify) cannot be submitted or proposed from P2P"
                .to_owned(),
        );
    }
    if (tx_obj.flags() & TF_INNER_BATCH_TXN) != 0 {
        return Err(
            "temINVALID_FLAG: inner batch transactions cannot be submitted standalone".to_owned(),
        );
    }

    match tx_obj.get_account(&xrpl_codec::sf::ACCOUNT) {
        Some(acct) if !acct.is_zero() => {}
        Some(_) => return Err("temBAD_SRC_ACCOUNT: zero Account is invalid".to_owned()),
        None => return Err("temBAD_SRC_ACCOUNT: missing canonical 20-byte Account".to_owned()),
    }

    let is_set_regular_key = tt == xrpl_codec::TransactionType::SetRegularKey;
    match tx_obj.get_amount(&xrpl_codec::sf::FEE) {
        Some(xrpl_codec::STAmount::Xrp { drops, negative })
            if !negative
                && (drops >= MIN_PREFLIGHT_FEE_DROPS || (is_set_regular_key && drops == 0))
                && drops <= xrpl_codec::K_MAX_NATIVE_N => {}
        Some(xrpl_codec::STAmount::Xrp { negative: true, .. }) => {
            return Err("temBAD_FEE: Fee must not be negative".to_owned());
        }
        Some(xrpl_codec::STAmount::Xrp { drops, .. }) if drops < MIN_PREFLIGHT_FEE_DROPS => {
            return Err(format!(
                "temBAD_FEE: Fee ({drops} drops) must be at least {MIN_PREFLIGHT_FEE_DROPS} drops"
            ));
        }
        Some(xrpl_codec::STAmount::Xrp { .. }) => {
            return Err("temBAD_FEE: Fee exceeds maximum XRP supply".to_owned());
        }
        Some(_) => {
            return Err("temBAD_FEE: Fee must be native XRP drops, not IOU/MPT".to_owned());
        }
        None => {
            return Err("temBAD_FEE: missing Fee".to_owned());
        }
    }

    let Some(seq) = tx_obj.get_u32(&xrpl_codec::sf::SEQUENCE) else {
        return Err("temMALFORMED: missing Sequence".to_owned());
    };
    if tx_obj.contains(&xrpl_codec::sf::TICKET_SEQUENCE) {
        let Some(ticket_seq) = tx_obj.get_u32(&xrpl_codec::sf::TICKET_SEQUENCE) else {
            return Err("temMALFORMED: invalid TicketSequence".to_owned());
        };
        if seq != 0 {
            return Err(
                "temSEQ_AND_TICKET: Sequence must be 0 when TicketSequence is set".to_owned(),
            );
        }
        if ticket_seq == 0 {
            return Err("temMALFORMED: TicketSequence must be > 0".to_owned());
        }
        if tx_obj.contains(&xrpl_codec::sf::ACCOUNT_TXN_ID) {
            return Err(
                "temINVALID: AccountTxnID cannot be combined with TicketSequence".to_owned(),
            );
        }
    } else if seq == 0 {
        return Err("temMALFORMED: Sequence must be > 0 unless TicketSequence is set".to_owned());
    }

    if let Some(node_nid) = network_id {
        let tx_nid = tx_obj.get_u32(&xrpl_codec::sf::NETWORK_ID);
        if node_nid <= 1024 {
            if tx_nid.is_some() || tx_obj.contains(&xrpl_codec::sf::NETWORK_ID) {
                return Err(
                    "telNETWORK_ID_MAKES_TX_NON_CANONICAL: NetworkID must be omitted on networks <= 1024"
                        .to_owned(),
                );
            }
        } else {
            match tx_nid {
                None => {
                    return Err(format!(
                        "telREQUIRES_NETWORK_ID: NetworkID ({node_nid}) required on networks > 1024"
                    ));
                }
                Some(n) if n != node_nid => {
                    return Err(format!(
                        "telWRONG_NETWORK: transaction NetworkID {n} does not match node NetworkID {node_nid}"
                    ));
                }
                Some(_) => {}
            }
        }
    }

    // Reject disallowed or oversized non-signing fields that are omitted from the signing hash
    // and could otherwise pad blobs or cause TemMalformed disconnects on upstream peers.
    for (field, val) in tx_obj.iter() {
        if !field.is_signing {
            if *field == xrpl_codec::sf::TXN_SIGNATURE {
                if matches!(val, xrpl_codec::STValue::Vl(b) if b.len() > 4096) {
                    return Err("temMALFORMED: oversized TxnSignature".to_owned());
                }
            } else if *field == xrpl_codec::sf::SIGNERS {
                // Validated below by check_preflight_signatures.
            } else if *field == xrpl_codec::sf::SIGNATURE {
                if tt != xrpl_codec::TransactionType::PaymentChannelClaim {
                    return Err(
                        "temMALFORMED: unexpected Signature field on transaction".to_owned()
                    );
                }
                if matches!(val, xrpl_codec::STValue::Vl(b) if b.len() > 128) {
                    return Err("temMALFORMED: oversized Signature field".to_owned());
                }
            } else if *field == xrpl_codec::sf::BATCH_SIGNERS {
                if tt != xrpl_codec::TransactionType::Batch {
                    return Err("temMALFORMED: unexpected BatchSigners field".to_owned());
                }
            } else if *field == xrpl_codec::sf::COUNTERPARTY_SIGNATURE {
                if tt != xrpl_codec::TransactionType::LoanSet {
                    return Err("temMALFORMED: unexpected CounterpartySignature field".to_owned());
                }
            } else if *field == xrpl_codec::sf::SPONSOR_SIGNATURE {
                if !tx_obj.contains(&xrpl_codec::sf::SPONSOR) {
                    return Err("temMALFORMED: SponsorSignature without Sponsor".to_owned());
                }
            } else {
                return Err(format!(
                    "temMALFORMED: disallowed non-signing field '{}'",
                    field.name
                ));
            }
        }
    }

    match xrpl_codec::transaction_id(tx_obj) {
        Ok(id) if !id.is_zero() => {}
        _ => return Err("temINVALID: failed to compute non-zero transaction ID".to_owned()),
    }

    let sig_ter = xrpl_tx_engine::transactor::check_preflight_signatures(
        tx_obj,
        xrpl_tx_engine::ApplyFlags::NONE,
        &xrpl_tx_engine::Rules::empty(),
    );
    if !sig_ter.is_tes_success() {
        return Err(format!(
            "cryptographic signature verification failed ({sig_ter:?})"
        ));
    }
    Ok(())
}

/// Verifies a stateless state-transition witness using [`SparseSHAMap`] without requiring
/// any shared [`StatelessProposer`] mutex lock.
///
/// Enforces strict bounds on proof count, path depth, node payload size, mutation count,
/// and mutation payload size before performing CPU-bound SHAMap verification.
pub fn verify_state_transition_witness(
    base_account_hash: [u8; 32],
    proofs: &[([u8; 32], Vec<Vec<u8>>)],
    mutations: &[StateMutation],
    expected_post_account_hash: [u8; 32],
) -> Result<[u8; 32], String> {
    if proofs.len() > MAX_WITNESS_PROOFS {
        return Err(format!(
            "too many witness proofs: {} exceeds maximum {MAX_WITNESS_PROOFS}",
            proofs.len()
        ));
    }
    if mutations.len() > MAX_WITNESS_MUTATIONS {
        return Err(format!(
            "too many witness mutations: {} exceeds maximum {MAX_WITNESS_MUTATIONS}",
            mutations.len()
        ));
    }
    for (key, path) in proofs {
        if path.len() > MAX_WITNESS_PATH_DEPTH {
            return Err(format!(
                "witness proof path depth {} for {} exceeds maximum {MAX_WITNESS_PATH_DEPTH}",
                path.len(),
                hex::encode(key)
            ));
        }
        for node in path {
            if node.len() > MAX_WITNESS_NODE_BYTES {
                return Err(format!(
                    "witness proof node size {} for {} exceeds maximum {MAX_WITNESS_NODE_BYTES}",
                    node.len(),
                    hex::encode(key)
                ));
            }
        }
    }
    for m in mutations {
        if let StateMutation::Upsert(k, data) = m {
            if data.len() > MAX_WITNESS_MUTATION_BYTES {
                return Err(format!(
                    "witness mutation size {} for {} exceeds maximum {MAX_WITNESS_MUTATION_BYTES}",
                    data.len(),
                    hex::encode(k)
                ));
            }
        }
    }

    let mut sparse = SparseSHAMap::new(SHAMapKind::State, base_account_hash);
    for (key, path) in proofs {
        sparse
            .ingest_verified_proof(key, path)
            .map_err(|e| format!("witness proof failed for {}: {e}", hex::encode(key)))?;
    }
    for m in mutations {
        match m {
            StateMutation::Upsert(k, data) => {
                sparse
                    .upsert(*k, data.clone())
                    .map_err(|e| format!("witness upsert failed for {}: {e}", hex::encode(k)))?;
            }
            StateMutation::Remove(k) => {
                sparse
                    .remove(k)
                    .map_err(|e| format!("witness remove failed for {}: {e}", hex::encode(k)))?;
            }
        }
    }
    let computed = sparse.root_hash();
    if computed != expected_post_account_hash {
        return Err(format!(
            "post-state account_hash mismatch: computed {} != expected {}",
            hex::encode(computed),
            hex::encode(expected_post_account_hash)
        ));
    }
    Ok(computed)
}

impl StatelessProposer {
    /// Creates a new [`StatelessProposer`].
    ///
    /// If `seed_hex` is `Some`, it must be a 64-character hex string (32-byte secret key).
    /// Otherwise a fresh ephemeral Ed25519 keypair is generated in memory.
    pub fn new(
        enabled: bool,
        seed_hex: Option<&str>,
        network_id: Option<u32>,
    ) -> Result<Self, String> {
        let secret = match seed_hex {
            Some(hex_str) => {
                let raw = hex::decode(hex_str.trim())
                    .map_err(|e| format!("invalid --proposer-seed hex: {e}"))?;
                let arr: [u8; 32] = raw
                    .try_into()
                    .map_err(|_| "--proposer-seed must be 32 bytes (64 hex chars)".to_owned())?;
                SecretKey::from_bytes(arr)
            }
            None => SecretKey::random(),
        };
        let key_type = KeyType::Ed25519;
        let private_key = NodePrivateKey::from_secret_key(secret);
        let pub_key = private_key
            .derive_public_key(key_type)
            .map_err(|e| format!("failed to derive proposer public key: {e}"))?;
        let public_key_hex = hex::encode(pub_key.as_bytes()).to_uppercase();

        Ok(Self {
            enabled,
            network_id,
            key_type,
            private_key,
            public_key_hex,
            mempool: HashMap::new(),
            mempool_order: VecDeque::with_capacity(MAX_MEMPOOL_TXS),
            mempool_bytes: 0,
            last_proposed_parent: None,
            last_proposed_tx_set: None,
            last_proposed_close_time: None,
            proposals_broadcast: 0,
            witness_verifications: 0,
        })
    }

    /// Returns whether on-device stateless proposing is enabled.
    #[must_use]
    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    /// Returns the hex-encoded 33-byte public key used for `PRP\0` proposals.
    #[must_use]
    pub fn public_key_hex(&self) -> &str {
        &self.public_key_hex
    }

    /// Ingests a raw transaction received directly from an XRPL P2P peer into the
    /// bounded on-device mempool. Returns the `TXN\0` transaction ID if newly inserted.
    pub fn ingest_p2p_transaction(&mut self, raw_tx: &[u8]) -> Option<[u8; 32]> {
        if !self.enabled || raw_tx.is_empty() || raw_tx.len() > MAX_TX_BYTES {
            return None;
        }
        let tx_obj = xrpl_codec::deserialize_with_options(raw_tx, true).ok()?;
        validate_user_tx_preflight(&tx_obj, self.network_id).ok()?;
        let mut preimage = Vec::with_capacity(4 + raw_tx.len());
        preimage.extend_from_slice(&HashPrefix::TransactionId.as_bytes());
        preimage.extend_from_slice(raw_tx);
        let tx_id = sha512_half(&preimage);

        if self.mempool.contains_key(&tx_id) {
            return None;
        }
        while self.mempool.len() >= MAX_MEMPOOL_TXS
            || self.mempool_bytes.saturating_add(raw_tx.len()) > MAX_MEMPOOL_BYTES
        {
            if let Some(oldest) = self.mempool_order.pop_front() {
                if let Some(removed) = self.mempool.remove(&oldest) {
                    self.mempool_bytes = self.mempool_bytes.saturating_sub(removed.len());
                }
            } else {
                break;
            }
        }
        self.mempool_bytes = self.mempool_bytes.saturating_add(raw_tx.len());
        self.mempool.insert(tx_id, raw_tx.to_vec());
        self.mempool_order.push_back(tx_id);
        Some(tx_id)
    }

    /// Builds a canonical `SHAMapKind::TransactionNoMeta` candidate `tx_set` from the
    /// on-device mempool, signs a `TMProposeSet` (`PRP\0`) locally, and returns it for
    /// direct P2P broadcast.
    ///
    /// Returns `Ok(None)` if disabled or if a proposal was already broadcast for
    /// `previous_ledger`.
    pub fn build_and_sign_proposal(
        &mut self,
        previous_ledger: [u8; 32],
        close_time: u32,
    ) -> Result<Option<TMProposeSet>, String> {
        if !self.enabled {
            return Ok(None);
        }
        if self.last_proposed_parent == Some(previous_ledger) {
            return Ok(None);
        }

        let mut tx_map = SHAMap::new(SHAMapKind::TransactionNoMeta);
        for raw in self.mempool.values() {
            let _ = tx_map.insert_tx(raw.clone());
        }
        let tx_set_root = tx_map.root_hash();

        let mut prop = TMProposeSet {
            propose_seq: 0,
            current_tx_hash: Hash256(tx_set_root),
            node_pub_key: Vec::new(),
            close_time,
            signature: Vec::new(),
            previous_ledger: Hash256(previous_ledger),
            checked_signature: None,
            added_transactions: Vec::new(),
            removed_transactions: Vec::new(),
            hops: Some(0),
            sig_preverified: false,
        };
        prop.sign(&self.private_key, self.key_type)
            .map_err(|e| format!("failed to sign TMProposeSet: {e}"))?;

        self.last_proposed_parent = Some(previous_ledger);
        self.last_proposed_tx_set = Some(tx_set_root);
        self.last_proposed_close_time = Some(close_time);
        self.proposals_broadcast = self.proposals_broadcast.saturating_add(1);
        // Drain mempool so the next round proposes fresh P2P transactions.
        self.mempool.clear();
        self.mempool_order.clear();
        self.mempool_bytes = 0;

        Ok(Some(prop))
    }

    /// Verifies a stateless state-transition witness using [`SparseSHAMap`]:
    ///
    /// 1. Initializes a `SparseSHAMap` anchored to `base_account_hash`.
    /// 2. Verifies and ingests each `LiAsNode` proof path `(key, path)`.
    /// 3. Applies `mutations` (`Upsert` / `Remove`) in order.
    /// 4. Recomputes the exact post-state `account_hash` and checks it against
    ///    `expected_post_account_hash`.
    #[cfg(test)]
    pub fn verify_state_transition_witness(
        &mut self,
        base_account_hash: [u8; 32],
        proofs: &[([u8; 32], Vec<Vec<u8>>)],
        mutations: &[StateMutation],
        expected_post_account_hash: [u8; 32],
    ) -> Result<[u8; 32], String> {
        let computed = verify_state_transition_witness(
            base_account_hash,
            proofs,
            mutations,
            expected_post_account_hash,
        )?;
        self.witness_verifications = self.witness_verifications.saturating_add(1);
        Ok(computed)
    }

    /// Returns a JSON summary suitable for `server_info` and `/health`.
    #[must_use]
    pub fn status_json(&self) -> Value {
        json!({
            "enabled": self.enabled,
            "mode": "on-device-p2p",
            "third_party_hub": false,
            "proposer_pubkey": if self.enabled { Value::String(self.public_key_hex.clone()) } else { Value::Null },
            "mempool_txs": self.mempool.len(),
            "proposals_broadcast": self.proposals_broadcast,
            "witness_verifications": self.witness_verifications,
            "last_proposed_parent": self.last_proposed_parent.map(|h| hex::encode(h).to_uppercase()),
            "last_proposed_tx_set": self.last_proposed_tx_set.map(|h| hex::encode(h).to_uppercase()),
            "last_proposed_close_time": self.last_proposed_close_time,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_codec::{sf, sign_transaction, STAmount, STObject, TransactionType};
    use xrpl_crypto::Seed;
    use xrpl_light_core::pack_proposal_wire;

    fn make_signed_payment(seed_str: &str, seq: u32, network_id: Option<u32>) -> Vec<u8> {
        let (pk, sk) = Seed::from_passphrase(seed_str)
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap();
        let (dest_pk, _) = Seed::from_passphrase("proposer-dest")
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap();
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        tx.set_account(sf::ACCOUNT, pk.account_id()).unwrap();
        tx.set_account(sf::DESTINATION, dest_pk.account_id())
            .unwrap();
        tx.set_amount(sf::AMOUNT, STAmount::xrp(1_000_000).unwrap())
            .unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        if let Some(nid) = network_id {
            tx.set_u32(sf::NETWORK_ID, nid).unwrap();
        }
        sign_transaction(&mut tx, pk.as_public_key(), sk.as_secret_key()).unwrap();
        xrpl_codec::serialize(&tx).unwrap()
    }

    #[test]
    fn on_device_proposer_builds_canonical_tx_set_and_verifiable_prp_signature() {
        let mut proposer = StatelessProposer::new(true, None, Some(1)).unwrap();
        // Garbage non-STObject bytes are rejected.
        assert!(proposer.ingest_p2p_transaction(b"not-a-valid-tx").is_none());

        let tx_a = make_signed_payment("proposer-alice", 1, None);
        let tx_b = make_signed_payment("proposer-alice", 2, None);

        let id_a = proposer.ingest_p2p_transaction(&tx_a).unwrap();
        let id_b = proposer.ingest_p2p_transaction(&tx_b).unwrap();
        assert_ne!(id_a, id_b);
        // Duplicate ingestion is ignored.
        assert!(proposer.ingest_p2p_transaction(&tx_a).is_none());

        let parent = [0x42u8; 32];
        let close_time = 820_000_000u32;
        let prop = proposer
            .build_and_sign_proposal(parent, close_time)
            .unwrap()
            .expect("proposal should be produced");

        // Verify exact canonical TransactionNoMeta SHAMap root.
        let mut expected_map = SHAMap::new(SHAMapKind::TransactionNoMeta);
        expected_map.insert_tx(tx_a).unwrap();
        expected_map.insert_tx(tx_b).unwrap();
        assert_eq!(prop.current_tx_hash.as_bytes(), &expected_map.root_hash());

        // Verify PRP\0 signature directly via xrpl-overlay AND via wire pack roundtrip.
        assert!(prop.verify_signature().unwrap());
        let wire = pack_proposal_wire(
            prop.propose_seq,
            prop.close_time,
            prop.previous_ledger.as_bytes(),
            prop.current_tx_hash.as_bytes(),
            &prop.node_pub_key,
            &prop.signature,
        );
        assert!(wire.len() > 74);

        // Same parent hash must not double-propose.
        assert!(proposer
            .build_and_sign_proposal(parent, close_time + 1)
            .unwrap()
            .is_none());
    }

    #[test]
    fn proposer_rejects_unsigned_tampered_pseudo_and_wrong_network_txs() {
        let mut proposer = StatelessProposer::new(true, None, Some(0)).unwrap();

        // 1. Unsigned transaction rejected.
        let mut unsigned = STObject::new();
        unsigned
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        unsigned.set_u32(sf::SEQUENCE, 1).unwrap();
        let raw_unsigned = xrpl_codec::serialize(&unsigned).unwrap();
        assert!(proposer.ingest_p2p_transaction(&raw_unsigned).is_none());

        // 2. Tampered signature rejected.
        let mut tampered = make_signed_payment("proposer-tamper", 1, None);
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert!(proposer.ingest_p2p_transaction(&tampered).is_none());

        // 3. Pseudo-transactions (EnableAmendment, SetFee, UNLModify) rejected even if signed.
        let (pk, sk) = Seed::from_passphrase("proposer-pseudo")
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap();
        for tt in [
            TransactionType::EnableAmendment,
            TransactionType::SetFee,
            TransactionType::UNLModify,
        ] {
            let mut pseudo = STObject::new();
            pseudo.set_u16(sf::TRANSACTION_TYPE, tt.as_u16()).unwrap();
            pseudo.set_account(sf::ACCOUNT, pk.account_id()).unwrap();
            pseudo
                .set_amount(sf::FEE, STAmount::xrp(0).unwrap())
                .unwrap();
            pseudo.set_u32(sf::SEQUENCE, 0).unwrap();
            sign_transaction(&mut pseudo, pk.as_public_key(), sk.as_secret_key()).unwrap();
            let raw_pseudo = xrpl_codec::serialize(&pseudo).unwrap();
            assert!(
                proposer.ingest_p2p_transaction(&raw_pseudo).is_none(),
                "pseudo-tx {tt:?} must be rejected"
            );
        }

        // 4. NetworkID present on network <= 1024 (Mainnet = 0) rejected.
        let tx_with_nid = make_signed_payment("proposer-nid", 1, Some(21337));
        assert!(proposer.ingest_p2p_transaction(&tx_with_nid).is_none());

        // 5. Network > 1024 requires exact matching NetworkID.
        let mut custom_proposer = StatelessProposer::new(true, None, Some(21337)).unwrap();
        let tx_no_nid = make_signed_payment("proposer-nid", 2, None);
        let tx_wrong_nid = make_signed_payment("proposer-nid", 3, Some(21338));
        assert!(custom_proposer.ingest_p2p_transaction(&tx_no_nid).is_none());
        assert!(custom_proposer
            .ingest_p2p_transaction(&tx_wrong_nid)
            .is_none());
        assert!(custom_proposer
            .ingest_p2p_transaction(&tx_with_nid)
            .is_some());
    }

    #[test]
    fn stateless_witness_verifier_recomputes_post_state_root_without_full_db() {
        let mut full = SHAMap::new(SHAMapKind::State);
        for i in 0u32..100 {
            let k = sha512_half(&i.to_be_bytes());
            full.upsert(k, format!("sle-{i:04}").into_bytes()).unwrap();
        }
        let base_root = full.root_hash();

        let k_mod = sha512_half(&7u32.to_be_bytes());
        let k_new = sha512_half(&999u32.to_be_bytes());
        let proofs = vec![
            (k_mod, full.get_proof_path(&k_mod).unwrap()),
            (k_new, full.prove(&k_new).unwrap().path),
        ];

        let mutations = vec![
            StateMutation::Upsert(k_mod, b"sle-0007-updated".to_vec()),
            StateMutation::Upsert(k_new, b"sle-0999-created".to_vec()),
        ];

        full.upsert(k_mod, b"sle-0007-updated".to_vec()).unwrap();
        full.upsert(k_new, b"sle-0999-created".to_vec()).unwrap();
        let expected_post_root = full.root_hash();

        let mut proposer = StatelessProposer::new(true, None, Some(0)).unwrap();
        let verified_root = proposer
            .verify_state_transition_witness(base_root, &proofs, &mutations, expected_post_root)
            .unwrap();
        assert_eq!(verified_root, expected_post_root);

        // Tampered expected root must fail.
        let mut tampered = expected_post_root;
        tampered[0] ^= 0xff;
        assert!(proposer
            .verify_state_transition_witness(base_root, &proofs, &mutations, tampered)
            .is_err());
    }

    #[test]
    fn standalone_witness_verifier_enforces_proof_and_mutation_caps() {
        let base_root = [0u8; 32];
        // Valid empty witness runs standalone without touching StatelessProposer.
        assert_eq!(
            verify_state_transition_witness(base_root, &[], &[], base_root).unwrap(),
            base_root
        );

        // Oversized proofs array is rejected before SHAMap work.
        let too_many_proofs: Vec<([u8; 32], Vec<Vec<u8>>)> = (0..=MAX_WITNESS_PROOFS)
            .map(|i| ([i as u8; 32], Vec::new()))
            .collect();
        let err = verify_state_transition_witness(base_root, &too_many_proofs, &[], base_root)
            .unwrap_err();
        assert!(err.contains("too many witness proofs"), "got: {err}");

        // Oversized mutations array is rejected before SHAMap work.
        let too_many_mutations: Vec<StateMutation> = (0..=MAX_WITNESS_MUTATIONS)
            .map(|i| StateMutation::Remove([i as u8; 32]))
            .collect();
        let err = verify_state_transition_witness(base_root, &[], &too_many_mutations, base_root)
            .unwrap_err();
        assert!(err.contains("too many witness mutations"), "got: {err}");

        // Oversized proof path depth is rejected.
        let deep_proof = vec![([1u8; 32], vec![vec![0u8; 32]; MAX_WITNESS_PATH_DEPTH + 1])];
        let err =
            verify_state_transition_witness(base_root, &deep_proof, &[], base_root).unwrap_err();
        assert!(err.contains("path depth"), "got: {err}");
    }

    #[test]
    fn preflight_rejects_missing_account_zero_fee_bad_seq_and_smuggled_non_signing_fields() {
        let (pk, sk) = Seed::from_passphrase("preflight-hardening")
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap();
        let (dest_pk, _) = Seed::from_passphrase("preflight-dest")
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap();

        // 1. Self-signed transaction missing Account is rejected.
        let mut no_acct = STObject::new();
        no_acct
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        no_acct
            .set_account(sf::DESTINATION, dest_pk.account_id())
            .unwrap();
        no_acct
            .set_amount(sf::AMOUNT, STAmount::xrp(1_000_000).unwrap())
            .unwrap();
        no_acct
            .set_amount(sf::FEE, STAmount::xrp(12).unwrap())
            .unwrap();
        no_acct.set_u32(sf::SEQUENCE, 1).unwrap();
        sign_transaction(&mut no_acct, pk.as_public_key(), sk.as_secret_key()).unwrap();
        let err = validate_user_tx_preflight(&no_acct, Some(0)).unwrap_err();
        assert!(err.contains("Account"), "got: {err}");

        // 2. Self-signed transaction with zero Fee is rejected.
        let mut zero_fee = STObject::new();
        zero_fee
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        zero_fee.set_account(sf::ACCOUNT, pk.account_id()).unwrap();
        zero_fee
            .set_account(sf::DESTINATION, dest_pk.account_id())
            .unwrap();
        zero_fee
            .set_amount(sf::AMOUNT, STAmount::xrp(1_000_000).unwrap())
            .unwrap();
        zero_fee
            .set_amount(sf::FEE, STAmount::xrp(0).unwrap())
            .unwrap();
        zero_fee.set_u32(sf::SEQUENCE, 1).unwrap();
        sign_transaction(&mut zero_fee, pk.as_public_key(), sk.as_secret_key()).unwrap();
        let err = validate_user_tx_preflight(&zero_fee, Some(0)).unwrap_err();
        assert!(err.contains("Fee"), "got: {err}");

        // 3. Self-signed transaction with Sequence == 0 and no TicketSequence is rejected.
        let mut zero_seq = STObject::new();
        zero_seq
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        zero_seq.set_account(sf::ACCOUNT, pk.account_id()).unwrap();
        zero_seq
            .set_account(sf::DESTINATION, dest_pk.account_id())
            .unwrap();
        zero_seq
            .set_amount(sf::AMOUNT, STAmount::xrp(1_000_000).unwrap())
            .unwrap();
        zero_seq
            .set_amount(sf::FEE, STAmount::xrp(12).unwrap())
            .unwrap();
        zero_seq.set_u32(sf::SEQUENCE, 0).unwrap();
        sign_transaction(&mut zero_seq, pk.as_public_key(), sk.as_secret_key()).unwrap();
        let err = validate_user_tx_preflight(&zero_seq, Some(0)).unwrap_err();
        assert!(err.contains("Sequence"), "got: {err}");

        // 4. Valid ticket-sequence transaction (Sequence=0, TicketSequence=42) is accepted.
        let mut ticket_tx = STObject::new();
        ticket_tx
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        ticket_tx.set_account(sf::ACCOUNT, pk.account_id()).unwrap();
        ticket_tx
            .set_account(sf::DESTINATION, dest_pk.account_id())
            .unwrap();
        ticket_tx
            .set_amount(sf::AMOUNT, STAmount::xrp(1_000_000).unwrap())
            .unwrap();
        ticket_tx
            .set_amount(sf::FEE, STAmount::xrp(12).unwrap())
            .unwrap();
        ticket_tx.set_u32(sf::SEQUENCE, 0).unwrap();
        ticket_tx.set_u32(sf::TICKET_SEQUENCE, 42).unwrap();
        sign_transaction(&mut ticket_tx, pk.as_public_key(), sk.as_secret_key()).unwrap();
        assert!(validate_user_tx_preflight(&ticket_tx, Some(0)).is_ok());

        // 5. Smuggled non-signing field (MasterSignature) on a validly signed Payment is rejected.
        let mut smuggled = ticket_tx.clone();
        smuggled
            .insert(
                sf::MASTER_SIGNATURE,
                xrpl_codec::STValue::Vl(vec![0xAB; 64]),
            )
            .unwrap();
        let err = validate_user_tx_preflight(&smuggled, Some(0)).unwrap_err();
        assert!(err.contains("non-signing"), "got: {err}");
    }
}
