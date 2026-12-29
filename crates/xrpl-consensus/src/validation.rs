//! Canonical `STValidation` (`VAL\0`), `SeqEnforcer` Byzantine checks, UNL quorum, and `ValidationTracker`.

use std::collections::{BTreeMap, HashMap, HashSet};

use serde::{Deserialize, Serialize};
use xrpl_codec::{
    deserialize, serialize, sf, sign_validation, verify_validation_signature, STAmount, STObject,
    VF_FULLY_CANONICAL_SIG, VF_FULL_VALIDATION,
};
use xrpl_crypto::{Hash256, KeyType, NodePrivateKey, NodePublicKey};
use xrpl_shamap::LedgerHeader;

use crate::error::ConsensusError;
use crate::parms::ConsensusParms;
use crate::trie::{LedgerHistory, LedgerTrie};

/// Minimum serialized byte size accepted for a peer validation (`PeerImp.cpp:2466`).
pub const MIN_VALIDATION_WIRE_BYTES: usize = 50;
/// Maximum serialized byte size accepted for a peer validation (guards against oversized
/// or non-signing-field-bloated `STValidation` messages).
pub const MAX_VALIDATION_WIRE_BYTES: usize = 4096;

/// Outcome of submitting a validation to [`ValidationTracker::add`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ValStatus {
    /// Validation is current and was accepted as the latest from this validator.
    Current,
    /// Validation is outside freshness bounds or older than an already-seen validation.
    Stale,
    /// Validation sequence is `<=` the largest sequence previously seen from this validator.
    BadSeq,
    /// Duplicate validation for the same `(seq, ledger_hash, sign_time)` with a different `cookie`.
    Multiple,
    /// Conflicting validation for the same `seq` (different `ledger_hash` or different `sign_time`).
    Conflicting,
}

/// Lightweight metadata of an existing tracked validation at a given sequence,
/// used by [`check_validation_pre_mutation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TrackedValidationMeta {
    /// Tracked ledger sequence number.
    pub ledger_seq: u32,
    /// Tracked ledger hash.
    pub ledger_hash: Hash256,
    /// Tracked signing timestamp.
    pub signing_time: u32,
    /// Tracked validation cookie.
    pub cookie: u64,
}

/// Evaluates all pre-mutation admission guards for [`ValidationTracker::add`]:
/// freshness ([`is_current_validation`]), known-ledger sequence agreement (`BadSeq`),
/// [`SeqEnforcer`] / `by_seq` conflict detection (`Conflicting` / `Multiple` / `BadSeq`),
/// and `current` signing-time monotonicity (`Stale`).
///
/// Returns `Ok(())` iff the validation may proceed to mutate tracker state; otherwise
/// returns `Err(status)` with the exact rejection [`ValStatus`].
#[allow(clippy::too_many_arguments)]
pub fn check_validation_pre_mutation(
    parms: &ConsensusParms,
    now_s: u32,
    seq: u32,
    ledger_hash: Hash256,
    signing_time: u32,
    seen_time: u32,
    cookie: u64,
    known_ledger_seq: Option<u32>,
    enforcer: Option<&SeqEnforcer>,
    tracked_at_seq: Option<TrackedValidationMeta>,
    current_signing_time: Option<u32>,
) -> Result<(), ValStatus> {
    if !is_current_validation(parms, now_s, signing_time, seen_time) {
        return Err(ValStatus::Stale);
    }

    // Reject validations whose sequence disagrees with the cryptographically
    // committed sequence of a known ledger before mutating any tracker state.
    if known_ledger_seq.is_some_and(|committed_seq| committed_seq != seq) {
        return Err(ValStatus::BadSeq);
    }

    // Check `by_seq` conflicts before mutating `seq_map`, `seq_enforcers`, or `by_ledger`.
    let can_advance = enforcer.map_or(seq > 0, |e| {
        e.can_advance(now_s, seq, parms.validation_set_expires_s)
    });
    if !can_advance {
        if let Some(tracked) = tracked_at_seq {
            if tracked.ledger_seq == seq {
                if tracked.ledger_hash != ledger_hash || tracked.signing_time != signing_time {
                    return Err(ValStatus::Conflicting);
                }
                if tracked.cookie != cookie {
                    return Err(ValStatus::Multiple);
                }
            }
        }
        return Err(ValStatus::BadSeq);
    }

    // Validate `signing_time` ordering before mutating `seq_enforcers` / `by_ledger`.
    if let Some(old_sign) = current_signing_time {
        let stale = if parms.allow_subsecond_validation_signing_time {
            signing_time < old_sign
        } else {
            signing_time <= old_sign
        };
        if stale {
            return Err(ValStatus::Stale);
        }
    }

    Ok(())
}

/// Checks whether a validation with `(sign_time_s, seen_time_s)` is current at `now_s`
/// (`rippled::isCurrent`), using signed arithmetic to avoid underflow/overflow.
#[must_use]
pub fn is_current_validation(
    parms: &ConsensusParms,
    now_s: u32,
    sign_time_s: u32,
    seen_time_s: u32,
) -> bool {
    let now = i64::from(now_s);
    let sign = i64::from(sign_time_s);
    let seen = i64::from(seen_time_s);
    let early = i64::from(parms.validation_valid_early_s);
    let wall = i64::from(parms.validation_valid_wall_s);
    let local = i64::from(parms.validation_valid_local_s);

    sign > (now - early) && sign < (now + wall) && (seen == 0 || seen < (now + local))
}

/// Computes the UNL validation quorum (`rippled::ValidatorList::calculateQuorum`):
/// `max(ceil(0.8 * effective_unl_size), ceil(0.6 * unl_size))`.
#[must_use]
pub const fn calculate_quorum(unl_size: usize, effective_unl_size: usize) -> usize {
    if unl_size == 0 {
        return 0;
    }
    let eff = (effective_unl_size.saturating_mul(80)).saturating_add(99) / 100;
    let abs_min = (unl_size.saturating_mul(60)).saturating_add(99) / 100;
    let q = if eff > abs_min { eff } else { abs_min };
    if q == 0 {
        1
    } else {
        q
    }
}

/// Enforces monotonically increasing validation sequence numbers per validator within
/// the `validation_set_expires_s` window (`rippled::SeqEnforcer`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SeqEnforcer {
    largest: u32,
    when_s: u32,
    initialized: bool,
}

impl SeqEnforcer {
    /// Returns the largest sequence number recorded (or `0` if none/expired).
    #[must_use]
    pub const fn largest(&self) -> u32 {
        self.largest
    }

    /// Returns `true` if `try_advance` would accept `seq` at `now_s` without mutating state.
    #[must_use]
    pub const fn can_advance(&self, now_s: u32, seq: u32, expires_s: u32) -> bool {
        let effective_largest = if self.initialized && now_s > self.when_s.saturating_add(expires_s)
        {
            0
        } else {
            self.largest
        };
        seq > effective_largest
    }

    /// Seeds the enforcer from a persisted last-signed validation watermark on startup
    /// so a restarted validator can never double-sign a sequence it already validated.
    pub fn seed(&mut self, largest: u32, when_s: u32) {
        if largest > self.largest {
            self.largest = largest;
            self.when_s = when_s;
            self.initialized = true;
        }
    }

    /// Returns `true` if `seq` is strictly greater than the local watermark (never expires).
    /// Used for the local validator's anti-double-sign guard (`XRPLConsensus.tla: NoHonestEquivocation`).
    #[must_use]
    pub const fn can_advance_monotonic(&self, seq: u32) -> bool {
        seq > self.largest
    }

    /// Monotonically advances the watermark to `seq` at `now_s` without any time-based reset.
    /// Guarantees a local validator can never double-sign a previously validated sequence even
    /// after a stall longer than `validation_set_expires_s`.
    pub fn try_advance_monotonic(&mut self, now_s: u32, seq: u32) -> bool {
        if seq <= self.largest {
            return false;
        }
        self.largest = seq;
        self.when_s = now_s;
        self.initialized = true;
        true
    }

    /// Attempts to advance the sequence watermark to `seq` at `now_s`.
    ///
    /// Resets the watermark if `now_s > when_s + expires_s`. Returns `false` if
    /// `seq <= largest` (after any expiration reset).
    pub fn try_advance(&mut self, now_s: u32, seq: u32, expires_s: u32) -> bool {
        if self.initialized && now_s > self.when_s.saturating_add(expires_s) {
            self.largest = 0;
        }
        if seq <= self.largest {
            return false;
        }
        self.largest = seq;
        self.when_s = now_s;
        self.initialized = true;
        true
    }
}

/// Builder payload for constructing and signing a canonical `STValidation`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationPayload {
    /// Ledger sequence number (`sfLedgerSequence`).
    pub ledger_seq: u32,
    /// Canonical `LWR\0` ledger hash (`sfLedgerHash`).
    pub ledger_hash: Hash256,
    /// Validation signing timestamp in Ripple seconds (`sfSigningTime`).
    pub signing_time: u32,
    /// Whether this is a full validation (`VF_FULL_VALIDATION` flag).
    pub is_full: bool,
    /// Consensus transaction set root hash (`sfConsensusHash`).
    pub consensus_hash: Option<Hash256>,
    /// Ledger close time (`sfCloseTime`).
    pub close_time: Option<u32>,
    /// Ephemeral validation cookie (`sfCookie`).
    pub cookie: Option<u64>,
    /// Most recent validated ledger hash (`sfValidatedHash`).
    pub validated_hash: Option<Hash256>,
    /// Local load fee multiplier (`sfLoadFee`).
    pub load_fee: Option<u32>,
    /// Server software version (`sfServerVersion`).
    pub server_version: Option<u64>,
    /// Proposed base fee in drops (`sfBaseFeeDrops`).
    pub base_fee_drops: Option<u64>,
    /// Proposed base reserve in drops (`sfReserveBaseDrops`).
    pub reserve_base_drops: Option<u64>,
    /// Proposed owner reserve increment in drops (`sfReserveIncrementDrops`).
    pub reserve_increment_drops: Option<u64>,
    /// Proposed enabled amendment hashes (`sfAmendments`).
    pub amendments: Option<Vec<Hash256>>,
}

/// Canonical, signed `STValidation` (`VAL\0`) wrapper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedValidation {
    /// Underlying canonical `STObject`.
    pub stobject: STObject,
    /// Canonical binary serialization of `stobject`.
    pub raw_bytes: Vec<u8>,
    /// `sfFlags` value.
    pub flags: u32,
    /// `sfLedgerSequence`.
    pub ledger_seq: u32,
    /// `sfLedgerHash`.
    pub ledger_hash: Hash256,
    /// `sfSigningTime`.
    pub signing_time: u32,
    /// Optional `sfConsensusHash`.
    pub consensus_hash: Option<Hash256>,
    /// Optional `sfCloseTime`.
    pub close_time: Option<u32>,
    /// Optional `sfValidatedHash`.
    pub validated_hash: Option<Hash256>,
    /// Optional `sfCookie`.
    pub cookie: u64,
    /// Signer 33-byte node public key (`sfSigningPubKey`).
    pub signer_pub_key: NodePublicKey,
    /// Derived 20-byte node ID (`RIPEMD160(SHA256(signer_pub_key))`).
    pub node_id: [u8; 20],
    /// Whether `VF_FULL_VALIDATION` is set.
    pub is_full: bool,
    /// Whether this validation is currently trusted (in UNL).
    pub trusted: bool,
    /// Local Ripple time (seconds) when this validation was received
    /// (initialized to `signing_time` when self-signed).
    pub seen_time: u32,
}

impl SignedValidation {
    /// Builds, signs (`VAL\0`), and serializes a canonical `STValidation`.
    pub fn build_and_sign(
        payload: &ValidationPayload,
        pk: &NodePublicKey,
        sk: &NodePrivateKey,
    ) -> Result<Self, ConsensusError> {
        let derived = sk.derive_public_key(pk.key_type())?;
        if derived != *pk {
            return Err(ConsensusError::InvalidValidation(
                "private key does not match validation public key".to_owned(),
            ));
        }

        let mut obj = STObject::new();
        let flags = if payload.is_full {
            VF_FULL_VALIDATION
        } else {
            0
        };
        obj.set_u32(sf::FLAGS, flags)?;
        obj.set_u32(sf::LEDGER_SEQUENCE, payload.ledger_seq)?;
        obj.set_h256(sf::LEDGER_HASH, payload.ledger_hash)?;
        obj.set_u32(sf::SIGNING_TIME, payload.signing_time)?;

        if let Some(ch) = payload.consensus_hash {
            obj.set_h256(sf::CONSENSUS_HASH, ch)?;
        }
        if let Some(ct) = payload.close_time {
            obj.set_u32(sf::CLOSE_TIME, ct)?;
        }
        if let Some(cookie) = payload.cookie {
            obj.set_u64(sf::COOKIE, cookie)?;
        }
        if let Some(vh) = payload.validated_hash {
            obj.set_h256(sf::VALIDATED_HASH, vh)?;
        }
        if let Some(lf) = payload.load_fee {
            obj.set_u32(sf::LOAD_FEE, lf)?;
        }
        if let Some(sv) = payload.server_version {
            obj.set_u64(sf::SERVER_VERSION, sv)?;
        }
        if let Some(bf) = payload.base_fee_drops {
            obj.set_amount(sf::BASE_FEE_DROPS, STAmount::xrp(bf)?)?;
        }
        if let Some(rb) = payload.reserve_base_drops {
            obj.set_amount(sf::RESERVE_BASE_DROPS, STAmount::xrp(rb)?)?;
        }
        if let Some(ri) = payload.reserve_increment_drops {
            obj.set_amount(sf::RESERVE_INCREMENT_DROPS, STAmount::xrp(ri)?)?;
        }
        if let Some(ref amendments) = payload.amendments {
            obj.set_vector256(sf::AMENDMENTS, amendments.clone())?;
        }

        sign_validation(&mut obj, pk.as_public_key(), sk.as_secret_key())?;
        Self::from_stobject(obj, payload.signing_time)
    }

    /// Parses canonical wire bytes, verifies the `VAL\0` signature, and wraps into [`SignedValidation`].
    pub fn from_bytes(bytes: &[u8], seen_time: u32) -> Result<Self, ConsensusError> {
        Self::from_bytes_with_preverified(bytes, seen_time, false)
    }

    /// Parses canonical wire bytes into [`SignedValidation`], skipping redundant `VAL\0`
    /// cryptographic signature verification when `sig_preverified` is `true` (e.g. verified
    /// at the P2P peer edge in `xrpl-overlay`).
    ///
    /// Structural fields (`sfFlags`, `sfLedgerSequence`, `sfLedgerHash`, `sfSigningTime`,
    /// `sfSigningPubKey`, `sfSignature`) and `VF_FULLY_CANONICAL_SIG` are always validated.
    pub fn from_bytes_with_preverified(
        bytes: &[u8],
        seen_time: u32,
        sig_preverified: bool,
    ) -> Result<Self, ConsensusError> {
        if bytes.len() < MIN_VALIDATION_WIRE_BYTES {
            return Err(ConsensusError::InvalidValidation(format!(
                "validation too short: {} bytes (minimum {})",
                bytes.len(),
                MIN_VALIDATION_WIRE_BYTES
            )));
        }
        if bytes.len() > MAX_VALIDATION_WIRE_BYTES {
            return Err(ConsensusError::InvalidValidation(format!(
                "validation too large: {} bytes (maximum {})",
                bytes.len(),
                MAX_VALIDATION_WIRE_BYTES
            )));
        }
        let obj = deserialize(bytes)?;
        Self::from_stobject_inner(obj, seen_time, sig_preverified, Some(bytes.to_vec()))
    }

    /// Validates required fields and `VAL\0` signature on an already-deserialized `STObject`.
    pub fn from_stobject(stobject: STObject, seen_time: u32) -> Result<Self, ConsensusError> {
        Self::from_stobject_with_preverified(stobject, seen_time, false)
    }

    /// Validates required fields on an already-deserialized `STObject`, skipping redundant
    /// `VAL\0` cryptographic signature verification when `sig_preverified` is `true`.
    pub fn from_stobject_with_preverified(
        stobject: STObject,
        seen_time: u32,
        sig_preverified: bool,
    ) -> Result<Self, ConsensusError> {
        Self::from_stobject_inner(stobject, seen_time, sig_preverified, None)
    }

    fn from_stobject_inner(
        stobject: STObject,
        seen_time: u32,
        sig_preverified: bool,
        raw_bytes: Option<Vec<u8>>,
    ) -> Result<Self, ConsensusError> {
        for (field, _) in stobject.iter() {
            if !field.is_signing && *field != sf::SIGNATURE {
                return Err(ConsensusError::InvalidValidation(format!(
                    "unexpected non-signing field {}",
                    field.name
                )));
            }
        }

        let flags = stobject
            .get_u32(&sf::FLAGS)
            .ok_or_else(|| ConsensusError::InvalidValidation("missing sfFlags".to_owned()))?;
        let ledger_seq = stobject.get_u32(&sf::LEDGER_SEQUENCE).ok_or_else(|| {
            ConsensusError::InvalidValidation("missing sfLedgerSequence".to_owned())
        })?;
        let ledger_hash = stobject
            .get_h256(&sf::LEDGER_HASH)
            .ok_or_else(|| ConsensusError::InvalidValidation("missing sfLedgerHash".to_owned()))?;
        let signing_time = stobject
            .get_u32(&sf::SIGNING_TIME)
            .ok_or_else(|| ConsensusError::InvalidValidation("missing sfSigningTime".to_owned()))?;
        let pk_bytes = stobject.get_vl(&sf::SIGNING_PUB_KEY).ok_or_else(|| {
            ConsensusError::InvalidValidation("missing sfSigningPubKey".to_owned())
        })?;
        let _sig_bytes = stobject
            .get_vl(&sf::SIGNATURE)
            .ok_or_else(|| ConsensusError::InvalidValidation("missing sfSignature".to_owned()))?;

        let signer_pub_key = NodePublicKey::from_slice(pk_bytes)?;
        if signer_pub_key.key_type() == KeyType::Secp256k1 && (flags & VF_FULLY_CANONICAL_SIG) == 0
        {
            return Err(ConsensusError::InvalidValidation(
                "secp256k1 validation missing VF_FULLY_CANONICAL_SIG flag".to_owned(),
            ));
        }

        if !sig_preverified && !verify_validation_signature(&stobject)? {
            return Err(ConsensusError::InvalidValidation(
                "VAL\\0 signature verification failed".to_owned(),
            ));
        }

        let raw_bytes = match raw_bytes {
            Some(bytes) => bytes,
            None => serialize(&stobject)?,
        };
        if raw_bytes.len() > MAX_VALIDATION_WIRE_BYTES {
            return Err(ConsensusError::InvalidValidation(format!(
                "validation too large: {} bytes (maximum {})",
                raw_bytes.len(),
                MAX_VALIDATION_WIRE_BYTES
            )));
        }
        let node_id = signer_pub_key.node_id();
        let consensus_hash = stobject.get_h256(&sf::CONSENSUS_HASH);
        let close_time = stobject.get_u32(&sf::CLOSE_TIME);
        let validated_hash = stobject.get_h256(&sf::VALIDATED_HASH);
        let cookie = stobject.get_u64(&sf::COOKIE).unwrap_or(0);
        let is_full = (flags & VF_FULL_VALIDATION) != 0;

        Ok(Self {
            stobject,
            raw_bytes,
            flags,
            ledger_seq,
            ledger_hash,
            signing_time,
            consensus_hash,
            close_time,
            validated_hash,
            cookie,
            signer_pub_key,
            node_id,
            is_full,
            trusted: false,
            seen_time,
        })
    }

    /// Re-verifies the `VAL\0` cryptographic signature of this validation.
    pub fn verify(&self) -> Result<bool, ConsensusError> {
        Ok(verify_validation_signature(&self.stobject)?)
    }

    /// Returns the canonical serialized wire bytes.
    #[must_use]
    pub fn to_bytes(&self) -> &[u8] {
        &self.raw_bytes
    }
}

/// Tracks trusted and untrusted peer validations, Byzantine anomalies (`SeqEnforcer`),
/// ledger ancestry (`LedgerTrie`), and UNL quorum status.
#[derive(Debug, Clone)]
pub struct ValidationTracker {
    parms: ConsensusParms,
    trusted_unl: BTreeMap<[u8; 20], NodePublicKey>,
    negative_unl: HashSet<[u8; 20]>,
    quorum_override: Option<usize>,
    known_ledgers: HashMap<Hash256, LedgerHeader>,
    current: HashMap<[u8; 20], SignedValidation>,
    by_ledger: HashMap<Hash256, HashMap<[u8; 20], SignedValidation>>,
    by_ledger_last_access: HashMap<Hash256, u32>,
    by_seq: HashMap<u32, HashMap<[u8; 20], SignedValidation>>,
    by_seq_last_access: HashMap<u32, u32>,
    /// Per-validator `(signing_time_s, accepted_count)` rate cap in sub-second mode.
    per_sec_counts: HashMap<[u8; 20], (u32, u32)>,
    seq_enforcers: HashMap<[u8; 20], SeqEnforcer>,
    local_seq_enforcer: SeqEnforcer,
    trie: LedgerTrie,
    acquiring: HashMap<(u32, Hash256), HashSet<[u8; 20]>>,
    last_ledger: HashMap<[u8; 20], LedgerHistory>,
}

impl ValidationTracker {
    /// Creates a new [`ValidationTracker`] with the given trusted UNL keys and parameters.
    #[must_use]
    pub fn new(trusted_unl: Vec<NodePublicKey>, parms: ConsensusParms) -> Self {
        let unl_map = trusted_unl
            .into_iter()
            .map(|pk| (pk.node_id(), pk))
            .collect();
        Self {
            parms,
            trusted_unl: unl_map,
            negative_unl: HashSet::new(),
            quorum_override: None,
            known_ledgers: HashMap::new(),
            current: HashMap::new(),
            by_ledger: HashMap::new(),
            by_ledger_last_access: HashMap::new(),
            by_seq: HashMap::new(),
            by_seq_last_access: HashMap::new(),
            per_sec_counts: HashMap::new(),
            seq_enforcers: HashMap::new(),
            local_seq_enforcer: SeqEnforcer::default(),
            trie: LedgerTrie::new(),
            acquiring: HashMap::new(),
            last_ledger: HashMap::new(),
        }
    }

    /// Returns the number of validators in the active UNL.
    #[must_use]
    pub fn unl_size(&self) -> usize {
        self.trusted_unl.len()
    }

    /// Returns the list of trusted validator `node_id`s.
    #[must_use]
    pub fn trusted_node_ids(&self) -> Vec<[u8; 20]> {
        self.trusted_unl.keys().copied().collect()
    }

    /// Returns the public keys in the active UNL (master keys when manifests are used).
    pub fn trusted_keys(&self) -> impl Iterator<Item = &NodePublicKey> {
        self.trusted_unl.values()
    }

    /// Returns `true` if `node_id` is in the trusted UNL.
    #[must_use]
    pub fn is_trusted(&self, node_id: &[u8; 20]) -> bool {
        self.trusted_unl.contains_key(node_id)
    }

    /// Returns `true` if `node_id` is in the trusted UNL and not disabled on the Negative UNL.
    #[must_use]
    pub fn is_effective_trusted(&self, node_id: &[u8; 20]) -> bool {
        self.trusted_unl.contains_key(node_id) && !self.negative_unl.contains(node_id)
    }

    /// Returns the current UNL validation quorum (`>= 80%` effective, `>= 60%` absolute),
    /// or the configured explicit `--quorum` override when set.
    #[must_use]
    pub fn quorum(&self) -> usize {
        if let Some(q) = self.quorum_override {
            return q.max(1);
        }
        let total = self.trusted_unl.len();
        let disabled = self
            .negative_unl
            .iter()
            .filter(|id| self.trusted_unl.contains_key(*id))
            .count();
        calculate_quorum(total, total.saturating_sub(disabled))
    }

    /// Sets an explicit validation quorum override (`None` restores standard UNL calculation).
    pub fn set_quorum_override(&mut self, quorum: Option<usize>) {
        self.quorum_override = quorum;
    }

    /// Updates Negative UNL membership and reconciles `LedgerTrie` / `acquiring` eligibility.
    pub fn set_negative_unl(&mut self, negative: HashSet<[u8; 20]>) {
        if self.negative_unl == negative {
            return;
        }
        let prev = std::mem::replace(&mut self.negative_unl, negative);
        let changed: Vec<([u8; 20], u32, Hash256, bool)> = self
            .current
            .iter()
            .filter_map(|(&node_id, val)| {
                let was_neg = prev.contains(&node_id);
                let is_neg = self.negative_unl.contains(&node_id);
                if val.trusted && was_neg != is_neg {
                    Some((
                        node_id,
                        val.ledger_seq,
                        val.ledger_hash,
                        val.is_full && !is_neg,
                    ))
                } else {
                    None
                }
            })
            .collect();
        for (node_id, seq, hash, should_include) in changed {
            if should_include {
                self.insert_trie_for(node_id, seq, hash, None);
            } else {
                self.remove_trie_for(node_id, seq, hash);
            }
        }
    }

    /// Updates trusted UNL membership (`added` / `removed`) and refreshes trie state.
    pub fn trust_changed(&mut self, added: &[NodePublicKey], removed: &[[u8; 20]]) {
        let mut added_ids = HashSet::new();
        for pk in added {
            let id = pk.node_id();
            self.trusted_unl.insert(id, *pk);
            added_ids.insert(id);
        }
        let removed_ids: HashSet<[u8; 20]> = removed.iter().copied().collect();
        for id in &removed_ids {
            self.trusted_unl.remove(id);
        }

        let current_updates: Vec<([u8; 20], u32, Hash256, bool)> = self
            .current
            .iter_mut()
            .filter_map(|(&node_id, val)| {
                if added_ids.contains(&node_id) {
                    val.trusted = true;
                    Some((node_id, val.ledger_seq, val.ledger_hash, true))
                } else if removed_ids.contains(&node_id) {
                    val.trusted = false;
                    Some((node_id, val.ledger_seq, val.ledger_hash, false))
                } else {
                    None
                }
            })
            .collect();

        for (node_id, seq, hash, now_trusted) in current_updates {
            if now_trusted {
                self.insert_trie_for(node_id, seq, hash, None);
            } else {
                self.remove_trie_for(node_id, seq, hash);
            }
        }

        for vals in self.by_ledger.values_mut() {
            for (&node_id, val) in vals.iter_mut() {
                if added_ids.contains(&node_id) {
                    val.trusted = true;
                } else if removed_ids.contains(&node_id) {
                    val.trusted = false;
                }
            }
        }
    }

    /// Seeds the local anti-double-sign sequence enforcer from a persisted watermark on boot.
    pub fn seed_local_seq_enforcer(&mut self, seq: u32, sign_time_s: u32) {
        self.local_seq_enforcer.seed(seq, sign_time_s);
    }

    /// Returns `true` if `can_validate_seq` would accept `seq` without advancing
    /// the local sequence enforcer. Never expires so a stalled validator cannot double-sign.
    #[must_use]
    pub const fn would_allow_validate_seq(&self, _now_s: u32, seq: u32) -> bool {
        self.local_seq_enforcer.can_advance_monotonic(seq)
    }

    /// Checks whether the local node may sign a validation for `seq` at `now_s`.
    /// Never resets on timeout so `NoHonestEquivocation` holds across arbitrary stalls.
    pub fn can_validate_seq(&mut self, now_s: u32, seq: u32) -> bool {
        self.local_seq_enforcer.try_advance_monotonic(now_s, seq)
    }

    /// Registers a known closed [`LedgerHeader`] and promotes any acquiring validations
    /// waiting on it into the [`LedgerTrie`].
    pub fn register_ledger_header(&mut self, header: LedgerHeader) {
        let hash = header.hash256();
        let seq = header.ledger_seq;
        self.known_ledgers.insert(hash, header);

        if let Some(waiting_nodes) = self.acquiring.remove(&(seq, hash)) {
            if let Some(history) = self.build_history(&hash) {
                for node_id in waiting_nodes {
                    if let Some(cur) = self.current.get(&node_id) {
                        if cur.trusted
                            && cur.is_full
                            && !self.negative_unl.contains(&node_id)
                            && cur.ledger_seq == seq
                            && cur.ledger_hash == hash
                        {
                            self.trie.insert(&history, 1);
                            self.last_ledger.insert(node_id, history.clone());
                        }
                    }
                }
            }
        }
    }

    /// Returns `true` if `ledger_hash` is known in `known_ledgers`.
    #[must_use]
    pub fn has_ledger(&self, ledger_hash: &Hash256) -> bool {
        self.known_ledgers.contains_key(ledger_hash)
    }

    /// Returns a known [`LedgerHeader`] by hash, if registered.
    #[must_use]
    pub fn get_ledger(&self, ledger_hash: &Hash256) -> Option<&LedgerHeader> {
        self.known_ledgers.get(ledger_hash)
    }

    /// Maximum ancestor walk depth for `build_history` and `expire` retention.
    ///
    /// Keeps the traditional 256-ledger depth on Mainnet, while scaling in sub-second
    /// mode to span `validation_valid_early_s` so still-current validations from an offline
    /// validator do not split a linear chain into phantom `LedgerTrie` forks.
    #[must_use]
    fn history_walk_limit(&self) -> usize {
        if !self.parms.is_subsecond() {
            return 256;
        }
        let min_open_ms = self
            .parms
            .ledger_idle_interval_ms
            .min(self.parms.ledger_min_close_ms);
        let min_block_ms = min_open_ms
            .saturating_add(self.parms.ledger_min_consensus_ms)
            .max(100);
        let early_ms = u64::from(self.parms.validation_valid_early_s).saturating_mul(1_000);
        let span = early_ms.div_ceil(min_block_ms).saturating_add(64);
        usize::try_from(span).unwrap_or(1_024).clamp(256, 1_024)
    }

    /// Builds a [`LedgerHistory`] for `ledger_hash` by walking `parent_hash` through
    /// `known_ledgers` (up to [`Self::history_walk_limit`] ancestors).
    #[must_use]
    pub fn build_history(&self, ledger_hash: &Hash256) -> Option<LedgerHistory> {
        let head = self.known_ledgers.get(ledger_hash)?;
        let mut ancestors = BTreeMap::new();
        ancestors.insert(0, Hash256::ZERO);
        ancestors.insert(head.ledger_seq, *ledger_hash);

        let max_depth = self.history_walk_limit();
        let mut curr = head;
        for _ in 0..max_depth {
            if curr.ledger_seq <= 1 {
                break;
            }
            let p_hash = Hash256(curr.parent_hash);
            if p_hash.is_zero() {
                break;
            }
            let p_seq = curr.ledger_seq - 1;
            ancestors.insert(p_seq, p_hash);
            let Some(parent) = self.known_ledgers.get(&p_hash) else {
                break;
            };
            curr = parent;
        }

        Some(LedgerHistory::new(head.ledger_seq, *ledger_hash, ancestors))
    }

    /// Adds a verified [`SignedValidation`] at local time `now_s`, running freshness
    /// checks, `SeqEnforcer` Byzantine checks, and `LedgerTrie` updates.
    pub fn add(&mut self, now_s: u32, mut val: SignedValidation) -> ValStatus {
        val.trusted = self.trusted_unl.contains_key(&val.node_id);
        let node_id = val.node_id;
        let seq = val.ledger_seq;
        let ledger_hash = val.ledger_hash;

        let known_ledger_seq = self.known_ledgers.get(&ledger_hash).map(|h| h.ledger_seq);
        let tracked_at_seq = self
            .by_seq
            .get(&seq)
            .and_then(|m| m.get(&node_id))
            .map(|t| TrackedValidationMeta {
                ledger_seq: t.ledger_seq,
                ledger_hash: t.ledger_hash,
                signing_time: t.signing_time,
                cookie: t.cookie,
            });
        let old_current = self.current.get(&node_id).cloned();

        if let Err(status) = check_validation_pre_mutation(
            &self.parms,
            now_s,
            seq,
            ledger_hash,
            val.signing_time,
            val.seen_time,
            val.cookie,
            known_ledger_seq,
            self.seq_enforcers.get(&node_id),
            tracked_at_seq,
            old_current.as_ref().map(|o| o.signing_time),
        ) {
            return status;
        }

        // In sub-second mode where signing_time can repeat within the same second, enforce a
        // per-validator per-local-second validation cap (keyed on local `now_s`, not sender-
        // controlled `signing_time`) so a compromised UNL key cannot flood by_seq/by_ledger.
        if self.parms.allow_subsecond_validation_signing_time {
            let min_close_ms = self.parms.ledger_min_close_ms.max(100);
            let max_per_sec = ((1_000 / min_close_ms) as u32).saturating_add(4).max(6);
            let entry = self.per_sec_counts.entry(node_id).or_insert((now_s, 0));
            if entry.0 == now_s {
                if entry.1 >= max_per_sec {
                    return ValStatus::Stale;
                }
                entry.1 = entry.1.saturating_add(1);
            } else {
                *entry = (now_s, 1);
            }
        }

        const MAX_VALIDATION_BUCKETS: usize = 4_096;
        fn evict_oldest_bucket<K: Copy + Eq + std::hash::Hash + Ord, V>(
            buckets: &mut HashMap<K, HashMap<[u8; 20], V>>,
            last_access: &mut HashMap<K, u32>,
            key: K,
            live_keys_fn: impl FnOnce() -> HashSet<K>,
        ) {
            if !buckets.contains_key(&key) && buckets.len() >= MAX_VALIDATION_BUCKETS {
                // Protect buckets holding current validator tips or multi-validator votes; prefer
                // evicting the oldest single-validator non-tip bucket.
                let live_keys = live_keys_fn();
                if let Some(victim) = last_access
                    .iter()
                    .filter(|&(&k, _)| !live_keys.contains(&k))
                    .min_by_key(|&(&k, &t)| (buckets.get(&k).map_or(0, HashMap::len) > 1, t, k))
                    .map(|(&k, _)| k)
                {
                    buckets.remove(&victim);
                    last_access.remove(&victim);
                }
            }
        }

        evict_oldest_bucket(&mut self.by_seq, &mut self.by_seq_last_access, seq, || {
            self.current.values().map(|v| v.ledger_seq).collect()
        });
        let seq_map = self.by_seq.entry(seq).or_default();
        self.by_seq_last_access.insert(seq, now_s);
        seq_map.insert(node_id, val.clone());

        let enforcer = self.seq_enforcers.entry(node_id).or_default();
        let _ = enforcer.try_advance(now_s, seq, self.parms.validation_set_expires_s);

        evict_oldest_bucket(
            &mut self.by_ledger,
            &mut self.by_ledger_last_access,
            ledger_hash,
            || self.current.values().map(|v| v.ledger_hash).collect(),
        );
        self.by_ledger
            .entry(ledger_hash)
            .or_default()
            .insert(node_id, val.clone());
        self.by_ledger_last_access.insert(ledger_hash, now_s);

        self.current.insert(node_id, val.clone());
        if val.trusted {
            let old = old_current.map(|o| (o.ledger_seq, o.ledger_hash));
            self.insert_trie_for(node_id, seq, ledger_hash, old);
        }
        ValStatus::Current
    }

    fn insert_trie_for(
        &mut self,
        node_id: [u8; 20],
        new_seq: u32,
        new_hash: Hash256,
        old: Option<(u32, Hash256)>,
    ) {
        if let Some((old_seq, old_hash)) = old {
            self.remove_trie_for(node_id, old_seq, old_hash);
        }
        // Always clear any prior LedgerTrie support for `node_id` before re-inserting so
        // repeated `trust_changed` transitions can never leak phantom vote weight.
        if let Some(prev_history) = self.last_ledger.remove(&node_id) {
            self.trie.remove(&prev_history, 1);
        }

        let eligible = !self.negative_unl.contains(&node_id)
            && self.current.get(&node_id).is_some_and(|v| {
                v.trusted && v.is_full && v.ledger_seq == new_seq && v.ledger_hash == new_hash
            });
        if !eligible {
            return;
        }

        if let Some(history) = self.build_history(&new_hash) {
            if history.seq == new_seq {
                self.trie.insert(&history, 1);
                self.last_ledger.insert(node_id, history);
            }
        } else {
            self.acquiring
                .entry((new_seq, new_hash))
                .or_default()
                .insert(node_id);
        }
    }

    fn remove_trie_for(&mut self, node_id: [u8; 20], seq: u32, hash: Hash256) {
        if let Some(set) = self.acquiring.get_mut(&(seq, hash)) {
            set.remove(&node_id);
            if set.is_empty() {
                self.acquiring.remove(&(seq, hash));
            }
        }
        if let Some(history) = self.last_ledger.remove(&node_id) {
            self.trie.remove(&history, 1);
        }
    }

    /// Expires validation caches older than `validation_set_expires_s` outside `[keep_low, keep_high)`.
    pub fn expire(&mut self, now_s: u32, keep_low: Option<u32>, keep_high: Option<u32>) {
        let ttl = self.parms.validation_set_expires_s;
        let in_keep = |seq: u32| -> bool {
            match (keep_low, keep_high) {
                (Some(lo), Some(hi)) => seq >= lo && seq < hi,
                _ => false,
            }
        };

        // Prune `stale_current` BEFORE `known_ledgers` so trie removal has intact histories.
        let stale_current: Vec<([u8; 20], u32, Hash256, bool)> = self
            .current
            .iter()
            .filter_map(|(&node_id, val)| {
                if !is_current_validation(&self.parms, now_s, val.signing_time, val.seen_time) {
                    Some((node_id, val.ledger_seq, val.ledger_hash, val.trusted))
                } else {
                    None
                }
            })
            .collect();
        for (node_id, seq, hash, trusted) in stale_current {
            self.current.remove(&node_id);
            if trusted {
                self.remove_trie_for(node_id, seq, hash);
            } else {
                self.last_ledger.remove(&node_id);
            }
        }

        let expired_ledgers: Vec<Hash256> = self
            .by_ledger_last_access
            .iter()
            .filter_map(|(&hash, &last)| {
                let seq = self
                    .by_ledger
                    .get(&hash)
                    .and_then(|m| m.values().next())
                    .map_or(0, |v| v.ledger_seq);
                if now_s > last.saturating_add(ttl) && !in_keep(seq) {
                    Some(hash)
                } else {
                    None
                }
            })
            .collect();
        for hash in expired_ledgers {
            self.by_ledger.remove(&hash);
            self.by_ledger_last_access.remove(&hash);
            self.known_ledgers.remove(&hash);
        }
        if let Some(low) = keep_low {
            let retention_depth = u32::try_from(self.history_walk_limit()).unwrap_or(1_024);
            let known_floor = low.saturating_sub(retention_depth);
            self.known_ledgers
                .retain(|h, hdr| hdr.ledger_seq >= known_floor || self.by_ledger.contains_key(h));
        }

        let expired_seqs: Vec<u32> = self
            .by_seq_last_access
            .iter()
            .filter_map(|(&seq, &last)| {
                if now_s > last.saturating_add(ttl) && !in_keep(seq) {
                    Some(seq)
                } else {
                    None
                }
            })
            .collect();
        for seq in expired_seqs {
            self.by_seq.remove(&seq);
            self.by_seq_last_access.remove(&seq);
        }

        self.acquiring.retain(|&(seq, hash), peers| {
            peers.retain(|node_id| {
                self.current.get(node_id).is_some_and(|cur| {
                    cur.trusted
                        && cur.is_full
                        && !self.negative_unl.contains(node_id)
                        && cur.ledger_seq == seq
                        && cur.ledger_hash == hash
                })
            });
            !peers.is_empty()
        });
        self.last_ledger
            .retain(|node_id, _| self.current.contains_key(node_id));
        self.seq_enforcers.retain(|node_id, _| {
            self.current.contains_key(node_id) || self.trusted_unl.contains_key(node_id)
        });
        self.per_sec_counts.retain(|node_id, (ts, _)| {
            now_s.saturating_sub(*ts) <= ttl
                && (self.current.contains_key(node_id) || self.trusted_unl.contains_key(node_id))
        });
    }

    /// Returns voting validations for the exact ledger, excluding the Negative UNL.
    pub fn voting_validations<'a>(
        &'a self,
        ledger_hash: &Hash256,
        ledger_seq: u32,
    ) -> impl Iterator<Item = &'a SignedValidation> {
        self.by_ledger
            .get(ledger_hash)
            .into_iter()
            .flatten()
            .filter_map(move |(node_id, val)| {
                (val.ledger_seq == ledger_seq
                    && val.is_full
                    && self.is_trusted(node_id)
                    && !self.negative_unl.contains(node_id))
                .then_some(val)
            })
    }

    /// Returns the number of trusted **full** validations for `ledger_hash`
    /// (excluding Negative UNL validators).
    ///
    /// When `ledger_hash` is registered in `known_ledgers`, only validations whose
    /// `ledger_seq` matches the cryptographically committed `header.ledger_seq` are counted.
    /// Otherwise, counts are grouped by `ledger_seq` and the largest consistent group is returned.
    #[must_use]
    pub fn trusted_full_count(&self, ledger_hash: &Hash256) -> usize {
        self.trusted_peer_full_count(ledger_hash, None)
    }

    /// Returns the number of trusted **full** peer validations for `ledger_hash`,
    /// excluding `self_id` when provided.
    ///
    /// When `ledger_hash` is registered in `known_ledgers`, only validations whose
    /// `ledger_seq` matches the cryptographically committed `header.ledger_seq` are counted.
    /// Otherwise, counts are grouped by `ledger_seq` and the largest consistent group is returned.
    #[must_use]
    pub fn trusted_peer_full_count(
        &self,
        ledger_hash: &Hash256,
        self_id: Option<&[u8; 20]>,
    ) -> usize {
        let Some(map) = self.by_ledger.get(ledger_hash) else {
            return 0;
        };
        if let Some(expected_seq) = self.known_ledgers.get(ledger_hash).map(|h| h.ledger_seq) {
            return map
                .iter()
                .filter(|(node_id, val)| {
                    self_id.is_none_or(|sid| *node_id != sid)
                        && val.is_full
                        && val.ledger_seq == expected_seq
                        && self.trusted_unl.contains_key(*node_id)
                        && !self.negative_unl.contains(*node_id)
                })
                .count();
        }
        let mut counts_by_seq: HashMap<u32, usize> = HashMap::new();
        for (node_id, val) in map {
            if self_id.is_none_or(|sid| node_id != sid)
                && val.is_full
                && self.trusted_unl.contains_key(node_id)
                && !self.negative_unl.contains(node_id)
            {
                *counts_by_seq.entry(val.ledger_seq).or_insert(0) += 1;
            }
        }
        counts_by_seq.into_values().max().unwrap_or(0)
    }

    /// Returns `true` if `ledger_hash` has reached UNL quorum (`>= 80%`).
    #[must_use]
    pub fn is_quorum_met(&self, ledger_hash: &Hash256) -> bool {
        let q = self.quorum();
        q > 0 && self.trusted_full_count(ledger_hash) >= q
    }

    /// Returns the list of unknown `(seq, hash)` ledgers that trusted validators are
    /// currently validating (candidates for `AcquireLedger`).
    #[must_use]
    pub fn acquiring_ledgers(&self) -> Vec<(u32, Hash256, usize)> {
        self.acquiring
            .iter()
            .map(|(&(seq, hash), peers)| (seq, hash, peers.len()))
            .collect()
    }

    /// Determines the preferred working ledger `(seq, hash)` relative to `curr_lcl`,
    /// using [`LedgerTrie::get_preferred`] and `acquiring` validations (`rippled::Validations::getPreferred`).
    #[must_use]
    pub fn get_preferred(&self, curr_lcl: &LedgerHeader) -> Option<(u32, Hash256)> {
        let curr_hash = curr_lcl.hash256();
        let curr_history = self.build_history(&curr_hash).unwrap_or_else(|| {
            let mut m = BTreeMap::new();
            m.insert(0, Hash256::ZERO);
            if curr_lcl.ledger_seq > 1 && !Hash256(curr_lcl.parent_hash).is_zero() {
                m.insert(curr_lcl.ledger_seq - 1, Hash256(curr_lcl.parent_hash));
            }
            LedgerHistory::new(curr_lcl.ledger_seq, curr_hash, m)
        });

        let q = self.quorum();
        let acq_preempt = self
            .acquiring
            .iter()
            .filter_map(|(&(acq_seq, acq_hash), peers)| {
                let eligible_count = peers
                    .iter()
                    .filter(|node_id| {
                        !self.negative_unl.contains(*node_id)
                            && self.current.get(*node_id).is_some_and(|v| {
                                v.trusted
                                    && v.is_full
                                    && v.ledger_seq == acq_seq
                                    && v.ledger_hash == acq_hash
                            })
                    })
                    .count();
                (acq_hash != curr_hash
                    && q > 0
                    && eligible_count >= q
                    && (acq_seq == curr_lcl.ledger_seq
                        || acq_seq > curr_lcl.ledger_seq.saturating_add(1)))
                .then_some((acq_seq, acq_hash, eligible_count))
            })
            .max_by_key(|&(seq, hash, count)| (count, hash, seq))
            .map(|(seq, hash, _)| (seq, hash));

        // Only allow unacquired `acquiring` entries to preempt `curr_lcl` when UNL quorum
        // agrees on a same-sequence fork (`acq_seq == curr_seq`) or a ledger >= 2 ahead
        // (`acq_seq > curr_seq + 1`). Never preempt on unacquired `curr_seq + 1` (possible
        // direct child) or `< curr_seq`; wait for `on_ledger_acquired` -> `LedgerTrie`.
        if let Some((acq_seq, acq_hash)) = acq_preempt {
            return Some((acq_seq, acq_hash));
        }

        let preferred = self.trie.get_preferred(self.local_seq_enforcer.largest())?;
        if preferred.id.is_zero() {
            return Some((curr_lcl.ledger_seq, curr_hash));
        }

        // Stick with curr if we are the immediate parent of the preferred ledger
        if preferred.seq == curr_lcl.ledger_seq.saturating_add(1)
            && preferred.ancestor(curr_lcl.ledger_seq) == curr_hash
        {
            return Some((curr_lcl.ledger_seq, curr_hash));
        }

        if preferred.seq > curr_lcl.ledger_seq {
            return Some((preferred.seq, preferred.id));
        }

        if curr_history.ancestor_at(preferred.seq) != preferred.id {
            return Some((preferred.seq, preferred.id));
        }

        Some((curr_lcl.ledger_seq, curr_hash))
    }

    /// Determines the preferred last-closed ledger hash before starting a round
    /// (`rippled::Validations::getPreferredLCL`).
    #[must_use]
    pub fn get_preferred_lcl(
        &self,
        curr_lcl: &LedgerHeader,
        min_seq: u32,
        peer_counts: &HashMap<Hash256, u32>,
    ) -> Hash256 {
        if let Some((pref_seq, pref_hash)) = self.get_preferred(curr_lcl) {
            return if pref_seq >= min_seq {
                pref_hash
            } else {
                curr_lcl.hash256()
            };
        }
        peer_counts
            .iter()
            .max_by_key(|(hash, count)| (**count, **hash))
            .map_or_else(|| curr_lcl.hash256(), |(hash, _)| *hash)
    }

    /// Counts current trusted validators working on a descendant of `target_hash`
    /// (`rippled::Validations::getNodesAfter`).
    #[must_use]
    pub fn get_nodes_after(&self, working: &LedgerHeader, target_hash: &Hash256) -> usize {
        if working.hash256() == *target_hash {
            if let Some(history) = self.build_history(target_hash) {
                let trie_after = self
                    .trie
                    .branch_support(&history)
                    .saturating_sub(self.trie.tip_support(&history))
                    as usize;
                let direct_after = if target_hash.is_zero() {
                    0
                } else {
                    self.last_ledger
                        .values()
                        .filter(|hist| {
                            hist.seq > history.seq && hist.ancestor_at(history.seq) == *target_hash
                        })
                        .count()
                };
                return trie_after.max(direct_after);
            }
        }

        self.last_ledger
            .values()
            .filter(|hist| hist.seq > 0 && hist.ancestor_at(hist.seq - 1) == *target_hash)
            .count()
    }

    /// Counts `(online_laggards, offline_validators)` relative to `working_seq` among `trusted_keys`
    /// (`rippled::Validations::laggards`).
    #[must_use]
    pub fn laggards(
        &self,
        working_seq: u32,
        trusted_keys: &[[u8; 20]],
        now_s: u32,
    ) -> (usize, usize) {
        let mut laggards = 0usize;
        let mut offline = 0usize;
        for node_id in trusted_keys {
            match self.current.get(node_id) {
                Some(val)
                    if val
                        .seen_time
                        .saturating_add(self.parms.validation_freshness_s)
                        > now_s =>
                {
                    if val.ledger_seq < working_seq {
                        laggards += 1;
                    }
                }
                _ => {
                    offline += 1;
                }
            }
        }
        (laggards, offline)
    }

    /// Returns the number of trusted **full** validations recorded for `ledger_hash`
    /// (excluding Negative UNL validators), matching `rippled::RCLConsensus::Adaptor::proposersValidated`.
    #[must_use]
    pub fn proposers_validated(&self, ledger_hash: &Hash256) -> usize {
        self.trusted_full_count(ledger_hash)
    }

    /// Returns a reference to the current latest validation per node ID.
    #[must_use]
    pub const fn current_validations(&self) -> &HashMap<[u8; 20], SignedValidation> {
        &self.current
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn by_ledger_len(&self) -> usize {
        self.by_ledger.len()
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn by_seq_len(&self) -> usize {
        self.by_seq.len()
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn seq_enforcers_len(&self) -> usize {
        self.seq_enforcers.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_crypto::Seed;

    fn make_key(name: &str, kt: KeyType) -> (NodePublicKey, NodePrivateKey) {
        let seed = Seed::from_passphrase(name);
        seed.derive_node_keypair(kt).expect("derive keypair")
    }

    fn make_header(seq: u32, parent_hash: [u8; 32], close_time: u32) -> LedgerHeader {
        let mut h = LedgerHeader {
            ledger_seq: seq,
            drops: 100_000_000_000_000_000,
            parent_hash,
            tx_hash: [0u8; 32],
            account_hash: [seq as u8; 32],
            parent_close_time: close_time.saturating_sub(10),
            close_time,
            close_time_resolution: 10,
            close_flags: 0,
            hash: [0u8; 32],
            validated: false,
            accepted: false,
        };
        h.update_hash();
        h
    }

    #[test]
    fn validation_sign_deserialize_verify_and_tamper_rejection() {
        for kt in [KeyType::Secp256k1, KeyType::Ed25519] {
            let (pk, sk) = make_key(&format!("val-{kt:?}"), kt);
            let payload = ValidationPayload {
                ledger_seq: 42,
                ledger_hash: Hash256([0x33; 32]),
                signing_time: 700_000_000,
                is_full: true,
                consensus_hash: Some(Hash256([0x44; 32])),
                close_time: Some(700_000_000),
                cookie: Some(0xDEAD_BEEF_CAFE_BABEu64),
                validated_hash: Some(Hash256([0x55; 32])),
                load_fee: None,
                server_version: Some(2),
                base_fee_drops: Some(10),
                reserve_base_drops: Some(10_000_000),
                reserve_increment_drops: Some(2_000_000),
                amendments: None,
            };
            let signed = SignedValidation::build_and_sign(&payload, &pk, &sk).expect("sign");
            assert!(signed.is_full);
            assert_eq!(signed.node_id, pk.node_id());
            assert_eq!(signed.ledger_seq, 42);
            assert!(signed.verify().expect("verify"));

            let mut bytes = signed.to_bytes().to_vec();
            let parsed = SignedValidation::from_bytes(&bytes, 700_000_001).expect("parse");
            assert_eq!(parsed.ledger_hash, payload.ledger_hash);
            assert_eq!(parsed.consensus_hash, payload.consensus_hash);
            assert_eq!(parsed.cookie, 0xDEAD_BEEF_CAFE_BABEu64);

            // Corrupt trailing signature byte
            let last = bytes.len() - 1;
            bytes[last] ^= 0x01;
            assert!(SignedValidation::from_bytes(&bytes, 700_000_001).is_err());
        }
    }

    #[test]
    fn is_current_boundary_conditions() {
        let parms = ConsensusParms::default();
        let now = 1_000_000u32;
        assert!(is_current_validation(&parms, now, now, now));
        assert!(!is_current_validation(&parms, now, now - 180, now));
        assert!(is_current_validation(&parms, now, now - 179, now));
        assert!(!is_current_validation(&parms, now, now + 300, now));
        assert!(is_current_validation(&parms, now, now + 299, now));
        assert!(!is_current_validation(&parms, now, now, now + 180));
        assert!(is_current_validation(&parms, now, now, 0));
    }

    #[test]
    fn seq_enforcer_and_byzantine_conflict_detection() {
        let (pk, sk) = make_key("byzantine-node", KeyType::Secp256k1);
        let mut tracker = ValidationTracker::new(vec![pk], ConsensusParms::default());
        let now = 10_000u32;

        let v1 = SignedValidation::build_and_sign(
            &ValidationPayload {
                ledger_seq: 10,
                ledger_hash: Hash256([0x10; 32]),
                signing_time: now,
                is_full: true,
                consensus_hash: None,
                close_time: None,
                cookie: Some(1),
                validated_hash: None,
                load_fee: None,
                server_version: None,
                base_fee_drops: None,
                reserve_base_drops: None,
                reserve_increment_drops: None,
                amendments: None,
            },
            &pk,
            &sk,
        )
        .unwrap();
        assert_eq!(tracker.add(now, v1), ValStatus::Current);

        // Same seq, different ledger hash -> Conflicting
        let v_conflict = SignedValidation::build_and_sign(
            &ValidationPayload {
                ledger_seq: 10,
                ledger_hash: Hash256([0x11; 32]),
                signing_time: now,
                is_full: true,
                consensus_hash: None,
                close_time: None,
                cookie: Some(1),
                validated_hash: None,
                load_fee: None,
                server_version: None,
                base_fee_drops: None,
                reserve_base_drops: None,
                reserve_increment_drops: None,
                amendments: None,
            },
            &pk,
            &sk,
        )
        .unwrap();
        assert_eq!(tracker.add(now, v_conflict), ValStatus::Conflicting);

        // Same seq, same hash, same signTime, different cookie -> Multiple
        let v_multiple = SignedValidation::build_and_sign(
            &ValidationPayload {
                ledger_seq: 10,
                ledger_hash: Hash256([0x10; 32]),
                signing_time: now,
                is_full: true,
                consensus_hash: None,
                close_time: None,
                cookie: Some(2),
                validated_hash: None,
                load_fee: None,
                server_version: None,
                base_fee_drops: None,
                reserve_base_drops: None,
                reserve_increment_drops: None,
                amendments: None,
            },
            &pk,
            &sk,
        )
        .unwrap();
        assert_eq!(tracker.add(now, v_multiple), ValStatus::Multiple);

        // Lower seq -> BadSeq
        let v_bad_seq = SignedValidation::build_and_sign(
            &ValidationPayload {
                ledger_seq: 9,
                ledger_hash: Hash256([0x09; 32]),
                signing_time: now + 1,
                is_full: true,
                consensus_hash: None,
                close_time: None,
                cookie: Some(1),
                validated_hash: None,
                load_fee: None,
                server_version: None,
                base_fee_drops: None,
                reserve_base_drops: None,
                reserve_increment_drops: None,
                amendments: None,
            },
            &pk,
            &sk,
        )
        .unwrap();
        assert_eq!(tracker.add(now + 1, v_bad_seq), ValStatus::BadSeq);
    }

    #[test]
    fn quorum_and_preferred_fork_detection() {
        let keys: Vec<(NodePublicKey, NodePrivateKey)> = (0..5)
            .map(|i| make_key(&format!("unl-{i}"), KeyType::Secp256k1))
            .collect();
        let unl: Vec<NodePublicKey> = keys.iter().map(|(pk, _)| *pk).collect();
        let mut tracker = ValidationTracker::new(unl, ConsensusParms::default());
        assert_eq!(tracker.quorum(), 4);

        let genesis = make_header(1, [0u8; 32], 100);
        let l_fork = make_header(2, genesis.hash, 110);
        let l_main = make_header(2, genesis.hash, 120);
        tracker.register_ledger_header(genesis);
        tracker.register_ledger_header(l_fork.clone());
        // Intentionally do NOT register l_main yet to test acquiring-fork detection!

        let now = 200u32;
        for (idx, (pk, sk)) in keys.iter().take(4).enumerate() {
            let v = SignedValidation::build_and_sign(
                &ValidationPayload {
                    ledger_seq: 2,
                    ledger_hash: l_main.hash256(),
                    signing_time: now,
                    is_full: true,
                    consensus_hash: None,
                    close_time: Some(120),
                    cookie: Some(idx as u64),
                    validated_hash: None,
                    load_fee: None,
                    server_version: None,
                    base_fee_drops: None,
                    reserve_base_drops: None,
                    reserve_increment_drops: None,
                    amendments: None,
                },
                pk,
                sk,
            )
            .unwrap();
            assert_eq!(tracker.add(now, v), ValStatus::Current);
        }

        assert!(tracker.is_quorum_met(&l_main.hash256()));
        assert!(!tracker.is_quorum_met(&l_fork.hash256()));
        assert_eq!(tracker.get_preferred(&l_fork), Some((2, l_main.hash256())));

        // Registering l_main promotes acquiring validations into LedgerTrie
        tracker.register_ledger_header(l_main.clone());
        assert!(tracker.acquiring_ledgers().is_empty());
        assert_eq!(tracker.get_preferred(&l_fork), Some((2, l_main.hash256())));
    }

    fn make_payload(
        ledger_seq: u32,
        ledger_hash: Hash256,
        signing_time: u32,
        is_full: bool,
        cookie: u64,
    ) -> ValidationPayload {
        ValidationPayload {
            ledger_seq,
            ledger_hash,
            signing_time,
            is_full,
            consensus_hash: None,
            close_time: Some(signing_time),
            cookie: Some(cookie),
            validated_hash: None,
            load_fee: None,
            server_version: None,
            base_fee_drops: None,
            reserve_base_drops: None,
            reserve_increment_drops: None,
            amendments: None,
        }
    }

    #[test]
    fn tracker_past_seq_256_preserves_ancestry_nodes_after_and_preferred() {
        let keys: Vec<(NodePublicKey, NodePrivateKey)> = (0..3)
            .map(|i| make_key(&format!("deep-{i}"), KeyType::Secp256k1))
            .collect();
        let unl: Vec<NodePublicKey> = keys.iter().map(|(pk, _)| *pk).collect();
        let mut tracker = ValidationTracker::new(unl, ConsensusParms::default());

        let mut chain = Vec::with_capacity(305);
        let genesis = make_header(1, [0u8; 32], 100);
        tracker.register_ledger_header(genesis.clone());
        chain.push(genesis);

        for seq in 2..=305u32 {
            let prev = chain.last().unwrap();
            let h = make_header(seq, prev.hash, 100 + seq * 10);
            tracker.register_ledger_header(h.clone());
            chain.push(h);
        }

        let l300 = &chain[299];
        let l301 = &chain[300];
        assert_eq!(l300.ledger_seq, 300);
        assert_eq!(l301.ledger_seq, 301);

        let h300 = tracker.build_history(&l300.hash256()).unwrap();
        let h301 = tracker.build_history(&l301.hash256()).unwrap();
        assert_eq!(h300.min_seq(), 44);
        assert_eq!(h301.min_seq(), 45);
        assert_eq!(h300.mismatch(&h301), 301);

        let now = 5_000u32;
        let v0 = SignedValidation::build_and_sign(
            &make_payload(300, l300.hash256(), now, true, 1),
            &keys[0].0,
            &keys[0].1,
        )
        .unwrap();
        let v1 = SignedValidation::build_and_sign(
            &make_payload(301, l301.hash256(), now, true, 2),
            &keys[1].0,
            &keys[1].1,
        )
        .unwrap();
        assert_eq!(tracker.add(now, v0), ValStatus::Current);
        assert_eq!(tracker.add(now, v1), ValStatus::Current);

        assert_eq!(tracker.get_nodes_after(l300, &l300.hash256()), 1);
        assert_eq!(tracker.get_preferred(l300), Some((300, l300.hash256())));
    }

    #[test]
    fn build_and_sign_sets_seen_time_and_laggards_counts_self_online() {
        let keys: Vec<(NodePublicKey, NodePrivateKey)> = (0..5)
            .map(|i| make_key(&format!("seen-{i}"), KeyType::Secp256k1))
            .collect();
        let unl: Vec<NodePublicKey> = keys.iter().map(|(pk, _)| *pk).collect();
        let mut tracker = ValidationTracker::new(unl, ConsensusParms::default());
        let trusted_ids = tracker.trusted_node_ids();

        let now = 10_000u32;
        let l3_hash = Hash256([0x33; 32]);
        let l2_hash = Hash256([0x22; 32]);

        let self_val = SignedValidation::build_and_sign(
            &make_payload(3, l3_hash, now, true, 1),
            &keys[0].0,
            &keys[0].1,
        )
        .unwrap();
        assert_eq!(self_val.seen_time, now);
        assert_eq!(tracker.add(now, self_val), ValStatus::Current);

        for (idx, (pk, sk)) in keys.iter().enumerate().skip(1).take(3) {
            let v = SignedValidation::build_and_sign(
                &make_payload(3, l3_hash, now, true, idx as u64),
                pk,
                sk,
            )
            .unwrap();
            assert_eq!(tracker.add(now, v), ValStatus::Current);
        }

        // Peer 4 is online (fresh) but lagging at seq 2
        let lag_v = SignedValidation::build_and_sign(
            &make_payload(2, l2_hash, now, true, 4),
            &keys[4].0,
            &keys[4].1,
        )
        .unwrap();
        assert_eq!(tracker.add(now, lag_v), ValStatus::Current);

        assert_eq!(tracker.laggards(3, &trusted_ids, now + 5), (1, 0));
    }

    #[test]
    fn get_preferred_does_not_preempt_on_unacquired_child_or_older_seq() {
        let keys: Vec<(NodePublicKey, NodePrivateKey)> = (0..5)
            .map(|i| make_key(&format!("acq-guard-{i}"), KeyType::Secp256k1))
            .collect();
        let unl: Vec<NodePublicKey> = keys.iter().map(|(pk, _)| *pk).collect();

        let genesis = make_header(1, [0u8; 32], 100);
        let l2 = make_header(2, genesis.hash, 110);
        let l3_child = make_header(3, l2.hash, 120);
        let l3_fork = make_header(3, genesis.hash, 120);

        // Case A: 4/5 validate unacquired L3_child while curr_lcl = L2 -> must NOT preempt
        let mut tracker = ValidationTracker::new(unl.clone(), ConsensusParms::default());
        tracker.register_ledger_header(genesis.clone());
        tracker.register_ledger_header(l2.clone());
        let now = 200u32;
        for (idx, (pk, sk)) in keys.iter().take(4).enumerate() {
            let v = SignedValidation::build_and_sign(
                &make_payload(3, l3_child.hash256(), now, true, idx as u64),
                pk,
                sk,
            )
            .unwrap();
            assert_eq!(tracker.add(now, v), ValStatus::Current);
        }
        assert_eq!(tracker.get_preferred(&l2), None);

        // Once acquired, direct child still sticks with l2
        tracker.register_ledger_header(l3_child);
        assert_eq!(tracker.get_preferred(&l2), Some((2, l2.hash256())));

        // Case B: if acquired L3_fork is NOT a child of l2, it switches to L3_fork
        let mut tracker_fork = ValidationTracker::new(unl.clone(), ConsensusParms::default());
        tracker_fork.register_ledger_header(genesis);
        tracker_fork.register_ledger_header(l2.clone());
        for (idx, (pk, sk)) in keys.iter().take(4).enumerate() {
            let v = SignedValidation::build_and_sign(
                &make_payload(3, l3_fork.hash256(), now, true, idx as u64),
                pk,
                sk,
            )
            .unwrap();
            assert_eq!(tracker_fork.add(now, v), ValStatus::Current);
        }
        assert_eq!(tracker_fork.get_preferred(&l2), None);
        tracker_fork.register_ledger_header(l3_fork.clone());
        assert_eq!(
            tracker_fork.get_preferred(&l2),
            Some((3, l3_fork.hash256()))
        );

        // Case C: 4/5 validate unacquired older seq (1 < 2) -> must NOT switch backwards
        let mut tracker_old = ValidationTracker::new(unl, ConsensusParms::default());
        let h_old = Hash256([0x01; 32]);
        for (idx, (pk, sk)) in keys.iter().take(4).enumerate() {
            let v = SignedValidation::build_and_sign(
                &make_payload(1, h_old, now, true, idx as u64),
                pk,
                sk,
            )
            .unwrap();
            assert_eq!(tracker_old.add(now, v), ValStatus::Current);
        }
        assert_eq!(tracker_old.get_preferred(&l2), None);
    }

    #[test]
    fn expire_prunes_stale_current_trie_acquiring_and_proposers_validated_checks_full() {
        let keys: Vec<(NodePublicKey, NodePrivateKey)> = (0..3)
            .map(|i| make_key(&format!("exp-{i}"), KeyType::Secp256k1))
            .collect();
        let unl: Vec<NodePublicKey> = keys.iter().map(|(pk, _)| *pk).collect();
        let mut tracker = ValidationTracker::new(unl, ConsensusParms::default());

        let genesis = make_header(1, [0u8; 32], 100);
        let l2 = make_header(2, genesis.hash, 110);
        let l_unacq = Hash256([0xAA; 32]);
        tracker.register_ledger_header(genesis);
        tracker.register_ledger_header(l2.clone());

        let t0 = 1_000u32;
        // Node 0: full validation on acquired l2
        let v0 = SignedValidation::build_and_sign(
            &make_payload(2, l2.hash256(), t0, true, 1),
            &keys[0].0,
            &keys[0].1,
        )
        .unwrap();
        // Node 1: partial (is_full = false) validation on l2 -> must NOT count in proposers_validated
        let v1 = SignedValidation::build_and_sign(
            &make_payload(2, l2.hash256(), t0, false, 2),
            &keys[1].0,
            &keys[1].1,
        )
        .unwrap();
        // Node 2: full validation on unacquired ledger -> goes to acquiring
        let v2 = SignedValidation::build_and_sign(
            &make_payload(2, l_unacq, t0, true, 3),
            &keys[2].0,
            &keys[2].1,
        )
        .unwrap();

        assert_eq!(tracker.add(t0, v0), ValStatus::Current);
        assert_eq!(tracker.add(t0, v1), ValStatus::Current);
        assert_eq!(tracker.add(t0, v2), ValStatus::Current);

        assert_eq!(tracker.proposers_validated(&l2.hash256()), 1);
        assert_eq!(tracker.current_validations().len(), 3);
        assert_eq!(tracker.acquiring_ledgers().len(), 1);

        // Advance past validation_valid_early_s (180s): current, trie, acquiring, last_ledger expire
        tracker.expire(t0 + 200, None, None);
        assert!(tracker.current_validations().is_empty());
        assert!(tracker.acquiring_ledgers().is_empty());
        assert_eq!(tracker.get_nodes_after(&l2, &l2.hash256()), 0);

        // Advance past validation_set_expires_s (600s): by_ledger also expires
        tracker.expire(t0 + 601, None, None);
        assert_eq!(tracker.proposers_validated(&l2.hash256()), 0);
    }

    #[test]
    fn quorum_override_and_trusted_peer_full_count_exclude_self() {
        let keys: Vec<(NodePublicKey, NodePrivateKey)> = (0..4)
            .map(|i| make_key(&format!("qov-{i}"), KeyType::Secp256k1))
            .collect();
        let unl: Vec<NodePublicKey> = keys.iter().map(|(pk, _)| *pk).collect();
        let mut tracker = ValidationTracker::new(unl, ConsensusParms::default());
        assert_eq!(tracker.quorum(), 4);
        tracker.set_quorum_override(Some(3));
        assert_eq!(tracker.quorum(), 3);

        let l2 = make_header(2, [0u8; 32], 110);
        tracker.register_ledger_header(l2.clone());
        let l2_hash = l2.hash256();
        let t0 = 1_000u32;
        for (i, (pk, sk)) in keys.iter().take(3).enumerate() {
            let v = SignedValidation::build_and_sign(
                &make_payload(2, l2_hash, t0, true, (i + 1) as u64),
                pk,
                sk,
            )
            .unwrap();
            assert_eq!(tracker.add(t0, v), ValStatus::Current);
        }

        assert!(tracker.is_quorum_met(&l2_hash));
        let self_id = keys[0].0.node_id();
        assert_eq!(tracker.trusted_full_count(&l2_hash), 3);
        assert_eq!(tracker.trusted_peer_full_count(&l2_hash, Some(&self_id)), 2);
        assert_eq!(tracker.trusted_peer_full_count(&l2_hash, None), 3);
    }

    #[test]
    fn expire_cleans_trie_even_when_known_ledgers_expire_in_same_call() {
        let (pk, sk) = make_key("trie-exp-0", KeyType::Secp256k1);
        let mut tracker = ValidationTracker::new(vec![pk], ConsensusParms::default());
        let genesis = make_header(1, [0u8; 32], 100);
        let l2 = make_header(2, genesis.hash, 110);
        let l3 = make_header(3, l2.hash, 120);
        tracker.register_ledger_header(genesis);
        tracker.register_ledger_header(l2.clone());
        tracker.register_ledger_header(l3.clone());

        let t0 = 1_000u32;
        let v =
            SignedValidation::build_and_sign(&make_payload(3, l3.hash256(), t0, true, 1), &pk, &sk)
                .unwrap();
        assert_eq!(tracker.add(t0, v), ValStatus::Current);
        assert_eq!(tracker.get_preferred(&l2), Some((2, l2.hash256())));
        assert_eq!(tracker.get_nodes_after(&l2, &l2.hash256()), 1);

        // Single expire call past both validation_valid_early_s (180s) and validation_set_expires_s (600s)
        // must remove trie support using last_ledger before/despite known_ledgers eviction.
        tracker.expire(t0 + 700, None, None);
        assert!(tracker.current_validations().is_empty());
        assert_eq!(tracker.get_preferred(&l2), None);
        assert_eq!(tracker.get_nodes_after(&l2, &l2.hash256()), 0);
    }

    #[test]
    fn from_bytes_with_preverified_rejects_forged_when_false() {
        let (pk, sk) = make_key("preverify-val", KeyType::Secp256k1);
        let payload = make_payload(42, Hash256([0x55; 32]), 1_000, true, 7);
        let valid = SignedValidation::build_and_sign(&payload, &pk, &sk).unwrap();

        // Tamper with a signed field so the VAL\0 signature is forged.
        let mut forged_obj = valid.stobject.clone();
        forged_obj.set_u32(sf::LEDGER_SEQUENCE, 43).unwrap();
        let forged_bytes = serialize(&forged_obj).unwrap();

        // Unverified path (sig_preverified = false) must reject the forged signature.
        assert!(SignedValidation::from_bytes(&forged_bytes, 1_000).is_err());
        assert!(
            SignedValidation::from_bytes_with_preverified(&forged_bytes, 1_000, false).is_err()
        );

        // Valid bytes succeed on both paths.
        let parsed = SignedValidation::from_bytes_with_preverified(&valid.raw_bytes, 1_000, true)
            .expect("preverified valid validation should parse");
        assert_eq!(parsed.ledger_seq, 42);
        assert_eq!(parsed.signer_pub_key, pk);
    }

    #[test]
    fn partial_and_negative_unl_validations_never_enter_acquiring_or_preempt() {
        let keys: Vec<(NodePublicKey, NodePrivateKey)> = (0..5)
            .map(|i| make_key(&format!("m5-preempt-{i}"), KeyType::Secp256k1))
            .collect();
        let unl: Vec<NodePublicKey> = keys.iter().map(|(pk, _)| *pk).collect();
        let mut tracker = ValidationTracker::new(unl.clone(), ConsensusParms::default());
        assert_eq!(tracker.quorum(), 4);

        let genesis = make_header(1, [0u8; 32], 100);
        let l_curr = make_header(2, genesis.hash, 110);
        let l_unacq_fork = make_header(2, genesis.hash, 120);
        let l_known_fork = make_header(2, genesis.hash, 130);
        tracker.register_ledger_header(genesis.clone());
        tracker.register_ledger_header(l_curr.clone());

        let now = 300u32;
        // 4/5 partial (is_full = false) validations on an unacquired fork must NOT enter
        // `acquiring` or trigger `acq_preempt` in `get_preferred`.
        for (idx, (pk, sk)) in keys.iter().take(4).enumerate() {
            let v = SignedValidation::build_and_sign(
                &make_payload(2, l_unacq_fork.hash256(), now, false, idx as u64),
                pk,
                sk,
            )
            .unwrap();
            assert_eq!(tracker.add(now, v), ValStatus::Current);
        }
        assert!(tracker.acquiring_ledgers().is_empty());
        assert_eq!(tracker.get_preferred(&l_curr), None);

        // Partial validations on a known fork must also NOT enter `trie` or swing preference.
        let mut tracker_known = ValidationTracker::new(unl.clone(), ConsensusParms::default());
        tracker_known.register_ledger_header(genesis.clone());
        tracker_known.register_ledger_header(l_curr.clone());
        tracker_known.register_ledger_header(l_known_fork.clone());
        for (idx, (pk, sk)) in keys.iter().take(4).enumerate() {
            let v = SignedValidation::build_and_sign(
                &make_payload(2, l_known_fork.hash256(), now + 1, false, idx as u64),
                pk,
                sk,
            )
            .unwrap();
            assert_eq!(tracker_known.add(now + 1, v), ValStatus::Current);
        }
        assert_eq!(tracker_known.get_preferred(&l_curr), None);

        // Place keys[0] on Negative UNL: with explicit quorum override 3,
        // 2 active + 1 Negative-UNL must NOT enter `acquiring` or trigger preemption.
        let mut tracker_neg = ValidationTracker::new(unl, ConsensusParms::default());
        tracker_neg.register_ledger_header(genesis);
        tracker_neg.register_ledger_header(l_curr.clone());
        let mut neg = HashSet::new();
        neg.insert(keys[0].0.node_id());
        tracker_neg.set_negative_unl(neg);
        tracker_neg.set_quorum_override(Some(3));

        let l_unacq_fork2 = Hash256([0x77; 32]);
        for (idx, (pk, sk)) in keys.iter().take(3).enumerate() {
            let v = SignedValidation::build_and_sign(
                &make_payload(2, l_unacq_fork2, now + 2, true, idx as u64),
                pk,
                sk,
            )
            .unwrap();
            assert_eq!(tracker_neg.add(now + 2, v), ValStatus::Current);
        }
        assert_eq!(
            tracker_neg.acquiring_ledgers(),
            vec![(2, l_unacq_fork2, 2)],
            "Negative-UNL validator must not be stored in acquiring"
        );
        assert_eq!(
            tracker_neg.get_preferred(&l_curr),
            None,
            "Negative-UNL validation must not count toward acq_preempt"
        );

        // A 3rd active full validation DOES meet quorum = 3 and triggers preemption; then
        // moving keys[1] onto Negative UNL immediately withdraws preemption.
        let v3 = SignedValidation::build_and_sign(
            &make_payload(2, l_unacq_fork2, now + 2, true, 3),
            &keys[3].0,
            &keys[3].1,
        )
        .unwrap();
        assert_eq!(tracker_neg.add(now + 2, v3), ValStatus::Current);
        assert_eq!(tracker_neg.get_preferred(&l_curr), Some((2, l_unacq_fork2)));

        let mut neg2 = HashSet::new();
        neg2.insert(keys[0].0.node_id());
        neg2.insert(keys[1].0.node_id());
        tracker_neg.set_negative_unl(neg2);
        assert_eq!(tracker_neg.get_preferred(&l_curr), None);
    }

    #[test]
    fn partial_validation_after_full_removes_only_own_trie_support() {
        let keys: Vec<(NodePublicKey, NodePrivateKey)> = (0..2)
            .map(|i| make_key(&format!("m5-remove-{i}"), KeyType::Secp256k1))
            .collect();
        let unl: Vec<NodePublicKey> = keys.iter().map(|(pk, _)| *pk).collect();
        let mut tracker = ValidationTracker::new(unl, ConsensusParms::default());
        let genesis = make_header(1, [0u8; 32], 100);
        let l2 = make_header(2, genesis.hash, 110);
        let l3 = make_header(3, l2.hash, 120);
        let l4 = make_header(4, l3.hash, 130);
        let l5 = make_header(5, l4.hash, 140);
        tracker.register_ledger_header(genesis);
        tracker.register_ledger_header(l2.clone());
        tracker.register_ledger_header(l3.clone());
        tracker.register_ledger_header(l4.clone());
        tracker.register_ledger_header(l5.clone());

        let now = 500u32;
        // Both validators send full validation on l3.
        for (idx, (pk, sk)) in keys.iter().enumerate() {
            let v = SignedValidation::build_and_sign(
                &make_payload(3, l3.hash256(), now, true, idx as u64),
                pk,
                sk,
            )
            .unwrap();
            assert_eq!(tracker.add(now, v), ValStatus::Current);
        }
        assert_eq!(tracker.get_nodes_after(&l2, &l2.hash256()), 2);

        // Validator 1 switches to partial on l4, then partial on l5: validator 0's support
        // on l3 must remain intact (count == 1), never double-removed.
        let p1 = SignedValidation::build_and_sign(
            &make_payload(4, l4.hash256(), now + 1, false, 10),
            &keys[1].0,
            &keys[1].1,
        )
        .unwrap();
        assert_eq!(tracker.add(now + 1, p1), ValStatus::Current);
        assert_eq!(tracker.get_nodes_after(&l2, &l2.hash256()), 1);

        let p2 = SignedValidation::build_and_sign(
            &make_payload(5, l5.hash256(), now + 2, false, 11),
            &keys[1].0,
            &keys[1].1,
        )
        .unwrap();
        assert_eq!(tracker.add(now + 2, p2), ValStatus::Current);
        assert_eq!(tracker.get_nodes_after(&l2, &l2.hash256()), 1);
    }

    #[test]
    fn expire_prunes_stale_untrusted_seq_enforcers_and_quorum_rejects_mismatched_seq() {
        let trusted_keys: Vec<(NodePublicKey, NodePrivateKey)> = (0..3)
            .map(|i| make_key(&format!("trusted-q-{i}"), KeyType::Ed25519))
            .collect();
        let unl: Vec<NodePublicKey> = trusted_keys.iter().map(|(pk, _)| *pk).collect();
        let mut tracker = ValidationTracker::new(unl, ConsensusParms::default());
        let genesis = make_header(1, [0u8; 32], 100);
        let l2 = make_header(2, genesis.hash, 110);
        tracker.register_ledger_header(genesis);
        tracker.register_ledger_header(l2.clone());

        let now = 500u32;
        // 3 trusted validators send mismatched ledger_seq = 999 for known ledger l2 (seq = 2):
        // must be rejected as BadSeq before mutating tracker state.
        for (idx, (pk, sk)) in trusted_keys.iter().enumerate() {
            let v = SignedValidation::build_and_sign(
                &make_payload(999, l2.hash256(), now, true, idx as u64),
                pk,
                sk,
            )
            .unwrap();
            assert_eq!(tracker.add(now, v), ValStatus::BadSeq);
        }
        assert_eq!(tracker.trusted_full_count(&l2.hash256()), 0);
        assert!(!tracker.is_quorum_met(&l2.hash256()));

        // Valid seq-2 validations from the 3 trusted validators populate their seq_enforcers.
        for (idx, (pk, sk)) in trusted_keys.iter().enumerate() {
            let v = SignedValidation::build_and_sign(
                &make_payload(2, l2.hash256(), now, true, 50 + idx as u64),
                pk,
                sk,
            )
            .unwrap();
            assert_eq!(tracker.add(now, v), ValStatus::Current);
        }

        // Untrusted validations added directly to tracker must have their seq_enforcers pruned on expire.
        for i in 0..10 {
            let (upk, usk) = make_key(&format!("untrusted-prune-{i}"), KeyType::Ed25519);
            let v = SignedValidation::build_and_sign(
                &make_payload(2, l2.hash256(), now, true, 100 + i as u64),
                &upk,
                &usk,
            )
            .unwrap();
            assert_eq!(tracker.add(now, v), ValStatus::Current);
        }
        assert_eq!(tracker.seq_enforcers_len(), 13);

        // Expire after TTL: untrusted entries are pruned from current and seq_enforcers,
        // while trusted validators remain tracked.
        let after_ttl = now + ConsensusParms::default().validation_set_expires_s + 10;
        tracker.expire(after_ttl, None, None);
        assert!(tracker.current_validations().is_empty());
        assert_eq!(tracker.seq_enforcers_len(), 3);
    }

    #[test]
    fn rejects_oversized_and_unexpected_non_signing_field_validation() {
        let (pk, sk) = make_key("med02-val", KeyType::Ed25519);
        let base = SignedValidation::build_and_sign(
            &make_payload(10, Hash256([0x11; 32]), 500, true, 1),
            &pk,
            &sk,
        )
        .unwrap();

        // 1. Unexpected non-signing field (e.g., sfTxnSignature) injected after signing must be rejected
        //    even though the VAL\0 signature over signing fields still verifies.
        let mut bloated = base.stobject.clone();
        bloated.set_vl(sf::TXN_SIGNATURE, vec![0xAA; 64]).unwrap();
        let bloated_bytes = serialize(&bloated).unwrap();
        assert!(bloated_bytes.len() <= MAX_VALIDATION_WIRE_BYTES);
        let err = SignedValidation::from_bytes(&bloated_bytes, 500).unwrap_err();
        assert!(
            err.to_string().contains("unexpected non-signing field"),
            "unexpected error: {err}"
        );
        let err_obj = SignedValidation::from_stobject(bloated, 500).unwrap_err();
        assert!(
            err_obj.to_string().contains("unexpected non-signing field"),
            "unexpected error: {err_obj}"
        );

        // 2. Wire bytes exceeding MAX_VALIDATION_WIRE_BYTES must be rejected before deserialization.
        let mut oversized = base.to_bytes().to_vec();
        oversized.resize(MAX_VALIDATION_WIRE_BYTES + 1, 0u8);
        let err_big = SignedValidation::from_bytes(&oversized, 500).unwrap_err();
        assert!(
            err_big.to_string().contains("validation too large"),
            "unexpected error: {err_big}"
        );
    }

    #[test]
    fn mismatched_seq_for_known_ledger_rejected_and_does_not_move_trie_support() {
        let (pk, sk) = make_key("byz-seq-mismatch", KeyType::Ed25519);
        let mut tracker = ValidationTracker::new(vec![pk], ConsensusParms::default());

        let parent = make_header(99, [0u8; 32], 100);
        let l100_a = make_header(100, parent.hash, 110);
        let l100_b = make_header(100, parent.hash, 120);
        assert_ne!(l100_a.hash, l100_b.hash);
        tracker.register_ledger_header(parent);
        tracker.register_ledger_header(l100_a.clone());
        tracker.register_ledger_header(l100_b.clone());

        let now = 500u32;
        let v_a = SignedValidation::build_and_sign(
            &make_payload(100, l100_a.hash256(), now, true, 1),
            &pk,
            &sk,
        )
        .unwrap();
        assert_eq!(tracker.add(now, v_a), ValStatus::Current);

        let hist_a = tracker.build_history(&l100_a.hash256()).unwrap();
        let hist_b = tracker.build_history(&l100_b.hash256()).unwrap();
        assert_eq!(tracker.trie.branch_support(&hist_a), 1);
        assert_eq!(tracker.trie.branch_support(&hist_b), 0);

        // Byzantine validator signs seq=101 for known seq-100 fork l100_b.
        let v_forged = SignedValidation::build_and_sign(
            &make_payload(101, l100_b.hash256(), now + 1, true, 2),
            &pk,
            &sk,
        )
        .unwrap();
        assert_eq!(tracker.add(now + 1, v_forged), ValStatus::BadSeq);
        assert_eq!(tracker.trie.branch_support(&hist_a), 1);
        assert_eq!(tracker.trie.branch_support(&hist_b), 0);
    }

    #[test]
    fn validation_tracker_get_preferred_never_returns_zero_hash_on_truncated_spans() {
        let keys: Vec<(NodePublicKey, NodePrivateKey)> = (0..6)
            .map(|i| make_key(&format!("trunc-pref-{i}"), KeyType::Ed25519))
            .collect();
        let unl: Vec<NodePublicKey> = keys.iter().map(|(pk, _)| *pk).collect();
        let mut tracker = ValidationTracker::new(unl, ConsensusParms::default());

        // Chain 1..=100 for L_100
        let mut prev = [0u8; 32];
        let mut l100 = make_header(1, prev, 10);
        for s in 1..=100u32 {
            let h = make_header(s, prev, 10 + s);
            prev = h.hash;
            tracker.register_ledger_header(h.clone());
            l100 = h;
        }
        // Truncated L_102 (only 101..=102 known) and L_105 (only 104..=105 known)
        let l101 = make_header(101, [0xC0; 32], 201);
        let l102 = make_header(102, l101.hash, 202);
        let l104 = make_header(104, [0xD0; 32], 204);
        let l105 = make_header(105, l104.hash, 205);
        tracker.register_ledger_header(l101);
        tracker.register_ledger_header(l102.clone());
        tracker.register_ledger_header(l104);
        tracker.register_ledger_header(l105.clone());

        let now = 500u32;
        // 3 validators on L_105, 2 on L_100, 1 on L_102
        for (i, (pk, sk)) in keys.iter().enumerate().take(3) {
            let v = SignedValidation::build_and_sign(
                &make_payload(105, l105.hash256(), now, true, i as u64),
                pk,
                sk,
            )
            .unwrap();
            assert_eq!(tracker.add(now, v), ValStatus::Current);
        }
        for (i, (pk, sk)) in keys.iter().enumerate().take(5).skip(3) {
            let v = SignedValidation::build_and_sign(
                &make_payload(100, l100.hash256(), now, true, i as u64),
                pk,
                sk,
            )
            .unwrap();
            assert_eq!(tracker.add(now, v), ValStatus::Current);
        }
        let v5 = SignedValidation::build_and_sign(
            &make_payload(102, l102.hash256(), now, true, 5),
            &keys[5].0,
            &keys[5].1,
        )
        .unwrap();
        assert_eq!(tracker.add(now, v5), ValStatus::Current);

        if let Some((_, pref_hash)) = tracker.get_preferred(&l100) {
            assert!(
                !pref_hash.is_zero(),
                "ValidationTracker::get_preferred must never return Hash256::ZERO"
            );
        }
    }

    #[test]
    fn subsecond_signing_time_allows_same_second_advancing_seq_without_drift() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("subsec-st-{i}"), KeyType::Secp256k1))
            .collect();
        let unl: Vec<_> = keys.iter().map(|(pk, _)| *pk).collect();
        let parms = ConsensusParms {
            allow_subsecond_validation_signing_time: true,
            ..ConsensusParms::rippled_modern()
        };
        let mut tracker = ValidationTracker::new(unl, parms);

        let mut prev_hash = [1u8; 32];
        let now_s = 10_000u32;
        // Simulate 600 ledgers (~210s at 350ms/block) — 3 ledgers per wall-clock second.
        // Without `allow_subsecond_validation_signing_time`, sign_time would exceed now + 300s.
        for offset in 0..600u32 {
            let seq = 2 + offset;
            let wall_s = now_s + (offset / 3);
            let hdr = make_header(seq, prev_hash, wall_s);
            let h = hdr.hash256();
            prev_hash = hdr.hash;
            tracker.register_ledger_header(hdr);
            for (i, (pk, sk)) in keys.iter().enumerate() {
                let v = SignedValidation::build_and_sign(
                    &make_payload(seq, h, wall_s, true, i as u64),
                    pk,
                    sk,
                )
                .unwrap();
                assert_eq!(
                    tracker.add(wall_s, v),
                    ValStatus::Current,
                    "seq={seq} validator={i} should remain Current with same-second signing_time"
                );
            }
            assert!(tracker.trusted_full_count(&h) >= tracker.quorum());
        }

        // Regressing signing_time must still be rejected as Stale.
        let hdr_regress = make_header(602, prev_hash, now_s + 200);
        let h_regress = hdr_regress.hash256();
        tracker.register_ledger_header(hdr_regress);
        let v_regress = SignedValidation::build_and_sign(
            &make_payload(602, h_regress, now_s + 100, true, 0),
            &keys[0].0,
            &keys[0].1,
        )
        .unwrap();
        assert_eq!(tracker.add(now_s + 200, v_regress), ValStatus::Stale);

        // Duplicate/conflicting seq must still be rejected by SeqEnforcer.
        let v_dup = SignedValidation::build_and_sign(
            &make_payload(601, Hash256([0xAA; 32]), now_s + 200, true, 0),
            &keys[0].0,
            &keys[0].1,
        )
        .unwrap();
        assert_eq!(tracker.add(now_s + 200, v_dup), ValStatus::Conflicting);
    }

    #[test]
    fn subsecond_validation_tracker_preserves_linear_chain_past_256_ledgers() {
        let keys: Vec<_> = (0..5)
            .map(|i| make_key(&format!("subsec-depth-{i}"), KeyType::Secp256k1))
            .collect();
        let unl: Vec<_> = keys.iter().map(|(pk, _)| *pk).collect();
        let mut parms = ConsensusParms::rippled_modern();
        parms.ledger_min_close_ms = 175;
        parms.ledger_idle_interval_ms = 200;
        parms.ledger_min_consensus_ms = 175;
        parms.allow_subsecond_validation_signing_time = true;
        assert!(parms.is_subsecond());

        let mut tracker = ValidationTracker::new(unl, parms);

        let mut headers = Vec::new();
        let mut prev_hash = [0x10u8; 32];
        for seq in 1_000..=1_258u32 {
            let hdr = make_header(seq, prev_hash, 10_000 + ((seq - 1_000) / 3));
            prev_hash = hdr.hash;
            tracker.register_ledger_header(hdr.clone());
            headers.push(hdr);
        }
        let l1000 = &headers[0];
        let l1256 = &headers[256];
        let l1258 = &headers[258];

        // 1 offline validator still-current at seq 1000 (t = 10_000),
        // 1 at 1256 (t = 10_090), and 3 at 1258 (t = 10_090).
        let v0 = SignedValidation::build_and_sign(
            &make_payload(1_000, l1000.hash256(), 10_000, true, 0),
            &keys[0].0,
            &keys[0].1,
        )
        .unwrap();
        assert_eq!(tracker.add(10_000, v0), ValStatus::Current);

        let v1 = SignedValidation::build_and_sign(
            &make_payload(1_256, l1256.hash256(), 10_090, true, 1),
            &keys[1].0,
            &keys[1].1,
        )
        .unwrap();
        assert_eq!(tracker.add(10_090, v1), ValStatus::Current);

        for (i, (pk, sk)) in keys.iter().enumerate().skip(2) {
            let v = SignedValidation::build_and_sign(
                &make_payload(1_258, l1258.hash256(), 10_090, true, i as u64),
                pk,
                sk,
            )
            .unwrap();
            assert_eq!(tracker.add(10_090, v), ValStatus::Current);
        }

        assert_eq!(tracker.get_nodes_after(l1256, &l1256.hash256()), 3);
        assert_eq!(tracker.get_preferred(l1256), Some((1_258, l1258.hash256())));

        // Expiring at seq 1258 must retain ancestors back to 1000 in sub-second mode.
        tracker.expire(10_090, Some(1_258), Some(1_259));
        assert!(tracker.has_ledger(&l1000.hash256()));
    }
}
