//! Pure-Rust, zero-trust XRP Ledger light-client verifier.
//!
//! Verifies:
//! 1. Signed UNL publisher manifests (`MNF\0`), UNL blob signatures, and validator manifests.
//! 2. Live `STValidation` signatures (`VAL\0`, secp256k1 & Ed25519) and 80% UNL quorum.
//! 3. Canonical 118-byte `LedgerHeader` `LWR\0` hashes and `parent_hash` chain linkage.
//! 4. 16-way SHAMap Merkle inclusion & exclusion proofs against `header.account_hash`.

pub mod pay;

use std::collections::{HashMap, HashSet, VecDeque};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use xrpl_codec::{
    deserialize_with_options, read_vl, serialize_for_signing, sf, stobject_to_json,
    verify_validation_signature, STAmount, STObject, VF_FULL_VALIDATION,
};
use xrpl_crypto::{sha512_half_chunks, AccountId, HashPrefix, NodePublicKey};
use xrpl_shamap::{
    LedgerHeader, SHAMapKind, SHAMapProof, SHAMapProofOutcome, LEDGER_HEADER_HASHED_LEN,
    LEDGER_HEADER_RAW_LEN,
};

const MAX_MANIFEST: usize = 4096;
const MAX_VALIDATION_BYTES: usize = 2048;
const MAX_PROPOSAL_BYTES: usize = 1024;
const MAX_UNVALIDATED_HEADERS: usize = 64;
const REPLAY_FLOOR_WINDOW: u32 = 256;
/// Maximum allowed clock skew (in seconds) between a validation's `SigningTime` and local wall time.
pub const MAX_VALIDATION_CLOCK_SKEW_SECS: u32 = 300;
const RIPPLE_EPOCH_OFFSET: u64 = 946_684_800;
const QUORUM_DEN: usize = 5;

#[cfg(not(target_arch = "wasm32"))]
fn system_ripple_epoch_now() -> u32 {
    let unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    unix.saturating_sub(RIPPLE_EPOCH_OFFSET)
        .min(u64::from(u32::MAX)) as u32
}

/// Ripple mainnet UNL publisher URL (`vl.ripple.com`).
pub const MAINNET_UNL_URL: &str = "https://vl.ripple.com";
/// Pinned Ripple mainnet UNL publisher master key (hex).
pub const MAINNET_PUBLISHER_KEY: &str =
    "ED2677ABFFD1B33AC6FBC3062B71F1E8397C1505E1C42C64D11AD1B28FF73F4734";
/// Default mainnet peer hubs.
pub const MAINNET_PEERS: &[&str] = &["r.ripple.com:51235", "s1.ripple.com:51235"];

/// Ripple testnet UNL publisher URL (`vl.altnet.rippletest.net`).
pub const TESTNET_UNL_URL: &str = "https://vl.altnet.rippletest.net";
/// Pinned Ripple testnet UNL publisher master key (hex).
pub const TESTNET_PUBLISHER_KEY: &str =
    "ED264807102805220DA0F312E71FC2C69E1552C9C5790F6C25E3729DEB573D5860";
/// Default testnet peer hub.
pub const TESTNET_PEERS: &[&str] = &["s.altnet.rippletest.net:51235"];

/// Ripple devnet UNL publisher URL (`vl.devnet.rippletest.net`).
pub const DEVNET_UNL_URL: &str = "https://vl.devnet.rippletest.net";
/// Pinned Ripple devnet UNL publisher master key (hex).
pub const DEVNET_PUBLISHER_KEY: &str =
    "EDBB54B0D9AEE071BB37784AF5A9E7CC49AC7A0EFCE868C54532BCB966B9CFC13B";
/// Default devnet peer hub.
pub const DEVNET_PEERS: &[&str] = &["s.devnet.rippletest.net:51235"];

/// Error returned by [`LightVerifier`] operations.
#[derive(Debug, Error)]
pub enum LightError {
    /// Invalid hex or Base58 input.
    #[error("invalid encoding: {0}")]
    Encoding(String),
    /// Invalid or tampered UNL, manifest, validation, header, or SHAMap proof.
    #[error("verification failed: {0}")]
    Verification(String),
    /// Missing state required to complete verification (e.g. header not yet received).
    #[error("not ready: {0}")]
    NotReady(String),
    /// Proof verification attempted against a ledger hash without >= 80% UNL quorum.
    #[error("ledger {} has not reached 80% UNL quorum", hex::encode(.0))]
    LedgerNotQuorumValidated([u8; 32]),
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Manifest {
    master: NodePublicKey,
    sequence: u32,
    signing: Option<NodePublicKey>,
}

impl Manifest {
    fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() > MAX_MANIFEST {
            return None;
        }
        let obj = deserialize_with_options(raw, true).ok()?;
        for (f, _) in obj.iter() {
            if !f.is_signing && *f != sf::SIGNATURE && *f != sf::MASTER_SIGNATURE {
                return None;
            }
        }
        let master = NodePublicKey::from_slice(obj.get_vl(&sf::PUBLIC_KEY)?).ok()?;
        let sequence = obj.get_u32(&sf::SEQUENCE)?;
        let payload = serialize_for_signing(&obj).ok()?;
        if !master.verify_prefixed(
            HashPrefix::Manifest,
            &[&payload],
            obj.get_vl(&sf::MASTER_SIGNATURE)?,
        ) {
            return None;
        }
        let signing = if sequence == u32::MAX {
            if obj.get_vl(&sf::SIGNING_PUB_KEY).is_some() || obj.get_vl(&sf::SIGNATURE).is_some() {
                return None;
            }
            None
        } else {
            let key = NodePublicKey::from_slice(obj.get_vl(&sf::SIGNING_PUB_KEY)?).ok()?;
            if !key.verify_prefixed(
                HashPrefix::Manifest,
                &[&payload],
                obj.get_vl(&sf::SIGNATURE)?,
            ) {
                return None;
            }
            Some(key)
        };
        Some(Self {
            master,
            sequence,
            signing,
        })
    }

    fn from_base64(raw: &str) -> Option<Self> {
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(raw.trim())
            .ok()?;
        Self::decode(&bytes)
    }
}

#[derive(Deserialize)]
struct SignedBlob {
    blob: String,
    signature: String,
    manifest: Option<String>,
}

#[derive(Deserialize)]
struct UnlEnvelope {
    version: u32,
    manifest: String,
    blob: Option<String>,
    signature: Option<String>,
    blobs_v2: Option<Vec<SignedBlob>>,
}

#[derive(Deserialize)]
struct UnlList {
    sequence: u32,
    #[serde(default)]
    effective: u32,
    expiration: u32,
    validators: Vec<UnlValidator>,
}

#[derive(Deserialize)]
struct UnlValidator {
    validation_public_key: String,
    manifest: Option<String>,
}

/// Summary of a cryptographically verified UNL.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UnlSummary {
    /// UNL sequence number.
    pub sequence: u32,
    /// Ripple-epoch expiration timestamp.
    pub expiration: u32,
    /// Number of validators on the verified UNL.
    pub validator_count: usize,
    /// Minimum unique UNL validations required for 80% quorum.
    pub quorum_required: usize,
    /// Number of validator manifests verified from the UNL.
    pub manifests_verified: usize,
}

/// Result of verifying a raw `STValidation`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ValidationResult {
    /// Whether the `VAL\0` cryptographic signature is valid.
    pub valid_sig: bool,
    /// Whether the signing key maps to a validator on the verified UNL.
    pub on_unl: bool,
    /// Hex-encoded 32-byte ledger hash.
    pub ledger_hash: String,
    /// Raw 32-byte ledger hash (cached for zero-allocation hot paths; use [`Self::ledger_hash_bytes`]).
    #[serde(skip)]
    ledger_hash_bytes: Option<[u8; 32]>,
    /// Ledger sequence number.
    pub ledger_seq: u32,
    /// Hex-encoded 33-byte validator master public key.
    pub validator_master: String,
    /// Hex-encoded 33-byte ephemeral signing key.
    pub signing_key: String,
    /// Unique verified UNL signatures seen for this ledger hash so far.
    pub quorum_count: usize,
    /// Required UNL signatures for 80% quorum.
    pub quorum_required: usize,
    /// Whether this ledger hash has reached >= 80% UNL quorum.
    pub quorum_met: bool,
    /// Cumulative count of cryptographically verified signatures in this session.
    pub total_verified_sigs: u64,
}

impl ValidationResult {
    /// Returns the raw 32-byte ledger hash, avoiding hex decoding on freshly verified results
    /// while remaining consistent if the struct was deserialized from JSON.
    #[must_use]
    pub fn ledger_hash_bytes(&self) -> Option<[u8; 32]> {
        self.ledger_hash_bytes.or_else(|| {
            hex::decode(&self.ledger_hash)
                .ok()
                .and_then(|b| <[u8; 32]>::try_from(b).ok())
        })
    }
}

/// Result of verifying a canonical `LedgerHeader`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeaderResult {
    /// Ledger sequence number.
    pub ledger_seq: u32,
    /// Recomputed canonical `LWR\0` ledger hash (hex).
    pub hash: String,
    /// Parent ledger hash (hex).
    pub parent_hash: String,
    /// Account-state SHAMap root hash (hex).
    pub account_hash: String,
    /// Transaction SHAMap root hash (hex).
    pub tx_hash: String,
    /// Total existing XRP drops as a decimal string.
    pub drops: String,
    /// Ripple-epoch close time.
    pub close_time: u32,
    /// Whether this ledger hash has reached >= 80% UNL quorum.
    pub quorum_validated: bool,
    /// Whether `parent_hash` matches a previously verified header.
    pub parent_linked: bool,
}

/// Result of verifying an `AccountRoot` SHAMap Merkle proof.
/// JSON-serializable summary of a verified multi-leaf `DirectoryNode` + child SLE proof
/// (cryptographically proves `account_lines`, `account_objects`, `account_offers`,
/// `account_channels`, `account_currencies`, `gateway_balances`, and `book_offers`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DirectoryProofResult {
    pub verified: bool,
    pub quorum_validated: bool,
    /// `true` iff every keylet listed in the proven `DirectoryNode.Indexes` was proven.
    pub complete: bool,
    pub directory_keylet: String,
    pub ledger_seq: u32,
    pub ledger_hash: String,
    pub account_hash: String,
    pub expected_count: usize,
    pub proven_count: usize,
    pub index_next: Option<u64>,
    pub index_previous: Option<u64>,
    pub items: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AccountProofResult {
    /// Always `true` when returned (`Err` on tampered/invalid proof).
    pub verified: bool,
    /// Whether the ledger header's hash reached >= 80% UNL quorum.
    pub quorum_validated: bool,
    /// `true` for inclusion proof, `false` for cryptographic exclusion proof.
    pub included: bool,
    /// Classic `r...` XRPL address.
    pub address: String,
    /// Derived 32-byte `AccountRoot` SHAMap keylet (hex).
    pub keylet: String,
    /// Ledger sequence number.
    pub ledger_seq: u32,
    /// Verified ledger hash (hex).
    pub ledger_hash: String,
    /// Verified `account_hash` SHAMap root (hex).
    pub account_hash: String,
    /// Number of SHAMap nodes hashed along the proof path.
    pub path_depth: usize,
    /// Verified XRP balance in drops (decimal string), if funded.
    pub balance_drops: Option<String>,
    /// Verified XRP balance formatted in XRP, if funded.
    pub balance_xrp: Option<String>,
    /// Verified account `Sequence`, if funded.
    pub sequence: Option<u32>,
    /// Verified account `OwnerCount`, if funded.
    pub owner_count: Option<u32>,
    /// Verified account `Flags`, if funded.
    pub flags: Option<u32>,
}

/// Result of verifying an arbitrary state `SHAMap` entry proof.
#[derive(Debug, Clone)]
pub struct StateEntryProof {
    /// Verified ledger header.
    pub header: LedgerHeader,
    /// Whether the header has reached >= 80% UNL quorum.
    pub quorum_validated: bool,
    /// Decoded `STObject` if included, or `None` if proven excluded.
    pub entry: Option<STObject>,
    /// Raw canonical SLE bytes if included, or `None` if proven excluded.
    pub raw_sle: Option<Vec<u8>>,
    /// Number of SHAMap nodes hashed along the proof path.
    pub path_depth: usize,
}

/// JSON-serializable summary of verifying an arbitrary state `SHAMap` entry proof (for WASM/SDK).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StateProofSummary {
    /// Always `true` when returned (`Err` on tampered/invalid proof).
    pub verified: bool,
    /// Whether the ledger header's hash reached >= 80% UNL quorum.
    pub quorum_validated: bool,
    /// `true` for inclusion proof, `false` for cryptographic exclusion proof.
    pub included: bool,
    /// Alias of `included` for JS/SDK consumers.
    pub exists: bool,
    /// Verified 32-byte SHAMap state key (hex).
    pub key: String,
    /// Ledger sequence number.
    pub ledger_seq: u32,
    /// Verified ledger hash (hex).
    pub ledger_hash: String,
    /// Verified `account_hash` SHAMap root (hex).
    pub account_hash: String,
    /// Ripple-epoch close time of the verified header.
    pub close_time: u32,
    /// Number of SHAMap nodes hashed along the proof path.
    pub path_depth: usize,
    /// Decoded SLE JSON object if included, or `None` if proven excluded.
    pub entry: Option<serde_json::Value>,
    /// Raw canonical SLE hex if included, or `None` if proven excluded.
    pub raw_sle_hex: Option<String>,
}

/// Verified transaction + metadata SHAMap proof against `header.tx_hash`.
#[derive(Debug, Clone)]
pub struct TxEntryProof {
    /// Verified ledger header.
    pub header: LedgerHeader,
    /// Whether the header has reached >= 80% UNL quorum.
    pub quorum_validated: bool,
    /// Decoded transaction `STObject` if included, or `None` if proven excluded.
    pub tx: Option<STObject>,
    /// Decoded `TransactionMetaData` `STObject` if included.
    pub meta: Option<STObject>,
    /// Raw canonical transaction bytes if included.
    pub raw_tx: Option<Vec<u8>>,
    /// Raw canonical metadata bytes if included.
    pub raw_meta: Option<Vec<u8>>,
    /// Number of SHAMap nodes hashed along the proof path.
    pub path_depth: usize,
}

const fn default_true() -> bool {
    true
}

/// JSON-serializable summary of a verified SHAMap transaction proof.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxProofSummary {
    pub tx_hash: String,
    pub ledger_seq: u32,
    pub ledger_hash: String,
    pub transaction_hash: String,
    pub close_time: u32,
    pub quorum_validated: bool,
    #[serde(default = "default_true")]
    pub verified: bool,
    pub included: bool,
    #[serde(default)]
    pub exists: bool,
    pub path_depth: usize,
    pub tx_type: Option<String>,
    pub account: Option<String>,
    pub tx_result: Option<String>,
    pub tx_succeeded: bool,
    pub delivered_amount: Option<serde_json::Value>,
    pub tx_json: Option<serde_json::Value>,
    pub meta_json: Option<serde_json::Value>,
}

/// Result of locally verifying a live `TMProposeSet` (`PRP\0`) consensus proposal.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProposalResult {
    /// Whether the cryptographic `PRP\0` signature verified.
    pub valid_sig: bool,
    /// Whether the signer's master key is in the verified UNL.
    pub in_unl: bool,
    /// Resolved master public key (Base58 `nH...`/`n9...`), if valid.
    pub master_key: Option<String>,
    /// Proposal round sequence number (`0` = initial, `1+` = avalanche updates).
    pub propose_seq: u32,
    /// Proposed close time (Ripple epoch seconds).
    pub close_time: u32,
    /// Parent ledger hash (uppercase hex).
    pub previous_ledger: String,
    /// Candidate transaction-set hash proposed by this validator (uppercase hex).
    pub tx_set_hash: String,
    /// Leading (most-supported) candidate `tx_set` hash in this round (uppercase hex).
    pub leading_tx_set: String,
    /// Number of distinct UNL validators currently proposing `leading_tx_set`.
    pub leading_proposers: usize,
    /// Total distinct UNL validators observed proposing for `previous_ledger`.
    pub total_proposers: usize,
    /// Distinct candidate `tx_set` hashes currently proposed in this round (`> 1` indicates dispute).
    pub competing_sets: usize,
    /// UNL quorum threshold (`ceil(0.8 * unl_count)`).
    pub quorum_required: usize,
    /// Whether `leading_proposers >= quorum_required`.
    pub converged: bool,
    /// Cumulative verified `PRP\0` proposals in this session.
    pub total_verified_proposals: u64,
}

/// Computes the minimum unique UNL validations required for 80% BFT quorum (`ceil(4n/5)`),
/// returning `0` when `n == 0`. Overflow-free for all `n: usize` via `n - n / 5`.
#[must_use]
pub const fn quorum_required(n: usize) -> usize {
    n - (n / QUORUM_DEN)
}

/// Returns `true` iff a UNL window is active at `now` (not revoked, `now != 0` whenever
/// either endpoint is present, and `now` lies within the half-open `[effective, expiration)` window).
#[must_use]
pub fn unl_window_is_active(
    revoked: bool,
    effective: Option<u32>,
    expiration: Option<u32>,
    now: u32,
) -> bool {
    if revoked {
        return false;
    }
    if (expiration.is_some() || effective.is_some()) && now == 0 {
        return false;
    }
    if effective.is_some_and(|eff| now < eff) {
        return false;
    }
    if expiration.is_some_and(|exp| now >= exp) {
        return false;
    }
    true
}

/// Validates proposal wire field lengths (`node_pub_key` <= `u8::MAX`, `signature` <= `u16::MAX`,
/// and total wire length `75 + pk_len + sig_len <= MAX_PROPOSAL_BYTES`), returning the exact
/// total encoded frame length in bytes.
pub fn validate_proposal_wire_lengths(pk_len: usize, sig_len: usize) -> Result<usize, LightError> {
    if u8::try_from(pk_len).is_err() {
        return Err(LightError::Encoding(format!(
            "proposal node_pub_key length {pk_len} exceeds u8::MAX ({})",
            u8::MAX
        )));
    }
    if u16::try_from(sig_len).is_err() {
        return Err(LightError::Encoding(format!(
            "proposal signature length {sig_len} exceeds u16::MAX ({})",
            u16::MAX
        )));
    }
    let total_len = 75usize
        .checked_add(pk_len)
        .and_then(|n| n.checked_add(sig_len))
        .ok_or_else(|| LightError::Encoding("proposal wire length overflow".to_owned()))?;
    if total_len > MAX_PROPOSAL_BYTES {
        return Err(LightError::Encoding(format!(
            "proposal wire length {total_len} exceeds {MAX_PROPOSAL_BYTES}-byte limit"
        )));
    }
    Ok(total_len)
}

/// Packs `TMProposeSet` fields into the compact binary wire format used by frame tag `0x04`,
/// rejecting oversized public keys, oversized signatures, or frames exceeding `MAX_PROPOSAL_BYTES`.
pub fn try_pack_proposal_wire(
    propose_seq: u32,
    close_time: u32,
    previous_ledger: &[u8; 32],
    current_tx_hash: &[u8; 32],
    node_pub_key: &[u8],
    signature: &[u8],
) -> Result<Vec<u8>, LightError> {
    let total_len = validate_proposal_wire_lengths(node_pub_key.len(), signature.len())?;
    let pk_len = node_pub_key.len() as u8;
    let sig_len = signature.len() as u16;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&propose_seq.to_be_bytes());
    out.extend_from_slice(&close_time.to_be_bytes());
    out.extend_from_slice(previous_ledger);
    out.extend_from_slice(current_tx_hash);
    out.push(pk_len);
    out.extend_from_slice(node_pub_key);
    out.extend_from_slice(&sig_len.to_be_bytes());
    out.extend_from_slice(signature);
    Ok(out)
}

/// Packs `TMProposeSet` fields into the compact binary wire format used by frame tag `0x04`.
///
/// # Panics
///
/// Panics if `node_pub_key` exceeds `u8::MAX`, `signature` exceeds `u16::MAX`, or the
/// resulting frame exceeds `MAX_PROPOSAL_BYTES`. Prefer [`try_pack_proposal_wire`] for
/// untrusted peer input.
#[must_use]
pub fn pack_proposal_wire(
    propose_seq: u32,
    close_time: u32,
    previous_ledger: &[u8; 32],
    current_tx_hash: &[u8; 32],
    node_pub_key: &[u8],
    signature: &[u8],
) -> Vec<u8> {
    try_pack_proposal_wire(
        propose_seq,
        close_time,
        previous_ledger,
        current_tx_hash,
        node_pub_key,
        signature,
    )
    .expect("proposal wire fields exceed length limits")
}

type ProposalRoundMap = HashMap<NodePublicKey, (u32, [u8; 32], u32)>;

/// Stateful, zero-trust XRPL light-client verifier.
pub struct LightVerifier {
    pinned_publisher: NodePublicKey,
    publisher_manifest: Option<Manifest>,
    publisher_revoked: bool,
    unl_sequence: Option<u32>,
    unl_effective: Option<u32>,
    unl_expiration: Option<u32>,
    unl_validators: HashSet<NodePublicKey>,
    manifests: HashMap<NodePublicKey, Manifest>,
    ephemeral_to_master: HashMap<NodePublicKey, NodePublicKey>,
    validations_by_ledger: HashMap<[u8; 32], HashMap<NodePublicKey, u32>>,
    validations_order: VecDeque<[u8; 32]>,
    quorum_ledgers: HashSet<[u8; 32]>,
    quorum_order: VecDeque<[u8; 32]>,
    headers: HashMap<[u8; 32], LedgerHeader>,
    headers_by_seq: HashMap<u32, [u8; 32]>,
    headers_order: VecDeque<[u8; 32]>,
    unvalidated_headers: HashMap<[u8; 32], LedgerHeader>,
    unvalidated_headers_order: VecDeque<[u8; 32]>,
    latest_quorum_hash: Option<[u8; 32]>,
    latest_quorum_seq: u32,
    /// Newest quorum-validated ledger whose header is already in `headers`. Lags
    /// `latest_quorum_hash` only while that ledger's header is still in flight.
    latest_quorum_header_hash: Option<[u8; 32]>,
    total_verified_sigs: u64,
    proposals_by_prev: HashMap<[u8; 32], ProposalRoundMap>,
    proposals_order: VecDeque<[u8; 32]>,
    latest_proposal_round: Option<ProposalResult>,
    total_verified_proposals: u64,
    unl_signers_only: bool,
    skipped_untrusted_sigs: u64,
}

impl LightVerifier {
    /// Creates a new [`LightVerifier`] pinned to `publisher_key_hex` (33-byte hex public key).
    pub fn new(publisher_key_hex: &str) -> Result<Self, LightError> {
        let bytes = hex::decode(publisher_key_hex.trim())
            .map_err(|e| LightError::Encoding(format!("invalid publisher key hex: {e}")))?;
        let pinned_publisher = NodePublicKey::from_slice(&bytes)
            .map_err(|e| LightError::Encoding(format!("invalid publisher public key: {e}")))?;
        Ok(Self {
            pinned_publisher,
            publisher_manifest: None,
            publisher_revoked: false,
            unl_sequence: None,
            unl_effective: None,
            unl_expiration: None,
            unl_validators: HashSet::new(),
            manifests: HashMap::new(),
            ephemeral_to_master: HashMap::new(),
            validations_by_ledger: HashMap::new(),
            validations_order: VecDeque::new(),
            quorum_ledgers: HashSet::new(),
            quorum_order: VecDeque::new(),
            headers: HashMap::new(),
            headers_by_seq: HashMap::new(),
            headers_order: VecDeque::new(),
            unvalidated_headers: HashMap::new(),
            unvalidated_headers_order: VecDeque::new(),
            latest_quorum_hash: None,
            latest_quorum_seq: 0,
            latest_quorum_header_hash: None,
            total_verified_sigs: 0,
            proposals_by_prev: HashMap::new(),
            proposals_order: VecDeque::new(),
            latest_proposal_round: None,
            total_verified_proposals: 0,
            unl_signers_only: false,
            skipped_untrusted_sigs: 0,
        })
    }

    /// Returns `true` if the publisher is revoked or the loaded UNL is not active/expired at `now_ripple_epoch`.
    #[must_use]
    pub fn is_unl_expired(&self, now_ripple_epoch: u32) -> bool {
        !unl_window_is_active(
            self.publisher_revoked,
            self.unl_effective,
            self.unl_expiration,
            now_ripple_epoch,
        )
    }

    /// Cryptographically verifies a signed UNL JSON document against the pinned publisher key.
    pub fn ingest_unl(
        &mut self,
        unl_json: &str,
        now_ripple_epoch: u32,
    ) -> Result<UnlSummary, LightError> {
        if self.publisher_revoked {
            return Err(LightError::Verification(
                "publisher key has been revoked".to_owned(),
            ));
        }
        if now_ripple_epoch == 0 {
            return Err(LightError::Verification(
                "current Ripple epoch timestamp cannot be zero".to_owned(),
            ));
        }
        let env: UnlEnvelope = serde_json::from_str(unl_json)
            .map_err(|e| LightError::Encoding(format!("invalid UNL JSON: {e}")))?;
        let global = Manifest::from_base64(&env.manifest).ok_or_else(|| {
            LightError::Verification("publisher manifest signature verification failed".to_owned())
        })?;
        if global.master != self.pinned_publisher {
            return Err(LightError::Verification(
                "UNL publisher master key does not match pinned key".to_owned(),
            ));
        }
        if global.signing.is_none() {
            self.revoke_publisher();
            return Err(LightError::Verification(
                "publisher key has been revoked".to_owned(),
            ));
        }
        if self
            .publisher_manifest
            .is_some_and(|prev| global.sequence < prev.sequence)
        {
            return Err(LightError::Verification(
                "publisher manifest sequence rollback rejected".to_owned(),
            ));
        }
        // Per-blob v2 publisher manifests must never roll back below the envelope's
        // global publisher manifest sequence or any previously accepted publisher sequence.
        let min_pub_seq = self
            .publisher_manifest
            .map_or(global.sequence, |prev| prev.sequence.max(global.sequence));
        if self
            .publisher_manifest
            .is_none_or(|prev| global.sequence > prev.sequence)
        {
            self.publisher_manifest = Some(global);
        }

        let blobs = match (env.version, env.blob, env.signature, env.blobs_v2) {
            (1, Some(blob), Some(signature), None) => vec![SignedBlob {
                blob,
                signature,
                manifest: None,
            }],
            (2, None, None, Some(blobs)) if !blobs.is_empty() && blobs.len() <= 32 => blobs,
            _ => {
                return Err(LightError::Verification(
                    "unsupported UNL envelope format".to_owned(),
                ))
            }
        };

        let mut best: Option<(UnlList, Manifest)> = None;
        for entry in blobs {
            let manifest = match entry.manifest {
                Some(raw) => match Manifest::from_base64(&raw) {
                    Some(m) if m.master == global.master && m.signing.is_none() => {
                        self.revoke_publisher();
                        return Err(LightError::Verification(
                            "publisher key has been revoked".to_owned(),
                        ));
                    }
                    Some(m) if m.master == global.master => m,
                    _ => continue,
                },
                None => global,
            };
            if manifest.sequence < min_pub_seq
                || self
                    .publisher_manifest
                    .is_some_and(|prev| manifest.sequence < prev.sequence)
            {
                continue;
            }
            let Ok(raw_blob) = base64::engine::general_purpose::STANDARD.decode(entry.blob.trim())
            else {
                continue;
            };
            let Ok(sig) = hex::decode(entry.signature.trim()) else {
                continue;
            };
            let Some(signing) = manifest.signing else {
                return Err(LightError::Verification(
                    "publisher manifest missing signing key".to_owned(),
                ));
            };
            if !signing.verify(&raw_blob, &sig) {
                continue;
            }
            let Ok(list) = serde_json::from_slice::<UnlList>(&raw_blob) else {
                continue;
            };
            if unl_window_is_active(
                false,
                Some(list.effective),
                Some(list.expiration),
                now_ripple_epoch,
            ) && best
                .as_ref()
                .is_none_or(|(cur, _)| cur.sequence < list.sequence)
            {
                best = Some((list, manifest));
            }
        }

        let (list, manifest) = best
            .ok_or_else(|| LightError::Verification("no valid active UNL blob found".to_owned()))?;
        if self
            .publisher_manifest
            .is_some_and(|prev| manifest.sequence < prev.sequence)
        {
            return Err(LightError::Verification(
                "publisher manifest sequence rollback rejected".to_owned(),
            ));
        }
        if self.unl_sequence.is_some_and(|prev| list.sequence < prev) {
            return Err(LightError::Verification(
                "UNL sequence rollback rejected".to_owned(),
            ));
        }

        let mut listed = HashSet::with_capacity(list.validators.len());
        let mut manifests_verified = 0usize;
        for v in &list.validators {
            let Ok(pk_bytes) = hex::decode(v.validation_public_key.trim()) else {
                continue;
            };
            let Ok(master) = NodePublicKey::from_slice(&pk_bytes) else {
                continue;
            };
            if let Some(m_b64) = &v.manifest {
                if let Some(m) = Manifest::from_base64(m_b64) {
                    if m.master == master {
                        self.record_manifest(m);
                        manifests_verified += 1;
                    }
                }
            }
            // Match rippled `ValidatorList::updateTrusted`: revoked master keys
            // (sequence == u32::MAX, signing == None) are excluded from the
            // active UNL set and from the quorum denominator.
            if !self.is_validator_revoked(&master) {
                listed.insert(master);
            }
        }

        if listed.is_empty() {
            return Err(LightError::Verification(
                "UNL contains zero valid validators".to_owned(),
            ));
        }

        if self.unl_validators != listed {
            for vals in self.validations_by_ledger.values_mut() {
                vals.retain(|k, _| listed.contains(k));
            }
            for round in self.proposals_by_prev.values_mut() {
                round.retain(|k, _| listed.contains(k));
            }
        }

        self.publisher_manifest = Some(manifest);
        self.unl_sequence = Some(list.sequence);
        self.unl_effective = Some(list.effective);
        self.unl_expiration = Some(list.expiration);
        self.unl_validators = listed;

        Ok(UnlSummary {
            sequence: list.sequence,
            expiration: list.expiration,
            validator_count: self.unl_validators.len(),
            quorum_required: self.quorum_required(),
            manifests_verified,
        })
    }

    /// Cryptographically verifies a live `TMManifest` (`MNF\0`) blob from raw bytes.
    pub fn ingest_manifest_bytes(&mut self, bytes: &[u8]) -> bool {
        if self.publisher_revoked {
            return false;
        }
        let Some(m) = Manifest::decode(bytes) else {
            return false;
        };
        if m.master == self.pinned_publisher && m.sequence == u32::MAX && m.signing.is_none() {
            self.revoke_publisher();
            return true;
        }
        if !self.unl_validators.contains(&m.master) {
            return false;
        }
        self.record_manifest(m)
    }

    /// Returns the most recently verified consensus proposal round summary, if any.
    #[must_use]
    pub fn latest_proposal_round(&self) -> Option<&ProposalResult> {
        self.latest_proposal_round.as_ref()
    }

    /// Returns total verified `PRP\0` proposals in this session.
    #[must_use]
    pub const fn total_verified_proposals(&self) -> u64 {
        self.total_verified_proposals
    }

    /// Decodes a compact `0x04` proposal payload, cryptographically verifies its `PRP\0` signature,
    /// checks `close_time` clock bounds (`now ± 300s` on native targets) and UNL expiration,
    /// resolves ephemeral → master UNL identity, and updates live consensus round convergence state.
    pub fn verify_proposal_bytes(&mut self, bytes: &[u8]) -> Result<ProposalResult, LightError> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.verify_proposal_bytes_at(bytes, Some(system_ripple_epoch_now()))
        }
        #[cfg(target_arch = "wasm32")]
        {
            self.verify_proposal_bytes_at(bytes, None)
        }
    }

    /// Decodes a compact `0x04` proposal payload, cryptographically verifies its `PRP\0` signature,
    /// enforces optional `±300s` `close_time` clock-skew bounds when `now_ripple_epoch` is `Some`,
    /// checks UNL expiration against `now_ripple_epoch.unwrap_or(close_time)`, and updates live
    /// consensus round convergence state.
    pub fn verify_proposal_bytes_at(
        &mut self,
        raw: &[u8],
        now_ripple_epoch: Option<u32>,
    ) -> Result<ProposalResult, LightError> {
        let bytes = raw;
        if bytes.len() < 75 || bytes.len() > MAX_PROPOSAL_BYTES {
            return Err(LightError::Encoding(format!(
                "invalid proposal payload length {} (expected 75..={MAX_PROPOSAL_BYTES})",
                bytes.len()
            )));
        }
        let propose_seq = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let close_time = u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
        if (self.unl_sequence.is_some() || self.publisher_revoked) && close_time == 0 {
            return Err(LightError::Verification(
                "proposal close_time cannot be zero when UNL is loaded".to_owned(),
            ));
        }
        if let Some(now) = now_ripple_epoch {
            if close_time == 0 || close_time.abs_diff(now) > MAX_VALIDATION_CLOCK_SKEW_SECS {
                return Err(LightError::Verification(format!(
                    "proposal close_time {close_time} outside allowed ±{MAX_VALIDATION_CLOCK_SKEW_SECS}s window around {now}"
                )));
            }
        }
        let mut previous_ledger = [0u8; 32];
        previous_ledger.copy_from_slice(&bytes[8..40]);
        let mut current_tx_hash = [0u8; 32];
        current_tx_hash.copy_from_slice(&bytes[40..72]);

        let pk_len = usize::from(bytes[72]);
        let pk_end = 73usize
            .checked_add(pk_len)
            .ok_or_else(|| LightError::Encoding("proposal pubkey length overflow".to_owned()))?;
        if pk_end + 2 > bytes.len() {
            return Err(LightError::Encoding("truncated proposal pubkey".to_owned()));
        }
        let pk_slice = &bytes[73..pk_end];
        let sig_len = usize::from(u16::from_be_bytes([bytes[pk_end], bytes[pk_end + 1]]));
        let sig_start = pk_end + 2;
        if sig_start.checked_add(sig_len) != Some(bytes.len()) {
            return Err(LightError::Encoding(
                "proposal payload has truncated or trailing bytes".to_owned(),
            ));
        }
        let sig_slice = &bytes[sig_start..sig_start + sig_len];

        let signing_pk = NodePublicKey::from_slice(pk_slice)
            .map_err(|e| LightError::Encoding(format!("invalid proposal pubkey: {e}")))?;

        let resolved = self.resolve_active_unl_master(signing_pk);
        let valid_sig = if self.skip_untrusted_signer(resolved.is_some()) {
            false
        } else {
            match signing_pk.key_type() {
                xrpl_crypto::KeyType::Secp256k1 => {
                    let digest =
                        sha512_half_chunks(&[&HashPrefix::Proposal.as_bytes(), &bytes[0..72]]);
                    signing_pk.verify_digest(&digest, sig_slice, false)
                }
                xrpl_crypto::KeyType::Ed25519 => {
                    signing_pk.verify_prefixed(HashPrefix::Proposal, &[&bytes[0..72]], sig_slice)
                }
            }
        };
        let master_pk = resolved.unwrap_or_else(|| {
            self.ephemeral_to_master
                .get(&signing_pk)
                .copied()
                .unwrap_or(signing_pk)
        });
        let unl_expired = self.is_unl_expired(now_ripple_epoch.unwrap_or(close_time));
        let in_unl = valid_sig && resolved.is_some() && !unl_expired;
        if valid_sig {
            self.total_verified_proposals += 1;
        }

        let mut round_updated = false;
        if in_unl {
            let quorum_required = self.quorum_required();
            if !self.proposals_by_prev.contains_key(&previous_ledger) {
                evict_proposals_bucket(
                    &mut self.proposals_by_prev,
                    &mut self.proposals_order,
                    16,
                    self.latest_quorum_hash,
                    quorum_required,
                );
                self.proposals_order.push_back(previous_ledger);
            }
            let round = self.proposals_by_prev.entry(previous_ledger).or_default();
            let replace = round
                .get(&master_pk)
                .is_none_or(|(prev_seq, _, _)| propose_seq > *prev_seq);
            if replace {
                round.insert(master_pk, (propose_seq, current_tx_hash, close_time));
                round_updated = true;
            }
        }

        let mut counts: HashMap<[u8; 32], usize> = HashMap::new();
        let mut total_proposers = 0usize;
        let mut round_close_time = close_time;
        if let Some(round) = self.proposals_by_prev.get(&previous_ledger) {
            total_proposers = round.len();
            let mut close_times: Vec<u32> = Vec::with_capacity(round.len());
            for &(_, tx_hash, ct) in round.values() {
                *counts.entry(tx_hash).or_default() += 1;
                close_times.push(ct);
            }
            if !close_times.is_empty() {
                // Use the median across UNL proposers (rather than a monotonic max) so a single
                // skewed or Byzantine proposer cannot pin the round's close_time high; as honest
                // proposers arrive, the median converges to the honest majority close_time.
                close_times.sort_unstable();
                let mid = close_times.len() / 2;
                round_close_time = if close_times.len() % 2 == 1 {
                    close_times[mid]
                } else {
                    ((u64::from(close_times[mid - 1]) + u64::from(close_times[mid])) / 2) as u32
                };
            }
        }
        let (leading_hash, leading_proposers) = counts
            .iter()
            .max_by_key(|(_, &c)| c)
            .map_or((current_tx_hash, 0), |(&h, &c)| (h, c));
        let competing_sets = counts.len();
        let quorum_required = self.quorum_required();
        let converged = quorum_required > 0 && leading_proposers >= quorum_required;

        let res = ProposalResult {
            valid_sig,
            in_unl,
            master_key: if valid_sig {
                Some(master_pk.to_base58())
            } else {
                None
            },
            propose_seq,
            close_time,
            previous_ledger: hex::encode(previous_ledger).to_uppercase(),
            tx_set_hash: hex::encode(current_tx_hash).to_uppercase(),
            leading_tx_set: hex::encode(leading_hash).to_uppercase(),
            leading_proposers,
            total_proposers,
            competing_sets,
            quorum_required,
            converged,
            total_verified_proposals: self.total_verified_proposals,
        };
        if in_unl && round_updated {
            let mut next_round = res.clone();
            next_round.close_time = round_close_time;
            if should_replace_latest_proposal_round(
                self.latest_proposal_round.as_ref(),
                &next_round,
                previous_ledger,
                self.latest_quorum_hash,
            ) {
                self.latest_proposal_round = Some(next_round);
            }
        }
        Ok(res)
    }

    /// Decodes a raw `STValidation` binary slice, verifies its `VAL\0` signature, checks UNL
    /// membership and `SigningTime` clock bounds (`now ± 300s` on native targets), and updates
    /// 80% quorum state.
    pub fn verify_validation_bytes(
        &mut self,
        bytes: &[u8],
    ) -> Result<ValidationResult, LightError> {
        #[cfg(not(target_arch = "wasm32"))]
        {
            self.verify_validation_bytes_inner(bytes, Some(system_ripple_epoch_now()))
        }
        #[cfg(target_arch = "wasm32")]
        {
            self.verify_validation_bytes_inner(bytes, None)
        }
    }

    /// Decodes a raw `STValidation` binary slice, verifies its `VAL\0` signature, checks UNL
    /// membership and `SigningTime` within `now_ripple_epoch ± 300s`, and updates 80% quorum state.
    pub fn verify_validation_bytes_at(
        &mut self,
        bytes: &[u8],
        now_ripple_epoch: u32,
    ) -> Result<ValidationResult, LightError> {
        self.verify_validation_bytes_inner(bytes, Some(now_ripple_epoch))
    }

    fn verify_validation_bytes_inner(
        &mut self,
        bytes: &[u8],
        now_ripple_epoch: Option<u32>,
    ) -> Result<ValidationResult, LightError> {
        if bytes.len() > MAX_VALIDATION_BYTES {
            return Err(LightError::Encoding(format!(
                "STValidation exceeds {MAX_VALIDATION_BYTES}-byte limit ({} bytes)",
                bytes.len()
            )));
        }
        let obj = deserialize_with_options(bytes, true).map_err(|e| {
            LightError::Encoding(format!("failed to decode canonical STValidation: {e}"))
        })?;
        for (f, _) in obj.iter() {
            if !f.is_signing && *f != sf::SIGNATURE {
                return Err(LightError::Verification(format!(
                    "unexpected non-signing field '{}' in STValidation",
                    f.name
                )));
            }
        }

        let signing_time = obj.get_u32(&sf::SIGNING_TIME);
        if (self.unl_sequence.is_some() || self.publisher_revoked)
            && matches!(signing_time, None | Some(0))
        {
            return Err(LightError::Verification(
                "validation missing or zero SigningTime".to_owned(),
            ));
        }
        if let Some(now) = now_ripple_epoch {
            let st = signing_time.ok_or_else(|| {
                LightError::Verification("validation missing SigningTime".to_owned())
            })?;
            if st == 0 || st.abs_diff(now) > MAX_VALIDATION_CLOCK_SKEW_SECS {
                return Err(LightError::Verification(format!(
                    "validation SigningTime {st} outside allowed ±{MAX_VALIDATION_CLOCK_SKEW_SECS}s window around {now}"
                )));
            }
        }

        let ledger_seq = obj.get_u32(&sf::LEDGER_SEQUENCE).unwrap_or(0);
        if self.is_seq_below_replay_floor(ledger_seq) {
            return Err(LightError::Verification(format!(
                "stale validation ledger_seq {ledger_seq} below anti-replay floor {}",
                self.latest_quorum_seq - REPLAY_FLOOR_WINDOW
            )));
        }

        let signing_bytes = obj
            .get_vl(&sf::SIGNING_PUB_KEY)
            .ok_or_else(|| LightError::Encoding("validation missing SigningPubKey".to_owned()))?;
        let signing_key = NodePublicKey::from_slice(signing_bytes)
            .map_err(|e| LightError::Encoding(format!("invalid SigningPubKey: {e}")))?;
        let ledger_hash = obj
            .get_h256(&sf::LEDGER_HASH)
            .ok_or_else(|| LightError::Encoding("validation missing LedgerHash".to_owned()))?;

        let resolved = self.resolve_active_unl_master(signing_key);
        let valid_sig = if self.skip_untrusted_signer(resolved.is_some()) {
            false
        } else {
            verify_validation_signature(&obj).unwrap_or(false)
        };
        let master_key = resolved.unwrap_or_else(|| {
            self.ephemeral_to_master
                .get(&signing_key)
                .copied()
                .unwrap_or(signing_key)
        });
        let unl_expired = match (now_ripple_epoch, signing_time) {
            (Some(now), Some(t)) => self.is_unl_expired(now) || self.is_unl_expired(t),
            (Some(now), None) => self.is_unl_expired(now),
            (None, Some(t)) => self.is_unl_expired(t),
            (None, None) => self.publisher_revoked || self.unl_expiration.is_some(),
        };
        let is_full_validation = obj.get_u32(&sf::FLAGS).unwrap_or(0) & VF_FULL_VALIDATION != 0;
        let on_unl = resolved.is_some() && !unl_expired;

        if valid_sig {
            self.total_verified_sigs += 1;
        }

        let lh = *ledger_hash.as_bytes();
        let quorum_required = self.quorum_required();
        let quorum_count = if valid_sig && on_unl && is_full_validation {
            if !self.validations_by_ledger.contains_key(&lh) {
                evict_validations_bucket(
                    &mut self.validations_by_ledger,
                    &mut self.validations_order,
                    128,
                    self.latest_quorum_hash,
                    quorum_required,
                );
                self.validations_order.push_back(lh);
            }
            let set = self.validations_by_ledger.entry(lh).or_default();
            set.insert(master_key, ledger_seq);
            let c = set.len();
            if quorum_required > 0 && c >= quorum_required {
                // Determine quorum-agreed sequence so a single Byzantine validator cannot poison latest_quorum_seq.
                let agreed_seq = if ledger_seq > 0 {
                    let matching = set.values().filter(|&&s| s == ledger_seq).count();
                    (matching >= quorum_required).then_some(ledger_seq)
                } else {
                    None
                };
                if !self.quorum_ledgers.contains(&lh) {
                    evict_fifo_set(
                        &mut self.quorum_ledgers,
                        &mut self.quorum_order,
                        256,
                        &[self.latest_quorum_hash, self.latest_quorum_header_hash],
                    );
                    self.quorum_ledgers.insert(lh);
                    self.quorum_order.push_back(lh);
                }
                if let Some(hdr) = self.unvalidated_headers.remove(&lh) {
                    if !self.headers.contains_key(&lh) {
                        if let Some(evicted) = evict_fifo_map(
                            &mut self.headers,
                            &mut self.headers_order,
                            256,
                            &[self.latest_quorum_hash, self.latest_quorum_header_hash],
                        ) {
                            if self.headers_by_seq.get(&evicted.ledger_seq) == Some(&evicted.hash) {
                                self.headers_by_seq.remove(&evicted.ledger_seq);
                            }
                        }
                        self.headers_order.push_back(lh);
                    }
                    self.headers_by_seq.insert(hdr.ledger_seq, lh);
                    self.headers.insert(lh, hdr);
                }
                self.note_quorum_header(lh);
                let verified_seq = self
                    .headers
                    .get(&lh)
                    .map(|h| h.ledger_seq)
                    .or(agreed_seq)
                    .unwrap_or(0);
                if verified_seq > 0 && verified_seq >= self.latest_quorum_seq {
                    self.latest_quorum_seq = verified_seq;
                    self.latest_quorum_hash = Some(lh);
                } else if self.latest_quorum_hash.is_none() {
                    self.latest_quorum_hash = Some(lh);
                }
            }
            c
        } else {
            self.validations_by_ledger.get(&lh).map_or(0, HashMap::len)
        };

        Ok(ValidationResult {
            valid_sig,
            on_unl,
            ledger_hash: hex::encode(lh),
            ledger_hash_bytes: Some(lh),
            ledger_seq,
            validator_master: hex::encode(master_key.as_bytes()),
            signing_key: hex::encode(signing_key.as_bytes()),
            quorum_count,
            quorum_required,
            quorum_met: self.quorum_ledgers.contains(&lh),
            total_verified_sigs: self.total_verified_sigs,
        })
    }

    /// Decodes a 118-byte (or 150-byte) raw `LedgerHeader`, recomputes its `LWR\0` hash, and
    /// checks whether it matches a quorum-validated ledger hash and links to its parent.
    pub fn verify_ledger_header_bytes(&mut self, bytes: &[u8]) -> Result<HeaderResult, LightError> {
        let header = decode_header_bytes(bytes)?;
        if self.is_seq_below_replay_floor(header.ledger_seq) {
            return Err(LightError::Verification(format!(
                "stale ledger header seq {} below anti-replay floor {}",
                header.ledger_seq,
                self.latest_quorum_seq - REPLAY_FLOOR_WINDOW
            )));
        }
        let parent_linked = self.headers.contains_key(&header.parent_hash);
        let quorum_validated = self.quorum_ledgers.contains(&header.hash);

        if quorum_validated {
            self.unvalidated_headers.remove(&header.hash);
            if !self.headers.contains_key(&header.hash) {
                if let Some(evicted) = evict_fifo_map(
                    &mut self.headers,
                    &mut self.headers_order,
                    256,
                    &[self.latest_quorum_hash, self.latest_quorum_header_hash],
                ) {
                    if self.headers_by_seq.get(&evicted.ledger_seq) == Some(&evicted.hash) {
                        self.headers_by_seq.remove(&evicted.ledger_seq);
                    }
                }
                self.headers_order.push_back(header.hash);
            }
            self.headers_by_seq.insert(header.ledger_seq, header.hash);
            self.headers.insert(header.hash, header.clone());
            self.note_quorum_header(header.hash);
            if header.ledger_seq > 0 && header.ledger_seq >= self.latest_quorum_seq {
                self.latest_quorum_seq = header.ledger_seq;
                self.latest_quorum_hash = Some(header.hash);
            }
        } else if !self.headers.contains_key(&header.hash) {
            if self.unvalidated_headers_order.len() >= MAX_UNVALIDATED_HEADERS * 2 {
                self.unvalidated_headers_order
                    .retain(|h| self.unvalidated_headers.contains_key(h));
            }
            if !self.unvalidated_headers.contains_key(&header.hash) {
                while self.unvalidated_headers.len() >= MAX_UNVALIDATED_HEADERS {
                    let Some(oldest) = self.unvalidated_headers_order.pop_front() else {
                        self.unvalidated_headers.clear();
                        break;
                    };
                    self.unvalidated_headers.remove(&oldest);
                }
            }
            if self
                .unvalidated_headers
                .insert(header.hash, header.clone())
                .is_none()
            {
                self.unvalidated_headers_order.push_back(header.hash);
            }
        }

        Ok(HeaderResult {
            ledger_seq: header.ledger_seq,
            hash: hex::encode(header.hash),
            parent_hash: hex::encode(header.parent_hash),
            account_hash: hex::encode(header.account_hash),
            tx_hash: hex::encode(header.tx_hash),
            drops: header.drops.to_string(),
            close_time: header.close_time,
            quorum_validated,
            parent_linked,
        })
    }

    /// Verifies a 16-way SHAMap Merkle proof for an arbitrary 32-byte state `key` against
    /// `ledger_hash` (using `ledger_header_bytes` if supplied, or a previously verified header).
    pub fn verify_state_proof_bytes(
        &self,
        ledger_hash: &[u8; 32],
        ledger_header_bytes: Option<&[u8]>,
        key: &[u8; 32],
        path: &[Vec<u8>],
    ) -> Result<StateEntryProof, LightError> {
        let header = self.resolve_header(ledger_hash, ledger_header_bytes)?;
        let leaf_data = verify_shamap_path(&header.account_hash, SHAMapKind::State, key, path)?;
        let (entry, raw_sle) = match leaf_data {
            Some(raw_sle) => {
                let decoded = deserialize_with_options(&raw_sle, false).map_err(|e| {
                    LightError::Verification(format!("failed to decode verified SLE: {e}"))
                })?;
                (Some(decoded), Some(raw_sle))
            }
            None => (None, None),
        };

        Ok(StateEntryProof {
            quorum_validated: self.quorum_ledgers.contains(&header.hash),
            header,
            entry,
            raw_sle,
            path_depth: path.len(),
        })
    }

    /// Verifies a 16-way SHAMap Merkle proof for an arbitrary 32-byte state `key` and returns
    /// a JSON-serializable [`StateProofSummary`].
    pub fn verify_state_proof_summary(
        &self,
        ledger_hash: &[u8; 32],
        ledger_header_bytes: Option<&[u8]>,
        key: &[u8; 32],
        path: &[Vec<u8>],
    ) -> Result<StateProofSummary, LightError> {
        let proof = self.verify_state_proof_bytes(ledger_hash, ledger_header_bytes, key, path)?;
        let included = proof.entry.is_some();
        let entry = match &proof.entry {
            Some(sle) => Some(stobject_to_json(sle).map_err(|e| {
                LightError::Verification(format!("failed to convert verified SLE to JSON: {e}"))
            })?),
            None => None,
        };
        let raw_sle_hex = proof.raw_sle.map(|b| hex::encode(b).to_uppercase());
        Ok(StateProofSummary {
            verified: true,
            quorum_validated: proof.quorum_validated,
            included,
            exists: included,
            key: hex::encode(key),
            ledger_seq: proof.header.ledger_seq,
            ledger_hash: hex::encode(proof.header.hash),
            account_hash: hex::encode(proof.header.account_hash),
            close_time: proof.header.close_time,
            path_depth: proof.path_depth,
            entry,
            raw_sle_hex,
        })
    }

    /// Returns up to `limit` most-recent quorum-validated headers (descending by `ledger_seq`).
    #[must_use]
    pub fn recent_quorum_headers(&self, limit: usize) -> Vec<LedgerHeader> {
        let mut out: Vec<LedgerHeader> = self
            .headers
            .values()
            .filter(|h| self.quorum_ledgers.contains(&h.hash))
            .cloned()
            .collect();
        out.sort_by_key(|a| std::cmp::Reverse(a.ledger_seq));
        out.truncate(limit);
        out
    }

    /// Verifies a 16-way SHAMap Merkle proof for a transaction `tx_hash` against `header.tx_hash`.
    pub fn verify_tx_proof_bytes(
        &self,
        ledger_hash: &[u8; 32],
        ledger_header_bytes: Option<&[u8]>,
        tx_hash: &[u8; 32],
        path: &[Vec<u8>],
    ) -> Result<TxEntryProof, LightError> {
        let header = self.resolve_header(ledger_hash, ledger_header_bytes)?;
        let leaf_data = verify_shamap_path(
            &header.tx_hash,
            SHAMapKind::TransactionWithMeta,
            tx_hash,
            path,
        )?;

        let (tx, meta, raw_tx, raw_meta) = match leaf_data {
            Some(blob) => {
                let mut cur = blob.as_slice();
                let tx_bytes = read_vl(&mut cur).map_err(|e| {
                    LightError::Verification(format!("failed to read tx VL prefix: {e}"))
                })?;
                let meta_bytes = read_vl(&mut cur).map_err(|e| {
                    LightError::Verification(format!("failed to read meta VL prefix: {e}"))
                })?;
                let tx_obj = deserialize_with_options(tx_bytes, false).map_err(|e| {
                    LightError::Verification(format!("failed to decode verified tx: {e}"))
                })?;
                let meta_obj = deserialize_with_options(meta_bytes, false).map_err(|e| {
                    LightError::Verification(format!("failed to decode verified meta: {e}"))
                })?;
                (
                    Some(tx_obj),
                    Some(meta_obj),
                    Some(tx_bytes.to_vec()),
                    Some(meta_bytes.to_vec()),
                )
            }
            None => (None, None, None, None),
        };

        Ok(TxEntryProof {
            quorum_validated: self.quorum_ledgers.contains(&header.hash),
            header,
            tx,
            meta,
            raw_tx,
            raw_meta,
            path_depth: path.len(),
        })
    }

    /// Verifies a 16-way SHAMap transaction proof and returns a JSON-serializable summary.
    pub fn verify_tx_proof_summary(
        &self,
        ledger_hash: &[u8; 32],
        ledger_header_bytes: Option<&[u8]>,
        tx_hash: &[u8; 32],
        path: &[Vec<u8>],
    ) -> Result<TxProofSummary, LightError> {
        let proof = self.verify_tx_proof_bytes(ledger_hash, ledger_header_bytes, tx_hash, path)?;
        let included = proof.tx.is_some();
        let (tx_json, meta_json, tx_succeeded, delivered_amount) = match (&proof.tx, &proof.meta) {
            (Some(tx_obj), Some(meta_obj)) => {
                let tj = stobject_to_json(tx_obj).map_err(|e| {
                    LightError::Verification(format!("failed to convert verified tx to JSON: {e}"))
                })?;
                let mut mj = stobject_to_json(meta_obj).map_err(|e| {
                    LightError::Verification(format!(
                        "failed to convert verified meta to JSON: {e}"
                    ))
                })?;
                let (succeeded, da) = synthesize_tx_delivery(
                    tx_obj,
                    meta_obj,
                    &tj,
                    &mj,
                    proof.header.ledger_seq,
                    proof.header.close_time,
                );
                if let (Some(da_val), Some(m_obj)) = (&da, mj.as_object_mut()) {
                    m_obj.insert("delivered_amount".to_owned(), da_val.clone());
                }
                (Some(tj), Some(mj), succeeded, da)
            }
            (None, None) => (None, None, false, None),
            _ => {
                return Err(LightError::Verification(
                    "inconsistent tx/meta presence in verified proof".to_owned(),
                ));
            }
        };
        let tx_type = tx_json
            .as_ref()
            .and_then(|v| v.get("TransactionType"))
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned);
        let account = tx_json
            .as_ref()
            .and_then(|v| v.get("Account"))
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned);
        let tx_result = meta_json
            .as_ref()
            .and_then(|v| v.get("TransactionResult"))
            .and_then(serde_json::Value::as_str)
            .map(ToOwned::to_owned);
        Ok(TxProofSummary {
            tx_hash: hex::encode(tx_hash).to_uppercase(),
            ledger_seq: proof.header.ledger_seq,
            ledger_hash: hex::encode(proof.header.hash).to_uppercase(),
            transaction_hash: hex::encode(proof.header.tx_hash).to_uppercase(),
            close_time: proof.header.close_time,
            quorum_validated: proof.quorum_validated,
            verified: true,
            included,
            exists: included,
            path_depth: proof.path_depth,
            tx_type,
            account,
            tx_result,
            tx_succeeded,
            delivered_amount,
            tx_json,
            meta_json,
        })
    }

    /// Verifies a 16-way SHAMap Merkle proof for a classic `r...` XRPL address.
    pub fn verify_account_proof_bytes(
        &self,
        ledger_hash: &[u8; 32],
        ledger_header_bytes: Option<&[u8]>,
        address: &str,
        path: &[Vec<u8>],
    ) -> Result<AccountProofResult, LightError> {
        let key = account_keylet_bytes(address)?;
        let verified =
            self.verify_state_proof_bytes(ledger_hash, ledger_header_bytes, &key, path)?;

        let (included, balance_drops, balance_xrp, sequence, owner_count, flags) =
            if let Some(sle) = verified.entry {
                let drops = match sle.get_amount(&sf::BALANCE) {
                    Some(STAmount::Xrp { drops, negative }) => Some(if negative {
                        -(drops as i64)
                    } else {
                        drops as i64
                    }),
                    _ => None,
                };
                (
                    true,
                    drops.map(|d| d.to_string()),
                    drops.map(format_xrp_drops),
                    sle.get_u32(&sf::SEQUENCE),
                    sle.get_u32(&sf::OWNER_COUNT),
                    sle.get_u32(&sf::FLAGS),
                )
            } else {
                (false, None, None, None, None, None)
            };

        Ok(AccountProofResult {
            verified: true,
            quorum_validated: verified.quorum_validated,
            included,
            address: address.trim().to_owned(),
            keylet: hex::encode(key),
            ledger_seq: verified.header.ledger_seq,
            ledger_hash: hex::encode(verified.header.hash),
            account_hash: hex::encode(verified.header.account_hash),
            path_depth: verified.path_depth,
            balance_drops,
            balance_xrp,
            sequence,
            owner_count,
            flags,
        })
    }

    /// Verifies a 16-way SHAMap Merkle proof for an XRPL `AMM` pool against `header.account_hash`.
    // Public API mirrored by the FFI and WASM bindings; keep the flat signature.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_amm_proof_bytes(
        &self,
        ledger_hash: &[u8; 32],
        ledger_header_bytes: Option<&[u8]>,
        asset1_currency: &str,
        asset1_issuer: Option<&str>,
        asset2_currency: &str,
        asset2_issuer: Option<&str>,
        path: &[Vec<u8>],
    ) -> Result<StateProofSummary, LightError> {
        let key = amm_keylet_bytes(
            asset1_currency,
            asset1_issuer,
            asset2_currency,
            asset2_issuer,
        )?;
        self.verify_state_proof_summary(ledger_hash, ledger_header_bytes, &key, path)
    }

    /// Cryptographically verifies a `DirectoryNode` page (`OwnerDirectory` or `BookDirectory`)
    /// AND a batch of child SLE Merkle proofs against `header.account_hash`.
    /// Rejects non-`DirectoryNode` entries, missing `Indexes`, and any forged child not listed in
    /// `DirectoryNode.Indexes`, and sets `complete = true` only when every entry in
    /// `DirectoryNode.Indexes` is proven and `IndexNext` is absent.
    pub fn verify_directory_objects_proof_bytes(
        &self,
        ledger_hash: &[u8; 32],
        ledger_header_bytes: Option<&[u8]>,
        dir_keylet: &[u8; 32],
        dir_path: &[Vec<u8>],
        item_proofs: &[([u8; 32], Vec<Vec<u8>>)],
    ) -> Result<DirectoryProofResult, LightError> {
        let dir_proof =
            self.verify_state_proof_bytes(ledger_hash, ledger_header_bytes, dir_keylet, dir_path)?;
        let header = dir_proof.header;
        let Some(dir_sle) = dir_proof.entry else {
            if !item_proofs.is_empty() {
                return Err(LightError::Verification(
                    "forged directory child proofs supplied for absent DirectoryNode".to_owned(),
                ));
            }
            return Ok(DirectoryProofResult {
                verified: true,
                quorum_validated: dir_proof.quorum_validated,
                complete: true,
                directory_keylet: hex::encode(dir_keylet),
                ledger_seq: header.ledger_seq,
                ledger_hash: hex::encode(header.hash),
                account_hash: hex::encode(header.account_hash),
                expected_count: 0,
                proven_count: 0,
                index_next: None,
                index_previous: None,
                items: Vec::new(),
            });
        };

        if dir_sle.get_u16(&sf::LEDGER_ENTRY_TYPE) != Some(0x0064) {
            return Err(LightError::Verification(
                "verified directory entry is not a DirectoryNode".to_owned(),
            ));
        }
        let indexes = dir_sle.get_vector256(&sf::INDEXES).ok_or_else(|| {
            LightError::Verification("DirectoryNode missing required Indexes field".to_owned())
        })?;
        let expected_keys: std::collections::HashSet<[u8; 32]> =
            indexes.iter().map(|h| *h.as_bytes()).collect();
        let index_next = dir_sle.get_u64(&sf::INDEX_NEXT);
        let index_previous = dir_sle.get_u64(&sf::INDEX_PREVIOUS);

        let mut proven_keys: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();
        let mut items = Vec::with_capacity(item_proofs.len());
        for (item_key, item_path) in item_proofs {
            if !expected_keys.contains(item_key) {
                return Err(LightError::Verification(format!(
                    "forged directory child {} not in proven DirectoryNode.Indexes",
                    hex::encode(item_key)
                )));
            }
            if !proven_keys.insert(*item_key) {
                return Err(LightError::Verification(format!(
                    "duplicate directory child proof {}",
                    hex::encode(item_key)
                )));
            }
            let leaf =
                verify_shamap_path(&header.account_hash, SHAMapKind::State, item_key, item_path)?;
            let raw_sle = leaf.ok_or_else(|| {
                LightError::Verification(format!(
                    "missing proven directory child {}",
                    hex::encode(item_key)
                ))
            })?;
            let decoded = deserialize_with_options(&raw_sle, false).map_err(|e| {
                LightError::Verification(format!("failed to decode verified child SLE: {e}"))
            })?;
            let mut j = stobject_to_json(&decoded).map_err(|e| {
                LightError::Verification(format!("failed to serialize verified child SLE: {e}"))
            })?;
            if let Some(m) = j.as_object_mut() {
                m.insert(
                    "index".to_owned(),
                    serde_json::json!(hex::encode_upper(item_key)),
                );
            }
            items.push(j);
        }

        let complete = proven_keys.len() == expected_keys.len() && index_next.is_none();
        Ok(DirectoryProofResult {
            verified: true,
            quorum_validated: dir_proof.quorum_validated,
            complete,
            directory_keylet: hex::encode(dir_keylet),
            ledger_seq: header.ledger_seq,
            ledger_hash: hex::encode(header.hash),
            account_hash: hex::encode(header.account_hash),
            expected_count: expected_keys.len(),
            proven_count: proven_keys.len(),
            index_next,
            index_previous,
            items,
        })
    }

    /// Returns the latest verified `LedgerHeader` that has achieved >= 80% UNL quorum (if available).
    ///
    /// While the newest quorum ledger's header is still in flight from a peer, this keeps
    /// returning the previous quorum-validated header instead of `None`, bounded to at most
    /// [`MAX_FALLBACK_HEADER_LAG`] ledgers behind `latest_quorum_seq` so withheld headers
    /// fail closed rather than serving an indefinitely stale tip.
    #[must_use]
    pub fn latest_quorum_header(&self) -> Option<&LedgerHeader> {
        const MAX_FALLBACK_HEADER_LAG: u32 = 2;
        self.latest_quorum_hash
            .and_then(|h| self.headers.get(&h))
            .or_else(|| {
                self.latest_quorum_header_hash
                    .filter(|h| self.quorum_ledgers.contains(h))
                    .and_then(|h| self.headers.get(&h))
                    .filter(|hdr| {
                        self.latest_quorum_seq.saturating_sub(hdr.ledger_seq)
                            <= MAX_FALLBACK_HEADER_LAG
                    })
            })
    }

    /// Records `hash` as the newest quorum header on hand if it is in `headers` and not older
    /// than the one currently recorded.
    fn note_quorum_header(&mut self, hash: [u8; 32]) {
        let Some(seq) = self.headers.get(&hash).map(|h| h.ledger_seq) else {
            return;
        };
        let current = self
            .latest_quorum_header_hash
            .and_then(|h| self.headers.get(&h))
            .map(|h| h.ledger_seq);
        if current.is_none_or(|c| seq >= c) {
            self.latest_quorum_header_hash = Some(hash);
        }
    }

    /// Returns the latest quorum-validated ledger hash and sequence (even if its header is still in flight).
    #[must_use]
    pub fn latest_quorum_tip(&self) -> Option<([u8; 32], u32)> {
        self.latest_quorum_hash.map(|h| (h, self.latest_quorum_seq))
    }

    /// Looks up a previously verified quorum-validated header by ledger sequence in O(1).
    #[must_use]
    pub fn header_by_seq(&self, seq: u32) -> Option<&LedgerHeader> {
        self.headers_by_seq
            .get(&seq)
            .and_then(|h| self.headers.get(h))
            .or_else(|| self.headers.values().find(|h| h.ledger_seq == seq))
    }

    /// Returns the set of raw 33-byte public keys (master + active ephemeral signing keys)
    /// belonging to active UNL validators, or `None` if no UNL has been loaded yet.
    ///
    /// Suitable for passing directly to `xrpl_overlay::OverlayHandle::set_trusted_signers`.
    #[must_use]
    pub fn trusted_signing_keys(&self) -> Option<HashSet<Vec<u8>>> {
        if self.unl_sequence.is_none() && !self.publisher_revoked {
            return None;
        }
        Some(self.trusted_signer_keys())
    }

    /// Looks up a previously verified quorum-validated header by 32-byte ledger hash.
    #[must_use]
    pub fn header_by_hash(&self, hash: &[u8; 32]) -> Option<&LedgerHeader> {
        self.headers.get(hash)
    }

    /// Returns whether `hash` has reached >= 80% UNL quorum.
    #[must_use]
    pub fn is_quorum_validated(&self, hash: &[u8; 32]) -> bool {
        self.quorum_ledgers.contains(hash)
    }

    /// Returns the verified UNL validator count.
    #[must_use]
    pub fn unl_count(&self) -> usize {
        self.unl_validators.len()
    }

    /// Returns the set of raw 33-byte public keys (UNL master keys plus all active ephemeral
    /// signing keys mapped to UNL masters) trusted to sign proposals and validations.
    #[must_use]
    pub fn trusted_signer_keys(&self) -> HashSet<Vec<u8>> {
        let mut out =
            HashSet::with_capacity(self.unl_validators.len() + self.ephemeral_to_master.len());
        for master in &self.unl_validators {
            out.insert(master.as_bytes().to_vec());
        }
        for (ephemeral, master) in &self.ephemeral_to_master {
            if self.unl_validators.contains(master) {
                out.insert(ephemeral.as_bytes().to_vec());
            }
        }
        out
    }

    /// Returns the verified UNL sequence number, if loaded.
    #[must_use]
    pub fn unl_sequence(&self) -> Option<u32> {
        self.unl_sequence
    }

    /// Returns the minimum unique UNL validations required for 80% quorum.
    #[must_use]
    pub fn quorum_required(&self) -> usize {
        quorum_required(self.unl_validators.len())
    }

    /// Enables or disables UNL-signers-only verification (off by default).
    ///
    /// When enabled and a UNL is loaded, a validation or proposal whose signing key does not
    /// resolve to an active UNL validator is not signature-checked: it is reported with
    /// `valid_sig == false`, never counts toward quorum or a proposal round, and is tallied in
    /// [`Self::skipped_untrusted_sigs`]. Such messages cannot affect quorum either way, so this
    /// only saves the signature work. Messages that claim a UNL signing key are always checked.
    pub fn set_unl_signers_only(&mut self, on: bool) {
        self.unl_signers_only = on;
    }

    /// Returns `true` (and counts the skip) when the signature check for a signer that did not
    /// resolve to an active UNL validator should be skipped.
    fn skip_untrusted_signer(&mut self, signer_on_unl: bool) -> bool {
        let skip = self.unl_signers_only
            && !signer_on_unl
            && (self.unl_sequence.is_some() || self.publisher_revoked);
        if skip {
            self.skipped_untrusted_sigs += 1;
        }
        skip
    }

    /// Returns how many validations and proposals were not signature-checked because their
    /// signer is not an active UNL validator (see [`Self::set_unl_signers_only`]).
    #[must_use]
    pub const fn skipped_untrusted_sigs(&self) -> u64 {
        self.skipped_untrusted_sigs
    }

    /// Returns total cryptographically verified `STValidation` signatures seen in this session.
    #[must_use]
    pub fn total_verified_sigs(&self) -> u64 {
        self.total_verified_sigs
    }

    fn revoke_publisher(&mut self) {
        self.publisher_revoked = true;
        self.unl_validators.clear();
        self.validations_by_ledger.clear();
        self.validations_order.clear();
        self.quorum_ledgers.clear();
        self.quorum_order.clear();
        self.headers.clear();
        self.headers_by_seq.clear();
        self.headers_order.clear();
        self.unvalidated_headers.clear();
        self.unvalidated_headers_order.clear();
        self.latest_quorum_hash = None;
        self.latest_quorum_seq = 0;
        self.latest_quorum_header_hash = None;
        self.proposals_by_prev.clear();
        self.proposals_order.clear();
        self.latest_proposal_round = None;
    }

    fn resolve_active_unl_master(&self, signing_key: NodePublicKey) -> Option<NodePublicKey> {
        let master = self
            .ephemeral_to_master
            .get(&signing_key)
            .copied()
            .unwrap_or(signing_key);
        if !self.unl_validators.contains(&master) {
            return None;
        }
        if let Some(m) = self.manifests.get(&master) {
            if m.signing != Some(signing_key) {
                return None;
            }
        }
        Some(master)
    }

    fn is_seq_below_replay_floor(&self, seq: u32) -> bool {
        seq > 0
            && self.latest_quorum_seq > REPLAY_FLOOR_WINDOW
            && seq.saturating_add(REPLAY_FLOOR_WINDOW) < self.latest_quorum_seq
    }

    fn resolve_header(
        &self,
        ledger_hash: &[u8; 32],
        ledger_header_bytes: Option<&[u8]>,
    ) -> Result<LedgerHeader, LightError> {
        if self.publisher_revoked {
            return Err(LightError::Verification(
                "UNL publisher key has been revoked".to_owned(),
            ));
        }
        if !self.quorum_ledgers.contains(ledger_hash) {
            return Err(LightError::LedgerNotQuorumValidated(*ledger_hash));
        }
        let header = if let Some(raw) = ledger_header_bytes {
            let h = decode_header_bytes(raw)?;
            if h.hash != *ledger_hash {
                return Err(LightError::Verification(
                    "ledger header hash does not match requested ledger_hash".to_owned(),
                ));
            }
            h
        } else {
            self.headers
                .get(ledger_hash)
                .cloned()
                .ok_or_else(|| LightError::NotReady("ledger header not yet verified".to_owned()))?
        };
        if !self.quorum_ledgers.contains(&header.hash) {
            return Err(LightError::LedgerNotQuorumValidated(header.hash));
        }
        if self.is_seq_below_replay_floor(header.ledger_seq) {
            return Err(LightError::Verification(format!(
                "stale ledger header seq {} below anti-replay floor {}",
                header.ledger_seq,
                self.latest_quorum_seq - REPLAY_FLOOR_WINDOW
            )));
        }
        Ok(header)
    }

    fn is_validator_revoked(&self, master: &NodePublicKey) -> bool {
        self.manifests
            .get(master)
            .is_some_and(|m| m.signing.is_none())
    }

    fn record_manifest(&mut self, m: Manifest) -> bool {
        if let Some(prev) = self.manifests.get(&m.master) {
            if m.sequence <= prev.sequence {
                return false;
            }
            if let Some(old_signing) = prev.signing {
                if self.ephemeral_to_master.get(&old_signing) == Some(&m.master) {
                    self.ephemeral_to_master.remove(&old_signing);
                }
            }
        }
        if let Some(signing) = m.signing {
            self.ephemeral_to_master.insert(signing, m.master);
        } else {
            // Revocation manifest (sequence == u32::MAX): remove the validator
            // from the active UNL set and prune its in-flight votes so it no
            // longer counts toward quorum or its denominator.
            self.unl_validators.remove(&m.master);
            for vals in self.validations_by_ledger.values_mut() {
                vals.remove(&m.master);
            }
            for round in self.proposals_by_prev.values_mut() {
                round.remove(&m.master);
            }
        }
        self.manifests.insert(m.master, m);
        true
    }
}

fn proposal_round_leading_count(round: &ProposalRoundMap) -> usize {
    let mut counts: HashMap<[u8; 32], usize> = HashMap::new();
    let mut leading = 0usize;
    for &(_, tx_hash, _) in round.values() {
        let c = counts.entry(tx_hash).or_default();
        *c += 1;
        if *c > leading {
            leading = *c;
        }
    }
    leading
}

fn evict_proposals_bucket(
    map: &mut HashMap<[u8; 32], ProposalRoundMap>,
    order: &mut VecDeque<[u8; 32]>,
    cap: usize,
    keep: Option<[u8; 32]>,
    quorum_required: usize,
) {
    const MAX_RETAINED_CONVERGED_ROUNDS: usize = 4;
    let max_converged = MAX_RETAINED_CONVERGED_ROUNDS.min(cap / 2);

    while map.len() >= cap {
        order.retain(|k| map.contains_key(k));

        let mut converged_buckets: usize = 0;
        let mut oldest_converged: Option<usize> = None;
        let mut best_non_converged: Option<(usize, (usize, usize))> = None;
        let mut best_any: Option<(usize, (usize, usize))> = None;

        for (idx, k) in order.iter().enumerate() {
            let Some(round) = map.get(k) else {
                continue;
            };
            let total = round.len();
            let leading = proposal_round_leading_count(round);
            let score = (total, leading);
            let is_converged = quorum_required > 0 && leading >= quorum_required;
            if is_converged {
                converged_buckets += 1;
            }
            if keep == Some(*k) {
                continue;
            }
            if is_converged && oldest_converged.is_none() {
                oldest_converged = Some(idx);
            }
            if !is_converged && best_non_converged.is_none_or(|(_, best)| score < best) {
                best_non_converged = Some((idx, score));
            }
            if best_any.is_none_or(|(_, best)| score < best) {
                best_any = Some((idx, score));
            }
        }

        let victim_idx = if converged_buckets > max_converged {
            oldest_converged.or_else(|| best_non_converged.or(best_any).map(|(idx, _)| idx))
        } else {
            best_non_converged.or(best_any).map(|(idx, _)| idx)
        };
        let Some(victim_idx) = victim_idx else {
            break;
        };
        if let Some(victim) = order.remove(victim_idx) {
            map.remove(&victim);
        } else {
            break;
        }
    }
}

fn should_replace_latest_proposal_round(
    current: Option<&ProposalResult>,
    candidate: &ProposalResult,
    candidate_prev: [u8; 32],
    latest_quorum_hash: Option<[u8; 32]>,
) -> bool {
    let Some(cur) = current else {
        return true;
    };
    if candidate.previous_ledger == cur.previous_ledger {
        return true;
    }
    let candidate_matches_quorum = latest_quorum_hash == Some(candidate_prev);
    let cur_matches_quorum =
        latest_quorum_hash.is_some_and(|h| cur.previous_ledger == hex::encode(h).to_uppercase());
    if cur_matches_quorum && !candidate_matches_quorum {
        return false;
    }
    if candidate_matches_quorum {
        return true;
    }
    if candidate.close_time < cur.close_time {
        return false;
    }
    if candidate.converged {
        return !cur.converged || candidate.close_time > cur.close_time;
    }
    if cur.converged {
        return false;
    }
    candidate.total_proposers >= cur.total_proposers
}

fn evict_validations_bucket(
    map: &mut HashMap<[u8; 32], HashMap<NodePublicKey, u32>>,
    order: &mut VecDeque<[u8; 32]>,
    cap: usize,
    keep: Option<[u8; 32]>,
    quorum_required: usize,
) {
    const MAX_RETAINED_QUORUM_BUCKETS: usize = 16;
    let max_quorum = MAX_RETAINED_QUORUM_BUCKETS.min(cap / 2);

    while map.len() >= cap {
        // Drop any stale keys in `order` that are no longer in `map`.
        order.retain(|k| map.contains_key(k));

        // Cap finalized quorum buckets retained in `validations_by_ledger` so accumulated
        // finalized ledgers cannot starve active in-progress ledgers. When finalized quorum
        // buckets exceed `max_quorum`, evict the oldest finalized quorum bucket (excluding
        // `keep`) first; otherwise evict the lowest-vote-count non-quorum bucket (FIFO
        // tie-break), falling back to the lowest-vote-count quorum bucket if none exist.
        let mut quorum_buckets: usize = 0;
        let mut oldest_quorum: Option<usize> = None;
        let mut best_non_quorum: Option<(usize, usize)> = None;
        let mut best_any: Option<(usize, usize)> = None;
        for (idx, k) in order.iter().enumerate() {
            let Some(votes) = map.get(k) else {
                continue;
            };
            let count = votes.len();
            let is_non_quorum = quorum_required == 0 || count < quorum_required;
            if !is_non_quorum {
                quorum_buckets += 1;
            }
            if keep == Some(*k) {
                continue;
            }
            if !is_non_quorum && oldest_quorum.is_none() {
                oldest_quorum = Some(idx);
            }
            if is_non_quorum && best_non_quorum.is_none_or(|(_, best)| count < best) {
                best_non_quorum = Some((idx, count));
            }
            if best_any.is_none_or(|(_, best)| count < best) {
                best_any = Some((idx, count));
            }
        }

        let victim_idx = if quorum_buckets > max_quorum {
            oldest_quorum.or_else(|| best_non_quorum.or(best_any).map(|(idx, _)| idx))
        } else {
            best_non_quorum.or(best_any).map(|(idx, _)| idx)
        };
        let Some(victim_idx) = victim_idx else {
            break;
        };
        if let Some(victim) = order.remove(victim_idx) {
            map.remove(&victim);
        } else {
            break;
        }
    }
}

fn evict_fifo_map<V>(
    map: &mut HashMap<[u8; 32], V>,
    order: &mut VecDeque<[u8; 32]>,
    cap: usize,
    keep: &[Option<[u8; 32]>],
) -> Option<V> {
    let mut skipped = 0usize;
    let mut last_evicted = None;
    while map.len() >= cap {
        let Some(oldest) = order.pop_front() else {
            break;
        };
        if keep.contains(&Some(oldest)) {
            order.push_back(oldest);
            skipped += 1;
            if skipped >= order.len() {
                break;
            }
            continue;
        }
        skipped = 0;
        if let Some(v) = map.remove(&oldest) {
            last_evicted = Some(v);
        }
    }
    last_evicted
}

fn evict_fifo_set(
    set: &mut HashSet<[u8; 32]>,
    order: &mut VecDeque<[u8; 32]>,
    cap: usize,
    keep: &[Option<[u8; 32]>],
) {
    let mut skipped = 0usize;
    while set.len() >= cap {
        let Some(oldest) = order.pop_front() else {
            break;
        };
        if keep.contains(&Some(oldest)) {
            order.push_back(oldest);
            skipped += 1;
            if skipped >= order.len() {
                break;
            }
            continue;
        }
        skipped = 0;
        set.remove(&oldest);
    }
}

fn verify_shamap_path(
    root: &[u8; 32],
    kind: SHAMapKind,
    key: &[u8; 32],
    path: &[Vec<u8>],
) -> Result<Option<Vec<u8>>, LightError> {
    if *root == [0u8; 32] {
        return if path.is_empty() {
            Ok(None)
        } else {
            Err(LightError::Verification(
                "non-empty proof path for zero SHAMap root".to_owned(),
            ))
        };
    }
    let first = path.first().ok_or_else(|| {
        LightError::Verification("empty SHAMap proof path for non-zero root".to_owned())
    })?;
    let outcome = match xrpl_shamap::DecodedNode::from_wire_bytes(first)
        .map_err(|e| LightError::Verification(format!("invalid SHAMap terminal node: {e}")))?
    {
        xrpl_shamap::DecodedNode::Inner { .. } => SHAMapProofOutcome::ExcludedEmptyBranch,
        xrpl_shamap::DecodedNode::InnerV2 { .. } => {
            return Err(LightError::Verification(
                "v2 INR\\0 inner node not supported in v1 SHAMap proof".to_owned(),
            ));
        }
        xrpl_shamap::DecodedNode::Leaf {
            kind: found_kind,
            key: found_key,
            data,
            ..
        } if found_key == *key => {
            #[cfg(feature = "rattle-native")]
            if found_kind == kind
                && path.len() >= 2
                && path.len() <= 65
                && matches!(kind, SHAMapKind::State | SHAMapKind::TransactionWithMeta)
            {
                let mut framed = Vec::new();
                let mut all_fit = true;
                for node in &path[1..] {
                    let Ok(node_len) = u16::try_from(node.len()) else {
                        all_fit = false;
                        break;
                    };
                    framed.extend_from_slice(&node_len.to_be_bytes());
                    framed.extend_from_slice(node);
                }
                if all_fit {
                    let verified = match kind {
                        SHAMapKind::State => {
                            xrpl_ffi_rattle_bridge::verify_state_proof(root, key, &data, &framed)
                        }
                        SHAMapKind::TransactionWithMeta => {
                            xrpl_ffi_rattle_bridge::verify_tx_proof(root, key, &data, &framed)
                        }
                        SHAMapKind::TransactionNoMeta => unreachable!(),
                    };
                    verified.map_err(|e| {
                        LightError::Verification(format!(
                            "Rattle SHAMap Merkle proof verification failed: {e:?}"
                        ))
                    })?;
                    return Ok(Some(data));
                }
            }
            let _ = (found_kind, data);
            SHAMapProofOutcome::Included
        }
        xrpl_shamap::DecodedNode::Leaf { key: found_key, .. } => {
            SHAMapProofOutcome::ExcludedDivergentLeaf { found_key }
        }
    };
    SHAMapProof {
        kind,
        key: *key,
        path: path.to_vec(),
        outcome,
    }
    .verify(root)
    .map_err(|e| LightError::Verification(format!("SHAMap Merkle proof verification failed: {e}")))
}

/// Converts a classic `r...` XRPL address into its 32-byte `AccountRoot` SHAMap keylet.
pub fn account_keylet_bytes(address: &str) -> Result<[u8; 32], LightError> {
    let account = AccountId::from_base58(address.trim())
        .map_err(|e| LightError::Encoding(format!("invalid XRPL address: {e}")))?;
    Ok(sha512_half_chunks(&[&[0x00, b'a'], account.as_bytes()]))
}

/// Computes the canonical 32-byte XRPL `OwnerDirectory` keylet for `address` and `page` (`0` = root).
pub fn owner_dir_keylet_bytes(address: &str, page: u64) -> Result<[u8; 32], LightError> {
    let acct = AccountId::from_base58(address.trim())
        .map_err(|e| LightError::Encoding(format!("invalid XRPL address '{address}': {e}")))?;
    let root = sha512_half_chunks(&[&[0x00, b'O'], acct.as_bytes()]);
    if page == 0 {
        return Ok(root);
    }
    Ok(sha512_half_chunks(&[
        &[0x00, b'd'],
        &root,
        &page.to_be_bytes(),
    ]))
}

fn encode_issue_40b_amm(currency: &str, issuer: Option<&str>) -> Result<[u8; 40], LightError> {
    let mut out = [0u8; 40];
    if currency.eq_ignore_ascii_case("XRP") {
        return Ok(out);
    }
    let iss = issuer.ok_or_else(|| LightError::Encoding("IOU issue requires issuer".to_owned()))?;
    let acct = AccountId::from_base58(iss.trim())
        .map_err(|e| LightError::Encoding(format!("invalid issuer '{iss}': {e}")))?;
    out[0..20].copy_from_slice(acct.as_bytes());
    if currency.len() == 3 {
        out[32..35].copy_from_slice(currency.as_bytes());
    } else if currency.len() == 40 {
        let b = hex::decode(currency)
            .map_err(|e| LightError::Encoding(format!("invalid 40-hex currency: {e}")))?;
        out[20..40].copy_from_slice(&b);
    } else {
        return Err(LightError::Encoding(format!(
            "invalid currency '{currency}'"
        )));
    }
    Ok(out)
}

/// Computes the canonical 32-byte XRPL `AMM` keylet (`SHA512Half(0x00 'A' || lo_40B || hi_40B)`).
pub fn amm_keylet_bytes(
    asset1_currency: &str,
    asset1_issuer: Option<&str>,
    asset2_currency: &str,
    asset2_issuer: Option<&str>,
) -> Result<[u8; 32], LightError> {
    let a1 = encode_issue_40b_amm(asset1_currency, asset1_issuer)?;
    let a2 = encode_issue_40b_amm(asset2_currency, asset2_issuer)?;
    // Canonical XRPL AMM keylet orders issues by (currency, issuer) (matching rippled Issue::compare
    // and xrpl-tx-engine), then hashes 0x00 'A' || acc_lo || cur_lo || acc_hi || cur_hi.
    let (lo, hi) = if (&a1[20..40], &a1[0..20]) <= (&a2[20..40], &a2[0..20]) {
        (a1, a2)
    } else {
        (a2, a1)
    };
    Ok(sha512_half_chunks(&[&[0x00, b'A'], &lo, &hi]))
}

/// Converts a classic `r...` XRPL address into its 32-byte `AccountRoot` SHAMap keylet hex.
pub fn account_to_keylet_hex(address: &str) -> Result<String, LightError> {
    Ok(hex::encode(account_keylet_bytes(address)?))
}

/// Returns the canonical 32-byte `FeeSettings` SHAMap keylet (`SHA-512Half(0x00 || 'e')`).
#[must_use]
pub fn fee_settings_keylet_bytes() -> [u8; 32] {
    sha512_half_chunks(&[&[0x00, b'e']])
}

/// Returns the canonical 32-byte `FeeSettings` SHAMap keylet as lowercase hex.
#[must_use]
pub fn fee_settings_keylet_hex() -> String {
    hex::encode(fee_settings_keylet_bytes())
}

/// Decodes a canonical 118-byte (or 150-byte) `LedgerHeader`.
pub fn decode_header_bytes(bytes: &[u8]) -> Result<LedgerHeader, LightError> {
    if bytes.len() == LEDGER_HEADER_RAW_LEN {
        LedgerHeader::decode_raw(bytes, false).map_err(|e| LightError::Verification(e.to_string()))
    } else if bytes.len() == LEDGER_HEADER_HASHED_LEN {
        LedgerHeader::decode_raw(bytes, true).map_err(|e| LightError::Verification(e.to_string()))
    } else {
        Err(LightError::Encoding(format!(
            "expected 118 or 150 header bytes, got {}",
            bytes.len()
        )))
    }
}

/// Formats integer XRP drops into a human-readable XRP decimal string.
#[must_use]
pub fn format_xrp_drops(drops: i64) -> String {
    let neg = drops < 0;
    let abs = drops.unsigned_abs();
    let whole = abs / 1_000_000;
    let frac = abs % 1_000_000;
    let sign = if neg { "-" } else { "" };
    if frac == 0 {
        format!("{sign}{whole}")
    } else {
        let frac_str = format!("{frac:06}");
        let trimmed = frac_str.trim_end_matches('0');
        format!("{sign}{whole}.{trimmed}")
    }
}

/// `tfPartialPayment` transaction flag (`0x00020000`).
#[cfg(test)]
const TF_PARTIAL_PAYMENT: u32 = 0x0002_0000;
/// Ledger sequence threshold where `rippled` began reliably populating `meta.DeliveredAmount`
/// for partial payments (`DeliveredAmount.cpp`).
const DELIVERED_AMOUNT_LEDGER_SEQ: u32 = 4_594_095;
/// Ripple-epoch close time threshold (`DeliveredAmount.cpp`).
const DELIVERED_AMOUNT_CLOSE_TIME: u32 = 446_000_000;

/// Computes `(tx_succeeded, delivered_amount)` from verified transaction + metadata objects
/// following `rippled`'s `DeliveredAmount.cpp` (`insertDeliveredAmount`) rules.
#[must_use]
pub fn synthesize_tx_delivery(
    _tx: &STObject,
    meta: &STObject,
    tx_json: &serde_json::Value,
    meta_json: &serde_json::Value,
    ledger_seq: u32,
    close_time: u32,
) -> (bool, Option<serde_json::Value>) {
    let tx_succeeded = meta.get_u8(&sf::TRANSACTION_RESULT) == Some(0);
    let tx_type = tx_json
        .get("TransactionType")
        .and_then(serde_json::Value::as_str);
    if !tx_succeeded || !matches!(tx_type, Some("Payment" | "CheckCash" | "AccountDelete")) {
        return (tx_succeeded, None);
    }
    if let Some(da) = meta_json.get("DeliveredAmount").cloned() {
        return (true, Some(da));
    }
    let tx_amount = tx_json
        .get("Amount")
        .or_else(|| tx_json.get("DeliverMax"))
        .cloned();
    if let Some(amt) = tx_amount {
        if ledger_seq >= DELIVERED_AMOUNT_LEDGER_SEQ || close_time > DELIVERED_AMOUNT_CLOSE_TIME {
            return (true, Some(amt));
        }
    }
    (true, Some(serde_json::json!("unavailable")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_codec::{serialize, sign_validation, STValue};
    use xrpl_crypto::{Hash256, KeyType, NodePrivateKey, SecretKey};

    fn make_keypair(seed: u8) -> (NodePrivateKey, NodePublicKey) {
        let priv_key = NodePrivateKey::from_secret_key(SecretKey::from_bytes([seed; 32]));
        let pub_key = priv_key.derive_public_key(KeyType::Ed25519).unwrap();
        (priv_key, pub_key)
    }

    fn make_manifest_bytes(
        master_sk: &NodePrivateKey,
        master_pk: &NodePublicKey,
        signing: Option<(&NodePrivateKey, &NodePublicKey)>,
        sequence: u32,
    ) -> Vec<u8> {
        let mut obj = STObject::new();
        obj.insert(sf::SEQUENCE, STValue::UInt32(sequence)).unwrap();
        obj.insert(sf::PUBLIC_KEY, STValue::Vl(master_pk.as_bytes().to_vec()))
            .unwrap();
        if let Some((_, spk)) = signing {
            obj.insert(sf::SIGNING_PUB_KEY, STValue::Vl(spk.as_bytes().to_vec()))
                .unwrap();
        }
        let payload = serialize_for_signing(&obj).unwrap();
        let master_sig = master_sk
            .sign_prefixed(KeyType::Ed25519, HashPrefix::Manifest, &[&payload])
            .unwrap();
        obj.insert(sf::MASTER_SIGNATURE, STValue::Vl(master_sig.0))
            .unwrap();
        if let Some((ssk, _)) = signing {
            let sig = ssk
                .sign_prefixed(KeyType::Ed25519, HashPrefix::Manifest, &[&payload])
                .unwrap();
            obj.insert(sf::SIGNATURE, STValue::Vl(sig.0)).unwrap();
        }
        serialize(&obj).unwrap()
    }

    fn make_unl_json(
        pub_master: (&NodePrivateKey, &NodePublicKey),
        pub_ephem: Option<(&NodePrivateKey, &NodePublicKey)>,
        manifest_seq: u32,
        unl_seq: u32,
        expiration: u32,
        validators: &[(&NodePublicKey, Option<Vec<u8>>)],
    ) -> String {
        let manifest_b64 = base64::engine::general_purpose::STANDARD.encode(make_manifest_bytes(
            pub_master.0,
            pub_master.1,
            pub_ephem,
            manifest_seq,
        ));
        let vals: Vec<serde_json::Value> = validators
            .iter()
            .map(|(pk, m)| {
                let mut v = serde_json::json!({
                    "validation_public_key": hex::encode(pk.as_bytes()).to_uppercase()
                });
                if let Some(mb) = m {
                    v["manifest"] = serde_json::Value::String(
                        base64::engine::general_purpose::STANDARD.encode(mb),
                    );
                }
                v
            })
            .collect();
        let blob_json = serde_json::json!({
            "sequence": unl_seq,
            "effective": 100,
            "expiration": expiration,
            "validators": vals,
        })
        .to_string();
        let sig_hex = match pub_ephem {
            Some((ssk, _)) => {
                hex::encode(ssk.sign(KeyType::Ed25519, blob_json.as_bytes()).unwrap().0)
            }
            None => String::new(),
        };
        serde_json::json!({
            "version": 1,
            "manifest": manifest_b64,
            "blob": base64::engine::general_purpose::STANDARD.encode(blob_json.as_bytes()),
            "signature": sig_hex,
        })
        .to_string()
    }

    fn make_validation_bytes(
        sk: &NodePrivateKey,
        pk: &NodePublicKey,
        ledger_hash: [u8; 32],
        ledger_seq: u32,
        flags: u32,
        signing_time: u32,
    ) -> Vec<u8> {
        let mut obj = STObject::new();
        obj.insert(sf::FLAGS, STValue::UInt32(flags)).unwrap();
        obj.insert(sf::LEDGER_SEQUENCE, STValue::UInt32(ledger_seq))
            .unwrap();
        obj.insert(sf::SIGNING_TIME, STValue::UInt32(signing_time))
            .unwrap();
        obj.insert(sf::LEDGER_HASH, STValue::Hash256(Hash256(ledger_hash)))
            .unwrap();
        sign_validation(&mut obj, pk.as_public_key(), sk.as_secret_key()).unwrap();
        serialize(&obj).unwrap()
    }

    #[test]
    fn genesis_account_keylet_matches_rippled() {
        let key = account_keylet_bytes("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh").unwrap();
        assert_eq!(
            hex::encode(key),
            "2b6ac232aa4c4be41bf49d2459fa4a0347e1b543a4c92fcee0821c0201e2e9a8"
        );
    }

    #[test]
    fn format_drops_works() {
        assert_eq!(format_xrp_drops(100_000_000), "100");
        assert_eq!(format_xrp_drops(12_345_678), "12.345678");
        assert_eq!(format_xrp_drops(500_000), "0.5");
    }

    #[test]
    fn unl_rollback_expiration_and_publisher_revocation() {
        let pub_m = make_keypair(1);
        let pub_e = make_keypair(2);
        let val_m = make_keypair(3);
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();

        let unl2 = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            2,
            10,
            500,
            &[(&val_m.1, None)],
        );
        verifier.ingest_unl(&unl2, 200).unwrap();
        assert!(!verifier.is_unl_expired(499));
        assert!(verifier.is_unl_expired(500));

        // UNL sequence rollback rejected.
        let unl_old = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            2,
            9,
            600,
            &[(&val_m.1, None)],
        );
        assert!(verifier.ingest_unl(&unl_old, 200).is_err());

        // Publisher manifest sequence rollback rejected.
        let pub_old = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            11,
            600,
            &[(&val_m.1, None)],
        );
        assert!(verifier.ingest_unl(&pub_old, 200).is_err());

        // Publisher revocation clears UNL and permanently blocks subsequent UNLs.
        let revoke = make_unl_json(
            (&pub_m.0, &pub_m.1),
            None,
            u32::MAX,
            12,
            600,
            &[(&val_m.1, None)],
        );
        assert!(verifier.ingest_unl(&revoke, 200).is_err());
        assert_eq!(verifier.unl_count(), 0);
        assert!(verifier.is_unl_expired(200));
        let unl_after = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            3,
            12,
            700,
            &[(&val_m.1, None)],
        );
        assert!(verifier.ingest_unl(&unl_after, 200).is_err());
    }

    #[test]
    fn revoked_master_key_bypass_and_full_validation_flag() {
        let pub_m = make_keypair(10);
        let pub_e = make_keypair(11);
        let val_m = make_keypair(12);
        let val_e = make_keypair(13);
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();

        let val_manifest = make_manifest_bytes(&val_m.0, &val_m.1, Some((&val_e.0, &val_e.1)), 1);
        let unl = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            1,
            1000,
            &[(&val_m.1, Some(val_manifest))],
        );
        verifier.ingest_unl(&unl, 200).unwrap();

        let lh = [0x42u8; 32];
        // Master key cannot bypass active ephemeral manifest.
        let master_val =
            make_validation_bytes(&val_m.0, &val_m.1, lh, 100, VF_FULL_VALIDATION, 200);
        let res = verifier
            .verify_validation_bytes_at(&master_val, 200)
            .unwrap();
        assert!(res.valid_sig);
        assert!(!res.on_unl);
        assert_eq!(res.quorum_count, 0);

        // Partial validation (without VF_FULL_VALIDATION) does not count toward quorum.
        let partial_val = make_validation_bytes(&val_e.0, &val_e.1, lh, 100, 0, 200);
        let res = verifier
            .verify_validation_bytes_at(&partial_val, 200)
            .unwrap();
        assert!(res.valid_sig);
        assert!(res.on_unl);
        assert_eq!(res.quorum_count, 0);
        assert!(!res.quorum_met);

        // Full validation from active ephemeral key reaches quorum.
        let full_val = make_validation_bytes(&val_e.0, &val_e.1, lh, 100, VF_FULL_VALIDATION, 200);
        let res = verifier.verify_validation_bytes_at(&full_val, 200).unwrap();
        assert!(res.valid_sig);
        assert!(res.on_unl);
        assert_eq!(res.quorum_count, 1);
        assert!(res.quorum_met);

        // Revoking the validator blocks both master and old ephemeral keys.
        let revoke_val = make_manifest_bytes(&val_m.0, &val_m.1, None, u32::MAX);
        assert!(verifier.ingest_manifest_bytes(&revoke_val));
        let lh2 = [0x43u8; 32];
        let after_master =
            make_validation_bytes(&val_m.0, &val_m.1, lh2, 101, VF_FULL_VALIDATION, 201);
        let after_ephem =
            make_validation_bytes(&val_e.0, &val_e.1, lh2, 101, VF_FULL_VALIDATION, 201);
        assert!(
            !verifier
                .verify_validation_bytes_at(&after_master, 201)
                .unwrap()
                .on_unl
        );
        assert!(
            !verifier
                .verify_validation_bytes_at(&after_ephem, 201)
                .unwrap()
                .on_unl
        );
    }

    #[test]
    fn zero_root_rejects_non_empty_shamap_path() {
        let zero_root = [0u8; 32];
        let key = [0x11u8; 32];
        assert_eq!(
            verify_shamap_path(&zero_root, SHAMapKind::TransactionWithMeta, &key, &[]).unwrap(),
            None
        );
        assert!(verify_shamap_path(
            &zero_root,
            SHAMapKind::TransactionWithMeta,
            &key,
            &[vec![0x01, 0x02]]
        )
        .is_err());
    }

    #[test]
    fn manifest_rotation_rejects_old_key_and_replay() {
        let pub_m = make_keypair(20);
        let pub_e = make_keypair(21);
        let val_m = make_keypair(22);
        let val_e1 = make_keypair(23);
        let val_e2 = make_keypair(24);
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();

        let m1 = make_manifest_bytes(&val_m.0, &val_m.1, Some((&val_e1.0, &val_e1.1)), 1);
        let unl = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            1,
            1000,
            &[(&val_m.1, Some(m1.clone()))],
        );
        verifier.ingest_unl(&unl, 200).unwrap();

        // Rotate to ephemeral key E2 (seq 2).
        let m2 = make_manifest_bytes(&val_m.0, &val_m.1, Some((&val_e2.0, &val_e2.1)), 2);
        assert!(verifier.ingest_manifest_bytes(&m2));
        // Replaying older seq 1 manifest must be rejected.
        assert!(!verifier.ingest_manifest_bytes(&m1));

        let lh = [0x55u8; 32];
        let old_val = make_validation_bytes(&val_e1.0, &val_e1.1, lh, 100, VF_FULL_VALIDATION, 200);
        let res_old = verifier.verify_validation_bytes_at(&old_val, 200).unwrap();
        assert!(res_old.valid_sig);
        assert!(!res_old.on_unl);
        assert_eq!(res_old.quorum_count, 0);

        let new_val = make_validation_bytes(&val_e2.0, &val_e2.1, lh, 100, VF_FULL_VALIDATION, 200);
        let res_new = verifier.verify_validation_bytes_at(&new_val, 200).unwrap();
        assert!(res_new.valid_sig);
        assert!(res_new.on_unl);
        assert_eq!(res_new.quorum_count, 1);
        assert!(res_new.quorum_met);
    }

    #[test]
    fn revoked_validator_excluded_from_quorum_denominator_and_future_unls() {
        let pub_m = make_keypair(30);
        let pub_e = make_keypair(31);
        let vals: Vec<_> = (0..6u8)
            .map(|i| (make_keypair(40 + i * 2), make_keypair(41 + i * 2)))
            .collect();
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();

        let entries: Vec<_> = vals
            .iter()
            .map(|(m, e)| {
                let man = make_manifest_bytes(&m.0, &m.1, Some((&e.0, &e.1)), 1);
                (&m.1, Some(man))
            })
            .collect();
        let unl1 = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            1,
            1000,
            &entries,
        );
        let summary = verifier.ingest_unl(&unl1, 200).unwrap();
        assert_eq!(summary.validator_count, 6);
        assert_eq!(summary.quorum_required, 5); // ceil(6 * 0.8) = 5

        // Revoke validator 0 live: active UNL drops to 5 and quorum denominator drops to 4.
        let revoke0 = make_manifest_bytes(&vals[0].0 .0, &vals[0].0 .1, None, u32::MAX);
        assert!(verifier.ingest_manifest_bytes(&revoke0));
        assert_eq!(verifier.unl_count(), 5);
        assert_eq!(verifier.quorum_required(), 4); // ceil(5 * 0.8) = 4

        // Re-ingesting a newer UNL that still lists revoked validator 0 must keep it excluded.
        let unl2 = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            2,
            1200,
            &entries,
        );
        let summary2 = verifier.ingest_unl(&unl2, 200).unwrap();
        assert_eq!(summary2.validator_count, 5);
        assert_eq!(summary2.quorum_required, 4);

        // 4 remaining active validators reach quorum (4/5 = 80%).
        let lh = [0x66u8; 32];
        for (idx, (_, e)) in vals[1..=4].iter().enumerate() {
            let v = make_validation_bytes(&e.0, &e.1, lh, 200, VF_FULL_VALIDATION, 200);
            let res = verifier.verify_validation_bytes_at(&v, 200).unwrap();
            assert_eq!(res.quorum_count, idx + 1);
            assert_eq!(res.quorum_met, idx + 1 >= 4);
        }
    }

    #[test]
    fn bad_validation_signature_and_duplicate_votes_do_not_advance_quorum() {
        let pub_m = make_keypair(60);
        let pub_e = make_keypair(61);
        let vals: Vec<_> = (0..5u8)
            .map(|i| (make_keypair(70 + i * 2), make_keypair(71 + i * 2)))
            .collect();
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();

        let entries: Vec<_> = vals
            .iter()
            .map(|(m, e)| {
                let man = make_manifest_bytes(&m.0, &m.1, Some((&e.0, &e.1)), 1);
                (&m.1, Some(man))
            })
            .collect();
        let unl = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            1,
            1000,
            &entries,
        );
        verifier.ingest_unl(&unl, 200).unwrap();
        assert_eq!(verifier.quorum_required(), 4);

        let lh = [0x77u8; 32];
        // Tamper with last byte of a valid validation signature.
        let mut bad_val = make_validation_bytes(
            &vals[0].1 .0,
            &vals[0].1 .1,
            lh,
            300,
            VF_FULL_VALIDATION,
            200,
        );
        let last = bad_val.len() - 1;
        bad_val[last] ^= 0xFF;
        let res_bad = verifier.verify_validation_bytes_at(&bad_val, 200).unwrap();
        assert!(!res_bad.valid_sig);
        assert_eq!(res_bad.quorum_count, 0);
        assert!(!res_bad.quorum_met);

        // 3 valid votes + duplicate from validator 0 still stays at 3 (< 4).
        for (_, e) in &vals[0..3] {
            let v = make_validation_bytes(&e.0, &e.1, lh, 300, VF_FULL_VALIDATION, 200);
            let res = verifier.verify_validation_bytes_at(&v, 200).unwrap();
            assert!(!res.quorum_met);
        }
        let dup = make_validation_bytes(
            &vals[0].1 .0,
            &vals[0].1 .1,
            lh,
            300,
            VF_FULL_VALIDATION,
            200,
        );
        let res_dup = verifier.verify_validation_bytes_at(&dup, 200).unwrap();
        assert_eq!(res_dup.quorum_count, 3);
        assert!(!res_dup.quorum_met);

        // 4th unique validator reaches quorum.
        let v4 = make_validation_bytes(
            &vals[3].1 .0,
            &vals[3].1 .1,
            lh,
            300,
            VF_FULL_VALIDATION,
            200,
        );
        let res4 = verifier.verify_validation_bytes_at(&v4, 200).unwrap();
        assert_eq!(res4.quorum_count, 4);
        assert!(res4.quorum_met);
    }

    #[test]
    fn bounded_eviction_preserves_active_quorum_and_caps_quorum_ledgers() {
        let pub_m = make_keypair(90);
        let pub_e = make_keypair(91);
        let val0 = (make_keypair(92), make_keypair(93));
        let val1 = (make_keypair(94), make_keypair(95));
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();

        let entries = [
            (
                &val0.0 .1,
                Some(make_manifest_bytes(
                    &val0.0 .0,
                    &val0.0 .1,
                    Some((&val0.1 .0, &val0.1 .1)),
                    1,
                )),
            ),
            (
                &val1.0 .1,
                Some(make_manifest_bytes(
                    &val1.0 .0,
                    &val1.0 .1,
                    Some((&val1.1 .0, &val1.1 .1)),
                    1,
                )),
            ),
        ];
        let unl = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            1,
            5000,
            &entries,
        );
        verifier.ingest_unl(&unl, 200).unwrap();
        assert_eq!(verifier.quorum_required(), 2);

        // Push 140 distinct ledgers (> 128 cap) with 1 vote each, then complete quorum on the newest.
        let mut last_lh = [0u8; 32];
        for i in 0..140u32 {
            let mut lh = [0u8; 32];
            lh[..4].copy_from_slice(&i.to_be_bytes());
            last_lh = lh;
            let v = make_validation_bytes(
                &val0.1 .0,
                &val0.1 .1,
                lh,
                1000 + i,
                VF_FULL_VALIDATION,
                200,
            );
            verifier.verify_validation_bytes_at(&v, 200).unwrap();
        }
        assert!(verifier.validations_by_ledger.len() <= 128);
        // Active tip ledger's first vote must still be intact (not wiped by a full clear).
        let v_tip = make_validation_bytes(
            &val1.1 .0,
            &val1.1 .1,
            last_lh,
            1139,
            VF_FULL_VALIDATION,
            200,
        );
        let res_tip = verifier.verify_validation_bytes_at(&v_tip, 200).unwrap();
        assert_eq!(res_tip.quorum_count, 2);
        assert!(res_tip.quorum_met);

        // Reaching quorum on 270 ledgers must cap `quorum_ledgers` at 256 while preserving tip.
        let mut tip_hash = [0u8; 32];
        for i in 0..270u32 {
            let mut lh = [0xAAu8; 32];
            lh[..4].copy_from_slice(&i.to_be_bytes());
            tip_hash = lh;
            let v0 = make_validation_bytes(
                &val0.1 .0,
                &val0.1 .1,
                lh,
                2000 + i,
                VF_FULL_VALIDATION,
                200,
            );
            let v1 = make_validation_bytes(
                &val1.1 .0,
                &val1.1 .1,
                lh,
                2000 + i,
                VF_FULL_VALIDATION,
                200,
            );
            verifier.verify_validation_bytes_at(&v0, 200).unwrap();
            verifier.verify_validation_bytes_at(&v1, 200).unwrap();
        }
        assert!(verifier.quorum_ledgers.len() <= 256);
        assert!(verifier.is_quorum_validated(&tip_hash));
        assert_eq!(verifier.latest_quorum_tip(), Some((tip_hash, 2269)));
    }

    fn make_test_header(
        seq: u32,
        account_hash: [u8; 32],
        tx_hash: [u8; 32],
        close_time: u32,
    ) -> (LedgerHeader, Vec<u8>) {
        let mut hdr = LedgerHeader {
            ledger_seq: seq,
            drops: 100_000_000_000_000_000,
            parent_hash: [0x11; 32],
            tx_hash,
            account_hash,
            parent_close_time: close_time.saturating_sub(4),
            close_time,
            close_time_resolution: 10,
            close_flags: 0,
            hash: [0u8; 32],
            validated: false,
            accepted: true,
        };
        hdr.update_hash();
        let raw = hdr.encode_raw(false);
        (hdr, raw)
    }

    #[test]
    fn proof_verification_rejects_unvalidated_headers_and_accepts_quorum_headers() {
        let pub_m = make_keypair(101);
        let pub_e = make_keypair(102);
        let val = (make_keypair(103), make_keypair(104));
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();

        let man = make_manifest_bytes(&val.0 .0, &val.0 .1, Some((&val.1 .0, &val.1 .1)), 1);
        let unl = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            1,
            1000,
            &[(&val.0 .1, Some(man))],
        );
        verifier.ingest_unl(&unl, 200).unwrap();

        // Build a fabricated header with zero roots (exclusion proof path = empty).
        let (forged_hdr, forged_raw) = make_test_header(500, [0u8; 32], [0u8; 32], 210);
        let addr = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh";
        let keylet = account_keylet_bytes(addr).unwrap();
        let tx_id = [0x99u8; 32];

        // Even if ingested into unvalidated_headers AND passed inline, ALL proof APIs MUST reject!
        let hr = verifier.verify_ledger_header_bytes(&forged_raw).unwrap();
        assert!(!hr.quorum_validated);

        assert!(matches!(
            verifier.verify_account_proof_bytes(&forged_hdr.hash, Some(&forged_raw), addr, &[]),
            Err(LightError::LedgerNotQuorumValidated(h)) if h == forged_hdr.hash
        ));
        assert!(matches!(
            verifier.verify_account_proof_bytes(&forged_hdr.hash, None, addr, &[]),
            Err(LightError::LedgerNotQuorumValidated(h)) if h == forged_hdr.hash
        ));
        assert!(matches!(
            verifier.verify_state_proof_bytes(&forged_hdr.hash, Some(&forged_raw), &keylet, &[]),
            Err(LightError::LedgerNotQuorumValidated(h)) if h == forged_hdr.hash
        ));
        assert!(matches!(
            verifier.verify_tx_proof_bytes(&forged_hdr.hash, Some(&forged_raw), &tx_id, &[]),
            Err(LightError::LedgerNotQuorumValidated(h)) if h == forged_hdr.hash
        ));

        // Now satisfy 80% UNL quorum for that header hash: proof verification succeeds!
        let v = make_validation_bytes(
            &val.1 .0,
            &val.1 .1,
            forged_hdr.hash,
            500,
            VF_FULL_VALIDATION,
            210,
        );
        assert!(
            verifier
                .verify_validation_bytes_at(&v, 300)
                .unwrap()
                .quorum_met
        );

        let acct_res = verifier
            .verify_account_proof_bytes(&forged_hdr.hash, None, addr, &[])
            .unwrap();
        assert!(acct_res.verified);
        assert!(acct_res.quorum_validated);
        assert!(!acct_res.included);

        let tx_res = verifier
            .verify_tx_proof_bytes(&forged_hdr.hash, Some(&forged_raw), &tx_id, &[])
            .unwrap();
        assert!(tx_res.quorum_validated);
        assert!(tx_res.tx.is_none());
    }

    #[test]
    fn latest_quorum_header_keeps_previous_tip_while_new_header_is_in_flight() {
        let pub_m = make_keypair(111);
        let pub_e = make_keypair(112);
        let val = (make_keypair(113), make_keypair(114));
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();
        let man = make_manifest_bytes(&val.0 .0, &val.0 .1, Some((&val.1 .0, &val.1 .1)), 1);
        let unl = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            1,
            1000,
            &[(&val.0 .1, Some(man))],
        );
        verifier.ingest_unl(&unl, 200).unwrap();

        // Ledger A: header known, then quorum.
        let (hdr_a, raw_a) = make_test_header(500, [0xA1; 32], [0xA2; 32], 210);
        verifier.verify_ledger_header_bytes(&raw_a).unwrap();
        let va = make_validation_bytes(
            &val.1 .0,
            &val.1 .1,
            hdr_a.hash,
            500,
            VF_FULL_VALIDATION,
            210,
        );
        assert!(
            verifier
                .verify_validation_bytes_at(&va, 300)
                .unwrap()
                .quorum_met
        );
        assert_eq!(
            verifier.latest_quorum_header().map(|h| h.hash),
            Some(hdr_a.hash)
        );

        // Ledger B reaches quorum before its header has arrived from the peer.
        let (hdr_b, raw_b) = make_test_header(501, [0xB1; 32], [0xB2; 32], 214);
        let vb = make_validation_bytes(
            &val.1 .0,
            &val.1 .1,
            hdr_b.hash,
            501,
            VF_FULL_VALIDATION,
            214,
        );
        assert!(
            verifier
                .verify_validation_bytes_at(&vb, 300)
                .unwrap()
                .quorum_met
        );
        assert_eq!(verifier.latest_quorum_tip(), Some((hdr_b.hash, 501)));
        assert_eq!(
            verifier.latest_quorum_header().map(|h| h.hash),
            Some(hdr_a.hash),
            "previous quorum header must keep serving until the new header lands"
        );

        // Header B arrives: the tip header advances.
        assert!(
            verifier
                .verify_ledger_header_bytes(&raw_b)
                .unwrap()
                .quorum_validated
        );
        assert_eq!(
            verifier.latest_quorum_header().map(|h| h.hash),
            Some(hdr_b.hash)
        );

        // If peers withhold headers for > 2 consecutive quorum ledgers, fallback must fail closed.
        for seq in 502..=504 {
            let (hdr, _raw) = make_test_header(seq, [seq as u8; 32], [seq as u8; 32], 214 + seq);
            let v = make_validation_bytes(
                &val.1 .0,
                &val.1 .1,
                hdr.hash,
                seq,
                VF_FULL_VALIDATION,
                214 + seq,
            );
            assert!(
                verifier
                    .verify_validation_bytes_at(&v, 300 + seq)
                    .unwrap()
                    .quorum_met
            );
            if seq <= 503 {
                assert_eq!(
                    verifier.latest_quorum_header().map(|h| h.hash),
                    Some(hdr_b.hash),
                    "lag <= 2 should keep serving previous quorum header"
                );
            } else {
                assert!(
                    verifier.latest_quorum_header().is_none(),
                    "lag > 2 must fail closed instead of serving an indefinitely stale tip"
                );
            }
        }
    }

    /// Verifier with a one-validator UNL (quorum 1); returns it with the validator's signing keys.
    fn single_validator_verifier(seed: u8) -> (LightVerifier, (NodePrivateKey, NodePublicKey)) {
        let pub_m = make_keypair(seed);
        let pub_e = make_keypair(seed + 1);
        let val = (make_keypair(seed + 2), make_keypair(seed + 3));
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();
        let man = make_manifest_bytes(&val.0 .0, &val.0 .1, Some((&val.1 .0, &val.1 .1)), 1);
        let unl = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            1,
            1000,
            &[(&val.0 .1, Some(man))],
        );
        verifier.ingest_unl(&unl, 200).unwrap();
        (verifier, val.1)
    }

    fn make_proposal_bytes(sk: &NodePrivateKey, pk: &NodePublicKey, close_time: u32) -> Vec<u8> {
        let (prev, tx_set) = ([0x11u8; 32], [0x22u8; 32]);
        let mut body = [0u8; 72];
        body[0..4].copy_from_slice(&1u32.to_be_bytes());
        body[4..8].copy_from_slice(&close_time.to_be_bytes());
        body[8..40].copy_from_slice(&prev);
        body[40..72].copy_from_slice(&tx_set);
        let sig = sk
            .sign_prefixed(KeyType::Ed25519, HashPrefix::Proposal, &[&body])
            .unwrap();
        pack_proposal_wire(1, close_time, &prev, &tx_set, pk.as_bytes(), &sig.0)
    }

    #[test]
    fn unl_signers_only_skips_signature_check_for_non_unl_validation() {
        let (mut verifier, unl_val) = single_validator_verifier(121);
        let outsider = make_keypair(130);
        let lh = [0x5A; 32];
        let from_outsider =
            make_validation_bytes(&outsider.0, &outsider.1, lh, 500, VF_FULL_VALIDATION, 210);

        // Default: every signature is checked, UNL member or not.
        let r = verifier
            .verify_validation_bytes_at(&from_outsider, 300)
            .unwrap();
        assert!(r.valid_sig && !r.on_unl);
        assert_eq!(verifier.total_verified_sigs(), 1);
        assert_eq!(verifier.skipped_untrusted_sigs(), 0);

        // Opt-in: a signer that is not an active UNL validator is not signature-checked.
        verifier.set_unl_signers_only(true);
        let r = verifier
            .verify_validation_bytes_at(&from_outsider, 300)
            .unwrap();
        assert!(!r.valid_sig && !r.on_unl && !r.quorum_met);
        assert_eq!(
            verifier.total_verified_sigs(),
            1,
            "no signature work for the outsider"
        );
        assert_eq!(verifier.skipped_untrusted_sigs(), 1);

        // UNL validators are still verified and still reach quorum.
        let from_unl =
            make_validation_bytes(&unl_val.0, &unl_val.1, lh, 500, VF_FULL_VALIDATION, 210);
        let r = verifier.verify_validation_bytes_at(&from_unl, 300).unwrap();
        assert!(r.valid_sig && r.on_unl && r.quorum_met);
        assert_eq!(verifier.total_verified_sigs(), 2);
        assert_eq!(verifier.skipped_untrusted_sigs(), 1);
    }

    #[test]
    fn unl_signers_only_still_rejects_forged_unl_validation() {
        let (mut verifier, unl_val) = single_validator_verifier(141);
        verifier.set_unl_signers_only(true);
        let outsider = make_keypair(150);
        // Signed by an outsider's key but claiming the UNL validator's signing key.
        let forged = make_validation_bytes(
            &outsider.0,
            &unl_val.1,
            [0x5B; 32],
            500,
            VF_FULL_VALIDATION,
            210,
        );
        let r = verifier.verify_validation_bytes_at(&forged, 300).unwrap();
        assert!(!r.valid_sig && !r.quorum_met);
        assert_eq!(
            verifier.skipped_untrusted_sigs(),
            0,
            "claimed UNL signer must be checked"
        );
    }

    #[test]
    fn unl_signers_only_skips_signature_check_for_non_unl_proposal() {
        let (mut verifier, unl_val) = single_validator_verifier(161);
        let outsider = make_keypair(170);
        verifier.set_unl_signers_only(true);

        let r = verifier
            .verify_proposal_bytes_at(
                &make_proposal_bytes(&outsider.0, &outsider.1, 500),
                Some(500),
            )
            .unwrap();
        assert!(!r.valid_sig && !r.in_unl);
        assert_eq!(verifier.total_verified_proposals(), 0);
        assert_eq!(verifier.skipped_untrusted_sigs(), 1);

        let r = verifier
            .verify_proposal_bytes_at(&make_proposal_bytes(&unl_val.0, &unl_val.1, 500), Some(500))
            .unwrap();
        assert!(r.valid_sig && r.in_unl);
        assert_eq!(verifier.total_verified_proposals(), 1);
    }

    #[test]
    fn unl_signers_only_checks_everything_until_a_unl_is_loaded() {
        let pub_m = make_keypair(181);
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();
        verifier.set_unl_signers_only(true);
        let anyone = make_keypair(190);
        let v = make_validation_bytes(
            &anyone.0,
            &anyone.1,
            [0x5C; 32],
            500,
            VF_FULL_VALIDATION,
            210,
        );
        let r = verifier.verify_validation_bytes_at(&v, 300).unwrap();
        assert!(r.valid_sig);
        assert_eq!(verifier.skipped_untrusted_sigs(), 0);
    }

    #[test]
    fn publisher_revocation_zero_timestamps_and_replay_floor_enforced() {
        let pub_m = make_keypair(111);
        let pub_e = make_keypair(112);
        let val = (make_keypair(113), make_keypair(114));
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();

        let man = make_manifest_bytes(&val.0 .0, &val.0 .1, Some((&val.1 .0, &val.1 .1)), 1);
        let unl = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            1,
            2000,
            &[(&val.0 .1, Some(man))],
        );
        verifier.ingest_unl(&unl, 200).unwrap();

        // Zero timestamps rejected when UNL is loaded.
        assert!(verifier.is_unl_expired(0));
        let zero_val = make_validation_bytes(
            &val.1 .0,
            &val.1 .1,
            [0x22; 32],
            1000,
            VF_FULL_VALIDATION,
            0,
        );
        assert!(verifier.verify_validation_bytes_at(&zero_val, 300).is_err());

        let prev = [0x33u8; 32];
        let tx_set = [0x44u8; 32];
        let mut prop_body = [0u8; 72];
        prop_body[0..4].copy_from_slice(&1u32.to_be_bytes());
        prop_body[4..8].copy_from_slice(&0u32.to_be_bytes()); // close_time == 0
        prop_body[8..40].copy_from_slice(&prev);
        prop_body[40..72].copy_from_slice(&tx_set);
        let prop_sig = val
            .1
             .0
            .sign_prefixed(KeyType::Ed25519, HashPrefix::Proposal, &[&prop_body])
            .unwrap();
        let zero_prop = pack_proposal_wire(1, 0, &prev, &tx_set, val.1 .1.as_bytes(), &prop_sig.0);
        assert!(verifier
            .verify_proposal_bytes_at(&zero_prop, Some(300))
            .is_err());

        // Advance quorum to ledger_seq = 5000, then verify replay floor rejects seq 4000.
        let (tip_hdr, tip_raw) = make_test_header(5000, [0u8; 32], [0u8; 32], 300);
        let tip_val = make_validation_bytes(
            &val.1 .0,
            &val.1 .1,
            tip_hdr.hash,
            5000,
            VF_FULL_VALIDATION,
            300,
        );
        assert!(
            verifier
                .verify_validation_bytes_at(&tip_val, 300)
                .unwrap()
                .quorum_met
        );
        assert!(
            verifier
                .verify_ledger_header_bytes(&tip_raw)
                .unwrap()
                .quorum_validated
        );

        let stale_val = make_validation_bytes(
            &val.1 .0,
            &val.1 .1,
            [0x55; 32],
            4700,
            VF_FULL_VALIDATION,
            300,
        );
        assert!(verifier
            .verify_validation_bytes_at(&stale_val, 300)
            .is_err());
        let (_, stale_hdr_raw) = make_test_header(4700, [0u8; 32], [0u8; 32], 300);
        assert!(verifier.verify_ledger_header_bytes(&stale_hdr_raw).is_err());

        // Publisher revocation makes is_unl_expired(0) unconditionally true.
        let revoke = make_unl_json(
            (&pub_m.0, &pub_m.1),
            None,
            u32::MAX,
            2,
            3000,
            &[(&val.0 .1, None)],
        );
        assert!(verifier.ingest_unl(&revoke, 300).is_err());
        assert!(verifier.is_unl_expired(0));
    }

    #[test]
    fn canonical_wire_format_and_trailing_bytes_enforced() {
        let pub_m = make_keypair(121);
        let val = make_keypair(122);
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();

        // 1. Validation with injected non-signing sf::TXN_SIGNATURE must be rejected.
        let mut obj = STObject::new();
        obj.insert(sf::FLAGS, STValue::UInt32(VF_FULL_VALIDATION))
            .unwrap();
        obj.insert(sf::LEDGER_SEQUENCE, STValue::UInt32(100))
            .unwrap();
        obj.insert(sf::SIGNING_TIME, STValue::UInt32(200)).unwrap();
        obj.insert(sf::LEDGER_HASH, STValue::Hash256(Hash256([0xAA; 32])))
            .unwrap();
        sign_validation(&mut obj, val.1.as_public_key(), val.0.as_secret_key()).unwrap();
        obj.insert(sf::TXN_SIGNATURE, STValue::Vl(vec![0xDE, 0xAD, 0xBE, 0xEF]))
            .unwrap();
        let mutated_bytes = serialize(&obj).unwrap();
        assert!(verifier
            .verify_validation_bytes_at(&mutated_bytes, 200)
            .is_err());

        // 2. Non-canonical field order in raw STValidation bytes must be rejected.
        let valid_bytes =
            make_validation_bytes(&val.0, &val.1, [0xBB; 32], 100, VF_FULL_VALIDATION, 200);
        assert!(verifier
            .verify_validation_bytes_at(&valid_bytes, 200)
            .is_ok());
        // Swap first two UInt32 fields (FLAGS 0x22 + 4B and LEDGER_SEQUENCE 0x26 + 4B) at bytes 0..10.
        let mut non_canonical = valid_bytes.clone();
        let first_field = non_canonical[0..5].to_vec();
        let second_field = non_canonical[5..10].to_vec();
        non_canonical[0..5].copy_from_slice(&second_field);
        non_canonical[5..10].copy_from_slice(&first_field);
        assert!(verifier
            .verify_validation_bytes_at(&non_canonical, 200)
            .is_err());

        // 3. Oversized STValidation (> 2048 bytes) rejected immediately.
        assert!(verifier
            .verify_validation_bytes_at(&vec![0u8; 2049], 200)
            .is_err());

        // 4. Proposal with trailing garbage byte or > 1024 bytes rejected.
        let prev = [0x11u8; 32];
        let tx_set = [0x22u8; 32];
        let mut prop_body = [0u8; 72];
        prop_body[0..4].copy_from_slice(&1u32.to_be_bytes());
        prop_body[4..8].copy_from_slice(&200u32.to_be_bytes());
        prop_body[8..40].copy_from_slice(&prev);
        prop_body[40..72].copy_from_slice(&tx_set);
        let sig = val
            .0
            .sign_prefixed(KeyType::Ed25519, HashPrefix::Proposal, &[&prop_body])
            .unwrap();
        let mut wire = pack_proposal_wire(1, 200, &prev, &tx_set, val.1.as_bytes(), &sig.0);
        assert!(verifier.verify_proposal_bytes_at(&wire, Some(200)).is_ok());
        wire.push(0x99);
        assert!(verifier.verify_proposal_bytes_at(&wire, Some(200)).is_err());
        assert!(verifier
            .verify_proposal_bytes_at(&vec![0u8; 1025], Some(200))
            .is_err());
    }

    #[test]
    fn unvalidated_headers_eviction_handles_promoted_ghosts_cleanly() {
        let pub_m = make_keypair(131);
        let pub_e = make_keypair(132);
        let val = (make_keypair(133), make_keypair(134));
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();

        let man = make_manifest_bytes(&val.0 .0, &val.0 .1, Some((&val.1 .0, &val.1 .1)), 1);
        let unl = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            1,
            5000,
            &[(&val.0 .1, Some(man))],
        );
        verifier.ingest_unl(&unl, 200).unwrap();

        // Ingest 150 unvalidated headers and immediately promote each to quorum (creating ghosts).
        for i in 1..=150u32 {
            let (hdr, raw) = make_test_header(1000 + i, [0u8; 32], [0u8; 32], 250);
            assert!(
                !verifier
                    .verify_ledger_header_bytes(&raw)
                    .unwrap()
                    .quorum_validated
            );
            let v = make_validation_bytes(
                &val.1 .0,
                &val.1 .1,
                hdr.hash,
                1000 + i,
                VF_FULL_VALIDATION,
                250,
            );
            assert!(
                verifier
                    .verify_validation_bytes_at(&v, 300)
                    .unwrap()
                    .quorum_met
            );
        }
        assert_eq!(verifier.unvalidated_headers.len(), 0);

        // Now ingest 100 unvalidated headers without promoting them: map MUST stay <= 64!
        for i in 1..=100u32 {
            let (_, raw) = make_test_header(2000 + i, [0u8; 32], [0u8; 32], 260);
            verifier.verify_ledger_header_bytes(&raw).unwrap();
            assert!(verifier.unvalidated_headers.len() <= MAX_UNVALIDATED_HEADERS);
            assert!(verifier.unvalidated_headers_order.len() <= MAX_UNVALIDATED_HEADERS * 2);
        }
    }

    fn encode_vl_prefix(bytes: &[u8]) -> Vec<u8> {
        let len = bytes.len();
        let mut out = Vec::with_capacity(3 + len);
        if len <= 192 {
            out.push(len as u8);
        } else if len <= 12480 {
            let adj = len - 193;
            out.push((193 + (adj >> 8)) as u8);
            out.push((adj & 0xff) as u8);
        } else {
            let adj = len - 12481;
            out.push((241 + (adj >> 16)) as u8);
            out.push(((adj >> 8) & 0xff) as u8);
            out.push((adj & 0xff) as u8);
        }
        out.extend_from_slice(bytes);
        out
    }

    #[test]
    fn tx_proof_summary_synthesizes_delivered_amount_and_exposes_raw_sle() {
        use xrpl_codec::{LedgerEntryType, STArray, TransactionType};
        use xrpl_shamap::SHAMap;

        let pub_m = make_keypair(141);
        let pub_e = make_keypair(142);
        let val = (make_keypair(143), make_keypair(144));
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();

        let man = make_manifest_bytes(&val.0 .0, &val.0 .1, Some((&val.1 .0, &val.1 .1)), 1);
        let unl = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            1,
            5000,
            &[(&val.0 .1, Some(man))],
        );
        verifier.ingest_unl(&unl, 200).unwrap();

        let sender = AccountId::from_base58("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh").unwrap();
        let dest = AccountId::from_base58("rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe").unwrap();

        // Build state SHAMap with one AccountRoot to verify StateEntryProof.raw_sle.
        let mut sle = STObject::new();
        sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        sle.set_account(sf::ACCOUNT, sender).unwrap();
        sle.set_amount(sf::BALANCE, STAmount::xrp(50_000_000).unwrap())
            .unwrap();
        sle.set_u32(sf::FLAGS, 0).unwrap();
        sle.set_u32(sf::OWNER_COUNT, 0).unwrap();
        sle.set_h256(sf::PREVIOUS_TXN_ID, Hash256([0u8; 32]))
            .unwrap();
        sle.set_u32(sf::PREVIOUS_TXN_LGR_SEQ, 1).unwrap();
        sle.set_u32(sf::SEQUENCE, 1).unwrap();
        let raw_sle_expected = serialize(&sle).unwrap();
        let state_key = account_keylet_bytes("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh").unwrap();
        let mut state_map = SHAMap::new(SHAMapKind::State);
        state_map
            .upsert(state_key, raw_sle_expected.clone())
            .unwrap();

        let mk_tx_leaf =
            |flags: u32, amt_drops: u64, tx_res: u8, delivered_drops: Option<u64>, seq: u32| {
                let mut tx = STObject::new();
                tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
                    .unwrap();
                tx.set_u32(sf::FLAGS, flags).unwrap();
                tx.set_u32(sf::SEQUENCE, seq).unwrap();
                tx.set_amount(sf::AMOUNT, STAmount::xrp(amt_drops).unwrap())
                    .unwrap();
                tx.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
                tx.set_account(sf::ACCOUNT, sender).unwrap();
                tx.set_account(sf::DESTINATION, dest).unwrap();
                let raw_tx = serialize(&tx).unwrap();
                let tx_id = xrpl_codec::transaction_id(&tx).unwrap().0;

                let mut meta = STObject::new();
                meta.set_u32(sf::TRANSACTION_INDEX, seq).unwrap();
                meta.set_u8(sf::TRANSACTION_RESULT, tx_res).unwrap();
                meta.set_array(sf::AFFECTED_NODES, STArray::new()).unwrap();
                if let Some(d) = delivered_drops {
                    meta.set_amount(sf::DELIVERED_AMOUNT, STAmount::xrp(d).unwrap())
                        .unwrap();
                }
                let raw_meta = serialize(&meta).unwrap();
                let mut leaf = encode_vl_prefix(&raw_tx);
                leaf.extend_from_slice(&encode_vl_prefix(&raw_meta));
                (tx_id, leaf)
            };

        // Case 1: tesSUCCESS standard payment (no DeliveredAmount -> falls back to Amount)
        let (tx1_id, tx1_leaf) = mk_tx_leaf(0, 25_000_000, 0, None, 1);
        // Case 2: tesSUCCESS partial payment WITH DeliveredAmount -> uses DeliveredAmount
        let (tx2_id, tx2_leaf) = mk_tx_leaf(TF_PARTIAL_PAYMENT, 25_000_000, 0, Some(10_000_000), 2);
        // Case 3: tesSUCCESS partial payment WITHOUT DeliveredAmount -> "unavailable"
        let (tx3_id, tx3_leaf) = mk_tx_leaf(TF_PARTIAL_PAYMENT, 25_000_000, 0, None, 3);
        // Case 4: tecUNFUNDED_PAYMENT (104) -> tx_succeeded = false, delivered_amount = None
        let (tx4_id, tx4_leaf) = mk_tx_leaf(0, 99_000_000, 104, None, 4);

        let mut tx_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
        for (id, leaf) in [
            (tx1_id, tx1_leaf),
            (tx2_id, tx2_leaf),
            (tx3_id, tx3_leaf),
            (tx4_id, tx4_leaf),
        ] {
            tx_map.upsert(id, leaf).unwrap();
        }

        let (hdr, raw_hdr) = make_test_header(1200, state_map.root_hash(), tx_map.root_hash(), 300);
        let v = make_validation_bytes(
            &val.1 .0,
            &val.1 .1,
            hdr.hash,
            1200,
            VF_FULL_VALIDATION,
            300,
        );
        assert!(
            verifier
                .verify_validation_bytes_at(&v, 300)
                .unwrap()
                .quorum_met
        );
        assert!(
            verifier
                .verify_ledger_header_bytes(&raw_hdr)
                .unwrap()
                .quorum_validated
        );

        // Verify StateEntryProof.raw_sle
        let state_path = state_map.prove(&state_key).unwrap().path;
        let state_proof = verifier
            .verify_state_proof_bytes(&hdr.hash, None, &state_key, &state_path)
            .unwrap();
        assert_eq!(
            state_proof.raw_sle.as_deref(),
            Some(raw_sle_expected.as_slice())
        );

        // Case 1 (pre-2014 ledger 1200 without DeliveredAmount -> "unavailable" per rippled DeliveredAmount.cpp)
        let s1 = verifier
            .verify_tx_proof_summary(
                &hdr.hash,
                None,
                &tx1_id,
                &tx_map.prove(&tx1_id).unwrap().path,
            )
            .unwrap();
        assert!(s1.tx_succeeded);
        assert_eq!(s1.delivered_amount, Some(serde_json::json!("unavailable")));
        assert_eq!(
            s1.meta_json.as_ref().unwrap().get("delivered_amount"),
            Some(&serde_json::json!("unavailable"))
        );

        // Case 2
        let s2 = verifier
            .verify_tx_proof_summary(
                &hdr.hash,
                None,
                &tx2_id,
                &tx_map.prove(&tx2_id).unwrap().path,
            )
            .unwrap();
        assert!(s2.tx_succeeded);
        assert_eq!(s2.delivered_amount, Some(serde_json::json!("10000000")));

        // Case 3
        let s3 = verifier
            .verify_tx_proof_summary(
                &hdr.hash,
                None,
                &tx3_id,
                &tx_map.prove(&tx3_id).unwrap().path,
            )
            .unwrap();
        assert!(s3.tx_succeeded);
        assert_eq!(s3.delivered_amount, Some(serde_json::json!("unavailable")));

        // Case 4 (tec failure MUST NOT report tx_succeeded or delivered_amount)
        let s4 = verifier
            .verify_tx_proof_summary(
                &hdr.hash,
                None,
                &tx4_id,
                &tx_map.prove(&tx4_id).unwrap().path,
            )
            .unwrap();
        assert!(!s4.tx_succeeded);
        assert_eq!(s4.delivered_amount, None);
        assert!(s4
            .meta_json
            .as_ref()
            .unwrap()
            .get("delivered_amount")
            .is_none());
    }

    #[test]
    fn validation_signing_time_clock_bounds() {
        let pub_m = make_keypair(50);
        let pub_e = make_keypair(51);
        let val_m = make_keypair(52);
        let val_e = make_keypair(53);

        let now = 800_000_500u32;
        let val_manifest = make_manifest_bytes(&val_m.0, &val_m.1, Some((&val_e.0, &val_e.1)), 1);
        let unl = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            1,
            now + 10_000,
            &[(&val_m.1, Some(val_manifest))],
        );
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();
        verifier.ingest_unl(&unl, now).unwrap();

        let mk = |signing_time: u32, seq: u32| {
            let mut lh = [0u8; 32];
            lh[..4].copy_from_slice(&seq.to_be_bytes());
            make_validation_bytes(
                &val_e.0,
                &val_e.1,
                lh,
                seq,
                VF_FULL_VALIDATION,
                signing_time,
            )
        };

        // Exact now and ±300s boundary accepted.
        assert!(verifier
            .verify_validation_bytes_at(&mk(now, 100), now)
            .is_ok());
        assert!(verifier
            .verify_validation_bytes_at(&mk(now + MAX_VALIDATION_CLOCK_SKEW_SECS, 101), now)
            .is_ok());
        assert!(verifier
            .verify_validation_bytes_at(&mk(now - MAX_VALIDATION_CLOCK_SKEW_SECS, 102), now)
            .is_ok());

        // Outside ±300s rejected.
        assert!(verifier
            .verify_validation_bytes_at(&mk(now + MAX_VALIDATION_CLOCK_SKEW_SECS + 1, 103), now)
            .is_err());
        assert!(verifier
            .verify_validation_bytes_at(&mk(now - MAX_VALIDATION_CLOCK_SKEW_SECS - 1, 104), now)
            .is_err());
    }

    #[test]
    fn synthesize_tx_delivery_rippled_parity() {
        let mk_objs = |flags: u32, tx_res: u8| {
            let mut tx = STObject::new();
            tx.set_u32(sf::FLAGS, flags).unwrap();
            let mut meta = STObject::new();
            meta.set_u8(sf::TRANSACTION_RESULT, tx_res).unwrap();
            (tx, meta)
        };

        // 1. Payment with TF_PARTIAL_PAYMENT & no meta.DeliveredAmount:
        //    - old ledger (< 4_594_095) and old close_time (<= 446_000_000) -> "unavailable"
        //    - new ledger (>= 4_594_095) -> tx.Amount
        //    - new close_time (> 446_000_000) -> tx.Amount
        let (tx_p, meta_ok) = mk_objs(TF_PARTIAL_PAYMENT, 0);
        let tx_payment = serde_json::json!({"TransactionType": "Payment", "Amount": "5000"});
        let meta_empty = serde_json::json!({});
        assert_eq!(
            synthesize_tx_delivery(
                &tx_p,
                &meta_ok,
                &tx_payment,
                &meta_empty,
                4_594_094,
                446_000_000
            ),
            (true, Some(serde_json::json!("unavailable")))
        );
        assert_eq!(
            synthesize_tx_delivery(&tx_p, &meta_ok, &tx_payment, &meta_empty, 4_594_095, 100),
            (true, Some(serde_json::json!("5000")))
        );
        assert_eq!(
            synthesize_tx_delivery(&tx_p, &meta_ok, &tx_payment, &meta_empty, 100, 446_000_001),
            (true, Some(serde_json::json!("5000")))
        );

        // 2. CheckCash: DeliveredAmount present -> returns it; absent without Amount -> "unavailable"
        let (tx_plain, _) = mk_objs(0, 0);
        let tx_check_cash =
            serde_json::json!({"TransactionType": "CheckCash", "DeliverMin": "1000"});
        let meta_da = serde_json::json!({"DeliveredAmount": "1234"});
        assert_eq!(
            synthesize_tx_delivery(
                &tx_plain,
                &meta_ok,
                &tx_check_cash,
                &meta_da,
                90_000_000,
                800_000_000
            ),
            (true, Some(serde_json::json!("1234")))
        );
        assert_eq!(
            synthesize_tx_delivery(
                &tx_plain,
                &meta_ok,
                &tx_check_cash,
                &meta_empty,
                90_000_000,
                800_000_000
            ),
            (true, Some(serde_json::json!("unavailable")))
        );

        // 3. AccountDelete: DeliveredAmount present -> returns it; absent -> "unavailable"
        let tx_acct_del = serde_json::json!({"TransactionType": "AccountDelete"});
        assert_eq!(
            synthesize_tx_delivery(
                &tx_plain,
                &meta_ok,
                &tx_acct_del,
                &meta_da,
                90_000_000,
                800_000_000
            ),
            (true, Some(serde_json::json!("1234")))
        );
        assert_eq!(
            synthesize_tx_delivery(
                &tx_plain,
                &meta_ok,
                &tx_acct_del,
                &meta_empty,
                90_000_000,
                800_000_000
            ),
            (true, Some(serde_json::json!("unavailable")))
        );

        // 4. Non-delivery tx (OfferCreate) -> (true, None)
        let tx_offer = serde_json::json!({"TransactionType": "OfferCreate"});
        assert_eq!(
            synthesize_tx_delivery(
                &tx_plain,
                &meta_ok,
                &tx_offer,
                &meta_da,
                90_000_000,
                800_000_000
            ),
            (true, None)
        );

        // 5. Failed CheckCash / AccountDelete -> (false, None)
        let (_, meta_fail) = mk_objs(0, 104);
        assert_eq!(
            synthesize_tx_delivery(
                &tx_plain,
                &meta_fail,
                &tx_check_cash,
                &meta_da,
                90_000_000,
                800_000_000
            ),
            (false, None)
        );
    }

    #[test]
    fn p2p_publisher_revocation_clears_quorum_and_fails_closed() {
        let pub_m = make_keypair(151);
        let pub_e = make_keypair(152);
        let val = (make_keypair(153), make_keypair(154));
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();

        let man = make_manifest_bytes(&val.0 .0, &val.0 .1, Some((&val.1 .0, &val.1 .1)), 1);
        let unl = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            1,
            5000,
            &[(&val.0 .1, Some(man))],
        );
        verifier.ingest_unl(&unl, 200).unwrap();

        let (hdr, raw_hdr) = make_test_header(100, [0u8; 32], [0u8; 32], 250);
        let v = make_validation_bytes(&val.1 .0, &val.1 .1, hdr.hash, 100, VF_FULL_VALIDATION, 250);
        assert!(
            verifier
                .verify_validation_bytes_at(&v, 250)
                .unwrap()
                .quorum_met
        );
        assert!(
            verifier
                .verify_ledger_header_bytes(&raw_hdr)
                .unwrap()
                .quorum_validated
        );
        assert!(verifier.latest_quorum_tip().is_some());
        assert!(verifier.is_quorum_validated(&hdr.hash));

        // Live P2P revocation manifest signed by pinned_publisher revokes publisher and clears quorum state.
        let mut bad_revoke = make_manifest_bytes(&pub_m.0, &pub_m.1, None, u32::MAX);
        let last = bad_revoke.len() - 1;
        bad_revoke[last] ^= 0xFF;
        assert!(!verifier.ingest_manifest_bytes(&bad_revoke));
        assert!(verifier.is_quorum_validated(&hdr.hash));

        let good_revoke = make_manifest_bytes(&pub_m.0, &pub_m.1, None, u32::MAX);
        assert!(verifier.ingest_manifest_bytes(&good_revoke));
        assert!(verifier.is_unl_expired(250));
        assert_eq!(verifier.unl_count(), 0);
        assert!(!verifier.is_quorum_validated(&hdr.hash));
        assert!(verifier.latest_quorum_tip().is_none());
        assert!(verifier.latest_quorum_header().is_none());

        // Proof verification fails closed with publisher revoked error.
        let err = verifier
            .verify_account_proof_bytes(
                &hdr.hash,
                Some(&raw_hdr),
                "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
                &[],
            )
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("UNL publisher key has been revoked"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn empty_unl_rejected_and_proposal_clock_skew_enforced() {
        let pub_m = make_keypair(161);
        let pub_e = make_keypair(162);
        let val = (make_keypair(163), make_keypair(164));
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();

        // 0-validator UNL must be rejected.
        let empty_unl = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            1,
            5000,
            &[],
        );
        let err = verifier.ingest_unl(&empty_unl, 200).unwrap_err();
        assert!(err.to_string().contains("zero valid validators"));

        // Load valid 1-validator UNL.
        let man = make_manifest_bytes(&val.0 .0, &val.0 .1, Some((&val.1 .0, &val.1 .1)), 1);
        let unl = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            1,
            1000,
            &[(&val.0 .1, Some(man))],
        );
        verifier.ingest_unl(&unl, 500).unwrap();

        let mk_prop = |close_time: u32| {
            let prev = [0x11u8; 32];
            let tx_set = [0x22u8; 32];
            let mut body = [0u8; 72];
            body[0..4].copy_from_slice(&1u32.to_be_bytes());
            body[4..8].copy_from_slice(&close_time.to_be_bytes());
            body[8..40].copy_from_slice(&prev);
            body[40..72].copy_from_slice(&tx_set);
            let sig = val
                .1
                 .0
                .sign_prefixed(KeyType::Ed25519, HashPrefix::Proposal, &[&body])
                .unwrap();
            pack_proposal_wire(1, close_time, &prev, &tx_set, val.1 .1.as_bytes(), &sig.0)
        };

        // Within ±300s and before UNL expiration (1000) -> accepted and in_unl.
        let ok_res = verifier
            .verify_proposal_bytes_at(&mk_prop(500), Some(500))
            .unwrap();
        assert!(ok_res.valid_sig);
        assert!(ok_res.in_unl);

        // Outside ±300s clock skew -> rejected.
        assert!(verifier
            .verify_proposal_bytes_at(
                &mk_prop(500),
                Some(500 + MAX_VALIDATION_CLOCK_SKEW_SECS + 1)
            )
            .is_err());

        // Within clock skew of now=1100, but now >= UNL expiration (1000) -> not in_unl.
        let exp_res = verifier
            .verify_proposal_bytes_at(&mk_prop(990), Some(1100))
            .unwrap();
        assert!(exp_res.valid_sig);
        assert!(!exp_res.in_unl);

        assert_eq!(
            fee_settings_keylet_hex(),
            "4bc50c9b0d8515d3eaae1e74b29a95804346c491ee1a95bf25e4aab854a6a651"
        );
    }

    #[test]
    fn header_lookups_and_parent_linked_require_quorum() {
        let pub_m = make_keypair(171);
        let pub_e = make_keypair(172);
        let val = (make_keypair(173), make_keypair(174));
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();

        let man = make_manifest_bytes(&val.0 .0, &val.0 .1, Some((&val.1 .0, &val.1 .1)), 1);
        let unl = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            1,
            5000,
            &[(&val.0 .1, Some(man))],
        );
        verifier.ingest_unl(&unl, 200).unwrap();

        let (parent_hdr, parent_raw) = make_test_header(100, [0u8; 32], [0u8; 32], 250);
        let mut child_hdr = LedgerHeader {
            ledger_seq: 101,
            drops: 100_000_000_000_000_000,
            parent_hash: parent_hdr.hash,
            tx_hash: [0u8; 32],
            account_hash: [0u8; 32],
            parent_close_time: 250,
            close_time: 254,
            close_time_resolution: 10,
            close_flags: 0,
            hash: [0u8; 32],
            validated: false,
            accepted: true,
        };
        child_hdr.update_hash();
        let child_raw = child_hdr.encode_raw(false);

        // Unvalidated parent must NOT appear in header_by_seq/header_by_hash or satisfy parent_linked.
        assert!(
            !verifier
                .verify_ledger_header_bytes(&parent_raw)
                .unwrap()
                .quorum_validated
        );
        assert!(verifier.header_by_seq(100).is_none());
        assert!(verifier.header_by_hash(&parent_hdr.hash).is_none());
        let child_res = verifier.verify_ledger_header_bytes(&child_raw).unwrap();
        assert!(!child_res.parent_linked);

        // Once parent achieves quorum, lookups succeed and child sees parent_linked == true.
        let v_parent = make_validation_bytes(
            &val.1 .0,
            &val.1 .1,
            parent_hdr.hash,
            100,
            VF_FULL_VALIDATION,
            250,
        );
        assert!(
            verifier
                .verify_validation_bytes_at(&v_parent, 250)
                .unwrap()
                .quorum_met
        );
        assert!(verifier.header_by_seq(100).is_some());
        assert!(verifier.header_by_hash(&parent_hdr.hash).is_some());
        let child_res_after = verifier.verify_ledger_header_bytes(&child_raw).unwrap();
        assert!(child_res_after.parent_linked);
    }

    #[test]
    fn directory_proof_enforces_type_indexes_and_index_next_completeness() {
        use xrpl_codec::LedgerEntryType;
        use xrpl_shamap::SHAMap;

        let pub_m = make_keypair(181);
        let pub_e = make_keypair(182);
        let val = (make_keypair(183), make_keypair(184));
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();

        let man = make_manifest_bytes(&val.0 .0, &val.0 .1, Some((&val.1 .0, &val.1 .1)), 1);
        let unl = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            1,
            5000,
            &[(&val.0 .1, Some(man))],
        );
        verifier.ingest_unl(&unl, 200).unwrap();

        let acct = AccountId::from_base58("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh").unwrap();
        let acct_key = account_keylet_bytes("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh").unwrap();
        let mut acct_sle = STObject::new();
        acct_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        acct_sle.set_account(sf::ACCOUNT, acct).unwrap();
        acct_sle
            .set_amount(sf::BALANCE, STAmount::xrp(10_000_000).unwrap())
            .unwrap();
        acct_sle.set_u32(sf::FLAGS, 0).unwrap();
        acct_sle.set_u32(sf::OWNER_COUNT, 0).unwrap();
        acct_sle
            .set_h256(sf::PREVIOUS_TXN_ID, Hash256([0u8; 32]))
            .unwrap();
        acct_sle.set_u32(sf::PREVIOUS_TXN_LGR_SEQ, 1).unwrap();
        acct_sle.set_u32(sf::SEQUENCE, 1).unwrap();

        let mut dir_no_idx = STObject::new();
        dir_no_idx
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::DirectoryNode.as_u16(),
            )
            .unwrap();
        dir_no_idx.set_u32(sf::FLAGS, 0).unwrap();
        dir_no_idx
            .set_h256(sf::ROOT_INDEX, Hash256([0x11; 32]))
            .unwrap();
        let dir_no_idx_key = [0x22u8; 32];

        let mut dir_next = STObject::new();
        dir_next
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::DirectoryNode.as_u16(),
            )
            .unwrap();
        dir_next.set_u32(sf::FLAGS, 0).unwrap();
        dir_next
            .set_h256(sf::ROOT_INDEX, Hash256([0x33; 32]))
            .unwrap();
        dir_next
            .set_vector256(sf::INDEXES, vec![Hash256(acct_key)])
            .unwrap();
        dir_next.set_u64(sf::INDEX_NEXT, 1).unwrap();
        let dir_next_key = [0x33u8; 32];

        let mut dir_complete = STObject::new();
        dir_complete
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::DirectoryNode.as_u16(),
            )
            .unwrap();
        dir_complete.set_u32(sf::FLAGS, 0).unwrap();
        dir_complete
            .set_h256(sf::ROOT_INDEX, Hash256([0x44; 32]))
            .unwrap();
        dir_complete
            .set_vector256(sf::INDEXES, vec![Hash256(acct_key)])
            .unwrap();
        let dir_complete_key = [0x44u8; 32];

        let mut map = SHAMap::new(SHAMapKind::State);
        map.upsert(acct_key, serialize(&acct_sle).unwrap()).unwrap();
        map.upsert(dir_no_idx_key, serialize(&dir_no_idx).unwrap())
            .unwrap();
        map.upsert(dir_next_key, serialize(&dir_next).unwrap())
            .unwrap();
        map.upsert(dir_complete_key, serialize(&dir_complete).unwrap())
            .unwrap();

        let (hdr, raw_hdr) = make_test_header(300, map.root_hash(), [0u8; 32], 250);
        let v = make_validation_bytes(&val.1 .0, &val.1 .1, hdr.hash, 300, VF_FULL_VALIDATION, 250);
        assert!(
            verifier
                .verify_validation_bytes_at(&v, 250)
                .unwrap()
                .quorum_met
        );
        assert!(
            verifier
                .verify_ledger_header_bytes(&raw_hdr)
                .unwrap()
                .quorum_validated
        );

        // Non-DirectoryNode SLE must be rejected.
        let acct_path = map.prove(&acct_key).unwrap().path;
        assert!(verifier
            .verify_directory_objects_proof_bytes(&hdr.hash, None, &acct_key, &acct_path, &[])
            .is_err());

        // DirectoryNode missing Indexes must be rejected.
        let no_idx_path = map.prove(&dir_no_idx_key).unwrap().path;
        assert!(verifier
            .verify_directory_objects_proof_bytes(
                &hdr.hash,
                None,
                &dir_no_idx_key,
                &no_idx_path,
                &[]
            )
            .is_err());

        // DirectoryNode with IndexNext present must set complete = false even when all page items are proven.
        let next_path = map.prove(&dir_next_key).unwrap().path;
        let res_next = verifier
            .verify_directory_objects_proof_bytes(
                &hdr.hash,
                None,
                &dir_next_key,
                &next_path,
                &[(acct_key, acct_path.clone())],
            )
            .unwrap();
        assert!(!res_next.complete);
        assert_eq!(res_next.index_next, Some(1));

        // DirectoryNode with all items proven and no IndexNext sets complete = true.
        let complete_path = map.prove(&dir_complete_key).unwrap().path;
        let res_complete = verifier
            .verify_directory_objects_proof_bytes(
                &hdr.hash,
                None,
                &dir_complete_key,
                &complete_path,
                &[(acct_key, acct_path.clone())],
            )
            .unwrap();
        assert!(res_complete.complete);
        assert_eq!(res_complete.proven_count, 1);

        // MED-03: Duplicate child proofs for the same key must be rejected.
        let dup_err = verifier
            .verify_directory_objects_proof_bytes(
                &hdr.hash,
                None,
                &dir_complete_key,
                &complete_path,
                &[(acct_key, acct_path.clone()), (acct_key, acct_path)],
            )
            .unwrap_err();
        assert!(
            dup_err
                .to_string()
                .contains("duplicate directory child proof"),
            "unexpected error: {dup_err}"
        );
    }

    #[test]
    fn single_compromised_validator_spam_cannot_evict_honest_in_progress_quorum_bucket() {
        let pub_m = make_keypair(160);
        let pub_e = make_keypair(161);
        // 5-validator UNL => quorum_required = 4.
        let vals: Vec<_> = (0..5u8)
            .map(|i| (make_keypair(170 + i * 2), make_keypair(171 + i * 2)))
            .collect();
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();
        let entries: Vec<_> = vals
            .iter()
            .map(|(m, e)| {
                let man = make_manifest_bytes(&m.0, &m.1, Some((&e.0, &e.1)), 1);
                (&m.1, Some(man))
            })
            .collect();
        let unl = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            1,
            5000,
            &entries,
        );
        verifier.ingest_unl(&unl, 200).unwrap();
        assert_eq!(verifier.quorum_required(), 4);

        // First establish a latest_quorum_hash so we also verify it is never evicted.
        let quorum_lh = [0x11u8; 32];
        for (idx, (_, e)) in vals.iter().take(4).enumerate() {
            let v = make_validation_bytes(&e.0, &e.1, quorum_lh, 500, VF_FULL_VALIDATION, 200);
            let res = verifier.verify_validation_bytes_at(&v, 200).unwrap();
            assert_eq!(res.quorum_met, idx == 3);
        }
        assert_eq!(verifier.latest_quorum_hash, Some(quorum_lh));

        // 3 honest validators vote on an in-progress honest ledger (3 < 4 quorum).
        let honest_lh = [0x22u8; 32];
        for (_, e) in vals.iter().take(3) {
            let v = make_validation_bytes(&e.0, &e.1, honest_lh, 501, VF_FULL_VALIDATION, 201);
            let res = verifier.verify_validation_bytes_at(&v, 201).unwrap();
            assert!(!res.quorum_met);
        }

        // Compromised validator 4 spams 200 distinct bogus ledgers (1 vote each).
        let (_, bad_e) = &vals[4];
        for i in 0..200u32 {
            let mut bogus_lh = [0x99u8; 32];
            bogus_lh[..4].copy_from_slice(&i.to_be_bytes());
            let v = make_validation_bytes(
                &bad_e.0,
                &bad_e.1,
                bogus_lh,
                600 + i,
                VF_FULL_VALIDATION,
                202,
            );
            verifier.verify_validation_bytes_at(&v, 202).unwrap();
        }
        assert!(verifier.validations_by_ledger.len() <= 128);
        // latest_quorum_hash and the 3-vote honest in-progress bucket must both survive.
        assert!(verifier.validations_by_ledger.contains_key(&quorum_lh));
        assert_eq!(
            verifier
                .validations_by_ledger
                .get(&honest_lh)
                .map(HashMap::len),
            Some(3)
        );

        // 4th honest validator arrives and completes quorum on honest_lh.
        let v4 = make_validation_bytes(
            &vals[3].1 .0,
            &vals[3].1 .1,
            honest_lh,
            501,
            VF_FULL_VALIDATION,
            203,
        );
        let res = verifier.verify_validation_bytes_at(&v4, 203).unwrap();
        assert!(res.quorum_met);
        assert_eq!(res.quorum_count, 4);
    }

    #[test]
    fn finalized_quorum_buckets_do_not_starve_in_progress_quorum_bucket() {
        let pub_m = make_keypair(180);
        let pub_e = make_keypair(181);
        // 5-validator UNL => quorum_required = 4.
        let vals: Vec<_> = (0..5u8)
            .map(|i| (make_keypair(190 + i * 2), make_keypair(191 + i * 2)))
            .collect();
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();
        let entries: Vec<_> = vals
            .iter()
            .map(|(m, e)| {
                let man = make_manifest_bytes(&m.0, &m.1, Some((&e.0, &e.1)), 1);
                (&m.1, Some(man))
            })
            .collect();
        let unl = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            1,
            5000,
            &entries,
        );
        verifier.ingest_unl(&unl, 200).unwrap();
        assert_eq!(verifier.quorum_required(), 4);

        // Reach quorum on 127 distinct ledgers so finalized buckets would fill 127/128 slots.
        for seq in 1u32..=127 {
            let mut lh = [0u8; 32];
            lh[..4].copy_from_slice(&seq.to_be_bytes());
            for (idx, (_, e)) in vals.iter().take(4).enumerate() {
                let v = make_validation_bytes(&e.0, &e.1, lh, seq, VF_FULL_VALIDATION, 200);
                let res = verifier.verify_validation_bytes_at(&v, 200).unwrap();
                assert_eq!(res.quorum_met, idx == 3);
            }
        }

        // Feed 3 honest validations for ledger 128.
        let mut l128 = [0u8; 32];
        l128[..4].copy_from_slice(&128u32.to_be_bytes());
        for (_, e) in vals.iter().take(3) {
            let v = make_validation_bytes(&e.0, &e.1, l128, 128, VF_FULL_VALIDATION, 201);
            let res = verifier.verify_validation_bytes_at(&v, 201).unwrap();
            assert!(!res.quorum_met);
        }

        // Feed 1 validation for a distinct hash (ledger 129) from validator 4.
        let mut l129 = [0u8; 32];
        l129[..4].copy_from_slice(&129u32.to_be_bytes());
        let v_bogus = make_validation_bytes(
            &vals[4].1 .0,
            &vals[4].1 .1,
            l129,
            129,
            VF_FULL_VALIDATION,
            202,
        );
        verifier.verify_validation_bytes_at(&v_bogus, 202).unwrap();

        // Feed 4th honest validation for ledger 128; it must NOT have been evicted.
        let v4 = make_validation_bytes(
            &vals[3].1 .0,
            &vals[3].1 .1,
            l128,
            128,
            VF_FULL_VALIDATION,
            203,
        );
        let res = verifier.verify_validation_bytes_at(&v4, 203).unwrap();
        assert!(res.quorum_met);
        assert_eq!(res.quorum_count, 4);
    }

    #[test]
    fn single_compromised_validator_cannot_evict_honest_proposal_round_or_overwrite_latest() {
        let pub_m = make_keypair(200);
        let pub_e = make_keypair(201);
        // 5-validator UNL => quorum_required = 4.
        let vals: Vec<_> = (0..5u8)
            .map(|i| (make_keypair(210 + i * 2), make_keypair(211 + i * 2)))
            .collect();
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();
        let entries: Vec<_> = vals
            .iter()
            .map(|(m, e)| {
                let man = make_manifest_bytes(&m.0, &m.1, Some((&e.0, &e.1)), 1);
                (&m.1, Some(man))
            })
            .collect();
        let unl = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            1,
            5000,
            &entries,
        );
        verifier.ingest_unl(&unl, 200).unwrap();
        assert_eq!(verifier.quorum_required(), 4);

        let sign_proposal = |sk: &NodePrivateKey,
                             pk: &NodePublicKey,
                             seq: u32,
                             close_time: u32,
                             prev: [u8; 32],
                             tx_set: [u8; 32]| {
            let mut body = [0u8; 72];
            body[0..4].copy_from_slice(&seq.to_be_bytes());
            body[4..8].copy_from_slice(&close_time.to_be_bytes());
            body[8..40].copy_from_slice(&prev);
            body[40..72].copy_from_slice(&tx_set);
            let sig = sk
                .sign_prefixed(KeyType::Ed25519, HashPrefix::Proposal, &[&body])
                .unwrap();
            try_pack_proposal_wire(seq, close_time, &prev, &tx_set, pk.as_bytes(), &sig.0).unwrap()
        };

        // 3 honest validators propose for honest_prev.
        let honest_prev = [0xAAu8; 32];
        let honest_tx_set = [0xBBu8; 32];
        for (_, e) in vals.iter().take(3) {
            let wire = sign_proposal(&e.0, &e.1, 1, 200, honest_prev, honest_tx_set);
            let res = verifier.verify_proposal_bytes_at(&wire, Some(200)).unwrap();
            assert!(res.in_unl);
            assert!(!res.converged);
        }
        assert_eq!(
            verifier.latest_proposal_round().unwrap().previous_ledger,
            hex::encode(honest_prev).to_uppercase()
        );
        assert_eq!(verifier.latest_proposal_round().unwrap().total_proposers, 3);

        // Compromised validator 4 spams 16 distinct bogus previous_ledger hashes.
        let (_, bad_e) = &vals[4];
        for i in 0..16u32 {
            let mut bogus_prev = [0x99u8; 32];
            bogus_prev[..4].copy_from_slice(&i.to_be_bytes());
            let wire = sign_proposal(&bad_e.0, &bad_e.1, 1, 201, bogus_prev, [0xCCu8; 32]);
            let res = verifier.verify_proposal_bytes_at(&wire, Some(201)).unwrap();
            assert!(res.in_unl);
            assert!(!res.converged);
        }

        // Honest round must still retain 3 proposers and remain latest_proposal_round.
        assert_eq!(
            verifier
                .proposals_by_prev
                .get(&honest_prev)
                .map(HashMap::len),
            Some(3)
        );
        assert_eq!(
            verifier.latest_proposal_round().unwrap().previous_ledger,
            hex::encode(honest_prev).to_uppercase()
        );
        assert_eq!(verifier.latest_proposal_round().unwrap().total_proposers, 3);

        // 4th honest validator arrives and converges the honest round.
        let wire4 = sign_proposal(
            &vals[3].1 .0,
            &vals[3].1 .1,
            1,
            202,
            honest_prev,
            honest_tx_set,
        );
        let res4 = verifier
            .verify_proposal_bytes_at(&wire4, Some(202))
            .unwrap();
        assert!(res4.converged);
        assert_eq!(res4.leading_proposers, 4);
        assert!(verifier.latest_proposal_round().unwrap().converged);
    }

    #[test]
    fn ingest_unl_rejects_zero_timestamp_and_expired_or_inverted_bounds() {
        let pub_m = make_keypair(220);
        let pub_e = make_keypair(221);
        let val = (make_keypair(222), make_keypair(223));
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();

        let man = make_manifest_bytes(&val.0 .0, &val.0 .1, Some((&val.1 .0, &val.1 .1)), 1);
        // Valid signed v1 UNL JSON omitting `effective` (defaults to 0) with expiration = 500.
        let unl = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            1,
            500,
            &[(&val.0 .1, Some(man))],
        );

        // now_ripple_epoch == 0 must fail closed and leave unl_count() == 0.
        let err = verifier.ingest_unl(&unl, 0).unwrap_err();
        assert!(matches!(err, LightError::Verification(_)));
        assert_eq!(verifier.unl_count(), 0);

        // Expired timestamp (now >= expiration) must fail.
        let err = verifier.ingest_unl(&unl, 500).unwrap_err();
        assert!(matches!(err, LightError::Verification(_)));
        assert_eq!(verifier.unl_count(), 0);

        // Valid timestamp succeeds.
        assert!(verifier.ingest_unl(&unl, 200).is_ok());
        assert_eq!(verifier.unl_count(), 1);
    }

    #[test]
    fn try_pack_proposal_wire_rejects_oversized_pubkey_and_signature() {
        let val = make_keypair(230);
        let prev = [0x11u8; 32];
        let tx_set = [0x22u8; 32];
        let mut body = [0u8; 72];
        body[0..4].copy_from_slice(&1u32.to_be_bytes());
        body[4..8].copy_from_slice(&200u32.to_be_bytes());
        body[8..40].copy_from_slice(&prev);
        body[40..72].copy_from_slice(&tx_set);
        let sig = val
            .0
            .sign_prefixed(KeyType::Ed25519, HashPrefix::Proposal, &[&body])
            .unwrap();

        // 289-byte pubkey wraps to 33 as u8 and embeds a valid length+signature in the overflow.
        let mut forged_pk = Vec::with_capacity(289);
        forged_pk.extend_from_slice(val.1.as_bytes());
        forged_pk.extend_from_slice(&(sig.0.len() as u16).to_be_bytes());
        forged_pk.extend_from_slice(&sig.0);
        forged_pk.resize(289, 0u8);

        let err = try_pack_proposal_wire(1, 200, &prev, &tx_set, &forged_pk, &[]).unwrap_err();
        assert!(matches!(err, LightError::Encoding(_)));

        // Oversized signature (> u16::MAX and > MAX_PROPOSAL_BYTES) rejected.
        let big_sig = vec![0xAAu8; usize::from(u16::MAX) + 1];
        let err =
            try_pack_proposal_wire(1, 200, &prev, &tx_set, val.1.as_bytes(), &big_sig).unwrap_err();
        assert!(matches!(err, LightError::Encoding(_)));

        // Valid lengths succeed.
        let ok = try_pack_proposal_wire(1, 200, &prev, &tx_set, val.1.as_bytes(), &sig.0).unwrap();
        assert_eq!(ok.len(), 75 + val.1.as_bytes().len() + sig.0.len());
    }

    #[test]
    fn stale_converged_proposal_replay_cannot_rollback_latest_proposal_round() {
        let pub_m = make_keypair(240);
        let pub_e = make_keypair(241);
        let vals: Vec<_> = (0..5)
            .map(|i| (make_keypair(242 + i * 2), make_keypair(243 + i * 2)))
            .collect();
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();
        let entries: Vec<_> = vals
            .iter()
            .map(|(m, e)| {
                let man = make_manifest_bytes(&m.0, &m.1, Some((&e.0, &e.1)), 1);
                (&m.1, Some(man))
            })
            .collect();
        let unl = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            1,
            5000,
            &entries,
        );
        verifier.ingest_unl(&unl, 200).unwrap();
        assert_eq!(verifier.quorum_required(), 4);

        let sign_proposal = |sk: &NodePrivateKey,
                             pk: &NodePublicKey,
                             seq: u32,
                             close_time: u32,
                             prev: [u8; 32],
                             tx_set: [u8; 32]| {
            let mut body = [0u8; 72];
            body[0..4].copy_from_slice(&seq.to_be_bytes());
            body[4..8].copy_from_slice(&close_time.to_be_bytes());
            body[8..40].copy_from_slice(&prev);
            body[40..72].copy_from_slice(&tx_set);
            let sig = sk
                .sign_prefixed(KeyType::Ed25519, HashPrefix::Proposal, &[&body])
                .unwrap();
            try_pack_proposal_wire(seq, close_time, &prev, &tx_set, pk.as_bytes(), &sig.0).unwrap()
        };

        // Converge older round `old_prev` at close_time = 200.
        let old_prev = [0x10u8; 32];
        let old_tx_set = [0x11u8; 32];
        let mut old_wires = Vec::new();
        for (_, e) in vals.iter().take(4) {
            let wire = sign_proposal(&e.0, &e.1, 1, 200, old_prev, old_tx_set);
            verifier.verify_proposal_bytes_at(&wire, Some(200)).unwrap();
            old_wires.push(wire);
        }
        assert!(verifier.latest_proposal_round().unwrap().converged);
        assert_eq!(
            verifier.latest_proposal_round().unwrap().previous_ledger,
            hex::encode(old_prev).to_uppercase()
        );

        // Advance to a newer converged round `mid_prev` at close_time = 205.
        let mid_prev = [0x20u8; 32];
        let mid_tx_set = [0x21u8; 32];
        for (_, e) in vals.iter().take(4) {
            let wire = sign_proposal(&e.0, &e.1, 1, 205, mid_prev, mid_tx_set);
            verifier.verify_proposal_bytes_at(&wire, Some(205)).unwrap();
        }
        assert_eq!(
            verifier.latest_proposal_round().unwrap().previous_ledger,
            hex::encode(mid_prev).to_uppercase()
        );

        // Replaying an exact duplicate or higher-seq proposal from older `old_prev`
        // (close_time = 200 < 205) must not roll back `latest_proposal_round`.
        verifier
            .verify_proposal_bytes_at(&old_wires[0], Some(205))
            .unwrap();
        let stale_higher_seq =
            sign_proposal(&vals[0].1 .0, &vals[0].1 .1, 2, 200, old_prev, old_tx_set);
        verifier
            .verify_proposal_bytes_at(&stale_higher_seq, Some(205))
            .unwrap();
        assert_eq!(
            verifier.latest_proposal_round().unwrap().previous_ledger,
            hex::encode(mid_prev).to_uppercase()
        );

        // Quorum-validate `tip_prev`, then receive 1 proposal on `tip_prev` (not yet converged).
        let tip_prev = [0x30u8; 32];
        for (_, e) in vals.iter().take(4) {
            let v = make_validation_bytes(&e.0, &e.1, tip_prev, 10, VF_FULL_VALIDATION, 210);
            verifier.verify_validation_bytes_at(&v, 210).unwrap();
        }
        let tip_wire = sign_proposal(&vals[0].1 .0, &vals[0].1 .1, 1, 210, tip_prev, [0x31u8; 32]);
        verifier
            .verify_proposal_bytes_at(&tip_wire, Some(210))
            .unwrap();
        assert_eq!(
            verifier.latest_proposal_round().unwrap().previous_ledger,
            hex::encode(tip_prev).to_uppercase()
        );

        // Even a higher-seq, equal-close-time proposal on older converged `old_prev`
        // must not replace the active tip round matching `latest_quorum_hash`.
        let old_converged_replay =
            sign_proposal(&vals[0].1 .0, &vals[0].1 .1, 3, 210, old_prev, old_tx_set);
        verifier
            .verify_proposal_bytes_at(&old_converged_replay, Some(210))
            .unwrap();
        assert_eq!(
            verifier.latest_proposal_round().unwrap().previous_ledger,
            hex::encode(tip_prev).to_uppercase()
        );
    }

    #[test]
    fn proposal_round_does_not_replace_equal_close_time_converged_or_decrease_close_time() {
        let pub_m = make_keypair(200);
        let pub_e = make_keypair(201);
        let vals: Vec<_> = (0..5)
            .map(|i| (make_keypair(202 + i * 2), make_keypair(203 + i * 2)))
            .collect();
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();
        let entries: Vec<_> = vals
            .iter()
            .map(|(m, e)| {
                let man = make_manifest_bytes(&m.0, &m.1, Some((&e.0, &e.1)), 1);
                (&m.1, Some(man))
            })
            .collect();
        let unl = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            1,
            5000,
            &entries,
        );
        verifier.ingest_unl(&unl, 300).unwrap();
        assert_eq!(verifier.quorum_required(), 4);

        let sign_proposal = |sk: &NodePrivateKey,
                             pk: &NodePublicKey,
                             seq: u32,
                             close_time: u32,
                             prev: [u8; 32],
                             tx_set: [u8; 32]| {
            let mut body = [0u8; 72];
            body[0..4].copy_from_slice(&seq.to_be_bytes());
            body[4..8].copy_from_slice(&close_time.to_be_bytes());
            body[8..40].copy_from_slice(&prev);
            body[40..72].copy_from_slice(&tx_set);
            let sig = sk
                .sign_prefixed(KeyType::Ed25519, HashPrefix::Proposal, &[&body])
                .unwrap();
            try_pack_proposal_wire(seq, close_time, &prev, &tx_set, pk.as_bytes(), &sig.0).unwrap()
        };

        // Converge round A at close_time = 300.
        let prev_a = [0x40u8; 32];
        let tx_a = [0x41u8; 32];
        for (_, e) in vals.iter().take(4) {
            let w = sign_proposal(&e.0, &e.1, 1, 300, prev_a, tx_a);
            verifier.verify_proposal_bytes_at(&w, Some(300)).unwrap();
        }
        assert!(verifier.latest_proposal_round().unwrap().converged);
        assert_eq!(verifier.latest_proposal_round().unwrap().close_time, 300);

        // A later proposal on the same round A with lower close_time must not decrease close_time.
        let lower_ct = sign_proposal(&vals[4].1 .0, &vals[4].1 .1, 1, 290, prev_a, tx_a);
        verifier
            .verify_proposal_bytes_at(&lower_ct, Some(300))
            .unwrap();
        assert_eq!(verifier.latest_proposal_round().unwrap().close_time, 300);

        // Converging another round B at the exact same close_time = 300 must not replace
        // already-converged round A when neither matches `latest_quorum_hash`.
        let prev_b = [0x50u8; 32];
        let tx_b = [0x51u8; 32];
        for (_, e) in vals.iter().take(4) {
            let w = sign_proposal(&e.0, &e.1, 1, 300, prev_b, tx_b);
            verifier.verify_proposal_bytes_at(&w, Some(300)).unwrap();
        }
        assert_eq!(
            verifier.latest_proposal_round().unwrap().previous_ledger,
            hex::encode(prev_a).to_uppercase()
        );
    }

    #[test]
    fn skewed_proposal_close_time_does_not_block_advancing_to_quorum_round() {
        let pub_m = make_keypair(220);
        let pub_e = make_keypair(221);
        let vals: Vec<_> = (0..5)
            .map(|i| (make_keypair(222 + i * 2), make_keypair(223 + i * 2)))
            .collect();
        let mut verifier = LightVerifier::new(&hex::encode(pub_m.1.as_bytes())).unwrap();
        let entries: Vec<_> = vals
            .iter()
            .map(|(m, e)| {
                let man = make_manifest_bytes(&m.0, &m.1, Some((&e.0, &e.1)), 1);
                (&m.1, Some(man))
            })
            .collect();
        let unl = make_unl_json(
            (&pub_m.0, &pub_m.1),
            Some((&pub_e.0, &pub_e.1)),
            1,
            1,
            5000,
            &entries,
        );
        verifier.ingest_unl(&unl, 200).unwrap();
        assert_eq!(verifier.quorum_required(), 4);

        let sign_proposal = |sk: &NodePrivateKey,
                             pk: &NodePublicKey,
                             seq: u32,
                             close_time: u32,
                             prev: [u8; 32],
                             tx_set: [u8; 32]| {
            let mut body = [0u8; 72];
            body[0..4].copy_from_slice(&seq.to_be_bytes());
            body[4..8].copy_from_slice(&close_time.to_be_bytes());
            body[8..40].copy_from_slice(&prev);
            body[40..72].copy_from_slice(&tx_set);
            let sig = sk
                .sign_prefixed(KeyType::Ed25519, HashPrefix::Proposal, &[&body])
                .unwrap();
            try_pack_proposal_wire(seq, close_time, &prev, &tx_set, pk.as_bytes(), &sig.0).unwrap()
        };

        // Converge round `prev_1` at close_time = 200 (now = 200).
        let prev_1 = [0x60u8; 32];
        let tx_1 = [0x61u8; 32];
        for (_, e) in vals.iter().take(4) {
            let w = sign_proposal(&e.0, &e.1, 1, 200, prev_1, tx_1);
            verifier.verify_proposal_bytes_at(&w, Some(200)).unwrap();
        }
        assert!(verifier.latest_proposal_round().unwrap().converged);
        assert_eq!(verifier.latest_proposal_round().unwrap().close_time, 200);

        // Ingest one valid UNL proposal on `prev_1` with skewed close_time = 500.
        let skewed = sign_proposal(&vals[4].1 .0, &vals[4].1 .1, 1, 500, prev_1, tx_1);
        verifier
            .verify_proposal_bytes_at(&skewed, Some(200))
            .unwrap();
        assert_eq!(verifier.latest_proposal_round().unwrap().close_time, 200);

        // Reach 4/5 validation quorum on `prev_2` at now = 205.
        let prev_2 = [0x70u8; 32];
        for (_, e) in vals.iter().take(4) {
            let v = make_validation_bytes(&e.0, &e.1, prev_2, 20, VF_FULL_VALIDATION, 205);
            verifier.verify_validation_bytes_at(&v, 205).unwrap();
        }

        // Ingest a proposal on `prev_2` with close_time = 205 and assert advance.
        let p2 = sign_proposal(&vals[0].1 .0, &vals[0].1 .1, 1, 205, prev_2, [0x71u8; 32]);
        verifier.verify_proposal_bytes_at(&p2, Some(205)).unwrap();
        let latest = verifier.latest_proposal_round().unwrap();
        assert_eq!(latest.previous_ledger, hex::encode(prev_2).to_uppercase());
        assert_eq!(latest.close_time, 205);
    }
}
