//! Pure-Rust, zero-trust XRP Ledger light-client verifier.
//!
//! Verifies:
//! 1. Signed UNL publisher manifests (`MNF\0`), UNL blob signatures, and validator manifests.
//! 2. Live `STValidation` signatures (`VAL\0`, secp256k1 & Ed25519) and 80% UNL quorum.
//! 3. Canonical 118-byte `LedgerHeader` `LWR\0` hashes and `parent_hash` chain linkage.
//! 4. 16-way SHAMap Merkle inclusion & exclusion proofs against `header.account_hash`.

use std::collections::{HashMap, HashSet};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use xrpl_codec::{
    deserialize_with_options, read_vl, serialize_for_signing, sf, stobject_to_json,
    verify_validation_signature, STAmount, STObject,
};
use xrpl_crypto::{sha512_half_chunks, AccountId, HashPrefix, NodePublicKey};
use xrpl_shamap::{
    LedgerHeader, SHAMapKind, SHAMapProof, SHAMapProofOutcome, LEDGER_HEADER_HASHED_LEN,
    LEDGER_HEADER_RAW_LEN,
};

const MAX_MANIFEST: usize = 4096;
const QUORUM_NUM: usize = 4;
const QUORUM_DEN: usize = 5;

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
        let obj = deserialize_with_options(raw, false).ok()?;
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
    /// Number of SHAMap nodes hashed along the proof path.
    pub path_depth: usize,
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

/// JSON-serializable summary of a verified SHAMap transaction proof.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxProofSummary {
    pub tx_hash: String,
    pub ledger_seq: u32,
    pub ledger_hash: String,
    pub transaction_hash: String,
    pub close_time: u32,
    pub quorum_validated: bool,
    pub included: bool,
    pub path_depth: usize,
    pub tx_type: Option<String>,
    pub account: Option<String>,
    pub tx_result: Option<String>,
    pub tx_json: Option<serde_json::Value>,
    pub meta_json: Option<serde_json::Value>,
}

/// Stateful, zero-trust XRPL light-client verifier.
pub struct LightVerifier {
    pinned_publisher: NodePublicKey,
    publisher_manifest: Option<Manifest>,
    unl_sequence: Option<u32>,
    unl_validators: HashSet<NodePublicKey>,
    manifests: HashMap<NodePublicKey, Manifest>,
    ephemeral_to_master: HashMap<NodePublicKey, NodePublicKey>,
    validations_by_ledger: HashMap<[u8; 32], HashSet<NodePublicKey>>,
    quorum_ledgers: HashSet<[u8; 32]>,
    headers: HashMap<[u8; 32], LedgerHeader>,
    latest_quorum_hash: Option<[u8; 32]>,
    latest_quorum_seq: u32,
    total_verified_sigs: u64,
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
            unl_sequence: None,
            unl_validators: HashSet::new(),
            manifests: HashMap::new(),
            ephemeral_to_master: HashMap::new(),
            validations_by_ledger: HashMap::new(),
            quorum_ledgers: HashSet::new(),
            headers: HashMap::new(),
            latest_quorum_hash: None,
            latest_quorum_seq: 0,
            total_verified_sigs: 0,
        })
    }

    /// Cryptographically verifies a signed UNL JSON document against the pinned publisher key.
    pub fn ingest_unl(
        &mut self,
        unl_json: &str,
        now_ripple_epoch: u32,
    ) -> Result<UnlSummary, LightError> {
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
            return Err(LightError::Verification(
                "publisher key has been revoked".to_owned(),
            ));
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
                    Some(m) if m.master == global.master && m.signing.is_some() => m,
                    _ => continue,
                },
                None => global,
            };
            let Ok(raw_blob) = base64::engine::general_purpose::STANDARD.decode(entry.blob.trim())
            else {
                continue;
            };
            let Ok(sig) = hex::decode(entry.signature.trim()) else {
                continue;
            };
            if !manifest.signing.unwrap().verify(&raw_blob, &sig) {
                continue;
            }
            let Ok(list) = serde_json::from_slice::<UnlList>(&raw_blob) else {
                continue;
            };
            if list.effective <= now_ripple_epoch
                && now_ripple_epoch < list.expiration
                && best
                    .as_ref()
                    .is_none_or(|(cur, _)| cur.sequence < list.sequence)
            {
                best = Some((list, manifest));
            }
        }

        let (list, manifest) = best.ok_or_else(|| {
            LightError::Verification("no valid active UNL blob found".to_owned())
        })?;

        let mut listed = HashSet::with_capacity(list.validators.len());
        let mut manifests_verified = 0usize;
        for v in &list.validators {
            let Ok(pk_bytes) = hex::decode(v.validation_public_key.trim()) else {
                continue;
            };
            let Ok(master) = NodePublicKey::from_slice(&pk_bytes) else {
                continue;
            };
            listed.insert(master);
            if let Some(m_b64) = &v.manifest {
                if let Some(m) = Manifest::from_base64(m_b64) {
                    if m.master == master {
                        self.record_manifest(m);
                        manifests_verified += 1;
                    }
                }
            }
        }

        self.publisher_manifest = Some(manifest);
        self.unl_sequence = Some(list.sequence);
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
        let Some(m) = Manifest::decode(bytes) else {
            return false;
        };
        self.record_manifest(m)
    }

    /// Decodes a raw `STValidation` binary slice, verifies its `VAL\0` signature, checks UNL
    /// membership, and updates 80% quorum state.
    pub fn verify_validation_bytes(&mut self, bytes: &[u8]) -> Result<ValidationResult, LightError> {
        let obj = deserialize_with_options(bytes, false)
            .map_err(|e| LightError::Encoding(format!("failed to decode STValidation: {e}")))?;

        let valid_sig = verify_validation_signature(&obj).unwrap_or(false);
        let signing_bytes = obj
            .get_vl(&sf::SIGNING_PUB_KEY)
            .ok_or_else(|| LightError::Encoding("validation missing SigningPubKey".to_owned()))?;
        let signing_key = NodePublicKey::from_slice(signing_bytes)
            .map_err(|e| LightError::Encoding(format!("invalid SigningPubKey: {e}")))?;
        let ledger_hash = obj
            .get_h256(&sf::LEDGER_HASH)
            .ok_or_else(|| LightError::Encoding("validation missing LedgerHash".to_owned()))?;
        let ledger_seq = obj.get_u32(&sf::LEDGER_SEQUENCE).unwrap_or(0);

        let master_key = self
            .ephemeral_to_master
            .get(&signing_key)
            .copied()
            .unwrap_or(signing_key);
        let on_unl = self.unl_validators.contains(&master_key);

        if valid_sig {
            self.total_verified_sigs += 1;
        }

        let lh = *ledger_hash.as_bytes();
        let quorum_required = self.quorum_required();
        let quorum_count = if valid_sig && on_unl {
            if self.validations_by_ledger.len() > 128 {
                self.validations_by_ledger.clear();
            }
            let set = self.validations_by_ledger.entry(lh).or_default();
            set.insert(master_key);
            let c = set.len();
            if quorum_required > 0 && c >= quorum_required {
                self.quorum_ledgers.insert(lh);
                if ledger_seq >= self.latest_quorum_seq {
                    self.latest_quorum_seq = ledger_seq;
                    self.latest_quorum_hash = Some(lh);
                }
            }
            c
        } else {
            self.validations_by_ledger.get(&lh).map_or(0, HashSet::len)
        };

        Ok(ValidationResult {
            valid_sig,
            on_unl,
            ledger_hash: hex::encode(lh),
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
        let parent_linked = self.headers.contains_key(&header.parent_hash);
        let quorum_validated = self.quorum_ledgers.contains(&header.hash);

        if self.headers.len() > 256 {
            self.headers.clear();
        }
        self.headers.insert(header.hash, header.clone());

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
        let header = if let Some(raw) = ledger_header_bytes {
            let h = decode_header_bytes(raw)?;
            if h.hash != *ledger_hash {
                return Err(LightError::Verification(
                    "ledger header hash does not match requested ledger_hash".to_owned(),
                ));
            }
            h
        } else {
            self.headers.get(ledger_hash).cloned().ok_or_else(|| {
                LightError::NotReady("ledger header not yet verified".to_owned())
            })?
        };

        let inclusion_proof = SHAMapProof {
            kind: SHAMapKind::State,
            key: *key,
            path: path.to_vec(),
            outcome: SHAMapProofOutcome::Included,
        };

        let leaf_data = match inclusion_proof.verify(&header.account_hash) {
            Ok(Some(data)) => Some(data),
            _ => {
                let empty_proof = SHAMapProof {
                    kind: SHAMapKind::State,
                    key: *key,
                    path: path.to_vec(),
                    outcome: SHAMapProofOutcome::ExcludedEmptyBranch,
                };
                if empty_proof.verify(&header.account_hash).is_ok() {
                    None
                } else {
                    // Check divergent-leaf exclusion proof (terminal node is a leaf with a different key).
                    let divergent_ok = path.first().and_then(|blob| {
                        match xrpl_shamap::DecodedNode::from_wire_bytes(blob).ok()? {
                            xrpl_shamap::DecodedNode::Leaf { key: found_key, .. }
                                if found_key != *key =>
                            {
                                let div = SHAMapProof {
                                    kind: SHAMapKind::State,
                                    key: *key,
                                    path: path.to_vec(),
                                    outcome: SHAMapProofOutcome::ExcludedDivergentLeaf {
                                        found_key,
                                    },
                                };
                                div.verify(&header.account_hash).ok()
                            }
                            _ => None,
                        }
                    });
                    if divergent_ok.is_some() {
                        None
                    } else {
                        return Err(LightError::Verification(
                            "SHAMap Merkle proof verification failed against account_hash"
                                .to_owned(),
                        ));
                    }
                }
            }
        };

        let entry = match leaf_data {
            Some(raw_sle) => Some(
                deserialize_with_options(&raw_sle, false).map_err(|e| {
                    LightError::Verification(format!("failed to decode verified SLE: {e}"))
                })?,
            ),
            None => None,
        };

        Ok(StateEntryProof {
            quorum_validated: self.quorum_ledgers.contains(&header.hash),
            header,
            entry,
            path_depth: path.len(),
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
        let header = if let Some(raw) = ledger_header_bytes {
            let h = decode_header_bytes(raw)?;
            if h.hash != *ledger_hash {
                return Err(LightError::Verification(
                    "ledger header hash does not match requested ledger_hash".to_owned(),
                ));
            }
            h
        } else {
            self.headers.get(ledger_hash).cloned().ok_or_else(|| {
                LightError::NotReady("ledger header not yet verified".to_owned())
            })?
        };

        // Empty transaction tree (zero tx_hash): proven absent with empty path.
        if header.tx_hash == [0u8; 32] {
            return Ok(TxEntryProof {
                quorum_validated: self.quorum_ledgers.contains(&header.hash),
                header,
                tx: None,
                meta: None,
                raw_tx: None,
                raw_meta: None,
                path_depth: path.len(),
            });
        }

        let inclusion_proof = SHAMapProof {
            kind: SHAMapKind::TransactionWithMeta,
            key: *tx_hash,
            path: path.to_vec(),
            outcome: SHAMapProofOutcome::Included,
        };

        let leaf_data = match inclusion_proof.verify(&header.tx_hash) {
            Ok(Some(data)) => Some(data),
            _ => {
                let empty_proof = SHAMapProof {
                    kind: SHAMapKind::TransactionWithMeta,
                    key: *tx_hash,
                    path: path.to_vec(),
                    outcome: SHAMapProofOutcome::ExcludedEmptyBranch,
                };
                if empty_proof.verify(&header.tx_hash).is_ok() {
                    None
                } else {
                    let divergent_ok = path.first().and_then(|blob| {
                        match xrpl_shamap::DecodedNode::from_wire_bytes(blob).ok()? {
                            xrpl_shamap::DecodedNode::Leaf { key: found_key, .. }
                                if found_key != *tx_hash =>
                            {
                                let div = SHAMapProof {
                                    kind: SHAMapKind::TransactionWithMeta,
                                    key: *tx_hash,
                                    path: path.to_vec(),
                                    outcome: SHAMapProofOutcome::ExcludedDivergentLeaf {
                                        found_key,
                                    },
                                };
                                div.verify(&header.tx_hash).ok()
                            }
                            _ => None,
                        }
                    });
                    if divergent_ok.is_some() {
                        None
                    } else {
                        return Err(LightError::Verification(
                            "SHAMap Merkle proof verification failed against transaction_hash"
                                .to_owned(),
                        ));
                    }
                }
            }
        };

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
        let tx_json = proof
            .tx
            .as_ref()
            .and_then(|o| stobject_to_json(o).ok());
        let meta_json = proof
            .meta
            .as_ref()
            .and_then(|o| stobject_to_json(o).ok());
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
            included,
            path_depth: proof.path_depth,
            tx_type,
            account,
            tx_result,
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
        let verified = self.verify_state_proof_bytes(ledger_hash, ledger_header_bytes, &key, path)?;

        let (included, balance_drops, balance_xrp, sequence, owner_count, flags) =
            if let Some(sle) = verified.entry {
                let drops = match sle.get_amount(&sf::BALANCE) {
                    Some(STAmount::Xrp { drops, negative }) => {
                        Some(if negative { -(drops as i64) } else { drops as i64 })
                    }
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

    /// Returns the latest verified `LedgerHeader` that has achieved >= 80% UNL quorum (if available).
    #[must_use]
    pub fn latest_quorum_header(&self) -> Option<&LedgerHeader> {
        self.latest_quorum_hash.and_then(|h| self.headers.get(&h))
    }

    /// Returns the latest quorum-validated ledger hash and sequence (even if its header is still in flight).
    #[must_use]
    pub fn latest_quorum_tip(&self) -> Option<([u8; 32], u32)> {
        self.latest_quorum_hash.map(|h| (h, self.latest_quorum_seq))
    }

    /// Looks up a previously verified header by ledger sequence.
    #[must_use]
    pub fn header_by_seq(&self, seq: u32) -> Option<&LedgerHeader> {
        self.headers.values().find(|h| h.ledger_seq == seq)
    }

    /// Looks up a previously verified header by 32-byte ledger hash.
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

    /// Returns the verified UNL sequence number, if loaded.
    #[must_use]
    pub fn unl_sequence(&self) -> Option<u32> {
        self.unl_sequence
    }

    /// Returns the minimum unique UNL validations required for 80% quorum.
    #[must_use]
    pub fn quorum_required(&self) -> usize {
        let n = self.unl_validators.len();
        if n == 0 {
            0
        } else {
            (n * QUORUM_NUM).div_ceil(QUORUM_DEN)
        }
    }

    /// Returns total cryptographically verified `STValidation` signatures seen in this session.
    #[must_use]
    pub fn total_verified_sigs(&self) -> u64 {
        self.total_verified_sigs
    }

    fn record_manifest(&mut self, m: Manifest) -> bool {
        if let Some(prev) = self.manifests.get(&m.master) {
            if m.sequence <= prev.sequence {
                return false;
            }
            if let Some(old_signing) = prev.signing {
                self.ephemeral_to_master.remove(&old_signing);
            }
        }
        if let Some(signing) = m.signing {
            self.ephemeral_to_master.insert(signing, m.master);
        }
        self.manifests.insert(m.master, m);
        true
    }
}

/// Converts a classic `r...` XRPL address into its 32-byte `AccountRoot` SHAMap keylet.
pub fn account_keylet_bytes(address: &str) -> Result<[u8; 32], LightError> {
    let account = AccountId::from_base58(address.trim())
        .map_err(|e| LightError::Encoding(format!("invalid XRPL address: {e}")))?;
    Ok(sha512_half_chunks(&[&[0x00, b'a'], account.as_bytes()]))
}

/// Converts a classic `r...` XRPL address into its 32-byte `AccountRoot` SHAMap keylet hex.
pub fn account_to_keylet_hex(address: &str) -> Result<String, LightError> {
    Ok(hex::encode(account_keylet_bytes(address)?))
}

/// Decodes a canonical 118-byte (or 150-byte) `LedgerHeader`.
pub fn decode_header_bytes(bytes: &[u8]) -> Result<LedgerHeader, LightError> {
    if bytes.len() == LEDGER_HEADER_RAW_LEN {
        LedgerHeader::decode_raw(bytes, false)
            .map_err(|e| LightError::Verification(e.to_string()))
    } else if bytes.len() == LEDGER_HEADER_HASHED_LEN {
        LedgerHeader::decode_raw(bytes, true)
            .map_err(|e| LightError::Verification(e.to_string()))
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

#[cfg(test)]
mod tests {
    use super::*;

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
}
