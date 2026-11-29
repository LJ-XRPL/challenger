//! Challenger Light WebAssembly verifier.
//!
//! Runs the real `xrpl-crypto`, `xrpl-codec`, and `xrpl-shamap` crates inside a mobile browser
//! (or Web Worker) so the phone verifies every UNL publisher signature, validator `STValidation`
//! signature, 80% UNL quorum threshold, ledger header `LWR\0` hash chain, and 16-way SHAMap
//! Merkle proof locally without trusting the relay.

use std::collections::{HashMap, HashSet};

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;
use xrpl_codec::{
    deserialize_with_options, serialize_for_signing, sf, verify_validation_signature, STAmount,
};
use xrpl_crypto::{sha512_half_chunks, AccountId, HashPrefix, NodePublicKey};
use xrpl_shamap::{
    LedgerHeader, SHAMapKind, SHAMapProof, SHAMapProofOutcome, LEDGER_HEADER_HASHED_LEN,
    LEDGER_HEADER_RAW_LEN,
};

const MAX_MANIFEST: usize = 4096;
const QUORUM_NUM: usize = 4;
const QUORUM_DEN: usize = 5;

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

#[derive(Serialize)]
struct UnlSummary {
    sequence: u32,
    expiration: u32,
    validator_count: usize,
    quorum_required: usize,
    manifests_verified: usize,
}

#[derive(Serialize)]
struct ValidationResult {
    valid_sig: bool,
    on_unl: bool,
    ledger_hash: String,
    ledger_seq: u32,
    validator_master: String,
    signing_key: String,
    quorum_count: usize,
    quorum_required: usize,
    quorum_met: bool,
    total_verified_sigs: u64,
}

#[derive(Serialize)]
struct HeaderResult {
    ledger_seq: u32,
    hash: String,
    parent_hash: String,
    account_hash: String,
    tx_hash: String,
    drops: String,
    close_time: u32,
    quorum_validated: bool,
    parent_linked: bool,
}

#[derive(Serialize)]
struct AccountProofResult {
    verified: bool,
    quorum_validated: bool,
    included: bool,
    address: String,
    keylet: String,
    ledger_seq: u32,
    ledger_hash: String,
    account_hash: String,
    path_depth: usize,
    balance_drops: Option<String>,
    balance_xrp: Option<String>,
    sequence: Option<u32>,
    owner_count: Option<u32>,
}

/// Stateful browser-side verifier for Challenger Light.
#[wasm_bindgen]
pub struct LightVerifier {
    pinned_publisher: NodePublicKey,
    publisher_manifest: Option<Manifest>,
    unl_sequence: Option<u32>,
    unl_validators: HashSet<NodePublicKey>,
    /// Master public key -> latest verified manifest.
    manifests: HashMap<NodePublicKey, Manifest>,
    /// Ephemeral signing key -> master public key.
    ephemeral_to_master: HashMap<NodePublicKey, NodePublicKey>,
    /// Ledger hash -> set of unique UNL validator master keys that signed it.
    validations_by_ledger: HashMap<[u8; 32], HashSet<NodePublicKey>>,
    /// Ledgers that have reached >= 80% UNL quorum.
    quorum_ledgers: HashSet<[u8; 32]>,
    /// Verified ledger headers keyed by hash.
    headers: HashMap<[u8; 32], LedgerHeader>,
    total_verified_sigs: u64,
}

#[wasm_bindgen]
impl LightVerifier {
    /// Creates a new `LightVerifier` pinned to `publisher_key_hex` (33-byte hex public key).
    #[wasm_bindgen(constructor)]
    pub fn new(publisher_key_hex: &str) -> Result<LightVerifier, JsValue> {
        let bytes = hex::decode(publisher_key_hex.trim())
            .map_err(|e| JsValue::from_str(&format!("invalid publisher key hex: {e}")))?;
        let pinned_publisher = NodePublicKey::from_slice(&bytes)
            .map_err(|e| JsValue::from_str(&format!("invalid publisher public key: {e}")))?;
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
            total_verified_sigs: 0,
        })
    }

    /// Cryptographically verifies a signed UNL JSON document against the pinned publisher key.
    /// Returns a JSON string with the verified UNL summary.
    pub fn ingest_unl(&mut self, unl_json: &str, now_ripple_epoch: u32) -> Result<String, JsValue> {
        let env: UnlEnvelope = serde_json::from_str(unl_json)
            .map_err(|e| JsValue::from_str(&format!("invalid UNL JSON: {e}")))?;
        let global = Manifest::from_base64(&env.manifest)
            .ok_or_else(|| JsValue::from_str("publisher manifest signature verification failed"))?;
        if global.master != self.pinned_publisher {
            return Err(JsValue::from_str(
                "UNL publisher master key does not match pinned key",
            ));
        }
        let Some(_) = global.signing else {
            return Err(JsValue::from_str("publisher key has been revoked"));
        };

        let blobs = match (env.version, env.blob, env.signature, env.blobs_v2) {
            (1, Some(blob), Some(signature), None) => vec![SignedBlob {
                blob,
                signature,
                manifest: None,
            }],
            (2, None, None, Some(blobs)) if !blobs.is_empty() && blobs.len() <= 32 => blobs,
            _ => return Err(JsValue::from_str("unsupported UNL envelope format")),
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

        let (list, manifest) =
            best.ok_or_else(|| JsValue::from_str("no valid active UNL blob found"))?;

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

        let summary = UnlSummary {
            sequence: list.sequence,
            expiration: list.expiration,
            validator_count: self.unl_validators.len(),
            quorum_required: self.quorum_required(),
            manifests_verified,
        };
        serde_json::to_string(&summary)
            .map_err(|e| JsValue::from_str(&format!("serialize error: {e}")))
    }

    /// Cryptographically verifies a live `TMManifest` (`MNF\0`) blob from raw bytes.
    pub fn ingest_manifest_bytes(&mut self, bytes: &[u8]) -> bool {
        let Some(m) = Manifest::decode(bytes) else {
            return false;
        };
        self.record_manifest(m)
    }

    /// Cryptographically verifies a live `TMManifest` (`MNF\0`) blob and updates key mappings.
    pub fn ingest_manifest(&mut self, raw_hex: &str) -> Result<bool, JsValue> {
        let bytes = hex::decode(raw_hex.trim())
            .map_err(|e| JsValue::from_str(&format!("invalid manifest hex: {e}")))?;
        Ok(self.ingest_manifest_bytes(&bytes))
    }

    /// Decodes a raw `STValidation` binary slice, verifies its `VAL\0` signature locally in WASM,
    /// checks UNL membership, and updates quorum state.
    pub fn verify_validation_bytes(&mut self, bytes: &[u8]) -> Result<String, JsValue> {
        let obj = deserialize_with_options(bytes, false)
            .map_err(|e| JsValue::from_str(&format!("failed to decode STValidation: {e}")))?;

        let valid_sig = verify_validation_signature(&obj).unwrap_or(false);
        let signing_bytes = obj
            .get_vl(&sf::SIGNING_PUB_KEY)
            .ok_or_else(|| JsValue::from_str("validation missing SigningPubKey"))?;
        let signing_key = NodePublicKey::from_slice(signing_bytes)
            .map_err(|e| JsValue::from_str(&format!("invalid SigningPubKey: {e}")))?;
        let ledger_hash = obj
            .get_h256(&sf::LEDGER_HASH)
            .ok_or_else(|| JsValue::from_str("validation missing LedgerHash"))?;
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
            }
            c
        } else {
            self.validations_by_ledger.get(&lh).map_or(0, HashSet::len)
        };

        let result = ValidationResult {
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
        };
        serde_json::to_string(&result)
            .map_err(|e| JsValue::from_str(&format!("serialize error: {e}")))
    }

    /// Hex wrapper around [`Self::verify_validation_bytes`].
    pub fn verify_validation(&mut self, raw_hex: &str) -> Result<String, JsValue> {
        let bytes = hex::decode(raw_hex.trim())
            .map_err(|e| JsValue::from_str(&format!("invalid validation hex: {e}")))?;
        self.verify_validation_bytes(&bytes)
    }

    /// Decodes a 118-byte (or 150-byte) raw `LedgerHeader` slice, recomputes its `LWR\0` hash in
    /// Rust, and checks whether it matches a quorum-validated ledger hash and links to its parent.
    pub fn verify_ledger_header_bytes(&mut self, bytes: &[u8]) -> Result<String, JsValue> {
        let header = decode_header_bytes(bytes)
            .map_err(|e| JsValue::from_str(&format!("invalid ledger header: {e}")))?;

        let parent_linked = self.headers.contains_key(&header.parent_hash);
        let quorum_validated = self.quorum_ledgers.contains(&header.hash);

        if self.headers.len() > 256 {
            self.headers.clear();
        }
        self.headers.insert(header.hash, header.clone());

        let result = HeaderResult {
            ledger_seq: header.ledger_seq,
            hash: hex::encode(header.hash),
            parent_hash: hex::encode(header.parent_hash),
            account_hash: hex::encode(header.account_hash),
            tx_hash: hex::encode(header.tx_hash),
            drops: header.drops.to_string(),
            close_time: header.close_time,
            quorum_validated,
            parent_linked,
        };
        serde_json::to_string(&result)
            .map_err(|e| JsValue::from_str(&format!("serialize error: {e}")))
    }

    /// Hex wrapper around [`Self::verify_ledger_header_bytes`].
    pub fn verify_ledger_header(&mut self, raw_hex: &str) -> Result<String, JsValue> {
        let bytes = hex::decode(raw_hex.trim())
            .map_err(|e| JsValue::from_str(&format!("invalid header hex: {e}")))?;
        self.verify_ledger_header_bytes(&bytes)
    }

    /// Verifies a 16-way SHAMap Merkle proof for an XRPL classic `r...` address against a
    /// `LedgerHeader` (either supplied in `ledger_header_hex` or previously verified by hash).
    pub fn verify_account_proof(
        &self,
        ledger_hash_hex: &str,
        ledger_header_hex: Option<String>,
        address: &str,
        path_hex_json: &str,
    ) -> Result<String, JsValue> {
        let lh_bytes = hex::decode(ledger_hash_hex.trim())
            .map_err(|e| JsValue::from_str(&format!("invalid ledger_hash hex: {e}")))?;
        let lh: [u8; 32] = lh_bytes
            .try_into()
            .map_err(|_| JsValue::from_str("ledger_hash must be 32 bytes"))?;

        let header = if let Some(hdr_hex) = ledger_header_hex {
            let raw = hex::decode(hdr_hex.trim())
                .map_err(|e| JsValue::from_str(&format!("invalid header hex: {e}")))?;
            let h = decode_header_bytes(&raw)
                .map_err(|e| JsValue::from_str(&format!("invalid ledger header: {e}")))?;
            if h.hash != lh {
                return Err(JsValue::from_str(
                    "ledger header hash does not match requested ledger_hash",
                ));
            }
            h
        } else {
            self.headers
                .get(&lh)
                .cloned()
                .ok_or_else(|| JsValue::from_str("ledger header not yet verified"))?
        };

        let key = account_keylet_bytes(address)
            .map_err(|e| JsValue::from_str(&format!("invalid XRPL address: {e}")))?;
        let path_hex: Vec<String> = serde_json::from_str(path_hex_json)
            .map_err(|e| JsValue::from_str(&format!("invalid path_hex_json: {e}")))?;
        let mut path = Vec::with_capacity(path_hex.len());
        for node_hex in &path_hex {
            let blob = hex::decode(node_hex.trim())
                .map_err(|e| JsValue::from_str(&format!("invalid proof node hex: {e}")))?;
            path.push(blob);
        }

        // Try inclusion proof first, then exclusion proofs if absent.
        let inclusion_proof = SHAMapProof {
            kind: SHAMapKind::State,
            key,
            path: path.clone(),
            outcome: SHAMapProofOutcome::Included,
        };

        let (included, leaf_data) = match inclusion_proof.verify(&header.account_hash) {
            Ok(Some(data)) => (true, Some(data)),
            _ => {
                let empty_proof = SHAMapProof {
                    kind: SHAMapKind::State,
                    key,
                    path: path.clone(),
                    outcome: SHAMapProofOutcome::ExcludedEmptyBranch,
                };
                if empty_proof.verify(&header.account_hash).is_ok() {
                    (false, None)
                } else {
                    return Err(JsValue::from_str(
                        "SHAMap Merkle proof verification failed against account_hash",
                    ));
                }
            }
        };

        let (balance_drops, balance_xrp, sequence, owner_count) = if let Some(raw_sle) = leaf_data {
            let sle = deserialize_with_options(&raw_sle, false)
                .map_err(|e| JsValue::from_str(&format!("failed to decode AccountRoot: {e}")))?;
            let drops = match sle.get_amount(&sf::BALANCE) {
                Some(STAmount::Xrp { drops, negative }) => {
                    Some(if negative { -(drops as i64) } else { drops as i64 })
                }
                _ => None,
            };
            let xrp = drops.map(format_xrp_drops);
            (
                drops.map(|d| d.to_string()),
                xrp,
                sle.get_u32(&sf::SEQUENCE),
                sle.get_u32(&sf::OWNER_COUNT),
            )
        } else {
            (None, None, None, None)
        };

        let res = AccountProofResult {
            verified: true,
            quorum_validated: self.quorum_ledgers.contains(&header.hash),
            included,
            address: address.trim().to_owned(),
            keylet: hex::encode(key),
            ledger_seq: header.ledger_seq,
            ledger_hash: hex::encode(header.hash),
            account_hash: hex::encode(header.account_hash),
            path_depth: path.len(),
            balance_drops,
            balance_xrp,
            sequence,
            owner_count,
        };
        serde_json::to_string(&res)
            .map_err(|e| JsValue::from_str(&format!("serialize error: {e}")))
    }

    fn quorum_required(&self) -> usize {
        let n = self.unl_validators.len();
        if n == 0 {
            0
        } else {
            (n * QUORUM_NUM).div_ceil(QUORUM_DEN)
        }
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

/// Converts a classic `r...` XRPL address into its 32-byte `AccountRoot` SHAMap keylet hex.
#[wasm_bindgen]
pub fn account_to_keylet(address: &str) -> Result<String, JsValue> {
    let key = account_keylet_bytes(address)
        .map_err(|e| JsValue::from_str(&format!("invalid XRPL address: {e}")))?;
    Ok(hex::encode(key))
}

fn account_keylet_bytes(address: &str) -> Result<[u8; 32], String> {
    let account = AccountId::from_base58(address.trim()).map_err(|e| e.to_string())?;
    Ok(sha512_half_chunks(&[&[0x00, b'a'], account.as_bytes()]))
}

fn decode_header_bytes(bytes: &[u8]) -> Result<LedgerHeader, String> {
    if bytes.len() == LEDGER_HEADER_RAW_LEN {
        LedgerHeader::decode_raw(bytes, false).map_err(|e| e.to_string())
    } else if bytes.len() == LEDGER_HEADER_HASHED_LEN {
        LedgerHeader::decode_raw(bytes, true).map_err(|e| e.to_string())
    } else {
        Err(format!(
            "expected 118 or 150 header bytes, got {}",
            bytes.len()
        ))
    }
}

fn format_xrp_drops(drops: i64) -> String {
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
    fn genesis_account_keylet_is_valid() {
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
