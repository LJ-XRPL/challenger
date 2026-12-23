//! UniFFI bindings for native iOS (Swift) and Android (Kotlin) Challenger Light apps.
//!
//! Wraps [`xrpl_light_core::LightVerifier`] in a thread-safe `uniffi::Object` so mobile apps
//! verify UNL manifests, `VAL\0` validator signatures, 80% quorum, `LWR\0` headers, and
//! 16-way SHAMap Merkle proofs natively on-device.

use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use xrpl_light_core::{account_to_keylet_hex, fee_settings_keylet_hex, LightVerifier};

uniffi::setup_scaffolding!();

const MAX_UNL_JSON: usize = 2 * 1024 * 1024;
const MAX_HASH_HEX: usize = 128;
const MAX_ADDRESS_LEN: usize = 128;
const MAX_MANIFEST_BYTES: usize = 16 * 1024;
const MAX_VALIDATION_BYTES: usize = 16 * 1024;
const MAX_LEDGER_HEADER_BYTES: usize = 256;
/// Maximum SHAMap inclusion proof node count: up to 64 inner nodes (`MAX_DEPTH`) plus 1 leaf.
const MAX_PROOF_NODES: usize = 65;
const MAX_PROOF_TOTAL_BYTES: usize = 256 * 1024;

fn ffi_catch_unwind<T>(f: impl FnOnce() -> Result<T, FfiLightError>) -> Result<T, FfiLightError> {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| {
        Err(FfiLightError::Verification {
            msg: "internal verifier panic caught at FFI boundary".to_owned(),
        })
    })
}

fn saturating_u32(n: usize) -> u32 {
    u32::try_from(n).unwrap_or(u32::MAX)
}

fn check_max_len(label: &str, len: usize, max: usize) -> Result<(), FfiLightError> {
    if len > max {
        Err(FfiLightError::Encoding {
            msg: format!("{label} exceeds maximum length of {max} bytes ({len} bytes)"),
        })
    } else {
        Ok(())
    }
}

fn check_proof_nodes(path_nodes: &[Vec<u8>]) -> Result<(), FfiLightError> {
    if path_nodes.len() > MAX_PROOF_NODES {
        return Err(FfiLightError::Encoding {
            msg: format!(
                "proof path exceeds maximum node count of {MAX_PROOF_NODES} ({} nodes)",
                path_nodes.len()
            ),
        });
    }
    let total_bytes: usize = path_nodes
        .iter()
        .map(Vec::len)
        .fold(0usize, usize::saturating_add);
    check_max_len("proof path", total_bytes, MAX_PROOF_TOTAL_BYTES)
}

/// Error returned across the UniFFI boundary to Swift/Kotlin callers.
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum FfiLightError {
    /// Invalid hex/Base58 input.
    #[error("encoding error: {msg}")]
    Encoding { msg: String },
    /// Cryptographic verification failed (tampered UNL, signature, header, or SHAMap proof).
    #[error("verification failed: {msg}")]
    Verification { msg: String },
    /// Required state (e.g. ledger header) is not yet available.
    #[error("not ready: {msg}")]
    NotReady { msg: String },
}

impl From<xrpl_light_core::LightError> for FfiLightError {
    fn from(err: xrpl_light_core::LightError) -> Self {
        match err {
            xrpl_light_core::LightError::Encoding(msg) => Self::Encoding { msg },
            xrpl_light_core::LightError::Verification(msg) => Self::Verification { msg },
            xrpl_light_core::LightError::NotReady(msg) => Self::NotReady { msg },
            xrpl_light_core::LightError::LedgerNotQuorumValidated(h) => Self::Verification {
                msg: format!("ledger {} has not reached 80% UNL quorum", hex::encode(h)),
            },
        }
    }
}

/// Summary of a cryptographically verified UNL.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiUnlSummary {
    pub sequence: u32,
    pub expiration: u32,
    pub validator_count: u32,
    pub quorum_required: u32,
    pub manifests_verified: u32,
}

/// Result of verifying a raw `STValidation`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiValidationResult {
    pub valid_sig: bool,
    pub on_unl: bool,
    pub ledger_hash: String,
    pub ledger_seq: u32,
    pub validator_master: String,
    pub signing_key: String,
    pub quorum_count: u32,
    pub quorum_required: u32,
    pub quorum_met: bool,
    pub total_verified_sigs: u64,
}

/// Result of verifying a canonical `LedgerHeader`.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiHeaderResult {
    pub ledger_seq: u32,
    pub hash: String,
    pub parent_hash: String,
    pub account_hash: String,
    pub tx_hash: String,
    pub drops: String,
    pub close_time: u32,
    pub quorum_validated: bool,
    pub parent_linked: bool,
}

/// Result of verifying an `AccountRoot` SHAMap Merkle proof.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiAccountProof {
    pub verified: bool,
    pub quorum_validated: bool,
    pub included: bool,
    pub address: String,
    pub keylet: String,
    pub ledger_seq: u32,
    pub ledger_hash: String,
    pub account_hash: String,
    pub path_depth: u32,
    pub balance_drops: Option<String>,
    pub balance_xrp: Option<String>,
    pub sequence: Option<u32>,
    pub owner_count: Option<u32>,
    pub flags: Option<u32>,
}

/// Result of verifying an arbitrary state `SHAMap` entry proof.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiStateProof {
    pub included: bool,
    pub quorum_validated: bool,
    pub ledger_seq: u32,
    pub ledger_hash: String,
    pub raw_sle_opt: Option<Vec<u8>>,
    pub path_depth: u32,
}

/// Result of verifying a transaction + metadata `SHAMap` proof.
#[derive(Debug, Clone, uniffi::Record)]
pub struct FfiTxProof {
    pub included: bool,
    pub quorum_validated: bool,
    pub ledger_seq: u32,
    pub ledger_hash: String,
    pub tx_hash: String,
    pub raw_tx_opt: Option<Vec<u8>>,
    pub raw_meta_opt: Option<Vec<u8>>,
    pub path_depth: u32,
}

/// Thread-safe UniFFI wrapper around [`xrpl_light_core::LightVerifier`].
#[derive(uniffi::Object)]
pub struct ChallengerLightVerifier {
    inner: RwLock<LightVerifier>,
}

impl ChallengerLightVerifier {
    fn read_inner(&self) -> Result<RwLockReadGuard<'_, LightVerifier>, FfiLightError> {
        self.inner.read().map_err(|_| FfiLightError::Verification {
            msg: "verifier lock poisoned".to_owned(),
        })
    }

    fn write_inner(&self) -> Result<RwLockWriteGuard<'_, LightVerifier>, FfiLightError> {
        self.inner.write().map_err(|_| FfiLightError::Verification {
            msg: "verifier lock poisoned".to_owned(),
        })
    }
}

fn decode_hash32(hex_str: &str, label: &str) -> Result<[u8; 32], FfiLightError> {
    let trimmed = hex_str.trim();
    check_max_len(&format!("{label} hex"), trimmed.len(), MAX_HASH_HEX)?;
    let bytes = hex::decode(trimmed).map_err(|e| FfiLightError::Encoding {
        msg: format!("invalid {label} hex: {e}"),
    })?;
    bytes.try_into().map_err(|_| FfiLightError::Encoding {
        msg: format!("{label} must be 32 bytes"),
    })
}

fn map_validation_result(r: xrpl_light_core::ValidationResult) -> FfiValidationResult {
    FfiValidationResult {
        valid_sig: r.valid_sig,
        on_unl: r.on_unl,
        ledger_hash: r.ledger_hash,
        ledger_seq: r.ledger_seq,
        validator_master: r.validator_master,
        signing_key: r.signing_key,
        quorum_count: saturating_u32(r.quorum_count),
        quorum_required: saturating_u32(r.quorum_required),
        quorum_met: r.quorum_met,
        total_verified_sigs: r.total_verified_sigs,
    }
}

#[uniffi::export]
impl ChallengerLightVerifier {
    /// Creates a new verifier pinned to `publisher_key_hex` (33-byte hex public key).
    #[uniffi::constructor]
    pub fn new(publisher_key_hex: String) -> Result<Self, FfiLightError> {
        ffi_catch_unwind(|| {
            check_max_len(
                "publisher_key_hex",
                publisher_key_hex.trim().len(),
                MAX_HASH_HEX,
            )?;
            let v = LightVerifier::new(&publisher_key_hex)?;
            Ok(Self {
                inner: RwLock::new(v),
            })
        })
    }

    /// Cryptographically verifies a signed UNL JSON document.
    pub fn ingest_unl(
        &self,
        unl_json: String,
        now_ripple_epoch: u32,
    ) -> Result<FfiUnlSummary, FfiLightError> {
        ffi_catch_unwind(|| {
            check_max_len("unl_json", unl_json.len(), MAX_UNL_JSON)?;
            let mut guard = self.write_inner()?;
            let s = guard.ingest_unl(&unl_json, now_ripple_epoch)?;
            Ok(FfiUnlSummary {
                sequence: s.sequence,
                expiration: s.expiration,
                validator_count: saturating_u32(s.validator_count),
                quorum_required: saturating_u32(s.quorum_required),
                manifests_verified: saturating_u32(s.manifests_verified),
            })
        })
    }

    /// Cryptographically verifies a live `TMManifest` (`MNF\0`) blob.
    pub fn ingest_manifest_bytes(&self, bytes: Vec<u8>) -> Result<bool, FfiLightError> {
        ffi_catch_unwind(|| {
            check_max_len("manifest bytes", bytes.len(), MAX_MANIFEST_BYTES)?;
            let mut guard = self.write_inner()?;
            Ok(guard.ingest_manifest_bytes(&bytes))
        })
    }

    /// Verifies a raw `STValidation` signature (`VAL\0`) and updates 80% UNL quorum.
    pub fn verify_validation_bytes(
        &self,
        bytes: Vec<u8>,
    ) -> Result<FfiValidationResult, FfiLightError> {
        ffi_catch_unwind(|| {
            if bytes.is_empty() {
                return Err(FfiLightError::Encoding {
                    msg: "validation bytes must not be empty".to_owned(),
                });
            }
            check_max_len("validation bytes", bytes.len(), MAX_VALIDATION_BYTES)?;
            let mut guard = self.write_inner()?;
            let r = guard.verify_validation_bytes(&bytes)?;
            Ok(map_validation_result(r))
        })
    }

    /// Verifies a raw `STValidation` signature (`VAL\0`) with explicit `±300s` `SigningTime`
    /// clock-skew enforcement against `now_ripple_epoch`, and updates 80% UNL quorum.
    pub fn verify_validation_bytes_at(
        &self,
        raw_bytes: Vec<u8>,
        now_ripple_epoch: u32,
    ) -> Result<FfiValidationResult, FfiLightError> {
        ffi_catch_unwind(|| {
            if raw_bytes.is_empty() {
                return Err(FfiLightError::Encoding {
                    msg: "validation bytes must not be empty".to_owned(),
                });
            }
            check_max_len("validation bytes", raw_bytes.len(), MAX_VALIDATION_BYTES)?;
            let mut guard = self.write_inner()?;
            let r = guard.verify_validation_bytes_at(&raw_bytes, now_ripple_epoch)?;
            Ok(map_validation_result(r))
        })
    }

    /// Verifies a 118-byte (or 150-byte) raw `LedgerHeader` (`LWR\0`).
    pub fn verify_ledger_header_bytes(
        &self,
        bytes: Vec<u8>,
    ) -> Result<FfiHeaderResult, FfiLightError> {
        ffi_catch_unwind(|| {
            check_max_len("ledger header bytes", bytes.len(), MAX_LEDGER_HEADER_BYTES)?;
            let mut guard = self.write_inner()?;
            let h = guard.verify_ledger_header_bytes(&bytes)?;
            Ok(FfiHeaderResult {
                ledger_seq: h.ledger_seq,
                hash: h.hash,
                parent_hash: h.parent_hash,
                account_hash: h.account_hash,
                tx_hash: h.tx_hash,
                drops: h.drops,
                close_time: h.close_time,
                quorum_validated: h.quorum_validated,
                parent_linked: h.parent_linked,
            })
        })
    }

    /// Verifies a 16-way SHAMap Merkle proof for a classic `r...` XRPL address.
    pub fn verify_account_proof(
        &self,
        ledger_hash_hex: String,
        ledger_header_bytes: Option<Vec<u8>>,
        address: String,
        path_nodes: Vec<Vec<u8>>,
    ) -> Result<FfiAccountProof, FfiLightError> {
        ffi_catch_unwind(|| {
            let lh = decode_hash32(&ledger_hash_hex, "ledger_hash")?;
            check_max_len("address", address.len(), MAX_ADDRESS_LEN)?;
            if let Some(ref hdr) = ledger_header_bytes {
                check_max_len("ledger header bytes", hdr.len(), MAX_LEDGER_HEADER_BYTES)?;
            }
            check_proof_nodes(&path_nodes)?;
            let guard = self.read_inner()?;
            let p = guard.verify_account_proof_bytes(
                &lh,
                ledger_header_bytes.as_deref(),
                &address,
                &path_nodes,
            )?;
            Ok(FfiAccountProof {
                verified: p.verified,
                quorum_validated: p.quorum_validated,
                included: p.included,
                address: p.address,
                keylet: p.keylet,
                ledger_seq: p.ledger_seq,
                ledger_hash: p.ledger_hash,
                account_hash: p.account_hash,
                path_depth: saturating_u32(p.path_depth),
                balance_drops: p.balance_drops,
                balance_xrp: p.balance_xrp,
                sequence: p.sequence,
                owner_count: p.owner_count,
                flags: p.flags,
            })
        })
    }

    /// Verifies a 16-way SHAMap Merkle proof for an arbitrary 32-byte state keylet.
    pub fn verify_state_proof(
        &self,
        ledger_hash_hex: String,
        header_bytes_opt: Option<Vec<u8>>,
        keylet_hex: String,
        path_nodes: Vec<Vec<u8>>,
    ) -> Result<FfiStateProof, FfiLightError> {
        ffi_catch_unwind(|| {
            let lh = decode_hash32(&ledger_hash_hex, "ledger_hash")?;
            let key = decode_hash32(&keylet_hex, "keylet")?;
            if let Some(ref hdr) = header_bytes_opt {
                check_max_len("ledger header bytes", hdr.len(), MAX_LEDGER_HEADER_BYTES)?;
            }
            check_proof_nodes(&path_nodes)?;
            let guard = self.read_inner()?;
            let p = guard.verify_state_proof_bytes(
                &lh,
                header_bytes_opt.as_deref(),
                &key,
                &path_nodes,
            )?;
            Ok(FfiStateProof {
                included: p.entry.is_some(),
                quorum_validated: p.quorum_validated,
                ledger_seq: p.header.ledger_seq,
                ledger_hash: hex::encode(p.header.hash),
                raw_sle_opt: p.raw_sle,
                path_depth: saturating_u32(p.path_depth),
            })
        })
    }

    /// Verifies a 16-way SHAMap Merkle proof for a transaction hash against `header.tx_hash`.
    pub fn verify_tx_proof(
        &self,
        ledger_hash_hex: String,
        header_bytes_opt: Option<Vec<u8>>,
        tx_hash_hex: String,
        path_nodes: Vec<Vec<u8>>,
    ) -> Result<FfiTxProof, FfiLightError> {
        ffi_catch_unwind(|| {
            let lh = decode_hash32(&ledger_hash_hex, "ledger_hash")?;
            let tx_hash = decode_hash32(&tx_hash_hex, "tx_hash")?;
            if let Some(ref hdr) = header_bytes_opt {
                check_max_len("ledger header bytes", hdr.len(), MAX_LEDGER_HEADER_BYTES)?;
            }
            check_proof_nodes(&path_nodes)?;
            let guard = self.read_inner()?;
            let p = guard.verify_tx_proof_bytes(
                &lh,
                header_bytes_opt.as_deref(),
                &tx_hash,
                &path_nodes,
            )?;
            Ok(FfiTxProof {
                included: p.tx.is_some(),
                quorum_validated: p.quorum_validated,
                ledger_seq: p.header.ledger_seq,
                ledger_hash: hex::encode(p.header.hash),
                tx_hash: hex::encode(tx_hash),
                raw_tx_opt: p.raw_tx,
                raw_meta_opt: p.raw_meta,
                path_depth: saturating_u32(p.path_depth),
            })
        })
    }

    /// Returns `true` if the publisher is revoked or the loaded UNL is expired at `now_ripple_epoch`.
    pub fn is_unl_expired(&self, now_ripple_epoch: u32) -> Result<bool, FfiLightError> {
        ffi_catch_unwind(|| {
            let guard = self.read_inner()?;
            Ok(guard.is_unl_expired(now_ripple_epoch))
        })
    }

    /// Returns the latest quorum-validated ledger sequence number (or `0` if none yet).
    pub fn latest_quorum_seq(&self) -> Result<u32, FfiLightError> {
        ffi_catch_unwind(|| {
            let guard = self.read_inner()?;
            Ok(guard.latest_quorum_tip().map_or(0, |(_, seq)| seq))
        })
    }
}

/// Converts a classic `r...` XRPL address into its 32-byte `AccountRoot` SHAMap keylet hex.
#[uniffi::export]
pub fn account_to_keylet(address: String) -> Result<String, FfiLightError> {
    ffi_catch_unwind(|| {
        check_max_len("address", address.len(), MAX_ADDRESS_LEN)?;
        account_to_keylet_hex(&address).map_err(Into::into)
    })
}

/// Returns the canonical 32-byte `FeeSettings` SHAMap keylet hex.
#[uniffi::export]
pub fn fee_settings_keylet() -> String {
    fee_settings_keylet_hex()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_account_and_fee_settings_keylets_work() {
        let k = account_to_keylet("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh".to_owned()).unwrap();
        assert_eq!(
            k,
            "2b6ac232aa4c4be41bf49d2459fa4a0347e1b543a4c92fcee0821c0201e2e9a8"
        );
        assert!(account_to_keylet("not-an-xrpl-address".to_owned()).is_err());

        assert_eq!(
            fee_settings_keylet(),
            "4bc50c9b0d8515d3eaae1e74b29a95804346c491ee1a95bf25e4aab854a6a651"
        );
    }

    #[test]
    fn ffi_verifier_construction_and_error_handling_without_panics() {
        // Invalid publisher key returns Encoding error without panicking.
        assert!(matches!(
            ChallengerLightVerifier::new("not-hex".to_owned()),
            Err(FfiLightError::Encoding { .. })
        ));
        assert!(matches!(
            ChallengerLightVerifier::new("deadbeef".to_owned()),
            Err(FfiLightError::Encoding { .. })
        ));

        // Valid mainnet publisher key constructs cleanly.
        let v = ChallengerLightVerifier::new(xrpl_light_core::MAINNET_PUBLISHER_KEY.to_owned())
            .unwrap();
        assert!(!v.is_unl_expired(800_000_000).unwrap());
        assert_eq!(v.latest_quorum_seq().unwrap(), 0);

        // Malformed manifest returns Ok(false), never panics.
        assert!(!v.ingest_manifest_bytes(vec![0x01, 0x02, 0x03]).unwrap());

        // Malformed validation returns Encoding error, never panics.
        assert!(matches!(
            v.verify_validation_bytes_at(vec![0xFF; 8], 800_000_000),
            Err(FfiLightError::Encoding { .. })
        ));

        // Unvalidated ledger proofs fail cleanly without panicking.
        let fake_hash = "aa".repeat(32);
        let keylet = fee_settings_keylet();
        assert!(matches!(
            v.verify_account_proof(
                fake_hash.clone(),
                None,
                "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh".to_owned(),
                vec![],
            ),
            Err(FfiLightError::Verification { .. })
        ));
        assert!(matches!(
            v.verify_state_proof(fake_hash.clone(), None, keylet, vec![]),
            Err(FfiLightError::Verification { .. })
        ));
        assert!(matches!(
            v.verify_tx_proof(fake_hash, None, "bb".repeat(32), vec![]),
            Err(FfiLightError::Verification { .. })
        ));

        // Invalid hex lengths return Encoding error.
        assert!(matches!(
            v.verify_state_proof("abcd".to_owned(), None, "1234".to_owned(), vec![]),
            Err(FfiLightError::Encoding { .. })
        ));
        assert!(matches!(
            v.verify_tx_proof("zz".repeat(32), None, "bb".repeat(32), vec![]),
            Err(FfiLightError::Encoding { .. })
        ));

        // Oversized inputs are rejected before decoding/parsing.
        assert!(matches!(
            v.ingest_unl("x".repeat(MAX_UNL_JSON + 1), 800_000_000),
            Err(FfiLightError::Encoding { .. })
        ));
        assert!(matches!(
            v.verify_state_proof("a".repeat(MAX_HASH_HEX + 1), None, "bb".repeat(32), vec![]),
            Err(FfiLightError::Encoding { .. })
        ));
        assert!(matches!(
            v.verify_account_proof(
                "aa".repeat(32),
                None,
                "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh".to_owned(),
                vec![vec![0u8; 4]; MAX_PROOF_NODES + 1],
            ),
            Err(FfiLightError::Encoding { .. })
        ));
        assert!(matches!(
            v.verify_tx_proof(
                "aa".repeat(32),
                None,
                "bb".repeat(32),
                vec![vec![0u8; MAX_PROOF_TOTAL_BYTES + 1]],
            ),
            Err(FfiLightError::Encoding { .. })
        ));
    }

    #[test]
    fn ffi_rejects_zero_length_and_oversized_buffers_on_every_entrypoint() {
        let v = ChallengerLightVerifier::new(xrpl_light_core::MAINNET_PUBLISHER_KEY.to_owned())
            .unwrap();
        let fake_hash = "aa".repeat(32);

        // Zero-length buffers fail cleanly without panicking.
        assert!(!v.ingest_manifest_bytes(Vec::new()).unwrap());
        assert!(matches!(
            v.verify_validation_bytes(Vec::new()),
            Err(FfiLightError::Encoding { .. })
        ));
        assert!(matches!(
            v.verify_validation_bytes_at(Vec::new(), 800_000_000),
            Err(FfiLightError::Encoding { .. })
        ));
        assert!(matches!(
            v.verify_ledger_header_bytes(Vec::new()),
            Err(FfiLightError::Encoding { .. })
        ));
        assert!(matches!(
            v.ingest_unl(String::new(), 800_000_000),
            Err(FfiLightError::Encoding { .. })
        ));
        assert!(matches!(
            account_to_keylet(String::new()),
            Err(FfiLightError::Encoding { .. })
        ));

        // Oversized inputs are rejected before decoding/verifying on every FFI entrypoint.
        assert!(matches!(
            v.ingest_manifest_bytes(vec![0u8; MAX_MANIFEST_BYTES + 1]),
            Err(FfiLightError::Encoding { .. })
        ));
        assert!(matches!(
            v.verify_validation_bytes(vec![0u8; MAX_VALIDATION_BYTES + 1]),
            Err(FfiLightError::Encoding { .. })
        ));
        assert!(matches!(
            v.verify_validation_bytes_at(vec![0u8; MAX_VALIDATION_BYTES + 1], 800_000_000),
            Err(FfiLightError::Encoding { .. })
        ));
        assert!(matches!(
            v.verify_ledger_header_bytes(vec![0u8; MAX_LEDGER_HEADER_BYTES + 1]),
            Err(FfiLightError::Encoding { .. })
        ));
        assert!(matches!(
            v.verify_account_proof(
                fake_hash.clone(),
                Some(vec![0u8; MAX_LEDGER_HEADER_BYTES + 1]),
                "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh".to_owned(),
                vec![],
            ),
            Err(FfiLightError::Encoding { .. })
        ));
        assert!(matches!(
            v.verify_account_proof(
                fake_hash.clone(),
                None,
                "r".repeat(MAX_ADDRESS_LEN + 1),
                vec![],
            ),
            Err(FfiLightError::Encoding { .. })
        ));
        assert!(matches!(
            v.verify_state_proof(
                fake_hash.clone(),
                Some(vec![0u8; MAX_LEDGER_HEADER_BYTES + 1]),
                fee_settings_keylet(),
                vec![],
            ),
            Err(FfiLightError::Encoding { .. })
        ));
        assert!(matches!(
            v.verify_tx_proof(
                fake_hash,
                Some(vec![0u8; MAX_LEDGER_HEADER_BYTES + 1]),
                "bb".repeat(32),
                vec![],
            ),
            Err(FfiLightError::Encoding { .. })
        ));
        assert!(matches!(
            account_to_keylet("r".repeat(MAX_ADDRESS_LEN + 1)),
            Err(FfiLightError::Encoding { .. })
        ));
        // Maximum-depth SHAMap proof has 64 inner nodes + 1 leaf = 65 nodes; 66 must be rejected.
        assert!(check_proof_nodes(&vec![vec![0u8; 32]; 65]).is_ok());
        assert!(matches!(
            check_proof_nodes(&vec![vec![0u8; 32]; 66]),
            Err(FfiLightError::Encoding { .. })
        ));
    }

    #[test]
    fn ffi_catch_unwind_and_poisoned_lock_never_unwind() {
        let caught: Result<(), FfiLightError> = ffi_catch_unwind(|| {
            panic!("simulated internal panic");
        });
        assert!(matches!(caught, Err(FfiLightError::Verification { .. })));

        // Poisoning the internal RwLock returns a clean Verification error instead of panicking.
        let v = ChallengerLightVerifier::new(xrpl_light_core::MAINNET_PUBLISHER_KEY.to_owned())
            .unwrap();
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = v.inner.write().unwrap();
            panic!("poison write lock");
        }));
        assert!(matches!(
            v.latest_quorum_seq(),
            Err(FfiLightError::Verification { .. })
        ));
        assert!(matches!(
            v.is_unl_expired(800_000_000),
            Err(FfiLightError::Verification { .. })
        ));
        assert!(matches!(
            v.ingest_manifest_bytes(vec![1, 2, 3]),
            Err(FfiLightError::Verification { .. })
        ));
    }
}
