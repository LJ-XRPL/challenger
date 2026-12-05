//! UniFFI bindings for native iOS (Swift) and Android (Kotlin) Challenger Light apps.
//!
//! Wraps [`xrpl_light_core::LightVerifier`] in a thread-safe `uniffi::Object` so mobile apps
//! verify UNL manifests, `VAL\0` validator signatures, 80% quorum, `LWR\0` headers, and
//! 16-way SHAMap Merkle proofs natively on-device.

use std::sync::{RwLock, RwLockReadGuard, RwLockWriteGuard};

use xrpl_light_core::{account_to_keylet_hex, fee_settings_keylet_hex, LightVerifier};

uniffi::setup_scaffolding!();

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
    let bytes = hex::decode(hex_str.trim()).map_err(|e| FfiLightError::Encoding {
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
        quorum_count: r.quorum_count as u32,
        quorum_required: r.quorum_required as u32,
        quorum_met: r.quorum_met,
        total_verified_sigs: r.total_verified_sigs,
    }
}

#[uniffi::export]
impl ChallengerLightVerifier {
    /// Creates a new verifier pinned to `publisher_key_hex` (33-byte hex public key).
    #[uniffi::constructor]
    pub fn new(publisher_key_hex: String) -> Result<Self, FfiLightError> {
        let v = LightVerifier::new(&publisher_key_hex)?;
        Ok(Self {
            inner: RwLock::new(v),
        })
    }

    /// Cryptographically verifies a signed UNL JSON document.
    pub fn ingest_unl(
        &self,
        unl_json: String,
        now_ripple_epoch: u32,
    ) -> Result<FfiUnlSummary, FfiLightError> {
        let mut guard = self.write_inner()?;
        let s = guard.ingest_unl(&unl_json, now_ripple_epoch)?;
        Ok(FfiUnlSummary {
            sequence: s.sequence,
            expiration: s.expiration,
            validator_count: s.validator_count as u32,
            quorum_required: s.quorum_required as u32,
            manifests_verified: s.manifests_verified as u32,
        })
    }

    /// Cryptographically verifies a live `TMManifest` (`MNF\0`) blob.
    pub fn ingest_manifest_bytes(&self, bytes: Vec<u8>) -> Result<bool, FfiLightError> {
        let mut guard = self.write_inner()?;
        Ok(guard.ingest_manifest_bytes(&bytes))
    }

    /// Verifies a raw `STValidation` signature (`VAL\0`) and updates 80% UNL quorum.
    pub fn verify_validation_bytes(
        &self,
        bytes: Vec<u8>,
    ) -> Result<FfiValidationResult, FfiLightError> {
        let mut guard = self.write_inner()?;
        let r = guard.verify_validation_bytes(&bytes)?;
        Ok(map_validation_result(r))
    }

    /// Verifies a raw `STValidation` signature (`VAL\0`) with explicit `±300s` `SigningTime`
    /// clock-skew enforcement against `now_ripple_epoch`, and updates 80% UNL quorum.
    pub fn verify_validation_bytes_at(
        &self,
        raw_bytes: Vec<u8>,
        now_ripple_epoch: u32,
    ) -> Result<FfiValidationResult, FfiLightError> {
        let mut guard = self.write_inner()?;
        let r = guard.verify_validation_bytes_at(&raw_bytes, now_ripple_epoch)?;
        Ok(map_validation_result(r))
    }

    /// Verifies a 118-byte (or 150-byte) raw `LedgerHeader` (`LWR\0`).
    pub fn verify_ledger_header_bytes(
        &self,
        bytes: Vec<u8>,
    ) -> Result<FfiHeaderResult, FfiLightError> {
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
    }

    /// Verifies a 16-way SHAMap Merkle proof for a classic `r...` XRPL address.
    pub fn verify_account_proof(
        &self,
        ledger_hash_hex: String,
        ledger_header_bytes: Option<Vec<u8>>,
        address: String,
        path_nodes: Vec<Vec<u8>>,
    ) -> Result<FfiAccountProof, FfiLightError> {
        let lh = decode_hash32(&ledger_hash_hex, "ledger_hash")?;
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
            path_depth: p.path_depth as u32,
            balance_drops: p.balance_drops,
            balance_xrp: p.balance_xrp,
            sequence: p.sequence,
            owner_count: p.owner_count,
            flags: p.flags,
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
        let lh = decode_hash32(&ledger_hash_hex, "ledger_hash")?;
        let key = decode_hash32(&keylet_hex, "keylet")?;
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
            path_depth: p.path_depth as u32,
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
        let lh = decode_hash32(&ledger_hash_hex, "ledger_hash")?;
        let tx_hash = decode_hash32(&tx_hash_hex, "tx_hash")?;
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
            path_depth: p.path_depth as u32,
        })
    }

    /// Returns `true` if the publisher is revoked or the loaded UNL is expired at `now_ripple_epoch`.
    pub fn is_unl_expired(&self, now_ripple_epoch: u32) -> Result<bool, FfiLightError> {
        let guard = self.read_inner()?;
        Ok(guard.is_unl_expired(now_ripple_epoch))
    }

    /// Returns the latest quorum-validated ledger sequence number (or `0` if none yet).
    pub fn latest_quorum_seq(&self) -> Result<u32, FfiLightError> {
        let guard = self.read_inner()?;
        Ok(guard.latest_quorum_tip().map_or(0, |(_, seq)| seq))
    }
}

/// Converts a classic `r...` XRPL address into its 32-byte `AccountRoot` SHAMap keylet hex.
#[uniffi::export]
pub fn account_to_keylet(address: String) -> Result<String, FfiLightError> {
    account_to_keylet_hex(&address).map_err(Into::into)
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
    }
}
