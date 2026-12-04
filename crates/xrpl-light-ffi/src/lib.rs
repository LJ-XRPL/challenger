//! UniFFI bindings for native iOS (Swift) and Android (Kotlin) Challenger Light apps.
//!
//! Wraps [`xrpl_light_core::LightVerifier`] in a thread-safe `uniffi::Object` so mobile apps
//! verify UNL manifests, `VAL\0` validator signatures, 80% quorum, `LWR\0` headers, and
//! 16-way SHAMap Merkle proofs natively on-device.

use std::sync::Mutex;

use xrpl_light_core::{account_to_keylet_hex, LightVerifier};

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
}

/// Thread-safe UniFFI wrapper around [`xrpl_light_core::LightVerifier`].
#[derive(uniffi::Object)]
pub struct ChallengerLightVerifier {
    inner: Mutex<LightVerifier>,
}

#[uniffi::export]
impl ChallengerLightVerifier {
    /// Creates a new verifier pinned to `publisher_key_hex` (33-byte hex public key).
    #[uniffi::constructor]
    pub fn new(publisher_key_hex: String) -> Result<Self, FfiLightError> {
        let v = LightVerifier::new(&publisher_key_hex)?;
        Ok(Self {
            inner: Mutex::new(v),
        })
    }

    /// Cryptographically verifies a signed UNL JSON document.
    pub fn ingest_unl(
        &self,
        unl_json: String,
        now_ripple_epoch: u32,
    ) -> Result<FfiUnlSummary, FfiLightError> {
        let mut guard = self.inner.lock().expect("verifier lock poisoned");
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
    pub fn ingest_manifest_bytes(&self, bytes: Vec<u8>) -> bool {
        self.inner
            .lock()
            .expect("verifier lock poisoned")
            .ingest_manifest_bytes(&bytes)
    }

    /// Verifies a raw `STValidation` signature (`VAL\0`) and updates 80% UNL quorum.
    pub fn verify_validation_bytes(
        &self,
        bytes: Vec<u8>,
    ) -> Result<FfiValidationResult, FfiLightError> {
        let mut guard = self.inner.lock().expect("verifier lock poisoned");
        let r = guard.verify_validation_bytes(&bytes)?;
        Ok(FfiValidationResult {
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
        })
    }

    /// Verifies a 118-byte (or 150-byte) raw `LedgerHeader` (`LWR\0`).
    pub fn verify_ledger_header_bytes(
        &self,
        bytes: Vec<u8>,
    ) -> Result<FfiHeaderResult, FfiLightError> {
        let mut guard = self.inner.lock().expect("verifier lock poisoned");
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
        let lh_bytes = hex::decode(ledger_hash_hex.trim()).map_err(|e| FfiLightError::Encoding {
            msg: format!("invalid ledger_hash hex: {e}"),
        })?;
        let lh: [u8; 32] = lh_bytes.try_into().map_err(|_| FfiLightError::Encoding {
            msg: "ledger_hash must be 32 bytes".to_owned(),
        })?;

        let guard = self.inner.lock().expect("verifier lock poisoned");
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
        })
    }
}

/// Converts a classic `r...` XRPL address into its 32-byte `AccountRoot` SHAMap keylet hex.
#[uniffi::export]
pub fn account_to_keylet(address: String) -> Result<String, FfiLightError> {
    account_to_keylet_hex(&address).map_err(Into::into)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ffi_account_keylet_works() {
        let k = account_to_keylet("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh".to_owned()).unwrap();
        assert_eq!(
            k,
            "2b6ac232aa4c4be41bf49d2459fa4a0347e1b543a4c92fcee0821c0201e2e9a8"
        );
    }
}
