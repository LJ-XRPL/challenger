//! Challenger Light WebAssembly verifier.
//!
//! Thin `wasm-bindgen` wrapper over [`xrpl_light_core::LightVerifier`] so mobile browsers
//! verify every UNL publisher signature, validator `STValidation` signature, 80% quorum,
//! `LedgerHeader` `LWR\0` hash, and 16-way SHAMap Merkle proof locally with zero trust in any relay.

use wasm_bindgen::prelude::*;
use xrpl_light_core::{account_to_keylet_hex, LightVerifier as CoreVerifier};

/// Stateful browser-side verifier for Challenger Light.
#[wasm_bindgen]
pub struct LightVerifier {
    inner: CoreVerifier,
}

#[wasm_bindgen]
impl LightVerifier {
    /// Creates a new `LightVerifier` pinned to `publisher_key_hex` (33-byte hex public key).
    #[wasm_bindgen(constructor)]
    pub fn new(publisher_key_hex: &str) -> Result<LightVerifier, JsValue> {
        let inner =
            CoreVerifier::new(publisher_key_hex).map_err(|e| JsValue::from_str(&e.to_string()))?;
        Ok(Self { inner })
    }

    /// Cryptographically verifies a signed UNL JSON document against the pinned publisher key.
    pub fn ingest_unl(&mut self, unl_json: &str, now_ripple_epoch: u32) -> Result<String, JsValue> {
        let summary = self
            .inner
            .ingest_unl(unl_json, now_ripple_epoch)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&summary)
            .map_err(|e| JsValue::from_str(&format!("serialize error: {e}")))
    }

    /// Cryptographically verifies a live `TMManifest` (`MNF\0`) blob from raw bytes.
    pub fn ingest_manifest_bytes(&mut self, bytes: &[u8]) -> bool {
        self.inner.ingest_manifest_bytes(bytes)
    }

    /// Hex wrapper around [`Self::ingest_manifest_bytes`].
    pub fn ingest_manifest(&mut self, raw_hex: &str) -> Result<bool, JsValue> {
        let bytes = hex::decode(raw_hex.trim())
            .map_err(|e| JsValue::from_str(&format!("invalid manifest hex: {e}")))?;
        Ok(self.inner.ingest_manifest_bytes(&bytes))
    }

    /// Decodes a compact `0x04` proposal payload, verifies its `PRP\0` signature locally in WASM,
    /// checks UNL membership, and updates live consensus round convergence state.
    pub fn verify_proposal_bytes(&mut self, bytes: &[u8]) -> Result<String, JsValue> {
        let res = self
            .inner
            .verify_proposal_bytes(bytes)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&res)
            .map_err(|e| JsValue::from_str(&format!("serialize error: {e}")))
    }

    /// Decodes a raw `STValidation` binary slice, verifies its `VAL\0` signature locally in WASM,
    /// checks UNL membership, and updates quorum state.
    pub fn verify_validation_bytes(&mut self, bytes: &[u8]) -> Result<String, JsValue> {
        let res = self
            .inner
            .verify_validation_bytes(bytes)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&res)
            .map_err(|e| JsValue::from_str(&format!("serialize error: {e}")))
    }

    /// Hex wrapper around [`Self::verify_validation_bytes`].
    pub fn verify_validation(&mut self, raw_hex: &str) -> Result<String, JsValue> {
        let bytes = hex::decode(raw_hex.trim())
            .map_err(|e| JsValue::from_str(&format!("invalid validation hex: {e}")))?;
        self.verify_validation_bytes(&bytes)
    }

    /// Decodes a 118-byte (or 150-byte) raw `LedgerHeader` slice, recomputes its `LWR\0` hash,
    /// and checks parent linkage & quorum status.
    pub fn verify_ledger_header_bytes(&mut self, bytes: &[u8]) -> Result<String, JsValue> {
        let res = self
            .inner
            .verify_ledger_header_bytes(bytes)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&res)
            .map_err(|e| JsValue::from_str(&format!("serialize error: {e}")))
    }

    /// Hex wrapper around [`Self::verify_ledger_header_bytes`].
    pub fn verify_ledger_header(&mut self, raw_hex: &str) -> Result<String, JsValue> {
        let bytes = hex::decode(raw_hex.trim())
            .map_err(|e| JsValue::from_str(&format!("invalid header hex: {e}")))?;
        self.verify_ledger_header_bytes(&bytes)
    }

    /// Verifies a 16-way SHAMap Merkle proof for a classic `r...` XRPL address.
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
        let hdr_bytes = match ledger_header_hex {
            Some(h) => Some(
                hex::decode(h.trim())
                    .map_err(|e| JsValue::from_str(&format!("invalid header hex: {e}")))?,
            ),
            None => None,
        };
        let path_hex: Vec<String> = serde_json::from_str(path_hex_json)
            .map_err(|e| JsValue::from_str(&format!("invalid path_hex_json: {e}")))?;
        let mut path = Vec::with_capacity(path_hex.len());
        for node_hex in &path_hex {
            let blob = hex::decode(node_hex.trim())
                .map_err(|e| JsValue::from_str(&format!("invalid proof node hex: {e}")))?;
            path.push(blob);
        }

        let res = self
            .inner
            .verify_account_proof_bytes(&lh, hdr_bytes.as_deref(), address, &path)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&res)
            .map_err(|e| JsValue::from_str(&format!("serialize error: {e}")))
    }

    /// Verifies a 16-way SHAMap Merkle proof for an arbitrary 32-byte state key against
    /// `header.account_hash`.
    pub fn verify_state_proof(
        &self,
        ledger_hash_hex: &str,
        ledger_header_hex: Option<String>,
        key_hex: &str,
        path_hex_json: &str,
    ) -> Result<String, JsValue> {
        self.verify_state_proof_json(ledger_hash_hex, ledger_header_hex, key_hex, path_hex_json)
            .map_err(|e| JsValue::from_str(&e))
    }

    /// Verifies a 16-way SHAMap Merkle proof for a transaction hash against `header.tx_hash`.
    pub fn verify_tx_proof(
        &self,
        ledger_hash_hex: &str,
        ledger_header_hex: Option<String>,
        tx_hash_hex: &str,
        path_hex_json: &str,
    ) -> Result<String, JsValue> {
        let lh_bytes = hex::decode(ledger_hash_hex.trim())
            .map_err(|e| JsValue::from_str(&format!("invalid ledger_hash hex: {e}")))?;
        let lh: [u8; 32] = lh_bytes
            .try_into()
            .map_err(|_| JsValue::from_str("ledger_hash must be 32 bytes"))?;
        let tx_bytes = hex::decode(tx_hash_hex.trim())
            .map_err(|e| JsValue::from_str(&format!("invalid tx_hash hex: {e}")))?;
        let tx_hash: [u8; 32] = tx_bytes
            .try_into()
            .map_err(|_| JsValue::from_str("tx_hash must be 32 bytes"))?;
        let hdr_bytes = match ledger_header_hex {
            Some(h) => Some(
                hex::decode(h.trim())
                    .map_err(|e| JsValue::from_str(&format!("invalid header hex: {e}")))?,
            ),
            None => None,
        };
        let path_hex: Vec<String> = serde_json::from_str(path_hex_json)
            .map_err(|e| JsValue::from_str(&format!("invalid path_hex_json: {e}")))?;
        let mut path = Vec::with_capacity(path_hex.len());
        for node_hex in &path_hex {
            let blob = hex::decode(node_hex.trim())
                .map_err(|e| JsValue::from_str(&format!("invalid proof node hex: {e}")))?;
            path.push(blob);
        }

        let res = self
            .inner
            .verify_tx_proof_summary(&lh, hdr_bytes.as_deref(), &tx_hash, &path)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&res)
            .map_err(|e| JsValue::from_str(&format!("serialize error: {e}")))
    }
}

impl LightVerifier {
    fn verify_state_proof_json(
        &self,
        ledger_hash_hex: &str,
        ledger_header_hex: Option<String>,
        key_hex: &str,
        path_hex_json: &str,
    ) -> Result<String, String> {
        let lh_bytes = hex::decode(ledger_hash_hex.trim())
            .map_err(|e| format!("invalid ledger_hash hex: {e}"))?;
        let lh: [u8; 32] = lh_bytes
            .try_into()
            .map_err(|_| "ledger_hash must be 32 bytes".to_owned())?;
        let key_bytes =
            hex::decode(key_hex.trim()).map_err(|e| format!("invalid key hex: {e}"))?;
        let key: [u8; 32] = key_bytes
            .try_into()
            .map_err(|_| "key must be 32 bytes".to_owned())?;
        let hdr_bytes = match ledger_header_hex {
            Some(h) => Some(
                hex::decode(h.trim()).map_err(|e| format!("invalid header hex: {e}"))?,
            ),
            None => None,
        };
        let path_hex: Vec<String> = serde_json::from_str(path_hex_json)
            .map_err(|e| format!("invalid path_hex_json: {e}"))?;
        let mut path = Vec::with_capacity(path_hex.len());
        for node_hex in &path_hex {
            let blob = hex::decode(node_hex.trim())
                .map_err(|e| format!("invalid proof node hex: {e}"))?;
            path.push(blob);
        }

        let res = self
            .inner
            .verify_state_proof_summary(&lh, hdr_bytes.as_deref(), &key, &path)
            .map_err(|e| e.to_string())?;
        serde_json::to_string(&res).map_err(|e| format!("serialize error: {e}"))
    }
}

/// Converts a classic `r...` XRPL address into its 32-byte `AccountRoot` SHAMap keylet hex.
#[wasm_bindgen]
pub fn account_to_keylet(address: &str) -> Result<String, JsValue> {
    account_to_keylet_hex(address).map_err(|e| JsValue::from_str(&e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_keylet_and_unvalidated_proof_rejection() {
        let keylet = account_to_keylet_hex("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh").unwrap();
        assert_eq!(
            keylet,
            "2b6ac232aa4c4be41bf49d2459fa4a0347e1b543a4c92fcee0821c0201e2e9a8"
        );
        let core = CoreVerifier::new(xrpl_light_core::MAINNET_PUBLISHER_KEY).unwrap();
        assert!(core
            .verify_account_proof_bytes(&[0xAA; 32], None, "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh", &[])
            .is_err());

        let wasm_verifier = LightVerifier { inner: core };
        let err = wasm_verifier
            .verify_state_proof_json(&"aa".repeat(32), None, &keylet, "[]")
            .unwrap_err();
        assert!(err.contains("80% UNL quorum"), "unexpected error: {err}");
        assert!(wasm_verifier
            .verify_state_proof_json("not-hex", None, &keylet, "[]")
            .is_err());
        assert!(wasm_verifier
            .verify_state_proof_json(&"aa".repeat(32), None, "deadbeef", "[]")
            .is_err());
    }
}
