//! Challenger Light WebAssembly verifier.
//!
//! Thin `wasm-bindgen` wrapper over [`xrpl_light_core::LightVerifier`] so mobile browsers
//! verify every UNL publisher signature, validator `STValidation` signature, 80% quorum,
//! `LedgerHeader` `LWR\0` hash, and 16-way SHAMap Merkle proof locally with zero trust in any relay.

use wasm_bindgen::prelude::*;
use xrpl_light_core::{account_to_keylet_hex, LightVerifier as CoreVerifier};

const MAX_UNL_JSON: usize = 2 * 1024 * 1024;
const MAX_MANIFEST_HEX: usize = 8 * 1024;
const MAX_VALIDATION_HEX: usize = 8 * 1024;
const MAX_HEADER_HEX: usize = 512;
const MAX_HASH_HEX: usize = 128;
const MAX_PROOF_PATH_JSON: usize = 512 * 1024;

fn check_max_len(label: &str, len: usize, max: usize) -> Result<(), String> {
    if len > max {
        Err(format!("{label} exceeds maximum length of {max} bytes ({len} bytes)"))
    } else {
        Ok(())
    }
}

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = Date, js_name = now)]
    fn js_date_now_ms() -> f64;
}

/// Returns current Ripple epoch seconds (Unix seconds minus 946684800) from JS `Date.now()`
/// on wasm32 targets so browser verifiers enforce `SigningTime` freshness and UNL expiry.
#[cfg(target_arch = "wasm32")]
fn current_ripple_epoch() -> u32 {
    const RIPPLE_EPOCH_OFFSET: i64 = 946_684_800;
    let unix_secs = (js_date_now_ms() / 1000.0).floor() as i64;
    unix_secs.saturating_sub(RIPPLE_EPOCH_OFFSET).max(0) as u32
}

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
        check_max_len("unl_json", unl_json.len(), MAX_UNL_JSON)
            .map_err(|e| JsValue::from_str(&e))?;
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
        let trimmed = raw_hex.trim();
        check_max_len("manifest hex", trimmed.len(), MAX_MANIFEST_HEX)
            .map_err(|e| JsValue::from_str(&e))?;
        let bytes = hex::decode(trimmed)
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
    /// checks UNL membership and wall-clock `SigningTime` freshness, and updates quorum state.
    pub fn verify_validation_bytes(&mut self, bytes: &[u8]) -> Result<String, JsValue> {
        #[cfg(target_arch = "wasm32")]
        let res = self
            .inner
            .verify_validation_bytes_at(bytes, current_ripple_epoch())
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        #[cfg(not(target_arch = "wasm32"))]
        let res = self
            .inner
            .verify_validation_bytes(bytes)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&res)
            .map_err(|e| JsValue::from_str(&format!("serialize error: {e}")))
    }

    /// Decodes a raw `STValidation` binary slice, verifies its `VAL\0` signature locally in WASM,
    /// enforces `±300s` `SigningTime` clock-skew bounds against `now_ripple_epoch`, checks UNL
    /// membership, and updates quorum state.
    pub fn verify_validation_bytes_at(
        &mut self,
        raw: &[u8],
        now_ripple_epoch: u32,
    ) -> Result<String, JsValue> {
        let res = self
            .inner
            .verify_validation_bytes_at(raw, now_ripple_epoch)
            .map_err(|e| JsValue::from_str(&e.to_string()))?;
        serde_json::to_string(&res)
            .map_err(|e| JsValue::from_str(&format!("serialize error: {e}")))
    }

    /// Hex wrapper around [`Self::verify_validation_bytes`].
    pub fn verify_validation(&mut self, raw_hex: &str) -> Result<String, JsValue> {
        let trimmed = raw_hex.trim();
        check_max_len("validation hex", trimmed.len(), MAX_VALIDATION_HEX)
            .map_err(|e| JsValue::from_str(&e))?;
        let bytes = hex::decode(trimmed)
            .map_err(|e| JsValue::from_str(&format!("invalid validation hex: {e}")))?;
        self.verify_validation_bytes(&bytes)
    }

    /// Hex wrapper around [`Self::verify_validation_bytes_at`].
    pub fn verify_validation_at(
        &mut self,
        raw_hex: &str,
        now_ripple_epoch: u32,
    ) -> Result<String, JsValue> {
        let trimmed = raw_hex.trim();
        check_max_len("validation hex", trimmed.len(), MAX_VALIDATION_HEX)
            .map_err(|e| JsValue::from_str(&e))?;
        let bytes = hex::decode(trimmed)
            .map_err(|e| JsValue::from_str(&format!("invalid validation hex: {e}")))?;
        self.verify_validation_bytes_at(&bytes, now_ripple_epoch)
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
        let trimmed = raw_hex.trim();
        check_max_len("header hex", trimmed.len(), MAX_HEADER_HEX)
            .map_err(|e| JsValue::from_str(&e))?;
        let bytes = hex::decode(trimmed)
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
        let lh_trimmed = ledger_hash_hex.trim();
        check_max_len("ledger_hash hex", lh_trimmed.len(), MAX_HASH_HEX)
            .map_err(|e| JsValue::from_str(&e))?;
        let lh_bytes = hex::decode(lh_trimmed)
            .map_err(|e| JsValue::from_str(&format!("invalid ledger_hash hex: {e}")))?;
        let lh: [u8; 32] = lh_bytes
            .try_into()
            .map_err(|_| JsValue::from_str("ledger_hash must be 32 bytes"))?;
        let hdr_bytes = match ledger_header_hex {
            Some(h) => {
                let h_trimmed = h.trim();
                check_max_len("header hex", h_trimmed.len(), MAX_HEADER_HEX)
                    .map_err(|e| JsValue::from_str(&e))?;
                Some(
                    hex::decode(h_trimmed)
                        .map_err(|e| JsValue::from_str(&format!("invalid header hex: {e}")))?,
                )
            }
            None => None,
        };
        check_max_len("path_hex_json", path_hex_json.len(), MAX_PROOF_PATH_JSON)
            .map_err(|e| JsValue::from_str(&e))?;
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
        let lh_trimmed = ledger_hash_hex.trim();
        check_max_len("ledger_hash hex", lh_trimmed.len(), MAX_HASH_HEX)
            .map_err(|e| JsValue::from_str(&e))?;
        let lh_bytes = hex::decode(lh_trimmed)
            .map_err(|e| JsValue::from_str(&format!("invalid ledger_hash hex: {e}")))?;
        let lh: [u8; 32] = lh_bytes
            .try_into()
            .map_err(|_| JsValue::from_str("ledger_hash must be 32 bytes"))?;
        let tx_trimmed = tx_hash_hex.trim();
        check_max_len("tx_hash hex", tx_trimmed.len(), MAX_HASH_HEX)
            .map_err(|e| JsValue::from_str(&e))?;
        let tx_bytes = hex::decode(tx_trimmed)
            .map_err(|e| JsValue::from_str(&format!("invalid tx_hash hex: {e}")))?;
        let tx_hash: [u8; 32] = tx_bytes
            .try_into()
            .map_err(|_| JsValue::from_str("tx_hash must be 32 bytes"))?;
        let hdr_bytes = match ledger_header_hex {
            Some(h) => {
                let h_trimmed = h.trim();
                check_max_len("header hex", h_trimmed.len(), MAX_HEADER_HEX)
                    .map_err(|e| JsValue::from_str(&e))?;
                Some(
                    hex::decode(h_trimmed)
                        .map_err(|e| JsValue::from_str(&format!("invalid header hex: {e}")))?,
                )
            }
            None => None,
        };
        check_max_len("path_hex_json", path_hex_json.len(), MAX_PROOF_PATH_JSON)
            .map_err(|e| JsValue::from_str(&e))?;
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
        let lh_trimmed = ledger_hash_hex.trim();
        check_max_len("ledger_hash hex", lh_trimmed.len(), MAX_HASH_HEX)?;
        let lh_bytes = hex::decode(lh_trimmed)
            .map_err(|e| format!("invalid ledger_hash hex: {e}"))?;
        let lh: [u8; 32] = lh_bytes
            .try_into()
            .map_err(|_| "ledger_hash must be 32 bytes".to_owned())?;
        let key_trimmed = key_hex.trim();
        check_max_len("key hex", key_trimmed.len(), MAX_HASH_HEX)?;
        let key_bytes =
            hex::decode(key_trimmed).map_err(|e| format!("invalid key hex: {e}"))?;
        let key: [u8; 32] = key_bytes
            .try_into()
            .map_err(|_| "key must be 32 bytes".to_owned())?;
        let hdr_bytes = match ledger_header_hex {
            Some(h) => {
                let h_trimmed = h.trim();
                check_max_len("header hex", h_trimmed.len(), MAX_HEADER_HEX)?;
                Some(
                    hex::decode(h_trimmed).map_err(|e| format!("invalid header hex: {e}"))?,
                )
            }
            None => None,
        };
        check_max_len("path_hex_json", path_hex_json.len(), MAX_PROOF_PATH_JSON)?;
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

/// Generates a fresh non-custodial Ed25519 XRPL wallet locally in WASM.
#[wasm_bindgen]
pub fn pay_generate_wallet() -> Result<String, JsValue> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed)
        .map_err(|e| JsValue::from_str(&format!("CSPRNG failed: {e}")))?;
    let wallet = xrpl_light_core::pay::wallet_from_random_bytes(seed)
        .map_err(|e| JsValue::from_str(&e))?;
    serde_json::to_string(&wallet)
        .map_err(|e| JsValue::from_str(&format!("serialize error: {e}")))
}

/// Derives `{ pub_key_hex, address }` from a 32-byte Ed25519 seed hex string.
#[wasm_bindgen]
pub fn pay_wallet_from_seed(seed_hex: &str) -> Result<String, JsValue> {
    let id = xrpl_light_core::pay::wallet_from_seed(seed_hex)
        .map_err(|e| JsValue::from_str(&e))?;
    serde_json::to_string(&id)
        .map_err(|e| JsValue::from_str(&format!("serialize error: {e}")))
}

/// Signs a domain-separated `@handle -> rAddress` directory claim with Ed25519.
#[wasm_bindgen]
pub fn pay_sign_handle_claim(
    seed_hex: &str,
    handle: &str,
    timestamp: u64,
) -> Result<String, JsValue> {
    let claim = xrpl_light_core::pay::sign_handle_claim(seed_hex, handle, timestamp)
        .map_err(|e| JsValue::from_str(&e))?;
    serde_json::to_string(&claim)
        .map_err(|e| JsValue::from_str(&format!("serialize error: {e}")))
}

/// Verifies a signed `@handle -> rAddress` directory claim locally in WASM.
#[wasm_bindgen]
pub fn pay_verify_handle_claim(
    pub_key_hex: &str,
    address: &str,
    handle: &str,
    timestamp: u64,
    sig_hex: &str,
) -> Result<bool, JsValue> {
    xrpl_light_core::pay::verify_handle_claim(pub_key_hex, address, handle, timestamp, sig_hex)
        .map_err(|e| JsValue::from_str(&e))
}

/// Hard-locked pure native XRP `Payment` transaction builder and signer.
#[wasm_bindgen]
pub fn pay_build_and_sign_xrp_payment(
    seed_hex: &str,
    destination: &str,
    amount_drops: &str,
    sequence: u32,
    fee_drops: &str,
    last_ledger_seq: u32,
    memo_opt: Option<String>,
) -> Result<String, JsValue> {
    let signed = xrpl_light_core::pay::build_and_sign_xrp_payment(
        seed_hex,
        destination,
        amount_drops,
        sequence,
        fee_drops,
        last_ledger_seq,
        memo_opt.as_deref(),
    )
    .map_err(|e| JsValue::from_str(&e))?;
    serde_json::to_string(&signed)
        .map_err(|e| JsValue::from_str(&format!("serialize error: {e}")))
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
