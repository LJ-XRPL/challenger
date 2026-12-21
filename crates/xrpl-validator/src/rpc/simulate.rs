//! Native XLS-69 `simulate` JSON-RPC / WebSocket handler.
//!
//! Executes an unsigned transaction dry-run against a throwaway [`OpenView`]
//! (either a lock-free Bonneville [`StateSnapshot`] or a historical [`LedgerSnapshot`])
//! using [`ApplyFlags::DRY_RUN`], without broadcasting, charging fees, or mutating live state.

use std::sync::Arc;

use serde_json::{json, Value};
use xrpl_bonneville::StateSnapshot;
use xrpl_codec::{
    deserialize, serialize, sf, stobject_from_json, stobject_to_json, transaction_id, STAmount,
    STObject,
};
use xrpl_nodestore::LedgerSnapshot;
use xrpl_shamap::LedgerHeader;
use xrpl_tx_engine::{
    calculate_base_fee_tx, ApplyFlags, FeeSettings, Keylet, OpenView, ReadView, Rules,
    TransactionEngine,
};

use crate::error::RpcError;
use crate::ledger_store::open_view_from_bonneville;

/// Runs `simulate` directly against an immutable Bonneville [`StateSnapshot`]
/// (zero consensus event-loop hop, zero mutation of live state).
pub(crate) fn simulate_from_snapshot(
    header: &LedgerHeader,
    snap: Arc<StateSnapshot>,
    rules: Rules,
    fees: FeeSettings,
    network_id: Option<u32>,
    validated: bool,
    params: &Value,
) -> Result<Value, RpcError> {
    let mut view = open_view_from_bonneville(header, snap, rules, fees);
    simulate_on_view(&mut view, header, false, validated, network_id, params)
}

/// Runs `simulate` against a resolved [`LedgerSnapshot`] (open, closed, or historical).
pub(crate) fn simulate_from_ledger_snapshot(
    snap: &LedgerSnapshot,
    is_open: bool,
    validated: bool,
    rules: Rules,
    fees: FeeSettings,
    network_id: Option<u32>,
    params: &Value,
) -> Result<Value, RpcError> {
    let mut view = OpenView::from_maps(
        snap.header.clone(),
        snap.state_map.clone(),
        snap.tx_map.clone(),
        rules,
        fees,
        true,
    );
    simulate_on_view(
        &mut view,
        &snap.header,
        is_open,
        validated,
        network_id,
        params,
    )
}

/// Core XLS-69 dry-run executor operating on a throwaway [`OpenView`].
pub(crate) fn simulate_on_view(
    view: &mut OpenView,
    header: &LedgerHeader,
    is_open: bool,
    validated: bool,
    network_id: Option<u32>,
    params: &Value,
) -> Result<Value, RpcError> {
    let has_tx_json = params.get("tx_json").is_some_and(|v| !v.is_null());
    let has_tx_blob = params.get("tx_blob").is_some_and(|v| !v.is_null());

    if has_tx_json && has_tx_blob {
        return Err(RpcError::invalid_params(
            "Cannot specify both 'tx_json' and 'tx_blob'.",
        ));
    }
    if !has_tx_json && !has_tx_blob {
        return Err(RpcError::invalid_params(
            "Missing field 'tx_json' or 'tx_blob'.",
        ));
    }

    let mut tx_obj: STObject = if has_tx_blob {
        let blob_hex = params
            .get("tx_blob")
            .and_then(Value::as_str)
            .ok_or_else(|| RpcError::invalid_params("Field 'tx_blob' must be a hex string."))?;
        if blob_hex.is_empty() || !blob_hex.len().is_multiple_of(2) {
            return Err(RpcError::invalid_params("Invalid tx_blob hex."));
        }
        let raw = hex::decode(blob_hex)
            .map_err(|_| RpcError::invalid_params("Invalid hex in tx_blob."))?;
        deserialize(&raw)
            .map_err(|e| RpcError::invalid_transaction(format!("Invalid transaction: {e}")))?
    } else {
        let tx_val = params
            .get("tx_json")
            .filter(|v| v.is_object())
            .ok_or_else(|| RpcError::invalid_params("Field 'tx_json' must be a JSON object."))?;
        stobject_from_json(tx_val)
            .map_err(|e| RpcError::invalid_transaction(format!("Invalid tx_json: {e}")))?
    };

    // XLS-69: refuse signed transactions so callers cannot accidentally pass live signed payloads.
    if is_signed_tx(&tx_obj) {
        return Err(RpcError::transaction_signed(
            "Can't simulate a signed transaction.",
        ));
    }

    // Auto-fill missing unsigned fields against the target ledger view (XLS-69).
    autofill_for_simulate(view, &mut tx_obj, network_id);

    let tx_id = transaction_id(&tx_obj)
        .map_err(|e| RpcError::invalid_transaction(format!("Invalid transaction ID: {e}")))?;

    let mut engine = TransactionEngine::new();
    if let Some(nid) = network_id {
        engine = engine.with_network_id(nid);
    }
    let apply_res = engine
        .apply(view, &tx_obj, ApplyFlags::DRY_RUN)
        .map_err(|e| RpcError::invalid_transaction(format!("Simulation error: {e}")))?;

    let binary = params
        .get("binary")
        .and_then(Value::as_bool)
        .unwrap_or(false);

    let mut res = serde_json::Map::new();
    res.insert("status".to_owned(), Value::String("success".to_owned()));
    // Per XLS-69: `applied` is always false because simulation never commits to the ledger.
    res.insert("applied".to_owned(), Value::Bool(false));
    res.insert(
        "engine_result".to_owned(),
        Value::String(apply_res.ter.token().to_owned()),
    );
    res.insert("engine_result_code".to_owned(), json!(apply_res.ter.code()));
    res.insert(
        "engine_result_message".to_owned(),
        Value::String(apply_res.ter.human().to_owned()),
    );

    if is_open {
        res.insert("ledger_current_index".to_owned(), json!(header.ledger_seq));
    } else {
        res.insert("ledger_index".to_owned(), json!(header.ledger_seq));
        res.insert(
            "ledger_hash".to_owned(),
            Value::String(hex::encode_upper(header.hash)),
        );
        res.insert("validated".to_owned(), Value::Bool(validated));
    }

    if binary {
        let tx_bytes = serialize(&tx_obj)
            .map_err(|e| RpcError::invalid_transaction(format!("Failed to serialize tx: {e}")))?;
        res.insert(
            "tx_blob".to_owned(),
            Value::String(hex::encode_upper(tx_bytes)),
        );
        if let Some(meta) = &apply_res.meta {
            let meta_bytes = meta.to_bytes().map_err(|e| {
                RpcError::invalid_transaction(format!("Failed to serialize meta: {e}"))
            })?;
            res.insert(
                "meta_blob".to_owned(),
                Value::String(hex::encode_upper(meta_bytes)),
            );
        }
    } else {
        let mut tx_json = stobject_to_json(&tx_obj)
            .map_err(|e| RpcError::invalid_transaction(format!("Failed to format tx_json: {e}")))?;
        if let Some(m) = tx_json.as_object_mut() {
            m.insert("hash".to_owned(), Value::String(tx_id.to_string()));
        }
        res.insert("tx_json".to_owned(), tx_json);

        if let Some(meta) = &apply_res.meta {
            if let Ok(meta_bytes) = meta.to_bytes() {
                if let Ok(meta_obj) = deserialize(&meta_bytes) {
                    if let Ok(meta_json) = stobject_to_json(&meta_obj) {
                        res.insert("meta".to_owned(), meta_json);
                    }
                }
            }
        }
    }

    Ok(Value::Object(res))
}

/// Returns true if the transaction carries a non-empty `TxnSignature` or any
/// multisigner carries a non-empty `TxnSignature` (XLS-69).
fn is_signed_tx(tx: &STObject) -> bool {
    if let Some(sig) = tx.get_vl(&sf::TXN_SIGNATURE) {
        if !sig.is_empty() {
            return true;
        }
    }
    if let Some(signers) = tx.get_array(&sf::SIGNERS) {
        for (_field, signer) in signers.iter() {
            if let Some(sig) = signer.get_vl(&sf::TXN_SIGNATURE) {
                if !sig.is_empty() {
                    return true;
                }
            }
        }
    }
    false
}

/// Auto-fills omitted `SigningPubKey`, `Sequence`, `Fee`, and `NetworkID` fields
/// so callers can simulate minimal unsigned `tx_json` payloads (XLS-69).
fn autofill_for_simulate(view: &OpenView, tx: &mut STObject, network_id: Option<u32>) {
    if !tx.contains(&sf::SIGNING_PUB_KEY) {
        let _ = tx.set_vl(sf::SIGNING_PUB_KEY, Vec::new());
    }

    if !tx.contains(&sf::SEQUENCE) && !tx.contains(&sf::TICKET_SEQUENCE) {
        if let Some(acct) = tx.get_account(&sf::ACCOUNT) {
            if let Ok(Some(sle)) = view.read(&Keylet::account(&acct)) {
                if let Some(seq) = sle.get_u32(&sf::SEQUENCE) {
                    let _ = tx.set_u32(sf::SEQUENCE, seq);
                }
            }
        }
    }

    if let Some(nid) = network_id {
        if nid > 1024 && !tx.contains(&sf::NETWORK_ID) {
            let _ = tx.set_u32(sf::NETWORK_ID, nid);
        }
    }

    if !tx.contains(&sf::FEE) {
        let base_fee = calculate_base_fee_tx(view, tx, ApplyFlags::DRY_RUN, None).max(10);
        if let Ok(fee_amt) = STAmount::xrp(base_fee) {
            let _ = tx.set_amount(sf::FEE, fee_amt);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use xrpl_crypto::AccountId;
    use xrpl_shamap::{SHAMap, SHAMapKind};
    use xrpl_tx_engine::create_account_root;

    fn test_view_with_accounts() -> (OpenView, LedgerHeader, AccountId, AccountId) {
        let alice = AccountId::from_bytes([0x11; 20]);
        let bob = AccountId::from_bytes([0x22; 20]);
        let mut state_map = SHAMap::new(SHAMapKind::State);
        for (acct, bal) in [(alice, 100_000_000u64), (bob, 50_000_000u64)] {
            let sle = create_account_root(acct, bal, 7).unwrap();
            state_map
                .put(
                    *Keylet::account(&acct).key.as_bytes(),
                    serialize(&sle).unwrap(),
                )
                .unwrap();
        }
        let header = LedgerHeader {
            ledger_seq: 100,
            ..LedgerHeader::default()
        };
        let view = OpenView::from_maps(
            header.clone(),
            state_map,
            SHAMap::new(SHAMapKind::TransactionWithMeta),
            Rules::default(),
            FeeSettings::default(),
            true,
        );
        (view, header, alice, bob)
    }

    #[test]
    fn simulate_unsigned_payment_succeeds_and_autofills() {
        let (mut view, header, alice, bob) = test_view_with_accounts();
        let params = json!({
            "tx_json": {
                "TransactionType": "Payment",
                "Account": alice.to_base58(),
                "Destination": bob.to_base58(),
                "Amount": "1000000"
            }
        });
        let res = simulate_on_view(&mut view, &header, false, true, None, &params).unwrap();
        assert_eq!(res["status"], "success");
        assert_eq!(res["applied"], false);
        assert_eq!(res["engine_result"], "tesSUCCESS");
        assert_eq!(res["engine_result_code"], 0);
        assert_eq!(res["tx_json"]["Sequence"], 7);
        assert!(res["tx_json"]["Fee"].as_str().is_some());
        assert!(res["meta"]["AffectedNodes"].is_array());
    }

    #[test]
    fn simulate_binary_mode_returns_blobs() {
        let (mut view, header, alice, bob) = test_view_with_accounts();
        let params = json!({
            "binary": true,
            "tx_json": {
                "TransactionType": "Payment",
                "Account": alice.to_base58(),
                "Destination": bob.to_base58(),
                "Amount": "500000"
            }
        });
        let res = simulate_on_view(&mut view, &header, false, true, None, &params).unwrap();
        assert_eq!(res["engine_result"], "tesSUCCESS");
        assert!(res["tx_blob"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(res["meta_blob"].as_str().is_some_and(|s| !s.is_empty()));
        assert!(res.get("tx_json").is_none());
    }

    #[test]
    fn simulate_rejects_signed_transaction() {
        let (mut view, header, alice, bob) = test_view_with_accounts();
        let params = json!({
            "tx_json": {
                "TransactionType": "Payment",
                "Account": alice.to_base58(),
                "Destination": bob.to_base58(),
                "Amount": "1000000",
                "TxnSignature": "30440220AABB"
            }
        });
        let err = simulate_on_view(&mut view, &header, false, true, None, &params).unwrap_err();
        assert_eq!(err.error, "transactionSigned");
        assert_eq!(err.code, Some(96));
        assert!(err.message.contains("signed"));

        let multisigned = json!({
            "tx_json": {
                "TransactionType": "Payment",
                "Account": alice.to_base58(),
                "Destination": bob.to_base58(),
                "Amount": "1000000",
                "Signers": [{
                    "Signer": {
                        "Account": bob.to_base58(),
                        "SigningPubKey": "03AABB",
                        "TxnSignature": "30440220CCDD"
                    }
                }]
            }
        });
        let err_ms =
            simulate_on_view(&mut view, &header, false, true, None, &multisigned).unwrap_err();
        assert_eq!(err_ms.error, "transactionSigned");
        assert_eq!(err_ms.code, Some(96));

        // Empty TxnSignature is allowed (unsigned template).
        let empty_sig = json!({
            "tx_json": {
                "TransactionType": "Payment",
                "Account": alice.to_base58(),
                "Destination": bob.to_base58(),
                "Amount": "1000000",
                "TxnSignature": ""
            }
        });
        let ok = simulate_on_view(&mut view, &header, false, true, None, &empty_sig).unwrap();
        assert_eq!(ok["status"], "success");
    }

    #[test]
    fn simulate_unfunded_payment_reports_tec() {
        let (mut view, header, alice, bob) = test_view_with_accounts();
        let params = json!({
            "tx_json": {
                "TransactionType": "Payment",
                "Account": alice.to_base58(),
                "Destination": bob.to_base58(),
                "Amount": "999999999999"
            }
        });
        let res = simulate_on_view(&mut view, &header, false, true, None, &params).unwrap();
        assert_eq!(res["status"], "success");
        assert_eq!(res["applied"], false);
        assert_eq!(res["engine_result"], "tecUNFUNDED_PAYMENT");
    }

    #[test]
    fn simulate_never_mutates_underlying_ledger_snapshot() {
        let alice = AccountId::from_bytes([0x31; 20]);
        let bob = AccountId::from_bytes([0x42; 20]);
        let mut state_map = SHAMap::new(SHAMapKind::State);
        for (acct, bal) in [(alice, 100_000_000u64), (bob, 50_000_000u64)] {
            let sle = create_account_root(acct, bal, 11).unwrap();
            state_map
                .put(
                    *Keylet::account(&acct).key.as_bytes(),
                    serialize(&sle).unwrap(),
                )
                .unwrap();
        }
        let tx_map = SHAMap::new(SHAMapKind::TransactionWithMeta);
        let header = LedgerHeader {
            ledger_seq: 200,
            ..LedgerHeader::default()
        };
        let snap = LedgerSnapshot {
            header,
            state_map,
            tx_map,
        };

        let state_root_before = snap.state_map.root_hash();
        let tx_root_before = snap.tx_map.root_hash();
        let alice_bytes_before = snap
            .state_map
            .try_get(Keylet::account(&alice).key.as_bytes())
            .unwrap()
            .unwrap()
            .to_vec();
        let bob_bytes_before = snap
            .state_map
            .try_get(Keylet::account(&bob).key.as_bytes())
            .unwrap()
            .unwrap()
            .to_vec();

        // Run valid JSON simulation, valid binary simulation, and failing tec simulation.
        for params in [
            json!({
                "tx_json": {
                    "TransactionType": "Payment",
                    "Account": alice.to_base58(),
                    "Destination": bob.to_base58(),
                    "Amount": "5000000"
                }
            }),
            json!({
                "binary": true,
                "tx_json": {
                    "TransactionType": "Payment",
                    "Account": alice.to_base58(),
                    "Destination": bob.to_base58(),
                    "Amount": "2500000"
                }
            }),
            json!({
                "tx_json": {
                    "TransactionType": "Payment",
                    "Account": alice.to_base58(),
                    "Destination": bob.to_base58(),
                    "Amount": "999999999999"
                }
            }),
        ] {
            let res = simulate_from_ledger_snapshot(
                &snap,
                false,
                true,
                Rules::default(),
                FeeSettings::default(),
                None,
                &params,
            )
            .unwrap();
            assert_eq!(res["applied"], false);
        }

        // Underlying LedgerSnapshot must be completely unchanged bit-for-bit.
        assert_eq!(snap.state_map.root_hash(), state_root_before);
        assert_eq!(snap.tx_map.root_hash(), tx_root_before);
        assert_eq!(
            snap.state_map
                .try_get(Keylet::account(&alice).key.as_bytes())
                .unwrap()
                .unwrap(),
            alice_bytes_before.as_slice()
        );
        assert_eq!(
            snap.state_map
                .try_get(Keylet::account(&bob).key.as_bytes())
                .unwrap()
                .unwrap(),
            bob_bytes_before.as_slice()
        );
    }

    #[test]
    fn simulate_rejects_malformed_oversized_and_negative_fee_inputs_cleanly() {
        let (mut view, header, alice, bob) = test_view_with_accounts();

        let oversized_hex = "FF".repeat(131_072); // 128 KiB invalid binary blob
        let malformed_err_cases = vec![
            // Missing both tx_json and tx_blob
            json!({}),
            // Both tx_json and tx_blob specified
            json!({
                "tx_json": {"TransactionType": "Payment"},
                "tx_blob": "120000"
            }),
            // Wrong JSON types
            json!({ "tx_json": "not-an-object" }),
            json!({ "tx_json": [1, 2, 3] }),
            json!({ "tx_blob": 12345 }),
            // Empty, odd-length, non-hex, truncated, and oversized tx_blob
            json!({ "tx_blob": "" }),
            json!({ "tx_blob": "ABC" }),
            json!({ "tx_blob": "ZZZZ" }),
            json!({ "tx_blob": "1200" }),
            json!({ "tx_blob": oversized_hex }),
            // Malformed tx_json fields
            json!({
                "tx_json": {
                    "TransactionType": "NonExistentTxType",
                    "Account": alice.to_base58()
                }
            }),
            json!({
                "tx_json": {
                    "TransactionType": "Payment",
                    "Account": "not-a-valid-account",
                    "Destination": bob.to_base58(),
                    "Amount": "1000"
                }
            }),
            // Negative and non-numeric Fee values in tx_json
            json!({
                "tx_json": {
                    "TransactionType": "Payment",
                    "Account": alice.to_base58(),
                    "Destination": bob.to_base58(),
                    "Amount": "1000",
                    "Fee": "-10"
                }
            }),
            json!({
                "tx_json": {
                    "TransactionType": "Payment",
                    "Account": alice.to_base58(),
                    "Destination": bob.to_base58(),
                    "Amount": "1000",
                    "Fee": "-999999999999999"
                }
            }),
            json!({
                "tx_json": {
                    "TransactionType": "Payment",
                    "Account": alice.to_base58(),
                    "Destination": bob.to_base58(),
                    "Amount": "1000",
                    "Fee": "not-a-number"
                }
            }),
            // Multisigned transaction must be rejected per XLS-69
            json!({
                "tx_json": {
                    "TransactionType": "Payment",
                    "Account": alice.to_base58(),
                    "Destination": bob.to_base58(),
                    "Amount": "1000",
                    "Signers": [{
                        "Signer": {
                            "Account": bob.to_base58(),
                            "SigningPubKey": "03AABB",
                            "TxnSignature": "30440220CCDD"
                        }
                    }]
                }
            }),
        ];

        for (idx, params) in malformed_err_cases.into_iter().enumerate() {
            let result = simulate_on_view(&mut view, &header, false, true, None, &params);
            match result {
                Err(_) => {}
                Ok(val) => {
                    assert_ne!(
                        val["engine_result"], "tesSUCCESS",
                        "malformed case {idx} must never succeed with tesSUCCESS: {val}"
                    );
                    assert_eq!(val["applied"], false);
                }
            }
        }
    }
}
