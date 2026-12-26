//! Multi-validator and standalone integration tests for `xrpl-validator`.

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use xrpl_codec::{
    multisign_transaction, serialize, sf, sign_transaction, transaction_id, Currency, Issue,
    STAmount, STArray, STObject, TransactionType,
};
use xrpl_crypto::{AccountId, AccountPrivateKey, AccountPublicKey, Hash256, KeyType, Seed};
use xrpl_tx_engine::{load_mainnet_features_str, Keylet};
use xrpl_validator::{RunningValidator, ValidatorConfig, ValidatorHandle, ValidatorNode};

struct TempClusterDir(PathBuf);

impl TempClusterDir {
    fn new(label: &str) -> Self {
        let p = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/validator_int_tmp")
            .join(format!(
                "{}_{}_{}",
                label,
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempClusterDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn genesis_kp() -> (AccountPublicKey, AccountPrivateKey) {
    Seed::from_passphrase("masterpassphrase")
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap()
}

fn make_acct(label: &str) -> (AccountPublicKey, AccountPrivateKey, AccountId) {
    let (pk, sk) = Seed::from_passphrase(label)
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();
    let id = pk.account_id();
    (pk, sk, id)
}

fn sign_single_blob(
    mut tx: STObject,
    pk: &AccountPublicKey,
    sk: &AccountPrivateKey,
) -> (String, String) {
    tx.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
        .unwrap();
    sign_transaction(&mut tx, pk.as_public_key(), sk.as_secret_key()).unwrap();
    let raw = serialize(&tx).unwrap();
    let id = transaction_id(&tx).unwrap().to_string();
    (hex::encode_upper(raw), id)
}

fn mainnet_amendments() -> Vec<(Hash256, String)> {
    let txt = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mainnet-features.txt"
    ));
    load_mainnet_features_str(txt)
        .into_iter()
        .map(|(name, id)| (id, name))
        .collect()
}

fn make_node_config(
    db_dir: PathBuf,
    seed_label: &str,
    standalone: bool,
    start_fresh: bool,
) -> ValidatorConfig {
    let seed = Seed::from_passphrase(seed_label);
    let (npk, nsk) = seed.derive_node_keypair(KeyType::Secp256k1).unwrap();
    let mut cfg = ValidatorConfig::default_for_standalone();
    cfg.rpc_addr = Some("127.0.0.1:0".parse().unwrap());
    cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
    cfg.resolved_node_db_path = db_dir;
    cfg.node_public_key = npk;
    cfg.node_private_key = nsk.clone();
    cfg.validator_keys = Some(xrpl_validator::ValidatorKeysConfig {
        public_key: npk,
        private_key: nsk,
        manifest: None,
    });
    cfg.validators = vec![npk];
    cfg.amendments = mainnet_amendments();
    cfg.standalone = standalone;
    cfg.start_fresh = start_fresh;
    cfg.idle_interval_ms = 600;
    cfg.enforce_resolution_idle_floor = false;
    cfg
}

async fn wait_validated_seq(handle: &ValidatorHandle, target: u32, timeout_s: u64) -> Value {
    let deadline = Instant::now() + Duration::from_secs(timeout_s);
    loop {
        if let Ok(res) = handle
            .call_rpc("ledger", json!({"ledger_index": "validated"}))
            .await
        {
            let seq = res["ledger_index"].as_u64().unwrap_or(0) as u32;
            if seq >= target && res["validated"].as_bool() == Some(true) {
                return res;
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for validated ledger >= {target}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn wait_cluster_converged(
    handles: &[ValidatorHandle],
    min_seq: u32,
    timeout_s: u64,
) -> Vec<Value> {
    let deadline = Instant::now() + Duration::from_secs(timeout_s);
    loop {
        let mut results = Vec::with_capacity(handles.len());
        let mut hashes = std::collections::HashSet::new();
        let mut ready = true;
        for h in handles {
            match h.call_rpc("ledger", json!({"ledger_index": min_seq})).await {
                Ok(res) if res["validated"].as_bool() == Some(true) => {
                    if let Some(lh) = res["ledger_hash"].as_str() {
                        hashes.insert(lh.to_owned());
                    }
                    results.push(res);
                }
                _ => {
                    ready = false;
                    break;
                }
            }
        }
        if ready && results.len() == handles.len() && hashes.len() == 1 {
            return results;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {}-node convergence at seq {min_seq}",
            handles.len()
        );
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
}

async fn query_account_seq(handle: &ValidatorHandle, acct: &AccountId) -> u32 {
    handle
        .call_rpc("account_info", json!({"account": acct.to_base58()}))
        .await
        .unwrap()["account_data"]["Sequence"]
        .as_u64()
        .unwrap() as u32
}

async fn submit_and_wait(handle: &ValidatorHandle, blob_hex: &str, tx_id: &str) -> Value {
    let res = handle
        .call_rpc("submit", json!({"tx_blob": blob_hex}))
        .await
        .expect("submit RPC call");
    assert_eq!(res["accepted"], Value::Bool(true), "tx rejected: {res}");
    let start_seq = res["validated_ledger_index"].as_u64().unwrap_or(1) as u32;

    let deadline = Instant::now() + Duration::from_secs(20);
    let mut scanned = start_seq;
    loop {
        let latest = handle
            .call_rpc("ledger", json!({"ledger_index": "validated"}))
            .await
            .unwrap();
        let top = latest["ledger_index"].as_u64().unwrap_or(1) as u32;
        for seq in (scanned + 1)..=top {
            let lres = handle
                .call_rpc(
                    "ledger",
                    json!({"ledger_index": seq, "transactions": true, "expand": true}),
                )
                .await
                .unwrap();
            if let Some(txs) = lres["ledger"]["transactions"].as_array() {
                for entry in txs {
                    if entry["hash"].as_str() == Some(tx_id) {
                        return entry.clone();
                    }
                }
            }
            scanned = seq;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for tx {tx_id} validation"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn standalone_tx_suite_and_96_amendments_parity() {
    let dir = TempClusterDir::new("standalone_suite");
    let cfg = make_node_config(dir.0.join("n0"), "standalone-0", true, true);
    let running = ValidatorNode::start(cfg).await.unwrap();
    let h = running.handle();

    // 1. Verify all 96 mainnet amendments enabled + genesis Ledger 1 state
    let features = h.call_rpc("feature", json!({})).await.unwrap();
    let feat_map = features["features"].as_object().unwrap();
    assert!(feat_map.len() >= 96);
    for (id, _) in mainnet_amendments() {
        let entry = feat_map.get(&id.to_string()).unwrap();
        assert_eq!(entry["supported"], Value::Bool(true));
        assert_eq!(entry["enabled"], Value::Bool(true));
    }
    let l1 = h
        .call_rpc("ledger", json!({"ledger_index": 1, "full": true}))
        .await
        .unwrap();
    assert_eq!(l1["ledger"]["total_coins"], "100000000000000000");

    // 2. Fund alice, gw, and bob
    let (gpk, gsk) = genesis_kp();
    let gid = gpk.account_id();
    let (apk, ask, aid) = make_acct("alice");
    let (gwpk, gwsk, gwid) = make_acct("gateway");
    let (bpk, bsk, bid) = make_acct("bob");
    let (s1pk, s1sk, s1id) = make_acct("signer1");
    let (s2pk, s2sk, s2id) = make_acct("signer2");

    for (seq, dst, drops) in [
        (1, aid, 200_000_000u64),
        (2, gwid, 100_000_000u64),
        (3, bid, 50_000_000u64),
    ] {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, gid).unwrap();
        tx.set_account(sf::DESTINATION, dst).unwrap();
        tx.set_amount(sf::AMOUNT, STAmount::xrp(drops).unwrap())
            .unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        let (blob, id) = sign_single_blob(tx, &gpk, &gsk);
        let entry = submit_and_wait(&h, &blob, &id).await;
        assert_eq!(entry["metaData"]["TransactionResult"], "tesSUCCESS");
    }

    // 3. Gateway AccountSet DefaultRipple + Alice TrustSet + IOU Payment + OfferCreate + OfferCancel
    let mut gw_seq = query_account_seq(&h, &gwid).await;
    let mut alice_seq = query_account_seq(&h, &aid).await;
    let bob_seq = query_account_seq(&h, &bid).await;

    let mut tx_gw = STObject::new();
    tx_gw
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet as u16)
        .unwrap();
    tx_gw.set_account(sf::ACCOUNT, gwid).unwrap();
    tx_gw.set_u32(sf::SET_FLAG, 8).unwrap(); // asfDefaultRipple
    tx_gw
        .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
        .unwrap();
    tx_gw.set_u32(sf::SEQUENCE, gw_seq).unwrap();
    gw_seq += 1;
    let (blob, id) = sign_single_blob(tx_gw, &gwpk, &gwsk);
    submit_and_wait(&h, &blob, &id).await;

    let usd = Currency::from_iso("USD").unwrap();
    let mut tx_ts = STObject::new();
    tx_ts
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::TrustSet as u16)
        .unwrap();
    tx_ts.set_account(sf::ACCOUNT, aid).unwrap();
    tx_ts
        .set_amount(sf::LIMIT_AMOUNT, STAmount::iou(1000, 0, usd, gwid).unwrap())
        .unwrap();
    tx_ts
        .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
        .unwrap();
    tx_ts.set_u32(sf::SEQUENCE, alice_seq).unwrap();
    alice_seq += 1;
    let (blob, id) = sign_single_blob(tx_ts, &apk, &ask);
    submit_and_wait(&h, &blob, &id).await;

    let mut tx_iou = STObject::new();
    tx_iou
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
        .unwrap();
    tx_iou.set_account(sf::ACCOUNT, gwid).unwrap();
    tx_iou.set_account(sf::DESTINATION, aid).unwrap();
    tx_iou
        .set_amount(sf::AMOUNT, STAmount::iou(50, 0, usd, gwid).unwrap())
        .unwrap();
    tx_iou
        .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
        .unwrap();
    tx_iou.set_u32(sf::SEQUENCE, gw_seq).unwrap();
    let (blob, id) = sign_single_blob(tx_iou, &gwpk, &gwsk);
    submit_and_wait(&h, &blob, &id).await;

    let mut tx_offer = STObject::new();
    tx_offer
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCreate as u16)
        .unwrap();
    tx_offer.set_account(sf::ACCOUNT, aid).unwrap();
    tx_offer
        .set_amount(sf::TAKER_PAYS, STAmount::xrp(10_000_000).unwrap())
        .unwrap();
    tx_offer
        .set_amount(sf::TAKER_GETS, STAmount::iou(10, 0, usd, gwid).unwrap())
        .unwrap();
    tx_offer
        .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
        .unwrap();
    let offer_seq = alice_seq;
    tx_offer.set_u32(sf::SEQUENCE, offer_seq).unwrap();
    alice_seq += 1;
    let (blob, id) = sign_single_blob(tx_offer, &apk, &ask);
    submit_and_wait(&h, &blob, &id).await;

    let mut tx_cancel = STObject::new();
    tx_cancel
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCancel as u16)
        .unwrap();
    tx_cancel.set_account(sf::ACCOUNT, aid).unwrap();
    tx_cancel.set_u32(sf::OFFER_SEQUENCE, offer_seq).unwrap();
    tx_cancel
        .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
        .unwrap();
    tx_cancel.set_u32(sf::SEQUENCE, alice_seq).unwrap();
    alice_seq += 1;
    let (blob, id) = sign_single_blob(tx_cancel, &apk, &ask);
    submit_and_wait(&h, &blob, &id).await;

    // 4. TicketCreate + Ticket payment + SetRegularKey + SignerListSet multisign + EscrowCreate/Finish
    let mut tx_tkt = STObject::new();
    tx_tkt
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::TicketCreate as u16)
        .unwrap();
    tx_tkt.set_account(sf::ACCOUNT, aid).unwrap();
    tx_tkt.set_u32(sf::TICKET_COUNT, 1).unwrap();
    tx_tkt
        .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
        .unwrap();
    tx_tkt.set_u32(sf::SEQUENCE, alice_seq).unwrap();
    let ticket_seq = alice_seq + 1;
    alice_seq += 2;
    let (blob, id) = sign_single_blob(tx_tkt, &apk, &ask);
    submit_and_wait(&h, &blob, &id).await;

    let (regpk, regsk, regid) = make_acct("alice-reg");
    let mut tx_reg = STObject::new();
    tx_reg
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::SetRegularKey as u16)
        .unwrap();
    tx_reg.set_account(sf::ACCOUNT, aid).unwrap();
    tx_reg.set_account(sf::REGULAR_KEY, regid).unwrap();
    tx_reg
        .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
        .unwrap();
    tx_reg.set_u32(sf::SEQUENCE, 0).unwrap();
    tx_reg.set_u32(sf::TICKET_SEQUENCE, ticket_seq).unwrap();
    let (blob, id) = sign_single_blob(tx_reg, &apk, &ask);
    submit_and_wait(&h, &blob, &id).await;

    // SignerListSet signed by regular key
    let mut entries = STArray::new();
    for sid in [s1id, s2id] {
        let mut se = STObject::new();
        se.set_account(sf::ACCOUNT, sid).unwrap();
        se.set_u16(sf::SIGNER_WEIGHT, 1).unwrap();
        entries.push(sf::SIGNER_ENTRY, se).unwrap();
    }
    let mut tx_sl = STObject::new();
    tx_sl
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::SignerListSet as u16)
        .unwrap();
    tx_sl.set_account(sf::ACCOUNT, aid).unwrap();
    tx_sl.set_u32(sf::SIGNER_QUORUM, 2).unwrap();
    tx_sl.set_array(sf::SIGNER_ENTRIES, entries).unwrap();
    tx_sl
        .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
        .unwrap();
    tx_sl.set_u32(sf::SEQUENCE, alice_seq).unwrap();
    alice_seq += 1;
    let (blob, id) = sign_single_blob(tx_sl, &regpk, &regsk);
    submit_and_wait(&h, &blob, &id).await;

    // Multisigned EscrowCreate
    let cur_close = h
        .call_rpc("ledger", json!({"ledger_index": "validated"}))
        .await
        .unwrap()["ledger"]["close_time"]
        .as_u64()
        .unwrap() as u32;
    let escrow_seq = alice_seq;
    let mut tx_esc = STObject::new();
    tx_esc
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::EscrowCreate as u16)
        .unwrap();
    tx_esc.set_account(sf::ACCOUNT, aid).unwrap();
    tx_esc.set_account(sf::DESTINATION, bid).unwrap();
    tx_esc
        .set_amount(sf::AMOUNT, STAmount::xrp(5_000_000).unwrap())
        .unwrap();
    tx_esc.set_u32(sf::FINISH_AFTER, cur_close + 1).unwrap();
    tx_esc
        .set_amount(sf::FEE, STAmount::xrp(30).unwrap())
        .unwrap();
    tx_esc.set_u32(sf::SEQUENCE, escrow_seq).unwrap();
    tx_esc.set_vl(sf::SIGNING_PUB_KEY, Vec::new()).unwrap();
    let mut signer_items = Vec::new();
    for (spk, ssk, sid) in [(s1pk, s1sk, s1id), (s2pk, s2sk, s2id)] {
        let sig =
            multisign_transaction(&tx_esc, &sid, spk.as_public_key(), ssk.as_secret_key()).unwrap();
        let mut entry = STObject::new();
        entry.set_account(sf::ACCOUNT, sid).unwrap();
        entry
            .set_vl(sf::SIGNING_PUB_KEY, spk.as_bytes().to_vec())
            .unwrap();
        entry.set_vl(sf::TXN_SIGNATURE, sig.into_bytes()).unwrap();
        signer_items.push((sid, entry));
    }
    signer_items.sort_by_key(|(sid, _)| *sid);
    let mut signers = STArray::new();
    for (_, entry) in signer_items {
        signers.push(sf::SIGNER, entry).unwrap();
    }
    tx_esc.set_array(sf::SIGNERS, signers).unwrap();
    let esc_blob = hex::encode_upper(serialize(&tx_esc).unwrap());
    let esc_id = transaction_id(&tx_esc).unwrap().to_string();
    submit_and_wait(&h, &esc_blob, &esc_id).await;

    // Wait for close_time > cur_close + 1, then EscrowFinish
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let ct = h
            .call_rpc("ledger", json!({"ledger_index": "validated"}))
            .await
            .unwrap()["ledger"]["close_time"]
            .as_u64()
            .unwrap() as u32;
        if ct > cur_close + 1 {
            break;
        }
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    let mut tx_fin = STObject::new();
    tx_fin
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::EscrowFinish as u16)
        .unwrap();
    tx_fin.set_account(sf::ACCOUNT, bid).unwrap();
    tx_fin.set_account(sf::OWNER, aid).unwrap();
    tx_fin.set_u32(sf::OFFER_SEQUENCE, escrow_seq).unwrap();
    tx_fin
        .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
        .unwrap();
    tx_fin.set_u32(sf::SEQUENCE, bob_seq).unwrap();
    let (blob, id) = sign_single_blob(tx_fin, &bpk, &bsk);
    submit_and_wait(&h, &blob, &id).await;

    let bob_info = h
        .call_rpc("account_info", json!({"account": bid.to_base58()}))
        .await
        .unwrap();
    assert_eq!(bob_info["account_data"]["Balance"], "54999990");

    let _ = Issue::Xrp;
    running.shutdown().await.unwrap();
}

fn base_tx(tx_type: TransactionType, account: AccountId, seq: u32) -> STObject {
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, tx_type as u16).unwrap();
    tx.set_account(sf::ACCOUNT, account).unwrap();
    tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
    tx.set_u32(sf::SEQUENCE, seq).unwrap();
    tx
}

async fn submit_expect_success(
    h: &ValidatorHandle,
    tx: STObject,
    pk: &AccountPublicKey,
    sk: &AccountPrivateKey,
) {
    let tx_type = tx.get_u16(&sf::TRANSACTION_TYPE).unwrap();
    let (blob, id) = sign_single_blob(tx, pk, sk);
    let entry = submit_and_wait(h, &blob, &id).await;
    assert_eq!(
        entry["metaData"]["TransactionResult"], "tesSUCCESS",
        "transaction type {tx_type} did not succeed: {entry}"
    );
}

async fn query_account_data(h: &ValidatorHandle, acct: &AccountId) -> Value {
    h.call_rpc("account_info", json!({"account": acct.to_base58()}))
        .await
        .unwrap()["account_data"]
        .clone()
}

#[tokio::test]
async fn history_rpcs_page_local_state_and_affected_account_transactions() {
    let dir = TempClusterDir::new("history_rpc");
    let cfg = make_node_config(dir.0.join("n0"), "history-rpc", true, true);
    let running = ValidatorNode::start(cfg).await.unwrap();
    let h = running.handle();
    let (gpk, gsk) = genesis_kp();
    let (_, _, receiver) = make_acct("history receiver");
    for seq in 1..=2 {
        let mut tx = base_tx(TransactionType::Payment, gpk.account_id(), seq);
        tx.set_account(sf::DESTINATION, receiver).unwrap();
        tx.set_amount(sf::AMOUNT, STAmount::xrp(50_000_000).unwrap())
            .unwrap();
        submit_expect_success(&h, tx, &gpk, &gsk).await;
    }
    let first = h
        .call_rpc("ledger_data", json!({"limit": 1, "binary": true}))
        .await
        .unwrap();
    assert_eq!(first["state"].as_array().unwrap().len(), 1);
    assert!(first["state"][0]["data"].is_string());
    let next = h
        .call_rpc(
            "ledger_data",
            json!({"limit": 1, "ledger_hash": first["ledger_hash"], "marker": first["marker"]}),
        )
        .await
        .unwrap();
    assert_ne!(next["state"][0]["index"], first["state"][0]["index"]);
    let first = h
        .call_rpc(
            "account_tx",
            json!({"account": receiver.to_base58(), "limit": 1, "forward": true}),
        )
        .await
        .unwrap();
    let next = h
        .call_rpc(
            "account_tx",
            json!({"account": receiver.to_base58(), "limit": 1, "forward": true, "binary": true,
        "ledger_index_max": first["ledger_index_max"], "marker": first["marker"]}),
        )
        .await
        .unwrap();
    assert_eq!(
        first["transactions"][0]["tx"]["Destination"],
        receiver.to_base58()
    );
    assert!(next["transactions"][0]["tx_blob"].is_string());
    let payment = &first["transactions"][0]["tx"];
    assert_eq!(payment["DeliverMax"], "50000000");
    assert_eq!(payment["Amount"], payment["DeliverMax"]);
    let v2 = h
        .call_rpc(
            "account_tx",
            json!({"account": receiver.to_base58(), "api_version": 2, "forward": true}),
        )
        .await
        .unwrap();
    let entry = &v2["transactions"][0];
    assert_eq!(entry["hash"], payment["hash"]);
    assert_eq!(entry["tx_json"]["DeliverMax"], payment["Amount"]);
    assert!(entry["tx_json"].get("Amount").is_none());
    assert_eq!(entry["meta"]["delivered_amount"], payment["Amount"]);
    assert!(entry["tx_json"].get("delivered_amount").is_none());
    let next_blob = hex::decode(next["transactions"][0]["tx_blob"].as_str().unwrap()).unwrap();
    let next_tx = xrpl_codec::deserialize(&next_blob).unwrap();
    assert_ne!(
        first["transactions"][0]["tx"]["Sequence"],
        next_tx.get_u32(&xrpl_codec::sf::SEQUENCE).unwrap()
    );
    assert!(next.get("marker").is_none());
    running.shutdown().await.unwrap();
}

/// Drives a sample of the specialized transaction families through the full node path:
/// JSON-RPC `submit` -> open ledger -> consensus close -> validation -> `ledger` / `account_info`.
#[tokio::test]
async fn standalone_specialized_transactors_through_rpc_submit_and_consensus() {
    const XRP: u64 = 1_000_000;
    let dir = TempClusterDir::new("standalone_specialized");
    let cfg = make_node_config(dir.0.join("n0"), "standalone-specialized", true, true);
    let running = ValidatorNode::start(cfg).await.unwrap();
    let h = running.handle();

    let (gpk, gsk) = genesis_kp();
    let gid = gpk.account_id();
    let (apk, ask, aid) = make_acct("specialized-alice");
    let (bpk, bsk, bid) = make_acct("specialized-bob");

    for (seq, dst) in [(1, aid), (2, bid)] {
        let mut tx = base_tx(TransactionType::Payment, gid, seq);
        tx.set_account(sf::DESTINATION, dst).unwrap();
        tx.set_amount(sf::AMOUNT, STAmount::xrp(500 * XRP).unwrap())
            .unwrap();
        submit_expect_success(&h, tx, &gpk, &gsk).await;
    }
    let mut alice_seq = query_account_seq(&h, &aid).await;
    let mut bob_seq = query_account_seq(&h, &bid).await;
    let mut next_alice = || {
        alice_seq += 1;
        alice_seq - 1
    };

    // Checks: alice writes a 5 XRP check, bob cashes it.
    let check_seq = next_alice();
    let mut check_create = base_tx(TransactionType::CheckCreate, aid, check_seq);
    check_create.set_account(sf::DESTINATION, bid).unwrap();
    check_create
        .set_amount(sf::SEND_MAX, STAmount::xrp(5 * XRP).unwrap())
        .unwrap();
    submit_expect_success(&h, check_create, &apk, &ask).await;

    let bob_before = query_account_data(&h, &bid).await["Balance"]
        .as_str()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    let mut check_cash = base_tx(TransactionType::CheckCash, bid, bob_seq);
    bob_seq += 1;
    check_cash
        .set_h256(sf::CHECK_ID, Keylet::check_entry(&aid, check_seq).key)
        .unwrap();
    check_cash
        .set_amount(sf::AMOUNT, STAmount::xrp(5 * XRP).unwrap())
        .unwrap();
    submit_expect_success(&h, check_cash, &bpk, &bsk).await;
    let bob_after = query_account_data(&h, &bid).await["Balance"]
        .as_str()
        .unwrap()
        .parse::<u64>()
        .unwrap();
    assert_eq!(bob_after, bob_before + 5 * XRP - 10);

    // DID.
    let mut did_set = base_tx(TransactionType::DIDSet, aid, next_alice());
    did_set
        .set_vl(sf::URI, b"https://example.com/did".to_vec())
        .unwrap();
    submit_expect_success(&h, did_set, &apk, &ask).await;

    // NFToken.
    let mut nft_mint = base_tx(TransactionType::NFTokenMint, aid, next_alice());
    nft_mint.set_u32(sf::NFTOKEN_TAXON, 7).unwrap();
    submit_expect_success(&h, nft_mint, &apk, &ask).await;

    // Payment channel.
    let mut paychan = base_tx(TransactionType::PaymentChannelCreate, aid, next_alice());
    paychan.set_account(sf::DESTINATION, bid).unwrap();
    paychan
        .set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    paychan.set_u32(sf::SETTLE_DELAY, 60).unwrap();
    paychan
        .set_vl(sf::PUBLIC_KEY, apk.as_bytes().to_vec())
        .unwrap();
    submit_expect_success(&h, paychan, &apk, &ask).await;

    // Multi-purpose token issuance.
    let mpt_create = base_tx(TransactionType::MPTokenIssuanceCreate, aid, next_alice());
    submit_expect_success(&h, mpt_create, &apk, &ask).await;

    // Credential issued by alice to bob.
    let mut cred_create = base_tx(TransactionType::CredentialCreate, aid, next_alice());
    cred_create.set_account(sf::SUBJECT, bid).unwrap();
    cred_create
        .set_vl(sf::CREDENTIAL_TYPE, b"KYC".to_vec())
        .unwrap();
    submit_expect_success(&h, cred_create, &apk, &ask).await;

    // Deposit preauthorization: bob preauthorizes alice.
    let mut preauth = base_tx(TransactionType::DepositPreauth, bid, bob_seq);
    preauth.set_account(sf::AUTHORIZE, aid).unwrap();
    submit_expect_success(&h, preauth, &bpk, &bsk).await;

    // Every object above is owned by alice except the cashed check (deleted) and bob's preauth:
    // DID, NFToken page, payment channel, MPT issuance, credential.
    let alice = query_account_data(&h, &aid).await;
    assert_eq!(alice["OwnerCount"], 5, "alice account_data: {alice}");
    assert_eq!(alice["Sequence"].as_u64().unwrap(), u64::from(alice_seq));
    assert_eq!(query_account_data(&h, &bid).await["OwnerCount"], 1);

    running.shutdown().await.unwrap();
}

async fn start_five_node_cluster(
    dir: &TempClusterDir,
    online_count: usize,
) -> (Vec<ValidatorConfig>, Vec<RunningValidator>) {
    let mut configs = Vec::with_capacity(5);
    for i in 0..5 {
        let mut cfg = make_node_config(
            dir.0.join(format!("node{i}")),
            &format!("cluster-val-{i}"),
            false,
            true,
        );
        cfg.quorum_override = Some(4);
        cfg.idle_interval_ms = 1_200;
        configs.push(cfg);
    }
    let unl: Vec<_> = configs.iter().map(|c| c.node_public_key).collect();
    for cfg in &mut configs {
        cfg.validators = unl.clone();
    }

    let mut running = Vec::new();
    for cfg in configs.iter().take(online_count) {
        running.push(ValidatorNode::start(cfg.clone()).await.unwrap());
    }
    for i in 0..running.len() {
        for j in (i + 1)..running.len() {
            let addr = running[j].handle().peer_addr();
            let _ = running[i].handle().connect_peer(addr).await;
        }
    }
    (configs, running)
}

#[tokio::test]
async fn five_validator_consensus_disputed_avalanche_catchup_and_restart() {
    let dir = TempClusterDir::new("cluster_5");
    let (mut configs, mut running) = start_five_node_cluster(&dir, 4).await;
    let handles_4: Vec<_> = running.iter().map(RunningValidator::handle).collect();

    // 1. Fund alice on 4/5 nodes (quorum 4) and advance ledgers
    let (gpk, gsk) = genesis_kp();
    let gid = gpk.account_id();
    let (apk, ask, aid) = make_acct("cluster-alice");
    let (_b1pk, _b1sk, b1id) = make_acct("cluster-bob1");
    let (_b2pk, _b2sk, b2id) = make_acct("cluster-bob2");

    let mut fund_tx = STObject::new();
    fund_tx
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
        .unwrap();
    fund_tx.set_account(sf::ACCOUNT, gid).unwrap();
    fund_tx.set_account(sf::DESTINATION, aid).unwrap();
    fund_tx
        .set_amount(sf::AMOUNT, STAmount::xrp(100_000_000).unwrap())
        .unwrap();
    fund_tx
        .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
        .unwrap();
    fund_tx.set_u32(sf::SEQUENCE, 1).unwrap();
    let (blob, id) = sign_single_blob(fund_tx, &gpk, &gsk);
    submit_and_wait(&handles_4[0], &blob, &id).await;
    let conv_base = wait_cluster_converged(&handles_4, 3, 30).await;
    let base_seq = conv_base[0]["ledger_index"].as_u64().unwrap() as u32;

    // 2. Late-joining 5th node catches up all ledgers (1..=base_seq) and rejoins UNL
    configs[4].ips_fixed = handles_4.iter().map(ValidatorHandle::peer_addr).collect();
    running.push(ValidatorNode::start(configs[4].clone()).await.unwrap());
    let handles_5: Vec<_> = running.iter().map(RunningValidator::handle).collect();
    let conv_5 = wait_cluster_converged(&handles_5, base_seq + 1, 30).await;
    assert_eq!(conv_5.len(), 5);
    let alice_on_5 = handles_5[4]
        .call_rpc("account_info", json!({"account": aid.to_base58()}))
        .await
        .unwrap();
    assert_eq!(alice_on_5["account_data"]["Balance"], "100000000");

    // 3. DisputedTx avalanche: conflicting same-seq txs submitted to node 0 and node 3
    let alice_seq = query_account_seq(&handles_5[0], &aid).await;
    let mut tx1 = STObject::new();
    tx1.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
        .unwrap();
    tx1.set_account(sf::ACCOUNT, aid).unwrap();
    tx1.set_account(sf::DESTINATION, b1id).unwrap();
    tx1.set_amount(sf::AMOUNT, STAmount::xrp(20_000_000).unwrap())
        .unwrap();
    tx1.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
    tx1.set_u32(sf::SEQUENCE, alice_seq).unwrap();
    let (blob1, _) = sign_single_blob(tx1, &apk, &ask);

    let mut tx2 = STObject::new();
    tx2.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
        .unwrap();
    tx2.set_account(sf::ACCOUNT, aid).unwrap();
    tx2.set_account(sf::DESTINATION, b2id).unwrap();
    tx2.set_amount(sf::AMOUNT, STAmount::xrp(20_000_000).unwrap())
        .unwrap();
    tx2.set_amount(sf::FEE, STAmount::xrp(15).unwrap()).unwrap();
    tx2.set_u32(sf::SEQUENCE, alice_seq).unwrap();
    let (blob2, _) = sign_single_blob(tx2, &apk, &ask);

    let (r1, r2) = tokio::join!(
        handles_5[0].call_rpc("submit", json!({"tx_blob": blob1})),
        handles_5[3].call_rpc("submit", json!({"tx_blob": blob2})),
    );
    let r1 = r1.unwrap();
    let r2 = r2.unwrap();
    let took = |r: &Value| r["accepted"] == Value::Bool(true);
    let past = |r: &Value| r["engine_result"] == "tefPAST_SEQ";
    assert!(
        (took(&r1) && took(&r2)) || (took(&r1) && past(&r2)) || (took(&r2) && past(&r1)),
        "dispute submit failed: {r1} {r2}"
    );

    // Wait for alice's sequence to advance on node 0
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let info = handles_5[0]
            .call_rpc("account_info", json!({"account": aid.to_base58()}))
            .await
            .unwrap();
        if info["account_data"]["Sequence"].as_u64() == Some(u64::from(alice_seq) + 1) {
            break;
        }
        assert!(Instant::now() < deadline, "disputed tx avalanche timed out");
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    let cur_seq = handles_5[0]
        .call_rpc("ledger", json!({"ledger_index": "validated"}))
        .await
        .unwrap()["ledger_index"]
        .as_u64()
        .unwrap() as u32;
    let conv_after_dispute = wait_cluster_converged(&handles_5, cur_seq, 30).await;
    let b1_ok = handles_5[0]
        .call_rpc("account_info", json!({"account": b1id.to_base58()}))
        .await
        .is_ok();
    let b2_ok = handles_5[0]
        .call_rpc("account_info", json!({"account": b2id.to_base58()}))
        .await
        .is_ok();
    assert_ne!(b1_ok, b2_ok, "exactly one conflicting tx must win");

    let pre_restart_hash = conv_after_dispute[0]["ledger_hash"]
        .as_str()
        .unwrap()
        .to_owned();

    // 4. Shutdown node 4 and restart with start_fresh=false, verifying bit-exact persistence
    let node4 = running.pop().unwrap();
    node4.shutdown().await.unwrap();

    configs[4].start_fresh = false;
    configs[4].ips_fixed = handles_4.iter().map(ValidatorHandle::peer_addr).collect();
    let node4_restarted = ValidatorNode::start(configs[4].clone()).await.unwrap();
    let h4 = node4_restarted.handle();
    let l_reloaded = h4
        .call_rpc("ledger", json!({"ledger_index": cur_seq}))
        .await
        .unwrap();
    assert_eq!(l_reloaded["validated"], Value::Bool(true));
    assert_eq!(
        l_reloaded["ledger_hash"].as_str().unwrap(),
        pre_restart_hash
    );
    let si = h4.call_rpc("server_info", json!({})).await.unwrap();
    assert!(si["info"]["complete_ledgers"]
        .as_str()
        .unwrap()
        .starts_with("1-"));

    // Verify node 4 rejoins and converges on next ledger too
    let all_handles: Vec<_> = running
        .iter()
        .map(RunningValidator::handle)
        .chain(std::iter::once(h4))
        .collect();
    wait_cluster_converged(&all_handles, cur_seq + 1, 30).await;

    node4_restarted.shutdown().await.unwrap();
    for r in running {
        r.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn wrong_ledger_fork_recovery_switches_to_majority() {
    let dir = TempClusterDir::new("wrong_ledger");
    let (mut configs, mut running) = start_five_node_cluster(&dir, 4).await;
    let handles_4: Vec<_> = running.iter().map(RunningValidator::handle).collect();

    // Advance majority (4 nodes) to seq >= 4
    let (gpk, gsk) = genesis_kp();
    let gid = gpk.account_id();
    let (_apk, _ask, aid) = make_acct("maj-dst");
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
        .unwrap();
    tx.set_account(sf::ACCOUNT, gid).unwrap();
    tx.set_account(sf::DESTINATION, aid).unwrap();
    tx.set_amount(sf::AMOUNT, STAmount::xrp(30_000_000).unwrap())
        .unwrap();
    tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
    tx.set_u32(sf::SEQUENCE, 1).unwrap();
    let (blob, id) = sign_single_blob(tx, &gpk, &gsk);
    submit_and_wait(&handles_4[0], &blob, &id).await;
    wait_cluster_converged(&handles_4, 4, 30).await;

    // Boot node 4 isolated first (submit conflicting genesis seq=1 tx on its open view)
    configs[4].ips_fixed = Vec::new();
    let node4 = ValidatorNode::start(configs[4].clone()).await.unwrap();
    let h4 = node4.handle();

    let (_epk, _esk, eid) = make_acct("fork-eve");
    let mut fork_tx = STObject::new();
    fork_tx
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
        .unwrap();
    fork_tx.set_account(sf::ACCOUNT, gid).unwrap();
    fork_tx.set_account(sf::DESTINATION, eid).unwrap();
    fork_tx
        .set_amount(sf::AMOUNT, STAmount::xrp(20_000_000).unwrap())
        .unwrap();
    fork_tx
        .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
        .unwrap();
    fork_tx.set_u32(sf::SEQUENCE, 1).unwrap();
    let (fork_blob, _) = sign_single_blob(fork_tx, &gpk, &gsk);
    let _ = h4
        .call_rpc("submit", json!({"tx_blob": fork_blob}))
        .await
        .unwrap();

    // Connect node 4 to the 4 majority peers -> triggers WrongLedger -> AcquireLedger -> backfill -> converge
    for mh in &handles_4 {
        let _ = h4.connect_peer(mh.peer_addr()).await;
    }

    let _ = wait_validated_seq(&h4, 5, 30).await;
    let all_handles: Vec<_> = handles_4
        .into_iter()
        .chain(std::iter::once(h4.clone()))
        .collect();
    wait_cluster_converged(&all_handles, 5, 30).await;

    // Fork account eve must not exist, majority account aid must exist
    assert!(h4
        .call_rpc("account_info", json!({"account": eid.to_base58()}))
        .await
        .is_err());
    let maj_acct = h4
        .call_rpc("account_info", json!({"account": aid.to_base58()}))
        .await
        .unwrap();
    assert_eq!(maj_acct["account_data"]["Balance"], "30000000");

    // Verify every intermediate ledger 2..=4 was backfilled cleanly and marked validated
    let backfill_deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let mut all_ok = true;
        for seq in 2..=4u32 {
            match h4.call_rpc("ledger", json!({"ledger_index": seq})).await {
                Ok(lres) if lres["validated"] == Value::Bool(true) => {}
                _ => {
                    all_ok = false;
                    break;
                }
            }
        }
        if all_ok {
            break;
        }
        assert!(
            Instant::now() < backfill_deadline,
            "timed out waiting for backfilled ledgers 2..=4"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    running.push(node4);
    for r in running {
        r.shutdown().await.unwrap();
    }
}

#[test]
fn agreed_amendment_votes_follow_flag_ledgers_even_on_vetoing_node() {
    use xrpl_consensus::{canonical_tx_order, CloseLedgerRequest, LedgerExecutor, TxSet};
    use xrpl_tx_engine::{
        feature_ids, read_enabled_amendments, read_majorities, FeeSettings, Keylet, ReadView,
        DEFAULT_AMENDMENT_MAJORITY_TIME,
    };
    use xrpl_validator::LedgerManager;

    let target = feature_ids::FIX_DIRECTORY_LIMIT;
    let mut results = Vec::new();
    for veto in [false, true] {
        let mut mgr =
            LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None).unwrap();
        if veto {
            mgr.amendment_table_mut()
                .apply_veto(target, Some("fixDirectoryLimit"));
        } else {
            mgr.amendment_table_mut()
                .apply_upvote(target, Some("fixDirectoryLimit"));
        }
        let mut head = mgr.lcl_snapshot().unwrap().header;
        let mut votes = vec![vec![target]; 5];
        votes.push(Vec::new());
        let mut at_257 = None;
        for seq in 2..=513 {
            let mut set = TxSet::new();
            if matches!(seq, 257 | 513) {
                for raw in mgr.build_flag_amendment_pseudo_txs(&head, &votes).unwrap() {
                    set.insert_raw(raw).unwrap();
                }
            }
            let close_time = 100
                + seq * 10
                + if seq >= 512 {
                    DEFAULT_AMENDMENT_MAJORITY_TIME
                } else {
                    0
                };
            let ordered_txs = canonical_tx_order(&set).unwrap();
            let out = mgr
                .close_ledger_with_outcome(&CloseLedgerRequest {
                    parent_header: head,
                    tx_set: set,
                    ordered_txs,
                    close_time,
                    close_time_agreed: true,
                    close_time_resolution: 10,
                    consensus_fail: false,
                })
                .unwrap();
            head = out.header;
            if seq == 255 {
                assert_eq!(out.validation_amendments.contains(&target), !veto);
            }
            if seq == 256 {
                // An empty genesis omits ltAMENDMENTS until the first majority
                // transaction, just as in rippled Ledger(create_genesis_t).
                assert!(mgr
                    .new_open_view()
                    .unwrap()
                    .read(&Keylet::amendments())
                    .unwrap()
                    .is_none());
            }
            if matches!(seq, 257 | 513) {
                let sle = mgr
                    .new_open_view()
                    .unwrap()
                    .read(&Keylet::amendments())
                    .unwrap()
                    .expect("majority transaction must create ltAMENDMENTS");
                let majorities = read_majorities(&sle);
                match seq {
                    257 => {
                        assert!(majorities.iter().any(|(id, _)| *id == target));
                        assert!(mgr
                            .amendment_table()
                            .get_state("fixDirectoryLimit")
                            .unwrap()
                            .majority
                            .is_none());
                        mgr.mark_validated(head.hash256(), 257).unwrap();
                        assert!(mgr
                            .amendment_table()
                            .get_state("fixDirectoryLimit")
                            .unwrap()
                            .majority
                            .is_some());
                        at_257 = Some(head.hash256());
                    }
                    513 => {
                        assert!(read_enabled_amendments(&sle).contains(&target));
                        assert!(majorities.is_empty());
                    }
                    _ => unreachable!(),
                }
            }
        }
        results.push((at_257.unwrap(), head.hash256()));
    }
    assert_eq!(results[0], results[1]);
}

#[test]
fn mark_validated_ignores_unacquired_tip_and_walks_past_4096() {
    use xrpl_consensus::{CloseLedgerRequest, LedgerExecutor, TxSet};
    use xrpl_validator::LedgerManager;

    let dir = TempClusterDir::new("mark_val_4100");
    let mut cfg = ValidatorConfig::default_for_standalone();
    cfg.resolved_node_db_path = dir.0.clone();
    cfg.node_db.online_delete = Some(0);
    cfg.start_fresh = true;

    let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
    let (l1_seq, l1_hash) = mgr.lcl();
    assert_eq!(l1_seq, 1);

    // 1. Unacquired tip must return Err without mutating validated tip or bricking restart
    let missing_hash = Hash256([0xAA; 32]);
    assert!(mgr.mark_validated(missing_hash, 99).is_err());
    assert_eq!(mgr.validated(), (1, l1_hash));
    mgr.sync_on_shutdown().unwrap();
    drop(mgr);

    cfg.start_fresh = false;
    let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
    assert_eq!(mgr.validated(), (1, l1_hash));

    // 2. Build 4100 consecutive unvalidated closed ledgers, then mark tip 4100 validated
    let mut hdr = mgr.lcl_snapshot().unwrap().header;
    for seq in 2..=4100u32 {
        hdr = mgr
            .close_ledger(&CloseLedgerRequest {
                parent_header: hdr,
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: 100 + seq * 10,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            })
            .unwrap();
    }
    let h_4100 = hdr.hash256();
    mgr.mark_validated(h_4100, 4100).unwrap();

    assert_eq!(mgr.complete_ledgers(), "1-4100");
    assert!(mgr.is_seq_validated(2));
    assert!(mgr.is_seq_validated(4));
    assert!(mgr.is_seq_validated(4100));
}

#[test]
fn restart_without_validated_dat_does_not_promote_unvalidated_tip() {
    use xrpl_consensus::{CloseLedgerRequest, LedgerExecutor, TxSet};
    use xrpl_validator::LedgerManager;

    let dir = TempClusterDir::new("no_validated_dat");
    let mut cfg = ValidatorConfig::default_for_standalone();
    cfg.resolved_node_db_path = dir.0.clone();
    cfg.node_db.online_delete = Some(0);
    cfg.start_fresh = true;

    let l1_hash;
    let l2_hash;
    {
        let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
        l1_hash = mgr.lcl().1;
        let l1_hdr = mgr.lcl_snapshot().unwrap().header;
        let l2_hdr = mgr
            .close_ledger(&CloseLedgerRequest {
                parent_header: l1_hdr,
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: 110,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            })
            .unwrap();
        l2_hash = l2_hdr.hash256();
        mgr.mark_validated(l2_hash, 2).unwrap();

        let _l3_hdr = mgr
            .close_ledger(&CloseLedgerRequest {
                parent_header: l2_hdr,
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: 120,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            })
            .unwrap();
        mgr.sync_on_shutdown().unwrap();
    }

    // Case A: restart indexes the validated chain, not unrelated stored headers.
    cfg.start_fresh = false;
    {
        let mut mgr2 = LedgerManager::open_or_init(&cfg).unwrap();
        assert_eq!(mgr2.validated(), (2, l2_hash));
        assert!(!mgr2.is_seq_validated(3));
        assert!(mgr2.get_snapshot_by_seq(3).unwrap().is_none());
        assert_eq!(mgr2.complete_ledgers(), "1-2");
    }

    // Case B: delete validated.dat -> restart must NOT promote seq 2 or seq 3 to validated
    fs::remove_file(dir.0.join("validated.dat")).unwrap();
    let mut mgr3 = LedgerManager::open_or_init(&cfg).unwrap();
    assert_eq!(mgr3.validated(), (1, l1_hash));
    assert_eq!(mgr3.lcl(), (1, l1_hash));
    assert_eq!(mgr3.complete_ledgers(), "1");
    assert!(mgr3.is_seq_validated(1));
    assert!(!mgr3.is_seq_validated(2));
    assert!(!mgr3.is_seq_validated(3));
    assert!(mgr3.get_snapshot_by_seq(3).unwrap().is_none());
}

#[test]
fn offer_create_max_exp_iou_transfer_rate_and_tick_size_overflow_returns_tef_exception_and_closes_ledger(
) {
    use xrpl_codec::{MAX_IOU_EXP, MAX_IOU_MANTISSA};
    use xrpl_consensus::{canonical_tx_order, CloseLedgerRequest, LedgerExecutor, TxSet};
    use xrpl_tx_engine::flags::{ASF_DEFAULT_RIPPLE, TF_SELL};
    use xrpl_tx_engine::{
        feature_ids, read_account, ApplyFlags, FeeSettings, Keylet, OpenView, ReadView,
        TransactionEngine, TER,
    };
    use xrpl_validator::LedgerManager;

    let (gpk, gsk) = genesis_kp();
    let genesis_acct = gpk.account_id();

    let (gw_pk, gw_sk) = Seed::from_passphrase("offer-overflow-gw")
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();
    let gw = gw_pk.account_id();

    let (alice_pk, alice_sk) = Seed::from_passphrase("offer-overflow-alice")
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();
    let alice = alice_pk.account_id();

    let mut mgr = LedgerManager::new_in_memory_genesis(
        &[(feature_ids::TICK_SIZE, "TickSize".to_owned())],
        FeeSettings::default(),
        None,
    )
    .unwrap();

    let sign_and_raw =
        |mut tx: STObject, pk: &AccountPublicKey, sk: &AccountPrivateKey| -> (Hash256, Vec<u8>) {
            tx.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
                .unwrap();
            sign_transaction(&mut tx, pk.as_public_key(), sk.as_secret_key()).unwrap();
            let id = transaction_id(&tx).unwrap();
            let raw = serialize(&tx).unwrap();
            (id, raw)
        };

    // Ledger 2: fund gw and alice.
    let mut hdr = mgr.lcl_snapshot().unwrap().header;
    let mut tx_set2 = TxSet::new();
    for (idx, dst) in [gw, alice].into_iter().enumerate() {
        let mut p = STObject::new();
        p.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        p.set_account(sf::ACCOUNT, genesis_acct).unwrap();
        p.set_account(sf::DESTINATION, dst).unwrap();
        p.set_amount(sf::AMOUNT, STAmount::xrp(100_000_000).unwrap())
            .unwrap();
        p.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
        p.set_u32(sf::SEQUENCE, (idx + 1) as u32).unwrap();
        let (_, raw) = sign_and_raw(p, &gpk, &gsk);
        tx_set2.insert_raw(raw).unwrap();
    }
    let out2 = mgr
        .close_ledger_with_outcome(&CloseLedgerRequest {
            parent_header: hdr,
            ordered_txs: canonical_tx_order(&tx_set2).unwrap(),
            tx_set: tx_set2,
            close_time: 100,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        })
        .unwrap();
    assert_eq!(out2.applied_txs.len(), 2);
    hdr = out2.header;

    // Ledger 3: gw sets DefaultRipple + TransferRate=2_000_000_000 + TickSize=3;
    // alice creates trustline for max-exp USD.
    let usd = Currency::from_iso("USD").unwrap();
    let max_usd =
        STAmount::iou_from_u64(MAX_IOU_MANTISSA, i32::from(MAX_IOU_EXP), false, usd, gw).unwrap();
    let mut tx_set3 = TxSet::new();
    {
        let mut aset = STObject::new();
        aset.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
            .unwrap();
        aset.set_account(sf::ACCOUNT, gw).unwrap();
        aset.set_u32(sf::SET_FLAG, ASF_DEFAULT_RIPPLE).unwrap();
        aset.set_u32(sf::TRANSFER_RATE, 2_000_000_000).unwrap();
        aset.set_u8(sf::TICK_SIZE, 3).unwrap();
        aset.set_amount(sf::FEE, STAmount::xrp(10).unwrap())
            .unwrap();
        aset.set_u32(sf::SEQUENCE, 2).unwrap();
        let (_, raw) = sign_and_raw(aset, &gw_pk, &gw_sk);
        tx_set3.insert_raw(raw).unwrap();

        let mut tset = STObject::new();
        tset.set_u16(sf::TRANSACTION_TYPE, TransactionType::TrustSet.as_u16())
            .unwrap();
        tset.set_account(sf::ACCOUNT, alice).unwrap();
        tset.set_amount(sf::LIMIT_AMOUNT, max_usd).unwrap();
        tset.set_amount(sf::FEE, STAmount::xrp(10).unwrap())
            .unwrap();
        tset.set_u32(sf::SEQUENCE, 2).unwrap();
        let (_, raw) = sign_and_raw(tset, &alice_pk, &alice_sk);
        tx_set3.insert_raw(raw).unwrap();
    }
    let out3 = mgr
        .close_ledger_with_outcome(&CloseLedgerRequest {
            parent_header: hdr,
            ordered_txs: canonical_tx_order(&tx_set3).unwrap(),
            tx_set: tx_set3,
            close_time: 110,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        })
        .unwrap();
    assert_eq!(out3.applied_txs.len(), 2);
    hdr = out3.header;

    // Ledger 4: gw sends 9999999999999999e80 USD to alice.
    let mut tx_set4 = TxSet::new();
    {
        let mut pay = STObject::new();
        pay.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
            .unwrap();
        pay.set_account(sf::ACCOUNT, gw).unwrap();
        pay.set_account(sf::DESTINATION, alice).unwrap();
        pay.set_amount(sf::AMOUNT, max_usd).unwrap();
        pay.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
        pay.set_u32(sf::SEQUENCE, 3).unwrap();
        let (_, raw) = sign_and_raw(pay, &gw_pk, &gw_sk);
        tx_set4.insert_raw(raw).unwrap();
    }
    let out4 = mgr
        .close_ledger_with_outcome(&CloseLedgerRequest {
            parent_header: hdr,
            ordered_txs: canonical_tx_order(&tx_set4).unwrap(),
            tx_set: tx_set4,
            close_time: 120,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        })
        .unwrap();
    assert_eq!(out4.applied_txs.len(), 1);
    hdr = out4.header;

    // Build Case 1A (TransferRate=2.0 overflow) and Case 1B (TickSize=3 + TF_SELL overflow).
    let make_offer = |seq: u32, flags: u32| -> (Hash256, Vec<u8>, STObject) {
        let mut oc = STObject::new();
        oc.set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCreate.as_u16())
            .unwrap();
        oc.set_u32(sf::FLAGS, flags).unwrap();
        oc.set_account(sf::ACCOUNT, alice).unwrap();
        oc.set_amount(sf::TAKER_GETS, max_usd).unwrap();
        oc.set_amount(sf::TAKER_PAYS, STAmount::xrp(1_000_000).unwrap())
            .unwrap();
        oc.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
        oc.set_u32(sf::SEQUENCE, seq).unwrap();
        oc.set_vl(sf::SIGNING_PUB_KEY, alice_pk.as_bytes().to_vec())
            .unwrap();
        sign_transaction(&mut oc, alice_pk.as_public_key(), alice_sk.as_secret_key()).unwrap();
        let id = transaction_id(&oc).unwrap();
        let raw = serialize(&oc).unwrap();
        (id, raw, oc)
    };
    let (id_a, raw_a, obj_a) = make_offer(3, 0);
    let (id_b, raw_b, obj_b) = make_offer(3, TF_SELL);

    // Direct TransactionEngine::apply checks on OpenView.
    let snap4 = mgr.lcl_snapshot().unwrap();
    let rules4 = mgr.rules_for_snapshot(&snap4).unwrap();
    let mut open_probe = OpenView::new_open(&snap4.header, &snap4.state_map, rules4, mgr.fees());
    let alice_before = read_account(&open_probe, &alice).unwrap().unwrap();
    let res_a = TransactionEngine::new()
        .apply(&mut open_probe, &obj_a, ApplyFlags::NONE)
        .unwrap();
    assert_eq!(res_a.ter, TER::TecInternal);
    assert!(res_a.applied);
    let mut open_probe_b = OpenView::new_open(
        &snap4.header,
        &snap4.state_map,
        mgr.rules_for_snapshot(&snap4).unwrap(),
        mgr.fees(),
    );
    let res_b = TransactionEngine::new()
        .apply(&mut open_probe_b, &obj_b, ApplyFlags::NONE)
        .unwrap();
    assert_eq!(res_b.ter, TER::TecInternal);
    assert!(res_b.applied);
    assert_eq!(
        read_account(&open_probe, &alice)
            .unwrap()
            .unwrap()
            .get_u32(&sf::SEQUENCE),
        Some(4)
    );
    let alice_before_drops = match alice_before.get_amount(&sf::BALANCE) {
        Some(STAmount::Xrp { drops, .. }) => drops,
        other => panic!("expected XRP balance, got {other:?}"),
    };
    assert_eq!(
        read_account(&open_probe, &alice)
            .unwrap()
            .unwrap()
            .get_amount(&sf::BALANCE),
        Some(STAmount::xrp(alice_before_drops - 10).unwrap())
    );

    // LedgerManager::close_ledger_with_outcome must complete cleanly without Err(ExecutionFailed).
    for (tx_id, raw_tx) in [(id_a, raw_a), (id_b, raw_b)] {
        let mut tx_set5 = TxSet::new();
        tx_set5.insert_raw(raw_tx).unwrap();
        let out5 = mgr
            .close_ledger_with_outcome(&CloseLedgerRequest {
                parent_header: hdr.clone(),
                ordered_txs: canonical_tx_order(&tx_set5).unwrap(),
                tx_set: tx_set5,
                close_time: 130,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            })
            .expect("close_ledger_with_outcome must map overflow to TecInternal and close ledger");
        assert_eq!(out5.header.ledger_seq, 5);
        assert_eq!(out5.applied_txs, vec![tx_id]);
        assert!(out5.failed_txs.is_empty());
        assert!(out5.retried_txs.is_empty());

        let snap5 = mgr.get_snapshot(&out5.header.hash256()).unwrap().unwrap();
        let view5 = OpenView::from_maps(
            snap5.header,
            snap5.state_map,
            snap5.tx_map,
            mgr.rules(),
            mgr.fees(),
            false,
        );
        let alice_after = read_account(&view5, &alice).unwrap().unwrap();
        assert_eq!(alice_after.get_u32(&sf::SEQUENCE), Some(4));
        assert_eq!(
            alice_after.get_amount(&sf::BALANCE),
            Some(STAmount::xrp(alice_before_drops - 10).unwrap())
        );
        assert!(!view5.exists(&Keylet::offer(&alice, 3)).unwrap());
    }
}

#[test]
fn flag_ledger_validation_255_arrival_skew_does_not_fork_at_257() {
    use xrpl_consensus::{
        CloseLedgerRequest, ConsensusAction, ConsensusConfig, ConsensusEngine, ConsensusParms,
        ConsensusPhase, LedgerExecutor, TxSet,
    };
    use xrpl_tx_engine::{feature_ids, read_majorities, FeeSettings, Keylet, ReadView};
    use xrpl_validator::LedgerManager;

    fn run_skew_case(num_early_4_of_4: usize) {
        let target_amendment = feature_ids::FIX_DIRECTORY_LIMIT;
        let keys: Vec<_> = (0..5)
            .map(|i| {
                Seed::from_passphrase(&format!("flag-skew-val-{i}"))
                    .derive_node_keypair(KeyType::Secp256k1)
                    .unwrap()
            })
            .collect();
        let unl: Vec<_> = keys.iter().map(|(pk, _)| *pk).collect();

        let mut mgrs: Vec<LedgerManager> = (0..5)
            .map(|i| {
                let mut mgr =
                    LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
                        .unwrap();
                if i < 4 {
                    mgr.amendment_table_mut()
                        .apply_upvote(target_amendment, Some("fixDirectoryLimit"));
                } else {
                    mgr.amendment_table_mut()
                        .apply_veto(target_amendment, Some("fixDirectoryLimit"));
                }
                mgr
            })
            .collect();

        // Advance all 5 validators identically through flag ledger 256.
        let mut hdrs: Vec<_> = mgrs
            .iter_mut()
            .map(|m| m.lcl_snapshot().unwrap().header)
            .collect();
        let mut votes_255 = Vec::new();
        for seq in 2..=256u32 {
            let ct = 100 + seq * 10;
            for (i, mgr) in mgrs.iter_mut().enumerate() {
                let out = mgr
                    .close_ledger_with_outcome(&CloseLedgerRequest {
                        parent_header: hdrs[i].clone(),
                        tx_set: TxSet::new(),
                        ordered_txs: Vec::new(),
                        close_time: ct,
                        close_time_agreed: true,
                        close_time_resolution: 10,
                        consensus_fail: false,
                    })
                    .unwrap();
                if seq == 255 {
                    votes_255.push(out.validation_amendments.clone());
                }
                hdrs[i] = out.header;
            }
        }
        assert!(votes_255[0].contains(&target_amendment));
        assert!(votes_255[3].contains(&target_amendment));
        assert!(!votes_255[4].contains(&target_amendment));
        for mgr in &mut mgrs {
            mgr.mark_validated(hdrs[0].hash256(), 256).unwrap();
        }

        // Skewed TMValidation(255) snapshots:
        // - `num_early_4_of_4` nodes saw only [V1..V4] (4/4 -> proposes EnableAmendment(fixDirectoryLimit, TF_GOT_MAJORITY))
        // - remaining nodes saw all 5 [V1..V4, V5] (4/5 -> omits fixDirectoryLimit)
        let mut engines: Vec<ConsensusEngine> = keys
            .iter()
            .enumerate()
            .map(|(i, (pk, sk))| {
                let cfg = ConsensusConfig {
                    validator_keys: Some((*pk, sk.clone())),
                    parms: ConsensusParms::default(),
                    trusted_unl: unl.clone(),
                    proposing: true,
                    require_trusted_proposals: true,
                    validation_cookie: 1,
                    quorum_override: Some(4),
                };
                ConsensusEngine::new(cfg, hdrs[i].clone(), 2_670, 0)
            })
            .collect();

        let expected_target_tx = xrpl_codec::serialize(
            &xrpl_tx_engine::build_enable_amendment_pseudo_tx(
                target_amendment,
                257,
                xrpl_tx_engine::flags::TF_GOT_MAJORITY,
            )
            .unwrap(),
        )
        .unwrap();

        let mut queues: Vec<Vec<ConsensusAction>> = (0..5)
            .map(|i| {
                let local_votes = if i < num_early_4_of_4 {
                    votes_255[..4].to_vec()
                } else {
                    votes_255.clone()
                };
                let pseudo = mgrs[i]
                    .build_flag_amendment_pseudo_txs(&hdrs[i], &local_votes)
                    .unwrap();
                if i < num_early_4_of_4 {
                    assert!(
                        pseudo.contains(&expected_target_tx),
                        "4/4 snapshot must propose EnableAmendment for target_amendment"
                    );
                } else {
                    assert!(
                        !pseudo.contains(&expected_target_tx),
                        "4/5 snapshot must omit EnableAmendment for target_amendment"
                    );
                }
                engines[i].start_round_with_pseudo_txs(
                    2_670,
                    0,
                    hdrs[i].hash256(),
                    hdrs[i].clone(),
                    &[],
                    true,
                    pseudo,
                )
            })
            .collect();

        let mut closed_257 = vec![None; 5];
        let mut now_s = 2_670u32;
        let mut now_ms = 0u64;
        for step in 0..80 {
            if closed_257.iter().all(Option::is_some) {
                break;
            }
            if step == 1 {
                // Force Open -> Establish at idle interval boundary on all 5 validators.
                now_s += 20;
                now_ms += 20_000;
            } else {
                now_s += 1;
                now_ms += 500;
            }
            for i in 0..5 {
                if engines[i].phase() != ConsensusPhase::Processing
                    && engines[i].phase() != ConsensusPhase::Accepted
                {
                    let actions = engines[i].timer_entry(now_s, now_ms);
                    queues[i].extend(actions);
                }
            }

            // Deliver all pending ConsensusActions across the 5-validator cluster.
            let mut progress = true;
            while progress {
                progress = false;
                for src in 0..5 {
                    let batch = std::mem::take(&mut queues[src]);
                    if batch.is_empty() {
                        continue;
                    }
                    progress = true;
                    for action in batch {
                        match action {
                            ConsensusAction::ShareTxSet(ts) => {
                                mgrs[src].insert_tx_set(ts);
                            }
                            ConsensusAction::BroadcastProposal(pp)
                            | ConsensusAction::RelayProposal(pp) => {
                                for dst in 0..5 {
                                    if dst != src {
                                        if let Ok(sub) =
                                            engines[dst].peer_proposal(now_s, pp.clone())
                                        {
                                            queues[dst].extend(sub);
                                        }
                                    }
                                }
                            }
                            ConsensusAction::AcquireTxSet(hash) => {
                                if hash.is_zero() {
                                    let sub = engines[src].got_tx_set(now_s, TxSet::new());
                                    queues[src].extend(sub);
                                } else if let Some(ts) =
                                    (0..5).find_map(|p| mgrs[p].get_tx_set_cached(&hash))
                                {
                                    let sub = engines[src].got_tx_set(now_s, ts);
                                    queues[src].extend(sub);
                                }
                            }
                            ConsensusAction::CloseLedger(req) => {
                                let out = mgrs[src].close_ledger_with_outcome(&req).unwrap();
                                closed_257[src] = Some(out.clone());
                                let post = engines[src]
                                    .on_ledger_closed_with_amendments(
                                        now_s,
                                        now_ms,
                                        out.header,
                                        out.validation_amendments,
                                    )
                                    .unwrap();
                                queues[src].extend(post);
                            }
                            _ => {}
                        }
                    }
                }
            }
        }

        let results: Vec<_> = closed_257
            .into_iter()
            .map(|o| o.expect("validator must close ledger 257"))
            .collect();
        let ref_hdr = &results[0].header;
        assert_eq!(ref_hdr.ledger_seq, 257);
        for (i, res) in results.iter().enumerate() {
            assert_eq!(
                res.header.account_hash, ref_hdr.account_hash,
                "validator {i} account_hash diverged at ledger 257 (early_4_of_4={num_early_4_of_4})"
            );
            assert_eq!(
                res.header.tx_hash, ref_hdr.tx_hash,
                "validator {i} tx_hash diverged at ledger 257 (early_4_of_4={num_early_4_of_4})"
            );
            assert_eq!(
                res.header.hash, ref_hdr.hash,
                "validator {i} ledger_hash diverged at ledger 257 (early_4_of_4={num_early_4_of_4})"
            );
        }

        // Verify expected majority outcome for both skew ratios:
        // - 4 early (4/4) vs 1 late (4/5): RCPA converges on including EnableAmendment -> target_amendment has majority.
        // - 2 early (4/4) vs 3 late (4/5): RCPA converges on excluding EnableAmendment -> target_amendment has no majority.
        let view_257 = mgrs[4].new_open_view().unwrap();
        let sle_257 = view_257.read(&Keylet::amendments()).unwrap().unwrap();
        let maj_257 = read_majorities(&sle_257);
        if num_early_4_of_4 == 4 {
            assert!(maj_257.contains(&(target_amendment, ref_hdr.parent_close_time)));
        } else {
            assert!(!maj_257.iter().any(|(id, _)| *id == target_amendment));
        }
    }

    // Skew direction A: 4 supporters enter Establish with 4/4 before V5's veto arrives (4 vs 1).
    run_skew_case(4);
    // Skew direction B: 2 nodes enter Establish with 4/4 while 3 nodes already got V5's veto (2 vs 3).
    run_skew_case(2);
}

#[tokio::test]
async fn five_validator_tls_consensus_tx_submission_and_catchup() {
    use xrpl_validator::TransportMode;

    let dir = TempClusterDir::new("cluster_5_tls");
    let mut configs = Vec::with_capacity(5);
    for i in 0..5 {
        let mut cfg = make_node_config(
            dir.0.join(format!("node{i}")),
            &format!("tls-cluster-val-{i}"),
            false,
            true,
        );
        cfg.peer_transport = TransportMode::Tls;
        cfg.quorum_override = Some(4);
        cfg.idle_interval_ms = 900;
        configs.push(cfg);
    }
    let unl: Vec<_> = configs.iter().map(|c| c.node_public_key).collect();
    for cfg in &mut configs {
        cfg.validators = unl.clone();
    }

    // Boot first 4 validators over TLS and interconnect them.
    let mut running = Vec::new();
    for cfg in configs.iter().take(4) {
        running.push(ValidatorNode::start(cfg.clone()).await.unwrap());
    }
    for i in 0..running.len() {
        for j in (i + 1)..running.len() {
            let addr = running[j].handle().peer_addr();
            running[i].handle().connect_peer(addr).await.unwrap();
        }
    }

    let handles_4: Vec<_> = running.iter().map(RunningValidator::handle).collect();
    let peer_deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let mut all_ready = true;
        for h in &handles_4 {
            let si = h.call_rpc("server_info", json!({})).await.unwrap();
            if si["info"]["peers"] != 3 {
                all_ready = false;
                break;
            }
        }
        if all_ready {
            break;
        }
        assert!(
            Instant::now() < peer_deadline,
            "timed out waiting for all 4 TLS validators to report 3 active peers"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }

    // Plaintext OverlayManager must be rejected by the TLS validator peer port.
    let (plain_pk, plain_sk) = Seed::from_passphrase("plain-probe-peer")
        .derive_node_keypair(KeyType::Secp256k1)
        .unwrap();
    let mut plain_cfg =
        xrpl_overlay::OverlayConfig::new(plain_pk, plain_sk, "127.0.0.1:0".parse().unwrap());
    plain_cfg.transport_mode = TransportMode::Plain;
    let (plain_probe, _plain_rx) = xrpl_overlay::OverlayManager::start(plain_cfg)
        .await
        .unwrap();
    assert!(
        plain_probe.connect(handles_4[0].peer_addr()).await.is_err(),
        "plaintext overlay must not connect to TLS validator"
    );
    plain_probe.shutdown().await;

    // Submit transactions and verify multi-ledger TLS convergence on 4 nodes.
    let (gpk, gsk) = genesis_kp();
    let gid = gpk.account_id();
    let (apk, ask, aid) = make_acct("tls-alice");
    let (_bpk, _bsk, bid) = make_acct("tls-bob");

    let mut fund_tx = STObject::new();
    fund_tx
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
        .unwrap();
    fund_tx.set_account(sf::ACCOUNT, gid).unwrap();
    fund_tx.set_account(sf::DESTINATION, aid).unwrap();
    fund_tx
        .set_amount(sf::AMOUNT, STAmount::xrp(100_000_000).unwrap())
        .unwrap();
    fund_tx
        .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
        .unwrap();
    fund_tx.set_u32(sf::SEQUENCE, 1).unwrap();
    let (blob1, id1) = sign_single_blob(fund_tx, &gpk, &gsk);
    let entry1 = submit_and_wait(&handles_4[0], &blob1, &id1).await;
    assert_eq!(entry1["metaData"]["TransactionResult"], "tesSUCCESS");

    let alice_seq = query_account_seq(&handles_4[1], &aid).await;
    let mut pay_tx = STObject::new();
    pay_tx
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
        .unwrap();
    pay_tx.set_account(sf::ACCOUNT, aid).unwrap();
    pay_tx.set_account(sf::DESTINATION, bid).unwrap();
    pay_tx
        .set_amount(sf::AMOUNT, STAmount::xrp(25_000_000).unwrap())
        .unwrap();
    pay_tx
        .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
        .unwrap();
    pay_tx.set_u32(sf::SEQUENCE, alice_seq).unwrap();
    let (blob2, id2) = sign_single_blob(pay_tx, &apk, &ask);
    let entry2 = submit_and_wait(&handles_4[2], &blob2, &id2).await;
    assert_eq!(entry2["metaData"]["TransactionResult"], "tesSUCCESS");

    let conv4 = wait_cluster_converged(&handles_4, 4, 30).await;
    let base_seq = conv4[0]["ledger_index"].as_u64().unwrap() as u32;

    // Start 5th TLS validator and verify catchup + 5-node convergence.
    configs[4].ips_fixed = handles_4.iter().map(ValidatorHandle::peer_addr).collect();
    running.push(ValidatorNode::start(configs[4].clone()).await.unwrap());
    let handles_5: Vec<_> = running.iter().map(RunningValidator::handle).collect();

    let conv5 = wait_cluster_converged(&handles_5, base_seq + 1, 30).await;
    assert_eq!(conv5.len(), 5);
    for h in &handles_5 {
        let bob_info = h
            .call_rpc("account_info", json!({"account": bid.to_base58()}))
            .await
            .unwrap();
        assert_eq!(bob_info["account_data"]["Balance"], "25000000");
        let alice_info = h
            .call_rpc("account_info", json!({"account": aid.to_base58()}))
            .await
            .unwrap();
        assert_eq!(alice_info["account_data"]["Balance"], "74999990");
    }

    for r in running {
        r.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn init_cluster_tls_telemetry_dashboard_and_metrics_end_to_end() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use xrpl_validator::{run_init, InitArgs, TransportMode};

    let dir = TempClusterDir::new("init_tel_tls");
    let init_args = InitArgs {
        dir: dir.0.clone(),
        rpc_port: 25000,
        peer_port: 25100,
        rpc_ip: "127.0.0.1".parse().unwrap(),
        peer_ip: "127.0.0.1".parse().unwrap(),
        peer_tls: TransportMode::Tls,
        cluster: 3,
        standalone: false,
        topology: None,
        force: true,
        help: false,
    };
    let summary = run_init(&init_args).unwrap();
    assert_eq!(summary.nodes.len(), 3);

    let mut configs = Vec::with_capacity(3);
    for node in &summary.nodes {
        let raw = fs::read_to_string(&node.config_path).unwrap();
        let mut cfg = ValidatorConfig::from_ini_str(&raw, &node.dir).unwrap();
        cfg.rpc_addr = Some("127.0.0.1:0".parse().unwrap());
        cfg.peer_addr = "127.0.0.1:0".parse().unwrap();
        cfg.ips_fixed.clear();
        cfg.start_fresh = true;
        cfg.idle_interval_ms = 700;
        configs.push(cfg);
    }

    let mut running = Vec::with_capacity(3);
    for cfg in configs {
        running.push(ValidatorNode::start(cfg).await.unwrap());
    }
    for i in 0..running.len() {
        for j in (i + 1)..running.len() {
            let addr = running[j].handle().peer_addr();
            running[i].handle().connect_peer(addr).await.unwrap();
        }
    }

    let handles: Vec<_> = running.iter().map(RunningValidator::handle).collect();

    // Submit a signed payment via HTTP POST / on node 0
    let (gpk, gsk) = genesis_kp();
    let (_apk, _ask, aid) = make_acct("init-tel-alice");
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
        .unwrap();
    tx.set_account(sf::ACCOUNT, gpk.account_id()).unwrap();
    tx.set_account(sf::DESTINATION, aid).unwrap();
    tx.set_amount(sf::AMOUNT, STAmount::xrp(42_000_000).unwrap())
        .unwrap();
    tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
    tx.set_u32(sf::SEQUENCE, 1).unwrap();
    let (blob, tx_id) = sign_single_blob(tx, &gpk, &gsk);

    let rpc_addr0 = handles[0].rpc_addr().unwrap();
    let submit_payload = json!({
        "method": "submit",
        "params": [{"tx_blob": blob}]
    })
    .to_string();
    let submit_req = format!(
        "POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        submit_payload.len(),
        submit_payload
    );
    let mut stream = TcpStream::connect(rpc_addr0).await.unwrap();
    stream.write_all(submit_req.as_bytes()).await.unwrap();
    let mut raw_post = String::new();
    stream.read_to_string(&mut raw_post).await.unwrap();
    let (_, post_body) = raw_post.split_once("\r\n\r\n").unwrap();
    let post_json: Value = serde_json::from_str(post_body).unwrap();
    assert_eq!(post_json["result"]["accepted"], Value::Bool(true));

    // Wait for cluster convergence on ledger >= 3 with tx_id validated
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let latest = handles[0]
            .call_rpc("ledger", json!({"ledger_index": "validated"}))
            .await
            .unwrap();
        let seq = latest["ledger_index"].as_u64().unwrap_or(0) as u32;
        if seq >= 2 {
            if let Ok(acct) = handles[2]
                .call_rpc("account_info", json!({"account": aid.to_base58()}))
                .await
            {
                if acct["account_data"]["Balance"] == "42000000" {
                    break;
                }
            }
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for {tx_id} on TLS cluster"
        );
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    // Query live GET /dashboard, GET /api/telemetry, GET /metrics on node 0
    async fn http_get(addr: std::net::SocketAddr, path: &str) -> (String, String) {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        let (h, b) = out.split_once("\r\n\r\n").unwrap();
        (h.to_owned(), b.to_owned())
    }

    let (dash_h, dash_b) = http_get(rpc_addr0, "/dashboard").await;
    assert!(dash_h.starts_with("HTTP/1.1 200 OK"));
    assert!(dash_b.contains("#141414"));

    let (tel_h, tel_b) = http_get(rpc_addr0, "/api/telemetry?live=1").await;
    assert!(tel_h.starts_with("HTTP/1.1 200 OK"));
    assert!(!tel_b.contains("[validation_seed]"));
    let tel: Value = serde_json::from_str(&tel_b).unwrap();
    assert_eq!(tel["overlay"]["transport_mode"], "tls");
    assert_eq!(tel["overlay"]["peer_count"], 2);
    assert_eq!(tel["overlay"]["tls_peer_count"], 2);
    for peer in tel["overlay"]["peers"].as_array().unwrap() {
        assert_eq!(peer["tls"], Value::Bool(true));
        assert_eq!(peer["tls_version"], "TLSv1.3");
        assert_eq!(peer["session_cookie_binding"], "tls_finished_verified");
    }
    assert!(
        tel["overlay"]["message_counters"]["rx"]["mtPROPOSE_LEDGER"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert!(
        tel["overlay"]["message_counters"]["rx"]["mtVALIDATION"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert!(
        tel["overlay"]["message_counters"]["tx"]["mtTRANSACTION"]
            .as_u64()
            .unwrap()
            > 0
    );
    assert!(tel["ledger"]["total_burned_drops"].as_u64().unwrap() >= 10);
    assert_eq!(tel["ledger"]["drops_conserved"], Value::Bool(true));
    assert_eq!(tel["amendments"]["summary"]["mainnet_96_enabled"], 96);
    assert_eq!(tel["nodestore"]["backend"], "Bonneville");
    assert!(tel["nodestore"]["object_count"].as_u64().unwrap() > 0);

    let (met_h, met_b) = http_get(rpc_addr0, "/metrics").await;
    assert!(met_h.starts_with("HTTP/1.1 200 OK"));
    assert!(met_b.contains("xrpl_peer_count 2\n"));
    assert!(met_b.contains("xrpl_tls_peer_count 2\n"));
    assert!(met_b.contains("xrpl_burned_drops_total "));
    assert!(met_b.contains("xrpl_amendments_mainnet96_enabled 96\n"));

    for r in running {
        r.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn five_validator_subsecond_consensus_benchmark() {
    let dir = TempClusterDir::new("subsecond_bench");
    let fast_parms = xrpl_consensus::ConsensusParms {
        ledger_idle_interval_ms: 250,
        enforce_resolution_idle_floor: false,
        use_monotonic_idle_timer: true,
        allow_subsecond_validation_signing_time: true,
        ledger_min_close_ms: 150,
        ledger_min_consensus_ms: 150,
        av_min_rounds: 1,
        ..xrpl_consensus::ConsensusParms::rippled_modern()
    };

    let mut configs = Vec::with_capacity(5);
    for i in 0..5 {
        let mut cfg = make_node_config(
            dir.0.join(format!("node{i}")),
            &format!("subsec-val-{i}"),
            false,
            true,
        );
        cfg.quorum_override = Some(4);
        cfg.consensus_parms_override = Some(fast_parms.clone());
        configs.push(cfg);
    }
    let unl: Vec<_> = configs.iter().map(|c| c.node_public_key).collect();
    for cfg in &mut configs {
        cfg.validators = unl.clone();
    }

    let mut running = Vec::with_capacity(5);
    for cfg in &configs {
        running.push(ValidatorNode::start(cfg.clone()).await.unwrap());
    }
    for i in 0..running.len() {
        for j in (i + 1)..running.len() {
            let addr = running[j].handle().peer_addr();
            let _ = running[i].handle().connect_peer(addr).await;
        }
    }
    let handles: Vec<_> = running.iter().map(RunningValidator::handle).collect();

    // Warm up to ledger 2 so TLS handshakes and initial round are excluded from steady-state timing.
    let _ = wait_cluster_converged(&handles, 2, 10).await;

    let bench_ledgers = 10u32;
    let target_seq = 2 + bench_ledgers;
    let started = Instant::now();
    let _ = wait_cluster_converged(&handles, target_seq, 15).await;
    let elapsed = started.elapsed();
    let ms_per_ledger = elapsed.as_secs_f64() * 1_000.0 / f64::from(bench_ledgers);

    let tele = handles[0].telemetry().await.unwrap();
    eprintln!(
        "[subsecond-bench] 5-validator TLS consensus: {bench_ledgers} ledgers in {:.2}s ({:.1} ms/ledger), tip={target_seq} ({}), last_close={}ms, max_stall={}ms, disk_reloads={}",
        elapsed.as_secs_f64(),
        ms_per_ledger,
        &tele.ledger.validated.ledger_hash[..12],
        tele.runtime.last_close_ledger_ms,
        tele.runtime.event_loop_max_stall_ms,
        tele.nodestore.load_ledger_from_disk_total,
    );

    assert!(
        ms_per_ledger < 1_000.0,
        "expected sub-second 5-validator consensus (<1000 ms/ledger), got {ms_per_ledger:.1} ms/ledger"
    );
    assert_eq!(
        tele.nodestore.load_ledger_from_disk_total, 0,
        "steady-state consensus should perform zero full-ledger disk reloads"
    );

    for node in running {
        node.shutdown().await.unwrap();
    }
}

#[tokio::test]
async fn five_validator_subsecond_consensus_isolated_under_rpc_flood() {
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::sync::Arc;

    let dir = TempClusterDir::new("subsecond_rpc_flood");
    let fast_parms = xrpl_consensus::ConsensusParms {
        ledger_idle_interval_ms: 250,
        enforce_resolution_idle_floor: false,
        use_monotonic_idle_timer: true,
        allow_subsecond_validation_signing_time: true,
        ledger_min_close_ms: 150,
        ledger_min_consensus_ms: 150,
        av_min_rounds: 1,
        ..xrpl_consensus::ConsensusParms::rippled_modern()
    };

    let mut configs = Vec::with_capacity(5);
    for i in 0..5 {
        let mut cfg = make_node_config(
            dir.0.join(format!("node{i}")),
            &format!("flood-val-{i}"),
            false,
            true,
        );
        cfg.quorum_override = Some(4);
        cfg.consensus_parms_override = Some(fast_parms.clone());
        configs.push(cfg);
    }
    let unl: Vec<_> = configs.iter().map(|c| c.node_public_key).collect();
    for cfg in &mut configs {
        cfg.validators = unl.clone();
    }

    let mut running = Vec::with_capacity(5);
    for cfg in &configs {
        running.push(ValidatorNode::start(cfg.clone()).await.unwrap());
    }
    for i in 0..running.len() {
        for j in (i + 1)..running.len() {
            let addr = running[j].handle().peer_addr();
            let _ = running[i].handle().connect_peer(addr).await;
        }
    }
    let handles: Vec<_> = running.iter().map(RunningValidator::handle).collect();

    let _ = wait_cluster_converged(&handles, 2, 10).await;

    // Continuously flood node0 with concurrent RPC & telemetry calls while consensus runs.
    let stop = Arc::new(AtomicBool::new(false));
    let rpc_completed = Arc::new(AtomicU64::new(0));
    let mut flood_tasks = Vec::new();
    for worker in 0..4usize {
        let h = handles[0].clone();
        let stop_flag = Arc::clone(&stop);
        let counter = Arc::clone(&rpc_completed);
        flood_tasks.push(tokio::spawn(async move {
            while !stop_flag.load(Ordering::Relaxed) {
                let ok = match worker % 3 {
                    0 => h.call_rpc("server_info", json!({})).await.is_ok(),
                    1 => h.telemetry().await.is_ok(),
                    _ => h.call_rpc("consensus_info", json!({})).await.is_ok(),
                };
                if ok {
                    counter.fetch_add(1, Ordering::Relaxed);
                }
            }
        }));
    }

    let bench_ledgers = 10u32;
    let target_seq = 2 + bench_ledgers;
    let started = Instant::now();
    let _ = wait_cluster_converged(&handles, target_seq, 15).await;
    let elapsed = started.elapsed();

    stop.store(true, Ordering::Relaxed);
    for task in flood_tasks {
        let _ = task.await;
    }

    let ms_per_ledger = elapsed.as_secs_f64() * 1_000.0 / f64::from(bench_ledgers);
    let total_rpcs = rpc_completed.load(Ordering::Relaxed);
    let tele = handles[0].telemetry().await.unwrap();
    eprintln!(
        "[isolation-bench] 5-validator TLS under RPC flood ({total_rpcs} RPCs): {bench_ledgers} ledgers in {:.2}s ({:.1} ms/ledger), last_close={}ms, max_stall={}ms, disk_reloads={}",
        elapsed.as_secs_f64(),
        ms_per_ledger,
        tele.runtime.last_close_ledger_ms,
        tele.runtime.event_loop_max_stall_ms,
        tele.nodestore.load_ledger_from_disk_total,
    );

    assert!(
        total_rpcs >= 50,
        "expected heavy concurrent RPC traffic during isolation test, got {total_rpcs}"
    );
    assert!(
        ms_per_ledger < 1_000.0,
        "consensus slowed past 1s/ledger under RPC flood: {ms_per_ledger:.1} ms/ledger"
    );
    assert_eq!(
        tele.nodestore.load_ledger_from_disk_total, 0,
        "RPC/telemetry flood must not trigger full-ledger disk reloads on main loop"
    );

    for node in running {
        node.shutdown().await.unwrap();
    }
}
