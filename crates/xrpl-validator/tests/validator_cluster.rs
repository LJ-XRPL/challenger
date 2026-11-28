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
use xrpl_tx_engine::load_mainnet_features_str;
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
    let txt = include_str!("/home/luke/xrpl-local/mainnet-features.txt");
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
        assert_eq!(entry["meta"]["TransactionResult"], "tesSUCCESS");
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

    let r1 = handles_5[0]
        .call_rpc("submit", json!({"tx_blob": blob1}))
        .await
        .unwrap();
    assert_eq!(r1["accepted"], Value::Bool(true), "tx1 rejected: {r1}");
    let r2 = handles_5[3]
        .call_rpc("submit", json!({"tx_blob": blob2}))
        .await
        .unwrap();
    assert_eq!(r2["accepted"], Value::Bool(true), "tx2 rejected: {r2}");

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
fn flag_ledger_vetoing_node_does_not_fork_from_80pct_unl_majority() {
    use xrpl_consensus::{CloseLedgerRequest, LedgerExecutor, TxSet};
    use xrpl_tx_engine::{
        feature_ids, read_enabled_amendments, read_majorities, FeeSettings, Keylet, ReadView,
        DEFAULT_AMENDMENT_MAJORITY_TIME,
    };
    use xrpl_validator::LedgerManager;

    let target_amendment = feature_ids::FIX_DIRECTORY_LIMIT;

    // Supporting node upvotes fixDirectoryLimit vs Vetoing node explicitly vetoes it
    let mut mgr_yes = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
        .expect("supporting genesis");
    mgr_yes
        .amendment_table_mut()
        .apply_upvote(target_amendment, Some("fixDirectoryLimit"));
    let mut mgr_veto = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
        .expect("vetoing genesis");
    mgr_veto
        .amendment_table_mut()
        .apply_veto(target_amendment, Some("fixDirectoryLimit"));

    let mut hdr_yes = mgr_yes.lcl_snapshot().unwrap().header;
    let mut hdr_veto = mgr_veto.lcl_snapshot().unwrap().header;

    for seq in 2..=255u32 {
        let ct = 100 + seq * 10;
        let out_yes = mgr_yes
            .close_ledger_with_outcome(&CloseLedgerRequest {
                parent_header: hdr_yes,
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: ct,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            })
            .unwrap();
        let out_veto = mgr_veto
            .close_ledger_with_outcome(&CloseLedgerRequest {
                parent_header: hdr_veto,
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: ct,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            })
            .unwrap();
        if seq == 255 {
            assert!(out_yes.validation_amendments.contains(&target_amendment));
            assert!(!out_veto.validation_amendments.contains(&target_amendment));
        }
        hdr_yes = out_yes.header;
        hdr_veto = out_veto.header;
    }
    assert_eq!(hdr_yes.hash, hdr_veto.hash);

    // 5/6 (83.3% > 80% threshold=4) UNL validators vote YES, 1/6 (the vetoing node) votes NO
    let mut unl_votes = vec![vec![target_amendment]; 5];
    unl_votes.push(Vec::new());
    mgr_yes.set_pending_flag_votes(unl_votes.clone());
    mgr_veto.set_pending_flag_votes(unl_votes.clone());

    let ct_256 = 100 + 256 * 10;
    let out_256_yes = mgr_yes
        .close_ledger_with_outcome(&CloseLedgerRequest {
            parent_header: hdr_yes,
            tx_set: TxSet::new(),
            ordered_txs: Vec::new(),
            close_time: ct_256,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        })
        .unwrap();
    let out_256_veto = mgr_veto
        .close_ledger_with_outcome(&CloseLedgerRequest {
            parent_header: hdr_veto,
            tx_set: TxSet::new(),
            ordered_txs: Vec::new(),
            close_time: ct_256,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        })
        .unwrap();

    assert_eq!(
        out_256_yes.header.account_hash,
        out_256_veto.header.account_hash
    );
    assert_eq!(out_256_yes.header.hash, out_256_veto.header.hash);

    // Unvalidated close must NOT mutate amendment_table prematurely
    assert!(mgr_yes
        .amendment_table()
        .get_state("fixDirectoryLimit")
        .unwrap()
        .majority
        .is_none());
    assert!(mgr_veto
        .amendment_table()
        .get_state("fixDirectoryLimit")
        .unwrap()
        .majority
        .is_none());

    mgr_yes
        .mark_validated(out_256_yes.header.hash256(), 256)
        .unwrap();
    mgr_veto
        .mark_validated(out_256_veto.header.hash256(), 256)
        .unwrap();
    assert_eq!(
        mgr_yes
            .amendment_table()
            .get_state("fixDirectoryLimit")
            .unwrap()
            .majority,
        Some(ct_256)
    );
    assert_eq!(
        mgr_veto
            .amendment_table()
            .get_state("fixDirectoryLimit")
            .unwrap()
            .majority,
        Some(ct_256)
    );

    // Advance to flag ledger 512 past majority_time_required -> both nodes enable target_amendment
    hdr_yes = out_256_yes.header;
    hdr_veto = out_256_veto.header;
    for seq in 257..=511u32 {
        let ct = ct_256 + (seq - 256) * 10;
        hdr_yes = mgr_yes
            .close_ledger(&CloseLedgerRequest {
                parent_header: hdr_yes,
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: ct,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            })
            .unwrap();
        hdr_veto = mgr_veto
            .close_ledger(&CloseLedgerRequest {
                parent_header: hdr_veto,
                tx_set: TxSet::new(),
                ordered_txs: Vec::new(),
                close_time: ct,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            })
            .unwrap();
    }

    mgr_yes.set_pending_flag_votes(unl_votes.clone());
    mgr_veto.set_pending_flag_votes(unl_votes);
    let ct_512 = ct_256 + DEFAULT_AMENDMENT_MAJORITY_TIME;
    let hdr_512_yes = mgr_yes
        .close_ledger(&CloseLedgerRequest {
            parent_header: hdr_yes,
            tx_set: TxSet::new(),
            ordered_txs: Vec::new(),
            close_time: ct_512,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        })
        .unwrap();
    let hdr_512_veto = mgr_veto
        .close_ledger(&CloseLedgerRequest {
            parent_header: hdr_veto,
            tx_set: TxSet::new(),
            ordered_txs: Vec::new(),
            close_time: ct_512,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        })
        .unwrap();

    assert_eq!(hdr_512_yes.account_hash, hdr_512_veto.account_hash);
    assert_eq!(hdr_512_yes.hash, hdr_512_veto.hash);

    let view_512 = mgr_veto.new_open_view().unwrap();
    let sle_512 = view_512.read(&Keylet::amendments()).unwrap().unwrap();
    assert!(read_enabled_amendments(&sle_512).contains(&target_amendment));
    assert!(read_majorities(&sle_512).is_empty());
}

#[test]
fn flag_ledger_empty_votes_clears_existing_majority() {
    use xrpl_consensus::{CloseLedgerRequest, LedgerExecutor, TxSet};
    use xrpl_tx_engine::{feature_ids, read_majorities, FeeSettings, Keylet, ReadView};
    use xrpl_validator::LedgerManager;

    let target_amendment = feature_ids::FIX_DIRECTORY_LIMIT;
    let mut mgr = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None).unwrap();
    let mut hdr = mgr.lcl_snapshot().unwrap().header;

    for seq in 2..=255u32 {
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

    mgr.set_pending_flag_votes(vec![vec![target_amendment]; 5]);
    hdr = mgr
        .close_ledger(&CloseLedgerRequest {
            parent_header: hdr,
            tx_set: TxSet::new(),
            ordered_txs: Vec::new(),
            close_time: 100 + 256 * 10,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        })
        .unwrap();
    let sle_256 = mgr
        .new_open_view()
        .unwrap()
        .read(&Keylet::amendments())
        .unwrap()
        .unwrap();
    assert_eq!(read_majorities(&sle_256).len(), 1);

    for seq in 257..=511u32 {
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

    // Empty pending_flag_votes at flag ledger 512 must emit TF_LOST_MAJORITY and clear sfMajorities
    mgr.set_pending_flag_votes(Vec::new());
    let _hdr_512 = mgr
        .close_ledger(&CloseLedgerRequest {
            parent_header: hdr,
            tx_set: TxSet::new(),
            ordered_txs: Vec::new(),
            close_time: 100 + 512 * 10,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        })
        .unwrap();
    let sle_512 = mgr
        .new_open_view()
        .unwrap()
        .read(&Keylet::amendments())
        .unwrap()
        .unwrap();
    assert!(
        read_majorities(&sle_512).is_empty(),
        "empty flag votes at 512 must clear existing majority"
    );
}

#[test]
fn mark_validated_ignores_unacquired_tip_and_walks_past_4096() {
    use xrpl_consensus::{CloseLedgerRequest, LedgerExecutor, TxSet};
    use xrpl_validator::LedgerManager;

    let dir = TempClusterDir::new("mark_val_4100");
    let mut cfg = ValidatorConfig::default_for_standalone();
    cfg.resolved_node_db_path = dir.0.clone();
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

    // Case A: validated.dat points to seq=2; seq=3 remains unvalidated on get_snapshot_by_seq(3)
    cfg.start_fresh = false;
    {
        let mut mgr2 = LedgerManager::open_or_init(&cfg).unwrap();
        assert_eq!(mgr2.validated(), (2, l2_hash));
        assert!(!mgr2.is_seq_validated(3));
        let snap3 = mgr2.get_snapshot_by_seq(3).unwrap().unwrap();
        assert!(!snap3.header.validated);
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
    assert!(
        !mgr3
            .get_snapshot_by_seq(3)
            .unwrap()
            .unwrap()
            .header
            .validated
    );
}
