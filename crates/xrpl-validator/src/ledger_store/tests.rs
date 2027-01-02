use super::close::collect_block_stm_prefetch_keys;
use super::*;
use xrpl_codec::{serialize, sign_transaction, transaction_id, TransactionType};
use xrpl_consensus::canonical_tx_order;
use xrpl_tx_engine::load_mainnet_features_str;

fn temp_dir(name: &str) -> std::path::PathBuf {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/validator_unit_tmp")
        .join(format!(
            "{}_{}_{}",
            name,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
    fs::create_dir_all(&base).unwrap();
    base
}

#[test]
fn genesis_account_and_96_amendments_are_deterministic() {
    assert_eq!(
        genesis_account_id().to_base58(),
        "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
    );
    let features_txt = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mainnet-features.txt"
    ));
    let pairs: Vec<(Hash256, String)> = load_mainnet_features_str(features_txt)
        .into_iter()
        .map(|(name, id)| (id, name))
        .collect();
    assert_eq!(pairs.len(), 96);

    let m1 = LedgerManager::new_in_memory_genesis(&pairs, FeeSettings::default(), None).unwrap();
    let m2 = LedgerManager::new_in_memory_genesis(&pairs, FeeSettings::default(), None).unwrap();
    assert_eq!(m1.lcl(), m2.lcl());
    assert_eq!(m1.complete_ledgers(), "1");
}

#[test]
fn restart_restores_flags_complete_ledgers_and_state() {
    let dir = temp_dir("restart_flags");
    let mut cfg = ValidatorConfig::default_for_standalone();
    cfg.resolved_node_db_path = dir.clone();
    cfg.start_fresh = true;

    let l2_hash;
    {
        let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
        let (l1_seq, l1_hash) = mgr.lcl();
        assert_eq!(l1_seq, 1);

        // Build signed payment from genesis
        let genesis_seed = Seed::from_passphrase("masterpassphrase");
        let (pk, sk) = genesis_seed
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap();
        let dst = Seed::from_passphrase("dst")
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, pk.account_id()).unwrap();
        tx.set_account(sf::DESTINATION, dst).unwrap();
        tx.set_amount(sf::AMOUNT, xrpl_codec::STAmount::xrp(25_000_000).unwrap())
            .unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        tx.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
            .unwrap();
        let mut tx_signed = tx.clone();
        sign_transaction(&mut tx_signed, pk.as_public_key(), sk.as_secret_key()).unwrap();
        let raw_tx = serialize(&tx_signed).unwrap();
        let _txid = transaction_id(&tx_signed).unwrap();

        let mut tx_set = TxSet::new();
        tx_set.insert_raw(raw_tx).unwrap();
        let ordered_txs = canonical_tx_order(&tx_set).unwrap();
        let l1_hdr = mgr.get_snapshot(&l1_hash).unwrap().unwrap().header;
        let req = CloseLedgerRequest {
            parent_header: l1_hdr,
            tx_set,
            ordered_txs,
            close_time: 100,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };
        let closed = mgr.close_ledger(&req).unwrap();
        l2_hash = closed.hash256();
        assert_eq!(closed.drops, K_MAX_NATIVE_N - 10);
        mgr.mark_validated(l2_hash, 2).unwrap();
        mgr.sync_on_shutdown().unwrap();
    }

    // Restart without --start
    cfg.start_fresh = false;
    let mut mgr2 = LedgerManager::open_or_init(&cfg).unwrap();
    assert_eq!(mgr2.lcl(), (2, l2_hash));
    assert_eq!(mgr2.validated(), (2, l2_hash));
    assert_eq!(mgr2.complete_ledgers(), "1-2");
    let snap2 = mgr2.get_snapshot_by_seq(2).unwrap().unwrap();
    assert!(snap2.header.accepted);
    assert!(snap2.header.validated);
    assert_eq!(snap2.header.drops, K_MAX_NATIVE_N - 10);

    let _ = fs::remove_dir_all(dir);
}

#[test]
fn restart_does_not_promote_unvalidated_closed_ledger_to_validated() {
    let dir = temp_dir("unvalidated_restart");
    let mut cfg = ValidatorConfig::default_for_standalone();
    cfg.resolved_node_db_path = dir.clone();
    cfg.start_fresh = true;

    let l1_hash;
    let l2_hash;
    let l3_unvalidated_hash;
    {
        let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
        let (_l1_seq, h1) = mgr.lcl();
        l1_hash = h1;
        let l1_hdr = mgr.get_snapshot(&l1_hash).unwrap().unwrap().header;

        // Close and validate ledger 2
        let req2 = CloseLedgerRequest {
            parent_header: l1_hdr,
            tx_set: TxSet::new(),
            ordered_txs: Vec::new(),
            close_time: 100,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };
        let l2_hdr = mgr.close_ledger(&req2).unwrap();
        l2_hash = l2_hdr.hash256();
        mgr.mark_validated(l2_hash, 2).unwrap();

        // Close ledger 3 locally WITHOUT marking it validated (e.g., isolated/SIGTERM)
        let req3 = CloseLedgerRequest {
            parent_header: l2_hdr,
            tx_set: TxSet::new(),
            ordered_txs: Vec::new(),
            close_time: 110,
            close_time_agreed: false,
            close_time_resolution: 10,
            consensus_fail: false,
        };
        let l3_hdr = mgr.close_ledger(&req3).unwrap();
        l3_unvalidated_hash = l3_hdr.hash256();
        assert!(!mgr.is_seq_validated(3));
        mgr.sync_on_shutdown().unwrap();
    }

    // Restart without --start: must restore validated tip at seq=2, NOT seq=3
    cfg.start_fresh = false;
    let mut mgr2 = LedgerManager::open_or_init(&cfg).unwrap();
    assert_eq!(mgr2.validated(), (2, l2_hash));
    assert_eq!(mgr2.lcl(), (2, l2_hash));
    assert_eq!(mgr2.complete_ledgers(), "1-2");
    assert!(mgr2.is_seq_validated(1));
    assert!(mgr2.is_seq_validated(2));
    assert!(!mgr2.is_seq_validated(3));

    // Even if the unvalidated ledger 3 snapshot exists in NodeStore, it stays unvalidated
    let snap3 = mgr2.get_snapshot(&l3_unvalidated_hash).unwrap().unwrap();
    assert!(!snap3.header.validated);
    assert_eq!(
        mgr2.get_snapshot_by_seq(1).unwrap().unwrap().header.hash,
        l1_hash.0
    );

    let _ = fs::remove_dir_all(dir);
}

fn sign_payment(
    pk: &xrpl_crypto::AccountPublicKey,
    sk: &xrpl_crypto::AccountPrivateKey,
    dst: AccountId,
    drops: u64,
    seq: u32,
) -> (Hash256, Vec<u8>) {
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
        .unwrap();
    tx.set_account(sf::ACCOUNT, pk.account_id()).unwrap();
    tx.set_account(sf::DESTINATION, dst).unwrap();
    tx.set_amount(sf::AMOUNT, xrpl_codec::STAmount::xrp(drops).unwrap())
        .unwrap();
    tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
        .unwrap();
    tx.set_u32(sf::SEQUENCE, seq).unwrap();
    tx.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
        .unwrap();
    let mut tx_signed = tx;
    sign_transaction(&mut tx_signed, pk.as_public_key(), sk.as_secret_key()).unwrap();
    let raw_tx = serialize(&tx_signed).unwrap();
    let tx_id = transaction_id(&tx_signed).unwrap();
    (tx_id, raw_tx)
}

#[test]
fn close_ledger_multipass_retries_unfunded_dependency_and_tracks_outcomes() {
    let mut mgr =
        LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None).expect("genesis");
    let (l1_seq, l1_hash) = mgr.lcl();
    assert_eq!(l1_seq, 1);
    let l1_hdr = mgr.get_snapshot(&l1_hash).unwrap().unwrap().header;

    let (gpk, gsk) = Seed::from_passphrase("masterpassphrase")
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();
    let (apk, ask) = Seed::from_passphrase("alice-multipass")
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();
    let (bpk, _) = Seed::from_passphrase("bob-multipass")
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();

    // Ordered deliberately with Alice -> Bob BEFORE Genesis -> Alice:
    // Pass 0 (ApplyFlags::RETRY): Alice->Bob gets TerNoAccount -> retried; Genesis->Alice applies (creates Alice at seq=2).
    // Pass 1: Alice->Bob now succeeds!
    // Also include a future-seq tx from Genesis (seq=99 -> TerPreSeq -> retried_txs)
    // and a stale-seq tx from Genesis (seq=1 duplicate or seq=0 without ticket -> failed_txs).
    let (id_alice_to_bob, raw_alice_to_bob) =
        sign_payment(&apk, &ask, bpk.account_id(), 20_000_000, 2);
    let (id_gen_to_alice, raw_gen_to_alice) =
        sign_payment(&gpk, &gsk, apk.account_id(), 50_000_000, 1);
    let (id_future, raw_future) = sign_payment(&gpk, &gsk, bpk.account_id(), 10_000_000, 99);
    let (id_self_tem, raw_self_tem) = sign_payment(&gpk, &gsk, gpk.account_id(), 10_000_000, 2);

    let mut tx_set = TxSet::new();
    for (id, raw) in [
        (id_alice_to_bob, &raw_alice_to_bob),
        (id_gen_to_alice, &raw_gen_to_alice),
        (id_future, &raw_future),
        (id_self_tem, &raw_self_tem),
    ] {
        tx_set.insert(id, raw.clone()).unwrap();
    }
    let ordered_txs = vec![
        OrderedTx {
            tx_id: id_alice_to_bob,
            account_key: [0x01; 32],
            seq_proxy: xrpl_consensus::SeqProxy::seq(2),
            raw_tx: raw_alice_to_bob,
            decoded_tx: None,
        },
        OrderedTx {
            tx_id: id_gen_to_alice,
            account_key: [0x02; 32],
            seq_proxy: xrpl_consensus::SeqProxy::seq(1),
            raw_tx: raw_gen_to_alice,
            decoded_tx: None,
        },
        OrderedTx {
            tx_id: id_future,
            account_key: [0x03; 32],
            seq_proxy: xrpl_consensus::SeqProxy::seq(99),
            raw_tx: raw_future,
            decoded_tx: None,
        },
        OrderedTx {
            tx_id: id_self_tem,
            account_key: [0x04; 32],
            seq_proxy: xrpl_consensus::SeqProxy::seq(2),
            raw_tx: raw_self_tem,
            decoded_tx: None,
        },
    ];

    let req = CloseLedgerRequest {
        parent_header: l1_hdr,
        tx_set,
        ordered_txs,
        close_time: 100,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };
    let outcome = mgr.close_ledger_with_outcome(&req).unwrap();
    assert!(outcome.applied_txs.contains(&id_gen_to_alice));
    assert!(outcome.applied_txs.contains(&id_alice_to_bob));
    assert_eq!(outcome.applied_txs.len(), 2);
    assert_eq!(outcome.failed_txs, vec![id_self_tem]);
    assert_eq!(outcome.retried_txs, vec![id_future]);
    assert!(outcome.validation_amendments.is_empty());
    // Two transactions applied with Fee=10 each
    assert_eq!(outcome.header.drops, K_MAX_NATIVE_N - 20);
}

fn pseudo_tx_base(tx_type: TransactionType) -> STObject {
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, tx_type.as_u16()).unwrap();
    tx.set_account(sf::ACCOUNT, AccountId::ZERO).unwrap();
    tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(0).unwrap())
        .unwrap();
    tx.set_u32(sf::SEQUENCE, 0).unwrap();
    tx
}

fn close_with_pseudo_txs(
    mgr: &mut LedgerManager,
    parent_header: LedgerHeader,
    pseudo_txs: &[STObject],
) -> CloseLedgerResult {
    let mut tx_set = TxSet::new();
    let mut ordered_txs = Vec::new();
    for (i, tx) in pseudo_txs.iter().enumerate() {
        let tx_id = transaction_id(tx).unwrap();
        let raw_tx = serialize(tx).unwrap();
        tx_set.insert(tx_id, raw_tx.clone()).unwrap();
        ordered_txs.push(OrderedTx {
            tx_id,
            account_key: [u8::try_from(i).unwrap(); 32],
            seq_proxy: xrpl_consensus::SeqProxy::seq(0),
            raw_tx,
            decoded_tx: None,
        });
    }
    let seq = parent_header.ledger_seq + 1;
    let req = CloseLedgerRequest {
        parent_header,
        tx_set,
        ordered_txs,
        close_time: 100 + seq * 10,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };
    let outcome = mgr.close_ledger_with_outcome(&req).unwrap();
    assert_eq!(outcome.header.ledger_seq, seq);
    assert_eq!(outcome.applied_txs.len(), pseudo_txs.len());
    outcome
}

#[test]
fn close_ledger_syncs_fees_after_set_fee() {
    let mut mgr =
        LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None).expect("genesis");
    let before = mgr.fees();
    let hdr = mgr.lcl_snapshot().unwrap().header;

    let mut set_fee = pseudo_tx_base(TransactionType::SetFee);
    for (field, drops) in [
        (sf::BASE_FEE_DROPS, before.base_drops + 15),
        (
            sf::RESERVE_BASE_DROPS,
            before.reserve_base_drops + 1_000_000,
        ),
        (
            sf::RESERVE_INCREMENT_DROPS,
            before.reserve_increment_drops + 200_000,
        ),
    ] {
        set_fee
            .set_amount(field, xrpl_codec::STAmount::xrp(drops).unwrap())
            .unwrap();
    }
    let outcome = close_with_pseudo_txs(&mut mgr, hdr, &[set_fee]);

    // The manager's fee schedule follows the ledger it just closed, so the next
    // open and closing views are built with the new fees without waiting for validation.
    let after = mgr.fees();
    assert_eq!(after.base_drops, before.base_drops + 15);
    assert_eq!(
        after.reserve_base_drops,
        before.reserve_base_drops + 1_000_000
    );
    assert_eq!(
        after.reserve_increment_drops,
        before.reserve_increment_drops + 200_000
    );
    assert_eq!(*mgr.new_open_view().unwrap().fees(), after);

    // An empty follow-up ledger keeps the new schedule.
    close_with_pseudo_txs(&mut mgr, outcome.header, &[]);
    assert_eq!(mgr.fees(), after);
}

#[test]
fn close_ledger_updates_negative_unl_on_flag_ledgers() {
    let mut mgr =
        LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None).expect("genesis");
    let (validator_pk, _) = Seed::from_passphrase("nunl-validator")
        .derive_node_keypair(KeyType::Secp256k1)
        .unwrap();
    let validator_bytes = validator_pk.as_bytes().to_vec();

    let read_nunl = |mgr: &mut LedgerManager, hash: [u8; 32]| -> Option<STObject> {
        let snap = mgr.get_snapshot(&Hash256(hash)).unwrap().unwrap();
        snap.state_map
            .try_get(Keylet::negative_unl().key.as_bytes())
            .unwrap()
            .map(|raw| xrpl_codec::deserialize(raw).unwrap())
    };

    let mut hdr = mgr.lcl_snapshot().unwrap().header;
    for seq in 2..=512u32 {
        let pseudo_txs = if seq == 256 {
            let mut unl_modify = pseudo_tx_base(TransactionType::UNLModify);
            unl_modify.set_u8(sf::UNL_MODIFY_DISABLING, 1).unwrap();
            unl_modify.set_u32(sf::LEDGER_SEQUENCE, 256).unwrap();
            unl_modify
                .set_vl(sf::UNL_MODIFY_VALIDATOR, validator_bytes.clone())
                .unwrap();
            vec![unl_modify]
        } else {
            Vec::new()
        };
        hdr = close_with_pseudo_txs(&mut mgr, hdr, &pseudo_txs).header;

        if seq == 256 || seq == 511 {
            // Flag ledger 256 records the pending change; it stays pending until 512.
            let nunl = read_nunl(&mut mgr, hdr.hash).expect("NegativeUNL after UNLModify");
            assert_eq!(
                nunl.get_vl(&sf::VALIDATOR_TO_DISABLE),
                Some(validator_bytes.as_slice())
            );
            assert!(nunl.get_array(&sf::DISABLED_VALIDATORS).is_none());
        }
    }

    // Flag ledger 512 folds the pending entry into DisabledValidators before applying txs.
    let nunl = read_nunl(&mut mgr, hdr.hash).expect("NegativeUNL at 512");
    assert!(!nunl.contains(&sf::VALIDATOR_TO_DISABLE));
    let disabled = nunl.get_array(&sf::DISABLED_VALIDATORS).unwrap();
    assert_eq!(disabled.len(), 1);
    assert_eq!(
        disabled.0[0].1.get_vl(&sf::PUBLIC_KEY),
        Some(validator_bytes.as_slice())
    );
    assert_eq!(
        disabled.0[0].1.get_u32(&sf::FIRST_LEDGER_SEQUENCE),
        Some(512)
    );
}

#[test]
fn close_ledger_with_outcome_supplies_amendments_on_voting_ledger_255() {
    let mut mgr =
        LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None).expect("genesis");
    // Seed a supported DefaultYes, unenabled amendment so do_validation returns >= 1 vote
    let unenabled_id = feature_ids::FIX_CLEANUP3_1_3;
    assert!(!mgr.rules().enabled(&unenabled_id));

    let mut hdr = mgr.lcl_snapshot().unwrap().header;
    for seq in 2..=255u32 {
        let req = CloseLedgerRequest {
            parent_header: hdr,
            tx_set: TxSet::new(),
            ordered_txs: Vec::new(),
            close_time: 100 + seq * 10,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };
        let outcome = mgr.close_ledger_with_outcome(&req).unwrap();
        assert_eq!(outcome.header.ledger_seq, seq);
        if seq == 255 {
            assert!(
                outcome.validation_amendments.contains(&unenabled_id),
                "voting ledger 255 must supply do_validation votes"
            );
        } else {
            assert!(outcome.validation_amendments.is_empty());
        }
        hdr = outcome.header;
    }
}

#[test]
fn store_acquired_ledger_does_not_unvalidate_validated_snapshot() {
    let mut mgr =
        LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None).expect("genesis");
    let l1_hdr = mgr.lcl_snapshot().unwrap().header;

    let req2 = CloseLedgerRequest {
        parent_header: l1_hdr.clone(),
        tx_set: TxSet::new(),
        ordered_txs: Vec::new(),
        close_time: 100,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };
    let mut h2_hdr = mgr.close_ledger(&req2).unwrap();
    let h2 = h2_hdr.hash256();
    mgr.mark_validated(h2, 2).unwrap();
    let snap2_orig = mgr.get_snapshot(&h2).unwrap().unwrap();
    assert!(snap2_orig.header.validated);

    // Delayed network TMLedgerData arrives with validated=false for h2
    h2_hdr.validated = false;
    mgr.store_acquired_ledger(
        h2_hdr.clone(),
        snap2_orig.state_map.clone(),
        snap2_orig.tx_map.clone(),
    )
    .unwrap();

    // Closing and validating ledger 3 (exercises mark_validated early-break at seq 2)
    let req3 = CloseLedgerRequest {
        parent_header: snap2_orig.header.clone(),
        tx_set: TxSet::new(),
        ordered_txs: Vec::new(),
        close_time: 110,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };
    let h3_hdr = mgr.close_ledger(&req3).unwrap();
    let h3 = h3_hdr.hash256();
    mgr.mark_validated(h3, 3).unwrap();

    assert!(
        mgr.get_snapshot(&h2).unwrap().unwrap().header.validated,
        "get_snapshot(&h_2) must keep validated == true"
    );
    assert!(
        mgr.get_snapshot_by_seq(2)
            .unwrap()
            .unwrap()
            .header
            .validated,
        "get_snapshot_by_seq(2) must keep validated == true"
    );
    assert!(ConsensusAdaptor::get_ledger(&mgr, &h2).unwrap().validated);
    assert_eq!(mgr.complete_ledgers(), "1-3");

    // A conflicting fork ledger at already-validated seq=2 must NOT overwrite seq_to_hash[2]
    let req2_fork = CloseLedgerRequest {
        parent_header: l1_hdr,
        tx_set: TxSet::new(),
        ordered_txs: Vec::new(),
        close_time: 120,
        close_time_agreed: false,
        close_time_resolution: 10,
        consensus_fail: false,
    };
    let mut fork_hdr = req2_fork.parent_header;
    fork_hdr.ledger_seq = 2;
    fork_hdr.close_time = 120;
    fork_hdr.parent_hash = snap2_orig.header.parent_hash;
    fork_hdr.account_hash = snap2_orig.header.account_hash;
    fork_hdr.tx_hash = snap2_orig.header.tx_hash;
    fork_hdr.update_hash();
    let fork_hash = fork_hdr.hash256();
    assert_ne!(fork_hash, h2);
    mgr.store_acquired_ledger(fork_hdr, snap2_orig.state_map, snap2_orig.tx_map)
        .unwrap();
    assert_eq!(
        mgr.get_snapshot_by_seq(2).unwrap().unwrap().header.hash,
        h2.0
    );
    assert!(
        mgr.get_snapshot_by_seq(2)
            .unwrap()
            .unwrap()
            .header
            .validated
    );
    assert!(
        !mgr.get_snapshot(&fork_hash)
            .unwrap()
            .unwrap()
            .header
            .validated
    );
}

#[test]
fn close_ledger_with_outcome_does_not_unvalidate_already_validated_snapshot() {
    let mut mgr =
        LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None).expect("genesis");
    let l1_hdr = mgr.lcl_snapshot().unwrap().header;
    let req2 = CloseLedgerRequest {
        parent_header: l1_hdr,
        tx_set: TxSet::new(),
        ordered_txs: Vec::new(),
        close_time: 100,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };
    let h2 = mgr
        .close_ledger_with_outcome(&req2)
        .unwrap()
        .header
        .hash256();
    mgr.mark_validated(h2, 2).unwrap();
    assert!(mgr.get_snapshot(&h2).unwrap().unwrap().header.validated);

    // Re-closing the exact same request must not clobber validated == true
    let outcome2 = mgr.close_ledger_with_outcome(&req2).unwrap();
    assert!(outcome2.header.validated);
    assert!(mgr.get_snapshot(&h2).unwrap().unwrap().header.validated);
    assert!(
        mgr.get_snapshot_by_seq(2)
            .unwrap()
            .unwrap()
            .header
            .validated
    );
}

#[test]
fn switch_lcl_does_not_overwrite_validated_seq_hash() {
    let mut mgr =
        LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None).expect("genesis");
    let l1_hdr = mgr.lcl_snapshot().unwrap().header;
    let req2 = CloseLedgerRequest {
        parent_header: l1_hdr.clone(),
        tx_set: TxSet::new(),
        ordered_txs: Vec::new(),
        close_time: 100,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };
    let h2 = mgr
        .close_ledger_with_outcome(&req2)
        .unwrap()
        .header
        .hash256();
    mgr.mark_validated(h2, 2).unwrap();

    let snap2 = mgr.get_snapshot(&h2).unwrap().unwrap();
    let mut fork_hdr = l1_hdr;
    fork_hdr.ledger_seq = 2;
    fork_hdr.close_time = 120;
    fork_hdr.parent_hash = snap2.header.parent_hash;
    fork_hdr.account_hash = snap2.header.account_hash;
    fork_hdr.tx_hash = snap2.header.tx_hash;
    fork_hdr.update_hash();
    let fork_hash = fork_hdr.hash256();
    assert_ne!(fork_hash, h2);

    mgr.store_acquired_ledger(fork_hdr, snap2.state_map, snap2.tx_map)
        .unwrap();
    mgr.switch_lcl(fork_hash, 2);

    assert_eq!(mgr.lcl(), (2, h2));
    assert_eq!(
        mgr.get_snapshot_by_seq(2).unwrap().unwrap().header.hash,
        h2.0
    );
    assert!(
        mgr.get_snapshot_by_seq(2)
            .unwrap()
            .unwrap()
            .header
            .validated
    );
}

#[test]
fn unacquired_bootstrap_shutdown_does_not_brick_restart() {
    let dir = temp_dir("bootstrap_tip");
    let mut cfg = ValidatorConfig::default_for_standalone();
    cfg.start_fresh = false;
    cfg.standalone = false;
    cfg.resolved_node_db_path = dir;
    cfg.bootstrap_ledger = Some(Hash256([0x11; 32]));

    let mgr = LedgerManager::open_or_init(&cfg).unwrap();
    assert_eq!(mgr.validated(), (0, Hash256::ZERO));
    mgr.sync_on_shutdown().unwrap();
    drop(mgr);

    let mgr = LedgerManager::open_or_init(&cfg).expect("restart after unacquired bootstrap");
    assert_eq!(mgr.validated(), (0, Hash256::ZERO));
    drop(mgr);

    write_validated_tip(
        &cfg.resolved_node_db_path.join(VALIDATED_TIP_FILENAME),
        0,
        Hash256::ZERO,
    )
    .unwrap();
    let mgr = LedgerManager::open_or_init(&cfg).expect("seq 0 tip is not a ledger");
    assert_eq!(mgr.validated(), (0, Hash256::ZERO));
}

#[test]
fn deferred_close_pins_snapshot_and_defers_validated_tip_until_persisted() {
    let dir = temp_dir("deferred_close");
    let mut cfg = ValidatorConfig::default_for_standalone();
    cfg.start_fresh = true;
    cfg.standalone = true;
    cfg.resolved_node_db_path = dir.clone();

    let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
    let l1_hdr = mgr.lcl_snapshot().unwrap().header;
    let req2 = CloseLedgerRequest {
        parent_header: l1_hdr,
        tx_set: TxSet::new(),
        ordered_txs: Vec::new(),
        close_time: 100,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };
    let (outcome, prepared) = mgr.close_ledger_deferred(&req2).unwrap();
    let h2 = outcome.header.hash256();
    let job = prepared.expect("closed ledger should produce off-loop persist job");
    assert_eq!(job.kind, StoreJobKind::Closed);

    // Ledger 2 is immediately readable via Bonneville + lightweight tx cache even
    // before `job.persist()` runs, without allocating an in-RAM state `SHAMap`.
    assert!(mgr.has_ledger(&h2));
    assert!(mgr.get_resident_tx_map(&h2).is_some());
    assert!(mgr.flat_retains_header(&outcome.header));
    assert!(!mgr.resident_snapshots().contains(&h2));
    assert!(mgr.get_header(&h2).is_some());

    // Validating before disk persistence updates in-memory state but defers `validated.dat`.
    mgr.mark_validated(h2, 2).unwrap();
    assert_eq!(mgr.validated(), (2, h2));
    let tip_before = read_validated_tip(&dir.join(VALIDATED_TIP_FILENAME))
        .unwrap()
        .unwrap();
    assert_eq!(
        tip_before.0, 1,
        "validated.dat must not advance before persist"
    );

    // Once the off-loop writer persists the ledger, `mark_closed_persisted` flushes `validated.dat`.
    let persisted = job.persist().unwrap();
    mgr.mark_closed_persisted(persisted.hash).unwrap();
    let tip_after = read_validated_tip(&dir.join(VALIDATED_TIP_FILENAME))
        .unwrap()
        .unwrap();
    assert_eq!(tip_after, (2, h2));
}

#[test]
fn bonneville_fast_forwards_across_sequence_gap() {
    // Build ledgers 1..=5 on a source manager, then store ledger 5 directly on a
    // destination manager anchored at ledger 1 (skipping 2..=4) using ledger 1 as base.
    let mut src = LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None)
        .expect("src genesis");
    let mut hdr = src.lcl_snapshot().unwrap().header;
    for seq in 2..=5u32 {
        let req = CloseLedgerRequest {
            parent_header: hdr,
            tx_set: TxSet::new(),
            ordered_txs: Vec::new(),
            close_time: 100 + seq * 10,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };
        hdr = src.close_ledger(&req).unwrap();
    }
    let snap5 = src.get_snapshot(&hdr.hash256()).unwrap().unwrap();

    let dir = temp_dir("bonneville_gap_ff");
    let mut cfg = ValidatorConfig::default_for_standalone();
    cfg.start_fresh = true;
    cfg.standalone = true;
    cfg.resolved_node_db_path = dir;
    let mut dst = LedgerManager::open_or_init(&cfg).unwrap();
    assert_eq!(dst.nodestore_stats().bonneville_latest_seq, 1);

    let base1 = dst.lcl_snapshot().unwrap().state_map;
    dst.store_acquired_ledger_with_base(
        snap5.header.clone(),
        snap5.state_map.clone(),
        snap5.tx_map.clone(),
        Some(&base1),
    )
    .unwrap();

    let stats = dst.nodestore_stats();
    assert_eq!(
        stats.bonneville_latest_seq, 5,
        "Bonneville should fast-forward from seq 1 to seq 5 across a sequence gap"
    );
    assert_eq!(
        stats.load_ledger_from_disk_total, 0,
        "fast-forward from resident base should require zero disk reloads"
    );
}

#[test]
fn finalize_acquired_store_caches_same_seq_fork_recovery_snapshot() {
    let mut mgr =
        LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None).expect("genesis");
    let l1_hdr = mgr.lcl_snapshot().unwrap().header;
    let req2 = CloseLedgerRequest {
        parent_header: l1_hdr.clone(),
        tx_set: TxSet::new(),
        ordered_txs: Vec::new(),
        close_time: 100,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };
    let local_h2 = mgr.close_ledger(&req2).unwrap().hash256();
    let snap2 = mgr.get_snapshot(&local_h2).unwrap().unwrap();
    assert_eq!(mgr.lcl(), (2, local_h2));

    // Acquire a competing preferred ledger at the exact same sequence (seq == lcl_seq == 2).
    let mut preferred_hdr = l1_hdr;
    preferred_hdr.ledger_seq = 2;
    preferred_hdr.close_time = 110;
    preferred_hdr.parent_hash = snap2.header.parent_hash;
    preferred_hdr.account_hash = snap2.header.account_hash;
    preferred_hdr.tx_hash = snap2.header.tx_hash;
    preferred_hdr.update_hash();
    let preferred_hash = preferred_hdr.hash256();
    assert_ne!(preferred_hash, local_h2);

    mgr.store_acquired_ledger(preferred_hdr, snap2.state_map, snap2.tx_map)
        .unwrap();
    assert!(
        mgr.get_resident_snapshot(&preferred_hash).is_some(),
        "same-seq fork recovery ledger must remain cached in RAM"
    );

    // Switching LCL and opening a new view must hit RAM with zero full-ledger disk reloads.
    mgr.switch_lcl(preferred_hash, 2);
    let _ = mgr.new_open_view().unwrap();
    assert_eq!(mgr.nodestore_stats().load_ledger_from_disk_total, 0);
}

#[test]
fn close_ledger_1000_tx_parallel_throughput_and_determinism() {
    use std::time::Instant;
    use xrpl_codec::{serialize, sf, STAmount};
    use xrpl_crypto::{KeyType, Seed};

    const N: usize = 1_000;
    let mut mgr =
        LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None).expect("genesis");
    let base_snap = mgr.lcl_snapshot().unwrap();
    let mut state_map = base_snap.state_map.snapshot();

    // Fund N distinct sender accounts + 1 receiver account in parent state.
    let (dst_pk, _) = Seed::from_passphrase("pitwall-bench-dst")
        .derive_account_keypair(KeyType::Ed25519)
        .unwrap();
    let dst_acct = dst_pk.account_id();
    let mut dst_sle = STObject::new();
    dst_sle
        .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
        .unwrap();
    dst_sle.set_account(sf::ACCOUNT, dst_acct).unwrap();
    dst_sle
        .set_amount(sf::BALANCE, STAmount::xrp(50_000_000).unwrap())
        .unwrap();
    dst_sle.set_u32(sf::FLAGS, 0).unwrap();
    dst_sle.set_u32(sf::OWNER_COUNT, 0).unwrap();
    dst_sle.set_u32(sf::SEQUENCE, 1).unwrap();
    state_map
        .upsert(
            Keylet::account(&dst_acct).key.0,
            serialize(&dst_sle).unwrap(),
        )
        .unwrap();

    let mut ordered_txs: Vec<OrderedTx> = Vec::with_capacity(N);
    for i in 0..N {
        let (pk, sk) = Seed::from_passphrase(&format!("bench-sender-{i}"))
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap();
        let acct = pk.account_id();
        let mut sle = STObject::new();
        sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        sle.set_account(sf::ACCOUNT, acct).unwrap();
        sle.set_amount(sf::BALANCE, STAmount::xrp(50_000_000).unwrap())
            .unwrap();
        sle.set_u32(sf::FLAGS, 0).unwrap();
        sle.set_u32(sf::OWNER_COUNT, 0).unwrap();
        sle.set_u32(sf::SEQUENCE, 1).unwrap();
        state_map
            .upsert(Keylet::account(&acct).key.0, serialize(&sle).unwrap())
            .unwrap();

        let (tx_id, raw_tx) = sign_payment(&pk, &sk, dst_acct, 1_000, 1);
        ordered_txs.push(OrderedTx {
            tx_id,
            account_key: Keylet::account(&acct).key.0,
            seq_proxy: xrpl_consensus::SeqProxy::seq(1),
            raw_tx,
            decoded_tx: None,
        });
    }

    let mut parent_hdr = base_snap.header.clone();
    parent_hdr.ledger_seq = 2;
    parent_hdr.account_hash = state_map.root_hash();
    parent_hdr.update_hash();
    let parent_hash = parent_hdr.hash256();
    mgr.store_acquired_ledger(
        parent_hdr.clone(),
        state_map.clone(),
        SHAMap::new(SHAMapKind::TransactionWithMeta),
    )
    .unwrap();
    mgr.switch_lcl(parent_hash, 2);

    // 1. Serial baseline (single-threaded decode + sig verify + apply + close)
    let t_serial = Instant::now();
    let lcl_snap = mgr.lcl_snapshot().unwrap();
    let rules = mgr.rules_for_snapshot(&lcl_snap).unwrap();
    let mut serial_view =
        OpenView::new_closing(&parent_hdr, &state_map, rules, FeeSettings::default());
    update_skip_list(&mut serial_view, &parent_hdr).unwrap();
    let engine = TransactionEngine::new();
    let mut serial_applied = 0usize;
    for otx in &ordered_txs {
        let tx_obj = xrpl_codec::deserialize_with_options(&otx.raw_tx, false).unwrap();
        let res = engine
            .apply(&mut serial_view, &tx_obj, ApplyFlags::RETRY)
            .unwrap();
        if res.applied {
            serial_applied += 1;
        }
    }
    let serial_hdr = serial_view.close(100, 10, 0);
    let serial_ms = t_serial.elapsed().as_secs_f64() * 1000.0;
    assert_eq!(serial_applied, N);

    // 2. Parallel close_ledger_inner (rayon decode + sig pre-verify + 16-branch SHAMap)
    let req = CloseLedgerRequest {
        parent_header: parent_hdr,
        tx_set: TxSet::new(),
        ordered_txs,
        close_time: 100,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };
    let t_par = Instant::now();
    let (outcome, prepared) = mgr.close_ledger_deferred(&req).unwrap();
    let close_only_ms = t_par.elapsed().as_secs_f64() * 1000.0;
    if let Some(job) = prepared {
        let persisted = job.persist().unwrap();
        mgr.mark_closed_persisted(persisted.hash).unwrap();
    }
    let par_ms = t_par.elapsed().as_secs_f64() * 1000.0;

    assert_eq!(outcome.applied_txs.len(), N);
    assert_eq!(
        outcome.header.hash, serial_hdr.hash,
        "parallel close must produce bit-for-bit identical ledger hash"
    );
    assert_eq!(outcome.header.account_hash, serial_hdr.account_hash);
    assert_eq!(outcome.header.tx_hash, serial_hdr.tx_hash);

    let serial_tps = (N as f64) / (serial_ms / 1000.0);
    let par_tps = (N as f64) / (par_ms / 1000.0);
    let close_only_tps = (N as f64) / (close_only_ms / 1000.0);
    eprintln!(
        "1000-TX BENCH: serial={serial_ms:.2}ms ({serial_tps:.0} TPS) | close_only={close_only_ms:.2}ms ({close_only_tps:.0} TPS) | with_persist={par_ms:.2}ms ({par_tps:.0} TPS) | speedup={:.2}x",
        serial_ms / close_only_ms
    );
}

#[test]
fn bonneville_background_compaction_preserves_active_snapshot_and_root() {
    let dir = temp_dir("bonneville_bg_compact");
    let ini = format!(
        "[node_db]\ntype = bonneville\npath = {}/nodes\n[database_path]\n{}/db\n",
        dir.display(),
        dir.display()
    );
    let mut cfg = ValidatorConfig::from_ini_str(&ini, &dir).unwrap();
    cfg.start_fresh = true;
    let mgr = LedgerManager::open_or_init(&cfg).unwrap();
    assert!(mgr.has_bonneville());

    let (hdr_before, snap_before) = mgr
        .validated_state_snapshot()
        .expect("bonneville snapshot available");
    let acct_key = Keylet::account(&genesis_account_id()).key.0;
    let raw_before = snap_before
        .get(&acct_key)
        .unwrap()
        .expect("genesis account present");

    let job = mgr
        .begin_bonneville_compaction(CompactOptions {
            min_dead_ratio: 0.0,
            force_all: true,
            ..CompactOptions::default()
        })
        .unwrap()
        .expect("forced compaction job");
    let output = std::thread::spawn(move || job.execute())
        .join()
        .unwrap()
        .unwrap();
    let stats = mgr.commit_bonneville_compaction(output).unwrap();
    assert!(stats.segments_compacted >= 1);

    // Pre-compaction snapshot remains readable with identical bytes and root.
    assert_eq!(
        snap_before.get(&acct_key).unwrap().as_deref(),
        Some(raw_before.as_slice())
    );
    assert_eq!(snap_before.root_hash(), hdr_before.account_hash);
    drop(snap_before);

    // Post-compaction snapshot matches exact account root and bytes.
    let (hdr_after, snap_after) = mgr
        .validated_state_snapshot()
        .expect("post-compaction snapshot");
    assert_eq!(hdr_after.account_hash, hdr_before.account_hash);
    assert_eq!(snap_after.root_hash(), hdr_before.account_hash);
    assert_eq!(
        snap_after.get(&acct_key).unwrap().as_deref(),
        Some(raw_before.as_slice())
    );
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn external_state_base_returns_none_for_target_at_or_below_tip() {
    let dir = temp_dir("ext_state_base_tip");
    let ini = format!(
        "[node_db]\ntype = bonneville\npath = {}/nodes\n[database_path]\n{}/db\n",
        dir.display(),
        dir.display()
    );
    let mut cfg = ValidatorConfig::from_ini_str(&ini, &dir).unwrap();
    cfg.start_fresh = true;
    let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
    assert!(mgr.has_bonneville());
    // At genesis (tip_seq == 1), external_state_base is always None.
    assert!(mgr.external_state_base(2).is_none());

    // Close ledger 2 so Bonneville tip advances to 2.
    let parent = mgr.lcl_snapshot().unwrap().header;
    let req = CloseLedgerRequest {
        parent_header: parent,
        tx_set: TxSet::new(),
        ordered_txs: Vec::new(),
        close_time: 10,
        close_time_resolution: 10,
        close_time_agreed: true,
        consensus_fail: false,
    };
    mgr.close_ledger(&req).unwrap();
    assert_eq!(mgr.lcl_seq, 2);

    // Historical / same-seq targets must NOT prune against tip_seq == 2.
    assert!(mgr.external_state_base(1).is_none());
    assert!(mgr.external_state_base(2).is_none());
    // Newer target_seq > tip_seq uses Bonneville external base.
    assert!(mgr.external_state_base(3).is_some());
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn local_node_source_is_lockfree_from_flat_mutex() {
    let dir = temp_dir("local_node_source_lockfree");
    let ini = format!(
        "[node_db]\ntype = bonneville\npath = {}/nodes\n[database_path]\n{}/db\n",
        dir.display(),
        dir.display()
    );
    let mut cfg = ValidatorConfig::from_ini_str(&ini, &dir).unwrap();
    cfg.start_fresh = true;
    let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
    assert!(mgr.has_bonneville());

    let hdr = mgr.lcl_snapshot().unwrap().header;
    let root_hash = hdr.account_hash;
    let source = mgr.local_node_source();

    // Hold Mutex<FlatState> on the current thread while another thread queries
    // local_node_source(). If local_node_source() tried to lock Mutex<FlatState>,
    // this would deadlock immediately.
    let flat_lock = mgr.flat.as_ref().expect("bonneville enabled");
    let _held = flat_lock.lock().unwrap();

    let bytes = std::thread::spawn(move || source(&root_hash))
        .join()
        .unwrap()
        .expect("genesis state root must be served by local_node_source");
    assert_eq!(&bytes[..4], b"MIN\0");
    assert_eq!(bytes.len(), 4 + 16 * 32);

    drop(_held);
    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn close_ledger_deferred_predecoded_matches_raw_decode() {
    const N: usize = 40;
    let mut mgr_predecoded =
        LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None).expect("genesis");
    let mut mgr_raw =
        LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None).expect("genesis");

    let base_snap = mgr_predecoded.lcl_snapshot().unwrap();
    let mut state_map = base_snap.state_map.snapshot();

    let (dst_pk, _) = Seed::from_passphrase("predecode-dst")
        .derive_account_keypair(KeyType::Ed25519)
        .unwrap();
    let dst_acct = dst_pk.account_id();
    let mut dst_sle = STObject::new();
    dst_sle
        .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
        .unwrap();
    dst_sle.set_account(sf::ACCOUNT, dst_acct).unwrap();
    dst_sle
        .set_amount(sf::BALANCE, xrpl_codec::STAmount::xrp(50_000_000).unwrap())
        .unwrap();
    dst_sle.set_u32(sf::FLAGS, 0).unwrap();
    dst_sle.set_u32(sf::OWNER_COUNT, 0).unwrap();
    dst_sle.set_u32(sf::SEQUENCE, 1).unwrap();
    state_map
        .upsert(
            Keylet::account(&dst_acct).key.0,
            serialize(&dst_sle).unwrap(),
        )
        .unwrap();

    let mut tx_set = TxSet::new();
    for i in 0..N {
        let (pk, sk) = Seed::from_passphrase(&format!("predecode-sender-{i}"))
            .derive_account_keypair(KeyType::Ed25519)
            .unwrap();
        let acct = pk.account_id();
        let mut sle = STObject::new();
        sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        sle.set_account(sf::ACCOUNT, acct).unwrap();
        sle.set_amount(sf::BALANCE, xrpl_codec::STAmount::xrp(50_000_000).unwrap())
            .unwrap();
        sle.set_u32(sf::FLAGS, 0).unwrap();
        sle.set_u32(sf::OWNER_COUNT, 0).unwrap();
        sle.set_u32(sf::SEQUENCE, 1).unwrap();
        state_map
            .upsert(Keylet::account(&acct).key.0, serialize(&sle).unwrap())
            .unwrap();

        let (tx_id, raw_tx) = sign_payment(&pk, &sk, dst_acct, 1_000, 1);
        tx_set.insert(tx_id, raw_tx).unwrap();
    }

    let mut parent_hdr = base_snap.header.clone();
    parent_hdr.ledger_seq = 2;
    parent_hdr.account_hash = state_map.root_hash();
    parent_hdr.update_hash();
    let parent_hash = parent_hdr.hash256();

    for mgr in [&mut mgr_predecoded, &mut mgr_raw] {
        mgr.store_acquired_ledger(
            parent_hdr.clone(),
            state_map.clone(),
            SHAMap::new(SHAMapKind::TransactionWithMeta),
        )
        .unwrap();
        mgr.switch_lcl(parent_hash, 2);
    }

    let ordered_predecoded = canonical_tx_order(&tx_set).unwrap();
    assert_eq!(ordered_predecoded.len(), N);
    assert!(ordered_predecoded.iter().all(|o| o.decoded_tx.is_some()));

    let ordered_raw: Vec<OrderedTx> = ordered_predecoded
        .iter()
        .cloned()
        .map(|mut o| {
            o.decoded_tx = None;
            o
        })
        .collect();

    let req_predecoded = CloseLedgerRequest {
        parent_header: parent_hdr.clone(),
        tx_set: tx_set.clone(),
        ordered_txs: ordered_predecoded,
        close_time: 100,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };
    let req_raw = CloseLedgerRequest {
        parent_header: parent_hdr,
        tx_set,
        ordered_txs: ordered_raw,
        close_time: 100,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };

    let (outcome_predecoded, _) = mgr_predecoded
        .close_ledger_deferred(&req_predecoded)
        .unwrap();
    let (outcome_raw, _) = mgr_raw.close_ledger_deferred(&req_raw).unwrap();

    assert_eq!(outcome_predecoded.applied_txs.len(), N);
    assert_eq!(outcome_predecoded.applied_txs, outcome_raw.applied_txs);
    assert_eq!(outcome_predecoded.header.hash, outcome_raw.header.hash);
    assert_eq!(
        outcome_predecoded.header.account_hash,
        outcome_raw.header.account_hash
    );
    assert_eq!(
        outcome_predecoded.header.tx_hash,
        outcome_raw.header.tx_hash
    );
}

#[test]
fn block_stm_parallel_matches_sequential_bit_for_bit() {
    let dir_seq = temp_dir("block_stm_seq");
    let dir_par = temp_dir("block_stm_par");

    let make_mgr = |dir: &Path| {
        let ini = format!(
            "[node_db]\ntype = bonneville\npath = {}/nodes\n[database_path]\n{}/db\n",
            dir.display(),
            dir.display()
        );
        let mut cfg = ValidatorConfig::from_ini_str(&ini, dir).unwrap();
        cfg.start_fresh = true;
        cfg.standalone = true;
        let mgr = LedgerManager::open_or_init(&cfg).unwrap();
        assert!(mgr.has_bonneville());
        mgr
    };

    let mut mgr_seq = make_mgr(&dir_seq);
    let mut mgr_par = make_mgr(&dir_par);

    let (gen_pk, gen_sk) = Seed::from_passphrase("masterpassphrase")
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();
    let gen_id = gen_pk.account_id();

    let sign_raw = |mut tx: STObject,
                    pk: &xrpl_crypto::AccountPublicKey,
                    sk: &xrpl_crypto::AccountPrivateKey|
     -> (Hash256, Vec<u8>) {
        tx.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
            .unwrap();
        sign_transaction(&mut tx, pk.as_public_key(), sk.as_secret_key()).unwrap();
        let raw = serialize(&tx).unwrap();
        let id = transaction_id(&tx).unwrap();
        (id, raw)
    };

    let make_payment = |src_id: AccountId, dst_id: AccountId, drops: u64, seq: u32| {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, src_id).unwrap();
        tx.set_account(sf::DESTINATION, dst_id).unwrap();
        tx.set_amount(sf::AMOUNT, xrpl_codec::STAmount::xrp(drops).unwrap())
            .unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx
    };

    let usd = xrpl_codec::Currency::from_bytes([
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b'U', b'S', b'D', 0, 0, 0, 0, 0,
    ]);

    // Derive 40 funded accounts + 1 USD issuer + 30 fresh destinations.
    let accounts: Vec<_> = (0..40u32)
        .map(|i| {
            Seed::from_passphrase(&format!("block_stm_acct_{i}"))
                .derive_account_keypair(KeyType::Secp256k1)
                .unwrap()
        })
        .collect();
    let (issuer_pk, issuer_sk) = Seed::from_passphrase("block_stm_usd_issuer")
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();
    let issuer_id = issuer_pk.account_id();
    let destinations: Vec<AccountId> = (0..30u32)
        .map(|i| {
            Seed::from_passphrase(&format!("block_stm_dst_{i}"))
                .derive_account_keypair(KeyType::Secp256k1)
                .unwrap()
                .0
                .account_id()
        })
        .collect();

    // Ledger 2: fund all 40 accounts + issuer from Genesis (100 XRP each).
    let mut fund_set = TxSet::new();
    let mut gen_seq = 1u32;
    for (pk, _) in &accounts {
        let tx = make_payment(gen_id, pk.account_id(), 100_000_000, gen_seq);
        let (_, raw) = sign_raw(tx, &gen_pk, &gen_sk);
        fund_set.insert_raw(raw).unwrap();
        gen_seq += 1;
    }
    {
        let tx = make_payment(gen_id, issuer_id, 100_000_000, gen_seq);
        let (_, raw) = sign_raw(tx, &gen_pk, &gen_sk);
        fund_set.insert_raw(raw).unwrap();
    }
    let fund_ordered = canonical_tx_order(&fund_set).unwrap();
    let l1_hdr = mgr_seq.lcl_snapshot().unwrap().header;
    let fund_req = CloseLedgerRequest {
        parent_header: l1_hdr,
        tx_set: fund_set,
        ordered_txs: fund_ordered,
        close_time: 100,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };
    let l2_seq = mgr_seq.close_ledger(&fund_req).unwrap();
    let l2_par = mgr_par.close_ledger(&fund_req).unwrap();
    assert_eq!(l2_seq.hash, l2_par.hash);

    let base_seq = {
        let snap = mgr_seq.flat_snapshot_for(&l2_seq).unwrap();
        let raw = snap
            .get(&Keylet::account(&accounts[0].0.account_id()).key.0)
            .unwrap()
            .expect("funded account exists");
        STObject::from_bytes(&raw)
            .unwrap()
            .get_u32(&sf::SEQUENCE)
            .unwrap()
    };

    // Ledger 3: mixed 64-tx workload:
    // - 30 disjoint XRP Payments (accounts[0..30] -> destinations[0..30], seq base_seq)
    // - 10 conflicting same-account sequences (accounts[30]: +0..4, accounts[31]: +0..3, accounts[32]: +0..3)
    // - 6 terPRE_SEQ / retry cases:
    //     accounts[33]: +0, +1, +2 (in-ledger chain)
    //     accounts[34]: +0 and +4 (+4 triggers terPRE_SEQ and stays retried)
    //     accounts[35]: +2 (triggers terPRE_SEQ and stays retried)
    // - 8 TrustSets (accounts[36..40] at +0 + accounts[0..4] at +1, all trusting issuer USD)
    // - 10 OfferCreates (accounts[36..40] at +1 + issuer at +0..6, creating & crossing USD/XRP offers)
    let mut tx_set = TxSet::new();

    // 1) 30 disjoint XRP Payments
    for i in 0..30usize {
        let (ref pk, ref sk) = accounts[i];
        let tx = make_payment(pk.account_id(), destinations[i], 25_000_000, base_seq);
        let (_, raw) = sign_raw(tx, pk, sk);
        tx_set.insert_raw(raw).unwrap();
    }

    // 2) 10 conflicting same-account sequences
    for offset in 0..4u32 {
        let (ref pk, ref sk) = accounts[30];
        let tx = make_payment(
            pk.account_id(),
            destinations[0],
            1_000_000,
            base_seq + offset,
        );
        let (_, raw) = sign_raw(tx, pk, sk);
        tx_set.insert_raw(raw).unwrap();
    }
    for offset in 0..3u32 {
        let (ref pk, ref sk) = accounts[31];
        let tx = make_payment(
            pk.account_id(),
            destinations[1],
            1_000_000,
            base_seq + offset,
        );
        let (_, raw) = sign_raw(tx, pk, sk);
        tx_set.insert_raw(raw).unwrap();
    }
    for offset in 0..3u32 {
        let (ref pk, ref sk) = accounts[32];
        let tx = make_payment(
            pk.account_id(),
            destinations[2],
            1_000_000,
            base_seq + offset,
        );
        let (_, raw) = sign_raw(tx, pk, sk);
        tx_set.insert_raw(raw).unwrap();
    }

    // 3) 6 terPRE_SEQ / retry cases
    for offset in 0..3u32 {
        let (ref pk, ref sk) = accounts[33];
        let tx = make_payment(
            pk.account_id(),
            destinations[3],
            1_000_000,
            base_seq + offset,
        );
        let (_, raw) = sign_raw(tx, pk, sk);
        tx_set.insert_raw(raw).unwrap();
    }
    for offset in [0u32, 4u32] {
        let (ref pk, ref sk) = accounts[34];
        let tx = make_payment(
            pk.account_id(),
            destinations[4],
            1_000_000,
            base_seq + offset,
        );
        let (_, raw) = sign_raw(tx, pk, sk);
        tx_set.insert_raw(raw).unwrap();
    }
    {
        let (ref pk, ref sk) = accounts[35];
        let tx = make_payment(pk.account_id(), destinations[5], 1_000_000, base_seq + 2);
        let (_, raw) = sign_raw(tx, pk, sk);
        tx_set.insert_raw(raw).unwrap();
    }

    // 4) 8 TrustSets
    let make_trust_set = |acct: AccountId, seq: u32| {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::TrustSet as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, acct).unwrap();
        tx.set_amount(
            sf::LIMIT_AMOUNT,
            xrpl_codec::STAmount::iou_from_u64(1_000, 0, false, usd, issuer_id).unwrap(),
        )
        .unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx
    };
    for (pk, sk) in &accounts[36..40] {
        let tx = make_trust_set(pk.account_id(), base_seq);
        let (_, raw) = sign_raw(tx, pk, sk);
        tx_set.insert_raw(raw).unwrap();
    }
    for (pk, sk) in &accounts[0..4] {
        let tx = make_trust_set(pk.account_id(), base_seq + 1);
        let (_, raw) = sign_raw(tx, pk, sk);
        tx_set.insert_raw(raw).unwrap();
    }

    // 5) 10 OfferCreates (triggers OpenView::succ book scans & crossing)
    let make_offer_create = |acct: AccountId,
                             taker_pays: xrpl_codec::STAmount,
                             taker_gets: xrpl_codec::STAmount,
                             seq: u32| {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCreate as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, acct).unwrap();
        tx.set_amount(sf::TAKER_PAYS, taker_pays).unwrap();
        tx.set_amount(sf::TAKER_GETS, taker_gets).unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx
    };
    // 4 buyers offering XRP for USD
    for (pk, sk) in &accounts[36..40] {
        let tx = make_offer_create(
            pk.account_id(),
            xrpl_codec::STAmount::iou_from_u64(10, 0, false, usd, issuer_id).unwrap(),
            xrpl_codec::STAmount::xrp(5_000_000).unwrap(),
            base_seq + 1,
        );
        let (_, raw) = sign_raw(tx, pk, sk);
        tx_set.insert_raw(raw).unwrap();
    }
    // 6 issuer offers selling USD for XRP (crossing the book above)
    for offset in 0..6u32 {
        let tx = make_offer_create(
            issuer_id,
            xrpl_codec::STAmount::xrp(5_000_000).unwrap(),
            xrpl_codec::STAmount::iou_from_u64(10, 0, false, usd, issuer_id).unwrap(),
            base_seq + offset,
        );
        let (_, raw) = sign_raw(tx, &issuer_pk, &issuer_sk);
        tx_set.insert_raw(raw).unwrap();
    }

    let ordered_txs = canonical_tx_order(&tx_set).unwrap();
    assert_eq!(ordered_txs.len(), 64);

    let req = CloseLedgerRequest {
        parent_header: l2_seq.clone(),
        tx_set,
        ordered_txs,
        close_time: 110,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };

    let (res_seq, prep_seq) = mgr_seq
        .close_ledger_deferred_with_mode(&req, false)
        .unwrap();
    let (res_par, prep_par) = mgr_par.close_ledger_deferred_with_mode(&req, true).unwrap();

    assert!(res_seq.applied_txs.len() >= 60);
    assert_eq!(res_seq.retried_txs.len(), 2);

    // Bit-for-bit ledger header & outcome equality
    assert_eq!(res_par.header.hash, res_seq.header.hash);
    assert_eq!(res_par.header.account_hash, res_seq.header.account_hash);
    assert_eq!(res_par.header.tx_hash, res_seq.header.tx_hash);
    assert_eq!(res_par.header.drops, res_seq.header.drops);
    assert_eq!(res_par.applied_txs, res_seq.applied_txs);
    assert_eq!(res_par.failed_txs, res_seq.failed_txs);
    assert_eq!(res_par.retried_txs, res_seq.retried_txs);

    // Bit-for-bit equality of every single tx + TxMeta blob in tx_map
    let tx_map_seq = prep_seq.expect("seq prepared").tx_map;
    let tx_map_par = prep_par.expect("par prepared").tx_map;
    let leaves_seq: Vec<([u8; 32], Vec<u8>)> =
        tx_map_seq.iter().map(|(k, v)| (*k, v.to_vec())).collect();
    let leaves_par: Vec<([u8; 32], Vec<u8>)> =
        tx_map_par.iter().map(|(k, v)| (*k, v.to_vec())).collect();
    assert_eq!(leaves_par.len(), res_seq.applied_txs.len());
    assert_eq!(leaves_par, leaves_seq);

    let _ = std::fs::remove_dir_all(dir_seq);
    let _ = std::fs::remove_dir_all(dir_par);
}

#[test]
fn block_stm_prefetch_extracts_trustlines_amm_and_singletons() {
    let acct = |label: &str| {
        Seed::from_passphrase(label)
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id()
    };
    let alice = acct("prefetch_alice");
    let bob = acct("prefetch_bob");
    let carol = acct("prefetch_carol");
    let usd_issuer = acct("prefetch_usd_issuer");
    let eur_issuer = acct("prefetch_eur_issuer");
    let usd = xrpl_codec::Currency::from_bytes([
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b'U', b'S', b'D', 0, 0, 0, 0, 0,
    ]);
    let eur = xrpl_codec::Currency::from_bytes([
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b'E', b'U', b'R', 0, 0, 0, 0, 0,
    ]);

    // 1) Cross-currency IOU Payment (Amount=USD, SendMax=EUR) + TicketSequence
    let mut pay = STObject::new();
    pay.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
        .unwrap();
    pay.set_account(sf::ACCOUNT, alice).unwrap();
    pay.set_account(sf::DESTINATION, bob).unwrap();
    pay.set_amount(
        sf::AMOUNT,
        xrpl_codec::STAmount::iou_from_u64(50, 0, false, usd, usd_issuer).unwrap(),
    )
    .unwrap();
    pay.set_amount(
        sf::SEND_MAX,
        xrpl_codec::STAmount::iou_from_u64(60, 0, false, eur, eur_issuer).unwrap(),
    )
    .unwrap();
    pay.set_u32(sf::TICKET_SEQUENCE, 7).unwrap();

    // 2) OfferCreate (TakerPays=USD, TakerGets=EUR) + OfferSequence
    let mut offer = STObject::new();
    offer
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCreate as u16)
        .unwrap();
    offer.set_account(sf::ACCOUNT, carol).unwrap();
    offer
        .set_amount(
            sf::TAKER_PAYS,
            xrpl_codec::STAmount::iou_from_u64(10, 0, false, usd, usd_issuer).unwrap(),
        )
        .unwrap();
    offer
        .set_amount(
            sf::TAKER_GETS,
            xrpl_codec::STAmount::iou_from_u64(12, 0, false, eur, eur_issuer).unwrap(),
        )
        .unwrap();
    offer.set_u32(sf::OFFER_SEQUENCE, 42).unwrap();

    // 3) TrustSet (LimitAmount=USD)
    let mut trust = STObject::new();
    trust
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::TrustSet as u16)
        .unwrap();
    trust.set_account(sf::ACCOUNT, bob).unwrap();
    trust
        .set_amount(
            sf::LIMIT_AMOUNT,
            xrpl_codec::STAmount::iou_from_u64(1_000, 0, false, usd, usd_issuer).unwrap(),
        )
        .unwrap();

    // 4) AMMDeposit (Asset=XRP, Asset2=USD)
    let asset_xrp = xrpl_codec::Issue::Xrp;
    let asset_usd = xrpl_codec::Issue::Iou {
        currency: usd,
        issuer: usd_issuer,
    };
    let mut amm_dep = STObject::new();
    amm_dep
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::AMMDeposit as u16)
        .unwrap();
    amm_dep.set_account(sf::ACCOUNT, alice).unwrap();
    amm_dep.set_issue(sf::ASSET, asset_xrp).unwrap();
    amm_dep.set_issue(sf::ASSET2, asset_usd).unwrap();
    amm_dep
        .set_amount(
            sf::AMOUNT,
            xrpl_codec::STAmount::iou_from_u64(25, 0, false, usd, usd_issuer).unwrap(),
        )
        .unwrap();

    // 5) AMMWithdraw (Asset=USD, Asset2=EUR)
    let asset_eur = xrpl_codec::Issue::Iou {
        currency: eur,
        issuer: eur_issuer,
    };
    let mut amm_wd = STObject::new();
    amm_wd
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::AMMWithdraw as u16)
        .unwrap();
    amm_wd.set_account(sf::ACCOUNT, carol).unwrap();
    amm_wd.set_issue(sf::ASSET, asset_usd).unwrap();
    amm_wd.set_issue(sf::ASSET2, asset_eur).unwrap();

    let keys = collect_block_stm_prefetch_keys([&pay, &offer, &trust, &amm_dep, &amm_wd]);
    let key_set: HashSet<[u8; 32]> = keys.iter().copied().collect();
    assert_eq!(key_set.len(), keys.len(), "keys must be deduplicated");

    // Singleton metadata
    assert!(key_set.contains(&Keylet::fees().key.0));
    assert!(key_set.contains(&Keylet::amendments().key.0));
    assert!(key_set.contains(&Keylet::skip_list().key.0));

    // Accounts + issuers
    for a in [alice, bob, carol, usd_issuer, eur_issuer] {
        assert!(key_set.contains(&Keylet::account(&a).key.0));
    }

    // Trustlines (Amount, SendMax, TakerPays, TakerGets, LimitAmount, AMM assets)
    assert!(key_set.contains(&Keylet::ripple_state(&alice, &usd_issuer, &usd).key.0));
    assert!(key_set.contains(&Keylet::ripple_state(&bob, &usd_issuer, &usd).key.0));
    assert!(key_set.contains(&Keylet::ripple_state(&alice, &eur_issuer, &eur).key.0));
    assert!(key_set.contains(&Keylet::ripple_state(&bob, &eur_issuer, &eur).key.0));
    assert!(key_set.contains(&Keylet::ripple_state(&carol, &usd_issuer, &usd).key.0));
    assert!(key_set.contains(&Keylet::ripple_state(&carol, &eur_issuer, &eur).key.0));

    // AMM pools
    assert!(key_set.contains(&Keylet::amm(&asset_xrp, &asset_usd).key.0));
    assert!(key_set.contains(&Keylet::amm(&asset_usd, &asset_eur).key.0));

    // Owner dirs, Offer, Ticket
    assert!(key_set.contains(&Keylet::owner_dir(&carol).key.0));
    assert!(key_set.contains(&Keylet::owner_dir(&bob).key.0));
    assert!(key_set.contains(&Keylet::offer(&carol, 42).key.0));
    assert!(key_set.contains(&Keylet::ticket(&alice, 7).key.0));
}

#[test]
fn block_stm_high_contention_multi_wave_matches_sequential_bit_for_bit() {
    let dir_seq = temp_dir("block_stm_hc_seq");
    let dir_par = temp_dir("block_stm_hc_par");

    let make_mgr = |dir: &Path| {
        let ini = format!(
            "[node_db]\ntype = bonneville\npath = {}/nodes\n[database_path]\n{}/db\n",
            dir.display(),
            dir.display()
        );
        let mut cfg = ValidatorConfig::from_ini_str(&ini, dir).unwrap();
        cfg.start_fresh = true;
        cfg.standalone = true;
        let mgr = LedgerManager::open_or_init(&cfg).unwrap();
        assert!(mgr.has_bonneville());
        mgr
    };

    let mut mgr_seq = make_mgr(&dir_seq);
    let mut mgr_par = make_mgr(&dir_par);

    let (gen_pk, gen_sk) = Seed::from_passphrase("masterpassphrase")
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();
    let gen_id = gen_pk.account_id();

    let sign_raw = |mut tx: STObject,
                    pk: &xrpl_crypto::AccountPublicKey,
                    sk: &xrpl_crypto::AccountPrivateKey|
     -> (Hash256, Vec<u8>) {
        tx.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
            .unwrap();
        sign_transaction(&mut tx, pk.as_public_key(), sk.as_secret_key()).unwrap();
        let raw = serialize(&tx).unwrap();
        let id = transaction_id(&tx).unwrap();
        (id, raw)
    };

    let make_xrp_payment = |src_id: AccountId, dst_id: AccountId, drops: u64, seq: u32| {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, src_id).unwrap();
        tx.set_account(sf::DESTINATION, dst_id).unwrap();
        tx.set_amount(sf::AMOUNT, xrpl_codec::STAmount::xrp(drops).unwrap())
            .unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx
    };

    let make_iou_payment =
        |src_id: AccountId, dst_id: AccountId, amount: xrpl_codec::STAmount, seq: u32| {
            let mut tx = STObject::new();
            tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
                .unwrap();
            tx.set_account(sf::ACCOUNT, src_id).unwrap();
            tx.set_account(sf::DESTINATION, dst_id).unwrap();
            tx.set_amount(sf::AMOUNT, amount).unwrap();
            tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
                .unwrap();
            tx.set_u32(sf::SEQUENCE, seq).unwrap();
            tx
        };

    let make_trust_set = |acct: AccountId, limit: xrpl_codec::STAmount, seq: u32| {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::TrustSet as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, acct).unwrap();
        tx.set_amount(sf::LIMIT_AMOUNT, limit).unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx
    };

    let make_offer_create = |acct: AccountId,
                             taker_pays: xrpl_codec::STAmount,
                             taker_gets: xrpl_codec::STAmount,
                             seq: u32| {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCreate as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, acct).unwrap();
        tx.set_amount(sf::TAKER_PAYS, taker_pays).unwrap();
        tx.set_amount(sf::TAKER_GETS, taker_gets).unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx
    };

    let usd = xrpl_codec::Currency::from_bytes([
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b'U', b'S', b'D', 0, 0, 0, 0, 0,
    ]);
    let eur = xrpl_codec::Currency::from_bytes([
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b'E', b'U', b'R', 0, 0, 0, 0, 0,
    ]);

    // 50 funded accounts + 2 IOU issuers + 1 hot hub destination + 25 disjoint destinations.
    let accounts: Vec<_> = (0..50u32)
        .map(|i| {
            Seed::from_passphrase(&format!("hc_acct_{i}"))
                .derive_account_keypair(KeyType::Secp256k1)
                .unwrap()
        })
        .collect();
    let (usd_pk, usd_sk) = Seed::from_passphrase("hc_usd_issuer")
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();
    let usd_id = usd_pk.account_id();
    let (eur_pk, eur_sk) = Seed::from_passphrase("hc_eur_issuer")
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();
    let eur_id = eur_pk.account_id();
    let (hub_pk, hub_sk) = Seed::from_passphrase("hc_hot_hub")
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();
    let hub_id = hub_pk.account_id();
    let disjoint_dsts: Vec<AccountId> = (0..25u32)
        .map(|i| {
            Seed::from_passphrase(&format!("hc_disjoint_dst_{i}"))
                .derive_account_keypair(KeyType::Secp256k1)
                .unwrap()
                .0
                .account_id()
        })
        .collect();

    // Ledger 2: fund all accounts, issuers, and hot hub.
    let mut fund_set = TxSet::new();
    let mut gen_seq = 1u32;
    for (pk, _) in &accounts {
        let tx = make_xrp_payment(gen_id, pk.account_id(), 200_000_000, gen_seq);
        fund_set
            .insert_raw(sign_raw(tx, &gen_pk, &gen_sk).1)
            .unwrap();
        gen_seq += 1;
    }
    for id in [usd_id, eur_id, hub_id] {
        let tx = make_xrp_payment(gen_id, id, 200_000_000, gen_seq);
        fund_set
            .insert_raw(sign_raw(tx, &gen_pk, &gen_sk).1)
            .unwrap();
        gen_seq += 1;
    }
    let fund_req = CloseLedgerRequest {
        parent_header: mgr_seq.lcl_snapshot().unwrap().header,
        ordered_txs: canonical_tx_order(&fund_set).unwrap(),
        tx_set: fund_set,
        close_time: 100,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };
    let l2_seq = mgr_seq.close_ledger(&fund_req).unwrap();
    let l2_par = mgr_par.close_ledger(&fund_req).unwrap();
    assert_eq!(l2_seq.hash, l2_par.hash);

    let acct_seq = |mgr: &LedgerManager, hdr: &LedgerHeader, id: &AccountId| -> u32 {
        let snap = mgr.flat_snapshot_for(hdr).unwrap();
        let raw = snap
            .get(&Keylet::account(id).key.0)
            .unwrap()
            .expect("account exists");
        STObject::from_bytes(&raw)
            .unwrap()
            .get_u32(&sf::SEQUENCE)
            .unwrap()
    };

    // Ledger 3: establish USD & EUR trustlines on accounts[0..20] + hub, and issue initial IOU balances.
    let mut setup_set = TxSet::new();
    let base_s = acct_seq(&mgr_seq, &l2_seq, &accounts[0].0.account_id());
    for (pk, sk) in &accounts[0..20] {
        let ts_usd = make_trust_set(
            pk.account_id(),
            xrpl_codec::STAmount::iou_from_u64(10_000, 0, false, usd, usd_id).unwrap(),
            base_s,
        );
        setup_set.insert_raw(sign_raw(ts_usd, pk, sk).1).unwrap();
        let ts_eur = make_trust_set(
            pk.account_id(),
            xrpl_codec::STAmount::iou_from_u64(10_000, 0, false, eur, eur_id).unwrap(),
            base_s + 1,
        );
        setup_set.insert_raw(sign_raw(ts_eur, pk, sk).1).unwrap();
    }
    {
        let hub_s = acct_seq(&mgr_seq, &l2_seq, &hub_id);
        let ts_usd = make_trust_set(
            hub_id,
            xrpl_codec::STAmount::iou_from_u64(100_000, 0, false, usd, usd_id).unwrap(),
            hub_s,
        );
        setup_set
            .insert_raw(sign_raw(ts_usd, &hub_pk, &hub_sk).1)
            .unwrap();
        let ts_eur = make_trust_set(
            hub_id,
            xrpl_codec::STAmount::iou_from_u64(100_000, 0, false, eur, eur_id).unwrap(),
            hub_s + 1,
        );
        setup_set
            .insert_raw(sign_raw(ts_eur, &hub_pk, &hub_sk).1)
            .unwrap();
    }
    let usd_iss_base = acct_seq(&mgr_seq, &l2_seq, &usd_id);
    let eur_iss_base = acct_seq(&mgr_seq, &l2_seq, &eur_id);
    for (idx, (pk, _)) in accounts[0..15].iter().enumerate() {
        let dst = pk.account_id();
        let p_usd = make_iou_payment(
            usd_id,
            dst,
            xrpl_codec::STAmount::iou_from_u64(500, 0, false, usd, usd_id).unwrap(),
            usd_iss_base + idx as u32,
        );
        setup_set
            .insert_raw(sign_raw(p_usd, &usd_pk, &usd_sk).1)
            .unwrap();

        let p_eur = make_iou_payment(
            eur_id,
            dst,
            xrpl_codec::STAmount::iou_from_u64(500, 0, false, eur, eur_id).unwrap(),
            eur_iss_base + idx as u32,
        );
        setup_set
            .insert_raw(sign_raw(p_eur, &eur_pk, &eur_sk).1)
            .unwrap();
    }
    let setup_req = CloseLedgerRequest {
        parent_header: l2_seq.clone(),
        ordered_txs: canonical_tx_order(&setup_set).unwrap(),
        tx_set: setup_set,
        close_time: 110,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };
    let l3_seq = mgr_seq.close_ledger(&setup_req).unwrap();
    let l3_par = mgr_par.close_ledger(&setup_req).unwrap();
    assert_eq!(l3_seq.hash, l3_par.hash);

    // Ledger 4: high-contention 114-tx batch spanning multiple 64-tx windows and waves:
    // - 20 multi-wave same-sender chains (accounts[20..24], 5 txs each)
    // - 20 IOU Payments (USD & EUR) from accounts[0..10] -> hub & issuers (hot trustlines)
    // - 16 hot-destination XRP Payments from accounts[24..40] -> hub
    // - 25 completely disjoint XRP Payments from accounts[25..50] -> disjoint_dsts[0..25]
    //   (accounts[25..40] use seq+1 after their hub payment, accounts[40..50] use seq+0)
    // - 12 crossing OfferCreates (USD/XRP & EUR/XRP)
    // - 10 TrustSet limit updates on accounts[10..20]
    // - 6 issuer IOU Payments (3 USD + 3 EUR) -> accounts[15..18]
    // - 5 terPRE_SEQ retry cases
    let mut tx_set = TxSet::new();

    // 1) 20 multi-wave same-sender chains (4 accounts x 5 sequential txs)
    for (pk, sk) in &accounts[20..24] {
        let s0 = acct_seq(&mgr_seq, &l3_seq, &pk.account_id());
        for offset in 0..5u32 {
            let tx = make_xrp_payment(pk.account_id(), hub_id, 500_000, s0 + offset);
            tx_set.insert_raw(sign_raw(tx, pk, sk).1).unwrap();
        }
    }

    // 2) 20 IOU Payments (USD + EUR) contending on hot hub & issuers
    for (pk, sk) in &accounts[0..10] {
        let s0 = acct_seq(&mgr_seq, &l3_seq, &pk.account_id());
        let tx_usd = make_iou_payment(
            pk.account_id(),
            hub_id,
            xrpl_codec::STAmount::iou_from_u64(10, 0, false, usd, usd_id).unwrap(),
            s0,
        );
        tx_set.insert_raw(sign_raw(tx_usd, pk, sk).1).unwrap();
        let tx_eur = make_iou_payment(
            pk.account_id(),
            hub_id,
            xrpl_codec::STAmount::iou_from_u64(10, 0, false, eur, eur_id).unwrap(),
            s0 + 1,
        );
        tx_set.insert_raw(sign_raw(tx_eur, pk, sk).1).unwrap();
    }

    // 3) 16 hot-destination XRP Payments -> hub
    for (pk, sk) in &accounts[24..40] {
        let s0 = acct_seq(&mgr_seq, &l3_seq, &pk.account_id());
        let tx = make_xrp_payment(pk.account_id(), hub_id, 1_000_000, s0);
        tx_set.insert_raw(sign_raw(tx, pk, sk).1).unwrap();
    }

    // 4) 25 disjoint-destination XRP Payments
    for (idx, (&dst, (pk, sk))) in disjoint_dsts
        .iter()
        .zip(accounts[25..50].iter())
        .enumerate()
    {
        let acct_idx = 25 + idx;
        let s0 = acct_seq(&mgr_seq, &l3_seq, &pk.account_id());
        let seq = if acct_idx < 40 { s0 + 1 } else { s0 };
        let tx = make_xrp_payment(pk.account_id(), dst, 20_000_000, seq);
        tx_set.insert_raw(sign_raw(tx, pk, sk).1).unwrap();
    }

    // 5) 12 crossing OfferCreates (USD/XRP & EUR/XRP)
    for (pk, sk) in &accounts[10..16] {
        let s0 = acct_seq(&mgr_seq, &l3_seq, &pk.account_id());
        let tx = make_offer_create(
            pk.account_id(),
            xrpl_codec::STAmount::iou_from_u64(15, 0, false, usd, usd_id).unwrap(),
            xrpl_codec::STAmount::xrp(5_000_000).unwrap(),
            s0,
        );
        tx_set.insert_raw(sign_raw(tx, pk, sk).1).unwrap();
    }
    let mut usd_s = acct_seq(&mgr_seq, &l3_seq, &usd_id);
    let mut eur_s = acct_seq(&mgr_seq, &l3_seq, &eur_id);
    for _ in 0..3 {
        let tx = make_offer_create(
            usd_id,
            xrpl_codec::STAmount::xrp(5_000_000).unwrap(),
            xrpl_codec::STAmount::iou_from_u64(15, 0, false, usd, usd_id).unwrap(),
            usd_s,
        );
        tx_set.insert_raw(sign_raw(tx, &usd_pk, &usd_sk).1).unwrap();
        usd_s += 1;

        let tx2 = make_offer_create(
            eur_id,
            xrpl_codec::STAmount::xrp(5_000_000).unwrap(),
            xrpl_codec::STAmount::iou_from_u64(15, 0, false, eur, eur_id).unwrap(),
            eur_s,
        );
        tx_set
            .insert_raw(sign_raw(tx2, &eur_pk, &eur_sk).1)
            .unwrap();
        eur_s += 1;
    }

    // 6) 10 TrustSet limit updates on accounts[10..20]
    for (offset, (pk, sk)) in accounts[10..20].iter().enumerate() {
        let s0 = acct_seq(&mgr_seq, &l3_seq, &pk.account_id());
        let seq = if offset < 6 { s0 + 1 } else { s0 };
        let tx = make_trust_set(
            pk.account_id(),
            xrpl_codec::STAmount::iou_from_u64(25_000, 0, false, usd, usd_id).unwrap(),
            seq,
        );
        tx_set.insert_raw(sign_raw(tx, pk, sk).1).unwrap();
    }

    // 7) 6 issuer IOU Payments -> accounts[15..18]
    for (pk, _) in &accounts[15..18] {
        let dst = pk.account_id();
        let p_usd = make_iou_payment(
            usd_id,
            dst,
            xrpl_codec::STAmount::iou_from_u64(50, 0, false, usd, usd_id).unwrap(),
            usd_s,
        );
        tx_set
            .insert_raw(sign_raw(p_usd, &usd_pk, &usd_sk).1)
            .unwrap();
        usd_s += 1;

        let p_eur = make_iou_payment(
            eur_id,
            dst,
            xrpl_codec::STAmount::iou_from_u64(50, 0, false, eur, eur_id).unwrap(),
            eur_s,
        );
        tx_set
            .insert_raw(sign_raw(p_eur, &eur_pk, &eur_sk).1)
            .unwrap();
        eur_s += 1;
    }

    // 8) 5 terPRE_SEQ retry cases
    for (pk, sk) in &accounts[45..50] {
        let s0 = acct_seq(&mgr_seq, &l3_seq, &pk.account_id());
        let tx = make_xrp_payment(pk.account_id(), hub_id, 100_000, s0 + 5);
        tx_set.insert_raw(sign_raw(tx, pk, sk).1).unwrap();
    }

    let ordered_txs = canonical_tx_order(&tx_set).unwrap();
    assert_eq!(ordered_txs.len(), 114);

    let req = CloseLedgerRequest {
        parent_header: l3_seq.clone(),
        tx_set,
        ordered_txs,
        close_time: 120,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };

    let (res_seq, prep_seq) = mgr_seq
        .close_ledger_deferred_with_mode(&req, false)
        .unwrap();
    let (res_par, prep_par) = mgr_par.close_ledger_deferred_with_mode(&req, true).unwrap();

    assert_eq!(res_seq.applied_txs.len(), 109);
    assert_eq!(res_seq.retried_txs.len(), 5);

    // Bit-for-bit ledger header & outcome equality
    assert_eq!(res_par.header.hash, res_seq.header.hash);
    assert_eq!(res_par.header.account_hash, res_seq.header.account_hash);
    assert_eq!(res_par.header.tx_hash, res_seq.header.tx_hash);
    assert_eq!(res_par.header.drops, res_seq.header.drops);
    assert_eq!(res_par.applied_txs, res_seq.applied_txs);
    assert_eq!(res_par.failed_txs, res_seq.failed_txs);
    assert_eq!(res_par.retried_txs, res_seq.retried_txs);

    // Bit-for-bit equality of every single tx + TxMeta blob in tx_map
    let tx_map_seq = prep_seq.expect("seq prepared").tx_map;
    let tx_map_par = prep_par.expect("par prepared").tx_map;
    let leaves_seq: Vec<([u8; 32], Vec<u8>)> =
        tx_map_seq.iter().map(|(k, v)| (*k, v.to_vec())).collect();
    let leaves_par: Vec<([u8; 32], Vec<u8>)> =
        tx_map_par.iter().map(|(k, v)| (*k, v.to_vec())).collect();
    assert_eq!(leaves_par.len(), res_seq.applied_txs.len());
    assert_eq!(leaves_par, leaves_seq);

    let _ = std::fs::remove_dir_all(dir_seq);
    let _ = std::fs::remove_dir_all(dir_par);
}

#[test]
fn genesis_state_nodes_satisfy_rippled_strict_wire_minimum() {
    let mut mgr =
        LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None).expect("genesis");
    let snap = mgr.lcl_snapshot().expect("lcl");
    let nodes = snap
        .state_map
        .get_node_fat(&xrpl_shamap::SHAMapNodeID::root(), 64, true)
        .expect("get_node_fat");
    assert!(!nodes.is_empty(), "genesis state map must not be empty");
    for (nid, wire) in &nodes {
        xrpl_shamap::DecodedNode::from_wire_bytes_strict(wire).unwrap_or_else(|e| {
            panic!(
                "genesis AS node {:?} ({} wire bytes) failed rippled strict wire validation: {e}",
                nid,
                wire.len()
            )
        });
    }
    // Empty Amendments SLE must be omitted at genesis (matches rippled create_genesis_t).
    assert!(
        snap.state_map
            .try_get(Keylet::amendments().key.as_bytes())
            .unwrap()
            .is_none(),
        "empty ltAMENDMENTS SLE must not be inserted at genesis"
    );
}

#[test]
fn genesis_account_id_is_deterministic_and_canonical_root() {
    let first = genesis_account_id();
    for _ in 0..8 {
        assert_eq!(genesis_account_id(), first);
    }
    assert_eq!(
        first.to_base58(),
        "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
        "genesis_account_id must match the canonical XRPL root account"
    );

    let mut mgr =
        LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None).expect("genesis");
    let snap = mgr.lcl_snapshot().expect("lcl snapshot");
    let raw = snap
        .state_map
        .try_get(Keylet::account(&first).key.as_bytes())
        .expect("lookup genesis account")
        .expect("genesis account root must exist");
    let sle = STObject::from_bytes(raw).expect("decode genesis account SLE");
    assert_eq!(sle.get_account(&sf::ACCOUNT), Some(first));
    assert_eq!(
        sle.get_amount(&sf::BALANCE),
        Some(xrpl_codec::STAmount::xrp(K_MAX_NATIVE_N).unwrap())
    );
}

#[test]
fn ledger_manager_online_delete_and_retention_never_prune_tip_and_keep_window_readable() {
    // 1) Bonneville + TxLedgerStore with small `online_delete = 4`:
    //    close & validate 12 ledgers (seqs 2..=13) so segment rotation/pruning runs.
    let dir = temp_dir("retention_online_delete");
    let ini = format!(
        "[node_db]\ntype = bonneville\npath = {}/nodes\nonline_delete = 4\n[database_path]\n{}/db\n",
        dir.display(),
        dir.display()
    );
    let mut cfg = ValidatorConfig::from_ini_str(&ini, &dir).unwrap();
    cfg.start_fresh = true;
    cfg.standalone = true;
    let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
    assert!(mgr.has_bonneville());

    let mut closed_hashes: BTreeMap<u32, Hash256> = BTreeMap::new();
    closed_hashes.insert(1, mgr.lcl_hash);

    let mut parent = mgr.lcl_snapshot().unwrap().header;
    for seq in 2..=13u32 {
        let req = CloseLedgerRequest {
            parent_header: parent.clone(),
            tx_set: TxSet::new(),
            ordered_txs: Vec::new(),
            close_time: 100 + seq * 10,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };
        let hdr = mgr.close_ledger(&req).unwrap();
        assert_eq!(hdr.ledger_seq, seq);
        let h = hdr.hash256();
        mgr.mark_validated(h, seq).unwrap();
        closed_hashes.insert(seq, h);
        parent = hdr;
    }

    // Tip (seq 13) must never be pruned and must remain readable via both header/tx and flat state.
    assert_eq!(mgr.lcl_seq, 13);
    assert_eq!(mgr.validated_seq, 13);
    let tip_hash = closed_hashes[&13];
    assert_eq!(mgr.lcl_hash, tip_hash);
    let tip_snap = mgr.lcl_snapshot().expect("tip lcl_snapshot readable");
    assert_eq!(tip_snap.header.ledger_seq, 13);
    assert_eq!(tip_snap.header.hash256(), tip_hash);
    let val_snap = mgr
        .validated_snapshot()
        .expect("tip validated_snapshot readable");
    assert_eq!(val_snap.header.ledger_seq, 13);
    assert_eq!(val_snap.header.hash256(), tip_hash);

    // All ledgers within the retained `online_delete = 4` window (10..=13) must remain readable.
    for seq in 10..=13u32 {
        let expected_hash = closed_hashes[&seq];
        let (hdr, _tx_map) = mgr
            .get_header_and_tx_map_by_seq(seq)
            .unwrap()
            .unwrap_or_else(|| panic!("retained seq {seq} header/tx_map must be readable"));
        assert_eq!(hdr.ledger_seq, seq);
        assert_eq!(hdr.hash256(), expected_hash);

        let (state_hdr, state_snap) = mgr
            .state_snapshot_for_seq(seq)
            .unwrap_or_else(|| panic!("retained seq {seq} Bonneville snapshot must be readable"));
        assert_eq!(state_hdr.hash256(), expected_hash);
        assert!(state_snap
            .get(&Keylet::account(&genesis_account_id()).key.0)
            .unwrap()
            .is_some());
    }

    let _ = std::fs::remove_dir_all(dir);

    // 2) In-memory `LedgerManager` snapshot cache retention bound (`MAX_IN_MEMORY_SNAPSHOTS`):
    //    closing more than `MAX_IN_MEMORY_SNAPSHOTS` ledgers must bound RAM snapshots while
    //    never evicting the LCL or validated tip, and all ledgers remain readable from store.
    let mut mem_mgr =
        LedgerManager::new_in_memory_genesis(&[], FeeSettings::default(), None).unwrap();
    let total_ledgers = (MAX_IN_MEMORY_SNAPSHOTS as u32) + 6;
    let mut mem_parent = mem_mgr.lcl_snapshot().unwrap().header;
    for seq in 2..=total_ledgers {
        let req = CloseLedgerRequest {
            parent_header: mem_parent.clone(),
            tx_set: TxSet::new(),
            ordered_txs: Vec::new(),
            close_time: 100 + seq * 10,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };
        let hdr = mem_mgr.close_ledger(&req).unwrap();
        let h = hdr.hash256();
        mem_mgr.mark_validated(h, seq).unwrap();
        mem_parent = hdr;
    }

    let resident = mem_mgr.resident_snapshots();
    assert!(
        resident.len() <= MAX_IN_MEMORY_SNAPSHOTS,
        "resident snapshots {} exceeded bound {}",
        resident.len(),
        MAX_IN_MEMORY_SNAPSHOTS
    );
    assert!(
        resident.contains(&mem_mgr.lcl_hash),
        "LCL tip must never be evicted from resident snapshot cache"
    );
    assert!(
        resident.contains(&mem_mgr.validated_hash),
        "validated tip must never be evicted from resident snapshot cache"
    );
    for seq in (total_ledgers - 3)..=total_ledgers {
        let snap = mem_mgr
            .get_snapshot_by_seq(seq)
            .unwrap()
            .unwrap_or_else(|| panic!("retained snapshot seq {seq} must be readable"));
        assert_eq!(snap.header.ledger_seq, seq);
    }
}

#[test]
fn block_stm_complex_dex_nft_path_payment_matches_sequential_bit_for_bit() {
    let dir_seq = temp_dir("block_stm_complex_seq");
    let dir_par = temp_dir("block_stm_complex_par");

    let make_mgr = |dir: &Path| {
        let ini = format!(
            "[node_db]\ntype = bonneville\npath = {}/nodes\n[database_path]\n{}/db\n",
            dir.display(),
            dir.display()
        );
        let mut cfg = ValidatorConfig::from_ini_str(&ini, dir).unwrap();
        cfg.start_fresh = true;
        cfg.standalone = true;
        let mgr = LedgerManager::open_or_init(&cfg).unwrap();
        assert!(mgr.has_bonneville());
        mgr
    };

    let mut mgr_seq = make_mgr(&dir_seq);
    let mut mgr_par = make_mgr(&dir_par);

    let (gen_pk, gen_sk) = Seed::from_passphrase("masterpassphrase")
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();
    let gen_id = gen_pk.account_id();

    let sign_raw = |mut tx: STObject,
                    pk: &xrpl_crypto::AccountPublicKey,
                    sk: &xrpl_crypto::AccountPrivateKey|
     -> Vec<u8> {
        tx.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
            .unwrap();
        sign_transaction(&mut tx, pk.as_public_key(), sk.as_secret_key()).unwrap();
        serialize(&tx).unwrap()
    };

    let make_xrp_payment = |src_id: AccountId, dst_id: AccountId, drops: u64, seq: u32| {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, src_id).unwrap();
        tx.set_account(sf::DESTINATION, dst_id).unwrap();
        tx.set_amount(sf::AMOUNT, xrpl_codec::STAmount::xrp(drops).unwrap())
            .unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx
    };

    let make_trust_set = |acct: AccountId, limit: xrpl_codec::STAmount, seq: u32| {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::TrustSet as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, acct).unwrap();
        tx.set_amount(sf::LIMIT_AMOUNT, limit).unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx
    };

    let make_iou_payment =
        |src_id: AccountId, dst_id: AccountId, amount: xrpl_codec::STAmount, seq: u32| {
            let mut tx = STObject::new();
            tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
                .unwrap();
            tx.set_account(sf::ACCOUNT, src_id).unwrap();
            tx.set_account(sf::DESTINATION, dst_id).unwrap();
            tx.set_amount(sf::AMOUNT, amount).unwrap();
            tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
                .unwrap();
            tx.set_u32(sf::SEQUENCE, seq).unwrap();
            tx
        };

    let make_offer_create = |acct: AccountId,
                             taker_pays: xrpl_codec::STAmount,
                             taker_gets: xrpl_codec::STAmount,
                             seq: u32| {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCreate as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, acct).unwrap();
        tx.set_amount(sf::TAKER_PAYS, taker_pays).unwrap();
        tx.set_amount(sf::TAKER_GETS, taker_gets).unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx
    };

    let make_cross_payment = |src_id: AccountId,
                              dst_id: AccountId,
                              amount: xrpl_codec::STAmount,
                              send_max: xrpl_codec::STAmount,
                              seq: u32| {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, src_id).unwrap();
        tx.set_account(sf::DESTINATION, dst_id).unwrap();
        tx.set_amount(sf::AMOUNT, amount).unwrap();
        tx.set_amount(sf::SEND_MAX, send_max).unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx
    };

    let make_nft_mint = |acct: AccountId, taxon: u32, seq: u32| {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::NFTokenMint as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, acct).unwrap();
        tx.set_u32(sf::NFTOKEN_TAXON, taxon).unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx
    };

    let usd = xrpl_codec::Currency::from_bytes([
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b'U', b'S', b'D', 0, 0, 0, 0, 0,
    ]);
    let eur = xrpl_codec::Currency::from_bytes([
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b'E', b'U', b'R', 0, 0, 0, 0, 0,
    ]);
    let gbp = xrpl_codec::Currency::from_bytes([
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b'G', b'B', b'P', 0, 0, 0, 0, 0,
    ]);

    // 36 accounts + 3 issuers (USD, EUR, GBP).
    let accounts: Vec<_> = (0..36u32)
        .map(|i| {
            Seed::from_passphrase(&format!("cx_acct_{i}"))
                .derive_account_keypair(KeyType::Secp256k1)
                .unwrap()
        })
        .collect();
    let (usd_pk, usd_sk) = Seed::from_passphrase("cx_usd_issuer")
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();
    let (eur_pk, eur_sk) = Seed::from_passphrase("cx_eur_issuer")
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();
    let (gbp_pk, gbp_sk) = Seed::from_passphrase("cx_gbp_issuer")
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();
    let usd_id = usd_pk.account_id();
    let eur_id = eur_pk.account_id();
    let gbp_id = gbp_pk.account_id();

    // Ledger 2: fund all accounts and issuers.
    let mut fund_set = TxSet::new();
    let mut gen_seq = 1u32;
    for (pk, _) in &accounts {
        let tx = make_xrp_payment(gen_id, pk.account_id(), 500_000_000, gen_seq);
        fund_set.insert_raw(sign_raw(tx, &gen_pk, &gen_sk)).unwrap();
        gen_seq += 1;
    }
    for id in [usd_id, eur_id, gbp_id] {
        let tx = make_xrp_payment(gen_id, id, 500_000_000, gen_seq);
        fund_set.insert_raw(sign_raw(tx, &gen_pk, &gen_sk)).unwrap();
        gen_seq += 1;
    }
    let fund_req = CloseLedgerRequest {
        parent_header: mgr_seq.lcl_snapshot().unwrap().header,
        ordered_txs: canonical_tx_order(&fund_set).unwrap(),
        tx_set: fund_set,
        close_time: 100,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };
    let l2_seq = mgr_seq.close_ledger(&fund_req).unwrap();
    let l2_par = mgr_par.close_ledger(&fund_req).unwrap();
    assert_eq!(l2_seq.hash, l2_par.hash);

    let acct_seq = |mgr: &LedgerManager, hdr: &LedgerHeader, id: &AccountId| -> u32 {
        let snap = mgr.flat_snapshot_for(hdr).unwrap();
        let raw = snap
            .get(&Keylet::account(id).key.0)
            .unwrap()
            .expect("account exists");
        STObject::from_bytes(&raw)
            .unwrap()
            .get_u32(&sf::SEQUENCE)
            .unwrap()
    };

    // Ledger 3: establish trustlines and seed IOUs across 3 disjoint orderbook groups:
    //   accounts[0..8]:   USD
    //   accounts[8..16]:  EUR
    //   accounts[16..24]: GBP
    let mut setup_set = TxSet::new();
    let base_s = acct_seq(&mgr_seq, &l2_seq, &accounts[0].0.account_id());
    for (pk, sk) in &accounts[0..8] {
        let ts = make_trust_set(
            pk.account_id(),
            xrpl_codec::STAmount::iou_from_u64(50_000, 0, false, usd, usd_id).unwrap(),
            base_s,
        );
        setup_set.insert_raw(sign_raw(ts, pk, sk)).unwrap();
    }
    for (pk, sk) in &accounts[8..16] {
        let ts = make_trust_set(
            pk.account_id(),
            xrpl_codec::STAmount::iou_from_u64(50_000, 0, false, eur, eur_id).unwrap(),
            base_s,
        );
        setup_set.insert_raw(sign_raw(ts, pk, sk)).unwrap();
    }
    for (pk, sk) in &accounts[16..24] {
        let ts = make_trust_set(
            pk.account_id(),
            xrpl_codec::STAmount::iou_from_u64(50_000, 0, false, gbp, gbp_id).unwrap(),
            base_s,
        );
        setup_set.insert_raw(sign_raw(ts, pk, sk)).unwrap();
    }
    let setup_req = CloseLedgerRequest {
        parent_header: l2_seq.clone(),
        ordered_txs: canonical_tx_order(&setup_set).unwrap(),
        tx_set: setup_set,
        close_time: 110,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };
    let l3_seq = mgr_seq.close_ledger(&setup_req).unwrap();
    let l3_par = mgr_par.close_ledger(&setup_req).unwrap();
    assert_eq!(l3_seq.hash, l3_par.hash);

    // Ledger 4: issue IOUs to makers (even indices) in each book.
    let mut issue_set = TxSet::new();
    let mut eur_s = acct_seq(&mgr_seq, &l3_seq, &eur_id);
    let mut gbp_s = acct_seq(&mgr_seq, &l3_seq, &gbp_id);
    for (usd_s, (pk, _)) in (acct_seq(&mgr_seq, &l3_seq, &usd_id)..).zip(&accounts[0..4]) {
        let pay = make_iou_payment(
            usd_id,
            pk.account_id(),
            xrpl_codec::STAmount::iou_from_u64(5_000, 0, false, usd, usd_id).unwrap(),
            usd_s,
        );
        issue_set
            .insert_raw(sign_raw(pay, &usd_pk, &usd_sk))
            .unwrap();
    }
    for (pk, _) in &accounts[8..12] {
        let pay = make_iou_payment(
            eur_id,
            pk.account_id(),
            xrpl_codec::STAmount::iou_from_u64(5_000, 0, false, eur, eur_id).unwrap(),
            eur_s,
        );
        issue_set
            .insert_raw(sign_raw(pay, &eur_pk, &eur_sk))
            .unwrap();
        eur_s += 1;
    }
    for (pk, _) in &accounts[16..20] {
        let pay = make_iou_payment(
            gbp_id,
            pk.account_id(),
            xrpl_codec::STAmount::iou_from_u64(5_000, 0, false, gbp, gbp_id).unwrap(),
            gbp_s,
        );
        issue_set
            .insert_raw(sign_raw(pay, &gbp_pk, &gbp_sk))
            .unwrap();
        gbp_s += 1;
    }
    let issue_req = CloseLedgerRequest {
        parent_header: l3_seq.clone(),
        ordered_txs: canonical_tx_order(&issue_set).unwrap(),
        tx_set: issue_set,
        close_time: 120,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };
    let l4_seq = mgr_seq.close_ledger(&issue_req).unwrap();
    let l4_par = mgr_par.close_ledger(&issue_req).unwrap();
    assert_eq!(l4_seq.hash, l4_par.hash);

    // Ledger 5: complex parallel workload mixing:
    //   1) Resting OfferCreates across 3 disjoint orderbooks (USD/XRP, EUR/XRP, GBP/XRP)
    //   2) Crossing OfferCreates hitting the same orderbooks (exercising `succ_ranges` invalidation)
    //   3) Cross-currency `SendMax` Payments sweeping offers across USD, EUR, GBP books
    //   4) NFTokenMints across 12 independent owners + same-owner multi-mint (exercising NFTokenPage `succ`)
    let mut complex_set = TxSet::new();
    let mut seqs: Vec<u32> = accounts
        .iter()
        .map(|(pk, _)| acct_seq(&mgr_seq, &l4_seq, &pk.account_id()))
        .collect();

    // USD book: makers [0..4] sell USD for XRP; takers [4..6] buy USD via OfferCreate; [6..8] via SendMax Payment.
    for i in 0..4usize {
        let (pk, sk) = &accounts[i];
        let offer = make_offer_create(
            pk.account_id(),
            xrpl_codec::STAmount::xrp(5_000_000 + (i as u64) * 100_000).unwrap(),
            xrpl_codec::STAmount::iou_from_u64(100, 0, false, usd, usd_id).unwrap(),
            seqs[i],
        );
        complex_set.insert_raw(sign_raw(offer, pk, sk)).unwrap();
        seqs[i] += 1;
    }
    for i in 4..6usize {
        let (pk, sk) = &accounts[i];
        let offer = make_offer_create(
            pk.account_id(),
            xrpl_codec::STAmount::iou_from_u64(50, 0, false, usd, usd_id).unwrap(),
            xrpl_codec::STAmount::xrp(3_000_000).unwrap(),
            seqs[i],
        );
        complex_set.insert_raw(sign_raw(offer, pk, sk)).unwrap();
        seqs[i] += 1;
    }
    for i in 6..8usize {
        let (pk, sk) = &accounts[i];
        let pay = make_cross_payment(
            pk.account_id(),
            pk.account_id(),
            xrpl_codec::STAmount::iou_from_u64(25, 0, false, usd, usd_id).unwrap(),
            xrpl_codec::STAmount::xrp(2_000_000).unwrap(),
            seqs[i],
        );
        complex_set.insert_raw(sign_raw(pay, pk, sk)).unwrap();
        seqs[i] += 1;
    }

    // EUR book: makers [8..12] sell EUR for XRP; takers [12..14] OfferCreate; [14..16] SendMax Payment.
    for i in 8..12usize {
        let (pk, sk) = &accounts[i];
        let offer = make_offer_create(
            pk.account_id(),
            xrpl_codec::STAmount::xrp(4_000_000 + ((i - 8) as u64) * 100_000).unwrap(),
            xrpl_codec::STAmount::iou_from_u64(100, 0, false, eur, eur_id).unwrap(),
            seqs[i],
        );
        complex_set.insert_raw(sign_raw(offer, pk, sk)).unwrap();
        seqs[i] += 1;
    }
    for i in 12..14usize {
        let (pk, sk) = &accounts[i];
        let offer = make_offer_create(
            pk.account_id(),
            xrpl_codec::STAmount::iou_from_u64(50, 0, false, eur, eur_id).unwrap(),
            xrpl_codec::STAmount::xrp(2_500_000).unwrap(),
            seqs[i],
        );
        complex_set.insert_raw(sign_raw(offer, pk, sk)).unwrap();
        seqs[i] += 1;
    }
    for i in 14..16usize {
        let (pk, sk) = &accounts[i];
        let pay = make_cross_payment(
            pk.account_id(),
            pk.account_id(),
            xrpl_codec::STAmount::iou_from_u64(25, 0, false, eur, eur_id).unwrap(),
            xrpl_codec::STAmount::xrp(1_500_000).unwrap(),
            seqs[i],
        );
        complex_set.insert_raw(sign_raw(pay, pk, sk)).unwrap();
        seqs[i] += 1;
    }

    // GBP book: makers [16..20] sell GBP for XRP; takers [20..22] OfferCreate; [22..24] SendMax Payment.
    for i in 16..20usize {
        let (pk, sk) = &accounts[i];
        let offer = make_offer_create(
            pk.account_id(),
            xrpl_codec::STAmount::xrp(6_000_000 + ((i - 16) as u64) * 100_000).unwrap(),
            xrpl_codec::STAmount::iou_from_u64(100, 0, false, gbp, gbp_id).unwrap(),
            seqs[i],
        );
        complex_set.insert_raw(sign_raw(offer, pk, sk)).unwrap();
        seqs[i] += 1;
    }
    for i in 20..22usize {
        let (pk, sk) = &accounts[i];
        let offer = make_offer_create(
            pk.account_id(),
            xrpl_codec::STAmount::iou_from_u64(50, 0, false, gbp, gbp_id).unwrap(),
            xrpl_codec::STAmount::xrp(3_500_000).unwrap(),
            seqs[i],
        );
        complex_set.insert_raw(sign_raw(offer, pk, sk)).unwrap();
        seqs[i] += 1;
    }
    for i in 22..24usize {
        let (pk, sk) = &accounts[i];
        let pay = make_cross_payment(
            pk.account_id(),
            pk.account_id(),
            xrpl_codec::STAmount::iou_from_u64(25, 0, false, gbp, gbp_id).unwrap(),
            xrpl_codec::STAmount::xrp(2_000_000).unwrap(),
            seqs[i],
        );
        complex_set.insert_raw(sign_raw(pay, pk, sk)).unwrap();
        seqs[i] += 1;
    }

    // NFTokenMints: accounts[24..36] mint NFTs (including 2 mints each for [24..28] to test same-owner contention).
    for i in 24..36usize {
        let (pk, sk) = &accounts[i];
        let mint1 = make_nft_mint(pk.account_id(), i as u32, seqs[i]);
        complex_set.insert_raw(sign_raw(mint1, pk, sk)).unwrap();
        seqs[i] += 1;
        if i < 28 {
            let mint2 = make_nft_mint(pk.account_id(), (i + 100) as u32, seqs[i]);
            complex_set.insert_raw(sign_raw(mint2, pk, sk)).unwrap();
            seqs[i] += 1;
        }
    }

    let ordered = canonical_tx_order(&complex_set).unwrap();
    assert!(ordered.len() >= 40);
    let complex_req = CloseLedgerRequest {
        parent_header: l4_seq.clone(),
        tx_set: complex_set,
        ordered_txs: ordered,
        close_time: 130,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };

    let (res_seq, _) = mgr_seq
        .close_ledger_deferred_with_mode(&complex_req, false)
        .unwrap();
    let (res_par, _) = mgr_par
        .close_ledger_deferred_with_mode(&complex_req, true)
        .unwrap();

    assert_eq!(
        res_par.header.account_hash, res_seq.header.account_hash,
        "complex DEX/NFT/SendMax parallel close must match sequential account_hash bit-for-bit"
    );
    assert_eq!(
        res_par.header.tx_hash, res_seq.header.tx_hash,
        "complex DEX/NFT/SendMax parallel close must match sequential tx_hash bit-for-bit"
    );
    assert_eq!(
        res_par.header.hash, res_seq.header.hash,
        "complex DEX/NFT/SendMax parallel close must match sequential ledger hash bit-for-bit"
    );
    assert_eq!(res_par.header.drops, res_seq.header.drops);
    assert_eq!(res_par.applied_txs, res_seq.applied_txs);
    assert_eq!(res_par.failed_txs, res_seq.failed_txs);
    assert_eq!(res_par.retried_txs, res_seq.retried_txs);
    assert!(
        res_par.applied_txs.len() >= 30,
        "expected most complex DEX/NFT/SendMax txs to apply, got {}",
        res_par.applied_txs.len()
    );

    let _ = std::fs::remove_dir_all(dir_seq);
    let _ = std::fs::remove_dir_all(dir_par);
}

#[test]
#[ignore = "release-mode throughput benchmark: run with `cargo test --release -p xrpl-validator --lib bench_block_stm_complex_300_tx -- --ignored --nocapture`"]
fn bench_block_stm_complex_300_tx() {
    let dir_seq = temp_dir("bench_complex_seq");
    let dir_par = temp_dir("bench_complex_par");

    let make_mgr = |dir: &Path| {
        let ini = format!(
            "[node_db]\ntype = bonneville\npath = {}/nodes\n[database_path]\n{}/db\n",
            dir.display(),
            dir.display()
        );
        let mut cfg = ValidatorConfig::from_ini_str(&ini, dir).unwrap();
        cfg.start_fresh = true;
        cfg.standalone = true;
        LedgerManager::open_or_init(&cfg).unwrap()
    };

    let mut mgr_seq = make_mgr(&dir_seq);
    let mut mgr_par = make_mgr(&dir_par);

    let (gen_pk, gen_sk) = Seed::from_passphrase("masterpassphrase")
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();
    let gen_id = gen_pk.account_id();

    let sign_raw = |mut tx: STObject,
                    pk: &xrpl_crypto::AccountPublicKey,
                    sk: &xrpl_crypto::AccountPrivateKey|
     -> Vec<u8> {
        tx.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
            .unwrap();
        sign_transaction(&mut tx, pk.as_public_key(), sk.as_secret_key()).unwrap();
        serialize(&tx).unwrap()
    };

    let make_xrp_payment = |src_id: AccountId, dst_id: AccountId, drops: u64, seq: u32| {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, src_id).unwrap();
        tx.set_account(sf::DESTINATION, dst_id).unwrap();
        tx.set_amount(sf::AMOUNT, xrpl_codec::STAmount::xrp(drops).unwrap())
            .unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx
    };

    let make_trust_set = |acct: AccountId, limit: xrpl_codec::STAmount, seq: u32| {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::TrustSet as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, acct).unwrap();
        tx.set_amount(sf::LIMIT_AMOUNT, limit).unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx
    };

    let make_iou_payment =
        |src_id: AccountId, dst_id: AccountId, amount: xrpl_codec::STAmount, seq: u32| {
            let mut tx = STObject::new();
            tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
                .unwrap();
            tx.set_account(sf::ACCOUNT, src_id).unwrap();
            tx.set_account(sf::DESTINATION, dst_id).unwrap();
            tx.set_amount(sf::AMOUNT, amount).unwrap();
            tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
                .unwrap();
            tx.set_u32(sf::SEQUENCE, seq).unwrap();
            tx
        };

    let make_offer_create = |acct: AccountId,
                             taker_pays: xrpl_codec::STAmount,
                             taker_gets: xrpl_codec::STAmount,
                             seq: u32| {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCreate as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, acct).unwrap();
        tx.set_amount(sf::TAKER_PAYS, taker_pays).unwrap();
        tx.set_amount(sf::TAKER_GETS, taker_gets).unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx
    };

    let make_cross_payment = |src_id: AccountId,
                              dst_id: AccountId,
                              amount: xrpl_codec::STAmount,
                              send_max: xrpl_codec::STAmount,
                              seq: u32| {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, src_id).unwrap();
        tx.set_account(sf::DESTINATION, dst_id).unwrap();
        tx.set_amount(sf::AMOUNT, amount).unwrap();
        tx.set_amount(sf::SEND_MAX, send_max).unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx
    };

    let make_nft_mint = |acct: AccountId, taxon: u32, seq: u32| {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::NFTokenMint as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, acct).unwrap();
        tx.set_u32(sf::NFTOKEN_TAXON, taxon).unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx
    };

    // 12 disjoint orderbooks x 12 traders = 144 DEX/SendMax txs + 80 NFTokenMints + 120 disjoint XRP payments = 344 complex txs.
    const NUM_BOOKS: usize = 12;
    const PER_BOOK: usize = 12;
    const NUM_NFT: usize = 80;
    const NUM_PAY: usize = 120;
    let total_accts = NUM_BOOKS * PER_BOOK + NUM_NFT + NUM_PAY * 2;

    let currencies: Vec<xrpl_codec::Currency> = (0..NUM_BOOKS)
        .map(|b| {
            let mut raw = [0u8; 20];
            raw[12] = b'B';
            raw[13] = b'0' + (b / 10) as u8;
            raw[14] = b'0' + (b % 10) as u8;
            xrpl_codec::Currency::from_bytes(raw)
        })
        .collect();
    let issuers: Vec<_> = (0..NUM_BOOKS)
        .map(|b| {
            Seed::from_passphrase(&format!("bench_cx_issuer_{b}"))
                .derive_account_keypair(KeyType::Secp256k1)
                .unwrap()
        })
        .collect();
    let accounts: Vec<_> = (0..total_accts)
        .map(|i| {
            Seed::from_passphrase(&format!("bench_cx_acct_{i}"))
                .derive_account_keypair(KeyType::Secp256k1)
                .unwrap()
        })
        .collect();

    // Ledger 2: fund all accounts & issuers.
    let mut fund_set = TxSet::new();
    let mut gen_seq = 1u32;
    for (pk, _) in &accounts {
        let tx = make_xrp_payment(gen_id, pk.account_id(), 500_000_000, gen_seq);
        fund_set.insert_raw(sign_raw(tx, &gen_pk, &gen_sk)).unwrap();
        gen_seq += 1;
    }
    for (pk, _) in &issuers {
        let tx = make_xrp_payment(gen_id, pk.account_id(), 500_000_000, gen_seq);
        fund_set.insert_raw(sign_raw(tx, &gen_pk, &gen_sk)).unwrap();
        gen_seq += 1;
    }
    let fund_req = CloseLedgerRequest {
        parent_header: mgr_seq.lcl_snapshot().unwrap().header,
        ordered_txs: canonical_tx_order(&fund_set).unwrap(),
        tx_set: fund_set,
        close_time: 100,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };
    let l2_seq = mgr_seq.close_ledger(&fund_req).unwrap();
    let l2_par = mgr_par.close_ledger(&fund_req).unwrap();
    assert_eq!(l2_seq.hash, l2_par.hash);

    let acct_seq = |mgr: &LedgerManager, hdr: &LedgerHeader, id: &AccountId| -> u32 {
        let snap = mgr.flat_snapshot_for(hdr).unwrap();
        let raw = snap.get(&Keylet::account(id).key.0).unwrap().unwrap();
        STObject::from_bytes(&raw)
            .unwrap()
            .get_u32(&sf::SEQUENCE)
            .unwrap()
    };

    // Ledger 3: trustlines for all DEX traders.
    let mut trust_set = TxSet::new();
    let base_s = acct_seq(&mgr_seq, &l2_seq, &accounts[0].0.account_id());
    for b in 0..NUM_BOOKS {
        let iss_id = issuers[b].0.account_id();
        let cur = currencies[b];
        for j in 0..PER_BOOK {
            let (pk, sk) = &accounts[b * PER_BOOK + j];
            let ts = make_trust_set(
                pk.account_id(),
                xrpl_codec::STAmount::iou_from_u64(50_000, 0, false, cur, iss_id).unwrap(),
                base_s,
            );
            trust_set.insert_raw(sign_raw(ts, pk, sk)).unwrap();
        }
    }
    let trust_req = CloseLedgerRequest {
        parent_header: l2_seq.clone(),
        ordered_txs: canonical_tx_order(&trust_set).unwrap(),
        tx_set: trust_set,
        close_time: 110,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };
    let l3_seq = mgr_seq.close_ledger(&trust_req).unwrap();
    let l3_par = mgr_par.close_ledger(&trust_req).unwrap();
    assert_eq!(l3_seq.hash, l3_par.hash);

    // Ledger 4: issue IOUs to first 6 makers in each book.
    let mut issue_set = TxSet::new();
    for b in 0..NUM_BOOKS {
        let (iss_pk, iss_sk) = &issuers[b];
        let iss_id = iss_pk.account_id();
        let cur = currencies[b];
        for (iss_s, j) in (acct_seq(&mgr_seq, &l3_seq, &iss_id)..).zip(0..6usize) {
            let (pk, _) = &accounts[b * PER_BOOK + j];
            let pay = make_iou_payment(
                iss_id,
                pk.account_id(),
                xrpl_codec::STAmount::iou_from_u64(5_000, 0, false, cur, iss_id).unwrap(),
                iss_s,
            );
            issue_set.insert_raw(sign_raw(pay, iss_pk, iss_sk)).unwrap();
        }
    }
    let issue_req = CloseLedgerRequest {
        parent_header: l3_seq.clone(),
        ordered_txs: canonical_tx_order(&issue_set).unwrap(),
        tx_set: issue_set,
        close_time: 120,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };
    let l4_seq = mgr_seq.close_ledger(&issue_req).unwrap();
    let l4_par = mgr_par.close_ledger(&issue_req).unwrap();
    assert_eq!(l4_seq.hash, l4_par.hash);

    // Ledger 5: 344 complex txs (12 disjoint DEX books with makers + crossing offers + SendMax payments, 80 NFT mints, 120 disjoint XRP payments).
    let mut complex_set = TxSet::new();
    let mut seqs: Vec<u32> = accounts
        .iter()
        .map(|(pk, _)| acct_seq(&mgr_seq, &l4_seq, &pk.account_id()))
        .collect();

    for b in 0..NUM_BOOKS {
        let iss_id = issuers[b].0.account_id();
        let cur = currencies[b];
        let off = b * PER_BOOK;
        for j in 0..6usize {
            let (pk, sk) = &accounts[off + j];
            let offer = make_offer_create(
                pk.account_id(),
                xrpl_codec::STAmount::xrp(5_000_000 + (j as u64) * 100_000).unwrap(),
                xrpl_codec::STAmount::iou_from_u64(100, 0, false, cur, iss_id).unwrap(),
                seqs[off + j],
            );
            complex_set.insert_raw(sign_raw(offer, pk, sk)).unwrap();
            seqs[off + j] += 1;
        }
        for j in 6..9usize {
            let (pk, sk) = &accounts[off + j];
            let offer = make_offer_create(
                pk.account_id(),
                xrpl_codec::STAmount::iou_from_u64(50, 0, false, cur, iss_id).unwrap(),
                xrpl_codec::STAmount::xrp(3_000_000).unwrap(),
                seqs[off + j],
            );
            complex_set.insert_raw(sign_raw(offer, pk, sk)).unwrap();
            seqs[off + j] += 1;
        }
        for j in 9..12usize {
            let (pk, sk) = &accounts[off + j];
            let pay = make_cross_payment(
                pk.account_id(),
                pk.account_id(),
                xrpl_codec::STAmount::iou_from_u64(25, 0, false, cur, iss_id).unwrap(),
                xrpl_codec::STAmount::xrp(2_000_000).unwrap(),
                seqs[off + j],
            );
            complex_set.insert_raw(sign_raw(pay, pk, sk)).unwrap();
            seqs[off + j] += 1;
        }
    }

    let nft_start = NUM_BOOKS * PER_BOOK;
    for i in 0..NUM_NFT {
        let idx = nft_start + i;
        let (pk, sk) = &accounts[idx];
        let mint = make_nft_mint(pk.account_id(), i as u32, seqs[idx]);
        complex_set.insert_raw(sign_raw(mint, pk, sk)).unwrap();
        seqs[idx] += 1;
    }

    let pay_start = nft_start + NUM_NFT;
    for i in 0..NUM_PAY {
        let src_idx = pay_start + i * 2;
        let dst_idx = pay_start + i * 2 + 1;
        let (pk, sk) = &accounts[src_idx];
        let dst_id = accounts[dst_idx].0.account_id();
        let pay = make_xrp_payment(pk.account_id(), dst_id, 1_000_000, seqs[src_idx]);
        complex_set.insert_raw(sign_raw(pay, pk, sk)).unwrap();
        seqs[src_idx] += 1;
    }

    let ordered = canonical_tx_order(&complex_set).unwrap();
    let n_txs = ordered.len();
    let req = CloseLedgerRequest {
        parent_header: l4_seq.clone(),
        tx_set: complex_set,
        ordered_txs: ordered,
        close_time: 130,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };

    let t_seq = Instant::now();
    let (res_seq, _) = mgr_seq
        .close_ledger_deferred_with_mode(&req, false)
        .unwrap();
    let seq_ms = t_seq.elapsed().as_secs_f64() * 1000.0;
    let seq_exec_ms = mgr_seq
        .store_metrics
        .close_last_tx_exec_ms
        .load(Ordering::Relaxed);
    let seq_encode_ms = mgr_seq
        .store_metrics
        .close_last_encode_ms
        .load(Ordering::Relaxed);

    let t_par = Instant::now();
    let (res_par, _) = mgr_par.close_ledger_deferred_with_mode(&req, true).unwrap();
    let par_ms = t_par.elapsed().as_secs_f64() * 1000.0;
    let par_preverify_ms = mgr_par
        .store_metrics
        .close_last_preverify_ms
        .load(Ordering::Relaxed);
    let par_exec_ms = mgr_par
        .store_metrics
        .close_last_tx_exec_ms
        .load(Ordering::Relaxed);
    let par_encode_ms = mgr_par
        .store_metrics
        .close_last_encode_ms
        .load(Ordering::Relaxed);

    assert_eq!(res_par.header.hash, res_seq.header.hash);
    assert_eq!(res_par.header.account_hash, res_seq.header.account_hash);
    assert_eq!(res_par.header.tx_hash, res_seq.header.tx_hash);
    assert_eq!(res_par.applied_txs, res_seq.applied_txs);

    let seq_tps = (n_txs as f64) / (seq_ms / 1000.0);
    let par_tps = (n_txs as f64) / (par_ms / 1000.0);
    eprintln!(
        "COMPLEX {n_txs}-TX BENCH (12 DEX books + crossing offers + SendMax + 80 NFT + 120 XRP pay):\n  \
         sequential: total={seq_ms:.2}ms ({seq_tps:.0} TPS) | exec={seq_exec_ms}ms | encode={seq_encode_ms}ms\n  \
         parallel:   total={par_ms:.2}ms ({par_tps:.0} TPS) | preverify={par_preverify_ms}ms | exec={par_exec_ms}ms | encode={par_encode_ms}ms\n  \
         speedup:    {:.2}x (applied={}/{n_txs})",
        seq_ms / par_ms,
        res_par.applied_txs.len(),
    );

    let _ = std::fs::remove_dir_all(dir_seq);
    let _ = std::fs::remove_dir_all(dir_par);
}

#[test]
#[ignore = "release-mode scaling & contention matrix: run with `cargo test --release -p xrpl-validator --lib bench_block_stm_scaling_matrix -- --ignored --nocapture`"]
fn bench_block_stm_scaling_matrix() {
    let (gen_pk, gen_sk) = Seed::from_passphrase("masterpassphrase")
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();
    let gen_id = gen_pk.account_id();

    let sign_raw = |mut tx: STObject,
                    pk: &xrpl_crypto::AccountPublicKey,
                    sk: &xrpl_crypto::AccountPrivateKey|
     -> Vec<u8> {
        tx.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
            .unwrap();
        sign_transaction(&mut tx, pk.as_public_key(), sk.as_secret_key()).unwrap();
        serialize(&tx).unwrap()
    };

    let make_xrp_payment = |src_id: AccountId, dst_id: AccountId, drops: u64, seq: u32| {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, src_id).unwrap();
        tx.set_account(sf::DESTINATION, dst_id).unwrap();
        tx.set_amount(sf::AMOUNT, xrpl_codec::STAmount::xrp(drops).unwrap())
            .unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx
    };

    let run_case = |label: &str, n_txs: usize, hot_pct: usize| {
        let dir_seq = temp_dir(&format!("mtx_{label}_seq"));
        let dir_par = temp_dir(&format!("mtx_{label}_par"));
        let make_mgr = |dir: &Path| {
            let ini = format!(
                "[node_db]\ntype = bonneville\npath = {}/nodes\n[database_path]\n{}/db\n",
                dir.display(),
                dir.display()
            );
            let mut cfg = ValidatorConfig::from_ini_str(&ini, dir).unwrap();
            cfg.start_fresh = true;
            cfg.standalone = true;
            LedgerManager::open_or_init(&cfg).unwrap()
        };
        let mut mgr_seq = make_mgr(&dir_seq);
        let mut mgr_par = make_mgr(&dir_par);

        let senders: Vec<_> = (0..n_txs)
            .map(|i| {
                Seed::from_passphrase(&format!("mtx_{label}_s_{i}"))
                    .derive_account_keypair(KeyType::Secp256k1)
                    .unwrap()
            })
            .collect();
        let receivers: Vec<AccountId> = (0..n_txs)
            .map(|i| {
                Seed::from_passphrase(&format!("mtx_{label}_r_{i}"))
                    .derive_account_keypair(KeyType::Secp256k1)
                    .unwrap()
                    .0
                    .account_id()
            })
            .collect();
        let hot_dst = Seed::from_passphrase(&format!("mtx_{label}_hot"))
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id();

        // Fund all senders + hot_dst in batches of 500 to keep genesis setup fast.
        let mut parent = mgr_seq.lcl_snapshot().unwrap().header;
        let mut gen_seq = 1u32;
        let mut close_t = 100u32;
        let all_fund: Vec<AccountId> = senders
            .iter()
            .map(|(pk, _)| pk.account_id())
            .chain(std::iter::once(hot_dst))
            .collect();
        for chunk in all_fund.chunks(500) {
            let mut fset = TxSet::new();
            for &id in chunk {
                let tx = make_xrp_payment(gen_id, id, 100_000_000, gen_seq);
                fset.insert_raw(sign_raw(tx, &gen_pk, &gen_sk)).unwrap();
                gen_seq += 1;
            }
            let freq = CloseLedgerRequest {
                parent_header: parent.clone(),
                ordered_txs: canonical_tx_order(&fset).unwrap(),
                tx_set: fset,
                close_time: close_t,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            };
            close_t += 10;
            let h_seq = mgr_seq.close_ledger(&freq).unwrap();
            let h_par = mgr_par.close_ledger(&freq).unwrap();
            assert_eq!(h_seq.hash, h_par.hash);
            parent = h_seq;
        }

        // Build workload ledger: hot_pct% go to hot_dst, rest go to disjoint receivers[i].
        let mut tx_set = TxSet::new();
        for i in 0..n_txs {
            let (pk, sk) = &senders[i];
            let dst = if (i * 100) / n_txs < hot_pct {
                hot_dst
            } else {
                receivers[i]
            };
            let snap = mgr_seq.flat_snapshot_for(&parent).unwrap();
            let raw = snap
                .get(&Keylet::account(&pk.account_id()).key.0)
                .unwrap()
                .unwrap();
            let seq = STObject::from_bytes(&raw)
                .unwrap()
                .get_u32(&sf::SEQUENCE)
                .unwrap();
            let tx = make_xrp_payment(pk.account_id(), dst, 20_000_000, seq);
            tx_set.insert_raw(sign_raw(tx, pk, sk)).unwrap();
        }

        let ordered = canonical_tx_order(&tx_set).unwrap();
        let req = CloseLedgerRequest {
            parent_header: parent,
            tx_set,
            ordered_txs: ordered,
            close_time: close_t,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };

        let t_seq = Instant::now();
        let (res_seq, _) = mgr_seq
            .close_ledger_deferred_with_mode(&req, false)
            .unwrap();
        let seq_ms = t_seq.elapsed().as_secs_f64() * 1000.0;

        let t_par = Instant::now();
        let (res_par, _) = mgr_par.close_ledger_deferred_with_mode(&req, true).unwrap();
        let par_ms = t_par.elapsed().as_secs_f64() * 1000.0;

        assert_eq!(res_par.header.hash, res_seq.header.hash);
        assert_eq!(res_par.applied_txs.len(), n_txs);

        let seq_tps = (n_txs as f64) / (seq_ms / 1000.0);
        let par_tps = (n_txs as f64) / (par_ms / 1000.0);
        let p_pre = mgr_par
            .store_metrics
            .close_last_preverify_ms
            .load(Ordering::Relaxed);
        let p_exec = mgr_par
            .store_metrics
            .close_last_tx_exec_ms
            .load(Ordering::Relaxed);
        let p_enc = mgr_par
            .store_metrics
            .close_last_encode_ms
            .load(Ordering::Relaxed);
        let p_bonn = mgr_par
            .store_metrics
            .bonneville_last_apply_ms
            .load(Ordering::Relaxed);
        eprintln!(
            "MATRIX_JSON {{\"case\":\"{label}\",\"n_txs\":{n_txs},\"hot_pct\":{hot_pct},\"seq_ms\":{seq_ms:.2},\"par_ms\":{par_ms:.2},\"pre_ms\":{p_pre},\"exec_ms\":{p_exec},\"enc_ms\":{p_enc},\"bonn_ms\":{p_bonn},\"seq_tps\":{seq_tps:.0},\"par_tps\":{par_tps:.0},\"speedup\":{:.2}}}",
            seq_ms / par_ms
        );

        let _ = std::fs::remove_dir_all(dir_seq);
        let _ = std::fs::remove_dir_all(dir_par);
    };

    // 1. Batch-size scaling (0% contention, fully disjoint)
    for n in [100usize, 500, 1000, 2000] {
        run_case(&format!("scale_{n}"), n, 0);
    }
    // 2. Contention spectrum at 500 txs (0% -> 100% hot destination)
    for hot in [0usize, 25, 50, 80, 100] {
        run_case(&format!("hot_{hot}pct"), 500, hot);
    }
}

#[test]
#[ignore = "deep release benchmark (5k tx scaling, cold vs warm sig cache, 20-ledger soak)"]
fn bench_deep_suite() {
    let (gen_pk, gen_sk) = Seed::from_passphrase("masterpassphrase")
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();
    let gen_id = gen_pk.account_id();

    let sign_raw = |mut tx: STObject,
                    pk: &xrpl_crypto::AccountPublicKey,
                    sk: &xrpl_crypto::AccountPrivateKey|
     -> Vec<u8> {
        tx.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
            .unwrap();
        sign_transaction(&mut tx, pk.as_public_key(), sk.as_secret_key()).unwrap();
        serialize(&tx).unwrap()
    };

    let make_xrp_payment = |src_id: AccountId, dst_id: AccountId, drops: u64, seq: u32| {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, src_id).unwrap();
        tx.set_account(sf::DESTINATION, dst_id).unwrap();
        tx.set_amount(sf::AMOUNT, xrpl_codec::STAmount::xrp(drops).unwrap())
            .unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx
    };

    let make_mgr = |dir: &Path| {
        let ini = format!(
            "[node_db]\ntype = bonneville\npath = {}/nodes\n[database_path]\n{}/db\n",
            dir.display(),
            dir.display()
        );
        let mut cfg = ValidatorConfig::from_ini_str(&ini, dir).unwrap();
        cfg.start_fresh = true;
        cfg.standalone = true;
        LedgerManager::open_or_init(&cfg).unwrap()
    };

    // --- Part A: Cold vs Warm VerifiedSigCache scaling up to 5,000 txs ---
    for n_txs in [500usize, 1000, 2000, 5000] {
        let dir_seq = temp_dir(&format!("deep_s_{n_txs}"));
        let dir_cold = temp_dir(&format!("deep_c_{n_txs}"));
        let dir_warm = temp_dir(&format!("deep_w_{n_txs}"));
        let mut mgr_seq = make_mgr(&dir_seq);
        let mut mgr_cold = make_mgr(&dir_cold);
        let mut mgr_warm = make_mgr(&dir_warm);

        let senders: Vec<_> = (0..n_txs)
            .map(|i| {
                Seed::from_passphrase(&format!("deep_{n_txs}_s_{i}"))
                    .derive_account_keypair(KeyType::Secp256k1)
                    .unwrap()
            })
            .collect();
        let receivers: Vec<AccountId> = (0..n_txs)
            .map(|i| {
                Seed::from_passphrase(&format!("deep_{n_txs}_r_{i}"))
                    .derive_account_keypair(KeyType::Secp256k1)
                    .unwrap()
                    .0
                    .account_id()
            })
            .collect();

        let mut parent = mgr_seq.lcl_snapshot().unwrap().header;
        let mut gen_seq = 1u32;
        let mut close_t = 100u32;
        for chunk in senders.chunks(500) {
            let mut fset = TxSet::new();
            for (pk, _) in chunk {
                let tx = make_xrp_payment(gen_id, pk.account_id(), 100_000_000, gen_seq);
                fset.insert_raw(sign_raw(tx, &gen_pk, &gen_sk)).unwrap();
                gen_seq += 1;
            }
            let freq = CloseLedgerRequest {
                parent_header: parent.clone(),
                ordered_txs: canonical_tx_order(&fset).unwrap(),
                tx_set: fset,
                close_time: close_t,
                close_time_agreed: true,
                close_time_resolution: 10,
                consensus_fail: false,
            };
            close_t += 10;
            let h1 = mgr_seq.close_ledger(&freq).unwrap();
            let h2 = mgr_cold.close_ledger(&freq).unwrap();
            let h3 = mgr_warm.close_ledger(&freq).unwrap();
            assert_eq!(h1.hash, h2.hash);
            assert_eq!(h1.hash, h3.hash);
            parent = h1;
        }

        let snap = mgr_seq.flat_snapshot_for(&parent).unwrap();
        let mut tx_set = TxSet::new();
        for i in 0..n_txs {
            let (pk, sk) = &senders[i];
            let raw = snap
                .get(&Keylet::account(&pk.account_id()).key.0)
                .unwrap()
                .unwrap();
            let seq = STObject::from_bytes(&raw)
                .unwrap()
                .get_u32(&sf::SEQUENCE)
                .unwrap();
            let tx = make_xrp_payment(pk.account_id(), receivers[i], 20_000_000, seq);
            tx_set.insert_raw(sign_raw(tx, pk, sk)).unwrap();
        }
        let ordered = canonical_tx_order(&tx_set).unwrap();

        // Pre-populate VerifiedSigCache on mgr_warm (simulating P2P/RPC ingest prior to close).
        let warm_rules = mgr_warm.rules_for_header(&parent).unwrap();
        for otx in &ordered {
            mgr_warm.record_verified_sig(otx.tx_id, &warm_rules);
        }

        let req = CloseLedgerRequest {
            parent_header: parent,
            tx_set,
            ordered_txs: ordered,
            close_time: close_t,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };

        let t_seq = Instant::now();
        let (r_seq, _) = mgr_seq
            .close_ledger_deferred_with_mode(&req, false)
            .unwrap();
        let seq_ms = t_seq.elapsed().as_secs_f64() * 1000.0;

        let t_cold = Instant::now();
        let (r_cold, _) = mgr_cold
            .close_ledger_deferred_with_mode(&req, true)
            .unwrap();
        let cold_ms = t_cold.elapsed().as_secs_f64() * 1000.0;
        let c_pre = mgr_cold
            .store_metrics
            .close_last_preverify_ms
            .load(Ordering::Relaxed);
        let c_exec = mgr_cold
            .store_metrics
            .close_last_tx_exec_ms
            .load(Ordering::Relaxed);
        let c_enc = mgr_cold
            .store_metrics
            .close_last_encode_ms
            .load(Ordering::Relaxed);
        let c_bonn = mgr_cold
            .store_metrics
            .bonneville_last_apply_ms
            .load(Ordering::Relaxed);

        let t_warm = Instant::now();
        let (r_warm, _) = mgr_warm
            .close_ledger_deferred_with_mode(&req, true)
            .unwrap();
        let warm_ms = t_warm.elapsed().as_secs_f64() * 1000.0;
        let w_pre = mgr_warm
            .store_metrics
            .close_last_preverify_ms
            .load(Ordering::Relaxed);
        let w_exec = mgr_warm
            .store_metrics
            .close_last_tx_exec_ms
            .load(Ordering::Relaxed);
        let w_enc = mgr_warm
            .store_metrics
            .close_last_encode_ms
            .load(Ordering::Relaxed);
        let w_bonn = mgr_warm
            .store_metrics
            .bonneville_last_apply_ms
            .load(Ordering::Relaxed);

        assert_eq!(r_seq.header.hash, r_cold.header.hash);
        assert_eq!(r_seq.header.hash, r_warm.header.hash);
        assert_eq!(r_warm.applied_txs.len(), n_txs);

        eprintln!(
            "DEEP_SCALE_JSON {{\"n_txs\":{n_txs},\"seq_ms\":{seq_ms:.2},\"seq_tps\":{:.0},\"cold_ms\":{cold_ms:.2},\"cold_tps\":{:.0},\"cold_pre\":{c_pre},\"cold_exec\":{c_exec},\"cold_enc\":{c_enc},\"cold_bonn\":{c_bonn},\"warm_ms\":{warm_ms:.2},\"warm_tps\":{:.0},\"warm_pre\":{w_pre},\"warm_exec\":{w_exec},\"warm_enc\":{w_enc},\"warm_bonn\":{w_bonn},\"cold_speedup\":{:.2},\"warm_speedup\":{:.2}}}",
            (n_txs as f64) / (seq_ms / 1000.0),
            (n_txs as f64) / (cold_ms / 1000.0),
            (n_txs as f64) / (warm_ms / 1000.0),
            seq_ms / cold_ms,
            seq_ms / warm_ms,
        );

        let _ = std::fs::remove_dir_all(dir_seq);
        let _ = std::fs::remove_dir_all(dir_cold);
        let _ = std::fs::remove_dir_all(dir_warm);
    }

    // --- Part B: Sustained 20-ledger soak (20 x 500 txs = 10,000 txs) with warm sig cache ---
    let dir_soak = temp_dir("deep_soak_20x500");
    let mut mgr = make_mgr(&dir_soak);
    const SOAK_ACCTS: usize = 500;
    const SOAK_LEDGERS: usize = 20;
    let senders: Vec<_> = (0..SOAK_ACCTS)
        .map(|i| {
            Seed::from_passphrase(&format!("soak_s_{i}"))
                .derive_account_keypair(KeyType::Secp256k1)
                .unwrap()
        })
        .collect();
    let receivers: Vec<AccountId> = (0..SOAK_ACCTS)
        .map(|i| {
            Seed::from_passphrase(&format!("soak_r_{i}"))
                .derive_account_keypair(KeyType::Secp256k1)
                .unwrap()
                .0
                .account_id()
        })
        .collect();
    let mut parent = mgr.lcl_snapshot().unwrap().header;
    let mut fset = TxSet::new();
    for (i, (pk, _)) in senders.iter().enumerate() {
        let tx = make_xrp_payment(gen_id, pk.account_id(), 500_000_000, (i + 1) as u32);
        fset.insert_raw(sign_raw(tx, &gen_pk, &gen_sk)).unwrap();
    }
    let freq = CloseLedgerRequest {
        parent_header: parent.clone(),
        ordered_txs: canonical_tx_order(&fset).unwrap(),
        tx_set: fset,
        close_time: 100,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };
    parent = mgr.close_ledger(&freq).unwrap();

    let snap = mgr.flat_snapshot_for(&parent).unwrap();
    let mut seqs: Vec<u32> = senders
        .iter()
        .map(|(pk, _)| {
            let raw = snap
                .get(&Keylet::account(&pk.account_id()).key.0)
                .unwrap()
                .unwrap();
            STObject::from_bytes(&raw)
                .unwrap()
                .get_u32(&sf::SEQUENCE)
                .unwrap()
        })
        .collect();

    let mut close_times_ms: Vec<f64> = Vec::with_capacity(SOAK_LEDGERS);
    let mut close_t = 110u32;
    for round in 0..SOAK_LEDGERS {
        let mut tx_set = TxSet::new();
        for i in 0..SOAK_ACCTS {
            let (pk, sk) = &senders[i];
            let dst = receivers[(i + round) % SOAK_ACCTS];
            let tx = make_xrp_payment(pk.account_id(), dst, 1_000_000, seqs[i]);
            tx_set.insert_raw(sign_raw(tx, pk, sk)).unwrap();
            seqs[i] += 1;
        }
        let ordered = canonical_tx_order(&tx_set).unwrap();
        let rules = mgr.rules_for_header(&parent).unwrap();
        for otx in &ordered {
            mgr.record_verified_sig(otx.tx_id, &rules);
        }
        let req = CloseLedgerRequest {
            parent_header: parent.clone(),
            tx_set,
            ordered_txs: ordered,
            close_time: close_t,
            close_time_agreed: true,
            close_time_resolution: 10,
            consensus_fail: false,
        };
        close_t += 10;
        let t0 = Instant::now();
        let (res, prepared) = mgr.close_ledger_deferred(&req).unwrap();
        let ms = t0.elapsed().as_secs_f64() * 1000.0;
        if let Some(job) = prepared {
            let p = job.persist().unwrap();
            mgr.mark_closed_persisted(p.hash).unwrap();
        }
        assert_eq!(res.applied_txs.len(), SOAK_ACCTS);
        close_times_ms.push(ms);
        parent = res.header;
    }

    close_times_ms.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let total_ms: f64 = close_times_ms.iter().sum();
    let p50 = close_times_ms[SOAK_LEDGERS / 2];
    let p95 = close_times_ms[(SOAK_LEDGERS * 95) / 100];
    let max_ms = *close_times_ms.last().unwrap();
    let sustained_tps = ((SOAK_ACCTS * SOAK_LEDGERS) as f64) / (total_ms / 1000.0);
    eprintln!(
        "DEEP_SOAK_JSON {{\"ledgers\":{SOAK_LEDGERS},\"txs_per_ledger\":{SOAK_ACCTS},\"total_txs\":{},\"p50_ms\":{p50:.2},\"p95_ms\":{p95:.2},\"max_ms\":{max_ms:.2},\"sustained_tps\":{sustained_tps:.0}}}",
        SOAK_ACCTS * SOAK_LEDGERS
    );
    let _ = std::fs::remove_dir_all(dir_soak);
}

#[test]
fn bonneville_pending_flat_persist_validated_pairs_and_tx_cache() {
    let dir = temp_dir("bonneville_pending_flat_persist");
    let ini = format!(
        "[node_db]\ntype = bonneville\npath = {}/nodes\n[database_path]\n{}/db\n",
        dir.display(),
        dir.display()
    );
    let mut cfg = ValidatorConfig::from_ini_str(&ini, &dir).unwrap();
    cfg.start_fresh = true;
    cfg.standalone = true;
    let mut mgr = LedgerManager::open_or_init(&cfg).unwrap();
    assert!(mgr.has_bonneville());

    let (gen_pk, gen_sk) = Seed::from_passphrase("masterpassphrase")
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();
    let gen_id = gen_pk.account_id();
    let dst_id = Seed::from_passphrase("bonneville_pending_dst")
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap()
        .0
        .account_id();

    let mut pay = STObject::new();
    pay.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
        .unwrap();
    pay.set_account(sf::ACCOUNT, gen_id).unwrap();
    pay.set_account(sf::DESTINATION, dst_id).unwrap();
    pay.set_amount(sf::AMOUNT, xrpl_codec::STAmount::xrp(50_000_000).unwrap())
        .unwrap();
    pay.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
        .unwrap();
    pay.set_u32(sf::SEQUENCE, 1).unwrap();
    pay.set_vl(sf::SIGNING_PUB_KEY, gen_pk.as_bytes().to_vec())
        .unwrap();
    sign_transaction(&mut pay, gen_pk.as_public_key(), gen_sk.as_secret_key()).unwrap();
    let raw_tx = serialize(&pay).unwrap();

    let mut tx_set = TxSet::new();
    tx_set.insert_raw(raw_tx).unwrap();
    let ordered = canonical_tx_order(&tx_set).unwrap();
    let tx_id = ordered[0].tx_id;
    let parent = mgr.get_header(&mgr.lcl().1).unwrap();
    let req = CloseLedgerRequest {
        parent_header: parent.clone(),
        tx_set,
        ordered_txs: ordered,
        close_time: parent.close_time + 10,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };

    // Close WITHOUT persisting PreparedLedgerStore (simulating in-flight async ledger-writer).
    let (closed, prepared) = mgr.close_ledger_deferred(&req).unwrap();
    assert!(prepared.is_some());
    let closed_hash = Hash256(closed.header.hash);
    let closed_seq = closed.header.ledger_seq;

    // Mark validated before async disk persistence finishes.
    let _ = mgr
        .mark_validated_deferred_io(closed_hash, closed_seq)
        .unwrap();

    // 1. pending_persist_validated_pairs must include the unpersisted Bonneville ledger.
    let pending = mgr.pending_persist_validated_pairs();
    assert!(
        pending
            .iter()
            .any(|(h, hdr, _)| *h == closed_hash && hdr.ledger_seq == closed_seq && hdr.validated),
        "pending_persist_validated_pairs must include validated pending_flat_persist Bonneville ledger"
    );

    // 2. Seeding RecentTxCache from get_cached_header_and_tx_map serves off-loop tx/account_tx
    //    even against an empty store (before disk persistence completes).
    let (hdr, tx_map) = mgr
        .get_cached_header_and_tx_map(&closed_hash)
        .expect("flat_tx_cache must have newly validated Bonneville ledger");
    assert!(hdr.validated);

    let cache = crate::rpc::history::RecentTxCache::default();
    cache.insert_if_absent(closed_hash, hdr, tx_map);
    let empty_store = xrpl_nodestore::MemoryNodeStore::new();
    let recent = vec![(closed_seq, closed_hash)];

    let tx_res = crate::rpc::history::tx_lookup_from_store(
        0,
        &empty_store,
        &recent,
        &cache,
        &serde_json::json!({ "transaction": tx_id.to_string() }),
    )
    .expect("off-loop tx must succeed from RecentTxCache before disk persist");
    assert_eq!(tx_res["status"], "success");
    assert_eq!(tx_res["ledger_index"], closed_seq);

    let acct_tx_res = crate::rpc::history::account_tx_from_store(
        0,
        &empty_store,
        &cache,
        &recent,
        &serde_json::json!({
            "account": gen_id.to_base58(),
            "ledger_index_min": closed_seq,
            "ledger_index_max": closed_seq
        }),
    )
    .expect("off-loop account_tx must succeed from RecentTxCache before disk persist");
    assert_eq!(acct_tx_res["transactions"].as_array().unwrap().len(), 1);

    let _ = std::fs::remove_dir_all(dir);
}

#[test]
fn block_stm_prefetch_extracts_batch_signers_and_inner_keys() {
    let acct = |label: &str| {
        Seed::from_passphrase(label)
            .derive_account_keypair(KeyType::Secp256k1)
            .unwrap()
            .0
            .account_id()
    };
    let outer = acct("batch_pf_outer");
    let signer = acct("batch_pf_signer");
    let dest = acct("batch_pf_dest");
    let issuer = acct("batch_pf_issuer");
    let usd = xrpl_codec::Currency::from_bytes([
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, b'U', b'S', b'D', 0, 0, 0, 0, 0,
    ]);

    let mut inner_pay = STObject::new();
    inner_pay
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
        .unwrap();
    inner_pay.set_account(sf::ACCOUNT, signer).unwrap();
    inner_pay.set_account(sf::DESTINATION, dest).unwrap();
    inner_pay
        .set_amount(
            sf::AMOUNT,
            xrpl_codec::STAmount::iou_from_u64(25, 0, false, usd, issuer).unwrap(),
        )
        .unwrap();

    let mut bs = STObject::new();
    bs.set_account(sf::ACCOUNT, signer).unwrap();
    bs.set_array(sf::SIGNERS, xrpl_codec::STArray::new())
        .unwrap();

    let mut batch = STObject::new();
    batch
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::Batch as u16)
        .unwrap();
    batch.set_account(sf::ACCOUNT, outer).unwrap();
    batch
        .set_array(
            sf::BATCH_SIGNERS,
            xrpl_codec::STArray(vec![(sf::BATCH_SIGNER, bs)]),
        )
        .unwrap();
    batch
        .set_array(
            sf::RAW_TRANSACTIONS,
            xrpl_codec::STArray(vec![(sf::RAW_TRANSACTION, inner_pay)]),
        )
        .unwrap();

    let keys = super::close::collect_block_stm_prefetch_keys([&batch]);
    let set: std::collections::HashSet<[u8; 32]> = keys.into_iter().collect();
    assert!(set.contains(&Keylet::account(&outer).key.0));
    assert!(set.contains(&Keylet::account(&signer).key.0));
    assert!(set.contains(&Keylet::signers(&signer).key.0));
    assert!(set.contains(&Keylet::account(&dest).key.0));
    assert!(set.contains(&Keylet::account(&issuer).key.0));
    assert!(set.contains(&Keylet::ripple_state(&signer, &issuer, &usd).key.0));
    assert!(set.contains(&Keylet::ripple_state(&dest, &issuer, &usd).key.0));
}

#[test]
fn block_stm_batch_parallel_matches_sequential_bit_for_bit() {
    use xrpl_codec::{batch_signing_bytes, STArray};
    use xrpl_tx_engine::flags::{
        TF_ALL_OR_NOTHING, TF_FULLY_CANONICAL_SIG, TF_INDEPENDENT, TF_INNER_BATCH_TXN, TF_ONLY_ONE,
        TF_UNTIL_FAILURE,
    };

    let dir_seq = temp_dir("block_stm_batch_seq");
    let dir_par = temp_dir("block_stm_batch_par");

    let make_mgr = |dir: &Path| {
        let ini = format!(
            "[node_db]\ntype = bonneville\npath = {}/nodes\n[database_path]\n{}/db\n[amendments]\n9F287AED3CDB50A7BD1ACEC24296A30C9B5230CCD136219317AC790E3B884377 BatchV1_1\n",
            dir.display(),
            dir.display()
        );
        let mut cfg = ValidatorConfig::from_ini_str(&ini, dir).unwrap();
        cfg.start_fresh = true;
        cfg.standalone = true;
        let mgr = LedgerManager::open_or_init(&cfg).unwrap();
        assert!(mgr.has_bonneville());
        mgr
    };

    let mut mgr_seq = make_mgr(&dir_seq);
    let mut mgr_par = make_mgr(&dir_par);

    let (gen_pk, gen_sk) = Seed::from_passphrase("masterpassphrase")
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();
    let gen_id = gen_pk.account_id();

    let sign_raw = |mut tx: STObject,
                    pk: &xrpl_crypto::AccountPublicKey,
                    sk: &xrpl_crypto::AccountPrivateKey|
     -> (Hash256, Vec<u8>) {
        tx.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
            .unwrap();
        sign_transaction(&mut tx, pk.as_public_key(), sk.as_secret_key()).unwrap();
        let raw = serialize(&tx).unwrap();
        let id = transaction_id(&tx).unwrap();
        (id, raw)
    };

    let make_payment = |src_id: AccountId, dst_id: AccountId, drops: u64, seq: u32| {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, src_id).unwrap();
        tx.set_account(sf::DESTINATION, dst_id).unwrap();
        tx.set_amount(sf::AMOUNT, xrpl_codec::STAmount::xrp(drops).unwrap())
            .unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx
    };

    let make_inner_pay = |src_id: AccountId, dst_id: AccountId, drops: u64, seq: u32| {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        tx.set_u32(sf::FLAGS, TF_INNER_BATCH_TXN).unwrap();
        tx.set_account(sf::ACCOUNT, src_id).unwrap();
        tx.set_account(sf::DESTINATION, dst_id).unwrap();
        tx.set_amount(sf::AMOUNT, xrpl_codec::STAmount::xrp(drops).unwrap())
            .unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(0).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
        tx
    };

    let make_batch = |outer_pk: &xrpl_crypto::AccountPublicKey,
                      outer_sk: &xrpl_crypto::AccountPrivateKey,
                      outer_seq: u32,
                      mode_flag: u32,
                      inners: Vec<STObject>,
                      extra_signers: &[(
        &xrpl_crypto::AccountPublicKey,
        &xrpl_crypto::AccountPrivateKey,
    )]|
     -> Vec<u8> {
        let outer_id = outer_pk.account_id();
        let flags = mode_flag | TF_FULLY_CANONICAL_SIG;
        let tx_ids: Vec<Hash256> = inners.iter().map(|i| transaction_id(i).unwrap()).collect();

        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Batch as u16)
            .unwrap();
        tx.set_u32(sf::FLAGS, flags).unwrap();
        tx.set_account(sf::ACCOUNT, outer_id).unwrap();
        tx.set_u32(sf::SEQUENCE, outer_seq).unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(200).unwrap())
            .unwrap();

        let mut raw_arr = STArray::new();
        for inner in inners {
            raw_arr.push(sf::RAW_TRANSACTION, inner).unwrap();
        }
        tx.set_array(sf::RAW_TRANSACTIONS, raw_arr).unwrap();

        if !extra_signers.is_empty() {
            let mut sorted: Vec<_> = extra_signers.to_vec();
            sorted.sort_by_key(|(pk, _)| pk.account_id());
            let batch_msg = batch_signing_bytes(&outer_id, outer_seq, flags, &tx_ids);
            let mut bs_arr = STArray::new();
            for (spk, ssk) in sorted {
                let sid = spk.account_id();
                let mut full = batch_msg.clone();
                full.extend_from_slice(sid.as_bytes());
                let sig = ssk
                    .as_secret_key()
                    .sign(spk.as_public_key(), &full)
                    .unwrap()
                    .into_bytes();
                let mut bs = STObject::new();
                bs.set_account(sf::ACCOUNT, sid).unwrap();
                bs.set_vl(sf::SIGNING_PUB_KEY, spk.as_bytes().to_vec())
                    .unwrap();
                bs.set_vl(sf::TXN_SIGNATURE, sig).unwrap();
                bs_arr.push(sf::BATCH_SIGNER, bs).unwrap();
            }
            tx.set_array(sf::BATCH_SIGNERS, bs_arr).unwrap();
        }

        sign_raw(tx, outer_pk, outer_sk).1
    };

    // Derive 36 outer accounts + 1 shared inner hub account (like Mainnet #109399849) + 4 recipients.
    let outers: Vec<_> = (0..36u32)
        .map(|i| {
            Seed::from_passphrase(&format!("batch_stm_outer_{i}"))
                .derive_account_keypair(KeyType::Ed25519)
                .unwrap()
        })
        .collect();
    let (hub_pk, hub_sk) = Seed::from_passphrase("batch_stm_shared_hub")
        .derive_account_keypair(KeyType::Ed25519)
        .unwrap();
    let hub_id = hub_pk.account_id();
    let sinks: Vec<AccountId> = (0..4u32)
        .map(|i| {
            Seed::from_passphrase(&format!("batch_stm_sink_{i}"))
                .derive_account_keypair(KeyType::Ed25519)
                .unwrap()
                .0
                .account_id()
        })
        .collect();

    // Ledger 2: fund all outer accounts, hub, and sinks.
    let mut fund_set = TxSet::new();
    let mut gen_seq = 1u32;
    for (pk, _) in &outers {
        let (_, raw) = sign_raw(
            make_payment(gen_id, pk.account_id(), 50_000_000, gen_seq),
            &gen_pk,
            &gen_sk,
        );
        fund_set.insert_raw(raw).unwrap();
        gen_seq += 1;
    }
    let (_, raw) = sign_raw(
        make_payment(gen_id, hub_id, 50_000_000, gen_seq),
        &gen_pk,
        &gen_sk,
    );
    fund_set.insert_raw(raw).unwrap();
    gen_seq += 1;
    for sink in &sinks {
        let (_, raw) = sign_raw(
            make_payment(gen_id, *sink, 20_000_000, gen_seq),
            &gen_pk,
            &gen_sk,
        );
        fund_set.insert_raw(raw).unwrap();
        gen_seq += 1;
    }
    let fund_ordered = canonical_tx_order(&fund_set).unwrap();
    let l1_hdr = mgr_seq.lcl_snapshot().unwrap().header;
    let fund_req = CloseLedgerRequest {
        parent_header: l1_hdr,
        tx_set: fund_set,
        ordered_txs: fund_ordered,
        close_time: 100,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };
    let l2_seq = mgr_seq.close_ledger(&fund_req).unwrap();
    let l2_par = mgr_par.close_ledger(&fund_req).unwrap();
    assert_eq!(l2_seq.hash, l2_par.hash);

    // Ledger 3: mixed Batch + Payment workload modeled after Mainnet #109399849:
    // - 20 outer accounts submitting tfAllOrNothing Batches with shared inner `hub` (BatchSigner):
    //   * index 7 succeeds (both inner txs valid -> modifies `hub`, invalidating later readers)
    //   * remaining 19 fail leg 2 (insufficient balance) and roll back to outer fee+seq only
    // - 8 outer accounts executing succeeding multi-inner Batches across all 4 modes
    //   (tfAllOrNothing, tfOnlyOne, tfUntilFailure, tfIndependent)
    // - 8 regular Payments interleaved
    let mut tx_set = TxSet::new();
    for i in 0..20usize {
        let (opk, osk) = &outers[i];
        let leg2_drops = if i == 7 { 500_000 } else { 90_000_000 }; // > hub balance -> tecUNFUNDED_PAYMENT
        let raw = make_batch(
            opk,
            osk,
            2,
            TF_ALL_OR_NOTHING,
            vec![
                make_inner_pay(hub_id, sinks[i % 4], 100_000 + i as u64, 2),
                make_inner_pay(hub_id, sinks[(i + 1) % 4], leg2_drops, 3),
            ],
            &[(&hub_pk, &hub_sk)],
        );
        tx_set.insert_raw(raw).unwrap();
    }

    let modes = [
        TF_ALL_OR_NOTHING,
        TF_ONLY_ONE,
        TF_UNTIL_FAILURE,
        TF_INDEPENDENT,
    ];
    for i in 0..8usize {
        let (opk, osk) = &outers[20 + i];
        let oid = opk.account_id();
        let mode = modes[i % modes.len()];
        let leg1_drops = if mode == TF_ONLY_ONE || mode == TF_INDEPENDENT {
            90_000_000 // fails leg 1 so leg 2 runs
        } else {
            250_000
        };
        let leg2_drops = if mode == TF_UNTIL_FAILURE {
            90_000_000 // leg 1 commits, leg 2 fails
        } else {
            300_000
        };
        let raw = make_batch(
            opk,
            osk,
            2,
            mode,
            vec![
                make_inner_pay(oid, sinks[i % 4], leg1_drops, 3),
                make_inner_pay(oid, sinks[(i + 1) % 4], leg2_drops, 4),
            ],
            &[],
        );
        tx_set.insert_raw(raw).unwrap();
    }

    for i in 0..8usize {
        let (opk, osk) = &outers[28 + i];
        let (_, raw) = sign_raw(
            make_payment(opk.account_id(), sinks[i % 4], 150_000 + i as u64, 2),
            opk,
            osk,
        );
        tx_set.insert_raw(raw).unwrap();
    }

    let ordered_txs = canonical_tx_order(&tx_set).unwrap();
    assert_eq!(ordered_txs.len(), 36);

    let req = CloseLedgerRequest {
        parent_header: l2_seq.clone(),
        tx_set,
        ordered_txs,
        close_time: 110,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };

    let (res_seq, prep_seq) = mgr_seq
        .close_ledger_deferred_with_mode(&req, false)
        .unwrap();
    let (res_par, prep_par) = mgr_par.close_ledger_deferred_with_mode(&req, true).unwrap();

    assert_eq!(res_seq.applied_txs.len(), 36);
    assert_eq!(res_par.header.hash, res_seq.header.hash);
    assert_eq!(res_par.header.account_hash, res_seq.header.account_hash);
    assert_eq!(res_par.header.tx_hash, res_seq.header.tx_hash);
    assert_eq!(res_par.header.drops, res_seq.header.drops);
    assert_eq!(res_par.applied_txs, res_seq.applied_txs);
    assert_eq!(res_par.failed_txs, res_seq.failed_txs);
    assert_eq!(res_par.retried_txs, res_seq.retried_txs);

    // Every outer + committed inner transaction (and its TransactionIndex / TxMeta) must match bit-for-bit!
    let tx_map_seq = prep_seq.expect("seq prepared").tx_map;
    let tx_map_par = prep_par.expect("par prepared").tx_map;
    let leaves_seq: Vec<([u8; 32], Vec<u8>)> =
        tx_map_seq.iter().map(|(k, v)| (*k, v.to_vec())).collect();
    let leaves_par: Vec<([u8; 32], Vec<u8>)> =
        tx_map_par.iter().map(|(k, v)| (*k, v.to_vec())).collect();
    assert!(
        leaves_seq.len() > res_seq.applied_txs.len(),
        "expected committed inner batch transactions in tx_map (leaves={}, outer={})",
        leaves_seq.len(),
        res_seq.applied_txs.len()
    );
    assert_eq!(leaves_par, leaves_seq);

    let _ = std::fs::remove_dir_all(dir_seq);
    let _ = std::fs::remove_dir_all(dir_par);
}

#[test]
fn block_stm_oversized_tx_and_duplicate_inner_batch_matches_sequential() {
    use xrpl_codec::{batch_signing_bytes, STArray};
    use xrpl_tx_engine::flags::{TF_ALL_OR_NOTHING, TF_FULLY_CANONICAL_SIG, TF_INNER_BATCH_TXN};

    let dir_seq = temp_dir("block_stm_c1_seq");
    let dir_par = temp_dir("block_stm_c1_par");

    let make_mgr = |dir: &Path| {
        let ini = format!(
            "[node_db]\ntype = bonneville\npath = {}/nodes\n[database_path]\n{}/db\n[amendments]\n9F287AED3CDB50A7BD1ACEC24296A30C9B5230CCD136219317AC790E3B884377 BatchV1_1\n",
            dir.display(),
            dir.display()
        );
        let mut cfg = ValidatorConfig::from_ini_str(&ini, dir).unwrap();
        cfg.start_fresh = true;
        cfg.standalone = true;
        LedgerManager::open_or_init(&cfg).unwrap()
    };

    let mut mgr_seq = make_mgr(&dir_seq);
    let mut mgr_par = make_mgr(&dir_par);

    let (gen_pk, gen_sk) = Seed::from_passphrase("masterpassphrase")
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();
    let gen_id = gen_pk.account_id();

    let sign_raw = |mut tx: STObject,
                    pk: &xrpl_crypto::AccountPublicKey,
                    sk: &xrpl_crypto::AccountPrivateKey|
     -> (Hash256, Vec<u8>) {
        tx.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
            .unwrap();
        sign_transaction(&mut tx, pk.as_public_key(), sk.as_secret_key()).unwrap();
        let raw = serialize(&tx).unwrap();
        let id = transaction_id(&tx).unwrap();
        (id, raw)
    };

    let make_payment = |src_id: AccountId, dst_id: AccountId, drops: u64, seq: u32| {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        tx.set_account(sf::ACCOUNT, src_id).unwrap();
        tx.set_account(sf::DESTINATION, dst_id).unwrap();
        tx.set_amount(sf::AMOUNT, xrpl_codec::STAmount::xrp(drops).unwrap())
            .unwrap();
        tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
            .unwrap();
        tx.set_u32(sf::SEQUENCE, seq).unwrap();
        tx
    };

    let accounts: Vec<_> = (0..18u32)
        .map(|i| {
            Seed::from_passphrase(&format!("c1_acct_{i}"))
                .derive_account_keypair(KeyType::Ed25519)
                .unwrap()
        })
        .collect();
    let (hub_pk, hub_sk) = Seed::from_passphrase("c1_shared_hub")
        .derive_account_keypair(KeyType::Ed25519)
        .unwrap();
    let hub_id = hub_pk.account_id();
    // Distinct destinations per Payment so conflict scheduling launches a full parallel wave
    // containing the oversized tx and Batches (wave_indices.len() >= 16 >= BLOCK_STM_MIN_WAVE_SIZE).
    let sinks: Vec<AccountId> = (0..18u32)
        .map(|i| {
            Seed::from_passphrase(&format!("c1_sink_{i}"))
                .derive_account_keypair(KeyType::Ed25519)
                .unwrap()
                .0
                .account_id()
        })
        .collect();
    let sink_id = sinks[0];

    // Ledger 2: fund accounts + hub + all sinks.
    let mut fund_set = TxSet::new();
    let mut gen_seq = 1u32;
    for (pk, _) in &accounts {
        let (_, raw) = sign_raw(
            make_payment(gen_id, pk.account_id(), 50_000_000, gen_seq),
            &gen_pk,
            &gen_sk,
        );
        fund_set.insert_raw(raw).unwrap();
        gen_seq += 1;
    }
    let (_, raw) = sign_raw(
        make_payment(gen_id, hub_id, 50_000_000, gen_seq),
        &gen_pk,
        &gen_sk,
    );
    fund_set.insert_raw(raw).unwrap();
    gen_seq += 1;
    for sink in &sinks {
        let (_, raw) = sign_raw(
            make_payment(gen_id, *sink, 20_000_000, gen_seq),
            &gen_pk,
            &gen_sk,
        );
        fund_set.insert_raw(raw).unwrap();
        gen_seq += 1;
    }

    let l1_hdr = mgr_seq.lcl_snapshot().unwrap().header;
    let fund_req = CloseLedgerRequest {
        parent_header: l1_hdr,
        tx_set: fund_set.clone(),
        ordered_txs: canonical_tx_order(&fund_set).unwrap(),
        close_time: 100,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };
    let l2_seq = mgr_seq.close_ledger(&fund_req).unwrap();
    let l2_par = mgr_par.close_ledger(&fund_req).unwrap();
    assert_eq!(l2_seq.hash, l2_par.hash);

    // Ledger 3: create 2 tickets on hub (ticket seqs 2, 3) so Ledger 4 can test ticketed inners.
    let mut tkt_tx = STObject::new();
    tkt_tx
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::TicketCreate as u16)
        .unwrap();
    tkt_tx.set_account(sf::ACCOUNT, hub_id).unwrap();
    tkt_tx.set_u32(sf::SEQUENCE, 2).unwrap();
    tkt_tx.set_u32(sf::TICKET_COUNT, 2).unwrap();
    tkt_tx
        .set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
        .unwrap();
    let (_, tkt_raw) = sign_raw(tkt_tx, &hub_pk, &hub_sk);
    let mut tkt_set = TxSet::new();
    tkt_set.insert_raw(tkt_raw).unwrap();
    let tkt_req = CloseLedgerRequest {
        parent_header: l2_seq,
        tx_set: tkt_set.clone(),
        ordered_txs: canonical_tx_order(&tkt_set).unwrap(),
        close_time: 110,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };
    let l3_seq = mgr_seq.close_ledger(&tkt_req).unwrap();
    let l3_par = mgr_par.close_ledger(&tkt_req).unwrap();
    assert_eq!(l3_seq.hash, l3_par.hash);

    // Ledger 4 (>= 16 txs so Block-STM runs):
    // 1. One oversized Payment (> MAX_VL_LEN = 918_744 bytes via two 470 KB memos) -> must fail
    //    per-tx with tefTOO_BIG instead of aborting the parallel ledger close (C1 regression).
    // 2. Two distinct outer Batches carrying the EXACT SAME ticketed inner transactions (shared
    //    inner tx_id -> duplicate inner collision + ticketed inner execution parity).
    // 3. 15 regular disjoint Payments.
    let mut tx_set = TxSet::new();

    let mut big_tx = make_payment(accounts[0].0.account_id(), sink_id, 100_000, 2);
    let mut m1 = STObject::new();
    m1.set_vl(sf::MEMO_DATA, vec![0x41u8; 470_000]).unwrap();
    let mut m2 = STObject::new();
    m2.set_vl(sf::MEMO_DATA, vec![0x42u8; 470_000]).unwrap();
    big_tx
        .set_array(sf::MEMOS, STArray(vec![(sf::MEMO, m1), (sf::MEMO, m2)]))
        .unwrap();
    let (big_id, big_raw) = sign_raw(big_tx, &accounts[0].0, &accounts[0].1);
    assert!(big_raw.len() > xrpl_codec::MAX_VL_LEN);
    tx_set.insert_raw(big_raw).unwrap();

    let make_ticket_inner = |ticket_seq: u32, drops: u64| {
        let mut inner = STObject::new();
        inner
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        inner.set_u32(sf::FLAGS, TF_INNER_BATCH_TXN).unwrap();
        inner.set_account(sf::ACCOUNT, hub_id).unwrap();
        inner.set_account(sf::DESTINATION, sink_id).unwrap();
        inner
            .set_amount(sf::AMOUNT, xrpl_codec::STAmount::xrp(drops).unwrap())
            .unwrap();
        inner
            .set_amount(sf::FEE, xrpl_codec::STAmount::xrp(0).unwrap())
            .unwrap();
        inner.set_u32(sf::SEQUENCE, 0).unwrap();
        inner.set_u32(sf::TICKET_SEQUENCE, ticket_seq).unwrap();
        inner.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
        inner
    };
    let shared_i1 = make_ticket_inner(2, 111_000);
    let shared_i2 = make_ticket_inner(3, 222_000);
    let shared_ids = vec![
        transaction_id(&shared_i1).unwrap(),
        transaction_id(&shared_i2).unwrap(),
    ];
    for (opk, osk) in &accounts[1..=2] {
        let oid = opk.account_id();
        let flags = TF_ALL_OR_NOTHING | TF_FULLY_CANONICAL_SIG;
        let mut full = batch_signing_bytes(&oid, 2, flags, &shared_ids);
        full.extend_from_slice(hub_id.as_bytes());
        let b_sig = hub_sk
            .as_secret_key()
            .sign(hub_pk.as_public_key(), &full)
            .unwrap()
            .into_bytes();
        let mut bs = STObject::new();
        bs.set_account(sf::ACCOUNT, hub_id).unwrap();
        bs.set_vl(sf::SIGNING_PUB_KEY, hub_pk.as_bytes().to_vec())
            .unwrap();
        bs.set_vl(sf::TXN_SIGNATURE, b_sig).unwrap();

        let mut b = STObject::new();
        b.set_u16(sf::TRANSACTION_TYPE, TransactionType::Batch as u16)
            .unwrap();
        b.set_u32(sf::FLAGS, flags).unwrap();
        b.set_account(sf::ACCOUNT, oid).unwrap();
        b.set_u32(sf::SEQUENCE, 2).unwrap();
        b.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(200).unwrap())
            .unwrap();
        b.set_array(
            sf::RAW_TRANSACTIONS,
            STArray(vec![
                (sf::RAW_TRANSACTION, shared_i1.clone()),
                (sf::RAW_TRANSACTION, shared_i2.clone()),
            ]),
        )
        .unwrap();
        b.set_array(sf::BATCH_SIGNERS, STArray(vec![(sf::BATCH_SIGNER, bs)]))
            .unwrap();
        let (_, raw) = sign_raw(b, opk, osk);
        tx_set.insert_raw(raw).unwrap();
    }

    // Also include a Batch whose outer sig is valid (and pre-cached in `verified_sigs`,
    // simulating `node.rs` escalated-fee outer-only caching) but whose BatchSigner sig is
    // corrupted -> MUST still be rejected into `failed_txs` on both sequential and parallel close.
    let (bad_outer_pk, bad_outer_sk) = &accounts[3];
    let bad_outer_id = bad_outer_pk.account_id();
    let bad_i1 = make_ticket_inner(2, 111_000);
    let bad_i2 = make_ticket_inner(3, 333_000);
    let bad_flags = TF_ALL_OR_NOTHING | TF_FULLY_CANONICAL_SIG;
    let mut bad_bs = STObject::new();
    bad_bs.set_account(sf::ACCOUNT, hub_id).unwrap();
    bad_bs
        .set_vl(sf::SIGNING_PUB_KEY, hub_pk.as_bytes().to_vec())
        .unwrap();
    bad_bs.set_vl(sf::TXN_SIGNATURE, vec![0xde; 64]).unwrap();
    let mut bad_batch = STObject::new();
    bad_batch
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::Batch as u16)
        .unwrap();
    bad_batch.set_u32(sf::FLAGS, bad_flags).unwrap();
    bad_batch.set_account(sf::ACCOUNT, bad_outer_id).unwrap();
    bad_batch.set_u32(sf::SEQUENCE, 2).unwrap();
    bad_batch
        .set_amount(sf::FEE, xrpl_codec::STAmount::xrp(200).unwrap())
        .unwrap();
    bad_batch
        .set_array(
            sf::RAW_TRANSACTIONS,
            STArray(vec![
                (sf::RAW_TRANSACTION, bad_i1),
                (sf::RAW_TRANSACTION, bad_i2),
            ]),
        )
        .unwrap();
    bad_batch
        .set_array(sf::BATCH_SIGNERS, STArray(vec![(sf::BATCH_SIGNER, bad_bs)]))
        .unwrap();
    let (bad_batch_id, bad_batch_raw) = sign_raw(bad_batch, bad_outer_pk, bad_outer_sk);
    tx_set.insert_raw(bad_batch_raw).unwrap();

    // Poison verified_sigs on mgr_par with the outer-only-valid Batch before ledger close.
    let active_rules = mgr_par.rules();
    mgr_par.record_verified_sig(bad_batch_id, &active_rules);

    for (i, (pk, sk)) in accounts.iter().enumerate().skip(4) {
        let (_, raw) = sign_raw(
            make_payment(pk.account_id(), sinks[i], 50_000 + i as u64, 2),
            pk,
            sk,
        );
        tx_set.insert_raw(raw).unwrap();
    }

    let req = CloseLedgerRequest {
        parent_header: l3_seq,
        tx_set: tx_set.clone(),
        ordered_txs: canonical_tx_order(&tx_set).unwrap(),
        close_time: 120,
        close_time_agreed: true,
        close_time_resolution: 10,
        consensus_fail: false,
    };

    let (res_seq, prep_seq) = mgr_seq
        .close_ledger_deferred_with_mode(&req, false)
        .unwrap();
    let (res_par, prep_par) = mgr_par.close_ledger_deferred_with_mode(&req, true).unwrap();

    // Oversized tx and corrupted-BatchSigner tx (even when outer-sig cached) must both fail
    // into failed_txs without aborting ledger close or bypassing BatchSigners verification.
    assert!(res_seq.failed_txs.contains(&big_id));
    assert!(res_par.failed_txs.contains(&big_id));
    assert!(res_seq.failed_txs.contains(&bad_batch_id));
    assert!(res_par.failed_txs.contains(&bad_batch_id));
    assert_eq!(res_par.header.hash, res_seq.header.hash);
    assert_eq!(res_par.header.account_hash, res_seq.header.account_hash);
    assert_eq!(res_par.header.tx_hash, res_seq.header.tx_hash);
    assert_eq!(res_par.header.drops, res_seq.header.drops);
    assert_eq!(res_par.applied_txs, res_seq.applied_txs);
    assert_eq!(res_par.failed_txs, res_seq.failed_txs);
    assert_eq!(res_par.retried_txs, res_seq.retried_txs);

    let leaves_seq: Vec<([u8; 32], Vec<u8>)> = prep_seq
        .unwrap()
        .tx_map
        .iter()
        .map(|(k, v)| (*k, v.to_vec()))
        .collect();
    let leaves_par: Vec<([u8; 32], Vec<u8>)> = prep_par
        .unwrap()
        .tx_map
        .iter()
        .map(|(k, v)| (*k, v.to_vec()))
        .collect();
    assert_eq!(leaves_par, leaves_seq);

    let _ = std::fs::remove_dir_all(dir_seq);
    let _ = std::fs::remove_dir_all(dir_par);
}
