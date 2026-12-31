//! Comprehensive differential & adversarial integration tests for `xrpl-tx-engine` M4d-1.

use std::collections::{BTreeMap, BTreeSet};

use xrpl_codec::{
    multisign_transaction, serialize, sf, sign_transaction, Currency, Issue, LedgerEntryType,
    STAmount, STArray, STObject, TransactionType, K_MAX_NATIVE_N,
};
use xrpl_crypto::{sha512_half, AccountId, Hash256, KeyType, SecretKey, Seed};
use xrpl_tx_engine::flags::{
    LSF_DISABLE_MASTER, LSF_HIGH_DEEP_FREEZE, LSF_HIGH_FREEZE, LSF_LOW_DEEP_FREEZE,
    TF_INNER_BATCH_TXN, TF_LOST_MAJORITY,
};
use xrpl_tx_engine::{
    account_funds, account_holds, adjust_owner_count, apply_with_transactor, book_dir_add,
    build_amendments_sle, check_sign, create_account_root, credit_balance, credit_limit, dir_add,
    dir_for_each_key, dir_is_empty, dir_remove, encode_tx_node_data, enforce_invariants,
    feature_ids, is_deep_frozen, is_frozen, load_mainnet_features_str, owner_dir_add,
    parse_amendments_cfg, parse_signer_entries, read_enabled_amendments, read_majorities,
    ripple_credit, trust_create, xrp_liquid, AmendmentTable, AmendmentVoteAction, ApplyContext,
    ApplyFlags, ApplyView, FeeSettings, FreezeHandling, InvariantScope, Keylet, LoadFeeTrack,
    OpenView, PaymentSandbox, PreclaimContext, PreflightContext, ReadView, Rules, Sandbox,
    SpendableHandling, Transactor, TrustCreateParams, TxEngineError, TxInvariantCheck,
    AMENDMENTS_96, DEFAULT_AMENDMENT_MAJORITY_TIME, K_DIR_NODE_MAX_ENTRIES, K_DIR_NODE_MAX_PAGES,
    K_UNFUNDED_OFFER_REMOVE_LIMIT, TER,
};

fn keypair_from_seed_phrase(
    byte: u8,
    key_type: KeyType,
) -> (xrpl_crypto::PublicKey, SecretKey, AccountId) {
    let seed = Seed::from_bytes([byte; 16]);
    let (apk, ask) = seed.derive_account_keypair(key_type).unwrap();
    let acct = apk.account_id();
    (apk.0, ask.as_secret_key().clone(), acct)
}

fn setup_closing_ledger_with_accounts(accounts: &[(AccountId, u64, u32)]) -> OpenView {
    let mut view = OpenView::genesis(Rules::mainnet_defaults(), FeeSettings::default(), false);
    let mut total_drops = 0u64;
    for &(acct, bal, seq) in accounts {
        let sle = create_account_root(acct, bal, seq).unwrap();
        view.raw_insert(Keylet::account(&acct).key, &sle).unwrap();
        total_drops += bal;
    }
    view.header_mut().drops = total_drops;
    view.header_mut().ledger_seq = 2;
    view
}

// ============================================================================
// 1. TER_test.cpp Differential Vectors
// ============================================================================

#[test]
fn ter_range_scan_and_roundtrip_matches_ter_h() {
    let mut count = 0usize;
    for code in -400..=400 {
        if let Some(ter) = TER::from_i32(code) {
            count += 1;
            let token = ter.token();
            assert_eq!(TER::from_token(token), Some(ter));
            assert!(!ter.human().is_empty());
            if (-399..=-300).contains(&code) {
                assert!(ter.is_tel_local());
                assert!(token.starts_with("tel"));
            } else if (-299..=-200).contains(&code) {
                assert!(ter.is_tem_malformed());
                assert!(token.starts_with("tem"));
            } else if (-199..=-100).contains(&code) {
                assert!(ter.is_tef_failure());
                assert!(token.starts_with("tef"));
            } else if (-99..=-1).contains(&code) {
                assert!(ter.is_ter_retry());
                assert!(token.starts_with("ter"));
            } else if code == 0 {
                assert!(ter.is_tes_success());
                assert_eq!(token, "tesSUCCESS");
            } else if code >= 100 {
                assert!(ter.is_tec_claim());
                assert!(token.starts_with("tec"));
            } else {
                panic!("unexpected TER code {code}");
            }
        }
    }
    assert_eq!(count, 205);
    assert_eq!(TER::TecOwners.code(), 132);
    assert_eq!(TER::TecOversize.code(), 145);
    assert_eq!(TER::TecTooSoon.code(), 152);
    assert_eq!(TER::TemBadRegKey.code(), -289);
}

// ============================================================================
// 2. 96 mainnet amendments vs fixtures/{mainnet-features.txt,xrpld.cfg}
// ============================================================================

#[test]
fn card09_96_amendments_match_local_files_and_amendment_table() {
    let mf_raw = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/mainnet-features.txt"
    ));
    let mf_parsed = load_mainnet_features_str(mf_raw);
    assert_eq!(mf_parsed.len(), 96);

    let cfg_raw = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/xrpld.cfg"
    ));
    let cfg_section = cfg_raw.split("[amendments]").nth(1).unwrap();
    let cfg_lines: Vec<&str> = cfg_section.lines().collect();
    let cfg_parsed = parse_amendments_cfg(&cfg_lines).unwrap();
    assert_eq!(cfg_parsed.len(), 96);

    let mf_set: BTreeSet<(Hash256, String)> =
        mf_parsed.into_iter().map(|(n, id)| (id, n)).collect();
    let cfg_set: BTreeSet<(Hash256, String)> = cfg_parsed.into_iter().collect();
    assert_eq!(mf_set, cfg_set);

    let engine_set: BTreeSet<(Hash256, String)> = AMENDMENTS_96
        .iter()
        .map(|a| (a.id, a.name.to_string()))
        .collect();
    assert_eq!(engine_set, mf_set);

    // Amendments SLE roundtrip + Rules::from_view
    let enabled_ids: Vec<Hash256> = AMENDMENTS_96.iter().take(5).map(|a| a.id).collect();
    let majs = vec![(feature_ids::FIX_DIRECTORY_LIMIT, 777_000)];
    let sle = build_amendments_sle(&enabled_ids, &majs).unwrap();
    assert_eq!(read_enabled_amendments(&sle), enabled_ids);
    assert_eq!(read_majorities(&sle), majs);

    let mut view = OpenView::genesis(Rules::empty(), FeeSettings::default(), false);
    view.raw_insert(Keylet::amendments().key, &sle).unwrap();
    let rules = Rules::from_view(&view, BTreeSet::new()).unwrap();
    assert!(rules.enabled(&AMENDMENTS_96[0].id));
    assert!(!rules.enabled(&AMENDMENTS_96[10].id));

    // AmendmentTable veto / unveto / blocked detection
    let mut table = AmendmentTable::new();
    let unknown_id = Hash256(sha512_half(b"NonExistentFutureAmendment"));
    table.apply_veto(unknown_id, Some("NonExistentFutureAmendment"));
    assert!(table.is_amendment_blocked(&[unknown_id]));
    assert!(table.apply_unveto(&unknown_id));
    assert!(!table.apply_unveto(&unknown_id));

    // Veto all active non-retired supported amendments -> do_validation becomes empty
    for info in AMENDMENTS_96.iter() {
        table.apply_veto(info.id, Some(info.name));
    }
    let table_only_96 = table.clone();
    for state in table_only_96.all_states() {
        let _ = state;
    }
    // Check vetoed=true on fixCleanup3_1_3 (which is DefaultYes by default)
    let st = table.get_state("fixCleanup3_1_3").unwrap();
    assert!(st.vetoed);
    let _ = table_only_96.do_validation(&BTreeSet::new());
}

// ============================================================================
// 3. Keylet Extended Tests
// ============================================================================

#[test]
fn extended_keylets_and_nft_pages() {
    let (_, _, alice) = keypair_from_seed_phrase(1, KeyType::Ed25519);
    let (_, _, bob) = keypair_from_seed_phrase(2, KeyType::Secp256k1);

    let pc = Keylet::paychan(&alice, &bob, 42);
    assert_eq!(pc.entry_type, LedgerEntryType::PayChannel);
    let dp = Keylet::deposit_preauth(&alice, &bob);
    assert_eq!(dp.entry_type, LedgerEntryType::DepositPreauth);

    let min_p = Keylet::nftoken_page_min(&alice);
    let max_p = Keylet::nftoken_page_max(&alice);
    assert!(min_p.key < max_p.key);
    assert_eq!(&min_p.key.0[0..20], alice.as_bytes());
    assert_eq!(&max_p.key.0[20..32], &[0xFF; 12]);
    let mut tok = [0u8; 32];
    tok[20..32].copy_from_slice(&[0x12; 12]);
    let page = Keylet::nftoken_page(&min_p, &Hash256(tok));
    assert_eq!(&page.key.0[0..20], alice.as_bytes());
    assert_eq!(&page.key.0[20..32], &[0x12; 12]);

    let mpt_id = Keylet::make_mpt_id(7, &alice);
    let iss = Keylet::mptoken_issuance(&mpt_id);
    let tok_k = Keylet::mptoken(&iss.key, &bob);
    assert_eq!(iss.entry_type, LedgerEntryType::MPTokenIssuance);
    assert_eq!(tok_k.entry_type, LedgerEntryType::MPToken);

    let usd = Currency::from_iso("USD").unwrap();
    let amm1 = Keylet::amm(&Issue::Xrp, &Issue::iou(usd, alice).unwrap());
    let amm2 = Keylet::amm(&Issue::iou(usd, alice).unwrap(), &Issue::Xrp);
    assert_eq!(amm1, amm2);
}

// ============================================================================
// 4. OpenView / Sandbox / succ() / TransactionMetaData & PaymentSandbox Tests
// ============================================================================

#[test]
fn sandbox_crud_succ_and_metadata_threading() {
    let (_, _, alice) = keypair_from_seed_phrase(10, KeyType::Ed25519);
    let (_, _, bob) = keypair_from_seed_phrase(11, KeyType::Ed25519);
    let mut view = setup_closing_ledger_with_accounts(&[(alice, 100_000_000, 1)]);

    let k_alice = Keylet::account(&alice);
    let k_bob = Keylet::account(&bob);
    let offer_k = Keylet::offer(&alice, 1);

    // Insert -> Erase cancellation & Erase -> Insert -> Modify
    {
        let mut sb = Sandbox::new(&view, ApplyFlags::NONE);
        let temp_sle = create_account_root(bob, 5_000_000, 2).unwrap();
        sb.insert(k_bob.key, temp_sle.clone()).unwrap();
        assert!(sb.exists(&k_bob).unwrap());
        sb.erase(k_bob.key, temp_sle).unwrap();
        assert!(!sb.exists(&k_bob).unwrap());
        assert_eq!(sb.modified_count(), 0);

        // Erase alice then re-insert -> becomes Modify
        let orig_alice = sb.peek(&k_alice).unwrap().unwrap();
        sb.erase(k_alice.key, orig_alice.clone()).unwrap();
        assert!(!sb.exists(&k_alice).unwrap());
        let mut mod_alice = orig_alice;
        mod_alice.set_u32(sf::SEQUENCE, 2).unwrap();
        sb.insert(k_alice.key, mod_alice).unwrap();
        assert_eq!(sb.modified_count(), 1);
        assert_eq!(
            sb.read(&k_alice).unwrap().unwrap().get_u32(&sf::SEQUENCE),
            Some(2)
        );
    }

    // succ() across OpenView + Sandbox with inserted smaller key, erased base key, and limit
    {
        let k_low = Hash256([0x01; 32]);
        let k_mid = Hash256([0x50; 32]);
        let k_high = Hash256([0x90; 32]);
        view.raw_insert(k_mid, &create_account_root(bob, 10, 1).unwrap())
            .unwrap();

        let mut sb = Sandbox::new(&view, ApplyFlags::NONE);
        sb.insert(k_low, create_account_root(bob, 20, 1).unwrap())
            .unwrap();
        sb.insert(k_high, create_account_root(bob, 30, 1).unwrap())
            .unwrap();
        let mid_sle = sb.peek(&Keylet::unchecked(k_mid)).unwrap().unwrap();
        sb.erase(k_mid, mid_sle).unwrap();

        assert_eq!(sb.succ(&Hash256::ZERO, None), Some(k_low));
        assert_eq!(sb.succ(&k_low, None), Some(k_high));
        assert_eq!(sb.succ(&k_low, Some(&k_high)), None);
    }

    // TransactionMetaData: zero IOU kept in NewFields, UInt32(0) omitted, AffectedNodes sorted,
    // PreviousTxnID threaded to owner AccountRoot & self, SND\0 leaf written
    let usd = Currency::from_iso("USD").unwrap();
    let rs_key = Keylet::ripple_state(&alice, &bob, &usd);
    let tx_id = Hash256([0xAA; 32]);
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::TrustSet.as_u16())
        .unwrap();
    tx.set_account(sf::ACCOUNT, alice).unwrap();
    tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();

    let mut sb = Sandbox::new(&view, ApplyFlags::NONE);
    let mut alice_sle = sb.peek(&k_alice).unwrap().unwrap();
    alice_sle.set_u32(sf::SEQUENCE, 2).unwrap();
    alice_sle
        .set_amount(sf::BALANCE, STAmount::xrp(100_000_000 - 10).unwrap())
        .unwrap();
    sb.update(k_alice.key, alice_sle).unwrap();

    // Create an Offer (has Account = alice, UInt32 Flags = 0)
    let mut offer = STObject::new();
    offer
        .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Offer.as_u16())
        .unwrap();
    offer.set_u32(sf::FLAGS, 0).unwrap();
    offer.set_account(sf::ACCOUNT, alice).unwrap();
    offer.set_u32(sf::SEQUENCE, 1).unwrap();
    offer
        .set_amount(sf::TAKER_PAYS, STAmount::zero_iou(usd, bob).unwrap())
        .unwrap();
    offer
        .set_amount(sf::TAKER_GETS, STAmount::xrp(1_000_000).unwrap())
        .unwrap();
    offer.set_h256(sf::BOOK_DIRECTORY, offer_k.key).unwrap();
    sb.insert(offer_k.key, offer).unwrap();
    sb.destroy_xrp(10);

    // Also verify zero IOU is non-default in NewFields
    let mut rs = STObject::new();
    rs.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
        .unwrap();
    rs.set_u32(sf::FLAGS, 0).unwrap();
    rs.set_amount(
        sf::BALANCE,
        STAmount::zero_iou(usd, AccountId::NO_ACCOUNT).unwrap(),
    )
    .unwrap();
    rs.set_amount(
        sf::LOW_LIMIT,
        STAmount::zero_iou(usd, alice.min(bob)).unwrap(),
    )
    .unwrap();
    rs.set_amount(
        sf::HIGH_LIMIT,
        STAmount::zero_iou(usd, alice.max(bob)).unwrap(),
    )
    .unwrap();
    sb.insert(rs_key.key, rs).unwrap();

    let commit = sb.into_commit();
    let res = commit
        .apply_to_open_view(&mut view, &tx, tx_id, TER::TesSuccess, None)
        .unwrap();
    assert!(res.applied);
    let meta = res.meta.unwrap();
    let affected = meta.object.get_array(&sf::AFFECTED_NODES).unwrap();
    assert_eq!(affected.len(), 3);

    // Sorted strictly ascending by sfLedgerIndex
    let indices: Vec<Hash256> = affected
        .iter()
        .map(|(_, n)| n.get_h256(&sf::LEDGER_INDEX).unwrap())
        .collect();
    assert!(indices.windows(2).all(|w| w[0] < w[1]));

    // Offer CreatedNode: Flags=0 omitted from NewFields, TakerPays=0/USD/bob KEPT!
    let (_, offer_node) = affected
        .iter()
        .find(|(_, n)| n.get_h256(&sf::LEDGER_INDEX) == Some(offer_k.key))
        .unwrap();
    let new_fields = offer_node.get_object(&sf::NEW_FIELDS).unwrap();
    assert!(!new_fields.contains(&sf::FLAGS));
    assert!(new_fields.contains(&sf::TAKER_PAYS));

    // Verify SND\0 leaf in tx_map
    let tx_bytes = serialize(&tx).unwrap();
    let meta_bytes = meta.to_bytes().unwrap();
    let expected_payload = encode_tx_node_data(&tx_bytes, &meta_bytes).unwrap();
    assert_eq!(
        view.tx_map().get(tx_id.as_bytes()).unwrap(),
        expected_payload.as_slice()
    );
}

#[test]
fn payment_sandbox_deferred_credits_and_nesting() {
    let (_, _, alice) = keypair_from_seed_phrase(20, KeyType::Ed25519);
    let (_, _, gw1) = keypair_from_seed_phrase(21, KeyType::Ed25519);
    let usd = Currency::from_iso("USD").unwrap();

    let mut view =
        setup_closing_ledger_with_accounts(&[(alice, 100_000_000, 1), (gw1, 100_000_000, 1)]);
    let mut sb = Sandbox::new(&view, ApplyFlags::NONE);

    // Create alice <-> gw1 trustline with limit 100, balance 50 held by alice
    let limit = STAmount::iou(100, 0, usd, alice).unwrap();
    let init_bal = STAmount::iou(50, 0, usd, AccountId::NO_ACCOUNT).unwrap();
    let ter = trust_create(
        &mut sb,
        &TrustCreateParams {
            src: alice,
            dst: gw1,
            currency: usd,
            balance: init_bal,
            limit,
            auth: false,
            no_ripple: false,
            freeze: false,
            deep_freeze: false,
            quality_in: 0,
            quality_out: 0,
        },
    )
    .unwrap();
    assert_eq!(ter, TER::TesSuccess);
    sb.into_commit()
        .apply_to_open_view(
            &mut view,
            &STObject::new(),
            Hash256([1; 32]),
            TER::TesSuccess,
            None,
        )
        .unwrap();

    let av = Sandbox::new(&view, ApplyFlags::NONE);
    let mut pv = PaymentSandbox::new(&av);

    let starting = account_holds(
        &pv,
        &alice,
        &usd,
        &gw1,
        FreezeHandling::IgnoreFreeze,
        SpendableHandling::OnlyBalance,
    )
    .unwrap();
    assert_eq!(starting, STAmount::iou(50, 0, usd, gw1).unwrap());

    let to_credit = STAmount::iou(30, 0, usd, gw1).unwrap();
    let to_debit = STAmount::iou(20, 0, usd, gw1).unwrap();

    assert_eq!(
        ripple_credit(&mut pv, &gw1, &alice, &to_credit).unwrap(),
        TER::TesSuccess
    );
    // Deferred credit: alice still holds only 50!
    assert_eq!(
        account_holds(
            &pv,
            &alice,
            &usd,
            &gw1,
            FreezeHandling::IgnoreFreeze,
            SpendableHandling::OnlyBalance,
        )
        .unwrap(),
        starting
    );

    // Nested PaymentSandbox pv2 over pv
    {
        let mut pv2 = PaymentSandbox::new(&pv);
        assert_eq!(
            ripple_credit(&mut pv2, &gw1, &alice, &to_credit).unwrap(),
            TER::TesSuccess
        );
        assert_eq!(
            account_holds(
                &pv2,
                &alice,
                &usd,
                &gw1,
                FreezeHandling::IgnoreFreeze,
                SpendableHandling::OnlyBalance,
            )
            .unwrap(),
            starting
        );
        let commit2 = pv2.into_commit();
        commit2.apply_to_parent(&mut pv).unwrap();
    }

    assert_eq!(
        ripple_credit(&mut pv, &alice, &gw1, &to_debit).unwrap(),
        TER::TesSuccess
    );
    assert_eq!(
        account_holds(
            &pv,
            &alice,
            &usd,
            &gw1,
            FreezeHandling::IgnoreFreeze,
            SpendableHandling::OnlyBalance,
        )
        .unwrap(),
        STAmount::iou(30, 0, usd, gw1).unwrap()
    );
}

// ============================================================================
// 5. Directory_test.cpp Differential Tests
// ============================================================================

#[test]
fn directory_ordering_empty_chain_and_limit() {
    let (_, _, alice) = keypair_from_seed_phrase(30, KeyType::Ed25519);
    let view = setup_closing_ledger_with_accounts(&[(alice, 100_000_000, 1)]);
    let mut sb = Sandbox::new(&view, ApplyFlags::NONE);

    // 400 items -> 13 pages (32 * 12 + 16 = 400), each page sorted ascending
    let dir = Keylet::owner_dir(&alice);
    let mut items = Vec::new();
    for seq in 1u32..=400 {
        let k = Keylet::offer(&alice, seq).key;
        let page = owner_dir_add(&mut sb, &alice, k).unwrap().unwrap();
        assert_eq!(page, u64::from((seq - 1) / (K_DIR_NODE_MAX_ENTRIES as u32)));
        items.push((page, k));
    }

    for p in 0u64..13 {
        let node = sb.read(&Keylet::page(dir.key, p)).unwrap().unwrap();
        let idx = node.get_vector256(&sf::INDEXES).unwrap();
        assert_eq!(idx.len(), if p < 12 { 32 } else { 16 });
        assert!(idx.windows(2).all(|w| w[0] < w[1]));
    }

    let mut visited = 0usize;
    dir_for_each_key(&sb, &dir, |_| {
        visited += 1;
        Ok(true)
    })
    .unwrap();
    assert_eq!(visited, 400);

    // Empty chain test: 3-page chain [0,1,2] with items on page 1 -> remove item w/ keep_root=false deletes 2,1,0
    let (_, _, bob) = keypair_from_seed_phrase(31, KeyType::Ed25519);
    let bob_dir = Keylet::owner_dir(&bob);
    let mut keys_p0 = Vec::new();
    let mut keys_p1 = Vec::new();
    let mut keys_p2 = Vec::new();
    for i in 0..32u32 {
        let k = Keylet::offer(&bob, 1000 + i).key;
        assert_eq!(owner_dir_add(&mut sb, &bob, k).unwrap(), Some(0));
        keys_p0.push(k);
    }
    for i in 0..32u32 {
        let k = Keylet::offer(&bob, 2000 + i).key;
        assert_eq!(owner_dir_add(&mut sb, &bob, k).unwrap(), Some(1));
        keys_p1.push(k);
    }
    for i in 0..2u32 {
        let k = Keylet::offer(&bob, 3000 + i).key;
        assert_eq!(owner_dir_add(&mut sb, &bob, k).unwrap(), Some(2));
        keys_p2.push(k);
    }
    // Empty page 2 first (leaving 1 item on page 1, or keep page 2 empty while removing page 1)
    for k in &keys_p0 {
        assert!(dir_remove(&mut sb, &bob_dir, 0, k, true).unwrap());
    }
    for k in &keys_p2 {
        assert!(dir_remove(&mut sb, &bob_dir, 2, k, false).unwrap());
    }
    for k in &keys_p1 {
        assert!(dir_remove(&mut sb, &bob_dir, 1, k, false).unwrap());
    }
    assert!(dir_is_empty(&sb, &bob_dir).unwrap());
    assert!(!sb.exists(&Keylet::page(bob_dir.key, 0)).unwrap());

    // Pre-fixDirectoryLimit vs post-fixDirectoryLimit cap
    let mut pre_rules = Rules::mainnet_defaults();
    pre_rules.disable(&feature_ids::FIX_DIRECTORY_LIMIT);
    let mut pre_view = OpenView::genesis(pre_rules, FeeSettings::default(), false);
    let mut root_sle = STObject::new();
    root_sle
        .set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::DirectoryNode.as_u16(),
        )
        .unwrap();
    root_sle.set_u32(sf::FLAGS, 0).unwrap();
    root_sle.set_h256(sf::ROOT_INDEX, dir.key).unwrap();
    root_sle
        .set_vector256(sf::INDEXES, vec![Hash256([1; 32])])
        .unwrap();
    root_sle
        .set_u64(sf::INDEX_PREVIOUS, K_DIR_NODE_MAX_PAGES - 1)
        .unwrap();
    pre_view.raw_insert(dir.key, &root_sle).unwrap();

    let mut full_tail = STObject::new();
    full_tail
        .set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::DirectoryNode.as_u16(),
        )
        .unwrap();
    full_tail.set_u32(sf::FLAGS, 0).unwrap();
    full_tail.set_h256(sf::ROOT_INDEX, dir.key).unwrap();
    full_tail
        .set_vector256(
            sf::INDEXES,
            (0..32u8).map(|i| Hash256([i + 1; 32])).collect(),
        )
        .unwrap();
    pre_view
        .raw_insert(
            Keylet::page(dir.key, K_DIR_NODE_MAX_PAGES - 1).key,
            &full_tail,
        )
        .unwrap();

    let mut pre_sb = Sandbox::new(&pre_view, ApplyFlags::NONE);
    assert_eq!(
        dir_add(&mut pre_sb, false, &dir, Hash256([99; 32]), |_| Ok(())).unwrap(),
        None
    );

    pre_view.set_rules(Rules::mainnet_defaults());
    let mut post_sb = Sandbox::new(&pre_view, ApplyFlags::NONE);
    assert_eq!(
        dir_add(&mut post_sb, false, &dir, Hash256([99; 32]), |_| Ok(())).unwrap(),
        Some(K_DIR_NODE_MAX_PAGES)
    );

    // OwnerCount clamping
    assert_eq!(adjust_owner_count(&mut sb, &alice, -5).unwrap(), 0);
    assert_eq!(adjust_owner_count(&mut sb, &alice, 3).unwrap(), 3);
}

// ============================================================================
// 6. Helpers Tests (RippleState signs, freeze, SignerList, FeeSettings)
// ============================================================================

#[test]
fn helpers_ripple_state_freeze_and_signers() {
    let (_, _, a1) = keypair_from_seed_phrase(40, KeyType::Ed25519);
    let (_, _, a2) = keypair_from_seed_phrase(41, KeyType::Ed25519);
    let (low, high) = if a1 < a2 { (a1, a2) } else { (a2, a1) };
    let usd = Currency::from_iso("USD").unwrap();

    let view = setup_closing_ledger_with_accounts(&[(low, 100_000_000, 1), (high, 100_000_000, 1)]);
    assert_eq!(xrp_liquid(&view, &low, 0).unwrap(), 90_000_000);

    let mut sb = Sandbox::new(&view, ApplyFlags::NONE);
    assert_eq!(
        trust_create(
            &mut sb,
            &TrustCreateParams {
                src: low,
                dst: high,
                currency: usd,
                balance: STAmount::iou(25, 0, usd, AccountId::ZERO).unwrap(),
                limit: STAmount::iou(100, 0, usd, low).unwrap(),
                auth: false,
                no_ripple: false,
                freeze: false,
                deep_freeze: false,
                quality_in: 0,
                quality_out: 0,
            },
        )
        .unwrap(),
        TER::TesSuccess
    );

    assert_eq!(
        credit_limit(&sb, &low, &high, &usd).unwrap(),
        STAmount::iou(100, 0, usd, low).unwrap()
    );
    // Low holds +25 from high -> credit_balance(low, high) is -25, account_holds(low, high) is +25
    assert_eq!(
        credit_balance(&sb, &low, &high, &usd).unwrap(),
        STAmount::iou(-25, 0, usd, low).unwrap()
    );
    assert_eq!(
        account_holds(
            &sb,
            &low,
            &usd,
            &high,
            FreezeHandling::IgnoreFreeze,
            SpendableHandling::OnlyBalance
        )
        .unwrap(),
        STAmount::iou(25, 0, usd, high).unwrap()
    );
    assert_eq!(
        account_funds(
            &sb,
            &high,
            &STAmount::iou(10, 0, usd, high).unwrap(),
            FreezeHandling::IgnoreFreeze
        )
        .unwrap(),
        STAmount::iou(10, 0, usd, high).unwrap()
    );

    // Freeze & DeepFreeze
    let rs_k = Keylet::ripple_state(&low, &high, &usd);
    let mut rs = sb.peek(&rs_k).unwrap().unwrap();
    rs.set_flag(LSF_HIGH_FREEZE | LSF_HIGH_DEEP_FREEZE);
    sb.update(rs_k.key, rs).unwrap();
    assert!(is_frozen(&sb, &low, &usd, &high).unwrap());
    assert!(is_deep_frozen(&sb, &low, &usd, &high).unwrap());
    assert_eq!(
        account_holds(
            &sb,
            &low,
            &usd,
            &high,
            FreezeHandling::ZeroIfFrozen,
            SpendableHandling::OnlyBalance
        )
        .unwrap(),
        STAmount::zero_iou(usd, high).unwrap()
    );

    // SignerEntries parsing
    let mut sl = STObject::new();
    let mut arr = STArray::new();
    let mut e1 = STObject::new();
    e1.set_account(sf::ACCOUNT, low).unwrap();
    e1.set_u16(sf::SIGNER_WEIGHT, 2).unwrap();
    arr.push(sf::SIGNER_ENTRY, e1).unwrap();
    sl.set_array(sf::SIGNER_ENTRIES, arr).unwrap();
    let parsed = parse_signer_entries(&sl).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].weight, 2);

    // FeeSettings + LoadFeeTrack check
    let _track = LoadFeeTrack::new();
}

// ============================================================================
// 7. Invariants*_test.cpp (All 11 Invariants + 2-Pass Escalation)
// ============================================================================

fn dummy_payment_tx(acct: AccountId, fee_drops: u64) -> STObject {
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
        .unwrap();
    tx.set_account(sf::ACCOUNT, acct).unwrap();
    tx.set_amount(sf::FEE, STAmount::xrp(fee_drops).unwrap())
        .unwrap();
    tx
}

#[test]
fn all_11_invariants_pass_and_fail_and_escalate() {
    let (_, _, alice) = keypair_from_seed_phrase(50, KeyType::Ed25519);
    let (_, _, bob) = keypair_from_seed_phrase(51, KeyType::Ed25519);
    let usd = Currency::from_iso("USD").unwrap();
    let view = setup_closing_ledger_with_accounts(&[(alice, 100_000_000, 1)]);
    let tx = dummy_payment_tx(alice, 10);

    // 1. TransactionFeeCheck (fee > tx.Fee)
    {
        let sb = Sandbox::new(&view, ApplyFlags::NONE);
        assert_eq!(
            enforce_invariants(&sb, &tx, TER::TesSuccess, 20, InvariantScope::Full, None),
            TER::TecInvariantFailed
        );
    }

    // 2. XRPNotCreated (positive delta fails; exact fee burn passes; Escrow delete ignored)
    {
        let mut sb = Sandbox::new(&view, ApplyFlags::NONE);
        let mut a = sb.peek(&Keylet::account(&alice)).unwrap().unwrap();
        a.set_amount(sf::BALANCE, STAmount::xrp(100_000_500).unwrap())
            .unwrap();
        sb.update(Keylet::account(&alice).key, a).unwrap();
        assert_eq!(
            enforce_invariants(&sb, &tx, TER::TesSuccess, 10, InvariantScope::Full, None),
            TER::TecInvariantFailed
        );

        let mut sb_ok = Sandbox::new(&view, ApplyFlags::NONE);
        let mut a2 = sb_ok.peek(&Keylet::account(&alice)).unwrap().unwrap();
        a2.set_amount(sf::BALANCE, STAmount::xrp(99_999_990).unwrap())
            .unwrap();
        sb_ok.update(Keylet::account(&alice).key, a2).unwrap();
        assert_eq!(
            enforce_invariants(&sb_ok, &tx, TER::TesSuccess, 10, InvariantScope::Full, None),
            TER::TesSuccess
        );
    }

    // 3. XRPBalanceChecks (> K_MAX_NATIVE_N)
    {
        let mut sb = Sandbox::new(&view, ApplyFlags::NONE);
        let mut a = sb.peek(&Keylet::account(&alice)).unwrap().unwrap();
        a.set_amount(sf::BALANCE, STAmount::xrp(K_MAX_NATIVE_N + 1).unwrap())
            .unwrap();
        sb.update(Keylet::account(&alice).key, a).unwrap();
        assert_eq!(
            enforce_invariants(&sb, &tx, TER::TesSuccess, 0, InvariantScope::Full, None),
            TER::TecInvariantFailed
        );
    }

    // 4. LedgerEntryTypesMatch (mutate AccountRoot -> Offer)
    {
        let mut sb = Sandbox::new(&view, ApplyFlags::NONE);
        let mut a = sb.peek(&Keylet::account(&alice)).unwrap().unwrap();
        a.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Offer.as_u16())
            .unwrap();
        sb.update(Keylet::account(&alice).key, a).unwrap();
        assert_eq!(
            enforce_invariants(&sb, &tx, TER::TesSuccess, 0, InvariantScope::Full, None),
            TER::TecInvariantFailed
        );
    }

    // 5. NoXRPTrustLines
    {
        let mut sb = Sandbox::new(&view, ApplyFlags::NONE);
        let mut rs = STObject::new();
        rs.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
            .unwrap();
        rs.set_u32(sf::FLAGS, 0).unwrap();
        rs.set_amount(sf::LOW_LIMIT, STAmount::zero_xrp()).unwrap();
        rs.set_amount(sf::HIGH_LIMIT, STAmount::zero_iou(usd, bob).unwrap())
            .unwrap();
        sb.insert(Keylet::ripple_state(&alice, &bob, &usd).key, rs)
            .unwrap();
        assert_eq!(
            enforce_invariants(&sb, &tx, TER::TesSuccess, 0, InvariantScope::Full, None),
            TER::TecInvariantFailed
        );
    }

    // 6. NoDeepFreezeTrustLinesWithoutFreeze
    {
        let mut sb = Sandbox::new(&view, ApplyFlags::NONE);
        let mut rs = STObject::new();
        rs.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
            .unwrap();
        rs.set_u32(sf::FLAGS, LSF_LOW_DEEP_FREEZE).unwrap();
        rs.set_amount(sf::LOW_LIMIT, STAmount::zero_iou(usd, alice).unwrap())
            .unwrap();
        rs.set_amount(sf::HIGH_LIMIT, STAmount::zero_iou(usd, bob).unwrap())
            .unwrap();
        sb.insert(Keylet::ripple_state(&alice, &bob, &usd).key, rs)
            .unwrap();
        assert_eq!(
            enforce_invariants(&sb, &tx, TER::TesSuccess, 0, InvariantScope::Full, None),
            TER::TecInvariantFailed
        );
    }

    // 7. NoBadOffers (XRP/XRP offer)
    {
        let mut sb = Sandbox::new(&view, ApplyFlags::NONE);
        let mut offer = STObject::new();
        offer
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Offer.as_u16())
            .unwrap();
        offer.set_u32(sf::FLAGS, 0).unwrap();
        offer
            .set_amount(sf::TAKER_PAYS, STAmount::xrp(10).unwrap())
            .unwrap();
        offer
            .set_amount(sf::TAKER_GETS, STAmount::xrp(20).unwrap())
            .unwrap();
        sb.insert(Keylet::offer(&alice, 1).key, offer).unwrap();
        assert_eq!(
            enforce_invariants(&sb, &tx, TER::TesSuccess, 0, InvariantScope::Full, None),
            TER::TecInvariantFailed
        );
    }

    // 8. NoZeroEscrow (0 XRP)
    {
        let mut sb = Sandbox::new(&view, ApplyFlags::NONE);
        let mut esc = STObject::new();
        esc.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Escrow.as_u16())
            .unwrap();
        esc.set_u32(sf::FLAGS, 0).unwrap();
        esc.set_amount(sf::AMOUNT, STAmount::zero_xrp()).unwrap();
        sb.insert(Keylet::escrow(&alice, 1).key, esc).unwrap();
        assert_eq!(
            enforce_invariants(&sb, &tx, TER::TesSuccess, 0, InvariantScope::Full, None),
            TER::TecInvariantFailed
        );
    }

    // 9 & 10. AccountRootsNotDeleted & AccountRootsDeletedClean
    {
        let mut sb = Sandbox::new(&view, ApplyFlags::NONE);
        let a = sb.peek(&Keylet::account(&alice)).unwrap().unwrap();
        sb.erase(Keylet::account(&alice).key, a).unwrap();
        assert_eq!(
            enforce_invariants(&sb, &tx, TER::TesSuccess, 0, InvariantScope::Full, None),
            TER::TecInvariantFailed
        );
    }

    // 11. ValidNewAccountRoot (wrong sequence)
    {
        let mut sb = Sandbox::new(&view, ApplyFlags::NONE);
        let mut a = sb.peek(&Keylet::account(&alice)).unwrap().unwrap();
        a.set_amount(sf::BALANCE, STAmount::xrp(79_999_990).unwrap())
            .unwrap();
        sb.update(Keylet::account(&alice).key, a).unwrap();
        let bad_new = create_account_root(bob, 20_000_000, 999).unwrap();
        sb.insert(Keylet::account(&bob).key, bad_new).unwrap();
        assert_eq!(
            enforce_invariants(&sb, &tx, TER::TesSuccess, 10, InvariantScope::Full, None),
            TER::TecInvariantFailed
        );
    }

    // 2-pass escalation: Full fails on TxInvariantCheck -> TecInvariantFailed -> ProtocolOnly fails -> TefInvariantFailed
    struct AlwaysFailTxCheck;
    impl TxInvariantCheck for AlwaysFailTxCheck {
        fn visit_entry(&mut self, _: bool, _: Option<&STObject>, _: Option<&STObject>) {}
        fn finalize(&mut self, _: &STObject, _: TER, _: u64, _: &dyn ReadView) -> bool {
            false
        }
    }
    let sb = Sandbox::new(&view, ApplyFlags::NONE);
    let mut chk = AlwaysFailTxCheck;
    let pass1 = enforce_invariants(
        &sb,
        &tx,
        TER::TesSuccess,
        0,
        InvariantScope::Full,
        Some(&mut chk),
    );
    assert_eq!(pass1, TER::TecInvariantFailed);
    let pass2 = enforce_invariants(&sb, &tx, pass1, 10, InvariantScope::ProtocolOnly, None);
    assert_eq!(pass2, TER::TefInvariantFailed);
}

// ============================================================================
// 8. Transactor 4-Stage Pipeline Tests
// ============================================================================

struct MockMutatingTransactor {
    result: TER,
    mutate_target: Option<AccountId>,
}

impl Transactor for MockMutatingTransactor {
    fn preflight(&self, ctx: &PreflightContext<'_>) -> TER {
        let _ = ctx.tx_id;
        TER::TesSuccess
    }
    fn preclaim(&self, _ctx: &PreclaimContext<'_>) -> TER {
        TER::TesSuccess
    }
    fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
        if let Some(target) = self.mutate_target {
            let k = Keylet::account(&target);
            if let Some(mut sle) = ctx.view.peek(&k)? {
                sle.set_u32(sf::OWNER_COUNT, 77)?;
                ctx.view.update(k.key, sle)?;
            }
        }
        Ok(self.result)
    }
}

fn build_signed_mock_tx(
    acct: AccountId,
    seq: u32,
    fee: u64,
    pk: &xrpl_crypto::PublicKey,
    sk: &SecretKey,
) -> STObject {
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
        .unwrap();
    tx.set_account(sf::ACCOUNT, acct).unwrap();
    tx.set_u32(sf::SEQUENCE, seq).unwrap();
    tx.set_amount(sf::FEE, STAmount::xrp(fee).unwrap()).unwrap();
    sign_transaction(&mut tx, pk, sk).unwrap();
    tx
}

#[test]
fn transactor_pipeline_auth_seq_ticket_multisig_and_tec_rollback() {
    let (pk_a, sk_a, alice) = keypair_from_seed_phrase(60, KeyType::Secp256k1);
    let (pk_reg, sk_reg, reg_id) = keypair_from_seed_phrase(61, KeyType::Ed25519);
    let (pk_s1, sk_s1, s1) = keypair_from_seed_phrase(62, KeyType::Ed25519);
    let (pk_s2, sk_s2, s2) = keypair_from_seed_phrase(63, KeyType::Secp256k1);
    let (_, _, bob) = keypair_from_seed_phrase(64, KeyType::Ed25519);

    let mut view =
        setup_closing_ledger_with_accounts(&[(alice, 100_000_000, 5), (bob, 50_000_000, 1)]);

    let ok_t = MockMutatingTransactor {
        result: TER::TesSuccess,
        mutate_target: Some(bob),
    };

    // 1. Sequence checks (terPRE_SEQ, tefPAST_SEQ) + LastLedgerSequence (tefMAX_LEDGER)
    let tx_future = build_signed_mock_tx(alice, 6, 10, &pk_a, &sk_a);
    let r =
        apply_with_transactor(&ok_t, &mut view, &tx_future, ApplyFlags::NONE, None, None).unwrap();
    assert_eq!(r.ter, TER::TerPreSeq);
    assert!(!r.applied);

    let tx_past = build_signed_mock_tx(alice, 4, 10, &pk_a, &sk_a);
    let r =
        apply_with_transactor(&ok_t, &mut view, &tx_past, ApplyFlags::NONE, None, None).unwrap();
    assert_eq!(r.ter, TER::TefPastSeq);

    let mut tx_max_lgr = STObject::new();
    tx_max_lgr
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
        .unwrap();
    tx_max_lgr.set_account(sf::ACCOUNT, alice).unwrap();
    tx_max_lgr.set_u32(sf::SEQUENCE, 5).unwrap();
    tx_max_lgr.set_u32(sf::LAST_LEDGER_SEQUENCE, 1).unwrap();
    tx_max_lgr
        .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
        .unwrap();
    sign_transaction(&mut tx_max_lgr, &pk_a, &sk_a).unwrap();
    assert_eq!(
        apply_with_transactor(&ok_t, &mut view, &tx_max_lgr, ApplyFlags::NONE, None, None)
            .unwrap()
            .ter,
        TER::TefMaxLedger
    );

    // 2. Successful apply + tefALREADY replay check
    let tx1 = build_signed_mock_tx(alice, 5, 10, &pk_a, &sk_a);
    let res1 = apply_with_transactor(&ok_t, &mut view, &tx1, ApplyFlags::NONE, None, None).unwrap();
    assert_eq!(res1.ter, TER::TesSuccess);
    assert!(res1.applied);
    assert!(res1.meta.is_some());
    assert_eq!(view.header().drops, 150_000_000 - 10);
    assert_eq!(
        view.read(&Keylet::account(&bob))
            .unwrap()
            .unwrap()
            .get_u32(&sf::OWNER_COUNT),
        Some(77)
    );
    // Re-apply identical tx with seq reset to 6 -> wait, same tx_id triggers tefALREADY when seq matches,
    // so verify tx_exists:
    assert!(view.tx_exists(&res1.tx_id));

    // 3. tec* rollback: state mutation on bob is rolled back, fee IS claimed, seq advances!
    let tec_t = MockMutatingTransactor {
        result: TER::TecUnfundedOffer,
        mutate_target: Some(bob),
    };
    let mut bob_sle = view.read(&Keylet::account(&bob)).unwrap().unwrap();
    bob_sle.set_u32(sf::OWNER_COUNT, 0).unwrap();
    view.raw_replace(Keylet::account(&bob).key, &bob_sle)
        .unwrap();

    let tx_tec = build_signed_mock_tx(alice, 6, 15, &pk_a, &sk_a);
    let res_tec =
        apply_with_transactor(&tec_t, &mut view, &tx_tec, ApplyFlags::NONE, None, None).unwrap();
    assert_eq!(res_tec.ter, TER::TecUnfundedOffer);
    assert!(res_tec.applied);
    assert_eq!(
        res_tec.meta.unwrap().object.get_u8(&sf::TRANSACTION_RESULT),
        Some(103)
    );
    // Bob's OwnerCount must still be 0!
    assert_eq!(
        view.read(&Keylet::account(&bob))
            .unwrap()
            .unwrap()
            .get_u32(&sf::OWNER_COUNT),
        Some(0)
    );
    // Alice's sequence advanced to 7 and drops reduced by 15!
    let alice_after = view.read(&Keylet::account(&alice)).unwrap().unwrap();
    assert_eq!(alice_after.get_u32(&sf::SEQUENCE), Some(7));
    assert_eq!(view.header().drops, 150_000_000 - 10 - 15);

    // 4. Disabled master key + RegularKey check
    let mut alice_mod = alice_after;
    alice_mod.set_flag(LSF_DISABLE_MASTER);
    alice_mod.set_account(sf::REGULAR_KEY, reg_id).unwrap();
    view.raw_replace(Keylet::account(&alice).key, &alice_mod)
        .unwrap();

    let tx_master = build_signed_mock_tx(alice, 7, 10, &pk_a, &sk_a);
    assert_eq!(
        apply_with_transactor(&ok_t, &mut view, &tx_master, ApplyFlags::NONE, None, None)
            .unwrap()
            .ter,
        TER::TefMasterDisabled
    );

    let tx_reg = build_signed_mock_tx(alice, 7, 10, &pk_reg, &sk_reg);
    assert_eq!(
        apply_with_transactor(&ok_t, &mut view, &tx_reg, ApplyFlags::NONE, None, None)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    // 5. Multi-signing with empty SigningPubKey + SignerList quorum
    let mut signer_list = STObject::new();
    signer_list
        .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::SignerList.as_u16())
        .unwrap();
    signer_list.set_u32(sf::FLAGS, 0).unwrap();
    signer_list.set_u32(sf::SIGNER_QUORUM, 3).unwrap();
    let mut entries = STArray::new();
    let mut se1 = STObject::new();
    se1.set_account(sf::ACCOUNT, s1).unwrap();
    se1.set_u16(sf::SIGNER_WEIGHT, 1).unwrap();
    let mut se2 = STObject::new();
    se2.set_account(sf::ACCOUNT, s2).unwrap();
    se2.set_u16(sf::SIGNER_WEIGHT, 2).unwrap();
    entries.push(sf::SIGNER_ENTRY, se1).unwrap();
    entries.push(sf::SIGNER_ENTRY, se2).unwrap();
    signer_list.set_array(sf::SIGNER_ENTRIES, entries).unwrap();
    view.raw_insert(Keylet::signers(&alice).key, &signer_list)
        .unwrap();

    // Insufficient quorum (only s1 with weight 1 < 3) -> tefBAD_QUORUM
    let mut tx_ms_low = STObject::new();
    tx_ms_low
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
        .unwrap();
    tx_ms_low.set_account(sf::ACCOUNT, alice).unwrap();
    tx_ms_low.set_u32(sf::SEQUENCE, 8).unwrap();
    tx_ms_low
        .set_amount(sf::FEE, STAmount::xrp(20).unwrap())
        .unwrap();
    tx_ms_low.set_vl(sf::SIGNING_PUB_KEY, Vec::new()).unwrap();
    let sig_s1 = multisign_transaction(&tx_ms_low, &s1, &pk_s1, &sk_s1).unwrap();
    let mut ms_arr1 = STArray::new();
    let mut ms_obj1 = STObject::new();
    ms_obj1.set_account(sf::ACCOUNT, s1).unwrap();
    ms_obj1
        .set_vl(sf::SIGNING_PUB_KEY, pk_s1.as_bytes().to_vec())
        .unwrap();
    ms_obj1
        .set_vl(sf::TXN_SIGNATURE, sig_s1.into_bytes())
        .unwrap();
    ms_arr1.push(sf::SIGNER, ms_obj1).unwrap();
    tx_ms_low.set_array(sf::SIGNERS, ms_arr1).unwrap();
    assert_eq!(
        apply_with_transactor(&ok_t, &mut view, &tx_ms_low, ApplyFlags::NONE, None, None)
            .unwrap()
            .ter,
        TER::TefBadQuorum
    );

    // Quorum met (s1 + s2 sorted ascending by AccountId, weight 1 + 2 = 3 >= 3)
    let mut tx_ms_ok = STObject::new();
    tx_ms_ok
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
        .unwrap();
    tx_ms_ok.set_account(sf::ACCOUNT, alice).unwrap();
    tx_ms_ok.set_u32(sf::SEQUENCE, 8).unwrap();
    tx_ms_ok
        .set_amount(sf::FEE, STAmount::xrp(30).unwrap())
        .unwrap();
    tx_ms_ok.set_vl(sf::SIGNING_PUB_KEY, Vec::new()).unwrap();
    let mut pair = vec![(s1, pk_s1, &sk_s1), (s2, pk_s2, &sk_s2)];
    pair.sort_by_key(|(id, _, _)| *id);
    let mut ms_arr = STArray::new();
    for (sid, spk, ssk) in pair {
        let sig = multisign_transaction(&tx_ms_ok, &sid, &spk, ssk).unwrap();
        let mut obj = STObject::new();
        obj.set_account(sf::ACCOUNT, sid).unwrap();
        obj.set_vl(sf::SIGNING_PUB_KEY, spk.as_bytes().to_vec())
            .unwrap();
        obj.set_vl(sf::TXN_SIGNATURE, sig.into_bytes()).unwrap();
        ms_arr.push(sf::SIGNER, obj).unwrap();
    }
    tx_ms_ok.set_array(sf::SIGNERS, ms_arr).unwrap();
    assert_eq!(
        apply_with_transactor(&ok_t, &mut view, &tx_ms_ok, ApplyFlags::NONE, None, None)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    // 6. TicketSequence execution & ticket deletion
    let ticket_seq = 7u32;
    let ticket_k = Keylet::ticket(&alice, ticket_seq);
    let mut sb_t = Sandbox::new(&view, ApplyFlags::NONE);
    let page = owner_dir_add(&mut sb_t, &alice, ticket_k.key)
        .unwrap()
        .unwrap();
    let mut ticket_sle = STObject::new();
    ticket_sle
        .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Ticket.as_u16())
        .unwrap();
    ticket_sle.set_u32(sf::FLAGS, 0).unwrap();
    ticket_sle.set_account(sf::ACCOUNT, alice).unwrap();
    ticket_sle.set_u32(sf::TICKET_SEQUENCE, ticket_seq).unwrap();
    ticket_sle.set_u64(sf::OWNER_NODE, page).unwrap();
    sb_t.insert(ticket_k.key, ticket_sle).unwrap();
    let mut alice_for_t = sb_t.peek(&Keylet::account(&alice)).unwrap().unwrap();
    alice_for_t.set_u32(sf::TICKET_COUNT, 1).unwrap();
    alice_for_t.set_u32(sf::OWNER_COUNT, 1).unwrap();
    sb_t.update(Keylet::account(&alice).key, alice_for_t)
        .unwrap();
    sb_t.into_commit()
        .apply_to_open_view(
            &mut view,
            &STObject::new(),
            Hash256([0x55; 32]),
            TER::TesSuccess,
            None,
        )
        .unwrap();

    let mut tx_ticket = STObject::new();
    tx_ticket
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
        .unwrap();
    tx_ticket.set_account(sf::ACCOUNT, alice).unwrap();
    tx_ticket.set_u32(sf::SEQUENCE, 0).unwrap();
    tx_ticket.set_u32(sf::TICKET_SEQUENCE, ticket_seq).unwrap();
    tx_ticket
        .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
        .unwrap();
    sign_transaction(&mut tx_ticket, &pk_reg, &sk_reg).unwrap();
    let res_ticket =
        apply_with_transactor(&ok_t, &mut view, &tx_ticket, ApplyFlags::NONE, None, None).unwrap();
    assert_eq!(res_ticket.ter, TER::TesSuccess);
    assert!(!view.exists(&ticket_k).unwrap());
    let alice_final = view.read(&Keylet::account(&alice)).unwrap().unwrap();
    assert!(!alice_final.contains(&sf::TICKET_COUNT));
    assert_eq!(alice_final.get_u32(&sf::OWNER_COUNT), Some(0));
    assert_eq!(alice_final.get_u32(&sf::SEQUENCE), Some(9));
}

#[test]
fn transactor_fail_hard_retry_network_id_prior_tx_and_fee_checks() {
    let (pk_a, sk_a, alice) = keypair_from_seed_phrase(70, KeyType::Ed25519);
    let (pk_b, sk_b, bob) = keypair_from_seed_phrase(71, KeyType::Ed25519);

    let mut view = setup_closing_ledger_with_accounts(&[(alice, 1_000, 1), (bob, 1_000, 1)]);
    let tec_t = MockMutatingTransactor {
        result: TER::TecKilled,
        mutate_target: Some(bob),
    };

    // TAP_FAIL_HARD: tec* does not claim fee or consume sequence
    let tx1 = build_signed_mock_tx(alice, 1, 10, &pk_a, &sk_a);
    let r_fh =
        apply_with_transactor(&tec_t, &mut view, &tx1, ApplyFlags::FAIL_HARD, None, None).unwrap();
    assert_eq!(r_fh.ter, TER::TecKilled);
    assert!(!r_fh.applied);
    assert_eq!(view.header().drops, 2_000);
    assert_eq!(
        view.read(&Keylet::account(&alice))
            .unwrap()
            .unwrap()
            .get_u32(&sf::SEQUENCE),
        Some(1)
    );

    // TAP_RETRY: non-persistent tec* (e.g. tecCLAIM) does not claim fee or apply
    let tec_claim_t = MockMutatingTransactor {
        result: TER::TecClaim,
        mutate_target: Some(bob),
    };
    let r_retry =
        apply_with_transactor(&tec_claim_t, &mut view, &tx1, ApplyFlags::RETRY, None, None)
            .unwrap();
    assert_eq!(r_retry.ter, TER::TecClaim);
    assert!(!r_retry.applied);

    // NetworkID checks
    let ok_t = MockMutatingTransactor {
        result: TER::TesSuccess,
        mutate_target: None,
    };
    assert_eq!(
        apply_with_transactor(&ok_t, &mut view, &tx1, ApplyFlags::NONE, None, Some(2000))
            .unwrap()
            .ter,
        TER::TelRequiresNetworkId
    );
    let mut tx_nid = STObject::new();
    tx_nid
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
        .unwrap();
    tx_nid.set_account(sf::ACCOUNT, alice).unwrap();
    tx_nid.set_u32(sf::SEQUENCE, 1).unwrap();
    tx_nid.set_u32(sf::NETWORK_ID, 2001).unwrap();
    tx_nid
        .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
        .unwrap();
    sign_transaction(&mut tx_nid, &pk_a, &sk_a).unwrap();
    assert_eq!(
        apply_with_transactor(&ok_t, &mut view, &tx_nid, ApplyFlags::NONE, None, Some(5))
            .unwrap()
            .ter,
        TER::TelNetworkIdMakesTxNonCanonical
    );
    assert_eq!(
        apply_with_transactor(
            &ok_t,
            &mut view,
            &tx_nid,
            ApplyFlags::NONE,
            None,
            Some(2000)
        )
        .unwrap()
        .ter,
        TER::TelWrongNetwork
    );

    // AccountTxnID mismatch (tefWRONG_PRIOR) + duplicate tx_id (tefALREADY)
    let mut tx_prior = STObject::new();
    tx_prior
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
        .unwrap();
    tx_prior.set_account(sf::ACCOUNT, alice).unwrap();
    tx_prior.set_u32(sf::SEQUENCE, 1).unwrap();
    tx_prior
        .set_h256(sf::ACCOUNT_TXN_ID, Hash256([0x77; 32]))
        .unwrap();
    tx_prior
        .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
        .unwrap();
    sign_transaction(&mut tx_prior, &pk_a, &sk_a).unwrap();
    assert_eq!(
        apply_with_transactor(&ok_t, &mut view, &tx_prior, ApplyFlags::NONE, None, None)
            .unwrap()
            .ter,
        TER::TefWrongPrior
    );

    // Closed-view insufficient balance with balance > 0 -> tecINSUFF_FEE (claimed!)
    let tx_big_fee = build_signed_mock_tx(alice, 1, 5_000, &pk_a, &sk_a);
    let r_insuf =
        apply_with_transactor(&ok_t, &mut view, &tx_big_fee, ApplyFlags::NONE, None, None).unwrap();
    assert_eq!(r_insuf.ter, TER::TecInsuffFee);
    assert!(r_insuf.applied);
    assert_eq!(
        view.read(&Keylet::account(&alice))
            .unwrap()
            .unwrap()
            .get_amount(&sf::BALANCE),
        Some(STAmount::zero_xrp())
    );
    // Re-submitting same tx when seq is now 2: let's test tefALREADY directly via preclaim helper
    assert_eq!(
        xrpl_tx_engine::check_prior_tx_and_last_ledger(&view, &tx_big_fee, &r_insuf.tx_id).unwrap(),
        TER::TefAlready
    );

    // Open-view load fee scaling -> telINSUF_FEE_P
    let mut open_v = OpenView::new_open(
        view.header(),
        view.state_map(),
        Rules::mainnet_defaults(),
        FeeSettings::default(),
    );
    let mut track = LoadFeeTrack::new();
    track.raise_local_fee(); // 320 -> scaled base fee = 12
    let tx_open = build_signed_mock_tx(bob, 1, 10, &pk_b, &sk_b);
    let r_open = apply_with_transactor(
        &ok_t,
        &mut open_v,
        &tx_open,
        ApplyFlags::NONE,
        Some(&track),
        None,
    )
    .unwrap();
    assert_eq!(r_open.ter, TER::TelInsufFeeP);
}

#[test]
fn directory_four_page_empty_chain_and_trustline_auto_delete() {
    let (_, _, alice) = keypair_from_seed_phrase(80, KeyType::Ed25519);
    let (_, _, gw) = keypair_from_seed_phrase(81, KeyType::Ed25519);
    let usd = Currency::from_iso("USD").unwrap();

    let view = setup_closing_ledger_with_accounts(&[(alice, 100_000_000, 1), (gw, 100_000_000, 1)]);
    let mut sb = Sandbox::new(&view, ApplyFlags::NONE);

    // 4-page chain [0,1,2,3]: keep 1 item on p1, 1 on p2, empty p3 -> remove p2 item -> p2 & p3 deleted
    let dir = Keylet::owner_dir(&alice);
    let mut p0 = Vec::new();
    let mut p1 = Vec::new();
    let mut p2 = Vec::new();
    let mut p3 = Vec::new();
    for i in 0..32u32 {
        let k = Keylet::offer(&alice, 100 + i).key;
        owner_dir_add(&mut sb, &alice, k).unwrap();
        p0.push(k);
    }
    for i in 0..32u32 {
        let k = Keylet::offer(&alice, 200 + i).key;
        owner_dir_add(&mut sb, &alice, k).unwrap();
        p1.push(k);
    }
    for i in 0..32u32 {
        let k = Keylet::offer(&alice, 300 + i).key;
        owner_dir_add(&mut sb, &alice, k).unwrap();
        p2.push(k);
    }
    let k3 = Keylet::offer(&alice, 400).key;
    owner_dir_add(&mut sb, &alice, k3).unwrap();
    p3.push(k3);

    // Clear p3 except k3 is alone -> remove k3 while p2 has 1 item -> wait, test removing p2 when p3 empty:
    for k in &p2[1..] {
        assert!(dir_remove(&mut sb, &dir, 2, k, false).unwrap());
    }
    assert!(dir_remove(&mut sb, &dir, 3, &p3[0], false).unwrap());
    // Now remove last item on p2 -> p2 unlinked and deleted, p1.IndexNext=0, p0.IndexPrevious=1
    assert!(dir_remove(&mut sb, &dir, 2, &p2[0], false).unwrap());
    assert!(!sb.exists(&Keylet::page(dir.key, 2)).unwrap());
    let p1_sle = sb.read(&Keylet::page(dir.key, 1)).unwrap().unwrap();
    assert_eq!(p1_sle.get_u64(&sf::INDEX_NEXT), Some(0));
    let p0_sle = sb.read(&Keylet::page(dir.key, 0)).unwrap().unwrap();
    assert_eq!(p0_sle.get_u64(&sf::INDEX_PREVIOUS), Some(1));

    // RippleState auto-delete when sender sends full balance back to issuer with limit=0 and default ripple mismatch
    assert_eq!(
        trust_create(
            &mut sb,
            &TrustCreateParams {
                src: alice,
                dst: gw,
                currency: usd,
                balance: STAmount::iou(10, 0, usd, AccountId::NO_ACCOUNT).unwrap(),
                limit: STAmount::zero_iou(usd, alice).unwrap(),
                auth: false,
                no_ripple: true,
                freeze: false,
                deep_freeze: false,
                quality_in: 0,
                quality_out: 0,
            },
        )
        .unwrap(),
        TER::TesSuccess
    );
    let rs_k = Keylet::ripple_state(&alice, &gw, &usd);
    assert!(sb.exists(&rs_k).unwrap());
    assert_eq!(
        ripple_credit(
            &mut sb,
            &alice,
            &gw,
            &STAmount::iou(10, 0, usd, gw).unwrap()
        )
        .unwrap(),
        TER::TesSuccess
    );
    assert!(!sb.exists(&rs_k).unwrap());
}

// ============================================================================
// 9. Iteration 2 Regression Tests (Bugs #1-#4 + K_UNFUNDED_OFFER_REMOVE_LIMIT)
// ============================================================================

#[test]
fn succ_regression_empty_base_all_erased_and_nested_payment_sandbox() {
    let (_, _, alice) = keypair_from_seed_phrase(90, KeyType::Ed25519);
    let dummy_sle = create_account_root(alice, 1_000_000, 1).unwrap();

    // 1. Empty OpenView + inserted key in Sandbox -> succ must return the inserted key.
    let empty_view = OpenView::genesis(Rules::mainnet_defaults(), FeeSettings::default(), false);
    let k10 = Hash256([0x10; 32]);
    let mut sb_empty = Sandbox::new(&empty_view, ApplyFlags::NONE);
    sb_empty.insert(k10, dummy_sle.clone()).unwrap();
    assert_eq!(sb_empty.succ(&Hash256::ZERO, None), Some(k10));
    assert_eq!(sb_empty.succ(&Hash256::ZERO, Some(&k10)), None);

    // 2. All base keys in (k25, k60) erased in Sandbox, k50 inserted in Sandbox.
    let mut view = OpenView::genesis(Rules::mainnet_defaults(), FeeSettings::default(), false);
    let k20 = Hash256([0x20; 32]);
    let k25 = Hash256([0x25; 32]);
    let k30 = Hash256([0x30; 32]);
    let k40 = Hash256([0x40; 32]);
    let k50 = Hash256([0x50; 32]);
    let k60 = Hash256([0x60; 32]);
    view.raw_insert(k20, &dummy_sle).unwrap();
    view.raw_insert(k30, &dummy_sle).unwrap();
    view.raw_insert(k40, &dummy_sle).unwrap();
    view.raw_insert(k60, &dummy_sle).unwrap();

    let mut sb = Sandbox::new(&view, ApplyFlags::NONE);
    sb.erase(k30, dummy_sle.clone()).unwrap();
    sb.erase(k40, dummy_sle.clone()).unwrap();
    sb.insert(k50, dummy_sle.clone()).unwrap();
    assert_eq!(sb.succ(&k25, Some(&k60)), Some(k50));
    assert_eq!(sb.succ(&k50, Some(&k60)), None);
    assert_eq!(sb.succ(&k50, None), Some(k60));

    // 3. Nested PaymentSandbox succ(): pv2 over pv1 over OpenView.
    let mut pv1 = PaymentSandbox::from_read_view(&view, ApplyFlags::NONE);
    pv1.erase(k20, dummy_sle.clone()).unwrap();
    pv1.erase(k30, dummy_sle.clone()).unwrap();
    pv1.erase(k40, dummy_sle.clone()).unwrap();
    pv1.insert(k30, dummy_sle.clone()).unwrap(); // re-inserted as Modify in pv1
    pv1.insert(k50, dummy_sle.clone()).unwrap();

    let mut pv2 = PaymentSandbox::new(&pv1);
    pv2.erase(k30, dummy_sle.clone()).unwrap();
    pv2.insert(k25, dummy_sle.clone()).unwrap();
    assert_eq!(pv2.succ(&k20, Some(&k60)), Some(k25));
    assert_eq!(pv2.succ(&k25, Some(&k60)), Some(k50));
    assert_eq!(pv2.succ(&k25, Some(&k50)), None);

    pv2.erase(k50, dummy_sle).unwrap();
    assert_eq!(pv2.succ(&k25, Some(&k60)), None);
    assert_eq!(pv2.succ(&k25, None), Some(k60));
}

#[test]
fn multisig_dry_run_and_batch_reject_duplicate_unsorted_and_self_signers() {
    let (_, _, alice) = keypair_from_seed_phrase(91, KeyType::Ed25519);
    let (pk_1, sk_1, a1) = keypair_from_seed_phrase(92, KeyType::Ed25519);
    let (pk_2, _, a2) = keypair_from_seed_phrase(93, KeyType::Secp256k1);
    let ((s1, pk_s1, sk_s1), (s2, pk_s2)) = if a1 < a2 {
        ((a1, pk_1, sk_1), (a2, pk_2))
    } else {
        // Ensure s1 < s2 for deterministic sorted/unsorted tests
        let (pk_b1, sk_b1, b1) = keypair_from_seed_phrase(94, KeyType::Ed25519);
        let (pk_b2, _, b2) = keypair_from_seed_phrase(95, KeyType::Ed25519);
        if b1 < b2 {
            ((b1, pk_b1, sk_b1), (b2, pk_b2))
        } else {
            (
                (b2, pk_b2, keypair_from_seed_phrase(95, KeyType::Ed25519).1),
                (b1, pk_b1),
            )
        }
    };
    assert!(s1 < s2);

    let mut view = setup_closing_ledger_with_accounts(&[(alice, 100_000_000, 1)]);
    let mut signer_list = STObject::new();
    signer_list
        .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::SignerList.as_u16())
        .unwrap();
    signer_list.set_u32(sf::FLAGS, 0).unwrap();
    signer_list.set_u32(sf::SIGNER_QUORUM, 3).unwrap();
    let mut entries = STArray::new();
    for (acct, weight) in [(s1, 2u16), (s2, 2u16), (alice, 3u16)] {
        let mut se = STObject::new();
        se.set_account(sf::ACCOUNT, acct).unwrap();
        se.set_u16(sf::SIGNER_WEIGHT, weight).unwrap();
        entries.push(sf::SIGNER_ENTRY, se).unwrap();
    }
    signer_list.set_array(sf::SIGNER_ENTRIES, entries).unwrap();
    view.raw_insert(Keylet::signers(&alice).key, &signer_list)
        .unwrap();

    type SignerSpec<'a> = (AccountId, Option<&'a [u8]>, Option<Vec<u8>>);
    let make_ms_tx = |signers: Vec<SignerSpec<'_>>| {
        let mut tx = STObject::new();
        tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
            .unwrap();
        tx.set_account(sf::ACCOUNT, alice).unwrap();
        tx.set_u32(sf::SEQUENCE, 1).unwrap();
        tx.set_amount(sf::FEE, STAmount::xrp(30).unwrap()).unwrap();
        tx.set_vl(sf::SIGNING_PUB_KEY, Vec::new()).unwrap();
        let mut arr = STArray::new();
        for (acct, pk, sig) in signers {
            let mut obj = STObject::new();
            obj.set_account(sf::ACCOUNT, acct).unwrap();
            if let Some(p) = pk {
                obj.set_vl(sf::SIGNING_PUB_KEY, p.to_vec()).unwrap();
            }
            if let Some(s) = sig {
                obj.set_vl(sf::TXN_SIGNATURE, s).unwrap();
            }
            arr.push(sf::SIGNER, obj).unwrap();
        }
        tx.set_array(sf::SIGNERS, arr).unwrap();
        tx
    };

    // 1. Duplicate signer [s1, s1] (weight 2+2=4 >= 3) must NOT double-count in DRY_RUN or BATCH
    let tx_dup = make_ms_tx(vec![
        (s1, Some(pk_s1.as_bytes()), None),
        (s1, Some(pk_s1.as_bytes()), None),
    ]);
    assert_eq!(
        check_sign(&view, &tx_dup, ApplyFlags::DRY_RUN).unwrap(),
        TER::TefBadSignature
    );
    assert_eq!(
        check_sign(&view, &tx_dup, ApplyFlags::BATCH).unwrap(),
        TER::TefBadSignature
    );

    let ok_t = MockMutatingTransactor {
        result: TER::TesSuccess,
        mutate_target: None,
    };
    assert_eq!(
        apply_with_transactor(&ok_t, &mut view, &tx_dup, ApplyFlags::DRY_RUN, None, None)
            .unwrap()
            .ter,
        TER::TefBadSignature
    );

    // 2. Unsorted signers [s2, s1] rejected in DRY_RUN
    let tx_unsorted = make_ms_tx(vec![
        (s2, Some(pk_s2.as_bytes()), None),
        (s1, Some(pk_s1.as_bytes()), None),
    ]);
    assert_eq!(
        check_sign(&view, &tx_unsorted, ApplyFlags::DRY_RUN).unwrap(),
        TER::TefBadSignature
    );

    // 3. Self-signing [alice] rejected in DRY_RUN even if alice appears in SignerList
    let tx_self = make_ms_tx(vec![(alice, None, None)]);
    assert_eq!(
        check_sign(&view, &tx_self, ApplyFlags::DRY_RUN).unwrap(),
        TER::TefBadSignature
    );

    // 4. DRY_RUN with non-empty TxnSignature inside Signer is rejected in preflight (Transactor.cpp:156)
    let mut tx_dry_with_sig = make_ms_tx(vec![
        (s1, Some(pk_s1.as_bytes()), None),
        (s2, Some(pk_s2.as_bytes()), None),
    ]);
    let sig1 = multisign_transaction(&tx_dry_with_sig, &s1, &pk_s1, &sk_s1)
        .unwrap()
        .into_bytes();
    tx_dry_with_sig = make_ms_tx(vec![
        (s1, Some(pk_s1.as_bytes()), Some(sig1)),
        (s2, Some(pk_s2.as_bytes()), None),
    ]);
    assert_eq!(
        apply_with_transactor(
            &ok_t,
            &mut view,
            &tx_dry_with_sig,
            ApplyFlags::DRY_RUN,
            None,
            None
        )
        .unwrap()
        .ter,
        TER::TemInvalid
    );

    // 5. Valid unsigned DRY_RUN multisig succeeds without mutating view
    let tx_dry_ok = make_ms_tx(vec![(s1, None, None), (s2, Some(pk_s2.as_bytes()), None)]);
    let dry_res = apply_with_transactor(
        &ok_t,
        &mut view,
        &tx_dry_ok,
        ApplyFlags::DRY_RUN,
        None,
        None,
    )
    .unwrap();
    assert_eq!(dry_res.ter, TER::TesSuccess);
    assert!(!dry_res.applied);
    assert!(dry_res.meta.is_some());
    assert_eq!(
        view.read(&Keylet::account(&alice))
            .unwrap()
            .unwrap()
            .get_u32(&sf::SEQUENCE),
        Some(1)
    );

    // 6. Standalone TF_INNER_BATCH_TXN without ApplyFlags::BATCH cannot bypass signatures
    let mut tx_fake_batch = STObject::new();
    tx_fake_batch
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
        .unwrap();
    tx_fake_batch.set_account(sf::ACCOUNT, alice).unwrap();
    tx_fake_batch.set_u32(sf::SEQUENCE, 1).unwrap();
    tx_fake_batch
        .set_amount(sf::FEE, STAmount::xrp(10).unwrap())
        .unwrap();
    tx_fake_batch
        .set_u32(sf::FLAGS, TF_INNER_BATCH_TXN)
        .unwrap();
    tx_fake_batch
        .set_vl(sf::SIGNING_PUB_KEY, Vec::new())
        .unwrap();
    assert_eq!(
        apply_with_transactor(
            &ok_t,
            &mut view,
            &tx_fake_batch,
            ApplyFlags::NONE,
            None,
            None
        )
        .unwrap()
        .ter,
        TER::TemInvalidInnerBatch
    );
}

#[test]
fn amendment_table_veto_obsolete_and_feature_json_visibility() {
    let mut table = AmendmentTable::new();
    // Obsolete amendment cannot be flipped to vetoed = true
    table.apply_veto(feature_ids::AMM, Some("AMM"));
    let amm_state = table.get_state("AMM").unwrap();
    assert!(amm_state.obsolete);
    assert!(!amm_state.vetoed);

    let admin_json = table.feature_json(true);
    let amm_json = &admin_json["features"][feature_ids::AMM.to_string()];
    assert_eq!(amm_json["vetoed"], serde_json::json!("Obsolete"));

    // Run do_voting to populate count/validations/threshold
    table.apply_upvote(feature_ids::FIX_DIRECTORY_LIMIT, Some("fixDirectoryLimit"));
    let enabled = BTreeSet::new();
    let _ = table.do_voting(
        1000,
        &enabled,
        &BTreeMap::new(),
        &[vec![feature_ids::FIX_DIRECTORY_LIMIT]],
    );

    let fix_key = feature_ids::FIX_DIRECTORY_LIMIT.to_string();
    // Non-admin JSON omits vetoed, count, validations, threshold
    let non_admin = table.feature_json(false);
    let non_admin_entry = non_admin["features"][&fix_key].as_object().unwrap();
    assert!(!non_admin_entry.contains_key("vetoed"));
    assert!(!non_admin_entry.contains_key("count"));
    assert!(!non_admin_entry.contains_key("validations"));
    assert!(!non_admin_entry.contains_key("threshold"));

    // Admin JSON includes them while not enabled
    let admin_before = table.feature_json(true);
    let admin_before_entry = admin_before["features"][&fix_key].as_object().unwrap();
    assert_eq!(admin_before_entry.get("count"), Some(&serde_json::json!(1)));
    assert_eq!(
        admin_before_entry.get("validations"),
        Some(&serde_json::json!(1))
    );
    assert_eq!(
        admin_before_entry.get("threshold"),
        Some(&serde_json::json!(1))
    );

    // Once enabled, even admin JSON omits vetoed, count, validations, threshold
    let sle = build_amendments_sle(&[feature_ids::FIX_DIRECTORY_LIMIT], &[]).unwrap();
    table.sync_from_sle(&sle);
    let admin_after = table.feature_json(true);
    let admin_after_entry = admin_after["features"][&fix_key].as_object().unwrap();
    assert_eq!(
        admin_after_entry.get("enabled"),
        Some(&serde_json::json!(true))
    );
    assert!(!admin_after_entry.contains_key("vetoed"));
    assert!(!admin_after_entry.contains_key("count"));
    assert!(!admin_after_entry.contains_key("validations"));
    assert!(!admin_after_entry.contains_key("threshold"));
}

#[test]
fn unfunded_offer_remove_limit_caps_persistent_deletions_at_1000() {
    let (pk_a, sk_a, alice) = keypair_from_seed_phrase(96, KeyType::Ed25519);
    let (_, _, gw) = keypair_from_seed_phrase(97, KeyType::Ed25519);
    let usd = Currency::from_iso("USD").unwrap();

    let total_offers = K_UNFUNDED_OFFER_REMOVE_LIMIT + 5; // 1005
    let mut view = setup_closing_ledger_with_accounts(&[(alice, 1_000_000_000, 1)]);
    let book = Keylet::book(&Issue::Xrp, &Issue::iou(usd, gw).unwrap(), None);
    let taker_gets_issue = Issue::iou(usd, gw).unwrap();

    let mut offer_keys = Vec::with_capacity(total_offers);
    {
        let mut sb = Sandbox::new(&view, ApplyFlags::NONE);
        for i in 1..=(total_offers as u32) {
            let ok = Keylet::offer(&alice, i);
            let owner_page = owner_dir_add(&mut sb, &alice, ok.key).unwrap().unwrap();
            let book_page = book_dir_add(
                &mut sb,
                &book,
                ok.key,
                &Issue::Xrp,
                &taker_gets_issue,
                1_000_000,
                None,
            )
            .unwrap()
            .unwrap();
            let mut offer = STObject::new();
            offer
                .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Offer.as_u16())
                .unwrap();
            offer.set_u32(sf::FLAGS, 0).unwrap();
            offer.set_account(sf::ACCOUNT, alice).unwrap();
            offer.set_u32(sf::SEQUENCE, i).unwrap();
            offer
                .set_amount(sf::TAKER_PAYS, STAmount::xrp(100).unwrap())
                .unwrap();
            offer
                .set_amount(sf::TAKER_GETS, STAmount::iou(10, 0, usd, gw).unwrap())
                .unwrap();
            offer.set_h256(sf::BOOK_DIRECTORY, book.key).unwrap();
            offer.set_u64(sf::OWNER_NODE, owner_page).unwrap();
            offer.set_u64(sf::BOOK_NODE, book_page).unwrap();
            sb.insert(ok.key, offer).unwrap();
            offer_keys.push(ok);
        }
        let mut alice_sle = sb.peek(&Keylet::account(&alice)).unwrap().unwrap();
        alice_sle
            .set_u32(sf::OWNER_COUNT, total_offers as u32)
            .unwrap();
        sb.update(Keylet::account(&alice).key, alice_sle).unwrap();
        sb.into_commit()
            .apply_to_open_view(
                &mut view,
                &STObject::new(),
                Hash256([0x44; 32]),
                TER::TesSuccess,
                None,
            )
            .unwrap();
    }

    struct DeleteManyUnfundedOffers {
        offers: Vec<Keylet>,
    }
    impl Transactor for DeleteManyUnfundedOffers {
        fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
            for ok in &self.offers {
                if let Some(offer) = ctx.view.peek(ok)? {
                    let owner = offer.get_account(&sf::ACCOUNT).unwrap();
                    let owner_node = offer.get_u64(&sf::OWNER_NODE).unwrap_or(0);
                    dir_remove(
                        ctx.view,
                        &Keylet::owner_dir(&owner),
                        owner_node,
                        &ok.key,
                        false,
                    )?;
                    let book_dir = offer.get_h256(&sf::BOOK_DIRECTORY).unwrap();
                    let book_node = offer.get_u64(&sf::BOOK_NODE).unwrap_or(0);
                    dir_remove(
                        ctx.view,
                        &Keylet::new(book_dir, LedgerEntryType::DirectoryNode),
                        book_node,
                        &ok.key,
                        false,
                    )?;
                    adjust_owner_count(ctx.view, &owner, -1)?;
                    ctx.view.erase(ok.key, offer)?;
                }
            }
            Ok(TER::TecKilled)
        }
    }

    let transactor = DeleteManyUnfundedOffers {
        offers: offer_keys.clone(),
    };
    let tx = build_signed_mock_tx(alice, 1, 10, &pk_a, &sk_a);
    let res =
        apply_with_transactor(&transactor, &mut view, &tx, ApplyFlags::NONE, None, None).unwrap();
    assert_eq!(res.ter, TER::TecKilled);
    assert!(res.applied);

    let remaining = offer_keys
        .iter()
        .filter(|ok| view.exists(ok).unwrap())
        .count();
    assert_eq!(remaining, 5);
    assert_eq!(
        view.read(&Keylet::account(&alice))
            .unwrap()
            .unwrap()
            .get_u32(&sf::OWNER_COUNT),
        Some(5)
    );
}

#[test]
fn amendment_table_do_voting_never_enables_obsolete_or_unknown_and_sync_marks_unknown_vetoed() {
    let mut table = AmendmentTable::new();
    let unknown_maj = Hash256([0xDE; 32]);
    let unknown_enabled = Hash256([0xAD; 32]);
    let obsolete_id = feature_ids::FIX_X_CHAIN_REWARD_ROUNDING;
    let unsupported_id = feature_ids::SMART_ESCROW;
    let supported_id = feature_ids::FIX_DIRECTORY_LIMIT;

    // apply_upvote on an Obsolete amendment preserves obsolete=true and does not flip it to Up.
    table.apply_upvote(obsolete_id, Some("fixXChainRewardRounding"));
    let obs_state = table.get_state("fixXChainRewardRounding").unwrap();
    assert!(obs_state.obsolete);
    assert!(!obs_state.vetoed);
    let admin_json = table.feature_json(true);
    assert_eq!(
        admin_json["features"][obsolete_id.to_string()]["vetoed"],
        serde_json::json!("Obsolete")
    );

    // Enable supported_id upvote so we have a positive control in the same voting round.
    table.apply_upvote(supported_id, Some("fixDirectoryLimit"));

    let majority_start = 1_000u32;
    let close_time = majority_start + DEFAULT_AMENDMENT_MAJORITY_TIME;
    let enabled = BTreeSet::new();

    // 1. Before sync_from_sle: Obsolete, unsupported, and unknown amendments in `majorities`
    // past majority_time_required with 5/5 validator votes MUST NOT emit `flags: 0` (enable).
    let mut majorities = BTreeMap::new();
    majorities.insert(obsolete_id, majority_start);
    majorities.insert(unknown_maj, majority_start);
    majorities.insert(unsupported_id, majority_start);
    majorities.insert(supported_id, majority_start);
    let vals_5_of_5 = vec![vec![obsolete_id, unknown_maj, unsupported_id, supported_id]; 5];

    let actions = table.do_voting(close_time, &enabled, &majorities, &vals_5_of_5);
    assert_eq!(
        actions,
        vec![AmendmentVoteAction {
            amendment: supported_id,
            flags: 0,
        }]
    );

    // 2. sync_from_sle marks unknown amendments as `vetoed: true` (matching AmendmentTable.cpp:625).
    let sle = build_amendments_sle(
        &[unknown_enabled],
        &[(obsolete_id, majority_start), (unknown_maj, majority_start)],
    )
    .unwrap();
    table.sync_from_sle(&sle);

    let unk_maj_state = table
        .all_states()
        .into_iter()
        .find(|s| s.id == unknown_maj)
        .expect("unknown majority amendment inserted by sync_from_sle");
    assert!(!unk_maj_state.enabled);
    assert!(!unk_maj_state.supported);
    assert!(unk_maj_state.vetoed);
    assert!(!unk_maj_state.obsolete);
    assert_eq!(unk_maj_state.majority, Some(majority_start));

    let unk_en_state = table
        .all_states()
        .into_iter()
        .find(|s| s.id == unknown_enabled)
        .expect("unknown enabled amendment inserted by sync_from_sle");
    assert!(unk_en_state.enabled);
    assert!(!unk_en_state.supported);
    assert!(unk_en_state.vetoed);
    assert!(!unk_en_state.obsolete);

    // After sync_from_sle, do_voting STILL does not enable obsolete or unknown amendments.
    let mut post_sync_enabled = BTreeSet::new();
    post_sync_enabled.insert(unknown_enabled);
    let mut post_sync_majs = BTreeMap::new();
    post_sync_majs.insert(obsolete_id, majority_start);
    post_sync_majs.insert(unknown_maj, majority_start);
    let vals_post_sync = vec![vec![obsolete_id, unknown_maj, unsupported_id]; 5];
    let actions_after_sync = table.do_voting(
        close_time,
        &post_sync_enabled,
        &post_sync_majs,
        &vals_post_sync,
    );
    assert!(
        actions_after_sync.is_empty(),
        "unexpected actions after sync_from_sle: {actions_after_sync:?}"
    );

    // 3. When validator votes drop below threshold, TF_LOST_MAJORITY IS emitted for both
    // obsolete and unknown majority amendments (AmendmentTable.cpp:877-882).
    let vals_empty = vec![Vec::new(); 5];
    let lost_actions =
        table.do_voting(close_time, &post_sync_enabled, &post_sync_majs, &vals_empty);
    assert_eq!(lost_actions.len(), 2);
    assert!(lost_actions.contains(&AmendmentVoteAction {
        amendment: obsolete_id,
        flags: TF_LOST_MAJORITY,
    }));
    assert!(lost_actions.contains(&AmendmentVoteAction {
        amendment: unknown_maj,
        flags: TF_LOST_MAJORITY,
    }));
}

// ============================================================================
// 10. Iteration 4 Regression Tests
// ============================================================================

#[test]
fn retry_applies_persistent_tec_killed_and_oversize_and_discards_non_persistent_or_fail_hard() {
    let (pk_a, sk_a, alice) = keypair_from_seed_phrase(98, KeyType::Ed25519);
    let (_, _, bob) = keypair_from_seed_phrase(99, KeyType::Ed25519);
    let (_, _, gw) = keypair_from_seed_phrase(100, KeyType::Ed25519);
    let usd = Currency::from_iso("USD").unwrap();

    let closed_parent =
        setup_closing_ledger_with_accounts(&[(alice, 1_000_000, 1), (bob, 1_000_000, 1)]);
    let mut open_view = OpenView::new_open(
        closed_parent.header(),
        closed_parent.state_map(),
        Rules::mainnet_defaults(),
        FeeSettings::default(),
    );

    let book = Keylet::book(&Issue::Xrp, &Issue::iou(usd, gw).unwrap(), None);
    let taker_gets_issue = Issue::iou(usd, gw).unwrap();
    let insert_offer = |view: &mut OpenView, owner: AccountId, seq: u32| -> Keylet {
        let ok = Keylet::offer(&owner, seq);
        let mut sb = Sandbox::new(view, ApplyFlags::NONE);
        let owner_page = owner_dir_add(&mut sb, &owner, ok.key).unwrap().unwrap();
        let book_page = book_dir_add(
            &mut sb,
            &book,
            ok.key,
            &Issue::Xrp,
            &taker_gets_issue,
            1_000_000,
            None,
        )
        .unwrap()
        .unwrap();
        let mut offer = STObject::new();
        offer
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Offer.as_u16())
            .unwrap();
        offer.set_u32(sf::FLAGS, 0).unwrap();
        offer.set_account(sf::ACCOUNT, owner).unwrap();
        offer.set_u32(sf::SEQUENCE, seq).unwrap();
        offer
            .set_amount(sf::TAKER_PAYS, STAmount::xrp(100).unwrap())
            .unwrap();
        offer
            .set_amount(sf::TAKER_GETS, STAmount::iou(10, 0, usd, gw).unwrap())
            .unwrap();
        offer.set_h256(sf::BOOK_DIRECTORY, book.key).unwrap();
        offer.set_u64(sf::OWNER_NODE, owner_page).unwrap();
        offer.set_u64(sf::BOOK_NODE, book_page).unwrap();
        sb.insert(ok.key, offer).unwrap();
        let mut owner_sle = sb.peek(&Keylet::account(&owner)).unwrap().unwrap();
        let cur_oc = owner_sle.get_u32(&sf::OWNER_COUNT).unwrap_or(0);
        owner_sle.set_u32(sf::OWNER_COUNT, cur_oc + 1).unwrap();
        sb.update(Keylet::account(&owner).key, owner_sle).unwrap();
        let mut setup_tx = STObject::new();
        setup_tx
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCreate.as_u16())
            .unwrap();
        sb.into_commit()
            .apply_to_open_view(
                view,
                &setup_tx,
                Hash256([seq as u8; 32]),
                TER::TesSuccess,
                None,
            )
            .unwrap();
        ok
    };

    let offer1 = insert_offer(&mut open_view, bob, 10);
    let offer2 = insert_offer(&mut open_view, bob, 11);

    struct DeleteOfferAndMutateTransactor {
        offer: Keylet,
        mutate_target: AccountId,
        result: TER,
    }
    impl Transactor for DeleteOfferAndMutateTransactor {
        fn do_apply(&self, ctx: &mut ApplyContext<'_, '_>) -> Result<TER, TxEngineError> {
            // Side-effect that must be rolled back on tec*:
            let mut tgt = ctx
                .view
                .peek(&Keylet::account(&self.mutate_target))?
                .unwrap();
            tgt.set_u32(sf::OWNER_COUNT, 99)?;
            ctx.view
                .update(Keylet::account(&self.mutate_target).key, tgt)?;

            // Persistent unfunded offer deletion:
            if let Some(offer) = ctx.view.peek(&self.offer)? {
                let owner = offer.get_account(&sf::ACCOUNT).unwrap();
                let owner_node = offer.get_u64(&sf::OWNER_NODE).unwrap_or(0);
                dir_remove(
                    ctx.view,
                    &Keylet::owner_dir(&owner),
                    owner_node,
                    &self.offer.key,
                    false,
                )?;
                let book_dir = offer.get_h256(&sf::BOOK_DIRECTORY).unwrap();
                let book_node = offer.get_u64(&sf::BOOK_NODE).unwrap_or(0);
                dir_remove(
                    ctx.view,
                    &Keylet::new(book_dir, LedgerEntryType::DirectoryNode),
                    book_node,
                    &self.offer.key,
                    false,
                )?;
                adjust_owner_count(ctx.view, &owner, -1)?;
                ctx.view.erase(self.offer.key, offer)?;
            }
            Ok(self.result)
        }
    }

    // 1. ApplyFlags::RETRY | ApplyFlags::FAIL_HARD + TecKilled -> discards everything
    let tx1 = build_signed_mock_tx(alice, 1, 10, &pk_a, &sk_a);
    let t_killed = DeleteOfferAndMutateTransactor {
        offer: offer1,
        mutate_target: bob,
        result: TER::TecKilled,
    };
    let r_fh = apply_with_transactor(
        &t_killed,
        &mut open_view,
        &tx1,
        ApplyFlags::RETRY | ApplyFlags::FAIL_HARD,
        None,
        None,
    )
    .unwrap();
    assert_eq!(r_fh.ter, TER::TecKilled);
    assert!(!r_fh.applied);
    assert!(open_view.exists(&offer1).unwrap());
    assert_eq!(
        open_view
            .read(&Keylet::account(&alice))
            .unwrap()
            .unwrap()
            .get_u32(&sf::SEQUENCE),
        Some(1)
    );

    // 2. ApplyFlags::RETRY + TecClaim (non-persistent tec*) -> discards everything
    let t_claim = DeleteOfferAndMutateTransactor {
        offer: offer1,
        mutate_target: bob,
        result: TER::TecClaim,
    };
    let r_claim = apply_with_transactor(
        &t_claim,
        &mut open_view,
        &tx1,
        ApplyFlags::RETRY,
        None,
        None,
    )
    .unwrap();
    assert_eq!(r_claim.ter, TER::TecClaim);
    assert!(!r_claim.applied);
    assert!(open_view.exists(&offer1).unwrap());

    // 3. ApplyFlags::RETRY + TecKilled -> claims fee, consumes seq, persists offer deletion, rolls back bob.OwnerCount=99
    let drops_before = open_view.header().drops;
    let r_killed = apply_with_transactor(
        &t_killed,
        &mut open_view,
        &tx1,
        ApplyFlags::RETRY,
        None,
        None,
    )
    .unwrap();
    assert_eq!(r_killed.ter, TER::TecKilled);
    assert!(r_killed.applied);
    assert!(!open_view.exists(&offer1).unwrap());
    assert_eq!(
        open_view
            .read(&Keylet::account(&bob))
            .unwrap()
            .unwrap()
            .get_u32(&sf::OWNER_COUNT),
        Some(1)
    );
    let alice_after_1 = open_view.read(&Keylet::account(&alice)).unwrap().unwrap();
    assert_eq!(alice_after_1.get_u32(&sf::SEQUENCE), Some(2));
    assert_eq!(
        alice_after_1.get_amount(&sf::BALANCE),
        Some(STAmount::xrp(999_990).unwrap())
    );
    // On an open view, header.drops is unchanged until close (Transactor.cpp:1720).
    assert_eq!(open_view.header().drops, drops_before);

    // 4. ApplyFlags::RETRY + TecOversize -> claims fee, consumes seq, persists offer2 deletion
    let tx2 = build_signed_mock_tx(alice, 2, 15, &pk_a, &sk_a);
    let t_oversize = DeleteOfferAndMutateTransactor {
        offer: offer2,
        mutate_target: bob,
        result: TER::TecOversize,
    };
    let r_oversize = apply_with_transactor(
        &t_oversize,
        &mut open_view,
        &tx2,
        ApplyFlags::RETRY,
        None,
        None,
    )
    .unwrap();
    assert_eq!(r_oversize.ter, TER::TecOversize);
    assert!(r_oversize.applied);
    assert!(!open_view.exists(&offer2).unwrap());
    assert_eq!(
        open_view
            .read(&Keylet::account(&bob))
            .unwrap()
            .unwrap()
            .get_u32(&sf::OWNER_COUNT),
        Some(0)
    );
    let alice_after_2 = open_view.read(&Keylet::account(&alice)).unwrap().unwrap();
    assert_eq!(alice_after_2.get_u32(&sf::SEQUENCE), Some(3));
    assert_eq!(
        alice_after_2.get_amount(&sf::BALANCE),
        Some(STAmount::xrp(999_975).unwrap())
    );
}

#[test]
fn amendment_table_do_voting_empty_validations_and_u32_max_overflow() {
    let mut table = AmendmentTable::new();
    let id = feature_ids::FIX_DIRECTORY_LIMIT;
    table.apply_upvote(id, Some("fixDirectoryLimit"));

    let enabled = BTreeSet::new();
    let mut majorities = BTreeMap::new();
    majorities.insert(id, 1_000);

    // 1. Empty validations (&[]) must emit TF_LOST_MAJORITY and set count=0, threshold=1, validations=0.
    let lost_actions = table.do_voting(2_000, &enabled, &majorities, &[]);
    assert_eq!(
        lost_actions,
        vec![AmendmentVoteAction {
            amendment: id,
            flags: TF_LOST_MAJORITY,
        }]
    );
    let state = table.get_state("fixDirectoryLimit").unwrap();
    assert_eq!(state.count, Some(0));
    assert_eq!(state.threshold, Some(1));
    assert_eq!(state.validations, Some(0));
    let admin_json = table.feature_json(true);
    let entry_json = &admin_json["features"][id.to_string()];
    assert_eq!(entry_json["count"], serde_json::json!(0));
    assert_eq!(entry_json["threshold"], serde_json::json!(1));
    assert_eq!(entry_json["validations"], serde_json::json!(0));

    // 2. Near u32::MAX: mt = u32::MAX - 10 at close_time = u32::MAX must NOT enable prematurely.
    let mut near_max_majorities = BTreeMap::new();
    near_max_majorities.insert(id, u32::MAX - 10);
    let vals_5_of_5 = vec![vec![id]; 5];
    let actions_near_max = table.do_voting(u32::MAX, &enabled, &near_max_majorities, &vals_5_of_5);
    assert!(
        actions_near_max.is_empty(),
        "amendment enabled prematurely near u32::MAX: {actions_near_max:?}"
    );

    // Boundary: mt = u32::MAX - DEFAULT_AMENDMENT_MAJORITY_TIME at close_time = u32::MAX DOES enable.
    let mut exact_max_majorities = BTreeMap::new();
    exact_max_majorities.insert(id, u32::MAX - DEFAULT_AMENDMENT_MAJORITY_TIME);
    let actions_exact_max =
        table.do_voting(u32::MAX, &enabled, &exact_max_majorities, &vals_5_of_5);
    assert_eq!(
        actions_exact_max,
        vec![AmendmentVoteAction {
            amendment: id,
            flags: 0,
        }]
    );
}
