//! Comprehensive differential & integration tests for `xrpl-tx-engine` M4d-2 (Group A transactors):
//! `AccountSet`, `SetRegularKey`, `SignerListSet`, `TicketCreate`,
//! `EscrowCreate`, `EscrowFinish`, `EscrowCancel`, and `TransactionEngine` / `apply_transaction`.

use xrpl_codec::{
    multisign_transaction, sf, sign_transaction, Currency, Hash128, STAmount, STArray, STObject,
    TransactionType,
};
use xrpl_crypto::{AccountId, Hash256, KeyType, PublicKey, SecretKey, Seed};
use xrpl_tx_engine::flags::{
    ApplyFlags, ASF_ACCOUNT_TXN_ID, ASF_ALLOW_TRUST_LINE_CLAWBACK, ASF_ALLOW_TRUST_LINE_LOCKING,
    ASF_AUTHORIZED_NFTOKEN_MINTER, ASF_DEFAULT_RIPPLE, ASF_DEPOSIT_AUTH, ASF_DISABLE_MASTER,
    ASF_DISALLOW_INCOMING_CHECK, ASF_DISALLOW_INCOMING_NFTOKEN_OFFER,
    ASF_DISALLOW_INCOMING_PAY_CHAN, ASF_DISALLOW_INCOMING_TRUSTLINE, ASF_DISALLOW_XRP,
    ASF_GLOBAL_FREEZE, ASF_NO_FREEZE, ASF_REQUIRE_AUTH, ASF_REQUIRE_DEST,
    LSF_ALLOW_TRUST_LINE_CLAWBACK, LSF_ALLOW_TRUST_LINE_LOCKING, LSF_DEFAULT_RIPPLE,
    LSF_DEPOSIT_AUTH, LSF_DISALLOW_INCOMING_CHECK, LSF_DISALLOW_INCOMING_NFTOKEN_OFFER,
    LSF_DISALLOW_INCOMING_PAY_CHAN, LSF_DISALLOW_INCOMING_TRUSTLINE, LSF_DISALLOW_XRP,
    LSF_GLOBAL_FREEZE, LSF_NO_FREEZE, LSF_ONE_OWNER_COUNT, LSF_PASSWORD_SPENT, LSF_REQUIRE_AUTH,
    LSF_REQUIRE_DEST_TAG, TF_ALLOW_XRP, TF_FULLY_CANONICAL_SIG, TF_OPTIONAL_AUTH,
    TF_OPTIONAL_DEST_TAG, TF_PASSIVE, TF_REQUIRE_AUTH, TF_REQUIRE_DEST_TAG, TF_SELL,
};
use xrpl_tx_engine::tx::escrow::{check_condition, parse_condition, parse_fulfillment, sha256};
use xrpl_tx_engine::{
    apply_transaction, create_account_root, dir_is_empty, feature_ids, is_master_key_used,
    owner_dir_add, read_account, ApplyView, FeeSettings, Keylet, LoadFeeTrack, OpenView, ReadView,
    Rules, TransactionEngine, AMENDMENTS_96, QUALITY_ONE, TER,
};

const XRP: u64 = 1_000_000;

fn keypair(byte: u8, key_type: KeyType) -> (PublicKey, SecretKey, AccountId) {
    let seed = Seed::from_bytes([byte; 16]);
    let (apk, ask) = seed.derive_account_keypair(key_type).unwrap();
    let acct = apk.account_id();
    (apk.0, ask.as_secret_key().clone(), acct)
}

fn setup_ledger(accounts: &[(AccountId, u64, u32)], rules: Rules, open: bool) -> OpenView {
    let mut view = OpenView::genesis(rules, FeeSettings::default(), open);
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

fn base_tx(tt: TransactionType, acct: AccountId, seq: u32, fee: u64) -> STObject {
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, tt.as_u16()).unwrap();
    tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
    tx.set_account(sf::ACCOUNT, acct).unwrap();
    tx.set_u32(sf::SEQUENCE, seq).unwrap();
    tx.set_amount(sf::FEE, STAmount::xrp(fee).unwrap()).unwrap();
    tx
}

fn base_ticket_tx(tt: TransactionType, acct: AccountId, ticket_seq: u32, fee: u64) -> STObject {
    let mut tx = base_tx(tt, acct, 0, fee);
    tx.set_u32(sf::TICKET_SEQUENCE, ticket_seq).unwrap();
    tx
}

fn sign_tx(mut tx: STObject, pk: &PublicKey, sk: &SecretKey) -> STObject {
    sign_transaction(&mut tx, pk, sk).unwrap();
    tx
}

fn multisign_tx(mut tx: STObject, signers: &[(&AccountId, &PublicKey, &SecretKey)]) -> STObject {
    tx.set_vl(sf::SIGNING_PUB_KEY, Vec::new()).unwrap();
    let mut sorted: Vec<(AccountId, &PublicKey, &SecretKey)> =
        signers.iter().map(|&(a, p, s)| (*a, p, s)).collect();
    sorted.sort_by_key(|(a, _, _)| *a);
    let mut arr = STArray::new();
    for (acct, pk, sk) in sorted {
        let sig = multisign_transaction(&tx, &acct, pk, sk).unwrap();
        let mut signer_obj = STObject::new();
        signer_obj.set_account(sf::ACCOUNT, acct).unwrap();
        signer_obj
            .set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
            .unwrap();
        signer_obj
            .set_vl(sf::TXN_SIGNATURE, sig.into_bytes())
            .unwrap();
        arr.push(sf::SIGNER, signer_obj).unwrap();
    }
    tx.set_array(sf::SIGNERS, arr).unwrap();
    tx
}

// ============================================================================
// 1. Unified Dispatch, Placeholders & is_master_key_used
// ============================================================================

#[test]
fn dispatch_handles_placeholders_missing_unknown_network_id_and_master_key_helper() {
    let (apk, ask, alice) = keypair(1, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(2, KeyType::Secp256k1);
    let mut view = setup_ledger(&[(alice, 1000 * XRP, 1)], Rules::mainnet_defaults(), false);

    // is_master_key_used checks
    let tx_master = sign_tx(
        base_tx(TransactionType::AccountSet, alice, 1, 10),
        &apk,
        &ask,
    );
    assert!(is_master_key_used(&tx_master));

    let tx_reg = sign_tx(
        base_tx(TransactionType::AccountSet, alice, 1, 10),
        &bpk,
        &bsk,
    );
    assert!(!is_master_key_used(&tx_reg));

    let tx_multisig = multisign_tx(
        base_tx(TransactionType::AccountSet, alice, 1, 10),
        &[(&bob, &bpk, &bsk)],
    );
    assert!(!is_master_key_used(&tx_multisig));
    assert!(!is_master_key_used(&STObject::new()));

    // Unwired transactor placeholders cleanly return TemDisabled without mutating view.
    for tt in [
        TransactionType::XChainCreateBridge,
        TransactionType::VaultCreate,
    ] {
        let tx = sign_tx(base_tx(tt, alice, 1, 10), &apk, &ask);
        let res = apply_transaction(&mut view, tx, ApplyFlags::NONE).unwrap();
        assert_eq!(res.ter, TER::TemDisabled);
        assert!(!res.applied);
        assert!(res.meta.is_none());
    }

    // Missing TransactionType -> TemMalformed; unknown TransactionType -> TemUnknown.
    let missing_tt = STObject::new();
    assert_eq!(
        apply_transaction(&mut view, missing_tt, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemMalformed
    );
    let mut unknown_tt = STObject::new();
    unknown_tt.set_u16(sf::TRANSACTION_TYPE, 9999).unwrap();
    assert_eq!(
        apply_transaction(&mut view, unknown_tt, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemUnknown
    );

    // TransactionEngine with NetworkID & LoadFeeTrack
    let engine = TransactionEngine::new()
        .with_network_id(21337)
        .with_load_fee_track(LoadFeeTrack::new());
    let tx_no_nid = sign_tx(
        base_tx(TransactionType::AccountSet, alice, 1, 10),
        &apk,
        &ask,
    );
    assert_eq!(
        engine
            .apply(&mut view, &tx_no_nid, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TelRequiresNetworkId
    );
    let mut tx_nid = base_tx(TransactionType::AccountSet, alice, 1, 10);
    tx_nid.set_u32(sf::NETWORK_ID, 21337).unwrap();
    let tx_nid = sign_tx(tx_nid, &apk, &ask);
    let res = engine.apply(&mut view, &tx_nid, ApplyFlags::NONE).unwrap();
    assert_eq!(res.ter, TER::TesSuccess);
    assert!(res.applied);
}

// ============================================================================
// 2. AccountSet Differential Tests (AccountSet.cpp)
// ============================================================================

#[test]
fn account_set_flags_sentinels_domain_message_key_and_metadata() {
    let (apk, ask, alice) = keypair(10, KeyType::Ed25519);
    let (bpk, _bsk, bob) = keypair(11, KeyType::Secp256k1);
    let mut view = setup_ledger(&[(alice, 500 * XRP, 1)], Rules::mainnet_defaults(), false);
    let mut seq = 1u32;

    // 1. Set & clear asf* flags (1, 2, 3, 7, 8, 9, 12..=15, 17 with TOKEN_ESCROW).
    for (asf, lsf) in [
        (ASF_REQUIRE_DEST, LSF_REQUIRE_DEST_TAG),
        (ASF_REQUIRE_AUTH, LSF_REQUIRE_AUTH),
        (ASF_DISALLOW_XRP, LSF_DISALLOW_XRP),
        (ASF_GLOBAL_FREEZE, LSF_GLOBAL_FREEZE),
        (ASF_DEFAULT_RIPPLE, LSF_DEFAULT_RIPPLE),
        (ASF_DEPOSIT_AUTH, LSF_DEPOSIT_AUTH),
        (
            ASF_DISALLOW_INCOMING_NFTOKEN_OFFER,
            LSF_DISALLOW_INCOMING_NFTOKEN_OFFER,
        ),
        (ASF_DISALLOW_INCOMING_CHECK, LSF_DISALLOW_INCOMING_CHECK),
        (
            ASF_DISALLOW_INCOMING_PAY_CHAN,
            LSF_DISALLOW_INCOMING_PAY_CHAN,
        ),
        (
            ASF_DISALLOW_INCOMING_TRUSTLINE,
            LSF_DISALLOW_INCOMING_TRUSTLINE,
        ),
        (ASF_ALLOW_TRUST_LINE_LOCKING, LSF_ALLOW_TRUST_LINE_LOCKING),
    ] {
        let mut tx = base_tx(TransactionType::AccountSet, alice, seq, 10);
        tx.set_u32(sf::SET_FLAG, asf).unwrap();
        let res = apply_transaction(&mut view, sign_tx(tx, &apk, &ask), ApplyFlags::NONE).unwrap();
        assert_eq!(res.ter, TER::TesSuccess);
        seq += 1;
        let sle = read_account(&view, &alice).unwrap().unwrap();
        assert!(sle.is_flag(lsf), "flag {asf} should set {lsf:#x}");

        let mut tx = base_tx(TransactionType::AccountSet, alice, seq, 10);
        tx.set_u32(sf::CLEAR_FLAG, asf).unwrap();
        let res = apply_transaction(&mut view, sign_tx(tx, &apk, &ask), ApplyFlags::NONE).unwrap();
        assert_eq!(res.ter, TER::TesSuccess);
        seq += 1;
        let sle = read_account(&view, &alice).unwrap().unwrap();
        assert!(!sle.is_flag(lsf), "flag {asf} should clear {lsf:#x}");
    }

    // 2. Unknown asf flags (11, 18, 31) are silently ignored -> tesSUCCESS.
    for unknown_asf in [11u32, 18, 31] {
        let mut tx = base_tx(TransactionType::AccountSet, alice, seq, 10);
        tx.set_u32(sf::SET_FLAG, unknown_asf).unwrap();
        let res = apply_transaction(&mut view, sign_tx(tx, &apk, &ask), ApplyFlags::NONE).unwrap();
        assert_eq!(res.ter, TER::TesSuccess);
        seq += 1;
    }

    // 3. Domain bounds: 256 succeeds, 257 -> telBAD_DOMAIN, empty clears.
    let mut tx_dom_257 = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_dom_257.set_vl(sf::DOMAIN, vec![b'a'; 257]).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_dom_257, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TelBadDomain
    );

    let mut tx_dom_256 = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_dom_256.set_vl(sf::DOMAIN, vec![b'a'; 256]).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_dom_256, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    seq += 1;
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_vl(&sf::DOMAIN),
        Some(vec![b'a'; 256].as_slice())
    );

    let mut tx_dom_clr = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_dom_clr.set_vl(sf::DOMAIN, Vec::new()).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_dom_clr, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    seq += 1;
    assert!(!read_account(&view, &alice)
        .unwrap()
        .unwrap()
        .contains(&sf::DOMAIN));

    // 4. MessageKey: invalid -> telBAD_PUBLIC_KEY, valid sets, empty clears.
    let mut tx_mk_bad = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_mk_bad
        .set_vl(sf::MESSAGE_KEY, b"NOT_REALLY_A_PUBKEY".to_vec())
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_mk_bad, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TelBadPublicKey
    );

    let mut tx_mk_ok = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_mk_ok
        .set_vl(sf::MESSAGE_KEY, bpk.as_bytes().to_vec())
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_mk_ok, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    seq += 1;
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_vl(&sf::MESSAGE_KEY),
        Some(bpk.as_bytes().as_slice())
    );

    let mut tx_mk_clr = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_mk_clr.set_vl(sf::MESSAGE_KEY, Vec::new()).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_mk_clr, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    seq += 1;
    assert!(!read_account(&view, &alice)
        .unwrap()
        .unwrap()
        .contains(&sf::MESSAGE_KEY));

    // 5. TransferRate & TickSize validation & sentinel clears.
    for bad_rate in [QUALITY_ONE - 1, 2 * QUALITY_ONE + 1] {
        let mut tx = base_tx(TransactionType::AccountSet, alice, seq, 10);
        tx.set_u32(sf::TRANSFER_RATE, bad_rate).unwrap();
        assert_eq!(
            apply_transaction(&mut view, sign_tx(tx, &apk, &ask), ApplyFlags::NONE)
                .unwrap()
                .ter,
            TER::TemBadTransferRate
        );
    }
    let mut tx_tr = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_tr.set_u32(sf::TRANSFER_RATE, 1_100_000_000).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_tr, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    seq += 1;
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_u32(&sf::TRANSFER_RATE),
        Some(1_100_000_000)
    );
    let mut tx_tr_clr = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_tr_clr.set_u32(sf::TRANSFER_RATE, QUALITY_ONE).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_tr_clr, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    seq += 1;
    assert!(!read_account(&view, &alice)
        .unwrap()
        .unwrap()
        .contains(&sf::TRANSFER_RATE));

    for bad_tick in [2u8, 17] {
        let mut tx = base_tx(TransactionType::AccountSet, alice, seq, 10);
        tx.set_u8(sf::TICK_SIZE, bad_tick).unwrap();
        assert_eq!(
            apply_transaction(&mut view, sign_tx(tx, &apk, &ask), ApplyFlags::NONE)
                .unwrap()
                .ter,
            TER::TemBadTickSize
        );
    }
    let mut tx_ts = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_ts.set_u8(sf::TICK_SIZE, 5).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_ts, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    seq += 1;
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_u8(&sf::TICK_SIZE),
        Some(5)
    );
    let mut tx_ts_clr = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_ts_clr.set_u8(sf::TICK_SIZE, 16).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_ts_clr, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    seq += 1;
    assert!(!read_account(&view, &alice)
        .unwrap()
        .unwrap()
        .contains(&sf::TICK_SIZE));

    // 6. EmailHash & WalletLocator sentinel clears + NFTokenMinter.
    let nonzero_email = Hash128([0x11; 16]);
    let mut tx_email_set = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_email_set
        .set_h128(sf::EMAIL_HASH, nonzero_email)
        .unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_email_set, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TesSuccess
    );
    seq += 1;
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_h128(&sf::EMAIL_HASH),
        Some(nonzero_email)
    );

    let mut tx_email_clr = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_email_clr
        .set_h128(sf::EMAIL_HASH, Hash128::ZERO)
        .unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_email_clr, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TesSuccess
    );
    seq += 1;
    assert!(!read_account(&view, &alice)
        .unwrap()
        .unwrap()
        .contains(&sf::EMAIL_HASH));

    let nonzero_locator = Hash256([0x22; 32]);
    let mut tx_loc_set = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_loc_set
        .set_h256(sf::WALLET_LOCATOR, nonzero_locator)
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_loc_set, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    seq += 1;
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_h256(&sf::WALLET_LOCATOR),
        Some(nonzero_locator)
    );

    let mut tx_loc_clr = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_loc_clr
        .set_h256(sf::WALLET_LOCATOR, Hash256::ZERO)
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_loc_clr, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    seq += 1;
    assert!(!read_account(&view, &alice)
        .unwrap()
        .unwrap()
        .contains(&sf::WALLET_LOCATOR));

    let mut tx_minter_bad = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_minter_bad
        .set_u32(sf::SET_FLAG, ASF_AUTHORIZED_NFTOKEN_MINTER)
        .unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_minter_bad, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TemMalformed
    );

    let mut tx_minter = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_minter
        .set_u32(sf::SET_FLAG, ASF_AUTHORIZED_NFTOKEN_MINTER)
        .unwrap();
    tx_minter.set_account(sf::NFTOKEN_MINTER, bob).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_minter, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    seq += 1;
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_account(&sf::NFTOKEN_MINTER),
        Some(bob)
    );

    let mut tx_minter_clr_bad = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_minter_clr_bad
        .set_u32(sf::CLEAR_FLAG, ASF_AUTHORIZED_NFTOKEN_MINTER)
        .unwrap();
    tx_minter_clr_bad
        .set_account(sf::NFTOKEN_MINTER, bob)
        .unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_minter_clr_bad, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TemMalformed
    );

    let mut tx_minter_clr = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_minter_clr
        .set_u32(sf::CLEAR_FLAG, ASF_AUTHORIZED_NFTOKEN_MINTER)
        .unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_minter_clr, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TesSuccess
    );
    seq += 1;
    assert!(!read_account(&view, &alice)
        .unwrap()
        .unwrap()
        .contains(&sf::NFTOKEN_MINTER));

    // 7. AccountTxnID tracking: enable -> Hash256::ZERO -> next tx stamps tx_id -> clear.
    let mut tx_atxn_on = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_atxn_on
        .set_u32(sf::SET_FLAG, ASF_ACCOUNT_TXN_ID)
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_atxn_on, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    seq += 1;
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_h256(&sf::ACCOUNT_TXN_ID),
        Some(Hash256::ZERO)
    );

    let mut tx_atxn_clr = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_atxn_clr
        .set_u32(sf::CLEAR_FLAG, ASF_ACCOUNT_TXN_ID)
        .unwrap();
    tx_atxn_clr
        .set_h256(sf::ACCOUNT_TXN_ID, Hash256::ZERO)
        .unwrap();
    let res = apply_transaction(
        &mut view,
        sign_tx(tx_atxn_clr, &apk, &ask),
        ApplyFlags::NONE,
    )
    .unwrap();
    assert_eq!(res.ter, TER::TesSuccess);
    assert!(!read_account(&view, &alice)
        .unwrap()
        .unwrap()
        .contains(&sf::ACCOUNT_TXN_ID));
}

#[test]
fn account_set_contradictions_freeze_clawback_and_owner_dir_checks() {
    let (apk, ask, alice) = keypair(12, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(13, KeyType::Secp256k1);
    let mut view = setup_ledger(&[(alice, 500 * XRP, 1)], Rules::mainnet_defaults(), false);
    let mut seq = 1u32;

    // Contradictory flags -> TemInvalidFlag.
    let mut tx_same = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_same.set_u32(sf::SET_FLAG, ASF_REQUIRE_DEST).unwrap();
    tx_same.set_u32(sf::CLEAR_FLAG, ASF_REQUIRE_DEST).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_same, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemInvalidFlag
    );

    let mut tx_mix = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_mix
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_ALLOW_XRP)
        .unwrap();
    tx_mix.set_u32(sf::SET_FLAG, ASF_DISALLOW_XRP).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_mix, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemInvalidFlag
    );

    let mut tx_legacy_mix = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_legacy_mix
        .set_u32(
            sf::FLAGS,
            TF_FULLY_CANONICAL_SIG | TF_REQUIRE_AUTH | TF_OPTIONAL_AUTH,
        )
        .unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_legacy_mix, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TemInvalidFlag
    );

    let mut tx_dest_mix = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_dest_mix
        .set_u32(
            sf::FLAGS,
            TF_FULLY_CANONICAL_SIG | TF_REQUIRE_DEST_TAG | TF_OPTIONAL_DEST_TAG,
        )
        .unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_dest_mix, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TemInvalidFlag
    );

    // Bad tx flag bit (0x0040_0000 is disallowed by TF_ACCOUNT_SET_MASK).
    let mut tx_bad_flag = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_bad_flag
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | 0x0040_0000)
        .unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_bad_flag, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TemInvalidFlag
    );

    // DisableMaster without alt key -> tecNO_ALTERNATIVE_KEY (fee claimed, seq incremented).
    let mut tx_dm_fail = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_dm_fail
        .set_u32(sf::SET_FLAG, ASF_DISABLE_MASTER)
        .unwrap();
    let res =
        apply_transaction(&mut view, sign_tx(tx_dm_fail, &apk, &ask), ApplyFlags::NONE).unwrap();
    assert_eq!(res.ter, TER::TecNoAlternativeKey);
    assert!(res.applied);
    seq += 1;

    // Set regular key, then try NoFreeze signed by regular key -> tecNEED_MASTER_KEY.
    let mut tx_rk = base_tx(TransactionType::SetRegularKey, alice, seq, 10);
    tx_rk.set_account(sf::REGULAR_KEY, bob).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_rk, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    seq += 1;

    let mut tx_nf_reg = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_nf_reg.set_u32(sf::SET_FLAG, ASF_NO_FREEZE).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_nf_reg, &bpk, &bsk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecNeedMasterKey
    );
    seq += 1;

    // RequireAuth & AllowTrustLineClawback with non-empty ownerDir:
    // RequireAuth -> terOWNERS under RETRY, tecOWNERS without RETRY;
    // AllowTrustLineClawback -> ALWAYS tecOWNERS even under RETRY!
    {
        let mut sb = xrpl_tx_engine::Sandbox::new(&view, ApplyFlags::NONE);
        owner_dir_add(&mut sb, &alice, Hash256([0xAA; 32])).unwrap();
        sb.into_commit()
            .apply_to_open_view(
                &mut view,
                &STObject::new(),
                Hash256([0x11; 32]),
                TER::TesSuccess,
                None,
            )
            .unwrap();
    }
    let mut tx_ra = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_ra.set_u32(sf::SET_FLAG, ASF_REQUIRE_AUTH).unwrap();
    let res_retry = apply_transaction(
        &mut view,
        sign_tx(tx_ra.clone(), &apk, &ask),
        ApplyFlags::RETRY,
    )
    .unwrap();
    assert_eq!(res_retry.ter, TER::TerOwners);
    assert!(!res_retry.applied);
    let res_no_retry =
        apply_transaction(&mut view, sign_tx(tx_ra, &apk, &ask), ApplyFlags::NONE).unwrap();
    assert_eq!(res_no_retry.ter, TER::TecOwners);
    assert!(res_no_retry.applied);
    seq += 1;

    let mut tx_cb_retry = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_cb_retry
        .set_u32(sf::SET_FLAG, ASF_ALLOW_TRUST_LINE_CLAWBACK)
        .unwrap();
    let res_cb = apply_transaction(
        &mut view,
        sign_tx(tx_cb_retry, &apk, &ask),
        ApplyFlags::RETRY,
    )
    .unwrap();
    assert_eq!(res_cb.ter, TER::TecOwners);
    assert!(!res_cb.applied);

    // Master key sets GlobalFreeze + NoFreeze; ClearFlag NoFreeze ignored; ClearFlag GlobalFreeze ignored!
    let mut tx_gf = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_gf.set_u32(sf::SET_FLAG, ASF_GLOBAL_FREEZE).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_gf, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    seq += 1;

    let mut tx_nf = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_nf.set_u32(sf::SET_FLAG, ASF_NO_FREEZE).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_nf, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    seq += 1;

    let mut tx_clr_nf = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_clr_nf.set_u32(sf::CLEAR_FLAG, ASF_NO_FREEZE).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_clr_nf, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    seq += 1;
    let mut tx_clr_gf = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_clr_gf
        .set_u32(sf::CLEAR_FLAG, ASF_GLOBAL_FREEZE)
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_clr_gf, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    seq += 1;
    let sle = read_account(&view, &alice).unwrap().unwrap();
    assert!(sle.is_flag(LSF_NO_FREEZE));
    assert!(sle.is_flag(LSF_GLOBAL_FREEZE));

    // AllowTrustLineClawback rejected when lsfNoFreeze is set -> tecNO_PERMISSION.
    let mut tx_cb_perm = base_tx(TransactionType::AccountSet, alice, seq, 10);
    tx_cb_perm
        .set_u32(sf::SET_FLAG, ASF_ALLOW_TRUST_LINE_CLAWBACK)
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_cb_perm, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecNoPermission
    );

    // Also verify AllowTrustLineLocking (17) is ignored when TOKEN_ESCROW is disabled.
    let mut view_no_te = setup_ledger(&[(alice, 500 * XRP, 1)], Rules::empty(), false);
    let mut tx_lock = base_tx(TransactionType::AccountSet, alice, 1, 10);
    tx_lock
        .set_u32(sf::SET_FLAG, ASF_ALLOW_TRUST_LINE_LOCKING)
        .unwrap();
    assert_eq!(
        apply_transaction(
            &mut view_no_te,
            sign_tx(tx_lock, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TesSuccess
    );
    assert!(!read_account(&view_no_te, &alice)
        .unwrap()
        .unwrap()
        .is_flag(LSF_ALLOW_TRUST_LINE_LOCKING));

    // And Clawback vs NoFreeze mutual exclusion in reverse: Clawback on empty dir -> NoFreeze fails tecNO_PERMISSION.
    let mut tx_cb_ok = base_tx(TransactionType::AccountSet, alice, 2, 10);
    tx_cb_ok
        .set_u32(sf::SET_FLAG, ASF_ALLOW_TRUST_LINE_CLAWBACK)
        .unwrap();
    assert_eq!(
        apply_transaction(
            &mut view_no_te,
            sign_tx(tx_cb_ok, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TesSuccess
    );
    assert!(read_account(&view_no_te, &alice)
        .unwrap()
        .unwrap()
        .is_flag(LSF_ALLOW_TRUST_LINE_CLAWBACK));
    let mut tx_nf_after_cb = base_tx(TransactionType::AccountSet, alice, 3, 10);
    tx_nf_after_cb.set_u32(sf::SET_FLAG, ASF_NO_FREEZE).unwrap();
    assert_eq!(
        apply_transaction(
            &mut view_no_te,
            sign_tx(tx_nf_after_cb, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TecNoPermission
    );
}

// ============================================================================
// 3. SetRegularKey Differential Tests (SetRegularKey_test.cpp)
// ============================================================================

#[test]
fn set_regular_key_free_password_spent_disable_master_and_revoke() {
    let (apk, ask, alice) = keypair(20, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(21, KeyType::Secp256k1);
    let (cpk, csk, carol) = keypair(22, KeyType::Ed25519);

    // Open view to test TelInsufFeeP on second zero-fee transaction.
    let mut view = setup_ledger(&[(alice, 500 * XRP, 1)], Rules::mainnet_defaults(), true);

    // Setting self as regular key -> TemBadRegKey.
    let mut tx_self = base_tx(TransactionType::SetRegularKey, alice, 1, 10);
    tx_self.set_account(sf::REGULAR_KEY, alice).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_self, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemBadRegKey
    );

    // Universal mask flag rejected -> TemInvalidFlag.
    let mut tx_bad_flag = base_tx(TransactionType::SetRegularKey, alice, 1, 10);
    tx_bad_flag
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SELL)
        .unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_bad_flag, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TemInvalidFlag
    );

    // First SetRegularKey signed by master key with Fee = 0 succeeds and sets LSF_PASSWORD_SPENT.
    let mut tx_free = base_tx(TransactionType::SetRegularKey, alice, 1, 0);
    tx_free.set_account(sf::REGULAR_KEY, bob).unwrap();
    let res = apply_transaction(&mut view, sign_tx(tx_free, &apk, &ask), ApplyFlags::NONE).unwrap();
    assert_eq!(res.ter, TER::TesSuccess);
    let sle = read_account(&view, &alice).unwrap().unwrap();
    assert!(sle.is_flag(LSF_PASSWORD_SPENT));
    assert_eq!(sle.get_account(&sf::REGULAR_KEY), Some(bob));

    // Second SetRegularKey with Fee = 0 fails with TelInsufFeeP on open ledger.
    let mut tx_free2 = base_tx(TransactionType::SetRegularKey, alice, 2, 0);
    tx_free2.set_account(sf::REGULAR_KEY, carol).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_free2, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TelInsufFeeP
    );

    // Disable master key (signed by master key).
    let mut tx_dm = base_tx(TransactionType::AccountSet, alice, 2, 10);
    tx_dm.set_u32(sf::SET_FLAG, ASF_DISABLE_MASTER).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_dm, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    // Master key now gets TefMasterDisabled.
    let tx_master_fail = sign_tx(
        base_tx(TransactionType::AccountSet, alice, 3, 10),
        &apk,
        &ask,
    );
    assert_eq!(
        apply_transaction(&mut view, tx_master_fail, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TefMasterDisabled
    );

    // Clearing RegularKey while master is disabled and no SignerList -> TecNoAlternativeKey.
    let tx_clr_fail = sign_tx(
        base_tx(TransactionType::SetRegularKey, alice, 3, 10),
        &bpk,
        &bsk,
    );
    assert_eq!(
        apply_transaction(&mut view, tx_clr_fail, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecNoAlternativeKey
    );
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_account(&sf::REGULAR_KEY),
        Some(bob)
    );

    // Regular key can re-enable master key, then revoke itself, and old regular key gets TefBadAuth.
    let mut tx_enable_master = base_tx(TransactionType::AccountSet, alice, 4, 10);
    tx_enable_master
        .set_u32(sf::CLEAR_FLAG, ASF_DISABLE_MASTER)
        .unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_enable_master, &bpk, &bsk),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TesSuccess
    );

    let tx_revoke = sign_tx(
        base_tx(TransactionType::SetRegularKey, alice, 5, 10),
        &bpk,
        &bsk,
    );
    assert_eq!(
        apply_transaction(&mut view, tx_revoke, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert!(!read_account(&view, &alice)
        .unwrap()
        .unwrap()
        .contains(&sf::REGULAR_KEY));

    let tx_old_reg = sign_tx(
        base_tx(TransactionType::AccountSet, alice, 6, 10),
        &bpk,
        &bsk,
    );
    assert_eq!(
        apply_transaction(&mut view, tx_old_reg, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TefBadAuth
    );

    // Carol cannot sign either.
    let tx_carol = sign_tx(
        base_tx(TransactionType::AccountSet, alice, 6, 10),
        &cpk,
        &csk,
    );
    assert_eq!(
        apply_transaction(&mut view, tx_carol, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TefBadAuth
    );
}

// ============================================================================
// 4. SignerListSet Differential Tests (MultiSign_test.cpp)
// ============================================================================

fn make_signer_entries(entries: &[(AccountId, u16, Option<Hash256>)]) -> STArray {
    let mut arr = STArray::new();
    for &(acct, weight, locator) in entries {
        let mut obj = STObject::new();
        obj.set_account(sf::ACCOUNT, acct).unwrap();
        obj.set_u16(sf::SIGNER_WEIGHT, weight).unwrap();
        if let Some(loc) = locator {
            obj.set_h256(sf::WALLET_LOCATOR, loc).unwrap();
        }
        arr.push(sf::SIGNER_ENTRY, obj).unwrap();
    }
    arr
}

#[test]
fn signer_list_set_preflight_precedence_reserve_multisig_and_destroy() {
    let (apk, ask, alice) = keypair(30, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(31, KeyType::Secp256k1);
    let (cpk, csk, carol) = keypair(32, KeyType::Ed25519);

    let fees = FeeSettings::default();
    let res1 = fees.account_reserve(1, 1); // 250 XRP with defaults (200 + 50)
    let mut view = setup_ledger(&[(alice, res1 - 1, 1)], Rules::mainnet_defaults(), false);

    // Preflight error precedence checks:
    // 1. Missing SignerQuorum -> TemMalformed
    let tx_no_q = base_tx(TransactionType::SignerListSet, alice, 1, 10);
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_no_q, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemMalformed
    );

    // 2. Quorum > 0 without SignerEntries -> TemMalformed
    let mut tx_q_no_e = base_tx(TransactionType::SignerListSet, alice, 1, 10);
    tx_q_no_e.set_u32(sf::SIGNER_QUORUM, 1).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_q_no_e, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemMalformed
    );

    // 3. Quorum == 0 WITH SignerEntries -> TemMalformed
    let mut tx_q0_with_e = base_tx(TransactionType::SignerListSet, alice, 1, 10);
    tx_q0_with_e.set_u32(sf::SIGNER_QUORUM, 0).unwrap();
    tx_q0_with_e
        .set_array(sf::SIGNER_ENTRIES, make_signer_entries(&[(bob, 1, None)]))
        .unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_q0_with_e, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TemMalformed
    );

    // 4. 33 entries EVEN WITH weight == 0 -> TemMalformed (count checked BEFORE weight!)
    let mut too_many = Vec::new();
    for i in 0..33u8 {
        let (_, _, acct) = keypair(100 + i, KeyType::Ed25519);
        too_many.push((acct, 0u16, None));
    }
    let mut tx_33 = base_tx(TransactionType::SignerListSet, alice, 1, 10);
    tx_33.set_u32(sf::SIGNER_QUORUM, 1).unwrap();
    tx_33
        .set_array(sf::SIGNER_ENTRIES, make_signer_entries(&too_many))
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_33, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemMalformed
    );

    // 5. Duplicate signer EVEN WITH weight == 0 -> TemBadSigner (checked BEFORE weight!)
    let mut tx_dup = base_tx(TransactionType::SignerListSet, alice, 1, 10);
    tx_dup.set_u32(sf::SIGNER_QUORUM, 1).unwrap();
    tx_dup
        .set_array(
            sf::SIGNER_ENTRIES,
            make_signer_entries(&[(bob, 0, None), (bob, 1, None)]),
        )
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_dup, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemBadSigner
    );

    // 6. Zero weight -> TemBadWeight
    let mut tx_w0 = base_tx(TransactionType::SignerListSet, alice, 1, 10);
    tx_w0.set_u32(sf::SIGNER_QUORUM, 1).unwrap();
    tx_w0
        .set_array(sf::SIGNER_ENTRIES, make_signer_entries(&[(bob, 0, None)]))
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_w0, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemBadWeight
    );

    // 7. Self-signer -> TemBadSigner
    let mut tx_self = base_tx(TransactionType::SignerListSet, alice, 1, 10);
    tx_self.set_u32(sf::SIGNER_QUORUM, 1).unwrap();
    tx_self
        .set_array(sf::SIGNER_ENTRIES, make_signer_entries(&[(alice, 1, None)]))
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_self, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemBadSigner
    );

    // 8. Unreachable quorum -> TemBadQuorum
    let mut tx_quorum = base_tx(TransactionType::SignerListSet, alice, 1, 10);
    tx_quorum.set_u32(sf::SIGNER_QUORUM, 3).unwrap();
    tx_quorum
        .set_array(
            sf::SIGNER_ENTRIES,
            make_signer_entries(&[(bob, 1, None), (carol, 1, None)]),
        )
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_quorum, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemBadQuorum
    );

    // 9. Reserve check uses pre_fee_balance: balance = res1 - 1 -> TecInsufficientReserve.
    let loc_bob = Hash256([0xBB; 32]);
    let mut tx_set = base_tx(TransactionType::SignerListSet, alice, 1, 10);
    tx_set.set_u32(sf::SIGNER_QUORUM, 2).unwrap();
    tx_set
        .set_array(
            sf::SIGNER_ENTRIES,
            make_signer_entries(&[(carol, 1, None), (bob, 1, Some(loc_bob))]),
        )
        .unwrap();
    let res = apply_transaction(
        &mut view,
        sign_tx(tx_set.clone(), &apk, &ask),
        ApplyFlags::NONE,
    )
    .unwrap();
    assert_eq!(res.ter, TER::TecInsufficientReserve);
    assert!(res.applied);

    // Fund alice with exactly res1, so pre_fee_balance == res1 (even though post-fee is res1 - 10).
    let mut view2 = setup_ledger(&[(alice, res1, 1)], Rules::mainnet_defaults(), false);
    let res2 =
        apply_transaction(&mut view2, sign_tx(tx_set, &apk, &ask), ApplyFlags::NONE).unwrap();
    assert_eq!(res2.ter, TER::TesSuccess);
    assert!(res2.applied);

    // Verify SignerList SLE fields (sorted entries, WalletLocator, LSF_ONE_OWNER_COUNT, SignerListID=0, sfOwner).
    let sl = view2.read(&Keylet::signers(&alice)).unwrap().unwrap();
    assert!(sl.is_flag(LSF_ONE_OWNER_COUNT));
    assert_eq!(sl.get_u32(&sf::SIGNER_LIST_ID), Some(0));
    assert_eq!(sl.get_u32(&sf::SIGNER_QUORUM), Some(2));
    assert_eq!(sl.get_account(&sf::OWNER), Some(alice));
    let stored_entries = sl.get_array(&sf::SIGNER_ENTRIES).unwrap();
    assert_eq!(stored_entries.len(), 2);
    let first_acct = stored_entries.0[0].1.get_account(&sf::ACCOUNT).unwrap();
    let second_acct = stored_entries.0[1].1.get_account(&sf::ACCOUNT).unwrap();
    assert!(first_acct < second_acct);
    assert_eq!(
        read_account(&view2, &alice)
            .unwrap()
            .unwrap()
            .get_u32(&sf::OWNER_COUNT),
        Some(1)
    );

    // Disable master key (now valid because SignerList exists!), then multisign an AccountSet!
    let mut tx_dm = base_tx(TransactionType::AccountSet, alice, 2, 10);
    tx_dm.set_u32(sf::SET_FLAG, ASF_DISABLE_MASTER).unwrap();
    assert_eq!(
        apply_transaction(&mut view2, sign_tx(tx_dm, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    let mut tx_ms_as = base_tx(TransactionType::AccountSet, alice, 3, 30);
    tx_ms_as.set_u32(sf::SET_FLAG, ASF_REQUIRE_DEST).unwrap();
    let tx_ms_as = multisign_tx(tx_ms_as, &[(&bob, &bpk, &bsk), (&carol, &cpk, &csk)]);
    assert_eq!(
        apply_transaction(&mut view2, tx_ms_as, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert!(read_account(&view2, &alice)
        .unwrap()
        .unwrap()
        .is_flag(LSF_REQUIRE_DEST_TAG));

    // Destroy while master disabled and no RegularKey -> TecNoAlternativeKey!
    let mut tx_destroy = base_tx(TransactionType::SignerListSet, alice, 4, 30);
    tx_destroy.set_u32(sf::SIGNER_QUORUM, 0).unwrap();
    let tx_destroy_ms = multisign_tx(
        tx_destroy.clone(),
        &[(&bob, &bpk, &bsk), (&carol, &cpk, &csk)],
    );
    assert_eq!(
        apply_transaction(&mut view2, tx_destroy_ms, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecNoAlternativeKey
    );

    // Re-enable master via multisig, then destroy SignerList -> OwnerCount drops to 0 and root dir is removed (`keep_root=false`)!
    let mut tx_en_m = base_tx(TransactionType::AccountSet, alice, 5, 30);
    tx_en_m.set_u32(sf::CLEAR_FLAG, ASF_DISABLE_MASTER).unwrap();
    let tx_en_m = multisign_tx(tx_en_m, &[(&bob, &bpk, &bsk), (&carol, &cpk, &csk)]);
    assert_eq!(
        apply_transaction(&mut view2, tx_en_m, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    let mut tx_destroy2 = base_tx(TransactionType::SignerListSet, alice, 6, 10);
    tx_destroy2.set_u32(sf::SIGNER_QUORUM, 0).unwrap();
    assert_eq!(
        apply_transaction(
            &mut view2,
            sign_tx(tx_destroy2, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TesSuccess
    );
    assert!(view2.read(&Keylet::signers(&alice)).unwrap().is_none());
    assert!(view2
        .read(&Keylet::page(Keylet::owner_dir(&alice).key, 0))
        .unwrap()
        .is_none());
    assert_eq!(
        read_account(&view2, &alice)
            .unwrap()
            .unwrap()
            .get_u32(&sf::OWNER_COUNT),
        Some(0)
    );

    // Idempotent second destroy succeeds.
    let mut tx_destroy3 = base_tx(TransactionType::SignerListSet, alice, 7, 10);
    tx_destroy3.set_u32(sf::SIGNER_QUORUM, 0).unwrap();
    assert_eq!(
        apply_transaction(
            &mut view2,
            sign_tx(tx_destroy3, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TesSuccess
    );
}

#[test]
fn signer_list_set_fix_invalid_tx_flags_and_legacy_owner_count() {
    let (apk, ask, alice) = keypair(35, KeyType::Ed25519);
    let (_bpk, _bsk, bob) = keypair(36, KeyType::Secp256k1);

    // Without FIX_INVALID_TX_FLAGS: tfPassive is accepted; sfOwner is omitted without FIX_INCLUDE_KEYLET_FIELDS.
    let mut view_legacy = setup_ledger(&[(alice, 500 * XRP, 1)], Rules::empty(), false);
    let mut tx = base_tx(TransactionType::SignerListSet, alice, 1, 10);
    tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_PASSIVE)
        .unwrap();
    tx.set_u32(sf::SIGNER_QUORUM, 1).unwrap();
    tx.set_array(sf::SIGNER_ENTRIES, make_signer_entries(&[(bob, 1, None)]))
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view_legacy, sign_tx(tx, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    let sl = view_legacy.read(&Keylet::signers(&alice)).unwrap().unwrap();
    assert!(!sl.contains(&sf::OWNER));

    // With FIX_INVALID_TX_FLAGS: tfPassive -> TemInvalidFlag.
    let mut view_modern = setup_ledger(&[(alice, 500 * XRP, 1)], Rules::mainnet_defaults(), false);
    let mut tx2 = base_tx(TransactionType::SignerListSet, alice, 1, 10);
    tx2.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_PASSIVE)
        .unwrap();
    tx2.set_u32(sf::SIGNER_QUORUM, 1).unwrap();
    tx2.set_array(sf::SIGNER_ENTRIES, make_signer_entries(&[(bob, 1, None)]))
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view_modern, sign_tx(tx2, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemInvalidFlag
    );
}

// ============================================================================
// 5. TicketCreate Differential Tests (Ticket_test.cpp)
// ============================================================================

#[test]
fn ticket_create_bounds_threshold_250_reserve_and_ticket_consumption() {
    let (apk, ask, alice) = keypair(40, KeyType::Ed25519);
    let fees = FeeSettings::default();

    // Insufficient reserve for 1 ticket (pre_fee_balance = reserve(1) - 1) -> TecInsufficientReserve.
    let res1 = fees.account_reserve(1, 1);
    let mut view_low = setup_ledger(&[(alice, res1 - 1, 1)], Rules::mainnet_defaults(), false);
    let mut tx_low = base_tx(TransactionType::TicketCreate, alice, 1, 10);
    tx_low.set_u32(sf::TICKET_COUNT, 1).unwrap();
    assert_eq!(
        apply_transaction(&mut view_low, sign_tx(tx_low, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecInsufficientReserve
    );

    // Preflight bounds: 0 and 251 -> TemInvalidCount.
    let mut view = setup_ledger(
        &[(alice, 20_000 * XRP, 1)],
        Rules::mainnet_defaults(),
        false,
    );
    for bad_cnt in [0u32, 251] {
        let mut tx = base_tx(TransactionType::TicketCreate, alice, 1, 10);
        tx.set_u32(sf::TICKET_COUNT, bad_cnt).unwrap();
        assert_eq!(
            apply_transaction(&mut view, sign_tx(tx, &apk, &ask), ApplyFlags::NONE)
                .unwrap()
                .ter,
            TER::TemInvalidCount
        );
    }

    // Create 250 tickets starting at Sequence = 1 -> first ticket is Sequence 2!
    let mut tx_250 = base_tx(TransactionType::TicketCreate, alice, 1, 10);
    tx_250.set_u32(sf::TICKET_COUNT, 250).unwrap();
    let res = apply_transaction(&mut view, sign_tx(tx_250, &apk, &ask), ApplyFlags::NONE).unwrap();
    assert_eq!(res.ter, TER::TesSuccess);
    assert!(res.applied);
    let sle = read_account(&view, &alice).unwrap().unwrap();
    assert_eq!(sle.get_u32(&sf::SEQUENCE), Some(252));
    assert_eq!(sle.get_u32(&sf::TICKET_COUNT), Some(250));
    assert_eq!(sle.get_u32(&sf::OWNER_COUNT), Some(250));
    assert!(view.read(&Keylet::ticket(&alice, 2)).unwrap().is_some());
    assert!(view.read(&Keylet::ticket(&alice, 251)).unwrap().is_some());

    // At 250 tickets:
    // - Sequence-based TicketCreate(1) -> TecDirFull (250 + 1 - 0 > 250)
    //   Under RETRY, TecDirFull does NOT consume Sequence 252; without RETRY, it consumes 252 -> 253!
    let mut tx_seq_over = base_tx(TransactionType::TicketCreate, alice, 252, 10);
    tx_seq_over.set_u32(sf::TICKET_COUNT, 1).unwrap();
    let res_retry = apply_transaction(
        &mut view,
        sign_tx(tx_seq_over.clone(), &apk, &ask),
        ApplyFlags::RETRY,
    )
    .unwrap();
    assert_eq!(res_retry.ter, TER::TecDirFull);
    assert!(!res_retry.applied);
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_u32(&sf::SEQUENCE),
        Some(252)
    );

    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_seq_over, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TecDirFull
    );
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_u32(&sf::SEQUENCE),
        Some(253)
    );

    // - Ticket-based TicketCreate(2) -> TecDirFull (250 + 2 - 1 = 251 > 250)
    let mut tx_tkt_2 = base_ticket_tx(TransactionType::TicketCreate, alice, 2, 10);
    tx_tkt_2.set_u32(sf::TICKET_COUNT, 2).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_tkt_2, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecDirFull
    );
    // Note: TecDirFull happened in preclaim, and WITHOUT RETRY it still claims fee & deletes ticket 2!
    let sle_after_tec = read_account(&view, &alice).unwrap().unwrap();
    assert_eq!(sle_after_tec.get_u32(&sf::TICKET_COUNT), Some(249));
    assert_eq!(sle_after_tec.get_u32(&sf::OWNER_COUNT), Some(249));
    assert!(view.read(&Keylet::ticket(&alice, 2)).unwrap().is_none());

    // Now at 249 tickets: Ticket-based TicketCreate(2) using ticket 3 -> 249 + 2 - 1 = 250 -> TesSuccess!
    let mut tx_tkt_2_ok = base_ticket_tx(TransactionType::TicketCreate, alice, 3, 10);
    tx_tkt_2_ok.set_u32(sf::TICKET_COUNT, 2).unwrap();
    let res_ok = apply_transaction(
        &mut view,
        sign_tx(tx_tkt_2_ok, &apk, &ask),
        ApplyFlags::NONE,
    )
    .unwrap();
    assert_eq!(res_ok.ter, TER::TesSuccess);
    let sle_final = read_account(&view, &alice).unwrap().unwrap();
    assert_eq!(sle_final.get_u32(&sf::TICKET_COUNT), Some(250));
    assert_eq!(sle_final.get_u32(&sf::OWNER_COUNT), Some(250));
    assert_eq!(sle_final.get_u32(&sf::SEQUENCE), Some(255));
    assert!(view.read(&Keylet::ticket(&alice, 253)).unwrap().is_some());
    assert!(view.read(&Keylet::ticket(&alice, 254)).unwrap().is_some());

    // Ticket-based TicketCreate(1) at 250 tickets using ticket 4 -> 250 + 1 - 1 = 250 -> TesSuccess!
    let mut tx_tkt_1_ok = base_ticket_tx(TransactionType::TicketCreate, alice, 4, 10);
    tx_tkt_1_ok.set_u32(sf::TICKET_COUNT, 1).unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_tkt_1_ok, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TesSuccess
    );
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_u32(&sf::SEQUENCE),
        Some(256)
    );
}

#[test]
fn ticket_create_sequence_near_u32_max_never_panics_and_is_deterministic() {
    let (apk, ask, alice) = keypair(41, KeyType::Ed25519);

    // 1. Sequence = u32::MAX - 2, TicketCount = 5 (first_ticket_seq = u32::MAX - 1 -> would overflow u32).
    let mut view = setup_ledger(
        &[(alice, 2_000 * XRP, u32::MAX - 2)],
        Rules::mainnet_defaults(),
        false,
    );
    let mut tx_overflow = base_tx(TransactionType::TicketCreate, alice, u32::MAX - 2, 10);
    tx_overflow.set_u32(sf::TICKET_COUNT, 5).unwrap();

    // Under RETRY, TecDirFull does not mutate Sequence or Balance.
    let res_retry = apply_transaction(
        &mut view,
        sign_tx(tx_overflow.clone(), &apk, &ask),
        ApplyFlags::RETRY,
    )
    .unwrap();
    assert_eq!(res_retry.ter, TER::TecDirFull);
    assert!(!res_retry.applied);
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_u32(&sf::SEQUENCE),
        Some(u32::MAX - 2)
    );

    // Under NONE (closed ledger), TecDirFull claims fee and advances Sequence to u32::MAX - 1 without panic or wrapping.
    let res_apply = apply_transaction(
        &mut view,
        sign_tx(tx_overflow, &apk, &ask),
        ApplyFlags::NONE,
    )
    .unwrap();
    assert_eq!(res_apply.ter, TER::TecDirFull);
    assert!(res_apply.applied);
    let sle = read_account(&view, &alice).unwrap().unwrap();
    assert_eq!(sle.get_u32(&sf::SEQUENCE), Some(u32::MAX - 1));
    assert_eq!(sle.get_u32(&sf::OWNER_COUNT), Some(0));
    assert!(!sle.contains(&sf::TICKET_COUNT));
    assert!(view
        .read(&Keylet::ticket(&alice, u32::MAX - 1))
        .unwrap()
        .is_none());
    assert!(view
        .read(&Keylet::ticket(&alice, u32::MAX))
        .unwrap()
        .is_none());
    assert!(view.read(&Keylet::ticket(&alice, 0)).unwrap().is_none());

    // 2. Exact boundary that fits: Sequence = u32::MAX - 2, TicketCount = 1 -> creates ticket u32::MAX - 1, Sequence becomes u32::MAX.
    let (bpk, bsk, bob) = keypair(42, KeyType::Secp256k1);
    let mut view_fit = setup_ledger(
        &[(bob, 2_000 * XRP, u32::MAX - 2)],
        Rules::mainnet_defaults(),
        false,
    );
    let mut tx_fit = base_tx(TransactionType::TicketCreate, bob, u32::MAX - 2, 10);
    tx_fit.set_u32(sf::TICKET_COUNT, 1).unwrap();
    let res_fit =
        apply_transaction(&mut view_fit, sign_tx(tx_fit, &bpk, &bsk), ApplyFlags::NONE).unwrap();
    assert_eq!(res_fit.ter, TER::TesSuccess);
    assert!(res_fit.applied);
    let bob_sle = read_account(&view_fit, &bob).unwrap().unwrap();
    assert_eq!(bob_sle.get_u32(&sf::SEQUENCE), Some(u32::MAX));
    assert_eq!(bob_sle.get_u32(&sf::TICKET_COUNT), Some(1));
    assert_eq!(bob_sle.get_u32(&sf::OWNER_COUNT), Some(1));
    assert!(view_fit
        .read(&Keylet::ticket(&bob, u32::MAX - 1))
        .unwrap()
        .is_some());

    // 3. Boundary where next Sequence overflows (u32::MAX - 1, TicketCount = 1) and at u32::MAX:
    // both return TecDirFull without panic.
    let mut tx_overflow_one = base_tx(TransactionType::TicketCreate, alice, u32::MAX - 1, 10);
    tx_overflow_one.set_u32(sf::TICKET_COUNT, 1).unwrap();
    let res_overflow_one = apply_transaction(
        &mut view,
        sign_tx(tx_overflow_one, &apk, &ask),
        ApplyFlags::NONE,
    )
    .unwrap();
    assert_eq!(res_overflow_one.ter, TER::TecDirFull);
    assert!(res_overflow_one.applied);
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_u32(&sf::SEQUENCE),
        Some(u32::MAX)
    );

    let mut tx_at_max = base_tx(TransactionType::TicketCreate, alice, u32::MAX, 10);
    tx_at_max.set_u32(sf::TICKET_COUNT, 1).unwrap();
    let res_max_seq_retry = apply_transaction(
        &mut view,
        sign_tx(tx_at_max.clone(), &apk, &ask),
        ApplyFlags::RETRY,
    )
    .unwrap();
    assert_eq!(res_max_seq_retry.ter, TER::TefMaxLedger);
    assert!(!res_max_seq_retry.applied);
    let res_max_seq_apply =
        apply_transaction(&mut view, sign_tx(tx_at_max, &apk, &ask), ApplyFlags::NONE).unwrap();
    assert_eq!(res_max_seq_apply.ter, TER::TefMaxLedger);
    assert!(!res_max_seq_apply.applied);

    // Ticket-based TicketCreate(1) at Sequence = u32::MAX consumes ticket u32::MAX - 1 and keeps Sequence = u32::MAX.
    let mut tx_at_max_tkt = base_ticket_tx(TransactionType::TicketCreate, bob, u32::MAX - 1, 10);
    tx_at_max_tkt.set_u32(sf::TICKET_COUNT, 1).unwrap();
    let res_max_tkt = apply_transaction(
        &mut view_fit,
        sign_tx(tx_at_max_tkt, &bpk, &bsk),
        ApplyFlags::NONE,
    )
    .unwrap();
    assert_eq!(res_max_tkt.ter, TER::TecDirFull);
    assert!(res_max_tkt.applied);
    let bob_end = read_account(&view_fit, &bob).unwrap().unwrap();
    assert_eq!(bob_end.get_u32(&sf::SEQUENCE), Some(u32::MAX));
    assert!(!bob_end.contains(&sf::TICKET_COUNT));
    assert_eq!(bob_end.get_u32(&sf::OWNER_COUNT), Some(0));
}

// ============================================================================
// 6. EscrowCreate / EscrowFinish / EscrowCancel Differential Tests (Escrow_test.cpp)
// ============================================================================

#[test]
fn escrow_timing_strict_boundaries_tags_and_post_fee_reserve() {
    let (apk, ask, alice) = keypair(50, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(51, KeyType::Secp256k1);
    let (cpk, csk, zelda) = keypair(52, KeyType::Ed25519);

    let fees = FeeSettings::default();
    let res1 = fees.account_reserve(1, 1);

    // Post-fee reserve check: alice funded with res1 + 50 XRP; EscrowCreate(50 XRP) with fee=10 -> TecUnfunded!
    let mut view_exact = setup_ledger(
        &[(alice, res1 + 50 * XRP, 1), (bob, 300 * XRP, 1)],
        Rules::mainnet_defaults(),
        false,
    );
    let mut tx_unfunded = base_tx(TransactionType::EscrowCreate, alice, 1, 10);
    tx_unfunded.set_account(sf::DESTINATION, bob).unwrap();
    tx_unfunded
        .set_amount(sf::AMOUNT, STAmount::xrp(50 * XRP).unwrap())
        .unwrap();
    tx_unfunded.set_u32(sf::FINISH_AFTER, 100).unwrap();
    assert_eq!(
        apply_transaction(
            &mut view_exact,
            sign_tx(tx_unfunded, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TecUnfunded
    );

    // Now test strict > time boundaries:
    // parent_close_time = 100, FinishAfter = 100, CancelAfter = 105.
    let mut view = setup_ledger(
        &[
            (alice, 1000 * XRP, 1),
            (bob, 300 * XRP, 1),
            (zelda, 300 * XRP, 1),
        ],
        Rules::mainnet_defaults(),
        false,
    );
    view.header_mut().parent_close_time = 100;

    // bob sets lsfRequireDestTag & lsfDisallowXRP.
    let mut tx_bob_flags = base_tx(TransactionType::AccountSet, bob, 1, 10);
    tx_bob_flags
        .set_u32(sf::SET_FLAG, ASF_REQUIRE_DEST)
        .unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_bob_flags, &bpk, &bsk),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TesSuccess
    );
    let mut tx_bob_dis = base_tx(TransactionType::AccountSet, bob, 2, 10);
    tx_bob_dis.set_u32(sf::SET_FLAG, ASF_DISALLOW_XRP).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_bob_dis, &bpk, &bsk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    // EscrowCreate without DestinationTag fails TecDstTagNeeded.
    let mut tx_no_tag = base_tx(TransactionType::EscrowCreate, alice, 1, 10);
    tx_no_tag.set_account(sf::DESTINATION, bob).unwrap();
    tx_no_tag
        .set_amount(sf::AMOUNT, STAmount::xrp(50 * XRP).unwrap())
        .unwrap();
    tx_no_tag.set_u32(sf::FINISH_AFTER, 100).unwrap();
    tx_no_tag.set_u32(sf::CANCEL_AFTER, 105).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_no_tag, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecDstTagNeeded
    );

    // EscrowCreate WITH DestinationTag & SourceTag succeeds EVEN THOUGH bob has lsfDisallowXRP and now == FinishAfter!
    let mut tx_ok = base_tx(TransactionType::EscrowCreate, alice, 2, 10);
    tx_ok.set_account(sf::DESTINATION, bob).unwrap();
    tx_ok
        .set_amount(sf::AMOUNT, STAmount::xrp(50 * XRP).unwrap())
        .unwrap();
    tx_ok.set_u32(sf::FINISH_AFTER, 100).unwrap();
    tx_ok.set_u32(sf::CANCEL_AFTER, 105).unwrap();
    tx_ok.set_u32(sf::DESTINATION_TAG, 77).unwrap();
    tx_ok.set_u32(sf::SOURCE_TAG, 88).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_ok, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    let esc_sle = view.read(&Keylet::escrow(&alice, 2)).unwrap().unwrap();
    assert_eq!(esc_sle.get_u32(&sf::SEQUENCE), Some(2));
    assert_eq!(esc_sle.get_u32(&sf::DESTINATION_TAG), Some(77));
    assert_eq!(esc_sle.get_u32(&sf::SOURCE_TAG), Some(88));
    assert!(esc_sle.contains(&sf::DESTINATION_NODE));
    assert!(!dir_is_empty(&view, &Keylet::owner_dir(&alice)).unwrap());
    assert!(!dir_is_empty(&view, &Keylet::owner_dir(&bob)).unwrap());

    // At now == 100 (== FinishAfter): EscrowFinish fails TecNoPermission!
    let mut tx_fin_early = base_tx(TransactionType::EscrowFinish, zelda, 1, 10);
    tx_fin_early.set_account(sf::OWNER, alice).unwrap();
    tx_fin_early.set_u32(sf::OFFER_SEQUENCE, 2).unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_fin_early, &cpk, &csk),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TecNoPermission
    );

    // At now == 105 (== CancelAfter): EscrowCancel fails TecNoPermission, EscrowFinish SUCCEEDS!
    view.header_mut().parent_close_time = 105;
    let mut tx_can_eq = base_tx(TransactionType::EscrowCancel, zelda, 2, 10);
    tx_can_eq.set_account(sf::OWNER, alice).unwrap();
    tx_can_eq.set_u32(sf::OFFER_SEQUENCE, 2).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_can_eq, &cpk, &csk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecNoPermission
    );

    let mut tx_fin_at_cancel = base_tx(TransactionType::EscrowFinish, zelda, 3, 10);
    tx_fin_at_cancel.set_account(sf::OWNER, alice).unwrap();
    tx_fin_at_cancel.set_u32(sf::OFFER_SEQUENCE, 2).unwrap();
    let res_fin = apply_transaction(
        &mut view,
        sign_tx(tx_fin_at_cancel, &cpk, &csk),
        ApplyFlags::NONE,
    )
    .unwrap();
    assert_eq!(res_fin.ter, TER::TesSuccess);
    assert!(res_fin.applied);

    // Bob received 50 XRP, Alice OwnerCount == 0, keep_root = true kept empty root dirs!
    assert_eq!(
        read_account(&view, &bob)
            .unwrap()
            .unwrap()
            .get_amount(&sf::BALANCE),
        Some(STAmount::xrp(350 * XRP - 20).unwrap())
    );
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_u32(&sf::OWNER_COUNT),
        Some(0)
    );
    assert!(view
        .read(&Keylet::page(Keylet::owner_dir(&alice).key, 0))
        .unwrap()
        .is_some());
    assert!(view
        .read(&Keylet::page(Keylet::owner_dir(&bob).key, 0))
        .unwrap()
        .is_some());
    assert!(dir_is_empty(&view, &Keylet::owner_dir(&alice)).unwrap());
    assert!(dir_is_empty(&view, &Keylet::owner_dir(&bob)).unwrap());

    // Create another escrow (CancelAfter = 200), advance to 201: Finish fails, Cancel refunds Alice.
    let mut tx_ok2 = base_tx(TransactionType::EscrowCreate, alice, 3, 10);
    tx_ok2.set_account(sf::DESTINATION, bob).unwrap();
    tx_ok2
        .set_amount(sf::AMOUNT, STAmount::xrp(25 * XRP).unwrap())
        .unwrap();
    tx_ok2.set_u32(sf::FINISH_AFTER, 150).unwrap();
    tx_ok2.set_u32(sf::CANCEL_AFTER, 200).unwrap();
    tx_ok2.set_u32(sf::DESTINATION_TAG, 1).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_ok2, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    view.header_mut().parent_close_time = 201;
    let mut tx_fin_late = base_tx(TransactionType::EscrowFinish, zelda, 4, 10);
    tx_fin_late.set_account(sf::OWNER, alice).unwrap();
    tx_fin_late.set_u32(sf::OFFER_SEQUENCE, 3).unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_fin_late, &cpk, &csk),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TecNoPermission
    );

    let alice_bal_before_cancel = match read_account(&view, &alice)
        .unwrap()
        .unwrap()
        .get_amount(&sf::BALANCE)
        .unwrap()
    {
        STAmount::Xrp { drops, .. } => drops,
        _ => unreachable!(),
    };
    let mut tx_can = base_tx(TransactionType::EscrowCancel, zelda, 5, 10);
    tx_can.set_account(sf::OWNER, alice).unwrap();
    tx_can.set_u32(sf::OFFER_SEQUENCE, 3).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_can, &cpk, &csk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_amount(&sf::BALANCE),
        Some(STAmount::xrp(alice_bal_before_cancel + 25 * XRP).unwrap())
    );
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_u32(&sf::OWNER_COUNT),
        Some(0)
    );
}

#[test]
fn escrow_cryptoconditions_deposit_auth_self_escrow_and_fee_scaling() {
    let (apk, ask, alice) = keypair(60, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(61, KeyType::Secp256k1);
    let (cpk, csk, zelda) = keypair(62, KeyType::Ed25519);

    let cb2 = hex::decode(
        "A02580209834876DCFB05CB167A5C24953EBA58C4AC89B1ADF57F28F2F9D09AF107EE8F0810103",
    )
    .unwrap();
    let fb2 = hex::decode("A0058003616161").unwrap(); // len = 7 -> extra = 10 * (32 + 7/16) = 320 -> total 330
    let fb3 = hex::decode("A00680046E696B62").unwrap();

    // Verify parse helpers + sha256 directly.
    assert_eq!(sha256(b"aaa").len(), 32);
    assert!(parse_condition(&cb2).is_ok());
    assert!(parse_fulfillment(&fb2).is_ok());
    assert!(check_condition(&fb2, &cb2));

    // Open view for fee scaling check + DepositAuth + self-escrow (with FIX_CLEANUP3_5_0 enabled).
    let rules_with_cleanup = Rules::from_ids(
        AMENDMENTS_96
            .iter()
            .map(|a| a.id)
            .chain(core::iter::once(feature_ids::FIX_CLEANUP3_5_0)),
    );
    let mut view = setup_ledger(
        &[
            (alice, 1000 * XRP, 1),
            (bob, 500 * XRP, 1),
            (zelda, 500 * XRP, 1),
        ],
        rules_with_cleanup,
        true,
    );
    view.header_mut().parent_close_time = 50;

    // 1. Preflight checks: non-XRP amount -> TemBadAmount when TokenEscrow is disabled,
    //    TecNoPermission when TokenEscrow is enabled without lsfAllowTrustLineLocking;
    //    CancelAfter <= FinishAfter -> TemBadExpiration;
    //    CancelAfter only without Condition -> TemMalformed; malformed Condition -> TemMalformed.
    let mut tx_iou = base_tx(TransactionType::EscrowCreate, alice, 1, 10);
    tx_iou.set_account(sf::DESTINATION, bob).unwrap();
    tx_iou
        .set_amount(
            sf::AMOUNT,
            STAmount::iou_from_u64(100, 0, false, Currency::from_iso("USD").unwrap(), bob).unwrap(),
        )
        .unwrap();
    tx_iou.set_u32(sf::FINISH_AFTER, 100).unwrap();
    let signed_iou = sign_tx(tx_iou, &apk, &ask);
    let mut view_no_token_escrow = view.clone();
    let mut rules_no_te = view.rules().clone();
    rules_no_te.disable(&feature_ids::TOKEN_ESCROW);
    view_no_token_escrow.set_rules(rules_no_te);
    assert_eq!(
        apply_transaction(
            &mut view_no_token_escrow,
            signed_iou.clone(),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TemBadAmount
    );
    let mut view_with_te = view.clone();
    assert_eq!(
        apply_transaction(&mut view_with_te, signed_iou, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecNoPermission
    );

    let mut tx_exp = base_tx(TransactionType::EscrowCreate, alice, 1, 10);
    tx_exp.set_account(sf::DESTINATION, bob).unwrap();
    tx_exp
        .set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    tx_exp.set_u32(sf::FINISH_AFTER, 100).unwrap();
    tx_exp.set_u32(sf::CANCEL_AFTER, 100).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_exp, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemBadExpiration
    );

    let mut tx_cancel_only = base_tx(TransactionType::EscrowCreate, alice, 1, 10);
    tx_cancel_only.set_account(sf::DESTINATION, bob).unwrap();
    tx_cancel_only
        .set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    tx_cancel_only.set_u32(sf::CANCEL_AFTER, 200).unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_cancel_only, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TemMalformed
    );

    // 2. Conditional escrow (CancelAfter + Condition only) to bob who enables DepositAuth.
    let mut tx_da = base_tx(TransactionType::AccountSet, bob, 1, 10);
    tx_da.set_u32(sf::SET_FLAG, ASF_DEPOSIT_AUTH).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_da, &bpk, &bsk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    let mut tx_cond_esc = base_tx(TransactionType::EscrowCreate, alice, 1, 10);
    tx_cond_esc.set_account(sf::DESTINATION, bob).unwrap();
    tx_cond_esc
        .set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    tx_cond_esc.set_u32(sf::CANCEL_AFTER, 200).unwrap();
    tx_cond_esc.set_vl(sf::CONDITION, cb2.clone()).unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_cond_esc, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TesSuccess
    );

    // 3. EscrowFinish fee scaling: 329 drops -> TelInsufFeeP; 330 drops -> passes fee check!
    let mut tx_underfee = base_tx(TransactionType::EscrowFinish, bob, 2, 329);
    tx_underfee.set_account(sf::OWNER, alice).unwrap();
    tx_underfee.set_u32(sf::OFFER_SEQUENCE, 1).unwrap();
    tx_underfee.set_vl(sf::CONDITION, cb2.clone()).unwrap();
    tx_underfee.set_vl(sf::FULFILLMENT, fb2.clone()).unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_underfee, &bpk, &bsk),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TelInsufFeeP
    );

    // 4. Malformed Condition in EscrowFinish with FIX_CLEANUP3_5_0 -> TemMalformed.
    let mut tx_mal_cond = base_tx(TransactionType::EscrowFinish, bob, 2, 330);
    tx_mal_cond.set_account(sf::OWNER, alice).unwrap();
    tx_mal_cond.set_u32(sf::OFFER_SEQUENCE, 1).unwrap();
    tx_mal_cond.set_vl(sf::CONDITION, vec![0x78; 3]).unwrap();
    tx_mal_cond.set_vl(sf::FULFILLMENT, fb2.clone()).unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_mal_cond, &bpk, &bsk),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TemMalformed
    );

    // 5. Wrong fulfillment by zelda when bob has DepositAuth -> TecCryptoconditionError BEFORE DepositAuth!
    let mut tx_wrong_fulf = base_tx(TransactionType::EscrowFinish, zelda, 1, 330);
    tx_wrong_fulf.set_account(sf::OWNER, alice).unwrap();
    tx_wrong_fulf.set_u32(sf::OFFER_SEQUENCE, 1).unwrap();
    tx_wrong_fulf.set_vl(sf::CONDITION, cb2.clone()).unwrap();
    tx_wrong_fulf.set_vl(sf::FULFILLMENT, fb3.clone()).unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_wrong_fulf, &cpk, &csk),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TecCryptoconditionError
    );

    // 6. Correct fulfillment by zelda -> blocked by DepositAuth (TecNoPermission).
    let mut tx_zelda_da = base_tx(TransactionType::EscrowFinish, zelda, 2, 330);
    tx_zelda_da.set_account(sf::OWNER, alice).unwrap();
    tx_zelda_da.set_u32(sf::OFFER_SEQUENCE, 1).unwrap();
    tx_zelda_da.set_vl(sf::CONDITION, cb2.clone()).unwrap();
    tx_zelda_da.set_vl(sf::FULFILLMENT, fb2.clone()).unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_zelda_da, &cpk, &csk),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TecNoPermission
    );

    // 7. Correct fulfillment by destination (bob) bypasses DepositAuth -> TesSuccess!
    let mut tx_bob_fin = base_tx(TransactionType::EscrowFinish, bob, 2, 330);
    tx_bob_fin.set_account(sf::OWNER, alice).unwrap();
    tx_bob_fin.set_u32(sf::OFFER_SEQUENCE, 1).unwrap();
    tx_bob_fin.set_vl(sf::CONDITION, cb2.clone()).unwrap();
    tx_bob_fin.set_vl(sf::FULFILLMENT, fb2.clone()).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_bob_fin, &bpk, &bsk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert_eq!(
        read_account(&view, &bob)
            .unwrap()
            .unwrap()
            .get_amount(&sf::BALANCE),
        Some(STAmount::xrp(510 * XRP - 340).unwrap())
    );

    // 8. Self-escrow (alice -> alice) omits DestinationNode and updates Balance & OwnerCount cleanly!
    let mut tx_self_esc = base_tx(TransactionType::EscrowCreate, alice, 2, 10);
    tx_self_esc.set_account(sf::DESTINATION, alice).unwrap();
    tx_self_esc
        .set_amount(sf::AMOUNT, STAmount::xrp(40 * XRP).unwrap())
        .unwrap();
    tx_self_esc.set_u32(sf::CANCEL_AFTER, 200).unwrap();
    tx_self_esc.set_vl(sf::CONDITION, cb2.clone()).unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_self_esc, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TesSuccess
    );
    let self_sle = view.read(&Keylet::escrow(&alice, 2)).unwrap().unwrap();
    assert!(!self_sle.contains(&sf::DESTINATION_NODE));
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_u32(&sf::OWNER_COUNT),
        Some(1)
    );

    let mut tx_self_fin = base_tx(TransactionType::EscrowFinish, alice, 3, 330);
    tx_self_fin.set_account(sf::OWNER, alice).unwrap();
    tx_self_fin.set_u32(sf::OFFER_SEQUENCE, 2).unwrap();
    tx_self_fin.set_vl(sf::CONDITION, cb2).unwrap();
    tx_self_fin.set_vl(sf::FULFILLMENT, fb2).unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_self_fin, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TesSuccess
    );
    let alice_after = read_account(&view, &alice).unwrap().unwrap();
    assert_eq!(alice_after.get_u32(&sf::OWNER_COUNT), Some(0));
    // Initial 1000 XRP - 10 XRP (to bob) - (10 + 10 + 330) fees = 990 XRP - 350 drops!
    assert_eq!(
        alice_after.get_amount(&sf::BALANCE),
        Some(STAmount::xrp(990 * XRP - 350).unwrap())
    );
}

#[test]
fn escrow_finish_without_fix_cleanup3_5_0_returns_tec_cryptocondition_error() {
    let (apk, ask, alice) = keypair(70, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(71, KeyType::Secp256k1);
    let cb2 = hex::decode(
        "A02580209834876DCFB05CB167A5C24953EBA58C4AC89B1ADF57F28F2F9D09AF107EE8F0810103",
    )
    .unwrap();
    let fb2 = hex::decode("A0058003616161").unwrap();

    let mut view = setup_ledger(
        &[(alice, 1000 * XRP, 1), (bob, 500 * XRP, 1)],
        Rules::empty(),
        false,
    );
    let mut tx_esc = base_tx(TransactionType::EscrowCreate, alice, 1, 10);
    tx_esc.set_account(sf::DESTINATION, bob).unwrap();
    tx_esc
        .set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    tx_esc.set_u32(sf::CANCEL_AFTER, 200).unwrap();
    tx_esc.set_vl(sf::CONDITION, cb2).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_esc, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    let mut tx_bad_cond = base_tx(TransactionType::EscrowFinish, bob, 1, 330);
    tx_bad_cond.set_account(sf::OWNER, alice).unwrap();
    tx_bad_cond.set_u32(sf::OFFER_SEQUENCE, 1).unwrap();
    tx_bad_cond.set_vl(sf::CONDITION, vec![0x78; 3]).unwrap();
    tx_bad_cond.set_vl(sf::FULFILLMENT, fb2).unwrap();
    let res = apply_transaction(
        &mut view,
        sign_tx(tx_bad_cond, &bpk, &bsk),
        ApplyFlags::NONE,
    )
    .unwrap();
    assert_eq!(res.ter, TER::TecCryptoconditionError);
    assert!(res.applied);
}

#[test]
fn signer_list_legacy_destroy_decrements_two_plus_entries() {
    use xrpl_codec::LedgerEntryType;

    let (apk, ask, alice) = keypair(80, KeyType::Ed25519);
    let (_, _, bob) = keypair(81, KeyType::Secp256k1);
    let (_, _, carol) = keypair(82, KeyType::Ed25519);

    let mut view = setup_ledger(&[(alice, 1000 * XRP, 1)], Rules::mainnet_defaults(), false);

    // Insert a legacy SignerList WITHOUT LSF_ONE_OWNER_COUNT (2 entries => OwnerCount = 2 + 2 = 4).
    let signers_k = Keylet::signers(&alice);
    let mut sb = xrpl_tx_engine::Sandbox::new(&view, ApplyFlags::NONE);
    let page = owner_dir_add(&mut sb, &alice, signers_k.key)
        .unwrap()
        .unwrap();
    let mut sl_sle = STObject::new();
    sl_sle
        .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::SignerList.as_u16())
        .unwrap();
    sl_sle.set_u32(sf::FLAGS, 0).unwrap();
    sl_sle.set_u64(sf::OWNER_NODE, page).unwrap();
    sl_sle.set_u32(sf::SIGNER_QUORUM, 2).unwrap();
    sl_sle.set_u32(sf::SIGNER_LIST_ID, 0).unwrap();
    sl_sle
        .set_array(
            sf::SIGNER_ENTRIES,
            make_signer_entries(&[(bob, 1, None), (carol, 1, None)]),
        )
        .unwrap();
    sb.insert(signers_k.key, sl_sle).unwrap();
    xrpl_tx_engine::adjust_owner_count(&mut sb, &alice, 4).unwrap();
    sb.into_commit()
        .apply_to_open_view(
            &mut view,
            &STObject::new(),
            Hash256([0x33; 32]),
            TER::TesSuccess,
            None,
        )
        .unwrap();

    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_u32(&sf::OWNER_COUNT),
        Some(4)
    );

    let mut tx_destroy = base_tx(TransactionType::SignerListSet, alice, 1, 10);
    tx_destroy.set_u32(sf::SIGNER_QUORUM, 0).unwrap();
    let res =
        apply_transaction(&mut view, sign_tx(tx_destroy, &apk, &ask), ApplyFlags::NONE).unwrap();
    assert_eq!(res.ter, TER::TesSuccess);
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_u32(&sf::OWNER_COUNT),
        Some(0)
    );
    assert!(view.read(&signers_k).unwrap().is_none());
}

#[test]
fn escrow_deposit_preauth_and_tx_meta_affected_nodes_verification() {
    use xrpl_codec::LedgerEntryType;

    let (apk, ask, alice) = keypair(90, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(91, KeyType::Secp256k1);
    let (cpk, csk, zelda) = keypair(92, KeyType::Ed25519);

    let mut view = setup_ledger(
        &[
            (alice, 1000 * XRP, 1),
            (bob, 500 * XRP, 1),
            (zelda, 500 * XRP, 1),
        ],
        Rules::mainnet_defaults(),
        false,
    );
    view.header_mut().parent_close_time = 100;

    // Enable DepositAuth on bob and insert DepositPreauth(bob, zelda).
    let mut tx_da = base_tx(TransactionType::AccountSet, bob, 1, 10);
    tx_da.set_u32(sf::SET_FLAG, ASF_DEPOSIT_AUTH).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_da, &bpk, &bsk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    let mut preauth_sle = STObject::new();
    preauth_sle
        .set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::DepositPreauth.as_u16(),
        )
        .unwrap();
    preauth_sle.set_u32(sf::FLAGS, 0).unwrap();
    preauth_sle.set_account(sf::ACCOUNT, bob).unwrap();
    preauth_sle.set_account(sf::AUTHORIZE, zelda).unwrap();
    view.raw_insert(Keylet::deposit_preauth(&bob, &zelda).key, &preauth_sle)
        .unwrap();

    // Alice creates an Escrow (FinishAfter = 105) -> inspect TxMeta AffectedNodes & PreviousTxnID.
    let mut tx_esc = base_tx(TransactionType::EscrowCreate, alice, 1, 10);
    tx_esc.set_account(sf::DESTINATION, bob).unwrap();
    tx_esc
        .set_amount(sf::AMOUNT, STAmount::xrp(30 * XRP).unwrap())
        .unwrap();
    tx_esc.set_u32(sf::FINISH_AFTER, 105).unwrap();
    let res_create =
        apply_transaction(&mut view, sign_tx(tx_esc, &apk, &ask), ApplyFlags::NONE).unwrap();
    assert_eq!(res_create.ter, TER::TesSuccess);
    let meta = res_create.meta.as_ref().unwrap();
    let affected = meta.object.get_array(&sf::AFFECTED_NODES).unwrap();
    let has_created_escrow = affected.iter().any(|(wrapper, node)| {
        *wrapper == sf::CREATED_NODE
            && node.get_u16(&sf::LEDGER_ENTRY_TYPE) == Some(LedgerEntryType::Escrow.as_u16())
    });
    assert!(has_created_escrow);
    let bob_sle = read_account(&view, &bob).unwrap().unwrap();
    assert_eq!(
        bob_sle.get_h256(&sf::PREVIOUS_TXN_ID),
        Some(res_create.tx_id)
    );

    // Advance close time to 106: Zelda (preauthorized!) finishes the escrow -> TesSuccess!
    view.header_mut().parent_close_time = 106;
    let mut tx_fin = base_tx(TransactionType::EscrowFinish, zelda, 1, 10);
    tx_fin.set_account(sf::OWNER, alice).unwrap();
    tx_fin.set_u32(sf::OFFER_SEQUENCE, 1).unwrap();
    let res_fin =
        apply_transaction(&mut view, sign_tx(tx_fin, &cpk, &csk), ApplyFlags::NONE).unwrap();
    assert_eq!(res_fin.ter, TER::TesSuccess);
    let fin_affected = res_fin
        .meta
        .as_ref()
        .unwrap()
        .object
        .get_array(&sf::AFFECTED_NODES)
        .unwrap();
    let has_deleted_escrow = fin_affected.iter().any(|(wrapper, node)| {
        *wrapper == sf::DELETED_NODE
            && node.get_u16(&sf::LEDGER_ENTRY_TYPE) == Some(LedgerEntryType::Escrow.as_u16())
    });
    assert!(has_deleted_escrow);
    assert_eq!(
        read_account(&view, &bob)
            .unwrap()
            .unwrap()
            .get_amount(&sf::BALANCE),
        Some(STAmount::xrp(530 * XRP - 10).unwrap())
    );
}
