//! Comprehensive integration & differential tests for M7 Group D:
//! 17 specialized & system XRPL transactors (`DID`, `Oracle`, `MPTokensV1`,
//! `Credentials`, `PermissionedDomains`, `DelegateSet`, `Batch`, `SetFee`, `UNLModify`).

use std::collections::BTreeMap;

use xrpl_codec::{
    batch_signing_bytes, sf, sign_transaction, transaction_id, Currency, Hash192, STAmount,
    STArray, STObject, TransactionType, K_MAX_MP_TOKEN_AMOUNT,
};
use xrpl_crypto::{AccountId, Hash256, KeyType, PublicKey, SecretKey, Seed};
use xrpl_tx_engine::flags::{
    lsf_mptoken, lsf_mptoken_issuance, ApplyFlags, LSF_ACCEPTED, LSF_MPT_AUTHORIZED,
    LSF_MPT_CAN_LOCK, LSF_MPT_CAN_TRANSFER, LSF_MPT_LOCKED, LSF_MPT_REQUIRE_AUTH,
    TF_ALL_OR_NOTHING, TF_FULLY_CANONICAL_SIG, TF_INDEPENDENT, TF_INNER_BATCH_TXN, TF_MPT_CAN_LOCK,
    TF_MPT_CAN_TRANSFER, TF_MPT_LOCK, TF_MPT_REQUIRE_AUTH, TF_MPT_UNAUTHORIZE, TF_MPT_UNLOCK,
    TF_ONLY_ONE, TF_UNTIL_FAILURE,
};
use xrpl_tx_engine::tx::pseudo::update_negative_unl;
use xrpl_tx_engine::{
    apply_transaction, create_account_root, enforce_invariants, mpt_send, read_account,
    FeeSettings, InvariantScope, Keylet, OpenView, ReadView, Rules, Sandbox, TransactionEngine,
    TER,
};

fn keypair(seed_byte: u8, kt: KeyType) -> (PublicKey, SecretKey, AccountId) {
    let seed = Seed::from_bytes([seed_byte; 16]);
    let (apk, ask) = seed.derive_account_keypair(kt).unwrap();
    let acct = apk.account_id();
    (apk.0, ask.as_secret_key().clone(), acct)
}

fn setup_ledger(
    rules: Rules,
    open: bool,
    seq: u32,
    parent_close_time: u32,
    accounts: &[(AccountId, u64, u32)],
) -> OpenView {
    let mut view = OpenView::genesis(rules, FeeSettings::default(), open);
    let mut total_drops = 0u64;
    for &(acct, bal, a_seq) in accounts {
        let sle = create_account_root(acct, bal, a_seq).unwrap();
        view.raw_insert(Keylet::account(&acct).key, &sle).unwrap();
        total_drops += bal;
    }
    view.header_mut().drops = total_drops;
    view.header_mut().ledger_seq = seq;
    view.header_mut().parent_close_time = parent_close_time;
    view
}

fn base_tx(tt: TransactionType, acct: AccountId, seq: u32, fee_drops: u64, flags: u32) -> STObject {
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, tt.as_u16()).unwrap();
    tx.set_u32(sf::FLAGS, flags | TF_FULLY_CANONICAL_SIG)
        .unwrap();
    tx.set_account(sf::ACCOUNT, acct).unwrap();
    tx.set_u32(sf::SEQUENCE, seq).unwrap();
    tx.set_amount(sf::FEE, STAmount::xrp(fee_drops).unwrap())
        .unwrap();
    tx
}

fn sign(tx: &mut STObject, pk: &PublicKey, sk: &SecretKey) {
    sign_transaction(tx, pk, sk).unwrap();
}

fn owner_count(view: &dyn ReadView, acct: &AccountId) -> u32 {
    read_account(view, acct)
        .unwrap()
        .unwrap()
        .get_u32(&sf::OWNER_COUNT)
        .unwrap_or(0)
}

fn xrp_bal(view: &dyn ReadView, acct: &AccountId) -> u64 {
    match read_account(view, acct)
        .unwrap()
        .unwrap()
        .get_amount(&sf::BALANCE)
    {
        Some(STAmount::Xrp { drops, .. }) => drops,
        _ => 0,
    }
}

fn account_seq(view: &dyn ReadView, acct: &AccountId) -> u32 {
    read_account(view, acct)
        .unwrap()
        .unwrap()
        .get_u32(&sf::SEQUENCE)
        .unwrap()
}

// ============================================================================
// 1. DID (DIDSet / DIDDelete)
// ============================================================================

#[test]
fn did_set_update_empty_validation_and_delete() {
    let (pk, sk, alice) = keypair(1, KeyType::Secp256k1);

    // Disabled without featureDID.
    let mut view_off = setup_ledger(Rules::empty(), false, 2, 1000, &[(alice, 50_000_000, 1)]);
    let mut tx = base_tx(TransactionType::DIDSet, alice, 1, 10, 0);
    tx.set_vl(sf::URI, b"https://example.com".to_vec()).unwrap();
    sign(&mut tx, &pk, &sk);
    let r = apply_transaction(&mut view_off, tx, ApplyFlags::NONE).unwrap();
    assert_eq!(r.ter, TER::TemDisabled);

    let rules = Rules::mainnet_defaults();
    let mut view = setup_ledger(rules.clone(), false, 2, 1000, &[(alice, 50_000_000, 1)]);

    // Preflight: no fields -> TemEmptyDid.
    let mut tx_empty = base_tx(TransactionType::DIDSet, alice, 1, 10, 0);
    sign(&mut tx_empty, &pk, &sk);
    assert_eq!(
        apply_transaction(&mut view, tx_empty, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemEmptyDid
    );

    // Preflight: all 3 present & empty -> TemEmptyDid.
    let mut tx_all_empty = base_tx(TransactionType::DIDSet, alice, 1, 10, 0);
    tx_all_empty.set_vl(sf::URI, vec![]).unwrap();
    tx_all_empty.set_vl(sf::DID_DOCUMENT, vec![]).unwrap();
    tx_all_empty.set_vl(sf::DATA, vec![]).unwrap();
    sign(&mut tx_all_empty, &pk, &sk);
    assert_eq!(
        apply_transaction(&mut view, tx_all_empty, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemEmptyDid
    );

    // Preflight: > 256 bytes -> TemMalformed.
    let mut tx_long = base_tx(TransactionType::DIDSet, alice, 1, 10, 0);
    tx_long.set_vl(sf::URI, vec![b'a'; 257]).unwrap();
    sign(&mut tx_long, &pk, &sk);
    assert_eq!(
        apply_transaction(&mut view, tx_long, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemMalformed
    );

    // Create with only empty URI under fixEmptyDID -> TecEmptyDid (applied, seq advances to 2).
    let mut tx_empty_create = base_tx(TransactionType::DIDSet, alice, 1, 10, 0);
    tx_empty_create.set_vl(sf::URI, vec![]).unwrap();
    sign(&mut tx_empty_create, &pk, &sk);
    let r = apply_transaction(&mut view, tx_empty_create, ApplyFlags::NONE).unwrap();
    assert_eq!(r.ter, TER::TecEmptyDid);
    assert!(r.applied);
    assert!(!view.exists(&Keylet::did(&alice)).unwrap());

    // Valid DID creation (seq 2).
    let mut tx_create = base_tx(TransactionType::DIDSet, alice, 2, 10, 0);
    tx_create
        .set_vl(sf::URI, b"https://id.example".to_vec())
        .unwrap();
    tx_create
        .set_vl(sf::DID_DOCUMENT, b"{\"id\":\"did:xrpl:1\"}".to_vec())
        .unwrap();
    tx_create.set_vl(sf::DATA, b"attest".to_vec()).unwrap();
    sign(&mut tx_create, &pk, &sk);
    let r = apply_transaction(&mut view, tx_create, ApplyFlags::NONE).unwrap();
    assert_eq!(r.ter, TER::TesSuccess);
    assert_eq!(owner_count(&view, &alice), 1);

    // Update: delete URI & Data by passing empty, keep DIDDocument (seq 3).
    let mut tx_upd = base_tx(TransactionType::DIDSet, alice, 3, 10, 0);
    tx_upd.set_vl(sf::URI, vec![]).unwrap();
    tx_upd.set_vl(sf::DATA, vec![]).unwrap();
    sign(&mut tx_upd, &pk, &sk);
    let r = apply_transaction(&mut view, tx_upd, ApplyFlags::NONE).unwrap();
    assert_eq!(r.ter, TER::TesSuccess);
    let sle = view.read(&Keylet::did(&alice)).unwrap().unwrap();
    assert!(!sle.contains(&sf::URI));
    assert!(!sle.contains(&sf::DATA));
    assert!(sle.contains(&sf::DID_DOCUMENT));

    // Update removing remaining DIDDocument -> TecEmptyDid (seq 4), SLE preserved.
    let mut tx_clear_last = base_tx(TransactionType::DIDSet, alice, 4, 10, 0);
    tx_clear_last.set_vl(sf::DID_DOCUMENT, vec![]).unwrap();
    sign(&mut tx_clear_last, &pk, &sk);
    assert_eq!(
        apply_transaction(&mut view, tx_clear_last, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecEmptyDid
    );
    assert!(view.exists(&Keylet::did(&alice)).unwrap());

    // DIDDelete (seq 5).
    let mut tx_del = base_tx(TransactionType::DIDDelete, alice, 5, 10, 0);
    sign(&mut tx_del, &pk, &sk);
    assert_eq!(
        apply_transaction(&mut view, tx_del, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert!(!view.exists(&Keylet::did(&alice)).unwrap());
    assert_eq!(owner_count(&view, &alice), 0);

    // Second DIDDelete -> TecNoEntry (seq 6).
    let mut tx_del2 = base_tx(TransactionType::DIDDelete, alice, 6, 10, 0);
    sign(&mut tx_del2, &pk, &sk);
    assert_eq!(
        apply_transaction(&mut view, tx_del2, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecNoEntry
    );

    // Reserve check on create with low balance.
    let (_, _, poor) = keypair(2, KeyType::Secp256k1);
    let (ppk, psk, _) = keypair(2, KeyType::Secp256k1);
    let mut view_poor = setup_ledger(rules, false, 2, 1000, &[(poor, 10_500_000, 1)]);
    let mut tx_poor = base_tx(TransactionType::DIDSet, poor, 1, 10, 0);
    tx_poor.set_vl(sf::URI, b"u".to_vec()).unwrap();
    sign(&mut tx_poor, &ppk, &psk);
    assert_eq!(
        apply_transaction(&mut view_poor, tx_poor, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecInsufficientReserve
    );
}

// ============================================================================
// 2. PriceOracle (OracleSet / OracleDelete)
// ============================================================================

fn price_data(base: Currency, quote: Currency, price: Option<u64>, scale: Option<u8>) -> STObject {
    let mut obj = STObject::new();
    obj.set_currency(sf::BASE_ASSET, base).unwrap();
    obj.set_currency(sf::QUOTE_ASSET, quote).unwrap();
    if let Some(p) = price {
        obj.set_u64(sf::ASSET_PRICE, p).unwrap();
    }
    if let Some(s) = scale {
        obj.set_u8(sf::SCALE, s).unwrap();
    }
    obj
}

#[test]
fn oracle_create_update_strip_reserve_threshold_and_delete() {
    let (pk, sk, alice) = keypair(3, KeyType::Secp256k1);
    let parent_ct = 800_000_000u32;
    let unix_ts = parent_ct + 946_684_800u32;
    let mut view = setup_ledger(
        Rules::mainnet_defaults(),
        false,
        2,
        parent_ct,
        &[(alice, 50_000_000, 1)],
    );

    let usd = Currency::from_iso("USD").unwrap();
    let eur = Currency::from_iso("EUR").unwrap();
    let btc = Currency::from_iso("BTC").unwrap();
    let eth = Currency::from_iso("ETH").unwrap();
    let sol = Currency::from_iso("SOL").unwrap();
    let gbp = Currency::from_iso("GBP").unwrap();

    // Out of bounds LastUpdateTime -> TecInvalidUpdateTime.
    let mut bad_time = base_tx(TransactionType::OracleSet, alice, 1, 10, 0);
    bad_time.set_u32(sf::ORACLE_DOCUMENT_ID, 1).unwrap();
    bad_time
        .set_u32(sf::LAST_UPDATE_TIME, unix_ts + 301)
        .unwrap();
    bad_time
        .set_vl(sf::PROVIDER, b"chainlink".to_vec())
        .unwrap();
    bad_time
        .set_vl(sf::ASSET_CLASS, b"currency".to_vec())
        .unwrap();
    let mut arr = STArray::new();
    arr.push(
        sf::PRICE_DATA,
        price_data(Currency::XRP, usd, Some(5000), Some(4)),
    )
    .unwrap();
    bad_time.set_array(sf::PRICE_DATA_SERIES, arr).unwrap();
    sign(&mut bad_time, &pk, &sk);
    assert_eq!(
        apply_transaction(&mut view, bad_time, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecInvalidUpdateTime
    );

    // Create with 2 pairs out-of-order (EUR, USD) -> sorted (USD, EUR) under fixPriceOracleOrder, reserve=1.
    let mut tx_create = base_tx(TransactionType::OracleSet, alice, 2, 10, 0);
    tx_create.set_u32(sf::ORACLE_DOCUMENT_ID, 42).unwrap();
    tx_create.set_u32(sf::LAST_UPDATE_TIME, unix_ts).unwrap();
    tx_create.set_vl(sf::PROVIDER, b"prov".to_vec()).unwrap();
    tx_create
        .set_vl(sf::ASSET_CLASS, b"crypto".to_vec())
        .unwrap();
    let mut series = STArray::new();
    series
        .push(
            sf::PRICE_DATA,
            price_data(Currency::XRP, usd, Some(100), Some(2)),
        )
        .unwrap();
    series
        .push(
            sf::PRICE_DATA,
            price_data(Currency::XRP, eur, Some(90), Some(2)),
        )
        .unwrap();
    tx_create.set_array(sf::PRICE_DATA_SERIES, series).unwrap();
    sign(&mut tx_create, &pk, &sk);
    assert_eq!(
        apply_transaction(&mut view, tx_create, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert_eq!(owner_count(&view, &alice), 1);
    let sle = view.read(&Keylet::oracle(&alice, 42)).unwrap().unwrap();
    assert_eq!(sle.get_u32(&sf::ORACLE_DOCUMENT_ID), Some(42));
    let stored = sle.get_array(&sf::PRICE_DATA_SERIES).unwrap();
    assert_eq!(stored.len(), 2);
    // EUR < USD lexicographically
    assert_eq!(stored.0[0].1.get_currency(&sf::QUOTE_ASSET), Some(eur));
    assert_eq!(stored.0[1].1.get_currency(&sf::QUOTE_ASSET), Some(usd));

    // Partial update: update XRP/USD, omit XRP/EUR, add 4 more pairs -> 6 total pairs -> OwnerCount becomes 2!
    // Also omitted pair XRP/EUR must have AssetPrice and Scale stripped!
    let mut tx_upd = base_tx(TransactionType::OracleSet, alice, 3, 10, 0);
    tx_upd.set_u32(sf::ORACLE_DOCUMENT_ID, 42).unwrap();
    tx_upd.set_u32(sf::LAST_UPDATE_TIME, unix_ts + 10).unwrap();
    let mut upd_series = STArray::new();
    upd_series
        .push(
            sf::PRICE_DATA,
            price_data(Currency::XRP, usd, Some(105), Some(2)),
        )
        .unwrap();
    upd_series
        .push(
            sf::PRICE_DATA,
            price_data(Currency::XRP, btc, Some(1), Some(8)),
        )
        .unwrap();
    upd_series
        .push(
            sf::PRICE_DATA,
            price_data(Currency::XRP, eth, Some(2), Some(8)),
        )
        .unwrap();
    upd_series
        .push(
            sf::PRICE_DATA,
            price_data(Currency::XRP, sol, Some(3), Some(8)),
        )
        .unwrap();
    upd_series
        .push(
            sf::PRICE_DATA,
            price_data(Currency::XRP, gbp, Some(80), Some(2)),
        )
        .unwrap();
    tx_upd.set_array(sf::PRICE_DATA_SERIES, upd_series).unwrap();
    sign(&mut tx_upd, &pk, &sk);
    assert_eq!(
        apply_transaction(&mut view, tx_upd, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert_eq!(owner_count(&view, &alice), 2);
    let sle2 = view.read(&Keylet::oracle(&alice, 42)).unwrap().unwrap();
    let stored2 = sle2.get_array(&sf::PRICE_DATA_SERIES).unwrap();
    assert_eq!(stored2.len(), 6);
    let eur_entry = stored2
        .iter()
        .find(|(_w, o)| o.get_currency(&sf::QUOTE_ASSET) == Some(eur))
        .unwrap();
    assert!(!eur_entry.1.contains(&sf::ASSET_PRICE));
    assert!(!eur_entry.1.contains(&sf::SCALE));

    // Delete 1 pair (XRP/EUR) -> back to 5 pairs -> OwnerCount drops to 1.
    let mut tx_del_pair = base_tx(TransactionType::OracleSet, alice, 4, 10, 0);
    tx_del_pair.set_u32(sf::ORACLE_DOCUMENT_ID, 42).unwrap();
    tx_del_pair
        .set_u32(sf::LAST_UPDATE_TIME, unix_ts + 20)
        .unwrap();
    let mut del_series = STArray::new();
    del_series
        .push(sf::PRICE_DATA, price_data(Currency::XRP, eur, None, None))
        .unwrap();
    tx_del_pair
        .set_array(sf::PRICE_DATA_SERIES, del_series)
        .unwrap();
    sign(&mut tx_del_pair, &pk, &sk);
    assert_eq!(
        apply_transaction(&mut view, tx_del_pair, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert_eq!(owner_count(&view, &alice), 1);

    // Deleting non-existent pair -> TecTokenPairNotFound.
    let mut tx_bad_del = base_tx(TransactionType::OracleSet, alice, 5, 10, 0);
    tx_bad_del.set_u32(sf::ORACLE_DOCUMENT_ID, 42).unwrap();
    tx_bad_del
        .set_u32(sf::LAST_UPDATE_TIME, unix_ts + 30)
        .unwrap();
    let mut bad_del_series = STArray::new();
    bad_del_series
        .push(sf::PRICE_DATA, price_data(Currency::XRP, eur, None, None))
        .unwrap();
    tx_bad_del
        .set_array(sf::PRICE_DATA_SERIES, bad_del_series)
        .unwrap();
    sign(&mut tx_bad_del, &pk, &sk);
    assert_eq!(
        apply_transaction(&mut view, tx_bad_del, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecTokenPairNotFound
    );

    // OracleDelete removes oracle and clears OwnerCount.
    let mut tx_del_oracle = base_tx(TransactionType::OracleDelete, alice, 6, 10, 0);
    tx_del_oracle.set_u32(sf::ORACLE_DOCUMENT_ID, 42).unwrap();
    sign(&mut tx_del_oracle, &pk, &sk);
    assert_eq!(
        apply_transaction(&mut view, tx_del_oracle, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert!(!view.exists(&Keylet::oracle(&alice, 42)).unwrap());
    assert_eq!(owner_count(&view, &alice), 0);
}

// ============================================================================
// 3. MPTokensV1 (Create / Destroy / Set / Authorize + Transfer + Invariants)
// ============================================================================

#[test]
fn mptoken_full_lifecycle_lock_auth_free_tier_and_post_destroy_cleanup() {
    let (ipk, isk, issuer) = keypair(4, KeyType::Secp256k1);
    let (hpk, hsk, holder) = keypair(5, KeyType::Ed25519);
    // Give holder exactly base reserve (10 XRP) + small fee buffer so holder has < 1 owner reserve!
    // Tests free-tier shortcut (ownerCount < 2 skips reserve check on MPTokenAuthorize).
    let mut view = setup_ledger(
        Rules::mainnet_defaults(),
        false,
        2,
        1000,
        &[(issuer, 50_000_000, 1), (holder, 10_000_100, 1)],
    );

    // Preflight errors on MPTokenIssuanceCreate:
    // 1. TransferFee > 50000 -> TemBadTransferFee
    let mut bad_fee = base_tx(
        TransactionType::MPTokenIssuanceCreate,
        issuer,
        1,
        10,
        TF_MPT_CAN_TRANSFER,
    );
    bad_fee.set_u16(sf::TRANSFER_FEE, 50_001).unwrap();
    sign(&mut bad_fee, &ipk, &isk);
    assert_eq!(
        apply_transaction(&mut view, bad_fee, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemBadTransferFee
    );

    // 2. TransferFee > 0 without tfMPTCanTransfer -> TemMalformed
    let mut no_xfer_flag = base_tx(TransactionType::MPTokenIssuanceCreate, issuer, 1, 10, 0);
    no_xfer_flag.set_u16(sf::TRANSFER_FEE, 100).unwrap();
    sign(&mut no_xfer_flag, &ipk, &isk);
    assert_eq!(
        apply_transaction(&mut view, no_xfer_flag, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemMalformed
    );

    // 3. MaximumAmount > 2^63-1 -> TemMalformed
    let mut bad_max = base_tx(TransactionType::MPTokenIssuanceCreate, issuer, 1, 10, 0);
    bad_max
        .set_u64(sf::MAXIMUM_AMOUNT, K_MAX_MP_TOKEN_AMOUNT + 1)
        .unwrap();
    sign(&mut bad_max, &ipk, &isk);
    assert_eq!(
        apply_transaction(&mut view, bad_max, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemMalformed
    );

    // Valid MPTokenIssuanceCreate (seq 1).
    let mpt_id = Keylet::make_mpt_id(1, &issuer);
    let iss_k = Keylet::mptoken_issuance(&mpt_id);
    let mut create_tx = base_tx(
        TransactionType::MPTokenIssuanceCreate,
        issuer,
        1,
        10,
        TF_MPT_CAN_LOCK | TF_MPT_REQUIRE_AUTH | TF_MPT_CAN_TRANSFER,
    );
    create_tx.set_u16(sf::TRANSFER_FEE, 500).unwrap();
    create_tx.set_u64(sf::MAXIMUM_AMOUNT, 1_000_000).unwrap();
    create_tx.set_u8(sf::ASSET_SCALE, 2).unwrap();
    create_tx
        .set_vl(sf::MPTOKEN_METADATA, b"USD-MPT".to_vec())
        .unwrap();
    sign(&mut create_tx, &ipk, &isk);
    assert_eq!(
        apply_transaction(&mut view, create_tx, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert_eq!(owner_count(&view, &issuer), 1);
    let iss_sle = view.read(&iss_k).unwrap().unwrap();
    assert!(iss_sle.is_flag(LSF_MPT_CAN_LOCK | LSF_MPT_REQUIRE_AUTH | LSF_MPT_CAN_TRANSFER));

    // Holder opts in (ownerCount == 0 < 2 -> reserve shortcut allows 10_000_100 drops!).
    let mut opt_in = base_tx(TransactionType::MPTokenAuthorize, holder, 1, 10, 0);
    opt_in
        .set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
        .unwrap();
    sign(&mut opt_in, &hpk, &hsk);
    assert_eq!(
        apply_transaction(&mut view, opt_in, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert_eq!(owner_count(&view, &holder), 1);
    let tok_k = Keylet::mptoken(&iss_k.key, &holder);
    assert!(!view
        .read(&tok_k)
        .unwrap()
        .unwrap()
        .is_flag(LSF_MPT_AUTHORIZED));

    // Issuer authorizes holder (seq 2).
    let mut iss_auth = base_tx(TransactionType::MPTokenAuthorize, issuer, 2, 10, 0);
    iss_auth
        .set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
        .unwrap();
    iss_auth.set_account(sf::HOLDER, holder).unwrap();
    sign(&mut iss_auth, &ipk, &isk);
    assert_eq!(
        apply_transaction(&mut view, iss_auth, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert!(view
        .read(&tok_k)
        .unwrap()
        .unwrap()
        .is_flag(LSF_MPT_AUTHORIZED));

    // Issuer sends 5000 MPT to holder via `mpt_send` + invariant verification (since Step 4
    // wires `Issue::Mpt` into `tx/flow.rs` for `Payment`).
    let mut sb = Sandbox::new(&view, ApplyFlags::NONE);
    let mpt_amt = STAmount::mpt(5000, false, mpt_id).unwrap();
    assert_eq!(
        mpt_send(&mut sb, &issuer, &holder, &mpt_amt).unwrap(),
        TER::TesSuccess
    );
    let mut dummy_pay = base_tx(TransactionType::Payment, issuer, 3, 0, 0);
    dummy_pay.set_account(sf::DESTINATION, holder).unwrap();
    dummy_pay.set_amount(sf::AMOUNT, mpt_amt).unwrap();
    assert_eq!(
        enforce_invariants(
            &sb,
            &dummy_pay,
            TER::TesSuccess,
            0,
            InvariantScope::Full,
            None
        ),
        TER::TesSuccess
    );
    let tx_id_send = transaction_id(&dummy_pay).unwrap();
    sb.into_commit()
        .apply_to_open_view(&mut view, &dummy_pay, tx_id_send, TER::TesSuccess, None)
        .unwrap();

    // Destroy issuance while outstanding > 0 -> TecHasObligations (seq 3).
    let mut destroy_fail = base_tx(TransactionType::MPTokenIssuanceDestroy, issuer, 3, 10, 0);
    destroy_fail
        .set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
        .unwrap();
    sign(&mut destroy_fail, &ipk, &isk);
    assert_eq!(
        apply_transaction(&mut view, destroy_fail, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecHasObligations
    );

    // Issuer locks holder individually (seq 4).
    let mut lock_holder = base_tx(
        TransactionType::MPTokenIssuanceSet,
        issuer,
        4,
        10,
        TF_MPT_LOCK,
    );
    lock_holder
        .set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
        .unwrap();
    lock_holder.set_account(sf::HOLDER, holder).unwrap();
    sign(&mut lock_holder, &ipk, &isk);
    assert_eq!(
        apply_transaction(&mut view, lock_holder, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert!(view
        .read(&tok_k)
        .unwrap()
        .unwrap()
        .is_flag(lsf_mptoken::LSF_MPT_LOCKED));

    // Unlock holder (seq 5) & global lock/unlock (seq 6, 7).
    let mut unlock_holder = base_tx(
        TransactionType::MPTokenIssuanceSet,
        issuer,
        5,
        10,
        TF_MPT_UNLOCK,
    );
    unlock_holder
        .set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
        .unwrap();
    unlock_holder.set_account(sf::HOLDER, holder).unwrap();
    sign(&mut unlock_holder, &ipk, &isk);
    assert_eq!(
        apply_transaction(&mut view, unlock_holder, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    let mut lock_global = base_tx(
        TransactionType::MPTokenIssuanceSet,
        issuer,
        6,
        10,
        TF_MPT_LOCK,
    );
    lock_global
        .set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
        .unwrap();
    sign(&mut lock_global, &ipk, &isk);
    assert_eq!(
        apply_transaction(&mut view, lock_global, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert!(view
        .read(&iss_k)
        .unwrap()
        .unwrap()
        .is_flag(lsf_mptoken_issuance::LSF_MPT_LOCKED));

    let mut unlock_global = base_tx(
        TransactionType::MPTokenIssuanceSet,
        issuer,
        7,
        10,
        TF_MPT_UNLOCK,
    );
    unlock_global
        .set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
        .unwrap();
    sign(&mut unlock_global, &ipk, &isk);
    assert_eq!(
        apply_transaction(&mut view, unlock_global, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    // Holder cannot unauthorize while holding 5000 MPT -> TecHasObligations (holder seq 2).
    let mut unauth_fail = base_tx(
        TransactionType::MPTokenAuthorize,
        holder,
        2,
        10,
        TF_MPT_UNAUTHORIZE,
    );
    unauth_fail
        .set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
        .unwrap();
    sign(&mut unauth_fail, &hpk, &hsk);
    assert_eq!(
        apply_transaction(&mut view, unauth_fail, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecHasObligations
    );

    // Holder burns 5000 MPT back to issuer via `mpt_send`.
    let mut sb_back = Sandbox::new(&view, ApplyFlags::NONE);
    assert_eq!(
        mpt_send(&mut sb_back, &holder, &issuer, &mpt_amt).unwrap(),
        TER::TesSuccess
    );
    let mut dummy_back = base_tx(TransactionType::Payment, holder, 3, 0, 0);
    dummy_back.set_account(sf::DESTINATION, issuer).unwrap();
    dummy_back.set_amount(sf::AMOUNT, mpt_amt).unwrap();
    assert_eq!(
        enforce_invariants(
            &sb_back,
            &dummy_back,
            TER::TesSuccess,
            0,
            InvariantScope::Full,
            None
        ),
        TER::TesSuccess
    );
    let tx_id_back = transaction_id(&dummy_back).unwrap();
    sb_back
        .into_commit()
        .apply_to_open_view(&mut view, &dummy_back, tx_id_back, TER::TesSuccess, None)
        .unwrap();

    // Now issuer destroys issuance BEFORE holder unauthorizes (issuer seq 8).
    let mut destroy_ok = base_tx(TransactionType::MPTokenIssuanceDestroy, issuer, 8, 10, 0);
    destroy_ok
        .set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
        .unwrap();
    sign(&mut destroy_ok, &ipk, &isk);
    assert_eq!(
        apply_transaction(&mut view, destroy_ok, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert!(!view.exists(&iss_k).unwrap());
    assert_eq!(owner_count(&view, &issuer), 0);

    // Holder CAN still unauthorize (delete 0-balance ltMPTOKEN) even after issuance is destroyed!
    let mut unauth_ok = base_tx(
        TransactionType::MPTokenAuthorize,
        holder,
        3,
        10,
        TF_MPT_UNAUTHORIZE,
    );
    unauth_ok
        .set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
        .unwrap();
    sign(&mut unauth_ok, &hpk, &hsk);
    assert_eq!(
        apply_transaction(&mut view, unauth_ok, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert!(!view.exists(&tok_k).unwrap());
    assert_eq!(owner_count(&view, &holder), 0);
}

// ============================================================================
// 4. Credentials (Create / Accept / Delete + Expired Persistence)
// ============================================================================

#[test]
fn credentials_dual_dir_self_issued_reserve_transfer_and_expired_cleanup() {
    let (ipk, isk, issuer) = keypair(6, KeyType::Secp256k1);
    let (spk, ssk, subject) = keypair(7, KeyType::Secp256k1);
    let (tpk, tsk, third_party) = keypair(8, KeyType::Ed25519);

    let mut view = setup_ledger(
        Rules::mainnet_defaults(),
        false,
        2,
        1000,
        &[
            (issuer, 50_000_000, 1),
            (subject, 50_000_000, 1),
            (third_party, 50_000_000, 1),
        ],
    );

    // 1. Self-issued credential (Subject == Account): immediately accepted, only IssuerNode.
    let mut self_cred = base_tx(TransactionType::CredentialCreate, issuer, 1, 10, 0);
    self_cred.set_account(sf::SUBJECT, issuer).unwrap();
    self_cred
        .set_vl(sf::CREDENTIAL_TYPE, b"SELF_KYC".to_vec())
        .unwrap();
    sign(&mut self_cred, &ipk, &isk);
    assert_eq!(
        apply_transaction(&mut view, self_cred, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    let self_k = Keylet::credential(&issuer, &issuer, b"SELF_KYC");
    let sle_self = view.read(&self_k).unwrap().unwrap();
    assert!(sle_self.is_flag(LSF_ACCEPTED));
    assert!(!sle_self.contains(&sf::SUBJECT_NODE));
    assert_eq!(owner_count(&view, &issuer), 1);

    // 2. Issuer issues KYC credential to subject (seq 2).
    let mut cred_create = base_tx(TransactionType::CredentialCreate, issuer, 2, 10, 0);
    cred_create.set_account(sf::SUBJECT, subject).unwrap();
    cred_create
        .set_vl(sf::CREDENTIAL_TYPE, b"KYC".to_vec())
        .unwrap();
    cred_create.set_u32(sf::EXPIRATION, 2000).unwrap();
    sign(&mut cred_create, &ipk, &isk);
    assert_eq!(
        apply_transaction(&mut view, cred_create, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert_eq!(owner_count(&view, &issuer), 2);
    assert_eq!(owner_count(&view, &subject), 0);

    // 3. Subject accepts -> reserve transfers from issuer (2->1) to subject (0->1).
    let mut cred_acc = base_tx(TransactionType::CredentialAccept, subject, 1, 10, 0);
    cred_acc.set_account(sf::ISSUER, issuer).unwrap();
    cred_acc
        .set_vl(sf::CREDENTIAL_TYPE, b"KYC".to_vec())
        .unwrap();
    sign(&mut cred_acc, &spk, &ssk);
    assert_eq!(
        apply_transaction(&mut view, cred_acc, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert_eq!(owner_count(&view, &issuer), 1);
    assert_eq!(owner_count(&view, &subject), 1);
    let kyc_k = Keylet::credential(&subject, &issuer, b"KYC");
    assert!(view.read(&kyc_k).unwrap().unwrap().is_flag(LSF_ACCEPTED));

    // 4. 3rd party cannot delete non-expired credential -> TecNoPermission.
    let mut del_non_exp = base_tx(TransactionType::CredentialDelete, third_party, 1, 10, 0);
    del_non_exp.set_account(sf::SUBJECT, subject).unwrap();
    del_non_exp.set_account(sf::ISSUER, issuer).unwrap();
    del_non_exp
        .set_vl(sf::CREDENTIAL_TYPE, b"KYC".to_vec())
        .unwrap();
    sign(&mut del_non_exp, &tpk, &tsk);
    assert_eq!(
        apply_transaction(&mut view, del_non_exp, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecNoPermission
    );

    // 5. Create another credential expiring at 1500, advance parent_close_time > 1500,
    //    and test CredentialAccept -> deletes expired cred and persists TecExpired!
    let mut exp_create = base_tx(TransactionType::CredentialCreate, issuer, 3, 10, 0);
    exp_create.set_account(sf::SUBJECT, subject).unwrap();
    exp_create
        .set_vl(sf::CREDENTIAL_TYPE, b"TEMP".to_vec())
        .unwrap();
    exp_create.set_u32(sf::EXPIRATION, 1500).unwrap();
    sign(&mut exp_create, &ipk, &isk);
    assert_eq!(
        apply_transaction(&mut view, exp_create, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert_eq!(owner_count(&view, &issuer), 2);
    let temp_k = Keylet::credential(&subject, &issuer, b"TEMP");
    assert!(view.exists(&temp_k).unwrap());

    // Advance parent_close_time past 1500 (still <= 2000).
    view.header_mut().parent_close_time = 1501;

    let mut acc_exp = base_tx(TransactionType::CredentialAccept, subject, 2, 10, 0);
    acc_exp.set_account(sf::ISSUER, issuer).unwrap();
    acc_exp
        .set_vl(sf::CREDENTIAL_TYPE, b"TEMP".to_vec())
        .unwrap();
    sign(&mut acc_exp, &spk, &ssk);
    let r = apply_transaction(&mut view, acc_exp, ApplyFlags::NONE).unwrap();
    assert_eq!(r.ter, TER::TecExpired);
    assert!(r.applied);
    assert!(!view.exists(&temp_k).unwrap());
    assert_eq!(owner_count(&view, &issuer), 1);
    assert_eq!(owner_count(&view, &subject), 1);

    // 6. Advance past 2000 -> 3rd party CAN delete expired KYC credential!
    view.header_mut().parent_close_time = 2001;
    let mut del_exp = base_tx(TransactionType::CredentialDelete, third_party, 2, 10, 0);
    del_exp.set_account(sf::SUBJECT, subject).unwrap();
    del_exp.set_account(sf::ISSUER, issuer).unwrap();
    del_exp
        .set_vl(sf::CREDENTIAL_TYPE, b"KYC".to_vec())
        .unwrap();
    sign(&mut del_exp, &tpk, &tsk);
    assert_eq!(
        apply_transaction(&mut view, del_exp, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert!(!view.exists(&kyc_k).unwrap());
    assert_eq!(owner_count(&view, &subject), 0);
}

// ============================================================================
// 5. PermissionedDomains (Set / Delete + Sorting Invariant)
// ============================================================================

fn cred_item(issuer: AccountId, ctype: &[u8]) -> STObject {
    let mut obj = STObject::new();
    obj.set_account(sf::ISSUER, issuer).unwrap();
    obj.set_vl(sf::CREDENTIAL_TYPE, ctype.to_vec()).unwrap();
    obj
}

#[test]
fn permissioned_domain_set_sort_update_and_delete() {
    let (opk, osk, owner) = keypair(9, KeyType::Secp256k1);
    let (_, _, iss1) = keypair(10, KeyType::Secp256k1);
    let (_, _, iss2) = keypair(11, KeyType::Secp256k1);
    let (other_pk, other_sk, other) = keypair(12, KeyType::Secp256k1);

    let mut view = setup_ledger(
        Rules::mainnet_defaults(),
        false,
        2,
        1000,
        &[
            (owner, 50_000_000, 1),
            (iss1, 20_000_000, 1),
            (iss2, 20_000_000, 1),
            (other, 20_000_000, 1),
        ],
    );

    // Empty AcceptedCredentials -> TemArrayEmpty.
    let mut empty_tx = base_tx(TransactionType::PermissionedDomainSet, owner, 1, 10, 0);
    empty_tx
        .set_array(sf::ACCEPTED_CREDENTIALS, STArray::new())
        .unwrap();
    sign(&mut empty_tx, &opk, &osk);
    assert_eq!(
        apply_transaction(&mut view, empty_tx, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemArrayEmpty
    );

    // Duplicate credential -> TemMalformed.
    let mut dup_arr = STArray::new();
    dup_arr.push(sf::CREDENTIAL, cred_item(iss1, b"A")).unwrap();
    dup_arr.push(sf::CREDENTIAL, cred_item(iss1, b"A")).unwrap();
    let mut dup_tx = base_tx(TransactionType::PermissionedDomainSet, owner, 1, 10, 0);
    dup_tx.set_array(sf::ACCEPTED_CREDENTIALS, dup_arr).unwrap();
    sign(&mut dup_tx, &opk, &osk);
    assert_eq!(
        apply_transaction(&mut view, dup_tx, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemMalformed
    );

    // Valid create with unsorted credentials (B before A) -> stored sorted!
    let mut creds = STArray::new();
    creds.push(sf::CREDENTIAL, cred_item(iss1, b"Z")).unwrap();
    creds.push(sf::CREDENTIAL, cred_item(iss2, b"A")).unwrap();
    creds.push(sf::CREDENTIAL, cred_item(iss1, b"A")).unwrap();
    let mut create_tx = base_tx(TransactionType::PermissionedDomainSet, owner, 1, 10, 0);
    create_tx
        .set_array(sf::ACCEPTED_CREDENTIALS, creds)
        .unwrap();
    sign(&mut create_tx, &opk, &osk);
    assert_eq!(
        apply_transaction(&mut view, create_tx, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    let dom_k = Keylet::permissioned_domain(&owner, 1);
    let sle = view.read(&dom_k).unwrap().unwrap();
    assert_eq!(owner_count(&view, &owner), 1);
    let stored = sle.get_array(&sf::ACCEPTED_CREDENTIALS).unwrap();
    assert_eq!(stored.len(), 3);
    // Verify strictly ascending by (Issuer, CredentialType)
    let pairs: Vec<(AccountId, Vec<u8>)> = stored
        .iter()
        .map(|(_w, o)| {
            (
                o.get_account(&sf::ISSUER).unwrap(),
                o.get_vl(&sf::CREDENTIAL_TYPE).unwrap().to_vec(),
            )
        })
        .collect();
    assert!(pairs.windows(2).all(|w| w[0] < w[1]));

    // Non-owner update -> TecNoPermission.
    let mut upd_other = base_tx(TransactionType::PermissionedDomainSet, other, 1, 10, 0);
    upd_other.set_h256(sf::DOMAIN_ID, dom_k.key).unwrap();
    let mut one_cred = STArray::new();
    one_cred
        .push(sf::CREDENTIAL, cred_item(iss1, b"K"))
        .unwrap();
    upd_other
        .set_array(sf::ACCEPTED_CREDENTIALS, one_cred.clone())
        .unwrap();
    sign(&mut upd_other, &other_pk, &other_sk);
    assert_eq!(
        apply_transaction(&mut view, upd_other, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecNoPermission
    );

    // Owner update -> succeeds, OwnerCount stays 1.
    let mut upd_owner = base_tx(TransactionType::PermissionedDomainSet, owner, 2, 10, 0);
    upd_owner.set_h256(sf::DOMAIN_ID, dom_k.key).unwrap();
    upd_owner
        .set_array(sf::ACCEPTED_CREDENTIALS, one_cred)
        .unwrap();
    sign(&mut upd_owner, &opk, &osk);
    assert_eq!(
        apply_transaction(&mut view, upd_owner, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert_eq!(
        view.read(&dom_k)
            .unwrap()
            .unwrap()
            .get_array(&sf::ACCEPTED_CREDENTIALS)
            .unwrap()
            .len(),
        1
    );
    assert_eq!(owner_count(&view, &owner), 1);

    // Owner delete -> removes domain & decrements OwnerCount to 0.
    let mut del_tx = base_tx(TransactionType::PermissionedDomainDelete, owner, 3, 10, 0);
    del_tx.set_h256(sf::DOMAIN_ID, dom_k.key).unwrap();
    sign(&mut del_tx, &opk, &osk);
    assert_eq!(
        apply_transaction(&mut view, del_tx, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert!(!view.exists(&dom_k).unwrap());
    assert_eq!(owner_count(&view, &owner), 0);
}

// ============================================================================
// 6. DelegateSet & Runtime Delegation
// ============================================================================

fn perm_entry(val: u32) -> STObject {
    let mut o = STObject::new();
    o.set_u32(sf::PERMISSION_VALUE, val).unwrap();
    o
}

#[test]
fn delegate_set_lifecycle_and_tx_plus_granular_execution() {
    let (apk, ask, alice) = keypair(13, KeyType::Secp256k1);
    let (bpk, bsk, bob) = keypair(14, KeyType::Ed25519);

    let mut view = setup_ledger(
        Rules::mainnet_defaults(),
        false,
        2,
        1000,
        &[(alice, 50_000_000, 1), (bob, 30_000_000, 10)],
    );

    // Self-delegation -> TemMalformed.
    let mut self_del = base_tx(TransactionType::DelegateSet, alice, 1, 10, 0);
    self_del.set_account(sf::AUTHORIZE, alice).unwrap();
    let mut p = STArray::new();
    p.push(sf::PERMISSION, perm_entry(50)).unwrap(); // DIDSet = 49 + 1
    self_del.set_array(sf::PERMISSIONS, p.clone()).unwrap();
    sign(&mut self_del, &apk, &ask);
    assert_eq!(
        apply_transaction(&mut view, self_del, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemMalformed
    );

    // Non-delegable permission (DelegateSet = 64+1 = 65) -> TemMalformed.
    let mut bad_perm = base_tx(TransactionType::DelegateSet, alice, 1, 10, 0);
    bad_perm.set_account(sf::AUTHORIZE, bob).unwrap();
    let mut bp = STArray::new();
    bp.push(sf::PERMISSION, perm_entry(65)).unwrap();
    bad_perm.set_array(sf::PERMISSIONS, bp).unwrap();
    sign(&mut bad_perm, &apk, &ask);
    assert_eq!(
        apply_transaction(&mut view, bad_perm, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemMalformed
    );

    // Delegate DIDSet (tx-level = 50) + MPTokenIssuanceLock (granular = 65547) to bob.
    let mut perms = STArray::new();
    perms.push(sf::PERMISSION, perm_entry(50)).unwrap();
    perms.push(sf::PERMISSION, perm_entry(65547)).unwrap();
    let mut create_del = base_tx(TransactionType::DelegateSet, alice, 1, 10, 0);
    create_del.set_account(sf::AUTHORIZE, bob).unwrap();
    create_del.set_array(sf::PERMISSIONS, perms).unwrap();
    sign(&mut create_del, &apk, &ask);
    assert_eq!(
        apply_transaction(&mut view, create_del, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert_eq!(owner_count(&view, &alice), 1);
    assert_eq!(owner_count(&view, &bob), 0);

    // Bob executes DIDSet on Alice's behalf: Bob pays 10 drops fee, Alice seq 2 -> 3, Bob seq stays 10!
    let mut del_did = base_tx(TransactionType::DIDSet, alice, 2, 10, 0);
    del_did.set_account(sf::DELEGATE, bob).unwrap();
    del_did
        .set_vl(sf::URI, b"https://delegated.did".to_vec())
        .unwrap();
    sign(&mut del_did, &bpk, &bsk);
    assert_eq!(
        apply_transaction(&mut view, del_did, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert!(view.exists(&Keylet::did(&alice)).unwrap());
    assert_eq!(account_seq(&view, &alice), 3);
    assert_eq!(account_seq(&view, &bob), 10);
    assert_eq!(xrp_bal(&view, &bob), 30_000_000 - 10);
    assert_eq!(xrp_bal(&view, &alice), 50_000_000 - 10); // only alice's own DelegateSet fee

    // Alice creates an MPT issuance (seq 3).
    let mpt_id = Keylet::make_mpt_id(3, &alice);
    let mut mpt_create = base_tx(
        TransactionType::MPTokenIssuanceCreate,
        alice,
        3,
        10,
        TF_MPT_CAN_LOCK,
    );
    sign(&mut mpt_create, &apk, &ask);
    assert_eq!(
        apply_transaction(&mut view, mpt_create, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    // Bob can lock Alice's MPT issuance using granular 65547 (alice seq 4).
    let mut del_lock = base_tx(
        TransactionType::MPTokenIssuanceSet,
        alice,
        4,
        10,
        TF_MPT_LOCK,
    );
    del_lock.set_account(sf::DELEGATE, bob).unwrap();
    del_lock
        .set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
        .unwrap();
    sign(&mut del_lock, &bpk, &bsk);
    assert_eq!(
        apply_transaction(&mut view, del_lock, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert!(view
        .read(&Keylet::mptoken_issuance(&mpt_id))
        .unwrap()
        .unwrap()
        .is_flag(LSF_MPT_LOCKED));

    // Bob CANNOT unlock Alice's MPT issuance (65548 not granted) -> TerNoDelegatePermission!
    let mut del_unlock = base_tx(
        TransactionType::MPTokenIssuanceSet,
        alice,
        5,
        10,
        TF_MPT_UNLOCK,
    );
    del_unlock.set_account(sf::DELEGATE, bob).unwrap();
    del_unlock
        .set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
        .unwrap();
    sign(&mut del_unlock, &bpk, &bsk);
    assert_eq!(
        apply_transaction(&mut view, del_unlock, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TerNoDelegatePermission
    );

    // Alice revokes delegation via empty Permissions array (alice seq 5).
    let mut revoke = base_tx(TransactionType::DelegateSet, alice, 5, 10, 0);
    revoke.set_account(sf::AUTHORIZE, bob).unwrap();
    revoke.set_array(sf::PERMISSIONS, STArray::new()).unwrap();
    sign(&mut revoke, &apk, &ask);
    assert_eq!(
        apply_transaction(&mut view, revoke, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert!(!view.exists(&Keylet::delegate(&alice, &bob)).unwrap());
    assert_eq!(owner_count(&view, &alice), 2); // DID + MPTIssuance
}

// ============================================================================
// 7. Batch (All 4 Modes, BatchSigners Single & Multi & Uncreated, Fee Calc)
// ============================================================================

fn inner_payment(src: AccountId, dst: AccountId, drops: u64, seq: u32) -> STObject {
    let mut tx = base_tx(TransactionType::Payment, src, seq, 0, TF_INNER_BATCH_TXN);
    tx.set_account(sf::DESTINATION, dst).unwrap();
    tx.set_amount(sf::AMOUNT, STAmount::xrp(drops).unwrap())
        .unwrap();
    tx.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
    tx
}

fn single_batch_signer(
    outer_acct: &AccountId,
    outer_seq: u32,
    outer_flags: u32,
    tx_ids: &[Hash256],
    signer_acct: AccountId,
    pk: &PublicKey,
    sk: &SecretKey,
) -> STObject {
    let msg = batch_signing_bytes(outer_acct, outer_seq, outer_flags, tx_ids);
    let mut full = msg;
    full.extend_from_slice(signer_acct.as_bytes());
    let sig = sk.sign(pk, &full).unwrap();

    let mut bs = STObject::new();
    bs.set_account(sf::ACCOUNT, signer_acct).unwrap();
    bs.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec())
        .unwrap();
    bs.set_vl(sf::TXN_SIGNATURE, sig.into_bytes()).unwrap();
    bs
}

#[allow(clippy::too_many_arguments)]
fn build_batch_tx(
    outer_acct: AccountId,
    outer_seq: u32,
    mode_flag: u32,
    fee_drops: u64,
    inners: Vec<STObject>,
    signers: Vec<(AccountId, PublicKey, SecretKey)>,
    outer_pk: &PublicKey,
    outer_sk: &SecretKey,
) -> STObject {
    let outer_flags = mode_flag | TF_FULLY_CANONICAL_SIG;
    let mut raw_arr = STArray::new();
    let mut tx_ids = Vec::with_capacity(inners.len());
    for inner in inners {
        tx_ids.push(transaction_id(&inner).unwrap());
        raw_arr.push(sf::RAW_TRANSACTION, inner).unwrap();
    }

    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Batch.as_u16())
        .unwrap();
    tx.set_u32(sf::FLAGS, outer_flags).unwrap();
    tx.set_account(sf::ACCOUNT, outer_acct).unwrap();
    tx.set_u32(sf::SEQUENCE, outer_seq).unwrap();
    tx.set_amount(sf::FEE, STAmount::xrp(fee_drops).unwrap())
        .unwrap();
    tx.set_array(sf::RAW_TRANSACTIONS, raw_arr).unwrap();

    if !signers.is_empty() {
        let mut sorted = signers;
        sorted.sort_by_key(|(a, _, _)| *a);
        let mut bs_arr = STArray::new();
        for (acct, pk, sk) in sorted {
            bs_arr
                .push(
                    sf::BATCH_SIGNER,
                    single_batch_signer(
                        &outer_acct,
                        outer_seq,
                        outer_flags,
                        &tx_ids,
                        acct,
                        &pk,
                        &sk,
                    ),
                )
                .unwrap();
        }
        tx.set_array(sf::BATCH_SIGNERS, bs_arr).unwrap();
    }

    sign(&mut tx, outer_pk, outer_sk);
    tx
}

#[test]
fn batch_all_four_modes_uncreated_account_and_multisign() {
    let (apk, ask, alice) = keypair(15, KeyType::Secp256k1);
    let (bpk, bsk, bob) = keypair(16, KeyType::Ed25519);
    let (cpk, csk, charlie) = keypair(17, KeyType::Secp256k1);
    let (dpk, dsk, dave) = keypair(18, KeyType::Secp256k1);

    let engine = TransactionEngine::new();

    // ---- Mode 1: tfAllOrNothing ----
    // Inner 1: alice -> bob 5_000_000; Inner 2: bob -> charlie (non-existent) 1_000 (TecNoDstInsufXrp!)
    let mut view1 = setup_ledger(
        Rules::mainnet_defaults(),
        false,
        2,
        1000,
        &[(alice, 50_000_000, 1), (bob, 50_000_000, 1)],
    );
    // Required base fee: 2*10 + 0 + (10 + 10) + 1*10 = 50 drops.
    let fail_batch = build_batch_tx(
        alice,
        1,
        TF_ALL_OR_NOTHING,
        50,
        vec![
            inner_payment(alice, bob, 5_000_000, 2),
            inner_payment(bob, charlie, 1_000, 1),
        ],
        vec![(bob, bpk, bsk.clone())],
        &apk,
        &ask,
    );
    // Fee < 50 on open ledger -> TelInsufFeeP.
    let mut open_view = setup_ledger(
        Rules::mainnet_defaults(),
        true,
        2,
        1000,
        &[(alice, 50_000_000, 1), (bob, 50_000_000, 1)],
    );
    let low_fee_batch = build_batch_tx(
        alice,
        1,
        TF_ALL_OR_NOTHING,
        49,
        vec![
            inner_payment(alice, bob, 5_000_000, 2),
            inner_payment(bob, charlie, 1_000, 1),
        ],
        vec![(bob, bpk, bsk.clone())],
        &apk,
        &ask,
    );
    assert_eq!(
        engine
            .apply(&mut open_view, &low_fee_batch, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TelInsufFeeP
    );

    // Closed ledger: outer succeeds, inner 2 fails -> wholeBatchView discarded!
    let res1 = engine
        .apply(&mut view1, &fail_batch, ApplyFlags::NONE)
        .unwrap();
    assert_eq!(res1.ter, TER::TesSuccess);
    assert_eq!(account_seq(&view1, &alice), 2);
    assert_eq!(account_seq(&view1, &bob), 1);
    assert_eq!(xrp_bal(&view1, &alice), 50_000_000 - 50);
    assert_eq!(xrp_bal(&view1, &bob), 50_000_000);

    // Mode 1 success with uncreated account charlie:
    // Inner 1 creates charlie (15 XRP), Inner 2 charlie -> bob (1 XRP) signed by uncreated charlie!
    let mut view1_ok = setup_ledger(
        Rules::mainnet_defaults(),
        false,
        2,
        1000,
        &[(alice, 50_000_000, 1), (bob, 50_000_000, 1)],
    );
    let ok_batch = build_batch_tx(
        alice,
        1,
        TF_ALL_OR_NOTHING,
        50,
        vec![
            inner_payment(alice, charlie, 15_000_000, 2),
            inner_payment(charlie, bob, 1_000_000, 2), // new account seq = view.seq() = 2
        ],
        vec![(charlie, cpk, csk.clone())],
        &apk,
        &ask,
    );
    assert_eq!(
        engine
            .apply(&mut view1_ok, &ok_batch, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert_eq!(xrp_bal(&view1_ok, &charlie), 14_000_000);
    assert_eq!(xrp_bal(&view1_ok, &bob), 51_000_000);
    assert_eq!(account_seq(&view1_ok, &charlie), 3);

    // ---- Mode 2: tfOnlyOne ----
    // Inner 1 fails (TecNoDstInsufXrp), Inner 2 succeeds (alice -> bob 2M), Inner 3 NOT executed!
    let mut view2 = setup_ledger(
        Rules::mainnet_defaults(),
        false,
        2,
        1000,
        &[(alice, 50_000_000, 1), (bob, 50_000_000, 1)],
    );
    let only_one = build_batch_tx(
        alice,
        1,
        TF_ONLY_ONE,
        50,
        vec![
            inner_payment(alice, charlie, 1_000, 2), // fails tecNO_DST_INSUF_XRP, consumes seq 2
            inner_payment(alice, bob, 2_000_000, 3), // succeeds, stops here
            inner_payment(alice, bob, 3_000_000, 4), // skipped!
        ],
        vec![],
        &apk,
        &ask,
    );
    assert_eq!(
        engine
            .apply(&mut view2, &only_one, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert_eq!(account_seq(&view2, &alice), 4);
    assert_eq!(xrp_bal(&view2, &bob), 52_000_000);

    // ---- Mode 3: tfUntilFailure ----
    // Inner 1 succeeds, Inner 2 fails (TecNoDstInsufXrp), Inner 3 skipped!
    let mut view3 = setup_ledger(
        Rules::mainnet_defaults(),
        false,
        2,
        1000,
        &[(alice, 50_000_000, 1), (bob, 50_000_000, 1)],
    );
    let until_fail = build_batch_tx(
        alice,
        1,
        TF_UNTIL_FAILURE,
        50,
        vec![
            inner_payment(alice, bob, 2_000_000, 2),
            inner_payment(alice, charlie, 1_000, 3),
            inner_payment(alice, bob, 3_000_000, 4),
        ],
        vec![],
        &apk,
        &ask,
    );
    assert_eq!(
        engine
            .apply(&mut view3, &until_fail, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert_eq!(account_seq(&view3, &alice), 4);
    assert_eq!(xrp_bal(&view3, &bob), 52_000_000);

    // ---- Mode 4: tfIndependent ----
    // Inner 1 succeeds, Inner 2 fails, Inner 3 succeeds!
    let mut view4 = setup_ledger(
        Rules::mainnet_defaults(),
        false,
        2,
        1000,
        &[(alice, 50_000_000, 1), (bob, 50_000_000, 1)],
    );
    let indep = build_batch_tx(
        alice,
        1,
        TF_INDEPENDENT,
        50,
        vec![
            inner_payment(alice, bob, 2_000_000, 2),
            inner_payment(alice, charlie, 1_000, 3),
            inner_payment(alice, bob, 3_000_000, 4),
        ],
        vec![],
        &apk,
        &ask,
    );
    assert_eq!(
        engine
            .apply(&mut view4, &indep, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert_eq!(account_seq(&view4, &alice), 5);
    assert_eq!(xrp_bal(&view4, &bob), 55_000_000);

    // ---- Multisign BatchSigner ----
    let mut view_ms = setup_ledger(
        Rules::mainnet_defaults(),
        false,
        2,
        1000,
        &[
            (alice, 50_000_000, 1),
            (bob, 50_000_000, 1),
            (charlie, 20_000_000, 1),
            (dave, 20_000_000, 1),
        ],
    );
    // Set SignerList on bob (quorum 2: charlie=1, dave=1).
    let mut sl_tx = base_tx(TransactionType::SignerListSet, bob, 1, 10, 0);
    sl_tx.set_u32(sf::SIGNER_QUORUM, 2).unwrap();
    let mut sl_arr = STArray::new();
    for a in [charlie, dave] {
        let mut e = STObject::new();
        e.set_account(sf::ACCOUNT, a).unwrap();
        e.set_u16(sf::SIGNER_WEIGHT, 1).unwrap();
        sl_arr.push(sf::SIGNER_ENTRY, e).unwrap();
    }
    sl_tx.set_array(sf::SIGNER_ENTRIES, sl_arr).unwrap();
    sign(&mut sl_tx, &bpk, &bsk);
    assert_eq!(
        engine
            .apply(&mut view_ms, &sl_tx, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    let inners_ms = vec![
        inner_payment(alice, dave, 1_000_000, 2),
        inner_payment(bob, charlie, 1_000_000, 2),
    ];
    let outer_flags = TF_ALL_OR_NOTHING | TF_FULLY_CANONICAL_SIG;
    let tx_ids_ms: Vec<Hash256> = inners_ms
        .iter()
        .map(|i| transaction_id(i).unwrap())
        .collect();
    let bmsg = batch_signing_bytes(&alice, 1, outer_flags, &tx_ids_ms);

    let mut nested = STArray::new();
    let mut member_list = vec![(charlie, cpk, csk), (dave, dpk, dsk)];
    member_list.sort_by_key(|(a, _, _)| *a);
    for (ma, mpk, msk) in member_list {
        let mut payload = bmsg.clone();
        payload.extend_from_slice(bob.as_bytes());
        payload.extend_from_slice(ma.as_bytes());
        let msig = msk.sign(&mpk, &payload).unwrap();
        let mut mobj = STObject::new();
        mobj.set_account(sf::ACCOUNT, ma).unwrap();
        mobj.set_vl(sf::SIGNING_PUB_KEY, mpk.as_bytes().to_vec())
            .unwrap();
        mobj.set_vl(sf::TXN_SIGNATURE, msig.into_bytes()).unwrap();
        nested.push(sf::SIGNER, mobj).unwrap();
    }
    let mut bs_ms = STObject::new();
    bs_ms.set_account(sf::ACCOUNT, bob).unwrap();
    bs_ms.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
    bs_ms.set_array(sf::SIGNERS, nested).unwrap();

    let mut bs_arr = STArray::new();
    bs_arr.push(sf::BATCH_SIGNER, bs_ms).unwrap();
    let mut raw_ms = STArray::new();
    for i in inners_ms {
        raw_ms.push(sf::RAW_TRANSACTION, i).unwrap();
    }

    // Fee = 2*10 + (10 + 10) + 2*10 = 60 drops.
    let mut batch_ms = STObject::new();
    batch_ms
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::Batch.as_u16())
        .unwrap();
    batch_ms.set_u32(sf::FLAGS, outer_flags).unwrap();
    batch_ms.set_account(sf::ACCOUNT, alice).unwrap();
    batch_ms.set_u32(sf::SEQUENCE, 1).unwrap();
    batch_ms
        .set_amount(sf::FEE, STAmount::xrp(60).unwrap())
        .unwrap();
    batch_ms.set_array(sf::RAW_TRANSACTIONS, raw_ms).unwrap();
    batch_ms.set_array(sf::BATCH_SIGNERS, bs_arr).unwrap();
    sign(&mut batch_ms, &apk, &ask);

    assert_eq!(
        engine
            .apply(&mut view_ms, &batch_ms, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert_eq!(xrp_bal(&view_ms, &charlie), 21_000_000);
    assert_eq!(xrp_bal(&view_ms, &dave), 21_000_000);
}

// ============================================================================
// 8. System Pseudo-Transactions (SetFee / UNLModify / update_negative_unl)
// ============================================================================

#[test]
fn pseudo_tx_set_fee_and_unl_modify_with_flag_ledger_updates() {
    let (vpk, _vsk, _) = keypair(19, KeyType::Ed25519);
    let val_bytes = vpk.as_bytes().to_vec();

    // Open ledger rejects SetFee with TemInvalid.
    let mut open_view = setup_ledger(Rules::mainnet_defaults(), true, 256, 1000, &[]);
    let mut fee_tx = STObject::new();
    fee_tx
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::SetFee.as_u16())
        .unwrap();
    fee_tx.set_account(sf::ACCOUNT, AccountId::ZERO).unwrap();
    fee_tx
        .set_amount(sf::FEE, STAmount::xrp(0).unwrap())
        .unwrap();
    fee_tx.set_u32(sf::SEQUENCE, 0).unwrap();
    fee_tx
        .set_amount(sf::BASE_FEE_DROPS, STAmount::xrp(20).unwrap())
        .unwrap();
    fee_tx
        .set_amount(sf::RESERVE_BASE_DROPS, STAmount::xrp(1_000_000).unwrap())
        .unwrap();
    fee_tx
        .set_amount(sf::RESERVE_INCREMENT_DROPS, STAmount::xrp(200_000).unwrap())
        .unwrap();

    assert_eq!(
        apply_transaction(&mut open_view, fee_tx.clone(), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemInvalid
    );

    // Closed ledger applies SetFee.
    let mut closed_view = setup_ledger(Rules::mainnet_defaults(), false, 256, 1000, &[]);
    assert_eq!(
        apply_transaction(&mut closed_view, fee_tx.clone(), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    let fee_sle = closed_view.read(&Keylet::fees()).unwrap().unwrap();
    let parsed_fees = FeeSettings::from_sle(&fee_sle).unwrap();
    assert_eq!(parsed_fees.base_drops, 20);
    assert_eq!(parsed_fees.reserve_base_drops, 1_000_000);
    assert_eq!(parsed_fees.reserve_increment_drops, 200_000);

    // Legacy field in SetFee -> TemMalformed.
    let mut legacy_fee = fee_tx;
    legacy_fee.set_u64(sf::BASE_FEE, 20).unwrap();
    assert_eq!(
        apply_transaction(&mut closed_view, legacy_fee, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemMalformed
    );

    // UNLModify on non-flag ledger (seq=255) -> TefFailure.
    let mut non_flag = setup_ledger(Rules::mainnet_defaults(), false, 255, 1000, &[]);
    let mut unl_dis = STObject::new();
    unl_dis
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::UNLModify.as_u16())
        .unwrap();
    unl_dis.set_account(sf::ACCOUNT, AccountId::ZERO).unwrap();
    unl_dis
        .set_amount(sf::FEE, STAmount::xrp(0).unwrap())
        .unwrap();
    unl_dis.set_u32(sf::SEQUENCE, 0).unwrap();
    unl_dis.set_u8(sf::UNL_MODIFY_DISABLING, 1).unwrap();
    unl_dis.set_u32(sf::LEDGER_SEQUENCE, 255).unwrap();
    unl_dis
        .set_vl(sf::UNL_MODIFY_VALIDATOR, val_bytes.clone())
        .unwrap();
    assert_eq!(
        apply_transaction(&mut non_flag, unl_dis.clone(), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TefFailure
    );

    // UNLModify on flag ledger (seq=256) sets ValidatorToDisable.
    unl_dis.set_u32(sf::LEDGER_SEQUENCE, 256).unwrap();
    assert_eq!(
        apply_transaction(&mut closed_view, unl_dis.clone(), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    let nunl = closed_view.read(&Keylet::negative_unl()).unwrap().unwrap();
    assert_eq!(
        nunl.get_vl(&sf::VALIDATOR_TO_DISABLE),
        Some(val_bytes.as_slice())
    );

    // Duplicate disable -> TefFailure.
    let mut unl_dis2 = unl_dis;
    unl_dis2.set_u32(sf::OPERATION_LIMIT, 1).unwrap(); // distinct tx_id
    assert_eq!(
        apply_transaction(&mut closed_view, unl_dis2, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TefFailure
    );

    // Next flag ledger (seq=512) runs update_negative_unl -> moves to DisabledValidators.
    closed_view.header_mut().ledger_seq = 512;
    update_negative_unl(&mut closed_view).unwrap();
    let nunl_512 = closed_view.read(&Keylet::negative_unl()).unwrap().unwrap();
    assert!(!nunl_512.contains(&sf::VALIDATOR_TO_DISABLE));
    let dis_arr = nunl_512.get_array(&sf::DISABLED_VALIDATORS).unwrap();
    assert_eq!(dis_arr.len(), 1);
    assert_eq!(
        dis_arr.0[0].1.get_vl(&sf::PUBLIC_KEY),
        Some(val_bytes.as_slice())
    );
    assert_eq!(
        dis_arr.0[0].1.get_u32(&sf::FIRST_LEDGER_SEQUENCE),
        Some(512)
    );

    // UNLModify re-enable at flag ledger 512 -> sets ValidatorToReEnable.
    let mut unl_reen = STObject::new();
    unl_reen
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::UNLModify.as_u16())
        .unwrap();
    unl_reen.set_account(sf::ACCOUNT, AccountId::ZERO).unwrap();
    unl_reen
        .set_amount(sf::FEE, STAmount::xrp(0).unwrap())
        .unwrap();
    unl_reen.set_u32(sf::SEQUENCE, 0).unwrap();
    unl_reen.set_u8(sf::UNL_MODIFY_DISABLING, 0).unwrap();
    unl_reen.set_u32(sf::LEDGER_SEQUENCE, 512).unwrap();
    unl_reen
        .set_vl(sf::UNL_MODIFY_VALIDATOR, val_bytes)
        .unwrap();
    assert_eq!(
        apply_transaction(&mut closed_view, unl_reen, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    // Next flag ledger (seq=768) runs update_negative_unl -> removes validator & erases ltNEGATIVE_UNL.
    closed_view.header_mut().ledger_seq = 768;
    update_negative_unl(&mut closed_view).unwrap();
    assert!(!closed_view.exists(&Keylet::negative_unl()).unwrap());

    // Pseudo-tx common preflight errors.
    let (apk, ask, alice) = keypair(20, KeyType::Secp256k1);
    let mut bad_acct = STObject::new();
    bad_acct
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::SetFee.as_u16())
        .unwrap();
    bad_acct.set_account(sf::ACCOUNT, alice).unwrap();
    bad_acct
        .set_amount(sf::FEE, STAmount::xrp(0).unwrap())
        .unwrap();
    bad_acct.set_u32(sf::SEQUENCE, 0).unwrap();
    assert_eq!(
        apply_transaction(&mut closed_view, bad_acct, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemBadSrcAccount
    );

    let mut bad_seq = STObject::new();
    bad_seq
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::UNLModify.as_u16())
        .unwrap();
    bad_seq.set_account(sf::ACCOUNT, AccountId::ZERO).unwrap();
    bad_seq
        .set_amount(sf::FEE, STAmount::xrp(0).unwrap())
        .unwrap();
    bad_seq.set_u32(sf::SEQUENCE, 1).unwrap();
    assert_eq!(
        apply_transaction(&mut closed_view, bad_seq, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemBadSequence
    );

    let mut bad_batch_flag = STObject::new();
    bad_batch_flag
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::SetFee.as_u16())
        .unwrap();
    bad_batch_flag
        .set_u32(sf::FLAGS, TF_INNER_BATCH_TXN)
        .unwrap();
    bad_batch_flag
        .set_account(sf::ACCOUNT, AccountId::ZERO)
        .unwrap();
    bad_batch_flag
        .set_amount(sf::FEE, STAmount::xrp(0).unwrap())
        .unwrap();
    bad_batch_flag.set_u32(sf::SEQUENCE, 0).unwrap();
    assert_eq!(
        apply_transaction(&mut closed_view, bad_batch_flag, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemInvalidFlag
    );

    // Unused helper & keypair silence
    let _ = (apk, ask, alice);
    let _: BTreeMap<(), ()> = BTreeMap::new();
}

#[test]
fn batch_preflight_and_signature_validation_edge_cases() {
    let (apk, ask, alice) = keypair(21, KeyType::Secp256k1);
    let (bpk, bsk, bob) = keypair(22, KeyType::Ed25519);
    let mut view = setup_ledger(
        Rules::mainnet_defaults(),
        false,
        2,
        1000,
        &[(alice, 50_000_000, 1), (bob, 50_000_000, 1)],
    );

    // 1. Two mode flags -> TemInvalidFlag.
    let two_modes = build_batch_tx(
        alice,
        1,
        TF_ALL_OR_NOTHING | TF_ONLY_ONE,
        40,
        vec![
            inner_payment(alice, bob, 1_000, 2),
            inner_payment(alice, bob, 2_000, 3),
        ],
        vec![],
        &apk,
        &ask,
    );
    assert_eq!(
        apply_transaction(&mut view, two_modes, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemInvalidFlag
    );

    // 2. Single inner tx -> TemArrayEmpty.
    let one_inner = build_batch_tx(
        alice,
        1,
        TF_ALL_OR_NOTHING,
        30,
        vec![inner_payment(alice, bob, 1_000, 2)],
        vec![],
        &apk,
        &ask,
    );
    assert_eq!(
        apply_transaction(&mut view, one_inner, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemArrayEmpty
    );

    // 3. Duplicate (account, seq) under tfAllOrNothing -> TemRedundant.
    let mut i1 = inner_payment(alice, bob, 1_000, 2);
    let mut i2 = inner_payment(alice, bob, 2_000, 2);
    i1.set_u32(sf::DESTINATION_TAG, 1).unwrap();
    i2.set_u32(sf::DESTINATION_TAG, 2).unwrap();
    let dup_seq = build_batch_tx(
        alice,
        1,
        TF_ALL_OR_NOTHING,
        40,
        vec![i1, i2],
        vec![],
        &apk,
        &ask,
    );
    assert_eq!(
        apply_transaction(&mut view, dup_seq, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemRedundant
    );

    // 4. Missing required BatchSigner -> TemBadSigner.
    let missing_bs = build_batch_tx(
        alice,
        1,
        TF_ALL_OR_NOTHING,
        40,
        vec![
            inner_payment(alice, bob, 1_000, 2),
            inner_payment(bob, alice, 1_000, 1),
        ],
        vec![],
        &apk,
        &ask,
    );
    assert_eq!(
        apply_transaction(&mut view, missing_bs, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemBadSigner
    );

    // 5. Invalid BatchSigner crypto signature -> TemInvalid.
    let mut bad_sig_batch = build_batch_tx(
        alice,
        1,
        TF_ALL_OR_NOTHING,
        50,
        vec![
            inner_payment(alice, bob, 1_000, 2),
            inner_payment(bob, alice, 1_000, 1),
        ],
        vec![(bob, bpk, bsk)],
        &apk,
        &ask,
    );
    // Corrupt BatchSigner[0].TxnSignature and re-sign outer tx.
    {
        let arr = bad_sig_batch.get_array_mut(&sf::BATCH_SIGNERS).unwrap();
        let sig_mut = arr.0[0].1.get_mut(&sf::TXN_SIGNATURE).unwrap();
        if let xrpl_codec::STValue::Vl(ref mut bytes) = sig_mut {
            bytes[0] ^= 0xFF;
        }
    }
    sign(&mut bad_sig_batch, &apk, &ask);
    assert_eq!(
        apply_transaction(&mut view, bad_sig_batch, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemInvalid
    );
}

#[test]
fn mptoken_ticket_creation_and_reserve_after_free_tier() {
    let (ipk, isk, issuer) = keypair(23, KeyType::Secp256k1);
    let (hpk, hsk, holder) = keypair(24, KeyType::Secp256k1);

    // Holder has 13_000_000 drops: enough for 1 owner reserve (12M) + 2 free-tier MPTokens,
    // NOT enough for 3rd object when ownerCount == 2 (requires 16M).
    let mut view = setup_ledger(
        Rules::mainnet_defaults(),
        false,
        2,
        1000,
        &[(issuer, 50_000_000, 1), (holder, 13_000_000, 1)],
    );

    // Issuer creates 2 tickets (seq 1 -> tickets 2, 3; issuer seq becomes 4).
    let mut t_tx = base_tx(TransactionType::TicketCreate, issuer, 1, 10, 0);
    t_tx.set_u32(sf::TICKET_COUNT, 2).unwrap();
    sign(&mut t_tx, &ipk, &isk);
    assert_eq!(
        apply_transaction(&mut view, t_tx, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    // Create 3 MPT issuances: #1 using ticket 2, #2 using ticket 3, #3 using seq 4.
    for (i, ticket_opt, seq) in [(0usize, Some(2), 0), (1, Some(3), 0), (2, None, 4)] {
        let mut c = base_tx(TransactionType::MPTokenIssuanceCreate, issuer, seq, 10, 0);
        if let Some(t) = ticket_opt {
            c.set_u32(sf::TICKET_SEQUENCE, t).unwrap();
        }
        sign(&mut c, &ipk, &isk);
        assert_eq!(
            apply_transaction(&mut view, c, ApplyFlags::NONE)
                .unwrap()
                .ter,
            TER::TesSuccess,
            "issuance #{i}"
        );
    }

    let id1 = Keylet::make_mpt_id(2, &issuer);
    let id2 = Keylet::make_mpt_id(3, &issuer);
    let id3 = Keylet::make_mpt_id(4, &issuer);
    assert!(view.exists(&Keylet::mptoken_issuance(&id1)).unwrap());
    assert!(view.exists(&Keylet::mptoken_issuance(&id2)).unwrap());
    assert!(view.exists(&Keylet::mptoken_issuance(&id3)).unwrap());

    // Holder opts into id1 (ownerCount 0 -> 1) and id2 (ownerCount 1 -> 2) via free tier.
    for (idx, id) in [(1u32, id1), (2, id2)] {
        let mut opt = base_tx(TransactionType::MPTokenAuthorize, holder, idx, 10, 0);
        opt.set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(id)).unwrap();
        sign(&mut opt, &hpk, &hsk);
        assert_eq!(
            apply_transaction(&mut view, opt, ApplyFlags::NONE)
                .unwrap()
                .ter,
            TER::TesSuccess
        );
    }
    assert_eq!(owner_count(&view, &holder), 2);

    // Holder opts into id3 (ownerCount == 2 >= 2) -> TecInsufficientReserve!
    let mut opt3 = base_tx(TransactionType::MPTokenAuthorize, holder, 3, 10, 0);
    opt3.set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(id3))
        .unwrap();
    sign(&mut opt3, &hpk, &hsk);
    assert_eq!(
        apply_transaction(&mut view, opt3, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecInsufficientReserve
    );
}
