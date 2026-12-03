#![cfg(feature = "pq")]

use xrpl_codec::{sf, sign_transaction_pq, STAmount, STObject, TransactionType};
use xrpl_crypto::pq::PqKeyPair;
use xrpl_crypto::{KeyType, Seed};
use xrpl_tx_engine::amendments::{feature_ids, Rules};
use xrpl_tx_engine::flags::{ApplyFlags, LSF_DISABLE_MASTER};
use xrpl_tx_engine::keylet::Keylet;
use xrpl_tx_engine::ter::TER;
use xrpl_tx_engine::transactor::{check_preflight_signatures, check_sign};
use xrpl_tx_engine::fees::FeeSettings;
use xrpl_tx_engine::view::OpenView;

fn build_payment(src: xrpl_crypto::AccountId, dst: xrpl_crypto::AccountId) -> STObject {
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
        .unwrap();
    tx.set_account(sf::ACCOUNT, src).unwrap();
    tx.set_account(sf::DESTINATION, dst).unwrap();
    tx.set_amount(sf::AMOUNT, STAmount::xrp(10_000_000).unwrap())
        .unwrap();
    tx.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
    tx.set_u32(sf::SEQUENCE, 1).unwrap();
    tx
}

#[test]
fn quantum_amendment_gates_ml_dsa_44_and_supports_regular_key_migration() {
    let pq_kp = PqKeyPair::from_seed([0x99u8; 32]).unwrap();
    let pq_acct = pq_kp.public.account_id();

    let ed_seed = Seed::from_bytes([0x33u8; 16]);
    let (ed_pk, _ed_sk) = ed_seed.derive_account_keypair(KeyType::Ed25519).unwrap();
    let legacy_acct = ed_pk.as_public_key().account_id();
    let dest_acct = Seed::from_bytes([0x44u8; 16])
        .derive_account_keypair(KeyType::Ed25519)
        .unwrap()
        .0
        .as_public_key()
        .account_id();

    // Sign a Payment from `legacy_acct` using the migrated PQ RegularKey!
    let mut tx = build_payment(legacy_acct, dest_acct);
    sign_transaction_pq(&mut tx, &pq_kp).unwrap();

    // 1. SECURITY GATE: With `Quantum` amendment OFF, preflight MUST reject PQ tx!
    let rules_off = Rules::empty();
    assert_ne!(
        check_preflight_signatures(&tx, ApplyFlags::NONE, &rules_off),
        TER::TesSuccess,
        "PQ tx must be rejected when Quantum amendment is OFF"
    );

    // 2. With `Quantum` amendment ON, preflight MUST accept valid ML-DSA-44 signature!
    let rules_on = Rules::from_ids([feature_ids::QUANTUM]);
    assert_eq!(
        check_preflight_signatures(&tx, ApplyFlags::NONE, &rules_on),
        TER::TesSuccess
    );

    // 3. Tampered ML-DSA-44 signature MUST be rejected even with `Quantum` ON!
    let mut bad_tx = tx.clone();
    let mut bad_sig = bad_tx.get_vl(&sf::TXN_SIGNATURE).unwrap().to_vec();
    bad_sig[100] ^= 0x01;
    bad_tx.set_vl(sf::TXN_SIGNATURE, bad_sig).unwrap();
    assert_eq!(
        check_preflight_signatures(&bad_tx, ApplyFlags::NONE, &rules_on),
        TER::TemInvalid
    );

    // 4. E2E RegularKey migration: legacy Ed25519 account with `lsfDisableMaster` + `RegularKey = pq_acct`
    //    authenticates cleanly under `Quantum` amendment, and fails if `Quantum` is OFF!
    let mut acct_sle = STObject::new();
    acct_sle
        .set_u16(sf::LEDGER_ENTRY_TYPE, 0x0061) // AccountRoot
        .unwrap();
    acct_sle.set_account(sf::ACCOUNT, legacy_acct).unwrap();
    acct_sle.set_account(sf::REGULAR_KEY, pq_acct).unwrap();
    acct_sle.set_u32(sf::FLAGS, LSF_DISABLE_MASTER).unwrap();
    acct_sle
        .set_amount(sf::BALANCE, STAmount::xrp(100_000_000).unwrap())
        .unwrap();
    acct_sle.set_u32(sf::SEQUENCE, 1).unwrap();

    let mut view_on = OpenView::genesis(rules_on, FeeSettings::default(), false);
    view_on
        .raw_insert(Keylet::account(&legacy_acct).key, &acct_sle)
        .unwrap();
    assert_eq!(
        check_sign(&view_on, &tx, ApplyFlags::NONE).unwrap(),
        TER::TesSuccess
    );

    let mut view_off = OpenView::genesis(rules_off, FeeSettings::default(), false);
    view_off
        .raw_insert(Keylet::account(&legacy_acct).key, &acct_sle)
        .unwrap();
    assert_eq!(
        check_sign(&view_off, &tx, ApplyFlags::NONE).unwrap(),
        TER::TemBadSignature
    );
}
