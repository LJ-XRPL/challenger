//! Comprehensive behavioral & differential tests for M7 Group A transactors:
//! - `CheckCreate` (16), `CheckCash` (17), `CheckCancel` (18)
//! - `PaymentChannelCreate` (13), `PaymentChannelFund` (14), `PaymentChannelClaim` (15)
//! - `DepositPreauth` (19)
//! - `AccountDelete` (21)

use xrpl_codec::{
    sf, sign_transaction, Currency, LedgerEntryType, STAmount, STArray, STObject, TransactionType,
};
use xrpl_crypto::{AccountId, Hash256, HashPrefix, KeyType, PublicKey, SecretKey, Seed};
use xrpl_tx_engine::flags::{
    ApplyFlags, ASF_DEFAULT_RIPPLE, ASF_DEPOSIT_AUTH, ASF_DISALLOW_INCOMING_CHECK,
    ASF_DISALLOW_INCOMING_PAY_CHAN, ASF_GLOBAL_FREEZE, LSF_ACCEPTED, LSF_PASSWORD_SPENT, TF_CLOSE,
    TF_FULLY_CANONICAL_SIG, TF_RENEW, TF_SELL_NFTOKEN,
};
use xrpl_tx_engine::{
    apply_transaction, create_account_root, feature_ids, owner_dir_add, read_account, ApplyView,
    FeeSettings, Keylet, OpenView, ReadView, Rules, Sandbox, AMENDMENTS_96, TER,
};

const XRP: u64 = 1_000_000;

fn keypair(byte: u8, key_type: KeyType) -> (PublicKey, SecretKey, AccountId) {
    let seed = Seed::from_bytes([byte; 16]);
    let (apk, ask) = seed.derive_account_keypair(key_type).unwrap();
    let acct = apk.account_id();
    (apk.0, ask.as_secret_key().clone(), acct)
}

fn full_rules() -> Rules {
    Rules::from_ids(AMENDMENTS_96.iter().map(|a| a.id).chain([
        feature_ids::FIX_CLEANUP3_1_3,
        feature_ids::FIX_CLEANUP3_2_0,
        feature_ids::FIX_CLEANUP3_3_0,
        feature_ids::FIX_CLEANUP3_4_0,
        feature_ids::FIX_CLEANUP3_5_0,
        feature_ids::CREDENTIALS,
        feature_ids::MP_TOKENS_V2,
        feature_ids::FIX_PAY_CHAN_CANCEL_AFTER,
        feature_ids::FIX_INCLUDE_KEYLET_FIELDS,
    ]))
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
    view.header_mut().ledger_seq = 500;
    view.header_mut().parent_close_time = 1000;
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

fn sign_tx(mut tx: STObject, pk: &PublicKey, sk: &SecretKey) -> STObject {
    sign_transaction(&mut tx, pk, sk).unwrap();
    tx
}

fn xrp_balance(view: &dyn ReadView, acct: &AccountId) -> u64 {
    match read_account(view, acct)
        .unwrap()
        .unwrap()
        .get_amount(&sf::BALANCE)
        .unwrap()
    {
        STAmount::Xrp { drops, .. } => drops,
        _ => unreachable!(),
    }
}

fn sign_paychan_claim(sk: &SecretKey, pk: &PublicKey, channel_id: Hash256, drops: u64) -> Vec<u8> {
    let drops_be = drops.to_be_bytes();
    let mut msg = Vec::with_capacity(4 + 32 + 8);
    msg.extend_from_slice(&HashPrefix::PaymentChannelClaim.as_bytes());
    msg.extend_from_slice(channel_id.as_bytes());
    msg.extend_from_slice(&drops_be);
    match pk.key_type() {
        KeyType::Secp256k1 => {
            let digest = xrpl_crypto::sha512_half(&msg);
            sk.sign_digest(&digest).unwrap().into_bytes()
        }
        KeyType::Ed25519 => sk.sign(pk, &msg).unwrap().into_bytes(),
    }
}

// ============================================================================
// 1. CheckCreate / CheckCash / CheckCancel
// ============================================================================

#[test]
fn checks_xrp_lifecycle_reserve_credit_deliver_min_and_third_party_cancel() {
    let (apk, ask, alice) = keypair(1, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(2, KeyType::Secp256k1);
    let (cpk, csk, carol) = keypair(3, KeyType::Ed25519);
    let rules = full_rules();

    // Base reserve = 10 XRP, inc = 2 XRP.
    // Give Alice exact 100 XRP; she creates a check (now OC=1, reserve=12 XRP).
    // Then test reserve credit on CheckCash when Alice has exact SendMax + 10 XRP + 2 XRP (so SendMax == balance - 10 XRP!).
    let mut view = setup_ledger(
        &[
            (alice, 32 * XRP + 20, 1),
            (bob, 50 * XRP, 1),
            (carol, 50 * XRP, 1),
        ],
        rules,
        false,
    );

    // Preflight errors on CheckCreate:
    // 1) self check -> TemRedundant
    let mut tx_self = base_tx(TransactionType::CheckCreate, alice, 1, 10);
    tx_self.set_account(sf::DESTINATION, alice).unwrap();
    tx_self
        .set_amount(sf::SEND_MAX, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_self, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemRedundant
    );

    // 2) Expiration == 0 -> TemBadExpiration
    let mut tx_exp0 = base_tx(TransactionType::CheckCreate, alice, 1, 10);
    tx_exp0.set_account(sf::DESTINATION, bob).unwrap();
    tx_exp0
        .set_amount(sf::SEND_MAX, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    tx_exp0.set_u32(sf::EXPIRATION, 0).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_exp0, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemBadExpiration
    );

    // 3) Bad amount (0 XRP) -> TemBadAmount
    let mut tx_zero = base_tx(TransactionType::CheckCreate, alice, 1, 10);
    tx_zero.set_account(sf::DESTINATION, bob).unwrap();
    tx_zero
        .set_amount(sf::SEND_MAX, STAmount::zero_xrp())
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_zero, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemBadAmount
    );

    // 4) Already expired -> TecExpired
    let mut tx_expired = base_tx(TransactionType::CheckCreate, alice, 1, 10);
    tx_expired.set_account(sf::DESTINATION, bob).unwrap();
    tx_expired
        .set_amount(sf::SEND_MAX, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    tx_expired.set_u32(sf::EXPIRATION, 1000).unwrap(); // inclusive: parent_close_time(1000) >= 1000
    let res =
        apply_transaction(&mut view, sign_tx(tx_expired, &apk, &ask), ApplyFlags::NONE).unwrap();
    assert_eq!(res.ter, TER::TecExpired);

    // Alice (seq=2) creates Check for 22 XRP (leaving 32 XRP - 22 XRP = 10 XRP = base reserve!).
    // With OC=1 (12 XRP), liquid without reserve credit = 20 XRP, WITH +1 reserve credit = 22 XRP!
    let mut tx_create = base_tx(TransactionType::CheckCreate, alice, 2, 10);
    tx_create.set_account(sf::DESTINATION, bob).unwrap();
    tx_create
        .set_amount(sf::SEND_MAX, STAmount::xrp(22 * XRP).unwrap())
        .unwrap();
    tx_create.set_u32(sf::EXPIRATION, 2000).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_create, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    let check_k = Keylet::check_entry(&alice, 2);
    assert!(view.exists(&check_k).unwrap());
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_u32(&sf::OWNER_COUNT),
        Some(1)
    );

    // Before expiration, Carol (3rd party) cannot cancel -> TecNoPermission
    let mut tx_carol_cancel = base_tx(TransactionType::CheckCancel, carol, 1, 10);
    tx_carol_cancel.set_h256(sf::CHECK_ID, check_k.key).unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_carol_cancel, &cpk, &csk),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TecNoPermission
    );

    // Carol cannot cash Bob's check -> TecNoPermission
    let mut tx_carol_cash = base_tx(TransactionType::CheckCash, carol, 2, 10);
    tx_carol_cash.set_h256(sf::CHECK_ID, check_k.key).unwrap();
    tx_carol_cash
        .set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_carol_cash, &cpk, &csk),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TecNoPermission
    );

    // CheckCash preflight errors: both Amount & DeliverMin -> TemMalformed; zero CheckID -> TemMalformed
    let mut tx_both = base_tx(TransactionType::CheckCash, bob, 1, 10);
    tx_both.set_h256(sf::CHECK_ID, check_k.key).unwrap();
    tx_both
        .set_amount(sf::AMOUNT, STAmount::xrp(5 * XRP).unwrap())
        .unwrap();
    tx_both
        .set_amount(sf::DELIVER_MIN, STAmount::xrp(5 * XRP).unwrap())
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_both, &bpk, &bsk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemMalformed
    );

    let mut tx_zero_id = base_tx(TransactionType::CheckCash, bob, 1, 10);
    tx_zero_id.set_h256(sf::CHECK_ID, Hash256::ZERO).unwrap();
    tx_zero_id
        .set_amount(sf::AMOUNT, STAmount::xrp(5 * XRP).unwrap())
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_zero_id, &bpk, &bsk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemMalformed
    );

    // Bob cashes the check using exact Amount = 22 XRP (succeeds ONLY because of +1 owner reserve credit!).
    let mut tx_cash = base_tx(TransactionType::CheckCash, bob, 1, 10);
    tx_cash.set_h256(sf::CHECK_ID, check_k.key).unwrap();
    tx_cash
        .set_amount(sf::AMOUNT, STAmount::xrp(22 * XRP).unwrap())
        .unwrap();
    let res_cash =
        apply_transaction(&mut view, sign_tx(tx_cash, &bpk, &bsk), ApplyFlags::NONE).unwrap();
    assert_eq!(res_cash.ter, TER::TesSuccess);
    assert!(!view.exists(&check_k).unwrap());
    assert_eq!(xrp_balance(&view, &alice), 10 * XRP);
    assert_eq!(xrp_balance(&view, &bob), 72 * XRP - 10);
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_u32(&sf::OWNER_COUNT),
        Some(0)
    );
    // XRP CheckCash with exact Amount does NOT set DeliveredAmount metadata.
    assert!(!res_cash
        .meta
        .unwrap()
        .object
        .contains(&sf::DELIVERED_AMOUNT));

    // Now test CheckCash with DeliverMin + DeliveredAmount metadata, and 3rd-party CheckCancel after expiration.
    let mut tx_c2 = base_tx(TransactionType::CheckCreate, bob, 2, 10);
    tx_c2.set_account(sf::DESTINATION, carol).unwrap();
    tx_c2
        .set_amount(sf::SEND_MAX, STAmount::xrp(100 * XRP).unwrap())
        .unwrap(); // bob only has ~60 XRP liquid!
    tx_c2.set_u32(sf::EXPIRATION, 2500).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_c2, &bpk, &bsk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    let check2_k = Keylet::check_entry(&bob, 2);

    // Carol cashes with DeliverMin = 50 XRP -> delivers bob's full liquid XRP (~62 XRP - 20 - 10 XRP)!
    let expected_deliver = xrp_balance(&view, &bob) - 10 * XRP; // OC drops from 1->0 so base reserve 10 XRP
    let mut tx_cash2 = base_tx(TransactionType::CheckCash, carol, 3, 10);
    tx_cash2.set_h256(sf::CHECK_ID, check2_k.key).unwrap();
    tx_cash2
        .set_amount(sf::DELIVER_MIN, STAmount::xrp(50 * XRP).unwrap())
        .unwrap();
    let res_cash2 =
        apply_transaction(&mut view, sign_tx(tx_cash2, &cpk, &csk), ApplyFlags::NONE).unwrap();
    assert_eq!(res_cash2.ter, TER::TesSuccess);
    assert_eq!(
        res_cash2
            .meta
            .unwrap()
            .object
            .get_amount(&sf::DELIVERED_AMOUNT),
        Some(STAmount::xrp(expected_deliver).unwrap())
    );
    assert_eq!(xrp_balance(&view, &bob), 10 * XRP);

    // Create check #3 with Expiration = 1500, advance parent_close_time = 1500, Carol (3rd party) cancels!
    let mut tx_c3 = base_tx(TransactionType::CheckCreate, carol, 4, 10);
    tx_c3.set_account(sf::DESTINATION, bob).unwrap();
    tx_c3
        .set_amount(sf::SEND_MAX, STAmount::xrp(5 * XRP).unwrap())
        .unwrap();
    tx_c3.set_u32(sf::EXPIRATION, 1500).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_c3, &cpk, &csk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    let check3_k = Keylet::check_entry(&carol, 4);

    view.header_mut().parent_close_time = 1500;
    let mut tx_alice_cancel = base_tx(TransactionType::CheckCancel, alice, 3, 10);
    tx_alice_cancel
        .set_h256(sf::CHECK_ID, check3_k.key)
        .unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_alice_cancel, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TesSuccess
    );
    assert!(!view.exists(&check3_k).unwrap());
}

#[test]
fn checks_iou_auto_trustline_limit_waiver_restore_and_freeze_flags() {
    let (gpk, gsk, gw) = keypair(10, KeyType::Ed25519);
    let (apk, ask, alice) = keypair(11, KeyType::Secp256k1);
    let (bpk, bsk, bob) = keypair(12, KeyType::Ed25519);
    let usd = Currency::from_iso("USD").unwrap();
    let rules = full_rules();

    let mut view = setup_ledger(
        &[
            (gw, 100 * XRP, 1),
            (alice, 100 * XRP, 1),
            (bob, 100 * XRP, 1),
        ],
        rules,
        false,
    );

    // Enable DefaultRipple on gw.
    let mut tx_dr = base_tx(TransactionType::AccountSet, gw, 1, 10);
    tx_dr.set_u32(sf::SET_FLAG, ASF_DEFAULT_RIPPLE).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_dr, &gpk, &gsk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    // Alice sets trustline to gw for 1000 USD, gw pays Alice 200 USD.
    let mut tx_tl = base_tx(TransactionType::TrustSet, alice, 1, 10);
    tx_tl
        .set_amount(sf::LIMIT_AMOUNT, STAmount::iou(1000, 0, usd, gw).unwrap())
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_tl, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    let mut tx_pay = base_tx(TransactionType::Payment, gw, 2, 10);
    tx_pay.set_account(sf::DESTINATION, alice).unwrap();
    tx_pay
        .set_amount(sf::AMOUNT, STAmount::iou(200, 0, usd, gw).unwrap())
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_pay, &gpk, &gsk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    // Bob has NO trustline yet! Alice creates IOU check for 150 USD to Bob.
    let mut tx_cc = base_tx(TransactionType::CheckCreate, alice, 2, 10);
    tx_cc.set_account(sf::DESTINATION, bob).unwrap();
    tx_cc
        .set_amount(sf::SEND_MAX, STAmount::iou(150, 0, usd, gw).unwrap())
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_cc, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    let check_k = Keylet::check_entry(&alice, 2);

    // Bob cashes 80 USD: CheckCash auto-creates Bob's trustline (limit=0), temporarily lifts limit, delivers 80 USD, restores limit=0!
    let mut tx_cash = base_tx(TransactionType::CheckCash, bob, 1, 10);
    tx_cash.set_h256(sf::CHECK_ID, check_k.key).unwrap();
    tx_cash
        .set_amount(sf::AMOUNT, STAmount::iou(80, 0, usd, gw).unwrap())
        .unwrap();
    let res = apply_transaction(&mut view, sign_tx(tx_cash, &bpk, &bsk), ApplyFlags::NONE).unwrap();
    assert_eq!(res.ter, TER::TesSuccess);
    assert_eq!(
        res.meta.unwrap().object.get_amount(&sf::DELIVERED_AMOUNT),
        Some(STAmount::iou(80, 0, usd, gw).unwrap())
    );

    let bob_tl = view
        .read(&Keylet::ripple_state(&bob, &gw, &usd))
        .unwrap()
        .unwrap();
    let bob_limit_field = if bob < gw {
        &sf::LOW_LIMIT
    } else {
        &sf::HIGH_LIMIT
    };
    assert_eq!(
        bob_tl.get_amount(bob_limit_field),
        Some(STAmount::zero_iou(usd, bob).unwrap())
    );
    let bob_bal = xrpl_tx_engine::credit_balance(&view, &gw, &bob, &usd).unwrap();
    assert_eq!(bob_bal, STAmount::iou(80, 0, usd, gw).unwrap());

    // Now test CheckCreate disallow incoming check and frozen trustline.
    let mut tx_dis = base_tx(TransactionType::AccountSet, bob, 2, 10);
    tx_dis
        .set_u32(sf::SET_FLAG, ASF_DISALLOW_INCOMING_CHECK)
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_dis, &bpk, &bsk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    let mut tx_cc_dis = base_tx(TransactionType::CheckCreate, alice, 3, 10);
    tx_cc_dis.set_account(sf::DESTINATION, bob).unwrap();
    tx_cc_dis
        .set_amount(sf::SEND_MAX, STAmount::xrp(5 * XRP).unwrap())
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_cc_dis, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecNoPermission
    );

    // GlobalFreeze blocks CheckCreate for USD.
    let mut tx_gf = base_tx(TransactionType::AccountSet, gw, 3, 10);
    tx_gf.set_u32(sf::SET_FLAG, ASF_GLOBAL_FREEZE).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_gf, &gpk, &gsk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    let mut tx_cc_gf = base_tx(TransactionType::CheckCreate, bob, 3, 10);
    tx_cc_gf.set_account(sf::DESTINATION, alice).unwrap();
    tx_cc_gf
        .set_amount(sf::SEND_MAX, STAmount::iou(10, 0, usd, gw).unwrap())
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_cc_gf, &bpk, &bsk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecFrozen
    );
}

// ============================================================================
// 2. PaymentChannelCreate / PaymentChannelFund / PaymentChannelClaim
// ============================================================================

#[test]
fn paychan_create_fund_claim_signatures_settle_delay_and_expired_auto_close() {
    let (apk, ask, alice) = keypair(20, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(21, KeyType::Secp256k1);
    let (cpk, csk, carol) = keypair(22, KeyType::Ed25519);
    let rules = full_rules();

    let mut view = setup_ledger(
        &[
            (alice, 200 * XRP, 1),
            (bob, 100 * XRP, 1),
            (carol, 100 * XRP, 1),
        ],
        rules,
        false,
    );

    // Preflight checks on PaymentChannelCreate:
    // 1) self channel -> TemDstIsSrc
    let mut tx_self = base_tx(TransactionType::PaymentChannelCreate, alice, 1, 10);
    tx_self.set_account(sf::DESTINATION, alice).unwrap();
    tx_self
        .set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    tx_self.set_u32(sf::SETTLE_DELAY, 60).unwrap();
    tx_self
        .set_vl(sf::PUBLIC_KEY, apk.as_bytes().to_vec())
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_self, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemDstIsSrc
    );

    // 2) invalid pubkey -> TemMalformed
    let mut tx_bad_pk = base_tx(TransactionType::PaymentChannelCreate, alice, 1, 10);
    tx_bad_pk.set_account(sf::DESTINATION, bob).unwrap();
    tx_bad_pk
        .set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    tx_bad_pk.set_u32(sf::SETTLE_DELAY, 60).unwrap();
    tx_bad_pk.set_vl(sf::PUBLIC_KEY, vec![0x01; 10]).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_bad_pk, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemMalformed
    );

    // 3) Create Ed25519 channel: Alice -> Bob, 50 XRP, SettleDelay=100, CancelAfter=5000.
    let mut tx_create = base_tx(TransactionType::PaymentChannelCreate, alice, 1, 10);
    tx_create.set_account(sf::DESTINATION, bob).unwrap();
    tx_create
        .set_amount(sf::AMOUNT, STAmount::xrp(50 * XRP).unwrap())
        .unwrap();
    tx_create.set_u32(sf::SETTLE_DELAY, 100).unwrap();
    tx_create
        .set_vl(sf::PUBLIC_KEY, apk.as_bytes().to_vec())
        .unwrap();
    tx_create.set_u32(sf::CANCEL_AFTER, 5000).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_create, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    let chan_k = Keylet::paychan(&alice, &bob, 1);
    assert!(view.exists(&chan_k).unwrap());
    assert_eq!(xrp_balance(&view, &alice), 150 * XRP - 10);

    // PaymentChannelFund: add 25 XRP (total 75 XRP).
    let mut tx_fund = base_tx(TransactionType::PaymentChannelFund, alice, 2, 10);
    tx_fund.set_h256(sf::CHANNEL, chan_k.key).unwrap();
    tx_fund
        .set_amount(sf::AMOUNT, STAmount::xrp(25 * XRP).unwrap())
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_fund, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    let chan_sle = view.read(&chan_k).unwrap().unwrap();
    assert_eq!(
        chan_sle.get_amount(&sf::AMOUNT),
        Some(STAmount::xrp(75 * XRP).unwrap())
    );

    // PaymentChannelClaim: Bob tries without Signature -> TecNoPermission (fixCleanup3_2_0)
    let mut tx_no_sig = base_tx(TransactionType::PaymentChannelClaim, bob, 1, 10);
    tx_no_sig.set_h256(sf::CHANNEL, chan_k.key).unwrap();
    tx_no_sig
        .set_amount(sf::BALANCE, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_no_sig, &bpk, &bsk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecNoPermission
    );

    // Bob tries with wrong PublicKey (Bob's own key signing the claim) -> TecNoPermission
    let bad_sig = sign_paychan_claim(&bsk, &bpk, chan_k.key, 10 * XRP);
    let mut tx_bad_signer = base_tx(TransactionType::PaymentChannelClaim, bob, 2, 10);
    tx_bad_signer.set_h256(sf::CHANNEL, chan_k.key).unwrap();
    tx_bad_signer
        .set_amount(sf::BALANCE, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    tx_bad_signer
        .set_vl(sf::PUBLIC_KEY, bpk.as_bytes().to_vec())
        .unwrap();
    tx_bad_signer.set_vl(sf::SIGNATURE, bad_sig).unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_bad_signer, &bpk, &bsk),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TecNoPermission
    );

    // Bob claims 20 XRP (authorized for 30 XRP) with Alice's Ed25519 signature.
    let ed_sig = sign_paychan_claim(&ask, &apk, chan_k.key, 30 * XRP);
    let mut tx_claim = base_tx(TransactionType::PaymentChannelClaim, bob, 3, 10);
    tx_claim.set_h256(sf::CHANNEL, chan_k.key).unwrap();
    tx_claim
        .set_amount(sf::BALANCE, STAmount::xrp(20 * XRP).unwrap())
        .unwrap();
    tx_claim
        .set_amount(sf::AMOUNT, STAmount::xrp(30 * XRP).unwrap())
        .unwrap();
    tx_claim
        .set_vl(sf::PUBLIC_KEY, apk.as_bytes().to_vec())
        .unwrap();
    tx_claim.set_vl(sf::SIGNATURE, ed_sig).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_claim, &bpk, &bsk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert_eq!(xrp_balance(&view, &bob), 120 * XRP - 30);

    // Alice sets tfClose -> sets Expiration = parent_close_time(1000) + SettleDelay(100) = 1100.
    let mut tx_close = base_tx(TransactionType::PaymentChannelClaim, alice, 3, 10);
    tx_close
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_CLOSE)
        .unwrap();
    tx_close.set_h256(sf::CHANNEL, chan_k.key).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_close, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert_eq!(
        view.read(&chan_k)
            .unwrap()
            .unwrap()
            .get_u32(&sf::EXPIRATION),
        Some(1100)
    );

    // Alice renews (tfRenew) -> clears Expiration.
    let mut tx_renew = base_tx(TransactionType::PaymentChannelClaim, alice, 4, 10);
    tx_renew
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_RENEW)
        .unwrap();
    tx_renew.set_h256(sf::CHANNEL, chan_k.key).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_renew, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert!(!view
        .read(&chan_k)
        .unwrap()
        .unwrap()
        .contains(&sf::EXPIRATION));

    // Advance parent_close_time past CancelAfter (5001 > 5000): PaymentChannelFund by Carol closes channel & returns 55 XRP to Alice!
    view.header_mut().parent_close_time = 5001;
    let alice_before_close = xrp_balance(&view, &alice);
    let mut tx_fund_expired = base_tx(TransactionType::PaymentChannelFund, carol, 1, 10);
    tx_fund_expired.set_h256(sf::CHANNEL, chan_k.key).unwrap();
    tx_fund_expired
        .set_amount(sf::AMOUNT, STAmount::xrp(XRP).unwrap())
        .unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_fund_expired, &cpk, &csk),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TesSuccess
    );
    assert!(!view.exists(&chan_k).unwrap());
    assert_eq!(xrp_balance(&view, &alice), alice_before_close + 55 * XRP);
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_u32(&sf::OWNER_COUNT),
        Some(0)
    );

    // Also verify secp256k1 channel signature & disallow incoming paychan.
    let mut tx_dis = base_tx(TransactionType::AccountSet, carol, 2, 10);
    tx_dis
        .set_u32(sf::SET_FLAG, ASF_DISALLOW_INCOMING_PAY_CHAN)
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_dis, &cpk, &csk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    let mut tx_dis_ch = base_tx(TransactionType::PaymentChannelCreate, bob, 4, 10);
    tx_dis_ch.set_account(sf::DESTINATION, carol).unwrap();
    tx_dis_ch
        .set_amount(sf::AMOUNT, STAmount::xrp(5 * XRP).unwrap())
        .unwrap();
    tx_dis_ch.set_u32(sf::SETTLE_DELAY, 10).unwrap();
    tx_dis_ch
        .set_vl(sf::PUBLIC_KEY, bpk.as_bytes().to_vec())
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_dis_ch, &bpk, &bsk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecNoPermission
    );

    // Secp256k1 channel Bob -> Alice, claimed & closed by Alice.
    let mut tx_secp_ch = base_tx(TransactionType::PaymentChannelCreate, bob, 5, 10);
    tx_secp_ch.set_account(sf::DESTINATION, alice).unwrap();
    tx_secp_ch
        .set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    tx_secp_ch.set_u32(sf::SETTLE_DELAY, 10).unwrap();
    tx_secp_ch
        .set_vl(sf::PUBLIC_KEY, bpk.as_bytes().to_vec())
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_secp_ch, &bpk, &bsk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    let secp_chan_k = Keylet::paychan(&bob, &alice, 5);
    let secp_sig = sign_paychan_claim(&bsk, &bpk, secp_chan_k.key, 10 * XRP);
    let mut tx_secp_claim = base_tx(TransactionType::PaymentChannelClaim, alice, 5, 10);
    tx_secp_claim
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_CLOSE)
        .unwrap();
    tx_secp_claim
        .set_h256(sf::CHANNEL, secp_chan_k.key)
        .unwrap();
    tx_secp_claim
        .set_amount(sf::BALANCE, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    tx_secp_claim
        .set_vl(sf::PUBLIC_KEY, bpk.as_bytes().to_vec())
        .unwrap();
    tx_secp_claim.set_vl(sf::SIGNATURE, secp_sig).unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_secp_claim, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TesSuccess
    );
    assert!(!view.exists(&secp_chan_k).unwrap());
}

// ============================================================================
// 3. DepositPreauth (Single-Account & Credential-Set)
// ============================================================================

#[test]
fn deposit_preauth_account_and_credential_modes_and_enforcement() {
    let (apk, ask, alice) = keypair(30, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(31, KeyType::Secp256k1);
    let (_cpk, _csk, carol) = keypair(32, KeyType::Ed25519);
    let rules = full_rules();

    let mut view = setup_ledger(
        &[
            (alice, 100 * XRP, 1),
            (bob, 100 * XRP, 1),
            (carol, 100 * XRP, 1),
        ],
        rules,
        false,
    );

    // 1. Self preauth -> TemCannotPreauthSelf
    let mut tx_self = base_tx(TransactionType::DepositPreauth, alice, 1, 10);
    tx_self.set_account(sf::AUTHORIZE, alice).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_self, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemCannotPreauthSelf
    );

    // 2. Both Authorize & Unauthorize -> TemMalformed
    let mut tx_both = base_tx(TransactionType::DepositPreauth, alice, 1, 10);
    tx_both.set_account(sf::AUTHORIZE, bob).unwrap();
    tx_both.set_account(sf::UNAUTHORIZE, carol).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_both, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemMalformed
    );

    // 3. Authorize Bob -> TesSuccess; duplicate -> TecDuplicate; Unauthorize Bob -> TesSuccess; repeat -> TecNoEntry
    let mut tx_auth = base_tx(TransactionType::DepositPreauth, alice, 1, 10);
    tx_auth.set_account(sf::AUTHORIZE, bob).unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_auth.clone(), &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TesSuccess
    );
    let dp_k = Keylet::deposit_preauth(&alice, &bob);
    assert!(view.exists(&dp_k).unwrap());
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_u32(&sf::OWNER_COUNT),
        Some(1)
    );

    let mut tx_dup = base_tx(TransactionType::DepositPreauth, alice, 2, 10);
    tx_dup.set_account(sf::AUTHORIZE, bob).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_dup, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecDuplicate
    );

    // Bob enables DepositAuth, Alice enables DepositAuth; Bob pays Alice -> blocked until preauth, then succeeds!
    let mut tx_da = base_tx(TransactionType::AccountSet, alice, 3, 10);
    tx_da.set_u32(sf::SET_FLAG, ASF_DEPOSIT_AUTH).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_da, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    let mut tx_pay_ok = base_tx(TransactionType::Payment, bob, 1, 10);
    tx_pay_ok.set_account(sf::DESTINATION, alice).unwrap();
    tx_pay_ok
        .set_amount(sf::AMOUNT, STAmount::xrp(15 * XRP).unwrap())
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_pay_ok, &bpk, &bsk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    let mut tx_unauth = base_tx(TransactionType::DepositPreauth, alice, 4, 10);
    tx_unauth.set_account(sf::UNAUTHORIZE, bob).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_unauth, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert!(!view.exists(&dp_k).unwrap());
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_u32(&sf::OWNER_COUNT),
        Some(0)
    );

    let mut tx_unauth2 = base_tx(TransactionType::DepositPreauth, alice, 5, 10);
    tx_unauth2.set_account(sf::UNAUTHORIZE, bob).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_unauth2, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecNoEntry
    );

    // 4. Credential-set mode: empty array -> TemArrayEmpty, duplicate -> TemMalformed, valid unsorted -> sorted & stored!
    let mut tx_empty_c = base_tx(TransactionType::DepositPreauth, alice, 6, 10);
    tx_empty_c
        .set_array(sf::AUTHORIZE_CREDENTIALS, STArray::new())
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_empty_c, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemArrayEmpty
    );

    let mut creds = STArray::new();
    let mut c1 = STObject::new();
    c1.set_account(sf::ISSUER, carol).unwrap();
    c1.set_vl(sf::CREDENTIAL_TYPE, b"KYC".to_vec()).unwrap();
    let mut c2 = STObject::new();
    c2.set_account(sf::ISSUER, bob).unwrap();
    c2.set_vl(sf::CREDENTIAL_TYPE, b"AML".to_vec()).unwrap();
    creds.push(sf::CREDENTIAL, c1).unwrap();
    creds.push(sf::CREDENTIAL, c2).unwrap();

    let mut tx_auth_creds = base_tx(TransactionType::DepositPreauth, alice, 6, 10);
    tx_auth_creds
        .set_array(sf::AUTHORIZE_CREDENTIALS, creds.clone())
        .unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_auth_creds, &apk, &ask),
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
            .get_u32(&sf::OWNER_COUNT),
        Some(1)
    );

    // Unauthorize in reversed order works because both sort canonically!
    let mut unauth_creds = STArray::new();
    for (_, o) in creds.iter().rev() {
        unauth_creds.push(sf::CREDENTIAL, o.clone()).unwrap();
    }
    let mut tx_unauth_creds = base_tx(TransactionType::DepositPreauth, alice, 7, 10);
    tx_unauth_creds
        .set_array(sf::UNAUTHORIZE_CREDENTIALS, unauth_creds)
        .unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_unauth_creds, &apk, &ask),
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
            .get_u32(&sf::OWNER_COUNT),
        Some(0)
    );
}

// ============================================================================
// 4. AccountDelete (Seq Gate, Obligations, Non-Obligations Cleanup, Sweep)
// ============================================================================

#[test]
fn account_delete_gates_obligations_non_obligation_cleanup_and_sweep() {
    let (apk, ask, alice) = keypair(40, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(41, KeyType::Secp256k1);
    let (_cpk, _csk, carol) = keypair(42, KeyType::Ed25519);
    let rules = full_rules();

    // Open ledger seq = 500; alice seq = 246 -> 246 + 255 = 501 > 500 -> TecTooSoon!
    let mut view = setup_ledger(
        &[
            (alice, 50 * XRP, 246),
            (bob, 50 * XRP, 1),
            (carol, 50 * XRP, 1),
        ],
        rules,
        true,
    );

    // Set LSF_PASSWORD_SPENT on bob so we verify AccountDelete clears it on >0 XRP sweep.
    {
        let mut bob_sle = read_account(&view, &bob).unwrap().unwrap();
        bob_sle.set_flag(LSF_PASSWORD_SPENT);
        view.raw_replace(Keylet::account(&bob).key, &bob_sle)
            .unwrap();
    }

    // Open view: fee < 2 XRP -> TelInsufFeeP
    let mut tx_low_fee = base_tx(TransactionType::AccountDelete, alice, 246, 10);
    tx_low_fee.set_account(sf::DESTINATION, bob).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_low_fee, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TelInsufFeeP
    );

    // Self-delete -> TemDstIsSrc
    let mut tx_self = base_tx(TransactionType::AccountDelete, alice, 246, 2 * XRP);
    tx_self.set_account(sf::DESTINATION, alice).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_self, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TemDstIsSrc
    );

    // Seq 246 + 255 = 501 > 500 -> TecTooSoon (consumes fee=2 XRP, bumps seq to 247)
    let mut tx_too_soon = base_tx(TransactionType::AccountDelete, alice, 246, 2 * XRP);
    tx_too_soon.set_account(sf::DESTINATION, bob).unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_too_soon, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TecTooSoon
    );

    // Advance ledger_seq to 502 (247 + 255 = 502 <= 502).
    view.header_mut().ledger_seq = 502;

    // Insert a Check (an obligation!) owned by Alice -> TecHasObligations
    let mut tx_chk = base_tx(TransactionType::CheckCreate, alice, 247, 10);
    tx_chk.set_account(sf::DESTINATION, bob).unwrap();
    tx_chk
        .set_amount(sf::SEND_MAX, STAmount::xrp(5 * XRP).unwrap())
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_chk, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    let chk_k = Keylet::check_entry(&alice, 247);
    view.header_mut().ledger_seq = 503; // 248 + 255 = 503

    let mut tx_del_obl = base_tx(TransactionType::AccountDelete, alice, 248, 2 * XRP);
    tx_del_obl.set_account(sf::DESTINATION, bob).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_del_obl, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecHasObligations
    );

    // Bob cancels the check; now Alice has 0 obligations.
    let mut tx_can = base_tx(TransactionType::CheckCancel, bob, 1, 10);
    tx_can.set_h256(sf::CHECK_ID, chk_k.key).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_can, &bpk, &bsk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    // Populate ALL 9 non-obligation types on Alice's ownerDir!
    // 1. Offer (via OfferCreate)
    let usd = Currency::from_iso("USD").unwrap();
    let mut tx_ofr = base_tx(TransactionType::OfferCreate, alice, 249, 10);
    tx_ofr
        .set_amount(sf::TAKER_PAYS, STAmount::iou(10, 0, usd, carol).unwrap())
        .unwrap();
    tx_ofr
        .set_amount(sf::TAKER_GETS, STAmount::xrp(5 * XRP).unwrap())
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_ofr, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    // 2. SignerList (via SignerListSet)
    let mut signers = STArray::new();
    let mut se = STObject::new();
    se.set_account(sf::ACCOUNT, bob).unwrap();
    se.set_u16(sf::SIGNER_WEIGHT, 1).unwrap();
    signers.push(sf::SIGNER_ENTRY, se).unwrap();
    let mut tx_sl = base_tx(TransactionType::SignerListSet, alice, 250, 10);
    tx_sl.set_u32(sf::SIGNER_QUORUM, 1).unwrap();
    tx_sl.set_array(sf::SIGNER_ENTRIES, signers).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_sl, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    // 3. Ticket (via TicketCreate)
    let mut tx_tkt = base_tx(TransactionType::TicketCreate, alice, 251, 10);
    tx_tkt.set_u32(sf::TICKET_COUNT, 1).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_tkt, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    // 4. DepositPreauth (via DepositPreauth; TicketCreate with count=1 advanced seq 251 -> 253)
    let mut tx_dp = base_tx(TransactionType::DepositPreauth, alice, 253, 10);
    tx_dp.set_account(sf::AUTHORIZE, bob).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_dp, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    // 5..9: NFTokenOffer, DID, Oracle, Credential, Delegate inserted canonically via Sandbox.
    {
        let mut sb = Sandbox::new(&view, ApplyFlags::NONE);

        // 5. NFTokenOffer
        let nft_id = Hash256([0x55; 32]);
        let nft_ofr_k = Keylet::nftoken_offer(&alice, 900);
        let owner_p = owner_dir_add(&mut sb, &alice, nft_ofr_k.key)
            .unwrap()
            .unwrap();
        let sell_p = xrpl_tx_engine::dir_add(
            &mut sb,
            false,
            &Keylet::nft_sells(&nft_id),
            nft_ofr_k.key,
            |_| Ok(()),
        )
        .unwrap()
        .unwrap();
        let mut nft_ofr = STObject::new();
        nft_ofr
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::NFTokenOffer.as_u16(),
            )
            .unwrap();
        nft_ofr.set_u32(sf::FLAGS, TF_SELL_NFTOKEN).unwrap();
        nft_ofr.set_account(sf::OWNER, alice).unwrap();
        nft_ofr.set_h256(sf::NFTOKEN_ID, nft_id).unwrap();
        nft_ofr
            .set_amount(sf::AMOUNT, STAmount::xrp(XRP).unwrap())
            .unwrap();
        nft_ofr.set_u64(sf::OWNER_NODE, owner_p).unwrap();
        nft_ofr.set_u64(sf::NFTOKEN_OFFER_NODE, sell_p).unwrap();
        sb.insert(nft_ofr_k.key, nft_ofr).unwrap();

        // 6. DID
        let did_k = Keylet::did(&alice);
        let did_p = owner_dir_add(&mut sb, &alice, did_k.key).unwrap().unwrap();
        let mut did_sle = STObject::new();
        did_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::DID.as_u16())
            .unwrap();
        did_sle.set_u32(sf::FLAGS, 0).unwrap();
        did_sle.set_account(sf::ACCOUNT, alice).unwrap();
        did_sle.set_u64(sf::OWNER_NODE, did_p).unwrap();
        sb.insert(did_k.key, did_sle).unwrap();

        // 7. Oracle (1 pair -> 1 owner reserve)
        let ora_k = Keylet::oracle(&alice, 1);
        let ora_p = owner_dir_add(&mut sb, &alice, ora_k.key).unwrap().unwrap();
        let mut pairs = STArray::new();
        pairs.push(sf::PRICE_DATA, STObject::new()).unwrap();
        let mut ora_sle = STObject::new();
        ora_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Oracle.as_u16())
            .unwrap();
        ora_sle.set_u32(sf::FLAGS, 0).unwrap();
        ora_sle.set_account(sf::OWNER, alice).unwrap();
        ora_sle.set_array(sf::PRICE_DATA_SERIES, pairs).unwrap();
        ora_sle.set_u64(sf::OWNER_NODE, ora_p).unwrap();
        sb.insert(ora_k.key, ora_sle).unwrap();

        // 8. Credential (accepted, owned by alice as Subject, issued by carol)
        let cred_k = Keylet::credential(&alice, &carol, b"KYC");
        let cred_subj_p = owner_dir_add(&mut sb, &alice, cred_k.key).unwrap().unwrap();
        let cred_iss_p = owner_dir_add(&mut sb, &carol, cred_k.key).unwrap().unwrap();
        let mut cred_sle = STObject::new();
        cred_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Credential.as_u16())
            .unwrap();
        cred_sle.set_u32(sf::FLAGS, LSF_ACCEPTED).unwrap();
        cred_sle.set_account(sf::SUBJECT, alice).unwrap();
        cred_sle.set_account(sf::ISSUER, carol).unwrap();
        cred_sle
            .set_vl(sf::CREDENTIAL_TYPE, b"KYC".to_vec())
            .unwrap();
        cred_sle.set_u64(sf::SUBJECT_NODE, cred_subj_p).unwrap();
        cred_sle.set_u64(sf::ISSUER_NODE, cred_iss_p).unwrap();
        sb.insert(cred_k.key, cred_sle).unwrap();

        // 9. Delegate (alice -> bob)
        let del_k = Keylet::delegate(&alice, &bob);
        let del_o_p = owner_dir_add(&mut sb, &alice, del_k.key).unwrap().unwrap();
        let del_d_p = owner_dir_add(&mut sb, &bob, del_k.key).unwrap().unwrap();
        let mut del_sle = STObject::new();
        del_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Delegate.as_u16())
            .unwrap();
        del_sle.set_u32(sf::FLAGS, 0).unwrap();
        del_sle.set_account(sf::ACCOUNT, alice).unwrap();
        del_sle.set_account(sf::AUTHORIZE, bob).unwrap();
        del_sle.set_u64(sf::OWNER_NODE, del_o_p).unwrap();
        del_sle.set_u64(sf::DESTINATION_NODE, del_d_p).unwrap();
        sb.insert(del_k.key, del_sle).unwrap();

        // Bump OwnerCount by +5 for items 5..=9.
        xrpl_tx_engine::adjust_owner_count(&mut sb, &alice, 5).unwrap();
        let mut setup_tx = STObject::new();
        setup_tx
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
            .unwrap();
        sb.into_commit()
            .apply_to_open_view(
                &mut view,
                &setup_tx,
                Hash256([0x77; 32]),
                TER::TesSuccess,
                None,
            )
            .unwrap();
    }

    // Alice's current Sequence is 254 (TicketCreate 251->253, DepositPreauth 253->254).
    // Set ledger_seq = 254 + 255 = 509.
    view.header_mut().ledger_seq = 509;

    // Close the view so metadata (DeliveredAmount) is built, and execute AccountDelete!
    let closed_view = OpenView::from_maps(
        view.header().clone(),
        view.state_map().snapshot(),
        view.tx_map().snapshot(),
        view.rules().clone(),
        *view.fees(),
        false,
    );
    let mut closed_view = closed_view;

    let alice_before = xrp_balance(&closed_view, &alice);
    let bob_before = xrp_balance(&closed_view, &bob);

    let mut tx_del = base_tx(TransactionType::AccountDelete, alice, 254, 2 * XRP);
    tx_del.set_account(sf::DESTINATION, bob).unwrap();
    let res_del = apply_transaction(
        &mut closed_view,
        sign_tx(tx_del, &apk, &ask),
        ApplyFlags::NONE,
    )
    .unwrap();
    assert_eq!(res_del.ter, TER::TesSuccess);

    let swept = alice_before - 2 * XRP;
    assert!(read_account(&closed_view, &alice).unwrap().is_none());
    assert!(!closed_view.exists(&Keylet::owner_dir(&alice)).unwrap());
    assert!(!closed_view.exists(&Keylet::signers(&alice)).unwrap());
    assert!(!closed_view.exists(&Keylet::did(&alice)).unwrap());
    assert_eq!(xrp_balance(&closed_view, &bob), bob_before + swept);
    assert!(!read_account(&closed_view, &bob)
        .unwrap()
        .unwrap()
        .is_flag(LSF_PASSWORD_SPENT));
    assert_eq!(
        res_del
            .meta
            .unwrap()
            .object
            .get_amount(&sf::DELIVERED_AMOUNT),
        Some(STAmount::xrp(swept).unwrap())
    );
}

#[test]
fn account_delete_rejects_nft_obligations_and_over_1000_dir_entries() {
    let (apk, ask, alice) = keypair(50, KeyType::Ed25519);
    let (_bpk, _bsk, bob) = keypair(51, KeyType::Secp256k1);
    let rules = full_rules();

    let mut view = setup_ledger(&[(alice, 50 * XRP, 1), (bob, 50 * XRP, 1)], rules, false);
    view.header_mut().ledger_seq = 500;

    // 1. MintedNFTokens != BurnedNFTokens -> TecHasObligations
    {
        let mut sle = read_account(&view, &alice).unwrap().unwrap();
        sle.set_u32(sf::MINTED_NFTOKENS, 1).unwrap();
        view.raw_replace(Keylet::account(&alice).key, &sle).unwrap();
    }
    let mut tx_del = base_tx(TransactionType::AccountDelete, alice, 1, 2 * XRP);
    tx_del.set_account(sf::DESTINATION, bob).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_del, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecHasObligations
    );

    // Reset Minted=1, Burned=1 -> now insert an NFTokenPage -> still TecHasObligations!
    {
        let mut sle = read_account(&view, &alice).unwrap().unwrap();
        sle.set_u32(sf::BURNED_NFTOKENS, 1).unwrap();
        view.raw_replace(Keylet::account(&alice).key, &sle).unwrap();

        let mut page = STObject::new();
        page.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::NFTokenPage.as_u16())
            .unwrap();
        page.set_u32(sf::FLAGS, 0).unwrap();
        page.set_array(sf::NFTOKENS, STArray::new()).unwrap();
        view.raw_insert(Keylet::nftoken_page_max(&alice).key, &page)
            .unwrap();
    }
    let mut tx_del2 = base_tx(TransactionType::AccountDelete, alice, 2, 2 * XRP);
    tx_del2.set_account(sf::DESTINATION, bob).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_del2, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TecHasObligations
    );

    // 2. > 1000 non-obligation dir entries -> TefTooBig!
    let mut view_big = setup_ledger(
        &[(alice, 50 * XRP, 1), (bob, 50 * XRP, 1)],
        full_rules(),
        false,
    );
    view_big.header_mut().ledger_seq = 500;
    {
        let mut sb = Sandbox::new(&view_big, ApplyFlags::NONE);
        for i in 0..1001u32 {
            let mut key_bytes = [0u8; 32];
            key_bytes[0..4].copy_from_slice(&i.to_be_bytes());
            key_bytes[4] = 0xAB;
            let k = Hash256(key_bytes);
            let mut tkt = STObject::new();
            tkt.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Ticket.as_u16())
                .unwrap();
            tkt.set_u32(sf::FLAGS, 0).unwrap();
            tkt.set_account(sf::ACCOUNT, alice).unwrap();
            tkt.set_u32(sf::TICKET_SEQUENCE, i + 1).unwrap();
            sb.insert(k, tkt).unwrap();
            owner_dir_add(&mut sb, &alice, k).unwrap().unwrap();
        }
        sb.into_commit()
            .apply_to_open_view(
                &mut view_big,
                &STObject::new(),
                Hash256([0x88; 32]),
                TER::TesSuccess,
                None,
            )
            .unwrap();
    }
    let mut tx_big = base_tx(TransactionType::AccountDelete, alice, 1, 2 * XRP);
    tx_big.set_account(sf::DESTINATION, bob).unwrap();
    assert_eq!(
        apply_transaction(&mut view_big, sign_tx(tx_big, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TefTooBig
    );
}

#[test]
fn paychan_claim_with_credentials_deposit_auth_and_expired_credential() {
    let (apk, ask, alice) = keypair(60, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(61, KeyType::Secp256k1);
    let (_cpk, _csk, issuer) = keypair(62, KeyType::Ed25519);
    let mut view = setup_ledger(
        &[
            (alice, 200 * XRP, 1),
            (bob, 50 * XRP, 1),
            (issuer, 50 * XRP, 1),
        ],
        full_rules(),
        false,
    );

    // Bob enables DepositAuth.
    let mut tx_da = base_tx(TransactionType::AccountSet, bob, 1, 10);
    tx_da.set_u32(sf::SET_FLAG, ASF_DEPOSIT_AUTH).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_da, &bpk, &bsk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    // Bob authorizes credential (issuer, "KYC") via DepositPreauth.
    let mut auth_arr = STArray::new();
    let mut c_obj = STObject::new();
    c_obj.set_account(sf::ISSUER, issuer).unwrap();
    c_obj.set_vl(sf::CREDENTIAL_TYPE, b"KYC".to_vec()).unwrap();
    auth_arr.push(sf::CREDENTIAL, c_obj).unwrap();
    let mut tx_dp = base_tx(TransactionType::DepositPreauth, bob, 2, 10);
    tx_dp
        .set_array(sf::AUTHORIZE_CREDENTIALS, auth_arr)
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_dp, &bpk, &bsk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    // Alice creates an accepted Credential (issuer, "KYC") expiring at 1200.
    let cred_k = Keylet::credential(&alice, &issuer, b"KYC");
    {
        let mut sb = Sandbox::new(&view, ApplyFlags::NONE);
        let subj_p = owner_dir_add(&mut sb, &alice, cred_k.key).unwrap().unwrap();
        let iss_p = owner_dir_add(&mut sb, &issuer, cred_k.key)
            .unwrap()
            .unwrap();
        let mut cred_sle = STObject::new();
        cred_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Credential.as_u16())
            .unwrap();
        cred_sle.set_u32(sf::FLAGS, LSF_ACCEPTED).unwrap();
        cred_sle.set_account(sf::SUBJECT, alice).unwrap();
        cred_sle.set_account(sf::ISSUER, issuer).unwrap();
        cred_sle
            .set_vl(sf::CREDENTIAL_TYPE, b"KYC".to_vec())
            .unwrap();
        cred_sle.set_u32(sf::EXPIRATION, 1200).unwrap();
        cred_sle.set_u64(sf::SUBJECT_NODE, subj_p).unwrap();
        cred_sle.set_u64(sf::ISSUER_NODE, iss_p).unwrap();
        sb.insert(cred_k.key, cred_sle).unwrap();
        sb.into_commit()
            .apply_to_open_view(
                &mut view,
                &STObject::new(),
                Hash256([0x61; 32]),
                TER::TesSuccess,
                None,
            )
            .unwrap();
    }

    // Alice creates a payment channel to Bob (seq = 1).
    let mut tx_pc = base_tx(TransactionType::PaymentChannelCreate, alice, 1, 10);
    tx_pc.set_account(sf::DESTINATION, bob).unwrap();
    tx_pc
        .set_amount(sf::AMOUNT, STAmount::xrp(50 * XRP).unwrap())
        .unwrap();
    tx_pc.set_u32(sf::SETTLE_DELAY, 100).unwrap();
    tx_pc
        .set_vl(sf::PUBLIC_KEY, apk.as_bytes().to_vec())
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_pc, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    let chan_k = Keylet::paychan(&alice, &bob, 1);

    // Note: Bob claiming as destination is always allowed even with DepositAuth;
    // Alice claiming (or third party claiming) must satisfy Bob's DepositAuth via CredentialIDs!
    let claim_sig = sign_paychan_claim(&ask, &apk, chan_k.key, 10 * XRP);
    let mut tx_claim_no_cred = base_tx(TransactionType::PaymentChannelClaim, alice, 2, 10);
    tx_claim_no_cred.set_h256(sf::CHANNEL, chan_k.key).unwrap();
    tx_claim_no_cred
        .set_amount(sf::BALANCE, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    tx_claim_no_cred
        .set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    tx_claim_no_cred
        .set_vl(sf::PUBLIC_KEY, apk.as_bytes().to_vec())
        .unwrap();
    tx_claim_no_cred
        .set_vl(sf::SIGNATURE, claim_sig.clone())
        .unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_claim_no_cred, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TecNoPermission
    );

    // With Alice's CredentialIDs -> succeeds!
    let mut tx_claim_cred = base_tx(TransactionType::PaymentChannelClaim, alice, 3, 10);
    tx_claim_cred.set_h256(sf::CHANNEL, chan_k.key).unwrap();
    tx_claim_cred
        .set_amount(sf::BALANCE, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    tx_claim_cred
        .set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    tx_claim_cred
        .set_vl(sf::PUBLIC_KEY, apk.as_bytes().to_vec())
        .unwrap();
    tx_claim_cred.set_vl(sf::SIGNATURE, claim_sig).unwrap();
    tx_claim_cred
        .set_vector256(sf::CREDENTIAL_IDS, vec![cred_k.key])
        .unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_claim_cred, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TesSuccess
    );

    // Advance parent_close_time past credential expiration (1300 > 1200) -> TecExpired!
    view.header_mut().parent_close_time = 1300;
    let claim_sig2 = sign_paychan_claim(&ask, &apk, chan_k.key, 20 * XRP);
    let mut tx_claim_exp = base_tx(TransactionType::PaymentChannelClaim, alice, 4, 10);
    tx_claim_exp.set_h256(sf::CHANNEL, chan_k.key).unwrap();
    tx_claim_exp
        .set_amount(sf::BALANCE, STAmount::xrp(20 * XRP).unwrap())
        .unwrap();
    tx_claim_exp
        .set_amount(sf::AMOUNT, STAmount::xrp(20 * XRP).unwrap())
        .unwrap();
    tx_claim_exp
        .set_vl(sf::PUBLIC_KEY, apk.as_bytes().to_vec())
        .unwrap();
    tx_claim_exp.set_vl(sf::SIGNATURE, claim_sig2).unwrap();
    tx_claim_exp
        .set_vector256(sf::CREDENTIAL_IDS, vec![cred_k.key])
        .unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_claim_exp, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TecExpired
    );
}

#[test]
fn account_delete_with_deposit_auth_credentials_and_sponsored_account() {
    let (apk, ask, alice) = keypair(70, KeyType::Ed25519);
    let (bpk, bsk, sponsor) = keypair(71, KeyType::Secp256k1);
    let (cpk, csk, carol) = keypair(72, KeyType::Ed25519);
    let mut view = setup_ledger(
        &[
            (alice, 50 * XRP, 1),
            (sponsor, 50 * XRP, 1),
            (carol, 50 * XRP, 1),
        ],
        full_rules(),
        false,
    );
    view.header_mut().ledger_seq = 500;

    // Mark alice as sponsored by sponsor (SponsoringAccountCount = 1).
    {
        let mut a_sle = read_account(&view, &alice).unwrap().unwrap();
        a_sle.set_account(sf::SPONSOR, sponsor).unwrap();
        view.raw_replace(Keylet::account(&alice).key, &a_sle)
            .unwrap();

        let mut s_sle = read_account(&view, &sponsor).unwrap().unwrap();
        s_sle.set_u32(sf::SPONSORING_ACCOUNT_COUNT, 1).unwrap();
        view.raw_replace(Keylet::account(&sponsor).key, &s_sle)
            .unwrap();
    }

    // Attempting to AccountDelete to carol (!= sponsor) -> TecNoSponsorPermission.
    let mut tx_wrong_dst = base_tx(TransactionType::AccountDelete, alice, 1, 2 * XRP);
    tx_wrong_dst.set_account(sf::DESTINATION, carol).unwrap();
    assert_eq!(
        apply_transaction(
            &mut view,
            sign_tx(tx_wrong_dst, &apk, &ask),
            ApplyFlags::NONE
        )
        .unwrap()
        .ter,
        TER::TecNoSponsorPermission
    );

    // Enable DepositAuth on sponsor and authorize credential (carol, "DEL").
    let mut tx_da = base_tx(TransactionType::AccountSet, sponsor, 1, 10);
    tx_da.set_u32(sf::SET_FLAG, ASF_DEPOSIT_AUTH).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_da, &bpk, &bsk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    let mut auth_arr = STArray::new();
    let mut c_obj = STObject::new();
    c_obj.set_account(sf::ISSUER, carol).unwrap();
    c_obj.set_vl(sf::CREDENTIAL_TYPE, b"DEL".to_vec()).unwrap();
    auth_arr.push(sf::CREDENTIAL, c_obj).unwrap();
    let mut tx_dp = base_tx(TransactionType::DepositPreauth, sponsor, 2, 10);
    tx_dp
        .set_array(sf::AUTHORIZE_CREDENTIALS, auth_arr)
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_dp, &bpk, &bsk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    // Issue + accept credential (subject=alice, issuer=carol, "DEL").
    let mut tx_cr = base_tx(TransactionType::CredentialCreate, carol, 1, 10);
    tx_cr.set_account(sf::SUBJECT, alice).unwrap();
    tx_cr.set_vl(sf::CREDENTIAL_TYPE, b"DEL".to_vec()).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_cr, &cpk, &csk), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    let mut tx_acc = base_tx(TransactionType::CredentialAccept, alice, 2, 10);
    tx_acc.set_account(sf::ISSUER, carol).unwrap();
    tx_acc.set_vl(sf::CREDENTIAL_TYPE, b"DEL".to_vec()).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_acc, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    let cred_k = Keylet::credential(&alice, &carol, b"DEL");

    // Advance ledger_seq so alice (seq=3) + 255 <= ledger_seq.
    view.header_mut().ledger_seq = 500;
    let mut tx_del_ok = base_tx(TransactionType::AccountDelete, alice, 3, 2 * XRP);
    tx_del_ok.set_account(sf::DESTINATION, sponsor).unwrap();
    tx_del_ok
        .set_vector256(sf::CREDENTIAL_IDS, vec![cred_k.key])
        .unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_del_ok, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    // Alice and her credential are deleted; sponsor's SponsoringAccountCount is cleared!
    assert!(read_account(&view, &alice).unwrap().is_none());
    assert!(!view.exists(&cred_k).unwrap());
    let sponsor_sle = read_account(&view, &sponsor).unwrap().unwrap();
    assert!(!sponsor_sle.contains(&sf::SPONSORING_ACCOUNT_COUNT));
}

#[test]
fn account_delete_exact_1000_dir_entries_across_32_pages_succeeds() {
    let (apk, ask, alice) = keypair(70, KeyType::Ed25519);
    let (_, _, bob) = keypair(71, KeyType::Secp256k1);
    let mut view = setup_ledger(
        &[(alice, 50 * XRP, 1), (bob, 50 * XRP, 1)],
        full_rules(),
        false,
    );
    view.header_mut().ledger_seq = 500;

    // Insert exactly 1000 non-obligation Ticket entries into Alice's OwnerDir -> 32 pages (0..=31)
    let mut ticket_keys = Vec::with_capacity(1000);
    {
        let mut sb = Sandbox::new(&view, ApplyFlags::NONE);
        for i in 0..1000u32 {
            let mut key_bytes = [0u8; 32];
            key_bytes[0..4].copy_from_slice(&i.to_be_bytes());
            key_bytes[4] = 0xCD;
            let k = Hash256(key_bytes);
            let mut tkt = STObject::new();
            tkt.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Ticket.as_u16())
                .unwrap();
            tkt.set_u32(sf::FLAGS, 0).unwrap();
            tkt.set_account(sf::ACCOUNT, alice).unwrap();
            tkt.set_u32(sf::TICKET_SEQUENCE, i + 1).unwrap();
            let page = owner_dir_add(&mut sb, &alice, k).unwrap().unwrap();
            tkt.set_u64(sf::OWNER_NODE, page).unwrap();
            sb.insert(k, tkt).unwrap();
            if i == 999 {
                assert_eq!(page, 31, "1000th entry must reside on 32nd page (index 31)");
            }
            ticket_keys.push(k);
        }
        let mut alice_sle = sb.peek(&Keylet::account(&alice)).unwrap().unwrap();
        alice_sle.set_u32(sf::TICKET_COUNT, 1000).unwrap();
        alice_sle.set_u32(sf::OWNER_COUNT, 1000).unwrap();
        sb.update(Keylet::account(&alice).key, alice_sle).unwrap();
        sb.into_commit()
            .apply_to_open_view(
                &mut view,
                &STObject::new(),
                Hash256([0x89; 32]),
                TER::TesSuccess,
                None,
            )
            .unwrap();
    }

    let mut tx_del = base_tx(TransactionType::AccountDelete, alice, 1, 2 * XRP);
    tx_del.set_account(sf::DESTINATION, bob).unwrap();
    assert_eq!(
        apply_transaction(&mut view, sign_tx(tx_del, &apk, &ask), ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );

    assert!(read_account(&view, &alice).unwrap().is_none());
    assert!(!view.exists(&Keylet::owner_dir(&alice)).unwrap());
    for page in 0..32u64 {
        assert!(!view
            .exists(&Keylet::page(Keylet::owner_dir(&alice).key, page))
            .unwrap());
    }
    for k in &ticket_keys {
        assert!(!view
            .exists(&Keylet::new(*k, LedgerEntryType::Ticket))
            .unwrap());
    }
    let bob_bal = read_account(&view, &bob)
        .unwrap()
        .unwrap()
        .get_amount(&sf::BALANCE)
        .unwrap()
        .mantissa();
    assert_eq!(bob_bal, 50 * XRP + (50 * XRP - 2 * XRP));
}
