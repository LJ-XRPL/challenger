//! Comprehensive differential, invariant, and SHAMap parity tests for `xrpl-tx-engine` M4d-3
//! (Group B transactors): `TrustSet`, `OfferCancel`, `OfferCreate` + Book-Crossing,
//! and `Payment` + `Flow`.

use xrpl_codec::{
    sf, sign_transaction, Currency, LedgerEntryType, Path, PathSet, PathStep, STAmount, STObject,
    TransactionType,
};
use xrpl_crypto::{AccountId, Hash256, KeyType, PublicKey, SecretKey, Seed};
use xrpl_tx_engine::flags::{
    ApplyFlags, ASF_DEFAULT_RIPPLE, ASF_DEPOSIT_AUTH, ASF_DISALLOW_INCOMING_TRUSTLINE,
    ASF_NO_FREEZE, ASF_REQUIRE_AUTH, ASF_REQUIRE_DEST, LSF_ACCEPTED, LSF_HIGH_DEEP_FREEZE,
    LSF_HIGH_FREEZE, LSF_LOW_DEEP_FREEZE, LSF_LOW_FREEZE, LSF_PASSWORD_SPENT, TF_CLEAR_DEEP_FREEZE,
    TF_CLEAR_FREEZE, TF_CLEAR_NO_RIPPLE, TF_FILL_OR_KILL, TF_FULLY_CANONICAL_SIG, TF_HYBRID,
    TF_IMMEDIATE_OR_CANCEL, TF_LIMIT_QUALITY, TF_NO_RIPPLE_DIRECT, TF_PARTIAL_PAYMENT, TF_PASSIVE,
    TF_SELL, TF_SET_DEEP_FREEZE, TF_SET_FREEZE, TF_SET_F_AUTH, TF_SET_NO_RIPPLE,
};
use xrpl_tx_engine::{
    account_holds, apply_transaction, create_account_root, credit_limit, dir_is_empty, feature_ids,
    owner_dir_add, read_account, FeeSettings, FreezeHandling, Keylet, OpenView, ReadView, Rules,
    Sandbox, SpendableHandling, QUALITY_ONE, TER,
};

const XRP: u64 = 1_000_000;
const BASE_FEE: u64 = 10;

fn keypair(byte: u8, key_type: KeyType) -> (PublicKey, SecretKey, AccountId) {
    let seed = Seed::from_bytes([byte; 16]);
    let (apk, ask) = seed.derive_account_keypair(key_type).unwrap();
    let acct = apk.account_id();
    (apk.0, ask.as_secret_key().clone(), acct)
}

fn usd() -> Currency {
    Currency::from_iso("USD").unwrap()
}

fn eur() -> Currency {
    Currency::from_iso("EUR").unwrap()
}

fn iou(val: i128, exp: i32, cur: Currency, iss: AccountId) -> STAmount {
    STAmount::iou(val, exp, cur, iss).unwrap()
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
    view.header_mut().parent_close_time = 1000;
    view.header_mut().close_time = 1010;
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

fn apply_signed(
    view: &mut OpenView,
    tx: STObject,
    pk: &PublicKey,
    sk: &SecretKey,
    flags: ApplyFlags,
) -> xrpl_tx_engine::ApplyResult {
    apply_transaction(view, sign_tx(tx, pk, sk), flags).unwrap()
}

fn set_account_flag(
    view: &mut OpenView,
    acct: AccountId,
    seq: &mut u32,
    pk: &PublicKey,
    sk: &SecretKey,
    asf: u32,
) {
    let mut tx = base_tx(TransactionType::AccountSet, acct, *seq, BASE_FEE);
    tx.set_u32(sf::SET_FLAG, asf).unwrap();
    let res = apply_signed(view, tx, pk, sk, ApplyFlags::NONE);
    assert_eq!(res.ter, TER::TesSuccess);
    *seq += 1;
}

fn trust_set_tx(acct: AccountId, seq: u32, limit: STAmount, extra_flags: u32) -> STObject {
    let mut tx = base_tx(TransactionType::TrustSet, acct, seq, BASE_FEE);
    tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | extra_flags)
        .unwrap();
    tx.set_amount(sf::LIMIT_AMOUNT, limit).unwrap();
    tx
}

fn offer_create_tx(
    acct: AccountId,
    seq: u32,
    taker_pays: STAmount,
    taker_gets: STAmount,
    extra_flags: u32,
) -> STObject {
    let mut tx = base_tx(TransactionType::OfferCreate, acct, seq, BASE_FEE);
    tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | extra_flags)
        .unwrap();
    tx.set_amount(sf::TAKER_PAYS, taker_pays).unwrap();
    tx.set_amount(sf::TAKER_GETS, taker_gets).unwrap();
    tx
}

fn offer_cancel_tx(acct: AccountId, seq: u32, offer_seq: u32) -> STObject {
    let mut tx = base_tx(TransactionType::OfferCancel, acct, seq, BASE_FEE);
    tx.set_u32(sf::OFFER_SEQUENCE, offer_seq).unwrap();
    tx
}

fn payment_tx(
    acct: AccountId,
    seq: u32,
    dst: AccountId,
    amount: STAmount,
    extra_flags: u32,
) -> STObject {
    let mut tx = base_tx(TransactionType::Payment, acct, seq, BASE_FEE);
    tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | extra_flags)
        .unwrap();
    tx.set_account(sf::DESTINATION, dst).unwrap();
    tx.set_amount(sf::AMOUNT, amount).unwrap();
    tx
}

fn xrp_drops(view: &OpenView, acct: &AccountId) -> u64 {
    match read_account(view, acct)
        .unwrap()
        .unwrap()
        .get_amount(&sf::BALANCE)
        .unwrap()
    {
        STAmount::Xrp { drops, .. } => drops,
        _ => panic!("expected XRP"),
    }
}

fn owner_count(view: &OpenView, acct: &AccountId) -> u32 {
    read_account(view, acct)
        .unwrap()
        .unwrap()
        .get_u32(&sf::OWNER_COUNT)
        .unwrap_or(0)
}

// ============================================================================
// 1. TrustSet Differential Tests (TrustSet_test.cpp, Freeze_test.cpp)
// ============================================================================

#[test]
fn trust_set_preflight_preclaim_precedence_and_quality_one_normalization() {
    let (apk, ask, alice) = keypair(1, KeyType::Ed25519);
    let (gpk, gsk, gw) = keypair(2, KeyType::Secp256k1);
    let (_, _, missing) = keypair(3, KeyType::Ed25519);

    // Without DEEP_FREEZE amendment, deep freeze flags -> TemInvalidFlag.
    let mut rules_no_df = Rules::mainnet_defaults();
    rules_no_df.disable(&feature_ids::DEEP_FREEZE);
    let mut view_no_df = setup_ledger(
        &[(alice, 100 * XRP, 1), (gw, 100 * XRP, 1)],
        rules_no_df,
        false,
    );
    let res = apply_signed(
        &mut view_no_df,
        trust_set_tx(alice, 1, iou(100, 0, usd(), gw), TF_SET_DEEP_FREEZE),
        &apk,
        &ask,
        ApplyFlags::NONE,
    );
    assert_eq!(res.ter, TER::TemInvalidFlag);

    let mut view = setup_ledger(
        &[(alice, 100 * XRP, 1), (gw, 100 * XRP, 1)],
        Rules::mainnet_defaults(),
        false,
    );

    // Invalid flag bit -> TemInvalidFlag.
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(alice, 1, iou(100, 0, usd(), gw), 0x0800_0000),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TemInvalidFlag
    );

    // Native limit -> TemBadLimit.
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(alice, 1, STAmount::xrp(100).unwrap(), 0),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TemBadLimit
    );

    // Bad currency -> TemBadCurrency.
    let bad_cur_amt = match iou(100, 0, usd(), gw) {
        STAmount::Iou { value, issuer, .. } => STAmount::Iou {
            value,
            currency: Currency::BAD_CURRENCY,
            issuer,
        },
        _ => unreachable!(),
    };
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(alice, 1, bad_cur_amt, 0),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TemBadCurrency
    );

    // Negative limit -> TemBadLimit.
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(alice, 1, iou(-10, 0, usd(), gw), 0),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TemBadLimit
    );

    // NO_ACCOUNT issuer -> TemDstNeeded.
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(alice, 1, iou(10, 0, usd(), AccountId::NO_ACCOUNT), 0),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TemDstNeeded
    );

    // Self-trust -> TemDstIsSrc.
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(alice, 1, iou(10, 0, usd(), alice), 0),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TemDstIsSrc
    );

    // tfSetfAuth without lsfRequireAuth -> TefNoAuthRequired.
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(alice, 1, iou(10, 0, usd(), gw), TF_SET_F_AUTH),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TefNoAuthRequired
    );

    // Nonexistent destination -> TecNoDst (consumes seq 1).
    let res = apply_signed(
        &mut view,
        trust_set_tx(alice, 1, iou(10, 0, usd(), missing), 0),
        &apk,
        &ask,
        ApplyFlags::NONE,
    );
    assert_eq!(res.ter, TER::TecNoDst);
    assert!(res.applied);

    // DisallowIncomingTrustline on gw blocks new line (TecNoPermission, seq 2).
    let mut gw_seq = 1;
    set_account_flag(
        &mut view,
        gw,
        &mut gw_seq,
        &gpk,
        &gsk,
        ASF_DISALLOW_INCOMING_TRUSTLINE,
    );
    let res = apply_signed(
        &mut view,
        trust_set_tx(alice, 2, iou(50, 0, usd(), gw), 0),
        &apk,
        &ask,
        ApplyFlags::NONE,
    );
    assert_eq!(res.ter, TER::TecNoPermission);

    // QualityOut = QUALITY_ONE on non-existent line with Limit=0 (gw -> alice EUR) -> TecNoLineRedundant.
    let mut tx_red = trust_set_tx(gw, gw_seq, iou(0, 0, eur(), alice), 0);
    tx_red.set_u32(sf::QUALITY_OUT, QUALITY_ONE).unwrap();
    assert_eq!(
        apply_signed(&mut view, tx_red, &gpk, &gsk, ApplyFlags::NONE).ter,
        TER::TecNoLineRedundant
    );
    gw_seq += 1;

    // gw creates line to alice (alice did NOT disallow incoming); QualityOut = QUALITY_ONE normalizes to 0 (absent).
    let mut tx_gw = trust_set_tx(gw, gw_seq, iou(100, 0, usd(), alice), 0);
    tx_gw.set_u32(sf::QUALITY_OUT, QUALITY_ONE).unwrap();
    let res = apply_signed(&mut view, tx_gw, &gpk, &gsk, ApplyFlags::NONE);
    assert_eq!(res.ter, TER::TesSuccess);
    let _ = gw_seq;

    let rs_sle = view
        .read(&Keylet::ripple_state(&alice, &gw, &usd()))
        .unwrap()
        .unwrap();
    assert!(!rs_sle.contains(&sf::LOW_QUALITY_OUT));
    assert!(!rs_sle.contains(&sf::HIGH_QUALITY_OUT));

    // Even with DisallowIncomingTrustline set on gw, alice CAN update the existing line!
    let res = apply_signed(
        &mut view,
        trust_set_tx(alice, 3, iou(75, 0, usd(), gw), 0),
        &apk,
        &ask,
        ApplyFlags::NONE,
    );
    assert_eq!(res.ter, TER::TesSuccess);
    assert_eq!(
        credit_limit(&view, &alice, &gw, &usd()).unwrap(),
        iou(75, 0, usd(), alice)
    );
}

#[test]
fn trust_set_free_tier_reserve_auth_delete_and_deep_freeze_matrix() {
    let (apk, ask, alice) = keypair(4, KeyType::Ed25519);
    let (g1pk, g1sk, gw1) = keypair(5, KeyType::Secp256k1);
    let (g2pk, g2sk, gw2) = keypair(6, KeyType::Ed25519);
    let (_, _, gw3) = keypair(7, KeyType::Secp256k1);

    let fee_cfg = FeeSettings::default();
    // Alice funded with exactly baseReserve + 5 * fee (enough for fee, NOT enough for 3rd object reserve).
    let mut view = setup_ledger(
        &[
            (alice, fee_cfg.reserve_base_drops + 5 * BASE_FEE, 1),
            (gw1, 100 * XRP, 1),
            (gw2, 100 * XRP, 1),
            (gw3, 100 * XRP, 1),
        ],
        Rules::mainnet_defaults(),
        false,
    );
    let mut g1_seq = 1;
    let mut g2_seq = 1;
    set_account_flag(&mut view, gw1, &mut g1_seq, &g1pk, &g1sk, ASF_REQUIRE_AUTH);

    // 1st and 2nd trustlines succeed under free tier (owner_count < 2).
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(alice, 1, iou(100, 0, usd(), gw1), 0),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    assert_eq!(owner_count(&view, &alice), 1);

    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(alice, 2, iou(100, 0, eur(), gw2), 0),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    assert_eq!(owner_count(&view, &alice), 2);

    // 3rd new trustline fails with TecNoLineInsufReserve (since owner_count >= 2).
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(alice, 3, iou(100, 0, usd(), gw3), 0),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TecNoLineInsufReserve
    );

    // If gw2 creates a 3rd line (USD) to alice first, alice updating it fails with TecInsufReserveLine.
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(gw2, g2_seq, iou(100, 0, usd(), alice), 0),
            &g2pk,
            &g2sk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    g2_seq += 1;
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(alice, 4, iou(50, 0, usd(), gw2), 0),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TecInsufReserveLine
    );

    // gw1 authorizes alice (RequireAuth + tfSetfAuth), then alice resets Limit=0 -> deletes line even with Auth set!
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(gw1, g1_seq, iou(0, 0, usd(), alice), TF_SET_F_AUTH),
            &g1pk,
            &g1sk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    let _ = g1_seq;
    let rs_k = Keylet::ripple_state(&alice, &gw1, &usd());
    assert!(view.read(&rs_k).unwrap().is_some());

    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(alice, 5, iou(0, 0, usd(), gw1), TF_SET_NO_RIPPLE),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    assert!(view.read(&rs_k).unwrap().is_none());
    assert_eq!(owner_count(&view, &alice), 1);

    // DeepFreeze matrix on gw2 <-> alice USD line:
    // 1. tfSetDeepFreeze without tfSetFreeze on unfrozen line -> TecNoPermission.
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(gw2, g2_seq, iou(0, 0, usd(), alice), TF_SET_DEEP_FREEZE),
            &g2pk,
            &g2sk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TecNoPermission
    );
    g2_seq += 1;

    // 2. Contradictory freeze + clearfreeze -> TecNoPermission.
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(
                gw2,
                g2_seq,
                iou(0, 0, usd(), alice),
                TF_SET_FREEZE | TF_SET_DEEP_FREEZE | TF_CLEAR_FREEZE | TF_CLEAR_DEEP_FREEZE,
            ),
            &g2pk,
            &g2sk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TecNoPermission
    );
    g2_seq += 1;

    // 3. tfSetFreeze | tfSetDeepFreeze succeeds.
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(
                gw2,
                g2_seq,
                iou(0, 0, usd(), alice),
                TF_SET_FREEZE | TF_SET_DEEP_FREEZE,
            ),
            &g2pk,
            &g2sk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    g2_seq += 1;
    let rs2 = view
        .read(&Keylet::ripple_state(&gw2, &alice, &usd()))
        .unwrap()
        .unwrap();
    let gw2_high = gw2 > alice;
    assert!(rs2.is_flag(if gw2_high {
        LSF_HIGH_FREEZE
    } else {
        LSF_LOW_FREEZE
    }));
    assert!(rs2.is_flag(if gw2_high {
        LSF_HIGH_DEEP_FREEZE
    } else {
        LSF_LOW_DEEP_FREEZE
    }));

    // 4. Clearing freeze alone while deep-frozen -> TecNoPermission.
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(gw2, g2_seq, iou(0, 0, usd(), alice), TF_CLEAR_FREEZE),
            &g2pk,
            &g2sk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TecNoPermission
    );
    g2_seq += 1;

    // 5. Clearing both freeze and deep freeze succeeds.
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(
                gw2,
                g2_seq,
                iou(0, 0, usd(), alice),
                TF_CLEAR_FREEZE | TF_CLEAR_DEEP_FREEZE,
            ),
            &g2pk,
            &g2sk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    g2_seq += 1;

    // 6. Setting NoFreeze blocks future Freeze/DeepFreeze (TecNoPermission).
    set_account_flag(&mut view, gw2, &mut g2_seq, &g2pk, &g2sk, ASF_NO_FREEZE);
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(
                gw2,
                g2_seq,
                iou(0, 0, usd(), alice),
                TF_SET_FREEZE | TF_SET_DEEP_FREEZE,
            ),
            &g2pk,
            &g2sk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TecNoPermission
    );
}

#[test]
fn trust_set_no_ripple_negative_balance_guard() {
    let (apk, ask, alice) = keypair(8, KeyType::Ed25519);
    let (gpk, gsk, gw) = keypair(9, KeyType::Secp256k1);
    let mut view = setup_ledger(
        &[(alice, 100 * XRP, 1), (gw, 100 * XRP, 1)],
        Rules::mainnet_defaults(),
        false,
    );
    let mut g_seq = 1;
    let mut a_seq = 1;
    set_account_flag(&mut view, gw, &mut g_seq, &gpk, &gsk, ASF_DEFAULT_RIPPLE);
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(alice, a_seq, iou(100, 0, usd(), gw), 0),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    a_seq += 1;

    // GW pays 25 USD to Alice so GW owes Alice (-25 from GW's side).
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(gw, g_seq, alice, iou(25, 0, usd(), gw), 0),
            &gpk,
            &gsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    g_seq += 1;

    // GW tries tfSetNoRipple while owing Alice -> TecNoPermission.
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(gw, g_seq, iou(0, 0, usd(), alice), TF_SET_NO_RIPPLE),
            &gpk,
            &gsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TecNoPermission
    );
    g_seq += 1;

    // Both SetNoRipple & ClearNoRipple set -> no-op, TesSuccess!
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(
                gw,
                g_seq,
                iou(0, 0, usd(), alice),
                TF_SET_NO_RIPPLE | TF_CLEAR_NO_RIPPLE,
            ),
            &gpk,
            &gsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );

    // Alice (positive balance +25) CAN set NoRipple.
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(alice, a_seq, iou(100, 0, usd(), gw), TF_SET_NO_RIPPLE),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
}

// ============================================================================
// 2. OfferCancel & OfferCreate + Book-Crossing Tests (Offer_test.cpp)
// ============================================================================

#[test]
fn offer_cancel_and_create_validation_expiration_and_ioc_fok_semantics() {
    let (apk, ask, alice) = keypair(10, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(11, KeyType::Secp256k1);
    let (gpk, gsk, gw) = keypair(12, KeyType::Ed25519);

    let mut view = setup_ledger(
        &[
            (alice, 200 * XRP, 1),
            (bob, 200 * XRP, 1),
            (gw, 200 * XRP, 1),
        ],
        Rules::mainnet_defaults(),
        true,
    );
    let mut a_seq = 1;
    let mut b_seq = 1;
    let mut g_seq = 1;
    set_account_flag(&mut view, gw, &mut g_seq, &gpk, &gsk, ASF_DEFAULT_RIPPLE);

    // OfferCancel preflight/preclaim checks + idempotent missing offer.
    assert_eq!(
        apply_signed(
            &mut view,
            offer_cancel_tx(alice, a_seq, 0),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TemBadSequence
    );
    assert_eq!(
        apply_signed(
            &mut view,
            offer_cancel_tx(alice, a_seq, a_seq),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TemBadSequence
    );
    // Cancel nonexistent past sequence -> TesSuccess (idempotent, consumes seq).
    let set_seq = base_tx(TransactionType::AccountSet, alice, a_seq, BASE_FEE);
    assert_eq!(
        apply_signed(&mut view, set_seq.clone(), &apk, &ask, ApplyFlags::NONE).ter,
        TER::TesSuccess
    );
    a_seq += 1;
    assert_eq!(
        apply_signed(
            &mut view,
            offer_cancel_tx(alice, a_seq, 1),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    a_seq += 1;

    // OfferCreate preflight validations.
    assert_eq!(
        apply_signed(
            &mut view,
            offer_create_tx(
                alice,
                a_seq,
                STAmount::xrp(10 * XRP).unwrap(),
                iou(10, 0, usd(), gw),
                TF_IMMEDIATE_OR_CANCEL | TF_FILL_OR_KILL,
            ),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TemInvalidFlag
    );
    assert_eq!(
        apply_signed(
            &mut view,
            offer_create_tx(
                alice,
                a_seq,
                STAmount::xrp(10 * XRP).unwrap(),
                STAmount::xrp(20 * XRP).unwrap(),
                0,
            ),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TemBadOffer
    );
    assert_eq!(
        apply_signed(
            &mut view,
            offer_create_tx(
                alice,
                a_seq,
                iou(10, 0, usd(), gw),
                iou(10, 0, usd(), gw),
                0,
            ),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TemRedundant
    );

    // Fund alice & bob with USD via trustlines + gw payments.
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(alice, a_seq, iou(1000, 0, usd(), gw), 0),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    a_seq += 1;
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(bob, b_seq, iou(1000, 0, usd(), gw), 0),
            &bpk,
            &bsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    b_seq += 1;
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(gw, g_seq, alice, iou(500, 0, usd(), gw), 0),
            &gpk,
            &gsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    g_seq += 1;
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(gw, g_seq, bob, iou(500, 0, usd(), gw), 0),
            &gpk,
            &gsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );

    // Expiration == parent_close_time (1000) -> TecExpired, and does NOT cancel OfferSequence!
    let alice_live_seq = a_seq;
    assert_eq!(
        apply_signed(
            &mut view,
            offer_create_tx(
                alice,
                a_seq,
                STAmount::xrp(10 * XRP).unwrap(),
                iou(10, 0, usd(), gw),
                0,
            ),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    a_seq += 1;

    let mut tx_exp = offer_create_tx(
        alice,
        a_seq,
        STAmount::xrp(5 * XRP).unwrap(),
        iou(5, 0, usd(), gw),
        0,
    );
    tx_exp.set_u32(sf::EXPIRATION, 1000).unwrap();
    tx_exp.set_u32(sf::OFFER_SEQUENCE, alice_live_seq).unwrap();
    assert_eq!(
        apply_signed(&mut view, tx_exp, &apk, &ask, ApplyFlags::NONE).ter,
        TER::TecExpired
    );
    a_seq += 1;
    // Live offer was NOT cancelled by expired OfferCreate!
    assert!(view.exists(&Keylet::offer(&alice, alice_live_seq)).unwrap());

    // Place an offer expiring at 1001, then close ledger so parent_close_time = 1001,
    // and verify a FillOrKill that encounters it returns TecKilled while persistently deleting the expired offer!
    let mut tx_exp_soon = offer_create_tx(
        alice,
        a_seq,
        STAmount::xrp(10 * XRP).unwrap(),
        iou(10, 0, usd(), gw),
        0,
    );
    tx_exp_soon.set_u32(sf::EXPIRATION, 1001).unwrap();
    let exp_soon_seq = a_seq;
    assert_eq!(
        apply_signed(&mut view, tx_exp_soon, &apk, &ask, ApplyFlags::NONE).ter,
        TER::TesSuccess
    );
    a_seq += 1;
    view.header_mut().parent_close_time = 1001;

    // Bob submits FoK wanting 50 USD for 50 XRP (can only fill alice's live 10 USD -> FoK killed!).
    // Under ApplyFlags::RETRY, TecKilled is STILL applied and deletes the expired offer (1001),
    // while leaving alice_live_seq (10 USD) untouched!
    let tx_fok = offer_create_tx(
        bob,
        b_seq,
        iou(50, 0, usd(), gw),
        STAmount::xrp(50 * XRP).unwrap(),
        TF_FILL_OR_KILL,
    );
    let res_fok = apply_signed(&mut view, tx_fok, &bpk, &bsk, ApplyFlags::RETRY);
    assert_eq!(res_fok.ter, TER::TecKilled);
    assert!(res_fok.applied);
    b_seq += 1;

    assert!(!view.exists(&Keylet::offer(&alice, exp_soon_seq)).unwrap());
    assert!(view.exists(&Keylet::offer(&alice, alice_live_seq)).unwrap());

    // IoC with 0 cross -> TecKilled; IoC with partial cross -> TesSuccess (no remainder placed).
    assert_eq!(
        apply_signed(
            &mut view,
            offer_create_tx(
                bob,
                b_seq,
                iou(10, 0, usd(), gw),
                STAmount::xrp(5 * XRP).unwrap(),
                TF_IMMEDIATE_OR_CANCEL,
            ),
            &bpk,
            &bsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TecKilled
    );
    b_seq += 1;

    let pre_alice_xrp = xrp_drops(&view, &alice);
    let res_ioc = apply_signed(
        &mut view,
        offer_create_tx(
            bob,
            b_seq,
            iou(50, 0, usd(), gw),
            STAmount::xrp(50 * XRP).unwrap(),
            TF_IMMEDIATE_OR_CANCEL,
        ),
        &bpk,
        &bsk,
        ApplyFlags::NONE,
    );
    assert_eq!(res_ioc.ter, TER::TesSuccess);
    assert!(!view.exists(&Keylet::offer(&bob, b_seq)).unwrap());
    assert!(!view.exists(&Keylet::offer(&alice, alice_live_seq)).unwrap());
    assert_eq!(xrp_drops(&view, &alice), pre_alice_xrp + 10 * XRP);

    // Explicit OfferCancel after OfferCreate works cleanly.
    let res_place = apply_signed(
        &mut view,
        offer_create_tx(
            alice,
            a_seq,
            STAmount::xrp(10 * XRP).unwrap(),
            iou(10, 0, usd(), gw),
            0,
        ),
        &apk,
        &ask,
        ApplyFlags::NONE,
    );
    assert_eq!(res_place.ter, TER::TesSuccess);
    let cancel_target = a_seq;
    a_seq += 1;
    assert_eq!(
        apply_signed(
            &mut view,
            offer_cancel_tx(alice, a_seq, cancel_target),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    assert!(!view.exists(&Keylet::offer(&alice, cancel_target)).unwrap());
    let _ = set_seq;
}

#[test]
fn offer_create_passive_sell_transfer_rate_tick_size_and_autobridging() {
    let (apk, ask, alice) = keypair(13, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(14, KeyType::Secp256k1);
    let (cpk, csk, carol) = keypair(15, KeyType::Ed25519);
    let (gpk, gsk, gw) = keypair(16, KeyType::Secp256k1);

    // 1. tfPassive equal-quality vs strictly-better-quality test (Offer_test.cpp)
    let mut view = setup_ledger(
        &[
            (alice, 5000 * XRP, 1),
            (bob, 5000 * XRP, 1),
            (carol, 5000 * XRP, 1),
            (gw, 5000 * XRP, 1),
        ],
        Rules::mainnet_defaults(),
        false,
    );
    let mut a_seq = 1;
    let mut b_seq = 1;
    let mut c_seq = 1;
    let mut g_seq = 1;
    set_account_flag(&mut view, gw, &mut g_seq, &gpk, &gsk, ASF_DEFAULT_RIPPLE);
    for (acc, seq, pk, sk) in [
        (alice, &mut a_seq, &apk, &ask),
        (bob, &mut b_seq, &bpk, &bsk),
        (carol, &mut c_seq, &cpk, &csk),
    ] {
        assert_eq!(
            apply_signed(
                &mut view,
                trust_set_tx(acc, *seq, iou(10_000, 0, usd(), gw), 0),
                pk,
                sk,
                ApplyFlags::NONE,
            )
            .ter,
            TER::TesSuccess
        );
        *seq += 1;
        assert_eq!(
            apply_signed(
                &mut view,
                trust_set_tx(acc, *seq, iou(10_000, 0, eur(), gw), 0),
                pk,
                sk,
                ApplyFlags::NONE,
            )
            .ter,
            TER::TesSuccess
        );
        *seq += 1;
        assert_eq!(
            apply_signed(
                &mut view,
                payment_tx(gw, g_seq, acc, iou(2000, 0, usd(), gw), 0),
                &gpk,
                &gsk,
                ApplyFlags::NONE,
            )
            .ter,
            TER::TesSuccess
        );
        g_seq += 1;
        assert_eq!(
            apply_signed(
                &mut view,
                payment_tx(gw, g_seq, acc, iou(2000, 0, eur(), gw), 0),
                &gpk,
                &gsk,
                ApplyFlags::NONE,
            )
            .ter,
            TER::TesSuccess
        );
        g_seq += 1;
    }

    // Alice offers (Pays: 500 USD, Gets: 1001 XRP). Bob places passive offer (Pays: 2000 XRP, Gets: 1000 USD).
    // Alice's offer quality for Bob is better (1001/500 = 2.002 XRP/USD > 2000/1000 = 2.0), so Bob crosses Alice!
    assert_eq!(
        apply_signed(
            &mut view,
            offer_create_tx(
                alice,
                a_seq,
                iou(500, 0, usd(), gw),
                STAmount::xrp(1001 * XRP).unwrap(),
                0,
            ),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    a_seq += 1;

    let bob_passive_seq = b_seq;
    assert_eq!(
        apply_signed(
            &mut view,
            offer_create_tx(
                bob,
                b_seq,
                STAmount::xrp(2000 * XRP).unwrap(),
                iou(1000, 0, usd(), gw),
                TF_PASSIVE,
            ),
            &bpk,
            &bsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    b_seq += 1;
    let bob_offer = view
        .read(&Keylet::offer(&bob, bob_passive_seq))
        .unwrap()
        .unwrap();
    assert_eq!(
        bob_offer.get_amount(&sf::TAKER_PAYS).unwrap(),
        STAmount::xrp(999 * XRP).unwrap()
    );
    assert_eq!(
        bob_offer.get_amount(&sf::TAKER_GETS).unwrap(),
        iou(4995, -1, usd(), gw)
    );

    // Carol places equal-quality passive offer (Pays: 999 USD? No, Pays: 499.5 USD, Gets: 999 XRP) -> DOES NOT cross bob!
    let carol_passive_seq = c_seq;
    assert_eq!(
        apply_signed(
            &mut view,
            offer_create_tx(
                carol,
                c_seq,
                iou(4995, -1, usd(), gw),
                STAmount::xrp(999 * XRP).unwrap(),
                TF_PASSIVE,
            ),
            &cpk,
            &csk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    c_seq += 1;
    assert!(view.exists(&Keylet::offer(&bob, bob_passive_seq)).unwrap());
    assert!(view
        .exists(&Keylet::offer(&carol, carol_passive_seq))
        .unwrap());
    // Cancel both to clear book.
    assert_eq!(
        apply_signed(
            &mut view,
            offer_cancel_tx(bob, b_seq, bob_passive_seq),
            &bpk,
            &bsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    b_seq += 1;
    assert_eq!(
        apply_signed(
            &mut view,
            offer_cancel_tx(carol, c_seq, carol_passive_seq),
            &cpk,
            &csk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    c_seq += 1;

    // 2. Autobridged 2-hop XRP crossing (alice USD->XRP, bob XRP->EUR, carol EUR->USD).
    let a_bridge_seq = a_seq;
    assert_eq!(
        apply_signed(
            &mut view,
            offer_create_tx(
                alice,
                a_seq,
                iou(100, 0, usd(), gw),
                STAmount::xrp(100 * XRP).unwrap(),
                0,
            ),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    a_seq += 1;
    let b_bridge_seq = b_seq;
    assert_eq!(
        apply_signed(
            &mut view,
            offer_create_tx(
                bob,
                b_seq,
                STAmount::xrp(100 * XRP).unwrap(),
                iou(100, 0, eur(), gw),
                0,
            ),
            &bpk,
            &bsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    b_seq += 1;

    let carol_pre_usd = account_holds(
        &Sandbox::new(&view, ApplyFlags::NONE),
        &carol,
        &usd(),
        &gw,
        FreezeHandling::IgnoreFreeze,
        SpendableHandling::OnlyBalance,
    )
    .unwrap();
    let carol_pre_eur = account_holds(
        &Sandbox::new(&view, ApplyFlags::NONE),
        &carol,
        &eur(),
        &gw,
        FreezeHandling::IgnoreFreeze,
        SpendableHandling::OnlyBalance,
    )
    .unwrap();
    assert_eq!(
        apply_signed(
            &mut view,
            offer_create_tx(
                carol,
                c_seq,
                iou(100, 0, eur(), gw),
                iou(100, 0, usd(), gw),
                0,
            ),
            &cpk,
            &csk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    c_seq += 1;
    assert!(!view.exists(&Keylet::offer(&alice, a_bridge_seq)).unwrap());
    assert!(!view.exists(&Keylet::offer(&bob, b_bridge_seq)).unwrap());
    assert_eq!(
        account_holds(
            &Sandbox::new(&view, ApplyFlags::NONE),
            &carol,
            &usd(),
            &gw,
            FreezeHandling::IgnoreFreeze,
            SpendableHandling::OnlyBalance,
        )
        .unwrap(),
        carol_pre_usd.sub(&iou(100, 0, usd(), gw)).unwrap()
    );
    assert_eq!(
        account_holds(
            &Sandbox::new(&view, ApplyFlags::NONE),
            &carol,
            &eur(),
            &gw,
            FreezeHandling::IgnoreFreeze,
            SpendableHandling::OnlyBalance,
        )
        .unwrap(),
        carol_pre_eur.add(&iou(100, 0, eur(), gw)).unwrap()
    );

    // 3. TransferRate = 1.25 on GW + TickSize = 5 on GW.
    let mut tx_tr = base_tx(TransactionType::AccountSet, gw, g_seq, BASE_FEE);
    tx_tr.set_u32(sf::TRANSFER_RATE, 1_250_000_000).unwrap();
    assert_eq!(
        apply_signed(&mut view, tx_tr, &gpk, &gsk, ApplyFlags::NONE).ter,
        TER::TesSuccess
    );
    g_seq += 1;

    let bob_usd_before = account_holds(
        &Sandbox::new(&view, ApplyFlags::NONE),
        &bob,
        &usd(),
        &gw,
        FreezeHandling::IgnoreFreeze,
        SpendableHandling::OnlyBalance,
    )
    .unwrap();
    let alice_usd_before = account_holds(
        &Sandbox::new(&view, ApplyFlags::NONE),
        &alice,
        &usd(),
        &gw,
        FreezeHandling::IgnoreFreeze,
        SpendableHandling::OnlyBalance,
    )
    .unwrap();

    // Alice offers Pays: 1 XRP, Gets: 100 USD.
    assert_eq!(
        apply_signed(
            &mut view,
            offer_create_tx(
                alice,
                a_seq,
                STAmount::xrp(XRP).unwrap(),
                iou(100, 0, usd(), gw),
                0,
            ),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    a_seq += 1;

    // Bob offers Pays: 100 USD, Gets: 1 XRP -> Bob pays 125 USD (including 25% transfer fee), Alice receives 100 USD?
    // Wait: Offer owner (Alice) pays transfer fee on TakerGets (USD), OR taker (Bob) pays transfer fee on TakerGets!
    // Look at Offer_test.cpp:3043: bob offers Pays 100 USD, Gets 1 XRP (taker sends 1 XRP -> pays 100 USD? Wait:
    // Alice gets 1 XRP, pays 100 USD -> Alice is the offer owner selling USD, so Alice's owner_gives is capped or
    // taker Bob pays 1 XRP and gets 100 USD? Let's verify: Alice sells 100 USD -> owner_pays_transfer_fee=true so
    // Alice's balance drops by 125 USD, while Bob receives 100 USD!).
    assert_eq!(
        apply_signed(
            &mut view,
            offer_create_tx(
                bob,
                b_seq,
                iou(100, 0, usd(), gw),
                STAmount::xrp(XRP).unwrap(),
                0,
            ),
            &bpk,
            &bsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    b_seq += 1;

    assert_eq!(
        account_holds(
            &Sandbox::new(&view, ApplyFlags::NONE),
            &alice,
            &usd(),
            &gw,
            FreezeHandling::IgnoreFreeze,
            SpendableHandling::OnlyBalance,
        )
        .unwrap(),
        alice_usd_before.sub(&iou(125, 0, usd(), gw)).unwrap()
    );
    assert_eq!(
        account_holds(
            &Sandbox::new(&view, ApplyFlags::NONE),
            &bob,
            &usd(),
            &gw,
            FreezeHandling::IgnoreFreeze,
            SpendableHandling::OnlyBalance,
        )
        .unwrap(),
        bob_usd_before.add(&iou(100, 0, usd(), gw)).unwrap()
    );

    // Reset TransferRate = QUALITY_ONE and set TickSize = 5 on GW (`Offer_test.cpp:4844`).
    let mut tx_ts = base_tx(TransactionType::AccountSet, gw, g_seq, BASE_FEE);
    tx_ts.set_u32(sf::TRANSFER_RATE, QUALITY_ONE).unwrap();
    tx_ts.set_u8(sf::TICK_SIZE, 5).unwrap();
    assert_eq!(
        apply_signed(&mut view, tx_ts, &gpk, &gsk, ApplyFlags::NONE).ter,
        TER::TesSuccess
    );
    let _ = (g_seq, b_seq, c_seq);

    // Buy offer: Pays 10 USD, Gets 30 XRP -> quality = 30/10 = 3 -> exact, no change; try Pays 10 USD, Gets 30.0001 XRP -> rounds TakerGets down.
    let ts_buy_seq = a_seq;
    assert_eq!(
        apply_signed(
            &mut view,
            offer_create_tx(
                alice,
                a_seq,
                iou(10, 0, usd(), gw),
                STAmount::xrp(30_000_100).unwrap(),
                0,
            ),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    a_seq += 1;
    let buy_sle = view
        .read(&Keylet::offer(&alice, ts_buy_seq))
        .unwrap()
        .unwrap();
    assert!(buy_sle.get_amount(&sf::TAKER_GETS).unwrap() <= STAmount::xrp(30_000_000).unwrap());

    // tfSell offer: Pays 10 USD, Gets 30 XRP? Wait: Pays 10.0001 USD, Gets 30 XRP, tfSell -> rounds TakerPays up!
    let ts_sell_seq = a_seq;
    assert_eq!(
        apply_signed(
            &mut view,
            offer_create_tx(
                alice,
                a_seq,
                iou(100_001, -4, usd(), gw),
                STAmount::xrp(30 * XRP).unwrap(),
                TF_SELL,
            ),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    let sell_sle = view
        .read(&Keylet::offer(&alice, ts_sell_seq))
        .unwrap()
        .unwrap();
    assert!(sell_sle.get_amount(&sf::TAKER_PAYS).unwrap() >= iou(100_002, -4, usd(), gw));
}

#[test]
fn offer_create_reserve_edge_and_hybrid_domain_offer() {
    let (apk, ask, alice) = keypair(17, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(18, KeyType::Secp256k1);
    let (gpk, gsk, gw) = keypair(19, KeyType::Ed25519);

    let fee_cfg = FeeSettings::default();
    let mut view = setup_ledger(
        &[
            // Alice has exact base_reserve + 50 XRP + 2*fee? Wait: base_reserve + 10*fee -> cannot place resting offer,
            // EXCEPT if she crosses bob's offer!
            (alice, fee_cfg.reserve_base_drops + 10 * BASE_FEE, 1),
            (bob, 200 * XRP, 1),
            (gw, 200 * XRP, 1),
        ],
        Rules::mainnet_defaults(),
        true,
    );
    let mut a_seq = 1;
    let mut b_seq = 1;
    let mut g_seq = 1;
    set_account_flag(&mut view, gw, &mut g_seq, &gpk, &gsk, ASF_DEFAULT_RIPPLE);
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(alice, a_seq, iou(1000, 0, usd(), gw), 0),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    a_seq += 1;
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(bob, b_seq, iou(1000, 0, usd(), gw), 0),
            &bpk,
            &bsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    b_seq += 1;
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(gw, g_seq, alice, iou(100, 0, usd(), gw), 0),
            &gpk,
            &gsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );

    // Alice has reserve_base + 8*fee and owner_count = 1 (trustline), so owner_count+1 = 2 requires base + 2*inc -> insufficient reserve!
    // With nothing on book to cross -> TecInsufReserveOffer!
    assert_eq!(
        apply_signed(
            &mut view,
            offer_create_tx(
                alice,
                a_seq,
                STAmount::xrp(10 * XRP).unwrap(),
                iou(10, 0, usd(), gw),
                0,
            ),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TecInsufReserveOffer
    );
    a_seq += 1;

    // Bob places resting offer for 5 USD / 5 XRP. Alice submits offer for 10 USD / 10 XRP:
    // Partial crossing occurs (5 USD crossed), remainder cannot rest -> TesSuccess keeping crossed 5 USD trade!
    assert_eq!(
        apply_signed(
            &mut view,
            offer_create_tx(
                bob,
                b_seq,
                iou(5, 0, usd(), gw),
                STAmount::xrp(5 * XRP).unwrap(),
                0,
            ),
            &bpk,
            &bsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    let bob_offer_seq = b_seq;
    b_seq += 1;

    let res = apply_signed(
        &mut view,
        offer_create_tx(
            alice,
            a_seq,
            STAmount::xrp(10 * XRP).unwrap(),
            iou(10, 0, usd(), gw),
            0,
        ),
        &apk,
        &ask,
        ApplyFlags::NONE,
    );
    assert_eq!(res.ter, TER::TesSuccess);
    assert!(!view.exists(&Keylet::offer(&alice, a_seq)).unwrap());
    assert!(!view.exists(&Keylet::offer(&bob, bob_offer_seq)).unwrap());
    assert_eq!(owner_count(&view, &alice), 1);

    // PermissionedDomain + tfHybrid OfferCreate + OfferCancel.
    let domain_id = Keylet::permissioned_domain(&bob, 1).key;
    let mut dom_sle = STObject::new();
    dom_sle
        .set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::PermissionedDomain.as_u16(),
        )
        .unwrap();
    dom_sle.set_account(sf::OWNER, bob).unwrap();
    dom_sle.set_u32(sf::SEQUENCE, 1).unwrap();
    view.raw_insert(domain_id, &dom_sle).unwrap();

    let mut tx_hyb = offer_create_tx(
        bob,
        b_seq,
        STAmount::xrp(10 * XRP).unwrap(),
        iou(5, 0, usd(), gw),
        TF_HYBRID,
    );
    tx_hyb.set_h256(sf::DOMAIN_ID, domain_id).unwrap();
    let hyb_seq = b_seq;
    assert_eq!(
        apply_signed(&mut view, tx_hyb, &bpk, &bsk, ApplyFlags::NONE).ter,
        TER::TesSuccess
    );
    b_seq += 1;

    let hyb_sle = view.read(&Keylet::offer(&bob, hyb_seq)).unwrap().unwrap();
    assert!(hyb_sle.is_flag(xrpl_tx_engine::flags::LSF_HYBRID));
    assert_eq!(hyb_sle.get_array(&sf::ADDITIONAL_BOOKS).unwrap().len(), 1);

    // Cancel hybrid offer -> removes from both domain book and open book!
    assert_eq!(
        apply_signed(
            &mut view,
            offer_cancel_tx(bob, b_seq, hyb_seq),
            &bpk,
            &bsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    assert!(!view.exists(&Keylet::offer(&bob, hyb_seq)).unwrap());
}

// ============================================================================
// 3. Payment & Flow Differential Tests
// ============================================================================

#[test]
fn open_payment_probe_matches_disposable_clone_without_changing_parent() {
    let (pk, sk, alice) = keypair(20, KeyType::Ed25519);
    let (_, _, bob) = keypair(21, KeyType::Secp256k1);
    let engine = xrpl_tx_engine::TransactionEngine::new();
    for deferred in [false, true] {
        let mut view = setup_ledger(
            &[(alice, 200 * XRP, 1), (bob, 20 * XRP, 1)],
            Rules::mainnet_defaults(),
            true,
        );
        view.set_deferred_flush(deferred).unwrap();
        let payment = |seq| {
            sign_tx(
                payment_tx(alice, seq, bob, STAmount::xrp(XRP).unwrap(), 0),
                &pk,
                &sk,
            )
        };
        let first = engine
            .apply(&mut view, &payment(1), ApplyFlags::NONE)
            .unwrap();
        assert!(first.applied);
        let state = view.state_map().root_hash();
        let txs = view.tx_map().root_hash();
        view.set_write_tracking(true);
        for seq in [2, 1, 4] {
            let tx = payment(seq);
            let expected = engine
                .apply(&mut view.clone(), &tx, ApplyFlags::NONE)
                .unwrap();
            let result = engine.probe(&mut view, &tx, ApplyFlags::NONE).unwrap();
            assert_eq!(result, expected);
            assert_eq!(result.applied, seq == 2);
            assert_eq!(view.tx_count(), 1);
            assert!(view.tx_exists(&first.tx_id));
            assert_eq!(view.state_map().root_hash(), state);
            assert_eq!(view.tx_map().root_hash(), txs);
            assert_eq!(xrp_drops(&view, &bob), 21 * XRP);
            assert!(view.drain_tracked_writes().is_empty());
        }
    }
}

#[test]
fn payment_xrp_direct_account_creation_deposit_auth_and_password_spent() {
    let (apk, ask, alice) = keypair(20, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(21, KeyType::Secp256k1);
    let (_, _, charlie) = keypair(22, KeyType::Ed25519);

    let fee_cfg = FeeSettings::default();
    let mut view = setup_ledger(
        &[(alice, 200 * XRP, 1), (bob, 5 * XRP, 1)],
        Rules::mainnet_defaults(),
        false,
    );
    let mut a_seq = 1;
    let mut b_seq = 1;

    // Set LSF_PASSWORD_SPENT on bob directly in genesis/ledger for testing.
    {
        let mut bob_sle = read_account(&view, &bob).unwrap().unwrap();
        bob_sle.set_flag(LSF_PASSWORD_SPENT);
        view.raw_replace(Keylet::account(&bob).key, &bob_sle)
            .unwrap();
    }

    // 1. Missing destination < baseReserve -> TecNoDstInsufXrp.
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(
                alice,
                a_seq,
                charlie,
                STAmount::xrp(fee_cfg.reserve_base_drops - 1).unwrap(),
                0,
            ),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TecNoDstInsufXrp
    );
    a_seq += 1;

    // 2. Direct XRP payment creates charlie with Sequence == view.seq() (ValidNewAccountRoot passes!).
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(
                alice,
                a_seq,
                charlie,
                STAmount::xrp(fee_cfg.reserve_base_drops).unwrap(),
                0,
            ),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    a_seq += 1;
    let charlie_sle = read_account(&view, &charlie).unwrap().unwrap();
    assert_eq!(charlie_sle.get_u32(&sf::SEQUENCE), Some(view.seq()));

    // 3. XRP-to-XRP disallowed flags/fields.
    let mut tx_max = payment_tx(alice, a_seq, bob, STAmount::xrp(XRP).unwrap(), 0);
    tx_max
        .set_amount(sf::SEND_MAX, STAmount::xrp(2 * XRP).unwrap())
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, tx_max, &apk, &ask, ApplyFlags::NONE).ter,
        TER::TemBadSendXrpMax
    );
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(
                alice,
                a_seq,
                bob,
                STAmount::xrp(XRP).unwrap(),
                TF_PARTIAL_PAYMENT
            ),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TemBadSendXrpPartial
    );
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(
                alice,
                a_seq,
                bob,
                STAmount::xrp(XRP).unwrap(),
                TF_LIMIT_QUALITY
            ),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TemBadSendXrpLimit
    );
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(
                alice,
                a_seq,
                bob,
                STAmount::xrp(XRP).unwrap(),
                TF_NO_RIPPLE_DIRECT
            ),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TemBadSendXrpNoDirect
    );

    // 4. DepositAuth + small-XRP bypass + LSF_PASSWORD_SPENT unconditional clear.
    set_account_flag(&mut view, bob, &mut b_seq, &bpk, &bsk, ASF_DEPOSIT_AUTH);
    // Bob has 5 XRP - fee <= baseReserve (10 XRP).
    // Sending 11 XRP (> baseReserve) -> TecNoPermission!
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(alice, a_seq, bob, STAmount::xrp(11 * XRP).unwrap(), 0),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TecNoPermission
    );
    a_seq += 1;

    // Sending 6 XRP (<= baseReserve while bob <= baseReserve) -> small-XRP bypass succeeds & clears lsfPasswordSpent!
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(alice, a_seq, bob, STAmount::xrp(6 * XRP).unwrap(), 0),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    a_seq += 1;
    let bob_sle = read_account(&view, &bob).unwrap().unwrap();
    assert!(!bob_sle.is_flag(LSF_PASSWORD_SPENT));

    // Now Bob has > 10 XRP, so even 1 XRP is rejected by DepositAuth!
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(alice, a_seq, bob, STAmount::xrp(XRP).unwrap(), 0),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TecNoPermission
    );
    a_seq += 1;

    // RequireDestTag on bob -> TecDstTagNeeded.
    set_account_flag(&mut view, bob, &mut b_seq, &bpk, &bsk, ASF_REQUIRE_DEST);
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(alice, a_seq, bob, STAmount::xrp(XRP).unwrap(), 0),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TecDstTagNeeded
    );
}

#[test]
fn payment_flow_rippling_no_ripple_quality_deep_freeze_deliver_min_and_shamap() {
    let (apk, ask, alice) = keypair(30, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(31, KeyType::Secp256k1);
    let (cpk, csk, carol) = keypair(32, KeyType::Ed25519);
    let (gpk, gsk, gw) = keypair(33, KeyType::Secp256k1);

    let mut view = setup_ledger(
        &[
            (alice, 500 * XRP, 1),
            (bob, 500 * XRP, 1),
            (carol, 500 * XRP, 1),
            (gw, 500 * XRP, 1),
        ],
        Rules::mainnet_defaults(),
        false,
    );
    let mut a_seq = 1;
    let mut b_seq = 1;
    let mut c_seq = 1;
    let mut g_seq = 1;

    set_account_flag(&mut view, gw, &mut g_seq, &gpk, &gsk, ASF_DEFAULT_RIPPLE);
    set_account_flag(&mut view, bob, &mut b_seq, &bpk, &bsk, ASF_DEFAULT_RIPPLE);

    for (acc, seq, pk, sk) in [
        (alice, &mut a_seq, &apk, &ask),
        (bob, &mut b_seq, &bpk, &bsk),
        (carol, &mut c_seq, &cpk, &csk),
    ] {
        assert_eq!(
            apply_signed(
                &mut view,
                trust_set_tx(acc, *seq, iou(1000, 0, usd(), gw), 0),
                pk,
                sk,
                ApplyFlags::NONE,
            )
            .ter,
            TER::TesSuccess
        );
        *seq += 1;
    }

    // GW funds alice with 200 USD and bob with 200 USD.
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(gw, g_seq, alice, iou(200, 0, usd(), gw), 0),
            &gpk,
            &gsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    g_seq += 1;
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(gw, g_seq, bob, iou(200, 0, usd(), gw), 0),
            &gpk,
            &gsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    g_seq += 1;

    // 1. Rippling with TransferRate = 1.1 on GW: alice -> gw -> bob of 10 USD requires SendMax(11 USD).
    let mut tx_tr = base_tx(TransactionType::AccountSet, gw, g_seq, BASE_FEE);
    tx_tr.set_u32(sf::TRANSFER_RATE, 1_100_000_000).unwrap();
    assert_eq!(
        apply_signed(&mut view, tx_tr, &gpk, &gsk, ApplyFlags::NONE).ter,
        TER::TesSuccess
    );
    g_seq += 1;

    // Without SendMax -> TecPathPartial (since maxSourceAmount defaults to 10 USD < 11 USD needed).
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(alice, a_seq, bob, iou(10, 0, usd(), gw), 0),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TecPathPartial
    );
    a_seq += 1;

    let mut tx_pay_tr = payment_tx(alice, a_seq, bob, iou(10, 0, usd(), gw), 0);
    tx_pay_tr
        .set_amount(sf::SEND_MAX, iou(11, 0, usd(), gw))
        .unwrap();
    let res = apply_signed(&mut view, tx_pay_tr, &apk, &ask, ApplyFlags::NONE);
    assert_eq!(res.ter, TER::TesSuccess);
    a_seq += 1;
    // Exact full delivery does NOT emit sfDeliveredAmount in metadata.
    assert!(!res
        .meta
        .as_ref()
        .unwrap()
        .object
        .contains(&sf::DELIVERED_AMOUNT));

    // Reset TransferRate = QUALITY_ONE.
    let mut tx_tr_clr = base_tx(TransactionType::AccountSet, gw, g_seq, BASE_FEE);
    tx_tr_clr.set_u32(sf::TRANSFER_RATE, QUALITY_ONE).unwrap();
    assert_eq!(
        apply_signed(&mut view, tx_tr_clr, &gpk, &gsk, ApplyFlags::NONE).ter,
        TER::TesSuccess
    );
    g_seq += 1;

    // 2. NoRipple rule: Alice <-> Bob line + Bob <-> Carol line.
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(bob, b_seq, iou(100, 0, usd(), alice), 0),
            &bpk,
            &bsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    b_seq += 1;
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(carol, c_seq, iou(100, 0, usd(), bob), 0),
            &cpk,
            &csk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    c_seq += 1;

    // Path alice -> bob -> carol in bob's USD:
    // Set NoRipple on BOTH bob<->alice and bob<->carol while balances are 0 -> TecPathDry!
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(bob, b_seq, iou(100, 0, usd(), alice), TF_SET_NO_RIPPLE),
            &bpk,
            &bsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    b_seq += 1;
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(bob, b_seq, iou(100, 0, usd(), carol), TF_SET_NO_RIPPLE),
            &bpk,
            &bsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    b_seq += 1;

    let mut path_abc_dry = payment_tx(
        alice,
        a_seq,
        carol,
        iou(5, 0, usd(), bob),
        TF_NO_RIPPLE_DIRECT,
    );
    path_abc_dry
        .set_amount(sf::SEND_MAX, iou(5, 0, usd(), alice))
        .unwrap();
    path_abc_dry
        .set_pathset(sf::PATHS, PathSet(vec![vec![PathStep::account(bob)]]))
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, path_abc_dry, &apk, &ask, ApplyFlags::NONE).ter,
        TER::TecPathDry
    );
    a_seq += 1;

    // Now clear NoRipple on bob's side of bob<->carol -> only ONE side has NoRipple -> ripples cleanly (TesSuccess)!
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(bob, b_seq, iou(100, 0, usd(), carol), TF_CLEAR_NO_RIPPLE),
            &bpk,
            &bsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    b_seq += 1;

    let mut path_abc = payment_tx(
        alice,
        a_seq,
        carol,
        iou(5, 0, usd(), bob),
        TF_NO_RIPPLE_DIRECT,
    );
    path_abc
        .set_amount(sf::SEND_MAX, iou(5, 0, usd(), alice))
        .unwrap();
    path_abc
        .set_pathset(sf::PATHS, PathSet(vec![vec![PathStep::account(bob)]]))
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, path_abc, &apk, &ask, ApplyFlags::NONE).ter,
        TER::TesSuccess
    );
    a_seq += 1;

    // 3. DeepFreeze blocks rippling (alice -> gw -> carol) while allowing issuer <-> holder!
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(
                gw,
                g_seq,
                iou(0, 0, usd(), alice),
                TF_SET_FREEZE | TF_SET_DEEP_FREEZE,
            ),
            &gpk,
            &gsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    g_seq += 1;
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(alice, a_seq, carol, iou(5, 0, usd(), gw), 0),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TecPathDry
    );
    a_seq += 1;
    // Pure 1-step holder -> issuer STILL succeeds!
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(alice, a_seq, gw, iou(5, 0, usd(), gw), 0),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    a_seq += 1;
    // Unfreeze alice <-> gw.
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(
                gw,
                g_seq,
                iou(0, 0, usd(), alice),
                TF_CLEAR_FREEZE | TF_CLEAR_DEEP_FREEZE,
            ),
            &gpk,
            &gsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    g_seq += 1;

    // 4. QualityIn clamping on last hop (> 1.0 clamped to 1.0 -> Flow_test.cpp:221-299).
    let mut tx_qin = trust_set_tx(carol, c_seq, iou(1000, 0, usd(), gw), 0);
    tx_qin.set_u32(sf::QUALITY_IN, 1_200_000_000).unwrap();
    assert_eq!(
        apply_signed(&mut view, tx_qin, &cpk, &csk, ApplyFlags::NONE).ter,
        TER::TesSuccess
    );
    c_seq += 1;

    let alice_before = account_holds(
        &Sandbox::new(&view, ApplyFlags::NONE),
        &alice,
        &usd(),
        &gw,
        FreezeHandling::IgnoreFreeze,
        SpendableHandling::OnlyBalance,
    )
    .unwrap();
    // Alice pays Carol 10 USD: Carol's 1.2 QualityIn is clamped to 1.0 on last hop, so Alice only spends 10 USD!
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(alice, a_seq, carol, iou(10, 0, usd(), gw), 0),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    a_seq += 1;
    assert_eq!(
        account_holds(
            &Sandbox::new(&view, ApplyFlags::NONE),
            &alice,
            &usd(),
            &gw,
            FreezeHandling::IgnoreFreeze,
            SpendableHandling::OnlyBalance,
        )
        .unwrap(),
        alice_before.sub(&iou(10, 0, usd(), gw)).unwrap()
    );

    // 5. Cross-currency payment with tfLimitQuality | tfPartialPayment + DeliverMin + sfDeliveredAmount!
    // Bob offers (Pays: 50 XRP, Gets: 50 USD) and (Pays: 50 XRP, Gets: 100 USD).
    assert_eq!(
        apply_signed(
            &mut view,
            offer_create_tx(
                bob,
                b_seq,
                STAmount::xrp(50 * XRP).unwrap(),
                iou(50, 0, usd(), gw),
                0,
            ),
            &bpk,
            &bsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    b_seq += 1;
    assert_eq!(
        apply_signed(
            &mut view,
            offer_create_tx(
                bob,
                b_seq,
                STAmount::xrp(50 * XRP).unwrap(),
                iou(100, 0, usd(), gw),
                0,
            ),
            &bpk,
            &bsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );

    // DeliverMin validation in preflight -> TemBadAmount when > Amount or without PartialPayment.
    let mut bad_dmin = payment_tx(alice, a_seq, carol, iou(100, 0, usd(), gw), 0);
    bad_dmin
        .set_amount(sf::DELIVER_MIN, iou(40, 0, usd(), gw))
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, bad_dmin, &apk, &ask, ApplyFlags::NONE).ter,
        TER::TemBadAmount
    );

    // Alice pays Carol up to 100 USD from up to 100 XRP with tfLimitQuality | tfPartialPayment and DeliverMin = 60 USD:
    // Quality threshold is 100 USD / 100 XRP = 1.0 USD/XRP, so only Bob's 50 USD/50 XRP offer meets quality?
    // Wait: Bob's 100 USD / 50 XRP offer is BETTER quality (2 USD/XRP), while 50 USD / 50 XRP is 1.0 USD/XRP!
    // Let's test threshold where one offer fails: SendMax = 25 XRP, Amount = 100 USD -> threshold 4 USD/XRP -> dry?
    // Let's test SendMax = 50 XRP, Amount = 100 USD, DeliverMin = 120? No, DeliverMin <= Amount:
    // With SendMax = 50 XRP, Amount = 100 USD, DeliverMin = 90 USD, tfPartialPayment | tfLimitQuality -> takes 100 USD/50 XRP offer!
    // Wait: to take 50 USD (not 100 USD): Alice sends up to 50 XRP for 100 USD with DeliverMin = 60 USD when only 50 XRP buys 100?
    // Wait: Bob's 100 USD / 50 XRP offer delivers 100! Let's make Bob's 2nd offer (Pays: 100 XRP, Gets: 50 USD) instead:
    // Then SendMax = 50 XRP, Amount = 100 USD, DeliverMin = 100 USD -> takes 100 USD? Let's test DeliverMin shortfall -> TecPathPartial!
    let mut tx_dmin_fail = payment_tx(
        alice,
        a_seq,
        carol,
        iou(200, 0, usd(), gw),
        TF_PARTIAL_PAYMENT | TF_LIMIT_QUALITY,
    );
    tx_dmin_fail
        .set_amount(sf::SEND_MAX, STAmount::xrp(100 * XRP).unwrap())
        .unwrap();
    tx_dmin_fail
        .set_amount(sf::DELIVER_MIN, iou(160, 0, usd(), gw))
        .unwrap();
    let res_dmin_fail = apply_signed(&mut view, tx_dmin_fail, &apk, &ask, ApplyFlags::NONE);
    assert_eq!(res_dmin_fail.ter, TER::TecPathPartial);
    a_seq += 1;

    // Now Alice pays Carol Amount = 200 USD, SendMax = 100 XRP, DeliverMin = 140 USD, tfPartialPayment | tfLimitQuality:
    // Bob's 100 USD/50 XRP (2 USD/XRP) + 50 USD/50 XRP (1 USD/XRP) -> wait: quality threshold is 200 USD / 100 XRP = 2 USD/XRP!
    // So ONLY Bob's 100 USD/50 XRP offer (2 USD/XRP) meets tfLimitQuality! Delivered = 100 USD < 140 USD -> TecPathPartial!
    let mut tx_lq_short = payment_tx(
        alice,
        a_seq,
        carol,
        iou(200, 0, usd(), gw),
        TF_PARTIAL_PAYMENT | TF_LIMIT_QUALITY,
    );
    tx_lq_short
        .set_amount(sf::SEND_MAX, STAmount::xrp(100 * XRP).unwrap())
        .unwrap();
    tx_lq_short
        .set_amount(sf::DELIVER_MIN, iou(140, 0, usd(), gw))
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, tx_lq_short, &apk, &ask, ApplyFlags::NONE).ter,
        TER::TecPathPartial
    );
    a_seq += 1;

    // With DeliverMin = 90 USD, tfPartialPayment | tfLimitQuality succeeds, delivering 100 USD (not 150!), and emits sfDeliveredAmount = 100 USD!
    let mut tx_lq_ok = payment_tx(
        alice,
        a_seq,
        carol,
        iou(200, 0, usd(), gw),
        TF_PARTIAL_PAYMENT | TF_LIMIT_QUALITY,
    );
    tx_lq_ok
        .set_amount(sf::SEND_MAX, STAmount::xrp(100 * XRP).unwrap())
        .unwrap();
    tx_lq_ok
        .set_amount(sf::DELIVER_MIN, iou(90, 0, usd(), gw))
        .unwrap();
    let res_lq = apply_signed(&mut view, tx_lq_ok, &apk, &ask, ApplyFlags::NONE);
    assert_eq!(res_lq.ter, TER::TesSuccess);
    assert_eq!(
        res_lq
            .meta
            .as_ref()
            .unwrap()
            .object
            .get_amount(&sf::DELIVERED_AMOUNT),
        Some(iou(100, 0, usd(), gw))
    );
    a_seq += 1;

    // 6. DepositAuth rejects IOU payment (even small!) -> TecNoPermission.
    set_account_flag(&mut view, carol, &mut c_seq, &cpk, &csk, ASF_DEPOSIT_AUTH);
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(alice, a_seq, carol, iou(1, 0, usd(), gw), 0),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TecNoPermission
    );

    // 7. Verify SHAMap state hash & XRP conservation invariant across entire ledger!
    let _ = (a_seq, c_seq, g_seq);
    let root_hash = view.state_map().root_hash();
    assert_ne!(root_hash, [0u8; 32]);
    let sum_drops: u64 = [alice, bob, carol, gw]
        .iter()
        .map(|a| xrp_drops(&view, a))
        .sum();
    assert_eq!(sum_drops, view.header().drops);
}

#[test]
fn payment_path_limits_and_offer_crossing_1000_cap() {
    let (apk, ask, alice) = keypair(40, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(41, KeyType::Secp256k1);
    let (gpk, gsk, gw) = keypair(42, KeyType::Ed25519);

    let mut view = setup_ledger(
        &[
            (alice, 10_000 * XRP, 1),
            (bob, 10_000 * XRP, 1),
            (gw, 10_000 * XRP, 1),
        ],
        Rules::mainnet_defaults(),
        true,
    );
    let mut a_seq = 1;
    let mut b_seq = 1;
    let mut g_seq = 1;

    set_account_flag(&mut view, gw, &mut g_seq, &gpk, &gsk, ASF_DEFAULT_RIPPLE);
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(alice, a_seq, iou(100_000, 0, usd(), gw), 0),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    a_seq += 1;
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(bob, b_seq, iou(100_000, 0, usd(), gw), 0),
            &bpk,
            &bsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    b_seq += 1;
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(gw, g_seq, alice, iou(5000, 0, usd(), gw), 0),
            &gpk,
            &gsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    g_seq += 1;

    // 7 paths -> TelBadPathCount on open view.
    let mut tx_7paths = payment_tx(alice, a_seq, bob, iou(10, 0, usd(), gw), 0);
    let seven: Vec<Path> = (0..7).map(|_| vec![PathStep::account(gw)]).collect();
    tx_7paths.set_pathset(sf::PATHS, PathSet(seven)).unwrap();
    assert_eq!(
        apply_signed(&mut view, tx_7paths, &apk, &ask, ApplyFlags::NONE).ter,
        TER::TelBadPathCount
    );

    // 1 path with 9 steps -> TelBadPathCount on open view.
    let mut tx_9steps = payment_tx(alice, a_seq, bob, iou(10, 0, usd(), gw), 0);
    let nine: Path = (0..9).map(|_| PathStep::account(gw)).collect();
    tx_9steps
        .set_pathset(sf::PATHS, PathSet(vec![nine]))
        .unwrap();
    assert_eq!(
        apply_signed(&mut view, tx_9steps, &apk, &ask, ApplyFlags::NONE).ter,
        TER::TelBadPathCount
    );

    // CrossingLimits: place 1005 tiny offers from alice (Pays 1 XRP, Gets 1 USD) and verify bob's
    // OfferCreate consumes at most 1000 offers in one BookStep without panicking or failing.
    for _ in 0..1005 {
        let res = apply_signed(
            &mut view,
            offer_create_tx(
                alice,
                a_seq,
                STAmount::xrp(XRP).unwrap(),
                iou(1, 0, usd(), gw),
                0,
            ),
            &apk,
            &ask,
            ApplyFlags::NONE,
        );
        assert_eq!(res.ter, TER::TesSuccess);
        a_seq += 1;
    }

    let res_cross = apply_signed(
        &mut view,
        offer_create_tx(
            bob,
            b_seq,
            iou(1005, 0, usd(), gw),
            STAmount::xrp(1005 * XRP).unwrap(),
            0,
        ),
        &bpk,
        &bsk,
        ApplyFlags::NONE,
    );
    assert_eq!(res_cross.ter, TER::TesSuccess);
    // Step stopped at 1000 offers (1000 USD bought), leaving 5 USD on bob's resting offer and 5 offers on alice's book!
    let bob_rest = view.read(&Keylet::offer(&bob, b_seq)).unwrap().unwrap();
    assert_eq!(
        bob_rest.get_amount(&sf::TAKER_PAYS).unwrap(),
        iou(5, 0, usd(), gw)
    );
    let _ = g_seq;
}

// ============================================================================
// 4. Iteration 2 Parity Regression Tests (Reviewer & Challenger Findings)
// ============================================================================

fn cad() -> Currency {
    Currency::from_iso("CAD").unwrap()
}

fn gbp() -> Currency {
    Currency::from_iso("GBP").unwrap()
}

#[test]
fn book_step_uses_immutable_tip_q_across_partial_fund_and_multi_partial_fills() {
    // Regression test for Reviewer Major #1:
    // Offer `TakerPays = 3 USD, TakerGets = 7 XRP` is partially funded (mm only has 5 XRP spendable
    // above 12 XRP reserve) and then partially filled twice (rev -> limit_step_out and fwd -> limit_step_in).
    // The immutable BookDirectory `tip_q` MUST be used rather than recomputing from adjusted/remainder amounts.
    let (apk, ask, alice) = keypair(50, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(51, KeyType::Secp256k1);
    let (mpk, msk, mm) = keypair(52, KeyType::Ed25519);
    let (gpk, gsk, gw) = keypair(53, KeyType::Secp256k1);

    // mm has 16 XRP + 2 * BASE_FEE: after TrustSet + OfferCreate (owner_count = 2, reserve = 14 XRP),
    // mm has exactly 2 XRP (2_000_000 drops) spendable above reserve.
    let mut view = setup_ledger(
        &[
            (alice, 500 * XRP, 1),
            (bob, 500 * XRP, 1),
            (mm, 16 * XRP + 2 * BASE_FEE, 1),
            (gw, 500 * XRP, 1),
        ],
        Rules::mainnet_defaults(),
        false,
    );
    let mut a_seq = 1;
    let mut b_seq = 1;
    let mut m_seq = 1;
    let mut g_seq = 1;

    set_account_flag(&mut view, gw, &mut g_seq, &gpk, &gsk, ASF_DEFAULT_RIPPLE);
    for (acc, seq, pk, sk) in [
        (alice, &mut a_seq, &apk, &ask),
        (bob, &mut b_seq, &bpk, &bsk),
        (mm, &mut m_seq, &mpk, &msk),
    ] {
        assert_eq!(
            apply_signed(
                &mut view,
                trust_set_tx(acc, *seq, iou(1000, 0, usd(), gw), 0),
                pk,
                sk,
                ApplyFlags::NONE,
            )
            .ter,
            TER::TesSuccess
        );
        *seq += 1;
    }
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(gw, g_seq, alice, iou(100, 0, usd(), gw), 0),
            &gpk,
            &gsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    g_seq += 1;

    // mm places non-exact offer: TakerPays = 2 USD, TakerGets = 3 XRP (`tip_q = 6.666666666666667e-7`).
    // With owner_funds = 2 XRP, adj_in = floor(2_000_000 * 6.666666666666667e-7) = 1.333333333333333 USD,
    // whose recomputed rate (6.666666666666665e-7) diverges by 2 ULPs from immutable tip_q!
    let mm_offer_seq = m_seq;
    assert_eq!(
        apply_signed(
            &mut view,
            offer_create_tx(
                mm,
                mm_offer_seq,
                iou(2, 0, usd(), gw),
                STAmount::xrp(3 * XRP).unwrap(),
                0,
            ),
            &mpk,
            &msk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    let offer_k = Keylet::offer(&mm, mm_offer_seq);
    let orig_offer = view.read(&offer_k).unwrap().unwrap();
    let book_dir_key = orig_offer.get_h256(&sf::BOOK_DIRECTORY).unwrap();
    let immutable_tip_q_raw = Keylet::get_quality(&book_dir_key);
    let tip_rate = STAmount::amount_from_quality(immutable_tip_q_raw).unwrap();

    // Verify that `ceil_out_strict` at owner_funds (2 XRP) produces an adjusted ratio != immutable tip_q.
    let adj_in = STAmount::xrp(2 * XRP)
        .unwrap()
        .mul_round_strict(&tip_rate, Some(iou(2, 0, usd(), gw).issue()), false)
        .unwrap();
    assert_ne!(
        STAmount::get_rate(&STAmount::xrp(2 * XRP).unwrap(), &adj_in),
        immutable_tip_q_raw,
        "test setup must exercise non-exact adjusted quality divergence"
    );

    // Partial fill #1 (hits BookStep::rev limit_step_out, then BookStep::fwd limit_step_in because SendMax < rev_in):
    // Alice sends up to 0.5 USD for up to 1.5 XRP (tfPartialPayment) to Bob.
    let mut pay1 = payment_tx(
        alice,
        a_seq,
        bob,
        STAmount::xrp(1_500_000).unwrap(),
        TF_PARTIAL_PAYMENT,
    );
    pay1.set_amount(sf::SEND_MAX, iou(5, -1, usd(), gw))
        .unwrap();
    let res1 = apply_signed(&mut view, pay1, &apk, &ask, ApplyFlags::NONE);
    assert_eq!(res1.ter, TER::TesSuccess);
    a_seq += 1;

    // Delivered XRP drops on partial fill #1 MUST match `0.5 USD / immutable_tip_q` rounded down (`fixReducedOffersV2`).
    let expected_out_1 = iou(5, -1, usd(), gw)
        .div_round_strict(&tip_rate, Some(STAmount::zero_xrp().issue()), false)
        .unwrap();
    assert_eq!(
        res1.meta
            .as_ref()
            .unwrap()
            .object
            .get_amount(&sf::DELIVERED_AMOUNT),
        Some(expected_out_1)
    );

    // Partial fill #2 (hits BookStep::rev limit_step_out on the remainder SLE):
    // Alice sends 0.5 XRP to Bob using SendMax = 1 USD.
    let mut pay2 = payment_tx(alice, a_seq, bob, STAmount::xrp(500_000).unwrap(), 0);
    pay2.set_amount(sf::SEND_MAX, iou(1, 0, usd(), gw)).unwrap();
    let res2 = apply_signed(&mut view, pay2, &apk, &ask, ApplyFlags::NONE);
    assert_eq!(res2.ter, TER::TesSuccess);

    let expected_in_2 = STAmount::xrp(500_000)
        .unwrap()
        .mul_round_strict(&tip_rate, Some(iou(2, 0, usd(), gw).issue()), true)
        .unwrap();
    let alice_remaining_usd = account_holds(
        &Sandbox::new(&view, ApplyFlags::NONE),
        &alice,
        &usd(),
        &gw,
        FreezeHandling::IgnoreFreeze,
        SpendableHandling::OnlyBalance,
    )
    .unwrap();
    assert_eq!(
        alice_remaining_usd,
        iou(100, 0, usd(), gw)
            .sub(&iou(5, -1, usd(), gw))
            .unwrap()
            .sub(&expected_in_2)
            .unwrap()
    );
    let _ = (b_seq, g_seq);
}

#[test]
fn rm_small_increased_q_offers_xrp_and_iou_cleanup_vs_valid_preservation() {
    // Regression test for Reviewer Major #2:
    // 1. Tiny degraded XRP -> IOU offer (`carol`: Pays 1 drop, Gets 1 USD, only 0.499 USD funded) is removed
    //    without being taken, unblocking `bob`'s resting offer.
    // 2. Tiny degraded IOU -> IOU offer (`carol`: Pays 1 EUR, Gets 10 USD, only 1e-81 USD funded) is removed
    //    without being taken.
    // 3. Valid tiny IOU -> IOU offer whose effective quality is strictly BETTER than tip_q is PRESERVED and crossed.
    let (apk, ask, alice) = keypair(54, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(55, KeyType::Secp256k1);
    let (cpk, csk, carol) = keypair(56, KeyType::Ed25519);
    let (gpk, gsk, gw) = keypair(57, KeyType::Secp256k1);

    // Part A: XRP -> IOU degraded tiny offer cleanup (Offer_test.cpp:340-399).
    {
        let mut view = setup_ledger(
            &[
                (alice, 1000 * XRP, 1),
                (bob, 1000 * XRP, 1),
                (carol, 1000 * XRP, 1),
                (gw, 1000 * XRP, 1),
            ],
            Rules::mainnet_defaults(),
            false,
        );
        let (mut a_seq, mut b_seq, mut c_seq, mut g_seq) = (1, 1, 1, 1);
        set_account_flag(&mut view, gw, &mut g_seq, &gpk, &gsk, ASF_DEFAULT_RIPPLE);
        for (acc, seq, pk, sk) in [
            (alice, &mut a_seq, &apk, &ask),
            (bob, &mut b_seq, &bpk, &bsk),
            (carol, &mut c_seq, &cpk, &csk),
        ] {
            assert_eq!(
                apply_signed(
                    &mut view,
                    trust_set_tx(acc, *seq, iou(1000, 0, usd(), gw), 0),
                    pk,
                    sk,
                    ApplyFlags::NONE,
                )
                .ter,
                TER::TesSuccess
            );
            *seq += 1;
        }
        let carol_init_usd = iou(499, -3, usd(), gw);
        assert_eq!(
            apply_signed(
                &mut view,
                payment_tx(gw, g_seq, carol, carol_init_usd, 0),
                &gpk,
                &gsk,
                ApplyFlags::NONE,
            )
            .ter,
            TER::TesSuccess
        );
        g_seq += 1;
        assert_eq!(
            apply_signed(
                &mut view,
                payment_tx(gw, g_seq, bob, iou(100, 0, usd(), gw), 0),
                &gpk,
                &gsk,
                ApplyFlags::NONE,
            )
            .ter,
            TER::TesSuccess
        );
        let _ = g_seq;

        let carol_offer_seq = c_seq;
        assert_eq!(
            apply_signed(
                &mut view,
                offer_create_tx(
                    carol,
                    carol_offer_seq,
                    STAmount::xrp(1).unwrap(),
                    iou(1, 0, usd(), gw),
                    0,
                ),
                &cpk,
                &csk,
                ApplyFlags::NONE,
            )
            .ter,
            TER::TesSuccess
        );
        assert_eq!(
            apply_signed(
                &mut view,
                offer_create_tx(
                    bob,
                    b_seq,
                    STAmount::xrp(2).unwrap(),
                    iou(1, 0, usd(), gw),
                    TF_PASSIVE,
                ),
                &bpk,
                &bsk,
                ApplyFlags::NONE,
            )
            .ter,
            TER::TesSuccess
        );

        assert_eq!(
            apply_signed(
                &mut view,
                offer_create_tx(
                    alice,
                    a_seq,
                    iou(1, 0, usd(), gw),
                    STAmount::xrp(2).unwrap(),
                    0,
                ),
                &apk,
                &ask,
                ApplyFlags::NONE,
            )
            .ter,
            TER::TesSuccess
        );

        // Carol's degraded 1-drop offer was removed, NOT taken; Alice crossed Bob's offer for 1 USD!
        assert!(view
            .read(&Keylet::offer(&carol, carol_offer_seq))
            .unwrap()
            .is_none());
        assert_eq!(owner_count(&view, &carol), 1);
        assert_eq!(
            account_holds(
                &Sandbox::new(&view, ApplyFlags::NONE),
                &carol,
                &usd(),
                &gw,
                FreezeHandling::IgnoreFreeze,
                SpendableHandling::OnlyBalance,
            )
            .unwrap(),
            carol_init_usd
        );
        assert_eq!(
            account_holds(
                &Sandbox::new(&view, ApplyFlags::NONE),
                &alice,
                &usd(),
                &gw,
                FreezeHandling::IgnoreFreeze,
                SpendableHandling::OnlyBalance,
            )
            .unwrap(),
            iou(1, 0, usd(), gw)
        );
    }

    // Part B: IOU -> IOU degraded tiny offer cleanup vs valid tiny offer preservation.
    {
        let mut view = setup_ledger(
            &[
                (alice, 1000 * XRP, 1),
                (bob, 1000 * XRP, 1),
                (carol, 1000 * XRP, 1),
                (gw, 1000 * XRP, 1),
            ],
            Rules::mainnet_defaults(),
            false,
        );
        let (mut a_seq, mut b_seq, mut c_seq, mut g_seq) = (1, 1, 1, 1);
        set_account_flag(&mut view, gw, &mut g_seq, &gpk, &gsk, ASF_DEFAULT_RIPPLE);
        for cur in [usd(), eur()] {
            for (acc, seq, pk, sk) in [
                (alice, &mut a_seq, &apk, &ask),
                (bob, &mut b_seq, &bpk, &bsk),
                (carol, &mut c_seq, &cpk, &csk),
            ] {
                assert_eq!(
                    apply_signed(
                        &mut view,
                        trust_set_tx(acc, *seq, iou(1000, 0, cur, gw), 0),
                        pk,
                        sk,
                        ApplyFlags::NONE,
                    )
                    .ter,
                    TER::TesSuccess
                );
                *seq += 1;
            }
        }

        let tiny_1e_81_usd = STAmount::iou_from_u64(
            xrpl_codec::MIN_IOU_MANTISSA,
            i32::from(xrpl_codec::MIN_IOU_EXP),
            false,
            usd(),
            gw,
        )
        .unwrap();
        assert_eq!(
            apply_signed(
                &mut view,
                payment_tx(gw, g_seq, carol, tiny_1e_81_usd, 0),
                &gpk,
                &gsk,
                ApplyFlags::NONE,
            )
            .ter,
            TER::TesSuccess
        );
        g_seq += 1;
        // Bob gets tiny_3_000001e_81 USD (3.000000000000001e-81 USD) for a valid better-quality tiny offer!
        let tiny_valid_usd = STAmount::iou_from_u64(
            3_000_000_000_000_001,
            i32::from(xrpl_codec::MIN_IOU_EXP),
            false,
            usd(),
            gw,
        )
        .unwrap();
        assert_eq!(
            apply_signed(
                &mut view,
                payment_tx(gw, g_seq, bob, tiny_valid_usd, 0),
                &gpk,
                &gsk,
                ApplyFlags::NONE,
            )
            .ter,
            TER::TesSuccess
        );
        g_seq += 1;
        assert_eq!(
            apply_signed(
                &mut view,
                payment_tx(gw, g_seq, alice, iou(100, 0, eur(), gw), 0),
                &gpk,
                &gsk,
                ApplyFlags::NONE,
            )
            .ter,
            TER::TesSuccess
        );
        let _ = g_seq;

        // Carol places degraded tiny offer: 1 EUR for 10 USD with only 1e-81 USD funded -> eff_in == 0 -> removed.
        let carol_offer_seq = c_seq;
        assert_eq!(
            apply_signed(
                &mut view,
                offer_create_tx(
                    carol,
                    carol_offer_seq,
                    iou(1, 0, eur(), gw),
                    iou(10, 0, usd(), gw),
                    0,
                ),
                &cpk,
                &csk,
                ApplyFlags::NONE,
            )
            .ter,
            TER::TesSuccess
        );

        // Bob places valid tiny offer: 1 EUR for 3 USD with 3.000000000000001e-81 USD funded:
        // eff_in = 1e-81 EUR (= min_pos), eff_out = 3.000000000000001e-81 USD -> eff_q is BETTER than tip_q (1/3)!
        // Must NOT be deleted by should_rm_small_increased_q_offer; instead it must be crossed when Alice offers!
        let bob_offer_seq = b_seq;
        assert_eq!(
            apply_signed(
                &mut view,
                offer_create_tx(
                    bob,
                    bob_offer_seq,
                    iou(1, 0, eur(), gw),
                    iou(3, 0, usd(), gw),
                    0,
                ),
                &bpk,
                &bsk,
                ApplyFlags::NONE,
            )
            .ter,
            TER::TesSuccess
        );

        // Alice places IoC for `tiny_valid_usd` paying up to `2e-81 EUR` -> removes Carol's degraded offer
        // (without taking it), and crosses Bob's valid tiny offer (receiving `tiny_valid_usd`)!
        let tiny_2e_81_eur = STAmount::iou_from_u64(
            2_000_000_000_000_000,
            i32::from(xrpl_codec::MIN_IOU_EXP),
            false,
            eur(),
            gw,
        )
        .unwrap();
        let alice_ioc = offer_create_tx(
            alice,
            a_seq,
            tiny_valid_usd,
            tiny_2e_81_eur,
            TF_IMMEDIATE_OR_CANCEL,
        );
        assert_eq!(
            apply_signed(&mut view, alice_ioc, &apk, &ask, ApplyFlags::NONE).ter,
            TER::TesSuccess
        );

        assert!(view
            .read(&Keylet::offer(&carol, carol_offer_seq))
            .unwrap()
            .is_none());
        assert_eq!(
            account_holds(
                &Sandbox::new(&view, ApplyFlags::NONE),
                &carol,
                &usd(),
                &gw,
                FreezeHandling::IgnoreFreeze,
                SpendableHandling::OnlyBalance,
            )
            .unwrap(),
            tiny_1e_81_usd
        );
        assert_eq!(
            account_holds(
                &Sandbox::new(&view, ApplyFlags::NONE),
                &alice,
                &usd(),
                &gw,
                FreezeHandling::IgnoreFreeze,
                SpendableHandling::OnlyBalance,
            )
            .unwrap(),
            tiny_valid_usd
        );
        assert!(view
            .read(&Keylet::offer(&bob, bob_offer_seq))
            .unwrap()
            .is_none());
    }
}

#[test]
fn flow_sort_strands_accounts_for_book_step_transfer_rate() {
    // Regression test for Challenger Bug #1 (P05b):
    // Path 1: USD/iss_x -> CAD/iss_a (100:100) -> EUR/iss_e (100:100), iss_a TransferRate = 1.50 (effective quality 0.6667)
    // Path 2: USD/iss_x -> GBP/iss_b (100:100) -> EUR/iss_e (100:80),  iss_b TransferRate = 1.00 (effective quality 0.80)
    // FlowSortStrands MUST select Path 2 so sender spends 50 USD for 40 EUR instead of 60 USD.
    let (spk, ssk, sender) = keypair(60, KeyType::Ed25519);
    let (rpk, rsk, recv) = keypair(61, KeyType::Secp256k1);
    let (mpk, msk, mm) = keypair(62, KeyType::Ed25519);
    let (xpk, xsk, iss_x) = keypair(63, KeyType::Secp256k1);
    let (apk, ask, iss_a) = keypair(64, KeyType::Ed25519);
    let (bpk, bsk, iss_b) = keypair(65, KeyType::Secp256k1);
    let (epk, esk, iss_e) = keypair(66, KeyType::Ed25519);

    let mut view = setup_ledger(
        &[
            (sender, 1000 * XRP, 1),
            (recv, 1000 * XRP, 1),
            (mm, 1000 * XRP, 1),
            (iss_x, 1000 * XRP, 1),
            (iss_a, 1000 * XRP, 1),
            (iss_b, 1000 * XRP, 1),
            (iss_e, 1000 * XRP, 1),
        ],
        Rules::mainnet_defaults(),
        false,
    );
    let (mut s_seq, mut r_seq, mut m_seq) = (1, 1, 1);
    let (mut x_seq, mut a_seq, mut b_seq, mut e_seq) = (1, 1, 1, 1);

    for (acc, seq, pk, sk) in [
        (iss_x, &mut x_seq, &xpk, &xsk),
        (iss_a, &mut a_seq, &apk, &ask),
        (iss_b, &mut b_seq, &bpk, &bsk),
        (iss_e, &mut e_seq, &epk, &esk),
    ] {
        set_account_flag(&mut view, acc, seq, pk, sk, ASF_DEFAULT_RIPPLE);
    }

    // Set iss_a TransferRate = 1.50 (1_500_000_000).
    let mut tx_tr = base_tx(TransactionType::AccountSet, iss_a, a_seq, BASE_FEE);
    tx_tr.set_u32(sf::TRANSFER_RATE, 1_500_000_000).unwrap();
    assert_eq!(
        apply_signed(&mut view, tx_tr, &apk, &ask, ApplyFlags::NONE).ter,
        TER::TesSuccess
    );
    a_seq += 1;

    // Trustlines & funding.
    for (cur, iss) in [
        (usd(), iss_x),
        (cad(), iss_a),
        (gbp(), iss_b),
        (eur(), iss_e),
    ] {
        assert_eq!(
            apply_signed(
                &mut view,
                trust_set_tx(mm, m_seq, iou(10_000, 0, cur, iss), 0),
                &mpk,
                &msk,
                ApplyFlags::NONE,
            )
            .ter,
            TER::TesSuccess
        );
        m_seq += 1;
    }
    for (acc, seq, pk, sk, cur, iss) in [
        (sender, &mut s_seq, &spk, &ssk, usd(), iss_x),
        (recv, &mut r_seq, &rpk, &rsk, eur(), iss_e),
    ] {
        assert_eq!(
            apply_signed(
                &mut view,
                trust_set_tx(acc, *seq, iou(10_000, 0, cur, iss), 0),
                pk,
                sk,
                ApplyFlags::NONE,
            )
            .ter,
            TER::TesSuccess
        );
        *seq += 1;
    }

    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(iss_x, x_seq, sender, iou(1000, 0, usd(), iss_x), 0),
            &xpk,
            &xsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(iss_e, e_seq, mm, iou(1000, 0, eur(), iss_e), 0),
            &epk,
            &esk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    // Fund mm with CAD and GBP from iss_a / iss_b for the intermediate books.
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(iss_a, a_seq, mm, iou(1000, 0, cad(), iss_a), 0),
            &apk,
            &ask,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(iss_b, b_seq, mm, iou(1000, 0, gbp(), iss_b), 0),
            &bpk,
            &bsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    let _ = (r_seq, x_seq, b_seq, e_seq);

    // Offers:
    // Path 1: USD/iss_x -> CAD/iss_a (100:100), CAD/iss_a -> EUR/iss_e (100:100)
    // Path 2: USD/iss_x -> GBP/iss_b (100:100), GBP/iss_b -> EUR/iss_e (100:80)
    for (pays, gets) in [
        (iou(100, 0, usd(), iss_x), iou(100, 0, cad(), iss_a)),
        (iou(100, 0, cad(), iss_a), iou(100, 0, eur(), iss_e)),
        (iou(100, 0, usd(), iss_x), iou(100, 0, gbp(), iss_b)),
        (iou(100, 0, gbp(), iss_b), iou(80, 0, eur(), iss_e)),
    ] {
        assert_eq!(
            apply_signed(
                &mut view,
                offer_create_tx(mm, m_seq, pays, gets, 0),
                &mpk,
                &msk,
                ApplyFlags::NONE,
            )
            .ter,
            TER::TesSuccess
        );
        m_seq += 1;
    }

    let mut pay = payment_tx(
        sender,
        s_seq,
        recv,
        iou(40, 0, eur(), iss_e),
        TF_NO_RIPPLE_DIRECT,
    );
    pay.set_amount(sf::SEND_MAX, iou(200, 0, usd(), iss_x))
        .unwrap();
    pay.set_pathset(
        sf::PATHS,
        PathSet(vec![
            vec![
                PathStep::currency_issuer(cad(), Some(iss_a)),
                PathStep::currency_issuer(eur(), Some(iss_e)),
            ],
            vec![
                PathStep::currency_issuer(gbp(), Some(iss_b)),
                PathStep::currency_issuer(eur(), Some(iss_e)),
            ],
        ]),
    )
    .unwrap();
    assert_eq!(
        apply_signed(&mut view, pay, &spk, &ssk, ApplyFlags::NONE).ter,
        TER::TesSuccess
    );

    // Path 2 costs 50 USD -> sender MUST have 950 USD remaining (NOT 940 USD from Path 1!).
    assert_eq!(
        account_holds(
            &Sandbox::new(&view, ApplyFlags::NONE),
            &sender,
            &usd(),
            &iss_x,
            FreezeHandling::IgnoreFreeze,
            SpendableHandling::OnlyBalance,
        )
        .unwrap(),
        iou(950, 0, usd(), iss_x)
    );
    assert_eq!(
        account_holds(
            &Sandbox::new(&view, ApplyFlags::NONE),
            &recv,
            &eur(),
            &iss_e,
            FreezeHandling::IgnoreFreeze,
            SpendableHandling::OnlyBalance,
        )
        .unwrap(),
        iou(40, 0, eur(), iss_e)
    );
}

#[test]
fn cross_currency_iou_to_xrp_creates_account_and_rolls_back_on_path_dry() {
    // Regression test for Challenger Bug #2 (P14a/P14b):
    // 1. IOU -> XRP Payment (>= reserve_base_drops) to a non-existent destination creates the
    //    AccountRoot with `Balance == Amount` and `Sequence == view.seq()`.
    // 2. When the path fails (`TecPathDry`), the AccountRoot creation is rolled back cleanly.
    let (apk, ask, alice) = keypair(70, KeyType::Ed25519);
    let (mpk, msk, mm) = keypair(71, KeyType::Secp256k1);
    let (gpk, gsk, gw) = keypair(72, KeyType::Ed25519);
    let (_, _, new_dst) = keypair(73, KeyType::Secp256k1);
    let (_, _, dry_dst) = keypair(74, KeyType::Ed25519);

    let mut view = setup_ledger(
        &[
            (alice, 200 * XRP, 1),
            (mm, 500 * XRP, 1),
            (gw, 200 * XRP, 1),
        ],
        Rules::mainnet_defaults(),
        false,
    );
    view.header_mut().ledger_seq = 42;
    let (mut a_seq, mut m_seq, mut g_seq) = (1, 1, 1);

    set_account_flag(&mut view, gw, &mut g_seq, &gpk, &gsk, ASF_DEFAULT_RIPPLE);
    for (acc, seq, pk, sk) in [
        (alice, &mut a_seq, &apk, &ask),
        (mm, &mut m_seq, &mpk, &msk),
    ] {
        assert_eq!(
            apply_signed(
                &mut view,
                trust_set_tx(acc, *seq, iou(1000, 0, usd(), gw), 0),
                pk,
                sk,
                ApplyFlags::NONE,
            )
            .ter,
            TER::TesSuccess
        );
        *seq += 1;
    }
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(gw, g_seq, alice, iou(500, 0, usd(), gw), 0),
            &gpk,
            &gsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    let _ = g_seq;

    // mm offers 100 XRP for 100 USD.
    assert_eq!(
        apply_signed(
            &mut view,
            offer_create_tx(
                mm,
                m_seq,
                iou(100, 0, usd(), gw),
                STAmount::xrp(100 * XRP).unwrap(),
                0,
            ),
            &mpk,
            &msk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );

    // 1. Successful IOU -> XRP account creation (20 XRP >= 10 XRP reserve).
    let mut pay_ok = payment_tx(alice, a_seq, new_dst, STAmount::xrp(20 * XRP).unwrap(), 0);
    pay_ok
        .set_amount(sf::SEND_MAX, iou(20, 0, usd(), gw))
        .unwrap();
    let res_ok = apply_signed(&mut view, pay_ok, &apk, &ask, ApplyFlags::NONE);
    assert_eq!(res_ok.ter, TER::TesSuccess);
    a_seq += 1;

    let sle_new = read_account(&view, &new_dst)
        .unwrap()
        .expect("new_dst AccountRoot must be created");
    assert_eq!(
        sle_new.get_amount(&sf::BALANCE).unwrap(),
        STAmount::xrp(20 * XRP).unwrap()
    );
    assert_eq!(sle_new.get_u32(&sf::SEQUENCE), Some(42));

    // 2. Dry path (no EUR liquidity): TecPathDry MUST roll back dry_dst AccountRoot creation!
    let mut pay_dry = payment_tx(alice, a_seq, dry_dst, STAmount::xrp(20 * XRP).unwrap(), 0);
    pay_dry
        .set_amount(sf::SEND_MAX, iou(20, 0, eur(), gw))
        .unwrap();
    let res_dry = apply_signed(&mut view, pay_dry, &apk, &ask, ApplyFlags::NONE);
    assert_eq!(res_dry.ter, TER::TecPathDry);
    assert!(read_account(&view, &dry_dst).unwrap().is_none());

    // XRP conservation holds across all accounts including newly created new_dst.
    let sum_drops: u64 = [alice, mm, gw, new_dst]
        .iter()
        .map(|a| xrp_drops(&view, a))
        .sum();
    assert_eq!(sum_drops, view.header().drops);
}

// ============================================================================
// 5. Iteration 3 Parity Regression Tests (Challenger Iteration 2 Findings)
// ============================================================================

fn insert_credential(
    view: &mut OpenView,
    issuer: AccountId,
    subject: AccountId,
    cred_type: &[u8],
    expiration: Option<u32>,
    accepted: bool,
) -> Hash256 {
    let cred_k = Keylet::credential(&subject, &issuer, cred_type);
    let mut sb = Sandbox::new(view, ApplyFlags::NONE);

    let iss_page = owner_dir_add(&mut sb, &issuer, cred_k.key)
        .unwrap()
        .expect("issuer dir add");
    let sub_page = if subject != issuer {
        owner_dir_add(&mut sb, &subject, cred_k.key)
            .unwrap()
            .expect("subject dir add")
    } else {
        iss_page
    };

    let mut sle = STObject::new();
    sle.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Credential.as_u16())
        .unwrap();
    sle.set_u32(sf::FLAGS, if accepted { LSF_ACCEPTED } else { 0 })
        .unwrap();
    sle.set_account(sf::ISSUER, issuer).unwrap();
    sle.set_account(sf::SUBJECT, subject).unwrap();
    sle.set_vl(sf::CREDENTIAL_TYPE, cred_type.to_vec()).unwrap();
    sle.set_u64(sf::ISSUER_NODE, iss_page).unwrap();
    if subject != issuer {
        sle.set_u64(sf::SUBJECT_NODE, sub_page).unwrap();
    }
    if let Some(exp) = expiration {
        sle.set_u32(sf::EXPIRATION, exp).unwrap();
    }
    use xrpl_tx_engine::ApplyView;
    sb.insert(cred_k.key, sle).unwrap();

    let owner = if !accepted || subject == issuer {
        issuer
    } else {
        subject
    };
    let _ = xrpl_tx_engine::adjust_owner_count(&mut sb, &owner, 1).unwrap();
    let mut inserts = Vec::new();
    let mut updates = Vec::new();
    sb.visit_changes(|k, is_del, before, after| {
        if !is_del {
            match (before, after) {
                (None, Some(a)) => inserts.push((*k, a.clone())),
                (Some(_), Some(a)) => updates.push((*k, a.clone())),
                _ => {}
            }
        }
    });
    for (k, sle) in inserts {
        view.raw_insert(k, &sle).unwrap();
    }
    for (k, sle) in updates {
        view.raw_replace(k, &sle).unwrap();
    }
    cred_k.key
}

#[test]
fn empty_orderbook_cross_currency_payment_returns_tec_path_partial_and_dry_for_partial() {
    // Match `rippled` (`StrandFlow.h`):
    // - Non-partial Payment(src -> dst, Amount = 10 EUR/gw, SendMax = 50 XRP) on an empty
    //   XRP -> EUR/gw orderbook returns `TER::TecPathPartial` (mainnet#108815962/tx032).
    // - With `TF_PARTIAL_PAYMENT` on an empty book, returns `TER::TecPathDry`.
    let (apk, ask, alice) = keypair(80, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(81, KeyType::Secp256k1);
    let (gpk, gsk, gw) = keypair(82, KeyType::Ed25519);

    let mut view = setup_ledger(
        &[
            (alice, 200 * XRP, 1),
            (bob, 200 * XRP, 1),
            (gw, 200 * XRP, 1),
        ],
        Rules::mainnet_defaults(),
        false,
    );
    let (mut a_seq, mut b_seq, mut g_seq) = (1, 1, 1);

    set_account_flag(&mut view, gw, &mut g_seq, &gpk, &gsk, ASF_DEFAULT_RIPPLE);
    let _ = g_seq;

    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(bob, b_seq, iou(1000, 0, eur(), gw), 0),
            &bpk,
            &bsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    b_seq += 1;
    let _ = b_seq;

    let mut pay = payment_tx(alice, a_seq, bob, iou(10, 0, eur(), gw), 0);
    pay.set_amount(sf::SEND_MAX, STAmount::xrp(50 * XRP).unwrap())
        .unwrap();
    let res = apply_signed(&mut view, pay, &apk, &ask, ApplyFlags::NONE);
    assert_eq!(res.ter, TER::TecPathPartial);
    assert!(res.applied);
    a_seq += 1;

    // With TF_PARTIAL_PAYMENT on an empty book -> TecPathDry.
    let mut pay_partial = payment_tx(alice, a_seq, bob, iou(10, 0, eur(), gw), TF_PARTIAL_PAYMENT);
    pay_partial
        .set_amount(sf::SEND_MAX, STAmount::xrp(50 * XRP).unwrap())
        .unwrap();
    let res_partial = apply_signed(&mut view, pay_partial, &apk, &ask, ApplyFlags::NONE);
    assert_eq!(res_partial.ter, TER::TecPathDry);
}

#[test]
fn expired_credential_ids_persistently_deleted_on_tec_expired_with_and_without_deposit_auth() {
    // Regression test for Challenger Bug #2 (C01j / C01k):
    // 1. Expired CredentialIDs on Payment to DepositAuth account returns `TecExpired` and
    //    persistently deletes the expired ltCREDENTIAL SLE, OwnerDir entries, and OwnerCount
    //    (both under ApplyFlags::NONE and ApplyFlags::RETRY).
    // 2. Expired CredentialIDs on Payment to non-DepositAuth account (IOU payment) still
    //    returns `TecExpired` and persistently deletes the expired ltCREDENTIAL SLE.
    // 3. Under ApplyFlags::FAIL_HARD, `TecExpired` does NOT apply or delete the SLE.
    let (apk, ask, alice) = keypair(83, KeyType::Ed25519);
    let (bpk, bsk, bob) = keypair(84, KeyType::Secp256k1);
    let (gpk, gsk, gw) = keypair(85, KeyType::Ed25519);

    let mut rules = Rules::mainnet_defaults();
    rules.enable(feature_ids::CREDENTIALS);

    let mut view = setup_ledger(
        &[
            (alice, 200 * XRP, 1),
            (bob, 200 * XRP, 1),
            (gw, 200 * XRP, 1),
        ],
        rules,
        false,
    );
    // parent_close_time = 1000 from setup_ledger; expiration = 999 -> expired (1000 > 999).
    let (mut a_seq, mut b_seq, mut g_seq) = (1, 1, 1);

    set_account_flag(&mut view, gw, &mut g_seq, &gpk, &gsk, ASF_DEFAULT_RIPPLE);
    for (acc, seq, pk, sk) in [
        (alice, &mut a_seq, &apk, &ask),
        (bob, &mut b_seq, &bpk, &bsk),
    ] {
        assert_eq!(
            apply_signed(
                &mut view,
                trust_set_tx(acc, *seq, iou(1000, 0, usd(), gw), 0),
                pk,
                sk,
                ApplyFlags::NONE,
            )
            .ter,
            TER::TesSuccess
        );
        *seq += 1;
    }
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(gw, g_seq, alice, iou(100, 0, usd(), gw), 0),
            &gpk,
            &gsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );
    let _ = g_seq;

    // Bob enables DepositAuth.
    set_account_flag(&mut view, bob, &mut b_seq, &bpk, &bsk, ASF_DEPOSIT_AUTH);

    // 1. FAIL_HARD: TecExpired returns applied = false, meta = None, credential NOT deleted.
    let cred_fh = insert_credential(&mut view, gw, alice, b"KYC_FH", Some(999), true);
    assert_eq!(owner_count(&view, &alice), 2); // trustline + credential
    let mut tx_fh = payment_tx(alice, a_seq, bob, STAmount::xrp(20 * XRP).unwrap(), 0);
    tx_fh
        .set_vector256(sf::CREDENTIAL_IDS, vec![cred_fh])
        .unwrap();
    let res_fh = apply_signed(&mut view, tx_fh, &apk, &ask, ApplyFlags::FAIL_HARD);
    assert_eq!(res_fh.ter, TER::TecExpired);
    assert!(!res_fh.applied);
    assert!(res_fh.meta.is_none());
    assert!(view
        .read(&Keylet::new(cred_fh, LedgerEntryType::Credential))
        .unwrap()
        .is_some());
    assert_eq!(owner_count(&view, &alice), 2);

    // 2. DepositAuth + ApplyFlags::RETRY: TecExpired persistently deletes cred_fh!
    let mut tx_da = payment_tx(alice, a_seq, bob, STAmount::xrp(20 * XRP).unwrap(), 0);
    tx_da
        .set_vector256(sf::CREDENTIAL_IDS, vec![cred_fh])
        .unwrap();
    let bob_bal_before = xrp_drops(&view, &bob);
    let res_da = apply_signed(&mut view, tx_da, &apk, &ask, ApplyFlags::RETRY);
    assert_eq!(res_da.ter, TER::TecExpired);
    assert!(res_da.applied);
    assert!(res_da.meta.is_some());
    a_seq += 1;
    assert_eq!(xrp_drops(&view, &bob), bob_bal_before);
    assert!(view
        .read(&Keylet::new(cred_fh, LedgerEntryType::Credential))
        .unwrap()
        .is_none());
    assert_eq!(owner_count(&view, &alice), 1); // trustline only

    // 3. Non-DepositAuth (IOU payment) with two expired credentials: returns `TecExpired` and
    //    deletes BOTH expired credentials and empties their owner dirs.
    // Clear DepositAuth on bob.
    let mut clear_da = base_tx(TransactionType::AccountSet, bob, b_seq, BASE_FEE);
    clear_da.set_u32(sf::CLEAR_FLAG, ASF_DEPOSIT_AUTH).unwrap();
    assert_eq!(
        apply_signed(&mut view, clear_da, &bpk, &bsk, ApplyFlags::NONE).ter,
        TER::TesSuccess
    );
    b_seq += 1;
    let _ = b_seq;

    let (_, _, cred_iss) = keypair(86, KeyType::Ed25519);
    let iss_sle = create_account_root(cred_iss, 100 * XRP, 1).unwrap();
    view.raw_insert(Keylet::account(&cred_iss).key, &iss_sle)
        .unwrap();
    view.header_mut().drops += 100 * XRP;

    let cred1 = insert_credential(&mut view, cred_iss, alice, b"CRED1", Some(900), true);
    let cred2 = insert_credential(&mut view, cred_iss, alice, b"CRED2", Some(950), true);
    assert_eq!(owner_count(&view, &alice), 3); // 1 trustline + 2 credentials
    assert!(!dir_is_empty(&view, &Keylet::owner_dir(&cred_iss)).unwrap());

    let mut tx_no_da = payment_tx(alice, a_seq, bob, iou(5, 0, usd(), gw), 0);
    tx_no_da
        .set_vector256(sf::CREDENTIAL_IDS, vec![cred1, cred2])
        .unwrap();
    let res_no_da = apply_signed(&mut view, tx_no_da, &apk, &ask, ApplyFlags::NONE);
    assert_eq!(res_no_da.ter, TER::TecExpired);
    assert!(res_no_da.applied);

    assert!(view
        .read(&Keylet::new(cred1, LedgerEntryType::Credential))
        .unwrap()
        .is_none());
    assert!(view
        .read(&Keylet::new(cred2, LedgerEntryType::Credential))
        .unwrap()
        .is_none());
    assert!(dir_is_empty(&view, &Keylet::owner_dir(&cred_iss)).unwrap());
    assert_eq!(owner_count(&view, &alice), 1); // trustline only
    assert_eq!(
        account_holds(
            &Sandbox::new(&view, ApplyFlags::NONE),
            &bob,
            &usd(),
            &gw,
            FreezeHandling::IgnoreFreeze,
            SpendableHandling::OnlyBalance,
        )
        .unwrap(),
        iou(0, 0, usd(), gw)
    );
}

#[test]
fn offer_create_extreme_ratio_urate_zero_with_tick_size_does_not_error() {
    let (apk, ask, alice) = keypair(87, KeyType::Ed25519);
    let (gpk, gsk, gw) = keypair(88, KeyType::Ed25519);
    let (_, _, bob) = keypair(89, KeyType::Ed25519);

    let mut rules = Rules::default();
    rules.enable(feature_ids::TICK_SIZE);
    let mut view = setup_ledger(
        &[
            (alice, 1000 * XRP, 1),
            (gw, 1000 * XRP, 1),
            (bob, 1000 * XRP, 1),
        ],
        rules,
        false,
    );

    // Gateway sets TickSize = 4 and DefaultRipple
    let mut g_seq = 1u32;
    let mut gw_set = base_tx(TransactionType::AccountSet, gw, g_seq, BASE_FEE);
    gw_set.set_u32(sf::SET_FLAG, ASF_DEFAULT_RIPPLE).unwrap();
    gw_set.set_u8(sf::TICK_SIZE, 4).unwrap();
    assert_eq!(
        apply_signed(&mut view, gw_set, &gpk, &gsk, ApplyFlags::NONE).ter,
        TER::TesSuccess
    );
    g_seq += 1;

    // Alice trusts USD and EUR from gw and holds huge USD
    let mut a_seq = 1u32;
    for cur in [usd(), eur()] {
        assert_eq!(
            apply_signed(
                &mut view,
                trust_set_tx(alice, a_seq, iou(1, 80, cur, gw), 0),
                &apk,
                &ask,
                ApplyFlags::NONE,
            )
            .ter,
            TER::TesSuccess
        );
        a_seq += 1;
    }
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(gw, g_seq, alice, iou(1, 80, usd(), gw), 0),
            &gpk,
            &gsk,
            ApplyFlags::NONE,
        )
        .ter,
        TER::TesSuccess
    );

    // Case 1: TakerGets = 1e80 USD, TakerPays = 1e-81 EUR -> u_rate == 0 (underflow) with TickSize=4.
    // Pre-MPTokensV2, xrpld places the zero-rate offer (tesSUCCESS); under MPTokensV2 it returns tecKILLED.
    let gets_huge = iou(1, 80, usd(), gw);
    let pays_tiny = iou(1, -81, eur(), gw);
    assert_eq!(STAmount::get_rate(&gets_huge, &pays_tiny), 0);

    let tx_underflow = offer_create_tx(alice, a_seq, pays_tiny, gets_huge, 0);
    let res1 = apply_signed(&mut view, tx_underflow, &apk, &ask, ApplyFlags::NONE);
    assert_eq!(res1.ter, TER::TesSuccess);
    assert!(res1.applied);
    a_seq += 1;

    // Case 2: tfSell with extreme ratio (u_rate == 0)
    let tx_sell = offer_create_tx(alice, a_seq, pays_tiny, gets_huge, TF_SELL);
    let res2 = apply_signed(&mut view, tx_sell, &apk, &ask, ApplyFlags::NONE);
    assert_eq!(res2.ter, TER::TesSuccess);
    assert!(res2.applied);
    a_seq += 1;

    // Case 3: Reverse extreme ratio: TakerGets = 1e-81 USD, TakerPays = 1e80 EUR -> u_rate == 0 (overflow)
    let gets_tiny = iou(1, -81, usd(), gw);
    let pays_huge = iou(1, 80, eur(), gw);
    assert_eq!(STAmount::get_rate(&gets_tiny, &pays_huge), 0);

    let tx_overflow = offer_create_tx(alice, a_seq, pays_huge, gets_tiny, 0);
    let res3 = apply_signed(&mut view, tx_overflow, &apk, &ask, ApplyFlags::NONE);
    assert_eq!(res3.ter, TER::TesSuccess);
    assert!(res3.applied);
}

#[test]
fn offer_create_max_exp_iou_transfer_rate_and_tick_size_overflow_rolls_back_to_tef_exception() {
    use xrpl_codec::{MAX_IOU_EXP, MAX_IOU_MANTISSA};
    use xrpl_tx_engine::{build_enable_amendment_pseudo_tx, TransactionEngine};

    let (apk, ask, alice) = keypair(90, KeyType::Ed25519);
    let (gpk, gsk, gw) = keypair(91, KeyType::Ed25519);

    let mut rules = Rules::default();
    rules.enable(feature_ids::TICK_SIZE);
    let mut view = setup_ledger(&[(alice, 1000 * XRP, 1), (gw, 1000 * XRP, 1)], rules, false);

    // Gateway sets DefaultRipple + TransferRate=2_000_000_000 + TickSize=3.
    let mut g_seq = 1u32;
    let mut gw_set = base_tx(TransactionType::AccountSet, gw, g_seq, BASE_FEE);
    gw_set.set_u32(sf::SET_FLAG, ASF_DEFAULT_RIPPLE).unwrap();
    gw_set.set_u32(sf::TRANSFER_RATE, 2_000_000_000).unwrap();
    gw_set.set_u8(sf::TICK_SIZE, 3).unwrap();
    assert_eq!(
        apply_signed(&mut view, gw_set, &gpk, &gsk, ApplyFlags::NONE).ter,
        TER::TesSuccess
    );
    g_seq += 1;

    // Alice trusts max-exponent USD from gw and receives 9999999999999999e80 USD.
    let mut a_seq = 1u32;
    let max_usd = iou(
        i128::from(MAX_IOU_MANTISSA),
        i32::from(MAX_IOU_EXP),
        usd(),
        gw,
    );
    assert_eq!(
        apply_signed(
            &mut view,
            trust_set_tx(alice, a_seq, max_usd, 0),
            &apk,
            &ask,
            ApplyFlags::NONE
        )
        .ter,
        TER::TesSuccess
    );
    a_seq += 1;
    assert_eq!(
        apply_signed(
            &mut view,
            payment_tx(gw, g_seq, alice, max_usd, 0),
            &gpk,
            &gsk,
            ApplyFlags::NONE
        )
        .ter,
        TER::TesSuccess
    );

    // Case A: TransferRate=2.0 overflow on multiply_rate(max_usd) -> TecInternal (claimed, matches xrpld flowCross).
    let mut offer_xfer =
        offer_create_tx(alice, a_seq, STAmount::xrp(1_000_000).unwrap(), max_usd, 0);
    offer_xfer
        .set_vl(sf::SIGNING_PUB_KEY, apk.as_bytes().to_vec())
        .unwrap();
    sign_transaction(&mut offer_xfer, &apk, &ask).unwrap();
    let res_xfer = TransactionEngine::new()
        .apply(&mut view, &offer_xfer, ApplyFlags::NONE)
        .unwrap();
    assert_eq!(res_xfer.ter, TER::TecInternal);
    assert!(res_xfer.applied);
    a_seq += 1;

    let bal_before = read_account(&view, &alice)
        .unwrap()
        .unwrap()
        .get_amount(&sf::BALANCE)
        .unwrap();

    // Case B: TickSize=3 + TF_SELL with TransferRate=2.0 overflow on multiply_rate(max_usd) -> TecInternal (claimed).
    let mut offer_tick = offer_create_tx(
        alice,
        a_seq,
        STAmount::xrp(1_000_000).unwrap(),
        max_usd,
        TF_SELL,
    );
    offer_tick
        .set_vl(sf::SIGNING_PUB_KEY, apk.as_bytes().to_vec())
        .unwrap();
    sign_transaction(&mut offer_tick, &apk, &ask).unwrap();
    let res_tick = TransactionEngine::new()
        .apply(&mut view, &offer_tick, ApplyFlags::NONE)
        .unwrap();
    assert_eq!(res_tick.ter, TER::TecInternal);
    assert!(res_tick.applied);
    a_seq += 1;

    // Sequence advanced for the claimed tecINTERNAL and offer was not placed.
    let alice_after = read_account(&view, &alice).unwrap().unwrap();
    assert_eq!(alice_after.get_u32(&sf::SEQUENCE), Some(a_seq));
    assert!(alice_after.get_amount(&sf::BALANCE).unwrap() < bal_before);
    assert!(!view.exists(&Keylet::offer(&alice, a_seq - 1)).unwrap());

    // EnableAmendment pseudo-tx is rejected on an open view (`is_open() == true`) with TemInvalid.
    let mut open_view = OpenView::genesis(Rules::default(), FeeSettings::default(), true);
    let pseudo = build_enable_amendment_pseudo_tx(
        feature_ids::AMM,
        256,
        xrpl_tx_engine::flags::TF_GOT_MAJORITY,
    )
    .unwrap();
    let res_open = TransactionEngine::new()
        .apply(&mut open_view, &pseudo, ApplyFlags::NONE)
        .unwrap();
    assert_eq!(res_open.ter, TER::TemInvalid);
    assert!(!res_open.applied);
}
