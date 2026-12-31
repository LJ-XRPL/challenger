//! Comprehensive integration & invariant tests for M7 Group C (7 AMM Transactors + AMM Math):
//! `AMMCreate` (35), `AMMDeposit` (36), `AMMWithdraw` (37), `AMMVote` (38),
//! `AMMBid` (39), `AMMDelete` (40), `AMMClawback` (31), and `ValidAMM` /
//! `ValidPseudoAccounts` / `ObjectHasPseudoAccount` invariants.

use xrpl_codec::{
    sf, sign_transaction, Currency, Hash192, Issue, LedgerEntryType, STAmount, STArray, STObject,
    TransactionType,
};
use xrpl_crypto::{AccountId, KeyType, PublicKey, SecretKey, Seed};
use xrpl_tx_engine::flags::{
    ApplyFlags, ASF_ALLOW_TRUST_LINE_CLAWBACK, ASF_DEFAULT_RIPPLE, LSF_DEFAULT_RIPPLE,
    LSF_DEPOSIT_AUTH, LSF_DISABLE_MASTER, LSF_HIGH_FREEZE, LSF_HIGH_RESERVE, LSF_LOW_FREEZE,
    LSF_LOW_RESERVE, LSF_MPT_AMM, LSF_MPT_CAN_CLAWBACK, LSF_MPT_CAN_TRADE, LSF_MPT_CAN_TRANSFER,
    LSF_MPT_LOCKED, TF_CLAW_TWO_ASSETS, TF_FULLY_CANONICAL_SIG, TF_LIMIT_LP_TOKEN, TF_LP_TOKEN,
    TF_ONE_ASSET_LP_TOKEN, TF_ONE_ASSET_WITHDRAW_ALL, TF_SINGLE_ASSET, TF_TWO_ASSET,
    TF_TWO_ASSET_IF_EMPTY, TF_WITHDRAW_ALL,
};
use xrpl_tx_engine::tx::amm_math::{
    amm_lp_tokens, lp_token_currency, lp_token_issue, Number, AUCTION_TIME_SLOT_SECS,
    AUCTION_TOTAL_TIME_SECS,
};
use xrpl_tx_engine::{
    apply_transaction, create_account_root, dir_for_each_key, feature_ids, owner_dir_add,
    read_account, ApplyResult, ApplyView, FeeSettings, Keylet, OpenView, ReadView, Rules, TER,
};

const XRP: u64 = 1_000_000;

fn keypair(byte: u8) -> (PublicKey, SecretKey, AccountId) {
    let seed = Seed::from_bytes([byte; 16]);
    let (apk, ask) = seed.derive_account_keypair(KeyType::Ed25519).unwrap();
    let acct = apk.account_id();
    (apk.0, ask.as_secret_key().clone(), acct)
}

fn amm_rules() -> Rules {
    let mut r = Rules::mainnet_defaults();
    r.enable(feature_ids::AMM);
    r.enable(feature_ids::AMM_CLAWBACK);
    r.enable(feature_ids::FIX_AM_MV1_1);
    r.enable(feature_ids::FIX_AM_MV1_2);
    r.enable(feature_ids::FIX_AM_MV1_3);
    r.enable(feature_ids::FIX_AMM_CLAWBACK_ROUNDING);
    r.enable(feature_ids::FIX_CLEANUP3_2_0);
    r.enable(feature_ids::FIX_CLEANUP3_3_0);
    r.enable(feature_ids::FIX_CLEANUP3_4_0);
    r.enable(feature_ids::FIX_CLEANUP3_5_0);
    r
}

fn setup_ledger(accounts: &[(AccountId, u64, u32)], rules: Rules) -> OpenView {
    let mut view = OpenView::genesis(rules, FeeSettings::default(), false);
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

fn apply(view: &mut OpenView, tx: &STObject) -> ApplyResult {
    apply_transaction(view, tx.clone(), ApplyFlags::NONE).unwrap()
}

fn set_account_flags(
    view: &mut OpenView,
    acct: AccountId,
    asf: u32,
    pk: &PublicKey,
    sk: &SecretKey,
    seq: u32,
) {
    let mut tx = base_tx(TransactionType::AccountSet, acct, seq, 10);
    tx.set_u32(sf::SET_FLAG, asf).unwrap();
    let res = apply(view, &sign_tx(tx, pk, sk));
    assert_eq!(res.ter, TER::TesSuccess, "AccountSet failed: {:?}", res.ter);
}

#[allow(clippy::too_many_arguments)]
fn trust_and_fund(
    view: &mut OpenView,
    holder: AccountId,
    holder_pk: &PublicKey,
    holder_sk: &SecretKey,
    holder_seq: u32,
    issuer: AccountId,
    issuer_pk: &PublicKey,
    issuer_sk: &SecretKey,
    issuer_seq: u32,
    cur: Currency,
    limit: i128,
    amount: i128,
) {
    let mut ttx = base_tx(TransactionType::TrustSet, holder, holder_seq, 10);
    ttx.set_amount(
        sf::LIMIT_AMOUNT,
        STAmount::iou(limit, 0, cur, issuer).unwrap(),
    )
    .unwrap();
    let tres = apply(view, &sign_tx(ttx, holder_pk, holder_sk));
    assert_eq!(tres.ter, TER::TesSuccess, "TrustSet failed: {:?}", tres.ter);

    if amount > 0 {
        let mut ptx = base_tx(TransactionType::Payment, issuer, issuer_seq, 10);
        ptx.set_account(sf::DESTINATION, holder).unwrap();
        ptx.set_amount(sf::AMOUNT, STAmount::iou(amount, 0, cur, issuer).unwrap())
            .unwrap();
        let pres = apply(view, &sign_tx(ptx, issuer_pk, issuer_sk));
        assert_eq!(pres.ter, TER::TesSuccess, "Payment failed: {:?}", pres.ter);
    }
}

fn next_seq(view: &OpenView, acct: &AccountId) -> u32 {
    read_account(view, acct)
        .unwrap()
        .unwrap()
        .get_u32(&sf::SEQUENCE)
        .unwrap()
}

fn lp_balance_of(
    view: &OpenView,
    acct: &AccountId,
    a1: &Issue,
    a2: &Issue,
    amm_acct: &AccountId,
) -> i128 {
    let cur = lp_token_currency(a1, a2);
    let Some(sle) = view
        .read(&Keylet::ripple_state(acct, amm_acct, &cur))
        .unwrap()
    else {
        return 0;
    };
    let raw = sle.get_amount(&sf::BALANCE).unwrap();
    let bal = if acct > amm_acct { raw.neg() } else { raw };
    Number::from_amount(&bal)
        .to_int128(xrpl_codec::RoundingMode::ToNearest)
        .unwrap()
}

fn amm_asset_balance(view: &OpenView, amm_acct: &AccountId, issue: &Issue) -> STAmount {
    match *issue {
        Issue::Xrp => read_account(view, amm_acct)
            .unwrap()
            .unwrap()
            .get_amount(&sf::BALANCE)
            .unwrap(),
        Issue::Iou { currency, issuer } => {
            let sle = view
                .read(&Keylet::ripple_state(amm_acct, &issuer, &currency))
                .unwrap()
                .unwrap();
            let raw = sle.get_amount(&sf::BALANCE).unwrap();
            if *amm_acct > issuer {
                raw.neg()
            } else {
                raw
            }
        }
        Issue::Mpt { mpt_id } => {
            let iss_k = Keylet::mptoken_issuance(&mpt_id);
            let sle = view
                .read(&Keylet::mptoken(&iss_k.key, amm_acct))
                .unwrap()
                .unwrap();
            STAmount::mpt(sle.get_u64(&sf::MPT_AMOUNT).unwrap(), false, mpt_id).unwrap()
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn create_xrp_usd_amm(
    view: &mut OpenView,
    creator: AccountId,
    creator_pk: &PublicKey,
    creator_sk: &SecretKey,
    xrp_drops: u64,
    usd_amt: i128,
    usd_cur: Currency,
    issuer: AccountId,
    tfee: u16,
) -> (AccountId, Keylet, Issue, STAmount) {
    let seq = next_seq(view, &creator);
    let inc = view.fees().reserve_increment_drops;
    let mut tx = base_tx(TransactionType::AMMCreate, creator, seq, inc);
    tx.set_amount(sf::AMOUNT, STAmount::xrp(xrp_drops).unwrap())
        .unwrap();
    tx.set_amount(
        sf::AMOUNT2,
        STAmount::iou(usd_amt, 0, usd_cur, issuer).unwrap(),
    )
    .unwrap();
    tx.set_u16(sf::TRADING_FEE, tfee).unwrap();
    let res = apply(view, &sign_tx(tx, creator_pk, creator_sk));
    assert_eq!(res.ter, TER::TesSuccess, "AMMCreate failed: {:?}", res.ter);

    let usd_issue = Issue::Iou {
        currency: usd_cur,
        issuer,
    };
    let kl = Keylet::amm(&Issue::Xrp, &usd_issue);
    let amm_sle = view.read(&kl).unwrap().expect("ltAMM must exist");
    let amm_acct = amm_sle.get_account(&sf::ACCOUNT).unwrap();
    let lpt = amm_sle.get_amount(&sf::LP_TOKEN_BALANCE).unwrap();
    (amm_acct, kl, usd_issue, lpt)
}

// ===========================================================================
// 1. AMMCreate Tests
// ===========================================================================

#[test]
fn amm_create_success_fee_pseudo_account_and_invariants() {
    let (gw_pk, gw_sk, gw) = keypair(1);
    let (alice_pk, alice_sk, alice) = keypair(2);
    let (bob_pk, bob_sk, bob) = keypair(3);
    let usd = Currency::from_iso("USD").unwrap();
    let mut view = setup_ledger(
        &[
            (gw, 1000 * XRP, 1),
            (alice, 2000 * XRP, 1),
            (bob, 1000 * XRP, 1),
        ],
        amm_rules(),
    );
    let inc = view.fees().reserve_increment_drops;

    // Missing DefaultRipple on gateway -> terNO_RIPPLE
    trust_and_fund(
        &mut view, alice, &alice_pk, &alice_sk, 1, gw, &gw_pk, &gw_sk, 1, usd, 1_000_000, 100_000,
    );
    let mut bad_tx = base_tx(TransactionType::AMMCreate, alice, 2, inc);
    bad_tx
        .set_amount(sf::AMOUNT, STAmount::xrp(100 * XRP).unwrap())
        .unwrap();
    bad_tx
        .set_amount(sf::AMOUNT2, STAmount::iou(10_000, 0, usd, gw).unwrap())
        .unwrap();
    bad_tx.set_u16(sf::TRADING_FEE, 500).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(bad_tx, &alice_pk, &alice_sk)).ter,
        TER::TerNoRipple
    );

    // Enable DefaultRipple on gateway
    set_account_flags(&mut view, gw, ASF_DEFAULT_RIPPLE, &gw_pk, &gw_sk, 2);

    // Paying normal 10 drops fee in an OPEN ledger fails telINSUF_FEE_P because AMMCreate requires reserve increment
    let mut open_view = OpenView::genesis(amm_rules(), FeeSettings::default(), true);
    open_view
        .raw_insert(
            Keylet::account(&alice).key,
            &read_account(&view, &alice).unwrap().unwrap(),
        )
        .unwrap();
    open_view
        .raw_insert(
            Keylet::account(&gw).key,
            &read_account(&view, &gw).unwrap().unwrap(),
        )
        .unwrap();
    let mut low_fee_tx = base_tx(TransactionType::AMMCreate, alice, 2, 10);
    low_fee_tx
        .set_amount(sf::AMOUNT, STAmount::xrp(100 * XRP).unwrap())
        .unwrap();
    low_fee_tx
        .set_amount(sf::AMOUNT2, STAmount::iou(10_000, 0, usd, gw).unwrap())
        .unwrap();
    low_fee_tx.set_u16(sf::TRADING_FEE, 500).unwrap();
    assert_eq!(
        apply(&mut open_view, &sign_tx(low_fee_tx, &alice_pk, &alice_sk)).ter,
        TER::TelInsufFeeP
    );

    // TradingFee > 1000 -> temBAD_FEE
    let mut bad_fee_tx = base_tx(TransactionType::AMMCreate, alice, 2, inc);
    bad_fee_tx
        .set_amount(sf::AMOUNT, STAmount::xrp(100 * XRP).unwrap())
        .unwrap();
    bad_fee_tx
        .set_amount(sf::AMOUNT2, STAmount::iou(10_000, 0, usd, gw).unwrap())
        .unwrap();
    bad_fee_tx.set_u16(sf::TRADING_FEE, 1001).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(bad_fee_tx, &alice_pk, &alice_sk)).ter,
        TER::TemBadFee
    );

    // Create AMM cleanly (100 XRP = 100_000_000 drops, 10_000 USD -> sqrt(1e12) = 1_000_000 LP)
    let (amm_acct, kl, usd_issue, lpt) = create_xrp_usd_amm(
        &mut view,
        alice,
        &alice_pk,
        &alice_sk,
        100 * XRP,
        10_000,
        usd,
        gw,
        500,
    );

    // Verify pseudo-account flags and AMMID
    let amm_root = read_account(&view, &amm_acct).unwrap().unwrap();
    assert_eq!(amm_root.get_h256(&sf::AMMID), Some(kl.key));
    assert_eq!(
        amm_root.flags() & (LSF_DISABLE_MASTER | LSF_DEFAULT_RIPPLE | LSF_DEPOSIT_AUTH),
        LSF_DISABLE_MASTER | LSF_DEFAULT_RIPPLE | LSF_DEPOSIT_AUTH
    );

    // Verify LP currency 0x03 prefix and balance
    let expected_lp_iss = lp_token_issue(&Issue::Xrp, &usd_issue, amm_acct);
    assert_eq!(expected_lp_iss, lpt.issue());
    if let Issue::Iou { currency, .. } = expected_lp_iss {
        assert_eq!(currency.as_bytes()[0], 0x03);
    }
    let expected_lpt = amm_lp_tokens(
        &STAmount::xrp(100 * XRP).unwrap(),
        &STAmount::iou(10_000, 0, usd, gw).unwrap(),
        expected_lp_iss,
        view.rules(),
    )
    .unwrap();
    assert_eq!(lpt, expected_lpt);
    assert_eq!(
        lp_balance_of(&view, &alice, &Issue::Xrp, &usd_issue, &amm_acct),
        1_000_000
    );

    // Verify initial VoteSlots and AuctionSlot
    let amm_sle = view.read(&kl).unwrap().unwrap();
    assert_eq!(amm_sle.get_u16(&sf::TRADING_FEE), Some(500));
    let votes = amm_sle.get_array(&sf::VOTE_SLOTS).unwrap();
    assert_eq!(votes.len(), 1);
    let slot = amm_sle.get_object(&sf::AUCTION_SLOT).unwrap();
    assert_eq!(slot.get_account(&sf::ACCOUNT), Some(alice));
    assert_eq!(slot.get_u16(&sf::DISCOUNTED_FEE), Some(50));
    assert_eq!(
        slot.get_u32(&sf::EXPIRATION),
        Some(1000 + AUCTION_TOTAL_TIME_SECS)
    );

    // Duplicate AMMCreate -> tecDUPLICATE
    trust_and_fund(
        &mut view, bob, &bob_pk, &bob_sk, 1, gw, &gw_pk, &gw_sk, 3, usd, 1_000_000, 10_000,
    );
    let mut dup_tx = base_tx(TransactionType::AMMCreate, bob, 2, inc);
    dup_tx
        .set_amount(sf::AMOUNT, STAmount::xrp(50 * XRP).unwrap())
        .unwrap();
    dup_tx
        .set_amount(sf::AMOUNT2, STAmount::iou(5_000, 0, usd, gw).unwrap())
        .unwrap();
    dup_tx.set_u16(sf::TRADING_FEE, 100).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(dup_tx, &bob_pk, &bob_sk)).ter,
        TER::TecDuplicate
    );
}

#[test]
fn amm_create_disabled_and_unfunded_and_reserve() {
    let (gw_pk, gw_sk, gw) = keypair(10);
    let (alice_pk, alice_sk, alice) = keypair(11);
    let usd = Currency::from_iso("USD").unwrap();

    // Without featureAMM -> temDISABLED
    let mut no_amm = amm_rules();
    no_amm.disable(&feature_ids::AMM);
    let mut v_dis = setup_ledger(&[(alice, 1000 * XRP, 1), (gw, 1000 * XRP, 1)], no_amm);
    let inc = v_dis.fees().reserve_increment_drops;
    let mut tx_dis = base_tx(TransactionType::AMMCreate, alice, 1, inc);
    tx_dis
        .set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    tx_dis
        .set_amount(sf::AMOUNT2, STAmount::iou(100, 0, usd, gw).unwrap())
        .unwrap();
    tx_dis.set_u16(sf::TRADING_FEE, 100).unwrap();
    assert_eq!(
        apply(&mut v_dis, &sign_tx(tx_dis, &alice_pk, &alice_sk)).ter,
        TER::TemDisabled
    );

    // Unfunded -> tecUNFUNDED_AMM; reserve too low -> tecINSUF_RESERVE_LINE
    let mut view = setup_ledger(&[(gw, 1000 * XRP, 1), (alice, 20 * XRP, 1)], amm_rules());
    set_account_flags(&mut view, gw, ASF_DEFAULT_RIPPLE, &gw_pk, &gw_sk, 1);
    trust_and_fund(
        &mut view, alice, &alice_pk, &alice_sk, 1, gw, &gw_pk, &gw_sk, 2, usd, 1_000_000, 1000,
    );

    // Alice tries to spend 5000 USD (only has 1000) -> tecUNFUNDED_AMM
    let mut unf = base_tx(TransactionType::AMMCreate, alice, 2, inc);
    unf.set_amount(sf::AMOUNT, STAmount::xrp(XRP).unwrap())
        .unwrap();
    unf.set_amount(sf::AMOUNT2, STAmount::iou(5000, 0, usd, gw).unwrap())
        .unwrap();
    unf.set_u16(sf::TRADING_FEE, 100).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(unf, &alice_pk, &alice_sk)).ter,
        TER::TecUnfundedAmm
    );

    // Alice has ~18 XRP, 1 trustline (reserve with +1 LP trustline = 14 XRP, so xrpLiquid(1) = ~4 XRP > 0).
    // Depositing 5 XRP (> xrpLiquid(1), even though < xrpLiquid(0)) -> tecUNFUNDED_AMM (matches rippled).
    let mut low_xrp = base_tx(
        TransactionType::AMMCreate,
        alice,
        next_seq(&view, &alice),
        inc,
    );
    low_xrp
        .set_amount(sf::AMOUNT, STAmount::xrp(5 * XRP).unwrap())
        .unwrap();
    low_xrp
        .set_amount(sf::AMOUNT2, STAmount::iou(500, 0, usd, gw).unwrap())
        .unwrap();
    low_xrp.set_u16(sf::TRADING_FEE, 100).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(low_xrp, &alice_pk, &alice_sk)).ter,
        TER::TecUnfundedAmm
    );

    // Spend 2 XRP more so Alice has ~14 XRP - 20 drops <= 14 XRP reserve (+1 LP trustline):
    // xrpLiquid(1) == 0 -> tecINSUF_RESERVE_LINE.
    let mut drain = base_tx(
        TransactionType::AMMCreate,
        alice,
        next_seq(&view, &alice),
        inc,
    );
    drain
        .set_amount(sf::AMOUNT, STAmount::xrp(5 * XRP).unwrap())
        .unwrap();
    drain
        .set_amount(sf::AMOUNT2, STAmount::iou(500, 0, usd, gw).unwrap())
        .unwrap();
    drain.set_u16(sf::TRADING_FEE, 100).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(drain, &alice_pk, &alice_sk)).ter,
        TER::TecUnfundedAmm
    );

    let mut low_res = base_tx(
        TransactionType::AMMCreate,
        alice,
        next_seq(&view, &alice),
        inc,
    );
    low_res
        .set_amount(sf::AMOUNT, STAmount::xrp(XRP).unwrap())
        .unwrap();
    low_res
        .set_amount(sf::AMOUNT2, STAmount::iou(500, 0, usd, gw).unwrap())
        .unwrap();
    low_res.set_u16(sf::TRADING_FEE, 100).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(low_res, &alice_pk, &alice_sk)).ter,
        TER::TecInsufReserveLine
    );
}

// ===========================================================================
// 2. AMMDeposit All 6 Modes Tests
// ===========================================================================

#[test]
fn amm_deposit_all_six_modes_and_errors() {
    let (gw_pk, gw_sk, gw) = keypair(20);
    let (alice_pk, alice_sk, alice) = keypair(21);
    let (bob_pk, bob_sk, bob) = keypair(22);
    let usd = Currency::from_iso("USD").unwrap();
    let mut view = setup_ledger(
        &[
            (gw, 1000 * XRP, 1),
            (alice, 5000 * XRP, 1),
            (bob, 5000 * XRP, 1),
        ],
        amm_rules(),
    );
    set_account_flags(&mut view, gw, ASF_DEFAULT_RIPPLE, &gw_pk, &gw_sk, 1);
    trust_and_fund(
        &mut view, alice, &alice_pk, &alice_sk, 1, gw, &gw_pk, &gw_sk, 2, usd, 10_000_000, 100_000,
    );
    trust_and_fund(
        &mut view, bob, &bob_pk, &bob_sk, 1, gw, &gw_pk, &gw_sk, 3, usd, 10_000_000, 500_000,
    );

    // Non-existent AMM -> terNO_AMM
    let usd_issue = Issue::Iou {
        currency: usd,
        issuer: gw,
    };
    let mut no_amm = base_tx(TransactionType::AMMDeposit, bob, 2, 10);
    no_amm
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SINGLE_ASSET)
        .unwrap();
    no_amm.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    no_amm.set_issue(sf::ASSET2, usd_issue).unwrap();
    no_amm
        .set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(no_amm, &bob_pk, &bob_sk)).ter,
        TER::TerNoAmm
    );

    // Alice creates 100 XRP / 10_000 USD pool (1_000_000 LP, fee = 0)
    let (amm_acct, kl, usd_issue, _) = create_xrp_usd_amm(
        &mut view,
        alice,
        &alice_pk,
        &alice_sk,
        100 * XRP,
        10_000,
        usd,
        gw,
        0,
    );
    let lp_iss = lp_token_issue(&Issue::Xrp, &usd_issue, amm_acct);
    let lp_cur = lp_token_currency(&Issue::Xrp, &usd_issue);

    // Multiple sub-tx flags -> temMALFORMED
    let mut bad_flags = base_tx(TransactionType::AMMDeposit, bob, 2, 10);
    bad_flags
        .set_u32(
            sf::FLAGS,
            TF_FULLY_CANONICAL_SIG | TF_LP_TOKEN | TF_SINGLE_ASSET,
        )
        .unwrap();
    bad_flags.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    bad_flags.set_issue(sf::ASSET2, usd_issue).unwrap();
    bad_flags
        .set_amount(
            sf::LP_TOKEN_OUT,
            STAmount::iou(100_000, 0, lp_cur, amm_acct).unwrap(),
        )
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(bad_flags, &bob_pk, &bob_sk)).ter,
        TER::TemMalformed
    );

    // Mode 1: tfLPToken — Bob deposits for 500_000 LP (+50% pool = 50 XRP, 5_000 USD)
    let mut m1 = base_tx(TransactionType::AMMDeposit, bob, next_seq(&view, &bob), 10);
    m1.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_LP_TOKEN)
        .unwrap();
    m1.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    m1.set_issue(sf::ASSET2, usd_issue).unwrap();
    m1.set_amount(
        sf::LP_TOKEN_OUT,
        STAmount::iou(500_000, 0, lp_cur, amm_acct).unwrap(),
    )
    .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(m1, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );
    assert_eq!(
        lp_balance_of(&view, &bob, &Issue::Xrp, &usd_issue, &amm_acct),
        500_000
    );
    assert_eq!(
        amm_asset_balance(&view, &amm_acct, &Issue::Xrp).mantissa(),
        150 * XRP
    );

    // Mode 2: tfSingleAsset — Bob deposits 15_000 USD
    let mut m2 = base_tx(TransactionType::AMMDeposit, bob, next_seq(&view, &bob), 10);
    m2.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SINGLE_ASSET)
        .unwrap();
    m2.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    m2.set_issue(sf::ASSET2, usd_issue).unwrap();
    m2.set_amount(sf::AMOUNT, STAmount::iou(15_000, 0, usd, gw).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(m2, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );
    assert!(lp_balance_of(&view, &bob, &Issue::Xrp, &usd_issue, &amm_acct) > 500_000);

    // Mode 3: tfTwoAsset — Bob offers up to 50 XRP & 20_000 USD
    let before_lp = lp_balance_of(&view, &bob, &Issue::Xrp, &usd_issue, &amm_acct);
    let mut m3 = base_tx(TransactionType::AMMDeposit, bob, next_seq(&view, &bob), 10);
    m3.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_TWO_ASSET)
        .unwrap();
    m3.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    m3.set_issue(sf::ASSET2, usd_issue).unwrap();
    m3.set_amount(sf::AMOUNT, STAmount::xrp(50 * XRP).unwrap())
        .unwrap();
    m3.set_amount(sf::AMOUNT2, STAmount::iou(20_000, 0, usd, gw).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(m3, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );
    assert!(lp_balance_of(&view, &bob, &Issue::Xrp, &usd_issue, &amm_acct) > before_lp);

    // Mode 4: tfOneAssetLPToken — Bob wants 10_000 LP tokens using up to 50 XRP
    let before_lp = lp_balance_of(&view, &bob, &Issue::Xrp, &usd_issue, &amm_acct);
    let mut m4 = base_tx(TransactionType::AMMDeposit, bob, next_seq(&view, &bob), 10);
    m4.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_ONE_ASSET_LP_TOKEN)
        .unwrap();
    m4.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    m4.set_issue(sf::ASSET2, usd_issue).unwrap();
    m4.set_amount(sf::AMOUNT, STAmount::xrp(50 * XRP).unwrap())
        .unwrap();
    m4.set_amount(
        sf::LP_TOKEN_OUT,
        STAmount::iou(10_000, 0, lp_cur, amm_acct).unwrap(),
    )
    .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(m4, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );
    assert_eq!(
        lp_balance_of(&view, &bob, &Issue::Xrp, &usd_issue, &amm_acct),
        before_lp + 10_000
    );

    // Mode 5: tfLimitLPToken with positive Amount and generous EPrice, plus Amount = 0
    let before_lp = lp_balance_of(&view, &bob, &Issue::Xrp, &usd_issue, &amm_acct);
    let mut m5 = base_tx(TransactionType::AMMDeposit, bob, next_seq(&view, &bob), 10);
    m5.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_LIMIT_LP_TOKEN)
        .unwrap();
    m5.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    m5.set_issue(sf::ASSET2, usd_issue).unwrap();
    m5.set_amount(sf::AMOUNT, STAmount::iou(5_000, 0, usd, gw).unwrap())
        .unwrap();
    m5.set_amount(sf::E_PRICE, STAmount::iou(100, 0, usd, gw).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(m5, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );
    assert!(lp_balance_of(&view, &bob, &Issue::Xrp, &usd_issue, &amm_acct) > before_lp);

    // tfLimitLPToken with impossible low EPrice -> tecAMM_FAILED
    let mut m5_fail = base_tx(TransactionType::AMMDeposit, bob, next_seq(&view, &bob), 10);
    m5_fail
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_LIMIT_LP_TOKEN)
        .unwrap();
    m5_fail.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    m5_fail.set_issue(sf::ASSET2, usd_issue).unwrap();
    m5_fail
        .set_amount(sf::AMOUNT, STAmount::iou(5_000, 0, usd, gw).unwrap())
        .unwrap();
    m5_fail
        .set_amount(sf::E_PRICE, STAmount::iou(1, -6, usd, gw).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(m5_fail, &bob_pk, &bob_sk)).ter,
        TER::TecAmmFailed
    );

    // tfTwoAssetIfEmpty on non-empty pool -> tecAMM_NOT_EMPTY
    let mut m6_non_empty = base_tx(TransactionType::AMMDeposit, bob, next_seq(&view, &bob), 10);
    m6_non_empty
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_TWO_ASSET_IF_EMPTY)
        .unwrap();
    m6_non_empty.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    m6_non_empty.set_issue(sf::ASSET2, usd_issue).unwrap();
    m6_non_empty
        .set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    m6_non_empty
        .set_amount(sf::AMOUNT2, STAmount::iou(1000, 0, usd, gw).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(m6_non_empty, &bob_pk, &bob_sk)).ter,
        TER::TecAmmNotEmpty
    );

    // Mode 6: tfTwoAssetIfEmpty on an empty ltAMM (simulate post-TecIncomplete empty AMM)
    let mut empty_amm = view.read(&kl).unwrap().unwrap();
    empty_amm
        .set_amount(sf::LP_TOKEN_BALANCE, STAmount::zero_for_issue(lp_iss))
        .unwrap();
    view.raw_replace(kl.key, &empty_amm).unwrap();
    // Drain AMM XRP & USD to 0 for clean empty state
    let mut amm_root = read_account(&view, &amm_acct).unwrap().unwrap();
    let old_xrp = amm_root.get_amount(&sf::BALANCE).unwrap().mantissa();
    view.header_mut().drops -= old_xrp;
    amm_root
        .set_amount(sf::BALANCE, STAmount::zero_xrp())
        .unwrap();
    view.raw_replace(Keylet::account(&amm_acct).key, &amm_root)
        .unwrap();
    let rs_kl = Keylet::ripple_state(&amm_acct, &gw, &usd);
    let mut rs = view.read(&rs_kl).unwrap().unwrap();
    rs.set_amount(
        sf::BALANCE,
        STAmount::zero_iou(usd, AccountId::NO_ACCOUNT).unwrap(),
    )
    .unwrap();
    view.raw_replace(rs_kl.key, &rs).unwrap();

    // Non-empty deposit into empty pool -> tecAMM_EMPTY
    let mut non_e = base_tx(TransactionType::AMMDeposit, bob, next_seq(&view, &bob), 10);
    non_e
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SINGLE_ASSET)
        .unwrap();
    non_e.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    non_e.set_issue(sf::ASSET2, usd_issue).unwrap();
    non_e
        .set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(non_e, &bob_pk, &bob_sk)).ter,
        TER::TecAmmEmpty
    );

    // Re-deposit into empty pool via tfTwoAssetIfEmpty -> tesSUCCESS & re-initializes auction/vote
    let mut m6 = base_tx(TransactionType::AMMDeposit, bob, next_seq(&view, &bob), 10);
    m6.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_TWO_ASSET_IF_EMPTY)
        .unwrap();
    m6.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    m6.set_issue(sf::ASSET2, usd_issue).unwrap();
    m6.set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    m6.set_amount(sf::AMOUNT2, STAmount::iou(1_000, 0, usd, gw).unwrap())
        .unwrap();
    m6.set_u16(sf::TRADING_FEE, 250).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(m6, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );
    let updated_amm = view.read(&kl).unwrap().unwrap();
    assert_eq!(updated_amm.get_u16(&sf::TRADING_FEE), Some(250));
    assert_eq!(
        updated_amm
            .get_object(&sf::AUCTION_SLOT)
            .unwrap()
            .get_account(&sf::ACCOUNT),
        Some(bob)
    );
}

#[test]
fn amm_deposit_iou_zero_lp_balance_requires_line_reserve() {
    let (gw_pk, gw_sk, gw) = keypair(25);
    let (alice_pk, alice_sk, alice) = keypair(26);
    let (bob_pk, bob_sk, bob) = keypair(27);
    let usd = Currency::from_iso("USD").unwrap();
    let usd_issue = Issue::Iou {
        currency: usd,
        issuer: gw,
    };
    let mut view = setup_ledger(
        &[
            (gw, 1000 * XRP, 1),
            (alice, 5000 * XRP, 1),
            (bob, 100 * XRP, 1),
        ],
        amm_rules(),
    );
    set_account_flags(&mut view, gw, ASF_DEFAULT_RIPPLE, &gw_pk, &gw_sk, 1);
    trust_and_fund(
        &mut view, alice, &alice_pk, &alice_sk, 1, gw, &gw_pk, &gw_sk, 2, usd, 10_000_000, 100_000,
    );
    trust_and_fund(
        &mut view, bob, &bob_pk, &bob_sk, 1, gw, &gw_pk, &gw_sk, 3, usd, 10_000_000, 50_000,
    );

    // Alice creates the XRP/USD AMM
    let inc = view.fees().reserve_increment_drops;
    let mut create = base_tx(
        TransactionType::AMMCreate,
        alice,
        next_seq(&view, &alice),
        inc,
    );
    create
        .set_amount(sf::AMOUNT, STAmount::xrp(100 * XRP).unwrap())
        .unwrap();
    create
        .set_amount(sf::AMOUNT2, STAmount::iou(10_000, 0, usd, gw).unwrap())
        .unwrap();
    create.set_u16(sf::TRADING_FEE, 500).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(create, &alice_pk, &alice_sk)).ter,
        TER::TesSuccess
    );

    let amm_kl = Keylet::amm(&Issue::Xrp, &usd_issue);
    let amm_sle = view.read(&amm_kl).unwrap().unwrap();
    let amm_acct = amm_sle.get_account(&sf::ACCOUNT).unwrap();
    let lp_cur = amm_sle
        .get_amount(&sf::LP_TOKEN_BALANCE)
        .unwrap()
        .currency()
        .unwrap();

    // Bob opens a zero-balance LP token trustline to the AMM
    let mut ts = base_tx(TransactionType::TrustSet, bob, next_seq(&view, &bob), 10);
    ts.set_amount(
        sf::LIMIT_AMOUNT,
        STAmount::iou(1_000_000, 0, lp_cur, amm_acct).unwrap(),
    )
    .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(ts, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );

    // Set Bob's XRP balance to exactly the reserve for (owner_count + 1):
    // xrpLiquid(bob, 1) == 0, while Bob already has a zero-balance LP trustline.
    let mut bob_root = read_account(&view, &bob).unwrap().unwrap();
    let owner_count = bob_root.get_u32(&sf::OWNER_COUNT).unwrap();
    let reserve_plus_one = view.fees().account_reserve(owner_count + 1, 1);
    bob_root
        .set_amount(sf::BALANCE, STAmount::xrp(reserve_plus_one).unwrap())
        .unwrap();
    view.raw_replace(Keylet::account(&bob).key, &bob_root)
        .unwrap();

    // IOU-only single-asset deposit must return tecINSUF_RESERVE_LINE (matching
    // `AMMDeposit.cpp::preclaim` when `ammLPHolds == 0` and `xrpLiquid(1) <= 0`).
    let mut dep_fail = base_tx(TransactionType::AMMDeposit, bob, next_seq(&view, &bob), 10);
    dep_fail
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SINGLE_ASSET)
        .unwrap();
    dep_fail.set_issue(sf::ASSET, usd_issue).unwrap();
    dep_fail.set_issue(sf::ASSET2, Issue::Xrp).unwrap();
    dep_fail
        .set_amount(sf::AMOUNT, STAmount::iou(100, 0, usd, gw).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(dep_fail, &bob_pk, &bob_sk)).ter,
        TER::TecInsufReserveLine
    );

    // tfLPToken deposit when `ammLPHolds == 0` and `xrpLiquid(1) == 0` also returns tecINSUF_RESERVE_LINE.
    let mut lpt_fail = base_tx(TransactionType::AMMDeposit, bob, next_seq(&view, &bob), 10);
    lpt_fail
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_LP_TOKEN)
        .unwrap();
    lpt_fail.set_issue(sf::ASSET, usd_issue).unwrap();
    lpt_fail.set_issue(sf::ASSET2, Issue::Xrp).unwrap();
    lpt_fail
        .set_amount(
            sf::LP_TOKEN_OUT,
            STAmount::iou(100, 0, lp_cur, amm_acct).unwrap(),
        )
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(lpt_fail, &bob_pk, &bob_sk)).ter,
        TER::TecInsufReserveLine
    );

    // Give Bob +1 XRP above reserve(owner_count + 1); the same IOU-only deposit now succeeds.
    let mut bob_root = read_account(&view, &bob).unwrap().unwrap();
    bob_root
        .set_amount(sf::BALANCE, STAmount::xrp(reserve_plus_one + XRP).unwrap())
        .unwrap();
    view.raw_replace(Keylet::account(&bob).key, &bob_root)
        .unwrap();

    let mut dep_ok = base_tx(TransactionType::AMMDeposit, bob, next_seq(&view, &bob), 10);
    dep_ok
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SINGLE_ASSET)
        .unwrap();
    dep_ok.set_issue(sf::ASSET, usd_issue).unwrap();
    dep_ok.set_issue(sf::ASSET2, Issue::Xrp).unwrap();
    dep_ok
        .set_amount(sf::AMOUNT, STAmount::iou(100, 0, usd, gw).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(dep_ok, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );

    // Now Bob holds positive LP tokens (`ammLPHolds > 0`): even with balance <= reserve(owner_count + 1),
    // an IOU-only deposit must NOT fail with tecINSUF_RESERVE_LINE.
    let mut bob_root = read_account(&view, &bob).unwrap().unwrap();
    bob_root
        .set_amount(sf::BALANCE, STAmount::xrp(reserve_plus_one).unwrap())
        .unwrap();
    view.raw_replace(Keylet::account(&bob).key, &bob_root)
        .unwrap();

    let mut dep_existing_lp = base_tx(TransactionType::AMMDeposit, bob, next_seq(&view, &bob), 10);
    dep_existing_lp
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SINGLE_ASSET)
        .unwrap();
    dep_existing_lp.set_issue(sf::ASSET, usd_issue).unwrap();
    dep_existing_lp.set_issue(sf::ASSET2, Issue::Xrp).unwrap();
    dep_existing_lp
        .set_amount(sf::AMOUNT, STAmount::iou(100, 0, usd, gw).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(dep_existing_lp, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );
}

// ===========================================================================
// 3. AMMWithdraw All 7 Modes + Full Delete Tests
// ===========================================================================

#[test]
fn amm_withdraw_all_seven_modes_and_full_delete() {
    let (gw_pk, gw_sk, gw) = keypair(30);
    let (alice_pk, alice_sk, alice) = keypair(31);
    let (bob_pk, bob_sk, bob) = keypair(32);
    let usd = Currency::from_iso("USD").unwrap();
    let mut view = setup_ledger(
        &[
            (gw, 1000 * XRP, 1),
            (alice, 5000 * XRP, 1),
            (bob, 5000 * XRP, 1),
        ],
        amm_rules(),
    );
    set_account_flags(&mut view, gw, ASF_DEFAULT_RIPPLE, &gw_pk, &gw_sk, 1);
    trust_and_fund(
        &mut view, alice, &alice_pk, &alice_sk, 1, gw, &gw_pk, &gw_sk, 2, usd, 10_000_000, 100_000,
    );
    trust_and_fund(
        &mut view, bob, &bob_pk, &bob_sk, 1, gw, &gw_pk, &gw_sk, 3, usd, 10_000_000, 100_000,
    );

    let (amm_acct, kl, usd_issue, _) = create_xrp_usd_amm(
        &mut view,
        alice,
        &alice_pk,
        &alice_sk,
        100 * XRP,
        10_000,
        usd,
        gw,
        100,
    );
    let lp_cur = lp_token_currency(&Issue::Xrp, &usd_issue);

    // Bob deposits 100% equal -> 1_000_000 LP (total pool = 2_000_000 LP, 200 XRP, 20_000 USD)
    let mut dep = base_tx(TransactionType::AMMDeposit, bob, next_seq(&view, &bob), 10);
    dep.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_LP_TOKEN)
        .unwrap();
    dep.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    dep.set_issue(sf::ASSET2, usd_issue).unwrap();
    dep.set_amount(
        sf::LP_TOKEN_OUT,
        STAmount::iou(1_000_000, 0, lp_cur, amm_acct).unwrap(),
    )
    .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(dep, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );

    // Mode 1: tfLPToken — Bob withdraws 100_000 LP
    let mut w1 = base_tx(TransactionType::AMMWithdraw, bob, next_seq(&view, &bob), 10);
    w1.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_LP_TOKEN)
        .unwrap();
    w1.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    w1.set_issue(sf::ASSET2, usd_issue).unwrap();
    w1.set_amount(
        sf::LP_TOKEN_IN,
        STAmount::iou(100_000, 0, lp_cur, amm_acct).unwrap(),
    )
    .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(w1, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );
    assert_eq!(
        lp_balance_of(&view, &bob, &Issue::Xrp, &usd_issue, &amm_acct),
        900_000
    );

    // Mode 2: tfSingleAsset — Bob withdraws 500 USD
    let lp_before = lp_balance_of(&view, &bob, &Issue::Xrp, &usd_issue, &amm_acct);
    let mut w2 = base_tx(TransactionType::AMMWithdraw, bob, next_seq(&view, &bob), 10);
    w2.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SINGLE_ASSET)
        .unwrap();
    w2.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    w2.set_issue(sf::ASSET2, usd_issue).unwrap();
    w2.set_amount(sf::AMOUNT, STAmount::iou(500, 0, usd, gw).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(w2, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );
    assert!(lp_balance_of(&view, &bob, &Issue::Xrp, &usd_issue, &amm_acct) < lp_before);

    // Mode 3: tfTwoAsset — Bob withdraws up to 10 XRP and 2000 USD
    let lp_before = lp_balance_of(&view, &bob, &Issue::Xrp, &usd_issue, &amm_acct);
    let mut w3 = base_tx(TransactionType::AMMWithdraw, bob, next_seq(&view, &bob), 10);
    w3.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_TWO_ASSET)
        .unwrap();
    w3.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    w3.set_issue(sf::ASSET2, usd_issue).unwrap();
    w3.set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    w3.set_amount(sf::AMOUNT2, STAmount::iou(2000, 0, usd, gw).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(w3, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );
    assert!(lp_balance_of(&view, &bob, &Issue::Xrp, &usd_issue, &amm_acct) < lp_before);

    // Mode 4: tfOneAssetLPToken — Bob burns 20_000 LP for >= 1 XRP
    let lp_before = lp_balance_of(&view, &bob, &Issue::Xrp, &usd_issue, &amm_acct);
    let mut w4 = base_tx(TransactionType::AMMWithdraw, bob, next_seq(&view, &bob), 10);
    w4.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_ONE_ASSET_LP_TOKEN)
        .unwrap();
    w4.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    w4.set_issue(sf::ASSET2, usd_issue).unwrap();
    w4.set_amount(sf::AMOUNT, STAmount::xrp(XRP).unwrap())
        .unwrap();
    w4.set_amount(
        sf::LP_TOKEN_IN,
        STAmount::iou(20_000, 0, lp_cur, amm_acct).unwrap(),
    )
    .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(w4, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );
    assert_eq!(
        lp_balance_of(&view, &bob, &Issue::Xrp, &usd_issue, &amm_acct),
        lp_before - 20_000
    );

    // Mode 5: tfLimitLPToken — Bob withdraws USD with valid EPrice limit (~55 LP/USD, between ~48 and ~96)
    let lp_before = lp_balance_of(&view, &bob, &Issue::Xrp, &usd_issue, &amm_acct);
    let mut w5 = base_tx(TransactionType::AMMWithdraw, bob, next_seq(&view, &bob), 10);
    w5.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_LIMIT_LP_TOKEN)
        .unwrap();
    w5.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    w5.set_issue(sf::ASSET2, usd_issue).unwrap();
    w5.set_amount(sf::AMOUNT, STAmount::iou(1, 0, usd, gw).unwrap())
        .unwrap();
    w5.set_amount(sf::E_PRICE, STAmount::iou(55, 0, lp_cur, amm_acct).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(w5, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );
    assert!(lp_balance_of(&view, &bob, &Issue::Xrp, &usd_issue, &amm_acct) < lp_before);

    // Mode 6a: tfOneAssetWithdrawAll with Amount > pool balance -> tecAMM_BALANCE (preclaim)
    let mut w6_over = base_tx(TransactionType::AMMWithdraw, bob, next_seq(&view, &bob), 10);
    w6_over
        .set_u32(
            sf::FLAGS,
            TF_FULLY_CANONICAL_SIG | TF_ONE_ASSET_WITHDRAW_ALL,
        )
        .unwrap();
    w6_over.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    w6_over.set_issue(sf::ASSET2, usd_issue).unwrap();
    w6_over
        .set_amount(sf::AMOUNT, STAmount::xrp(10_000 * XRP).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(w6_over, &bob_pk, &bob_sk)).ter,
        TER::TecAmmBalance
    );

    // Mode 6: tfOneAssetWithdrawAll — Bob withdraws all remaining LP into XRP
    let mut w6 = base_tx(TransactionType::AMMWithdraw, bob, next_seq(&view, &bob), 10);
    w6.set_u32(
        sf::FLAGS,
        TF_FULLY_CANONICAL_SIG | TF_ONE_ASSET_WITHDRAW_ALL,
    )
    .unwrap();
    w6.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    w6.set_issue(sf::ASSET2, usd_issue).unwrap();
    w6.set_amount(sf::AMOUNT, STAmount::xrp(XRP).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(w6, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );
    assert_eq!(
        lp_balance_of(&view, &bob, &Issue::Xrp, &usd_issue, &amm_acct),
        0
    );

    // Mode 7: tfWithdrawAll by Alice (last LP) -> deletes ltAMM + pseudo-account!
    let mut w7 = base_tx(
        TransactionType::AMMWithdraw,
        alice,
        next_seq(&view, &alice),
        10,
    );
    w7.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_WITHDRAW_ALL)
        .unwrap();
    w7.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    w7.set_issue(sf::ASSET2, usd_issue).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(w7, &alice_pk, &alice_sk)).ter,
        TER::TesSuccess
    );
    assert!(view.read(&kl).unwrap().is_none(), "ltAMM should be deleted");
    assert!(
        read_account(&view, &amm_acct).unwrap().is_none(),
        "pseudo-account should be deleted"
    );
}

// ===========================================================================
// 4. AMMVote Tests (8 slots, pruning, replacement, weighted avg)
// ===========================================================================

#[test]
fn amm_vote_eight_slots_prune_replace_and_weighted_average() {
    let (gw_pk, gw_sk, gw) = keypair(40);
    let mut lps = Vec::new();
    for i in 0..10u8 {
        lps.push(keypair(41 + i));
    }
    let usd = Currency::from_iso("USD").unwrap();
    let mut accts: Vec<(AccountId, u64, u32)> = vec![(gw, 1000 * XRP, 1)];
    for &(_, _, a) in &lps {
        accts.push((a, 1000 * XRP, 1));
    }
    let mut view = setup_ledger(&accts, amm_rules());
    set_account_flags(&mut view, gw, ASF_DEFAULT_RIPPLE, &gw_pk, &gw_sk, 1);

    for (idx, (pk, sk, acct)) in lps.iter().enumerate() {
        trust_and_fund(
            &mut view,
            *acct,
            pk,
            sk,
            1,
            gw,
            &gw_pk,
            &gw_sk,
            2 + idx as u32,
            usd,
            10_000_000,
            100_000,
        );
    }

    // LP[0] creates pool (100 XRP / 10_000 USD -> 1_000_000 LP, fee = 100)
    let (amm_acct, kl, usd_issue, _) = create_xrp_usd_amm(
        &mut view,
        lps[0].2,
        &lps[0].0,
        &lps[0].1,
        100 * XRP,
        10_000,
        usd,
        gw,
        100,
    );
    let lp_cur = lp_token_currency(&Issue::Xrp, &usd_issue);

    // LP[1..8] deposit varying amounts and vote; LP[1] gets smallest (10_000 LP)
    for (idx, (pk, sk, acct)) in lps.iter().enumerate().take(9).skip(1) {
        let lp_want = if idx == 1 {
            10_000
        } else {
            (idx as i128) * 100_000
        };
        let mut dep = base_tx(
            TransactionType::AMMDeposit,
            *acct,
            next_seq(&view, acct),
            10,
        );
        dep.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_LP_TOKEN)
            .unwrap();
        dep.set_issue(sf::ASSET, Issue::Xrp).unwrap();
        dep.set_issue(sf::ASSET2, usd_issue).unwrap();
        dep.set_amount(
            sf::LP_TOKEN_OUT,
            STAmount::iou(lp_want, 0, lp_cur, amm_acct).unwrap(),
        )
        .unwrap();
        assert_eq!(apply(&mut view, &sign_tx(dep, pk, sk)).ter, TER::TesSuccess);

        if idx <= 7 {
            let mut v = base_tx(TransactionType::AMMVote, *acct, next_seq(&view, acct), 10);
            v.set_issue(sf::ASSET, Issue::Xrp).unwrap();
            v.set_issue(sf::ASSET2, usd_issue).unwrap();
            v.set_u16(sf::TRADING_FEE, (idx as u16) * 100).unwrap();
            assert_eq!(apply(&mut view, &sign_tx(v, pk, sk)).ter, TER::TesSuccess);
        }
    }
    assert_eq!(
        view.read(&kl)
            .unwrap()
            .unwrap()
            .get_array(&sf::VOTE_SLOTS)
            .unwrap()
            .len(),
        8
    );

    // LP[9] deposits 5_000 LP (smaller than LP[1]'s 10_000) -> voting fails tecAMM_FAILED
    let mut dep9 = base_tx(
        TransactionType::AMMDeposit,
        lps[9].2,
        next_seq(&view, &lps[9].2),
        10,
    );
    dep9.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_LP_TOKEN)
        .unwrap();
    dep9.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    dep9.set_issue(sf::ASSET2, usd_issue).unwrap();
    dep9.set_amount(
        sf::LP_TOKEN_OUT,
        STAmount::iou(5_000, 0, lp_cur, amm_acct).unwrap(),
    )
    .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(dep9, &lps[9].0, &lps[9].1)).ter,
        TER::TesSuccess
    );

    let mut v9_non_evict = base_tx(
        TransactionType::AMMVote,
        lps[9].2,
        next_seq(&view, &lps[9].2),
        10,
    );
    v9_non_evict.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    v9_non_evict.set_issue(sf::ASSET2, usd_issue).unwrap();
    v9_non_evict.set_u16(sf::TRADING_FEE, 900).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(v9_non_evict, &lps[9].0, &lps[9].1)).ter,
        TER::TesSuccess
    );
    let slots_non_evict = view
        .read(&kl)
        .unwrap()
        .unwrap()
        .get_array(&sf::VOTE_SLOTS)
        .unwrap()
        .clone();
    assert_eq!(slots_non_evict.len(), 8);
    assert!(
        slots_non_evict
            .iter()
            .all(|(_, e)| e.get_account(&sf::ACCOUNT) != Some(lps[9].2)),
        "LP[9] cannot evict any larger voter, yet AMMVote still refreshes slots and succeeds"
    );

    // LP[8] (800_000 LP) votes 900 -> replaces weakest slot LP[1]
    let mut v8 = base_tx(
        TransactionType::AMMVote,
        lps[8].2,
        next_seq(&view, &lps[8].2),
        10,
    );
    v8.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    v8.set_issue(sf::ASSET2, usd_issue).unwrap();
    v8.set_u16(sf::TRADING_FEE, 900).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(v8, &lps[8].0, &lps[8].1)).ter,
        TER::TesSuccess
    );
    let amm_sle = view.read(&kl).unwrap().unwrap();
    let slots = amm_sle.get_array(&sf::VOTE_SLOTS).unwrap();
    assert_eq!(slots.len(), 8);
    assert!(slots
        .iter()
        .all(|(_, e)| e.get_account(&sf::ACCOUNT) != Some(lps[1].2)));
    assert!(slots
        .iter()
        .any(|(_, e)| e.get_account(&sf::ACCOUNT) == Some(lps[8].2)));

    // Verify weighted average TradingFee and DiscountedFee = fee / 10
    let tfee = amm_sle.get_u16(&sf::TRADING_FEE).unwrap();
    assert_eq!(
        amm_sle
            .get_object(&sf::AUCTION_SLOT)
            .unwrap()
            .get_u16(&sf::DISCOUNTED_FEE),
        Some(tfee / 10)
    );

    // Prune 0-LP voter: LP[2] withdraws all -> LP[9] votes -> LP[2] pruned, LP[9] enters cleanly!
    let mut w2 = base_tx(
        TransactionType::AMMWithdraw,
        lps[2].2,
        next_seq(&view, &lps[2].2),
        10,
    );
    w2.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_WITHDRAW_ALL)
        .unwrap();
    w2.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    w2.set_issue(sf::ASSET2, usd_issue).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(w2, &lps[2].0, &lps[2].1)).ter,
        TER::TesSuccess
    );

    let mut v9 = base_tx(
        TransactionType::AMMVote,
        lps[9].2,
        next_seq(&view, &lps[9].2),
        10,
    );
    v9.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    v9.set_issue(sf::ASSET2, usd_issue).unwrap();
    v9.set_u16(sf::TRADING_FEE, 900).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(v9, &lps[9].0, &lps[9].1)).ter,
        TER::TesSuccess
    );
    let slots_after = view
        .read(&kl)
        .unwrap()
        .unwrap()
        .get_array(&sf::VOTE_SLOTS)
        .unwrap()
        .clone();
    assert!(slots_after
        .iter()
        .all(|(_, e)| e.get_account(&sf::ACCOUNT) != Some(lps[2].2)));
    assert!(slots_after
        .iter()
        .any(|(_, e)| e.get_account(&sf::ACCOUNT) == Some(lps[9].2)));
}

// ===========================================================================
// 5. AMMBid Tests (Dutch auction pricing, refund, burn, AuthAccounts)
// ===========================================================================

#[test]
fn amm_bid_dutch_auction_refund_burn_and_auth_accounts() {
    let (gw_pk, gw_sk, gw) = keypair(60);
    let (alice_pk, alice_sk, alice) = keypair(61);
    let (bob_pk, bob_sk, bob) = keypair(62);
    let (carol_pk, carol_sk, carol) = keypair(63);
    let (_, _, dave) = keypair(64);
    let (_, _, eve) = keypair(65);
    let (_, _, frank) = keypair(66);
    let usd = Currency::from_iso("USD").unwrap();
    let mut view = setup_ledger(
        &[
            (gw, 1000 * XRP, 1),
            (alice, 5000 * XRP, 1),
            (bob, 5000 * XRP, 1),
            (carol, 5000 * XRP, 1),
            (dave, 100 * XRP, 1),
            (eve, 100 * XRP, 1),
            (frank, 100 * XRP, 1),
        ],
        amm_rules(),
    );
    set_account_flags(&mut view, gw, ASF_DEFAULT_RIPPLE, &gw_pk, &gw_sk, 1);
    trust_and_fund(
        &mut view, alice, &alice_pk, &alice_sk, 1, gw, &gw_pk, &gw_sk, 2, usd, 10_000_000, 100_000,
    );
    trust_and_fund(
        &mut view, bob, &bob_pk, &bob_sk, 1, gw, &gw_pk, &gw_sk, 3, usd, 10_000_000, 100_000,
    );
    trust_and_fund(
        &mut view, carol, &carol_pk, &carol_sk, 1, gw, &gw_pk, &gw_sk, 4, usd, 10_000_000, 100_000,
    );

    // Alice creates pool (100 XRP / 10_000 USD -> 1_000_000 LP, fee = 1000)
    let (amm_acct, kl, usd_issue, _) = create_xrp_usd_amm(
        &mut view,
        alice,
        &alice_pk,
        &alice_sk,
        100 * XRP,
        10_000,
        usd,
        gw,
        1000,
    );
    let lp_cur = lp_token_currency(&Issue::Xrp, &usd_issue);

    // Bob deposits 1_000_000 LP, Carol deposits 1_000_000 LP (total = 3_000_000 LP)
    for (pk, sk, acct) in [(&bob_pk, &bob_sk, bob), (&carol_pk, &carol_sk, carol)] {
        let mut d = base_tx(
            TransactionType::AMMDeposit,
            acct,
            next_seq(&view, &acct),
            10,
        );
        d.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_LP_TOKEN)
            .unwrap();
        d.set_issue(sf::ASSET, Issue::Xrp).unwrap();
        d.set_issue(sf::ASSET2, usd_issue).unwrap();
        d.set_amount(
            sf::LP_TOKEN_OUT,
            STAmount::iou(1_000_000, 0, lp_cur, amm_acct).unwrap(),
        )
        .unwrap();
        assert_eq!(apply(&mut view, &sign_tx(d, pk, sk)).ter, TER::TesSuccess);
    }

    // Invalid AuthAccounts (>4) and self/duplicate under fixAMMv1_3 -> temMALFORMED
    let mut too_many = base_tx(TransactionType::AMMBid, bob, next_seq(&view, &bob), 10);
    too_many.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    too_many.set_issue(sf::ASSET2, usd_issue).unwrap();
    let mut arr5 = STArray::new();
    for a in [alice, carol, dave, eve, frank] {
        let mut o = STObject::new();
        o.set_account(sf::ACCOUNT, a).unwrap();
        arr5.push(sf::AUTH_ACCOUNT, o).unwrap();
    }
    too_many.set_array(sf::AUTH_ACCOUNTS, arr5).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(too_many, &bob_pk, &bob_sk)).ter,
        TER::TemMalformed
    );

    // Self in AuthAccounts -> temMALFORMED
    let mut self_auth = base_tx(TransactionType::AMMBid, bob, next_seq(&view, &bob), 10);
    self_auth.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    self_auth.set_issue(sf::ASSET2, usd_issue).unwrap();
    let mut arr_self = STArray::new();
    let mut o_self = STObject::new();
    o_self.set_account(sf::ACCOUNT, bob).unwrap();
    arr_self.push(sf::AUTH_ACCOUNT, o_self).unwrap();
    self_auth.set_array(sf::AUTH_ACCOUNTS, arr_self).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(self_auth, &bob_pk, &bob_sk)).ter,
        TER::TemMalformed
    );

    // Bid 1: Bob bids with BidMin = 10_000 LP and AuthAccounts = [dave, eve]
    let mut bid1 = base_tx(TransactionType::AMMBid, bob, next_seq(&view, &bob), 10);
    bid1.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    bid1.set_issue(sf::ASSET2, usd_issue).unwrap();
    bid1.set_amount(
        sf::BID_MIN,
        STAmount::iou(10_000, 0, lp_cur, amm_acct).unwrap(),
    )
    .unwrap();
    let mut arr2 = STArray::new();
    for a in [dave, eve] {
        let mut o = STObject::new();
        o.set_account(sf::ACCOUNT, a).unwrap();
        arr2.push(sf::AUTH_ACCOUNT, o).unwrap();
    }
    bid1.set_array(sf::AUTH_ACCOUNTS, arr2).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(bid1, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );
    // Prev owner Alice had price 0, so entire 10_000 LP is burned
    assert_eq!(
        lp_balance_of(&view, &bob, &Issue::Xrp, &usd_issue, &amm_acct),
        990_000
    );
    let amm_1 = view.read(&kl).unwrap().unwrap();
    assert_eq!(
        amm_1.get_amount(&sf::LP_TOKEN_BALANCE),
        Some(STAmount::iou(2_990_000, 0, lp_cur, amm_acct).unwrap())
    );
    assert_eq!(
        amm_1
            .get_object(&sf::AUCTION_SLOT)
            .unwrap()
            .get_account(&sf::ACCOUNT),
        Some(bob)
    );

    // Bid 2 at slot 5 (5 * 4320s later): Carol outbids Bob -> pays refund + burns remainder
    view.header_mut().parent_close_time += 5 * AUCTION_TIME_SLOT_SECS + 100;
    let bob_lp_before = lp_balance_of(&view, &bob, &Issue::Xrp, &usd_issue, &amm_acct);
    let lpt_before = amm_1.get_amount(&sf::LP_TOKEN_BALANCE).unwrap();

    let mut bid2 = base_tx(TransactionType::AMMBid, carol, next_seq(&view, &carol), 10);
    bid2.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    bid2.set_issue(sf::ASSET2, usd_issue).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(bid2, &carol_pk, &carol_sk)).ter,
        TER::TesSuccess
    );

    let bob_lp_after = lp_balance_of(&view, &bob, &Issue::Xrp, &usd_issue, &amm_acct);
    let amm_2 = view.read(&kl).unwrap().unwrap();
    let lpt_after = amm_2.get_amount(&sf::LP_TOKEN_BALANCE).unwrap();
    assert!(
        bob_lp_after > bob_lp_before,
        "Bob should receive slot refund"
    );
    assert!(lpt_after < lpt_before, "Bid minus refund must be burned");
    assert_eq!(
        amm_2
            .get_object(&sf::AUCTION_SLOT)
            .unwrap()
            .get_account(&sf::ACCOUNT),
        Some(carol)
    );

    // BidMax below computed price -> tecAMM_FAILED
    let mut bid_max_fail = base_tx(TransactionType::AMMBid, alice, next_seq(&view, &alice), 10);
    bid_max_fail.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    bid_max_fail.set_issue(sf::ASSET2, usd_issue).unwrap();
    bid_max_fail
        .set_amount(sf::BID_MAX, STAmount::iou(1, 0, lp_cur, amm_acct).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(bid_max_fail, &alice_pk, &alice_sk)).ter,
        TER::TecAmmFailed
    );
}

// ===========================================================================
// 6. AMMDelete Tests (Non-empty rejection, full delete, >512 TecIncomplete)
// ===========================================================================

#[test]
fn amm_delete_and_tec_incomplete_over_512_trustlines() {
    let (gw_pk, gw_sk, gw) = keypair(70);
    let (alice_pk, alice_sk, alice) = keypair(71);
    let usd = Currency::from_iso("USD").unwrap();
    let mut view = setup_ledger(&[(gw, 1000 * XRP, 1), (alice, 5000 * XRP, 1)], amm_rules());
    set_account_flags(&mut view, gw, ASF_DEFAULT_RIPPLE, &gw_pk, &gw_sk, 1);
    trust_and_fund(
        &mut view, alice, &alice_pk, &alice_sk, 1, gw, &gw_pk, &gw_sk, 2, usd, 10_000_000, 100_000,
    );

    let (amm_acct, kl, usd_issue, lpt) = create_xrp_usd_amm(
        &mut view,
        alice,
        &alice_pk,
        &alice_sk,
        100 * XRP,
        10_000,
        usd,
        gw,
        100,
    );
    let lp_cur = lp_token_currency(&Issue::Xrp, &usd_issue);

    // Non-empty pool -> tecAMM_NOT_EMPTY
    let mut del_non_empty = base_tx(
        TransactionType::AMMDelete,
        alice,
        next_seq(&view, &alice),
        10,
    );
    del_non_empty.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    del_non_empty.set_issue(sf::ASSET2, usd_issue).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(del_non_empty, &alice_pk, &alice_sk)).ter,
        TER::TecAmmNotEmpty
    );

    // Empty the AMM LP balance AND insert 520 extra zero-balance LP trustlines into amm_acct's OwnerDir
    let mut empty_amm = view.read(&kl).unwrap().unwrap();
    empty_amm
        .set_amount(sf::LP_TOKEN_BALANCE, STAmount::zero_for_issue(lpt.issue()))
        .unwrap();
    view.raw_replace(kl.key, &empty_amm).unwrap();

    // Clear AMM's asset holdings for clean invariant check
    let mut amm_root = read_account(&view, &amm_acct).unwrap().unwrap();
    view.header_mut().drops -= amm_root.get_amount(&sf::BALANCE).unwrap().mantissa();
    amm_root
        .set_amount(sf::BALANCE, STAmount::zero_xrp())
        .unwrap();
    view.raw_replace(Keylet::account(&amm_acct).key, &amm_root)
        .unwrap();

    {
        // Add 520 zero-balance LP trustlines via Sandbox directly onto OpenView
        let mut sb = xrpl_tx_engine::Sandbox::new(&view, ApplyFlags::NONE);
        for i in 0..520u32 {
            let mut raw = [0u8; 20];
            raw[0] = 0xAA;
            raw[16..20].copy_from_slice(&i.to_be_bytes());
            let dummy = AccountId(raw);
            let dummy_sle = create_account_root(dummy, 20 * XRP, 1).unwrap();
            sb.insert(Keylet::account(&dummy).key, dummy_sle).unwrap();

            let (low, high) = if dummy < amm_acct {
                (dummy, amm_acct)
            } else {
                (amm_acct, dummy)
            };
            let rs_kl = Keylet::ripple_state(&low, &high, &lp_cur);
            let ln = owner_dir_add(&mut sb, &low, rs_kl.key).unwrap().unwrap();
            let hn = owner_dir_add(&mut sb, &high, rs_kl.key).unwrap().unwrap();
            let mut rs = STObject::new();
            rs.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
                .unwrap();
            rs.set_u64(sf::LOW_NODE, ln).unwrap();
            rs.set_u64(sf::HIGH_NODE, hn).unwrap();
            rs.set_amount(
                sf::BALANCE,
                STAmount::zero_iou(lp_cur, AccountId::NO_ACCOUNT).unwrap(),
            )
            .unwrap();
            rs.set_amount(sf::LOW_LIMIT, STAmount::zero_iou(lp_cur, low).unwrap())
                .unwrap();
            rs.set_amount(sf::HIGH_LIMIT, STAmount::zero_iou(lp_cur, high).unwrap())
                .unwrap();
            rs.set_u32(
                sf::FLAGS,
                if dummy == low {
                    LSF_LOW_RESERVE
                } else {
                    LSF_HIGH_RESERVE
                },
            )
            .unwrap();
            sb.insert(rs_kl.key, rs).unwrap();
        }
        let commit = sb.into_commit();
        // Flush into OpenView cleanly using internal closed-ledger apply helper
        let res = commit
            .apply_to_open_view(
                &mut view,
                &base_tx(TransactionType::AMMDelete, alice, 999, 10),
                xrpl_crypto::Hash256([0x55; 32]),
                TER::TesSuccess,
                None,
            )
            .unwrap();
        assert_eq!(res.ter, TER::TesSuccess);
    }

    // Also zero out Alice's LP trustline and gateway trustline balances so all lines are deletable
    let mut alice_lp = view
        .read(&Keylet::ripple_state(&alice, &amm_acct, &lp_cur))
        .unwrap()
        .unwrap();
    alice_lp
        .set_amount(
            sf::BALANCE,
            STAmount::zero_iou(lp_cur, AccountId::NO_ACCOUNT).unwrap(),
        )
        .unwrap();
    view.raw_replace(
        Keylet::ripple_state(&alice, &amm_acct, &lp_cur).key,
        &alice_lp,
    )
    .unwrap();
    let mut gw_line = view
        .read(&Keylet::ripple_state(&gw, &amm_acct, &usd))
        .unwrap()
        .unwrap();
    gw_line
        .set_amount(
            sf::BALANCE,
            STAmount::zero_iou(usd, AccountId::NO_ACCOUNT).unwrap(),
        )
        .unwrap();
    view.raw_replace(Keylet::ripple_state(&gw, &amm_acct, &usd).key, &gw_line)
        .unwrap();

    // First AMMDelete deletes 512 trustlines and returns TecIncomplete with ltAMM preserved
    let mut del1 = base_tx(
        TransactionType::AMMDelete,
        alice,
        next_seq(&view, &alice),
        10,
    );
    del1.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    del1.set_issue(sf::ASSET2, usd_issue).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(del1, &alice_pk, &alice_sk)).ter,
        TER::TecIncomplete
    );
    assert!(
        view.read(&kl).unwrap().is_some(),
        "ltAMM stays intact on TecIncomplete"
    );
    assert!(read_account(&view, &amm_acct).unwrap().is_some());

    // Second AMMDelete deletes remaining trustlines + ltAMM + pseudo-account -> tesSUCCESS!
    let mut del2 = base_tx(
        TransactionType::AMMDelete,
        alice,
        next_seq(&view, &alice),
        10,
    );
    del2.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    del2.set_issue(sf::ASSET2, usd_issue).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(del2, &alice_pk, &alice_sk)).ter,
        TER::TesSuccess
    );
    assert!(
        view.read(&kl).unwrap().is_none(),
        "ltAMM deleted on second AMMDelete"
    );
    assert!(
        read_account(&view, &amm_acct).unwrap().is_none(),
        "pseudo-account deleted"
    );
}

// ===========================================================================
// 7. AMMClawback Tests (Permissions, Partial/Full, tfClawTwoAssets, Freeze Bypass)
// ===========================================================================

#[test]
fn amm_clawback_single_two_assets_permissions_and_freeze_bypass() {
    let (gw_pk, gw_sk, gw) = keypair(80);
    let (gw2_pk, gw2_sk, gw2) = keypair(83);
    let (alice_pk, alice_sk, alice) = keypair(81);
    let (bob_pk, bob_sk, bob) = keypair(82);
    let usd = Currency::from_iso("USD").unwrap();
    let eur = Currency::from_iso("EUR").unwrap();
    let usd_issue = Issue::Iou {
        currency: usd,
        issuer: gw,
    };
    let eur_issue = Issue::Iou {
        currency: eur,
        issuer: gw,
    };
    let no_claw_usd = Issue::Iou {
        currency: usd,
        issuer: gw2,
    };

    let mut view = setup_ledger(
        &[
            (gw, 1000 * XRP, 1),
            (gw2, 1000 * XRP, 1),
            (alice, 5000 * XRP, 1),
            (bob, 5000 * XRP, 1),
        ],
        amm_rules(),
    );
    set_account_flags(&mut view, gw, ASF_DEFAULT_RIPPLE, &gw_pk, &gw_sk, 1);
    set_account_flags(
        &mut view,
        gw,
        ASF_ALLOW_TRUST_LINE_CLAWBACK,
        &gw_pk,
        &gw_sk,
        2,
    );
    set_account_flags(&mut view, gw2, ASF_DEFAULT_RIPPLE, &gw2_pk, &gw2_sk, 1);

    trust_and_fund(
        &mut view, alice, &alice_pk, &alice_sk, 1, gw, &gw_pk, &gw_sk, 3, usd, 10_000_000, 100_000,
    );
    trust_and_fund(
        &mut view, alice, &alice_pk, &alice_sk, 2, gw, &gw_pk, &gw_sk, 4, eur, 10_000_000, 100_000,
    );
    trust_and_fund(
        &mut view, bob, &bob_pk, &bob_sk, 1, gw, &gw_pk, &gw_sk, 5, usd, 10_000_000, 100_000,
    );
    trust_and_fund(
        &mut view, bob, &bob_pk, &bob_sk, 2, gw, &gw_pk, &gw_sk, 6, eur, 10_000_000, 100_000,
    );

    // Without AMM and without lsfAllowTrustLineClawback (gw2) -> terNO_AMM
    // (matches `AMMClawback.cpp::preclaim`: AMM existence is checked before clawback flag).
    let mut no_perm = base_tx(TransactionType::AMMClawback, gw2, next_seq(&view, &gw2), 10);
    no_perm.set_account(sf::HOLDER, bob).unwrap();
    no_perm.set_issue(sf::ASSET, no_claw_usd).unwrap();
    no_perm.set_issue(sf::ASSET2, Issue::Xrp).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(no_perm, &gw2_pk, &gw2_sk)).ter,
        TER::TerNoAmm
    );

    // Create USD/EUR AMM
    let inc = view.fees().reserve_increment_drops;
    let mut create = base_tx(
        TransactionType::AMMCreate,
        alice,
        next_seq(&view, &alice),
        inc,
    );
    create
        .set_amount(sf::AMOUNT, STAmount::iou(10_000, 0, usd, gw).unwrap())
        .unwrap();
    create
        .set_amount(sf::AMOUNT2, STAmount::iou(10_000, 0, eur, gw).unwrap())
        .unwrap();
    create.set_u16(sf::TRADING_FEE, 0).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(create, &alice_pk, &alice_sk)).ter,
        TER::TesSuccess
    );

    let kl = Keylet::amm(&usd_issue, &eur_issue);
    let amm_acct = view
        .read(&kl)
        .unwrap()
        .unwrap()
        .get_account(&sf::ACCOUNT)
        .unwrap();
    let lp_cur = lp_token_currency(&usd_issue, &eur_issue);

    // Bob deposits 10_000 LP
    let mut dep = base_tx(TransactionType::AMMDeposit, bob, next_seq(&view, &bob), 10);
    dep.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_LP_TOKEN)
        .unwrap();
    dep.set_issue(sf::ASSET, usd_issue).unwrap();
    dep.set_issue(sf::ASSET2, eur_issue).unwrap();
    dep.set_amount(
        sf::LP_TOKEN_OUT,
        STAmount::iou(10_000, 0, lp_cur, amm_acct).unwrap(),
    )
    .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(dep, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );

    // Freeze Bob's LP trustline & USD trustline — AMMClawback MUST succeed regardless!
    let bob_lp_kl = Keylet::ripple_state(&bob, &amm_acct, &lp_cur);
    let mut bob_lp_rs = view.read(&bob_lp_kl).unwrap().unwrap();
    let f_flag = if amm_acct < bob {
        LSF_LOW_FREEZE
    } else {
        LSF_HIGH_FREEZE
    };
    bob_lp_rs
        .set_u32(sf::FLAGS, bob_lp_rs.flags() | f_flag)
        .unwrap();
    view.raw_replace(bob_lp_kl.key, &bob_lp_rs).unwrap();

    // Partial clawback of 2000 USD WITHOUT tfClawTwoAssets -> USD goes to gw, EUR goes to Bob!
    let mut bob_eur_rs = view
        .read(&Keylet::ripple_state(&bob, &gw, &eur))
        .unwrap()
        .unwrap();
    let eur_before = if bob > gw {
        bob_eur_rs.get_amount(&sf::BALANCE).unwrap().neg()
    } else {
        bob_eur_rs.get_amount(&sf::BALANCE).unwrap()
    };
    let mut claw1 = base_tx(TransactionType::AMMClawback, gw, next_seq(&view, &gw), 10);
    claw1.set_account(sf::HOLDER, bob).unwrap();
    claw1.set_issue(sf::ASSET, usd_issue).unwrap();
    claw1.set_issue(sf::ASSET2, eur_issue).unwrap();
    claw1
        .set_amount(sf::AMOUNT, STAmount::iou(2_000, 0, usd, gw).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(claw1, &gw_pk, &gw_sk)).ter,
        TER::TesSuccess
    );
    bob_eur_rs = view
        .read(&Keylet::ripple_state(&bob, &gw, &eur))
        .unwrap()
        .unwrap();
    let eur_after = if bob > gw {
        bob_eur_rs.get_amount(&sf::BALANCE).unwrap().neg()
    } else {
        bob_eur_rs.get_amount(&sf::BALANCE).unwrap()
    };
    assert!(
        eur_after > eur_before,
        "Bob receives paired EUR when !tfClawTwoAssets"
    );
    assert_eq!(
        lp_balance_of(&view, &bob, &usd_issue, &eur_issue, &amm_acct),
        8_000
    );

    // Full clawback of Bob's remaining 8_000 LP WITH tfClawTwoAssets -> Bob gets 0 LP, EUR stays same
    let mut claw2 = base_tx(TransactionType::AMMClawback, gw, next_seq(&view, &gw), 10);
    claw2
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_CLAW_TWO_ASSETS)
        .unwrap();
    claw2.set_account(sf::HOLDER, bob).unwrap();
    claw2.set_issue(sf::ASSET, usd_issue).unwrap();
    claw2.set_issue(sf::ASSET2, eur_issue).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(claw2, &gw_pk, &gw_sk)).ter,
        TER::TesSuccess
    );
    assert_eq!(
        lp_balance_of(&view, &bob, &usd_issue, &eur_issue, &amm_acct),
        0
    );

    // Full clawback of Alice (last LP) deletes empty AMM!
    let mut claw3 = base_tx(TransactionType::AMMClawback, gw, next_seq(&view, &gw), 10);
    claw3
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_CLAW_TWO_ASSETS)
        .unwrap();
    claw3.set_account(sf::HOLDER, alice).unwrap();
    claw3.set_issue(sf::ASSET, usd_issue).unwrap();
    claw3.set_issue(sf::ASSET2, eur_issue).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(claw3, &gw_pk, &gw_sk)).ter,
        TER::TesSuccess
    );
    assert!(
        view.read(&kl).unwrap().is_none(),
        "ltAMM deleted after clawing back last LP"
    );
    assert!(read_account(&view, &amm_acct).unwrap().is_none());
}

// ===========================================================================
// 8. MPT AMM & MPT Clawback + ValidAMM / ValidMPTBalanceChanges Invariants
// ===========================================================================

#[test]
fn amm_mpt_create_deposit_withdraw_and_clawback() {
    let (gw_pk, gw_sk, gw) = keypair(90);
    let (alice_pk, alice_sk, alice) = keypair(91);
    let mut rules = amm_rules();
    rules.enable(feature_ids::MP_TOKENS_V1);
    rules.enable(feature_ids::MP_TOKENS_V2);

    let mut view = setup_ledger(&[(gw, 5000 * XRP, 1), (alice, 5000 * XRP, 1)], rules);

    // Build MPTokenIssuance (CAN_TRADE | CAN_TRANSFER | CAN_CLAWBACK) owned by gw
    let mut mpt_id = [0u8; 24];
    mpt_id[0..4].copy_from_slice(&1u32.to_be_bytes());
    mpt_id[4..24].copy_from_slice(&gw.0);
    let iss_k = Keylet::mptoken_issuance(&mpt_id);
    let mut iss_sle = STObject::new();
    iss_sle
        .set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::MPTokenIssuance.as_u16(),
        )
        .unwrap();
    iss_sle.set_account(sf::ISSUER, gw).unwrap();
    iss_sle.set_u32(sf::SEQUENCE, 1).unwrap();
    iss_sle
        .set_u32(
            sf::FLAGS,
            LSF_MPT_CAN_TRADE | LSF_MPT_CAN_TRANSFER | LSF_MPT_CAN_CLAWBACK,
        )
        .unwrap();
    iss_sle.set_u64(sf::OUTSTANDING_AMOUNT, 1_000_000).unwrap();
    view.raw_insert(iss_k.key, &iss_sle).unwrap();

    // Give Alice 1_000_000 MPT
    let alice_tok_k = Keylet::mptoken(&iss_k.key, &alice);
    let mut alice_tok = STObject::new();
    alice_tok
        .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::MPToken.as_u16())
        .unwrap();
    alice_tok.set_account(sf::ACCOUNT, alice).unwrap();
    alice_tok
        .set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
        .unwrap();
    alice_tok.set_u64(sf::MPT_AMOUNT, 1_000_000).unwrap();
    view.raw_insert(alice_tok_k.key, &alice_tok).unwrap();

    let mpt_issue = Issue::Mpt { mpt_id };
    let inc = view.fees().reserve_increment_drops;

    // Alice creates XRP/MPT AMM (100 XRP, 100_000 MPT -> sqrt(1e8 * 1e5) = 3_162_277_...)
    let mut create = base_tx(
        TransactionType::AMMCreate,
        alice,
        next_seq(&view, &alice),
        inc,
    );
    create
        .set_amount(sf::AMOUNT, STAmount::xrp(100 * XRP).unwrap())
        .unwrap();
    create
        .set_amount(sf::AMOUNT2, STAmount::mpt(100_000, false, mpt_id).unwrap())
        .unwrap();
    create.set_u16(sf::TRADING_FEE, 200).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(create, &alice_pk, &alice_sk)).ter,
        TER::TesSuccess
    );

    let kl = Keylet::amm(&Issue::Xrp, &mpt_issue);
    let amm_acct = view
        .read(&kl)
        .unwrap()
        .unwrap()
        .get_account(&sf::ACCOUNT)
        .unwrap();
    let amm_mpt_sle = view
        .read(&Keylet::mptoken(&iss_k.key, &amm_acct))
        .unwrap()
        .unwrap();
    assert!(
        amm_mpt_sle.is_flag(LSF_MPT_AMM),
        "AMM MPToken must carry LSF_MPT_AMM"
    );
    assert_eq!(
        amm_asset_balance(&view, &amm_acct, &mpt_issue).mantissa(),
        100_000
    );

    // Single-asset deposit of 50_000 MPT
    let mut dep = base_tx(
        TransactionType::AMMDeposit,
        alice,
        next_seq(&view, &alice),
        10,
    );
    dep.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SINGLE_ASSET)
        .unwrap();
    dep.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    dep.set_issue(sf::ASSET2, mpt_issue).unwrap();
    dep.set_amount(sf::AMOUNT, STAmount::mpt(50_000, false, mpt_id).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(dep, &alice_pk, &alice_sk)).ter,
        TER::TesSuccess
    );
    assert_eq!(
        amm_asset_balance(&view, &amm_acct, &mpt_issue).mantissa(),
        150_000
    );

    // Single-asset withdraw of 10_000 MPT
    let mut w = base_tx(
        TransactionType::AMMWithdraw,
        alice,
        next_seq(&view, &alice),
        10,
    );
    w.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SINGLE_ASSET)
        .unwrap();
    w.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    w.set_issue(sf::ASSET2, mpt_issue).unwrap();
    w.set_amount(sf::AMOUNT, STAmount::mpt(10_000, false, mpt_id).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(w, &alice_pk, &alice_sk)).ter,
        TER::TesSuccess
    );
    // Under fixAMMv1_3, adjustLPTokens (Downward) + adjustAssetOutByTokens -> ammAssetOut
    // (Downward) truncates the integer MPT withdrawal by 1 unit in favor of the pool (9_999 out).
    assert_eq!(
        amm_asset_balance(&view, &amm_acct, &mpt_issue).mantissa(),
        140_001
    );

    // Lock Alice's MPToken then gw performs full AMMClawback -> cleans up AMM!
    let mut locked_alice = view.read(&alice_tok_k).unwrap().unwrap();
    locked_alice.set_u32(sf::FLAGS, LSF_MPT_LOCKED).unwrap();
    view.raw_replace(alice_tok_k.key, &locked_alice).unwrap();

    let mut claw = base_tx(TransactionType::AMMClawback, gw, next_seq(&view, &gw), 10);
    claw.set_account(sf::HOLDER, alice).unwrap();
    claw.set_issue(sf::ASSET, mpt_issue).unwrap();
    claw.set_issue(sf::ASSET2, Issue::Xrp).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(claw, &gw_pk, &gw_sk)).ter,
        TER::TesSuccess
    );
    assert!(
        view.read(&kl).unwrap().is_none(),
        "MPT AMM deleted after full clawback"
    );
    assert!(read_account(&view, &amm_acct).unwrap().is_none());
}

/// Regressions for findings #3, #4, #5, #8a:
/// - #8a: `AMMCreate::preclaim` rejects non-transferable MPT (`LSF_MPT_CAN_TRADE` without
///   `LSF_MPT_CAN_TRANSFER`) with `TecNoAuth`.
/// - #3 & #4: `AMMDeposit` single-asset XRP deposit by Bob (who has NO MPToken for `mpt_id`)
///   succeeds under `AMM_CLAWBACK` + `FIX_CLEANUP3_3_0` (`WeakAuth` + `can_mpt_transfer` gated
///   on `is_deposited`).
/// - #5: `AMMWithdraw` of MPT by Bob (who has NO MPToken for `mpt_id`, non-RequireAuth) succeeds
///   under `WeakAuth` and creates Bob's MPToken.
#[test]
fn amm_mpt_weak_auth_and_create_transfer_regressions() {
    let (_gw_pk, _gw_sk, gw) = keypair(95);
    let (alice_pk, alice_sk, alice) = keypair(96);
    let (bob_pk, bob_sk, bob) = keypair(97);
    let mut rules = amm_rules();
    rules.enable(feature_ids::MP_TOKENS_V1);
    rules.enable(feature_ids::MP_TOKENS_V2);
    rules.enable(feature_ids::FIX_CLEANUP3_3_0);

    let mut view = setup_ledger(
        &[
            (gw, 5000 * XRP, 1),
            (alice, 5000 * XRP, 1),
            (bob, 5000 * XRP, 1),
        ],
        rules,
    );

    // 1) Non-transferable MPT (`CAN_TRADE` only, no `CAN_TRANSFER`): AMMCreate must fail TecNoAuth.
    let mut non_xfer_id = [0u8; 24];
    non_xfer_id[0..4].copy_from_slice(&1u32.to_be_bytes());
    non_xfer_id[4..24].copy_from_slice(&gw.0);
    let non_xfer_iss_k = Keylet::mptoken_issuance(&non_xfer_id);
    let mut non_xfer_iss = STObject::new();
    non_xfer_iss
        .set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::MPTokenIssuance.as_u16(),
        )
        .unwrap();
    non_xfer_iss.set_account(sf::ISSUER, gw).unwrap();
    non_xfer_iss.set_u32(sf::SEQUENCE, 1).unwrap();
    non_xfer_iss.set_u32(sf::FLAGS, LSF_MPT_CAN_TRADE).unwrap();
    non_xfer_iss
        .set_u64(sf::OUTSTANDING_AMOUNT, 100_000)
        .unwrap();
    view.raw_insert(non_xfer_iss_k.key, &non_xfer_iss).unwrap();

    let mut alice_nx = STObject::new();
    alice_nx
        .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::MPToken.as_u16())
        .unwrap();
    alice_nx.set_account(sf::ACCOUNT, alice).unwrap();
    alice_nx
        .set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(non_xfer_id))
        .unwrap();
    alice_nx.set_u64(sf::MPT_AMOUNT, 100_000).unwrap();
    view.raw_insert(Keylet::mptoken(&non_xfer_iss_k.key, &alice).key, &alice_nx)
        .unwrap();

    let inc = view.fees().reserve_increment_drops;
    let mut bad_create = base_tx(
        TransactionType::AMMCreate,
        alice,
        next_seq(&view, &alice),
        inc,
    );
    bad_create
        .set_amount(sf::AMOUNT, STAmount::xrp(100 * XRP).unwrap())
        .unwrap();
    bad_create
        .set_amount(
            sf::AMOUNT2,
            STAmount::mpt(100_000, false, non_xfer_id).unwrap(),
        )
        .unwrap();
    bad_create.set_u16(sf::TRADING_FEE, 200).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(bad_create, &alice_pk, &alice_sk)).ter,
        TER::TecNoAuth,
        "AMMCreate with non-transferable MPT must fail preclaim with TecNoAuth"
    );

    // 2) Transferable, tradeable, non-RequireAuth MPT: Alice creates XRP/MPT AMM.
    let mut mpt_id = [0u8; 24];
    mpt_id[0..4].copy_from_slice(&2u32.to_be_bytes());
    mpt_id[4..24].copy_from_slice(&gw.0);
    let iss_k = Keylet::mptoken_issuance(&mpt_id);
    let mut iss_sle = STObject::new();
    iss_sle
        .set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::MPTokenIssuance.as_u16(),
        )
        .unwrap();
    iss_sle.set_account(sf::ISSUER, gw).unwrap();
    iss_sle.set_u32(sf::SEQUENCE, 2).unwrap();
    iss_sle
        .set_u32(sf::FLAGS, LSF_MPT_CAN_TRADE | LSF_MPT_CAN_TRANSFER)
        .unwrap();
    iss_sle.set_u64(sf::OUTSTANDING_AMOUNT, 500_000).unwrap();
    view.raw_insert(iss_k.key, &iss_sle).unwrap();

    let mut alice_tok = STObject::new();
    alice_tok
        .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::MPToken.as_u16())
        .unwrap();
    alice_tok.set_account(sf::ACCOUNT, alice).unwrap();
    alice_tok
        .set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
        .unwrap();
    alice_tok.set_u64(sf::MPT_AMOUNT, 500_000).unwrap();
    view.raw_insert(Keylet::mptoken(&iss_k.key, &alice).key, &alice_tok)
        .unwrap();

    let mpt_issue = Issue::Mpt { mpt_id };
    let mut create = base_tx(
        TransactionType::AMMCreate,
        alice,
        next_seq(&view, &alice),
        inc,
    );
    create
        .set_amount(sf::AMOUNT, STAmount::xrp(100 * XRP).unwrap())
        .unwrap();
    create
        .set_amount(sf::AMOUNT2, STAmount::mpt(100_000, false, mpt_id).unwrap())
        .unwrap();
    create.set_u16(sf::TRADING_FEE, 200).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(create, &alice_pk, &alice_sk)).ter,
        TER::TesSuccess
    );

    // 3) Bob has NO MPToken for `mpt_id`. Single-asset XRP deposit must succeed (`WeakAuth` +
    //    `can_mpt_transfer` gated on `is_deposited`).
    let mut dep = base_tx(TransactionType::AMMDeposit, bob, next_seq(&view, &bob), 10);
    dep.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SINGLE_ASSET)
        .unwrap();
    dep.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    dep.set_issue(sf::ASSET2, mpt_issue).unwrap();
    dep.set_amount(sf::AMOUNT, STAmount::xrp(50 * XRP).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(dep, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess,
        "single-asset XRP deposit into XRP/MPT AMM must succeed without depositor MPToken"
    );

    // 4) Bob (still with NO MPToken for `mpt_id`) withdraws 10_000 MPT -> must succeed under
    //    `WeakAuth` and create Bob's MPToken!
    let mut w = base_tx(TransactionType::AMMWithdraw, bob, next_seq(&view, &bob), 10);
    w.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SINGLE_ASSET)
        .unwrap();
    w.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    w.set_issue(sf::ASSET2, mpt_issue).unwrap();
    w.set_amount(sf::AMOUNT, STAmount::mpt(10_000, false, mpt_id).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(w, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess,
        "AMMWithdraw of non-RequireAuth MPT must succeed without pre-existing MPToken"
    );
    assert!(
        view.read(&Keylet::mptoken(&iss_k.key, &bob))
            .unwrap()
            .is_some(),
        "Bob's MPToken should be created by AMMWithdraw"
    );
}

#[test]
fn amm_withdraw_over_512_trustlines_returns_tec_incomplete_and_persists_cleanup() {
    let (gw_pk, gw_sk, gw) = keypair(100);
    let (alice_pk, alice_sk, alice) = keypair(101);
    let usd = Currency::from_iso("USD").unwrap();
    let mut view = setup_ledger(&[(gw, 1000 * XRP, 1), (alice, 5000 * XRP, 1)], amm_rules());
    set_account_flags(&mut view, gw, ASF_DEFAULT_RIPPLE, &gw_pk, &gw_sk, 1);
    trust_and_fund(
        &mut view, alice, &alice_pk, &alice_sk, 1, gw, &gw_pk, &gw_sk, 2, usd, 10_000_000, 100_000,
    );

    let (amm_acct, kl, usd_issue, _) = create_xrp_usd_amm(
        &mut view,
        alice,
        &alice_pk,
        &alice_sk,
        100 * XRP,
        10_000,
        usd,
        gw,
        100,
    );
    let lp_cur = lp_token_currency(&Issue::Xrp, &usd_issue);

    // Insert 515 zero-balance LP trustlines into amm_acct's OwnerDir
    {
        let mut sb = xrpl_tx_engine::Sandbox::new(&view, ApplyFlags::NONE);
        for i in 0..515u32 {
            let mut raw = [0u8; 20];
            raw[0] = 0xBB;
            raw[16..20].copy_from_slice(&i.to_be_bytes());
            let dummy = AccountId(raw);
            let dummy_sle = create_account_root(dummy, 20 * XRP, 1).unwrap();
            sb.insert(Keylet::account(&dummy).key, dummy_sle).unwrap();

            let (low, high) = if dummy < amm_acct {
                (dummy, amm_acct)
            } else {
                (amm_acct, dummy)
            };
            let rs_kl = Keylet::ripple_state(&low, &high, &lp_cur);
            let ln = owner_dir_add(&mut sb, &low, rs_kl.key).unwrap().unwrap();
            let hn = owner_dir_add(&mut sb, &high, rs_kl.key).unwrap().unwrap();
            let mut rs = STObject::new();
            rs.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
                .unwrap();
            rs.set_u64(sf::LOW_NODE, ln).unwrap();
            rs.set_u64(sf::HIGH_NODE, hn).unwrap();
            rs.set_amount(
                sf::BALANCE,
                STAmount::zero_iou(lp_cur, AccountId::NO_ACCOUNT).unwrap(),
            )
            .unwrap();
            rs.set_amount(sf::LOW_LIMIT, STAmount::zero_iou(lp_cur, low).unwrap())
                .unwrap();
            rs.set_amount(sf::HIGH_LIMIT, STAmount::zero_iou(lp_cur, high).unwrap())
                .unwrap();
            rs.set_u32(
                sf::FLAGS,
                if dummy == low {
                    LSF_LOW_RESERVE
                } else {
                    LSF_HIGH_RESERVE
                },
            )
            .unwrap();
            sb.insert(rs_kl.key, rs).unwrap();
        }
        sb.into_commit()
            .apply_to_open_view(
                &mut view,
                &base_tx(TransactionType::AMMDelete, alice, 998, 10),
                xrpl_crypto::Hash256([0x66; 32]),
                TER::TesSuccess,
                None,
            )
            .unwrap();
    }

    // Alice withdraws all -> >512 trustlines -> TesSuccess!
    // Commits Alice's XRP & USD payouts, sets LPTokenBalance == 0, and deletes 512 dummy trustlines,
    // leaving 3 dummy trustlines + ltAMM for follow-up AMMDelete.
    let alice_xrp_before = read_account(&view, &alice)
        .unwrap()
        .unwrap()
        .get_amount(&sf::BALANCE)
        .unwrap()
        .mantissa();
    let alice_usd_before = {
        let sle = view
            .read(&Keylet::ripple_state(&alice, &gw, &usd))
            .unwrap()
            .unwrap();
        let raw = sle.get_amount(&sf::BALANCE).unwrap();
        let bal = if alice > gw { raw.neg() } else { raw };
        Number::from_amount(&bal)
            .to_int128(xrpl_codec::RoundingMode::ToNearest)
            .unwrap()
    };

    let mut w_all = base_tx(
        TransactionType::AMMWithdraw,
        alice,
        next_seq(&view, &alice),
        10,
    );
    w_all
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_WITHDRAW_ALL)
        .unwrap();
    w_all.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    w_all.set_issue(sf::ASSET2, usd_issue).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(w_all, &alice_pk, &alice_sk)).ter,
        TER::TesSuccess
    );

    // Verify Alice received her XRP & USD payout
    let alice_xrp_after = read_account(&view, &alice)
        .unwrap()
        .unwrap()
        .get_amount(&sf::BALANCE)
        .unwrap()
        .mantissa();
    assert_eq!(alice_xrp_after, alice_xrp_before + 100 * XRP - 10);
    let alice_usd_after = {
        let sle = view
            .read(&Keylet::ripple_state(&alice, &gw, &usd))
            .unwrap()
            .unwrap();
        let raw = sle.get_amount(&sf::BALANCE).unwrap();
        let bal = if alice > gw { raw.neg() } else { raw };
        Number::from_amount(&bal)
            .to_int128(xrpl_codec::RoundingMode::ToNearest)
            .unwrap()
    };
    assert_eq!(alice_usd_after, alice_usd_before + 10_000);

    // Verify ltAMM remains with LPTokenBalance == 0 and 512 dummy trustlines deleted (3 remain + ltAMM = 4 dir entries)
    let amm_after = view.read(&kl).unwrap().expect("ltAMM preserved");
    assert!(amm_after
        .get_amount(&sf::LP_TOKEN_BALANCE)
        .unwrap()
        .is_zero());
    let mut dir_count = 0usize;
    dir_for_each_key(&view, &Keylet::owner_dir(&amm_acct), |_| {
        dir_count += 1;
        Ok(true)
    })
    .unwrap();
    assert_eq!(
        dir_count, 4,
        "512 dummy trustlines deleted; 3 dummy lines + ltAMM remain"
    );

    // Follow-up AMMDelete finishes deleting the remaining 3 trustlines + ltAMM + pseudo-account
    let mut del = base_tx(
        TransactionType::AMMDelete,
        alice,
        next_seq(&view, &alice),
        10,
    );
    del.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    del.set_issue(sf::ASSET2, usd_issue).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(del, &alice_pk, &alice_sk)).ter,
        TER::TesSuccess
    );
    assert!(view.read(&kl).unwrap().is_none());
    assert!(read_account(&view, &amm_acct).unwrap().is_none());
}

#[test]
fn amm_clawback_over_512_trustlines_iou_pool_returns_tes_success_and_persists_cleanup() {
    let (gw_pk, gw_sk, gw) = keypair(102);
    let (alice_pk, alice_sk, alice) = keypair(103);
    let usd = Currency::from_iso("USD").unwrap();
    let eur = Currency::from_iso("EUR").unwrap();
    let mut view = setup_ledger(&[(gw, 5000 * XRP, 1), (alice, 5000 * XRP, 1)], amm_rules());
    set_account_flags(&mut view, gw, ASF_DEFAULT_RIPPLE, &gw_pk, &gw_sk, 1);
    set_account_flags(
        &mut view,
        gw,
        ASF_ALLOW_TRUST_LINE_CLAWBACK,
        &gw_pk,
        &gw_sk,
        2,
    );
    trust_and_fund(
        &mut view, alice, &alice_pk, &alice_sk, 1, gw, &gw_pk, &gw_sk, 3, usd, 10_000_000, 100_000,
    );
    trust_and_fund(
        &mut view, alice, &alice_pk, &alice_sk, 2, gw, &gw_pk, &gw_sk, 4, eur, 10_000_000, 100_000,
    );

    let usd_issue = Issue::iou(usd, gw).unwrap();
    let eur_issue = Issue::iou(eur, gw).unwrap();
    let mut create = base_tx(
        TransactionType::AMMCreate,
        alice,
        next_seq(&view, &alice),
        2 * XRP,
    );
    create
        .set_amount(sf::AMOUNT, STAmount::iou(10_000, 0, usd, gw).unwrap())
        .unwrap();
    create
        .set_amount(sf::AMOUNT2, STAmount::iou(20_000, 0, eur, gw).unwrap())
        .unwrap();
    create.set_u16(sf::TRADING_FEE, 0).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(create, &alice_pk, &alice_sk)).ter,
        TER::TesSuccess
    );
    let kl = Keylet::amm(&usd_issue, &eur_issue);
    let amm_acct = view
        .read(&kl)
        .unwrap()
        .unwrap()
        .get_account(&sf::ACCOUNT)
        .unwrap();
    let lp_cur = lp_token_currency(&usd_issue, &eur_issue);

    // Insert 1030 dummy zero-balance LP trustlines so AMMClawback deletes 512 (leaving 518),
    // first follow-up AMMDelete returns TecIncomplete (leaving 6), and second returns TesSuccess!
    {
        let mut sb = xrpl_tx_engine::Sandbox::new(&view, ApplyFlags::NONE);
        for i in 0..1030u32 {
            let mut raw = [0u8; 20];
            raw[0] = 0xBC;
            raw[16..20].copy_from_slice(&i.to_be_bytes());
            let dummy = AccountId(raw);
            let dummy_sle = create_account_root(dummy, 20 * XRP, 1).unwrap();
            sb.insert(Keylet::account(&dummy).key, dummy_sle).unwrap();

            let (low, high) = if dummy < amm_acct {
                (dummy, amm_acct)
            } else {
                (amm_acct, dummy)
            };
            let rs_kl = Keylet::ripple_state(&low, &high, &lp_cur);
            let ln = owner_dir_add(&mut sb, &low, rs_kl.key).unwrap().unwrap();
            let hn = owner_dir_add(&mut sb, &high, rs_kl.key).unwrap().unwrap();
            let mut rs = STObject::new();
            rs.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::RippleState.as_u16())
                .unwrap();
            rs.set_u64(sf::LOW_NODE, ln).unwrap();
            rs.set_u64(sf::HIGH_NODE, hn).unwrap();
            rs.set_amount(
                sf::BALANCE,
                STAmount::zero_iou(lp_cur, AccountId::NO_ACCOUNT).unwrap(),
            )
            .unwrap();
            rs.set_amount(sf::LOW_LIMIT, STAmount::zero_iou(lp_cur, low).unwrap())
                .unwrap();
            rs.set_amount(sf::HIGH_LIMIT, STAmount::zero_iou(lp_cur, high).unwrap())
                .unwrap();
            rs.set_u32(
                sf::FLAGS,
                if dummy == low {
                    LSF_LOW_RESERVE
                } else {
                    LSF_HIGH_RESERVE
                },
            )
            .unwrap();
            sb.insert(rs_kl.key, rs).unwrap();
        }
        sb.into_commit()
            .apply_to_open_view(
                &mut view,
                &base_tx(TransactionType::AMMDelete, alice, 997, 10),
                xrpl_crypto::Hash256([0x67; 32]),
                TER::TesSuccess,
                None,
            )
            .unwrap();
    }

    // AMMClawback(tfClawTwoAssets) drains both IOU pool lines (auto-deleted by ripple_credit),
    // sets LPTokenBalance == 0, deletes 512 dummy lines, passes ValidAMM::amm_pool_holds, and returns TesSuccess!
    let mut cb = base_tx(TransactionType::AMMClawback, gw, next_seq(&view, &gw), 10);
    cb.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_CLAW_TWO_ASSETS)
        .unwrap();
    cb.set_account(sf::HOLDER, alice).unwrap();
    cb.set_issue(sf::ASSET, usd_issue).unwrap();
    cb.set_issue(sf::ASSET2, eur_issue).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(cb, &gw_pk, &gw_sk)).ter,
        TER::TesSuccess
    );

    let amm_after = view.read(&kl).unwrap().expect("ltAMM preserved");
    assert!(amm_after
        .get_amount(&sf::LP_TOKEN_BALANCE)
        .unwrap()
        .is_zero());
    // Both IOU pool lines were auto-deleted by ripple_credit; 518 dummy lines + ltAMM = 519 entries remain.
    let mut dir_count = 0usize;
    dir_for_each_key(&view, &Keylet::owner_dir(&amm_acct), |_| {
        dir_count += 1;
        Ok(true)
    })
    .unwrap();
    assert_eq!(dir_count, 519);

    let mut del1 = base_tx(
        TransactionType::AMMDelete,
        alice,
        next_seq(&view, &alice),
        10,
    );
    del1.set_issue(sf::ASSET, usd_issue).unwrap();
    del1.set_issue(sf::ASSET2, eur_issue).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(del1, &alice_pk, &alice_sk)).ter,
        TER::TecIncomplete
    );
    assert!(view.read(&kl).unwrap().is_some());

    let mut del2 = base_tx(
        TransactionType::AMMDelete,
        alice,
        next_seq(&view, &alice),
        10,
    );
    del2.set_issue(sf::ASSET, usd_issue).unwrap();
    del2.set_issue(sf::ASSET2, eur_issue).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(del2, &alice_pk, &alice_sk)).ter,
        TER::TesSuccess
    );
    assert!(view.read(&kl).unwrap().is_none());
}

#[test]
fn amm_mpt_disabled_when_feature_mptokens_v2_off() {
    let (alice_pk, alice_sk, alice) = keypair(110);
    let (gw_pk, gw_sk, gw) = keypair(111);
    let rules = amm_rules();
    // Mainnet defaults have MP_TOKENS_V2 disabled, ensure it's off:
    assert!(!rules.enabled(&feature_ids::MP_TOKENS_V2));
    let mut view = setup_ledger(&[(alice, 5000 * XRP, 1), (gw, 5000 * XRP, 1)], rules);
    let mpt_id = Keylet::make_mpt_id(1, &gw);
    let mpt_issue = Issue::Mpt { mpt_id };

    // 1. AMMCreate with MPT -> TemDisabled
    let mut tx_create = base_tx(TransactionType::AMMCreate, alice, 1, 2 * XRP);
    tx_create
        .set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    tx_create
        .set_amount(sf::AMOUNT2, STAmount::mpt(1000, false, mpt_id).unwrap())
        .unwrap();
    tx_create.set_u16(sf::TRADING_FEE, 0).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(tx_create, &alice_pk, &alice_sk)).ter,
        TER::TemDisabled
    );

    // 2. AMMDeposit with MPT -> TemDisabled
    let mut tx_dep = base_tx(TransactionType::AMMDeposit, alice, 1, 10);
    tx_dep
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SINGLE_ASSET)
        .unwrap();
    tx_dep.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    tx_dep.set_issue(sf::ASSET2, mpt_issue).unwrap();
    tx_dep
        .set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(tx_dep, &alice_pk, &alice_sk)).ter,
        TER::TemDisabled
    );

    // 3. AMMWithdraw with MPT -> TemDisabled
    let mut tx_wd = base_tx(TransactionType::AMMWithdraw, alice, 1, 10);
    tx_wd
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_WITHDRAW_ALL)
        .unwrap();
    tx_wd.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    tx_wd.set_issue(sf::ASSET2, mpt_issue).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(tx_wd, &alice_pk, &alice_sk)).ter,
        TER::TemDisabled
    );

    // 4. AMMVote with MPT -> TemDisabled
    let mut tx_vote = base_tx(TransactionType::AMMVote, alice, 1, 10);
    tx_vote.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    tx_vote.set_issue(sf::ASSET2, mpt_issue).unwrap();
    tx_vote.set_u16(sf::TRADING_FEE, 100).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(tx_vote, &alice_pk, &alice_sk)).ter,
        TER::TemDisabled
    );

    // 5. AMMBid with MPT -> TemDisabled
    let mut tx_bid = base_tx(TransactionType::AMMBid, alice, 1, 10);
    tx_bid.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    tx_bid.set_issue(sf::ASSET2, mpt_issue).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(tx_bid, &alice_pk, &alice_sk)).ter,
        TER::TemDisabled
    );

    // 6. AMMDelete with MPT -> TemDisabled
    let mut tx_del = base_tx(TransactionType::AMMDelete, alice, 1, 10);
    tx_del.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    tx_del.set_issue(sf::ASSET2, mpt_issue).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(tx_del, &alice_pk, &alice_sk)).ter,
        TER::TemDisabled
    );

    // 7. AMMClawback with MPT -> TemDisabled
    let mut tx_cb = base_tx(TransactionType::AMMClawback, gw, 1, 10);
    tx_cb.set_account(sf::HOLDER, alice).unwrap();
    tx_cb.set_issue(sf::ASSET, mpt_issue).unwrap();
    tx_cb.set_issue(sf::ASSET2, Issue::Xrp).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(tx_cb, &gw_pk, &gw_sk)).ter,
        TER::TemDisabled
    );
}

#[test]
fn amm_create_pseudo_account_and_pre_clawback_guards() {
    let (gw_pk, gw_sk, gw) = keypair(112);
    let (alice_pk, alice_sk, alice) = keypair(113);
    let usd = Currency::from_iso("USD").unwrap();

    // Part A: Pre-AMMClawback clawback IOU and MPT issuers rejected with TecNoPermission
    let mut rules_no_cb = amm_rules();
    rules_no_cb.disable(&feature_ids::AMM_CLAWBACK);
    rules_no_cb.enable(feature_ids::MP_TOKENS_V2);
    let mut view_no_cb = setup_ledger(&[(gw, 5000 * XRP, 1), (alice, 5000 * XRP, 1)], rules_no_cb);
    set_account_flags(&mut view_no_cb, gw, ASF_DEFAULT_RIPPLE, &gw_pk, &gw_sk, 1);
    set_account_flags(
        &mut view_no_cb,
        gw,
        ASF_ALLOW_TRUST_LINE_CLAWBACK,
        &gw_pk,
        &gw_sk,
        2,
    );
    trust_and_fund(
        &mut view_no_cb,
        alice,
        &alice_pk,
        &alice_sk,
        1,
        gw,
        &gw_pk,
        &gw_sk,
        3,
        usd,
        1_000_000,
        10_000,
    );

    let mut create_cb_iou = base_tx(
        TransactionType::AMMCreate,
        alice,
        next_seq(&view_no_cb, &alice),
        2 * XRP,
    );
    create_cb_iou
        .set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    create_cb_iou
        .set_amount(sf::AMOUNT2, STAmount::iou(1_000, 0, usd, gw).unwrap())
        .unwrap();
    create_cb_iou.set_u16(sf::TRADING_FEE, 0).unwrap();
    assert_eq!(
        apply(
            &mut view_no_cb,
            &sign_tx(create_cb_iou, &alice_pk, &alice_sk)
        )
        .ter,
        TER::TecNoPermission
    );

    // Pre-AMMClawback MPT with LSF_MPT_CAN_CLAWBACK -> TecNoPermission
    let mpt_id = Keylet::make_mpt_id(next_seq(&view_no_cb, &gw), &gw);
    let mut iss_tx = base_tx(
        TransactionType::MPTokenIssuanceCreate,
        gw,
        next_seq(&view_no_cb, &gw),
        10,
    );
    iss_tx
        .set_u32(
            sf::FLAGS,
            TF_FULLY_CANONICAL_SIG
                | LSF_MPT_CAN_CLAWBACK
                | LSF_MPT_CAN_TRADE
                | LSF_MPT_CAN_TRANSFER,
        )
        .unwrap();
    assert_eq!(
        apply(&mut view_no_cb, &sign_tx(iss_tx, &gw_pk, &gw_sk)).ter,
        TER::TesSuccess
    );
    let mut auth_tx = base_tx(
        TransactionType::MPTokenAuthorize,
        alice,
        next_seq(&view_no_cb, &alice),
        10,
    );
    auth_tx
        .set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
        .unwrap();
    assert_eq!(
        apply(&mut view_no_cb, &sign_tx(auth_tx, &alice_pk, &alice_sk)).ter,
        TER::TesSuccess
    );
    let mut pay_mpt = base_tx(TransactionType::Payment, gw, next_seq(&view_no_cb, &gw), 10);
    pay_mpt.set_account(sf::DESTINATION, alice).unwrap();
    pay_mpt
        .set_amount(sf::AMOUNT, STAmount::mpt(5_000, false, mpt_id).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view_no_cb, &sign_tx(pay_mpt, &gw_pk, &gw_sk)).ter,
        TER::TesSuccess
    );
    let mut create_cb_mpt = base_tx(
        TransactionType::AMMCreate,
        alice,
        next_seq(&view_no_cb, &alice),
        2 * XRP,
    );
    create_cb_mpt
        .set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    create_cb_mpt
        .set_amount(sf::AMOUNT2, STAmount::mpt(1_000, false, mpt_id).unwrap())
        .unwrap();
    create_cb_mpt.set_u16(sf::TRADING_FEE, 0).unwrap();
    assert_eq!(
        apply(
            &mut view_no_cb,
            &sign_tx(create_cb_mpt, &alice_pk, &alice_sk)
        )
        .ter,
        TER::TecNoPermission
    );

    // Part B: AMMCreate with LP tokens (issuer is an AMM pseudo-account) -> TecAmmInvalidTokens
    let mut view = setup_ledger(&[(gw, 5000 * XRP, 1), (alice, 5000 * XRP, 1)], amm_rules());
    set_account_flags(&mut view, gw, ASF_DEFAULT_RIPPLE, &gw_pk, &gw_sk, 1);
    trust_and_fund(
        &mut view, alice, &alice_pk, &alice_sk, 1, gw, &gw_pk, &gw_sk, 2, usd, 1_000_000, 10_000,
    );
    let (amm_acct, _, usd_issue, _) = create_xrp_usd_amm(
        &mut view,
        alice,
        &alice_pk,
        &alice_sk,
        100 * XRP,
        10_000,
        usd,
        gw,
        0,
    );
    let lp_cur = lp_token_currency(&Issue::Xrp, &usd_issue);
    let mut create_lp_pool = base_tx(
        TransactionType::AMMCreate,
        alice,
        next_seq(&view, &alice),
        2 * XRP,
    );
    create_lp_pool
        .set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    create_lp_pool
        .set_amount(
            sf::AMOUNT2,
            STAmount::iou(1_000, 0, lp_cur, amm_acct).unwrap(),
        )
        .unwrap();
    create_lp_pool.set_u16(sf::TRADING_FEE, 0).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(create_lp_pool, &alice_pk, &alice_sk)).ter,
        TER::TecAmmInvalidTokens
    );
}

#[test]
fn amm_vote_tie_break_small_weight_and_zero_omission() {
    let (gw_pk, gw_sk, gw) = keypair(114);
    let usd = Currency::from_iso("USD").unwrap();
    let mut lps = Vec::new();
    let mut init = vec![(gw, 5000 * XRP, 1)];
    for i in 0..10u8 {
        let kp = keypair(120 + i);
        init.push((kp.2, 5000 * XRP, 1));
        lps.push(kp);
    }
    let mut view = setup_ledger(&init, amm_rules());
    set_account_flags(&mut view, gw, ASF_DEFAULT_RIPPLE, &gw_pk, &gw_sk, 1);
    for (idx, (pk, sk, acct)) in lps.iter().enumerate() {
        trust_and_fund(
            &mut view,
            *acct,
            pk,
            sk,
            1,
            gw,
            &gw_pk,
            &gw_sk,
            (idx as u32) + 2,
            usd,
            100_000_000,
            1_000_000,
        );
    }

    // LP[0] creates pool with TradingFee = 0 -> sf::TRADING_FEE and sf::DISCOUNTED_FEE must be omitted!
    let (amm_acct, kl, usd_issue, _) = create_xrp_usd_amm(
        &mut view,
        lps[0].2,
        &lps[0].0,
        &lps[0].1,
        100 * XRP,
        10_000,
        usd,
        gw,
        0,
    );
    let lp_cur = lp_token_currency(&Issue::Xrp, &usd_issue);
    let amm0 = view.read(&kl).unwrap().unwrap();
    assert!(!amm0.contains(&sf::TRADING_FEE));
    assert!(!amm0
        .get_object(&sf::AUCTION_SLOT)
        .unwrap()
        .contains(&sf::DISCOUNTED_FEE));
    assert!(!amm0
        .get_array(&sf::VOTE_SLOTS)
        .unwrap()
        .iter()
        .next()
        .unwrap()
        .1
        .contains(&sf::TRADING_FEE));

    // LP[1..=7] deposit 1_000_000 LP each and vote fee = 0 -> all 8 slots filled with fee 0
    for (pk, sk, acct) in lps.iter().take(8).skip(1) {
        let mut dep = base_tx(
            TransactionType::AMMDeposit,
            *acct,
            next_seq(&view, acct),
            10,
        );
        dep.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_LP_TOKEN)
            .unwrap();
        dep.set_issue(sf::ASSET, Issue::Xrp).unwrap();
        dep.set_issue(sf::ASSET2, usd_issue).unwrap();
        dep.set_amount(
            sf::LP_TOKEN_OUT,
            STAmount::iou(1_000_000, 0, lp_cur, amm_acct).unwrap(),
        )
        .unwrap();
        assert_eq!(apply(&mut view, &sign_tx(dep, pk, sk)).ter, TER::TesSuccess);

        let mut v = base_tx(TransactionType::AMMVote, *acct, next_seq(&view, acct), 10);
        v.set_issue(sf::ASSET, Issue::Xrp).unwrap();
        v.set_issue(sf::ASSET2, usd_issue).unwrap();
        v.set_u16(sf::TRADING_FEE, 0).unwrap();
        assert_eq!(apply(&mut view, &sign_tx(v, pk, sk)).ter, TER::TesSuccess);
    }

    // Equal-LP tie-break: LP[8] deposits exact same 1_000_000 LP and votes 800 > 0 -> evicts min (fee=0, lowest AccountId)!
    let mut dep8 = base_tx(
        TransactionType::AMMDeposit,
        lps[8].2,
        next_seq(&view, &lps[8].2),
        10,
    );
    dep8.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_LP_TOKEN)
        .unwrap();
    dep8.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    dep8.set_issue(sf::ASSET2, usd_issue).unwrap();
    dep8.set_amount(
        sf::LP_TOKEN_OUT,
        STAmount::iou(1_000_000, 0, lp_cur, amm_acct).unwrap(),
    )
    .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(dep8, &lps[8].0, &lps[8].1)).ter,
        TER::TesSuccess
    );

    let min_account = lps.iter().take(8).map(|x| x.2).min().unwrap();
    let mut v8 = base_tx(
        TransactionType::AMMVote,
        lps[8].2,
        next_seq(&view, &lps[8].2),
        10,
    );
    v8.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    v8.set_issue(sf::ASSET2, usd_issue).unwrap();
    v8.set_u16(sf::TRADING_FEE, 800).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(v8, &lps[8].0, &lps[8].1)).ter,
        TER::TesSuccess
    );
    let amm_after_tie = view.read(&kl).unwrap().unwrap();
    let slots_tie = amm_after_tie.get_array(&sf::VOTE_SLOTS).unwrap();
    assert!(slots_tie
        .iter()
        .any(|(_, e)| e.get_account(&sf::ACCOUNT) == Some(lps[8].2)));
    assert!(slots_tie
        .iter()
        .all(|(_, e)| e.get_account(&sf::ACCOUNT) != Some(min_account)));
    // 1_000_000 * 800 / 8_000_000 = 100
    assert_eq!(amm_after_tie.get_u16(&sf::TRADING_FEE), Some(100));

    // Tiny LP (< 1/100_000) still contributes accurately to exact LP-weighted average:
    // Start a fresh tiny-LP pool where LP0 has 100_000_000 LP (fee=0) and LP1 has 400 LP (< 1/100_000, VoteWeight=0) voting fee=1000
    // wait: 400 * 1000 / 100_000_400 ≈ 0.004 -> rounds to 0, so let's make LP0 have 100_000_000 LP and LP1 have 500 LP (weight = 0.5 -> 0 or 1), OR LP0 = 10_000_000 LP (fee=0) and 2 tiny voters or LP0 = 200_000 LP (fee=0) and LP1 = 1 LP (weight=0, 1*1000/200_001 = 0.005) — better: 1_000_000 LP (fee=100) vs 9 LP (VoteWeight = 9*100_000/1_000_009 = 0!) voting 1000:
    // Wait: weighted average = (1_000_000*100 + 9*1000)/1_000_009 = 100.008 -> rounds to 100.
    // To observe exact lp_holds in the average when VoteWeight = 0, use 8 voters or a pair where 1 voter has 200_001 LP (fee=0) and tiny voter has 1 LP (VoteWeight = 0, fee = 1000) vs 1_000_000 LP? Even better: LP0 has 200_001 LP (fee=100), LP1 has 200_001 LP (fee=101 -> avg 100.5 -> tie to even 100, and adding tiny LP2 with 1 LP (VoteWeight=0!) voting 1000 tips num/den strictly > 100.5 -> rounds to 101!).
    let (lp_a_pk, lp_a_sk, lp_a) = keypair(131);
    let (lp_b_pk, lp_b_sk, lp_b) = keypair(132);
    let (lp_c_pk, lp_c_sk, lp_c) = keypair(133);
    let (gw2_pk, gw2_sk, gw2) = keypair(134);
    let eur = Currency::from_iso("EUR").unwrap();
    let mut v2 = setup_ledger(
        &[
            (gw2, 5000 * XRP, 1),
            (lp_a, 5000 * XRP, 1),
            (lp_b, 5000 * XRP, 1),
            (lp_c, 5000 * XRP, 1),
        ],
        amm_rules(),
    );
    set_account_flags(&mut v2, gw2, ASF_DEFAULT_RIPPLE, &gw2_pk, &gw2_sk, 1);
    for (idx, (pk, sk, acct)) in [
        (&lp_a_pk, &lp_a_sk, lp_a),
        (&lp_b_pk, &lp_b_sk, lp_b),
        (&lp_c_pk, &lp_c_sk, lp_c),
    ]
    .iter()
    .enumerate()
    {
        trust_and_fund(
            &mut v2,
            *acct,
            pk,
            sk,
            1,
            gw2,
            &gw2_pk,
            &gw2_sk,
            (idx as u32) + 2,
            eur,
            100_000_000,
            10_000_000,
        );
    }
    // Pool created by lp_a: 100 XRP + 10_000 EUR -> 1_000_000 LP, fee = 100
    let (amm2, kl2, eur_issue, _) = create_xrp_usd_amm(
        &mut v2,
        lp_a,
        &lp_a_pk,
        &lp_a_sk,
        100 * XRP,
        10_000,
        eur,
        gw2,
        100,
    );
    let lp2_cur = lp_token_currency(&Issue::Xrp, &eur_issue);
    // lp_b deposits 1_000_000 LP and votes 101 -> exact average = 100.5 -> rounds to nearest even = 100
    let mut dep_b = base_tx(TransactionType::AMMDeposit, lp_b, next_seq(&v2, &lp_b), 10);
    dep_b
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_LP_TOKEN)
        .unwrap();
    dep_b.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    dep_b.set_issue(sf::ASSET2, eur_issue).unwrap();
    dep_b
        .set_amount(
            sf::LP_TOKEN_OUT,
            STAmount::iou(1_000_000, 0, lp2_cur, amm2).unwrap(),
        )
        .unwrap();
    assert_eq!(
        apply(&mut v2, &sign_tx(dep_b, &lp_b_pk, &lp_b_sk)).ter,
        TER::TesSuccess
    );
    let mut vb = base_tx(TransactionType::AMMVote, lp_b, next_seq(&v2, &lp_b), 10);
    vb.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    vb.set_issue(sf::ASSET2, eur_issue).unwrap();
    vb.set_u16(sf::TRADING_FEE, 101).unwrap();
    assert_eq!(
        apply(&mut v2, &sign_tx(vb, &lp_b_pk, &lp_b_sk)).ter,
        TER::TesSuccess
    );
    assert_eq!(
        v2.read(&kl2).unwrap().unwrap().get_u16(&sf::TRADING_FEE),
        Some(100)
    );

    // lp_c deposits 5 LP (< 1/100_000 of 2_000_005 -> VoteWeight == 0!) and votes 1000
    // Old buggy VoteWeight-only math ignored VoteWeight=0 and stayed 100; exact lp_holds tips avg > 100.5 -> 101!
    let mut dep_c = base_tx(TransactionType::AMMDeposit, lp_c, next_seq(&v2, &lp_c), 10);
    dep_c
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_LP_TOKEN)
        .unwrap();
    dep_c.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    dep_c.set_issue(sf::ASSET2, eur_issue).unwrap();
    dep_c
        .set_amount(
            sf::LP_TOKEN_OUT,
            STAmount::iou(5, 0, lp2_cur, amm2).unwrap(),
        )
        .unwrap();
    assert_eq!(
        apply(&mut v2, &sign_tx(dep_c, &lp_c_pk, &lp_c_sk)).ter,
        TER::TesSuccess
    );
    let mut vc = base_tx(TransactionType::AMMVote, lp_c, next_seq(&v2, &lp_c), 10);
    vc.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    vc.set_issue(sf::ASSET2, eur_issue).unwrap();
    vc.set_u16(sf::TRADING_FEE, 1000).unwrap();
    assert_eq!(
        apply(&mut v2, &sign_tx(vc, &lp_c_pk, &lp_c_sk)).ter,
        TER::TesSuccess
    );
    let amm2_after = v2.read(&kl2).unwrap().unwrap();
    assert_eq!(amm2_after.get_u16(&sf::TRADING_FEE), Some(101));
    let vc_slot = amm2_after
        .get_array(&sf::VOTE_SLOTS)
        .unwrap()
        .iter()
        .find(|(_, e)| e.get_account(&sf::ACCOUNT) == Some(lp_c))
        .unwrap()
        .1
        .clone();
    assert_eq!(vc_slot.get_u32(&sf::VOTE_WEIGHT), Some(0));
}

#[test]
fn amm_bid_ter_no_account_zero_fee_floor_and_slot_18_parity() {
    let (gw_pk, gw_sk, gw) = keypair(140);
    let (alice_pk, alice_sk, alice) = keypair(141);
    let (bob_pk, bob_sk, bob) = keypair(142);
    let (_, _, missing) = keypair(143);
    let usd = Currency::from_iso("USD").unwrap();
    let mut view = setup_ledger(
        &[
            (gw, 5000 * XRP, 1),
            (alice, 5000 * XRP, 1),
            (bob, 5000 * XRP, 1),
        ],
        amm_rules(),
    );
    set_account_flags(&mut view, gw, ASF_DEFAULT_RIPPLE, &gw_pk, &gw_sk, 1);
    trust_and_fund(
        &mut view, alice, &alice_pk, &alice_sk, 1, gw, &gw_pk, &gw_sk, 2, usd, 10_000_000, 100_000,
    );
    trust_and_fund(
        &mut view, bob, &bob_pk, &bob_sk, 1, gw, &gw_pk, &gw_sk, 3, usd, 10_000_000, 100_000,
    );

    // 1. Zero-fee pool: 100 XRP + 10_000 USD -> 1_000_000 LP, TradingFee = 0
    let (amm_acct, kl, usd_issue, _) = create_xrp_usd_amm(
        &mut view,
        alice,
        &alice_pk,
        &alice_sk,
        100 * XRP,
        10_000,
        usd,
        gw,
        0,
    );
    let lp_cur = lp_token_currency(&Issue::Xrp, &usd_issue);
    let lp_issue = lp_token_issue(&Issue::Xrp, &usd_issue, amm_acct);

    // 1a. Nonexistent AuthAccounts -> TerNoAccount
    let mut bad_auth = base_tx(TransactionType::AMMBid, alice, next_seq(&view, &alice), 10);
    bad_auth.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    bad_auth.set_issue(sf::ASSET2, usd_issue).unwrap();
    let mut arr = STArray::new();
    let mut o = STObject::new();
    o.set_account(sf::ACCOUNT, missing).unwrap();
    arr.push(sf::AUTH_ACCOUNT, o).unwrap();
    bad_auth.set_array(sf::AUTH_ACCOUNTS, arr).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(bad_auth, &alice_pk, &alice_sk)).ter,
        TER::TerNoAccount
    );

    // 1b. Zero-fee bid with fixCleanup3_4_0 charges LPT / 2_500_000 = 0.4 LP (mantissa 4e15, exp -16), NOT 0!
    let mut bid_zero = base_tx(TransactionType::AMMBid, alice, next_seq(&view, &alice), 10);
    bid_zero.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    bid_zero.set_issue(sf::ASSET2, usd_issue).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(bid_zero, &alice_pk, &alice_sk)).ter,
        TER::TesSuccess
    );
    let expected_floor = STAmount::iou(4_000_000_000_000_000, -16, lp_cur, amm_acct).unwrap();
    let amm_after_zero = view.read(&kl).unwrap().unwrap();
    assert_eq!(
        amm_after_zero
            .get_object(&sf::AUCTION_SLOT)
            .unwrap()
            .get_amount(&sf::PRICE),
        Some(expected_floor)
    );

    // 2. Slot 18 differential: Bid with BidMin = 100_000 LP on a 1_000_000 LP, TradingFee = 1000 pool
    let mut vote = base_tx(TransactionType::AMMVote, alice, next_seq(&view, &alice), 10);
    vote.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    vote.set_issue(sf::ASSET2, usd_issue).unwrap();
    vote.set_u16(sf::TRADING_FEE, 1000).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(vote, &alice_pk, &alice_sk)).ter,
        TER::TesSuccess
    );

    let mut dep_b = base_tx(TransactionType::AMMDeposit, bob, next_seq(&view, &bob), 10);
    dep_b
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_LP_TOKEN)
        .unwrap();
    dep_b.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    dep_b.set_issue(sf::ASSET2, usd_issue).unwrap();
    dep_b
        .set_amount(
            sf::LP_TOKEN_OUT,
            STAmount::iou(1_000_000, 0, lp_cur, amm_acct).unwrap(),
        )
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(dep_b, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );

    let mut bid_seed = base_tx(TransactionType::AMMBid, alice, next_seq(&view, &alice), 10);
    bid_seed.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    bid_seed.set_issue(sf::ASSET2, usd_issue).unwrap();
    bid_seed
        .set_amount(
            sf::BID_MIN,
            STAmount::iou(100_000, 0, lp_cur, amm_acct).unwrap(),
        )
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(bid_seed, &alice_pk, &alice_sk)).ter,
        TER::TesSuccess
    );

    // Advance to time_slot == 18 (18 * AUCTION_TIME_SLOT_SECS + 100)
    view.header_mut().parent_close_time += 18 * AUCTION_TIME_SLOT_SECS + 100;
    let lpt_before_18 = view
        .read(&kl)
        .unwrap()
        .unwrap()
        .get_amount(&sf::LP_TOKEN_BALANCE)
        .unwrap();
    let prev_price = view
        .read(&kl)
        .unwrap()
        .unwrap()
        .get_object(&sf::AUCTION_SLOT)
        .unwrap()
        .get_amount(&sf::PRICE)
        .unwrap();
    // Exact rippled formula: price * 1.05 * (1 - (19/20)^60) + (lpt * 0.01 / 25)
    let frac = Number::from_u64(19) / Number::from_u64(20);
    let frac60 = frac
        .power_round(60, xrpl_codec::RoundingMode::ToNearest)
        .unwrap();
    let min_slot_n =
        (Number::from_amount(&lpt_before_18) * Number::new(1, -2).unwrap()) / Number::from_u64(25);
    let expected_18 =
        (Number::from_amount(&prev_price) * Number::new(105, -2).unwrap() * (Number::ONE - frac60)
            + min_slot_n)
            .to_stamount(lp_issue, xrpl_codec::RoundingMode::ToNearest)
            .unwrap();

    let mut bid_18 = base_tx(TransactionType::AMMBid, bob, next_seq(&view, &bob), 10);
    bid_18.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    bid_18.set_issue(sf::ASSET2, usd_issue).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(bid_18, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );
    let actual_18 = view
        .read(&kl)
        .unwrap()
        .unwrap()
        .get_object(&sf::AUCTION_SLOT)
        .unwrap()
        .get_amount(&sf::PRICE)
        .unwrap();
    assert_eq!(actual_18, expected_18);
}

#[test]
fn amm_bid_preclaim_bounds_and_invalid_lp_asset() {
    let (gw_pk, gw_sk, gw) = keypair(144);
    let (alice_pk, alice_sk, alice) = keypair(145);
    let (bob_pk, bob_sk, bob) = keypair(146);
    let usd = Currency::from_iso("USD").unwrap();
    let mut view = setup_ledger(
        &[
            (gw, 5000 * XRP, 1),
            (alice, 5000 * XRP, 1),
            (bob, 5000 * XRP, 1),
        ],
        amm_rules(),
    );
    set_account_flags(&mut view, gw, ASF_DEFAULT_RIPPLE, &gw_pk, &gw_sk, 1);
    trust_and_fund(
        &mut view, alice, &alice_pk, &alice_sk, 1, gw, &gw_pk, &gw_sk, 2, usd, 10_000_000, 100_000,
    );
    trust_and_fund(
        &mut view, bob, &bob_pk, &bob_sk, 1, gw, &gw_pk, &gw_sk, 3, usd, 10_000_000, 100_000,
    );

    // Alice creates pool: 100 XRP + 10_000 USD -> 1_000_000 LP, TradingFee = 100
    let (amm_acct, _kl, usd_issue, _) = create_xrp_usd_amm(
        &mut view,
        alice,
        &alice_pk,
        &alice_sk,
        100 * XRP,
        10_000,
        usd,
        gw,
        100,
    );
    let lp_cur = lp_token_currency(&Issue::Xrp, &usd_issue);

    // 1. Sole LP (lp_holds == lpt_bal == 1_000_000): BidMin == lpt_bal -> TecAmmInvalidTokens (fee & seq consumed)
    let seq_before = next_seq(&view, &alice);
    let xrp_before = read_account(&view, &alice)
        .unwrap()
        .unwrap()
        .get_amount(&sf::BALANCE)
        .unwrap()
        .mantissa();
    let mut bid_eq_lpt = base_tx(TransactionType::AMMBid, alice, seq_before, 10);
    bid_eq_lpt.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    bid_eq_lpt.set_issue(sf::ASSET2, usd_issue).unwrap();
    bid_eq_lpt
        .set_amount(
            sf::BID_MIN,
            STAmount::iou(1_000_000, 0, lp_cur, amm_acct).unwrap(),
        )
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(bid_eq_lpt, &alice_pk, &alice_sk)).ter,
        TER::TecAmmInvalidTokens
    );
    assert_eq!(next_seq(&view, &alice), seq_before + 1);
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_amount(&sf::BALANCE)
            .unwrap()
            .mantissa(),
        xrp_before - 10
    );

    // Bob deposits 1_000_000 LP so total lpt_bal = 2_000_000 LP while alice holds 1_000_000 LP
    let mut dep_b = base_tx(TransactionType::AMMDeposit, bob, next_seq(&view, &bob), 10);
    dep_b
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_LP_TOKEN)
        .unwrap();
    dep_b.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    dep_b.set_issue(sf::ASSET2, usd_issue).unwrap();
    dep_b
        .set_amount(
            sf::LP_TOKEN_OUT,
            STAmount::iou(1_000_000, 0, lp_cur, amm_acct).unwrap(),
        )
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(dep_b, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );

    // 2. BidMax > lp_holds (alice holds 1_000_000, BidMax = 1_500_000 < lpt_bal) -> TecAmmInvalidTokens (fee & seq consumed)
    let seq_before = next_seq(&view, &alice);
    let xrp_before = read_account(&view, &alice)
        .unwrap()
        .unwrap()
        .get_amount(&sf::BALANCE)
        .unwrap()
        .mantissa();
    let mut bid_max_gt_holds = base_tx(TransactionType::AMMBid, alice, seq_before, 10);
    bid_max_gt_holds.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    bid_max_gt_holds.set_issue(sf::ASSET2, usd_issue).unwrap();
    bid_max_gt_holds
        .set_amount(
            sf::BID_MAX,
            STAmount::iou(1_500_000, 0, lp_cur, amm_acct).unwrap(),
        )
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(bid_max_gt_holds, &alice_pk, &alice_sk)).ter,
        TER::TecAmmInvalidTokens
    );
    assert_eq!(next_seq(&view, &alice), seq_before + 1);
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_amount(&sf::BALANCE)
            .unwrap()
            .mantissa(),
        xrp_before - 10
    );

    // 3. BidMin > BidMax -> TecAmmInvalidTokens in preclaim (fee & seq consumed, not TemMalformed)
    let seq_before = next_seq(&view, &alice);
    let xrp_before = read_account(&view, &alice)
        .unwrap()
        .unwrap()
        .get_amount(&sf::BALANCE)
        .unwrap()
        .mantissa();
    let mut bid_min_gt_max = base_tx(TransactionType::AMMBid, alice, seq_before, 10);
    bid_min_gt_max.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    bid_min_gt_max.set_issue(sf::ASSET2, usd_issue).unwrap();
    bid_min_gt_max
        .set_amount(
            sf::BID_MIN,
            STAmount::iou(200, 0, lp_cur, amm_acct).unwrap(),
        )
        .unwrap();
    bid_min_gt_max
        .set_amount(
            sf::BID_MAX,
            STAmount::iou(100, 0, lp_cur, amm_acct).unwrap(),
        )
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(bid_min_gt_max, &alice_pk, &alice_sk)).ter,
        TER::TecAmmInvalidTokens
    );
    assert_eq!(next_seq(&view, &alice), seq_before + 1);
    assert_eq!(
        read_account(&view, &alice)
            .unwrap()
            .unwrap()
            .get_amount(&sf::BALANCE)
            .unwrap()
            .mantissa(),
        xrp_before - 10
    );

    // 4. Mismatched BidMin / BidMax LP asset (wrong currency, wrong issuer, XRP) -> TemBadAmmTokens
    let mut bad_min_cur = base_tx(TransactionType::AMMBid, alice, next_seq(&view, &alice), 10);
    bad_min_cur.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    bad_min_cur.set_issue(sf::ASSET2, usd_issue).unwrap();
    bad_min_cur
        .set_amount(sf::BID_MIN, STAmount::iou(100, 0, usd, amm_acct).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(bad_min_cur, &alice_pk, &alice_sk)).ter,
        TER::TemBadAmmTokens
    );

    let mut bad_max_iss = base_tx(TransactionType::AMMBid, alice, next_seq(&view, &alice), 10);
    bad_max_iss.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    bad_max_iss.set_issue(sf::ASSET2, usd_issue).unwrap();
    bad_max_iss
        .set_amount(sf::BID_MAX, STAmount::iou(100, 0, lp_cur, gw).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(bad_max_iss, &alice_pk, &alice_sk)).ter,
        TER::TemBadAmmTokens
    );

    let mut bad_min_xrp = base_tx(TransactionType::AMMBid, alice, next_seq(&view, &alice), 10);
    bad_min_xrp.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    bad_min_xrp.set_issue(sf::ASSET2, usd_issue).unwrap();
    bad_min_xrp
        .set_amount(sf::BID_MIN, STAmount::xrp(100).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(bad_min_xrp, &alice_pk, &alice_sk)).ter,
        TER::TemBadAmmTokens
    );
}

#[test]
fn amm_withdraw_lp_token_adjusts_lp_tokens_under_fix_amm_v1_3() {
    let (gw_pk, gw_sk, gw) = keypair(90);
    let (alice_pk, alice_sk, alice) = keypair(91);
    let (bob_pk, bob_sk, bob) = keypair(92);
    let usd = Currency::from_iso("USD").unwrap();
    let mut view = setup_ledger(
        &[
            (gw, 1000 * XRP, 1),
            (alice, 5000 * XRP, 1),
            (bob, 5000 * XRP, 1),
        ],
        amm_rules(),
    );
    set_account_flags(&mut view, gw, ASF_DEFAULT_RIPPLE, &gw_pk, &gw_sk, 1);
    trust_and_fund(
        &mut view, alice, &alice_pk, &alice_sk, 1, gw, &gw_pk, &gw_sk, 2, usd, 10_000_000, 100_000,
    );
    trust_and_fund(
        &mut view, bob, &bob_pk, &bob_sk, 1, gw, &gw_pk, &gw_sk, 3, usd, 10_000_000, 100_000,
    );

    let (amm_acct, kl, usd_issue, _) = create_xrp_usd_amm(
        &mut view,
        alice,
        &alice_pk,
        &alice_sk,
        100 * XRP,
        10_000,
        usd,
        gw,
        100,
    );
    let lp_cur = lp_token_currency(&Issue::Xrp, &usd_issue);

    // Bob deposits 100% equal -> pool has 2_000_000 LP (1 ULP at 16 digits = 1e-9)
    let mut dep = base_tx(TransactionType::AMMDeposit, bob, next_seq(&view, &bob), 10);
    dep.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_LP_TOKEN)
        .unwrap();
    dep.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    dep.set_issue(sf::ASSET2, usd_issue).unwrap();
    dep.set_amount(
        sf::LP_TOKEN_OUT,
        STAmount::iou(1_000_000, 0, lp_cur, amm_acct).unwrap(),
    )
    .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(dep, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );

    // Dust LP withdraw below lpt_bal ULP adjusts to 0 under fixAMMv1_3 -> TecAmmInvalidTokens
    let mut w_dust = base_tx(TransactionType::AMMWithdraw, bob, next_seq(&view, &bob), 10);
    w_dust
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_LP_TOKEN)
        .unwrap();
    w_dust.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    w_dust.set_issue(sf::ASSET2, usd_issue).unwrap();
    w_dust
        .set_amount(
            sf::LP_TOKEN_IN,
            STAmount::iou(1, -12, lp_cur, amm_acct).unwrap(),
        )
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(w_dust, &bob_pk, &bob_sk)).ter,
        TER::TecAmmInvalidTokens
    );

    // Sub-ULP tail on a normal tfLPToken withdrawal is truncated via adjust_lp_tokens
    // lpt_bal = 2e6 (1 ULP = 1e-9); lp_in = 100.0000000009 (100_000_000_000_9 * 10^-10)
    // (lp_in - 2e6) + 2e6 under Downward rounding drops the 9e-10 tail -> burns 100.000000000.
    let lp_in = STAmount::iou(1_000_000_000_009, -10, lp_cur, amm_acct).unwrap();
    let mut w_tail = base_tx(TransactionType::AMMWithdraw, bob, next_seq(&view, &bob), 10);
    w_tail
        .set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_LP_TOKEN)
        .unwrap();
    w_tail.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    w_tail.set_issue(sf::ASSET2, usd_issue).unwrap();
    w_tail.set_amount(sf::LP_TOKEN_IN, lp_in).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(w_tail, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );
    let amm_after = view.read(&kl).unwrap().unwrap();
    let lpt_after = amm_after.get_amount(&sf::LP_TOKEN_BALANCE).unwrap();
    let expected_lpt = STAmount::iou(1_999_900, 0, lp_cur, amm_acct).unwrap();
    assert_eq!(lpt_after, expected_lpt);
}

#[test]
fn amm_withdraw_all_uses_amm_asset_order_and_credits_xrp_before_reserve_check() {
    let (gw_pk, gw_sk, gw) = keypair(93);
    let (alice_pk, alice_sk, alice) = keypair(94);
    let (bob_pk, bob_sk, bob) = keypair(95);
    let usd = Currency::from_iso("USD").unwrap();
    let eur = Currency::from_iso("EUR").unwrap();
    let mut view = setup_ledger(
        &[
            (gw, 1000 * XRP, 1),
            (alice, 5000 * XRP, 1),
            (bob, 5000 * XRP, 1),
        ],
        amm_rules(),
    );
    set_account_flags(&mut view, gw, ASF_DEFAULT_RIPPLE, &gw_pk, &gw_sk, 1);
    trust_and_fund(
        &mut view, alice, &alice_pk, &alice_sk, 1, gw, &gw_pk, &gw_sk, 2, usd, 10_000_000, 100_000,
    );

    // Create AMM with ammSle.Asset = XRP, ammSle.Asset2 = USD
    let (_amm_acct, _kl, usd_issue, _) = create_xrp_usd_amm(
        &mut view,
        alice,
        &alice_pk,
        &alice_sk,
        100 * XRP,
        10_000,
        usd,
        gw,
        100,
    );

    // Bob has no USD trustline; he deposits 10 XRP single-sided to receive LP tokens
    // and adds an EUR trustline so OwnerCount = 2 (LP line + EUR line).
    let mut dep = base_tx(TransactionType::AMMDeposit, bob, next_seq(&view, &bob), 10);
    dep.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SINGLE_ASSET)
        .unwrap();
    dep.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    dep.set_issue(sf::ASSET2, usd_issue).unwrap();
    dep.set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(dep, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );
    assert!(view
        .read(&Keylet::ripple_state(&bob, &gw, &usd))
        .unwrap()
        .is_none());

    // Create an EUR trustline so Bob's OwnerCount is 2 (LP line + EUR line)
    let mut add_eur = base_tx(TransactionType::TrustSet, bob, next_seq(&view, &bob), 10);
    add_eur
        .set_amount(sf::LIMIT_AMOUNT, STAmount::iou(1000, 0, eur, gw).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(add_eur, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );

    // Lower Bob's XRP balance to just above reserve(2) but below reserve(3):
    // base_reserve = 10 XRP, inc_reserve = 2 XRP -> reserve(2) = 14 XRP, reserve(3) = 16 XRP.
    // Spend down to 14.5 XRP; withdrawing ~5 XRP brings him to ~19.5 XRP >= 16 XRP.
    let bob_kl = Keylet::account(&bob);
    let bob_sle = view.read(&bob_kl).unwrap().unwrap();
    assert_eq!(bob_sle.get_u32(&sf::OWNER_COUNT).unwrap(), 2);
    let cur_xrp = bob_sle.get_amount(&sf::BALANCE).unwrap().mantissa();
    let spend = cur_xrp - (14 * XRP + 500_000) - 10;
    let mut drain = base_tx(TransactionType::Payment, bob, next_seq(&view, &bob), 10);
    drain.set_account(sf::DESTINATION, alice).unwrap();
    drain
        .set_amount(sf::AMOUNT, STAmount::xrp(spend).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(drain, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );

    // Submit AMMWithdraw tfWithdrawAll with tx.Asset = USD, tx.Asset2 = XRP (reversed vs ammSle)
    let mut wd = base_tx(TransactionType::AMMWithdraw, bob, next_seq(&view, &bob), 10);
    wd.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_WITHDRAW_ALL)
        .unwrap();
    wd.set_issue(sf::ASSET, usd_issue).unwrap();
    wd.set_issue(sf::ASSET2, Issue::Xrp).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(wd, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );
    // Bob now holds the newly created USD trustline and received XRP
    assert!(view
        .read(&Keylet::ripple_state(&bob, &gw, &usd))
        .unwrap()
        .is_some());
}

#[test]
fn amm_withdraw_limit_lp_token_rejects_full_burn_when_other_asset_nonzero() {
    let (gw_pk, gw_sk, gw) = keypair(81);
    let (alice_pk, alice_sk, alice) = keypair(82);
    let usd = Currency::from_iso("USD").unwrap();
    let mut view = setup_ledger(&[(gw, 1000 * XRP, 1), (alice, 5000 * XRP, 1)], amm_rules());
    set_account_flags(&mut view, gw, ASF_DEFAULT_RIPPLE, &gw_pk, &gw_sk, 1);
    trust_and_fund(
        &mut view, alice, &alice_pk, &alice_sk, 1, gw, &gw_pk, &gw_sk, 2, usd, 10_000_000, 100_000,
    );

    // Create AMM with 100 XRP (1e8 drops) and 10_000 USD (1e4), trading_fee = 0 -> LPT = 1_000_000.
    let (amm_acct, amm_kl, usd_issue, lpt_amt) = create_xrp_usd_amm(
        &mut view,
        alice,
        &alice_pk,
        &alice_sk,
        100 * XRP,
        10_000,
        usd,
        gw,
        0,
    );
    let lp_cur = match lpt_amt.issue() {
        Issue::Iou { currency, .. } => currency,
        _ => unreachable!(),
    };

    let amm_acct_kl = Keylet::account(&amm_acct);
    let xrp_before = view
        .read(&amm_acct_kl)
        .unwrap()
        .unwrap()
        .get_amount(&sf::BALANCE)
        .unwrap()
        .mantissa();
    assert_eq!(xrp_before, 100 * XRP);

    // With tfee=0, bal=10_000 USD, LPT=1_000_000, EPrice=100 LP/USD yields tok_calc == lpt_bal (100% burn).
    // Because Asset 1 (100 XRP) is still non-zero, tfLimitLPToken must return tecAMM_BALANCE
    // and preserve both the AMM and its pool balances.
    let mut wd = base_tx(
        TransactionType::AMMWithdraw,
        alice,
        next_seq(&view, &alice),
        10,
    );
    wd.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_LIMIT_LP_TOKEN)
        .unwrap();
    wd.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    wd.set_issue(sf::ASSET2, usd_issue).unwrap();
    wd.set_amount(sf::AMOUNT, STAmount::iou(1, 0, usd, gw).unwrap())
        .unwrap();
    wd.set_amount(
        sf::E_PRICE,
        STAmount::iou(100, 0, lp_cur, amm_acct).unwrap(),
    )
    .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(wd, &alice_pk, &alice_sk)).ter,
        TER::TecAmmBalance
    );

    // AMM SLE, AMM account, XRP pool balance, and USD pool balance must all be preserved.
    assert!(view.read(&amm_kl).unwrap().is_some());
    let xrp_after = view
        .read(&amm_acct_kl)
        .unwrap()
        .unwrap()
        .get_amount(&sf::BALANCE)
        .unwrap()
        .mantissa();
    assert_eq!(xrp_after, 100 * XRP);
    let usd_line = view
        .read(&Keylet::ripple_state(&amm_acct, &gw, &usd))
        .unwrap()
        .unwrap();
    assert!(!usd_line.get_amount(&sf::BALANCE).unwrap().is_zero());
}

#[test]
fn amm_deposit_single_asset_pre_ammv1_3_zero_adjusted_amount_rejected() {
    let (gw_pk, gw_sk, gw) = keypair(0xA1);
    let (alice_pk, alice_sk, alice) = keypair(0xA2);
    let (bob_pk, bob_sk, bob) = keypair(0xA3);
    let usd = Currency::from_iso("USD").unwrap();
    let usd_issue = Issue::Iou {
        currency: usd,
        issuer: gw,
    };

    let rules = Rules::from_ids([feature_ids::AMM, feature_ids::FIX_UNIVERSAL_NUMBER]);

    let pool_xrp: u64 = 4_000_000_000_000_000;
    let mut view = setup_ledger(
        &[
            (gw, 1000 * XRP, 1),
            (alice, pool_xrp + 1000 * XRP, 1),
            (bob, 1000 * XRP, 1),
        ],
        rules,
    );
    set_account_flags(&mut view, gw, ASF_DEFAULT_RIPPLE, &gw_pk, &gw_sk, 1);

    let mut ts = base_tx(TransactionType::TrustSet, alice, 1, 10);
    ts.set_amount(
        sf::LIMIT_AMOUNT,
        STAmount::iou(1_000_000_000_000_000, 3, usd, gw).unwrap(),
    )
    .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(ts, &alice_pk, &alice_sk)).ter,
        TER::TesSuccess
    );

    // 24_502_500_000_000_000 USD * 4_000_000_000_000_000 drops -> sqrt = 9_900_000_000_000_000 LP
    let pool_usd = STAmount::iou(2_450_250_000_000_000, 1, usd, gw).unwrap();
    let mut pay = base_tx(TransactionType::Payment, gw, 2, 10);
    pay.set_account(sf::DESTINATION, alice).unwrap();
    pay.set_amount(sf::AMOUNT, pool_usd).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(pay, &gw_pk, &gw_sk)).ter,
        TER::TesSuccess
    );

    let mut create = base_tx(TransactionType::AMMCreate, alice, 2, 2_000_000);
    create
        .set_amount(sf::AMOUNT, STAmount::xrp(pool_xrp).unwrap())
        .unwrap();
    create.set_amount(sf::AMOUNT2, pool_usd).unwrap();
    create.set_u16(sf::TRADING_FEE, 500).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(create, &alice_pk, &alice_sk)).ter,
        TER::TesSuccess
    );

    let amm_kl = Keylet::amm(&Issue::Xrp, &usd_issue);
    let amm_acct = view
        .read(&amm_kl)
        .unwrap()
        .unwrap()
        .get_account(&sf::ACCOUNT)
        .unwrap();

    // Pre-fixAMMv1_3, depositing 1 drop rounds adjusted deposit amount down to 0 while
    // LP tokens remain positive. Must reject with temBAD_AMOUNT (xrpld checkBalance parity).
    let mut dep = base_tx(TransactionType::AMMDeposit, bob, 1, 10);
    dep.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SINGLE_ASSET)
        .unwrap();
    dep.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    dep.set_issue(sf::ASSET2, usd_issue).unwrap();
    dep.set_amount(sf::AMOUNT, STAmount::xrp(1).unwrap())
        .unwrap();
    let res = apply(&mut view, &sign_tx(dep, &bob_pk, &bob_sk));
    assert_eq!(res.ter, TER::TemBadAmount);
    let lp_cur = lp_token_currency(&Issue::Xrp, &usd_issue);
    assert!(view
        .read(&Keylet::ripple_state(&bob, &amm_acct, &lp_cur))
        .unwrap()
        .is_none());
}

#[test]
fn amm_withdraw_uses_effective_owner_count_for_reserve_waiver() {
    let (gw_pk, gw_sk, gw) = keypair(0xB1);
    let (alice_pk, alice_sk, alice) = keypair(0xB2);
    let (bob_pk, bob_sk, bob) = keypair(0xB3);
    let usd = Currency::from_iso("USD").unwrap();
    let usd_issue = Issue::Iou {
        currency: usd,
        issuer: gw,
    };

    let rules = Rules::from_ids([
        feature_ids::AMM,
        feature_ids::FIX_UNIVERSAL_NUMBER,
        feature_ids::FIX_AM_MV1_2,
        feature_ids::FIX_AM_MV1_3,
    ]);
    let mut view = setup_ledger(
        &[
            (gw, 1000 * XRP, 1),
            (alice, 1000 * XRP, 1),
            (bob, 1000 * XRP, 1),
        ],
        rules,
    );
    set_account_flags(&mut view, gw, ASF_DEFAULT_RIPPLE, &gw_pk, &gw_sk, 1);

    let mut ts = base_tx(TransactionType::TrustSet, alice, 1, 10);
    ts.set_amount(
        sf::LIMIT_AMOUNT,
        STAmount::iou(100_000, 0, usd, gw).unwrap(),
    )
    .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(ts, &alice_pk, &alice_sk)).ter,
        TER::TesSuccess
    );

    let mut pay = base_tx(TransactionType::Payment, gw, 2, 10);
    pay.set_account(sf::DESTINATION, alice).unwrap();
    pay.set_amount(sf::AMOUNT, STAmount::iou(10_000, 0, usd, gw).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(pay, &gw_pk, &gw_sk)).ter,
        TER::TesSuccess
    );

    let mut create = base_tx(TransactionType::AMMCreate, alice, 2, 2_000_000);
    create
        .set_amount(sf::AMOUNT, STAmount::xrp(100 * XRP).unwrap())
        .unwrap();
    create
        .set_amount(sf::AMOUNT2, STAmount::iou(10_000, 0, usd, gw).unwrap())
        .unwrap();
    create.set_u16(sf::TRADING_FEE, 500).unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(create, &alice_pk, &alice_sk)).ter,
        TER::TesSuccess
    );

    // Bob deposits XRP only -> receives LP tokens, has NO USD trustline yet (OwnerCount = 1).
    let mut dep = base_tx(TransactionType::AMMDeposit, bob, 1, 10);
    dep.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SINGLE_ASSET)
        .unwrap();
    dep.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    dep.set_issue(sf::ASSET2, usd_issue).unwrap();
    dep.set_amount(sf::AMOUNT, STAmount::xrp(10 * XRP).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(dep, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );
    assert!(view
        .read(&Keylet::ripple_state(&bob, &gw, &usd))
        .unwrap()
        .is_none());

    // Case 1: OwnerCount = 1, SponsoringOwnerCount = 1 -> effective_owner_count = 2 >= 2.
    // With low XRP balance (below reserve), creating a USD trustline must fail with TecInsufficientReserve.
    let bob_kl = Keylet::account(&bob);
    let mut bob_sle = view.read(&bob_kl).unwrap().unwrap();
    bob_sle
        .set_amount(sf::BALANCE, STAmount::xrp(XRP).unwrap())
        .unwrap();
    bob_sle.set_u32(sf::OWNER_COUNT, 1).unwrap();
    bob_sle.set_u32(sf::SPONSORING_OWNER_COUNT, 1).unwrap();
    view.raw_replace(bob_kl.key, &bob_sle).unwrap();

    let mut wd1 = base_tx(TransactionType::AMMWithdraw, bob, next_seq(&view, &bob), 10);
    wd1.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SINGLE_ASSET)
        .unwrap();
    wd1.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    wd1.set_issue(sf::ASSET2, usd_issue).unwrap();
    wd1.set_amount(sf::AMOUNT, STAmount::iou(10, 0, usd, gw).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(wd1, &bob_pk, &bob_sk)).ter,
        TER::TecInsufficientReserve
    );

    // Case 2: OwnerCount = 2, SponsoredOwnerCount = 1 -> effective_owner_count = 1 < 2.
    // Reserve is waived (< 2), so withdrawing USD and creating the trustline succeeds.
    let mut bob_sle = view.read(&bob_kl).unwrap().unwrap();
    bob_sle.set_u32(sf::OWNER_COUNT, 2).unwrap();
    bob_sle.set_u32(sf::SPONSORING_OWNER_COUNT, 0).unwrap();
    bob_sle.set_u32(sf::SPONSORED_OWNER_COUNT, 1).unwrap();
    view.raw_replace(bob_kl.key, &bob_sle).unwrap();

    let mut wd2 = base_tx(TransactionType::AMMWithdraw, bob, next_seq(&view, &bob), 10);
    wd2.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | TF_SINGLE_ASSET)
        .unwrap();
    wd2.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    wd2.set_issue(sf::ASSET2, usd_issue).unwrap();
    wd2.set_amount(sf::AMOUNT, STAmount::iou(10, 0, usd, gw).unwrap())
        .unwrap();
    assert_eq!(
        apply(&mut view, &sign_tx(wd2, &bob_pk, &bob_sk)).ter,
        TER::TesSuccess
    );
    assert!(view
        .read(&Keylet::ripple_state(&bob, &gw, &usd))
        .unwrap()
        .is_some());
}
