//! Cross-cutting integration tests for M7 (`CARD-11`):
//! - MPT `Payment` & `CheckCash` end-to-end through `flow()`
//! - AMM DEX passive liquidity (`XRP/IOU` & `XRP/MPT`) crossed by `Payment` & `OfferCreate`
//! - `SetFee` automatic `OpenView::fees()` cache refresh
//! - Root re-exports of `is_flag_ledger` and `update_negative_unl`

use xrpl_codec::{
    sf, sign_transaction, Currency, Hash192, PathSet, STAmount, STObject, TransactionType,
    K_MAX_MP_TOKEN_AMOUNT,
};
use xrpl_crypto::{AccountId, KeyType, PublicKey, SecretKey, Seed};
use xrpl_tx_engine::amendments::{feature_ids, Rules};
use xrpl_tx_engine::flags::{
    TF_FULLY_CANONICAL_SIG, TF_MPT_CAN_LOCK, TF_MPT_CAN_TRADE, TF_MPT_CAN_TRANSFER,
    TF_PARTIAL_PAYMENT, TF_SELL,
};
use xrpl_tx_engine::{
    apply_transaction, create_account_root, is_flag_ledger, update_negative_unl, ApplyFlags,
    FeeSettings, Keylet, OpenView, ReadView, TER,
};

fn keypair(seed_byte: u8, kt: KeyType) -> (PublicKey, SecretKey, AccountId) {
    let seed = Seed::from_bytes([seed_byte; 16]);
    let (apk, ask) = seed.derive_account_keypair(kt).unwrap();
    let acct = apk.account_id();
    (apk.0, ask.as_secret_key().clone(), acct)
}

fn setup_ledger(rules: Rules, accounts: &[(AccountId, u64, u32)]) -> OpenView {
    let mut view = OpenView::genesis(rules, FeeSettings::default(), true);
    let mut total_drops = 0u64;
    for &(acct, bal, seq) in accounts {
        let sle = create_account_root(acct, bal, seq).unwrap();
        view.raw_insert(Keylet::account(&acct).key, &sle).unwrap();
        total_drops += bal;
    }
    view.header_mut().drops = total_drops;
    view.header_mut().ledger_seq = 10;
    view.header_mut().parent_close_time = 1000;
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

fn sign_and_apply(view: &mut OpenView, tx: &mut STObject, pk: &PublicKey, sk: &SecretKey) -> TER {
    sign_transaction(tx, pk, sk).unwrap();
    apply_transaction(view, tx.clone(), ApplyFlags::NONE)
        .unwrap()
        .ter
}

fn mpt_balance(view: &dyn ReadView, holder: &AccountId, mpt_id: &[u8; 24]) -> u64 {
    let iss_k = Keylet::mptoken_issuance(mpt_id);
    view.read(&Keylet::mptoken(&iss_k.key, holder))
        .unwrap()
        .and_then(|sle| sle.get_u64(&sf::MPT_AMOUNT))
        .unwrap_or(0)
}

fn mpt_outstanding(view: &dyn ReadView, mpt_id: &[u8; 24]) -> u64 {
    view.read(&Keylet::mptoken_issuance(mpt_id))
        .unwrap()
        .and_then(|sle| sle.get_u64(&sf::OUTSTANDING_AMOUNT))
        .unwrap_or(0)
}

fn trust_balance(
    view: &dyn ReadView,
    acct: &AccountId,
    issuer: &AccountId,
    cur: &Currency,
) -> STAmount {
    let sle = view
        .read(&Keylet::ripple_state(acct, issuer, cur))
        .unwrap()
        .unwrap();
    let bal = sle.get_amount(&sf::BALANCE).unwrap();
    if acct > issuer {
        bal.neg()
    } else {
        bal
    }
}

fn xrp_balance(view: &dyn ReadView, acct: &AccountId) -> u64 {
    match view
        .read(&Keylet::account(acct))
        .unwrap()
        .unwrap()
        .get_amount(&sf::BALANCE)
        .unwrap()
    {
        STAmount::Xrp { drops, .. } => drops,
        _ => panic!("expected XRP"),
    }
}

fn setup_trust_line(
    view: &mut OpenView,
    holder: &(PublicKey, SecretKey, AccountId),
    seq: u32,
    issuer: AccountId,
    cur: Currency,
    limit: i128,
) {
    let (pk, sk, acct) = holder;
    let mut tx = base_tx(TransactionType::TrustSet, *acct, seq, 10, 0);
    tx.set_amount(
        sf::LIMIT_AMOUNT,
        STAmount::iou(limit, 0, cur, issuer).unwrap(),
    )
    .unwrap();
    assert_eq!(sign_and_apply(view, &mut tx, pk, sk), TER::TesSuccess);
}

#[test]
fn payment_mpt_end_to_end_through_flow() {
    let (iss_pk, iss_sk, issuer) = keypair(1, KeyType::Secp256k1);
    let (h1_pk, h1_sk, h1) = keypair(2, KeyType::Ed25519);
    let (h2_pk, h2_sk, h2) = keypair(3, KeyType::Secp256k1);

    let rules = Rules::mainnet_defaults();
    let mut view = setup_ledger(
        rules,
        &[
            (issuer, 100_000_000, 1),
            (h1, 100_000_000, 1),
            (h2, 100_000_000, 1),
        ],
    );

    // Create MPT issuance with MaximumAmount = 10_000 and 1% TransferFee (1_000).
    let mpt_id = Keylet::make_mpt_id(1, &issuer);
    let mut create = base_tx(
        TransactionType::MPTokenIssuanceCreate,
        issuer,
        1,
        10,
        TF_MPT_CAN_TRANSFER | TF_MPT_CAN_LOCK,
    );
    create.set_u64(sf::MAXIMUM_AMOUNT, 10_000).unwrap();
    create.set_u16(sf::TRANSFER_FEE, 1_000).unwrap();
    assert_eq!(
        sign_and_apply(&mut view, &mut create, &iss_pk, &iss_sk),
        TER::TesSuccess
    );

    // Holders authorize holding the MPT.
    for (acct, pk, sk) in [(h1, &h1_pk, &h1_sk), (h2, &h2_pk, &h2_sk)] {
        let mut auth = base_tx(TransactionType::MPTokenAuthorize, acct, 1, 10, 0);
        auth.set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
            .unwrap();
        assert_eq!(
            sign_and_apply(&mut view, &mut auth, pk, sk),
            TER::TesSuccess
        );
    }

    // 1) Issue full MaximumAmount (10_000) to holder 1.
    let mut pay1 = base_tx(TransactionType::Payment, issuer, 2, 10, 0);
    pay1.set_account(sf::DESTINATION, h1).unwrap();
    pay1.set_amount(sf::AMOUNT, STAmount::mpt(10_000, false, mpt_id).unwrap())
        .unwrap();
    assert_eq!(
        sign_and_apply(&mut view, &mut pay1, &iss_pk, &iss_sk),
        TER::TesSuccess
    );
    assert_eq!(mpt_balance(&view, &h1, &mpt_id), 10_000);
    assert_eq!(mpt_outstanding(&view, &mpt_id), 10_000);

    // 2) Holder-to-holder Payment while OutstandingAmount == MaximumAmount!
    // Deliver 5_000 with SendMax = 5_050 (1% transfer fee = 50 burned to issuer).
    let mut pay2 = base_tx(TransactionType::Payment, h1, 2, 10, TF_PARTIAL_PAYMENT);
    pay2.set_account(sf::DESTINATION, h2).unwrap();
    pay2.set_amount(sf::AMOUNT, STAmount::mpt(5_000, false, mpt_id).unwrap())
        .unwrap();
    pay2.set_amount(sf::SEND_MAX, STAmount::mpt(5_050, false, mpt_id).unwrap())
        .unwrap();
    assert_eq!(
        sign_and_apply(&mut view, &mut pay2, &h1_pk, &h1_sk),
        TER::TesSuccess
    );
    assert_eq!(mpt_balance(&view, &h1, &mpt_id), 4_950);
    assert_eq!(mpt_balance(&view, &h2, &mpt_id), 5_000);
    assert_eq!(mpt_outstanding(&view, &mpt_id), 9_950);

    // 3) Redeem from holder 2 back to issuer (zero transfer fee).
    let mut pay3 = base_tx(TransactionType::Payment, h2, 2, 10, 0);
    pay3.set_account(sf::DESTINATION, issuer).unwrap();
    pay3.set_amount(sf::AMOUNT, STAmount::mpt(2_000, false, mpt_id).unwrap())
        .unwrap();
    assert_eq!(
        sign_and_apply(&mut view, &mut pay3, &h2_pk, &h2_sk),
        TER::TesSuccess
    );
    assert_eq!(mpt_balance(&view, &h2, &mpt_id), 3_000);
    assert_eq!(mpt_outstanding(&view, &mpt_id), 7_950);
}

#[test]
fn check_cash_mpt_end_to_end_through_flow() {
    let (iss_pk, iss_sk, issuer) = keypair(10, KeyType::Secp256k1);
    let (h1_pk, h1_sk, h1) = keypair(11, KeyType::Ed25519);
    let (h2_pk, h2_sk, h2) = keypair(12, KeyType::Secp256k1);

    let mut rules = Rules::mainnet_defaults();
    rules.enable(feature_ids::MP_TOKENS_V2);
    let mut view = setup_ledger(
        rules,
        &[
            (issuer, 100_000_000, 1),
            (h1, 100_000_000, 1),
            (h2, 100_000_000, 1),
        ],
    );

    let mpt_id = Keylet::make_mpt_id(1, &issuer);
    let mut create = base_tx(
        TransactionType::MPTokenIssuanceCreate,
        issuer,
        1,
        10,
        TF_MPT_CAN_TRANSFER,
    );
    create.set_u64(sf::MAXIMUM_AMOUNT, 100_000).unwrap();
    create.set_u16(sf::TRANSFER_FEE, 1_000).unwrap(); // 1%
    assert_eq!(
        sign_and_apply(&mut view, &mut create, &iss_pk, &iss_sk),
        TER::TesSuccess
    );

    // Authorize h1 (h2 does not have an MPToken yet; CheckCash auto-creates it).
    let mut auth = base_tx(TransactionType::MPTokenAuthorize, h1, 1, 10, 0);
    auth.set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
        .unwrap();
    assert_eq!(
        sign_and_apply(&mut view, &mut auth, &h1_pk, &h1_sk),
        TER::TesSuccess
    );

    // Fund h1 with 5_000 MPT.
    let mut fund = base_tx(TransactionType::Payment, issuer, 2, 10, 0);
    fund.set_account(sf::DESTINATION, h1).unwrap();
    fund.set_amount(sf::AMOUNT, STAmount::mpt(5_000, false, mpt_id).unwrap())
        .unwrap();
    assert_eq!(
        sign_and_apply(&mut view, &mut fund, &iss_pk, &iss_sk),
        TER::TesSuccess
    );

    // h1 creates a Check for h2 with SendMax = 2_020 MPT.
    let check_k = Keylet::check_entry(&h1, 2);
    let mut chk_create = base_tx(TransactionType::CheckCreate, h1, 2, 10, 0);
    chk_create.set_account(sf::DESTINATION, h2).unwrap();
    chk_create
        .set_amount(sf::SEND_MAX, STAmount::mpt(2_020, false, mpt_id).unwrap())
        .unwrap();
    assert_eq!(
        sign_and_apply(&mut view, &mut chk_create, &h1_pk, &h1_sk),
        TER::TesSuccess
    );

    // h2 cashes with DeliverMin = 1_500 MPT -> receives floor(2_020 / 1.01) = 2_000 MPT!
    let mut cash = base_tx(TransactionType::CheckCash, h2, 1, 10, 0);
    cash.set_h256(sf::CHECK_ID, check_k.key).unwrap();
    cash.set_amount(
        sf::DELIVER_MIN,
        STAmount::mpt(1_500, false, mpt_id).unwrap(),
    )
    .unwrap();
    assert_eq!(
        sign_and_apply(&mut view, &mut cash, &h2_pk, &h2_sk),
        TER::TesSuccess
    );

    assert_eq!(mpt_balance(&view, &h2, &mpt_id), 2_000);
    assert_eq!(mpt_balance(&view, &h1, &mpt_id), 2_980);
    assert_eq!(mpt_outstanding(&view, &mpt_id), 4_980);
    assert!(!view.exists(&check_k).unwrap());
}

#[test]
fn payment_and_offer_create_crossing_xrp_iou_amm_pool() {
    let (gw_pk, gw_sk, gw) = keypair(20, KeyType::Secp256k1);
    let (lp_pk, lp_sk, lp) = keypair(21, KeyType::Ed25519);
    let (trader_pk, trader_sk, trader) = keypair(22, KeyType::Secp256k1);
    let (clob_pk, clob_sk, clob_maker) = keypair(23, KeyType::Ed25519);
    let usd = Currency::from_iso("USD").unwrap();

    let mut rules = Rules::mainnet_defaults();
    rules.enable(feature_ids::MP_TOKENS_V2);
    let mut view = setup_ledger(
        rules,
        &[
            (gw, 100_000_000, 1),
            (lp, 500_000_000, 1),
            (trader, 500_000_000, 1),
            (clob_maker, 500_000_000, 1),
        ],
    );

    // Enable DefaultRipple on gateway `gw` before creating AMM pool and trustlines.
    let mut acct_set = base_tx(TransactionType::AccountSet, gw, 1, 10, 0);
    acct_set.set_u32(sf::SET_FLAG, 8).unwrap(); // asfDefaultRipple
    assert_eq!(
        sign_and_apply(&mut view, &mut acct_set, &gw_pk, &gw_sk),
        TER::TesSuccess
    );

    let holder_lp = (lp_pk, lp_sk, lp);
    let holder_trader = (trader_pk, trader_sk.clone(), trader);
    let holder_clob = (clob_pk, clob_sk.clone(), clob_maker);
    setup_trust_line(&mut view, &holder_lp, 1, gw, usd, 100_000);
    setup_trust_line(&mut view, &holder_trader, 1, gw, usd, 100_000);
    setup_trust_line(&mut view, &holder_clob, 1, gw, usd, 100_000);
    let (lp_pk, lp_sk, lp) = holder_lp;

    // Fund LP and clob_maker with USD.
    for (dst, amt, seq) in [(lp, 10_000i128, 2u32), (clob_maker, 5_000, 3)] {
        let mut pay = base_tx(TransactionType::Payment, gw, seq, 10, 0);
        pay.set_account(sf::DESTINATION, dst).unwrap();
        pay.set_amount(sf::AMOUNT, STAmount::iou(amt, 0, usd, gw).unwrap())
            .unwrap();
        assert_eq!(
            sign_and_apply(&mut view, &mut pay, &gw_pk, &gw_sk),
            TER::TesSuccess
        );
    }

    // LP creates XRP/USD AMM pool: 100_000_000 drops (100 XRP) & 10_000 USD, 0.5% fee.
    let mut amm_create = base_tx(TransactionType::AMMCreate, lp, 2, 2_000_000, 0);
    amm_create
        .set_amount(sf::AMOUNT, STAmount::xrp(100_000_000).unwrap())
        .unwrap();
    amm_create
        .set_amount(sf::AMOUNT2, STAmount::iou(10_000, 0, usd, gw).unwrap())
        .unwrap();
    amm_create.set_u16(sf::TRADING_FEE, 500).unwrap();
    assert_eq!(
        sign_and_apply(&mut view, &mut amm_create, &lp_pk, &lp_sk),
        TER::TesSuccess
    );

    let usd_issue = xrpl_codec::Issue::iou(usd, gw).unwrap();
    let amm_key = Keylet::amm(&xrpl_codec::Issue::Xrp, &usd_issue);
    let amm_sle_before = view.read(&amm_key).unwrap().unwrap();
    let amm_acct = amm_sle_before.get_account(&sf::ACCOUNT).unwrap();
    assert_eq!(xrp_balance(&view, &amm_acct), 100_000_000);
    assert_eq!(
        trust_balance(&view, &amm_acct, &gw, &usd),
        STAmount::iou(10_000, 0, usd, gw).unwrap()
    );

    // Place a CLOB offer slightly worse than initial AMM spot price (100 USD per 1 XRP = 1e-4 USD/drop).
    // CLOB offers 1_000 USD for 15_000_000 drops (~66.67 USD per 1 XRP).
    let mut clob_offer = base_tx(TransactionType::OfferCreate, clob_maker, 2, 10, 0);
    clob_offer
        .set_amount(sf::TAKER_PAYS, STAmount::xrp(15_000_000).unwrap())
        .unwrap();
    clob_offer
        .set_amount(sf::TAKER_GETS, STAmount::iou(1_000, 0, usd, gw).unwrap())
        .unwrap();
    assert_eq!(
        sign_and_apply(&mut view, &mut clob_offer, &clob_pk, &clob_sk),
        TER::TesSuccess
    );

    // 1) Payment delivering 3_000 USD using XRP (crosses AMM down to CLOB quality, then CLOB offer,
    // with ltAMM untouched so ValidAMM passes).
    let mut pay_cross = base_tx(TransactionType::Payment, trader, 2, 10, 0);
    pay_cross.set_account(sf::DESTINATION, trader).unwrap();
    pay_cross
        .set_amount(sf::AMOUNT, STAmount::iou(3_000, 0, usd, gw).unwrap())
        .unwrap();
    pay_cross
        .set_amount(sf::SEND_MAX, STAmount::xrp(100_000_000).unwrap())
        .unwrap();
    pay_cross.set_pathset(sf::PATHS, PathSet::new()).unwrap();
    assert_eq!(
        sign_and_apply(&mut view, &mut pay_cross, &trader_pk, &trader_sk),
        TER::TesSuccess
    );
    assert_eq!(
        trust_balance(&view, &trader, &gw, &usd),
        STAmount::iou(3_000, 0, usd, gw).unwrap()
    );
    // ltAMM itself must NOT be modified by Payment!
    assert_eq!(view.read(&amm_key).unwrap().unwrap(), amm_sle_before);
    // Pool reserves decreased in USD and increased in XRP!
    assert!(xrp_balance(&view, &amm_acct) > 100_000_000);
    assert!(
        trust_balance(&view, &amm_acct, &gw, &usd) < STAmount::iou(10_000, 0, usd, gw).unwrap()
    );

    // 2) OfferCreate (tfSell) crossing remaining AMM liquidity: sell 10_000_000 drops for >= 100 USD.
    let before_usd = trust_balance(&view, &trader, &gw, &usd);
    let mut offer_cross = base_tx(TransactionType::OfferCreate, trader, 3, 10, TF_SELL);
    offer_cross
        .set_amount(sf::TAKER_GETS, STAmount::xrp(10_000_000).unwrap())
        .unwrap();
    offer_cross
        .set_amount(sf::TAKER_PAYS, STAmount::iou(100, 0, usd, gw).unwrap())
        .unwrap();
    assert_eq!(
        sign_and_apply(&mut view, &mut offer_cross, &trader_pk, &trader_sk),
        TER::TesSuccess
    );
    assert!(trust_balance(&view, &trader, &gw, &usd) > before_usd);
    assert_eq!(view.read(&amm_key).unwrap().unwrap(), amm_sle_before);
}

#[test]
fn payment_and_offer_create_crossing_xrp_mpt_amm_pool() {
    let (iss_pk, iss_sk, issuer) = keypair(30, KeyType::Secp256k1);
    let (lp_pk, lp_sk, lp) = keypair(31, KeyType::Ed25519);
    let (trader_pk, trader_sk, trader) = keypair(32, KeyType::Secp256k1);

    let mut rules = Rules::mainnet_defaults();
    rules.enable(feature_ids::MP_TOKENS_V2);
    rules.enable(feature_ids::AMM_CLAWBACK);
    let mut view = setup_ledger(
        rules,
        &[
            (issuer, 100_000_000, 1),
            (lp, 500_000_000, 1),
            (trader, 500_000_000, 1),
        ],
    );

    let mpt_id = Keylet::make_mpt_id(1, &issuer);
    let mut create = base_tx(
        TransactionType::MPTokenIssuanceCreate,
        issuer,
        1,
        10,
        TF_MPT_CAN_TRANSFER | TF_MPT_CAN_TRADE,
    );
    create
        .set_u64(sf::MAXIMUM_AMOUNT, K_MAX_MP_TOKEN_AMOUNT)
        .unwrap();
    assert_eq!(
        sign_and_apply(&mut view, &mut create, &iss_pk, &iss_sk),
        TER::TesSuccess
    );

    for (acct, pk, sk) in [(lp, &lp_pk, &lp_sk), (trader, &trader_pk, &trader_sk)] {
        let mut auth = base_tx(TransactionType::MPTokenAuthorize, acct, 1, 10, 0);
        auth.set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192(mpt_id))
            .unwrap();
        assert_eq!(
            sign_and_apply(&mut view, &mut auth, pk, sk),
            TER::TesSuccess
        );
    }

    let mut fund = base_tx(TransactionType::Payment, issuer, 2, 10, 0);
    fund.set_account(sf::DESTINATION, lp).unwrap();
    fund.set_amount(sf::AMOUNT, STAmount::mpt(100_000, false, mpt_id).unwrap())
        .unwrap();
    assert_eq!(
        sign_and_apply(&mut view, &mut fund, &iss_pk, &iss_sk),
        TER::TesSuccess
    );

    // Create XRP/MPT AMM pool: 100_000_000 drops and 100_000 MPT.
    let mut amm_create = base_tx(TransactionType::AMMCreate, lp, 2, 2_000_000, 0);
    amm_create
        .set_amount(sf::AMOUNT, STAmount::xrp(100_000_000).unwrap())
        .unwrap();
    amm_create
        .set_amount(sf::AMOUNT2, STAmount::mpt(100_000, false, mpt_id).unwrap())
        .unwrap();
    amm_create.set_u16(sf::TRADING_FEE, 0).unwrap();
    assert_eq!(
        sign_and_apply(&mut view, &mut amm_create, &lp_pk, &lp_sk),
        TER::TesSuccess
    );

    let amm_key = Keylet::amm(&xrpl_codec::Issue::Xrp, &xrpl_codec::Issue::Mpt { mpt_id });
    let amm_sle_before = view.read(&amm_key).unwrap().unwrap();
    let amm_acct = amm_sle_before.get_account(&sf::ACCOUNT).unwrap();
    assert_eq!(mpt_balance(&view, &amm_acct, &mpt_id), 100_000);

    // Trader buys 1_000 MPT using XRP via Payment through the XRP/MPT AMM pool.
    let mut buy_mpt = base_tx(TransactionType::Payment, trader, 2, 10, 0);
    buy_mpt.set_account(sf::DESTINATION, trader).unwrap();
    buy_mpt
        .set_amount(sf::AMOUNT, STAmount::mpt(1_000, false, mpt_id).unwrap())
        .unwrap();
    buy_mpt
        .set_amount(sf::SEND_MAX, STAmount::xrp(5_000_000).unwrap())
        .unwrap();
    assert_eq!(
        sign_and_apply(&mut view, &mut buy_mpt, &trader_pk, &trader_sk),
        TER::TesSuccess
    );
    assert_eq!(mpt_balance(&view, &trader, &mpt_id), 1_000);
    assert_eq!(mpt_balance(&view, &amm_acct, &mpt_id), 99_000);
    assert_eq!(view.read(&amm_key).unwrap().unwrap(), amm_sle_before);

    // Trader swaps MPT -> XRP via OfferCreate (exact buy of 100_000 drops, capped at 500 MPT).
    // AMM spot price is ~1_020 drops/MPT, so AMM delivers 100_000 drops for 99 MPT!
    let xrp_before = xrp_balance(&view, &trader);
    let mut buy_xrp = base_tx(TransactionType::OfferCreate, trader, 3, 10, 0);
    buy_xrp
        .set_amount(sf::TAKER_GETS, STAmount::mpt(500, false, mpt_id).unwrap())
        .unwrap();
    buy_xrp
        .set_amount(sf::TAKER_PAYS, STAmount::xrp(100_000).unwrap())
        .unwrap();
    assert_eq!(
        sign_and_apply(&mut view, &mut buy_xrp, &trader_pk, &trader_sk),
        TER::TesSuccess
    );
    assert_eq!(mpt_balance(&view, &trader, &mpt_id), 901);
    assert_eq!(xrp_balance(&view, &trader), xrp_before + 100_000 - 10);
    assert_eq!(mpt_balance(&view, &amm_acct, &mpt_id), 99_099);
    assert_eq!(view.read(&amm_key).unwrap().unwrap(), amm_sle_before);

    // Trader also swaps ALL 400 MPT for >= 50_000 drops via `tfSell` OfferCreate!
    let xrp_before_sell = xrp_balance(&view, &trader);
    let mut sell_mpt = base_tx(TransactionType::OfferCreate, trader, 4, 10, TF_SELL);
    sell_mpt
        .set_amount(sf::TAKER_GETS, STAmount::mpt(400, false, mpt_id).unwrap())
        .unwrap();
    sell_mpt
        .set_amount(sf::TAKER_PAYS, STAmount::xrp(50_000).unwrap())
        .unwrap();
    assert_eq!(
        sign_and_apply(&mut view, &mut sell_mpt, &trader_pk, &trader_sk),
        TER::TesSuccess
    );
    assert_eq!(mpt_balance(&view, &trader, &mpt_id), 501);
    assert!(xrp_balance(&view, &trader) > xrp_before_sell + 50_000);
    assert_eq!(mpt_balance(&view, &amm_acct, &mpt_id), 99_499);
    assert_eq!(view.read(&amm_key).unwrap().unwrap(), amm_sle_before);
}

#[test]
fn set_fee_refreshes_open_view_fee_cache_and_root_helpers_exported() {
    let rules = Rules::mainnet_defaults();
    let (pk1, sk1, acct1) = keypair(40, KeyType::Secp256k1);
    let (_, _, acct2) = keypair(41, KeyType::Secp256k1);
    let mut view = OpenView::genesis(rules, FeeSettings::default(), false);
    for acct in [acct1, acct2] {
        let sle = create_account_root(acct, 100_000_000, 1).unwrap();
        view.raw_insert(Keylet::account(&acct).key, &sle).unwrap();
    }
    view.header_mut().drops = 200_000_000;
    view.header_mut().ledger_seq = 256;
    assert!(is_flag_ledger(256));
    assert!(!is_flag_ledger(257));

    // Apply SetFee pseudo-transaction updating BaseFeeDrops to 50.
    let mut set_fee = STObject::new();
    set_fee
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::SetFee.as_u16())
        .unwrap();
    set_fee.set_u32(sf::FLAGS, 0).unwrap();
    set_fee.set_account(sf::ACCOUNT, AccountId::ZERO).unwrap();
    set_fee.set_u32(sf::SEQUENCE, 0).unwrap();
    set_fee
        .set_amount(sf::FEE, STAmount::xrp(0).unwrap())
        .unwrap();
    set_fee
        .set_amount(sf::BASE_FEE_DROPS, STAmount::xrp(50).unwrap())
        .unwrap();
    set_fee
        .set_amount(sf::RESERVE_BASE_DROPS, STAmount::xrp(1_000_000).unwrap())
        .unwrap();
    set_fee
        .set_amount(sf::RESERVE_INCREMENT_DROPS, STAmount::xrp(200_000).unwrap())
        .unwrap();
    set_fee.set_u32(sf::LEDGER_SEQUENCE, 256).unwrap();

    assert_eq!(
        apply_transaction(&mut view, set_fee, ApplyFlags::NONE)
            .unwrap()
            .ter,
        TER::TesSuccess
    );
    assert_eq!(view.fees().base_drops, 50);
    assert_eq!(view.fees().reserve_base_drops, 1_000_000);
    assert_eq!(view.fees().reserve_increment_drops, 200_000);

    // Open the next ledger inheriting `view.fees()` and verify Fee < 50 fails with `TelInsufFeeP`.
    let mut open_next = OpenView::from_maps(
        view.header().clone(),
        view.state_map().clone(),
        view.tx_map().clone(),
        view.rules().clone(),
        *view.fees(),
        true,
    );
    let mut low_fee_pay = base_tx(TransactionType::Payment, acct1, 1, 10, 0);
    low_fee_pay.set_account(sf::DESTINATION, acct2).unwrap();
    low_fee_pay
        .set_amount(sf::AMOUNT, STAmount::xrp(100_000).unwrap())
        .unwrap();
    assert_eq!(
        sign_and_apply(&mut open_next, &mut low_fee_pay, &pk1, &sk1),
        TER::TelInsufFeeP
    );

    // update_negative_unl re-exported cleanly at crate root.
    assert!(update_negative_unl(&mut view).is_ok());
}

#[test]
fn multi_path_amm_and_clob_flow_uses_multi_path_fib_iter0_on_iteration_1() {
    let (gw_pk, gw_sk, gw) = keypair(50, KeyType::Secp256k1);
    let (lp_pk, lp_sk, lp) = keypair(51, KeyType::Ed25519);
    let (mm_pk, mm_sk, mm) = keypair(52, KeyType::Secp256k1);
    let (alice_pk, alice_sk, alice) = keypair(53, KeyType::Ed25519);
    let usd = Currency::from_iso("USD").unwrap();
    let eur = Currency::from_iso("EUR").unwrap();

    let mut rules = Rules::mainnet_defaults();
    rules.enable(feature_ids::AMM);
    rules.enable(feature_ids::FIX_AM_MV1_1);
    rules.enable(feature_ids::FIX_AM_MV1_2);
    rules.enable(feature_ids::FIX_AM_MV1_3);
    let mut view = setup_ledger(
        rules,
        &[
            (gw, 100_000_000, 1),
            (lp, 500_000_000, 1),
            (mm, 500_000_000, 1),
            (alice, 500_000_000, 1),
        ],
    );

    let mut acct_set = base_tx(TransactionType::AccountSet, gw, 1, 10, 0);
    acct_set.set_u32(sf::SET_FLAG, 8).unwrap(); // asfDefaultRipple
    assert_eq!(
        sign_and_apply(&mut view, &mut acct_set, &gw_pk, &gw_sk),
        TER::TesSuccess
    );

    let h_lp = (lp_pk, lp_sk, lp);
    let h_mm = (mm_pk, mm_sk, mm);
    let h_alice = (alice_pk, alice_sk, alice);
    setup_trust_line(&mut view, &h_lp, 1, gw, eur, 100_000);
    setup_trust_line(&mut view, &h_mm, 1, gw, usd, 100_000);
    setup_trust_line(&mut view, &h_mm, 2, gw, eur, 100_000);
    setup_trust_line(&mut view, &h_alice, 1, gw, eur, 100_000);
    let (lp_pk, lp_sk, lp) = h_lp;
    let (mm_pk, mm_sk, mm) = h_mm;
    let (alice_pk, alice_sk, alice) = h_alice;

    let mut fund_lp = base_tx(TransactionType::Payment, gw, 2, 10, 0);
    fund_lp.set_account(sf::DESTINATION, lp).unwrap();
    fund_lp
        .set_amount(sf::AMOUNT, STAmount::iou(10_000, 0, eur, gw).unwrap())
        .unwrap();
    assert_eq!(
        sign_and_apply(&mut view, &mut fund_lp, &gw_pk, &gw_sk),
        TER::TesSuccess
    );

    let mut fund_mm = base_tx(TransactionType::Payment, gw, 3, 10, 0);
    fund_mm.set_account(sf::DESTINATION, mm).unwrap();
    fund_mm
        .set_amount(sf::AMOUNT, STAmount::iou(1_000, 0, eur, gw).unwrap())
        .unwrap();
    assert_eq!(
        sign_and_apply(&mut view, &mut fund_mm, &gw_pk, &gw_sk),
        TER::TesSuccess
    );
    let mut fund_mm_usd = base_tx(TransactionType::Payment, gw, 4, 10, 0);
    fund_mm_usd.set_account(sf::DESTINATION, mm).unwrap();
    fund_mm_usd
        .set_amount(sf::AMOUNT, STAmount::iou(1_000, 0, usd, gw).unwrap())
        .unwrap();
    assert_eq!(
        sign_and_apply(&mut view, &mut fund_mm_usd, &gw_pk, &gw_sk),
        TER::TesSuccess
    );

    // Strand A: XRP/EUR AMM with 100 XRP (100_000_000 drops) & 10_000 EUR, 1% trading fee (1000).
    // Spot quality = 100 EUR/XRP (1e-4 EUR/drop).
    // Multi-path Fib iter-0 quality (0.025% of pool with 1% fee) ~= 98.975 EUR/XRP.
    let mut amm_create = base_tx(TransactionType::AMMCreate, lp, 2, 2_000_000, 0);
    amm_create
        .set_amount(sf::AMOUNT, STAmount::xrp(100_000_000).unwrap())
        .unwrap();
    amm_create
        .set_amount(sf::AMOUNT2, STAmount::iou(10_000, 0, eur, gw).unwrap())
        .unwrap();
    amm_create.set_u16(sf::TRADING_FEE, 1000).unwrap();
    assert_eq!(
        sign_and_apply(&mut view, &mut amm_create, &lp_pk, &lp_sk),
        TER::TesSuccess
    );

    // Strand B (via Paths=[[USD]]): XRP -> USD -> EUR CLOB path with composite quality = 99.5 EUR/XRP
    // (strictly better than AMM Fib iter-0 ~98.975, strictly worse than AMM spot 100.0!).
    let mut ofr_xrp_usd = base_tx(TransactionType::OfferCreate, mm, 3, 10, 0);
    ofr_xrp_usd
        .set_amount(sf::TAKER_PAYS, STAmount::xrp(1_000_000).unwrap())
        .unwrap();
    ofr_xrp_usd
        .set_amount(sf::TAKER_GETS, STAmount::iou(100, 0, usd, gw).unwrap())
        .unwrap();
    assert_eq!(
        sign_and_apply(&mut view, &mut ofr_xrp_usd, &mm_pk, &mm_sk),
        TER::TesSuccess
    );

    let mut ofr_usd_eur = base_tx(TransactionType::OfferCreate, mm, 4, 10, 0);
    ofr_usd_eur
        .set_amount(sf::TAKER_PAYS, STAmount::iou(100, 0, usd, gw).unwrap())
        .unwrap();
    ofr_usd_eur
        .set_amount(sf::TAKER_GETS, STAmount::iou(995, -1, eur, gw).unwrap())
        .unwrap();
    assert_eq!(
        sign_and_apply(&mut view, &mut ofr_usd_eur, &mm_pk, &mm_sk),
        TER::TesSuccess
    );

    let eur_issue = xrpl_codec::Issue::iou(eur, gw).unwrap();
    let amm_key = Keylet::amm(&xrpl_codec::Issue::Xrp, &eur_issue);
    let amm_acct = view
        .read(&amm_key)
        .unwrap()
        .unwrap()
        .get_account(&sf::ACCOUNT)
        .unwrap();
    let amm_xrp_before = xrp_balance(&view, &amm_acct);
    let amm_eur_before = trust_balance(&view, &amm_acct, &gw, &eur);

    // Payment of 50 EUR (smaller than CLOB capacity 99.5 EUR):
    // Because multi_path is true BEFORE Iteration 1's strand_quality_upper_bound, Iteration 1
    // evaluates AMM at Fib iter-0 (~98.975 < 99.5), sorts CLOB Strand B FIRST, and fills 100%
    // via CLOB without touching the XRP/EUR AMM!
    let mut pay = base_tx(TransactionType::Payment, alice, 2, 10, 0);
    pay.set_account(sf::DESTINATION, alice).unwrap();
    pay.set_amount(sf::AMOUNT, STAmount::iou(50, 0, eur, gw).unwrap())
        .unwrap();
    pay.set_amount(sf::SEND_MAX, STAmount::xrp(2_000_000).unwrap())
        .unwrap();
    pay.set_pathset(
        sf::PATHS,
        PathSet(vec![vec![xrpl_codec::PathStep {
            account: None,
            currency: Some(usd),
            issuer: Some(gw),
            mpt_id: None,
        }]]),
    )
    .unwrap();
    assert_eq!(
        sign_and_apply(&mut view, &mut pay, &alice_pk, &alice_sk),
        TER::TesSuccess
    );
    assert_eq!(
        trust_balance(&view, &alice, &gw, &eur),
        STAmount::iou(50, 0, eur, gw).unwrap()
    );
    assert_eq!(
        xrp_balance(&view, &amm_acct),
        amm_xrp_before,
        "Iteration 1 must pick higher-quality CLOB strand over AMM Fib iter-0"
    );
    assert_eq!(trust_balance(&view, &amm_acct, &gw, &eur), amm_eur_before);
}
