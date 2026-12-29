//! Deep financial, `rippled`-parity, and stateful invariant tests for `xrpl-tx-engine`.
//!
//! Covers:
//! 1. DEX orderbook & offer crossing (`OfferCreate`, `OfferCancel`, `BookStep`, `TransferRate`,
//!    `tfPassive`, `tfImmediateOrCancel`, `tfFillOrKill`, `tfSell`, unfunded offer cleanup).
//! 2. Payment paths (`tfPartialPayment`, `DeliverMin`, `SendMax`, `lsfNoRipple`/`asfDefaultRipple`,
//!    `TransferRate` fee conservation, atomic rollback on `tecPATH_PARTIAL`/`tecPATH_DRY`).
//! 3. Newer XRPL amendments (`Batch`, `Credential*`, `PermissionedDomain*`, `Vault*`, `Loan*`).
//! 4. Adversarial zero-panic fuzzing and deterministic stateful property-based tests.

use xrpl_codec::{
    serialize_for_signing, sf, sign_transaction, Currency, Issue, LedgerEntryType, STAmount,
    STArray, STNumber, STObject, TransactionType, K_MAX_NATIVE_N,
};
use xrpl_crypto::{AccountId, Hash256, HashPrefix, KeyType, PublicKey, SecretKey, Seed};
use xrpl_tx_engine::amendments::{feature_ids, Rules};
use xrpl_tx_engine::fees::FeeSettings;
use xrpl_tx_engine::flags::{
    ApplyFlags, ASF_DEFAULT_RIPPLE, LSF_DEFAULT_RIPPLE, TF_ALL_OR_NOTHING, TF_CLEAR_NO_RIPPLE,
    TF_FILL_OR_KILL, TF_FULLY_CANONICAL_SIG, TF_IMMEDIATE_OR_CANCEL, TF_INDEPENDENT,
    TF_INNER_BATCH_TXN, TF_LIMIT_QUALITY, TF_ONLY_ONE, TF_PARTIAL_PAYMENT, TF_PASSIVE, TF_SELL,
    TF_SET_NO_RIPPLE, TF_UNTIL_FAILURE,
};
use xrpl_tx_engine::helpers::{create_account_root, read_account};
use xrpl_tx_engine::keylet::Keylet;
use xrpl_tx_engine::ter::TER;
use xrpl_tx_engine::tx::TransactionEngine;
use xrpl_tx_engine::view::{ApplyResult, OpenView, ReadView};

// ============================================================================
// Deterministic PRNG & Test Harness
// ============================================================================

#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed ^ 0x9E37_79B9_7F4A_7C15)
    }
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn range(&mut self, lo: u64, hi: u64) -> u64 {
        if hi <= lo {
            return lo;
        }
        lo + (self.next_u64() % (hi - lo))
    }
    fn bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }
}

#[derive(Clone)]
struct Actor {
    pk: PublicKey,
    sk: SecretKey,
    id: AccountId,
}

impl Actor {
    fn from_passphrase(name: &str) -> Self {
        let seed = Seed::from_passphrase(name);
        let (apk, ask) = seed.derive_account_keypair(KeyType::Secp256k1).unwrap();
        Self {
            id: apk.0.account_id(),
            pk: apk.0,
            sk: ask.as_secret_key().clone(),
        }
    }
}

const BASE_FEE: u64 = 10;

fn all_rules() -> Rules {
    let mut r = Rules::mainnet_defaults();
    for id in [
        feature_ids::BATCH_V1_1,
        feature_ids::FIX_BATCH_V1_2,
        feature_ids::CREDENTIALS,
        feature_ids::PERMISSIONED_DOMAINS,
        feature_ids::PERMISSIONED_DEX,
        feature_ids::MP_TOKENS_V1,
        feature_ids::MP_TOKENS_V2,
        feature_ids::SINGLE_ASSET_VAULT,
        feature_ids::LENDING_PROTOCOL,
        feature_ids::LENDING_PROTOCOL_V1_1,
        feature_ids::LENDING_PROTOCOL_V1_2,
        feature_ids::FIX_CLEANUP3_1_3,
        feature_ids::FIX_CLEANUP3_2_0,
        feature_ids::FIX_CLEANUP3_3_0,
        feature_ids::FIX_CLEANUP3_4_0,
        feature_ids::FIX_CLEANUP3_5_0,
        feature_ids::FIX_FILL_OR_KILL,
        feature_ids::FIX_REDUCED_OFFERS_V2,
        feature_ids::FIX_RM_SMALL_INCREASED_Q_OFFERS,
        feature_ids::TICK_SIZE,
    ] {
        r.enable(id);
    }
    r
}

struct LedgerHarness {
    engine: TransactionEngine,
    view: OpenView,
    tracked_accounts: Vec<AccountId>,
    total_xrp: u64,
    total_fees_burned: u64,
}

impl LedgerHarness {
    fn new(rules: Rules) -> Self {
        let view = OpenView::genesis(rules, FeeSettings::default(), false);
        Self {
            engine: TransactionEngine::new(),
            view,
            tracked_accounts: Vec::new(),
            total_xrp: 0,
            total_fees_burned: 0,
        }
    }

    fn fund_account(&mut self, id: AccountId, drops: u64, flags: u32) {
        let mut sle = create_account_root(id, drops, 1).unwrap();
        if flags != 0 {
            sle.set_u32(sf::FLAGS, flags).unwrap();
        }
        self.view
            .raw_insert(Keylet::account(&id).key, &sle)
            .unwrap();
        self.tracked_accounts.push(id);
        self.total_xrp += drops;
    }

    fn track_pseudo(&mut self, id: AccountId) {
        if !self.tracked_accounts.contains(&id) {
            self.tracked_accounts.push(id);
        }
    }

    fn seq(&self, id: &AccountId) -> u32 {
        read_account(&self.view, id)
            .unwrap()
            .unwrap()
            .get_u32(&sf::SEQUENCE)
            .unwrap()
    }

    fn xrp_balance(&self, id: &AccountId) -> u64 {
        match read_account(&self.view, id)
            .unwrap()
            .and_then(|s| s.get_amount(&sf::BALANCE))
        {
            Some(STAmount::Xrp {
                drops,
                negative: false,
            }) => drops,
            _ => 0,
        }
    }

    fn owner_count(&self, id: &AccountId) -> u32 {
        read_account(&self.view, id)
            .unwrap()
            .unwrap()
            .get_u32(&sf::OWNER_COUNT)
            .unwrap_or(0)
    }

    fn iou_balance(&self, holder: &AccountId, issuer: &AccountId, currency: Currency) -> STAmount {
        let k = Keylet::ripple_state(holder, issuer, &currency);
        let Some(sle) = self.view.read(&k).unwrap() else {
            return STAmount::zero_iou(currency, *issuer).unwrap();
        };
        let bal = sle
            .get_amount(&sf::BALANCE)
            .unwrap_or_else(|| STAmount::zero_iou(currency, *issuer).unwrap());
        let signed = if holder < issuer { bal } else { bal.neg() };
        STAmount::Iou {
            value: match signed {
                STAmount::Iou { value, .. } => value,
                _ => unreachable!(),
            },
            currency,
            issuer: *issuer,
        }
    }

    fn sign_and_apply(&mut self, actor: &Actor, mut tx: STObject) -> ApplyResult {
        if !tx.contains(&sf::ACCOUNT) {
            tx.set_account(sf::ACCOUNT, actor.id).unwrap();
        }
        if !tx.contains(&sf::SEQUENCE) {
            tx.set_u32(sf::SEQUENCE, self.seq(&actor.id)).unwrap();
        }
        if !tx.contains(&sf::FEE) {
            tx.set_amount(sf::FEE, STAmount::xrp(BASE_FEE).unwrap())
                .unwrap();
        }
        sign_transaction(&mut tx, &actor.pk, &actor.sk).unwrap();
        self.apply_signed(tx, ApplyFlags::NONE)
    }

    fn apply_signed(&mut self, tx: STObject, flags: ApplyFlags) -> ApplyResult {
        let pre_state = self.view.state_map().root_hash();
        let pre_txs = self.view.tx_map().root_hash();
        let pre_drops = self.view.header().drops;

        // Verify probe() never mutates state.
        let probe_res = self.engine.probe(&mut self.view, &tx, flags).unwrap();
        assert_eq!(
            self.view.state_map().root_hash(),
            pre_state,
            "probe mutated state_map"
        );
        assert_eq!(
            self.view.tx_map().root_hash(),
            pre_txs,
            "probe mutated tx_map"
        );
        assert_eq!(
            self.view.header().drops,
            pre_drops,
            "probe mutated header drops"
        );

        let res = self.engine.apply(&mut self.view, &tx, flags).unwrap();
        assert_eq!(probe_res.ter, res.ter, "probe/apply TER mismatch");
        assert_eq!(
            probe_res.applied, res.applied,
            "probe/apply applied mismatch"
        );

        if !res.applied {
            // Strict atomic rollback check on every non-applied tx.
            assert_eq!(
                self.view.state_map().root_hash(),
                pre_state,
                "unapplied tx ({:?}) mutated state_map!",
                res.ter
            );
            assert_eq!(
                self.view.tx_map().root_hash(),
                pre_txs,
                "unapplied tx ({:?}) mutated tx_map!",
                res.ter
            );
            assert_eq!(
                self.view.header().drops,
                pre_drops,
                "unapplied tx ({:?}) mutated drops!",
                res.ter
            );
        } else {
            let fee_burned = pre_drops.saturating_sub(self.view.header().drops);
            self.total_fees_burned += fee_burned;
        }

        self.assert_global_invariants();
        res
    }

    fn assert_global_invariants(&self) {
        let mut sum_xrp: u64 = 0;
        for acct in &self.tracked_accounts {
            if let Some(sle) = read_account(&self.view, acct).unwrap() {
                match sle.get_amount(&sf::BALANCE) {
                    Some(STAmount::Xrp { drops, negative }) => {
                        assert!(!negative, "negative XRP balance on {acct:?}");
                        assert!(drops <= K_MAX_NATIVE_N, "XRP balance > max on {acct:?}");
                        sum_xrp = sum_xrp.checked_add(drops).expect("XRP sum overflow");
                    }
                    other => panic!("non-XRP AccountRoot balance on {acct:?}: {other:?}"),
                }
            }
        }
        assert_eq!(
            sum_xrp,
            self.total_xrp - self.total_fees_burned,
            "XRP conservation violated! sum_xrp={sum_xrp}, expected={}",
            self.total_xrp - self.total_fees_burned
        );
    }
}

fn make_trust_set(issuer: AccountId, currency: Currency, limit: u64, flags: u32) -> STObject {
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::TrustSet.as_u16())
        .unwrap();
    tx.set_u32(sf::FLAGS, flags | TF_FULLY_CANONICAL_SIG)
        .unwrap();
    tx.set_amount(
        sf::LIMIT_AMOUNT,
        STAmount::iou_from_u64(limit, 0, false, currency, issuer).unwrap(),
    )
    .unwrap();
    tx
}

fn make_payment(dst: AccountId, amount: STAmount, flags: u32) -> STObject {
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
        .unwrap();
    tx.set_u32(sf::FLAGS, flags | TF_FULLY_CANONICAL_SIG)
        .unwrap();
    tx.set_account(sf::DESTINATION, dst).unwrap();
    tx.set_amount(sf::AMOUNT, amount).unwrap();
    tx
}

fn make_offer_create(taker_gets: STAmount, taker_pays: STAmount, flags: u32) -> STObject {
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCreate.as_u16())
        .unwrap();
    tx.set_u32(sf::FLAGS, flags | TF_FULLY_CANONICAL_SIG)
        .unwrap();
    tx.set_amount(sf::TAKER_GETS, taker_gets).unwrap();
    tx.set_amount(sf::TAKER_PAYS, taker_pays).unwrap();
    tx
}

fn make_offer_cancel(offer_seq: u32) -> STObject {
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCancel.as_u16())
        .unwrap();
    tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
    tx.set_u32(sf::OFFER_SEQUENCE, offer_seq).unwrap();
    tx
}

fn set_transfer_rate(h: &mut LedgerHarness, gw: &Actor, rate: u32) {
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
        .unwrap();
    tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
    tx.set_u32(sf::TRANSFER_RATE, rate).unwrap();
    let res = h.sign_and_apply(gw, tx);
    assert_eq!(res.ter, TER::TesSuccess);
}

// ============================================================================
// 1. DEX Orderbook & Offer Crossing Tests
// ============================================================================

/// Parity test matching `XRPLF/rippled` `OfferCreate.cpp:466-467,546-551,850-853`:
/// `sendMax` is unconditionally capped at `in_start_balance` even when `tfFillOrKill | tfSell`
/// are both set. If Alice holds 50 USD and submits `OfferCreate(TakerGets=100 USD, TakerPays=100 XRP,
/// tfFillOrKill | tfSell)` against Bob's 50 USD -> 50 XRP offer, `sendMax` caps to 50 USD,
/// crosses completely (`tesSUCCESS`), and leaves no open offer. Conversely, when book liquidity
/// cannot fill the capped `sendMax`, `tfFillOrKill | tfSell` returns `tecKILLED`.
#[test]
fn offer_fok_sell_underfunded_matches_rippled_balance_cap() {
    let mut h = LedgerHarness::new(all_rules());
    let gw = Actor::from_passphrase("fok_sell_gw");
    let alice = Actor::from_passphrase("fok_sell_alice");
    let bob = Actor::from_passphrase("fok_sell_bob");
    let usd = Currency::from_iso("USD").unwrap();

    h.fund_account(gw.id, 100_000_000, LSF_DEFAULT_RIPPLE);
    h.fund_account(alice.id, 100_000_000, 0);
    h.fund_account(bob.id, 200_000_000, 0);

    // Trustlines
    assert_eq!(
        h.sign_and_apply(&alice, make_trust_set(gw.id, usd, 1000, 0))
            .ter,
        TER::TesSuccess
    );
    assert_eq!(
        h.sign_and_apply(&bob, make_trust_set(gw.id, usd, 1000, 0))
            .ter,
        TER::TesSuccess
    );

    // Fund Alice with ONLY 50 USD.
    assert_eq!(
        h.sign_and_apply(
            &gw,
            make_payment(alice.id, STAmount::iou(50, 0, usd, gw.id).unwrap(), 0)
        )
        .ter,
        TER::TesSuccess
    );

    // Bob offers to buy 50 USD for 50 XRP (TakerGets=50 XRP, TakerPays=50 USD).
    assert_eq!(
        h.sign_and_apply(
            &bob,
            make_offer_create(
                STAmount::xrp(50_000_000).unwrap(),
                STAmount::iou(50, 0, usd, gw.id).unwrap(),
                0
            )
        )
        .ter,
        TER::TesSuccess
    );
    let bob_xrp_before = h.xrp_balance(&bob.id);
    let alice_xrp_before = h.xrp_balance(&alice.id);

    // Alice submits FOK | Sell for 100 USD -> 100 XRP while only holding 50 USD.
    // Per rippled OfferCreate.cpp:466-467, sendMax caps to 50 USD and fills completely.
    let res = h.sign_and_apply(
        &alice,
        make_offer_create(
            STAmount::iou(100, 0, usd, gw.id).unwrap(),
            STAmount::xrp(100_000_000).unwrap(),
            TF_FILL_OR_KILL | TF_SELL,
        ),
    );
    assert_eq!(
        res.ter,
        TER::TesSuccess,
        "rippled caps sendMax to available balance (50 USD) and crosses cleanly"
    );
    assert_eq!(
        h.iou_balance(&alice.id, &gw.id, usd),
        STAmount::zero_iou(usd, gw.id).unwrap()
    );
    assert_eq!(
        h.iou_balance(&bob.id, &gw.id, usd),
        STAmount::iou(50, 0, usd, gw.id).unwrap()
    );
    assert_eq!(h.xrp_balance(&bob.id), bob_xrp_before - 50_000_000);
    assert_eq!(
        h.xrp_balance(&alice.id),
        alice_xrp_before + 50_000_000 - BASE_FEE
    );

    // Now give Alice 100 USD while Bob only offers 50 XRP -> 50 USD: book cannot fill
    // Alice's 100 USD FOK|Sell, so it MUST return TecKilled with zero funds transferred.
    assert_eq!(
        h.sign_and_apply(
            &gw,
            make_payment(alice.id, STAmount::iou(100, 0, usd, gw.id).unwrap(), 0)
        )
        .ter,
        TER::TesSuccess
    );
    assert_eq!(
        h.sign_and_apply(
            &bob,
            make_offer_create(
                STAmount::xrp(50_000_000).unwrap(),
                STAmount::iou(50, 0, usd, gw.id).unwrap(),
                0
            )
        )
        .ter,
        TER::TesSuccess
    );
    let killed = h.sign_and_apply(
        &alice,
        make_offer_create(
            STAmount::iou(100, 0, usd, gw.id).unwrap(),
            STAmount::xrp(100_000_000).unwrap(),
            TF_FILL_OR_KILL | TF_SELL,
        ),
    );
    assert_eq!(killed.ter, TER::TecKilled);

    // Add a second 50 XRP -> 50 USD offer from Bob so Alice's 100 USD FOK|Sell succeeds!
    assert_eq!(
        h.sign_and_apply(
            &bob,
            make_offer_create(
                STAmount::xrp(50_000_000).unwrap(),
                STAmount::iou(50, 0, usd, gw.id).unwrap(),
                0
            )
        )
        .ter,
        TER::TesSuccess
    );
    let res_ok = h.sign_and_apply(
        &alice,
        make_offer_create(
            STAmount::iou(100, 0, usd, gw.id).unwrap(),
            STAmount::xrp(100_000_000).unwrap(),
            TF_FILL_OR_KILL | TF_SELL,
        ),
    );
    assert_eq!(res_ok.ter, TER::TesSuccess);
    assert_eq!(
        h.iou_balance(&alice.id, &gw.id, usd),
        STAmount::zero_iou(usd, gw.id).unwrap()
    );
    assert_eq!(
        h.iou_balance(&bob.id, &gw.id, usd),
        STAmount::iou(150, 0, usd, gw.id).unwrap()
    );
    assert_eq!(h.owner_count(&bob.id), 1); // only trustline remains; all offers consumed
}

/// Multi-offer crossing with TransferRate, tfPassive, tfImmediateOrCancel, tfFillOrKill,
/// tfSell, and exact IOU + XRP conservation.
#[test]
fn dex_multi_offer_crossing_iou_xrp_conservation() {
    let mut h = LedgerHarness::new(all_rules());
    let gw = Actor::from_passphrase("dex_gw");
    let makers: Vec<Actor> = (0..3)
        .map(|i| Actor::from_passphrase(&format!("dex_maker_{i}")))
        .collect();
    let taker = Actor::from_passphrase("dex_taker");
    let usd = Currency::from_iso("USD").unwrap();

    h.fund_account(gw.id, 100_000_000, LSF_DEFAULT_RIPPLE);
    set_transfer_rate(&mut h, &gw, 1_005_000_000); // 0.5% transfer fee

    for a in makers.iter().chain(std::iter::once(&taker)) {
        h.fund_account(a.id, 200_000_000, 0);
        assert_eq!(
            h.sign_and_apply(a, make_trust_set(gw.id, usd, 10_000, 0))
                .ter,
            TER::TesSuccess
        );
    }

    // Issue 500 USD to each maker (total 1500 USD issued).
    let mut total_usd_issued = STAmount::zero_iou(usd, gw.id).unwrap();
    for m in &makers {
        let amt = STAmount::iou(500, 0, usd, gw.id).unwrap();
        assert_eq!(
            h.sign_and_apply(&gw, make_payment(m.id, amt, 0)).ter,
            TER::TesSuccess
        );
        total_usd_issued = total_usd_issued.add(&amt).unwrap();
    }

    // Makers place 3 offers selling USD for XRP at 1.0, 1.1, 1.2 XRP/USD:
    // TakerGets = 100 USD, TakerPays = {100, 110, 120} XRP.
    for (i, m) in makers.iter().enumerate() {
        let xrp_pays = STAmount::xrp((100 + i as u64 * 10) * 1_000_000).unwrap();
        let usd_gets = STAmount::iou(100, 0, usd, gw.id).unwrap();
        assert_eq!(
            h.sign_and_apply(m, make_offer_create(usd_gets, xrp_pays, 0))
                .ter,
            TER::TesSuccess
        );
        assert_eq!(h.owner_count(&m.id), 2); // trustline + offer
    }

    // 1. tfPassive at exact matching quality (100 XRP -> 100 USD) MUST NOT cross maker[0]!
    let passive_seq = h.seq(&taker.id);
    assert_eq!(
        h.sign_and_apply(
            &taker,
            make_offer_create(
                STAmount::xrp(100_000_000).unwrap(),
                STAmount::iou(100, 0, usd, gw.id).unwrap(),
                TF_PASSIVE
            )
        )
        .ter,
        TER::TesSuccess
    );
    assert_eq!(
        h.iou_balance(&taker.id, &gw.id, usd),
        STAmount::zero_iou(usd, gw.id).unwrap(),
        "tfPassive crossed an equal-quality offer!"
    );
    assert_eq!(h.owner_count(&taker.id), 2); // trustline + passive offer
    assert_eq!(
        h.sign_and_apply(&taker, make_offer_cancel(passive_seq)).ter,
        TER::TesSuccess
    );
    assert_eq!(h.owner_count(&taker.id), 1);

    // 2. tfImmediateOrCancel with quality too poor (50 XRP for 100 USD) -> TecKilled.
    assert_eq!(
        h.sign_and_apply(
            &taker,
            make_offer_create(
                STAmount::xrp(50_000_000).unwrap(),
                STAmount::iou(100, 0, usd, gw.id).unwrap(),
                TF_IMMEDIATE_OR_CANCEL
            )
        )
        .ter,
        TER::TecKilled
    );
    assert_eq!(h.owner_count(&taker.id), 1);

    // 3. Cross across maker[0] (100 USD @ 1.0) and partially into maker[1] (50 USD @ 1.1)
    //    using tfImmediateOrCancel: TakerGets = 155 XRP, TakerPays = 200 USD (willing up to 1.15? No, 155/200=0.775 is worse; use 230 XRP for 200 USD = 1.15 XRP/USD).
    let res_ioc = h.sign_and_apply(
        &taker,
        make_offer_create(
            STAmount::xrp(165_000_000).unwrap(),
            STAmount::iou(150, 0, usd, gw.id).unwrap(),
            TF_IMMEDIATE_OR_CANCEL,
        ),
    );
    assert_eq!(res_ioc.ter, TER::TesSuccess);
    // Maker[0]'s offer fully consumed (owner_count back to 1), Maker[1] partially consumed (owner_count still 2).
    assert_eq!(h.owner_count(&makers[0].id), 1);
    assert_eq!(h.owner_count(&makers[1].id), 2);
    assert_eq!(h.owner_count(&taker.id), 1); // IoC leaves no remainder on book

    // Verify IOU conservation: sum of all non-issuer balances <= total_usd_issued,
    // and the difference is strictly positive (0.5% transfer fee burned back to gateway!).
    let mut sum_usd = STAmount::zero_iou(usd, gw.id).unwrap();
    for a in makers.iter().chain(std::iter::once(&taker)) {
        sum_usd = sum_usd.add(&h.iou_balance(&a.id, &gw.id, usd)).unwrap();
    }
    assert!(
        sum_usd < total_usd_issued,
        "TransferRate fee should reduce circulating IOU supply (sum={sum_usd:?}, issued={total_usd_issued:?})"
    );
    // Taker received 150 USD; makers paid 150 * 1.005 = 150.75 USD, so circulating dropped by 0.75 USD!
    assert_eq!(
        h.iou_balance(&taker.id, &gw.id, usd),
        STAmount::iou(150, 0, usd, gw.id).unwrap()
    );
    let burned = total_usd_issued.sub(&sum_usd).unwrap();
    assert_eq!(burned, STAmount::iou(75, -2, usd, gw.id).unwrap());
}

/// Deterministic stateful property-based test over multi-party DEX orderbook operations.
#[test]
fn prop_stateful_dex_orderbook_invariants() {
    let usd = Currency::from_iso("USD").unwrap();
    for seed in 0u64..12 {
        let mut rng = Rng::new(0xDEADBEEF_u64.wrapping_add(seed * 7919));
        let mut h = LedgerHarness::new(all_rules());
        let gw = Actor::from_passphrase(&format!("prop_dex_gw_{seed}"));
        let traders: Vec<Actor> = (0..4)
            .map(|i| Actor::from_passphrase(&format!("prop_dex_t_{seed}_{i}")))
            .collect();

        h.fund_account(gw.id, 100_000_000, LSF_DEFAULT_RIPPLE);
        // Vary TransferRate across seeds: 0 (no fee), 1.002, 1.05, 1.5
        let rate = match seed % 4 {
            0 => 0,
            1 => 1_002_000_000,
            2 => 1_050_000_000,
            _ => 1_500_000_000,
        };
        if rate != 0 {
            set_transfer_rate(&mut h, &gw, rate);
        }

        let mut total_issued = STAmount::zero_iou(usd, gw.id).unwrap();
        for t in &traders {
            h.fund_account(t.id, 200_000_000, 0);
            assert_eq!(
                h.sign_and_apply(t, make_trust_set(gw.id, usd, 1_000_000, 0))
                    .ter,
                TER::TesSuccess
            );
            let amt = STAmount::iou(rng.range(100, 500) as i128, 0, usd, gw.id).unwrap();
            assert_eq!(
                h.sign_and_apply(&gw, make_payment(t.id, amt, 0)).ter,
                TER::TesSuccess
            );
            total_issued = total_issued.add(&amt).unwrap();
        }

        let mut placed_seqs: Vec<(usize, u32)> = Vec::new();
        for _step in 0..45 {
            let who_idx = rng.range(0, traders.len() as u64) as usize;
            let actor = &traders[who_idx];
            let action = rng.range(0, 10);

            if action < 7 {
                // OfferCreate
                let sell_usd = rng.bool();
                let usd_amt = STAmount::iou(rng.range(1, 80) as i128, 0, usd, gw.id).unwrap();
                let xrp_amt = STAmount::xrp(rng.range(1, 80) * 1_000_000).unwrap();
                let (gets, pays) = if sell_usd {
                    (usd_amt, xrp_amt)
                } else {
                    (xrp_amt, usd_amt)
                };
                let mut flags = 0u32;
                if rng.bool() {
                    flags |= TF_PASSIVE;
                }
                if rng.bool() {
                    flags |= TF_SELL;
                }
                match rng.range(0, 4) {
                    0 => flags |= TF_IMMEDIATE_OR_CANCEL,
                    1 => flags |= TF_FILL_OR_KILL,
                    _ => {}
                }
                let seq = h.seq(&actor.id);
                let res = h.sign_and_apply(actor, make_offer_create(gets, pays, flags));
                if res.ter.is_tes_success() {
                    placed_seqs.push((who_idx, seq));
                }
            } else if action < 9 && !placed_seqs.is_empty() {
                // OfferCancel
                let idx = rng.range(0, placed_seqs.len() as u64) as usize;
                let (owner_idx, oseq) = placed_seqs.swap_remove(idx);
                let _ = h.sign_and_apply(&traders[owner_idx], make_offer_cancel(oseq));
            } else {
                // Direct XRP payment between traders
                let dst_idx = (who_idx + 1) % traders.len();
                let amt = STAmount::xrp(rng.range(1, 5) * 1_000_000).unwrap();
                let _ = h.sign_and_apply(actor, make_payment(traders[dst_idx].id, amt, 0));
            }

            // Invariant: circulating IOU supply MUST NEVER exceed total_issued!
            let mut sum_usd = STAmount::zero_iou(usd, gw.id).unwrap();
            for t in &traders {
                let bal = h.iou_balance(&t.id, &gw.id, usd);
                assert!(!bal.is_negative(), "negative IOU balance on trader");
                sum_usd = sum_usd.add(&bal).unwrap();
            }
            assert!(
                sum_usd <= total_issued,
                "IOU created out of thin air! sum={sum_usd:?} > issued={total_issued:?}"
            );
        }
    }
}

// ============================================================================
// 2. Payment Paths, Rippling, DeliverMin & Atomic Rollback Tests
// ============================================================================

#[test]
fn payment_paths_rippling_deliver_min_transfer_rate_and_rollback() {
    let mut h = LedgerHarness::new(all_rules());
    let gw = Actor::from_passphrase("pay_gw");
    let alice = Actor::from_passphrase("pay_alice");
    let bob = Actor::from_passphrase("pay_bob");
    let usd = Currency::from_iso("USD").unwrap();

    // Start gw WITHOUT DefaultRipple so trustlines default to NoRipple on gw's side!
    h.fund_account(gw.id, 100_000_000, 0);
    h.fund_account(alice.id, 100_000_000, 0);
    h.fund_account(bob.id, 100_000_000, 0);

    // Alice & Bob trust GW with tfSetNoRipple cleared on their side, but GW has NoRipple!
    assert_eq!(
        h.sign_and_apply(&alice, make_trust_set(gw.id, usd, 1000, TF_CLEAR_NO_RIPPLE))
            .ter,
        TER::TesSuccess
    );
    assert_eq!(
        h.sign_and_apply(&bob, make_trust_set(gw.id, usd, 1000, TF_CLEAR_NO_RIPPLE))
            .ter,
        TER::TesSuccess
    );
    // GW explicitly sets NoRipple on both lines.
    assert_eq!(
        h.sign_and_apply(&gw, make_trust_set(alice.id, usd, 0, TF_SET_NO_RIPPLE))
            .ter,
        TER::TesSuccess
    );
    assert_eq!(
        h.sign_and_apply(&gw, make_trust_set(bob.id, usd, 0, TF_SET_NO_RIPPLE))
            .ter,
        TER::TesSuccess
    );
    // GW issues 100 USD to Alice.
    assert_eq!(
        h.sign_and_apply(
            &gw,
            make_payment(alice.id, STAmount::iou(100, 0, usd, gw.id).unwrap(), 0)
        )
        .ter,
        TER::TesSuccess
    );

    // 1. Alice tries to pay Bob 50 USD through GW while GW has NoRipple on both lines -> MUST fail!
    let res_nr = h.sign_and_apply(
        &alice,
        make_payment(bob.id, STAmount::iou(50, 0, usd, gw.id).unwrap(), 0),
    );
    assert!(
        matches!(res_nr.ter, TER::TecPathDry | TER::TecPathPartial),
        "expected path failure under lsfNoRipple, got {:?}",
        res_nr.ter
    );
    assert_eq!(
        h.iou_balance(&alice.id, &gw.id, usd),
        STAmount::iou(100, 0, usd, gw.id).unwrap()
    );
    assert_eq!(
        h.iou_balance(&bob.id, &gw.id, usd),
        STAmount::zero_iou(usd, gw.id).unwrap()
    );

    // Enable DefaultRipple on GW and clear NoRipple on both lines, plus set 1% TransferRate.
    let mut acct_set = STObject::new();
    acct_set
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
        .unwrap();
    acct_set.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
    acct_set.set_u32(sf::SET_FLAG, ASF_DEFAULT_RIPPLE).unwrap();
    acct_set.set_u32(sf::TRANSFER_RATE, 1_010_000_000).unwrap();
    assert_eq!(h.sign_and_apply(&gw, acct_set).ter, TER::TesSuccess);
    assert_eq!(
        h.sign_and_apply(&gw, make_trust_set(alice.id, usd, 0, TF_CLEAR_NO_RIPPLE))
            .ter,
        TER::TesSuccess
    );
    assert_eq!(
        h.sign_and_apply(&gw, make_trust_set(bob.id, usd, 0, TF_CLEAR_NO_RIPPLE))
            .ter,
        TER::TesSuccess
    );

    // 2. Partial payment with DeliverMin ABOVE what Alice can deliver (Alice has 100 USD,
    //    1% transfer rate -> max deliverable to Bob is ~99.0099 USD; DeliverMin = 99.5 USD):
    //    MUST return TecPathPartial and ATOMICALLY ROLL BACK Alice's and Bob's IOU balances!
    let mut pay_fail = make_payment(
        bob.id,
        STAmount::iou(200, 0, usd, gw.id).unwrap(),
        TF_PARTIAL_PAYMENT,
    );
    pay_fail
        .set_amount(sf::DELIVER_MIN, STAmount::iou(995, -1, usd, gw.id).unwrap())
        .unwrap();
    pay_fail
        .set_amount(sf::SEND_MAX, STAmount::iou(100, 0, usd, gw.id).unwrap())
        .unwrap();
    let res_dmin_fail = h.sign_and_apply(&alice, pay_fail);
    assert_eq!(res_dmin_fail.ter, TER::TecPathPartial);
    assert_eq!(
        h.iou_balance(&alice.id, &gw.id, usd),
        STAmount::iou(100, 0, usd, gw.id).unwrap(),
        "DeliverMin failure leaked Alice's IOU balance!"
    );
    assert_eq!(
        h.iou_balance(&bob.id, &gw.id, usd),
        STAmount::zero_iou(usd, gw.id).unwrap(),
        "DeliverMin failure leaked Bob's IOU balance!"
    );

    // 3. Partial payment with DeliverMin = 50 USD and SendMax = 50.5 USD -> delivers exactly 50 USD!
    let mut pay_ok = make_payment(
        bob.id,
        STAmount::iou(200, 0, usd, gw.id).unwrap(),
        TF_PARTIAL_PAYMENT,
    );
    pay_ok
        .set_amount(sf::DELIVER_MIN, STAmount::iou(50, 0, usd, gw.id).unwrap())
        .unwrap();
    pay_ok
        .set_amount(sf::SEND_MAX, STAmount::iou(505, -1, usd, gw.id).unwrap())
        .unwrap();
    let res_ok = h.sign_and_apply(&alice, pay_ok);
    assert_eq!(res_ok.ter, TER::TesSuccess);
    assert_eq!(
        h.iou_balance(&alice.id, &gw.id, usd),
        STAmount::iou(495, -1, usd, gw.id).unwrap()
    );
    assert_eq!(
        h.iou_balance(&bob.id, &gw.id, usd),
        STAmount::iou(50, 0, usd, gw.id).unwrap()
    );
}

#[test]
fn prop_stateful_payment_rippling_invariants() {
    let usd = Currency::from_iso("USD").unwrap();
    for seed in 0u64..8 {
        let mut rng = Rng::new(0xCAFEBABE_u64.wrapping_add(seed * 3571));
        let mut h = LedgerHarness::new(all_rules());
        let gw = Actor::from_passphrase(&format!("ppay_gw_{seed}"));
        let users: Vec<Actor> = (0..3)
            .map(|i| Actor::from_passphrase(&format!("ppay_u_{seed}_{i}")))
            .collect();

        h.fund_account(gw.id, 100_000_000, LSF_DEFAULT_RIPPLE);
        if seed % 2 == 1 {
            set_transfer_rate(&mut h, &gw, 1_010_000_000);
        }

        let mut total_issued = STAmount::zero_iou(usd, gw.id).unwrap();
        for u in &users {
            h.fund_account(u.id, 100_000_000, 0);
            assert_eq!(
                h.sign_and_apply(u, make_trust_set(gw.id, usd, 5000, 0)).ter,
                TER::TesSuccess
            );
            let amt = STAmount::iou(rng.range(50, 300) as i128, 0, usd, gw.id).unwrap();
            assert_eq!(
                h.sign_and_apply(&gw, make_payment(u.id, amt, 0)).ter,
                TER::TesSuccess
            );
            total_issued = total_issued.add(&amt).unwrap();
        }

        for _ in 0..35 {
            let src_i = rng.range(0, users.len() as u64) as usize;
            let dst_i = (src_i + 1 + rng.range(0, (users.len() - 1) as u64) as usize) % users.len();
            let amt_val = rng.range(1, 150) as i128;
            let amt = STAmount::iou(amt_val, 0, usd, gw.id).unwrap();
            let partial = rng.bool();
            let mut flags = if partial { TF_PARTIAL_PAYMENT } else { 0 };
            if rng.bool() && partial {
                flags |= TF_LIMIT_QUALITY;
            }
            let mut tx = make_payment(users[dst_i].id, amt, flags);
            if rng.bool() {
                let sm = STAmount::iou(rng.range(1, 200) as i128, 0, usd, gw.id).unwrap();
                tx.set_amount(sf::SEND_MAX, sm).unwrap();
            }
            if partial && rng.bool() {
                let dmin =
                    STAmount::iou(rng.range(1, amt_val as u64 + 1) as i128, 0, usd, gw.id).unwrap();
                tx.set_amount(sf::DELIVER_MIN, dmin).unwrap();
            }
            let _ = h.sign_and_apply(&users[src_i], tx);

            // Circulating IOU supply never increases beyond total_issued.
            let mut sum = STAmount::zero_iou(usd, gw.id).unwrap();
            for u in &users {
                let b = h.iou_balance(&u.id, &gw.id, usd);
                assert!(!b.is_negative());
                sum = sum.add(&b).unwrap();
            }
            assert!(sum <= total_issued);
        }
    }
}

// ============================================================================
// 3. Newer XRPL Amendments: Batch, Credentials, PermissionedDomain, Vault, Loan
// ============================================================================

#[test]
fn batch_modes_xrp_conservation_and_atomic_rollback() {
    let modes = [
        (TF_ALL_OR_NOTHING, "AllOrNothing"),
        (TF_UNTIL_FAILURE, "UntilFailure"),
        (TF_ONLY_ONE, "OnlyOne"),
        (TF_INDEPENDENT, "Independent"),
    ];

    for (mode, label) in modes {
        let mut h = LedgerHarness::new(all_rules());
        let alice = Actor::from_passphrase(&format!("batch_alice_{label}"));
        let bob = Actor::from_passphrase(&format!("batch_bob_{label}"));
        let carol = Actor::from_passphrase(&format!("batch_carol_{label}"));

        h.fund_account(alice.id, 100_000_000, 0);
        h.fund_account(bob.id, 50_000_000, 0);
        h.fund_account(carol.id, 50_000_000, 0);

        let make_inner = |seq: u32, dst: AccountId, drops: u64| {
            let mut inner = STObject::new();
            inner
                .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
                .unwrap();
            inner.set_u32(sf::FLAGS, TF_INNER_BATCH_TXN).unwrap();
            inner.set_account(sf::ACCOUNT, alice.id).unwrap();
            inner.set_account(sf::DESTINATION, dst).unwrap();
            inner.set_u32(sf::SEQUENCE, seq).unwrap();
            inner
                .set_amount(sf::AMOUNT, STAmount::xrp(drops).unwrap())
                .unwrap();
            inner
                .set_amount(sf::FEE, STAmount::xrp(0).unwrap())
                .unwrap();
            inner.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();
            inner
        };

        // Inner 1: valid 5 XRP to Bob; Inner 2: unfunded 500 XRP to Carol; Inner 3: valid 3 XRP to Carol.
        let mut raw = STArray::new();
        raw.push(sf::RAW_TRANSACTION, make_inner(2, bob.id, 5_000_000))
            .unwrap();
        raw.push(sf::RAW_TRANSACTION, make_inner(3, carol.id, 500_000_000))
            .unwrap();
        raw.push(sf::RAW_TRANSACTION, make_inner(4, carol.id, 3_000_000))
            .unwrap();

        let mut batch = STObject::new();
        batch
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::Batch.as_u16())
            .unwrap();
        batch
            .set_u32(sf::FLAGS, mode | TF_FULLY_CANONICAL_SIG)
            .unwrap();
        batch
            .set_amount(sf::FEE, STAmount::xrp(100).unwrap())
            .unwrap();
        batch.set_array(sf::RAW_TRANSACTIONS, raw).unwrap();

        let res = h.sign_and_apply(&alice, batch);
        assert_eq!(res.ter, TER::TesSuccess, "outer batch failed for {label}");

        match mode {
            TF_ALL_OR_NOTHING => {
                // Inner 2 failed -> Inner 1 rolled back!
                assert_eq!(h.xrp_balance(&bob.id), 50_000_000, "{label}: bob leaked");
                assert_eq!(
                    h.xrp_balance(&carol.id),
                    50_000_000,
                    "{label}: carol leaked"
                );
            }
            TF_UNTIL_FAILURE => {
                // Inner 1 succeeded, Inner 2 failed (tecUNFUNDED_PAYMENT), Inner 3 not executed.
                assert_eq!(h.xrp_balance(&bob.id), 55_000_000, "{label}: bob mismatch");
                assert_eq!(
                    h.xrp_balance(&carol.id),
                    50_000_000,
                    "{label}: carol mismatch"
                );
            }
            TF_ONLY_ONE => {
                // Inner 1 succeeded -> stop immediately.
                assert_eq!(h.xrp_balance(&bob.id), 55_000_000, "{label}: bob mismatch");
                assert_eq!(
                    h.xrp_balance(&carol.id),
                    50_000_000,
                    "{label}: carol mismatch"
                );
            }
            TF_INDEPENDENT => {
                // Inner 1 succeeded, Inner 2 failed (tec), Inner 3 succeeded!
                assert_eq!(h.xrp_balance(&bob.id), 55_000_000, "{label}: bob mismatch");
                assert_eq!(
                    h.xrp_balance(&carol.id),
                    53_000_000,
                    "{label}: carol mismatch"
                );
            }
            _ => unreachable!(),
        }
    }
}

#[test]
fn credential_and_permissioned_domain_owner_count_invariants() {
    let mut h = LedgerHarness::new(all_rules());
    let issuer = Actor::from_passphrase("cred_issuer");
    let subject = Actor::from_passphrase("cred_subject");
    let dom_owner = Actor::from_passphrase("cred_dom_owner");

    h.fund_account(issuer.id, 100_000_000, 0);
    h.fund_account(subject.id, 100_000_000, 0);
    h.fund_account(dom_owner.id, 100_000_000, 0);

    let ctype = b"KYC_GOLD".to_vec();

    // 1. CredentialCreate -> issuer OwnerCount = 1, subject OwnerCount = 0
    let mut c_create = STObject::new();
    c_create
        .set_u16(
            sf::TRANSACTION_TYPE,
            TransactionType::CredentialCreate.as_u16(),
        )
        .unwrap();
    c_create.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
    c_create.set_account(sf::SUBJECT, subject.id).unwrap();
    c_create.set_vl(sf::CREDENTIAL_TYPE, ctype.clone()).unwrap();
    assert_eq!(h.sign_and_apply(&issuer, c_create).ter, TER::TesSuccess);
    assert_eq!(h.owner_count(&issuer.id), 1);
    assert_eq!(h.owner_count(&subject.id), 0);

    // 2. CredentialAccept -> OwnerCount transfers from issuer (0) to subject (1)
    let mut c_accept = STObject::new();
    c_accept
        .set_u16(
            sf::TRANSACTION_TYPE,
            TransactionType::CredentialAccept.as_u16(),
        )
        .unwrap();
    c_accept.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
    c_accept.set_account(sf::ISSUER, issuer.id).unwrap();
    c_accept.set_vl(sf::CREDENTIAL_TYPE, ctype.clone()).unwrap();
    assert_eq!(h.sign_and_apply(&subject, c_accept).ter, TER::TesSuccess);
    assert_eq!(h.owner_count(&issuer.id), 0);
    assert_eq!(h.owner_count(&subject.id), 1);

    // 3. PermissionedDomainSet -> dom_owner OwnerCount = 1
    let dom_seq = h.seq(&dom_owner.id);
    let mut cred_entry = STObject::new();
    cred_entry.set_account(sf::ISSUER, issuer.id).unwrap();
    cred_entry
        .set_vl(sf::CREDENTIAL_TYPE, ctype.clone())
        .unwrap();
    let mut accepted = STArray::new();
    accepted.push(sf::CREDENTIAL, cred_entry).unwrap();

    let mut pd_set = STObject::new();
    pd_set
        .set_u16(
            sf::TRANSACTION_TYPE,
            TransactionType::PermissionedDomainSet.as_u16(),
        )
        .unwrap();
    pd_set.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
    pd_set
        .set_array(sf::ACCEPTED_CREDENTIALS, accepted)
        .unwrap();
    assert_eq!(h.sign_and_apply(&dom_owner, pd_set).ter, TER::TesSuccess);
    assert_eq!(h.owner_count(&dom_owner.id), 1);
    let dom_id = Keylet::permissioned_domain(&dom_owner.id, dom_seq).key;

    // 4. PermissionedDomainDelete -> dom_owner OwnerCount = 0
    let mut pd_del = STObject::new();
    pd_del
        .set_u16(
            sf::TRANSACTION_TYPE,
            TransactionType::PermissionedDomainDelete.as_u16(),
        )
        .unwrap();
    pd_del.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
    pd_del.set_h256(sf::DOMAIN_ID, dom_id).unwrap();
    assert_eq!(h.sign_and_apply(&dom_owner, pd_del).ter, TER::TesSuccess);
    assert_eq!(h.owner_count(&dom_owner.id), 0);

    // 5. CredentialDelete -> subject OwnerCount = 0
    let mut c_del = STObject::new();
    c_del
        .set_u16(
            sf::TRANSACTION_TYPE,
            TransactionType::CredentialDelete.as_u16(),
        )
        .unwrap();
    c_del.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
    c_del.set_account(sf::ISSUER, issuer.id).unwrap();
    c_del.set_vl(sf::CREDENTIAL_TYPE, ctype).unwrap();
    assert_eq!(h.sign_and_apply(&subject, c_del).ter, TER::TesSuccess);
    assert_eq!(h.owner_count(&issuer.id), 0);
    assert_eq!(h.owner_count(&subject.id), 0);
}

#[test]
fn vault_full_lifecycle_xrp_and_owner_count_invariants() {
    let mut h = LedgerHarness::new(all_rules());
    let owner = Actor::from_passphrase("vault_owner");
    let dep1 = Actor::from_passphrase("vault_dep1");
    let dep2 = Actor::from_passphrase("vault_dep2");

    h.fund_account(owner.id, 200_000_000, 0);
    h.fund_account(dep1.id, 200_000_000, 0);
    h.fund_account(dep2.id, 200_000_000, 0);

    // 1. VaultCreate (XRP)
    let v_seq = h.seq(&owner.id);
    let vault_id = Keylet::vault(&owner.id, v_seq).key;
    let mut v_create = STObject::new();
    v_create
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::VaultCreate.as_u16())
        .unwrap();
    v_create.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
    v_create.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    assert_eq!(h.sign_and_apply(&owner, v_create).ter, TER::TesSuccess);

    let vault_sle = h
        .view
        .read(&Keylet::new(vault_id, LedgerEntryType::Vault))
        .unwrap()
        .unwrap();
    let pseudo_id = vault_sle.get_account(&sf::ACCOUNT).unwrap();
    h.track_pseudo(pseudo_id);
    assert_eq!(h.owner_count(&owner.id), 3); // vault + pseudo + owner's share MPT

    // 2. VaultDeposit by dep1 (30 XRP) and dep2 (20 XRP)
    for (dep, drops) in [(&dep1, 30_000_000u64), (&dep2, 20_000_000u64)] {
        let mut v_dep = STObject::new();
        v_dep
            .set_u16(sf::TRANSACTION_TYPE, TransactionType::VaultDeposit.as_u16())
            .unwrap();
        v_dep.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
        v_dep.set_h256(sf::VAULT_ID, vault_id).unwrap();
        v_dep
            .set_amount(sf::AMOUNT, STAmount::xrp(drops).unwrap())
            .unwrap();
        assert_eq!(h.sign_and_apply(dep, v_dep).ter, TER::TesSuccess);
        assert_eq!(h.owner_count(&dep.id), 1); // share MPT
    }
    assert_eq!(h.xrp_balance(&pseudo_id), 50_000_000);

    // 3. VaultWithdraw by dep1 (partial 10 XRP, then remaining 20 XRP) and dep2 (full 20 XRP)
    for (dep, drops) in [
        (&dep1, 10_000_000u64),
        (&dep1, 20_000_000u64),
        (&dep2, 20_000_000u64),
    ] {
        let mut v_wd = STObject::new();
        v_wd.set_u16(
            sf::TRANSACTION_TYPE,
            TransactionType::VaultWithdraw.as_u16(),
        )
        .unwrap();
        v_wd.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
        v_wd.set_h256(sf::VAULT_ID, vault_id).unwrap();
        v_wd.set_amount(sf::AMOUNT, STAmount::xrp(drops).unwrap())
            .unwrap();
        assert_eq!(h.sign_and_apply(dep, v_wd).ter, TER::TesSuccess);
    }
    assert_eq!(h.owner_count(&dep1.id), 0);
    assert_eq!(h.owner_count(&dep2.id), 0);
    assert_eq!(h.xrp_balance(&pseudo_id), 0);

    // 4. VaultDelete -> pseudo-account deleted cleanly, owner OwnerCount returns to 0!
    let mut v_del = STObject::new();
    v_del
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::VaultDelete.as_u16())
        .unwrap();
    v_del.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
    v_del.set_h256(sf::VAULT_ID, vault_id).unwrap();
    assert_eq!(h.sign_and_apply(&owner, v_del).ter, TER::TesSuccess);
    assert_eq!(h.owner_count(&owner.id), 0);
    assert!(read_account(&h.view, &pseudo_id).unwrap().is_none());
}

#[test]
fn lending_full_lifecycle_xrp_and_owner_count_invariants() {
    let mut h = LedgerHarness::new(all_rules());
    let owner = Actor::from_passphrase("lend_owner");
    let borrower = Actor::from_passphrase("lend_borrower");

    h.fund_account(owner.id, 300_000_000, 0);
    h.fund_account(borrower.id, 200_000_000, 0);

    // 1. Closed-ended XRP Vault (SubscriptionDate=100, RedemptionDate=10_000_000)
    let v_seq = h.seq(&owner.id);
    let vault_id = Keylet::vault(&owner.id, v_seq).key;
    let mut v_create = STObject::new();
    v_create
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::VaultCreate.as_u16())
        .unwrap();
    v_create.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
    v_create.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    v_create.set_u8(sf::VAULT_KIND, 1).unwrap(); // ClosedEnded
    v_create.set_u32(sf::SUBSCRIPTION_DATE, 100).unwrap();
    v_create.set_u32(sf::REDEMPTION_DATE, 10_000_000).unwrap();
    assert_eq!(h.sign_and_apply(&owner, v_create).ter, TER::TesSuccess);

    let vault_sle = h
        .view
        .read(&Keylet::new(vault_id, LedgerEntryType::Vault))
        .unwrap()
        .unwrap();
    let vault_pseudo = vault_sle.get_account(&sf::ACCOUNT).unwrap();
    h.track_pseudo(vault_pseudo);

    // Deposit 50 XRP into the vault while in subscription window (close_time = 0 <= 100).
    let mut v_dep = STObject::new();
    v_dep
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::VaultDeposit.as_u16())
        .unwrap();
    v_dep.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
    v_dep.set_h256(sf::VAULT_ID, vault_id).unwrap();
    v_dep
        .set_amount(sf::AMOUNT, STAmount::xrp(50_000_000).unwrap())
        .unwrap();
    assert_eq!(h.sign_and_apply(&owner, v_dep).ter, TER::TesSuccess);

    // 2. LoanBrokerSet
    let b_seq = h.seq(&owner.id);
    let broker_id = Keylet::loan_broker(&owner.id, b_seq).key;
    let mut b_set = STObject::new();
    b_set
        .set_u16(
            sf::TRANSACTION_TYPE,
            TransactionType::LoanBrokerSet.as_u16(),
        )
        .unwrap();
    b_set.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
    b_set.set_h256(sf::VAULT_ID, vault_id).unwrap();
    b_set.set_u32(sf::COVER_RATE_MINIMUM, 10_000).unwrap(); // 10%
    b_set.set_u32(sf::COVER_RATE_LIQUIDATION, 50_000).unwrap(); // 50%
    assert_eq!(h.sign_and_apply(&owner, b_set).ter, TER::TesSuccess);

    let broker_sle = h
        .view
        .read(&Keylet::new(broker_id, LedgerEntryType::LoanBroker))
        .unwrap()
        .unwrap();
    let broker_pseudo = broker_sle.get_account(&sf::ACCOUNT).unwrap();
    h.track_pseudo(broker_pseudo);

    // 3. LoanBrokerCoverDeposit (10 XRP)
    let mut c_dep = STObject::new();
    c_dep
        .set_u16(
            sf::TRANSACTION_TYPE,
            TransactionType::LoanBrokerCoverDeposit.as_u16(),
        )
        .unwrap();
    c_dep.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
    c_dep.set_h256(sf::LOAN_BROKER_ID, broker_id).unwrap();
    c_dep
        .set_amount(sf::AMOUNT, STAmount::xrp(10_000_000).unwrap())
        .unwrap();
    assert_eq!(h.sign_and_apply(&owner, c_dep).ter, TER::TesSuccess);

    // Advance parent_close_time past SubscriptionDate (100) into investment window.
    h.view.header_mut().parent_close_time = 200;
    h.view.header_mut().close_time = 210;

    // 4. LoanSet (borrower borrows 20 XRP, 0% interest, 1 payment)
    let mut l_set = STObject::new();
    l_set
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::LoanSet.as_u16())
        .unwrap();
    l_set.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
    l_set.set_account(sf::ACCOUNT, borrower.id).unwrap();
    l_set.set_u32(sf::SEQUENCE, h.seq(&borrower.id)).unwrap();
    l_set
        .set_amount(sf::FEE, STAmount::xrp(BASE_FEE * 2).unwrap())
        .unwrap();
    l_set.set_h256(sf::LOAN_BROKER_ID, broker_id).unwrap();
    l_set.set_account(sf::COUNTERPARTY, owner.id).unwrap();
    l_set
        .set_number(sf::PRINCIPAL_REQUESTED, STNumber::new(20_000_000, 0))
        .unwrap();
    l_set.set_u32(sf::PAYMENT_TOTAL, 1).unwrap();
    l_set.set_u32(sf::PAYMENT_INTERVAL, 600).unwrap();
    // Sign outer with borrower first, then add counterparty signature from owner.
    sign_transaction(&mut l_set, &borrower.pk, &borrower.sk).unwrap();
    let mut cp_bytes = Vec::from(HashPrefix::CounterpartyTxSign.as_bytes());
    cp_bytes.extend_from_slice(&serialize_for_signing(&l_set).unwrap());
    let cp_sig_bytes = owner.sk.sign(&owner.pk, &cp_bytes).unwrap();
    let mut cp_sig = STObject::new();
    cp_sig
        .set_vl(sf::SIGNING_PUB_KEY, owner.pk.as_bytes().to_vec())
        .unwrap();
    cp_sig
        .set_vl(sf::TXN_SIGNATURE, cp_sig_bytes.as_bytes().to_vec())
        .unwrap();
    l_set
        .set_object(sf::COUNTERPARTY_SIGNATURE, cp_sig)
        .unwrap();

    let loan_id = Keylet::loan(&broker_id, 1).key;
    assert_eq!(h.apply_signed(l_set, ApplyFlags::NONE).ter, TER::TesSuccess);
    assert_eq!(h.owner_count(&borrower.id), 1);

    // 5. LoanPay (repay 20 XRP in full)
    let mut l_pay = STObject::new();
    l_pay
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::LoanPay.as_u16())
        .unwrap();
    l_pay.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
    l_pay.set_h256(sf::LOAN_ID, loan_id).unwrap();
    l_pay
        .set_amount(sf::AMOUNT, STAmount::xrp(20_000_000).unwrap())
        .unwrap();
    assert_eq!(h.sign_and_apply(&borrower, l_pay).ter, TER::TesSuccess);

    // 6. LoanDelete -> borrower OwnerCount returns to 0
    let mut l_del = STObject::new();
    l_del
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::LoanDelete.as_u16())
        .unwrap();
    l_del.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
    l_del.set_h256(sf::LOAN_ID, loan_id).unwrap();
    assert_eq!(h.sign_and_apply(&borrower, l_del).ter, TER::TesSuccess);
    assert_eq!(h.owner_count(&borrower.id), 0);

    // 7. LoanBrokerDelete (returns cover to owner, deletes broker pseudo-account)
    let mut b_del = STObject::new();
    b_del
        .set_u16(
            sf::TRANSACTION_TYPE,
            TransactionType::LoanBrokerDelete.as_u16(),
        )
        .unwrap();
    b_del.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
    b_del.set_h256(sf::LOAN_BROKER_ID, broker_id).unwrap();
    assert_eq!(h.sign_and_apply(&owner, b_del).ter, TER::TesSuccess);
    assert!(read_account(&h.view, &broker_pseudo).unwrap().is_none());

    // Advance past RedemptionDate so owner can withdraw & delete the closed-ended vault.
    h.view.header_mut().parent_close_time = 10_000_100;
    h.view.header_mut().close_time = 10_000_110;

    let mut v_wd = STObject::new();
    v_wd.set_u16(
        sf::TRANSACTION_TYPE,
        TransactionType::VaultWithdraw.as_u16(),
    )
    .unwrap();
    v_wd.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
    v_wd.set_h256(sf::VAULT_ID, vault_id).unwrap();
    v_wd.set_amount(sf::AMOUNT, STAmount::xrp(50_000_000).unwrap())
        .unwrap();
    assert_eq!(h.sign_and_apply(&owner, v_wd).ter, TER::TesSuccess);

    let mut v_del = STObject::new();
    v_del
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::VaultDelete.as_u16())
        .unwrap();
    v_del.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
    v_del.set_h256(sf::VAULT_ID, vault_id).unwrap();
    assert_eq!(h.sign_and_apply(&owner, v_del).ter, TER::TesSuccess);
    assert_eq!(h.owner_count(&owner.id), 0);
    assert!(read_account(&h.view, &vault_pseudo).unwrap().is_none());
}

// ============================================================================
// 4. Adversarial Zero-Panic Property Test Across All Audited Transactors
// ============================================================================

#[test]
fn prop_adversarial_tx_zero_panics() {
    let mut h = LedgerHarness::new(all_rules());
    let alice = Actor::from_passphrase("adv_alice");
    let bob = Actor::from_passphrase("adv_bob");
    h.fund_account(alice.id, 100_000_000, 0);
    h.fund_account(bob.id, 100_000_000, 0);

    let usd = Currency::from_iso("USD").unwrap();
    let tx_types = [
        TransactionType::Payment,
        TransactionType::OfferCreate,
        TransactionType::OfferCancel,
        TransactionType::TrustSet,
        TransactionType::Batch,
        TransactionType::CredentialCreate,
        TransactionType::CredentialAccept,
        TransactionType::CredentialDelete,
        TransactionType::PermissionedDomainSet,
        TransactionType::PermissionedDomainDelete,
        TransactionType::VaultCreate,
        TransactionType::VaultSet,
        TransactionType::VaultDelete,
        TransactionType::VaultDeposit,
        TransactionType::VaultWithdraw,
        TransactionType::VaultClawback,
        TransactionType::LoanBrokerSet,
        TransactionType::LoanBrokerDelete,
        TransactionType::LoanBrokerCoverDeposit,
        TransactionType::LoanBrokerCoverWithdraw,
        TransactionType::LoanBrokerCoverClawback,
        TransactionType::LoanSet,
        TransactionType::LoanDelete,
        TransactionType::LoanManage,
        TransactionType::LoanPay,
    ];

    let mut rng = Rng::new(0x1337_C0DE);
    for &tt in &tx_types {
        for case in 0..8 {
            let mut tx = STObject::new();
            tx.set_u16(sf::TRANSACTION_TYPE, tt.as_u16()).unwrap();
            let flags = match case % 4 {
                0 => 0,
                1 => u32::MAX,
                2 => TF_FULLY_CANONICAL_SIG,
                _ => rng.next_u64() as u32,
            };
            tx.set_u32(sf::FLAGS, flags).unwrap();

            // Inject adversarial combinations of boundary fields.
            if case % 2 == 0 {
                tx.set_account(
                    sf::DESTINATION,
                    if case == 0 { AccountId::ZERO } else { bob.id },
                )
                .unwrap();
                tx.set_account(sf::SUBJECT, AccountId::ZERO).unwrap();
                tx.set_account(sf::ISSUER, AccountId::ZERO).unwrap();
                tx.set_account(sf::HOLDER, AccountId::ZERO).unwrap();
                tx.set_h256(sf::VAULT_ID, Hash256::ZERO).unwrap();
                tx.set_h256(sf::LOAN_BROKER_ID, Hash256::ZERO).unwrap();
                tx.set_h256(sf::LOAN_ID, Hash256::ZERO).unwrap();
                tx.set_h256(sf::DOMAIN_ID, Hash256::ZERO).unwrap();
            } else {
                let h_nz = Hash256([case as u8; 32]);
                tx.set_h256(sf::VAULT_ID, h_nz).unwrap();
                tx.set_h256(sf::LOAN_BROKER_ID, h_nz).unwrap();
                tx.set_h256(sf::LOAN_ID, h_nz).unwrap();
                tx.set_h256(sf::DOMAIN_ID, h_nz).unwrap();
                tx.set_u32(sf::OFFER_SEQUENCE, 0).unwrap();
                tx.set_u32(sf::EXPIRATION, 0).unwrap();
                tx.set_vl(sf::CREDENTIAL_TYPE, vec![]).unwrap();
                tx.set_vl(sf::URI, vec![0xFF; 300]).unwrap();
                tx.set_vl(sf::DATA, vec![0xAA; 300]).unwrap();
            }

            let amt = match case % 5 {
                0 => STAmount::zero_xrp(),
                1 => STAmount::xrp(K_MAX_NATIVE_N).unwrap(),
                2 => STAmount::Xrp {
                    drops: 100,
                    negative: true,
                },
                3 => STAmount::iou(0, 0, usd, bob.id).unwrap(),
                _ => STAmount::iou(-50, 0, usd, bob.id).unwrap(),
            };
            tx.set_amount(sf::AMOUNT, amt).unwrap();
            tx.set_amount(sf::TAKER_GETS, amt).unwrap();
            tx.set_amount(sf::TAKER_PAYS, amt).unwrap();
            tx.set_number(sf::PRINCIPAL_REQUESTED, STNumber::new(-1, 0))
                .unwrap();
            tx.set_number(sf::ASSETS_MAXIMUM, STNumber::new(-1, 0))
                .unwrap();

            // Must NEVER panic, and must preserve global XRP conservation & atomic rollback!
            let _ = h.sign_and_apply(&alice, tx);
        }
    }
}

#[test]
fn keylet_type_mismatch_treated_as_absent_across_transactors() {
    let mut h = LedgerHarness::new(all_rules());
    let alice = Actor::from_passphrase("mismatch-alice");
    let bob = Actor::from_passphrase("mismatch-bob");
    h.fund_account(alice.id, 100_000_000, 0);
    h.fund_account(bob.id, 100_000_000, 0);

    // Ensure an actual DirectoryNode SLE exists at bob's owner directory key.
    let bob_dir_key = Keylet::owner_dir(&bob.id).key;
    let mut dir_sle = STObject::new();
    dir_sle
        .set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::DirectoryNode.as_u16(),
        )
        .unwrap();
    dir_sle.set_account(sf::OWNER, bob.id).unwrap();
    dir_sle.set_h256(sf::ROOT_INDEX, bob_dir_key).unwrap();
    dir_sle.set_vector256(sf::INDEXES, Vec::new()).unwrap();
    h.view.raw_insert(bob_dir_key, &dir_sle).unwrap();

    let bob_acct_key = Keylet::account(&bob.id).key;

    // 1. PaymentChannelClaim with Channel = AccountRoot key -> applied TecNoTarget, fee charged, seq advanced.
    let bal_before = h.xrp_balance(&alice.id);
    let seq_before = h.seq(&alice.id);
    let mut claim_tx = STObject::new();
    claim_tx
        .set_u16(
            sf::TRANSACTION_TYPE,
            TransactionType::PaymentChannelClaim.as_u16(),
        )
        .unwrap();
    claim_tx.set_h256(sf::CHANNEL, bob_acct_key).unwrap();
    let res = h.sign_and_apply(&alice, claim_tx);
    assert!(res.applied);
    assert_eq!(res.ter, TER::TecNoTarget);
    assert_eq!(h.xrp_balance(&alice.id), bal_before - BASE_FEE);
    assert_eq!(h.seq(&alice.id), seq_before + 1);

    // 2. PaymentChannelFund with Channel = AccountRoot key -> applied TecNoEntry, fee charged, seq advanced.
    let bal_before = h.xrp_balance(&alice.id);
    let seq_before = h.seq(&alice.id);
    let mut fund_tx = STObject::new();
    fund_tx
        .set_u16(
            sf::TRANSACTION_TYPE,
            TransactionType::PaymentChannelFund.as_u16(),
        )
        .unwrap();
    fund_tx.set_h256(sf::CHANNEL, bob_acct_key).unwrap();
    fund_tx
        .set_amount(sf::AMOUNT, STAmount::xrp(1_000).unwrap())
        .unwrap();
    let res = h.sign_and_apply(&alice, fund_tx);
    assert!(res.applied);
    assert_eq!(res.ter, TER::TecNoEntry);
    assert_eq!(h.xrp_balance(&alice.id), bal_before - BASE_FEE);
    assert_eq!(h.seq(&alice.id), seq_before + 1);

    // 3. Payment with wrong-type CredentialIDs -> applied TecBadCredentials.
    let mut pay_tx = STObject::new();
    pay_tx
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
        .unwrap();
    pay_tx.set_account(sf::DESTINATION, bob.id).unwrap();
    pay_tx
        .set_amount(sf::AMOUNT, STAmount::xrp(1_000).unwrap())
        .unwrap();
    pay_tx
        .set_vector256(sf::CREDENTIAL_IDS, vec![bob_acct_key])
        .unwrap();
    let res = h.sign_and_apply(&alice, pay_tx);
    assert!(res.applied);
    assert_eq!(res.ter, TER::TecBadCredentials);

    // 4. OfferCreate with wrong-type DomainID -> applied TecNoPermission.
    let usd = Currency::from_iso("USD").unwrap();
    let mut offer_tx = STObject::new();
    offer_tx
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCreate.as_u16())
        .unwrap();
    offer_tx
        .set_amount(sf::TAKER_GETS, STAmount::xrp(1_000).unwrap())
        .unwrap();
    offer_tx
        .set_amount(sf::TAKER_PAYS, STAmount::iou(10, 0, usd, bob.id).unwrap())
        .unwrap();
    offer_tx.set_h256(sf::DOMAIN_ID, bob_acct_key).unwrap();
    let res = h.sign_and_apply(&alice, offer_tx);
    assert!(res.applied);
    assert_eq!(res.ter, TER::TecNoPermission);

    // 5. NFTokenCancelOffer listing an owner-directory key -> applied TesSuccess.
    let mut cancel_tx = STObject::new();
    cancel_tx
        .set_u16(
            sf::TRANSACTION_TYPE,
            TransactionType::NFTokenCancelOffer.as_u16(),
        )
        .unwrap();
    cancel_tx
        .set_vector256(sf::NFTOKEN_OFFERS, vec![bob_dir_key])
        .unwrap();
    let res = h.sign_and_apply(&alice, cancel_tx);
    assert!(res.applied);
    assert_eq!(res.ter, TER::TesSuccess);
}
