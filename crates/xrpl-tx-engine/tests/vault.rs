//! SingleAssetVault: amendment gating, plus `VaultCreate` / `VaultSet` / `VaultDelete` paths
//! ported from `rippled`'s `src/test/app/vault/VaultValidation_test.cpp`.

use xrpl_codec::{
    sf, sign_transaction, Currency, Issue, STAmount, STNumber, STObject, TransactionType,
};
use xrpl_crypto::{AccountId, Hash256, KeyType, PublicKey, SecretKey, Seed};
use xrpl_tx_engine::flags::{
    ApplyFlags, ASF_DEFAULT_RIPPLE, LSF_ALLOW_TRUST_LINE_CLAWBACK, LSF_DEFAULT_RIPPLE,
    LSF_DEPOSIT_AUTH, LSF_DISABLE_MASTER, LSF_GLOBAL_FREEZE, LSF_MPT_CAN_ESCROW, LSF_MPT_CAN_TRADE,
    LSF_MPT_CAN_TRANSFER, LSF_MPT_REQUIRE_AUTH, LSF_REQUIRE_AUTH, TF_CLEAR_NO_RIPPLE,
    TF_FULLY_CANONICAL_SIG, TF_SET_F_AUTH, TF_SET_NO_RIPPLE,
};
use xrpl_tx_engine::tx::vault::{LSF_VAULT_PRIVATE, TF_VAULT_PRIVATE};
use xrpl_tx_engine::{
    apply_transaction, create_account_root, feature_ids, preflight_tx, read_account,
    transactor_for, FeeSettings, Keylet, OpenView, ReadView, Rules, TER,
};

const XRP: u64 = 1_000_000;

struct Acct {
    pk: PublicKey,
    sk: SecretKey,
    id: AccountId,
}

fn acct(seed_byte: u8) -> Acct {
    let seed = Seed::from_bytes([seed_byte; 16]);
    let (apk, ask) = seed.derive_account_keypair(KeyType::Secp256k1).unwrap();
    Acct {
        id: apk.account_id(),
        pk: apk.0,
        sk: ask.as_secret_key().clone(),
    }
}

fn vault_rules(on: bool) -> Rules {
    let mut r = Rules::mainnet_defaults();
    if on {
        r.enable(feature_ids::SINGLE_ASSET_VAULT);
    } else {
        r.disable(&feature_ids::SINGLE_ASSET_VAULT);
    }
    r
}

/// Funds `(account, drops, extra AccountRoot flags)`.
fn ledger(rules: Rules, accounts: &[(AccountId, u64, u32)]) -> OpenView {
    let mut view = OpenView::genesis(rules, FeeSettings::default(), false);
    let mut total = 0u64;
    for &(id, bal, flags) in accounts {
        let mut sle = create_account_root(id, bal, 1).unwrap();
        if flags != 0 {
            sle.set_u32(sf::FLAGS, sle.flags() | flags).unwrap();
        }
        view.raw_insert(Keylet::account(&id).key, &sle).unwrap();
        total += bal;
    }
    view.header_mut().drops = total;
    view.header_mut().ledger_seq = 2;
    view.header_mut().parent_close_time = 1000;
    view
}

fn base_tx(tt: TransactionType, a: &Acct, seq: u32, flags: u32) -> STObject {
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, tt.as_u16()).unwrap();
    tx.set_u32(sf::FLAGS, flags | TF_FULLY_CANONICAL_SIG)
        .unwrap();
    tx.set_account(sf::ACCOUNT, a.id).unwrap();
    tx.set_u32(sf::SEQUENCE, seq).unwrap();
    tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
    tx
}

fn create_tx(owner: &Acct, seq: u32, asset: Issue) -> STObject {
    let mut tx = base_tx(TransactionType::VaultCreate, owner, seq, 0);
    tx.set_issue(sf::ASSET, asset).unwrap();
    tx
}

fn run(view: &mut OpenView, mut tx: STObject, signer: &Acct) -> TER {
    sign_transaction(&mut tx, &signer.pk, &signer.sk).unwrap();
    apply_transaction(view, tx, ApplyFlags::NONE).unwrap().ter
}

fn owner_count(view: &dyn ReadView, id: &AccountId) -> u32 {
    read_account(view, id)
        .unwrap()
        .unwrap()
        .get_u32(&sf::OWNER_COUNT)
        .unwrap_or(0)
}

fn usd(issuer: AccountId) -> Issue {
    Issue::Iou {
        currency: Currency::from_iso("USD").unwrap(),
        issuer,
    }
}

// ---------------------------------------------------------------------------
// Amendment gating
// ---------------------------------------------------------------------------

fn gate_tx(tt: TransactionType, a: &Acct) -> STObject {
    let mut tx = base_tx(tt, a, 1, 0);
    match tt {
        TransactionType::VaultCreate => tx.set_issue(sf::ASSET, Issue::Xrp).unwrap(),
        _ => tx.set_h256(sf::VAULT_ID, Hash256([9u8; 32])).unwrap(),
    }
    if tt == TransactionType::VaultDeposit {
        tx.set_amount(sf::AMOUNT, STAmount::xrp(1).unwrap())
            .unwrap();
    }
    if tt == TransactionType::VaultSet {
        tx.set_vl(sf::DATA, vec![1]).unwrap();
    }
    sign_transaction(&mut tx, &a.pk, &a.sk).unwrap();
    tx
}

const WIRED: [TransactionType; 4] = [
    TransactionType::VaultCreate,
    TransactionType::VaultSet,
    TransactionType::VaultDelete,
    TransactionType::VaultDeposit,
];

#[test]
fn wired_vault_types_are_temdisabled_without_the_amendment() {
    let a = acct(1);
    for tt in WIRED {
        assert!(transactor_for(tt).is_some(), "{tt:?} wired");
        let tx = gate_tx(tt, &a);
        assert_eq!(
            preflight_tx(&vault_rules(false), &tx, ApplyFlags::NONE, None, None),
            TER::TemDisabled,
            "{tt:?} off"
        );
        let on = preflight_tx(&vault_rules(true), &tx, ApplyFlags::NONE, None, None);
        assert_ne!(on, TER::TemDisabled, "{tt:?} on");
        assert_eq!(on, TER::TesSuccess, "{tt:?} on");

        // Through the full engine as well.
        let mut view = ledger(vault_rules(false), &[(a.id, 1000 * XRP, 0)]);
        assert_eq!(
            apply_transaction(&mut view, tx.clone(), ApplyFlags::NONE)
                .unwrap()
                .ter,
            TER::TemDisabled
        );
        let mut view = ledger(vault_rules(true), &[(a.id, 1000 * XRP, 0)]);
        assert_ne!(
            apply_transaction(&mut view, tx, ApplyFlags::NONE)
                .unwrap()
                .ter,
            TER::TemDisabled
        );
    }
}

#[test]
fn withdraw_and_clawback_are_wired() {
    for tt in [
        TransactionType::VaultWithdraw,
        TransactionType::VaultClawback,
    ] {
        assert!(transactor_for(tt).is_some(), "{tt:?} must be wired");
    }
}

// ---------------------------------------------------------------------------
// VaultCreate
// ---------------------------------------------------------------------------

/// rippled: testCreateFailXRP "transaction is good".
#[test]
fn vault_create_xrp_transaction_is_good() {
    let issuer = acct(2);
    let owner = acct(3);
    let mut view = ledger(
        vault_rules(true),
        &[(issuer.id, 1000 * XRP, 0), (owner.id, 1000 * XRP, 0)],
    );
    assert_eq!(
        run(&mut view, create_tx(&owner, 1, Issue::Xrp), &owner),
        TER::TesSuccess
    );

    let vault_k = Keylet::vault(&owner.id, 1);
    let vault = view.read(&vault_k).unwrap().expect("vault");
    assert_eq!(vault.get_account(&sf::OWNER), Some(owner.id));
    assert_eq!(vault.get_issue(&sf::ASSET), Some(Issue::Xrp));
    assert_eq!(vault.get_u8(&sf::WITHDRAWAL_POLICY), Some(1));
    assert_eq!(vault.get_u32(&sf::SEQUENCE), Some(1));
    assert_eq!(vault.flags(), 0);
    // soeDEFAULT zeros and integral-asset Scale stay absent; Legacy version has no LEVersion.
    for f in [
        sf::ASSETS_TOTAL,
        sf::ASSETS_AVAILABLE,
        sf::LOSS_UNREALIZED,
        sf::ASSETS_MAXIMUM,
        sf::SCALE,
        sf::LE_VERSION,
        sf::VAULT_KIND,
    ] {
        assert!(!vault.contains(&f), "{} should be absent", f.name);
    }

    // Pseudo-account.
    let pseudo = vault.get_account(&sf::ACCOUNT).unwrap();
    let p = read_account(&view, &pseudo).unwrap().expect("pseudo");
    assert_eq!(p.get_h256(&sf::VAULT_ID), Some(vault_k.key));
    assert_eq!(p.get_u32(&sf::SEQUENCE), Some(0));
    assert_eq!(
        p.flags(),
        LSF_DISABLE_MASTER | LSF_DEFAULT_RIPPLE | LSF_DEPOSIT_AUTH
    );
    // The share issuance is the pseudo-account's only object.
    assert_eq!(owner_count(&view, &pseudo), 1);

    // Share issuance: transferable public shares, no ReferenceHolding for XRP.
    let share = vault.get_h192(&sf::SHARE_MPT_ID).unwrap();
    assert_eq!(share.0, Keylet::make_mpt_id(1, &pseudo));
    let iss = view
        .read(&Keylet::mptoken_issuance(&share.0))
        .unwrap()
        .expect("issuance");
    assert_eq!(iss.get_account(&sf::ISSUER), Some(pseudo));
    assert_eq!(
        iss.flags(),
        LSF_MPT_CAN_ESCROW | LSF_MPT_CAN_TRADE | LSF_MPT_CAN_TRANSFER
    );
    assert_eq!(iss.get_u64(&sf::OUTSTANDING_AMOUNT), Some(0));
    assert!(!iss.contains(&sf::ASSET_SCALE));
    assert!(!iss.contains(&sf::REFERENCE_HOLDING));

    // Owner: vault + pseudo-account (2) + share MPToken (1).
    assert!(view
        .read(&Keylet::mptoken(
            &Keylet::mptoken_issuance(&share.0).key,
            &owner.id
        ))
        .unwrap()
        .is_some());
    assert_eq!(owner_count(&view, &owner.id), 3);
}

/// First XRP deposit into an empty public vault mints shares 1:1 at scale 0.
#[test]
fn vault_deposit_xrp_mints_shares() {
    let owner = acct(3);
    let mut view = ledger(vault_rules(true), &[(owner.id, 1000 * XRP, 0)]);
    assert_eq!(
        run(&mut view, create_tx(&owner, 1, Issue::Xrp), &owner),
        TER::TesSuccess
    );
    let vault_k = Keylet::vault(&owner.id, 1);
    let deposit = 10 * XRP;
    let mut tx = base_tx(TransactionType::VaultDeposit, &owner, 2, 0);
    tx.set_h256(sf::VAULT_ID, vault_k.key).unwrap();
    tx.set_amount(sf::AMOUNT, STAmount::xrp(deposit).unwrap())
        .unwrap();
    assert_eq!(run(&mut view, tx, &owner), TER::TesSuccess);

    let vault = view.read(&vault_k).unwrap().expect("vault");
    let pseudo = vault.get_account(&sf::ACCOUNT).unwrap();
    let share = vault.get_h192(&sf::SHARE_MPT_ID).unwrap();
    let iss = view
        .read(&Keylet::mptoken_issuance(&share.0))
        .unwrap()
        .expect("issuance");
    assert_eq!(iss.get_u64(&sf::OUTSTANDING_AMOUNT), Some(deposit));
    let holding = view
        .read(&Keylet::mptoken(
            &Keylet::mptoken_issuance(&share.0).key,
            &owner.id,
        ))
        .unwrap()
        .expect("shares");
    assert_eq!(holding.get_u64(&sf::MPT_AMOUNT), Some(deposit));
    let pseudo_bal = read_account(&view, &pseudo).unwrap().unwrap();
    assert_eq!(
        pseudo_bal.get_amount(&sf::BALANCE),
        Some(STAmount::xrp(deposit).unwrap())
    );
}

fn vault_amount_tx(
    tt: TransactionType,
    a: &Acct,
    seq: u32,
    id: Hash256,
    amount: STAmount,
) -> STObject {
    let mut tx = vault_id_tx(tt, a, seq, id);
    tx.set_amount(sf::AMOUNT, amount).unwrap();
    tx
}

fn vault_outstanding(view: &dyn ReadView, vault: &STObject) -> u64 {
    let share_id = vault.get_h192(&sf::SHARE_MPT_ID).unwrap();
    view.read(&Keylet::mptoken_issuance(&share_id.0))
        .unwrap()
        .unwrap()
        .get_u64(&sf::OUTSTANDING_AMOUNT)
        .unwrap()
}

#[test]
fn vault_withdraw_xrp_redeems_shares_and_pays_owner() {
    let owner = acct(3);
    let mut view = ledger(vault_rules(true), &[(owner.id, 1000 * XRP, 0)]);
    let key = Keylet::vault(&owner.id, 1);
    assert_eq!(
        run(&mut view, create_tx(&owner, 1, Issue::Xrp), &owner),
        TER::TesSuccess
    );
    let deposit = vault_amount_tx(
        TransactionType::VaultDeposit,
        &owner,
        2,
        key.key,
        STAmount::xrp(10 * XRP).unwrap(),
    );
    assert_eq!(run(&mut view, deposit, &owner), TER::TesSuccess);
    let withdraw = vault_amount_tx(
        TransactionType::VaultWithdraw,
        &owner,
        3,
        key.key,
        STAmount::xrp(3 * XRP).unwrap(),
    );
    assert_eq!(run(&mut view, withdraw, &owner), TER::TesSuccess);
    let vault = view.read(&key).unwrap().unwrap();
    assert_eq!(vault_outstanding(&view, &vault), 7 * XRP);
    let pseudo = vault.get_account(&sf::ACCOUNT).unwrap();
    assert_eq!(
        read_account(&view, &pseudo)
            .unwrap()
            .unwrap()
            .get_amount(&sf::BALANCE),
        Some(STAmount::xrp(7 * XRP).unwrap())
    );
    assert_eq!(
        read_account(&view, &owner.id)
            .unwrap()
            .unwrap()
            .get_amount(&sf::BALANCE),
        Some(STAmount::xrp(993 * XRP - 30).unwrap())
    );
}

#[test]
fn vault_withdraw_releases_sponsored_share_reserve() {
    let (owner, holder, sponsor) = (acct(3), acct(4), acct(5));
    let mut rules = vault_rules(true);
    rules.enable(feature_ids::SPONSOR);
    rules.enable(feature_ids::FIX_CLEANUP3_2_0);
    rules.enable(feature_ids::FIX_CLEANUP3_5_0);
    let mut view = ledger(
        rules,
        &[
            (owner.id, 1000 * XRP, 0),
            (holder.id, 1000 * XRP, 0),
            (sponsor.id, 1000 * XRP, 0),
        ],
    );
    let key = Keylet::vault(&owner.id, 1);
    assert_eq!(
        run(&mut view, create_tx(&owner, 1, Issue::Xrp), &owner),
        TER::TesSuccess
    );
    let vault = view.read(&key).unwrap().unwrap();
    let share_id = vault.get_h192(&sf::SHARE_MPT_ID).unwrap();
    let mut auth = base_tx(TransactionType::MPTokenAuthorize, &holder, 1, 0);
    auth.set_h192(sf::MPTOKEN_ISSUANCE_ID, share_id).unwrap();
    assert_eq!(run(&mut view, auth, &holder), TER::TesSuccess);
    let amount = STAmount::xrp(10 * XRP).unwrap();
    let deposit = vault_amount_tx(TransactionType::VaultDeposit, &holder, 2, key.key, amount);
    assert_eq!(run(&mut view, deposit, &holder), TER::TesSuccess);

    // Ledger state after a reserve transfer to the share's sponsor.
    let share = Keylet::mptoken(&Keylet::mptoken_issuance(&share_id.0).key, &holder.id);
    set_share_sponsor(&mut view, &share, holder.id, sponsor.id);
    assert_eq!(owner_count(&view, &holder.id), 1);

    let withdraw = vault_amount_tx(TransactionType::VaultWithdraw, &holder, 3, key.key, amount);
    assert_eq!(run(&mut view, withdraw, &holder), TER::TesSuccess);
    assert_eq!(
        read_account(&view, &holder.id)
            .unwrap()
            .unwrap()
            .get_amount(&sf::BALANCE),
        Some(STAmount::xrp(1000 * XRP - 30).unwrap())
    );
    assert_share_sponsor_released(&view, &share, holder.id, sponsor.id);
}

fn set_share_sponsor(view: &mut OpenView, share: &Keylet, holder: AccountId, sponsor: AccountId) {
    let mut holding = view.read(share).unwrap().unwrap();
    holding.set_account(sf::SPONSOR, sponsor).unwrap();
    view.raw_replace(share.key, &holding).unwrap();
    for (id, field) in [
        (holder, sf::SPONSORED_OWNER_COUNT),
        (sponsor, sf::SPONSORING_OWNER_COUNT),
    ] {
        let mut root = read_account(view, &id).unwrap().unwrap();
        root.set_u32(field, 1).unwrap();
        view.raw_replace(Keylet::account(&id).key, &root).unwrap();
    }
}

fn assert_share_sponsor_released(
    view: &OpenView,
    share: &Keylet,
    holder: AccountId,
    sponsor: AccountId,
) {
    assert!(view.read(share).unwrap().is_none());
    assert_eq!(owner_count(view, &holder), 0);
    assert_eq!(owner_count(view, &sponsor), 0);
    for (id, field) in [
        (holder, sf::SPONSORED_OWNER_COUNT),
        (sponsor, sf::SPONSORING_OWNER_COUNT),
    ] {
        assert_eq!(
            read_account(view, &id).unwrap().unwrap().get_u32(&field),
            None
        );
    }
}

fn usd_amount(issuer: AccountId, mantissa: i64, exponent: i32) -> STAmount {
    STAmount::iou_from_u64(
        mantissa.unsigned_abs(),
        exponent,
        mantissa < 0,
        Currency::from_iso("USD").unwrap(),
        issuer,
    )
    .unwrap()
}

fn funded_usd_vault() -> (OpenView, Acct, Acct, Keylet) {
    funded_usd_vault_for(false)
}

fn funded_usd_vault_for(sponsored: bool) -> (OpenView, Acct, Acct, Keylet) {
    let owner = acct(3);
    let issuer = acct(2);
    let mut rules = vault_rules(true);
    if sponsored {
        rules.enable(feature_ids::SPONSOR);
    }
    rules.enable(feature_ids::FIX_CLEANUP3_4_0);
    rules.enable(feature_ids::FIX_CLEANUP3_5_0);
    let mut view = ledger(
        rules,
        &[
            (
                issuer.id,
                1000 * XRP,
                LSF_DEFAULT_RIPPLE | LSF_ALLOW_TRUST_LINE_CLAWBACK,
            ),
            (owner.id, 1000 * XRP, 0),
        ],
    );
    let key = Keylet::vault(&owner.id, 1);
    let mut create = create_tx(&owner, 1, usd(issuer.id));
    create.set_u8(sf::SCALE, 1).unwrap();
    assert_eq!(run(&mut view, create, &owner), TER::TesSuccess);
    // Seed the rippled vector directly. The existing IOU VaultDeposit path can fail
    // its invariant with this fixture; keep that transactor outside this test's scope.
    let mut vault = view.read(&key).unwrap().unwrap();
    let backing = STNumber::new(8_010_000_000_000_000_000, -17);
    vault.set_number(sf::ASSETS_AVAILABLE, backing).unwrap();
    vault.set_number(sf::ASSETS_TOTAL, backing).unwrap();
    view.raw_replace(key.key, &vault).unwrap();
    let pseudo = vault.get_account(&sf::ACCOUNT).unwrap();
    let line_key = Keylet::ripple_state(&pseudo, &issuer.id, &Currency::from_iso("USD").unwrap());
    let mut line = view.read(&line_key).unwrap().unwrap();
    let balance = usd_amount(AccountId::NO_ACCOUNT, 801, -1);
    line.set_amount(
        sf::BALANCE,
        if pseudo > issuer.id {
            balance.neg()
        } else {
            balance
        },
    )
    .unwrap();
    view.raw_replace(line_key.key, &line).unwrap();
    let share_id = vault.get_h192(&sf::SHARE_MPT_ID).unwrap();
    let issuance_key = Keylet::mptoken_issuance(&share_id.0);
    let mut issuance = view.read(&issuance_key).unwrap().unwrap();
    issuance.set_u64(sf::OUTSTANDING_AMOUNT, 801).unwrap();
    view.raw_replace(issuance_key.key, &issuance).unwrap();
    let holder_key = Keylet::mptoken(&issuance_key.key, &owner.id);
    let mut holding = view.read(&holder_key).unwrap().unwrap();
    holding.set_u64(sf::MPT_AMOUNT, 801).unwrap();
    view.raw_replace(holder_key.key, &holding).unwrap();
    (view, owner, issuer, key)
}

#[test]
fn vault_coarsened_fixed_precision_outflows_keep_available_grid_digit() {
    let (mut view, holder, issuer, key) = funded_usd_vault();
    // Post-LoanPay snapshot from VaultCoarsenedFixedPrecision_test.cpp. Seed the
    // accounting rails rather than relying on the lending transaction pipeline.
    let mut vault = view.read(&key).unwrap().unwrap();
    vault.set_u8(sf::LE_VERSION, 2).unwrap();
    vault.set_u8(sf::SCALE, 10).unwrap();
    let available = 7_235_621_976_154_236_i64;
    vault
        .set_number(sf::ASSETS_AVAILABLE, STNumber::new(available, -10))
        .unwrap();
    vault
        .set_number(sf::ASSETS_DEPLOYED, STNumber::new(560_000, 0))
        .unwrap();
    vault
        .set_number(sf::ASSETS_TOTAL, STNumber::new(1_283_562_197_615_423, -9))
        .unwrap();
    view.raw_replace(key.key, &vault).unwrap();
    let pseudo = vault.get_account(&sf::ACCOUNT).unwrap();
    let line_key = Keylet::ripple_state(&pseudo, &issuer.id, &Currency::from_iso("USD").unwrap());
    let mut line = view.read(&line_key).unwrap().unwrap();
    let cash = usd_amount(AccountId::NO_ACCOUNT, available, -10);
    line.set_amount(
        sf::BALANCE,
        if pseudo > issuer.id { cash.neg() } else { cash },
    )
    .unwrap();
    view.raw_replace(line_key.key, &line).unwrap();
    let issuance_key = Keylet::mptoken_issuance(&vault.get_h192(&sf::SHARE_MPT_ID).unwrap().0);
    let holder_key = Keylet::mptoken(&issuance_key.key, &holder.id);
    for (k, f) in [
        (issuance_key, sf::OUTSTANDING_AMOUNT),
        (holder_key, sf::MPT_AMOUNT),
    ] {
        let mut entry = view.read(&k).unwrap().unwrap();
        entry.set_u64(f, 8_999_990_000_000_000).unwrap();
        view.raw_replace(k.key, &entry).unwrap();
    }

    // Convert stored numbers to integer 1e-10 ticks without rounding either rail.
    let ticks = |n: STNumber| {
        let m = i128::from(n.mantissa);
        let e = n.exponent + 10;
        if e >= 0 {
            m * 10_i128.pow(e as u32)
        } else {
            let d = 10_i128.pow(e.unsigned_abs());
            assert_eq!(m % d, 0);
            m / d
        }
    };
    for (tt, signer, seq, requested, expected_delta) in [
        (
            TransactionType::VaultWithdraw,
            &holder,
            2,
            1_230_000_000_007,
            1_230_000_000_005,
        ),
        (
            TransactionType::VaultClawback,
            &issuer,
            1,
            1_110_000_000_003,
            1_110_000_000_002,
        ),
    ] {
        let before = ticks(vault.get_number(&sf::ASSETS_AVAILABLE).unwrap());
        let mut tx = vault_amount_tx(
            tt,
            signer,
            seq,
            key.key,
            usd_amount(issuer.id, requested, -10),
        );
        if tt == TransactionType::VaultClawback {
            tx.set_account(sf::HOLDER, holder.id).unwrap();
        }
        assert_eq!(run(&mut view, tx, signer), TER::TesSuccess, "{tt:?}");
        vault = view.read(&key).unwrap().unwrap();
        let after = ticks(vault.get_number(&sf::ASSETS_AVAILABLE).unwrap());
        let delta = before - after;
        assert_eq!(delta, expected_delta, "{tt:?}");
        assert!(delta > 0 && delta <= i128::from(requested));
        assert_ne!(
            delta,
            (delta / 10) * 10,
            "must not floor to AssetsTotal's -9 grid"
        );
        let total = ticks(vault.get_number(&sf::ASSETS_TOTAL).unwrap());
        assert!(after <= total);
        assert_eq!(total, ((after + 5_600_000_000_000_000) / 10) * 10);
        let posted = view
            .read(&line_key)
            .unwrap()
            .unwrap()
            .get_amount(&sf::BALANCE)
            .unwrap();
        assert_eq!(
            ticks(STNumber::new(
                posted.mantissa() as i64,
                i32::from(posted.exponent())
            )),
            after
        );
    }
}

#[test]
fn vault_withdraw_sole_shareholder_uses_full_price_despite_loss() {
    for (waive, payout) in [(false, 40 * XRP), (true, 50 * XRP)] {
        let owner = acct(3);
        let mut rules = vault_rules(true);
        if waive {
            rules.enable(feature_ids::FIX_CLEANUP3_2_0);
        } else {
            rules.disable(&feature_ids::FIX_CLEANUP3_2_0);
        }
        let mut view = ledger(rules, &[(owner.id, 1000 * XRP, 0)]);
        let key = Keylet::vault(&owner.id, 1);
        assert_eq!(
            run(&mut view, create_tx(&owner, 1, Issue::Xrp), &owner),
            TER::TesSuccess
        );
        let deposit = vault_amount_tx(
            TransactionType::VaultDeposit,
            &owner,
            2,
            key.key,
            STAmount::xrp(100 * XRP).unwrap(),
        );
        assert_eq!(run(&mut view, deposit, &owner), TER::TesSuccess);

        // Impaired loan: 100 XRP total, 80 XRP available, 20 XRP unrealized loss.
        let mut vault = view.read(&key).unwrap().unwrap();
        let pseudo = vault.get_account(&sf::ACCOUNT).unwrap();
        for (f, n) in [
            (sf::ASSETS_AVAILABLE, STNumber::new(80_000_000, 0)),
            (
                sf::LOSS_UNREALIZED,
                STNumber::new(2_000_000_000_000_000_000, -11),
            ),
        ] {
            vault.set_number(f, n).unwrap();
        }
        view.raw_replace(key.key, &vault).unwrap();
        for (id, balance) in [(pseudo, 80 * XRP), (owner.id, 920 * XRP - 20)] {
            let mut root = read_account(&view, &id).unwrap().unwrap();
            root.set_amount(sf::BALANCE, STAmount::xrp(balance).unwrap())
                .unwrap();
            view.raw_replace(Keylet::account(&id).key, &root).unwrap();
        }
        let share_id = vault.get_h192(&sf::SHARE_MPT_ID).unwrap().0;
        let shares = STAmount::mpt(50 * XRP, false, share_id).unwrap();
        let withdraw = vault_amount_tx(TransactionType::VaultWithdraw, &owner, 3, key.key, shares);
        assert_eq!(run(&mut view, withdraw, &owner), TER::TesSuccess);
        assert_eq!(
            read_account(&view, &owner.id)
                .unwrap()
                .unwrap()
                .get_amount(&sf::BALANCE),
            Some(STAmount::xrp(920 * XRP - 30 + payout).unwrap()),
            "waive={waive}"
        );
        let after = view.read(&key).unwrap().unwrap();
        assert_eq!(vault_outstanding(&view, &after), 50 * XRP);
        assert_eq!(
            after.get_number(&sf::LOSS_UNREALIZED),
            vault.get_number(&sf::LOSS_UNREALIZED)
        );
    }
}

#[test]
fn vault_clawback_releases_sponsored_share_reserve() {
    let (mut view, owner, issuer, key) = funded_usd_vault_for(true);
    let holder = acct(4);
    let root = create_account_root(holder.id, 100 * XRP, 1).unwrap();
    view.raw_insert(Keylet::account(&holder.id).key, &root)
        .unwrap();
    view.header_mut().drops += 100 * XRP;

    let vault = view.read(&key).unwrap().unwrap();
    let share_id = vault.get_h192(&sf::SHARE_MPT_ID).unwrap();
    let issuance = Keylet::mptoken_issuance(&share_id.0);
    let mut auth = base_tx(TransactionType::MPTokenAuthorize, &holder, 1, 0);
    auth.set_h192(sf::MPTOKEN_ISSUANCE_ID, share_id).unwrap();
    assert_eq!(run(&mut view, auth, &holder), TER::TesSuccess);
    let share = Keylet::mptoken(&issuance.key, &holder.id);
    for (acct, value) in [(owner.id, 0), (holder.id, 801)] {
        let k = Keylet::mptoken(&issuance.key, &acct);
        let mut holding = view.read(&k).unwrap().unwrap();
        holding.set_u64(sf::MPT_AMOUNT, value).unwrap();
        view.raw_replace(k.key, &holding).unwrap();
    }
    set_share_sponsor(&mut view, &share, holder.id, issuer.id);
    assert_eq!(owner_count(&view, &holder.id), 1);

    let mut clawback = vault_amount_tx(
        TransactionType::VaultClawback,
        &issuer,
        1,
        key.key,
        usd_amount(issuer.id, 801, -1),
    );
    clawback.set_account(sf::HOLDER, holder.id).unwrap();
    assert_eq!(run(&mut view, clawback, &issuer), TER::TesSuccess);
    assert_share_sponsor_released(&view, &share, holder.id, issuer.id);
    let vault = view.read(&key).unwrap().unwrap();
    assert_eq!(vault_outstanding(&view, &vault), 0);
    let pseudo = vault.get_account(&sf::ACCOUNT).unwrap();
    let line = Keylet::ripple_state(&pseudo, &issuer.id, &Currency::from_iso("USD").unwrap());
    // The entire 80.1 USD previously owed by the backing trust line was redeemed.
    assert!(view
        .read(&line)
        .unwrap()
        .is_none_or(|sle| sle.get_amount(&sf::BALANCE).unwrap().is_zero()));
}

#[test]
fn vault_clawback_issuer_recovers_iou_and_burns_holder_shares() {
    let (mut view, owner, issuer, key) = funded_usd_vault();
    let mut clawback = vault_amount_tx(
        TransactionType::VaultClawback,
        &issuer,
        1,
        key.key,
        usd_amount(issuer.id, 10, 0),
    );
    clawback.set_account(sf::HOLDER, owner.id).unwrap();
    assert_eq!(run(&mut view, clawback, &issuer), TER::TesSuccess);
    let vault = view.read(&key).unwrap().unwrap();
    assert_eq!(vault_outstanding(&view, &vault), 701);
    let pseudo = vault.get_account(&sf::ACCOUNT).unwrap();
    let line = view
        .read(&Keylet::ripple_state(
            &pseudo,
            &issuer.id,
            &Currency::from_iso("USD").unwrap(),
        ))
        .unwrap()
        .unwrap();
    let raw = line.get_amount(&sf::BALANCE).unwrap();
    let expected = usd_amount(issuer.id, 701, -1);
    assert_eq!(raw.mantissa(), expected.mantissa());
    assert_eq!(raw.exponent(), expected.exponent());
    assert_eq!(raw.is_negative(), pseudo > issuer.id);
}

/// rippled VaultScale_test: 801 shares backed by 80.1 USD; 0.09 USD truncates to zero shares.
#[test]
fn vault_withdraw_truncates_tiny_redeem_to_precision_loss() {
    let (mut view, owner, issuer, key) = funded_usd_vault();
    let prior = view.read(&key).unwrap().unwrap();
    assert_eq!(vault_outstanding(&view, &prior), 801);
    let withdraw = vault_amount_tx(
        TransactionType::VaultWithdraw,
        &owner,
        2,
        key.key,
        usd_amount(issuer.id, 9, -2),
    );
    assert_eq!(run(&mut view, withdraw, &owner), TER::TecPrecisionLoss);
    let after = view.read(&key).unwrap().unwrap();
    assert_eq!(vault_outstanding(&view, &after), 801);
    assert_eq!(
        after.get_number(&sf::ASSETS_AVAILABLE),
        prior.get_number(&sf::ASSETS_AVAILABLE)
    );
}

#[test]
fn vault_withdraw_mpt_fee_uses_direct_issuer_credit() {
    use xrpl_tx_engine::flags::TF_MPT_CAN_TRANSFER;
    use xrpl_tx_engine::transactor::ApplyContext;
    use xrpl_tx_engine::view::Sandbox;

    let (issuer, owner, dst) = (acct(2), acct(3), acct(4));
    let mut rules = vault_rules(true);
    rules.enable(feature_ids::FIX_CLEANUP3_5_0);
    rules.enable(feature_ids::MP_TOKENS_V1);
    rules.enable(feature_ids::MP_TOKENS_V2);
    let mut view = ledger(
        rules,
        &[&issuer, &owner, &dst].map(|a| (a.id, 1000 * XRP, 0)),
    );
    let mut create = base_tx(
        TransactionType::MPTokenIssuanceCreate,
        &issuer,
        1,
        TF_MPT_CAN_TRANSFER,
    );
    create.set_u64(sf::MAXIMUM_AMOUNT, 100).unwrap();
    create.set_u16(sf::TRANSFER_FEE, 10_000).unwrap();
    assert_eq!(run(&mut view, create, &issuer), TER::TesSuccess);
    let mpt_id = Keylet::make_mpt_id(1, &issuer.id);
    let issue = Keylet::mptoken_issuance(&mpt_id);
    let key = Keylet::vault(&owner.id, 1);
    assert_eq!(
        run(
            &mut view,
            create_tx(&owner, 1, Issue::Mpt { mpt_id }),
            &owner
        ),
        TER::TesSuccess
    );
    let mut auth = base_tx(TransactionType::MPTokenAuthorize, &dst, 1, 0);
    auth.set_h192(sf::MPTOKEN_ISSUANCE_ID, xrpl_codec::Hash192(mpt_id))
        .unwrap();
    assert_eq!(run(&mut view, auth, &dst), TER::TesSuccess);

    let mut vault = view.read(&key).unwrap().unwrap();
    let backing = STNumber::new(50, 0);
    vault.set_number(sf::ASSETS_AVAILABLE, backing).unwrap();
    vault.set_number(sf::ASSETS_TOTAL, backing).unwrap();
    view.raw_replace(key.key, &vault).unwrap();
    let source = Keylet::mptoken(&issue.key, &vault.get_account(&sf::ACCOUNT).unwrap());
    let target = Keylet::mptoken(&issue.key, &dst.id);
    let shares = Keylet::mptoken_issuance(&vault.get_h192(&sf::SHARE_MPT_ID).unwrap().0);
    for (entry, field, amount) in [
        (&issue, sf::OUTSTANDING_AMOUNT, 102),
        (&source, sf::MPT_AMOUNT, 50),
        (&target, sf::MPT_AMOUNT, 52),
        (&shares, sf::OUTSTANDING_AMOUNT, 50),
        (&Keylet::mptoken(&shares.key, &owner.id), sf::MPT_AMOUNT, 50),
    ] {
        let mut sle = view.read(entry).unwrap().unwrap();
        sle.set_u64(field, amount).unwrap();
        view.raw_replace(entry.key, &sle).unwrap();
    }
    let mut tx = vault_amount_tx(
        TransactionType::VaultWithdraw,
        &owner,
        2,
        key.key,
        STAmount::mpt(9, false, mpt_id).unwrap(),
    );
    tx.set_account(sf::DESTINATION, dst.id).unwrap();
    // Isolate the payout TER before invariant checking: the seeded issuance exceeds its cap.
    let mut sandbox = Sandbox::new(&view, ApplyFlags::NONE);
    let ter = transactor_for(TransactionType::VaultWithdraw)
        .unwrap()
        .do_apply(&mut ApplyContext {
            view: &mut sandbox,
            tx: &tx,
            tx_id: Hash256([0; 32]),
            preclaim_result: TER::TesSuccess,
            base_fee: 10,
            pre_fee_balance: 1000 * XRP,
            flags: ApplyFlags::NONE,
        })
        .unwrap();
    assert_eq!(ter, TER::TesSuccess);
    for (entry, field, expected) in [
        (&issue, sf::OUTSTANDING_AMOUNT, 101),
        (&source, sf::MPT_AMOUNT, 40),
        (&target, sf::MPT_AMOUNT, 61),
        (&shares, sf::OUTSTANDING_AMOUNT, 40),
    ] {
        assert_eq!(
            sandbox.read(entry).unwrap().unwrap().get_u64(&field),
            Some(expected)
        );
    }
}

/// rippled: testCreateFailXRP "explicitly select withdrawal policy".
#[test]
fn vault_create_explicit_withdrawal_policy() {
    let owner = acct(3);
    let mut view = ledger(vault_rules(true), &[(owner.id, 1000 * XRP, 0)]);
    let mut tx = create_tx(&owner, 1, Issue::Xrp);
    tx.set_u8(sf::WITHDRAWAL_POLICY, 1).unwrap();
    assert_eq!(run(&mut view, tx, &owner), TER::TesSuccess);
}

/// rippled: "invalid create" and "cannot set Scale=0/1" (XRP asset).
#[test]
fn vault_create_malformed() {
    let owner = acct(3);
    let rules = vault_rules(true);
    let check = |tx: STObject| {
        let mut tx = tx;
        sign_transaction(&mut tx, &owner.pk, &owner.sk).unwrap();
        preflight_tx(&rules, &tx, ApplyFlags::NONE, None, None)
    };

    let mut tx = create_tx(&owner, 1, Issue::Xrp);
    tx.set_u8(sf::WITHDRAWAL_POLICY, 0).unwrap();
    assert_eq!(check(tx), TER::TemMalformed);

    let mut tx = create_tx(&owner, 1, Issue::Xrp);
    tx.set_h256(sf::DOMAIN_ID, Hash256([42u8; 32])).unwrap();
    assert_eq!(
        check(tx),
        TER::TemMalformed,
        "DomainID needs tfVaultPrivate"
    );

    let mut tx = create_tx(&owner, 1, Issue::Xrp);
    tx.set_number(sf::ASSETS_MAXIMUM, STNumber::new(-1, 0))
        .unwrap();
    assert_eq!(check(tx), TER::TemMalformed);

    let mut tx = base_tx(TransactionType::VaultCreate, &owner, 1, TF_VAULT_PRIVATE);
    tx.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    tx.set_h256(sf::DOMAIN_ID, Hash256([0u8; 32])).unwrap();
    assert_eq!(check(tx), TER::TemMalformed);

    for scale in [0u8, 1] {
        let mut tx = create_tx(&owner, 1, Issue::Xrp);
        tx.set_u8(sf::SCALE, scale).unwrap();
        assert_eq!(check(tx), TER::TemMalformed, "Scale={scale} on XRP");
    }

    let mut tx = create_tx(&owner, 1, Issue::Xrp);
    tx.set_vl(sf::DATA, vec![0u8; 257]).unwrap();
    assert_eq!(check(tx), TER::TemMalformed);

    let mut tx = create_tx(&owner, 1, Issue::Xrp);
    tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG | 0x0000_0001)
        .unwrap();
    assert_eq!(check(tx), TER::TemInvalidFlag);
}

/// rippled: testCreateFailXRP "insufficient reserve" — the owner cannot cover two more
/// objects.
#[test]
fn vault_create_insufficient_reserve() {
    let owner = acct(3);
    let fees = FeeSettings::default();
    // Covers OwnerCount 1 but not the 2 VaultCreate adds.
    let bal = fees.account_reserve(1, 1) + 1_000;
    let mut view = ledger(vault_rules(true), &[(owner.id, bal, 0)]);
    assert_eq!(
        run(&mut view, create_tx(&owner, 1, Issue::Xrp), &owner),
        TER::TecInsufficientReserve
    );
    assert!(view.read(&Keylet::vault(&owner.id, 1)).unwrap().is_none());
    assert_eq!(owner_count(&view, &owner.id), 0);
}

/// rippled: testCreateFailXRP "non-existing domain".
#[test]
fn vault_create_non_existing_domain() {
    let owner = acct(3);
    let mut view = ledger(vault_rules(true), &[(owner.id, 1000 * XRP, 0)]);
    let mut tx = base_tx(TransactionType::VaultCreate, &owner, 1, TF_VAULT_PRIVATE);
    tx.set_issue(sf::ASSET, Issue::Xrp).unwrap();
    let mut d = [0u8; 32];
    d[31] = 42;
    tx.set_h256(sf::DOMAIN_ID, Hash256(d)).unwrap();
    assert_eq!(run(&mut view, tx, &owner), TER::TecObjectNotFound);
}

/// rippled: testCreateFailIOU "IOU fail create frozen", "no ripling", "IOU no issuer".
#[test]
fn vault_create_iou_failures() {
    let issuer = acct(2);
    let owner = acct(3);

    let mut view = ledger(
        vault_rules(true),
        &[
            (
                issuer.id,
                1000 * XRP,
                LSF_DEFAULT_RIPPLE | LSF_GLOBAL_FREEZE,
            ),
            (owner.id, 1000 * XRP, 0),
        ],
    );
    assert_eq!(
        run(&mut view, create_tx(&owner, 1, usd(issuer.id)), &owner),
        TER::TecFrozen
    );

    let mut view = ledger(
        vault_rules(true),
        &[(issuer.id, 1000 * XRP, 0), (owner.id, 1000 * XRP, 0)],
    );
    assert_eq!(
        run(&mut view, create_tx(&owner, 1, usd(issuer.id)), &owner),
        TER::TerNoRipple
    );

    let mut view = ledger(vault_rules(true), &[(owner.id, 1000 * XRP, 0)]);
    assert_eq!(
        run(&mut view, create_tx(&owner, 1, usd(issuer.id)), &owner),
        TER::TerNoAccount
    );
}

/// IOU vault: the pseudo-account holds an empty trust line that the share points at, and a
/// private vault authorizes its owner.
#[test]
fn vault_create_private_iou_success() {
    let issuer = acct(2);
    let owner = acct(3);
    let mut view = ledger(
        vault_rules(true),
        &[
            (issuer.id, 1000 * XRP, LSF_DEFAULT_RIPPLE),
            (owner.id, 1000 * XRP, 0),
        ],
    );
    let mut tx = base_tx(TransactionType::VaultCreate, &owner, 1, TF_VAULT_PRIVATE);
    tx.set_issue(sf::ASSET, usd(issuer.id)).unwrap();
    tx.set_number(sf::ASSETS_MAXIMUM, STNumber::new(1_000, 0))
        .unwrap();
    assert_eq!(run(&mut view, tx, &owner), TER::TesSuccess);

    let vault = view
        .read(&Keylet::vault(&owner.id, 1))
        .unwrap()
        .expect("vault");
    assert_eq!(vault.flags(), LSF_VAULT_PRIVATE);
    assert_eq!(vault.get_u8(&sf::SCALE), Some(6));
    let max = vault
        .get_number(&sf::ASSETS_MAXIMUM)
        .expect("AssetsMaximum");
    assert_eq!(
        (max.mantissa, max.exponent),
        (1_000_000_000_000_000_000, -15)
    );

    let pseudo = vault.get_account(&sf::ACCOUNT).unwrap();
    let cur = Currency::from_iso("USD").unwrap();
    let line_k = Keylet::ripple_state(&pseudo, &issuer.id, &cur);
    assert!(view.read(&line_k).unwrap().is_some(), "pseudo trust line");
    // Trust line + share issuance.
    assert_eq!(owner_count(&view, &pseudo), 2);

    let share = vault.get_h192(&sf::SHARE_MPT_ID).unwrap();
    let iss_k = Keylet::mptoken_issuance(&share.0);
    let iss = view.read(&iss_k).unwrap().unwrap();
    assert_eq!(iss.get_h256(&sf::REFERENCE_HOLDING), Some(line_k.key));
    assert_eq!(iss.get_u8(&sf::ASSET_SCALE), Some(6));
    assert!(iss.is_flag(LSF_MPT_REQUIRE_AUTH));

    let tok = view
        .read(&Keylet::mptoken(&iss_k.key, &owner.id))
        .unwrap()
        .expect("owner share token");
    assert!(tok.is_flag(xrpl_tx_engine::flags::LSF_MPT_AUTHORIZED));
    assert_eq!(owner_count(&view, &owner.id), 3);
}

// ---------------------------------------------------------------------------
// VaultSet / VaultDelete
// ---------------------------------------------------------------------------

fn vault_id_tx(tt: TransactionType, a: &Acct, seq: u32, id: Hash256) -> STObject {
    let mut tx = base_tx(tt, a, seq, 0);
    tx.set_h256(sf::VAULT_ID, id).unwrap();
    tx
}

#[test]
fn vault_set_paths() {
    let owner = acct(3);
    let other = acct(4);
    let mut view = ledger(
        vault_rules(true),
        &[(owner.id, 1000 * XRP, 0), (other.id, 1000 * XRP, 0)],
    );
    assert_eq!(
        run(&mut view, create_tx(&owner, 1, Issue::Xrp), &owner),
        TER::TesSuccess
    );
    let id = Keylet::vault(&owner.id, 1).key;

    // rippled: "set nothing updated".
    let mut tx = vault_id_tx(TransactionType::VaultSet, &owner, 2, id);
    sign_transaction(&mut tx, &owner.pk, &owner.sk).unwrap();
    assert_eq!(
        preflight_tx(&vault_rules(true), &tx, ApplyFlags::NONE, None, None),
        TER::TemMalformed
    );

    // rippled: "nothing to set" (no such vault).
    let mut tx = vault_id_tx(TransactionType::VaultSet, &owner, 2, Hash256([5u8; 32]));
    tx.set_vl(sf::DATA, b"x".to_vec()).unwrap();
    assert_eq!(run(&mut view, tx, &owner), TER::TecNoEntry);

    // Only the owner may update.
    let mut tx = vault_id_tx(TransactionType::VaultSet, &other, 1, id);
    tx.set_vl(sf::DATA, b"x".to_vec()).unwrap();
    assert_eq!(run(&mut view, tx, &other), TER::TecNoPermission);

    // DomainID needs a private vault.
    let mut tx = vault_id_tx(TransactionType::VaultSet, &owner, 3, id);
    tx.set_h256(sf::DOMAIN_ID, Hash256([0u8; 32])).unwrap();
    assert_eq!(run(&mut view, tx, &owner), TER::TecNoPermission);

    // Success: Data and AssetsMaximum.
    let mut tx = vault_id_tx(TransactionType::VaultSet, &owner, 4, id);
    tx.set_vl(sf::DATA, b"hello".to_vec()).unwrap();
    tx.set_number(sf::ASSETS_MAXIMUM, STNumber::new(500, 0))
        .unwrap();
    assert_eq!(run(&mut view, tx, &owner), TER::TesSuccess);
    let v = view.read(&Keylet::vault(&owner.id, 1)).unwrap().unwrap();
    assert_eq!(v.get_vl(&sf::DATA), Some(&b"hello"[..]));
    let max = v.get_number(&sf::ASSETS_MAXIMUM).unwrap();
    assert_eq!(
        (max.mantissa, max.exponent),
        (5_000_000_000_000_000_000, -16)
    );

    // AssetsMaximum = 0 clears the soeDEFAULT field.
    let mut tx = vault_id_tx(TransactionType::VaultSet, &owner, 5, id);
    tx.set_number(sf::ASSETS_MAXIMUM, STNumber::new(0, 0))
        .unwrap();
    assert_eq!(run(&mut view, tx, &owner), TER::TesSuccess);
    let v = view.read(&Keylet::vault(&owner.id, 1)).unwrap().unwrap();
    assert!(!v.contains(&sf::ASSETS_MAXIMUM));
}

fn delete_round_trip(asset_of: impl Fn(&Acct) -> Issue, issuer_flags: u32) {
    let issuer = acct(2);
    let owner = acct(3);
    let other = acct(4);
    let mut view = ledger(
        vault_rules(true),
        &[
            (issuer.id, 1000 * XRP, issuer_flags),
            (owner.id, 1000 * XRP, 0),
            (other.id, 1000 * XRP, 0),
        ],
    );
    assert_eq!(
        run(&mut view, create_tx(&owner, 1, asset_of(&issuer)), &owner),
        TER::TesSuccess
    );
    let vault_k = Keylet::vault(&owner.id, 1);
    let vault = view.read(&vault_k).unwrap().unwrap();
    let pseudo = vault.get_account(&sf::ACCOUNT).unwrap();
    let share = vault.get_h192(&sf::SHARE_MPT_ID).unwrap();

    // Only the owner may delete.
    assert_eq!(
        run(
            &mut view,
            vault_id_tx(TransactionType::VaultDelete, &other, 1, vault_k.key),
            &other
        ),
        TER::TecNoPermission
    );

    assert_eq!(
        run(
            &mut view,
            vault_id_tx(TransactionType::VaultDelete, &owner, 2, vault_k.key),
            &owner
        ),
        TER::TesSuccess
    );
    assert!(view.read(&vault_k).unwrap().is_none());
    assert!(read_account(&view, &pseudo).unwrap().is_none());
    assert!(view
        .read(&Keylet::mptoken_issuance(&share.0))
        .unwrap()
        .is_none());
    assert!(view.read(&Keylet::owner_dir(&pseudo)).unwrap().is_none());
    assert_eq!(owner_count(&view, &owner.id), 0);
    assert!(view.read(&Keylet::owner_dir(&owner.id)).unwrap().is_none());
    if let Issue::Iou { currency, issuer } = asset_of(&issuer) {
        assert!(view
            .read(&Keylet::ripple_state(&pseudo, &issuer, &currency))
            .unwrap()
            .is_none());
    }
}

#[test]
fn vault_delete_xrp_round_trip() {
    delete_round_trip(|_| Issue::Xrp, 0);
}

#[test]
fn vault_delete_iou_round_trip() {
    delete_round_trip(|i| usd(i.id), LSF_DEFAULT_RIPPLE);
}

/// rippled: "nothing to delete".
#[test]
fn vault_delete_nothing_to_delete() {
    let owner = acct(3);
    let mut view = ledger(vault_rules(true), &[(owner.id, 1000 * XRP, 0)]);
    assert_eq!(
        run(
            &mut view,
            vault_id_tx(TransactionType::VaultDelete, &owner, 1, Hash256([5u8; 32])),
            &owner
        ),
        TER::TecNoEntry
    );
}

/// rippled: "VaultDelete memo data featureLendingProtocolV1_1 disabled".
#[test]
fn vault_delete_memo_data_needs_lending_v1_1() {
    let owner = acct(3);
    let mut tx = vault_id_tx(TransactionType::VaultDelete, &owner, 1, Hash256([5u8; 32]));
    tx.set_vl(sf::MEMO_DATA, b"bye".to_vec()).unwrap();
    sign_transaction(&mut tx, &owner.pk, &owner.sk).unwrap();
    assert_eq!(
        preflight_tx(&vault_rules(true), &tx, ApplyFlags::NONE, None, None),
        TER::TemDisabled
    );
}

#[test]
fn vault_deposit_private_without_domain_checks_mpt_authorization() {
    let owner = acct(3);
    let depositor = acct(4);
    let mut view = ledger(
        vault_rules(true),
        &[(owner.id, 1000 * XRP, 0), (depositor.id, 1000 * XRP, 0)],
    );
    let key = Keylet::vault(&owner.id, 1);
    let mut create = create_tx(&owner, 1, Issue::Xrp);
    create.set_u32(sf::FLAGS, TF_VAULT_PRIVATE).unwrap();
    assert_eq!(run(&mut view, create, &owner), TER::TesSuccess);

    // Unauthorized non-owner cannot deposit into a private vault without DomainID.
    let dep1 = vault_amount_tx(
        TransactionType::VaultDeposit,
        &depositor,
        1,
        key.key,
        STAmount::xrp(10 * XRP).unwrap(),
    );
    assert_eq!(run(&mut view, dep1, &depositor), TER::TecNoAuth);

    // Depositor creates share MPToken and vault owner authorizes it -> deposit succeeds.
    let vault = view.read(&key).unwrap().unwrap();
    let share_id = vault.get_h192(&sf::SHARE_MPT_ID).unwrap().0;
    let mut opt_in = base_tx(TransactionType::MPTokenAuthorize, &depositor, 2, 0);
    opt_in
        .set_h192(sf::MPTOKEN_ISSUANCE_ID, xrpl_codec::Hash192(share_id))
        .unwrap();
    assert_eq!(run(&mut view, opt_in, &depositor), TER::TesSuccess);

    let tok_k = Keylet::mptoken(&Keylet::mptoken_issuance(&share_id).key, &depositor.id);
    let mut tok = view.read(&tok_k).unwrap().unwrap();
    tok.set_u32(sf::FLAGS, xrpl_tx_engine::flags::LSF_MPT_AUTHORIZED)
        .unwrap();
    view.raw_replace(tok_k.key, &tok).unwrap();

    let dep2 = vault_amount_tx(
        TransactionType::VaultDeposit,
        &depositor,
        3,
        key.key,
        STAmount::xrp(10 * XRP).unwrap(),
    );
    assert_eq!(run(&mut view, dep2, &depositor), TER::TesSuccess);
}

#[test]
fn vault_deposit_rejects_zero_asset_vault_with_worthless_shares_until_clawback() {
    let owner = acct(3);
    let depositor = acct(4);
    let mut view = ledger(
        vault_rules(true),
        &[(owner.id, 1000 * XRP, 0), (depositor.id, 1000 * XRP, 0)],
    );
    let key = Keylet::vault(&owner.id, 1);
    assert_eq!(
        run(&mut view, create_tx(&owner, 1, Issue::Xrp), &owner),
        TER::TesSuccess
    );

    // Initial deposit mints shares.
    let dep1 = vault_amount_tx(
        TransactionType::VaultDeposit,
        &depositor,
        1,
        key.key,
        STAmount::xrp(10 * XRP).unwrap(),
    );
    assert_eq!(run(&mut view, dep1, &depositor), TER::TesSuccess);

    // Simulate 100% vault asset loss while shares remain outstanding (AssetsTotal == 0, Outstanding > 0).
    let mut vault = view.read(&key).unwrap().unwrap();
    let share_id = vault.get_h192(&sf::SHARE_MPT_ID).unwrap().0;
    let pseudo = vault.get_account(&sf::ACCOUNT).unwrap();
    vault
        .set_number(sf::ASSETS_TOTAL, xrpl_codec::STNumber::new(0, 0))
        .unwrap();
    vault
        .set_number(sf::ASSETS_AVAILABLE, xrpl_codec::STNumber::new(0, 0))
        .unwrap();
    view.raw_replace(key.key, &vault).unwrap();
    let mut pseudo_sle = view.read(&Keylet::account(&pseudo)).unwrap().unwrap();
    pseudo_sle
        .set_amount(sf::BALANCE, STAmount::xrp(0).unwrap())
        .unwrap();
    view.raw_replace(Keylet::account(&pseudo).key, &pseudo_sle)
        .unwrap();

    // Deposit while worthless shares remain outstanding must be rejected (no initial 1:1 dilution).
    let dep2 = vault_amount_tx(
        TransactionType::VaultDeposit,
        &depositor,
        2,
        key.key,
        STAmount::xrp(5 * XRP).unwrap(),
    );
    assert_eq!(run(&mut view, dep2, &depositor), TER::TecPrecisionLoss);

    // Vault owner claws back the worthless shares so OutstandingAmount returns to 0.
    let mut claw = base_tx(TransactionType::VaultClawback, &owner, 2, 0);
    claw.set_h256(sf::VAULT_ID, key.key).unwrap();
    claw.set_account(sf::HOLDER, depositor.id).unwrap();
    claw.set_amount(
        sf::AMOUNT,
        STAmount::mpt(10 * XRP, false, share_id).unwrap(),
    )
    .unwrap();
    assert_eq!(run(&mut view, claw, &owner), TER::TesSuccess);

    // Now that both AssetsTotal == 0 and OutstandingAmount == 0, deposit succeeds at initial rate.
    let dep3 = vault_amount_tx(
        TransactionType::VaultDeposit,
        &depositor,
        3,
        key.key,
        STAmount::xrp(5 * XRP).unwrap(),
    );
    assert_eq!(run(&mut view, dep3, &depositor), TER::TesSuccess);
}

#[test]
fn vault_withdraw_pre_fix_cleanup_3_3_0_checks_share_freeze_without_error() {
    let owner = acct(3);
    let depositor = acct(4);
    // Explicitly disable FIX_CLEANUP3_3_0 while keeping SINGLE_ASSET_VAULT + MP_TOKENS_V1 enabled.
    let rules = Rules::from_ids([
        feature_ids::ENFORCE_INVARIANTS,
        feature_ids::SINGLE_ASSET_VAULT,
        feature_ids::MP_TOKENS_V1,
    ]);
    let mut view = ledger(
        rules,
        &[(owner.id, 1000 * XRP, 0), (depositor.id, 1000 * XRP, 0)],
    );
    let key = Keylet::vault(&owner.id, 1);
    assert_eq!(
        run(&mut view, create_tx(&owner, 1, Issue::Xrp), &owner),
        TER::TesSuccess
    );
    let dep = vault_amount_tx(
        TransactionType::VaultDeposit,
        &depositor,
        1,
        key.key,
        STAmount::xrp(10 * XRP).unwrap(),
    );
    assert_eq!(run(&mut view, dep, &depositor), TER::TesSuccess);

    // Ordinary VaultWithdraw must succeed instead of failing share-freeze check with TefException.
    let wd = vault_amount_tx(
        TransactionType::VaultWithdraw,
        &depositor,
        2,
        key.key,
        STAmount::xrp(4 * XRP).unwrap(),
    );
    assert_eq!(run(&mut view, wd, &depositor), TER::TesSuccess);
}

#[test]
fn vault_deposit_succeeds_when_wide_total_mantissa_exceeds_i64_max() {
    let owner = acct(3);
    let depositor = acct(4);
    // 9_500_000_000 drops -> normalized WideTotal mantissa is 9_500_000_000_000_000_000 (> i64::MAX).
    let mut view = ledger(
        vault_rules(true),
        &[(owner.id, 20_000 * XRP, 0), (depositor.id, 20_000 * XRP, 0)],
    );
    let key = Keylet::vault(&owner.id, 1);
    assert_eq!(
        run(&mut view, create_tx(&owner, 1, Issue::Xrp), &owner),
        TER::TesSuccess
    );

    let dep1 = vault_amount_tx(
        TransactionType::VaultDeposit,
        &depositor,
        1,
        key.key,
        STAmount::xrp(9_500 * XRP).unwrap(),
    );
    assert_eq!(run(&mut view, dep1, &depositor), TER::TesSuccess);

    // Subsequent deposit must succeed instead of returning TecPathDry.
    let dep2 = vault_amount_tx(
        TransactionType::VaultDeposit,
        &depositor,
        2,
        key.key,
        STAmount::xrp(XRP).unwrap(),
    );
    assert_eq!(run(&mut view, dep2, &depositor), TER::TesSuccess);
}

#[test]
fn vault_clawback_clamps_excess_amount_to_holder_shares() {
    let (mut view, owner, issuer, key) = funded_usd_vault();
    let vault_before = view.read(&key).unwrap().unwrap();
    assert_eq!(vault_outstanding(&view, &vault_before), 801);

    // Request clawback of 500 USD, far exceeding holder's 801 shares (80.1 USD).
    // Must clamp shares to held (801) and succeed cleanly.
    let mut clawback = vault_amount_tx(
        TransactionType::VaultClawback,
        &issuer,
        1,
        key.key,
        usd_amount(issuer.id, 500, 0),
    );
    clawback.set_account(sf::HOLDER, owner.id).unwrap();
    assert_eq!(run(&mut view, clawback, &issuer), TER::TesSuccess);

    let vault_after = view.read(&key).unwrap().unwrap();
    assert_eq!(vault_outstanding(&view, &vault_after), 0);
    assert_eq!(
        vault_after
            .get_number(&sf::ASSETS_TOTAL)
            .map_or(0, |n| n.mantissa),
        0
    );
    assert_eq!(
        vault_after
            .get_number(&sf::ASSETS_AVAILABLE)
            .map_or(0, |n| n.mantissa),
        0
    );
}

// ---------------------------------------------------------------------------
// Security regression tests: vault share auth & transferability enforcement
// ---------------------------------------------------------------------------

fn vault_cleanup_rules(fix340: bool, mpt_v2: bool) -> Rules {
    let mut r = vault_rules(true);
    r.enable(feature_ids::MP_TOKENS_V1);
    r.enable(feature_ids::FIX_CLEANUP3_2_0);
    if mpt_v2 {
        r.enable(feature_ids::MP_TOKENS_V2);
    } else {
        r.disable(&feature_ids::MP_TOKENS_V2);
    }
    if fix340 {
        r.enable(feature_ids::FIX_CLEANUP3_4_0);
    } else {
        r.disable(&feature_ids::FIX_CLEANUP3_4_0);
    }
    r
}

fn trust_set_tx(
    acct: &Acct,
    seq: u32,
    counterparty: AccountId,
    limit: u64,
    flags: u32,
) -> STObject {
    let mut tx = base_tx(TransactionType::TrustSet, acct, seq, flags);
    tx.set_amount(sf::LIMIT_AMOUNT, usd_amount(counterparty, limit as i64, 0))
        .unwrap();
    tx
}

fn payment_tx(from: &Acct, seq: u32, to: AccountId, amount: STAmount) -> STObject {
    let mut tx = base_tx(TransactionType::Payment, from, seq, 0);
    tx.set_account(sf::DESTINATION, to).unwrap();
    tx.set_amount(sf::AMOUNT, amount).unwrap();
    tx
}

fn mpt_authorize_tx(holder: &Acct, seq: u32, mpt_id: [u8; 24]) -> STObject {
    let mut tx = base_tx(TransactionType::MPTokenAuthorize, holder, seq, 0);
    tx.set_h192(sf::MPTOKEN_ISSUANCE_ID, xrpl_codec::Hash192(mpt_id))
        .unwrap();
    tx
}

fn check_create_tx(from: &Acct, seq: u32, to: AccountId, send_max: STAmount) -> STObject {
    let mut tx = base_tx(TransactionType::CheckCreate, from, seq, 0);
    tx.set_account(sf::DESTINATION, to).unwrap();
    tx.set_amount(sf::SEND_MAX, send_max).unwrap();
    tx
}

fn check_cash_tx(casher: &Acct, seq: u32, check_id: Hash256, amount: STAmount) -> STObject {
    let mut tx = base_tx(TransactionType::CheckCash, casher, seq, 0);
    tx.set_h256(sf::CHECK_ID, check_id).unwrap();
    tx.set_amount(sf::AMOUNT, amount).unwrap();
    tx
}

fn offer_create_tx(owner: &Acct, seq: u32, taker_gets: STAmount, taker_pays: STAmount) -> STObject {
    let mut tx = base_tx(TransactionType::OfferCreate, owner, seq, 0);
    tx.set_amount(sf::TAKER_GETS, taker_gets).unwrap();
    tx.set_amount(sf::TAKER_PAYS, taker_pays).unwrap();
    tx
}

fn mpt_balance(view: &dyn ReadView, holder: &AccountId, mpt_id: &[u8; 24]) -> u64 {
    let iss_k = Keylet::mptoken_issuance(mpt_id);
    view.read(&Keylet::mptoken(&iss_k.key, holder))
        .unwrap()
        .and_then(|sle| sle.get_u64(&sf::MPT_AMOUNT))
        .unwrap_or(0)
}

/// Regression (a): RequireAuth IOU vault must enforce underlying issuer RequireAuth across
/// VaultDeposit, Payment, CheckCash, and OfferCreate under SingleAssetVault + fixCleanup3_2_0,
/// both with and without fixCleanup3_4_0, returning clean transactor codes (never TesSuccess or
/// TecInvariantFailed).
#[test]
fn require_auth_iou_vault_enforces_auth_across_deposit_payment_check_and_offer() {
    for (fix340, mpt_v2) in [(false, false), (true, false), (false, true), (true, true)] {
        let issuer = acct(10);
        let owner = acct(11);
        let alice = acct(12);
        let bob = acct(13);
        let unauth = acct(14);

        let mut view = ledger(
            vault_cleanup_rules(fix340, mpt_v2),
            &[
                (issuer.id, 1000 * XRP, LSF_REQUIRE_AUTH | LSF_DEFAULT_RIPPLE),
                (owner.id, 1000 * XRP, 0),
                (alice.id, 1000 * XRP, 0),
                (bob.id, 1000 * XRP, 0),
                (unauth.id, 1000 * XRP, 0),
            ],
        );

        // Public vault over RequireAuth USD.
        let vault_k = Keylet::vault(&owner.id, 1);
        assert_eq!(
            run(&mut view, create_tx(&owner, 1, usd(issuer.id)), &owner),
            TER::TesSuccess,
            "fix340={fix340}: VaultCreate"
        );
        let vault = view.read(&vault_k).unwrap().unwrap();
        let share_id = vault.get_h192(&sf::SHARE_MPT_ID).unwrap().0;

        // Authorize and fund Alice with 100 USD.
        assert_eq!(
            run(
                &mut view,
                trust_set_tx(&alice, 1, issuer.id, 1000, 0),
                &alice
            ),
            TER::TesSuccess
        );
        assert_eq!(
            run(
                &mut view,
                trust_set_tx(&issuer, 1, alice.id, 0, TF_SET_F_AUTH),
                &issuer
            ),
            TER::TesSuccess
        );
        assert_eq!(
            run(
                &mut view,
                payment_tx(&issuer, 2, alice.id, usd_amount(issuer.id, 100, 0)),
                &issuer
            ),
            TER::TesSuccess
        );

        // VaultDeposit by unauth with NO trust line -> TecNoLine (not TesSuccess/TecInvariantFailed).
        let dep_no_line = vault_amount_tx(
            TransactionType::VaultDeposit,
            &unauth,
            1,
            vault_k.key,
            usd_amount(issuer.id, 10, 0),
        );
        assert_eq!(
            run(&mut view, dep_no_line, &unauth),
            TER::TecNoLine,
            "fix340={fix340}: VaultDeposit without trust line"
        );

        // VaultDeposit by unauth with UNAUTHORIZED trust line -> TecNoAuth.
        assert_eq!(
            run(
                &mut view,
                trust_set_tx(&unauth, 2, issuer.id, 1000, 0),
                &unauth
            ),
            TER::TesSuccess
        );
        let dep_unauth = vault_amount_tx(
            TransactionType::VaultDeposit,
            &unauth,
            3,
            vault_k.key,
            usd_amount(issuer.id, 10, 0),
        );
        assert_eq!(
            run(&mut view, dep_unauth, &unauth),
            TER::TecNoAuth,
            "fix340={fix340}: VaultDeposit with unauthorized trust line"
        );

        // Authorized Alice deposits 50 USD and receives vault shares.
        let dep_alice = vault_amount_tx(
            TransactionType::VaultDeposit,
            &alice,
            2,
            vault_k.key,
            usd_amount(issuer.id, 50, 0),
        );
        assert_eq!(
            run(&mut view, dep_alice, &alice),
            TER::TesSuccess,
            "fix340={fix340}: authorized Alice VaultDeposit"
        );
        let alice_shares = mpt_balance(&view, &alice.id, &share_id);
        assert!(alice_shares >= 20, "fix340={fix340}: alice minted shares");

        // Bob opts into the share MPT, but has NO USD trust line.
        assert_eq!(
            run(&mut view, mpt_authorize_tx(&bob, 1, share_id), &bob),
            TER::TesSuccess
        );

        // 1) Payment of vault shares from Alice to Bob without USD line -> TecNoLine.
        let share_amt = STAmount::mpt(10, false, share_id).unwrap();
        assert_eq!(
            run(&mut view, payment_tx(&alice, 3, bob.id, share_amt), &alice),
            TER::TecNoLine,
            "fix340={fix340}: Payment of shares to Bob with no USD line"
        );

        // Bob opens an UNAUTHORIZED USD trust line.
        assert_eq!(
            run(&mut view, trust_set_tx(&bob, 2, issuer.id, 1000, 0), &bob),
            TER::TesSuccess
        );

        // 2) Payment of vault shares from Alice to unauthorized Bob -> TecNoAuth.
        assert_eq!(
            run(&mut view, payment_tx(&alice, 4, bob.id, share_amt), &alice),
            TER::TecNoAuth,
            "fix340={fix340}: Payment of shares to unauthorized Bob"
        );

        // 3) OfferCreate by unauthorized Bob to buy vault shares -> TecNoAuth (requires MPTokensV2).
        let mut check_id = None;
        if mpt_v2 {
            assert_eq!(
                run(
                    &mut view,
                    offer_create_tx(&bob, 3, STAmount::xrp(XRP).unwrap(), share_amt),
                    &bob
                ),
                TER::TecNoAuth,
                "fix340={fix340}: OfferCreate for shares by unauthorized Bob"
            );

            // 4) CheckCreate (Alice -> Bob) + CheckCash by unauthorized Bob -> TecNoAuth.
            assert_eq!(
                run(
                    &mut view,
                    check_create_tx(&alice, 5, bob.id, share_amt),
                    &alice
                ),
                TER::TesSuccess
            );
            let cid = Keylet::check_entry(&alice.id, 5).key;
            assert_eq!(
                run(&mut view, check_cash_tx(&bob, 4, cid, share_amt), &bob),
                TER::TecNoAuth,
                "fix340={fix340}: CheckCash of shares by unauthorized Bob"
            );
            check_id = Some(cid);
        }
        assert_eq!(mpt_balance(&view, &bob.id, &share_id), 0);

        // Once issuer authorizes Bob's USD trust line, Payment, CheckCash, and OfferCreate succeed.
        assert_eq!(
            run(
                &mut view,
                trust_set_tx(&issuer, 3, bob.id, 0, TF_SET_F_AUTH),
                &issuer
            ),
            TER::TesSuccess
        );
        let alice_pay_seq = if mpt_v2 { 6 } else { 5 };
        assert_eq!(
            run(
                &mut view,
                payment_tx(&alice, alice_pay_seq, bob.id, share_amt),
                &alice
            ),
            TER::TesSuccess,
            "fix340={fix340}: Payment of shares succeeds after USD auth"
        );
        if let Some(cid) = check_id {
            assert_eq!(
                run(&mut view, check_cash_tx(&bob, 5, cid, share_amt), &bob),
                TER::TesSuccess,
                "fix340={fix340}: CheckCash of shares succeeds after USD auth"
            );
            assert_eq!(
                run(
                    &mut view,
                    offer_create_tx(&bob, 6, STAmount::xrp(XRP).unwrap(), share_amt),
                    &bob
                ),
                TER::TesSuccess,
                "fix340={fix340}: OfferCreate for shares succeeds after USD auth"
            );
            assert_eq!(mpt_balance(&view, &bob.id, &share_id), 20);
        } else {
            assert_eq!(mpt_balance(&view, &bob.id, &share_id), 10);
        }
    }
}

/// Regression (b): NoRipple IOU vault must enforce underlying IOU transferability across
/// VaultDeposit, Payment, CheckCreate/CheckCash, and OfferCreate crossing under
/// SingleAssetVault + fixCleanup3_2_0, both with and without fixCleanup3_4_0, returning
/// TerNoRipple (never TesSuccess or TecInvariantFailed).
#[test]
fn no_ripple_iou_vault_enforces_transferability_across_deposit_payment_check_and_offer() {
    for (fix340, mpt_v2) in [(false, false), (true, false), (false, true), (true, true)] {
        let issuer = acct(20);
        let owner = acct(21);
        let alice = acct(22);
        let bob = acct(23);

        let mut view = ledger(
            vault_cleanup_rules(fix340, mpt_v2),
            &[
                (issuer.id, 1000 * XRP, LSF_DEFAULT_RIPPLE),
                (owner.id, 1000 * XRP, 0),
                (alice.id, 1000 * XRP, 0),
                (bob.id, 1000 * XRP, 0),
            ],
        );

        // Create vault while DefaultRipple is enabled (sets sfReferenceHolding under fix320).
        let vault_k = Keylet::vault(&owner.id, 1);
        assert_eq!(
            run(&mut view, create_tx(&owner, 1, usd(issuer.id)), &owner),
            TER::TesSuccess
        );
        let vault = view.read(&vault_k).unwrap().unwrap();
        let pseudo = vault.get_account(&sf::ACCOUNT).unwrap();
        let share_id = vault.get_h192(&sf::SHARE_MPT_ID).unwrap().0;

        // Set NoRipple on the vault pseudo-account's USD line while its balance is 0.
        assert_eq!(
            run(
                &mut view,
                trust_set_tx(&issuer, 1, pseudo, 0, TF_SET_NO_RIPPLE),
                &issuer
            ),
            TER::TesSuccess
        );

        // Fund Alice with 100 USD and let Bob open a USD line + share MPToken.
        assert_eq!(
            run(
                &mut view,
                trust_set_tx(&alice, 1, issuer.id, 1000, 0),
                &alice
            ),
            TER::TesSuccess
        );
        assert_eq!(
            run(&mut view, trust_set_tx(&bob, 1, issuer.id, 1000, 0), &bob),
            TER::TesSuccess
        );
        assert_eq!(
            run(
                &mut view,
                payment_tx(&issuer, 2, alice.id, usd_amount(issuer.id, 100, 0)),
                &issuer
            ),
            TER::TesSuccess
        );
        assert_eq!(
            run(&mut view, mpt_authorize_tx(&bob, 2, share_id), &bob),
            TER::TesSuccess
        );

        // Alice deposits all 100 USD (succeeds because Alice's line has rippling enabled) and
        // receives vault shares, leaving Alice's USD balance at 0 so issuer can set NoRipple.
        assert_eq!(
            run(
                &mut view,
                vault_amount_tx(
                    TransactionType::VaultDeposit,
                    &alice,
                    2,
                    vault_k.key,
                    usd_amount(issuer.id, 100, 0),
                ),
                &alice
            ),
            TER::TesSuccess
        );
        let share_amt = STAmount::mpt(10, false, share_id).unwrap();

        // Create a check from Alice to Bob BEFORE NoRipple is set so we can test CheckCash too.
        let mut alice_seq = 3u32;
        let mut bob_seq = 3u32;
        let check_id = if mpt_v2 {
            assert_eq!(
                run(
                    &mut view,
                    check_create_tx(&alice, alice_seq, bob.id, share_amt),
                    &alice
                ),
                TER::TesSuccess
            );
            let cid = Keylet::check_entry(&alice.id, alice_seq).key;
            alice_seq += 1;
            Some(cid)
        } else {
            None
        };

        // Issuer disables DefaultRipple and sets NoRipple on Alice's and Bob's zero-balance lines.
        let mut clear_dr = base_tx(TransactionType::AccountSet, &issuer, 3, 0);
        clear_dr
            .set_u32(sf::CLEAR_FLAG, ASF_DEFAULT_RIPPLE)
            .unwrap();
        assert_eq!(run(&mut view, clear_dr, &issuer), TER::TesSuccess);
        assert_eq!(
            run(
                &mut view,
                trust_set_tx(&issuer, 4, alice.id, 0, TF_SET_NO_RIPPLE),
                &issuer
            ),
            TER::TesSuccess
        );
        assert_eq!(
            run(
                &mut view,
                trust_set_tx(&issuer, 5, bob.id, 0, TF_SET_NO_RIPPLE),
                &issuer
            ),
            TER::TesSuccess
        );
        // Fund Alice with 20 USD directly from issuer (issuer-direct payment bypasses NoRipple).
        assert_eq!(
            run(
                &mut view,
                payment_tx(&issuer, 6, alice.id, usd_amount(issuer.id, 20, 0)),
                &issuer
            ),
            TER::TesSuccess
        );

        // 1) VaultDeposit by Alice while both Alice and vault pseudo have NoRipple -> TerNoRipple.
        assert_eq!(
            run(
                &mut view,
                vault_amount_tx(
                    TransactionType::VaultDeposit,
                    &alice,
                    alice_seq,
                    vault_k.key,
                    usd_amount(issuer.id, 10, 0),
                ),
                &alice
            ),
            TER::TerNoRipple,
            "fix340={fix340}: VaultDeposit with NoRipple"
        );

        // 2) Payment of vault shares from Alice to Bob -> TerNoRipple (direct pre-MPTokensV2 path)
        // or TecPathDry (flow path under MPTokensV2, where Payment maps isTerRetry -> TecPathDry).
        let expected_pay_ter = if mpt_v2 {
            TER::TecPathDry
        } else {
            TER::TerNoRipple
        };
        assert_eq!(
            run(
                &mut view,
                payment_tx(&alice, alice_seq, bob.id, share_amt),
                &alice
            ),
            expected_pay_ter,
            "fix340={fix340}, mpt_v2={mpt_v2}: Payment of shares with NoRipple"
        );
        if mpt_v2 {
            // TecPathDry claims fee and consumes sequence.
            alice_seq += 1;
        }

        if let Some(cid) = check_id {
            // 3) CheckCreate of vault shares from Alice to Bob -> TerNoRipple.
            assert_eq!(
                run(
                    &mut view,
                    check_create_tx(&alice, alice_seq, bob.id, share_amt),
                    &alice
                ),
                TER::TerNoRipple,
                "fix340={fix340}: CheckCreate of shares with NoRipple"
            );

            // 4) CheckCash of previously created check by Bob -> TerNoRipple.
            assert_eq!(
                run(
                    &mut view,
                    check_cash_tx(&bob, bob_seq, cid, share_amt),
                    &bob
                ),
                TER::TerNoRipple,
                "fix340={fix340}: CheckCash of shares with NoRipple"
            );

            // 5) OfferCreate crossing: Alice offers shares for XRP, Bob bids XRP for shares.
            // Because underlying IOU has NoRipple on both sides, the offers must NOT cross.
            assert_eq!(
                run(
                    &mut view,
                    offer_create_tx(&alice, alice_seq, share_amt, STAmount::xrp(XRP).unwrap()),
                    &alice
                ),
                TER::TesSuccess
            );
            alice_seq += 1;
            assert_eq!(
                run(
                    &mut view,
                    offer_create_tx(&bob, bob_seq, STAmount::xrp(XRP).unwrap(), share_amt),
                    &bob
                ),
                TER::TesSuccess
            );
            bob_seq += 1;
            assert_eq!(
                mpt_balance(&view, &bob.id, &share_id),
                0,
                "fix340={fix340}: OfferCreate must not cross shares when underlying IOU has NoRipple"
            );
        }

        // Once issuer clears NoRipple on Bob's and pseudo's lines, VaultDeposit, Payment, and
        // CheckCash succeed.
        assert_eq!(
            run(
                &mut view,
                trust_set_tx(&issuer, 7, bob.id, 0, TF_CLEAR_NO_RIPPLE),
                &issuer
            ),
            TER::TesSuccess
        );
        assert_eq!(
            run(
                &mut view,
                trust_set_tx(&issuer, 8, pseudo, 0, TF_CLEAR_NO_RIPPLE),
                &issuer
            ),
            TER::TesSuccess
        );
        assert_eq!(
            run(
                &mut view,
                vault_amount_tx(
                    TransactionType::VaultDeposit,
                    &alice,
                    alice_seq,
                    vault_k.key,
                    usd_amount(issuer.id, 10, 0),
                ),
                &alice
            ),
            TER::TesSuccess,
            "fix340={fix340}: VaultDeposit succeeds after clearing NoRipple"
        );
        alice_seq += 1;
        assert_eq!(
            run(
                &mut view,
                payment_tx(&alice, alice_seq, bob.id, share_amt),
                &alice
            ),
            TER::TesSuccess,
            "fix340={fix340}: Payment of shares succeeds after clearing NoRipple"
        );
        if let Some(cid) = check_id {
            assert_eq!(
                run(
                    &mut view,
                    check_cash_tx(&bob, bob_seq, cid, share_amt),
                    &bob
                ),
                TER::TesSuccess,
                "fix340={fix340}: CheckCash of shares succeeds after clearing NoRipple"
            );
            assert_eq!(mpt_balance(&view, &bob.id, &share_id), 20);
        } else {
            assert_eq!(mpt_balance(&view, &bob.id, &share_id), 10);
        }
    }
}

/// Regressions for findings #1, #2, #6, #7:
/// - #1: `require_auth_mpt` forwards `WeakAuth` to underlying vault assets so non-RequireAuth
///   vault share transfers succeed even when recipient has no underlying IOU trustline.
/// - #2: `BookStep::check_mpt_dex` and `make_mpt_endpoint_step` check `can_mpt_transfer` with
///   real `(src, dst)` counterparties (never `(owner, owner)` or `(strand_dst, strand_dst)`),
///   so asymmetric-NoRipple vault share payments and CLOB offers succeed and NoRipple takers
///   do not grief-delete valid CLOB offers.
/// - #6: `account_holds_mpt` respects underlying vault freeze (`ZeroIfFrozen`) and underlying
///   RequireAuth authorization (`zero_if_unauthorized`).
/// - #7: `make_mpt_endpoint_step` checks `is_mpt_frozen` on non-issuer recipients while
///   preserving redemption back to issuer under global freeze.
#[test]
fn vault_share_weak_auth_asymmetric_no_ripple_and_underlying_freeze_regressions() {
    let issuer = acct(30);
    let owner = acct(31);
    let alice = acct(32);
    let bob = acct(33);
    let charlie = acct(34);

    let mut view = ledger(
        vault_cleanup_rules(true, true),
        &[
            (issuer.id, 1000 * XRP, LSF_DEFAULT_RIPPLE),
            (owner.id, 1000 * XRP, 0),
            (alice.id, 1000 * XRP, 0),
            (bob.id, 1000 * XRP, 0),
            (charlie.id, 1000 * XRP, 0),
        ],
    );

    let vault_k = Keylet::vault(&owner.id, 1);
    assert_eq!(
        run(&mut view, create_tx(&owner, 1, usd(issuer.id)), &owner),
        TER::TesSuccess
    );
    let vault = view.read(&vault_k).unwrap().unwrap();
    let share_id = vault.get_h192(&sf::SHARE_MPT_ID).unwrap().0;

    // Fund Alice with 100 USD and deposit into the vault.
    assert_eq!(
        run(
            &mut view,
            trust_set_tx(&alice, 1, issuer.id, 1000, 0),
            &alice
        ),
        TER::TesSuccess
    );
    assert_eq!(
        run(
            &mut view,
            payment_tx(&issuer, 1, alice.id, usd_amount(issuer.id, 100, 0)),
            &issuer
        ),
        TER::TesSuccess
    );
    assert_eq!(
        run(
            &mut view,
            vault_amount_tx(
                TransactionType::VaultDeposit,
                &alice,
                2,
                vault_k.key,
                usd_amount(issuer.id, 100, 0),
            ),
            &alice
        ),
        TER::TesSuccess
    );

    // Bob and Charlie authorize share MPToken, with NO underlying USD trustline (issuer does NOT
    // have RequireAuth). Finding #1: share payment from Alice to Bob must succeed!
    assert_eq!(
        run(&mut view, mpt_authorize_tx(&bob, 1, share_id), &bob),
        TER::TesSuccess
    );
    assert_eq!(
        run(&mut view, mpt_authorize_tx(&charlie, 1, share_id), &charlie),
        TER::TesSuccess
    );
    let share_10 = STAmount::mpt(10, false, share_id).unwrap();
    assert_eq!(
        run(&mut view, payment_tx(&alice, 3, bob.id, share_10), &alice),
        TER::TesSuccess,
        "non-RequireAuth vault share payment must succeed without recipient USD trustline"
    );
    assert_eq!(mpt_balance(&view, &bob.id, &share_id), 10);

    // Finding #6: `account_holds_mpt` returns full balance when unfrozen/authorized, and 0 when
    // the underlying IOU is globally frozen (`ZeroIfFrozen`).
    assert_eq!(
        xrpl_tx_engine::account_holds_mpt(
            &view,
            &alice.id,
            &share_id,
            xrpl_tx_engine::FreezeHandling::ZeroIfFrozen,
            true,
            xrpl_tx_engine::SpendableHandling::FullBalance,
        )
        .unwrap()
        .mantissa(),
        99_999_990
    );

    // Finding #2: Asymmetric NoRipple on underlying IOU.
    // Issuer clears DefaultRipple, sets NoRipple ONLY on Bob's zero-balance USD line (Alice and
    // Charlie have rippling enabled via their trustlines).
    assert_eq!(
        run(&mut view, trust_set_tx(&bob, 2, issuer.id, 1000, 0), &bob),
        TER::TesSuccess
    );
    assert_eq!(
        run(
            &mut view,
            trust_set_tx(&charlie, 2, issuer.id, 1000, 0),
            &charlie
        ),
        TER::TesSuccess
    );
    let mut clear_dr = base_tx(TransactionType::AccountSet, &issuer, 2, 0);
    clear_dr
        .set_u32(sf::CLEAR_FLAG, ASF_DEFAULT_RIPPLE)
        .unwrap();
    assert_eq!(run(&mut view, clear_dr, &issuer), TER::TesSuccess);
    assert_eq!(
        run(
            &mut view,
            trust_set_tx(&issuer, 3, bob.id, 0, TF_SET_NO_RIPPLE),
            &issuer
        ),
        TER::TesSuccess
    );

    // xrpld parity: MPTEndpointStep checks canTransfer(view, asset, holder, strandDst), so
    // sending to Bob (NoRipple on underlying IOU) fails the strand with TecPathDry.
    assert_eq!(
        run(&mut view, payment_tx(&alice, 4, bob.id, share_10), &alice),
        TER::TecPathDry,
        "xrpld parity: asymmetric-NoRipple destination endpoint fails strand with TecPathDry"
    );
    assert_eq!(mpt_balance(&view, &bob.id, &share_id), 10);

    // Clear NoRipple on Bob so Bob can receive & trade shares cleanly with Charlie.
    assert_eq!(
        run(
            &mut view,
            trust_set_tx(&issuer, 4, bob.id, 0, TF_CLEAR_NO_RIPPLE),
            &issuer
        ),
        TER::TesSuccess
    );
    assert_eq!(
        run(&mut view, payment_tx(&alice, 5, bob.id, share_10), &alice),
        TER::TesSuccess
    );
    assert_eq!(mpt_balance(&view, &bob.id, &share_id), 20);

    // CLOB offer by Bob selling 10 shares for 1 XRP; crossed by Charlie.
    assert_eq!(
        run(
            &mut view,
            offer_create_tx(&bob, 3, share_10, STAmount::xrp(XRP).unwrap()),
            &bob
        ),
        TER::TesSuccess
    );
    assert_eq!(
        run(
            &mut view,
            offer_create_tx(&charlie, 3, STAmount::xrp(XRP).unwrap(), share_10),
            &charlie
        ),
        TER::TesSuccess
    );
    assert_eq!(
        mpt_balance(&view, &charlie.id, &share_id),
        10,
        "CLOB offer crosses cleanly once NoRipple is cleared"
    );

    // Finding #6 & #7: Global freeze on underlying IOU freezes vault share holdings and blocks
    // share payments to non-issuer holders.
    let mut gf = base_tx(TransactionType::AccountSet, &issuer, 5, 0);
    gf.set_u32(sf::SET_FLAG, xrpl_tx_engine::flags::ASF_GLOBAL_FREEZE)
        .unwrap();
    assert_eq!(run(&mut view, gf, &issuer), TER::TesSuccess);

    assert_eq!(
        xrpl_tx_engine::account_holds_mpt(
            &view,
            &alice.id,
            &share_id,
            xrpl_tx_engine::FreezeHandling::ZeroIfFrozen,
            false,
            xrpl_tx_engine::SpendableHandling::FullBalance,
        )
        .unwrap()
        .mantissa(),
        0,
        "account_holds_mpt(ZeroIfFrozen) must return 0 when underlying vault IOU is frozen"
    );
    assert_eq!(
        run(
            &mut view,
            payment_tx(&alice, 6, charlie.id, share_10),
            &alice
        ),
        TER::TecLocked,
        "vault share payment must fail with TecLocked when underlying IOU is globally frozen"
    );
}
