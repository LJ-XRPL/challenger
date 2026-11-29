//! SingleAssetVault: amendment gating, plus `VaultCreate` / `VaultSet` / `VaultDelete` paths
//! ported from `rippled`'s `src/test/app/vault/VaultValidation_test.cpp`.

use xrpl_codec::{
    sf, sign_transaction, Currency, Issue, STAmount, STNumber, STObject, TransactionType,
};
use xrpl_crypto::{AccountId, Hash256, KeyType, PublicKey, SecretKey, Seed};
use xrpl_tx_engine::flags::{
    ApplyFlags, LSF_DEFAULT_RIPPLE, LSF_DEPOSIT_AUTH, LSF_DISABLE_MASTER, LSF_GLOBAL_FREEZE,
    LSF_MPT_CAN_ESCROW, LSF_MPT_CAN_TRADE, LSF_MPT_CAN_TRANSFER, LSF_MPT_REQUIRE_AUTH,
    TF_FULLY_CANONICAL_SIG,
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
fn deposit_withdraw_clawback_stay_unwired() {
    for tt in [
        TransactionType::VaultWithdraw,
        TransactionType::VaultClawback,
    ] {
        assert!(transactor_for(tt).is_none(), "{tt:?} must stay unwired");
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
