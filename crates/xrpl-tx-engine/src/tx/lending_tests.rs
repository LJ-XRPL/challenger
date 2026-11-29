//! Locally verified tests for the LoanBroker cover, LoanBroker delete and Loan transactors.
//!
//! Scenarios cite the `rippled` test they are taken from
//! (`src/test/app/lending/*.cpp`). Ledger state the scenario reaches through other
//! transactions (trust lines, MPT issuances, credentials) is seeded directly.

use xrpl_codec::{
    sign_transaction, Currency, Issue, LedgerEntryType, STAmount, STArray, STNumber, STObject,
    TransactionType,
};
use xrpl_crypto::{AccountId, Hash256, KeyType, PublicKey, SecretKey, Seed};

use crate::amendments::{feature_ids, Rules};
use crate::directory::{adjust_owner_count, owner_dir_add};
use crate::fees::FeeSettings;
use crate::flags::lsf_mptoken_issuance::{LSF_MPT_CAN_TRANSFER, LSF_MPT_REQUIRE_AUTH};
use crate::flags::{
    ApplyFlags, LSF_ACCEPTED, LSF_DEFAULT_RIPPLE, LSF_DEPOSIT_AUTH, LSF_DISABLE_MASTER,
    TF_FULLY_CANONICAL_SIG,
};
use crate::helpers::{create_account_root, read_account, trust_create, TrustCreateParams};
use crate::keylet::Keylet;
use crate::ter::TER;
use crate::tx::amm_math::Number;
use crate::tx::apply_transaction;
use crate::view::{ApplyView, OpenView, ReadView, Sandbox};

const BAL: u64 = 100_000_000_000;

type Keys = (PublicKey, SecretKey, AccountId);

fn keypair(seed_byte: u8) -> Keys {
    let seed = Seed::from_bytes([seed_byte; 16]);
    let (apk, ask) = seed.derive_account_keypair(KeyType::Secp256k1).unwrap();
    let acct = apk.account_id();
    (apk.0, ask.as_secret_key().clone(), acct)
}

pub(super) struct Env {
    pub view: OpenView,
    pub alice: Keys,
    pub evan: Keys,
    pub issuer: Keys,
    pub vault_id: Hash256,
    pub currency: Currency,
}

pub(super) fn rules(extra: &[Hash256]) -> Rules {
    let mut ids = vec![
        feature_ids::LENDING_PROTOCOL,
        feature_ids::SINGLE_ASSET_VAULT,
        feature_ids::MP_TOKENS_V1,
    ];
    ids.extend_from_slice(extra);
    Rules::from_ids(ids)
}

/// The devnet-style rule set: EnforceInvariants, DeepFreeze, cleanups 3.1.3–3.5.0, V1_1,
/// Credentials, PermissionedDomains.
pub(super) fn devnet_rules(extra: &[Hash256]) -> Rules {
    let mut ids = vec![
        feature_ids::ENFORCE_INVARIANTS,
        feature_ids::DEEP_FREEZE,
        feature_ids::LENDING_PROTOCOL_V1_1,
        feature_ids::CREDENTIALS,
        feature_ids::PERMISSIONED_DOMAINS,
        feature_ids::FIX_CLEANUP3_1_3,
        feature_ids::FIX_CLEANUP3_2_0,
        feature_ids::FIX_CLEANUP3_3_0,
        feature_ids::FIX_CLEANUP3_4_0,
        feature_ids::FIX_CLEANUP3_5_0,
    ];
    ids.extend_from_slice(extra);
    rules(&ids)
}

/// Accounts alice (vault/broker owner), evan, issuer (DefaultRipple) and a closed-ended
/// vault owned by alice holding `asset`. `version`/`scale` set `sfLEVersion`/`sfScale`.
pub(super) fn env_with(rules: Rules, asset: Issue, version: Option<u8>, scale: Option<u8>) -> Env {
    let alice = keypair(1);
    let evan = keypair(2);
    let issuer = keypair(3);
    let currency = Currency::from_iso("IOU").unwrap();
    let mut view = OpenView::genesis(rules, FeeSettings::default(), false);
    let mut total = 0u64;
    for acct in [alice.2, evan.2, issuer.2] {
        let mut sle = create_account_root(acct, BAL, 1).unwrap();
        if acct == issuer.2 {
            sle.set_flag(LSF_DEFAULT_RIPPLE);
        }
        view.raw_insert(Keylet::account(&acct).key, &sle).unwrap();
        total += BAL;
    }
    let vault_k = Keylet::vault(&alice.2, 100);
    let vault_pseudo = keypair(4).2;
    let mut pseudo = create_account_root(vault_pseudo, 0, 0).unwrap();
    pseudo
        .set_u32(
            xrpl_codec::sf::FLAGS,
            LSF_DISABLE_MASTER | LSF_DEFAULT_RIPPLE | LSF_DEPOSIT_AUTH,
        )
        .unwrap();
    pseudo
        .set_h256(xrpl_codec::sf::VAULT_ID, vault_k.key)
        .unwrap();
    view.raw_insert(Keylet::account(&vault_pseudo).key, &pseudo)
        .unwrap();

    use xrpl_codec::sf;
    let mut vault = STObject::new();
    vault
        .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Vault.as_u16())
        .unwrap();
    vault.set_u32(sf::FLAGS, 0).unwrap();
    vault.set_u32(sf::SEQUENCE, 100).unwrap();
    vault.set_u64(sf::OWNER_NODE, 0).unwrap();
    vault.set_account(sf::OWNER, alice.2).unwrap();
    vault.set_account(sf::ACCOUNT, vault_pseudo).unwrap();
    vault.set_issue(sf::ASSET, asset).unwrap();
    vault.set_u8(sf::WITHDRAWAL_POLICY, 1).unwrap();
    vault.set_u8(sf::VAULT_KIND, 1).unwrap();
    if let Some(v) = version {
        vault.set_u8(sf::LE_VERSION, v).unwrap();
    }
    if let Some(s) = scale {
        vault.set_u8(sf::SCALE, s).unwrap();
    }
    view.raw_insert(vault_k.key, &vault).unwrap();

    view.header_mut().drops = total;
    view.header_mut().ledger_seq = 2;
    view.header_mut().parent_close_time = 1000;
    Env {
        view,
        alice,
        evan,
        issuer,
        vault_id: vault_k.key,
        currency,
    }
}

/// Runs `edit` in a sandbox over `view` and commits every change straight into it.
pub(super) fn seed(view: &mut OpenView, edit: impl FnOnce(&mut Sandbox<'_>)) {
    let mut changes = Vec::new();
    {
        let mut sb = Sandbox::new(view, ApplyFlags::NONE);
        edit(&mut sb);
        sb.visit_changes(|key, is_delete, before, after| {
            changes.push((*key, is_delete, before.is_some(), after.cloned()));
        });
    }
    for (key, is_delete, existed, after) in changes {
        if is_delete {
            view.raw_erase(&key).unwrap();
        } else if existed {
            view.raw_replace(key, &after.unwrap()).unwrap();
        } else {
            view.raw_insert(key, &after.unwrap()).unwrap();
        }
    }
}

pub(super) fn iou(e: &Env, mantissa: i64, exponent: i32) -> STAmount {
    Number::new(mantissa, exponent)
        .unwrap()
        .to_stamount(
            Issue::Iou {
                currency: e.currency,
                issuer: e.issuer.2,
            },
            xrpl_codec::RoundingMode::ToNearest,
        )
        .unwrap()
}

/// Opens a trust line `holder -> issuer` with a large limit holding `amount`.
pub(super) fn fund_iou(e: &mut Env, holder: AccountId, amount: STAmount) {
    let currency = e.currency;
    let issuer = e.issuer.2;
    seed(&mut e.view, |sb| {
        let ter = trust_create(
            sb,
            &TrustCreateParams {
                src: holder,
                dst: issuer,
                currency,
                balance: amount,
                limit: STAmount::iou_from_u64(1, 30, false, currency, holder).unwrap(),
                auth: false,
                no_ripple: false,
                freeze: false,
                deep_freeze: false,
                quality_in: 0,
                quality_out: 0,
            },
        )
        .unwrap();
        assert_eq!(ter, TER::TesSuccess);
    });
}

/// `holder`'s balance on its `issuer` line, in holder terms.
pub(super) fn line_balance(view: &OpenView, holder: &AccountId, e: &Env) -> Number {
    let Some(line) = view
        .read(&Keylet::ripple_state(holder, &e.issuer.2, &e.currency))
        .unwrap()
    else {
        return Number::ZERO;
    };
    let bal = Number::from_amount(&line.get_amount(&xrpl_codec::sf::BALANCE).unwrap());
    if *holder > e.issuer.2 {
        -bal
    } else {
        bal
    }
}

pub(super) fn tx(
    who: &Keys,
    seq: u32,
    tt: TransactionType,
    edit: impl FnOnce(&mut STObject),
) -> STObject {
    use xrpl_codec::sf;
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, tt.as_u16()).unwrap();
    tx.set_u32(sf::FLAGS, TF_FULLY_CANONICAL_SIG).unwrap();
    tx.set_account(sf::ACCOUNT, who.2).unwrap();
    tx.set_u32(sf::SEQUENCE, seq).unwrap();
    tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
    edit(&mut tx);
    sign_transaction(&mut tx, &who.0, &who.1).unwrap();
    tx
}

pub(super) fn apply(view: &mut OpenView, tx: STObject) -> TER {
    apply_transaction(view, tx, ApplyFlags::NONE).unwrap().ter
}

/// alice submits `LoanBrokerSet` with sequence 1.
pub(super) fn create_broker(e: &mut Env) -> (Keylet, AccountId) {
    let vault_id = e.vault_id;
    let t = tx(&e.alice, 1, TransactionType::LoanBrokerSet, |t| {
        t.set_h256(xrpl_codec::sf::VAULT_ID, vault_id).unwrap();
    });
    assert_eq!(apply(&mut e.view, t), TER::TesSuccess);
    let key = Keylet::loan_broker(&e.alice.2, 1);
    let pseudo = e
        .view
        .read(&key)
        .unwrap()
        .unwrap()
        .get_account(&xrpl_codec::sf::ACCOUNT)
        .unwrap();
    (key, pseudo)
}

pub(super) fn cover(view: &OpenView, broker: &Keylet) -> Number {
    match view
        .read(broker)
        .unwrap()
        .unwrap()
        .get_number(&xrpl_codec::sf::COVER_AVAILABLE)
    {
        Some(n) => Number::new(n.mantissa, n.exponent).unwrap(),
        None => Number::ZERO,
    }
}

pub(super) fn num(m: i64, e: i32) -> Number {
    Number::new(m, e).unwrap()
}

pub(super) fn xrp_balance(view: &OpenView, acct: &AccountId) -> u64 {
    match read_account(view, acct)
        .unwrap()
        .unwrap()
        .get_amount(&xrpl_codec::sf::BALANCE)
    {
        Some(STAmount::Xrp { drops, .. }) => drops,
        _ => panic!("no XRP balance"),
    }
}

pub(super) fn owner_count(view: &OpenView, acct: &AccountId) -> u32 {
    read_account(view, acct)
        .unwrap()
        .unwrap()
        .get_u32(&xrpl_codec::sf::OWNER_COUNT)
        .unwrap_or(0)
}

pub(super) fn deposit(e: &mut Env, who: &Keys, seq: u32, broker: &Keylet, amount: STAmount) -> TER {
    let key = broker.key;
    let t = tx(who, seq, TransactionType::LoanBrokerCoverDeposit, |t| {
        t.set_h256(xrpl_codec::sf::LOAN_BROKER_ID, key).unwrap();
        t.set_amount(xrpl_codec::sf::AMOUNT, amount).unwrap();
    });
    apply(&mut e.view, t)
}

// ---------------------------------------------------------------------------
// MPT fixtures
// ---------------------------------------------------------------------------

/// Issuance `(1, issuer)` with `flags`, `outstanding`, optional maximum and domain, and an
/// MPToken for each `(holder, amount, authorized)`.
pub(super) fn seed_mpt(
    view: &mut OpenView,
    issuer: AccountId,
    flags: u32,
    maximum: Option<u64>,
    domain: Option<Hash256>,
    holders: &[(AccountId, u64, bool)],
) {
    use xrpl_codec::sf;
    let id = Keylet::make_mpt_id(1, &issuer);
    let iss_k = Keylet::mptoken_issuance(&id);
    let outstanding: u64 = holders.iter().map(|h| h.1).sum();
    seed(view, |sb| {
        let page = owner_dir_add(sb, &issuer, iss_k.key).unwrap().unwrap();
        let mut iss = STObject::new();
        iss.set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::MPTokenIssuance.as_u16(),
        )
        .unwrap();
        iss.set_u32(sf::FLAGS, flags).unwrap();
        iss.set_account(sf::ISSUER, issuer).unwrap();
        iss.set_u32(sf::SEQUENCE, 1).unwrap();
        iss.set_u64(sf::OUTSTANDING_AMOUNT, outstanding).unwrap();
        iss.set_u64(sf::OWNER_NODE, page).unwrap();
        if let Some(m) = maximum {
            iss.set_u64(sf::MAXIMUM_AMOUNT, m).unwrap();
        }
        if let Some(d) = domain {
            iss.set_h256(sf::DOMAIN_ID, d).unwrap();
        }
        sb.insert(iss_k.key, iss).unwrap();
        adjust_owner_count(sb, &issuer, 1).unwrap();
        for (holder, amount, authorized) in holders {
            let tok_k = Keylet::mptoken(&iss_k.key, holder);
            let page = owner_dir_add(sb, holder, tok_k.key).unwrap().unwrap();
            let mut tok = STObject::new();
            tok.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::MPToken.as_u16())
                .unwrap();
            tok.set_u32(
                sf::FLAGS,
                if *authorized {
                    crate::flags::LSF_MPT_AUTHORIZED
                } else {
                    0
                },
            )
            .unwrap();
            tok.set_account(sf::ACCOUNT, *holder).unwrap();
            tok.set_h192(sf::MPTOKEN_ISSUANCE_ID, xrpl_codec::Hash192(id))
                .unwrap();
            if *amount > 0 {
                tok.set_u64(sf::MPT_AMOUNT, *amount).unwrap();
            }
            tok.set_u64(sf::OWNER_NODE, page).unwrap();
            sb.insert(tok_k.key, tok).unwrap();
            adjust_owner_count(sb, holder, 1).unwrap();
        }
    });
}

pub(super) fn mpt_balance(view: &OpenView, id: &[u8; 24], holder: &AccountId) -> u64 {
    let iss_k = Keylet::mptoken_issuance(id);
    view.read(&Keylet::mptoken(&iss_k.key, holder))
        .unwrap()
        .map(|t| t.get_u64(&xrpl_codec::sf::MPT_AMOUNT).unwrap_or(0))
        .unwrap_or(0)
}

/// A permissioned domain owned by `owner` accepting `(cred_issuer, "KYC")`.
pub(super) fn seed_domain(
    view: &mut OpenView,
    owner: AccountId,
    cred_issuer: AccountId,
) -> Hash256 {
    use xrpl_codec::sf;
    let k = Keylet::permissioned_domain(&owner, 50);
    let mut accepted = STArray::new();
    let mut c = STObject::new();
    c.set_account(sf::ISSUER, cred_issuer).unwrap();
    c.set_vl(sf::CREDENTIAL_TYPE, b"KYC".to_vec()).unwrap();
    accepted.push(sf::CREDENTIAL, c).unwrap();
    seed(view, |sb| {
        let page = owner_dir_add(sb, &owner, k.key).unwrap().unwrap();
        let mut pd = STObject::new();
        pd.set_u16(
            sf::LEDGER_ENTRY_TYPE,
            LedgerEntryType::PermissionedDomain.as_u16(),
        )
        .unwrap();
        pd.set_u32(sf::FLAGS, 0).unwrap();
        pd.set_account(sf::OWNER, owner).unwrap();
        pd.set_u32(sf::SEQUENCE, 50).unwrap();
        pd.set_u64(sf::OWNER_NODE, page).unwrap();
        pd.set_array(sf::ACCEPTED_CREDENTIALS, accepted).unwrap();
        sb.insert(k.key, pd).unwrap();
        adjust_owner_count(sb, &owner, 1).unwrap();
    });
    k.key
}

/// An accepted `(subject, cred_issuer, "KYC")` credential, optionally expiring.
pub(super) fn seed_credential(
    view: &mut OpenView,
    subject: AccountId,
    cred_issuer: AccountId,
    expiration: Option<u32>,
) {
    use xrpl_codec::sf;
    let k = Keylet::credential(&subject, &cred_issuer, b"KYC");
    seed(view, |sb| {
        let page = owner_dir_add(sb, &subject, k.key).unwrap().unwrap();
        let ipage = owner_dir_add(sb, &cred_issuer, k.key).unwrap().unwrap();
        let mut c = STObject::new();
        c.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Credential.as_u16())
            .unwrap();
        c.set_u32(sf::FLAGS, LSF_ACCEPTED).unwrap();
        c.set_account(sf::SUBJECT, subject).unwrap();
        c.set_account(sf::ISSUER, cred_issuer).unwrap();
        c.set_vl(sf::CREDENTIAL_TYPE, b"KYC".to_vec()).unwrap();
        c.set_u64(sf::SUBJECT_NODE, page).unwrap();
        c.set_u64(sf::ISSUER_NODE, ipage).unwrap();
        if let Some(x) = expiration {
            c.set_u32(sf::EXPIRATION, x).unwrap();
        }
        sb.insert(k.key, c).unwrap();
        adjust_owner_count(sb, &subject, 1).unwrap();
    });
}

pub(super) const MPT_TRANSFERABLE: u32 = LSF_MPT_CAN_TRANSFER;
pub(super) const MPT_REQUIRE_AUTH: u32 = LSF_MPT_REQUIRE_AUTH;

#[allow(dead_code)]
pub(super) fn st_number(n: Number) -> STNumber {
    STNumber::new(n.mantissa(), n.exponent())
}

// ===========================================================================
// LoanBrokerCoverDeposit (76)
// ===========================================================================

#[test]
fn cover_deposit_iou_rounds_down_to_cover_scale() {
    // LoanBroker_test.cpp::testCoverPrecisionGuard, "Deposit zero-at-scale" and
    // "Deposit rounds down", with and without fixCleanup3_2_0 (non-FixedPrecision vault).
    for fix320 in [true, false] {
        let mut r = devnet_rules(&[]);
        if !fix320 {
            r.disable(&feature_ids::FIX_CLEANUP3_2_0);
        }
        let iss = keypair(3).2;
        let currency = Currency::from_iso("IOU").unwrap();
        let mut e = env_with(
            r,
            Issue::Iou {
                currency,
                issuer: iss,
            },
            Some(1),
            None,
        );
        let alice = e.alice.2;
        let amt = iou(&e, 1000, 0);
        fund_iou(&mut e, alice, amt);
        let (broker, pseudo) = create_broker(&mut e);
        let a = e.alice.clone();

        let ten = iou(&e, 10, 0);
        assert_eq!(deposit(&mut e, &a, 2, &broker, ten), TER::TesSuccess);
        assert_eq!(cover(&e.view, &broker), num(10, 0));
        assert_eq!(line_balance(&e.view, &pseudo, &e), num(10, 0));
        assert_eq!(line_balance(&e.view, &alice, &e), num(990, 0));

        let sub_ulp = iou(&e, 1, -16);
        let expected = if fix320 {
            TER::TecPrecisionLoss
        } else {
            TER::TesSuccess
        };
        assert_eq!(deposit(&mut e, &a, 3, &broker, sub_ulp), expected);
        assert_eq!(cover(&e.view, &broker), num(10, 0));

        let before = cover(&e.view, &broker);
        assert_eq!(
            {
                let x = iou(&e, 18, -15);
                deposit(&mut e, &a, 4, &broker, x)
            },
            TER::TesSuccess
        );
        let delta = cover(&e.view, &broker) - before;
        assert_eq!(delta, if fix320 { num(1, -14) } else { num(2, -14) });
    }
}

#[test]
fn cover_deposit_rejects_wrong_owner_asset_and_missing_broker() {
    // LoanBroker_test.cpp::testLifecycle / testInvalidLoanBrokerCoverDeposit shapes.
    let mut e = env_with(devnet_rules(&[]), Issue::Xrp, Some(1), None);
    let (broker, pseudo) = create_broker(&mut e);
    let a = e.alice.clone();
    let ev = e.evan.clone();
    let bad = Keylet::new(Hash256([9; 32]), LedgerEntryType::LoanBroker);
    assert_eq!(
        deposit(&mut e, &a, 2, &bad, STAmount::xrp(1).unwrap()),
        TER::TecNoEntry
    );
    assert_eq!(
        deposit(&mut e, &ev, 1, &broker, STAmount::xrp(1).unwrap()),
        TER::TecNoPermission
    );
    let wrong = iou(&e, 1, 0);
    assert_eq!(deposit(&mut e, &a, 3, &broker, wrong), TER::TecWrongAsset);
    assert_eq!(
        deposit(&mut e, &a, 4, &broker, STAmount::xrp(0).unwrap()),
        TER::TemBadAmount
    );
    assert_eq!(
        deposit(&mut e, &a, 4, &broker, STAmount::xrp(BAL).unwrap()),
        TER::TecInsufficientFunds
    );
    let before = xrp_balance(&e.view, &pseudo);
    assert_eq!(
        deposit(&mut e, &a, 5, &broker, STAmount::xrp(10_000_000).unwrap()),
        TER::TesSuccess
    );
    assert_eq!(xrp_balance(&e.view, &pseudo), before + 10_000_000);
    assert_eq!(cover(&e.view, &broker), num(10_000_000, 0));
}

#[test]
fn cover_deposit_fixed_precision_floors_posterior_and_open_limit() {
    // LoanBroker_test.cpp::testFixedPrecisionCover: Scale 6, open limit 9e9.
    let iss = keypair(3).2;
    let currency = Currency::from_iso("IOU").unwrap();
    let r = devnet_rules(&[feature_ids::LENDING_PROTOCOL_V1_2]);
    let mut e = env_with(
        r,
        Issue::Iou {
            currency,
            issuer: iss,
        },
        Some(2),
        Some(6),
    );
    let alice = e.alice.2;
    let funds = iou(&e, 10, 9);
    fund_iou(&mut e, alice, funds);
    let (broker, pseudo) = create_broker(&mut e);
    let a = e.alice.clone();

    assert_eq!(
        {
            let x = iou(&e, 1, -7);
            deposit(&mut e, &a, 2, &broker, x)
        },
        TER::TecPrecisionLoss
    );
    let alice_before = line_balance(&e.view, &alice, &e);
    assert_eq!(
        {
            let x = iou(&e, 18, -7);
            deposit(&mut e, &a, 3, &broker, x)
        },
        TER::TesSuccess
    );
    assert_eq!(cover(&e.view, &broker), num(1, -6));
    assert_eq!(line_balance(&e.view, &pseudo, &e), num(1, -6));
    assert_eq!(alice_before - line_balance(&e.view, &alice, &e), num(1, -6));
    let to_limit = num(9, 9) - num(1, -6);
    let amt = iou(&e, to_limit.mantissa(), to_limit.exponent());
    assert_eq!(deposit(&mut e, &a, 4, &broker, amt), TER::TesSuccess);
    assert_eq!(cover(&e.view, &broker), num(9, 9));
    assert_eq!(
        {
            let x = iou(&e, 1, -6);
            deposit(&mut e, &a, 5, &broker, x)
        },
        TER::TecLimitExceeded
    );
    assert_eq!(cover(&e.view, &broker), num(9, 9));
}

#[test]
fn cover_deposit_mpt_domain_authorization_and_issuer_transit() {
    // MPTokenHelpers.cpp::requireAuth: a require-auth MPT with a DomainID authorizes a
    // holder through an accepted credential; without one the unauthorized MPToken fails.
    // MaximumAmount == OutstandingAmount: the third-party transit leg issuer->pseudo is
    // not capped (directSendNoFeeMPT only checks with MPTokensV2).
    let iss = keypair(3).2;
    let id = Keylet::make_mpt_id(1, &iss);
    let mut e = env_with(devnet_rules(&[]), Issue::Mpt { mpt_id: id }, Some(1), None);
    let alice = e.alice.2;
    let evan = e.evan.2;
    let domain = seed_domain(&mut e.view, evan, evan);
    seed_mpt(
        &mut e.view,
        iss,
        MPT_TRANSFERABLE | MPT_REQUIRE_AUTH,
        Some(100),
        Some(domain),
        &[(alice, 100, false)],
    );
    let (broker, pseudo) = create_broker(&mut e);
    let a = e.alice.clone();
    let ten = STAmount::mpt(10, false, id).unwrap();

    assert_eq!(deposit(&mut e, &a, 2, &broker, ten), TER::TecNoAuth);
    seed_credential(&mut e.view, alice, evan, None);
    assert_eq!(deposit(&mut e, &a, 3, &broker, ten), TER::TesSuccess);
    assert_eq!(mpt_balance(&e.view, &id, &pseudo), 10);
    assert_eq!(mpt_balance(&e.view, &id, &alice), 90);
    assert_eq!(cover(&e.view, &broker), num(10, 0));
    let iss_sle = e
        .view
        .read(&Keylet::mptoken_issuance(&id))
        .unwrap()
        .unwrap();
    assert_eq!(
        iss_sle.get_u64(&xrpl_codec::sf::OUTSTANDING_AMOUNT),
        Some(100)
    );
}

// ===========================================================================
// LoanBrokerCoverWithdraw (77)
// ===========================================================================

/// Edits an existing ledger entry in place.
pub(super) fn edit_entry(view: &mut OpenView, k: &Keylet, f: impl FnOnce(&mut STObject)) {
    let key = *k;
    seed(view, |sb| {
        let mut sle = sb.peek(&key).unwrap().unwrap();
        f(&mut sle);
        sb.update(key.key, sle).unwrap();
    });
}

pub(super) fn withdraw(
    e: &mut Env,
    who: &Keys,
    seq: u32,
    broker: &Keylet,
    amount: STAmount,
    edit: impl FnOnce(&mut STObject),
) -> TER {
    let key = broker.key;
    let t = tx(who, seq, TransactionType::LoanBrokerCoverWithdraw, |t| {
        t.set_h256(xrpl_codec::sf::LOAN_BROKER_ID, key).unwrap();
        t.set_amount(xrpl_codec::sf::AMOUNT, amount).unwrap();
        edit(t);
    });
    apply(&mut e.view, t)
}

/// Opens `holder -> issuer` with `limit` and a zero balance.
pub(super) fn open_line(e: &mut Env, holder: AccountId, limit: STAmount) {
    let currency = e.currency;
    let issuer = e.issuer.2;
    let limit = match limit {
        STAmount::Iou {
            value, currency, ..
        } => STAmount::Iou {
            value,
            currency,
            issuer: holder,
        },
        other => other,
    };
    seed(&mut e.view, |sb| {
        let ter = trust_create(
            sb,
            &TrustCreateParams {
                src: holder,
                dst: issuer,
                currency,
                balance: STAmount::zero_iou(currency, AccountId::NO_ACCOUNT).unwrap(),
                limit,
                auth: false,
                no_ripple: false,
                freeze: false,
                deep_freeze: false,
                quality_in: 0,
                quality_out: 0,
            },
        )
        .unwrap();
        assert_eq!(ter, TER::TesSuccess);
    });
}

#[test]
fn cover_withdraw_iou_self_third_party_and_limits() {
    // LoanBroker_test.cpp testCoverPrecisionGuard "Withdraw" (fixCleanup3_2_0) and
    // View.cpp::canWithdraw / withdrawToDestExceedsLimit for a third-party destination.
    let iss = keypair(3).2;
    let currency = Currency::from_iso("IOU").unwrap();
    let mut e = env_with(
        devnet_rules(&[]),
        Issue::Iou {
            currency,
            issuer: iss,
        },
        Some(1),
        None,
    );
    let alice = e.alice.2;
    let evan = e.evan.2;
    let funds = iou(&e, 1000, 0);
    fund_iou(&mut e, alice, funds);
    let (broker, pseudo) = create_broker(&mut e);
    let a = e.alice.clone();
    let ten = iou(&e, 10, 0);
    assert_eq!(deposit(&mut e, &a, 2, &broker, ten), TER::TesSuccess);

    let sub_ulp = iou(&e, 1, -16);
    assert_eq!(
        withdraw(&mut e, &a, 3, &broker, sub_ulp, |_| {}),
        TER::TecPrecisionLoss
    );
    let three = iou(&e, 3, 0);
    assert_eq!(
        withdraw(&mut e, &a, 4, &broker, three, |_| {}),
        TER::TesSuccess
    );
    assert_eq!(cover(&e.view, &broker), num(7, 0));
    assert_eq!(line_balance(&e.view, &pseudo, &e), num(7, 0));
    assert_eq!(line_balance(&e.view, &alice, &e), num(993, 0));

    // No line at the destination, then a line whose limit is too small.
    let one = iou(&e, 1, 0);
    let to_evan = |t: &mut STObject| t.set_account(xrpl_codec::sf::DESTINATION, evan).unwrap();
    assert_eq!(
        withdraw(&mut e, &a, 5, &broker, one, to_evan),
        TER::TecNoLine
    );
    let limit = iou(&e, 15, -1);
    open_line(&mut e, evan, limit);
    let two = iou(&e, 2, 0);
    assert_eq!(
        withdraw(&mut e, &a, 6, &broker, two, to_evan),
        TER::TecNoLine
    );
    assert_eq!(
        withdraw(&mut e, &a, 7, &broker, one, to_evan),
        TER::TesSuccess
    );
    assert_eq!(line_balance(&e.view, &evan, &e), num(1, 0));
    assert_eq!(cover(&e.view, &broker), num(6, 0));
    // Cannot withdraw more than the cover.
    let seven = iou(&e, 7, 0);
    assert_eq!(
        withdraw(&mut e, &a, 8, &broker, seven, |_| {}),
        TER::TecInsufficientFunds
    );
    // A pseudo-account destination is rejected first.
    let to_pseudo = |t: &mut STObject| t.set_account(xrpl_codec::sf::DESTINATION, pseudo).unwrap();
    assert_eq!(
        withdraw(&mut e, &a, 9, &broker, one, to_pseudo),
        TER::TecPseudoAccount
    );
}

#[test]
fn cover_withdraw_xrp_destination_tag_and_deposit_auth() {
    let mut e = env_with(devnet_rules(&[]), Issue::Xrp, Some(1), None);
    let evan = e.evan.2;
    let (broker, pseudo) = create_broker(&mut e);
    let a = e.alice.clone();
    assert_eq!(
        deposit(&mut e, &a, 2, &broker, STAmount::xrp(10_000_000).unwrap()),
        TER::TesSuccess
    );
    edit_entry(&mut e.view, &Keylet::account(&evan), |s| {
        s.set_flag(crate::flags::LSF_REQUIRE_DEST_TAG)
    });
    let to_evan = |t: &mut STObject| t.set_account(xrpl_codec::sf::DESTINATION, evan).unwrap();
    let one = STAmount::xrp(1_000_000).unwrap();
    assert_eq!(
        withdraw(&mut e, &a, 3, &broker, one, to_evan),
        TER::TecDstTagNeeded
    );
    edit_entry(&mut e.view, &Keylet::account(&evan), |s| {
        s.clear_flag(crate::flags::LSF_REQUIRE_DEST_TAG);
        s.set_flag(LSF_DEPOSIT_AUTH);
    });
    assert_eq!(
        withdraw(&mut e, &a, 4, &broker, one, to_evan),
        TER::TecNoPermission
    );
    edit_entry(&mut e.view, &Keylet::account(&evan), |s| {
        s.clear_flag(LSF_DEPOSIT_AUTH)
    });
    let evan_before = xrp_balance(&e.view, &evan);
    assert_eq!(
        withdraw(&mut e, &a, 5, &broker, one, to_evan),
        TER::TesSuccess
    );
    assert_eq!(xrp_balance(&e.view, &evan), evan_before + 1_000_000);
    assert_eq!(xrp_balance(&e.view, &pseudo), 9_000_000);
    assert_eq!(cover(&e.view, &broker), num(9_000_000, 0));
}

#[test]
fn cover_withdraw_fixed_precision_rounds_and_keeps_minimum_cover() {
    // LoanBroker_test.cpp::testFixedPrecisionCover withdraw legs, plus
    // minimumBrokerCover's Upward rounding: DebtTotal 1e-6 at 50% rounds 5e-7 up to the
    // 1e-6 base grid.
    let iss = keypair(3).2;
    let currency = Currency::from_iso("IOU").unwrap();
    let r = devnet_rules(&[feature_ids::LENDING_PROTOCOL_V1_2]);
    let mut e = env_with(
        r,
        Issue::Iou {
            currency,
            issuer: iss,
        },
        Some(2),
        Some(6),
    );
    let alice = e.alice.2;
    let evan = e.evan.2;
    let funds = iou(&e, 10, 9);
    fund_iou(&mut e, alice, funds);
    let (broker, pseudo) = create_broker(&mut e);
    let a = e.alice.clone();
    let amt = iou(&e, 10, 0);
    assert_eq!(deposit(&mut e, &a, 2, &broker, amt), TER::TesSuccess);

    let alice_before = line_balance(&e.view, &alice, &e);
    let x = iou(&e, 18, -7);
    assert_eq!(withdraw(&mut e, &a, 3, &broker, x, |_| {}), TER::TesSuccess);
    assert_eq!(cover(&e.view, &broker), num(9_999_999, -6));
    assert_eq!(line_balance(&e.view, &alice, &e) - alice_before, num(1, -6));
    assert_eq!(line_balance(&e.view, &pseudo, &e), num(9_999_999, -6));
    let x = iou(&e, 1, -7);
    assert_eq!(
        withdraw(&mut e, &a, 4, &broker, x, |_| {}),
        TER::TecPrecisionLoss
    );

    // A third-party limit is checked against the rounded amount actually sent.
    let limit = iou(&e, 15, -7);
    open_line(&mut e, evan, limit);
    let to_evan = |t: &mut STObject| t.set_account(xrpl_codec::sf::DESTINATION, evan).unwrap();
    let x = iou(&e, 18, -7);
    assert_eq!(
        withdraw(&mut e, &a, 5, &broker, x, to_evan),
        TER::TesSuccess
    );
    assert_eq!(line_balance(&e.view, &evan, &e), num(1, -6));

    // Minimum cover: pretend 1e-6 of debt at a 50% minimum cover rate.
    edit_entry(&mut e.view, &broker, |b| {
        b.set_number(xrpl_codec::sf::DEBT_TOTAL, STNumber::new(1, -6))
            .unwrap();
        b.set_u32(xrpl_codec::sf::COVER_RATE_MINIMUM, 50_000)
            .unwrap();
        b.set_u32(xrpl_codec::sf::COVER_RATE_LIQUIDATION, 50_000)
            .unwrap();
    });
    let cover_now = cover(&e.view, &broker);
    let keep_two = cover_now - num(2, -6);
    let x = iou(&e, keep_two.mantissa(), keep_two.exponent());
    assert_eq!(withdraw(&mut e, &a, 6, &broker, x, |_| {}), TER::TesSuccess);
    assert_eq!(cover(&e.view, &broker), num(2, -6));
    let x = iou(&e, 1, -6);
    assert_eq!(withdraw(&mut e, &a, 7, &broker, x, |_| {}), TER::TesSuccess);
    let x = iou(&e, 1, -6);
    assert_eq!(
        withdraw(&mut e, &a, 8, &broker, x, |_| {}),
        TER::TecInsufficientFunds
    );
    assert_eq!(cover(&e.view, &broker), num(1, -6));
}

#[test]
fn cover_withdraw_mpt_self_creates_holding() {
    // LoanBrokerCoverWithdraw has Privilege::MayAuthorizeMpt: a self-withdraw with no MPToken
    // creates one (doWithdraw -> addEmptyHolding) and the MPT invariant allows it.
    let iss = keypair(3).2;
    let id = Keylet::make_mpt_id(1, &iss);
    let mut e = env_with(devnet_rules(&[]), Issue::Mpt { mpt_id: id }, Some(1), None);
    let alice = e.alice.2;
    seed_mpt(&mut e.view, iss, MPT_TRANSFERABLE, None, None, &[]);
    let (broker, pseudo) = create_broker(&mut e);
    // Seed 10 of cover held by the pseudo-account (as if deposited and alice later
    // deleted her own MPToken).
    let iss_k = Keylet::mptoken_issuance(&id);
    edit_entry(&mut e.view, &Keylet::mptoken(&iss_k.key, &pseudo), |t| {
        t.set_u64(xrpl_codec::sf::MPT_AMOUNT, 10).unwrap()
    });
    edit_entry(&mut e.view, &iss_k, |i| {
        i.set_u64(xrpl_codec::sf::OUTSTANDING_AMOUNT, 10).unwrap()
    });
    edit_entry(&mut e.view, &broker, |b| {
        b.set_number(xrpl_codec::sf::COVER_AVAILABLE, STNumber::new(10, 0))
            .unwrap()
    });
    let a = e.alice.clone();
    let before = owner_count(&e.view, &alice);
    let five = STAmount::mpt(5, false, id).unwrap();
    assert_eq!(
        withdraw(&mut e, &a, 2, &broker, five, |_| {}),
        TER::TesSuccess
    );
    assert_eq!(mpt_balance(&e.view, &id, &alice), 5);
    assert_eq!(mpt_balance(&e.view, &id, &pseudo), 5);
    assert_eq!(owner_count(&e.view, &alice), before + 1);
    assert_eq!(cover(&e.view, &broker), num(5, 0));
}

#[test]
fn cover_withdraw_mpt_waives_can_transfer_after_fix320() {
    // LoanBrokerCoverWithdraw.cpp: post-fixCleanup3_2_0 the withdraw is a recovery path
    // that bypasses lsfMPTCanTransfer (WaiveMPTCanTransfer::Yes), and
    // MPTInvariant.cpp::ValidMPTTransfer waives CanTransfer for this type.
    let iss = keypair(3).2;
    let id = Keylet::make_mpt_id(1, &iss);
    let mut e = env_with(devnet_rules(&[]), Issue::Mpt { mpt_id: id }, Some(1), None);
    let alice = e.alice.2;
    seed_mpt(
        &mut e.view,
        iss,
        MPT_TRANSFERABLE,
        None,
        None,
        &[(alice, 100, false)],
    );
    let (broker, pseudo) = create_broker(&mut e);
    let a = e.alice.clone();
    let ten = STAmount::mpt(10, false, id).unwrap();
    assert_eq!(deposit(&mut e, &a, 2, &broker, ten), TER::TesSuccess);
    let iss_k = Keylet::mptoken_issuance(&id);
    edit_entry(&mut e.view, &iss_k, |i| i.clear_flag(MPT_TRANSFERABLE));
    // A deposit now fails canTransfer; the withdraw still succeeds.
    let one = STAmount::mpt(1, false, id).unwrap();
    assert_eq!(deposit(&mut e, &a, 3, &broker, one), TER::TecNoAuth);
    let four = STAmount::mpt(4, false, id).unwrap();
    assert_eq!(
        withdraw(&mut e, &a, 4, &broker, four, |_| {}),
        TER::TesSuccess
    );
    assert_eq!(mpt_balance(&e.view, &id, &alice), 94);
    assert_eq!(mpt_balance(&e.view, &id, &pseudo), 6);
    assert_eq!(cover(&e.view, &broker), num(6, 0));
}

// ===========================================================================
// LoanBrokerCoverClawback (78)
// ===========================================================================

pub(super) fn clawback(
    e: &mut Env,
    seq: u32,
    broker: Option<&Keylet>,
    amount: Option<STAmount>,
) -> TER {
    let who = e.issuer.clone();
    let key = broker.map(|b| b.key);
    let t = tx(&who, seq, TransactionType::LoanBrokerCoverClawback, |t| {
        if let Some(k) = key {
            t.set_h256(xrpl_codec::sf::LOAN_BROKER_ID, k).unwrap();
        }
        if let Some(a) = amount {
            t.set_amount(xrpl_codec::sf::AMOUNT, a).unwrap();
        }
    });
    apply(&mut e.view, t)
}

fn allow_clawback(e: &mut Env) {
    let iss = e.issuer.2;
    edit_entry(&mut e.view, &Keylet::account(&iss), |s| {
        s.set_flag(crate::flags::LSF_ALLOW_TRUST_LINE_CLAWBACK)
    });
}

/// An IOU (non-FixedPrecision) broker owned by alice with `cover` IOU deposited.
fn iou_broker_with_cover(fix320: bool, cover_amt: STAmount) -> (Env, Keylet, AccountId) {
    let mut r = devnet_rules(&[]);
    if !fix320 {
        r.disable(&feature_ids::FIX_CLEANUP3_2_0);
    }
    let iss = keypair(3).2;
    let currency = Currency::from_iso("IOU").unwrap();
    let mut e = env_with(
        r,
        Issue::Iou {
            currency,
            issuer: iss,
        },
        Some(1),
        None,
    );
    let alice = e.alice.2;
    let funds = iou(&e, 1, 17);
    fund_iou(&mut e, alice, funds);
    let (broker, pseudo) = create_broker(&mut e);
    let a = e.alice.clone();
    assert_eq!(deposit(&mut e, &a, 2, &broker, cover_amt), TER::TesSuccess);
    allow_clawback(&mut e);
    (e, broker, pseudo)
}

#[test]
fn cover_clawback_iou_amounts_minimum_and_permissions() {
    // LoanBroker_test.cpp testCoverPrecisionGuard "Clawback" and the
    // determineClawAmount cap at CoverAvailable - minimumBrokerCover.
    let ten = {
        let e = env_with(devnet_rules(&[]), Issue::Xrp, None, None);
        iou(&e, 10, 0)
    };
    let (mut e, broker, pseudo) = iou_broker_with_cover(true, ten);
    // preflight shapes
    assert_eq!(clawback(&mut e, 1, None, None), TER::TemInvalid);
    let xrp = STAmount::xrp(1).unwrap();
    assert_eq!(
        clawback(&mut e, 1, Some(&broker), Some(xrp)),
        TER::TemBadAmount
    );
    let neg = iou(&e, -1, 0);
    assert_eq!(
        clawback(&mut e, 1, Some(&broker), Some(neg)),
        TER::TemBadAmount
    );

    let sub_ulp = iou(&e, 1, -16);
    assert_eq!(
        clawback(&mut e, 1, Some(&broker), Some(sub_ulp)),
        TER::TecPrecisionLoss
    );
    let three = iou(&e, 3, 0);
    assert_eq!(
        clawback(&mut e, 2, Some(&broker), Some(three)),
        TER::TesSuccess
    );
    assert_eq!(cover(&e.view, &broker), num(7, 0));
    assert_eq!(line_balance(&e.view, &pseudo, &e), num(7, 0));

    // Identify the broker through Amount.issuer = the broker pseudo-account.
    let by_pseudo = STAmount::iou_from_u64(1, 0, false, e.currency, pseudo).unwrap();
    assert_eq!(clawback(&mut e, 3, None, Some(by_pseudo)), TER::TesSuccess);
    assert_eq!(cover(&e.view, &broker), num(6, 0));
    let by_stranger = STAmount::iou_from_u64(1, 0, false, e.currency, e.evan.2).unwrap();
    assert_eq!(
        clawback(&mut e, 4, None, Some(by_stranger)),
        TER::TecObjectNotFound
    );

    // 50% of 4 of debt must stay: at most 6 - 2 = 4 can be clawed back.
    edit_entry(&mut e.view, &broker, |b| {
        b.set_number(xrpl_codec::sf::DEBT_TOTAL, STNumber::new(4, 0))
            .unwrap();
        b.set_u32(xrpl_codec::sf::COVER_RATE_MINIMUM, 50_000)
            .unwrap();
        b.set_u32(xrpl_codec::sf::COVER_RATE_LIQUIDATION, 50_000)
            .unwrap();
    });
    let five = iou(&e, 5, 0);
    assert_eq!(
        clawback(&mut e, 5, Some(&broker), Some(five)),
        TER::TesSuccess
    );
    assert_eq!(cover(&e.view, &broker), num(2, 0));
    assert_eq!(
        clawback(&mut e, 6, Some(&broker), None),
        TER::TecInsufficientFunds
    );

    // Only the issuer, and only with AllowTrustLineClawback.
    let a = e.alice.clone();
    let key = broker.key;
    let t = tx(&a, 3, TransactionType::LoanBrokerCoverClawback, |t| {
        t.set_h256(xrpl_codec::sf::LOAN_BROKER_ID, key).unwrap();
    });
    assert_eq!(apply(&mut e.view, t), TER::TecNoPermission);
    let iss = e.issuer.2;
    edit_entry(&mut e.view, &Keylet::account(&iss), |s| {
        s.clear_flag(crate::flags::LSF_ALLOW_TRUST_LINE_CLAWBACK)
    });
    edit_entry(&mut e.view, &broker, |b| {
        b.remove(&xrpl_codec::sf::DEBT_TOTAL);
    });
    assert_eq!(
        clawback(&mut e, 7, Some(&broker), None),
        TER::TecNoPermission
    );
}

#[test]
fn cover_clawback_minimum_cover_rounding_by_fix320() {
    // determineClawAmount: post-fixCleanup3_2_0 the minimum is minimumBrokerCover (Upward,
    // rounded to the vault scale); before it, tenthBipsOfValue under Upward with no
    // roundToAsset, and a sub-scale amount is not rejected (canApplyToBrokerCover is off).
    for fix320 in [true, false] {
        let ten = {
            let e = env_with(devnet_rules(&[]), Issue::Xrp, None, None);
            iou(&e, 10, 0)
        };
        let (mut e, broker, _pseudo) = iou_broker_with_cover(fix320, ten);
        let sub_ulp = iou(&e, 1, -16);
        let expected = if fix320 {
            TER::TecPrecisionLoss
        } else {
            TER::TesSuccess
        };
        assert_eq!(clawback(&mut e, 1, Some(&broker), Some(sub_ulp)), expected);
        assert_eq!(cover(&e.view, &broker), num(10, 0));
        // AssetsTotal 1000 puts the Legacy vault scale at -12; 1.5e-13 of required cover
        // rounds Upward to 1e-12 only with the fix.
        let vault_k = Keylet::new(e.vault_id, LedgerEntryType::Vault);
        edit_entry(&mut e.view, &vault_k, |v| {
            v.set_number(xrpl_codec::sf::ASSETS_TOTAL, STNumber::new(1000, 0))
                .unwrap()
        });
        edit_entry(&mut e.view, &broker, |b| {
            b.set_number(xrpl_codec::sf::DEBT_TOTAL, STNumber::new(15, -14))
                .unwrap();
            b.set_u32(xrpl_codec::sf::COVER_RATE_MINIMUM, 100_000)
                .unwrap();
            b.set_u32(xrpl_codec::sf::COVER_RATE_LIQUIDATION, 100_000)
                .unwrap();
        });
        assert_eq!(clawback(&mut e, 2, Some(&broker), None), TER::TesSuccess);
        let left = if fix320 { num(1, -12) } else { num(15, -14) };
        assert_eq!(cover(&e.view, &broker), left);
    }
}

#[test]
fn cover_clawback_max_claw_rounds_downward() {
    // determineClawAmount computes CoverAvailable - minimum under Downward before the
    // ToNearest STAmount conversion: 10.00000000000002 - 5.000000000000001e-15 is
    // 10.0000000000000149999..., so the claw is 10.00000000000001 (a ToNearest subtraction
    // would land on the ...015 tie and round to the even 10.00000000000002).
    let amt = {
        let e = env_with(devnet_rules(&[]), Issue::Xrp, None, None);
        iou(&e, 1_000_000_000_000_002, -14)
    };
    let (mut e, broker, pseudo) = iou_broker_with_cover(true, amt);
    edit_entry(&mut e.view, &broker, |b| {
        b.set_number(
            xrpl_codec::sf::DEBT_TOTAL,
            STNumber::new(5_000_000_000_000_001, -30),
        )
        .unwrap();
        b.set_u32(xrpl_codec::sf::COVER_RATE_MINIMUM, 100_000)
            .unwrap();
        b.set_u32(xrpl_codec::sf::COVER_RATE_LIQUIDATION, 100_000)
            .unwrap();
    });
    assert_eq!(clawback(&mut e, 1, Some(&broker), None), TER::TesSuccess);
    assert_eq!(cover(&e.view, &broker), num(1, -14));
    assert_eq!(line_balance(&e.view, &pseudo, &e), num(1, -14));
}

#[test]
fn number_large330_cusp_rounding() {
    // Number.cpp::Guard::pushOverflow / doRoundUp (CuspRoundingFix::Enabled330): a 19-digit
    // result in [kMaxRep, kMaxRepUp) = [9223372036854775807, 9223372036854775810) rounds to
    // kMaxRep or kMaxRepUp instead of being cut to 18 digits.
    use xrpl_codec::RoundingMode::{Downward, ToNearest, TowardsZero, Upward};
    let cover = num(9_223_372_036_854_776, 0);
    let min = num(192, -3); // exact difference ...775.808
    let k_max_rep = num(9_223_372_036_854_775_807, -3);
    let k_max_rep_up = num(922_337_203_685_477_581, -2);
    {
        let _g = crate::tx::amm_math::NumberScaleGuard::set(true);
        assert_eq!(cover.sub_round(min, Downward).unwrap(), k_max_rep);
        assert_eq!(cover.sub_round(min, TowardsZero).unwrap(), k_max_rep);
        assert_eq!(cover.sub_round(min, ToNearest).unwrap(), k_max_rep); // 808 < 808.5
        assert_eq!(cover.sub_round(min, Upward).unwrap(), k_max_rep_up);
        // 808.5 ties to kMaxRepUp; 809 rounds up; 807 + tiny Upward leaves kMaxRep.
        assert_eq!(
            cover.sub_round(num(1915, -4), ToNearest).unwrap(),
            k_max_rep_up
        );
        assert_eq!(
            cover.sub_round(num(191, -3), ToNearest).unwrap(),
            k_max_rep_up
        );
        let tiny = num(1, -40);
        assert_eq!(k_max_rep.add_round(tiny, Upward).unwrap(), k_max_rep_up);
        assert_eq!(k_max_rep_up.sub_round(tiny, Downward).unwrap(), k_max_rep);
        // Negative values mirror: Downward moves away from zero.
        let neg = Number::ZERO.sub_round(cover, ToNearest).unwrap();
        assert_eq!(neg.add_round(min, Downward).unwrap(), -k_max_rep_up);
        assert_eq!(neg.add_round(min, Upward).unwrap(), -k_max_rep);
    }
    // Outside a Large330 transaction the previous 18-digit cut stays.
    assert_eq!(
        cover.sub_round(min, Downward).unwrap(),
        num(922_337_203_685_477_580, -2)
    );
}

#[test]
fn cover_clawback_large330_cusp_claw_all() {
    // determineClawAmount at the Large330 cusp: CoverAvailable 9223372036854776 less a 0.192
    // minimum is ...775.808, which Large330 rounds Downward to ...775.807. The ToNearest
    // conversion to a 16-digit IOU gives 9223372036854776 either way, so the claw takes all.
    let big = {
        let e = env_with(devnet_rules(&[]), Issue::Xrp, None, None);
        iou(&e, 9_223_372_036_854_776, 0)
    };
    let (mut e, broker, pseudo) = iou_broker_with_cover(true, big);
    edit_entry(&mut e.view, &broker, |b| {
        b.set_number(xrpl_codec::sf::DEBT_TOTAL, STNumber::new(192, -3))
            .unwrap();
        b.set_u32(xrpl_codec::sf::COVER_RATE_MINIMUM, 100_000)
            .unwrap();
        b.set_u32(xrpl_codec::sf::COVER_RATE_LIQUIDATION, 100_000)
            .unwrap();
    });
    let asset = Issue::Iou {
        currency: e.currency,
        issuer: e.issuer.2,
    };
    let near = xrpl_codec::RoundingMode::ToNearest;
    let rippled = num(9_223_372_036_854_775_807, -3)
        .to_stamount(asset, near)
        .unwrap();
    assert_eq!(Number::from_amount(&rippled), num(9_223_372_036_854_776, 0));
    assert_eq!(clawback(&mut e, 1, Some(&broker), None), TER::TesSuccess);
    assert_eq!(cover(&e.view, &broker), Number::ZERO);
    assert_eq!(line_balance(&e.view, &pseudo, &e), Number::ZERO);
}

#[test]
fn cover_clawback_large330_cusp_mpt_claw() {
    // fixCleanup3_3_0 without fixCleanup3_2_0 (Large330 Number, unrounded tenthBipsOfValue
    // minimum): CoverAvailable 922337203685477581 less a 0.2 minimum is ...580.8, a 19-digit
    // cusp value. Large330 rounds it Downward to ...580.7 and the ToNearest MPT conversion
    // claws 922337203685477581 (all of it). Cutting to 18 digits first would claw ...580.
    // (For IOU assets the 16-digit conversion and associateAsset hide the cusp.)
    let iss = keypair(3).2;
    let id = Keylet::make_mpt_id(1, &iss);
    let mut r = devnet_rules(&[]);
    r.disable(&feature_ids::FIX_CLEANUP3_2_0);
    let mut e = env_with(r, Issue::Mpt { mpt_id: id }, Some(1), None);
    let alice = e.alice.2;
    let big: u64 = 922_337_203_685_477_581;
    seed_mpt(
        &mut e.view,
        iss,
        MPT_TRANSFERABLE | crate::flags::LSF_MPT_CAN_CLAWBACK,
        None,
        None,
        &[(alice, big, false)],
    );
    let (broker, pseudo) = create_broker(&mut e);
    let a = e.alice.clone();
    let amt = STAmount::mpt(big, false, id).unwrap();
    assert_eq!(deposit(&mut e, &a, 2, &broker, amt), TER::TesSuccess);
    edit_entry(&mut e.view, &broker, |b| {
        b.set_number(xrpl_codec::sf::DEBT_TOTAL, STNumber::new(2, -1))
            .unwrap();
        b.set_u32(xrpl_codec::sf::COVER_RATE_MINIMUM, 100_000)
            .unwrap();
        b.set_u32(xrpl_codec::sf::COVER_RATE_LIQUIDATION, 100_000)
            .unwrap();
    });
    assert_eq!(clawback(&mut e, 1, Some(&broker), None), TER::TesSuccess);
    assert_eq!(mpt_balance(&e.view, &id, &pseudo), 0);
    assert_eq!(cover(&e.view, &broker), Number::ZERO);
}

#[test]
fn cover_clawback_fixed_precision_and_mpt() {
    // LoanBroker_test.cpp::testFixedPrecisionCover clawback legs and the MPT leg.
    let iss = keypair(3).2;
    let currency = Currency::from_iso("IOU").unwrap();
    let r = devnet_rules(&[feature_ids::LENDING_PROTOCOL_V1_2]);
    let mut e = env_with(
        r,
        Issue::Iou {
            currency,
            issuer: iss,
        },
        Some(2),
        Some(6),
    );
    let alice = e.alice.2;
    let funds = iou(&e, 10, 9);
    fund_iou(&mut e, alice, funds);
    let (broker, pseudo) = create_broker(&mut e);
    let a = e.alice.clone();
    let amt = iou(&e, 10, 0);
    assert_eq!(deposit(&mut e, &a, 2, &broker, amt), TER::TesSuccess);
    allow_clawback(&mut e);
    let x = iou(&e, 18, -7);
    assert_eq!(clawback(&mut e, 1, Some(&broker), Some(x)), TER::TesSuccess);
    assert_eq!(cover(&e.view, &broker), num(9_999_999, -6));
    assert_eq!(line_balance(&e.view, &pseudo, &e), num(9_999_999, -6));
    let x = iou(&e, 1, -7);
    assert_eq!(
        clawback(&mut e, 2, Some(&broker), Some(x)),
        TER::TecPrecisionLoss
    );
    assert_eq!(clawback(&mut e, 3, Some(&broker), None), TER::TesSuccess);
    assert_eq!(cover(&e.view, &broker), Number::ZERO);
    assert_eq!(line_balance(&e.view, &pseudo, &e), Number::ZERO);

    // MPT: needs lsfMPTCanClawback.
    let id = Keylet::make_mpt_id(1, &iss);
    let mut e = env_with(devnet_rules(&[]), Issue::Mpt { mpt_id: id }, Some(1), None);
    let alice = e.alice.2;
    seed_mpt(
        &mut e.view,
        iss,
        MPT_TRANSFERABLE,
        None,
        None,
        &[(alice, 100, false)],
    );
    let (broker, pseudo) = create_broker(&mut e);
    let a = e.alice.clone();
    let ten = STAmount::mpt(10, false, id).unwrap();
    assert_eq!(deposit(&mut e, &a, 2, &broker, ten), TER::TesSuccess);
    let one = STAmount::mpt(1, false, id).unwrap();
    assert_eq!(
        clawback(&mut e, 1, Some(&broker), Some(one)),
        TER::TecNoPermission
    );
    edit_entry(&mut e.view, &Keylet::mptoken_issuance(&id), |i| {
        i.set_flag(crate::flags::LSF_MPT_CAN_CLAWBACK)
    });
    assert_eq!(
        clawback(&mut e, 2, Some(&broker), Some(one)),
        TER::TesSuccess
    );
    assert_eq!(mpt_balance(&e.view, &id, &pseudo), 9);
    assert_eq!(cover(&e.view, &broker), num(9, 0));
    let iss_sle = e
        .view
        .read(&Keylet::mptoken_issuance(&id))
        .unwrap()
        .unwrap();
    assert_eq!(
        iss_sle.get_u64(&xrpl_codec::sf::OUTSTANDING_AMOUNT),
        Some(99)
    );
}

// ===========================================================================
// LoanBrokerDelete (75)
// ===========================================================================

pub(super) fn broker_delete(e: &mut Env, who: &Keys, seq: u32, key: Hash256) -> TER {
    let t = tx(who, seq, TransactionType::LoanBrokerDelete, |t| {
        t.set_h256(xrpl_codec::sf::LOAN_BROKER_ID, key).unwrap();
    });
    apply(&mut e.view, t)
}

/// Removes `holder`'s (empty) MPToken directly, as an MPTokenAuthorize unauthorize would.
fn drop_mptoken(e: &mut Env, id: &[u8; 24], holder: AccountId) {
    let k = Keylet::mptoken(&Keylet::mptoken_issuance(id).key, &holder);
    seed(&mut e.view, |sb| {
        let tok = sb.peek(&k).unwrap().unwrap();
        assert_eq!(tok.get_u64(&xrpl_codec::sf::MPT_AMOUNT).unwrap_or(0), 0);
        let page = tok.get_u64(&xrpl_codec::sf::OWNER_NODE).unwrap_or(0);
        assert!(crate::directory::owner_dir_remove(sb, &holder, page, &k.key, false).unwrap());
        adjust_owner_count(sb, &holder, -1).unwrap();
        sb.erase(k.key, tok).unwrap();
    });
}

#[test]
fn broker_delete_iou_pays_out_cover_and_deletes_pseudo() {
    // LoanBroker_test.cpp lifecycle: LoanBrokerDelete returns the cover to the owner and
    // removes the broker, its pseudo-account, holding and directory links.
    let iss = keypair(3).2;
    let currency = Currency::from_iso("IOU").unwrap();
    let mut e = env_with(
        devnet_rules(&[]),
        Issue::Iou {
            currency,
            issuer: iss,
        },
        Some(1),
        None,
    );
    let alice = e.alice.2;
    let vault_pseudo = keypair(4).2;
    let funds = iou(&e, 1000, 0);
    fund_iou(&mut e, alice, funds);
    let oc_before = owner_count(&e.view, &alice);
    let (broker, pseudo) = create_broker(&mut e);
    assert_eq!(owner_count(&e.view, &alice), oc_before + 2);
    let a = e.alice.clone();
    let ten = iou(&e, 10, 0);
    assert_eq!(deposit(&mut e, &a, 2, &broker, ten), TER::TesSuccess);
    assert_eq!(line_balance(&e.view, &alice, &e), num(990, 0));

    let ev = e.evan.clone();
    assert_eq!(
        broker_delete(&mut e, &ev, 1, broker.key),
        TER::TecNoPermission
    );
    assert_eq!(broker_delete(&mut e, &a, 3, Hash256::ZERO), TER::TemInvalid);
    assert_eq!(
        broker_delete(&mut e, &a, 3, Hash256([7; 32])),
        TER::TecNoEntry
    );
    edit_entry(&mut e.view, &broker, |b| {
        b.set_u32(xrpl_codec::sf::OWNER_COUNT, 1).unwrap()
    });
    assert_eq!(
        broker_delete(&mut e, &a, 4, broker.key),
        TER::TecHasObligations
    );
    // Debt that rounds to zero TowardsZero at the vault scale (-12 for AssetsTotal 1000) is
    // tolerated; one unit at that scale is not.
    let vault_k = Keylet::new(e.vault_id, LedgerEntryType::Vault);
    edit_entry(&mut e.view, &vault_k, |v| {
        v.set_number(xrpl_codec::sf::ASSETS_TOTAL, STNumber::new(1000, 0))
            .unwrap()
    });
    edit_entry(&mut e.view, &broker, |b| {
        b.remove(&xrpl_codec::sf::OWNER_COUNT);
        b.set_number(xrpl_codec::sf::DEBT_TOTAL, STNumber::new(1, -12))
            .unwrap();
    });
    assert_eq!(
        broker_delete(&mut e, &a, 5, broker.key),
        TER::TecHasObligations
    );
    edit_entry(&mut e.view, &broker, |b| {
        b.set_number(xrpl_codec::sf::DEBT_TOTAL, STNumber::new(9, -13))
            .unwrap();
    });
    assert_eq!(broker_delete(&mut e, &a, 6, broker.key), TER::TesSuccess);

    assert!(!e.view.exists(&broker).unwrap());
    assert!(!e.view.exists(&Keylet::account(&pseudo)).unwrap());
    assert!(!e
        .view
        .exists(&Keylet::ripple_state(&pseudo, &iss, &currency))
        .unwrap());
    assert!(!e.view.exists(&Keylet::owner_dir(&pseudo)).unwrap());
    assert!(!e.view.exists(&Keylet::owner_dir(&vault_pseudo)).unwrap());
    assert_eq!(line_balance(&e.view, &alice, &e), num(1000, 0));
    assert_eq!(owner_count(&e.view, &alice), oc_before);
}

#[test]
fn broker_delete_mpt_owner_holding_by_fix350() {
    // LoanBrokerDelete.cpp: post-fixCleanup3_5_0 a nonzero cover first gets the owner a
    // holding (addEmptyHolding); before it the MPT payout to an owner with no MPToken fails.
    for fix350 in [true, false] {
        let iss = keypair(3).2;
        let id = Keylet::make_mpt_id(1, &iss);
        let mut r = devnet_rules(&[]);
        if !fix350 {
            r.disable(&feature_ids::FIX_CLEANUP3_5_0);
        }
        let mut e = env_with(r, Issue::Mpt { mpt_id: id }, Some(1), None);
        let alice = e.alice.2;
        seed_mpt(
            &mut e.view,
            iss,
            MPT_TRANSFERABLE,
            None,
            None,
            &[(alice, 10, false)],
        );
        let (broker, pseudo) = create_broker(&mut e);
        let a = e.alice.clone();
        let ten = STAmount::mpt(10, false, id).unwrap();
        assert_eq!(deposit(&mut e, &a, 2, &broker, ten), TER::TesSuccess);
        drop_mptoken(&mut e, &id, alice);
        let oc = owner_count(&e.view, &alice);
        let ter = broker_delete(&mut e, &a, 3, broker.key);
        if fix350 {
            assert_eq!(ter, TER::TesSuccess);
            assert_eq!(mpt_balance(&e.view, &id, &alice), 10);
            assert_eq!(owner_count(&e.view, &alice), oc - 2 + 1);
            assert!(!e.view.exists(&Keylet::account(&pseudo)).unwrap());
            let iss_k = Keylet::mptoken_issuance(&id);
            assert!(!e
                .view
                .exists(&Keylet::mptoken(&iss_k.key, &pseudo))
                .unwrap());
        } else {
            assert_eq!(ter, TER::TecNoAuth);
            assert!(e.view.exists(&broker).unwrap());
        }
    }
}

#[test]
fn broker_delete_fix350_releases_reserve_before_owner_holding() {
    // LoanBrokerDelete.cpp: post-fixCleanup3_5_0 the broker's two owner-count units drop
    // before addEmptyHolding, so the owner's new MPToken can use that reserve. With an owner
    // count of 2 the MPToken would need reserve(3); after the release it needs none.
    let iss = keypair(3).2;
    let id = Keylet::make_mpt_id(1, &iss);
    let mut e = env_with(devnet_rules(&[]), Issue::Mpt { mpt_id: id }, Some(1), None);
    let alice = e.alice.2;
    seed_mpt(
        &mut e.view,
        iss,
        MPT_TRANSFERABLE,
        None,
        None,
        &[(alice, 10, false)],
    );
    let (broker, _pseudo) = create_broker(&mut e);
    let a = e.alice.clone();
    let ten = STAmount::mpt(10, false, id).unwrap();
    assert_eq!(deposit(&mut e, &a, 2, &broker, ten), TER::TesSuccess);
    drop_mptoken(&mut e, &id, alice);
    assert_eq!(owner_count(&e.view, &alice), 2);
    let tight = e.view.fees().account_reserve(1, 1);
    edit_entry(&mut e.view, &Keylet::account(&alice), |s| {
        s.set_amount(xrpl_codec::sf::BALANCE, STAmount::xrp(tight).unwrap())
            .unwrap()
    });
    assert_eq!(broker_delete(&mut e, &a, 3, broker.key), TER::TesSuccess);
    assert_eq!(mpt_balance(&e.view, &id, &alice), 10);
    assert_eq!(owner_count(&e.view, &alice), 1);
}

// ===========================================================================
// LoanManage (82)
// ===========================================================================

const LOAN_ID: Hash256 = Hash256([0x4C; 32]);

fn loan_k() -> Keylet {
    Keylet::new(LOAN_ID, LedgerEntryType::Loan)
}

/// Seeds an open Loan of `principal` (+`interest` scheduled, +`fee` management fee) against
/// `broker`, with vault/broker balances consistent with `version` (0 Legacy, 1 CashBasis,
/// 2 FixedPrecision): 1000 deposited, `principal` lent out.
fn seed_loan(e: &mut Env, broker: &Keylet, version: u8, principal: i64, interest: i64, fee: i64) {
    use xrpl_codec::sf;
    let broker_id = broker.key;
    let evan = e.evan.2;
    seed(&mut e.view, |sb| {
        let mut loan = STObject::new();
        loan.set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::Loan.as_u16())
            .unwrap();
        loan.set_u32(sf::FLAGS, 0).unwrap();
        loan.set_u64(sf::OWNER_NODE, 0).unwrap();
        loan.set_u64(sf::LOAN_BROKER_NODE, 0).unwrap();
        loan.set_h256(sf::LOAN_BROKER_ID, broker_id).unwrap();
        loan.set_u32(sf::LOAN_SEQUENCE, 1).unwrap();
        loan.set_account(sf::BORROWER, evan).unwrap();
        loan.set_u32(sf::START_DATE, 500).unwrap();
        loan.set_u32(sf::PAYMENT_INTERVAL, 1000).unwrap();
        loan.set_u32(sf::GRACE_PERIOD, 50).unwrap();
        loan.set_u32(sf::NEXT_PAYMENT_DUE_DATE, 1500).unwrap();
        loan.set_u32(sf::PAYMENT_REMAINING, 10).unwrap();
        loan.set_number(
            sf::PERIODIC_PAYMENT,
            STNumber::new(principal + interest + fee, -1),
        )
        .unwrap();
        loan.set_number(sf::PRINCIPAL_OUTSTANDING, STNumber::new(principal, 0))
            .unwrap();
        loan.set_number(
            sf::TOTAL_VALUE_OUTSTANDING,
            STNumber::new(principal + interest + fee, 0),
        )
        .unwrap();
        if fee != 0 {
            loan.set_number(sf::MANAGEMENT_FEE_OUTSTANDING, STNumber::new(fee, 0))
                .unwrap();
        }
        loan.set_i32(sf::LOAN_SCALE, -12).unwrap();
        sb.insert(LOAN_ID, loan).unwrap();

        let mut b = sb.peek(broker).unwrap().unwrap();
        b.set_u32(sf::OWNER_COUNT, 1).unwrap();
        let debt = if version == 0 {
            principal + interest
        } else {
            principal
        };
        b.set_number(sf::DEBT_TOTAL, STNumber::new(debt, 0))
            .unwrap();
        b.set_u32(sf::COVER_RATE_MINIMUM, 10_000).unwrap();
        b.set_u32(sf::COVER_RATE_LIQUIDATION, 50_000).unwrap();
        sb.update(broker.key, b).unwrap();
    });
    let vault_k = Keylet::new(e.vault_id, LedgerEntryType::Vault);
    edit_entry(&mut e.view, &vault_k, |v| {
        let available = 1000 - principal;
        v.set_number(sf::ASSETS_AVAILABLE, STNumber::new(available, 0))
            .unwrap();
        match version {
            0 => v
                .set_number(sf::ASSETS_TOTAL, STNumber::new(1000 + interest, 0))
                .unwrap(),
            1 => v
                .set_number(sf::ASSETS_TOTAL, STNumber::new(1000, 0))
                .unwrap(),
            _ => {
                v.set_number(sf::ASSETS_TOTAL, STNumber::new(1000, 0))
                    .unwrap();
                v.set_number(sf::ASSETS_DEPLOYED, STNumber::new(principal, 0))
                    .unwrap();
                v.set_number(sf::YIELD_UNREALIZED, STNumber::new(interest, 0))
                    .unwrap();
            }
        }
    });
}

fn manage(e: &mut Env, who: &Keys, seq: u32, flags: u32) -> TER {
    let t = tx(who, seq, TransactionType::LoanManage, |t| {
        t.set_h256(xrpl_codec::sf::LOAN_ID, LOAN_ID).unwrap();
        t.set_u32(xrpl_codec::sf::FLAGS, TF_FULLY_CANONICAL_SIG | flags)
            .unwrap();
    });
    apply(&mut e.view, t)
}

fn vault_num(e: &Env, f: &xrpl_codec::SField) -> Number {
    let v = e
        .view
        .read(&Keylet::new(e.vault_id, LedgerEntryType::Vault))
        .unwrap()
        .unwrap();
    v.get_number(f).map_or(Number::ZERO, |n| {
        Number::new(n.mantissa, n.exponent).unwrap()
    })
}

fn entry_num(view: &OpenView, k: &Keylet, f: &xrpl_codec::SField) -> Number {
    view.read(k)
        .unwrap()
        .unwrap()
        .get_number(f)
        .map_or(Number::ZERO, |n| {
            Number::new(n.mantissa, n.exponent).unwrap()
        })
}

const DEFAULT: u32 = crate::tx::lending_assets::TF_LOAN_DEFAULT;
const IMPAIR: u32 = crate::tx::lending_assets::TF_LOAN_IMPAIR;
const UNIMPAIR: u32 = crate::tx::lending_assets::TF_LOAN_UNIMPAIR;

/// IOU env + broker with 100 of cover, the vault pseudo-account holding `available` IOU.
fn manage_env(r: Rules, version: u8, scale: Option<u8>) -> (Env, Keylet, AccountId, AccountId) {
    let iss = keypair(3).2;
    let currency = Currency::from_iso("IOU").unwrap();
    let mut e = env_with(
        r,
        Issue::Iou {
            currency,
            issuer: iss,
        },
        Some(version),
        scale,
    );
    let alice = e.alice.2;
    let funds = iou(&e, 1000, 0);
    fund_iou(&mut e, alice, funds);
    let (broker, pseudo) = create_broker(&mut e);
    let a = e.alice.clone();
    let hundred = iou(&e, 100, 0);
    assert_eq!(deposit(&mut e, &a, 2, &broker, hundred), TER::TesSuccess);
    let vault_pseudo = keypair(4).2;
    let held = iou(&e, 900, 0);
    fund_iou(&mut e, vault_pseudo, held);
    (e, broker, pseudo, vault_pseudo)
}

#[test]
fn loan_manage_cash_basis_impair_unimpair_default() {
    // LoanManage.cpp cash-basis (CashBasis vault) paths; Loan_test.cpp "LoanManage" flows.
    let (mut e, broker, pseudo, vault_pseudo) = manage_env(devnet_rules(&[]), 1, None);
    seed_loan(&mut e, &broker, 1, 100, 10, 1);
    let a = e.alice.clone();
    let ev = e.evan.clone();
    // preflight / preclaim
    assert_eq!(manage(&mut e, &a, 3, IMPAIR | DEFAULT), TER::TemInvalidFlag);
    assert_eq!(manage(&mut e, &ev, 1, IMPAIR), TER::TecNoPermission);
    assert_eq!(manage(&mut e, &a, 3, UNIMPAIR), TER::TecNoPermission);
    // fixCleanup3_4_0: impair only once late (now > NextPaymentDueDate = 1500).
    e.view.header_mut().parent_close_time = 1500;
    assert_eq!(manage(&mut e, &a, 4, IMPAIR), TER::TecTooSoon);
    e.view.header_mut().parent_close_time = 1501;
    assert_eq!(manage(&mut e, &a, 5, IMPAIR), TER::TesSuccess);
    assert_eq!(vault_num(&e, &xrpl_codec::sf::LOSS_UNREALIZED), num(100, 0));
    assert_eq!(manage(&mut e, &a, 6, IMPAIR), TER::TecNoPermission);
    assert_eq!(manage(&mut e, &a, 7, UNIMPAIR), TER::TesSuccess);
    assert_eq!(
        vault_num(&e, &xrpl_codec::sf::LOSS_UNREALIZED),
        Number::ZERO
    );
    let loan = e.view.read(&loan_k()).unwrap().unwrap();
    assert!(!loan.is_flag(crate::tx::lending_assets::LSF_LOAN_IMPAIRED));
    assert_eq!(
        loan.get_u32(&xrpl_codec::sf::NEXT_PAYMENT_DUE_DATE),
        Some(1500)
    );
    // Default only after NextPaymentDueDate + GracePeriod (exclusive post-fix340).
    assert_eq!(manage(&mut e, &a, 8, IMPAIR), TER::TesSuccess);
    e.view.header_mut().parent_close_time = 1550;
    assert_eq!(manage(&mut e, &a, 9, DEFAULT), TER::TecTooSoon);
    e.view.header_mut().parent_close_time = 1551;
    assert_eq!(manage(&mut e, &a, 10, DEFAULT), TER::TesSuccess);
    // Cover: min(10% of 100 DebtTotal -> 10, x50% -> 5, PrincipalOutstanding 100) = 5.
    assert_eq!(cover(&e.view, &broker), num(95, 0));
    assert_eq!(
        entry_num(&e.view, &broker, &xrpl_codec::sf::DEBT_TOTAL),
        Number::ZERO
    );
    assert_eq!(vault_num(&e, &xrpl_codec::sf::ASSETS_TOTAL), num(905, 0));
    assert_eq!(
        vault_num(&e, &xrpl_codec::sf::ASSETS_AVAILABLE),
        num(905, 0)
    );
    assert_eq!(
        vault_num(&e, &xrpl_codec::sf::LOSS_UNREALIZED),
        Number::ZERO
    );
    assert_eq!(line_balance(&e.view, &pseudo, &e), num(95, 0));
    assert_eq!(line_balance(&e.view, &vault_pseudo, &e), num(905, 0));
    let loan = e.view.read(&loan_k()).unwrap().unwrap();
    assert!(loan.is_flag(crate::tx::lending_assets::LSF_LOAN_DEFAULT));
    for f in [
        xrpl_codec::sf::PRINCIPAL_OUTSTANDING,
        xrpl_codec::sf::TOTAL_VALUE_OUTSTANDING,
        xrpl_codec::sf::MANAGEMENT_FEE_OUTSTANDING,
    ] {
        assert!(!loan.contains(&f));
    }
    assert!(!loan.contains(&xrpl_codec::sf::PAYMENT_REMAINING));
    assert!(!loan.contains(&xrpl_codec::sf::NEXT_PAYMENT_DUE_DATE));
    assert_eq!(manage(&mut e, &a, 11, UNIMPAIR), TER::TecNoPermission);
}

#[test]
fn loan_manage_pre_fix340_moves_due_dates_and_inclusive_default() {
    // Pre-fixCleanup3_4_0: impairing an on-time loan moves NextPaymentDueDate to now;
    // unimpairing restores max(Previous, Start) + interval while that has not passed; the
    // default boundary is inclusive.
    let mut r = devnet_rules(&[]);
    r.disable(&feature_ids::FIX_CLEANUP3_4_0);
    r.disable(&feature_ids::FIX_CLEANUP3_5_0);
    let (mut e, broker, _pseudo, _vp) = manage_env(r, 1, None);
    seed_loan(&mut e, &broker, 1, 100, 10, 1);
    let a = e.alice.clone();
    e.view.header_mut().parent_close_time = 1200;
    assert_eq!(manage(&mut e, &a, 3, IMPAIR), TER::TesSuccess);
    let loan = e.view.read(&loan_k()).unwrap().unwrap();
    assert_eq!(
        loan.get_u32(&xrpl_codec::sf::NEXT_PAYMENT_DUE_DATE),
        Some(1200)
    );
    assert_eq!(manage(&mut e, &a, 4, UNIMPAIR), TER::TesSuccess);
    let loan = e.view.read(&loan_k()).unwrap().unwrap();
    assert_eq!(
        loan.get_u32(&xrpl_codec::sf::NEXT_PAYMENT_DUE_DATE),
        Some(1500)
    );
    e.view.header_mut().parent_close_time = 1600;
    assert_eq!(manage(&mut e, &a, 5, IMPAIR), TER::TesSuccess);
    assert_eq!(manage(&mut e, &a, 6, UNIMPAIR), TER::TesSuccess);
    let loan = e.view.read(&loan_k()).unwrap().unwrap();
    assert_eq!(
        loan.get_u32(&xrpl_codec::sf::NEXT_PAYMENT_DUE_DATE),
        Some(2600)
    );
    e.view.header_mut().parent_close_time = 2650;
    assert_eq!(manage(&mut e, &a, 7, DEFAULT), TER::TesSuccess);
}

#[test]
fn loan_manage_legacy_exposure_is_value_less_fee() {
    // instant_recognition::loanVaultExposure = TotalValueOutstanding - ManagementFee.
    let (mut e, broker, _pseudo, vault_pseudo) = manage_env(devnet_rules(&[]), 0, None);
    seed_loan(&mut e, &broker, 0, 100, 9, 1);
    let a = e.alice.clone();
    e.view.header_mut().parent_close_time = 1501;
    assert_eq!(manage(&mut e, &a, 3, IMPAIR), TER::TesSuccess);
    assert_eq!(vault_num(&e, &xrpl_codec::sf::LOSS_UNREALIZED), num(109, 0));
    e.view.header_mut().parent_close_time = 1551;
    assert_eq!(manage(&mut e, &a, 4, DEFAULT), TER::TesSuccess);
    // DebtTotal 109 -> minimum 10.9 -> 5.45 covered; AssetsTotal 1009 - (109 - 5.45).
    assert_eq!(cover(&e.view, &broker), num(9455, -2));
    assert_eq!(vault_num(&e, &xrpl_codec::sf::ASSETS_TOTAL), num(90545, -2));
    assert_eq!(
        vault_num(&e, &xrpl_codec::sf::ASSETS_AVAILABLE),
        num(90545, -2)
    );
    assert_eq!(line_balance(&e.view, &vault_pseudo, &e), num(90545, -2));
}

#[test]
fn loan_manage_fixed_precision_default_floors_cover_on_available_grid() {
    // LoanManage.cpp::defaultLoanFixedPrecision / calculateDefaultCover: DebtTotal
    // 100.000001 at 10% then 50% is 5.00000005; creditToPosteriorAvailableScale floors
    // AssetsAvailable + cover on the 1e-6 grid, so 5 moves. AssetsDeployed drops by the
    // full principal and AssetsTotal is re-derived.
    let r = devnet_rules(&[feature_ids::LENDING_PROTOCOL_V1_2]);
    let (mut e, broker, pseudo, vault_pseudo) = manage_env(r, 2, Some(6));
    seed_loan(&mut e, &broker, 2, 100, 9, 1);
    edit_entry(&mut e.view, &broker, |b| {
        b.set_number(xrpl_codec::sf::DEBT_TOTAL, STNumber::new(100_000_001, -6))
            .unwrap()
    });
    let a = e.alice.clone();
    e.view.header_mut().parent_close_time = 1501;
    assert_eq!(manage(&mut e, &a, 3, IMPAIR), TER::TesSuccess);
    assert_eq!(vault_num(&e, &xrpl_codec::sf::LOSS_UNREALIZED), num(100, 0));
    e.view.header_mut().parent_close_time = 1551;
    assert_eq!(manage(&mut e, &a, 4, DEFAULT), TER::TesSuccess);
    assert_eq!(cover(&e.view, &broker), num(95, 0));
    assert_eq!(
        entry_num(&e.view, &broker, &xrpl_codec::sf::DEBT_TOTAL),
        num(1, -6)
    );
    assert_eq!(
        vault_num(&e, &xrpl_codec::sf::ASSETS_AVAILABLE),
        num(905, 0)
    );
    assert_eq!(
        vault_num(&e, &xrpl_codec::sf::ASSETS_DEPLOYED),
        Number::ZERO
    );
    assert_eq!(
        vault_num(&e, &xrpl_codec::sf::YIELD_UNREALIZED),
        Number::ZERO
    );
    assert_eq!(
        vault_num(&e, &xrpl_codec::sf::LOSS_UNREALIZED),
        Number::ZERO
    );
    assert_eq!(vault_num(&e, &xrpl_codec::sf::ASSETS_TOTAL), num(905, 0));
    assert_eq!(line_balance(&e.view, &pseudo, &e), num(95, 0));
    assert_eq!(line_balance(&e.view, &vault_pseudo, &e), num(905, 0));
}

#[test]
fn loan_manage_fixed_precision_impair_limited_by_deployed() {
    // adjustVaultBalances: a Loan can only be impaired for as much as is deployed.
    let r = devnet_rules(&[feature_ids::LENDING_PROTOCOL_V1_2]);
    let (mut e, broker, _pseudo, _vp) = manage_env(r, 2, Some(6));
    seed_loan(&mut e, &broker, 2, 100, 9, 1);
    let vault_k = Keylet::new(e.vault_id, LedgerEntryType::Vault);
    edit_entry(&mut e.view, &vault_k, |v| {
        v.set_number(xrpl_codec::sf::ASSETS_DEPLOYED, STNumber::new(50, 0))
            .unwrap();
        v.set_number(xrpl_codec::sf::ASSETS_TOTAL, STNumber::new(950, 0))
            .unwrap();
    });
    let a = e.alice.clone();
    e.view.header_mut().parent_close_time = 1501;
    assert_eq!(manage(&mut e, &a, 3, IMPAIR), TER::TecLimitExceeded);
    edit_entry(&mut e.view, &vault_k, |v| {
        v.set_number(xrpl_codec::sf::ASSETS_DEPLOYED, STNumber::new(100, 0))
            .unwrap();
        v.set_number(xrpl_codec::sf::ASSETS_TOTAL, STNumber::new(1000, 0))
            .unwrap();
    });
    assert_eq!(manage(&mut e, &a, 4, IMPAIR), TER::TesSuccess);
    assert_eq!(manage(&mut e, &a, 5, UNIMPAIR), TER::TesSuccess);
    assert_eq!(
        vault_num(&e, &xrpl_codec::sf::LOSS_UNREALIZED),
        Number::ZERO
    );
    assert_eq!(vault_num(&e, &xrpl_codec::sf::ASSETS_TOTAL), num(1000, 0));
}

#[test]
fn loan_manage_default_moves_frozen_cover() {
    // FreezeInvariant.cpp: a fixCleanup3_4_0 LoanManage default may move the vault's own
    // currency out of the broker and into the vault while the issuer is globally frozen.
    // (TransfersNotFrozen only enforces with featureDeepFreeze, which devnet_rules carries.)
    let (mut e, broker, pseudo, vault_pseudo) = manage_env(devnet_rules(&[]), 1, None);
    seed_loan(&mut e, &broker, 1, 100, 10, 1);
    let iss = e.issuer.2;
    edit_entry(&mut e.view, &Keylet::account(&iss), |s| {
        s.set_flag(crate::flags::LSF_GLOBAL_FREEZE)
    });
    let a = e.alice.clone();
    e.view.header_mut().parent_close_time = 1551;
    assert_eq!(manage(&mut e, &a, 3, DEFAULT), TER::TesSuccess);
    assert_eq!(line_balance(&e.view, &pseudo, &e), num(95, 0));
    assert_eq!(line_balance(&e.view, &vault_pseudo, &e), num(905, 0));
}

#[test]
fn loan_manage_default_mpt_waives_can_transfer() {
    // MPTInvariant.cpp::ValidMPTTransfer: post-fixCleanup3_5_0 the default's own vault asset
    // waives lsfMPTCanTransfer.
    let iss = keypair(3).2;
    let id = Keylet::make_mpt_id(1, &iss);
    let mut e = env_with(devnet_rules(&[]), Issue::Mpt { mpt_id: id }, Some(1), None);
    let alice = e.alice.2;
    let vault_pseudo = keypair(4).2;
    seed_mpt(
        &mut e.view,
        iss,
        MPT_TRANSFERABLE,
        None,
        None,
        &[(alice, 100, false), (vault_pseudo, 900, false)],
    );
    let (broker, pseudo) = create_broker(&mut e);
    let a = e.alice.clone();
    let hundred = STAmount::mpt(100, false, id).unwrap();
    assert_eq!(deposit(&mut e, &a, 2, &broker, hundred), TER::TesSuccess);
    edit_entry(&mut e.view, &Keylet::mptoken_issuance(&id), |i| {
        i.clear_flag(MPT_TRANSFERABLE)
    });
    seed_loan(&mut e, &broker, 1, 100, 10, 1);
    e.view.header_mut().parent_close_time = 1551;
    assert_eq!(manage(&mut e, &a, 3, DEFAULT), TER::TesSuccess);
    assert_eq!(mpt_balance(&e.view, &id, &pseudo), 95);
    assert_eq!(mpt_balance(&e.view, &id, &vault_pseudo), 905);
}
