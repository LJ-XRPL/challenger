#![no_main]

use arbitrary::Unstructured;
use libfuzzer_sys::fuzz_target;
use xrpl_codec::{sf, Currency, Issue, STAmount, STArray, STObject, TransactionType};
use xrpl_crypto::{AccountId, KeyType, PublicKey, Seed};
use xrpl_tx_engine::flags::{
    LSF_DEFAULT_RIPPLE, TF_ALL_OR_NOTHING, TF_FULLY_CANONICAL_SIG, TF_IMMEDIATE_OR_CANCEL,
    TF_INDEPENDENT, TF_INNER_BATCH_TXN, TF_MPT_CAN_CLAWBACK, TF_MPT_CAN_ESCROW, TF_MPT_CAN_LOCK,
    TF_MPT_CAN_TRADE, TF_MPT_CAN_TRANSFER, TF_ONLY_ONE, TF_PASSIVE, TF_SELL, TF_SINGLE_ASSET,
    TF_TWO_ASSET, TF_UNTIL_FAILURE, TF_WITHDRAW_ALL,
};
use xrpl_tx_engine::{
    apply_transaction, create_account_root, feature_ids, preflight_tx, ApplyFlags, FeeSettings,
    Keylet, OpenView, ReadView, Rules, TER,
};

fn make_raw_rules() -> Rules {
    let mut rules = Rules::empty();
    rules.enable(feature_ids::ENFORCE_INVARIANTS);
    rules
}

fn make_cross_amendment_rules(mask: u32) -> Rules {
    let mut rules = Rules::empty();
    // Always enforce protocol invariants during stateful fuzzing.
    rules.enable(feature_ids::ENFORCE_INVARIANTS);

    let toggleable = [
        feature_ids::AMM,
        feature_ids::AMM_CLAWBACK,
        feature_ids::CLAWBACK,
        feature_ids::MP_TOKENS_V1,
        feature_ids::MP_TOKENS_V2,
        feature_ids::BATCH_V1_1,
        feature_ids::SINGLE_ASSET_VAULT,
        feature_ids::ESCROW,
        feature_ids::TOKEN_ESCROW,
        feature_ids::FLOW,
        feature_ids::FLOW_CROSS,
        feature_ids::CHECKS,
        feature_ids::DEEP_FREEZE,
        feature_ids::DISALLOW_INCOMING,
        feature_ids::TICKET_BATCH,
        feature_ids::PERMISSIONED_DOMAINS,
        feature_ids::CREDENTIALS,
        feature_ids::DEPOSIT_AUTH,
        feature_ids::DELETABLE_ACCOUNTS,
        feature_ids::XRP_FEES,
    ];
    for (i, feat) in toggleable.iter().enumerate() {
        if (mask & (1u32 << i)) != 0 {
            rules.enable(*feat);
        }
    }
    rules
}

fn derive_acct(seed_byte: u8) -> (AccountId, PublicKey) {
    let (apk, _) = Seed::from_bytes([seed_byte; 16])
        .derive_account_keypair(KeyType::Ed25519)
        .expect("Ed25519 keypair derivation should succeed");
    (apk.account_id(), apk.0)
}

fn current_seq(view: &OpenView, acct: &AccountId) -> u32 {
    view.read(&Keylet::account(acct))
        .ok()
        .flatten()
        .and_then(|sle| sle.get_u32(&sf::SEQUENCE))
        .unwrap_or(1)
}

fn assert_step_invariants(view: &OpenView, drops_before: u64, ter: TER, label: &str) {
    assert_ne!(
        ter,
        TER::TecInvariantFailed,
        "first-pass protocol invariant check failed during {label}"
    );
    assert_ne!(
        ter,
        TER::TefInvariantFailed,
        "second-pass protocol invariant check failed during {label}"
    );
    assert!(
        view.header().drops <= drops_before,
        "native XRP supply increased during {label}: before={drops_before}, after={}",
        view.header().drops
    );
}

fn base_tx(
    tx_type: TransactionType,
    acct: AccountId,
    pk: &PublicKey,
    seq: u32,
    fee_drops: u64,
) -> STObject {
    let mut tx = STObject::new();
    let _ = tx.set_u16(sf::TRANSACTION_TYPE, tx_type.as_u16());
    let _ = tx.set_account(sf::ACCOUNT, acct);
    let _ = tx.set_u32(sf::SEQUENCE, seq);
    let _ = tx.set_amount(sf::FEE, STAmount::xrp(fee_drops).unwrap());
    let _ = tx.set_vl(sf::SIGNING_PUB_KEY, pk.as_bytes().to_vec());
    tx
}

fn setup_trustline(
    view: &mut OpenView,
    acct: AccountId,
    acct_pk: &PublicKey,
    issuer: AccountId,
    issuer_pk: &PublicKey,
    currency: Currency,
    initial_balance: i128,
) {
    let Ok(limit) = STAmount::iou(1_000_000_000, 0, currency, issuer) else {
        return;
    };
    let seq = current_seq(view, &acct);
    let mut trust_set = base_tx(TransactionType::TrustSet, acct, acct_pk, seq, 12);
    let _ = trust_set.set_amount(sf::LIMIT_AMOUNT, limit);
    let drops_before = view.header().drops;
    if let Ok(res) = apply_transaction(view, trust_set, ApplyFlags::PREVERIFIED_SIG) {
        assert_step_invariants(view, drops_before, res.ter, "setup TrustSet");
    }

    if initial_balance > 0 {
        if let Ok(amount) = STAmount::iou(initial_balance, 0, currency, issuer) {
            let issuer_seq = current_seq(view, &issuer);
            let mut pay = base_tx(TransactionType::Payment, issuer, issuer_pk, issuer_seq, 12);
            let _ = pay.set_account(sf::DESTINATION, acct);
            let _ = pay.set_amount(sf::AMOUNT, amount);
            let drops_before = view.header().drops;
            if let Ok(res) = apply_transaction(view, pay, ApplyFlags::PREVERIFIED_SIG) {
                assert_step_invariants(view, drops_before, res.ter, "setup IOU Payment");
            }
        }
    }
}

fn fuzz_raw_bytes(data: &[u8]) {
    let Ok(tx) = xrpl_codec::deserialize(data) else {
        return;
    };

    let rules = make_raw_rules();
    let fees = FeeSettings::default();

    // 1. Preflight check on arbitrary deserialized STObject
    let _ = preflight_tx(&rules, &tx, ApplyFlags::NONE, None, None);

    // 2. Apply against a clean minimal genesis OpenView (raw untrusted tx, full sig check)
    let mut raw_view = OpenView::genesis(rules.clone(), fees.clone(), false);
    let drops_before_raw = raw_view.header().drops;
    if let Ok(res) = apply_transaction(&mut raw_view, tx.clone(), ApplyFlags::NONE) {
        assert_step_invariants(&raw_view, drops_before_raw, res.ter, "raw apply_transaction");
    }

    // 3. Seeded ledger execution with PREVERIFIED_SIG
    if let Some(acct) = tx.get_account(&sf::ACCOUNT) {
        let mut view = OpenView::genesis(rules, fees, false);
        let seq = tx.get_u32(&sf::SEQUENCE).unwrap_or(1);
        let initial_balance = 100_000_000_000u64; // 100,000 XRP
        if let Ok(acct_sle) = create_account_root(acct, initial_balance, seq) {
            let _ = view.raw_insert(Keylet::account(&acct).key, &acct_sle);
        }
        if let Some(dest) = tx.get_account(&sf::DESTINATION) {
            if dest != acct {
                if let Ok(dest_sle) = create_account_root(dest, initial_balance, 1) {
                    let _ = view.raw_insert(Keylet::account(&dest).key, &dest_sle);
                }
            }
        }

        let drops_before = view.header().drops;
        if let Ok(res) = apply_transaction(&mut view, tx, ApplyFlags::PREVERIFIED_SIG) {
            assert_step_invariants(&view, drops_before, res.ter, "seeded apply_transaction");
        }
    }
}

fn fuzz_stateful_cross_amendment(data: &[u8]) {
    let mut u = Unstructured::new(data);
    let amendment_mask: u32 = u.arbitrary().unwrap_or(u32::MAX);
    let rules = make_cross_amendment_rules(amendment_mask);
    let fees = FeeSettings {
        base_drops: 10,
        reserve_base_drops: 1_000_000,
        reserve_increment_drops: 200_000,
        reference_fee_units: 10,
    };

    let mut view = OpenView::genesis(rules, fees, false);
    view.header_mut().parent_close_time = 800_000_000;
    view.header_mut().close_time = 800_000_010;

    let accounts = [derive_acct(1), derive_acct(2), derive_acct(3), derive_acct(4)];
    let issuer = accounts[3].0;
    let usd = Currency::from_iso("USD").unwrap();

    // Fund all 4 accounts (Issuer gets LSF_DEFAULT_RIPPLE so IOUs flow through DEX/AMM)
    for (idx, (acct, _)) in accounts.iter().enumerate() {
        if let Ok(mut sle) = create_account_root(*acct, 50_000_000_000, 1) {
            if idx == 3 {
                let _ = sle.set_u32(sf::FLAGS, LSF_DEFAULT_RIPPLE);
            }
            let _ = view.raw_insert(Keylet::account(acct).key, &sle);
        }
    }
    // Seed initial USD trustlines for Alice, Bob, Carol via real TrustSet + Payment transactions
    let issuer_pk = accounts[3].1;
    for &(acct, acct_pk) in &accounts[..3] {
        setup_trustline(&mut view, acct, &acct_pk, issuer, &issuer_pk, usd, 10_000);
    }

    let mut created_escrows: Vec<(AccountId, u32)> = Vec::new();
    let mut created_offers: Vec<(AccountId, u32)> = Vec::new();
    let mut created_mpts: Vec<[u8; 24]> = Vec::new();

    let steps = u.int_in_range(1..=16).unwrap_or(1);
    for _ in 0..steps {
        if u.is_empty() {
            break;
        }
        let sender_idx = u.int_in_range(0..=3).unwrap_or(0);
        let dest_idx = u.int_in_range(0..=3).unwrap_or(1);
        let (sender, sender_pk) = accounts[sender_idx];
        let dest = accounts[dest_idx].0;
        let seq = current_seq(&view, &sender);
        let op: u8 = u.int_in_range(0..=15).unwrap_or(0);

        let tx_opt: Option<STObject> = match op {
            // 0: XRP Payment
            0 => {
                let drops = u.int_in_range(1..=5_000_000).unwrap_or(1_000);
                let mut tx = base_tx(TransactionType::Payment, sender, &sender_pk, seq, 12);
                let _ = tx.set_account(sf::DESTINATION, dest);
                let _ = tx.set_amount(sf::AMOUNT, STAmount::xrp(drops).unwrap());
                Some(tx)
            }

            // 1: IOU Payment (exercises Flow / FlowCross / AMM crossing)
            1 => {
                let amt = u.int_in_range(1..=500).unwrap_or(10);
                let mut tx = base_tx(TransactionType::Payment, sender, &sender_pk, seq, 12);
                let _ = tx.set_account(sf::DESTINATION, dest);
                if let Ok(iou) = STAmount::iou(amt, 0, usd, issuer) {
                    let _ = tx.set_amount(sf::AMOUNT, iou);
                }
                Some(tx)
            }

            // 2: TrustSet
            2 => {
                let limit = u.int_in_range(0..=1_000_000).unwrap_or(10_000);
                let mut tx = base_tx(TransactionType::TrustSet, sender, &sender_pk, seq, 12);
                if let Ok(lim) = STAmount::iou(limit, 0, usd, issuer) {
                    let _ = tx.set_amount(sf::LIMIT_AMOUNT, lim);
                }
                Some(tx)
            }

            // 3: OfferCreate (DEX XRP <-> USD)
            3 => {
                let xrp_drops = u.int_in_range(100..=10_000_000).unwrap_or(1_000_000);
                let usd_amt = u.int_in_range(1..=500).unwrap_or(50);
                let sell_xrp: bool = u.arbitrary().unwrap_or(true);
                let flag_pick: u8 = u.int_in_range(0..=4).unwrap_or(0);
                let flags = match flag_pick {
                    1 => TF_PASSIVE,
                    2 => TF_IMMEDIATE_OR_CANCEL,
                    3 => TF_SELL,
                    _ => 0,
                };
                let mut tx = base_tx(TransactionType::OfferCreate, sender, &sender_pk, seq, 12);
                let _ = tx.set_u32(sf::FLAGS, flags);
                if let Ok(iou) = STAmount::iou(usd_amt, 0, usd, issuer) {
                    let xrp = STAmount::xrp(xrp_drops).unwrap();
                    if sell_xrp {
                        let _ = tx.set_amount(sf::TAKER_GETS, xrp);
                        let _ = tx.set_amount(sf::TAKER_PAYS, iou);
                    } else {
                        let _ = tx.set_amount(sf::TAKER_GETS, iou);
                        let _ = tx.set_amount(sf::TAKER_PAYS, xrp);
                    }
                }
                created_offers.push((sender, seq));
                Some(tx)
            }

            // 4: OfferCancel
            4 => {
                if let Some((owner, offer_seq)) = created_offers.pop() {
                    let owner_pk = accounts
                        .iter()
                        .find(|(a, _)| *a == owner)
                        .map(|(_, pk)| *pk)
                        .unwrap_or(sender_pk);
                    let oseq = current_seq(&view, &owner);
                    let mut tx = base_tx(TransactionType::OfferCancel, owner, &owner_pk, oseq, 12);
                    let _ = tx.set_u32(sf::OFFER_SEQUENCE, offer_seq);
                    Some(tx)
                } else {
                    None
                }
            }

            // 5: AMMCreate (XRP / USD pool)
            5 => {
                let xrp_amt = u.int_in_range(1_000_000..=5_000_000).unwrap_or(2_000_000);
                let usd_amt = u.int_in_range(10..=1_000).unwrap_or(100);
                let trading_fee = u.int_in_range(0..=1_000).unwrap_or(500);
                let mut tx = base_tx(TransactionType::AMMCreate, sender, &sender_pk, seq, 200_000);
                let _ = tx.set_amount(sf::AMOUNT, STAmount::xrp(xrp_amt).unwrap());
                if let Ok(iou) = STAmount::iou(usd_amt, 0, usd, issuer) {
                    let _ = tx.set_amount(sf::AMOUNT2, iou);
                }
                let _ = tx.set_u16(sf::TRADING_FEE, trading_fee);
                Some(tx)
            }

            // 6: AMMDeposit
            6 => {
                let two_asset: bool = u.arbitrary().unwrap_or(false);
                let mut tx = base_tx(TransactionType::AMMDeposit, sender, &sender_pk, seq, 12);
                let _ = tx.set_issue(sf::ASSET, Issue::Xrp);
                let _ = tx.set_issue(sf::ASSET2, Issue::iou(usd, issuer).unwrap());
                if two_asset {
                    let _ = tx.set_u32(sf::FLAGS, TF_TWO_ASSET);
                    let _ = tx.set_amount(sf::AMOUNT, STAmount::xrp(500_000).unwrap());
                    if let Ok(iou) = STAmount::iou(25, 0, usd, issuer) {
                        let _ = tx.set_amount(sf::AMOUNT2, iou);
                    }
                } else {
                    let _ = tx.set_u32(sf::FLAGS, TF_SINGLE_ASSET);
                    let _ = tx.set_amount(sf::AMOUNT, STAmount::xrp(500_000).unwrap());
                }
                Some(tx)
            }

            // 7: AMMWithdraw
            7 => {
                let all: bool = u.arbitrary().unwrap_or(true);
                let mut tx = base_tx(TransactionType::AMMWithdraw, sender, &sender_pk, seq, 12);
                let _ = tx.set_issue(sf::ASSET, Issue::Xrp);
                let _ = tx.set_issue(sf::ASSET2, Issue::iou(usd, issuer).unwrap());
                if all {
                    let _ = tx.set_u32(sf::FLAGS, TF_WITHDRAW_ALL);
                } else {
                    let _ = tx.set_u32(sf::FLAGS, TF_SINGLE_ASSET);
                    let _ = tx.set_amount(sf::AMOUNT, STAmount::xrp(200_000).unwrap());
                }
                Some(tx)
            }

            // 8: AMMVote
            8 => {
                let fee_vote = u.int_in_range(0..=1_000).unwrap_or(300);
                let mut tx = base_tx(TransactionType::AMMVote, sender, &sender_pk, seq, 12);
                let _ = tx.set_issue(sf::ASSET, Issue::Xrp);
                let _ = tx.set_issue(sf::ASSET2, Issue::iou(usd, issuer).unwrap());
                let _ = tx.set_u16(sf::TRADING_FEE, fee_vote);
                Some(tx)
            }

            // 9: EscrowCreate (XRP)
            9 => {
                let drops = u.int_in_range(100..=2_000_000).unwrap_or(500_000);
                let now = view.header().parent_close_time;
                let mut tx = base_tx(TransactionType::EscrowCreate, sender, &sender_pk, seq, 12);
                let _ = tx.set_account(sf::DESTINATION, dest);
                let _ = tx.set_amount(sf::AMOUNT, STAmount::xrp(drops).unwrap());
                let _ = tx.set_u32(sf::FINISH_AFTER, now.saturating_add(5));
                let _ = tx.set_u32(sf::CANCEL_AFTER, now.saturating_add(50));
                created_escrows.push((sender, seq));
                Some(tx)
            }

            // 10: EscrowFinish or EscrowCancel (advancing close_time)
            10 => {
                let advance = u.int_in_range(10..=100).unwrap_or(20);
                view.header_mut().parent_close_time =
                    view.header().parent_close_time.saturating_add(advance);
                view.header_mut().close_time = view.header().parent_close_time.saturating_add(5);
                if let Some((owner, esc_seq)) = created_escrows.pop() {
                    let do_finish: bool = u.arbitrary().unwrap_or(true);
                    let ty = if do_finish {
                        TransactionType::EscrowFinish
                    } else {
                        TransactionType::EscrowCancel
                    };
                    let mut tx = base_tx(ty, sender, &sender_pk, seq, 12);
                    let _ = tx.set_account(sf::OWNER, owner);
                    let _ = tx.set_u32(sf::OFFER_SEQUENCE, esc_seq);
                    Some(tx)
                } else {
                    None
                }
            }

            // 11: MPTokenIssuanceCreate
            11 => {
                let mut tx = base_tx(
                    TransactionType::MPTokenIssuanceCreate,
                    sender,
                    &sender_pk,
                    seq,
                    12,
                );
                let flags = TF_MPT_CAN_TRANSFER
                    | TF_MPT_CAN_CLAWBACK
                    | TF_MPT_CAN_TRADE
                    | TF_MPT_CAN_ESCROW
                    | TF_MPT_CAN_LOCK;
                let _ = tx.set_u32(sf::FLAGS, flags);
                let _ = tx.set_u64(sf::MAXIMUM_AMOUNT, 1_000_000);
                let mpt_id = Keylet::make_mpt_id(seq, &sender);
                created_mpts.push(mpt_id);
                Some(tx)
            }

            // 12: MPTokenAuthorize
            12 => {
                if let Some(&mpt_id) = created_mpts.last() {
                    let mut tx =
                        base_tx(TransactionType::MPTokenAuthorize, sender, &sender_pk, seq, 12);
                    let _ = tx.set_h192(sf::MPTOKEN_ISSUANCE_ID, xrpl_codec::Hash192(mpt_id));
                    Some(tx)
                } else {
                    None
                }
            }

            // 13: Clawback (IOU)
            13 => {
                let amt = u.int_in_range(1..=200).unwrap_or(10);
                let mut tx = base_tx(TransactionType::Clawback, issuer, &accounts[3].1, current_seq(&view, &issuer), 12);
                if let Ok(iou) = STAmount::iou(amt, 0, usd, dest) {
                    let _ = tx.set_amount(sf::AMOUNT, iou);
                }
                Some(tx)
            }

            // 14: VaultCreate (Single Asset Vault)
            14 => {
                let use_xrp: bool = u.arbitrary().unwrap_or(true);
                let mut tx = base_tx(TransactionType::VaultCreate, sender, &sender_pk, seq, 12);
                if use_xrp {
                    let _ = tx.set_issue(sf::ASSET, Issue::Xrp);
                } else {
                    let _ = tx.set_issue(sf::ASSET, Issue::iou(usd, issuer).unwrap());
                }
                Some(tx)
            }

            // 15: Batch (outer Batch wrapping 2 inner transactions)
            _ => {
                let mode_pick: u8 = u.int_in_range(0..=3).unwrap_or(0);
                let mode_flag = match mode_pick {
                    0 => TF_ALL_OR_NOTHING,
                    1 => TF_ONLY_ONE,
                    2 => TF_UNTIL_FAILURE,
                    _ => TF_INDEPENDENT,
                };
                let mut inner1 = STObject::new();
                let _ = inner1.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16());
                let _ = inner1.set_u32(sf::FLAGS, TF_INNER_BATCH_TXN);
                let _ = inner1.set_account(sf::ACCOUNT, sender);
                let _ = inner1.set_account(sf::DESTINATION, dest);
                let _ = inner1.set_u32(sf::SEQUENCE, seq.saturating_add(1));
                let _ = inner1.set_amount(sf::AMOUNT, STAmount::xrp(50_000).unwrap());
                let _ = inner1.set_amount(sf::FEE, STAmount::xrp(0).unwrap());
                let _ = inner1.set_vl(sf::SIGNING_PUB_KEY, vec![]);

                let mut inner2 = STObject::new();
                let _ = inner2.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16());
                let _ = inner2.set_u32(sf::FLAGS, TF_INNER_BATCH_TXN);
                let _ = inner2.set_account(sf::ACCOUNT, sender);
                let _ = inner2.set_u32(sf::SEQUENCE, seq.saturating_add(2));
                let _ = inner2.set_amount(sf::FEE, STAmount::xrp(0).unwrap());
                let _ = inner2.set_vl(sf::SIGNING_PUB_KEY, vec![]);

                let mut raw_arr = STArray::new();
                let _ = raw_arr.push(sf::RAW_TRANSACTION, inner1);
                let _ = raw_arr.push(sf::RAW_TRANSACTION, inner2);

                let mut batch = base_tx(TransactionType::Batch, sender, &sender_pk, seq, 50);
                let _ = batch.set_u32(sf::FLAGS, mode_flag | TF_FULLY_CANONICAL_SIG);
                let _ = batch.set_array(sf::RAW_TRANSACTIONS, raw_arr);
                Some(batch)
            }
        };

        if let Some(tx) = tx_opt {
            let drops_before = view.header().drops;
            if let Ok(res) = apply_transaction(&mut view, tx, ApplyFlags::PREVERIFIED_SIG) {
                assert_step_invariants(&view, drops_before, res.ter, "stateful cross-amendment");
            }
        }
    }
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() || data.len() > 64 * 1024 {
        return;
    }
    // Byte 0 selects between raw untrusted deserialization fuzzing and stateful
    // cross-amendment multi-tx fuzzing.
    if data[0] & 1 == 0 {
        fuzz_raw_bytes(&data[1..]);
    } else {
        fuzz_stateful_cross_amendment(&data[1..]);
    }
});
