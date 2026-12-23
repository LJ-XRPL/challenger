#![no_main]

use libfuzzer_sys::fuzz_target;
use xrpl_codec::sf;
use xrpl_tx_engine::{
    apply_transaction, create_account_root, feature_ids, preflight_tx, ApplyFlags, FeeSettings,
    Keylet, OpenView, Rules, TER,
};

fn make_rules() -> Rules {
    let mut rules = Rules::empty();
    rules.enable(feature_ids::ENFORCE_INVARIANTS);
    rules
}

fuzz_target!(|data: &[u8]| {
    let Ok(tx) = xrpl_codec::deserialize(data) else {
        return;
    };

    let rules = make_rules();
    let fees = FeeSettings::default();

    // 1. Preflight check on arbitrary deserialized STObject
    let _ = preflight_tx(&rules, &tx, ApplyFlags::NONE, None, None);

    // 2. Apply against a clean minimal genesis OpenView (raw untrusted tx, full sig check)
    let mut raw_view = OpenView::genesis(rules.clone(), fees.clone(), false);
    let drops_before_raw = raw_view.header().drops;
    if let Ok(res) = apply_transaction(&mut raw_view, tx.clone(), ApplyFlags::NONE) {
        assert_ne!(
            res.ter,
            TER::TecInvariantFailed,
            "first-pass protocol invariant check failed on raw apply_transaction"
        );
        assert_ne!(
            res.ter,
            TER::TefInvariantFailed,
            "protocol invariant check failed on fee-only reset pass"
        );
        assert!(
            raw_view.header().drops <= drops_before_raw,
            "native XRP supply increased during raw apply_transaction"
        );
    }

    // 3. Seeded ledger execution: if the tx names an Account (and optional Destination),
    // fund them in a fresh OpenView and execute with PREVERIFIED_SIG so fuzzing reaches
    // deep into preclaim, doApply, and post-apply invariant enforcement.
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
        if let Ok(res) = apply_transaction(&mut view, tx.clone(), ApplyFlags::PREVERIFIED_SIG) {
            assert_ne!(
                res.ter,
                TER::TecInvariantFailed,
                "first-pass protocol invariant check failed on seeded apply_transaction"
            );
            assert_ne!(
                res.ter,
                TER::TefInvariantFailed,
                "second-pass protocol invariant check failed on seeded apply_transaction"
            );
            assert!(
                view.header().drops <= drops_before,
                "native XRP supply increased during seeded apply_transaction"
            );
        }
    }
});
