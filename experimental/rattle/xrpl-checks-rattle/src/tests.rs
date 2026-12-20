//! Run-time tests (Rust dialect: arithmetic is checked at run time, so no proofs here).

use crate::check::{can_cancel, cash_amount, cash_exact, cash_flexible, check_cash, deliverable, has_expired};
use crate::paychan::{channel_expired, claim, claim_and_close, close, closes_now, settle_expiration};
use crate::sponsor::{begin_sponsor, begin_then_end, begin_then_revoke, end_sponsor, revoke_sponsor};
use crate::{CashError, ChannelError};

const U64_MAX: u64 = u64::MAX;
const U32_MAX: u32 = u32::MAX;

#[test]
fn check_expiry() {
    assert!(!has_expired(100, None));
    assert!(!has_expired(99, Some(100)));
    // `hasExpired` is inclusive: a check is dead at its expiration.
    assert!(has_expired(100, Some(100)));
    assert!(has_expired(101, Some(100)));
    assert!(has_expired(0, Some(0)));
    assert!(!has_expired(U32_MAX, None));
}

#[test]
fn cash_exact_amount() {
    assert!(matches!(cash_exact(50, 100, 80), Ok(50)));
    assert!(matches!(cash_exact(80, 100, 80), Ok(80)));
    assert!(matches!(cash_exact(100, 100, 100), Ok(100)));
    assert!(matches!(cash_exact(0, 100, 80), Err(CashError::BadAmount)));
    assert!(matches!(cash_exact(101, 100, 500), Err(CashError::OverSendMax)));
    assert!(matches!(cash_exact(81, 100, 80), Err(CashError::Unfunded)));
    assert!(matches!(cash_exact(U64_MAX, U64_MAX, U64_MAX), Ok(U64_MAX)));
}

#[test]
fn cash_deliver_min() {
    assert!(matches!(deliverable(100, 80), 80));
    assert!(matches!(deliverable(100, 500), 100));
    // Pays as much as possible, not the minimum.
    assert!(matches!(cash_flexible(10, 100, 80), Ok(80)));
    assert!(matches!(cash_flexible(10, 100, 500), Ok(100)));
    assert!(matches!(cash_flexible(80, 100, 80), Ok(80)));
    assert!(matches!(cash_flexible(81, 100, 80), Err(CashError::Unfunded)));
    assert!(matches!(cash_flexible(101, 100, 500), Err(CashError::OverSendMax)));
    assert!(matches!(cash_flexible(0, 100, 500), Err(CashError::BadAmount)));
    assert!(matches!(cash_flexible(1, 100, 0), Err(CashError::Unfunded)));
}

#[test]
fn cash_needs_one_field() {
    assert!(matches!(cash_amount(None, None, 100, 80), Err(CashError::Malformed)));
    assert!(matches!(cash_amount(Some(5), Some(5), 100, 80), Err(CashError::Malformed)));
    assert!(matches!(cash_amount(Some(5), None, 100, 80), Ok(5)));
    assert!(matches!(cash_amount(None, Some(5), 100, 80), Ok(80)));
}

#[test]
fn check_cash_moves_funds() {
    assert!(matches!(check_cash(10, Some(11), Some(50), None, 100, 80, 7), Ok((50, 30, 57))));
    assert!(matches!(check_cash(10, None, None, Some(20), 100, 80, 7), Ok((80, 0, 87))));
    assert!(matches!(check_cash(10, None, None, Some(20), 60, 80, 7), Ok((60, 20, 67))));
    // The destination's balance can't pass a u64.
    assert!(matches!(check_cash(10, None, Some(50), None, 100, 80, U64_MAX - 49), Err(CashError::CreditOverflow)));
    assert!(matches!(check_cash(10, None, Some(50), None, 100, 80, U64_MAX - 50), Ok((50, 30, U64_MAX))));
}

#[test]
fn expired_check_is_never_cashed() {
    assert!(matches!(check_cash(11, Some(11), Some(50), None, 100, 80, 7), Err(CashError::Expired)));
    assert!(matches!(check_cash(12, Some(11), None, Some(20), 100, 80, 7), Err(CashError::Expired)));
    // Expiry is reported ahead of the funding errors, and after the preflight ones.
    assert!(matches!(check_cash(12, Some(11), Some(500), None, 100, 80, 7), Err(CashError::Expired)));
    assert!(matches!(check_cash(12, Some(11), Some(90), None, 100, 80, 7), Err(CashError::Expired)));
    assert!(matches!(check_cash(12, Some(11), Some(0), None, 100, 80, 7), Err(CashError::BadAmount)));
    assert!(matches!(check_cash(12, Some(11), None, None, 100, 80, 7), Err(CashError::Malformed)));
    assert!(matches!(check_cash(10, Some(11), Some(500), None, 100, 80, 7), Err(CashError::OverSendMax)));
    assert!(matches!(check_cash(10, Some(11), Some(90), None, 100, 80, 7), Err(CashError::Unfunded)));
}

#[test]
fn check_cash_sweep() {
    // Every small case: the clamps, conservation and expiry.
    let mut now = 0u32;
    while now <= 3 {
        let mut send_max = 0u64;
        while send_max <= 6 {
            let mut liquid = 0u64;
            while liquid <= 6 {
                let mut value = 0u64;
                while value <= 7 {
                    if let Ok((p, s, d)) = check_cash(now, Some(2), Some(value), None, send_max, liquid, 10) {
                        assert!(now < 2);
                        assert!(p == value && p <= send_max && p <= liquid && p > 0);
                        assert!(s + p == liquid && d == 10 + p);
                    }
                    if let Ok((p, s, d)) = check_cash(now, Some(2), None, Some(value), send_max, liquid, 10) {
                        assert!(now < 2);
                        assert!(value <= p && p <= send_max && p <= liquid && p > 0);
                        assert!(s + p == liquid && d == 10 + p);
                    }
                    value += 1;
                }
                liquid += 1;
            }
            send_max += 1;
        }
        now += 1;
    }
}

#[test]
fn check_cancel_permission() {
    // Before expiry: only the two parties.
    assert!(can_cancel(10, Some(11), true, false));
    assert!(can_cancel(10, Some(11), false, true));
    assert!(!can_cancel(10, Some(11), false, false));
    assert!(!can_cancel(10, None, false, false));
    // After: anyone.
    assert!(can_cancel(11, Some(11), false, false));
    assert!(can_cancel(12, Some(11), true, true));
}

#[test]
fn channel_expiry_rules() {
    assert!(!channel_expired(10, None, true));
    assert!(!channel_expired(10, None, false));
    // fixCleanup3_2_0: strictly after.
    assert!(!channel_expired(10, Some(10), true));
    assert!(channel_expired(11, Some(10), true));
    // Before the fix: at the mark.
    assert!(channel_expired(10, Some(10), false));
    assert!(!channel_expired(9, Some(10), false));
}

#[test]
fn claim_pays_the_delta() {
    assert!(matches!(claim(1000, 200, 500, 7), Ok((500, 300, 307))));
    assert!(matches!(claim(1000, 0, 1000, 0), Ok((1000, 1000, 1000))));
    assert!(matches!(claim(1000, 999, 1000, 0), Ok((1000, 1, 1))));
    // Over the channel's funds, or not above what was already paid.
    assert!(matches!(claim(1000, 200, 1001, 7), Err(ChannelError::ChannelUnfunded)));
    assert!(matches!(claim(1000, 200, 200, 7), Err(ChannelError::ChannelUnfunded)));
    assert!(matches!(claim(1000, 200, 199, 7), Err(ChannelError::ChannelUnfunded)));
    assert!(matches!(claim(1000, 200, 0, 7), Err(ChannelError::ChannelUnfunded)));
    assert!(matches!(claim(1000, 200, 500, U64_MAX - 299), Err(ChannelError::ChannelOverflow)));
    assert!(matches!(claim(1000, 200, 500, U64_MAX - 300), Ok((500, 300, U64_MAX))));
    assert!(matches!(claim(U64_MAX, 0, U64_MAX, 0), Ok((U64_MAX, U64_MAX, U64_MAX))));
}

#[test]
fn close_refunds_the_rest() {
    assert!(matches!(close(1000, 200, 50), Ok((800, 850))));
    assert!(matches!(close(1000, 1000, 50), Ok((0, 50))));
    assert!(matches!(close(1000, 0, 0), Ok((1000, 1000))));
    assert!(matches!(close(1000, 1001, 50), Err(ChannelError::ChannelCorrupt)));
    assert!(matches!(close(1000, 200, U64_MAX - 799), Err(ChannelError::ChannelOverflow)));
    assert!(matches!(close(1000, 200, U64_MAX - 800), Ok((800, U64_MAX))));
}

#[test]
fn claim_then_close_drains_the_channel() {
    assert!(matches!(claim_and_close(1000, 200, 500, 7, 50), Ok((300, 500, 307, 550))));
    assert!(matches!(claim_and_close(1000, 200, 1000, 7, 50), Ok((800, 0, 807, 50))));
    assert!(matches!(claim_and_close(1000, 200, 100, 7, 50), Err(ChannelError::ChannelUnfunded)));
    let mut amount = 0u64;
    while amount <= 8 {
        let mut balance = 0u64;
        while balance <= 9 {
            let mut req = 0u64;
            while req <= 9 {
                if let Ok((p, r, nd, ns)) = claim_and_close(amount, balance, req, 3, 4) {
                    assert!(balance < req && req <= amount);
                    assert!(balance + p + r == amount);
                    assert!(nd == 3 + p && ns == 4 + r);
                }
                if let Ok((nb, p, _)) = claim(amount, balance, req, 3) {
                    assert!(nb >= balance && nb <= amount && p == nb - balance);
                }
                req += 1;
            }
            balance += 1;
        }
        amount += 1;
    }
}

#[test]
fn close_flag() {
    assert!(closes_now(true, 1000, 200));
    assert!(closes_now(false, 1000, 1000));
    assert!(!closes_now(false, 1000, 200));
    assert!(matches!(settle_expiration(100, 60, None), 160));
    assert!(matches!(settle_expiration(100, 60, Some(500)), 160));
    // A close request never extends an expiration.
    assert!(matches!(settle_expiration(100, 60, Some(120)), 120));
    assert!(matches!(settle_expiration(100, 60, Some(160)), 160));
    assert!(matches!(settle_expiration(U32_MAX - 5, 60, None), U32_MAX));
    assert!(matches!(settle_expiration(U32_MAX, U32_MAX, Some(7)), 7));
}

#[test]
fn sponsor_begin_end() {
    // (owner_count, sponsored, sponsoring, remaining)
    assert!(matches!(begin_sponsor(3, 1, 4, 2), Some((4, 2, 5, 1))));
    assert!(matches!(begin_sponsor(3, 1, 4, 1), Some((4, 2, 5, 0))));
    assert!(matches!(begin_sponsor(3, 1, 4, 0), None));
    assert!(matches!(begin_sponsor(U32_MAX, 1, 4, 2), None));
    assert!(matches!(begin_sponsor(3, U32_MAX, 4, 2), None));
    assert!(matches!(begin_sponsor(3, 1, U32_MAX, 2), None));
    assert!(matches!(end_sponsor(4, 2, 5, 1), Some((3, 1, 4, 1))));
    assert!(matches!(end_sponsor(1, 1, 1, 0), Some((0, 0, 0, 0))));
    assert!(matches!(end_sponsor(4, 0, 5, 1), None));
    assert!(matches!(end_sponsor(4, 2, 0, 1), None));
    assert!(matches!(end_sponsor(0, 2, 5, 1), None));
}

#[test]
fn sponsor_revoke() {
    // The object stays; its reserve moves to the owner.
    assert!(matches!(revoke_sponsor(4, 2, 5, 1), Some((4, 1, 4, 1))));
    assert!(matches!(revoke_sponsor(1, 1, 1, 0), Some((1, 0, 0, 0))));
    assert!(matches!(revoke_sponsor(4, 0, 5, 1), None));
    assert!(matches!(revoke_sponsor(4, 2, 0, 1), None));
    assert!(matches!(revoke_sponsor(1, 2, 5, 1), None));
}

#[test]
fn sponsor_reserved_total() {
    let total = |o: u32, sd: u32, sg: u32| (o - sd) + sg;
    let mut o = 0u32;
    while o <= 5 {
        let mut sd = 0u32;
        while sd <= o {
            let mut sg = 0u32;
            while sg <= 5 {
                let mut rem = 0u32;
                while rem <= 2 {
                    let before = total(o, sd, sg);
                    if let Some((no, nsd, nsg, nrem)) = begin_sponsor(o, sd, sg, rem) {
                        assert!(total(no, nsd, nsg) == before + 1 && nsg + nrem == sg + rem && nsd <= no);
                    }
                    if let Some((no, nsd, nsg, _)) = end_sponsor(o, sd, sg, rem) {
                        assert!(total(no, nsd, nsg) + 1 == before && nsd <= no);
                    }
                    if let Some((no, nsd, nsg, _)) = revoke_sponsor(o, sd, sg, rem) {
                        assert!(total(no, nsd, nsg) == before && nsd < no);
                    }
                    if rem > 0 {
                        assert!(matches!(begin_then_end(o, sd, sg, rem), Some(s) if s == (o, sd, sg, rem - 1)));
                        assert!(matches!(begin_then_revoke(o, sd, sg, rem), Some(s) if s == (o + 1, sd, sg, rem - 1)));
                    } else {
                        assert!(matches!(begin_then_end(o, sd, sg, rem), None));
                    }
                    rem += 1;
                }
                sg += 1;
            }
            sd += 1;
        }
        o += 1;
    }
}
