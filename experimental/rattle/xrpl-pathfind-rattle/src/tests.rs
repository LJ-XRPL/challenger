//! Run-time tests (Rust dialect: arithmetic is checked at run time, so no proofs here).
//! Each property that `proofs/` states for all inputs is also checked here on examples, over small
//! grids and at the `u64` extremes.

use crate::path::{check_slippage, eval_path, quote_path};
use crate::select::{best_path, cheapest_path};
use crate::step::{ceil_div, eval_amm_step, eval_book_step, eval_step, wide_mul};
use crate::Hop;

const MAX: u64 = 18_446_744_073_709_551_615;

fn book(liq_in: u64, liq_out: u64) -> Hop {
    Hop { amm: false, liq_in, liq_out, fee: 0 }
}

fn pool(liq_in: u64, liq_out: u64, fee: u32) -> Hop {
    Hop { amm: true, liq_in, liq_out, fee }
}

fn one(a: Hop) -> Vec<Hop> {
    let mut v = Vec::new();
    v.push(a);
    v
}

fn two(a: Hop, b: Hop) -> Vec<Hop> {
    let mut v = Vec::new();
    v.push(a);
    v.push(b);
    v
}

fn repeat(a: Hop, n: usize) -> Vec<Hop> {
    let mut v = Vec::new();
    let mut i = 0;
    while i < n {
        v.push(a);
        i += 1;
    }
    v
}

#[test]
fn wide_arithmetic() {
    assert!(wide_mul(0, MAX) == 0);
    assert!(wide_mul(3, 7) == 21);
    assert!(wide_mul(MAX, MAX) == 340_282_366_920_938_463_426_481_119_284_349_108_225u128);
    assert!(ceil_div(0, 5) == 0);
    assert!(ceil_div(10, 5) == 2);
    assert!(ceil_div(11, 5) == 3);
    assert!(ceil_div(1, MAX as u128) == 1);
}

#[test]
fn book_step_examples() {
    // Half of an offer that takes 100 and delivers 200.
    assert!(eval_book_step(50, 100, 200) == (50, 100));
    // The input covers the offer: all of it, and no more.
    assert!(eval_book_step(100, 100, 200) == (100, 200));
    assert!(eval_book_step(MAX, 100, 200) == (100, 200));
    // 2 of an offer 3 -> 10 buys floor(20 / 3) = 6, which costs ceil(18 / 10) = 2.
    assert!(eval_book_step(2, 3, 10) == (2, 6));
    // 5 of an offer 7 -> 3 buys floor(15 / 7) = 2, which costs ceil(14 / 3) = 5.
    assert!(eval_book_step(5, 7, 3) == (5, 2));
    // 2 of an offer 7 -> 3 buys nothing, and then takes nothing.
    assert!(eval_book_step(2, 7, 3) == (0, 0));
    // 9 of an offer 10 -> 3 buys floor(27 / 10) = 2, which costs only ceil(20 / 3) = 7.
    assert!(eval_book_step(9, 10, 3) == (7, 2));
    // Dead offers and an empty budget.
    assert!(eval_book_step(50, 0, 200) == (0, 0));
    assert!(eval_book_step(50, 100, 0) == (0, 0));
    assert!(eval_book_step(0, 100, 200) == (0, 0));
    // No overflow at the extremes.
    assert!(eval_book_step(MAX, MAX, MAX) == (MAX, MAX));
    assert!(eval_book_step(MAX - 1, MAX, MAX) == (MAX - 1, MAX - 1));
    assert!(eval_book_step(MAX - 1, MAX, 1) == (0, 0));
    assert!(eval_book_step(1, MAX, MAX) == (1, 1));
    assert!(eval_book_step(MAX, 1, MAX) == (1, MAX));
}

#[test]
fn book_step_properties_on_a_grid() {
    let n = 12;
    let mut oi = 0;
    while oi < n {
        let mut oo = 0;
        while oo < n {
            let mut last_out = 0;
            let mut m = 0;
            while m < n + 2 {
                let (used, out) = eval_book_step(m, oi, oo);
                assert!(out <= oo);
                assert!(used <= m);
                assert!(used <= oi);
                // The taker pays at least the offer's rate, and less than one unit above it.
                assert!(out * oi <= used * oo);
                if oo > 0 {
                    assert!(used * oo < out * oi + oo);
                }
                // One more unit of output would cost more than the budget.
                if oo > 0 && m < oi {
                    assert!(m * oo < (out + 1) * oi);
                }
                assert!((out == 0) == (used == 0) || oi == 0 || oo == 0);
                if out == 0 {
                    assert!(used == 0);
                }
                if oi > 0 && oo > 0 && oi <= m {
                    assert!(used == oi && out == oo);
                }
                // More input never delivers less.
                assert!(last_out <= out);
                last_out = out;
                m += 1;
            }
            oo += 1;
        }
        oi += 1;
    }
}

#[test]
fn amm_step_examples() {
    // No fee: 1000 * 100 / 1100 = 90.9.
    assert!(eval_amm_step(100, 1000, 1000, 0) == (100, 90));
    // 1% fee: net 99, and 1000 * 99 / 1099 = 90.08.
    assert!(eval_amm_step(100, 1000, 1000, 1000) == (100, 90));
    // 10% fee: net 90, and 1000 * 90 / 1090 = 82.5.
    assert!(eval_amm_step(100, 1000, 1000, 10_000) == (100, 82));
    // The fee is rounded against the trader: net floor(1 * 99999 / 100000) = 0.
    assert!(eval_amm_step(1, 1000, 1000, 1) == (0, 0));
    // Too little to buy one unit: nothing moves.
    assert!(eval_amm_step(1, 1000, 10, 0) == (0, 0));
    // Dead pools, a 100% fee, and an empty budget.
    assert!(eval_amm_step(100, 0, 1000, 0) == (0, 0));
    assert!(eval_amm_step(100, 1000, 0, 0) == (0, 0));
    assert!(eval_amm_step(100, 1000, 1000, 100_000) == (0, 0));
    assert!(eval_amm_step(100, 1000, 1000, 4_294_967_295) == (0, 0));
    assert!(eval_amm_step(0, 1000, 1000, 0) == (0, 0));
    // No overflow at the extremes, and the pool is never drained.
    assert!(eval_amm_step(MAX, MAX, MAX, 0) == (MAX, MAX / 2));
    assert!(eval_amm_step(MAX, 1, MAX, 0) == (MAX, MAX - 1));
    assert!(eval_amm_step(MAX, 1, 1, 0) == (0, 0));
    assert!(eval_amm_step(MAX, MAX, MAX, 99_999).1 < MAX);
}

#[test]
fn amm_step_properties_on_a_grid() {
    let fees = [0u32, 1, 500, 1000, 50_000, 99_999, 100_000];
    let n = 10;
    let mut f = 0;
    while f < 7 {
        let fee = fees[f];
        let mut pi = 0;
        while pi < n {
            let mut po = 0;
            while po < n {
                let mut last_out = 0;
                let mut m = 0;
                while m < 40 {
                    let (used, out) = eval_amm_step(m, pi, po, fee);
                    assert!(used <= m);
                    assert!(out <= po);
                    if po > 0 {
                        assert!(out < po);
                    }
                    if out == 0 {
                        assert!(used == 0);
                    } else {
                        assert!(used == m);
                    }
                    // The constant product never falls, so the rate is never better than spot.
                    assert!(pi * po <= (pi + used) * (po - out));
                    assert!(out * pi <= used * po);
                    assert!(last_out <= out);
                    last_out = out;
                    m += 1;
                }
                po += 1;
            }
            pi += 1;
        }
        f += 1;
    }
}

#[test]
fn step_dispatches_on_the_kind() {
    assert!(eval_step(book(100, 200), 50) == eval_book_step(50, 100, 200));
    assert!(eval_step(pool(1000, 1000, 1000), 100) == eval_amm_step(100, 1000, 1000, 1000));
    // A book hop ignores `fee`.
    assert!(eval_step(Hop { amm: false, liq_in: 100, liq_out: 200, fee: 100_000 }, 50) == (50, 100));
}

#[test]
fn path_examples() {
    // The empty path is a direct transfer.
    let none: Vec<Hop> = Vec::new();
    assert!(eval_path(&none, 77) == (77, 77));
    assert!(eval_path(&none, 0) == (0, 0));
    // One hop is that hop.
    assert!(eval_path(&one(book(100, 200)), 50) == (50, 100));
    // Book then pool: 50 -> 100 -> floor(1000 * 100 / 1100) = 90.
    assert!(eval_path(&two(book(100, 200), pool(1000, 1000, 0)), 50) == (50, 90));
    // Pool then book: 100 -> 90, which covers the offer 80 -> 40.
    assert!(eval_path(&two(pool(1000, 1000, 0), book(80, 40)), 100) == (100, 40));
    // The first hop takes less than `send_max` when its offer is smaller.
    assert!(eval_path(&two(book(10, 20), book(40, 40)), 50) == (10, 20));
    // A dry hop anywhere makes the whole path take nothing.
    assert!(eval_path(&two(book(100, 200), book(0, 5)), 50) == (0, 0));
    assert!(eval_path(&two(book(100, 0), book(5, 5)), 50) == (0, 0));
    // Six hops are evaluated, seven are refused.
    assert!(eval_path(&repeat(book(10, 10), 6), 10) == (10, 10));
    assert!(eval_path(&repeat(book(10, 10), 7), 10) == (0, 0));
    assert!(eval_path(&repeat(book(MAX, MAX), 6), MAX) == (MAX, MAX));
    // Six equal pools: exactly `MAX / 7` without rounding, and each hop rounds down by less than one.
    let chained = eval_path(&repeat(pool(MAX, MAX, 0), 6), MAX);
    assert!(chained.0 == MAX);
    assert!(chained.1 <= MAX / 7 && chained.1 + 6 > MAX / 7);
}

#[test]
fn path_properties_on_a_grid() {
    let n = 9;
    let mut a = 0;
    while a < n {
        let mut b = 0;
        while b < n {
            let mut c = 1;
            while c < n {
                let hops = two(book(a, b), pool(c, 2 * b + 1, 1000));
                let mut last_out = 0;
                let mut s = 0;
                while s < 2 * n {
                    let (used, out) = eval_path(&hops, s);
                    assert!(used <= s);
                    assert!(out <= 2 * b + 1);
                    if out == 0 {
                        assert!(used == 0);
                    }
                    assert!(last_out <= out);
                    last_out = out;
                    s += 1;
                }
                c += 1;
            }
            b += 1;
        }
        a += 1;
    }
}

#[test]
fn slippage_guard() {
    assert!(check_slippage(10, 10, 5, 5));
    assert!(check_slippage(0, 10, 9, 5));
    assert!(!check_slippage(11, 10, 5, 5));
    assert!(!check_slippage(10, 10, 4, 5));
    assert!(!check_slippage(11, 10, 4, 5));
    assert!(check_slippage(MAX, MAX, MAX, MAX));
    assert!(!check_slippage(MAX, MAX - 1, MAX, MAX));
    assert!(check_slippage(0, 0, 0, 0));
}

#[test]
fn quotes_respect_both_limits() {
    let hops = two(book(100, 200), pool(1000, 1000, 0));
    assert!(quote_path(&hops, 50, 90) == Some((50, 90)));
    assert!(quote_path(&hops, 50, 0) == Some((50, 90)));
    assert!(quote_path(&hops, 50, 91).is_none());
    let mut s = 0;
    while s < 150 {
        let mut d = 0;
        while d < 150 {
            let (used, out) = eval_path(&hops, s);
            match quote_path(&hops, s, d) {
                Some((i, o)) => {
                    assert!(i == used && o == out);
                    assert!(i <= s);
                    assert!(d <= o);
                }
                None => assert!(out < d),
            }
            d += 7;
        }
        s += 1;
    }
}

fn candidates() -> Vec<Vec<Hop>> {
    let mut paths = Vec::new();
    paths.push(one(book(100, 90))); // 50 -> 45
    paths.push(two(book(100, 200), pool(1000, 1000, 0))); // 50 -> 90
    paths.push(one(book(0, 500))); // dry
    paths.push(one(book(30, 90))); // 30 -> 90: as much as path 1, for less
    paths.push(one(book(30, 90))); // the same again: the earlier one wins
    paths.push(repeat(book(1, 1000), 7)); // too long
    paths.push(one(book(20, 60))); // 20 -> 60
    paths
}

#[test]
fn best_path_examples() {
    let paths = candidates();
    assert!(best_path(&paths, 50) == Some(3));
    assert!(best_path(&paths, 0).is_none());
    // With 25 to spend: 22, 45, 0, 75, 75, 0, 60.
    assert!(best_path(&paths, 25) == Some(3));
    // With 5 to spend: 4, 9, 0, 15, 15, 0, 15, and the last three all take 5.
    assert!(best_path(&paths, 5) == Some(3));
    let none: Vec<Vec<Hop>> = Vec::new();
    assert!(best_path(&none, 50).is_none());
    assert!(best_path(&one_path(one(book(0, 5))), 50).is_none());
    // The empty path is a candidate like any other.
    let mut direct = Vec::new();
    direct.push(one(book(100, 90)));
    direct.push(Vec::new());
    assert!(best_path(&direct, 50) == Some(1));
}

fn one_path(p: Vec<Hop>) -> Vec<Vec<Hop>> {
    let mut paths = Vec::new();
    paths.push(p);
    paths
}

#[test]
fn cheapest_path_examples() {
    let paths = candidates();
    // At least 40: paths 0 (50), 1 (50), 3 (30), 4 (30), 6 (20).
    assert!(cheapest_path(&paths, 50, 40) == Some(6));
    // At least 61: paths 1 (50), 3 (30), 4 (30).
    assert!(cheapest_path(&paths, 50, 61) == Some(3));
    // At least 91: none.
    assert!(cheapest_path(&paths, 50, 91).is_none());
    // A path that delivers nothing is never chosen, even for `deliver == 0`.
    assert!(cheapest_path(&one_path(one(book(0, 5))), 50, 0).is_none());
    assert!(cheapest_path(&paths, 50, 0) == Some(6));
}

#[test]
fn selection_agrees_with_brute_force() {
    let paths = candidates();
    let count = 7;
    let mut s = 0;
    while s < 120 {
        // The most delivered, then the least taken, then the earliest.
        let mut want: Option<usize> = None;
        let mut want_in = 0;
        let mut want_out = 0;
        let mut i = 0;
        while i < count {
            let (used, out) = eval_path(&paths[i], s);
            if out > want_out || (out == want_out && used < want_in) {
                want = Some(i);
                want_in = used;
                want_out = out;
            }
            i += 1;
        }
        let got = best_path(&paths, s);
        assert!(got == want);
        match got {
            Some(k) => {
                let (best_in, best_out) = eval_path(&paths[k], s);
                assert!(best_out > 0);
                let mut j = 0;
                while j < count {
                    let (used, out) = eval_path(&paths[j], s);
                    assert!(out <= best_out);
                    if out == best_out {
                        assert!(best_in <= used);
                    }
                    j += 1;
                }
            }
            None => {
                let mut j = 0;
                while j < count {
                    assert!(eval_path(&paths[j], s).1 == 0);
                    j += 1;
                }
            }
        }
        let mut d = 0;
        while d < 100 {
            match cheapest_path(&paths, s, d) {
                Some(k) => {
                    let (best_in, best_out) = eval_path(&paths[k], s);
                    assert!(best_out > 0 && d <= best_out);
                    let mut j = 0;
                    while j < count {
                        let (used, out) = eval_path(&paths[j], s);
                        if out > 0 && d <= out {
                            assert!(best_in <= used);
                        }
                        j += 1;
                    }
                }
                None => {
                    let mut j = 0;
                    while j < count {
                        let out = eval_path(&paths[j], s).1;
                        assert!(out == 0 || out < d);
                        j += 1;
                    }
                }
            }
            d += 9;
        }
        s += 1;
    }
}
