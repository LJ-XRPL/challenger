//! A small throughput comparison: the kernels as `rustc -O` compiled them (`portable`) against
//! the same source as Rattle compiled it at O3 (`native`), in one process.
//!
//!     RATTLE_FFI_DIR=.. cargo run --release --features rattle-native --example bench
//!
//! Without the feature (or off x86-64 Linux) it prints the `rustc` column only. Each figure is
//! the best of several runs, on one thread. The native calls go through the C ABI one at a time,
//! so for the small scalar kernels the figure is mostly the cost of the call itself.

use std::hint::black_box;
use std::time::Instant;

use xrpl_ffi_rattle_bridge as bridge;
use xrpl_ffi_rattle_bridge::portable;

/// The best time of `runs` runs of `work`, in nanoseconds, and its last result.
fn best<T>(runs: usize, mut work: impl FnMut() -> T) -> (f64, T) {
    let mut least = f64::INFINITY;
    let mut last = None;
    for _ in 0..runs {
        let start = Instant::now();
        let value = work();
        least = least.min(start.elapsed().as_nanos() as f64);
        last = Some(value);
    }
    (least, last.unwrap())
}

struct Row {
    name: &'static str,
    unit: &'static str,
    /// Units of work per run, for the rate.
    amount: f64,
    rustc: (f64, u64),
    native: Option<(f64, u64)>,
}

fn print(rows: &[Row]) {
    println!(
        "{:<34} {:>14} {:>14} {:>9}  unit",
        "kernel", "rustc -O", "Rattle O3", "ratio"
    );
    for row in rows {
        let rate = |nanos: f64| row.amount / (nanos / 1e9);
        let rustc = rate(row.rustc.0);
        match row.native {
            Some((nanos, check)) => {
                assert_eq!(check, row.rustc.1, "{}: the backends disagree", row.name);
                let native = rate(nanos);
                println!(
                    "{:<34} {:>14.2} {:>14.2} {:>8.2}x  {}",
                    row.name,
                    rustc,
                    native,
                    native / rustc,
                    row.unit
                );
            }
            None => println!(
                "{:<34} {:>14.2} {:>14} {:>9}  {}",
                row.name, rustc, "-", "-", row.unit
            ),
        }
    }
}

/// Runs one kernel on both backends. `$body` uses `$api` as the module.
macro_rules! row {
    ($rows:ident, $name:literal, $unit:literal, $amount:expr, $runs:expr, |$api:ident| $body:expr) => {{
        let rustc = {
            use portable as $api;
            best($runs, || $body)
        };
        #[cfg(rattle_native)]
        let native = {
            use bridge::native as $api;
            Some(best($runs, || $body))
        };
        #[cfg(not(rattle_native))]
        let native = None;
        $rows.push(Row {
            name: $name,
            unit: $unit,
            amount: $amount,
            rustc,
            native,
        });
    }};
}

fn main() {
    let _ = bridge::BACKEND;
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };

    let small: Vec<u8> = (0..64).map(|_| next() as u8).collect();
    let node: Vec<u8> = (0..512).map(|_| next() as u8).collect();
    let large: Vec<u8> = (0..1 << 20).map(|_| next() as u8).collect();
    let inputs: Vec<u64> = (0..1_000_000).map(|_| next() % 1_000_000_000).collect();
    let amounts: Vec<[u64; 4]> = (0..100_000)
        .map(|_| [next() | 1, next() | 1, next(), next()])
        .collect();
    let keys: Vec<[u8; 32]> = (0..10_000)
        .map(|_| std::array::from_fn(|_| next() as u8))
        .collect();
    let addresses: Vec<[u8; 25]> = (0..2_000)
        .map(|_| std::array::from_fn(|_| next() as u8))
        .collect();
    let prefixes: Vec<[u8; 3]> = (0..100_000)
        .map(|_| [(next() % 255) as u8, next() as u8, next() as u8])
        .collect();

    // A leaf three inner nodes below the root.
    let key = keys[0];
    let leaf = &node[..200];
    let mut hash = portable::sha512_half(b"MLN\0", leaf, &key);
    let mut proof = Vec::new();
    for depth in (0..3).rev() {
        let mut body = [0u8; 512];
        let branch = portable::shamap_select_branch(&key, depth) as usize;
        body[branch * 32..branch * 32 + 32].copy_from_slice(&hash);
        body[((branch + 1) % 16) * 32] = 0x55;
        proof.extend_from_slice(&513u16.to_be_bytes());
        proof.extend_from_slice(&body);
        proof.push(2);
        hash = portable::sha512_half(b"MIN\0", &body, &[]);
    }
    let root = hash;
    assert_eq!(
        portable::verify_state_proof(&root, &key, leaf, &proof),
        Ok(3)
    );

    let mut rows = Vec::new();
    row!(rows, "sha512_half, 1 MiB", "MiB/s", 1.0, 20, |api| {
        api::sha512_half(b"MLN\0", black_box(&large), &[])[0] as u64
    });
    row!(
        rows,
        "sha512_half, 516-byte inner node",
        "MiB/s",
        20_000.0 * 516.0 / 1_048_576.0,
        10,
        |api| {
            let mut acc = 0u64;
            for _ in 0..20_000 {
                acc ^= api::sha512_half(b"MIN\0", black_box(&node), &[])[0] as u64;
            }
            acc
        }
    );
    row!(
        rows,
        "sha512_half, 68-byte message",
        "M hashes/s",
        0.2,
        10,
        |api| {
            let mut acc = 0u64;
            for _ in 0..200_000 {
                acc ^= api::sha512_half(b"MLN\0", black_box(&small), &[])[0] as u64;
            }
            acc
        }
    );
    row!(
        rows,
        "verify_state_proof, depth 3",
        "K proofs/s",
        20.0,
        10,
        |api| {
            let mut acc = 0u64;
            for _ in 0..20_000 {
                acc += api::verify_state_proof(black_box(&root), &key, leaf, &proof).unwrap_or(0)
                    as u64;
            }
            acc
        }
    );
    row!(
        rows,
        "amm_swap_out_fold, 1M quotes",
        "M swaps/s",
        1.0,
        20,
        |api| { api::amm_swap_out_fold(black_box(123_456_789_012), 987_654_321_098, 30, &inputs) }
    );
    row!(
        rows,
        "base58_encode_address",
        "M addresses/s",
        0.002,
        20,
        |api| {
            let mut acc = 0u64;
            for address in &addresses {
                acc += api::base58_encode_address(black_box(address)).1 as u64;
            }
            acc
        }
    );
    row!(
        rows,
        "shamap_shared_prefix_len",
        "M calls/s",
        0.01,
        20,
        |api| {
            let mut acc = 0u64;
            for pair in keys.windows(2) {
                acc += api::shamap_shared_prefix_len(black_box(&pair[0]), &pair[0]) as u64;
                acc += api::shamap_shared_prefix_len(&pair[0], &pair[1]) as u64;
            }
            acc
        }
    );
    row!(
        rows,
        "amm_swap_out (one call each)",
        "M calls/s",
        0.1,
        20,
        |api| {
            let mut acc = 0u64;
            for [x, y, dx, _] in &amounts {
                acc ^= api::amm_swap_out(black_box(*x), *y, *dx, 30).unwrap_or(0);
            }
            acc
        }
    );
    row!(
        rows,
        "offers_cross (one call each)",
        "M calls/s",
        0.1,
        20,
        |api| {
            let mut acc = 0u64;
            for [a, b, c, d] in &amounts {
                acc += api::offers_cross(black_box(*a), *b, *c, *d, false) as u64;
            }
            acc
        }
    );
    row!(
        rows,
        "vault_preview_deposit (one call)",
        "M calls/s",
        0.1,
        20,
        |api| {
            let mut acc = 0u64;
            for [a, b, c, _] in &amounts {
                acc ^= api::vault_preview_deposit(black_box(*a >> 20), *b >> 10, *c >> 10)
                    .unwrap_or(0);
            }
            acc
        }
    );
    row!(
        rows,
        "round_close_time (one call each)",
        "M calls/s",
        0.1,
        20,
        |api| {
            let mut acc = 0u64;
            for [a, b, _, _] in &amounts {
                acc += api::round_close_time(black_box(*a as u32), *b as u8) as u64;
            }
            acc
        }
    );
    row!(
        rows,
        "decode_vl (one call each)",
        "M calls/s",
        0.1,
        20,
        |api| {
            let mut acc = 0u64;
            for prefix in &prefixes {
                acc += api::decode_vl(black_box(prefix), 0)
                    .map(|(len, _)| len as u64)
                    .unwrap_or(0);
            }
            acc
        }
    );
    print(&rows);
}
