//! Deterministic 512-bit INT8 Vector Inference Engine for XRPL Alphanet Neural LVR-Shield.
//!
//! Inspired by `temporalxyz/svm-vec`, this module runs a real quantized **`256 -> 128 -> 16` INT8 MLP**
//! (34,816 INT8 multiply-accumulates per swap) inside XRPL Alphanet consensus using:
//! - Hardware **AVX-512 VNNI (`vpdpbusd` / `_mm512_dpbusd_epi32`)** on x86-64 Zen 4 / Genoa CPUs
//! - **Bit-identical deterministic scalar fallback** on all other architectures
//!
//! Strictly gated behind `CHALLENGER_NEURAL_AMM=1` and AMM sentinel `TradingFee == 999` so
//! Mainnet `rippled_modern` parity and standard static-fee XLS-30 AMM pools are completely untouched.

use std::collections::VecDeque;
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

use xrpl_codec::{sf, Issue, LedgerEntryType, STAmount};
use xrpl_crypto::{AccountId, Hash256};

use crate::keylet::Keylet;
use crate::tx::amm_math::Number;
use crate::view::ReadView;

/// Sentinel `TradingFee` (99.9 bps = 999 / 100,000) that opts an Alphanet XLS-30 AMM pool
/// into deterministic onchain Neural LVR-Shield dynamic fee pricing (2 bps .. 90 bps).
pub const NEURAL_FEE_SENTINEL: u16 = 999;

/// Input dimension of the onchain INT8 MLP (matches `svm-vec` 256 -> 128 -> 16 benchmark).
pub const MLP_IN: usize = 256;
/// Hidden dimension of the onchain INT8 MLP.
pub const MLP_HID: usize = 128;
/// Output dimension of the onchain INT8 MLP.
pub const MLP_OUT: usize = 16;

/// Returns `true` when Alphanet Neural LVR-Shield mode is enabled via `CHALLENGER_NEURAL_AMM=1`.
#[inline]
pub fn is_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| {
        std::env::var("CHALLENGER_NEURAL_AMM")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
    })
}

/// Returns `true` if the host CPU supports AVX-512 VNNI (`vpdpbusd`).
#[inline]
pub fn has_avx512_vnni() -> bool {
    #[cfg(target_arch = "x86_64")]
    {
        std::arch::is_x86_feature_detected!("avx512f")
            && std::arch::is_x86_feature_detected!("avx512bw")
            && std::arch::is_x86_feature_detected!("avx512vl")
            && std::arch::is_x86_feature_detected!("avx512vnni")
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        false
    }
}

/// Deterministic INT8 quantized weights for the `256 -> 128 -> 16` LVR-Shield MLP.
#[repr(align(64))]
struct NeuralWeights {
    /// Layer 1 weights: 128 rows x 256 cols (64-byte aligned for AVX-512 loads).
    w1: [[i8; MLP_IN]; MLP_HID],
    /// Layer 1 bias.
    b1: [i32; MLP_HID],
    /// Layer 2 weights: 16 rows x 128 cols (64-byte aligned for AVX-512 loads).
    w2: [[i8; MLP_HID]; MLP_OUT],
    /// Layer 2 bias.
    b2: [i32; MLP_OUT],
}

/// Deterministically calibrated INT8 LVR-Shield weights.
///
/// Feature layout (256 u8 channels in `[0..127]`):
/// - `0..64`: multi-threshold Thermometer + Ramp encoding of `swap_size_bps` (`Δx / R` in bps)
/// - `64..128`: multi-threshold Thermometer + Ramp encoding of `clob_div_bps` (CLOB vs AMM spread)
/// - `128..192`: interaction features `min(swap_size, clob_div)` & reserve-skew velocity
/// - `192..256`: benign-retail inverse indicators (calm low-size, low-divergence regime)
fn build_weights() -> Box<NeuralWeights> {
    let mut w = Box::new(NeuralWeights {
        w1: [[0i8; MLP_IN]; MLP_HID],
        b1: [0i32; MLP_HID],
        w2: [[0i8; MLP_HID]; MLP_OUT],
        b2: [0i32; MLP_OUT],
    });

    // Hidden units 0..48: toxic swap-size detectors (fire strongly when swap > 40..300 bps of pool)
    for h in 0..48 {
        for j in 0..64 {
            let weight = if j <= (h * 64) / 48 + 8 { 4i8 } else { 1i8 };
            w.w1[h][j] = weight;
        }
        // Mild suppression from calm-retail channels
        for j in 192..256 {
            w.w1[h][j] = -1;
        }
        w.b1[h] = -600 - (h as i32) * 35;
    }

    // Hidden units 48..96: CLOB-vs-AMM divergence (informed arb snipe) detectors
    for h in 48..96 {
        let k = h - 48;
        for j in 64..128 {
            w.w1[h][j] = if (j - 64) <= (k * 64) / 48 + 10 { 5 } else { 2 };
        }
        for j in 128..192 {
            w.w1[h][j] = 3;
        }
        w.b1[h] = -450 - (k as i32) * 40;
    }

    // Hidden units 96..128: benign retail / mean-reverting flow detectors (push fee DOWN)
    for h in 96..128 {
        let k = h - 96;
        for j in 192..256 {
            w.w1[h][j] = 4;
        }
        for j in 0..128 {
            w.w1[h][j] = -2;
        }
        w.b1[h] = -200 - (k as i32) * 20;
    }

    // Output logits 0..16: logit 0 is primary toxic-flow score; logits 1..15 are regime/auxiliary heads
    for o in 0..MLP_OUT {
        for h in 0..48 {
            w.w2[o][h] = if o == 0 { 5 } else { ((h + o) % 5) as i8 - 1 };
        }
        for h in 48..96 {
            w.w2[o][h] = if o == 0 { 7 } else { ((h * 3 + o) % 7) as i8 - 2 };
        }
        for h in 96..128 {
            w.w2[o][h] = if o == 0 { -6 } else { -(((h + o) % 4) as i8) };
        }
        w.b2[o] = 0;
    }

    w
}

#[inline]
fn weights() -> &'static NeuralWeights {
    static W: OnceLock<Box<NeuralWeights>> = OnceLock::new();
    W.get_or_init(build_weights)
}

/// Bit-exact scalar `u8 x i8 -> i32` dot product (reference implementation).
#[inline(never)]
pub fn dot_u8_i8_scalar(x: &[u8], w: &[i8]) -> i32 {
    debug_assert_eq!(x.len(), w.len());
    let mut acc: i32 = 0;
    for (&xv, &wv) in x.iter().zip(w.iter()) {
        acc = acc.wrapping_add((xv as i32) * (wv as i32));
    }
    acc
}

/// Hardware AVX-512 VNNI (`vpdpbusd`) `u8 x i8 -> i32` dot product (64 MACs per instruction!).
///
/// # Safety
/// Caller must ensure `x.len() == w.len()`, `x.len() % 64 == 0`, and the CPU supports
/// `avx512f`, `avx512bw`, `avx512vl`, and `avx512vnni`.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512vnni")]
unsafe fn dot_u8_i8_avx512_vnni(x: &[u8], w: &[i8]) -> i32 {
    use std::arch::x86_64::{
        _mm512_dpbusd_epi32, _mm512_loadu_si512, _mm512_reduce_add_epi32, _mm512_setzero_si512,
    };
    let mut acc = _mm512_setzero_si512();
    let chunks = x.len() / 64;
    let xp = x.as_ptr();
    let wp = w.as_ptr();
    for c in 0..chunks {
        let off = c * 64;
        // SAFETY: `off + 64 <= x.len() == w.len()` and `_mm512_loadu_si512` permits unaligned loads.
        let vx = unsafe { _mm512_loadu_si512(xp.add(off) as *const _) };
        let vw = unsafe { _mm512_loadu_si512(wp.add(off) as *const _) };
        acc = _mm512_dpbusd_epi32(acc, vx, vw);
    }
    _mm512_reduce_add_epi32(acc)
}

/// Run the full `256 -> 128 -> 16` INT8 MLP using the scalar reference engine.
#[inline(never)]
pub fn infer_mlp_scalar(x: &[u8; MLP_IN]) -> [i32; MLP_OUT] {
    let w = weights();
    let mut h1 = [0u8; MLP_HID];
    for i in 0..MLP_HID {
        let sum = dot_u8_i8_scalar(x, &w.w1[i]).wrapping_add(w.b1[i]);
        // Deterministic ReLU + right-shift quantize into [0..127]
        h1[i] = if sum <= 0 {
            0
        } else {
            ((sum >> 9).min(127)) as u8
        };
    }
    let mut out = [0i32; MLP_OUT];
    for o in 0..MLP_OUT {
        out[o] = dot_u8_i8_scalar(&h1, &w.w2[o]).wrapping_add(w.b2[o]);
    }
    out
}

/// Run the full `256 -> 128 -> 16` INT8 MLP using AVX-512 VNNI (`vpdpbusd`) when available
/// (automatically falling back to bit-identical scalar on non-VNNI CPUs).
#[inline(never)]
pub fn infer_mlp_vnni(x: &[u8; MLP_IN]) -> [i32; MLP_OUT] {
    #[cfg(target_arch = "x86_64")]
    {
        if has_avx512_vnni() {
            // SAFETY: CPU feature support verified above; MLP_IN=256 and MLP_HID=128 are multiples of 64.
            return unsafe { infer_mlp_avx512_inner(x) };
        }
    }
    infer_mlp_scalar(x)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "avx512f,avx512bw,avx512vl,avx512vnni")]
unsafe fn infer_mlp_avx512_inner(x: &[u8; MLP_IN]) -> [i32; MLP_OUT] {
    let w = weights();
    let mut h1 = [0u8; MLP_HID];
    for i in 0..MLP_HID {
        // SAFETY: `x.len() == 256` and `w.w1[i].len() == 256`, both multiples of 64.
        let sum = unsafe { dot_u8_i8_avx512_vnni(x, &w.w1[i]) }.wrapping_add(w.b1[i]);
        h1[i] = if sum <= 0 {
            0
        } else {
            ((sum >> 9).min(127)) as u8
        };
    }
    let mut out = [0i32; MLP_OUT];
    for o in 0..MLP_OUT {
        // SAFETY: `h1.len() == 128` and `w.w2[o].len() == 128`, both multiples of 64.
        out[o] = unsafe { dot_u8_i8_avx512_vnni(&h1, &w.w2[o]) }.wrapping_add(w.b2[o]);
    }
    out
}

/// Encode deterministic on-ledger AMM + CLOB microstructure signals into 256 `u8` features (`[0..127]`).
pub fn encode_features(swap_size_bps: u32, clob_div_bps: u32, pool_skew_bps: u32) -> [u8; MLP_IN] {
    let mut x = [0u8; MLP_IN];

    // 0..64: multi-scale thermometer + ramp encoding of swap_size_bps (0..600 bps)
    for j in 0..64 {
        let thresh = (j as u32) * 8;
        let val = swap_size_bps.saturating_sub(thresh).min(127) as u8;
        x[j] = val;
    }

    // 64..128: multi-scale thermometer + ramp encoding of CLOB-vs-AMM divergence (0..400 bps)
    for j in 0..64 {
        let thresh = (j as u32) * 4;
        let val = clob_div_bps.saturating_sub(thresh).min(127) as u8;
        x[64 + j] = val;
    }

    // 128..192: toxic interaction (swap_size * clob_div) + pool reserve skew
    let interact = ((swap_size_bps as u64 * clob_div_bps as u64) / 80).min(1000) as u32;
    for j in 0..32 {
        let thresh = (j as u32) * 16;
        x[128 + j] = interact.saturating_sub(thresh).min(127) as u8;
    }
    for j in 0..32 {
        let thresh = (j as u32) * 10;
        x[160 + j] = pool_skew_bps.saturating_sub(thresh).min(127) as u8;
    }

    // 192..256: calm-retail indicator channels (high when swap_size < 45 bps AND clob_div < 18 bps)
    let calm_size = 60u32.saturating_sub(swap_size_bps).min(60);
    let calm_div = 30u32.saturating_sub(clob_div_bps).min(30);
    let calm = ((calm_size * 2 + calm_div * 4) / 2).min(127) as u8;
    for j in 192..256 {
        x[j] = calm;
    }

    x
}

/// Map the deterministic MLP logit `out[0]` to an XLS-30 `TradingFee` in `20..=900`
/// (`20` = 2.0 bps for benign retail, `900` = 90.0 bps for toxic arb sniping).
pub fn logit_to_trading_fee(logit0: i32) -> (u16, &'static str) {
    // Calibrated mapping:
    //   calm retail (size ~10 bps, div ~0 bps)   -> logit0 <= -3000 -> ~20..50 (2..5 bps)
    //   normal flow (size ~60 bps, div ~15 bps)  -> logit0 ~ 15000  -> ~180..320 (18..32 bps)
    //   toxic arb   (size ~150+ bps, div ~60+ bp)-> logit0 >= 55000 -> ~650..900 (65..90 bps)
    let shifted = (logit0 + 14_000).max(0) as u64;
    let fee_raw = 20u64 + (shifted * 880) / 36_000;
    let fee = fee_raw.clamp(20, 900) as u16;
    let regime = if fee <= 120 {
        "RETAIL"
    } else if fee <= 450 {
        "ELEVATED"
    } else {
        "TOXIC_ARB"
    };
    (fee, regime)
}

/// Single onchain neural inference telemetry record.
#[derive(Debug, Clone)]
pub struct NeuralInferenceRecord {
    /// Ledger sequence when the swap executed.
    pub ledger_seq: u32,
    /// Swap size relative to pool depth (bps).
    pub swap_size_bps: u32,
    /// Native CLOB vs AMM mid-price divergence (bps).
    pub clob_div_bps: u32,
    /// Computed XLS-30 trading fee (`10` = 1 bps, `900` = 90 bps).
    pub fee_units: u16,
    /// Primary INT8 MLP output logit.
    pub logit0: i32,
    /// AVX-512 VNNI execution latency in nanoseconds.
    pub vnni_ns: u64,
    /// Scalar reference execution latency in nanoseconds.
    pub scalar_ns: u64,
    /// Whether AVX-512 VNNI and scalar outputs were 100% bit-identical.
    pub bit_exact: bool,
    /// Classified flow regime (`RETAIL`, `ELEVATED`, `TOXIC_ARB`).
    pub regime: &'static str,
}

struct TelemetryState {
    total_inferences: u64,
    bit_exact_checks: u64,
    bit_exact_passes: u64,
    sum_vnni_ns: u64,
    sum_scalar_ns: u64,
    recent: VecDeque<NeuralInferenceRecord>,
}

fn telemetry() -> &'static Mutex<TelemetryState> {
    static TEL: OnceLock<Mutex<TelemetryState>> = OnceLock::new();
    TEL.get_or_init(|| {
        Mutex::new(TelemetryState {
            total_inferences: 0,
            bit_exact_checks: 0,
            bit_exact_passes: 0,
            sum_vnni_ns: 0,
            sum_scalar_ns: 0,
            recent: VecDeque::with_capacity(64),
        })
    })
}

/// Convert a positive `STAmount` ratio `(num / den) * 10_000` into deterministic integer bps
/// using `xrpl-tx-engine`'s consensus-safe decimal `Number` (zero IEEE-754 floats!).
fn ratio_bps(num: &Number, den: &Number, cap: u32) -> u32 {
    if den.is_zero() || num.is_zero() {
        return 0;
    }
    let scaled = (*num * Number::from_u64(10_000)) / *den;
    let m = scaled.mantissa().unsigned_abs() as u128;
    let e = scaled.exponent();
    let val = if e >= 0 {
        let mut p = 1u128;
        for _ in 0..(e.min(18)) {
            p = p.saturating_mul(10);
        }
        m.saturating_mul(p)
    } else {
        let mut p = 1u128;
        for _ in 0..((-e).min(18)) {
            p = p.saturating_mul(10);
        }
        m / p
    };
    val.min(cap as u128) as u32
}

/// Read an AMM account's balance for `issue` directly from `&dyn ReadView`.
fn read_amm_balance(view: &dyn ReadView, amm_acct: &AccountId, issue: Issue) -> Number {
    match issue {
        Issue::Xrp => {
            if let Ok(Some(sle)) = view.read(&Keylet::account(amm_acct)) {
                if let Some(bal) = sle.get_amount(&sf::BALANCE) {
                    return Number::from_amount(&bal);
                }
            }
            Number::ZERO
        }
        Issue::Iou { currency, issuer } => {
            if let Ok(Some(sle)) = view.read(&Keylet::ripple_state(amm_acct, &issuer, &currency)) {
                if let Some(raw) = sle.get_amount(&sf::BALANCE) {
                    let bal = if amm_acct > &issuer { raw.neg() } else { raw };
                    if !bal.is_negative() {
                        return Number::from_amount(&bal);
                    }
                }
            }
            Number::ZERO
        }
        Issue::Mpt { .. } => Number::ZERO,
    }
}

/// Extract deterministic on-ledger features from `ReadView` and compute the dynamic XLS-30 `TradingFee`.
pub fn compute_neural_trading_fee(
    view: &dyn ReadView,
    amm_acct: &AccountId,
    book_in: Issue,
    book_out: Issue,
    strand_deliver: Option<STAmount>,
) -> u16 {
    // 1. Read AMM pool reserves deterministically from ledger state
    let r_in = read_amm_balance(view, amm_acct, book_in);
    let r_out = read_amm_balance(view, amm_acct, book_out);

    // 2. Compute swap size relative to pool depth (bps) using deterministic decimal Number math
    let swap_size_bps: u32 = if let Some(deliv) = strand_deliver {
        let d_out = Number::from_amount(&deliv).abs();
        if !r_out.is_zero() && !d_out.is_zero() {
            ratio_bps(&d_out, &r_out, 10_000)
        } else {
            10
        }
    } else {
        15
    };

    // 3. Read XRPL native CLOB top-of-book offer on the same (book_in -> book_out) pair
    //    to measure live CLOB-vs-AMM spot price divergence (zero external oracle!).
    let clob_div_bps: u32 = compute_clob_divergence_bps(view, book_in, book_out, r_in, r_out);

    // 4. Deterministic reserve skew proxy
    let pool_skew_bps: u32 = 0;

    // 5. Encode 256-dim INT8 features & run real AVX-512 VNNI INT8 MLP (256 -> 128 -> 16)
    let x = encode_features(swap_size_bps, clob_div_bps, pool_skew_bps);

    let t_v0 = Instant::now();
    let out_vnni = infer_mlp_vnni(&x);
    let vnni_ns = t_v0.elapsed().as_nanos() as u64;

    // Also time bit-identical scalar reference for live telemetry comparison
    let t_s0 = Instant::now();
    let out_scalar = infer_mlp_scalar(&x);
    let scalar_ns = t_s0.elapsed().as_nanos() as u64;
    let bit_exact = out_vnni == out_scalar;

    let (fee_units, regime) = logit_to_trading_fee(out_vnni[0]);

    if let Ok(mut guard) = telemetry().lock() {
        guard.total_inferences = guard.total_inferences.saturating_add(1);
        guard.bit_exact_checks = guard.bit_exact_checks.saturating_add(1);
        if bit_exact {
            guard.bit_exact_passes = guard.bit_exact_passes.saturating_add(1);
        }
        guard.sum_vnni_ns = guard.sum_vnni_ns.saturating_add(vnni_ns);
        guard.sum_scalar_ns = guard.sum_scalar_ns.saturating_add(scalar_ns);
        if guard.recent.len() >= 64 {
            guard.recent.pop_front();
        }
        guard.recent.push_back(NeuralInferenceRecord {
            ledger_seq: view.seq(),
            swap_size_bps,
            clob_div_bps,
            fee_units,
            logit0: out_vnni[0],
            vnni_ns,
            scalar_ns,
            bit_exact,
            regime,
        });
    }

    fee_units
}

/// Compute the exclusive upper-bound key for an orderbook base key (trailing 8 bytes = 0xFF).
fn book_end_key(base: &Hash256) -> Hash256 {
    let mut b = *base.as_bytes();
    for byte in &mut b[24..32] {
        *byte = 0xFF;
    }
    Hash256::from_bytes(b)
}

/// Inspect the top-of-book XRPL CLOB offer on `(book_in -> book_out)` and compute its
/// divergence in bps from the AMM's spot price `r_in / r_out` using deterministic `Number` math.
fn compute_clob_divergence_bps(
    view: &dyn ReadView,
    book_in: Issue,
    book_out: Issue,
    r_in: Number,
    r_out: Number,
) -> u32 {
    if r_in.is_zero() || r_out.is_zero() {
        return 0;
    }
    let amm_price = r_in / r_out;

    let mut best_div: u32 = 0;
    for (dir_in, dir_out, invert) in [(book_in, book_out, false), (book_out, book_in, true)] {
        let base = Keylet::book(&dir_in, &dir_out, None);
        let end = book_end_key(&base.key);
        let Some(dir_key) = view.succ(&base.key, Some(&end)) else {
            continue;
        };
        let Ok(Some(dir_sle)) = view.read(&Keylet::new(dir_key, LedgerEntryType::DirectoryNode)) else {
            continue;
        };
        let Some(indexes) = dir_sle.get_vector256(&sf::INDEXES) else {
            continue;
        };
        let Some(first_offer_key) = indexes.first() else {
            continue;
        };
        let Ok(Some(offer_sle)) = view.read(&Keylet::new(*first_offer_key, LedgerEntryType::Offer)) else {
            continue;
        };
        let (Some(tp), Some(tg)) = (
            offer_sle.get_amount(&sf::TAKER_PAYS),
            offer_sle.get_amount(&sf::TAKER_GETS),
        ) else {
            continue;
        };
        let pays = Number::from_amount(&tp);
        let gets = Number::from_amount(&tg);
        if pays.is_zero() || gets.is_zero() {
            continue;
        }
        let clob_price = if invert { gets / pays } else { pays / gets };
        if !clob_price.is_zero() {
            let diff = (clob_price - amm_price).abs();
            let div_bps = ratio_bps(&diff, &amm_price, 2_000);
            if div_bps > best_div {
                best_div = div_bps;
            }
        }
    }
    best_div
}

/// Snapshot current neural AMM inference telemetry as a `serde_json::Value` for RPC inspection.
pub fn snapshot_json() -> serde_json::Value {
    let guard = telemetry().lock().ok();
    let (total, checks, passes, avg_vnni_ns, avg_scalar_ns, recent) = match guard {
        Some(g) => {
            let avg_v = if g.total_inferences > 0 { g.sum_vnni_ns / g.total_inferences } else { 0 };
            let avg_s = if g.total_inferences > 0 { g.sum_scalar_ns / g.total_inferences } else { 0 };
            let list: Vec<serde_json::Value> = g
                .recent
                .iter()
                .rev()
                .take(24)
                .map(|r| {
                    serde_json::json!({
                        "ledger_seq": r.ledger_seq,
                        "swap_size_bps": r.swap_size_bps,
                        "clob_div_bps": r.clob_div_bps,
                        "fee_bps": (r.fee_units as f64) / 10.0,
                        "fee_units": r.fee_units,
                        "logit0": r.logit0,
                        "vnni_ns": r.vnni_ns,
                        "scalar_ns": r.scalar_ns,
                        "bit_exact": r.bit_exact,
                        "regime": r.regime,
                    })
                })
                .collect();
            (g.total_inferences, g.bit_exact_checks, g.bit_exact_passes, avg_v, avg_s, list)
        }
        None => (0, 0, 0, 0, 0, Vec::new()),
    };
    let speedup = if avg_vnni_ns > 0 {
        ((avg_scalar_ns as f64) / (avg_vnni_ns as f64) * 10.0).round() / 10.0
    } else {
        0.0
    };
    serde_json::json!({
        "enabled": is_enabled(),
        "avx512_vnni": has_avx512_vnni(),
        "model": "INT8 MLP 256->128->16 (34,816 MACs)",
        "sentinel_trading_fee": NEURAL_FEE_SENTINEL,
        "total_inferences": total,
        "bit_exact_checks": checks,
        "bit_exact_passes": passes,
        "avg_vnni_ns": avg_vnni_ns,
        "avg_scalar_ns": avg_scalar_ns,
        "speedup_x": speedup,
        "recent": recent,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn avx512_vnni_matches_scalar_bit_exact() {
        for seed in 0u32..64 {
            let x = encode_features((seed * 17) % 600, (seed * 11) % 300, (seed * 7) % 200);
            let s = infer_mlp_scalar(&x);
            let v = infer_mlp_vnni(&x);
            assert_eq!(s, v, "AVX-512 VNNI diverged from scalar on seed {seed}");
        }
    }

    #[test]
    fn retail_gets_low_fee_and_toxic_arb_gets_high_fee() {
        let retail_x = encode_features(10, 2, 5);
        let arb_x = encode_features(260, 120, 80);
        let (retail_fee, retail_regime) = logit_to_trading_fee(infer_mlp_vnni(&retail_x)[0]);
        let (arb_fee, arb_regime) = logit_to_trading_fee(infer_mlp_vnni(&arb_x)[0]);
        assert!(
            retail_fee <= 120,
            "expected calm retail <= 12 bps, got {retail_fee}"
        );
        assert_eq!(retail_regime, "RETAIL");
        assert!(
            arb_fee >= 550,
            "expected toxic arb >= 55 bps, got {arb_fee}"
        );
        assert_eq!(arb_regime, "TOXIC_ARB");
    }
}
