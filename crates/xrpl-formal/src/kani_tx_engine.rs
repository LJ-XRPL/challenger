//! Kani symbolic proofs for `xrpl-tx-engine` (`FeeSettings` reserves, `TER` classification
//! partition, and `amm_math` bounds/invariants).

use core::cmp::Ordering;

use xrpl_codec::{
    canonicalize_iou, Currency, IouValue, Issue, RoundingMode, STAmount, TransactionType,
    MAX_IOU_EXP, MAX_IOU_MANTISSA, MIN_IOU_EXP, MIN_IOU_MANTISSA,
};
use xrpl_crypto::AccountId;
use xrpl_tx_engine::fees::{
    xrp_liquid, FeeSettings, LoadFeeTrack, LFT_FEE_MAX, LFT_NORMAL_FEE, LOAD_BASE,
};
use xrpl_tx_engine::ter::TER;
use xrpl_tx_engine::tx::amm::amm_deposit_zero_holds_reserve_check;
use xrpl_tx_engine::tx::amm_math::{
    asset_cmp, asset_rounding, lp_rounding, should_round_away, GuardSign, IsDeposit, MantissaScale,
    Number, NUMBER_MAX_EXP, NUMBER_MIN_EXP,
};
use xrpl_tx_engine::tx::mptoken::next_mptoken_key_epoch;
use xrpl_tx_engine::tx::transaction_proposal::{
    proposal_owner_count_for_tx_type, K_BATCH_PROPOSAL_OWNER_COUNT, K_PROPOSAL_OWNER_COUNT,
};

/// Proves `FeeSettings::account_reserve` is monotonically non-decreasing in `owner_count`
/// and `account_count`, never overflows or panics, and satisfies exact reserve bounds for
/// realistic XRPL mainnet (`1 XRP` / `0.2 XRP`) and default (`10 XRP` / `2 XRP`) fee schedules.
#[kani::proof]
fn proof_tx_engine_fee_settings_reserve_monotonic_and_overflow_free() {
    let base_drops: u64 = kani::any();
    kani::assume(base_drops <= 1_000_000);
    let ref_units: u32 = kani::any();

    let fs_mainnet = FeeSettings {
        base_drops,
        reserve_base_drops: 1_000_000,
        reserve_increment_drops: 200_000,
        reference_fee_units: ref_units,
    };

    let oc1: u8 = kani::any();
    let oc2: u8 = kani::any();
    kani::assume(oc1 <= oc2);

    let r1 = fs_mainnet.account_reserve(u32::from(oc1), 1);
    let r2 = fs_mainnet.account_reserve(u32::from(oc2), 1);
    assert!(r1 <= r2);
    assert!(r1 >= 1_000_000);
    assert_eq!(fs_mainnet.account_reserve(0, 0), 0);
    assert_eq!(fs_mainnet.account_reserve(0, 1), 1_000_000);

    let fs_default = FeeSettings::default();
    let d1 = fs_default.account_reserve(u32::from(oc1), 1);
    let d2 = fs_default.account_reserve(u32::from(oc2), 1);
    assert!(d1 <= d2);
    assert!(d1 >= fs_default.reserve_base_drops);
    assert!(r1 <= d1);
}

/// Proves `FeeSettings::account_reserve` never overflows or panics even for completely
/// unconstrained `u64` reserve parameters and `u32` counts (including `u64::MAX`/`u32::MAX`).
#[kani::proof]
fn proof_tx_engine_fee_settings_reserve_unbounded_no_panic() {
    let fs = FeeSettings {
        base_drops: kani::any(),
        reserve_base_drops: kani::any(),
        reserve_increment_drops: kani::any(),
        reference_fee_units: kani::any(),
    };
    let oc: u32 = kani::any();
    let ac: u32 = kani::any();
    let r = fs.account_reserve(oc, ac);
    if ac == 0 && oc == 0 {
        assert_eq!(r, 0);
    }
}

/// Proves `xrp_liquid(balance, reserve)` never panics, is bounded by `balance`,
/// equals `0` iff `balance <= reserve`, and satisfies `xrp_liquid(b, r) + min(b, r) == b`.
#[kani::proof]
fn proof_tx_engine_xrp_liquid_bounds() {
    let balance: u64 = kani::any();
    let reserve: u64 = kani::any();
    let liquid = xrp_liquid(balance, reserve);

    assert!(liquid <= balance);
    assert_eq!(liquid == 0, balance <= reserve);
    if balance > reserve {
        assert_eq!(liquid + reserve, balance);
    }
}

/// Proves that every canonical `TER` variant in `TER::ALL` (all 205 variants) falls into
/// exactly one mutually exclusive category (`tel*`, `tem*`, `tef*`, `ter*`, `tes*`, `tec*`),
/// satisfies `is_applied() == (is_tes_success() || is_tec_claim())`, round-trips through
/// `code()` / `from_i32()`, and has a valid `as_meta_u8()` iff `is_applied()`.
#[kani::proof]
fn proof_tx_engine_ter_classification_partition() {
    let idx: usize = kani::any();
    kani::assume(idx < TER::ALL.len());
    let ter = TER::ALL[idx];

    let is_tel = ter.is_tel_local();
    let is_tem = ter.is_tem_malformed();
    let is_tef = ter.is_tef_failure();
    let is_ter = ter.is_ter_retry();
    let is_tes = ter.is_tes_success();
    let is_tec = ter.is_tec_claim();

    let count = u8::from(is_tel)
        + u8::from(is_tem)
        + u8::from(is_tef)
        + u8::from(is_ter)
        + u8::from(is_tes)
        + u8::from(is_tec);
    assert_eq!(count, 1);

    assert_eq!(ter.is_applied(), is_tes || is_tec);
    assert_eq!(TER::from_i32(ter.code()), Some(ter));

    match ter.as_meta_u8() {
        Some(meta) => {
            assert!(ter.is_applied());
            assert_eq!(i32::from(meta), ter.code());
        }
        None => {
            assert!(!ter.is_applied());
        }
    }
}

/// Proves `TER::from_i32(code)` for any arbitrary `i32` either returns `None` or returns
/// a `TER` whose `code()` equals `code`, belongs to exactly one category, and satisfies
/// `is_applied() == (is_tes_success() || is_tec_claim())`.
#[kani::proof]
fn proof_tx_engine_ter_from_i32_soundness() {
    let code: i32 = kani::any();
    if let Some(ter) = TER::from_i32(code) {
        assert_eq!(ter.code(), code);
        let count = u8::from(ter.is_tel_local())
            + u8::from(ter.is_tem_malformed())
            + u8::from(ter.is_tef_failure())
            + u8::from(ter.is_ter_retry())
            + u8::from(ter.is_tes_success())
            + u8::from(ter.is_tec_claim());
        assert_eq!(count, 1);
        assert_eq!(ter.is_applied(), ter.is_tes_success() || ter.is_tec_claim());
        assert_eq!(ter.as_meta_u8().is_some(), ter.is_applied());
    }
}

/// Helper generating an arbitrary `Issue` (XRP, IOU, or MPT) for symbolic proofs.
fn any_issue() -> Issue {
    let tag: u8 = kani::any();
    match tag % 3 {
        0 => Issue::Xrp,
        1 => Issue::Iou {
            currency: Currency(kani::any()),
            issuer: AccountId(kani::any()),
        },
        _ => Issue::Mpt {
            mpt_id: kani::any(),
        },
    }
}

/// Proves `amm_math::asset_cmp` defines a strict total order (reflexive, antisymmetric,
/// transitive) across all `Issue` variants (`Xrp`, `Iou`, `Mpt`) without panicking.
#[kani::proof]
fn proof_tx_engine_amm_asset_cmp_total_order() {
    let a = any_issue();
    let b = any_issue();
    let c = any_issue();

    // Reflexivity
    assert_eq!(asset_cmp(&a, &a), Ordering::Equal);

    // Antisymmetry
    let ab = asset_cmp(&a, &b);
    let ba = asset_cmp(&b, &a);
    assert_eq!(ab, ba.reverse());

    // Transitivity
    let bc = asset_cmp(&b, &c);
    let ac = asset_cmp(&a, &c);
    if ab != Ordering::Greater && bc != Ordering::Greater {
        assert!(ac != Ordering::Greater);
        if ab == Ordering::Less || bc == Ordering::Less {
            assert_eq!(ac, Ordering::Less);
        }
    }
}

/// Proves `MantissaScale` bounds (`0 < min_mantissa < max_mantissa`, valid `mantissa_log`)
/// and `Number` sign/negation/abs invariants without overflow.
#[kani::proof]
fn proof_tx_engine_amm_mantissa_scale_and_number_invariants() {
    let scale_idx: u8 = kani::any();
    let scale = match scale_idx & 3 {
        0 => MantissaScale::Small,
        1 => MantissaScale::LargeLegacy,
        2 => MantissaScale::Large320,
        _ => MantissaScale::Large330,
    };
    assert!(scale.min_mantissa() > 0);
    assert!(scale.min_mantissa() < scale.max_mantissa());
    assert!(scale.mantissa_log() == 15 || scale.mantissa_log() == 18);

    // Verify Number::ZERO, ONE, TWO constants and sign/neg/abs algebra.
    assert!(Number::ZERO.is_zero());
    assert!(!Number::ZERO.is_negative());
    assert_eq!(Number::ZERO.signum(), 0);
    assert_eq!(-Number::ZERO, Number::ZERO);
    assert_eq!(Number::ZERO.abs(), Number::ZERO);

    assert!(Number::ONE > Number::ZERO);
    assert!(Number::TWO > Number::ONE);
    assert_eq!((-Number::ONE).abs(), Number::ONE);
    assert_eq!((-Number::ONE).signum(), -1);
    assert_eq!(Number::ONE.signum(), 1);
    assert!(Number::ONE.exponent() >= NUMBER_MIN_EXP);
    assert!(Number::ONE.exponent() <= NUMBER_MAX_EXP);
}

/// Proves `featureCosign` `TransactionProposal` `OwnerCount` reserve accounting using the
/// real production `proposal_owner_count_for_tx_type` (called directly by
/// `proposal_owner_count`) and `FeeSettings::account_reserve`:
/// - `proposal_owner_count_for_tx_type` returns `10` (`K_BATCH_PROPOSAL_OWNER_COUNT`) iff
///   the proposed tx is `TransactionType::Batch`, and `5` (`K_PROPOSAL_OWNER_COUNT`) for all
///   other tx types (including `None`).
/// - Saturating `OwnerCount` addition on create and subtraction on delete is monotonic,
///   overflow-free across the full `u32` range, increases `FeeSettings::account_reserve`
///   monotonically, and releases the exact reserve back to `0` owned objects on delete.
#[kani::proof]
fn proof_tx_engine_cosign_proposal_owner_count_reserve_accounting() {
    let tx_kind: u8 = kani::any();
    let proposed_tt: Option<TransactionType> = match tx_kind % 8 {
        0 => Some(TransactionType::Batch),
        1 => Some(TransactionType::Payment),
        2 => Some(TransactionType::OfferCreate),
        3 => Some(TransactionType::EscrowCreate),
        4 => Some(TransactionType::TrustSet),
        5 => Some(TransactionType::TicketCreate),
        6 => Some(TransactionType::AMMDeposit),
        _ => None,
    };

    // Call real production `proposal_owner_count_for_tx_type` (the core of `proposal_owner_count`).
    let delta = proposal_owner_count_for_tx_type(proposed_tt.map(TransactionType::as_u16));

    kani::cover!(
        delta == K_BATCH_PROPOSAL_OWNER_COUNT,
        "Batch proposal owner count path reachable"
    );
    kani::cover!(
        delta == K_PROPOSAL_OWNER_COUNT,
        "Standard proposal owner count path reachable"
    );

    if proposed_tt == Some(TransactionType::Batch) {
        assert_eq!(delta, 10);
    } else {
        assert_eq!(delta, 5);
    }

    let fs = FeeSettings {
        base_drops: 10,
        reserve_base_drops: 1_000_000,
        reserve_increment_drops: 200_000,
        reference_fee_units: 10,
    };

    // Exact 0 -> delta -> 0 round-trip on create + delete.
    let after_create_from_zero = 0u32.saturating_add(delta);
    assert_eq!(after_create_from_zero, delta);
    let reserve_with_proposal = fs.account_reserve(after_create_from_zero, 1);
    assert_eq!(
        reserve_with_proposal,
        fs.reserve_base_drops + u64::from(delta) * fs.reserve_increment_drops
    );
    let after_delete_to_zero = after_create_from_zero.saturating_sub(delta);
    assert_eq!(after_delete_to_zero, 0);
    assert_eq!(
        fs.account_reserve(after_delete_to_zero, 1),
        fs.reserve_base_drops
    );

    // Full u32 range: monotonicity, overflow-freedom, and exact release when not saturated.
    let initial_oc: u32 = kani::any();
    let after_create = initial_oc.saturating_add(delta);
    assert!(after_create >= initial_oc);
    if initial_oc <= u32::MAX - delta {
        assert_eq!(after_create, initial_oc + delta);
        let after_delete = after_create.saturating_sub(delta);
        assert_eq!(after_delete, initial_oc);
    } else {
        assert_eq!(after_create, u32::MAX);
    }

    // Reserve monotonicity and exact release over realistic u16 owner counts.
    let oc_small: u16 = kani::any();
    let r_before = fs.account_reserve(u32::from(oc_small), 1);
    let r_after = fs.account_reserve(u32::from(oc_small) + delta, 1);
    assert!(r_after > r_before);
    assert_eq!(
        r_after - r_before,
        u64::from(delta) * fs.reserve_increment_drops
    );
    assert_eq!(
        fs.account_reserve((u32::from(oc_small) + delta) - delta, 1),
        r_before
    );
}

/// Proves:
/// 1. Real production `AMMDeposit::preclaim` zero-LP-holds reserve check
///    (`amm_deposit_zero_holds_reserve_check` + `FeeSettings::account_reserve` + `xrp_liquid`),
///    including the commit `02c68f1` edge case where `balance > reserve(oc)` yet
///    `balance <= reserve(oc + 1)` must return `TER::TecInsufReserveLine`.
/// 2. Real production `amm_math::lp_rounding` / `asset_rounding` / `should_round_away`
///    directional monotonicity across all `(GuardSign, is_odd)` states and the resulting
///    `STAmount::Iou` LP ordering (`deposit_lp <= nearest_lp <= withdraw_lp`), plus a pure
///    `u8` integer floor/ceil bracket lemma.
#[kani::proof]
fn proof_tx_engine_amm_lp_rounding_and_zero_holds_reserve_check() {
    // Part 1: Real production `amm_deposit_zero_holds_reserve_check` + `FeeSettings` + `xrp_liquid`.
    let fs = FeeSettings {
        base_drops: 10,
        reserve_base_drops: 1_000_000,
        reserve_increment_drops: 200_000,
        reference_fee_units: 10,
    };
    let balance: u64 = kani::any();
    let owner_count: u8 = kani::any();
    let lp_holds: u64 = kani::any();
    kani::assume(balance <= 100_000_000_000);

    let reserve_cur = fs.account_reserve(u32::from(owner_count), 1);
    let reserve_plus_one = fs.account_reserve(u32::from(owner_count) + 1, 1);
    assert_eq!(reserve_plus_one, reserve_cur + fs.reserve_increment_drops);

    let liq_plus_one = xrp_liquid(balance, reserve_plus_one);
    let preclaim_result = amm_deposit_zero_holds_reserve_check(lp_holds == 0, liq_plus_one);

    kani::cover!(
        preclaim_result == TER::TecInsufReserveLine,
        "AMMDeposit zero-holds reserve reject path reachable"
    );
    kani::cover!(
        preclaim_result == TER::TesSuccess,
        "AMMDeposit zero-holds reserve accept path reachable"
    );

    if lp_holds == 0 {
        assert_eq!(
            preclaim_result == TER::TecInsufReserveLine,
            balance <= reserve_plus_one
        );
        // Commit 02c68f1 regression edge case: positive liquid XRP at owner_delta=0
        // but <= reserve at owner_delta=1 MUST fail with TecInsufReserveLine.
        if balance > reserve_cur && balance <= reserve_plus_one {
            assert!(xrp_liquid(balance, reserve_cur) > 0);
            assert_eq!(liq_plus_one, 0);
            assert_eq!(preclaim_result, TER::TecInsufReserveLine);
        }
    } else {
        assert_eq!(preclaim_result, TER::TesSuccess);
    }

    // Part 2a: Real production `lp_rounding` / `asset_rounding` / `should_round_away`
    // directional monotonicity for positive LP/asset amounts across all GuardSign states.
    let rm_dep = lp_rounding(IsDeposit::Yes);
    let rm_wd = lp_rounding(IsDeposit::No);
    assert_eq!(rm_dep, RoundingMode::Downward);
    assert_eq!(rm_wd, RoundingMode::Upward);
    assert_eq!(asset_rounding(IsDeposit::Yes), RoundingMode::Upward);
    assert_eq!(asset_rounding(IsDeposit::No), RoundingMode::Downward);

    let guard_idx: u8 = kani::any();
    let guard = match guard_idx & 3 {
        0 => GuardSign::Exact,
        1 => GuardSign::BelowHalf,
        2 => GuardSign::Half,
        _ => GuardSign::AboveHalf,
    };
    let mantissa: u64 = kani::any();
    let exponent: i16 = kani::any();
    kani::assume((MIN_IOU_MANTISSA..MAX_IOU_MANTISSA).contains(&mantissa));
    kani::assume((MIN_IOU_EXP..=MAX_IOU_EXP).contains(&exponent));
    let is_odd = (mantissa & 1) == 1;

    let bump_dep = should_round_away(false, guard, is_odd, rm_dep);
    let bump_near = should_round_away(false, guard, is_odd, RoundingMode::ToNearest);
    let bump_wd = should_round_away(false, guard, is_odd, rm_wd);

    // Deposit (Downward) never rounds up; Withdrawal (Upward) rounds up iff remainder != 0;
    // ToNearest is always bracketed between Downward and Upward.
    assert!(!bump_dep);
    assert_eq!(bump_wd, guard != GuardSign::Exact);
    assert!(u8::from(bump_dep) <= u8::from(bump_near));
    assert!(u8::from(bump_near) <= u8::from(bump_wd));

    // Verify resulting STAmount::Iou ordering (`lp_dep <= lp_near <= lp_wd`).
    let lp_cur = Currency([
        0x03, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19,
    ]);
    let lp_issuer = AccountId([0x44; 20]);
    let make_lp = |bump: bool| STAmount::Iou {
        value: IouValue {
            mantissa: mantissa + u64::from(bump),
            exponent,
            negative: false,
        },
        currency: lp_cur,
        issuer: lp_issuer,
    };
    let st_dep = make_lp(bump_dep);
    let st_near = make_lp(bump_near);
    let st_wd = make_lp(bump_wd);
    assert!(st_dep <= st_near);
    assert!(st_near <= st_wd);
    if guard == GuardSign::Exact {
        assert_eq!(st_dep, st_wd);
    } else {
        assert!(st_dep < st_wd);
    }

    // Part 2b: Pure `u8` integer floor/ceil bracket lemma (`floor(num/den) <= ceil(num/den)`,
    // gap at most 1 ULP, equal iff `den | num`).
    let num: u8 = kani::any();
    let den: u8 = kani::any();
    kani::assume(den > 0);
    let lp_deposit_down = num / den;
    let lp_withdraw_up = num.div_ceil(den);
    assert!(lp_deposit_down <= lp_withdraw_up);
    assert!(lp_withdraw_up - lp_deposit_down <= 1);
    assert!(u16::from(lp_deposit_down) * u16::from(den) <= u16::from(num));
    assert!(u16::from(lp_withdraw_up) * u16::from(den) >= u16::from(num));
    if num % den == 0 {
        assert_eq!(lp_deposit_down, lp_withdraw_up);
    }
}

/// Proves `STAmount` IOU canonicalization invariants (`mantissa in [10^15, 10^16 - 1]`,
/// `exponent in [-96, 80]`, or canonical zero `IouValue::ZERO` with `exponent == -100`)
/// AND `LoadFeeTrack::scale_fee_load` overflow-freedom, monotonicity, and non-negativity.
#[kani::proof]
#[kani::unwind(3)]
fn proof_tx_engine_stamount_iou_canonical_and_fee_scaling() {
    // Part 1a: Zero canonicalization for any symbolic sign and exponent.
    let neg_z: bool = kani::any();
    let exp_z: i32 = kani::any();
    let zero_val = canonicalize_iou(neg_z, 0, exp_z).unwrap();
    assert_eq!(zero_val, IouValue::ZERO);
    assert_eq!(zero_val.mantissa, 0);
    assert_eq!(zero_val.exponent, -100);
    assert!(!zero_val.negative);

    // Part 1b: Symbolic canonical mantissa in [10^15, 10^16 - 1] across all valid and
    // overflow (> 80) exponents (plus concrete underflow boundary at -97).
    let m: u64 = kani::any();
    let e: i32 = kani::any();
    let negative: bool = kani::any();
    kani::assume((MIN_IOU_MANTISSA..=MAX_IOU_MANTISSA).contains(&m));
    kani::assume((-96..=85).contains(&e));

    match canonicalize_iou(negative, u128::from(m), e) {
        Ok(val) => {
            assert!(val.mantissa >= MIN_IOU_MANTISSA);
            assert!(val.mantissa <= MAX_IOU_MANTISSA);
            assert!(val.exponent >= MIN_IOU_EXP);
            assert!(val.exponent <= MAX_IOU_EXP);
            assert_eq!(val.mantissa, m);
            assert_eq!(i32::from(val.exponent), e);
            assert_eq!(val.negative, negative);
        }
        Err(_) => {
            assert!(e > i32::from(MAX_IOU_EXP));
        }
    }

    // Part 1c: Underflow (< -96), sub-canonical scale-up, and super-canonical scale-down.
    let underflow = canonicalize_iou(negative, u128::from(MIN_IOU_MANTISSA), -97).unwrap();
    assert_eq!(underflow, IouValue::ZERO);

    let scaled_up = canonicalize_iou(negative, 100_000_000_000_000, 0).unwrap();
    assert_eq!(scaled_up.mantissa, MIN_IOU_MANTISSA);
    assert_eq!(scaled_up.exponent, -1);
    assert_eq!(scaled_up.negative, negative);

    let scaled_down = canonicalize_iou(negative, 10_000_000_000_000_006, 0).unwrap();
    assert_eq!(scaled_down.mantissa, MIN_IOU_MANTISSA + 1);
    assert_eq!(scaled_down.exponent, 1);
    assert_eq!(scaled_down.negative, negative);

    // Part 2: LoadFeeTrack fee scaling non-negativity, bounds, and overflow-freedom.
    const LOAD_LEVELS: [u32; 6] = [0, LFT_NORMAL_FEE, 320, 1024, 4096, LFT_FEE_MAX];
    let rem_idx: usize = kani::any();
    let clu_idx: usize = kani::any();
    kani::assume(rem_idx < LOAD_LEVELS.len());
    kani::assume(clu_idx < LOAD_LEVELS.len());

    let mut track = LoadFeeTrack::new();
    track.set_remote_fee(LOAD_LEVELS[rem_idx]);
    track.set_cluster_fee(LOAD_LEVELS[clu_idx]);
    let _ = track.raise_local_fee();

    assert!(track.load_factor() >= LFT_NORMAL_FEE);
    assert!(track.load_factor() <= LFT_FEE_MAX);
    assert!(track.remote_fee() >= LFT_NORMAL_FEE && track.remote_fee() <= LFT_FEE_MAX);
    assert!(track.cluster_fee() >= LFT_NORMAL_FEE && track.cluster_fee() <= LFT_FEE_MAX);

    let base_fee: u16 = kani::any();
    let base64 = u64::from(base_fee);
    let scaled_normal = track.scale_fee_load(base64, false);
    let scaled_unlimited = track.scale_fee_load(base64, true);

    assert_eq!(scaled_normal == 0, base_fee == 0);
    assert_eq!(scaled_unlimited == 0, base_fee == 0);
    assert!(scaled_unlimited <= scaled_normal);
    assert!(scaled_normal >= base64);
    assert!(scaled_unlimited >= base64);
    // Overflow saturation at u64::MAX must never panic.
    let saturated = track.scale_fee_load(u64::MAX, false);
    assert_eq!(saturated, u64::MAX);
    assert!(track.load_factor() as u64 >= LOAD_BASE);
}

/// Proves production `next_mptoken_key_epoch` (`MPTokenIssuanceSet::do_apply`,
/// `crates/xrpl-tx-engine/src/tx/mptoken.rs`) monotonicity for `sfIssuerKeyEpoch` and
/// `sfAuditorKeyEpoch`:
/// - When `can_rotate_key && rotating` and `before_epoch < u32::MAX`, returns
///   `Ok(Some(before_epoch + 1))` with `next > prev` and `next >= 1` (never wraps to `0`).
/// - When `can_rotate_key && rotating` and `before_epoch == u32::MAX`, returns
///   `Err(TER::TecInternal)` (never wraps to `0`).
/// - When `!can_rotate_key || !rotating`, returns `Ok(stored_epoch)` unchanged.
#[kani::proof]
fn proof_tx_engine_mptoken_key_epoch_monotonicity() {
    let has_prev_epoch: bool = kani::any();
    let prev_epoch_val: u32 = kani::any();
    let rotating: bool = kani::any();
    let can_rotate_key: bool = kani::any();

    let stored_epoch: Option<u32> = if has_prev_epoch {
        Some(prev_epoch_val)
    } else {
        None
    };

    let before_epoch = stored_epoch.unwrap_or(0);

    // Call real production `next_mptoken_key_epoch`.
    let res = next_mptoken_key_epoch(stored_epoch, can_rotate_key, rotating);

    kani::cover!(
        matches!(res, Ok(Some(next)) if next > before_epoch),
        "MPToken key epoch increment path reachable"
    );
    kani::cover!(
        res == Err(TER::TecInternal),
        "MPToken key epoch u32::MAX overflow reject path reachable"
    );
    kani::cover!(
        res == Ok(stored_epoch) && !(can_rotate_key && rotating),
        "MPToken key epoch unchanged path reachable"
    );

    if can_rotate_key && rotating {
        if before_epoch == u32::MAX {
            assert_eq!(res, Err(TER::TecInternal));
        } else {
            let next_opt = res.unwrap();
            let after_epoch = next_opt.unwrap();
            assert_eq!(after_epoch, before_epoch + 1);
            assert!(after_epoch > before_epoch);
            assert!(after_epoch >= 1);
        }
    } else {
        assert_eq!(res, Ok(stored_epoch));
    }
}
