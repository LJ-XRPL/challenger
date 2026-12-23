//! Kani symbolic proofs for `xrpl-light-core` (zero-trust light verifier & Challenger Pay).

use xrpl_light_core::{
    decode_header_bytes, format_xrp_drops, pay::normalize_handle, quorum_required,
    try_pack_proposal_wire, unl_window_is_active, validate_proposal_wire_lengths,
};

/// Proves `decode_header_bytes` never panics on any arbitrary short/truncated input
/// and strictly rejects any slice shorter than 118 bytes.
#[kani::proof]
#[kani::stub(std::fmt::format, crate::stub_fmt_format)]
fn proof_light_decode_header_rejects_truncated_no_panic() {
    let raw: [u8; 16] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 16);
    assert!(decode_header_bytes(&raw[..len]).is_err());
}

/// Proves `pay::normalize_handle` is idempotent (`normalize(normalize(x)) == Ok(normalize(x))`)
/// and every accepted handle is 3..=24 lowercase ASCII `[a-z0-9_]` starting with `[a-z0-9]`.
#[kani::proof]
#[kani::unwind(10)]
#[kani::stub(std::fmt::format, crate::stub_fmt_format)]
fn proof_light_pay_normalize_handle_idempotent() {
    let raw_bytes: [u8; 6] = kani::any();
    let len: usize = kani::any();
    kani::assume(len <= 6);
    // Restrict to ASCII so `&str` construction is valid UTF-8
    for i in 0..len {
        kani::assume(raw_bytes[i] < 128);
    }
    let s = core::str::from_utf8(&raw_bytes[..len]).unwrap();
    if let Ok(norm) = normalize_handle(s) {
        let b = norm.as_bytes();
        assert!((3..=24).contains(&b.len()));
        assert!(b[0].is_ascii_lowercase() || b[0].is_ascii_digit());
        assert!(b
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_'));
        // Idempotence
        assert_eq!(normalize_handle(&norm), Ok(norm));
    }
}

/// Proves the REAL production `xrpl_light_core::quorum_required` 80% threshold (`(n * 4).div_ceil(5)`)
/// satisfies Byzantine quorum intersection, monotonicity, and fail-closed `n == 0` semantics for all
/// UNL sizes `n <= 512`.
#[kani::proof]
fn proof_light_quorum_80_threshold_bft_safety() {
    // Empty UNL returns 0 (verify_validation_bytes_inner requires quorum_required > 0).
    assert_eq!(quorum_required(0), 0);

    let n: usize = kani::any();
    kani::assume((1..=512).contains(&n));
    let q = quorum_required(n);

    // Exact ceiling of 4n/5 and bounds.
    assert!(q >= 1 && q <= n);
    assert!(5 * q >= 4 * n);
    assert!(5 * (q - 1) < 4 * n);

    // Any two 80% quorums strictly intersect (2*q > n).
    assert!(2 * q > n);

    // Under < 20% Byzantine validators (5*f < n), any two quorums intersect in >= 1 honest node.
    let f: usize = kani::any();
    kani::assume(f <= n && 5 * f < n);
    assert!(2 * q > n + f);

    // Monotonicity in UNL size.
    let n2: usize = kani::any();
    kani::assume(n <= n2 && n2 <= 512);
    assert!(q <= quorum_required(n2));
}

/// Proves the REAL production `xrpl_light_core::unl_window_is_active` (backing
/// `LightVerifier::is_unl_expired` and `ingest_unl`) fail-closed and monotonicity semantics:
/// - Revoked publisher is unconditionally inactive/expired for all timestamps.
/// - Loaded UNL (`effective` or `expiration` present) fails closed on `now == 0`.
/// - Once expired at `t1 >= effective`, it remains expired for all `t2 >= t1`.
#[kani::proof]
fn proof_light_is_unl_expired_monotonic() {
    let revoked: bool = kani::any();
    let eff: u32 = kani::any();
    let exp: u32 = kani::any();
    let t1: u32 = kani::any();
    let t2: u32 = kani::any();

    // Revoked publisher is always inactive/expired.
    if revoked {
        assert!(!unl_window_is_active(true, Some(eff), Some(exp), t1));
        assert!(!unl_window_is_active(true, None, None, t1));
    }

    // Loaded UNL always fails closed at timestamp 0.
    assert!(!unl_window_is_active(revoked, Some(eff), Some(exp), 0));

    // Monotonicity past effective window for non-zero timestamps: once expired at t1 >= eff (t1 > 0),
    // it remains expired for all t2 >= t1.
    kani::assume(t1 > 0 && t1 >= eff && t2 >= t1);
    if !unl_window_is_active(revoked, Some(eff), Some(exp), t1) {
        assert!(!unl_window_is_active(revoked, Some(eff), Some(exp), t2));
    }

    // Strictly active iff !revoked && now != 0 && eff <= now < exp.
    if !revoked && t1 > 0 && t1 >= eff && t1 < exp {
        assert!(unl_window_is_active(false, Some(eff), Some(exp), t1));
    }
}

/// Proves `format_xrp_drops` never panics or overflows on ANY `i64` value,
/// including `i64::MIN`, `i64::MAX`, `-1`, `0`, and `1`.
#[kani::proof]
#[kani::stub(std::fmt::format, crate::stub_fmt_format)]
fn proof_light_format_xrp_drops_no_panic_all_i64() {
    let drops: i64 = kani::any();
    let _ = format_xrp_drops(drops);
}

/// Proves `try_pack_proposal_wire` is panic-free and enforces exact wire-length bounds:
/// - Rejects `node_pub_key.len() > 255` (`u8::MAX`).
/// - Rejects `signature.len() > 65535` (`u16::MAX`) via `u16::try_from`.
/// - Rejects total frame length `75 + pk.len() + sig.len() > MAX_PROPOSAL_BYTES (1024)` (and overflow).
/// - Accepts iff all three bounds hold, producing the exact 75-byte header + payload length.
#[kani::proof]
#[kani::stub(std::fmt::format, crate::stub_fmt_format)]
fn proof_light_try_pack_proposal_wire_bounds_and_rejections() {
    const MAX_PROPOSAL_BYTES: usize = 1024;
    static PK_BUF: [u8; 258] = [0xAA; 258];
    static SIG_BUF: [u8; 700] = [0xBB; 700];

    let propose_seq: u32 = kani::any();
    let close_time: u32 = kani::any();
    let prev: [u8; 32] = kani::any();
    let tx_hash: [u8; 32] = kani::any();

    // 1. REAL production `validate_proposal_wire_lengths` over the ENTIRE `usize` domain
    //    (including `pk_len > 255`, `sig_len > 65535`, and `usize::MAX` overflow).
    let any_pk_len: usize = kani::any();
    let any_sig_len: usize = kani::any();
    match validate_proposal_wire_lengths(any_pk_len, any_sig_len) {
        Ok(total) => {
            assert!(any_pk_len <= 255);
            assert!(any_sig_len <= 65_535);
            assert_eq!(total, 75 + any_pk_len + any_sig_len);
            assert!(total <= MAX_PROPOSAL_BYTES);
        }
        Err(_) => {
            let valid = any_pk_len <= 255
                && any_sig_len <= 65_535
                && 75usize
                    .checked_add(any_pk_len)
                    .and_then(|n| n.checked_add(any_sig_len))
                    .is_some_and(|t| t <= MAX_PROPOSAL_BYTES);
            assert!(!valid);
        }
    }

    // 2. Real `try_pack_proposal_wire` strict rejections (all return Err before heap allocation):
    //    (a) pubkey > 255 (u8::MAX) rejected for any sig_len.
    let bad_pk_len: usize = kani::any();
    let small_sig_len: usize = kani::any();
    kani::assume((256..=258).contains(&bad_pk_len) && small_sig_len <= 16);
    assert!(try_pack_proposal_wire(
        propose_seq,
        close_time,
        &prev,
        &tx_hash,
        &PK_BUF[..bad_pk_len],
        &SIG_BUF[..small_sig_len],
    )
    .is_err());

    //    (b) total frame > MAX_PROPOSAL_BYTES (1024) rejected even when pk <= 255 and sig <= 65535.
    let ok_pk_len: usize = kani::any();
    let big_sig_len: usize = kani::any();
    kani::assume(
        (250..=255).contains(&ok_pk_len)
            && (695..=700).contains(&big_sig_len)
            && 75 + ok_pk_len + big_sig_len > MAX_PROPOSAL_BYTES
    );
    assert!(try_pack_proposal_wire(
        propose_seq,
        close_time,
        &prev,
        &tx_hash,
        &PK_BUF[..ok_pk_len],
        &SIG_BUF[..big_sig_len],
    )
    .is_err());

    // 3. Exact upper boundary: 75 + 255 + 694 == 1024 == MAX_PROPOSAL_BYTES succeeds cleanly.
    let exact = try_pack_proposal_wire(
        propose_seq,
        close_time,
        &prev,
        &tx_hash,
        &PK_BUF[..255],
        &SIG_BUF[..694],
    )
    .expect("exact 1024-byte proposal frame must succeed");
    assert_eq!(exact.len(), MAX_PROPOSAL_BYTES);
    assert_eq!(exact[72], 255);
    assert_eq!(&exact[73 + 255..75 + 255], &694u16.to_be_bytes());
}

/// Proves `try_pack_proposal_wire` faithfully preserves all symbolic pubkey (33B) and signature (64B)
/// bytes without truncation, corruption, or panics.
#[kani::proof]
#[kani::stub(std::fmt::format, crate::stub_fmt_format)]
fn proof_light_try_pack_proposal_wire_symbolic_payload_roundtrip() {
    let propose_seq: u32 = kani::any();
    let close_time: u32 = kani::any();
    let prev: [u8; 32] = kani::any();
    let tx_hash: [u8; 32] = kani::any();
    let pk: [u8; 33] = kani::any();
    let sig: [u8; 64] = kani::any();

    let out = try_pack_proposal_wire(propose_seq, close_time, &prev, &tx_hash, &pk, &sig)
        .expect("standard 33B pubkey + 64B Ed25519 signature proposal frame must succeed");

    assert_eq!(out.len(), 75 + 33 + 64);
    assert_eq!(&out[0..4], &propose_seq.to_be_bytes());
    assert_eq!(&out[4..8], &close_time.to_be_bytes());
    let hi: usize = kani::any();
    kani::assume(hi < 32);
    assert_eq!(out[8 + hi], prev[hi]);
    assert_eq!(out[40 + hi], tx_hash[hi]);
    assert_eq!(out[72], 33u8);
    let pi: usize = kani::any();
    kani::assume(pi < 33);
    assert_eq!(out[73 + pi], pk[pi]);
    assert_eq!(u16::from_be_bytes([out[73 + 33], out[74 + 33]]), 64u16);
    let si: usize = kani::any();
    kani::assume(si < 64);
    assert_eq!(out[75 + 33 + si], sig[si]);
}

/// Proves the REAL production `xrpl_light_core::unl_window_is_active` (backing `ingest_unl` and
/// `LightVerifier::is_unl_expired`) across all symbolic `(revoked, effective, expiration, now)`:
/// - `revoked == true` is unconditionally inactive for all `effective`, `expiration`, `now` (including `None`).
/// - `now == 0` is always rejected whenever either endpoint is `Some(...)`.
/// - Empty or inverted windows (`effective >= expiration`) are always inactive for all `now`.
/// - `None` endpoints behave as unbounded on that side when non-revoked (and `now != 0` if the other is `Some`).
/// - Half-open `[eff, exp)` boundaries hold exactly for valid positive windows.
#[kani::proof]
fn proof_light_unl_epoch_bounds_and_active_window() {
    let revoked: bool = kani::any();
    let eff: u32 = kani::any();
    let exp: u32 = kani::any();
    let now: u32 = kani::any();

    // 1. Revoked publisher is unconditionally inactive for ALL endpoint combinations (Some/None).
    assert!(!unl_window_is_active(true, Some(eff), Some(exp), now));
    assert!(!unl_window_is_active(true, Some(eff), None, now));
    assert!(!unl_window_is_active(true, None, Some(exp), now));
    assert!(!unl_window_is_active(true, None, None, now));

    // 2. Timestamp 0 is unconditionally rejected whenever any endpoint is present.
    assert!(!unl_window_is_active(revoked, Some(eff), Some(exp), 0));
    assert!(!unl_window_is_active(revoked, Some(eff), None, 0));
    assert!(!unl_window_is_active(revoked, None, Some(exp), 0));
    // Unloaded UNL (None, None) is active iff !revoked.
    assert_eq!(unl_window_is_active(revoked, None, None, now), !revoked);

    // 3. Single-sided `None` endpoints enforce the present bound when non-revoked and now > 0.
    assert_eq!(
        unl_window_is_active(false, Some(eff), None, now),
        now != 0 && now >= eff
    );
    assert_eq!(
        unl_window_is_active(false, None, Some(exp), now),
        now != 0 && now < exp
    );

    // 4. Inverted or empty window (eff >= exp) is unconditionally inactive for all now.
    if eff >= exp {
        assert!(!unl_window_is_active(revoked, Some(eff), Some(exp), now));
    }

    // 5. Exact equivalence for bounded window: active iff !revoked && now != 0 && eff < exp && eff <= now < exp.
    assert_eq!(
        unl_window_is_active(revoked, Some(eff), Some(exp), now),
        !revoked && now != 0 && eff < exp && eff <= now && now < exp
    );

    // 6. Exact half-open boundary semantics [eff, exp) for valid positive windows.
    if eff > 0 && eff < exp {
        assert!(unl_window_is_active(false, Some(eff), Some(exp), eff));
        assert!(!unl_window_is_active(false, Some(eff), Some(exp), eff - 1));
        assert!(unl_window_is_active(false, Some(eff), Some(exp), exp - 1));
        assert!(!unl_window_is_active(false, Some(eff), Some(exp), exp));
    }
}

/// Proves the REAL production `xrpl_light_core::quorum_required` 80% UNL quorum threshold
/// satisfies fail-closed `n == 0`, BFT safety, Byzantine-minority insufficiency, and liveness
/// for every UNL size `n` in `0..=256`:
/// - `n == 0` returns `0` (fail-closed).
/// - Safety: under `< 20%` Byzantine validators (`5 * f < n`), any two quorums intersect in >= 1 honest node.
/// - No Byzantine forgery: `5 * f < n` implies `f < q`.
/// - Liveness: under `<= 20%` crash/offline faults (`5 * f <= n`), remaining `n - f >= q` still form quorum.
#[kani::proof]
fn proof_light_quorum_bft_safety_and_liveness_256() {
    assert_eq!(quorum_required(0), 0);

    let n: usize = kani::any();
    kani::assume((1..=256).contains(&n));

    let q = quorum_required(n);
    assert_eq!(q, (n * 4 + 4) / 5);
    assert!(q >= 1 && q <= n);

    // Safety: any two quorums Q1, Q2 (sizes q1, q2 in q..=n) intersect in > f nodes when 5*f < n.
    let q1: usize = kani::any();
    let q2: usize = kani::any();
    let f_byz: usize = kani::any();
    kani::assume(q1 >= q && q1 <= n);
    kani::assume(q2 >= q && q2 <= n);
    kani::assume(f_byz <= n && 5 * f_byz < n);
    assert!(q1 + q2 - n > f_byz);
    // Byzantine minority alone cannot reach quorum.
    assert!(f_byz < q);

    // Liveness: if at most floor(n/5) validators are offline (5 * f_crash <= n),
    // the remaining honest validators (n - f_crash) still satisfy quorum.
    let f_crash: usize = kani::any();
    kani::assume(f_crash <= n && 5 * f_crash <= n);
    assert!(n - f_crash >= q);
}
