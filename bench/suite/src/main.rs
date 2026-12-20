//! Reproducible, differentiated full-suite benchmark runner for Challenger (`xrpl-rs`).
//!
//! Measures hot-path performance across cryptography, canonical binary codec, 16-way SHAMap
//! Merkle trees & proofs, transaction engine (signed Payments + CLOB DEX crossing), and
//! Bonneville flat-state storage. Outputs both a terminal summary table and JSON.

use std::hint::black_box;
use std::path::PathBuf;
use std::time::Instant;

use rayon::prelude::*;
use serde::Serialize;
use xrpl_bonneville::{FlatState, FlatStateConfig, SyncMode};
use xrpl_codec::{
    deserialize, field::sf, serialize, serialize_for_signing, sign_transaction,
    verify_transaction_signature, Currency, STAmount, STObject, TransactionType,
};
use xrpl_crypto::{
    decode_base58_token, encode_base58_token, sha512_half, AccountId, KeyType, Seed, TokenType,
};
use xrpl_shamap::{verify_proof, LedgerHeader, SHAMap, SHAMapKind};
use xrpl_tx_engine::{
    ApplyFlags, FeeSettings, Keylet, OpenView, ReadView, Rules, TransactionEngine,
};

#[derive(Debug, Serialize)]
struct BenchRow {
    category: &'static str,
    name: String,
    iterations: usize,
    elapsed_ms: f64,
    ops_per_sec: f64,
    avg_us: f64,
    p50_us: Option<f64>,
    p99_us: Option<f64>,
    notes: String,
}

#[derive(Debug, Serialize)]
struct SuiteReport {
    threads: usize,
    results: Vec<BenchRow>,
}

fn push_row(
    out: &mut Vec<BenchRow>,
    category: &'static str,
    name: impl Into<String>,
    iterations: usize,
    elapsed_s: f64,
    mut samples_us: Option<Vec<f64>>,
    notes: impl Into<String>,
) {
    let ops_per_sec = if elapsed_s > 0.0 {
        (iterations as f64) / elapsed_s
    } else {
        0.0
    };
    let avg_us = if iterations > 0 {
        (elapsed_s * 1_000_000.0) / (iterations as f64)
    } else {
        0.0
    };
    let (p50_us, p99_us) = match samples_us.as_mut() {
        Some(v) if !v.is_empty() => {
            v.sort_by(|a, b| a.total_cmp(b));
            let p50 = v[v.len() / 2];
            let p99 = v[(v.len() * 99) / 100];
            (Some(p50), Some(p99))
        }
        _ => (None, None),
    };
    let row = BenchRow {
        category,
        name: name.into(),
        iterations,
        elapsed_ms: elapsed_s * 1_000.0,
        ops_per_sec,
        avg_us,
        p50_us,
        p99_us,
        notes: notes.into(),
    };
    println!(
        "{:<12} | {:<40} | {:>12.0} ops/s | {:>9.2} us/op | {}",
        row.category, row.name, row.ops_per_sec, row.avg_us, row.notes
    );
    out.push(row);
}

fn bench_crypto(out: &mut Vec<BenchRow>) {
    // 1. SHA-512Half across payload sizes
    for &(label, size, iters) in &[
        ("SHA-512Half (64 B)", 64usize, 500_000usize),
        ("SHA-512Half (512 B)", 512, 200_000),
        ("SHA-512Half (4 KiB)", 4096, 50_000),
    ] {
        let buf = vec![0xA5u8; size];
        let t0 = Instant::now();
        let mut acc = 0u8;
        for _ in 0..iters {
            let h = sha512_half(black_box(&buf));
            acc ^= h[0];
        }
        black_box(acc);
        push_row(
            out,
            "crypto",
            label,
            iters,
            t0.elapsed().as_secs_f64(),
            None,
            format!("{size} B payload, 1 thread"),
        );
    }

    // 2. Ed25519 sign & verify (1T + parallel)
    let ed_seed = Seed::from_passphrase("challenger-bench-ed25519");
    let ed_sk = ed_seed.derive_secret_key(KeyType::Ed25519).unwrap();
    let ed_pk = ed_sk.derive_public_key(KeyType::Ed25519).unwrap();
    let msg = [0x42u8; 256];
    let ed_sig = ed_sk.sign(&ed_pk, &msg).unwrap();
    assert!(ed_pk.verify(&msg, ed_sig.as_bytes()));

    let iters = 10_000usize;
    let t0 = Instant::now();
    for _ in 0..iters {
        black_box(ed_sk.sign(black_box(&ed_pk), black_box(&msg)).unwrap());
    }
    push_row(out, "crypto", "Ed25519 sign (1T)", iters, t0.elapsed().as_secs_f64(), None, "256 B message");

    let t0 = Instant::now();
    for _ in 0..iters {
        assert!(black_box(ed_pk.verify(black_box(&msg), black_box(ed_sig.as_bytes()))));
    }
    push_row(out, "crypto", "Ed25519 verify (1T)", iters, t0.elapsed().as_secs_f64(), None, "256 B message");

    let par_iters = 40_000usize;
    let t0 = Instant::now();
    let ok_count: usize = (0..par_iters)
        .into_par_iter()
        .filter(|_| ed_pk.verify(&msg, ed_sig.as_bytes()))
        .count();
    assert_eq!(ok_count, par_iters);
    push_row(
        out,
        "crypto",
        "Ed25519 verify (parallel)",
        par_iters,
        t0.elapsed().as_secs_f64(),
        None,
        format!("{} threads", rayon::current_num_threads()),
    );

    // 3. secp256k1 sign & verify (1T + parallel)
    let secp_seed = Seed::from_passphrase("challenger-bench-secp256k1");
    let secp_sk = secp_seed.derive_secret_key(KeyType::Secp256k1).unwrap();
    let secp_pk = secp_sk.derive_public_key(KeyType::Secp256k1).unwrap();
    let secp_sig = secp_sk.sign(&secp_pk, &msg).unwrap();
    assert!(secp_pk.verify(&msg, secp_sig.as_bytes()));

    let secp_iters = 5_000usize;
    let t0 = Instant::now();
    for _ in 0..secp_iters {
        black_box(secp_sk.sign(black_box(&secp_pk), black_box(&msg)).unwrap());
    }
    push_row(out, "crypto", "secp256k1 ECDSA sign (1T)", secp_iters, t0.elapsed().as_secs_f64(), None, "RFC 6979, 256 B msg");

    let t0 = Instant::now();
    for _ in 0..secp_iters {
        assert!(black_box(secp_pk.verify(black_box(&msg), black_box(secp_sig.as_bytes()))));
    }
    push_row(out, "crypto", "secp256k1 ECDSA verify (1T)", secp_iters, t0.elapsed().as_secs_f64(), None, "256 B msg");

    let secp_par = 20_000usize;
    let t0 = Instant::now();
    let ok_count: usize = (0..secp_par)
        .into_par_iter()
        .filter(|_| secp_pk.verify(&msg, secp_sig.as_bytes()))
        .count();
    assert_eq!(ok_count, secp_par);
    push_row(
        out,
        "crypto",
        "secp256k1 ECDSA verify (parallel)",
        secp_par,
        t0.elapsed().as_secs_f64(),
        None,
        format!("{} threads", rayon::current_num_threads()),
    );

    // 4. Base58Check account encode & decode
    let acct = AccountId::from_public_key(ed_pk.as_bytes());
    let encoded = encode_base58_token(TokenType::AccountId, acct.as_bytes()).unwrap();
    let b58_iters = 200_000usize;
    let t0 = Instant::now();
    for _ in 0..b58_iters {
        black_box(encode_base58_token(TokenType::AccountId, black_box(acct.as_bytes())).unwrap());
    }
    push_row(out, "crypto", "Base58Check AccountId encode", b58_iters, t0.elapsed().as_secs_f64(), None, "20 B -> classic r-addr");

    let t0 = Instant::now();
    for _ in 0..b58_iters {
        black_box(decode_base58_token(black_box(&encoded), TokenType::AccountId).unwrap());
    }
    push_row(out, "crypto", "Base58Check AccountId decode", b58_iters, t0.elapsed().as_secs_f64(), None, "classic r-addr -> 20 B");
}

fn build_signed_payment(
    sender_acct: AccountId,
    dest_acct: AccountId,
    seq: u32,
    amount_drops: u64,
    sk: &xrpl_crypto::SecretKey,
    pk: &xrpl_crypto::PublicKey,
) -> STObject {
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
        .unwrap();
    tx.set_u32(sf::FLAGS, 0x8000_0000).unwrap();
    tx.set_u32(sf::SEQUENCE, seq).unwrap();
    tx.set_account(sf::ACCOUNT, sender_acct).unwrap();
    tx.set_account(sf::DESTINATION, dest_acct).unwrap();
    tx.set_amount(sf::AMOUNT, STAmount::xrp(amount_drops).unwrap())
        .unwrap();
    tx.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
    sign_transaction(&mut tx, pk, sk).unwrap();
    tx
}

fn bench_codec(out: &mut Vec<BenchRow>) {
    let seed = Seed::from_passphrase("challenger-bench-codec");
    let sk = seed.derive_secret_key(KeyType::Ed25519).unwrap();
    let pk = sk.derive_public_key(KeyType::Ed25519).unwrap();
    let src = AccountId::from_public_key(pk.as_bytes());
    let dst = AccountId([0x77u8; 20]);
    let tx = build_signed_payment(src, dst, 1, 1_000_000, &sk, &pk);
    let blob = serialize(&tx).unwrap();
    assert!(verify_transaction_signature(&tx).unwrap());

    let iters = 100_000usize;
    let t0 = Instant::now();
    for _ in 0..iters {
        black_box(serialize(black_box(&tx)).unwrap());
    }
    push_row(out, "codec", "Payment STObject serialize", iters, t0.elapsed().as_secs_f64(), None, format!("{} B canonical blob", blob.len()));

    let t0 = Instant::now();
    for _ in 0..iters {
        black_box(deserialize(black_box(&blob)).unwrap());
    }
    push_row(out, "codec", "Payment STObject deserialize", iters, t0.elapsed().as_secs_f64(), None, format!("{} B canonical blob", blob.len()));

    let t0 = Instant::now();
    for _ in 0..iters {
        black_box(serialize_for_signing(black_box(&tx)).unwrap());
    }
    push_row(out, "codec", "Payment serialize_for_signing", iters, t0.elapsed().as_secs_f64(), None, "excludes non-signing fields");

    let sig_iters = 10_000usize;
    let t0 = Instant::now();
    for _ in 0..sig_iters {
        assert!(black_box(verify_transaction_signature(black_box(&tx)).unwrap()));
    }
    push_row(out, "codec", "Payment verify_transaction_signature", sig_iters, t0.elapsed().as_secs_f64(), None, "signing ser + STX\\0 + Ed25519");

    // IOU STAmount arithmetic
    let mut usd_bytes = [0u8; 20];
    usd_bytes[12..15].copy_from_slice(b"USD");
    let usd = Currency(usd_bytes);
    let issuer = AccountId([0x11u8; 20]);
    let a = STAmount::iou_from_u64(123_456_789, -4, false, usd, issuer).unwrap();
    let b = STAmount::iou_from_u64(987_654_321, -5, false, usd, issuer).unwrap();
    let math_iters = 500_000usize;
    let t0 = Instant::now();
    let mut acc = a;
    for _ in 0..math_iters {
        let s = black_box(a.add(&b).unwrap());
        let p = black_box(s.mul(&b, None).unwrap());
        acc = black_box(p.div(&b, None).unwrap());
    }
    black_box(acc);
    push_row(out, "codec", "STAmount IOU add+mul+div", math_iters, t0.elapsed().as_secs_f64(), None, "XRPL 16-digit mantissa normalization");
}

fn bench_shamap(out: &mut Vec<BenchRow>) {
    let n_leaves = 50_000usize;
    let mut keys = Vec::with_capacity(n_leaves);
    let mut vals = Vec::with_capacity(n_leaves);
    for i in 0..n_leaves {
        let k = sha512_half(&(i as u64).to_le_bytes());
        let mut v = vec![0x33u8; 160];
        v[..8].copy_from_slice(&(i as u64).to_le_bytes());
        keys.push(k);
        vals.push(v);
    }

    // 1. Bulk build + full root hash (50k state leaves)
    let t0 = Instant::now();
    let mut map = SHAMap::new(SHAMapKind::State);
    for i in 0..n_leaves {
        map.insert(keys[i], vals[i].clone()).unwrap();
    }
    let _root = map.root_hash();
    push_row(
        out,
        "shamap",
        "Insert 50k state leaves + root_hash",
        n_leaves,
        t0.elapsed().as_secs_f64(),
        None,
        "160 B leaves, full Merkle tree build",
    );

    // 2. Incremental 200-leaf ledger mutation + root recomputation
    let rounds = 50usize;
    let mut samples = Vec::with_capacity(rounds);
    let t_all = Instant::now();
    for r in 0..rounds {
        let t0 = Instant::now();
        for j in 0..200usize {
            let idx = (r * 200 + j) % n_leaves;
            let mut v = vals[idx].clone();
            v[8..16].copy_from_slice(&(r as u64).to_le_bytes());
            map.update(keys[idx], v).unwrap();
        }
        black_box(map.root_hash());
        samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
    }
    push_row(
        out,
        "shamap",
        "Incremental 200-leaf update + root_hash",
        rounds,
        t_all.elapsed().as_secs_f64(),
        Some(samples),
        "50k-leaf tree, per-ledger mutation",
    );

    let root = map.root_hash();
    // 3. Proof generation + verification
    let proof_iters = 5_000usize;
    let mut sample_proofs = Vec::with_capacity(256);
    let t0 = Instant::now();
    for i in 0..proof_iters {
        let idx = (i * 17) % n_leaves;
        let path = map.get_proof_path(&keys[idx]).unwrap();
        if sample_proofs.len() < 256 {
            sample_proofs.push((keys[idx], path));
        } else {
            black_box(path);
        }
    }
    push_row(
        out,
        "shamap",
        "Merkle get_proof_path (50k tree)",
        proof_iters,
        t0.elapsed().as_secs_f64(),
        None,
        "16-way inclusion witness extraction",
    );

    let verify_iters = 20_000usize;
    let t0 = Instant::now();
    for i in 0..verify_iters {
        let (k, path) = &sample_proofs[i % sample_proofs.len()];
        assert!(black_box(verify_proof(black_box(&root), black_box(k), black_box(path))));
    }
    push_row(
        out,
        "shamap",
        "Merkle verify_proof (50k tree, 1T)",
        verify_iters,
        t0.elapsed().as_secs_f64(),
        None,
        "Light client / TMProofPath verification",
    );
}

fn make_account_root_sle(acct: AccountId, balance_drops: u64, seq: u32) -> STObject {
    let mut sle = STObject::new();
    sle.set_u16(sf::LEDGER_ENTRY_TYPE, 0x0061).unwrap(); // AccountRoot
    sle.set_u32(sf::FLAGS, 0).unwrap();
    sle.set_u32(sf::SEQUENCE, seq).unwrap();
    sle.set_u32(sf::OWNER_COUNT, 0).unwrap();
    sle.set_account(sf::ACCOUNT, acct).unwrap();
    sle.set_amount(sf::BALANCE, STAmount::xrp(balance_drops).unwrap())
        .unwrap();
    sle
}

fn bench_tx_engine(out: &mut Vec<BenchRow>) {
    // Prepare 1,000 distinct signed Ed25519 Payment transactions
    let n_txs = 1_000usize;
    let mut header = LedgerHeader::default();
    header.ledger_seq = 2;
    header.close_time = 850_000_000;
    header.drops = 100_000_000_000_000_000;

    let mut base_state = SHAMap::new(SHAMapKind::State);
    let mut txs = Vec::with_capacity(n_txs);

    for i in 0..n_txs {
        let s_seed = Seed::from_passphrase(&format!("bench-sender-{i}"));
        let s_sk = s_seed.derive_secret_key(KeyType::Ed25519).unwrap();
        let s_pk = s_sk.derive_public_key(KeyType::Ed25519).unwrap();
        let s_acct = AccountId::from_public_key(s_pk.as_bytes());

        let d_seed = Seed::from_passphrase(&format!("bench-dest-{i}"));
        let d_sk = d_seed.derive_secret_key(KeyType::Ed25519).unwrap();
        let d_pk = d_sk.derive_public_key(KeyType::Ed25519).unwrap();
        let d_acct = AccountId::from_public_key(d_pk.as_bytes());

        let s_sle = make_account_root_sle(s_acct, 100_000_000_000, 1);
        let d_sle = make_account_root_sle(d_acct, 100_000_000_000, 1);
        base_state
            .insert(Keylet::account(&s_acct).key.0, serialize(&s_sle).unwrap())
            .unwrap();
        base_state
            .insert(Keylet::account(&d_acct).key.0, serialize(&d_sle).unwrap())
            .unwrap();

        txs.push(build_signed_payment(s_acct, d_acct, 1, 500_000, &s_sk, &s_pk));
    }
    base_state.set_immutable();
    let engine = TransactionEngine::new();
    let rules = Rules::mainnet_defaults();
    let fees = FeeSettings::default();

    // 1. Full signed apply (1T: preflight + Ed25519 verify + apply + metadata + invariants)
    let mut view = OpenView::new_open(&header, &base_state, rules.clone(), fees);
    let t0 = Instant::now();
    for tx in &txs {
        let res = engine.apply(&mut view, tx, ApplyFlags::NONE).unwrap();
        assert!(res.ter.is_tes_success(), "unexpected TER: {:?}", res.ter);
    }
    push_row(
        out,
        "tx-engine",
        "1,000 signed Ed25519 Payments (1T)",
        n_txs,
        t0.elapsed().as_secs_f64(),
        None,
        "full preflight + sig verify + meta + invariants",
    );

    // 2. Parallel Ed25519 pre-verify + sequential apply (validator fast path)
    let mut view2 = OpenView::new_open(&header, &base_state, rules.clone(), fees);
    let t0 = Instant::now();
    let all_ok = txs
        .par_iter()
        .all(|tx| verify_transaction_signature(tx).unwrap_or(false));
    assert!(all_ok);
    for tx in &txs {
        let res = engine
            .apply(&mut view2, tx, ApplyFlags::PREVERIFIED_SIG)
            .unwrap();
        assert!(res.ter.is_tes_success());
    }
    push_row(
        out,
        "tx-engine",
        "1,000 Payments (par-verify + apply)",
        n_txs,
        t0.elapsed().as_secs_f64(),
        None,
        format!("{} threads sig verify + sequential apply", rayon::current_num_threads()),
    );

    // 3. CLOB DEX OfferCreate crossing (200 makers + 200 crossing takers)
    let n_pairs = 200usize;
    let mut dex_state = SHAMap::new(SHAMapKind::State);
    let issuer_seed = Seed::from_passphrase("bench-dex-issuer");
    let issuer_sk = issuer_seed.derive_secret_key(KeyType::Secp256k1).unwrap();
    let issuer_pk = issuer_sk.derive_public_key(KeyType::Secp256k1).unwrap();
    let issuer_acct = AccountId::from_public_key(issuer_pk.as_bytes());
    dex_state
        .insert(
            Keylet::account(&issuer_acct).key.0,
            serialize(&make_account_root_sle(issuer_acct, 1_000_000_000_000, 1)).unwrap(),
        )
        .unwrap();

    let maker_seed = Seed::from_passphrase("bench-dex-maker");
    let maker_sk = maker_seed.derive_secret_key(KeyType::Ed25519).unwrap();
    let maker_pk = maker_sk.derive_public_key(KeyType::Ed25519).unwrap();
    let maker_acct = AccountId::from_public_key(maker_pk.as_bytes());
    dex_state
        .insert(
            Keylet::account(&maker_acct).key.0,
            serialize(&make_account_root_sle(maker_acct, 1_000_000_000_000, 1)).unwrap(),
        )
        .unwrap();

    let taker_seed = Seed::from_passphrase("bench-dex-taker");
    let taker_sk = taker_seed.derive_secret_key(KeyType::Ed25519).unwrap();
    let taker_pk = taker_sk.derive_public_key(KeyType::Ed25519).unwrap();
    let taker_acct = AccountId::from_public_key(taker_pk.as_bytes());
    dex_state
        .insert(
            Keylet::account(&taker_acct).key.0,
            serialize(&make_account_root_sle(taker_acct, 1_000_000_000_000, 1)).unwrap(),
        )
        .unwrap();

    let mut usd_bytes = [0u8; 20];
    usd_bytes[12..15].copy_from_slice(b"USD");
    let usd = Currency(usd_bytes);

    dex_state.set_immutable();
    let mut dex_view = OpenView::new_open(&header, &dex_state, rules, fees);

    // Establish trustlines for maker & taker via TrustSet + fund maker with USD
    for (seq_acct, sk, pk) in [
        (maker_acct, &maker_sk, &maker_pk),
        (taker_acct, &taker_sk, &taker_pk),
    ] {
        let mut ts = STObject::new();
        ts.set_u16(sf::TRANSACTION_TYPE, TransactionType::TrustSet as u16)
            .unwrap();
        ts.set_u32(sf::SEQUENCE, 1).unwrap();
        ts.set_account(sf::ACCOUNT, seq_acct).unwrap();
        ts.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
        ts.set_amount(
            sf::LIMIT_AMOUNT,
            STAmount::iou_from_u64(1_000_000, 0, false, usd, issuer_acct).unwrap(),
        )
        .unwrap();
        sign_transaction(&mut ts, pk, sk).unwrap();
        let res = engine.apply(&mut dex_view, &ts, ApplyFlags::PREVERIFIED_SIG).unwrap();
        assert!(res.ter.is_tes_success(), "trustset failed: {:?}", res.ter);
    }
    // Issuer pays maker 500,000 USD
    {
        let mut pay = STObject::new();
        pay.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment as u16)
            .unwrap();
        pay.set_u32(sf::SEQUENCE, 1).unwrap();
        pay.set_account(sf::ACCOUNT, issuer_acct).unwrap();
        pay.set_account(sf::DESTINATION, maker_acct).unwrap();
        pay.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
        pay.set_amount(
            sf::AMOUNT,
            STAmount::iou_from_u64(500_000, 0, false, usd, issuer_acct).unwrap(),
        )
        .unwrap();
        sign_transaction(&mut pay, &issuer_pk, &issuer_sk).unwrap();
        let res = engine.apply(&mut dex_view, &pay, ApplyFlags::PREVERIFIED_SIG).unwrap();
        assert!(res.ter.is_tes_success(), "usd fund failed: {:?}", res.ter);
    }

    let mut maker_offers = Vec::with_capacity(n_pairs);
    let mut taker_offers = Vec::with_capacity(n_pairs);
    for i in 0..n_pairs {
        let seq = (i as u32) + 2;
        let mut mo = STObject::new();
        mo.set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCreate as u16)
            .unwrap();
        mo.set_u32(sf::SEQUENCE, seq).unwrap();
        mo.set_account(sf::ACCOUNT, maker_acct).unwrap();
        mo.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
        mo.set_amount(sf::TAKER_PAYS, STAmount::xrp(10_000_000).unwrap())
            .unwrap();
        mo.set_amount(
            sf::TAKER_GETS,
            STAmount::iou_from_u64(5, 0, false, usd, issuer_acct).unwrap(),
        )
        .unwrap();
        sign_transaction(&mut mo, &maker_pk, &maker_sk).unwrap();
        maker_offers.push(mo);

        let mut to = STObject::new();
        to.set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCreate as u16)
            .unwrap();
        to.set_u32(sf::SEQUENCE, seq).unwrap();
        to.set_account(sf::ACCOUNT, taker_acct).unwrap();
        to.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
        to.set_amount(
            sf::TAKER_PAYS,
            STAmount::iou_from_u64(5, 0, false, usd, issuer_acct).unwrap(),
        )
        .unwrap();
        to.set_amount(sf::TAKER_GETS, STAmount::xrp(10_000_000).unwrap())
            .unwrap();
        sign_transaction(&mut to, &taker_pk, &taker_sk).unwrap();
        taker_offers.push(to);
    }

    let t0 = Instant::now();
    for i in 0..n_pairs {
        let r1 = engine
            .apply(&mut dex_view, &maker_offers[i], ApplyFlags::PREVERIFIED_SIG)
            .unwrap();
        assert!(r1.ter.is_tes_success(), "maker offer failed: {:?}", r1.ter);
        let r2 = engine
            .apply(&mut dex_view, &taker_offers[i], ApplyFlags::PREVERIFIED_SIG)
            .unwrap();
        assert!(r2.ter.is_tes_success(), "taker offer failed: {:?}", r2.ter);
    }
    let dex_elapsed = t0.elapsed().as_secs_f64();
    // Verify all 200 offers actually crossed (maker received 200 * 10 XRP = 2,000,000,000 drops minus 201 * 12 drops fee).
    let maker_sle = dex_view
        .read(&Keylet::account(&maker_acct))
        .unwrap()
        .expect("maker account");
    let maker_bal = maker_sle
        .get_amount(&sf::BALANCE)
        .and_then(|a| match a {
            STAmount::Xrp { drops, .. } => Some(drops as i64),
            _ => None,
        })
        .unwrap();
    let expected_bal = 1_000_000_000_000i64 + (n_pairs as i64) * 10_000_000 - ((n_pairs as i64) + 1) * 12;
    assert_eq!(maker_bal, expected_bal, "CLOB DEX offers did not fully cross");

    push_row(
        out,
        "tx-engine",
        "CLOB DEX OfferCreate place + cross",
        n_pairs * 2,
        dex_elapsed,
        None,
        "XRP/USD book placement + verified full crossing",
    );
}

fn bench_bonneville(out: &mut Vec<BenchRow>) {
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!(
        "challenger-bench-bonneville-{}-{nonce}",
        std::process::id()
    ));
    let mut cfg = FlatStateConfig::new(&dir);
    cfg.sync = SyncMode::Never;
    let mut store = FlatState::create(cfg).unwrap();

    let n_objs = 20_000usize;
    let mut keys = Vec::with_capacity(n_objs);
    let mut entries = Vec::with_capacity(n_objs);
    for i in 0..n_objs {
        let k = sha512_half(&(i as u64).to_le_bytes());
        let mut v = vec![0x55u8; 160];
        v[..8].copy_from_slice(&(i as u64).to_le_bytes());
        keys.push(k);
        entries.push((k, Some(v)));
    }

    let t0 = Instant::now();
    store
        .apply_ledger_with_header(1, &entries, |root| {
            let mut h1 = LedgerHeader::default();
            h1.ledger_seq = 1;
            h1.account_hash = root;
            h1.update_hash();
            h1.encode_raw(false)
        })
        .unwrap();
    push_row(
        out,
        "bonneville",
        "FlatState bulk load (20k x 160 B)",
        n_objs,
        t0.elapsed().as_secs_f64(),
        None,
        "append-only log + RAM SHAMap index",
    );

    // 100 ledgers x 200 writes/ledger
    let ledgers = 100usize;
    let mut samples = Vec::with_capacity(ledgers);
    let t_all = Instant::now();
    for l in 0..ledgers {
        let seq = (l as u32) + 2;
        let mut batch = Vec::with_capacity(200);
        for j in 0..200usize {
            let idx = (l * 200 + j) % n_objs;
            let mut v = vec![0x77u8; 160];
            v[..8].copy_from_slice(&(seq as u64).to_le_bytes());
            batch.push((keys[idx], Some(v)));
        }
        let t0 = Instant::now();
        store
            .apply_ledger_with_header(seq, &batch, |root| {
                let mut h = LedgerHeader::default();
                h.ledger_seq = seq;
                h.account_hash = root;
                h.update_hash();
                h.encode_raw(false)
            })
            .unwrap();
        samples.push(t0.elapsed().as_secs_f64() * 1_000_000.0);
    }
    push_row(
        out,
        "bonneville",
        "FlatState apply_ledger (200 writes)",
        ledgers,
        t_all.elapsed().as_secs_f64(),
        Some(samples),
        "per-ledger commit latency (SyncMode::Never)",
    );

    // Point reads (1T & parallel via snapshot)
    let read_iters = 50_000usize;
    let t0 = Instant::now();
    for i in 0..read_iters {
        let k = &keys[(i * 31) % n_objs];
        assert!(black_box(store.get(k).unwrap()).is_some());
    }
    push_row(
        out,
        "bonneville",
        "FlatState point get (1T, warm)",
        read_iters,
        t0.elapsed().as_secs_f64(),
        None,
        "20k-object state",
    );

    let snap = store.snapshot().unwrap();
    let par_reads = 200_000usize;
    let t0 = Instant::now();
    let hits: usize = (0..par_reads)
        .into_par_iter()
        .filter(|&i| snap.get(&keys[(i * 31) % n_objs]).unwrap().is_some())
        .count();
    assert_eq!(hits, par_reads);
    push_row(
        out,
        "bonneville",
        "FlatState snapshot get (parallel)",
        par_reads,
        t0.elapsed().as_secs_f64(),
        None,
        format!("{} threads lock-free snapshot", rayon::current_num_threads()),
    );

    drop(snap);
    drop(store);
    let _ = std::fs::remove_dir_all(&dir);
}

fn main() {
    let json_out: Option<PathBuf> = std::env::args()
        .skip_while(|a| a != "--json")
        .nth(1)
        .map(PathBuf::from);

    println!(
        "Challenger Differentiated Full-Suite Benchmark ({} rayon threads)\n",
        rayon::current_num_threads()
    );
    println!(
        "{:<12} | {:<40} | {:>18} | {:>15} | {}",
        "Category", "Benchmark", "Throughput", "Latency", "Notes"
    );
    println!("{}", "-".repeat(120));

    let mut results = Vec::new();
    bench_crypto(&mut results);
    bench_codec(&mut results);
    bench_shamap(&mut results);
    bench_tx_engine(&mut results);
    bench_bonneville(&mut results);

    if let Some(path) = json_out {
        let report = SuiteReport {
            threads: rayon::current_num_threads(),
            results,
        };
        std::fs::write(&path, serde_json::to_string_pretty(&report).unwrap()).unwrap();
        println!("\nWrote JSON results to {}", path.display());
    }
}
