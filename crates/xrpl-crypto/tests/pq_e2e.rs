#![cfg(feature = "pq")]

use std::mem::size_of;
use std::time::Instant;

use xrpl_crypto::pq::{
    AnyPublicKey, PqKeyPair, PqPublicKey, PqVerifyCache, ML_DSA_44_PK_WIRE_LEN, ML_DSA_44_PREFIX,
    ML_DSA_44_SIG_LEN,
};
use xrpl_crypto::{HashPrefix, KeyType, PublicKey, Seed};

#[test]
fn pq_struct_sizes_have_zero_classical_bloat() {
    assert_eq!(size_of::<PublicKey>(), 33);
    assert_eq!(size_of::<PqPublicKey>(), size_of::<usize>()); // 8 bytes on 64-bit
    assert!(
        size_of::<AnyPublicKey>() <= 40,
        "AnyPublicKey bloated to {} bytes",
        size_of::<AnyPublicKey>()
    );
}

#[test]
fn pq_security_tamper_malformed_and_domain_separation() {
    let kp = PqKeyPair::from_seed([0x42u8; 32]).unwrap();
    let kp_det = PqKeyPair::from_seed([0x42u8; 32]).unwrap();
    assert_eq!(kp.public, kp_det.public);
    assert_eq!(kp.public.as_bytes().len(), ML_DSA_44_PK_WIRE_LEN);
    assert_eq!(kp.public.as_bytes()[0], ML_DSA_44_PREFIX);

    // Standard XRPL r-address derivation works identically.
    let r_addr = kp.public.account_id().to_string();
    assert!(r_addr.starts_with('r'), "unexpected address: {r_addr}");

    let payload = b"canonical-xrpl-tx-payload-for-ml-dsa-44-security-test";
    let sig = kp
        .secret
        .sign_prefixed(HashPrefix::TxSign, &[payload])
        .unwrap();
    assert_eq!(sig.len(), ML_DSA_44_SIG_LEN);
    assert!(kp
        .public
        .verify_prefixed(HashPrefix::TxSign, &[payload], sig.as_bytes()));

    // 1. Domain separation: STX\0 signature must NOT verify under VAL\0 or PRP\0.
    assert!(!kp
        .public
        .verify_prefixed(HashPrefix::Validation, &[payload], sig.as_bytes()));
    assert!(!kp
        .public
        .verify_prefixed(HashPrefix::Proposal, &[payload], sig.as_bytes()));

    // 2. Message bit-flip must reject.
    let mut bad_msg = payload.to_vec();
    bad_msg[17] ^= 0x01;
    assert!(!kp
        .public
        .verify_prefixed(HashPrefix::TxSign, &[&bad_msg], sig.as_bytes()));

    // 3. Signature bit-flips across 64 spread positions must ALL reject.
    for i in (0..ML_DSA_44_SIG_LEN).step_by(ML_DSA_44_SIG_LEN / 64) {
        let mut bad_sig = sig.as_bytes().to_vec();
        bad_sig[i] ^= 0x80;
        assert!(
            !kp.public
                .verify_prefixed(HashPrefix::TxSign, &[payload], &bad_sig),
            "tampered sig at byte {i} unexpectedly verified"
        );
    }

    // 4. Pubkey bit-flips must reject (either at parse or verify).
    for i in (1..ML_DSA_44_PK_WIRE_LEN).step_by(ML_DSA_44_PK_WIRE_LEN / 32) {
        let mut bad_pk_bytes = kp.public.as_bytes().to_vec();
        bad_pk_bytes[i] ^= 0x01;
        if let Ok(bad_pk) = PqPublicKey::from_slice(&bad_pk_bytes) {
            assert!(
                !bad_pk.verify_prefixed(HashPrefix::TxSign, &[payload], sig.as_bytes()),
                "tampered pubkey at byte {i} unexpectedly verified"
            );
        }
    }

    // 5. Malformed lengths & wrong prefixes must reject cleanly with zero panics.
    for bad_len in [0usize, 1, 33, 1312, 1314, 2000] {
        let mut buf = vec![ML_DSA_44_PREFIX; bad_len];
        if !buf.is_empty() {
            buf[0] = ML_DSA_44_PREFIX;
        }
        assert!(PqPublicKey::from_slice(&buf).is_err());
    }
    for bad_prefix in [0x00u8, 0x02, 0x03, 0xED, 0xFF] {
        let mut buf = kp.public.as_bytes().to_vec();
        buf[0] = bad_prefix;
        assert!(PqPublicKey::from_slice(&buf).is_err());
    }
    for bad_sig_len in [0usize, 64, 71, 2419, 2421] {
        let bad_sig = vec![0u8; bad_sig_len];
        assert!(!kp
            .public
            .verify_prefixed(HashPrefix::TxSign, &[payload], &bad_sig));
    }

    // 6. Cross-algorithm confusion: Ed25519 sig against PQ key & PQ sig against Ed25519 key.
    let ed_seed = Seed::from_bytes([0x11u8; 16]);
    let (ed_pk, ed_sk) = ed_seed.derive_account_keypair(KeyType::Ed25519).unwrap();
    let ed_sig = ed_sk
        .as_secret_key()
        .sign_prefixed(KeyType::Ed25519, HashPrefix::TxSign, &[payload])
        .unwrap();
    assert!(!kp
        .public
        .verify_prefixed(HashPrefix::TxSign, &[payload], ed_sig.as_bytes()));
    assert!(!ed_pk
        .as_public_key()
        .verify_prefixed(HashPrefix::TxSign, &[payload], sig.as_bytes()));
}

#[test]
fn pq_performance_benchmark_vs_classical() {
    const N: usize = 200;
    let payload = [0xABu8; 256];

    // ML-DSA-44 keygen + sign
    let t0 = Instant::now();
    let pq_kp = PqKeyPair::from_seed([0x77u8; 32]).unwrap();
    let pq_keygen_us = t0.elapsed().as_micros();

    let t_sign = Instant::now();
    let mut pq_sigs = Vec::with_capacity(N);
    for _ in 0..N {
        pq_sigs.push(
            pq_kp
                .secret
                .sign_prefixed(HashPrefix::TxSign, &[&payload])
                .unwrap(),
        );
    }
    let pq_sign_us = t_sign.elapsed().as_micros() as f64 / N as f64;

    // ML-DSA-44 uncached 1-thread verify
    let t_v1 = Instant::now();
    for s in &pq_sigs {
        assert!(pq_kp
            .public
            .verify_prefixed(HashPrefix::TxSign, &[&payload], s.as_bytes()));
    }
    let pq_verify_1t_us = t_v1.elapsed().as_micros() as f64 / N as f64;

    // ML-DSA-44 cached 1-thread verify
    let cache = PqVerifyCache::new(512);
    assert!(cache.verify_prefixed(
        pq_kp.public.as_bytes(),
        HashPrefix::TxSign,
        &[&payload],
        pq_sigs[0].as_bytes()
    ));
    let t_vc = Instant::now();
    for s in &pq_sigs {
        assert!(cache.verify_prefixed(
            pq_kp.public.as_bytes(),
            HashPrefix::TxSign,
            &[&payload],
            s.as_bytes()
        ));
    }
    let pq_verify_cached_us = t_vc.elapsed().as_micros() as f64 / N as f64;

    // ML-DSA-44 8-thread parallel batch verify (1,000 txs)
    let batch_items: Vec<(&[u8], HashPrefix, &[u8], &[u8])> = (0..1000)
        .map(|i| {
            (
                pq_kp.public.as_bytes(),
                HashPrefix::TxSign,
                payload.as_slice(),
                pq_sigs[i % N].as_bytes(),
            )
        })
        .collect();
    let t_par = Instant::now();
    let res = cache.verify_batch_parallel(&batch_items, 8);
    let pq_1000_par_ms = t_par.elapsed().as_secs_f64() * 1000.0;
    assert!(res.iter().all(|&ok| ok));

    // Classical Ed25519 + Secp256k1 baselines
    let seed = Seed::from_bytes([0x22u8; 16]);
    let (ed_pk, ed_sk) = seed.derive_account_keypair(KeyType::Ed25519).unwrap();
    let ed_sig = ed_sk
        .as_secret_key()
        .sign_prefixed(KeyType::Ed25519, HashPrefix::TxSign, &[&payload])
        .unwrap();
    let t_ed = Instant::now();
    for _ in 0..N {
        assert!(ed_pk.as_public_key().verify_prefixed(
            HashPrefix::TxSign,
            &[&payload],
            ed_sig.as_bytes()
        ));
    }
    let ed_verify_us = t_ed.elapsed().as_micros() as f64 / N as f64;

    let (secp_pk, secp_sk) = seed.derive_account_keypair(KeyType::Secp256k1).unwrap();
    let secp_sig = secp_sk
        .as_secret_key()
        .sign_prefixed(KeyType::Secp256k1, HashPrefix::TxSign, &[&payload])
        .unwrap();
    let t_secp = Instant::now();
    for _ in 0..N {
        assert!(secp_pk.as_public_key().verify_prefixed(
            HashPrefix::TxSign,
            &[&payload],
            secp_sig.as_bytes()
        ));
    }
    let secp_verify_us = t_secp.elapsed().as_micros() as f64 / N as f64;

    println!("\n=== Challenger PQ Crypto Benchmark (ML-DSA-44 vs Classical) ===");
    println!("  ML-DSA-44 keygen:             {pq_keygen_us} us");
    println!("  ML-DSA-44 sign (avg):         {pq_sign_us:.1} us");
    println!("  ML-DSA-44 verify 1t uncached: {pq_verify_1t_us:.1} us");
    println!("  ML-DSA-44 verify 1t cached:   {pq_verify_cached_us:.1} us");
    println!(
        "  ML-DSA-44 1,000 txs (8t par): {pq_1000_par_ms:.2} ms ({:.0} sigs/s)",
        1000.0 / (pq_1000_par_ms / 1000.0)
    );
    println!("  Ed25519   verify 1t:          {ed_verify_us:.1} us");
    println!("  Secp256k1 verify 1t:          {secp_verify_us:.1} us");
    println!(
        "  size_of::<PublicKey>():       {} B",
        size_of::<PublicKey>()
    );
    println!(
        "  size_of::<PqPublicKey>():     {} B",
        size_of::<PqPublicKey>()
    );
    println!(
        "  size_of::<AnyPublicKey>():    {} B",
        size_of::<AnyPublicKey>()
    );
}
