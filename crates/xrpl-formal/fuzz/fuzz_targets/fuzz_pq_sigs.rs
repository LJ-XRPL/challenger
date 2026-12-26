#![no_main]

use libfuzzer_sys::fuzz_target;
use xrpl_codec::{
    deserialize, verify_transaction_signature, verify_transaction_signature_pq,
    verify_validation_signature,
};
use xrpl_crypto::pq::{
    AnyPublicKey, PqKeyPair, PqPublicKey, PqVerifyCache, ML_DSA_44_PK_WIRE_LEN, ML_DSA_44_SIG_LEN,
};
use xrpl_crypto::HashPrefix;

fuzz_target!(|data: &[u8]| {
    if data.len() < 2 || data.len() > 16 * 1024 {
        return;
    }

    let mode = data[0];
    let payload = &data[1..];

    // 1. Real ML-DSA-44 sign + verify + warm-cache hit + 1-bit tamper rejection path.
    if (mode & 4) != 0 && payload.len() >= 33 {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&payload[..32]);
        let msg = &payload[32..payload.len().min(512)];
        if let Ok(kp) = PqKeyPair::from_seed(seed) {
            if let Ok(mut sig) = kp.secret.sign_prefixed(HashPrefix::TxSign, &[msg]) {
                let pk = &kp.public;
                let direct = pk.verify_prefixed(HashPrefix::TxSign, &[msg], &sig.0);
                let cache = PqVerifyCache::new(16);
                let first =
                    cache.verify_prefixed(pk.as_bytes(), HashPrefix::TxSign, &[msg], &sig.0);
                let second =
                    cache.verify_prefixed(pk.as_bytes(), HashPrefix::TxSign, &[msg], &sig.0);
                assert!(direct, "valid ML-DSA-44 signature must verify");
                assert!(first, "warm-cache first verify must succeed");
                assert!(second, "warm-cache hit must succeed");

                // Flip one bit in the signature and confirm warm cache rejects it.
                if let Some(first_byte) = sig.0.first_mut() {
                    *first_byte ^= 0x01;
                    assert!(
                        !cache.verify_prefixed(pk.as_bytes(), HashPrefix::TxSign, &[msg], &sig.0),
                        "tampered ML-DSA-44 signature must be rejected on warm cache"
                    );
                }
            }
        }
    }

    // 2. Direct ML-DSA-44 and AnyPublicKey parsing + verification on arbitrary wire bytes.
    let (pk_bytes, rest) = if payload.len() >= ML_DSA_44_PK_WIRE_LEN && (mode & 1) == 0 {
        payload.split_at(ML_DSA_44_PK_WIRE_LEN)
    } else {
        let split = ((mode as usize) * 17) % payload.len().max(1);
        payload.split_at(split)
    };
    let (sig, msg) = if rest.len() >= ML_DSA_44_SIG_LEN && (mode & 2) == 0 {
        rest.split_at(ML_DSA_44_SIG_LEN)
    } else {
        rest.split_at(rest.len() / 2)
    };

    if let Ok(pq_pk) = PqPublicKey::from_slice(pk_bytes) {
        let _ = pq_pk.account_id();
        let direct = pq_pk.verify_prefixed(HashPrefix::TxSign, &[msg], sig);
        let cache = PqVerifyCache::new(16);
        let first = cache.verify_prefixed(pq_pk.as_bytes(), HashPrefix::TxSign, &[msg], sig);
        let second = cache.verify_prefixed(pq_pk.as_bytes(), HashPrefix::TxSign, &[msg], sig);
        assert_eq!(direct, first, "PqVerifyCache must match direct verify");
        assert_eq!(first, second, "PqVerifyCache must be deterministic");
    }

    if let Ok(any_pk) = AnyPublicKey::from_slice(pk_bytes) {
        let _ = any_pk.account_id();
        let _ = any_pk.verify_prefixed(HashPrefix::TxSign, &[msg], sig);
        let _ = any_pk.verify_prefixed(HashPrefix::Validation, &[msg], sig);
    }

    // 3. Codec deserialization + classical and Post-Quantum signature verification.
    if let Ok(obj) = deserialize(payload) {
        let _ = verify_transaction_signature(&obj);
        let _ = verify_transaction_signature_pq(&obj);
        let _ = verify_validation_signature(&obj);
    }
});
