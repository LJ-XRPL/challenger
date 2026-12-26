#![no_main]

use std::sync::OnceLock;

use arbitrary::{Arbitrary, Unstructured};
use base64::Engine;
use libfuzzer_sys::fuzz_target;
use xrpl_codec::{serialize, serialize_for_signing, sf, sign_validation, STObject, STValue};
use xrpl_crypto::{Hash256, HashPrefix, KeyType, NodePrivateKey, NodePublicKey, SecretKey};
use xrpl_light_core::LightVerifier;
use xrpl_shamap::LedgerHeader;

const VF_FULL_VALIDATION: u32 = 0x0000_0001;
const BASE_SEQ: u32 = 500;
const BASE_TIME: u32 = 200;

struct QuorumFixture {
    publisher_hex: String,
    unl_json: String,
    /// 5 UNL validators + 1 non-UNL validator (index 5).
    validators: Vec<(NodePrivateKey, NodePublicKey)>,
    /// Pre-built deterministic headers for sequences BASE_SEQ..BASE_SEQ+8.
    headers: Vec<(LedgerHeader, Vec<u8>)>,
}

fn make_keypair(seed: u8) -> (NodePrivateKey, NodePublicKey) {
    let sk = NodePrivateKey::from_secret_key(SecretKey::from_bytes([seed; 32]));
    let pk = sk.derive_public_key(KeyType::Ed25519).unwrap();
    (sk, pk)
}

fn make_manifest_bytes(
    master_sk: &NodePrivateKey,
    master_pk: &NodePublicKey,
    signing: Option<(&NodePrivateKey, &NodePublicKey)>,
    sequence: u32,
) -> Vec<u8> {
    let mut obj = STObject::new();
    obj.insert(sf::SEQUENCE, STValue::UInt32(sequence)).unwrap();
    obj.insert(sf::PUBLIC_KEY, STValue::Vl(master_pk.as_bytes().to_vec()))
        .unwrap();
    if let Some((_, spk)) = signing {
        obj.insert(sf::SIGNING_PUB_KEY, STValue::Vl(spk.as_bytes().to_vec()))
            .unwrap();
    }
    let payload = serialize_for_signing(&obj).unwrap();
    let master_sig = master_sk
        .sign_prefixed(KeyType::Ed25519, HashPrefix::Manifest, &[&payload])
        .unwrap();
    obj.insert(sf::MASTER_SIGNATURE, STValue::Vl(master_sig.0))
        .unwrap();
    if let Some((ssk, _)) = signing {
        let sig = ssk
            .sign_prefixed(KeyType::Ed25519, HashPrefix::Manifest, &[&payload])
            .unwrap();
        obj.insert(sf::SIGNATURE, STValue::Vl(sig.0)).unwrap();
    }
    serialize(&obj).unwrap()
}

fn fixture() -> &'static QuorumFixture {
    static FIXTURE: OnceLock<QuorumFixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let pub_m = make_keypair(10);
        let pub_e = make_keypair(11);
        let mut validators = Vec::new();
        let mut unl_vals = Vec::new();
        for i in 0..5u8 {
            let vm = make_keypair(20 + i * 2);
            let ve = make_keypair(21 + i * 2);
            let man = make_manifest_bytes(&vm.0, &vm.1, Some((&ve.0, &ve.1)), 1);
            unl_vals.push(serde_json::json!({
                "validation_public_key": hex::encode(vm.1.as_bytes()).to_uppercase(),
                "manifest": base64::engine::general_purpose::STANDARD.encode(man),
            }));
            validators.push(ve);
        }
        // Index 5: valid Ed25519 keypair NOT on the UNL.
        validators.push(make_keypair(99));

        let manifest_b64 = base64::engine::general_purpose::STANDARD.encode(make_manifest_bytes(
            &pub_m.0,
            &pub_m.1,
            Some((&pub_e.0, &pub_e.1)),
            1,
        ));
        let blob_json = serde_json::json!({
            "sequence": 1,
            "effective": 100,
            "expiration": 10_000,
            "validators": unl_vals,
        })
        .to_string();
        let sig_hex = hex::encode(
            pub_e
                .0
                .sign(KeyType::Ed25519, blob_json.as_bytes())
                .unwrap()
                .0,
        );
        let unl_json = serde_json::json!({
            "version": 1,
            "manifest": manifest_b64,
            "blob": base64::engine::general_purpose::STANDARD.encode(blob_json.as_bytes()),
            "signature": sig_hex,
        })
        .to_string();

        let mut headers = Vec::new();
        let mut parent_hash = [0x11; 32];
        for i in 0..8u32 {
            let seq = BASE_SEQ + i;
            let ct = BASE_TIME + i * 4;
            let mut hdr = LedgerHeader {
                ledger_seq: seq,
                drops: 100_000_000_000_000_000,
                parent_hash,
                tx_hash: [(i + 1) as u8; 32],
                account_hash: [(i + 0xA0) as u8; 32],
                parent_close_time: ct.saturating_sub(4),
                close_time: ct,
                close_time_resolution: 10,
                close_flags: 0,
                hash: [0u8; 32],
                validated: false,
                accepted: true,
            };
            hdr.update_hash();
            parent_hash = hdr.hash;
            let raw = hdr.encode_raw(false);
            headers.push((hdr, raw));
        }

        QuorumFixture {
            publisher_hex: hex::encode(pub_m.1.as_bytes()),
            unl_json,
            validators,
            headers,
        }
    })
}

fn sign_val(
    sk: &NodePrivateKey,
    pk: &NodePublicKey,
    ledger_hash: [u8; 32],
    ledger_seq: u32,
    full: bool,
    signing_time: u32,
) -> Vec<u8> {
    let mut obj = STObject::new();
    obj.insert(
        sf::FLAGS,
        STValue::UInt32(if full { VF_FULL_VALIDATION } else { 0 }),
    )
    .unwrap();
    obj.insert(sf::LEDGER_SEQUENCE, STValue::UInt32(ledger_seq))
        .unwrap();
    obj.insert(sf::SIGNING_TIME, STValue::UInt32(signing_time))
        .unwrap();
    obj.insert(sf::LEDGER_HASH, STValue::Hash256(Hash256(ledger_hash)))
        .unwrap();
    sign_validation(&mut obj, pk.as_public_key(), sk.as_secret_key()).unwrap();
    serialize(&obj).unwrap()
}

#[derive(Arbitrary, Debug)]
enum LightOp {
    SetUnlOnly(bool),
    LoadUnl,
    Validate {
        val_idx: u8,
        hdr_idx: u8,
        full: bool,
        tamper: bool,
    },
    DeliverHeader {
        hdr_idx: u8,
    },
    RawManifest(Vec<u8>),
    RawValidation(Vec<u8>),
    RawProposal(Vec<u8>),
    RawHeader(Vec<u8>),
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 8192 {
        return;
    }
    let mut u = Unstructured::new(data);
    let Ok(ops) = Vec::<LightOp>::arbitrary(&mut u) else {
        return;
    };

    let fx = fixture();
    let Ok(mut v) = LightVerifier::new(&fx.publisher_hex) else {
        return;
    };

    let mut prev_verified = 0u64;
    for op in ops.into_iter().take(48) {
        match op {
            LightOp::SetUnlOnly(on) => v.set_unl_signers_only(on),
            LightOp::LoadUnl => {
                let _ = v.ingest_unl(&fx.unl_json, BASE_TIME + 10);
            }
            LightOp::Validate {
                val_idx,
                hdr_idx,
                full,
                tamper,
            } => {
                let (sk, pk) = &fx.validators[(val_idx as usize) % fx.validators.len()];
                let (hdr, _) = &fx.headers[(hdr_idx as usize) % fx.headers.len()];
                let mut raw = sign_val(sk, pk, hdr.hash, hdr.ledger_seq, full, hdr.close_time);
                if tamper {
                    if let Some(last) = raw.last_mut() {
                        *last ^= 0xFF;
                    }
                }
                let res = v.verify_validation_bytes_at(&raw, hdr.close_time + 2);
                if tamper {
                    if let Ok(vr) = res {
                        assert!(!vr.valid_sig, "tampered validation must never verify");
                    }
                }
            }
            LightOp::DeliverHeader { hdr_idx } => {
                let (_, raw) = &fx.headers[(hdr_idx as usize) % fx.headers.len()];
                let _ = v.verify_ledger_header_bytes(raw);
            }
            LightOp::RawManifest(raw) => {
                if raw.len() <= 2048 {
                    let _ = v.ingest_manifest_bytes(&raw);
                }
            }
            LightOp::RawValidation(raw) => {
                if raw.len() <= 2048 {
                    let _ = v.verify_validation_bytes_at(&raw, BASE_TIME + 10);
                }
            }
            LightOp::RawProposal(raw) => {
                if raw.len() <= 2048 {
                    let _ = v.verify_proposal_bytes_at(&raw, Some(BASE_TIME + 10));
                }
            }
            LightOp::RawHeader(raw) => {
                if raw.len() <= 512 {
                    let _ = v.verify_ledger_header_bytes(&raw);
                }
            }
        }

        // Core invariants that must hold after every state transition:
        let cur_verified = v.total_verified_sigs();
        assert!(
            cur_verified >= prev_verified,
            "total_verified_sigs must be monotonic"
        );
        prev_verified = cur_verified;

        if let Some(hdr) = v.latest_quorum_header() {
            assert!(
                v.is_quorum_validated(&hdr.hash),
                "latest_quorum_header must always be quorum-validated"
            );
            if let Some((tip_hash, tip_seq)) = v.latest_quorum_tip() {
                if hdr.hash != tip_hash {
                    assert!(
                        tip_seq.saturating_sub(hdr.ledger_seq) <= 2,
                        "fallback quorum header lag must never exceed 2 ledgers"
                    );
                }
            }
        }
    }
});
