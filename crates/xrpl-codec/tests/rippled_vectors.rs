//! Differential test suite verifying bit-exact parity with `rippled` C++ unit test vectors.

use serde_json::json;
use xrpl_codec::{
    amount_from_json, amount_to_json, canonicalize_iou, decode_header, decode_vl_len, deserialize,
    deserialize_with_options, encode_vl_len, multisign_bytes, multisign_digest,
    multisign_transaction, proposal_signing_bytes, proposal_signing_digest, serialize,
    serialize_for_signing, sf, sign_transaction, sign_validation, signing_bytes, signing_digest,
    stobject_from_json, stobject_to_json, transaction_id, verify_multisigner,
    verify_transaction_signature, verify_validation_signature, CodecError, Currency, Issue,
    LedgerEntryType, PathSet, PathStep, RoundingMode, STAmount, STArray, STObject, TransactionType,
    K_MAX_MP_TOKEN_AMOUNT, K_MAX_NATIVE, K_MAX_NATIVE_N, K_MP_TOKEN, MAX_IOU_EXP, MAX_IOU_MANTISSA,
    MIN_IOU_EXP, MIN_IOU_MANTISSA, VF_FULLY_CANONICAL_SIG, VF_FULL_VALIDATION,
};
use xrpl_crypto::{AccountId, Hash256, HashPrefix, KeyType, Seed};

#[test]
fn vector_1_sttx_single_signing_masterpassphrase() {
    // Seed "masterpassphrase" -> secp256k1 account keypair (ordinal 0)
    let seed = Seed::from_passphrase("masterpassphrase");
    let (apk, ask) = seed.derive_account_keypair(KeyType::Secp256k1).unwrap();
    let pk = apk.as_public_key();
    let sk = ask.as_secret_key();
    let pk_bytes = pk.as_bytes();
    assert_eq!(
        hex::encode_upper(pk_bytes),
        "0330E7FC9D56BB25D6893BA3F317AE5BCF33B3291BD63DB32654A313222F7FD020"
    );
    let account = pk.account_id();
    assert_eq!(
        hex::encode_upper(account.as_bytes()),
        "B5F762798A53D543A014CAF8B297CFF8F2F937E8"
    );

    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet.as_u16())
        .unwrap();
    tx.set_u32(sf::SEQUENCE, 1).unwrap();
    tx.set_amount(sf::FEE, STAmount::xrp(10).unwrap()).unwrap();
    tx.set_vl(sf::SIGNING_PUB_KEY, pk_bytes.to_vec()).unwrap();
    tx.set_account(sf::ACCOUNT, account).unwrap();

    let stx_bytes = signing_bytes(&tx, HashPrefix::TxSign).unwrap();
    assert_eq!(
        hex::encode_upper(&stx_bytes),
        "53545800120003240000000168400000000000000A73210330E7FC9D56BB25D6893BA3F317AE5BCF33B3291BD63DB32654A313222F7FD0208114B5F762798A53D543A014CAF8B297CFF8F2F937E8"
    );

    let digest = signing_digest(&tx, HashPrefix::TxSign).unwrap();
    assert_eq!(
        digest.to_string(),
        "AB7473EA8D05527A7465229447B0E9B05365C72B87E921762AD30742B253F3E6"
    );

    // Sign, serialize, deserialize, verify, and compute TxID
    sign_transaction(&mut tx, pk, sk).unwrap();
    assert!(verify_transaction_signature(&tx).unwrap());

    let full_wire = serialize(&tx).unwrap();
    let decoded = deserialize(&full_wire).unwrap();
    assert_eq!(decoded, tx);
    assert!(verify_transaction_signature(&decoded).unwrap());

    let tid = transaction_id(&tx).unwrap();
    assert!(!tid.is_zero());

    // Tamper Sequence -> signature verification must fail
    let mut tampered = decoded.clone();
    tampered.set_u32(sf::SEQUENCE, 2).unwrap();
    assert!(!verify_transaction_signature(&tampered).unwrap());
}

#[test]
fn vector_1b_ed25519_tx_and_multisign_roundtrip() {
    let seed = Seed::from_passphrase("ed25519-test-key");
    let (apk, ask) = seed.derive_account_keypair(KeyType::Ed25519).unwrap();
    let pk = apk.as_public_key();
    let sk = ask.as_secret_key();
    let account = pk.account_id();

    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
        .unwrap();
    tx.set_u32(sf::SEQUENCE, 42).unwrap();
    tx.set_amount(sf::FEE, STAmount::xrp(12).unwrap()).unwrap();
    tx.set_amount(sf::AMOUNT, STAmount::xrp(1_000_000).unwrap())
        .unwrap();
    tx.set_account(sf::ACCOUNT, account).unwrap();
    tx.set_account(sf::DESTINATION, AccountId::from_bytes([0x22; 20]))
        .unwrap();

    sign_transaction(&mut tx, pk, sk).unwrap();
    assert!(verify_transaction_signature(&tx).unwrap());

    // Multi-sign flow (SigningPubKey empty, Signers array non-signing)
    let mut ms_tx = tx.clone();
    ms_tx.remove(&sf::TXN_SIGNATURE);
    ms_tx.set_vl(sf::SIGNING_PUB_KEY, vec![]).unwrap();

    let signer_seed = Seed::from_passphrase("cosigner-1");
    let (s_pk, s_sk) = signer_seed
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();
    let signer_pk = s_pk.as_public_key();
    let signer_sk = s_sk.as_secret_key();
    let signer_acc = signer_pk.account_id();

    let sig = multisign_transaction(&ms_tx, &signer_acc, signer_pk, signer_sk).unwrap();

    let mut signer_obj = STObject::new();
    signer_obj.set_account(sf::ACCOUNT, signer_acc).unwrap();
    signer_obj
        .set_vl(sf::SIGNING_PUB_KEY, signer_pk.as_bytes().to_vec())
        .unwrap();
    signer_obj
        .set_vl(sf::TXN_SIGNATURE, sig.as_bytes().to_vec())
        .unwrap();
    let mut signers = STArray::new();
    signers.push(sf::SIGNER, signer_obj).unwrap();
    ms_tx.set_array(sf::SIGNERS, signers).unwrap();

    // Signing serialization omits Signers array
    let ms_bytes = multisign_bytes(&ms_tx, &signer_acc).unwrap();
    assert_eq!(&ms_bytes[..4], &HashPrefix::TxMultiSign.as_bytes());
    assert_eq!(&ms_bytes[ms_bytes.len() - 20..], signer_acc.as_bytes());
    assert!(!multisign_digest(&ms_tx, &signer_acc).unwrap().is_zero());
    assert!(verify_multisigner(&ms_tx, &signer_acc, signer_pk, sig.as_bytes()).unwrap());

    // Roundtrip serialized multisigned tx
    let wire = serialize(&ms_tx).unwrap();
    let decoded = deserialize(&wire).unwrap();
    assert_eq!(decoded, ms_tx);
    assert!(verify_multisigner(&decoded, &signer_acc, signer_pk, sig.as_bytes()).unwrap());
}

#[test]
fn vector_2_stvalidation_kpayload8() {
    let k_payload8_hex = "228000000126034BEA97292647311A51531F1A4EBB43196916F83EEA5C779408190B4B408CDEB87939F39D667B12CA975017210BABBC8CB7FB4549ED1E07B4FBC5F2FB672D18A6433528EBD9063EB38BC2E07321029D19FB0940E5C0D85873FA711999944A687D129DA5C33E928C2751FC1B31EB3276473045022100DD29DCAC825EF9E22D260395C2113A2A83EEA02B9F2A51BD6BF783CE4A7C522902205245B90757EFB26C69C547CAE27600FC35465D1964CECA88A12A20CF3CF9CECF";
    let raw = hex::decode(k_payload8_hex).unwrap();
    assert_eq!(raw.len(), 190);

    let val = deserialize(&raw).unwrap();
    assert_eq!(
        val.get_u32(&sf::FLAGS),
        Some(VF_FULL_VALIDATION | VF_FULLY_CANONICAL_SIG)
    );
    assert_eq!(val.get_u32(&sf::LEDGER_SEQUENCE), Some(55_306_903));
    assert_eq!(val.get_u32(&sf::SIGNING_TIME), Some(642_199_834));
    assert_eq!(
        val.get_h256(&sf::LEDGER_HASH).unwrap().to_string(),
        "531F1A4EBB43196916F83EEA5C779408190B4B408CDEB87939F39D667B12CA97"
    );
    assert_eq!(
        val.get_h256(&sf::CONSENSUS_HASH).unwrap().to_string(),
        "210BABBC8CB7FB4549ED1E07B4FBC5F2FB672D18A6433528EBD9063EB38BC2E0"
    );

    // Re-serialize matches exact 190B hex
    let reserialized = serialize(&val).unwrap();
    assert_eq!(hex::encode_upper(&reserialized), k_payload8_hex);

    // Signing body (Signature stripped) matches exact 117B hex
    let signing_body = serialize_for_signing(&val).unwrap();
    assert_eq!(signing_body.len(), 117);
    assert_eq!(
        hex::encode_upper(&signing_body),
        "228000000126034BEA97292647311A51531F1A4EBB43196916F83EEA5C779408190B4B408CDEB87939F39D667B12CA975017210BABBC8CB7FB4549ED1E07B4FBC5F2FB672D18A6433528EBD9063EB38BC2E07321029D19FB0940E5C0D85873FA711999944A687D129DA5C33E928C2751FC1B31EB32"
    );

    // VAL\0 signing digest matches exact expected hash
    let val_digest = signing_digest(&val, HashPrefix::Validation).unwrap();
    assert_eq!(
        val_digest.to_string(),
        "25498AF5C457C3BFC3C6F1301F21265CD1080E43323358A26C9F0864830B924C"
    );

    // Cryptographic verification of rippled's kPayload8 signature!
    assert!(verify_validation_signature(&val).unwrap());

    // Sign and verify our own STValidation
    let node_seed = Seed::from_passphrase("validator-node-1");
    let (npk, nsk) = node_seed.derive_node_keypair(KeyType::Secp256k1).unwrap();
    let mut own_val = STObject::new();
    own_val.set_u32(sf::FLAGS, VF_FULL_VALIDATION).unwrap();
    own_val.set_u32(sf::LEDGER_SEQUENCE, 100).unwrap();
    own_val.set_u32(sf::SIGNING_TIME, 700_000_000).unwrap();
    own_val
        .set_h256(sf::LEDGER_HASH, Hash256::from([0xAA; 32]))
        .unwrap();
    own_val
        .set_h256(sf::CONSENSUS_HASH, Hash256::from([0xBB; 32]))
        .unwrap();
    sign_validation(&mut own_val, npk.as_public_key(), nsk.as_secret_key()).unwrap();
    assert!(own_val.is_flag(VF_FULLY_CANONICAL_SIG));
    assert!(verify_validation_signature(&own_val).unwrap());
}

#[test]
fn vector_3_staccount_default_and_zero_account() {
    let mut default_obj = STObject::new();
    default_obj.set_account_opt(sf::ACCOUNT, None).unwrap();
    let wire_default = serialize(&default_obj).unwrap();
    assert_eq!(hex::encode_upper(&wire_default), "8100");
    let dec_default = deserialize(&wire_default).unwrap();
    assert_eq!(dec_default.get_account(&sf::ACCOUNT), None);

    let mut zero_obj = STObject::new();
    zero_obj.set_account(sf::ACCOUNT, AccountId::ZERO).unwrap();
    let wire_zero = serialize(&zero_obj).unwrap();
    assert_eq!(
        hex::encode_upper(&wire_zero),
        "81140000000000000000000000000000000000000000"
    );
    let dec_zero = deserialize(&wire_zero).unwrap();
    assert_eq!(dec_zero.get_account(&sf::ACCOUNT), Some(AccountId::ZERO));

    // Reject invalid STAccount VL size 16
    let mut bad_acc = vec![0x81, 0x10];
    bad_acc.extend_from_slice(&[0x11; 16]);
    assert!(matches!(
        deserialize(&bad_acc),
        Err(CodecError::InvalidValueLength {
            field: "Account",
            expected: 20,
            actual: 16
        })
    ));
}

#[test]
fn vector_4_stamount_get_rate_round_to_scale_and_underflow() {
    let no_iss_curr = Currency::NO_CURRENCY;
    let zero_acc = AccountId::ZERO;

    let xrp1 = STAmount::xrp(1).unwrap();
    let xrp10 = STAmount::xrp(10).unwrap();
    let no1 = STAmount::iou(1, 0, no_iss_curr, zero_acc).unwrap();
    let no10 = STAmount::iou(10, 0, no_iss_curr, zero_acc).unwrap();

    let expected_1_over_10 = ((100u64 - 14) << 56) | 1_000_000_000_000_000u64;
    let expected_10_over_1 = ((100u64 - 16) << 56) | 1_000_000_000_000_000u64;

    assert_eq!(STAmount::get_rate(&xrp1, &xrp10), expected_1_over_10);
    assert_eq!(STAmount::get_rate(&xrp10, &xrp1), expected_10_over_1);
    assert_eq!(STAmount::get_rate(&no1, &no10), expected_1_over_10);
    assert_eq!(STAmount::get_rate(&no10, &no1), expected_10_over_1);
    assert_eq!(STAmount::get_rate(&no1, &xrp10), expected_1_over_10);
    assert_eq!(STAmount::get_rate(&no10, &xrp1), expected_10_over_1);
    assert_eq!(STAmount::get_rate(&xrp1, &no10), expected_1_over_10);
    assert_eq!(STAmount::get_rate(&xrp10, &no1), expected_10_over_1);

    // roundSelf test vectors: (n / d) * m == (n * m) / d
    let round_self = |amt: STAmount| -> STAmount {
        if amt.is_native() {
            return amt;
        }
        let mut m = amt.mantissa();
        let digits = m % 1_000_000_000;
        if digits == 1 {
            m -= 1;
            STAmount::iou_from_u64(
                m,
                i32::from(amt.exponent()),
                amt.is_negative(),
                no_iss_curr,
                zero_acc,
            )
            .unwrap()
        } else if digits == 999_999_999 {
            m += 1;
            STAmount::iou_from_u64(
                m,
                i32::from(amt.exponent()),
                amt.is_negative(),
                no_iss_curr,
                zero_acc,
            )
            .unwrap()
        } else {
            amt
        }
    };

    let no_issue = Some(Issue::Iou {
        currency: no_iss_curr,
        issuer: zero_acc,
    });
    for (n, d, m) in [
        (1, 3, 3),
        (2, 3, 9),
        (1, 7, 21),
        (1, 2, 4),
        (3, 9, 18),
        (7, 11, 44),
    ] {
        let quot = STAmount::xrp(n)
            .unwrap()
            .div(&STAmount::xrp(d).unwrap(), no_issue)
            .unwrap();
        let res = round_self(
            quot.mul(
                &STAmount::iou(i128::from(m), 0, no_iss_curr, zero_acc).unwrap(),
                no_issue,
            )
            .unwrap(),
        );
        let cmp = STAmount::iou(i128::from((n * m) / d), 0, no_iss_curr, zero_acc).unwrap();
        assert_eq!(res, cmp, "roundTest failed for ({n}, {d}, {m})");
    }

    // Underflow tests
    let big_native = STAmount::xrp(K_MP_TOKEN - 1).unwrap();
    let big_val = STAmount::iou_from_u64(
        (MIN_IOU_MANTISSA + MAX_IOU_MANTISSA) / 2,
        i32::from(MAX_IOU_EXP - 1),
        false,
        no_iss_curr,
        zero_acc,
    )
    .unwrap();
    let small_val = STAmount::iou_from_u64(
        (MIN_IOU_MANTISSA + MAX_IOU_MANTISSA) / 2,
        i32::from(MIN_IOU_EXP + 1),
        false,
        no_iss_curr,
        zero_acc,
    )
    .unwrap();

    assert!(small_val.mul(&small_val, no_issue).unwrap().is_zero());
    assert!(small_val.div(&big_val, no_issue).unwrap().is_zero());
    assert!(small_val.div(&big_val, Some(Issue::Xrp)).unwrap().is_zero());
    assert!(small_val
        .div(&big_native, Some(Issue::Xrp))
        .unwrap()
        .is_zero());
    assert_eq!(STAmount::get_rate(&small_val, &big_val), 0);
    assert_eq!(STAmount::get_rate(&big_val, &small_val), 0);

    // testMPTGetRate cases (Number fallback on huge integral numerators)
    let usd = Currency::from_iso("USD").unwrap();
    let alice = AccountId::from_bytes([0x01; 20]);
    let mut mpt_id = [0u8; 24];
    mpt_id[3] = 1;
    mpt_id[4..24].copy_from_slice(alice.as_bytes());
    let dust = STAmount::iou_from_u64(1_000_000_000_000_000, -22, false, usd, alice).unwrap();
    let large_mpt = STAmount::mpt(184_467_440_737_095_516, false, mpt_id).unwrap();
    let rate_val = STAmount::amount_from_quality(STAmount::get_rate(&dust, &large_mpt)).unwrap();
    assert!(!rate_val.is_zero());
    assert!(!rate_val.is_negative());

    let one = STAmount::iou_from_u64(1_000_000_000_000_000, -15, false, usd, alice).unwrap();
    let huge_mpt = STAmount::mpt(5_000_000_000_000_000_000, false, mpt_id).unwrap();
    assert_eq!(
        STAmount::amount_from_quality(STAmount::get_rate(&one, &huge_mpt)).unwrap(),
        STAmount::iou_from_u64(5_000_000_000_000_000, 3, false, no_iss_curr, zero_acc).unwrap()
    );
    let huge_xrp = STAmount::xrp(95_000_000_000_000_000).unwrap();
    let got = STAmount::amount_from_quality(STAmount::get_rate(&one, &huge_xrp)).unwrap();
    let nudged =
        STAmount::iou_from_u64(9_500_000_000_000_000, 1, false, no_iss_curr, zero_acc).unwrap();
    // MPTokensV2 is off, so the digit-drop must not apply. rippled pins the
    // inequality in STAmount_test.cpp under no-MPTokensV2 rules.
    assert_ne!(got, nudged);

    // roundToScale tie-to-even test
    let sub_ulp = STAmount::iou_from_u64(1_000_000_000_000_000, -31, false, usd, alice).unwrap();
    let half_ulp = STAmount::iou_from_u64(5_000_000_000_000_000, -30, false, usd, alice).unwrap();
    let just_above_half =
        STAmount::iou_from_u64(6_000_000_000_000_000, -30, false, usd, alice).unwrap();
    let one_ulp = STAmount::iou_from_u64(1_000_000_000_000_000, -29, false, usd, alice).unwrap();

    assert!(sub_ulp.is_zero_at_scale(-14));
    assert!(half_ulp.is_zero_at_scale(-14));
    assert!(!just_above_half.is_zero_at_scale(-14));
    assert!(!one_ulp.is_zero_at_scale(-14));
    assert_eq!(
        just_above_half
            .round_to_scale(-14, RoundingMode::ToNearest)
            .unwrap(),
        one_ulp
    );

    // mul_round / div_round underflow snap to smallest positive
    let one_mpt = STAmount::mpt(1, false, mpt_id).unwrap();
    let huge_iou = STAmount::iou_from_u64(
        MIN_IOU_MANTISSA,
        i32::from(MAX_IOU_EXP),
        false,
        no_iss_curr,
        zero_acc,
    )
    .unwrap();
    let smallest_usd =
        STAmount::iou_from_u64(MIN_IOU_MANTISSA, i32::from(MIN_IOU_EXP), false, usd, alice)
            .unwrap();
    assert_eq!(
        one_mpt
            .div_round(&huge_iou, Some(Issue::iou(usd, alice).unwrap()), true)
            .unwrap(),
        smallest_usd
    );
    assert_eq!(
        one_mpt
            .div_round_strict(&huge_iou, Some(Issue::iou(usd, alice).unwrap()), true)
            .unwrap(),
        smallest_usd
    );

    // Wire validation edges
    assert!(STAmount::xrp(K_MAX_NATIVE_N).unwrap().is_legal_net());
    assert!(!STAmount::xrp(K_MAX_NATIVE_N + 1).unwrap().is_legal_net());
    // IOU rejecting isXRP currency or issuer on wire
    let mut bad_iou = [0u8; 48];
    bad_iou[..8].copy_from_slice(&0x8000_0000_0000_0000u64.to_be_bytes());
    assert!(STAmount::decode(&mut bad_iou.as_slice()).is_err());
    bad_iou[8..28].copy_from_slice(usd.as_bytes());
    assert!(STAmount::decode(&mut bad_iou.as_slice()).is_err());
}

#[test]
fn vector_5_stissue_xrp_iou_and_mpt() {
    let mut buf = Vec::new();
    Issue::Xrp.encode(&mut buf).unwrap();
    assert_eq!(
        hex::encode_upper(&buf),
        "0000000000000000000000000000000000000000"
    );
    assert_eq!(Issue::decode(&mut buf.as_slice()).unwrap(), Issue::Xrp);

    let alice_bytes = hex::decode("AE123A8556F3CF91154711376AFB0F894F832B3D").unwrap();
    let alice = AccountId::from_slice(&alice_bytes).unwrap();
    let usd = Currency::from_iso("USD").unwrap();
    let iou_issue = Issue::iou(usd, alice).unwrap();
    buf.clear();
    iou_issue.encode(&mut buf).unwrap();
    assert_eq!(
        hex::encode_upper(&buf),
        "0000000000000000000000005553440000000000AE123A8556F3CF91154711376AFB0F894F832B3D"
    );
    assert_eq!(Issue::decode(&mut buf.as_slice()).unwrap(), iou_issue);

    // MPT seq = 0x01020304 + alice
    let mut mpt_id = [0u8; 24];
    mpt_id[0..4].copy_from_slice(&0x0102_0304u32.to_be_bytes());
    mpt_id[4..24].copy_from_slice(alice.as_bytes());
    let mpt_issue = Issue::mpt(mpt_id);
    buf.clear();
    mpt_issue.encode(&mut buf).unwrap();
    assert_eq!(
        hex::encode_upper(&buf),
        "AE123A8556F3CF91154711376AFB0F894F832B3D000000000000000000000000000000000000000104030201"
    );
    assert_eq!(Issue::decode(&mut buf.as_slice()).unwrap(), mpt_issue);
}

#[test]
fn vector_6_malformed_payloads() {
    // 1. Array with duplicate field inside element: F5 (Template) E9 (TemplateEntry) 12 AB CD 12 FE DC E1 F1
    let arr_dup = hex::decode("F5E912ABCD12FEDCE1F1").unwrap();
    assert_eq!(
        deserialize_with_options(&arr_dup, false),
        Err(CodecError::DuplicateField("TransactionType"))
    );

    // 2. Object with duplicate nested object: E2 E1 E2 E1
    let obj_dup = hex::decode("E2E1E2E1").unwrap();
    assert_eq!(
        deserialize_with_options(&obj_dup, false),
        Err(CodecError::DuplicateField("TransactionMetaData"))
    );
    assert_eq!(
        deserialize(&obj_dup),
        Err(CodecError::NonCanonicalFieldOrder)
    );

    // 3. Uncommon name byte 0 -> InvalidFieldHeader
    assert!(matches!(
        decode_header(&mut [0x10u8, 0x00].as_slice()),
        Err(CodecError::InvalidFieldHeader {
            type_code: 1,
            field_code: 0
        })
    ));

    // 4. VL invalid 0xFF and > 918744
    assert_eq!(
        decode_vl_len(&mut [0xFFu8].as_slice()),
        Err(CodecError::InvalidVlLength)
    );
    let mut big_vl = Vec::new();
    assert!(matches!(
        encode_vl_len(918_745, &mut big_vl),
        Err(CodecError::VlLengthTooLarge(918_745))
    ));

    // 5. STVector256 non-multiple of 32 bytes
    let mut bad_vec256 = hex::decode("01131F").unwrap(); // (19, 1) Indexes with VL len 31
    bad_vec256.extend_from_slice(&[0u8; 31]);
    assert!(matches!(
        deserialize(&bad_vec256),
        Err(CodecError::InvalidValueLength {
            field: "Indexes",
            expected: 32,
            actual: 31,
        })
    ));

    // 6. Array terminator 0xF1 inside STObject and 0xE1 at array level
    assert_eq!(deserialize(&[0xF1]), Err(CodecError::UnexpectedTerminator));
    assert_eq!(
        deserialize(&[0xF8, 0xE1]),
        Err(CodecError::UnexpectedTerminator)
    );
}

#[test]
fn all_19_sttypes_binary_and_json_roundtrip() {
    use xrpl_codec::{Hash128, Hash160, Hash192, STNumber};

    let alice = AccountId::from_base58("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh").unwrap();
    let bob = AccountId::from_base58("rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe").unwrap();
    let usd = Currency::from_iso("USD").unwrap();
    let eur = Currency::from_iso("EUR").unwrap();

    let mut mpt_id = [0u8; 24];
    mpt_id[0..4].copy_from_slice(&42u32.to_be_bytes());
    mpt_id[4..24].copy_from_slice(alice.as_bytes());

    let mut obj = STObject::new();
    obj.set_u8(sf::CLOSE_RESOLUTION, 30).unwrap();
    obj.set_u16(sf::TRANSACTION_TYPE, TransactionType::OfferCreate.as_u16())
        .unwrap();
    obj.set_u32(sf::SEQUENCE, 7).unwrap();
    obj.set_u64(sf::BASE_FEE, 10).unwrap();
    obj.set_u64(sf::MAXIMUM_AMOUNT, 9_999_999).unwrap();
    obj.set_i32(sf::LOAN_SCALE, -4).unwrap();
    obj.set_h128(sf::EMAIL_HASH, Hash128::from([0x12; 16]))
        .unwrap();
    obj.set_h160(sf::TAKER_PAYS_CURRENCY, Hash160::from(*usd.as_bytes()))
        .unwrap();
    obj.set_h192(sf::MPTOKEN_ISSUANCE_ID, Hash192::from(mpt_id))
        .unwrap();
    obj.set_h256(sf::PARENT_HASH, Hash256::from([0xAB; 32]))
        .unwrap();
    obj.set_amount(sf::AMOUNT, STAmount::mpt(500, false, mpt_id).unwrap())
        .unwrap();
    obj.set_vl(sf::DOMAIN, b"example.com".to_vec()).unwrap();
    obj.set_account(sf::ACCOUNT, alice).unwrap();
    obj.set_number(sf::NUMBER, STNumber::new(12345, -2))
        .unwrap();
    obj.set_pathset(sf::PATHS, PathSet(vec![vec![PathStep::account(bob)]]))
        .unwrap();
    obj.set_vector256(
        sf::AMENDMENTS,
        vec![Hash256::from([0x01; 32]), Hash256::from([0x02; 32])],
    )
    .unwrap();
    obj.set_issue(sf::ASSET, Issue::iou(usd, alice).unwrap())
        .unwrap();
    obj.set_issue(sf::ASSET2, Issue::mpt(mpt_id)).unwrap();
    obj.set_currency(sf::BASE_ASSET, usd).unwrap();
    obj.set_currency(sf::QUOTE_ASSET, eur).unwrap();

    let mut inner = STObject::new();
    inner.set_account(sf::ACCOUNT, bob).unwrap();
    inner.set_u16(sf::SIGNER_WEIGHT, 2).unwrap();
    let mut arr = STArray::new();
    arr.push(sf::SIGNER_ENTRY, inner.clone()).unwrap();
    obj.set_object(sf::NEW_FIELDS, inner).unwrap();
    obj.set_array(sf::SIGNER_ENTRIES, arr).unwrap();

    // Binary roundtrip
    let wire = serialize(&obj).unwrap();
    let decoded = deserialize(&wire).unwrap();
    assert_eq!(decoded, obj);

    // JSON roundtrip
    let j = stobject_to_json(&obj).unwrap();
    let from_j = stobject_from_json(&j).unwrap();
    assert_eq!(from_j, obj);
}

#[test]
fn alternating_object_array_nesting_depth_10_vs_11() {
    // Mirrors STTx_test.cpp:1445-1507 (4 pairs = 9 levels passes; 5 pairs = 11 levels fails)
    let mut inner = STObject::new();
    inner
        .set_h256(sf::TRANSACTION_HASH, Hash256::from([42u8; 32]))
        .unwrap();

    for _ in 0..4 {
        let mut outer = STObject::new();
        outer
            .set_h256(sf::TRANSACTION_HASH, Hash256::from([42u8; 32]))
            .unwrap();
        let mut arr = STArray::new();
        arr.push(sf::TEMPLATE_ENTRY, inner).unwrap();
        outer.set_array(sf::TEMPLATE, arr).unwrap();
        inner = outer;
    }

    let ok_wire = serialize(&inner).unwrap();
    assert!(deserialize(&ok_wire).is_ok());

    // Add one more outer -> array -> inner level (depth 11 > 10)
    let mut too_deep = STObject::new();
    too_deep
        .set_h256(sf::TRANSACTION_HASH, Hash256::from([42u8; 32]))
        .unwrap();
    let mut arr = STArray::new();
    arr.push(sf::TEMPLATE_ENTRY, inner).unwrap();
    too_deep.set_array(sf::TEMPLATE, arr).unwrap();
    assert_eq!(serialize(&too_deep), Err(CodecError::MaxDepthExceeded));
}

#[test]
fn comprehensive_objects_and_json_roundtrips() {
    let alice = AccountId::from_base58("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh").unwrap();
    let bob = AccountId::from_base58("rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe").unwrap();
    let usd = Currency::from_iso("USD").unwrap();

    // OfferCreate + Payment with PathSet + Memos + Metadata + JSON roundtrip
    let mut payment = STObject::new();
    payment
        .set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
        .unwrap();
    payment.set_u32(sf::FLAGS, 0x8000_0000).unwrap();
    payment.set_u32(sf::SEQUENCE, 10).unwrap();
    payment
        .set_amount(sf::AMOUNT, STAmount::iou(125, -1, usd, bob).unwrap())
        .unwrap();
    payment
        .set_amount(sf::FEE, STAmount::xrp(12).unwrap())
        .unwrap();
    payment.set_account(sf::ACCOUNT, alice).unwrap();
    payment.set_account(sf::DESTINATION, bob).unwrap();
    payment
        .set_pathset(
            sf::PATHS,
            PathSet(vec![vec![PathStep::currency_issuer(usd, Some(alice))]]),
        )
        .unwrap();

    let mut memo_inner = STObject::new();
    memo_inner
        .set_vl(sf::MEMO_DATA, b"hello xrpl".to_vec())
        .unwrap();
    let mut memos = STArray::new();
    memos.push(sf::MEMO, memo_inner).unwrap();
    payment.set_array(sf::MEMOS, memos).unwrap();

    let wire = serialize(&payment).unwrap();
    assert_eq!(deserialize(&wire).unwrap(), payment);

    let j = stobject_to_json(&payment).unwrap();
    assert_eq!(j["TransactionType"], json!("Payment"));
    assert_eq!(j["Fee"], json!("12"));
    assert_eq!(j["Amount"]["value"], json!("12.5"));
    assert_eq!(j["Amount"]["currency"], json!("USD"));
    let from_j = stobject_from_json(&j).unwrap();
    assert_eq!(from_j, payment);

    // TransactionMetaData with TransactionResult = tesSUCCESS and AffectedNodes
    let mut new_fields = STObject::new();
    new_fields.set_account(sf::ACCOUNT, bob).unwrap();
    new_fields
        .set_amount(sf::BALANCE, STAmount::xrp(10_000_000).unwrap())
        .unwrap();
    let mut created_node = STObject::new();
    created_node
        .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
        .unwrap();
    created_node
        .set_h256(sf::LEDGER_INDEX, Hash256::from([0x33; 32]))
        .unwrap();
    created_node.set_object(sf::NEW_FIELDS, new_fields).unwrap();

    let mut affected = STArray::new();
    affected.push(sf::CREATED_NODE, created_node).unwrap();

    let mut meta = STObject::new();
    meta.set_u8(sf::TRANSACTION_RESULT, 0).unwrap();
    meta.set_u32(sf::TRANSACTION_INDEX, 0).unwrap();
    meta.set_array(sf::AFFECTED_NODES, affected).unwrap();

    let meta_wire = serialize(&meta).unwrap();
    assert_eq!(deserialize(&meta_wire).unwrap(), meta);
    let meta_json = stobject_to_json(&meta).unwrap();
    assert_eq!(meta_json["TransactionResult"], json!("tesSUCCESS"));
    assert_eq!(
        meta_json["AffectedNodes"][0]["CreatedNode"]["LedgerEntryType"],
        json!("AccountRoot")
    );
    assert_eq!(stobject_from_json(&meta_json).unwrap(), meta);

    // UInt64 hex vs kSmdBaseTen
    let mut mpt_iss = STObject::new();
    mpt_iss.set_u64(sf::OWNER_NODE, 255).unwrap();
    mpt_iss.set_u64(sf::MAXIMUM_AMOUNT, 1_000_000).unwrap();
    let mpt_json = stobject_to_json(&mpt_iss).unwrap();
    assert_eq!(mpt_json["OwnerNode"], json!("ff"));
    assert_eq!(mpt_json["MaximumAmount"], json!("1000000"));
    assert_eq!(stobject_from_json(&mpt_json).unwrap(), mpt_iss);

    // STAmount JSON helpers
    let amt = STAmount::xrp(1_000_000).unwrap();
    assert_eq!(amount_to_json(&amt), json!("1000000"));
    assert_eq!(amount_from_json(&json!("1000000")).unwrap(), amt);

    // Proposal PRP\0 digest
    let prev = Hash256::from([0x11; 32]);
    let pos = Hash256::from([0x22; 32]);
    let prp_bytes = proposal_signing_bytes(5, 750_000_000, &prev, &pos);
    assert_eq!(&prp_bytes[..4], b"PRP\0");
    assert_eq!(
        proposal_signing_digest(5, 750_000_000, &prev, &pos),
        Hash256::sha512_half(&prp_bytes)
    );
}

#[test]
fn regression_extreme_exponents_do_not_panic() {
    let usd = Currency::from_iso("USD").unwrap();
    let alice = AccountId::from_base58("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh").unwrap();
    let alice_str = alice.to_base58();

    for extreme in [
        "1.5e-2147483648",
        "1e-2147483648",
        "10000000000000000000e2147483647",
        "9223372036854775808e2147483647",
        "1e2147483648",
        "1e99999999999999999999",
    ] {
        assert!(amount_from_json(&json!(extreme)).is_err(), "{extreme}");
        assert!(
            amount_from_json(&json!({
                "value": extreme,
                "currency": "USD",
                "issuer": alice_str,
            }))
            .is_err(),
            "{extreme}"
        );
        assert!(
            STAmount::parse_iou_str(extreme, usd, alice).is_err(),
            "{extreme}"
        );
        assert!(
            stobject_from_json(&json!({ "Number": extreme })).is_err(),
            "{extreme}"
        );
    }

    // Valid i32::MAX / -i32::MAX exponent strings must not panic: IOU flushes to zero on underflow.
    let tiny = STAmount::parse_iou_str("1.5e-2147483647", usd, alice).unwrap();
    assert!(tiny.is_zero());
    let tiny2 = STAmount::parse_iou_str("1e-2147483647", usd, alice).unwrap();
    assert!(tiny2.is_zero());

    let num_obj = stobject_from_json(&json!({ "Number": "1e-2147483647" })).unwrap();
    assert_eq!(
        num_obj.get_number(&sf::NUMBER).unwrap().exponent,
        -2_147_483_647
    );
}

#[test]
fn regression_xrp_61bit_wire_bounds_and_mul_overflow() {
    let max_wire = K_MP_TOKEN - 1; // 0x1FFF_FFFF_FFFF_FFFF
    let ok_xrp = STAmount::xrp(max_wire).unwrap();

    let mut obj = STObject::new();
    obj.set_u16(sf::TRANSACTION_TYPE, TransactionType::Payment.as_u16())
        .unwrap();
    obj.set_amount(sf::FEE, ok_xrp).unwrap();
    obj.set_h256(sf::PARENT_HASH, Hash256::from([0xAA; 32]))
        .unwrap();
    let wire = serialize(&obj).unwrap();
    assert_eq!(deserialize(&wire).unwrap(), obj);

    let ok_neg = STAmount::xrp_signed(-(max_wire as i64)).unwrap();
    let mut neg_wire = Vec::new();
    ok_neg.encode(&mut neg_wire).unwrap();
    assert_eq!(STAmount::decode(&mut neg_wire.as_slice()).unwrap(), ok_neg);

    // Reject >= K_MP_TOKEN across constructors, encode, add, and mul
    for bad in [
        K_MP_TOKEN,
        K_MP_TOKEN + 1,
        K_MAX_NATIVE,
        0x8000_0000_0000_0001,
    ] {
        assert!(STAmount::xrp(bad).is_err());
        let raw = STAmount::Xrp {
            drops: bad,
            negative: false,
        };
        let mut buf = Vec::new();
        assert!(raw.encode(&mut buf).is_err());
        assert!(raw.canonicalize().is_err());
    }
    assert!(STAmount::xrp_signed(i64::MAX).is_err());
    assert!(STAmount::xrp_signed(-(K_MP_TOKEN as i64)).is_err());

    // STAmount::mul overflow check (`2_095_475_792 * 8_589_934_591 > K_MAX_NATIVE > K_MP_TOKEN`)
    let a = STAmount::xrp(2_095_475_792).unwrap();
    let b = STAmount::xrp(8_589_934_591).unwrap();
    assert_eq!(a.mul(&b, None), Err(CodecError::AmountOverflow));
    assert_eq!(
        ok_xrp.add(&STAmount::xrp(1).unwrap()),
        Err(CodecError::AmountOverflow)
    );
}

#[test]
fn regression_negative_directed_rounding_underflow() {
    let usd = Currency::from_iso("USD").unwrap();
    let alice = AccountId::from_bytes([0x01; 20]);
    let mut mpt_id = [0u8; 24];
    mpt_id[3] = 7;
    mpt_id[4..24].copy_from_slice(alice.as_bytes());
    let mpt_issue = Some(Issue::mpt(mpt_id));

    let neg_one_mpt = STAmount::mpt(1, true, mpt_id).unwrap();
    let pos_one_mpt = STAmount::mpt(1, false, mpt_id).unwrap();
    let tiny_iou = STAmount::iou(1, -25, usd, alice).unwrap();
    let huge_iou = STAmount::iou(1, 25, usd, alice).unwrap();

    // Negative * positive with round_up=true (away from zero -> -1)
    assert_eq!(
        neg_one_mpt.mul_round(&tiny_iou, mpt_issue, true).unwrap(),
        neg_one_mpt
    );
    assert_eq!(
        neg_one_mpt
            .mul_round_strict(&tiny_iou, mpt_issue, true)
            .unwrap(),
        neg_one_mpt
    );
    assert_eq!(
        neg_one_mpt.div_round(&huge_iou, mpt_issue, true).unwrap(),
        neg_one_mpt
    );
    assert_eq!(
        neg_one_mpt
            .div_round_strict(&huge_iou, mpt_issue, true)
            .unwrap(),
        neg_one_mpt
    );

    // Negative * positive with round_up=false (toward +inf -> 0)
    assert!(neg_one_mpt
        .mul_round(&tiny_iou, mpt_issue, false)
        .unwrap()
        .is_zero());
    assert!(neg_one_mpt
        .div_round(&huge_iou, mpt_issue, false)
        .unwrap()
        .is_zero());

    // Positive with round_up=true -> +1, round_up=false -> 0
    assert_eq!(
        pos_one_mpt.mul_round(&tiny_iou, mpt_issue, true).unwrap(),
        pos_one_mpt
    );
    assert!(pos_one_mpt
        .mul_round(&tiny_iou, mpt_issue, false)
        .unwrap()
        .is_zero());

    // Also exercise u128 intermediate in canonicalize_round_legacy / strict
    let max_net_xrp = STAmount::xrp(K_MAX_NATIVE_N).unwrap();
    let iou_one = STAmount::iou(1, 0, usd, alice).unwrap();
    // Legacy mul_round adds +10 when offset == -1, pushing K_MAX_NATIVE_N to K_MAX_NATIVE_N + 1 (overflow),
    // while mul_round_strict adds +9 when had_remainder == false, preserving exact K_MAX_NATIVE_N.
    assert_eq!(
        max_net_xrp.mul_round(&iou_one, Some(Issue::Xrp), true),
        Err(CodecError::AmountOverflow)
    );
    assert_eq!(
        max_net_xrp
            .mul_round_strict(&iou_one, Some(Issue::Xrp), true)
            .unwrap(),
        max_net_xrp
    );
    // Near u64::MAX intermediate before /10 must not overflow u64 in +9/+10 step
    let near_u64_div10 = STAmount::xrp(1_844_674_407_370_955_161).unwrap();
    let tenth = STAmount::iou(1, -1, usd, alice).unwrap();
    assert_eq!(
        near_u64_div10.mul_round(&tenth, Some(Issue::Xrp), true),
        Err(CodecError::AmountOverflow)
    );
    assert_eq!(
        near_u64_div10.mul_round_strict(&tenth, Some(Issue::Xrp), true),
        Err(CodecError::AmountOverflow)
    );
}

#[test]
fn regression_single_step_iou_canonicalization() {
    let usd = Currency::from_iso("USD").unwrap();
    let alice = AccountId::from_bytes([0x11; 20]);

    let a = STAmount::parse_iou_str("1000000000000001.49999", usd, alice).unwrap();
    assert_eq!(a.mantissa(), 1_000_000_000_000_001);
    assert_eq!(a.exponent(), 0);
    assert!(!a.is_negative());

    let b = STAmount::parse_iou_str("-1000000000000003.499999", usd, alice).unwrap();
    assert_eq!(b.mantissa(), 1_000_000_000_000_003);
    assert_eq!(b.exponent(), 0);
    assert!(b.is_negative());

    let c = STAmount::parse_iou_str("9999999999999999.4999", usd, alice).unwrap();
    assert_eq!(c.mantissa(), 9_999_999_999_999_999);
    assert_eq!(c.exponent(), 0);

    // > 38 significant digits: still single-step rounded accurately
    let d = STAmount::parse_iou_str(
        "1000000000000001.4999999999999999999999999999999999999999",
        usd,
        alice,
    )
    .unwrap();
    assert_eq!(d.mantissa(), 1_000_000_000_000_001);
    assert_eq!(d.exponent(), 0);

    // > 38 digits just above tie (even mantissa + trailing nonzero sticky bit)
    let e = STAmount::parse_iou_str(
        "1000000000000000.5000000000000000000000000000000000000001",
        usd,
        alice,
    )
    .unwrap();
    assert_eq!(e.mantissa(), 1_000_000_000_000_001);
    assert_eq!(e.exponent(), 0);

    // Exact ties: tie-to-even
    let even_tie = STAmount::parse_iou_str("1000000000000000.5", usd, alice).unwrap();
    assert_eq!(even_tie.mantissa(), 1_000_000_000_000_000);
    let odd_tie = STAmount::parse_iou_str("1000000000000001.5", usd, alice).unwrap();
    assert_eq!(odd_tie.mantissa(), 1_000_000_000_000_002);

    // Direct u128 canonicalize_iou
    let u = canonicalize_iou(false, 10_000_000_000_000_014_999, 0).unwrap();
    assert_eq!(u.mantissa, 1_000_000_000_000_001);
    assert_eq!(u.exponent, 4);
}

#[test]
fn regression_json_amount_and_stissue_parity() {
    let usd = Currency::from_iso("USD").unwrap();
    let alice = AccountId::from_base58("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh").unwrap();

    // Scientific integral XRP strings
    assert_eq!(
        amount_from_json(&json!("3.14e2")).unwrap(),
        STAmount::xrp(314).unwrap()
    );
    assert_eq!(
        amount_from_json(&json!("-3.14e2")).unwrap(),
        STAmount::xrp_signed(-314).unwrap()
    );
    assert_eq!(amount_from_json(&json!("0")).unwrap(), STAmount::zero_xrp());
    assert_eq!(
        amount_from_json(&json!("-0")).unwrap(),
        STAmount::zero_xrp()
    );

    // Reject fractional XRP strings
    for frac_xrp in ["0.0", "1000e-2", "3.14", "1.5e-1"] {
        assert!(amount_from_json(&json!(frac_xrp)).is_err(), "{frac_xrp}");
    }

    // Reject kReNumber grammar violations (leading zeros, dangling dots, malformed exponents)
    for bad_num in ["001", "000.0", ".1", "1.", "1.e3", "", "e", "1e", "e2"] {
        assert!(amount_from_json(&json!(bad_num)).is_err(), "{bad_num}");
        assert!(
            STAmount::parse_iou_str(bad_num, usd, alice).is_err(),
            "{bad_num}"
        );
    }

    // Reject zero-account IOU issuer in amount_from_json
    assert!(amount_from_json(&json!({
        "value": "10",
        "currency": "USD",
        "issuer": AccountId::ZERO.to_base58(),
    }))
    .is_err());

    // Reject mixed mpt_issuance_id + currency/issuer in amount_from_json
    let mpt_hex = "00000001AE123A8556F3CF91154711376AFB0F894F832B3D";
    assert!(amount_from_json(&json!({
        "value": "10",
        "mpt_issuance_id": mpt_hex,
        "currency": "USD",
        "issuer": alice.to_base58(),
    }))
    .is_err());

    // STIssue JSON validation: mixed keys, noAccount, zero account, noCurrency, badCurrency
    assert!(stobject_from_json(&json!({
        "Asset": {
            "mpt_issuance_id": mpt_hex,
            "currency": "USD"
        }
    }))
    .is_err());
    assert!(stobject_from_json(&json!({
        "Asset": {
            "mpt_issuance_id": mpt_hex,
            "issuer": alice.to_base58()
        }
    }))
    .is_err());
    assert!(stobject_from_json(&json!({
        "Asset": {
            "currency": "USD",
            "issuer": AccountId::NO_ACCOUNT.to_base58()
        }
    }))
    .is_err());
    assert!(stobject_from_json(&json!({
        "Asset": {
            "currency": "USD",
            "issuer": AccountId::ZERO.to_base58()
        }
    }))
    .is_err());
    assert!(stobject_from_json(&json!({
        "Asset": {
            "currency": "1",
            "issuer": alice.to_base58()
        }
    }))
    .is_err());
}

#[test]
fn mpt_wire_decode_rejects_above_max_and_dirty_header_bits() {
    let mpt_id = [0x11u8; 24];

    // Canonical positive max (i64::MAX) and negative max round-trip cleanly.
    for neg in [false, true] {
        let amt = STAmount::mpt(K_MAX_MP_TOKEN_AMOUNT, neg, mpt_id).unwrap();
        let mut wire = Vec::new();
        amt.encode(&mut wire).unwrap();
        assert_eq!(wire.len(), 33);
        let decoded = STAmount::decode(&mut wire.as_slice()).unwrap();
        assert_eq!(decoded, amt);
    }

    // Reject value > K_MAX_MP_TOKEN_AMOUNT (i64::MAX + 1 and u64::MAX)
    for bad_val in [K_MAX_MP_TOKEN_AMOUNT + 1, u64::MAX] {
        for tag in [0x60u8, 0x20u8] {
            let mut wire = Vec::with_capacity(33);
            wire.push(tag);
            wire.extend_from_slice(&bad_val.to_be_bytes());
            wire.extend_from_slice(&mpt_id);
            let err = STAmount::decode(&mut wire.as_slice()).unwrap_err();
            assert!(
                matches!(err, CodecError::InvalidAmount(_)),
                "expected InvalidAmount for tag={tag:#x} val={bad_val}, got {err:?}"
            );
        }
    }

    // Reject dirty low bits in the MPT header byte (e.g., 0x61, 0x21, 0x7F)
    for dirty_tag in [0x61u8, 0x21u8, 0x7Fu8, 0x3Fu8] {
        let mut wire = Vec::with_capacity(33);
        wire.push(dirty_tag);
        wire.extend_from_slice(&100u64.to_be_bytes());
        wire.extend_from_slice(&mpt_id);
        let err = STAmount::decode(&mut wire.as_slice()).unwrap_err();
        assert!(
            matches!(err, CodecError::InvalidAmount(_)),
            "expected InvalidAmount for dirty tag={dirty_tag:#x}, got {err:?}"
        );
    }

    // Reject negative zero MPT (0x20 + 0)
    let mut neg_zero_wire = Vec::with_capacity(33);
    neg_zero_wire.push(0x20u8);
    neg_zero_wire.extend_from_slice(&0u64.to_be_bytes());
    neg_zero_wire.extend_from_slice(&mpt_id);
    assert!(matches!(
        STAmount::decode(&mut neg_zero_wire.as_slice()),
        Err(CodecError::InvalidAmount(_))
    ));
}
