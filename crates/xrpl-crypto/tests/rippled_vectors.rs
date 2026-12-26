use std::collections::HashSet;

use xrpl_crypto::{
    decode_base58_token, ecdsa_canonicality, encode_base58_token, sha512_half, sha512_half_chunks,
    sha512_half_prefixed, AccountId, AccountPrivateKey, AccountPublicKey, CryptoError,
    EcdsaCanonicality, Hash256, HashPrefix, KeyType, NodePrivateKey, NodePublicKey, PublicKey,
    SecretKey, Seed, Signature, TokenType, XRPL_ALPHABET,
};

#[test]
fn test_hash_prefix_tags_and_bytes() {
    let cases = [
        (HashPrefix::TransactionId, 0x5458_4E00, *b"TXN\0"),
        (HashPrefix::TxNode, 0x534E_4400, *b"SND\0"),
        (HashPrefix::LeafNode, 0x4D4C_4E00, *b"MLN\0"),
        (HashPrefix::InnerNode, 0x4D49_4E00, *b"MIN\0"),
        (HashPrefix::InnerNodeV2, 0x494E_5200, *b"INR\0"),
        (HashPrefix::LedgerMaster, 0x4C57_5200, *b"LWR\0"),
        (HashPrefix::TxSign, 0x5354_5800, *b"STX\0"),
        (HashPrefix::TxMultiSign, 0x534D_5400, *b"SMT\0"),
        (HashPrefix::Validation, 0x5641_4C00, *b"VAL\0"),
        (HashPrefix::Proposal, 0x5052_5000, *b"PRP\0"),
        (HashPrefix::Manifest, 0x4D41_4E00, *b"MAN\0"),
        (HashPrefix::PaymentChannelClaim, 0x434C_4D00, *b"CLM\0"),
    ];

    for (prefix, expected_u32, expected_bytes) in cases {
        assert_eq!(prefix.as_u32(), expected_u32);
        assert_eq!(prefix.as_bytes(), expected_bytes);
    }
}

#[test]
fn test_sha512_half_amendment_vectors() {
    let vectors = [
        (
            b"RequireFullyCanonicalSig".as_slice(),
            "00C1FC4A53E60AB02C864641002B3172F38677E29C26C5406685179B37E1EDAC",
        ),
        (
            b"Escrow".as_slice(),
            "07D43DCE529B15A10827E5E04943B496762F9A88E3268269D69C44BE49E21104",
        ),
        (
            b"PayChan".as_slice(),
            "08DE7D96082187F6E6578530258C77FAABABE4C20474BDB82F04B021F1A68647",
        ),
        (
            b"MultiSign".as_slice(),
            "4C97EBA926031A7CF7D7B36FDE3ED66DDA5421192D63DE53FFB46E43B9DC8373",
        ),
        (
            b"EnforceInvariants".as_slice(),
            "DC9CA96AEA1DCF83E527D1AFC916EFAF5D27388ECA4060A88817C1238CAEE0BF",
        ),
    ];

    for (name, expected_hex) in vectors {
        let digest = Hash256::sha512_half(name);
        assert_eq!(digest.to_string(), expected_hex);
        let parsed: Hash256 = expected_hex.parse().unwrap();
        assert_eq!(digest, parsed);
    }
}

#[test]
fn test_sha512_half_chunks_and_prefixed() {
    let empty_single = sha512_half(b"");
    let empty_chunks = sha512_half_chunks(&[]);
    let empty_slices = sha512_half_chunks(&[b"", b""]);
    assert_eq!(empty_single, empty_chunks);
    assert_eq!(empty_single, empty_slices);

    let full = sha512_half(b"TXN\0hello world!");
    let prefixed = sha512_half_prefixed(HashPrefix::TransactionId, &[b"hello ", b"world!"]);
    assert_eq!(full, prefixed);
    assert_eq!(
        Hash256::sha512_half_prefixed(HashPrefix::TransactionId, &[b"hello", b" world!"]),
        Hash256::from_bytes(full)
    );
}

#[test]
fn test_hash256_roundtrip_and_errors() {
    assert!(Hash256::ZERO.is_zero());
    let zero_hex = "0000000000000000000000000000000000000000000000000000000000000000";
    assert_eq!(Hash256::ZERO.to_string(), zero_hex);
    assert_eq!(zero_hex.parse::<Hash256>().unwrap(), Hash256::ZERO);

    let sample = Hash256::sha512_half(b"xrpl-rs");
    let lower = sample.to_string().to_lowercase();
    assert_eq!(lower.parse::<Hash256>().unwrap(), sample);
    assert_eq!(
        Hash256::try_from(sample.as_bytes().as_slice()).unwrap(),
        sample
    );

    assert!(matches!(
        Hash256::from_slice(&[0u8; 31]),
        Err(CryptoError::InvalidLength {
            expected: 32,
            actual: 31
        })
    ));
    assert!(matches!(
        "abcd".parse::<Hash256>(),
        Err(CryptoError::InvalidLength {
            expected: 64,
            actual: 4
        })
    ));
    assert!(matches!(
        "ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ".parse::<Hash256>(),
        Err(CryptoError::InvalidHex)
    ));
}

#[test]
fn test_base58_alphabet_and_account_sentinels() {
    assert_eq!(
        XRPL_ALPHABET,
        b"rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz"
    );
    assert_eq!(AccountId::ZERO.to_base58(), "rrrrrrrrrrrrrrrrrrrrrhoLvTp");
    assert_eq!(
        AccountId::from_base58("rrrrrrrrrrrrrrrrrrrrrhoLvTp").unwrap(),
        AccountId::ZERO
    );
    assert_eq!(
        AccountId::NO_ACCOUNT.to_base58(),
        "rrrrrrrrrrrrrrrrrrrrBZbvji"
    );
    assert_eq!(
        AccountId::from_base58("rrrrrrrrrrrrrrrrrrrrBZbvji").unwrap(),
        AccountId::NO_ACCOUNT
    );
}

#[test]
fn test_base58_error_paths() {
    assert_eq!(
        encode_base58_token(TokenType::AccountId, &[]),
        Err(CryptoError::InputTooSmall)
    );
    assert_eq!(
        encode_base58_token(TokenType::AccountId, &[1u8; 65]),
        Err(CryptoError::InputTooLarge)
    );

    assert_eq!(
        decode_base58_token("", TokenType::AccountId),
        Err(CryptoError::InputTooSmall)
    );
    assert_eq!(
        decode_base58_token(&"r".repeat(129), TokenType::AccountId),
        Err(CryptoError::InputTooLarge)
    );
    assert_eq!(
        decode_base58_token("r", TokenType::AccountId),
        Err(CryptoError::InputTooSmall)
    );
    for bad_char in ['0', 'I', 'O', 'l', ' ', '!'] {
        let mut s = "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh".to_string();
        s.replace_range(5..6, &bad_char.to_string());
        assert_eq!(
            AccountId::from_base58(&s),
            Err(CryptoError::InvalidBase58Char)
        );
    }

    // Valid Base58 chars, corrupted checksum (flip last char)
    assert_eq!(
        AccountId::from_base58("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTi"),
        Err(CryptoError::InvalidBase58Checksum)
    );

    // Valid token of wrong type (FamilySeed passed to AccountId)
    assert!(matches!(
        AccountId::from_base58("snoPBrXtMeMyMHUVTgbuqAfg1SUTb"),
        Err(CryptoError::InvalidTokenPrefix {
            expected: 0x00,
            actual: 0x21
        })
    ));

    // Truncated / extended Base58 tokens
    let good_seed = "snoPBrXtMeMyMHUVTgbuqAfg1SUTb";
    assert!(Seed::from_base58(&good_seed[..good_seed.len() - 1]).is_err());
    assert!(Seed::from_base58(&format!("{good_seed}r")).is_err());
    assert!(Seed::from_base58("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh").is_err());

    // Non-standard XrplLib sEd... (TokenType::None 0x01) must be rejected by strict FamilySeed
    assert!(Seed::from_base58("sEdVWZmeUDgQdMEFKTK9kYVX71FKB7o").is_err());
}

#[test]
fn test_passphrase_seed_vectors() {
    let cases = [
        ("masterpassphrase", "snoPBrXtMeMyMHUVTgbuqAfg1SUTb"),
        ("Non-Random Passphrase", "snMKnVku798EnBwUfxeSD8953sLYA"),
        (
            "cookies excitement hand public",
            "sspUXGrmjQhq6mgc24jiRuevZiwKT",
        ),
        ("REINDEER FLOTILLA", "snMwVWs2hZzfDUF3p2tHZ3EgmyhFs"),
        (
            "A4yKIRGdzrw0YQ$2%TFKYG9HP*&ok^!sy7E@RwICs",
            "shKdhWka8hS7Es3bpctCZXBiAwfUN",
        ),
    ];

    for (passphrase, expected_b58) in cases {
        let seed = Seed::from_passphrase(passphrase);
        assert_eq!(seed.to_base58().as_str(), expected_b58);
        let decoded = Seed::from_base58(expected_b58).unwrap();
        assert_eq!(seed, decoded);
    }

    assert_eq!(
        hex::encode_upper(Seed::from_passphrase("masterpassphrase").as_bytes()),
        "DEDCE9CE67B451D852FD4E846FCDE31C"
    );
    assert_eq!(
        hex::encode_upper(Seed::from_passphrase("REINDEER FLOTILLA").as_bytes()),
        "BE6A670A19B209E112146D0A7ED2AAD7"
    );
    assert_eq!(
        hex::encode_upper(
            Seed::from_passphrase("A4yKIRGdzrw0YQ$2%TFKYG9HP*&ok^!sy7E@RwICs").as_bytes()
        ),
        "74BA8389B44F98CF41E795CD91F9C93F"
    );
}

#[test]
fn test_genesis_and_masterpassphrase_secp256k1_and_ed25519() {
    let seed = Seed::from_base58("snoPBrXtMeMyMHUVTgbuqAfg1SUTb").unwrap();
    assert_eq!(seed, Seed::from_passphrase("masterpassphrase"));

    // 1. Genesis account keypair (secp256k1, ordinal 0)
    let (acct_pk, acct_sk) = seed.derive_account_keypair(KeyType::Secp256k1).unwrap();
    assert_eq!(
        hex::encode_upper(acct_sk.as_secret_key().as_bytes()),
        "1ACAAEDECE405B2A958212629E16F2EB46B153EEE94CDD350FDEFF52795525B7"
    );
    assert_eq!(
        hex::encode_upper(acct_pk.as_bytes()),
        "0330E7FC9D56BB25D6893BA3F317AE5BCF33B3291BD63DB32654A313222F7FD020"
    );
    assert_eq!(
        acct_pk.to_base58(),
        "aBQG8RQAzjs1eTKFEAQXr2gS4utcDiEC9wmi7pfUPTi27VCahwgw"
    );
    assert_eq!(
        acct_sk.to_base58().as_str(),
        "p9JfM6HHi64m6mvB6v5k7G2b1cXzGmYiCNJf6GHPKvFTWdeRVjh"
    );
    assert_eq!(
        acct_pk.account_id().to_base58(),
        "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh"
    );
    assert_eq!(
        AccountPublicKey::from_base58("aBQG8RQAzjs1eTKFEAQXr2gS4utcDiEC9wmi7pfUPTi27VCahwgw")
            .unwrap(),
        acct_pk
    );
    assert_eq!(
        AccountPrivateKey::from_base58("p9JfM6HHi64m6mvB6v5k7G2b1cXzGmYiCNJf6GHPKvFTWdeRVjh")
            .unwrap()
            .derive_public_key(KeyType::Secp256k1)
            .unwrap(),
        acct_pk
    );

    // 2. Masterpassphrase secp256k1 node/root keypair (MUST differ from account keypair!)
    let (node_pk, node_sk) = seed.derive_node_keypair(KeyType::Secp256k1).unwrap();
    assert_ne!(node_pk.as_bytes(), acct_pk.as_bytes());
    assert_eq!(
        node_pk.to_base58(),
        "n94a1u4jAz288pZLtw6yFWVbi89YamiC6JBXPVUj5zmExe5fTVg9"
    );
    assert_eq!(
        node_sk.to_base58().as_str(),
        "pnen77YEeUd4fFKG7iycBWcwKpTaeFRkW2WFostaATy1DSupwXe"
    );
    assert_eq!(
        hex::encode_upper(node_pk.node_id()),
        "7E59C17D50F5959C7B158FEC95C8F815BF653DC8"
    );
    assert_eq!(
        NodePublicKey::from_base58("n94a1u4jAz288pZLtw6yFWVbi89YamiC6JBXPVUj5zmExe5fTVg9").unwrap(),
        node_pk
    );
    assert_eq!(
        NodePrivateKey::from_base58("pnen77YEeUd4fFKG7iycBWcwKpTaeFRkW2WFostaATy1DSupwXe")
            .unwrap()
            .derive_public_key(KeyType::Secp256k1)
            .unwrap(),
        node_pk
    );

    // 3. Masterpassphrase Ed25519 node & account keypairs
    let (ed_node_pk, ed_node_sk) = seed.derive_node_keypair(KeyType::Ed25519).unwrap();
    assert_eq!(
        ed_node_pk.to_base58(),
        "nHUeeJCSY2dM71oxM8Cgjouf5ekTuev2mwDpc374aLMxzDLXNmjf"
    );
    assert_eq!(
        ed_node_sk.to_base58().as_str(),
        "paKv46LztLqK3GaKz1rG2nQGN6M4JLyRtxFBYFTw4wAVHtGys36"
    );
    assert_eq!(
        hex::encode_upper(ed_node_pk.node_id()),
        "AA066C988C712815CC37AF71472B7CBBBD4E2A0A"
    );

    let (ed_acct_pk, ed_acct_sk) = seed.derive_account_keypair(KeyType::Ed25519).unwrap();
    assert_eq!(
        ed_acct_pk.to_base58(),
        "aKGheSBjmCsKJVuLNKRAKpZXT6wpk2FCuEZAXJupXgdAxX5THCqR"
    );
    assert_eq!(
        ed_acct_sk.to_base58().as_str(),
        "pwDQjwEhbUBmPuEjFpEG75bFhv2obkCB7NxQsfFxM7xGHBMVPu9"
    );
    assert_eq!(
        ed_acct_pk.account_id().to_base58(),
        "rGWrZyQqhTp9Xu7G5Pkayo7bXjH4k4QYpf"
    );

    // Ordinal derivation for secp256k1 produces distinct keys; Ed25519 rejects ordinal > 0.
    let (acct_pk_1, _) = seed
        .derive_account_keypair_at(KeyType::Secp256k1, 1)
        .unwrap();
    assert_ne!(acct_pk_1, acct_pk);
    assert!(matches!(
        seed.derive_account_keypair_at(KeyType::Ed25519, 1),
        Err(CryptoError::UnsupportedOperation(_))
    ));
}

#[test]
fn test_validator_keys_and_key_generation_vectors() {
    // ValidatorKeys_test.cpp (two independent validator configs: [validation_seed] and [validator_token])
    let val_seed = Seed::from_base58("shUwVw52ofnCUX5m7kPTKzJdr4HEH").unwrap();
    let (val_pk, val_sk) = val_seed.derive_node_keypair(KeyType::Secp256k1).unwrap();
    assert_eq!(
        val_seed.to_base58().as_str(),
        "shUwVw52ofnCUX5m7kPTKzJdr4HEH"
    );
    assert_eq!(
        NodePrivateKey::from_base58(&val_sk.to_base58())
            .unwrap()
            .derive_public_key(KeyType::Secp256k1)
            .unwrap(),
        val_pk
    );

    let token_sk_b58 = "paQmjZ37pKKPMrgadBLsuf9ab7Y7EUNzh27LQrZqoexpAs31nJi";
    let token_sk = NodePrivateKey::from_base58(token_sk_b58).unwrap();
    assert_eq!(token_sk.to_base58().as_str(), token_sk_b58);
    let token_pk = token_sk.derive_public_key(KeyType::Secp256k1).unwrap();
    assert_eq!(
        NodePublicKey::from_base58(&token_pk.to_base58()).unwrap(),
        token_pk
    );

    // KeyGeneration_test.cpp ("REINDEER FLOTILLA")
    let rf_seed = Seed::from_base58("snMwVWs2hZzfDUF3p2tHZ3EgmyhFs").unwrap();
    let (rf_secp_pk, rf_secp_sk) = rf_seed.derive_account_keypair(KeyType::Secp256k1).unwrap();
    assert_eq!(
        hex::encode_upper(rf_secp_sk.as_secret_key().as_bytes()),
        "1949ECD889EA71324BC7A30C8E81F4E93CB73EE19D59E9082111E78CC3DDABC2"
    );
    assert_eq!(
        hex::encode_upper(rf_secp_pk.as_bytes()),
        "038AAE247B2344B1837FBED8F57389C8C11774510A3F7D784F2A09F0CB6843236C"
    );
    assert_eq!(
        rf_secp_pk.to_base58(),
        "aBQxK2YFNqzmAaXNczYcjqDjfiKkLsJUizsr1UBf44RCF8FHdrmX"
    );
    assert_eq!(
        rf_secp_pk.account_id().to_base58(),
        "r4Vtj2jrfmTVZGfSP3gH9hQPMqFPQFin8f"
    );

    let (rf_ed_pk, rf_ed_sk) = rf_seed.derive_account_keypair(KeyType::Ed25519).unwrap();
    assert_eq!(
        hex::encode_upper(rf_ed_sk.as_secret_key().as_bytes()),
        "77AAED2698D56D6676323629160F4EEF21CFD9EE3D0745CC78FA291461F98278"
    );
    assert_eq!(
        hex::encode_upper(rf_ed_pk.as_bytes()),
        "ED54C3F5BEDA8BD588B203D23A27398FAD9D20F88A974007D6994659CD7273FE1D"
    );
    assert_eq!(
        rf_ed_pk.to_base58(),
        "aKEQmgLMyZPMruJFejUuedp169LgW6DbJt1rej1DJ5hWUMH4pHJ7"
    );
    assert_eq!(
        rf_ed_pk.account_id().to_base58(),
        "r4qV6xTXerqaZav3MJfSY79ynmc1BSBev1"
    );
}

#[test]
fn test_rippled_secp256k1_keypair_vectors() {
    let vectors = [
        (
            "DEDCE9CE67B451D852FD4E846FCDE31C",
            "0330E7FC9D56BB25D6893BA3F317AE5BCF33B3291BD63DB32654A313222F7FD020",
            "1ACAAEDECE405B2A958212629E16F2EB46B153EEE94CDD350FDEFF52795525B7",
            "rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh",
        ),
        (
            "F75C48FEC46D4D64928B795F3FBABBA0",
            "03AF53E8011E85B36664F1710890501C3E86FC2C6658C2EE83CA580DC9972541B1",
            "5B8AB0E7CDAF48874D5D9934BF3E7B2CB06BC4C7EAAAF762682ED8D0A31E3C70",
            "r9ZERztesFu3ZBs7zsWTeCvBg14GQ9zWF7",
        ),
        (
            "7AEA88C148A8C4A89069F98A3733167B",
            "037AD930B31B0F81036D65A62D4E1131EF605F738E7D7F95465BBECBCBFFA7076E",
            "3DDC5FE16378AE8503E974233017791CC07C1077653AB723C8F65B17B9980DA1",
            "rfmZ1iAuSzB2gxjoJgBub6iJPCk92D7YfC",
        ),
        (
            "E4249BFF02B7669199A23FAF488C179E",
            "02EF888E93B9A850FC93CF00F6A93C3CDEF2860DBF3A4F11CD0AE8E6454D2095E3",
            "84BFD92268CA02019CE6D935EFA9944BAEC33E234134DEF4F2A8E77519F342BE",
            "rwm4pKGoRDHez72gumG7VZw5Fb9ah7o6K2",
        ),
        (
            "E4352CEF61980C0D9643371B15364C7F",
            "03B6BF7289CA3020D3D77FB51643413CCC43688D78B4EE34271D5C758FB4085BA4",
            "5A3070433F4A6A868A2644AC26CA96CBAF442D62BBE48799512DA8CFD138DB95",
            "rJrJVxcGtPvr9FpVdpAGZfvvjGHUKApbni",
        ),
        (
            "D00CCAD52B2C4C35A62F023BC811EEA5",
            "03AB25BD7F326CCB0844FF704CD1220952670B7D7C3EE4D12B050B5F3DC82A16E7",
            "55A28E3BA9A133A16FA20E6A5F50477485FC39D521235B461894371C90220770",
            "rLsjU161cWg3apNv1tPeQ3FKs3MSYUsieW",
        ),
        (
            "0886A3916DD5F636CFFD4ED690641CA5",
            "023B48D26EAEF4294F29A705B83A6736DACFEB72343AA5139AF52E91C8ED278BE7",
            "B46702DAD6BB1074380DFBA75E1FD40737CA86034281F7888186F7FF04E0D5A9",
            "rEvTZcokycXRHtvhvNphV6z3792SxGqXXL",
        ),
        (
            "DBEBf6c61d6425afb4528583a4212e57",
            "022087C0BACD25EC514BE7735E1C2839A182FBC6812BE8C40F22F4E527977E31FC",
            "FF37B9D10E215235187637A7B896B969B9A35BC9B16A18149FDBE269EF592870",
            "rsYryUWhbYRiQivh693pgjnseAwPHezNj1",
        ),
    ];

    for (seed_hex, pk_hex, sk_hex, addr) in vectors {
        let seed_bytes = hex::decode(seed_hex).unwrap();
        let seed = Seed::from_slice(&seed_bytes).unwrap();
        let (pk, sk) = seed.derive_account_keypair(KeyType::Secp256k1).unwrap();
        assert_eq!(hex::encode_upper(pk.as_bytes()), pk_hex);
        assert_eq!(hex::encode_upper(sk.as_secret_key().as_bytes()), sk_hex);
        assert_eq!(pk.account_id().to_base58(), addr);
    }
}

#[test]
fn test_rippled_ed25519_keypair_vectors() {
    let vectors = [
        (
            "AF41FF66F75EBD3A6B18FB7A1DF61C97",
            "ED48CBBBE0EE7B8686A7DE9F0A0159734E65F9C369947F2E2696232B461E553213",
            "1A1097FCD9CE4E1DA24666B698879766E1757547D1D4E364B64355F7C84BA0F3",
            "rVAEQBhWT6nZ4woEifdN3TMMdUZaxeXnR",
        ),
        (
            "140C1D081319339C799DC6A165951BE1",
            "ED3BC82EF45F8909CC00F8B7AAF05931681411758C117124875066C28398FE156D",
            "FE3E5A82B80DD82E915F7638942A332CE3068879740C7E90E220A4FB0B37CEC8",
            "rK57dJ9533WtoY8NNwVWGY7ffuAc8WCcPE",
        ),
        (
            "865323B6E45AD6EEFA279FA584852ED4",
            "EDE83422EBE075707312661E4B033A29BA86386230500CF28CF165F3C21E906D00",
            "A3C4E243A4644E738A247A59AABB5C89E4090D1B7302F245826487C838DA6989",
            "rfZiEDieHSHsQJ1UNfv2jYDuQawdRSBFwz",
        ),
        (
            "C3900B261C5E7D50BAC7122D9735DBF9",
            "ED8D648A7BD5AD7EF2415A5D38A9C13A82F0D2514B7FDC475704C08942400C6938",
            "79E61038A37EB137A77FE0DF17C8449EA17A8571D57D33154B092D3938AD6A0D",
            "r9Ug1JMQjGH92gpgh7kZJgF2dvwXpfmVXL",
        ),
        (
            "639B6AE76276406DBB950F39A4C27727",
            "ED48697E9B17438B30B28CBE9E88EBEE32C7C864AE995C968D6884AD1D64CBADAA",
            "0DC3B82DDAA586490341AA5EDF0B457BCE453F2EDC0F1FFEE12ED15026CB2364",
            "rGTbZBCD2UrFooY8F7Q6dnxSpp12xX13ZE",
        ),
        (
            "A38D1EB3793163EF283CB9888580FEF8",
            "ED05A1496B70208C26DA92FF978A1C69ACECFE165A1B4182BAD9DC1317217DE375",
            "A86D5990E163EA86276D8A30748315D4356D0B6510E4C8E3A4A7D9A93EE7294D",
            "rDxumR1RE4rVUHHy1fHwURFw1ZLHkqqhXj",
        ),
        (
            "F957522C0CF49367F90DCF674D263147",
            "ED269FD9AFE4A5C452543F9227AEB293E8EBC4C074301275C6A2611DC852EC1176",
            "57D15101A4207876A2FEF5C471173E48C7181B5210A2FD1B32EEF8F53358AC44",
            "rL2eCZwE2ziPN6LCLQc2NqzhEkyWSe9aYw",
        ),
        (
            "F573D8DEA207DB93969A922EE6E73CBA",
            "ED6155F1D3DAD319CFB3DEB1CACB65DC63AD6167B61CFA52CF2B077C15F0CD416A",
            "0C870A050725954D664EE0010C580AD6285203056AAF6F594302CB98E03E56E3",
            "rNXHq25tNB23Ce6fbPw2wakxnmdzE3Fq6Q",
        ),
    ];

    for (seed_hex, pk_hex, sk_hex, addr) in vectors {
        let seed_bytes = hex::decode(seed_hex).unwrap();
        let seed = Seed::from_slice(&seed_bytes).unwrap();
        let (pk, sk) = seed.derive_account_keypair(KeyType::Ed25519).unwrap();
        assert_eq!(hex::encode_upper(pk.as_bytes()), pk_hex);
        assert_eq!(hex::encode_upper(sk.as_secret_key().as_bytes()), sk_hex);
        assert_eq!(pk.account_id().to_base58(), addr);
    }
}

#[test]
fn test_ed25519_vs_secp256k1_signing_distinctions() {
    let seed = Seed::from_passphrase("signing distinction test");
    let payload = b"canonical serialized tx payload";

    // Ed25519: signs raw (prefix || payload) directly, NOT sha512_half(prefix || payload).
    let (ed_pk, ed_sk) = seed.derive_node_keypair(KeyType::Ed25519).unwrap();
    let ed_sig = ed_sk
        .sign_prefixed(KeyType::Ed25519, HashPrefix::TxSign, &[payload])
        .unwrap();
    assert_eq!(ed_sig.len(), 64);
    assert!(ed_pk.verify_prefixed(HashPrefix::TxSign, &[payload], ed_sig.as_bytes()));

    let mut raw_prefixed = Vec::new();
    raw_prefixed.extend_from_slice(&HashPrefix::TxSign.as_bytes());
    raw_prefixed.extend_from_slice(payload);
    assert!(ed_pk.verify(&raw_prefixed, ed_sig.as_bytes()));

    // Signing the pre-hashed digest instead of raw bytes MUST NOT pass verify_prefixed for Ed25519.
    let prehashed = sha512_half_prefixed(HashPrefix::TxSign, &[payload]);
    let wrong_ed_sig = ed_sk.sign(KeyType::Ed25519, &prehashed).unwrap();
    assert!(!ed_pk.verify_prefixed(HashPrefix::TxSign, &[payload], wrong_ed_sig.as_bytes()));
    assert!(!ed_pk.verify_prefixed(HashPrefix::Validation, &[payload], ed_sig.as_bytes()));
    assert!(!ed_pk.verify_prefixed(HashPrefix::TxSign, &[b"tampered"], ed_sig.as_bytes()));

    // secp256k1: signs sha512_half(prefix || payload) with RFC 6979 low-S canonical DER.
    let (secp_pk, secp_sk) = seed.derive_node_keypair(KeyType::Secp256k1).unwrap();
    let secp_sig = secp_sk
        .sign_prefixed(KeyType::Secp256k1, HashPrefix::TxSign, &[payload])
        .unwrap();
    assert_eq!(
        ecdsa_canonicality(secp_sig.as_bytes()),
        Some(EcdsaCanonicality::FullyCanonical)
    );
    assert!(secp_pk.verify_prefixed(HashPrefix::TxSign, &[payload], secp_sig.as_bytes()));
    assert!(secp_pk.verify(&raw_prefixed, secp_sig.as_bytes()));

    // Deterministic RFC 6979: signing same digest produces identical signature.
    let digest_sig = secp_sk.sign_digest(&prehashed).unwrap();
    assert_eq!(secp_sig, digest_sig);
    assert!(secp_pk.verify_digest(&prehashed, digest_sig.as_bytes(), true));

    // Wrong prefix / tampered message / cross-key must fail.
    assert!(!secp_pk.verify_prefixed(HashPrefix::Proposal, &[payload], secp_sig.as_bytes()));
    assert!(!secp_pk.verify_prefixed(HashPrefix::TxSign, &[b"tampered"], secp_sig.as_bytes()));
    assert!(!ed_pk.verify_prefixed(HashPrefix::TxSign, &[payload], secp_sig.as_bytes()));
    assert!(!secp_pk.verify_prefixed(HashPrefix::TxSign, &[payload], ed_sig.as_bytes()));

    // SecretKey::sign rejects mismatched public key.
    assert_eq!(
        secp_sk.as_secret_key().sign(ed_pk.as_public_key(), payload),
        Err(CryptoError::InvalidPublicKey)
    );
}

#[test]
fn test_secp256k1_high_s_rejection_and_rippled_canonical_der_vectors() {
    // SecretKey_test.cpp:45-105
    let digest: [u8; 32] =
        hex::decode("34C19028C80D21F3F48C9354895F8D5BF0D5EE7FF457647CF655F5530A3022A7")
            .unwrap()
            .try_into()
            .unwrap();
    let pk = PublicKey::from_slice(
        &hex::decode("025096EB12D3E924234E7162369C11D8BF877EDA238778E7A31FF0AAC5D0DBCF37").unwrap(),
    )
    .unwrap();
    let low_s = hex::decode(
        "3045022100B49D07F0E934BA468C0EFC78117791408D1FB8B63A6492AD395AC2F360F246600220508739DB0A2EF81676E39F459C8BBB07A09C3E9F9BEB696294D524D479D62740",
    )
    .unwrap();
    let high_s = hex::decode(
        "3046022100B49D07F0E934BA468C0EFC78117791408D1FB8B63A6492AD395AC2F360F24660022100AF78C624F5D107E9891C60BA637444F71A129E47135D36D92AFD39B856601A01",
    )
    .unwrap();

    assert_eq!(
        ecdsa_canonicality(&low_s),
        Some(EcdsaCanonicality::FullyCanonical)
    );
    assert_eq!(
        ecdsa_canonicality(&high_s),
        Some(EcdsaCanonicality::Canonical)
    );

    assert!(pk.verify_digest(&digest, &low_s, false));
    assert!(pk.verify_digest(&digest, &low_s, true));
    assert!(pk.verify_digest(&digest, &high_s, false));
    assert!(!pk.verify_digest(&digest, &high_s, true));

    // PublicKey_test.cpp:79-299 (all 26 canonicality test vectors)
    let canonicality_vectors: &[(&str, Option<EcdsaCanonicality>)] = &[
        (
            "3045022100FF478110D1D4294471EC76E0157540C2181F47DEBD25D7F9E7DDCCCD47EEE9050220078F07CDAE6C240855D084AD91D1479609533C147C93B0AEF19BC9724D003F28",
            Some(EcdsaCanonicality::FullyCanonical),
        ),
        (
            "30450221009218248292F1762D8A51BE80F8A7F2CD288D810CE781D5955700DA1684DF1D2D022041A1EE1746BFD72C9760CC93A7AAA8047D52C8833A03A20EAAE92EA19717B454",
            Some(EcdsaCanonicality::FullyCanonical),
        ),
        (
            "304402206A9E43775F73B6D1EC420E4DDD222A80D4C6DF5D1BEECC431A91B63C928B7581022023E9CC2D61DDA6F73EAA6BCB12688BEB0F434769276B3127E4044ED895C9D96B",
            Some(EcdsaCanonicality::FullyCanonical),
        ),
        (
            "3044022056E720007221F3CD4EFBB6352741D8E5A0968D48D8D032C2FBC4F6304AD1D04E02201F39EB392C20D7801C3E8D81D487E742FA84A1665E923225BD6323847C71879F",
            Some(EcdsaCanonicality::FullyCanonical),
        ),
        (
            "3045022100FDFD5AD05518CEA0017A2DCB5C4DF61E7C73B6D3A38E7AE93210A1564E8C2F120220214FF061CCC123C81D0BB9D0EDEA04CD40D96BF1425D311DA62A7096BB18EA18",
            Some(EcdsaCanonicality::FullyCanonical),
        ),
        (
            "3046022100F477B3FA6F31C7CB3A0D1AD94A231FDD24B8D78862EE334CEA7CD08F6CBC0A1B022100928E6BCF1ED2684679730C5414AEC48FD62282B090041C41453C1D064AF597A1",
            Some(EcdsaCanonicality::Canonical),
        ),
        (
            "3045022063E7C7CA93CB2400E413A342C027D00665F8BAB9C22EF0A7B8AE3AAF092230B60221008F2E8BB7D09521ABBC277717B14B93170AE6465C5A1B36561099319C4BEB254C",
            Some(EcdsaCanonicality::Canonical),
        ),
        (
            "304602210099DCA1188663DDEA506A06A7B20C2B7D8C26AFF41DECE69D6C5F7C967D32625F022100897658A6B1F9EEE5D140D7A332DA0BD73BB98974EA53F6201B01C1B594F286EA",
            Some(EcdsaCanonicality::Canonical),
        ),
        (
            "304502200855DE366E4E323AA2CE2A25674401A7D11F72EC432770D07F7B57DF7387AEC0022100DA4C6ADDEA14888858DE2AC5B91ED9050D6972BB388DEF582628CEE32869AE35",
            Some(EcdsaCanonicality::Canonical),
        ),
        ("3006020101020102", Some(EcdsaCanonicality::FullyCanonical)),
        (
            "304402203932c892e2e550f3af8ee4ce9c215a87f9bb831dcac87b2838e2c2eaa891df0c022030b61dd36543125d56b9f9f3a1f53189e5af33cdda8d77a5209aec03978fa001",
            Some(EcdsaCanonicality::FullyCanonical),
        ),
        (
            "30450220076045be6f9eca28ff1ec606b833d0b87e70b2a630f5e3a496b110967a40f90a0221008fffd599910eefe00bc803c688eca1d2ba7f6b180620eaa03488e6585db6ba01",
            Some(EcdsaCanonicality::Canonical),
        ),
        (
            "3046022100876045be6f9eca28ff1ec606b833d0b87e70b2a630f5e3a496b110967a40f90a0221008fffd599910eefe00bc803c688c2eca1d2ba7f6b180620eaa03488e6585db6ba",
            Some(EcdsaCanonicality::Canonical),
        ),
        ("30050201FF0200", None),
        ("3006020101020202", None),
        ("3006020701020102", None),
        ("3006020401020102", None),
        ("3006020501020102", None),
        ("3006020201020102", None),
        ("3006020301020202", None),
        ("3006020401020202", None),
        (
            "30470221005990e0584b2b238e1dfaad8d6ed69ecc1a4a13ac85fc0b31d0df395eb1ba6105022200002d5876262c288beb511d061691bf26777344b702b00f8fe28621fe4e566695ed",
            None,
        ),
        (
            "314402205990e0584b2b238e1dfaad8d6ed69ecc1a4a13ac85fc0b31d0df395eb1ba610502202d5876262c288beb511d061691bf26777344b702b00f8fe28621fe4e566695ed",
            None,
        ),
        (
            "304502205990e0584b2b238e1dfaad8d6ed69ecc1a4a13ac85fc0b31d0df395eb1ba610502202d5876262c288beb511d061691bf26777344b702b00f8fe28621fe4e566695ed",
            None,
        ),
        ("301F01205990e0584b2b238e1dfaad8d6ed69ecc1a4a13ac85fc0b31d0df395eb1", None),
        (
            "304502205990e0584b2b238e1dfaad8d6ed69ecc1a4a13ac85fc0b31d0df395eb1ba610502202d5876262c288beb511d061691bf26777344b702b00f8fe28621fe4e566695ed00",
            None,
        ),
        (
            "304401205990e0584b2b238e1dfaad8d6ed69ecc1a4a13ac85fc0b31d0df395eb1ba610502202d5876262c288beb511d061691bf26777344b702b00f8fe28621fe4e566695ed",
            None,
        ),
        (
            "3024020002202d5876262c288beb511d061691bf26777344b702b00f8fe28621fe4e566695ed",
            None,
        ),
        (
            "304402208990e0584b2b238e1dfaad8d6ed69ecc1a4a13ac85fc0b31d0df395eb1ba610502202d5876262c288beb511d061691bf26777344b702b00f8fe28621fe4e566695ed",
            None,
        ),
        (
            "30450221005990e0584b2b238e1dfaad8d6ed69ecc1a4a13ac85fc0b31d0df395eb1ba610502202d5876262c288beb511d061691bf26777344b702b00f8fe28621fe4e566695ed",
            None,
        ),
        ("304402205990e0584b2b238e1dfaad8d6ed69ecc1a4a13ac85fc0b31d0df395eb1ba610501202d5876262c288beb511d061691bf26777344b702b00f8fe28621fe4e566695ed", None),
        (
            "302402205990e0584b2b238e1dfaad8d6ed69ecc1a4a13ac85fc0b31d0df395eb1ba61050200",
            None,
        ),
        (
            "304402205990e0584b2b238e1dfaad8d6ed69ecc1a4a13ac85fc0b31d0df395eb1ba61050220fd5876262c288beb511d061691bf26777344b702b00f8fe28621fe4e566695ed",
            None,
        ),
        (
            "304502205990e0584b2b238e1dfaad8d6ed69ecc1a4a13ac85fc0b31d0df395eb1ba61050221002d5876262c288beb511d061691bf26777344b702b00f8fe28621fe4e566695ed",
            None,
        ),
    ];

    for (hex_sig, expected) in canonicality_vectors {
        let bytes = hex::decode(hex_sig).unwrap();
        assert_eq!(
            ecdsa_canonicality(&bytes),
            *expected,
            "failed canonicality for {hex_sig}"
        );
    }
}

#[test]
fn test_ed25519_malleability_s_ge_l_rejected() {
    let seed = Seed::from_passphrase("ed25519 malleability");
    let (pk, sk) = seed.derive_node_keypair(KeyType::Ed25519).unwrap();
    let msg = b"test message";
    let valid_sig = sk.sign(KeyType::Ed25519, msg).unwrap();
    assert!(pk.verify(msg, valid_sig.as_bytes()));

    // Add L (little-endian) to S so S_new >= L while S_new == S (mod L).
    // L = 2^252 + 0x14def9dea2f79cd65812631a5cf5d3ed
    let l_le: [u8; 32] = [
        0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58, 0xD6, 0x9C, 0xF7, 0xA2, 0xDE, 0xF9, 0xDE,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let mut malleable = valid_sig.into_bytes();
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = u16::from(malleable[32 + i]) + u16::from(l_le[i]) + carry;
        malleable[32 + i] = (sum & 0xFF) as u8;
        carry = sum >> 8;
    }
    assert!(!pk.verify(msg, &malleable));

    // Also reject truncated/oversized Ed25519 signatures.
    assert!(!pk.verify(msg, &malleable[..63]));
    let mut oversized = malleable.clone();
    oversized.push(0);
    assert!(!pk.verify(msg, &oversized));
}

#[test]
fn test_zero_panic_invalid_keys_and_redacted_debug() {
    // Invalid PublicKey prefixes, lengths, and off-curve secp256k1 point
    assert!(matches!(
        PublicKey::from_slice(&[0x02; 32]),
        Err(CryptoError::InvalidLength {
            expected: 33,
            actual: 32
        })
    ));
    let mut bad_prefix = [0u8; 33];
    bad_prefix[0] = 0x04;
    assert_eq!(
        PublicKey::from_bytes(bad_prefix),
        Err(CryptoError::InvalidPublicKey)
    );
    // Compressed point with x = 0 is not on secp256k1 (0^3 + 7 = 7 is not a quadratic residue mod p)
    let mut off_curve = [0u8; 33];
    off_curve[0] = 0x02;
    assert_eq!(
        PublicKey::from_bytes(off_curve),
        Err(CryptoError::InvalidPublicKey)
    );

    // Invalid secp256k1 SecretKey (0 and >= n)
    let zero_sk = SecretKey::from_bytes([0u8; 32]);
    assert_eq!(
        zero_sk.derive_public_key(KeyType::Secp256k1),
        Err(CryptoError::InvalidSecretKey)
    );
    assert_eq!(
        zero_sk.sign_digest(&[0u8; 32]),
        Err(CryptoError::InvalidSecretKey)
    );
    let max_sk = SecretKey::from_bytes([0xFF; 32]);
    assert_eq!(
        max_sk.derive_public_key(KeyType::Secp256k1),
        Err(CryptoError::InvalidSecretKey)
    );

    // verify_digest on Ed25519 key must not panic and must return false
    let seed = Seed::random();
    let (ed_pk, _) = seed.derive_node_keypair(KeyType::Ed25519).unwrap();
    assert!(!ed_pk.verify_digest(&[0u8; 32], &[0u8; 64], false));

    // Redacted Debug checks
    let (node_pk, node_sk) = seed.derive_node_keypair(KeyType::Secp256k1).unwrap();
    let (acct_pk, acct_sk) = seed.derive_account_keypair(KeyType::Secp256k1).unwrap();
    assert_eq!(format!("{seed:?}"), "Seed([REDACTED])");
    assert_eq!(format!("{zero_sk:?}"), "SecretKey([REDACTED])");
    assert_eq!(format!("{node_sk:?}"), "NodePrivateKey([REDACTED])");
    assert_eq!(format!("{acct_sk:?}"), "AccountPrivateKey([REDACTED])");
    assert!(!format!("{node_sk:?}").contains(node_sk.to_base58().as_str()));
    assert!(!format!("{acct_sk:?}").contains(acct_sk.to_base58().as_str()));

    // NodePublicKey and AccountPublicKey traits: Copy, Hash, Ord, Serde JSON
    let mut set = HashSet::new();
    set.insert(node_pk);
    assert!(set.contains(&node_pk));
    let json_node = serde_json::to_string(&node_pk).unwrap();
    assert_eq!(
        serde_json::from_str::<NodePublicKey>(&json_node).unwrap(),
        node_pk
    );
    let json_acct = serde_json::to_string(&acct_pk).unwrap();
    assert_eq!(
        serde_json::from_str::<AccountPublicKey>(&json_acct).unwrap(),
        acct_pk
    );
    let json_sig = serde_json::to_string(&Signature::from_bytes(vec![0xAA, 0xBB])).unwrap();
    assert_eq!(
        serde_json::from_str::<Signature>(&json_sig).unwrap(),
        Signature::from_bytes(vec![0xAA, 0xBB])
    );

    // Hash256 and AccountId serde JSON roundtrips
    let h = Hash256::sha512_half(b"serde test");
    let h_json = serde_json::to_string(&h).unwrap();
    assert_eq!(serde_json::from_str::<Hash256>(&h_json).unwrap(), h);

    let aid = acct_pk.account_id();
    let aid_json = serde_json::to_string(&aid).unwrap();
    assert_eq!(serde_json::from_str::<AccountId>(&aid_json).unwrap(), aid);
}

#[test]
fn test_random_keypairs_sign_verify_roundtrip() {
    for key_type in [KeyType::Secp256k1, KeyType::Ed25519] {
        let seed = Seed::random();
        let (node_pk, node_sk) = seed.derive_node_keypair(key_type).unwrap();
        let msg = b"roundtrip payload";
        let sig = node_sk.sign(key_type, msg).unwrap();
        assert!(node_pk.verify(msg, sig.as_bytes()));

        let pref_sig = node_sk
            .sign_prefixed(key_type, HashPrefix::Validation, &[b"part1", b"part2"])
            .unwrap();
        assert!(node_pk.verify_prefixed(
            HashPrefix::Validation,
            &[b"part1", b"part2"],
            pref_sig.as_bytes()
        ));

        // Base58 roundtrip for node public and private keys
        let npk_b58 = node_pk.to_base58();
        let nsk_b58 = node_sk.to_base58();
        assert_eq!(NodePublicKey::from_base58(&npk_b58).unwrap(), node_pk);
        assert_eq!(
            NodePrivateKey::from_base58(&nsk_b58)
                .unwrap()
                .derive_public_key(key_type)
                .unwrap(),
            node_pk
        );
    }
}
