//! Executable conformance & Miri UB-verification tests bridging the TLA+ specs
//! in `specs/` to the live Rust crates (`xrpl-crypto`, `xrpl-consensus`, `xrpl-shamap`,
//! `xrpl-tx-engine`, `xrpl-codec`).

#[cfg(test)]
mod tests {
    use challenger_archive::blooms::{
        bloom_contains, bloom_contains_32, bloom_insert, bloom_insert_32, BLOOM_BYTES,
    };
    use std::collections::{BTreeMap, HashSet};
    use xrpl_codec::{
        decode_vl_len, encode_vl_len, serialize, serialize_for_signing, sf, sign_validation,
        LedgerEntryType, STAmount, STObject, STValue, VF_FULL_VALIDATION,
    };
    use xrpl_consensus::parms::{participants_needed, ConsensusParms};
    use xrpl_consensus::trie::{LedgerHistory, LedgerTrie};
    use xrpl_consensus::validation::{
        SeqEnforcer, SignedValidation, ValStatus, ValidationPayload, ValidationTracker,
    };
    use xrpl_crypto::{
        decode_base58_token, encode_base58_token, AccountId, AccountPrivateKey, CryptoError,
        Hash256, HashPrefix, KeyType, NodePrivateKey, NodePublicKey, SecretKey, Seed, TokenType,
    };
    use xrpl_light_core::{account_keylet_bytes, try_pack_proposal_wire, LightVerifier};
    use xrpl_overlay::{
        short_tx_id, siphash_2_4, try_decode_header, MessageType, ProtoReader, ProtoWriter,
        WireType, COMPRESSED_HEADER_LEN, HEADER_LEN, MAX_PING_MESSAGE_SIZE,
    };
    use xrpl_shamap::{verify_proof, LedgerHeader, SHAMap, SHAMapError, SHAMapKind, SHAMapNodeID};
    use xrpl_tx_engine::fees::LoadFeeTrack;

    const MAX_XRP_DROPS: u64 = 100_000_000_000_000_000;

    /// Exercises `xrpl-crypto` secret-key volatile zeroization (`unsafe { write_volatile }`)
    /// under Miri to prove zero Undefined Behavior on drop.
    #[test]
    fn miri_secret_key_zeroize_no_ub() {
        for kt in [KeyType::Secp256k1, KeyType::Ed25519] {
            let seed = Seed::from_bytes([0x42u8; 16]);
            let (pk, sk) = seed.derive_node_keypair(kt).expect("derive keypair");
            assert!(!pk.as_bytes().is_empty());
            drop(sk); // Triggers volatile zeroize Drop impl
        }
    }

    /// Conformance bridge for `specs/PreferredBranch.tla`:
    /// Drives real `LedgerTrie` through fork creation, tie-breaking, and convergence
    /// to verify `get_preferred` matches the TLA+ preferred-branch specification.
    #[test]
    fn conformance_ledger_trie_preferred_branch() {
        let mut trie = LedgerTrie::new();
        let h1 = Hash256([1u8; 32]);
        let h2a = Hash256([0x2Au8; 32]);
        let h2b = Hash256([0x2Bu8; 32]);
        let h3a = Hash256([0x3Au8; 32]);

        let mut anc2a = BTreeMap::new();
        anc2a.insert(1, h1);
        let l2a = LedgerHistory::new(2, h2a, anc2a.clone());
        let l2b = LedgerHistory::new(2, h2b, anc2a);

        let mut anc3a = BTreeMap::new();
        anc3a.insert(1, h1);
        anc3a.insert(2, h2a);
        let l3a = LedgerHistory::new(3, h3a, anc3a);

        // 2 validators on fork A (1 at seq 2, 1 at seq 3), 2 validators on fork B (at seq 2).
        // Fork A has branch_support = 2, fork B has branch_support = 2.
        // Tie-break on same support prefers higher hash (0x2B > 0x2A).
        trie.insert(&l2a, 1);
        trie.insert(&l3a, 1);
        trie.insert(&l2b, 2);
        assert_eq!(trie.branch_support(&l2a), 2);
        assert_eq!(trie.branch_support(&l2b), 2);
        let pref_tie = trie.get_preferred(2).expect("preferred tip");
        assert_eq!(pref_tie.id, h2b);

        // Adding 2 more validators to l3a gives fork A branch support 4 vs 2 -> switches preferred branch to h2a.
        trie.insert(&l3a, 2);
        let pref_branch = trie.get_preferred(2).expect("preferred tip");
        assert_eq!(pref_branch.id, h2a);

        // Once l3a's tip support (4) strictly exceeds uncommitted support (3), tip advances to h3a.
        trie.insert(&l3a, 1);
        let pref_win = trie.get_preferred(2).expect("preferred tip");
        assert_eq!(pref_win.id, h3a);
    }

    /// Conformance bridge for `specs/NegativeUNL.tla` and `specs/XRPLConsensus.tla`:
    /// Verifies quorum intersection across UNL sizes 5..=50 with up to floor((n-1)/5) Byzantine faults.
    #[test]
    fn conformance_quorum_intersection_all_unl_sizes() {
        for n in 5..=50usize {
            let q = participants_needed(n, 80);
            let max_byz = (n - 1) / 5;
            assert!(
                2 * q > n + max_byz,
                "UNL n={n} q={q} max_byz={max_byz} violates BFT intersection"
            );
        }
    }

    /// Conformance test for `SeqEnforcer` anti-equivocation across restarts.
    #[test]
    fn conformance_seq_enforcer_restart_safety() {
        let mut enf = SeqEnforcer::default();
        enf.seed(100, 1000);
        assert!(!enf.try_advance(1005, 100, 300));
        assert!(!enf.try_advance(1005, 99, 300));
        assert!(enf.try_advance(1005, 101, 300));
        assert_eq!(enf.largest(), 101);
    }

    /// Conformance test for SHAMap Merkle inclusion & non-inclusion proofs + tamper rejection.
    #[test]
    fn conformance_shamap_proof_soundness() {
        let mut map = SHAMap::new(SHAMapKind::State);
        let k1 = [0x11u8; 32];
        let k2 = [0x22u8; 32];
        let missing = [0x33u8; 32];
        map.put(k1, vec![1, 2, 3, 4]).unwrap();
        map.put(k2, vec![5, 6, 7, 8]).unwrap();
        let root = map.root_hash();

        let p1 = map.prove(&k1).unwrap();
        assert_eq!(p1.verify(&root).unwrap(), Some(vec![1, 2, 3, 4]));

        let pm = map.prove(&missing).unwrap();
        assert_eq!(pm.verify(&root).unwrap(), None);

        // Tampered root must fail verification.
        let mut bad_root = root;
        bad_root[0] ^= 0xFF;
        assert!(p1.verify(&bad_root).is_err());

        // Wire check on SHAMapNodeID
        let nid = SHAMapNodeID::new(12, k1).unwrap();
        assert_eq!(SHAMapNodeID::from_bytes(&nid.to_bytes()).unwrap(), nid);
        assert!(!verify_proof(&root, &k1, &[]));
    }

    /// Conformance test for codec VL & XRP round-trips + LoadFeeTrack under Miri.
    #[test]
    fn miri_codec_and_fee_track_safety() {
        for len in [0usize, 1, 192, 193, 12_480, 12_481, 918_744] {
            let mut buf = Vec::new();
            encode_vl_len(len, &mut buf).unwrap();
            let mut s = buf.as_slice();
            assert_eq!(decode_vl_len(&mut s).unwrap(), len);
            assert!(s.is_empty());
        }
        let a = STAmount::xrp(MAX_XRP_DROPS - 10).unwrap();
        let b = STAmount::xrp(10).unwrap();
        assert_eq!(
            a.add(&b).unwrap(),
            STAmount::Xrp {
                drops: MAX_XRP_DROPS,
                negative: false
            }
        );

        let mut lft = LoadFeeTrack::new();
        lft.raise_local_fee();
        assert!(lft.scale_fee_load(10, false) >= 10);
    }

    /// Exercises `xrpl-crypto`'s new `ZeroizeSha512`, `ZeroizeSha256`, `ZeroizeVec`, and
    /// `Zeroizing` drop guards across key derivation, Base58Check encoding/decoding, and
    /// early-return error paths under Miri to prove zero Undefined Behavior.
    #[test]
    fn miri_crypto_zeroize_buffers_no_ub() {
        // 1. `ZeroizeSha512` (via `secret_sha512_half`) across passphrase & key derivation.
        let pass_seed = Seed::from_passphrase("challenger-formal-zeroize-passphrase");
        let ed_sk = pass_seed.derive_secret_key(KeyType::Ed25519).unwrap();
        let secp_sk = pass_seed.derive_secret_key(KeyType::Secp256k1).unwrap();
        drop(ed_sk);
        drop(secp_sk);

        let seed = Seed::from_bytes([0x3Cu8; 16]);
        let (acct_pk0, acct_sk0) = seed.derive_account_keypair(KeyType::Secp256k1).unwrap();
        let (acct_pk1, acct_sk1) = seed
            .derive_account_keypair_at(KeyType::Secp256k1, 1)
            .unwrap();
        assert_ne!(acct_pk0.as_bytes(), acct_pk1.as_bytes());
        assert!(matches!(
            seed.derive_account_keypair_at(KeyType::Ed25519, 1),
            Err(CryptoError::UnsupportedOperation(_))
        ));

        // 2. `ZeroizeSha256` & `ZeroizeVec` across Base58Check encode/decode round-trips.
        let seed_b58 = seed.to_base58();
        assert_eq!(Seed::from_base58(&seed_b58).unwrap(), seed);

        let (_, node_sk) = seed.derive_node_keypair(KeyType::Ed25519).unwrap();
        let node_b58 = node_sk.to_base58();
        assert_eq!(
            NodePrivateKey::from_base58(&node_b58)
                .unwrap()
                .as_secret_key()
                .as_bytes(),
            node_sk.as_secret_key().as_bytes()
        );

        let acct_b58 = acct_sk0.to_base58();
        assert_eq!(
            AccountPrivateKey::from_base58(&acct_b58)
                .unwrap()
                .as_secret_key()
                .as_bytes(),
            acct_sk0.as_secret_key().as_bytes()
        );
        let tok = encode_base58_token(TokenType::AccountSecret, &[0x11u8; 32]).unwrap();
        assert_eq!(
            decode_base58_token(&tok, TokenType::AccountSecret).unwrap(),
            vec![0x11u8; 32]
        );

        // 3. Early-return error paths where `ZeroizeVec` & `ZeroizeSha256` drop before return.
        assert_eq!(
            Seed::from_base58("sn0InvalidChar"),
            Err(CryptoError::InvalidBase58Char)
        );
        assert_eq!(
            decode_base58_token("rrr", TokenType::FamilySeed),
            Err(CryptoError::InputTooSmall)
        );
        let mut bad_cksum = seed_b58.as_bytes().to_vec();
        let last = bad_cksum.len() - 1;
        bad_cksum[last] = if bad_cksum[last] == b'r' { b'p' } else { b'r' };
        let bad_cksum_str = String::from_utf8(bad_cksum).unwrap();
        assert_eq!(
            Seed::from_base58(&bad_cksum_str),
            Err(CryptoError::InvalidBase58Checksum)
        );
        assert!(matches!(
            NodePrivateKey::from_base58(&seed_b58),
            Err(CryptoError::InvalidTokenPrefix { .. })
        ));

        drop(acct_sk0);
        drop(acct_sk1);
        drop(node_sk);
        drop(pass_seed);
    }

    fn hex_lower(bytes: &[u8]) -> String {
        const LUT: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(LUT[(b >> 4) as usize] as char);
            out.push(LUT[(b & 0x0f) as usize] as char);
        }
        out
    }

    fn hex_upper(bytes: &[u8]) -> String {
        const LUT: &[u8; 16] = b"0123456789ABCDEF";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(LUT[(b >> 4) as usize] as char);
            out.push(LUT[(b & 0x0f) as usize] as char);
        }
        out
    }

    fn b64_encode(input: &[u8]) -> String {
        const TABLE: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
        let mut i = 0;
        while i + 3 <= input.len() {
            let n =
                ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
            out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
            out.push(TABLE[(n & 0x3f) as usize] as char);
            i += 3;
        }
        match input.len() - i {
            1 => {
                let n = (input[i] as u32) << 16;
                out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
                out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
                out.push('=');
                out.push('=');
            }
            2 => {
                let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
                out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
                out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
                out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
                out.push('=');
            }
            _ => {}
        }
        out
    }

    fn make_ed_keypair(seed_byte: u8) -> (NodePrivateKey, NodePublicKey) {
        let sk = NodePrivateKey::from_secret_key(SecretKey::from_bytes([seed_byte; 32]));
        let pk = sk.derive_public_key(KeyType::Ed25519).unwrap();
        (sk, pk)
    }

    fn make_ed_manifest(
        master: &(NodePrivateKey, NodePublicKey),
        signing: &(NodePrivateKey, NodePublicKey),
        sequence: u32,
    ) -> Vec<u8> {
        let mut obj = STObject::new();
        obj.insert(sf::SEQUENCE, STValue::UInt32(sequence)).unwrap();
        obj.insert(sf::PUBLIC_KEY, STValue::Vl(master.1.as_bytes().to_vec()))
            .unwrap();
        obj.insert(
            sf::SIGNING_PUB_KEY,
            STValue::Vl(signing.1.as_bytes().to_vec()),
        )
        .unwrap();
        let payload = serialize_for_signing(&obj).unwrap();
        let msig = master
            .0
            .sign_prefixed(KeyType::Ed25519, HashPrefix::Manifest, &[&payload])
            .unwrap();
        obj.insert(sf::MASTER_SIGNATURE, STValue::Vl(msig.0))
            .unwrap();
        let sig = signing
            .0
            .sign_prefixed(KeyType::Ed25519, HashPrefix::Manifest, &[&payload])
            .unwrap();
        obj.insert(sf::SIGNATURE, STValue::Vl(sig.0)).unwrap();
        serialize(&obj).unwrap()
    }

    fn make_ed_unl_json(
        pub_m: &(NodePrivateKey, NodePublicKey),
        pub_e: &(NodePrivateKey, NodePublicKey),
        val_m_pk: &NodePublicKey,
        val_man: &[u8],
    ) -> String {
        let man_b64 = b64_encode(&make_ed_manifest(pub_m, pub_e, 1));
        let blob_json = format!(
            "{{\"sequence\":1,\"effective\":100,\"expiration\":5000,\"validators\":[{{\"validation_public_key\":\"{}\",\"manifest\":\"{}\"}}]}}",
            hex_upper(val_m_pk.as_bytes()),
            b64_encode(val_man),
        );
        let sig_hex = hex_lower(
            &pub_e
                .0
                .sign(KeyType::Ed25519, blob_json.as_bytes())
                .unwrap()
                .0,
        );
        format!(
            "{{\"version\":1,\"manifest\":\"{man_b64}\",\"blob\":\"{}\",\"signature\":\"{sig_hex}\"}}",
            b64_encode(blob_json.as_bytes())
        )
    }

    fn make_ed_validation(
        sk: &NodePrivateKey,
        pk: &NodePublicKey,
        ledger_hash: [u8; 32],
        ledger_seq: u32,
        signing_time: u32,
    ) -> Vec<u8> {
        let mut obj = STObject::new();
        obj.insert(sf::FLAGS, STValue::UInt32(VF_FULL_VALIDATION))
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

    fn make_hashed_header(
        ledger_seq: u32,
        parent_hash: [u8; 32],
        account_hash: [u8; 32],
        close_time: u32,
    ) -> (LedgerHeader, Vec<u8>) {
        let mut hdr = LedgerHeader {
            ledger_seq,
            drops: 100_000_000_000_000_000,
            parent_hash,
            tx_hash: [0u8; 32],
            account_hash,
            parent_close_time: close_time.saturating_sub(4),
            close_time,
            close_time_resolution: 10,
            close_flags: 0,
            hash: [0u8; 32],
            validated: false,
            accepted: true,
        };
        hdr.update_hash();
        let raw = hdr.encode_raw(true);
        (hdr, raw)
    }

    /// Miri-verified conformance test for `xrpl-light-core` audit fixes:
    /// 1. `header_by_seq` / `header_by_hash` and `parent_linked` strictly require
    ///    quorum-validated headers (unvalidated headers are never exposed).
    /// 2. `verify_directory_objects_proof_bytes` rejects non-`DirectoryNode` SLEs,
    ///    missing `Indexes`, forged children for absent/present directories, and sets
    ///    `complete = false` when `IndexNext` is present.
    #[test]
    fn miri_light_quorum_headers_and_directory_proofs() {
        let pub_m = make_ed_keypair(0x51);
        let pub_e = make_ed_keypair(0x52);
        let val_m = make_ed_keypair(0x53);
        let val_e = make_ed_keypair(0x54);
        let val_man = make_ed_manifest(&val_m, &val_e, 1);

        let mut verifier = LightVerifier::new(&hex_lower(pub_m.1.as_bytes())).unwrap();
        let unl_json = make_ed_unl_json(&pub_m, &pub_e, &val_m.1, &val_man);
        verifier.ingest_unl(&unl_json, 250).unwrap();

        let (parent_hdr, parent_raw) = make_hashed_header(100, [0u8; 32], [0u8; 32], 250);
        let (child_hdr, child_raw) = make_hashed_header(101, parent_hdr.hash, [0u8; 32], 254);

        // Unvalidated parent must NOT be returned by header_by_seq / header_by_hash or parent_linked.
        assert!(!verifier
            .verify_ledger_header_bytes(&parent_raw)
            .unwrap()
            .quorum_validated);
        assert!(verifier.header_by_seq(100).is_none());
        assert!(verifier.header_by_hash(&parent_hdr.hash).is_none());
        assert!(!verifier
            .verify_ledger_header_bytes(&child_raw)
            .unwrap()
            .parent_linked);
        assert!(verifier.header_by_seq(101).is_none());
        assert!(verifier.header_by_hash(&child_hdr.hash).is_none());

        // Quorum on parent promotes it; lookups succeed and child sees parent_linked == true.
        let v_parent = make_ed_validation(&val_e.0, &val_e.1, parent_hdr.hash, 100, 250);
        assert!(verifier
            .verify_validation_bytes_at(&v_parent, 250)
            .unwrap()
            .quorum_met);
        assert_eq!(verifier.header_by_seq(100).unwrap().hash, parent_hdr.hash);
        assert_eq!(
            verifier.header_by_hash(&parent_hdr.hash).unwrap().ledger_seq,
            100
        );
        let child_res = verifier.verify_ledger_header_bytes(&child_raw).unwrap();
        assert!(child_res.parent_linked);
        assert!(!child_res.quorum_validated);
        assert!(verifier.header_by_seq(101).is_none());

        // Build SHAMap state with AccountRoot + DirectoryNode variants for proof checks.
        let acct = AccountId::from_base58("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh").unwrap();
        let acct_key = account_keylet_bytes("rHb9CJAWyB4rj91VRWn96DkukG4bwdtyTh").unwrap();
        let mut acct_sle = STObject::new();
        acct_sle
            .set_u16(sf::LEDGER_ENTRY_TYPE, LedgerEntryType::AccountRoot.as_u16())
            .unwrap();
        acct_sle.set_account(sf::ACCOUNT, acct).unwrap();
        acct_sle
            .set_amount(sf::BALANCE, STAmount::xrp(10_000_000).unwrap())
            .unwrap();
        acct_sle.set_u32(sf::FLAGS, 0).unwrap();
        acct_sle.set_u32(sf::OWNER_COUNT, 0).unwrap();
        acct_sle
            .set_h256(sf::PREVIOUS_TXN_ID, Hash256([0u8; 32]))
            .unwrap();
        acct_sle.set_u32(sf::PREVIOUS_TXN_LGR_SEQ, 1).unwrap();
        acct_sle.set_u32(sf::SEQUENCE, 1).unwrap();

        let mut dir_no_idx = STObject::new();
        dir_no_idx
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::DirectoryNode.as_u16(),
            )
            .unwrap();
        dir_no_idx.set_u32(sf::FLAGS, 0).unwrap();
        dir_no_idx
            .set_h256(sf::ROOT_INDEX, Hash256([0x11; 32]))
            .unwrap();
        let dir_no_idx_key = [0x22u8; 32];

        let mut dir_next = STObject::new();
        dir_next
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::DirectoryNode.as_u16(),
            )
            .unwrap();
        dir_next.set_u32(sf::FLAGS, 0).unwrap();
        dir_next
            .set_h256(sf::ROOT_INDEX, Hash256([0x33; 32]))
            .unwrap();
        dir_next
            .set_vector256(sf::INDEXES, vec![Hash256(acct_key)])
            .unwrap();
        dir_next.set_u64(sf::INDEX_NEXT, 1).unwrap();
        let dir_next_key = [0x33u8; 32];

        let mut dir_complete = STObject::new();
        dir_complete
            .set_u16(
                sf::LEDGER_ENTRY_TYPE,
                LedgerEntryType::DirectoryNode.as_u16(),
            )
            .unwrap();
        dir_complete.set_u32(sf::FLAGS, 0).unwrap();
        dir_complete
            .set_h256(sf::ROOT_INDEX, Hash256([0x44; 32]))
            .unwrap();
        dir_complete
            .set_vector256(sf::INDEXES, vec![Hash256(acct_key)])
            .unwrap();
        let dir_complete_key = [0x44u8; 32];
        let absent_dir_key = [0x55u8; 32];

        let mut map = SHAMap::new(SHAMapKind::State);
        map.upsert(acct_key, serialize(&acct_sle).unwrap()).unwrap();
        map.upsert(dir_no_idx_key, serialize(&dir_no_idx).unwrap())
            .unwrap();
        map.upsert(dir_next_key, serialize(&dir_next).unwrap())
            .unwrap();
        map.upsert(dir_complete_key, serialize(&dir_complete).unwrap())
            .unwrap();

        let (state_hdr, state_raw) =
            make_hashed_header(200, parent_hdr.hash, map.root_hash(), 260);
        let v_state = make_ed_validation(&val_e.0, &val_e.1, state_hdr.hash, 200, 260);
        assert!(verifier
            .verify_validation_bytes_at(&v_state, 260)
            .unwrap()
            .quorum_met);
        assert!(verifier
            .verify_ledger_header_bytes(&state_raw)
            .unwrap()
            .quorum_validated);

        let acct_path = map.prove(&acct_key).unwrap().path;
        let no_idx_path = map.prove(&dir_no_idx_key).unwrap().path;
        let next_path = map.prove(&dir_next_key).unwrap().path;
        let complete_path = map.prove(&dir_complete_key).unwrap().path;
        let absent_path = map.prove(&absent_dir_key).unwrap().path;

        // Rejects non-DirectoryNode SLE, missing Indexes, absent-dir with child proofs, and forged child key.
        assert!(verifier
            .verify_directory_objects_proof_bytes(&state_hdr.hash, None, &acct_key, &acct_path, &[])
            .is_err());
        assert!(verifier
            .verify_directory_objects_proof_bytes(
                &state_hdr.hash,
                None,
                &dir_no_idx_key,
                &no_idx_path,
                &[]
            )
            .is_err());
        assert!(verifier
            .verify_directory_objects_proof_bytes(
                &state_hdr.hash,
                None,
                &absent_dir_key,
                &absent_path,
                &[(acct_key, acct_path.clone())]
            )
            .is_err());
        assert!(verifier
            .verify_directory_objects_proof_bytes(
                &state_hdr.hash,
                None,
                &dir_complete_key,
                &complete_path,
                &[(dir_next_key, next_path.clone())]
            )
            .is_err());

        // IndexNext present -> complete = false; absent -> complete = true.
        let res_next = verifier
            .verify_directory_objects_proof_bytes(
                &state_hdr.hash,
                None,
                &dir_next_key,
                &next_path,
                &[(acct_key, acct_path.clone())],
            )
            .unwrap();
        assert!(!res_next.complete);
        assert_eq!(res_next.index_next, Some(1));

        let res_complete = verifier
            .verify_directory_objects_proof_bytes(
                &state_hdr.hash,
                None,
                &dir_complete_key,
                &complete_path,
                &[(acct_key, acct_path)],
            )
            .unwrap();
        assert!(res_complete.complete);
        assert_eq!(res_complete.proven_count, 1);
    }

    /// Conformance bridge for `specs/NegativeUNL.tla`:
    /// Drives live `ValidationTracker` under Miri to verify partial (`!is_full`) and
    /// Negative-UNL validations never enter `acquiring` or trigger `acq_preempt`.
    #[test]
    fn conformance_validation_tracker_partial_and_neg_unl_no_preempt() {
        let keys: Vec<(NodePrivateKey, NodePublicKey)> = (0..5u8)
            .map(|i| make_ed_keypair(0x70 + i))
            .collect();
        let unl: Vec<NodePublicKey> = keys.iter().map(|(_, pk)| *pk).collect();
        let mut tracker = ValidationTracker::new(unl, ConsensusParms::default());
        assert_eq!(tracker.quorum(), 4);

        let (genesis, _) = make_hashed_header(1, [0u8; 32], [0u8; 32], 100);
        let (curr, _) = make_hashed_header(2, genesis.hash, [0u8; 32], 110);
        let unacq_fork = Hash256([0x88; 32]);
        tracker.register_ledger_header(genesis);
        tracker.register_ledger_header(curr.clone());

        let now = 300u32;
        for (idx, (sk, pk)) in keys.iter().take(4).enumerate() {
            let payload = ValidationPayload {
                ledger_seq: 2,
                ledger_hash: unacq_fork,
                signing_time: now,
                is_full: false,
                consensus_hash: None,
                close_time: None,
                cookie: Some(idx as u64),
                validated_hash: None,
                load_fee: None,
                server_version: None,
                base_fee_drops: None,
                reserve_base_drops: None,
                reserve_increment_drops: None,
                amendments: None,
            };
            let v = SignedValidation::build_and_sign(&payload, pk, sk).unwrap();
            assert_eq!(tracker.add(now, v), ValStatus::Current);
        }
        assert!(tracker.acquiring_ledgers().is_empty());
        assert_eq!(tracker.get_preferred(&curr), None);

        // With explicit quorum override 3 and keys[0] on Negative UNL,
        // 1 Negative-UNL full + 2 active full validations on seq 4 (> curr + 1)
        // must NOT trigger acq_preempt; a 3rd active full meets quorum, and adding
        // keys[1] to Negative UNL immediately withdraws preemption.
        let mut neg = HashSet::new();
        neg.insert(keys[0].1.node_id());
        tracker.set_negative_unl(neg.clone());
        tracker.set_quorum_override(Some(3));
        let fork2 = Hash256([0x99; 32]);
        for (idx, (sk, pk)) in keys.iter().take(3).enumerate() {
            let payload = ValidationPayload {
                ledger_seq: 4,
                ledger_hash: fork2,
                signing_time: now + 1,
                is_full: true,
                consensus_hash: None,
                close_time: None,
                cookie: Some(10 + idx as u64),
                validated_hash: None,
                load_fee: None,
                server_version: None,
                base_fee_drops: None,
                reserve_base_drops: None,
                reserve_increment_drops: None,
                amendments: None,
            };
            let v = SignedValidation::build_and_sign(&payload, pk, sk).unwrap();
            assert_eq!(tracker.add(now + 1, v), ValStatus::Current);
        }
        assert_eq!(tracker.acquiring_ledgers(), vec![(4, fork2, 2)]);
        assert_eq!(tracker.get_preferred(&curr), None);

        let v3 = SignedValidation::build_and_sign(
            &ValidationPayload {
                ledger_seq: 4,
                ledger_hash: fork2,
                signing_time: now + 1,
                is_full: true,
                consensus_hash: None,
                close_time: None,
                cookie: Some(13),
                validated_hash: None,
                load_fee: None,
                server_version: None,
                base_fee_drops: None,
                reserve_base_drops: None,
                reserve_increment_drops: None,
                amendments: None,
            },
            &keys[3].1,
            &keys[3].0,
        )
        .unwrap();
        assert_eq!(tracker.add(now + 1, v3), ValStatus::Current);
        assert_eq!(tracker.get_preferred(&curr), Some((4, fork2)));

        neg.insert(keys[1].1.node_id());
        tracker.set_negative_unl(neg);
        assert_eq!(tracker.get_preferred(&curr), None);
    }

    /// Miri UB-verification, functional lifecycle, and zeroization memory-behavior test for
    /// `xrpl-crypto` (not a constant-time proof):
    /// Proves under Miri that `#[repr(transparent)]` `SecretKey` and `Seed` zeroize all
    /// underlying bytes on drop (verified via in-place drop + raw byte read), format exact
    /// redacted `Debug` strings, validate Base58Check checksums, and sign/verify cleanly.
    #[test]
    fn miri_crypto_secret_lifecycle_and_zeroize_on_drop() {
        // 1. Prove SecretKey([u8; 32]) is genuinely zeroed on drop with zero UB.
        let mut sk_slot = std::mem::MaybeUninit::new(SecretKey::from_bytes([0xA5u8; 32]));
        let sk_ptr = sk_slot.as_mut_ptr();
        // SAFETY: `sk_ptr` points to an initialized `SecretKey` owned by `sk_slot`.
        // `SecretKey` is `#[repr(transparent)]` over `[u8; 32]` whose Drop writes 0u8
        // to every byte via `write_volatile`, leaving all 32 bytes initialized as 0.
        unsafe {
            core::ptr::drop_in_place(sk_ptr);
            let wiped = core::ptr::read(sk_ptr as *const [u8; 32]);
            assert_eq!(wiped, [0u8; 32]);
        }

        // 2. Prove Seed([u8; 16]) is genuinely zeroed on drop with zero UB.
        let mut seed_slot = std::mem::MaybeUninit::new(Seed::from_bytes([0x5Au8; 16]));
        let seed_ptr = seed_slot.as_mut_ptr();
        // SAFETY: `Seed` is `#[repr(transparent)]` over `[u8; 16]` whose Drop volatile-zeros
        // all 16 bytes, leaving the slot initialized as `[0u8; 16]`.
        unsafe {
            core::ptr::drop_in_place(seed_ptr);
            let wiped = core::ptr::read(seed_ptr as *const [u8; 16]);
            assert_eq!(wiped, [0u8; 16]);
        }

        // 3. Seed equality, exact Debug redaction, Base58Check checksum rejection, and signing.
        let s1 = Seed::from_slice(&[0x7Eu8; 16]).unwrap();
        let s2 = Seed::from_bytes([0x7Eu8; 16]);
        let s3 = Seed::from_bytes([0x7Fu8; 16]);
        assert_eq!(s1, s2);
        assert_ne!(s1, s3);
        assert_eq!(format!("{s1:?}"), "Seed([REDACTED])");

        let b58 = s1.to_base58();
        assert_eq!(Seed::from_base58(&b58).unwrap(), s1);
        let mut bad = b58.as_bytes().to_vec();
        bad[4] = if bad[4] == b'r' { b'p' } else { b'r' };
        assert_eq!(
            Seed::from_base58(&String::from_utf8(bad).unwrap()),
            Err(CryptoError::InvalidBase58Checksum)
        );

        let (ed_pk, ed_sk) = s1.derive_node_keypair(KeyType::Ed25519).unwrap();
        assert_eq!(format!("{ed_sk:?}"), "NodePrivateKey([REDACTED])");
        assert_eq!(
            format!("{:?}", ed_sk.as_secret_key()),
            "SecretKey([REDACTED])"
        );
        let msg = b"challenger-miri-crypto-lifecycle";
        let ed_sig = ed_sk.sign(KeyType::Ed25519, msg).unwrap();
        assert!(ed_pk.verify(msg, ed_sig.as_bytes()));
        assert!(!ed_pk.verify(b"tampered", ed_sig.as_bytes()));

        let (secp_pk, secp_sk) = s1.derive_account_keypair(KeyType::Secp256k1).unwrap();
        assert_eq!(format!("{secp_sk:?}"), "AccountPrivateKey([REDACTED])");
        let secp_sig = secp_sk.sign(KeyType::Secp256k1, msg).unwrap();
        assert!(secp_pk.verify(msg, secp_sig.as_bytes()));
    }

    /// Miri UB-verification & conformance test for `xrpl-shamap`:
    /// 1. `get_node_fat_bounded` strictly enforces `max_nodes` and `max_bytes` budgets.
    /// 2. `try_delete` on a mutable fork with an `Unloaded` sole sibling returns
    ///    `Err(SHAMapError::MissingNode)` atomically without corrupting root hash or leaves.
    #[test]
    fn miri_shamap_try_delete_unloaded_rollback_and_fat_bounded() {
        let mut full = SHAMap::new(SHAMapKind::State);
        let mut k1 = [0u8; 32];
        k1[0] = 0x10;
        let mut k2 = [0u8; 32];
        k2[0] = 0x11;
        let mut k3 = [0u8; 32];
        k3[0] = 0x20;

        full.insert(k1, vec![0xAA; 24]).unwrap();
        full.insert(k2, vec![0xBB; 24]).unwrap();
        full.insert(k3, vec![0xCC; 24]).unwrap();
        let full_root = full.root_hash();

        // Budget enforcement on get_node_fat_bounded.
        assert!(full
            .get_node_fat_bounded(&SHAMapNodeID::root(), 2, true, 0, usize::MAX)
            .unwrap()
            .is_empty());
        assert!(full
            .get_node_fat_bounded(&SHAMapNodeID::root(), 2, true, usize::MAX, 0)
            .unwrap()
            .is_empty());

        let one_node = full
            .get_node_fat_bounded(&SHAMapNodeID::root(), 2, true, 1, usize::MAX)
            .unwrap();
        assert_eq!(one_node.len(), 1);
        assert!(one_node[0].0.is_root());

        let two_nodes = full
            .get_node_fat_bounded(&SHAMapNodeID::root(), 2, true, 2, usize::MAX)
            .unwrap();
        assert_eq!(two_nodes.len(), 2);

        let byte_cap = one_node[0].1.len() + 10;
        let byte_bounded = full
            .get_node_fat_bounded(&SHAMapNodeID::root(), 2, true, usize::MAX, byte_cap)
            .unwrap();
        let total_bytes: usize = byte_bounded.iter().map(|(_, b)| b.len()).sum();
        assert!(total_bytes <= byte_cap);
        assert!(!byte_bounded.is_empty());

        // Construct a partially-loaded mutable fork where depth-1 branch 0 is Leaf(k1)
        // and depth-1 branch 1 is Unloaded(k2), leaving k1's sole sibling unloaded.
        let inner_id = SHAMapNodeID::new(1, k1).unwrap();
        let leaf1_id = SHAMapNodeID::new(2, k1).unwrap();
        let inner_wire = full
            .get_node_fat_bounded(&inner_id, 0, false, 1, usize::MAX)
            .unwrap();
        let leaf1_wire = full
            .get_node_fat_bounded(&leaf1_id, 0, true, 1, usize::MAX)
            .unwrap();
        assert_eq!(inner_wire.len(), 1);
        assert_eq!(leaf1_wire.len(), 1);

        let mut syncing = SHAMap::new_syncing(SHAMapKind::State, full_root);
        syncing.add_root_node_wire(&one_node[0].1).unwrap();
        syncing
            .add_known_node_wire(&inner_id, &inner_wire[0].1)
            .unwrap();
        syncing
            .add_known_node_wire(&leaf1_id, &leaf1_wire[0].1)
            .unwrap();
        syncing.set_immutable();

        let mut fork = syncing.snapshot();
        let before_hash = fork.root_hash();
        assert_eq!(before_hash, full_root);
        assert!(fork.contains_key(&k1));

        let err = fork.try_delete(&k1).unwrap_err();
        assert!(matches!(err, SHAMapError::MissingNode { .. }));
        assert_eq!(fork.root_hash(), before_hash);
        assert!(fork.contains_key(&k1));
    }

    /// Miri UB-verification & conformance test for `xrpl-light-core`:
    /// 1. `try_pack_proposal_wire` valid, exact 1024-byte boundary, and rejected inputs.
    /// 2. `ingest_unl` Ripple epoch zero, pre-effective, at-expiration, and active bounds.
    /// 3. `quorum_required` 80% ceiling threshold before and after UNL ingestion.
    #[test]
    fn miri_light_proposal_wire_unl_epoch_and_quorum() {
        let prev = [0x11u8; 32];
        let tx_hash = [0x22u8; 32];

        // Valid typical proposal wire.
        let pk = [0xEDu8; 33];
        let sig = [0x99u8; 64];
        let wire = try_pack_proposal_wire(7, 12345, &prev, &tx_hash, &pk, &sig).unwrap();
        assert_eq!(wire.len(), 75 + 33 + 64);
        assert_eq!(u32::from_be_bytes(wire[0..4].try_into().unwrap()), 7);
        assert_eq!(u32::from_be_bytes(wire[4..8].try_into().unwrap()), 12345);
        assert_eq!(&wire[8..40], &prev);
        assert_eq!(&wire[40..72], &tx_hash);
        assert_eq!(wire[72], 33);
        assert_eq!(u16::from_be_bytes(wire[106..108].try_into().unwrap()), 64);

        // Exact MAX_PROPOSAL_BYTES (1024) boundary: 75 + 33 + 916 = 1024.
        let max_sig = vec![0xABu8; 916];
        let boundary = try_pack_proposal_wire(0, 0, &prev, &tx_hash, &pk, &max_sig).unwrap();
        assert_eq!(boundary.len(), 1024);

        // Rejected: 1025 bytes (> MAX_PROPOSAL_BYTES) and pk > u8::MAX (256 bytes).
        let over_sig = vec![0xABu8; 917];
        assert!(try_pack_proposal_wire(0, 0, &prev, &tx_hash, &pk, &over_sig).is_err());
        let over_pk = vec![0xEDu8; 256];
        assert!(try_pack_proposal_wire(0, 0, &prev, &tx_hash, &over_pk, &sig).is_err());

        // UNL epoch/expiry checks and quorum_required.
        let pub_m = make_ed_keypair(0x61);
        let pub_e = make_ed_keypair(0x62);
        let val_m = make_ed_keypair(0x63);
        let val_e = make_ed_keypair(0x64);
        let val_man = make_ed_manifest(&val_m, &val_e, 1);
        let unl_json = make_ed_unl_json(&pub_m, &pub_e, &val_m.1, &val_man);

        let mut verifier = LightVerifier::new(&hex_lower(pub_m.1.as_bytes())).unwrap();
        assert_eq!(verifier.quorum_required(), 0);
        // Zero epoch and at-expiration (== 5000) rejected.
        assert!(verifier.ingest_unl(&unl_json, 0).is_err());
        assert!(verifier.ingest_unl(&unl_json, 5000).is_err());
        assert_eq!(verifier.quorum_required(), 0);

        // Active at effective (100) accepted; expiry boundary checks on 99, 100, 4999, 5000.
        verifier.ingest_unl(&unl_json, 100).unwrap();
        assert_eq!(verifier.quorum_required(), 1);
        assert!(verifier.is_unl_expired(99));
        assert!(!verifier.is_unl_expired(100));
        assert!(!verifier.is_unl_expired(4999));
        assert!(verifier.is_unl_expired(5000));
    }

    /// Miri UB-verification & conformance test for `xrpl-overlay`:
    /// 1. `try_decode_header` for uncompressed, compressed, partial, and malformed headers.
    /// 2. `ProtoWriter` / `ProtoReader` round-trip, `skip_field`, and malformed varint/bounds rejection.
    /// 3. `siphash_2_4` official reference vectors and `short_tx_id` determinism/sensitivity.
    #[test]
    fn miri_overlay_header_proto_reader_and_siphash() {
        // 1. try_decode_header: uncompressed + compressed + error paths.
        assert!(try_decode_header(&[]).unwrap().is_none());
        assert!(try_decode_header(&[0x00, 0x00, 0x00, 0x10, 0x00])
            .unwrap()
            .is_none());

        let mut uncomp = [0u8; HEADER_LEN];
        uncomp[0..4].copy_from_slice(&16u32.to_be_bytes());
        uncomp[4..6].copy_from_slice(&MessageType::MtPing.as_u16().to_be_bytes());
        let hdr = try_decode_header(&uncomp).unwrap().unwrap();
        assert!(!hdr.compressed);
        assert_eq!(hdr.header_len, HEADER_LEN);
        assert_eq!(hdr.payload_len, 16);
        assert_eq!(hdr.uncompressed_len, None);
        assert_eq!(hdr.message_type, MessageType::MtPing);

        // Oversized Ping payload rejected.
        let mut big_ping = [0u8; HEADER_LEN];
        big_ping[0..4].copy_from_slice(&((MAX_PING_MESSAGE_SIZE as u32) + 1).to_be_bytes());
        big_ping[4..6].copy_from_slice(&MessageType::MtPing.as_u16().to_be_bytes());
        assert!(try_decode_header(&big_ping).is_err());

        // Invalid uncompressed top bits (0x04).
        assert!(try_decode_header(&[0x04, 0, 0, 1, 0, 3]).is_err());

        // Compressed 10-byte header: partial (< 10B), valid, and invalid marker bits.
        assert!(try_decode_header(&[0x90, 0, 0, 16, 0, 30, 0, 0, 0])
            .unwrap()
            .is_none());
        let mut comp = [0u8; COMPRESSED_HEADER_LEN];
        let comp_len_word = 0x9000_0000u32 | 64u32;
        comp[0..4].copy_from_slice(&comp_len_word.to_be_bytes());
        comp[4..6].copy_from_slice(&MessageType::MtTransaction.as_u16().to_be_bytes());
        comp[6..10].copy_from_slice(&128u32.to_be_bytes());
        let chdr = try_decode_header(&comp).unwrap().unwrap();
        assert!(chdr.compressed);
        assert_eq!(chdr.header_len, COMPRESSED_HEADER_LEN);
        assert_eq!(chdr.payload_len, 64);
        assert_eq!(chdr.uncompressed_len, Some(128));
        assert_eq!(chdr.message_type, MessageType::MtTransaction);
        assert!(try_decode_header(&[0x80, 0, 0, 1, 0, 30, 0, 0, 0, 1]).is_err());
        assert!(try_decode_header(&[0x94, 0, 0, 1, 0, 30, 0, 0, 0, 1]).is_err());

        // 2. ProtoWriter / ProtoReader round-trip, skip_field, and malformed inputs.
        let mut w = ProtoWriter::new();
        w.write_varint_u64(1, u64::MAX);
        w.write_varint_u32(2, 42);
        w.write_varint_i32(3, -7);
        w.write_bool(4, true);
        w.write_bytes(5, b"\xDE\xAD\xBE\xEF");
        w.write_string(6, "xrpl");
        w.write_fixed64(7, 0x0123_4567_89AB_CDEF);
        w.write_fixed32(8, 0xCAFE_BABE);
        let encoded = w.into_vec();

        let mut r = ProtoReader::new(&encoded);
        assert_eq!(r.read_tag().unwrap(), Some((1, WireType::Varint)));
        assert_eq!(r.read_varint_u64(WireType::Varint).unwrap(), u64::MAX);
        assert_eq!(r.read_tag().unwrap(), Some((2, WireType::Varint)));
        assert_eq!(r.read_varint_u32(WireType::Varint).unwrap(), 42);
        assert_eq!(r.read_tag().unwrap(), Some((3, WireType::Varint)));
        assert_eq!(r.read_varint_i32(WireType::Varint).unwrap(), -7);
        assert_eq!(r.read_tag().unwrap(), Some((4, WireType::Varint)));
        assert!(r.read_bool(WireType::Varint).unwrap());
        assert_eq!(r.read_tag().unwrap(), Some((5, WireType::LengthDelimited)));
        assert_eq!(
            r.read_bytes(WireType::LengthDelimited).unwrap(),
            b"\xDE\xAD\xBE\xEF"
        );
        assert_eq!(r.read_tag().unwrap(), Some((6, WireType::LengthDelimited)));
        assert_eq!(r.read_string(WireType::LengthDelimited).unwrap(), "xrpl");
        assert_eq!(r.read_tag().unwrap(), Some((7, WireType::Fixed64)));
        assert_eq!(
            r.read_fixed64(WireType::Fixed64).unwrap(),
            0x0123_4567_89AB_CDEF
        );
        assert_eq!(r.read_tag().unwrap(), Some((8, WireType::Fixed32)));
        assert_eq!(r.read_fixed32(WireType::Fixed32).unwrap(), 0xCAFE_BABE);
        assert_eq!(r.read_tag().unwrap(), None);
        assert!(r.is_empty());

        // Skip all fields cleanly on a second pass.
        let mut r_skip = ProtoReader::new(&encoded);
        while let Some((_, wt)) = r_skip.read_tag().unwrap() {
            r_skip.skip_field(wt).unwrap();
        }
        assert!(r_skip.is_empty());
        assert!(r_skip.skip_field(WireType::StartGroup).is_err());

        // Malformed varints / field 0 / truncated bytes / invalid UTF-8 rejected.
        assert!(ProtoReader::new(&[0x80]).read_raw_varint().is_err());
        assert!(ProtoReader::new(&[0x80; 11]).read_raw_varint().is_err());
        assert!(ProtoReader::new(&[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02])
            .read_raw_varint()
            .is_err());
        assert!(ProtoReader::new(&[0x00]).read_tag().is_err());
        let mut trunc_bytes = ProtoReader::new(&[0x0A, 0x05, 0x01, 0x02]);
        let (_, wt) = trunc_bytes.read_tag().unwrap().unwrap();
        assert!(trunc_bytes.read_bytes(wt).is_err());

        // 3. SipHash-2-4 official reference test vectors (Aumasson & Bernstein) + short_tx_id.
        let key: [u8; 16] = core::array::from_fn(|i| i as u8);
        let msg15: [u8; 15] = core::array::from_fn(|i| i as u8);
        assert_eq!(siphash_2_4(&key, &[]), 0x726f_db47_dd0e_0e31);
        assert_eq!(siphash_2_4(&key, &msg15), 0xa129_ca61_49be_45e5);

        let tx1 = Hash256([0x11u8; 32]);
        let tx2 = Hash256([0x12u8; 32]);
        let key2 = [0xFFu8; 16];
        assert_eq!(short_tx_id(&key, &tx1), siphash_2_4(&key, tx1.as_bytes()));
        assert_ne!(short_tx_id(&key, &tx1), short_tx_id(&key, &tx2));
        assert_ne!(short_tx_id(&key, &tx1), short_tx_id(&key2, &tx1));
    }

    /// Miri UB-verification & conformance test for `challenger-archive` Bloom helpers:
    /// Proves `bloom_insert`, `bloom_insert_32`, `bloom_contains`, and `bloom_contains_32`
    /// have zero UB, zero false negatives, and safely return `false` on wrong-length slices.
    #[test]
    fn miri_archive_bloom_insert_and_contains() {
        let mut bits = vec![0u8; BLOOM_BYTES];
        let acct1 = [0x11u8; 20];
        let acct2 = [0x22u8; 20];
        let acct_missing = [0x33u8; 20];
        let nft1 = [0x44u8; 32];
        let nft2 = [0x55u8; 32];
        let nft_missing = [0x66u8; 32];

        assert!(!bloom_contains(&bits, &acct1));
        assert!(!bloom_contains_32(&bits, &nft1));

        bloom_insert(&mut bits, &acct1);
        bloom_insert(&mut bits, &acct2);
        bloom_insert_32(&mut bits, &nft1);
        bloom_insert_32(&mut bits, &nft2);

        assert!(bloom_contains(&bits, &acct1));
        assert!(bloom_contains(&bits, &acct2));
        assert!(!bloom_contains(&bits, &acct_missing));
        assert!(bloom_contains_32(&bits, &nft1));
        assert!(bloom_contains_32(&bits, &nft2));
        assert!(!bloom_contains_32(&bits, &nft_missing));

        // Wrong-length slices safely return false without out-of-bounds indexing.
        assert!(!bloom_contains(&[], &acct1));
        assert!(!bloom_contains(&[0xFFu8; 64], &acct1));
        assert!(!bloom_contains_32(&[], &nft1));
        assert!(!bloom_contains_32(&[0xFFu8; 64], &nft1));
    }
}
