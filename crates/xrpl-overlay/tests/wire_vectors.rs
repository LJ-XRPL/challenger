//! Deterministic wire-format vectors, Protobuf schema checks, crypto/codec/SHAMap
//! integration tests, and HTTP/1.1 Upgrade handshake verification.

use std::net::SocketAddr;

use bytes::BytesMut;
use xrpl_codec::{
    field::sf, serialize, sign_transaction, sign_validation, transaction_id, STObject,
    TransactionType,
};
use xrpl_crypto::{AccountId, Hash256, KeyType, Seed};
use xrpl_overlay::{
    decode_base64, encode_base64, encode_frame, make_shared_value_from_tls_finished,
    perform_inbound_handshake, perform_outbound_handshake, try_decode_frame, try_decode_header,
    HandshakeConfig, MessageType, NodeEvent, NodeStatus, ObjectType, OverlayError, PeerMessage,
    PingType, ProtoMessage, ProtoReader, ProtoWriter, ProtocolVersion, TMCluster, TMClusterNode,
    TMEndpointV2, TMEndpoints, TMGetLedger, TMGetObjectByHash, TMHaveTransactionSet,
    TMHaveTransactions, TMIndexedObject, TMLedgerData, TMLedgerInfoType, TMLedgerMapType,
    TMLedgerNode, TMLedgerType, TMLoadSource, TMManifest, TMManifests, TMPing, TMProofPathRequest,
    TMProofPathResponse, TMProposeSet, TMQueryType, TMReplayDeltaRequest, TMReplayDeltaResponse,
    TMReplyError, TMSquelch, TMStatusChange, TMTransaction, TMTransactions, TMValidation,
    TMValidatorListCollection, TransactionStatus, TxSetStatus, ValidatorBlobInfo, WireType,
    HEADER_LEN, MAX_MESSAGE_SIZE, MAX_PING_MESSAGE_SIZE,
};
use xrpl_shamap::{LedgerHeader, SHAMap, SHAMapKind, SHAMapNodeID};

#[test]
fn framing_all_message_types_and_bounds() {
    let all_types = [
        (1u16, MessageType::MtHello),
        (2, MessageType::MtManifests),
        (3, MessageType::MtPing),
        (5, MessageType::MtCluster),
        (15, MessageType::MtEndpoints),
        (30, MessageType::MtTransaction),
        (31, MessageType::MtGetLedger),
        (32, MessageType::MtLedgerData),
        (33, MessageType::MtProposeLedger),
        (34, MessageType::MtStatusChange),
        (35, MessageType::MtHaveSet),
        (41, MessageType::MtValidation),
        (42, MessageType::MtGetObjects),
        (55, MessageType::MtSquelch),
        (56, MessageType::MtValidatorListCollection),
        (57, MessageType::MtProofPathReq),
        (58, MessageType::MtProofPathResponse),
        (59, MessageType::MtReplayDeltaReq),
        (60, MessageType::MtReplayDeltaResponse),
        (63, MessageType::MtHaveTransactions),
        (64, MessageType::MtTransactions),
    ];

    let mut wire = BytesMut::new();
    for (code, expected) in all_types {
        assert_eq!(MessageType::from_u16(code), expected);
        assert_eq!(expected.as_u16(), code);
        encode_frame(expected, b"\x08\x01", &mut wire).unwrap();
    }

    for (_, expected) in all_types {
        let (decoded_type, payload) = try_decode_frame(&mut wire).unwrap().unwrap();
        assert_eq!(decoded_type, expected);
        assert_eq!(payload.as_ref(), b"\x08\x01");
    }
    assert!(wire.is_empty());

    // Exact MAX_MESSAGE_SIZE header (64 MiB) rejected on 10B or >64 MiB
    let oversize = ((MAX_MESSAGE_SIZE as u32) + 1).to_be_bytes();
    let mut hdr = [0u8; 6];
    hdr[0..4].copy_from_slice(&oversize);
    hdr[4..6].copy_from_slice(&30u16.to_be_bytes());
    // Note: bit 26 of 67_108_865 is set -> invalid uncompressed marker 0x04
    assert!(try_decode_header(&hdr).is_err());

    // Compressed ping exceeding MAX_PING_MESSAGE_SIZE rejected from header alone
    let mut comp_ping = [0x90u8, 0, 0, 20, 0, 3, 0, 0, 0x03, 0xFB]; // 1019 + 10 = 1029 > 1024
    assert!(matches!(
        try_decode_header(&comp_ping).unwrap_err(),
        OverlayError::PayloadTooLarge {
            size: 1029,
            max: MAX_PING_MESSAGE_SIZE
        }
    ));
    comp_ping[9] = 0xF6; // 1014 + 10 = 1024 <= 1024
    assert!(try_decode_header(&comp_ping).unwrap().unwrap().compressed);
    assert_eq!(HEADER_LEN, 6);
}

#[test]
fn hand_computed_protobuf_wire_vectors() {
    // TMPing: type=PtPing(0), seq=42 -> tag1=(1<<3)|0=0x08 val=0x00, tag2=(2<<3)|0=0x10 val=0x2a
    let ping = TMPing {
        ping_type: PingType::PtPing,
        seq: Some(42),
        ping_time: None,
        net_time: None,
    };
    assert_eq!(ping.to_proto_bytes().as_ref(), &[0x08, 0x00, 0x10, 0x2A]);
    assert_eq!(
        TMPing::decode_proto(&[0x08, 0x00, 0x10, 0x2A]).unwrap(),
        ping
    );

    // TMPing with legacy ping_time=300 (0xAC 0x02), net_time=1000 (0xE8 0x07)
    let ping_legacy = TMPing {
        ping_type: PingType::PtPong,
        seq: Some(7),
        ping_time: Some(300),
        net_time: Some(1000),
    };
    assert_eq!(
        ping_legacy.to_proto_bytes().as_ref(),
        &[0x08, 0x01, 0x10, 0x07, 0x18, 0xAC, 0x02, 0x20, 0xE8, 0x07]
    );
    assert_eq!(
        TMPing::decode_proto(ping_legacy.to_proto_bytes().as_ref()).unwrap(),
        ping_legacy
    );

    // TMHaveTransactionSet: status=TsHave(1), hash=[0xAA; 32]
    let have_set = TMHaveTransactionSet {
        status: TxSetStatus::TsHave,
        hash: Hash256([0xAA; 32]),
    };
    let mut expected = vec![0x08, 0x01, 0x12, 0x20];
    expected.extend_from_slice(&[0xAA; 32]);
    assert_eq!(have_set.to_proto_bytes().as_ref(), expected.as_slice());
    assert_eq!(
        TMHaveTransactionSet::decode_proto(&expected).unwrap(),
        have_set
    );

    // Missing required field fails cleanly
    assert!(matches!(
        TMHaveTransactionSet::decode_proto(&[0x08, 0x01]).unwrap_err(),
        OverlayError::Protobuf(_)
    ));

    // Unknown fields (varint, len-delimited, fixed32, fixed64) skipped cleanly; groups rejected
    let mut with_unknown = ProtoWriter::new();
    with_unknown.write_varint_u32(1, 0);
    with_unknown.write_varint_u64(99, 123_456);
    with_unknown.write_bytes(100, b"unknown-blob");
    with_unknown.write_fixed32(101, 0xCAFE_BABE);
    with_unknown.write_fixed64(102, 0x0102_0304_0506_0708);
    with_unknown.write_varint_u32(2, 99);
    let decoded_ping = TMPing::decode_proto(with_unknown.as_slice()).unwrap();
    assert_eq!(decoded_ping.ping_type, PingType::PtPing);
    assert_eq!(decoded_ping.seq, Some(99));

    // Deprecated group wire type (3) rejected cleanly
    let mut reader = ProtoReader::new(&[0x1B]); // field 3, StartGroup(3)
    let (_, wt) = reader.read_tag().unwrap().unwrap();
    assert_eq!(wt, WireType::StartGroup);
    assert!(matches!(
        reader.skip_field(wt).unwrap_err(),
        OverlayError::Protobuf(_)
    ));
}

#[test]
fn all_xrpl_proto_messages_roundtrip() {
    let h1 = Hash256([0x11; 32]);
    let h2 = Hash256([0x22; 32]);
    let nid = SHAMapNodeID::root().child(0x0A).unwrap().to_bytes();

    let messages = vec![
        PeerMessage::Hello(b"legacy-hello".to_vec()),
        PeerMessage::Manifests(TMManifests {
            list: vec![TMManifest {
                stobject: vec![1, 2, 3, 4],
            }],
            history: Some(false),
        }),
        PeerMessage::Ping(TMPing {
            ping_type: PingType::PtPing,
            seq: Some(12345),
            ping_time: Some(50),
            net_time: Some(900),
        }),
        PeerMessage::Cluster(TMCluster {
            cluster_nodes: vec![TMClusterNode {
                public_key: "n949f75evCHwgyP4fPVgaHqNHxUVN15PsJEZ3B3HnXPcPjcZAoy7".to_owned(),
                report_time: 700_000_000,
                node_load: 256,
                node_name: Some("validator-1".to_owned()),
                address: Some("127.0.0.1:51235".to_owned()),
            }],
            load_sources: vec![TMLoadSource {
                name: "rpc".to_owned(),
                cost: 10,
                count: Some(3),
            }],
        }),
        PeerMessage::Endpoints(TMEndpoints {
            version: 2,
            endpoints_v2: vec![TMEndpointV2 {
                endpoint: "127.0.0.1:51235".to_owned(),
                hops: 1,
            }],
        }),
        PeerMessage::Transaction(TMTransaction {
            raw_transaction: vec![0x12, 0x00, 0x00],
            status: TransactionStatus::TsNew,
            receive_timestamp: Some(750_000_000),
            deferred: Some(false),
        }),
        PeerMessage::GetLedger(TMGetLedger {
            itype: TMLedgerInfoType::LiAsNode,
            ltype: Some(TMLedgerType::LtClosed),
            ledger_hash: Some(h1),
            ledger_seq: Some(10),
            node_ids: vec![nid],
            request_cookie: Some(u64::from(u32::MAX) + 77),
            query_type: Some(TMQueryType::QtIndirect),
            query_depth: Some(2),
        }),
        PeerMessage::LedgerData(TMLedgerData {
            ledger_hash: h1,
            ledger_seq: 10,
            info_type: TMLedgerInfoType::LiAsNode,
            nodes: vec![TMLedgerNode {
                nodedata: vec![9, 8, 7],
                nodeid: None,
                id: Some(nid.to_vec()),
                depth: None,
            }],
            request_cookie: Some(77),
            error: Some(TMReplyError::ReNoNode),
        }),
        PeerMessage::ProposeSet(TMProposeSet {
            propose_seq: 2,
            current_tx_hash: h1,
            node_pub_key: vec![0x02; 33],
            close_time: 750_000_120,
            signature: vec![0x30; 70],
            previous_ledger: h2,
            checked_signature: Some(true),
            added_transactions: vec![h1],
            removed_transactions: vec![h2],
            hops: Some(1),
            sig_preverified: false,
        }),
        PeerMessage::StatusChange(TMStatusChange {
            new_status: Some(NodeStatus::NsValidating),
            new_event: Some(NodeEvent::NeAcceptedLedger),
            ledger_seq: Some(42),
            ledger_hash: Some(h1),
            ledger_hash_previous: Some(h2),
            network_time: Some(750_000_200),
            first_seq: Some(1),
            last_seq: Some(42),
        }),
        PeerMessage::HaveTransactionSet(TMHaveTransactionSet {
            status: TxSetStatus::TsCanGet,
            hash: h2,
        }),
        PeerMessage::Validation(TMValidation {
            validation: vec![0xAA; 64],
            checked_signature: Some(true),
            hops: Some(0),
            sig_preverified: false,
        }),
        PeerMessage::GetObjectByHash(TMGetObjectByHash {
            object_type: ObjectType::OtStateNode,
            query: true,
            ledger_hash: Some(h1),
            fat: Some(true),
            objects: vec![TMIndexedObject {
                hash: Some(h2),
                node_id: Some(nid.to_vec()),
                index: Some(h1),
                data: Some(vec![1, 2, 3]),
                ledger_seq: Some(42),
            }],
        }),
        PeerMessage::Squelch(TMSquelch {
            squelch: true,
            validator_pub_key: vec![0x03; 33],
            squelch_duration: Some(300),
        }),
        PeerMessage::ValidatorListCollection(TMValidatorListCollection {
            version: 2,
            manifest: vec![0x01; 16],
            blobs: vec![ValidatorBlobInfo {
                manifest: Some(vec![0x02; 16]),
                blob: b"{\"sequence\":1}".to_vec(),
                signature: vec![0x03; 64],
            }],
        }),
        PeerMessage::ProofPathRequest(TMProofPathRequest {
            key: h1,
            ledger_hash: h2,
            map_type: TMLedgerMapType::LmAccountState,
        }),
        PeerMessage::ProofPathResponse(TMProofPathResponse {
            key: h1,
            ledger_hash: h2,
            map_type: TMLedgerMapType::LmAccountState,
            ledger_header: Some(vec![0u8; 118]),
            path: vec![vec![1, 2], vec![3, 4]],
            error: None,
        }),
        PeerMessage::ReplayDeltaRequest(TMReplayDeltaRequest { ledger_hash: h1 }),
        PeerMessage::ReplayDeltaResponse(TMReplayDeltaResponse {
            ledger_hash: h1,
            ledger_header: Some(vec![0u8; 118]),
            transactions: vec![vec![0x12, 0x00]],
            error: None,
        }),
        PeerMessage::HaveTransactions(TMHaveTransactions {
            hashes: vec![h1, h2],
        }),
        PeerMessage::Transactions(TMTransactions {
            transactions: vec![TMTransaction {
                raw_transaction: vec![0x12, 0x00, 0x00],
                status: TransactionStatus::TsCommitted,
                receive_timestamp: None,
                deferred: None,
            }],
        }),
        PeerMessage::Unknown {
            message_type: 777,
            payload: b"opaque".to_vec(),
        },
    ];

    for msg in &messages {
        let mut framed = BytesMut::new();
        msg.encode_frame(&mut framed).unwrap();
        let (wire_ty, payload) = try_decode_frame(&mut framed).unwrap().unwrap();
        assert_eq!(wire_ty, msg.message_type());
        let decoded = PeerMessage::decode(wire_ty, &payload).unwrap();
        assert_eq!(&decoded, msg);
    }
}

#[test]
fn proposal_validation_and_tx_crypto_roundtrips() {
    for key_type in [KeyType::Secp256k1, KeyType::Ed25519] {
        let seed = Seed::from_passphrase("m4b-proposal-seed");
        let (_, sk) = seed.derive_node_keypair(key_type).unwrap();
        let mut proposal = TMProposeSet {
            propose_seq: 3,
            current_tx_hash: Hash256([0x44; 32]),
            node_pub_key: Vec::new(),
            close_time: 750_000_010,
            signature: Vec::new(),
            previous_ledger: Hash256([0x55; 32]),
            checked_signature: None,
            added_transactions: Vec::new(),
            removed_transactions: Vec::new(),
            hops: None,
            sig_preverified: false,
        };
        proposal.sign(&sk, key_type).unwrap();
        assert!(proposal.verify_signature().unwrap());
        let sup1 = proposal.suppression_id();

        let encoded = proposal.to_proto_bytes();
        let decoded = TMProposeSet::decode_proto(&encoded).unwrap();
        assert!(decoded.verify_signature().unwrap());
        assert_eq!(decoded.suppression_id(), sup1);

        // Tampering with close_time invalidates signature
        let mut tampered = decoded.clone();
        tampered.close_time += 1;
        assert!(!tampered.verify_signature().unwrap());
    }

    // TMValidation VAL\0 roundtrip via xrpl-codec
    let seed = Seed::from_passphrase("m4b-validation-seed");
    let (pk, sk) = seed.derive_node_keypair(KeyType::Secp256k1).unwrap();
    let mut val = STObject::new();
    val.set_u32(sf::LEDGER_SEQUENCE, 100).unwrap();
    val.set_u32(sf::SIGNING_TIME, 750_000_000).unwrap();
    val.set_h256(sf::LEDGER_HASH, Hash256([0x77; 32])).unwrap();
    sign_validation(&mut val, pk.as_public_key(), sk.as_secret_key()).unwrap();
    let val_bytes = serialize(&val).unwrap();
    let tm_val = TMValidation {
        validation: val_bytes,
        checked_signature: None,
        hops: None,
        sig_preverified: false,
    };
    assert!(tm_val.verify_signature().unwrap());
    assert_eq!(
        tm_val
            .decode_stobject()
            .unwrap()
            .get_u32(&sf::LEDGER_SEQUENCE),
        Some(100)
    );

    // TMTransaction transaction_id matches xrpl_codec::transaction_id
    let (acct_pk, acct_sk) = seed.derive_account_keypair(KeyType::Secp256k1).unwrap();
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet as u16)
        .unwrap();
    tx.set_account(sf::ACCOUNT, AccountId::from_public_key(acct_pk.as_bytes()))
        .unwrap();
    tx.set_u32(sf::SEQUENCE, 1).unwrap();
    tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(10).unwrap())
        .unwrap();
    sign_transaction(&mut tx, acct_pk.as_public_key(), acct_sk.as_secret_key()).unwrap();
    let expected_tx_id = transaction_id(&tx).unwrap();
    let tm_tx = TMTransaction {
        raw_transaction: serialize(&tx).unwrap(),
        status: TransactionStatus::TsNew,
        receive_timestamp: None,
        deferred: None,
    };
    assert_eq!(tm_tx.transaction_id(), expected_tx_id);
}

#[test]
fn shamap_ledger_sync_via_tm_ledger_data_v2_2_and_v2_3() {
    let mut state = SHAMap::new(SHAMapKind::State);
    for i in 1u8..=8 {
        let mut key = [0u8; 32];
        key[0] = i.wrapping_mul(17);
        key[1] = i;
        state.insert(key, vec![i; 32]).unwrap();
    }
    let state_hash = state.root_hash();

    let mut header = LedgerHeader {
        ledger_seq: 12,
        drops: 100_000_000_000_000_000,
        parent_hash: [0x01; 32],
        tx_hash: [0u8; 32],
        account_hash: state_hash,
        parent_close_time: 750_000_000,
        close_time: 750_000_010,
        close_time_resolution: 10,
        close_flags: 0,
        hash: [0u8; 32],
        validated: true,
        accepted: true,
    };
    header.update_hash();

    let base_data = TMLedgerData::from_ledger_base(&header, Some(&state), None, Some(1)).unwrap();
    let base_decoded = TMLedgerData::decode_proto(base_data.to_proto_bytes().as_ref()).unwrap();
    let (hdr_out, state_root_opt, tx_root_opt) = base_decoded.decode_base_header().unwrap();
    assert_eq!(hdr_out.hash, header.hash);
    assert!(tx_root_opt.is_none());

    for use_v2_3 in [false, true] {
        let mut syncing = SHAMap::new_syncing(SHAMapKind::State, hdr_out.account_hash);
        if let Some(root_wire) = state_root_opt {
            syncing.add_root_node_wire(root_wire).unwrap();
        }
        while !syncing.is_complete() {
            let missing: Vec<SHAMapNodeID> = syncing
                .missing_nodes(64)
                .into_iter()
                .map(|(id, _)| id)
                .collect();
            let req = TMGetLedger {
                itype: TMLedgerInfoType::LiAsNode,
                ltype: Some(TMLedgerType::LtClosed),
                ledger_hash: Some(Hash256(header.hash)),
                ledger_seq: Some(header.ledger_seq),
                node_ids: missing.iter().map(SHAMapNodeID::to_bytes).collect(),
                request_cookie: Some(42),
                query_type: None,
                query_depth: Some(1),
            };
            req.validate().unwrap();
            let parsed_ids = req.parsed_node_ids().unwrap();
            let reply = TMLedgerData::from_shamap_nodes(
                Hash256(header.hash),
                header.ledger_seq,
                TMLedgerInfoType::LiAsNode,
                &state,
                &parsed_ids,
                1,
                use_v2_3,
            )
            .unwrap()
            .with_request_cookie(Some(42));
            let reply_wire = TMLedgerData::decode_proto(reply.to_proto_bytes().as_ref()).unwrap();
            let applied = reply_wire.apply_to_shamap(&mut syncing).unwrap();
            assert!(applied > 0);
        }
        assert!(syncing.is_complete());
        assert_eq!(syncing.root_hash(), state_hash);
    }
}

#[tokio::test]
async fn handshake_valid_and_rejection_cases() {
    let seed_a = Seed::from_passphrase("handshake-a");
    let seed_b = Seed::from_passphrase("handshake-b");
    let (pk_a, sk_a) = seed_a.derive_node_keypair(KeyType::Secp256k1).unwrap();
    let (pk_b, sk_b) = seed_b.derive_node_keypair(KeyType::Secp256k1).unwrap();

    let addr_a: SocketAddr = "127.0.0.1:51235".parse().unwrap();
    let addr_b: SocketAddr = "127.0.0.1:41234".parse().unwrap();

    let mut cfg_a = HandshakeConfig::new(pk_a, sk_a.clone());
    cfg_a.network_id = Some(21337);
    cfg_a.closed_ledger = Some(Hash256([0xAB; 32]));
    cfg_a.previous_ledger = Some(Hash256([0xCD; 32]));

    let mut cfg_b = HandshakeConfig::new(pk_b, sk_b.clone());
    cfg_b.network_id = Some(21337);
    cfg_b.supported_versions = vec![ProtocolVersion::V2_2];

    let (mut client_stream, mut server_stream) = tokio::io::duplex(8192);
    let (out_res, in_res) = tokio::join!(
        perform_outbound_handshake(&mut client_stream, addr_b, addr_a, &cfg_b),
        perform_inbound_handshake(&mut server_stream, addr_a, addr_b, &cfg_a),
    );
    let out_ok = out_res.unwrap();
    let in_ok = in_res.unwrap();
    assert_eq!(out_ok.peer.public_key, pk_a);
    assert_eq!(in_ok.peer.public_key, pk_b);
    assert_eq!(out_ok.peer.protocol_version, ProtocolVersion::V2_2);
    assert_eq!(in_ok.peer.protocol_version, ProtocolVersion::V2_2);
    assert_eq!(out_ok.peer.closed_ledger, Some(Hash256([0xAB; 32])));
    assert_eq!(out_ok.peer.previous_ledger, Some(Hash256([0xCD; 32])));

    // Wrong Network-ID rejected
    let mut cfg_wrong_net = cfg_b.clone();
    cfg_wrong_net.network_id = Some(999);
    let (mut cs, mut ss) = tokio::io::duplex(8192);
    let (r1, r2) = tokio::join!(
        perform_outbound_handshake(&mut cs, addr_b, addr_a, &cfg_wrong_net),
        perform_inbound_handshake(&mut ss, addr_a, addr_b, &cfg_a),
    );
    assert!(matches!(r1, Err(OverlayError::Handshake(_))));
    assert!(matches!(r2, Err(OverlayError::Handshake(_))));

    // Self-connection rejected
    let (mut cs, mut ss) = tokio::io::duplex(8192);
    let (r1, r2) = tokio::join!(
        perform_outbound_handshake(&mut cs, addr_b, addr_a, &cfg_a),
        perform_inbound_handshake(&mut ss, addr_a, addr_b, &cfg_a),
    );
    assert!(r1.is_err());
    assert!(matches!(r2, Err(OverlayError::SelfConnection)));

    // Ed25519 key rejected for handshake
    let (ed_pk, ed_sk) = seed_b.derive_node_keypair(KeyType::Ed25519).unwrap();
    let cfg_ed = HandshakeConfig::new(ed_pk, ed_sk);
    let (mut cs, _ss) = tokio::io::duplex(4096);
    assert!(matches!(
        perform_outbound_handshake(&mut cs, addr_b, addr_a, &cfg_ed).await,
        Err(OverlayError::Handshake(_))
    ));

    // Clock skew > 20s rejected
    let mut cfg_skew = cfg_b.clone();
    cfg_skew.local_network_time = Some(1000);
    let mut cfg_server_time = cfg_a.clone();
    cfg_server_time.local_network_time = Some(1025);
    let (mut cs, mut ss) = tokio::io::duplex(8192);
    let (r1, r2) = tokio::join!(
        perform_outbound_handshake(&mut cs, addr_b, addr_a, &cfg_skew),
        perform_inbound_handshake(&mut ss, addr_a, addr_b, &cfg_server_time),
    );
    assert!(r1.is_err());
    assert!(matches!(r2, Err(OverlayError::Handshake(_))));

    // Base64 & TLS finished helper sanity
    let b64 = encode_base64(&[0x33; 32]);
    assert_eq!(decode_base64(&b64).unwrap(), vec![0x33; 32]);
    let sv =
        make_shared_value_from_tls_finished(b"client-finished-12", b"server-finished-34").unwrap();
    assert!(!sv.is_zero());

    // Previous-Ledger without Closed-Ledger rejected
    let (mut cs, mut ss) = tokio::io::duplex(8192);
    let bad_req = format!(
        "GET / HTTP/1.1\r\nUpgrade: XRPL/2.2\r\nConnection: Upgrade\r\nConnect-As: Peer\r\nPublic-Key: {pk_b}\r\nSession-Signature: invalid\r\nPrevious-Ledger: {}\r\n\r\n",
        hex::encode_upper([0x11u8; 32])
    );
    tokio::io::AsyncWriteExt::write_all(&mut cs, bad_req.as_bytes())
        .await
        .unwrap();
    assert!(matches!(
        perform_inbound_handshake(&mut ss, addr_a, addr_b, &cfg_a).await,
        Err(OverlayError::Handshake(_))
    ));

    // Coalesced frame bytes after HTTP 101 preserved in `leftover`
    let (mut cs, mut ss) = tokio::io::duplex(8192);
    let client_fut = perform_outbound_handshake(&mut cs, addr_b, addr_a, &cfg_b);
    let server_fut = async {
        let outcome = perform_inbound_handshake(&mut ss, addr_a, addr_b, &cfg_a)
            .await
            .unwrap();
        let mut coalesced = BytesMut::new();
        PeerMessage::Ping(TMPing {
            ping_type: PingType::PtPing,
            seq: Some(99),
            ping_time: None,
            net_time: None,
        })
        .encode_frame(&mut coalesced)
        .unwrap();
        tokio::io::AsyncWriteExt::write_all(&mut ss, &coalesced)
            .await
            .unwrap();
        outcome
    };
    let (out_res, _in_res) = tokio::join!(client_fut, server_fut);
    let out_ok = out_res.unwrap();
    let mut leftover = out_ok.leftover;
    if leftover.is_empty() {
        // Read if TCP/duplex delivered 101 and frame in separate chunks
        let mut tmp = [0u8; 64];
        let n = tokio::io::AsyncReadExt::read(&mut cs, &mut tmp)
            .await
            .unwrap();
        leftover.extend_from_slice(&tmp[..n]);
    }
    let (ty, payload) = try_decode_frame(&mut leftover).unwrap().unwrap();
    assert_eq!(ty, MessageType::MtPing);
    assert_eq!(TMPing::decode_proto(&payload).unwrap().seq, Some(99));

    // TMGetLedger validation edge cases
    let bad_ts = TMGetLedger {
        itype: TMLedgerInfoType::LiTsCandidate,
        ltype: None,
        ledger_hash: None,
        ledger_seq: None,
        node_ids: vec![SHAMapNodeID::root().to_bytes()],
        request_cookie: None,
        query_type: None,
        query_depth: None,
    };
    assert!(matches!(
        bad_ts.validate(),
        Err(OverlayError::InvalidRequest(_))
    ));

    let bad_depth = TMGetLedger {
        itype: TMLedgerInfoType::LiAsNode,
        ltype: Some(TMLedgerType::LtClosed),
        ledger_hash: Some(Hash256([0x01; 32])),
        ledger_seq: Some(1),
        node_ids: vec![SHAMapNodeID::root().to_bytes()],
        request_cookie: None,
        query_type: None,
        query_depth: Some(4),
    };
    assert!(matches!(
        bad_depth.validate(),
        Err(OverlayError::InvalidRequest(_))
    ));
}

#[test]
fn tm_ledger_node_oneof_reference_last_one_wins() {
    use xrpl_shamap::DecodedNode;

    let nid = SHAMapNodeID::root().child(0x05).unwrap();
    let leaf_wire = {
        let mut m = SHAMap::new(SHAMapKind::State);
        m.insert([0x11; 32], vec![0xAA; 16]).unwrap();
        m.insert([0x22; 32], vec![0xBB; 16]).unwrap();
        let fat = m.get_node_fat(&SHAMapNodeID::root(), 1, true).unwrap();
        fat.into_iter()
            .find(|(_, w)| {
                matches!(
                    DecodedNode::from_wire_bytes(w),
                    Ok(DecodedNode::Leaf { .. })
                )
            })
            .unwrap()
            .1
    };

    let wrap_in_ledger_data = |node_bytes: &[u8]| {
        let mut ld = ProtoWriter::new();
        ld.write_bytes(1, &[0x22; 32]); // ledger_hash
        ld.write_varint_u32(2, 10); // ledger_seq
        ld.write_varint_u32(3, TMLedgerInfoType::LiAsNode as u32);
        ld.write_bytes(4, node_bytes);
        TMLedgerData::decode_proto(ld.as_slice())
            .unwrap()
            .nodes
            .into_iter()
            .next()
            .unwrap()
    };

    // Case 1: field 3 (`id`) followed by field 4 (`depth`) -> `id == None, depth == Some(1)`
    let mut w1 = ProtoWriter::new();
    w1.write_bytes(1, &leaf_wire);
    w1.write_bytes(3, &nid.to_bytes());
    w1.write_varint_u32(4, 1);
    let dec1 = wrap_in_ledger_data(w1.as_slice());
    assert_eq!(dec1.id, None);
    assert_eq!(dec1.depth, Some(1));
    let resolved1 = dec1.resolve_node_id().unwrap().unwrap();
    assert_eq!(resolved1, SHAMapNodeID::new(1, [0x11; 32]).unwrap());

    // Case 2: field 4 (`depth`) followed by field 3 (`id`) -> `depth == None, id == Some(...)`
    let mut w2 = ProtoWriter::new();
    w2.write_bytes(1, &leaf_wire);
    w2.write_varint_u32(4, 0);
    w2.write_bytes(3, &nid.to_bytes());
    let dec2 = wrap_in_ledger_data(w2.as_slice());
    assert_eq!(dec2.depth, None);
    assert_eq!(dec2.id.as_deref(), Some(nid.to_bytes().as_slice()));
    let resolved2 = dec2.resolve_node_id().unwrap().unwrap();
    assert_eq!(resolved2, nid);
}
