//! Live localhost TCP integration tests for `OverlayManager`:
//! 2-node and 3-node handshakes, self/duplicate rejection, broadcasts,
//! ping/pong heartbeat & RTT measurement, and full `SHAMap` ledger sync.

use std::collections::HashSet;
use std::time::Duration;

use tokio::time::timeout;
use xrpl_codec::{
    field::sf, serialize, sign_transaction, sign_validation, transaction_id, STObject,
    TransactionType,
};
use xrpl_crypto::{AccountId, Hash256, KeyType, NodePrivateKey, NodePublicKey, Seed};
use xrpl_overlay::{
    NodeEvent, NodeStatus, OverlayConfig, OverlayError, OverlayEvent, OverlayEventReceiver,
    OverlayHandle, OverlayManager, PeerId, PeerMessage, PeerState, PingType, TMGetLedger,
    TMLedgerData, TMLedgerInfoType, TMLedgerType, TMPing, TMProposeSet, TMStatusChange,
    TMTransaction, TMValidation, TrackingState, TransactionStatus,
};
use xrpl_shamap::{LedgerHeader, SHAMap, SHAMapKind};

fn make_node_keys(passphrase: &str) -> (NodePublicKey, NodePrivateKey) {
    Seed::from_passphrase(passphrase)
        .derive_node_keypair(KeyType::Secp256k1)
        .unwrap()
}

async fn start_node(
    passphrase: &str,
    network_id: Option<u32>,
) -> (OverlayHandle, OverlayEventReceiver) {
    let (pk, sk) = make_node_keys(passphrase);
    let mut cfg = OverlayConfig::new(pk, sk, "127.0.0.1:0".parse().unwrap());
    cfg.network_id = network_id;
    OverlayManager::start(cfg).await.unwrap()
}

async fn recv_until<F, T>(rx: &mut OverlayEventReceiver, mut pred: F) -> T
where
    F: FnMut(OverlayEvent) -> Option<T>,
{
    timeout(Duration::from_secs(5), async {
        while let Some(ev) = rx.recv().await {
            if let Some(found) = pred(ev) {
                return found;
            }
        }
        panic!("overlay event channel closed before expected event arrived");
    })
    .await
    .expect("timed out waiting for expected OverlayEvent")
}

#[tokio::test]
async fn tcp_handshake_self_and_duplicate_rejection() {
    let (node_a, mut rx_a) = start_node("tcp-node-a", Some(1)).await;
    let (node_b, mut rx_b) = start_node("tcp-node-b", Some(1)).await;

    // Self-connection must be rejected cleanly (inbound sends 400 self-connection rejected)
    let self_err = node_a.connect(node_a.local_addr()).await.unwrap_err();
    assert!(match self_err {
        OverlayError::SelfConnection => true,
        OverlayError::Handshake(ref msg) if msg.contains("self-connection") => true,
        _ => false,
    });
    assert_eq!(node_a.peer_count().await, 0);

    // Valid A -> B connection
    let peer_b_id = node_a.connect(node_b.local_addr()).await.unwrap();
    let ev_a = recv_until(&mut rx_a, |ev| match ev {
        OverlayEvent::PeerConnected(info) => Some(info),
        _ => None,
    })
    .await;
    let ev_b = recv_until(&mut rx_b, |ev| match ev {
        OverlayEvent::PeerConnected(info) => Some(info),
        _ => None,
    })
    .await;
    assert_eq!(ev_a.id, peer_b_id);
    assert_eq!(ev_a.public_key, node_b.local_public_key());
    assert_eq!(ev_a.state, PeerState::Active);
    assert_eq!(ev_b.public_key, node_a.local_public_key());

    // Duplicate connection to B must fail cleanly with DuplicatePeer
    let dup_err = node_a.connect(node_b.local_addr()).await.unwrap_err();
    assert!(matches!(dup_err, OverlayError::DuplicatePeer(pk) if pk == node_b.local_public_key()));
    assert_eq!(node_a.peer_count().await, 1);

    // Reverse duplicate B -> A must also fail cleanly
    let rev_dup = node_b.connect(node_a.local_addr()).await.unwrap_err();
    assert!(matches!(rev_dup, OverlayError::DuplicatePeer(pk) if pk == node_a.local_public_key()));

    // Explicit disconnect removes peer and emits PeerDisconnected
    node_a.disconnect(peer_b_id).await.unwrap();
    let disc_b = recv_until(&mut rx_b, |ev| match ev {
        OverlayEvent::PeerDisconnected { public_key, .. } => Some(public_key),
        _ => None,
    })
    .await;
    assert_eq!(disc_b, Some(node_a.local_public_key()));

    node_a.shutdown().await;
    node_b.shutdown().await;
}

#[tokio::test]
async fn tcp_three_node_broadcasts_and_status_tracking() {
    let (node_a, mut rx_a) = start_node("mesh-a", Some(7)).await;
    let (node_b, mut rx_b) = start_node("mesh-b", Some(7)).await;
    let (node_c, mut rx_c) = start_node("mesh-c", Some(7)).await;

    let peer_ab = node_a.connect(node_b.local_addr()).await.unwrap();
    let peer_ac = node_a.connect(node_c.local_addr()).await.unwrap();

    recv_until(&mut rx_a, |ev| match ev {
        OverlayEvent::PeerConnected(i) if i.id == peer_ab => Some(()),
        _ => None,
    })
    .await;
    recv_until(&mut rx_a, |ev| match ev {
        OverlayEvent::PeerConnected(i) if i.id == peer_ac => Some(()),
        _ => None,
    })
    .await;
    recv_until(&mut rx_b, |ev| match ev {
        OverlayEvent::PeerConnected(_) => Some(()),
        _ => None,
    })
    .await;
    recv_until(&mut rx_c, |ev| match ev {
        OverlayEvent::PeerConnected(_) => Some(()),
        _ => None,
    })
    .await;

    // 1. Broadcast signed TMProposeSet from A -> B & C
    let (pk_a, sk_a) = make_node_keys("mesh-a");
    let mut proposal = TMProposeSet {
        propose_seq: 0,
        current_tx_hash: Hash256([0x33; 32]),
        node_pub_key: Vec::new(),
        close_time: 750_000_050,
        signature: Vec::new(),
        previous_ledger: Hash256([0x22; 32]),
        checked_signature: None,
        added_transactions: Vec::new(),
        removed_transactions: Vec::new(),
        hops: None,
        sig_preverified: false,
    };
    proposal.sign(&sk_a, KeyType::Secp256k1).unwrap();
    assert_eq!(node_a.broadcast_proposal(proposal.clone()).await, 2);

    let prop_b = recv_until(&mut rx_b, |ev| match ev {
        OverlayEvent::Message {
            message: PeerMessage::ProposeSet(p),
            ..
        } => Some(p),
        _ => None,
    })
    .await;
    let prop_c = recv_until(&mut rx_c, |ev| match ev {
        OverlayEvent::Message {
            message: PeerMessage::ProposeSet(p),
            ..
        } => Some(p),
        _ => None,
    })
    .await;
    assert!(prop_b.sig_preverified);
    assert!(prop_c.sig_preverified);
    let expected_prop = TMProposeSet {
        sig_preverified: true,
        ..proposal
    };
    assert_eq!(prop_b, expected_prop);
    assert_eq!(prop_c, expected_prop);
    assert!(prop_b.verify_signature().unwrap());

    // 2. Broadcast signed TMValidation from A -> B & C
    let mut val = STObject::new();
    val.set_u32(sf::LEDGER_SEQUENCE, 55).unwrap();
    val.set_u32(sf::SIGNING_TIME, 750_000_055).unwrap();
    val.set_h256(sf::LEDGER_HASH, Hash256([0x88; 32])).unwrap();
    sign_validation(&mut val, pk_a.as_public_key(), sk_a.as_secret_key()).unwrap();
    let tm_val = TMValidation {
        validation: serialize(&val).unwrap(),
        checked_signature: None,
        hops: None,
        sig_preverified: false,
    };
    assert_eq!(node_a.broadcast_validation(tm_val.clone()).await, 2);

    let val_b = recv_until(&mut rx_b, |ev| match ev {
        OverlayEvent::Message {
            message: PeerMessage::Validation(v),
            ..
        } => Some(v),
        _ => None,
    })
    .await;
    assert!(val_b.sig_preverified);
    assert!(val_b.verify_signature().unwrap());

    // 3. Broadcast_except skips peer_ab so only C receives the TMTransaction
    let (acct_pk, acct_sk) = Seed::from_passphrase("mesh-tx-acct")
        .derive_account_keypair(KeyType::Secp256k1)
        .unwrap();
    let mut tx = STObject::new();
    tx.set_u16(sf::TRANSACTION_TYPE, TransactionType::AccountSet as u16)
        .unwrap();
    tx.set_account(sf::ACCOUNT, AccountId::from_public_key(acct_pk.as_bytes()))
        .unwrap();
    tx.set_u32(sf::SEQUENCE, 1).unwrap();
    tx.set_amount(sf::FEE, xrpl_codec::STAmount::xrp(12).unwrap())
        .unwrap();
    sign_transaction(&mut tx, acct_pk.as_public_key(), acct_sk.as_secret_key()).unwrap();
    let expected_tx_id = transaction_id(&tx).unwrap();
    let tm_tx = TMTransaction {
        raw_transaction: serialize(&tx).unwrap(),
        status: TransactionStatus::TsNew,
        receive_timestamp: None,
        deferred: None,
    };
    assert_eq!(
        node_a
            .broadcast_except(peer_ab, &PeerMessage::Transaction(tm_tx))
            .await,
        1
    );
    let tx_c = recv_until(&mut rx_c, |ev| match ev {
        OverlayEvent::Message {
            message: PeerMessage::Transaction(t),
            ..
        } => Some(t),
        _ => None,
    })
    .await;
    assert_eq!(tx_c.transaction_id(), expected_tx_id);

    // 4. Broadcast TMStatusChange updates PeerInfo tracking & status
    node_b.update_local_ledger(None, None, Some(55)).await;
    node_a
        .broadcast_status(TMStatusChange {
            new_status: Some(NodeStatus::NsValidating),
            new_event: Some(NodeEvent::NeAcceptedLedger),
            ledger_seq: Some(55),
            ledger_hash: Some(Hash256([0x88; 32])),
            ledger_hash_previous: Some(Hash256([0x77; 32])),
            network_time: Some(750_000_060),
            first_seq: Some(1),
            last_seq: Some(55),
        })
        .await;
    recv_until(&mut rx_b, |ev| match ev {
        OverlayEvent::Message {
            message: PeerMessage::StatusChange(_),
            ..
        } => Some(()),
        _ => None,
    })
    .await;
    let peers_of_b = node_b.peers().await;
    assert_eq!(peers_of_b.len(), 1);
    assert_eq!(peers_of_b[0].node_status, Some(NodeStatus::NsValidating));
    assert_eq!(peers_of_b[0].ledger_seq, Some(55));
    assert_eq!(peers_of_b[0].tracking, TrackingState::Converged);

    node_a.shutdown().await;
    node_b.shutdown().await;
    node_c.shutdown().await;
}

#[tokio::test]
async fn tcp_ping_pong_heartbeat_and_rtt() {
    let (pk_a, sk_a) = make_node_keys("ping-a");
    let mut cfg_a = OverlayConfig::new(pk_a, sk_a, "127.0.0.1:0".parse().unwrap());
    cfg_a.ping_interval = Duration::from_millis(40);
    cfg_a.ping_timeout = Duration::from_secs(2);
    let (node_a, mut rx_a) = OverlayManager::start(cfg_a).await.unwrap();

    let (node_b, mut rx_b) = start_node("ping-b", None).await;
    let peer_b = node_a.connect(node_b.local_addr()).await.unwrap();

    // Wait for automatic PtPing on B and automatic PtPong on A
    let got_ping = recv_until(&mut rx_b, |ev| match ev {
        OverlayEvent::Message {
            message: PeerMessage::Ping(p),
            ..
        } if p.ping_type == PingType::PtPing => Some(p),
        _ => None,
    })
    .await;
    assert!(got_ping.seq.is_some());

    let got_pong = recv_until(&mut rx_a, |ev| match ev {
        OverlayEvent::Message {
            message: PeerMessage::Ping(p),
            ..
        } if p.ping_type == PingType::PtPong => Some(p),
        _ => None,
    })
    .await;
    assert_eq!(got_pong.seq, got_ping.seq);

    // Explicit manual PtPing also gets auto-replied with matching seq
    node_a
        .send_to(
            peer_b,
            &PeerMessage::Ping(TMPing {
                ping_type: PingType::PtPing,
                seq: Some(0xDEAD_BEEF),
                ping_time: None,
                net_time: None,
            }),
        )
        .await
        .unwrap();
    let manual_pong = recv_until(&mut rx_a, |ev| match ev {
        OverlayEvent::Message {
            message: PeerMessage::Ping(p),
            ..
        } if p.ping_type == PingType::PtPong && p.seq == Some(0xDEAD_BEEF) => Some(p),
        _ => None,
    })
    .await;
    assert_eq!(manual_pong.seq, Some(0xDEAD_BEEF));

    let peers_a = node_a.peers().await;
    assert!(peers_a[0].latency.is_some());

    node_a.shutdown().await;
    node_b.shutdown().await;
}

#[tokio::test]
async fn tcp_full_shamap_ledger_sync_and_max_peers() {
    // Build a populated ledger on Node A
    let mut state_a = SHAMap::new(SHAMapKind::State);
    for i in 1u8..=24 {
        let mut key = [0u8; 32];
        key[0] = i.wrapping_mul(11);
        key[15] = i;
        state_a.insert(key, vec![i; 48]).unwrap();
    }
    let state_hash = state_a.root_hash();
    let mut header_a = LedgerHeader {
        ledger_seq: 99,
        drops: 99_999_999_999_999,
        parent_hash: [0x10; 32],
        tx_hash: [0u8; 32],
        account_hash: state_hash,
        parent_close_time: 750_001_000,
        close_time: 750_001_010,
        close_time_resolution: 10,
        close_flags: 0,
        hash: [0u8; 32],
        validated: true,
        accepted: true,
    };
    header_a.update_hash();

    let (node_a, mut rx_a) = start_node("sync-a", Some(42)).await;
    let (node_b, mut rx_b) = start_node("sync-b", Some(42)).await;

    let peer_a_on_b = node_b.connect(node_a.local_addr()).await.unwrap();
    recv_until(&mut rx_a, |ev| match ev {
        OverlayEvent::PeerConnected(_) => Some(()),
        _ => None,
    })
    .await;
    recv_until(&mut rx_b, |ev| match ev {
        OverlayEvent::PeerConnected(_) => Some(()),
        _ => None,
    })
    .await;

    // Spawn Node A's ledger-responder task serving TMGetLedger requests from state_a & header_a
    let responder_a = node_a.clone();
    let responder_hdr = header_a.clone();
    let responder_task = tokio::spawn(async move {
        while let Some(ev) = rx_a.recv().await {
            if let OverlayEvent::Message {
                peer_id,
                message: PeerMessage::GetLedger(req),
                ..
            } = ev
            {
                req.validate().unwrap();
                let reply = match req.itype {
                    TMLedgerInfoType::LiBase => TMLedgerData::from_ledger_base(
                        &responder_hdr,
                        Some(&state_a),
                        None,
                        req.request_cookie.map(|c| c as u32),
                    )
                    .unwrap(),
                    TMLedgerInfoType::LiAsNode => {
                        let ids = req.parsed_node_ids().unwrap();
                        TMLedgerData::from_shamap_nodes(
                            Hash256(responder_hdr.hash),
                            responder_hdr.ledger_seq,
                            TMLedgerInfoType::LiAsNode,
                            &state_a,
                            &ids,
                            req.query_depth.unwrap_or(1),
                            true,
                        )
                        .unwrap()
                        .with_request_cookie(req.request_cookie.map(|c| c as u32))
                    }
                    _ => continue,
                };
                responder_a.send_ledger_data(peer_id, reply).await.unwrap();
            }
        }
    });

    // Node B requests LiBase
    node_b
        .request_ledger(
            peer_a_on_b,
            TMGetLedger {
                itype: TMLedgerInfoType::LiBase,
                ltype: Some(TMLedgerType::LtClosed),
                ledger_hash: Some(Hash256(header_a.hash)),
                ledger_seq: Some(header_a.ledger_seq),
                node_ids: Vec::new(),
                request_cookie: Some(1),
                query_type: None,
                query_depth: None,
            },
        )
        .await
        .unwrap();

    let base_reply = recv_until(&mut rx_b, |ev| match ev {
        OverlayEvent::Message {
            message: PeerMessage::LedgerData(d),
            ..
        } if d.info_type == TMLedgerInfoType::LiBase => Some(d),
        _ => None,
    })
    .await;
    let (decoded_hdr, root_wire_opt, _) = base_reply.decode_base_header().unwrap();
    assert_eq!(decoded_hdr.hash, header_a.hash);

    let mut syncing_b = SHAMap::new_syncing(SHAMapKind::State, decoded_hdr.account_hash);
    if let Some(root_wire) = root_wire_opt {
        syncing_b.add_root_node_wire(root_wire).unwrap();
    }

    let mut cookie = 2u64;
    while !syncing_b.is_complete() {
        let missing: Vec<[u8; 33]> = syncing_b
            .missing_nodes(32)
            .into_iter()
            .map(|(id, _)| id.to_bytes())
            .collect();
        node_b
            .request_ledger(
                peer_a_on_b,
                TMGetLedger {
                    itype: TMLedgerInfoType::LiAsNode,
                    ltype: Some(TMLedgerType::LtClosed),
                    ledger_hash: Some(Hash256(header_a.hash)),
                    ledger_seq: Some(header_a.ledger_seq),
                    node_ids: missing,
                    request_cookie: Some(cookie),
                    query_type: None,
                    query_depth: Some(1),
                },
            )
            .await
            .unwrap();
        cookie += 1;

        let nodes_reply = recv_until(&mut rx_b, |ev| match ev {
            OverlayEvent::Message {
                message: PeerMessage::LedgerData(d),
                ..
            } if d.info_type == TMLedgerInfoType::LiAsNode => Some(d),
            _ => None,
        })
        .await;
        nodes_reply.apply_to_shamap(&mut syncing_b).unwrap();
    }

    assert!(syncing_b.is_complete());
    assert_eq!(syncing_b.root_hash(), state_hash);

    // Verify max_peers enforcement (503 on inbound when full, MaxPeersReached on outbound)
    let (pk_full, sk_full) = make_node_keys("max-peers-node");
    let mut cfg_full = OverlayConfig::new(pk_full, sk_full, "127.0.0.1:0".parse().unwrap());
    cfg_full.max_peers = 1;
    let (full_node, mut rx_full) = OverlayManager::start(cfg_full).await.unwrap();
    let (peer_c, _rx_c) = start_node("max-peers-c", None).await;
    let (peer_d, _rx_d) = start_node("max-peers-d", None).await;

    let _id1 = peer_c.connect(full_node.local_addr()).await.unwrap();
    recv_until(&mut rx_full, |ev| match ev {
        OverlayEvent::PeerConnected(_) => Some(()),
        _ => None,
    })
    .await;
    // Now full_node has 1/1 peers -> dialing from peer_d gets 503 handshake error
    let full_err = peer_d.connect(full_node.local_addr()).await.unwrap_err();
    assert!(matches!(full_err, OverlayError::Handshake(_)));
    // Dialing out from full_node also rejected with MaxPeersReached
    let mut seen: HashSet<PeerId> = HashSet::new();
    for p in full_node.peers().await {
        seen.insert(p.id);
    }
    assert_eq!(seen.len(), 1);
    assert!(matches!(
        full_node.connect(peer_d.local_addr()).await.unwrap_err(),
        OverlayError::MaxPeersReached(1)
    ));

    responder_task.abort();
    full_node.shutdown().await;
    peer_c.shutdown().await;
    peer_d.shutdown().await;
    node_a.shutdown().await;
    node_b.shutdown().await;
}

#[tokio::test]
async fn shutdown_completes_under_500ms_when_event_rx_full() {
    let (pk_a, sk_a) = make_node_keys("shutdown-full-a");
    let mut cfg_a = OverlayConfig::new(pk_a, sk_a, "127.0.0.1:0".parse().unwrap());
    cfg_a.event_channel_capacity = 16;
    let (node_a, _rx_a) = OverlayManager::start(cfg_a).await.unwrap();

    let (node_b, mut rx_b) = start_node("shutdown-full-b", None).await;
    let peer_a_id = node_b.connect(node_a.local_addr()).await.unwrap();
    recv_until(&mut rx_b, |ev| match ev {
        OverlayEvent::PeerConnected(_) => Some(()),
        _ => None,
    })
    .await;

    // Saturate node_a's event_rx (capacity 16) without draining _rx_a.
    for seq in 0..100u32 {
        let _ = node_b
            .send_to(
                peer_a_id,
                &PeerMessage::Ping(TMPing {
                    ping_type: PingType::PtPing,
                    seq: Some(seq),
                    ping_time: None,
                    net_time: None,
                }),
            )
            .await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;

    let sd_res = timeout(Duration::from_millis(500), node_a.shutdown()).await;
    assert!(
        sd_res.is_ok(),
        "OverlayHandle::shutdown() deadlocked while event_rx was full"
    );

    node_b.shutdown().await;
}

#[tokio::test]
async fn simultaneous_bidirectional_dial_converges_20_trials() {
    for trial in 0..20usize {
        // Alternate which node has lexicographically smaller/larger key across trials
        let (seed_a, seed_b) = if trial % 2 == 0 {
            (format!("sim-dial-a-{trial}"), format!("sim-dial-b-{trial}"))
        } else {
            (format!("sim-dial-b-{trial}"), format!("sim-dial-a-{trial}"))
        };
        let (node_a, mut rx_a) = start_node(&seed_a, Some(9)).await;
        let (node_b, mut rx_b) = start_node(&seed_b, Some(9)).await;

        let addr_a = node_a.local_addr();
        let addr_b = node_b.local_addr();
        let (_res_a, _res_b) = tokio::join!(node_a.connect(addr_b), node_b.connect(addr_a));

        // Give the inbound registration task a tiny moment if it completed 101 right as connect returned
        let converged = timeout(Duration::from_secs(2), async {
            loop {
                if node_a.peer_count().await == 1 && node_b.peer_count().await == 1 {
                    // Brief yield to ensure any losing session close has settled and cannot drop the survivor
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    if node_a.peer_count().await == 1 && node_b.peer_count().await == 1 {
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(
            converged.is_ok(),
            "trial {trial} failed to converge to peer_count == 1 (a={}, b={})",
            node_a.peer_count().await,
            node_b.peer_count().await
        );

        // Verify live message delivery works in both directions after convergence
        let sent_a = node_a
            .broadcast(&PeerMessage::Ping(TMPing {
                ping_type: PingType::PtPing,
                seq: Some(10_000 + trial as u32),
                ping_time: None,
                net_time: None,
            }))
            .await;
        assert_eq!(sent_a, 1);
        recv_until(&mut rx_b, |ev| match ev {
            OverlayEvent::Message {
                message: PeerMessage::Ping(p),
                ..
            } if p.ping_type == PingType::PtPing && p.seq == Some(10_000 + trial as u32) => {
                Some(())
            }
            _ => None,
        })
        .await;

        let sent_b = node_b
            .broadcast(&PeerMessage::Ping(TMPing {
                ping_type: PingType::PtPing,
                seq: Some(20_000 + trial as u32),
                ping_time: None,
                net_time: None,
            }))
            .await;
        assert_eq!(sent_b, 1);
        recv_until(&mut rx_a, |ev| match ev {
            OverlayEvent::Message {
                message: PeerMessage::Ping(p),
                ..
            } if p.ping_type == PingType::PtPing && p.seq == Some(20_000 + trial as u32) => {
                Some(())
            }
            _ => None,
        })
        .await;

        node_a.shutdown().await;
        node_b.shutdown().await;
    }
}

#[tokio::test]
async fn max_peers_inbound_stampede_returns_503_not_101_drop() {
    use tokio::net::TcpStream;
    use xrpl_overlay::{perform_outbound_handshake, HandshakeConfig};

    let (pk_srv, sk_srv) = make_node_keys("stampede-server");
    let mut cfg_srv = OverlayConfig::new(pk_srv, sk_srv, "127.0.0.1:0".parse().unwrap());
    cfg_srv.max_peers = 2;
    let (server, _rx_srv) = OverlayManager::start(cfg_srv).await.unwrap();
    let srv_addr = server.local_addr();

    let mut handles = Vec::with_capacity(8);
    for i in 0..8usize {
        let (pk_c, sk_c) = make_node_keys(&format!("stampede-client-{i}"));
        let cfg_c = HandshakeConfig::new(pk_c, sk_c);
        handles.push(tokio::spawn(async move {
            let mut stream = TcpStream::connect(srv_addr).await.unwrap();
            let local_addr = stream.local_addr().unwrap();
            let peer_addr = stream.peer_addr().unwrap();
            let res = perform_outbound_handshake(&mut stream, local_addr, peer_addr, &cfg_c).await;
            (res, stream)
        }));
    }

    let mut accepted = Vec::new();
    let mut rejected_503 = 0usize;
    for h in handles {
        let (res, stream) = h.await.unwrap();
        match res {
            Ok(_) => accepted.push(stream),
            Err(OverlayError::Handshake(msg)) if msg.contains("503 Service Unavailable") => {
                rejected_503 += 1;
            }
            Err(other) => panic!("unexpected rejection instead of 503: {other}"),
        }
    }

    assert_eq!(accepted.len(), 2);
    assert_eq!(rejected_503, 6);
    assert_eq!(server.peer_count().await, 2);

    drop(accepted);
    server.shutdown().await;
}

#[tokio::test]
async fn tcp_ping_timeout_disconnects_unresponsive_peer() {
    use tokio::net::TcpListener;
    use xrpl_overlay::{perform_inbound_handshake, HandshakeConfig};

    let (pk_a, sk_a) = make_node_keys("ping-timeout-a");
    let mut cfg_a = OverlayConfig::new(pk_a, sk_a, "127.0.0.1:0".parse().unwrap());
    cfg_a.ping_interval = Duration::from_millis(40);
    cfg_a.ping_timeout = Duration::from_millis(120);
    let (node_a, mut rx_a) = OverlayManager::start(cfg_a).await.unwrap();

    let (pk_b, sk_b) = make_node_keys("ping-timeout-b");
    let cfg_b = HandshakeConfig::new(pk_b, sk_b);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr_b = listener.local_addr().unwrap();

    let silent_peer = tokio::spawn(async move {
        let (mut stream, peer_addr) = listener.accept().await.unwrap();
        let local_addr = stream.local_addr().unwrap();
        let _outcome = perform_inbound_handshake(&mut stream, local_addr, peer_addr, &cfg_b)
            .await
            .unwrap();
        // Hold stream open without ever sending PtPong
        tokio::time::sleep(Duration::from_secs(2)).await;
    });

    let _peer_id = node_a.connect(addr_b).await.unwrap();
    let reason = recv_until(&mut rx_a, |ev| match ev {
        OverlayEvent::PeerDisconnected { reason, .. } => Some(reason),
        _ => None,
    })
    .await;
    assert!(
        reason.contains("ping timeout"),
        "expected ping timeout reason, got `{reason}`"
    );
    assert_eq!(node_a.peer_count().await, 0);

    silent_peer.abort();
    node_a.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_under_concurrent_inbound_and_outbound_churn_60_trials() {
    use tokio::net::TcpStream;
    use xrpl_overlay::{perform_outbound_handshake, HandshakeConfig};

    for trial in 0..60usize {
        let drain_events = trial % 2 == 0;
        let (pk_srv, sk_srv) = make_node_keys(&format!("churn-srv-{trial}"));
        let mut cfg_srv = OverlayConfig::new(pk_srv, sk_srv, "127.0.0.1:0".parse().unwrap());
        cfg_srv.event_channel_capacity = 16;
        cfg_srv.max_peers = 32;
        let (srv, mut rx_srv) = OverlayManager::start(cfg_srv).await.unwrap();
        let srv_addr = srv.local_addr();

        let (drain_task, _undrained_rx) = if drain_events {
            (
                Some(tokio::spawn(async move {
                    while rx_srv.recv().await.is_some() {}
                })),
                None,
            )
        } else {
            (None, Some(rx_srv))
        };

        let (target_a, _rx_ta) = start_node(&format!("churn-ta-{trial}"), None).await;
        let (target_b, _rx_tb) = start_node(&format!("churn-tb-{trial}"), None).await;
        let addr_ta = target_a.local_addr();
        let addr_tb = target_b.local_addr();

        // Fire 6 simultaneous inbound connections and 2 simultaneous outbound connect() calls.
        let mut inbound_tasks = Vec::with_capacity(6);
        for i in 0..6usize {
            let (pk_c, sk_c) = make_node_keys(&format!("churn-in-{trial}-{i}"));
            let cfg_c = HandshakeConfig::new(pk_c, sk_c);
            inbound_tasks.push(tokio::spawn(async move {
                if let Ok(mut stream) = TcpStream::connect(srv_addr).await {
                    if let (Ok(local), Ok(peer)) = (stream.local_addr(), stream.peer_addr()) {
                        let _ = perform_outbound_handshake(&mut stream, local, peer, &cfg_c).await;
                    }
                }
            }));
        }

        let srv_c1 = srv.clone();
        let out_1 = tokio::spawn(async move { srv_c1.connect(addr_ta).await });
        let srv_c2 = srv.clone();
        let out_2 = tokio::spawn(async move { srv_c2.connect(addr_tb).await });

        let stagger_ms = (trial % 4) as u64;
        if stagger_ms > 0 {
            tokio::time::sleep(Duration::from_millis(stagger_ms)).await;
        }

        let sd_res = timeout(Duration::from_millis(750), srv.shutdown()).await;
        assert!(
            sd_res.is_ok(),
            "trial {trial} (drain_events={drain_events}): OverlayHandle::shutdown() deadlocked/timed out"
        );

        let _ = timeout(Duration::from_secs(1), out_1).await;
        let _ = timeout(Duration::from_secs(1), out_2).await;
        for h in inbound_tasks {
            let _ = timeout(Duration::from_secs(1), h).await;
        }

        assert_eq!(srv.peer_count().await, 0);
        assert!(matches!(
            srv.connect(addr_ta).await,
            Err(OverlayError::ChannelClosed)
        ));

        drop(srv);
        if let Some(dt) = drain_task {
            assert!(
                timeout(Duration::from_millis(500), dt).await.is_ok(),
                "trial {trial}: event stream did not close cleanly after shutdown + drop(srv)"
            );
        }

        target_a.shutdown().await;
        target_b.shutdown().await;
    }
}
