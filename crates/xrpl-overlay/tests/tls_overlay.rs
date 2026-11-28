//! Integration tests for TLS 1.3 overlay transport (`CARD-12`):
//! 2-node & 3-node TLS 1.3 handshakes, `PeerInfo::tls`, bidirectional broadcasts &
//! SHAMap ledger sync, TLS 1.3 enforcement (rejecting plaintext, TLS 1.2, and
//! tampered/static-cookie `Session-Signature`), `TransportMode::Auto`, `max_peers` 503
//! over TLS, and `shutdown()` cancellation during stalled TLS handshakes.

use std::sync::Arc;
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::verify_tls13_signature;
use rustls::{ClientConfig, DigitallySignedStruct, Error as RustlsError, SignatureScheme};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use xrpl_crypto::{sha512_half, Hash256, KeyType, NodePrivateKey, NodePublicKey, Seed};
use xrpl_overlay::{
    export_tls_session_cookie, perform_outbound_handshake, HandshakeConfig, NodeEvent, NodeStatus,
    OverlayConfig, OverlayError, OverlayEvent, OverlayHandle, OverlayManager, PeerMessage,
    PeerState, PingType, TMGetLedger, TMLedgerData, TMLedgerInfoType, TMLedgerType, TMPing,
    TMProposeSet, TMStatusChange, TransportMode,
};
use xrpl_shamap::{LedgerHeader, SHAMap, SHAMapKind};

fn make_node_keys(passphrase: &str) -> (NodePublicKey, NodePrivateKey) {
    Seed::from_passphrase(passphrase)
        .derive_node_keypair(KeyType::Secp256k1)
        .unwrap()
}

async fn start_node_with_mode(
    passphrase: &str,
    network_id: Option<u32>,
    mode: TransportMode,
    static_plain_cookie: bool,
) -> (OverlayHandle, mpsc::Receiver<OverlayEvent>) {
    let (pk, sk) = make_node_keys(passphrase);
    let mut cfg = OverlayConfig::new(pk, sk, "127.0.0.1:0".parse().unwrap());
    cfg.network_id = network_id;
    cfg.transport_mode = mode;
    if static_plain_cookie {
        cfg.shared_cookie = Some(Hash256(sha512_half(b"XRPL-PLAIN-TCP")));
    }
    OverlayManager::start(cfg).await.unwrap()
}

async fn recv_until<F, T>(rx: &mut mpsc::Receiver<OverlayEvent>, mut pred: F) -> T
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

#[derive(Debug)]
struct TestNoVerify(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for TestNoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::PeerIncompatible(
            rustls::PeerIncompatible::Tls12NotOffered,
        ))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn test_tls_connector() -> TlsConnector {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(TestNoVerify(provider)))
        .with_no_client_auth();
    TlsConnector::from(Arc::new(cfg))
}

#[tokio::test]
async fn tls13_two_and_three_node_handshake_broadcast_ping_and_sync() {
    let (node_a, mut rx_a) =
        start_node_with_mode("tls-a", Some(11), TransportMode::Tls, true).await;
    let (node_b, mut rx_b) =
        start_node_with_mode("tls-b", Some(11), TransportMode::Tls, true).await;
    let (node_c, mut rx_c) =
        start_node_with_mode("tls-c", Some(11), TransportMode::Tls, true).await;

    assert_eq!(node_a.transport_mode(), TransportMode::Tls);

    // Self-connection rejected cleanly over TLS 1.3
    let self_err = node_a.connect(node_a.local_addr()).await.unwrap_err();
    assert!(matches!(
        self_err,
        OverlayError::SelfConnection | OverlayError::Handshake(_)
    ));

    let peer_ab = node_a.connect(node_b.local_addr()).await.unwrap();
    let peer_ac = node_a.connect(node_c.local_addr()).await.unwrap();

    let ev_ab = recv_until(&mut rx_a, |ev| match ev {
        OverlayEvent::PeerConnected(i) if i.id == peer_ab => Some(i),
        _ => None,
    })
    .await;
    let ev_b = recv_until(&mut rx_b, |ev| match ev {
        OverlayEvent::PeerConnected(i) => Some(i),
        _ => None,
    })
    .await;
    let ev_c = recv_until(&mut rx_c, |ev| match ev {
        OverlayEvent::PeerConnected(i) => Some(i),
        _ => None,
    })
    .await;

    assert!(
        ev_ab.tls,
        "outbound TLS peer must report PeerInfo::tls == true"
    );
    assert!(
        ev_b.tls,
        "inbound TLS peer B must report PeerInfo::tls == true"
    );
    assert!(
        ev_c.tls,
        "inbound TLS peer C must report PeerInfo::tls == true"
    );
    assert_eq!(ev_ab.state, PeerState::Active);
    assert!(node_a.peers().await.iter().all(|p| p.tls));

    // Bidirectional TMPing / PtPong over TLS 1.3
    node_a
        .send_to(
            peer_ab,
            &PeerMessage::Ping(TMPing {
                ping_type: PingType::PtPing,
                seq: Some(0x1357_2468),
                ping_time: None,
                net_time: None,
            }),
        )
        .await
        .unwrap();
    let pong = recv_until(&mut rx_a, |ev| match ev {
        OverlayEvent::Message {
            message: PeerMessage::Ping(p),
            ..
        } if p.ping_type == PingType::PtPong && p.seq == Some(0x1357_2468) => Some(p),
        _ => None,
    })
    .await;
    assert_eq!(pong.seq, Some(0x1357_2468));

    // Broadcast TMProposeSet + TMStatusChange from A -> B & C over TLS 1.3
    let (_pk_a, sk_a) = make_node_keys("tls-a");
    let mut prop = TMProposeSet {
        propose_seq: 0,
        current_tx_hash: Hash256([0x44; 32]),
        node_pub_key: Vec::new(),
        close_time: 750_000_100,
        signature: Vec::new(),
        previous_ledger: Hash256([0x33; 32]),
        checked_signature: None,
        added_transactions: Vec::new(),
        removed_transactions: Vec::new(),
        hops: None,
    };
    prop.sign(&sk_a, KeyType::Secp256k1).unwrap();
    assert_eq!(node_a.broadcast_proposal(prop.clone()).await, 2);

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
    assert_eq!(prop_b, prop);
    assert_eq!(prop_c, prop);

    node_b
        .broadcast_status(TMStatusChange {
            new_status: Some(NodeStatus::NsValidating),
            new_event: Some(NodeEvent::NeAcceptedLedger),
            ledger_seq: Some(10),
            ledger_hash: Some(Hash256([0x10; 32])),
            ledger_hash_previous: Some(Hash256([0x09; 32])),
            network_time: Some(750_000_105),
            first_seq: Some(1),
            last_seq: Some(10),
        })
        .await;
    recv_until(&mut rx_a, |ev| match ev {
        OverlayEvent::Message {
            message: PeerMessage::StatusChange(sc),
            ..
        } if sc.ledger_seq == Some(10) => Some(()),
        _ => None,
    })
    .await;

    // Ledger sync (TMGetLedger / TMLedgerData) over TLS 1.3 between A and C
    let mut state_a = SHAMap::new(SHAMapKind::State);
    for i in 1u8..=8 {
        let mut key = [0u8; 32];
        key[0] = i.wrapping_mul(17);
        state_a.insert(key, vec![i; 32]).unwrap();
    }
    let mut header_a = LedgerHeader {
        ledger_seq: 12,
        drops: 100_000_000_000_000,
        parent_hash: [0x11; 32],
        tx_hash: [0u8; 32],
        account_hash: state_a.root_hash(),
        parent_close_time: 750_000_100,
        close_time: 750_000_110,
        close_time_resolution: 10,
        close_flags: 0,
        hash: [0u8; 32],
        validated: true,
        accepted: true,
    };
    header_a.update_hash();

    let hdr_clone = header_a.clone();
    let responder_a = node_a.clone();
    let resp_task = tokio::spawn(async move {
        while let Some(ev) = rx_a.recv().await {
            if let OverlayEvent::Message {
                peer_id,
                message: PeerMessage::GetLedger(req),
                ..
            } = ev
            {
                if req.itype == TMLedgerInfoType::LiBase {
                    let reply = TMLedgerData::from_ledger_base(
                        &hdr_clone,
                        Some(&state_a),
                        None,
                        req.request_cookie.map(|c| c as u32),
                    )
                    .unwrap();
                    responder_a.send_ledger_data(peer_id, reply).await.unwrap();
                    break;
                }
            }
        }
    });

    let peer_a_on_c = node_c.peers().await[0].id;
    node_c
        .request_ledger(
            peer_a_on_c,
            TMGetLedger {
                itype: TMLedgerInfoType::LiBase,
                ltype: Some(TMLedgerType::LtClosed),
                ledger_hash: Some(Hash256(header_a.hash)),
                ledger_seq: Some(header_a.ledger_seq),
                node_ids: Vec::new(),
                request_cookie: Some(77),
                query_type: None,
                query_depth: None,
            },
        )
        .await
        .unwrap();

    let base_reply = recv_until(&mut rx_c, |ev| match ev {
        OverlayEvent::Message {
            message: PeerMessage::LedgerData(d),
            ..
        } if d.info_type == TMLedgerInfoType::LiBase => Some(d),
        _ => None,
    })
    .await;
    let (decoded_hdr, _, _) = base_reply.decode_base_header().unwrap();
    assert_eq!(decoded_hdr.hash, header_a.hash);

    resp_task.abort();
    let _ = peer_ac;
    node_a.shutdown().await;
    node_b.shutdown().await;
    node_c.shutdown().await;
}

#[tokio::test]
async fn tls_mode_enforces_tls13_and_rejects_plaintext_and_tls12() {
    let (tls_srv, _rx_tls) =
        start_node_with_mode("tls-enforce-srv", None, TransportMode::Tls, false).await;
    let (plain_srv, _rx_plain) =
        start_node_with_mode("plain-enforce-srv", None, TransportMode::Plain, false).await;

    // 1. Plaintext client rejected by TransportMode::Tls server
    let (plain_cli, _rx_pc) =
        start_node_with_mode("plain-cli", None, TransportMode::Plain, false).await;
    let err_plain_to_tls = plain_cli.connect(tls_srv.local_addr()).await.unwrap_err();
    assert!(
        matches!(
            err_plain_to_tls,
            OverlayError::Handshake(_) | OverlayError::Io(_)
        ),
        "expected plaintext handshake rejection on TLS server, got {err_plain_to_tls:?}"
    );
    assert_eq!(tls_srv.peer_count().await, 0);

    // 2. TLS client rejected by TransportMode::Plain server
    let err_tls_to_plain = plain_cli
        .connect_with_mode(plain_srv.local_addr(), TransportMode::Tls)
        .await
        .unwrap_err();
    assert!(
        matches!(err_tls_to_plain, OverlayError::Tls(_)),
        "expected TLS rejection on Plain server, got {err_tls_to_plain:?}"
    );
    assert_eq!(plain_srv.peer_count().await, 0);

    // 3. Raw TLS 1.2 ClientHello rejected by TransportMode::Tls server
    let mut raw = TcpStream::connect(tls_srv.local_addr()).await.unwrap();
    // Minimal TLS 1.2 ClientHello record (record version 0x0301, handshake version 0x0303, no supported_versions ext)
    let tls12_client_hello: Vec<u8> = vec![
        0x16, 0x03, 0x01, 0x00, 0x2d, // TLS record header (len = 45)
        0x01, 0x00, 0x00, 0x29, // Handshake ClientHello (len = 41)
        0x03, 0x03, // ClientVersion TLS 1.2
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
        0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x11,
        0x11, 0x11, // 32B Random
        0x00, // SessionID len = 0
        0x00, 0x02, 0xc0, 0x2f, // CipherSuites: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
        0x01, 0x00, // CompressionMethods: null
        0x00, 0x00, // Extensions len = 0 (no TLS 1.3 supported_versions)
    ];
    raw.write_all(&tls12_client_hello).await.unwrap();
    raw.flush().await.unwrap();
    let mut resp_buf = [0u8; 64];
    let n = timeout(Duration::from_secs(2), raw.read(&mut resp_buf))
        .await
        .expect("TLS 1.2 ClientHello should fail promptly")
        .unwrap_or(0);
    // Server must either send a TLS fatal alert (0x15 0x03 ...) or close the socket (n == 0).
    assert!(
        n == 0 || resp_buf[0] == 0x15,
        "expected TLS alert (0x15) or EOF for TLS 1.2 ClientHello, got {:?}",
        &resp_buf[..n]
    );
    assert_eq!(tls_srv.peer_count().await, 0);

    // 4. Client with TLS 1.3-only NoCertVerify rejects a server offering TLS 1.2
    let tls12_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let tls12_addr = tls12_listener.local_addr().unwrap();
    let fake_tls12_srv = tokio::spawn(async move {
        if let Ok((mut s, _)) = tls12_listener.accept().await {
            let mut buf = [0u8; 512];
            let _ = s.read(&mut buf).await;
            // Send a synthetic TLS 1.2 ServerHello (record 0x16 0x03 0x03, ServerVersion 0x0303)
            let tls12_server_hello: [u8; 49] = [
                0x16, 0x03, 0x03, 0x00, 0x2c, 0x02, 0x00, 0x00, 0x28, 0x03, 0x03, 0x22, 0x22, 0x22,
                0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
                0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22, 0x22,
                0x22, 0x00, 0x13, 0x01, 0x00, 0x00, 0x00,
            ];
            let _ = s.write_all(&tls12_server_hello).await;
        }
    });
    let err_client_tls12 = plain_cli
        .connect_with_mode(tls12_addr, TransportMode::Tls)
        .await
        .unwrap_err();
    assert!(matches!(err_client_tls12, OverlayError::Tls(_)));
    fake_tls12_srv.abort();

    plain_cli.shutdown().await;
    plain_srv.shutdown().await;
    tls_srv.shutdown().await;
}

#[tokio::test]
async fn auto_mode_accepts_tls_and_plain_concurrently_and_rejects_static_cookie_on_tls() {
    let (auto_srv, mut rx_auto) =
        start_node_with_mode("auto-srv", Some(5), TransportMode::Auto, true).await;
    let (tls_peer, _rx_tls) =
        start_node_with_mode("auto-tls-peer", Some(5), TransportMode::Tls, true).await;
    let (plain_peer, _rx_plain) =
        start_node_with_mode("auto-plain-peer", Some(5), TransportMode::Plain, true).await;

    let id_tls = tls_peer.connect(auto_srv.local_addr()).await.unwrap();
    let ev_tls = recv_until(&mut rx_auto, |ev| match ev {
        OverlayEvent::PeerConnected(i) if i.public_key == tls_peer.local_public_key() => Some(i),
        _ => None,
    })
    .await;
    assert!(ev_tls.tls);
    assert!(
        tls_peer
            .peers()
            .await
            .iter()
            .find(|p| p.id == id_tls)
            .unwrap()
            .tls
    );

    let id_plain = plain_peer.connect(auto_srv.local_addr()).await.unwrap();
    let ev_plain = recv_until(&mut rx_auto, |ev| match ev {
        OverlayEvent::PeerConnected(i) if i.public_key == plain_peer.local_public_key() => Some(i),
        _ => None,
    })
    .await;
    assert!(!ev_plain.tls);
    assert!(
        !plain_peer
            .peers()
            .await
            .iter()
            .find(|p| p.id == id_plain)
            .unwrap()
            .tls
    );
    assert_eq!(auto_srv.peer_count().await, 2);

    // Crucial security test: even though auto_srv has `XRPL-PLAIN-TCP` configured for plain
    // peers, a TLS peer that attempts to sign Session-Signature with the static `XRPL-PLAIN-TCP`
    // cookie instead of the TLS 1.3 `export_tls_session_cookie` MUST be rejected!
    let (pk_bad, sk_bad) = make_node_keys("bad-static-cookie-tls");
    let tcp = TcpStream::connect(auto_srv.local_addr()).await.unwrap();
    let local_addr = tcp.local_addr().unwrap();
    let peer_addr = tcp.peer_addr().unwrap();
    let mut tls_stream = test_tls_connector()
        .connect(ServerName::from(auto_srv.local_addr().ip()), tcp)
        .await
        .unwrap();

    // Confirm real TLS cookie differs from static XRPL-PLAIN-TCP cookie
    let real_cookie = export_tls_session_cookie(tls_stream.get_ref().1).unwrap();
    let static_cookie = Hash256(sha512_half(b"XRPL-PLAIN-TCP"));
    assert_ne!(real_cookie, static_cookie);

    let mut bad_cfg = HandshakeConfig::new(pk_bad, sk_bad);
    bad_cfg.network_id = Some(5);
    bad_cfg.shared_cookie = Some(static_cookie);
    let err_static = perform_outbound_handshake(&mut tls_stream, local_addr, peer_addr, &bad_cfg)
        .await
        .unwrap_err();
    assert!(
        matches!(err_static, OverlayError::Handshake(ref m) if m.contains("400 Bad Request")),
        "expected 400 Bad Request for static cookie over TLS, got {err_static:?}"
    );
    assert_eq!(auto_srv.peer_count().await, 2);

    // Also verify forged/wrong Session-Signature is rejected
    let (pk_forged, sk_forged) = make_node_keys("forged-sig-tls");
    let tcp2 = TcpStream::connect(auto_srv.local_addr()).await.unwrap();
    let local2 = tcp2.local_addr().unwrap();
    let peer2 = tcp2.peer_addr().unwrap();
    let mut tls2 = test_tls_connector()
        .connect(ServerName::from(auto_srv.local_addr().ip()), tcp2)
        .await
        .unwrap();
    let mut forged_cfg = HandshakeConfig::new(pk_forged, sk_forged);
    forged_cfg.network_id = Some(5);
    forged_cfg.shared_cookie = Some(Hash256([0xAA; 32]));
    let err_forged = perform_outbound_handshake(&mut tls2, local2, peer2, &forged_cfg)
        .await
        .unwrap_err();
    assert!(
        matches!(err_forged, OverlayError::Handshake(ref m) if m.contains("400 Bad Request")),
        "expected 400 Bad Request for mismatched Session-Signature over TLS, got {err_forged:?}"
    );

    plain_peer.shutdown().await;
    tls_peer.shutdown().await;
    auto_srv.shutdown().await;
}

#[tokio::test]
async fn tls_max_peers_503_and_stalled_tls_shutdown_cancellation() {
    let (pk_srv, sk_srv) = make_node_keys("tls-503-srv");
    let mut cfg = OverlayConfig::new(pk_srv, sk_srv, "127.0.0.1:0".parse().unwrap());
    cfg.transport_mode = TransportMode::Tls;
    cfg.max_peers = 1;
    cfg.handshake_timeout = Duration::from_secs(10);
    let (srv, mut rx_srv) = OverlayManager::start(cfg).await.unwrap();

    let (peer_1, _rx_1) = start_node_with_mode("tls-503-p1", None, TransportMode::Tls, false).await;
    let (peer_2, _rx_2) = start_node_with_mode("tls-503-p2", None, TransportMode::Tls, false).await;

    peer_1.connect(srv.local_addr()).await.unwrap();
    recv_until(&mut rx_srv, |ev| match ev {
        OverlayEvent::PeerConnected(_) => Some(()),
        _ => None,
    })
    .await;

    // Second TLS peer gets HTTP 503 Service Unavailable over TLS
    let err_503 = peer_2.connect(srv.local_addr()).await.unwrap_err();
    assert!(
        matches!(err_503, OverlayError::Handshake(ref m) if m.contains("503 Service Unavailable")),
        "expected 503 Service Unavailable over TLS, got {err_503:?}"
    );
    assert_eq!(srv.peer_count().await, 1);

    peer_1.shutdown().await;
    peer_2.shutdown().await;
    srv.shutdown().await;

    // Stalled TLS handshake (TCP connected, zero bytes sent) must cancel immediately on shutdown()
    let (pk_stall, sk_stall) = make_node_keys("tls-stall-srv");
    let mut cfg_stall = OverlayConfig::new(pk_stall, sk_stall, "127.0.0.1:0".parse().unwrap());
    cfg_stall.transport_mode = TransportMode::Tls;
    cfg_stall.handshake_timeout = Duration::from_secs(30);
    let (stall_srv, _rx_stall) = OverlayManager::start(cfg_stall).await.unwrap();

    let _stalled_tcp = TcpStream::connect(stall_srv.local_addr()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(25)).await;

    let sd = timeout(Duration::from_millis(500), stall_srv.shutdown()).await;
    assert!(
        sd.is_ok(),
        "OverlayHandle::shutdown() must cancel stalled inbound TLS handshakes promptly"
    );
}
