//! Integration tests for the OpenSSL peer transport (`rippled`-compatible TLS context and
//! Finished-message session cookie):
//!
//! - two- and three-node TLS handshakes, `PeerInfo::tls` / `tls_version` / `user_agent`,
//!   broadcasts, ping/pong and SHAMap ledger sync over TLS;
//! - protocol floor: plaintext, TLS 1.0 and TLS 1.1 are refused, TLS 1.2 and TLS 1.3 work,
//!   in both the accepting and the dialing direction;
//! - `Session-Signature` binding: a peer that signs a static cookie, a made-up cookie, or the
//!   cookie of a different TLS session is rejected, inbound and outbound, and a
//!   TLS-terminating proxy cannot relay the upgrade;
//! - `TransportMode::Auto`, `max_peers` 503 over TLS, and `shutdown()` during a stalled
//!   TLS handshake.
//!
//! The hand-rolled peers in this file use the `openssl` crate directly and compute the cookie
//! from `SSL_get_finished` / `SSL_get_peer_finished` with OpenSSL's own SHA-512, so they do
//! not share the transport code under test.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::OnceLock;
use std::time::Duration;

use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::ssl::{
    Ssl, SslContext, SslContextBuilder, SslMethod, SslRef, SslVerifyMode, SslVersion,
};
use openssl::x509::{X509Name, X509};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_openssl::SslStream;
use xrpl_crypto::{sha512_half, Hash256, KeyType, NodePrivateKey, NodePublicKey, Seed};
use xrpl_overlay::{
    perform_outbound_handshake, ripple_epoch_now, sign_session_cookie, tls_finished_session_cookie,
    HandshakeConfig, NodeEvent, NodeStatus, OverlayConfig, OverlayError, OverlayEvent,
    OverlayEventReceiver, OverlayHandle, OverlayManager, PeerMessage, PeerState, PingType,
    TMGetLedger, TMLedgerData, TMLedgerInfoType, TMLedgerType, TMPing, TMProposeSet,
    TMStatusChange, TransportMode,
};
use xrpl_shamap::{LedgerHeader, SHAMap, SHAMapKind};

/// Cipher string that lets an OpenSSL 3 test peer speak TLS 1.0 / 1.1 at all.
const LEGACY_CIPHERS: &str = "ALL:@SECLEVEL=0";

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
) -> (OverlayHandle, OverlayEventReceiver) {
    let (pk, sk) = make_node_keys(passphrase);
    let mut cfg = OverlayConfig::new(pk, sk, "127.0.0.1:0".parse().unwrap());
    cfg.network_id = network_id;
    cfg.transport_mode = mode;
    if static_plain_cookie {
        cfg.shared_cookie = Some(Hash256(sha512_half(b"XRPL-PLAIN-TCP")));
    }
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

/// `rippled`'s `makeSharedValue`, recomputed here from the raw Finished messages with
/// OpenSSL's SHA-512: `sha512Half(SHA512(local) XOR SHA512(peer))`.
fn finished_cookie(ssl: &SslRef) -> Hash256 {
    let mut local = [0u8; 1024];
    let mut peer = [0u8; 1024];
    let local_len = ssl.finished(&mut local);
    let peer_len = ssl.peer_finished(&mut peer);
    assert!(local_len >= 12 && peer_len >= 12, "handshake not complete");
    let a = openssl::sha::sha512(&local[..local_len]);
    let b = openssl::sha::sha512(&peer[..peer_len]);
    let mut xored = [0u8; 64];
    for (out, (x, y)) in xored.iter_mut().zip(a.iter().zip(b.iter())) {
        *out = x ^ y;
    }
    assert_ne!(xored, [0u8; 64]);
    Hash256(sha512_half(&xored))
}

/// OpenSSL client context that is not the one under test: any certificate accepted,
/// protocol range and TLS 1.2 cipher list chosen by the caller.
fn test_client_context(
    min: Option<SslVersion>,
    max: Option<SslVersion>,
    ciphers: Option<&str>,
) -> SslContext {
    let mut builder = SslContextBuilder::new(SslMethod::tls()).unwrap();
    builder.set_verify(SslVerifyMode::NONE);
    if let Some(list) = ciphers {
        builder.set_cipher_list(list).unwrap();
    }
    builder.set_min_proto_version(min).unwrap();
    builder.set_max_proto_version(max).unwrap();
    builder.build()
}

fn test_identity() -> &'static (PKey<Private>, X509) {
    static IDENTITY: OnceLock<(PKey<Private>, X509)> = OnceLock::new();
    IDENTITY.get_or_init(|| {
        let key = PKey::from_rsa(Rsa::generate(2048).unwrap()).unwrap();
        let mut name = X509Name::builder().unwrap();
        name.append_entry_by_text("CN", "tls-overlay-test-peer")
            .unwrap();
        let name = name.build();
        let mut cert = X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(&name).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(2).unwrap())
            .unwrap();
        let mut serial = BigNum::new().unwrap();
        serial.rand(64, MsbOption::MAYBE_ZERO, false).unwrap();
        cert.set_serial_number(&serial.to_asn1_integer().unwrap())
            .unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        (key, cert.build())
    })
}

/// OpenSSL server context that is not the one under test.
fn test_server_context(
    min: Option<SslVersion>,
    max: Option<SslVersion>,
    ciphers: Option<&str>,
) -> SslContext {
    let (key, cert) = test_identity();
    let mut builder = SslContextBuilder::new(SslMethod::tls()).unwrap();
    builder.set_verify(SslVerifyMode::NONE);
    if let Some(list) = ciphers {
        builder.set_cipher_list(list).unwrap();
    }
    builder.set_min_proto_version(min).unwrap();
    builder.set_max_proto_version(max).unwrap();
    builder.set_certificate(cert).unwrap();
    builder.set_private_key(key).unwrap();
    builder.build()
}

async fn tls_dial(ctx: &SslContext, addr: SocketAddr) -> Result<SslStream<TcpStream>, String> {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let mut stream = SslStream::new(Ssl::new(ctx).unwrap(), tcp).unwrap();
    Pin::new(&mut stream)
        .connect()
        .await
        .map_err(|e| e.to_string())?;
    Ok(stream)
}

async fn tls_accept_one(
    ctx: &SslContext,
    listener: &TcpListener,
) -> Result<SslStream<TcpStream>, String> {
    let (tcp, _) = listener.accept().await.unwrap();
    let mut stream = SslStream::new(Ssl::new(ctx).unwrap(), tcp).unwrap();
    Pin::new(&mut stream)
        .accept()
        .await
        .map_err(|e| e.to_string())?;
    Ok(stream)
}

/// What a hand-rolled server puts under its `Session-Signature`.
#[derive(Clone, Copy)]
enum ServerSigns {
    /// The Finished-message cookie of this very TLS session (what `rippled` does).
    FinishedCookie,
    /// A fixed value unrelated to the session.
    FixedCookie(Hash256),
}

/// Minimal peer server that is not xrpl-rs: accepts one TLS connection with `ctx`, swallows
/// the Upgrade request without checking it, and answers `101` with a `Session-Signature`
/// over whatever `signs` selects. Holds the connection until the client goes away.
async fn spawn_handrolled_tls_server(
    ctx: SslContext,
    passphrase: &'static str,
    signs: ServerSigns,
) -> (SocketAddr, JoinHandle<Result<&'static str, String>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let mut stream = tls_accept_one(&ctx, &listener).await?;
        let version = stream.ssl().version_str();

        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if stream.read(&mut byte).await.map_err(|e| e.to_string())? == 0 {
                return Err("client closed before sending an Upgrade request".to_owned());
            }
            head.push(byte[0]);
        }

        let cookie = match signs {
            ServerSigns::FinishedCookie => finished_cookie(stream.ssl()),
            ServerSigns::FixedCookie(c) => c,
        };
        let (pk, sk) = make_node_keys(passphrase);
        let sig = sign_session_cookie(&sk, &cookie).unwrap();
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\n\
             Connection: Upgrade\r\n\
             Upgrade: XRPL/2.2\r\n\
             Connect-As: Peer\r\n\
             Server: handrolled-xrpld-0.0.0\r\n\
             Crawl: private\r\n\
             Network-Time: {}\r\n\
             Public-Key: {pk}\r\n\
             Session-Signature: {sig}\r\n\r\n",
            ripple_epoch_now()
        );
        stream
            .write_all(resp.as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        stream.flush().await.map_err(|e| e.to_string())?;

        let mut sink = [0u8; 256];
        while matches!(stream.read(&mut sink).await, Ok(n) if n > 0) {}
        Ok(version)
    });
    (addr, task)
}

/// Sends a bare ClientHello that offers only `version` (no `supported_versions` extension)
/// and returns the server's first bytes.
async fn raw_client_hello_reply(addr: SocketAddr, version: [u8; 2]) -> Vec<u8> {
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(&version); // ClientVersion
    body.extend_from_slice(&[0x11; 32]); // Random
    body.push(0x00); // SessionID len = 0
    body.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]); // TLS_RSA_WITH_AES_128_CBC_SHA
    body.extend_from_slice(&[0x01, 0x00]); // CompressionMethods: null
    body.extend_from_slice(&[0x00, 0x00]); // Extensions len = 0
    assert_eq!(body.len(), 43);

    // Handshake header (ClientHello, 24-bit length) inside one TLS record.
    let mut hello: Vec<u8> = vec![0x16, 0x03, 0x01, 0x00, body.len() as u8 + 4];
    hello.extend_from_slice(&[0x01, 0x00, 0x00, body.len() as u8]);
    hello.extend_from_slice(&body);

    let mut raw = TcpStream::connect(addr).await.unwrap();
    raw.write_all(&hello).await.unwrap();
    raw.flush().await.unwrap();
    let mut resp = [0u8; 64];
    let n = timeout(Duration::from_secs(2), raw.read(&mut resp))
        .await
        .expect("legacy ClientHello should be answered promptly")
        .unwrap_or(0);
    resp[..n].to_vec()
}

#[tokio::test]
async fn tls_two_and_three_node_handshake_broadcast_ping_and_sync() {
    let (node_a, mut rx_a) =
        start_node_with_mode("tls-a", Some(11), TransportMode::Tls, true).await;
    let (node_b, mut rx_b) =
        start_node_with_mode("tls-b", Some(11), TransportMode::Tls, true).await;
    let (node_c, mut rx_c) =
        start_node_with_mode("tls-c", Some(11), TransportMode::Tls, true).await;

    assert_eq!(node_a.transport_mode(), TransportMode::Tls);

    // Self-connection rejected cleanly over TLS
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
    // Two OpenSSL 3 ends negotiate TLS 1.3; the handshake headers surface as user_agent.
    for info in [&ev_ab, &ev_b, &ev_c] {
        assert_eq!(info.tls_version.as_deref(), Some("TLSv1.3"));
        assert_eq!(info.user_agent.as_deref(), Some("challenger/0.1.0"));
    }
    assert_eq!(ev_ab.state, PeerState::Active);
    assert!(node_a.peers().await.iter().all(|p| p.tls));

    // Bidirectional TMPing / PtPong over TLS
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

    // Broadcast TMProposeSet + TMStatusChange from A -> B & C over TLS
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
        sig_preverified: false,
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
    assert!(prop_b.sig_preverified);
    assert!(prop_c.sig_preverified);
    let expected_prop = TMProposeSet {
        sig_preverified: true,
        ..prop
    };
    assert_eq!(prop_b, expected_prop);
    assert_eq!(prop_c, expected_prop);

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

    // Ledger sync (TMGetLedger / TMLedgerData) over TLS between A and C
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
async fn tls_listener_rejects_plaintext_tls10_and_tls11_and_accepts_tls12_and_tls13() {
    let (tls_srv, mut rx_tls) =
        start_node_with_mode("tls-enforce-srv", None, TransportMode::Tls, false).await;
    let (plain_srv, _rx_plain) =
        start_node_with_mode("plain-enforce-srv", None, TransportMode::Plain, false).await;
    let srv_addr = tls_srv.local_addr();

    // 1. Plaintext overlay client rejected by the TransportMode::Tls listener.
    let (plain_cli, _rx_pc) =
        start_node_with_mode("plain-cli", None, TransportMode::Plain, false).await;
    let err_plain_to_tls = plain_cli.connect(srv_addr).await.unwrap_err();
    assert!(
        matches!(
            err_plain_to_tls,
            OverlayError::Handshake(_) | OverlayError::Io(_)
        ),
        "expected plaintext handshake rejection on TLS server, got {err_plain_to_tls:?}"
    );
    assert_eq!(tls_srv.peer_count().await, 0);

    // 1b. A raw plaintext HTTP Upgrade never gets an HTTP answer from the TLS listener.
    let mut raw_http = TcpStream::connect(srv_addr).await.unwrap();
    raw_http
        .write_all(b"GET / HTTP/1.1\r\nUpgrade: XRPL/2.2\r\nConnection: Upgrade\r\n\r\n")
        .await
        .unwrap();
    let mut http_reply = Vec::new();
    let _ = timeout(
        Duration::from_secs(2),
        raw_http.read_to_end(&mut http_reply),
    )
    .await
    .expect("TLS listener must drop a plaintext client promptly");
    assert!(
        !http_reply.starts_with(b"HTTP/"),
        "TLS listener answered plaintext HTTP: {:?}",
        String::from_utf8_lossy(&http_reply)
    );
    assert_eq!(tls_srv.peer_count().await, 0);

    // 2. TLS client rejected by a TransportMode::Plain listener.
    let err_tls_to_plain = plain_cli
        .connect_with_mode(plain_srv.local_addr(), TransportMode::Tls)
        .await
        .unwrap_err();
    assert!(
        matches!(err_tls_to_plain, OverlayError::Tls(_)),
        "expected TLS rejection on Plain server, got {err_tls_to_plain:?}"
    );
    assert_eq!(plain_srv.peer_count().await, 0);

    // 3. Bare TLS 1.0 and TLS 1.1 ClientHellos get a fatal protocol_version alert (or EOF).
    for (label, version) in [("TLS 1.0", [0x03, 0x01]), ("TLS 1.1", [0x03, 0x02])] {
        let reply = raw_client_hello_reply(srv_addr, version).await;
        assert!(
            reply.is_empty() || reply[0] == 0x15,
            "expected a TLS alert or EOF for a {label} ClientHello, got {reply:02x?}"
        );
        if reply.len() >= 7 {
            assert_eq!(
                &reply[5..7],
                &[0x02, 0x46],
                "{label}: expected fatal(2) protocol_version(70), got {reply:02x?}"
            );
        }
        assert_eq!(tls_srv.peer_count().await, 0);
    }

    // 4. Real OpenSSL clients pinned to TLS 1.0 / TLS 1.1 are refused by the listener...
    for (label, version) in [
        ("TLS 1.0", SslVersion::TLS1),
        ("TLS 1.1", SslVersion::TLS1_1),
    ] {
        let legacy_ctx = test_client_context(Some(version), Some(version), Some(LEGACY_CIPHERS));
        let err = tls_dial(&legacy_ctx, srv_addr)
            .await
            .map(|s| s.ssl().version_str())
            .expect_err("legacy TLS must not complete a handshake with the overlay listener");
        assert!(
            err.contains("protocol version"),
            "{label}: expected the listener's protocol_version alert, got `{err}`"
        );
        assert_eq!(tls_srv.peer_count().await, 0);

        // ...while the same client completes a handshake with a server that allows legacy
        // TLS, so the refusal above is the listener's doing, not the test client's.
        let permissive = test_server_context(Some(SslVersion::TLS1), None, Some(LEGACY_CIPHERS));
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let permissive_addr = listener.local_addr().unwrap();
        let accept = tokio::spawn(async move {
            tls_accept_one(&permissive, &listener)
                .await
                .map(|s| s.ssl().version_str())
        });
        let dialed = tls_dial(&legacy_ctx, permissive_addr)
            .await
            .map(|s| s.ssl().version_str());
        let expected = if version == SslVersion::TLS1 {
            "TLSv1"
        } else {
            "TLSv1.1"
        };
        assert_eq!(dialed.as_deref(), Ok(expected), "{label} control dial");
        assert_eq!(accept.await.unwrap().as_deref(), Ok(expected));
    }

    // 5. TLS 1.2 (rippled's floor) and TLS 1.3 clients complete the TLS handshake and the
    //    XRPL upgrade, with the cookie taken from the Finished messages of that session.
    for (label, version, passphrase) in [
        ("TLSv1.2", SslVersion::TLS1_2, "tls12-handrolled-client"),
        ("TLSv1.3", SslVersion::TLS1_3, "tls13-handrolled-client"),
    ] {
        let ctx = test_client_context(Some(version), Some(version), None);
        let mut stream = tls_dial(&ctx, srv_addr).await.unwrap();
        assert_eq!(stream.ssl().version_str(), label);
        let local = stream.get_ref().local_addr().unwrap();
        let cookie = finished_cookie(stream.ssl());
        assert_eq!(tls_finished_session_cookie(stream.ssl()).unwrap(), cookie);

        let (pk, sk) = make_node_keys(passphrase);
        let mut cfg = HandshakeConfig::new(pk, sk);
        cfg.shared_cookie = Some(cookie);
        cfg.user_agent = format!("handrolled-{label}");
        let outcome = perform_outbound_handshake(&mut stream, local, srv_addr, &cfg)
            .await
            .unwrap_or_else(|e| panic!("{label} upgrade failed: {e}"));
        assert_eq!(outcome.peer.public_key, tls_srv.local_public_key());

        let info = recv_until(&mut rx_tls, |ev| match ev {
            OverlayEvent::PeerConnected(i) if i.public_key == pk => Some(i),
            _ => None,
        })
        .await;
        assert!(info.tls);
        assert_eq!(info.tls_version.as_deref(), Some(label));
        assert_eq!(
            info.user_agent.as_deref(),
            Some(format!("handrolled-{label}").as_str())
        );
        drop(stream);
    }

    plain_cli.shutdown().await;
    plain_srv.shutdown().await;
    tls_srv.shutdown().await;
}

/// Exercise the real accept loop with rippled's GET / upgrade shape, without using
/// the overlay's request builder or response parser on the OpenSSL client.
#[tokio::test]
async fn inbound_rippled_upgrade_is_bound_to_its_tls_finished_messages() {
    use tokio::io::{AsyncBufReadExt, BufReader};
    use xrpl_overlay::{verify_session_cookie, PeerDirection};

    let (listener, mut events) =
        start_node_with_mode("raw-upgrade-listener", Some(1), TransportMode::Tls, true).await;
    let addr = listener.local_addr();
    let ctx = test_client_context(Some(SslVersion::TLS1_3), Some(SslVersion::TLS1_3), None);
    let (pk, sk) = make_node_keys("raw-upgrade-openssl-client");
    let plain_cookie = Hash256(sha512_half(b"XRPL-PLAIN-TCP"));

    for use_finished in [false, true] {
        let (cookie, response) = timeout(Duration::from_secs(5), async {
            let mut tls = tls_dial(&ctx, addr).await.unwrap();
            let cookie = finished_cookie(tls.ssl());
            assert_ne!(cookie, plain_cookie);
            let signed = if use_finished { cookie } else { plain_cookie };
            let sig = sign_session_cookie(&sk, &signed).unwrap();
            let request = format!(
                "GET / HTTP/1.1\r\n\
                 User-Agent: openssl-inbound-test\r\n\
                 Upgrade: XRPL/2.2, XRPL/2.3\r\n\
                 Connection: Upgrade\r\n\
                 Connect-As: Peer\r\n\
                 Crawl: private\r\n\
                 Network-ID: 1\r\n\
                 Network-Time: {}\r\n\
                 Public-Key: {pk}\r\n\
                 Session-Signature: {sig}\r\n\r\n",
                ripple_epoch_now()
            );
            tls.write_all(request.as_bytes()).await.unwrap();
            let mut reader = BufReader::new(tls);
            let mut head = String::new();
            while !head.ends_with("\r\n\r\n") {
                assert_ne!(reader.read_line(&mut head).await.unwrap(), 0);
                assert!(head.len() < 8192);
            }
            (cookie, head)
        })
        .await
        .expect("timed out during the inbound TLS upgrade");

        if !use_finished {
            assert!(
                response.starts_with("HTTP/1.1 400 Bad Request"),
                "{response}"
            );
            assert_eq!(listener.peer_count().await, 0);
            continue;
        }

        assert!(
            response.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
            "{response}"
        );
        let header = |name: &str| {
            response
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .unwrap()
                .1
                .trim()
        };
        assert_eq!(header("Upgrade"), "XRPL/2.3");
        let server_key = NodePublicKey::from_base58(header("Public-Key")).unwrap();
        assert_eq!(server_key, listener.local_public_key());
        let server_sig = header("Session-Signature");
        assert!(verify_session_cookie(&server_key, &cookie, server_sig).unwrap());
        assert!(!verify_session_cookie(&server_key, &plain_cookie, server_sig).unwrap());
        let peer = recv_until(&mut events, |event| match event {
            OverlayEvent::PeerConnected(info) => Some(info),
            _ => None,
        })
        .await;
        assert_eq!(peer.public_key, pk);
        assert_eq!(peer.direction, PeerDirection::Inbound);
        assert_eq!(peer.tls_version.as_deref(), Some("TLSv1.3"));
    }
    listener.shutdown().await;
}

#[tokio::test]
async fn tls_dialer_refuses_legacy_servers_and_verifies_server_session_signature() {
    let (client, mut rx_client) =
        start_node_with_mode("dialer-under-test", None, TransportMode::Tls, true).await;

    // 1. Servers that top out at TLS 1.0 or TLS 1.1 are refused during the TLS handshake.
    for (label, max) in [
        ("TLS 1.0", SslVersion::TLS1),
        ("TLS 1.1", SslVersion::TLS1_1),
    ] {
        let ctx = test_server_context(Some(SslVersion::TLS1), Some(max), Some(LEGACY_CIPHERS));
        let (addr, server) =
            spawn_handrolled_tls_server(ctx, "legacy-server", ServerSigns::FinishedCookie).await;
        let err = client.connect(addr).await.unwrap_err();
        assert!(
            matches!(err, OverlayError::Tls(_)),
            "{label}: expected a TLS error dialing a legacy-only server, got {err:?}"
        );
        assert!(
            server.await.unwrap().is_err(),
            "{label} server must not see a completed handshake"
        );
        assert_eq!(client.peer_count().await, 0);
    }

    // 2. A TLS 1.2-only server that signs its Finished-message cookie is accepted. The
    //    client's own static plain-TCP cookie is configured and must not be what it checks.
    let ctx = test_server_context(Some(SslVersion::TLS1_2), Some(SslVersion::TLS1_2), None);
    let (addr12, server12) =
        spawn_handrolled_tls_server(ctx, "honest-tls12-server", ServerSigns::FinishedCookie).await;
    let peer12 = client.connect(addr12).await.unwrap();
    let info12 = recv_until(&mut rx_client, |ev| match ev {
        OverlayEvent::PeerConnected(i) if i.id == peer12 => Some(i),
        _ => None,
    })
    .await;
    assert_eq!(info12.tls_version.as_deref(), Some("TLSv1.2"));
    assert_eq!(info12.user_agent.as_deref(), Some("handrolled-xrpld-0.0.0"));
    assert_eq!(
        info12.public_key,
        make_node_keys("honest-tls12-server").0,
        "peer identity is the Public-Key header, not the certificate"
    );
    client.disconnect(peer12).await.unwrap();
    assert_eq!(server12.await.unwrap().as_deref(), Ok("TLSv1.2"));

    // 3. Same for a TLS 1.3 server.
    let ctx = test_server_context(Some(SslVersion::TLS1_3), None, None);
    let (addr13, server13) =
        spawn_handrolled_tls_server(ctx, "honest-tls13-server", ServerSigns::FinishedCookie).await;
    let peer13 = client.connect(addr13).await.unwrap();
    let info13 = recv_until(&mut rx_client, |ev| match ev {
        OverlayEvent::PeerConnected(i) if i.id == peer13 => Some(i),
        _ => None,
    })
    .await;
    assert_eq!(info13.tls_version.as_deref(), Some("TLSv1.3"));
    client.disconnect(peer13).await.unwrap();
    assert_eq!(server13.await.unwrap().as_deref(), Ok("TLSv1.3"));

    // 4. A server whose Session-Signature covers anything else is rejected: the static
    //    plain-TCP cookie this client has configured, or an arbitrary value.
    for (label, wrong) in [
        (
            "static plain-TCP cookie",
            Hash256(sha512_half(b"XRPL-PLAIN-TCP")),
        ),
        ("arbitrary cookie", Hash256([0x5A; 32])),
    ] {
        let ctx = test_server_context(None, None, None);
        let (addr, server) =
            spawn_handrolled_tls_server(ctx, "lying-server", ServerSigns::FixedCookie(wrong)).await;
        let err = client.connect(addr).await.unwrap_err();
        assert!(
            matches!(err, OverlayError::Handshake(ref m) if m.contains("Session-Signature verification failed")),
            "{label}: expected Session-Signature rejection, got {err:?}"
        );
        assert_eq!(client.peer_count().await, 0);
        assert!(server.await.unwrap().is_ok());
    }

    client.shutdown().await;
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
    assert_eq!(ev_plain.tls_version, None);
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
    // peers, a TLS peer that signs Session-Signature over the static `XRPL-PLAIN-TCP` cookie
    // instead of the Finished-message cookie of its TLS session MUST be rejected.
    let client_ctx = test_client_context(None, None, None);
    let (pk_bad, sk_bad) = make_node_keys("bad-static-cookie-tls");
    let mut tls_stream = tls_dial(&client_ctx, auto_srv.local_addr()).await.unwrap();
    let local_addr = tls_stream.get_ref().local_addr().unwrap();
    let peer_addr = tls_stream.get_ref().peer_addr().unwrap();

    // Confirm the real TLS cookie differs from the static XRPL-PLAIN-TCP cookie
    let real_cookie = finished_cookie(tls_stream.ssl());
    assert_eq!(
        tls_finished_session_cookie(tls_stream.ssl()).unwrap(),
        real_cookie
    );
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
    let mut tls2 = tls_dial(&client_ctx, auto_srv.local_addr()).await.unwrap();
    let local2 = tls2.get_ref().local_addr().unwrap();
    let peer2 = tls2.get_ref().peer_addr().unwrap();
    let mut forged_cfg = HandshakeConfig::new(pk_forged, sk_forged.clone());
    forged_cfg.network_id = Some(5);
    forged_cfg.shared_cookie = Some(Hash256([0xAA; 32]));
    let err_forged = perform_outbound_handshake(&mut tls2, local2, peer2, &forged_cfg)
        .await
        .unwrap_err();
    assert!(
        matches!(err_forged, OverlayError::Handshake(ref m) if m.contains("400 Bad Request")),
        "expected 400 Bad Request for mismatched Session-Signature over TLS, got {err_forged:?}"
    );

    // A cookie from one TLS session does not verify on another: replaying the first
    // connection's Finished cookie on a fresh connection is rejected.
    let mut tls3 = tls_dial(&client_ctx, auto_srv.local_addr()).await.unwrap();
    let local3 = tls3.get_ref().local_addr().unwrap();
    let peer3 = tls3.get_ref().peer_addr().unwrap();
    let mut replay_cfg = HandshakeConfig::new(pk_forged, sk_forged.clone());
    replay_cfg.network_id = Some(5);
    replay_cfg.shared_cookie = Some(real_cookie);
    let err_replay = perform_outbound_handshake(&mut tls3, local3, peer3, &replay_cfg)
        .await
        .unwrap_err();
    assert!(
        matches!(err_replay, OverlayError::Handshake(ref m) if m.contains("400 Bad Request")),
        "expected 400 Bad Request for another session's cookie, got {err_replay:?}"
    );
    assert_eq!(auto_srv.peer_count().await, 2);

    // Control: the same hand-rolled client is accepted once it signs this session's cookie.
    let mut tls4 = tls_dial(&client_ctx, auto_srv.local_addr()).await.unwrap();
    let local4 = tls4.get_ref().local_addr().unwrap();
    let peer4 = tls4.get_ref().peer_addr().unwrap();
    let mut good_cfg = HandshakeConfig::new(pk_forged, sk_forged);
    good_cfg.network_id = Some(5);
    good_cfg.shared_cookie = Some(finished_cookie(tls4.ssl()));
    let accepted = perform_outbound_handshake(&mut tls4, local4, peer4, &good_cfg)
        .await
        .expect("the Finished-message cookie must be accepted");
    assert_eq!(accepted.peer.public_key, auto_srv.local_public_key());
    recv_until(&mut rx_auto, |ev| match ev {
        OverlayEvent::PeerConnected(i) if i.public_key == pk_forged => Some(()),
        _ => None,
    })
    .await;
    assert_eq!(auto_srv.peer_count().await, 3);

    plain_peer.shutdown().await;
    tls_peer.shutdown().await;
    auto_srv.shutdown().await;
}

#[tokio::test]
async fn tls_terminating_proxy_cannot_relay_the_upgrade() {
    let (server, _rx_server) =
        start_node_with_mode("mitm-server", Some(9), TransportMode::Tls, false).await;
    let (client, _rx_client) =
        start_node_with_mode("mitm-client", Some(9), TransportMode::Tls, false).await;

    // A proxy that terminates TLS towards the client, opens its own TLS session to the
    // server, and forwards the plaintext both ways untouched.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let upstream_addr = server.local_addr();
    let proxy = tokio::spawn(async move {
        let mut downstream = tls_accept_one(&test_server_context(None, None, None), &listener)
            .await
            .unwrap();
        let mut upstream = tls_dial(&test_client_context(None, None, None), upstream_addr)
            .await
            .unwrap();
        let cookies = (
            finished_cookie(downstream.ssl()),
            finished_cookie(upstream.ssl()),
        );
        let _ = tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await;
        cookies
    });

    // The client signs the cookie of its session with the proxy; the server checks the
    // signature against the cookie of the proxy's session with it. They cannot match.
    let err = client.connect(proxy_addr).await.unwrap_err();
    assert!(
        matches!(err, OverlayError::Handshake(ref m) if m.contains("Session-Signature verification failed")),
        "expected the relayed upgrade to fail Session-Signature verification, got {err:?}"
    );
    assert_eq!(server.peer_count().await, 0);
    assert_eq!(client.peer_count().await, 0);

    let (downstream_cookie, upstream_cookie) = timeout(Duration::from_secs(5), proxy)
        .await
        .expect("proxy task must finish once both ends hang up")
        .unwrap();
    assert_ne!(downstream_cookie, upstream_cookie);

    client.shutdown().await;
    server.shutdown().await;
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
