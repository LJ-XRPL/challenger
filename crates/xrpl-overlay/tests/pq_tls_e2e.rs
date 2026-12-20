#![cfg(feature = "pq")]

use std::time::Instant;

use rustls::NamedGroup;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use xrpl_overlay::pq_tls::{
    accept_pq_tls_bound, build_classical_client_connector, build_pq_client_connector,
    build_pq_server_acceptor, connect_pq_tls_bound,
};

async fn run_handshake(
    acceptor: tokio_rustls::TlsAcceptor,
    connector: tokio_rustls::TlsConnector,
) -> (Option<NamedGroup>, Option<NamedGroup>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let (mut tls, kx, s_cookie) = accept_pq_tls_bound(&acceptor, sock).await.unwrap();
        let mut buf = [0u8; 16];
        let n = tls.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"xrpl-pq-ping");
        tls.write_all(b"xrpl-pq-pong").await.unwrap();
        tls.shutdown().await.unwrap();
        (kx, s_cookie)
    });

    let sock = TcpStream::connect(addr).await.unwrap();
    let (mut tls, client_kx, client_cookie) = connect_pq_tls_bound(&connector, sock).await.unwrap();
    tls.write_all(b"xrpl-pq-ping").await.unwrap();
    let mut buf = [0u8; 16];
    let n = tls.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"xrpl-pq-pong");
    let (server_kx, server_cookie) = server_task.await.unwrap();
    assert_eq!(client_cookie, server_cookie);
    (client_kx, server_kx)
}

#[tokio::test]
async fn pq_tls_negotiates_x25519mlkem768_and_falls_back_to_classical() {
    let acceptor = build_pq_server_acceptor().unwrap();
    let pq_client = build_pq_client_connector().unwrap();
    let classical_client = build_classical_client_connector().unwrap();

    // 1. Challenger <-> Challenger negotiates NIST FIPS 203 hybrid X25519MLKEM768.
    let (c_kx, s_kx) = run_handshake(acceptor.clone(), pq_client.clone()).await;
    assert_eq!(c_kx, Some(NamedGroup::X25519MLKEM768));
    assert_eq!(s_kx, Some(NamedGroup::X25519MLKEM768));

    // 2. Challenger <-> classical rippled-style peer falls back seamlessly to X25519.
    let (c_kx2, s_kx2) = run_handshake(acceptor.clone(), classical_client.clone()).await;
    assert_eq!(c_kx2, Some(NamedGroup::X25519));
    assert_eq!(s_kx2, Some(NamedGroup::X25519));

    // 3. Handshake latency benchmark: 30 hybrid PQ vs 30 classical TLS 1.3 handshakes.
    const RUNS: usize = 30;
    let t_pq = Instant::now();
    for _ in 0..RUNS {
        let (c, _) = run_handshake(acceptor.clone(), pq_client.clone()).await;
        assert_eq!(c, Some(NamedGroup::X25519MLKEM768));
    }
    let pq_ms = t_pq.elapsed().as_secs_f64() * 1000.0 / RUNS as f64;

    let t_cl = Instant::now();
    for _ in 0..RUNS {
        let (c, _) = run_handshake(acceptor.clone(), classical_client.clone()).await;
        assert_eq!(c, Some(NamedGroup::X25519));
    }
    let cl_ms = t_cl.elapsed().as_secs_f64() * 1000.0 / RUNS as f64;

    println!("\n=== Challenger Hybrid PQ TLS 1.3 Loopback Benchmark ===");
    println!("  X25519MLKEM768 handshake (avg): {pq_ms:.3} ms");
    println!("  X25519         handshake (avg): {cl_ms:.3} ms");
    println!("  Delta:                          {:+.3} ms", pq_ms - cl_ms);
}

#[tokio::test]
async fn pq_tls_exporter_session_cookie_matches_between_peers() {
    let acceptor = build_pq_server_acceptor().unwrap();
    let pq_client = build_pq_client_connector().unwrap();

    let run_bound = || async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acc = acceptor.clone();
        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let (_tls, kx, cookie) = accept_pq_tls_bound(&acc, sock).await.unwrap();
            (kx, cookie)
        });
        let sock = TcpStream::connect(addr).await.unwrap();
        let (_tls, c_kx, c_cookie) = connect_pq_tls_bound(&pq_client, sock).await.unwrap();
        let (s_kx, s_cookie) = srv.await.unwrap();
        assert_eq!(c_kx, Some(NamedGroup::X25519MLKEM768));
        assert_eq!(s_kx, Some(NamedGroup::X25519MLKEM768));
        assert_eq!(c_cookie, s_cookie);
        c_cookie
    };

    let c1 = run_bound().await;
    let c2 = run_bound().await;
    assert_ne!(
        c1, c2,
        "distinct PQ TLS sessions must derive distinct cookies"
    );
}
