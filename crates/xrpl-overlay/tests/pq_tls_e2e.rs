#![cfg(feature = "pq")]

use std::time::Instant;

use rustls::NamedGroup;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use xrpl_overlay::pq_tls::{
    accept_pq_tls, build_classical_client_connector, build_pq_client_connector,
    build_pq_server_acceptor, connect_pq_tls,
};

async fn run_handshake(
    acceptor: tokio_rustls::TlsAcceptor,
    connector: tokio_rustls::TlsConnector,
) -> (Option<NamedGroup>, Option<NamedGroup>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let (mut tls, kx) = accept_pq_tls(&acceptor, sock).await.unwrap();
        let mut buf = [0u8; 16];
        let n = tls.read(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"xrpl-pq-ping");
        tls.write_all(b"xrpl-pq-pong").await.unwrap();
        tls.shutdown().await.unwrap();
        kx
    });

    let sock = TcpStream::connect(addr).await.unwrap();
    let (mut tls, client_kx) = connect_pq_tls(&connector, sock).await.unwrap();
    tls.write_all(b"xrpl-pq-ping").await.unwrap();
    let mut buf = [0u8; 16];
    let n = tls.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"xrpl-pq-pong");
    let server_kx = server_task.await.unwrap();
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
