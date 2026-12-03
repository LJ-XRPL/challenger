//! Hybrid Post-Quantum TLS 1.3 transport (`--features pq`): NIST FIPS 203 `X25519MLKEM768`
//! preferred with seamless classical `X25519` fallback for `rippled` / `xahaud` peers.

use std::sync::Arc;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, NamedGroup, ServerConfig, SignatureScheme};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};

use crate::error::OverlayError;

/// Accepts ephemeral self-signed peer certificates (matching `rippled`'s anonymous peer TLS,
/// where peer identity is authenticated at the XRPL/2.2 `Public-Key` + `Session-Signature` layer).
#[derive(Debug)]
struct AnonymousPeerCertVerifier;

impl ServerCertVerifier for AnonymousPeerCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn pq_crypto_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    // Prefer NIST FIPS 203 hybrid X25519MLKEM768 first, with seamless classical X25519 / P-256 fallback.
    provider.kx_groups = vec![
        aws_lc_rs::kx_group::X25519MLKEM768,
        aws_lc_rs::kx_group::X25519,
        aws_lc_rs::kx_group::SECP256R1,
    ];
    Arc::new(provider)
}

fn classical_only_provider() -> Arc<rustls::crypto::CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519, aws_lc_rs::kx_group::SECP256R1];
    Arc::new(provider)
}

/// Builds a hybrid PQ TLS 1.3 server acceptor (`X25519MLKEM768` preferred, classical fallback).
pub fn build_pq_server_acceptor() -> Result<TlsAcceptor, OverlayError> {
    let cert = rcgen::generate_simple_self_signed(vec!["challenger.xrpl.local".to_owned()])
        .map_err(|e| OverlayError::Tls(format!("rcgen self-signed cert failed: {e}")))?;
    let cert_der = cert.cert.der().clone();
    let key_der = PrivateKeyDer::try_from(cert.key_pair.serialize_der())
        .map_err(|e| OverlayError::Tls(format!("private key DER failed: {e}")))?;

    let cfg = ServerConfig::builder_with_provider(pq_crypto_provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| OverlayError::Tls(format!("rustls versions failed: {e}")))?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)
        .map_err(|e| OverlayError::Tls(format!("rustls server cert failed: {e}")))?;
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

/// Builds a hybrid PQ TLS 1.3 client connector (`X25519MLKEM768` preferred, classical fallback).
pub fn build_pq_client_connector() -> Result<TlsConnector, OverlayError> {
    build_client_connector_with_provider(pq_crypto_provider())
}

/// Builds a classical-only (`X25519` / `P-256`) client connector to test backwards compatibility.
pub fn build_classical_client_connector() -> Result<TlsConnector, OverlayError> {
    build_client_connector_with_provider(classical_only_provider())
}

fn build_client_connector_with_provider(
    provider: Arc<rustls::crypto::CryptoProvider>,
) -> Result<TlsConnector, OverlayError> {
    let cfg = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| OverlayError::Tls(format!("rustls client versions failed: {e}")))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AnonymousPeerCertVerifier))
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(cfg)))
}

/// Performs an outbound hybrid PQ TLS handshake and returns the stream + negotiated KX group.
pub async fn connect_pq_tls(
    connector: &TlsConnector,
    stream: TcpStream,
) -> Result<(tokio_rustls::client::TlsStream<TcpStream>, Option<NamedGroup>), OverlayError> {
    let server_name = ServerName::try_from("challenger.xrpl.local")
        .map_err(|e| OverlayError::Tls(format!("server name: {e}")))?;
    let tls = connector
        .connect(server_name, stream)
        .await
        .map_err(|e| OverlayError::Tls(format!("PQ TLS connect failed: {e}")))?;
    let kx = tls.get_ref().1.negotiated_key_exchange_group().map(|g| g.name());
    Ok((tls, kx))
}

/// Accepts an inbound hybrid PQ TLS handshake and returns the stream + negotiated KX group.
pub async fn accept_pq_tls(
    acceptor: &TlsAcceptor,
    stream: TcpStream,
) -> Result<(tokio_rustls::server::TlsStream<TcpStream>, Option<NamedGroup>), OverlayError> {
    let tls = acceptor
        .accept(stream)
        .await
        .map_err(|e| OverlayError::Tls(format!("PQ TLS accept failed: {e}")))?;
    let kx = tls.get_ref().1.negotiated_key_exchange_group().map(|g| g.name());
    Ok((tls, kx))
}
