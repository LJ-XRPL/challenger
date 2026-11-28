//! TLS 1.3 transport wrapper, ephemeral self-signed certificate generation,
//! non-validating `verify_none` peer certificate verifier, and RFC 8446
//! session cookie exporter binding (`CARD-12`).

use core::fmt;
use core::str::FromStr;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{verify_tls13_signature, CryptoProvider};
use rustls::{
    ClientConfig, ConnectionCommon, DigitallySignedStruct, Error as RustlsError, PeerIncompatible,
    ProtocolVersion, ServerConfig, SignatureScheme,
};
use rustls_pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::{TlsAcceptor, TlsConnector};
use xrpl_crypto::Hash256;

use crate::error::OverlayError;

/// RFC 8446 / RFC 5705 exporter label used to bind `Session-Signature` to the TLS 1.3 session.
pub const TLS_EXPORTER_LABEL: &[u8] = b"EXPORTER-XRPL-SESSION-COOKIE";

/// Transport security mode for [`crate::OverlayManager`] peer connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum TransportMode {
    /// Plaintext TCP (`Upgrade: XRPL/2.2` over raw TCP). Preserves E2E harness compatibility.
    #[default]
    Plain,
    /// Mandatory TLS 1.3 transport (rejects plaintext peers and TLS versions below 1.3).
    Tls,
    /// Inbound auto-detect (`0x16 0x03` TLS ClientHello vs plain HTTP); outbound uses TLS 1.3.
    Auto,
}

impl fmt::Display for TransportMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain => f.write_str("plain"),
            Self::Tls => f.write_str("tls"),
            Self::Auto => f.write_str("auto"),
        }
    }
}

impl FromStr for TransportMode {
    type Err = OverlayError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "plain" | "0" | "false" | "no" | "off" => Ok(Self::Plain),
            "tls" | "1" | "true" | "yes" | "on" | "required" => Ok(Self::Tls),
            "auto" | "autodetect" | "auto_detect" | "opportunistic" => Ok(Self::Auto),
            other => Err(OverlayError::Tls(format!(
                "invalid transport mode `{other}` (expected plain, tls, or auto)"
            ))),
        }
    }
}

/// Unified async byte stream for plain TCP and TLS 1.3 peer connections.
pub enum PeerStream {
    /// Unencrypted TCP connection.
    Plain(TcpStream),
    /// Server-side accepted TLS 1.3 stream.
    TlsServer(Box<tokio_rustls::server::TlsStream<TcpStream>>),
    /// Client-side connected TLS 1.3 stream.
    TlsClient(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl PeerStream {
    /// Returns `true` if this stream is protected by TLS 1.3.
    #[must_use]
    pub const fn is_tls(&self) -> bool {
        matches!(self, Self::TlsServer(_) | Self::TlsClient(_))
    }
}

impl AsyncRead for PeerStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Self::TlsServer(s) => Pin::new(&mut **s).poll_read(cx, buf),
            Self::TlsClient(s) => Pin::new(&mut **s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for PeerStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Self::TlsServer(s) => Pin::new(&mut **s).poll_write(cx, buf),
            Self::TlsClient(s) => Pin::new(&mut **s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::TlsServer(s) => Pin::new(&mut **s).poll_flush(cx),
            Self::TlsClient(s) => Pin::new(&mut **s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::TlsServer(s) => Pin::new(&mut **s).poll_shutdown(cx),
            Self::TlsClient(s) => Pin::new(&mut **s).poll_shutdown(cx),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Self::TlsServer(s) => Pin::new(&mut **s).poll_write_vectored(cx, bufs),
            Self::TlsClient(s) => Pin::new(&mut **s).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Plain(s) => s.is_write_vectored(),
            Self::TlsServer(s) => s.is_write_vectored(),
            Self::TlsClient(s) => s.is_write_vectored(),
        }
    }
}

/// Ephemeral TLS 1.3 server acceptor and client connector material for an [`crate::OverlayManager`].
#[derive(Clone)]
pub(crate) struct TlsMaterial {
    pub(crate) acceptor: TlsAcceptor,
    pub(crate) connector: TlsConnector,
}

impl fmt::Debug for TlsMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsMaterial").finish_non_exhaustive()
    }
}

impl TlsMaterial {
    /// Generates an ephemeral self-signed X.509 certificate (`rcgen`) and builds
    /// TLS 1.3-only `ring`-backed server and client configurations.
    pub(crate) fn generate_ephemeral() -> Result<Self, OverlayError> {
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let certified = rcgen::generate_simple_self_signed(vec!["xrpl.local".to_owned()])
            .map_err(|e| OverlayError::Tls(format!("ephemeral cert generation failed: {e}")))?;
        let cert_der: CertificateDer<'static> = certified.cert.der().clone();
        let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            certified.signing_key.serialize_der(),
        ));

        let server_cfg = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| OverlayError::Tls(format!("TLS 1.3 server version config failed: {e}")))?
            .with_no_client_auth()
            .with_single_cert(vec![cert_der], key_der)
            .map_err(|e| OverlayError::Tls(format!("TLS server cert config failed: {e}")))?;

        let client_cfg = ClientConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| OverlayError::Tls(format!("TLS 1.3 client version config failed: {e}")))?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerify::new(provider)))
            .with_no_client_auth();

        Ok(Self {
            acceptor: TlsAcceptor::from(Arc::new(server_cfg)),
            connector: TlsConnector::from(Arc::new(client_cfg)),
        })
    }
}

/// Non-validating peer certificate verifier matching `rippled`'s `verify_none` model.
///
/// Any server X.509 certificate is accepted without CA or hostname verification, while
/// TLS 1.3 `CertificateVerify` handshake signatures are still strictly verified and
/// TLS 1.2 is rejected. Peer identity is authenticated at the XRPL HTTP Upgrade layer
/// via `Public-Key` (`n9...`) and `Session-Signature` over [`export_tls_session_cookie`].
#[derive(Debug)]
struct NoCertVerify {
    provider: Arc<CryptoProvider>,
}

impl NoCertVerify {
    fn new(provider: Arc<CryptoProvider>) -> Self {
        Self { provider }
    }
}

impl ServerCertVerifier for NoCertVerify {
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
            PeerIncompatible::Tls12NotOffered,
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
            &self.provider.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.provider
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Derives the 32-byte XRPL session cookie from a completed TLS 1.3 connection using
/// RFC 8446 / RFC 5705 `export_keying_material`.
pub fn export_tls_session_cookie<Data>(
    conn: &ConnectionCommon<Data>,
) -> Result<Hash256, OverlayError> {
    if conn.protocol_version() != Some(ProtocolVersion::TLSv1_3) {
        return Err(OverlayError::Tls(format!(
            "expected TLS 1.3 session, got {:?}",
            conn.protocol_version()
        )));
    }
    let out = conn
        .export_keying_material([0u8; 32], TLS_EXPORTER_LABEL, None)
        .map_err(|e| OverlayError::Tls(format!("TLS exporter failed: {e}")))?;
    if out == [0u8; 32] {
        return Err(OverlayError::Tls(
            "TLS exporter produced all-zero session cookie".to_owned(),
        ));
    }
    Ok(Hash256(out))
}

/// Accepts an inbound TLS 1.3 connection and derives its exported session cookie.
pub(crate) async fn accept_tls(
    acceptor: &TlsAcceptor,
    stream: TcpStream,
) -> Result<(PeerStream, Hash256), OverlayError> {
    let tls_stream = acceptor
        .accept(stream)
        .await
        .map_err(|e| OverlayError::Tls(format!("TLS accept failed: {e}")))?;
    let cookie = export_tls_session_cookie(tls_stream.get_ref().1)?;
    Ok((PeerStream::TlsServer(Box::new(tls_stream)), cookie))
}

/// Initiates an outbound TLS 1.3 connection to `addr` and derives its exported session cookie.
pub(crate) async fn connect_tls(
    connector: &TlsConnector,
    addr: SocketAddr,
    stream: TcpStream,
) -> Result<(PeerStream, Hash256), OverlayError> {
    let server_name = ServerName::from(addr.ip());
    let tls_stream = connector
        .connect(server_name, stream)
        .await
        .map_err(|e| OverlayError::Tls(format!("TLS connect failed: {e}")))?;
    let cookie = export_tls_session_cookie(tls_stream.get_ref().1)?;
    Ok((PeerStream::TlsClient(Box::new(tls_stream)), cookie))
}

/// Returns `true` if `prefix` begins with a TLS handshake record header (`0x16 0x03`).
#[must_use]
pub(crate) fn looks_like_tls_client_hello(prefix: &[u8]) -> bool {
    !prefix.is_empty() && prefix[0] == 0x16 && (prefix.len() == 1 || prefix[1] == 0x03)
}
