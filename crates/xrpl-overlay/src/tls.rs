//! OpenSSL peer transport configured like `rippled`'s anonymous TLS context, the
//! ephemeral self-signed RSA certificate, and the session cookie derived from the
//! TLS Finished messages.
//!
//! Reference: `rippled` `src/libxrpl/basics/make_SSLContext.cpp` (context, cipher list,
//! certificate) and `src/xrpld/overlay/detail/Handshake.cpp` (`makeSharedValue`).

use core::fmt;
use core::str::FromStr;
use std::io;
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use openssl::asn1::Asn1Time;
use openssl::bn::{BigNum, MsbOption};
use openssl::dh::Dh;
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::ssl::{
    Ssl, SslContext, SslContextBuilder, SslMethod, SslOptions, SslRef, SslVerifyMode, SslVersion,
};
use openssl::x509::extension::{
    BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectKeyIdentifier,
};
use openssl::x509::X509;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_openssl::SslStream;
use xrpl_crypto::Hash256;

use crate::error::OverlayError;
use crate::handshake::make_shared_value_from_tls_finished;

/// `rippled`'s default TLS 1.2 cipher list (`make_SSLContext.cpp`, `kDefaultCipherList`).
///
/// TLS 1.3 cipher suites are not governed by this list; OpenSSL's defaults apply, as
/// they do in `rippled`.
pub const RIPPLED_DEFAULT_CIPHER_LIST: &str = "TLSv1.2:!CBC:!DSS:!PSK:!eNULL:!aNULL";

/// RSA modulus size of the ephemeral self-signed certificate (`gDefaultRsaKeyBits`).
pub const EPHEMERAL_RSA_KEY_BITS: u32 = 2048;

/// `rippled`'s default 2048-bit DH parameters for TLS 1.2 `DHE` suites
/// (`make_SSLContext.cpp`, `kDefaultDh`).
const RIPPLED_DEFAULT_DH_PEM: &[u8] = b"-----BEGIN DH PARAMETERS-----\n\
MIIBCAKCAQEApKSWfR7LKy0VoZ/SDCObCvJ5HKX2J93RJ+QN8kJwHh+uuA8G+t8Q\n\
MDRjL5HanlV/sKN9HXqBc7eqHmmbqYwIXKUt9MUZTLNheguddxVlc2IjdP5i9Ps8\n\
l7su8tnP0l1JvC6Rfv3epRsEAw/ZW/lC2IwkQPpOmvnENQhQ6TgrUzcGkv4Bn0X6\n\
pxrDSBpZ+45oehGCUAtcbY8b02vu8zPFoxqo6V/+MIszGzldlik5bVqrJpVF6E8C\n\
tRqHjj6KuDbPbjc+pRGvwx/BSO3SULxmYu9J1NOk090MU1CMt6IJY7TpEc9Xrac9\n\
9yqY3xXZID240RRcaJ25+U4lszFPqP+CEwIBAg==\n\
-----END DH PARAMETERS-----\n";

/// Buffer size used to read a Finished message, matching `hashLastMessage` in `Handshake.cpp`.
const FINISHED_BUF_LEN: usize = 1024;

/// Transport security mode for [`crate::OverlayManager`] peer connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
pub enum TransportMode {
    /// Plaintext TCP (`Upgrade: XRPL/2.2` over raw TCP). Preserves E2E harness compatibility.
    #[default]
    Plain,
    /// Mandatory TLS (1.2 or 1.3, like `rippled`); rejects plaintext peers and older TLS.
    Tls,
    /// Inbound auto-detect (`0x16 0x03` TLS ClientHello vs plain HTTP); outbound uses TLS.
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

/// Unified async byte stream for plain TCP and TLS peer connections.
pub enum PeerStream {
    /// Unencrypted TCP connection.
    Plain(TcpStream),
    /// OpenSSL TLS stream (either accepted on the listener or dialed outbound).
    Tls(Box<SslStream<TcpStream>>),
}

impl PeerStream {
    /// Returns `true` if this stream is protected by TLS.
    #[must_use]
    pub const fn is_tls(&self) -> bool {
        matches!(self, Self::Tls(_))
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
            Self::Tls(s) => Pin::new(&mut **s).poll_read(cx, buf),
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
            Self::Tls(s) => Pin::new(&mut **s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_flush(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Self::Tls(s) => Pin::new(&mut **s).poll_shutdown(cx),
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Self::Tls(s) => Pin::new(&mut **s).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Plain(s) => s.is_write_vectored(),
            Self::Tls(s) => s.is_write_vectored(),
        }
    }
}

/// Process-wide ephemeral RSA key and self-signed certificate.
///
/// `rippled` generates one anonymous key and certificate per process start
/// (`initAnonymous` keeps them in function-local statics); this mirrors that.
struct EphemeralIdentity {
    key: PKey<Private>,
    cert: X509,
}

static EPHEMERAL_IDENTITY: OnceLock<Result<EphemeralIdentity, String>> = OnceLock::new();

fn ephemeral_identity() -> Result<&'static EphemeralIdentity, OverlayError> {
    EPHEMERAL_IDENTITY
        .get_or_init(|| generate_ephemeral_identity().map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| OverlayError::Tls(format!("ephemeral certificate generation failed: {e}")))
}

/// Generates an RSA-2048 key and an X.509 v3 self-signed certificate shaped like
/// `rippled`'s `initAnonymous`: no subject or issuer name, `notBefore` rounded down to
/// midnight UTC at least 25 hours ago, valid for two years from now, random 128-bit serial,
/// SHA-256 signature, and the `basicConstraints` / `extendedKeyUsage` / `keyUsage` /
/// `subjectKeyIdentifier` extensions.
fn generate_ephemeral_identity() -> Result<EphemeralIdentity, ErrorStack> {
    let key = PKey::from_rsa(Rsa::generate(EPHEMERAL_RSA_KEY_BITS)?)?;

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    let backdated = now - 25 * 60 * 60;
    let not_before = backdated - backdated.rem_euclid(24 * 60 * 60);
    let not_after = now + 2 * 365 * 24 * 60 * 60;

    let mut builder = X509::builder()?;
    builder.set_version(2)?;
    builder.set_not_before(&*Asn1Time::from_unix(not_before)?)?;
    builder.set_not_after(&*Asn1Time::from_unix(not_after)?)?;

    let mut serial = BigNum::new()?;
    serial.rand(128, MsbOption::MAYBE_ZERO, false)?;
    builder.set_serial_number(&*serial.to_asn1_integer()?)?;

    builder.set_pubkey(&key)?;
    builder.append_extension(BasicConstraints::new().critical().build()?)?;
    builder.append_extension(
        ExtendedKeyUsage::new()
            .critical()
            .server_auth()
            .client_auth()
            .build()?,
    )?;
    builder.append_extension(KeyUsage::new().critical().digital_signature().build()?)?;
    let ski = SubjectKeyIdentifier::new().build(&builder.x509v3_context(None, None))?;
    builder.append_extension(ski)?;

    builder.sign(&key, MessageDigest::sha256())?;
    Ok(EphemeralIdentity {
        key,
        cert: builder.build(),
    })
}

/// Builds an OpenSSL context equivalent to `rippled`'s `makeSslContext("")`:
///
/// - `TLS_method()` with SSLv2, SSLv3, TLS 1.0 and TLS 1.1 disabled, so TLS 1.2 and
///   TLS 1.3 are negotiable;
/// - `SSL_OP_ALL`, `SSL_OP_SINGLE_DH_USE`, `SSL_OP_NO_COMPRESSION`, `SSL_OP_NO_RENEGOTIATION`;
/// - cipher list [`RIPPLED_DEFAULT_CIPHER_LIST`] and `rippled`'s default DH parameters;
/// - the ephemeral self-signed RSA-2048 certificate;
/// - `SSL_VERIFY_NONE`: the peer certificate is never checked. Peer identity is the
///   `Public-Key` + `Session-Signature` layer of the HTTP Upgrade handshake.
///
/// The same context serves inbound (accept) and outbound (connect) sessions, as in `rippled`.
fn rippled_compatible_context_builder(
    identity: &EphemeralIdentity,
) -> Result<SslContextBuilder, ErrorStack> {
    let mut builder = SslContextBuilder::new(SslMethod::tls())?;
    builder.set_options(
        SslOptions::ALL
            | SslOptions::NO_SSLV2
            | SslOptions::NO_SSLV3
            | SslOptions::NO_TLSV1
            | SslOptions::NO_TLSV1_1
            | SslOptions::SINGLE_DH_USE
            | SslOptions::NO_COMPRESSION
            | SslOptions::NO_RENEGOTIATION,
    );
    // Same floor as the option flags above, stated through the version API as well.
    builder.set_min_proto_version(Some(SslVersion::TLS1_2))?;
    builder.set_cipher_list(RIPPLED_DEFAULT_CIPHER_LIST)?;
    builder.set_tmp_dh(&*Dh::params_from_pem(RIPPLED_DEFAULT_DH_PEM)?)?;
    builder.set_certificate(&identity.cert)?;
    builder.set_private_key(&identity.key)?;
    builder.check_private_key()?;
    builder.set_verify(SslVerifyMode::NONE);
    Ok(builder)
}

/// TLS context shared by the acceptor and connector of one [`crate::OverlayManager`].
#[derive(Clone)]
pub(crate) struct TlsMaterial {
    pub(crate) context: SslContext,
}

impl fmt::Debug for TlsMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsMaterial").finish_non_exhaustive()
    }
}

impl TlsMaterial {
    /// Builds the `rippled`-compatible context around the process-wide ephemeral certificate.
    pub(crate) fn generate_ephemeral() -> Result<Self, OverlayError> {
        let builder = rippled_compatible_context_builder(ephemeral_identity()?)
            .map_err(|e| OverlayError::Tls(format!("TLS context setup failed: {e}")))?;
        Ok(Self {
            context: builder.build(),
        })
    }
}

/// Facts about a completed TLS session that the HTTP Upgrade handshake depends on.
#[derive(Debug, Clone)]
pub(crate) struct TlsSession {
    /// Session cookie derived from the local and peer Finished messages.
    pub(crate) cookie: Hash256,
    /// Negotiated protocol version as reported by OpenSSL (`TLSv1.2` or `TLSv1.3`).
    pub(crate) version: &'static str,
}

impl TlsSession {
    fn from_ssl(ssl: &SslRef) -> Result<Self, OverlayError> {
        let version = ssl.version_str();
        if version != "TLSv1.2" && version != "TLSv1.3" {
            return Err(OverlayError::Tls(format!(
                "negotiated {version}, but TLS 1.2 is the minimum"
            )));
        }
        let cookie = tls_finished_session_cookie(ssl)?;
        tracing::debug!(
            version,
            cipher = ssl.current_cipher().map_or("?", |c| c.name()),
            "TLS session established; session cookie derived from Finished messages"
        );
        Ok(Self { cookie, version })
    }
}

/// Derives the 32-byte XRPL session cookie from a completed OpenSSL session the way
/// `rippled`'s `makeSharedValue` does: SHA-512 of `SSL_get_finished`, SHA-512 of
/// `SSL_get_peer_finished`, XOR, reject all-zero, then `sha512Half`.
///
/// Both ends of one TLS session compute the same value, and a party that terminates
/// two separate TLS sessions (a proxy) cannot make them agree.
pub fn tls_finished_session_cookie(ssl: &SslRef) -> Result<Hash256, OverlayError> {
    let mut local = [0u8; FINISHED_BUF_LEN];
    let mut peer = [0u8; FINISHED_BUF_LEN];
    // Both calls return the full message length even when the buffer is shorter.
    let local_len = ssl.finished(&mut local).min(FINISHED_BUF_LEN);
    let peer_len = ssl.peer_finished(&mut peer).min(FINISHED_BUF_LEN);
    make_shared_value_from_tls_finished(&local[..local_len], &peer[..peer_len])
        .map_err(|e| OverlayError::Tls(format!("session cookie derivation failed: {e}")))
}

fn new_ssl_stream(
    context: &SslContext,
    stream: TcpStream,
) -> Result<SslStream<TcpStream>, OverlayError> {
    let ssl = Ssl::new(context)
        .map_err(|e| OverlayError::Tls(format!("TLS session setup failed: {e}")))?;
    SslStream::new(ssl, stream)
        .map_err(|e| OverlayError::Tls(format!("TLS stream setup failed: {e}")))
}

/// Accepts an inbound TLS connection and derives its Finished-message session cookie.
pub(crate) async fn accept_tls(
    context: &SslContext,
    stream: TcpStream,
) -> Result<(PeerStream, TlsSession), OverlayError> {
    let mut tls_stream = new_ssl_stream(context, stream)?;
    Pin::new(&mut tls_stream)
        .accept()
        .await
        .map_err(|e| OverlayError::Tls(format!("TLS accept failed: {e}")))?;
    let session = TlsSession::from_ssl(tls_stream.ssl())?;
    Ok((PeerStream::Tls(Box::new(tls_stream)), session))
}

/// Initiates an outbound TLS connection and derives its Finished-message session cookie.
///
/// No server name is sent and no certificate is verified, matching `rippled`'s
/// `ConnectAttempt` (`verify_none`).
pub(crate) async fn connect_tls(
    context: &SslContext,
    stream: TcpStream,
) -> Result<(PeerStream, TlsSession), OverlayError> {
    let mut tls_stream = new_ssl_stream(context, stream)?;
    Pin::new(&mut tls_stream)
        .connect()
        .await
        .map_err(|e| OverlayError::Tls(format!("TLS connect failed: {e}")))?;
    let session = TlsSession::from_ssl(tls_stream.ssl())?;
    Ok((PeerStream::Tls(Box::new(tls_stream)), session))
}

/// Returns `true` if `prefix` begins with a TLS handshake record header (`0x16 0x03`).
#[must_use]
pub(crate) fn looks_like_tls_client_hello(prefix: &[u8]) -> bool {
    !prefix.is_empty() && prefix[0] == 0x16 && (prefix.len() == 1 || prefix[1] == 0x03)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[test]
    fn ephemeral_certificate_matches_rippled_shape() {
        let identity = ephemeral_identity().unwrap();
        let rsa = identity.key.rsa().expect("ephemeral key must be RSA");
        assert_eq!(rsa.size() * 8, EPHEMERAL_RSA_KEY_BITS);
        assert_eq!(rsa.e().to_dec_str().unwrap().to_string(), "65537");

        let cert = &identity.cert;
        // X.509 v3 is encoded as version value 2.
        assert_eq!(cert.version(), 2);
        assert!(cert.verify(&identity.key).unwrap(), "must be self-signed");
        assert_eq!(cert.subject_name().entries().count(), 0);
        assert_eq!(cert.issuer_name().entries().count(), 0);
        assert_eq!(
            cert.signature_algorithm().object().nid(),
            openssl::nid::Nid::SHA256WITHRSAENCRYPTION
        );
        assert!(cert.subject_key_id().is_some());

        // notBefore is in the past by at least 25 hours and lands on midnight UTC.
        let now = Asn1Time::days_from_now(0).unwrap();
        let since = cert.not_before().diff(&now).unwrap();
        assert!(since.days >= 1, "notBefore must be backdated: {since:?}");
        let text = cert.not_before().to_string();
        assert!(text.contains("00:00:00"), "notBefore `{text}` not midnight");
        // notAfter is two years out.
        let until = now.diff(cert.not_after()).unwrap();
        assert!((729..=731).contains(&until.days), "notAfter: {until:?}");

        // One identity per process, as in rippled.
        assert!(std::ptr::eq(identity, ephemeral_identity().unwrap()));
    }

    #[test]
    fn context_options_match_rippled() {
        let builder = rippled_compatible_context_builder(ephemeral_identity().unwrap()).unwrap();
        let options = builder.options();
        for (name, flag) in [
            ("SSL_OP_NO_SSLv3", SslOptions::NO_SSLV3),
            ("SSL_OP_NO_TLSv1", SslOptions::NO_TLSV1),
            ("SSL_OP_NO_TLSv1_1", SslOptions::NO_TLSV1_1),
            ("SSL_OP_NO_COMPRESSION", SslOptions::NO_COMPRESSION),
            ("SSL_OP_NO_RENEGOTIATION", SslOptions::NO_RENEGOTIATION),
        ] {
            assert!(options.contains(flag), "{name} must be set");
        }
        assert!(!options.contains(SslOptions::NO_TLSV1_2));
        assert!(!options.contains(SslOptions::NO_TLSV1_3));
        assert_eq!(builder.build().verify_mode(), SslVerifyMode::NONE);
    }

    /// Dials the rippled-compatible acceptor with a TLS 1.2-only client offering one suite.
    async fn tls12_client_with_cipher(cipher: &str) -> Result<&'static str, String> {
        let material = TlsMaterial::generate_ephemeral().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            accept_tls(&material.context, tcp).await.map(|(_, s)| s)
        });

        let mut client = SslContextBuilder::new(SslMethod::tls()).unwrap();
        client.set_verify(SslVerifyMode::NONE);
        client
            .set_min_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        client
            .set_max_proto_version(Some(SslVersion::TLS1_2))
            .unwrap();
        client.set_cipher_list(cipher).unwrap();
        let tcp = TcpStream::connect(addr).await.unwrap();
        let mut stream = new_ssl_stream(&client.build(), tcp).unwrap();
        let connected = Pin::new(&mut stream).connect().await;
        let accepted = server.await.unwrap();
        match (connected, accepted) {
            (Ok(()), Ok(session)) => {
                assert_eq!(
                    tls_finished_session_cookie(stream.ssl()).unwrap(),
                    session.cookie
                );
                Ok(stream.ssl().current_cipher().unwrap().name())
            }
            (c, a) => Err(format!("client={c:?} server={:?}", a.map(|s| s.version))),
        }
    }

    #[tokio::test]
    async fn tls12_cipher_list_accepts_aead_and_rejects_cbc() {
        // TLS 1.2 is rippled's floor, so an AEAD TLS 1.2 client must get through, and the
        // 12-byte TLS 1.2 Finished messages must yield matching cookies on both ends.
        for aead in [
            "ECDHE-RSA-AES256-GCM-SHA384",
            "ECDHE-RSA-CHACHA20-POLY1305",
            "DHE-RSA-AES256-GCM-SHA384",
        ] {
            assert_eq!(tls12_client_with_cipher(aead).await.as_deref(), Ok(aead));
        }
        // `!CBC` in rippled's list: a client that only offers CBC suites finds no overlap.
        for cbc in [
            "ECDHE-RSA-AES256-SHA384",
            "ECDHE-RSA-AES128-SHA",
            "AES256-SHA256",
        ] {
            let res = tls12_client_with_cipher(cbc).await;
            assert!(res.is_err(), "CBC suite {cbc} must be refused, got {res:?}");
        }
    }

    #[tokio::test]
    async fn accept_and_connect_derive_the_same_finished_cookie() {
        let material = TlsMaterial::generate_ephemeral().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server_ctx = material.context.clone();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            accept_tls(&server_ctx, tcp).await.unwrap()
        });
        let tcp = TcpStream::connect(addr).await.unwrap();
        let (client_stream, client_session) = connect_tls(&material.context, tcp).await.unwrap();
        let (server_stream, server_session) = server.await.unwrap();

        assert!(client_stream.is_tls() && server_stream.is_tls());
        assert_eq!(client_session.version, "TLSv1.3");
        assert_eq!(server_session.version, "TLSv1.3");
        assert_eq!(client_session.cookie, server_session.cookie);

        // The cookie is exactly rippled's makeSharedValue over the two Finished messages.
        let PeerStream::Tls(client_tls) = &client_stream else {
            unreachable!()
        };
        let mut local = [0u8; FINISHED_BUF_LEN];
        let mut peer = [0u8; FINISHED_BUF_LEN];
        let local_len = client_tls.ssl().finished(&mut local);
        let peer_len = client_tls.ssl().peer_finished(&mut peer);
        assert!(local_len >= 12 && peer_len >= 12);
        assert_ne!(local[..local_len], peer[..peer_len]);
        assert_eq!(
            make_shared_value_from_tls_finished(&local[..local_len], &peer[..peer_len]).unwrap(),
            client_session.cookie
        );
    }

    #[tokio::test]
    async fn every_session_gets_a_fresh_cookie() {
        let material = TlsMaterial::generate_ephemeral().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_ctx = material.context.clone();
        let server = tokio::spawn(async move {
            let mut cookies = Vec::new();
            for _ in 0..2 {
                let (tcp, _) = listener.accept().await.unwrap();
                cookies.push(accept_tls(&server_ctx, tcp).await.unwrap().1.cookie);
            }
            cookies
        });
        let mut client_cookies = Vec::new();
        for _ in 0..2 {
            let tcp = TcpStream::connect(addr).await.unwrap();
            client_cookies.push(connect_tls(&material.context, tcp).await.unwrap().1.cookie);
        }
        let server_cookies = server.await.unwrap();
        assert_eq!(client_cookies, server_cookies);
        assert_ne!(client_cookies[0], client_cookies[1]);
    }
}
