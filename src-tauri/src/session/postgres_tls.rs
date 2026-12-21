//! The connection to a saved PostgreSQL server: TCP to where its endpoint says, then TLS as the server's TLS mode asks for it.
//!
//! PostgreSQL's TLS begins in clear text: the client sends an SSLRequest, and the server answers it with one byte, `S` to start the TLS
//! handshake on the same socket or `N` to go on without it. The certificate is then checked as the mode says, against the CA certificates
//! the record holds or, without them, the system's root certificates, and against the host name the record holds, never the address TCP
//! went to, which can be the loopback end of a forward. The caller bounds how long all of this may take.

use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::WebPkiServerVerifier;
use rustls::crypto::{CryptoProvider, WebPkiSupportedAlgorithms};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{CertificateError, ClientConfig, DigitallySignedStruct, Error, RootCertStore, SignatureScheme};
use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use super::database_ports::BoxStream;
use super::database_reach::Endpoint;
use super::pgwire::SSL_REQUEST;
use crate::sync::databases::TlsMode;

const NO_TLS: &str = "The server does not offer TLS.";
const NO_ANSWER: &str = "The server did not answer the TLS request.";
const UNREADABLE_CA: &str = "The CA certificate under Advanced could not be read.";
/// How long an attempt to connect to one of several addresses may take before the next is tried, so that an address that drops packets
/// does not use up the caller's whole time. The last attempt has no limit of its own.
const ATTEMPT_WITHIN: Duration = Duration::from_secs(5);
/// What every sentence about a certificate that failed its check ends with.
const OWN_CA_ADVICE: &str = " If this server uses its own CA, add its certificate under Advanced.";

/// How a connection to a server turned out: encrypted with a certificate that was checked, encrypted without a check, or in clear text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(export, export_to = "../../src/bindings/"))]
pub enum TlsState {
    Verified,
    Unverified,
    Plain,
}

/// Opens TCP to one of `endpoint.addrs` (`connect`) and negotiates TLS on it as `tls` asks, with the certificate checked against `ca_pem`
/// alone when there is one, else against the system's root certificates, and named `endpoint.server_name`. The stream it returns is the
/// plain TCP connection or the TLS one, with nothing the server sent read from it but its answer to the SSLRequest. An error is a
/// sentence to show the person.
pub(crate) async fn dial(endpoint: &Endpoint, tls: TlsMode, ca_pem: Option<&str>) -> io::Result<(BoxStream, TlsState)> {
    // The configuration is built first, so that a CA that cannot be read refuses the connection before anything is sent.
    let encrypted = encryption(tls, ca_pem)?;
    // A name the handshake cannot use is refused before anything is sent, too.
    server_name(endpoint, tls, first_ip(endpoint))?;
    let socket = connect(endpoint).await?;
    let ip = socket.peer_addr().map_or_else(|_| first_ip(endpoint), |addr| addr.ip());
    negotiated(socket, endpoint, tls, encrypted, ip).await
}

/// Opens TCP to the first of `endpoint.addrs`, tried in order, that connects: the first step of `dial`. Each attempt but the last is
/// given up after `ATTEMPT_WITHIN`. When none connects, the error is the last attempt's, as a sentence to show the person that says how
/// many addresses were tried when there were several.
pub(crate) async fn connect(endpoint: &Endpoint) -> io::Result<TcpStream> {
    connect_with(endpoint, ATTEMPT_WITHIN, |addr| TcpStream::connect(addr)).await
}

/// `connect` with each attempt but the last given up after `within`, and each attempt made by `attempt`.
async fn connect_with<F, Fut>(endpoint: &Endpoint, within: Duration, attempt: F) -> io::Result<TcpStream>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: Future<Output = io::Result<TcpStream>>,
{
    let count = endpoint.addrs.len();
    let mut last = io::Error::new(io::ErrorKind::NotFound, "it has no address");
    for (index, addr) in endpoint.addrs.iter().enumerate() {
        let attempted = if index + 1 < count {
            tokio::time::timeout(within, attempt(*addr)).await.unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "the connection timed out")))
        } else {
            attempt(*addr).await
        };
        match attempted {
            Ok(socket) => {
                // Nagle is off: the PostgreSQL messages this carries are small, and each one waits for its answer. A socket that
                // refuses the option still carries them.
                let _ = socket.set_nodelay(true);
                return Ok(socket);
            }
            Err(error) => last = error,
        }
    }
    let tried = if count > 1 { format!(" (tried {count} addresses)") } else { String::new() };
    Err(io::Error::new(last.kind(), format!("Could not connect to {}: {last}{tried}.", endpoint.server_name)))
}

/// Negotiates TLS on `socket`, opened by `connect`, as `tls` asks: the rest of `dial`, with the configuration built here.
pub(crate) async fn negotiate(socket: TcpStream, endpoint: &Endpoint, tls: TlsMode, ca_pem: Option<&str>) -> io::Result<(BoxStream, TlsState)> {
    let encrypted = encryption(tls, ca_pem)?;
    let ip = socket.peer_addr().map_or_else(|_| first_ip(endpoint), |addr| addr.ip());
    negotiated(socket, endpoint, tls, encrypted, ip).await
}

/// The TLS configuration `tls` needs; none for `Disable`.
fn encryption(tls: TlsMode, ca_pem: Option<&str>) -> io::Result<Option<Arc<ClientConfig>>> {
    match tls {
        TlsMode::Disable => Ok(None),
        _ => Ok(Some(client_config(tls, ca_pem)?)),
    }
}

/// SSM provides a byte stream without a TCP peer address. Verify the RDS hostname.
pub(super) async fn negotiate_rds(stream: BoxStream, endpoint: &Endpoint, pem: &str) -> io::Result<(BoxStream, TlsState)> {
    let tls = TlsMode::VerifyFull;
    negotiated(stream, endpoint, tls, encryption(tls, Some(pem))?, first_ip(endpoint)).await
}

/// The SSLRequest and the handshake on `socket`, with the configuration built already. A server named by a name the handshake cannot
/// take is named by the address `socket` went to.
async fn negotiated(mut socket: impl super::database_ports::Duplex + 'static, endpoint: &Endpoint, tls: TlsMode, encrypted: Option<Arc<ClientConfig>>, peer_ip: IpAddr) -> io::Result<(BoxStream, TlsState)> {
    let Some(config) = encrypted else {
        return Ok((Box::new(socket), TlsState::Plain));
    };
    let name = server_name(endpoint, tls, peer_ip)?;
    let mut request = [0u8; 8];
    request[..4].copy_from_slice(&8u32.to_be_bytes());
    request[4..].copy_from_slice(&SSL_REQUEST.to_be_bytes());
    // The answer is read straight from the socket, one byte and no more: whatever the server sends after it is the TLS handshake, or
    // after `N` the server's first message, and stays in the socket for whoever reads next.
    let mut answer = [0u8; 1];
    let asked = async {
        socket.write_all(&request).await?;
        socket.read_exact(&mut answer).await
    };
    if asked.await.is_err() {
        return Err(io::Error::new(io::ErrorKind::InvalidData, NO_ANSWER));
    }
    match (answer[0], tls) {
        (b'N', TlsMode::Prefer) => return Ok((Box::new(socket), TlsState::Plain)),
        (b'N', _) => return Err(io::Error::new(io::ErrorKind::InvalidData, NO_TLS)),
        (b'S', _) => {}
        _ => return Err(io::Error::new(io::ErrorKind::InvalidData, NO_ANSWER)),
    }
    let stream = TlsConnector::from(config).connect(name, socket).await.map_err(|error| handshake_error(error, &endpoint.server_name))?;
    let state = if matches!(tls, TlsMode::VerifyCa | TlsMode::VerifyFull) { TlsState::Verified } else { TlsState::Unverified };
    Ok((Box::new(stream), state))
}

/// The TLS configuration for `tls` (not `Disable`), with the aws-lc-rs provider named: this build has both of rustls's providers, so
/// rustls cannot choose one by itself.
fn client_config(tls: TlsMode, ca_pem: Option<&str>) -> io::Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider)).with_safe_default_protocol_versions().map_err(|error| io::Error::other(format!("TLS is not available: {error}.")))?;
    let config = match tls {
        TlsMode::Disable | TlsMode::Prefer | TlsMode::Require => {
            builder.dangerous().with_custom_certificate_verifier(Arc::new(AnyCertificate::new(&provider))).with_no_client_auth()
        }
        TlsMode::VerifyCa => builder.dangerous().with_custom_certificate_verifier(Arc::new(AnyName { webpki: webpki(ca_pem, &provider)? })).with_no_client_auth(),
        TlsMode::VerifyFull => builder.with_webpki_verifier(webpki(ca_pem, &provider)?).with_no_client_auth(),
    };
    Ok(Arc::new(config))
}

/// The name the handshake names the server by: its host name, or its address when the record holds one, which rustls checks against the
/// certificate's IP addresses and sends no server name (SNI) for. A host name rustls cannot take is refused under `VerifyFull`, which
/// checks it; the other modes do not, and name the server by `ip`, the address TCP goes to, instead.
fn server_name(endpoint: &Endpoint, tls: TlsMode, ip: IpAddr) -> io::Result<ServerName<'static>> {
    let host = endpoint.server_name.as_str();
    // An IPv6 address may be written in brackets, as in a URL.
    let host = host.strip_prefix('[').and_then(|inner| inner.strip_suffix(']')).unwrap_or(host);
    match ServerName::try_from(host.to_string()) {
        Ok(name) => Ok(name),
        Err(_) if tls != TlsMode::VerifyFull => Ok(ServerName::IpAddress(ip.into())),
        Err(_) => Err(io::Error::new(io::ErrorKind::InvalidInput, format!("{} is not a host name or address a certificate can be checked against.", endpoint.server_name))),
    }
}

/// The first address of `endpoint`, which a name is checked with before TCP has gone anywhere.
fn first_ip(endpoint: &Endpoint) -> IpAddr {
    endpoint.addrs.first().map_or(IpAddr::from([127, 0, 0, 1]), SocketAddr::ip)
}

/// webpki's check of the chain, against `ca_pem` alone when there is one, else against the system's root certificates, and of the name.
fn webpki(ca_pem: Option<&str>, provider: &Arc<CryptoProvider>) -> io::Result<Arc<WebPkiServerVerifier>> {
    let roots = match ca_pem {
        Some(pem) => Arc::new(trust_anchors(pem)?),
        None => system_roots(),
    };
    if roots.is_empty() {
        return Err(io::Error::new(io::ErrorKind::NotFound, format!("This computer has no trusted root certificates.{OWN_CA_ADVICE}")));
    }
    WebPkiServerVerifier::builder_with_provider(roots, Arc::clone(provider))
        .build()
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, format!("The certificates the server is checked against could not be used: {error}.")))
}

/// Every certificate in the CA text under Advanced; one that cannot be read refuses the whole text.
fn trust_anchors(ca_pem: &str) -> io::Result<RootCertStore> {
    let unreadable = || io::Error::new(io::ErrorKind::InvalidInput, UNREADABLE_CA);
    let mut roots = RootCertStore::empty();
    for certificate in CertificateDer::pem_slice_iter(ca_pem.as_bytes()) {
        roots.add(certificate.map_err(|_| unreadable())?).map_err(|_| unreadable())?;
    }
    if roots.is_empty() {
        return Err(unreadable());
    }
    Ok(roots)
}

/// The system's root certificates, loaded once; the ones that cannot be read are left out.
fn system_roots() -> Arc<RootCertStore> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    Arc::clone(ROOTS.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        for certificate in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(certificate);
        }
        Arc::new(roots)
    }))
}

/// The sentence for a handshake that failed: why the certificate was refused, or what else went wrong.
fn handshake_error(error: io::Error, server_name: &str) -> io::Error {
    let why = match error.get_ref().and_then(|inner| inner.downcast_ref::<Error>()) {
        Some(Error::InvalidCertificate(certificate)) => {
            let why = match certificate {
                CertificateError::UnknownIssuer => "The server's certificate is not signed by a trusted certificate authority.".to_string(),
                CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => format!("The server's certificate is not made out to {server_name}."),
                CertificateError::Expired | CertificateError::ExpiredContext { .. } => "The server's certificate has expired.".to_string(),
                CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => "The server's certificate is not valid yet.".to_string(),
                CertificateError::Revoked => "The server's certificate has been revoked.".to_string(),
                other => format!("The server's certificate could not be verified ({other:?})."),
            };
            return io::Error::new(io::ErrorKind::InvalidData, format!("{why}{OWN_CA_ADVICE}"));
        }
        Some(tls) => tls.to_string(),
        None => error.to_string(),
    };
    io::Error::new(error.kind(), format!("The TLS handshake with {server_name} failed: {why}."))
}

/// The check `Prefer` and `Require` make, which is none: any certificate is accepted, from any issuer, made out to any name, expired or
/// not. The connection is encrypted against someone who only listens, but not protected against someone in the middle who answers in the
/// server's place. The handshake's signatures are still checked, so the server must hold the key of the certificate it shows.
#[derive(Debug)]
struct AnyCertificate {
    algorithms: WebPkiSupportedAlgorithms,
}

impl AnyCertificate {
    fn new(provider: &CryptoProvider) -> AnyCertificate {
        AnyCertificate { algorithms: provider.signature_verification_algorithms }
    }
}

impl ServerCertVerifier for AnyCertificate {
    fn verify_server_cert(&self, _: &CertificateDer<'_>, _: &[CertificateDer<'_>], _: &ServerName<'_>, _: &[u8], _: UnixTime) -> Result<ServerCertVerified, Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algorithms)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// The check `VerifyCa` makes: webpki's, with the one verdict that the certificate is not made out to the server's name overturned.
/// webpki checks the name only after the chain has verified, so a certificate refused for its name alone is one a trusted CA issued.
#[derive(Debug)]
struct AnyName {
    webpki: Arc<WebPkiServerVerifier>,
}

impl ServerCertVerifier for AnyName {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        match self.webpki.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now) {
            Err(Error::InvalidCertificate(CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. })) => Ok(ServerCertVerified::assertion()),
            verdict => verdict,
        }
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        self.webpki.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer<'_>, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, Error> {
        self.webpki.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.webpki.supported_verify_schemes()
    }
}

#[cfg(test)]
#[path = "postgres_tls_tests.rs"]
mod tests;
