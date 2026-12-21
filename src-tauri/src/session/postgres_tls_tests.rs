use super::*;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

/// The host name the server is saved under.
const SERVER: &str = "db.example.com";
/// How long a test server lives and a dial may take: room for a handshake on a busy machine, and an end to a test that would hang.
const LIMIT: Duration = Duration::from_secs(10);
/// The SSLRequest as libpq sends it: its length, 8, and its code.
const SSL_REQUEST_BYTES: [u8; 8] = [0, 0, 0, 8, 4, 210, 22, 47];
const OWN_CA_ADVICE: &str = " If this server uses its own CA, add its certificate under Advanced.";

type Authority = CertifiedIssuer<'static, KeyPair>;

fn subject(common_name: &str) -> DistinguishedName {
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, common_name);
    name
}

/// A certificate authority made for one test.
fn authority(common_name: &str) -> Authority {
    let mut params = CertificateParams::default();
    params.distinguished_name = subject(common_name);
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
}

/// A server certificate from `ca` made out to `names` (a DNS name, or an IP address as text), and its key.
fn server_cert(ca: &Authority, names: &[&str]) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    server_cert_with(ca, names, |_| {})
}

/// `server_cert` with its parameters changed by `change` before it is signed.
fn server_cert_with(ca: &Authority, names: &[&str], change: impl FnOnce(&mut CertificateParams)) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let mut params = CertificateParams::default();
    params.subject_alt_names = names
        .iter()
        .map(|name| match name.parse::<IpAddr>() {
            Ok(ip) => SanType::IpAddress(ip),
            Err(_) => SanType::DnsName((*name).try_into().unwrap()),
        })
        .collect();
    params.distinguished_name = subject("server");
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    change(&mut params);
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, ca).unwrap();
    (cert.der().clone(), PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())))
}

/// How the test server answers the SSLRequest.
enum Answer {
    /// It expects no SSLRequest: the first bytes are the client's own.
    NoRequest,
    /// It answers with these bytes in one write and then reads plain text.
    Plain(&'static [u8]),
    /// It answers `S` and then serves TLS with this certificate.
    Tls((CertificateDer<'static>, PrivateKeyDer<'static>)),
}

/// What the test server saw of the one connection it took.
#[derive(Debug)]
struct Seen {
    /// The first bytes it read after the answer (or at once, without an SSLRequest).
    ping: [u8; 4],
    /// The server name the client sent (SNI), if it sent one; always `None` without TLS.
    server_name: Option<String>,
}

/// A PostgreSQL server on 127.0.0.1 that takes one connection, reads the SSLRequest unless told it comes without one, answers as
/// `answer` says, and then reads four bytes, answers them with `pong` and reports what it saw. It lives at most `LIMIT`.
async fn serve(answer: Answer) -> (SocketAddr, oneshot::Receiver<io::Result<Seen>>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let (report, seen) = oneshot::channel();
    tokio::spawn(async move {
        let outcome = async {
            let (mut socket, _) = listener.accept().await?;
            let expects_request = !matches!(answer, Answer::NoRequest);
            if expects_request {
                let mut request = [0u8; 8];
                socket.read_exact(&mut request).await?;
                if request != SSL_REQUEST_BYTES {
                    return Err(io::Error::new(io::ErrorKind::InvalidData, format!("not an SSLRequest: {request:?}")));
                }
            }
            match answer {
                Answer::NoRequest => pong(&mut socket, None).await,
                Answer::Plain(bytes) => {
                    socket.write_all(bytes).await?;
                    socket.flush().await?;
                    pong(&mut socket, None).await
                }
                Answer::Tls((cert, key)) => {
                    socket.write_all(b"S").await?;
                    socket.flush().await?;
                    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
                        .with_safe_default_protocol_versions()
                        .unwrap()
                        .with_no_client_auth()
                        .with_single_cert(vec![cert], key)
                        .unwrap();
                    let mut stream = TlsAcceptor::from(Arc::new(config)).accept(socket).await?;
                    let server_name = stream.get_ref().1.server_name().map(str::to_string);
                    pong(&mut stream, server_name).await
                }
            }
        };
        let outcome = tokio::time::timeout(LIMIT, outcome).await.unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "the test server ran out of time")));
        let _ = report.send(outcome);
    });
    (address, seen)
}

/// Reads four bytes from `stream` and answers them with `pong`.
async fn pong(stream: &mut (impl AsyncRead + AsyncWrite + Unpin), server_name: Option<String>) -> io::Result<Seen> {
    let mut ping = [0u8; 4];
    stream.read_exact(&mut ping).await?;
    stream.write_all(b"pong").await?;
    stream.flush().await?;
    Ok(Seen { ping, server_name })
}

fn endpoint(addr: SocketAddr, server_name: &str) -> Endpoint {
    Endpoint { addrs: vec![addr], server_name: server_name.to_string(), private: true }
}

/// Dials `endpoint` within `LIMIT`.
async fn connect(endpoint: &Endpoint, tls: TlsMode, ca_pem: Option<&str>) -> io::Result<(BoxStream, TlsState)> {
    tokio::time::timeout(LIMIT, dial(endpoint, tls, ca_pem)).await.expect("the dial ends in time")
}

/// Sends `ping` and reads the answer.
async fn round_trip(stream: &mut BoxStream) -> [u8; 4] {
    stream.write_all(b"ping").await.expect("the stream is writable");
    stream.flush().await.expect("the stream is writable");
    let mut answer = [0u8; 4];
    tokio::time::timeout(LIMIT, stream.read_exact(&mut answer)).await.expect("the answer arrives in time").expect("the server answers");
    answer
}

/// What the server saw, once it is done.
async fn seen(report: oneshot::Receiver<io::Result<Seen>>) -> Seen {
    tokio::time::timeout(LIMIT, report).await.expect("the server reports in time").expect("the server reports").expect("the server took the connection")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn disable_is_plain() {
    let (address, report) = serve(Answer::NoRequest).await;
    let (mut stream, state) = connect(&endpoint(address, SERVER), TlsMode::Disable, None).await.expect("plain TCP opens");
    assert_eq!(state, TlsState::Plain);
    assert_eq!(&round_trip(&mut stream).await, b"pong");
    // The server's first bytes are the client's own, not an SSLRequest.
    assert_eq!(&seen(report).await.ping, b"ping");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prefer_falls_back_when_refused() {
    // The refusal and what the server sends next arrive in one write: only the one byte is the answer, and the rest stays in the stream.
    let (address, report) = serve(Answer::Plain(b"Nhello")).await;
    let (mut stream, state) = connect(&endpoint(address, SERVER), TlsMode::Prefer, None).await.expect("a refusal falls back to plain text");
    assert_eq!(state, TlsState::Plain);
    let mut rest = [0u8; 5];
    tokio::time::timeout(LIMIT, stream.read_exact(&mut rest)).await.expect("the rest arrives in time").expect("the rest is in the stream");
    assert_eq!(&rest, b"hello");
    assert_eq!(&round_trip(&mut stream).await, b"pong");
    assert_eq!(&seen(report).await.ping, b"ping");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prefer_encrypts_without_checking() {
    // An unknown CA, another name and expired: nothing about this certificate is checked.
    let stranger = authority("Another CA");
    let expired = server_cert_with(&stranger, &["other.example.com"], |params| {
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2021, 1, 1);
    });
    for tls in [TlsMode::Prefer, TlsMode::Require] {
        let (address, report) = serve(Answer::Tls((expired.0.clone(), expired.1.clone_key()))).await;
        let own_ca = authority("Own CA").pem();
        // A CA under Advanced does not make the mode check the certificate.
        let (mut stream, state) = connect(&endpoint(address, SERVER), tls, Some(&own_ca)).await.expect("the certificate is not checked");
        assert_eq!(state, TlsState::Unverified, "{tls:?}");
        assert_eq!(&round_trip(&mut stream).await, b"pong");
        assert_eq!(&seen(report).await.ping, b"ping");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn require_refuses_a_plain_server() {
    for tls in [TlsMode::Require, TlsMode::VerifyCa, TlsMode::VerifyFull] {
        let (address, _report) = serve(Answer::Plain(b"N")).await;
        let error = connect(&endpoint(address, SERVER), tls, None).await.err().expect("a server without TLS is refused");
        assert_eq!(error.to_string(), "The server does not offer TLS.", "{tls:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verify_ca_accepts_another_name() {
    let ca = authority("Own CA");
    let (address, report) = serve(Answer::Tls(server_cert(&ca, &["other.example.com"]))).await;
    let (mut stream, state) = connect(&endpoint(address, SERVER), TlsMode::VerifyCa, Some(&ca.pem())).await.expect("the name is not checked");
    assert_eq!(state, TlsState::Verified);
    assert_eq!(&round_trip(&mut stream).await, b"pong");
    assert_eq!(&seen(report).await.ping, b"ping");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verify_ca_refuses_an_unknown_ca() {
    let (ca, stranger) = (authority("Own CA"), authority("Another CA"));
    let (address, _report) = serve(Answer::Tls(server_cert(&stranger, &[SERVER]))).await;
    let error = connect(&endpoint(address, SERVER), TlsMode::VerifyCa, Some(&ca.pem())).await.err().expect("a certificate from another CA is refused");
    assert_eq!(error.to_string(), format!("The server's certificate is not signed by a trusted certificate authority.{OWN_CA_ADVICE}"));
    // Without a CA under Advanced the system's roots are trusted, and they hold no CA made for the test.
    let (address, _report) = serve(Answer::Tls(server_cert(&stranger, &[SERVER]))).await;
    let error = connect(&endpoint(address, SERVER), TlsMode::VerifyCa, None).await.err().expect("a certificate from a CA the system does not trust is refused");
    assert!(error.to_string().ends_with(OWN_CA_ADVICE), "{error}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_certificate_under_advanced_is_trusted() {
    let (first, second) = (authority("Own CA one"), authority("Own CA two"));
    let (address, report) = serve(Answer::Tls(server_cert(&second, &[SERVER]))).await;
    let bundle = format!("{}\n{}", first.pem(), second.pem());
    let (mut stream, state) = connect(&endpoint(address, SERVER), TlsMode::VerifyFull, Some(&bundle)).await.expect("the second CA is trusted too");
    assert_eq!(state, TlsState::Verified);
    assert_eq!(&round_trip(&mut stream).await, b"pong");
    assert_eq!(&seen(report).await.ping, b"ping");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verify_full_refuses_another_name() {
    let ca = authority("Own CA");
    let (address, _report) = serve(Answer::Tls(server_cert(&ca, &["other.example.com"]))).await;
    let error = connect(&endpoint(address, SERVER), TlsMode::VerifyFull, Some(&ca.pem())).await.err().expect("another name is refused");
    assert_eq!(error.to_string(), format!("The server's certificate is not made out to db.example.com.{OWN_CA_ADVICE}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verify_full_refuses_an_expired_certificate() {
    let ca = authority("Own CA");
    let expired = server_cert_with(&ca, &[SERVER], |params| {
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2021, 1, 1);
    });
    let (address, _report) = serve(Answer::Tls(expired)).await;
    let error = connect(&endpoint(address, SERVER), TlsMode::VerifyFull, Some(&ca.pem())).await.err().expect("an expired certificate is refused");
    assert_eq!(error.to_string(), format!("The server's certificate has expired.{OWN_CA_ADVICE}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verify_ca_refuses_an_expired_certificate() {
    // Made out to another name, which `VerifyCa` lets pass, and expired, which it must not.
    let ca = authority("Own CA");
    let expired = server_cert_with(&ca, &["other.example.com"], |params| {
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2021, 1, 1);
    });
    let (address, _report) = serve(Answer::Tls(expired)).await;
    let error = connect(&endpoint(address, SERVER), TlsMode::VerifyCa, Some(&ca.pem())).await.err().expect("an expired certificate is refused");
    assert_eq!(error.to_string(), format!("The server's certificate has expired.{OWN_CA_ADVICE}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prefer_does_not_fall_back_after_a_failed_handshake() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let (report, another) = oneshot::channel();
    tokio::spawn(async move {
        let mut first = match tokio::time::timeout(LIMIT, listener.accept()).await {
            Ok(Ok((socket, _))) => socket,
            _ => return,
        };
        let mut request = [0u8; 8];
        if first.read_exact(&mut request).await.is_ok() {
            // `S`, and then bytes that are no TLS handshake.
            let _ = first.write_all(b"Sgarbage").await;
            let _ = first.flush().await;
        }
        // Whether a second connection comes, as a fall back to clear text would open one.
        let second = tokio::time::timeout(Duration::from_millis(500), listener.accept()).await;
        let _ = report.send(matches!(second, Ok(Ok(_))));
        drop(first);
    });
    let error = connect(&endpoint(address, SERVER), TlsMode::Prefer, None).await.err().expect("a failed handshake is refused");
    assert!(error.to_string().starts_with("The TLS handshake with db.example.com failed"), "{error}");
    let another = tokio::time::timeout(LIMIT, another).await.expect("the server reports in time").expect("the server reports");
    assert!(!another, "only one connection is made");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_empty_ca_is_refused() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let error = connect(&endpoint(address, SERVER), TlsMode::VerifyCa, Some("")).await.err().expect("an empty CA is refused");
    assert_eq!(error.to_string(), "The CA certificate under Advanced could not be read.");
    assert!(tokio::time::timeout(Duration::from_millis(200), listener.accept()).await.is_err(), "no connection is made");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verify_full_refuses_a_name_it_cannot_parse() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    let ca = authority("Own CA");
    let error = connect(&endpoint(address, "db..example.com"), TlsMode::VerifyFull, Some(&ca.pem())).await.err().expect("the name is refused");
    assert_eq!(error.to_string(), "db..example.com is not a host name or address a certificate can be checked against.");
    assert!(tokio::time::timeout(Duration::from_millis(200), listener.accept()).await.is_err(), "no connection is made");
}

#[tokio::test]
async fn rds_stream_uses_the_remote_dns_name_and_never_downgrades() {
    let host = "web-1.abcdefghijkl.ap-northeast-1.rds.amazonaws.com";
    let ca = authority("RDS test CA");
    let remote = Endpoint { addrs: vec![], server_name: host.into(), private: true };
    for answer in [Answer::Tls(server_cert(&ca, &[SERVER])), Answer::Plain(b"N")] {
        let (address, _report) = serve(answer).await;
        let socket = TcpStream::connect(address).await.unwrap();
        assert!(negotiate_rds(Box::new(socket), &remote, &ca.pem()).await.is_err());
    }
    let (address, report) = serve(Answer::Tls(server_cert(&ca, &[host]))).await;
    let socket = TcpStream::connect(address).await.unwrap();
    let (mut stream, state) = negotiate_rds(Box::new(socket), &remote, &ca.pem()).await.unwrap();
    assert_eq!(state, TlsState::Verified);
    assert_eq!(&round_trip(&mut stream).await, b"pong");
    assert_eq!(&seen(report).await.ping, b"ping");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verify_full_accepts_the_name_through_a_forward() {
    let ca = authority("Own CA");
    // The address is the loopback end of a forward; the certificate is checked against the server's own name.
    let (address, report) = serve(Answer::Tls(server_cert(&ca, &[SERVER]))).await;
    assert_eq!(address.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
    let (mut stream, state) = connect(&endpoint(address, SERVER), TlsMode::VerifyFull, Some(&ca.pem())).await.expect("the certificate names the server");
    assert_eq!(state, TlsState::Verified);
    assert_eq!(&round_trip(&mut stream).await, b"pong");
    assert_eq!(&seen(report).await.ping, b"ping");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sni_carries_the_name() {
    let ca = authority("Own CA");
    let (address, report) = serve(Answer::Tls(server_cert(&ca, &[SERVER]))).await;
    let (mut stream, _) = connect(&endpoint(address, SERVER), TlsMode::VerifyFull, Some(&ca.pem())).await.expect("the certificate names the server");
    assert_eq!(&round_trip(&mut stream).await, b"pong");
    assert_eq!(seen(report).await.server_name.as_deref(), Some(SERVER));
    // An address is checked against the certificate's IP addresses and sent as no name.
    let (address, report) = serve(Answer::Tls(server_cert(&ca, &["127.0.0.1"]))).await;
    let (mut stream, state) = connect(&endpoint(address, "127.0.0.1"), TlsMode::VerifyFull, Some(&ca.pem())).await.expect("the certificate names the address");
    assert_eq!(state, TlsState::Verified);
    assert_eq!(&round_trip(&mut stream).await, b"pong");
    assert_eq!(seen(report).await.server_name, None);
    // An address the certificate does not name is refused.
    let (address, _report) = serve(Answer::Tls(server_cert(&ca, &[SERVER]))).await;
    let error = connect(&endpoint(address, "127.0.0.1"), TlsMode::VerifyFull, Some(&ca.pem())).await.err().expect("another address is refused");
    assert_eq!(error.to_string(), format!("The server's certificate is not made out to 127.0.0.1.{OWN_CA_ADVICE}"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn garbage_answer_is_refused() {
    // `E` begins the ErrorResponse a server that does not know the request answers it with.
    for (tls, answer) in [(TlsMode::Prefer, &b"E"[..]), (TlsMode::Require, b"E"), (TlsMode::VerifyFull, b"x")] {
        let (address, _report) = serve(Answer::Plain(answer)).await;
        let error = connect(&endpoint(address, SERVER), tls, None).await.err().expect("an answer that is neither S nor N is refused");
        assert_eq!(error.to_string(), "The server did not answer the TLS request.", "{tls:?}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_that_closes_without_answering_is_refused() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let accepted = tokio::time::timeout(LIMIT, listener.accept()).await;
        if let Ok(Ok((mut socket, _))) = accepted {
            let mut request = [0u8; 8];
            let _ = socket.read_exact(&mut request).await;
        }
    });
    let error = connect(&endpoint(address, SERVER), TlsMode::Prefer, None).await.err().expect("no answer is refused");
    assert_eq!(error.to_string(), "The server did not answer the TLS request.");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ca_that_cannot_be_read_is_refused() {
    let (address, _report) = serve(Answer::Tls(server_cert(&authority("Own CA"), &[SERVER]))).await;
    let unreadable = "-----BEGIN CERTIFICATE-----\nc2VydmVyLWNh\n-----END CERTIFICATE-----\n";
    let error = connect(&endpoint(address, SERVER), TlsMode::VerifyFull, Some(unreadable)).await.err().expect("the CA is refused");
    assert_eq!(error.to_string(), "The CA certificate under Advanced could not be read.");
}

#[test]
fn tls_state_serializes_in_snake_case() {
    let names = [TlsState::Verified, TlsState::Unverified, TlsState::Plain].map(|state| serde_json::to_string(&state).unwrap());
    assert_eq!(names, ["\"verified\"", "\"unverified\"", "\"plain\""]);
}

// ---- Several addresses ----

/// A loopback address nothing listens on.
async fn closed_address() -> SocketAddr {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    listener.local_addr().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_falls_through_to_the_address_that_answers() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listening = listener.local_addr().unwrap();
    let endpoint = Endpoint { addrs: vec![closed_address().await, listening], server_name: "localhost".into(), private: true };
    let socket = tokio::time::timeout(LIMIT, super::connect(&endpoint)).await.expect("the connection ends in time").expect("the second address answers");
    assert_eq!(socket.peer_addr().unwrap(), listening);
    let (_accepted, from) = tokio::time::timeout(LIMIT, listener.accept()).await.unwrap().unwrap();
    assert_eq!(from, socket.local_addr().unwrap());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_reports_the_last_failure_and_the_count() {
    let (first, last) = (closed_address().await, closed_address().await);
    let endpoint = Endpoint { addrs: vec![first, last], server_name: "localhost".into(), private: true };
    let error = tokio::time::timeout(LIMIT, super::connect(&endpoint)).await.unwrap().unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::ConnectionRefused);
    let sentence = error.to_string();
    assert!(sentence.starts_with("Could not connect to localhost: "), "{sentence}");
    assert!(sentence.ends_with(" (tried 2 addresses)."), "{sentence}");
    // One address says nothing of a count, as before.
    let one = Endpoint { addrs: vec![last], server_name: "localhost".into(), private: true };
    let sentence = super::connect(&one).await.unwrap_err().to_string();
    assert!(sentence.starts_with("Could not connect to localhost: ") && !sentence.contains("tried"), "{sentence}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_silent_address_is_given_up_after_its_limit() {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let listening = listener.local_addr().unwrap();
    // The first address never answers, as one that drops packets; the second listens.
    let silent: SocketAddr = "192.0.2.1:5432".parse().unwrap();
    let endpoint = Endpoint { addrs: vec![silent, listening], server_name: "db.example.com".into(), private: false };
    let attempt = move |addr: SocketAddr| async move {
        if addr == silent {
            std::future::pending::<()>().await;
        }
        TcpStream::connect(addr).await
    };
    let started = std::time::Instant::now();
    let socket = tokio::time::timeout(LIMIT, connect_with(&endpoint, Duration::from_millis(100), attempt)).await.expect("the silent address is given up").unwrap();
    assert_eq!(socket.peer_addr().unwrap(), listening);
    assert!(started.elapsed() >= Duration::from_millis(100));
    // A silent last address has no limit of its own: the caller's applies.
    let last_silent = Endpoint { addrs: vec![listening, silent], ..endpoint.clone() };
    drop(listener);
    let waited = tokio::time::timeout(Duration::from_millis(300), connect_with(&last_silent, Duration::from_millis(50), attempt)).await;
    assert!(waited.is_err(), "the last attempt waits for as long as the caller lets it");
}
