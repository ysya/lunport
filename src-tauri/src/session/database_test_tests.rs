//! The connection test tried against fake PostgreSQL servers on loopback ports (in clear text and over real TLS), scripted sessions to
//! the library's hosts, a scripted person and a keychain of the test's own that counts its writes.

use super::*;
use crate::error::AppError;
use crate::session::database_secrets::{KeychainLogins, OwnedKeychainLogins, SavedLogin, SavedLogins};
use crate::sync::env::Keychain;
use crate::session::database_upstream::tests::{library, soon, FakeLink};
use crate::session::pg_fake::{data_row, fatal_response, frame, row_description};
use crate::session::postgres_upstream::CLEAR_TEXT_REFUSED;
use crate::session::testing::FakeOwner;
use crate::sync::databases::tests::{mysql, postgres, ROUTE_HOST};
use crate::sync::databases::{DatabaseNetwork, TlsMode};
use crate::sync::testkit::MemKeychain;
use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair, KeyUsagePurpose, SanType};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const ID: &str = "00000000000000d1";
const PASSWORD: &str = "s3cr3t-Pw";
/// How long a fake server waits for the client, and a test for its answer, at most, so that a failing test ends.
const WITHIN: Duration = Duration::from_secs(10);
/// The code of `AuthenticationCleartextPassword`.
const CLEAR_TEXT_PASSWORD: u32 = 3;

// ---- A fake server ----

/// How the fake server answers the SSLRequest.
enum Tls {
    /// It expects none: the client's first bytes are its startup message.
    Off,
    /// It answers `N`, refusing TLS.
    Refused,
    /// It answers `S` and serves TLS with this certificate.
    Offered((CertificateDer<'static>, PrivateKeyDer<'static>)),
}

/// What the fake server does once the startup message came.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Then {
    /// It signs the client in (after asking for the password in clear text, with `ask`) and answers `SHOW server_version` with 16.4.
    Accept { ask: bool },
    /// It asks for the password in clear text and refuses it as wrong.
    WrongPassword,
    /// It answers nothing and waits for the client to go away.
    Silent,
}

/// What the fake server saw of its one connection.
#[derive(Debug, Default)]
struct Seen {
    startup: String,
    /// The password the client sent, if it sent one.
    password: Option<String>,
    queries: Vec<String>,
    /// Whether the client said goodbye (Terminate) before it closed.
    terminated: bool,
    /// Whether the client closed the connection.
    closed: bool,
}

/// A PostgreSQL server on 127.0.0.1 that takes one connection, answers its SSLRequest as `tls` says and then does as `then` says. It
/// reports what it saw once the client is gone, within `WITHIN`.
async fn serve(tls: Tls, then: Then) -> (u16, tokio::task::JoinHandle<Seen>) {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let talk = async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            if !matches!(tls, Tls::Off) {
                let mut request = [0u8; 8];
                socket.read_exact(&mut request).await.unwrap();
                assert_eq!(request, [0, 0, 0, 8, 4, 210, 22, 47], "an SSLRequest");
            }
            match tls {
                Tls::Off => speak(&mut socket, then).await,
                Tls::Refused => {
                    socket.write_all(b"N").await.unwrap();
                    speak(&mut socket, then).await
                }
                Tls::Offered((cert, key)) => {
                    socket.write_all(b"S").await.unwrap();
                    let config = rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
                        .with_safe_default_protocol_versions()
                        .unwrap()
                        .with_no_client_auth()
                        .with_single_cert(vec![cert], key)
                        .unwrap();
                    let mut stream = TlsAcceptor::from(Arc::new(config)).accept(socket).await.unwrap();
                    speak(&mut stream, then).await
                }
            }
        };
        tokio::time::timeout(WITHIN, talk).await.expect("the fake server is done in time")
    });
    (port, server)
}

/// Reads one typed message from the client; `None` once it closed the connection.
async fn read_message<S: AsyncRead + Unpin>(stream: &mut S) -> Option<(u8, Vec<u8>)> {
    let mut head = [0u8; 5];
    stream.read_exact(&mut head).await.ok()?;
    let mut body = vec![0; u32::from_be_bytes(head[1..5].try_into().unwrap()) as usize - 4];
    stream.read_exact(&mut body).await.ok()?;
    Some((head[0], body))
}

/// Text without the NUL that ends it.
fn text(body: &[u8]) -> String {
    String::from_utf8_lossy(body.strip_suffix(&[0]).unwrap_or(body)).into_owned()
}

async fn speak<S: AsyncRead + AsyncWrite + Unpin>(stream: &mut S, then: Then) -> Seen {
    let mut seen = Seen::default();
    let mut length = [0u8; 4];
    if stream.read_exact(&mut length).await.is_err() {
        seen.closed = true;
        return seen;
    }
    let mut startup = vec![0; u32::from_be_bytes(length) as usize - 4];
    stream.read_exact(&mut startup).await.unwrap();
    seen.startup = String::from_utf8_lossy(&startup).into_owned();
    let asks = matches!(then, Then::Accept { ask: true } | Then::WrongPassword);
    if asks {
        stream.write_all(&frame(b'R', &CLEAR_TEXT_PASSWORD.to_be_bytes())).await.unwrap();
        match read_message(stream).await {
            Some((b'p', body)) => seen.password = Some(text(&body)),
            Some(_) => {}
            None => {
                seen.closed = true;
                return seen;
            }
        }
    }
    match then {
        Then::WrongPassword => {
            stream.write_all(&frame(b'E', &fatal_response("28P01", "password authentication failed for user \"app\""))).await.unwrap();
        }
        Then::Accept { .. } => {
            stream.write_all(&frame(b'R', &0u32.to_be_bytes())).await.unwrap();
            stream.write_all(&frame(b'S', b"server_version\x0016.4\x00")).await.unwrap();
            let mut key_data = 7u32.to_be_bytes().to_vec();
            key_data.extend_from_slice(&11u32.to_be_bytes());
            stream.write_all(&frame(b'K', &key_data)).await.unwrap();
            stream.write_all(&frame(b'Z', b"I")).await.unwrap();
        }
        Then::Silent => {}
    }
    loop {
        match read_message(stream).await {
            Some((b'Q', body)) => {
                seen.queries.push(text(&body));
                stream.write_all(&frame(b'T', &row_description(&[("server_version", 25)]))).await.unwrap();
                stream.write_all(&frame(b'D', &data_row(&[Some("16.4")]))).await.unwrap();
                stream.write_all(&frame(b'C', b"SHOW\0")).await.unwrap();
                stream.write_all(&frame(b'Z', b"I")).await.unwrap();
            }
            Some((b'X', _)) => seen.terminated = true,
            Some(_) => {}
            None => {
                seen.closed = true;
                return seen;
            }
        }
    }
}

/// What the fake server saw, once the client is gone.
async fn seen(server: tokio::task::JoinHandle<Seen>) -> Seen {
    tokio::time::timeout(WITHIN, server).await.expect("the fake server reports in time").expect("the fake server ran")
}

// ---- Certificates ----

type Authority = CertifiedIssuer<'static, KeyPair>;

fn subject(common_name: &str) -> DistinguishedName {
    let mut name = DistinguishedName::new();
    name.push(DnType::CommonName, common_name);
    name
}

fn authority() -> Authority {
    let mut params = CertificateParams::default();
    params.distinguished_name = subject("Own CA");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
}

/// A server certificate from `ca` made out to 127.0.0.1, and its key.
fn server_cert(ca: &Authority) -> (CertificateDer<'static>, PrivateKeyDer<'static>) {
    let mut params = CertificateParams::default();
    params.subject_alt_names = vec![SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST))];
    params.distinguished_name = subject("server");
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let key = KeyPair::generate().unwrap();
    let cert = params.signed_by(&key, ca).unwrap();
    (cert.der().clone(), PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())))
}

// ---- The tester ----

/// A keychain of the test's own that counts its writes and deletes.
#[derive(Default)]
struct Keys {
    inner: MemKeychain,
    changes: Mutex<usize>,
}

impl Keychain for Keys {
    fn get(&self, account: &str) -> Result<Option<String>, AppError> {
        self.inner.get(account)
    }
    fn set(&self, account: &str, secret: &str) -> Result<(), AppError> {
        *self.changes.lock().unwrap() += 1;
        self.inner.set(account, secret)
    }
    fn delete(&self, account: &str) -> Result<(), AppError> {
        *self.changes.lock().unwrap() += 1;
        self.inner.delete(account)
    }
}

/// An owner that waits `wait` before it answers each question with nothing, as a person who takes their time.
struct Slow {
    wait: Duration,
    asked: Arc<Mutex<usize>>,
}

impl Owner for Slow {
    fn ask(&self, _: QuestionKind, _: &str, _: bool, _: Option<Instant>) -> Reply {
        *self.asked.lock().unwrap() += 1;
        std::thread::sleep(self.wait);
        Reply::Answer(Zeroizing::new(String::new()))
    }
    fn host_key_notice(&self, _: &str) {}
    fn banner(&self, _: &str) {}
}

/// The library, this device's passwords and the hosts a tester is tried against.
struct World {
    library: Arc<Mutex<SyncStateV3>>,
    keys: Arc<Keys>,
    secrets: Arc<DatabaseSecrets>,
    link: Arc<FakeLink>,
    /// How many times the library was read.
    reads: Arc<Mutex<usize>>,
}

impl World {
    fn new() -> World {
        World { library: Arc::new(Mutex::new(library())), keys: Arc::default(), secrets: Arc::default(), link: Arc::new(FakeLink::new()), reads: Arc::default() }
    }

    fn tester(&self) -> Tester {
        self.tester_with(LIMIT, Arc::new(|_: &CancelToken| -> Box<dyn Owner + Send> { Box::new(FakeOwner::default()) }))
    }

    fn tester_with(&self, limit: Duration, make_owner: MakeOwner) -> Tester {
        let (library, reads) = (Arc::clone(&self.library), Arc::clone(&self.reads));
        Tester {
            link: Arc::clone(&self.link) as Arc<dyn HostLink>,
            library: Arc::new(move || {
                *reads.lock().unwrap() += 1;
                Ok(library.lock().unwrap().clone())
            }),
            secrets: Arc::clone(&self.secrets),
            logins: {
                let keys = Arc::clone(&self.keys);
                Arc::new(move |_: &SavedDatabase| -> Box<dyn SavedLogins> { Box::new(OwnedKeychainLogins(Arc::clone(&keys) as Arc<dyn Keychain>)) })
            },
            make_owner,
            limit,
        }
    }

    /// Saves `db` in the library, and `password` for it in the keychain, as the database's settings do.
    fn save(&self, db: &SavedDatabase, password: &str) {
        let next = crate::sync::databases::set(&self.library.lock().unwrap(), &db.id, None, Some(db.clone()), 1).unwrap();
        *self.library.lock().unwrap() = next;
        DatabaseSecrets::new().store(&KeychainLogins(&self.keys.inner), db, Zeroizing::new(password.into()), true).unwrap();
    }
}

/// `postgres(ID)` on 127.0.0.1 at `port` with the TLS mode `tls`.
fn on_loopback(port: u16, tls: TlsMode) -> SavedDatabase {
    let mut db = postgres(ID);
    let server = db.server.as_mut().unwrap();
    (server.host, server.port, server.tls) = ("127.0.0.1".into(), port, tls);
    db
}

/// Runs `tester` on `db` within `WITHIN`.
async fn run(tester: &Tester, db: SavedDatabase, password: Option<&str>) -> Result<ConnectionTest, String> {
    let password = password.map(|password| Zeroizing::new(password.to_string()));
    tokio::time::timeout(WITHIN, tester.run(db, password, &CancelToken::default())).await.expect("the test ends in time")
}

/// A loopback port nothing listens on.
async fn closed_port() -> u16 {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    listener.local_addr().unwrap().port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_reports_the_step_that_failed() {
    let world = World::new();
    let tester = world.tester();

    // Nothing listens: the server cannot be reached.
    let port = closed_port().await;
    let error = run(&tester, on_loopback(port, TlsMode::Disable), Some(PASSWORD)).await.unwrap_err();
    assert!(error.starts_with("Could not reach the server: Could not connect to 127.0.0.1: "), "{error}");

    // A host the library does not hold cannot be gone through.
    let through = SavedDatabase { network: DatabaseNetwork::Private, via_host: Some("00000000000000b9".into()), ..on_loopback(port, TlsMode::Disable) };
    let error = run(&tester, through, Some(PASSWORD)).await.unwrap_err();
    assert!(error.starts_with("Could not reach the server: "), "{error}");

    // The server refuses TLS, which the mode requires.
    let (port, server) = serve(Tls::Refused, Then::Silent).await;
    let error = run(&tester, on_loopback(port, TlsMode::Require), Some(PASSWORD)).await.unwrap_err();
    assert_eq!(error, "Encryption failed: The server does not offer TLS.");
    seen(server).await;

    // The server refuses the password.
    let (port, server) = serve(Tls::Off, Then::WrongPassword).await;
    let error = run(&tester, on_loopback(port, TlsMode::Disable), Some(PASSWORD)).await.unwrap_err();
    assert_eq!(error, "Sign-in failed: Wrong password for app.");
    assert_eq!(seen(server).await.password.as_deref(), Some(PASSWORD));

    // A server on the network that asks for the password in clear text over a connection in clear text is not given it.
    let (port, server) = serve(Tls::Off, Then::WrongPassword).await;
    let endpoint = Endpoint { addrs: vec![SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port)], server_name: "db.example.com".into(), private: false };
    let db = on_loopback(port, TlsMode::Disable);
    let password = Zeroizing::new(PASSWORD.to_string());
    let error = tokio::time::timeout(WITHIN, sign_in(&endpoint, db.server.as_ref().unwrap(), "orders", Some(&password), None)).await.unwrap().unwrap_err();
    assert_eq!(error, format!("Sign-in failed: {CLEAR_TEXT_REFUSED}"));
    assert_eq!(seen(server).await.password, None, "the password never reached the server");

    // A draft that is not valid, or not a PostgreSQL server, is refused before anything is dialled.
    let mut unnamed = on_loopback(port, TlsMode::Disable);
    unnamed.name = String::new();
    assert_eq!(run(&tester, unnamed, None).await.unwrap_err(), "Enter a database name (up to 128 characters).");
    assert_eq!(run(&tester, SavedDatabase { id: "not-an-id".into(), ..on_loopback(port, TlsMode::Disable) }, None).await.unwrap_err(), "Invalid database identity.");
    assert_eq!(run(&tester, mysql(ID), None).await.unwrap_err(), "Lunport can test only PostgreSQL connections for now.");
    assert!(world.link.opened().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_succeeds_and_reports_tls() {
    let world = World::new();
    let tester = world.tester();

    // Encrypted without a check.
    let ca = authority();
    let (port, server) = serve(Tls::Offered(server_cert(&ca)), Then::Accept { ask: true }).await;
    let tested = run(&tester, on_loopback(port, TlsMode::Require), Some(PASSWORD)).await.unwrap();
    assert_eq!((tested.tls, tested.server_version.as_str()), (TlsState::Unverified, "16.4"));
    let seen_tls = seen(server).await;
    assert_eq!(seen_tls.password.as_deref(), Some(PASSWORD));
    assert_eq!(seen_tls.queries, ["SHOW server_version"]);
    assert!(seen_tls.terminated && seen_tls.closed, "the test said goodbye and closed");
    assert!(seen_tls.startup.contains("user\0app\0") && seen_tls.startup.contains("database\0orders\0"), "{:?}", seen_tls.startup);
    assert!(!seen_tls.startup.contains("options"), "no startup options of Lunport's own: {:?}", seen_tls.startup);

    // Encrypted, with the certificate checked against the CA under Advanced and the address.
    let (port, server) = serve(Tls::Offered(server_cert(&ca)), Then::Accept { ask: false }).await;
    let mut db = on_loopback(port, TlsMode::VerifyFull);
    db.server.as_mut().unwrap().ca_pem = Some(ca.pem());
    let tested = run(&tester, db, None).await.unwrap();
    assert_eq!((tested.tls, tested.server_version.as_str()), (TlsState::Verified, "16.4"));
    assert!(seen(server).await.closed);

    // In clear text, with the record's own options.
    let (port, server) = serve(Tls::Off, Then::Accept { ask: false }).await;
    let mut db = on_loopback(port, TlsMode::Disable);
    db.server.as_mut().unwrap().options = Some("-c search_path=app".into());
    let tested = run(&tester, db, None).await.unwrap();
    assert_eq!(tested.tls, TlsState::Plain);
    assert!(tested.elapsed_ms < 10_000);
    assert!(seen(server).await.startup.contains("options\0-c search_path=app\0"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_saves_nothing() {
    let world = World::new();
    let tester = world.tester();
    let library_before = world.library.lock().unwrap().clone();

    // A new draft, with the password typed: it is sent, then forgotten.
    let (port, server) = serve(Tls::Off, Then::Accept { ask: true }).await;
    let draft = SavedDatabase { id: String::new(), ..on_loopback(port, TlsMode::Disable) };
    run(&tester, draft.clone(), Some(PASSWORD)).await.unwrap();
    assert_eq!(seen(server).await.password.as_deref(), Some(PASSWORD));
    // A wrong one is not repeated in the sentence.
    let (port, server) = serve(Tls::Off, Then::WrongPassword).await;
    let error = run(&tester, SavedDatabase { id: String::new(), ..on_loopback(port, TlsMode::Disable) }, Some(PASSWORD)).await.unwrap_err();
    assert!(!error.contains(PASSWORD), "{error}");
    seen(server).await;
    // A new draft without one signs in without a password, and reads no library for one.
    let (port, server) = serve(Tls::Off, Then::Accept { ask: false }).await;
    run(&tester, SavedDatabase { id: String::new(), ..on_loopback(port, TlsMode::Disable) }, None).await.unwrap();
    assert_eq!(seen(server).await.password, None);
    assert_eq!(*world.reads.lock().unwrap(), 0, "a new draft looks for no saved password");
    assert_eq!(*world.keys.changes.lock().unwrap(), 0);
    assert_eq!(world.secrets.state(&KeychainLogins(world.keys.as_ref()), &on_loopback(port, TlsMode::Disable)), crate::session::database_secrets::PasswordState::None);
    assert_eq!(*world.library.lock().unwrap(), library_before, "the library is not written");

    // A saved database without a password typed signs in with the saved one, and keeps it as it was.
    let (port, server) = serve(Tls::Off, Then::Accept { ask: true }).await;
    let db = on_loopback(port, TlsMode::Disable);
    world.save(&db, PASSWORD);
    let library_saved = world.library.lock().unwrap().clone();
    run(&tester, db.clone(), None).await.unwrap();
    assert_eq!(seen(server).await.password.as_deref(), Some(PASSWORD));
    // One whose saved password belongs to another server (a changed port) signs in without it.
    let (port, server) = serve(Tls::Off, Then::Accept { ask: false }).await;
    run(&tester, on_loopback(port, TlsMode::Disable), None).await.unwrap();
    assert_eq!(seen(server).await.password, None);
    // Another password typed for it, refused as wrong, takes nothing away.
    let (port, server) = serve(Tls::Off, Then::WrongPassword).await;
    let mut moved = db.clone();
    moved.server.as_mut().unwrap().port = port;
    run(&tester, moved, Some("another-Pw")).await.unwrap_err();
    seen(server).await;
    assert_eq!(*world.keys.changes.lock().unwrap(), 0, "the keychain is not written");
    assert_eq!(world.secrets.state(&KeychainLogins(world.keys.as_ref()), &db), crate::session::database_secrets::PasswordState::Saved);
    assert_eq!(*world.library.lock().unwrap(), library_saved, "the library is not written");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_or_slow_test_ends_and_closes_what_it_opened() {
    let world = World::new();

    // Past its limit, a test ends and closes its connection.
    let (port, server) = serve(Tls::Off, Then::Silent).await;
    let tester = world.tester_with(Duration::from_millis(300), Arc::new(|_: &CancelToken| -> Box<dyn Owner + Send> { Box::new(FakeOwner::default()) }));
    assert_eq!(run(&tester, on_loopback(port, TlsMode::Disable), None).await.unwrap_err(), "The test took too long.");
    assert!(seen(server).await.closed);

    // Cancelled, it ends at once and closes its connection.
    let (port, server) = serve(Tls::Off, Then::Silent).await;
    let tester = Arc::new(world.tester());
    let cancel = CancelToken::default();
    let running = {
        let (tester, cancel) = (Arc::clone(&tester), cancel.clone());
        tokio::spawn(async move { tester.run(on_loopback(port, TlsMode::Disable), None, &cancel).await })
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    cancel.cancel();
    let outcome = tokio::time::timeout(WITHIN, running).await.expect("the test ends in time").unwrap();
    assert_eq!(outcome.unwrap_err(), "The test was cancelled.");
    assert!(seen(server).await.closed);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn through_a_host_the_session_closes_and_its_questions_do_not_count_against_the_limit() {
    let world = World::new();
    world.link.asking(QuestionKind::Password);
    let asked = Arc::new(Mutex::new(0));
    let made = Arc::clone(&asked);
    // The forward leads to a server that answers at once, so that only the wait for the person could run past the limit: a port
    // nothing listens on is refused within the limit on some systems and well past it on others.
    let (port, server) = serve(Tls::Off, Then::WrongPassword).await;
    world.link.forwarding_from(port);
    // The person takes longer to answer the host than the whole test may take.
    let tester = world.tester_with(
        Duration::from_millis(1000),
        Arc::new(move |_: &CancelToken| -> Box<dyn Owner + Send> { Box::new(Slow { wait: Duration::from_millis(1500), asked: Arc::clone(&made) }) }),
    );
    let mut through = SavedDatabase { network: DatabaseNetwork::Private, via_host: Some(ROUTE_HOST.into()), ..postgres(ID) };
    through.server.as_mut().unwrap().tls = TlsMode::Disable;
    let error = run(&tester, through, Some(PASSWORD)).await.unwrap_err();
    assert_ne!(error, "The test took too long.");
    assert!(error.starts_with("Sign-in failed: "), "{error}");
    seen(server).await;
    assert_eq!(*asked.lock().unwrap(), 1);
    assert_eq!(world.link.opened(), vec![ROUTE_HOST.to_string()]);
    assert!(soon(|| world.link.end(0).closed()), "the session to the host closes");
}

#[test]
fn a_test_id_runs_once_at_a_time_and_is_let_go_of_however_it_ends() {
    let tests = Arc::new(ConnectionTests::default());
    let first = tests.begin("t-1").unwrap();
    assert_eq!(tests.begin("t-1").err(), Some("A test with this id is already running.".to_string()));
    let other = tests.begin("t-2").unwrap();
    tests.cancel("t-1");
    assert!(first.cancel.is_cancelled());
    assert!(!other.cancel.is_cancelled());
    // Cancelling a test that does not run does nothing.
    tests.cancel("t-3");
    drop(first);
    let again = tests.begin("t-1").unwrap();
    assert!(!again.cancel.is_cancelled());
    drop((again, other));
    assert!(locked(&tests.running).is_empty());
}

#[test]
fn connection_test_serializes_for_the_page() {
    let tested = ConnectionTest { tls: TlsState::Verified, server_version: "16.4".into(), elapsed_ms: 42 };
    assert_eq!(serde_json::to_value(&tested).unwrap(), serde_json::json!({"tls": "verified", "server_version": "16.4", "elapsed_ms": 42}));
}

/// A library that is locked, as the store of saved passwords.
struct LockedLibrary;

impl SavedLogins for LockedLibrary {
    fn get(&self, _: &SavedDatabase) -> Result<SavedLogin, LoginError> {
        Err(LoginError::Locked)
    }
    fn get_noninteractive(&self, _: &SavedDatabase) -> Result<SavedLogin, LoginError> {
        Err(LoginError::Locked)
    }
    fn set(&self, _: &SavedDatabase, _: &str) -> Result<(), String> {
        panic!("the test saves no password");
    }
    fn remove(&self, _: &str) -> Result<(), String> {
        panic!("the test removes no password");
    }
    fn syncs(&self) -> bool {
        true
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_locked_library_fails_the_test_of_a_saved_database() {
    let world = World::new();
    let db = on_loopback(closed_port().await, TlsMode::Disable);
    world.save(&db, PASSWORD);
    let mut tester = world.tester();
    tester.logins = Arc::new(|_: &SavedDatabase| -> Box<dyn SavedLogins> { Box::new(LockedLibrary) });
    assert_eq!(run(&tester, db.clone(), None).await.unwrap_err(), "Unlock your library to use its saved password.");
    // A password typed for the test needs no library.
    let error = run(&tester, db, Some(PASSWORD)).await.unwrap_err();
    assert!(error.starts_with("Could not reach the server: "), "{error}");
}
