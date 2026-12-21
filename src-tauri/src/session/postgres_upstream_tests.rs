//! `PostgresUpstream` tried against this device's passwords in a keychain of the test's own, a scripted person, scripted sessions to the
//! library's hosts and a fake PostgreSQL server on a loopback port; `ClearTextGuard` against scripted server messages.

use super::*;
use crate::error::AppError;
use crate::session::database_upstream::tests::{library, soon, FakeLink};
use crate::session::pg_fake::frame;
use crate::session::database_secrets::{KeychainLogins, OwnedKeychainLogins, PasswordState, SavedLogin, SavedLogins};
use crate::sync::env::Keychain;
use crate::session::testing::{FakeOwner, Gate};
use crate::sync::databases::tests::{mysql, postgres, sqlite, ROUTE_HOST};
use crate::sync::databases::DatabaseNetwork;
use crate::sync::testkit::MemKeychain;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ID: &str = "00000000000000d1";
const PASSWORD: &str = "s3cr3t-Pw";
/// How long a fake server waits for the client at most, so that a failing test ends.
const WITHIN: Duration = Duration::from_secs(5);

/// `postgres(ID)` on 127.0.0.1 at `port`, in clear text: no name is resolved and no TLS is asked for.
fn on_loopback(port: u16) -> SavedDatabase {
    let mut db = postgres(ID);
    let server = db.server.as_mut().unwrap();
    (server.host, server.port, server.tls) = ("127.0.0.1".into(), port, TlsMode::Disable);
    db
}

/// The person, scripted, as the owner a factory makes.
struct Shared(Arc<FakeOwner>);

impl Owner for Shared {
    fn ask(&self, kind: QuestionKind, text: &str, echo: bool, deadline: Option<Instant>) -> Reply {
        self.0.ask(kind, text, echo, deadline)
    }

    fn host_key_notice(&self, text: &str) {
        self.0.host_key_notice(text);
    }

    fn banner(&self, text: &str) {
        self.0.banner(text);
    }
}

/// A keychain read for a background request: `inner`'s entries, without interaction. An interactive read is recorded, and with `locked`
/// a read without interaction answers that the keychain would have to ask first.
#[derive(Default)]
struct Keys {
    inner: MemKeychain,
    locked: bool,
    /// Every read fails, as a keychain the person refused to unlock.
    unreadable: bool,
    interactive_reads: Mutex<usize>,
    /// How many writes and deletes it saw.
    changes: Mutex<usize>,
}

impl Keychain for Keys {
    fn get(&self, account: &str) -> Result<Option<String>, AppError> {
        *self.interactive_reads.lock().unwrap() += 1;
        if self.unreadable {
            return Err(AppError::Other("the keychain could not be unlocked".into()));
        }
        self.inner.get(account)
    }
    fn get_noninteractive(&self, account: &str) -> Result<Option<String>, AppError> {
        if self.locked || self.unreadable {
            return Err(AppError::Other("needs interaction: the keychain is locked".into()));
        }
        self.inner.get_noninteractive(account)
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

/// The person, this device's passwords and the library's hosts an upstream is tried against, and whom the owners it made asked for.
struct World {
    owner: Arc<FakeOwner>,
    keys: Arc<Keys>,
    secrets: Arc<DatabaseSecrets>,
    link: Arc<FakeLink>,
    /// The AI client and what it signs in to, of each owner made, in order.
    made: Arc<Mutex<Vec<(Option<AiAsker>, Option<AuthDatabase>)>>>,
    /// The library as the store of saved passwords, when the database is the library's; else the keychain is.
    library: Option<Arc<FakeLibrary>>,
}

impl World {
    fn new(owner: FakeOwner) -> World {
        World::with_keys(owner, Keys::default())
    }

    fn with_keys(owner: FakeOwner, keys: Keys) -> World {
        World { owner: Arc::new(owner), keys: Arc::new(keys), secrets: Arc::default(), link: Arc::new(FakeLink::new()), made: Arc::default(), library: None }
    }

    fn upstream(&self) -> PostgresUpstream {
        let (owner, made) = (Arc::clone(&self.owner), Arc::clone(&self.made));
        let (keys, store) = (Arc::clone(&self.keys), self.library.clone());
        PostgresUpstream {
            rds: None,
            link: Arc::clone(&self.link) as Arc<dyn HostLink>,
            library: Arc::new(|| -> Result<SyncStateV3, String> { Ok(library()) }),
            secrets: Arc::clone(&self.secrets),
            logins: Arc::new(move |_: &SavedDatabase| -> Box<dyn SavedLogins> {
                match &store {
                    Some(library) => Box::new(Arc::clone(library)),
                    None => Box::new(OwnedKeychainLogins(Arc::clone(&keys) as Arc<dyn Keychain>)),
                }
            }),
            make_owner: Arc::new(move |_: &CancelToken, ai: Option<&AiAsker>, database: Option<AuthDatabase>| -> Box<dyn Owner + Send> {
                made.lock().unwrap().push((ai.cloned(), database));
                Box::new(Shared(Arc::clone(&owner)))
            }),
            reaches: Mutex::default(),
            targets: Mutex::default(),
            tls: Arc::default(),
            prepared: AtomicU64::new(1),
            asking: Mutex::default(),
        }
    }

    /// Saves `password` for `db` in the keychain, as the database's settings do.
    fn save(&self, db: &SavedDatabase, password: &str) {
        DatabaseSecrets::new().store(&KeychainLogins(&self.keys.inner), db, Zeroizing::new(password.into()), true).unwrap();
    }
}

/// The password a connection got ready with, as plain text.
fn password_of(prepared: &Prepared) -> Option<String> {
    prepared.password.as_ref().map(|password| password.to_string())
}

/// The database `on_loopback(5432)` as its sign-in window names it.
fn orders_on_loopback() -> AuthDatabase {
    AuthDatabase::new("Orders", "127.0.0.1", 5432, None)
}

fn claude() -> AiAsker {
    AiAsker { client: "Claude".into(), unreviewed: None, grant: None }
}

#[test]
fn rds_local_port_keeps_its_selected_profile_and_a_full_pool_of_pending_logins() {
    let world = World::new(FakeOwner::default());
    let mut db = crate::sync::databases::tests::rds(ID);
    let server = db.server.as_mut().unwrap();
    server.rds.as_mut().unwrap().ssm_instance = Some("i-0123456789abcdef0".into());
    let connection = crate::session::rds::RdsConnection::resolve(server, Some("operations".into())).unwrap();
    world.save(&db, PASSWORD);
    let upstream = world.upstream().with_rds(connection.clone());
    let mut materials = Vec::new();
    for _ in 0..crate::session::database_ports::MAX_PORT_CONNECTIONS {
        materials.push(upstream.prepare(&db, &CancelToken::default()).unwrap().material);
    }
    for material in materials {
        let dial = upstream.connect(ID, Some(material));
        assert_eq!(dial.material, Some(material));
    }
    assert!(locked(&upstream.targets)[ID].iter().all(|(_, target)| target.rds == connection));
}

#[test]
fn uses_the_saved_password_without_asking() {
    let world = World::new(FakeOwner::default());
    let db = on_loopback(5432);
    world.save(&db, PASSWORD);
    let prepared = world.upstream().prepare(&db, &CancelToken::default()).unwrap();
    assert_eq!(prepared.user, "app");
    assert_eq!(password_of(&prepared).as_deref(), Some(PASSWORD));
    assert!(world.owner.asked().is_empty(), "nobody was asked");
}

#[test]
fn asks_once_and_remembers() {
    let world = World::new(FakeOwner::typing(&[PASSWORD]));
    let upstream = world.upstream();
    let db = on_loopback(5432);
    for _ in 0..2 {
        let prepared = upstream.prepare(&db, &CancelToken::default()).unwrap();
        assert_eq!(password_of(&prepared).as_deref(), Some(PASSWORD));
    }
    assert_eq!(world.owner.questions(), ["Password for app on Orders (127.0.0.1:5432)"], "asked once");
    let asked = &world.owner.asked()[0];
    assert!(asked.kind == QuestionKind::Password && !asked.echo);
    // The question signs in to the database; the way to the server is asked about as connecting to a host is.
    assert!(world.made.lock().unwrap().contains(&(None, Some(orders_on_loopback()))));
    // Remembered in memory only: nothing is written to the keychain.
    assert_eq!(world.keys.inner.entry(&crate::session::database_secrets::login_account(ID)), None);
    assert_eq!(world.secrets.state(&KeychainLogins(&world.keys.inner), &db), crate::session::database_secrets::PasswordState::Remembered);

    // Refused as a wrong password, it is dropped: the person is asked again.
    let material = locked(&upstream.targets).get(ID).unwrap().last().unwrap().0;
    assert!(!upstream.wrong_password(&db, material), "the refused password was not the saved one");
    assert!(upstream.prepare(&db, &CancelToken::default()).is_err(), "nobody answers this time");
    assert_eq!(world.owner.asked().len(), 2);
}

#[test]
fn the_question_names_the_server_on_one_line_without_its_controls() {
    let world = World::new(FakeOwner::typing(&[PASSWORD]));
    let mut db = on_loopback(5432);
    db.name = "Or\u{1b}[2Jders\n".into();
    db.server.as_mut().unwrap().user = "ap\u{202e}p".into();
    world.upstream().prepare(&db, &CancelToken::default()).unwrap();
    assert_eq!(world.owner.questions(), ["Password for ap?p on Or?[2Jders? (127.0.0.1:5432)"]);
}

#[test]
fn a_keychain_that_cannot_be_read_asks_the_person() {
    let world = World::with_keys(FakeOwner::typing(&[PASSWORD]), Keys { unreadable: true, ..Keys::default() });
    let db = on_loopback(5432);
    world.save(&db, "the saved one");
    let upstream = world.upstream();
    for _ in 0..2 {
        let prepared = upstream.prepare(&db, &CancelToken::default()).unwrap();
        assert_eq!(password_of(&prepared).as_deref(), Some(PASSWORD));
    }
    assert_eq!(world.owner.questions(), ["Password for app on Orders (127.0.0.1:5432)"], "asked once, then remembered");
    assert_eq!(*world.keys.changes.lock().unwrap(), 0, "the keychain saw no write and no delete");
    let saved = world.keys.inner.entry(&crate::session::database_secrets::login_account(ID));
    assert!(saved.as_deref().is_some_and(|entry| entry.contains("the saved one")), "the entry it could not read stays: {saved:?}");
}

#[test]
fn an_empty_answer_means_no_password() {
    let world = World::new(FakeOwner::typing(&[""]));
    let upstream = world.upstream();
    let db = on_loopback(5432);
    for _ in 0..2 {
        let prepared = upstream.prepare(&db, &CancelToken::default()).unwrap();
        assert_eq!(password_of(&prepared), None, "it signs in without a password");
    }
    assert_eq!(world.owner.asked().len(), 1, "the empty answer is remembered too");
}

#[test]
fn a_cancelled_question_refuses() {
    for reply in [Reply::Cancelled, Reply::TimedOut, Reply::Gone] {
        let world = World::new(FakeOwner::answering(vec![reply]));
        let db = on_loopback(5432);
        let refused = world.upstream().prepare(&db, &CancelToken::default()).err();
        assert_eq!(refused, Some(NotReady::Refused("No password was given for Orders.".into())));
        assert_eq!(world.secrets.password(&KeychainLogins(&world.keys.inner), &db).unwrap(), None, "nothing is remembered");
    }
}

#[test]
fn ai_question_names_the_client() {
    // The keychain would have to ask first: for an AI client's request it holds no password, and the person is asked in the client's name.
    let world = World::with_keys(FakeOwner::typing(&[PASSWORD]), Keys { locked: true, ..Keys::default() });
    let db = on_loopback(5432);
    world.save(&db, "the saved one");
    let upstream = world.upstream();
    let prepared = upstream.prepare_for_ai(&db, &CancelToken::default(), &claude()).unwrap();
    assert_eq!(password_of(&prepared).as_deref(), Some(PASSWORD));
    assert_eq!(*world.keys.interactive_reads.lock().unwrap(), 0, "the keychain was never read interactively");
    assert_eq!(world.owner.questions(), ["Password for app on Orders (127.0.0.1:5432)"]);
    let made = world.made.lock().unwrap().clone();
    assert!(made.iter().all(|(ai, _)| *ai == Some(claude())), "every owner names the client: {made:?}");
    assert!(made.contains(&(Some(claude()), Some(orders_on_loopback()))));
    // The saved password it could not read stays saved, and the keychain was not written; the answer is remembered for the next request.
    let saved = world.keys.inner.entry(&crate::session::database_secrets::login_account(ID));
    assert!(saved.as_deref().is_some_and(|entry| entry.contains("the saved one")), "{saved:?}");
    upstream.prepare_for_ai(&db, &CancelToken::default(), &claude()).unwrap();
    assert_eq!(world.owner.asked().len(), 1);

    // A keychain that answers without interaction gives its saved password, and nobody is asked.
    let world = World::new(FakeOwner::default());
    world.save(&db, PASSWORD);
    let prepared = world.upstream().prepare_for_ai(&db, &CancelToken::default(), &claude()).unwrap();
    assert_eq!(password_of(&prepared).as_deref(), Some(PASSWORD));
    assert_eq!(*world.keys.interactive_reads.lock().unwrap(), 0);
    assert!(world.owner.asked().is_empty());
}

#[test]
fn through_a_host_the_session_names_the_client_and_release_closes_it() {
    let world = World::new(FakeOwner::typing(&[PASSWORD]));
    let mut db = SavedDatabase { network: DatabaseNetwork::Private, via_host: Some(ROUTE_HOST.into()), ..on_loopback(5432) };
    db.server.as_mut().unwrap().host = "db.example.com".into();
    let upstream = world.upstream();
    upstream.prepare_for_ai(&db, &CancelToken::default(), &claude()).unwrap();
    assert_eq!(world.link.opened(), vec![ROUTE_HOST.to_string()]);
    // Asked for its password, the window names the host by its alias.
    let database = world.made.lock().unwrap().iter().find_map(|(_, database)| database.clone());
    assert_eq!(database, Some(AuthDatabase::new("Orders", "db.example.com", 5432, Some("web-1"))));
    upstream.release(&db.id);
    assert!(soon(|| world.link.end(0).closed()), "release closes the session to the host");
}

#[test]
fn another_kind_of_database_is_refused() {
    let world = World::new(FakeOwner::typing(&[PASSWORD]));
    let upstream = world.upstream();
    for db in [mysql(ID), sqlite(ID), crate::session::database_ports::tests::orders()] {
        assert_eq!(upstream.prepare(&db, &CancelToken::default()).err(), Some(NotReady::Failed("This is not a PostgreSQL server.".into())));
    }
    assert!(world.owner.asked().is_empty());
}

#[test]
fn factory_picks_by_kind() {
    let world = World::new(FakeOwner::default());
    let picked = Mutex::new(Vec::new());
    let pick = |db: &SavedDatabase| {
        by_kind(
            db,
            || {
                picked.lock().unwrap().push("cloud_sql");
                Arc::new(world.upstream())
            },
            || {
                picked.lock().unwrap().push("postgres");
                Arc::new(world.upstream())
            },
        )
        .map(drop)
    };
    assert_eq!(pick(&crate::session::database_ports::tests::orders()), Ok(()));
    assert_eq!(pick(&postgres(ID)), Ok(()));
    assert_eq!(*picked.lock().unwrap(), ["cloud_sql", "postgres"]);
    for db in [mysql(ID), sqlite(ID)] {
        assert_eq!(pick(&db), Err("Lunport cannot open this kind of database yet.".to_string()));
    }
    assert_eq!(picked.lock().unwrap().len(), 2, "nothing is made for a kind Lunport cannot open");
}

// ---- Connections to a fake server ----

/// Reads the startup message from the client, within `WITHIN`.
async fn read_startup(peer: &mut TcpStream) -> Vec<u8> {
    tokio::time::timeout(WITHIN, async {
        let mut length = [0u8; 4];
        peer.read_exact(&mut length).await.unwrap();
        let mut body = vec![0; u32::from_be_bytes(length) as usize - 4];
        peer.read_exact(&mut body).await.unwrap();
        body
    })
    .await
    .expect("the client sends its startup message")
}

/// Reads one typed message from the client, within `WITHIN`.
async fn read_message(peer: &mut TcpStream) -> (u8, Vec<u8>) {
    tokio::time::timeout(WITHIN, async {
        let mut head = [0u8; 5];
        peer.read_exact(&mut head).await.unwrap();
        let mut body = vec![0; u32::from_be_bytes(head[1..5].try_into().unwrap()) as usize - 4];
        peer.read_exact(&mut body).await.unwrap();
        (head[0], body)
    })
    .await
    .expect("the client sends a message")
}

/// A server on a loopback port that asks for the password in clear text once the startup message came, then hands over the connection.
async fn clear_text_server() -> (u16, tokio::task::JoinHandle<TcpStream>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut peer, _) = tokio::time::timeout(WITHIN, listener.accept()).await.expect("the client connects").unwrap();
        read_startup(&mut peer).await;
        peer.write_all(&frame(b'R', &CLEAR_TEXT_PASSWORD.to_be_bytes())).await.unwrap();
        peer
    });
    (port, server)
}

/// Signs in over `stream` as `app` with `PASSWORD`, as the console does.
async fn sign_in(stream: BoxStream) -> Result<(), tokio_postgres::Error> {
    sign_in_with(stream, PASSWORD).await
}

/// Signs in over `stream` as `app` with `password`.
async fn sign_in_with(stream: BoxStream, password: &str) -> Result<(), tokio_postgres::Error> {
    let config = {
        let mut config = tokio_postgres::Config::new();
        config.user("app").password(password).dbname("orders");
        config
    };
    let (_client, connection) = config.connect_raw(stream, tokio_postgres::NoTls).await?;
    drop(connection);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clear_text_password_over_plain_tcp_is_refused() {
    let (port, server) = clear_text_server().await;
    let world = World::new(FakeOwner::default());
    let db = on_loopback(port);
    world.save(&db, PASSWORD);
    let upstream = world.upstream();
    let prepared = upstream.prepare(&db, &CancelToken::default()).unwrap();
    // As if the server were on the network: the connection is neither encrypted nor kept off it.
    locked(&upstream.targets).get_mut(ID).unwrap().last_mut().unwrap().1.endpoint.private = false;
    let stream = upstream.connect(ID, Some(prepared.material)).stream.await.unwrap();
    let error = tokio::time::timeout(WITHIN, sign_in(stream)).await.expect("the sign-in ends").unwrap_err();
    let mut peer = server.await.unwrap();
    // The client went away without a word: the server got no password message.
    let mut rest = Vec::new();
    tokio::time::timeout(WITHIN, peer.read_to_end(&mut rest)).await.expect("the client closes the connection").unwrap();
    assert!(rest.first() != Some(&b'p'), "no password message: {rest:?}");
    assert!(!rest.windows(PASSWORD.len()).any(|bytes| bytes == PASSWORD.as_bytes()), "the password never reached the server");
    let sentence = std::error::Error::source(&error).map(ToString::to_string).unwrap_or_else(|| error.to_string());
    assert_eq!(sentence, CLEAR_TEXT_REFUSED, "{error}");
    assert_eq!(upstream.tls_state(ID), Some(TlsState::Plain));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn clear_text_password_on_loopback_is_allowed() {
    let (port, server) = clear_text_server().await;
    let world = World::new(FakeOwner::default());
    let db = on_loopback(port);
    world.save(&db, PASSWORD);
    let upstream = world.upstream();
    let prepared = upstream.prepare(&db, &CancelToken::default()).unwrap();
    let stream = upstream.connect(ID, Some(prepared.material)).stream.await.unwrap();
    // The server on this computer gets the password; the sign-in ends when it closes the connection.
    let client = tokio::spawn(sign_in(stream));
    let mut peer = server.await.unwrap();
    let (kind, body) = read_message(&mut peer).await;
    assert_eq!((kind, body), (b'p', format!("{PASSWORD}\0").into_bytes()));
    drop(peer);
    let _ = tokio::time::timeout(WITHIN, client).await.expect("the sign-in ends");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_state_is_reported() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let world = World::new(FakeOwner::default());
    let db = on_loopback(port);
    world.save(&db, PASSWORD);
    let upstream = world.upstream();
    assert_eq!(upstream.tls_state(ID), None, "nothing dialled yet");
    let prepared = upstream.prepare(&db, &CancelToken::default()).unwrap();
    assert_eq!(upstream.tls_state(ID), None, "getting ready dials nothing");
    let _stream = upstream.connect(ID, Some(prepared.material)).stream.await.unwrap();
    assert_eq!(upstream.tls_state(ID), Some(TlsState::Plain));
    assert_eq!(upstream.tls_state("00000000000000d2"), None, "another database has none");
    upstream.release(ID);
    assert_eq!(upstream.tls_state(ID), None, "released, it goes");
    let error = upstream.connect(ID, None).stream.await.err().unwrap();
    assert_eq!(error.to_string(), "the connection to the server is not ready. Connect again.");
}

// ---- The clear-text guard ----

/// What a client reading through a guard over `messages`, sent `chunk` bytes at a time, reads before the guard ends it, and how it ended.
async fn through_guard(messages: &[u8], chunk: usize) -> (Vec<u8>, io::Result<()>) {
    let (near, mut far) = tokio::io::duplex(64 * 1024);
    let sent = messages.to_vec();
    let server = tokio::spawn(async move {
        for piece in sent.chunks(chunk) {
            far.write_all(piece).await.unwrap();
            far.flush().await.unwrap();
            tokio::task::yield_now().await;
        }
        far
    });
    let mut guard = ClearTextGuard::new(near);
    let mut read = Vec::new();
    let mut buffer = [0u8; 64];
    let ended = loop {
        match tokio::time::timeout(Duration::from_millis(200), guard.read(&mut buffer)).await {
            Ok(Ok(n)) => read.extend_from_slice(&buffer[..n]),
            Ok(Err(error)) => break Err(error),
            // Everything sent was read: the guard let it through.
            Err(_) => break Ok(()),
        }
    };
    drop(server.await.unwrap());
    (read, ended)
}

fn authentication(code: u32) -> Vec<u8> {
    frame(b'R', &code.to_be_bytes())
}

#[tokio::test]
async fn the_guard_refuses_a_clear_text_request_at_once_and_after() {
    for chunk in [1, 3, 64] {
        let (read, ended) = through_guard(&authentication(CLEAR_TEXT_PASSWORD), chunk).await;
        let error = ended.unwrap_err();
        assert_eq!((error.kind(), error.to_string()), (io::ErrorKind::PermissionDenied, CLEAR_TEXT_REFUSED.to_string()));
        // Whatever came before the code's last byte cannot be answered: the request is never whole.
        assert!(read.len() < 9, "{chunk} at a time: {read:?}");
    }
    let (near, _far) = tokio::io::duplex(64);
    let mut guard = ClearTextGuard::new(near);
    assert!(guard.inspect(&authentication(CLEAR_TEXT_PASSWORD)).is_err());
    guard.refused = true;
    assert!(guard.write_all(b"p").await.is_err(), "nothing is written after the refusal");
    assert!(guard.read(&mut [0u8; 8]).await.is_err());
}

#[tokio::test]
async fn the_guard_passes_notices_and_parameters_before_the_first_request() {
    let mut messages = frame(b'N', b"SNOTICE\0Mhello\0\0");
    messages.extend(frame(b'S', b"server_version\x0016.4\0"));
    messages.extend(authentication(CLEAR_TEXT_PASSWORD));
    for chunk in [1, 7, 64] {
        let (read, ended) = through_guard(&messages, chunk).await;
        assert!(ended.is_err(), "{chunk} at a time");
        assert!(messages.starts_with(&read) && read.len() < messages.len(), "{chunk} at a time: the request never reached the client whole");
    }
    // Sent a byte at a time, every byte passes as it comes, all but the one that completes the request.
    let (read, _) = through_guard(&messages, 1).await;
    assert_eq!(read, messages[..messages.len() - 1]);
}

#[tokio::test]
async fn the_guard_looks_at_the_first_request_only() {
    // MD5 first: what follows, a later clear-text request too, is the client's business.
    let mut messages = authentication(5);
    messages.extend(b"salt");
    messages.extend(authentication(CLEAR_TEXT_PASSWORD));
    let (read, ended) = through_guard(&messages, 3).await;
    assert!(ended.is_ok(), "{ended:?}");
    assert_eq!(read, messages, "everything passed, unchanged");
    // An error ends the looking as well.
    let mut messages = frame(b'E', b"SFATAL\0C28000\0Mno\0\0");
    messages.extend(authentication(CLEAR_TEXT_PASSWORD));
    let (read, ended) = through_guard(&messages, 64).await;
    assert!(ended.is_ok() && read == messages);
    // Authentication done: the messages after it pass as they are.
    let mut messages = authentication(0);
    messages.extend(frame(b'Z', b"I"));
    let (read, ended) = through_guard(&messages, 2).await;
    assert!(ended.is_ok() && read == messages);
}

/// Where each connection a test dials lands: two listeners, the first server's and the second's.
async fn two_servers() -> ((TcpListener, u16), (TcpListener, u16)) {
    let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let second = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (a, b) = (first.local_addr().unwrap().port(), second.local_addr().unwrap().port());
    ((first, a), (second, b))
}

/// Whether `listener` gets a connection within a short while.
async fn dialled(listener: &TcpListener) -> bool {
    tokio::time::timeout(Duration::from_millis(300), listener.accept()).await.is_ok()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_prepare_dials_only_its_own_target() {
    let ((first, first_port), (second, second_port)) = two_servers().await;
    let world = World::new(FakeOwner::typing(&["first password", "second password"]));
    let upstream = world.upstream();
    let before = upstream.prepare(&on_loopback(first_port), &CancelToken::default()).unwrap();
    // The record is saved anew on another server: its sign-in is got ready for that one, with that one's password.
    let after = upstream.prepare(&on_loopback(second_port), &CancelToken::default()).unwrap();
    assert_eq!(password_of(&after).as_deref(), Some("second password"));

    let _old = upstream.connect(ID, Some(before.material)).stream.await.unwrap();
    assert!(dialled(&first).await, "the first sign-in dials the server it was got ready for");
    assert!(!dialled(&second).await, "and never the second's");
    let _new = upstream.connect(ID, Some(after.material)).stream.await.unwrap();
    assert!(dialled(&second).await, "the second sign-in dials its own server");
    assert!(!dialled(&first).await, "and never the first's");
    // A cancel request signs in as nobody and dials the latest.
    let _cancel = upstream.connect(ID, None).stream.await.unwrap();
    assert!(dialled(&second).await);

    // Once enough newer sign-ins came, the first one's server is no longer kept: it dials nothing.
    for _ in 0..KEPT_TARGETS {
        world.save(&on_loopback(second_port), PASSWORD);
        upstream.prepare(&on_loopback(second_port), &CancelToken::default()).unwrap();
    }
    let error = upstream.connect(ID, Some(before.material)).stream.await.err().unwrap();
    assert_eq!(error.to_string(), NOT_READY);
    assert!(!dialled(&first).await && !dialled(&second).await, "nothing was dialled");
    let error = upstream.connect(ID, Some(after.material + 1_000)).stream.await.err().unwrap();
    assert_eq!(error.to_string(), NOT_READY, "a number no sign-in had dials nothing");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancel_dial_reports_the_target_it_used() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let world = World::new(FakeOwner::default());
    let db = on_loopback(port);
    world.save(&db, PASSWORD);
    let upstream = world.upstream();
    let before = upstream.connect(ID, None);
    assert_eq!(before.material, None, "before any sign-in was got ready there is no server to dial");
    assert!(before.stream.await.is_err());

    let prepared = upstream.prepare(&db, &CancelToken::default()).unwrap();
    let Dialling { material, stream } = upstream.connect(ID, None);
    assert_eq!(material, Some(prepared.material), "a cancel dial names the sign-in whose server it dials");
    let _stream = stream.await.unwrap();
    assert!(dialled(&listener).await, "and reaches that server");
}

/// The person, scripted, who waits at `gate` before answering.
struct Waiting {
    inner: Arc<FakeOwner>,
    gate: Arc<Gate>,
    asked: Arc<Gate>,
}

impl Owner for Waiting {
    fn ask(&self, kind: QuestionKind, text: &str, echo: bool, deadline: Option<Instant>) -> Reply {
        self.asked.release();
        self.gate.pass();
        self.inner.ask(kind, text, echo, deadline)
    }

    fn host_key_notice(&self, _: &str) {}

    fn banner(&self, _: &str) {}
}

#[test]
fn a_release_during_a_prepare_leaves_no_target() {
    let world = World::new(FakeOwner::typing(&[PASSWORD]));
    let mut upstream = world.upstream();
    let (gate, asked, owner) = (Gate::closed(), Gate::closed(), Arc::clone(&world.owner));
    let (for_owner, asked_for_owner) = (Arc::clone(&gate), Arc::clone(&asked));
    upstream.make_owner = Arc::new(move |_: &CancelToken, _: Option<&AiAsker>, _: Option<AuthDatabase>| -> Box<dyn Owner + Send> {
        Box::new(Waiting { inner: Arc::clone(&owner), gate: Arc::clone(&for_owner), asked: Arc::clone(&asked_for_owner) })
    });
    let db = on_loopback(5432);
    let prepared = std::thread::scope(|scope| {
        let preparing = scope.spawn(|| upstream.prepare(&db, &CancelToken::default()));
        // The password question is open: the database is released meanwhile.
        asked.pass();
        upstream.release(ID);
        gate.release();
        preparing.join()
    });
    gate.release();
    let prepared = prepared.expect("the prepare ends");
    assert_eq!(prepared.err(), Some(NotReady::Failed("The connection to the server was closed. Connect again.".into())));
    assert!(locked(&upstream.targets).get(ID).is_none_or(Vec::is_empty), "no target was kept");
    assert!(locked(&upstream.reaches).get(ID).is_none(), "nor a way");
}

#[tokio::test]
async fn the_guard_ends_looking_at_a_malformed_length() {
    // An authentication request too short to carry a code ends the looking: the client refuses it itself, and what follows passes.
    let mut short = frame(b'R', &[]);
    short.extend(authentication(CLEAR_TEXT_PASSWORD));
    // A message whose length counts less than itself ends the looking too.
    let mut tiny = vec![b'N', 0, 0, 0, 2];
    tiny.extend(authentication(CLEAR_TEXT_PASSWORD));
    // A message that says it is longer than anything that follows: what follows is its body, in the guard's framing as in the client's.
    let mut oversized = vec![b'N', 0xff, 0xff, 0xff, 0xff];
    oversized.extend(authentication(CLEAR_TEXT_PASSWORD));
    for messages in [short, tiny, oversized] {
        for chunk in [1, 64] {
            let (read, ended) = through_guard(&messages, chunk).await;
            assert!(ended.is_ok(), "{messages:?}, {chunk} at a time: {ended:?}");
            assert_eq!(read, messages, "passed unchanged");
        }
    }
}

/// Takes the next connection on `listener`, asks for its password in clear text, refuses it as a wrong password, and answers the password
/// it was sent.
async fn refuse_password(listener: &TcpListener) -> String {
    let (mut peer, _) = tokio::time::timeout(WITHIN, listener.accept()).await.expect("the client connects").unwrap();
    read_startup(&mut peer).await;
    peer.write_all(&frame(b'R', &CLEAR_TEXT_PASSWORD.to_be_bytes())).await.unwrap();
    let (kind, body) = read_message(&mut peer).await;
    assert_eq!(kind, b'p');
    let refusal = crate::session::pg_fake::fatal_response("28P01", "password authentication failed for user \"app\"");
    peer.write_all(&frame(b'E', &refusal)).await.unwrap();
    String::from_utf8(body.strip_suffix(&[0]).unwrap_or(&body).to_vec()).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_saved_password_is_not_sent_again() {
    for ai in [None, Some(claude())] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let world = World::new(FakeOwner::typing(&["the current one"]));
        let db = on_loopback(port);
        world.save(&db, PASSWORD);
        let upstream = world.upstream();
        let server = tokio::spawn(async move { [refuse_password(&listener).await, refuse_password(&listener).await] });
        for saved in [true, false] {
            let prepared = match &ai {
                None => upstream.prepare(&db, &CancelToken::default()),
                Some(ai) => upstream.prepare_for_ai(&db, &CancelToken::default(), ai),
            }
            .unwrap();
            let stream = upstream.connect(ID, Some(prepared.material)).stream.await.unwrap();
            let error = tokio::time::timeout(WITHIN, sign_in_with(stream, &password_of(&prepared).unwrap())).await.expect("the sign-in ends").unwrap_err();
            assert_eq!(error.code(), Some(&tokio_postgres::error::SqlState::INVALID_PASSWORD), "{error}");
            assert_eq!(upstream.wrong_password(&db, prepared.material), saved, "the refused password was the saved one: {saved}");
            if saved {
                assert_eq!(world.secrets.state(&KeychainLogins(&world.keys.inner), &db), crate::session::database_secrets::PasswordState::Refused);
            }
        }
        // The saved password went to the server once; the next sign-in asked the person instead of sending it again.
        assert_eq!(server.await.unwrap(), [PASSWORD.to_string(), "the current one".to_string()], "AI client: {ai:?}");
        assert_eq!(world.owner.questions(), ["Password for app on Orders (127.0.0.1:5432)".replace("5432", &port.to_string())]);
    }
}

#[test]
fn sign_ins_got_ready_together_ask_once() {
    let world = World::new(FakeOwner::typing(&[PASSWORD]));
    let mut upstream = world.upstream();
    let (gate, asked, owner) = (Gate::closed(), Gate::closed(), Arc::clone(&world.owner));
    let (for_owner, asked_for_owner) = (Arc::clone(&gate), Arc::clone(&asked));
    upstream.make_owner = Arc::new(move |_: &CancelToken, _: Option<&AiAsker>, _: Option<AuthDatabase>| -> Box<dyn Owner + Send> {
        Box::new(Waiting { inner: Arc::clone(&owner), gate: Arc::clone(&for_owner), asked: Arc::clone(&asked_for_owner) })
    });
    let db = on_loopback(5432);
    let (first, second) = std::thread::scope(|scope| {
        let first = scope.spawn(|| upstream.prepare(&db, &CancelToken::default()));
        // The first sign-in's question is open when the second finds no password either.
        asked.pass();
        let second = scope.spawn(|| upstream.prepare_for_ai(&db, &CancelToken::default(), &claude()));
        std::thread::sleep(Duration::from_millis(200));
        gate.release();
        (first.join().unwrap(), second.join().unwrap())
    });
    assert_eq!(password_of(&first.unwrap()).as_deref(), Some(PASSWORD));
    assert_eq!(password_of(&second.unwrap()).as_deref(), Some(PASSWORD), "the second has the first one's answer");
    assert_eq!(world.owner.asked().len(), 1, "asked once");
}

#[test]
fn a_question_that_went_unanswered_does_not_answer_for_the_next_sign_in() {
    let world = World::new(FakeOwner::answering(vec![Reply::Cancelled, Reply::Answer(Zeroizing::new(PASSWORD.into()))]));
    let upstream = world.upstream();
    let db = on_loopback(5432);
    let answers = std::thread::scope(|scope| {
        let first = scope.spawn(|| upstream.prepare(&db, &CancelToken::default()));
        let second = scope.spawn(|| upstream.prepare(&db, &CancelToken::default()));
        [first.join().unwrap(), second.join().unwrap()]
    });
    let mut answered: Vec<_> = answers.iter().map(|answer| answer.as_ref().map(password_of).map_err(Clone::clone)).collect();
    answered.sort_by_key(|answer| answer.is_ok());
    assert_eq!(answered, [Err(NotReady::Refused("No password was given for Orders.".into())), Ok(Some(PASSWORD.to_string()))]);
    assert_eq!(world.owner.asked().len(), 2, "the one that waited asked in its turn");
}

#[test]
fn a_way_through_a_host_is_opened_again_once_the_password_is_known() {
    let world = World::new(FakeOwner::typing(&[PASSWORD]));
    let mut upstream = world.upstream();
    let (gate, asked, owner) = (Gate::closed(), Gate::closed(), Arc::clone(&world.owner));
    let (for_owner, asked_for_owner) = (Arc::clone(&gate), Arc::clone(&asked));
    upstream.make_owner = Arc::new(move |_: &CancelToken, _: Option<&AiAsker>, _: Option<AuthDatabase>| -> Box<dyn Owner + Send> {
        Box::new(Waiting { inner: Arc::clone(&owner), gate: Arc::clone(&for_owner), asked: Arc::clone(&asked_for_owner) })
    });
    let mut db = SavedDatabase { network: DatabaseNetwork::Private, via_host: Some(ROUTE_HOST.into()), ..on_loopback(5432) };
    db.server.as_mut().unwrap().host = "db.example.com".into();
    let prepared = std::thread::scope(|scope| {
        let preparing = scope.spawn(|| upstream.prepare(&db, &CancelToken::default()));
        // The session to the host ends while the person is asked; the next one forwards from another port.
        asked.pass();
        world.link.end(0).lose();
        world.link.forwarding_from(40124);
        gate.release();
        preparing.join().unwrap()
    });
    let prepared = prepared.expect("the sign-in is got ready");
    assert_eq!(world.link.opened(), vec![ROUTE_HOST.to_string(), ROUTE_HOST.to_string()], "the session to the host was opened again");
    let targets = locked(&upstream.targets);
    let (material, target) = targets.get(ID).unwrap().last().unwrap();
    assert_eq!(*material, prepared.material);
    assert_eq!(target.endpoint.addrs, vec![std::net::SocketAddr::from(([127, 0, 0, 1], 40124))], "the port of the forward that lives");
}

// ---- The library as the store of saved passwords ----

/// What `FakeLibrary` answers.
#[derive(Clone, Copy)]
enum Holds {
    Locked,
    /// `PASSWORD`, saved for what the record names now, with this token.
    Saved(&'static str),
}

/// A store that syncs, as the library is, whose answer the test sets; its writes are recorded, not kept.
struct FakeLibrary {
    holds: Mutex<Holds>,
    calls: Mutex<Vec<&'static str>>,
}

impl FakeLibrary {
    fn holding(holds: Holds) -> Arc<FakeLibrary> {
        Arc::new(FakeLibrary { holds: Mutex::new(holds), calls: Mutex::default() })
    }
}

impl SavedLogins for Arc<FakeLibrary> {
    fn get(&self, db: &SavedDatabase) -> Result<SavedLogin, LoginError> {
        match *self.holds.lock().unwrap() {
            Holds::Locked => Err(LoginError::Locked),
            Holds::Saved(token) => {
                let binding = crate::sync::central::passwords::DatabaseBinding::of(db).unwrap();
                Ok(SavedLogin::Password { binding: binding.key(), tls: binding.tls, password: Zeroizing::new(PASSWORD.into()), token: token.into(), settled: true })
            }
        }
    }
    fn get_noninteractive(&self, db: &SavedDatabase) -> Result<SavedLogin, LoginError> {
        self.get(db)
    }
    fn set(&self, _: &SavedDatabase, _: &str) -> Result<(), String> {
        self.calls.lock().unwrap().push("set");
        Ok(())
    }
    fn remove(&self, _: &str) -> Result<(), String> {
        self.calls.lock().unwrap().push("remove");
        Ok(())
    }
    fn syncs(&self) -> bool {
        true
    }
    fn clean_up(&self, _: &str) {
        self.calls.lock().unwrap().push("clean_up");
    }
}

fn with_library(owner: FakeOwner, holds: Holds) -> World {
    World { library: Some(FakeLibrary::holding(holds)), ..World::new(owner) }
}

#[test]
fn a_locked_library_fails_the_sign_in_without_asking() {
    for ai in [None, Some(claude())] {
        let world = with_library(FakeOwner::typing(&[PASSWORD]), Holds::Locked);
        let db = on_loopback(5432);
        let upstream = world.upstream();
        let refused = match &ai {
            None => upstream.prepare(&db, &CancelToken::default()),
            Some(ai) => upstream.prepare_for_ai(&db, &CancelToken::default(), ai),
        }
        .err();
        assert_eq!(refused, Some(NotReady::Failed("Unlock your library to use its saved password.".into())), "AI client: {ai:?}");
        assert!(world.owner.asked().is_empty(), "no question was opened (AI client: {ai:?})");
        // A password kept in memory still works.
        world.secrets.remember(&db, Zeroizing::new("typed".into())).unwrap();
        let prepared = upstream.prepare(&db, &CancelToken::default()).unwrap();
        assert_eq!(password_of(&prepared).as_deref(), Some("typed"));
        assert!(world.owner.asked().is_empty());
    }
}

#[test]
fn an_answer_is_not_saved_over_a_synced_password() {
    let world = with_library(FakeOwner::typing(&["the current one"]), Holds::Saved("a"));
    let db = on_loopback(5432);
    let upstream = world.upstream();
    let prepared = upstream.prepare(&db, &CancelToken::default()).unwrap();
    assert_eq!(password_of(&prepared).as_deref(), Some(PASSWORD));
    assert!(upstream.wrong_password(&db, prepared.material), "the refused password was the library's");
    // The refused library password is not sent again: the person is asked, and the answer is kept in memory only.
    let prepared = upstream.prepare(&db, &CancelToken::default()).unwrap();
    assert_eq!(password_of(&prepared).as_deref(), Some("the current one"));
    assert_eq!(world.owner.asked().len(), 1);
    let calls = world.library.as_ref().unwrap().calls.lock().unwrap().clone();
    assert!(!calls.contains(&"set") && !calls.contains(&"remove"), "the library saw no write: {calls:?}");
    let prepared = upstream.prepare(&db, &CancelToken::default()).unwrap();
    assert_eq!(password_of(&prepared).as_deref(), Some("the current one"), "the answer is remembered");
    assert_eq!(world.owner.asked().len(), 1);
}

#[test]
fn an_answer_still_replaces_a_keychain_password() {
    let world = World::new(FakeOwner::typing(&["the current one"]));
    let db = on_loopback(5432);
    world.save(&db, PASSWORD);
    let upstream = world.upstream();
    let prepared = upstream.prepare(&db, &CancelToken::default()).unwrap();
    assert!(upstream.wrong_password(&db, prepared.material));
    let prepared = upstream.prepare(&db, &CancelToken::default()).unwrap();
    assert_eq!(password_of(&prepared).as_deref(), Some("the current one"));
    assert_eq!(world.keys.inner.entry(&crate::session::database_secrets::login_account(ID)), None, "the keychain let go of the refused one");
    assert_eq!(world.secrets.state(&KeychainLogins(&world.keys.inner), &db), PasswordState::Remembered);
}
