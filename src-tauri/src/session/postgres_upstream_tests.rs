//! `PostgresUpstream` tried against this device's passwords in a keychain of the test's own, a scripted person, scripted sessions to the
//! library's hosts and a fake PostgreSQL server on a loopback port; `ClearTextGuard` against scripted server messages.

use super::*;
use crate::error::AppError;
use crate::session::database_upstream::tests::{library, soon, FakeLink};
use crate::session::pg_fake::frame;
use crate::session::testing::FakeOwner;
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
    interactive_reads: Mutex<usize>,
}

impl Keychain for Keys {
    fn get(&self, account: &str) -> Result<Option<String>, AppError> {
        *self.interactive_reads.lock().unwrap() += 1;
        self.inner.get(account)
    }
    fn get_noninteractive(&self, account: &str) -> Result<Option<String>, AppError> {
        if self.locked {
            return Err(AppError::Other("needs interaction: the keychain is locked".into()));
        }
        self.inner.get_noninteractive(account)
    }
    fn set(&self, account: &str, secret: &str) -> Result<(), AppError> {
        self.inner.set(account, secret)
    }
    fn delete(&self, account: &str) -> Result<(), AppError> {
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
    made: Arc<Mutex<Vec<(Option<AiAsker>, Option<SignInTo>)>>>,
}

impl World {
    fn new(owner: FakeOwner) -> World {
        World::with_keys(owner, Keys::default())
    }

    fn with_keys(owner: FakeOwner, keys: Keys) -> World {
        World { owner: Arc::new(owner), keys: Arc::new(keys), secrets: Arc::default(), link: Arc::new(FakeLink::new()), made: Arc::default() }
    }

    fn upstream(&self) -> PostgresUpstream {
        let (owner, made) = (Arc::clone(&self.owner), Arc::clone(&self.made));
        PostgresUpstream {
            link: Arc::clone(&self.link) as Arc<dyn HostLink>,
            library: Arc::new(|| -> Result<SyncStateV3, String> { Ok(library()) }),
            secrets: Arc::clone(&self.secrets),
            keychain: Arc::clone(&self.keys) as Arc<dyn Keychain>,
            make_owner: Arc::new(move |_: &CancelToken, ai: Option<&AiAsker>, sign_in_to: Option<SignInTo>| -> Box<dyn Owner + Send> {
                made.lock().unwrap().push((ai.cloned(), sign_in_to));
                Box::new(Shared(Arc::clone(&owner)))
            }),
            reaches: Mutex::default(),
            targets: Mutex::default(),
            tls: Arc::default(),
            prepared: AtomicU64::new(1),
        }
    }

    /// Saves `password` for `db` in the keychain, as the database's settings do.
    fn save(&self, db: &SavedDatabase, password: &str) {
        DatabaseSecrets::new().store(&self.keys.inner, db, Zeroizing::new(password.into()), true).unwrap();
    }
}

/// The password a connection got ready with, as plain text.
fn password_of(prepared: &Prepared) -> Option<String> {
    prepared.password.as_ref().map(|password| password.to_string())
}

fn claude() -> AiAsker {
    AiAsker { client: "Claude".into(), unreviewed: None, grant: None }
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
    assert!(world.made.lock().unwrap().contains(&(None, Some(SignInTo::Database))));
    // Remembered in memory only: nothing is written to the keychain.
    assert_eq!(world.keys.inner.entry(&crate::session::database_secrets::login_account(ID)), None);
    assert_eq!(world.secrets.state(&world.keys.inner, &db), crate::session::database_secrets::PasswordState::Remembered);

    // Refused as a wrong password, it is dropped: the person is asked again.
    upstream.wrong_password(&db);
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
        assert_eq!(world.secrets.password(&world.keys.inner, &db).unwrap(), None, "nothing is remembered");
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
    assert!(made.contains(&(Some(claude()), Some(SignInTo::Database))));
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
    let world = World::new(FakeOwner::default());
    let mut db = SavedDatabase { network: DatabaseNetwork::Private, via_host: Some(ROUTE_HOST.into()), ..on_loopback(5432) };
    db.server.as_mut().unwrap().host = "db.example.com".into();
    world.save(&db, PASSWORD);
    let upstream = world.upstream();
    upstream.prepare_for_ai(&db, &CancelToken::default(), &claude()).unwrap();
    assert_eq!(world.link.opened(), vec![ROUTE_HOST.to_string()]);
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
    let config = {
        let mut config = tokio_postgres::Config::new();
        config.user("app").password(PASSWORD).dbname("orders");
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
    locked(&upstream.targets).get_mut(ID).unwrap().endpoint.private = false;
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
