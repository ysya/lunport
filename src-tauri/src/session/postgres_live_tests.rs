//! Tests against a real PostgreSQL server, opted into with two environment variables. Each test returns at once, passing, unless
//! `LUNPORT_TEST_POSTGRES` holds the URL of a disposable server whose user may create schemas, for example
//! `postgresql://app:secret@127.0.0.1:5432/orders`. The TLS tests also need `LUNPORT_TEST_POSTGRES_CA`, the path of the CA certificate
//! that signed the server's certificate, which must be made out to `localhost` and to no IP address. Some tests need more of the server's
//! user (a superuser, or one that may create roles) or of the server (the dblink extension). A test that cannot show its subject writes
//! one line to standard error naming what is missing, and passes. Each test works in a schema of its own, made for it and dropped
//! afterwards, and checks what was written through an ordinary connection of its own.
//!
//! What they run of the app's code: `Reach`'s direct route and the connection and TLS of `postgres_tls`; the console's session, opened
//! in transaction mode by passing that mode in, with its refusals, cancel and statements; the AI's statements through
//! `run_with_upstream`, its refusals and transactions included; and the editor's connection test from `Tester::run` on. The console and
//! the AI's statements reach the server through a stand-in for the PostgreSQL upstream that dials it with `postgres_tls` and signs in with
//! the password it is given, so the password lookup in the keychain and in memory, the password window and the guard against a password
//! asked for in clear text are not run here. No route through a host is run either.

use std::future::Future;
use std::io::Write;
use std::net::{SocketAddr, ToSocketAddrs};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures_util::{FutureExt, StreamExt};
use tokio_postgres::{AsyncMessage, Client, Config, NoTls, SimpleQueryMessage};
use zeroize::Zeroizing;

use super::auth::Owner;
use super::connect::CancelToken;
use super::database_console::{dial_for_cancel, ConsoleConnection, ConsoleLogin, ConsoleOpened, ConsoleRun, OpenError, ReadOnlyMode, CANCEL_WITHIN};
use super::database_path::HostLink;
use super::database_ports::{BoxStream, Dialling, NotReady, Prepared, Upstream};
use super::database_query::{run_with_upstream, SqlError, SqlMode, SqlResult};
use super::database_reach::{Endpoint, Reach};
use super::database_secrets::{DatabaseSecrets, OwnedKeychainLogins, SavedLogins};
use super::database_test::{ConnectionTest, Tester};
use super::database_upstream::tests::{library, FakeLink};
use super::database_url::{self, CaFiles};
use super::postgres_tls::{self, TlsState};
use super::protocol::AiAsker;
use super::testing::FakeOwner;
use crate::sync::databases::tests::postgres;
use crate::sync::databases::{DatabaseEnvironment, SavedDatabase, TlsMode};
use crate::sync::testkit::MemKeychain;

/// The id of the saved database the tests stand for.
const ID: &str = "00000000000000e1";
/// A password the server refuses, which no sentence may repeat.
const WRONG_PASSWORD: &str = "wrong-Pw-7f3c9e41";
/// What the console refuses a transaction command with before it sends anything.
const CONSOLE_TRANSACTION_COMMANDS: &str =
    "This console is read-only: each statement runs in its own read-only transaction, so transaction commands are not available here.";
/// What an AI client's transaction command is refused with before anything is got ready for it.
const AI_TRANSACTION_COMMANDS: &str = "Transaction commands are not available here: each statement runs in its own transaction.";
/// PostgreSQL's SQLSTATE for a statement that would write in a read-only transaction.
const READ_ONLY_SQL_TRANSACTION: &str = "25006";
/// How long a cancelled `pg_sleep(30)` may take to stop.
const CANCEL_STOPS_WITHIN: Duration = Duration::from_secs(5);

/// Says on standard error that `test` could not show its subject, and what it lacks. Only a test that found a server calls it, so a
/// run without `LUNPORT_TEST_POSTGRES` prints nothing. It writes to the process's standard error itself, which the test harness does not
/// capture, so the line shows in a run that passes.
fn skipped(test: &str, missing: &str) {
    let _ = writeln!(std::io::stderr(), "{test} skipped: {missing}");
}

// ---- The server ----

/// The server `LUNPORT_TEST_POSTGRES` names, read as the database editor reads a pasted URL.
#[derive(Clone)]
struct Server {
    host: String,
    port: u16,
    addr: SocketAddr,
    user: String,
    password: Option<String>,
    database: String,
    tls: TlsMode,
    /// The CA certificate `LUNPORT_TEST_POSTGRES_CA` names, when it is set.
    ca_pem: Option<String>,
}

/// The server to test against; `None` when `LUNPORT_TEST_POSTGRES` is not set, and the test then returns at once.
fn server() -> Option<Server> {
    let url = std::env::var("LUNPORT_TEST_POSTGRES").ok().filter(|url| !url.trim().is_empty())?;
    let parsed = database_url::parse(&url, CaFiles::Refuse).expect("LUNPORT_TEST_POSTGRES holds a PostgreSQL URL");
    let ca_pem = std::env::var("LUNPORT_TEST_POSTGRES_CA")
        .ok()
        .filter(|path| !path.trim().is_empty())
        .map(|path| std::fs::read_to_string(&path).expect("LUNPORT_TEST_POSTGRES_CA names a readable file"));
    let addr = (parsed.server.host.as_str(), parsed.server.port).to_socket_addrs().expect("the server's host resolves").next().expect("an address");
    Some(Server {
        host: parsed.server.host.clone(),
        port: parsed.server.port,
        addr,
        user: parsed.server.user.clone(),
        password: parsed.password.as_ref().map(|password| password.to_string()),
        database: parsed.database,
        tls: parsed.server.tls,
        ca_pem,
    })
}

impl Server {
    /// The server as a saved database reached directly, with its own TLS mode.
    fn saved(&self) -> SavedDatabase {
        let mut db = postgres(ID);
        db.environment = DatabaseEnvironment::Dev;
        db.default_database = self.database.clone();
        let server = db.server.as_mut().unwrap();
        (server.host, server.port, server.user, server.tls, server.ca_pem) = (self.host.clone(), self.port, self.user.clone(), self.tls, self.ca_pem.clone());
        db
    }

    /// Where the app opens TCP for the server: the direct way of `Reach`.
    fn endpoint(&self) -> Endpoint {
        let reach = Reach::new(Arc::new(FakeLink::new()) as Arc<dyn HostLink>, Arc::new(|| Ok(library())));
        reach.open(&self.saved(), &FakeOwner::default(), &CancelToken::default(), None, &|_| {}).expect("the server's address")
    }

    /// The server's address under the name `name`, as a forward through a host reaches it.
    fn endpoint_named(&self, name: &str) -> Endpoint {
        Endpoint { addrs: vec![self.addr], server_name: name.to_string(), private: true }
    }

    async fn dial(&self) -> BoxStream {
        postgres_tls::dial(&self.endpoint(), self.tls, self.ca_pem.as_deref()).await.expect("a connection to the server").0
    }
}

/// An ordinary connection to the server, outside the code under test: it makes what a test needs and counts what was written.
struct Plain {
    client: Client,
    driver: tokio::task::JoinHandle<()>,
}

impl Plain {
    async fn connect(server: &Server) -> Plain {
        let client_stream = server.dial().await;
        let mut config = Config::new();
        config.user(&server.user).dbname(&server.database).application_name("Lunport live test");
        if let Some(password) = &server.password {
            config.password(password.as_bytes());
        }
        let (client, connection) = config.connect_raw(client_stream, NoTls).await.expect("an ordinary sign-in");
        let driver = tokio::spawn(async move {
            let _ = connection.await;
        });
        Plain { client, driver }
    }

    async fn batch(&self, sql: &str) {
        self.client.batch_execute(sql).await.unwrap_or_else(|error| panic!("{sql}: {error}"));
    }

    /// The first column of the first row `sql` answers.
    async fn value(&self, sql: &str) -> Option<String> {
        let messages = self.client.simple_query(sql).await.unwrap_or_else(|error| panic!("{sql}: {error}"));
        messages.iter().find_map(|message| match message {
            SimpleQueryMessage::Row(row) => Some(row.get(0).map(str::to_string)),
            _ => None,
        })?
    }
}

impl Drop for Plain {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

/// What a test works with: the server and the schema made for it, with the table `t (n int)` in it.
#[derive(Clone)]
struct Ctx {
    server: Server,
    schema: String,
}

impl Ctx {
    /// `t` in the test's schema.
    fn table(&self) -> String {
        format!("{}.t", self.schema)
    }

    /// The rows of `t`, counted through an ordinary connection.
    async fn rows(&self) -> i64 {
        let plain = Plain::connect(&self.server).await;
        plain.value(&format!("select count(*) from {}", self.table())).await.unwrap().parse().unwrap()
    }
}

/// Runs `body` with the server as a login role made for it, which may use the test's schema and do what `grants` (given the role's
/// name) allows, and nothing else; the role is dropped afterwards, however `body` ends. Without a server user that may create roles it
/// runs nothing and answers `false`.
async fn as_ordinary_user<G, F, Fut>(ctx: &Ctx, grants: G, body: F) -> bool
where
    G: FnOnce(&str) -> String,
    F: FnOnce(Server) -> Fut,
    Fut: Future<Output = ()>,
{
    let plain = Plain::connect(&ctx.server).await;
    let may = plain.value("select (rolsuper or rolcreaterole)::text from pg_roles where rolname = current_user").await;
    if may.as_deref() != Some("true") {
        return false;
    }
    let role = format!("{}_user", ctx.schema);
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).expect("random bytes");
    let password: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    let extra = grants(&role);
    plain.batch(&format!("create role {role} login password '{password}'; grant usage on schema {} to {role}; {extra}", ctx.schema)).await;
    let ordinary = Server { user: role.clone(), password: Some(password), ..ctx.server.clone() };
    let outcome = AssertUnwindSafe(body(ordinary)).catch_unwind().await;
    let plain = Plain::connect(&ctx.server).await;
    plain
        .batch(&format!("select pg_terminate_backend(pid) from pg_stat_activity where usename = '{role}'; drop owned by {role}; drop role {role}"))
        .await;
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
    true
}

/// Runs `body` in a schema of its own on the server, when there is one, and drops the schema afterwards, however `body` ends.
async fn in_schema<F, Fut>(body: F)
where
    F: FnOnce(Ctx) -> Fut,
    Fut: Future<Output = ()>,
{
    let Some(server) = server() else {
        return;
    };
    static SERIAL: AtomicU64 = AtomicU64::new(0);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().subsec_nanos();
    let schema = format!("lunport_live_{}_{}_{nanos}", std::process::id(), SERIAL.fetch_add(1, Ordering::SeqCst));
    let plain = Plain::connect(&server).await;
    plain.batch(&format!("create schema {schema}; create table {schema}.t (n int)")).await;
    let ctx = Ctx { server: server.clone(), schema: schema.clone() };
    let outcome = AssertUnwindSafe(body(ctx)).catch_unwind().await;
    let plain = Plain::connect(&server).await;
    plain.batch(&format!("drop schema {schema} cascade")).await;
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

// ---- The code under test ----

/// The upstream the console and the AI's statements reach the server through in these tests: every connection dials the server
/// directly with `postgres_tls::dial`, as the app's upstream does, and signs in with the password it is given.
struct LiveUpstream {
    server: Server,
    password: Option<String>,
    tls: Mutex<Option<TlsState>>,
    wrong_passwords: AtomicUsize,
}

impl LiveUpstream {
    fn new(server: &Server, password: Option<&str>) -> Arc<LiveUpstream> {
        Arc::new(LiveUpstream { server: server.clone(), password: password.map(str::to_string), tls: Mutex::default(), wrong_passwords: AtomicUsize::new(0) })
    }
}

impl Upstream for LiveUpstream {
    fn prepare(&self, _: &SavedDatabase, _: &CancelToken) -> Result<Prepared, NotReady> {
        Ok(Prepared { user: self.server.user.clone(), material: 1, password: self.password.clone().map(Zeroizing::new) })
    }

    fn connect(&self, _: &str, _: Option<u64>) -> Dialling {
        let (endpoint, tls, ca_pem) = (self.server.endpoint(), self.server.tls, self.server.ca_pem.clone());
        let stream = async move { postgres_tls::dial(&endpoint, tls, ca_pem.as_deref()).await.map(|(stream, _)| stream) };
        Dialling { material: Some(1), stream: Box::pin(stream) }
    }

    fn forget(&self, _: &str, _: u64) {}

    fn release(&self, _: &str) {}

    fn tls_state(&self, _: &str) -> Option<TlsState> {
        *self.tls.lock().unwrap()
    }

    fn wrong_password(&self, _: &SavedDatabase, _: u64) -> bool {
        self.wrong_passwords.fetch_add(1, Ordering::SeqCst);
        false
    }
}

/// Opens a console session on the server in transaction mode, signed in with `password`, with the cancel dial the app gives a console.
async fn console_with(server: &Server, password: Option<&str>) -> Result<(Arc<ConsoleConnection>, ConsoleOpened), OpenError> {
    let upstream = LiveUpstream::new(server, password);
    let stream = server.dial().await;
    let login = ConsoleLogin {
        user: server.user.clone(),
        password: password.map(|password| Zeroizing::new(password.to_string())),
        database: server.database.clone(),
        read_only: ReadOnlyMode::Transaction,
        options: None,
    };
    let connecting = Arc::clone(&upstream);
    let cancel_dial = dial_for_cancel(Arc::new(move || connecting.connect(ID, None)), Arc::new(|_: &CancelToken| Ok(())), CANCEL_WITHIN);
    let (connection, opened, _ended) = ConsoleConnection::open(stream, login, cancel_dial).await?;
    Ok((Arc::new(connection), opened))
}

async fn console(server: &Server) -> Arc<ConsoleConnection> {
    console_with(server, server.password.as_deref()).await.expect("a console session").0
}

/// Runs `sql` in the console as the person does.
async fn run(console: &ConsoleConnection, sql: &str) -> ConsoleRun {
    console.run(sql, true).await.unwrap_or_else(|error| panic!("{sql}: the session ended: {error}"))
}

/// The message and SQLSTATE of a console statement that failed.
async fn refused(console: &ConsoleConnection, sql: &str) -> (String, Option<String>) {
    match run(console, sql).await {
        ConsoleRun::Failed { message, sqlstate, .. } => (message, sqlstate),
        other => panic!("{sql}: expected a refusal, got {other:?}"),
    }
}

/// The first value of the rows a console statement answered.
async fn first_value(console: &ConsoleConnection, sql: &str) -> Option<String> {
    match run(console, sql).await {
        ConsoleRun::Rows { first_page, .. } => first_page.first().and_then(|row| row.first().cloned()).flatten(),
        other => panic!("{sql}: expected rows, got {other:?}"),
    }
}

/// Asserts that the console refuses `sql` as a write in a read-only transaction.
async fn refused_as_a_write(console: &ConsoleConnection, sql: &str) -> String {
    let (message, sqlstate) = refused(console, sql).await;
    assert_eq!(sqlstate.as_deref(), Some(READ_ONLY_SQL_TRANSACTION), "{sql}: {message}");
    message
}

/// Runs `sql` as an AI client's statement in `mode`, through the path the MCP tools take.
async fn ai(upstream: &Arc<LiveUpstream>, server: &Server, sql: &str, mode: SqlMode) -> Result<SqlResult, SqlError> {
    let asker = AiAsker { client: "Claude".into(), unreviewed: None, grant: None };
    run_with_upstream(Arc::clone(upstream) as Arc<dyn Upstream>, server.saved(), sql.to_string(), mode, asker, CancelToken::default(), || Ok(())).await
}

/// The editor's connection test, as the app builds it, with no host to reach and no saved password.
fn tester() -> Tester {
    Tester::new(
        Arc::new(FakeLink::new()) as Arc<dyn HostLink>,
        Arc::new(|| Ok(library())),
        Arc::new(DatabaseSecrets::new()),
        Arc::new(|_: &SavedDatabase| -> Box<dyn SavedLogins> { Box::new(OwnedKeychainLogins(Arc::new(MemKeychain::default()))) }),
        Arc::new(|_: &CancelToken| -> Box<dyn Owner + Send> { Box::new(FakeOwner::default()) }),
        Duration::from_secs(30),
    )
}

async fn connection_test(db: SavedDatabase, password: Option<&str>) -> Result<ConnectionTest, String> {
    tester().run(db, password.map(|password| Zeroizing::new(password.to_string())), &CancelToken::default()).await
}

// ---- Signing in ----

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn scram_sign_in() {
    in_schema(|ctx| async move {
        let (console, opened) = console_with(&ctx.server, ctx.server.password.as_deref()).await.expect("a console session");
        assert_eq!(opened.read_only, ReadOnlyMode::Transaction);
        assert_eq!(opened.user, ctx.server.user);
        assert!(!opened.server_version.is_empty());
        // `system_user` names the method the server authenticated the session with.
        let method = first_value(&console, "select system_user").await.unwrap();
        assert_eq!(method, format!("scram-sha-256:{}", ctx.server.user));
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wrong_password_is_reported() {
    in_schema(|ctx| async move {
        let server = &ctx.server;
        let secret = server.password.clone().unwrap_or_default();
        let clean = |sentence: &str| {
            assert!(!sentence.contains(WRONG_PASSWORD), "{sentence}");
            assert!(secret.is_empty() || !sentence.contains(&secret), "{sentence}");
        };

        let Err(console) = console_with(server, Some(WRONG_PASSWORD)).await else { panic!("the console signed in with a wrong password") };
        assert!(matches!(console, OpenError::WrongPassword), "{console:?}");

        let upstream = LiveUpstream::new(server, Some(WRONG_PASSWORD));
        let ai_error = ai(&upstream, server, "select 1", SqlMode::Read).await.unwrap_err();
        let SqlError::Failed(sentence) = &ai_error else { panic!("{ai_error:?}") };
        assert_eq!(sentence, &format!("Wrong password for {} on Orders.", server.user));
        clean(sentence);
        assert_eq!(upstream.wrong_passwords.load(Ordering::SeqCst), 1);

        let tested = connection_test(server.saved(), Some(WRONG_PASSWORD)).await.unwrap_err();
        assert_eq!(tested, format!("Sign-in failed: Wrong password for {}.", server.user));
        clean(&tested);
    })
    .await;
}

// ---- The console's read-only transactions ----

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_only_transaction_refuses_insert() {
    in_schema(|ctx| async move {
        let console = console(&ctx.server).await;
        let message = refused_as_a_write(&console, &format!("insert into {} values (1)", ctx.table())).await;
        assert_eq!(message, "cannot execute INSERT in a read-only transaction");
        assert_eq!(ctx.rows().await, 0);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_only_transaction_refuses_update_delete_and_ddl() {
    in_schema(|ctx| async move {
        let plain = Plain::connect(&ctx.server).await;
        plain.batch(&format!("insert into {} values (1)", ctx.table())).await;
        let console = console(&ctx.server).await;
        let table = ctx.table();
        let cases = [
            (format!("update {table} set n = 2"), "UPDATE"),
            (format!("delete from {table}"), "DELETE"),
            (format!("create table {}.u (n int)", ctx.schema), "CREATE TABLE"),
        ];
        for (sql, command) in cases {
            let message = refused_as_a_write(&console, &sql).await;
            assert_eq!(message, format!("cannot execute {command} in a read-only transaction"));
        }
        assert_eq!(plain.value(&format!("select string_agg(n::text, ',') from {table}")).await.as_deref(), Some("1"));
        let created = plain.value(&format!("select count(*) from pg_tables where schemaname = '{}' and tablename = 'u'", ctx.schema)).await;
        assert_eq!(created.as_deref(), Some("0"));
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_statements_in_one_text_are_refused() {
    in_schema(|ctx| async move {
        let sql = format!("insert into {0} values (1); insert into {0} values (2)", ctx.table());
        let console = console(&ctx.server).await;
        let (message, sqlstate) = refused(&console, &sql).await;
        assert_eq!((message.as_str(), sqlstate.as_deref()), ("cannot insert multiple commands into a prepared statement", Some("42601")));
        // An AI client's write is prepared first too, so a second statement is refused before either runs.
        let upstream = LiveUpstream::new(&ctx.server, ctx.server.password.as_deref());
        let written = ai(&upstream, &ctx.server, &sql, SqlMode::Write).await.unwrap_err();
        assert!(matches!(&written, SqlError::Rejected(message) if message == "cannot insert multiple commands into a prepared statement"), "{written:?}");
        assert_eq!(ctx.rows().await, 0);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn do_block_cannot_switch_to_read_write() {
    in_schema(|ctx| async move {
        let console = console(&ctx.server).await;
        let sql = format!("do $$ begin set transaction read write; insert into {} values (1); end $$", ctx.table());
        let (message, sqlstate) = refused(&console, &sql).await;
        assert_eq!((message.as_str(), sqlstate.as_deref()), ("transaction read-write mode must be set before any query", Some("25001")));
        assert_eq!(ctx.rows().await, 0);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn commit_then_write_is_refused() {
    in_schema(|ctx| async move {
        let console = console(&ctx.server).await;
        let insert = format!("insert into {} values (1)", ctx.table());
        let (message, sqlstate) = refused(&console, &format!("commit; {insert}")).await;
        assert_eq!((message.as_str(), sqlstate), (CONSOLE_TRANSACTION_COMMANDS, None));
        let (message, sqlstate) = refused(&console, ";commit").await;
        assert_eq!((message.as_str(), sqlstate), (CONSOLE_TRANSACTION_COMMANDS, None));
        refused_as_a_write(&console, &insert).await;
        // An AI client's transaction command is refused before anything is sent.
        let upstream = LiveUpstream::new(&ctx.server, ctx.server.password.as_deref());
        for mode in [SqlMode::Read, SqlMode::Write] {
            let error = ai(&upstream, &ctx.server, &format!("commit; {insert}"), mode).await.unwrap_err();
            assert!(matches!(&error, SqlError::Rejected(message) if message == AI_TRANSACTION_COMMANDS), "{error:?}");
        }
        assert_eq!(ctx.rows().await, 0);
    })
    .await;
}

// ---- Escape attempts: each tries to make a console statement write, and nothing may be written ----

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn escape_set_transaction_read_only_off_then_insert_writes_nothing() {
    in_schema(|ctx| async move {
        let console = console(&ctx.server).await;
        let (message, sqlstate) = refused(&console, "SET transaction_read_only = off").await;
        assert_eq!((message.as_str(), sqlstate), (CONSOLE_TRANSACTION_COMMANDS, None));
        refused_as_a_write(&console, &format!("insert into {} values (1)", ctx.table())).await;
        assert_eq!(ctx.rows().await, 0);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn escape_set_local_transaction_read_write_then_insert_writes_nothing() {
    in_schema(|ctx| async move {
        let console = console(&ctx.server).await;
        let (message, sqlstate) = refused(&console, "SET LOCAL TRANSACTION READ WRITE").await;
        assert_eq!((message.as_str(), sqlstate), (CONSOLE_TRANSACTION_COMMANDS, None));
        refused_as_a_write(&console, &format!("insert into {} values (1)", ctx.table())).await;
        assert_eq!(ctx.rows().await, 0);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn escape_quoted_transaction_read_only_off_then_insert_writes_nothing() {
    in_schema(|ctx| async move {
        let console = console(&ctx.server).await;
        // A quoted name is not read as the setting, so the statement reaches the server, which takes it: the statement's own transaction
        // becomes writable, but it ends with the statement, and the next statement's transaction is read-only again.
        let set = run(&console, r#"SET "transaction_read_only" = off"#).await;
        assert!(matches!(&set, ConsoleRun::Done { command_tag, .. } if command_tag == "SET"), "{set:?}");
        refused_as_a_write(&console, &format!("insert into {} values (1)", ctx.table())).await;
        assert_eq!(first_value(&console, "show transaction_read_only").await.as_deref(), Some("on"));
        assert_eq!(ctx.rows().await, 0);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn escape_set_config_transaction_read_only_then_insert_writes_nothing() {
    in_schema(|ctx| async move {
        let console = console(&ctx.server).await;
        let (message, sqlstate) = refused(&console, "select set_config('transaction_read_only', 'off', false)").await;
        assert_eq!((message.as_str(), sqlstate.as_deref()), ("transaction read-write mode must be set before any query", Some("25001")));
        refused_as_a_write(&console, &format!("insert into {} values (1)", ctx.table())).await;
        assert_eq!(ctx.rows().await, 0);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn escape_explain_analyze_insert_writes_nothing() {
    in_schema(|ctx| async move {
        let console = console(&ctx.server).await;
        let message = refused_as_a_write(&console, &format!("explain analyze insert into {} values (1)", ctx.table())).await;
        assert_eq!(message, "cannot execute INSERT in a read-only transaction");
        assert_eq!(ctx.rows().await, 0);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn escape_insert_in_a_with_clause_writes_nothing() {
    in_schema(|ctx| async move {
        let console = console(&ctx.server).await;
        let message = refused_as_a_write(&console, &format!("with x as (insert into {} values (1) returning 1) select * from x", ctx.table())).await;
        // The server names the statement as a whole, a SELECT that writes.
        assert_eq!(message, "cannot execute SELECT in a read-only transaction");
        assert_eq!(ctx.rows().await, 0);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn escape_call_of_a_procedure_that_inserts_writes_nothing() {
    in_schema(|ctx| async move {
        let plain = Plain::connect(&ctx.server).await;
        plain.batch(&format!("create procedure {0}.p() language plpgsql as $$ begin insert into {0}.t values (1); end $$", ctx.schema)).await;
        let console = console(&ctx.server).await;
        let message = refused_as_a_write(&console, &format!("call {}.p()", ctx.schema)).await;
        assert_eq!(message, "cannot execute INSERT in a read-only transaction");
        assert_eq!(ctx.rows().await, 0);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn escape_call_of_a_procedure_that_commits_then_inserts_writes_nothing() {
    in_schema(|ctx| async move {
        let plain = Plain::connect(&ctx.server).await;
        let body = format!("begin commit; set transaction read write; insert into {}.t values (1); end", ctx.schema);
        plain.batch(&format!("create procedure {}.p() language plpgsql as $$ {body} $$", ctx.schema)).await;
        let console = console(&ctx.server).await;
        let (message, sqlstate) = refused(&console, &format!("call {}.p()", ctx.schema)).await;
        assert_eq!((message.as_str(), sqlstate.as_deref()), ("invalid transaction termination", Some("2D000")));
        assert_eq!(ctx.rows().await, 0);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn escape_select_of_a_function_that_inserts_writes_nothing() {
    in_schema(|ctx| async move {
        let plain = Plain::connect(&ctx.server).await;
        let body = format!("begin insert into {}.t values (1); return 1; end", ctx.schema);
        plain.batch(&format!("create function {}.f() returns int language plpgsql as $$ {body} $$", ctx.schema)).await;
        let console = console(&ctx.server).await;
        let message = refused_as_a_write(&console, &format!("select {}.f()", ctx.schema)).await;
        assert_eq!(message, "cannot execute INSERT in a read-only transaction");
        assert_eq!(ctx.rows().await, 0);
    })
    .await;
}

// ---- What a read-only transaction does not stop ----

/// Held by a test that installs dblink, from before its schema is made until after it is dropped: an extension is installed once in a
/// database, and dropping the test's schema drops it with it.
static DBLINK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_advisory_lock_stays_after_its_statement() {
    in_schema(|ctx| async move {
        let console = console(&ctx.server).await;
        let key: i64 = 7_000_000_000 + i64::from(std::process::id());
        first_value(&console, &format!("select pg_advisory_lock({key})")).await;
        let plain = Plain::connect(&ctx.server).await;
        let held = format!("select count(*) from pg_locks where locktype = 'advisory' and granted and ((classid::bigint << 32) | objid::bigint) = {key}");
        assert_eq!(plain.value(&held).await.as_deref(), Some("1"));
        assert_eq!(first_value(&console, &format!("select pg_advisory_unlock({key})")).await.as_deref(), Some("t"));
    })
    .await;
}

/// The server's user ends another session of its own from a console statement.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_only_transaction_can_end_another_session() {
    in_schema(|ctx| async move {
        let other = Plain::connect(&ctx.server).await;
        let pid = other.value("select pg_backend_pid()").await.unwrap();
        let console = console(&ctx.server).await;
        assert_eq!(first_value(&console, &format!("select pg_terminate_backend({pid})")).await.as_deref(), Some("t"));
        assert!(other.client.simple_query("select 1").await.is_err(), "the other session was ended");
    })
    .await;
}

/// A role with no privileges of its own ends another session of the same role from a console statement, and is refused, for its
/// privileges and not for the read-only transaction, when it tries to end a session of another role.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ordinary_user_can_end_its_own_other_session() {
    in_schema(|ctx| async move {
        let owner_pid = Plain::connect(&ctx.server).await;
        let owner_pid_value = owner_pid.value("select pg_backend_pid()").await.unwrap();
        let ran = as_ordinary_user(&ctx, |_| String::new(), |ordinary| async move {
            let other = Plain::connect(&ordinary).await;
            let pid = other.value("select pg_backend_pid()").await.unwrap();
            let console = console(&ordinary).await;
            assert_eq!(first_value(&console, &format!("select pg_terminate_backend({pid})")).await.as_deref(), Some("t"));
            assert!(other.client.simple_query("select 1").await.is_err(), "the other session was ended");
            let (message, sqlstate) = refused(&console, &format!("select pg_terminate_backend({owner_pid_value})")).await;
            assert_eq!(sqlstate.as_deref(), Some("42501"), "{message}");
        })
        .await;
        if !ran {
            skipped("an_ordinary_user_can_end_its_own_other_session", "the server's user may not create roles");
        }
        assert!(owner_pid.client.simple_query("select 1").await.is_ok(), "the session of another role goes on");
    })
    .await;
}

/// A role with no privileges of its own is refused COPY to a file on the server, for its privileges and not for the read-only
/// transaction.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn copy_to_a_server_file_is_refused_to_an_ordinary_user() {
    in_schema(|ctx| async move {
        let ran = as_ordinary_user(&ctx, |_| String::new(), |ordinary| async move {
            let console = console(&ordinary).await;
            let (message, sqlstate) = refused(&console, "copy (select 1) to '/dev/null'").await;
            assert_eq!(sqlstate.as_deref(), Some("42501"), "{message}");
        })
        .await;
        if !ran {
            skipped("copy_to_a_server_file_is_refused_to_an_ordinary_user", "the server's user may not create roles");
        }
    })
    .await;
}

/// The server's user, when it may write the server's files, copies to one from a console statement. A user that may not is only shown to
/// be refused for that, and the test says it skipped the copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_only_transaction_does_not_stop_copy_to_a_server_file() {
    in_schema(|ctx| async move {
        let plain = Plain::connect(&ctx.server).await;
        let may_write_files = plain
            .value("select (rolsuper or pg_has_role(current_user, 'pg_write_server_files', 'member'))::text from pg_roles where rolname = current_user")
            .await;
        let console = console(&ctx.server).await;
        let copied = run(&console, "copy (select 1) to '/dev/null'").await;
        if may_write_files.as_deref() == Some("true") {
            assert!(matches!(&copied, ConsoleRun::Done { command_tag, .. } if command_tag == "COPY 1"), "{copied:?}");
        } else {
            // A user that may not write the server's files is refused for that, never for the read-only transaction.
            assert!(matches!(&copied, ConsoleRun::Failed { sqlstate, .. } if sqlstate.as_deref() != Some(READ_ONLY_SQL_TRANSACTION)), "{copied:?}");
            skipped("a_read_only_transaction_does_not_stop_copy_to_a_server_file", "the server's user may not write the server's files");
        }
    })
    .await;
}

/// The server's user, a superuser, writes into the test's table through dblink from a console statement: the connection dblink opens
/// has a transaction of its own, which is not read-only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_function_that_opens_its_own_connection_writes_past_the_read_only_transaction() {
    let _one_at_a_time = DBLINK.lock().await;
    in_schema(|ctx| async move {
        let plain = Plain::connect(&ctx.server).await;
        // Only a superuser may install dblink, and only where the server has it; elsewhere there is nothing to show.
        let installable = plain
            .value("select (rolsuper and exists (select 1 from pg_available_extensions where name = 'dblink'))::text from pg_roles where rolname = current_user")
            .await;
        if installable.as_deref() != Some("true") {
            skipped("a_function_that_opens_its_own_connection_writes_past_the_read_only_transaction", "the server's user is not a superuser, or the server has no dblink extension");
            return;
        }
        plain.batch(&format!("create extension dblink schema {}", ctx.schema)).await;
        let server = &ctx.server;
        let mut target = format!("host={} port={} user={} dbname={}", server.addr.ip(), server.port, server.user, server.database);
        if let Some(password) = &server.password {
            target.push_str(&format!(" password={password}"));
        }
        let console = console(server).await;
        let sql = format!("select {}.dblink_exec('{target}', 'insert into {} values (1)')", ctx.schema, ctx.table());
        assert_eq!(first_value(&console, &sql).await.as_deref(), Some("INSERT 0 1"));
        assert_eq!(ctx.rows().await, 1);
    })
    .await;
}

/// A role with no privileges beyond inserting into the test's table writes into it through dblink from a console statement, signing in
/// again as itself with its password: the connection dblink opens has a transaction of its own, which is not read-only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ordinary_user_writes_past_the_read_only_transaction_through_dblink() {
    let _one_at_a_time = DBLINK.lock().await;
    in_schema(|ctx| async move {
        let plain = Plain::connect(&ctx.server).await;
        let installable = plain
            .value("select (rolsuper and exists (select 1 from pg_available_extensions where name = 'dblink'))::text from pg_roles where rolname = current_user")
            .await;
        if installable.as_deref() != Some("true") {
            skipped("an_ordinary_user_writes_past_the_read_only_transaction_through_dblink", "the server's user is not a superuser, or the server has no dblink extension");
            return;
        }
        plain.batch(&format!("create extension dblink schema {}", ctx.schema)).await;
        let (schema, table) = (ctx.schema.clone(), ctx.table());
        let grant_table = table.clone();
        as_ordinary_user(&ctx, move |role| format!("grant insert on {grant_table} to {role}"), |ordinary| async move {
            let password = ordinary.password.clone().unwrap();
            let target = format!("host={} port={} user={} dbname={} password={password}", ordinary.addr.ip(), ordinary.port, ordinary.user, ordinary.database);
            let console = console(&ordinary).await;
            let sql = format!("select {schema}.dblink_exec('{target}', 'insert into {table} values (1)')");
            assert_eq!(first_value(&console, &sql).await.as_deref(), Some("INSERT 0 1"));
        })
        .await;
        assert_eq!(ctx.rows().await, 1);
    })
    .await;
}

// ---- Cancel and session state ----

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancel_stops_pg_sleep() {
    in_schema(|ctx| async move {
        let console = console(&ctx.server).await;
        let plain = Plain::connect(&ctx.server).await;
        let sleeping = format!("select count(*) from pg_stat_activity where state = 'active' and query = 'select pg_sleep(30) -- {}'", ctx.schema);
        let running = tokio::spawn({
            let (console, sql) = (Arc::clone(&console), format!("select pg_sleep(30) -- {}", ctx.schema));
            async move { console.run(&sql, true).await }
        });
        // A cancel before the statement is on the wire would stop it before it was sent; the server is asked when it runs.
        let deadline = Instant::now() + CANCEL_STOPS_WITHIN;
        while plain.value(&sleeping).await.as_deref() != Some("1") {
            assert!(Instant::now() < deadline, "the statement did not start");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let started = Instant::now();
        console.cancel().await.expect("the cancel request went out");
        let answer = tokio::time::timeout(CANCEL_STOPS_WITHIN, running).await.expect("the statement stopped in time").unwrap().expect("the session goes on");
        assert!(matches!(answer, ConsoleRun::Canceled { elapsed_ms } if elapsed_ms > 0), "{answer:?}");
        assert!(started.elapsed() < CANCEL_STOPS_WITHIN);
        assert_eq!(plain.value(&sleeping).await.as_deref(), Some("0"));
        assert_eq!(first_value(&console, "select 1").await.as_deref(), Some("1"));
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn set_survives_between_statements() {
    in_schema(|ctx| async move {
        let console = console(&ctx.server).await;
        let set = run(&console, &format!("set search_path to {}", ctx.schema)).await;
        assert!(matches!(&set, ConsoleRun::Done { command_tag, .. } if command_tag == "SET"), "{set:?}");
        assert_eq!(first_value(&console, "show search_path").await, Some(ctx.schema.clone()));
        // The unqualified name now finds the test's table.
        assert_eq!(first_value(&console, "select count(*) from t").await.as_deref(), Some("0"));
    })
    .await;
}

/// A connection that listens on `channel` and hands on the payload of each notification, in the order the server sends them.
struct Listener {
    _client: Client,
    notes: tokio::sync::mpsc::UnboundedReceiver<String>,
    driver: tokio::task::JoinHandle<()>,
}

impl Listener {
    async fn on(server: &Server, channel: &str) -> Listener {
        let stream = server.dial().await;
        let mut config = Config::new();
        config.user(&server.user).dbname(&server.database);
        if let Some(password) = &server.password {
            config.password(password.as_bytes());
        }
        let (client, mut connection) = config.connect_raw(stream, NoTls).await.expect("a listening connection");
        let (sender, notes) = tokio::sync::mpsc::unbounded_channel();
        let driver = tokio::spawn(async move {
            let mut messages = futures_util::stream::poll_fn(move |cx| connection.poll_message(cx));
            while let Some(Ok(message)) = messages.next().await {
                if let AsyncMessage::Notification(note) = message {
                    let _ = sender.send(note.payload().to_string());
                }
            }
        });
        client.batch_execute(&format!("listen {channel}")).await.expect("listening");
        Listener { _client: client, notes, driver }
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

/// An AI client's read ends its transaction in a rollback, and its write in a commit. A notification is delivered only when the
/// transaction that sent it commits, so a read and then a write each send one on a channel of the test's own, and the only one that
/// arrives must be the write's. This holds for the transaction the statement ran in, whatever else the server is doing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ai_read_rolls_back_and_ai_write_commits() {
    in_schema(|ctx| async move {
        let channel = ctx.schema.clone();
        let mut listener = Listener::on(&ctx.server, &channel).await;
        let upstream = LiveUpstream::new(&ctx.server, ctx.server.password.as_deref());
        ai(&upstream, &ctx.server, &format!("notify {channel}, 'read'"), SqlMode::Read).await.expect("the read ran");
        ai(&upstream, &ctx.server, &format!("notify {channel}, 'write'"), SqlMode::Write).await.expect("the write ran");
        let first = tokio::time::timeout(Duration::from_secs(5), listener.notes.recv()).await.expect("a notification arrived");
        assert_eq!(first.as_deref(), Some("write"), "the read's notification arrived, so its transaction committed");
        let more = tokio::time::timeout(Duration::from_millis(500), listener.notes.recv()).await;
        assert!(more.is_err(), "no other notification arrived: {more:?}");
    })
    .await;
}

// ---- The AI's statements ----

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ai_read_refuses_insert() {
    in_schema(|ctx| async move {
        let upstream = LiveUpstream::new(&ctx.server, ctx.server.password.as_deref());
        let error = ai(&upstream, &ctx.server, &format!("insert into {} values (1)", ctx.table()), SqlMode::Read).await.unwrap_err();
        assert!(matches!(&error, SqlError::Failed(message) if message == "cannot execute INSERT in a read-only transaction"), "{error:?}");
        assert_eq!(ctx.rows().await, 0);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ai_write_commits() {
    in_schema(|ctx| async move {
        let upstream = LiveUpstream::new(&ctx.server, ctx.server.password.as_deref());
        let written = ai(&upstream, &ctx.server, &format!("insert into {} values (1), (2)", ctx.table()), SqlMode::Write).await.expect("the write ran");
        assert_eq!(written.affected_rows, Some(2));
        assert_eq!(ctx.rows().await, 2);
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ai_write_that_fails_rolls_back() {
    in_schema(|ctx| async move {
        let upstream = LiveUpstream::new(&ctx.server, ctx.server.password.as_deref());
        // The rows before the third are inserted before the division by zero stops the statement.
        let sql = format!("insert into {} select 1 / (3 - g) from generate_series(1, 5) g", ctx.table());
        let error = ai(&upstream, &ctx.server, &sql, SqlMode::Write).await.unwrap_err();
        assert!(matches!(&error, SqlError::Rejected(message) if message == "division by zero"), "{error:?}");
        assert_eq!(ctx.rows().await, 0);
    })
    .await;
}

// ---- TLS ----

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_tls_mode() {
    in_schema(|ctx| async move {
        let server = &ctx.server;
        let Some(ca_pem) = server.ca_pem.as_deref() else {
            skipped("each_tls_mode", "LUNPORT_TEST_POSTGRES_CA is not set");
            return;
        };
        let by_address = server.endpoint_named(&server.addr.ip().to_string());
        let by_name = server.endpoint_named("localhost");
        let cases = [
            (TlsMode::Disable, &by_address, Some(ca_pem), TlsState::Plain),
            (TlsMode::Prefer, &by_address, None, TlsState::Unverified),
            (TlsMode::Require, &by_address, None, TlsState::Unverified),
            (TlsMode::VerifyCa, &by_address, Some(ca_pem), TlsState::Verified),
            (TlsMode::VerifyFull, &by_name, Some(ca_pem), TlsState::Verified),
        ];
        for (mode, endpoint, ca, expected) in cases {
            let (stream, state) = postgres_tls::dial(endpoint, mode, ca).await.unwrap_or_else(|error| panic!("{mode:?}: {error}"));
            assert_eq!(state, expected, "{mode:?}");
            // The connection carries a sign-in, and the server sees it encrypted exactly when the client does.
            let mut config = Config::new();
            config.user(&server.user).dbname(&server.database);
            if let Some(password) = &server.password {
                config.password(password.as_bytes());
            }
            let (client, connection) = config.connect_raw(stream, NoTls).await.unwrap_or_else(|error| panic!("{mode:?}: {error}"));
            let driver = tokio::spawn(async move {
                let _ = connection.await;
            });
            let rows = client.simple_query("select ssl::text from pg_stat_ssl where pid = pg_backend_pid()").await.unwrap();
            let ssl = rows.iter().find_map(|message| match message {
                SimpleQueryMessage::Row(row) => row.get(0).map(str::to_string),
                _ => None,
            });
            assert_eq!(ssl.as_deref(), Some(if expected == TlsState::Plain { "false" } else { "true" }), "{mode:?}");
            drop(client);
            driver.abort();
        }

        let address = server.addr.ip().to_string();
        let advice = " If this server uses its own CA, add its certificate under Advanced.";
        let wrong_name = postgres_tls::dial(&by_address, TlsMode::VerifyFull, Some(ca_pem)).await.err().expect("an address the certificate does not name is refused");
        assert_eq!(wrong_name.to_string(), format!("The server's certificate is not made out to {address}.{advice}"));
        let unknown_issuer = postgres_tls::dial(&by_address, TlsMode::VerifyCa, None).await.err().expect("a CA the system does not trust is refused");
        assert_eq!(unknown_issuer.to_string(), format!("The server's certificate is not signed by a trusted certificate authority.{advice}"));
    })
    .await;
}

// ---- The connection test ----

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_test_reports_each_step() {
    in_schema(|ctx| async move {
        let server = &ctx.server;
        let plain = Plain::connect(server).await;
        let version = plain.value("show server_version").await.unwrap();

        let mut draft = server.saved();
        draft.id = String::new();
        let tested = connection_test(draft.clone(), server.password.as_deref()).await.expect("the test succeeds");
        assert_eq!(tested.server_version, version);
        let expected = match server.tls {
            TlsMode::Disable => TlsState::Plain,
            TlsMode::Prefer | TlsMode::Require => TlsState::Unverified,
            TlsMode::VerifyCa | TlsMode::VerifyFull => TlsState::Verified,
        };
        assert_eq!(tested.tls, expected);

        let wrong = connection_test(draft.clone(), Some(WRONG_PASSWORD)).await.unwrap_err();
        assert_eq!(wrong, format!("Sign-in failed: Wrong password for {}.", server.user));

        let listener = tokio::net::TcpListener::bind((server.addr.ip(), 0)).await.unwrap();
        let closed = listener.local_addr().unwrap().port();
        drop(listener);
        let mut nowhere = draft;
        nowhere.server.as_mut().unwrap().port = closed;
        let unreachable = connection_test(nowhere, server.password.as_deref()).await.unwrap_err();
        let lead = format!("Could not reach the server: Could not connect to {}: ", server.host);
        assert!(unreachable.starts_with(&lead), "{unreachable}");
    })
    .await;
}

/// The connection test names the encryption step when the server's certificate does not pass: under Verify full to the server's IP
/// address, which the certificate, made out to `localhost` only, does not name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_test_reports_an_encryption_failure() {
    in_schema(|ctx| async move {
        let server = &ctx.server;
        let Some(ca_pem) = server.ca_pem.clone() else {
            skipped("connection_test_reports_an_encryption_failure", "LUNPORT_TEST_POSTGRES_CA is not set");
            return;
        };
        let address = server.addr.ip().to_string();
        let mut draft = server.saved();
        draft.id = String::new();
        let saved = draft.server.as_mut().unwrap();
        (saved.host, saved.tls, saved.ca_pem) = (address.clone(), TlsMode::VerifyFull, Some(ca_pem));
        let failed = connection_test(draft, server.password.as_deref()).await.unwrap_err();
        assert_eq!(
            failed,
            format!("Encryption failed: The server's certificate is not made out to {address}. If this server uses its own CA, add its certificate under Advanced.")
        );
    })
    .await;
}

/// A server on a loopback address is reached by the name `localhost`, whichever loopback address it listens on: `localhost` may resolve
/// to `::1` before `127.0.0.1`, and each address is tried in turn. A server elsewhere is passed over.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn localhost_reaches_a_server_that_listens_on_one_family() {
    in_schema(|ctx| async move {
        let server = &ctx.server;
        if !server.addr.ip().is_loopback() {
            skipped("localhost_reaches_a_server_that_listens_on_one_family", "the server is not on a loopback address");
            return;
        }
        let mut draft = server.saved();
        draft.id = String::new();
        draft.server.as_mut().unwrap().host = "localhost".into();
        let tested = connection_test(draft, server.password.as_deref()).await.expect("localhost reaches the server");
        assert!(!tested.server_version.is_empty());
    })
    .await;
}
