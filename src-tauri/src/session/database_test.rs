//! The connection test the database editor runs on a PostgreSQL server as it is filled in: the way to the server (`Reach`), TLS as the
//! draft's mode asks for it, and the sign-in, with the password the person typed or, without one, the one this device holds for the
//! saved database. It runs `SHOW server_version` and closes everything it opened. It saves nothing, remembers no password and never asks
//! for one; a host's own login questions are asked as when connecting to that host.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde::Serialize;
use tauri::Manager;
use tokio_postgres::error::SqlState;
use tokio_postgres::{Config, NoTls, SimpleQueryMessage};
use zeroize::Zeroizing;

use super::auth::{label, Owner, Reply};
use super::auth_window::{NativeOwner, TauriAuthSurface};
use super::connect::CancelToken;
use super::database_path::{BrokerLink, HostLink};
use super::database_ports::{locked, BoxStream};
use super::database_reach::{Endpoint, Reach};
use super::database_secrets::{checked_password, logins_now, DatabaseSecrets, LoginError, LoginsFor};
use super::databases::saved;
use super::postgres_tls::{self, TlsState};
use super::postgres_upstream::ClearTextGuard;
use super::protocol::QuestionKind;
use super::tunnels::snapshot;
use crate::desktop_windows::management_window;
use crate::ssh::HopRef;
use crate::state::AppState;
use crate::sync::databases::{DatabaseKind, SavedDatabase, ServerTarget};
use crate::sync::records_v3::SyncStateV3;

/// What a test fails with when the person cancelled it.
const CANCELLED: &str = "The test was cancelled.";
/// What a test fails with when it ran past `LIMIT`.
const TOO_LONG: &str = "The test took too long.";
/// What a second test with the id of one that runs is refused with.
const ALREADY_RUNNING: &str = "A test with this id is already running.";
/// What a draft of another kind than a PostgreSQL server is refused with.
const ONLY_POSTGRES: &str = "Lunport can test only PostgreSQL connections for now.";
/// What leads the sentence of a test that could not reach the server: the host on the way, the name, or TCP.
const UNREACHABLE: &str = "Could not reach the server: ";
/// What leads the sentence of a test whose TLS failed.
const ENCRYPTION: &str = "Encryption failed: ";
/// What leads the sentence of a test whose sign-in failed.
const SIGN_IN: &str = "Sign-in failed: ";
/// How long a test may take, apart from the time a host's login questions wait for the person, which have their own limits.
pub(crate) const LIMIT: Duration = Duration::from_secs(30);
/// How often a test looks whether it was cancelled or ran out of time.
const POLL: Duration = Duration::from_millis(50);
/// How long the client is given to say goodbye to the server once the test has its answer.
const GOODBYE: Duration = Duration::from_secs(1);
/// The application name a test signs in with.
const APPLICATION_NAME: &str = "Lunport Test";

/// The library as it is now, whose hosts a server may be reached through.
type Library = Arc<dyn Fn() -> Result<SyncStateV3, String> + Send + Sync>;
/// Makes the owner that asks the person a host's login questions, for the test that `cancel` cancels.
type MakeOwner = Arc<dyn Fn(&CancelToken) -> Box<dyn Owner + Send> + Send + Sync>;

/// How a connection test went: how the connection was encrypted, the version the server reports and how long the test took.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(export, export_to = "../../src/bindings/"))]
pub struct ConnectionTest {
    pub tls: TlsState,
    pub server_version: String,
    pub elapsed_ms: u32,
}

/// The connection tests that run, by the id the page gave each, with the token that cancels it.
#[derive(Default)]
pub(crate) struct ConnectionTests {
    running: Mutex<HashMap<String, CancelToken>>,
}

/// A test that runs, registered under its id until it is dropped, however the test ends.
pub(crate) struct Running {
    tests: Arc<ConnectionTests>,
    id: String,
    cancel: CancelToken,
}

impl Drop for Running {
    fn drop(&mut self) {
        locked(&self.tests.running).remove(&self.id);
    }
}

impl ConnectionTests {
    /// Registers the test `id`; one with that id that runs already refuses it.
    pub(crate) fn begin(self: &Arc<Self>, id: &str) -> Result<Running, String> {
        let mut running = locked(&self.running);
        if running.contains_key(id) {
            return Err(ALREADY_RUNNING.to_string());
        }
        let cancel = CancelToken::default();
        running.insert(id.to_string(), cancel.clone());
        Ok(Running { tests: Arc::clone(self), id: id.to_string(), cancel })
    }

    /// Cancels the test `id`, if one runs.
    pub(crate) fn cancel(&self, id: &str) {
        if let Some(cancel) = locked(&self.running).get(id) {
            cancel.cancel();
        }
    }
}

/// The time a test's host questions waited for the person: what has passed, and when the question that waits now was asked.
#[derive(Default)]
struct Asking {
    state: Mutex<(Duration, Option<Instant>)>,
}

impl Asking {
    /// The time questions have waited until `now`.
    fn spent(&self, now: Instant) -> Duration {
        let (passed, since) = *locked(&self.state);
        passed + since.map_or(Duration::ZERO, |since| now.saturating_duration_since(since))
    }

    /// Runs `ask`, counting the time it waits.
    fn around(&self, ask: impl FnOnce() -> Reply) -> Reply {
        locked(&self.state).1 = Some(Instant::now());
        let reply = ask();
        let mut state = locked(&self.state);
        if let Some(since) = state.1.take() {
            state.0 += since.elapsed();
        }
        reply
    }
}

/// An owner whose questions are timed (`Asking`), so that the time they wait for the person does not count against a test's limit.
struct Timed {
    inner: Box<dyn Owner + Send>,
    asking: Arc<Asking>,
}

impl Owner for Timed {
    fn ask(&self, kind: QuestionKind, text: &str, echo: bool, deadline: Option<Instant>) -> Reply {
        self.asking.around(|| self.inner.ask(kind, text, echo, deadline))
    }

    fn ask_at(&self, hop: &HopRef, kind: QuestionKind, text: &str, echo: bool, deadline: Option<Instant>) -> Reply {
        self.asking.around(|| self.inner.ask_at(hop, kind, text, echo, deadline))
    }

    fn answered_elsewhere(&self, kind: QuestionKind, reply: &Reply) {
        self.inner.answered_elsewhere(kind, reply);
    }

    fn host_key_notice(&self, text: &str) {
        self.inner.host_key_notice(text);
    }

    fn banner(&self, text: &str) {
        self.inner.banner(text);
    }
}

/// Lets go of everything a test opened when it is dropped: the test's cancel token is set, so that a host's login under way stops, and
/// the session to the host closes.
struct Closing {
    reach: Arc<Reach>,
    cancel: CancelToken,
}

impl Drop for Closing {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.reach.close();
    }
}

/// The task that drives a client's connection, aborted when it is dropped.
struct Driver(tokio::task::JoinHandle<()>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// What a test runs with: the hosts a server may be reached through, the library, this device's passwords and the person's questions.
pub(crate) struct Tester {
    link: Arc<dyn HostLink>,
    library: Library,
    secrets: Arc<DatabaseSecrets>,
    /// The store of each database's saved password (`database_secrets::logins_for`), chosen at each use.
    logins: LoginsFor,
    make_owner: MakeOwner,
    limit: Duration,
}

impl Tester {
    /// A tester built from its parts: the native desktop's, whose hosts and questions are its own, and the tests', which reach a server
    /// directly and ask no person anything.
    pub(crate) fn new(link: Arc<dyn HostLink>, library: Library, secrets: Arc<DatabaseSecrets>, logins: LoginsFor, make_owner: MakeOwner, limit: Duration) -> Tester {
        Tester { link, library, secrets, logins, make_owner, limit }
    }

    /// The tester of the app: the broker's connector for the hosts, the library as this device holds it, this device's passwords in
    /// the session's memory and in their stores (the library, or the system keychain), and a host's questions in Lunport's windows, in
    /// the person's name.
    pub(crate) fn for_app(app: &tauri::AppHandle) -> Tester {
        static REQUESTS: AtomicU64 = AtomicU64::new(0);
        let state = app.state::<AppState>();
        let hub = Arc::clone(&state.session.auth_questions);
        let (for_owner, for_library, for_logins) = (app.clone(), app.clone(), app.clone());
        Tester {
            link: Arc::new(BrokerLink { app: app.clone() }),
            library: Arc::new(move || snapshot(&for_library)),
            secrets: Arc::clone(&state.session.database_secrets),
            logins: Arc::new(move |db: &SavedDatabase| logins_now(&for_logins, db)),
            make_owner: Arc::new(move |cancel: &CancelToken| -> Box<dyn Owner + Send> {
                Box::new(NativeOwner {
                    ai: None,
                    hub: Arc::clone(&hub),
                    surface: Arc::new(TauriAuthSurface { app: for_owner.clone() }),
                    request_id: format!("database-test-{}", REQUESTS.fetch_add(1, Ordering::Relaxed)),
                    cancel: cancel.clone(),
                })
            }),
            limit: LIMIT,
        }
    }

    /// Tests `draft` with `password`, or without one with the password this device holds for the saved database of its id, until
    /// `cancel` is set. The sentence of a failure is led by the step that failed; a saved password in a locked library fails it with the
    /// sentence of that.
    pub(crate) async fn run(&self, draft: SavedDatabase, password: Option<Zeroizing<String>>, cancel: &CancelToken) -> Result<ConnectionTest, String> {
        let (db, new) = checked_draft(draft)?;
        let password = match password {
            Some(given) => Some(checked_password(given)?),
            None if !new => self.saved_password(&db).await?,
            None => None,
        };
        // An empty password signs in without one.
        let password = password.filter(|password| !password.is_empty());
        let reach = Arc::new(Reach::new(Arc::clone(&self.link), Arc::clone(&self.library)));
        let _closing = Closing { reach: Arc::clone(&reach), cancel: cancel.clone() };
        let asking = Arc::new(Asking::default());
        let timed_out = AtomicBool::new(false);
        let outcome = tokio::select! {
            outcome = self.steps(&db, password, reach, Arc::clone(&asking), cancel) => outcome,
            () = watch(cancel, &asking, self.limit, &timed_out) => Err(String::new()),
        };
        // A step that failed because the test was cancelled or ran out of time says so, whatever it failed with.
        match outcome {
            Err(_) if timed_out.load(Ordering::SeqCst) => Err(TOO_LONG.to_string()),
            Err(_) if cancel.is_cancelled() => Err(CANCELLED.to_string()),
            outcome => outcome,
        }
    }

    /// The password this device holds for the saved database of `db`'s id, read for `db` as the draft names its server through its store:
    /// none when no database of that id is saved, and none when the one held is stale or cannot be read. A locked library is the sentence
    /// of that. Blocks on the library and the keychain, so it runs on a blocking thread.
    async fn saved_password(&self, db: &SavedDatabase) -> Result<Option<Zeroizing<String>>, String> {
        let (library, secrets, logins, db) = (Arc::clone(&self.library), Arc::clone(&self.secrets), Arc::clone(&self.logins), db.clone());
        let read = tauri::async_runtime::spawn_blocking(move || {
            if library().ok().and_then(|library| saved(&library, &db.id).ok()).is_none() {
                return Ok(None);
            }
            match secrets.password(logins(&db).as_ref(), &db) {
                Err(error @ LoginError::Locked) => Err(error.to_string()),
                read => Ok(read.ok().flatten()),
            }
        });
        read.await.unwrap_or(Ok(None))
    }

    /// The steps of a test: the way to the server, then TLS and the sign-in on it.
    async fn steps(&self, db: &SavedDatabase, password: Option<Zeroizing<String>>, reach: Arc<Reach>, asking: Arc<Asking>, cancel: &CancelToken) -> Result<ConnectionTest, String> {
        let started = Instant::now();
        let server = db.server.as_ref().ok_or_else(|| ONLY_POSTGRES.to_string())?;
        let owner = Timed { inner: (self.make_owner)(cancel), asking };
        let (opening, for_open, stop) = (Arc::clone(&reach), db.clone(), cancel.clone());
        let endpoint = tauri::async_runtime::spawn_blocking(move || {
            let opened = opening.open(&for_open, &owner, &stop, None, &|_| {});
            // A test that ended while the host's session opened lets go of it: the test closed the way before it was there.
            if stop.is_cancelled() {
                opening.close();
            }
            opened
        })
        .await
        .map_err(|error| format!("{UNREACHABLE}{error}"))?
        .map_err(|not_ready| format!("{UNREACHABLE}{}", not_ready.sentence()))?;
        let (tls, server_version) = sign_in(&endpoint, server, &db.default_database, password.as_ref()).await?;
        let elapsed_ms = u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX);
        Ok(ConnectionTest { tls, server_version, elapsed_ms })
    }
}

/// `draft` as a test takes it, and whether it is a new one: one with an empty id is given an id for the test alone, which nothing is
/// saved or remembered under. It must be valid as a saved database, and a PostgreSQL server.
fn checked_draft(mut draft: SavedDatabase) -> Result<(SavedDatabase, bool), String> {
    let new = draft.id.is_empty();
    if new {
        draft.id = crate::sync::record_commands::new_host_id().map_err(|_| "Could not create a database identity.".to_string())?;
    }
    draft.validate()?;
    if draft.kind() != DatabaseKind::Postgres {
        return Err(ONLY_POSTGRES.to_string());
    }
    Ok((draft, new))
}

/// Resolves once `cancel` is set, or once the test has run for `limit` apart from the time its host questions waited for the person;
/// then it sets `timed_out` and `cancel`, so that a host's login under way stops.
async fn watch(cancel: &CancelToken, asking: &Asking, limit: Duration, timed_out: &AtomicBool) {
    let started = Instant::now();
    loop {
        if cancel.is_cancelled() {
            return;
        }
        let now = Instant::now();
        if now.saturating_duration_since(started).saturating_sub(asking.spent(now)) >= limit {
            timed_out.store(true, Ordering::SeqCst);
            cancel.cancel();
            return;
        }
        tokio::time::sleep(POLL).await;
    }
}

/// Signs in to the server `server` at `endpoint`, opening TCP and negotiating TLS on it, and answers how the connection was encrypted and
/// the version the server reports. A connection in clear text to a server on the network ends when the server asks for the password in
/// clear text. Everything it opened is closed when it answers.
async fn sign_in(endpoint: &Endpoint, server: &ServerTarget, database: &str, password: Option<&Zeroizing<String>>) -> Result<(TlsState, String), String> {
    let socket = postgres_tls::connect(endpoint).await.map_err(|error| format!("{UNREACHABLE}{error}"))?;
    let (stream, tls) = postgres_tls::negotiate(socket, endpoint, server.tls, server.ca_pem.as_deref()).await.map_err(|error| format!("{ENCRYPTION}{error}"))?;
    let stream: BoxStream = if tls == TlsState::Plain && !endpoint.private { Box::new(ClearTextGuard::new(stream)) } else { stream };
    let mut config = Config::new();
    config.user(&server.user).dbname(database).application_name(APPLICATION_NAME);
    if let Some(password) = password {
        config.password(password.as_bytes());
    }
    // The record's own options, and nothing else: a connection pooler refuses startup parameters it does not know.
    if let Some(options) = &server.options {
        config.options(options);
    }
    let failed = |error: tokio_postgres::Error| format!("{SIGN_IN}{}", sign_in_sentence(&error, &server.user));
    let (client, connection) = config.connect_raw(stream, NoTls).await.map_err(failed)?;
    let mut driver = Driver(tokio::spawn(async move {
        let _ = connection.await;
    }));
    let messages = client.simple_query("SHOW server_version").await.map_err(failed)?;
    let version = messages.iter().find_map(|message| match message {
        SimpleQueryMessage::Row(row) => row.get(0).map(str::to_string),
        _ => None,
    });
    // Without its client the connection says goodbye to the server and ends; it is given a moment to, and then stopped.
    drop(client);
    let _ = tokio::time::timeout(GOODBYE, &mut driver.0).await;
    Ok((tls, version.unwrap_or_default()))
}

/// The sentence of a sign-in that failed: a wrong password for `user`, the server's own message, or what ended the connection before it
/// answered, such as the refusal to send a password in clear text.
fn sign_in_sentence(error: &tokio_postgres::Error, user: &str) -> String {
    match (error.as_db_error(), std::error::Error::source(error)) {
        (Some(db), _) if *db.code() == SqlState::INVALID_PASSWORD => format!("Wrong password for {}.", label(user)),
        (Some(db), _) => db.message().to_string(),
        (None, Some(cause)) => cause.to_string(),
        (None, None) => error.to_string(),
    }
}

/// Tests the draft `database` as the editor holds it, with `password` when the person typed one: reaches the server, negotiates TLS,
/// signs in and runs `SHOW server_version`, then closes. It saves nothing and remembers nothing. `test_id` names the test for
/// `databases_cancel_test`.
#[tauri::command]
pub async fn databases_test(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    test_id: String,
    database: SavedDatabase,
    password: Option<String>,
) -> Result<ConnectionTest, String> {
    let password = password.map(Zeroizing::new);
    management_window(window.label(), "Database management")?;
    let tests = Arc::clone(&app.state::<AppState>().session.connection_tests);
    let running = tests.begin(&test_id)?;
    Tester::for_app(&app).run(database, password, &running.cancel).await
}

/// Cancels the connection test `test_id`; one that does not run is left alone.
#[tauri::command]
pub fn databases_cancel_test(app: tauri::AppHandle, window: tauri::WebviewWindow, test_id: String) -> Result<(), String> {
    management_window(window.label(), "Database management")?;
    app.state::<AppState>().session.connection_tests.cancel(&test_id);
    Ok(())
}

#[cfg(test)]
#[path = "database_test_tests.rs"]
mod tests;
