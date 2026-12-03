//! How a console or an AI request reaches a saved PostgreSQL server: the way to it (`Reach`, directly or through a library host), the
//! password it is signed in to with (this device's, or the one the person types when there is none), and the connection, with TLS as the
//! record's mode asks for it (`postgres_tls::dial`). A server reached in clear text over the network is not given a password in clear text
//! (`ClearTextGuard`). Which upstream a saved database is reached through is `upstream_for`'s choice.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{ready, Context, Poll};

use tauri::Manager;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zeroize::Zeroizing;

use super::auth::{label, Owner, Reply};
use super::auth_window::{AuthDatabase, NativeOwner, SignInOwner, TauriAuthSurface};
use super::broker::Broker;
use super::connect::CancelToken;
use super::database_path::{host_alias, BrokerLink, HostLink};
use super::database_ports::{locked, BoxStream, Dialling, NotReady, Prepared, Upstream};
use super::database_reach::{Endpoint, Reach};
use super::database_secrets::{checked_password, logins_now, DatabaseSecrets, Login, LoginError, LoginsFor, SavedLogins};
use super::database_upstream::CloudSqlUpstream;
use super::postgres_tls::{self, TlsState};
use super::protocol::{AiAsker, QuestionKind};
use super::tunnels::snapshot;
use crate::state::AppState;
use crate::sync::databases::{DatabaseKind, SavedDatabase, TlsMode};
use crate::sync::records_v3::SyncStateV3;

/// What a database of a kind Lunport has no upstream for is refused with.
const NOT_YET: &str = "Lunport cannot open this kind of database yet.";
/// What a database that is not a PostgreSQL server is refused with.
const NOT_POSTGRES: &str = "This is not a PostgreSQL server.";
/// What a connection to a server is refused with when the server asks for the password in clear text over a connection that is neither
/// encrypted nor kept off the network.
pub(crate) const CLEAR_TEXT_REFUSED: &str =
    "The server asked for the password in clear text over an unencrypted connection. Use a TLS mode that encrypts, or connect through a host.";
/// What a connection fails with when its database was not got ready, was released since, or was got ready anew so many times since
/// that the server its sign-in was got ready for is no longer kept.
const NOT_READY: &str = "the connection to the server is not ready. Connect again.";
/// What a sign-in that was got ready while its database was released is refused with: the way it found is closed.
const RELEASED: &str = "The connection to the server was closed. Connect again.";
/// How many of a database's latest sign-ins keep the server they were got ready for: a connection dials the server its own sign-in was
/// got ready for, never another's.
const KEPT_TARGETS: usize = 4;
/// The code of `AuthenticationCleartextPassword`, the authentication request that asks for the password as it is.
const CLEAR_TEXT_PASSWORD: u32 = 3;

/// Makes the owner that asks the person on behalf of a connection that `cancel` cancels, in the name of the AI client whose request it is
/// (`None`: the person's). A question that signs in to the database itself, rather than to a host on the way, names the database
/// (`AuthDatabase`).
pub(crate) type MakeOwner = Arc<dyn Fn(&CancelToken, Option<&AiAsker>, Option<AuthDatabase>) -> Box<dyn Owner + Send> + Send + Sync>;
/// The library as it is now, whose hosts a server may be reached through.
pub(crate) type Library = Arc<dyn Fn() -> Result<SyncStateV3, String> + Send + Sync>;

/// Picks the upstream `db` is reached through by its kind: Cloud SQL's for a Cloud SQL instance, a PostgreSQL server's for one. A kind
/// Lunport cannot open yet is refused with the sentence of why.
pub(crate) fn upstream_for(app: &tauri::AppHandle, broker: &Arc<Broker>, db: &SavedDatabase) -> Result<Arc<dyn Upstream>, String> {
    by_kind(db, || Arc::new(CloudSqlUpstream::for_app(app, broker)), || Arc::new(PostgresUpstream::for_app(app)))
}

/// `upstream_for` with the upstreams it picks from made by `cloud_sql` and `postgres`, only the one picked.
pub(crate) fn by_kind(db: &SavedDatabase, cloud_sql: impl FnOnce() -> Arc<dyn Upstream>, postgres: impl FnOnce() -> Arc<dyn Upstream>) -> Result<Arc<dyn Upstream>, String> {
    match db.kind() {
        DatabaseKind::CloudSql => Ok(cloud_sql()),
        DatabaseKind::Postgres => Ok(postgres()),
        DatabaseKind::Mysql | DatabaseKind::Sqlite => Err(NOT_YET.to_string()),
    }
}

/// Where a database's connections dial, as `prepare` found it.
#[derive(Clone)]
struct Target {
    endpoint: Endpoint,
    tls: TlsMode,
    ca_pem: Option<String>,
    /// Whether the sign-in's password is the one saved on this device (`Login::saved`).
    saved_password: bool,
    /// The store's token of that saved password (`Login::token`).
    saved_token: String,
}

/// How the console and the AI requests reach saved PostgreSQL servers. Each database has a way of its own (`Reach`), kept from `prepare`
/// until `release`; its password is the one this device holds (`DatabaseSecrets`), or else the one the person types in Lunport's window,
/// remembered in memory until Lunport quits. The questions of a request an AI client made name the client, and the store of saved
/// passwords is read for it without interaction.
pub(crate) struct PostgresUpstream {
    /// Opens the session to the host a server is reached through, as connecting to that host does.
    link: Arc<dyn HostLink>,
    library: Library,
    secrets: Arc<DatabaseSecrets>,
    /// The store of each database's saved password (`database_secrets::logins_for`), chosen at each use.
    logins: LoginsFor,
    make_owner: MakeOwner,
    /// The way to each database, by its id.
    reaches: Mutex<HashMap<String, Arc<Reach>>>,
    /// Where the connections of each database's latest sign-ins dial, by the database's id: the material number of each sign-in, oldest
    /// first, with the server it was got ready for. At most `KEPT_TARGETS` of them. Taken after `reaches` when both are held.
    targets: Mutex<HashMap<String, Vec<(u64, Target)>>>,
    /// How the last connection to each database turned out, by its id; the connections record it as they dial.
    tls: Arc<Mutex<HashMap<String, TlsState>>>,
    /// The number of the next connection got ready, counted from 1: a server has no material, and the number only tells them apart.
    prepared: AtomicU64,
    /// Held, by database id, by the sign-in that asks the person for the database's password, so that sign-ins got ready together ask
    /// once: the next one waits, then looks again.
    asking: Mutex<HashMap<String, Arc<Mutex<()>>>>,
}

impl PostgresUpstream {
    /// The upstream of the app: the broker's connector for the hosts servers are reached through, this device's passwords in the session's
    /// memory and in their stores (the library, or the system keychain), and the person's questions in Lunport's windows, naming the AI
    /// client whose request asks.
    pub(crate) fn for_app(app: &tauri::AppHandle) -> PostgresUpstream {
        let state = app.state::<AppState>();
        let hub = Arc::clone(&state.session.auth_questions);
        let requests = AtomicU64::new(0);
        let (for_owner, for_library, for_logins) = (app.clone(), app.clone(), app.clone());
        Self::new(
            Arc::new(BrokerLink { app: app.clone() }),
            Arc::new(move || snapshot(&for_library)),
            Arc::clone(&state.session.database_secrets),
            Arc::new(move |db: &SavedDatabase| logins_now(&for_logins, db)),
            Arc::new(move |cancel: &CancelToken, ai: Option<&AiAsker>, database: Option<AuthDatabase>| -> Box<dyn Owner + Send> {
                let owner = NativeOwner {
                    ai: ai.cloned(),
                    hub: Arc::clone(&hub),
                    surface: Arc::new(TauriAuthSurface { app: for_owner.clone() }),
                    request_id: format!("database-server-{}", requests.fetch_add(1, Ordering::Relaxed)),
                    cancel: cancel.clone(),
                };
                match database {
                    Some(database) => Box::new(SignInOwner { owner, database }),
                    None => Box::new(owner),
                }
            }),
        )
    }

    pub(crate) fn new(link: Arc<dyn HostLink>, library: Library, secrets: Arc<DatabaseSecrets>, logins: LoginsFor, make_owner: MakeOwner) -> Self {
        Self {
            link, library, secrets, logins, make_owner,
            reaches: Mutex::default(),
            targets: Mutex::default(),
            tls: Arc::default(),
            prepared: AtomicU64::new(1),
            asking: Mutex::default(),
        }
    }

    /// The way to the database `id`, made the first time it is asked for.
    fn reach(&self, id: &str) -> Arc<Reach> {
        let mut reaches = locked(&self.reaches);
        let reach = reaches.entry(id.to_string()).or_insert_with(|| Arc::new(Reach::new(Arc::clone(&self.link), Arc::clone(&self.library))));
        Arc::clone(reach)
    }

    /// Gets a connection to `db` ready, as `prepare` answers it: the way to the server opened, and the password to sign in with, asked of
    /// the person when this device has none or its store cannot be read. The questions name `ai`, the AI client whose request it is
    /// (`None`: the person's), and the store is read for an AI client's request without interaction. Sign-ins to one database that
    /// find no password ask the person once (`login`). A way through a host is opened again once the password is known, since the session
    /// to the host may have ended while the person was asked, and its forward's port with it. The sign-in's material number names the
    /// server it was got ready for, which its connections dial. A database released meanwhile keeps nothing, and the sign-in is refused.
    fn ready(&self, db: &SavedDatabase, cancel: &CancelToken, ai: Option<&AiAsker>) -> Result<Prepared, NotReady> {
        let server = db.server.as_ref().filter(|_| db.kind() == DatabaseKind::Postgres).ok_or_else(|| NotReady::Failed(NOT_POSTGRES.to_string()))?;
        let reach = self.reach(&db.id);
        let host_owner = (self.make_owner)(cancel, ai, None);
        let mut endpoint = reach.open(db, host_owner.as_ref(), cancel, ai, &|_| {})?;
        let Login { password, saved, token } = self.login(db, cancel, ai)?;
        if db.route_host().is_some() {
            // A way released while the person was asked is not opened again.
            if !self.keeps(&db.id, &reach) {
                return Err(NotReady::Failed(RELEASED.to_string()));
            }
            endpoint = reach.open(db, host_owner.as_ref(), cancel, ai, &|_| {})?;
        }
        let material = self.prepared.fetch_add(1, Ordering::Relaxed);
        {
            // Under the lock `release` takes the way away with: a way closed while the person was asked keeps no target.
            let reaches = locked(&self.reaches);
            if !reaches.get(&db.id).is_some_and(|kept| Arc::ptr_eq(kept, &reach)) {
                return Err(NotReady::Failed(RELEASED.to_string()));
            }
            let mut targets = locked(&self.targets);
            let kept = targets.entry(db.id.clone()).or_default();
            kept.push((material, Target { endpoint, tls: server.tls, ca_pem: server.ca_pem.clone(), saved_password: saved, saved_token: token }));
            if kept.len() > KEPT_TARGETS {
                kept.remove(0);
            }
        }
        // An empty answer signs in without a password.
        Ok(Prepared { user: server.user.clone(), material, password: Some(password).filter(|password| !password.is_empty()) })
    }

    /// Whether `reach` is still the way kept for the database `id`, not released since.
    fn keeps(&self, id: &str, reach: &Arc<Reach>) -> bool {
        locked(&self.reaches).get(id).is_some_and(|kept| Arc::ptr_eq(kept, reach))
    }

    /// The password to sign in to `db` with: this device's, else the person's answer. Only one sign-in to a database asks at a time; the
    /// next waits for it, then looks again, and asks in its turn when the question went unanswered. A saved password in a locked library
    /// fails the sign-in, and the person is not asked.
    fn login(&self, db: &SavedDatabase, cancel: &CancelToken, ai: Option<&AiAsker>) -> Result<Login, NotReady> {
        let logins = (self.logins)(db);
        let read = || match ai {
            None => self.secrets.login(logins.as_ref(), db),
            Some(_) => self.secrets.login_noninteractive(logins.as_ref(), db),
        };
        if let Ok(Some(login)) = read() {
            return Ok(login);
        }
        let turn = Arc::clone(locked(&self.asking).entry(db.id.clone()).or_default());
        let _turn = locked(&turn);
        let password = match read() {
            Ok(Some(login)) => return Ok(login),
            // The person's own sign-in may write a store that does not sync; any other, one whose store could not be read, or one whose
            // store syncs, keeps the answer in memory only, so that a saved password is not taken away here or on another device.
            Ok(None) => self.ask_password(db, cancel, ai, Some(logins.as_ref()).filter(|logins| ai.is_none() && !logins.syncs()))?,
            Err(LoginError::Unreadable(_)) => self.ask_password(db, cancel, ai, None)?,
            // A saved password in a locked library is not asked for in its place.
            Err(error @ LoginError::Locked) => return Err(NotReady::Failed(error.to_string())),
        };
        Ok(Login { password, saved: false, token: String::new() })
    }

    /// Asks the person for the password `db` is signed in to with, in the name of `ai`, and remembers the answer until Lunport quits: with
    /// a store to write (`write`), as the database's settings keep a password they are not told to save (the store lets go of one saved
    /// before); else in memory only, the store untouched. One that cannot be remembered is used all the same, and asked for again next time.
    fn ask_password(&self, db: &SavedDatabase, cancel: &CancelToken, ai: Option<&AiAsker>, write: Option<&dyn SavedLogins>) -> Result<Zeroizing<String>, NotReady> {
        let server = db.server.as_ref().ok_or_else(|| NotReady::Failed(NOT_POSTGRES.to_string()))?;
        let text = format!("Password for {} on {} ({}:{})", label(&server.user), label(&db.name), label(&server.host), server.port);
        // The host it is reached through is named by its alias; one the library no longer holds was refused on the way already.
        let via = db.route_host().and_then(|host| (self.library)().ok().and_then(|library| host_alias(&library, db, host).ok()));
        let owner = (self.make_owner)(cancel, ai, Some(AuthDatabase::new(&db.name, &server.host, server.port, via.as_deref())));
        let answer = match owner.ask(QuestionKind::Password, &text, false, None) {
            Reply::Answer(answer) => answer,
            Reply::Cancelled | Reply::TimedOut | Reply::Gone => return Err(NotReady::Refused(format!("No password was given for {}.", label(&db.name)))),
        };
        let password = checked_password(answer).map_err(NotReady::Refused)?;
        let remembered = match write {
            Some(logins) => self.secrets.store(logins, db, password.clone(), false),
            None => self.secrets.remember(db, password.clone()),
        };
        if let Err(error) = remembered {
            eprintln!("[databases] the sign-in password of {} could not be remembered: {error}", db.id);
        }
        Ok(password)
    }
}

impl Upstream for PostgresUpstream {
    fn prepare(&self, db: &SavedDatabase, cancel: &CancelToken) -> Result<Prepared, NotReady> {
        self.ready(db, cancel, None)
    }

    fn prepare_for_ai(&self, db: &SavedDatabase, cancel: &CancelToken, ai: &AiAsker) -> Result<Prepared, NotReady> {
        self.ready(db, cancel, Some(ai))
    }

    /// Dials the server the sign-in numbered `material` was got ready for, with TLS as its mode asked for it then, and records how the
    /// connection turned out; a cancel request, which signs in as nobody (`None`), dials the server of the latest sign-in. A connection in
    /// clear text to a server on the network is guarded: it ends when the server asks for the password in clear text. The answer names
    /// the sign-in whose server it dials, for a cancel request too; `None` when there is none.
    fn connect(&self, db_id: &str, material: Option<u64>) -> Dialling {
        let target = locked(&self.targets).get(db_id).and_then(|kept| match material {
            Some(material) => kept.iter().find(|(number, _)| *number == material).map(|(number, target)| (*number, target.clone())),
            None => kept.last().map(|(number, target)| (*number, target.clone())),
        });
        let Some((material, target)) = target else {
            return Dialling { material: None, stream: Box::pin(async { Err(io::Error::new(io::ErrorKind::NotFound, NOT_READY)) }) };
        };
        let (states, id) = (Arc::clone(&self.tls), db_id.to_string());
        let stream = Box::pin(async move {
            let (stream, state) = postgres_tls::dial(&target.endpoint, target.tls, target.ca_pem.as_deref()).await?;
            locked(&states).insert(id, state);
            if state == TlsState::Plain && !target.endpoint.private {
                return Ok(Box::new(ClearTextGuard::new(stream)) as BoxStream);
            }
            Ok(stream)
        });
        Dialling { material: Some(material), stream }
    }

    /// A server has no material that a failed connection could spoil.
    fn forget(&self, _: &str, _: u64) {}

    /// The way to the server closes, and what was found for it goes.
    fn release(&self, db_id: &str) {
        if let Some(reach) = locked(&self.reaches).remove(db_id) {
            reach.close();
        }
        locked(&self.targets).remove(db_id);
        locked(&self.tls).remove(db_id);
    }

    fn tls_state(&self, db_id: &str) -> Option<TlsState> {
        locked(&self.tls).get(db_id).copied()
    }

    /// A refused password saved on this device is marked as refused (`DatabaseSecrets::refuse`): it stays in its store, is not sent
    /// again, and the person is asked next time until they replace it. Any other refused password, remembered in memory or just typed,
    /// goes from memory, and the person is asked next time. A sign-in whose server is no longer kept is taken for one of the latter.
    fn wrong_password(&self, db: &SavedDatabase, material: u64) -> bool {
        let saved = locked(&self.targets)
            .get(&db.id)
            .and_then(|kept| kept.iter().find(|(number, target)| *number == material && target.saved_password).map(|(_, target)| target.saved_token.clone()));
        if let Some(token) = &saved {
            self.secrets.refuse(db, token);
        } else if let Err(error) = self.secrets.forget((self.logins)(db).as_ref(), &db.id, false) {
            eprintln!("[databases] the sign-in password of {} could not be forgotten: {error}", db.id);
        }
        saved.is_some()
    }
}

// ---- The clear-text guard ----

/// Where `ClearTextGuard` is in the server's first messages.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Inspecting {
    /// Reading a message's head: its type byte, its length and, for an authentication request, its code. `have` bytes of it came.
    Head { have: usize },
    /// Passing over the rest of a message that precedes the first authentication request, `left` bytes of it.
    Body { left: usize },
    /// Past the first authentication request, or an error: nothing more is looked at.
    Done,
}

/// A connection to a PostgreSQL server that ends when the server's first authentication request asks for the password in clear text
/// (`AuthenticationCleartextPassword`), before the client can answer it. It reads the server's messages just far enough to see that
/// request: the type byte `R`, the length and the code. The messages that may come before it (a notice, a parameter) are passed over; an
/// error, or an authentication request of another kind, ends the looking. Every byte is passed on as it comes, nothing is held back,
/// except those of a refused request: once refused, every read and write fails.
pub(crate) struct ClearTextGuard<S> {
    inner: S,
    head: [u8; 9],
    inspecting: Inspecting,
    refused: bool,
}

impl<S> ClearTextGuard<S> {
    pub(crate) fn new(inner: S) -> Self {
        ClearTextGuard { inner, head: [0; 9], inspecting: Inspecting::Head { have: 0 }, refused: false }
    }

    /// Looks at `data`, the next bytes the server sent; `Err` when they finish a clear-text password request.
    fn inspect(&mut self, mut data: &[u8]) -> Result<(), ()> {
        while !data.is_empty() {
            match self.inspecting {
                Inspecting::Done => return Ok(()),
                Inspecting::Body { left } => {
                    let skipped = left.min(data.len());
                    data = &data[skipped..];
                    self.inspecting = if skipped == left { Inspecting::Head { have: 0 } } else { Inspecting::Body { left: left - skipped } };
                }
                Inspecting::Head { have } => {
                    // An authentication request's head carries its code; any other's is its type and length.
                    let wanted = if have > 0 && self.head[0] == b'R' { 9 } else { 5 };
                    let taken = (wanted - have).min(data.len());
                    self.head[have..have + taken].copy_from_slice(&data[..taken]);
                    data = &data[taken..];
                    let have = have + taken;
                    self.inspecting = Inspecting::Head { have };
                    if have < 5 {
                        continue;
                    }
                    let length = u32::from_be_bytes([self.head[1], self.head[2], self.head[3], self.head[4]]) as usize;
                    match self.head[0] {
                        // A request too short to carry a code is the client's to refuse.
                        b'R' if length < 8 => self.inspecting = Inspecting::Done,
                        b'R' if have == 9 => {
                            self.inspecting = Inspecting::Done;
                            if u32::from_be_bytes([self.head[5], self.head[6], self.head[7], self.head[8]]) == CLEAR_TEXT_PASSWORD {
                                return Err(());
                            }
                        }
                        b'R' => {}
                        b'E' => self.inspecting = Inspecting::Done,
                        // A length that counts less than itself is the client's to refuse.
                        _ if length < 4 => self.inspecting = Inspecting::Done,
                        _ => self.inspecting = Inspecting::Body { left: length - 4 },
                    }
                }
            }
        }
        Ok(())
    }
}

fn refused() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, CLEAR_TEXT_REFUSED)
}

impl<S: AsyncRead + Unpin> AsyncRead for ClearTextGuard<S> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        if self.refused {
            return Poll::Ready(Err(refused()));
        }
        let before = buf.filled().len();
        ready!(Pin::new(&mut self.inner).poll_read(cx, buf))?;
        let this = &mut *self;
        if this.inspect(&buf.filled()[before..]).is_err() {
            // The bytes of this read, the request among them, never reach the client.
            buf.set_filled(before);
            this.refused = true;
            return Poll::Ready(Err(refused()));
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ClearTextGuard<S> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, data: &[u8]) -> Poll<io::Result<usize>> {
        if self.refused {
            return Poll::Ready(Err(refused()));
        }
        Pin::new(&mut self.inner).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
#[path = "postgres_upstream_tests.rs"]
mod tests;
