//! How a console or an AI request reaches a saved PostgreSQL server: the way to it (`Reach`, directly or through a library host), the
//! password it is signed in to with (this device's, or the one the person types when there is none), and the connection, with TLS as the
//! record's mode asks for it (`postgres_tls::dial`). A server reached in clear text over the network is not given a password in clear text
//! (`ClearTextGuard`). Which upstream a saved database is reached through is `upstream_for`'s choice.
#![cfg_attr(not(test), allow(dead_code))]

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
use super::auth_window::{NativeOwner, SignInOwner, SignInTo, TauriAuthSurface};
use super::broker::Broker;
use super::connect::CancelToken;
use super::database_path::{BrokerLink, HostLink};
use super::database_ports::{locked, BoxStream, Dialling, NotReady, Prepared, Upstream};
use super::database_reach::{Endpoint, Reach};
use super::database_secrets::{checked_password, DatabaseSecrets};
use super::database_upstream::CloudSqlUpstream;
use super::postgres_tls::{self, TlsState};
use super::protocol::{AiAsker, QuestionKind};
use super::tunnels::snapshot;
use crate::state::AppState;
use crate::sync::databases::{DatabaseKind, SavedDatabase, TlsMode};
use crate::sync::env::{Keychain, OsKeychain};
use crate::sync::records_v3::SyncStateV3;

/// What a database of a kind Lunport has no upstream for is refused with.
const NOT_YET: &str = "Lunport cannot open this kind of database yet.";
/// What a database that is not a PostgreSQL server is refused with.
const NOT_POSTGRES: &str = "This is not a PostgreSQL server.";
/// What a connection to a server is refused with when the server asks for the password in clear text over a connection that is neither
/// encrypted nor kept off the network.
pub(crate) const CLEAR_TEXT_REFUSED: &str =
    "The server asked for the password in clear text over an unencrypted connection. Use a TLS mode that encrypts, or connect through a host.";
/// What a connection fails with when its database was not got ready, or was released since.
const NOT_READY: &str = "the connection to the server is not ready. Connect again.";
/// The code of `AuthenticationCleartextPassword`, the authentication request that asks for the password as it is.
const CLEAR_TEXT_PASSWORD: u32 = 3;

/// Makes the owner that asks the person on behalf of a connection that `cancel` cancels, in the name of the AI client whose request it is
/// (`None`: the person's). A question that signs in to the database itself, rather than to a host on the way, says so (`SignInTo`).
type MakeOwner = Arc<dyn Fn(&CancelToken, Option<&AiAsker>, Option<SignInTo>) -> Box<dyn Owner + Send> + Send + Sync>;
/// The library as it is now, whose hosts a server may be reached through.
type Library = Arc<dyn Fn() -> Result<SyncStateV3, String> + Send + Sync>;

/// Picks the upstream `db` is reached through by its kind: Cloud SQL's for a Cloud SQL instance, a PostgreSQL server's for one. A kind
/// Lunport cannot open yet is refused with the sentence of why.
#[cfg_attr(test, allow(dead_code))]
pub(crate) fn upstream_for(app: &tauri::AppHandle, broker: &Arc<Broker>, db: &SavedDatabase) -> Result<Arc<dyn Upstream>, String> {
    by_kind(db, || Arc::new(CloudSqlUpstream::for_app(app, broker)), || Arc::new(PostgresUpstream::for_app(app)))
}

/// `upstream_for` with the upstreams it picks from made by `cloud_sql` and `postgres`, only the one picked.
fn by_kind(db: &SavedDatabase, cloud_sql: impl FnOnce() -> Arc<dyn Upstream>, postgres: impl FnOnce() -> Arc<dyn Upstream>) -> Result<Arc<dyn Upstream>, String> {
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
}

/// How the console and the AI requests reach saved PostgreSQL servers. Each database has a way of its own (`Reach`), kept from `prepare`
/// until `release`; its password is the one this device holds (`DatabaseSecrets`), or else the one the person types in Lunport's window,
/// remembered in memory until Lunport quits. The questions of a request an AI client made name the client, and the keychain is read for
/// it without interaction.
pub(crate) struct PostgresUpstream {
    /// Opens the session to the host a server is reached through, as connecting to that host does.
    link: Arc<dyn HostLink>,
    library: Library,
    secrets: Arc<DatabaseSecrets>,
    keychain: Arc<dyn Keychain>,
    make_owner: MakeOwner,
    /// The way to each database, by its id.
    reaches: Mutex<HashMap<String, Arc<Reach>>>,
    /// Where each database's connections dial, by its id.
    targets: Mutex<HashMap<String, Target>>,
    /// How the last connection to each database turned out, by its id; the connections record it as they dial.
    tls: Arc<Mutex<HashMap<String, TlsState>>>,
    /// The number of the next connection got ready, counted from 1: a server has no material, and the number only tells them apart.
    prepared: AtomicU64,
}

impl PostgresUpstream {
    /// The upstream of the app: the broker's connector for the hosts servers are reached through, this device's passwords in the session's
    /// memory and the system keychain, and the person's questions in Lunport's windows, naming the AI client whose request asks.
    #[cfg_attr(test, allow(dead_code))]
    pub(crate) fn for_app(app: &tauri::AppHandle) -> PostgresUpstream {
        let state = app.state::<AppState>();
        let hub = Arc::clone(&state.session.auth_questions);
        let requests = AtomicU64::new(0);
        let (for_owner, for_library) = (app.clone(), app.clone());
        PostgresUpstream {
            link: Arc::new(BrokerLink { app: app.clone() }),
            library: Arc::new(move || snapshot(&for_library)),
            secrets: Arc::clone(&state.session.database_secrets),
            keychain: Arc::new(OsKeychain),
            make_owner: Arc::new(move |cancel: &CancelToken, ai: Option<&AiAsker>, sign_in_to: Option<SignInTo>| -> Box<dyn Owner + Send> {
                let owner = NativeOwner {
                    ai: ai.cloned(),
                    hub: Arc::clone(&hub),
                    surface: Arc::new(TauriAuthSurface { app: for_owner.clone() }),
                    request_id: format!("database-server-{}", requests.fetch_add(1, Ordering::Relaxed)),
                    cancel: cancel.clone(),
                };
                match sign_in_to {
                    Some(to) => Box::new(SignInOwner { owner, to }),
                    None => Box::new(owner),
                }
            }),
            reaches: Mutex::default(),
            targets: Mutex::default(),
            tls: Arc::default(),
            prepared: AtomicU64::new(1),
        }
    }

    /// The way to the database `id`, made the first time it is asked for.
    fn reach(&self, id: &str) -> Arc<Reach> {
        let mut reaches = locked(&self.reaches);
        let reach = reaches.entry(id.to_string()).or_insert_with(|| Arc::new(Reach::new(Arc::clone(&self.link), Arc::clone(&self.library))));
        Arc::clone(reach)
    }

    /// Gets a connection to `db` ready, as `prepare` answers it: the way to the server opened, and the password to sign in with, asked of
    /// the person when this device has none. The questions name `ai`, the AI client whose request it is (`None`: the person's), and the
    /// keychain is read for an AI client's request without interaction.
    fn ready(&self, db: &SavedDatabase, cancel: &CancelToken, ai: Option<&AiAsker>) -> Result<Prepared, NotReady> {
        let server = db.server.as_ref().filter(|_| db.kind() == DatabaseKind::Postgres).ok_or_else(|| NotReady::Failed(NOT_POSTGRES.to_string()))?;
        let host_owner = (self.make_owner)(cancel, ai, None);
        let endpoint = self.reach(&db.id).open(db, host_owner.as_ref(), cancel, ai, &|_| {})?;
        let saved = match ai {
            None => self.secrets.password(self.keychain.as_ref(), db).map_err(NotReady::Failed)?,
            // A keychain that would have to ask first holds none for an AI client's request: the person is asked instead.
            Some(_) => self.secrets.password_noninteractive(self.keychain.as_ref(), db).ok().flatten(),
        };
        let password = match saved {
            Some(password) => password,
            None => self.ask_password(db, cancel, ai)?,
        };
        locked(&self.targets).insert(db.id.clone(), Target { endpoint, tls: server.tls, ca_pem: server.ca_pem.clone() });
        let material = self.prepared.fetch_add(1, Ordering::Relaxed);
        // An empty answer signs in without a password.
        Ok(Prepared { user: server.user.clone(), material, password: Some(password).filter(|password| !password.is_empty()) })
    }

    /// Asks the person for the password `db` is signed in to with, in the name of `ai`, and remembers the answer in memory until Lunport
    /// quits. For an AI client's request the keychain is not touched while it is remembered: a saved password it could not read stays.
    /// One that cannot be remembered is used all the same, and asked for again next time.
    fn ask_password(&self, db: &SavedDatabase, cancel: &CancelToken, ai: Option<&AiAsker>) -> Result<Zeroizing<String>, NotReady> {
        let server = db.server.as_ref().ok_or_else(|| NotReady::Failed(NOT_POSTGRES.to_string()))?;
        let text = format!("Password for {} on {} ({}:{})", label(&server.user), label(&db.name), label(&server.host), server.port);
        let owner = (self.make_owner)(cancel, ai, Some(SignInTo::Database));
        let answer = match owner.ask(QuestionKind::Password, &text, false, None) {
            Reply::Answer(answer) => answer,
            Reply::Cancelled | Reply::TimedOut | Reply::Gone => return Err(NotReady::Refused(format!("No password was given for {}.", label(&db.name)))),
        };
        let password = checked_password(answer).map_err(NotReady::Refused)?;
        let remembered = match ai {
            None => self.secrets.store(self.keychain.as_ref(), db, password.clone(), false),
            Some(_) => self.secrets.remember(db, password.clone()),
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

    /// Dials the server as `prepare` found it, with TLS as its mode asks for it, and records how the connection turned out. A connection in
    /// clear text to a server on the network is guarded: it ends when the server asks for the password in clear text.
    fn connect(&self, db_id: &str, material: Option<u64>) -> Dialling {
        let Some(target) = locked(&self.targets).get(db_id).cloned() else {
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
        Dialling { material, stream }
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

    /// The password remembered in memory goes, and the person is asked next time; the one saved in the keychain stays, and the person
    /// replaces it in the database's settings.
    fn wrong_password(&self, db: &SavedDatabase) {
        if let Err(error) = self.secrets.forget(self.keychain.as_ref(), &db.id, false) {
            eprintln!("[databases] the sign-in password of {} could not be forgotten: {error}", db.id);
        }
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
