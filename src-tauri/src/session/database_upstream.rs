//! How the local ports of the saved databases reach Cloud SQL: the grant a database asks for, the connection material the Cloud SQL Admin
//! API signs, and the TLS dial to the instance, kept for a database's next connections while they last. A database reached through a host
//! of the library is dialled through an SSH session to that host (`HostPath`), kept while the database runs and the session lives. Start
//! gets all of it ready before the port runs (`Upstream::warm`), and reports each step as it begins.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use futures_util::future::BoxFuture;
use rustls::pki_types::ServerName;
use rustls::ClientConfig;
use tauri::Manager;

use super::auth::{label, Owner, Reply};
use super::auth_window::{NativeOwner, TauriAuthSurface};
use super::broker::Broker;
use super::connect::CancelToken;
use super::database_access::{fetch_material, grant_state, obtain_grant, Grace, GrantState};
use super::database_path::{BrokerLink, HostLink, HostPath};
use super::database_ports::{locked, BoxStream, Dialling, NotReady, Prepared, Upstream};
use super::databases::DatabaseStep;
use super::grants::GrantGates;
use super::protocol::{AiAsker, QuestionKind};
use super::tunnels::snapshot;
use crate::error::AppError;
use crate::gcp::cloudsql::SqlAdmin;
use crate::gcp::cloudsql_tls::{self, client_config, server_name, ServerIdentity};
use crate::gcp::rest::GcpClient;
use crate::ssh::forward;
use crate::ssh::HopRef;
use crate::state::AppState;
use crate::sync::databases::SavedDatabase;
use crate::sync::record_repository as repo;
use crate::sync::records_v3::SyncStateV3;

/// How long before a client certificate stops being useful a connection gets a new one.
pub const REFRESH_AHEAD: Duration = Duration::from_secs(4 * 60);
/// How long a check that a grant is held is trusted at most.
const GRANT_RECHECK: Duration = Duration::from_secs(5 * 60);
/// What a connection is refused with when the port stopped while its session to the host opened.
const CANCELLED: &str = "The connection was cancelled.";
/// Why a connection through a host could not get its forward when the database stopped meanwhile and took the session along.
const PATH_CLOSED: &str = "The connection to the host closed. Connect again.";
/// Why a quiet refresh through a host gets no material: its session to the host ended, and a refresh opens none.
const NO_LIVE_PATH: &str = "The connection through the host ended. Reconnect to go on.";
/// What a connection that has no material to dial with fails with.
const NO_CERTIFICATE: &str = "no certificate is ready for it. Connect again.";
/// What a connection through a host fails with when the forward it would dial does not run.
const PATH_NOT_OPEN: &str = "the connection through the host is not open. Connect again.";
/// What a database that is a server or a file rather than a Cloud SQL instance is refused with.
const NOT_CLOUD_SQL: &str = "This is not a Cloud SQL database.";

/// Makes the owner that asks the person on behalf of a connection that `cancel` cancels, in the name of the AI client whose request starts
/// the database (`None`: the person's start, and an app's connection).
type MakeOwner = Arc<dyn Fn(&CancelToken, Option<&AiAsker>) -> Box<dyn Owner + Send> + Send + Sync>;
/// Dials an instance: the address to dial, the TLS configuration of the connection, and the name its certificate must be made out to.
type Dialer = Arc<dyn Fn(SocketAddr, Arc<ClientConfig>, ServerName<'static>) -> BoxFuture<'static, io::Result<BoxStream>> + Send + Sync>;

/// Who the questions on a connection's way are put to.
#[derive(Clone, Copy)]
enum Asking<'a> {
    /// The person, in Lunport's windows, in the name of the AI client whose request starts the database (`None`: the person's own start,
    /// and an app's connection).
    Person(Option<&'a AiAsker>),
    /// Nobody: every question is refused (`Refusing`), and no session to a host is opened, since a host's server key is asked about in a
    /// window of its own.
    Nobody,
}

impl<'a> Asking<'a> {
    /// The AI client the questions name.
    fn ai(self) -> Option<&'a AiAsker> {
        match self {
            Asking::Person(ai) => ai,
            Asking::Nobody => None,
        }
    }
}

/// The owner of a refresh that may ask nobody: it answers every question as an owner that went away does. `Reply::Gone`, not
/// `Reply::Cancelled`: the connections that wait at the same grant gate are not told that the person declined.
struct Refusing;

impl Owner for Refusing {
    fn ask(&self, _: QuestionKind, _: &str, _: bool, _: Option<Instant>) -> Reply {
        Reply::Gone
    }

    fn host_key_notice(&self, _: &str) {}

    fn banner(&self, _: &str) {}
}

/// How the app's ports reach Cloud SQL. The grant a database asks for is requested through the gates hosts use, so that a host and a
/// database that need the same grant ask the person once; the connection material comes from the Cloud SQL Admin API. Both are kept for a
/// database's next connections while they last: a check that the grant is held for five minutes at most and never past the grant's end,
/// the material until `REFRESH_AHEAD` before its certificate stops being useful. Both are for the Google account the connections sign in
/// as, and go when it changes; a grant that ended takes the material had under it along. A database reached through a host shares one
/// session to that host among its connections, opened as the database starts once the grant is had, opened again when it dies, and closed
/// when the database stops; the connections dial the loopback end of a forward on it to the instance's private address.
pub(crate) struct CloudSqlUpstream {
    gcp: Arc<dyn GcpClient>,
    sql: Arc<dyn SqlAdmin>,
    gates: Arc<GrantGates>,
    make_owner: MakeOwner,
    now: Arc<dyn Fn() -> SystemTime + Send + Sync>,
    /// gcloud's active account as it is now, which a database saved without an account signs in as.
    active_account: Arc<dyn Fn() -> Option<String> + Send + Sync>,
    /// The library as it is now, whose grant memory a grant question starts from.
    library: Arc<dyn Fn() -> Result<SyncStateV3, String> + Send + Sync>,
    /// Remembers a grant the person asked for: the entitlement's full name, the justification and the length in seconds.
    remember: Arc<dyn Fn(&str, &str, u32) + Send + Sync>,
    /// Opens the session to the host a database is reached through, as connecting to that host does.
    link: Arc<dyn HostLink>,
    dial: Dialer,
    /// What each database's connections share, by the database's id.
    routes: Mutex<HashMap<String, Arc<Route>>>,
    /// The number of the next material fetched, counted from 1.
    generations: AtomicU64,
}

/// What the connections to one database, as it was saved, share. A database saved anew (another account, instance, grant check or route)
/// gets a route of its own: a connection still on its way with the route before cannot leave anything in it.
///
/// Its locks are taken in the order `CloudSqlUpstream::routes`, `opening`, `fetching`, `kept`, `path`, each after the ones before it. Only
/// `opening` is held while the person may be asked (the questions of the host's login), and never `kept` or `path`, which async code takes.
struct Route {
    database: SavedDatabase,
    /// Held while the material is fetched, so that connections that start together share one fetch.
    fetching: Mutex<()>,
    kept: Mutex<Kept>,
    /// Held by a connection through a host from the moment it looks at the path until its forward is had: connections that start together
    /// share one session and one forward, and the path a connection got ready on is the one its forward goes on. It keeps the last open of
    /// the path that failed: the connections that waited behind that open take its failure as theirs.
    opening: Mutex<Option<FailedOpen>>,
    /// How many opens of the path have ended, counted under `opening` as each ends. A connection reads it before it waits for `opening`, so
    /// an open that fails with a higher number is one it waited behind.
    opened: AtomicU64,
    /// The session to the host the database is reached through, with its forward to the instance, while it lives. It is taken out, which
    /// closes it, when the database stops or is saved anew.
    path: Mutex<Option<HostPath>>,
    /// How many connections read `opened` and came to `opening` (the tests wait for one to queue behind an open).
    #[cfg(test)]
    queued: std::sync::atomic::AtomicUsize,
}

/// An open of a route's path that failed: its number, as `Route::opened` counted it when it ended, and the failure.
struct FailedOpen {
    number: u64,
    failure: NotReady,
}

/// What was had for a database, kept for its next connections.
#[derive(Default)]
struct Kept {
    grant: Option<CheckedGrant>,
    dial: Option<Dial>,
    /// The Google account of the last certificate, as the token source resolved it.
    account: Option<String>,
    /// When the grant the kept material was had under ends, as the last check that found it held saw it: `Some(None)` when it has no
    /// end or none is needed, `None` while that is not known. A cancel request does not dial with material past it (`connect`).
    grant_ends: Option<Option<SystemTime>>,
}

impl Kept {
    /// Lets go of what was had for another account than `account`, the one the connections sign in as now (`None`: gcloud has no active
    /// account, and the token source falls back to its default credentials).
    fn keep_for(&mut self, account: &Option<String>) {
        let other = self.grant.as_ref().is_some_and(|check| check.for_account != *account) || self.dial.as_ref().is_some_and(|dial| dial.for_account != *account);
        if other {
            *self = Kept::default();
        }
    }
}

/// A check that found the grant held. One that found it given moments before is not kept: every connection checks such a grant again, so
/// that the time Google is given to see it ends when the grant is no longer that fresh.
struct CheckedGrant {
    /// The account the connections signed in as when it was checked.
    for_account: Option<String>,
    until: Option<SystemTime>,
    checked_at: SystemTime,
}

impl CheckedGrant {
    /// Whether the check still stands at `now`: it is younger than `GRANT_RECHECK`, and the grant has not reached its end.
    fn stands(&self, now: SystemTime) -> bool {
        now < self.checked_at + GRANT_RECHECK && self.until.is_none_or(|until| now < until)
    }
}

/// What a connection dials the instance with.
struct Dial {
    /// Which material this is: a connection that failed with it takes back this one only.
    generation: u64,
    /// The account the connections signed in as when it was fetched.
    for_account: Option<String>,
    iam_user: String,
    /// When the certificate stops being useful (`EphemeralCert::expires_at`).
    expires_at: SystemTime,
    /// The address the connections dial, on port `cloudsql_tls::PORT`: the instance's public one, or its private one for a database
    /// reached through a host (`Material::ip`).
    ip: IpAddr,
    config: Arc<ClientConfig>,
    name: ServerName<'static>,
}

/// Refuses `db` with `NOT_CLOUD_SQL` unless it is a Cloud SQL instance, before Google, a host or the person is asked anything.
fn cloud_sql(db: &SavedDatabase) -> Result<(), NotReady> {
    if db.is_cloud_sql() {
        Ok(())
    } else {
        Err(NotReady::Failed(NOT_CLOUD_SQL.to_string()))
    }
}

impl CloudSqlUpstream {
    /// Prepare a short-lived AI database session while attributing native grant and host questions to its client.
    pub(crate) fn prepare_for_ai(&self, db: &SavedDatabase, cancel: &CancelToken, ai: &AiAsker) -> Result<Prepared, NotReady> {
        cloud_sql(db)?;
        self.ready(db, cancel, Asking::Person(Some(ai)), &|_| {})
    }

    /// Gets `db`'s connection material anew, as `prepare` does, but asks nobody: a grant that must be asked for is refused
    /// (`NotReady::Refused`), and a session to the host `db` is reached through is used only while it lives, never opened. A console's
    /// Cancel calls it when the material it would dial with is gone (a certificate past its use, or one a grant's end took along), so that
    /// no window opens for a cancel request. It blocks as `prepare` does, so it runs on a blocking thread.
    pub(crate) fn refresh_quietly(&self, db: &SavedDatabase, cancel: &CancelToken) -> Result<(), NotReady> {
        cloud_sql(db)?;
        self.ready(db, cancel, Asking::Nobody, &|_| {}).map(drop)
    }

    /// The owner the questions of a connection that `cancel` cancels are put to.
    fn owner(&self, cancel: &CancelToken, asking: Asking<'_>) -> Box<dyn Owner + Send> {
        match asking {
            Asking::Person(ai) => (self.make_owner)(cancel, ai),
            Asking::Nobody => Box::new(Refusing),
        }
    }

    /// The upstream of the app's ports: Google's APIs through the app's clients, the broker's grant gates and its connector for the hosts
    /// databases are reached through, the person's questions in Lunport's windows (naming the AI client whose request starts a database,
    /// when one does), and this device's grant memory.
    pub(crate) fn for_app(app: &tauri::AppHandle, broker: &Broker) -> CloudSqlUpstream {
        let state = app.state::<AppState>();
        let hub = Arc::clone(&state.session.auth_questions);
        let requests = AtomicU64::new(0);
        let (for_owner, for_library, for_memory) = (app.clone(), app.clone(), app.clone());
        CloudSqlUpstream {
            gcp: state.gcp.clone(),
            sql: Arc::clone(&state.sqladmin),
            gates: broker.grants(),
            make_owner: Arc::new(move |cancel: &CancelToken, ai: Option<&AiAsker>| -> Box<dyn Owner + Send> {
                Box::new(NativeOwner {
                    ai: ai.cloned(),
                    hub: Arc::clone(&hub),
                    surface: Arc::new(TauriAuthSurface { app: for_owner.clone() }),
                    request_id: format!("database-{}", requests.fetch_add(1, Ordering::Relaxed)),
                    cancel: cancel.clone(),
                })
            }),
            now: Arc::new(SystemTime::now),
            // Two small files of gcloud's, read for every connection: what the token source signs in as when it is given no account.
            active_account: Arc::new(|| crate::gcp::auth::active_account(&super::transports::gcloud_config_dir())),
            library: Arc::new(move || snapshot(&for_library)),
            // What the person asked for is remembered for the entitlement on this device, as for a host; a memory that cannot be written
            // does not fail the connection.
            remember: Arc::new(move |name: &str, justification: &str, duration_secs: u32| {
                let _ = crate::sync::engine::with_env(&for_memory, |env| {
                    let now = env.now();
                    crate::sync::record_runtime::mutate_records(env, |state| {
                        Ok(crate::sync::pam_records::remember(state, name, justification, duration_secs, None, now).unwrap_or_else(|| state.clone()))
                    })?;
                    env.events.wake();
                    Ok::<_, AppError>(())
                });
            }),
            link: Arc::new(BrokerLink { app: app.clone() }),
            dial: Arc::new(|address: SocketAddr, config: Arc<ClientConfig>, name: ServerName<'static>| -> BoxFuture<'static, io::Result<BoxStream>> {
                Box::pin(async move { cloudsql_tls::dial(address, config, name).await.map(|stream| Box::new(stream) as BoxStream) })
            }),
            routes: Mutex::default(),
            generations: AtomicU64::new(1),
        }
    }

    /// What `db`'s connections share: a new route when `db` was saved anew since the last one. The route it replaces closes its path now,
    /// as a database that stops does.
    fn route(&self, db: &SavedDatabase) -> Arc<Route> {
        let mut routes = locked(&self.routes);
        if let Some(route) = routes.get(&db.id).filter(|route| route.database == *db) {
            return Arc::clone(route);
        }
        let route = Arc::new(Route { database: db.clone(), fetching: Mutex::new(()), kept: Mutex::default(), opening: Mutex::new(None), opened: AtomicU64::new(0), path: Mutex::new(None), #[cfg(test)] queued: Default::default() });
        if let Some(before) = routes.insert(db.id.clone(), Arc::clone(&route)) {
            drop(locked(&before.path).take());
        }
        route
    }

    /// Whether the grant `db` asks for is held for `account`; PAM is asked when the last check no longer stands. When none is, the material
    /// had under the grant that ended goes, and a grant is asked for as `asking` says: in Lunport's window, in the AI client's name when its
    /// request starts the database, or of nobody, which refuses it. Answers whether the grant was given moments ago.
    fn grant(&self, db: &SavedDatabase, route: &Route, account: &Option<String>, cancel: &CancelToken, asking: Asking<'_>) -> Result<bool, NotReady> {
        if db.pam.is_none() {
            return Ok(false);
        }
        let now = (self.now)();
        if locked(&route.kept).grant.as_ref().is_some_and(|check| check.for_account == *account && check.stands(now)) {
            return Ok(false);
        }
        match grant_state(self.gcp.as_ref(), db, now)? {
            GrantState::NotNeeded => {
                locked(&route.kept).grant_ends = Some(None);
                Ok(false)
            }
            GrantState::Held { recent, until } => {
                let mut kept = locked(&route.kept);
                kept.grant = (!recent).then(|| CheckedGrant { for_account: account.clone(), until, checked_at: now });
                kept.grant_ends = Some(until);
                Ok(recent)
            }
            GrantState::Needed => {
                {
                    let mut kept = locked(&route.kept);
                    kept.grant = None;
                    kept.dial = None;
                    kept.grant_ends = None;
                }
                // However the request ended, the grant was not had: the connection's grant is refused.
                self.ask_for_grant(db, cancel, asking).map_err(NotReady::Refused)?;
                // When the grant just given ends is kept for the cancel requests; a check that fails leaves it unknown.
                if let Ok(GrantState::Held { until, .. }) = grant_state(self.gcp.as_ref(), db, (self.now)()) {
                    locked(&route.kept).grant_ends = Some(until);
                }
                Ok(true)
            }
        }
    }

    /// Asks the person for the grant `db` needs and requests it, as a connection does when none is held: through the app's gates, in
    /// Lunport's Request-a-grant window, remembering on this device what they answered. Answers when the grant is active, or with the
    /// sentence of why not. Blocks until then (for as long as the person takes to answer, and then for the request), so it runs on a
    /// blocking thread.
    pub(crate) fn request_grant(&self, db: &SavedDatabase, cancel: &CancelToken) -> Result<(), String> {
        cloud_sql(db).map_err(|refused| refused.sentence().to_string())?;
        self.ask_for_grant(db, cancel, Asking::Person(None))
    }

    /// `request_grant`, with the question put as `asking` says.
    fn ask_for_grant(&self, db: &SavedDatabase, cancel: &CancelToken, asking: Asking<'_>) -> Result<(), String> {
        let library = (self.library)()?;
        let owner = self.owner(cancel, asking);
        let remember = |name: &str, justification: &str, duration_secs: u32| (self.remember)(name, justification, duration_secs);
        let max_secs = |account: Option<&str>, name: &str| super::grants::entitlement_max_secs(self.gcp.clone(), account, name, super::grants::MAX_LOOKUP_WAIT);
        obtain_grant(&self.gates, self.gcp.as_ref(), owner.as_ref(), &library, db, &max_secs, &remember, cancel)
    }

    /// The database user of `db`'s connections as `account`, the number of the material to dial it with and the instance address it dials,
    /// kept until `REFRESH_AHEAD` before its certificate stops being useful and fetched anew after that (`recent_grant`: the grant it relies
    /// on was given moments ago). Also answers whether the new certificate is for another account than the last one although `account`
    /// reads the same: the token source's credentials changed under it, and the grant was checked for the other account.
    fn material(&self, db: &SavedDatabase, route: &Route, account: &Option<String>, recent_grant: bool, cancel: &CancelToken) -> Result<(String, u64, IpAddr, bool), NotReady> {
        let _fetching = locked(&route.fetching);
        let usable = |dial: &&Dial| dial.for_account == *account && (self.now)() + REFRESH_AHEAD < dial.expires_at;
        if let Some(dial) = locked(&route.kept).dial.as_ref().filter(usable) {
            return Ok((dial.iam_user.clone(), dial.generation, dial.ip, false));
        }
        let material = fetch_material(self.sql.as_ref(), db, recent_grant, Grace::default(), cancel)?;
        let identity = ServerIdentity { dns_name: material.settings.dns_name.clone(), project: db.project.clone(), instance: db.instance.clone() };
        let config = client_config(&material.settings, &material.cert, &material.key, &identity).map_err(NotReady::Failed)?;
        let mut kept = locked(&route.kept);
        let other_account = kept.account.as_ref().is_some_and(|before| *before != material.cert.account);
        if other_account {
            kept.grant = None;
        }
        kept.account = Some(material.cert.account.clone());
        let generation = self.generations.fetch_add(1, Ordering::Relaxed);
        kept.dial = Some(Dial {
            generation,
            for_account: account.clone(),
            iam_user: material.iam_user.clone(),
            expires_at: material.cert.expires_at,
            ip: material.ip,
            config,
            name: server_name(&identity),
        });
        Ok((material.iam_user.clone(), generation, material.ip, other_account))
    }

    /// Makes `route`'s path to `host`, the host `db` is reached through, live, and answers the host's alias together with `route.opening`,
    /// which the caller holds until its forward is had. The live path is kept, and a dead one is replaced by a session the link opens now
    /// (dropping the dead one closes it). A connection that waited for `opening` while an open of the path was on its way takes that open's
    /// failure when it failed, and opens nothing: the person is not asked once more for each connection that waited, and an unreachable
    /// host does not hold each of them for a connect timeout in turn. One that comes after the failure opens anew. It blocks for as long as
    /// the connect takes, the questions the host's login asks of the person included: they are asked in the AI client's name when its
    /// request starts the database, and `step` is told `DatabaseStep::Grant` while the host's own grant is asked for. When `asking` is
    /// nobody, only a live path is used: a dead one fails, and none is opened.
    fn path<'r>(
        &self,
        db: &SavedDatabase,
        route: &'r Route,
        host: &str,
        cancel: &CancelToken,
        asking: Asking<'_>,
        step: &(dyn Fn(DatabaseStep) + Sync),
    ) -> Result<(MutexGuard<'r, Option<FailedOpen>>, String), NotReady> {
        // The opens that had ended when this connection came: one that ends after it, failing, is one it waited behind.
        let seen = route.opened.load(Ordering::SeqCst);
        #[cfg(test)]
        route.queued.fetch_add(1, Ordering::SeqCst);
        let mut opening = locked(&route.opening);
        {
            let mut path = locked(&route.path);
            if let Some(live) = path.as_ref().filter(|path| path.alive()) {
                return Ok((opening, live.alias().to_string()));
            }
            drop(path.take());
        }
        // A refresh that may ask nobody opens no session: it is not an open, and the connections waiting behind it open their own.
        if matches!(asking, Asking::Nobody) {
            return Err(NotReady::Failed(NO_LIVE_PATH.to_string()));
        }
        if let Some(failed) = opening.as_ref().filter(|failed| failed.number > seen) {
            return Err(failed.failure.clone());
        }
        let opened = self.open_path(db, route, host, cancel, asking.ai(), step);
        let number = route.opened.fetch_add(1, Ordering::SeqCst) + 1;
        match opened {
            Ok(alias) => Ok((opening, alias)),
            Err(failure) => {
                *opening = Some(FailedOpen { number, failure: failure.clone() });
                Err(failure)
            }
        }
    }

    /// Opens a session to `host` as `route`'s path, as `path` does when none is live, and answers the host's alias. The caller holds
    /// `route.opening`.
    fn open_path(&self, db: &SavedDatabase, route: &Route, host: &str, cancel: &CancelToken, ai: Option<&AiAsker>, step: &(dyn Fn(DatabaseStep) + Sync)) -> Result<String, NotReady> {
        let library = (self.library)().map_err(NotReady::Failed)?;
        let Ok(view) = repo::get_host(&library, host) else {
            return Err(NotReady::Failed(format!(
                "{} connects through a host that is no longer in your library. Choose another host in its settings.",
                label(&db.name)
            )));
        };
        let alias = view.host.payload.alias;
        let owner = (self.make_owner)(cancel, ai);
        let opened = self.link.open(host, &Stepping { inner: owner.as_ref(), step }, cancel, ai);
        if cancel.is_cancelled() {
            // A session that opened anyway goes with a path of its own, which closes it.
            drop(opened.map(|session| HostPath::new(session, alias)));
            return Err(NotReady::Failed(CANCELLED.to_string()));
        }
        let session = opened.map_err(|sentence| NotReady::Failed(format!("Could not connect through {}: {sentence}", label(&alias))))?;
        *locked(&route.path) = Some(HostPath::new(session, alias.clone()));
        Ok(alias)
    }

    /// Has `route`'s path forward a port of 127.0.0.1 to the instance at `ip`, unless such a forward runs already. `alias` is the host's, as
    /// `path` answered it. The caller holds `route.opening`.
    fn forward(&self, db: &SavedDatabase, route: &Route, alias: &str, ip: IpAddr) -> Result<(), NotReady> {
        let mut path = locked(&route.path);
        let forwarded = match path.as_mut() {
            Some(path) => path.forward_to(ip).map(drop),
            // Only a database that stops, or is saved anew, takes the path away meanwhile.
            None => Err(PATH_CLOSED.to_string()),
        };
        forwarded.map_err(|reason| NotReady::Failed(format!("Could not reach {} through {}: {reason}", db.connection_name(), label(alias))))
    }

    /// Gets the whole way to `db` ready and kept for its connections, as `prepare` answers it: the grant it asks for, the session to the
    /// host it is reached through with the forward on it, and the connection material. `step` is told each step as it begins (`Grant`
    /// for a database with a grant check, `Connect` for one reached through a host, then `Certificate`), and the questions on the way are
    /// put as `asking` says.
    fn ready(&self, db: &SavedDatabase, cancel: &CancelToken, asking: Asking<'_>, step: &(dyn Fn(DatabaseStep) + Sync)) -> Result<Prepared, NotReady> {
        let route = self.route(db);
        // The account the connection signs in as: the database's own, else gcloud's active one, which the person can switch at any time.
        let account = db.account.clone().or_else(|| (self.active_account)());
        locked(&route.kept).keep_for(&account);
        let mut checked_for_new_account = false;
        loop {
            if db.pam.is_some() {
                step(DatabaseStep::Grant);
            }
            let recent_grant = self.grant(db, &route, &account, cancel, asking)?;
            // Through a host, the session to it comes after the grant and before the material, and `opening` is held until the forward is
            // had.
            let through = match db.route_host() {
                Some(host) => {
                    step(DatabaseStep::Connect);
                    Some(self.path(db, &route, host, cancel, asking, step)?)
                }
                None => None,
            };
            step(DatabaseStep::Certificate);
            let (iam_user, material, ip, other_account) = self.material(db, &route, &account, recent_grant, cancel)?;
            // A certificate for another account than the last one is used once the grant was checked for its account.
            if other_account && db.pam.is_some() && !checked_for_new_account {
                checked_for_new_account = true;
                continue;
            }
            if let Some((_opening, alias)) = through {
                self.forward(db, &route, &alias, ip)?;
            }
            return Ok(Prepared { iam_user, material });
        }
    }
}

/// The owner a database's warm-up opens the session to its host with: while the host's login asks for its Privileged Access Manager grant,
/// the warm-up is at `DatabaseStep::Grant`, and back at `DatabaseStep::Connect` once the question is answered. Everything else goes to the
/// owner it wraps as it came.
struct Stepping<'a> {
    inner: &'a dyn Owner,
    step: &'a (dyn Fn(DatabaseStep) + Sync),
}

impl Stepping<'_> {
    /// Asks the question `kind` with `ask`, at the grant step while it is a grant question.
    fn asking(&self, kind: QuestionKind, ask: impl FnOnce() -> Reply) -> Reply {
        if kind != QuestionKind::Grant {
            return ask();
        }
        (self.step)(DatabaseStep::Grant);
        let reply = ask();
        (self.step)(DatabaseStep::Connect);
        reply
    }
}

impl Owner for Stepping<'_> {
    fn ask(&self, kind: QuestionKind, text: &str, echo: bool, deadline: Option<Instant>) -> Reply {
        self.asking(kind, || self.inner.ask(kind, text, echo, deadline))
    }

    fn ask_at(&self, hop: &HopRef, kind: QuestionKind, text: &str, echo: bool, deadline: Option<Instant>) -> Reply {
        self.asking(kind, || self.inner.ask_at(hop, kind, text, echo, deadline))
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

/// A connection that fails at once with `sentence` and dials nothing.
fn failing(kind: io::ErrorKind, sentence: &'static str) -> Dialling {
    Dialling { material: None, stream: Box::pin(async move { Err(io::Error::new(kind, sentence)) }) }
}

/// A dial through the host `alias` to the instance at `ip` that failed, as the person is told it. The dial itself saw only the loopback end
/// of the forward, so a dial that ended in a transport error (`transport_error`) is said:
/// - when the path no longer carries connections (`HostPath::alive`): "The connection through {alias} ended. Connect again.";
/// - when the forward reports a latest error, as why the host could not reach the instance: "{alias} could not reach {ip}:3307:
///   {forward error}". The errors the forward reports about itself, that its SSH connection ended (`forward::SESSION_ENDED`) or that it
///   is at its limit (`forward::AT_LIMIT`), are worded for a tunnel and are no reason of a database's: they count as none;
/// - else, for a timeout, whose words name the loopback end, or an end of file, which is how the forward ends a connection it could not
///   carry: "Cloud SQL at {ip}:3307 did not answer through {alias}.";
/// - else as it is.
///
/// Any other error stays as it is, words and kind, whatever the forward reports: a TLS reason, such as a certificate made out to another
/// name, or a refused connection names no address, and it is what the person needs to see. The forward keeps its latest error until
/// another one comes, so what it reports may be an earlier connection's.
///
/// The first three keep the dial error's kind, but for an end of file, which becomes `ConnectionAborted`: the port would tell the app that
/// Cloud SQL closed the connection.
fn through_host(route: &Route, alias: &str, ip: IpAddr, error: io::Error) -> io::Error {
    if !transport_error(error.kind()) {
        return error;
    }
    let instance = SocketAddr::new(ip, cloudsql_tls::PORT);
    let kind = match error.kind() {
        io::ErrorKind::UnexpectedEof => io::ErrorKind::ConnectionAborted,
        kind => kind,
    };
    let path = locked(&route.path);
    let Some(path) = path.as_ref().filter(|path| path.alive()) else {
        return io::Error::new(kind, format!("The connection through {} ended. Connect again.", label(alias)));
    };
    let reason = path.forward_error(ip).filter(|reason| ![forward::SESSION_ENDED, forward::AT_LIMIT].contains(&reason.as_str()));
    match reason {
        Some(reason) => io::Error::new(kind, format!("{} could not reach {instance}: {reason}", label(alias))),
        None if matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::UnexpectedEof) => {
            io::Error::new(kind, format!("Cloud SQL at {instance} did not answer through {}.", label(alias)))
        }
        None => error,
    }
}

/// Whether a dial that failed with `kind` ended in a transport error: the connection ended, was reset or aborted, broke, or timed out.
/// Such an error says only that the connection to the forward's loopback end did not go on, and the forward's error may say why.
fn transport_error(kind: io::ErrorKind) -> bool {
    matches!(kind, io::ErrorKind::UnexpectedEof | io::ErrorKind::TimedOut | io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted | io::ErrorKind::BrokenPipe)
}

impl Upstream for CloudSqlUpstream {
    /// An app's connection gets the way ready as Start does, telling nobody its steps.
    fn prepare(&self, db: &SavedDatabase, cancel: &CancelToken) -> Result<Prepared, NotReady> {
        cloud_sql(db)?;
        self.ready(db, cancel, Asking::Person(None), &|_| {})
    }

    fn warm(&self, db: &SavedDatabase, cancel: &CancelToken, ai: Option<&AiAsker>, step: &(dyn Fn(DatabaseStep) + Sync)) -> Result<(), NotReady> {
        cloud_sql(db)?;
        self.ready(db, cancel, Asking::Person(ai), step).map(drop)
    }

    /// The address the kept material dials, on Cloud SQL's port: the instance's public one, or its private one for a database reached
    /// through a host. A database that stopped keeps none.
    fn instance_address(&self, db_id: &str) -> Option<String> {
        let route = locked(&self.routes).get(db_id).cloned()?;
        let ip = locked(&route.kept).dial.as_ref()?.ip;
        Some(SocketAddr::new(ip, cloudsql_tls::PORT).to_string())
    }

    fn connect(&self, db_id: &str, material: Option<u64>) -> Dialling {
        let route = locked(&self.routes).get(db_id).cloned();
        // The material the connection got ready with, or none: another certificate could be for another account than its user. A
        // certificate past its use is none either: Cloud SQL would refuse it only once the dial seemed to have worked. For a cancel
        // request (no material named), neither is material had under a grant known to have ended: a console's Cancel then gets new material
        // quietly instead (`refresh_quietly`).
        let now = (self.now)();
        let target = route.as_ref().and_then(|route| {
            let kept = locked(&route.kept);
            let grant_ended = route.database.pam.is_some() && kept.grant_ends.is_some_and(|ends| ends.is_some_and(|ends| now >= ends));
            if material.is_none() && grant_ended {
                return None;
            }
            let dial = kept.dial.as_ref().filter(|dial| material.is_none_or(|material| dial.generation == material) && now < dial.expires_at)?;
            Some((dial.generation, dial.ip, Arc::clone(&dial.config), dial.name.clone()))
        });
        let (Some(route), Some((generation, ip, config, name))) = (route, target) else {
            return failing(io::ErrorKind::NotFound, NO_CERTIFICATE);
        };
        if route.database.route_host().is_none() {
            return Dialling { material: Some(generation), stream: (self.dial)(SocketAddr::new(ip, cloudsql_tls::PORT), config, name) };
        }
        // Through a host, the connection dials the loopback end of the path's forward to the instance. This runs in async code: the forward
        // is looked up here, never opened.
        let forward = locked(&route.path).as_ref().and_then(|path| Some((path.port_for(ip)?, path.alias().to_string())));
        let Some((port, alias)) = forward else {
            // Not dialled with, the material stays for the next connection.
            return failing(io::ErrorKind::NotConnected, PATH_NOT_OPEN);
        };
        let dialling = (self.dial)(SocketAddr::new(Ipv4Addr::LOCALHOST.into(), port), config, name);
        Dialling { material: Some(generation), stream: Box::pin(async move { dialling.await.map_err(|error| through_host(&route, &alias, ip, error)) }) }
    }

    fn forget(&self, db_id: &str, material: u64) {
        if let Some(route) = locked(&self.routes).get(db_id) {
            let mut kept = locked(&route.kept);
            if kept.dial.as_ref().is_some_and(|dial| dial.generation == material) {
                kept.dial = None;
            }
        }
    }

    fn release(&self, db_id: &str) {
        // A connection still on its way keeps the route it started with; what it gets goes with it. The path through a host is closed now
        // all the same.
        let mut routes = locked(&self.routes);
        if let Some(route) = routes.get(db_id) {
            drop(locked(&route.path).take());
        }
        routes.remove(db_id);
    }
}

#[cfg(test)]
#[path = "database_upstream_tests.rs"]
mod tests;
