//! Saved Cloud SQL databases for the Databases page: the view it lists, and the commands that list, save, delete, start and stop them,
//! show, replace and remove the password of a database's local port, unlock and lock writes to a prod database through that port,
//! show and request the Privileged Access Manager grant a database needs, and list the instances of a project for the New database dialog.
use super::broker::Broker;
use super::connect::CancelToken;
use super::database_ports::{effective_environment, ensure_password, password_account, replace_password, DatabasePorts, NO_LOCAL_PORT, NO_PORT_CHOSEN, STAY_LOCKED, WRITABLE_WINDOW};
use super::database_secrets::{DatabaseSecrets, KeychainLogins};
use super::database_url::{self, CaFiles, ParsedUrl};
use super::database_upstream::CloudSqlUpstream;
use super::auth::label;
use super::auth_window::{NativeOwner, TauriAuthSurface};
use super::pam::checked_account;
use super::protocol::{AiAsker, HostQuery};
use super::transports::{pam_status_for, PamStatusView};
use super::tunnels::snapshot;
use crate::desktop_windows::management_window;
use crate::gcp::cloudsql::{InstanceSummary, SqlAdmin};
use crate::gcp::rest::GcpClient;
use crate::os_auth::{self, UnlockMethod};
use crate::{
    error::AppError,
    state::AppState,
    sync::{
        databases::{self, DatabaseEngine, DatabaseEnvironment, DatabaseKind, SavedDatabase, ServerTarget},
        env::{Keychain, OsKeychain, SyncEnv},
        records_v3::SyncStateV3,
        transports,
    },
};
use serde::Serialize;
use std::{cell::RefCell, collections::BTreeSet, sync::Arc};
use tauri::Manager;
use zeroize::Zeroizing;

/// What a command is refused with when the database it names is not there.
const GONE: &str = "The saved database no longer exists.";
/// What a start, or an AI client's change, is refused with when the database is no longer saved as the request read it.
pub(crate) const CHANGED: &str = "The database changed while the request was open; read it again and retry.";
/// What a save is refused with when it would make a saved database another kind of database.
pub(crate) const TYPE_IS_FIXED: &str = "A database's type cannot be changed. Create a new database instead.";
/// What a request for the grant of a database's host is refused with when the database does not connect through one.
const NO_ROUTE_HOST: &str = "This database does not connect through a host.";

/// Where the local port of a database stands on this device.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(export, export_to = "../../src/bindings/"))]
#[serde(rename_all = "snake_case")]
pub enum DatabasePhase {
    #[default]
    Stopped,
    Starting,
    Running,
    Stopping,
    Error,
}

impl DatabasePhase {
    /// Starting, running or stopping: the port holds its address or its connections here.
    pub(crate) fn busy(self) -> bool {
        matches!(self, Self::Starting | Self::Running | Self::Stopping)
    }
}

/// What a database's start is doing: Start opens the whole way to the instance before the port runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(export, export_to = "../../src/bindings/"))]
#[serde(rename_all = "snake_case")]
pub enum DatabaseStep {
    /// The Privileged Access Manager grant the database asks for, or the one its host asks for while the person is asked for it.
    Grant,
    /// The SSH session to the host the database is reached through, and the forward on it to the instance.
    Connect,
    /// The instance's connect settings, and the client certificate Cloud SQL signs.
    Certificate,
}

/// What this device runs for a database. It never syncs: another device runs, or does not run, its own.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(export, export_to = "../../src/bindings/"))]
pub struct DatabaseLive {
    pub phase: DatabasePhase,
    /// The port on 127.0.0.1 the database is offered on while it runs.
    pub port: Option<u16>,
    /// How many client connections are open now.
    pub connections: u32,
    /// Until when writes are allowed through the port, in milliseconds since the Unix epoch; none while it is locked.
    #[cfg_attr(test, ts(type = "number | null"))]
    pub writable_until_ms: Option<u64>,
    /// Why the port failed to start or stopped, as a sentence.
    pub error: Option<String>,
    /// The step its start is at while it starts, and the step its start failed at once it failed; none otherwise.
    pub step: Option<DatabaseStep>,
    /// The address of the instance its connections reach, such as `198.51.100.7:3307`, once its start fetched it.
    pub address: Option<String>,
}

/// A saved database as the Databases page lists it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(export, export_to = "../../src/bindings/"))]
pub struct DatabaseView {
    pub database: SavedDatabase,
    pub live: DatabaseLive,
    /// Whether it is the library's, so it syncs wherever the library does, rather than this device's own.
    pub synced: bool,
    /// Whether the library's writes are blocked, so it cannot be changed now.
    pub blocked: bool,
    /// Whether its record is gone while it still runs here, so that it is listed only to be stopped.
    pub removed: bool,
    /// Whether it runs here as it was saved before another device changed what connecting to it or locking it reads: its port applies
    /// the change once it is stopped and started again.
    pub changed: bool,
    /// The environment the page shows it in and its port locks by (`effective_environment`): prod when the saved database is prod, or
    /// when it runs and the database its port started with is; the saved one's otherwise.
    pub environment: DatabaseEnvironment,
}

/// Whether `saved` differs from `running`, the database a port started with, in anything connecting or locking reads: where the instance
/// is, how it is reached (its network and the host it connects through), the Google account, the environment, the grant check and the
/// local port. Its name and its default database are only shown.
fn changed_for_port(running: &SavedDatabase, saved: &SavedDatabase) -> bool {
    let (was, now) = (running, saved);
    (&was.project, &was.region, &was.instance, was.network, &was.via_host, &was.account, was.environment, &was.pam, was.local_port)
        != (&now.project, &now.region, &now.instance, now.network, &now.via_host, &now.account, now.environment, &now.pam, now.local_port)
}

/// Every saved database with what this device runs for it (`ports`), by name and then by identity. A database that runs here although its
/// record is gone is listed too, so that it can be stopped.
pub(crate) fn views(state: &SyncStateV3, ports: &DatabasePorts) -> Vec<DatabaseView> {
    let mut views: Vec<DatabaseView> = databases::view(state)
        .into_iter()
        .map(|row| {
            let running = ports.running_database(&row.database.id);
            DatabaseView {
                live: ports.live(&row.database.id),
                changed: running.as_ref().is_some_and(|running| changed_for_port(running, &row.database)),
                environment: effective_environment(&row.database, running.as_ref()),
                database: row.database,
                synced: row.synced,
                blocked: row.blocked,
                removed: false,
            }
        })
        .collect();
    let saved: BTreeSet<String> = views.iter().map(|view| view.database.id.clone()).collect();
    let removed = ports.unsaved(&|id| saved.contains(id));
    views.extend(removed.into_iter().map(|(database, live)| DatabaseView {
        environment: database.environment,
        database,
        live,
        synced: false,
        blocked: true,
        removed: true,
        changed: false,
    }));
    views.sort_by_cached_key(|view| (view.database.name.to_lowercase(), view.database.id.clone()));
    views
}

/// Saves (`Some`) or removes (`None`) the database `id` in one edit of the library, provided `expected` is what the list shows. A saved
/// database is answered as that edit stored it, which is how the list shows it from then on.
fn edit(env: &SyncEnv, id: &str, expected: Option<&SavedDatabase>, database: Option<SavedDatabase>) -> Result<Option<SavedDatabase>, String> {
    let stored = RefCell::new(None);
    crate::sync::record_commands::edit_records(env, |state, now| {
        let next = databases::set(state, id, expected, database.clone(), now).map_err(|error| AppError::Other(transports::refusal(error)))?;
        *stored.borrow_mut() = databases::view(&next).into_iter().find(|row| row.database.id == id).map(|row| row.database);
        Ok(next)
    })
    .map_err(|error| error.to_string())?;
    Ok(stored.into_inner())
}

/// Saves `database`, a new one when its id is empty, provided `expected` is the database as the list shows it, and answers it as the
/// list shows it now: the editor compares its next save against that.
fn save(env: &SyncEnv, mut database: SavedDatabase, expected: Option<SavedDatabase>) -> Result<SavedDatabase, String> {
    if expected.as_ref().is_some_and(|expected| expected.kind() != database.kind()) {
        return Err(TYPE_IS_FIXED.to_string());
    }
    if database.id.is_empty() {
        database.id = crate::sync::record_commands::new_host_id().map_err(|_| "Could not create a database identity.".to_string())?;
    }
    let id = database.id.clone();
    edit(env, &id, expected.as_ref(), Some(database))?.ok_or_else(|| "The saved database could not be read back.".to_string())
}

/// Deletes `expected`, provided it is the database as the list shows it.
fn delete(env: &SyncEnv, expected: SavedDatabase) -> Result<(), String> {
    let id = expected.id.clone();
    edit(env, &id, Some(&expected), None).map(|_| ())
}

/// Runs `change` on the library as this device holds it now.
fn in_library<T>(app: &tauri::AppHandle, change: impl FnOnce(&SyncEnv) -> Result<T, String>) -> Result<T, String> {
    crate::sync::engine::with_env(app, change).map_err(|e| e.to_string())?
}

/// Runs `change` on the library, unless the database `id` runs here: a running database is not changed.
fn unless_running<T>(app: &tauri::AppHandle, id: &str, change: impl FnOnce(&SyncEnv) -> Result<T, String>) -> Result<T, String> {
    app.state::<AppState>().session.databases.edit(id, || in_library(app, change))
}

/// Deletes a database through `delete_record`, unless it runs here, and then lets go of what this device had for it: its certificate, the
/// password of its port and the password it is signed in to with, remembered or saved (a database that never had one is deleted just the
/// same). A delete that is refused changes nothing. The edit lock is held to the end, so that no password is made for the database in
/// between. Both passwords are let go of even when the keychain refuses one of them.
pub(crate) fn delete_database(
    ports: &DatabasePorts,
    keychain: &dyn Keychain,
    secrets: &DatabaseSecrets,
    id: &str,
    delete_record: impl FnOnce() -> Result<(), String>,
) -> Result<(), String> {
    ports.edit(id, || {
        delete_record()?;
        ports.release(id);
        let removed = keychain.delete(&password_account(id));
        let forgotten = secrets.forget(&KeychainLogins(keychain), id, true);
        // The database is gone: what was remembered for it goes even when the keychain keeps its password.
        secrets.let_go(id, true);
        removed.map_err(|error| format!("The database was deleted, but its password could not be removed from the keychain: {error}"))?;
        forgotten.map_err(|error| format!("The database was deleted. {error}"))
    })
}

/// Refuses the database `id` unless it is saved, or runs here although its record is gone: a password is kept only for a database that
/// has a port.
fn saved_or_running(state: &SyncStateV3, ports: &DatabasePorts, id: &str) -> Result<(), String> {
    if ports.running(id) || databases::view(state).iter().any(|row| row.database.id == id) {
        Ok(())
    } else {
        Err(GONE.to_string())
    }
}

/// The saved database `id` as the library holds it, or the sentence that it is not there.
pub(super) fn saved(state: &SyncStateV3, id: &str) -> Result<SavedDatabase, String> {
    databases::view(state).into_iter().map(|row| row.database).find(|database| database.id == id).ok_or_else(|| GONE.to_string())
}

/// What a pasted connection URL says, in the fields of a saved database, as the editor fills them in. It holds the password the URL
/// carried, which the page pasted and fills the password field with; it has no `Debug`, so that it is never printed.
#[derive(Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(export, export_to = "../../src/bindings/"))]
pub struct ParsedDatabaseUrl {
    pub engine: DatabaseEngine,
    pub server: ServerTarget,
    pub database: String,
    pub password: Option<String>,
    /// Sentences about parameters that were accepted without effect, or a CA file that could not be read.
    pub notes: Vec<String>,
}

/// `parsed` as the page receives it: the password leaves its `Zeroizing` wrapper here.
fn for_page(parsed: ParsedUrl) -> ParsedDatabaseUrl {
    let ParsedUrl { engine, server, database, password, notes } = parsed;
    ParsedDatabaseUrl { engine, server, database, password: password.map(revealed), notes }
}

/// The id of the library host the saved database `id` is reached through, a Cloud SQL instance or a server alike, or the sentence of why
/// there is none: the database is not saved, it is a SQLite file (`NO_LOCAL_PORT`), or it connects directly.
fn route_host(state: &SyncStateV3, id: &str) -> Result<String, String> {
    let database = saved(state, id)?;
    if database.kind() == DatabaseKind::Sqlite {
        return Err(NO_LOCAL_PORT.to_string());
    }
    database.route_host().map(str::to_owned).ok_or_else(|| NO_ROUTE_HOST.to_string())
}

/// The grant state of the saved database `id` as the page's grant line shows it, read the way a host's route is (`pam_status_for`): for
/// the database's account, in its project, over every entitlement its grant check lists. A database with no grant check is `none`. Blocks
/// on a PAM call for each entitlement, so it runs on a blocking thread.
fn grant_status(gcp: &dyn GcpClient, state: &SyncStateV3, id: &str) -> Result<PamStatusView, String> {
    let database = saved(state, id)?;
    Ok(pam_status_for(gcp, database.account.as_deref(), &database.project, database.pam.as_ref()))
}

/// The PostgreSQL instances of `project` that `account` (none: gcloud's active account) can list, for the New database dialog's picker. The
/// dialog asks as the person types a project, so text that is not a project id lists none and asks Google nothing, and an account that is
/// not an address is refused as the entitlement suggestions refuse it. Any other failure is its sentence, so that the dialog can say why
/// the list is empty (the Cloud SQL Admin API not enabled in the project, a sign-in that expired). Blocks on the Admin API, so it runs on
/// a blocking thread.
pub(crate) fn list_instances(sql: &dyn SqlAdmin, account: Option<&str>, project: &str) -> Result<Vec<InstanceSummary>, String> {
    checked_account(account)?;
    if !transports::is_project(project) {
        return Ok(Vec::new());
    }
    sql.list_instances(account, project).map_err(|error| error.to_string())
}

/// A password as the page receives it: the command answers with a plain string, so this is where it leaves its `Zeroizing` wrapper.
fn revealed(mut password: Zeroizing<String>) -> String {
    std::mem::take(&mut *password)
}

/// The password the apps sign in to the database `id`'s port with: the one this device keeps, else a new one, so that the person can copy
/// it into an app before the database has ever started. It is read under the edit lock a start holds, so that the password shown is the
/// one the port is started with. A port that runs is handed it too: one whose password was removed from the keychain outside Lunport
/// asks the new connections for the new one, as after a rotation, and one that holds it already is given the same one again.
pub(crate) fn port_password(ports: &DatabasePorts, keychain: &dyn Keychain, id: &str, library: impl FnOnce() -> Result<SyncStateV3, String>) -> Result<String, String> {
    let _editing = ports.editing();
    let library = library()?;
    cloud_sql_only(&library, id)?;
    saved_or_running(&library, ports, id)?;
    let password = ensure_password(keychain, id)?;
    ports.set_password(id, password.clone());
    Ok(revealed(password))
}

/// Makes a new password for the database `id`'s port. The keychain keeps it first: when it cannot, the port goes on with the old one,
/// which the page still shows. Then a port that runs asks it of the connections that come from now on, and those that are open go on. A
/// port that does not run is given none: its next start reads the keychain.
pub(crate) fn rotate_port_password(ports: &DatabasePorts, keychain: &dyn Keychain, id: &str, library: impl FnOnce() -> Result<SyncStateV3, String>) -> Result<String, String> {
    let _editing = ports.editing();
    let library = library()?;
    cloud_sql_only(&library, id)?;
    saved_or_running(&library, ports, id)?;
    let password = replace_password(keychain, id)?;
    ports.set_password(id, password.clone());
    Ok(revealed(password))
}

/// Unlocks writes on the prod database `id`'s port for `WRITABLE_WINDOW` once the person confirms it, and answers when the window ends,
/// in milliseconds since the Unix epoch. Where the system can ask (`UnlockMethod::System`), `confirm` asks for Touch ID or the Mac's
/// password, and blocks until the person answers; what the page says does not count there. Elsewhere the page asks in a dialog of its
/// own first (`confirmed_in_app`). A database that cannot be unlocked is refused before anybody is asked; the window opens on the port the
/// person was asked about, and counts from the moment they confirmed.
fn unlock_writes(ports: &DatabasePorts, id: &str, method: UnlockMethod, confirmed_in_app: bool, confirm: impl FnOnce(&str) -> Result<bool, String>) -> Result<u64, String> {
    let checked = ports.unlockable(id)?;
    unlock_checked(ports, &checked, method, confirmed_in_app, confirm)
}

pub(crate) fn unlock_checked(ports: &DatabasePorts, checked: &super::database_ports::Unlockable, method: UnlockMethod,
    confirmed_in_app: bool, confirm: impl FnOnce(&str) -> Result<bool, String>) -> Result<u64, String> {
    let confirmed = match method {
        UnlockMethod::System => {
            confirm(&format!("unlock writes on {} (PROD) for {} minutes", label(checked.name()), WRITABLE_WINDOW.as_secs() / 60)) == Ok(true)
        }
        UnlockMethod::Dialog => confirmed_in_app,
    };
    if !confirmed {
        return Err(STAY_LOCKED.to_string());
    }
    ports.unlock(checked, ports.now())
}

/// The app's session broker, started when it is not yet: its gates are the ones hosts ask for a grant through, and a database's grant
/// goes through them as well. A database reached through a host connects to that host with its connector.
pub(super) fn started_broker(app: &tauri::AppHandle) -> Result<Arc<Broker>, String> {
    super::app::start(app);
    let broker = app.state::<AppState>().session.broker.lock().unwrap().clone();
    broker.ok_or_else(|| "Lunport's connection service is unavailable. Restart Lunport and try again.".to_string())
}

/// Refuses `saved`, the database as the library holds it now, when it is not `expected`, the database the request that starts it read
/// (an AI client's); the page's request reads none, and starts the database as it is saved.
fn unchanged(saved: &SavedDatabase, expected: Option<&SavedDatabase>) -> Result<(), String> {
    match expected {
        Some(expected) if expected != saved => Err(CHANGED.to_string()),
        _ => Ok(()),
    }
}

/// The saved database `id` as a start reads it, provided it is still saved as `expected` when the request read one, is a Cloud SQL
/// instance and has a local port.
pub(crate) fn startable(state: &SyncStateV3, id: &str, expected: Option<&SavedDatabase>) -> Result<SavedDatabase, String> {
    let database = saved(state, id)?;
    unchanged(&database, expected)?;
    if !database.is_cloud_sql() {
        return Err(NO_LOCAL_PORT.to_string());
    }
    if database.local_port.is_none() {
        return Err(NO_PORT_CHOSEN.to_string());
    }
    Ok(database)
}

/// Refuses the database `id` with `NO_LOCAL_PORT` when it is saved as a server or a file: only a Cloud SQL instance has a local port, a
/// port password, a write lock or a grant here. A database that is not saved is left to the command's own check; one that runs here
/// although its record is gone was started, so it is a Cloud SQL one.
fn cloud_sql_only(state: &SyncStateV3, id: &str) -> Result<(), String> {
    match databases::view(state).into_iter().find(|row| row.database.id == id) {
        Some(row) if !row.database.is_cloud_sql() => Err(NO_LOCAL_PORT.to_string()),
        _ => Ok(()),
    }
}

/// Starts the saved database `id` on its local port, with the password this device keeps for it, provided it is still saved as `expected`
/// when the request read one. The port is registered with the broker, so that quitting the app stops it, and its grant questions go
/// through the broker's gates, which hosts use as well. The port starts until the whole way to the instance is open (the grant, the
/// session to its host, the certificate), each step on its row, and the questions on the way name `ai`, the AI client whose request starts
/// it (`None`: the person's). It answers once the port listens, before the way is open.
pub(crate) fn start(app: &tauri::AppHandle, id: &str, expected: Option<&SavedDatabase>, ai: Option<AiAsker>) -> Result<(), String> {
    // A server or a file is refused before the connection service or Google is touched.
    cloud_sql_only(&snapshot(app)?, id)?;
    let broker = started_broker(app)?;
    let state = app.state::<AppState>();
    let ports = &state.session.databases;
    ports.use_upstream(|| Arc::new(CloudSqlUpstream::for_app(app, &broker)));
    // A port reads the database as the library holds it now for each new connection, so that one saved as prod elsewhere is locked.
    let library = app.clone();
    ports.use_library(|| Arc::new(move |id: &str| snapshot(&library).map(|state| saved(&state, id).ok())));
    // The database is read and started under the edit lock, so that no save comes in between.
    let _editing = ports.editing();
    let database = startable(&snapshot(app)?, id, expected)?;
    let password = ensure_password(&OsKeychain, id)?;
    let quit = CancelToken::default();
    let registration = broker.register_tunnel(quit.clone())?;
    ports.start(&database, password, quit, Box::new(registration), ai)
}

#[tauri::command]
pub async fn databases_list(app: tauri::AppHandle, window: tauri::WebviewWindow) -> Result<Vec<DatabaseView>, String> {
    if window.label() != crate::desktop_windows::SETTINGS {
        management_window(window.label(), "Database management")?;
    }
    tauri::async_runtime::spawn_blocking(move || Ok(views(&snapshot(&app)?, &app.state::<AppState>().session.databases)))
        .await
        .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn databases_save(
    app: tauri::AppHandle,
    window: tauri::WebviewWindow,
    database: SavedDatabase,
    expected: Option<SavedDatabase>,
) -> Result<SavedDatabase, String> {
    management_window(window.label(), "Database management")?;
    tauri::async_runtime::spawn_blocking(move || {
        let id = database.id.clone();
        unless_running(&app, &id, |env| save(env, database, expected))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn databases_delete(app: tauri::AppHandle, window: tauri::WebviewWindow, expected: SavedDatabase) -> Result<(), String> {
    management_window(window.label(), "Database management")?;
    tauri::async_runtime::spawn_blocking(move || {
        let id = expected.id.clone();
        // Nothing that was had for a deleted database stays: its certificate and its passwords go with it.
        let session = &app.state::<AppState>().session;
        delete_database(&session.databases, &OsKeychain, &session.database_secrets, &id, || in_library(&app, |env| delete(env, expected)))
    })
    .await
    .map_err(|e| e.to_string())?
}

#[tauri::command]
pub async fn databases_start(app: tauri::AppHandle, window: tauri::WebviewWindow, id: String) -> Result<(), String> {
    management_window(window.label(), "Database management")?;
    tauri::async_runtime::spawn_blocking(move || start(&app, &id, None, None)).await.map_err(|e| e.to_string())?
}

#[tauri::command]
pub fn databases_stop(app: tauri::AppHandle, window: tauri::WebviewWindow, id: String) -> Result<(), String> {
    management_window(window.label(), "Database management")?;
    app.state::<AppState>().session.databases.stop(&id);
    Ok(())
}

/// The password of the database's local port, which the Databases page shows so that it can be copied into an app. The first ask makes it,
/// so that it is there before the database has ever started.
#[tauri::command]
pub async fn databases_port_password(app: tauri::AppHandle, window: tauri::WebviewWindow, id: String) -> Result<String, String> {
    management_window(window.label(), "Database management")?;
    tauri::async_runtime::spawn_blocking(move || port_password(&app.state::<AppState>().session.databases, &OsKeychain, &id, || snapshot(&app)))
        .await
        .map_err(|e| e.to_string())?
}

/// Replaces the password of the database's local port and answers the new one. Connections that are open go on; new ones need it.
#[tauri::command]
pub async fn databases_rotate_port_password(app: tauri::AppHandle, window: tauri::WebviewWindow, id: String) -> Result<String, String> {
    management_window(window.label(), "Database management")?;
    tauri::async_runtime::spawn_blocking(move || rotate_port_password(&app.state::<AppState>().session.databases, &OsKeychain, &id, || snapshot(&app)))
        .await
        .map_err(|e| e.to_string())?
}

/// Unlocks writes on a running prod database's local port for fifteen minutes, and answers when they lock again, in milliseconds since
/// the Unix epoch. Where the system can ask, the person confirms with Touch ID or the Mac's password; elsewhere the page confirms first,
/// in a dialog of its own, and says so with `confirmed_in_app`.
#[tauri::command]
pub async fn databases_unlock_writes(app: tauri::AppHandle, window: tauri::WebviewWindow, id: String, confirmed_in_app: bool) -> Result<u64, String> {
    management_window(window.label(), "Database management")?;
    // The system's question waits for the person for up to two minutes: on a blocking thread, never on the main thread or the async
    // runtime.
    tauri::async_runtime::spawn_blocking(move || {
        cloud_sql_only(&snapshot(&app)?, &id)?;
        unlock_writes(&app.state::<AppState>().session.databases, &id, os_auth::unlock_method(), confirmed_in_app, os_auth::confirm)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Locks writes on the database's local port again before its fifteen minutes are up.
#[tauri::command]
pub fn databases_lock_writes(app: tauri::AppHandle, window: tauri::WebviewWindow, id: String) -> Result<(), String> {
    management_window(window.label(), "Database management")?;
    // Locking never waits for the library: one that cannot be read leaves the lock to the port, which only a Cloud SQL database has.
    if let Ok(library) = snapshot(&app) {
        cloud_sql_only(&library, &id)?;
    }
    app.state::<AppState>().session.databases.lock(&id);
    Ok(())
}

/// Closes the database's idle connections that carry the read-only lock, so that their apps connect again, and answers how many.
#[tauri::command]
pub fn databases_reconnect_locked(app: tauri::AppHandle, window: tauri::WebviewWindow, id: String) -> Result<u32, String> {
    management_window(window.label(), "Database management")?;
    if let Ok(library) = snapshot(&app) {
        cloud_sql_only(&library, &id)?;
    }
    Ok(app.state::<AppState>().session.databases.reconnect_locked(&id))
}

/// The Privileged Access Manager grant the saved database needs, as the grant line of its row shows it: the entitlement that holds a grant
/// and until when, one that is activating, none, or the API's sentence. Read the way a host's route is.
#[tauri::command]
pub async fn databases_pam_status(app: tauri::AppHandle, window: tauri::WebviewWindow, id: String) -> Result<PamStatusView, String> {
    management_window(window.label(), "Database management")?;
    tauri::async_runtime::spawn_blocking(move || {
        let gcp = app.state::<AppState>().gcp.clone();
        grant_status(&*gcp, &snapshot(&app)?, &id)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Asks for the grant the saved database needs, as a connection to it does when none is held (the Request-a-grant window, through the
/// gates hosts use), and answers when the grant is active, or with the sentence of why not. It blocks for as long as the person takes to
/// answer, and then for the request, on a blocking thread.
#[tauri::command]
pub async fn databases_request_grant(app: tauri::AppHandle, window: tauri::WebviewWindow, id: String) -> Result<(), String> {
    management_window(window.label(), "Database management")?;
    tauri::async_runtime::spawn_blocking(move || {
        let library = snapshot(&app)?;
        cloud_sql_only(&library, &id)?;
        let database = saved(&library, &id)?;
        let broker = started_broker(&app)?;
        CloudSqlUpstream::for_app(&app, &broker).request_grant(&database, &CancelToken::default())
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Asks for the grant the host the saved database is reached through needs, ahead of Start: as a connection to that host does when none
/// is held (the Request-a-grant window, through the gates hosts use), and answers when the grant is active or when none is needed, or with
/// the sentence of why not. The grant is the host's, so a server reached through a host asks for it as a Cloud SQL database does; a
/// database that connects through no host is refused. It blocks for as long as the person takes to answer, and
/// then for the request, on a blocking thread.
#[tauri::command]
pub async fn databases_request_route_grant(app: tauri::AppHandle, window: tauri::WebviewWindow, id: String) -> Result<(), String> {
    management_window(window.label(), "Database management")?;
    tauri::async_runtime::spawn_blocking(move || {
        let host = route_host(&snapshot(&app)?, &id)?;
        let broker = started_broker(&app)?;
        let cancel = CancelToken::default();
        let owner = NativeOwner {
            ai: None,
            hub: Arc::clone(&app.state::<AppState>().session.auth_questions),
            surface: Arc::new(TauriAuthSurface { app: app.clone() }),
            request_id: format!("database-route-grant-{id}"),
            cancel: cancel.clone(),
        };
        broker.connector().request_route_grant(&HostQuery::Id(host), &owner, &cancel).map_err(|failure| failure.text)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// The PostgreSQL instances `account` can list in `project`, for the New database dialog's picker: what the Cloud SQL Admin API lists, none
/// for text that is not a project id, or the sentence of why the list could not be had.
#[tauri::command]
pub async fn databases_list_instances(app: tauri::AppHandle, window: tauri::WebviewWindow, account: Option<String>, project: String) -> Result<Vec<InstanceSummary>, String> {
    management_window(window.label(), "Database management")?;
    tauri::async_runtime::spawn_blocking(move || {
        let sql = app.state::<AppState>().sqladmin.clone();
        list_instances(&*sql, account.as_deref(), &project)
    })
    .await
    .map_err(|e| e.to_string())?
}

/// Reads a pasted PostgreSQL connection URL into the editor's fields. A CA certificate file the URL names is read from this computer, as
/// the person's own editor may; nothing is saved and nothing connects.
#[tauri::command]
pub async fn databases_parse_url(window: tauri::WebviewWindow, text: String) -> Result<ParsedDatabaseUrl, String> {
    let text = Zeroizing::new(text);
    management_window(window.label(), "Database management")?;
    tauri::async_runtime::spawn_blocking(move || database_url::parse(&text, CaFiles::Read).map(for_page))
        .await
        .map_err(|e| e.to_string())?
}

#[cfg(test)]
#[path = "databases_tests.rs"]
mod tests;
