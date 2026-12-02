//! Imports the PostgreSQL connections an earlier build kept on this device into saved databases, each once.
//!
//! That build kept them in a file of its own, `standard-postgres/profiles.json` in the app's data folder, beside a `lock` file it held
//! with an OS file lock while it read or wrote, and each password in a keychain entry `standard-postgres:<32 hex>`. Its `pending_cleanup`
//! lists keychain entries that are no longer any profile's and are to be deleted.
//!
//! A profile is imported in this order: its password is read; its record is saved, or a saved database with the same name, server, user,
//! database and route is taken as its record (`find_or_set`), so that a run that stopped after saving it does not save it twice; the
//! password is stored for that record, unless the record has a password of its own, which is kept; the profile is removed from the file,
//! and its keychain entry is listed in `pending_cleanup` in the same write; the entry is deleted. A step that fails stops that profile
//! there, before anything of it is deleted, and leaves it for the next run. Once the file holds no profile and every listed entry is
//! deleted, the file, its lock and the folder go.
//!
//! So a connection the person saved by hand keeps the password they saved for it, and two profiles of the same connection become one
//! record with the first profile's password; the second is removed without storing its own. A password this app would refuse (over 1024
//! bytes, or with a control character) is left out: the record is saved without it. A hidden start, made without a window by an AI
//! client or by `lunport connect`, reads and stores no password, since either could ask the person first: a profile that has one waits
//! until the window is first shown, and one without is imported.
//!
//! When it runs (`start`): one thread of its own runs the import, one run at a time, from start-up until the file is gone. Where the
//! library does not use central sync, it runs at once. Where it does, it saves nothing until this device has completed a sync round in
//! this run of the app (`may_save`), so that this device's rows hold what the other devices saved, and a connection another device
//! already imported is found (`find_or_set`) instead of being saved a second time. It runs again after the first completed round of the
//! run (`round_completed`; later rounds ask nothing) and when the window is first shown after a hidden start (`window_shown`), so at
//! most three times in one run; a profile that is still in the file after that, or that no completed round reached, offline or with a
//! locked or signed-out library, waits for the next start. Two devices
//! that are both online and import within the same moment, before either's record has reached the other, can still each save one: the
//! person deletes one of the two.
//!
//! The Databases page says when the file waits for a sync round, or when a run left connections in it (`EarlierConnectionsStatus`,
//! which the import's thread keeps and `databases_earlier_connections` answers).
//!
//! Nothing here prints or answers a name, a host or a password: the structs of the file have no `Debug`, the one line a run prints
//! holds counts only (`summary`), and the page is told a state only.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use tauri::Manager;
use zeroize::Zeroizing;

use crate::error::AppError;
use crate::fsutil;
use crate::state::AppState;
use super::database_secrets::PasswordState;
use crate::sync::databases::{
    self, DatabaseEngine, DatabaseEnvironment, DatabaseKind, DatabaseNetwork, SavedDatabase, ServerTarget, TlsMode,
};
use crate::sync::env::{Keychain, NonInteractiveKeychain, OsKeychain};
use crate::sync::record_repository::RepositoryError;
use crate::sync::records_v3::SyncStateV3;

/// The earlier build's folder in the app's data folder.
const DIR_NAME: &str = "standard-postgres";
const FILE_NAME: &str = "profiles.json";
const LOCK_NAME: &str = "lock";
const VERSION: u32 = 1;
const PROFILE_PREFIX: &str = "postgres-";
/// The prefix of the keychain accounts that held the earlier build's passwords. No other account is ever read or deleted here.
const CREDENTIAL_PREFIX: &str = "standard-postgres:";
/// An id that `SavedDatabase::validate` accepts, to check a mapped profile before it is saved under an id of its own.
const PLACEHOLDER_ID: &str = "0000000000000000";

/// The earlier build's file. Every field is read and written back as that build wrote it, `None` as `null`.
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ProfileFile {
    version: u32,
    profiles: BTreeMap<String, Profile>,
    pending_cleanup: BTreeSet<String>,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    draft: Draft,
    revision: String,
    credential_id: Option<String>,
    route_pin: Option<String>,
}

#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Draft {
    name: String,
    host: String,
    port: u16,
    database: String,
    username: String,
    via_host: Option<String>,
}

impl ProfileFile {
    /// The file the earlier build wrote: its version, its ids, and keychain accounts that are each one profile's or listed for deletion,
    /// never both. What a profile describes is checked when it is imported (`SavedDatabase::validate`).
    fn valid(&self) -> bool {
        let mut credentials = BTreeSet::new();
        self.version == VERSION
            && self.pending_cleanup.iter().all(|account| valid_id(account, CREDENTIAL_PREFIX))
            && self.profiles.iter().all(|(id, profile)| {
                valid_id(id, PROFILE_PREFIX)
                    && profile.credential_id.as_ref().is_none_or(|account| {
                        valid_id(account, CREDENTIAL_PREFIX) && !self.pending_cleanup.contains(account) && credentials.insert(account)
                    })
            })
    }
}

fn valid_id(value: &str, prefix: &str) -> bool {
    value
        .strip_prefix(prefix)
        .is_some_and(|token| token.len() == 32 && token.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)))
}

/// What one run of the import did. It holds no secret.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Imported {
    /// The profiles saved as databases and removed from the file in this run.
    pub saved: usize,
    /// The profiles that stay in the file for the next run; a file that could not be read counts as one.
    pub left: usize,
}

/// The line a run that found a file prints: counts only.
pub(crate) fn summary(imported: &Imported) -> String {
    let connections = if imported.saved == 1 { "connection" } else { "connections" };
    let mut line = format!("[databases] imported {} PostgreSQL {connections} saved by an earlier build", imported.saved);
    if imported.left > 0 {
        let stays = if imported.left == 1 { "stays" } else { "stay" };
        line.push_str(&format!("; {} could not be imported and {stays} in its file", imported.left));
    }
    line
}

/// What the Databases page says of the earlier build's connections, in this run of the app. It holds no name and no count.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(export, export_to = "../../src/bindings/"))]
#[serde(rename_all = "snake_case")]
pub enum EarlierConnectionsStatus {
    /// Nothing waits: there is no earlier file, or a run imported all it held.
    None,
    /// The file waits until this device has completed a sync round in this run of the app (`may_save`).
    WaitingForSync,
    /// A run left connections in the file, or the library could not be read: they wait for a later run, else for the next start.
    Left,
}

impl EarlierConnectionsStatus {
    fn from_u8(value: u8) -> Self {
        match value {
            1 => Self::WaitingForSync,
            2 => Self::Left,
            _ => Self::None,
        }
    }
}

/// What the page says once a run is done: that connections stay in the file, or nothing.
fn status_after(imported: &Imported) -> EarlierConnectionsStatus {
    if imported.left > 0 { EarlierConnectionsStatus::Left } else { EarlierConnectionsStatus::None }
}

/// The saved database a profile becomes, without an id: `save` gives it one.
fn database_of(draft: &Draft) -> SavedDatabase {
    SavedDatabase {
        id: String::new(),
        name: draft.name.clone(),
        engine: DatabaseEngine::Postgres,
        project: String::new(),
        region: String::new(),
        instance: String::new(),
        environment: DatabaseEnvironment::Prod,
        network: if draft.via_host.is_some() { DatabaseNetwork::Private } else { DatabaseNetwork::Public },
        via_host: draft.via_host.clone(),
        account: None,
        default_database: draft.database.clone(),
        pam: None,
        local_port: None,
        server: Some(ServerTarget {
            host: draft.host.clone(),
            port: draft.port,
            user: draft.username.clone(),
            tls: TlsMode::VerifyFull,
            ca_pem: None,
            options: None,
        }),
        file: None,
    }
}

/// Whether `saved` is the record an import of `wanted` saved: a PostgreSQL server of the same name, host, port, user, database and route.
fn same_connection(saved: &SavedDatabase, wanted: &SavedDatabase) -> bool {
    let server = |db: &SavedDatabase| db.server.as_ref().map(|server| (server.host.clone(), server.port, server.user.clone()));
    saved.kind() == DatabaseKind::Postgres
        && saved.name == wanted.name
        && server(saved) == server(wanted)
        && saved.default_database == wanted.default_database
        && saved.network == wanted.network
        && saved.via_host == wanted.via_host
}

/// Saves `database` as a new database of the library, unless the library holds one of the same connection (`same_connection`), which is
/// answered instead and the library left as it is: the record an earlier run saved before it could remove the profile from its file.
pub(crate) fn find_or_set(state: &SyncStateV3, database: SavedDatabase, now: u64) -> Result<(SyncStateV3, SavedDatabase), RepositoryError> {
    if let Some(found) = databases::view(state).into_iter().map(|row| row.database).find(|saved| same_connection(saved, &database)) {
        return Ok((state.clone(), found));
    }
    let id = database.id.clone();
    let next = databases::set(state, &id, None, Some(database), now)?;
    let saved = databases::view(&next).into_iter().map(|row| row.database).find(|saved| saved.id == id);
    saved.map(|saved| (next, saved)).ok_or_else(|| crate::sync::record_repository::invalid("database", &id, "The saved database could not be read back."))
}

/// The earlier build's file, held under its lock until dropped.
struct Locked {
    path: std::path::PathBuf,
    _lock: File,
}

/// What opening the folder found.
enum Opened {
    /// No file: nothing to do.
    Nothing,
    /// A file that is not the earlier build's, or that could not be read: left as it is.
    Unreadable,
    Found(Locked, ProfileFile),
}

fn open(dir: &Path) -> Opened {
    // Nothing is created unless the earlier build's folder and file are there.
    if !present(dir) {
        return Opened::Nothing;
    }
    let path = dir.join(FILE_NAME);
    let lock_path = dir.join(LOCK_NAME);
    match fs::symlink_metadata(&lock_path) {
        Ok(metadata) if metadata.is_file() => {}
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        _ => return Opened::Unreadable,
    }
    let Ok(lock) = OpenOptions::new().create(true).truncate(false).read(true).write(true).open(&lock_path) else {
        return Opened::Unreadable;
    };
    if lock.lock().is_err() {
        return Opened::Unreadable;
    }
    let contents = match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.is_file() => match fs::read(&path) {
            Ok(contents) => contents,
            Err(_) => return Opened::Unreadable,
        },
        // Another instance imported everything while this one waited for the lock.
        Err(error) if error.kind() == ErrorKind::NotFound => return Opened::Nothing,
        _ => return Opened::Unreadable,
    };
    match serde_json::from_slice::<ProfileFile>(&contents) {
        Ok(file) if file.valid() => Opened::Found(Locked { path, _lock: lock }, file),
        _ => Opened::Unreadable,
    }
}

impl Locked {
    fn write(&self, file: &ProfileFile) -> Result<(), ()> {
        let contents = serde_json::to_vec(file).map_err(|_| ())?;
        fsutil::atomic_write(&self.path, &contents, 0o600).map_err(|_| ())
    }

    /// Removes the file, then lets go of the lock and removes it and the folder, if nothing else is in it.
    fn remove(self, dir: &Path) {
        if fs::remove_file(&self.path).is_err() {
            return;
        }
        drop(self._lock);
        let _ = fs::remove_file(dir.join(LOCK_NAME));
        let _ = fs::remove_dir(dir);
    }
}

/// Why a profile stays in the file.
struct Stays;

/// How the app was started, which decides whether the import may store a password now.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Start {
    /// The person started it: a password may be stored, which may ask them first.
    Normal,
    /// It started hidden, without a window, for an AI client or `lunport connect`: nothing may ask, so a profile that has a password
    /// waits until the window is first shown.
    Hidden,
}

/// What became of the password of a profile's record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Password {
    /// The record had none, and now has the profile's.
    Stored,
    /// The record has a password of its own, which is kept; the profile's is not stored.
    KeptOwn,
}

/// Imports one profile, up to removing it from the file; `file` is what the file holds on disk. Its keychain entry is listed for
/// deletion in the same write, and deleted by the caller.
fn import_one(
    locked: &Locked,
    file: &mut ProfileFile,
    key: &str,
    keychain: &dyn Keychain,
    start: Start,
    save: &dyn Fn(SavedDatabase) -> Result<SavedDatabase, String>,
    store_password: &dyn Fn(&SavedDatabase, Zeroizing<String>) -> Result<Password, String>,
) -> Result<(), Stays> {
    let profile = file.profiles.get(key).ok_or(Stays)?.clone();
    let database = database_of(&profile.draft);
    // A profile the record refuses is not saved at all.
    SavedDatabase { id: PLACEHOLDER_ID.into(), ..database.clone() }.validate().map_err(|_| Stays)?;
    let password = match &profile.credential_id {
        // Reading or storing it could ask the person, which a hidden start must not.
        Some(_) if start == Start::Hidden => return Err(Stays),
        Some(account) => keychain.get(account).map_err(|_| Stays)?.map(Zeroizing::new).filter(|password| !password.is_empty()),
        None => None,
    };
    // A password this app would refuse is of no use to it: the record is saved without one, and the person is asked when connecting.
    let password = password.and_then(|password| super::database_secrets::checked_password(password).ok());
    let saved = save(database).map_err(|_| Stays)?;
    if let Some(password) = password {
        // `Password::KeptOwn`: the record has a password of its own, which stays; the profile is done all the same.
        store_password(&saved, password).map_err(|_| Stays)?;
    }
    let mut next = file.clone();
    next.profiles.remove(key);
    if let Some(account) = profile.credential_id {
        next.pending_cleanup.insert(account);
    }
    locked.write(&next).map_err(|_| Stays)?;
    *file = next;
    Ok(())
}

/// Imports the PostgreSQL connections an earlier build kept in a file of its own into saved databases, each once.
pub(crate) fn import(
    dir: &Path,
    keychain: &dyn Keychain,
    start: Start,
    save: &dyn Fn(SavedDatabase) -> Result<SavedDatabase, String>,
    store_password: &dyn Fn(&SavedDatabase, Zeroizing<String>) -> Result<Password, String>,
) -> Imported {
    match open(dir) {
        Opened::Nothing => Imported::default(),
        Opened::Unreadable => Imported { saved: 0, left: 1 },
        Opened::Found(locked, mut file) => {
            let mut saved = 0;
            let keys: Vec<String> = file.profiles.keys().cloned().collect();
            for key in keys {
                if import_one(&locked, &mut file, &key, keychain, start, save, store_password).is_ok() {
                    saved += 1;
                }
            }
            // The entries of imported profiles, and any the earlier build listed: none is any profile's.
            let mut next = file.clone();
            next.pending_cleanup.retain(|account| keychain.delete(account).is_err());
            let left = next.profiles.len();
            if next.profiles.is_empty() && next.pending_cleanup.is_empty() {
                locked.remove(dir);
            } else if next != file {
                // An entry deleted but still listed is deleted again next time, which is harmless.
                let _ = locked.write(&next);
            }
            Imported { saved, left }
        }
    }
}

/// Saves `database` in the app's library under a new id, unless the library holds its record already (`find_or_set`).
fn save_in_app(app: &tauri::AppHandle, mut database: SavedDatabase) -> Result<SavedDatabase, String> {
    database.id = crate::sync::record_commands::new_host_id().map_err(|_| "Could not create a database identity.".to_string())?;
    let id = database.id.clone();
    let stored = RefCell::new(None);
    app.state::<AppState>().session.databases.edit(&id, || {
        crate::sync::engine::with_env(app, |env| {
            crate::sync::record_commands::edit_records(env, |state, now| {
                let (next, saved) = find_or_set(state, database.clone(), now).map_err(|error| AppError::Other(crate::sync::transports::refusal(error)))?;
                *stored.borrow_mut() = Some(saved);
                Ok(next)
            })
        })
        .map_err(|error| error.to_string())?
        .map_err(|error| error.to_string())
    })?;
    stored.into_inner().ok_or_else(|| "The saved database could not be read back.".to_string())
}

/// Stores the password of the saved database `database` in its store, as the person saving it would, under the edit lock, unless the
/// record has a password of its own: one the person saved is never replaced. A store that cannot be read, such as a locked library, is
/// not taken as one without a password: the profile waits for a later run.
fn store_in_app(app: &tauri::AppHandle, database: &SavedDatabase, password: Zeroizing<String>) -> Result<Password, String> {
    let session = &app.state::<AppState>().session;
    let _editing = session.databases.editing();
    let state = super::tunnels::snapshot(app)?;
    let db = super::databases::saved(&state, &database.id)?;
    let logins = super::database_secrets::logins_for(app, &state, &db);
    // `state` answers a keychain it could not read as holding nothing, so the store is read first.
    logins.get(&db).map_err(|error| error.to_string())?;
    match session.database_secrets.state(logins.as_ref(), &db) {
        PasswordState::None => session.database_secrets.store(logins.as_ref(), &db, password, true).map(|()| Password::Stored),
        PasswordState::Locked => Err("The library is locked.".to_string()),
        PasswordState::Saved | PasswordState::Remembered | PasswordState::Stale | PasswordState::Refused | PasswordState::Conflict => {
            Ok(Password::KeptOwn)
        }
    }
}

/// One run of the import in the running app, against the folder `dir`. A hidden start reads nothing from the keychain and stores no
/// password, since either could ask the person first: a profile that has a password waits until the window is first shown, and a
/// keychain entry it could not delete without asking is deleted then.
fn import_in_app(app: &tauri::AppHandle, dir: &Path) -> Imported {
    let hidden = app.state::<AppState>().background_credentials_only.load(Ordering::SeqCst);
    let noninteractive = NonInteractiveKeychain(&OsKeychain);
    let (keychain, start): (&dyn Keychain, Start) = if hidden { (&noninteractive, Start::Hidden) } else { (&OsKeychain, Start::Normal) };
    import(dir, keychain, start, &|database| save_in_app(app, database), &|database, password| store_in_app(app, database, password))
}

/// Whether the import may save now: at once where the library does not use central sync, else once this device has completed a sync
/// round in this run of the app, so that its rows hold what the other devices saved and `find_or_set` finds a connection one of them
/// already imported.
pub(crate) fn may_save(state: &SyncStateV3, round_completed: bool) -> bool {
    !crate::sync::transports::central_library(state) || round_completed
}

/// Whether the folder `dir` holds the earlier build's file: one `stat` of each.
fn present(dir: &Path) -> bool {
    matches!(fs::symlink_metadata(dir), Ok(metadata) if metadata.is_dir())
        && !matches!(fs::symlink_metadata(dir.join(FILE_NAME)), Err(error) if error.kind() == ErrorKind::NotFound)
}

/// Whether a run prints its line (`summary`): when it saved something, or when what stays changed since the line printed last, so that a
/// file that stays is not reported again by a later run.
fn printed(last: Option<&Imported>, imported: &Imported) -> bool {
    imported.saved > 0 || (*imported != Imported::default() && last != Some(imported))
}

/// When the import's thread is asked for a run, in this run of the app.
struct Runs {
    /// Whether this device has completed a sync round in this run of the app (`round_completed`); set by the first one, never reset.
    round_completed: AtomicBool,
    /// Whether the import's thread still waits for runs: from `start` until a run finds no file.
    pending: AtomicBool,
    /// What asks the import's thread for a run. It holds one request: a request made while one waits joins it.
    sender: OnceLock<SyncSender<()>>,
    /// What the Databases page says of the file (`EarlierConnectionsStatus`), as the import's thread last found it.
    status: AtomicU8,
}

impl Runs {
    const fn new() -> Self {
        Runs { round_completed: AtomicBool::new(false), pending: AtomicBool::new(false), sender: OnceLock::new(), status: AtomicU8::new(0) }
    }

    fn set_status(&self, status: EarlierConnectionsStatus) {
        self.status.store(status as u8, Ordering::SeqCst);
    }

    fn status(&self) -> EarlierConnectionsStatus {
        EarlierConnectionsStatus::from_u8(self.status.load(Ordering::SeqCst))
    }

    /// Asks the import's thread for a run, without waiting: nothing once the file is gone or before `start`.
    fn request(&self) {
        if !self.pending.load(Ordering::SeqCst) {
            return;
        }
        if let Some(sender) = self.sender.get() {
            let _ = sender.try_send(());
        }
    }

    /// Only the first completed round of the run asks for a run; a later one asks nothing, so that a file that stays (a keychain read the
    /// person refused, a step that failed after the save, whose own library edit wakes the worker) waits for the next start.
    fn round_completed(&self) {
        if !self.round_completed.swap(true, Ordering::SeqCst) {
            self.request();
        }
    }
}

static RUNS: Runs = Runs::new();

/// The sync worker completed a round: this device's rows hold what the other devices saved. The first one of the run asks for a run of
/// the import; every later one is one atomic operation on a flag.
pub(crate) fn round_completed() {
    RUNS.round_completed();
}

/// The window is shown for the first time after a hidden start: a profile that has a password, which waited, may be imported now.
pub(crate) fn window_shown() {
    RUNS.request();
}

/// Starts the import's thread, once, after the sync engine is initialised. It runs once now and again on each request (the first completed
/// round, the window first shown after a hidden start), one run at a time (the earlier build's lock keeps other processes out), and ends
/// once a run finds no file. It neither holds up nor fails the start.
pub(crate) fn start(app: &tauri::AppHandle) {
    let (library, importing) = (app.clone(), app.clone());
    start_in(
        || fsutil::app_data_root().ok().map(|root| folder(&root)),
        move || super::tunnels::snapshot(&library),
        move |dir| import_in_app(&importing, dir),
    );
}

/// The earlier build's folder in the app's data folder `root`.
pub(crate) fn folder(root: &Path) -> std::path::PathBuf {
    root.join(DIR_NAME)
}

/// `start` for an owner of the library other than the WebView app: the import's thread over the folder `dir`, where `library` reads the
/// library as it is now and `run` is one run of the import (`import`) with that owner's own save and password store.
pub(crate) fn start_owned(
    dir: std::path::PathBuf,
    library: impl Fn() -> Result<SyncStateV3, String> + Send + 'static,
    run: impl Fn(&Path) -> Imported + Send + 'static,
) {
    start_in(|| Some(dir), library, run);
}

/// What the import's thread last found of the earlier build's file, in this run of the app.
pub(crate) fn status() -> EarlierConnectionsStatus {
    RUNS.status()
}

/// Starts the import's thread unless one was started before in this run of the app. `dir` is asked for the earlier build's folder only
/// then; without a folder no thread starts.
fn start_in(
    dir: impl FnOnce() -> Option<std::path::PathBuf>,
    library: impl Fn() -> Result<SyncStateV3, String> + Send + 'static,
    run: impl Fn(&Path) -> Imported + Send + 'static,
) {
    let (runs, requests) = mpsc::sync_channel(1);
    if RUNS.sender.set(runs).is_err() {
        return;
    }
    let Some(dir) = dir() else {
        return;
    };
    RUNS.pending.store(true, Ordering::SeqCst);
    let spawned = std::thread::Builder::new().name("legacy-postgres-import".into()).spawn(move || {
        let mut last = None;
        loop {
            if !present(&dir) {
                RUNS.set_status(EarlierConnectionsStatus::None);
                break;
            }
            let ready = library().map(|state| may_save(&state, RUNS.round_completed.load(Ordering::SeqCst)));
            RUNS.set_status(match ready {
                Ok(true) => {
                    let imported = run(&dir);
                    if printed(last.as_ref(), &imported) {
                        eprintln!("{}", summary(&imported));
                    }
                    let status = status_after(&imported);
                    last = Some(imported);
                    status
                }
                Ok(false) => EarlierConnectionsStatus::WaitingForSync,
                // A state that cannot be read now saves nothing; a later request tries again.
                Err(_) => EarlierConnectionsStatus::Left,
            });
            if requests.recv().is_err() {
                break;
            }
        }
        RUNS.pending.store(false, Ordering::SeqCst);
    });
    if spawned.is_err() {
        RUNS.pending.store(false, Ordering::SeqCst);
    }
}

/// What the Databases page says of the earlier build's connections in this run of the app: that they wait for this device to sync, or
/// that a run left some in their file.
#[tauri::command]
pub fn databases_earlier_connections(window: tauri::WebviewWindow) -> Result<EarlierConnectionsStatus, String> {
    crate::desktop_windows::management_window(window.label(), "Database management")?;
    Ok(status())
}

#[cfg(test)]
#[path = "legacy_postgres_profiles_tests.rs"]
mod tests;
