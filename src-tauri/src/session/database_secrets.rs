//! The password a PostgreSQL or MySQL server is signed in to with: kept in memory until Lunport quits and, when the person chose to save
//! it, in a store of saved passwords (`SavedLogins`), such as the system keychain (`KeychainLogins`).
use super::databases::saved;
use super::tunnels::snapshot;
use crate::desktop_windows::management_window;
use crate::{
    state::AppState,
    sync::{
        central::passwords::DatabaseBinding,
        databases::{SavedDatabase, TlsMode},
        env::{Keychain, NonInteractiveKeychain, OsKeychain},
    },
};
use super::database_library_logins::{LibraryLogins, UnreadLibrary};
use super::database_ports::DatabasePorts;
use crate::sync::records_v3::SyncStateV3;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    fmt,
    sync::{Arc, Mutex},
};
use tauri::Manager;
use zeroize::Zeroizing;

/// Whether this device has a password to sign in to a database with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(export, export_to = "../../src/bindings/"))]
#[serde(rename_all = "snake_case")]
pub enum PasswordState {
    Saved,
    Remembered,
    None,
    Stale,
    /// The server refused the saved password since Lunport started: it is not sent again, and the person is asked instead.
    Refused,
    /// The saved password was changed on two devices, and neither is sent until the person chooses one.
    Conflict,
    /// The saved password is in a library that is locked.
    Locked,
}

/// What a password is refused with when it cannot be one: the sentence never repeats it.
const NOT_A_PASSWORD: &str = "Enter a password of up to 1024 bytes, without control characters.";
/// What `store` refuses a database with that is not signed in to with a password.
pub(crate) const NO_LOGIN: &str = "Only a PostgreSQL or MySQL server is signed in to with a password.";
/// What a saved password in a locked library cannot be read with.
const LOCKED: &str = "Unlock your library to use its saved password.";

/// What a store holds as the saved password of a database. It has no `Debug`, so that it is never printed.
pub(crate) enum SavedLogin {
    None,
    /// The saved password was removed, and the store keeps that it was.
    Removed,
    /// The saved password was changed on two devices, and the store holds both until the person chooses one.
    Conflict,
    /// A password with what it was stored for (`binding_of`), the TLS mode it was stored with, the token that tells this saved password
    /// from one saved before or after it, and whether the store has it as the other devices have it.
    Password {
        binding: String,
        tls: TlsMode,
        password: Zeroizing<String>,
        token: String,
        settled: bool,
    },
}

/// Why a saved password could not be read.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LoginError {
    /// The store is a library that is locked.
    Locked,
    /// The store could not be read, for the reason the sentence gives.
    Unreadable(String),
}

impl fmt::Display for LoginError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LoginError::Locked => f.write_str(LOCKED),
            LoginError::Unreadable(reason) => f.write_str(reason),
        }
    }
}

/// Where the saved password of a database is kept.
pub(crate) trait SavedLogins: Send + Sync {
    fn get(&self, db: &SavedDatabase) -> Result<SavedLogin, LoginError>;
    /// As `get`, without anything that could unlock or ask.
    fn get_noninteractive(&self, db: &SavedDatabase) -> Result<SavedLogin, LoginError>;
    fn set(&self, db: &SavedDatabase, password: &str) -> Result<(), String>;
    fn remove(&self, id: &str) -> Result<(), String>;
    /// Whether what it saves reaches the person's other devices. A store that does not sync has one saved password per database, so one
    /// the server refused is not read again to compare its token.
    fn syncs(&self) -> bool;
    /// Lets go of what this device kept for the database `id` before the store held its password; nothing by default.
    fn clean_up(&self, _id: &str) {}
}

/// Makes the store of a database's saved password (`logins_for`), at each use.
pub(crate) type LoginsFor = Arc<dyn Fn(&SavedDatabase) -> Box<dyn SavedLogins> + Send + Sync>;

/// The store of the database's saved password: the library's when the library holds the database, else the keychain.
pub(crate) fn logins_for(app: &tauri::AppHandle, state: &SyncStateV3, db: &SavedDatabase) -> Box<dyn SavedLogins> {
    if crate::sync::databases::library_database(state, &db.id).is_some() {
        Box::new(LibraryLogins::for_app(app))
    } else {
        Box::new(KeychainLogins(&OsKeychain))
    }
}

/// `logins_for` the library as this device holds it now; a store that is locked and keeps nothing (`UnreadLibrary`) when the library
/// cannot be read at all, so that no keychain copy is taken away meanwhile.
pub(crate) fn logins_now(app: &tauri::AppHandle, db: &SavedDatabase) -> Box<dyn SavedLogins> {
    match snapshot(app) {
        Ok(state) => logins_for(app, &state, db),
        Err(_) => Box::new(UnreadLibrary),
    }
}

/// `KeychainLogins` owning its keychain, for a test that hands a store out by value.
#[cfg(test)]
pub(crate) struct OwnedKeychainLogins(pub Arc<dyn Keychain>);

#[cfg(test)]
impl SavedLogins for OwnedKeychainLogins {
    fn get(&self, db: &SavedDatabase) -> Result<SavedLogin, LoginError> {
        KeychainLogins(self.0.as_ref()).get(db)
    }
    fn get_noninteractive(&self, db: &SavedDatabase) -> Result<SavedLogin, LoginError> {
        KeychainLogins(self.0.as_ref()).get_noninteractive(db)
    }
    fn set(&self, db: &SavedDatabase, password: &str) -> Result<(), String> {
        KeychainLogins(self.0.as_ref()).set(db, password)
    }
    fn remove(&self, id: &str) -> Result<(), String> {
        KeychainLogins(self.0.as_ref()).remove(id)
    }
    fn syncs(&self) -> bool {
        false
    }
}

/// The system keychain as a store: an entry per database (`login_account`) holding the JSON `EntryOut`. Its token is the empty string, its
/// passwords are settled, and it does not sync.
pub(crate) struct KeychainLogins<'a>(pub &'a dyn Keychain);

impl SavedLogins for KeychainLogins<'_> {
    fn get(&self, db: &SavedDatabase) -> Result<SavedLogin, LoginError> {
        keychain_login(self.0, &db.id)
    }

    fn get_noninteractive(&self, db: &SavedDatabase) -> Result<SavedLogin, LoginError> {
        keychain_login(&NonInteractiveKeychain(self.0), &db.id)
    }

    fn set(&self, db: &SavedDatabase, password: &str) -> Result<(), String> {
        let (binding, tls) = binding_of(db).ok_or_else(|| NO_LOGIN.to_string())?;
        let entry = EntryOut { binding: &binding, tls, password };
        let text = Zeroizing::new(serde_json::to_string(&entry).map_err(|_| "The database's sign-in password could not be saved.".to_string())?);
        self.0
            .set(&login_account(&db.id), &text)
            .map_err(|error| format!("The database's sign-in password could not be saved in the keychain: {error}"))
    }

    fn remove(&self, id: &str) -> Result<(), String> {
        remove_saved(self.0, id)
    }

    fn syncs(&self) -> bool {
        false
    }
}

/// The keychain account that holds the password the database `id` is signed in to with, when the person saved it.
pub(crate) fn login_account(id: &str) -> String {
    format!("database-login:{id}")
}

/// `password` as a database password, or the sentence of why it cannot be one: longer than 1024 bytes, or with a control character.
pub(crate) fn checked_password(password: Zeroizing<String>) -> Result<Zeroizing<String>, String> {
    if password.len() > 1024 || password.chars().any(char::is_control) {
        return Err(NOT_A_PASSWORD.to_string());
    }
    Ok(password)
}

/// What a password was stored for, and the TLS mode it was stored with; `None` for a database that is not a PostgreSQL or MySQL server.
/// The binding is the JSON text of `[kind, host, port, user, via host or null, CA or null]` (`DatabaseBinding::key`), so that no two
/// servers share one whatever their fields hold. The CA is the SHA-256 digest of the record's `ca_pem`, as lowercase hex: with `verify_ca`
/// or `verify_full` the CA decides which server may receive the password, so a changed, added or removed CA makes a stored password stale.
fn binding_of(db: &SavedDatabase) -> Option<(String, TlsMode)> {
    DatabaseBinding::of(db).map(|binding| (binding.key(), binding.tls))
}

/// A password with what it was stored for. It has no `Debug`, so that it is never printed.
struct Remembered {
    binding: String,
    tls: TlsMode,
    password: Zeroizing<String>,
    /// Whether it was saved in the keychain as well when it was stored.
    saved: bool,
}

impl Remembered {
    /// Whether it still belongs to the database the record names now (`binding_of`): the same server, user and route, and a TLS mode no
    /// stricter than the record's, since a password sent over TLS must not then be sent with less.
    fn fresh(&self, (binding, tls): &(String, TlsMode)) -> bool {
        self.binding == *binding && self.tls <= *tls
    }
}

/// The keychain entry, as it is written.
#[derive(Serialize)]
struct EntryOut<'a> {
    binding: &'a str,
    tls: TlsMode,
    password: &'a str,
}

/// The keychain entry, as it is read; its password moves into a `Zeroizing` at once.
#[derive(Deserialize)]
struct EntryIn {
    binding: String,
    tls: TlsMode,
    password: String,
}

/// A password to sign in with, and whether it is the saved one: read from the store, or kept in memory when it was stored with `save`.
/// It has no `Debug`, so that it is never printed.
pub(crate) struct Login {
    pub password: Zeroizing<String>,
    pub saved: bool,
    /// The store's token of the saved password read from it (`SavedLogin::Password`); empty for a password kept in memory.
    pub token: String,
}

/// What a store answered for a database, against what the record names now.
enum Found {
    /// A password for what the record names, with its token.
    Fresh(Login),
    /// A password stored for what the record named before, with its token.
    Stale(String),
    /// None, or one that cannot be read.
    Nothing,
    Removed,
    Conflict,
    Locked,
}

impl Found {
    fn of(answer: Result<SavedLogin, LoginError>, binding: &(String, TlsMode)) -> Result<Found, String> {
        Ok(match answer {
            Ok(SavedLogin::Password { binding: stored, tls, password, token, .. }) => {
                let remembered = Remembered { binding: stored, tls, password, saved: true };
                if remembered.fresh(binding) {
                    Found::Fresh(Login { password: remembered.password, saved: true, token })
                } else {
                    Found::Stale(token)
                }
            }
            Ok(SavedLogin::None) => Found::Nothing,
            Ok(SavedLogin::Removed) => Found::Removed,
            Ok(SavedLogin::Conflict) => Found::Conflict,
            Err(LoginError::Locked) => Found::Locked,
            Err(LoginError::Unreadable(reason)) => return Err(reason),
        })
    }
}

/// The sign-in passwords this device holds in memory, by database id, until Lunport quits; the saved ones are in a store (`SavedLogins`).
#[derive(Default)]
pub(crate) struct DatabaseSecrets {
    remembered: Mutex<HashMap<String, Remembered>>,
    /// The databases whose saved password the server refused, by id, with the binding (`binding_of`) and the store's token of the password
    /// that was refused. While a mark stands for the binding the record names, the saved password is not handed out, unless the store's
    /// password has another token: one saved since. The marks live in memory only and the store is left as it was, so after a restart a
    /// saved password still in the store is tried once more.
    refused: Mutex<HashMap<String, (String, String)>>,
    /// The databases whose keychain entry was cleaned up (`SavedLogins::clean_up`) in this run, by id.
    cleaned: Mutex<HashSet<String>>,
}

impl DatabaseSecrets {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// The password to sign in with now: the remembered one, else the store's. `None` when there is none, it is stale, it is in conflict,
    /// or it is the saved one and the server refused it (`refuse`). A locked library is `LoginError::Locked`, unless a password is
    /// remembered.
    pub(crate) fn password(&self, logins: &dyn SavedLogins, db: &SavedDatabase) -> Result<Option<Zeroizing<String>>, LoginError> {
        Ok(self.login(logins, db)?.map(|login| login.password))
    }

    /// `password`, read from the store without interaction: a store that would have to unlock or ask first is not read, and why is
    /// answered. For a request that the person did not make themselves, such as an AI client's; the upstreams read it with
    /// `login_noninteractive`.
    #[cfg(test)]
    pub(crate) fn password_noninteractive(&self, logins: &dyn SavedLogins, db: &SavedDatabase) -> Result<Option<Zeroizing<String>>, LoginError> {
        Ok(self.login_noninteractive(logins, db)?.map(|login| login.password))
    }

    /// `password`, with whether it is the saved one.
    pub(crate) fn login(&self, logins: &dyn SavedLogins, db: &SavedDatabase) -> Result<Option<Login>, LoginError> {
        self.login_from(logins, db, || logins.get(db))
    }

    /// `login`, read from the store without interaction, as `password_noninteractive` reads it.
    pub(crate) fn login_noninteractive(&self, logins: &dyn SavedLogins, db: &SavedDatabase) -> Result<Option<Login>, LoginError> {
        self.login_from(logins, db, || logins.get_noninteractive(db))
    }

    /// `login`, with the store's answer read by `read` when it is needed: not while a mark stands for a store that does not sync, whose
    /// refused password is the one it holds.
    fn login_from(&self, logins: &dyn SavedLogins, db: &SavedDatabase, read: impl FnOnce() -> Result<SavedLogin, LoginError>) -> Result<Option<Login>, LoginError> {
        let Some(binding) = binding_of(db) else {
            return Ok(None);
        };
        let refused = self.refused_token(&db.id, &binding.0);
        if let Some(remembered) = self
            .remembered
            .lock()
            .unwrap()
            .get(&db.id)
            .filter(|remembered| remembered.fresh(&binding) && !(refused.is_some() && remembered.saved))
        {
            return Ok(Some(Login { password: remembered.password.clone(), saved: remembered.saved, token: String::new() }));
        }
        if refused.is_some() && !logins.syncs() {
            return Ok(None);
        }
        let found = match Found::of(self.read(logins, &db.id, read), &binding) {
            Err(reason) => return Err(LoginError::Unreadable(reason)),
            Ok(found) => found,
        };
        match found {
            Found::Fresh(login) if refused.as_deref() != Some(login.token.as_str()) => Ok(Some(login)),
            Found::Locked => Err(LoginError::Locked),
            _ => Ok(None),
        }
    }

    /// The store's answer, read by `read`. The first time in a run that a store that syncs answers a password the other devices have as it
    /// does, or a removal, what this device kept for the database before is let go of (`SavedLogins::clean_up`), whether or not that works.
    fn read(&self, logins: &dyn SavedLogins, id: &str, read: impl FnOnce() -> Result<SavedLogin, LoginError>) -> Result<SavedLogin, LoginError> {
        let answer = read();
        let held = matches!(answer, Ok(SavedLogin::Password { settled: true, .. } | SavedLogin::Removed));
        if held && logins.syncs() && self.cleaned.lock().unwrap().insert(id.to_string()) {
            logins.clean_up(id);
        }
        answer
    }

    /// The server refused the saved password of `db`, whose store's token is `token` (`Login::token`): it is not handed out again for the
    /// settings the record names now, and the person is asked instead, until a password is saved for it anew or the saved one is
    /// forgotten. The copy kept in memory with it goes; the store's stays.
    pub(crate) fn refuse(&self, db: &SavedDatabase, token: &str) {
        let Some((binding, _)) = binding_of(db) else {
            return;
        };
        let mut remembered = self.remembered.lock().unwrap();
        if remembered.get(&db.id).is_some_and(|remembered| remembered.saved) {
            remembered.remove(&db.id);
        }
        self.refused.lock().unwrap().insert(db.id.clone(), (binding, token.to_string()));
    }

    /// The token of the saved password of the database `id` that the server refused for `binding`, if it did.
    fn refused_token(&self, id: &str, binding: &str) -> Option<String> {
        self.refused.lock().unwrap().get(id).filter(|(refused, _)| refused == binding).map(|(_, token)| token.clone())
    }

    /// Keeps `password` for `db`: with `save`, in the store first and then in memory, or only in a store that syncs, which every sign-in
    /// reads; else in memory only, until Lunport quits, after the store lets go of a password saved for it before, since the person chose
    /// not to keep one. Either way the store no longer holds a password the server refused, and the mark of it goes. When the store
    /// cannot be written or emptied, nothing is remembered. A database that is not a PostgreSQL or MySQL server is refused.
    pub(crate) fn store(&self, logins: &dyn SavedLogins, db: &SavedDatabase, password: Zeroizing<String>, save: bool) -> Result<(), String> {
        let (binding, tls) = binding_of(db).ok_or_else(|| NO_LOGIN.to_string())?;
        if save {
            logins.set(db, &password)?;
        } else {
            logins.remove(&db.id)?;
        }
        self.refused.lock().unwrap().remove(&db.id);
        let mut remembered = self.remembered.lock().unwrap();
        if save && logins.syncs() {
            remembered.remove(&db.id);
        } else {
            remembered.insert(db.id.clone(), Remembered { binding, tls, password, saved: save });
        }
        Ok(())
    }

    /// Keeps `password` for `db` in memory only, until Lunport quits, and leaves the store as it is: for a request the person did not
    /// make themselves, which must not touch the store with interaction, nor take away a saved password it could not read. A database
    /// that is not a PostgreSQL or MySQL server is refused.
    pub(crate) fn remember(&self, db: &SavedDatabase, password: Zeroizing<String>) -> Result<(), String> {
        let (binding, tls) = binding_of(db).ok_or_else(|| NO_LOGIN.to_string())?;
        self.remembered.lock().unwrap().insert(db.id.clone(), Remembered { binding, tls, password, saved: false });
        Ok(())
    }

    /// Drops what is remembered; with `saved`, the store's password too, and the mark of a saved password the server refused. With
    /// `saved`, the store removes its password first, and what is remembered stays when it refuses: it may be the only one that works.
    pub(crate) fn forget(&self, logins: &dyn SavedLogins, id: &str, saved: bool) -> Result<(), String> {
        if saved {
            logins.remove(id)?;
        }
        self.let_go(id, saved);
        Ok(())
    }

    /// Drops what is remembered for the database `id`; with `refused`, the mark of a saved password the server refused too.
    pub(crate) fn let_go(&self, id: &str, refused: bool) {
        self.remembered.lock().unwrap().remove(id);
        if refused {
            self.refused.lock().unwrap().remove(id);
        }
    }

    /// Whether there is a password to sign in to `db` with, as `password` would answer it: one in the store (`Saved`), one in memory
    /// only (`Remembered`: kept for now, or saved once and gone from the store or stale there since), none, or only one stored for what
    /// the record named before (`Stale`), a saved one the server refused (`Refused`), unless an answer is kept in memory since, one in
    /// conflict (`Conflict`), or one in a locked library (`Locked`). A store that cannot be read holds none here; `password` says why.
    pub(crate) fn state(&self, logins: &dyn SavedLogins, db: &SavedDatabase) -> PasswordState {
        let Some(binding) = binding_of(db) else {
            return PasswordState::None;
        };
        let remembered = self.remembered.lock().unwrap().get(&db.id).map(|remembered| (remembered.fresh(&binding), remembered.saved));
        if remembered == Some((true, false)) {
            return PasswordState::Remembered;
        }
        let refused = self.refused_token(&db.id, &binding.0);
        // A store that does not sync is not read again for a password the server refused: it holds no other.
        if refused.is_some() && !logins.syncs() {
            return PasswordState::Refused;
        }
        let found = Found::of(self.read(logins, &db.id, || logins.get(db)), &binding).unwrap_or(Found::Nothing);
        // A mark holds only while the store answers the password it was for.
        if let Some(refused) = refused {
            let held = match &found {
                Found::Fresh(Login { token, .. }) | Found::Stale(token) => *token == refused,
                Found::Nothing | Found::Removed | Found::Conflict | Found::Locked => false,
            };
            if held {
                return PasswordState::Refused;
            }
        }
        match (found, remembered) {
            (Found::Fresh(_), _) => PasswordState::Saved,
            (_, Some((true, _))) => PasswordState::Remembered,
            (Found::Conflict, _) => PasswordState::Conflict,
            (Found::Locked, _) => PasswordState::Locked,
            (Found::Stale(_), _) | (_, Some((false, _))) => PasswordState::Stale,
            (Found::Nothing | Found::Removed, None) => PasswordState::None,
        }
    }
}

/// Removes the keychain's entry for the database `id`; one that is not there is removed already.
fn remove_saved(keychain: &dyn Keychain, id: &str) -> Result<(), String> {
    keychain
        .delete(&login_account(id))
        .map_err(|error| format!("The database's sign-in password could not be removed from the keychain: {error}"))
}

/// The keychain's entry for the database `id` as a store's answer (`KeychainLogins`).
fn keychain_login(keychain: &dyn Keychain, id: &str) -> Result<SavedLogin, LoginError> {
    Ok(match saved_entry(keychain, id).map_err(LoginError::Unreadable)? {
        Some(entry) => SavedLogin::Password { binding: entry.binding, tls: entry.tls, password: entry.password, token: String::new(), settled: true },
        None => SavedLogin::None,
    })
}

/// The keychain's entry for the database `id`. One that is not the JSON `KeychainLogins::set` writes is none.
fn saved_entry(keychain: &dyn Keychain, id: &str) -> Result<Option<Remembered>, String> {
    let text = keychain
        .get(&login_account(id))
        .map_err(|error| format!("The database's sign-in password could not be read from the keychain: {error}"))?
        .map(Zeroizing::new);
    Ok(text.and_then(|text| serde_json::from_str::<EntryIn>(&text).ok()).map(|entry| Remembered {
        binding: entry.binding,
        tls: entry.tls,
        password: Zeroizing::new(entry.password),
        saved: true,
    }))
}

/// The keychain's entry for the database `id`: (binding key, TLS mode, password).
pub(crate) fn keychain_entry(keychain: &dyn Keychain, id: &str) -> Result<Option<(String, TlsMode, Zeroizing<String>)>, String> {
    Ok(saved_entry(keychain, id)?.map(|entry| (entry.binding, entry.tls, entry.password)))
}

/// The keychain's entry for the database `id`, read without interaction: (binding key, TLS mode, password).
pub(crate) fn keychain_login_noninteractive(keychain: &dyn Keychain, id: &str) -> Result<Option<(String, TlsMode, Zeroizing<String>)>, String> {
    keychain_entry(&NonInteractiveKeychain(keychain), id)
}

/// Runs `run` on the saved database `id` as `library` holds it now, under the edit lock that a delete and a start hold: a password is
/// not kept for a database that a delete takes away in between.
fn under_edit_lock<T>(
    ports: &DatabasePorts,
    secrets: &DatabaseSecrets,
    id: &str,
    library: impl FnOnce() -> Result<SyncStateV3, String>,
    run: impl FnOnce(&DatabaseSecrets, &SavedDatabase) -> Result<T, String>,
) -> Result<T, String> {
    let _editing = ports.editing();
    let db = saved(&library()?, id)?;
    run(secrets, &db)
}

/// The saved database `id` as the library holds it now, with this device's sign-in passwords; with `lock`, under the edit lock
/// (`under_edit_lock`). Blocks on the keychain, so it runs on a blocking thread.
fn with_login<T: Send + 'static>(
    app: tauri::AppHandle,
    id: String,
    lock: bool,
    run: impl FnOnce(&DatabaseSecrets, &SavedDatabase, &dyn SavedLogins) -> Result<T, String> + Send + 'static,
) -> tauri::async_runtime::JoinHandle<Result<T, String>> {
    tauri::async_runtime::spawn_blocking(move || {
        let session = &app.state::<AppState>().session;
        let run = |secrets: &DatabaseSecrets, db: &SavedDatabase| run(secrets, db, logins_now(&app, db).as_ref());
        if lock {
            under_edit_lock(&session.databases, &session.database_secrets, &id, || snapshot(&app), run)
        } else {
            run(&session.database_secrets, &saved(&snapshot(&app)?, &id)?)
        }
    })
}

/// Whether this device has a password to sign in to the saved server with, and whether it still belongs to the server the record names.
#[tauri::command]
pub async fn databases_login_state(app: tauri::AppHandle, window: tauri::WebviewWindow, id: String) -> Result<PasswordState, String> {
    management_window(window.label(), "Database management")?;
    with_login(app, id, false, |secrets, db, logins| Ok(secrets.state(logins, db))).await.map_err(|e| e.to_string())?
}

/// Keeps the password the saved server is signed in to with: in its store with `save`, else in memory until Lunport quits.
#[tauri::command]
pub async fn databases_set_login(app: tauri::AppHandle, window: tauri::WebviewWindow, id: String, password: String, save: bool) -> Result<(), String> {
    let password = Zeroizing::new(password);
    management_window(window.label(), "Database management")?;
    let password = checked_password(password)?;
    with_login(app, id, true, move |secrets, db, logins| secrets.store(logins, db, password, save)).await.map_err(|e| e.to_string())?
}

/// Lets go of the password the saved server is signed in to with: the remembered one and the saved one.
#[tauri::command]
pub async fn databases_forget_login(app: tauri::AppHandle, window: tauri::WebviewWindow, id: String) -> Result<(), String> {
    management_window(window.label(), "Database management")?;
    with_login(app, id, true, |secrets, db, logins| secrets.forget(logins, &db.id, true)).await.map_err(|e| e.to_string())?
}

#[cfg(test)]
#[path = "database_secrets_tests.rs"]
mod tests;
