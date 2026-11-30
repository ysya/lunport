//! The password a PostgreSQL or MySQL server is signed in to with. The saved database syncs between devices; its password never does:
//! this device keeps it in the system keychain when the person chose to save it, or in memory until Lunport quits.
use super::databases::saved;
use super::tunnels::{main_only, snapshot};
use crate::{
    state::AppState,
    sync::{
        databases::{DatabaseKind, SavedDatabase, ServerTarget, TlsMode},
        env::{Keychain, NonInteractiveKeychain, OsKeychain},
    },
};
use super::database_ports::DatabasePorts;
use crate::sync::records_v3::SyncStateV3;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, sync::Mutex};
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
}

/// What a password is refused with when it cannot be one: the sentence never repeats it.
const NOT_A_PASSWORD: &str = "Enter a password of up to 1024 bytes, without control characters.";
/// What `store` refuses a database with that is not signed in to with a password.
const NO_LOGIN: &str = "Only a PostgreSQL or MySQL server is signed in to with a password.";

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
/// The binding is the JSON text of `[kind, host, port, user, via host or null, CA or null]`, so that no two servers share one whatever
/// their fields hold. The CA is the SHA-256 digest of the record's `ca_pem`, as lowercase hex: with `verify_ca` or `verify_full` the CA
/// decides which server may receive the password, so a changed, added or removed CA makes a stored password stale.
fn binding_of(db: &SavedDatabase) -> Option<(String, TlsMode)> {
    let kind = match db.kind() {
        DatabaseKind::Postgres => "postgres",
        DatabaseKind::Mysql => "mysql",
        DatabaseKind::CloudSql | DatabaseKind::Sqlite => return None,
    };
    let ServerTarget { host, port, user, tls, ca_pem, .. } = db.server.as_ref()?;
    let ca = ca_pem.as_deref().map(|pem| format!("{:x}", Sha256::digest(pem.as_bytes())));
    let binding = serde_json::to_string(&(kind, host, port, user, db.via_host.as_deref(), ca)).ok()?;
    Some((binding, *tls))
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

/// A password to sign in with, and whether it is the saved one: read from the keychain, or kept in memory when it was stored with `save`.
/// It has no `Debug`, so that it is never printed.
pub(crate) struct Login {
    pub password: Zeroizing<String>,
    pub saved: bool,
}

/// The sign-in passwords this device holds in memory, by database id, until Lunport quits; the saved ones are in the keychain.
#[derive(Default)]
pub(crate) struct DatabaseSecrets {
    remembered: Mutex<HashMap<String, Remembered>>,
    /// The databases whose saved password the server refused, by id, with the binding (`binding_of`) it was refused for. While a mark
    /// stands for the binding the record names, the saved password is not handed out. The marks live in memory only and the keychain
    /// entry is left as it was, so after a restart a saved password still in the keychain is tried once more.
    refused: Mutex<HashMap<String, String>>,
}

impl DatabaseSecrets {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// The password to sign in with now: the remembered one, else the keychain's. `None` when there is none, it is stale, or it is the
    /// saved one and the server refused it (`refuse`).
    pub(crate) fn password(&self, keychain: &dyn Keychain, db: &SavedDatabase) -> Result<Option<Zeroizing<String>>, String> {
        Ok(self.login(keychain, db)?.map(|login| login.password))
    }

    /// `password`, read from the keychain without interaction: a keychain that would have to unlock or ask first is not read, and the
    /// sentence of why is answered. For a request that the person did not make themselves, such as an AI client's; the upstreams read
    /// it with `login_noninteractive`.
    #[cfg(test)]
    pub(crate) fn password_noninteractive(&self, keychain: &dyn Keychain, db: &SavedDatabase) -> Result<Option<Zeroizing<String>>, String> {
        self.password(&NonInteractiveKeychain(keychain), db)
    }

    /// `password`, with whether it is the saved one.
    pub(crate) fn login(&self, keychain: &dyn Keychain, db: &SavedDatabase) -> Result<Option<Login>, String> {
        let Some(binding) = binding_of(db) else {
            return Ok(None);
        };
        let refused = self.is_refused(&db.id, &binding.0);
        if let Some(remembered) =
            self.remembered.lock().unwrap().get(&db.id).filter(|remembered| remembered.fresh(&binding) && !(refused && remembered.saved))
        {
            return Ok(Some(Login { password: remembered.password.clone(), saved: remembered.saved }));
        }
        if refused {
            return Ok(None);
        }
        let saved = saved_entry(keychain, &db.id)?;
        Ok(saved.filter(|saved| saved.fresh(&binding)).map(|saved| Login { password: saved.password, saved: true }))
    }

    /// `login`, read from the keychain without interaction, as `password_noninteractive` reads it.
    pub(crate) fn login_noninteractive(&self, keychain: &dyn Keychain, db: &SavedDatabase) -> Result<Option<Login>, String> {
        self.login(&NonInteractiveKeychain(keychain), db)
    }

    /// The server refused the saved password of `db`: it is not handed out again for the settings the record names now, and the person
    /// is asked instead, until a password is saved for it anew or the saved one is forgotten. The copy kept in memory with it goes; the
    /// keychain entry stays.
    pub(crate) fn refuse(&self, db: &SavedDatabase) {
        let Some((binding, _)) = binding_of(db) else {
            return;
        };
        let mut remembered = self.remembered.lock().unwrap();
        if remembered.get(&db.id).is_some_and(|remembered| remembered.saved) {
            remembered.remove(&db.id);
        }
        self.refused.lock().unwrap().insert(db.id.clone(), binding);
    }

    /// Whether the saved password of the database `id` was refused for `binding`.
    fn is_refused(&self, id: &str, binding: &str) -> bool {
        self.refused.lock().unwrap().get(id).is_some_and(|refused| refused == binding)
    }

    /// Keeps `password` for `db`: with `save`, in the keychain first and then in memory; else in memory only, until Lunport quits, after
    /// the keychain lets go of a password saved for it before, since the person chose not to keep one on disk. Either way the keychain no
    /// longer holds a password the server refused, and the mark of it goes. When the keychain cannot be written or emptied, nothing is
    /// remembered. A database that is not a PostgreSQL or MySQL server is refused.
    pub(crate) fn store(&self, keychain: &dyn Keychain, db: &SavedDatabase, password: Zeroizing<String>, save: bool) -> Result<(), String> {
        let (binding, tls) = binding_of(db).ok_or_else(|| NO_LOGIN.to_string())?;
        if save {
            let entry = EntryOut { binding: &binding, tls, password: &password };
            let text = Zeroizing::new(serde_json::to_string(&entry).map_err(|_| "The database's sign-in password could not be saved.".to_string())?);
            keychain
                .set(&login_account(&db.id), &text)
                .map_err(|error| format!("The database's sign-in password could not be saved in the keychain: {error}"))?;
        } else {
            remove_saved(keychain, &db.id)?;
        }
        self.refused.lock().unwrap().remove(&db.id);
        self.remembered.lock().unwrap().insert(db.id.clone(), Remembered { binding, tls, password, saved: save });
        Ok(())
    }

    /// Keeps `password` for `db` in memory only, until Lunport quits, and leaves the keychain as it is: for a request the person did not
    /// make themselves, which must not touch the keychain with interaction, nor take away a saved password it could not read. A database
    /// that is not a PostgreSQL or MySQL server is refused.
    pub(crate) fn remember(&self, db: &SavedDatabase, password: Zeroizing<String>) -> Result<(), String> {
        let (binding, tls) = binding_of(db).ok_or_else(|| NO_LOGIN.to_string())?;
        self.remembered.lock().unwrap().insert(db.id.clone(), Remembered { binding, tls, password, saved: false });
        Ok(())
    }

    /// Drops what is remembered; with `saved`, the keychain entry too, and the mark of a saved password the server refused.
    pub(crate) fn forget(&self, keychain: &dyn Keychain, id: &str, saved: bool) -> Result<(), String> {
        self.remembered.lock().unwrap().remove(id);
        if saved {
            self.refused.lock().unwrap().remove(id);
            remove_saved(keychain, id)?;
        }
        Ok(())
    }

    /// Whether there is a password to sign in to `db` with, as `password` would answer it: one in the keychain (`Saved`), one in memory
    /// only (`Remembered`: kept for now, or saved once and gone from the keychain or stale there since), none, or only one stored for
    /// what the record named before (`Stale`), or a saved one the server refused (`Refused`), unless an answer is kept in memory since. A
    /// keychain that cannot be read holds none here; `password` says why.
    pub(crate) fn state(&self, keychain: &dyn Keychain, db: &SavedDatabase) -> PasswordState {
        let Some(binding) = binding_of(db) else {
            return PasswordState::None;
        };
        let remembered = self.remembered.lock().unwrap().get(&db.id).map(|remembered| (remembered.fresh(&binding), remembered.saved));
        if remembered == Some((true, false)) {
            return PasswordState::Remembered;
        }
        if self.is_refused(&db.id, &binding.0) {
            return PasswordState::Refused;
        }
        let saved = saved_entry(keychain, &db.id).ok().flatten().map(|saved| saved.fresh(&binding));
        match (saved, remembered) {
            (Some(true), _) => PasswordState::Saved,
            (_, Some((true, _))) => PasswordState::Remembered,
            (Some(false), _) | (_, Some((false, _))) => PasswordState::Stale,
            (None, None) => PasswordState::None,
        }
    }
}

/// Removes the keychain's entry for the database `id`; one that is not there is removed already.
fn remove_saved(keychain: &dyn Keychain, id: &str) -> Result<(), String> {
    keychain
        .delete(&login_account(id))
        .map_err(|error| format!("The database's sign-in password could not be removed from the keychain: {error}"))
}

/// The keychain's entry for the database `id`. One that is not the JSON `store` writes is none.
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

/// The keychain's entry for the database `id`, read without interaction: (binding key, TLS mode, password).
pub(crate) fn keychain_login_noninteractive(keychain: &dyn Keychain, id: &str) -> Result<Option<(String, TlsMode, Zeroizing<String>)>, String> {
    Ok(saved_entry(&NonInteractiveKeychain(keychain), id)?.map(|entry| (entry.binding, entry.tls, entry.password)))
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
    run: impl FnOnce(&DatabaseSecrets, &SavedDatabase) -> Result<T, String> + Send + 'static,
) -> tauri::async_runtime::JoinHandle<Result<T, String>> {
    tauri::async_runtime::spawn_blocking(move || {
        let session = &app.state::<AppState>().session;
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
    main_only(&window, "Database")?;
    with_login(app, id, false, |secrets, db| Ok(secrets.state(&OsKeychain, db))).await.map_err(|e| e.to_string())?
}

/// Keeps the password the saved server is signed in to with: in the keychain with `save`, else in memory until Lunport quits.
#[tauri::command]
pub async fn databases_set_login(app: tauri::AppHandle, window: tauri::WebviewWindow, id: String, password: String, save: bool) -> Result<(), String> {
    let password = Zeroizing::new(password);
    main_only(&window, "Database")?;
    let password = checked_password(password)?;
    with_login(app, id, true, move |secrets, db| secrets.store(&OsKeychain, db, password, save)).await.map_err(|e| e.to_string())?
}

/// Lets go of the password the saved server is signed in to with: the remembered one and the saved one.
#[tauri::command]
pub async fn databases_forget_login(app: tauri::AppHandle, window: tauri::WebviewWindow, id: String) -> Result<(), String> {
    main_only(&window, "Database")?;
    with_login(app, id, true, |secrets, db| secrets.forget(&OsKeychain, &db.id, true)).await.map_err(|e| e.to_string())?
}

#[cfg(test)]
#[path = "database_secrets_tests.rs"]
mod tests;
