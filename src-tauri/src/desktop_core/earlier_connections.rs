//! The PostgreSQL connections an earlier build kept on this device, imported once the native desktop owns the library.
//! The import itself, when it runs and what it leaves for a later run are the session's (`legacy_postgres_profiles`); this
//! module gives it the native owner's library, edit lock and password stores.
use super::DesktopCore;
use crate::error::AppError;
use crate::session::database_secrets::PasswordState;
use crate::session::legacy_postgres_profiles::{self as legacy, Imported, Password, Start};
use crate::sync::{
    databases::{self, SavedDatabase},
    env::{Keychain, NonInteractiveKeychain},
    record_commands, record_runtime, transports,
};
use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use zeroize::Zeroizing;

pub use legacy::EarlierConnectionsStatus;

/// Whether the owner started without a window, so that nothing may ask the person yet.
static HIDDEN: AtomicBool = AtomicBool::new(false);

/// What the database list says while connections of an earlier version wait to be imported; nothing when none waits.
pub fn earlier_connections_notice(status: EarlierConnectionsStatus) -> Option<&'static str> {
    match status {
        EarlierConnectionsStatus::None => None,
        EarlierConnectionsStatus::WaitingForSync => Some(
            "PostgreSQL connections saved in an earlier version of Lunport are imported once this device has synced.",
        ),
        EarlierConnectionsStatus::Left => Some(
            "Some PostgreSQL connections saved in an earlier version of Lunport could not be imported. Lunport tries again the next time it starts.",
        ),
    }
}

/// The earlier build's folder in the app's data folder `root`.
pub(super) fn folder(root: &Path) -> PathBuf {
    legacy::folder(root)
}

/// Starts the import for `owner` over the folder `dir`. A hidden start reads and stores no password until a window is shown.
pub(super) fn start(owner: &Arc<DesktopCore>, dir: PathBuf, hidden: bool) {
    HIDDEN.store(hidden, Ordering::SeqCst);
    let (library, importing) = (Arc::downgrade(owner), Arc::downgrade(owner));
    legacy::start_owned(
        dir,
        move || {
            let owner = library.upgrade().ok_or("The library closed.")?;
            owner
                .with_env(record_runtime::snapshot)
                .map(|(state, _)| state)
                .map_err(|e| e.to_string())
        },
        move |dir| match importing.upgrade() {
            Some(owner) => import(&owner, dir),
            // A library that closed imports nothing; what the file holds waits for the next start.
            None => Imported { saved: 0, left: 1 },
        },
    );
}

/// A window is shown: a profile whose password waited for the person may be imported now.
pub(super) fn shown() {
    if HIDDEN.swap(false, Ordering::SeqCst) {
        legacy::window_shown();
    }
}

/// One run of the import against the folder `dir`, saving through `owner`.
fn import(owner: &Arc<DesktopCore>, dir: &Path) -> Imported {
    let noninteractive = NonInteractiveKeychain(owner.credentials.as_ref());
    let (keychain, start): (&dyn Keychain, Start) = if HIDDEN.load(Ordering::SeqCst) {
        (&noninteractive, Start::Hidden)
    } else {
        (owner.credentials.as_ref(), Start::Normal)
    };
    legacy::import(
        dir,
        keychain,
        start,
        &|database| save(owner, database),
        &|database, password| store(owner, database, password),
    )
}

/// Saves `database` under a new id, unless the library already holds its record.
fn save(owner: &Arc<DesktopCore>, mut database: SavedDatabase) -> Result<SavedDatabase, String> {
    database.id =
        record_commands::new_host_id().map_err(|_| "Could not create a database identity.")?;
    let id = database.id.clone();
    let stored = RefCell::new(None);
    owner.sql().ports.edit(&id, || {
        owner
            .with_edit_env(|env| {
                record_commands::edit_records(env, |state, now| {
                    let (next, saved) = legacy::find_or_set(state, database.clone(), now)
                        .map_err(|e| AppError::Other(transports::refusal(e)))?;
                    *stored.borrow_mut() = Some(saved);
                    Ok(next)
                })
            })
            .map(drop)
            .map_err(|e| e.to_string())
    })?;
    stored
        .into_inner()
        .ok_or_else(|| "The saved database could not be read back.".into())
}

/// Stores the imported password unless the record has one of its own, which the person saved and is never replaced. A store
/// that cannot be read is not taken as an empty one: the profile waits for a later run.
fn store(
    owner: &Arc<DesktopCore>,
    database: &SavedDatabase,
    password: Zeroizing<String>,
) -> Result<Password, String> {
    let sql = owner.sql();
    let _editing = sql.ports.editing();
    let state = (sql.library)()?;
    let db = databases::view(&state)
        .into_iter()
        .map(|row| row.database)
        .find(|db| db.id == database.id)
        .ok_or("The saved database no longer exists.")?;
    let logins = (sql.logins)(&db);
    logins.get(&db).map_err(|e| e.to_string())?;
    match sql.secrets.state(logins.as_ref(), &db) {
        PasswordState::None => sql
            .secrets
            .store(logins.as_ref(), &db, password, true)
            .map(|()| Password::Stored),
        PasswordState::Locked => Err("The library is locked.".into()),
        PasswordState::Saved
        | PasswordState::Remembered
        | PasswordState::Stale
        | PasswordState::Refused
        | PasswordState::Conflict => Ok(Password::KeptOwn),
    }
}

impl DesktopCore {
    /// What became of the earlier build's connections in this run of the app.
    pub fn earlier_connections(&self) -> EarlierConnectionsStatus {
        legacy::status()
    }
}

#[cfg(test)]
#[path = "earlier_connections_tests.rs"]
mod tests;
