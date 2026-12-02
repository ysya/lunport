//! The library as the store of a database's saved password (`SavedLogins`): a `password` record that belongs to the database, which syncs
//! to the person's other devices. Until the library holds a record for the database, the keychain entry this device kept for it before
//! is answered in its place; that entry is emptied once the library holds the password as the other devices have it (`clean_up`).
use std::sync::Arc;

use zeroize::Zeroizing;

use super::database_secrets::{keychain_entry, keychain_login_noninteractive, login_account, LoginError, SavedLogin, SavedLogins, NO_LOGIN};
use crate::error::AppError;
use crate::sync::central::passwords::{self, DatabaseBinding, DatabaseLogin};
use crate::sync::databases::SavedDatabase;
use crate::sync::env::{Keychain, OsKeychain, SyncEnv};

/// What a password the library cannot keep is refused with.
const EMPTY: &str = "An empty password cannot be saved for a database in the library. Choose Ask when connecting.";
/// What a save is refused with when the library's record of the database is not the one it was made for.
const CHANGED: &str = "The database's settings changed. Check them, then save the password again.";

/// Reads what the library holds as the password of the database of an id.
type Read = Box<dyn Fn(&str) -> Result<DatabaseLogin, AppError> + Send + Sync>;
/// Saves (`Some`) or removes (`None`) the password the library holds for the database of an id.
type Change = Box<dyn Fn(&str, Option<(&DatabaseBinding, &str)>) -> Result<(), AppError> + Send + Sync>;

/// The library as the store of a database's saved password. `read` and `change` are `passwords::read_database` and
/// `passwords::change_database` behind `sync::engine::with_env`, so that a test can stand in for them.
pub(crate) struct LibraryLogins {
    read: Read,
    /// `read`, without anything that could unlock or ask.
    read_background: Read,
    change: Change,
    /// The keychain whose entry for the database is answered until the library holds a record for it, and emptied once the library holds
    /// its password.
    keychain: Arc<dyn Keychain>,
}

impl LibraryLogins {
    pub(crate) fn new(
        read: Read, read_background: Read, change: Change, keychain: Arc<dyn Keychain>,
    ) -> Self {
        Self { read, read_background, change, keychain }
    }

    /// The library of the app, opened as the app opens it, and the system keychain.
    pub(crate) fn for_app(app: &tauri::AppHandle) -> LibraryLogins {
        let (for_read, for_background, for_change) = (app.clone(), app.clone(), app.clone());
        LibraryLogins {
            read: Box::new(move |id| crate::sync::engine::with_env(&for_read, |env| passwords::read_database(env, id))?),
            read_background: Box::new(move |id| {
                crate::sync::engine::with_env(&for_background, |env| {
                    let background = crate::sync::central::credentials::Background(env.keychain);
                    let safe = SyncEnv {
                        runtime: env.runtime,
                        ssh_dir: env.ssh_dir.clone(),
                        state_path: env.state_path.clone(),
                        home: env.home.clone(),
                        keychain: &background,
                        events: env.events,
                        clock: env.clock,
                        platform: env.platform,
                    };
                    passwords::read_database(&safe, id)
                })?
            }),
            change: Box::new(move |id, value| crate::sync::engine::with_env(&for_change, |env| passwords::change_database(env, id, value))?),
            keychain: Arc::new(OsKeychain),
        }
    }

    /// `read` of the database `id`, made once more when a sync round changed the library between the read and its confirmation: the
    /// person can do nothing about that, so it is not answered as a locked library.
    fn read_again_if_superseded(read: &Read, id: &str) -> Result<DatabaseLogin, AppError> {
        match read(id) {
            Err(error) if crate::sync::runtime::is_superseded(&error) => read(id),
            answer => answer,
        }
    }

    /// What `read` answered, as a store's answer: an error is a library that cannot be opened now, such as a locked one.
    fn answer(read: Result<DatabaseLogin, AppError>) -> Result<SavedLogin, LoginError> {
        Ok(match read.map_err(|_| LoginError::Locked)? {
            DatabaseLogin::Absent => SavedLogin::None,
            DatabaseLogin::Removed => SavedLogin::Removed,
            DatabaseLogin::Conflict => SavedLogin::Conflict,
            DatabaseLogin::Saved { binding, nonce, value, settled } => SavedLogin::Password { binding: binding.key(), tls: binding.tls, password: value, token: nonce, settled },
        })
    }

    /// `answer`, with the keychain's entry for the database `id` in place of a library that holds no record for it (`SavedLogin::None`):
    /// a password with an empty token, not settled, so that it is not cleaned up. `copy` reads the entry.
    fn or_copy(
        answer: Result<SavedLogin, LoginError>,
        copy: impl FnOnce() -> Result<Option<(String, crate::sync::databases::TlsMode, Zeroizing<String>)>, LoginError>,
    ) -> Result<SavedLogin, LoginError> {
        match answer? {
            SavedLogin::None => Ok(match copy()? {
                Some((binding, tls, password)) => SavedLogin::Password { binding, tls, password, token: String::new(), settled: false },
                None => SavedLogin::None,
            }),
            held => Ok(held),
        }
    }
}

impl SavedLogins for LibraryLogins {
    fn get(&self, db: &SavedDatabase) -> Result<SavedLogin, LoginError> {
        Self::or_copy(Self::answer(Self::read_again_if_superseded(&self.read, &db.id)), || keychain_entry(self.keychain.as_ref(), &db.id).map_err(LoginError::Unreadable))
    }

    /// `get`, without interaction: a keychain copy that cannot be read so is none, so that a request is not failed or asked for by it.
    fn get_noninteractive(&self, db: &SavedDatabase) -> Result<SavedLogin, LoginError> {
        Self::or_copy(Self::answer(Self::read_again_if_superseded(&self.read_background, &db.id)), || Ok(keychain_login_noninteractive(self.keychain.as_ref(), &db.id).ok().flatten()))
    }

    fn set(&self, db: &SavedDatabase, password: &str) -> Result<(), String> {
        let binding = DatabaseBinding::of(db).ok_or_else(|| NO_LOGIN.to_string())?;
        if password.is_empty() {
            return Err(EMPTY.to_string());
        }
        (self.change)(&db.id, Some((&binding, password))).map_err(|error| {
            if crate::sync::runtime::is_superseded(&error) {
                CHANGED.to_string()
            } else {
                format!("The database's sign-in password could not be saved in the library: {error}")
            }
        })
    }

    fn remove(&self, id: &str) -> Result<(), String> {
        (self.change)(id, None).map_err(|error| format!("The database's sign-in password could not be removed from the library: {error}"))
    }

    fn syncs(&self) -> bool {
        true
    }

    /// Empties the keychain entry this device kept for the database `id`, when it holds something, without interaction. One that is not
    /// the JSON `KeychainLogins` writes reads as none already. A failure is left for the next run.
    fn clean_up(&self, id: &str) {
        let account = login_account(id);
        let held = self.keychain.get_noninteractive(&account).ok().flatten().map(Zeroizing::new);
        if held.is_some_and(|text| !text.is_empty()) {
            let _ = self.keychain.set_noninteractive(&account, "");
        }
    }
}

/// What a library that could not be read answers when a store was asked for.
const UNREAD: &str = "The library could not be read. Try again.";

/// The store of a database while the library could not be read at all: it is locked to every read and keeps nothing, and it syncs, so
/// that an answer to the password question is never written through it nor takes away a keychain copy.
pub(crate) struct UnreadLibrary;

impl SavedLogins for UnreadLibrary {
    fn get(&self, _: &SavedDatabase) -> Result<SavedLogin, LoginError> {
        Err(LoginError::Locked)
    }

    fn get_noninteractive(&self, _: &SavedDatabase) -> Result<SavedLogin, LoginError> {
        Err(LoginError::Locked)
    }

    fn set(&self, _: &SavedDatabase, _: &str) -> Result<(), String> {
        Err(UNREAD.to_string())
    }

    fn remove(&self, _: &str) -> Result<(), String> {
        Err(UNREAD.to_string())
    }

    fn syncs(&self) -> bool {
        true
    }
}

#[cfg(test)]
#[path = "database_library_logins_tests.rs"]
mod tests;
