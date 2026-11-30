//! The library as the store of a database's saved password (`SavedLogins`): a `password` record that belongs to the database, which syncs
//! to the person's other devices. The keychain entry this device kept for the database before is emptied once the library holds the
//! password as the other devices have it (`clean_up`).
use std::sync::Arc;

use zeroize::Zeroizing;

use super::database_secrets::{login_account, LoginError, SavedLogin, SavedLogins, NO_LOGIN};
use crate::error::AppError;
use crate::sync::central::passwords::{self, DatabaseBinding, DatabaseLogin};
use crate::sync::databases::SavedDatabase;
use crate::sync::env::{Keychain, OsKeychain, SyncEnv};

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
    /// The keychain whose entry for the database is emptied once the library holds its password.
    keychain: Arc<dyn Keychain>,
}

impl LibraryLogins {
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

    /// What `read` answered, as a store's answer: an error is a library that cannot be opened now, such as a locked one.
    fn answer(read: Result<DatabaseLogin, AppError>) -> Result<SavedLogin, LoginError> {
        Ok(match read.map_err(|_| LoginError::Locked)? {
            DatabaseLogin::Absent => SavedLogin::None,
            DatabaseLogin::Removed => SavedLogin::Removed,
            DatabaseLogin::Conflict => SavedLogin::Conflict,
            DatabaseLogin::Saved { binding, nonce, value, settled } => SavedLogin::Password { binding: binding.key(), tls: binding.tls, password: value, token: nonce, settled },
        })
    }
}

impl SavedLogins for LibraryLogins {
    fn get(&self, db: &SavedDatabase) -> Result<SavedLogin, LoginError> {
        Self::answer((self.read)(&db.id))
    }

    fn get_noninteractive(&self, db: &SavedDatabase) -> Result<SavedLogin, LoginError> {
        Self::answer((self.read_background)(&db.id))
    }

    fn set(&self, db: &SavedDatabase, password: &str) -> Result<(), String> {
        let binding = DatabaseBinding::of(db).ok_or_else(|| NO_LOGIN.to_string())?;
        (self.change)(&db.id, Some((&binding, password))).map_err(|error| format!("The database's sign-in password could not be saved in the library: {error}"))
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

#[cfg(test)]
#[path = "database_library_logins_tests.rs"]
mod tests;
