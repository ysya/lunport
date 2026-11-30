//! Where a server's sign-in password is kept on this device, and when a kept one no longer belongs to the server the record names.

use super::*;
use crate::session::database_ports::{password_account, DatabasePorts};
use crate::session::databases::delete_database;
use crate::sync::databases::{
    tests::{database, mysql, postgres, saved_on_this_device, state, ROUTE_HOST},
    DatabaseNetwork, ServerTarget, TlsMode,
};
use crate::sync::testkit::MemKeychain;
use std::sync::atomic::Ordering;
use std::time::Duration;

const ORDERS: &str = "00000000000000a1";
const ANALYTICS: &str = "00000000000000a2";
const PASSWORD: &str = "s3cr3t-Pw";

fn secret(text: &str) -> Zeroizing<String> {
    Zeroizing::new(text.to_string())
}

/// What `password` answers, as plain text.
fn answered(secrets: &DatabaseSecrets, keychain: &MemKeychain, db: &SavedDatabase) -> Option<String> {
    secrets.password(&KeychainLogins(keychain), db).unwrap().map(|password| password.to_string())
}

/// `postgres(ORDERS)` with its server changed by `change`.
fn server_changed(change: impl FnOnce(&mut ServerTarget)) -> SavedDatabase {
    let mut db = postgres(ORDERS);
    change(db.server.as_mut().unwrap());
    db
}

#[test]
fn saved_password_is_returned() {
    let (secrets, keychain) = (DatabaseSecrets::new(), MemKeychain::default());
    let db = postgres(ORDERS);
    secrets.store(&KeychainLogins(&keychain), &db, secret(PASSWORD), true).unwrap();
    let entry: serde_json::Value = serde_json::from_str(&keychain.entry(&login_account(ORDERS)).unwrap()).unwrap();
    assert_eq!(
        entry,
        serde_json::json!({"binding": r#"["postgres","db.example.com",5432,"app",null,null]"#, "tls": "verify_full", "password": PASSWORD}),
        "the keychain holds what the password was stored for"
    );
    assert_eq!(answered(&secrets, &keychain, &db).as_deref(), Some(PASSWORD));
    assert_eq!(secrets.state(&KeychainLogins(&keychain), &db), PasswordState::Saved);
    // Once Lunport quits, the keychain still has it.
    let restarted = DatabaseSecrets::new();
    assert_eq!(answered(&restarted, &keychain, &db).as_deref(), Some(PASSWORD));
    assert_eq!(restarted.state(&KeychainLogins(&keychain), &db), PasswordState::Saved);
    // Another database has none of its own.
    let other = postgres(ANALYTICS);
    assert_eq!(answered(&secrets, &keychain, &other), None);
    assert_eq!(secrets.state(&KeychainLogins(&keychain), &other), PasswordState::None);
    // Removed from the keychain outside Lunport, it is still remembered until Lunport quits.
    keychain.delete(&login_account(ORDERS)).unwrap();
    assert_eq!(answered(&secrets, &keychain, &db).as_deref(), Some(PASSWORD));
    assert_eq!(secrets.state(&KeychainLogins(&keychain), &db), PasswordState::Remembered);
    assert_eq!(restarted.state(&KeychainLogins(&keychain), &db), PasswordState::None);
}

#[test]
fn remembered_password_wins_and_is_not_written() {
    let (secrets, keychain) = (DatabaseSecrets::new(), MemKeychain::default());
    let db = mysql(ORDERS);
    secrets.store(&KeychainLogins(&keychain), &db, secret(PASSWORD), false).unwrap();
    assert_eq!(keychain.entry(&login_account(ORDERS)), None, "a password not saved stays out of the keychain");
    assert_eq!(answered(&secrets, &keychain, &db).as_deref(), Some(PASSWORD));
    assert_eq!(secrets.state(&KeychainLogins(&keychain), &db), PasswordState::Remembered);
    assert_eq!(answered(&DatabaseSecrets::new(), &keychain, &db), None, "it is gone once Lunport quits");
    // A fresh remembered one wins over a stale saved one, such as one another Lunport process left for what the record named before.
    let moved = server_changed(|server| server.port = 6432);
    secrets.store(&KeychainLogins(&keychain), &moved, secret("moved"), false).unwrap();
    let stale = serde_json::json!({"binding": r#"["mysql","db.example.com",5432,"app",null,null]"#, "tls": "verify_full", "password": "older"});
    keychain.set(&login_account(ORDERS), &stale.to_string()).unwrap();
    assert_eq!(answered(&secrets, &keychain, &moved).as_deref(), Some("moved"));
    assert_eq!(secrets.state(&KeychainLogins(&keychain), &moved), PasswordState::Remembered);
}

/// Stores a password for `postgres(ORDERS)`, saved and remembered, and checks that once the record reads `changed` neither is handed
/// out and the state is `Stale`.
fn goes_stale(changed: SavedDatabase) {
    goes_stale_from(postgres(ORDERS), changed);
}

/// Stores a password for `stored`, saved and remembered, and checks that once the record reads `changed` neither is handed out and the
/// state is `Stale`.
fn goes_stale_from(stored: SavedDatabase, changed: SavedDatabase) {
    for save in [true, false] {
        let (secrets, keychain) = (DatabaseSecrets::new(), MemKeychain::default());
        secrets.store(&KeychainLogins(&keychain), &stored, secret(PASSWORD), save).unwrap();
        assert_eq!(answered(&secrets, &keychain, &stored).as_deref(), Some(PASSWORD), "it is handed out for what it was stored for");
        assert_eq!(answered(&secrets, &keychain, &changed), None, "a password for another server is not handed out (saved: {save})");
        assert_eq!(secrets.state(&KeychainLogins(&keychain), &changed), PasswordState::Stale, "saved: {save}");
        if save {
            let restarted = DatabaseSecrets::new();
            assert_eq!(answered(&restarted, &keychain, &changed), None, "nor after a restart");
            assert_eq!(restarted.state(&KeychainLogins(&keychain), &changed), PasswordState::Stale);
        }
    }
}

#[test]
fn choosing_not_to_save_removes_the_saved_password() {
    let (secrets, keychain) = (DatabaseSecrets::new(), MemKeychain::default());
    let db = postgres(ORDERS);
    secrets.store(&KeychainLogins(&keychain), &db, secret("saved-one"), true).unwrap();
    secrets.store(&KeychainLogins(&keychain), &db, secret("for-now"), false).unwrap();
    assert_eq!(keychain.entry(&login_account(ORDERS)), None, "the keychain keeps nothing once the person chose not to save");
    assert_eq!(answered(&secrets, &keychain, &db).as_deref(), Some("for-now"));
    assert_eq!(secrets.state(&KeychainLogins(&keychain), &db), PasswordState::Remembered);
    let restarted = DatabaseSecrets::new();
    assert_eq!(answered(&restarted, &keychain, &db), None, "no older password comes back after a restart");
    assert_eq!(restarted.state(&KeychainLogins(&keychain), &db), PasswordState::None);
    // A keychain that will not let go of the saved one fails the store, and nothing is remembered.
    let other = postgres(ANALYTICS);
    secrets.store(&KeychainLogins(&keychain), &other, secret("saved-one"), true).unwrap();
    secrets.forget(&KeychainLogins(&keychain), ANALYTICS, false).unwrap();
    keychain.fail_deletes.store(true, Ordering::SeqCst);
    let error = secrets.store(&KeychainLogins(&keychain), &other, secret("for-now"), false).unwrap_err();
    assert_eq!(error, "The database's sign-in password could not be removed from the keychain: keychain error: denied");
    keychain.fail_deletes.store(false, Ordering::SeqCst);
    assert_eq!(answered(&secrets, &keychain, &other).as_deref(), Some("saved-one"), "the saved one is still the one answered");
    assert_eq!(secrets.state(&KeychainLogins(&keychain), &other), PasswordState::Saved);
}

#[test]
fn changed_host_makes_it_stale() {
    goes_stale(server_changed(|server| server.host = "web-1".into()));
    goes_stale(server_changed(|server| server.port = 6432));
    goes_stale(mysql(ORDERS));
}

#[test]
fn changed_user_makes_it_stale() {
    goes_stale(server_changed(|server| server.user = "readonly".into()));
}

#[test]
fn changed_route_makes_it_stale() {
    goes_stale(SavedDatabase { network: DatabaseNetwork::Private, via_host: Some(ROUTE_HOST.into()), ..postgres(ORDERS) });
}

#[test]
fn lower_tls_makes_it_stale() {
    for tls in [TlsMode::VerifyCa, TlsMode::Require, TlsMode::Prefer, TlsMode::Disable] {
        goes_stale(server_changed(|server| server.tls = tls));
    }
}

#[test]
fn higher_tls_keeps_it() {
    let (secrets, keychain) = (DatabaseSecrets::new(), MemKeychain::default());
    let required = server_changed(|server| server.tls = TlsMode::Require);
    secrets.store(&KeychainLogins(&keychain), &required, secret(PASSWORD), true).unwrap();
    for tls in [TlsMode::VerifyCa, TlsMode::VerifyFull] {
        let stricter = server_changed(|server| server.tls = tls);
        assert_eq!(answered(&secrets, &keychain, &stricter).as_deref(), Some(PASSWORD));
        assert_eq!(answered(&DatabaseSecrets::new(), &keychain, &stricter).as_deref(), Some(PASSWORD));
        assert_eq!(DatabaseSecrets::new().state(&KeychainLogins(&keychain), &stricter), PasswordState::Saved);
    }
}

#[test]
fn forget_removes_both() {
    let (secrets, keychain) = (DatabaseSecrets::new(), MemKeychain::default());
    let db = postgres(ORDERS);
    secrets.store(&KeychainLogins(&keychain), &db, secret("saved-one"), true).unwrap();
    // Forgetting what is remembered keeps the saved one.
    secrets.forget(&KeychainLogins(&keychain), ORDERS, false).unwrap();
    assert_eq!(answered(&secrets, &keychain, &db).as_deref(), Some("saved-one"));
    assert_eq!(secrets.state(&KeychainLogins(&keychain), &db), PasswordState::Saved);
    // Forgetting with the saved one removes both.
    secrets.store(&KeychainLogins(&keychain), &db, secret("saved-one"), true).unwrap();
    secrets.forget(&KeychainLogins(&keychain), ORDERS, true).unwrap();
    assert_eq!(keychain.entry(&login_account(ORDERS)), None);
    assert_eq!(answered(&secrets, &keychain, &db), None);
    assert_eq!(secrets.state(&KeychainLogins(&keychain), &db), PasswordState::None);
    secrets.forget(&KeychainLogins(&keychain), ORDERS, true).unwrap();
    // A keychain that refuses is reported, and the password stays remembered, so that the only working one is not lost.
    secrets.store(&KeychainLogins(&keychain), &db, secret(PASSWORD), true).unwrap();
    keychain.fail_deletes.store(true, Ordering::SeqCst);
    let error = secrets.forget(&KeychainLogins(&keychain), ORDERS, true).unwrap_err();
    assert!(!error.contains(PASSWORD));
    keychain.fail_deletes.store(false, Ordering::SeqCst);
    keychain.fail_reads.store(true, Ordering::SeqCst);
    assert_eq!(secrets.state(&KeychainLogins(&keychain), &db), PasswordState::Remembered, "the remembered password is kept");
    // Once the keychain lets go, both go.
    keychain.fail_reads.store(false, Ordering::SeqCst);
    secrets.forget(&KeychainLogins(&keychain), ORDERS, true).unwrap();
    keychain.fail_reads.store(true, Ordering::SeqCst);
    assert_eq!(secrets.state(&KeychainLogins(&keychain), &db), PasswordState::None, "nothing is remembered any more");
}

#[test]
fn a_store_that_refuses_to_forget_keeps_the_refused_mark() {
    let (secrets, keychain) = (DatabaseSecrets::new(), MemKeychain::default());
    let db = postgres(ORDERS);
    secrets.store(&KeychainLogins(&keychain), &db, secret(PASSWORD), true).unwrap();
    secrets.forget(&KeychainLogins(&keychain), ORDERS, false).unwrap();
    secrets.refuse(&db, "");
    assert_eq!(secrets.state(&KeychainLogins(&keychain), &db), PasswordState::Refused);
    keychain.fail_deletes.store(true, Ordering::SeqCst);
    assert!(secrets.forget(&KeychainLogins(&keychain), ORDERS, true).is_err());
    assert_eq!(secrets.state(&KeychainLogins(&keychain), &db), PasswordState::Refused, "the refused password is not handed out again");
    // Forgetting only what is remembered leaves the mark too.
    keychain.fail_deletes.store(false, Ordering::SeqCst);
    secrets.forget(&KeychainLogins(&keychain), ORDERS, false).unwrap();
    assert_eq!(secrets.state(&KeychainLogins(&keychain), &db), PasswordState::Refused);
}

#[test]
fn cloud_sql_has_no_login() {
    let (secrets, keychain) = (DatabaseSecrets::new(), MemKeychain::default());
    for db in [database(ORDERS), crate::sync::databases::tests::sqlite(ORDERS)] {
        assert!(secrets.store(&KeychainLogins(&keychain), &db, secret(PASSWORD), true).is_err());
        assert!(secrets.store(&KeychainLogins(&keychain), &db, secret(PASSWORD), false).is_err());
        assert_eq!(keychain.entry(&login_account(ORDERS)), None);
        assert_eq!(secrets.password(&KeychainLogins(&keychain), &db).unwrap().map(|password| password.to_string()), None);
        assert_eq!(secrets.state(&KeychainLogins(&keychain), &db), PasswordState::None);
    }
    // A server's password is not handed out for a Cloud SQL record saved under the same id.
    secrets.store(&KeychainLogins(&keychain), &postgres(ORDERS), secret(PASSWORD), true).unwrap();
    assert_eq!(answered(&secrets, &keychain, &database(ORDERS)), None);
    assert_eq!(secrets.state(&KeychainLogins(&keychain), &database(ORDERS)), PasswordState::None);
}

#[test]
fn an_unreadable_entry_is_no_password() {
    let (secrets, keychain) = (DatabaseSecrets::new(), MemKeychain::default());
    let db = postgres(ORDERS);
    for text in ["not json", r#"{"binding":"[\"postgres\",\"db.example.com\",5432,\"app\",null,null]","tls":"verify_full"}"#, PASSWORD] {
        keychain.set(&login_account(ORDERS), text).unwrap();
        assert_eq!(answered(&secrets, &keychain, &db), None);
        assert_eq!(secrets.state(&KeychainLogins(&keychain), &db), PasswordState::None);
    }
    keychain.fail_reads.store(true, Ordering::SeqCst);
    let error = secrets.password(&KeychainLogins(&keychain), &db).unwrap_err().to_string();
    assert!(error.starts_with("The database's sign-in password could not be read from the keychain"), "{error}");
}

#[test]
fn delete_forgets_the_login() {
    let (ports, secrets, keychain) = (DatabasePorts::default(), DatabaseSecrets::new(), MemKeychain::default());
    let db = postgres(ORDERS);
    let other = postgres(ANALYTICS);
    secrets.store(&KeychainLogins(&keychain), &db, secret("saved-one"), true).unwrap();
    secrets.store(&KeychainLogins(&keychain), &other, secret(PASSWORD), true).unwrap();
    // A delete that is refused keeps it.
    assert!(delete_database(&ports, &keychain, &secrets, ORDERS, || Err("refused".into())).is_err());
    assert!(keychain.entry(&login_account(ORDERS)).is_some());
    assert_eq!(answered(&secrets, &keychain, &db).as_deref(), Some("saved-one"));
    delete_database(&ports, &keychain, &secrets, ORDERS, || Ok(())).unwrap();
    assert_eq!(keychain.entry(&login_account(ORDERS)), None);
    assert_eq!(answered(&secrets, &keychain, &db), None);
    assert_eq!(answered(&secrets, &keychain, &other).as_deref(), Some(PASSWORD), "another database keeps its own");
    // A keychain that will not let go of the sign-in password is reported once the record is gone, without the password; memory forgets
    // it all the same, and the port password goes.
    secrets.store(&KeychainLogins(&keychain), &db, secret(PASSWORD), true).unwrap();
    keychain.set(&password_account(ORDERS), "port-password").unwrap();
    let error = delete_database(&ports, &RefusesLoginDeletes(&keychain), &secrets, ORDERS, || Ok(())).unwrap_err();
    assert_eq!(error, "The database was deleted. The database's sign-in password could not be removed from the keychain: keychain error: denied");
    assert!(!error.contains(PASSWORD), "{error}");
    assert_eq!(keychain.entry(&password_account(ORDERS)), None, "the port password went");
    assert!(keychain.entry(&login_account(ORDERS)).is_some(), "the keychain kept the sign-in password it refused to remove");
    keychain.fail_reads.store(true, Ordering::SeqCst);
    assert_eq!(secrets.state(&KeychainLogins(&keychain), &db), PasswordState::None, "memory forgot it");
}

/// `MemKeychain` refusing to delete any sign-in password, and deleting everything else.
struct RefusesLoginDeletes<'a>(&'a MemKeychain);

impl Keychain for RefusesLoginDeletes<'_> {
    fn get(&self, account: &str) -> Result<Option<String>, crate::error::AppError> {
        self.0.get(account)
    }
    fn set(&self, account: &str, secret: &str) -> Result<(), crate::error::AppError> {
        self.0.set(account, secret)
    }
    fn delete(&self, account: &str) -> Result<(), crate::error::AppError> {
        if account.starts_with("database-login:") {
            return Err(crate::error::AppError::Other("keychain error: denied".to_string()));
        }
        self.0.delete(account)
    }
}

#[test]
fn two_servers_never_share_a_binding() {
    let first = server_changed(|server| {
        (server.host, server.port, server.user) = ("h".into(), 1, "u|2|x".into());
    });
    let second = server_changed(|server| {
        (server.host, server.port, server.user) = ("h|1|u".into(), 2, "x".into());
    });
    assert_ne!(binding_of(&first), binding_of(&second));
    goes_stale_from(first, second);
}

/// A synthetic certificate block: only its text is compared.
const CA_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUQ2FTeW50aGV0aWM=\n-----END CERTIFICATE-----\n";
const OTHER_CA_PEM: &str = "-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUT3RoZXJDQQ==\n-----END CERTIFICATE-----\n";

fn with_ca(pem: Option<&str>) -> SavedDatabase {
    server_changed(|server| server.ca_pem = pem.map(str::to_owned))
}

#[test]
fn changed_ca_makes_it_stale() {
    goes_stale_from(with_ca(Some(CA_PEM)), with_ca(Some(OTHER_CA_PEM)));
    // The same CA keeps it.
    let (secrets, keychain) = (DatabaseSecrets::new(), MemKeychain::default());
    secrets.store(&KeychainLogins(&keychain), &with_ca(Some(CA_PEM)), secret(PASSWORD), true).unwrap();
    assert_eq!(answered(&DatabaseSecrets::new(), &keychain, &with_ca(Some(CA_PEM))).as_deref(), Some(PASSWORD));
    let entry: serde_json::Value = serde_json::from_str(&keychain.entry(&login_account(ORDERS)).unwrap()).unwrap();
    assert!(!entry["binding"].as_str().unwrap().contains("BEGIN CERTIFICATE"), "the binding holds the CA's digest, not its text");
}

#[test]
fn added_ca_makes_it_stale() {
    goes_stale_from(with_ca(None), with_ca(Some(CA_PEM)));
}

#[test]
fn removed_ca_makes_it_stale() {
    goes_stale_from(with_ca(Some(CA_PEM)), with_ca(None));
}

#[test]
fn setting_and_forgetting_a_login_wait_for_a_start_or_an_edit() {
    // A delete holds the edit lock from removing the record to letting go of its passwords: a password kept in between would outlive it.
    let (ports, secrets, keychain) = (DatabasePorts::default(), DatabaseSecrets::new(), MemKeychain::default());
    let library = || Ok(saved_on_this_device(&state(), &postgres(ORDERS)));
    for forget in [false, true] {
        let before = keychain.entry(&login_account(ORDERS));
        let editing = ports.editing();
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(|| {
                done.send(under_edit_lock(&ports, &secrets, ORDERS, library, |secrets, db| {
                    if forget {
                        secrets.forget(&KeychainLogins(&keychain), &db.id, true)
                    } else {
                        secrets.store(&KeychainLogins(&keychain), db, secret(PASSWORD), true)
                    }
                }))
                .unwrap()
            });
            assert!(finished.recv_timeout(Duration::from_millis(200)).is_err(), "it waits while an edit holds the lock (forgetting: {forget})");
            assert_eq!(keychain.entry(&login_account(ORDERS)), before, "and changes nothing meanwhile");
            drop(editing);
            finished.recv_timeout(Duration::from_secs(10)).expect("it goes on once the lock is free").unwrap();
            assert_eq!(keychain.entry(&login_account(ORDERS)).is_some(), !forget);
        });
    }
    // A database that is gone is refused with the sentence the other commands use.
    let gone = under_edit_lock(&ports, &secrets, ANALYTICS, library, |secrets, db| secrets.store(&KeychainLogins(&keychain), db, secret(PASSWORD), true));
    assert_eq!(gone, Err("The saved database no longer exists.".to_string()));
}

#[test]
fn a_login_password_is_checked_before_it_is_kept() {
    assert_eq!(checked_password(secret(PASSWORD)).map(|password| password.to_string()), Ok(PASSWORD.to_string()));
    assert!(checked_password(secret(&"a".repeat(1024))).is_ok());
    assert!(checked_password(secret(&"é".repeat(513))).is_err(), "the limit counts bytes");
    for refused in ["a".repeat(1025), "line\nbreak".to_string(), "tab\there".to_string(), "nul\0".to_string()] {
        let error = checked_password(secret(&refused)).unwrap_err();
        assert!(!error.contains(&refused), "the sentence never echoes the password");
    }
}

/// A keychain read in the background: the saved entries of `inner` without interaction, an interactive read never; `locked` answers that
/// it would have to ask first, as a locked keychain does.
struct Background {
    inner: MemKeychain,
    locked: bool,
}

impl Keychain for Background {
    fn get(&self, _: &str) -> Result<Option<String>, crate::error::AppError> {
        panic!("an interactive read of the keychain");
    }
    fn get_noninteractive(&self, account: &str) -> Result<Option<String>, crate::error::AppError> {
        if self.locked {
            return Err(crate::error::AppError::Other("needs interaction: the keychain is locked".into()));
        }
        self.inner.get_noninteractive(account)
    }
    fn set(&self, account: &str, secret: &str) -> Result<(), crate::error::AppError> {
        self.inner.set(account, secret)
    }
    fn delete(&self, account: &str) -> Result<(), crate::error::AppError> {
        self.inner.delete(account)
    }
}

#[test]
fn a_background_read_never_reads_the_keychain_interactively() {
    let db = postgres(ORDERS);
    let keychain = Background { inner: MemKeychain::default(), locked: false };
    DatabaseSecrets::new().store(&KeychainLogins(&keychain.inner), &db, secret(PASSWORD), true).unwrap();
    let read = |keychain: &Background| DatabaseSecrets::new().password_noninteractive(&KeychainLogins(keychain), &db).map(|password| password.map(|password| password.to_string())).map_err(|error| error.to_string());
    assert_eq!(read(&keychain), Ok(Some(PASSWORD.to_string())), "the saved password, read without interaction");
    let locked = Background { locked: true, ..keychain };
    let error = read(&locked).unwrap_err();
    assert!(error.starts_with("The database's sign-in password could not be read from the keychain"), "{error}");
    // What is remembered in memory needs no keychain at all.
    let secrets = DatabaseSecrets::new();
    secrets.store(&KeychainLogins(&locked.inner), &db, secret(PASSWORD), false).unwrap();
    assert_eq!(secrets.password_noninteractive(&KeychainLogins(&locked), &db).unwrap().as_deref().map(String::as_str), Some(PASSWORD));
}

#[test]
fn a_refused_saved_password_is_not_handed_out_again() {
    let (secrets, keychain) = (DatabaseSecrets::new(), MemKeychain::default());
    let db = postgres(ORDERS);
    secrets.store(&KeychainLogins(&keychain), &db, secret(PASSWORD), true).unwrap();
    let login = secrets.login(&KeychainLogins(&keychain), &db).unwrap().unwrap();
    assert!(login.saved, "a password stored with save is the saved one, from memory as from the keychain");
    secrets.refuse(&db, &login.token);
    assert_eq!(answered(&secrets, &keychain, &db), None, "the refused password is not handed out");
    assert_eq!(secrets.password_noninteractive(&KeychainLogins(&keychain), &db).unwrap().map(|password| password.to_string()), None);
    assert_eq!(secrets.state(&KeychainLogins(&keychain), &db), PasswordState::Refused);
    assert!(keychain.entry(&login_account(ORDERS)).is_some(), "the keychain entry stays as it was");
    // An answer kept in memory only is handed out while the mark stands, and is not the saved one.
    secrets.remember(&db, secret("typed")).unwrap();
    let login = secrets.login(&KeychainLogins(&keychain), &db).unwrap().unwrap();
    assert_eq!((login.password.as_str(), login.saved), ("typed", false));
    assert_eq!(secrets.state(&KeychainLogins(&keychain), &db), PasswordState::Remembered);
    secrets.forget(&KeychainLogins(&keychain), ORDERS, false).unwrap();
    assert_eq!(secrets.state(&KeychainLogins(&keychain), &db), PasswordState::Refused, "forgetting memory only keeps the mark");
    // The mark belongs to the settings it was refused for: once they change, the stored password is stale as before.
    let moved = server_changed(|server| server.port = 6432);
    assert_eq!(secrets.state(&KeychainLogins(&keychain), &moved), PasswordState::Stale);
    // It lives in memory only: after a restart the saved password is tried once more.
    assert_eq!(answered(&DatabaseSecrets::new(), &keychain, &db).as_deref(), Some(PASSWORD));
}

#[test]
fn a_new_saved_password_or_forgetting_it_clears_the_mark() {
    let (secrets, keychain) = (DatabaseSecrets::new(), MemKeychain::default());
    let db = postgres(ORDERS);
    secrets.store(&KeychainLogins(&keychain), &db, secret(PASSWORD), true).unwrap();
    secrets.refuse(&db, "");
    secrets.store(&KeychainLogins(&keychain), &db, secret("the new one"), true).unwrap();
    assert_eq!(answered(&secrets, &keychain, &db).as_deref(), Some("the new one"));
    assert_eq!(answered(&DatabaseSecrets::new(), &keychain, &db).as_deref(), Some("the new one"));
    assert_eq!(secrets.state(&KeychainLogins(&keychain), &db), PasswordState::Saved);
    // Forgetting the saved one clears it too.
    secrets.refuse(&db, "");
    secrets.forget(&KeychainLogins(&keychain), ORDERS, true).unwrap();
    assert_eq!(secrets.state(&KeychainLogins(&keychain), &db), PasswordState::None);
    secrets.store(&KeychainLogins(&keychain), &db, secret(PASSWORD), true).unwrap();
    assert_eq!(answered(&secrets, &keychain, &db).as_deref(), Some(PASSWORD));
}

#[test]
fn remembering_leaves_the_keychain_alone() {
    let (secrets, keychain) = (DatabaseSecrets::new(), MemKeychain::default());
    let db = postgres(ORDERS);
    DatabaseSecrets::new().store(&KeychainLogins(&keychain), &db, secret("the saved one"), true).unwrap();
    let saved = keychain.entry(&login_account(ORDERS));
    secrets.remember(&db, secret(PASSWORD)).unwrap();
    assert_eq!(answered(&secrets, &keychain, &db).as_deref(), Some(PASSWORD), "the remembered one is given first");
    assert_eq!(keychain.entry(&login_account(ORDERS)), saved, "the saved one stays as it was");
    assert_eq!(secrets.remember(&database("00000000000000a3"), secret(PASSWORD)), Err(NO_LOGIN.to_string()));
}

/// What `FakeLogins` answers for a database.
#[derive(Clone)]
enum Answer {
    None,
    Removed,
    Conflict,
    Locked,
    Unreadable,
    /// `PASSWORD`, stored for what the record names now, with this token, as the other devices have it.
    Password(&'static str),
    /// `PASSWORD` with this token, saved on this device and not yet as the other devices have it.
    Unsettled(&'static str),
}

/// A store that syncs, whose answer the test sets; what is written to it is not kept, and every write and clean-up is recorded.
struct FakeLogins {
    answer: std::sync::Mutex<Answer>,
    calls: std::sync::Mutex<Vec<String>>,
}

impl FakeLogins {
    fn answering(answer: Answer) -> Self {
        Self { answer: std::sync::Mutex::new(answer), calls: std::sync::Mutex::default() }
    }
    fn answer(&self, answer: Answer) {
        *self.answer.lock().unwrap() = answer;
    }
    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl SavedLogins for FakeLogins {
    fn get(&self, db: &SavedDatabase) -> Result<SavedLogin, LoginError> {
        let password = |token: &str, settled: bool| {
            let (binding, tls) = binding_of(db).unwrap();
            SavedLogin::Password { binding, tls, password: secret(PASSWORD), token: token.into(), settled }
        };
        Ok(match self.answer.lock().unwrap().clone() {
            Answer::None => SavedLogin::None,
            Answer::Removed => SavedLogin::Removed,
            Answer::Conflict => SavedLogin::Conflict,
            Answer::Locked => return Err(LoginError::Locked),
            Answer::Unreadable => return Err(LoginError::Unreadable("The store could not be read.".into())),
            Answer::Password(token) => password(token, true),
            Answer::Unsettled(token) => password(token, false),
        })
    }
    fn get_noninteractive(&self, db: &SavedDatabase) -> Result<SavedLogin, LoginError> {
        self.get(db)
    }
    fn set(&self, db: &SavedDatabase, _: &str) -> Result<(), String> {
        self.calls.lock().unwrap().push(format!("set {}", db.id));
        Ok(())
    }
    fn remove(&self, id: &str) -> Result<(), String> {
        self.calls.lock().unwrap().push(format!("remove {id}"));
        Ok(())
    }
    fn syncs(&self) -> bool {
        true
    }
    fn clean_up(&self, id: &str) {
        self.calls.lock().unwrap().push(format!("clean_up {id}"));
    }
}

/// What `login` answers from `logins`, as plain text.
fn logged_in(secrets: &DatabaseSecrets, logins: &FakeLogins, db: &SavedDatabase) -> Result<Option<String>, LoginError> {
    secrets.login(logins, db).map(|login| login.map(|login| login.password.to_string()))
}

#[test]
fn a_refused_password_is_tried_again_once_another_one_is_saved() {
    let (secrets, logins) = (DatabaseSecrets::new(), FakeLogins::answering(Answer::Password("a")));
    let db = postgres(ORDERS);
    let login = secrets.login(&logins, &db).unwrap().unwrap();
    assert_eq!((login.password.as_str(), login.saved, login.token.as_str()), (PASSWORD, true, "a"));
    secrets.refuse(&db, &login.token);
    assert_eq!(logged_in(&secrets, &logins, &db), Ok(None), "the refused password is held back");
    assert_eq!(secrets.state(&logins, &db), PasswordState::Refused);
    logins.answer(Answer::Password("b"));
    let login = secrets.login(&logins, &db).unwrap().unwrap();
    assert_eq!((login.password.as_str(), login.token.as_str()), (PASSWORD, "b"), "a password saved since is handed out");
    assert_eq!(secrets.state(&logins, &db), PasswordState::Saved);
}

#[test]
fn a_password_in_conflict_is_not_handed_out() {
    let (secrets, logins) = (DatabaseSecrets::new(), FakeLogins::answering(Answer::Conflict));
    let db = postgres(ORDERS);
    assert_eq!(logged_in(&secrets, &logins, &db), Ok(None));
    assert_eq!(secrets.state(&logins, &db), PasswordState::Conflict);
}

#[test]
fn a_locked_library_is_an_error_not_a_missing_password() {
    let (secrets, logins) = (DatabaseSecrets::new(), FakeLogins::answering(Answer::Locked));
    let db = postgres(ORDERS);
    assert_eq!(logged_in(&secrets, &logins, &db), Err(LoginError::Locked));
    assert_eq!(LoginError::Locked.to_string(), "Unlock your library to use its saved password.");
    assert_eq!(secrets.state(&logins, &db), PasswordState::Locked);
}

#[test]
fn a_password_kept_in_memory_works_while_the_library_is_locked() {
    let (secrets, logins) = (DatabaseSecrets::new(), FakeLogins::answering(Answer::Locked));
    let db = postgres(ORDERS);
    secrets.remember(&db, secret("typed")).unwrap();
    let login = secrets.login(&logins, &db).unwrap().unwrap();
    assert_eq!((login.password.as_str(), login.saved, login.token.as_str()), ("typed", false, ""));
    assert_eq!(secrets.state(&logins, &db), PasswordState::Remembered);
}

#[test]
fn a_removed_password_is_none() {
    let (secrets, logins) = (DatabaseSecrets::new(), FakeLogins::answering(Answer::Removed));
    let db = postgres(ORDERS);
    assert_eq!(secrets.state(&logins, &db), PasswordState::None);
    assert_eq!(logged_in(&secrets, &logins, &db), Ok(None));
}

/// `MemKeychain`, counting the reads of its entries.
#[derive(Default)]
struct CountsReads {
    inner: MemKeychain,
    reads: std::sync::atomic::AtomicUsize,
}

impl Keychain for CountsReads {
    fn get(&self, account: &str) -> Result<Option<String>, crate::error::AppError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.get(account)
    }
    fn get_noninteractive(&self, account: &str) -> Result<Option<String>, crate::error::AppError> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        self.inner.get_noninteractive(account)
    }
    fn set(&self, account: &str, secret: &str) -> Result<(), crate::error::AppError> {
        self.inner.set(account, secret)
    }
    fn delete(&self, account: &str) -> Result<(), crate::error::AppError> {
        self.inner.delete(account)
    }
}

#[test]
fn a_refused_keychain_password_is_not_read_again() {
    let (secrets, keychain) = (DatabaseSecrets::new(), CountsReads::default());
    let db = postgres(ORDERS);
    secrets.store(&KeychainLogins(&keychain), &db, secret(PASSWORD), true).unwrap();
    secrets.refuse(&db, "");
    keychain.reads.store(0, Ordering::SeqCst);
    assert!(secrets.login(&KeychainLogins(&keychain), &db).unwrap().is_none());
    assert!(secrets.login_noninteractive(&KeychainLogins(&keychain), &db).unwrap().is_none());
    assert_eq!(secrets.state(&KeychainLogins(&keychain), &db), PasswordState::Refused);
    assert_eq!(keychain.reads.load(Ordering::SeqCst), 0, "the keychain is not read while its password is marked refused");
}

#[test]
fn a_settled_library_password_empties_the_keychain_copy_once() {
    let (secrets, logins) = (DatabaseSecrets::new(), FakeLogins::answering(Answer::Password("a")));
    let db = postgres(ORDERS);
    assert_eq!(secrets.state(&logins, &db), PasswordState::Saved);
    assert_eq!(logged_in(&secrets, &logins, &db), Ok(Some(PASSWORD.to_string())));
    secrets.login_noninteractive(&logins, &db).unwrap();
    assert_eq!(logins.calls(), [format!("clean_up {ORDERS}")], "cleaned up once in a run");
    // A removal cleans up too, once for each database.
    let (secrets, logins) = (DatabaseSecrets::new(), FakeLogins::answering(Answer::Removed));
    assert_eq!(secrets.state(&logins, &db), PasswordState::None);
    assert_eq!(logged_in(&secrets, &logins, &db), Ok(None));
    assert_eq!(secrets.state(&logins, &postgres(ANALYTICS)), PasswordState::None);
    assert_eq!(logins.calls(), [format!("clean_up {ORDERS}"), format!("clean_up {ANALYTICS}")]);
}

#[test]
fn an_unsettled_library_password_leaves_the_keychain_copy() {
    let (secrets, logins) = (DatabaseSecrets::new(), FakeLogins::answering(Answer::Unsettled("a")));
    let db = postgres(ORDERS);
    assert_eq!(secrets.state(&logins, &db), PasswordState::Saved);
    assert_eq!(logged_in(&secrets, &logins, &db), Ok(Some(PASSWORD.to_string())));
    for answer in [Answer::None, Answer::Conflict, Answer::Locked] {
        logins.answer(answer);
        secrets.state(&logins, &db);
        let _ = secrets.login(&logins, &db);
    }
    assert!(logins.calls().is_empty(), "{:?}", logins.calls());
    // Nor does the keychain store clean anything up.
    let keychain = MemKeychain::default();
    secrets.store(&KeychainLogins(&keychain), &postgres(ANALYTICS), secret(PASSWORD), true).unwrap();
    assert_eq!(DatabaseSecrets::new().state(&KeychainLogins(&keychain), &postgres(ANALYTICS)), PasswordState::Saved);
    assert!(keychain.entry(&login_account(ANALYTICS)).is_some_and(|entry| entry.contains(PASSWORD)));
}

#[test]
fn forgetting_through_the_library_removes_it_there() {
    let (secrets, logins) = (DatabaseSecrets::new(), FakeLogins::answering(Answer::Password("a")));
    secrets.forget(&logins, ORDERS, true).unwrap();
    assert_eq!(logins.calls(), [format!("remove {ORDERS}")]);
    // Forgetting what memory holds leaves the library alone.
    secrets.forget(&logins, ORDERS, false).unwrap();
    // Choosing to be asked when connecting removes it there too, and keeps the password in memory.
    secrets.store(&logins, &postgres(ORDERS), secret("for-now"), false).unwrap();
    assert_eq!(logins.calls(), [format!("remove {ORDERS}"), format!("remove {ORDERS}")]);
    assert_eq!(logged_in(&secrets, &logins, &postgres(ORDERS)), Ok(Some("for-now".to_string())));
}

#[test]
fn a_password_saved_in_the_library_is_read_from_it() {
    let (secrets, logins) = (DatabaseSecrets::new(), FakeLogins::answering(Answer::Password("a")));
    let db = postgres(ORDERS);
    secrets.remember(&db, secret("typed before")).unwrap();
    secrets.store(&logins, &db, secret("the new one"), true).unwrap();
    assert_eq!(logins.calls(), [format!("set {ORDERS}")]);
    // Nothing is kept in memory: the sign-in carries the library record's token, and a locked library is locked.
    let login = secrets.login(&logins, &db).unwrap().unwrap();
    assert_eq!((login.password.as_str(), login.saved, login.token.as_str()), (PASSWORD, true, "a"));
    logins.answer(Answer::Locked);
    assert_eq!(logged_in(&secrets, &logins, &db), Err(LoginError::Locked));
    assert_eq!(secrets.state(&logins, &db), PasswordState::Locked);
}

#[test]
fn a_refused_mark_does_not_outlive_the_password_it_was_for() {
    let (secrets, logins) = (DatabaseSecrets::new(), FakeLogins::answering(Answer::Password("a")));
    let db = postgres(ORDERS);
    secrets.refuse(&db, "a");
    assert_eq!(secrets.state(&logins, &db), PasswordState::Refused);
    assert_eq!(logged_in(&secrets, &logins, &db), Ok(None));
    for answer in [Answer::None, Answer::Removed] {
        logins.answer(answer);
        assert_eq!(secrets.state(&logins, &db), PasswordState::None);
        assert_eq!(logged_in(&secrets, &logins, &db), Ok(None));
    }
    logins.answer(Answer::Conflict);
    assert_eq!(secrets.state(&logins, &db), PasswordState::Conflict);
    assert_eq!(logged_in(&secrets, &logins, &db), Ok(None));
    logins.answer(Answer::Locked);
    assert_eq!(secrets.state(&logins, &db), PasswordState::Locked);
    assert_eq!(logged_in(&secrets, &logins, &db), Err(LoginError::Locked));
}

#[test]
fn an_unreadable_store_is_an_error_not_a_missing_password() {
    let db = postgres(ORDERS);
    for refused in [false, true] {
        let (secrets, logins) = (DatabaseSecrets::new(), FakeLogins::answering(Answer::Unreadable));
        if refused {
            secrets.refuse(&db, "a");
        }
        assert_eq!(logged_in(&secrets, &logins, &db), Err(LoginError::Unreadable("The store could not be read.".into())), "refused: {refused}");
        // The state of a store that cannot be read is that it holds none; `login` says why.
        assert_eq!(secrets.state(&logins, &db), PasswordState::None, "refused: {refused}");
    }
}

#[test]
fn a_keychain_copy_the_library_answers_is_not_cleaned_up() {
    // The library answers this device's keychain copy as an unsettled password with an empty token until it holds a record.
    let (secrets, logins) = (DatabaseSecrets::new(), FakeLogins::answering(Answer::Unsettled("")));
    let db = postgres(ORDERS);
    assert_eq!(secrets.state(&logins, &db), PasswordState::Saved);
    let login = secrets.login(&logins, &db).unwrap().unwrap();
    assert_eq!((login.password.as_str(), login.saved, login.token.as_str()), (PASSWORD, true, ""));
    secrets.login_noninteractive(&logins, &db).unwrap();
    assert!(logins.calls().is_empty(), "{:?}", logins.calls());
}
