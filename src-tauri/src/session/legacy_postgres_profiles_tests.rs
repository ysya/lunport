//! The import of the PostgreSQL connections an earlier build kept in a file of its own.

use super::*;
use crate::sync::databases::tests::state;
use crate::sync::testkit::MemKeychain;
use serde_json::{json, Value};
use std::cell::Cell;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

const ROUTE_HOST: &str = "aaaaaaaaaaaaaaaa";
const ROUTE_PIN: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const ORDERS: &str = "postgres-00000000000000000000000000000001";
const REPLICA: &str = "postgres-00000000000000000000000000000002";
const REFUSED: &str = "postgres-00000000000000000000000000000003";
const ORDERS_LOGIN: &str = "standard-postgres:000000000000000000000000000000a1";
const REPLICA_LOGIN: &str = "standard-postgres:000000000000000000000000000000a2";
const REFUSED_LOGIN: &str = "standard-postgres:000000000000000000000000000000a3";
const ORPHAN_LOGIN: &str = "standard-postgres:000000000000000000000000000000ff";
const ORDERS_PASSWORD: &str = "made-up-password-1";
const REPLICA_PASSWORD: &str = "made-up-password-2";

/// A profile of the earlier build's file.
fn profile(name: &str, host: &str, database: &str, user: &str, via_host: Option<&str>, credential: Option<&str>) -> Value {
    json!({
        "draft": {"name": name, "host": host, "port": 5432, "database": database, "username": user, "via_host": via_host},
        "revision": "cccccccccccccccccccccccccccccccc",
        "credential_id": credential,
        "route_pin": via_host.map(|_| ROUTE_PIN),
    })
}

fn orders() -> Value {
    profile("Orders", "db.example.com", "orders", "app", None, Some(ORDERS_LOGIN))
}

fn replica() -> Value {
    let mut replica = profile("Orders replica", "db.example.com", "orders", "app", Some(ROUTE_HOST), Some(REPLICA_LOGIN));
    replica["draft"]["port"] = json!(5433);
    replica
}

/// A temporary data folder with the earlier build's folder in it, not yet created.
struct Folder {
    _root: tempfile::TempDir,
    dir: PathBuf,
}

impl Folder {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("standard-postgres");
        Folder { _root: root, dir }
    }

    fn file(&self) -> PathBuf {
        self.dir.join("profiles.json")
    }

    fn write(&self, contents: &Value) {
        fs::create_dir_all(&self.dir).unwrap();
        fs::write(self.dir.join("lock"), b"").unwrap();
        fs::write(self.file(), serde_json::to_vec(contents).unwrap()).unwrap();
    }

    fn write_profiles(&self, profiles: &[(&str, Value)], pending: &[&str]) {
        let profiles: serde_json::Map<String, Value> = profiles.iter().map(|(id, profile)| (id.to_string(), profile.clone())).collect();
        self.write(&json!({"version": 1, "profiles": profiles, "pending_cleanup": pending}));
    }

    /// The ids of the profiles the file holds now.
    fn profiles(&self) -> Vec<String> {
        let file: Value = serde_json::from_slice(&fs::read(self.file()).unwrap()).unwrap();
        file["profiles"].as_object().unwrap().keys().cloned().collect()
    }

    fn pending(&self) -> Vec<String> {
        let file: Value = serde_json::from_slice(&fs::read(self.file()).unwrap()).unwrap();
        file["pending_cleanup"].as_array().unwrap().iter().map(|id| id.as_str().unwrap().to_string()).collect()
    }
}

/// The library, saved to with `find_or_set` as the app saves to it, counting its saves; it refuses to save a database of the name
/// `refuse`.
struct Library {
    state: RefCell<SyncStateV3>,
    saves: Cell<usize>,
    next_id: Cell<u64>,
    refuse: RefCell<Option<String>>,
}

impl Library {
    fn new() -> Self {
        Library { state: RefCell::new(state()), saves: Cell::new(0), next_id: Cell::new(0xd0), refuse: RefCell::new(None) }
    }

    fn save(&self, mut database: SavedDatabase) -> Result<SavedDatabase, String> {
        self.saves.set(self.saves.get() + 1);
        if self.refuse.borrow().as_deref() == Some(database.name.as_str()) {
            return Err("The library refused it.".into());
        }
        database.id = format!("{:016x}", self.next_id.get());
        self.next_id.set(self.next_id.get() + 1);
        let (next, saved) = find_or_set(&self.state.borrow(), database, 1).map_err(crate::sync::transports::refusal)?;
        *self.state.borrow_mut() = next;
        Ok(saved)
    }

    fn databases(&self) -> Vec<SavedDatabase> {
        databases::view(&self.state.borrow()).into_iter().map(|row| row.database).collect()
    }

    fn named(&self, name: &str) -> SavedDatabase {
        self.databases().into_iter().find(|db| db.name == name).unwrap()
    }
}

/// The password store, recording what it stored by database id. With `fail` it refuses, as a locked library does; a database whose id
/// is in `own` has a password of its own, which it keeps.
#[derive(Default)]
struct Passwords {
    stored: RefCell<Vec<(String, String)>>,
    fail: Cell<bool>,
    own: RefCell<BTreeSet<String>>,
}

impl Passwords {
    fn store(&self, database: &SavedDatabase, password: Zeroizing<String>) -> Result<Password, String> {
        if self.fail.get() {
            return Err("The library is locked.".into());
        }
        if self.own.borrow().contains(&database.id) {
            return Ok(Password::KeptOwn);
        }
        self.stored.borrow_mut().push((database.id.clone(), password.to_string()));
        self.own.borrow_mut().insert(database.id.clone());
        Ok(Password::Stored)
    }

    fn of(&self, id: &str) -> Vec<String> {
        self.stored.borrow().iter().filter(|(stored, _)| stored == id).map(|(_, password)| password.clone()).collect()
    }
}

fn run(folder: &Folder, keychain: &MemKeychain, library: &Library, passwords: &Passwords) -> Imported {
    run_as(Start::Normal, folder, keychain, library, passwords)
}

fn run_as(start: Start, folder: &Folder, keychain: &MemKeychain, library: &Library, passwords: &Passwords) -> Imported {
    import(&folder.dir, keychain, start, &|database| library.save(database), &|database, password| passwords.store(database, password))
}

fn keychain_with(entries: &[(&str, &str)]) -> MemKeychain {
    let keychain = MemKeychain::default();
    for (account, secret) in entries {
        keychain.set(account, secret).unwrap();
    }
    keychain
}

#[test]
fn profiles_become_saved_databases_with_their_passwords() {
    let folder = Folder::new();
    folder.write_profiles(&[(ORDERS, orders()), (REPLICA, replica())], &[]);
    let keychain = keychain_with(&[(ORDERS_LOGIN, ORDERS_PASSWORD), (REPLICA_LOGIN, REPLICA_PASSWORD)]);
    let (library, passwords) = (Library::new(), Passwords::default());

    assert_eq!(run(&folder, &keychain, &library, &passwords), Imported { saved: 2, left: 0 });

    let saved = library.named("Orders");
    let expected = SavedDatabase {
        id: saved.id.clone(),
        name: "Orders".into(),
        engine: DatabaseEngine::Postgres,
        project: String::new(),
        region: String::new(),
        instance: String::new(),
        environment: DatabaseEnvironment::Prod,
        network: DatabaseNetwork::Public,
        via_host: None,
        profile: None,
        account: None,
        default_database: "orders".into(),
        pam: None,
        local_port: None,
        server: Some(ServerTarget { rds: None, host: "db.example.com".into(), port: 5432, user: "app".into(), tls: TlsMode::VerifyFull, ca_pem: None, options: None }),
        file: None,
    };
    assert_eq!(saved, expected);
    assert_eq!(passwords.of(&saved.id), vec![ORDERS_PASSWORD.to_string()]);

    let routed = library.named("Orders replica");
    assert_eq!(routed.network, DatabaseNetwork::Private);
    assert_eq!(routed.via_host.as_deref(), Some(ROUTE_HOST));
    assert_eq!(routed.server.as_ref().unwrap().port, 5433);
    assert_eq!(routed.server.as_ref().unwrap().tls, TlsMode::VerifyFull);
    assert_eq!(routed.environment, DatabaseEnvironment::Prod);
    assert_eq!(passwords.of(&routed.id), vec![REPLICA_PASSWORD.to_string()]);
    assert_eq!(library.databases().len(), 2);
}

#[test]
fn the_file_and_its_keychain_entries_are_gone_once_everything_is_imported() {
    let folder = Folder::new();
    folder.write_profiles(&[(ORDERS, orders())], &[ORPHAN_LOGIN]);
    let keychain = keychain_with(&[(ORDERS_LOGIN, ORDERS_PASSWORD), (ORPHAN_LOGIN, "made-up-old-password")]);
    let (library, passwords) = (Library::new(), Passwords::default());

    assert_eq!(run(&folder, &keychain, &library, &passwords), Imported { saved: 1, left: 0 });

    assert!(!folder.dir.exists(), "the file, its lock and the folder are removed");
    assert_eq!(keychain.entry(ORDERS_LOGIN), None);
    assert_eq!(keychain.entry(ORPHAN_LOGIN), None, "every entry the file listed for deletion is deleted");
}

#[test]
fn a_profile_whose_record_cannot_be_saved_stays_in_the_file() {
    let folder = Folder::new();
    folder.write_profiles(&[(ORDERS, orders()), (REPLICA, replica())], &[]);
    let keychain = keychain_with(&[(ORDERS_LOGIN, ORDERS_PASSWORD), (REPLICA_LOGIN, REPLICA_PASSWORD)]);
    let (library, passwords) = (Library::new(), Passwords::default());
    *library.refuse.borrow_mut() = Some("Orders".into());

    assert_eq!(run(&folder, &keychain, &library, &passwords), Imported { saved: 1, left: 1 });

    assert_eq!(folder.profiles(), vec![ORDERS.to_string()]);
    assert_eq!(keychain.entry(ORDERS_LOGIN).as_deref(), Some(ORDERS_PASSWORD), "its password stays where it was");
    assert_eq!(keychain.entry(REPLICA_LOGIN), None, "the other profile went on");
    assert_eq!(library.databases().len(), 1);
    assert_eq!(passwords.stored.borrow().len(), 1);
}

#[test]
fn a_password_that_cannot_be_stored_leaves_the_profile_for_the_next_start() {
    let folder = Folder::new();
    folder.write_profiles(&[(ORDERS, orders())], &[]);
    let keychain = keychain_with(&[(ORDERS_LOGIN, ORDERS_PASSWORD)]);
    let (library, passwords) = (Library::new(), Passwords::default());
    passwords.fail.set(true);

    assert_eq!(run(&folder, &keychain, &library, &passwords), Imported { saved: 0, left: 1 });
    assert_eq!(folder.profiles(), vec![ORDERS.to_string()]);
    assert_eq!(keychain.entry(ORDERS_LOGIN).as_deref(), Some(ORDERS_PASSWORD));
    assert_eq!(library.databases().len(), 1, "the record was saved before the store refused");

    passwords.fail.set(false);
    assert_eq!(run(&folder, &keychain, &library, &passwords), Imported { saved: 1, left: 0 });
    let databases = library.databases();
    assert_eq!(databases.len(), 1, "the record saved in the first run is found again, not saved twice");
    assert_eq!(passwords.of(&databases[0].id), vec![ORDERS_PASSWORD.to_string()]);
    assert!(!folder.dir.exists());
    assert_eq!(keychain.entry(ORDERS_LOGIN), None);
}

#[test]
fn a_keychain_that_cannot_be_read_leaves_the_profile_and_its_entry() {
    let folder = Folder::new();
    folder.write_profiles(&[(ORDERS, orders())], &[]);
    let before = fs::read(folder.file()).unwrap();
    let keychain = keychain_with(&[(ORDERS_LOGIN, ORDERS_PASSWORD)]);
    keychain.fail_reads.store(true, Ordering::SeqCst);
    let (library, passwords) = (Library::new(), Passwords::default());

    assert_eq!(run(&folder, &keychain, &library, &passwords), Imported { saved: 0, left: 1 });

    assert_eq!(fs::read(folder.file()).unwrap(), before);
    assert_eq!(keychain.entry(ORDERS_LOGIN).as_deref(), Some(ORDERS_PASSWORD));
    assert_eq!(library.saves.get(), 0, "nothing is saved without its password");
    assert!(passwords.stored.borrow().is_empty());
}

#[test]
fn a_profile_the_record_refuses_is_left_and_counted() {
    let folder = Folder::new();
    let long_database = profile("Orders archive", "db.example.com", &"o".repeat(64), "app", None, None);
    let long_user = profile("Orders audit", "db.example.com", "orders", &"a".repeat(129), None, None);
    let bad_host = profile("Orders legacy", "db example com", "orders", "app", None, Some(REFUSED_LOGIN));
    folder.write_profiles(
        &[(ORDERS, orders()), (REPLICA, long_database), (REFUSED, long_user), ("postgres-00000000000000000000000000000004", bad_host)],
        &[],
    );
    let keychain = keychain_with(&[(ORDERS_LOGIN, ORDERS_PASSWORD), (REFUSED_LOGIN, "made-up-password-3")]);
    let (library, passwords) = (Library::new(), Passwords::default());

    assert_eq!(run(&folder, &keychain, &library, &passwords), Imported { saved: 1, left: 3 });

    assert_eq!(library.saves.get(), 1, "a refused profile is never handed to the library");
    assert_eq!(folder.profiles().len(), 3);
    assert_eq!(keychain.entry(REFUSED_LOGIN).as_deref(), Some("made-up-password-3"));
}

#[test]
fn a_second_run_imports_nothing_twice() {
    let folder = Folder::new();
    folder.write_profiles(&[(ORDERS, orders()), (REPLICA, replica())], &[]);
    let keychain = keychain_with(&[(ORDERS_LOGIN, ORDERS_PASSWORD), (REPLICA_LOGIN, REPLICA_PASSWORD)]);
    let (library, passwords) = (Library::new(), Passwords::default());
    // A run that stopped right after saving the record of `Orders`, before it removed the profile from the file.
    library.save(database_of(&serde_json::from_value::<Profile>(orders()).unwrap().draft)).unwrap();

    assert_eq!(run(&folder, &keychain, &library, &passwords), Imported { saved: 2, left: 0 });
    assert_eq!(library.databases().len(), 2, "the record saved before is taken as the profile's");

    let saves = library.saves.get();
    assert_eq!(run(&folder, &keychain, &library, &passwords), Imported::default());
    assert_eq!(library.saves.get(), saves);
    assert_eq!(library.databases().len(), 2);
    assert_eq!(passwords.stored.borrow().len(), 2);
}

#[test]
fn a_keychain_entry_that_cannot_be_deleted_is_kept_for_the_next_start() {
    let folder = Folder::new();
    folder.write_profiles(&[(ORDERS, orders())], &[]);
    let keychain = keychain_with(&[(ORDERS_LOGIN, ORDERS_PASSWORD)]);
    keychain.fail_deletes.store(true, Ordering::SeqCst);
    let (library, passwords) = (Library::new(), Passwords::default());

    assert_eq!(run(&folder, &keychain, &library, &passwords), Imported { saved: 1, left: 0 });
    assert!(folder.profiles().is_empty());
    assert_eq!(folder.pending(), vec![ORDERS_LOGIN.to_string()], "the entry is listed for deletion");
    assert_eq!(keychain.entry(ORDERS_LOGIN).as_deref(), Some(ORDERS_PASSWORD));

    keychain.fail_deletes.store(false, Ordering::SeqCst);
    assert_eq!(run(&folder, &keychain, &library, &passwords), Imported::default());
    assert_eq!(keychain.entry(ORDERS_LOGIN), None);
    assert!(!folder.dir.exists());
    assert_eq!(library.saves.get(), 1);
}

#[cfg(unix)]
#[test]
fn a_file_that_cannot_be_rewritten_keeps_the_profile_and_its_entry() {
    use std::os::unix::fs::PermissionsExt;
    let folder = Folder::new();
    folder.write_profiles(&[(ORDERS, orders())], &[]);
    let keychain = keychain_with(&[(ORDERS_LOGIN, ORDERS_PASSWORD)]);
    let (library, passwords) = (Library::new(), Passwords::default());
    fs::set_permissions(&folder.dir, fs::Permissions::from_mode(0o500)).unwrap();

    let first = run(&folder, &keychain, &library, &passwords);
    fs::set_permissions(&folder.dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(first, Imported { saved: 0, left: 1 });
    assert_eq!(folder.profiles(), vec![ORDERS.to_string()]);
    assert_eq!(keychain.entry(ORDERS_LOGIN).as_deref(), Some(ORDERS_PASSWORD));

    assert_eq!(run(&folder, &keychain, &library, &passwords), Imported { saved: 1, left: 0 });
    assert_eq!(library.databases().len(), 1);
    assert!(!folder.dir.exists());
}

#[test]
fn no_file_is_not_an_error_and_creates_nothing() {
    let folder = Folder::new();
    let keychain = MemKeychain::default();
    let (library, passwords) = (Library::new(), Passwords::default());

    assert_eq!(run(&folder, &keychain, &library, &passwords), Imported::default());
    assert!(!folder.dir.exists());

    fs::create_dir_all(&folder.dir).unwrap();
    assert_eq!(run(&folder, &keychain, &library, &passwords), Imported::default());
    assert_eq!(fs::read_dir(&folder.dir).unwrap().count(), 0, "not even a lock");
    assert_eq!(library.saves.get(), 0);
}

#[test]
fn a_file_of_another_shape_is_left_untouched() {
    let shapes = [
        json!({"version": 2, "profiles": {ORDERS: orders()}, "pending_cleanup": []}),
        json!({"version": 1, "profiles": {ORDERS: orders()}, "pending_cleanup": [], "extra": true}),
        {
            let mut extra = orders();
            extra["draft"]["password"] = json!("made-up-password-9");
            json!({"version": 1, "profiles": {ORDERS: extra}, "pending_cleanup": []})
        },
        // A keychain account that is not one the earlier build made is never read or deleted.
        json!({"version": 1, "profiles": {ORDERS: profile("Orders", "db.example.com", "orders", "app", None, Some("sync-mnemonic"))}, "pending_cleanup": []}),
        json!({"version": 1, "profiles": {}, "pending_cleanup": ["sync-mnemonic"]}),
        json!("not a profile file"),
    ];
    for shape in shapes {
        let folder = Folder::new();
        folder.write(&shape);
        let before = fs::read(folder.file()).unwrap();
        let keychain = keychain_with(&[(ORDERS_LOGIN, ORDERS_PASSWORD), ("sync-mnemonic", "made-up-words")]);
        let (library, passwords) = (Library::new(), Passwords::default());

        assert_eq!(run(&folder, &keychain, &library, &passwords), Imported { saved: 0, left: 1 });
        assert_eq!(fs::read(folder.file()).unwrap(), before);
        assert_eq!(library.saves.get(), 0);
        assert_eq!(keychain.entry("sync-mnemonic").as_deref(), Some("made-up-words"));
        assert_eq!(keychain.entry(ORDERS_LOGIN).as_deref(), Some(ORDERS_PASSWORD));
    }
}

#[test]
fn the_printed_line_holds_counts_only() {
    let folder = Folder::new();
    let distinctive = profile("Zebra-Quokka-Name", "quokka-zebra-host.example.com", "orders", "app", None, Some(REFUSED_LOGIN));
    let mut refused = profile("Narwhal-Ibis-Name", "ibis-narwhal-host.example.com", "orders", "app", None, None);
    refused["draft"]["database"] = json!("o".repeat(64));
    folder.write_profiles(&[(ORDERS, distinctive), (REPLICA, replica()), (REFUSED, refused)], &[]);
    let keychain = keychain_with(&[(REFUSED_LOGIN, "made-up-password-3"), (REPLICA_LOGIN, REPLICA_PASSWORD)]);
    let (library, passwords) = (Library::new(), Passwords::default());

    let imported = run(&folder, &keychain, &library, &passwords);
    let line = summary(&imported);

    assert_eq!(line, "[databases] imported 2 PostgreSQL connections saved by an earlier build; 1 could not be imported and stays in its file");
    for secret in ["Zebra", "quokka", "Narwhal", "ibis", "example.com", "made-up", "orders"] {
        assert!(!line.contains(secret), "the line names {secret}");
        assert!(!format!("{imported:?}").contains(secret));
    }
    assert_eq!(summary(&Imported { saved: 1, left: 0 }), "[databases] imported 1 PostgreSQL connection saved by an earlier build");
}

#[test]
fn a_password_the_person_saved_is_kept_and_the_profile_removed() {
    let folder = Folder::new();
    folder.write_profiles(&[(ORDERS, orders())], &[]);
    let keychain = keychain_with(&[(ORDERS_LOGIN, ORDERS_PASSWORD)]);
    let (library, passwords) = (Library::new(), Passwords::default());
    // The person saved the same connection by hand, with a password of their own.
    let theirs = library.save(database_of(&serde_json::from_value::<Profile>(orders()).unwrap().draft)).unwrap();
    passwords.own.borrow_mut().insert(theirs.id.clone());

    assert_eq!(run(&folder, &keychain, &library, &passwords), Imported { saved: 1, left: 0 });

    assert!(passwords.stored.borrow().is_empty(), "their password is not replaced");
    assert_eq!(library.databases(), vec![theirs]);
    assert!(!folder.dir.exists());
    assert_eq!(keychain.entry(ORDERS_LOGIN), None);
}

#[test]
fn a_record_left_without_a_password_by_an_unfinished_run_gets_the_old_one() {
    let folder = Folder::new();
    folder.write_profiles(&[(ORDERS, orders())], &[]);
    let keychain = keychain_with(&[(ORDERS_LOGIN, ORDERS_PASSWORD)]);
    let (library, passwords) = (Library::new(), Passwords::default());
    let unfinished = library.save(database_of(&serde_json::from_value::<Profile>(orders()).unwrap().draft)).unwrap();

    assert_eq!(run(&folder, &keychain, &library, &passwords), Imported { saved: 1, left: 0 });

    assert_eq!(library.databases().len(), 1);
    assert_eq!(passwords.of(&unfinished.id), vec![ORDERS_PASSWORD.to_string()]);
}

#[test]
fn a_locked_library_leaves_the_profile() {
    let folder = Folder::new();
    folder.write_profiles(&[(ORDERS, orders())], &[]);
    let keychain = keychain_with(&[(ORDERS_LOGIN, ORDERS_PASSWORD)]);
    let (library, passwords) = (Library::new(), Passwords::default());
    passwords.fail.set(true);

    assert_eq!(run(&folder, &keychain, &library, &passwords), Imported { saved: 0, left: 1 });

    assert_eq!(folder.profiles(), vec![ORDERS.to_string()]);
    assert_eq!(keychain.entry(ORDERS_LOGIN).as_deref(), Some(ORDERS_PASSWORD));
}

#[test]
fn two_identical_profiles_become_one_record_with_the_first_password() {
    let folder = Folder::new();
    let twin = "postgres-00000000000000000000000000000009";
    let twin_login = "standard-postgres:000000000000000000000000000000a9";
    folder.write_profiles(&[(ORDERS, orders()), (twin, profile("Orders", "db.example.com", "orders", "app", None, Some(twin_login)))], &[]);
    let keychain = keychain_with(&[(ORDERS_LOGIN, ORDERS_PASSWORD), (twin_login, "made-up-password-9")]);
    let (library, passwords) = (Library::new(), Passwords::default());

    assert_eq!(run(&folder, &keychain, &library, &passwords), Imported { saved: 2, left: 0 });

    let databases = library.databases();
    assert_eq!(databases.len(), 1);
    assert_eq!(passwords.of(&databases[0].id), vec![ORDERS_PASSWORD.to_string()]);
    assert_eq!(keychain.entry(twin_login), None);
}

#[test]
fn a_password_the_app_refuses_is_left_out_and_the_profile_imported() {
    let folder = Folder::new();
    folder.write_profiles(&[(ORDERS, orders()), (REPLICA, replica())], &[]);
    let keychain = keychain_with(&[(ORDERS_LOGIN, "made-up\u{7}password"), (REPLICA_LOGIN, &"p".repeat(1025))]);
    let (library, passwords) = (Library::new(), Passwords::default());

    assert_eq!(run(&folder, &keychain, &library, &passwords), Imported { saved: 2, left: 0 });

    assert_eq!(library.databases().len(), 2, "each becomes a record");
    assert!(passwords.stored.borrow().is_empty(), "with no password");
    assert!(!folder.dir.exists());
    assert_eq!(keychain.entry(ORDERS_LOGIN), None);
    assert_eq!(keychain.entry(REPLICA_LOGIN), None);

    let saves = library.saves.get();
    assert_eq!(run(&folder, &keychain, &library, &passwords), Imported::default());
    assert_eq!(library.saves.get(), saves, "a second run saves nothing");
}

#[test]
fn a_hidden_start_imports_only_the_profiles_without_a_password() {
    let folder = Folder::new();
    let no_password = profile("Orders reports", "db.example.com", "orders", "app", None, None);
    folder.write_profiles(&[(ORDERS, orders()), (REPLICA, no_password)], &[]);
    let keychain = keychain_with(&[(ORDERS_LOGIN, ORDERS_PASSWORD)]);
    let (library, passwords) = (Library::new(), Passwords::default());

    assert_eq!(run_as(Start::Hidden, &folder, &keychain, &library, &passwords), Imported { saved: 1, left: 1 });
    assert_eq!(library.databases().iter().map(|db| db.name.clone()).collect::<Vec<_>>(), vec!["Orders reports".to_string()]);
    assert_eq!(folder.profiles(), vec![ORDERS.to_string()], "the profile with a password waits until the window is shown");
    assert_eq!(keychain.entry(ORDERS_LOGIN).as_deref(), Some(ORDERS_PASSWORD));

    assert_eq!(run(&folder, &keychain, &library, &passwords), Imported { saved: 1, left: 0 });
    assert_eq!(passwords.of(&library.named("Orders").id), vec![ORDERS_PASSWORD.to_string()]);
}

#[test]
fn a_rewritten_file_keeps_the_fields_of_the_profiles_it_still_holds() {
    let folder = Folder::new();
    let mut waiting = profile("Orders archive", "db.example.com", &"o".repeat(64), "app", Some(ROUTE_HOST), Some(REFUSED_LOGIN));
    waiting["revision"] = json!("dddddddddddddddddddddddddddddddd");
    folder.write_profiles(&[(ORDERS, orders()), (REFUSED, waiting.clone())], &[]);
    let keychain = keychain_with(&[(ORDERS_LOGIN, ORDERS_PASSWORD), (REFUSED_LOGIN, "made-up-password-3")]);
    let (library, passwords) = (Library::new(), Passwords::default());

    assert_eq!(run(&folder, &keychain, &library, &passwords), Imported { saved: 1, left: 1 });

    let file: Value = serde_json::from_slice(&fs::read(folder.file()).unwrap()).unwrap();
    assert_eq!(file, json!({"version": 1, "profiles": {REFUSED: waiting}, "pending_cleanup": []}));
    let kept = &file["profiles"][REFUSED];
    assert_eq!(kept["revision"], "dddddddddddddddddddddddddddddddd");
    assert_eq!(kept["route_pin"], ROUTE_PIN);
    assert_eq!(kept["credential_id"], REFUSED_LOGIN);
}

#[test]
fn a_library_without_central_sync_imports_at_once_and_one_with_it_after_a_completed_round() {
    let no_account = state();
    assert!(may_save(&no_account, false), "no account: at start-up");
    assert!(may_save(&no_account, true));
    let central = crate::sync::transports::tests::in_central_mode(state());
    assert!(!may_save(&central, false), "a library that uses central sync waits for a completed round");
    assert!(may_save(&central, true));
}

#[test]
fn only_a_folder_that_holds_the_file_is_present() {
    let folder = Folder::new();
    assert!(!present(&folder.dir));
    fs::create_dir_all(&folder.dir).unwrap();
    assert!(!present(&folder.dir), "a folder without the file");
    folder.write_profiles(&[(ORDERS, orders())], &[]);
    assert!(present(&folder.dir));
    let keychain = keychain_with(&[(ORDERS_LOGIN, ORDERS_PASSWORD)]);
    let (library, passwords) = (Library::new(), Passwords::default());
    assert_eq!(run(&folder, &keychain, &library, &passwords), Imported { saved: 1, left: 0 });
    assert!(!present(&folder.dir), "imported, the file is gone");
}

#[test]
fn a_run_prints_what_it_imported_and_a_change_in_what_stays_not_the_same_line_again() {
    let nothing = Imported::default();
    let left = Imported { saved: 0, left: 1 };
    assert!(!printed(None, &nothing));
    assert!(printed(None, &left));
    assert!(!printed(Some(&left), &left), "a file that stays is not reported after every round");
    assert!(printed(Some(&left), &Imported { saved: 0, left: 2 }));
    assert!(printed(Some(&Imported { saved: 1, left: 0 }), &Imported { saved: 1, left: 0 }), "a run that saved something");
}

#[test]
fn the_page_is_told_that_a_run_left_connections_and_nothing_after_one_that_left_none() {
    assert_eq!(status_after(&Imported::default()), EarlierConnectionsStatus::None);
    assert_eq!(status_after(&Imported { saved: 2, left: 0 }), EarlierConnectionsStatus::None);
    assert_eq!(status_after(&Imported { saved: 1, left: 1 }), EarlierConnectionsStatus::Left);
}

#[test]
fn the_status_the_page_reads_is_the_last_one_set_and_none_before_any() {
    let runs = Runs::new();
    assert_eq!(runs.status(), EarlierConnectionsStatus::None);
    for status in [EarlierConnectionsStatus::WaitingForSync, EarlierConnectionsStatus::Left, EarlierConnectionsStatus::None] {
        runs.set_status(status);
        assert_eq!(runs.status(), status);
    }
}

#[test]
fn the_status_reaches_the_page_in_snake_case() {
    let sent = |status| serde_json::to_string(&status).unwrap();
    assert_eq!(sent(EarlierConnectionsStatus::None), "\"none\"");
    assert_eq!(sent(EarlierConnectionsStatus::WaitingForSync), "\"waiting_for_sync\"");
    assert_eq!(sent(EarlierConnectionsStatus::Left), "\"left\"");
}

/// `Runs` with the import's thread waiting, and what it was asked.
fn waiting_runs() -> (Runs, std::sync::mpsc::Receiver<()>) {
    let runs = Runs::new();
    let (sender, requests) = std::sync::mpsc::sync_channel(1);
    runs.sender.set(sender).unwrap();
    runs.pending.store(true, Ordering::SeqCst);
    (runs, requests)
}

#[test]
fn only_the_first_completed_round_of_a_run_asks_for_an_import() {
    let (runs, requests) = waiting_runs();
    runs.round_completed();
    assert!(requests.try_recv().is_ok(), "the first completed round asks for a run");
    assert!(runs.round_completed.load(Ordering::SeqCst));
    for _ in 0..3 {
        runs.round_completed();
    }
    assert!(requests.try_recv().is_err(), "later rounds, woken by the import's own edit or not, ask nothing");
    runs.request();
    assert!(requests.try_recv().is_ok(), "the window first shown after a hidden start still asks for a run");
    assert!(requests.try_recv().is_err(), "once");
}

#[test]
fn without_an_old_file_a_completed_round_asks_nothing() {
    let (runs, requests) = waiting_runs();
    runs.pending.store(false, Ordering::SeqCst);
    runs.round_completed();
    runs.round_completed();
    runs.request();
    assert!(requests.try_recv().is_err());
    assert!(runs.round_completed.load(Ordering::SeqCst), "the import that starts later still knows a round completed");
}
