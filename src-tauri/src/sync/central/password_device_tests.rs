//! Real native two-device password sync; only disposable credentials and loopback transport.
use super::*;
use crate::sync::{
    central::{automatic, passwords},
    env::Keychain,
    record_import::central_local,
    record_repository as repo,
    records_v3::{HostPayload, HostScope},
    testkit::MemKeychain,
};
const HOST: &str = "000000000000b001";
const SSH_PASSWORD: &str = " synthetic SSH password ∎ with spaces ";
#[inline(never)]
fn device(name: &str) -> Box<TestDevice> {
    let d = Box::new(TestDevice::new(name, &TestClock::new()));
    d.keychain
        .windows_credentials
        .store(true, std::sync::atomic::Ordering::SeqCst);
    crate::sync::testkit::private_directory(d.env().state_path.parent().unwrap());
    d
}
fn settle(d: &TestDevice) {
    for step in 0..40 {
        automatic::step(&d.env()).unwrap_or_else(|e| {
            panic!(
                "settle {step} at {} phase {:?}: {e}",
                d.env().state_path.display(),
                record_runtime::snapshot(&d.env())
                    .unwrap()
                    .0
                    .local
                    .central
                    .as_ref()
                    .map(|o| (
                        &o.control.phase,
                        o.can_upload(),
                        o.replacement.is_some(),
                        o.rotation.is_some(),
                        o.observed_epochs.len(),
                        o.epochs.len()
                    ))
            )
        });
        if controller::status(&d.env()).unwrap().can_sync {
            for _ in 0..2 {
                automatic::step(&d.env()).unwrap();
            }
            return;
        }
    }
    panic!("library never became ready");
}
fn save(d: &TestDevice, value: Option<&str>) {
    let (s, g) = record_runtime::snapshot(&d.env()).unwrap();
    let host = repo::get_host(&s, HOST).unwrap();
    let invocation = central_local::invocation(&s).map(|i| i.with_generation(g));
    passwords::change(
        &d.env(),
        HOST,
        &host.revision,
        g,
        invocation.as_ref(),
        value,
    )
    .unwrap();
}
struct NoPrompt<'a>(&'a MemKeychain);
impl Keychain for NoPrompt<'_> {
    fn get(&self, _: &str) -> Result<Option<String>, crate::error::AppError> {
        panic!("background password read prompted")
    }
    fn set(&self, _: &str, _: &str) -> Result<(), crate::error::AppError> {
        panic!("background password write prompted")
    }
    fn delete(&self, _: &str) -> Result<(), crate::error::AppError> {
        panic!("background password deletion prompted")
    }
    fn get_noninteractive(&self, key: &str) -> Result<Option<String>, crate::error::AppError> {
        self.0.get_noninteractive(key)
    }
    fn set_noninteractive(&self, key: &str, value: &str) -> Result<(), crate::error::AppError> {
        self.0.set_noninteractive(key, value)
    }
}
#[test]
fn ssh_password_sync_adopts_local_values_updates_deletes_and_never_restores_stale_os_credentials() {
    let service = Service::automatic();
    super::super::api::with_test_transport(&service.origin, &service.server.url(), || {
        let first = device("password-source");
        let peer = device("password-receiver");
        service.login(&first);
        let payload:HostPayload=serde_json::from_value(json!({"schema":2,"alias":"password-host","hostname":"ssh-password.invalid","user":"fixture","port":22,"auth":"password"})).unwrap();
        crate::sync::record_commands::edit_records(&first.env(), |s, now| {
            repo::create_host(s, HOST, HostScope::Local, payload.clone(), now)
                .map_err(|_| super::super::wire::invalid())
        })
        .unwrap();
        first.keychain.set(&crate::secrets::host_account(HOST),"unbound legacy password").unwrap();
        save(&first, None);
        assert!(passwords::read(&first.env(),HOST).unwrap().is_none());
        assert_eq!(first.keychain.get(&crate::secrets::host_account(HOST)).unwrap().as_deref(),Some("unbound legacy password"));
        save(&first, Some(SSH_PASSWORD));
        assert_eq!(
            passwords::read(&first.env(), HOST)
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some(SSH_PASSWORD)
        );
        automatic::start(&first.env()).unwrap();
        automatic::password(&first.env(), "synthetic library unlock password").unwrap();
        settle(&first);
        assert!(service
            .state
            .lock()
            .unwrap()
            .history
            .iter()
            .any(|r| r.envelope.header.kind == "password"));
        service.login(&peer);
        automatic::start(&peer.env()).unwrap();
        automatic::password(&peer.env(), "synthetic library unlock password").unwrap();
        settle(&peer);
        settle(&first);
        assert_eq!(
            passwords::read(&peer.env(), HOST)
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some(SSH_PASSWORD)
        );
        let safe = NoPrompt(&peer.keychain);
        let background = crate::sync::env::SyncEnv {
            keychain: &safe,
            ..peer.env()
        };
        assert_eq!(
            passwords::read(
                &crate::sync::env::SyncEnv {
                    keychain: &super::super::credentials::Background(&safe),
                    ..peer.env()
                },
                HOST
            )
            .unwrap()
            .as_deref()
            .map(String::as_str),
            Some(SSH_PASSWORD)
        );
        super::super::round::sync_once(&background).unwrap();
        save(&peer, Some("updated SSH password"));
        settle(&peer);
        settle(&first);
        assert_eq!(
            passwords::read(&first.env(), HOST)
                .unwrap()
                .as_deref()
                .map(String::as_str),
            Some("updated SSH password")
        );
        // A trusted-device edit must not send the old password to a different endpoint or user.
        for field in ["hostname", "user", "port"] {
            let (s, _) = record_runtime::snapshot(&peer.env()).unwrap();
            let host = repo::get_host(&s, HOST).unwrap();
            let original = host.host.payload;
            let mut changed = original.clone();
            match field {
                "hostname" => changed.hostname = "other.invalid".into(),
                "user" => changed.user = "other-user".into(),
                _ => changed.port = 2222,
            };
            crate::sync::record_commands::edit_records(&peer.env(), |s, now| {
                let h = repo::get_host(s, HOST).unwrap();
                repo::update_host(s, HOST, &h.revision, changed.clone(), now)
                    .map_err(|_| super::super::wire::invalid())
            })
            .unwrap();
            assert!(
                passwords::read(&peer.env(), HOST).unwrap().is_none(),
                "{field}"
            );
            crate::sync::record_commands::edit_records(&peer.env(), |s, now| {
                let h = repo::get_host(s, HOST).unwrap();
                repo::update_host(s, HOST, &h.revision, original.clone(), now)
                    .map_err(|_| super::super::wire::invalid())
            })
            .unwrap();
        }
        first
            .keychain
            .set(
                &crate::secrets::host_account(HOST),
                "stale source credential",
            )
            .unwrap();
        peer.keychain
            .set(
                &crate::secrets::host_account(HOST),
                "stale receiver credential",
            )
            .unwrap();
        save(&first, None);
        settle(&first);
        settle(&peer);
        settle(&first);
        assert!(passwords::read(&first.env(), HOST).unwrap().is_none());
        assert!(passwords::read(&peer.env(), HOST).unwrap().is_none());
        for d in [&first, &peer] {
            let s = record_runtime::snapshot(&d.env()).unwrap().0;
            let state_json = serde_json::to_string(&s).unwrap();
            let public =
                serde_json::to_string(&crate::sync::record_commands::overview(&d.env()).unwrap())
                    .unwrap();
            let (export, _, _) =
                crate::sync::records_v3::importer::saved_hosts::export_state(&s).unwrap();
            for text in [state_json.as_str(), public.as_str(), export.as_str()] {
                assert!(!text.contains(SSH_PASSWORD));
                assert!(!text.contains("updated SSH password"));
                assert!(!text.contains("stale source credential"));
            }
        }
        let cloud = serde_json::to_string(&service.state.lock().unwrap().history).unwrap();
        assert!(!cloud.contains(SSH_PASSWORD));
        assert!(!cloud.contains("updated SSH password"));
        controller::sign_out(&peer.env()).unwrap();
        assert!(passwords::read(&peer.env(), HOST).is_err());
    });
}

// ---- A database's sign-in password on two devices ----

use crate::sync::databases::{self, tests::postgres, SavedDatabase, ServerTarget};
use passwords::{DatabaseBinding, DatabaseLogin};
const DB: &str = "00000000000000d1";
/// A database whose password only this device's keychain holds when the library first holds it.
const KEYCHAIN_DB: &str = "00000000000000d2";
const DB_PASSWORD: &str = " synthetic database password ∎ ";
const KEYCHAIN_PASSWORD: &str = "synthetic keychain database password";
/// Signs `d` in to the library and lets it settle.
fn join(service: &Service, d: &TestDevice) {
    service.login(d);
    automatic::start(&d.env()).unwrap();
    automatic::password(&d.env(), "synthetic library unlock password").unwrap();
    settle(d);
}
/// Saves `database` as the library's database `id` (`None`: deletes it), over whatever the library holds for it now.
fn put_database(d: &TestDevice, id: &str, database: Option<SavedDatabase>) {
    crate::sync::record_commands::edit_records(&d.env(), |s, now| {
        let current = databases::library_database(s, id);
        databases::set(s, id, current.as_ref(), database.clone(), now).map_err(|_| super::super::wire::invalid())
    })
    .unwrap();
}
fn with_host(host: &str) -> SavedDatabase {
    let db = postgres(DB);
    SavedDatabase { server: Some(ServerTarget { host: host.into(), ..db.server.clone().unwrap() }), ..db }
}
fn saved_value(d: &TestDevice, id: &str) -> String {
    let DatabaseLogin::Saved { value, .. } = passwords::read_database(&d.env(), id).unwrap() else { panic!("expected a saved password") };
    value.to_string()
}
/// Two devices whose library holds the database `DB` with `DB_PASSWORD`, saved on the first.
fn with_saved_password(service: &Service, run: impl FnOnce(&TestDevice, &TestDevice)) {
    let first = device("db-password-source");
    let peer = device("db-password-receiver");
    join(service, &first);
    put_database(&first, DB, Some(postgres(DB)));
    passwords::change_database(&first.env(), DB, Some((&DatabaseBinding::of(&postgres(DB)).unwrap(), DB_PASSWORD))).unwrap();
    settle(&first);
    join(service, &peer);
    settle(&first);
    settle(&peer);
    assert_eq!(saved_value(&peer, DB), DB_PASSWORD);
    run(&first, &peer);
}
/// Whether the library's latest password row for the database `id` on `d` is a removal; `None` when there is none.
fn password_removed(d: &TestDevice, id: &str) -> Option<bool> {
    let state = record_runtime::snapshot(&d.env()).unwrap().0;
    let context = central_local::Context::load(&d.env(), &state).unwrap();
    let opaque = super::super::payload::Identity { kind: "password".into(), id: id.into(), scope: None }.opaque(context.keys()).unwrap();
    let replica = state.local.central.as_ref()?.replica.as_ref()?;
    match replica.pending.get(&opaque) {
        Some(pending) => Some(pending.latest.envelope.header.deleted),
        None => replica.current.get(&opaque).map(|base| base.version.envelope.header.deleted),
    }
}
#[test]
fn a_saved_database_password_reaches_another_device() {
    let service = Service::automatic();
    super::super::api::with_test_transport(&service.origin, &service.server.url(), || {
        let first = device("db-password-source");
        let peer = device("db-password-receiver");
        // A saved host, for the host export to hold something.
        let payload: HostPayload = serde_json::from_value(json!({"schema":2,"alias":"web-1","hostname":"web-1.example.com","user":"app","port":22,"auth":"password"})).unwrap();
        service.login(&first);
        crate::sync::record_commands::edit_records(&first.env(), |s, now| {
            repo::create_host(s, HOST, HostScope::Local, payload.clone(), now).map_err(|_| super::super::wire::invalid())
        })
        .unwrap();
        automatic::start(&first.env()).unwrap();
        automatic::password(&first.env(), "synthetic library unlock password").unwrap();
        settle(&first);
        put_database(&first, DB, Some(postgres(DB)));
        passwords::change_database(&first.env(), DB, Some((&DatabaseBinding::of(&postgres(DB)).unwrap(), DB_PASSWORD))).unwrap();
        // A password the Database page saved in the keychain before the library held its database follows it there in a sync round.
        crate::session::database_secrets::DatabaseSecrets::new()
            .store(&crate::session::database_secrets::KeychainLogins(&first.keychain), &postgres(KEYCHAIN_DB), Zeroizing::new(KEYCHAIN_PASSWORD.into()), true)
            .unwrap();
        put_database(&first, KEYCHAIN_DB, Some(postgres(KEYCHAIN_DB)));
        settle(&first);
        join(&service, &peer);
        settle(&first);
        settle(&peer);
        let DatabaseLogin::Saved { binding, value, settled, .. } = passwords::read_database(&peer.env(), DB).unwrap() else { panic!("expected a saved password") };
        assert!(binding == DatabaseBinding::of(&postgres(DB)).unwrap());
        assert_eq!(&*value, DB_PASSWORD);
        assert!(settled);
        assert_eq!(saved_value(&peer, KEYCHAIN_DB), KEYCHAIN_PASSWORD);
        assert_eq!(saved_value(&first, KEYCHAIN_DB), KEYCHAIN_PASSWORD);
        let s = record_runtime::snapshot(&peer.env()).unwrap().0;
        let state_json = serde_json::to_string(&s).unwrap();
        let state_file = String::from_utf8_lossy(&std::fs::read(&peer.env().state_path).unwrap()).into_owned();
        let public = serde_json::to_string(&crate::sync::record_commands::overview(&peer.env()).unwrap()).unwrap();
        let (export, _, _) = crate::sync::records_v3::importer::saved_hosts::export_state(&s).unwrap();
        let cloud = serde_json::to_string(&service.state.lock().unwrap().history).unwrap();
        for text in [state_json.as_str(), state_file.as_str(), public.as_str(), export.as_str(), cloud.as_str()] {
            assert!(!text.contains(DB_PASSWORD));
            assert!(!text.contains(KEYCHAIN_PASSWORD));
        }
        for id in [DB, KEYCHAIN_DB] {
            assert!(peer.keychain.entry(&crate::session::database_secrets::login_account(id)).is_none(), "the receiver's keychain holds no copy");
        }
        controller::sign_out(&peer.env()).unwrap();
        assert!(passwords::read_database(&peer.env(), DB).is_err());
    });
}
#[test]
fn removing_a_database_password_reaches_another_device() {
    let service = Service::automatic();
    super::super::api::with_test_transport(&service.origin, &service.server.url(), || {
        with_saved_password(&service, |first, peer| {
            passwords::change_database(&first.env(), DB, None).unwrap();
            settle(first);
            settle(peer);
            assert!(matches!(passwords::read_database(&peer.env(), DB).unwrap(), DatabaseLogin::Removed));
            assert!(matches!(passwords::read_database(&first.env(), DB).unwrap(), DatabaseLogin::Removed));
        });
    });
}
#[test]
fn settings_changed_on_another_device_leave_the_password_unused() {
    let service = Service::automatic();
    super::super::api::with_test_transport(&service.origin, &service.server.url(), || {
        with_saved_password(&service, |first, peer| {
            let binding_on = |d: &TestDevice| {
                let state = record_runtime::snapshot(&d.env()).unwrap().0;
                DatabaseBinding::of(&databases::library_database(&state, DB).unwrap()).unwrap()
            };
            put_database(first, DB, Some(with_host("db-2.example.com")));
            settle(first);
            settle(peer);
            assert_eq!(binding_on(peer).host, "db-2.example.com");
            let DatabaseLogin::Saved { binding, value, .. } = passwords::read_database(&peer.env(), DB).unwrap() else { panic!("expected a saved password") };
            assert!(binding != binding_on(peer), "the password was saved for the server the record named before");
            assert_eq!(&*value, DB_PASSWORD);
            put_database(first, DB, Some(postgres(DB)));
            settle(first);
            settle(peer);
            let DatabaseLogin::Saved { binding, .. } = passwords::read_database(&peer.env(), DB).unwrap() else { panic!("expected a saved password") };
            assert!(binding == binding_on(peer));
        });
    });
}
#[test]
fn deleting_a_database_removes_its_password_everywhere() {
    let service = Service::automatic();
    super::super::api::with_test_transport(&service.origin, &service.server.url(), || {
        with_saved_password(&service, |first, peer| {
            assert_eq!(password_removed(peer, DB), Some(false));
            put_database(first, DB, None);
            settle(first);
            settle(peer);
            for d in [first, peer] {
                let state = record_runtime::snapshot(&d.env()).unwrap().0;
                assert!(databases::library_database(&state, DB).is_none());
                assert_eq!(password_removed(d, DB), Some(true));
                assert!(passwords::read_database(&d.env(), DB).is_err(), "the library no longer holds the database");
            }
        });
    });
}
fn check_deletion_racing_password_save(save_published_first: bool, existing_password: bool) {
    let service = Service::automatic();
    super::super::api::with_test_transport(&service.origin, &service.server.url(), || {
        let first = device("db-password-source");
        let peer = device("db-password-receiver");
        join(&service, &first);
        put_database(&first, DB, Some(postgres(DB)));
        let binding = DatabaseBinding::of(&postgres(DB)).unwrap();
        if existing_password {
            passwords::change_database(&first.env(), DB, Some((&binding, DB_PASSWORD))).unwrap();
        }
        settle(&first);
        join(&service, &peer);
        settle(&first);
        settle(&peer);
        let (first, peer) = (&*first, &*peer);
        put_database(first, DB, None);
        passwords::change_database(&peer.env(), DB, Some((&binding, KEYCHAIN_PASSWORD))).unwrap();
        let (early, late) = if save_published_first { (peer, first) } else { (first, peer) };
        for device in [early, late, early, late, early] {
            settle(device);
        }
        for device in [first, peer] {
            let state = record_runtime::snapshot(&device.env()).unwrap().0;
            assert!(databases::library_database(&state, DB).is_none());
            let context = central_local::Context::load(&device.env(), &state).unwrap();
            let id = super::super::payload::Identity { kind: "password".into(), id: DB.into(), scope: None }.opaque(context.keys()).unwrap();
            let replica = state.local.central.as_ref().unwrap().replica.as_ref().unwrap();
            assert!(replica.current[&id].version.envelope.header.deleted, "both devices must see the published password removal");
            assert!(!replica.pending.contains_key(&id), "the concurrent edit must settle");
            assert!(!replica.conflicts.contains_key(&id), "a deleted database must not retain a password conflict");
        }
    });
}

#[test]
fn database_deletion_converges_after_a_concurrent_password_save() {
    check_deletion_racing_password_save(true, true);
}

#[test]
fn database_deletion_converges_before_a_concurrent_password_save() {
    check_deletion_racing_password_save(false, true);
}

#[test]
fn database_deletion_converges_with_a_first_password_saved_offline() {
    check_deletion_racing_password_save(false, false);
}

#[test]
fn a_forgotten_database_password_empties_an_older_keychain_copy_on_another_device() {
    let service = Service::automatic();
    super::super::api::with_test_transport(&service.origin, &service.server.url(), || {
        let first = device("db-password-source");
        let peer = device("db-password-receiver");
        join(&service, &first);
        put_database(&first, DB, Some(postgres(DB)));
        passwords::change_database(&first.env(), DB, Some((&DatabaseBinding::of(&postgres(DB)).unwrap(), DB_PASSWORD))).unwrap();
        settle(&first);
        passwords::change_database(&first.env(), DB, None).unwrap();
        settle(&first);
        // The other device kept the password in its keychain before it joined the library.
        crate::session::database_secrets::DatabaseSecrets::new()
            .store(&crate::session::database_secrets::KeychainLogins(&peer.keychain), &postgres(DB), Zeroizing::new(KEYCHAIN_PASSWORD.into()), true)
            .unwrap();
        let account = crate::session::database_secrets::login_account(DB);
        assert!(peer.keychain.entry(&account).is_some_and(|entry| entry.contains(KEYCHAIN_PASSWORD)));
        join(&service, &peer);
        settle(&peer);
        // Nothing on the other device read the database's password: its sync rounds emptied the copy.
        assert!(peer.keychain.entry(&account).is_none_or(|entry| entry.is_empty()), "the older keychain copy is emptied");
        settle(&first);
        for d in [&*first, &*peer] {
            assert_eq!(password_removed(d, DB), Some(true), "the removal stands");
        }
    });
}
/// What `d` reads for the database's password: `Conflict`, `Removed`, the saved password, or `Absent`.
fn login_on(d: &TestDevice, id: &str) -> String {
    match passwords::read_database(&d.env(), id).unwrap() {
        DatabaseLogin::Absent => "absent".into(),
        DatabaseLogin::Removed => "removed".into(),
        DatabaseLogin::Conflict => "conflict".into(),
        DatabaseLogin::Saved { value, .. } if &*value == KEYCHAIN_PASSWORD => "the adopted password".into(),
        DatabaseLogin::Saved { .. } => "another password".into(),
    }
}
#[test]
fn a_removal_and_an_adoption_that_did_not_know_of_it_end_in_a_conflict() {
    let service = Service::automatic();
    super::super::api::with_test_transport(&service.origin, &service.server.url(), || {
        let first = device("db-password-source");
        let peer = device("db-password-receiver");
        join(&service, &first);
        put_database(&first, DB, Some(postgres(DB)));
        settle(&first);
        join(&service, &peer);
        settle(&first);
        settle(&peer);
        assert!(databases::library_database(&record_runtime::snapshot(&peer.env()).unwrap().0, DB).is_some());
        assert_eq!(password_removed(&peer, DB), None, "no password row yet");
        // The other device holds an older keychain copy, which its next round would adopt.
        crate::session::database_secrets::DatabaseSecrets::new()
            .store(&crate::session::database_secrets::KeychainLogins(&peer.keychain), &postgres(DB), Zeroizing::new(KEYCHAIN_PASSWORD.into()), true)
            .unwrap();
        // The first device removes the password and publishes the removal.
        passwords::change_database(&first.env(), DB, None).unwrap();
        settle(&first);
        assert_eq!(password_removed(&first, DB), Some(true));
        // The other device adopts its copy in a round that has not pulled the removal: built by running the adoption on its state as it
        // is, with nothing pulled, as the round's prepare step runs it.
        let (state, generation) = record_runtime::snapshot(&peer.env()).unwrap();
        let context = central_local::Context::load(&peer.env(), &state).unwrap();
        let adopted = passwords::adopt_saved_databases(&peer.env(), &state, context.keys(), context.signer()).unwrap();
        assert!(adopted != state, "the copy is adopted");
        record_runtime::commit_candidate(&peer.env(), generation, adopted).unwrap();
        assert_eq!(password_removed(&peer, DB), Some(false));
        settle(&peer);
        settle(&first);
        settle(&peer);
        let answers = [login_on(&first, DB), login_on(&peer, DB)];
        assert!(answers.iter().any(|answer| answer == "conflict"), "{answers:?}");
        assert!(answers.iter().all(|answer| answer == "conflict" || answer == "removed"), "the removal is never overwritten silently: {answers:?}");
    });
}
#[test]
fn a_password_that_arrives_before_the_catalog_naming_its_database_is_kept() {
    const OTHER: &str = "00000000000000d3";
    let service = Service::automatic();
    super::super::api::with_test_transport(&service.origin, &service.server.url(), || {
        let first = device("db-password-source");
        let peer = device("db-password-receiver");
        let other_at = |host: &str| SavedDatabase { server: Some(ServerTarget { host: host.into(), ..postgres(OTHER).server.unwrap() }), ..postgres(OTHER) };
        join(&service, &first);
        put_database(&first, OTHER, Some(postgres(OTHER)));
        settle(&first);
        join(&service, &peer);
        settle(&first);
        settle(&peer);
        // Both devices change one database differently, so the first device's Catalog waits in a conflict; its new database's password
        // has no conflict and goes out without the Catalog that names the database.
        put_database(&first, OTHER, Some(other_at("db-a.example.com")));
        put_database(&first, DB, Some(postgres(DB)));
        passwords::change_database(&first.env(), DB, Some((&DatabaseBinding::of(&postgres(DB)).unwrap(), DB_PASSWORD))).unwrap();
        put_database(&peer, OTHER, Some(other_at("db-b.example.com")));
        settle(&peer);
        settle(&first);
        let catalog_held = |d: &TestDevice| {
            let state = record_runtime::snapshot(&d.env()).unwrap().0;
            let context = central_local::Context::load(&d.env(), &state).unwrap();
            let opaque = super::super::catalog_conflict::catalog_identity().opaque(context.keys()).unwrap();
            state.local.central.as_ref().unwrap().replica.as_ref().unwrap().conflicts.contains_key(&opaque)
        };
        assert!(catalog_held(&first), "the first device's Catalog is in conflict");
        assert_eq!(password_removed(&first, DB), Some(false));
        // The other device receives the password in a round whose Catalog does not name the database, and keeps it.
        settle(&peer);
        let state = record_runtime::snapshot(&peer.env()).unwrap().0;
        assert!(databases::library_database(&state, DB).is_none() && !databases::deleted_in_library(&state, DB));
        assert_eq!(password_removed(&peer, DB), Some(false), "the password record is kept");
        // Once both devices agree on the database they changed, the Catalog merges and names the new database there too.
        put_database(&peer, OTHER, Some(other_at("db-a.example.com")));
        settle(&peer);
        settle(&first);
        settle(&peer);
        assert!(!catalog_held(&first));
        assert!(databases::library_database(&record_runtime::snapshot(&peer.env()).unwrap().0, DB).is_some());
        assert_eq!(saved_value(&peer, DB), DB_PASSWORD);
        assert_eq!(password_removed(&first, DB), Some(false), "no removal was written");
    });
}

#[path = "waiting_change_tests.rs"]
mod waiting_change;
#[path = "offline_merge_tests.rs"]
mod offline_merge;
#[path = "device_removal_tests.rs"]
mod device_removal;
