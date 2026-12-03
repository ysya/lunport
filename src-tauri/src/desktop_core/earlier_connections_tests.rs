//! The earlier build's connections imported through the native owner's library and password stores.
use super::*;
use crate::desktop_core::{
    database_editor::{new_database, LoginChange},
    tests::open_fixture,
};
use crate::sync::databases::DatabaseKind;
use crate::sync::testkit::MemKeychain;
use serde_json::json;

const ORDERS: &str = "postgres-00000000000000000000000000000001";
const REPLICA: &str = "postgres-00000000000000000000000000000002";
const ORDERS_LOGIN: &str = "standard-postgres:000000000000000000000000000000a1";
const REPLICA_LOGIN: &str = "standard-postgres:000000000000000000000000000000a2";

fn profile(name: &str, port: u16, credential: &str) -> serde_json::Value {
    json!({
        "draft": {"name": name, "host": "web-1", "port": port, "database": "orders", "username": "frank", "via_host": null},
        "revision": "cccccccccccccccccccccccccccccccc",
        "credential_id": credential,
        "route_pin": null,
    })
}

fn write(dir: &Path, profiles: serde_json::Value) {
    std::fs::create_dir_all(dir).unwrap();
    std::fs::write(dir.join("lock"), b"").unwrap();
    let file = json!({"version": 1, "profiles": profiles, "pending_cleanup": []});
    std::fs::write(
        dir.join("profiles.json"),
        serde_json::to_vec(&file).unwrap(),
    )
    .unwrap();
}

// One test: the hidden-start flag is shared by the process, as the import's thread is.
#[test]
fn earlier_connections_become_saved_databases_and_keep_a_password_the_person_saved() {
    let root = tempfile::tempdir().unwrap();
    let keys = Arc::new(MemKeychain::default());
    let core = open_fixture(root.path(), keys.clone()).unwrap();
    let dir = folder(root.path());
    assert_eq!(dir, root.path().join("standard-postgres"));
    keys.set(ORDERS_LOGIN, "fixture value one").unwrap();
    keys.set(REPLICA_LOGIN, "fixture value two").unwrap();

    // The person already saved the first connection by hand, with a password of their own.
    let mut own = new_database(DatabaseKind::Postgres);
    own.name = "Orders".into();
    own.default_database = "orders".into();
    own.environment = crate::sync::databases::DatabaseEnvironment::Prod;
    let server = own.server.as_mut().unwrap();
    server.host = "web-1".into();
    server.user = "frank".into();
    let own = core.save_database(None, own).unwrap();
    core.change_database_login(
        &own,
        LoginChange::replace("fixture value own".into(), true).unwrap(),
    )
    .unwrap();
    write(
        &dir,
        json!({ ORDERS: profile("Orders", 5432, ORDERS_LOGIN), REPLICA: profile("Orders replica", 5433, REPLICA_LOGIN) }),
    );

    // A hidden start asks nobody: profiles that have a password wait for a window.
    HIDDEN.store(true, Ordering::SeqCst);
    assert_eq!(import(&core, &dir), Imported { saved: 0, left: 2 });
    assert_eq!(core.snapshot().unwrap().databases.len(), 1);
    assert_eq!(
        earlier_connections_notice(EarlierConnectionsStatus::Left).map(|line| &line[..4]),
        Some("Some")
    );
    assert!(earlier_connections_notice(EarlierConnectionsStatus::None).is_none());

    HIDDEN.store(false, Ordering::SeqCst);
    assert_eq!(import(&core, &dir), Imported { saved: 2, left: 0 });
    assert!(!dir.exists());
    assert!(keys.entry(ORDERS_LOGIN).is_none() && keys.entry(REPLICA_LOGIN).is_none());
    let databases = core.snapshot().unwrap().databases;
    assert_eq!(databases.len(), 2);
    let replica = databases
        .iter()
        .find(|db| db.name == "Orders replica")
        .unwrap();
    let (replica, state) = core.open_database_editor(&replica.id).unwrap();
    assert_eq!(state, PasswordState::Saved);
    let sql = core.sql();
    let held = |db: &SavedDatabase| {
        sql.secrets
            .password((sql.logins)(db).as_ref(), db)
            .ok()
            .flatten()
            .map(|password| password.as_str().to_owned())
    };
    assert_eq!(
        held(&replica.database).as_deref(),
        Some("fixture value two")
    );
    assert_eq!(held(&own.database).as_deref(), Some("fixture value own"));
    assert!(!std::fs::read_to_string(&core.state_path)
        .unwrap()
        .contains("fixture value"));
    assert_eq!(import(&core, &dir), Imported::default());
}
