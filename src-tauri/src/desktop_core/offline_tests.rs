//! Editing a synced library without a live sign-in: offline, after the sign-in expired and after signing out.
use super::*;
use crate::desktop_core::database_editor::{new_database, LoginChange};
use crate::ssh::forward::{ForwardKind, ForwardSpec};
use crate::sync::{
    central::{controller, device_tests::active_cycle_tests::{ClosedLibrary, Provider}, round},
    databases::DatabaseKind,
    tunnel_rules::TunnelRule,
};

/// The app opened over the library, before any sign-in or renewal has run.
fn open(library: &ClosedLibrary) -> Arc<DesktopCore> {
    let root = library.home.path();
    DesktopCore::activate(
        engine::acquire_engine_lock(&root.join("data")).unwrap(),
        root.join("data").join("sync-state.json"),
        root.join(".ssh"),
        Some(root.into()),
        library.keychain.clone(),
    )
    .unwrap()
    .0
}

fn host(alias: &str) -> HostDraft {
    HostDraft {
        alias: alias.into(),
        hostname: format!("{alias}.example.com"),
        user: "frank".into(),
        port: 22,
    }
}

/// One of each kind of change the library takes, with what refused it.
fn refused_edits(core: &Arc<DesktopCore>) -> Vec<(&'static str, String)> {
    let saved = |alias: &str| {
        core.snapshot()
            .unwrap()
            .hosts
            .into_iter()
            .find(|row| row.draft.alias == alias)
            .ok_or_else(|| format!("{alias} was not saved"))
    };
    let key = |name: &str| {
        core.snapshot()
            .unwrap()
            .keys
            .into_iter()
            .find(|row| row.name == name)
            .ok_or_else(|| format!("{name} was not saved"))
    };
    let edits: Vec<(&'static str, Box<dyn Fn() -> Result<(), String> + '_>)> = vec![
        ("add a host", Box::new(|| core.create_host(&host("web-1")))),
        (
            "change a host",
            Box::new(|| core.update_host(&saved("web-1")?, &HostDraft { port: 2222, ..host("web-1") })),
        ),
        (
            "delete a host",
            Box::new(|| {
                core.create_host(&host("web-2"))?;
                core.delete_host(&saved("web-2")?)
            }),
        ),
        (
            "add a Group",
            Box::new(|| {
                let groups = core.snapshot()?.groups;
                let mut draft = crate::desktop_core::groups::new_group();
                draft.name = "Production".into();
                let scope = groups.creation_scope.clone().ok_or("no scope for a new Group")?;
                core.save_group(None, &scope, &draft, true)
            }),
        ),
        (
            "add a tunnel",
            Box::new(|| {
                core.save_tunnel(
                    None,
                    TunnelRule {
                        id: String::new(),
                        name: "web".into(),
                        host_id: saved("web-1")?.id,
                        forward: ForwardSpec {
                            kind: ForwardKind::Local,
                            bind_address: "127.0.0.1".into(),
                            port: 0,
                            target_host: "127.0.0.1".into(),
                            target_port: 80,
                        },
                    },
                )
            }),
        ),
        (
            "add a database",
            Box::new(|| {
                let mut database = new_database(DatabaseKind::Postgres);
                database.name = "orders".into();
                let server = database.server.as_mut().unwrap();
                server.host = "db.example.com".into();
                server.user = "frank".into();
                core.save_database(None, database).map(|_| ())
            }),
        ),
        ("add an SSH key", Box::new(|| core.generate_key("laptop"))),
        (
            "rename an SSH key",
            Box::new(|| core.rename_key(&key("laptop")?, "spare-laptop")),
        ),
        (
            "delete an SSH key",
            Box::new(|| {
                let review = core.review_key_deletion(&key("work")?)?;
                core.delete_reviewed_key(&review, false)
            }),
        ),
        (
            "save a database password",
            Box::new(|| {
                let id = core.snapshot()?.databases.first().ok_or("no database was saved")?.id.clone();
                let (database, _) = core.open_database_editor(&id)?;
                core.change_database_login(
                    &database,
                    LoginChange::replace("synthetic password".into(), true)?,
                )
            }),
        ),
        (
            "save a host password",
            Box::new(|| {
                let target =
                    core.save_editor_host(None, &host("web-3"), HostAuthentication::Password)?;
                core.change_host_password(
                    &target,
                    Some(HostPasswordValue::new("synthetic password".into())),
                )
            }),
        ),
    ];
    edits
        .into_iter()
        .filter_map(|(name, edit)| edit().err().map(|error| (name, error)))
        .collect()
}

/// Whether the password `refused_edits` saved for a host can be used.
fn password_saved(core: &DesktopCore) -> Result<bool, String> {
    let hosts = core.snapshot().unwrap().hosts;
    core.host_password_status(hosts.iter().find(|row| row.draft.alias == "web-3").unwrap())
}

/// Signs in to the library's account and runs rounds until nothing is left to upload.
fn sign_in_and_sync(library: &ClosedLibrary, core: &DesktopCore) -> controller::Status {
    core.with_env(|env| {
        library.sign_in(env);
        for _ in 0..8 {
            round::sync_once(env)?;
            if controller::status(env)?.pending == 0 {
                break;
            }
        }
        controller::status(env)
    })
    .unwrap()
}

#[test]
fn a_synced_library_takes_every_change_without_a_sign_in_and_uploads_them_after_the_next_one() {
    let library = ClosedLibrary::new();
    let before = library.uploaded().len();
    let core = open(&library);
    assert!(!core.with_env(controller::status).unwrap().has_session);

    assert_eq!(refused_edits(&core), vec![]);
    assert!(!core.snapshot().unwrap().account_locked);
    assert_eq!(password_saved(&core), Ok(true));
    assert_eq!(library.uploaded().len(), before, "nothing leaves the device without a sign-in");

    let status = sign_in_and_sync(&library, &core);
    assert_eq!((status.pending, status.conflicts, status.error), (0, 0, None));
    let uploaded = &library.uploaded()[before..];
    for kind in ["host", "group", "meta", "key", "keyslot", "password"] {
        assert!(uploaded.iter().any(|row| row == kind), "{kind} is missing from {uploaded:?}");
    }
}

#[test]
fn a_library_signed_out_of_its_account_takes_every_change_and_uploads_them_after_the_next_sign_in() {
    let library = ClosedLibrary::new();
    let before = library.uploaded().len();
    let core = open(&library);
    core.with_env(controller::sign_out).unwrap();

    assert_eq!(refused_edits(&core), vec![]);
    let status = core.with_env(controller::status).unwrap();
    assert_eq!(status.phase, "signed_out", "an edit does not sign the library in again");
    assert!(password_saved(&core).is_err(), "a signed-out library gives out no saved password");
    assert_eq!(library.uploaded().len(), before, "nothing leaves the device while it is signed out");

    let status = sign_in_and_sync(&library, &core);
    assert_eq!((status.pending, status.conflicts, status.error), (0, 0, None));
    assert_eq!(password_saved(&core), Ok(true));
    let uploaded = &library.uploaded()[before..];
    for kind in ["host", "group", "meta", "key", "keyslot", "password"] {
        assert!(uploaded.iter().any(|row| row == kind), "{kind} is missing from {uploaded:?}");
    }
}

#[test]
fn a_device_whose_access_was_revoked_keeps_its_library_read_only() {
    let library = ClosedLibrary::new();
    let core = open(&library);
    core.create_host(&host("web-9")).unwrap();
    core.with_env(|env| {
        record_runtime::mutate_records(env, |records| {
            let mut next = records.clone();
            let owner = next.local.central.as_mut().unwrap();
            owner.control = owner.control.remember_denials([owner.control.device.id.as_str()])?;
            Ok(next)
        })
    })
    .unwrap();

    for signed_out in [false, true] {
        if signed_out {
            core.with_env(controller::sign_out).unwrap();
        }
        let snapshot = core.snapshot().unwrap();
        assert!(snapshot.account_locked, "signed out: {signed_out}");
        let refused = core.create_host(&host("web-1")).unwrap_err();
        assert_eq!(refused, "Restore this device’s access in Sync before editing this library.");
        assert_eq!(core.snapshot().unwrap().hosts.len(), snapshot.hosts.len());
    }
}

#[test]
fn sync_now_tries_at_once_while_the_library_is_offline_and_uploads_what_waited() {
    use crate::desktop_core::sync_ui::SyncAction;
    use std::sync::atomic::Ordering;
    let provider = Provider::new();
    let library = ClosedLibrary::signed_in_with(&provider);
    let core = open(&library);
    core.with_env(|env| {
        library.sign_in(env);
        Ok(())
    })
    .unwrap();
    core.runtime.core.lock().unwrap().central_session = None;
    core.create_host(&host("web-1")).unwrap();

    provider.answer.store(503, Ordering::SeqCst);
    let now = |core: &DesktopCore| core.sync_action(&core.sync_status().unwrap(), SyncAction::SyncNow);
    for _ in 0..2 {
        assert!(now(&core).is_err(), "each request is an attempt, whatever the wait before the next round");
        assert_eq!(core.sync_status().unwrap().automatic_phase, "offline");
    }
    provider.answer.store(200, Ordering::SeqCst);
    assert!(now(&core).is_ok());
    let status = core.sync_status().unwrap();
    assert_eq!((status.automatic_phase, status.pending, status.error), ("ready", 0, None));
}
