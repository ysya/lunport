use super::*;
use crate::{
    session::database_ports::tests::{wait_until, App, FakeUpstream, ID},
    sync::{
        databases::tests::{database, saved_on_this_device, state},
        record_runtime::StartupProbe,
        testkit::MemKeychain,
    },
};
use std::net::{Ipv4Addr, TcpListener};

fn fixture() -> (Arc<DesktopCore>, tempfile::TempDir, u16) {
    let dir = tempfile::tempdir().unwrap();
    let lock = tempfile::tempfile_in(dir.path()).unwrap();
    let port = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port();
    let mut db = database(ID);
    db.local_port = Some(port);
    let initial = saved_on_this_device(&state(), &db);
    let (core, _) = DesktopCore::unstarted(
        lock,
        dir.path().join("sync-state.json"),
        dir.path().join("ssh"),
        Some(dir.path().into()),
        Arc::new(MemKeychain::default()),
        StartupProbe::Records {
            state: Box::new(initial),
            fresh: false,
        },
    )
    .unwrap();
    (core, dir, port)
}

fn routes() -> SqlRoutes {
    SqlRoutes::new(Arc::new(|_, _, _, _, _| {
        Ok(Arc::new(FakeUpstream::default()))
    }))
}

fn row(core: &Arc<DesktopCore>) -> PortRow {
    core.sql().port_rows().unwrap().pop().unwrap()
}

fn reviewed(core: &Arc<DesktopCore>) -> PortUnlock {
    let mut review = core.sql().review_port_unlock(&row(core)).unwrap();
    review.method = os_auth::UnlockMethod::Dialog;
    review
}

#[test]
fn native_loopback_login_rotation_write_window_and_deleted_rows_use_the_same_port() {
    let (core, _dir, port) = fixture();
    let panel = PortPanel::default();
    let initial = row(&core);
    let password = core.copy_database_port_password(&initial).unwrap();
    assert!(initial
        .connection_url(false)
        .unwrap()
        .contains("frank%40example.com@127.0.0.1:"));
    assert!(initial
        .connection_url(true)
        .unwrap()
        .starts_with("jdbc:postgresql://127.0.0.1:"));
    core.start_database_port(&initial, routes(), &panel)
        .unwrap();
    wait_until("a prepared local listener", || {
        core.sql().ports.live(ID).phase == DatabasePhase::Running
    });
    let running = row(&core);
    assert_eq!(running.address(), Some(port));
    let mut app = App::connect(port);
    app.startup(&[("user", "frank"), ("database", "orders")]);
    app.sign_in(&password);
    assert_eq!(row(&core).view.live.connections, 1);
    let next = core.rotate_database_port_password(&running).unwrap();
    assert!(next == core.copy_database_port_password(&running).unwrap());
    assert!(password != next);
    let mut refused = App::connect(port);
    refused.startup(&[("user", "frank"), ("database", "orders")]);
    refused.asked_for_password();
    refused.password(&password);
    assert_eq!(refused.error().0, "28P01");
    assert!(core
        .sql()
        .unlock_port(reviewed(&core), false, &panel)
        .is_err());
    core.sql()
        .unlock_port(reviewed(&core), true, &panel)
        .unwrap();
    assert!(row(&core).view.live.writable_until_ms.is_some());
    assert_eq!(core.sql().reconnect_locked_port(&running).unwrap(), 1);
    assert!(app.closed());
    core.sql().lock_port(&running).unwrap();
    assert!(row(&core).view.live.writable_until_ms.is_none());
    let changed = reviewed(&core);
    let stale = reviewed(&core);
    core.runtime.core.lock().unwrap().records = Some(state());
    let removed = row(&core);
    assert!(removed.view.removed);
    assert!(core.sql().unlock_port(changed, true, &panel).is_err());
    assert!(row(&core).view.live.writable_until_ms.is_none());
    assert!(core.copy_database_port_password(&removed).is_err());
    core.sql().stop_port(&removed).unwrap();
    wait_until("the removed listener to stop", || {
        !core.sql().ports.running(ID)
    });
    assert!(core.sql().port_rows().unwrap().is_empty());
    assert!(core.sql().unlock_port(stale, true, &panel).is_err());
    TcpListener::bind((Ipv4Addr::LOCALHOST, port)).expect("listener has been released");
}

#[test]
fn the_owner_counts_the_database_ports_that_quitting_would_stop() {
    let (core, _dir, _port) = fixture();
    assert_eq!(core.active_database_ports(), 0);
    core.start_database_port(&row(&core), routes(), &PortPanel::default())
        .unwrap();
    wait_until("the native port to run", || {
        core.sql().ports.live(ID).phase == DatabasePhase::Running
    });
    assert_eq!(core.active_database_ports(), 1);
    core.stop_database_ports_on_quit();
    wait_until("the port to stop", || !core.sql().ports.running(ID));
    assert_eq!(core.active_database_ports(), 0);
}

#[test]
fn closing_the_origin_or_owner_invalidates_pending_authorization_and_stops_listening() {
    let (core, _dir, port) = fixture();
    let closed = PortPanel::default();
    closed.close();
    assert!(core
        .start_database_port(&row(&core), routes(), &closed)
        .is_err());
    let panel = PortPanel::default();
    core.start_database_port(&row(&core), routes(), &panel)
        .unwrap();
    wait_until("the native port to run", || {
        core.sql().ports.live(ID).phase == DatabasePhase::Running
    });
    let old = row(&core);
    let stale_unlock = reviewed(&core);
    panel.close();
    assert!(core.sql().unlock_port(stale_unlock, true, &panel).is_err());
    assert!(core.sql().ports.running(ID));
    core.sql().stop_port(&old).unwrap();
    wait_until("the generation to finish", || !core.sql().ports.running(ID));
    let opened = PortPanel::default();
    core.start_database_port(&row(&core), routes(), &opened)
        .unwrap();
    assert!(core.sql().stop_port(&old).is_err());
    core.stop_database_ports_on_quit();
    assert!(!core.sql().ports.running(ID));
    assert!(core
        .start_database_port(&row(&core), routes(), &opened)
        .is_err());
    TcpListener::bind((Ipv4Addr::LOCALHOST, port)).expect("the owner released its listener");
}

#[test]
fn a_pending_human_question_cannot_be_answered_after_its_panel_closes_or_port_stops() {
    use crate::{
        desktop_core::{sql::SqlApprovals, terminal::Interaction},
        session::{
            auth::{Owner, Reply},
            protocol::QuestionKind,
        },
    };
    for close_panel in [true, false] {
        let (core, _dir, _) = fixture();
        let panel = PortPanel::default();
        let routes = routes();
        let active = routes.target.clone();
        let (send, events) = mpsc::channel();
        let (approvals, interaction) = Interaction::new(
            "database",
            Arc::new(move |prompt| {
                let _ = send.send(prompt);
            }),
        );
        let approvals = SqlApprovals {
            approvals,
            active: active.clone(),
            library: core.sql().library.clone(),
        };
        core.start_database_port(&row(&core), routes, &panel)
            .unwrap();
        let cancel = active.lock().unwrap().as_ref().unwrap().cancel.clone();
        let owner = interaction.owner(cancel);
        let question = std::thread::spawn(move || {
            owner.ask(
                QuestionKind::Interactive,
                "Continue?",
                true,
                Some(Instant::now() + Duration::from_secs(5)),
            )
        });
        let prompt = events
            .recv_timeout(Duration::from_secs(5))
            .unwrap()
            .unwrap();
        assert!(approvals.target().is_some());
        if close_panel {
            panel.close();
        } else {
            core.sql().stop_port(&row(&core)).unwrap();
            assert!(approvals.target().is_none());
        }
        assert!(panel
            .answer(&approvals, &prompt, Some("yes".into()))
            .is_err());
        assert!(!matches!(question.join().unwrap(), Reply::Answer(_)));
        core.stop_database_ports_on_quit();
    }
}

#[test]
fn the_databases_page_lists_every_saved_database_with_what_its_port_does() {
    let (core, _dir, port) = fixture();
    let views = core.sql().database_views().unwrap();
    assert_eq!(views.len(), 1);
    let view = &views[0];
    assert_eq!(
        (view.database.id.as_str(), view.database.local_port),
        (ID, Some(port))
    );
    assert_eq!(view.live.phase, DatabasePhase::Stopped);
    assert!(!view.removed);
    assert!(*view == row(&core).view);
}
