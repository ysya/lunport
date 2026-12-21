//! Exercise the same form rendered by the database editor using only synthetic records.
use super::super::{DatabaseEditor, PasswordAction};
use super::{Field, Form, RouteHost, TYPES};
use crate::workspace::smoke::next_frame;
use gpui::{App, AsyncWindowContext, Entity, Focusable, Window, prelude::*};
use lunport_service::desktop_core::{DesktopCore, database_editor::*};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::runtime::Handle;

pub(in super::super::super) fn smoke(window: &mut Window, cx: &mut App) {
    let hosts = vec![RouteHost::smoke("00000000000000d1", "web-1", Some("acme-dev-654321"))];
    for (kind, _) in TYPES {
        let mut record = new_database(kind);
        record.name = "Orders".into();
        record.environment = DatabaseEnvironment::Prod;
        if let Some(server) = &mut record.server {
            server.host = "web-1".into();
            server.user = "frank".into();
            server.tls = TlsMode::VerifyFull;
        }
        if kind == DatabaseKind::CloudSql {
            record.project = "acme-dev-654321".into();
            record.region = "asia-east1".into();
            record.instance = "orders".into();
            record.account = Some("frank@example.com".into());
            record.pam = Some(PamCheck {
                entitlements: vec!["read-orders".into()],
                location: "global".into(),
                duration_secs: 900,
                justification: None,
            });
            record.local_port = Some(6543);
        }
        if let Some(file) = &mut record.file {
            file.path = "/data/orders.sqlite".into();
        } else {
            record.network = DatabaseNetwork::Private;
            record.via_host = Some(hosts[0].id.clone());
        }
        assert_eq!(
            Form::new(record.clone(), true, &hosts, window, cx)
                .read(cx)
                .unwrap(),
            record
        );
    }
    for kind in [DatabaseKind::CloudSql, DatabaseKind::Postgres] {
        let form = Form::new(new_database(kind), false, &hosts, window, cx);
        let user = form.checked_text(Field::User).map(|user| (user, 128));
        for (field, limit) in [(&form.name, 128), (&form.database, 63)].into_iter().chain(user) {
            let boundary = format!("{}🦀", "a".repeat(limit - 2));
            field.input.update(cx, |input, cx| {
                input.set_value("", window, cx);
                input.insert(boundary.clone(), window, cx);
                assert_eq!(input.value().as_ref(), boundary);
                input.insert("x", window, cx);
                assert_eq!(input.value().as_ref(), boundary);
            });
        }
    }
    let mut record = new_database(DatabaseKind::Postgres);
    let unfilled = Form::new(record.clone(), false, &[], window, cx);
    assert!(unfilled.read(cx).is_err());
    // A test takes a draft with no environment chosen yet; saving does not.
    assert_eq!(
        unfilled.read_for_test(cx).unwrap().environment,
        DatabaseEnvironment::Dev
    );
    record.name = "dbname=orders password=synthetic".into();
    let (core, directory) = lunport_service::desktop_core::sync_ui::isolated_sync_smoke().unwrap();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let handle = runtime.handle().clone();
    let target = record.server.as_mut().unwrap();
    target.host = "web-1".into();
    target.user = "frank".into();
    let expected = record.clone();
    let editor = cx.new(|cx| {
        let mut editor =
            DatabaseEditor::new(core.clone(), handle.clone(), None, hosts.clone(), window, cx);
        let form = Form::new(record, true, &editor.hosts, window, cx);
        editor.open_form(form, window, cx);
        editor
    });
    assert!(
        editor
            .read(cx)
            .form
            .as_ref()
            .unwrap()
            .name
            .input
            .read(cx)
            .value()
            .is_empty()
    );
    editor.read(cx).focus_handle(cx).focus(window);
    window.replace_root(cx, |window, cx| {
        gpui_component::Root::new(editor.clone(), window, cx)
    });
    window.on_next_frame(move |window, cx| {
        assert_eq!(
            editor.read(cx).form.as_ref().unwrap().read(cx).unwrap(),
            expected
        );
        println!("Rendered the native database editor and verified all four saved database forms.");
        window
            .spawn(cx, async move |cx| {
                helpers(&editor, core, handle, hosts, cx).await;
                cx.update(|window, cx| {
                    println!(
                        "Verified the connection URL, connection test and Cloud SQL instance picker in the native database editor."
                    );
                    crate::workspace::tunnels::smoke(window, cx);
                })
                .unwrap();
                drop((editor, runtime, directory));
            })
            .detach();
    });
}

async fn until(check: impl Fn(&App) -> bool, cx: &mut AsyncWindowContext) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !cx.update(|_, cx| check(cx)).unwrap() {
        assert!(
            Instant::now() < deadline,
            "The database editor smoke timed out"
        );
        cx.background_executor()
            .timer(Duration::from_millis(12))
            .await;
    }
}

/// A loopback port nothing listens on, so that a test ends at once without leaving this computer.
fn closed_port() -> u16 {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    listener.local_addr().unwrap().port()
}

async fn helpers(
    editor: &Entity<DatabaseEditor>,
    core: Arc<DesktopCore>,
    runtime: Handle,
    hosts: Vec<RouteHost>,
    cx: &mut AsyncWindowContext,
) {
    // A pasted URL fills the server fields, hands its password to the password field and leaves the URL field empty.
    let port = closed_port();
    let url =
        format!("postgresql://frank@127.0.0.1:{port}/orders?sslmode=disable&password=synthetic");
    cx.update(|window, cx| {
        editor.update(cx, |editor, cx| editor.smoke_paste_url(&url, window, cx))
    })
    .unwrap();
    until(|cx| editor.read(cx).smoke_url_filled(cx), cx).await;
    cx.update(|_, cx| {
        let view = editor.read(cx);
        let draft = view.form.as_ref().unwrap().read(cx).unwrap();
        let server = draft.server.as_ref().unwrap();
        assert_eq!(
            (server.host.as_str(), server.port, server.user.as_str()),
            ("127.0.0.1", port, "frank")
        );
        assert_eq!(server.tls, TlsMode::Disable);
        assert_eq!(draft.default_database, "orders");
        assert!(view.action == PasswordAction::Save);
        assert_eq!(view.password.read(cx).value().as_ref(), "synthetic");
    })
    .unwrap();
    next_frame(cx).await;

    // The test runs against the draft as the form holds it, and its result is dropped once the form holds another.
    cx.update(|_, cx| editor.update(cx, |editor, cx| editor.start_test(cx)))
        .unwrap();
    until(|cx| editor.read(cx).smoke_test_failure().is_some(), cx).await;
    next_frame(cx).await;
    cx.update(|window, cx| {
        let view = editor.read(cx);
        let line = view.smoke_test_failure().unwrap();
        assert!(
            line.starts_with("Could not reach the server: "),
            "unexpected test result {line}"
        );
        assert!(view.core.snapshot().unwrap().databases.is_empty());
        let database = view.form.as_ref().unwrap().database.input.clone();
        database.update(cx, |input, cx| input.set_value("warehouse", window, cx));
    })
    .unwrap();
    next_frame(cx).await;
    editor
        .read_with(cx, |view, _| assert!(view.smoke_test_idle()))
        .unwrap();

    #[cfg(debug_assertions)]
    {
        let rds = cx.update(|window, cx| {
            let rds = cx.new(|cx| {
                let mut editor = DatabaseEditor::new(core.clone(), runtime.clone(), None, hosts.clone(), window, cx);
                let mut draft = crate::connections::preview_rds();
                draft.database.server.as_mut().unwrap().user = "frank".into();
                draft.database.server.as_mut().unwrap().rds.as_mut().unwrap().ssm_instance = Some("i-0123456789abcdef0".into());
                editor.import_rds(draft, window, cx);
                editor
            });
            window.replace_root(cx, |window, cx| {
                gpui_component::Root::new(rds.clone(), window, cx)
            });
            rds
        }).unwrap();
        next_frame(cx).await;
        cx.update(|window,cx| {
            rds.update(cx, |editor,cx| {
                use lunport_service::desktop_core::sql::ports::{DatabaseLive, DatabaseView};
                editor.set_library(true, None);
                assert!(editor.syncs && editor.free_port().is_none());
                let mut existing = new_database(DatabaseKind::CloudSql);
                existing.local_port = Some(6543);
                let views = [DatabaseView {
                    database: existing, environment: DatabaseEnvironment::Dev, live: DatabaseLive::default(),
                    synced: true, removed: false, blocked: false, changed: false,
                }];
                editor.set_library(true, Some(&views));
                let proposed = editor.free_port().unwrap();
                assert_eq!(proposed, 6544);
                let form = editor.form.as_mut().unwrap();
                form.choose_environment(DatabaseEnvironment::Dev, window, cx);
                form.share(true, proposed, window, cx);
                form.rds.as_mut().unwrap().port.fill("6545", window, cx);
                editor.set_library(true, Some(&[]));
                let form = editor.form.as_mut().unwrap();
                let draft = form.read(cx).unwrap();
                let server = draft.server.as_ref().unwrap();
                assert!(server.host.contains(".cluster-ro-"));
                assert_eq!(server.tls, TlsMode::VerifyFull);
                assert_eq!(draft.local_port, Some(6545));
                assert!(draft.rds().unwrap().iam);
                assert_eq!(draft.rds().unwrap().ssm_instance.as_deref(), Some("i-0123456789abcdef0"));
                assert_eq!(form.aws_profile(&draft, cx).unwrap().as_deref(), Some("default"));
                let mut reopened = Form::new(draft.clone(), true, &hosts, window, cx);
                assert_eq!(reopened.read(cx).unwrap(), draft);
                std::mem::swap(form, &mut reopened);
                editor.apply_rds_inventory(crate::connections::preview_rds());
                let form = editor.form.as_mut().unwrap();
                assert_eq!(form.read(cx).unwrap(), draft);
                form.pick_endpoint(0, window, cx);
                form.rds.as_mut().unwrap().ssm = false;
                form.set_route(true,window,cx);
                form.route.update(cx, |route,cx| route.set_selected_value(&Some(hosts[0].id.clone()), window,cx));
                let via = form.read(cx).unwrap();
                assert!(via.server.as_ref().unwrap().host.contains(".cluster-"));
                assert_eq!(via.via_host.as_ref(), Some(&hosts[0].id));
                assert!(via.rds().unwrap().ssm_instance.is_none());
                form.set_route(false, window, cx);
                editor.set_iam(false, window, cx);
                let form = editor.form.as_ref().unwrap();
                let direct = form.read(cx).unwrap();
                assert!(direct.via_host.is_none());
                assert!(form.aws_profile(&direct, cx).unwrap().is_none());
                editor.password.update(cx, |input, cx| input.set_value("synthetic", window, cx));
                editor.set_iam(true, window, cx);
                assert!(editor.password.read(cx).value().is_empty());
                editor.start_test(cx);
                assert!(editor.smoke_test_idle() && editor.error.is_some());
            });
        }).unwrap();
        next_frame(cx).await;
        println!("Rendered RDS and verified endpoint selection, IAM, passwords, local ports and all three routes without AWS access.");
    }

    // A new Cloud SQL database opens at the instance list; picking an instance fills in where it is and how it is reached.
    let mut draft = new_database(DatabaseKind::CloudSql);
    draft.project = "acme-dev-654321".into();
    let instance = |name: &str, public_ip, iam_authentication| InstanceSummary {
        name: name.into(),
        region: "asia-east1".into(),
        database_version: "POSTGRES_16".into(),
        public_ip,
        private_ip: true,
        iam_authentication,
    };
    let cloud = cx
        .update(|window, cx| {
            let cloud = cx.new(|cx| {
                let mut editor =
                    DatabaseEditor::new(core, runtime, None, hosts.clone(), window, cx);
                let form = Form::new(draft, false, &editor.hosts, window, cx);
                editor.open_form(form, window, cx);
                editor.smoke_list_instances(
                    "acme-dev-654321",
                    ProjectInstances {
                        instances: vec![
                            instance("orders", false, true),
                            instance("reports", true, false),
                        ],
                        jump_hosts: vec![hosts[0].id.clone()],
                    },
                );
                editor
            });
            window.replace_root(cx, |window, cx| {
                gpui_component::Root::new(cloud.clone(), window, cx)
            });
            cloud
        })
        .unwrap();
    next_frame(cx).await;
    cx.update(|window, cx| {
        cloud.update(cx, |editor, cx| {
            // An instance without IAM sign-in is listed but cannot be picked.
            editor.pick_instance(1, window, cx);
            let unpicked = editor.form.as_ref().unwrap().read_for_test(cx).unwrap();
            assert!(unpicked.instance.is_empty());
            editor.pick_instance(0, window, cx);
        })
    })
    .unwrap();
    next_frame(cx).await;
    cloud
        .read_with(cx, |editor, cx| {
            let picked = editor.form.as_ref().unwrap().read_for_test(cx).unwrap();
            assert_eq!(
                (
                    picked.project.as_str(),
                    picked.region.as_str(),
                    picked.instance.as_str()
                ),
                ("acme-dev-654321", "asia-east1", "orders")
            );
            assert_eq!(picked.name, "orders");
            assert_eq!(picked.default_database, "postgres");
            assert_eq!(picked.via_host.as_deref(), Some(hosts[0].id.as_str()));
            assert_eq!(picked.network, DatabaseNetwork::Private);
        })
        .unwrap();
}
