//! Exercise the same form rendered by the database editor using only synthetic records.
use super::{Form, TYPES};
use gpui::{App, Focusable, Window, prelude::*};
use lunport_service::desktop_core::database_editor::*;

pub(in super::super::super) fn smoke(window: &mut Window, cx: &mut App) {
    let hosts: Vec<(String, String)> = vec![("00000000000000d1".into(), "web-1".into())];
    for (_, kind) in TYPES {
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
            record.via_host = Some(hosts[0].0.clone());
        }
        assert_eq!(
            Form::new(record.clone(), true, &hosts, window, cx)
                .read(cx)
                .unwrap(),
            record
        );
    }
    let mut record = new_database(DatabaseKind::Postgres);
    assert!(
        Form::new(record.clone(), false, &[], window, cx)
            .read(cx)
            .is_err()
    );
    record.name = "dbname=orders password=synthetic".into();
    let (core, directory) = lunport_service::desktop_core::sync_ui::isolated_sync_smoke().unwrap();
    let target = record.server.as_mut().unwrap();
    target.host = "web-1".into();
    target.user = "frank".into();
    let expected = record.clone();
    let editor = cx.new(|cx| {
        let mut editor = super::super::DatabaseEditor::new(core, None, hosts, window, cx);
        editor.form = Some(Form::new(record, true, &editor.hosts, window, cx));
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
        crate::workspace::tunnels::smoke(window, cx);
        drop(directory);
    });
}
