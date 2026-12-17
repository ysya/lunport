//! Exercise the host and key forms on an isolated library without submitting credentials or opening SSH.
use super::*;
use lunport_service::desktop_core::groups::GroupMove;
use std::time::{Duration, Instant};

pub(in super::super) fn smoke(window: &mut Window, cx: &mut App) {
    let (core, dir) = lunport_service::desktop_core::sync_ui::isolated_sync_smoke().unwrap();
    // A connection check runs on this runtime's own worker thread.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(1)
        .enable_all()
        .build()
        .unwrap();
    let handle = runtime.handle().clone();
    let snapshot = core.snapshot().unwrap();
    let editor = cx.new(|cx| {
        RecordsEditor::new(
            core.clone(),
            handle.clone(),
            Edit::NewHost(None),
            &snapshot,
            window,
            cx,
        )
    });
    editor.update(cx, |view, cx| {
        let Fields {
            alias,
            hostname,
            key,
            ..
        } = &view.fields;
        hostname.update(cx, |i, cx| i.set_value("web-1.example.com", window, cx));
        assert_eq!(
            view.prepare(cx).err().as_deref(),
            Some("Enter a valid alias without spaces.")
        );
        alias.update(cx, |i, cx| i.set_value("web-1", window, cx));
        key.update(cx, |s, cx| {
            s.set_selected_index(Some(IndexPath::new(1)), window, cx)
        });
        let details = view.details.as_ref().expect("host details");
        details
            .tags
            .update(cx, |i, cx| i.set_value("prod, web", window, cx));
        details
            .notes
            .update(cx, |i, cx| i.set_value("Primary web host", window, cx));
        assert!(view.password_visible(cx));
        let Ok(Save::Create(
            _,
            details,
            HostAuthentication::Password,
            PasswordChange::Keep,
            None,
            None,
        )) =
            view.prepare(cx)
        else {
            panic!("expected a new password host")
        };
        assert_eq!(details.tags, ["prod", "web"]);
        assert_eq!(details.notes, "Primary web host");
        alias.update(cx, |field, cx| field.set_value("", window, cx));
    });
    window.replace_root(cx, |window, cx| {
        gpui_component::Root::new(editor.clone(), window, cx)
    });
    editor.read(cx).focus_handle(cx).focus(window);
    window.on_next_frame(move |window, cx| {
        let save = if cfg!(target_os = "macos") { "cmd-s" } else { "ctrl-s" };
        assert!(window.dispatch_keystroke(gpui::Keystroke::parse(save).unwrap(), cx));
        assert_eq!(editor.read(cx).error.as_deref(), Some("Enter a valid alias without spaces."));
        println!("Verified the host save shortcut validates the form from a focused text field.");
        saved_host(handle, window, cx, move |window, cx| {
            crate::workspace::database_editor::smoke(window, cx);
            drop((dir, runtime));
        });
    });
}

fn grouped_creation(
    core: Arc<DesktopCore>,
    runtime: tokio::runtime::Handle,
    snapshot: &LibrarySnapshot,
    group: &GroupView,
    window: &mut Window,
    cx: &mut App,
) {
    let editor = cx.new(|cx| RecordsEditor::new(
        core.clone(),
        runtime,
        Edit::NewHost(Some(group.group.id.clone())),
        snapshot,
        window,
        cx,
    ));
    editor.update(cx, |editor, cx| {
        let Fields { alias, hostname, key, user, port } = &editor.fields;
        alias.update(cx, |field, cx| field.set_value("web-3", window, cx));
        hostname.update(cx, |field, cx| field.set_value("web-3.example.com", window, cx));
        user.update(cx, |field, cx| field.set_value("invalid user", window, cx));
        port.update(cx, |field, cx| field.set_value("invalid", window, cx));
        let fields = editor.details.as_mut().unwrap();
        assert!(fields.inherits(InheritedField::User));
        fields.inherit.push(InheritedField::Port);
        let prepared = editor.prepare(cx).unwrap();
        let Save::Create(draft, ..) = &prepared else {
            panic!("expected host creation");
        };
        assert!(draft.user.is_empty());
        assert_eq!(draft.port, 22);
        assert_eq!(user.read(cx).value().as_ref(), "invalid user");
        assert_eq!(port.read(cx).value().as_ref(), "invalid");
        let SaveOutcome::Connect(id) = prepared.save(&core, true).unwrap() else {
            panic!("expected a connection request for the saved host");
        };
        let saved = core.snapshot().unwrap();
        let host = saved.hosts.iter().find(|host| host.id == id).unwrap();
        assert_eq!(host.group_id.as_deref(), Some(group.group.id.as_str()));
        assert_eq!(host.effective_user, "ops");
        assert_eq!(host.draft.alias, "web-3");
        assert!(host.ready);

        alias.update(cx, |field, cx| field.set_value("web-4", window, cx));
        key.update(cx, |select, cx| select.set_selected_index(Some(IndexPath::new(1)), window, cx));
        let Save::Create(draft, details, auth, _, route, group) = editor.prepare(cx).unwrap() else {
            panic!("expected host creation");
        };
        let change = || PasswordChange::Set(HostPasswordValue::new("fixture".into()));
        let failed = Save::Create(draft, details, auth, change(), route, group).save(&core, true).unwrap();
        let SaveOutcome::PasswordRetry(target) = failed else {
            panic!("the isolated keychain should refuse the write");
        };
        let id = target.host_id().to_owned();
        let retry = Save::Retry(target, change()).save(&core, true).unwrap();
        assert!(matches!(retry, SaveOutcome::PasswordRetry(target) if target.host_id() == id));
        let snapshot = core.snapshot().unwrap();
        assert_eq!(snapshot.hosts.iter().filter(|host| host.draft.alias == "web-4").count(), 1);
        assert!(snapshot.hosts.iter().any(|host| host.id == id));
    });
}

/// A saved host in a Group with a jump host, tags and notes, from a library held in memory. Its check stops at
/// the jump host and opens no connection.
fn saved_host(
    runtime: tokio::runtime::Handle,
    window: &mut Window,
    cx: &mut App,
    next: impl FnOnce(&mut Window, &mut App) + 'static,
) {
    let (core, dir) = lunport_service::desktop_core::isolated_mutable_hosts_smoke().unwrap();
    let library = core.snapshot().unwrap();
    let groups: Vec<_> = library.groups.ordered();
    let names: Vec<_> = groups
        .iter()
        .map(|(_, group)| group.group.payload.name.as_str())
        .collect();
    assert_eq!(names, ["Operations", "Development"]);
    assert!(library.groups.can_move(groups[0].1, GroupMove::Down));
    assert!(!library.groups.can_move(groups[0].1, GroupMove::Up));
    grouped_creation(core.clone(), runtime.clone(), &library, groups[0].1, window, cx);
    let host = library
        .hosts
        .iter()
        .find(|host| host.draft.alias == "web-2")
        .unwrap();
    let saved = host.details.clone();
    assert_eq!(saved.tags, ["prod", "web"]);
    let editor = cx.new(|cx| {
        RecordsEditor::new(
            core.clone(),
            runtime,
            Edit::Host(Box::new(host.clone())),
            &library,
            window,
            cx,
        )
    });
    editor.update(cx, |view, cx| {
        let details = view.details.as_mut().expect("host details");
        assert!(details.unchanged(cx));
        details.inherit.push(InheritedField::User);
        let Ok(Save::Host(Some(_), draft, details, HostAuthentication::Keep, _, None)) =
            view.prepare(cx)
        else {
            panic!("expected the saved host")
        };
        assert_eq!(draft.user, "frank");
        assert_eq!(details.inherit, [InheritedField::User]);
        assert_eq!(details.jump, saved.jump);
        view.check_connection(cx);
    });
    window.replace_root(cx, |window, cx| {
        gpui_component::Root::new(editor.clone(), window, cx)
    });
    window
        .spawn(cx, async move |cx| {
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                let found = editor
                    .read_with(cx, |view, _| {
                        assert!(view.check.error.is_none(), "{:?}", view.check.error);
                        view.check.outcome.clone()
                    })
                    .unwrap();
                if let Some(found) = found {
                    assert!(found.via_jump && found.label == "Uses a jump host");
                    break;
                }
                assert!(Instant::now() < deadline, "the check did not finish");
                cx.background_executor()
                    .timer(Duration::from_millis(12))
                    .await;
            }
            crate::workspace::smoke::next_frame(cx).await;
            cx.update(|window, cx| {
                println!("Rendered a saved host with its Group default, jump host, tags, notes and connection check on an isolated library.");
                next(window, cx);
                drop(dir);
            })
            .unwrap();
        })
        .detach();
}
