//! Exercise the host and key forms on an isolated library without submitting credentials or opening SSH.
use super::*;
use lunport_service::desktop_core::groups::GroupMove;

pub(in super::super) fn smoke(window: &mut Window, cx: &mut App) {
    let (core, dir) = lunport_service::desktop_core::sync_ui::isolated_sync_smoke().unwrap();
    let snapshot = core.snapshot().unwrap();
    let editor = cx.new(|cx| {
        RecordsEditor::new(core.clone(), Edit::NewHost, &snapshot, window, cx)
    });
    editor.update(cx, |view, cx| {
        let Fields::Host {
            alias,
            hostname,
            key,
            ..
        } = &view.fields
        else {
            panic!("expected host")
        };
        hostname.update(cx, |i, cx| i.set_value("web-1.example.com", window, cx));
        assert_eq!(
            view.prepare(cx).err(),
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
        let Ok(Save::Host(None, _, details, HostAuthentication::Password, PasswordChange::Keep)) =
            view.prepare(cx)
        else {
            panic!("expected a new password host")
        };
        assert_eq!(details.tags, ["prod", "web"]);
        assert_eq!(details.notes, "Primary web host");
    });
    window.replace_root(cx, |window, cx| {
        gpui_component::Root::new(editor.clone(), window, cx)
    });
    window.on_next_frame(move|window,cx|{
        let key=cx.new(|cx|RecordsEditor::new(core.clone(),Edit::NewKey,&snapshot,window,cx));
        key.update(cx,|v,cx|{
            let Fields::Key(name)=&v.fields else{panic!("expected key")};
            name.update(cx,|i,cx|i.set_value("fixture",window,cx));
            assert!(matches!(v.prepare(cx),Ok(Save::GenerateKey(_,_,KeyAlgorithm::Ed25519,_,None))));
        });
        window.replace_root(cx,|window,cx|gpui_component::Root::new(key,window,cx));
        window.on_next_frame(move|window,cx|{
            println!("Rendered native SSH password authentication and key generation on an isolated library.");
            saved_host(window, cx, move |window, cx| {
                crate::workspace::database_editor::smoke(window, cx);
                drop(dir);
            });
        });
    });
}

/// A saved host in a Group with a jump host, tags and notes, from a library held in memory.
fn saved_host(
    window: &mut Window,
    cx: &mut App,
    next: impl FnOnce(&mut Window, &mut App) + 'static,
) {
    let (core, dir) = lunport_service::desktop_core::isolated_hosts_smoke().unwrap();
    let library = core.snapshot().unwrap();
    let groups: Vec<_> = library.groups.ordered();
    let names: Vec<_> = groups
        .iter()
        .map(|(_, group)| group.group.payload.name.as_str())
        .collect();
    assert_eq!(names, ["Operations", "Development"]);
    assert!(library.groups.can_move(groups[0].1, GroupMove::Down));
    assert!(!library.groups.can_move(groups[0].1, GroupMove::Up));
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
        let Ok(Save::Host(Some(_), draft, details, HostAuthentication::Keep, _)) = view.prepare(cx)
        else {
            panic!("expected the saved host")
        };
        assert_eq!(draft.user, "frank");
        assert_eq!(details.inherit, [InheritedField::User]);
        assert_eq!(details.jump, saved.jump);
    });
    window.replace_root(cx, |window, cx| {
        gpui_component::Root::new(editor.clone(), window, cx)
    });
    window
        .spawn(cx, async move |cx| {
            crate::workspace::smoke::next_frame(cx).await;
            editor
                .read_with(cx, |view, cx| {
                    assert!(view.details.as_ref().is_some_and(|d| !d.unchanged(cx)))
                })
                .unwrap();
            cx.update(|window, cx| {
                println!("Rendered a saved host with its Group default, jump host, tags and notes on an isolated library.");
                next(window, cx);
                drop(dir);
            })
            .unwrap();
        })
        .detach();
}
