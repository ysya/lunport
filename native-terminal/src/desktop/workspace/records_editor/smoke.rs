//! Exercise both create forms on an isolated library without submitting credentials or opening SSH.
use super::*;
pub(in super::super) fn smoke(window: &mut Window, cx: &mut App) {
    let (core, dir) = lunport_service::desktop_core::sync_ui::isolated_sync_smoke().unwrap();
    let snapshot = core.snapshot().unwrap();
    let editor =
        cx.new(|cx| RecordsEditor::new(core.clone(), Edit::NewHost, &snapshot, window, cx));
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
        alias.update(cx, |i, cx| i.set_value("web-1", window, cx));
        hostname.update(cx, |i, cx| i.set_value("web-1.example.com", window, cx));
        key.update(cx, |s, cx| {
            s.set_selected_index(Some(IndexPath::new(1)), window, cx)
        });
        assert!(view.password_visible(cx));
        assert!(matches!(
            view.prepare(cx),
            Ok(Save::Host(
                None,
                _,
                HostAuthentication::Password,
                PasswordChange::Keep
            ))
        ));
    });
    window.replace_root(cx, |window, cx| {
        gpui_component::Root::new(editor.clone(), window, cx)
    });
    window.on_next_frame(move|window,cx|{
        let key=cx.new(|cx|RecordsEditor::new(core,Edit::NewKey,&snapshot,window,cx));
        key.update(cx,|v,cx|{
            let Fields::Key(name)=&v.fields else{panic!("expected key")};
            name.update(cx,|i,cx|i.set_value("fixture",window,cx));
            assert!(matches!(v.prepare(cx),Ok(Save::GenerateKey(_,_,KeyAlgorithm::Ed25519,_,None))));
        });
        window.replace_root(cx,|window,cx|gpui_component::Root::new(key,window,cx));
        window.on_next_frame(move|window,cx|{
            println!("Rendered native SSH password authentication and key generation on an isolated library.");
            crate::workspace::database_editor::smoke(window,cx);drop(dir);
        });
    });
}
