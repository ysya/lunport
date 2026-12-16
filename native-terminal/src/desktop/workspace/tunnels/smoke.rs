use super::*;
use gpui::{App, Focusable};

pub(in super::super) fn smoke(window: &mut Window, cx: &mut App) {
    let (core, directory) = lunport_service::desktop_core::sync_ui::isolated_sync_smoke().unwrap();
    let document = cx.new(|cx| TunnelDocument::new(core, cx));
    window.replace_root(cx, |window, cx| {
        gpui_component::Root::new(document.clone(), window, cx)
    });
    window.on_next_frame(move |window, cx| {
        let hosts = vec![("00000000000000d1".to_owned(), "web-1".to_owned())];
        let mut rule = form::new_rule();
        rule.host_id = hosts[0].0.clone();
        rule.name = "Orders".into();
        document.update(cx, |v, cx| {
            let f = Form::new(Some(rule.clone()), &hosts, window, cx);
            assert_eq!(f.read(cx).unwrap(), rule);
            assert!(f.unchanged(cx));
            window.focus(&f.kind.focus_handle(cx));
            v.form = Some(f);
            cx.notify();
        });
        window.on_next_frame(move |window, cx| {
            let closed = window.focused(cx).unwrap();
            window.dispatch_keystroke(gpui::Keystroke::parse("enter").unwrap(), cx);
            window.on_next_frame(move |window, cx| {
                let kind = &document.read(cx).form.as_ref().unwrap().kind;
                assert_ne!(kind.focus_handle(cx), closed);
                assert!(kind.focus_handle(cx).contains_focused(window, cx));
                println!("Rendered the SSH tunnel manager and opened the forwarding type menu.");
                crate::workspace::host_files::smoke(window, cx);
                drop(directory);
            });
        });
    });
}
