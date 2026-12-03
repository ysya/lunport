use super::*;
use gpui::App;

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
            v.form = Some(f);
            cx.notify();
        });
        window.on_next_frame(move |window, cx| {
            println!("Rendered the SSH tunnel manager and its native forwarding rule editor.");
            crate::workspace::host_files::smoke(window, cx);
            drop(directory);
        });
    });
}
