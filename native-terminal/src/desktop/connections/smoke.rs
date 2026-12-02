//! Exercise the launcher and Workspace using synthetic terminal and database targets.
use super::*;
use std::time::{Duration, Instant};

pub(crate) fn run(window: &mut Window, cx: &mut App, next: fn(&mut Window, &mut App)) {
    let first_window = window.window_handle();
    let display = window.display(cx).map(|d| d.id());
    open(display, cx);
    cx.spawn(async move |cx| {
        let deadline = Instant::now() + Duration::from_secs(15);
        let (launcher, view) = loop {
            assert!(Instant::now() < deadline, "Connections did not load its fixture catalog");
            let ready = cx.update(|cx| {
                let (launcher, view) = cx.global::<Windows>().connections.clone()?;
                let view = view.upgrade()?;
                view.read(cx).entries.as_ref()?;
                Some((launcher, view))
            }).unwrap();
            if let Some(ready) = ready { break ready; }
            cx.background_executor().timer(Duration::from_millis(12)).await;
        };
        launcher.update(cx, |_, window, cx| {
            assert_eq!(window.display(cx).map(|d|d.id()), display);
            view.update(cx, |v,cx| {
                v.search.update(cx,|input,cx|input.set_value("ORDERS postgre",window,cx));
                assert!(matches!(v.first(cx),Some(Open::Database(_))));
            });
            assert!(window.dispatch_keystroke(gpui::Keystroke::parse("enter").unwrap(),cx));
        }).unwrap();
        cx.update(|cx| {
            let (handle, view) = cx.global::<Windows>().workspace.clone().unwrap();
            assert!(handle == first_window);
            assert!(view.upgrade().unwrap().read(cx).showing_fixture(&Open::Database(databases::smoke_database().id)));
            for action in [Open::Host("web-1".into(),false), Open::Host("web-1".into(),true)] {
                show_workspace(action.clone(), display, cx).unwrap();
                assert!(view.upgrade().unwrap().read(cx).showing_fixture(&action));
            }
            handle.update(cx, |_, window, _| window.remove_window()).unwrap();
        }).unwrap();
        cx.update(|cx| {
            assert!(cx.windows().contains(&launcher));
            assert!(!cx.windows().contains(&first_window));
            let action = Open::Database(databases::smoke_database().id);
            show_workspace(action.clone(),display,cx).unwrap();
            let (handle, workspace) = cx.global::<Windows>().workspace.clone().unwrap();
            assert!(handle != first_window);
            handle.update(cx, |_, window, cx| {
                assert_eq!(window.display(cx).map(|d|d.id()), display);
                assert!(workspace.upgrade().unwrap().read(cx).showing_fixture(&action));
                window.on_next_frame(move |window,cx| next(window,cx));
                window.refresh();
            }).unwrap();
            launcher.update(cx,|_,window,_|window.remove_window()).unwrap();
            println!("Searched Connections, routed database, SSH and tmux selections to one Workspace, and reopened it after closing its window.");
        }).unwrap();
    }).detach();
}
