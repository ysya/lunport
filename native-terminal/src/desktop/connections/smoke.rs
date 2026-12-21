//! Exercise the launcher and Workspace using synthetic terminal and database targets.
use super::*;
use std::time::{Duration, Instant};

pub(crate) fn run(window: &mut Window, cx: &mut App, next: fn(&mut Window, &mut App)) {
    let first_window = window.window_handle();
    cx.spawn(async move |cx| {
        let deadline = Instant::now() + Duration::from_secs(15);
        let display = Some(mapped_display(first_window, deadline, cx).await);
        let tmux = Open::Host("web-1".into(), true);
        let showing = |action: &Open, cx: &App| {
            let (_, workspace) = cx.global::<Windows>().workspace.as_ref().unwrap();
            workspace.upgrade().unwrap().read(cx).showing_fixture(action)
        };
        cx.update(|cx| {
            show_workspace(tmux.clone(), display, cx).unwrap();
            assert!(showing(&tmux, cx));
        }).unwrap();
        cx.update(|cx| open(display, cx)).unwrap();
        let (launcher, view) = loop {
            assert!(Instant::now() < deadline, "Connections did not load its fixture catalog");
            let ready = cx.update(|cx| {
                let (launcher, view) = cx.global::<Windows>().connections.clone()?;
                let view = view.upgrade()?;
                view.read(cx).entries.as_ref()?;
                launcher.update(cx, |_, w, cx| w.display(cx)).ok().flatten()?;
                Some((launcher, view))
            }).unwrap();
            if let Some(ready) = ready { break ready; }
            cx.background_executor().timer(Duration::from_millis(12)).await;
        };
        #[cfg(debug_assertions)]
        aws::smoke(&view, launcher, cx);
        let enter = gpui::Keystroke::parse("enter").unwrap();
        // Open the actual dropdown and paint it before selecting a destination.
        let select = launcher.update(cx, |_, window, cx| {
            view.update(cx, |v, cx| {
                let entries = v.entries.as_mut().unwrap();
                entries.editable = true;
                for (id, name, parent, path) in [
                    ("dev", "Dev", None, "Dev"),
                    ("dev-web", "Web", Some("dev"), "Dev / Web"),
                    ("prod", "Prod", None, "Prod"),
                    ("prod-web", "Web", Some("prod"), "Prod / Web"),
                ] {
                    entries.groups.push(GroupRow {
                        id: id.into(), name: name.into(), parent: parent.map(str::to_owned), path: path.into(), hosts: 0,
                    });
                }
                v.open_organize(vec!["web-1".into()], hosts::Kind::Move, window, cx);
                let hosts::Change::Move(select) = &v.organize.as_ref().unwrap().change else { unreachable!() };
                select.clone()
            })
        }).unwrap();
        // Filtering leaves a different row at the same index. The destination follows the ID.
        for key in ["enter", "p", "r", "o", "d", "down", "enter"] {
            launcher.update(cx, |_, window, cx| {
                window.draw(cx).clear();
                window.dispatch_keystroke(gpui::Keystroke::parse(key).unwrap(), cx);
            }).unwrap();
        }
        // Cancelling a second search keeps both the confirmed label and its destination.
        for key in ["enter", "backspace", "backspace", "backspace", "backspace", "d", "e", "v", "escape"] {
            launcher.update(cx, |_, window, cx| {
                window.draw(cx).clear();
                window.dispatch_keystroke(gpui::Keystroke::parse(key).unwrap(), cx);
            }).unwrap();
        }
        launcher.update(cx, |_, window, cx| {
            use gpui_component::select::SelectItem;
            assert_eq!(select.read(cx).selected_item().unwrap().title().as_ref(), "Prod / Web");
            assert_eq!(select.read(cx).selected_value().unwrap().id.as_deref(), Some("prod-web"));
            window.draw(cx).clear();
            window.dispatch_keystroke(gpui::Keystroke::parse("escape").unwrap(), cx);
            assert!(view.read(cx).organize.is_none());
            view.update(cx, |v, cx| {
                v.open_organize(vec!["web-1".into()], hosts::Kind::MoveTo(Some("dev-web".into())), window, cx);
                let hosts::Change::Move(select) = &v.organize.as_ref().unwrap().change else { unreachable!() };
                assert_eq!(select.read(cx).selected_value().unwrap().id.as_deref(), Some("dev-web"));
                v.close_organize(cx);
            });
        }).unwrap();
        view.update(cx, |v, cx| {
            let entries = v.entries.as_mut().unwrap();
            entries.groups.clear();
            entries.editable = false;
            cx.notify();
        }).unwrap();
        launcher.update(cx, |_, window, cx| {
            assert_eq!(window.display(cx).map(|d| d.id()), display);
            view.update(cx, |v, cx| {
                v.search.update(cx, |input, cx| {
                    input.set_value("ORDERS postgre", window, cx);
                    input.focus(window, cx);
                });
                assert!(v.search_action(cx).is_none(), "Host page search must not select a database");
            });
            assert!(window.dispatch_keystroke(enter.clone(), cx));
        }).unwrap();
        assert!(cx.update(|cx| showing(&tmux, cx)).unwrap());
        launcher.update(cx, |_, window, cx| {
            view.update(cx, |v, cx| {
                v.search.update(cx, |input, cx| input.set_value("WEB-1", window, cx));
                v.scope = Scope::NeedsAttention;
                assert!(v.search_action(cx).is_none(), "A ready host is outside Needs attention");
            });
            assert!(window.dispatch_keystroke(enter.clone(), cx));
        }).unwrap();
        assert!(cx.update(|cx| showing(&tmux, cx)).unwrap());
        launcher.update(cx, |_, window, cx| {
            view.update(cx, |v, cx| {
                v.scope = Scope::All;
                v.selecting = true;
                assert!(v.search_action(cx).is_none(), "Search must not open a host during batch selection");
                v.selecting = false;
                v.compact_browse_open = true;
                assert!(v.search_action(cx).is_none(), "Search must not open a host behind Browse");
                v.compact_browse_open = false;
                assert!(matches!(v.search_action(cx), Some(Open::Host(id, false)) if id == "web-1"));
            });
            assert!(window.dispatch_keystroke(enter, cx));
        }).unwrap();
        // A host the editor just created is chosen and shown, whatever the page was narrowed to.
        launcher.update(cx, |_, window, cx| {
            view.update(cx, |v, cx| {
                v.search.update(cx, |input, cx| input.set_value("orders", window, cx));
                v.scope = Scope::NeedsAttention;
                v.selected = None;
                v.reveal = Some("web-1".into());
                v.reveal_created(window, cx);
                assert!(v.reveal.is_none());
                assert_eq!(v.selected.as_deref(), Some("web-1"));
                let query = v.query(cx);
                assert!(query.is_empty(), "The search that hid the new host is cleared");
                let shown = v.entries.as_ref().unwrap().visible_hosts(&v.scope, &query);
                assert!(shown.iter().any(|(_, host)| host.id == "web-1"), "The new host is in the collection shown");
            });
        }).unwrap();
        cx.update(|cx| {
            let (handle, _) = cx.global::<Windows>().workspace.clone().unwrap();
            assert!(handle == first_window);
            assert!(showing(&Open::Host("web-1".into(), false), cx));
            handle.update(cx, |_, window, _| window.remove_window()).unwrap();
        }).unwrap();
        cx.update(|cx| {
            assert!(cx.windows().contains(&launcher));
            assert!(!cx.windows().contains(&first_window));
            launcher.update(cx, |_, w, cx| w.dispatch_action(Box::new(ShowWorkspace), cx)).unwrap();
        }).unwrap();
        let action = Open::Database(databases::smoke_database().id);
        let reopened = cx.update(|cx| {
            let (handle, _) = cx.global::<Windows>().workspace.clone().unwrap();
            assert!(handle != first_window && cx.windows().contains(&handle));
            assert!(!settings::close_workspace_on_last_tab(cx));
            show_workspace(action.clone(), display, cx).unwrap();
            handle
        }).unwrap();
        mapped_display(reopened, deadline, cx).await;
        close_tab(reopened, cx).await;
        cx.update(|cx| {
            assert!(cx.windows().contains(&reopened));
            assert!(!showing(&action, cx));
            settings::smoke_close_workspace(true, cx);
            show_workspace(action.clone(), display, cx).unwrap();
            show_workspace(tmux.clone(), display, cx).unwrap();
        }).unwrap();
        close_tab(reopened, cx).await;
        assert!(cx.update(|cx| showing(&action, cx)).unwrap());
        close_tab(reopened, cx).await;
        let only = cx.update(|cx| {
            assert!(cx.windows().contains(&launcher));
            assert!(!cx.windows().contains(&reopened));
            show_workspace(action.clone(), display, cx).unwrap();
            launcher.update(cx, |_, w, _| w.remove_window()).unwrap();
            cx.global::<Windows>().workspace.as_ref().unwrap().0
        }).unwrap();
        mapped_display(only, deadline, cx).await;
        close_tab(only, cx).await;
        let (handle, workspace, launcher) = cx.update(|cx| {
            assert!(!cx.windows().contains(&only));
            let launcher = cx.global::<Windows>().connections.as_ref().unwrap().0;
            assert!(cx.windows().contains(&launcher));
            settings::smoke_close_workspace(false, cx);
            show_workspace(action.clone(), display, cx).unwrap();
            let (handle, workspace) = cx.global::<Windows>().workspace.clone().unwrap();
            (handle, workspace, launcher)
        }).unwrap();
        println!("Verified last-tab behavior with both settings and returned to Connections from the last window.");
        assert_eq!(Some(mapped_display(handle, deadline, cx).await), display);
        handle.update(cx, |_, window, cx| {
            assert!(workspace.upgrade().unwrap().read(cx).showing_fixture(&action));
            window.on_next_frame(move |window,cx| next(window,cx));
            window.refresh();
        }).unwrap();
        launcher.update(cx,|_,window,_|window.remove_window()).unwrap();
        println!("Searched visible Connections hosts, routed database, SSH and tmux selections to Workspace, and reopened it after closing its window.");
    }).detach();
}

async fn close_tab(handle: AnyWindowHandle, cx: &mut gpui::AsyncApp) {
    // The newly selected tab installs its focus path when the window paints.
    for _ in 0..2 {
        let (drawn, ready) = async_channel::bounded(1);
        handle.update(cx, |_, w, _| {
            w.on_next_frame(move |_, _| drawn.try_send(()).unwrap());
            w.refresh();
        }).unwrap();
        ready.recv().await.unwrap();
    }
    handle.update(cx, |_, w, cx| {
        let key = if cfg!(target_os = "macos") { "cmd-w" } else { "ctrl-shift-w" };
        assert!(w.dispatch_keystroke(gpui::Keystroke::parse(key).unwrap(), cx));
    }).unwrap();
}

// Wayland assigns the output after configuring and mapping the new surface.
async fn mapped_display(handle: AnyWindowHandle, deadline: Instant, cx: &mut gpui::AsyncApp) -> DisplayId {
    loop {
        if let Some(display) = handle.update(cx, |_, w, cx| w.display(cx).map(|d| d.id())).unwrap() {
            return display;
        }
        assert!(Instant::now() < deadline, "The compositor did not place the workspace on a display");
        cx.background_executor().timer(Duration::from_millis(12)).await;
    }
}
