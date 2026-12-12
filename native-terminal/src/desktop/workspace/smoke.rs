use super::*;

pub(super) async fn next_frame(cx: &mut gpui::AsyncWindowContext) {
    let (send, receive) = async_channel::bounded(1);
    cx.update(|window, _| window.refresh()).unwrap();
    cx.on_next_frame(move |_, _| {
        let _ = send.try_send(());
    });
    receive.recv().await.unwrap();
}

pub(super) async fn press(key: &str, cx: &mut gpui::AsyncWindowContext) {
    cx.update(|window, cx| {
        assert!(
            window.dispatch_keystroke(gpui::Keystroke::parse(key).unwrap(), cx),
            "unhandled key {key}"
        );
    })
    .unwrap();
    // A newly focused text field installs its platform input handler while painting.
    next_frame(cx).await;
    next_frame(cx).await;
}

impl Workspace {
    #[cfg(all(debug_assertions, feature = "owned-core"))]
    pub(crate) fn smoke_palette_open(&self) -> bool {
        self.palette.is_some()
    }

    pub(crate) fn smoke(&self, window: &mut Window, cx: &mut Context<Self>) {
        cx.on_next_frame(window, |this, window, cx| {
            this.open_database(&databases::smoke_database().id, window, cx);
            let db = this.layout.active;
            this.open_shell("web-1", window, cx);
            let id = this.layout.active;
            this.receive(id, 0, Event::Opened, cx);
            this.receive(id, 0, Event::Output("web-1 中文".as_bytes().to_vec()), cx);
            this.dock(id, window, cx);
            assert_eq!(this.layout.active, db);
            let workspace = cx.weak_entity();
            window.spawn(cx, async move |cx| {
                next_frame(cx).await;
                for key in ["k", "tab", "shift-tab", "ctrl-c", "enter"] { press(key, cx).await; }
                let entity = workspace.update(cx, |this, cx| {
                    let shell = this.shell(id).unwrap();
                    let entity = shell.view.entity_id();
                    assert!(matches!(shell.port.session.borrow().as_ref(), Some(ShellLink::Fixture(input)) if input == b"k\t\x1b[Z\x03\r"));
                    assert_ne!(shell.port.dimensions.get(), (80, 24));
                    this.receive(id, 0, Event::Ended("Disconnected".into()), cx);
                    entity
                }).unwrap();

                press("enter", cx).await;
                cx.update(|window, cx| workspace.update(cx, |this, cx| {
                    let shell = this.shell(id).unwrap();
                    assert_eq!(shell.attempt, 1);
                    assert_eq!(shell.view.entity_id(), entity);
                    assert_eq!(this.layout.active, db);
                    assert_eq!(this.layout.docked, Some(id));
                    assert!(shell.view.read(cx).is_focused(window));
                    this.receive(id, 0, Event::Opened, cx);
                    this.receive(id, 0, Event::Ended("Stale event".into()), cx);
                    this.receive(id, 0, Event::Output(b"web-1".to_vec()), cx);
                    assert!(!this.shell(id).unwrap().port.ready.get());
                    assert!(!this.shell(id).unwrap().ended);
                    this.receive(id, 1, Event::Opened, cx);
                    this.receive(id, 1, Event::Output(b"web-1".to_vec()), cx);
                }).unwrap()).unwrap();
                Workspace::smoke_reconnect(&workspace, id, entity, cx).await;

                let find = if cfg!(target_os = "macos") { "cmd-f" } else { "ctrl-f" };
                for key in [find, "w", "e", "b"] { press(key, cx).await; }
                for (key, index) in [(None, 1), (Some("enter"), 2), (Some("shift-enter"), 1)] {
                    if let Some(key) = key { press(key, cx).await; }
                    workspace.update(cx, |this, cx| {
                        assert_eq!(this.shell(id).unwrap().view.read(cx).search_status(), Some((index, 2)));
                    }).unwrap();
                }
                press("escape", cx).await;
                cx.update(|window, cx| workspace.update(cx, |this, cx| {
                    let shell = this.shell(id).unwrap();
                    assert!(shell.view.read(cx).search_status().is_none());
                    assert!(shell.view.read(cx).is_focused(window));
                    assert!(matches!(shell.port.session.borrow().as_ref(), Some(ShellLink::Fixture(input)) if input.is_empty()));
                    this.smoke_tabs(id, entity, window, cx);
                }).unwrap()).unwrap();
            }).detach();
        });
    }
    fn smoke_tabs(
        &mut self,
        id: usize,
        entity: gpui::EntityId,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.toggle_dock(window, cx);
        self.select(LIBRARY, window, cx);
        self.open_shell("web-1", window, cx);
        let second = self.layout.active;
        self.receive(second, 0, Event::Ended("Disconnected".into()), cx);
        assert!(self.shell(second).unwrap().port.session.borrow().is_none());
        self.request_close(second, window, cx);
        self.toggle_dock(window, cx);
        self.undock(window, cx);
        assert_eq!(self.layout.active, id);
        assert_eq!(self.shell(id).unwrap().view.entity_id(), entity);
        assert_eq!(self.tabs.len(), 2);

        self.open_tmux("web-1", window, cx);
        let terminated = self.layout.active;
        let Content::Tmux(tmux) = &self.tab(terminated).unwrap().content else {
            unreachable!()
        };
        let background = tmux.clone();
        self.open_tmux("web-1", window, cx);
        let Content::Tmux(tmux) = &self.tab(self.layout.active).unwrap().content else {
            unreachable!()
        };
        let terminal = tmux.read(cx).active_terminal().unwrap().clone();
        let tmux = tmux.clone();
        let workspace = cx.weak_entity();
        window.spawn(cx, async move |cx| {
            next_frame(cx).await;
            cx.update(|window, cx| {
                workspace.upgrade().unwrap().read(cx).focus.focus(window);
                background.update(cx, |view, cx| view.smoke_session_ended(cx));
            }).unwrap();
            next_frame(cx).await;
            cx.update(|window, cx| {
                let this = workspace.upgrade().unwrap().read(cx);
                assert!(this.tab(terminated).is_none());
                assert_eq!(this.tabs.len(), 3);
                assert!(this.focus.is_focused(window));
                this.focus_tab(this.layout.active, window, cx);
            }).unwrap();
            println!("Verified a tmux session closing remotely removes its tab.");
            cx.update(|window, cx| {
                tmux.update(cx, |view, cx| view.smoke_open_window_rename(window, cx));
            }).unwrap();
            next_frame(cx).await;
            next_frame(cx).await;
            cx.update(|window, cx| {
                assert_eq!(tmux.read(cx).smoke_rename_status(window, cx), Some(("shell".into(), None, true)));
            }).unwrap();
            // The full prefilled name is selected. Backspace removes it and Enter validates the input.
            press("backspace", cx).await;
            press("enter", cx).await;
            cx.update(|window, cx| {
                assert_eq!(tmux.read(cx).smoke_rename_status(window, cx), Some(("".into(), Some("Enter a name."), true)));
            }).unwrap();
            press("escape", cx).await;
            cx.update(|window, cx| {
                assert!(tmux.read(cx).smoke_rename_status(window, cx).is_none());
                assert!(terminal.read(cx).is_focused(window));
                tmux.update(cx, |view, cx| view.smoke_rename_rejection(cx));
            }).unwrap();
            println!("Verified tmux rename prefill, keyboard validation, Escape focus restoration and rejection reporting.");
            let find = if cfg!(target_os = "macos") { "cmd-f" } else { "ctrl-f" };
            for key in [find, "p", "a", "n", "e"] { press(key, cx).await; }
            terminal.read_with(cx, |term, _| assert_eq!(term.search_status(), Some((1, 1)))).unwrap();
            press("escape", cx).await;
            cx.update(|window, cx| {
                assert!(terminal.read(cx).is_focused(window));
                tmux.update(cx, |view, cx| view.smoke_reconnect(cx));
                println!("Verified docked SSH reconnect, stale callbacks, terminal and tmux search, focus and tab identity.");
                println!("Verified the tmux retry waits and can be stopped after a transport loss.");
                #[cfg(feature = "owned-core")]
                super::sql_console::smoke(workspace, window, cx);
                #[cfg(not(feature = "owned-core"))]
                cx.quit();
            }).unwrap();
        }).detach();
        cx.notify();
    }
}
