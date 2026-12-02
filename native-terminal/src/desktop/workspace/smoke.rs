use super::*;

impl Workspace {
    pub(crate) fn smoke(&self, window: &mut Window, cx: &mut Context<Self>) {
        cx.on_next_frame(window, |this, window, cx| {
            this.open_database(&databases::smoke_database().id, window, cx);
            let db = this.layout.active;
            this.open_shell("web-1", window, cx);
            let id = this.layout.active;
            this.receive(id, Event::Opened, cx);
            this.receive(id, Event::Output("web-1 中文".as_bytes().to_vec()), cx);
            this.dock(id, window, cx);
            assert_eq!(this.layout.active, db);

            let weak = cx.weak_entity();
            window.on_next_frame(move |window, cx| {
                for key in ["k", "ctrl-c", "enter"] {
                    assert!(window.dispatch_keystroke(gpui::Keystroke::parse(key).unwrap(), cx), "unhandled key {key}");
                }
                weak.update(cx, |this, cx| {
                    let shell = this.shell(id).unwrap();
                    let entity = shell.view.entity_id();
                    let link = shell.port.session.borrow();
                    let Some(ShellLink::Fixture(input)) = link.as_ref() else { unreachable!() };
                    assert_eq!(input, b"k\x03\r");
                    assert_ne!(shell.port.dimensions.get(), (80, 24));
                    drop(link);

                    this.toggle_dock(window, cx);
                    this.select(LIBRARY, window, cx);
                    this.open_shell("web-1", window, cx);
                    let second = this.layout.active;
                    this.receive(second, Event::Ended("Disconnected".into()), cx);
                    assert!(this.shell(second).unwrap().port.session.borrow().is_none());
                    this.request_close(second, window, cx);
                    this.toggle_dock(window, cx);
                    this.undock(window, cx);
                    assert_eq!(this.layout.active, id);
                    assert_eq!(this.shell(id).unwrap().view.entity_id(), entity);
                    assert_eq!(this.tabs.len(), 2);

                    this.open_tmux("web-1", window, cx);
                    cx.on_next_frame(window, |this, window, cx| {
                        assert!(matches!(this.tab(this.layout.active).unwrap().content, Content::Tmux(_)));
                        println!("Rendered the database, shell and native tmux workspace. Verified keyboard input, resize and session identity across dock changes.");
                        #[cfg(feature = "owned-core")]
                        crate::connections::smoke(window, cx, super::database_editor::smoke);
                        #[cfg(not(feature = "owned-core"))]
                        {
                            let _ = window;
                            cx.quit();
                        }
                    });
                    cx.notify();
                }).unwrap();
            });
        });
    }
}
