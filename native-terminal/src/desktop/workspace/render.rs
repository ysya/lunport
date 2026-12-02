use super::*;

pub(super) fn button(
    colors: crate::settings::Palette,
    id: impl Into<gpui::ElementId>,
    label: impl Into<SharedString>,
    selected: bool,
    click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> gpui::Stateful<gpui::Div> {
    div()
        .id(id)
        .tab_index(0)
        .cursor_pointer()
        .px_2()
        .py_1()
        .rounded_sm()
        .flex_shrink_0()
        .whitespace_nowrap()
        .when(selected, |d| d.bg(rgb(colors.selected)))
        .hover(|d| d.bg(rgb(colors.hover)))
        .focus(|d| d.bg(rgb(colors.selected)))
        .child(label.into())
        .on_click(click)
}

impl Workspace {
    fn sidebar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let colors = crate::settings::palette(cx);
        let mut list = div()
            .id("saved-connections")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .p_2();
        let heading = |text| {
            div()
                .text_xs()
                .text_color(rgb(colors.muted))
                .px_2()
                .py_2()
                .child(text)
        };
        #[cfg(feature = "owned-core")]
        if matches!(self.source, Source::Owned { .. }) {
            list = list.child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_1()
                    .child(button(
                        colors,
                        "open-sync",
                        "Sync",
                        false,
                        cx.listener(|this, _, window, cx| this.open_sync(window, cx)),
                    ))
                    .child(button(
                        colors, "library-files", "Import / export", false,
                        cx.listener(|this, _, window, cx| this.open_library_files(window, cx)),
                    ))
                    .child(button(
                        colors,
                        "open-settings",
                        "Settings",
                        false,
                        |_, _, cx| crate::settings::open(cx),
                    )),
            );
        }
        list = list.child(heading("SSH hosts"));
        for host in self.library.hosts() {
            let shell_id = host.id.clone();
            let tmux_id = host.id.clone();
            let host_action = div()
                .id(SharedString::from(format!("host-{}", host.id)))
                .flex_1()
                .min_w_0()
                .tab_index(0)
                .cursor_pointer()
                .px_2()
                .py_1()
                .rounded_sm()
                .focus(|d| d.bg(rgb(colors.selected)))
                .hover(|d| d.bg(rgb(colors.selected)))
                .child(div().truncate().child(host.name.clone()))
                .when(host.name != host.address, |d| {
                    d.child(
                        div()
                            .text_xs()
                            .text_color(rgb(colors.muted))
                            .truncate()
                            .child(host.address.clone()),
                    )
                })
                .on_click(
                    cx.listener(move |this, _, window, cx| this.open_shell(&shell_id, window, cx)),
                );
            #[cfg(feature = "owned-core")]
            let host_action = self.host_tags(host_action, &host.id, cx);
            let row = div().flex().items_center().child(host_action).child(button(
                colors,
                SharedString::from(format!("tmux-{}", host.id)),
                "tmux",
                false,
                cx.listener(move |this, _, window, cx| this.open_tmux(&tmux_id, window, cx)),
            ));
            #[cfg(feature = "owned-core")]
            let row = self.host_files_action(row, &host.id, cx);
            #[cfg(feature = "owned-core")]
            let row = self.host_edit_action(row, &host.id, cx);
            list = list.child(row);
        }
        if self.library.hosts().is_empty() && matches!(self.library, Library::Ready(_)) {
            list = list.child(
                div()
                    .px_2()
                    .text_color(rgb(colors.muted))
                    .child("No saved hosts"),
            );
        }
        #[cfg(feature = "owned-core")]
        {
            list = self.record_actions(list, cx);
        }
        #[cfg(feature = "owned-core")]
        if let Source::Owned { core, .. } = &self.source {
            list = list.child(button(colors, "open-cloud", "Google Cloud", false, cx.listener(|this, _, window, cx| this.open_cloud(window, cx))));
            let count = core.active_tunnels();
            let label = if count == 0 { "SSH tunnels".to_owned() } else { format!("SSH tunnels ({count} active)") };
            list = list.child(button(colors, "open-tunnels", label, false, cx.listener(|this, _, window, cx| this.open_tunnels(window, cx))));
        }
        list = list.child(heading("Databases"));
        #[cfg(feature = "owned-core")]
        if let Source::Owned { core, .. } = &self.source
            && let Some(notice) =
                lunport_service::desktop_core::earlier_connections::earlier_connections_notice(
                    core.earlier_connections(),
                )
        {
            list = list.child(
                div()
                    .px_2()
                    .text_sm()
                    .text_color(rgb(colors.muted))
                    .child(notice),
            );
        }
        #[cfg(feature = "owned-core")]
        if self.records.as_ref().is_some_and(|s| !s.account_locked) {
            list = list.child(button(
                colors,
                "add-database",
                "Add database",
                false,
                cx.listener(|this, _, window, cx| this.edit_database(None, window, cx)),
            ));
        }
        for db in self.library.databases() {
            let record_id = db.id.clone();
            list = list.child(button(
                colors,
                SharedString::from(format!("database-{}", db.id)),
                db.name.clone(),
                false,
                cx.listener(move |this, _, window, cx| this.open_database(&record_id, window, cx)),
            ));
        }
        if self.library.databases().is_empty() && matches!(self.library, Library::Ready(_)) {
            list = list.child(
                div()
                    .px_2()
                    .text_color(rgb(colors.muted))
                    .child("No saved databases"),
            );
        }
        if let Library::Unavailable(error) = &self.library {
            list = list.child(
                div()
                    .p_2()
                    .text_color(rgb(colors.error))
                    .child(error.clone()),
            );
        }
        div()
            .flex()
            .flex_col()
            .w(px(210.))
            .flex_shrink_0()
            .bg(rgb(colors.surface))
            .border_r_1()
            .border_color(rgb(colors.border))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .px_3()
                    .h_10()
                    .border_b_1()
                    .border_color(rgb(colors.border))
                    .child({
                        #[cfg(feature = "owned-core")]
                        {
                            button(colors, "show-connections", "Connections", false, cx.listener(|_, _, window, cx| {
                                crate::connections::open(window.display(cx).map(|d| d.id()), cx);
                            })).into_any_element()
                        }
                        #[cfg(not(feature = "owned-core"))]
                        { div().child("Connections").into_any_element() }
                    })
                    .child(button(
                        colors,
                        "refresh",
                        if matches!(self.library, Library::Loading) {
                            "Loading…"
                        } else {
                            "Refresh"
                        },
                        false,
                        cx.listener(|this, _, _, cx| this.refresh(cx)),
                    )),
            )
            .child(list)
    }

    fn tabs(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let colors = crate::settings::palette(cx);
        let mut strip = div()
            .id("tabs")
            .flex()
            .items_center()
            .gap_1()
            .flex_1()
            .min_w_0()
            .overflow_x_scroll()
            .child(button(
                colors,
                "library",
                "Library",
                self.layout.active == LIBRARY,
                cx.listener(|this, _, window, cx| this.select(LIBRARY, window, cx)),
            ));
        for tab in &self.tabs {
            let id = tab.id;
            if self.layout.docked == Some(id) {
                continue;
            }
            strip = strip.child(button(
                colors,
                ("tab", id),
                tab.name.clone(),
                self.layout.active == id,
                cx.listener(move |this, _, window, cx| this.select(id, window, cx)),
            ));
        }
        div()
            .flex()
            .items_center()
            .gap_1()
            .px_2()
            .h_10()
            .flex_shrink_0()
            .bg(rgb(colors.surface))
            .border_b_1()
            .border_color(rgb(colors.border))
            .child(strip)
            .when(
                self.layout.docked.is_some() && !self.layout.dock_visible,
                |d| {
                    d.child(button(
                        colors,
                        "show-dock",
                        "Show terminal",
                        false,
                        cx.listener(|this, _, window, cx| this.toggle_dock(window, cx)),
                    ))
                },
            )
    }

    fn shell_panel(
        &self,
        id: usize,
        content: &Content,
        docked: bool,
        cx: &mut Context<Self>,
    ) -> gpui::Div {
        let colors = crate::settings::palette(cx);
        let title = self.tab(id).map(|t| t.name.clone()).unwrap_or_default();
        let (status, view, searchable) = match content {
            #[cfg(feature = "owned-core")]
            Content::Shell(shell) if shell.approval.is_some() => (
                "Verification required".into(),
                shell.approval.as_ref().unwrap().clone().into_any_element(),
                false,
            ),
            Content::Shell(shell) => (
                shell.status.clone(),
                shell.view.clone().into_any_element(),
                true,
            ),
            Content::Tmux(view) => (String::new(), view.clone().into_any_element(), false),
            _ => unreachable!("only terminals can dock"),
        };
        let waiting = matches!(content, Content::Shell(shell) if shell.waiting());
        let controls = div()
            .flex()
            .gap_1()
            .flex_shrink_0()
            .when(
                matches!(content, Content::Shell(shell) if shell.ended),
                |d| {
                    d.child(button(
                        colors,
                        ("reconnect", id),
                        if waiting { "Retry now" } else { "Reconnect" },
                        false,
                        cx.listener(move |this, _, window, cx| {
                            this.reconnect_shell(id, window, cx)
                        }),
                    ))
                },
            )
            .when(waiting, |d| {
                d.child(button(
                    colors,
                    ("stop-retrying", id),
                    "Stop retrying",
                    false,
                    cx.listener(move |this, _, _, cx| this.stop_retrying(id, cx)),
                ))
            })
            .when(searchable, |d| {
                d.child(button(
                    colors,
                    ("find", id),
                    "Find",
                    false,
                    cx.listener(move |this, _, window, cx| {
                        if let Some(shell) = this.shell(id) {
                            shell
                                .view
                                .update(cx, |view, cx| view.open_search(window, cx));
                        }
                    }),
                ))
            })
            .when(docked, |d| {
                d.child(button(
                    colors,
                    ("maximize", id),
                    if self.layout.maximized {
                        "Restore"
                    } else {
                        "Maximize"
                    },
                    false,
                    cx.listener(move |this, _, window, cx| {
                        this.layout.maximized = !this.layout.maximized;
                        this.focus_tab(id, window, cx);
                        cx.notify();
                    }),
                ))
                .child(button(
                    colors,
                    ("hide", id),
                    "Hide",
                    false,
                    cx.listener(|this, _, window, cx| this.toggle_dock(window, cx)),
                ))
            })
            .child(button(
                colors,
                ("dock", id),
                if docked { "Undock" } else { "Dock below" },
                false,
                cx.listener(move |this, _, window, cx| {
                    if docked {
                        this.undock(window, cx);
                    } else {
                        this.dock(id, window, cx);
                    }
                }),
            ))
            .child(button(
                colors,
                ("close", id),
                "Close",
                false,
                cx.listener(move |this, _, window, cx| this.request_close(id, window, cx)),
            ));
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .overflow_hidden()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap_2()
                    .h_9()
                    .flex_shrink_0()
                    .px_2()
                    .bg(rgb(colors.surface))
                    .child(div().truncate().child(title))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_xs()
                            .text_color(rgb(colors.muted))
                            .child(status),
                    )
                    .child(controls),
            )
            .child(div().flex_1().min_h_0().child(view))
    }

    fn document(&self, cx: &mut Context<Self>) -> gpui::AnyElement {
        let colors = crate::settings::palette(cx);
        let id = self.layout.active;
        match self.tab(id).map(|t| &t.content) {
            Some(content @ (Content::Shell(_) | Content::Tmux(_))) => {
                self.shell_panel(id, content, false, cx).into_any_element()
            }
            #[cfg(feature = "owned-core")]
            Some(Content::Sync(view)) => self.edit_document(id, view.clone(), cx),
            #[cfg(feature = "owned-core")]
            Some(Content::Cloud(view)) => self.edit_document(id, view.clone(), cx),
            #[cfg(feature = "owned-core")]
            Some(Content::Tunnels(view)) => self.edit_document(id, view.clone(), cx),
            #[cfg(feature = "owned-core")]
            Some(Content::DatabasePorts(view)) => self.edit_document(id, view.clone(), cx),
            #[cfg(feature = "owned-core")]
            Some(Content::Files(view)) => self.edit_document(id, view.clone(), cx),
            #[cfg(feature = "owned-core")]
            Some(Content::HostFiles(view)) => self.edit_document(id, view.clone(), cx),
            #[cfg(feature = "owned-core")]
            Some(Content::Editor(view)) => self.edit_document(id, view.clone(), cx),
            #[cfg(feature = "owned-core")]
            Some(Content::DatabaseEditor(view)) => self.edit_document(id, view.clone(), cx),
            #[cfg(feature = "owned-core")]
            Some(Content::Group(view)) => self.edit_document(id, view.clone(), cx),
            #[cfg(feature = "owned-core")]
            Some(Content::Console(view)) => self.edit_document(id, view.clone(), cx),
            Some(Content::Database(key)) => {
                let mut panel = div().flex().flex_col().size_full().child(
                    div().flex().justify_end().px_2().py_1().child(button(
                        colors,
                        ("close", id),
                        "Close",
                        false,
                        cx.listener(move |this, _, window, cx| this.request_close(id, window, cx)),
                    )),
                );
                if let Some(db) = self.library.databases().iter().find(|db| &db.id == key) {
                    panel = panel.child(databases::details(db, colors));
                    #[cfg(feature = "owned-core")]
                    if self.records.as_ref().is_some_and(|s| !s.account_locked) {
                        let id = db.id.clone();
                        panel = panel.child(div().px_4().child(button(
                            colors,
                            "edit-database",
                            "Edit database",
                            false,
                            cx.listener(move |this, _, window, cx| {
                                this.edit_database(Some(&id), window, cx)
                            }),
                        )));
                    }
                    #[cfg(feature = "owned-core")]
                    if matches!(self.source, Source::Owned { .. })
                        && db.kind == "Cloud SQL for PostgreSQL"
                    {
                        panel = panel.child(div().px_4().child(button(
                            colors,
                            "database-local-ports",
                            "Manage local ports",
                            false,
                            cx.listener(|this, _, window, cx| this.open_database_ports(window, cx)),
                        )));
                    }
                    #[cfg(feature = "owned-core")]
                    if matches!(self.source, Source::Owned { .. }) && db.supports_console {
                        let db_id = db.id.clone();
                        panel = panel.child(div().px_4().child(button(
                            colors,
                            "open-console",
                            "Open SQL console",
                            false,
                            cx.listener(move |this, _, window, cx| {
                                this.open_console(&db_id, window, cx)
                            }),
                        )));
                    }
                } else {
                    panel = panel.child(div().p_4().child(
                        if matches!(self.library, Library::Loading) {
                            "Refreshing the library…"
                        } else if matches!(self.library, Library::Unavailable(_)) {
                            "Database details are unavailable until the library is refreshed."
                        } else {
                            "This database is no longer in the library."
                        },
                    ));
                }
                panel.into_any_element()
            }
            None => div()
                .size_full()
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .p_4()
                .child(div().text_lg().child("Library"))
                .child(
                    div()
                        .mt_2()
                        .text_color(rgb(colors.muted))
                        .child("Choose a host for SSH or a database for connection details."),
                )
                .into_any_element(),
        }
    }
}

impl Render for Workspace {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // A changed preference redraws every window, which is when a waiting attempt learns of it.
        self.stop_disabled_retries(cx);
        let colors = crate::settings::palette(cx);
        let mut content = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .child(self.tabs(cx));
        if let Some(notice) = &self.notice {
            content = content.child(div().px_3().py_1().child(notice.clone()));
        }
        if !self.layout.maximized {
            content = content.child(
                div()
                    .flex()
                    .flex_col()
                    .flex_1()
                    .min_h_0()
                    .overflow_hidden()
                    .child(self.document(cx)),
            );
        }
        if self.layout.dock_visible
            && let Some(id) = self.layout.docked
            && let Some(tab) = self.tab(id)
        {
            let height = window.viewport_size().height * 0.42;
            content = content.child(
                div()
                    .flex()
                    .flex_col()
                    .flex_shrink_0()
                    .when(self.layout.maximized, |d| d.flex_1().min_h_0())
                    .when(!self.layout.maximized, |d| d.h(height))
                    .border_t_1()
                    .border_color(rgb(colors.border))
                    .child(self.shell_panel(id, &tab.content, true, cx)),
            );
        }
        div()
            .track_focus(&self.focus)
            .tab_group()
            .key_context("Workspace")
            .on_key_down(cx.listener(|this, event: &gpui::KeyDownEvent, window, cx| {
                let key = &event.keystroke;
                if key.key == "tab"
                    && !key.modifiers.control
                    && !key.modifiers.alt
                    && !key.modifiers.platform
                    && !this.tabs.iter().any(|t| match &t.content {
                        Content::Shell(s) => s.view.read(cx).is_focused(window),
                        Content::Tmux(v) => v.read(cx).pane_focused(window, cx),
                        _ => false,
                    })
                {
                    if key.modifiers.shift {
                        window.focus_prev();
                    } else {
                        window.focus_next();
                    }
                    cx.stop_propagation();
                }
            }))
            .on_action(cx.listener(|this, _: &NextTab, window, cx| this.cycle(false, window, cx)))
            .on_action(
                cx.listener(|this, _: &PreviousTab, window, cx| this.cycle(true, window, cx)),
            )
            .on_action(cx.listener(|this, _: &CloseTab, window, cx| {
                let target = this
                    .layout
                    .docked
                    .filter(|id| {
                        this.layout.dock_visible
                            && (this.layout.maximized || this.terminal_focused(*id, window, cx))
                    })
                    .unwrap_or(this.layout.active);
                this.request_close(target, window, cx);
            }))
            .flex()
            .size_full()
            .bg(rgb(colors.background))
            .text_sm()
            .text_color(rgb(colors.text))
            .child(self.sidebar(cx))
            .child(content)
    }
}
