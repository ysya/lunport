use super::*;

/// A text button of the saved-connections list, which only a build without the library window draws.
#[cfg(not(feature = "owned-core"))]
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

/// A document that fills its tab. The tab strip closes it, as it does a terminal, so the page holds only the document.
#[cfg(feature = "owned-core")]
fn filled<V: Render>(view: Entity<V>) -> gpui::AnyElement {
    div()
        .flex()
        .flex_col()
        .size_full()
        .child(div().flex_1().min_h_0().child(view))
        .into_any_element()
}

impl Workspace {
    /// The saved hosts and databases beside the sessions. Only a build without the library window lists them here, since it has
    /// no other place to open one from.
    #[cfg(not(feature = "owned-core"))]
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
            list = list.child(div().flex().items_center().child(host_action).child(button(
                colors,
                SharedString::from(format!("tmux-{}", host.id)),
                "tmux",
                false,
                cx.listener(move |this, _, window, cx| this.open_tmux(&tmux_id, window, cx)),
            )));
        }
        if self.library.hosts().is_empty() && matches!(self.library, Library::Ready(_)) {
            list = list.child(
                div()
                    .px_2()
                    .text_color(rgb(colors.muted))
                    .child("No saved hosts"),
            );
        }
        list = list.child(heading("Databases"));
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
                    .child("Connections")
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

    /// The window's header, as the web interface's Workspace window has it: the product mark and the window's name, then the
    /// way to Connections and to Settings.
    fn header(&self, cx: &mut Context<Self>) -> impl IntoElement {
        use gpui_component::ActiveTheme;
        #[cfg(feature = "owned-core")]
        use gpui_component::{
            Sizable,
            button::{Button, ButtonVariants},
        };
        let theme = cx.theme().clone();
        #[cfg_attr(not(feature = "owned-core"), allow(unused_mut))]
        let mut header = div()
            .min_h(gpui::rems(crate::ui::BAR_HEIGHT))
            .flex_shrink_0()
            .flex()
            .items_center()
            .gap(gpui::rems(0.75))
            .px(gpui::rems(1.))
            // The header takes the title bar's place on macOS, under the window's own buttons.
            .when(cfg!(target_os = "macos"), |header| {
                header.pl(gpui::rems(crate::ui::NAVIGATION_RAIL + 0.5))
            })
            .bg(theme.group_box)
            .border_b_1()
            .border_color(theme.border)
            .child(
                div()
                    .mr_auto()
                    .flex()
                    .items_center()
                    .gap(gpui::rems(0.5))
                    .text_size(gpui::rems(0.9))
                    .font_weight(crate::ui::WEIGHT_650)
                    .child(
                        gpui::svg()
                            .path("icons/lunport.svg")
                            .size(gpui::rems(1.25))
                            .flex_none()
                            .text_color(theme.primary),
                    )
                    .child("Workspace"),
            );
        #[cfg(feature = "owned-core")]
        {
            // The web interface's shortcut is Control K until a session is open, whose terminal keeps it.
            let shortcut = if cfg!(target_os = "macos") {
                "⌘ K"
            } else if !self.has_active_session() {
                "Ctrl K"
            } else {
                "Ctrl Shift K"
            };
            header = header
                .child(
                    div()
                        .id("quick-connect-button")
                        .mx_auto()
                        .w(gpui::rems(22.))
                        .max_w(gpui::relative(0.45))
                        .min_w_0()
                        .flex()
                        .items_center()
                        .gap(gpui::rems(0.65))
                        .px(gpui::rems(0.65))
                        .py(gpui::rems(0.4))
                        .border_1()
                        .border_color(theme.border)
                        .rounded(gpui::rems(0.45))
                        .bg(theme.background)
                        .text_size(gpui::rems(0.85))
                        .text_color(theme.muted_foreground)
                        .cursor_pointer()
                        .child(
                            div()
                                .flex_none()
                                .size(gpui::rems(0.875))
                                .child(crate::ui::icon("search").size(gpui::rems(0.875))),
                        )
                        .child(div().flex_1().min_w_0().truncate().child("Quick connect"))
                        .child(div().flex_none().text_size(gpui::rems(0.75)).child(shortcut))
                        .on_click(cx.listener(|this, _, window, cx| this.open_palette(window, cx))),
                )
                .child(
                    Button::new("show-connections")
                        .outline()
                        .small()
                        .h(gpui::rems(1.75))
                        .px(gpui::rems(0.625))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(gpui::rems(0.25))
                                .text_size(gpui::rems(0.8))
                                .line_height(gpui::relative(1.))
                                .font_weight(gpui::FontWeight::MEDIUM)
                                .child(crate::ui::icon("library").size(gpui::rems(0.875)))
                                .child("Connections")
                                .child(crate::ui::icon("arrow-up-right").size(gpui::rems(0.875))),
                        )
                        .on_click(|_, window, cx| {
                            crate::connections::open(window.display(cx).map(|d| d.id()), cx);
                        }),
                )
                .child(
                    Button::new("open-settings")
                        .ghost()
                        .small()
                        .size(gpui::rems(1.75))
                        .icon(crate::ui::icon("settings").size(gpui::rems(1.)))
                        .tooltip("Settings")
                        .on_click(|_, _, cx| crate::settings::open(cx)),
                );
        }
        header
    }

    /// The body while no session is chosen, as the web interface's Workspace says it: nothing is open, and where to open one.
    fn empty_workspace(&self, cx: &mut Context<Self>) -> gpui::AnyElement {
        use gpui_component::ActiveTheme;
        let theme = cx.theme().clone();
        #[cfg_attr(not(feature = "owned-core"), allow(unused_mut))]
        let mut empty = div()
            .size_full()
            .flex()
            .flex_col()
            .items_center()
            .justify_center()
            .gap(gpui::rems(1.))
            .px(gpui::rems(1.5))
            .text_center()
            .child(crate::ui::icon("library").size(gpui::rems(2.)).text_color(theme.primary))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(gpui::rems(0.25))
                    .child(
                        div()
                            .text_size(gpui::rems(1.125))
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .child("No open sessions"),
                    )
                    .child(
                        div()
                            .text_size(gpui::rems(0.875))
                            .text_color(theme.muted_foreground)
                            .child("Open a saved host or database to start working."),
                    ),
            );
        #[cfg(feature = "owned-core")]
        {
            use gpui_component::button::ButtonVariants;
            empty = empty.child(
                crate::ui::button("open-quick-connect", Some("search"), "Quick connect")
                    .primary()
                    .on_click(cx.listener(|this, _, window, cx| this.open_palette(window, cx))),
            );
            if let Library::Unavailable(error) = &self.library {
                empty = empty.child(
                    div()
                        .max_w(gpui::rems(30.))
                        .text_size(gpui::rems(0.875))
                        .text_color(theme.danger)
                        .child(error.clone()),
                );
            }
        }
        empty.into_any_element()
    }

    /// A terminal or tmux session with its status bar, and the dock's header when it is docked below another tab.
    fn terminal_pane(&self, id: usize, content: &Content, docked: bool, cx: &mut Context<Self>) -> gpui::Div {
        use gpui_component::ActiveTheme;
        let body = match content {
            // The terminal stands back from the pane's edges as the web interface's does.
            Content::Shell(shell) => div()
                .flex_1()
                .min_h_0()
                .mx(gpui::rems(0.93))
                .my(gpui::rems(0.67))
                .child(shell.view.clone()),
            Content::Tmux(view) => div().flex_1().min_h_0().child(view.clone()),
            _ => unreachable!("only terminals can dock"),
        };
        let banner = match content {
            Content::Shell(shell) => self.recovery_banner(id, shell, cx),
            _ => None,
        };
        let background = cx.theme().background;
        let header = docked.then(|| self.dock_header(id, content, cx));
        let status = self.status_bar(id, content, docked, cx);
        div()
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .overflow_hidden()
            .bg(background)
            .children(header)
            .child(body)
            .children(banner)
            .child(status)
    }

    fn document(&self, cx: &mut Context<Self>) -> gpui::AnyElement {
        let colors = crate::settings::palette(cx);
        let id = self.layout.active;
        match self.tab(id).map(|t| &t.content) {
            Some(content @ (Content::Shell(_) | Content::Tmux(_))) => {
                self.terminal_pane(id, content, false, cx).into_any_element()
            }
            #[cfg(feature = "owned-core")]
            Some(Content::Sync(view)) => filled(view.clone()),
            #[cfg(feature = "owned-core")]
            Some(Content::Cloud(view)) => filled(view.clone()),
            #[cfg(feature = "owned-core")]
            Some(Content::Tunnels(view)) => filled(view.clone()),
            #[cfg(feature = "owned-core")]
            Some(Content::DatabasePorts(view)) => filled(view.clone()),
            #[cfg(feature = "owned-core")]
            Some(Content::Files(view)) => filled(view.clone()),
            #[cfg(feature = "owned-core")]
            Some(Content::HostFiles(view)) => view.clone().into_any_element(),
            #[cfg(feature = "owned-core")]
            Some(Content::Editor(view)) => self.record_document(view.clone(), cx),
            #[cfg(feature = "owned-core")]
            Some(Content::DatabaseEditor(view)) => filled(view.clone()),
            #[cfg(feature = "owned-core")]
            Some(Content::Console(view) | Content::ConsoleTable { view, .. }) => filled(view.clone()),
            Some(Content::Database(key)) => {
                #[cfg(feature = "owned-core")]
                use gpui_component::button::ButtonVariants as _;
                // The tab strip closes the tab, so the page holds only the database and what can be done with it.
                let mut panel = div().id(("database-tab", id)).flex().flex_col().size_full().overflow_y_scroll();
                if let Some(db) = self.library.databases().iter().find(|db| &db.id == key) {
                    panel = panel.child(databases::details(db, colors));
                    #[cfg_attr(not(feature = "owned-core"), allow(unused_mut))]
                    let mut actions = div().flex().flex_wrap().gap(gpui::rems(0.5)).px_4().pb_4();
                    #[cfg(feature = "owned-core")]
                    if matches!(self.source, Source::Owned { .. }) && db.supports_console {
                        let db_id = db.id.clone();
                        actions = actions.child(
                            crate::ui::small_button("open-console", Some("square-terminal"), "Open SQL console")
                                .primary()
                                .on_click(cx.listener(move |this, _, window, cx| this.open_console(&db_id, window, cx))),
                        );
                    }
                    #[cfg(feature = "owned-core")]
                    if matches!(self.source, Source::Owned { .. }) && db.kind == "Cloud SQL for PostgreSQL" {
                        actions = actions.child(
                            crate::ui::small_button("database-local-ports", None, "Manage local ports")
                                .outline()
                                .on_click(cx.listener(|this, _, window, cx| this.open_database_ports(window, cx))),
                        );
                    }
                    #[cfg(feature = "owned-core")]
                    if self.records.as_ref().is_some_and(|s| !s.account_locked) {
                        let db_id = db.id.clone();
                        actions = actions.child(
                            crate::ui::small_button("edit-database", Some("pencil"), "Edit database")
                                .outline()
                                .on_click(cx.listener(move |this, _, window, cx| this.edit_database(Some(&db_id), window, cx))),
                        );
                    }
                    panel = panel.child(actions);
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
            None => self.empty_workspace(cx),
        }
    }
}

impl Render for Workspace {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // A changed preference redraws every window, which is when a waiting attempt learns of it.
        self.stop_disabled_retries(cx);
        #[cfg(feature = "owned-core")]
        for tab in &self.tabs {
            let Content::Tmux(view) = &tab.content else { continue };
            let active = (!self.layout.maximized && self.layout.active == tab.id)
                || (self.layout.dock_visible && self.layout.docked == Some(tab.id));
            if view.read(cx).workspace_active() != active {
                view.update(cx, |view, cx| view.set_workspace_active(active, cx));
            }
        }
        let colors = crate::settings::palette(cx);
        let mut content = div()
            .flex()
            .flex_col()
            .flex_1()
            .min_w_0()
            .min_h_0()
            .children(self.tab_strip(cx));
        if let Some(notice) = &self.notice {
            use gpui_component::ActiveTheme;
            content = content.child(
                div()
                    .flex_none()
                    .px(gpui::rems(0.93))
                    .py(gpui::rems(0.4))
                    .border_b_1()
                    .border_color(cx.theme().border)
                    .bg(cx.theme().group_box)
                    .text_size(gpui::rems(0.8))
                    .child(notice.clone()),
            );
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
                    .child(self.terminal_pane(id, &tab.content, true, cx)),
            );
        }
        div()
            .track_focus(&self.focus)
            .tab_group()
            .key_context({
                #[cfg(feature = "owned-core")]
                {
                    if self.palette.is_none() && !self.has_active_session() {
                        "Workspace WorkspaceWithoutSession"
                    } else {
                        "Workspace"
                    }
                }
                #[cfg(not(feature = "owned-core"))]
                "Workspace"
            })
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
            .on_action(cx.listener(|_this, _: &QuickConnect, _window, _cx| {
                #[cfg(feature = "owned-core")]
                if _this.palette.is_some() {
                    _this.close_palette(_window, _cx);
                } else {
                    _this.open_palette(_window, _cx);
                }
            }))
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
            .flex_col()
            .size_full()
            .bg(rgb(colors.background))
            .text_sm()
            .text_color(rgb(colors.text))
            .child(self.header(cx))
            .child({
                let row = div().flex().flex_1().min_h_0();
                #[cfg(not(feature = "owned-core"))]
                let row = row.child(self.sidebar(cx));
                row.child(content)
            })
            .children({
                #[cfg(feature = "owned-core")]
                let palette = self.palette_layer(window, cx);
                #[cfg(not(feature = "owned-core"))]
                let palette: Option<gpui::AnyElement> = None;
                palette
            })
            .children({
                #[cfg(feature = "owned-core")]
                let notice = crate::identity::mcp_notice::render(cx);
                #[cfg(not(feature = "owned-core"))]
                let notice: Option<gpui::AnyElement> = None;
                notice
            })
            .children({
                #[cfg(feature = "owned-core")]
                let notifications = gpui_component::Root::render_notification_layer(window, cx)
                    .map(|layer| gpui::deferred(layer).with_priority(2));
                #[cfg(not(feature = "owned-core"))]
                let notifications: Option<gpui::AnyElement> = None;
                notifications
            })
    }
}
