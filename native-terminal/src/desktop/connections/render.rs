//! The library window as the web interface lays it out: a top bar with Quick connect, the navigation column, the browse column that
//! narrows the hosts, the page of cards, and the status bar.
use super::*;
use crate::ui;
use gpui::{AnyElement, Div, ElementId, Stateful};
use gpui_component::{
    ActiveTheme, Sizable,
    button::{Button, ButtonVariants},
};

/// The name the cards share, so that a card's actions appear while the pointer is over that card.
const CARD: &str = "library-card";

impl Connections {
    fn open_button(
        &self,
        id: impl Into<ElementId>,
        icon: &str,
        tooltip: &'static str,
        action: Open,
        cx: &mut Context<Self>,
    ) -> Button {
        Button::new(id)
            .ghost()
            .xsmall()
            .icon(ui::icon(icon))
            .tooltip(tooltip)
            .on_click(cx.listener(move |this, _, window, cx| {
                // The card under the button has its own click.
                cx.stop_propagation();
                this.launch(action.clone(), window, cx)
            }))
    }

    fn top_bar(&self, owned: bool, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let (border, muted) = (theme.border, theme.muted_foreground);
        let shortcut = if cfg!(target_os = "macos") { "⌘K" } else { "Ctrl K" };
        let mut actions = div().flex_1().flex().items_center().justify_end().gap_1().child(
            Button::new("open-workspace")
                .ghost()
                .small()
                .icon(ui::icon("square-terminal"))
                .label("Workspace")
                .on_click(cx.listener(|this, _, window, cx| this.launch(Open::Workspace, window, cx))),
        );
        if owned {
            actions = actions.child(
                Button::new("open-sync")
                    .ghost()
                    .small()
                    .icon(ui::icon("cloud"))
                    .label("Sync")
                    .on_click(cx.listener(|this, _, window, cx| this.launch(Open::Sync, window, cx))),
            );
        }
        actions = actions
            .child(
                Button::new("refresh")
                    .ghost()
                    .small()
                    .icon(ui::icon("refresh-cw"))
                    .tooltip("Refresh")
                    .on_click(cx.listener(|this, _, _, cx| this.refresh(cx))),
            )
            .child(
                Button::new("settings")
                    .ghost()
                    .small()
                    .icon(ui::icon("settings"))
                    .tooltip("Settings")
                    .on_click(|_, _, cx| settings::open(cx)),
            );
        div()
            .h(px(ui::BAR_HEIGHT))
            .flex_none()
            .flex()
            .items_center()
            .gap_2()
            .px_3()
            .border_b_1()
            .border_color(border)
            // The window's own buttons sit over the bar's left end on macOS.
            .when(cfg!(target_os = "macos"), |bar| bar.pl(px(84.)))
            .child(div().flex_1())
            .child(
                div().w(px(320.)).child(
                    Input::new(&self.search)
                        .small()
                        .prefix(ui::icon("search").text_color(muted))
                        .suffix(div().text_xs().text_color(muted).child(shortcut)),
                ),
            )
            .child(actions)
    }

    fn navigation(&self, entries: Option<&Entries>, owned: bool, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let (sidebar, border, primary) = (theme.sidebar, theme.sidebar_border, theme.primary);
        let page = |this: &mut Self, page: Page, cx: &mut Context<Self>| {
            this.page = page;
            cx.notify();
        };
        let mut column = div()
            .w(px(ui::NAVIGATION_WIDTH))
            .flex_none()
            .h_full()
            .flex()
            .flex_col()
            .gap_0p5()
            .p_2()
            .bg(sidebar)
            .border_r_1()
            .border_color(border)
            .child(
                div()
                    .h(px(34.))
                    .px_2()
                    .flex()
                    .items_center()
                    .gap_2()
                    .child(ui::icon("lunport").text_color(primary))
                    .child(
                        div()
                            .font_weight(gpui::FontWeight::SEMIBOLD)
                            .child(lunport_service::identity::current().product_name),
                    ),
            )
            .child(ui::section_label("Library", cx))
            .child(
                ui::navigation_item(
                    "page-hosts",
                    "server",
                    "Hosts",
                    entries.map(|rows| rows.hosts.len()),
                    self.page == Page::Hosts,
                    cx,
                )
                .on_click(cx.listener(move |this, _, _, cx| page(this, Page::Hosts, cx))),
            );
        if owned {
            column = column
                .child(
                    ui::navigation_item(
                        "page-keys",
                        "key-round",
                        "Keys",
                        entries.map(|rows| rows.keys.len()),
                        self.page == Page::Keys,
                        cx,
                    )
                    .on_click(cx.listener(move |this, _, _, cx| page(this, Page::Keys, cx))),
                )
                .child(
                    ui::navigation_item("open-ai", "bot", "AI activity", None, false, cx)
                        .on_click(|_, _, cx| settings::open(cx)),
                )
                .child(ui::section_label("Connections", cx))
                .child(
                    ui::navigation_item("open-tunnels", "arrow-left-right", "Tunnels", None, false, cx)
                        .on_click(cx.listener(|this, _, window, cx| this.launch(Open::Tunnels, window, cx))),
                );
        } else {
            column = column.child(ui::section_label("Connections", cx));
        }
        column = column.child(
            ui::navigation_item(
                "page-databases",
                "database",
                "Databases",
                entries.map(|rows| rows.catalog.databases.len()),
                self.page == Page::Databases,
                cx,
            )
            .on_click(cx.listener(move |this, _, _, cx| page(this, Page::Databases, cx))),
        );
        if owned {
            column = column.child(ui::section_label("Cloud", cx)).child(
                ui::navigation_item("open-cloud", "cloud", "Google Cloud", None, false, cx)
                    .on_click(cx.listener(|this, _, window, cx| this.launch(Open::Cloud, window, cx))),
            );
        }
        column
    }

    /// The column that narrows the Hosts page: every host, those that need attention, each Group and each tag.
    fn browse(&self, entries: &Entries, cx: &mut Context<Self>) -> Stateful<Div> {
        let border = cx.theme().border;
        let choose = |scope: Scope| {
            move |this: &mut Self, _: &gpui::ClickEvent, _: &mut Window, cx: &mut Context<Self>| {
                this.scope = scope.clone();
                cx.notify();
            }
        };
        let attention = entries.hosts.iter().filter(|host| !host.ready).count();
        let mut column = div()
            .id("browse")
            .w(px(ui::BROWSE_WIDTH))
            .flex_none()
            .h_full()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap_0p5()
            .p_2()
            .border_r_1()
            .border_color(border)
            .child(
                div()
                    .px_2()
                    .py_1()
                    .text_sm()
                    .font_weight(gpui::FontWeight::SEMIBOLD)
                    .child("Browse"),
            )
            .child(
                ui::navigation_item(
                    "scope-all",
                    "server",
                    "All hosts",
                    Some(entries.hosts.len()),
                    self.scope == Scope::All,
                    cx,
                )
                .on_click(cx.listener(choose(Scope::All))),
            )
            .child(
                ui::navigation_item(
                    "scope-attention",
                    "circle-alert",
                    "Needs attention",
                    Some(attention),
                    self.scope == Scope::NeedsAttention,
                    cx,
                )
                .on_click(cx.listener(choose(Scope::NeedsAttention))),
            );
        column = column.child(ui::section_label("Groups", cx));
        for (index, group) in entries.groups.iter().enumerate() {
            let scope = Scope::Group(group.id.clone());
            column = column.child(
                div().pl(px(12. * group.depth.min(6) as f32)).child(
                    ui::navigation_item(
                        ElementId::NamedInteger("scope-group".into(), index as u64),
                        "folder",
                        group.name.clone(),
                        Some(group.hosts),
                        self.scope == scope,
                        cx,
                    )
                    .on_click(cx.listener(choose(scope))),
                ),
            );
        }
        let ungrouped = entries.hosts.iter().filter(|host| host.group.is_none()).count();
        column = column.child(
            ui::navigation_item(
                "scope-ungrouped",
                "folder-open",
                "Ungrouped",
                Some(ungrouped),
                self.scope == Scope::Ungrouped,
                cx,
            )
            .on_click(cx.listener(choose(Scope::Ungrouped))),
        );
        let tags = entries.tags();
        if !tags.is_empty() {
            column = column.child(ui::section_label("Tags", cx));
        }
        for (index, (tag, count)) in tags.into_iter().enumerate() {
            let scope = Scope::Tag(tag.to_owned());
            column = column.child(
                ui::navigation_item(
                    ElementId::NamedInteger("scope-tag".into(), index as u64),
                    "hash",
                    tag.to_owned(),
                    Some(count),
                    self.scope == scope,
                    cx,
                )
                .on_click(cx.listener(choose(scope))),
            );
        }
        column
    }

    fn scope_title(&self, entries: &Entries) -> String {
        match &self.scope {
            Scope::All => "All hosts".into(),
            Scope::NeedsAttention => "Needs attention".into(),
            Scope::Ungrouped => "Ungrouped".into(),
            Scope::Tag(tag) => format!("#{tag}"),
            Scope::Group(id) => entries
                .groups
                .iter()
                .find(|group| &group.id == id)
                .map_or_else(|| "All hosts".into(), |group| group.name.clone()),
        }
    }

    fn host_card(&self, index: usize, host: &HostCard, editable: bool, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let (danger, muted) = (theme.danger, theme.muted_foreground);
        let account = if host.user.is_empty() {
            "SSH".to_owned()
        } else {
            format!("SSH · {}", host.user)
        };
        let mut actions = div()
            .flex()
            .gap_0p5()
            .invisible()
            .group_hover(CARD, |actions| actions.visible())
            .child(self.open_button(
                ElementId::NamedInteger("host-tmux".into(), index as u64),
                "square-terminal",
                "Open tmux",
                Open::Host(host.id.clone(), true),
                cx,
            ));
        if editable {
            actions = actions.child(self.open_button(
                ElementId::NamedInteger("host-edit".into(), index as u64),
                "pencil",
                "Edit host",
                Open::EditHost(host.id.clone()),
                cx,
            ));
        }
        let id = host.id.clone();
        ui::card(ElementId::NamedInteger("host".into(), index as u64), false, cx)
            .group(CARD)
            .cursor_pointer()
            .flex()
            .gap_2()
            .on_click(cx.listener(move |this, _, window, cx| {
                this.launch(Open::Host(id.clone(), false), window, cx)
            }))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap_0p5()
                    .child(
                        div()
                            .truncate()
                            .font_weight(gpui::FontWeight::MEDIUM)
                            .child(host.name.clone()),
                    )
                    .child(ui::detail(
                        if host.path.is_empty() { "Ungrouped".to_owned() } else { host.path.clone() },
                        cx,
                    ))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(ui::detail(account, cx))
                            .when(!host.ready, |line| {
                                line.child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap_1()
                                        .text_xs()
                                        .text_color(danger)
                                        .child(ui::icon("triangle-alert").xsmall().text_color(danger))
                                        .child("Needs attention"),
                                )
                            }),
                    )
                    .when(!host.tags.is_empty() && settings::show_host_tags(cx), |text| {
                        text.child(
                            div()
                                .pt_1()
                                .flex()
                                .flex_wrap()
                                .gap_1()
                                .children(host.tags.iter().map(|tag| ui::pill(tag.clone(), muted, cx))),
                        )
                    }),
            )
            .child(actions)
            .into_any_element()
    }

    fn hosts_page(&self, entries: &Entries, query: &str, cx: &mut Context<Self>) -> Div {
        let shown: Vec<(usize, &HostCard)> = entries
            .hosts
            .iter()
            .enumerate()
            .filter(|(_, host)| self.scope.holds(host, &entries.groups) && host.matches(query))
            .collect();
        let mut header = div()
            .flex()
            .items_center()
            .justify_between()
            .child(ui::page_title(self.scope_title(entries), Some(shown.len()), cx));
        if entries.editable {
            header = header.child(
                Button::new("new-host")
                    .primary()
                    .small()
                    .icon(ui::icon("plus"))
                    .label("New host")
                    .on_click(cx.listener(|this, _, window, cx| this.launch(Open::NewHost, window, cx))),
            );
        }
        let body = if shown.is_empty() {
            let (title, hint) = if entries.hosts.is_empty() {
                ("No saved hosts", "Add a host to connect to it from here.")
            } else {
                ("No matching hosts", "Change the search, or choose another Group or tag.")
            };
            ui::empty_state("server", title, hint, cx).into_any_element()
        } else {
            div()
                .grid()
                .grid_cols(2)
                .gap_2()
                .children(
                    shown
                        .into_iter()
                        .map(|(index, host)| self.host_card(index, host, entries.editable, cx)),
                )
                .into_any_element()
        };
        div().flex().flex_col().gap_3().child(header).child(body)
    }

    fn keys_page(&self, entries: &Entries, query: &str, cx: &mut Context<Self>) -> Div {
        let shown: Vec<(usize, &KeyCard)> = entries
            .keys
            .iter()
            .enumerate()
            .filter(|(_, key)| matches_text(query, &[&key.name, &key.detail]))
            .collect();
        let mut header = div()
            .flex()
            .items_center()
            .justify_between()
            .child(ui::page_title("Keys", Some(shown.len()), cx));
        if entries.editable {
            header = header.child(
                Button::new("new-key")
                    .primary()
                    .small()
                    .icon(ui::icon("plus"))
                    .label("New key")
                    .on_click(cx.listener(|this, _, window, cx| this.launch(Open::NewKey, window, cx))),
            );
        }
        let danger = cx.theme().danger;
        let body = if shown.is_empty() {
            ui::empty_state(
                "key-round",
                "No SSH keys",
                "Generate or import a key to sign in to your hosts.",
                cx,
            )
            .into_any_element()
        } else {
            div()
                .flex()
                .flex_col()
                .gap_2()
                .children(shown.into_iter().map(|(index, key)| {
                    let id = key.id.clone();
                    let editable = entries.editable;
                    ui::card(ElementId::NamedInteger("key".into(), index as u64), false, cx)
                        .flex()
                        .items_center()
                        .gap_3()
                        .when(editable, |card| {
                            card.cursor_pointer().on_click(cx.listener(move |this, _, window, cx| {
                                this.launch(Open::Key(id.clone()), window, cx)
                            }))
                        })
                        .child(ui::icon("key-round"))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(
                                    div()
                                        .truncate()
                                        .font_weight(gpui::FontWeight::MEDIUM)
                                        .child(key.name.clone()),
                                )
                                .child(ui::detail(key.detail.clone(), cx)),
                        )
                        .when(!key.available, |card| card.child(ui::pill("Unavailable", danger, cx)))
                }))
                .into_any_element()
        };
        div().flex().flex_col().gap_3().child(header).child(body)
    }

    fn databases_page(&self, entries: &Entries, owned: bool, query: &str, cx: &mut Context<Self>) -> Div {
        let shown: Vec<_> = entries
            .catalog
            .databases
            .iter()
            .enumerate()
            .filter(|(_, d)| matches_text(query, &[&d.name, &d.kind, &d.target, &d.route]))
            .collect();
        let mut actions = div().flex().items_center().gap_2();
        if owned {
            actions = actions.child(
                Button::new("database-ports")
                    .outline()
                    .small()
                    .label("Cloud SQL ports")
                    .on_click(cx.listener(|this, _, window, cx| this.launch(Open::DatabasePorts, window, cx))),
            );
        }
        if entries.editable {
            actions = actions.child(
                Button::new("new-database")
                    .primary()
                    .small()
                    .icon(ui::icon("plus"))
                    .label("New database")
                    .on_click(cx.listener(|this, _, window, cx| this.launch(Open::NewDatabase, window, cx))),
            );
        }
        let header = div()
            .flex()
            .items_center()
            .justify_between()
            .child(ui::page_title("Databases", Some(shown.len()), cx))
            .child(actions);
        let body = if shown.is_empty() {
            ui::empty_state(
                "database",
                "No saved databases",
                "Add a PostgreSQL server or a Cloud SQL instance.",
                cx,
            )
            .into_any_element()
        } else {
            div()
                .grid()
                .grid_cols(2)
                .gap_2()
                .children(shown.into_iter().map(|(index, database)| {
                    let id = database.id.clone();
                    let mut hover = div()
                        .flex()
                        .gap_0p5()
                        .invisible()
                        .group_hover(CARD, |actions| actions.visible());
                    if entries.editable {
                        hover = hover.child(self.open_button(
                            ElementId::NamedInteger("database-edit".into(), index as u64),
                            "pencil",
                            "Edit database",
                            Open::EditDatabase(database.id.clone()),
                            cx,
                        ));
                    }
                    ui::card(ElementId::NamedInteger("database".into(), index as u64), false, cx)
                        .group(CARD)
                        .cursor_pointer()
                        .flex()
                        .gap_2()
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.launch(Open::Database(id.clone()), window, cx)
                        }))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .flex_col()
                                .gap_0p5()
                                .child(
                                    div()
                                        .truncate()
                                        .font_weight(gpui::FontWeight::MEDIUM)
                                        .child(database.name.clone()),
                                )
                                .child(ui::detail(format!("{} · {}", database.kind, database.target), cx))
                                .child(ui::detail(database.route.clone(), cx)),
                        )
                        .child(hover)
                }))
                .into_any_element()
        };
        div().flex().flex_col().gap_3().child(header).child(body)
    }

    fn status_bar(&self, entries: Option<&Entries>, owned: bool, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let (border, muted, sidebar) = (theme.border, theme.muted_foreground, theme.sidebar);
        let state = match entries {
            None if self.loading => "Loading the library…".to_owned(),
            None => "The library is unavailable.".to_owned(),
            Some(rows) if owned && !rows.editable => {
                "Reconnect the sync account to edit this library.".to_owned()
            }
            Some(rows) => format!(
                "{} hosts · {} databases · {} keys",
                rows.hosts.len(),
                rows.catalog.databases.len(),
                rows.keys.len()
            ),
        };
        div()
            .h(px(ui::STATUS_HEIGHT))
            .flex_none()
            .flex()
            .items_center()
            .justify_between()
            .px_3()
            .bg(sidebar)
            .border_t_1()
            .border_color(border)
            .text_xs()
            .text_color(muted)
            .child(state)
            .child(lunport_service::identity::current().product_name)
    }
}

impl Render for Connections {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let owned = matches!(cx.global::<Windows>().source, Source::Owned { .. });
        let query = self.query(cx);
        let theme = cx.theme();
        let (background, foreground, danger) = (theme.background, theme.foreground, theme.danger);
        let entries = self.entries.as_ref();
        let mut page = div()
            .id("library-page")
            .flex_1()
            .min_w_0()
            .h_full()
            .overflow_y_scroll()
            .p_4()
            .flex()
            .flex_col()
            .gap_3();
        if let Some(error) = &self.error {
            page = page.child(div().text_color(danger).child(error.clone()));
        }
        match entries {
            Some(rows) => {
                page = page.child(match self.page {
                    Page::Hosts => self.hosts_page(rows, &query, cx),
                    Page::Keys => self.keys_page(rows, &query, cx),
                    Page::Databases => self.databases_page(rows, owned, &query, cx),
                });
            }
            None if self.loading => page = page.child(ui::detail("Loading connections…", cx)),
            None => {}
        }
        let mut columns = div()
            .flex_1()
            .min_h_0()
            .flex()
            .child(self.navigation(entries, owned, cx));
        if let Some(rows) = entries.filter(|_| self.page == Page::Hosts) {
            columns = columns.child(self.browse(rows, cx));
        }
        div()
            .key_context("Connections")
            .on_action(cx.listener(|_, _: &CloseConnections, w, cx| {
                if !crate::system::background(w, cx) {
                    w.remove_window();
                }
            }))
            .size_full()
            .flex()
            .flex_col()
            .bg(background)
            .text_color(foreground)
            .text_sm()
            .child(self.top_bar(owned, cx))
            .child(columns.child(page))
            .child(self.status_bar(entries, owned, cx))
    }
}
