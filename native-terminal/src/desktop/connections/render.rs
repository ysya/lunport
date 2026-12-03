//! The library window, laid out as the web interface lays it out: the navigation column from top to bottom, and beside it the title
//! bar, the column that narrows the hosts, the page of cards with a host's details over its right edge, and the status bar.
use super::*;
use crate::ui;
use gpui::{AnyElement, Div, ElementId, FontWeight, Stateful, rems};
use gpui_component::{
    ActiveTheme, Selectable, Sizable,
    button::{Button, ButtonVariants},
    menu::DropdownMenu,
};

/// The name the cards share, so that a card's own actions appear while the pointer is over that card.
const CARD: &str = "library-card";
/// The least width of a host card, and the space between cards.
const CARD_MIN: f32 = 18.;
const CARD_GAP: f32 = 0.6;
/// The width of the details that open over the page's right edge.
const DETAILS_WIDTH: f32 = 400.;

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

    fn navigation(&self, entries: Option<&Entries>, owned: bool, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let (sidebar, border, primary) = (theme.sidebar, theme.border, theme.primary);
        let collapsed = self.navigation_collapsed;
        let mac = cfg!(target_os = "macos");
        let page = |page: Page| {
            move |this: &mut Self, _: &gpui::ClickEvent, window: &mut Window, cx: &mut Context<Self>| {
                this.show(page, window, cx)
            }
        };
        let group = |heading: &'static str, cx: &App| {
            let column = div().flex().flex_col().gap(rems(0.25));
            if collapsed {
                column
            } else {
                column.child(ui::navigation_heading(heading, cx))
            }
        };
        let mut library = group("Library", cx).child(
            ui::navigation_item(
                "page-hosts",
                "server",
                "Hosts",
                entries.map(|rows| rows.hosts.len()),
                self.page == Page::Hosts,
                collapsed,
                cx,
            )
            .on_click(cx.listener(page(Page::Hosts))),
        );
        if owned {
            library = library
                .child(
                    ui::navigation_item(
                        "page-keys",
                        "key-round",
                        "Keys",
                        entries.map(|rows| rows.keys.len()),
                        self.page == Page::Keys,
                        collapsed,
                        cx,
                    )
                    .on_click(cx.listener(page(Page::Keys))),
                )
                .child(
                    ui::navigation_item(
                        "page-activity",
                        "bot",
                        "AI activity",
                        None,
                        self.page == Page::Activity,
                        collapsed,
                        cx,
                    )
                    .on_click(cx.listener(page(Page::Activity))),
                );
        }
        let mut connections = group("Connections", cx);
        if owned {
            connections = connections.child(
                ui::navigation_item(
                    "page-tunnels",
                    "arrow-left-right",
                    "Tunnels",
                    None,
                    self.page == Page::Tunnels,
                    collapsed,
                    cx,
                )
                .on_click(cx.listener(page(Page::Tunnels))),
            );
        }
        connections = connections.child(
            ui::navigation_item(
                "page-databases",
                "database",
                "Databases",
                entries.map(|rows| rows.catalog.databases.len()),
                self.page == Page::Databases,
                collapsed,
                cx,
            )
            .on_click(cx.listener(page(Page::Databases))),
        );
        let mut sections = div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .gap(rems(0.65))
            .px(rems(0.6))
            .py(rems(0.75))
            .child(library)
            .child(connections);
        if owned {
            sections = sections.child(group("Cloud", cx).child(
                ui::navigation_item(
                    "page-cloud",
                    "cloud",
                    "Google Cloud",
                    None,
                    self.page == Page::Cloud,
                    collapsed,
                    cx,
                )
                .on_click(cx.listener(page(Page::Cloud))),
            ));
        }
        // The product's name has a row of its own under the window's buttons on macOS.
        let header = div()
            .flex_none()
            .min_h(rems(if mac && !collapsed { 6. } else { ui::BAR_HEIGHT }))
            .px(rems(1.15))
            .flex()
            .items_center()
            .when(mac && !collapsed, |header| header.items_end().pb(rems(0.85)))
            .when(!(mac && collapsed), |header| {
                header.child(
                    div()
                        .flex()
                        .items_center()
                        .gap(rems(0.5))
                        .text_size(rems(0.9))
                        .font_weight(ui::WEIGHT_650)
                        .child(ui::icon("lunport").size(rems(1.25)).text_color(primary))
                        .when(!collapsed, |name| {
                            name.child(lunport_service::identity::current().product_name)
                        }),
                )
            });
        div()
            .w(rems(if collapsed { ui::NAVIGATION_RAIL } else { ui::NAVIGATION_WIDTH }))
            .flex_none()
            .h_full()
            .flex()
            .flex_col()
            .overflow_hidden()
            .bg(sidebar)
            .border_r_1()
            .border_color(border)
            .child(header)
            .child(sections)
    }

    fn title_bar(&self, owned: bool, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let (border, card) = (theme.border, theme.group_box);
        let collapsed = self.navigation_collapsed;
        let mut actions = div().flex_none().flex().items_center().gap(rems(0.25)).child(
            Button::new("open-workspace")
                .outline()
                .small()
                .label("Workspace")
                .child(ui::icon("arrow-up-right"))
                .on_click(cx.listener(|this, _, window, cx| this.launch(Open::Workspace, window, cx))),
        );
        if owned {
            actions = actions.child(
                Button::new("open-sync")
                    .ghost()
                    .small()
                    .icon(ui::icon("cloud"))
                    .label("Sync")
                    .selected(self.page == Page::Sync)
                    .tooltip("Open Sync")
                    .on_click(cx.listener(|this, _, window, cx| this.launch(Open::Sync, window, cx))),
            );
        }
        actions = actions
            .child(
                Button::new("settings")
                    .ghost()
                    .small()
                    .icon(ui::icon("settings"))
                    .tooltip("Settings")
                    .on_click(|_, _, cx| settings::open(cx)),
            )
            .child(
                Button::new("connections-menu")
                    .ghost()
                    .small()
                    .icon(ui::icon("ellipsis"))
                    .dropdown_menu_with_anchor(gpui::Corner::TopRight, |menu, _, _| {
                        menu.menu_with_icon("Reload", ui::icon("rotate-cw"), Box::new(ReloadLibrary))
                    }),
            );
        div()
            .min_h(rems(ui::BAR_HEIGHT))
            .flex_none()
            .flex()
            .items_center()
            .gap(rems(0.75))
            .px(rems(1.))
            .border_b_1()
            .border_color(border)
            .bg(card)
            // With the column collapsed to its rail on macOS the bar stays clear of the window's buttons.
            .child(
                Button::new("toggle-navigation")
                    .ghost()
                    .small()
                    .icon(ui::icon(if collapsed { "panel-left-open" } else { "panel-left-close" }))
                    .tooltip(if collapsed { "Expand sidebar" } else { "Collapse sidebar" })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.navigation_collapsed = !this.navigation_collapsed;
                        cx.notify();
                    })),
            )
            .child(div().flex_1())
            .child(actions)
    }

    /// A heading of the browse column that opens and closes its section, with the section's own actions beside it.
    fn collection_heading(
        &self,
        id: &'static str,
        label: &'static str,
        open: bool,
        toggle: fn(&mut Self),
        actions: Vec<Button>,
        cx: &mut Context<Self>,
    ) -> Div {
        let hover = cx.theme().accent;
        div()
            .mt(rems(0.6))
            .pt(rems(0.55))
            .border_t_1()
            .border_color(cx.theme().border)
            .flex()
            .items_center()
            .child(
                div()
                    .id(id)
                    .flex_1()
                    .min_w_0()
                    .px(rems(0.55))
                    .py(rems(0.45))
                    .flex()
                    .items_center()
                    .gap(rems(0.55))
                    .rounded(rems(0.4))
                    .cursor_pointer()
                    .text_size(rems(0.8))
                    .font_weight(FontWeight::SEMIBOLD)
                    .hover(move |heading| heading.bg(hover))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        toggle(this);
                        cx.notify();
                    }))
                    .child(ui::icon(if open { "chevron-down" } else { "chevron-right" }))
                    .child(label),
            )
            .children(actions)
    }

    /// The column that narrows the Hosts page: every host, those that need attention, each Group and each tag.
    fn collections(&self, entries: &Entries, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let (border, background, muted, primary) =
            (theme.border, theme.background, theme.muted_foreground, theme.primary);
        let find = self.find.read(cx).value().trim().to_lowercase();
        let found = |name: &str| find.is_empty() || name.to_lowercase().contains(&find);
        let choose = |scope: Scope| {
            move |this: &mut Self, _: &gpui::ClickEvent, _: &mut Window, cx: &mut Context<Self>| {
                this.scope = scope.clone();
                this.selected = None;
                cx.notify();
            }
        };
        let attention = entries.hosts.iter().filter(|host| !host.ready).count();
        let mut list = div()
            .id("collections")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .gap(rems(0.15))
            .px(rems(0.5))
            .pt(rems(0.25))
            .pb(rems(1.))
            .child(
                ui::collection_item(
                    "scope-all",
                    "server",
                    "All hosts",
                    entries.hosts.len(),
                    self.scope == Scope::All,
                    cx,
                )
                .on_click(cx.listener(choose(Scope::All))),
            )
            .child(
                ui::collection_item(
                    "scope-attention",
                    "circle-alert",
                    "Needs attention",
                    attention,
                    self.scope == Scope::NeedsAttention,
                    cx,
                )
                .on_click(cx.listener(choose(Scope::NeedsAttention))),
            );
        let mut group_actions = Vec::new();
        if entries.editable {
            group_actions.push(
                Button::new("new-group")
                    .ghost()
                    .xsmall()
                    .icon(ui::icon("plus"))
                    .tooltip("New group")
                    .on_click(cx.listener(|this, _, window, cx| this.launch(Open::NewGroup, window, cx))),
            );
        }
        list = list.child(self.collection_heading(
            "collection-groups",
            "Groups",
            self.groups_open,
            |this| this.groups_open = !this.groups_open,
            group_actions,
            cx,
        ));
        if self.groups_open {
            for (index, group) in entries.groups.iter().enumerate().filter(|(_, group)| found(&group.name)) {
                let scope = Scope::Group(group.id.clone());
                let chosen = self.scope == scope;
                let hover = cx.theme().accent;
                let foreground = if chosen { primary } else { cx.theme().foreground };
                let mut row = div()
                    .id(ElementId::NamedInteger("scope-group".into(), index as u64))
                    .group(CARD)
                    .ml(rems(0.7 * group.depth.min(6) as f32))
                    .px(rems(0.5))
                    .py(rems(0.4))
                    .flex()
                    .items_center()
                    .gap(rems(0.4))
                    .rounded(rems(0.4))
                    .cursor_pointer()
                    .text_color(foreground)
                    .when(chosen, |row| row.bg(ui::selected(cx)))
                    .when(!chosen, |row| row.hover(move |row| row.bg(hover)))
                    .on_click(cx.listener(choose(scope)))
                    .child(
                        div()
                            .size(rems(1.25))
                            .flex_none()
                            .flex()
                            .items_center()
                            .justify_center()
                            .child(ui::icon("folder").text_color(primary)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(
                                div()
                                    .truncate()
                                    .text_size(rems(0.8))
                                    .font_weight(ui::WEIGHT_550)
                                    .child(group.name.clone()),
                            )
                            .child(div().text_size(rems(0.7)).text_color(muted).child(format!(
                                "{} {}",
                                group.hosts,
                                if group.hosts == 1 { "host" } else { "hosts" }
                            ))),
                    );
                if entries.editable {
                    row = row.child(
                        div().invisible().group_hover(CARD, |actions| actions.visible()).child(
                            self.open_button(
                                ElementId::NamedInteger("group-edit".into(), index as u64),
                                "ellipsis",
                                "Edit group",
                                Open::EditGroup(group.id.clone()),
                                cx,
                            ),
                        ),
                    );
                }
                list = list.child(row);
            }
            let ungrouped = entries.hosts.iter().filter(|host| host.group.is_none()).count();
            if found("ungrouped") {
                list = list.child(
                    div().pl(rems(0.55)).child(
                        ui::collection_item(
                            "scope-ungrouped",
                            "folder-open",
                            "Ungrouped",
                            ungrouped,
                            self.scope == Scope::Ungrouped,
                            cx,
                        )
                        .on_click(cx.listener(choose(Scope::Ungrouped))),
                    ),
                );
            }
        }
        let tags: Vec<_> = entries.tags().into_iter().filter(|(tag, _)| found(tag)).collect();
        if !entries.tags().is_empty() {
            list = list.child(self.collection_heading(
                "collection-tags",
                "Tags",
                self.tags_open,
                |this| this.tags_open = !this.tags_open,
                Vec::new(),
                cx,
            ));
        }
        if self.tags_open {
            for (index, (tag, count)) in tags.into_iter().enumerate() {
                let scope = Scope::Tag(tag.to_owned());
                list = list.child(
                    div().pl(rems(0.55)).child(
                        ui::collection_item(
                            ElementId::NamedInteger("scope-tag".into(), index as u64),
                            "hash",
                            tag.to_owned(),
                            count,
                            self.scope == scope,
                            cx,
                        )
                        .on_click(cx.listener(choose(scope))),
                    ),
                );
            }
        }
        div()
            .w(rems(ui::COLLECTIONS_WIDTH))
            .flex_none()
            .h_full()
            .flex()
            .flex_col()
            .border_r_1()
            .border_color(border)
            .bg(background)
            .child(
                div()
                    .px(rems(0.85))
                    .pt(rems(1.))
                    .pb(rems(0.5))
                    .text_size(rems(0.8))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child("Browse"),
            )
            .child(
                div().mx(rems(0.55)).mb(rems(0.5)).child(
                    Input::new(&self.find)
                        .small()
                        .prefix(ui::icon("search").size(rems(0.875)).text_color(muted)),
                ),
            )
            .child(list)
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
        let (danger, muted, primary, border, card, background) = (
            theme.danger,
            theme.muted_foreground,
            theme.primary,
            theme.border,
            theme.group_box,
            theme.background,
        );
        let chosen = self.selected.as_deref() == Some(host.id.as_str());
        let connection = if host.user.is_empty() {
            "SSH".to_owned()
        } else {
            format!("SSH · {}", host.user)
        };
        let id = host.id.clone();
        let mut edit = div()
            .w(rems(2.25))
            .flex_none()
            .flex()
            .items_center()
            .justify_center();
        if editable {
            edit = edit.child(
                div()
                    .when(!chosen, |edit| edit.invisible().group_hover(CARD, |edit| edit.visible()))
                    .child(self.open_button(
                        ElementId::NamedInteger("host-edit".into(), index as u64),
                        "pencil",
                        "Edit host",
                        Open::EditHost(host.id.clone()),
                        cx,
                    )),
            );
        }
        div()
            .id(ElementId::NamedInteger("host".into(), index as u64))
            .group(CARD)
            .h(rems(if host.path.is_empty() { 4.25 } else { 5.2 }))
            .min_w_0()
            .flex()
            .rounded(rems(0.4))
            .border_1()
            .cursor_pointer()
            .when(chosen, |card| card.bg(ui::selected(cx)).border_color(primary))
            .when(!chosen, |surface| {
                surface
                    .bg(ui::mix(card, background, 0.65))
                    .border_color(ui::mix(border, gpui::transparent_black(), 0.65))
                    .hover(move |surface| surface.bg(card).border_color(ui::mix(primary, border, 0.35)))
            })
            .on_click(cx.listener(move |this, _, _, cx| {
                this.selected = (this.selected.as_deref() != Some(id.as_str())).then(|| id.clone());
                cx.notify();
            }))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .pl(rems(0.8))
                    .py(rems(0.65))
                    .flex()
                    .flex_col()
                    .justify_center()
                    .gap(rems(0.25))
                    .child(
                        div()
                            .child(
                                div()
                                    .truncate()
                                    .text_size(rems(0.875))
                                    .line_height(gpui::relative(1.35))
                                    .font_weight(ui::WEIGHT_550)
                                    .child(host.name.clone()),
                            )
                            .when(!host.path.is_empty(), |identity| {
                                identity.child(
                                    div()
                                        .truncate()
                                        .text_size(rems(0.7))
                                        .line_height(gpui::relative(1.3))
                                        .text_color(muted)
                                        .child(host.path.clone()),
                                )
                            }),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(rems(0.55))
                            .min_w_0()
                            .child(
                                div()
                                    .truncate()
                                    .text_size(rems(0.75))
                                    .line_height(gpui::relative(1.4))
                                    .text_color(muted)
                                    .child(connection),
                            )
                            .when(!host.ready, |line| {
                                line.child(
                                    div()
                                        .flex_none()
                                        .flex()
                                        .items_center()
                                        .gap(rems(0.25))
                                        .text_size(rems(0.68))
                                        .text_color(danger)
                                        .child(ui::icon("triangle-alert").size(rems(0.8)).text_color(danger))
                                        .child("Needs attention"),
                                )
                            }),
                    ),
            )
            .child(edit)
            .into_any_element()
    }

    /// The page's own search, which narrows its cards and whose first match Enter opens.
    fn toolbar(&self, cx: &mut Context<Self>) -> Div {
        let muted = cx.theme().muted_foreground;
        let shortcut = if cfg!(target_os = "macos") { "⌘ F" } else { "Ctrl F" };
        div()
            .flex_none()
            .px(rems(ui::PAGE_INSET))
            .pb(rems(1.))
            .flex()
            .items_center()
            .gap(rems(0.8))
            .child(
                div().flex_1().max_w(rems(30.)).child(
                    Input::new(&self.search)
                        .prefix(ui::icon("search").text_color(muted))
                        .suffix(div().text_size(rems(0.7)).text_color(muted).child(shortcut)),
                ),
            )
    }

    fn page_header(&self, title: Div, actions: Div) -> Div {
        div()
            .flex_none()
            .px(rems(ui::PAGE_INSET))
            .pt(rems(1.1))
            .pb(rems(0.85))
            .flex()
            .items_center()
            .justify_between()
            .gap(rems(1.))
            .child(title)
            .child(actions)
    }

    fn create_button(
        &self,
        id: &'static str,
        label: &'static str,
        action: Open,
        cx: &mut Context<Self>,
    ) -> Button {
        Button::new(id)
            .primary()
            .small()
            .icon(ui::icon("plus"))
            .label(label)
            .on_click(cx.listener(move |this, _, window, cx| this.launch(action.clone(), window, cx)))
    }

    /// As many columns as fit cards of the least width in `width` of page.
    fn columns(width: gpui::Pixels, rem: gpui::Pixels) -> u16 {
        let available = width - rem * (2. * ui::PAGE_INSET);
        let (card, gap) = (rem * CARD_MIN, rem * CARD_GAP);
        (((available + gap) / (card + gap)).floor() as u16).max(1)
    }

    fn hosts_page(&self, entries: &Entries, query: &str, width: gpui::Pixels, window: &Window, cx: &mut Context<Self>) -> Div {
        let shown: Vec<(usize, &HostCard)> = entries
            .hosts
            .iter()
            .enumerate()
            .filter(|(_, host)| self.scope.holds(host, &entries.groups) && host.matches(query))
            .collect();
        let mut actions = div().flex().items_center().gap(rems(0.5));
        if entries.editable {
            actions = actions.child(self.create_button("new-host", "New host", Open::NewHost, cx));
        }
        let header = self.page_header(ui::page_title(self.scope_title(entries), Some(shown.len()), cx), actions);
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
                .grid_cols(Self::columns(width, window.rem_size()))
                .gap(rems(CARD_GAP))
                .children(
                    shown
                        .into_iter()
                        .map(|(index, host)| self.host_card(index, host, entries.editable, cx)),
                )
                .into_any_element()
        };
        div()
            .size_full()
            .flex()
            .flex_col()
            .child(header)
            .child(self.toolbar(cx))
            .child(
                div()
                    .id("hosts-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .px(rems(ui::PAGE_INSET))
                    .pb(rems(2.))
                    .child(body),
            )
    }

    fn keys_page(&self, entries: &Entries, query: &str, cx: &mut Context<Self>) -> Div {
        let shown: Vec<(usize, &KeyCard)> = entries
            .keys
            .iter()
            .enumerate()
            .filter(|(_, key)| matches_text(query, &[&key.name, &key.detail]))
            .collect();
        let mut actions = div().flex().items_center().gap(rems(0.5));
        if entries.editable {
            actions = actions.child(self.create_button("new-key", "New key", Open::NewKey, cx));
        }
        let header = self.page_header(ui::page_title("Keys", Some(shown.len()), cx), actions);
        let theme = cx.theme();
        let (border, muted, danger, hover) = (theme.border, theme.muted_foreground, theme.danger, theme.accent);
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
                .border_t_1()
                .border_color(border)
                .children(shown.into_iter().map(|(index, key)| {
                    let id = key.id.clone();
                    div()
                        .id(ElementId::NamedInteger("key".into(), index as u64))
                        .min_h(rems(3.75))
                        .px(rems(0.8))
                        .py(rems(0.7))
                        .flex()
                        .items_center()
                        .gap(rems(0.8))
                        .border_b_1()
                        .border_color(border)
                        .hover(move |row| row.bg(hover))
                        .when(entries.editable, |row| {
                            row.cursor_pointer().on_click(cx.listener(move |this, _, window, cx| {
                                this.launch(Open::Key(id.clone()), window, cx)
                            }))
                        })
                        .child(ui::icon("key-round").text_color(muted))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .child(
                                    div()
                                        .truncate()
                                        .text_size(rems(0.9))
                                        .font_weight(FontWeight::MEDIUM)
                                        .child(key.name.clone()),
                                )
                                .child(
                                    div()
                                        .truncate()
                                        .text_size(rems(0.75))
                                        .text_color(muted)
                                        .child(key.detail.clone()),
                                ),
                        )
                        .when(!key.available, |row| {
                            row.child(div().text_size(rems(0.75)).text_color(danger).child("Unavailable"))
                        })
                }))
                .into_any_element()
        };
        div()
            .size_full()
            .flex()
            .flex_col()
            .child(header)
            .child(self.toolbar(cx))
            .child(
                div()
                    .id("keys-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .px(rems(ui::PAGE_INSET))
                    .pb(rems(2.))
                    .child(body),
            )
    }

    fn databases_page(&self, entries: &Entries, owned: bool, query: &str, width: gpui::Pixels, window: &Window, cx: &mut Context<Self>) -> Div {
        let shown: Vec<_> = entries
            .catalog
            .databases
            .iter()
            .enumerate()
            .filter(|(_, d)| matches_text(query, &[&d.name, &d.kind, &d.target, &d.route]))
            .collect();
        let mut actions = div().flex().items_center().gap(rems(0.5));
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
            actions = actions.child(self.create_button("new-database", "New database", Open::NewDatabase, cx));
        }
        let header = self.page_header(ui::page_title("Databases", Some(shown.len()), cx), actions);
        let theme = cx.theme();
        let (muted, primary, border, card, background) =
            (theme.muted_foreground, theme.primary, theme.border, theme.group_box, theme.background);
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
                .grid_cols(Self::columns(width, window.rem_size()))
                .gap(rems(CARD_GAP))
                .children(shown.into_iter().map(|(index, database)| {
                    let id = database.id.clone();
                    let mut edit = div().w(rems(2.25)).flex_none().flex().items_center().justify_center();
                    if entries.editable {
                        edit = edit.child(
                            div().invisible().group_hover(CARD, |edit| edit.visible()).child(
                                self.open_button(
                                    ElementId::NamedInteger("database-edit".into(), index as u64),
                                    "pencil",
                                    "Edit database",
                                    Open::EditDatabase(database.id.clone()),
                                    cx,
                                ),
                            ),
                        );
                    }
                    div()
                        .id(ElementId::NamedInteger("database".into(), index as u64))
                        .group(CARD)
                        .h(rems(5.2))
                        .min_w_0()
                        .flex()
                        .rounded(rems(0.4))
                        .border_1()
                        .border_color(ui::mix(border, gpui::transparent_black(), 0.65))
                        .bg(ui::mix(card, background, 0.65))
                        .cursor_pointer()
                        .hover(move |surface| surface.bg(card).border_color(ui::mix(primary, border, 0.35)))
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.launch(Open::Database(id.clone()), window, cx)
                        }))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .pl(rems(0.8))
                                .py(rems(0.65))
                                .flex()
                                .flex_col()
                                .justify_center()
                                .gap(rems(0.25))
                                .child(
                                    div()
                                        .truncate()
                                        .text_size(rems(0.875))
                                        .font_weight(ui::WEIGHT_550)
                                        .child(database.name.clone()),
                                )
                                .child(
                                    div()
                                        .truncate()
                                        .text_size(rems(0.7))
                                        .text_color(muted)
                                        .child(format!("{} · {}", database.kind, database.target)),
                                )
                                .child(
                                    div()
                                        .truncate()
                                        .text_size(rems(0.75))
                                        .text_color(muted)
                                        .child(database.route.clone()),
                                ),
                        )
                        .child(edit)
                }))
                .into_any_element()
        };
        div()
            .size_full()
            .flex()
            .flex_col()
            .child(header)
            .child(self.toolbar(cx))
            .child(
                div()
                    .id("databases-scroll")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .px(rems(ui::PAGE_INSET))
                    .pb(rems(2.))
                    .child(body),
            )
    }

    /// The chosen host's connection details, over the page's right edge.
    fn details(&self, host: &HostCard, editable: bool, cx: &mut Context<Self>) -> Stateful<Div> {
        let theme = cx.theme();
        let (border, card, background, muted, primary, danger) = (
            theme.border,
            theme.group_box,
            theme.background,
            theme.muted_foreground,
            theme.primary,
            theme.danger,
        );
        let family = ui::mono(cx);
        let field = |name: &'static str, value: String, mono: bool| {
            div()
                .flex()
                .justify_between()
                .items_baseline()
                .gap(rems(1.))
                .text_size(rems(0.78))
                .child(div().flex_none().text_color(muted).child(name))
                .child(
                    div()
                        .min_w_0()
                        .truncate()
                        .when(mono, |value| value.font_family(family.clone()))
                        .child(value),
                )
        };
        let section = |title: &'static str| {
            div()
                .mt(rems(1.25))
                .pt(rems(1.25))
                .border_t_1()
                .border_color(border)
                .flex()
                .flex_col()
                .gap(rems(0.9))
                .child(
                    div()
                        .text_size(rems(0.8))
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(title),
                )
        };
        let action = |id: &'static str, icon: &str, label: &'static str, open: Open, cx: &mut Context<Self>| {
            Button::new(id)
                .outline()
                .small()
                .icon(ui::icon(icon).size(rems(0.875)))
                .label(label)
                .on_click(cx.listener(move |this, _, window, cx| this.launch(open.clone(), window, cx)))
                .flex_1()
        };
        let mut buttons = div().my(rems(1.25)).flex().gap(rems(0.5)).child(
            Button::new("details-connect")
                .primary()
                .small()
                .icon(ui::icon("arrow-up-right"))
                .label("Connect")
                .on_click(cx.listener({
                    let id = host.id.clone();
                    move |this, _, window, cx| this.launch(Open::Host(id.clone(), false), window, cx)
                }))
                .flex_1(),
        );
        buttons = buttons.child(action("details-tmux",
            "square-terminal",
            "tmux",
            Open::Host(host.id.clone(), true),
            cx,
        ));
        if editable {
            buttons = buttons.child(action("details-edit",
                "pencil",
                "Edit",
                Open::EditHost(host.id.clone()),
                cx,
            ));
        }
        buttons = buttons.child(action("details-files",
            "folder-open",
            "Files",
            Open::HostFiles(host.id.clone()),
            cx,
        ));
        let mut body = div()
            .id("details-scroll")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .p(rems(1.25))
            .child(
                div()
                    .size(rems(3.5))
                    .mb(rems(1.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .border_1()
                    .border_color(border)
                    .rounded(rems(1.))
                    .bg(background)
                    .child(ui::icon("server").size(rems(1.4)).text_color(primary)),
            )
            .child(
                div()
                    .text_size(px(16.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(host.name.clone()),
            )
            .child(
                div()
                    .mt(rems(0.35))
                    .font_family(ui::mono(cx))
                    .text_size(rems(0.8))
                    .text_color(muted)
                    .child(host.address.clone()),
            )
            .child(buttons);
        if !host.ready {
            body = body.child(
                div()
                    .p(rems(0.8))
                    .border_1()
                    .border_color(ui::mix(danger, border, 0.3))
                    .rounded(rems(0.5))
                    .text_size(rems(0.8))
                    .child(div().font_weight(FontWeight::SEMIBOLD).text_color(danger).child("Needs attention"))
                    .child(
                        div()
                            .mt(rems(0.35))
                            .child("Review this host’s settings and key before connecting."),
                    ),
            );
        }
        body = body.child(
            section("Connection")
                .child(field("Address", host.address.clone(), true))
                .child(field(
                    "Username",
                    if host.user.is_empty() { "Terminal default".into() } else { host.user.clone() },
                    true,
                ))
                .child(field("Port", host.port.to_string(), true))
                .child(field(
                    "Group",
                    if host.path.is_empty() { "Ungrouped".into() } else { host.path.clone() },
                    false,
                )),
        );
        if !host.authentication.is_empty() {
            body = body.child(section("Authentication").child(field("Method", host.authentication.clone(), false)));
        }
        if !host.tags.is_empty() {
            body = body.child(
                section("Tags").child(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap(rems(0.4))
                        .children(host.tags.iter().map(|tag| ui::tag(tag.clone(), cx))),
                ),
            );
        }
        if !host.notes.is_empty() {
            body = body.child(section("Notes").child(div().text_size(rems(0.8)).child(host.notes.clone())));
        }
        div()
            .id("details")
            .absolute()
            .top_0()
            .bottom_0()
            .right_0()
            .w(px(DETAILS_WIDTH))
            .max_w_full()
            .flex()
            .flex_col()
            .border_l_1()
            .border_color(border)
            .bg(card)
            .shadow_lg()
            // A click inside the details is not a click on the cards under them.
            .on_click(|_, _, cx| cx.stop_propagation())
            .child(
                div()
                    .flex_none()
                    .px(rems(1.))
                    .py(rems(0.9))
                    .flex()
                    .items_center()
                    .justify_between()
                    .border_b_1()
                    .border_color(border)
                    .text_size(rems(0.78))
                    .text_color(muted)
                    .child("Connection details")
                    .child(
                        Button::new("details-close")
                            .ghost()
                            .xsmall()
                            .icon(ui::icon("close"))
                            .tooltip("Close details")
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.selected = None;
                                cx.notify();
                            })),
                    ),
            )
            .child(body)
    }

    fn status_bar(&self, entries: Option<&Entries>, owned: bool, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let (border, muted, card) = (theme.border, theme.muted_foreground, theme.group_box);
        let (state, action) = match entries {
            None if self.loading => ("Loading the library…".to_owned(), None),
            None => ("The library is unavailable.".to_owned(), None),
            Some(rows) => match &rows.sync {
                Some((text, action)) => (text.clone(), Some(*action)),
                None => ("Local library".to_owned(), None),
            },
        };
        let mut bar = div()
            .min_h(rems(ui::STATUS_HEIGHT))
            .flex_none()
            .flex()
            .items_center()
            .gap(rems(0.6))
            .px(rems(1.))
            .py(rems(0.25))
            .border_t_1()
            .border_color(border)
            .bg(card)
            .text_size(rems(0.7))
            .text_color(muted)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(rems(0.5))
                    .child(ui::icon("cloud").size(rems(0.875)).text_color(muted))
                    .child(state),
            );
        if let Some(action) = action.filter(|_| owned) {
            bar = bar.child(
                Button::new("status-sync")
                    .ghost()
                    .xsmall()
                    .label(action)
                    .on_click(cx.listener(|this, _, window, cx| this.launch(Open::Sync, window, cx))),
            );
        }
        if entries.is_some_and(|rows| owned && !rows.editable) {
            bar = bar.child("Reconnect the sync account to edit this library.");
        }
        bar.child(div().flex_1()).children(entries.map(|rows| {
            format!(
                "{} hosts · {} databases · {} keys",
                rows.hosts.len(),
                rows.catalog.databases.len(),
                rows.keys.len()
            )
        }))
    }
}

impl Render for Connections {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let owned = matches!(cx.global::<Windows>().source, Source::Owned { .. });
        let query = self.query(cx);
        let theme = cx.theme();
        let (background, foreground, danger) = (theme.background, theme.foreground, theme.danger);
        let entries = self.entries.as_ref();
        let rem = window.rem_size();
        let hosts = self.page == Page::Hosts;
        // What is left for the page once the columns beside it have their widths.
        let page_width = window.viewport_size().width
            - rem * if self.navigation_collapsed { ui::NAVIGATION_RAIL } else { ui::NAVIGATION_WIDTH }
            - if hosts && entries.is_some() { rem * ui::COLLECTIONS_WIDTH } else { px(0.) };
        let mut page = div().relative().flex_1().min_w_0().h_full().flex().flex_col();
        if let Some(error) = &self.error {
            page = page.child(
                div()
                    .px(rems(ui::PAGE_INSET))
                    .pt(rems(0.75))
                    .text_color(danger)
                    .child(error.clone()),
            );
        }
        // A page that is a view of its own reads what it shows itself.
        let own = self.pages.get(&self.page).map(|page| page.view.clone());
        match entries {
            _ if own.is_some() => page = page.child(div().flex_1().min_h_0().children(own)),
            Some(rows) => {
                page = page.child(div().flex_1().min_h_0().child(match self.page {
                    Page::Keys => self.keys_page(rows, &query, cx),
                    Page::Databases => self.databases_page(rows, owned, &query, page_width, window, cx),
                    _ => self.hosts_page(rows, &query, page_width, window, cx),
                }));
                let chosen = self
                    .selected
                    .as_ref()
                    .filter(|_| hosts)
                    .and_then(|id| rows.hosts.iter().find(|host| &host.id == id));
                if let Some(host) = chosen {
                    page = page.child(self.details(host, rows.editable, cx));
                }
            }
            None if self.loading => {
                page = page.child(
                    div()
                        .p(rems(ui::PAGE_INSET))
                        .text_color(cx.theme().muted_foreground)
                        .child("Loading connections…"),
                )
            }
            None => {}
        }
        let mut content = div().flex_1().min_h_0().flex();
        if let Some(rows) = entries.filter(|_| hosts) {
            content = content.child(self.collections(rows, cx));
        }
        // The editor's drawer covers the window's right edge. The rest waits behind it, dimmed further than the web interface
        // dims it, which blurs it as well.
        let drawer = self.drawer.as_ref().map(|drawer| {
            let editor = drawer.editor.clone();
            div()
                .id("editor-layer")
                .absolute()
                .inset_0()
                .occlude()
                .bg(gpui::hsla(0., 0., 0., 0.2))
                .on_click(cx.listener({
                    let editor = editor.clone();
                    move |_, _, window, cx| {
                        editor.update(cx, |editor, cx| editor.request_close(window, cx))
                    }
                }))
                .child(
                    div()
                        .id("editor-drawer")
                        .absolute()
                        .top_0()
                        .bottom_0()
                        .right_0()
                        .w(rems(ui::DRAWER_WIDTH))
                        .max_w_full()
                        .border_l_1()
                        .border_color(cx.theme().border)
                        .shadow(ui::drawer_shadow())
                        // A click inside the drawer is not a click on what it dims.
                        .on_click(|_, _, cx| cx.stop_propagation())
                        .child(editor),
                )
        });
        div()
            .relative()
            .key_context("Connections")
            .on_action(cx.listener(|this, _: &DismissEditor, window, cx| {
                match &this.drawer {
                    Some(drawer) => drawer
                        .editor
                        .clone()
                        .update(cx, |editor, cx| editor.request_close(window, cx)),
                    None => cx.propagate(),
                }
            }))
            .on_action(cx.listener(|_, _: &CloseConnections, w, cx| {
                if !crate::system::background(w, cx) {
                    w.remove_window();
                }
            }))
            .on_action(cx.listener(|this, _: &ReloadLibrary, _, cx| this.refresh(cx)))
            .size_full()
            .flex()
            .bg(background)
            .text_color(foreground)
            .child(self.navigation(entries, owned, cx))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .h_full()
                    .flex()
                    .flex_col()
                    .child(self.title_bar(owned, cx))
                    .child(content.child(page))
                    .child(self.status_bar(entries, owned, cx)),
            )
            .children(drawer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_page_holds_as_many_card_columns_as_fit_and_never_none() {
        let rem = px(15.);
        // Two cards of 18 rem and their gap need 549 px between the page's insets.
        assert_eq!(Connections::columns(px(48. + 549.), rem), 2);
        assert_eq!(Connections::columns(px(48. + 548.), rem), 1);
        assert_eq!(Connections::columns(px(200.), rem), 1);
        assert_eq!(Connections::columns(px(48. + 3. * 270. + 2. * 9.), rem), 3);
    }
}
