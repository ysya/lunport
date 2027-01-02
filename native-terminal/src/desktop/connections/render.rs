//! The library window, laid out as the web interface lays it out: the navigation column from top to bottom, and beside it the title
//! bar, the column that narrows the hosts, the page of cards with a host's details over its right edge, and the status bar.
use crate::i18n::tr;
use super::*;
use crate::ui;
use gpui::{Div, FontWeight, Stateful, rems};
use gpui_component::{
    ActiveTheme, Disableable, Selectable, Sizable,
    button::{Button, ButtonVariants},
    menu::{DropdownMenu, PopupMenuItem},
};

/// The width of the details that open over the page's right edge.
const DETAILS_WIDTH: f32 = 400.;

use lunport_service::desktop_core::cloud::TransportKind;

impl Connections {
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
        let mut library = group(tr("Library"), cx).child(
            ui::navigation_item(
                "page-hosts",
                "server",
                tr("Hosts"),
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
                        tr("Keys"),
                        entries.map(|rows| self.key_cards(rows).len()),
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
                        tr("AI activity"),
                        None,
                        self.page == Page::Activity,
                        collapsed,
                        cx,
                    )
                    .on_click(cx.listener(page(Page::Activity))),
                );
        }
        let mut connections = group(tr("Connections"), cx);
        if owned {
            connections = connections.child(
                ui::navigation_item(
                    "page-tunnels",
                    "arrow-left-right",
                    tr("Tunnels"),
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
                tr("Databases"),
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
            sections = sections.child(group(tr("Cloud"), cx).child(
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
            ).child(
                ui::navigation_item(
                    "page-aws",
                    "globe",
                    "AWS",
                    None,
                    self.page == Page::Aws,
                    collapsed,
                    cx,
                )
                .on_click(cx.listener(page(Page::Aws))),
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
                .label(tr("Workspace"))
                .child(ui::icon("arrow-up-right"))
                .on_click(cx.listener(|this, _, window, cx| this.launch(Open::Workspace, window, cx))),
        );
        if owned {
            actions = actions.child(
                Button::new("open-sync")
                    .ghost()
                    .small()
                    .icon(ui::icon("cloud"))
                    .label(tr("Sync"))
                    .selected(self.page == Page::Sync)
                    .tooltip(tr("Open Sync"))
                    .on_click(cx.listener(|this, _, window, cx| this.launch(Open::Sync, window, cx))),
            );
        }
        actions = actions
            .child(
                Button::new("settings")
                    .ghost()
                    .small()
                    .icon(ui::icon("settings"))
                    .tooltip(tr("Settings"))
                    .on_click(|_, _, cx| settings::open(cx)),
            )
            .child(
                Button::new("connections-menu")
                    .ghost()
                    .small()
                    .icon(ui::icon("ellipsis"))
                    .tooltip(tr("More options"))
                    .dropdown_menu_with_anchor(gpui::Corner::TopRight, |menu, _, cx| {
                        let mode = if cx.theme().mode.is_dark() { tr("Switch to light mode") } else { tr("Switch to dark mode") };
                        menu.menu_with_icon(tr("Refresh connections"), ui::icon("rotate-cw"), Box::new(ReloadLibrary))
                            .item(PopupMenuItem::new(mode).icon(ui::icon("sun-moon")).on_click(|_, _, cx| {
                                if let Err(error) = settings::toggle_theme(cx) {
                                    eprintln!("Could not change the theme: {error}");
                                }
                            }))
                            .separator()
                            .item(
                                PopupMenuItem::new(tr("AI access"))
                                    .icon(ui::icon("bot"))
                                    .on_click(|_, _, cx| settings::open_ai_access(cx)),
                            )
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
                    .tooltip(if collapsed { tr("Expand sidebar") } else { tr("Collapse sidebar") })
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.navigation_collapsed = !this.navigation_collapsed;
                        cx.notify();
                    })),
            )
            .child(div().flex_1())
            .child(actions)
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
        let details = self.inspected_host();
        let route = details.and_then(|host| host.route.as_ref()).map(|route| &route.kind);
        let address = match route {
            Some(TransportKind::GcpIap { project, instance, .. }) => format!("{project} / {instance}"),
            Some(TransportKind::AwsSsm { region, instance, .. }) => format!("{region} / {instance}"),
            None => host.address.clone(),
        };
        let user = details.map_or(host.user.as_str(), |host| host.effective_user.as_str());
        let reveal = crate::ai_request::reveal;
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
        // Connect and tmux are off while the host cannot connect, as they are in its card's menu; the note below says why.
        let mut buttons = div().my(rems(1.25)).flex().gap(rems(0.5)).child(
            Button::new("details-connect")
                .primary()
                .small()
                .icon(ui::icon("arrow-up-right"))
                .label(tr("Connect"))
                .disabled(!host.ready)
                .on_click(cx.listener({
                    let id = host.id.clone();
                    move |this, _, window, cx| this.launch(Open::Host(id.clone(), false), window, cx)
                }))
                .flex_1(),
        );
        buttons = buttons.child(
            action("details-tmux", "square-terminal", "tmux", Open::Host(host.id.clone(), true), cx)
                .disabled(!host.ready),
        );
        if editable {
            buttons = buttons.child(action("details-edit",
                "pencil",
                tr("Edit"),
                Open::EditHost(host.id.clone()),
                cx,
            ));
        }
        buttons = buttons.child(action("details-files",
            "folder-open",
            tr("Files"),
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
                    .child(reveal(&address)),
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
                    .child(div().font_weight(FontWeight::SEMIBOLD).text_color(danger).child(tr(host.readiness)))
                    .child(div().mt(rems(0.35)).child(super::attention_note(editable, host.problem.as_deref().map(reveal).as_deref()))),
            );
        }
        body = body.children(self.host_ai_access(host, cx).map(|access| access.when(!host.ready, |access| access.mt(rems(0.75)))));
        let connection = match route {
            Some(kind @ TransportKind::GcpIap { project, zone, instance, os_login, pam, .. }) => {
                let who = kind.google().unwrap_or_default();
                let checks = [os_login.then_some(tr("OS Login")), pam.as_ref().map(|_| tr("PAM grant"))]
                    .into_iter().flatten().collect::<Vec<_>>().join(" · ");
                section(tr("Connection"))
                    .child(field(tr("Connect via"), tr("Google Cloud IAP").into(), false))
                    .child(field(tr("Instance"), reveal(&format!("{instance} · {zone}")), true))
                    .child(field(tr("Project"), reveal(project), true))
                    .children(who.profile.as_deref().map(|profile| field(tr("Google Cloud profile"), reveal(profile), false)))
                    .child(field(tr("Google account"), reveal(&crate::workspace::account_label(&who)), false))
                    .children((!checks.is_empty()).then(|| field(tr("Checks"), checks, false)))
            }
            Some(TransportKind::AwsSsm { account_id, region, instance }) => {
                // The profile is this computer's own choice, so a host saved on another device has none here yet.
                let profile = match &host.cloud {
                    Some(super::CloudRoute::Ssm { profile: Some(profile), .. }) => reveal(profile),
                    _ => tr("Not chosen on this computer").to_owned(),
                };
                section(tr("Connection"))
                    .child(field(tr("Connect via"), "AWS SSM".into(), false))
                    .child(field(tr("Instance ID"), reveal(instance), true))
                    .child(field(tr("AWS account"), reveal(account_id), true))
                    .child(field(tr("Region"), reveal(region), true))
                    .child(field(tr("AWS profile"), profile, false))
            }
            None => section(tr("Connection")).child(field(tr("Address"), reveal(&host.address), true)),
        };
        body = body.child(connection
            .child(field(tr("Username"), if user.is_empty() { tr("Terminal default").into() } else { reveal(user) }, true))
            .child(field(tr("Port"), host.port.to_string(), true))
            .child(field(tr("Group"), if host.path.is_empty() { tr("Ungrouped").into() } else { reveal(&host.path) }, false))
        );
        if !host.authentication.is_empty() {
            body = body.child(section(tr("Authentication")).child(field(tr("Method"), host.authentication.clone(), false)));
        }
        body = body.children(self.host_connection_check(section(tr("Connection check")), cx));
        if !host.tags.is_empty() {
            body = body.child(
                section(tr("Tags")).child(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap(rems(0.4))
                        .children(host.tags.iter().map(|tag| ui::tag(tag.clone(), cx))),
                ),
            );
        }
        if !host.notes.is_empty() {
            body = body.child(section(tr("Notes")).child(div().text_size(rems(0.8)).child(host.notes.clone())));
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
                    .child(tr("Connection details"))
                    .child(
                        Button::new("details-close")
                            .ghost()
                            .xsmall()
                            .icon(ui::icon("close"))
                            .tooltip(tr("Close details"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.inspected = None;
                                cx.notify();
                            })),
                    ),
            )
            .child(body)
    }

    fn status_bar(&self, entries: Option<&Entries>, owned: bool, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let (border, muted, card) = (theme.border, theme.muted_foreground, theme.group_box);
        let (status, failed) = self
            .pages
            .get(&Page::Sync)
            .and_then(|page| pages::sync_reading(page, cx))
            .unwrap_or_else(|| {
                let status = entries.and_then(|rows| rows.sync_status.clone());
                let failed = owned && entries.is_some() && status.is_none();
                (status, failed)
            });
        let (state, action) = if owned && (entries.is_some() || failed || status.is_some()) {
            let (text, action) = status.as_ref().map(crate::workspace::sync::summary).unwrap_or_else(|| {
                (tr("Checking sync status…").to_owned(), tr("Open sync"))
            });
            let text = if failed { tr("Sync status unavailable · Open to retry").to_owned() } else { text };
            (text, Some(action))
        } else if entries.is_some() {
            (tr("Local library").to_owned(), None)
        } else if self.loading {
            (tr("Loading the library…").to_owned(), None)
        } else {
            (tr("The library is unavailable.").to_owned(), None)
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
                    .id("sync-status-link")
                    .flex()
                    .items_center()
                    .gap(rems(0.5))
                    .child(ui::icon("cloud").size(rems(0.875)).text_color(muted))
                    .child(state)
                    .when(action.is_some(), |link| {
                        link.cursor_pointer().on_click(cx.listener(|this, _, window, cx| {
                            this.launch(Open::Sync, window, cx);
                        }))
                    }),
            );
        if let Some(action) = action.filter(|_| owned) {
            // Sync now runs a round when one can run, as the web interface's does; every other action opens Sync.
            let round = status
                .clone()
                .filter(|status| action == "Sync now" && status.can_sync);
            let busy = self.syncing || status.as_ref().is_some_and(|status| status.syncing);
            bar = bar.child(
                Button::new("status-sync")
                    .ghost()
                    .xsmall()
                    .label(if self.syncing { tr("Syncing…") } else { tr(action) })
                    .disabled(busy)
                    .on_click(cx.listener(move |this, _, window, cx| match round.clone() {
                        Some(status) => this.sync_now(status, window, cx),
                        None => this.launch(Open::Sync, window, cx),
                    })),
            );
        }
        if entries.is_some_and(|rows| owned && !rows.editable) {
            bar = bar.child(tr("Restore this device’s access in Sync to edit this library."));
        }
        bar.child(div().flex_1()).children(owned.then(|| self.terminal_options(cx)))
    }

    /// Where connections open, as the status bar's menu offers it: Lunport, the system's default terminal or an installed one,
    /// and whether an external one opens a new tab.
    fn terminal_options(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let chosen = settings::terminal_choice(cx);
        let new_tab = settings::new_tab_connect(cx);
        let terminals = self.terminals.clone();
        let name: SharedString = match chosen.as_deref() {
            Some("lunport") => "Lunport".into(),
            Some(id) => terminals
                .iter()
                .find(|terminal| terminal.id == id)
                .map_or_else(|| tr("System default terminal").into(), |terminal| terminal.label.clone().into()),
            None => tr("System default terminal").into(),
        };
        let supports_tab = chosen
            .as_deref()
            .is_some_and(|id| terminals.iter().any(|terminal| terminal.id == id && terminal.supports_new_tab));
        let in_app = chosen.as_deref() == Some("lunport");
        let muted = cx.theme().muted_foreground;
        Button::new("terminal-options")
            .ghost()
            .xsmall()
            .tooltip(tr("Connection options"))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(rems(0.5))
                    .text_size(rems(0.7))
                    .text_color(muted)
                    .child(ui::icon("terminal").size(rems(0.875)))
                    .child(div().max_w(rems(10.)).truncate().child(name))
                    .child(ui::icon("chevron-down").size(rems(0.75))),
            )
            .dropdown_menu_with_anchor(gpui::Corner::BottomRight, move |menu, _, _| {
                let choose = |label: SharedString, id: Option<String>, checked: bool| {
                    PopupMenuItem::new(label).checked(checked).on_click(move |_, _, cx| {
                        if let Err(error) = settings::set_terminal_choice(id.clone(), cx) {
                            eprintln!("Could not save the terminal choice: {error}");
                        }
                    })
                };
                let mut menu = menu
                    .min_w(px(240.))
                    .label(tr("Open connections in"))
                    .item(choose(tr("Lunport (in app)").into(), Some("lunport".into()), in_app))
                    .item(choose(tr("System default terminal").into(), None, chosen.is_none()));
                for terminal in &terminals {
                    let checked = chosen.as_deref() == Some(terminal.id.as_str());
                    menu = menu.item(choose(terminal.label.clone().into(), Some(terminal.id.clone()), checked));
                }
                menu.separator().item(
                    PopupMenuItem::new(tr("Open in a new tab"))
                        .checked(in_app || new_tab)
                        .disabled(!supports_tab)
                        .on_click(move |_, _, cx| {
                            if let Err(error) = settings::set_new_tab_connect(!new_tab, cx) {
                                eprintln!("Could not save the new-tab choice: {error}");
                            }
                        }),
                )
            })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BrowseLayout {
    Sidebar,
    Closed,
    Overlay,
}

impl BrowseLayout {
    fn for_page(width: gpui::Pixels, rem: gpui::Pixels, open: bool) -> Self {
        // Leave room for the search and page actions after taking out the Browse column.
        if width >= rem * (ui::COLLECTIONS_WIDTH + 32.) {
            Self::Sidebar
        } else if open {
            Self::Overlay
        } else {
            Self::Closed
        }
    }
}

impl Render for Connections {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.forget_other_host_check();
        self.reveal_created(window, cx);
        let owned = matches!(cx.global::<Windows>().source, Source::Owned { .. });
        let query = self.query(cx);
        let theme = cx.theme();
        let (background, foreground, danger) = (theme.background, theme.foreground, theme.danger);
        let entries = self.entries.as_ref();
        let rem = window.rem_size();
        let hosts = self.page == Page::Hosts;
        let content_width = window.viewport_size().width
            - rem * if self.navigation_collapsed { ui::NAVIGATION_RAIL } else { ui::NAVIGATION_WIDTH };
        let browse_layout = BrowseLayout::for_page(content_width, rem, self.compact_browse_open);
        let compact = browse_layout != BrowseLayout::Sidebar;
        if !compact {
            self.compact_browse_open = false;
        } else if browse_layout == BrowseLayout::Closed
            && hosts
            && self.find.read(cx).focus_handle(cx).is_focused(window)
        {
            self.search.update(cx, |input, cx| input.focus(window, cx));
        }
        let page_width = content_width
            - if hosts && entries.is_some() && !compact { rem * ui::COLLECTIONS_WIDTH } else { px(0.) };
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
        let own = self.pages.get(&self.page).map(|page| page.view.clone()).or_else(|| {
            let databases = self.databases.clone().filter(|_| self.page == Page::Databases);
            databases.map(Into::into)
        });
        match entries {
            _ if own.is_some() => page = page.child(div().flex_1().min_h_0().children(own)),
            Some(rows) => {
                page = page.child(div().flex_1().min_h_0().child(match self.page {
                    Page::Keys => self.keys_page(rows, window, cx),
                    _ => self.hosts_page(rows, &query, page_width, hosts && compact, window, cx),
                }));
                let chosen = self
                    .inspected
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
                        .child(tr("Loading connections…")),
                )
            }
            None => {}
        }
        let mut content = div().relative().flex_1().min_h_0().flex();
        let mut compact_browse = None;
        if let Some(rows) = entries.filter(|_| hosts) {
            match browse_layout {
                BrowseLayout::Sidebar => content = content.child(self.collections(rows, false, cx)),
                BrowseLayout::Closed => {}
                BrowseLayout::Overlay => {
                    compact_browse = Some(
                        div()
                            .id("compact-browse")
                            .absolute()
                            .inset_0()
                            .occlude()
                            .bg(gpui::hsla(0., 0., 0., 0.2))
                            .on_click(cx.listener(|this, _, window, cx| this.close_browse(window, cx)))
                            .child(
                                div()
                                    .id("compact-browse-panel")
                                    .absolute()
                                    .top_0()
                                    .left_0()
                                    .bottom_0()
                                    .w(rems(ui::COLLECTIONS_WIDTH))
                                    .on_click(|_, _, cx| cx.stop_propagation())
                                    .child(self.collections(rows, true, cx)),
                            ),
                    );
                }
            }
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
        // The Group editor is a dialog in the middle of the window, as wide as the web interface's.
        let group = self.group.as_ref().map(|group| {
            let editor = group.editor.clone();
            div()
                .id("group-layer")
                .absolute()
                .inset_0()
                .occlude()
                .p(rems(1.))
                .flex()
                .items_center()
                .justify_center()
                .bg(gpui::hsla(0., 0., 0., 0.2))
                .on_click(cx.listener({
                    let editor = editor.clone();
                    move |_, _, window, cx| editor.update(cx, |editor, cx| editor.request_close(window, cx))
                }))
                .child(
                    div()
                        .id("group-dialog")
                        .w(rems(36.))
                        .max_w_full()
                        .h(rems(44.))
                        .max_h_full()
                        .overflow_hidden()
                        .border_1()
                        .border_color(ui::mix(foreground, gpui::transparent_black(), 0.1))
                        .rounded(rems(0.7))
                        .bg(cx.theme().popover)
                        .shadow_lg()
                        // A click inside the dialog is not a click on what it dims.
                        .on_click(|_, _, cx| cx.stop_propagation())
                        .child(editor),
                )
        });
        div()
            .relative()
            .key_context("Connections")
            .on_action(cx.listener(|this, _: &DismissEditor, window, cx| {
                if this.organize.is_some() {
                    return this.close_organize(cx);
                }
                if let Some(transfer) = &this.transfer {
                    return pages::dismiss_saved_workspaces(&transfer.page, cx);
                }
                if let Some(group) = &this.group {
                    return group.editor.clone().update(cx, |editor, cx| editor.request_close(window, cx));
                }
                match &this.drawer {
                    Some(drawer) => drawer
                        .editor
                        .clone()
                        .update(cx, |editor, cx| editor.request_close(window, cx)),
                    None if this.compact_browse_open => this.close_browse(window, cx),
                    None if this.inspected.is_some() => {
                        this.inspected = None;
                        cx.notify();
                    }
                    None => cx.propagate(),
                }
            }))
            .on_action(cx.listener(|this, _: &CloseConnections, w, cx| {
                if !crate::system::background(w, cx) && this.may_close(w, cx) {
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
                    // Paint the page last so its window-sized forms cover both bars.
                    .flex_col_reverse()
                    .child(self.status_bar(entries, owned, cx))
                    .child(
                        div().flex_1().min_h_0().flex().flex_col()
                            .child(self.title_bar(owned, cx))
                            .child(content.child(page).children(compact_browse)),
                    ),
            )
            .children(drawer)
            .children(group)
            .children(self.organize_dialog(window, cx))
            .children(self.transfer.iter().map(|transfer| transfer.page.view.clone()))
            .children(crate::identity::mcp_notice::render(window, cx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn browse_leaves_room_for_search_at_narrow_window_widths() {
        let rem = px(16.);
        assert_eq!(BrowseLayout::for_page(px(600.), rem, false), BrowseLayout::Closed);
        assert_eq!(BrowseLayout::for_page(px(600.), rem, true), BrowseLayout::Overlay);
        assert_eq!(BrowseLayout::for_page(px(850.), rem, true), BrowseLayout::Sidebar);
    }
}
