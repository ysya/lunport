//! The chrome around a session, as the web interface's workspace draws it: the strip of session tabs with each one's state, the
//! status bar under a terminal, the banner that offers to reconnect an ended shell, and the header of a terminal docked below
//! another tab.
use crate::i18n::{message, tr};
use super::*;
use crate::{tmux_view::spinner, ui};
use gpui::{FontWeight, Hsla, rems};
#[cfg(feature = "owned-core")]
use lunport_service::desktop_core::sql::ports::DatabaseEnvironment;
use gpui_component::{
    ActiveTheme, Disableable, Sizable,
    button::{Button, ButtonVariants},
    menu::{DropdownMenu, PopupMenu, PopupMenuItem},
};

/// Where a shell's connection stands, as its tab and status bar tell it.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Phase {
    Connecting,
    /// The host's key or a credential is waiting for the person's answer.
    Question,
    Open,
    /// The shell is open and its server does not answer.
    Silent,
    /// An automatic attempt to reconnect is waiting for its turn.
    Waiting,
    Failed,
    Ended,
}

impl Shell {
    pub(super) fn phase(&self) -> Phase {
        #[cfg(feature = "owned-core")]
        if self.approval.is_some() {
            return Phase::Question;
        }
        if self.ended {
            if self.waiting() {
                Phase::Waiting
            } else if self.failed {
                Phase::Failed
            } else {
                Phase::Ended
            }
        } else if self.port.ready.get() {
            if self.health.link.silent() { Phase::Silent } else { Phase::Open }
        } else {
            Phase::Connecting
        }
    }
}

/// What the reconnect banner says about an ended shell.
struct Recovery {
    title: String,
    text: String,
    hint: &'static str,
    needs_key: bool,
}

/// The banner's words for the way a shell ended. A missing or unusable private key is told apart from other failures, in the
/// broker's own sentences, so the person knows to look at Keys rather than retry.
fn recovery(shell: &Shell, phase: Phase) -> Recovery {
    const KEY_PROBLEMS: [(&str, &str); 4] = [
        ("The saved SSH private key does not match this key reference.", "SSH key identity mismatch"),
        ("The saved private key differs from the encrypted account copy.", "SSH key sync required"),
        ("The saved SSH private key could not be parsed.", "SSH private key unreadable"),
        ("The saved private key's passphrase state does not match this key reference.", "SSH key metadata mismatch"),
    ];
    if let Some((text, title)) = KEY_PROBLEMS.iter().find(|(text, _)| *text == shell.status) {
        return Recovery {
            title: tr(title).into(),
            text: tr(text).into(),
            hint: tr("Open Keys to review the fingerprint, sync state and the host’s selected key. The saved private key has been retained."),
            needs_key: true,
        };
    }
    if let Some((host, _)) = missing_key(&shell.status) {
        return Recovery {
            title: tr("SSH private key unavailable").into(),
            text: message("The SSH private key for “{0}” is unavailable on this device.", &[&host]),
            hint: tr("Review or restore the expected key before retrying."),
            needs_key: true,
        };
    }
    match phase {
        Phase::Waiting => Recovery {
            title: tr("Reconnecting automatically").into(),
            text: message("Attempt {0} · Enter to retry now", &[&shell.attempt_number()]),
            hint: tr("Previous output stays here. Reconnect opens a new shell."),
            needs_key: false,
        },
        Phase::Failed => Recovery {
            title: tr("Connection failed").into(),
            text: shell.status.clone(),
            hint: tr("Review the error above, then try again."),
            needs_key: false,
        },
        _ => Recovery {
            title: tr("Session ended").into(),
            text: shell.status.clone(),
            hint: tr("Previous output stays here. Reconnect opens a new shell."),
            needs_key: false,
        },
    }
}

/// The host and key named in the broker's "<host> needs key <id> on this device." sentence.
pub(super) fn missing_key(status: &str) -> Option<(&str, &str)> {
    let rest = status.strip_suffix(" on this device.")?;
    let rest = rest.strip_suffix(" material").unwrap_or(rest);
    let (host, key) = rest.rsplit_once(" needs key ")?;
    (key.len() == 32 && key.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) && !host.is_empty())
        .then_some((host, key))
}

/// A button of the web interface's `xs` size: a 1.5rem high row of an optional icon and its label.
fn extra_small(id: impl Into<gpui::ElementId>, icon: Option<&str>, label: impl Into<SharedString>) -> Button {
    Button::new(id).xsmall().h(rems(1.5)).px(rems(0.5)).child(
        div()
            .flex()
            .items_center()
            .gap(rems(0.25))
            .text_size(rems(0.75))
            .line_height(gpui::relative(1.))
            .font_weight(FontWeight::MEDIUM)
            .children(icon.map(|name| ui::icon(name).size(rems(0.75))))
            .child(label.into()),
    )
}

/// A ghost button that is its icon alone, at the web interface's `icon-xs` size.
fn icon_extra_small(id: impl Into<gpui::ElementId>, icon: &str, tooltip: &'static str) -> Button {
    Button::new(id)
        .ghost()
        .xsmall()
        .size(rems(1.5))
        .icon(ui::icon(icon).size(rems(0.75)))
        .tooltip(tooltip)
}

/// A button of the web interface's `sm` size, as the reconnect banner and the dock's header hold.
fn small(id: impl Into<gpui::ElementId>, icon: Option<&str>, label: impl Into<SharedString>, text: f32) -> Button {
    Button::new(id).small().h(rems(1.75)).px(rems(0.625)).child(
        div()
            .flex()
            .items_center()
            .gap(rems(0.25))
            .text_size(rems(text))
            .line_height(gpui::relative(1.))
            .font_weight(FontWeight::MEDIUM)
            .children(icon.map(|name| ui::icon(name).size(rems(0.875))))
            .child(label.into()),
    )
}

/// What a session's state looks like at `size` rems: a turning loader while it connects, an alert when it failed or does not answer,
/// an unplugged cable when it ended, otherwise the kind of session.
fn state_icon(id: impl Into<gpui::ElementId>, state: Option<Phase>, kind: &'static str, size: f32, danger: Hsla, warning: Hsla) -> gpui::AnyElement {
    match state {
        Some(Phase::Connecting | Phase::Question | Phase::Waiting) => spinner(id, size).into_any_element(),
        Some(Phase::Failed) => ui::icon("circle-alert").size(rems(size)).text_color(danger).into_any_element(),
        Some(Phase::Silent) => ui::icon("circle-alert").size(rems(size)).text_color(warning).into_any_element(),
        Some(Phase::Ended) => ui::icon("unplug").size(rems(size)).into_any_element(),
        _ => ui::icon(kind).size(rems(size)).into_any_element(),
    }
}

/// The glyph of an open connection in the status bar.
fn link_icon(troubled: bool) -> gpui::AnyElement {
    ui::icon(if troubled { "circle-alert" } else { "check" }).size(rems(0.75)).into_any_element()
}

/// The state of a connection in the status bar.
fn state_label(glyph: gpui::AnyElement, label: String) -> gpui::Div {
    div()
        .flex()
        .flex_none()
        .max_w(gpui::relative(0.5))
        .items_center()
        .gap(rems(0.33))
        .child(glyph)
        .child(div().truncate().child(label))
}

impl Workspace {
    /// Where the saved host is reached, as the status bar shows it: the user, the address and the port.
    pub(super) fn address(&self, host_id: Option<&str>) -> String {
        let id = host_id.unwrap_or_default();
        #[cfg(feature = "owned-core")]
        if let Some(host) = self.records.as_ref().and_then(|s| s.hosts.iter().find(|host| host.id == id)) {
            return format!("{}@{}:{}", super::palette::effective_user(host), host.effective_address, host.effective_port);
        }
        self.library
            .hosts()
            .iter()
            .find(|host| host.id == id)
            .map(|host| host.address.clone())
            .unwrap_or_default()
    }

    #[cfg(feature = "owned-core")]
    pub(super) fn database_environment(&self, content: &Content, cx: &App) -> Option<DatabaseEnvironment> {
        match content {
            Content::Database(id) => self.library.databases().iter().find(|db| db.id == *id)?.environment,
            Content::Console(view) | Content::ConsoleTable { view, .. } => {
                let console = view.read(cx);
                console.environment().or_else(|| {
                    self.library.databases().iter().find(|db| db.id == console.database_id())?.environment
                })
            }
            _ => None,
        }
    }

    /// A tab's state and the icon of its kind.
    fn tab_state(&self, content: &Content, cx: &App) -> (Option<Phase>, &'static str) {
        match content {
            Content::Shell(shell) => (Some(shell.phase()), "terminal"),
            Content::Tmux(view) => {
                let view = view.read(cx);
                let state = if view.ended() {
                    Phase::Ended
                } else if view.connecting() {
                    Phase::Connecting
                } else if view.link().silent() {
                    Phase::Silent
                } else {
                    Phase::Open
                };
                (Some(state), "square-terminal")
            }
            Content::Database(_) => (None, "database"),
            #[cfg(feature = "owned-core")]
            Content::Console(_) => (None, "database"),
            #[cfg(feature = "owned-core")]
            Content::ConsoleTable { .. } => (None, "table-2"),
            #[cfg(feature = "owned-core")]
            Content::HostFiles(_) => (None, "folder"),
        }
    }

    /// The name a tab shows: a tmux tab names its host and, once attached, the session.
    pub(super) fn tab_label(tab: &Tab, cx: &App) -> String {
        match &tab.content {
            Content::Tmux(view) => {
                let host = tab.name.trim_end_matches(" · tmux");
                match view.read(cx).session_name() {
                    Some(session) => format!("{host} / {session}"),
                    None => tab.name.clone(),
                }
            }
            _ => tab.name.clone(),
        }
    }

    /// The strip of open sessions under the header. Only a window with sessions shows it.
    pub(super) fn tab_strip(&self, cx: &mut Context<Self>) -> Option<impl IntoElement + use<>> {
        if self.tabs.is_empty() {
            return None;
        }
        let theme = cx.theme().clone();
        let mut strip = div()
            .id("tabs")
            .flex()
            .flex_1()
            .min_w_0()
            .overflow_x_scroll();
        for tab in &self.tabs {
            let id = tab.id;
            let chosen = self.layout.active == id;
            let (state, kind) = self.tab_state(&tab.content, cx);
            #[cfg(feature = "owned-core")]
            let source = match &tab.content {
                Content::ConsoleTable { owner, .. } => self.tab(*owner).map(|tab| tab.name.clone()),
                _ => None,
            };
            #[cfg(not(feature = "owned-core"))]
            let source: Option<String> = None;
            #[cfg(feature = "owned-core")]
            let environment = self.database_environment(&tab.content, cx).map(|environment| {
                let color = match (environment, theme.mode.is_dark()) {
                    (DatabaseEnvironment::Prod, false) => 0xbf303b,
                    (DatabaseEnvironment::Prod, true) => 0xff7b84,
                    (DatabaseEnvironment::Staging, false) => 0xc08a00,
                    (DatabaseEnvironment::Staging, true) => 0xe5b53a,
                    (DatabaseEnvironment::Dev, false) => 0x8a8f98,
                    (DatabaseEnvironment::Dev, true) => 0xa3a8b1,
                };
                (rgb(color), environment == DatabaseEnvironment::Prod)
            });
            #[cfg(not(feature = "owned-core"))]
            let environment: Option<(gpui::Rgba, bool)> = None;
            // Under the pointer a tab that is not the chosen one gets a ground, its name and symbol in the chosen
            // tab's colour, and its ×.
            let hover = theme.accent;
            let close_hover = if chosen { theme.accent } else { hover.blend(theme.foreground.opacity(0.12)) };
            let (foreground, danger, warning) = (theme.foreground, theme.danger, theme.warning);
            let label = SharedString::from(Self::tab_label(tab, cx));
            let symbol = if chosen {
                div().child(state_icon(("tab-state", id), state, kind, 0.875, danger, warning))
            } else {
                ui::hover_restyle(
                    move |shown| shown.text_color(foreground),
                    move |shown| state_icon((if shown { "tab-state-hovered" } else { "tab-state" }, id), state, kind, 0.875, danger, warning),
                )
            };
            strip = strip.child(
                div()
                    .group(ui::HOVER)
                    .relative()
                    .h_full()
                    .flex()
                    .flex_none()
                    .items_center()
                    .min_w_0()
                    .max_w(rems(14.))
                    .border_b(px(2.))
                    .border_color(if chosen { theme.primary } else { gpui::transparent_black() })
                    .text_color(if chosen { theme.foreground } else { theme.muted_foreground })
                    .when(chosen, |tab| tab.bg(theme.background))
                    .when(!chosen, |tab| tab.hover(|tab| tab.bg(hover)))
                    .children(environment.map(|(color, _)| {
                        div().absolute().top_0().left_0().right_0().h(rems(0.1875)).bg(color)
                    }))
                    .child(
                        div()
                            .id(("tab", id))
                            .tab_index(0)
                            .flex()
                            .items_center()
                            .gap(rems(0.47))
                            .min_w_0()
                            .h_full()
                            .pl(rems(0.8))
                            .pr(rems(0.27))
                            .cursor_pointer()
                            .text_size(rems(0.8))
                            .child(symbol.flex_none())
                            .child(div().min_w_0().flex().flex_col()
                                .child(div().truncate().child(ui::hover_tint((!chosen).then_some(foreground), move || label.clone())))
                                .children(source.map(|name| div().truncate().text_size(rems(0.7)).text_color(theme.muted_foreground).child(name))))
                            .children(environment.filter(|(_, prod)| *prod).map(|(color, _)| {
                                div().flex_none().px(rems(0.25)).border_1().border_color(color)
                                    .rounded(rems(0.1875)).text_size(rems(0.625))
                                    .line_height(rems(0.875)).font_weight(FontWeight::BOLD)
                                    .text_color(color).child("PROD")
                            }))
                            .on_click(cx.listener(move |this, _, window, cx| this.select(id, window, cx))),
                    )
                    .child(
                        div()
                            .id(("tab-close", id))
                            .flex()
                            .flex_none()
                            .items_center()
                            .justify_center()
                            .w(rems(1.47))
                            .h(rems(1.6))
                            .mr(rems(0.53))
                            .rounded(rems(0.27))
                            .cursor_pointer()
                            .opacity(if chosen { 1. } else { 0. })
                            .group_hover(ui::HOVER, |close| close.opacity(1.))
                            .hover(|close| close.bg(close_hover))
                            .child(ui::icon("close").size(rems(0.75)).text_color(theme.muted_foreground))
                            .on_click(cx.listener(move |this, _, window, cx| {
                                cx.stop_propagation();
                                this.request_close(id, window, cx);
                            })),
                    ),
            );
        }
        Some(
            div()
                .flex()
                    .flex_none()
                .h(rems(2.8))
                .border_b_1()
                .border_color(theme.border)
                .bg(theme.group_box)
                .child(strip),
        )
    }

    /// The banner under an ended shell's output: why it ended and the way to a new connection.
    pub(super) fn recovery_banner(&self, id: usize, shell: &Shell, cx: &mut Context<Self>) -> Option<gpui::Div> {
        let phase = shell.phase();
        if !matches!(phase, Phase::Waiting | Phase::Failed | Phase::Ended) {
            return None;
        }
        let theme = cx.theme().clone();
        let words = recovery(shell, phase);
        let glyph = match phase {
            Phase::Waiting => spinner(("recovery-state", id), 1.).into_any_element(),
            _ if words.needs_key => ui::icon("key-round").size(rems(1.)).into_any_element(),
            Phase::Failed => ui::icon("circle-alert").size(rems(1.)).into_any_element(),
            _ => ui::icon("unplug").size(rems(1.)).into_any_element(),
        };
        let again = match phase {
            Phase::Waiting => tr("Retry now"),
            Phase::Failed => tr("Try again"),
            _ => tr("Reconnect"),
        };
        let mut actions = div().flex().flex_wrap().flex_none().items_center().gap(rems(0.4));
        #[cfg(feature = "owned-core")]
        if words.needs_key {
            let targeted = missing_key(&shell.status).is_some();
            actions = actions.child(if targeted {
                small(("repair-key", id), Some("key-round"), tr("Repair key…"), 0.8)
                    .primary()
                    .disabled(self.repairing_key)
                    .on_click(cx.listener(move |this, _, window, cx| this.repair_key(id, window, cx)))
            } else {
                small(("open-keys", id), Some("key-round"), tr("Open Keys"), 0.8)
                    .primary()
                    .on_click(|_, _, cx| crate::connections::open_in_library(crate::connections::Open::Keys, cx))
            });
        }
        let reconnect = small(("reconnect", id), Some("rotate-cw"), again, 0.8)
            .on_click(cx.listener(move |this, _, window, cx| this.reconnect_shell(id, window, cx)));
        actions = actions.child(if words.needs_key && cfg!(feature = "owned-core") {
            reconnect.outline()
        } else {
            reconnect.primary()
        });
        if phase == Phase::Waiting {
            actions = actions.child(
                small(("stop-retrying", id), None, tr("Stop retrying"), 0.8)
                    .outline()
                    .on_click(cx.listener(move |this, _, _, cx| this.stop_retrying(id, cx))),
            );
        }
        Some(
            div()
                .flex()
                .flex_none()
                .items_center()
                .gap(rems(0.67))
                .mx(rems(0.93))
                .mb(rems(0.67))
                .px(rems(0.8))
                .py(rems(0.67))
                .border_1()
                .border_color(theme.border)
                .rounded(rems(0.53))
                .bg(theme.group_box)
                .text_size(rems(0.8))
                .text_color(theme.muted_foreground)
                .child(div().flex_none().child(glyph))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(
                            div()
                                .text_color(theme.foreground)
                                .font_weight(FontWeight::MEDIUM)
                                .child(words.title),
                        )
                        .child(div().child(words.text))
                        .child(div().child(words.hint)),
                )
                .child(actions),
        )
    }

    /// The bar under a session: where it is connected and how, and what can be done with it.
    pub(super) fn status_bar(&self, id: usize, content: &Content, docked: bool, cx: &mut Context<Self>) -> gpui::Div {
        let theme = cx.theme().clone();
        let view = cx.entity().downgrade();
        let dock_label = if docked { tr("Undock") } else { tr("Dock below") };
        let mut connection = div().flex().flex_1().items_center().gap(rems(0.93)).min_w_0();
        let mut actions = div().flex().flex_none().items_center().gap(rems(0.2));
        let mut warning = None;
        match content {
            Content::Shell(shell) => {
                let phase = shell.phase();
                let label = match phase {
                    Phase::Failed => recovery(shell, phase).title,
                    Phase::Question => tr("Authentication required").into(),
                    Phase::Open | Phase::Silent => shell.health.label(),
                    _ => shell.status.clone(),
                };
                let troubled = matches!(phase, Phase::Open | Phase::Silent) && shell.health.troubled();
                let status = label.clone();
                let glyph = match phase {
                    Phase::Connecting | Phase::Question | Phase::Waiting => {
                        spinner(("status-state", id), 0.75).into_any_element()
                    }
                    Phase::Failed => ui::icon("circle-alert").size(rems(0.75)).into_any_element(),
                    Phase::Open | Phase::Silent => link_icon(troubled),
                    Phase::Ended => ui::icon("unplug").size(rems(0.75)).into_any_element(),
                };
                let address = self.address(Some(&shell.host_id));
                connection = connection
                    .child(div().min_w_0().truncate().child(address.clone()))
                    .child(
                        state_label(glyph, label)
                            .when(phase == Phase::Failed, |status| status.text_color(theme.danger))
                            .when(troubled, |status| status.text_color(theme.warning)),
                    );
                let searchable = phase != Phase::Question;
                let (cols, rows) = shell.port.dimensions.get();
                let name = self.tab(id).map(|tab| tab.name.clone()).unwrap_or_default();
                let waiting = shell.waiting();
                let reconnects = shell.reconnects(cx);
                let text_size = crate::settings::terminal_font_size(cx);
                let keys = shell.view.read(cx).focus_handle();
                #[cfg(all(debug_assertions, feature = "owned-core"))]
                let preview_options = self.preview_terminal_options;
                #[cfg(not(all(debug_assertions, feature = "owned-core")))]
                let preview_options = false;
                actions = actions
                    .when(matches!(phase, Phase::Open | Phase::Silent), |actions| {
                        actions.child(
                            icon_extra_small(("reconnect", id), "rotate-cw", tr("Reconnect terminal"))
                                .on_click(cx.listener(move |this, _, window, cx| this.request_reconnect(id, window, cx))),
                        )
                    })
                    .child(
                        icon_extra_small(("find", id), "search", if cfg!(target_os = "macos") { tr("Find in terminal (⌘F)") } else { tr("Find in terminal (Ctrl+F)") })
                            .disabled(!searchable)
                            .on_click(cx.listener(move |this, _, window, cx| {
                                if let Some(shell) = this.shell(id) {
                                    shell.view.update(cx, |view, cx| view.open_search(window, cx));
                                }
                            })),
                    )
                    .child(
                        icon_extra_small(("terminal-options", id), "ellipsis", tr("Terminal options"))
                            .dropdown_menu_with_anchor(gpui::Corner::BottomRight, move |menu: PopupMenu, window, cx| {
                                let on = |run: fn(&mut Workspace, usize, &mut Window, &mut Context<Workspace>)| {
                                    let view = view.clone();
                                    move |_: &ClickEvent, window: &mut Window, cx: &mut App| {
                                        let _ = view.update(cx, |this, cx| run(this, id, window, cx));
                                    }
                                };
                                let submenu_keys = keys.clone();
                                let menu = menu
                                    .check_side(gpui_component::Side::Right)
                                    .action_context(keys.clone())
                                    .item(PopupMenuItem::label(name.clone()))
                                    .item(PopupMenuItem::label(address.clone()))
                                    .item(PopupMenuItem::label(status.clone()))
                                    .item(PopupMenuItem::label(format!("SSH · {cols} × {rows}")))
                                    .separator();
                                #[cfg(feature = "owned-core")]
                                let menu = menu.item(
                                    PopupMenuItem::new(tr("Open files"))
                                        .icon(ui::icon("folder"))
                                        .on_click(on(Workspace::open_shell_files)),
                                );
                                let menu = menu
                                    .item(
                                        PopupMenuItem::new(tr("Find in terminal"))
                                            .icon(ui::icon("search"))
                                            .action(Box::new(crate::terminal::FindTerminal))
                                            .disabled(!searchable)
                                            .on_click(on(|this, id, window, cx| {
                                                if let Some(shell) = this.shell(id) {
                                                    shell.view.update(cx, |view, cx| view.open_search(window, cx));
                                                }
                                            })),
                                    )
                                    .item(PopupMenuItem::new(tr("Copy selection")).icon(ui::icon("copy")).on_click(on(
                                        |this, id, _, cx| {
                                            if let Some(view) = this.shell(id).map(|shell| shell.view.clone()) {
                                                view.update(cx, |view, cx| view.copy_selection(cx));
                                            }
                                        },
                                    )))
                                    .submenu_with_icon_and_hint(
                                        Some(ui::icon("type")),
                                        tr("Text size"),
                                        Some(format!("{text_size} px").into()),
                                        window,
                                        cx,
                                        move |menu, _, _| {
                                            menu.action_context(submenu_keys.clone())
                                                .item(
                                                    PopupMenuItem::new(tr("Increase"))
                                                        .icon(ui::icon("plus"))
                                                        .action(Box::new(crate::terminal::IncreaseTextSize))
                                                        .disabled(text_size >= 24)
                                                        .on_click(|_, _, cx| crate::terminal::change_text_size(Some(1), cx)),
                                                )
                                                .item(
                                                    PopupMenuItem::new(tr("Decrease"))
                                                        .icon(ui::icon("minus"))
                                                        .action(Box::new(crate::terminal::DecreaseTextSize))
                                                        .disabled(text_size <= 10)
                                                        .on_click(|_, _, cx| crate::terminal::change_text_size(Some(-1), cx)),
                                                )
                                                .item(
                                                    PopupMenuItem::new(tr("Reset to default"))
                                                        .action(Box::new(crate::terminal::ResetTextSize))
                                                        .on_click(|_, _, cx| crate::terminal::change_text_size(None, cx)),
                                                )
                                        },
                                    )
                                    .separator()
                                    .item(PopupMenuItem::new(tr("Automatically reconnect")).checked(reconnects).on_click({
                                        let view = view.clone();
                                        move |_, _, cx| {
                                            let _ = view.update(cx, |this, cx| this.set_reconnects(id, !reconnects, cx));
                                        }
                                    }))
                                    .item(
                                        PopupMenuItem::new(tr("Reconnect"))
                                            .icon(ui::icon("rotate-cw"))
                                            .disabled(matches!(phase, Phase::Connecting | Phase::Question))
                                            .on_click(on(|this, id, window, cx| this.request_reconnect(id, window, cx))),
                                    )
                                    .when(
                                        matches!(phase, Phase::Open | Phase::Silent | Phase::Connecting | Phase::Question | Phase::Waiting),
                                        |menu| {
                                            menu.item(
                                                ui::danger_item(
                                                    if waiting { tr("Stop retrying") } else { tr("Disconnect session") },
                                                    Some("unplug"),
                                                    false,
                                                    cx,
                                                )
                                                .on_click(on(|this, id, window, cx| this.request_disconnect(id, window, cx))),
                                            )
                                        },
                                    );
                                // The native workspace's own: docking and closing the terminal.
                                menu.separator()
                                    .item(PopupMenuItem::new(dock_label).icon(ui::icon("panel-bottom")).on_click(on(
                                        |this, id, window, cx| {
                                            if this.layout.docked == Some(id) {
                                                this.undock(window, cx)
                                            } else {
                                                this.dock(id, window, cx)
                                            }
                                        },
                                    )))
                                    .item(
                                        PopupMenuItem::new(tr("Close terminal"))
                                            .icon(ui::icon("close"))
                                            .on_click(on(|this, id, window, cx| this.request_close(id, window, cx))),
                                    )
                            })
                            .default_open(preview_options),
                    );
            }
            Content::Tmux(tmux) => {
                let read = tmux.read(cx);
                let attached = read.attached();
                let session = read.session_name().map(str::to_owned);
                connection = connection
                    .child(div().min_w_0().truncate().child(self.address(read.host_id())))
                    .children(session.clone().map(|name| {
                        div().min_w_0().truncate().text_color(theme.foreground).child(name)
                    }))
                    .when(attached, |connection| {
                        let silent = read.link().silent();
                        connection.child(
                            state_label(link_icon(silent), read.link().label())
                                .when(silent, |state| state.text_color(theme.warning)),
                        )
                    });
                if read.may_end_on_detach() {
                    warning = Some(
                        div()
                            .flex_none()
                            .text_size(rems(0.73))
                            .child(tr("May end when the last client detaches")),
                    );
                }
                let tmux = tmux.downgrade();
                let detach = tmux.clone();
                actions = actions
                    .child(
                        extra_small(("detach", id), Some("unplug"), if session.is_some() { tr("Detach") } else { tr("Close") })
                            .outline()
                            .on_click(move |_, _, cx| {
                                let _ = detach.update(cx, |view, cx| view.request_detach(cx));
                            }),
                    )
                    .child(
                        icon_extra_small(("tmux-options", id), "ellipsis", tr("tmux options"))
                            .dropdown_menu_with_anchor(gpui::Corner::BottomRight, move |menu: PopupMenu, window, cx| {
                                let (view, tmux) = (view.clone(), tmux.clone());
                                let find = tmux.clone();
                                let mut menu = menu
                                    .item(PopupMenuItem::new(tr("Find in pane")).icon(ui::icon("search")).on_click(
                                        move |_, window, cx| {
                                            let terminal = find
                                                .upgrade()
                                                .and_then(|tmux| tmux.read(cx).active_terminal().cloned());
                                            if let Some(terminal) = terminal {
                                                terminal.update(cx, |view, cx| view.open_search(window, cx));
                                            }
                                        },
                                    ))
                                    .item(PopupMenuItem::new(dock_label).icon(ui::icon("panel-bottom")).on_click(
                                        move |_, window, cx| {
                                            let _ = view.update(cx, |this, cx| {
                                                if this.layout.docked == Some(id) {
                                                    this.undock(window, cx)
                                                } else {
                                                    this.dock(id, window, cx)
                                                }
                                            });
                                        },
                                    ));
                                if attached {
                                    menu = TmuxView::layout_options(menu, &tmux, window, cx).separator();
                                    for (label, session) in
                                        [(tr("Terminate window…"), false), (tr("Terminate session…"), true)]
                                    {
                                        let tmux = tmux.clone();
                                        menu = menu.item(ui::danger_item(label, None, false, cx).on_click(move |_, window, cx| {
                                            let _ = tmux.update(cx, |view, cx| view.request_end(session, window, cx));
                                        }));
                                    }
                                }
                                menu
                            }),
                    );
            }
            _ => {}
        }
        div()
            .flex()
            .flex_none()
            .items_center()
            .justify_between()
            .gap(rems(0.67))
            .h(rems(2.13))
            .pl(rems(0.93))
            .pr(rems(0.67))
            .border_t_1()
            .border_color(theme.border)
            .text_size(rems(0.8))
            .text_color(theme.muted_foreground)
            .child(connection)
            .children(warning)
            .child(actions)
    }

    /// The header of the terminal docked below another tab: its name, and making it larger, hiding it or ending it.
    pub(super) fn dock_header(&self, id: usize, content: &Content, cx: &mut Context<Self>) -> gpui::Div {
        let theme = cx.theme().clone();
        let tmux = matches!(content, Content::Tmux(_));
        let name = self
            .tab(id)
            .map(|tab| Self::tab_label(tab, cx))
            .unwrap_or_default();
        let maximized = self.layout.maximized;
        let ghost = |id: (&'static str, usize), icon: Option<&'static str>, label: &'static str| {
            small(id, icon, label, 0.75).ghost()
        };
        div()
            .flex()
            .flex_none()
            .items_center()
            .justify_between()
            .gap(rems(0.5))
            .min_h(rems(2.25))
            .px(rems(0.65))
            .border_b_1()
            .border_color(theme.border)
            .bg(theme.group_box)
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(rems(0.375))
                    .min_w_0()
                    .text_size(rems(0.8))
                    .font_weight(ui::WEIGHT_550)
                    .child(
                        ui::icon(if tmux { "square-terminal" } else { "terminal" })
                            .size(rems(1.))
                            .flex_none()
                            .text_color(theme.muted_foreground),
                    )
                    .child(div().truncate().child(name)),
            )
            .child(
                div()
                    .flex()
                    .flex_none()
                    .items_center()
                    .gap(rems(0.375))
                    .child(
                        ghost(
                            ("maximize", id),
                            Some(if maximized { "panel-bottom" } else { "maximize-2" }),
                            if maximized { tr("Dock") } else { tr("Maximize") },
                        )
                        .on_click(cx.listener(move |this, _, window, cx| {
                            this.layout.maximized = !this.layout.maximized;
                            this.focus_tab(id, window, cx);
                            cx.notify();
                        })),
                    )
                    .child(
                        ghost(("hide", id), Some("minus"), tr("Hide"))
                            .on_click(cx.listener(|this, _, window, cx| this.toggle_dock(window, cx))),
                    )
                    .child(
                        ghost(("undock", id), None, tr("Undock"))
                            .on_click(cx.listener(|this, _, window, cx| this.undock(window, cx))),
                    )
                    .child(
                        ghost(("close", id), None, if tmux { tr("Detach") } else { tr("Close terminal") })
                            .on_click(cx.listener(move |this, _, window, cx| this.request_close(id, window, cx))),
                    ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::missing_key;

    #[test]
    fn a_missing_key_names_its_host_and_key_in_the_brokers_sentence() {
        assert_eq!(
            missing_key("web-1 needs key 0123456789abcdef0123456789abcdef on this device."),
            Some(("web-1", "0123456789abcdef0123456789abcdef"))
        );
        assert_eq!(
            missing_key("web-1 needs key 0123456789abcdef0123456789abcdef material on this device."),
            Some(("web-1", "0123456789abcdef0123456789abcdef"))
        );
        assert_eq!(missing_key("web-1 needs key 0123 on this device."), None);
        assert_eq!(missing_key("Connection reset by peer"), None);
    }
}
