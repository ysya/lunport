//! The console's toolbar and what it says above the editor: Run, Run all and Cancel, the button that names the connection's
//! environment and read-only mode and opens its details, the notice of the last Run or Export, and the banner of a session that is
//! not open.
use crate::i18n::{message, tr};
use super::{format, *};
use crate::ui;
use gpui::{AnyElement, App, Corner, Div, FontWeight, Hsla, SharedString, px};
use gpui_component::{
    Disableable, Sizable,
    button::{Button, ButtonCustomVariant, ButtonVariants},
    popover::Popover,
    spinner::Spinner,
};
use lunport_service::desktop_core::{
    database_editor::DatabaseNetwork,
    sql::{ReadOnlyMode, TlsState},
};

const LOCK_OFFER: &str = "You can open it read-only without the lock: Lunport sets default_transaction_read_only, which a statement in the session could turn off.";
/// What the read-only label of a server's console explains when pointed at.
const TRANSACTION_TITLE: &str = "Each statement runs in its own read-only transaction. A determined statement can get around it; use a read-only database user for real protection.";
const HOST_UNAVAILABLE: &str = "Host unavailable";

const RUN_KEY: &str = if cfg!(target_os = "macos") {
    "⌘↩"
} else {
    "Ctrl+↩"
};
const ALL_KEY: &str = if cfg!(target_os = "macos") {
    "⇧⌘↩"
} else {
    "Shift+Ctrl+↩"
};

fn read_only_label(mode: ReadOnlyMode) -> &'static str {
    if mode == ReadOnlyMode::Locked {
        tr("Read-only (locked)")
    } else {
        tr("Read-only (not locked)")
    }
}

fn tls_label(tls: TlsState) -> &'static str {
    match tls {
        TlsState::Verified => tr("TLS · verified"),
        TlsState::Unverified => tr("TLS · not verified"),
        TlsState::Plain => tr("Not encrypted"),
    }
}

fn tls_look(tls: TlsState) -> (&'static str, &'static str) {
    match tls {
        TlsState::Verified => (
            "lock",
            tr("The connection is encrypted and the server's certificate was checked."),
        ),
        TlsState::Unverified => (
            "lock-open",
            tr("The connection is encrypted, but the server's certificate was not checked."),
        ),
        TlsState::Plain => ("triangle-alert", tr("The connection is not encrypted.")),
    }
}

/// The colours of an environment's label, the web console's own for each environment in the light and the dark look.
fn environment_colors(environment: DatabaseEnvironment, dark: bool) -> (Hsla, Hsla) {
    let (ground, text) = match (environment, dark) {
        (DatabaseEnvironment::Prod, false) => (0xfbe9ea, 0x7d1d25),
        (DatabaseEnvironment::Staging, false) => (0xfff8e6, 0x5c3d00),
        (DatabaseEnvironment::Dev, false) => (0xeceef2, 0x3d4450),
        (DatabaseEnvironment::Prod, true) => (0x3a1519, 0xffc9cd),
        (DatabaseEnvironment::Staging, true) => (0x332608, 0xf5d68f),
        (DatabaseEnvironment::Dev, true) => (0x23262c, 0xc9ced6),
    };
    (gpui::rgb(ground).into(), gpui::rgb(text).into())
}

/// A database's environment as the console labels it: PROD, STAGING or DEV in small capitals on its own colour.
pub(super) fn environment_label(environment: DatabaseEnvironment, cx: &App) -> Div {
    let (ground, text) = environment_colors(environment, cx.theme().mode.is_dark());
    div()
        .flex_none()
        .px(rems(0.333333))
        .rounded(px(3.))
        .bg(ground)
        .text_color(text)
        .text_size(rems(0.666667))
        .line_height(rems(1.066667))
        .font_weight(FontWeight::BOLD)
        .child(match environment {
            DatabaseEnvironment::Prod => "PROD",
            DatabaseEnvironment::Staging => "STAGING",
            DatabaseEnvironment::Dev => "DEV",
        })
}

/// A key as a toolbar button names it, on a tint of the button's text colour.
fn key(text: &'static str, color: Hsla) -> Div {
    div()
        .flex_none()
        .px(rems(0.266667))
        .rounded(px(4.))
        .bg(ui::mix(color, gpui::transparent_black(), 0.14))
        .text_size(rems(0.733333))
        .line_height(rems(1.1))
        .font_weight(FontWeight::MEDIUM)
        .child(text)
}

/// A button of the web console's small size: an icon, its label and the key that does the same.
fn tool_button(
    id: &'static str,
    icon_name: Option<&str>,
    label: &'static str,
    shortcut: Option<(&'static str, Hsla)>,
) -> Button {
    Button::new(id).small().h(rems(1.75)).px(rems(0.625)).child(
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap(rems(0.375))
            .text_size(rems(0.8))
            .line_height(relative(1.))
            .font_weight(FontWeight::MEDIUM)
            .children(icon_name.map(|name| ui::icon(name).size(rems(0.75))))
            .child(label)
            .children(shortcut.map(|(text, color)| key(text, color))),
    )
}

/// The console uses the same fill as its other outlined controls, including the translucent input colour in dark mode.
pub(super) fn outlined(cx: &App) -> ButtonCustomVariant {
    let theme = cx.theme();
    let (fill, border, hover) = if theme.is_dark() {
        (theme.input.opacity(0.30), theme.input, theme.input.opacity(0.50))
    } else {
        (theme.background, theme.border, theme.muted)
    };
    ButtonCustomVariant::new(cx)
        .color(fill)
        .border(border)
        .hover(hover)
        .active(hover)
}

/// A button of the table controls: the web console's small size, with its larger icon before the label.
fn table_button(id: &'static str, icon_name: Option<&str>, label: &'static str) -> Button {
    Button::new(id).small().h(rems(1.75)).px(rems(0.625)).child(
        div()
            .flex()
            .flex_none()
            .items_center()
            .gap(rems(0.25))
            .text_size(rems(0.8))
            .line_height(relative(1.))
            .font_weight(FontWeight::MEDIUM)
            .children(icon_name.map(|name| ui::icon(name).size(rems(0.875))))
            .child(label),
    )
}

impl SqlConsole {
    /// What the toolbar holds while a table shows: the table's name, its Data and Columns views, Refresh data and the way back to
    /// the SQL editor.
    fn table_controls(&self, table: &TablePreview, bar: Div, cx: &mut Context<Self>) -> Div {
        let name = format::block(&format!("{}.{}", table.schema, table.relation), None);
        let view = |id: &'static str, label: &'static str, columns: bool| {
            let button = table_button(id, None, label);
            let button = if table.columns == columns { button } else { button.ghost() };
            button.on_click(cx.listener(move |this, _, _, cx| {
                if let Some(table) = this.table_id.and_then(|id| this.tables.get_mut(&id)) {
                    table.columns = columns;
                }
                cx.notify();
            }))
        };
        bar.child(
            div()
                .min_w_0()
                .max_w(rems(16.))
                .truncate()
                .text_size(rems(0.866667))
                .font_weight(FontWeight::SEMIBOLD)
                .child(name),
        )
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(2.))
                .child(view("table-data", tr("Data"), false))
                .child(view("table-columns", tr("Columns"), true)),
        )
        .child(
            table_button("refresh-table", Some("rotate-cw"), tr("Refresh data"))
                .ghost()
                .disabled(self.phase != Phase::Ready)
                .on_click(cx.listener(|this, _, window, cx| this.refresh_table(window, cx))),
        )
        .child(
            table_button("show-sql-editor", Some("code"), tr("SQL editor"))
                .custom(outlined(cx))
                .on_click(cx.listener(|_, _, _, cx| cx.emit(ExplorerRequest::Query))),
        )
    }

    pub(super) fn toolbar(&self, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let can_run = self.phase == Phase::Ready;
        let bar = div()
            .flex_none()
            .min_h(rems(2.8))
            .px(rems(0.666667))
            .py(rems(0.4))
            .flex()
            .flex_wrap()
            .items_center()
            .gap(rems(0.4))
            .border_b_1()
            .border_color(theme.border);
        let (primary_foreground, foreground, muted) = (theme.primary_foreground, theme.foreground, theme.muted_foreground);
        let mut bar = if let Some(table) = self.table() {
            self.table_controls(table, bar, cx)
        } else {
            bar.child(
                tool_button(
                    "run-sql",
                    Some("play"),
                    tr("Run"),
                    Some((RUN_KEY, primary_foreground)),
                )
                .primary()
                .disabled(!can_run)
                .on_click(cx.listener(|this, _, window, cx| this.run(false, window, cx))),
            )
            .child(
                tool_button("run-all-sql", None, tr("Run all"), Some((ALL_KEY, foreground)))
                    .custom(outlined(cx))
                    .disabled(!can_run)
                    .on_click(cx.listener(|this, _, window, cx| this.run(true, window, cx))),
            )
        };
        if self.running_here() {
            bar = bar.child(
                tool_button("cancel-sql", Some("square"), tr("Cancel"), None)
                    .custom(outlined(cx))
                    .on_click(cx.listener(|this, _, _, cx| this.cancel(cx))),
            );
        }
        if matches!(self.phase, Phase::Connecting | Phase::Running) {
            bar = bar.child(
                Spinner::new()
                    .icon(ui::icon("loader-circle"))
                    .color(muted),
            );
        }
        // A growing spacer, not an automatic margin: in a wrapping row the margin leaves a gap of room for each item.
        bar.child(div().flex_1()).child(self.connection(cx))
    }

    /// The rows of the connection details: a server's address, route, encryption and mode, or a Cloud SQL instance, its project,
    /// the account the session signed in as and its route.
    fn connection_details(&self) -> Vec<(&'static str, SharedString, Option<&'static str>)> {
        let mode = self.opened.as_ref().map(|opened| opened.read_only);
        let user = self.opened.as_ref().map(|opened| opened.user.as_str());
        let tls = self.opened.as_ref().and_then(|opened| opened.tls);
        let record = self.record.as_ref();
        let through = record.filter(|r| r.database.network == DatabaseNetwork::Private && r.database.via_host.is_some());
        let route = |record: &Record| match &record.via {
            Some(alias) => message("via {0}", &[&format::line(alias, 200)]),
            None => tr(HOST_UNAVAILABLE).to_owned(),
        };
        let mut rows = Vec::new();
        let server = record.and_then(|r| r.database.server.as_ref());
        if server.is_some() || (record.is_none() && mode == Some(ReadOnlyMode::Transaction)) {
            if let (Some(record), Some(server)) = (record, server) {
                let host = if server.host.contains(':') {
                    format!("[{}]", server.host)
                } else {
                    server.host.clone()
                };
                rows.push((tr("Server"), format::line(&format!("{host}:{}", server.port), 400).into(), None));
                rows.push((tr("Default database"), format::line(&record.database.default_database, 200).into(), None));
                rows.push((tr("Username"), format::line(user.unwrap_or(&server.user), 200).into(), None));
                if let Some(target) = &server.rds {
                    rows.push((tr("AWS account"), target.account_id.clone().into(), None));
                    rows.push((tr("Region"), target.region.clone().into(), None));
                    rows.push((tr("Authentication"), (if target.iam { "IAM" } else { tr("Password") }).into(), None));
                    if let Some(instance) = &target.ssm_instance {
                        rows.push((tr("Route"), format!("AWS SSM · {instance}").into(), None));
                    } else if through.is_none() {
                        rows.push((tr("Route"), tr("Direct").into(), None));
                    }
                }
            }
            if let Some(record) = through {
                rows.push((tr("Route"), route(record).into(), None));
            }
            if let Some(tls) = tls {
                rows.push((tr("Encryption"), tls_label(tls).into(), Some(tls_look(tls).0)));
            }
            if let Some(mode) = mode {
                rows.push((tr("Mode"), read_only_label(mode).into(), None));
            }
            return rows;
        }
        if let Some(record) = record {
            rows.push((tr("Instance"), format::line(&record.database.instance, 200).into(), None));
            rows.push((tr("Project"), format::line(&record.database.project, 200).into(), None));
            rows.push((tr("Region"), format::line(&record.database.region, 200).into(), None));
            rows.push((tr("Default database"), format::line(&record.database.default_database, 200).into(), None));
        }
        rows.push((
            tr("IAM account"),
            user.map_or(tr("Not signed in").into(), |user| format::line(user, 200)).into(),
            None,
        ));
        if let Some(record) = record {
            let label = if record.database.network == DatabaseNetwork::Public {
                tr("Public IP").to_owned()
            } else {
                route(record)
            };
            rows.push((tr("Route"), label.into(), None));
        }
        rows
    }

    /// The connection's button at the toolbar's end: its environment and read-only mode, and a warning of an encryption that was not
    /// checked. It opens the connection details, which also disconnect the session.
    fn connection(&self, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let mode = self.opened.as_ref().map(|opened| opened.read_only);
        let tls = self.opened.as_ref().and_then(|opened| opened.tls);
        let server = self
            .record
            .as_ref()
            .map_or(mode == Some(ReadOnlyMode::Transaction), |r| r.database.server.is_some());
        let weak = tls.filter(|tls| server && *tls != TlsState::Verified);
        let content = div()
            .flex()
            .items_center()
            .gap(rems(0.466667))
            .text_size(rems(0.8))
            .line_height(relative(1.))
            .font_weight(FontWeight::NORMAL)
            .children(self.record.as_ref().map(|r| environment_label(r.environment, cx)))
            .children(mode.map(|mode| {
                div()
                    .flex()
                    .items_center()
                    .gap(rems(0.266667))
                    .child(ui::icon("lock-keyhole").size(rems(0.75)))
                    .child(read_only_label(mode))
            }))
            .children(weak.map(|tls| {
                div()
                    .flex()
                    .items_center()
                    .gap(rems(0.266667))
                    .text_color(theme.warning)
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(ui::icon("triangle-alert").size(rems(0.75)))
                    .child(tls_label(tls))
            }))
            .child(ui::icon("chevron-down").size(rems(0.75)));
        let mut trigger = Button::new("connection-details")
            .custom(
                ButtonCustomVariant::new(cx)
                    .border(theme.border)
                    .hover(theme.accent)
                    .active(theme.accent),
            )
            .small()
            .h(rems(1.866667))
            .px(rems(0.4))
            .child(content);
        if mode.is_some_and(|mode| mode != ReadOnlyMode::Locked) {
            trigger = trigger.border_color(theme.warning);
        }
        if mode == Some(ReadOnlyMode::Transaction) {
            trigger = trigger.tooltip(tr(TRANSACTION_TITLE));
        }
        let rows = self.connection_details();
        let open = !matches!(self.phase, Phase::Closed | Phase::LockConfirmation);
        let view = cx.entity().downgrade();
        Popover::new("connection-details-popover")
            .anchor(Corner::TopRight)
            .trigger(trigger)
            .content(move |_, _, cx| {
                let theme = cx.theme();
                let popover = cx.entity();
                let view = view.clone();
                div()
                    .w(rems(26.))
                    .flex()
                    .flex_col()
                    .gap(rems(0.666667))
                    .text_size(rems(0.8))
                    .child(
                        div().flex().flex_col().gap(rems(0.5))
                            .children(rows.iter().map(|(label, value, symbol)| {
                                div().flex().items_start().gap(rems(0.75))
                                    .child(div().w(relative(0.34)).flex_none().text_color(theme.muted_foreground).child(*label))
                                    .children(symbol.map(|name| ui::icon(name).size(rems(0.75))))
                                    .child(div().min_w_0().flex_1().child(value.clone()))
                            })),
                    )
                    .when(open, |details| {
                        details.child(
                            div().flex().justify_end().child(
                                ui::small_button("close-sql", None, tr("Disconnect"))
                                    .custom(outlined(cx))
                                    .on_click(move |_, window, cx| {
                                        popover.update(cx, |popover, cx| popover.dismiss(window, cx));
                                        let _ = view.update(cx, |this, cx| this.disconnect(window, cx));
                                    }),
                            ),
                        )
                    })
            })
            .into_any_element()
    }

    /// Why the last Run or Export did nothing, or what it did, while the session is open.
    pub(super) fn notice(&self, cx: &App) -> Option<Div> {
        if self.status.is_empty()
            || matches!(
                self.phase,
                Phase::Connecting | Phase::Password | Phase::LockConfirmation | Phase::Closed
            )
        {
            return None;
        }
        Some(
            div()
                .flex_none()
                .px(rems(0.666667))
                .py(rems(0.266667))
                .text_size(rems(0.8))
                .text_color(cx.theme().muted_foreground)
                .child(format::block(&self.status, None)),
        )
    }

    /// What the console says above the editor when the session is not open, with what answers it.
    pub(super) fn banner(&self, cx: &mut Context<Self>) -> Option<Div> {
        let theme = cx.theme();
        let message = (!self.status.is_empty()).then(|| format::block(&self.status, None));
        let (paragraphs, actions): (Vec<SharedString>, Vec<AnyElement>) = match self.phase {
            Phase::LockConfirmation => (
                message.into_iter().map(Into::into).chain([tr(LOCK_OFFER).into()]).collect(),
                vec![
                    ui::small_button("confirm-unlocked-sql", None, tr("Open read-only (not locked)"))
                        .primary()
                        .on_click(cx.listener(|this, _, _, cx| {
                            if this.phase == Phase::LockConfirmation {
                                this.connect(SqlRequest::WithoutLock, cx);
                            }
                        }))
                        .into_any_element(),
                    ui::small_button("decline-unlocked-sql", None, tr("Close"))
                        .custom(outlined(cx))
                        .on_click(cx.listener(|this, _, window, cx| {
                            this.disconnect(window, cx);
                            cx.emit(Closed);
                        }))
                        .into_any_element(),
                ],
            ),
            Phase::Password => (
                message.into_iter().map(Into::into).collect(),
                vec![
                    div()
                        .w(rems(16.666667))
                        .child(crate::approval::secret_input(&self.password))
                        .into_any_element(),
                    ui::small_button("submit-password", None, tr("Connect"))
                        .primary()
                        .on_click(cx.listener(|this, _, w, cx| this.submit_password(w, cx)))
                        .into_any_element(),
                ],
            ),
            Phase::Closed => (
                message.into_iter().map(Into::into).collect(),
                vec![
                    ui::small_button("reopen-sql", None, tr("Reconnect"))
                        .primary()
                        .on_click(cx.listener(|this, _, _, cx| this.connect(SqlRequest::Connect, cx)))
                        .into_any_element(),
                ],
            ),
            _ => return None,
        };
        Some(
            div()
                .flex_none()
                .flex()
                .flex_col()
                .gap(rems(0.4))
                .px(rems(0.8))
                .py(rems(0.666667))
                .border_b_1()
                .border_color(theme.border)
                .bg(theme.muted)
                .text_size(rems(0.833333))
                .children(paragraphs.into_iter().map(|text| div().child(text)))
                .child(div().flex().flex_wrap().items_center().gap(rems(0.4)).children(actions)),
        )
    }
}
