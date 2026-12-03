//! The Google Cloud page as the web interface lays it out: its header and tabs, the Accounts, Access and IAP hosts tabs, the
//! route of a host in the editor's drawer, and the dialogs an account action, a search scope and a grant request open in.
use super::form::{AccountPick, SCOPE_KINDS};
use super::words::{self, ACTIVE_ACCOUNT, SignIn};
use super::*;
use crate::ui;
use gpui::{AnyElement, Div, ElementId, FontWeight, Stateful, relative, rems};
use gpui_component::{
    ActiveTheme, Disableable, Sizable,
    button::{Button, ButtonVariants},
    input::Input,
    select::Select,
    switch::Switch,
};

/// Where the Google Cloud CLI is installed from.
const INSTALL_URL: &str = "https://cloud.google.com/sdk/docs/install";

/// The tabs in the web interface's order.
const TABS: [(Page, &str); 3] = [
    (Page::Accounts, "Accounts"),
    (Page::Pam, "Access"),
    (Page::Hosts, "IAP hosts"),
];

/// A line of small muted text.
fn small(text: impl Into<SharedString>, cx: &App) -> Div {
    div()
        .text_size(rems(0.75))
        .line_height(relative(1.5))
        .text_color(cx.theme().muted_foreground)
        .child(text.into())
}

/// A line of muted text at the page's size, as a section says it is waiting or has nothing.
fn quiet(text: impl Into<SharedString>, cx: &App) -> Div {
    div()
        .text_size(rems(0.875))
        .line_height(relative(1.45))
        .text_color(cx.theme().muted_foreground)
        .child(text.into())
}

/// What went wrong, in the danger colour.
fn failure(text: impl Into<SharedString>, size: f32, cx: &App) -> Div {
    div()
        .text_size(rems(size))
        .line_height(relative(1.45))
        .text_color(cx.theme().danger)
        .child(text.into())
}

/// A list of rows between two rules, one between each row. A section that is not the page's last leaves out the bottom rule,
/// since the next section's rule stands there.
fn review_list(rows: Vec<AnyElement>, last: bool, cx: &App) -> Div {
    let border = cx.theme().border;
    let count = rows.len();
    div()
        .flex()
        .flex_col()
        .min_w_0()
        .border_t_1()
        .when(last, |list| list.border_b_1())
        .border_color(border)
        .children(rows.into_iter().enumerate().map(move |(index, row)| {
            div()
                .when(index + 1 < count, |row| row.border_b_1().border_color(border))
                .child(row)
        }))
}

/// A row of a [`review_list`]: what it is at the left, its buttons at the right.
fn review_row() -> Div {
    div()
        .flex()
        .flex_wrap()
        .items_start()
        .justify_between()
        .gap_x(rems(1.))
        .gap_y(rems(0.6))
        .py(rems(0.85))
}

/// A bordered card of the Access tab: what it is at the left, its state and action at the right.
fn card(cx: &App) -> Div {
    let theme = cx.theme();
    div()
        .flex()
        .items_start()
        .gap(rems(1.))
        .min_w_0()
        .p(rems(1.))
        .border_1()
        .border_color(theme.border)
        .rounded(rems(0.7))
        .bg(ui::mix(theme.muted, theme.group_box, 0.16))
}

/// The words a card or a row leads with.
fn lead(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(rems(0.875))
        .line_height(relative(1.45))
        .font_weight(FontWeight::MEDIUM)
        .child(text.into())
}

/// The text of a dashed box that stands for an empty list.
fn dashed(text: &'static str, cx: &App) -> Div {
    div()
        .p(rems(1.5))
        .border_1()
        .border_dashed()
        .border_color(cx.theme().border)
        .rounded(rems(0.5))
        .text_center()
        .text_size(rems(0.875))
        .line_height(relative(1.45))
        .text_color(cx.theme().muted_foreground)
        .child(text)
}

/// A control under its label, at a dialog's spacing.
fn dialog_field(label: impl Into<SharedString>, control: impl IntoElement) -> Div {
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(rems(0.25))
        .child(ui::field_label(label))
        .child(control)
}

/// A dialog's input at the height and text size of the web interface's plain field.
fn plain<E: gpui::Styled>(control: E) -> E {
    control.h(rems(2.)).text_size(rems(0.875))
}

/// A press that reads as a link.
fn link(id: impl Into<ElementId>, label: &'static str, disabled: bool, cx: &App) -> Stateful<Div> {
    let theme = cx.theme();
    let color = if disabled {
        ui::mix(theme.primary, gpui::transparent_black(), 0.5)
    } else {
        theme.primary
    };
    div()
        .id(id)
        .text_color(color)
        .when(!disabled, |link| link.cursor_pointer())
        .child(label)
}

impl CloudDocument {
    fn tab_index(&self) -> usize {
        TABS.iter().position(|(page, _)| *page == self.page).unwrap_or(0)
    }

    /// The Accounts tab: gcloud on this computer, and its Google accounts.
    fn accounts_panel(&self, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let (success, warning, muted, danger) = (
            theme.success,
            theme.warning,
            theme.muted_foreground,
            theme.danger,
        );
        let data = self.accounts.as_ref();
        let gcloud = data.and_then(|data| data.cli.clone());
        let usable = gcloud.is_some() && !self.busy() && self.running.is_none();
        let failed = data
            .is_none()
            .then(|| self.error.clone())
            .flatten()
            .filter(|_| self.pending.is_none());
        let check = ui::small_button("cloud-check-again", None, "Check again")
            .outline()
            .disabled(self.busy() || self.running.is_some())
            .on_click(cx.listener(|v, _, w, cx| v.load(true, w, cx)));
        let found = match (&failed, data) {
            (Some(error), _) => div()
                .flex()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap(rems(0.75))
                .child(failure(error.clone(), 0.875, cx).min_w_0())
                .child(check),
            (None, None) => quiet("Looking for gcloud…", cx),
            (None, Some(_)) => {
                let place = match &gcloud {
                    Some(path) => div()
                        .min_w_0()
                        .flex()
                        .flex_wrap()
                        .items_baseline()
                        .gap(rems(0.3))
                        .text_size(rems(0.875))
                        .child("gcloud found at")
                        .child(
                            div()
                                .min_w_0()
                                .font_family(ui::mono(cx))
                                .text_size(rems(0.75))
                                .child(path.clone()),
                        ),
                    None => div()
                        .min_w_0()
                        .flex()
                        .flex_wrap()
                        .items_baseline()
                        .text_size(rems(0.875))
                        .child("Lunport could not find gcloud on this computer.\u{a0}")
                        .child(
                            link("cloud-install-gcloud", "Install the Google Cloud CLI", false, cx)
                                .hover(|link| link.underline())
                                .on_click(|_, _, cx| cx.open_url(INSTALL_URL)),
                        )
                        .child(", then press Check again."),
                };
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap(rems(0.75))
                    .child(place.flex_1())
                    .child(check)
            }
        };
        let cli = ui::section(
            "gcloud",
            Some("Lunport runs gcloud on this computer to sign in, add, remove and activate accounts.".into()),
            None,
            cx,
        )
        .child(found);

        let add = ui::small_button("cloud-account-add", Some("plus"), "Add account")
            .outline()
            .disabled(!usable)
            .on_click(cx.listener(|v, _, w, cx| v.account_action(AccountAction::Add, 0, false, w, cx)));
        let list: Div = match (&failed, data) {
            (Some(error), _) => failure(error.clone(), 0.875, cx),
            (None, None) => quiet("Checking Google sign-ins…", cx),
            (None, Some(data)) => {
                let routes = words::route_accounts(self.library.as_ref());
                let rows = if data.accounts.config_found {
                    words::sign_in_rows(&data.accounts, &routes)
                } else {
                    Vec::new()
                };
                if rows.is_empty() {
                    match gcloud {
                        Some(_) => quiet("gcloud has no Google account on this computer yet.", cx),
                        None => div()
                            .flex()
                            .flex_wrap()
                            .items_baseline()
                            .gap(rems(0.3))
                            .text_size(rems(0.875))
                            .text_color(muted)
                            .child("gcloud has no signed-in Google account on this computer. Run")
                            .child(div().font_family(ui::mono(cx)).child("gcloud auth login"))
                            .child("to sign in."),
                    }
                } else {
                    let rows = rows
                        .into_iter()
                        .enumerate()
                        .map(|(index, row)| {
                            let id = |name: &'static str| ElementId::NamedInteger(name.into(), index as u64);
                            let color = match row.sign_in {
                                SignIn::SignedIn => success,
                                SignIn::Expired | SignIn::Missing => warning,
                                SignIn::Unknown => ui::mix(muted, gpui::transparent_black(), 0.5),
                            };
                            let name = div()
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap_x(rems(0.5))
                                .gap_y(rems(0.25))
                                .text_size(rems(0.875))
                                .font_weight(FontWeight::MEDIUM)
                                .child(ui::dot(color))
                                .child(div().min_w_0().child(row.account.clone()))
                                .when(row.active, |name| name.child(ui::badge("gcloud active", ui::Tone::Secondary, cx)));
                            let mut about = div()
                                .flex_1().min_w(rems(12.))
                                .flex()
                                .flex_col()
                                .gap(rems(0.25))
                                .child(name)
                                .child(small(
                                    format!("{} · {}", row.sign_in.label(), words::route_count(row.routes)),
                                    cx,
                                ));
                            if gcloud.is_none() && row.sign_in.lapsed() {
                                about = about.child(
                                    div()
                                        .text_size(rems(0.75))
                                        .font_family(ui::mono(cx))
                                        .child(format!("gcloud auth login {}", row.account)),
                                );
                            }
                            if row.sign_in == SignIn::Unknown {
                                about = about.children(row.message.clone().map(|message| small(message, cx)));
                            }
                            let (routes, active) = (row.routes, row.active);
                            let account = row.account.clone();
                            let sign_in = ui::small_button(id("cloud-sign-in"), None, "Sign in again")
                                .disabled(!usable)
                                .on_click(cx.listener(move |v, _, w, cx| {
                                    let action = AccountAction::SignIn { account: account.clone() };
                                    v.account_action(action, routes, active, w, cx)
                                }));
                            let sign_in = if row.sign_in.lapsed() { sign_in.primary() } else { sign_in.outline() };
                            let mut buttons = div()
                                .flex()
                                .flex_wrap()
                                .items_center()
                                .gap(rems(0.5))
                                .child(sign_in);
                            if !row.active && row.sign_in != SignIn::Missing {
                                let account = row.account.clone();
                                buttons = buttons.child(
                                    ui::small_button(id("cloud-activate"), None, "Make active")
                                        .outline()
                                        .disabled(!usable)
                                        .on_click(cx.listener(move |v, _, w, cx| {
                                            let action = AccountAction::Activate { account: account.clone() };
                                            v.account_action(action, routes, active, w, cx)
                                        })),
                                );
                            }
                            if row.sign_in != SignIn::Missing {
                                let account = row.account.clone();
                                buttons = buttons.child(
                                    ui::small_button(id("cloud-remove"), None, "Remove…")
                                        .ghost()
                                        .text_color(if usable {
                                            danger
                                        } else {
                                            ui::mix(danger, gpui::transparent_black(), 0.5)
                                        })
                                        .disabled(!usable)
                                        .on_click(cx.listener(move |v, _, w, cx| {
                                            let action = AccountAction::Remove { account: account.clone() };
                                            v.account_action(action, routes, active, w, cx)
                                        })),
                                );
                            }
                            review_row().child(about).child(buttons).into_any_element()
                        })
                        .collect();
                    review_list(rows, true, cx)
                }
            }
        };
        let accounts = ui::section(
            "Google accounts",
            Some("Accounts come from gcloud on this computer and are not synced. Changes here change gcloud for every tool on this computer.".into()),
            Some(add.into_any_element()),
            cx,
        )
        .child(list);
        div()
            .flex()
            .flex_col()
            .gap(rems(1.5))
            .child(cli)
            .child(accounts)
    }

    /// The aliases of the hosts with these ids, as the library has them.
    fn aliases(&self, ids: &[String]) -> Vec<String> {
        let Some(library) = &self.library else {
            return Vec::new();
        };
        ids.iter()
            .filter_map(|id| library.hosts.iter().find(|host| host.host.id == *id))
            .map(|host| host.host.draft.alias.clone())
            .collect()
    }

    /// The Access tab: where Lunport looks for entitlements, and every entitlement found there with its grant.
    fn access_panel(&self, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let (primary, danger, border, foreground) = (theme.primary, theme.danger, theme.border, theme.foreground);
        let busy = self.busy();
        let writable = self.library.as_ref().is_some_and(|library| library.writable);
        let failed = self
            .overview
            .is_none()
            .then(|| self.error.clone())
            .flatten()
            .filter(|_| self.pending.is_none());
        let add = ui::small_button("cloud-scope-add", Some("plus"), "Add project or scope")
            .outline()
            .disabled(busy || !writable)
            .on_click(cx.listener(|v, _, w, cx| {
                let form = Form::scope(v.accounts.as_ref().map(|a| &a.accounts), w, cx);
                v.open_form(form, w, cx);
            }));
        let mut scopes = ui::section(
            "Projects and scopes",
            Some("Lunport checks projects used by IAP hosts automatically. Add a project, folder, or organization to find more access grants. Added locations sync with your library.".into()),
            Some(add.into_any_element()),
            cx,
        );
        // What a removal or a reading answered, while no dialog is open to say it.
        if failed.is_none() && self.form.is_none() {
            scopes = scopes.children(self.error.clone().map(|error| failure(error, 0.875, cx)));
        }
        scopes = match (&failed, &self.overview) {
            (Some(error), _) => scopes.child(failure(error.clone(), 0.875, cx)),
            (None, None) => scopes.child(quiet("Looking for projects and scopes…", cx)),
            (None, Some(overview)) if overview.scopes.is_empty() => {
                scopes.child(quiet("No projects or scopes to check yet.", cx))
            }
            (None, Some(overview)) => scopes.child(
                div()
                    .flex()
                    .flex_col()
                    .gap(rems(0.75))
                    .children(overview.scopes.iter().enumerate().map(|(index, scope)| {
                        let used = self.aliases(&scope.host_ids);
                        let mut about = div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(rems(0.25))
                            .child(
                                div()
                                    .flex()
                                    .flex_wrap()
                                    .items_center()
                                    .gap(rems(0.5))
                                    .child(lead(words::parent_label(&scope.parent)))
                                    .when(scope.from_routes, |line| {
                                        line.child(ui::badge("From IAP hosts", ui::Tone::Secondary, cx))
                                    }),
                            )
                            .child(small(
                                format!(
                                    "{} · {}",
                                    scope.location,
                                    scope.account.as_deref().unwrap_or(ACTIVE_ACCOUNT)
                                ),
                                cx,
                            ));
                        if !used.is_empty() {
                            about = about.child(small(format!("Used by {}", used.join(", ")), cx));
                        }
                        about = about.children(scope.message.clone().map(|message| failure(message, 0.75, cx)));
                        // A scope the person added can be removed; one the routes look in goes with them.
                        let saved = scope.id.as_ref().and_then(|id| {
                            self.library
                                .as_ref()?
                                .scopes
                                .iter()
                                .find(|saved| saved.id == *id)
                                .cloned()
                        });
                        card(cx).child(about).children(saved.map(|saved| {
                            ui::small_button(ElementId::NamedInteger("cloud-scope-remove".into(), index as u64), None, "Remove")
                                .ghost()
                                .disabled(busy || !writable)
                                .on_click(cx.listener(move |v, _, w, cx| v.remove_scope(saved.clone(), w, cx)))
                        }))
                    })),
            ),
        };

        let now = words::now_ms();
        let grants: Div = match (&failed, &self.overview) {
            (Some(_), _) => quiet("Access grants are unavailable until this check succeeds.", cx),
            (None, None) => quiet("Looking for access grants…", cx),
            (None, Some(overview)) if overview.entitlements.is_empty() => dashed(
                "No access grants found. Add a project or scope above, or require a grant in an IAP host's Google Cloud options.",
                cx,
            ),
            (None, Some(overview)) => div().flex().flex_col().gap(rems(0.75)).children(
                overview.entitlements.iter().enumerate().map(|(index, row)| {
                    let id = |name: &'static str| ElementId::NamedInteger(name.into(), index as u64);
                    let used = self.aliases(&row.host_ids);
                    let until = row.active_until_ms;
                    let held = words::grant_held(&row.state, until, now);
                    let details: Vec<String> = [
                        row.max_duration_secs.map(words::up_to),
                        row.needs_approval.then(|| "Needs approval".to_owned()),
                        (!used.is_empty()).then(|| format!("Used by {}", used.join(", "))),
                    ]
                    .into_iter()
                    .flatten()
                    .collect();
                    let mut about = div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(rems(0.25))
                        .child(lead(row.entitlement.clone()))
                        .child(small(
                            format!(
                                "{} · {} · {}",
                                words::parent_label(&row.parent),
                                row.location,
                                row.account.as_deref().unwrap_or(ACTIVE_ACCOUNT)
                            ),
                            cx,
                        ));
                    if !details.is_empty() {
                        about = about.child(small(details.join(" · "), cx));
                    }
                    if !row.roles.is_empty() {
                        let key = words::entitlement_key(row);
                        let open = self.roles.contains(&key);
                        let count = row.roles.len();
                        let summary = div()
                            .id(id("cloud-roles"))
                            .mt(rems(0.25))
                            .flex()
                            .items_center()
                            .gap(rems(0.3))
                            .cursor_pointer()
                            .text_size(rems(0.75))
                            .text_color(foreground)
                            .hover(move |summary| summary.text_color(primary))
                            .child(ui::icon(if open { "chevron-down" } else { "chevron-right" }).size(rems(0.75)))
                            .child(format!("View {count} {}", if count == 1 { "role" } else { "roles" }))
                            .on_click(cx.listener(move |v, _, _, cx| {
                                if !v.roles.remove(&key) {
                                    v.roles.insert(key.clone());
                                }
                                cx.notify();
                            }));
                        about = about.child(summary);
                        if open {
                            about = about.child(
                                div()
                                    .mt(rems(0.4))
                                    .pl(rems(0.75))
                                    .border_l_2()
                                    .border_color(border)
                                    .flex()
                                    .flex_col()
                                    .gap(rems(0.35))
                                    .children(row.roles.iter().map(|role| {
                                        small(format!("{} on {}", role.role, role.resource), cx)
                                    })),
                            );
                        }
                    }
                    let state = words::grant_state(&row.state, until, row.message.as_deref(), now);
                    let chosen = row.clone();
                    let action = div()
                        .flex_none()
                        .min_w(rems(9.5))
                        .max_w(rems(15.))
                        .flex()
                        .flex_col()
                        .items_end()
                        .gap(rems(0.6))
                        .child(
                            div()
                                .text_right()
                                .text_size(rems(0.875))
                                .line_height(relative(1.4))
                                .when(held, |state| state.text_color(primary))
                                .when(row.state == "error", |state| state.text_color(danger))
                                .child(state),
                        )
                        .child(
                            ui::small_button(id("cloud-request-grant"), None, "Request grant")
                                .outline()
                                .disabled(busy || row.account.is_none() || words::grant_busy(&row.state, until, now))
                                .on_click(cx.listener(move |v, _, w, cx| {
                                    let form = Form::grant(chosen.clone(), w, cx);
                                    v.open_form(form, w, cx);
                                })),
                        );
                    card(cx).child(about).child(action)
                }),
            ),
        };
        // Grants are read when the tab opens; Refresh reads them again, as a grant ends or an approver answers.
        let refresh = ui::small_button("cloud-access-refresh", Some("refresh-cw"), "Refresh")
            .outline()
            .disabled(busy)
            .on_click(cx.listener(|v, _, w, cx| v.load(false, w, cx)));
        let grants = ui::section(
            "Access grants",
            Some("Request temporary Google Cloud access for an account. Approved roles also apply to other tools using that account until the grant expires. Lunport cannot end a grant early.".into()),
            Some(refresh.into_any_element()),
            cx,
        )
        .child(grants);
        div()
            .flex()
            .flex_col()
            .gap(rems(1.5))
            .child(scopes)
            .child(grants)
    }

    /// The IAP hosts tab: each host with a route, the ones kept on this computer after the others.
    fn hosts_panel(&self, cx: &mut Context<Self>) -> Div {
        let theme = cx.theme();
        let (primary, warning) = (theme.primary, theme.warning);
        let section = ui::section("Hosts through IAP", None, None, cx);
        let Some(library) = &self.library else {
            return section.children(
                self.error
                    .clone()
                    .filter(|_| self.pending.is_none())
                    .map(|error| failure(error, 0.875, cx)),
            );
        };
        let locked = self.busy() || !library.writable;
        let mut listed: Vec<_> = library.hosts.iter().filter(|host| host.route.is_some()).collect();
        listed.sort_by(|a, b| {
            a.host
                .draft
                .alias
                .cmp(&b.host.draft.alias)
                .then_with(|| a.host.id.cmp(&b.host.id))
        });
        // In a central library a route kept on this computer is listed after the others and says so, with the reason when the
        // library had no room for it; elsewhere every route stays on its computer by design, and nothing is said.
        let central = library.central;
        let apart = |host: &CloudHost| central && host.route_storage.is_some_and(|storage| storage != "Synced with library");
        let full = |host: &CloudHost| host.route_storage == Some("On this computer · library is full");
        listed.sort_by_key(|host| apart(host));
        let mut section = section;
        if self.form.is_none() {
            section = section.children(self.error.clone().map(|error| failure(error, 0.875, cx)));
        }
        if listed.is_empty() {
            return section.child(dashed(
                "No host connects through IAP yet. Open a host and choose Google Cloud IAP under Connect via, or create one with New IAP host.",
                cx,
            ));
        }
        let rows = listed
            .into_iter()
            .enumerate()
            .map(|(index, host)| {
                let TransportKind::GcpIap {
                    project,
                    zone,
                    instance,
                    account,
                    ..
                } = &host.route.as_ref().expect("only routed hosts are listed").kind;
                let chosen = host.clone();
                let alias = div()
                    .id(ElementId::NamedInteger("cloud-route-host".into(), index as u64))
                    .text_size(rems(0.875))
                    .font_weight(FontWeight::MEDIUM)
                    .child(host.host.draft.alias.clone())
                    .when(!locked, |alias| {
                        alias
                            .cursor_pointer()
                            .hover(move |alias| alias.text_color(primary))
                            .on_click(cx.listener(move |v, _, w, cx| v.open_route(Some(chosen.clone()), w, cx)))
                    });
                let mut about = div()
                    .flex_1().min_w(rems(12.))
                    .flex()
                    .flex_col()
                    .gap(rems(0.25))
                    .child(alias)
                    .child(small(format!("{project} / {instance} · {zone}"), cx))
                    .child(small(account.clone().unwrap_or_else(|| ACTIVE_ACCOUNT.into()), cx));
                if apart(host) {
                    about = about.child(
                        small(
                            if full(host) {
                                "Saved on this computer only: the library has no room for this route"
                            } else {
                                "Saved on this computer only"
                            },
                            cx,
                        )
                        .text_color(warning),
                    );
                }
                review_row().child(about).into_any_element()
            })
            .collect();
        section.child(review_list(rows, true, cx))
    }

    /// The route of a host in the editor's drawer, laid out as the host editor's Connect via lays out Google Cloud IAP.
    fn route_editor(&self, f: &RouteForm, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let theme = cx.theme();
        let (border, muted, danger, ground, background, quiet_text) = (
            theme.border,
            theme.muted,
            theme.danger,
            theme.popover,
            theme.background,
            theme.muted_foreground,
        );
        let busy = self.busy();
        let writable = self.library.as_ref().is_some_and(|library| library.writable);
        let locked = busy || !writable;
        let field = |state: &Entity<InputState>, disabled: bool| {
            ui::field_size(Input::new(state)).disabled(locked || disabled)
        };
        let saved = f.original.as_ref().map(|_| f.unchanged(cx));
        let inherits_user = f.original.as_ref().is_some_and(|host| host.host.inherits_user);
        let inherits_port = f.original.as_ref().is_some_and(|host| host.host.inherits_port);
        let close = Button::new("cloud-close-route")
            .ghost()
            .small()
            .icon(ui::icon("close"))
            .tooltip("Close editor")
            .disabled(busy)
            .on_click(cx.listener(|v, _, _, cx| v.close_form(cx)));
        let header = ui::editor_header(
            "server",
            f.original
                .as_ref()
                .map_or_else(|| "New IAP host".to_owned(), |host| host.host.draft.alias.clone()),
            match saved {
                None => "Library · Not saved yet",
                Some(true) => "Library · Saved",
                Some(false) => "Library · Unsaved changes",
            },
            Some(close.into_any_element()),
            cx,
        );

        // The username, with OS Login's own while the route uses OS Login.
        let mut username = ui::field("Username", field(&f.username, inherits_user));
        if f.os_login {
            let project = form::text(&f.project, cx);
            let off = busy || project.is_empty() || inherits_user;
            username = username.child(
                link("cloud-os-login-username", "Use OS Login username", off, cx)
                    .text_size(rems(0.75))
                    .when(!off, |link| {
                        link.hover(|link| link.underline())
                            .on_click(cx.listener(|v, _, w, cx| v.route_tools(true, w, cx)))
                    }),
            );
            if inherits_user {
                username = username.child(ui::hint(
                    "This host takes its username from its Group; change it there, or stop inheriting it in the host editor.",
                    cx,
                ));
            } else if let Some(note) = &f.os_note {
                username = username.child(ui::hint(note.clone(), cx));
            }
        }
        // Where the save would keep the route: an unchanged route stays where it is, and a new or changed one goes into a library
        // that uses central sync.
        let synced = if f.route_unchanged(cx) {
            f.original
                .as_ref()
                .is_some_and(|host| host.route_storage == Some("Synced with library"))
        } else {
            self.library.as_ref().is_some_and(|library| library.central)
        };

        // The Google Cloud options, folded under a summary of them.
        let account = f.account.value(cx);
        let entitlements = f.entitlement_list(cx);
        let summary = [
            Some(account.clone().unwrap_or_else(|| ACTIVE_ACCOUNT.into())),
            f.os_login.then(|| "OS Login".to_owned()),
            f.pam.then(|| {
                format!(
                    "PAM: {}",
                    if entitlements.is_empty() {
                        "no entitlement yet".to_owned()
                    } else {
                        entitlements.join(", ")
                    }
                )
            }),
        ]
        .into_iter()
        .flatten()
        .collect::<Vec<_>>()
        .join(" · ");
        let fold = div()
            .id("cloud-route-options")
            .flex()
            .items_baseline()
            .gap(rems(0.5))
            .cursor_pointer()
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(rems(0.3))
                    .text_size(rems(0.875))
                    .font_weight(FontWeight::MEDIUM)
                    .child(ui::icon(if f.options { "chevron-down" } else { "chevron-right" }).size(rems(0.75)))
                    .child("Google Cloud options"),
            )
            .child(small(summary, cx).min_w_0().truncate())
            .on_click(cx.listener(|v, _, _, cx| {
                if let Some(Form::Route(f)) = &mut v.form {
                    f.options = !f.options;
                }
                cx.notify();
            }));
        let mut options = div()
            .flex()
            .flex_col()
            .px(rems(0.75))
            .py(rems(0.625))
            .border_1()
            .border_color(border)
            .rounded(rems(0.4))
            .bg(background)
            .child(fold);
        if f.options {
            let account_control: AnyElement = match &f.account {
                AccountPick::Choose(choice) => ui::field_size(Select::new(choice)).disabled(locked).into_any_element(),
                AccountPick::Type(input) => field(input, false).into_any_element(),
            };
            let switch = |id: &'static str, on: bool, title: &'static str, about: &'static str, toggle: fn(&mut RouteForm, bool), cx: &mut Context<Self>| {
                div()
                    .flex()
                    .items_start()
                    .gap(rems(0.75))
                    .text_size(rems(0.875))
                    .child(
                        Switch::new(id)
                            .checked(on)
                            .disabled(locked)
                            .mt(rems(0.125))
                            .on_click(cx.listener(move |v, checked: &bool, _, cx| {
                                if let Some(Form::Route(f)) = &mut v.form {
                                    toggle(f, *checked);
                                }
                                cx.notify();
                            })),
                    )
                    .child(div().min_w_0().child(title).child(small(about, cx)))
            };
            let mut inner = div()
                .mt(rems(1.))
                .pb(rems(0.25))
                .flex()
                .flex_col()
                .gap(rems(1.))
                .child(
                    ui::field("Google account", account_control)
                        .child(ui::hint("Accounts come from gcloud on this computer; each computer signs in on its own.", cx)),
                )
                .child(switch(
                    "cloud-route-os-login",
                    f.os_login,
                    "OS Login",
                    "Register this host's key with OS Login and check the username before connecting.",
                    |f, on| f.os_login = on,
                    cx,
                ))
                .child(switch(
                    "cloud-route-pam",
                    f.pam,
                    "Require a Privileged Access Manager grant",
                    "When no grant is active, connecting asks for one first.",
                    |f, on| f.pam = on,
                    cx,
                ));
            if f.pam {
                // The entitlements the account may request, offered once looked for: one press adds one.
                let offered: Vec<String> = f
                    .suggestions
                    .iter()
                    .flatten()
                    .filter(|id| !entitlements.contains(id))
                    .cloned()
                    .collect();
                let mut entitlement_field = ui::field("Entitlements", field(&f.entitlements, false));
                if !offered.is_empty() && entitlements.len() < 8 {
                    entitlement_field = entitlement_field.child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap(rems(0.375))
                            .pt(rems(0.25))
                            .text_size(rems(0.75))
                            .text_color(quiet_text)
                            .child("You may request:")
                            .children(offered.into_iter().enumerate().map(|(index, entitlement)| {
                                Button::new(ElementId::NamedInteger("cloud-suggestion".into(), index as u64))
                                    .outline()
                                    .xsmall()
                                    .h(rems(1.5))
                                    .px(rems(0.5))
                                    .child(div().text_size(rems(0.75)).child(entitlement.clone()))
                                    .disabled(locked)
                                    .on_click(cx.listener(move |v, _, w, cx| {
                                        if let Some(Form::Route(f)) = &v.form {
                                            f.add_entitlement(&entitlement, w, cx);
                                        }
                                    }))
                            })),
                    );
                } else {
                    let off = busy || form::text(&f.project, cx).is_empty();
                    entitlement_field = entitlement_field.child(
                        link("cloud-find-entitlements", "Find entitlements you may request", off, cx)
                            .text_size(rems(0.75))
                            .when(!off, |link| {
                                link.hover(|link| link.underline())
                                    .on_click(cx.listener(|v, _, w, cx| v.route_tools(false, w, cx)))
                            }),
                    );
                    if f.suggestions.as_ref().is_some_and(Vec::is_empty) {
                        entitlement_field = entitlement_field.child(ui::hint("No entitlement suggestions found.", cx));
                    }
                }
                inner = inner.child(entitlement_field).child(
                    ui::field_row()
                        .child(ui::field("Location", field(&f.location, false)))
                        .child(ui::field("Default grant (minutes)", field(&f.duration, false))),
                );
            }
            inner = inner
                .child(ui::field(
                    "Network interface",
                    div().max_w(rems(8.)).child(field(&f.interface, false)),
                ))
                .child(ui::hint("The instance's firewall must allow 35.235.240.0/20 to this port.", cx));
            options = options.child(inner);
        }
        let via = div()
            .flex()
            .flex_col()
            .gap(rems(1.))
            .p(rems(1.))
            .border_1()
            .border_color(border)
            .rounded(rems(0.5))
            .bg(ui::mix(muted, gpui::transparent_black(), 0.2))
            .child(
                div()
                    .child(ui::field_label("Connect via"))
                    .child(small(
                        if synced {
                            "Saved with the host, so it syncs wherever the host does."
                        } else {
                            "Saved on this computer only."
                        },
                        cx,
                    )),
            )
            .child(
                div()
                    .grid()
                    .grid_cols(3)
                    .gap(rems(1.))
                    .child(ui::field("Instance", field(&f.instance, false)).col_span(2))
                    .child(ui::field("Port", field(&f.port, inherits_port))),
            )
            .child(
                ui::field_row()
                    .child(ui::field("Project", field(&f.project, false)))
                    .child(ui::field("Zone", field(&f.zone, false))),
            )
            .child(options);
        let connection = ui::form_section("Connection", "Name this host and choose how to reach it.", cx)
            .child(
                ui::field_row()
                    .child(ui::field("Alias", field(&f.alias, false)))
                    .child(username),
            )
            .child(via);
        let mut body = ui::editor_body("cloud-route-form")
            .track_scroll(&self.scroll)
            .child(connection);
        if f.original.is_some() {
            let mut check = ui::form_box("Connection check", cx)
                .child(ui::hint(
                    "Check whether this computer reaches the instance's port through IAP with its Google sign-in. Login and server identity are verified separately.",
                    cx,
                ))
                .child(
                    div().flex().child(
                        Button::new("cloud-check-route")
                            .outline()
                            .small()
                            .label(if busy { "Checking…" } else { "Check through IAP" })
                            .disabled(busy)
                            .on_click(cx.listener(|v, _, w, cx| v.check_route(w, cx))),
                    ),
                );
            if let Some(found) = &f.checked {
                check = check.child(div().text_size(rems(0.875)).child(found.clone()));
            }
            let manage = ui::form_box("Manage route", cx).child(
                div().flex().child(
                    Button::new("cloud-remove-route")
                        .outline()
                        .small()
                        .label("Remove route…")
                        .disabled(locked)
                        .on_click(cx.listener(|v, _, w, cx| v.remove_route(w, cx))),
                ),
            );
            body = body.child(check).child(manage);
        }
        let mut editor = div()
            .size_full()
            .flex()
            .flex_col()
            .bg(ground)
            .child(header)
            .child(body);
        if let Some(error) = &self.error {
            editor = editor.child(
                div()
                    .flex_none()
                    .px(rems(ui::EDITOR_INSET))
                    .pb(rems(0.75))
                    .text_size(rems(0.75))
                    .text_color(danger)
                    .child(error.clone()),
            );
        }
        let state = match saved {
            Some(true) => "Saved to your library",
            Some(false) => "Unsaved changes",
            None => "Save this host before connecting.",
        };
        let buttons = div()
            .child(
                Button::new("cloud-cancel-route")
                    .ghost()
                    .child(ui::button_label("Cancel"))
                    .disabled(busy)
                    .on_click(cx.listener(|v, _, _, cx| v.close_form(cx))),
            )
            .child(
                Button::new("cloud-save-route")
                    .primary()
                    .child(ui::button_label(if busy {
                        "Working…"
                    } else if f.original.is_some() {
                        "Save changes"
                    } else {
                        "Create host"
                    }))
                    .disabled(locked || saved == Some(true))
                    .on_click(cx.listener(|v, _, w, cx| v.submit(w, cx))),
            );
        let editor = editor.child(ui::action_bar(state, buttons, cx));
        let view = cx.weak_entity();
        ui::layer(
            "cloud-route-layer",
            window,
            move |_, cx| {
                let _ = view.update(cx, |v, cx| v.close_form(cx));
            },
            ui::drawer("cloud-route-drawer", editor, cx),
        )
        .into_any_element()
    }

    /// A dialog over the window, closed by a press beside it unless the page is busy.
    fn dialog(
        &self,
        id: &'static str,
        parts: Vec<AnyElement>,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let view = cx.weak_entity();
        ui::layer(
            ElementId::Name(format!("{id}-layer").into()),
            window,
            move |_, cx| {
                let _ = view.update(cx, |v, cx| {
                    if v.running.as_ref().is_some_and(|running| running.ended.is_some()) {
                        v.running = None;
                        cx.notify();
                    } else if v.running.is_none() {
                        v.close_form(cx);
                    }
                });
            },
            ui::dialog(id, 32., parts, cx),
        )
        .into_any_element()
    }

    /// The dialog that adds a search scope.
    fn scope_dialog(&self, window: &Window, cx: &mut Context<Self>) -> Option<AnyElement> {
        let Some(Form::Scope {
            kind,
            id,
            location,
            account,
        }) = &self.form
        else {
            return None;
        };
        let busy = self.busy();
        let chosen = kind.read(cx).selected_value().copied().unwrap_or("projects");
        let (_, kind_label, _) = SCOPE_KINDS
            .iter()
            .find(|(value, ..)| *value == chosen)
            .copied()
            .unwrap_or(SCOPE_KINDS[0]);
        let account_control: AnyElement = match account {
            AccountPick::Choose(choice) => ui::field_size(Select::new(choice))
                .h(rems(2.25))
                .text_size(rems(0.875))
                .disabled(busy)
                .into_any_element(),
            AccountPick::Type(input) => plain(Input::new(input)).disabled(busy).into_any_element(),
        };
        let mut body = ui::dialog_body("cloud-scope-body")
            .gap(rems(0.75))
            .child(
                div()
                    .grid()
                    .grid_cols(3)
                    .gap(rems(0.75))
                    .child(dialog_field(
                        "Kind",
                        Select::new(kind).h(rems(2.25)).text_size(rems(0.875)).disabled(busy),
                    ))
                    .child({
                        let mut field = dialog_field(
                            if chosen == "projects" {
                                "Project ID".to_owned()
                            } else {
                                format!("{kind_label} number")
                            },
                            plain(Input::new(id)).disabled(busy),
                        )
                        .col_span(2);
                        if chosen == "projects" {
                            field = field.child(small("Use the project ID, not its display name.", cx));
                        }
                        field
                    }),
            )
            .child(
                div()
                    .grid()
                    .grid_cols(3)
                    .gap(rems(0.75))
                    .child(
                        dialog_field("PAM location", plain(Input::new(location)).disabled(busy))
                            .child(small("Usually global.", cx)),
                    )
                    .child(
                        dialog_field("Google account", account_control)
                            .col_span(2)
                            .child(small("Leave as active to use this computer's gcloud account.", cx)),
                    ),
            );
        if let Some(error) = &self.error {
            body = body.child(failure(error.clone(), 0.75, cx));
        }
        let footer = ui::dialog_footer(
            div()
                .child(
                    ui::button("cloud-cancel-scope", None, "Cancel")
                        .outline()
                        .disabled(busy)
                        .on_click(cx.listener(|v, _, _, cx| v.close_form(cx))),
                )
                .child(
                    ui::button("cloud-save-scope", None, if busy { "Adding…" } else { "Add location" })
                        .primary()
                        .disabled(busy)
                        .on_click(cx.listener(|v, _, w, cx| v.submit(w, cx))),
                ),
            cx,
        );
        Some(
            self.dialog(
                "cloud-scope-dialog",
                vec![
                    ui::dialog_header(
                        "Add a project or scope",
                        Some("Choose where Lunport should look for access grants. This location syncs with your library.".into()),
                        cx,
                    )
                    .into_any_element(),
                    body.into_any_element(),
                    footer.into_any_element(),
                ],
                window,
                cx,
            )
        )
    }

    /// The dialog that requests a grant on an entitlement.
    fn grant_dialog(&self, window: &Window, cx: &mut Context<Self>) -> Option<AnyElement> {
        let Some(Form::Grant {
            row,
            reason,
            duration,
            answer,
        }) = &self.form
        else {
            return None;
        };
        let busy = self.busy();
        let settled = answer.is_some();
        let description = format!(
            "A Privileged Access Manager grant on {} ({}), requested as {}. Lunport waits until it is active, or until it waits for an approver; the entitlement's own maximum applies.",
            row.entitlement,
            words::parent_label(&row.parent),
            row.account.as_deref().unwrap_or(ACTIVE_ACCOUNT)
        );
        let mut body = ui::dialog_body("cloud-grant-body")
            .gap(rems(0.75))
            .child(dialog_field(
                "Justification",
                plain(Input::new(reason)).disabled(busy || settled),
            ))
            .child(dialog_field(
                "Duration (minutes)",
                div().w(rems(7.)).child(plain(Input::new(duration)).disabled(busy || settled)),
            ));
        if busy {
            body = body.child(small("Requesting the grant and waiting for it to become active…", cx));
        }
        if let Some(answer) = answer {
            body = body.child(
                div()
                    .text_size(rems(0.75))
                    .line_height(relative(1.5))
                    .child(words::answer_line(answer, words::now_ms())),
            );
        }
        if let Some(error) = &self.error {
            body = body.child(failure(error.clone(), 0.75, cx));
        }
        let cancel = ui::button("cloud-cancel-grant", None, if settled { "Close" } else { "Cancel" }).outline();
        // While the request waits, Cancel stops the wait.
        let cancel = if busy {
            cancel
                .disabled(!self.pending.as_ref().is_some_and(|p| p.cancellable))
                .on_click(cx.listener(|v, _, _, cx| v.cancel_pending(cx)))
        } else {
            cancel.on_click(cx.listener(|v, _, _, cx| v.close_form(cx)))
        };
        let mut buttons = div().child(cancel);
        if !settled {
            buttons = buttons.child(
                ui::button("cloud-request", None, if busy { "Requesting…" } else { "Request" })
                    .primary()
                    .disabled(busy || self.access.is_none())
                    .on_click(cx.listener(|v, _, w, cx| v.submit(w, cx))),
            );
        }
        Some(
            self.dialog(
                "cloud-grant-dialog",
                vec![
                    ui::dialog_header("Request a grant", Some(description.into()), cx).into_any_element(),
                    body.into_any_element(),
                    ui::dialog_footer(buttons, cx).into_any_element(),
                ],
                window,
                cx,
            )
        )
    }

    /// The dialog an account action runs in, until it is closed.
    fn running_dialog(&self, window: &Window, cx: &mut Context<Self>) -> Option<AnyElement> {
        let running = self.running.as_ref()?;
        let mut body = ui::dialog_body("cloud-running-body").gap(rems(0.5)).text_size(rems(0.875));
        body = match &running.ended {
            Some(Ok(message)) => body.child(message.clone()),
            Some(Err(error)) => body.child(failure(error.clone(), 0.875, cx)),
            None => {
                let url = self.pending.as_ref().and_then(|p| p.url.lock().unwrap().clone());
                body.child(words::running_line(&running.action)).children(url.map(|url| {
                    div()
                        .flex()
                        .flex_wrap()
                        .gap(rems(0.3))
                        .text_size(rems(0.75))
                        .text_color(cx.theme().muted_foreground)
                        .child("Browser did not open?")
                        .child(
                            link("cloud-open-sign-in", "Open the sign-in page", false, cx)
                                .hover(|link| link.underline())
                                .on_click(move |_, _, cx| cx.open_url(&url)),
                        )
                }))
            }
        };
        let button = if running.ended.is_some() {
            ui::button("cloud-close-running", None, "Close")
                .primary()
                .on_click(cx.listener(|v, _, _, cx| {
                    v.running = None;
                    cx.notify();
                }))
        } else {
            ui::button("cloud-cancel-running", None, "Cancel")
                .outline()
                .on_click(cx.listener(|v, _, _, cx| v.cancel_pending(cx)))
        };
        Some(
            self.dialog(
                "cloud-running-dialog",
                vec![
                    ui::dialog_header(
                        words::running_title(&running.action),
                        Some("Lunport runs gcloud on this computer; the change applies to every tool that uses gcloud.".into()),
                        cx,
                    )
                    .into_any_element(),
                    body.into_any_element(),
                    ui::dialog_footer(div().child(button), cx).into_any_element(),
                ],
                window,
                cx,
            )
        )
    }
}

impl Render for CloudDocument {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let writable = self.library.as_ref().is_some_and(|library| library.writable);
        let description = match self.page {
            Page::Accounts => "Manage the Google accounts signed in on this computer.",
            Page::Pam => "Find and request temporary access to Google Cloud resources.",
            Page::Hosts => "Manage hosts that connect through Google Cloud IAP.",
        };
        let actions = (self.page == Page::Hosts).then(|| {
            div().child(
                ui::button("cloud-new-iap", Some("plus"), "New IAP host")
                    .primary()
                    .disabled(self.busy() || !writable)
                    .on_click(cx.listener(|v, _, w, cx| v.open_route(None, w, cx))),
            )
        });
        let view = cx.weak_entity();
        let tabs = ui::tabs(
            "cloud-tab",
            &TABS.map(|(_, label)| label),
            self.tab_index(),
            move |index, w, cx| {
                let _ = view.update(cx, |v, cx| v.switch(TABS[index].0, w, cx));
            },
            cx,
        );
        let panel = match self.page {
            Page::Accounts => self.accounts_panel(cx),
            Page::Pam => self.access_panel(cx),
            Page::Hosts => self.hosts_panel(cx),
        };
        let overlay = match &self.form {
            Some(Form::Route(f)) => Some(self.route_editor(f, window, cx)),
            Some(Form::Scope { .. }) => self.scope_dialog(window, cx),
            Some(Form::Grant { .. }) => self.grant_dialog(window, cx),
            None => None,
        };
        let running = self.running_dialog(window, cx);
        ui::page("cloud-panel")
            .gap(rems(1.5))
            .child(ui::page_header("Google Cloud", None, Some(description.into()), actions, cx))
            .child(tabs.flex_none())
            .child(panel.flex_none())
            .children(overlay)
            .children(running)
    }
}
