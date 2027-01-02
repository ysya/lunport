//! The Google Cloud page as the web interface lays it out: its header and tabs, the Accounts, Access and IAP hosts tabs, the
//! route of a host in the editor's drawer, and the dialogs an account action, a search scope and a grant request open in.
use crate::i18n::{message, tr};
use super::form::SCOPE_KINDS;
use super::words::{self, SignIn};
use super::*;
use crate::ui;
use gpui::{AnyElement, Div, ElementId, FontWeight, Stateful, relative, rems};
use gpui_component::{
    ActiveTheme, Disableable,
    button::ButtonVariants,
    menu::{DropdownMenu, PopupMenu, PopupMenuItem},
    input::Input,
    select::Select,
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

/// What to do about a gcloud that is missing or does not start.
fn install_hint(cx: &App) -> Div {
    div()
        .min_w_0()
        .flex()
        .flex_wrap()
        .items_baseline()
        .text_size(rems(0.875))
        .child(
            link("cloud-install-gcloud", tr("Install the Google Cloud CLI"), false, cx)
                .hover(|link| link.underline())
                .on_click(|_, _, cx| cx.open_url(INSTALL_URL)),
        )
        .child(tr(", then press Check again."))
}

impl CloudDocument {
    fn tab_index(&self) -> usize {
        TABS.iter().position(|(page, _)| *page == self.page).unwrap_or(0)
    }

    /// The Accounts tab: gcloud on this computer, and its Google accounts.
    fn accounts_panel(&self, cx: &mut Context<Self>) -> Div {
        let data = self.accounts.as_ref();
        let gcloud = data.and_then(|data| data.cli.clone());
        let starts = gcloud.as_ref().is_some_and(|gcloud| gcloud.starts.is_ok());
        let usable = starts && !self.busy() && self.running.is_none();
        let failed = data
            .is_none()
            .then(|| self.error.clone())
            .flatten()
            .filter(|_| self.pending.is_none());
        let check = ui::small_button("cloud-check-again", None, tr("Check again"))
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
            (None, None) => quiet(tr("Looking for gcloud…"), cx),
            (None, Some(_)) => {
                let place = match &gcloud {
                    Some(gcloud) => {
                        let at = div()
                            .min_w_0()
                            .flex()
                            .flex_wrap()
                            .items_baseline()
                            .gap(rems(0.3))
                            .text_size(rems(0.875))
                            .child(tr("gcloud found at"))
                            .child(
                                div()
                                    .min_w_0()
                                    .font_family(ui::mono(cx))
                                    .text_size(rems(0.75))
                                    .child(gcloud.path.display().to_string()),
                            );
                        let found = div().min_w_0().flex().flex_col().gap(rems(0.25)).child(at);
                        match &gcloud.starts {
                            Ok(version) => found.children(version.clone().map(|version| small(version, cx))),
                            Err(why) => found
                                .child(failure(tr("It does not start, so Lunport cannot sign in or change accounts.").to_owned(), 0.875, cx))
                                .children((!why.is_empty()).then(|| small(why.clone(), cx)))
                                .child(install_hint(cx)),
                        }
                    }
                    None => div()
                        .min_w_0()
                        .flex()
                        .flex_wrap()
                        .items_baseline()
                        .text_size(rems(0.875))
                        .child(format!("{}\u{a0}", tr("Lunport could not find gcloud on this computer.")))
                        .child(install_hint(cx)),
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
            Some(tr("Lunport uses gcloud to manage sign-ins and the default account on this computer.").into()),
            None,
            cx,
        )
        .child(found);

        let add = ui::small_button("cloud-profile-add", Some("plus"), tr("Add profile"))
            .outline()
            .disabled(data.is_none() || self.busy() || self.running.is_some())
            .on_click(cx.listener(|v, _, w, cx| v.edit_profile(None, w, cx)));
        let list: Div = match (&failed, data) {
            (Some(error), _) => failure(error.clone(), 0.875, cx),
            (None, None) => quiet(tr("Checking Google sign-ins…"), cx),
            (None, Some(data)) => div().flex().flex_col().gap(rems(1.5)).children(
                data.profiles
                    .iter()
                    .enumerate()
                    .map(|(index, held)| self.profile_block(index, held, data, usable, cx))
                    .collect::<Vec<_>>(),
            ),
        };
        let mut accounts = ui::section(
            tr("Google accounts"),
            Some(tr("Each IAP host and Cloud SQL database can use a different account at the same time. A profile is another gcloud folder on this computer with sign-ins of its own.").into()),
            Some(add.into_any_element()),
            cx,
        );
        // What a change of the profiles answered, while no dialog is open to say it.
        if failed.is_none() && self.form.is_none() {
            accounts = accounts.children(self.error.clone().map(|error| failure(error, 0.875, cx)));
        }
        div()
            .flex()
            .flex_col()
            .gap(rems(1.5))
            .child(cli)
            .child(accounts.child(list))
    }

    /// A profile of the Accounts tab: its name and folder, then its accounts, or what keeps them from being read.
    fn profile_block(&self, index: usize, held: &ProfileAccounts, data: &CloudSignIns, usable: bool, cx: &mut Context<Self>) -> Div {
        let (foreground, muted) = (cx.theme().foreground, cx.theme().muted_foreground);
        let profile = &held.profile;
        let id = |name: &'static str| ElementId::NamedInteger(name.into(), index as u64);
        let idle = !self.busy() && self.running.is_none();
        let folder = match &profile.folder {
            ProfileFolder::Ready(folder) | ProfileFolder::Missing(folder) => Some(folder.display().to_string()),
            ProfileFolder::NotSetUp => None,
        };
        let title = div()
            .flex_1()
            .min_w(rems(12.))
            .flex()
            .flex_col()
            .gap(rems(0.25))
            .child(lead(profile.name.clone().unwrap_or_else(|| tr("Default").into())))
            .children(folder.map(|folder| {
                div()
                    .min_w_0()
                    .font_family(ui::mono(cx))
                    .text_size(rems(0.75))
                    .text_color(muted)
                    .child(crate::ai_request::reveal(&folder))
            }));
        let mut buttons = div().flex().flex_wrap().items_center().gap(rems(0.5));
        if profile.ready() {
            let of = profile.name.clone();
            buttons = buttons.child(
                ui::small_button(id("cloud-account-add"), Some("plus"), tr("Add account"))
                    .outline()
                    .disabled(!usable)
                    .on_click(cx.listener(move |v, _, w, cx| {
                        v.account_action(AccountAction::Add, of.clone(), words::Standing::default(), w, cx)
                    })),
            );
        } else {
            let of = profile.clone();
            buttons = buttons.child(
                ui::small_button(id("cloud-profile-folder"), Some("folder"), tr("Choose folder…"))
                    .outline()
                    .disabled(!idle)
                    .on_click(cx.listener(move |v, _, w, cx| v.edit_profile(Some(&of), w, cx))),
            );
        }
        // The default profile is gcloud's own folder, and one without a folder here has nothing to forget.
        if let (Some(name), true) = (&profile.name, profile.folder != ProfileFolder::NotSetUp) {
            let (of, name, uses, view) = (profile.clone(), name.clone(), profile.uses, cx.weak_entity());
            buttons = buttons.child(
                ui::icon_button(id("cloud-profile-actions"), "ellipsis", tr("Profile actions"))
                    .disabled(!idle)
                    .dropdown_menu_with_anchor(gpui::Corner::TopRight, move |menu: PopupMenu, _, cx| {
                        let (change, forget) = (view.clone(), view.clone());
                        let (of, name) = (of.clone(), name.clone());
                        menu.item(
                            PopupMenuItem::new(tr("Change folder…"))
                                .icon(ui::icon("folder"))
                                .on_click(move |_, window, cx| {
                                    let _ = change.update(cx, |v, cx| v.edit_profile(Some(&of), window, cx));
                                }),
                        )
                        .separator()
                        .item(
                            ui::danger_item(tr("Remove profile…"), Some("trash-2"), false, cx).on_click(move |_, window, cx| {
                                let name = name.clone();
                                let _ = forget.update(cx, |v, cx| v.remove_profile(name, uses, window, cx));
                            }),
                        )
                    }),
            );
        }
        let content: AnyElement = match &held.accounts {
            None => quiet(words::folder_problem(profile).unwrap_or_default(), cx).into_any_element(),
            Some(Err(error)) => failure(crate::ai_request::reveal(tr(error)), 0.875, cx).into_any_element(),
            Some(Ok(accounts)) => self.account_list(index, profile, accounts, data, usable, cx),
        };
        div()
            .flex()
            .flex_col()
            .gap(rems(0.6))
            .text_color(foreground)
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_start()
                    .justify_between()
                    .gap_x(rems(1.))
                    .gap_y(rems(0.6))
                    .child(title)
                    .child(buttons),
            )
            .child(content)
    }

    /// The accounts of a profile, each with its sign-in and what can be done about it.
    fn account_list(
        &self,
        block: usize,
        profile: &CloudProfile,
        accounts: &GcloudAccountsView,
        data: &CloudSignIns,
        usable: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let theme = cx.theme();
        let (success, warning, muted) = (theme.success, theme.warning, theme.muted_foreground);
        let named = profile.name.is_some();
        let routes = words::route_accounts(self.library.as_ref(), profile.name.as_deref());
        // A named profile shows the accounts its routes need even before anything is signed in to it: its folder was chosen for them.
        let rows = if accounts.config_found || named {
            words::sign_in_rows(accounts, &routes)
        } else {
            Vec::new()
        };
        if rows.is_empty() {
            return match (named, &data.cli) {
                (true, _) => quiet(tr("gcloud has no Google account in this profile yet."), cx),
                (false, Some(_)) => quiet(tr("gcloud has no Google account on this computer yet."), cx),
                (false, None) => div()
                    .flex()
                    .flex_wrap()
                    .items_baseline()
                    .gap(rems(0.3))
                    .text_size(rems(0.875))
                    .text_color(muted)
                    .child(tr("gcloud has no signed-in Google account on this computer. Run"))
                    .child(div().font_family(ui::mono(cx)).child("gcloud auth login"))
                    .child(tr("to sign in.")),
            }
            .into_any_element();
        }
        let rows = rows
            .into_iter()
            .enumerate()
            .map(|(index, row)| {
                let id = |name: &str| ElementId::NamedInteger(format!("{name}-{block}").into(), index as u64);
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
                    .when(row.active, |name| {
                        name.child(ui::badge(words::active_account(profile.name.as_deref()), ui::Tone::Secondary, cx))
                    });
                let mut about = div()
                    .flex_1()
                    .min_w(rems(12.))
                    .flex()
                    .flex_col()
                    .gap(rems(0.25))
                    .child(name)
                    .child(small(
                        format!("{} · {}", row.sign_in.label(named), words::route_count(row.routes)),
                        cx,
                    ));
                // The command as it stands signs in to gcloud's own folder, so a named profile does not offer it.
                if data.cli.is_none() && !named && row.sign_in.lapsed() {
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
                let standing = words::Standing {
                    routes: row.routes,
                    active: row.active,
                    elsewhere: data.profiles.iter().any(|other| {
                        other.profile.name != profile.name
                            && matches!(&other.accounts, Some(Ok(held)) if held.accounts.iter().any(|held| held.account == row.account))
                    }),
                };
                let (account, of) = (row.account.clone(), profile.name.clone());
                let sign_in = ui::small_button(id("cloud-sign-in"), None, tr("Sign in again"))
                    .disabled(!usable)
                    .on_click(cx.listener(move |v, _, w, cx| {
                        let action = AccountAction::SignIn { account: account.clone() };
                        v.account_action(action, of.clone(), standing, w, cx)
                    }));
                let sign_in = if row.sign_in.lapsed() { sign_in.primary() } else { sign_in.outline() };
                let mut buttons = div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap(rems(0.5))
                    .child(sign_in);
                if row.sign_in != SignIn::Missing {
                    let (account, of, view) = (row.account.clone(), profile.name.clone(), cx.weak_entity());
                    buttons = buttons.child(
                        ui::icon_button(id("cloud-actions"), "ellipsis", tr("Account actions"))
                            .disabled(!usable)
                            .dropdown_menu_with_anchor(gpui::Corner::TopRight, move |mut menu: PopupMenu, _, cx| {
                                if !standing.active {
                                    let (account, of, view) = (account.clone(), of.clone(), view.clone());
                                    menu = menu.item(PopupMenuItem::new(tr("Set as default")).icon(ui::icon("check"))
                                        .on_click(move |_, window, cx| {
                                            let action = AccountAction::Activate { account: account.clone() };
                                            let of = of.clone();
                                            let _ = view.update(cx, |v, cx| v.account_action(action, of, standing, window, cx));
                                        })).separator();
                                }
                                let (account, of, view) = (account.clone(), of.clone(), view.clone());
                                menu.item(ui::danger_item(tr("Remove from gcloud…"), Some("trash-2"), false, cx)
                                    .on_click(move |_, window, cx| {
                                        let action = AccountAction::Remove { account: account.clone() };
                                        let of = of.clone();
                                        let _ = view.update(cx, |v, cx| v.account_action(action, of, standing, window, cx));
                                    }))
                            }),
                    );
                }
                review_row().child(about).child(buttons).into_any_element()
            })
            .collect();
        review_list(rows, block + 1 == data.profiles.len(), cx).into_any_element()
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
        let add = ui::small_button("cloud-scope-add", Some("plus"), tr("Add project or scope"))
            .outline()
            .disabled(busy || !writable)
            .on_click(cx.listener(|v, _, w, cx| {
                let form = Form::scope(w, cx);
                if let Form::Scope { google, .. } = &form {
                    google.update(cx, |google, cx| google.read(&v.core, &v.runtime, w, cx));
                }
                v.open_form(form, w, cx);
            }));
        let mut scopes = ui::section(
            tr("Projects and scopes"),
            Some(tr("Lunport checks projects used by IAP hosts automatically. Add a project, folder, or organization to find more access grants. Added locations sync with your library.").into()),
            Some(add.into_any_element()),
            cx,
        );
        // What a removal or a reading answered, while no dialog is open to say it.
        if failed.is_none() && self.form.is_none() {
            scopes = scopes.children(self.error.clone().map(|error| failure(error, 0.875, cx)));
        }
        scopes = match (&failed, &self.overview) {
            (Some(error), _) => scopes.child(failure(error.clone(), 0.875, cx)),
            (None, None) => scopes.child(quiet(tr("Looking for projects and scopes…"), cx)),
            (None, Some(overview)) if overview.scopes.is_empty() => {
                scopes.child(quiet(tr("No projects or scopes to check yet."), cx))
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
                                        line.child(ui::badge(tr("From IAP hosts"), ui::Tone::Secondary, cx))
                                    }),
                            )
                            .child(small(
                                format!("{} · {}", scope.location, words::identity(&words::scope_identity(scope))),
                                cx,
                            ));
                        if !used.is_empty() {
                            about = about.child(small(message("Used by {0}", &[&used.join(", ")]), cx));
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
                            ui::small_button(ElementId::NamedInteger("cloud-scope-remove".into(), index as u64), None, tr("Remove"))
                                .ghost()
                                .disabled(busy || !writable)
                                .on_click(cx.listener(move |v, _, w, cx| v.remove_scope(saved.clone(), w, cx)))
                        }))
                    })),
            ),
        };

        let now = words::now_ms();
        let grants: Div = match (&failed, &self.overview) {
            (Some(_), _) => quiet(tr("Access grants are unavailable until this check succeeds."), cx),
            (None, None) => quiet(tr("Looking for access grants…"), cx),
            (None, Some(overview)) if overview.entitlements.is_empty() => dashed(
                tr("No access grants found. Add a project or scope above, or require a grant in an IAP host's Google Cloud options."),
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
                        row.needs_approval.then(|| tr("Needs approval").to_owned()),
                        (!used.is_empty()).then(|| message("Used by {0}", &[&used.join(", ")])),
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
                                words::identity(&words::entitlement_identity(row))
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
                            .group(ui::HOVER)
                            .child(ui::hover_tint(Some(primary), move || ui::icon(if open { "chevron-down" } else { "chevron-right" }).size(rems(0.75))))
                            .child(ui::hover_tint(Some(primary), move || message(if count == 1 { "View {0} role" } else { "View {0} roles" }, &[&count])))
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
                                        small(message("{0} on {1}", &[&role.role, &role.resource]), cx)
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
                            ui::small_button(id("cloud-request-grant"), None, tr("Request grant"))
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
        let refresh = ui::small_button("cloud-access-refresh", Some("refresh-cw"), tr("Refresh"))
            .outline()
            .disabled(busy)
            .on_click(cx.listener(|v, _, w, cx| v.load(false, w, cx)));
        let grants = ui::section(
            tr("Access grants"),
            Some(tr("Request temporary Google Cloud access for an account. Approved roles also apply to other tools using that account until the grant expires. Lunport cannot end a grant early.").into()),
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
        let section = ui::section(tr("Hosts through IAP"), None, None, cx);
        let Some(library) = &self.library else {
            return section.children(
                self.error
                    .clone()
                    .filter(|_| self.pending.is_none())
                    .map(|error| failure(error, 0.875, cx)),
            );
        };
        let locked = self.busy() || !library.writable;
        let mut listed: Vec<_> = library.hosts.iter().filter(|host| {
            matches!(host.route.as_ref().map(|route| &route.kind), Some(TransportKind::GcpIap { .. }))
        }).collect();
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
                tr("No host connects through IAP yet. Open a host and choose Google Cloud IAP under Connect via, or create one with New IAP host."),
                cx,
            ));
        }
        let rows = listed
            .into_iter()
            .enumerate()
            .map(|(index, host)| {
                let kind = &host.route.as_ref().expect("only routed hosts are listed").kind;
                let TransportKind::GcpIap { project, zone, instance, .. } = kind else {
                    unreachable!("only Google Cloud IAP hosts are listed");
                };
                let chosen = host.clone();
                let name = host.host.draft.alias.clone();
                let alias = div()
                    .id(ElementId::NamedInteger("cloud-route-host".into(), index as u64))
                    .text_size(rems(0.875))
                    .font_weight(FontWeight::MEDIUM)
                    .group(ui::HOVER)
                    .child(ui::hover_tint((!locked).then_some(primary), move || name.clone()))
                    .when(!locked, |alias| {
                        alias
                            .cursor_pointer()
                            .on_click(move |_, _, cx| crate::connections::edit_host_in_library(Some(chosen.host.id.clone()), cx))
                    });
                let mut about = div()
                    .flex_1().min_w(rems(12.))
                    .flex()
                    .flex_col()
                    .gap(rems(0.25))
                    .child(alias)
                    .child(small(format!("{project} / {instance} · {zone}"), cx))
                    .child(small(words::identity(&kind.google().unwrap_or_default()), cx));
                if apart(host) {
                    about = about.child(
                        small(
                            if full(host) {
                                tr("Saved on this computer only: the library has no room for this route")
                            } else {
                                tr("Saved on this computer only")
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
            move |w, cx| {
                let _ = view.update(cx, |v, cx| {
                    if v.running.as_ref().is_some_and(|running| running.ended.is_some()) {
                        v.running = None;
                        cx.notify();
                    } else if v.running.is_none() {
                        v.close_form(w, cx);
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
            google,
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
        let mut body = ui::dialog_body("cloud-scope-body")
            .gap(rems(0.75))
            .child(
                div()
                    .grid()
                    .grid_cols(3)
                    .gap(rems(0.75))
                    .child(dialog_field(
                        tr("Kind"),
                        Select::new(kind).h(rems(2.25)).text_size(rems(0.875)).disabled(busy),
                    ))
                    .child({
                        let mut field = dialog_field(
                            if chosen == "projects" {
                                tr("Project ID").to_owned()
                            } else {
                                message("{0} number", &[&kind_label])
                            },
                            plain(Input::new(id)).disabled(busy),
                        )
                        .col_span(2);
                        if chosen == "projects" {
                            field = field.child(small(tr("Use the project ID, not its display name."), cx));
                        }
                        field
                    }),
            )
            .child(
                dialog_field(tr("PAM location"), plain(Input::new(location)).disabled(busy))
                    .child(small(tr("Usually global."), cx)),
            )
            .child(google.read(cx).fields(
                busy,
                tr("Use the system default to follow this computer's gcloud account."),
                cx,
            ));
        if let Some(error) = &self.error {
            body = body.child(failure(error.clone(), 0.75, cx));
        }
        let footer = ui::dialog_footer(
            div()
                .child(
                    ui::button("cloud-cancel-scope", None, tr("Cancel"))
                        .outline()
                        .disabled(busy)
                        .on_click(cx.listener(|v, _, w, cx| v.close_form(w, cx))),
                )
                .child(
                    ui::button("cloud-save-scope", None, if busy { tr("Adding…") } else { tr("Add location") })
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
                        tr("Add a project or scope"),
                        Some(tr("Choose where Lunport should look for access grants. This location syncs with your library.").into()),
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

    /// The dialog that adds a profile, or chooses the gcloud folder of one.
    fn profile_dialog(&self, window: &Window, cx: &mut Context<Self>) -> Option<AnyElement> {
        let Some(Form::Profile { of, name, folder, .. }) = &self.form else {
            return None;
        };
        let busy = self.busy();
        let named = of.is_some() || !form::text(name, cx).is_empty();
        let title = match of {
            Some(profile) => message("gcloud folder of profile {0}", &[profile]),
            None => tr("Add a Google Cloud profile").to_owned(),
        };
        let mut body = ui::dialog_body("cloud-profile-body").gap(rems(0.75));
        if of.is_none() {
            body = body.child(
                dialog_field(tr("Name"), plain(Input::new(name)).disabled(busy)).child(small(
                    tr("Saved with the hosts and databases that use the profile, so use the same name on your other computers."),
                    cx,
                )),
            );
        }
        body = body.child(
            dialog_field(
                tr("gcloud folder on this computer"),
                div()
                    .flex()
                    .items_center()
                    .gap(rems(0.5))
                    .child(div().flex_1().min_w_0().child(plain(Input::new(folder)).font_family(ui::mono(cx)).disabled(busy)))
                    .child(
                        ui::button("cloud-browse-folder", None, tr("Browse"))
                            .outline()
                            .h(rems(2.))
                            .disabled(busy)
                            .on_click(cx.listener(|v, _, w, cx| v.browse_folder(w, cx))),
                    ),
            )
            .child(small(
                tr("The folder CLOUDSDK_CONFIG names when you use this profile in a terminal. Lunport reads its sign-ins there and copies nothing."),
                cx,
            )),
        );
        if let Some(error) = &self.error {
            body = body.child(failure(error.clone(), 0.75, cx));
        }
        let footer = ui::dialog_footer(
            div()
                .child(
                    ui::button("cloud-cancel-profile", None, tr("Cancel"))
                        .outline()
                        .disabled(busy)
                        .on_click(cx.listener(|v, _, w, cx| v.close_form(w, cx))),
                )
                .child(
                    ui::button("cloud-save-profile", None, if of.is_some() { tr("Save") } else { tr("Add profile") })
                        .primary()
                        .disabled(busy || !named || form::text(folder, cx).is_empty())
                        .on_click(cx.listener(|v, _, w, cx| v.submit(w, cx))),
                ),
            cx,
        );
        Some(self.dialog(
            "cloud-profile-dialog",
            vec![
                ui::dialog_header(
                    title,
                    Some(tr("A profile uses the Google sign-ins of a gcloud folder of its own, beside the default one. The folder stays this computer's choice and does not sync.").into()),
                    cx,
                )
                .into_any_element(),
                body.into_any_element(),
                footer.into_any_element(),
            ],
            window,
            cx,
        ))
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
        let description = message("A Privileged Access Manager grant on {0} ({1}), requested as {2}. Lunport waits until it is active, or until it waits for an approver; the entitlement's own maximum applies.", &[&row.entitlement, &words::parent_label(&row.parent), &words::identity(&words::entitlement_identity(row))]);
        let mut body = ui::dialog_body("cloud-grant-body")
            .gap(rems(0.75))
            .child(dialog_field(
                tr("Justification"),
                plain(Input::new(reason)).disabled(busy || settled),
            ))
            .child(dialog_field(
                tr("Duration (minutes)"),
                div().w(rems(7.)).child(plain(Input::new(duration)).disabled(busy || settled)),
            ));
        if busy {
            body = body.child(small(tr("Requesting the grant and waiting for it to become active…"), cx));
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
        let cancel = ui::button("cloud-cancel-grant", None, if settled { tr("Close") } else { tr("Cancel") }).outline();
        // While the request waits, Cancel stops the wait.
        let cancel = if busy {
            cancel
                .disabled(!self.pending.as_ref().is_some_and(|p| p.cancellable))
                .on_click(cx.listener(|v, _, _, cx| v.cancel_pending(cx)))
        } else {
            cancel.on_click(cx.listener(|v, _, w, cx| v.close_form(w, cx)))
        };
        let mut buttons = div().child(cancel);
        if !settled {
            buttons = buttons.child(
                ui::button("cloud-request", None, if busy { tr("Requesting…") } else { tr("Request") })
                    .primary()
                    .disabled(
                        busy || self.access.is_none()
                            || !words::grant_ready(row, &form::text(reason, cx), &form::text(duration, cx)),
                    )
                    .on_click(cx.listener(|v, _, w, cx| v.submit(w, cx))),
            );
        }
        Some(
            self.dialog(
                "cloud-grant-dialog",
                vec![
                    ui::dialog_header(tr("Request a grant"), Some(description.into()), cx).into_any_element(),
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
                body.child(words::running_line(&running.action, running.profile.as_deref())).children(url.map(|url| {
                    div()
                        .flex()
                        .flex_wrap()
                        .gap(rems(0.3))
                        .text_size(rems(0.75))
                        .text_color(cx.theme().muted_foreground)
                        .child(tr("Browser did not open?"))
                        .child(
                            link("cloud-open-sign-in", tr("Open the sign-in page"), false, cx)
                                .hover(|link| link.underline())
                                .on_click(move |_, _, cx| cx.open_url(&url)),
                        )
                }))
            }
        };
        let button = if running.ended.is_some() {
            ui::button("cloud-close-running", None, tr("Close"))
                .primary()
                .on_click(cx.listener(|v, _, _, cx| {
                    v.running = None;
                    cx.notify();
                }))
        } else {
            ui::button("cloud-cancel-running", None, tr("Cancel"))
                .outline()
                .on_click(cx.listener(|v, _, _, cx| v.cancel_pending(cx)))
        };
        Some(
            self.dialog(
                "cloud-running-dialog",
                vec![
                    ui::dialog_header(
                        words::running_title(&running.action),
                        Some(words::running_reach(running.profile.as_deref()).into()),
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
            Page::Accounts => tr("Manage the Google accounts signed in on this computer."),
            Page::Pam => tr("Find and request temporary access to Google Cloud resources."),
            Page::Hosts => tr("Manage hosts that connect through Google Cloud IAP."),
        };
        let actions = (self.page == Page::Hosts).then(|| {
            div().child(
                ui::button("cloud-new-iap", Some("plus"), tr("New IAP host"))
                    .primary()
                    .disabled(self.busy() || !writable)
                    .on_click(|_, _, cx| crate::connections::edit_host_in_library(None, cx)),
            )
        });
        let view = cx.weak_entity();
        let tabs = ui::tabs(
            "cloud-tab",
            &TABS.map(|(_, label)| tr(label)),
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
            Some(Form::Scope { .. }) => self.scope_dialog(window, cx),
            Some(Form::Profile { .. }) => self.profile_dialog(window, cx),
            Some(Form::Grant { .. }) => self.grant_dialog(window, cx),
            None => None,
        };
        let running = self.running_dialog(window, cx);
        let page = ui::page("cloud-panel")
            .gap(rems(1.5))
            .child(ui::page_header("Google Cloud", None, Some(description.into()), actions, cx))
            .child(tabs.flex_none())
            .child(panel.flex_none());
        div().size_full().child(page).children(overlay).children(running)
    }
}
