//! Native foreground management of saved database connections, laid out as the web interface's database editor: the kind step
//! of a new database, then the kind's own fields, over Cancel and Save database.
use crate::i18n::{message, tr};
use crate::ui;
use gpui::{
    AnyElement, App, Context, ElementId, Entity, EventEmitter, FocusHandle, Focusable,
    FontWeight, PromptLevel, SharedString, Subscription, Window, div, prelude::*, px, rems,
};
use gpui_component::{
    ActiveTheme, Disableable,
    button::ButtonVariants,
    input::{Input, InputEvent, InputState},
};
use lunport_service::desktop_core::{DesktopCore, database_editor::*};
use std::sync::Arc;
use tokio::runtime::Handle;

mod form;
mod instances;
mod suggestions;
mod testing;
mod url;
pub(super) use form::smoke::smoke;
pub(crate) use form::{RdsDraft, RouteHost, kind_label, tls_description, tls_label};
use form::{Extras, Form, NEW_KINDS, segmented};

/// The editor saved the database `id`. `lost` says why the password typed for it was not kept, when it was not: the record is
/// saved either way.
pub(crate) struct DatabaseSaved {
    pub(crate) id: String,
    pub(crate) lost: Option<String>,
}
impl EventEmitter<DatabaseSaved> for DatabaseEditor {}

/// The editor is to close without saving.
pub(crate) struct DatabaseClosed {
    pub(crate) create_iap_host: bool,
}
impl EventEmitter<DatabaseClosed> for DatabaseEditor {}

/// Text a server, Google or a pasted URL supplied, on one line without control characters.
pub(crate) fn shown(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

/// Where a password typed for the database is kept: in the keychain, or in memory until Lunport quits.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PasswordAction {
    Save,
    Remember,
}

/// Whether this device holds a password for the database, of any kind.
pub(crate) fn has_password(state: PasswordState) -> bool {
    !matches!(state, PasswordState::None | PasswordState::Locked)
}

/// Whether a password is saved for the database, rather than only remembered.
fn saved_password(state: PasswordState) -> bool {
    has_password(state) && state != PasswordState::Remembered
}

pub(crate) struct DatabaseEditor {
    core: Arc<DesktopCore>,
    runtime: Handle,
    original: Option<EditableDatabase>,
    hosts: Vec<RouteHost>,
    form: Option<Form>,
    /// The kind the kind step has chosen, before Continue opens its form.
    kind: Option<usize>,
    /// What the form held when it opened, to tell whether closing it loses changes.
    opened: Option<Result<SavedDatabase, String>>,
    focus: FocusHandle,
    password: Entity<InputState>,
    /// Whether the typed password is shown.
    revealed: bool,
    status: PasswordState,
    action: PasswordAction,
    /// Whether a password saved for a new database reaches the person's other devices.
    syncs: bool,
    /// The local ports the other databases hold, which a new local port is not proposed on.
    used_ports: Option<Vec<u16>>,
    busy: bool,
    error: Option<String>,
    forgetting: bool,
    forget_error: Option<String>,
    /// Whether the editor offers Delete, as it does in a Workspace tab.
    deletes: bool,
    url: Option<url::UrlField>,
    test: testing::Test,
    instances: Option<instances::Instances>,
    suggestions: suggestions::Suggestions,
    /// Where the form is scrolled to.
    scroll: gpui::ScrollHandle,
    /// Leaving a server field checks what it holds.
    _checks: Vec<Subscription>,
}

impl Focusable for DatabaseEditor {
    fn focus_handle(&self, cx: &App) -> FocusHandle {
        self.form
            .as_ref()
            .map_or_else(|| self.focus.clone(), |f| f.focus_handle(cx))
    }
}

impl DatabaseEditor {
    pub(crate) fn new(
        core: Arc<DesktopCore>,
        runtime: Handle,
        initial: Option<(EditableDatabase, PasswordState)>,
        hosts: Vec<RouteHost>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let form = initial
            .as_ref()
            .map(|(row, _)| Form::new(row.database.clone(), true, &hosts, window, cx));
        let status = initial
            .as_ref()
            .map_or(PasswordState::None, |(_, status)| *status);
        let syncs = initial.as_ref().is_some_and(|(row, _)| row.synced);
        let mut editor = Self {
            core,
            runtime,
            original: initial.map(|(db, _)| db),
            form: None,
            kind: None,
            opened: None,
            hosts,
            focus: cx.focus_handle(),
            password: cx.new(|cx| InputState::new(window, cx).masked(true)),
            revealed: false,
            status,
            action: PasswordAction::Save,
            syncs,
            used_ports: None,
            busy: false,
            error: None,
            forgetting: false,
            forget_error: None,
            deletes: false,
            url: None,
            test: Default::default(),
            instances: None,
            suggestions: Default::default(),
            scroll: gpui::ScrollHandle::new(),
            _checks: Vec::new(),
        };
        if let Some(form) = form {
            editor.open_form(form, window, cx);
        }
        editor
    }

    /// What the library says that the editor cannot read itself: whether a new database's password syncs, and the local
    /// ports the other databases hold.
    pub(crate) fn set_library(
        &mut self,
        syncs: bool,
        views: Option<&[lunport_service::desktop_core::sql::ports::DatabaseView]>,
    ) {
        if self.original.is_none() {
            self.syncs = syncs;
        }
        // A poll changes future suggestions only. Never replace an open form's port.
        let id = self.original.as_ref().map(|row| &row.database.id);
        self.used_ports = views.map(|views| {
            views.iter()
                .filter(|view| Some(&view.database.id) != id)
                .flat_map(|view| [view.database.local_port, view.live.port])
                .flatten()
                .collect()
        });
    }

    /// Show `form` with the helpers its database type has: a connection URL for a PostgreSQL server, and the instance
    /// list for Cloud SQL, which a new database opens at.
    fn open_form(&mut self, form: Form, window: &mut Window, cx: &mut Context<Self>) {
        self.url = (form.draft.kind() == DatabaseKind::Postgres && form.rds.is_none())
            .then(|| url::UrlField::new(0, window, cx));
        self.instances = instances::Instances::new(&form, self.original.is_none(), window, cx);
        if let Some((_, google)) = form.cloud_lookup_inputs() {
            google.update(cx, |google, cx| google.read(&self.core, &self.runtime, window, cx));
        }
        self._checks = form
            .checked_inputs()
            .into_iter()
            .map(|(field, input)| {
                cx.subscribe_in(&input, window, move |editor, _, event: &InputEvent, _, cx| {
                    if matches!(event, InputEvent::Blur)
                        && let Some(form) = &mut editor.form
                    {
                        form.touch(field);
                        cx.notify();
                    }
                })
            })
            .collect();
        self._checks.push(cx.subscribe(&form.route_search, |_, _, event, cx| {
            if matches!(event, InputEvent::Change) {
                cx.notify();
            }
        }));
        self.opened = Some(form.read_for_test(cx));
        self.form = Some(form);
        self.load_profiles(window, cx);
        self.suggestions = Default::default();
        self.suggest_entitlements(std::time::Duration::ZERO, cx);
    }

    pub(crate) fn saving(&self) -> bool {
        self.busy
    }

    /// Whether closing the editor would lose what was typed.
    pub(crate) fn dirty(&self, cx: &App) -> bool {
        let Some(form) = &self.form else {
            return false;
        };
        !self.password.read(cx).value().is_empty()
            || form.profile_changed(cx)
            || self.opened.as_ref().is_none_or(|opened| *opened != form.read_for_test(cx))
    }

    /// Cancel, the close button, Escape and a press beside the drawer: nothing while a save is under way, and only once the
    /// person has said that changes may be lost.
    pub(crate) fn request_close(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.close_with(false, window, cx);
    }

    fn close_with(&mut self, create_iap_host: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        if !self.dirty(cx) {
            cx.emit(DatabaseClosed { create_iap_host });
            return;
        }
        let question = crate::quit::Question::discard();
        let answer = window.prompt(PromptLevel::Warning, question.title, question.detail.as_deref(), &question.answers, cx);
        cx.spawn(async move |view, cx| {
            if answer.await.ok() == Some(1) {
                let _ = view.update(cx, |_, cx| cx.emit(DatabaseClosed { create_iap_host }));
            }
        })
        .detach();
    }

    fn submit(&mut self, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let Some(form) = &mut self.form else {
            return;
        };
        if !form.check(cx) {
            cx.notify();
            return;
        }
        let draft = match form.read(cx) {
            Ok(draft) => draft,
            Err(error) => {
                self.error = Some(error);
                cx.notify();
                return;
            }
        };
        let profile = match form.aws_profile(&draft, cx) {
            Ok(profile) => profile,
            Err(error) => {
                self.error = Some(tr(&error).into());
                cx.notify();
                return;
            }
        };
        if draft.rds().is_some() && super::SsmDraft::previewing() {
            self.error = Some(tr("AWS access is disabled in preview.").into());
            cx.notify();
            return;
        }
        let typed = self.password.read(cx).value().to_string();
        let change = if draft.rds().is_some_and(|target| target.iam) {
            if self.original.as_ref().and_then(|o| o.database.rds()).is_some_and(|old| !old.iam) {
                LoginChange::Forget
            } else {
                LoginChange::Keep
            }
        } else if typed.is_empty() || draft.server.is_none() {
            LoginChange::Keep
        } else {
            match LoginChange::replace(typed, self.action == PasswordAction::Save) {
                Ok(change) => change,
                Err(error) => {
                    self.error = Some(error);
                    cx.notify();
                    return;
                }
            }
        };
        self.busy = true;
        self.error = None;
        let core = self.core.clone();
        let original = self.original.clone();
        let expected_sync = self.syncs;
        let save = cx.background_executor().spawn(async move {
            if let Some(profile) = &profile {
                let target = draft.rds().expect("AWS profile requires an RDS target");
                let identity = lunport_service::aws::identity(profile, &target.region)?;
                if identity.account_id != target.account_id {
                    return Err(tr("This profile belongs to another AWS account.").to_owned());
                }
            }
            let saved = core.save_database(original.as_ref(), draft)?;
            let mut warnings = Vec::new();
            if let Some(profile) = &profile {
                let server = saved.database.server.as_ref().expect("RDS server");
                let target = saved.database.rds().expect("RDS target");
                if lunport_service::aws::bind_rds(&target.account_id, &target.region, &server.host, server.port, profile).is_err() {
                    warnings.push(tr("Database saved. Edit it to bind the AWS profile again.").to_owned());
                }
            }
            // The account can change while an AWS identity check is running.
            // Never persist a password under a different scope than the one shown.
            let change = if saved.synced != expected_sync && matches!(change, LoginChange::Replace(_)) {
                warnings.push(tr("The password change could not be applied.").to_owned());
                LoginChange::Keep
            } else {
                change
            };
            let forgetting = matches!(change, LoginChange::Forget);
            if let Err(error) = core.change_database_login(&saved, change) {
                warnings.push(if forgetting {
                    tr("Database saved. The previous password could not be removed.").to_owned()
                } else {
                    message("The database was saved, but its password was not: {0}", &[&error])
                });
            }
            Ok::<_, String>((saved, warnings))
        });
        cx.spawn(async move |view, cx| {
            let result = save.await;
            let _ = view.update(cx, |this, cx| {
                this.busy = false;
                match result {
                    Ok((saved, warnings)) => cx.emit(DatabaseSaved {
                        id: saved.database.id,
                        lost: (!warnings.is_empty()).then(|| warnings.join(" ")),
                    }),
                    Err(error) => this.error = Some(error),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    /// Asks before the saved database's password is forgotten, as its details do: forgetting acts at once, and cancelling the
    /// editor does not bring the password back.
    fn confirm_forget(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(original) = self.original.as_ref().filter(|_| !self.forgetting) else {
            return;
        };
        let (title, detail) =
            crate::databases::forget_password_question(&shown(&original.database.name), original.synced);
        let answer = window.prompt(PromptLevel::Warning, &title, Some(detail), &[tr("Cancel"), tr("Forget password")], cx);
        cx.spawn_in(window, async move |view, cx| {
            if answer.await.ok() == Some(1) {
                let _ = view.update(cx, |this, cx| this.forget(cx));
            }
        })
        .detach();
    }

    /// Lets go of the password this device holds for the saved database, at once.
    fn forget(&mut self, cx: &mut Context<Self>) {
        let Some(original) = self.original.clone().filter(|_| !self.forgetting) else {
            return;
        };
        self.forgetting = true;
        self.forget_error = None;
        let core = self.core.clone();
        let job = cx
            .background_executor()
            .spawn(async move { core.change_database_login(&original, LoginChange::Forget) });
        cx.spawn(async move |view, cx| {
            let result = job.await;
            let _ = view.update(cx, |this, cx| {
                this.forgetting = false;
                match result {
                    Ok(()) => this.status = PasswordState::None,
                    Err(error) => this.forget_error = Some(error),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn confirm_delete(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        let Some(original) = self.original.clone() else {
            return;
        };
        self.busy = true;
        // The same question as the database's details ask.
        let (title, detail) = crate::databases::delete_database_question(
            &shown(&original.database.name),
            original.synced,
            original.database.is_cloud_sql(),
        );
        let answer = window.prompt(PromptLevel::Warning, &title, Some(detail), &[tr("Cancel"), tr("Delete database")], cx);
        let core = self.core.clone();
        cx.spawn_in(window, async move |view, cx| {
            let result = if answer.await.ok() == Some(1) {
                let id = original.database.id.clone();
                Some(
                    cx.background_executor()
                        .spawn(async move { core.remove_database(&original) })
                        .await
                        .map(|()| id),
                )
            } else {
                None
            };
            let _ = view.update(cx, |this, cx| {
                this.busy = false;
                match result {
                    Some(Ok(id)) => cx.emit(DatabaseSaved { id, lost: None }),
                    Some(Err(error)) => this.error = Some(error),
                    None => {}
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    /// The password of a server: the field, where a typed one is kept, what this device holds, and Forget password.
    fn password_element(&self, cx: &mut Context<Self>) -> AnyElement {
        let saved = self.original.is_some();
        let typed = !self.password.read(cx).value().is_empty();
        // A saved database's empty field changes nothing: the line under it says what is kept, and the choice waits for a password.
        let idle = saved && !typed;
        let mut notes: Vec<SharedString> = Vec::new();
        if saved {
            notes.push(password_line(self.status, self.syncs).into());
        }
        if self.action == PasswordAction::Save && !idle {
            notes.push(if self.syncs {
                tr("Saved passwords sync to your devices, end-to-end encrypted.").into()
            } else {
                tr("Kept in this computer's keychain.").into()
            });
        }
        if self.action == PasswordAction::Remember && typed {
            notes.push(tr("Lunport keeps this password until it quits, then asks again.").into());
        }
        if saved && self.syncs && saved_password(self.status) {
            notes.push(tr("Forget password removes it on all your devices.").into());
        }
        if saved && self.syncs && self.status == PasswordState::Remembered {
            notes.push(tr("Forget password also removes a saved one on all your devices.").into());
        }
        let danger = cx.theme().danger;
        let field = div()
            .flex()
            .gap(rems(0.5))
            .child(div().flex_1().min_w_0().child(ui::field_size(Input::new(&self.password).disabled(self.busy))))
            .child(
                ui::button("password-shown", None, if self.revealed { tr("Hide") } else { tr("Show") })
                    .outline()
                    .h(rems(2.4))
                    .on_click(cx.listener(|this, _, window, cx| {
                        this.revealed = !this.revealed;
                        let masked = !this.revealed;
                        this.password.update(cx, |input, cx| input.set_masked(masked, window, cx));
                        cx.notify();
                    })),
            );
        let keep = segmented(
            "password-keep",
            &[tr("Save password"), tr("Ask when connecting")],
            Some(if self.action == PasswordAction::Save { 0 } else { 1 }),
            idle || self.busy,
            |editor, index, _, _| {
                editor.action = if index == 0 {
                    PasswordAction::Save
                } else {
                    PasswordAction::Remember
                };
            },
            cx,
        );
        let mut group = div()
            .flex()
            .flex_col()
            .gap(rems(0.5))
            .child(ui::field_label(tr("Password")))
            .child(field)
            .child(keep)
            .children(notes.into_iter().map(|note| ui::hint(note, cx)))
            .children(self.forget_error.clone().map(|error| {
                ui::hint(shown(&error), cx).text_color(danger)
            }));
        if saved && has_password(self.status) {
            group = group.child(
                div().child(
                    ui::small_button(
                        "forget-password",
                        Some(if self.forgetting { "loader-circle" } else { "key-round" }),
                        tr("Forget password"),
                    )
                    .outline()
                    .disabled(self.forgetting || self.busy)
                    .on_click(cx.listener(|this, _, window, cx| this.confirm_forget(window, cx))),
                ),
            );
        }
        if saved
            && self.syncs
            && !idle
            && self.action == PasswordAction::Remember
            && saved_password(self.status)
        {
            group = group.child(ui::hint(tr("This removes the saved password on all your devices."), cx));
        }
        group.into_any_element()
    }

    /// The kind step of a new database: one of the kinds, then Continue.
    fn kind_step(&self, cx: &mut Context<Self>) -> (AnyElement, AnyElement) {
        let theme = cx.theme();
        let (border, primary, input, hover) = (
            theme.border,
            theme.primary,
            theme.input,
            ui::mix(theme.muted, gpui::transparent_black(), 0.4),
        );
        let chosen_ground = ui::mix(primary, gpui::transparent_black(), 0.05);
        let mut body = ui::dialog_body("database-kind").gap(rems(0.5));
        let choices = NEW_KINDS.into_iter().map(|(kind, description)| (kind_label(kind), description))
            .chain([("Amazon RDS", "Amazon RDS and Aurora for PostgreSQL, with IAM or a password")]);
        for (index, (label, description)) in choices.enumerate() {
            let on = self.kind == Some(index);
            body = body.child(
                div()
                    .id(ElementId::NamedInteger("database-kind".into(), index as u64))
                    .flex()
                    .items_start()
                    .gap(rems(0.75))
                    .p(rems(0.75))
                    .border_1()
                    .rounded(rems(0.5))
                    .cursor_pointer()
                    .when(on, |card| card.border_color(primary).bg(chosen_ground))
                    .when(!on, |card| card.border_color(border).hover(move |card| card.bg(hover)))
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.kind = Some(index);
                        cx.notify();
                    }))
                    .child(
                        div()
                            .mt(px(2.))
                            .size(rems(1.))
                            .flex_none()
                            .flex()
                            .items_center()
                            .justify_center()
                            .border_1()
                            .border_color(input)
                            .rounded_full()
                            .when(on, |ring| ring.child(div().size(rems(0.5)).rounded_full().bg(primary))),
                    )
                    .child(
                        div()
                            .min_w_0()
                            .child(
                                div()
                                    .text_size(rems(0.875))
                                    .font_weight(FontWeight::MEDIUM)
                                    .child(label),
                            )
                            .child(ui::hint(tr(description), cx)),
                    ),
            );
        }
        let footer = ui::dialog_footer(
            div()
                .child(
                    ui::button("database-kind-cancel", None, tr("Cancel"))
                        .outline()
                        .on_click(cx.listener(|this, _, window, cx| this.request_close(window, cx))),
                )
                .child(
                    ui::button("database-kind-continue", None, tr("Continue"))
                        .primary()
                        .disabled(self.kind.is_none())
                        .on_click(cx.listener(|this, _, window, cx| {
                            if let Some(index) = this.kind {
                                if let Some((kind, _)) = NEW_KINDS.get(index) {
                                    this.choose_kind(*kind, window, cx);
                                } else {
                                    this.import_rds(RdsDraft::new(String::new(), "ap-northeast-1".into(), String::new(), None), window, cx);
                                }
                            }
                        })),
                ),
            cx,
        );
        (body.into_any_element(), footer.into_any_element())
    }

    /// Continue on the kind step: the form of a new database of `kind`.
    fn choose_kind(&mut self, kind: DatabaseKind, window: &mut Window, cx: &mut Context<Self>) {
        let form = Form::new(new_database(kind), false, &self.hosts, window, cx);
        form.focus_handle(cx).focus(window);
        self.open_form(form, window, cx);
        cx.notify();
    }

    /// The editor in the state the interface preview names: `postgres` or `cloud` for a new database's form, `error` for a
    /// save the form refused, `tested` for a connection test that passed, `grant` for a grant check with entitlements to add.
    #[cfg(debug_assertions)]
    pub(crate) fn preview(&mut self, state: &str, window: &mut Window, cx: &mut Context<Self>) {
        match state {
            "postgres" | "error" => {
                self.choose_kind(DatabaseKind::Postgres, window, cx);
                if state == "error" {
                    if let Some(form) = &self.form {
                        form.choose_environment(DatabaseEnvironment::Staging, window, cx);
                    }
                    self.submit(cx);
                }
            }
            "cloud" => {
                self.choose_kind(DatabaseKind::CloudSql, window, cx);
                let instance = |name: &str, public_ip| InstanceSummary {
                    name: name.into(),
                    region: "asia-east1".into(),
                    database_version: "POSTGRES_16".into(),
                    public_ip,
                    private_ip: true,
                    iam_authentication: name != "reports",
                };
                if let Some(form) = &mut self.form {
                    form.fill_project("acme-prod-123456", window, cx);
                }
                let jump_hosts = self.hosts.first().map(|host| host.id.clone()).into_iter().collect();
                self.smoke_list_instances(
                    "acme-prod-123456",
                    ProjectInstances {
                        instances: vec![instance("orders-pg", true), instance("inventory-pg", false), instance("reports", true)],
                        jump_hosts,
                    },
                );
            }
            "route" => {
                if let Some(form) = &mut self.form {
                    form.preview_private_route(window, cx);
                }
                self.scroll.set_offset(gpui::point(px(0.), px(-225.)));
            }
            "tested" => self.preview_test(cx),
            "grant" => {
                if let Some(form) = &mut self.form {
                    form.preview_grant_check("read-orders", window, cx);
                }
                self.preview_suggestions(&["read-orders", "write-orders", "admin-orders"]);
                // The grant check is at the end of the form.
                self.scroll.scroll_to_bottom();
            }
            _ => {}
        }
        cx.notify();
    }

    /// The first port from 6543 up that no other database holds.
    fn free_port(&self) -> Option<u16> {
        let used = self.used_ports.as_ref()?;
        (6543..=u16::MAX).find(|port| !used.contains(port))
    }
}

/// What the editor says of the password this device holds for the saved server.
fn password_line(state: PasswordState, syncs: bool) -> &'static str {
    match state {
        PasswordState::Saved if syncs => tr("A password is saved. It syncs to your devices."),
        PasswordState::Saved => tr("A password is saved in the keychain."),
        PasswordState::Remembered => tr("Remembered until Lunport quits."),
        PasswordState::None => tr("No password is saved."),
        PasswordState::Stale => {
            tr("The saved password belongs to earlier settings of this database. Enter it again.")
        }
        PasswordState::Refused => tr("The saved password was refused. Enter the current one."),
        PasswordState::Conflict => {
            tr("This password was changed on two devices. Choose which to keep in Sync.")
        }
        PasswordState::Locked => tr("Unlock your library to use the saved password."),
    }
}

impl Render for DatabaseEditor {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.sync_test(cx);
        let kind = self.form.as_ref().map(|form| form.draft.kind());
        let title = if self.original.is_some() {
            tr("Edit database")
        } else {
            tr("New database")
        };
        let description = match kind {
            None => tr("Choose the kind of database to add."),
            Some(_) if self.form.as_ref().is_some_and(|form| form.rds.is_some()) => {
                tr("Amazon RDS and Aurora for PostgreSQL, with IAM or a password")
            }
            Some(DatabaseKind::CloudSql) => {
                tr("Lunport signs in with your Google account, asks for a PAM grant when the database needs one, and can open a local port for your other apps.")
            }
            Some(DatabaseKind::Sqlite) => tr("Lunport opens the database file on this computer."),
            Some(_) => {
                tr("Lunport connects to the server directly or through a host of your library, and keeps its password in the keychain if you choose.")
            }
        };
        let muted = cx.theme().muted_foreground;
        let header = div()
            .relative()
            .flex_none()
            .child(
                ui::dialog_header(title, Some(description.into()), cx).children(kind.map(|kind| {
                    div()
                        .text_size(rems(0.75))
                        .text_color(muted)
                        .child(message("Type: {0}", &[&kind_label(kind)]))
                })),
            )
            .child(
                div().absolute().top(rems(1.)).right(rems(1.)).child(
                    ui::icon_button("database-editor-close", "close", tr("Close"))
                        .on_click(cx.listener(|this, _, window, cx| this.request_close(window, cx))),
                ),
            );
        let root = div()
            .id("database-editor")
            .track_focus(&self.focus)
            .size_full()
            .flex()
            .flex_col()
            .bg(cx.theme().popover)
            .text_size(rems(0.875))
            .child(header);
        let Some(form) = &self.form else {
            let (body, footer) = self.kind_step(cx);
            return root.child(body).child(footer);
        };
        let server = form.draft.server.is_some();
        let listing = self.instances.as_ref().is_some_and(|list| list.listing());
        let extras = Extras {
            url: self.url_element(cx),
            password: (server && !form.rds.as_ref().is_some_and(|fields| fields.iam)).then(|| self.password_element(cx)),
            mode: self.instance_mode(cx),
            instances: self.instances_element(cx),
            listing,
            suggestions: self.suggestions_element(cx),
        };
        let ready = form.ready(cx);
        let busy = self.busy;
        let fields = self
            .form
            .as_ref()
            .expect("the form was read above")
            .render(busy, self.free_port(), extras, cx);
        let (test, questions) = self.test_controls(cx).unzip();
        let body = ui::dialog_body("database-editor-body")
            .track_scroll(&self.scroll)
            .child(fields)
            .children(questions.flatten());
        let danger = cx.theme().danger;
        // The test and the error each want a part of the footer's width, as the web interface's do, so a long error moves to a line
        // of its own beside the buttons.
        let left = div()
            .flex_1()
            .flex_basis(rems(15.))
            .min_w_0()
            .flex()
            .items_center()
            .gap(rems(0.5))
            .children(test)
            .when(self.deletes && self.original.is_some(), |left| {
                left.child(
                    ui::button("delete-database", Some("trash-2"), tr("Delete"))
                        .outline()
                        .disabled(busy)
                        .on_click(cx.listener(|this, _, window, cx| this.confirm_delete(window, cx))),
                )
            });
        let footer = ui::dialog_footer(
            div()
                .items_center()
                .child(left)
                .children(self.error.clone().map(|error| {
                    div()
                        .min_w_0()
                        .flex_1()
                        .flex_basis(rems(15.))
                        .text_size(rems(0.875))
                        .text_color(danger)
                        .child(shown(&error))
                }))
                .child(
                    ui::button("cancel-database", None, tr("Cancel"))
                        .outline()
                        .disabled(busy)
                        .on_click(cx.listener(|this, _, window, cx| this.request_close(window, cx))),
                )
                .child(
                    ui::button(
                        "save-database",
                        busy.then_some("loader-circle"),
                        if busy { tr("Saving…") } else { tr("Save database") },
                    )
                    .primary()
                    .tooltip(tr(crate::connections::SAVE_TOOLTIP))
                    .disabled(busy || !ready)
                    .on_click(cx.listener(|this, _, _, cx| this.submit(cx))),
                ),
            cx,
        );
        root.key_context("LibraryEditor")
            .on_action(cx.listener(move |this, _: &crate::connections::SaveEditor, _, cx| {
                if ready && !this.busy { this.submit(cx); }
            }))
            .child(body).child(footer)
    }
}

