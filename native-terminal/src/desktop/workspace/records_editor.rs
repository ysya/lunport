//! The editor of a saved host or SSH key, laid out as the web interface lays its editors out: a header, sections that scroll, and
//! the action bar. It fills what holds it, a drawer of the library window or a tab of the Workspace.
use super::choices::{Choice, Choices, choices};
use crate::ui;
use gpui::{
    App, Context, Div, Entity, EventEmitter, FocusHandle, Focusable, SharedString, Stateful,
    Window, div, prelude::*, rems,
};
use gpui_component::{
    ActiveTheme, Disableable, IndexPath, Sizable,
    button::{Button, ButtonVariants},
    input::{Input, InputState},
    select::{SearchableVec, Select, SelectEvent, SelectItem, SelectState},
};
use lunport_service::desktop_core::{
    DesktopCore, EditableHost, HostAuthentication, HostDetails, HostDraft, HostPasswordTarget,
    HostPasswordValue, InheritedField, KeyAlgorithm, KeyDestination, KeySummary, host_problem,
};
use lunport_service::desktop_core::{
    LibrarySnapshot,
    cloud::{RouteChange, TransportKind},
    groups::{GroupView, HostGroupDestination},
};
use std::sync::Arc;

mod actions;
mod connection_check;
mod credentials;
mod details;
mod layout;
mod route;
mod smoke;
mod ssh_actions;
use connection_check::ConnectionChecks;
use credentials::{KeyOptions, PasswordChange, PasswordEditor};
use details::DetailFields;
use route::ConnectVia;
pub(super) use smoke::smoke;
use ssh_actions::SshActions;

#[derive(Clone)]
pub(crate) enum Edit {
    NewHost(Option<String>),
    Host(Box<EditableHost>),
    /// A new host that starts from this saved host's settings.
    Duplicate(Box<EditableHost>),
    NewKey,
    Key(Box<KeySummary>),
}

#[derive(Clone)]
struct KeyChoice {
    label: SharedString,
    auth: HostAuthentication,
}

impl SelectItem for KeyChoice {
    type Value = HostAuthentication;
    fn title(&self) -> SharedString {
        self.label.clone()
    }
    fn value(&self) -> &Self::Value {
        &self.auth
    }
}

enum Fields {
    Host {
        alias: Entity<InputState>,
        hostname: Entity<InputState>,
        user: Entity<InputState>,
        port: Entity<InputState>,
        key: Entity<SelectState<SearchableVec<KeyChoice>>>,
    },
    Key(Entity<InputState>),
}

fn field(value: &str, window: &mut Window, cx: &mut Context<RecordsEditor>) -> Entity<InputState> {
    hinted(value, "", window, cx)
}

/// A field that shows `placeholder` while it is empty.
fn hinted(
    value: &str,
    placeholder: &'static str,
    window: &mut Window,
    cx: &mut Context<RecordsEditor>,
) -> Entity<InputState> {
    cx.new(|cx| {
        InputState::new(window, cx)
            .placeholder(placeholder)
            .default_value(value.to_owned())
    })
}

/// The record was saved, moved or deleted, and the editor has nothing more to show.
pub(crate) struct Saved;
/// The person closed the editor without saving.
pub(crate) struct Closed;
/// The person asked for a terminal on the saved host with this id.
pub(crate) struct Connect(pub String);
/// A committed new host needs a fresh Workspace catalog before connecting.
pub(crate) struct CreatedConnection(pub String);

pub(crate) struct RecordsEditor {
    core: Arc<DesktopCore>,
    runtime: tokio::runtime::Handle,
    edit: Edit,
    fields: Fields,
    details: Option<DetailFields>,
    check: ConnectionChecks,
    key_destination: KeyDestination,
    group: Option<Choices<Option<GroupView>>>,
    _group_selection: Option<gpui::Subscription>,
    connect_after_save: bool,
    password: PasswordEditor,
    key_options: Option<KeyOptions>,
    ssh: SshActions,
    /// How the host is reached: at its address, or through a Google Cloud IAP route saved with it.
    route: ConnectVia,
    _auth: Option<gpui::Subscription>,
    saving: bool,
    error: Option<String>,
    /// Where the sections are scrolled to.
    scroll: gpui::ScrollHandle,
}

impl EventEmitter<Saved> for RecordsEditor {}
impl EventEmitter<Closed> for RecordsEditor {}
impl EventEmitter<Connect> for RecordsEditor {}
impl EventEmitter<CreatedConnection> for RecordsEditor {}

impl RecordsEditor {
    pub(crate) fn new(
        core: Arc<DesktopCore>,
        runtime: tokio::runtime::Handle,
        edit: Edit,
        snapshot: &LibrarySnapshot,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let group_id = match &edit {
            Edit::NewHost(id) => Some(id.as_ref()),
            Edit::Host(host) => Some(host.group_id.as_ref()),
            _ => None,
        };
        let creating = matches!(&edit, Edit::NewHost(_));
        let group = group_id.map(|group_id| {
            use lunport_service::desktop_core::groups::HostScope;
            let mut options = vec![("No Group".to_owned(), None)];
            let mut selected = None;
            for group in &snapshot.groups.entries {
                let writable = || {
                    let unique = snapshot.groups.entries.iter()
                        .filter(|entry| entry.group.id == group.group.id)
                        .count() == 1;
                    unique && (!snapshot.shared_writes_blocked || group.group.scope == HostScope::Local)
                };
                if group.group_error.is_some() || (creating && !writable()) {
                    continue;
                }
                if Some(&group.group.id) == group_id {
                    selected = Some(group.clone());
                }
                let scope = match group.group.scope {
                    HostScope::Local => "On this device",
                    _ => "Shared",
                };
                options.push((
                    format!("{} · {scope}", group.group.payload.name),
                    Some(group.clone()),
                ));
            }
            let initial = if creating && group_id.is_some() && selected.is_none() {
                None
            } else {
                Some(&selected)
            };
            choices(options, initial, window, cx)
        });
        let keys = snapshot.keys.clone();
        let fields = match &edit {
            Edit::NewHost(_) | Edit::Host(_) | Edit::Duplicate(_) => {
                let original = match &edit {
                    Edit::Host(host) | Edit::Duplicate(host) => Some(&host.draft),
                    _ => None,
                };
                let alias = match &edit {
                    Edit::Duplicate(host) => copy_alias(&host.draft.alias, snapshot),
                    _ => original.map_or(String::new(), |h| h.alias.clone()),
                };
                let current = match &edit {
                    Edit::Host(host) | Edit::Duplicate(host) => {
                        let label = host
                            .key_id
                            .as_ref()
                            .and_then(|id| keys.iter().find(|k| &k.id == id))
                            .map_or(host.auth_label.as_str(), |k| k.name.as_str());
                        format!("Keep current ({label})")
                    }
                    _ => "Keyboard-interactive".into(),
                };
                let mut choices = vec![KeyChoice {
                    label: current.into(),
                    auth: HostAuthentication::Keep,
                }];
                choices.push(KeyChoice {
                    label: "Password".into(),
                    auth: HostAuthentication::Password,
                });
                if matches!(edit, Edit::Host(_) | Edit::Duplicate(_)) {
                    choices.push(KeyChoice {
                        label: "Keyboard-interactive".into(),
                        auth: HostAuthentication::Interactive,
                    });
                }
                choices.extend(keys.into_iter().filter(|k| k.available).map(|k| KeyChoice {
                    label: format!("{} · {}", k.name, k.fingerprint).into(),
                    auth: HostAuthentication::Key(Arc::new(k)),
                }));
                let key = cx.new(|cx| {
                    SelectState::new(
                        SearchableVec::new(choices),
                        Some(IndexPath::default()),
                        window,
                        cx,
                    )
                    .searchable(true)
                });
                Fields::Host {
                    key,
                    alias: hinted(
                        &alias,
                        "e.g. production-web",
                        window,
                        cx,
                    ),
                    hostname: hinted(
                        original.map_or("", |h| h.hostname.as_str()),
                        "e.g. server.example.com",
                        window,
                        cx,
                    ),
                    user: hinted(
                        original.map_or("", |h| h.user.as_str()),
                        "OS username",
                        window,
                        cx,
                    ),
                    port: field(&original.map_or(22, |h| h.port).to_string(), window, cx),
                }
            }
            Edit::NewKey => Fields::Key(field("", window, cx)),
            Edit::Key(key) => Fields::Key(field(&key.name, window, cx)),
        };
        let first = match &fields {
            Fields::Host { alias, .. } => alias,
            Fields::Key(name) => name,
        };
        first.update(cx, |input, cx| input.focus(window, cx));
        let auth = match &fields {
            Fields::Host { key, .. } => Some(cx.observe(key, |_, _, cx| cx.notify())),
            _ => None,
        };
        let key_options = matches!(edit, Edit::NewKey).then(|| KeyOptions::new(window, cx));
        let ssh = SshActions::new(&edit, snapshot, window, cx);
        let password = PasswordEditor::new(&edit, core.clone(), cx);
        let mut details = DetailFields::new(&edit, snapshot, window, cx);
        let group_selection = if creating {
            if let Some(fields) = &mut details {
                let selected = group.as_ref()
                    .and_then(|field| field.read(cx).selected_value());
                fields.select_creation_group(selected.and_then(Option::as_ref));
            }
            group.as_ref().map(|field| {
                cx.subscribe_in(
                    field,
                    window,
                    |this, _, event: &SelectEvent<Vec<Choice<Option<GroupView>>>>, _, cx| {
                        let SelectEvent::Confirm(selected) = event;
                        let selected = selected.as_ref().and_then(Option::as_ref);
                        if let Some(details) = &mut this.details {
                            details.select_creation_group(selected);
                        }
                        cx.notify();
                    },
                )
            })
        } else {
            None
        };
        let route = ConnectVia::new(&edit);
        let mut editor = Self {
            route,
            runtime,
            details,
            check: ConnectionChecks::default(),
            key_options,
            ssh,
            password,
            _auth: auth,
            core,
            edit,
            fields,
            key_destination: snapshot.key_destination.clone(),
            group,
            _group_selection: group_selection,
            connect_after_save: false,
            saving: false,
            error: None,
            scroll: gpui::ScrollHandle::new(),
        };
        editor.watch_route(cx);
        editor.read_route(window, cx);
        editor
    }

    /// Shows the last of the sections, for the preview.
    #[cfg(debug_assertions)]
    pub(crate) fn show_end(&self) {
        self.scroll.scroll_to_bottom();
    }

    pub(crate) fn saving(&self) -> bool {
        self.saving
    }

    /// Closes the editor, once the person agrees to lose what they entered.
    pub(crate) fn request_close(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        if !self.edited(cx) {
            cx.emit(Closed);
            return;
        }
        let answer = window.prompt(
            gpui::PromptLevel::Warning,
            "Discard your unsaved changes?",
            Some("What you changed in this editor has not been saved."),
            &["Keep editing", "Discard changes"],
            cx,
        );
        cx.spawn(async move |this, cx| {
            if answer.await.ok() == Some(1) {
                let _ = this.update(cx, |_, cx| cx.emit(Closed));
            }
        })
        .detach();
    }

    /// Whether closing the editor would lose something the person entered.
    fn edited(&self, cx: &App) -> bool {
        match (&self.edit, &self.fields) {
            (Edit::Host(_) | Edit::Key(_), _) => !self.unchanged(cx) || self.password.pending(),
            (_, Fields::Host { .. }) if self.route.unsaved(None, false, cx) => true,
            (
                _,
                Fields::Host {
                    alias,
                    hostname,
                    user,
                    ..
                },
            ) => {
                [alias, hostname, user]
                    .iter()
                    .any(|input| !input.read(cx).value().is_empty())
                    || self.details.as_ref().is_some_and(|d| !d.unchanged(cx))
            }
            (_, Fields::Key(name)) => !name.read(cx).value().is_empty(),
        }
    }

    /// Whether a saved record's fields are as they were saved. A record that is not saved yet never is.
    fn unchanged(&self, cx: &App) -> bool {
        match (&self.edit, &self.fields) {
            (
                Edit::Host(host),
                Fields::Host {
                    alias,
                    hostname,
                    user,
                    port,
                    key,
                },
            ) => {
                alias.read(cx).value().as_ref() == host.draft.alias
                    && hostname.read(cx).value().as_ref() == host.draft.hostname
                    && user.read(cx).value().as_ref() == host.draft.user
                    && port.read(cx).value().as_ref() == host.draft.port.to_string()
                    && matches!(
                        key.read(cx).selected_value(),
                        Some(HostAuthentication::Keep)
                    )
                    && self.details.as_ref().is_none_or(|d| d.unchanged(cx))
                    && !self.route.unsaved(self.expected_route(), true, cx)
            }
            (Edit::Key(key), Fields::Key(name)) => name.read(cx).value().as_ref() == key.name,
            _ => false,
        }
    }

    pub(super) fn focus_handle(&self, cx: &App) -> FocusHandle {
        match &self.fields {
            Fields::Host { alias, .. } => alias.focus_handle(cx),
            Fields::Key(name) => name.focus_handle(cx),
        }
    }

    fn submit(&mut self, connect: bool, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        let job = match self.password.retry.clone() {
            Some(target) => self
                .password
                .change(cx)
                .map(|change| Save::Retry(target, change))
                .map_err(String::from),
            None => self.prepare(cx),
        };
        let job = match job {
            Ok(job) => job,
            Err(error) => {
                self.error = Some(error);
                cx.notify();
                return;
            }
        };
        if self.password.retry.is_none() {
            self.connect_after_save = connect && matches!(&self.edit, Edit::NewHost(_));
        }
        let connect = self.connect_after_save;
        self.saving = true;
        self.error = None;
        let core = self.core.clone();
        let pending = cx
            .background_executor()
            .spawn(async move { job.save(&core, connect) });
        cx.spawn(async move |view, cx| {
            let result = pending.await;
            let _ = view.update(cx, |this, cx| {
                this.saving = false;
                match result {
                    Ok(SaveOutcome::Saved) => cx.emit(Saved),
                    Ok(SaveOutcome::Connect(id)) => cx.emit(CreatedConnection(id)),
                    Ok(SaveOutcome::PasswordRetry(target)) => {
                        this.password.retry = Some(target);
                        this.error =
                            Some("Host saved. Retry or discard the password change.".into());
                    }
                    Err(error) => this.error = Some(error),
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn prepare(&self, cx: &App) -> Result<Save, String> {
        match &self.fields {
            Fields::Host {
                alias,
                hostname,
                user,
                port,
                key,
            } => {
                let original = match &self.edit {
                    Edit::Host(h) => Some(h.clone()),
                    _ => None,
                };
                // A copy starts from the settings of the host it copies.
                let base = match &self.edit {
                    Edit::Host(h) | Edit::Duplicate(h) => Some(h.clone()),
                    _ => None,
                };
                let details = self
                    .details
                    .as_ref()
                    .map(|fields| fields.read(cx))
                    .unwrap_or_default();
                // A hidden setting uses its saved own value, or the new-host defaults.
                let own = |field| {
                    base.as_ref()
                        .filter(|_| details.inherit.contains(&field))
                        .map(|host| &host.draft)
                };
                // The record needs a hostname, which Connect via does not show for a route: a new host takes the instance's.
                let typed = hostname.read(cx).value().to_string();
                let draft = HostDraft {
                    alias: alias.read(cx).value().to_string(),
                    hostname: match self.route.instance(cx) {
                        Some(instance) if typed.is_empty() => instance,
                        _ => typed,
                    },
                    user: match own(InheritedField::User) {
                        Some(saved) => saved.user.clone(),
                        None if details.inherit.contains(&InheritedField::User) => String::new(),
                        None => user.read(cx).value().to_string(),
                    },
                    port: match own(InheritedField::Port) {
                        Some(saved) => saved.port,
                        None if details.inherit.contains(&InheritedField::Port) => 22,
                        None => port.read(cx).value().trim().parse().unwrap_or(0),
                    },
                };
                if let Some(problem) = self.route.problem(cx) {
                    return Err(problem);
                }
                if let Some(problem) =
                    host_problem(original.as_ref().map(|h| h.id.as_str()), &draft, &details)
                {
                    return Err(problem.into());
                }
                let auth = if details.inherit.contains(&InheritedField::Authentication) {
                    HostAuthentication::Keep
                } else {
                    key.read(cx)
                        .selected_value()
                        .cloned()
                        .unwrap_or(HostAuthentication::Keep)
                };
                let change = if self.password_visible(cx) {
                    self.password.change(cx)?
                } else {
                    PasswordChange::Keep
                };
                let route = self.route.change(self.expected_route(), cx)?;
                Ok(match &self.edit {
                    Edit::Duplicate(source) => Save::Duplicate(
                        source.clone(),
                        draft,
                        details,
                        auth,
                        change,
                        route.and_then(|route| route.kind),
                    ),
                    Edit::NewHost(_) => {
                        let group = self.group.as_ref()
                            .and_then(|field| field.read(cx).selected_value())
                            .ok_or("Choose an available Group or No Group.")?;
                        let destination = match group {
                            Some(group) => Some(Box::new(
                                self.details.as_ref()
                                    .and_then(|fields| fields.creation_destination(group))
                                    .ok_or("The destination Group is unavailable. Reopen the editor.")?
                                    .clone(),
                            )),
                            None => None,
                        };
                        Save::Create(
                            draft,
                            details,
                            auth,
                            change,
                            route,
                            destination,
                        )
                    }
                    _ => Save::Host(original, draft, details, auth, change, route),
                })
            }
            Fields::Key(input) => {
                let name = input.read(cx).value().to_string();
                if name.is_empty() {
                    return Err("Enter a key name.".into());
                }
                match &self.edit {
                    Edit::Key(key) => Ok(Save::RenameKey(key.clone(), name)),
                    _ => {
                        let options = self
                            .key_options
                            .as_ref()
                            .ok_or("Key options unavailable.")?;
                        Ok(Save::GenerateKey(
                            name,
                            self.key_destination.clone(),
                            options.algorithm(cx),
                            options.comment(cx),
                            options.passphrase(cx),
                        ))
                    }
                }
            }
        }
    }
}

enum Save {
    Create(
        HostDraft,
        HostDetails,
        HostAuthentication,
        PasswordChange,
        Option<RouteChange>,
        Option<Box<HostGroupDestination>>,
    ),
    Host(
        Option<Box<EditableHost>>,
        HostDraft,
        HostDetails,
        HostAuthentication,
        PasswordChange,
        Option<RouteChange>,
    ),
    Duplicate(
        Box<EditableHost>,
        HostDraft,
        HostDetails,
        HostAuthentication,
        PasswordChange,
        Option<TransportKind>,
    ),
    Retry(HostPasswordTarget, PasswordChange),
    GenerateKey(
        String,
        KeyDestination,
        KeyAlgorithm,
        String,
        Option<HostPasswordValue>,
    ),
    RenameKey(Box<KeySummary>, String),
}

enum SaveOutcome {
    Saved,
    Connect(String),
    PasswordRetry(HostPasswordTarget),
}

impl SaveOutcome {
    fn apply_password(
        core: &DesktopCore,
        target: HostPasswordTarget,
        change: PasswordChange,
        connect: bool,
    ) -> Self {
        let outcome = if connect {
            Self::Connect(target.host_id().to_owned())
        } else {
            Self::Saved
        };
        change.apply(core, target).map_or(outcome, Self::PasswordRetry)
    }
}

impl Save {
    fn save(self, core: &DesktopCore, connect: bool) -> Result<SaveOutcome, String> {
        match self {
            Self::Create(draft, details, auth, change, route, group) => {
                let target =
                    core.create_editor_host(&draft, &details, auth, route.as_ref(), group.as_deref())?;
                Ok(SaveOutcome::apply_password(core, target, change, connect))
            }
            Self::Host(original, draft, details, auth, change, route) => {
                let target = core.save_host_with_route(
                    original.as_deref(),
                    &draft,
                    &details,
                    auth,
                    route.as_ref(),
                )?;
                Ok(SaveOutcome::apply_password(core, target, change, false))
            }
            Self::Duplicate(source, draft, details, auth, change, route) => {
                let target = core.duplicate_host(&source, &draft, &details, auth, route)?;
                Ok(SaveOutcome::apply_password(core, target, change, false))
            }
            Self::Retry(target, change) => Ok(SaveOutcome::apply_password(core, target, change, connect)),
            Self::GenerateKey(name, target, algorithm, comment, passphrase) => core
                .generate_selected_key(&name, &target, algorithm, &comment, passphrase)
                .map(|_| SaveOutcome::Saved),
            Self::RenameKey(key, name) => core.rename_key(&key, &name).map(|_| SaveOutcome::Saved),
        }
    }
}

/// The name a copy of the host named `alias` takes: `alias-copy`, numbered when that is taken, as the web interface names it.
fn copy_alias(alias: &str, snapshot: &LibrarySnapshot) -> String {
    let taken = |name: &str| snapshot.hosts.iter().any(|host| host.draft.alias == name);
    let base = format!("{alias}-copy");
    let mut name = base.clone();
    let mut suffix = 2;
    while taken(&name) {
        name = format!("{base}-{suffix}");
        suffix += 1;
    }
    name
}
