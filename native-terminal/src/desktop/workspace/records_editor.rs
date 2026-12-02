use super::choices::{Choices, choices};
use gpui::{
    App, Context, Entity, EventEmitter, FocusHandle, Focusable, SharedString, Window, div,
    prelude::*, px, rgb,
};
use gpui_component::{
    Disableable, IndexPath,
    button::{Button, ButtonVariants},
    input::{Input, InputState},
    select::{SearchableVec, Select, SelectItem, SelectState},
};
use lunport_service::desktop_core::{
    DesktopCore, EditableHost, HostAuthentication, HostDraft, HostPasswordTarget,
    HostPasswordValue, KeyAlgorithm, KeyDestination, KeySummary,
};
use lunport_service::desktop_core::{LibrarySnapshot, groups::GroupView};
use std::sync::Arc;

mod actions;
mod credentials;
mod smoke;
mod ssh_actions;
use credentials::{KeyOptions, PasswordChange, PasswordEditor};
pub(super) use smoke::smoke;
use ssh_actions::SshActions;

#[derive(Clone)]
pub(super) enum Edit {
    NewHost,
    Host(Box<EditableHost>),
    NewKey,
    Key(Box<KeySummary>),
}

impl Edit {
    fn title(&self) -> &'static str {
        match self {
            Self::NewHost => "New SSH host",
            Self::Host(_) => "Edit SSH host",
            Self::NewKey => "Add SSH key",
            Self::Key(_) => "Rename SSH key",
        }
    }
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
    cx.new(|cx| InputState::new(window, cx).default_value(value.to_owned()))
}

pub(super) struct Saved;
pub(super) struct ManageIap(pub String);

pub(super) struct RecordsEditor {
    core: Arc<DesktopCore>,
    edit: Edit,
    fields: Fields,
    key_destination: KeyDestination,
    group: Option<Choices<Option<GroupView>>>,
    password: PasswordEditor,
    key_options: Option<KeyOptions>,
    ssh: SshActions,
    _auth: Option<gpui::Subscription>,
    saving: bool,
    error: Option<String>,
}

impl EventEmitter<Saved> for RecordsEditor {}
impl EventEmitter<ManageIap> for RecordsEditor {}

impl RecordsEditor {
    pub(super) fn new(
        core: Arc<DesktopCore>,
        edit: Edit,
        snapshot: &LibrarySnapshot,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let group = match &edit {
            Edit::Host(host) => {
                let mut options = vec![("No Group".to_owned(), None)];
                let mut selected = None;
                for group in &snapshot.groups.entries {
                    if group.group_error.is_some() {
                        continue;
                    }
                    if Some(&group.group.id) == host.group_id.as_ref() {
                        selected = Some(group.clone());
                    }
                    let scope = match group.group.scope {
                        lunport_service::desktop_core::groups::HostScope::Local => "On this device",
                        _ => "Shared",
                    };
                    options.push((
                        format!("{} · {scope}", group.group.payload.name),
                        Some(group.clone()),
                    ));
                }
                Some(choices(options, Some(&selected), window, cx))
            }
            _ => None,
        };
        let keys = snapshot.keys.clone();
        let fields = match &edit {
            Edit::NewHost | Edit::Host(_) => {
                let original = match &edit {
                    Edit::Host(host) => Some(&host.draft),
                    _ => None,
                };
                let current = match &edit {
                    Edit::Host(host) => {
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
                if matches!(edit, Edit::Host(_)) {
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
                    alias: field(original.map_or("", |h| h.alias.as_str()), window, cx),
                    hostname: field(original.map_or("", |h| h.hostname.as_str()), window, cx),
                    user: field(original.map_or("", |h| h.user.as_str()), window, cx),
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
        Self {
            key_options,
            ssh,
            password,
            _auth: auth,
            core,
            edit,
            fields,
            key_destination: snapshot.key_destination.clone(),
            group,
            saving: false,
            error: None,
        }
    }

    pub(super) fn saving(&self) -> bool {
        self.saving
    }

    pub(super) fn focus_handle(&self, cx: &App) -> FocusHandle {
        match &self.fields {
            Fields::Host { alias, .. } => alias.focus_handle(cx),
            Fields::Key(name) => name.focus_handle(cx),
        }
    }

    fn submit(&mut self, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        let job = match self.password.retry.clone() {
            Some(target) => self
                .password
                .change(cx)
                .map(|change| Save::Retry(target, change)),
            None => self.prepare(cx),
        };
        let job = match job {
            Ok(job) => job,
            Err(error) => {
                self.error = Some(error.into());
                cx.notify();
                return;
            }
        };
        self.saving = true;
        self.error = None;
        let core = self.core.clone();
        let pending = cx
            .background_executor()
            .spawn(async move { job.save(&core) });
        cx.spawn(async move |view, cx| {
            let result = pending.await;
            let _ = view.update(cx, |this, cx| {
                this.saving = false;
                match result {
                    Ok(None) => cx.emit(Saved),
                    Ok(Some(target)) => {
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

    fn prepare(&self, cx: &App) -> Result<Save, &'static str> {
        match &self.fields {
            Fields::Host {
                alias,
                hostname,
                user,
                port,
                key,
            } => {
                let alias = alias.read(cx).value().to_string();
                let hostname = hostname.read(cx).value().to_string();
                if alias.is_empty() || hostname.is_empty() {
                    return Err("Enter a host alias and hostname.");
                }
                let port = port
                    .read(cx)
                    .value()
                    .parse::<u16>()
                    .ok()
                    .filter(|p| *p > 0)
                    .ok_or("Enter a port between 1 and 65535.")?;
                let draft = HostDraft {
                    alias,
                    hostname,
                    user: user.read(cx).value().to_string(),
                    port,
                };
                let auth = key
                    .read(cx)
                    .selected_value()
                    .cloned()
                    .unwrap_or(HostAuthentication::Keep);
                let original = match &self.edit {
                    Edit::Host(h) => Some(h.clone()),
                    _ => None,
                };
                let change = if self.password_visible(cx) {
                    self.password.change(cx)?
                } else {
                    PasswordChange::Keep
                };
                Ok(Save::Host(original, draft, auth, change))
            }
            Fields::Key(input) => {
                let name = input.read(cx).value().to_string();
                if name.is_empty() {
                    return Err("Enter a key name.");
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
    Host(
        Option<Box<EditableHost>>,
        HostDraft,
        HostAuthentication,
        PasswordChange,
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

impl Save {
    fn save(self, core: &DesktopCore) -> Result<Option<HostPasswordTarget>, String> {
        match self {
            Self::Host(original, draft, auth, change) => {
                let target = core.save_editor_host(original.as_deref(), &draft, auth)?;
                Ok(change.apply(core, target))
            }
            Self::Retry(target, change) => Ok(change.apply(core, target)),
            Self::GenerateKey(name, target, algorithm, comment, passphrase) => core
                .generate_selected_key(&name, &target, algorithm, &comment, passphrase)
                .map(|_| None),
            Self::RenameKey(key, name) => core.rename_key(&key, &name).map(|_| None),
        }
    }
}

impl Render for RecordsEditor {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let input = |label, state: &Entity<InputState>, index| {
            div()
                .flex()
                .flex_col()
                .gap_1()
                .child(div().text_sm().child(label))
                .child(Input::new(state).tab_index(index).disabled(self.saving))
        };
        let mut form = div()
            .flex()
            .flex_col()
            .gap_3()
            .p_4()
            .w_full()
            .max_w(px(480.))
            .child(div().text_lg().child(self.edit.title()));
        if self.password.retry.is_some() {
            return div()
                .id("record-form")
                .size_full()
                .overflow_y_scroll()
                .child(self.password_recovery(form, cx));
        }
        let inherits_user = matches!(&self.edit, Edit::Host(host) if host.inherits_user);
        let inherits_port = matches!(&self.edit, Edit::Host(host) if host.inherits_port);
        let inherits_auth = matches!(&self.edit, Edit::Host(host) if host.inherits_auth);
        form = match &self.fields {
            Fields::Host {
                alias,
                hostname,
                user,
                port,
                key,
            } => form
                .child(input("Alias", alias, 0))
                .child(input("Hostname", hostname, 1))
                .when(!inherits_user, |f| f.child(input("User", user, 2)))
                .when(inherits_user, |f| f.child("User is set by the host group."))
                .when(!inherits_port, |f| f.child(input("Port", port, 3)))
                .when(inherits_port, |f| f.child("Port is set by the host group."))
                .when(inherits_auth, |f| {
                    f.child("Authentication is set by the host group.")
                })
                .when(!inherits_auth, |f| {
                    f.child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(div().text_sm().child("Authentication"))
                            .child(Select::new(key).disabled(self.saving)),
                    )
                }),
            Fields::Key(name) => form.child(input("Key name", name, 0)),
        };
        if let Edit::Key(key) = &self.edit {
            form = form.child(
                div()
                    .text_sm()
                    .child(format!("{}  {}", key.kind, key.fingerprint)),
            );
        }
        let label = if self.saving {
            "Saving…"
        } else if matches!(self.edit, Edit::NewKey) {
            "Generate key"
        } else {
            "Save"
        };
        if let Edit::Host(host) = &self.edit {
            let id = host.id.clone();
            form = form.child(
                Button::new("manage-host-iap")
                    .label("Manage IAP route")
                    .disabled(self.saving)
                    .on_click(cx.listener(move |_, _, _, cx| cx.emit(ManageIap(id.clone())))),
            );
        }
        if self.password_visible(cx) {
            form = self.password_controls(form, cx);
        }
        if let Some(options) = &self.key_options {
            form = form.child(options.render(self.saving));
        }
        form = self.ssh_controls(form, cx);
        let form = self.record_actions(form, cx);
        div()
            .id("record-form")
            .size_full()
            .overflow_y_scroll()
            .child(
                form.when_some(self.error.as_ref(), |d, error| {
                    d.child(
                        div()
                            .text_sm()
                            .text_color(rgb(crate::settings::palette(cx).error))
                            .child(error.clone()),
                    )
                })
                .child(
                    Button::new("save-record")
                        .primary()
                        .label(label)
                        .disabled(self.saving)
                        .on_click(cx.listener(|this, _, _, cx| this.submit(cx))),
                ),
            )
    }
}
