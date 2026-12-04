use super::DatabaseEditor;
use crate::ui;
use gpui::{
    AnyElement, App, Context, Div, ElementId, Entity, FocusHandle, Focusable, FontWeight, Window,
    div, prelude::*, px, rems,
};
use gpui_component::{
    ActiveTheme, Disableable, IndexPath,
    input::{Input, InputState},
    select::Select,
    switch::Switch,
};
use lunport_service::desktop_core::database_editor::*;
use std::{cell::Cell, rc::Rc};

use super::super::choices::{Choices, choices};

pub(super) struct Text {
    label: &'static str,
    pub(super) input: Entity<InputState>,
    hidden: Option<String>,
    filling: Rc<Cell<bool>>,
}

impl Text {
    fn new(
        label: &'static str,
        value: &str,
        placeholder: &'static str,
        multiline: bool,
        max_length: Option<usize>,
        window: &mut Window,
        cx: &mut App,
    ) -> Self {
        let hidden = sensitive_field(value);
        let filling = Rc::new(Cell::new(false));
        let input = cx.new(|cx| {
            let mut field = InputState::new(window, cx);
            if multiline {
                field = field.multi_line(true).rows(4);
            }
            if let Some(max_length) = max_length {
                let filling = filling.clone();
                field = field.validate(move |value, _| {
                    filling.get() || value.encode_utf16().count() <= max_length
                });
            }
            if hidden {
                field.placeholder("Hidden saved value · leave blank to keep")
            } else {
                field.placeholder(placeholder).default_value(value.to_owned())
            }
        });
        Self {
            label,
            input,
            hidden: hidden.then(|| value.to_owned()),
            filling,
        }
    }

    fn value(&self, cx: &App) -> Result<String, String> {
        let value = self.input.read(cx).value().to_string();
        if value.is_empty()
            && let Some(hidden) = &self.hidden
        {
            return Ok(hidden.clone());
        }
        if sensitive_field(&value) {
            return Err(format!(
                "Enter {} without a connection string or credentials.",
                self.label.to_lowercase()
            ));
        }
        Ok(value)
    }

    fn is_empty(&self, cx: &App) -> bool {
        self.hidden.is_none() && self.input.read(cx).value().trim().is_empty()
    }

    /// What the field stands for: what it holds, or the hidden saved value it keeps while it is blank.
    fn current(&self, cx: &App) -> String {
        let value = self.input.read(cx).value().to_string();
        match &self.hidden {
            Some(hidden) if value.is_empty() => hidden.clone(),
            _ => value,
        }
    }

    fn control(&self, busy: bool, mono: bool, cx: &App) -> impl IntoElement {
        let input = Input::new(&self.input).disabled(busy);
        let input = if mono { input.font_family(ui::mono(cx)) } else { input };
        ui::field_size(input)
    }

    fn field(&self, busy: bool, mono: bool, cx: &App) -> Div {
        ui::field(self.label, self.control(busy, mono, cx))
    }

    /// Replace what the field holds, keeping its placeholder for when it is empty.
    fn set(&mut self, value: &str, window: &mut Window, cx: &mut App) {
        // A hidden saved value's placeholder says so, which no longer holds once the field is replaced.
        if self.hidden.is_some() {
            return self.fill(value, window, cx);
        }
        self.write_value(value, false, window, cx);
    }

    /// Replace the field with a value read for the person, including a hidden saved one.
    fn fill(&mut self, value: &str, window: &mut Window, cx: &mut App) {
        self.hidden = None;
        self.write_value(value, true, window, cx);
    }

    fn write_value(&self, value: &str, reset_placeholder: bool, window: &mut Window, cx: &mut App) {
        // Saved values and URL imports are assigned by the editor, not typed into the field.
        self.filling.set(true);
        self.input.update(cx, |input, cx| {
            if reset_placeholder {
                input.set_placeholder("", window, cx);
            }
            input.set_value(value.to_owned(), window, cx);
        });
        self.filling.set(false);
    }
}

/// The kinds New database can add, in the order its kind step lists them, with what each is. Lunport cannot open the other kinds
/// yet: a MySQL server or a SQLite file a later version saved is listed, and can only be deleted.
pub(super) const NEW_KINDS: [(DatabaseKind, &str); 2] = [
    (
        DatabaseKind::CloudSql,
        "Google Cloud SQL for PostgreSQL, signed in with your Google account",
    ),
    (DatabaseKind::Postgres, "Any PostgreSQL server, by connection URL or address"),
];

/// Every kind a saved database's form can hold, with what each is.
pub(super) const TYPES: [(DatabaseKind, &str); 4] = [
    (
        DatabaseKind::CloudSql,
        "Google Cloud SQL for PostgreSQL, signed in with your Google account",
    ),
    (DatabaseKind::Postgres, "Any PostgreSQL server, by connection URL or address"),
    (DatabaseKind::Mysql, "A MySQL or MariaDB server, by address"),
    (DatabaseKind::Sqlite, "A SQLite file on this computer"),
];

/// How each kind of database is named, as the web interface names it.
pub(crate) fn kind_label(kind: DatabaseKind) -> &'static str {
    match kind {
        DatabaseKind::CloudSql => "Cloud SQL",
        DatabaseKind::Postgres => "PostgreSQL",
        DatabaseKind::Mysql => "MySQL / MariaDB",
        DatabaseKind::Sqlite => "SQLite",
    }
}

/// How each encryption mode of a server is named, and what it does.
pub(crate) fn tls_label(tls: TlsMode) -> &'static str {
    match tls {
        TlsMode::Disable => "Off",
        TlsMode::Prefer => "Prefer",
        TlsMode::Require => "Require",
        TlsMode::VerifyCa => "Verify CA",
        TlsMode::VerifyFull => "Verify full",
    }
}

pub(crate) fn tls_description(tls: TlsMode) -> &'static str {
    match tls {
        TlsMode::Disable => "Nothing is encrypted.",
        TlsMode::Prefer => "Encrypts when the server offers it; does not check the server's certificate.",
        TlsMode::Require => "Always encrypts; does not check the server's certificate.",
        TlsMode::VerifyCa => "Always encrypts and checks the certificate's issuer.",
        TlsMode::VerifyFull => {
            "Always encrypts and checks the certificate's issuer and the server's name."
        }
    }
}

const ENVIRONMENTS: [(&str, DatabaseEnvironment); 3] = [
    ("Dev", DatabaseEnvironment::Dev),
    ("Staging", DatabaseEnvironment::Staging),
    ("Prod", DatabaseEnvironment::Prod),
];
const TLS_MODES: [TlsMode; 5] = [
    TlsMode::Disable,
    TlsMode::Prefer,
    TlsMode::Require,
    TlsMode::VerifyCa,
    TlsMode::VerifyFull,
];
/// What a route through a host that is not chosen yet says.
pub(super) const NO_HOST: &str = "Choose a host to connect through.";

/// A server field that is checked as it is left, and says what is wrong with it under itself.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Field {
    Name,
    Host,
    Port,
    User,
    Database,
    Ca,
}

pub(super) const FIELDS: [Field; 6] = [
    Field::Name,
    Field::Host,
    Field::Port,
    Field::User,
    Field::Database,
    Field::Ca,
];

const PORT_PROBLEM: &str = "Enter the server's port, from 1 to 65535.";

/// A port as typed: a whole number from 1 to 65535, else none.
pub(super) fn port_of(text: &str) -> Option<u16> {
    let text = text.trim();
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<u16>().ok().filter(|port| *port >= 1)
}

/// What is wrong with what a server field holds, in the web interface's words, or none.
pub(super) fn field_problem(field: Field, value: &str) -> Option<&'static str> {
    let trimmed = value.trim();
    let longer = |limit: usize| value.chars().count() > limit;
    match field {
        Field::Name => (trimmed.is_empty() || longer(128))
            .then_some("Enter a database name (up to 128 characters)."),
        Field::Host => (trimmed.is_empty() || trimmed.chars().any(char::is_whitespace))
            .then_some("Enter the server's host name or address."),
        Field::Port => port_of(value).is_none().then_some(PORT_PROBLEM),
        Field::User => (trimmed.is_empty() || longer(128))
            .then_some("Enter the database user (up to 128 characters)."),
        Field::Database => (trimmed.is_empty() || longer(63))
            .then_some("Enter the database to open, such as postgres."),
        Field::Ca => (!trimmed.is_empty() && !pem_block(trimmed))
            .then_some("Paste the CA certificate as PEM (8 KiB at most)."),
    }
}

/// Whether the text holds a certificate between its BEGIN and END lines.
fn pem_block(text: &str) -> bool {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    text.find(BEGIN)
        .and_then(|start| {
            let body = &text[start + BEGIN.len()..];
            body.find(END).map(|end| end > 0)
        })
        .unwrap_or(false)
}

enum Target {
    Server {
        host: Text,
        port: Text,
        user: Text,
        tls: Choices<TlsMode>,
        ca: Text,
        options: Option<Text>,
    },
    Cloud {
        project: Text,
        region: Text,
        instance: Text,
        /// Where the instance is, typed as Cloud SQL names it, while it is not picked from the list.
        connection: Text,
        account: Text,
        port: Text,
        entitlements: Text,
    },
    File(Text),
}

pub(super) struct Form {
    pub(super) draft: SavedDatabase,
    pub(super) name: Text,
    environment: Choices<DatabaseEnvironment>,
    /// The route: `Some(None)` directly or over the public IP, `Some(Some(host))` through a host, and none while the route goes
    /// through a host that is not chosen yet.
    route: Choices<Option<String>>,
    pub(super) database: Text,
    target: Target,
    /// The library's hosts a database can be reached through: identity and alias.
    hosts: Vec<(String, String)>,
    /// Whether a server's Advanced box is open.
    advanced: bool,
    /// Whether a Cloud SQL instance is offered to other apps on a local port.
    sharing: bool,
    /// Whether a Cloud SQL instance asks for a PAM grant, and whether the box that says so is open.
    pam: bool,
    access_open: bool,
    /// The server fields the person has left, or every one once Save was pressed: each says under itself what is wrong with it.
    touched: Vec<Field>,
}

/// Editor-owned controls shown among the form's own fields.
#[derive(Default)]
pub(super) struct Extras {
    /// Above the name of a PostgreSQL server.
    pub(super) url: Option<AnyElement>,
    /// After the user of a server.
    pub(super) password: Option<AnyElement>,
    /// The choice between picking a Cloud SQL instance and typing where it is.
    pub(super) mode: Option<AnyElement>,
    /// The instances of the project, while they are picked from.
    pub(super) instances: Option<AnyElement>,
    /// Whether the instances are picked from rather than typed.
    pub(super) listing: bool,
    /// The entitlements the account may request, under a grant check's entitlements.
    pub(super) suggestions: Option<AnyElement>,
}

/// A row of choices drawn as one control, as the web interface draws a radio group: the chosen one raised on the muted ground.
pub(super) fn segmented(
    id: &'static str,
    labels: &[&'static str],
    chosen: Option<usize>,
    disabled: bool,
    choose: impl Fn(&mut DatabaseEditor, usize, &mut Window, &mut Context<DatabaseEditor>) + 'static,
    cx: &mut Context<DatabaseEditor>,
) -> Div {
    let theme = cx.theme();
    let (muted, foreground, input, ground) =
        (theme.muted_foreground, theme.foreground, theme.input, theme.muted);
    let choose = Rc::new(choose);
    div()
        .w_full()
        .flex()
        .gap(px(2.))
        .p(px(3.))
        .rounded(rems(0.5))
        .bg(ground)
        .children(labels.iter().enumerate().map(|(index, label)| {
            let choose = choose.clone();
            let on = chosen == Some(index);
            div()
                .id(ElementId::NamedInteger(id.into(), index as u64))
                .flex_1()
                .h(rems(1.75))
                .px(rems(0.5))
                .flex()
                .items_center()
                .justify_center()
                .border_1()
                .rounded(rems(0.375))
                .text_size(rems(0.875))
                .font_weight(FontWeight::MEDIUM)
                .whitespace_nowrap()
                .when(on, |choice| {
                    choice
                        .border_color(input)
                        .bg(ui::mix(input, gpui::transparent_black(), 0.3))
                        .text_color(foreground)
                })
                .when(!on, |choice| {
                    choice
                        .border_color(gpui::transparent_black())
                        .text_color(muted)
                })
                .when(disabled, |choice| choice.opacity(0.5))
                .when(!disabled, |choice| {
                    choice
                        .cursor_pointer()
                        .when(!on, |choice| choice.hover(move |choice| choice.text_color(foreground)))
                        .on_click(cx.listener(move |editor, _, window, cx| {
                            choose(editor, index, window, cx);
                            cx.notify();
                        }))
                })
                .child(*label)
        }))
}

/// A heading over a group of the form's controls.
fn group_label(text: &'static str) -> Div {
    div()
        .text_size(rems(0.875))
        .font_weight(FontWeight::MEDIUM)
        .child(text)
}

/// A switch beside what it turns on, and a line on what that does.
fn switch_row(
    id: &'static str,
    on: bool,
    disabled: bool,
    label: &'static str,
    note: &'static str,
    toggle: impl Fn(&mut DatabaseEditor, bool, &mut Window, &mut Context<DatabaseEditor>) + 'static,
    cx: &mut Context<DatabaseEditor>,
) -> Div {
    let view = cx.weak_entity();
    div()
        .flex()
        .items_start()
        .gap(rems(0.75))
        .text_size(rems(0.875))
        .child(
            div().mt(px(2.)).child(
                Switch::new(id)
                    .checked(on)
                    .disabled(disabled)
                    .on_click(move |on, window, cx| {
                        let _ = view.update(cx, |editor, cx| {
                            toggle(editor, *on, window, cx);
                            cx.notify();
                        });
                    }),
            ),
        )
        .child(div().min_w_0().child(label).child(ui::hint(note, cx)))
}

impl Form {
    pub(super) fn focus_handle(&self, cx: &App) -> FocusHandle {
        self.name.input.focus_handle(cx)
    }

    pub(super) fn new(
        draft: SavedDatabase,
        saved: bool,
        hosts: &[(String, String)],
        window: &mut Window,
        cx: &mut App,
    ) -> Self {
        let environment = choices(
            ENVIRONMENTS,
            saved.then_some(&draft.environment),
            window,
            cx,
        );
        let mut routes = vec![(
            if draft.is_cloud_sql() {
                "Public IP".into()
            } else {
                "Direct".into()
            },
            None,
        )];
        routes.extend(hosts.iter().map(|(id, name)| {
            let name = if sensitive_field(name) {
                "Hidden host name"
            } else {
                name
            };
            (format!("Via {name}"), Some(id.clone()))
        }));
        if let Some(id) = &draft.via_host
            && !hosts.iter().any(|h| &h.0 == id)
        {
            routes.push(("Saved route host unavailable".into(), Some(id.clone())));
        }
        let route = choices(routes, Some(&draft.via_host), window, cx);
        let tls = draft.server.as_ref().map(|server| {
            choices(
                TLS_MODES.map(|mode| (tls_label(mode), mode)),
                Some(&server.tls),
                window,
                cx,
            )
        });
        let ca = draft.server.as_ref().map(|server| {
            Text::new(
                "CA certificate",
                server.ca_pem.as_deref().unwrap_or_default(),
                "-----BEGIN CERTIFICATE-----",
                true,
                None,
                window,
                cx,
            )
        });
        let mut text = |label, value: &str, placeholder, max_length| {
            Text::new(label, value, placeholder, false, max_length, window, cx)
        };
        let cloud = draft.is_cloud_sql();
        let limit = cloud || draft.server.is_some();
        let name = text("Name", &draft.name, "Orders", limit.then_some(128));
        let database = text(
            if cloud { "Default database" } else { "Database" },
            &draft.default_database,
            if cloud { "postgres" } else { "orders" },
            limit.then_some(63),
        );
        let user = draft.server.as_ref().map(|server| text("User", &server.user, "app", Some(128)));
        let mut field = |label, value: &str, placeholder| text(label, value, placeholder, None);
        let target = if let (Some(server), Some(tls), Some(ca), Some(user)) = (&draft.server, tls, ca, user) {
            Target::Server {
                host: field("Host", &server.host, "db.example.com"),
                port: field("Port", &server.port.to_string(), ""),
                user,
                tls,
                ca,
                options: (draft.kind() == DatabaseKind::Postgres).then(|| {
                    field(
                        "Options",
                        server.options.as_deref().unwrap_or_default(),
                        "-c search_path=app",
                    )
                }),
            }
        } else if let Some(file) = &draft.file {
            Target::File(field("File", &file.path, "/data/orders.sqlite"))
        } else {
            let pam = draft.pam.as_ref();
            Target::Cloud {
                project: field("Project", &draft.project, "my-project-123456"),
                region: field("Region", &draft.region, "asia-east1"),
                instance: field("Instance", &draft.instance, "my-instance"),
                connection: field(
                    "Connection name",
                    &if [&draft.project, &draft.region, &draft.instance]
                        .iter()
                        .all(|part| !part.is_empty())
                    {
                        draft.connection_name()
                    } else {
                        String::new()
                    },
                    "my-project-123456:asia-east1:my-instance",
                ),
                account: field(
                    "Google account",
                    draft.account.as_deref().unwrap_or_default(),
                    "gcloud's active account",
                ),
                port: field(
                    "Port on 127.0.0.1",
                    &draft.local_port.map(|p| p.to_string()).unwrap_or_default(),
                    "",
                ),
                entitlements: field(
                    "Entitlements",
                    &pam.map(|p| p.entitlements.join(", ")).unwrap_or_default(),
                    "prod-operate, prod-admin",
                ),
            }
        };
        let advanced = draft.server.as_ref().is_some_and(|server| {
            server.ca_pem.is_some() || server.options.is_some() || server.tls != TlsMode::Prefer
        });
        Self {
            sharing: draft.local_port.is_some(),
            pam: draft.pam.is_some(),
            access_open: draft.pam.is_some(),
            draft,
            name,
            environment,
            database,
            target,
            route,
            hosts: hosts.to_vec(),
            advanced,
            touched: Vec::new(),
        }
    }

    /// The text a checked server field holds; none for a field this form does not have.
    fn checked_text(&self, field: Field) -> Option<&Text> {
        let Target::Server { host, port, user, ca, .. } = &self.target else {
            return None;
        };
        Some(match field {
            Field::Name => &self.name,
            Field::Host => host,
            Field::Port => port,
            Field::User => user,
            Field::Database => &self.database,
            Field::Ca => ca,
        })
    }

    /// The inputs whose leaving checks what they hold: a server's, and none for another kind.
    pub(super) fn checked_inputs(&self) -> Vec<(Field, Entity<InputState>)> {
        FIELDS
            .iter()
            .filter_map(|field| Some((*field, self.checked_text(*field)?.input.clone())))
            .collect()
    }

    /// What is wrong with a field now, whether or not it says so yet.
    fn problem(&self, field: Field, cx: &App) -> Option<&'static str> {
        field_problem(field, &self.checked_text(field)?.current(cx))
    }

    /// The person left `field`, so it says from now on what is wrong with it.
    pub(super) fn touch(&mut self, field: Field) {
        if !self.touched.contains(&field) {
            self.touched.push(field);
        }
    }

    /// Whether every checked field holds something that can be saved. When one does not, every field says what is wrong with it.
    pub(super) fn check(&mut self, cx: &App) -> bool {
        if FIELDS.iter().any(|field| self.problem(*field, cx).is_some()) {
            self.touched = FIELDS.to_vec();
            return false;
        }
        true
    }

    /// The sentence under a field the person has left that holds something that cannot be saved.
    fn note(&self, field: Field, cx: &App) -> Option<Div> {
        self.touched
            .contains(&field)
            .then(|| self.problem(field, cx))
            .flatten()
            .map(|sentence| ui::hint(sentence, cx).text_color(cx.theme().danger))
    }

    pub(super) fn read(&self, cx: &App) -> Result<SavedDatabase, String> {
        self.read_as(cx, false)
    }

    /// The draft a connection test takes: one with no environment chosen yet is tested as Development.
    pub(super) fn read_for_test(&self, cx: &App) -> Result<SavedDatabase, String> {
        self.read_as(cx, true)
    }

    /// Whether an environment is chosen, which saving needs.
    pub(super) fn has_environment(&self, cx: &App) -> bool {
        self.environment.read(cx).selected_value().is_some()
    }

    fn read_as(&self, cx: &App, test: bool) -> Result<SavedDatabase, String> {
        let optional = |s: String| (!s.is_empty()).then_some(s);
        let mut draft = self.draft.clone();
        draft.name = self.name.value(cx)?;
        draft.environment = match self.environment.read(cx).selected_value() {
            Some(environment) => *environment,
            None if test => DatabaseEnvironment::Dev,
            None => return Err("Choose the environment.".into()),
        };
        draft.default_database = self.database.value(cx)?;
        draft.via_host = self
            .route
            .read(cx)
            .selected_value()
            .cloned()
            .ok_or(NO_HOST)?;
        draft.network = if draft.via_host.is_some() {
            DatabaseNetwork::Private
        } else {
            DatabaseNetwork::Public
        };
        match &self.target {
            Target::Server {
                host,
                port,
                user,
                tls,
                ca,
                options,
            } => {
                let server = draft.server.as_mut().expect("server form");
                server.host = host.value(cx)?;
                server.port = port_of(&port.value(cx)?)
                    .ok_or(PORT_PROBLEM)?;
                server.user = user.value(cx)?;
                server.tls = *tls.read(cx).selected_value().ok_or("Choose an encryption mode.")?;
                server.ca_pem = optional(ca.value(cx)?);
                if let Some(options) = options {
                    server.options = optional(options.value(cx)?);
                }
            }
            Target::File(path) => draft.file.as_mut().expect("file form").path = path.value(cx)?,
            Target::Cloud {
                project,
                region,
                instance,
                account,
                port,
                entitlements,
                ..
            } => {
                draft.project = project.value(cx)?;
                draft.region = region.value(cx)?;
                draft.instance = instance.value(cx)?;
                draft.account = optional(account.value(cx)?);
                draft.local_port = if self.sharing {
                    Some(
                        port.value(cx)?
                            .trim()
                            .parse::<u16>()
                            .map_err(|_| "Enter a local port between 1024 and 65535.")?,
                    )
                } else {
                    None
                };
                let ids = entitlements.value(cx)?;
                if !self.pam || ids.trim().is_empty() {
                    draft.pam = None;
                } else {
                    // The location and length a grant check opened with are kept; a new one starts as the web interface's does.
                    let kept = self.draft.pam.clone();
                    draft.pam = Some(PamCheck {
                        entitlements: ids
                            .split(',')
                            .map(|id| id.trim().to_owned())
                            .filter(|id| !id.is_empty())
                            .collect(),
                        location: kept.as_ref().map_or_else(|| "global".into(), |pam| pam.location.clone()),
                        duration_secs: kept.as_ref().map_or(30 * 60, |pam| pam.duration_secs),
                        justification: kept.and_then(|pam| pam.justification),
                    });
                }
            }
        }
        Ok(draft)
    }

    /// Fill the server fields from a connection URL the person pasted.
    pub(super) fn fill_from_url(&mut self, url: &ConnectionUrl, window: &mut Window, cx: &mut App) {
        let Target::Server {
            host,
            port,
            user,
            tls,
            ca,
            options,
        } = &mut self.target
        else {
            return;
        };
        host.fill(&url.server.host, window, cx);
        port.fill(&url.server.port.to_string(), window, cx);
        user.fill(&url.server.user, window, cx);
        ca.fill(url.server.ca_pem.as_deref().unwrap_or_default(), window, cx);
        if let Some(options) = options {
            options.fill(url.server.options.as_deref().unwrap_or_default(), window, cx);
        }
        tls.update(cx, |tls, cx| {
            tls.set_selected_value(&url.server.tls, window, cx)
        });
        self.database.fill(&url.database, window, cx);
    }

    /// The project, account and PAM location a turned-on grant check's suggestions are read for; none otherwise.
    pub(super) fn grant_lookup(&self, cx: &App) -> Option<(String, Option<String>, String)> {
        let Target::Cloud { project, account, .. } = &self.target else {
            return None;
        };
        if !self.pam {
            return None;
        }
        let account = account.current(cx).trim().to_owned();
        let location = self.draft.pam.as_ref().map_or("global", |pam| pam.location.as_str());
        Some((
            project.current(cx).trim().to_owned(),
            (!account.is_empty()).then_some(account),
            location.to_owned(),
        ))
    }

    /// The entitlements a turned-on grant check lists; none otherwise.
    pub(super) fn entitlements(&self, cx: &App) -> Option<Vec<String>> {
        let Target::Cloud { entitlements, .. } = &self.target else {
            return None;
        };
        self.pam.then(|| {
            entitlements
                .current(cx)
                .split(',')
                .map(|id| id.trim().to_owned())
                .filter(|id| !id.is_empty())
                .collect()
        })
    }

    /// Adds `id` to the entitlements the grant check lists.
    pub(super) fn add_entitlement(&mut self, id: &str, window: &mut Window, cx: &mut App) {
        let Some(mut listed) = self.entitlements(cx) else {
            return;
        };
        listed.push(id.to_owned());
        if let Target::Cloud { entitlements, .. } = &mut self.target {
            entitlements.set(&listed.join(", "), window, cx);
        }
    }

    /// Turns the grant check on with `entitlements`, for the preview.
    #[cfg(debug_assertions)]
    pub(super) fn preview_grant_check(&mut self, ids: &str, window: &mut Window, cx: &mut App) {
        self.pam = true;
        self.access_open = true;
        if let Target::Cloud { entitlements, .. } = &mut self.target {
            entitlements.set(ids, window, cx);
        }
    }

    /// Empty the CA certificate of a server whose encryption mode does not use it.
    fn remove_ca(&mut self, window: &mut Window, cx: &mut App) {
        if let Target::Server { ca, .. } = &mut self.target {
            ca.fill("", window, cx);
        }
    }

    /// The project and account fields a Cloud SQL instance list follows.
    pub(super) fn cloud_lookup_inputs(&self) -> Option<[Entity<InputState>; 2]> {
        match &self.target {
            Target::Cloud {
                project, account, ..
            } => Some([project.input.clone(), account.input.clone()]),
            _ => None,
        }
    }

    /// The project and the account, none for the active one, whose instances are listed.
    pub(super) fn cloud_lookup(&self, cx: &App) -> Option<(String, Option<String>)> {
        let Target::Cloud {
            project, account, ..
        } = &self.target
        else {
            return None;
        };
        let project = project.value(cx).ok()?.trim().to_owned();
        let account = account.value(cx).ok()?.trim().to_owned();
        Some((project, (!account.is_empty()).then_some(account)))
    }

    /// The region and instance the form names now, and its route: a host, the public IP, or none chosen yet.
    pub(super) fn cloud_place(
        &self,
        cx: &App,
    ) -> Option<(String, String, Option<Option<String>>)> {
        let Target::Cloud {
            region, instance, ..
        } = &self.target
        else {
            return None;
        };
        let route = self.route.read(cx).selected_value().cloned();
        Some((region.value(cx).ok()?, instance.value(cx).ok()?, route))
    }

    /// Move the form to an instance picked from the list. Its name follows the instance while it is empty or still the name
    /// of the instance it was at, the database starts again from `postgres`, and the route is the instance's public IP when
    /// it has one, else the project's one jump host, or none yet when there are several or none.
    pub(super) fn pick_instance(
        &mut self,
        picked: &InstanceSummary,
        jump_hosts: &[String],
        window: &mut Window,
        cx: &mut App,
    ) {
        let Target::Cloud {
            region, instance, ..
        } = &mut self.target
        else {
            return;
        };
        let name = self.name.input.read(cx).value();
        let follows = self.name.hidden.is_none()
            && (name.trim().is_empty() || name == instance.input.read(cx).value());
        region.fill(&picked.region, window, cx);
        instance.fill(&picked.name, window, cx);
        if follows {
            self.name.fill(&picked.name, window, cx);
        }
        if let Target::Cloud {
            project,
            connection,
            ..
        } = &mut self.target
        {
            let named = format!(
                "{}:{}:{}",
                project.input.read(cx).value(),
                picked.region,
                picked.name
            );
            connection.set(&named, window, cx);
        }
        self.database.fill("postgres", window, cx);
        let host = match jump_hosts {
            _ if picked.public_ip => Some(None),
            [host] => Some(Some(host.clone())),
            _ => None,
        };
        self.route.update(cx, |route, cx| match host {
            Some(host) => route.set_selected_value(&host, window, cx),
            None => route.set_selected_index(None::<IndexPath>, window, cx),
        });
    }

    /// Whether the form names where the database is: a Cloud SQL instance needs a project, a region and an instance, which saving
    /// and the rest of its form wait for. A server or a file is always somewhere.
    pub(super) fn located(&self, cx: &App) -> bool {
        match &self.target {
            Target::Cloud {
                project,
                region,
                instance,
                ..
            } => !project.is_empty(cx) && !region.is_empty(cx) && !instance.is_empty(cx),
            _ => true,
        }
    }

    /// Whether the form can be saved: it names where the database is and what it is used for.
    pub(super) fn ready(&self, cx: &App) -> bool {
        self.located(cx) && self.has_environment(cx)
    }

    /// The field a Cloud SQL instance's connection name is typed in.
    pub(super) fn connection_input(&self) -> Option<Entity<InputState>> {
        match &self.target {
            Target::Cloud { connection, .. } => Some(connection.input.clone()),
            _ => None,
        }
    }

    /// Moves the form to the connection name as typed, or to nowhere while the text is not a project, a region and an instance.
    /// The name follows the instance as it does when one is picked from the list.
    pub(super) fn type_connection(&mut self, window: &mut Window, cx: &mut App) {
        let Target::Cloud {
            project,
            region,
            instance,
            connection,
            ..
        } = &mut self.target
        else {
            return;
        };
        let text = connection.input.read(cx).value().to_string();
        let (at_project, at_region, at_instance) =
            parse_connection_name(&text).unwrap_or_default();
        let name = self.name.input.read(cx).value();
        let follows = self.name.hidden.is_none()
            && (name.trim().is_empty() || name == instance.input.read(cx).value());
        project.set(&at_project, window, cx);
        region.set(&at_region, window, cx);
        instance.set(&at_instance, window, cx);
        if follows {
            self.name.fill(&at_instance, window, cx);
        }
    }

    /// Puts the connection name of the instance the form is at in its field, or nothing: never a name typed before that place was
    /// taken back.
    pub(super) fn show_connection(&mut self, window: &mut Window, cx: &mut App) {
        let located = self.located(cx);
        let Target::Cloud {
            project,
            region,
            instance,
            connection,
            ..
        } = &mut self.target
        else {
            return;
        };
        let named = if located {
            format!(
                "{}:{}:{}",
                project.input.read(cx).value(),
                region.input.read(cx).value(),
                instance.input.read(cx).value()
            )
        } else {
            String::new()
        };
        connection.set(&named, window, cx);
    }

    /// Offer the instance to other apps on a local port, on `port` when the field is empty, or stop offering it.
    fn share(&mut self, on: bool, port: u16, window: &mut Window, cx: &mut App) {
        self.sharing = on;
        if let Target::Cloud { port: field, .. } = &mut self.target
            && on
            && field.is_empty(cx)
        {
            field.fill(&port.to_string(), window, cx);
        }
    }

    /// The route the form shows: 0 directly or over the public IP, 1 through a host, chosen or not yet.
    fn route_choice(&self, cx: &App) -> usize {
        match self.route.read(cx).selected_value() {
            Some(None) => 0,
            _ => 1,
        }
    }

    fn set_route(&mut self, through: bool, window: &mut Window, cx: &mut App) {
        let current = self.route.read(cx).selected_value().cloned();
        self.route.update(cx, |route, cx| match (through, current) {
            (false, _) => route.set_selected_value(&None, window, cx),
            // A host already chosen stays chosen.
            (true, Some(Some(_))) => {}
            (true, _) => route.set_selected_index(None::<IndexPath>, window, cx),
        });
    }

    /// The hosts a route can go through, with the one chosen marked, and what the choice is.
    fn host_picker(&self, busy: bool, cx: &mut Context<DatabaseEditor>) -> Div {
        let theme = cx.theme();
        let (muted, warning, border, background, chosen_ground, hover) = (
            theme.muted_foreground,
            theme.warning,
            theme.border,
            theme.background,
            ui::selected(cx),
            ui::mix(theme.muted, gpui::transparent_black(), 0.4),
        );
        let chosen = self.route.read(cx).selected_value().cloned().flatten();
        let alias = chosen
            .as_ref()
            .and_then(|id| self.hosts.iter().find(|(host, _)| host == id))
            .map(|(_, alias)| shown_alias(alias));
        let status = match (&chosen, &alias) {
            (Some(_), None) => div().text_color(warning).child("Host unavailable"),
            (Some(_), Some(alias)) => div().text_color(muted).child(format!("Selected host: {alias}")),
            (None, _) => div().text_color(muted).child(NO_HOST),
        };
        let mut list = div()
            .flex()
            .flex_col()
            .p(rems(0.25))
            .border_1()
            .border_color(border)
            .rounded(rems(0.5))
            .bg(background)
            .text_size(rems(0.875))
            .child(
                div()
                    .px(rems(0.5))
                    .py(rems(0.375))
                    .text_size(rems(0.75))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(muted)
                    .child("Library hosts"),
            );
        if self.hosts.is_empty() {
            list = list.child(
                div()
                    .px(rems(0.5))
                    .py(rems(1.))
                    .text_center()
                    .text_color(muted)
                    .child("No hosts available."),
            );
        }
        for (index, (id, name)) in self.hosts.iter().enumerate() {
            let on = chosen.as_deref() == Some(id.as_str());
            let pick = id.clone();
            list = list.child(
                div()
                    .id(ElementId::NamedInteger("route-host".into(), index as u64))
                    .px(rems(0.5))
                    .py(rems(0.375))
                    .rounded(rems(0.375))
                    .flex()
                    .items_center()
                    .gap(rems(0.5))
                    .when(on, |row| row.bg(chosen_ground))
                    .when(!busy, |row| {
                        row.cursor_pointer()
                            .when(!on, |row| row.hover(move |row| row.bg(hover)))
                            .on_click(cx.listener(move |editor, _, window, cx| {
                                if let Some(form) = &mut editor.form {
                                    form.route.update(cx, |route, cx| {
                                        route.set_selected_value(&Some(pick.clone()), window, cx)
                                    });
                                }
                                cx.notify();
                            }))
                    })
                    .child(div().flex_1().min_w_0().truncate().font_weight(FontWeight::MEDIUM).child(shown_alias(name)))
                    .when(on, |row| row.child(ui::icon("check").size(rems(0.875)))),
            );
        }
        div()
            .flex()
            .flex_col()
            .gap(rems(0.5))
            .child(div().text_size(rems(0.75)).child(status))
            .child(list)
    }

    /// The route of a server or an instance: directly or over the public IP, or through a host of the library.
    fn route_group(&self, busy: bool, cx: &mut Context<DatabaseEditor>) -> Div {
        let cloud = self.draft.is_cloud_sql();
        let choice = self.route_choice(cx);
        let mut group = div()
            .flex()
            .flex_col()
            .gap(rems(0.5))
            .child(group_label("Route"))
            .child(segmented(
                "database-route",
                &[if cloud { "Public IP" } else { "Direct" }, "Through a host"],
                Some(choice),
                busy,
                |editor, index, window, cx| {
                    if let Some(form) = &mut editor.form {
                        form.set_route(index == 1, window, cx);
                    }
                },
                cx,
            ));
        if choice == 1 {
            if !cloud {
                group = group.child(ui::hint(
                    "Lunport forwards a local port through this host while you use the database. Other programs on this computer can reach that port, so the database's own sign-in is what protects it.",
                    cx,
                ));
            }
            group = group.child(self.host_picker(busy, cx));
        }
        group
    }

    /// Chooses `environment`, as the interface preview does before it saves a form that is not filled in.
    #[cfg(debug_assertions)]
    pub(super) fn choose_environment(
        &self,
        environment: DatabaseEnvironment,
        window: &mut Window,
        cx: &mut App,
    ) {
        self.environment.update(cx, |choices, cx| {
            choices.set_selected_value(&environment, window, cx)
        });
    }

    /// Types `project` into the Cloud SQL project field, as the interface preview does before it lists the instances.
    #[cfg(debug_assertions)]
    pub(super) fn fill_project(&mut self, project: &str, window: &mut Window, cx: &mut App) {
        if let Target::Cloud { project: field, .. } = &mut self.target {
            field.fill(project, window, cx);
        }
    }

    fn environment_group(&self, busy: bool, cx: &mut Context<DatabaseEditor>) -> Div {
        let chosen = self
            .environment
            .read(cx)
            .selected_value()
            .and_then(|value| ENVIRONMENTS.iter().position(|(_, of)| of == value));
        div()
            .flex()
            .flex_col()
            .gap(rems(0.5))
            .child(group_label("Environment"))
            .child(segmented(
                "database-environment",
                &ENVIRONMENTS.map(|(label, _)| label),
                chosen,
                busy,
                |editor, index, window, cx| {
                    if let Some(form) = &mut editor.form {
                        form.environment.update(cx, |environment, cx| {
                            environment.set_selected_value(&ENVIRONMENTS[index].1, window, cx)
                        });
                    }
                },
                cx,
            ))
            .when(chosen.is_none(), |group| {
                group.child(ui::hint("Choose Dev, Staging or Prod.", cx))
            })
            .when(self.draft.is_cloud_sql(), |group| {
                group.child(ui::hint(
                    "Prod is marked in red, and connections through the local port open read-only.",
                    cx,
                ))
            })
    }

    /// A heading that opens a part of the form, over a line on what it holds.
    fn part(title: &'static str, note: Option<&'static str>, cx: &App) -> Div {
        div()
            .pt(rems(1.))
            .border_t_1()
            .border_color(cx.theme().border)
            .child(group_label(title))
            .children(note.map(|note| ui::hint(note, cx)))
    }

    /// A box of the form under its own heading; `open` says whether its fields show, and the heading opens and closes it.
    fn collapsible(
        id: &'static str,
        title: &'static str,
        open: bool,
        toggle: impl Fn(&mut Form) + 'static,
        content: Div,
        cx: &mut Context<DatabaseEditor>,
    ) -> Div {
        div()
            .flex()
            .flex_col()
            .p(rems(0.75))
            .border_1()
            .border_color(cx.theme().border)
            .rounded(rems(0.5))
            .child(
                div()
                    .id(id)
                    .flex()
                    .items_center()
                    .gap(rems(0.375))
                    .cursor_pointer()
                    .on_click(cx.listener(move |editor, _, _, cx| {
                        if let Some(form) = &mut editor.form {
                            toggle(form);
                        }
                        cx.notify();
                    }))
                    .child(
                        ui::icon(if open { "chevron-down" } else { "chevron-right" })
                            .size(rems(0.875)),
                    )
                    .child(group_label(title)),
            )
            .when(open, |part| part.child(content.mt(rems(0.75))))
    }

    pub(super) fn render(
        &self,
        busy: bool,
        used_port: u16,
        extras: Extras,
        cx: &mut Context<DatabaseEditor>,
    ) -> Div {
        let form = div().flex().flex_col().gap(rems(1.)).min_w_0();
        match &self.target {
            Target::Server {
                host,
                port,
                user,
                tls,
                ca,
                options,
            } => {
                let mode = tls.read(cx).selected_value().copied().unwrap_or(TlsMode::Prefer);
                let verifies = matches!(mode, TlsMode::VerifyCa | TlsMode::VerifyFull);
                let mut advanced = div()
                    .flex()
                    .flex_col()
                    .gap(rems(0.75))
                    .child(
                        ui::field(
                            "Encryption",
                            ui::field_size(Select::new(tls).disabled(busy)),
                        )
                        .child(ui::hint(tls_description(mode), cx)),
                    );
                if verifies || !ca.is_empty(cx) {
                    let ca_note = self.note(Field::Ca, cx);
                    let ca_field = ui::field(
                        ca.label,
                        Input::new(&ca.input)
                            .disabled(busy)
                            .font_family(ui::mono(cx))
                            .text_size(rems(0.75)),
                    );
                    let ca_field = if verifies {
                        let unwrong = ca_note.is_none();
                        ca_field.children(ca_note).when(unwrong, |field| {
                            field.child(ui::hint(
                                "Leave it empty to check the certificate against the system's trusted certificates.",
                                cx,
                            ))
                        })
                    } else {
                        ca_field
                            .children(ca_note)
                            .child(ui::hint(
                                "This mode does not check the server's certificate, so the CA is not used.",
                                cx,
                            ))
                            .child(div().child(
                                ui::small_button("database-remove-ca", None, "Remove certificate")
                                    .outline()
                                    .disabled(busy)
                                    .on_click(cx.listener(|editor, _, window, cx| {
                                        if let Some(form) = &mut editor.form {
                                            form.remove_ca(window, cx);
                                        }
                                        cx.notify();
                                    })),
                            ))
                    };
                    advanced = advanced.child(ca_field);
                }
                if let Some(options) = options {
                    advanced = advanced.child(
                        options
                            .field(busy, true, cx)
                            .child(ui::hint("Sent to the server when Lunport signs in.", cx)),
                    );
                }
                form.children(extras.url)
                    .child(
                        self.name
                            .field(busy, false, cx)
                            .children(self.note(Field::Name, cx)),
                    )
                    .child(
                        div()
                            .flex()
                            .items_start()
                            .gap(rems(1.))
                            .child(
                                host.field(busy, true, cx)
                                    .flex_1()
                                    .children(self.note(Field::Host, cx)),
                            )
                            .child(
                                port.field(busy, true, cx)
                                    .w(rems(7.))
                                    .flex_none()
                                    .children(self.note(Field::Port, cx)),
                            ),
                    )
                    .child(
                        ui::field_row()
                            .items_start()
                            .child(
                                self.database
                                    .field(busy, false, cx)
                                    .children(self.note(Field::Database, cx)),
                            )
                            .child(
                                user.field(busy, false, cx)
                                    .children(self.note(Field::User, cx)),
                            ),
                    )
                    .children(extras.password)
                    .child(self.environment_group(busy, cx))
                    .child(self.route_group(busy, cx))
                    .child(Self::collapsible(
                        "database-advanced",
                        "Advanced",
                        self.advanced,
                        |form| form.advanced = !form.advanced,
                        advanced,
                        cx,
                    ))
            }
            Target::File(path) => form
                .child(self.name.field(busy, false, cx))
                .child(path.field(busy, true, cx))
                .child(self.environment_group(busy, cx)),
            Target::Cloud {
                project,
                account,
                port,
                entitlements,
                connection,
                ..
            } => {
                let mut form = form
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(rems(0.5))
                            .child(group_label("Instance"))
                            .children(extras.mode),
                    )
                    .child(account.field(busy, false, cx).child(ui::hint(
                        "Accounts come from gcloud on this computer; each computer signs in on its own.",
                        cx,
                    )));
                if extras.listing {
                    form = form
                        .child(project.field(busy, false, cx))
                        .children(extras.instances);
                } else {
                    let typed = connection.input.read(cx).value();
                    let unreadable =
                        !typed.trim().is_empty() && parse_connection_name(&typed).is_none();
                    let note = if unreadable {
                        ui::hint("Enter the project, region and instance, separated by colons.", cx)
                            .text_color(cx.theme().danger)
                    } else {
                        ui::hint("As the Google Cloud console shows it: project:region:instance.", cx)
                    };
                    form = form.child(connection.field(busy, true, cx).child(note));
                }
                if !self.located(cx) {
                    return form;
                }
                let mut sharing = div().flex().flex_col().gap(rems(0.75)).child(switch_row(
                    "database-sharing",
                    self.sharing,
                    busy,
                    "Let other apps connect",
                    "Other apps on this computer, such as psql, connect to 127.0.0.1 with a password Lunport makes and keeps in the keychain.",
                    move |editor, on, window, cx| {
                        if let Some(form) = &mut editor.form {
                            form.share(on, used_port, window, cx);
                        }
                    },
                    cx,
                ));
                if self.sharing {
                    sharing = sharing.child(ui::field(
                        port.label,
                        div().w(rems(8.)).child(port.control(busy, true, cx)),
                    ));
                }
                let mut access = div().flex().flex_col().gap(rems(0.75)).child(switch_row(
                    "database-pam",
                    self.pam,
                    busy,
                    "Requires a PAM grant",
                    "When no grant is active, connecting asks for one first.",
                    |editor, on, _, cx| {
                        if let Some(form) = &mut editor.form {
                            form.pam = on;
                        }
                        editor.suggest_entitlements(std::time::Duration::ZERO, cx);
                    },
                    cx,
                ));
                if self.pam {
                    access = access.child(entitlements.field(busy, true, cx).children(extras.suggestions));
                }
                form.child(Self::part(
                    "Connection",
                    Some("Name this connection and choose how Lunport reaches it."),
                    cx,
                ))
                .child(self.route_group(busy, cx))
                .child(
                    ui::field_row()
                        .child(self.name.field(busy, false, cx))
                        .child(self.database.field(busy, false, cx)),
                )
                .child(self.environment_group(busy, cx))
                .child(Self::part("Local access", None, cx))
                .child(
                    sharing
                        .p(rems(0.75))
                        .border_1()
                        .border_color(cx.theme().border)
                        .rounded(rems(0.5)),
                )
                .child(Self::collapsible(
                    "database-access",
                    "Advanced access",
                    self.access_open,
                    |form| form.access_open = !form.access_open,
                    access,
                    cx,
                ))
            }
        }
    }
}

/// The project, region and instance of a typed connection name, each without the spaces around it, or none when the text is not
/// exactly three parts with something in each. Their values are judged when the database is saved.
pub(super) fn parse_connection_name(text: &str) -> Option<(String, String, String)> {
    let parts: Vec<&str> = text.split(':').map(str::trim).collect();
    match parts.as_slice() {
        [project, region, instance] if parts.iter().all(|part| !part.is_empty()) => {
            Some(((*project).into(), (*region).into(), (*instance).into()))
        }
        _ => None,
    }
}

/// A host's alias as the form shows it: one that holds a connection string is not shown.
fn shown_alias(alias: &str) -> String {
    if sensitive_field(alias) {
        "Hidden host name".into()
    } else {
        super::shown(alias)
    }
}

#[path = "smoke.rs"]
pub(super) mod smoke;

#[cfg(test)]
mod tests {
    use super::{Field, field_problem, parse_connection_name, port_of};

    #[test]
    fn a_server_field_says_what_is_wrong_in_the_web_interfaces_words() {
        assert_eq!(port_of(" 5432 "), Some(5432));
        for port in ["", "0", "65536", "-1", "54x", "+5432"] {
            assert_eq!(port_of(port), None, "{port}");
        }
        assert_eq!(
            field_problem(Field::Port, "0"),
            Some("Enter the server's port, from 1 to 65535.")
        );
        assert_eq!(
            field_problem(Field::Host, "db example.com"),
            Some("Enter the server's host name or address.")
        );
        assert_eq!(field_problem(Field::Host, " db.example.com "), None);
        assert_eq!(
            field_problem(Field::Name, " "),
            Some("Enter a database name (up to 128 characters).")
        );
        assert_eq!(
            field_problem(Field::Database, &"d".repeat(64)),
            Some("Enter the database to open, such as postgres.")
        );
        assert_eq!(
            field_problem(Field::User, ""),
            Some("Enter the database user (up to 128 characters).")
        );
        assert_eq!(field_problem(Field::Ca, ""), None);
        assert_eq!(
            field_problem(Field::Ca, "not a certificate"),
            Some("Paste the CA certificate as PEM (8 KiB at most).")
        );
        assert_eq!(
            field_problem(
                Field::Ca,
                "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
            ),
            None
        );
    }

    #[test]
    fn a_connection_name_is_three_trimmed_parts_with_something_in_each() {
        let place = |project: &str, region: &str, instance: &str| {
            Some((project.to_owned(), region.to_owned(), instance.to_owned()))
        };
        assert_eq!(
            parse_connection_name("acme-prod-123456:asia-east1:orders-pg"),
            place("acme-prod-123456", "asia-east1", "orders-pg")
        );
        assert_eq!(
            parse_connection_name(" acme-dev-654321 : asia-east1 : orders "),
            place("acme-dev-654321", "asia-east1", "orders")
        );
        for unreadable in [
            "",
            "acme-dev-654321",
            "acme-dev-654321:asia-east1",
            "acme-dev-654321::orders",
            "example.com:acme-dev-654321:asia-east1:orders",
        ] {
            assert_eq!(parse_connection_name(unreadable), None, "{unreadable}");
        }
    }
}
