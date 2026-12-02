use gpui::{AnyElement, App, Entity, FocusHandle, Focusable, Window, div, prelude::*};
use gpui_component::{
    IndexPath,
    input::{Input, InputState},
    select::Select,
};
use lunport_service::desktop_core::database_editor::*;

use super::super::choices::{Choices, choices};

struct Text {
    label: &'static str,
    input: Entity<InputState>,
    hidden: Option<String>,
}

impl Text {
    fn new(
        label: &'static str,
        value: &str,
        multiline: bool,
        window: &mut Window,
        cx: &mut App,
    ) -> Self {
        let hidden = sensitive_field(value);
        let input = cx.new(|cx| {
            let mut field = InputState::new(window, cx);
            if multiline {
                field = field.multi_line(true).rows(3);
            }
            if hidden {
                field.placeholder("Hidden saved value · leave blank to keep")
            } else {
                field.default_value(value.to_owned())
            }
        });
        Self {
            label,
            input,
            hidden: hidden.then(|| value.to_owned()),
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

    fn field(&self, busy: bool) -> gpui::Div {
        labeled(self.label, Input::new(&self.input).disabled(busy))
    }

    /// Replace the field with a value read for the person, including a hidden saved one.
    fn fill(&mut self, value: &str, window: &mut Window, cx: &mut App) {
        self.hidden = None;
        self.input.update(cx, |input, cx| {
            input.set_placeholder("", window, cx);
            input.set_value(value.to_owned(), window, cx);
        });
    }
}

pub(super) fn labeled(label: &'static str, input: impl IntoElement) -> gpui::Div {
    div()
        .flex()
        .flex_col()
        .gap_1()
        .child(div().text_sm().child(label))
        .child(input)
}

pub(super) const TYPES: [(&str, DatabaseKind); 4] = [
    ("PostgreSQL", DatabaseKind::Postgres),
    ("Cloud SQL for PostgreSQL", DatabaseKind::CloudSql),
    ("MySQL", DatabaseKind::Mysql),
    ("SQLite", DatabaseKind::Sqlite),
];
const ENVIRONMENTS: [(&str, DatabaseEnvironment); 3] = [
    ("Development", DatabaseEnvironment::Dev),
    ("Staging", DatabaseEnvironment::Staging),
    ("Production", DatabaseEnvironment::Prod),
];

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
        account: Text,
        port: Text,
        entitlements: Text,
        location: Text,
        minutes: Text,
    },
    File(Text),
}

pub(super) struct Form {
    pub(super) draft: SavedDatabase,
    name: Text,
    environment: Choices<DatabaseEnvironment>,
    route: Choices<Option<String>>,
    database: Text,
    target: Target,
}

/// Editor-owned controls shown among the form's own fields.
#[derive(Default)]
pub(super) struct Extras {
    /// Above the name of a PostgreSQL server.
    pub(super) url: Option<AnyElement>,
    /// Below the project and account of a Cloud SQL instance.
    pub(super) instances: Option<AnyElement>,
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
                [
                    ("Disable", TlsMode::Disable),
                    ("Prefer TLS", TlsMode::Prefer),
                    ("Require TLS", TlsMode::Require),
                    ("Verify CA", TlsMode::VerifyCa),
                    ("Verify CA and hostname", TlsMode::VerifyFull),
                ],
                Some(&server.tls),
                window,
                cx,
            )
        });
        let ca = draft.server.as_ref().map(|server| {
            Text::new(
                "CA certificates (PEM)",
                server.ca_pem.as_deref().unwrap_or_default(),
                true,
                window,
                cx,
            )
        });
        let mut field = |label, value: &str| Text::new(label, value, false, window, cx);
        let name = field("Name", &draft.name);
        let database = field("Database to open", &draft.default_database);
        let target = if let (Some(server), Some(tls), Some(ca)) = (&draft.server, tls, ca) {
            Target::Server {
                host: field("Server hostname", &server.host),
                port: field("Server port", &server.port.to_string()),
                user: field("Database user", &server.user),
                tls,
                ca,
                options: (draft.kind() == DatabaseKind::Postgres).then(|| {
                    field(
                        "PostgreSQL startup options",
                        server.options.as_deref().unwrap_or_default(),
                    )
                }),
            }
        } else if let Some(file) = &draft.file {
            Target::File(field("Absolute file path", &file.path))
        } else {
            let pam = draft.pam.as_ref();
            Target::Cloud {
                project: field("Google Cloud project", &draft.project),
                region: field("Region", &draft.region),
                instance: field("Cloud SQL instance", &draft.instance),
                account: field(
                    "Google account (optional)",
                    draft.account.as_deref().unwrap_or_default(),
                ),
                port: field(
                    "Local port (optional)",
                    &draft.local_port.map(|p| p.to_string()).unwrap_or_default(),
                ),
                entitlements: field(
                    "PAM entitlement IDs (comma-separated)",
                    &pam.map(|p| p.entitlements.join(", ")).unwrap_or_default(),
                ),
                location: field(
                    "PAM location",
                    pam.map_or("global", |p| p.location.as_str()),
                ),
                minutes: field(
                    "Grant duration (minutes)",
                    &pam.map_or(30, |p| p.duration_secs / 60).to_string(),
                ),
            }
        };
        Self {
            draft,
            name,
            environment,
            database,
            target,
            route,
        }
    }

    pub(super) fn read(&self, cx: &App) -> Result<SavedDatabase, String> {
        self.read_as(cx, false)
    }

    /// The draft a connection test takes: one with no environment chosen yet is tested as Development.
    pub(super) fn read_for_test(&self, cx: &App) -> Result<SavedDatabase, String> {
        self.read_as(cx, true)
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
            .ok_or("Choose a route.")?;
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
                server.port = port
                    .value(cx)?
                    .parse()
                    .map_err(|_| "Enter a server port between 1 and 65535.")?;
                server.user = user.value(cx)?;
                server.tls = *tls.read(cx).selected_value().ok_or("Choose a TLS mode.")?;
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
                location,
                minutes,
            } => {
                draft.project = project.value(cx)?;
                draft.region = region.value(cx)?;
                draft.instance = instance.value(cx)?;
                draft.account = optional(account.value(cx)?);
                draft.local_port = optional(port.value(cx)?)
                    .map(|v| v.parse::<u16>())
                    .transpose()
                    .map_err(|_| "Enter a local port between 1024 and 65535.")?;
                let ids = entitlements.value(cx)?;
                if ids.trim().is_empty() {
                    draft.pam = None;
                } else {
                    let minutes = minutes
                        .value(cx)?
                        .parse::<u32>()
                        .ok()
                        .filter(|m| (1..=480).contains(m))
                        .ok_or("Enter a grant duration from 1 to 480 minutes.")?;
                    draft.pam = Some(PamCheck {
                        entitlements: ids.split(',').map(|id| id.trim().to_owned()).collect(),
                        location: location.value(cx)?,
                        duration_secs: minutes * 60,
                        justification: None,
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

    pub(super) fn render(&self, busy: bool, extras: Extras) -> gpui::Div {
        let title = TYPES
            .iter()
            .find(|(_, kind)| *kind == self.draft.kind())
            .unwrap()
            .0;
        let mut form = div()
            .flex()
            .flex_col()
            .gap_3()
            .child(div().text_lg().child(title))
            .children(extras.url)
            .child(self.name.field(busy))
            .child(labeled(
                "Environment",
                Select::new(&self.environment)
                    .placeholder("Choose environment")
                    .disabled(busy),
            ));
        form = match &self.target {
            Target::Server {
                host,
                port,
                user,
                tls,
                ca,
                options,
            } => form
                .child(host.field(busy))
                .child(port.field(busy))
                .child(user.field(busy))
                .child(self.database.field(busy))
                .child(labeled("TLS mode", Select::new(tls).disabled(busy)))
                .child(ca.field(busy))
                .when_some(options.as_ref(), |form, options| {
                    form.child(options.field(busy))
                }),
            Target::File(path) => form.child(path.field(busy)),
            Target::Cloud {
                project,
                region,
                instance,
                account,
                port,
                entitlements,
                location,
                minutes,
            } => form
                .child(project.field(busy))
                .child(account.field(busy))
                .children(extras.instances)
                .child(region.field(busy))
                .child(instance.field(busy))
                .child(self.database.field(busy))
                .child(port.field(busy))
                .child(entitlements.field(busy))
                .child(location.field(busy))
                .child(minutes.field(busy)),
        };
        form.when(!matches!(self.target, Target::File(_)), |form| {
            form.child(labeled(
                "Connection route",
                Select::new(&self.route).disabled(busy),
            ))
        })
    }
}

#[path = "smoke.rs"]
pub(super) mod smoke;
