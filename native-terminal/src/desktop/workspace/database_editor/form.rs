use gpui::{App, Entity, FocusHandle, Focusable, Window, div, prelude::*};
use gpui_component::{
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
        let optional = |s: String| (!s.is_empty()).then_some(s);
        let mut draft = self.draft.clone();
        draft.name = self.name.value(cx)?;
        draft.environment = *self
            .environment
            .read(cx)
            .selected_value()
            .ok_or("Choose the environment.")?;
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

    pub(super) fn render(&self, busy: bool) -> gpui::Div {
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
                .child(region.field(busy))
                .child(instance.field(busy))
                .child(account.field(busy))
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
