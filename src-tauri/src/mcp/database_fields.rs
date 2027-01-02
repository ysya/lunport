//! What the database tools take and show for a database that is not a Cloud SQL instance: a PostgreSQL server named by its connection
//! URL or by its fields, the refusals that keep a password out of every request, and the rows the approval window and the listing show.
//! A client never sends a password and never reads one: Lunport asks the person for it when they connect.
use super::*;
use crate::session::database_url::{self, CaFiles};
use crate::sync::databases::{DatabaseKind, ServerTarget, TlsMode};
use serde::de::IgnoredAny;

pub(super) const NO_PASSWORDS: &str = "Passwords are never accepted from an AI client. Create the database without one; Lunport asks the person for it.";
const URL_OR_FIELDS: &str = "Give either url or the server's fields, not both.";
const CANNOT_CREATE: &str = "Lunport cannot create this kind of database yet.";
pub(super) const CANNOT_CHANGE: &str = "Lunport cannot change this kind of database yet.";
const HOST_AND_USER: &str = "Give the server's url, or its host and user.";
const DATABASE_OR_DEFAULT: &str = "Give database or default_database, not both.";
const TLS_MODES: &str = "tls is one of disable, prefer, require, verify_ca, verify_full.";
const SERVER_SETTINGS_ONLY: &str =
    "Provide the PostgreSQL connection's settings only: kind, name, environment, via_host, and either url or host, port, user, database (or default_database), tls, ca_pem and options.";
/// What the window says in place of a password, so that the person knows why there is none.
const PASSWORD_ROW: &str = "asked in Lunport when you connect";

/// The fields only a Cloud SQL instance has, as a client names them.
const CLOUD_SQL_FIELDS: [&str; 5] = ["connection_name", "google_cloud_profile", "account", "pam", "local_port"];
/// The fields only a server has in `create_database`, and the ones a `url` stands for.
const SERVER_CREATE_FIELDS: [&str; 8] = ["url", "host", "port", "user", "database", "tls", "ca_pem", "options"];
/// The fields only a server has in `update_database`, where `database` names the saved database and `default_database` is the one to open.
const SERVER_UPDATE_FIELDS: [&str; 7] = ["url", "host", "port", "user", "tls", "ca_pem", "options"];
const URL_UPDATE_FIELDS: [&str; 7] = ["host", "port", "user", "default_database", "tls", "ca_pem", "options"];

/// Refuses a request that carries a password, before anything else reads it: any key named `password`, in any case and at any depth, or
/// a `url` that holds one. Neither the URL nor the password is repeated. A URL the parser refuses is judged by its text
/// (`url_text_has_password`), so that a password never gets a sentence about another parameter.
pub(super) fn refuse_passwords(input: &Value) -> Result<(), String> {
    fn has_password_key(value: &Value) -> bool {
        match value {
            Value::Object(map) => map.iter().any(|(key, value)| key.eq_ignore_ascii_case("password") || has_password_key(value)),
            Value::Array(items) => items.iter().any(has_password_key),
            _ => false,
        }
    }
    if has_password_key(input) {
        return Err(NO_PASSWORDS.into());
    }
    if let Some(url) = input.get("url").and_then(Value::as_str) {
        let holds_password = match database_url::parse(url, CaFiles::Refuse) {
            Ok(parsed) => parsed.password.is_some(),
            Err(_) => url_text_has_password(url),
        };
        if holds_password {
            return Err(NO_PASSWORDS.into());
        }
    }
    Ok(())
}

/// Whether the text of a URL the parser refused may carry a password: a `:` in what precedes its last `@` (a userinfo, however a
/// password in it cut the authority), or a parameter whose decoded name is `password`. It errs towards yes: such a URL is refused
/// either way, and only the sentence differs.
fn url_text_has_password(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let rest = rest.split('#').next().unwrap_or("");
    if rest.rsplit_once('@').is_some_and(|(userinfo, _)| userinfo.contains(':')) {
        return true;
    }
    let decode = |name: &str| -> String {
        let bytes = name.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut at = 0;
        while at < bytes.len() {
            match (bytes[at], name.get(at + 1..at + 3).and_then(|hex| u8::from_str_radix(hex, 16).ok())) {
                (b'%', Some(byte)) => {
                    out.push(byte);
                    at += 3;
                }
                (b'+', _) => {
                    out.push(b' ');
                    at += 1;
                }
                (byte, _) => {
                    out.push(byte);
                    at += 1;
                }
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    };
    rest.split(['?', '&', ';']).skip(1).any(|pair| decode(pair.split('=').next().unwrap_or("")).trim().eq_ignore_ascii_case("password"))
}

/// A kind as the window and the refusals name it.
pub(super) fn kind_label(kind: DatabaseKind) -> &'static str {
    match kind {
        DatabaseKind::CloudSql => "Cloud SQL",
        DatabaseKind::Postgres => "PostgreSQL",
        DatabaseKind::Mysql => "MySQL",
        DatabaseKind::Sqlite => "SQLite",
    }
}

/// The kind `create_database` makes: `cloud_sql` when the request names none, or `postgres`.
pub(super) fn create_kind(input: &Value) -> Result<DatabaseKind, String> {
    match input.get("kind") {
        None => Ok(DatabaseKind::CloudSql),
        Some(Value::String(kind)) => match kind.as_str() {
            "cloud_sql" => Ok(DatabaseKind::CloudSql),
            "postgres" => Ok(DatabaseKind::Postgres),
            _ => Err(CANNOT_CREATE.into()),
        },
        Some(_) => Err(SETTINGS_ONLY.into()),
    }
}

/// Refuses the first of `fields` that the request gives, a null included, as not belonging to a `kind` database.
fn refuse_foreign(input: &Value, fields: &[&str], kind: DatabaseKind) -> Result<(), String> {
    match fields.iter().find(|field| input.get(**field).is_some()) {
        Some(field) => Err(format!("{field} does not belong to a {} database.", kind_label(kind))),
        None => Ok(()),
    }
}

/// Refuses a `url` given together with any of `fields`, which it stands for.
fn url_or_fields(input: &Value, fields: &[&str]) -> Result<(), String> {
    if input.get("url").is_some() && fields.iter().any(|field| input.get(*field).is_some()) {
        return Err(URL_OR_FIELDS.into());
    }
    Ok(())
}

/// Refuses a `tls` that is not one of the modes as the tools write them, with the sentence that lists them: a client may write a mode as
/// libpq's `sslmode` does, `verify-full`.
pub(super) fn check_tls(input: &Value) -> Result<(), String> {
    match input.get("tls") {
        Some(Value::String(tls)) if !matches!(tls.as_str(), "disable" | "prefer" | "require" | "verify_ca" | "verify_full") => Err(TLS_MODES.into()),
        _ => Ok(()),
    }
}

/// Refuses what a `create_database` request of `kind` may not carry: the other kind's fields, a url beside the fields it stands for
/// (`default_database`, which a server also takes for `database`, among them), or a mode of encryption written otherwise than the tools
/// write it.
pub(super) fn check_create(input: &Value, kind: DatabaseKind) -> Result<(), String> {
    if kind == DatabaseKind::Postgres {
        refuse_foreign(input, &CLOUD_SQL_FIELDS, kind)?;
        url_or_fields(input, &SERVER_CREATE_FIELDS[1..])?;
        url_or_fields(input, &["default_database"])?;
        check_tls(input)
    } else {
        refuse_foreign(input, &SERVER_CREATE_FIELDS, kind)
    }
}

/// Refuses what an `update_database` request may not carry for the saved database of `kind`: a change of any kind Lunport cannot change,
/// the other kind's fields, or a url beside the fields it stands for.
pub(super) fn check_update(input: &Value, kind: DatabaseKind) -> Result<(), String> {
    match kind {
        DatabaseKind::CloudSql => refuse_foreign(input, &SERVER_UPDATE_FIELDS, kind),
        DatabaseKind::Postgres => {
            refuse_foreign(input, &CLOUD_SQL_FIELDS, kind)?;
            url_or_fields(input, &URL_UPDATE_FIELDS)
        }
        DatabaseKind::Mysql | DatabaseKind::Sqlite => Err(CANNOT_CHANGE.into()),
    }
}

/// A server and the database to open on it, as a URL names them. A URL that names a CA file is refused, and one with a password too;
/// one of another engine is refused with `other_engine`, the tool's own sentence.
fn from_url(url: &str, other_engine: &str) -> Result<(ServerTarget, String), String> {
    let parsed = database_url::parse(url, CaFiles::Refuse)?;
    if parsed.password.is_some() {
        return Err(NO_PASSWORDS.into());
    }
    if parsed.engine != DatabaseEngine::Postgres {
        return Err(other_engine.into());
    }
    Ok((parsed.server, parsed.database))
}

/// What `create_database` takes for a PostgreSQL server: its url, or its host and user with the rest defaulted as the URL parser defaults
/// them (port 5432, `prefer`, the user's name as the database).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ServerCreate {
    #[serde(rename = "kind")]
    _kind: IgnoredAny,
    name: String,
    environment: DatabaseEnvironment,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    database: Option<String>,
    /// Another name for `database`, the one `update_database` uses.
    #[serde(default)]
    default_database: Option<String>,
    #[serde(default)]
    tls: Option<TlsMode>,
    #[serde(default)]
    ca_pem: Option<String>,
    #[serde(default)]
    options: Option<String>,
    #[serde(default)]
    via_host: Option<String>,
}

impl ServerCreate {
    pub(super) fn checked(input: &Value) -> Result<ServerCreate, String> {
        serde_json::from_value(input.clone()).map_err(|_| SERVER_SETTINGS_ONLY.to_string())
    }

    /// The new saved database: no Google Cloud field, no grant check and no local port, reached directly or through a host the client may
    /// use.
    pub(super) fn database(self, policy: &McpPolicy, state: &SyncStateV3) -> Result<SavedDatabase, String> {
        let name = match (self.database, self.default_database) {
            (Some(database), Some(default_database)) if database.trim() != default_database.trim() => return Err(DATABASE_OR_DEFAULT.into()),
            (database, default_database) => database.or(default_database),
        };
        let (server, default_database) = match (&self.url, self.host, self.user) {
            (Some(url), _, _) => from_url(url, CANNOT_CREATE)?,
            (None, Some(host), Some(user)) => {
                let target = ServerTarget {
                    host: host.trim().to_string(),
                    port: self.port.unwrap_or(5432),
                    user: user.trim().to_string(),
                    tls: self.tls.unwrap_or(TlsMode::Prefer),
                    ca_pem: self.ca_pem,
                    options: self.options,
                    rds: None,
                };
                let database = name.map_or_else(|| target.user.clone(), |name| name.trim().to_string());
                (target, database)
            }
            _ => return Err(HOST_AND_USER.into()),
        };
        let (network, via_host) = route_to(policy, state, self.via_host.as_deref())?;
        let database = SavedDatabase {
            id: crate::sync::record_commands::new_host_id().map_err(|e| e.to_string())?,
            name: self.name.trim().to_string(),
            engine: DatabaseEngine::Postgres,
            project: String::new(),
            region: String::new(),
            instance: String::new(),
            environment: self.environment,
            network,
            via_host,
            profile: None,
            account: None,
            default_database,
            pam: None,
            local_port: None,
            server: Some(server),
            file: None,
        };
        database.validate()?;
        Ok(database)
    }
}

/// `update`'s changes to a server's own fields: a `url` replaces what it names (the host, port, user, encryption, the database to open, and
/// the options when it gives them) and keeps the CA certificate, which a URL here never carries; each field given replaces its own, and
/// `ca_pem` or `options` given as null removes it.
pub(super) fn apply_server(changes: &UpdateInput, database: &mut SavedDatabase) -> Result<(), String> {
    let touched = changes.url.is_some()
        || changes.host.is_some()
        || changes.port.is_some()
        || changes.user.is_some()
        || changes.tls.is_some()
        || changes.ca_pem.is_some()
        || changes.options.is_some();
    if !touched {
        return Ok(());
    }
    let server = database.server.as_mut().ok_or(CANNOT_CHANGE)?;
    if let Some(url) = &changes.url {
        let (from, default_database) = from_url(url, CANNOT_CHANGE)?;
        let options = from.options.or(server.options.take());
        *server = ServerTarget { options, ca_pem: server.ca_pem.take(), ..from };
        database.default_database = default_database;
    }
    if let Some(host) = &changes.host {
        server.host = host.trim().to_string();
    }
    if let Some(port) = changes.port {
        server.port = port;
    }
    if let Some(user) = &changes.user {
        server.user = user.trim().to_string();
    }
    if let Some(tls) = changes.tls {
        server.tls = tls;
    }
    if let Some(ca_pem) = &changes.ca_pem {
        server.ca_pem = ca_pem.clone();
    }
    if let Some(options) = &changes.options {
        server.options = options.clone();
    }
    Ok(())
}

/// An encryption mode in words.
fn tls_label(tls: TlsMode) -> &'static str {
    match tls {
        TlsMode::Disable => "Off",
        TlsMode::Prefer => "Prefer",
        TlsMode::Require => "Require",
        TlsMode::VerifyCa => "Verify CA",
        TlsMode::VerifyFull => "Verify full",
    }
}

/// How a server or a file is reached, as the window names it: directly, or through the host by its alias and its id, as a Cloud SQL
/// instance's route names it (`route_row`), so that two hosts of one alias read apart.
fn route_label(state: &SyncStateV3, database: &SavedDatabase) -> String {
    match database.route_host() {
        None => "Direct".into(),
        Some(_) => route_row(state, database),
    }
}

/// A CA certificate as the window names it: whether one is given and its size, never its text.
fn ca_label(ca_pem: Option<&str>) -> String {
    ca_pem.map_or_else(|| "None".into(), |pem| format!("provided ({} bytes)", pem.len()))
}

/// A server's fields as the approval window names them. `every` keeps the CA certificate and the options when there are none, as `None`,
/// so that two versions of a server line up row by row; a new or deleted server shows only those it has. The password is never one of
/// them: a fixed row says where it is asked.
pub(super) fn server_rows(state: &SyncStateV3, database: &SavedDatabase, every: bool) -> Vec<(&'static str, String)> {
    let Some(server) = &database.server else { return other_rows(state, database) };
    let mut rows = vec![
        ("Name", database.name.clone()),
        ("Type", kind_label(database.kind()).to_string()),
        ("Server", server_address(server)),
        ("Database", database.default_database.clone()),
        ("User", server.user.clone()),
        ("Encryption", tls_label(server.tls).to_string()),
    ];
    if every || server.ca_pem.is_some() {
        rows.push(("CA certificate", ca_label(server.ca_pem.as_deref())));
    }
    if every || server.options.is_some() {
        rows.push(("Options", server.options.clone().unwrap_or_else(|| "None".into())));
    }
    rows.extend([
        ("Environment", environment_label(database.environment)),
        ("Route", route_label(state, database)),
        ("Password", PASSWORD_ROW.to_string()),
    ]);
    rows
}

/// A database of a kind Lunport does not edit, as the window names it: what it can say of any database.
pub(super) fn other_rows(state: &SyncStateV3, database: &SavedDatabase) -> Vec<(&'static str, String)> {
    vec![
        ("Name", database.name.clone()),
        ("Type", kind_label(database.kind()).to_string()),
        ("Environment", environment_label(database.environment)),
        ("Route", route_label(state, database)),
    ]
}

/// The rows of a change to a server: every field whose value differs, as `old → new`. Two different CA certificates read `changed`, so
/// that neither is shown; a change of route host is always shown, even when the rows read alike.
pub(super) fn server_changes(state: &SyncStateV3, before: &SavedDatabase, after: &SavedDatabase) -> Vec<(String, String)> {
    let ca = |database: &SavedDatabase| database.server.as_ref().and_then(|server| server.ca_pem.clone());
    let (old_ca, new_ca) = (ca(before), ca(after));
    server_rows(state, before, true)
        .into_iter()
        .zip(server_rows(state, after, true))
        .filter_map(|((label, old), (_, new))| match label {
            "CA certificate" if old_ca == new_ca => None,
            "CA certificate" if old_ca.is_some() && new_ca.is_some() => Some((label.to_string(), "changed".to_string())),
            "Route" if before.route_host() != after.route_host() => Some((label.to_string(), format!("{old} → {new}"))),
            _ if old == new => None,
            _ => Some((label.to_string(), format!("{old} → {new}"))),
        })
        .collect()
}

/// A server of the client's as `list_databases` reads it: where it is, who signs in and how it is encrypted, whether a CA certificate is
/// set but never the certificate, and never a password.
pub(super) fn server_json(usable: &Usable, view: &DatabaseView) -> Value {
    let database = &view.database;
    let Some(server) = &database.server else { return other_json(view) };
    json!({
        "id": database.id,
        "name": safe(&database.name),
        "kind": database.kind(),
        "environment": view.environment,
        "route": route_text(usable, database),
        "host": safe(&server.host),
        "port": server.port,
        "user": safe(&server.user),
        "default_database": safe(&database.default_database),
        "tls": server.tls,
        "ca_certificate": server.ca_pem.is_some(),
        "synced": view.synced,
    })
}

/// A database of a kind Lunport does not describe yet, as `list_databases` reads it: its kind and name, and nothing else of it.
pub(super) fn other_json(view: &DatabaseView) -> Value {
    let database = &view.database;
    json!({"id": database.id, "name": safe(&database.name), "kind": database.kind(), "environment": view.environment, "synced": view.synced})
}
