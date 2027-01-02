//! Saved databases in the library: the Cloud SQL for PostgreSQL instances, PostgreSQL and MySQL servers and SQLite files a person
//! connects to. One `Meta` record each, `database:<id>`, in the envelope tunnel rules use.
//!
//! They are stored the way search scopes and grant memory are (`pam_records`). In a library that uses central sync
//! (`transports::central_library`) a database is the library's: an account row, written dirty until the capture publishes it in the
//! Catalog (`databases`), rebuilt from the Catalog by both projections. Otherwise (no account, or the older chain-mode account) it stays on
//! this device in `local.databases`, and a library that uses central sync reads its own rows only; a publish step moves the databases a
//! device kept alone into the library once it uses central sync (`publish_local`), as it moves routes. Either way the records need
//! `STATE_VERSION`, which an older Lunport refuses to open, `ROUTE_STATE_VERSION` once one is reached through a host of the library
//! (`via_host`), which a Lunport that knows only `STATE_VERSION` cannot read, and `SOURCE_STATE_VERSION` once one is a server or a file
//! rather than a Cloud SQL instance (`SavedDatabase::kind`). Amazon RDS targets require `RDS_STATE_VERSION`,
//! and an instance reached with a named Google Cloud profile `records_v3::GOOGLE_PROFILE_STATE_VERSION`.
//!
//! A justification is never stored on a database record: every write leaves it out (`payload_of`), and a Catalog that carries one is
//! refused, as one with such a route is. The justification of a grant request goes to the entitlement's grant memory (`pam_records`),
//! which syncs in a library that uses central sync.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::central::payload::Catalog;
use super::record::{record_key, LocalRecord, Record, RecordKind};
use super::record_repository::{self as repo, RepositoryError};
use super::records_v3::{self, SyncStateV3};
use super::transports::{self, PamCheck};
use crate::gcp::pam::is_resource_id;
use crate::gcp::GoogleIdentity;

pub const PREFIX: &str = "database:";
/// The local state version of saved databases, local or the library's.
pub const STATE_VERSION: u32 = records_v3::DATABASE_STATE_VERSION;
/// The local state version once a saved database, local or the library's, is reached through a host (`SavedDatabase::route_host`).
pub const ROUTE_STATE_VERSION: u32 = records_v3::DATABASE_ROUTE_STATE_VERSION;
/// The local state version once a saved database, local or the library's, is a server or a file rather than a Cloud SQL instance.
pub const SOURCE_STATE_VERSION: u32 = records_v3::DATABASE_SOURCE_STATE_VERSION;
/// RDS adds a regional trust store, optional IAM authentication and optional Session Manager forwarding.
pub const RDS_STATE_VERSION: u32 = records_v3::AWS_RDS_STATE_VERSION;
/// The largest CA certificate bundle a server carries, in bytes.
pub const MAX_CA_PEM_BYTES: usize = 8 * 1024;
/// The most saved databases one library holds, as many as it holds tunnels and routes.
pub const MAX_DATABASES: usize = 256;

/// The database engine. A Cloud SQL instance runs PostgreSQL.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(export, export_to = "../../src/bindings/"))]
pub enum DatabaseEngine {
    Postgres,
    Mysql,
    Sqlite,
}

/// How a connection to a server uses TLS, from none at all to a certificate checked against the host name. Each mode is stricter than
/// the one before it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(export, export_to = "../../src/bindings/"))]
pub enum TlsMode {
    Disable,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

/// AWS settings shared by devices. Each device chooses its own profile for IAM or Session Manager.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(export, export_to = "../../src/bindings/"))]
pub struct RdsTarget {
    pub account_id: String,
    pub region: String,
    pub iam: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, ts(optional))]
    pub ssm_instance: Option<String>,
}

impl RdsTarget {
    pub fn needs_profile(&self) -> bool {
        self.iam || self.ssm_instance.is_some()
    }

    pub(crate) fn validate(&self, host: &str, via_host: Option<&str>) -> Result<(), String> {
        crate::aws::validate_rds_endpoint(&self.region, host)?;
        match &self.ssm_instance {
            Some(_) if via_host.is_some() => Err("Choose either a saved host or an EC2 instance for Session Manager.".into()),
            Some(instance) => crate::aws::validate_target(&self.account_id, &self.region, instance),
            None => crate::aws::validate_account(&self.account_id),
        }
    }
}

/// A PostgreSQL or MySQL server a database is on.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(export, export_to = "../../src/bindings/"))]
pub struct ServerTarget {
    /// The server's host name or address.
    pub host: String,
    pub port: u16,
    /// The database user to sign in as.
    pub user: String,
    pub tls: TlsMode,
    /// The CA certificates, as PEM. RDS uses its regional CA, other servers default to the system's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, ts(optional))]
    pub ca_pem: Option<String>,
    /// PostgreSQL connection options sent at startup, such as `-c search_path=app`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, ts(optional))]
    pub options: Option<String>,
    /// Amazon RDS for PostgreSQL, including Aurora PostgreSQL. The endpoint and port stay in `host` and `port`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, ts(optional))]
    pub rds: Option<RdsTarget>,
}

/// A SQLite file a database is.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(export, export_to = "../../src/bindings/"))]
pub struct FileTarget {
    /// The file's absolute path.
    pub path: String,
}

/// What a saved database is, as its fields say (`SavedDatabase::kind`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(export, export_to = "../../src/bindings/"))]
pub enum DatabaseKind {
    CloudSql,
    Postgres,
    Mysql,
    Sqlite,
}

/// What a database is used for, which decides how carefully Lunport treats a connection to it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(export, export_to = "../../src/bindings/"))]
pub enum DatabaseEnvironment {
    Dev,
    Staging,
    Prod,
}

/// How an instance is reached.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(export, export_to = "../../src/bindings/"))]
pub enum DatabaseNetwork {
    /// Without a saved route host. An RDS target may still use Session Manager.
    Public,
    /// Over the instance's private IP address, through a host saved in the library (`via_host`).
    Private,
}

/// A database a person connects to: a Cloud SQL instance (where it lives, which account signs in and whether a Privileged Access Manager
/// grant is needed first), a PostgreSQL or MySQL server (`server`) or a SQLite file (`file`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(export, export_to = "../../src/bindings/"))]
pub struct SavedDatabase {
    pub id: String,
    pub name: String,
    pub engine: DatabaseEngine,
    /// The Google Cloud project that holds the instance; empty for a server or a file.
    pub project: String,
    /// The region of the instance, such as `asia-east1`; empty for a server or a file.
    pub region: String,
    /// The Cloud SQL instance name; empty for a server or a file.
    pub instance: String,
    pub environment: DatabaseEnvironment,
    pub network: DatabaseNetwork,
    /// The id of the library host a `Private` instance is reached through; `None`, and left out of the record, for a `Public` one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, ts(optional))]
    pub via_host: Option<String>,
    /// The Google Cloud profile whose gcloud directory holds the credentials, by name; `None`, and left out of the record, for gcloud's
    /// own directory. Each device chooses the directory a name stands for (`gcp::profiles`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, ts(optional))]
    pub profile: Option<String>,
    /// The Google account whose gcloud credentials are used; `None` for the profile's active account.
    #[serde(default)]
    pub account: Option<String>,
    /// The database to open, such as `postgres`; may be empty for a MySQL server, and is empty for a SQLite file.
    pub default_database: String,
    /// Require an in-flight Privileged Access Manager grant before connecting.
    #[serde(default)]
    pub pam: Option<PamCheck>,
    /// The port on 127.0.0.1 where this device offers the database to local clients; `None` offers none.
    #[serde(default)]
    pub local_port: Option<u16>,
    /// The PostgreSQL or MySQL server the database is on; `None`, and left out of the record, for any other database.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, ts(optional))]
    pub server: Option<ServerTarget>,
    /// The SQLite file the database is; `None`, and left out of the record, for any other database.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(test, ts(optional))]
    pub file: Option<FileTarget>,
}

impl SavedDatabase {
    /// What the database is: a SQLite file when it has a `file`, a MySQL or PostgreSQL server when it has a `server` (MySQL for the
    /// `Mysql` engine), else a Cloud SQL instance. `validate` refuses a record whose engine, server and file disagree.
    pub fn kind(&self) -> DatabaseKind {
        match (&self.file, &self.server) {
            (Some(_), _) => DatabaseKind::Sqlite,
            (None, Some(_)) if self.engine == DatabaseEngine::Mysql => DatabaseKind::Mysql,
            (None, Some(_)) => DatabaseKind::Postgres,
            (None, None) => DatabaseKind::CloudSql,
        }
    }

    pub fn is_cloud_sql(&self) -> bool {
        self.kind() == DatabaseKind::CloudSql
    }

    /// Who the instance's Google calls are made as.
    pub fn google(&self) -> GoogleIdentity {
        GoogleIdentity { profile: self.profile.clone(), account: self.account.clone() }
    }

    pub fn rds(&self) -> Option<&RdsTarget> {
        self.server.as_ref()?.rds.as_ref()
    }

    /// One sentence about the first field that is not acceptable, else `Ok`.
    pub fn validate(&self) -> Result<(), String> {
        if !records_v3::is_host_id(&self.id) {
            return Err("Invalid database identity.".into());
        }
        if self.name.trim().is_empty() || self.name.chars().count() > 128 || self.name.chars().any(char::is_control) {
            return Err("Enter a database name (up to 128 characters).".into());
        }
        match self.kind() {
            DatabaseKind::CloudSql => self.validate_cloud_sql(),
            DatabaseKind::Postgres | DatabaseKind::Mysql => self.validate_server(),
            DatabaseKind::Sqlite => self.validate_file(),
        }
    }

    fn validate_cloud_sql(&self) -> Result<(), String> {
        if self.engine != DatabaseEngine::Postgres {
            return Err("A Cloud SQL instance runs PostgreSQL.".into());
        }
        if !transports::is_project(&self.project) {
            return Err("Enter a Google Cloud project id.".into());
        }
        if !is_resource_id(&self.region) {
            return Err("Enter the instance's region, such as asia-east1.".into());
        }
        if !is_instance_name(&self.instance) {
            return Err("Enter the Cloud SQL instance name.".into());
        }
        if !self.routed() {
            return Err("Invalid database route.".into());
        }
        if let Some(profile) = &self.profile {
            crate::gcp::profiles::validate_name(profile)?;
        }
        if self.account.as_deref().is_some_and(|account| !transports::is_email(account)) {
            return Err("Enter the Google account as an email address.".into());
        }
        if self.default_database.trim().is_empty() || self.default_database.chars().count() > 63 || self.default_database.chars().any(char::is_control) {
            return Err("Enter the database to open, such as postgres.".into());
        }
        if let Some(pam) = &self.pam {
            transports::validate_pam(pam)?;
        }
        self.validate_local_port()
    }

    fn validate_local_port(&self) -> Result<(), String> {
        if self.local_port.is_some_and(|port| !(1024..=u16::MAX).contains(&port)) {
            return Err("Choose a local port from 1024 to 65535.".into());
        }
        Ok(())
    }

    /// A PostgreSQL or MySQL server: the engine `kind` names, none of Cloud SQL's fields, the route as for Cloud SQL, and the server.
    fn validate_server(&self) -> Result<(), String> {
        let mysql = self.kind() == DatabaseKind::Mysql;
        if self.engine == DatabaseEngine::Sqlite {
            return Err("A SQLite database is a file, not a server.".into());
        }
        self.validate_no_cloud_sql_fields(if mysql { "MySQL connection" } else { "PostgreSQL connection" })?;
        if !self.routed() {
            return Err("Invalid database route.".into());
        }
        let server = self.server.as_ref().expect("a server kind has a server");
        if !is_host_name(&server.host) {
            return Err("Enter the server's host name or address.".into());
        }
        if server.port == 0 {
            return Err("Enter the server's port, from 1 to 65535.".into());
        }
        if server.user.is_empty() || server.user.chars().count() > 128 || server.user.chars().any(char::is_control) {
            return Err("Enter the database user (up to 128 characters).".into());
        }
        if let Some(rds) = &server.rds {
            if self.engine != DatabaseEngine::Postgres {
                return Err("Choose PostgreSQL for Amazon RDS.".into());
            }
            if server.tls != TlsMode::VerifyFull || server.ca_pem.is_some() || server.options.is_some() {
                return Err("Amazon RDS requires full TLS verification with the regional CA and no connection options.".into());
            }
            rds.validate(&server.host, self.via_host.as_deref())?;
            self.validate_local_port()?;
        }
        if server.ca_pem.as_deref().is_some_and(|pem| !is_ca_pem(pem)) {
            return Err("Paste the CA certificate as PEM (8 KiB at most).".into());
        }
        if let Some(options) = &server.options {
            if mysql {
                return Err("A MySQL connection takes no connection options.".into());
            }
            if options.trim().is_empty() || options.chars().count() > 1024 || options.chars().any(char::is_control) {
                return Err("Enter the connection options (up to 1024 characters).".into());
            }
        }
        let database = &self.default_database;
        if mysql {
            if database.chars().count() > 64 || database.chars().any(char::is_control) {
                return Err("Enter the database to open (up to 64 characters), or leave it empty.".into());
            }
        } else if database.trim().is_empty() || database.chars().count() > 63 || database.chars().any(char::is_control) {
            return Err("Enter the database to open, such as postgres.".into());
        }
        Ok(())
    }

    /// A SQLite file: the `Sqlite` engine, no server, none of Cloud SQL's fields, opened on this device and by its absolute path.
    fn validate_file(&self) -> Result<(), String> {
        if self.engine != DatabaseEngine::Sqlite {
            return Err("Choose SQLite for a database file.".into());
        }
        if self.server.is_some() {
            return Err("Choose a server or a file, not both.".into());
        }
        self.validate_no_cloud_sql_fields("SQLite file")?;
        if self.network != DatabaseNetwork::Public || self.via_host.is_some() {
            return Err("A SQLite file is opened on this device, not through a host.".into());
        }
        if !self.default_database.is_empty() {
            return Err("A SQLite file has no database to open by name.".into());
        }
        let path = &self.file.as_ref().expect("a file kind has a file").path;
        if !is_absolute_path(path) || path.chars().count() > 4096 || path.chars().any(char::is_control) {
            return Err("Enter the file's absolute path.".into());
        }
        Ok(())
    }

    /// A server or a file names no Google Cloud project, region, instance or account. Only RDS can offer a local port here.
    fn validate_no_cloud_sql_fields(&self, what: &str) -> Result<(), String> {
        let refusal = if !self.project.is_empty() {
            "has no Google Cloud project"
        } else if !self.region.is_empty() {
            "has no Cloud SQL region"
        } else if !self.instance.is_empty() {
            "has no Cloud SQL instance"
        } else if self.profile.is_some() {
            "has no Google Cloud profile"
        } else if self.account.is_some() {
            "has no Google account"
        } else if self.pam.is_some() {
            "needs no Privileged Access Manager grant"
        } else if self.local_port.is_some() && self.rds().is_none() {
            "has no local port"
        } else {
            return Ok(());
        };
        Err(format!("A {what} {refusal}."))
    }

    /// A private route must name a library host. Session Manager forwarding is checked separately on the RDS target.
    fn routed(&self) -> bool {
        match self.network {
            DatabaseNetwork::Public => self.via_host.is_none(),
            DatabaseNetwork::Private => self.via_host.as_deref().is_some_and(records_v3::is_host_id),
        }
    }

    /// What Cloud SQL calls the instance: `project:region:instance`.
    pub fn connection_name(&self) -> String {
        format!("{}:{}:{}", self.project, self.region, self.instance)
    }

    pub fn is_prod(&self) -> bool {
        self.environment == DatabaseEnvironment::Prod
    }

    /// The library host a connection goes through. Direct connections and RDS Session Manager routes have none.
    pub fn route_host(&self) -> Option<&str> {
        match self.network {
            DatabaseNetwork::Public => None,
            DatabaseNetwork::Private => self.via_host.as_deref(),
        }
    }
}

/// The newest state format required by any saved database.
pub fn version_for<'a>(databases: impl IntoIterator<Item = &'a SavedDatabase>) -> u32 {
    databases.into_iter().map(|database| {
        if database.profile.is_some() {
            records_v3::GOOGLE_PROFILE_STATE_VERSION
        } else if database.rds().is_some() {
            RDS_STATE_VERSION
        } else if !database.is_cloud_sql() {
            SOURCE_STATE_VERSION
        } else if database.route_host().is_some() {
            ROUTE_STATE_VERSION
        } else {
            STATE_VERSION
        }
    }).max().unwrap_or(STATE_VERSION)
}

/// A server's host name or address: 1–253 characters, no whitespace, control character or comma (no list of hosts), and not a socket
/// directory (a leading `/`).
pub(crate) fn is_host_name(text: &str) -> bool {
    (1..=253).contains(&text.chars().count())
        && !text.starts_with('/')
        && !text.chars().any(|c| c.is_whitespace() || c.is_control() || c == ',')
}

/// CA certificates as PEM: at most `MAX_CA_PEM_BYTES`, one or more `CERTIFICATE` blocks of base64, and nothing else but ASCII
/// whitespace.
pub(crate) fn is_ca_pem(text: &str) -> bool {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    if text.len() > MAX_CA_PEM_BYTES {
        return false;
    }
    let mut rest = text.trim_ascii_start();
    let mut blocks = 0;
    while !rest.is_empty() {
        let Some((body, after)) = rest.strip_prefix(BEGIN).and_then(|block| block.split_once(END)) else {
            return false;
        };
        let body = body.trim_ascii();
        if body.is_empty() || !body.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=') || c.is_ascii_whitespace()) {
            return false;
        }
        blocks += 1;
        rest = after.trim_ascii_start();
    }
    blocks > 0
}

/// An absolute path on any platform a library syncs to, since every device checks the record: `/…`, a drive (`C:\…` or `C:/…`), or a
/// network share (`\\server\…`).
fn is_absolute_path(text: &str) -> bool {
    let bytes = text.as_bytes();
    text.starts_with('/')
        || text.starts_with(r"\\")
        || (bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && matches!(bytes[2], b'\\' | b'/'))
}

/// A Cloud SQL instance name: 1–98 characters, lowercase letters, digits and dashes, starting with a letter, not ending with a dash.
fn is_instance_name(text: &str) -> bool {
    (1..=98).contains(&text.len())
        && text.starts_with(|c: char| c.is_ascii_lowercase())
        && !text.ends_with('-')
        && text.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
}

/// The record payload: `{ "schema": 1, "database": … }`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Payload {
    pub schema: u32,
    pub database: SavedDatabase,
}

pub fn is_id(id: &str) -> bool {
    id.strip_prefix(PREFIX).is_some_and(records_v3::is_host_id)
}

pub fn wire_id(id: &str) -> String {
    format!("{PREFIX}{id}")
}

/// The database a live record holds, when the record is one of ours, names the database its id names and passes validation.
pub fn decode(record: &Record) -> Option<SavedDatabase> {
    if record.deleted || record.kind != RecordKind::Meta || !is_id(&record.id) {
        return None;
    }
    let payload: Payload = serde_json::from_value(record.payload.clone()).ok()?;
    (payload.schema == 1 && wire_id(&payload.database.id) == record.id && payload.database.validate().is_ok()).then_some(payload.database)
}

/// Whether a stored record is well-formed: a tombstone with no payload, or a live record that decodes.
pub fn valid(record: &Record) -> bool {
    record.kind == RecordKind::Meta
        && is_id(&record.id)
        && record.version > 0
        && super::slot_rules::is_slot_id(&record.device_id)
        && if record.deleted { record.payload.is_null() } else { decode(record).is_some() }
}

/// A database as the library holds it: without the justification of a grant request, as a route is held (`transports::without_justification`).
fn without_justification(mut database: SavedDatabase) -> SavedDatabase {
    if let Some(pam) = &mut database.pam {
        pam.justification = None;
    }
    database
}

/// The record payload of a database, in the library's form (`without_justification`).
fn payload_of(database: &SavedDatabase) -> serde_json::Value {
    serde_json::to_value(Payload { schema: 1, database: without_justification(database.clone()) }).expect("a database serializes")
}

/// A saved database as the library lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stored {
    pub database: SavedDatabase,
    /// Whether it is the library's, so it syncs wherever the library does, rather than this device's own.
    pub synced: bool,
    /// Whether the library's writes are blocked, so it cannot be changed now.
    pub blocked: bool,
}

/// The account's rows of saved databases, tombstones included, whether or not the library uses central sync now.
fn library_rows(state: &SyncStateV3) -> impl Iterator<Item = &LocalRecord> {
    state.account.iter().flat_map(|account| account.records.values()).filter(|row| row.record.kind == RecordKind::Meta && is_id(&row.record.id))
}

/// The account's row of the database `id`, a tombstone included.
fn library_row<'a>(state: &'a SyncStateV3, id: &str) -> Option<&'a LocalRecord> {
    let wire = wire_id(id);
    library_rows(state).find(|row| row.record.id == wire)
}

/// The live saved database `id` as the library's account rows hold it; `None` for one that is this device's own, deleted or unknown.
/// A library that does not use central sync now holds none: its databases are kept on this device.
pub(crate) fn library_database(state: &SyncStateV3, id: &str) -> Option<SavedDatabase> {
    if !transports::central_library(state) {
        return None;
    }
    decode(&library_row(state, id)?.record)
}

/// Whether the library's account rows hold a tombstone for the database `id`.
pub(crate) fn deleted_in_library(state: &SyncStateV3, id: &str) -> bool {
    library_row(state, id).is_some_and(|row| row.record.deleted)
}

/// The rows saved databases live in now: the account's in a library that uses central sync, else this device's own.
fn rows(state: &SyncStateV3) -> Vec<&LocalRecord> {
    if transports::central_library(state) {
        library_rows(state).collect()
    } else {
        state.local.databases.values().collect()
    }
}

/// Every live saved database, in id order.
pub fn view(state: &SyncStateV3) -> Vec<Stored> {
    let synced = transports::central_library(state);
    let blocked = synced && records_v3::account_writes_blocked(state);
    rows(state).into_iter().filter_map(|row| Some(Stored { database: decode(&row.record)?, synced, blocked })).collect()
}

/// Whether the state holds any saved database, tombstones included, anywhere: they need `STATE_VERSION` at least (`state_version`).
pub fn has_data(state: &SyncStateV3) -> bool {
    !state.local.databases.is_empty() || has_library_rows(state)
}

/// Whether the account holds library rows of saved databases (tombstones included).
pub fn has_library_rows(state: &SyncStateV3) -> bool {
    library_rows(state).next().is_some()
}

/// The local state version the databases of `rows` need (`version_for`). A tombstone holds none, so it needs `STATE_VERSION`.
fn version_of<'a>(rows: impl IntoIterator<Item = &'a LocalRecord>) -> u32 {
    let databases: Vec<SavedDatabase> = rows.into_iter().filter_map(|row| decode(&row.record)).collect();
    version_for(&databases)
}

/// The local state version every saved database the state holds needs, this device's own and the library's rows alike.
pub fn state_version(state: &SyncStateV3) -> u32 {
    version_of(state.local.databases.values().chain(library_rows(state)))
}

/// The local state version the library's rows of saved databases need.
pub fn library_version(state: &SyncStateV3) -> u32 {
    version_of(library_rows(state))
}

const IN_ACCOUNT: &str = "a library that uses central sync keeps its rows in the account";

/// A row of the record `wire`: a live payload, or a tombstone (`None`), numbered after `previous`.
fn row_of(state: &SyncStateV3, wire: &str, payload: Option<serde_json::Value>, now: u64, previous: Option<&LocalRecord>, dirty: bool) -> Result<LocalRecord, RepositoryError> {
    let earlier: Vec<&Record> = previous.map(|row| &row.record).into_iter().collect();
    let deleted = payload.is_none();
    let mut record = repo::ordered_record(state, wire, payload.unwrap_or(serde_json::Value::Null), deleted, now, &earlier)?;
    record.kind = RecordKind::Meta;
    Ok(LocalRecord { record, seq: previous.map_or(0, |row| row.seq), dirty })
}

/// Writes the record `wire` (a live payload, or a tombstone for `None`): the account's dirty row in a library that uses central sync,
/// else this device's own (where a removal simply forgets it). The version is raised to `STATE_VERSION`, and to what the databases
/// need once written (`state_version`).
fn write(state: &SyncStateV3, wire: &str, payload: Option<serde_json::Value>, now: u64) -> Result<SyncStateV3, RepositoryError> {
    let key = record_key(RecordKind::Meta, wire);
    let central = transports::central_library(state);
    let mut next = state.clone();
    next.version = next.version.max(STATE_VERSION);
    if !central && payload.is_none() {
        next.local.databases.remove(&key);
        return Ok(next);
    }
    let previous = if central { state.account.as_ref().expect(IN_ACCOUNT).records.get(&key) } else { state.local.databases.get(&key) };
    let row = row_of(state, wire, payload, now, previous, central)?;
    if central {
        // The copy this device kept before the library held the database goes: the row supersedes it.
        next.local.databases.remove(&key);
        next.account.as_mut().expect(IN_ACCOUNT).records.insert(key, row);
    } else {
        next.local.databases.insert(key, row);
    }
    next.version = next.version.max(state_version(&next));
    Ok(next)
}

/// Saves (`Some`) or removes (`None`) the database `id`, provided `expected` is what `view` reads now: the compare-and-set the editor
/// relies on. A new database is refused past `MAX_DATABASES`. In a library that uses central sync the database is the library's: a
/// library whose writes are blocked refuses it (`RepositoryError::ReadOnlyAccount`), the account's row is written (a removal is a dirty
/// tombstone) and a save must leave the Catalog room (`RepositoryError::NoRoom`). Otherwise the database is kept on this device. The
/// version is raised as needed (`version_for`). Removing a database that is not there changes nothing. A justification
/// the saved database carries is not stored (`without_justification`).
pub fn set(state: &SyncStateV3, id: &str, expected: Option<&SavedDatabase>, database: Option<SavedDatabase>, now: u64) -> Result<SyncStateV3, RepositoryError> {
    let wire = wire_id(id);
    if !is_id(&wire) {
        return Err(repo::invalid("database", id, "Invalid database identity."));
    }
    let central = transports::central_library(state);
    if central && records_v3::account_writes_blocked(state) {
        return Err(RepositoryError::ReadOnlyAccount);
    }
    let current = view(state);
    let stored = current.iter().find(|row| row.database.id == id).map(|row| &row.database);
    if stored != expected {
        return Err(repo::invalid("database", id, "This database changed on another device. Refresh and try again."));
    }
    let payload = match &database {
        Some(database) => {
            database.validate().map_err(|reason| repo::invalid("database", id, &reason))?;
            if database.id != id {
                return Err(repo::invalid("database", id, "The database identity changed."));
            }
            if expected.is_none() && current.len() >= MAX_DATABASES {
                return Err(repo::invalid("database", id, &format!("The maximum of {MAX_DATABASES} saved databases has been reached.")));
            }
            Some(payload_of(database))
        }
        None if stored.is_none() => return Ok(state.clone()),
        None => None,
    };
    let next = write(state, &wire, payload, now)?;
    if database.is_some() {
        transports::ensure_room(state, &next, "database", id)?;
    }
    Ok(next)
}

/// The publish step, as for routes and search scopes: in a library that uses central sync whose writes are not blocked, the databases
/// this device kept alone become the library's rows (dirty, so the next capture publishes them), unless the library has a row of the
/// same id, a removed one's included: the library's wins, and this device's copy goes. A database moves only while the library has room
/// for it (at most `MAX_DATABASES`, and a Catalog that fits in one sync record); one that does not stays on this device. `None` when
/// nothing moves. When the step runs is its caller's to decide (`projection_capture::move_local_routes`).
pub(crate) fn publish_local(state: &SyncStateV3, now: u64) -> Result<Option<SyncStateV3>, String> {
    if !transports::central_library(state) || records_v3::account_writes_blocked(state) || state.local.databases.is_empty() {
        return Ok(None);
    }
    let account = state.account.as_ref().expect(IN_ACCOUNT);
    let mut next = state.clone();
    for (key, row) in &state.local.databases {
        let Some(database) = decode(&row.record).filter(|_| !account.records.contains_key(key)) else {
            next.local.databases.remove(key);
            continue;
        };
        if view(&next).len() >= MAX_DATABASES {
            continue;
        }
        let moved = write(&next, &row.record.id, Some(payload_of(&database)), now).map_err(transports::refusal)?;
        match transports::ensure_room(&next, &moved, "database", &database.id) {
            Ok(()) => next = moved,
            Err(RepositoryError::NoRoom) => {}
            Err(other) => return Err(transports::refusal(other)),
        }
    }
    Ok((next != *state).then_some(next))
}

/// The databases leaving keeps of `before`, by record id: this device's own and the library's rows, the library's row winning, and none
/// the library removed.
fn kept_on_leave(before: &SyncStateV3) -> BTreeMap<String, SavedDatabase> {
    let mut kept = BTreeMap::new();
    for row in before.local.databases.values().chain(library_rows(before)) {
        if row.record.deleted {
            kept.remove(&row.record.id);
        } else if let Some(database) = decode(&row.record).filter(|_| valid(&row.record)) {
            kept.insert(row.record.id.clone(), database);
        }
    }
    kept
}

/// The hosts that the databases leaving keeps are reached through (`route_host`), this device's own and the library's rows alike: an
/// adoption or a replacement follows them to the ids it gives them (`adoption::merge::route_host_ids`), as it follows the hosts that
/// routes and grant memory name.
pub(crate) fn route_hosts(state: &SyncStateV3) -> BTreeSet<String> {
    kept_on_leave(state).into_values().filter_map(|database| database.route_host().map(str::to_owned)).collect()
}

/// Leaving a library for another keeps every database of the library and this device's own as this device's own records, all of them
/// (a removed one does not come back). A first publication, an adoption and a replacement keep them the same way (`initial_projection`),
/// for the publish step to move into the new library. A database reached through a host follows it: when an adoption or a replacement
/// gives the host a new id (`host_ids`: old → new), `via_host` takes it. One whose host the map gives no new id keeps the route it has,
/// as without a map (a first publication keeps every host's id). The version is raised only when one stays, to what they need.
pub fn preserve_on_leave(before: &SyncStateV3, next: &mut SyncStateV3, host_ids: Option<&BTreeMap<String, String>>, now: u64) -> Result<(), String> {
    let kept = kept_on_leave(before);
    next.local.databases.clear();
    for (id, mut database) in kept {
        if let Some(moved) = database.via_host.as_ref().and_then(|host| host_ids?.get(host)) {
            database.via_host = Some(moved.clone());
        }
        let row = row_of(next, &id, Some(payload_of(&database)), now, None, false).map_err(transports::refusal)?;
        next.local.databases.insert(record_key(RecordKind::Meta, &id), row);
    }
    if !next.local.databases.is_empty() {
        next.version = next.version.max(state_version(next));
    }
    Ok(())
}

/// The library's databases as the Catalog holds them, in `original`'s order and then new ones by id (`projection_local::catalog_of`):
/// the account's rows with a removed one left out and no justification. The databases saved on this device alone are not the library's:
/// like routes, they join the Catalog only once the publish step has made them its rows (`publish_local`), so that a capture never
/// holds the Catalog against a basis older than the library's. `None` when a row is not well-formed: the Catalog cannot be built.
pub(crate) fn catalog_list(state: &SyncStateV3, original: &Catalog) -> Option<Vec<SavedDatabase>> {
    state.account.as_ref()?;
    let mut found = BTreeMap::new();
    for row in library_rows(state) {
        if !valid(&row.record) {
            return None;
        }
        if let Some(database) = decode(&row.record) {
            found.insert(database.id.clone(), without_justification(database));
        }
    }
    let mut next: Vec<SavedDatabase> = original.databases.iter().filter_map(|old| found.remove(&old.id)).collect();
    next.extend(found.into_values());
    Some(next)
}

/// The account rows of the Catalog's databases, as both projections write them: `(wire id, payload)`.
pub(crate) fn catalog_rows(catalog: &Catalog) -> Vec<(String, serde_json::Value)> {
    catalog.databases.iter().map(|database| (wire_id(&database.id), payload_of(database))).collect()
}

/// Whether the Catalog's database entries are well-formed: each valid, ids unique, and none with the justification of
/// a grant request. A justification is never stored on a database record (it goes to the entitlement's grant memory, which syncs in a
/// library that uses central sync), so a Catalog that carries one is refused when built and read.
pub(crate) fn valid_catalog(catalog: &Catalog) -> bool {
    let mut ids = BTreeSet::new();
    catalog.databases.iter().all(|database| {
        database.validate().is_ok() && database.pam.as_ref().is_none_or(|pam| pam.justification.is_none()) && ids.insert(&database.id)
    })
}

#[cfg(test)]
#[path = "databases_tests.rs"]
pub(crate) mod tests;
