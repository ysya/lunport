//! The session broker: it opens SSH sessions for its clients over the local IPC endpoint (a socket on macOS and
//! Linux, a named pipe on Windows) — protocol-1 `lunport connect` and the protocol-2 MCP adapter — asks the client (or the app's
//! window, for host keys) what a login needs, and relays the terminal. Every SSH call it makes blocks, so it runs on plain threads, never
//! in async code and never on the UI thread.

use std::path::{Path, PathBuf};

/// The broker's socket in the app's data directory: `<app data>/ipc/sock`. The CLI finds it the same way, without the app.
/// Windows has the named pipe instead (`pipe_name`).
#[cfg(unix)]
pub fn socket_path(app_data: &Path) -> PathBuf {
    ipc_dir(app_data).join("sock")
}

/// The broker's named pipe on Windows: `\\.\pipe\lunport-session-<…>`, named after the user as the agent's pipe is. The CLI
/// finds it the same way, without the app.
#[cfg(windows)]
pub fn pipe_name() -> std::io::Result<String> {
    crate::ipc::pipe_windows::pipe_name_for(crate::app_profile::CURRENT.pipe_role(crate::app_profile::IpcRole::Session))
}

/// The broker's directory: its `lock`, and on macOS and Linux its `sock` (`ipc::server::take_lock` makes it owner-only).
pub fn ipc_dir(app_data: &Path) -> PathBuf {
    app_data.join("ipc")
}

/// The broker's state in the app (`AppState::session`).
#[derive(Default)]
pub struct SessionRuntime {
    pub tunnels: tunnels::Tunnels,
    /// The local ports of the saved databases this device runs.
    pub(crate) databases: database_ports::DatabasePorts,
    /// The sign-in passwords of the saved PostgreSQL and MySQL servers that are kept in memory until Lunport quits.
    pub(crate) database_secrets: std::sync::Arc<database_secrets::DatabaseSecrets>,
    pub embedded: std::sync::Arc<embedded::Terminals>,
    /// The database consoles' sessions, one for each tab.
    pub(crate) consoles: std::sync::Arc<database_console::Consoles>,
    /// The connection tests the database editor runs, by the id the page gave each.
    pub(crate) connection_tests: std::sync::Arc<database_test::ConnectionTests>,
    pub deployments: deploy::Deployments,
    pub files: files::Transfers,
    pub auth_questions: std::sync::Arc<auth_window::AuthHub>,
    /// The host key questions waiting for the window.
    pub host_keys: std::sync::Arc<hostkey_window::HostKeyHub>,
    /// The broker, once `app::start` built it.
    pub broker: std::sync::Mutex<Option<std::sync::Arc<broker::Broker>>>,
    pub status: std::sync::Mutex<app::BrokerStatus>,
}

pub mod app;
pub mod gcloud;
pub mod pam;
pub mod transports;
pub mod tunnels;
pub mod databases;
pub(crate) mod database_access;
pub(crate) mod database_path;
pub(crate) mod database_ports;
pub(crate) mod database_reach;
pub(crate) mod database_library_logins;
pub(crate) mod database_secrets;
pub(crate) mod database_test;
pub(crate) mod database_upstream;
pub(crate) mod database_query;
pub(crate) mod database_url;
pub(crate) mod database_console;
pub(crate) mod database_console_schema;
pub(crate) mod legacy_postgres_profiles;
pub(crate) mod pgwire;
pub(crate) mod postgres_tls;
pub(crate) mod rds;
mod rds_auth;
pub(crate) mod postgres_upstream;
#[cfg(test)]
pub(crate) mod pg_fake;
#[cfg(test)]
mod postgres_live_tests;
pub mod embedded;
pub mod auth;
pub(crate) mod credential_approval;
pub mod auth_window;
pub mod broker;
pub mod connect;
pub mod connect_window;
pub mod grants;
pub mod verify;
pub mod directory;
pub mod deploy;
pub mod files;
pub mod format_directory;
pub mod record_directory;
pub mod record_material;
pub(crate) mod record_pin;
pub(crate) mod deadline;
pub(crate) mod os_identity;
pub mod hostkey_window;
pub mod protocol;
pub mod relay;
mod link_health;
pub(crate) mod tmux;
#[cfg(test)]
pub mod testing;
