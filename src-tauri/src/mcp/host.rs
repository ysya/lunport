//! What the Records MCP server needs from the desktop that owns the library. The WebView app and the native workspace each provide
//! it, so both serve the same tools under the same policy, approvals and audit log.
use std::sync::Arc;

use tauri::{Emitter, Manager};

use super::{McpPendingRequest, McpRuntime};
use crate::error::AppError;
use crate::session::auth_window::{NativeOwner, TauriAuthSurface};
use crate::session::connect::CancelToken;
use crate::session::database_ports::DatabasePorts;
use crate::session::database_query::{self, SqlError, SqlMode, SqlResult};
use crate::session::database_secrets::DatabaseSecrets;
use crate::session::protocol::AiAsker;
use crate::session::tunnels::{Entry, Tunnels, Work};
use crate::state::AppState;
use crate::sync::databases::SavedDatabase;
use crate::sync::env::{Keychain, OsKeychain, SyncEnv};
use crate::sync::runtime::SyncRuntime;
use crate::sync::tunnel_rules::TunnelRule;

pub(crate) trait Host: Clone + Send + Sync + 'static {
    /// The policy, the requests waiting for the person and the audit log.
    fn runtime(&self) -> &McpRuntime;
    /// The active library's runtime state.
    fn sync(&self) -> &SyncRuntime;
    fn with_env<T>(&self, run: impl FnOnce(&SyncEnv) -> T) -> Result<T, AppError>;
    /// A request now waits for the person: bring Lunport forward and show it.
    fn announce(&self, request: &McpPendingRequest);
    /// Who answers the questions a request's connection asks, in Lunport's own windows, naming `ai`.
    fn owner(&self, ai: AiAsker, request_id: String, cancel: CancelToken) -> NativeOwner;
    fn tunnels(&self) -> &Tunnels;
    /// Starts the saved tunnel `rule` for `ai` on a worker of its own, which runs `work`, and answers its entry.
    fn launch_tunnel(&self, rule: &TunnelRule, ai: AiAsker, work: Work) -> Result<Arc<Entry>, String>;
    fn databases(&self) -> &DatabasePorts;
    fn database_secrets(&self) -> &DatabaseSecrets;
    /// Where this device keeps a database's port password and sign-in password.
    fn credentials(&self) -> &dyn Keychain;
    /// Starts `database`'s local port for `ai`, provided it is still saved as the client read it.
    fn start_database(&self, database: &SavedDatabase, ai: AiAsker) -> Result<(), String>;
    /// Runs one statement for `ai`, asking `recheck` before each step whether the request still stands.
    fn run_sql(
        &self,
        database: SavedDatabase,
        sql: String,
        mode: SqlMode,
        ai: AiAsker,
        cancel: CancelToken,
        recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<SqlResult, SqlError>;
}

impl Host for tauri::AppHandle {
    fn runtime(&self) -> &McpRuntime {
        &self.state::<AppState>().inner().mcp
    }
    fn sync(&self) -> &SyncRuntime {
        &self.state::<AppState>().inner().sync
    }
    fn with_env<T>(&self, run: impl FnOnce(&SyncEnv) -> T) -> Result<T, AppError> {
        crate::sync::engine::with_env(self, run)
    }
    fn announce(&self, request: &McpPendingRequest) {
        crate::show_main_window(self);
        let _ = self.emit("mcp://approval-requested", request);
    }
    fn owner(&self, ai: AiAsker, request_id: String, cancel: CancelToken) -> NativeOwner {
        NativeOwner {
            ai: Some(ai),
            hub: self.state::<AppState>().session.auth_questions.clone(),
            surface: Arc::new(TauriAuthSurface { app: self.clone() }),
            request_id,
            cancel,
        }
    }
    fn tunnels(&self) -> &Tunnels {
        &self.state::<AppState>().inner().session.tunnels
    }
    fn launch_tunnel(&self, rule: &TunnelRule, ai: AiAsker, work: Work) -> Result<Arc<Entry>, String> {
        crate::session::tunnels::launch(self, rule, Some(ai), work)
    }
    fn databases(&self) -> &DatabasePorts {
        &self.state::<AppState>().inner().session.databases
    }
    fn database_secrets(&self) -> &DatabaseSecrets {
        &self.state::<AppState>().inner().session.database_secrets
    }
    fn credentials(&self) -> &dyn Keychain {
        &OsKeychain
    }
    fn start_database(&self, database: &SavedDatabase, ai: AiAsker) -> Result<(), String> {
        crate::session::databases::start(self, &database.id, Some(database), Some(ai))
    }
    fn run_sql(
        &self,
        database: SavedDatabase,
        sql: String,
        mode: SqlMode,
        ai: AiAsker,
        cancel: CancelToken,
        recheck: &dyn Fn() -> Result<(), String>,
    ) -> Result<SqlResult, SqlError> {
        tauri::async_runtime::block_on(database_query::run_direct(self.clone(), database, sql, mode, ai, cancel, recheck))
    }
}
