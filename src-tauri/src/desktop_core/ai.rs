//! AI clients served by the native owner: the Records MCP tools under the profile's saved policy. Every approval and every question
//! on the way is shown in the desktop's own windows, and the client never answers for the person.
use super::{
    human_cli::{Clients, Event},
    terminal::Interaction,
    DesktopCore,
};
use crate::error::AppError;
use crate::gcp::cloudsql::RestSqlAdmin;
use crate::mcp::{self, host::Host, McpRuntime};
use crate::session::{
    auth::Owner,
    auth_window::{NativeOwner, SignInOwner},
    broker::McpHandler,
    connect::CancelToken,
    database_path::{open_on, HostLink},
    database_ports::{DatabasePorts, Upstream},
    database_query::{self, SqlError, SqlMode, SqlResult},
    database_secrets::DatabaseSecrets,
    database_upstream::{remember_grant, CloudSqlUpstream},
    postgres_upstream::{by_kind, PostgresUpstream},
    protocol::AiAsker,
    tunnels::{Entry, Tunnels, Work},
};
use crate::ssh::Session;
use crate::sync::{
    databases::SavedDatabase,
    env::{Keychain, SyncEnv},
    runtime::SyncRuntime,
    tunnel_rules::TunnelRule,
};
use std::sync::{Arc, Weak};

pub use crate::mcp::{
    AccessRow, AccessRows, ApprovalMode, GroupAccessRow, McpAuditEntry, McpClientInfo,
    McpHostProposal, McpPendingRequest, McpStatus,
};
pub use crate::session::protocol::{AiAsker as Asker, Unreviewed};
pub use crate::sync::records_v3::HostScope;

/// One client connection's view of the owner. Its questions go to that connection's window.
#[derive(Clone)]
pub(super) struct AiHost {
    core: Arc<DesktopCore>,
    runtime: Arc<McpRuntime>,
    interaction: Interaction,
    clients: Arc<Clients>,
    notify: Arc<dyn Fn(Event) + Send + Sync>,
}

impl AiHost {
    pub(super) fn new(
        core: &Arc<DesktopCore>,
        interaction: &Interaction,
        clients: &Arc<Clients>,
        notify: &Arc<dyn Fn(Event) + Send + Sync>,
    ) -> Result<Self, String> {
        Ok(Self {
            core: core.clone(),
            runtime: core.ai_runtime()?.clone(),
            interaction: interaction.clone(),
            clients: clients.clone(),
            notify: notify.clone(),
        })
    }

    pub(super) fn handler(self) -> McpHandler {
        Arc::new(move |connector, method, params, context, cancel| {
            let result = mcp::records::dispatch(&self, connector, method, params, context, cancel);
            // Whatever waited for the person is answered, expired or withdrawn by now.
            (self.notify)(Event::Requests);
            // Access the person gave with their answer is saved after the host, so the library is told once both are.
            if method == "create_host" && result.is_ok() {
                (self.notify)(Event::HostSaved);
            }
            result
        })
    }

    /// The questions of what this request starts and leaves running, in a window of their own until `ended` runs.
    fn outliving(&self, kind: &str) -> ((super::terminal::Approvals, Interaction), Box<dyn FnOnce() + Send>) {
        let (id, asker) = self.clients.background(kind, &self.notify);
        let (clients, notify) = (self.clients.clone(), self.notify.clone());
        (asker, Box::new(move || clients.forget(id, &notify)))
    }
}

/// The owner's way to its hosts for a database an AI client reaches: each session opens as connecting to that host does, and a
/// server key on the way names the client.
struct AiLink {
    core: Weak<DesktopCore>,
    interaction: Interaction,
}

impl HostLink for AiLink {
    fn open(
        &self,
        host_id: &str,
        owner: &dyn Owner,
        cancel: &CancelToken,
        ai: Option<&AiAsker>,
    ) -> Result<Box<dyn Session>, String> {
        let core = self.core.upgrade().ok_or("The library closed.")?;
        let broker = core.human_broker(&self.interaction, None);
        open_on(&broker.connector(), host_id, owner, cancel, ai)
    }
}

/// The upstream `database` is reached through for an AI client, with every question asked in `interaction`'s window.
fn upstream(
    core: &Arc<DesktopCore>,
    interaction: &Interaction,
    database: &SavedDatabase,
) -> Result<Arc<dyn Upstream>, String> {
    let sql = core.sql();
    let link: Arc<dyn HostLink> = Arc::new(AiLink {
        core: Arc::downgrade(core),
        interaction: interaction.clone(),
    });
    let (cloud_link, cloud_owner, server_owner) = (link.clone(), interaction.clone(), interaction.clone());
    let remember = Arc::downgrade(core);
    by_kind(
        database,
        || {
            let services = core.terminal_services();
            Arc::new(CloudSqlUpstream::new(
                services.gcp.clone(),
                Arc::new(RestSqlAdmin::new(services.gcp.tokens())),
                services.grants.clone(),
                Arc::new(move |cancel, ai| {
                    let mut owner = cloud_owner.owner(cancel.clone());
                    owner.ai = ai.cloned();
                    Box::new(owner)
                }),
                sql.library.clone(),
                Arc::new(move |name, justification, seconds| {
                    if let Some(core) = remember.upgrade() {
                        let _ = core.with_env(|env| remember_grant(env, name, justification, seconds));
                    }
                }),
                cloud_link,
            ))
        },
        || {
            Arc::new(PostgresUpstream::new(
                link,
                sql.library.clone(),
                sql.secrets.clone(),
                sql.logins.clone(),
                Arc::new(move |cancel, ai, database| {
                    let mut owner = server_owner.owner(cancel.clone());
                    owner.ai = ai.cloned();
                    match database {
                        Some(database) => Box::new(SignInOwner { owner, database }),
                        None => Box::new(owner),
                    }
                }),
            ))
        },
    )
}

impl Host for AiHost {
    fn runtime(&self) -> &McpRuntime {
        &self.runtime
    }
    fn sync(&self) -> &SyncRuntime {
        &self.core.runtime
    }
    fn with_env<T>(&self, run: impl FnOnce(&SyncEnv) -> T) -> Result<T, AppError> {
        Ok(run(&self.core.env(self.core.credentials.as_ref())))
    }
    fn announce(&self, _: &McpPendingRequest) {
        (self.notify)(Event::Requests);
    }
    fn owner(&self, ai: AiAsker, request_id: String, cancel: CancelToken) -> NativeOwner {
        let mut owner = self.interaction.owner(cancel);
        owner.ai = Some(ai);
        owner.request_id = request_id;
        owner
    }
    fn tunnels(&self) -> &Tunnels {
        &self.core.tunnels.live
    }
    fn launch_tunnel(&self, rule: &TunnelRule, ai: AiAsker, work: Work) -> Result<Arc<Entry>, String> {
        let (asker, ended) = self.outliving("ai-tunnel");
        self.core.start_tunnel_for_ai(rule, ai, work, asker, ended)
    }
    fn databases(&self) -> &DatabasePorts {
        &self.core.sql().ports
    }
    fn database_secrets(&self) -> &DatabaseSecrets {
        &self.core.sql().secrets
    }
    fn credentials(&self) -> &dyn Keychain {
        self.core.credentials.as_ref()
    }
    fn start_database(&self, database: &SavedDatabase, ai: AiAsker) -> Result<(), String> {
        let ((_, interaction), ended) = self.outliving("ai-database");
        let reached = match upstream(&self.core, &interaction, database) {
            Ok(reached) => reached,
            Err(error) => {
                ended();
                return Err(error);
            }
        };
        self.core.start_database_port_for_ai(database, ai, reached, ended)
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
        if cancel.is_cancelled() {
            return Err(SqlError::Rejected("Request canceled.".into()));
        }
        let reached = upstream(&self.core, &self.interaction, &database).map_err(SqlError::Failed)?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| SqlError::Failed(error.to_string()))?;
        runtime.block_on(database_query::run_with_upstream(
            reached, database, sql, mode, ai, cancel, recheck,
        ))
    }
}

impl DesktopCore {
    /// Keeps this owner's AI policy in memory only, for the window smoke's library, which is never saved.
    #[doc(hidden)]
    pub fn keep_ai_access_unsaved(&self) {
        let _ = self.ai.set(Arc::new(McpRuntime::unsaved()));
    }

    /// The profile's AI access as its page shows it: the policy, the grants that apply to the active library and whether the endpoint
    /// serves clients.
    pub fn ai_status(&self) -> Result<McpStatus, String> {
        let serving = self.serving.load(std::sync::atomic::Ordering::Acquire);
        Ok(self.ai_runtime()?.status_in(&self.runtime, serving))
    }

    /// Every host, Group and database of the library with the AI access it has.
    pub fn ai_access_rows(&self) -> Result<AccessRows, String> {
        self.ai_runtime()?
            .access_rows(&self.runtime)
            .map_err(|e| e.to_string())
    }

    /// The AI requests that wait for the person, oldest first.
    pub fn ai_requests(&self) -> Vec<McpPendingRequest> {
        self.ai_runtime()
            .map(|runtime| runtime.waiting())
            .unwrap_or_default()
    }

    pub fn answer_ai_request(&self, request_id: &str, allow: bool) -> Result<(), String> {
        self.ai_runtime()?
            .resolve(request_id, allow)
            .map_err(|e| e.to_string())
    }

    /// Approves a request to save a new host and lets AI clients use that host. Refused, with the request still waiting, when
    /// the request does not offer it.
    pub fn answer_ai_request_allowing_host(&self, request_id: &str) -> Result<(), String> {
        self.ai_runtime()?
            .resolve_with_access(request_id)
            .map_err(|e| e.to_string())
    }

    pub fn set_ai_enabled(&self, enabled: bool) -> Result<(), String> {
        self.ai_runtime()?
            .set_enabled(enabled)
            .map_err(|e| e.to_string())
    }

    /// Auto-log is refused until the person acknowledged its risk.
    pub fn set_ai_approval_mode(&self, mode: ApprovalMode, risk_acknowledged: bool) -> Result<(), String> {
        self.ai_runtime()?
            .set_approval_mode(mode, risk_acknowledged)
            .map_err(|e| e.to_string())
    }

    pub fn set_ai_transfer_limit(&self, max_transfer_mib: u32) -> Result<(), String> {
        self.ai_runtime()?
            .set_transfer_limit(max_transfer_mib)
            .map_err(|e| e.to_string())
    }

    pub fn set_ai_host_allowed(&self, id: &str, allowed: bool) -> Result<(), String> {
        self.ai_runtime()?
            .set_host_allowed(&self.runtime, id, allowed)
            .map_err(|e| e.to_string())
    }

    pub fn set_ai_database_allowed(&self, id: &str, allowed: bool) -> Result<(), String> {
        self.ai_runtime()?
            .set_database_allowed(&self.runtime, id, allowed)
            .map_err(|e| e.to_string())
    }

    /// `generation` is the library the person was shown (`AccessRows::generation`).
    pub fn set_ai_group_allowed(
        &self,
        group: &GroupAccessRow,
        generation: &str,
        allowed: bool,
    ) -> Result<(), String> {
        self.ai_runtime()?
            .set_group_allowed(&self.runtime, &group.id, &group.scope, generation, allowed)
            .map_err(|e| e.to_string())
    }
}

pub use crate::mcp_setup::{ClientSetup, SetupClient, SetupFormat, SetupOverview, SetupResult};

/// Each AI client's setup on this computer, and the program a client starts.
pub fn client_setup() -> Result<SetupOverview, String> {
    crate::mcp_setup::setup_overview().map_err(|e| e.to_string())
}

/// What adding `client` takes: a link the client itself opens to install the server, or a change to its configuration file that
/// has now been saved.
pub enum ClientAdded {
    OpenLink(String),
    Saved(SetupResult),
}

pub fn add_client(client: SetupClient) -> Result<ClientAdded, String> {
    if crate::mcp_setup::setup_is_external(client) {
        crate::mcp_setup::setup_link(client).map(ClientAdded::OpenLink)
    } else {
        crate::mcp_setup::setup_add(client).map(ClientAdded::Saved)
    }
    .map_err(|e| e.to_string())
}

/// A configuration for manual setup: the file name to suggest and its text.
pub fn client_configuration(format: SetupFormat) -> Result<(&'static str, String), String> {
    let (name, _, bytes) = crate::mcp_setup::setup_file(format).map_err(|e| e.to_string())?;
    String::from_utf8(bytes)
        .map(|text| (name, text))
        .map_err(|_| "The configuration is not text.".into())
}
