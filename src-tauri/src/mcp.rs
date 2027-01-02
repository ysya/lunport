//! MCP stdio adapter backed by the OS-authenticated session IPC broker.
//!
//! The adapter owns no credentials and executes no SSH. Every tool goes over protocol 2
//! on the session socket or named pipe to the Records server.

use crate::session::deadline::InteractionDeadline;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::io::{BufRead, Read, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::error::AppError;
use crate::fsutil;

pub(crate) mod activity;
pub(crate) mod records;
mod adapter;
mod databases;
mod database_sql;
mod google_profiles;
pub(crate) mod host;
mod management;
mod permissions;
mod tunnels;
mod tmux;
mod tmux_tools;
mod transfers;
pub use activity::{McpActivityLog, McpReview, McpStop, McpStopKind, McpWindow};
pub use records::RequestContext;

const MCP_PROTOCOL_VERSION: &str = "2025-06-18";
const MAX_BRIDGE_LINE: u64 = 1_048_576;
const MAX_COMMAND_BYTES: usize = 16_384;
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(120);
const DEFAULT_TRANSFER_LIMIT_MIB: u32 = 1024;
const MAX_TRANSFER_LIMIT_MIB: u32 = 10_240;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct McpPolicy {
    enabled: bool,
    #[serde(default)]
    allowed_hosts: BTreeSet<String>,
    #[serde(default)]
    allowed_groups: BTreeSet<String>,
    #[serde(default)]
    allowed_databases: BTreeSet<String>,
    #[serde(default)]
    approval_mode: ApprovalMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_transfer_mib: Option<u32>,
}

fn transfer_limit_mib(policy: &McpPolicy) -> u32 {
    policy.max_transfer_mib.filter(|value| (1..=MAX_TRANSFER_LIMIT_MIB).contains(value)).unwrap_or(DEFAULT_TRANSFER_LIMIT_MIB)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(export, export_to = "../../src/bindings/"))]
pub enum ApprovalMode { #[default] Ask, AutoLog }

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(export, export_to = "../../src/bindings/"))]
pub struct McpClientInfo { pub name: Option<String>, pub title: Option<String>, pub version: Option<String> }
impl McpClientInfo {
    pub fn sanitize(value: Option<&Value>) -> Self {
        let field = |key| value.and_then(|v|v.get(key)).and_then(Value::as_str).map(|s| s.chars().filter(|c|!c.is_control() && !crate::session::auth::is_deceptive_format(*c)).take(100).collect());
        Self { name:field("name"), title:field("title"), version:field("version") }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(export, export_to = "../../src/bindings/"))]
pub struct McpPendingRequest {
    #[serde(default)]
    #[cfg_attr(test, ts(optional = nullable))]
    pub host_proposal: Option<McpHostProposal>,
    #[serde(default)] pub host_id: Option<String>,
    #[serde(default)]
    #[cfg_attr(test, ts(optional = nullable))]
    pub database_id: Option<String>,
    /// What saving the host means for AI clients, in a request to save a new host.
    #[serde(default)]
    #[cfg_attr(test, ts(optional = nullable))]
    pub new_host_access: Option<McpNewHostAccess>,
    #[serde(default)] pub route: Vec<String>,
    #[serde(default)] pub requested_by: Vec<String>,
    #[serde(default)] pub requester_id: Option<String>,
    #[serde(default)] pub client_info: McpClientInfo,
    pub id: String,
    pub alias: String,
    pub command: String,
    pub hostname: Option<String>,
    pub user: Option<String>,
    pub port: Option<String>,
    #[cfg_attr(test, ts(type = "number"))]
    pub requested_at_ms: u64,
}

/// What saving a proposed host means for AI clients, as the owner worked it out when the request was made.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(export, export_to = "../../src/bindings/"))]
pub struct McpNewHostAccess {
    /// Whether AI clients can use the host from the moment it is saved.
    pub allowed: bool,
    /// The nearest allowed Group the host would be in, by name, when one makes it so.
    pub group: Option<String>,
    /// How AI commands were reviewed when the request was made. The host is not saved under another mode.
    pub mode: ApprovalMode,
}

impl McpNewHostAccess {
    /// Whether the person may allow the host in the answer that saves it: only a host that nothing allows yet, and only while each
    /// command is still reviewed. Under Auto-log a host is allowed from its details, which the person opens themselves.
    pub fn offers_access(&self) -> bool {
        !self.allowed && self.mode == ApprovalMode::Ask
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(export, export_to = "../../src/bindings/"))]
pub struct McpAuditEntry {
    #[serde(default)] pub client: String,
    #[serde(default)] pub host_id: Option<String>,
    #[serde(default)] pub ended: Option<String>,
    #[serde(default)] pub signal: Option<String>,
    #[serde(default)] pub mode: ApprovalMode,
    #[serde(default)] pub requested_by: Vec<String>,
    #[serde(default)] pub requester_id: Option<String>,
    #[serde(default)] pub client_info: McpClientInfo,
    #[serde(default)]
    #[cfg_attr(test, ts(type = "number"))]
    pub at_ms: u64,
    pub id: String,
    pub alias: String,
    pub command: String,
    pub outcome: String,
    #[cfg_attr(test, ts(type = "number | null"))]
    pub exit_code: Option<i64>,
    pub detail: Option<String>,
    #[cfg_attr(test, ts(type = "number"))]
    pub completed_at_ms: u64,
    /// How the review of the command or proposal went; `None` in entries written before it was recorded, and when the request stopped
    /// before its review.
    #[serde(default)] pub review: Option<McpReview>,
    /// What stopped an AI request that did not succeed; `None` when nothing did, and in entries written before it was recorded.
    #[serde(default)] pub stop: Option<McpStop>,
    /// The tunnel's name, for a tunnel request (`alias` is its host's).
    #[serde(default)] pub tunnel: Option<String>,
    /// The database's name, for a database request (`alias` is the host it is reached through, empty for one on its public IP).
    #[serde(default)]
    #[cfg_attr(test, ts(optional = nullable))]
    pub database: Option<String>,
    /// The Google Cloud profile's name, for a request about one of this computer's profiles (`alias` is empty).
    #[serde(default)]
    #[cfg_attr(test, ts(optional = nullable))]
    pub google_cloud_profile: Option<String>,
    #[serde(default)]
    #[cfg_attr(test, ts(optional = nullable))]
    #[cfg_attr(test, ts(type = "number | null"))]
    pub rows_returned: Option<u64>,
    #[serde(default)]
    #[cfg_attr(test, ts(optional = nullable))]
    #[cfg_attr(test, ts(type = "number | null"))]
    pub rows_affected: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(export, export_to = "../../src/bindings/"))]
pub struct McpStatus {
    pub noninteractive_credentials_supported: bool,
    pub noninteractive_credentials_notice: String,
    pub approval_mode: ApprovalMode,
    pub max_transfer_mib: u32,
    pub audit_error: Option<String>,
    pub enabled: bool,
    pub bridge_active: bool,
    pub allowed_hosts: Vec<String>,
    pub allowed_groups: Vec<String>,
    pub allowed_databases: Vec<String>,
    pub pending: Vec<McpPendingRequest>,
    pub recent: Vec<McpAuditEntry>,
    pub executable: String,
    #[cfg_attr(test, ts(type = "number | null"))]
    pub last_client_at_ms: Option<u64>,
}

struct PendingApproval {
    deadline: InteractionDeadline,
    request: McpPendingRequest,
    decision: mpsc::SyncSender<ApprovalDecision>,
}

/// What kind of change a proposal asks the person to approve: the window words each kind.
pub mod proposal_kinds {
    pub const CREATE_HOST: &str = "create_host";
    pub const UPDATE_HOST: &str = "update_host";
    pub const SET_TRANSPORT: &str = "set_transport";
    pub const REMOVE_TRANSPORT: &str = "remove_transport";
    /// Tunnels: saving one always asks; starting one asks in Ask mode.
    pub const CREATE_TUNNEL: &str = "create_tunnel";
    pub const UPDATE_TUNNEL: &str = "update_tunnel";
    pub const DELETE_TUNNEL: &str = "delete_tunnel";
    pub const START_TUNNEL: &str = "start_tunnel";
    /// Databases: saving or deleting one always asks; starting one asks in Ask mode.
    pub const CREATE_DATABASE: &str = "create_database";
    pub const UPDATE_DATABASE: &str = "update_database";
    pub const DELETE_DATABASE: &str = "delete_database";
    /// Deleting a database without a local port, such as a PostgreSQL connection.
    pub const DELETE_SERVER_DATABASE: &str = "delete_server_database";
    pub const START_DATABASE: &str = "start_database";
    /// Google Cloud profiles of this computer: each change always asks.
    pub const ADD_GOOGLE_PROFILE: &str = "add_google_cloud_profile";
    pub const CHANGE_GOOGLE_PROFILE: &str = "change_google_cloud_profile";
    pub const REMOVE_GOOGLE_PROFILE: &str = "remove_google_cloud_profile";
}

fn create_host_kind() -> String {
    proposal_kinds::CREATE_HOST.to_string()
}

/// A change the client proposes, as the window shows it: its kind and its rows (a label and a value; a changed field's value reads
/// `old → new`). No secret is ever a row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS))]
#[cfg_attr(test, ts(export, export_to = "../../src/bindings/"))]
pub struct McpHostProposal {
    #[serde(default = "create_host_kind")]
    pub kind: String,
    pub settings: Vec<(String, String)>,
}

#[derive(Debug, Clone, Copy)]
enum ApprovalDecision {
    Allow,
    /// Approved, and the person also let AI clients use the host the request saves. Only a request to save a new host offers it.
    AllowWithAccess,
    Deny,
    Cancel,
    TimedOut,
}

/// Runtime state shared by the Tauri commands and the Records MCP server.
pub struct McpRuntime {
    policy: Mutex<McpPolicy>,
    audit: Mutex<records::AuditLog>,
    records_active:Mutex<HashMap<String,(String,crate::session::connect::CancelToken)>>,
    sql_active: Mutex<HashMap<String,(String,Option<String>,crate::session::connect::CancelToken)>>,
    pending: Mutex<HashMap<String, PendingApproval>>,
    recent: Mutex<VecDeque<McpAuditEntry>>,
    /// Changes whenever `recent` does, while it is locked (`activity`).
    revision: AtomicU64,
    pub keep_alive: AtomicBool,
    next_request_id: AtomicU64,
    last_client_at_ms: AtomicU64,
    policy_store: Mutex<PolicyStore>,
}

/// Where a change to the policy is saved.
#[derive(Clone, Default)]
enum PolicyStore {
    /// The app's data folder.
    #[default]
    AppData,
    /// The profile folder its owner opened (`open`).
    File(PathBuf),
    /// Nowhere: a library that exists in memory only.
    Memory,
}

impl Default for McpRuntime {
    fn default() -> Self {
        Self {
            policy: Mutex::new(McpPolicy::default()),
            audit: Mutex::new(records::AuditLog::default()),
            records_active:Mutex::new(HashMap::new()),
            sql_active:Mutex::new(HashMap::new()),
            pending: Mutex::new(HashMap::new()),
            recent: Mutex::new(VecDeque::new()),
            revision: AtomicU64::new(0),
            keep_alive: AtomicBool::new(false),
            next_request_id: AtomicU64::new(1),
            last_client_at_ms: AtomicU64::new(0),
            policy_store: Mutex::new(PolicyStore::AppData),
        }
    }
}

const AUDIT_READ_LIMIT: u64 = 32 * 1024 * 1024;

fn read_audit_bytes(reader: impl std::io::Read) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(AUDIT_READ_LIMIT + 1).read_to_end(&mut bytes)?;
    Ok(bytes)
}

impl McpRuntime {
    pub(crate) fn file_transfer_limit_mib(&self) -> u32 {
        transfer_limit_mib(&self.policy.lock().unwrap())
    }
    fn status(&self) -> McpStatus {
        let policy = self.policy.lock().unwrap().clone();
        let mut pending: Vec<_> = self
            .pending
            .lock()
            .unwrap()
            .values()
            .map(|p| p.request.clone())
            .collect();
        pending.sort_by_key(|p| p.requested_at_ms);
        let recent = self.recent.lock().unwrap().iter().filter(|entry| entry.is_ai()).take(10).cloned().collect();
        let last = self.last_client_at_ms.load(Ordering::Relaxed);
        McpStatus {
            noninteractive_credentials_supported: cfg!(windows),
            noninteractive_credentials_notice: "Both Ask and Auto-log can request native credential authorization. Credentials stay in Lunport and are never returned to the AI client.".into(),
            approval_mode: policy.approval_mode,
            max_transfer_mib: transfer_limit_mib(&policy),
            audit_error: self.audit.lock().unwrap().error.clone(),
            enabled: policy.enabled,
            bridge_active: false,
            allowed_hosts: policy.allowed_hosts.into_iter().collect(),
            allowed_groups: vec![],
            allowed_databases: vec![],
            pending,
            recent,
            executable: std::env::current_exe()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| crate::identity::current().main_binary.to_string()),
            last_client_at_ms: (last != 0).then_some(last),
        }
    }

    pub(crate) fn record(&self, entry: McpAuditEntry) {
        let _ = self.record_result(entry);
    }
    fn record_result(&self, mut entry: McpAuditEntry) -> Option<String> {
        entry.detail = None;
        if entry.at_ms == 0 { entry.at_ms = entry.completed_at_ms; }
        if entry.client.is_empty() { entry.client = "mcp".into(); }
        let mut audit = self.audit.lock().unwrap();
        let mut recent = self.recent.lock().unwrap();
        recent.push_front(entry);
        activity::retain_per_kind(&mut recent);
        self.revision.fetch_add(1, Ordering::SeqCst);
        let result = audit.path.as_ref().map(|path| {
            let mut bytes = Vec::new();
            for item in recent.iter().rev() {
                let mut item = item.clone();
                item.detail = None;
                serde_json::to_writer(&mut bytes, &item).map_err(|_| "Cannot encode session log".to_string())?;
                bytes.push(b'\n');
            }
            fsutil::atomic_write(path, &bytes, 0o600).map_err(|_| "Session log could not be saved; completed execution was not retried.".to_string())
        }).transpose();
        let error = result.err();
        if let Some(error) = &error { audit.error = Some(error.clone()); }
        error
    }
    /// Returns this request's persistence result while holding the audit serialization lock.
    pub(crate) fn record_deployment(&self, entry: McpAuditEntry) -> Option<String> {
        self.record_result(entry)
    }
    pub(crate) fn load_audit(&self,path:PathBuf) {
        let mut audit=self.audit.lock().unwrap();audit.path=Some(path.clone());
        match std::fs::File::open(&path).and_then(read_audit_bytes) {
            Ok(bytes) if bytes.len() as u64 <= AUDIT_READ_LIMIT=>{
                let mut entries=VecDeque::new();let lines=bytes.split(|b|*b==b'\n').collect::<Vec<_>>();
                for (i,line) in lines.iter().enumerate(){if line.is_empty(){continue;}match serde_json::from_slice::<McpAuditEntry>(line){Ok(mut entry)=>{entry.detail=None;entries.push_front(entry);},Err(_)=>{audit.error=Some(if i==lines.len()-1 && !bytes.ends_with(b"\n"){"Partial trailing session-log entry was ignored."}else{"Session log contains a corrupt entry; valid entries were retained."}.into());}}}
                activity::retain_per_kind(&mut entries);
                let mut recent=self.recent.lock().unwrap();
                *recent=entries;
                self.revision.fetch_add(1, Ordering::SeqCst);
            }
            Ok(_)=>audit.error=Some("Session log exceeds the 32 MiB read limit.".into()),
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{},
            Err(_)=>audit.error=Some("Session log could not be read.".into()),
        }
    }

    /// Answers the request with `decision`. An answer that also allows AI access is taken only by a request that offers it; any
    /// other keeps waiting for a plain answer.
    fn resolve_approval(&self, request_id: &str, decision: ApprovalDecision) -> Result<(), AppError> {
        let mut waiting = self.pending.lock().unwrap();
        let offered = waiting
            .get(request_id)
            .ok_or_else(|| AppError::NotFound("MCP request already resolved or expired".into()))?
            .request
            .new_host_access
            .as_ref()
            .is_some_and(McpNewHostAccess::offers_access);
        if matches!(decision, ApprovalDecision::AllowWithAccess) && !offered {
            return Err(AppError::Other("This request cannot allow AI access.".into()));
        }
        let pending = waiting
            .remove(request_id)
            .ok_or_else(|| AppError::NotFound("MCP request already resolved or expired".into()))?;
        if pending.deadline.expired() {
            let _ = pending.decision.try_send(ApprovalDecision::TimedOut);
            return Err(AppError::NotFound(
                "MCP request already resolved or expired".into(),
            ));
        }
        pending
            .decision
            .try_send(decision)
            .map_err(|_| AppError::Other("MCP client disconnected".into()))
    }
    fn wait_approval(
        &self,
        request: &McpPendingRequest,
        cancel: &crate::session::connect::CancelToken,
        timeout: Duration,
        publish: impl FnOnce(),
    ) -> ApprovalDecision {
        if cancel.is_cancelled() {
            return ApprovalDecision::Cancel;
        }
        let deadline = InteractionDeadline::after(timeout);
        let (tx, rx) = mpsc::sync_channel(1);
        self.pending.lock().unwrap().insert(
            request.id.clone(),
            PendingApproval {
                deadline,
                request: request.clone(),
                decision: tx,
            },
        );
        publish();
        let decision = receive_approval(&rx, cancel, deadline, &|| {
            (Instant::now(), SystemTime::now())
        });
        self.pending.lock().unwrap().remove(&request.id);
        decision
    }
    fn cancel_records(&self,host:Option<&str>){
        for (id,cancel) in self.records_active.lock().unwrap().values(){if host.is_none_or(|h|h==id){cancel.cancel();}}
        for (_,route,cancel) in self.sql_active.lock().unwrap().values(){if host.is_none_or(|h|route.as_deref()==Some(h)){cancel.cancel();}}
    }
    fn cancel_database_sql(&self, database_id: &str) {
        for (id,_,cancel) in self.sql_active.lock().unwrap().values() { if id == database_id { cancel.cancel(); } }
        let denied: Vec<_> = {
            let mut pending = self.pending.lock().unwrap();
            let ids: Vec<_> = pending.iter().filter(|(_,request)| request.request.database_id.as_deref() == Some(database_id)).map(|(id,_)| id.clone()).collect();
            ids.into_iter().filter_map(|id| pending.remove(&id)).collect()
        };
        for request in denied { let _ = request.decision.send(ApprovalDecision::Deny); }
    }
    fn deny_all_pending(&self) {
        let pending: Vec<_> = self
            .pending
            .lock()
            .unwrap()
            .drain()
            .map(|(_, p)| p)
            .collect();
        for request in pending {
            let _ = request.decision.send(ApprovalDecision::Deny);
        }
    }

}

fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn policy_path() -> Result<PathBuf, AppError> {
    Ok(crate::fsutil::app_data_root()?.join("mcp-policy.json"))
}

fn load_policy() -> Result<McpPolicy, AppError> {
    read_policy(&policy_path()?)
}

fn read_policy(path: &std::path::Path) -> Result<McpPolicy, AppError> {
    match std::fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map_err(|e| AppError::Other(format!("invalid MCP policy: {e}"))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(McpPolicy::default()),
        Err(e) => Err(AppError::Io(e)),
    }
}

/// A host or database as the AI access page lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccessRow {
    pub id: String,
    pub name: String,
    /// Allowed by its own grant: a host's AI access, a database's Direct SQL.
    pub allowed: bool,
    /// A host allowed through a Group it belongs to.
    pub inherited: bool,
}

/// A Group as the AI access page lists it; its grant covers its current and future members.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupAccessRow {
    pub id: String,
    pub scope: crate::sync::records_v3::HostScope,
    pub name: String,
    pub allowed: bool,
}

/// The grants of the library as it was at `generation`; a Group's grant is refused once the library has moved on.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccessRows {
    pub generation: String,
    pub hosts: Vec<AccessRow>,
    pub groups: Vec<GroupAccessRow>,
    pub databases: Vec<AccessRow>,
}

/// Saved grants belong to the current workspace. The active bridge has its own runtime status.
pub struct LocalAccess {
    pub enabled: bool,
    pub mode: ApprovalMode,
    pub limit_mib: u32,
    pub hosts: Vec<String>,
    pub groups: Vec<String>,
    pub databases: Vec<String>,
}

pub(crate) fn saved_access(root: &std::path::Path, records: &crate::sync::records_v3::SyncStateV3) -> Result<LocalAccess, AppError> {
    let policy = read_policy(&root.join("mcp-policy.json"))?;
    let rows = crate::sync::record_repository::snapshot(records).map_err(|e| AppError::Other(e.to_string()))?;
    let database_grants = permissions::active_databases(&policy, records);
    let group_grants = permissions::active_groups(&policy, records);
    let databases = crate::native_workspace::databases::summaries(records).map_err(AppError::Other)?
        .into_iter().filter(|row| database_grants.contains(&row.id)).map(|row| row.name).collect();
    Ok(LocalAccess {
        enabled: policy.enabled,
        mode: policy.approval_mode,
        limit_mib: transfer_limit_mib(&policy),
        groups: rows.groups.into_iter()
            .filter(|row| group_grants.contains(&permissions::group_key(&row.group.scope, &row.group.id)))
            .map(|row| row.group.payload.name).collect(),
        hosts: rows.hosts.into_iter().filter(|row| policy.allowed_hosts.contains(&row.host.id))
            .map(|row| row.host.payload.alias).collect(),
        databases,
    })
}


/// MCP sees endpoint and routing metadata, never notes or arbitrary imported directive values.
#[cfg(test)]
fn record_host_metadata(host: &crate::sync::records_v3::HostRecord) -> Value {
    json!({
        "id": host.id,
        "scope": host.scope,
        "alias": host.payload.alias,
        "hostname": host.payload.hostname,
        "port": host.payload.port,
        "user": host.payload.user,
        "jump_ids": host.payload.jump,
        "auth": host.payload.auth,
        "key_id": host.payload.key_id,
    })
}
fn string_param<'a>(params: &'a Value, key: &str) -> Result<&'a str, String> {
    params
        .get(key)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| format!("missing or empty '{key}'"))
}

/// The allowlist check by host id, as the tests state it; the Records server checks grants through `permissions`.
#[cfg(test)]
fn ensure_allowed(policy: &McpPolicy, alias: &str) -> Result<(), String> {
    if !policy.allowed_hosts.contains(alias) {
        return Err(format!("host '{alias}' is not allowed for AI access"));
    }
    Ok(())
}

fn change_host_permission(
    policy: &Mutex<McpPolicy>,
    target: &str,
    allowed: bool,
    validate: impl FnOnce() -> Result<(), AppError>,
    persist: impl FnOnce(&McpPolicy) -> Result<(), AppError>,
) -> Result<(), AppError> {
    if allowed { validate()?; }
    let mut policy = policy.lock().unwrap();
    let mut next = policy.clone();
    if allowed { next.allowed_hosts.insert(target.into()); }
    else { next.allowed_hosts.remove(target); }
    persist(&next)?;
    *policy = next;
    Ok(())
}

/// Allows a host in the answer that saved it. Refused unless AI access is on and each command is still reviewed, whatever the
/// request said when it was made, and unless the request is still `live`: a change of AI access ends what was under way,
/// also one that has since been undone.
fn allow_reviewed_host(
    policy: &Mutex<McpPolicy>,
    id: &str,
    live: impl FnOnce() -> bool,
    persist: impl FnOnce(&McpPolicy) -> Result<(), AppError>,
) -> Result<(), AppError> {
    let mut policy = policy.lock().unwrap();
    if !live() || !policy.enabled || policy.approval_mode != ApprovalMode::Ask {
        return Err(AppError::Other("AI access changed while the host was saved.".into()));
    }
    let mut next = policy.clone();
    next.allowed_hosts.insert(id.into());
    persist(&next)?;
    *policy = next;
    Ok(())
}

fn change_database_permission(
    policy: &Mutex<McpPolicy>,
    id: &str,
    allowed: bool,
    validate: impl FnOnce() -> Result<(), AppError>,
    persist: impl FnOnce(&McpPolicy) -> Result<(), AppError>,
) -> Result<(), AppError> {
    if allowed { validate()?; }
    let mut current = policy.lock().unwrap();
    let mut next = current.clone();
    if allowed { next.allowed_databases.insert(id.into()); }
    else { next.allowed_databases.remove(id); }
    persist(&next)?;
    *current = next;
    Ok(())
}

fn display_safe_command(command: &str) -> bool {
    !command.is_empty()
        && command.len() <= MAX_COMMAND_BYTES
        && !command.chars().any(|c|(c.is_control() && c != '\n' && c != '\t') || crate::session::auth::is_deceptive_format(c))
        && !command.chars().any(|c| {
            matches!(
                c,
                '\u{202a}'
                    | '\u{202b}'
                    | '\u{202d}'
                    | '\u{202e}'
                    | '\u{202c}'
                    | '\u{2066}'
                    | '\u{2067}'
                    | '\u{2068}'
                    | '\u{2069}'
            )
        })
}

impl McpRuntime {
    /// The policy and the audit log saved in the profile folder `root`, for the desktop that owns that profile. A corrupt policy fails
    /// closed without preventing Lunport from opening.
    pub(crate) fn open(root: &std::path::Path) -> Self {
        let runtime = Self::default();
        let path = root.join("mcp-policy.json");
        *runtime.policy.lock().unwrap() = read_policy(&path).unwrap_or_default();
        *runtime.policy_store.lock().unwrap() = PolicyStore::File(path);
        runtime.load_audit(root.join("session-log.jsonl"));
        runtime
    }

    /// A policy and a log kept in memory only, for a library that is.
    pub(crate) fn unsaved() -> Self {
        let runtime = Self::default();
        *runtime.policy_store.lock().unwrap() = PolicyStore::Memory;
        runtime
    }

    fn persist(&self, policy: &McpPolicy) -> Result<(), AppError> {
        let path = match self.policy_store.lock().unwrap().clone() {
            PolicyStore::File(path) => path,
            PolicyStore::AppData => policy_path()?,
            PolicyStore::Memory => return Ok(()),
        };
        let bytes = serde_json::to_vec_pretty(policy)
            .map_err(|e| AppError::Other(format!("cannot serialize MCP policy: {e}")))?;
        fsutil::atomic_write(&path, &bytes, 0o600)
    }

    /// The status as the AI access page reads it: the saved grants that still apply to the active library, and whether the bridge
    /// serves clients (`serving`).
    pub(crate) fn status_in(&self, sync: &crate::sync::runtime::SyncRuntime, serving: bool) -> McpStatus {
        let mut status = self.status();
        let core = sync.core.lock().unwrap();
        if let Ok(records) = crate::sync::record_runtime::active_state(&core) {
            let policy = self.policy.lock().unwrap();
            status.allowed_groups = permissions::active_groups(&policy, records);
            status.allowed_databases = permissions::active_databases(&policy, records);
        }
        status.bridge_active = serving && core.format == crate::sync::record_runtime::RuntimeFormat::Records;
        status
    }

    pub(crate) fn set_transfer_limit(&self, max_transfer_mib: u32) -> Result<(), AppError> {
        change_transfer_limit(&self.policy, max_transfer_mib, |policy| self.persist(policy))
    }

    /// Changes how AI operations are approved. A change ends what clients run and denies what waits for the person, since both
    /// were started under the other mode; choosing the mode already in force does neither.
    pub(crate) fn set_approval_mode(&self, mode: ApprovalMode, risk_acknowledged: bool) -> Result<(), AppError> {
        if change_approval_mode(&self.policy, mode, risk_acknowledged, |policy| self.persist(policy))? {
            self.cancel_records(None);
            self.deny_all_pending();
        }
        Ok(())
    }

    pub(crate) fn set_enabled(&self, enabled: bool) -> Result<(), AppError> {
        {
            let mut policy = self.policy.lock().unwrap();
            let mut next = policy.clone();
            next.enabled = enabled;
            self.persist(&next)?;
            *policy = next;
        }
        if !enabled {
            self.cancel_records(None);
            self.deny_all_pending();
        }
        Ok(())
    }

    /// Allows or withdraws the host `id`. Withdrawing ends what the client runs on it and denies what waits for the person.
    pub(crate) fn set_host_allowed(&self, sync: &crate::sync::runtime::SyncRuntime, id: &str, allowed: bool) -> Result<(), AppError> {
        change_host_permission(&self.policy, id, allowed, || {
            let _lifecycle = sync.lifecycle.lock().unwrap();
            let records = sync.core.lock().unwrap().records.clone();
            let records = records.ok_or_else(|| AppError::Other("Records workspace is unavailable".into()))?;
            crate::sync::record_repository::get_host(&records, id)
                .map_err(|error| AppError::Other(error.to_string()))?;
            Ok(())
        }, |policy| self.persist(policy))?;
        if !allowed {
            self.cancel_records(Some(id));
            let denied: Vec<_> = {
                let mut pending = self.pending.lock().unwrap();
                let ids: Vec<_> = pending
                    .iter()
                    .filter(|(_, p)| if p.request.database_id.is_some() { p.request.host_id.as_deref() == Some(id) } else { p.request.alias == id })
                    .map(|(id, _)| id.clone())
                    .collect();
                ids.into_iter()
                    .filter_map(|id| pending.remove(&id))
                    .collect()
            };
            for request in denied {
                let _ = request.decision.send(ApprovalDecision::Deny);
            }
        }
        Ok(())
    }

    pub(crate) fn set_database_allowed(&self, sync: &crate::sync::runtime::SyncRuntime, id: &str, allowed: bool) -> Result<(), AppError> {
        {
            let _lifecycle = sync.lifecycle.lock().unwrap();
            let core = sync.core.lock().unwrap();
            let records = crate::sync::record_runtime::active_state(&core)?;
            if allowed {
                let saved = crate::sync::databases::view(records).into_iter().find(|row| row.database.id == id)
                    .ok_or_else(|| AppError::NotFound("Database is not saved in this library.".into()))?;
                if !databases::supported_route(&saved.database) {
                    return Err(AppError::Other("Direct SQL does not support Amazon RDS connections that use an AWS profile.".into()));
                }
            }
            let key = permissions::database_key(records, id);
            change_database_permission(&self.policy, &key, allowed, || Ok(()), |policy| self.persist(policy))?;
        }
        if !allowed {
            self.cancel_database_sql(id);
        }
        Ok(())
    }

    /// Binds a Group's grant to the selected library and scope; a display name never authorizes.
    pub(crate) fn set_group_allowed(
        &self,
        sync: &crate::sync::runtime::SyncRuntime,
        group_id: &str,
        scope: &crate::sync::records_v3::HostScope,
        generation: &str,
        allowed: bool,
    ) -> Result<(), AppError> {
        {
            let _lifecycle = sync.lifecycle.lock().unwrap();
            let core = sync.core.lock().unwrap();
            let records = crate::sync::record_runtime::active_state(&core)?;
            if generation != core.generation.to_string() {
                return Err(AppError::Other("The library changed. Refresh AI Access and try again.".into()));
            }
            permissions::change_group(&self.policy, records, scope, group_id, allowed, |policy| self.persist(policy))?;
        }
        self.cancel_records(None);
        self.deny_all_pending();
        Ok(())
    }

    /// Every host, Group and database of the active library with what AI access it has, for a page that edits the grants.
    pub(crate) fn access_rows(&self, sync: &crate::sync::runtime::SyncRuntime) -> Result<AccessRows, AppError> {
        let _lifecycle = sync.lifecycle.lock().unwrap();
        let core = sync.core.lock().unwrap();
        let records = crate::sync::record_runtime::active_state(&core)?;
        let policy = self.policy.lock().unwrap();
        let failed = |error: crate::sync::record_repository::RepositoryError| AppError::Other(error.to_string());
        let hosts = crate::sync::record_repository::list_hosts(records).map_err(failed)?.into_iter().map(|host| AccessRow {
            allowed: policy.allowed_hosts.contains(&host.host.id),
            inherited: !policy.allowed_hosts.contains(&host.host.id) && permissions::record_allowed(&policy, records, &host),
            name: host.effective_payload.alias.clone(),
            id: host.host.id,
        }).collect();
        let granted = permissions::active_groups(&policy, records);
        let groups = crate::sync::record_groups::list_groups(records).map_err(|e| AppError::Other(e.to_string()))?.into_iter().map(|group| GroupAccessRow {
            allowed: granted.contains(&permissions::group_key(&group.group.scope, &group.group.id)),
            name: group.group.payload.name.clone(),
            scope: group.group.scope.clone(),
            id: group.group.id,
        }).collect();
        let direct = permissions::active_databases(&policy, records);
        let databases = crate::sync::databases::view(records).into_iter().filter(|row| databases::supported_route(&row.database)).map(|row| AccessRow {
            allowed: direct.contains(&row.database.id),
            inherited: false,
            name: row.database.name.clone(),
            id: row.database.id,
        }).collect();
        Ok(AccessRows { generation: core.generation.to_string(), hosts, groups, databases })
    }

    /// The person's answer to a request that waits for them.
    pub(crate) fn resolve(&self, request_id: &str, allow: bool) -> Result<(), AppError> {
        self.resolve_approval(request_id, if allow { ApprovalDecision::Allow } else { ApprovalDecision::Deny })
    }

    /// The person's approval of a request to save a new host, with their word that AI clients may use it.
    pub(crate) fn resolve_with_access(&self, request_id: &str) -> Result<(), AppError> {
        self.resolve_approval(request_id, ApprovalDecision::AllowWithAccess)
    }

    /// The requests that wait for the person, oldest first.
    pub(crate) fn waiting(&self) -> Vec<McpPendingRequest> {
        self.status().pending
    }
}



/// Puts `mode` in force and saves it. Answers whether the mode changed: the mode already in force is neither saved again nor a
/// change.
fn change_approval_mode(policy:&Mutex<McpPolicy>,mode:ApprovalMode,acknowledged:bool,persist:impl FnOnce(&McpPolicy)->Result<(),AppError>)->Result<bool,AppError>{
    let mut current=policy.lock().unwrap();
    if current.approval_mode==mode{return Ok(false);}
    if mode==ApprovalMode::AutoLog && !acknowledged{return Err(AppError::Other("Confirm the risk of allowing AI commands without per-command approval.".into()));}
    let mut next=current.clone();next.approval_mode=mode;persist(&next)?;*current=next;Ok(true)
}

fn change_transfer_limit(policy: &Mutex<McpPolicy>, max_transfer_mib: u32, persist: impl FnOnce(&McpPolicy) -> Result<(), AppError>) -> Result<(), AppError> {
    if !(1..=MAX_TRANSFER_LIMIT_MIB).contains(&max_transfer_mib) {
        return Err(AppError::Other(format!("Choose a transfer limit from 1 to {MAX_TRANSFER_LIMIT_MIB} MiB.")));
    }
    let mut current = policy.lock().unwrap();
    let mut next = current.clone();
    next.max_transfer_mib = Some(max_transfer_mib);
    persist(&next)?;
    *current = next;
    Ok(())
}







fn receive_approval(
    rx: &mpsc::Receiver<ApprovalDecision>,
    cancel: &crate::session::connect::CancelToken,
    deadline: InteractionDeadline,
    now: &dyn Fn() -> (Instant, SystemTime),
) -> ApprovalDecision {
    loop {
        if cancel.is_cancelled() {
            return ApprovalDecision::Cancel;
        }
        let (monotonic, utc) = now();
        let left = deadline.remaining_at(monotonic, utc);
        if left.is_zero() {
            return ApprovalDecision::TimedOut;
        }
        match rx.recv_timeout(left.min(Duration::from_millis(50))) {
            Ok(decision) => {
                let (monotonic, utc) = now();
                return if deadline.remaining_at(monotonic, utc).is_zero() {
                    ApprovalDecision::TimedOut
                } else if cancel.is_cancelled() {
                    ApprovalDecision::Cancel
                } else {
                    decision
                };
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => return ApprovalDecision::Cancel,
            Err(_) => {}
        }
    }
}
// ─── stdio MCP adapter ───────────────────────────────────────────────────────

/// Run the headless MCP stdio adapter. Only JSON-RPC is written to stdout.
pub fn run_stdio() {
    let active=Arc::new(Mutex::new(HashMap::<String,(String,Arc<adapter::Call>)>::new()));
    let next=AtomicU64::new(1);let mut info=McpClientInfo::default();let mut workers:Vec<thread::JoinHandle<()>>=Vec::new();
    let stdin=std::io::stdin();let mut input=stdin.lock();
    loop {
        let mut i=0;while i<workers.len(){if workers[i].is_finished(){let _=workers.swap_remove(i).join();}else{i+=1;}}
        let mut line=String::new();match input.by_ref().take(MAX_BRIDGE_LINE+1).read_line(&mut line){Ok(0)|Err(_)=>break,Ok(n) if n as u64>MAX_BRIDGE_LINE=>break,_=>{}}
        if line.trim().is_empty(){continue;}
        let message=match serde_json::from_str::<Value>(&line){Ok(v)=>v,Err(_)=>{if !write_mcp_response(&jsonrpc_error(Value::Null,-32700,"Parse error".into())){break;}continue;}};
        let method=message.get("method").and_then(Value::as_str).unwrap_or_default();
        if method=="initialize"{info=McpClientInfo::sanitize(message.pointer("/params/clientInfo"));}
        if method=="notifications/cancelled" {
            let found=message.pointer("/params/requestId").and_then(|id|active.lock().unwrap().get(&rpc_id_key(id)).cloned());
            if let Some((id,call))=found{call.cancel(&id);}continue;
        }
        if method=="tools/call" && message.get("id").is_some() {
            let rpc=message["id"].clone();let key=rpc_id_key(&rpc);let id=format!("adapter-{}-{}",std::process::id(),next.fetch_add(1,Ordering::Relaxed));
            let call=match adapter::insert(&active,key.clone(),id.clone()){Ok(c)=>c,Err(e)=>{let _=write_mcp_response(&jsonrpc_error(rpc,-32600,e));continue;}};
            let params=message.get("params").cloned().unwrap_or_else(||json!({}));let active=active.clone();let info=info.clone();
            let worker=thread::spawn(move||{let result=adapter::tool(&params,&info,&call);let renamed=result.pointer("/content/0/text").and_then(Value::as_str)==Some("run was renamed to ssh_exec");let response=if renamed{jsonrpc_error(rpc,-32601,"run was renamed to ssh_exec".into())}else{json!({"jsonrpc":"2.0","id":rpc,"result":result})};if !write_mcp_response(&response){call.cancel(&id);}active.lock().unwrap().remove(&key);});
            workers.retain(|w:&thread::JoinHandle<()>|!w.is_finished());workers.push(worker);continue;
        }
        if method=="tools/list" && message.get("id").is_some(){
            // Listing reaches the broker first, so a client learns Lunport is unavailable before it calls a tool.
            let reached=adapter::ipc_call("mode",json!({}),&info,&adapter::Call::default());
            let response=match reached {Ok(_)=>json!({"jsonrpc":"2.0","id":message["id"],"result":{"tools":tool_definitions()}}),Err(e)=>jsonrpc_error(message["id"].clone(),-32000,e)};
            if !write_mcp_response(&response){break;}continue;
        }
        if let Some(response)=handle_mcp_message(message){if !write_mcp_response(&response){break;}}
    }
    let calls:Vec<_>=active.lock().unwrap().values().cloned().collect();for(id,call)in calls{call.cancel(&id);}for worker in workers{let _=worker.join();}
}

fn write_mcp_response(response: &Value) -> bool {
    let stdout = std::io::stdout();
    let mut stdout = stdout.lock();
    serde_json::to_writer(&mut stdout, response).is_ok()
        && stdout.write_all(b"\n").is_ok()
        && stdout.flush().is_ok()
}

fn rpc_id_key(id: &Value) -> String {
    serde_json::to_string(id).unwrap_or_else(|_| "null".to_string())
}


fn handle_mcp_message(message: Value) -> Option<Value> {
    let id = message.get("id").cloned();
    let method = message.get("method").and_then(Value::as_str)?;
    if id.is_none() {
        return None;
    }
    let id = id.unwrap_or(Value::Null);
    match method {
        "initialize" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": { "tools": { "listChanged": false } },
                "serverInfo": { "name": "lunport", "version": env!("CARGO_PKG_VERSION") },
                "instructions": "Existing hosts are exposed when allowed individually or through an explicitly allowed Group and its descendants in Lunport AI Access. Records create_host always needs native human approval; a saved host can inherit access from an already allowed Group, or the person can allow it in the approval window. Its answer's ai_access_allowed says whether the host can be used; no argument asks for access. verify_host_key requests native human review of a new or changed server fingerprint without destination login. ssh_exec, scp_upload and scp_download follow Ask or Auto-log; Auto-log skips per-operation approval. ssh_sudo_exec always asks the person to approve one command, even in Auto-log, and asks for a sudo password only in Lunport's native window when needed. SCP transfers one file at a time, with an absolute local path, and never overwrites an existing local download target. Lunport follows links in the local path and always asks the person, in Auto-log too, when the file is hidden, in a hidden folder or the application data of the home folder, in a Git repository's own files, or outside the home and temporary folders. In both modes, credentials, a new or changed server key and a Privileged Access Manager grant the host needs are asked in Lunport's native windows, which name the AI client, and the call continues once the user agrees. Tools that may need a grant accept an optional grant argument ({justification, minutes}) that Lunport only prefills in its Request-a-grant window, capped at the entitlement's maximum; the user reviews it and presses Request, and Lunport never returns the justification the user sent or remembers. Tunnels through permitted hosts can be listed; create_tunnel, update_tunnel and delete_tunnel always need native human approval; start_tunnel follows Ask or Auto-log like ssh_exec, and stop_tunnel never asks. Remote tmux uses the allowed host's saved SSH route. list_tmux_sessions, list_tmux_panes and read_tmux_pane follow Ask or Auto-log; create_tmux_session and send_tmux_input always require native human approval. Copy the discovered session and pane targets rather than guessing IDs. Lunport never retries tmux writes automatically. Never ask for or send passwords, passphrases, private keys or secrets in tool arguments. Google Cloud profiles are separate gcloud folders on the user's computer, named in google_cloud_profile: list_google_cloud_profiles lists their names, and set_google_cloud_profile and remove_google_cloud_profile always need native human approval; no tool returns a profile's folder. Databases on a public IP, and databases reached through permitted hosts, can be listed; create_database, update_database and delete_database always need native human approval; start_database follows Ask or Auto-log like start_tunnel, and stop_database never asks. No tool returns or accepts a database port password."
            }
        })),
        "ping" => Some(json!({ "jsonrpc": "2.0", "id": id, "result": {} })),
        "tools/list" => Some(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": { "tools": tool_definitions() }
        })),
        _ => Some(jsonrpc_error(
            id,
            -32601,
            format!("Method not found: {method}"),
        )),
    }
}

fn jsonrpc_error(id: Value, code: i32, message: String) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}


/// The Records MCP server's tools, in the order clients list them.
fn tool_definitions() -> Value {
    let mut tools = json!([
        {
            "name": "list_hosts",
            "title": "List AI-approved SSH hosts",
            "description": "List only SSH hosts that the user explicitly allowed in Lunport's AI Access interface.",
            "inputSchema": { "type": "object", "properties": {}, "additionalProperties": false },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "get_host",
            "title": "Get sanitized SSH configuration",
            "description": "Resolve non-secret connection settings for an AI-approved host.",
            "inputSchema": {
                "type": "object",
                "properties": { "alias": { "type": "string", "description": "Stable host ID returned by list_hosts in a records workspace, or an exact unambiguous host alias" } },
                "required": ["alias"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": true, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false }
        },
        {
            "name": "ssh_exec",
            "title": "Run an approved SSH command",
            "description": "Run a remote command under the current Lunport Ask or Auto-log policy. A new or changed server key is shown to the user in Lunport's native trust window first, and a Privileged Access Manager grant the host needs in Lunport's Request a grant window; the command runs once they agree. Credentials may be requested through Lunport's native windows.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "alias": { "type": "string", "description": "Exact AI-approved Lunport host alias" },
                    "command": { "type": "string", "description": "Exact remote shell command shown to the user for approval" },
                    "timeout_seconds": { "type": "integer", "minimum": 1, "maximum": 300, "default": 60 }
                },
                "required": ["alias", "command"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": true }
        },
        {
            "name": "ssh_sudo_exec",
            "title": "Run one sudo command with native approval",
            "description": "Run one remote shell command as root with sudo. The user must approve the exact command in Lunport even in Auto-log. If sudo requires a password, only Lunport's native window asks for it; never pass a password in tool arguments. The agent cannot interact with the command's terminal. Output from the PTY is merged into stdout.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "alias": { "type": "string", "description": "Exact AI-approved Lunport host ID or alias" },
                    "command": { "type": "string", "description": "Shell command to run with sudo, without a sudo prefix" },
                    "timeout_seconds": { "type": "integer", "minimum": 1, "maximum": 300, "default": 60 }
                },
                "required": ["alias", "command"],
                "additionalProperties": false
            },
            "annotations": { "readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": true }
        }
    ]);
    tools.as_array_mut().unwrap().extend(management::tool_definitions());
    tools.as_array_mut().unwrap().extend(tunnels::tool_definitions());
    tools.as_array_mut().unwrap().extend(transfers::tool_definitions());
    tools.as_array_mut().unwrap().extend(databases::tool_definitions());
    tools.as_array_mut().unwrap().extend(database_sql::tool_definitions());
    tools.as_array_mut().unwrap().extend(google_profiles::tool_definitions());
    tools.as_array_mut().unwrap().extend(tmux_tools::tool_definitions());
    // Every tool whose call may need a grant offers the same suggestion argument.
    for tool in tools.as_array_mut().unwrap() {
        if tool["name"].as_str().is_some_and(|name| records::GRANT_TOOLS.contains(&name)) {
            tool["inputSchema"]["properties"]["grant"] = records::grant_property();
        }
    }
    tools
}

fn tool_error(error: String) -> Value {
    json!({
        "content": [{ "type": "text", "text": error }],
        "isError": true
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn auto_log_requires_explicit_risk_acknowledgement_and_persistence_before_replacement(){
        let policy=Mutex::new(McpPolicy::default());
        assert!(change_approval_mode(&policy,ApprovalMode::AutoLog,false,|_|panic!("unacknowledged mode never persists")).is_err());
        assert_eq!(policy.lock().unwrap().approval_mode,ApprovalMode::Ask);
        assert!(change_approval_mode(&policy,ApprovalMode::AutoLog,true,|_|Err(AppError::Other("disk full".into()))).is_err());
        assert_eq!(policy.lock().unwrap().approval_mode,ApprovalMode::Ask);
        change_approval_mode(&policy,ApprovalMode::AutoLog,true,|_|Ok(())).unwrap();
        change_approval_mode(&policy,ApprovalMode::Ask,false,|_|Ok(())).unwrap();
        assert_eq!(policy.lock().unwrap().approval_mode,ApprovalMode::Ask);
    }

    #[test]
    fn choosing_the_approval_mode_already_in_force_changes_nothing() {
        let policy = Mutex::new(McpPolicy::default());
        let unchanged = |mode| change_approval_mode(&policy, mode, false, |_| panic!("the mode in force is not saved again"));
        assert!(!unchanged(ApprovalMode::Ask).unwrap());
        assert!(change_approval_mode(&policy, ApprovalMode::AutoLog, true, |_| Ok(())).unwrap());
        assert!(!unchanged(ApprovalMode::AutoLog).unwrap());
        assert_eq!(policy.lock().unwrap().approval_mode, ApprovalMode::AutoLog);
    }

    #[test]
    fn records_policy_defaults_to_ask_and_rejects_control_commands() {
        let policy: McpPolicy = serde_json::from_str(r#"{"enabled":true,"allowed_hosts":["id-web"]}"#).unwrap();
        assert_eq!(serde_json::to_value(policy).unwrap()["approval_mode"], "ask");
        assert!(!display_safe_command("echo hello\rhidden"));
        assert!(!display_safe_command("echo \u{200f}hidden"));
    }

    #[test]
    fn database_sql_permission_is_default_deny_and_survives_policy_round_trip() {
        let old: McpPolicy = serde_json::from_str(r#"{"enabled":true}"#).unwrap();
        assert_eq!(serde_json::to_value(&old).unwrap()["allowed_databases"], json!([]));
        let granted: McpPolicy = serde_json::from_str(r#"{"enabled":true,"allowed_databases":["library-1/database/db-web-1"]}"#).unwrap();
        assert_eq!(serde_json::to_value(granted).unwrap()["allowed_databases"], json!(["library-1/database/db-web-1"]));
    }

    #[test]
    fn database_sql_grant_changes_only_after_validation_and_persistence() {
        let policy = Mutex::new(McpPolicy::default());
        let key = "library-1/database/db-web-1";
        assert!(change_database_permission(&policy, key, true, || Err(AppError::Other("missing database".into())), |_| Ok(())).is_err());
        assert!(change_database_permission(&policy, key, true, || Ok(()), |_| Err(AppError::Other("disk full".into()))).is_err());
        assert!(policy.lock().unwrap().allowed_databases.is_empty());
        change_database_permission(&policy, key, true, || Ok(()), |_| Ok(())).unwrap();
        assert!(policy.lock().unwrap().allowed_databases.contains(key));
        change_database_permission(&policy, key, false, || panic!("revocation needs no library read"), |_| Ok(())).unwrap();
        assert!(policy.lock().unwrap().allowed_databases.is_empty());
    }

    #[test]
    fn an_answer_that_allows_ai_is_taken_only_by_a_request_that_offers_it() {
        let runtime = McpRuntime::default();
        let waiting = |id: &str, access: Option<McpNewHostAccess>| {
            let (sender, receiver) = mpsc::sync_channel(1);
            runtime.pending.lock().unwrap().insert(id.into(), PendingApproval {
                deadline: InteractionDeadline::after(APPROVAL_TIMEOUT),
                request: McpPendingRequest { id: id.into(), new_host_access: access, ..Default::default() },
                decision: sender,
            });
            receiver
        };
        let access = |allowed, mode| Some(McpNewHostAccess { allowed, group: None, mode });
        // A command, a host that an allowed Group covers and a host proposed under Auto-log have nothing to allow. The answer
        // is refused, and the request keeps waiting for a plain one.
        for (id, access) in [("command", None), ("inherited", access(true, ApprovalMode::Ask)), ("auto-log", access(false, ApprovalMode::AutoLog))] {
            let receiver = waiting(id, access);
            assert!(runtime.resolve_with_access(id).is_err(), "{id}");
            assert!(receiver.try_recv().is_err(), "{id}");
            assert!(runtime.pending.lock().unwrap().contains_key(id), "{id}");
            runtime.resolve(id, true).unwrap();
            assert!(matches!(receiver.try_recv(), Ok(ApprovalDecision::Allow)), "{id}");
        }
        let receiver = waiting("new-host", access(false, ApprovalMode::Ask));
        runtime.resolve_with_access("new-host").unwrap();
        assert!(matches!(receiver.try_recv(), Ok(ApprovalDecision::AllowWithAccess)));
        assert!(runtime.pending.lock().unwrap().is_empty());
        assert!(runtime.resolve_with_access("new-host").is_err());
    }

    #[test]
    fn a_host_is_allowed_with_its_approval_only_while_commands_are_reviewed_and_once_the_policy_is_saved() {
        let policy = |enabled, mode| Mutex::new(McpPolicy { enabled, approval_mode: mode, ..Default::default() });
        for refused in [policy(false, ApprovalMode::Ask), policy(true, ApprovalMode::AutoLog)] {
            assert!(allow_reviewed_host(&refused, "id-web", || true, |_| panic!("nothing is saved")).is_err());
            assert!(refused.lock().unwrap().allowed_hosts.is_empty());
        }
        let reviewed = policy(true, ApprovalMode::Ask);
        // A request that has ended allows nothing, also when commands are reviewed again.
        assert!(allow_reviewed_host(&reviewed, "id-web", || false, |_| panic!("nothing is saved")).is_err());
        assert!(allow_reviewed_host(&reviewed, "id-web", || true, |_| Err(AppError::Other("disk full".into()))).is_err());
        assert!(reviewed.lock().unwrap().allowed_hosts.is_empty());
        allow_reviewed_host(&reviewed, "id-web", || true, |next| {
            assert!(next.allowed_hosts.contains("id-web"));
            Ok(())
        })
        .unwrap();
        assert!(reviewed.lock().unwrap().allowed_hosts.contains("id-web"));
    }

    #[test]
    fn revoking_one_database_cancels_only_its_sql_and_pending_review() {
        use crate::session::connect::CancelToken;
        let runtime = McpRuntime::default();
        let first = CancelToken::default();
        let second = CancelToken::default();
        let ssh = CancelToken::default();
        runtime.sql_active.lock().unwrap().insert("sql-1".into(), ("db-1".into(), None, first.clone()));
        runtime.sql_active.lock().unwrap().insert("sql-2".into(), ("db-2".into(), None, second.clone()));
        runtime.records_active.lock().unwrap().insert("ssh-1".into(), ("host-1".into(), ssh.clone()));
        let (sender, receiver) = mpsc::sync_channel(1);
        runtime.pending.lock().unwrap().insert("pending-sql".into(), PendingApproval {
            deadline: InteractionDeadline::after(APPROVAL_TIMEOUT),
            request: McpPendingRequest { id: "pending-sql".into(), database_id: Some("db-1".into()), ..Default::default() },
            decision: sender,
        });
        runtime.cancel_database_sql("db-1");
        assert!(first.is_cancelled());
        assert!(!second.is_cancelled());
        assert!(!ssh.is_cancelled());
        assert!(matches!(receiver.try_recv(), Ok(ApprovalDecision::Deny)));
        assert!(runtime.pending.lock().unwrap().is_empty());
    }

    #[test]
    fn revoking_a_host_does_not_wait_for_an_active_run_lifecycle_lock() {
        let lifecycle = Mutex::new(());
        let _active_run = lifecycle.lock().unwrap();
        let policy = Mutex::new(McpPolicy { enabled: true, allowed_hosts: BTreeSet::from(["web".into()]), approval_mode: ApprovalMode::Ask, ..Default::default() });
        change_host_permission(&policy, "web", false, || {
            let _guard = lifecycle.try_lock().map_err(|_| AppError::Other("an active run owns lifecycle".into()))?;
            Ok(())
        }, |_| Ok(())).unwrap();
        assert!(!policy.lock().unwrap().allowed_hosts.contains("web"));
    }

    #[test]
    fn record_metadata_does_not_expose_notes_or_imported_directive_values(){
        let host:crate::sync::records_v3::HostRecord=serde_json::from_value(json!({"id":"0123456789abcdef","scope":{"kind":"local"},"payload":{"schema":2,"alias":"web","hostname":"example.test","auth":"password","notes":"private-note-sentinel","imported":{"source":"private-source-sentinel","at_ms":1,"unsupported":[{"keyword":"setenv","value":"private-env-sentinel","requires_review":true}]}}})).unwrap();
        let result=record_host_metadata(&host).to_string();
        for private in ["private-note-sentinel","private-source-sentinel","private-env-sentinel"] {assert!(!result.contains(private));}
        assert_eq!(record_host_metadata(&host)["hostname"],"example.test");
    }
    #[test]
    fn rejects_bidi_control_characters_in_commands() {
        assert!(display_safe_command("sudo systemctl status runner"));
        assert!(!display_safe_command("echo safe\u{202e}txt"));
        assert!(!display_safe_command(""));
        assert!(!display_safe_command("echo\0secret"));
    }

    #[test]
    fn exactly_the_tools_that_can_need_a_grant_offer_the_grant_argument() {
        let tools = tool_definitions();
        let offering: Vec<&str> = tools
            .as_array()
            .unwrap()
            .iter()
            .filter(|tool| tool["inputSchema"]["properties"].get("grant").is_some())
            .map(|tool| tool["name"].as_str().unwrap())
            .collect();
        let mut expected = records::GRANT_TOOLS.to_vec();
        let mut offering_sorted = offering.clone();
        expected.sort_unstable();
        offering_sorted.sort_unstable();
        assert_eq!(offering_sorted, expected);
        for tool in tools.as_array().unwrap().iter().filter(|tool| offering.contains(&tool["name"].as_str().unwrap())) {
            assert_eq!(tool["inputSchema"]["properties"]["grant"], records::grant_property(), "{}", tool["name"]);
        }
    }

    #[test]
    fn tmux_tools_use_discovered_ids_and_offer_the_optional_grant() {
        let response = handle_mcp_message(json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})).unwrap();
        let tools = response["result"]["tools"].as_array().unwrap();
        let tool = |name: &str| tools.iter().find(|tool| tool["name"] == name).unwrap();
        for (name, required, read_only, destructive) in [
            ("list_tmux_sessions", json!(["alias"]), true, false),
            ("list_tmux_panes", json!(["alias", "session"]), true, false),
            ("read_tmux_pane", json!(["alias", "target"]), true, false),
            ("create_tmux_session", json!(["alias", "name"]), false, false),
            ("send_tmux_input", json!(["alias", "target", "text"]), false, true),
        ] {
            let tool = tool(name);
            assert_eq!(tool["inputSchema"]["required"], required);
            assert_eq!(tool["inputSchema"]["additionalProperties"], false);
            assert_eq!(tool["inputSchema"]["properties"]["grant"], records::grant_property());
            assert_eq!(tool["annotations"], json!({
                "readOnlyHint": read_only, "destructiveHint": destructive,
                "idempotentHint": read_only, "openWorldHint": true
            }));
        }
        let session = &tool("list_tmux_panes")["inputSchema"]["properties"]["session"];
        assert_eq!(session["required"], json!(["session_id", "session_created", "server"]));
        assert_eq!(session["additionalProperties"], false);
        let read = &tool("read_tmux_pane")["inputSchema"]["properties"];
        let send = &tool("send_tmux_input")["inputSchema"]["properties"];
        assert_eq!(read["target"], send["target"]);
        assert_eq!(read["target"]["required"], json!(["session_id", "session_created", "server", "window_id", "pane_id"]));
        assert_eq!(read["target"]["additionalProperties"], false);
        assert_eq!(read["lines"]["minimum"], 1);
        assert_eq!(read["lines"]["maximum"], 1000);
        assert_eq!(read["lines"]["default"], 100);
        assert_eq!(send["enter"]["default"], false);
        assert_eq!(send["text"]["maxLength"], 1024);
    }

    #[test]
    fn tool_list_marks_ssh_exec_as_destructive_and_not_read_only() {
        let tools = tool_definitions();
        let run = tools
            .as_array()
            .unwrap()
            .iter()
            .find(|tool| tool["name"] == "ssh_exec")
            .unwrap();
        assert_eq!(run["annotations"]["readOnlyHint"], false);
        assert_eq!(run["annotations"]["destructiveHint"], true);
    }

    #[test]
    fn sudo_tool_requires_a_command_and_cannot_accept_a_password() {
        let tools = tool_definitions();
        let sudo = tools.as_array().unwrap().iter().find(|tool| tool["name"] == "ssh_sudo_exec").expect("sudo tool is listed");
        assert_eq!(sudo["inputSchema"]["required"], json!(["alias", "command"]));
        assert!(sudo["inputSchema"]["properties"].get("password").is_none());
        assert_eq!(sudo["annotations"]["destructiveHint"], true);
    }

    #[test]
    fn tool_list_exposes_single_file_scp_in_both_directions() {
        let tools = tool_definitions();
        for name in ["scp_upload", "scp_download"] {
            let tool = tools.as_array().unwrap().iter().find(|tool| tool["name"] == name).expect("SCP tool is listed");
            assert_eq!(tool["annotations"]["destructiveHint"], true);
            assert_eq!(tool["annotations"]["readOnlyHint"], false);
            assert_eq!(tool["inputSchema"]["required"], json!(["alias", "local_path", "remote_path"]));
        }
    }

    #[test]
    fn transfer_limit_defaults_for_old_policy_and_changes_only_after_persistence() {
        let old: McpPolicy = serde_json::from_str(r#"{"enabled":true}"#).unwrap();
        assert_eq!(transfer_limit_mib(&old), 1024);
        let policy = Mutex::new(old);
        assert!(change_transfer_limit(&policy, 0, |_| panic!("invalid limit must not persist")).is_err());
        assert!(change_transfer_limit(&policy, 2048, |_| Err(AppError::Other("disk full".into()))).is_err());
        assert_eq!(transfer_limit_mib(&policy.lock().unwrap()), 1024);
        change_transfer_limit(&policy, 2048, |_| Ok(())).unwrap();
        assert_eq!(transfer_limit_mib(&policy.lock().unwrap()), 2048);
    }

    #[test]
    fn initialize_advertises_tools_capability() {
        let response = handle_mcp_message(json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": { "protocolVersion": MCP_PROTOCOL_VERSION }
        }))
        .unwrap();
        assert_eq!(response["result"]["protocolVersion"], MCP_PROTOCOL_VERSION);
        assert_eq!(response["result"]["serverInfo"]["name"], "lunport");
        assert!(response["result"]["capabilities"]["tools"].is_object());
    }

}

#[cfg(test)]
#[path = "mcp/deployment_audit_tests.rs"]
pub(crate) mod deployment_audit_tests;
