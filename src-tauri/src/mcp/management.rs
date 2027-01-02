//! Public connection creation always needs native consent; key verification never grants AI access.
use super::*;
use crate::session::{
    connect::{CancelToken, Connector},
    protocol::HostQuery,
};
use crate::sync::{
    env::SyncEnv,
    record_groups, record_library, record_repository as repo, record_runtime,
    records_v3::{AuthKind, HostPayload, HostScope, SyncStateV3},
    transports::{self, TransportKind},
};

fn port() -> u16 {
    22
}
fn auth() -> AuthKind {
    AuthKind::Password
}
fn keepalive() -> u32 {
    30
}
fn missed() -> u32 {
    3
}
fn timeout() -> u32 {
    15
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateInput {
    alias: String,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    aws_ssm: Option<AwsInput>,
    #[serde(default = "port")]
    port: u16,
    #[serde(default)]
    user: String,
    #[serde(default = "auth")]
    auth: AuthKind,
    #[serde(default)]
    key_id: Option<String>,
    #[serde(default)]
    group_id: Option<String>,
    #[serde(default)]
    jump: Vec<String>,
    #[serde(default = "keepalive")]
    keepalive_secs: u32,
    #[serde(default = "missed")]
    keepalive_max_missed: u32,
    #[serde(default = "timeout")]
    connect_timeout_secs: u32,
    #[serde(default)]
    tags: Vec<String>,
}

/// An EC2 instance reached through Session Manager. The route syncs with the host; the profile is this computer's choice.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AwsInput {
    account_id: String,
    region: String,
    instance: String,
    #[serde(default)]
    profile: Option<String>,
}

const AWS_PROFILE: &str = "AWS profile (this computer)";

impl AwsInput {
    fn checked(&self) -> Result<(), String> {
        crate::aws::validate_target(&self.account_id, &self.region, &self.instance)?;
        self.profile.as_deref().map_or(Ok(()), crate::aws::validate_profile)
    }

    fn kind(&self) -> TransportKind {
        TransportKind::AwsSsm { account_id: self.account_id.clone(), region: self.region.clone(), instance: self.instance.clone() }
    }

    fn hostname(&self) -> String {
        crate::aws::hostname(&self.account_id, &self.region, &self.instance)
    }

    /// The profile this computer would use for the instance: the one given, else the one it already uses, else its only SSO profile
    /// for the account.
    fn profile(&self) -> ProfileChoice {
        let bound = crate::aws::bound_profile(&self.account_id, &self.region, &self.instance).ok();
        let chosen = self.profile.clone().or_else(|| bound.clone()).or_else(|| crate::aws::only_sso_profile(&self.account_id));
        ProfileChoice { bound, chosen }
    }

    /// Asks AWS whether the profile belongs to the route's account, as the host editor does before it saves.
    fn verify(&self, profile: &str) -> Result<(), String> {
        if crate::aws::identity(profile, &self.region)?.account_id != self.account_id {
            return Err("The AWS profile belongs to another AWS account.".into());
        }
        Ok(())
    }
}

/// An instance's profile on this computer, now and after the change.
struct ProfileChoice {
    bound: Option<String>,
    chosen: Option<String>,
}

impl ProfileChoice {
    /// The profile to save, when it is not the one in use already.
    fn change(&self) -> Option<&str> {
        self.chosen.as_deref().filter(|_| self.chosen != self.bound)
    }

    fn row(&self) -> (String, String) {
        let value = match (&self.bound, &self.chosen) {
            (Some(old), Some(new)) if old != new => format!("{old} → {new}"),
            (_, Some(profile)) => profile.clone(),
            (_, None) => "None yet; choose one in the host editor before connecting".into(),
        };
        (AWS_PROFILE.into(), value)
    }

    /// Saves the choice once its host is saved, and says what the client should know about it.
    fn bind(&self, aws: &AwsInput) -> String {
        match (self.change(), &self.chosen) {
            (Some(profile), _) => match crate::aws::bind(&aws.account_id, &aws.region, &aws.instance, profile) {
                Ok(()) => String::new(),
                Err(error) => format!(" {error} Choose the profile in Lunport's host editor before connecting."),
            },
            (None, Some(_)) => String::new(),
            (None, None) => " This computer has no AWS profile for the instance yet; the user chooses one in Lunport's host editor before connecting.".into(),
        }
    }
}

/// The row of a change that older versions of Lunport cannot read.
pub(super) fn format_row(before: &SyncStateV3, after: &SyncStateV3) -> Option<(String, String)> {
    (after.version > before.version).then(|| ("Library format".into(), "Upgraded; older versions of Lunport cannot open this library afterwards".into()))
}

fn payload(input: &Value) -> Result<(HostPayload, Option<AwsInput>), String> {
    let p:CreateInput=serde_json::from_value(input.clone()).map_err(|_|"Provide public connection settings only. Passwords, private keys, host-key pins and unknown fields are not accepted.".to_string())?;
    let hostname = match (p.hostname, &p.aws_ssm) {
        (Some(hostname), None) => hostname,
        (None, Some(aws)) => {
            aws.checked()?;
            aws.hostname()
        }
        _ => return Err("Provide either hostname or aws_ssm.".into()),
    };
    if p.alias.len() > 128
        || hostname.len() > 255
        || p.user.len() > 128
        || p.tags.len() > 32
        || p.tags.iter().any(|t| t.chars().count() > 64)
        || p.auth != AuthKind::Key && p.key_id.is_some()
    {
        return Err("Connection fields exceed their limits or the key reference does not match the authentication method.".into());
    }
    let payload = HostPayload {
        schema: if p.group_id.is_some() { 3 } else { 2 },
        alias: p.alias,
        hostname,
        port: p.port,
        user: p.user,
        auth: p.auth,
        key_id: p.key_id,
        group_id: p.group_id,
        inherit: vec![],
        jump: p.jump,
        keepalive_secs: p.keepalive_secs,
        keepalive_max_missed: p.keepalive_max_missed,
        connect_timeout_secs: p.connect_timeout_secs,
        host_key: None,
        tags: p.tags,
        notes: String::new(),
        imported: None,
    };
    Ok((payload, p.aws_ssm))
}
/// The key as the window names it: its name and fingerprint, never its material.
fn key_label(state: &SyncStateV3, key_id: Option<&str>) -> String {
    key_id
        .map(|id| {
            repo::resolve_key(state, id)
                .ok()
                .and_then(|k| k.public)
                .map(|p| format!("{} · {}", p.name, p.fingerprint))
                .unwrap_or_else(|| format!("Unavailable key ({id})"))
        })
        .unwrap_or_else(|| "None".into())
}

/// The chain a connection to `id` takes, hop by hop.
pub(super) fn route_label(state: &SyncStateV3, id: &str) -> Result<String, String> {
    Ok(repo::resolve_host_chain(state, id)
        .map_err(|e| e.to_string())?
        .iter()
        .map(|v| {
            format!(
                "{}@{}:{} ({})",
                if v.effective_payload.user.is_empty() { "OS username" } else { &v.effective_payload.user },
                v.effective_payload.hostname,
                v.effective_payload.port,
                v.host.payload.alias
            )
        })
        .collect::<Vec<_>>()
        .join(" → "))
}

fn candidate(
    state: &SyncStateV3,
    id: &str,
    payload: &HostPayload,
    kind: Option<&TransportKind>,
    now: u64,
) -> Result<(SyncStateV3, McpHostProposal), String> {
    let scope = match payload.group_id.as_deref() {
        Some(id) => record_library::group_scope(state, id),
        None => record_library::creation_scope(state),
    }
    .map_err(|e| e.to_string())?;
    let promoted=record_groups::promote_for_host(state,&scope,payload,false,now).map_err(|_|"This connection requires a format upgrade. Confirm that upgrade in Lunport first, then retry create_host.".to_string())?;
    let mut next = repo::create_host(&promoted, id, scope.clone(), payload.clone(), now)
        .map_err(|e| e.to_string())?;
    let host = repo::get_host(&next, id).map_err(|e| e.to_string())?;
    transports::validate_host(&host, kind)?;
    let mut route_rows = Vec::new();
    if let Some(kind) = kind {
        let transport = transports::HostTransport { host_id: id.into(), kind: kind.clone() };
        route_rows = transport_rows(None, Some(&transport));
        next = transports::set(&next, id, None, Some(transport), now).map_err(transports::refusal)?;
        route_rows.extend(format_row(state, &next));
    }
    let key = key_label(state, payload.key_id.as_deref());
    let groups = record_groups::list_groups(state).map_err(|e| e.to_string())?;
    let group = payload
        .group_id
        .as_deref()
        .and_then(|id| groups.iter().find(|g| g.group.id == id))
        .map(|g| format!("{} ({})", g.group.payload.name, g.group.id))
        .unwrap_or_else(|| "Ungrouped".into());
    let route = route_label(&next, id)?;
    let p = &host.effective_payload;
    let mut settings = vec![
                (
                    "Storage".into(),
                    match &scope {
                        HostScope::Space { space_id } => format!("Synced library ({space_id})"),
                        HostScope::Local => "This device's library".into(),
                    },
                ),
                ("Alias".into(), p.alias.clone()),
                ("Hostname".into(), p.hostname.clone()),
                ("Port".into(), p.port.to_string()),
                (
                    "Username".into(),
                    if p.user.is_empty() {
                        "OS username".into()
                    } else {
                        p.user.clone()
                    },
                ),
                ("Authentication".into(), format!("{:?}", p.auth)),
                ("SSH key".into(), key),
                ("Group".into(), group),
                ("Route".into(), route),
                (
                    "Keepalive interval / missed".into(),
                    format!("{} s / {}", p.keepalive_secs, p.keepalive_max_missed),
                ),
                (
                    "Connect timeout".into(),
                    format!("{} s", p.connect_timeout_secs),
                ),
                ("Tags".into(), p.tags.join(", ")),
            ];
    settings.extend(route_rows);
    Ok((next, McpHostProposal { kind: proposal_kinds::CREATE_HOST.into(), settings }))
}

pub(super) struct Active<'a> {
    runtime: &'a McpRuntime,
    id: String,
}
impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.runtime.records_active.lock().unwrap().remove(&self.id);
    }
}
pub(super) fn active<'a>(
    runtime: &'a McpRuntime,
    context: &mut RequestContext,
    host: &str,
    cancel: &CancelToken,
) -> Result<Active<'a>, String> {
    if context.id.is_empty() {
        context.id = format!(
            "management-{}",
            runtime.next_request_id.fetch_add(1, Ordering::Relaxed)
        );
    }
    let mut active = runtime.records_active.lock().unwrap();
    if active.contains_key(&context.id) {
        return Err("Duplicate MCP request id.".into());
    }
    active.insert(context.id.clone(), (host.into(), cancel.clone()));
    Ok(Active {
        runtime,
        id: context.id.clone(),
    })
}
pub(super) fn live(runtime: &McpRuntime, mode: ApprovalMode, cancel: &CancelToken) -> Result<(), String> {
    if cancel.is_cancelled() {
        return Err("MCP request was canceled.".into());
    }
    let policy = runtime.policy.lock().unwrap();
    if !policy.enabled || policy.approval_mode != mode {
        return Err("MCP policy changed; request approval again.".into());
    }
    Ok(())
}

/// What saving the host `id` of `state` means for AI clients under `policy`.
fn new_host_access(state: &SyncStateV3, policy: &McpPolicy, id: &str) -> McpNewHostAccess {
    let host = repo::get_host(state, id).ok();
    McpNewHostAccess {
        allowed: host.as_ref().is_some_and(|host| permissions::record_allowed(policy, state, host)),
        group: host.as_ref().and_then(|host| permissions::allowing_group(policy, state, host)),
        mode: policy.approval_mode,
    }
}

/// Where a host leads an AI client that may use it: every hop to it and the host itself, each with its own settings, what
/// its Groups make of them and its transport. The words the window shows for a route leave out a hop's transport.
#[derive(Debug, PartialEq, Eq)]
struct Reached(Vec<Hop>);

#[derive(Debug, PartialEq, Eq)]
struct Hop {
    id: String,
    payload: HostPayload,
    effective: HostPayload,
    transport: Option<TransportKind>,
}

fn reached(state: &SyncStateV3, id: &str) -> Result<Reached, String> {
    let chain = repo::resolve_host_chain(state, id).map_err(|e| e.to_string())?;
    Ok(Reached(
        chain
            .into_iter()
            .map(|hop| Hop {
                transport: transports::get(state, &hop.host.id).map(|transport| transport.kind),
                id: hop.host.id,
                payload: hop.host.payload,
                effective: hop.effective_payload,
            })
            .collect(),
    ))
}

/// Lets AI clients use the host the person approved with access, when it is saved as they approved it, each command is
/// still reviewed and the request has not ended meanwhile.
fn allow_saved(env: &SyncEnv, runtime: &McpRuntime, id: &str, approved: &Reached, cancel: &CancelToken) -> Result<(), String> {
    // No edit of the library, by a person or by a sync, comes between this reading of the host and the policy's change.
    let _lifecycle = env.runtime.lifecycle.lock().unwrap();
    let state = record_runtime::snapshot(env).map_err(|e| e.to_string())?.0;
    if reached(&state, id)? != *approved {
        return Err("The host changed after it was saved.".into());
    }
    // The client is not told where this computer keeps its settings, or why the system refused to write them.
    let persist = |policy: &McpPolicy| {
        runtime.persist(policy).map_err(|_| AppError::Other("Lunport could not save its AI access settings.".into()))
    };
    allow_reviewed_host(&runtime.policy, id, || !cancel.is_cancelled(), persist).map_err(|e| e.to_string())
}

/// The library and the AI access the answer about a saved host describes: those of one moment, with no edit of the library
/// between the two readings.
fn saved_now(env: &SyncEnv, runtime: &McpRuntime) -> Result<(SyncStateV3, McpPolicy), String> {
    let _lifecycle = env.runtime.lifecycle.lock().unwrap();
    let state = record_runtime::snapshot(env).map_err(|e| e.to_string())?.0;
    let policy = runtime.policy.lock().unwrap().clone();
    Ok((state, policy))
}

/// Whether AI clients can use the saved host now.
fn usable(policy: &McpPolicy, state: &SyncStateV3, host: &repo::HostView) -> bool {
    policy.enabled && permissions::record_allowed(policy, state, host)
}

/// What the client is told about the host it proposed, once it is saved. `refused`: why the access the person gave with
/// their answer was not saved. `allowed`: whether the client can use the host now, and `through_group` whether a Group
/// makes it so.
fn saved_message(refused: Option<&str>, allowed: bool, with_access: bool, through_group: bool) -> String {
    const DETAILS: &str = "The user can allow it in the host's details in Lunport.";
    let reason = refused.map(|error| error.trim_end_matches('.'));
    match (reason, allowed) {
        (Some(reason), false) => format!("Host saved, but AI access could not be allowed: {reason}. {DETAILS}"),
        (None, false) => format!("Host saved. AI clients cannot use it yet. {DETAILS}"),
        (None, true) if with_access => "Host saved, and the user allowed AI clients to use it.".into(),
        (reason, true) => {
            let through = if through_group { " through an allowed Group" } else { "" };
            // Usable all the same: the person's own choice for the host is what was not saved.
            let unsaved = reason.map(|reason| format!(" The access the user chose for the host itself was not saved: {reason}.")).unwrap_or_default();
            format!("Host saved. AI clients can use it{through}.{unsaved}")
        }
    }
}

pub(super) fn create(
    env: &SyncEnv,
    runtime: &McpRuntime,
    input: &Value,
    mut context: RequestContext,
    cancel: &CancelToken,
    approve: &(dyn Fn(&McpPendingRequest) -> ApprovalDecision + Sync),
) -> Result<Value, String> {
    let policy = runtime.policy.lock().unwrap().clone();
    if !policy.enabled {
        return Err("MCP access is disabled.".into());
    }
    let (payload, aws) = payload(input)?;
    let kind = aws.as_ref().map(AwsInput::kind);
    let profile = aws.as_ref().map(AwsInput::profile);
    let id = crate::sync::record_commands::new_host_id().map_err(|e| e.to_string())?;
    let state = record_runtime::snapshot(env).map_err(|e| e.to_string())?.0;
    let (candidate_state, mut proposal) = candidate(&state, &id, &payload, kind.as_ref(), env.now())?;
    let profile_row = profile.as_ref().map(ProfileChoice::row);
    proposal.settings.extend(profile_row.clone());
    let access = new_host_access(&candidate_state, &policy, &id);
    let access_row = |access: &McpNewHostAccess| ("AI access".to_string(), if access.allowed { "Allowed by existing Group permission" } else { "Not allowed" }.to_string());
    proposal.settings.push(access_row(&access));
    // Every hop to the host, as the request shows it to the person.
    let approved = reached(&candidate_state, &id)?;
    let _active = active(runtime, &mut context, &id, cancel)?;
    live(runtime, policy.approval_mode, cancel)?;
    let request = McpPendingRequest {
        host_proposal: Some(proposal.clone()),
        new_host_access: Some(access.clone()),
        id: context.id.clone(),
        alias: payload.alias.clone(),
        host_id: Some(id.clone()),
        hostname: Some(payload.hostname.clone()),
        user: Some(payload.user.clone()),
        port: Some(payload.port.to_string()),
        requested_by: context.requested_by.clone(),
        requester_id: context.requester_id.clone(),
        client_info: context.client_info.clone(),
        requested_at_ms: unix_ms(),
        ..Default::default()
    };
    let mut decision = None;
    let result = (|| {
        // Saving connection data is never covered by Auto-log's execution permission.
        let decided = approve(&request);
        decision = Some(decided);
        let with_access = match decided {
            ApprovalDecision::Allow => false,
            ApprovalDecision::AllowWithAccess if access.offers_access() => true,
            // An answer the window did not offer approves nothing.
            ApprovalDecision::AllowWithAccess => return Err("AI access cannot be allowed with this request. Request creation again.".into()),
            ApprovalDecision::TimedOut => return Err("Host creation approval timed out.".into()),
            ApprovalDecision::Cancel => return Err("Host creation was canceled.".into()),
            ApprovalDecision::Deny => return Err("Host creation was denied.".into()),
        };
        if let Some((aws, profile)) = aws.as_ref().zip(profile.as_ref().and_then(ProfileChoice::change)) {
            aws.verify(profile)?;
        }
        live(runtime, policy.approval_mode, cancel)?;
        crate::sync::record_commands::edit_records(env,|state,now|{
            live(runtime,policy.approval_mode,cancel).map_err(AppError::Other)?;
            let (next,mut current)=candidate(state,&id,&payload,kind.as_ref(),now).map_err(AppError::Other)?;
            current.settings.extend(profile_row.clone());
            let current_policy = runtime.policy.lock().unwrap().clone();
            let current_access = new_host_access(&next, &current_policy, &id);
            current.settings.push(access_row(&current_access));
            // A host that is allowed with the answer is saved only as it was shown, hop by hop: the route's words leave out
            // what a hop's transport is.
            let moved = with_access && reached(&next, &id).map_err(AppError::Other)? != approved;
            if current!=proposal || current_access!=access || moved{return Err(AppError::Other("Connection settings or storage changed while awaiting approval. Request creation again.".into()));}
            Ok(next)
        }).map_err(|e|e.to_string())?;
        let note = aws.as_ref().zip(profile.as_ref()).map(|(aws, profile)| profile.bind(aws)).unwrap_or_default();
        // The host is saved. Access the person gave with their answer is saved after it, for the host as they approved it.
        let refused = with_access.then(|| allow_saved(env, runtime, &id, &approved, cancel)).and_then(Result::err);
        // The answer is read after both, so that it says what is saved now.
        let (state, policy) = saved_now(env, runtime)?;
        let host = repo::get_host(&state, &id).map_err(|e| e.to_string())?;
        let allowed = usable(&policy, &state, &host);
        let said = saved_message(refused.as_deref(), allowed, with_access, permissions::allowing_group(&policy, &state, &host).is_some());
        Ok(
            json!({"host":records::metadata(&state,&host)?,"ai_access_allowed":allowed,"message":format!("{said} Server trust is still verified separately.{note}")}),
        )
    })();
    runtime.record(McpAuditEntry {
        at_ms: request.requested_at_ms,
        completed_at_ms: unix_ms(),
        id: context.id,
        client: "mcp".into(),
        host_id: Some(id),
        alias: payload.alias,
        mode: policy.approval_mode,
        requested_by: context.requested_by,
        requester_id: context.requester_id,
        client_info: context.client_info,
        outcome: if result.is_ok() {
            "host_created"
        } else {
            "host_creation_not_completed"
        }
        .into(),
        review: decision.and_then(activity::review_of),
        stop: result.as_ref().err().map(|error: &String| activity::stop_for(error, decision, None, runtime.withdrawn(policy.approval_mode, cancel))),
        ..Default::default()
    });
    result
}

const PUBLIC_ONLY: &str = "Provide public connection settings only. Passwords, private keys, host-key pins and unknown fields are not accepted.";
const HOST_CHANGED: &str = "The host changed while the request was open; read it again and retry.";
const PIN_CLEARED: &str = "pinned → verified again at the next connection";

/// What `update_host` may change: every field optional, replacing that field only.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateInput {
    alias: String,
    #[serde(default)]
    new_alias: Option<String>,
    #[serde(default)]
    hostname: Option<String>,
    #[serde(default)]
    port: Option<u16>,
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    auth: Option<AuthKind>,
    #[serde(default)]
    key_id: Option<String>,
    #[serde(default)]
    jump: Option<Vec<String>>,
    #[serde(default)]
    keepalive_secs: Option<u32>,
    #[serde(default)]
    keepalive_max_missed: Option<u32>,
    #[serde(default)]
    connect_timeout_secs: Option<u32>,
    #[serde(default)]
    tags: Option<Vec<String>>,
}

impl UpdateInput {
    fn checked(input: &Value) -> Result<UpdateInput, String> {
        let p: UpdateInput = serde_json::from_value(input.clone()).map_err(|_| PUBLIC_ONLY.to_string())?;
        if p.new_alias.is_none()
            && p.hostname.is_none()
            && p.port.is_none()
            && p.user.is_none()
            && p.auth.is_none()
            && p.key_id.is_none()
            && p.jump.is_none()
            && p.keepalive_secs.is_none()
            && p.keepalive_max_missed.is_none()
            && p.connect_timeout_secs.is_none()
            && p.tags.is_none()
        {
            return Err("Provide at least one setting to change.".into());
        }
        if p.new_alias.as_ref().is_some_and(|a| a.len() > 128)
            || p.hostname.as_ref().is_some_and(|h| h.len() > 255)
            || p.user.as_ref().is_some_and(|u| u.len() > 128)
            || p.tags.as_ref().is_some_and(|t| t.len() > 32 || t.iter().any(|t| t.chars().count() > 64))
        {
            return Err("Connection fields exceed their limits or the key reference does not match the authentication method.".into());
        }
        Ok(p)
    }

    /// The host's own payload with these changes applied; a field the host inherited from its Group becomes its own.
    fn apply(&self, mut payload: HostPayload) -> Result<HostPayload, String> {
        use crate::sync::records_v3::InheritedField;
        fn own(payload: &mut HostPayload, field: InheritedField) {
            payload.inherit.retain(|f| *f != field);
        }
        if let Some(alias) = &self.new_alias {
            payload.alias = alias.clone();
        }
        if let Some(hostname) = &self.hostname {
            payload.hostname = hostname.clone();
        }
        if let Some(port) = self.port {
            payload.port = port;
            own(&mut payload, InheritedField::Port);
        }
        if let Some(user) = &self.user {
            payload.user = user.clone();
            own(&mut payload, InheritedField::User);
        }
        if self.auth.is_some() || self.key_id.is_some() {
            own(&mut payload, InheritedField::Authentication);
        }
        if let Some(auth) = self.auth {
            payload.auth = auth;
            if auth != AuthKind::Key {
                payload.key_id = None;
            }
        }
        if let Some(key_id) = &self.key_id {
            payload.key_id = Some(key_id.clone());
        }
        if payload.auth != AuthKind::Key && payload.key_id.is_some() {
            return Err("Connection fields exceed their limits or the key reference does not match the authentication method.".into());
        }
        if let Some(jump) = &self.jump {
            payload.jump = jump.clone();
            own(&mut payload, InheritedField::Jump);
        }
        if let Some(secs) = self.keepalive_secs {
            payload.keepalive_secs = secs;
            own(&mut payload, InheritedField::KeepaliveSecs);
        }
        if let Some(missed) = self.keepalive_max_missed {
            payload.keepalive_max_missed = missed;
            own(&mut payload, InheritedField::KeepaliveMaxMissed);
        }
        if let Some(secs) = self.connect_timeout_secs {
            payload.connect_timeout_secs = secs;
            own(&mut payload, InheritedField::ConnectTimeoutSecs);
        }
        if let Some(tags) = &self.tags {
            payload.tags = tags.clone();
        }
        Ok(payload)
    }
}

/// The host `alias` names, by id or by exact alias, as `get_host` finds it.
pub(super) fn find_host(state: &SyncStateV3, alias: &str) -> Result<repo::HostView, String> {
    repo::get_host(state, alias)
        .or_else(|_| repo::find_by_alias(state, alias))
        .map_err(|e| e.to_string())
}

/// Where an inherited value came from, for the window: `(from Group <name>)`, or `(Group default)` when no Group sets it.
fn inherited_note(state: &SyncStateV3, before: &repo::HostView, field: &str) -> String {
    match before.inherited_from.get(field) {
        None => String::new(),
        Some(from) if from == "default" => " (Group default)".into(),
        Some(from) => {
            let name = record_groups::list_groups(state)
                .ok()
                .and_then(|groups| groups.into_iter().find(|g| &g.group.id == from).map(|g| g.group.payload.name))
                .unwrap_or_else(|| from.clone());
            format!(" (from Group {name})")
        }
    }
}

/// The rows of a change: every field whose effective value differs, as `old → new`.
fn changed_rows(state: &SyncStateV3, next: &SyncStateV3, before: &repo::HostView, after: &repo::HostView) -> Result<Vec<(String, String)>, String> {
    let (b, a) = (&before.effective_payload, &after.effective_payload);
    let user = |u: &str| if u.is_empty() { "OS username".to_string() } else { u.to_string() };
    let mut rows = Vec::new();
    let mut row = |label: &str, field: &str, old: String, new: String| {
        if old != new {
            rows.push((label.to_string(), format!("{old}{} → {new}", inherited_note(state, before, field))));
        }
    };
    row("Alias", "", b.alias.clone(), a.alias.clone());
    row("Hostname", "", b.hostname.clone(), a.hostname.clone());
    row("Port", "port", b.port.to_string(), a.port.to_string());
    row("Username", "user", user(&b.user), user(&a.user));
    row("Authentication", "authentication", format!("{:?}", b.auth), format!("{:?}", a.auth));
    row("SSH key", "authentication", key_label(state, b.key_id.as_deref()), key_label(next, a.key_id.as_deref()));
    // The route is a row only when the jump hosts change: the chain's label repeats the destination's own address, which has its rows.
    if b.jump != a.jump {
        row("Route", "jump", route_label(state, &before.host.id)?, route_label(next, &after.host.id)?);
    }
    row("Keepalive interval / missed", "keepalive_secs", format!("{} s / {}", b.keepalive_secs, b.keepalive_max_missed), format!("{} s / {}", a.keepalive_secs, a.keepalive_max_missed));
    row("Connect timeout", "connect_timeout_secs", format!("{} s", b.connect_timeout_secs), format!("{} s", a.connect_timeout_secs));
    row("Tags", "", b.tags.join(", "), a.tags.join(", "));
    Ok(rows)
}

/// The state with the change applied, the rows the window shows, and whether the pinned server key goes with the old address.
fn update_candidate(state: &SyncStateV3, before: &repo::HostView, changes: &UpdateInput, now: u64) -> Result<(SyncStateV3, McpHostProposal, bool), String> {
    if before.group_error.is_some() {
        return Err("Host Group inheritance needs review.".into());
    }
    let payload = changes.apply(before.host.payload.clone())?;
    let next = repo::update_host(state, &before.host.id, &before.revision, payload, now).map_err(|e| e.to_string())?;
    let after = repo::get_host(&next, &before.host.id).map_err(|e| e.to_string())?;
    let route = transports::get(&next, &before.host.id);
    transports::validate_host(&after, route.as_ref().map(|route| &route.kind))?;
    let mut rows = changed_rows(state, &next, before, &after)?;
    if rows.is_empty() {
        return Err("Nothing would change.".into());
    }
    let pin_cleared = before.host.payload.host_key.is_some() && after.host.payload.host_key.is_none();
    if pin_cleared {
        rows.push(("Server key".into(), PIN_CLEARED.into()));
    }
    Ok((next, McpHostProposal { kind: proposal_kinds::UPDATE_HOST.into(), settings: rows }, pin_cleared))
}

/// `update_host`: a permitted host's connection settings, changed with the person's consent.
pub(super) fn update(
    env: &SyncEnv,
    runtime: &McpRuntime,
    input: &Value,
    mut context: RequestContext,
    cancel: &CancelToken,
    approve: &(dyn Fn(&McpPendingRequest) -> ApprovalDecision + Sync),
) -> Result<Value, String> {
    let policy = runtime.policy.lock().unwrap().clone();
    if !policy.enabled {
        return Err("MCP access is disabled.".into());
    }
    let changes = UpdateInput::checked(input)?;
    let state = record_runtime::snapshot(env).map_err(|e| e.to_string())?.0;
    let before = find_host(&state, &changes.alias)?;
    let id = before.host.id.clone();
    permissions::ensure_record(&policy, &state, &id)?;
    let (candidate_state, proposal, pin_cleared) = update_candidate(&state, &before, &changes, env.now())?;
    let after = repo::get_host(&candidate_state, &id).map_err(|e| e.to_string())?;
    let _active = active(runtime, &mut context, &id, cancel)?;
    live(runtime, policy.approval_mode, cancel)?;
    let request = McpPendingRequest {
        host_proposal: Some(proposal.clone()),
        id: context.id.clone(),
        alias: before.host.payload.alias.clone(),
        host_id: Some(id.clone()),
        hostname: Some(after.effective_payload.hostname.clone()),
        user: Some(after.effective_payload.user.clone()),
        port: Some(after.effective_payload.port.to_string()),
        requested_by: context.requested_by.clone(),
        requester_id: context.requester_id.clone(),
        client_info: context.client_info.clone(),
        requested_at_ms: unix_ms(),
        ..Default::default()
    };
    let mut decision = None;
    let result = (|| {
        // Saving connection data is never covered by Auto-log's execution permission.
        let decided = approve(&request);
        decision = Some(decided);
        match decided {
            ApprovalDecision::Allow => {}
            ApprovalDecision::TimedOut => return Err("Host update approval timed out.".into()),
            ApprovalDecision::Cancel => return Err("Host update was canceled.".into()),
            ApprovalDecision::Deny | ApprovalDecision::AllowWithAccess => return Err("Host update was denied.".into()),
        }
        live(runtime, policy.approval_mode, cancel)?;
        crate::sync::record_commands::edit_records(env, |state, now| {
            live(runtime, policy.approval_mode, cancel).map_err(AppError::Other)?;
            let current = repo::get_host(state, &id).map_err(|e| AppError::Other(e.to_string()))?;
            if current.revision != before.revision {
                return Err(AppError::Other(HOST_CHANGED.into()));
            }
            let current_policy = runtime.policy.lock().unwrap().clone();
            permissions::ensure_record(&current_policy, state, &id).map_err(AppError::Other)?;
            let (next, again, _) = update_candidate(state, &current, &changes, now).map_err(AppError::Other)?;
            if again != proposal {
                return Err(AppError::Other(HOST_CHANGED.into()));
            }
            Ok(next)
        })
        .map_err(|e| e.to_string())?;
        let state = record_runtime::snapshot(env).map_err(|e| e.to_string())?.0;
        let saved = repo::get_host(&state, &id).map_err(|e| e.to_string())?;
        let message = if pin_cleared { "Host saved. Its server key is no longer pinned; run verify_host_key before relying on it." } else { "Host saved." };
        Ok(json!({"host": records::metadata(&state, &saved)?, "message": message}))
    })();
    runtime.record(McpAuditEntry {
        at_ms: request.requested_at_ms,
        completed_at_ms: unix_ms(),
        id: context.id,
        client: "mcp".into(),
        host_id: Some(id),
        alias: before.host.payload.alias.clone(),
        mode: policy.approval_mode,
        requested_by: context.requested_by,
        requester_id: context.requester_id,
        client_info: context.client_info,
        outcome: if result.is_ok() { "host_updated" } else { "host_update_not_completed" }.into(),
        review: decision.and_then(activity::review_of),
        stop: result.as_ref().err().map(|error: &String| activity::stop_for(error, decision, None, runtime.withdrawn(policy.approval_mode, cancel))),
        ..Default::default()
    });
    result
}

const OTHER_ROUTE: &str = "This host uses AWS Session Manager. Remove its transport before setting a Google Cloud IAP one, or pass aws_ssm to change it.";
const AWS_ONLY: &str = "Pass aws_ssm without the Google Cloud IAP settings.";
const AWS_ADDRESS: &str = "Provide the hostname this host is reached at without AWS Session Manager.";
const TRANSPORT_CHANGED: &str = "The transport changed while the request was open; read it again and retry.";
const TRANSPORT_ONLY: &str = "Provide the transport's settings only: project, zone, instance, interface, google_cloud_profile, account, os_login and pam, or aws_ssm with account_id, region, instance and profile.";

/// `null` and an absent field apart: `None` absent, `Some(None)` given as null.
pub(super) fn given<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// The Google Cloud profile a client names for a record that has `before`, trimmed; null is the default one. A name this computer has no
/// gcloud folder for is refused here, before the person is asked.
pub(super) fn named_profile(name: Option<&str>, before: Option<&str>) -> Result<Option<String>, String> {
    use crate::gcp::auth::AuthError;
    use crate::gcp::profiles::{validate_name, Profiles};
    const PROPOSE_PROFILE: &str = "You can also propose its folder with set_google_cloud_profile.";
    let Some(name) = name.map(str::trim) else { return Ok(None) };
    validate_name(name)?;
    if before != Some(name) {
        Profiles::of_this_computer().dir(Some(name)).map_err(|error| match error {
            AuthError::ProfileNotSetUp { .. } | AuthError::ProfileFolderMissing { .. } => format!("{error} {PROPOSE_PROFILE}"),
            error => error.to_string(),
        })?;
    }
    Ok(Some(name.to_string()))
}

/// Who a record's Google calls are made as, as the windows name it: the account, and the profile it is in unless that is the default one.
pub(super) fn google_label(google: &crate::gcp::GoogleIdentity) -> String {
    match (&google.profile, &google.account) {
        (None, None) => "gcloud's active account".into(),
        _ => google.label(),
    }
}

/// A Privileged Access Manager check as a client sends it, for a host's transport or a saved database.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PamInput {
    entitlements: Vec<String>,
    #[serde(default)]
    location: Option<String>,
    #[serde(default)]
    duration_minutes: Option<u32>,
}

impl PamInput {
    /// The check as it would be saved in place of `stored`: the entitlements given, the location given or `global`, and the grant length
    /// given, else `stored`'s, else 30 minutes.
    pub(super) fn merged(&self, stored: Option<crate::sync::transports::PamCheck>) -> crate::sync::transports::PamCheck {
        crate::sync::transports::PamCheck {
            entitlements: self.entitlements.clone(),
            location: self.location.clone().unwrap_or_else(|| "global".into()),
            duration_secs: self.duration_minutes.map(|minutes| minutes.saturating_mul(60)).or(stored.as_ref().map(|s| s.duration_secs)).unwrap_or(30 * 60),
            // The justification is the person's: what they last sent stays theirs.
            justification: stored.and_then(|s| s.justification),
        }
    }
}

/// What `set_transport` may change: a field given replaces that field only.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransportInput {
    alias: String,
    #[serde(default)]
    project: Option<String>,
    #[serde(default)]
    zone: Option<String>,
    #[serde(default)]
    instance: Option<String>,
    #[serde(default)]
    interface: Option<String>,
    #[serde(default, deserialize_with = "given")]
    google_cloud_profile: Option<Option<String>>,
    #[serde(default, deserialize_with = "given")]
    account: Option<Option<String>>,
    #[serde(default)]
    os_login: Option<bool>,
    #[serde(default, deserialize_with = "given")]
    pam: Option<Option<PamInput>>,
    #[serde(default)]
    aws_ssm: Option<AwsInput>,
}

impl TransportInput {
    /// The transport as it would be saved: the current one (or a new one from project, zone and instance) with the fields given
    /// replaced, validated as the panel validates it.
    fn merged(&self, host_id: &str, current: Option<&crate::sync::transports::HostTransport>) -> Result<crate::sync::transports::HostTransport, String> {
        use crate::sync::transports::HostTransport;
        if let Some(aws) = &self.aws_ssm {
            if self.project.is_some() || self.zone.is_some() || self.instance.is_some() || self.interface.is_some() || self.google_cloud_profile.is_some() || self.account.is_some() || self.os_login.is_some() || self.pam.is_some() {
                return Err(AWS_ONLY.into());
            }
            aws.checked()?;
            return Ok(HostTransport { host_id: host_id.into(), kind: aws.kind() });
        }
        let mut kind = match current {
            Some(current) => current.kind.clone(),
            None => match (&self.project, &self.zone, &self.instance) {
                (Some(project), Some(zone), Some(instance)) => TransportKind::GcpIap {
                    project: project.clone(),
                    zone: zone.clone(),
                    instance: instance.clone(),
                    interface: "nic0".into(),
                    profile: None,
                    account: None,
                    os_login: true,
                    pam: None,
                },
                _ => return Err("Provide the project, zone and instance of a new transport.".into()),
            },
        };
        let TransportKind::GcpIap { project, zone, instance, interface, profile, account, os_login, pam } = &mut kind else {
            return Err(OTHER_ROUTE.into());
        };
        if let Some(v) = &self.project {
            *project = v.clone();
        }
        if let Some(v) = &self.zone {
            *zone = v.clone();
        }
        if let Some(v) = &self.instance {
            *instance = v.clone();
        }
        if let Some(v) = &self.interface {
            *interface = v.clone();
        }
        if let Some(v) = &self.google_cloud_profile {
            *profile = named_profile(v.as_deref(), profile.as_deref())?;
        }
        if let Some(v) = &self.account {
            *account = v.clone();
        }
        if let Some(v) = self.os_login {
            *os_login = v;
        }
        match &self.pam {
            None => {}
            Some(None) => *pam = None,
            Some(Some(input)) => *pam = Some(input.merged(pam.take())),
        }
        let transport = HostTransport { host_id: host_id.into(), kind };
        transport.validate()?;
        Ok(transport)
    }
}

/// A transport's fields as the window names them.
fn transport_fields(transport: &crate::sync::transports::HostTransport) -> Vec<(&'static str, String)> {
    let (project, zone, instance, interface, google, os_login, pam) = match &transport.kind {
        TransportKind::AwsSsm { account_id, region, instance } => {
            return vec![("AWS account", account_id.clone()), ("Region", region.clone()), ("Instance", instance.clone())];
        }
        TransportKind::GcpIap { project, zone, instance, interface, profile, account, os_login, pam } => {
            (project, zone, instance, interface, crate::gcp::GoogleIdentity::new(profile.as_deref(), account.as_deref()), os_login, pam)
        }
    };
    let mut fields = vec![
        ("Project", project.clone()),
        ("Zone", zone.clone()),
        ("Instance", instance.clone()),
        ("Interface", interface.clone()),
        ("Account", google_label(&google)),
        ("OS Login", if *os_login { "on" } else { "off" }.into()),
        ("PAM entitlements", pam.as_ref().map(|pam| pam.entitlements.join(", ")).unwrap_or_else(|| "none".into())),
    ];
    if let Some(pam) = pam {
        fields.push(("PAM location", pam.location.clone()));
        fields.push(("Grant duration", format!("{} min", pam.duration_secs / 60)));
    }
    fields
}

/// The rows of a transport change: every field for a new or a removed transport, `old → new` for the fields that change otherwise.
fn transport_rows(before: Option<&crate::sync::transports::HostTransport>, after: Option<&crate::sync::transports::HostTransport>) -> Vec<(String, String)> {
    match (before, after) {
        (None, Some(new)) => transport_fields(new).into_iter().map(|(label, value)| (label.to_string(), value)).collect(),
        (Some(old), None) => transport_fields(old).into_iter().map(|(label, value)| (label.to_string(), value)).collect(),
        (Some(old), Some(new)) => {
            let olds: std::collections::BTreeMap<&str, String> = transport_fields(old).into_iter().collect();
            let news: std::collections::BTreeMap<&str, String> = transport_fields(new).into_iter().collect();
            let mut rows = Vec::new();
            for (label, _) in transport_fields(new) {
                match (olds.get(label), news.get(label)) {
                    (Some(o), Some(n)) if o != n => rows.push((label.to_string(), format!("{o} → {n}"))),
                    (None, Some(n)) => rows.push((label.to_string(), format!("none → {n}"))),
                    _ => {}
                }
            }
            for (label, o) in transport_fields(old) {
                if !news.contains_key(label) {
                    rows.push((label.to_string(), format!("{o} → none")));
                }
            }
            rows
        }
        (None, None) => Vec::new(),
    }
}

/// The words of a transport proposal: what the sentences say when the person does not allow it, and what the audit calls the outcome.
struct TransportWords {
    timed_out: &'static str,
    canceled: &'static str,
    denied: &'static str,
    done: &'static str,
    saved: &'static str,
    not_saved: &'static str,
}

const SET_WORDS: TransportWords = TransportWords {
    timed_out: "Transport change approval timed out.",
    canceled: "Transport change was canceled.",
    denied: "Transport change was denied.",
    done: "Transport saved.",
    saved: "transport_set",
    not_saved: "transport_not_set",
};
const REMOVE_WORDS: TransportWords = TransportWords {
    timed_out: "Transport removal approval timed out.",
    canceled: "Transport removal was canceled.",
    denied: "Transport removal was denied.",
    done: "Transport removed; the host is reached at its saved address.",
    saved: "transport_removed",
    not_saved: "transport_not_removed",
};

/// A transport change and what comes with it: `after`, or its removal when `None`, and the address the host takes when it changes.
struct TransportEdit {
    before: Option<transports::HostTransport>,
    after: Option<transports::HostTransport>,
    hostname: Option<String>,
    aws: Option<AwsInput>,
}

impl TransportEdit {
    /// The state with the change applied, the host as it would be saved, and the rows the window shows.
    fn candidate(&self, state: &SyncStateV3, host: &repo::HostView, now: u64) -> Result<(SyncStateV3, repo::HostView, Vec<(String, String)>), String> {
        let id = &host.host.id;
        let mut rows = transport_rows(self.before.as_ref(), self.after.as_ref());
        let mut next = state.clone();
        let old = &host.host.payload;
        if let Some(hostname) = self.hostname.as_ref().filter(|hostname| **hostname != old.hostname) {
            let payload = HostPayload { hostname: hostname.clone(), ..old.clone() };
            next = repo::update_host(state, id, &host.revision, payload, now).map_err(|e| e.to_string())?;
            rows.push(("Hostname".into(), format!("{} → {hostname}", old.hostname)));
            if old.host_key.is_some() {
                rows.push(("Server key".into(), PIN_CLEARED.into()));
            }
        }
        let moved = repo::get_host(&next, id).map_err(|e| e.to_string())?;
        transports::validate_host(&moved, self.after.as_ref().map(|route| &route.kind))?;
        let change = transports::RouteChange { expected: self.before.clone(), kind: self.after.as_ref().map(|route| route.kind.clone()) };
        // What the save would refuse is refused before the window: a library whose writes are blocked, or one whose Catalog has no
        // room for the route.
        next = transports::apply_route_change(&next, id, &change, now).map_err(transports::refusal)?;
        let named = self.after.as_ref().and_then(|route| route.kind.google()).is_some_and(|google| google.profile.is_some());
        if self.aws.is_some() || named {
            rows.extend(format_row(state, &next));
        }
        Ok((next, moved, rows))
    }
}

/// Shows a transport change in the window and saves it on consent against the transport as it
/// was (`edit.before`, read from `state`): the shape `set_transport` and `remove_transport` share.
#[allow(clippy::too_many_arguments)]
fn transport_change(
    env: &SyncEnv,
    runtime: &McpRuntime,
    policy: McpPolicy,
    mut context: RequestContext,
    cancel: &CancelToken,
    approve: &(dyn Fn(&McpPendingRequest) -> ApprovalDecision + Sync),
    state: &SyncStateV3,
    host: &repo::HostView,
    edit: TransportEdit,
    kind: &str,
    words: &TransportWords,
) -> Result<Value, String> {
    let id = host.host.id.clone();
    let (_, moved, rows) = edit.candidate(state, host, env.now())?;
    let profile = edit.aws.as_ref().map(AwsInput::profile);
    let binding = edit.aws.as_ref().zip(profile.as_ref().and_then(ProfileChoice::change));
    if rows.is_empty() && binding.is_none() {
        return Err("Nothing would change.".into());
    }
    let mut proposal = McpHostProposal { kind: kind.into(), settings: rows.clone() };
    proposal.settings.extend(profile.as_ref().map(ProfileChoice::row));
    let _active = active(runtime, &mut context, &id, cancel)?;
    live(runtime, policy.approval_mode, cancel)?;
    let request = McpPendingRequest {
        host_proposal: Some(proposal.clone()),
        id: context.id.clone(),
        alias: host.host.payload.alias.clone(),
        host_id: Some(id.clone()),
        hostname: Some(moved.effective_payload.hostname.clone()),
        user: Some(moved.effective_payload.user.clone()),
        port: Some(moved.effective_payload.port.to_string()),
        requested_by: context.requested_by.clone(),
        requester_id: context.requester_id.clone(),
        client_info: context.client_info.clone(),
        requested_at_ms: unix_ms(),
        ..Default::default()
    };
    let mut decision = None;
    let result = (|| {
        // Saving connection data is never covered by Auto-log's execution permission.
        let decided = approve(&request);
        decision = Some(decided);
        match decided {
            ApprovalDecision::Allow => {}
            ApprovalDecision::TimedOut => return Err(words.timed_out.into()),
            ApprovalDecision::Cancel => return Err(words.canceled.into()),
            ApprovalDecision::Deny | ApprovalDecision::AllowWithAccess => return Err(words.denied.into()),
        }
        if let Some((aws, profile)) = binding {
            aws.verify(profile)?;
        }
        live(runtime, policy.approval_mode, cancel)?;
        crate::sync::record_commands::edit_records(env, |state, now| {
            live(runtime, policy.approval_mode, cancel).map_err(AppError::Other)?;
            let current_policy = runtime.policy.lock().unwrap().clone();
            permissions::ensure_record(&current_policy, state, &id).map_err(AppError::Other)?;
            if transports::get(state, &id) != edit.before {
                return Err(AppError::Other(TRANSPORT_CHANGED.into()));
            }
            let current = repo::get_host(state, &id).map_err(|e| AppError::Other(e.to_string()))?;
            if edit.hostname.is_some() && current.revision != host.revision {
                return Err(AppError::Other(HOST_CHANGED.into()));
            }
            let (next, _, again) = edit.candidate(state, &current, now).map_err(AppError::Other)?;
            if again != rows {
                return Err(AppError::Other(TRANSPORT_CHANGED.into()));
            }
            Ok(next)
        })
        .map_err(|e| e.to_string())?;
        let note = edit.aws.as_ref().zip(profile.as_ref()).map(|(aws, profile)| profile.bind(aws)).unwrap_or_default();
        let state = record_runtime::snapshot(env).map_err(|e| e.to_string())?.0;
        let saved = repo::get_host(&state, &id).map_err(|e| e.to_string())?;
        Ok(json!({"host": records::metadata(&state, &saved)?, "message": format!("{}{note}", words.done)}))
    })();
    runtime.record(McpAuditEntry {
        at_ms: request.requested_at_ms,
        completed_at_ms: unix_ms(),
        id: context.id,
        client: "mcp".into(),
        host_id: Some(id),
        alias: host.host.payload.alias.clone(),
        mode: policy.approval_mode,
        requested_by: context.requested_by,
        requester_id: context.requester_id,
        client_info: context.client_info,
        outcome: if result.is_ok() { words.saved } else { words.not_saved }.into(),
        review: decision.and_then(activity::review_of),
        stop: result.as_ref().err().map(|error: &String| activity::stop_for(error, decision, None, runtime.withdrawn(policy.approval_mode, cancel))),
        ..Default::default()
    });
    result
}

/// `set_transport`: a permitted host's Google Cloud IAP or AWS Session Manager transport, set or changed with the person's consent.
pub(super) fn set_transport(
    env: &SyncEnv,
    runtime: &McpRuntime,
    input: &Value,
    context: RequestContext,
    cancel: &CancelToken,
    approve: &(dyn Fn(&McpPendingRequest) -> ApprovalDecision + Sync),
) -> Result<Value, String> {
    let policy = runtime.policy.lock().unwrap().clone();
    if !policy.enabled {
        return Err("MCP access is disabled.".into());
    }
    let changes: TransportInput = serde_json::from_value(input.clone()).map_err(|_| TRANSPORT_ONLY.to_string())?;
    let state = record_runtime::snapshot(env).map_err(|e| e.to_string())?.0;
    let host = find_host(&state, &changes.alias)?;
    permissions::ensure_record(&policy, &state, &host.host.id)?;
    if host.group_error.is_some() {
        return Err("Host Group inheritance needs review.".into());
    }
    let before = crate::sync::transports::get(&state, &host.host.id);
    let after = changes.merged(&host.host.id, before.as_ref())?;
    let edit = TransportEdit { before, after: Some(after), hostname: changes.aws_ssm.as_ref().map(AwsInput::hostname), aws: changes.aws_ssm };
    transport_change(env, runtime, policy, context, cancel, approve, &state, &host, edit, proposal_kinds::SET_TRANSPORT, &SET_WORDS)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemoveInput {
    alias: String,
    #[serde(default)]
    hostname: Option<String>,
}

/// `remove_transport`: a permitted host reached at its saved address again, with the person's consent.
pub(super) fn remove_transport(
    env: &SyncEnv,
    runtime: &McpRuntime,
    input: &Value,
    context: RequestContext,
    cancel: &CancelToken,
    approve: &(dyn Fn(&McpPendingRequest) -> ApprovalDecision + Sync),
) -> Result<Value, String> {
    let policy = runtime.policy.lock().unwrap().clone();
    if !policy.enabled {
        return Err("MCP access is disabled.".into());
    }
    let RemoveInput { alias, hostname } = serde_json::from_value(input.clone()).map_err(|_| "remove_transport accepts only an AI-approved host ID or alias, and the hostname the host is then reached at.".to_string())?;
    let state = record_runtime::snapshot(env).map_err(|e| e.to_string())?.0;
    let host = find_host(&state, &alias)?;
    permissions::ensure_record(&policy, &state, &host.host.id)?;
    if host.group_error.is_some() {
        return Err("Host Group inheritance needs review.".into());
    }
    let before = crate::sync::transports::get(&state, &host.host.id);
    match &before {
        None => return Err("This host has no transport.".into()),
        // Its saved address only names the instance to Session Manager.
        Some(route) if matches!(route.kind, TransportKind::AwsSsm { .. }) && hostname.is_none() => return Err(AWS_ADDRESS.into()),
        Some(_) => {}
    }
    if hostname.as_ref().is_some_and(|hostname| hostname.len() > 255) {
        return Err("Connection fields exceed their limits or the key reference does not match the authentication method.".into());
    }
    let edit = TransportEdit { before, after: None, hostname, aws: None };
    transport_change(env, runtime, policy, context, cancel, approve, &state, &host, edit, proposal_kinds::REMOVE_TRANSPORT, &REMOVE_WORDS)
}

pub(super) fn verify(
    runtime: &McpRuntime,
    connector: &Connector<'_>,
    alias: &str,
    mut context: RequestContext,
    cancel: &CancelToken,
    owner: &dyn crate::session::auth::Owner,
    authorize: &(dyn Fn(&McpPolicy, &str) -> Result<(), String> + Sync),
) -> Result<Value, String> {
    let target = records::resolve_id_or_alias(alias, |query| connector.directory.resolve_host_key(query))?;
    let destination = target.hops.last().ok_or("No destination.")?;
    let host = destination.id.as_str().to_owned();
    // The entry names the host by its alias, however the client named it.
    let host_alias = destination.alias.clone();
    let query = HostQuery::Id(host.clone());
    let policy = runtime.policy.lock().unwrap().clone();
    authorize(&policy, &host)?;
    let approved = records::ApprovedTarget::capture(&target, connector.keys)?;
    let _active = active(runtime, &mut context, &host, cancel)?;
    // The host as it was named, bound for the whole handshake; every question goes to the window, a changed key's too.
    let guard = || {
        live(runtime, policy.approval_mode, cancel)?;
        let current_policy = runtime.policy.lock().unwrap().clone();
        authorize(&current_policy, &host)?;
        let current = connector
            .directory
            .resolve_host_key(&query)
            .map_err(|e| e.to_string())?;
        approved.check_resolved(&current, connector.keys)
    };
    // The window names the AI client; nothing runs after a verification, so it says
    // nothing goes ahead without review.
    let asker = records::ai_asker(&context, None);
    let confirmer = records::ClientConfirmer::new(connector.confirmer, asker);
    // A jump host's credential or grant question the person declined or left unanswered is what stopped the verification.
    let declines = activity::Declines::default();
    let owner = activity::NotingOwner { inner: owner, declines: &declines };
    let started = unix_ms();
    let result = records::verify_route(connector, &query, &target, &owner, cancel, &guard, &confirmer)
        .and_then(|value| serde_json::to_value(value).map_err(|_| "Could not encode verified identity.".into()));
    let stop = result.as_ref().err().map(|error| {
        let declined = declines.first().or_else(|| confirmer.declined());
        activity::stop_for(error, None, declined, runtime.withdrawn(policy.approval_mode, cancel))
    });
    runtime.record(records::trust_entry(&context, &host, &host_alias, policy.approval_mode, started, stop));
    result
}

pub(super) fn tool_definitions() -> Vec<Value> {
    let aws_ssm = json!({"type":"object","description":"An EC2 instance reached through AWS Session Manager. No AWS keys are accepted.","properties":{
        "account_id":{"type":"string","pattern":"^[0-9]{12}$"},"region":{"type":"string","description":"The instance's region, such as ap-northeast-1."},"instance":{"type":"string","description":"The EC2 instance ID, starting with i-."},"profile":{"type":"string","maxLength":256,"description":"Optional name of an AWS profile on the user's computer; it does not sync. Without it Lunport keeps the profile already chosen for the instance, or takes the only SSO profile saved for the account. A profile not yet in use for the instance is checked with AWS after the user approves."}},"required":["account_id","region","instance"],"additionalProperties":false});
    vec![
        json!({"name":"create_host","title":"Propose a new SSH host","description":"Propose public connection settings. Give hostname, or aws_ssm for an EC2 instance reached through AWS Session Manager. Lunport always asks the user before saving, including in Auto-log mode. Does not connect, trust a host key or import private keys. A host in an explicitly allowed Group inherits its AI access. Only the user can allow any other host, in the approval window or in the host's details in Lunport; ai_access_allowed in the answer says whether you can use it.","inputSchema":{"type":"object","properties":{
        "alias":{"type":"string","maxLength":128},"hostname":{"type":"string","maxLength":255,"description":"The address to connect to. Leave it out with aws_ssm."},"aws_ssm":aws_ssm.clone(),"port":{"type":"integer","minimum":1,"maximum":65535,"default":22},"user":{"type":"string","maxLength":128},"auth":{"type":"string","enum":["password","key","interactive"],"default":"password"},"key_id":{"type":"string","description":"Existing Lunport key ID; no private key or password."},"group_id":{"type":"string","description":"Optional existing Group ID; settings remain explicit overrides."},"jump":{"type":"array","items":{"type":"string"},"maxItems":5},"keepalive_secs":{"type":"integer","minimum":0},"keepalive_max_missed":{"type":"integer","minimum":0},"connect_timeout_secs":{"type":"integer","minimum":1},"tags":{"type":"array","maxItems":32,"items":{"type":"string","maxLength":64}}},"required":["alias"],"additionalProperties":false},"annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":false,"openWorldHint":false}}),
        json!({"name":"verify_host_key","title":"Verify and review a server fingerprint","description":"For an AI-approved host, perform the SSH handshake and show Lunport's native trust window for a new or changed server key. New or changed keys always need a human trust decision; never authenticates to the destination or runs a command. Jump hosts may require login, and a Privileged Access Manager grant the route needs is asked for in Lunport's Request a grant window. ssh_exec and start_tunnel open the same trust window for a new or changed key.","inputSchema":{"type":"object","properties":{"alias":{"type":"string","description":"AI-approved stable host ID or exact unambiguous alias."}},"required":["alias"],"additionalProperties":false},"annotations":{"readOnlyHint":false,"destructiveHint":true,"idempotentHint":true,"openWorldHint":true}}),
        json!({"name":"update_host","title":"Change an SSH host's connection settings","description":"Propose changes to the public connection settings of a host this client may use. Only the fields given change; a field the host takes from its Group becomes the host's own. Lunport always asks the user before saving, including in Auto-log mode, and shows each change as old → new. Never changes the server key, passwords or private keys; changing the hostname or port clears the pinned server key, which the next connection verifies again (run verify_host_key). Does not move the host between Groups.","inputSchema":{"type":"object","properties":{
        "alias":{"type":"string","description":"AI-approved stable host ID or exact unambiguous alias of the host to change."},"new_alias":{"type":"string","maxLength":128},"hostname":{"type":"string","maxLength":255},"port":{"type":"integer","minimum":1,"maximum":65535},"user":{"type":"string","maxLength":128},"auth":{"type":"string","enum":["password","key","interactive"]},"key_id":{"type":"string","description":"Existing Lunport key ID; no private key or password."},"jump":{"type":"array","items":{"type":"string"},"maxItems":5},"keepalive_secs":{"type":"integer","minimum":0},"keepalive_max_missed":{"type":"integer","minimum":0},"connect_timeout_secs":{"type":"integer","minimum":1},"tags":{"type":"array","maxItems":32,"items":{"type":"string","maxLength":64}}},"required":["alias"],"additionalProperties":false},"annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":false,"openWorldHint":false}}),
        json!({"name":"set_transport","title":"Set a host's Google Cloud IAP or AWS Session Manager transport","description":"Propose how a host this client may use is reached. For AWS Session Manager, pass only alias and aws_ssm: the host's address then names the instance, its pinned server key is cleared (run verify_host_key), and it must have no jump hosts. For Google Cloud IAP, propose the tunnel settings (project, zone, instance, network interface, Google Cloud profile and account, OS Login, and the Privileged Access Manager check). A field given replaces that field only; a host without a transport needs project, zone and instance. pam as an object sets the grant check (entitlements, location, duration_minutes); pam as null removes the check. Lunport always asks the user before saving, including in Auto-log mode, and shows each change as old → new. Does not connect or request a grant.","inputSchema":{"type":"object","properties":{
        "alias":{"type":"string","description":"AI-approved stable host ID or exact unambiguous alias."},"project":{"type":"string"},"zone":{"type":"string"},"instance":{"type":"string"},"interface":{"type":"string","description":"nic0 for the first interface."},"google_cloud_profile":{"type":["string","null"],"maxLength":64,"description":"The Google Cloud profile whose gcloud folder holds the account's sign-in, by the exact name the user gave it in Lunport; null for the default one. The name syncs, the folder does not: list_google_cloud_profiles lists the names of this computer, and set_google_cloud_profile proposes one."},"account":{"type":["string","null"],"description":"The Google account whose gcloud sign-in is used; null for the profile's active account."},"os_login":{"type":"boolean"},"pam":{"anyOf":[{"type":"null"},{"type":"object","properties":{"entitlements":{"type":"array","items":{"type":"string"},"minItems":1,"maxItems":8},"location":{"type":"string"},"duration_minutes":{"type":"integer","minimum":1,"maximum":480}},"required":["entitlements"],"additionalProperties":false}]},"aws_ssm":aws_ssm},"required":["alias"],"additionalProperties":false},"annotations":{"readOnlyHint":false,"destructiveHint":false,"idempotentHint":true,"openWorldHint":false}}),
        json!({"name":"remove_transport","title":"Remove a host's transport","description":"Propose removing a host's Google Cloud IAP or AWS Session Manager transport, so the host is reached at its address again. A host on AWS Session Manager has no other address, so give its hostname. Lunport always asks the user before saving, including in Auto-log mode.","inputSchema":{"type":"object","properties":{"alias":{"type":"string","description":"AI-approved stable host ID or exact unambiguous alias."},"hostname":{"type":"string","maxLength":255,"description":"The address the host is reached at from then on. Required for AWS Session Manager; otherwise the saved address stays."}},"required":["alias"],"additionalProperties":false},"annotations":{"readOnlyHint":false,"destructiveHint":true,"idempotentHint":true,"openWorldHint":false}}),
    ]
}

#[cfg(test)]
#[path = "management_tests.rs"]
mod tests;
